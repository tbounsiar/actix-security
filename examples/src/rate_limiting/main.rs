//! Rate Limiting Example
//!
//! This example demonstrates two limits on an API with HTTP Basic: one for
//! each client address, checked before the password, and one for each user,
//! checked after it.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin rate_limiting
//! ```
//!
//! # Test
//! ```bash
//! # The 6th request of a user within a minute is refused (429)
//! for i in {1..6}; do
//!   curl -s -o /dev/null -w '%{http_code}\n' -u user:user http://localhost:8080/api/quote
//! done
//! ```

use actix_security::http::security::{
    middleware::SecurityTransform, Access, Argon2PasswordEncoder, AuthenticatedUser,
    AuthenticationManager, AuthorizationManager, IpAddressMatcher, KeyExtractor,
    MemoryAuthenticator, PasswordEncoder, RateLimitConfig, RateLimiter, RequestMatcherAuthorizer,
    User,
};
use actix_web::{dev::Server, get, web, App, HttpResponse, HttpServer, Responder};
use std::net::TcpListener;

/// The users and the check of their passwords. Demo accounts: a real
/// application loads its users from a store.
fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()]),
        )
        .with_user(
            User::with_encoded_password("user", encoder.encode("user")).roles(&["USER".into()]),
        )
}

/// Every request that reaches the authorizer needs a valid password.
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .any_request(Access::new().authenticated())
}

/// The resource that the limits protect
#[get("/quote")]
async fn quote(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "quote": "Simplicity is prerequisite for reliability.",
        "requested_by": user.get_username()
    }))
}

/// Health check: public, and not limited
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

/// The reverse proxies in front of the application, from `TRUSTED_PROXIES`:
/// addresses or CIDR ranges separated by commas. Without them, every client
/// behind a proxy would have the address of the proxy.
fn trusted_proxies() -> Vec<IpAddressMatcher> {
    std::env::var("TRUSTED_PROXIES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
        .map(|spec| {
            IpAddressMatcher::new(spec)
                .unwrap_or_else(|error| panic!("TRUSTED_PROXIES, {spec:?}: {error}"))
        })
        .collect()
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(
    listener: TcpListener,
    trusted_proxies: Vec<IpAddressMatcher>,
) -> std::io::Result<Server> {
    // Both are made here and cloned below: the clones share their counters.
    // Made inside the closure, each worker thread would count on its own.
    let by_address = RateLimiter::new(RateLimitConfig::new().requests_per_minute(10))
        .trusted_proxies(trusted_proxies);
    let by_user = RateLimiter::new(
        RateLimitConfig::new()
            .requests_per_minute(5)
            .key_extractor(KeyExtractor::User),
    );

    let server = HttpServer::new(move || {
        App::new().service(health).service(
            // Middlewares run in reverse registration order
            web::scope("/api")
                // Last: it needs the user that `SecurityTransform` found
                .wrap(by_user.clone())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(authenticator)
                        .config_authorizer(authorizer),
                )
                // First: a client over its limit costs no password check, and
                // wrong passwords count
                .wrap(by_address.clone())
                .service(quote),
        )
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?, trusted_proxies())?;

    println!("=== Rate Limiting Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Limits on /api:");
    println!("  - 10 requests/minute for each client address, wrong passwords included");
    println!("  - 5 requests/minute for each user, from any address");
    println!();
    println!("Test users: admin:admin, user:user");
    println!();
    println!("Try, 6 times:");
    println!("  curl -i -u user:user http://localhost:8080/api/quote");
    println!();

    server.await
}
