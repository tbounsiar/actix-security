//! Session-based Authentication Example
//!
//! This example demonstrates session-based authentication with session fixation protection.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin session_auth
//! ```
//!
//! # Test
//! ```bash
//! # Login (stores session cookie)
//! curl -c cookies.txt -X POST http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"admin","password":"admin"}'
//!
//! # Access protected route with session
//! curl -b cookies.txt http://localhost:8080/dashboard
//!
//! # Logout
//! curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/logout
//! ```

use actix_security::http::security::{
    middleware::SecurityTransform, Argon2PasswordEncoder, AuthenticatedUser, AuthenticationManager,
    MemoryAuthenticator, PasswordCheckError, PasswordEncoder, SessionAuthenticator, SessionConfig,
    SessionFixationStrategy, User,
};
use actix_security::secured;
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::{
    cookie::Key, dev::Server, get, post, web, App, HttpResponse, HttpServer, Responder,
};
use serde::Deserialize;
use std::net::TcpListener;
use std::sync::LazyLock;
use std::time::Duration;

/// Login credentials
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// One configuration for the middleware and for the handlers that log in
/// and out.
pub static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        // The session id changes at login: one planted before is worthless
        .fixation_strategy(SessionFixationStrategy::MigrateSession)
        // A session with no request for this long is ended
        .idle_timeout(Duration::from_secs(30 * 60))
        // A session is ended this long after its login, used or not
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
});

/// The users and the check of their passwords. Demo accounts: a real
/// application loads its users from a store.
fn users() -> MemoryAuthenticator {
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

/// Reads the user of each request from its session.
fn session_authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

/// Login endpoint
#[post("/login")]
async fn login(
    session: Session,
    users: web::Data<MemoryAuthenticator>,
    credentials: web::Json<LoginRequest>,
) -> impl Responder {
    // Runs the check off the worker thread, and spends the same time on a
    // name that has no account.
    let user = match users
        .authenticate(&credentials.username, &credentials.password)
        .await
    {
        Ok(Some(user)) => user,
        // Too many checks at once: this password was not looked at.
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        outcome => {
            if let Err(error) = outcome {
                log::error!("the password check of a login did not finish: {error}");
            }
            return HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            }));
        }
    };

    // Login with session fixation protection
    match SessionAuthenticator::login(&session, &user, &SESSION_CONFIG) {
        Ok(()) => HttpResponse::Ok().json(serde_json::json!({
            "message": "Login successful",
            "username": user.get_username(),
            "roles": user.get_roles()
        })),
        Err(error) => {
            log::error!("no session for {}: {error}", user.get_username());
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// Logout endpoint
#[post("/logout")]
async fn logout(session: Session) -> impl Responder {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Logged out successfully"
    }))
}

/// Protected dashboard: the `AuthenticatedUser` parameter answers `401` to a
/// request without a session.
#[get("/dashboard")]
async fn dashboard(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": format!("Welcome to dashboard, {}!", user.get_username()),
        "user": {
            "username": user.get_username(),
            "roles": user.get_roles(),
            "authorities": user.get_authorities()
        }
    }))
}

/// For administrators: `403` for the others
#[secured("ADMIN")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": format!("Welcome to the admin area, {}!", user.get_username())
    }))
}

/// Public home page
#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Session Authentication Example",
        "endpoints": {
            "POST /login": "Login with credentials",
            "POST /logout": "Logout and clear session",
            "GET /dashboard": "Protected dashboard (requires session)",
            "GET /admin": "Admin area (requires the ADMIN role)"
        }
    }))
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let users = web::Data::new(users());

    // Demo only: with a new key at each start, a restart logs everyone out,
    // and two instances cannot read each other's cookies. Load the key from
    // a secret store in production.
    let secret_key = Key::generate();

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(session_authenticator)
                    // No URL rules: a handler without `#[secured]` or an
                    // `AuthenticatedUser` parameter is public.
                    .method_security_only(),
            )
            // Registered last, so it runs first: the session has to be
            // loaded before the authenticator reads it.
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    // Local development over HTTP only. Remove this line in
                    // production, where the cookie must travel over HTTPS.
                    .cookie_secure(false)
                    .build(),
            )
            .service(index)
            .service(login)
            .service(logout)
            .service(dashboard)
            .service(admin)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?)?;

    println!("=== Session Authentication Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Session features:");
    println!("  - Session fixation protection (MigrateSession)");
    println!("  - Encrypted session cookie");
    println!("  - Ended after 30 minutes without a request, 12 hours after the login");
    println!();
    println!("Test users: admin:admin, user:user");
    println!();
    println!("Try:");
    println!("  # Login");
    println!("  curl -c cookies.txt -X POST http://localhost:8080/login \\");
    println!("    -H 'Content-Type: application/json' \\");
    println!("    -d '{{\"username\":\"admin\",\"password\":\"admin\"}}'");
    println!();
    println!("  # Access dashboard");
    println!("  curl -b cookies.txt http://localhost:8080/dashboard");
    println!();

    server.await
}
