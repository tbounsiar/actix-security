//! JWT Authentication Example
//!
//! This example demonstrates JWT-based authentication with Actix Security.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin jwt_auth
//! ```
//!
//! # Test
//! ```bash
//! # Get a token
//! TOKEN=$(curl -s -X POST http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"admin","password":"admin"}' | jq -r '.access_token')
//!
//! # Use the token
//! curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/me
//!
//! # Get token pair with refresh token
//! curl -X POST http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"admin","password":"admin"}'
//!
//! # Exchange the refresh token for a new pair (each one works once)
//! curl -X POST http://localhost:8080/refresh \
//!   -H "Content-Type: application/json" \
//!   -d '{"refresh_token":"<refresh token>"}'
//!
//! # Log out: the refresh token and its successors stop working
//! curl -X POST http://localhost:8080/logout \
//!   -H "Content-Type: application/json" \
//!   -d '{"refresh_token":"<refresh token>"}'
//! ```

use actix_security::http::security::jwt::{JwtError, TokenPair};
use actix_security::http::security::{
    middleware::SecurityTransform, Access, Argon2PasswordEncoder, AuthenticatedUser,
    AuthorizationManager, InMemoryRefreshTokenStore, InMemoryUserDetailsService, JwtAuthenticator,
    JwtConfig, JwtTokenService, PasswordEncoder, RequestMatcherAuthorizer, User,
    UserDetailsAuthenticator, UserDetailsError, UserDetailsService,
};
use actix_web::{
    cookie::Key, dev::Server, get, post, web, App, HttpResponse, HttpServer, Responder,
};
use base64::prelude::*;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::TcpListener;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// Login credentials
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// Token response
#[derive(Serialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    token_type: String,
    expires_in: u64,
}

impl From<TokenPair> for TokenResponse {
    fn from(pair: TokenPair) -> Self {
        Self {
            access_token: pair.access_token,
            refresh_token: pair.refresh_token,
            token_type: pair.token_type,
            expires_in: pair.expires_in,
        }
    }
}

/// The users, and the check of their passwords.
type Users = UserDetailsAuthenticator<InMemoryUserDetailsService, Argon2PasswordEncoder>;

/// One configuration for the login, which signs the tokens, and for the
/// middleware, which checks them.
static JWT_CONFIG: LazyLock<JwtConfig> = LazyLock::new(|| {
    JwtConfig::new(&signing_secret())
        .issuer("actix-security-example")
        .audience("api-users")
        .expiration_secs(3600) // 1 hour
});

/// The secret that signs the tokens: whoever has it can log in as anyone,
/// so it stays out of the source. `JwtConfig::new` refuses less than 32
/// bytes.
fn signing_secret() -> String {
    match env::var("JWT_SECRET") {
        Ok(secret) => secret,
        // Demo only: with a random secret, the tokens stop working at each
        // restart and other instances refuse them. In production, refuse to
        // start instead.
        Err(env::VarError::NotPresent) => {
            println!("JWT_SECRET is not set: signing with a random secret for this run");
            BASE64_STANDARD.encode(Key::generate().master())
        }
        Err(error) => panic!("JWT_SECRET cannot be read: {error}"),
    }
}

/// Reads the user of each request from its bearer token.
fn jwt_authenticator() -> JwtAuthenticator {
    JwtAuthenticator::new(JWT_CONFIG.clone())
}

/// `401` with `WWW-Authenticate: Bearer` for a request without a valid token
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .any_request(Access::new().authenticated())
}

/// Login endpoint - returns JWT token
#[post("/login")]
async fn login(
    users: web::Data<Users>,
    tokens: web::Data<JwtTokenService>,
    credentials: web::Json<LoginRequest>,
) -> impl Responder {
    // Runs the check off the worker thread, and spends the same time on a
    // name that has no account.
    let user = match users
        .authenticate(&credentials.username, &credentials.password)
        .await
    {
        Ok(user) => user,
        // Too many checks at once: this password was not looked at.
        Err(UserDetailsError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        Err(error) => {
            if !matches!(error, UserDetailsError::InvalidCredentials) {
                log::error!("the password check of a login did not finish: {error}");
            }
            return HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            }));
        }
    };

    // Generate token pair
    match tokens.generate_token_pair(&user) {
        Ok(pair) => HttpResponse::Ok().json(TokenResponse::from(pair)),
        // Nothing is wrong with the credentials, and the cause is for the
        // log, not for the client.
        Err(e) => {
            log::error!("no token issued for {}: {}", user.get_username(), e);
            match e {
                // The refresh token store is full or out of reach.
                JwtError::Store(_) => HttpResponse::ServiceUnavailable().finish(),
                _ => HttpResponse::InternalServerError().finish(),
            }
        }
    }
}

/// One answer for every refresh token that is not accepted, so the response
/// does not say whether it was expired, revoked, already used or forged.
fn refresh_token_refused() -> HttpResponse {
    HttpResponse::Unauthorized().json(serde_json::json!({
        "error": "Invalid refresh token"
    }))
}

/// The answer to a refresh that failed. When the store failed, nothing was
/// decided about the token: the client may try again.
fn refresh_failed(error: &JwtError) -> HttpResponse {
    match error {
        JwtError::Store(_) => HttpResponse::ServiceUnavailable().finish(),
        _ => refresh_token_refused(),
    }
}

/// Refresh token endpoint
#[post("/refresh")]
async fn refresh(
    users: web::Data<Users>,
    tokens: web::Data<JwtTokenService>,
    body: web::Json<serde_json::Value>,
) -> impl Responder {
    let refresh_token = match body.get("refresh_token").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "refresh_token required"
            }))
        }
    };

    let claims = match tokens.validate_refresh_token(refresh_token) {
        Ok(claims) => claims,
        Err(e) => return refresh_failed(&e),
    };

    // The token says who is asking. What that user may do is read from the
    // user store again: a user removed since the login gets nothing, and a
    // user whose roles changed gets the roles of today.
    let user = match users.service().load_user_by_username(&claims.sub).await {
        Ok(Some(user)) => user,
        Ok(None) => return refresh_token_refused(),
        Err(e) => {
            log::error!("user store: {e}");
            return HttpResponse::ServiceUnavailable().finish();
        }
    };

    match tokens.refresh_tokens_for(refresh_token, &user) {
        Ok(pair) => HttpResponse::Ok().json(TokenResponse::from(pair)),
        Err(e) => {
            if matches!(e, JwtError::Reused) {
                // Two parties hold the same refresh token. The session is
                // already revoked; the account owner may need to be told.
                log::warn!(
                    "refresh token of {} presented twice, session revoked",
                    claims.sub
                );
            }
            refresh_failed(&e)
        }
    }
}

/// Logout endpoint - ends the session the refresh token belongs to
#[post("/logout")]
async fn logout(
    tokens: web::Data<JwtTokenService>,
    body: web::Json<serde_json::Value>,
) -> impl Responder {
    let Some(refresh_token) = body.get("refresh_token").and_then(|v| v.as_str()) else {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "refresh_token required"
        }));
    };

    match tokens.revoke_refresh_token(refresh_token) {
        // The store could not be reached: the session is still open.
        Err(JwtError::Store(_)) => HttpResponse::ServiceUnavailable().finish(),
        // Revoked, an expired token included, or a token that is not one
        // of ours. The access token works until it expires, an hour at most
        // here.
        _ => HttpResponse::NoContent().finish(),
    }
}

/// Protected endpoint - requires valid JWT
#[get("/me")]
async fn me(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "username": user.get_username(),
        "roles": user.get_roles(),
        "authorities": user.get_authorities()
    }))
}

/// Public endpoint
#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "JWT Authentication Example",
        "endpoints": {
            "POST /login": "Get JWT token (body: {username, password})",
            "POST /refresh": "Refresh token (body: {refresh_token})",
            "POST /logout": "End the session (body: {refresh_token})",
            "GET /api/me": "Get current user (requires Authorization header)"
        }
    }))
}

/// Demo accounts: a real application implements `UserDetailsService` over its
/// user store.
async fn users() -> Users {
    let encoder = Argon2PasswordEncoder::new();
    let service = InMemoryUserDetailsService::with_encoder(encoder.clone());
    service
        .add_users(vec![
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()])
                .authorities(&["users:read".into(), "users:write".into()]),
            User::with_encoded_password("user", encoder.encode("user"))
                .roles(&["USER".into()])
                .authorities(&["users:read".into()]),
        ])
        .await;
    UserDetailsAuthenticator::new(service, encoder)
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub async fn run(listener: TcpListener) -> std::io::Result<Server> {
    let users = web::Data::new(users().await);

    // A refresh token is valid for 7 days and a refresh gives a new one, but
    // the user logs in again 30 days after the login whatever happens. The
    // store makes each refresh token work once and lets /logout revoke the
    // session. It lives in this process: with several instances, implement
    // RefreshTokenStore over a shared database or cache.
    let tokens = web::Data::new(
        JwtTokenService::new(JWT_CONFIG.clone())
            .refresh_expiration_days(7)
            .max_session_lifetime(Duration::from_secs(30 * 24 * 3600))
            .refresh_token_store(Arc::new(InMemoryRefreshTokenStore::new())),
    );

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(tokens.clone())
            .service(index)
            .service(login)
            .service(refresh)
            .service(logout)
            .service(
                web::scope("/api")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(jwt_authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(me),
            )
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?).await?;

    println!("=== JWT Authentication Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Test users: admin:admin, user:user");
    println!();
    println!("Try:");
    println!("  # Get token");
    println!("  curl -X POST http://localhost:8080/login \\");
    println!("    -H 'Content-Type: application/json' \\");
    println!("    -d '{{\"username\":\"admin\",\"password\":\"admin\"}}'");
    println!();
    println!("  # Use token");
    println!("  curl -H 'Authorization: Bearer <token>' http://localhost:8080/api/me");
    println!();

    server.await
}
