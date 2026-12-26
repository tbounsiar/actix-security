//! Audit Logging Example
//!
//! This example demonstrates security audit logging with tracing integration.
//!
//! ## Running the example
//!
//! ```bash
//! cargo run -p actix-security-examples --bin audit_logging
//! ```
//!
//! ## Testing with curl
//!
//! ```bash
//! # Public endpoint (outside the middleware: no event)
//! curl http://127.0.0.1:8080/public
//!
//! # Successful authentication (watch the console for an INFO line)
//! curl -u admin:admin http://127.0.0.1:8080/api/data
//!
//! # Failed authentication (DEBUG lines: an anonymous request, refused)
//! curl -u admin:wrong http://127.0.0.1:8080/api/data
//!
//! # Access denied (a WARN line)
//! curl -u user:user http://127.0.0.1:8080/admin
//!
//! # Admin access (successful)
//! curl -u admin:admin http://127.0.0.1:8080/admin
//! ```

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, MemoryAuthenticator, RequestMatcherAuthorizer};
use actix_security::http::security::{
    Argon2PasswordEncoder, AuditLogger, AuthenticatedUser, AuthenticationManager,
    AuthorizationManager, PasswordEncoder, SecurityEvent, SecurityEventType, StdoutHandler,
    TracingHandler, User,
};
use actix_web::{dev::Server, get, web, App, HttpResponse, HttpServer, Responder};
use std::net::TcpListener;
use tracing_subscriber::EnvFilter;

/// Public endpoint - no authentication required
#[get("/public")]
async fn public_endpoint() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "This is a public endpoint",
        "authenticated": false
    }))
}

/// Protected API endpoint - requires USER role
#[get("/api/data")]
async fn api_data(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "API data retrieved successfully",
        "user": user.get_username(),
        "roles": user.get_roles()
    }))
}

/// Admin endpoint - requires ADMIN role
#[get("/admin")]
async fn admin_endpoint(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Admin endpoint",
        "user": user.get_username(),
        "is_admin": true
    }))
}

/// Endpoint that manually logs an audit event
#[get("/api/action")]
async fn perform_action(
    user: AuthenticatedUser,
    audit_logger: web::Data<AuditLogger>,
) -> impl Responder {
    // Log a custom security event
    audit_logger.log(
        SecurityEvent::new(SecurityEventType::Custom("ACTION_PERFORMED".to_string()))
            .username(user.get_username())
            .path("/api/action")
            .detail("action", "data_export"),
    );

    HttpResponse::Ok().json(serde_json::json!({
        "message": "Action performed",
        "user": user.get_username()
    }))
}

/// Health check
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy"
    }))
}

/// Demo accounts: a real application loads its users from a store.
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

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().roles(vec!["USER"]))
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    // Create audit logger with multiple handlers
    let audit_logger = web::Data::new(
        AuditLogger::new()
            // TracingHandler emits events through the tracing crate
            .add_handler(TracingHandler::new())
            // StdoutHandler prints formatted events (optional, for demo)
            .add_handler(StdoutHandler::new()),
    );

    let server = HttpServer::new(move || {
        App::new()
            .app_data(audit_logger.clone())
            // Public routes: outside the scope below, and before it
            .service(public_endpoint)
            .service(health)
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(api_data)
                    .service(admin_endpoint)
                    .service(perform_action),
            )
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // The library logs to the target `actix_security::audit`: successes at
    // INFO, refusals of a known user at WARN, the rest at DEBUG. RUST_LOG
    // replaces this filter.
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,actix_security::audit=debug")),
        )
        .init();

    println!("=== Audit Logging Example ===");
    println!("Server running at http://127.0.0.1:8080");
    println!();
    println!("Users:");
    println!("  admin:admin - Roles: [ADMIN, USER]");
    println!("  user:user   - Roles: [USER]");
    println!();
    println!("Watch the console for security audit events!");
    println!();
    println!("Try:");
    println!("  curl http://127.0.0.1:8080/public              # Public (no auth)");
    println!("  curl -u admin:admin http://127.0.0.1:8080/api/data  # Success");
    println!("  curl -u admin:wrong http://127.0.0.1:8080/api/data  # Auth failure");
    println!("  curl -u user:user http://127.0.0.1:8080/admin       # Access denied");
    println!("  curl -u admin:admin http://127.0.0.1:8080/admin     # Admin access");
    println!("  curl -u admin:admin http://127.0.0.1:8080/api/action # Custom event");
    println!();

    run(TcpListener::bind("127.0.0.1:8080")?)?.await
}
