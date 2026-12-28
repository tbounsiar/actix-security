//! Security Headers Example
//!
//! This example demonstrates how to add security headers to responses.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin security_headers
//! ```
//!
//! # Test
//! ```bash
//! # Check headers
//! curl -v http://localhost:8080/ 2>&1 | grep -i "x-\|content-security\|strict-transport"
//!
//! # Response will include:
//! # X-Frame-Options: DENY
//! # X-Content-Type-Options: nosniff
//! # X-XSS-Protection: 0
//! # Content-Security-Policy: default-src 'self'; img-src 'self' https://images.example.com; ...
//! # Strict-Transport-Security: max-age=31536000; includeSubDomains
//! ```

use actix_security::http::security::SecurityHeaders;
use actix_web::{dev::Server, get, App, HttpResponse, HttpServer, Responder};
use std::net::TcpListener;

/// The policy of `SecurityHeaders::strict()`, with the images of another
/// origin allowed. A policy replaces the one of the preset whole, so each of
/// its directives is written again.
pub const POLICY: &str = "default-src 'self'; img-src 'self' https://images.example.com; \
     object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// Home page
#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Security Headers Example",
        "note": "Check response headers with: curl -v http://localhost:8080/"
    }))
}

/// API endpoint
#[get("/api/data")]
async fn api_data() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "data": [1, 2, 3, 4, 5],
        "secure": true
    }))
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let server = HttpServer::new(|| {
        App::new()
            // Registered last in an application with several middlewares, so
            // that the responses of the others carry the headers too
            .wrap(
                SecurityHeaders::strict()
                    // Replaces the whole policy of the preset
                    .content_security_policy(POLICY)
                    // The same for the permissions
                    .permissions_policy("geolocation=(), camera=(), microphone=(), payment=()"),
            )
            .service(index)
            .service(api_data)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?)?;

    println!("=== Security Headers Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Security headers applied:");
    println!("  X-Frame-Options: DENY");
    println!("  X-Content-Type-Options: nosniff");
    println!("  X-XSS-Protection: 0");
    println!("  Content-Security-Policy: {POLICY}");
    println!("  Strict-Transport-Security: max-age=31536000; includeSubDomains");
    println!("  Referrer-Policy: no-referrer");
    println!("  Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()");
    println!("  Cache-Control: no-cache, no-store, must-revalidate");
    println!();
    println!("Try:");
    println!("  curl -v http://localhost:8080/ 2>&1 | grep -E '^< '");
    println!();

    server.await
}
