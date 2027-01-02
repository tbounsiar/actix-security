# Quick Start

Get up and running with Actix Security in 5 minutes.

## Prerequisites

- Rust 1.89 or later
- Cargo

## Step 1: Add Dependencies

Add the following to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["argon2", "http-basic"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Step 2: Create a Simple Secured Application

```rust
use actix_web::{get, App, HttpServer, HttpResponse, Responder};
use actix_security::secured;
use actix_security::http::security::{
    AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, MemoryAuthenticator, PasswordEncoder,
    RequestMatcherAuthorizer, User,
};
use actix_security::http::security::middleware::SecurityTransform;

// Any authenticated user
#[get("/")]
async fn index(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username()))
}

// Secured endpoint - requires USER role
#[secured("USER")]
#[get("/profile")]
async fn profile(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Hello, {}!", user.get_username()))
}

// Admin-only endpoint
#[secured("ADMIN")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Admin Panel - Welcome {}!", user.get_username()))
}

// `config_authenticator` and `config_authorizer` take a plain function,
// called once per worker thread
fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();
    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("user", encoder.encode("password"))
                .roles(&["USER".into()])
        )
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()])
        )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    println!("Starting server at http://127.0.0.1:8080");
    println!("Try: curl -u user:password http://127.0.0.1:8080/profile");
    println!("Try: curl -u admin:admin http://127.0.0.1:8080/admin");

    HttpServer::new(|| {
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer)
            )
            .service(index)
            .service(profile)
            .service(admin)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

With this authorizer, every route behind `SecurityTransform` requires an authenticated user: a request without credentials is answered `401` before it reaches a handler. The one exception is the login URL of the authorizer, `/login` by default. To keep a route public, see [Public routes](../authorization/url-based.md#public-routes).

`config_authorizer` is not optional: without it the application panics when it starts. To protect handlers with macros only, see [Without URL Rules](../authorization/method-security.md#without-url-rules).

## Step 3: Test Your Application

```bash
# Run the server
cargo run

# Without credentials
curl -i http://127.0.0.1:8080/
# Output: 401 Unauthorized, WWW-Authenticate: Basic

# Test with user credentials
curl -u user:password http://127.0.0.1:8080/profile
# Output: Hello, user!

# Test admin endpoint with user (should fail)
curl -u user:password http://127.0.0.1:8080/admin
# Output: 403 Forbidden

# Test admin endpoint with admin
curl -u admin:admin http://127.0.0.1:8080/admin
# Output: Admin Panel - Welcome admin!
```

## What's Next?

- Learn about [Installation](./installation.md) options
- Build [Your First Secured App](./first-app.md) step by step
- Explore [Authentication](../authentication/index.md) options
- Understand [Authorization](../authorization/index.md) patterns
- Master [Security Macros](../macros/index.md)
