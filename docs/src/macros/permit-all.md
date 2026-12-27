# @permit_all

Marks a handler as public. The macro checks nothing and changes nothing: it documents the intent, next to the other security annotations. Whether an anonymous request reaches the handler is decided by the middleware in front of it, see [Making the Route Public](#making-the-route-public).

## Syntax

```rust
#[permit_all]
```

## Usage

```rust
use actix_web::{get, HttpResponse, Responder};
use actix_security::permit_all;

#[permit_all]
#[get("/health")]
async fn health_check() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

#[permit_all]
#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().body("Welcome!")
}
```

## No AuthenticatedUser Required

Unlike other security macros, `#[permit_all]` handlers don't need an `AuthenticatedUser` parameter since no authentication is required:

```rust
// ✓ Correct - no AuthenticatedUser needed
#[permit_all]
#[get("/public")]
async fn public_endpoint() -> impl Responder {
    HttpResponse::Ok().body("Public content")
}

// ✓ Also valid - AuthenticatedUser is optional
#[permit_all]
#[get("/info")]
async fn info(user: Option<AuthenticatedUser>) -> impl Responder {
    match user {
        Some(u) => HttpResponse::Ok().body(format!("Hello, {}!", u.get_username())),
        None => HttpResponse::Ok().body("Hello, guest!"),
    }
}
```

The handler sees both cases only behind a `SecurityTransform` that lets anonymous requests through: one built with [`method_security_only()`](../authorization/method-security.md#without-url-rules), or with a [custom authorizer](../authorization/custom.md) that does. Behind `RequestMatcherAuthorizer` an anonymous request does not reach it, and outside the middleware the user is always `None` (see [Making the Route Public](#making-the-route-public)).

## Common Use Cases

### Health Checks

```rust
#[permit_all]
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

#[permit_all]
#[get("/ready")]
async fn readiness() -> impl Responder {
    // Check database, etc.
    HttpResponse::Ok().body("Ready")
}
```

### Public API Endpoints

```rust
#[permit_all]
#[get("/api/public/version")]
async fn api_version() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "version": "1.0.0"
    }))
}
```

### Landing Pages

```rust
#[permit_all]
#[get("/")]
async fn home() -> impl Responder {
    HttpResponse::Ok().body("Welcome to our app!")
}

#[permit_all]
#[get("/about")]
async fn about() -> impl Responder {
    HttpResponse::Ok().body("About us")
}
```

### Login/Registration

```rust
#[permit_all]
#[get("/login")]
async fn login_page() -> impl Responder {
    HttpResponse::Ok().body("Login form")
}

#[permit_all]
#[post("/login")]
async fn do_login(form: web::Form<LoginForm>) -> impl Responder {
    // Process login
    HttpResponse::Ok().body("Logged in")
}

#[permit_all]
#[post("/register")]
async fn register(form: web::Form<RegisterForm>) -> impl Responder {
    // Process registration
    HttpResponse::Created().body("Registered")
}
```

## Making the Route Public

Behind `SecurityTransform`, `RequestMatcherAuthorizer` answers every anonymous request with `401` or a redirect to the login URL, whatever the path and whatever the handler is annotated with. Only the login URL itself is let through. A missing URL rule does not make a path public: it lets any authenticated user through.

A public route is registered outside the scope that the middleware wraps, and before it:

```rust
#[permit_all]
#[get("/api/public/info")]
async fn public_info() -> impl Responder {
    HttpResponse::Ok().body("Public info")
}

App::new()
    // Not behind the security middleware
    .service(public_info)
    .service(
        web::scope("")
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer),
            )
            .service(private_info),
    )
```

A handler registered there never sees a user: the `AuthenticatedUser` extractor answers `401`, and `Option<AuthenticatedUser>` is always `None`.

## How It Works

The macro simply passes through your function unchanged:

```rust
// Input
#[permit_all]
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

// Output (unchanged)
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}
```

The macro serves as documentation and ensures consistency with other security annotations.

## Spring Security / Java EE Comparison

**Spring Security / Java EE:**
```java
@PermitAll
@GetMapping("/public")
public String publicEndpoint() {
    return "public";
}
```

**Actix Security:**
```rust
#[permit_all]
#[get("/public")]
async fn public_endpoint() -> impl Responder {
    HttpResponse::Ok().body("public")
}
```

## When to Use

Use `#[permit_all]` for:
- Health check endpoints
- Public API endpoints
- Login/registration pages
- Landing pages
- Any endpoint that should be accessible without authentication

In each case the route also has to be registered outside the secured scope. The login URL of `RequestMatcherAuthorizer` is the exception: anonymous requests reach it inside the scope. For many public endpoints under a common prefix, register a scope of their own before the secured one.
