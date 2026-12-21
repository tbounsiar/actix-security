# Introduction

**Actix Security** is a comprehensive authentication and authorization framework for [Actix Web](https://actix.rs/), inspired by [Spring Security](https://spring.io/projects/spring-security). It provides a familiar, declarative approach to securing your Rust web applications.

## Why Actix Security?

If you're coming from the Java/Spring ecosystem, you'll feel right at home. Actix Security brings Spring Security's powerful concepts to Rust:

- **Declarative Security** - Use attribute macros like `#[secured]`, `#[pre_authorize]`, and `#[roles_allowed]`
- **Expression Language** - Write security rules like `hasRole('ADMIN') OR hasAuthority('users:write')`
- **Pluggable Architecture** - Easily swap authentication and authorization implementations
- **Zero Runtime Overhead** - Security expressions are compiled at build time

## Features

### Authentication
- In-memory user store for development and testing
- HTTP Basic authentication
- Pluggable password encoders (Argon2, NoOp, Delegating)
- Custom authenticator support via traits

### Authorization
- URL pattern-based authorization (regex support)
- Method-level security with attribute macros
- Role-based access control (RBAC)
- Fine-grained authority/permission checks
- Spring Security Expression Language (SpEL-like)

### Security Macros
| Macro | Spring Equivalent | Description |
|-------|------------------|-------------|
| `#[secured("ADMIN")]` | `@Secured("ROLE_ADMIN")` | Role-based access |
| `#[pre_authorize(...)]` | `@PreAuthorize(...)` | Expression-based access |
| `#[permit_all]` | `@PermitAll` | Marks a public handler (checks nothing) |
| `#[deny_all]` | `@DenyAll` | Deny all access |
| `#[roles_allowed("ADMIN")]` | `@RolesAllowed("ADMIN")` | Java EE style |

### Additional Features
- Security headers middleware (CSP, HSTS, X-Frame-Options, etc.)
- Security context for accessing the current user anywhere
- Extensible expression language

## Quick Example

```rust
use actix_web::{get, post, App, HttpServer, HttpResponse, Responder};
use actix_security::{secured, pre_authorize};
use actix_security::http::security::{
    AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, MemoryAuthenticator, PasswordEncoder,
    RequestMatcherAuthorizer, User,
};
use actix_security::http::security::middleware::SecurityTransform;

#[secured("USER")]
#[get("/posts")]
async fn list_posts(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Posts visible to {}", user.get_username()))
}

#[pre_authorize("hasRole('USER') AND hasAuthority('posts:write')")]
#[post("/posts")]
async fn create_post(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Created().body(format!("Post created by {}", user.get_username()))
}

#[secured("ADMIN")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Welcome, Admin {}!", user.get_username()))
}

fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();
    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        // Reads posts only.
        .with_user(
            User::with_encoded_password("bob", encoder.encode("bob"))
                .roles(&["USER".into()])
        )
        // Reads and writes posts.
        .with_user(
            User::with_encoded_password("alice", encoder.encode("alice"))
                .roles(&["USER".into()])
                .authorities(&["posts:write".into()])
        )
        // Everything, including /admin.
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()])
                .authorities(&["posts:write".into()])
        )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer)
            )
            .service(list_posts)
            .service(create_post)
            .service(admin)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

Three users, three levels of access. Without credentials or with a wrong password, the request gets `401`; with valid credentials but missing rights, `403`:

```bash
curl -i http://127.0.0.1:8080/posts                        # 401
curl -i -u bob:bob http://127.0.0.1:8080/posts             # 200
curl -i -u bob:bob -X POST http://127.0.0.1:8080/posts     # 403: no posts:write
curl -i -u alice:alice -X POST http://127.0.0.1:8080/posts # 201
curl -i -u alice:alice http://127.0.0.1:8080/admin         # 403: not ADMIN
curl -i -u admin:admin http://127.0.0.1:8080/admin         # 200
```

## Getting Help

- [GitHub Issues](https://github.com/tbounsiar/actix-security/issues) - Bug reports and feature requests
- [API Documentation](https://docs.rs/actix-security) - Detailed API reference

## License

This project is dual-licensed under the MIT License and the Apache License 2.0.
