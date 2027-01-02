# Actix Security

[![Crates.io](https://img.shields.io/crates/v/actix-security)](https://crates.io/crates/actix-security)
[![Documentation](https://docs.rs/actix-security/badge.svg)](https://docs.rs/actix-security)
[![User Guide](https://img.shields.io/badge/docs-User%20Guide-blue)](https://tbounsiar.github.io/actix-security/)
[![License: MIT/Apache-2.0](https://img.shields.io/badge/License-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)

**Spring Security-inspired authentication and authorization for Actix Web.**

Actix Security follows the model of Spring Security: an authenticator identifies the user, an authorizer decides on the request, and attribute macros put access rules on handlers.

## Project status

The crate is before 1.0.0. A minor release can change the API; the [changelog](./CHANGELOG.md) lists every breaking change. Only the latest minor release gets security fixes.

It has not had an external security audit. Two internal reviews led to the fixes of 0.3.0 and of 0.6.0 to 0.7.1, and the [security advisories](https://github.com/tbounsiar/actix-security/security/advisories) are public. Use the latest release: the advisories concern every version before 0.7.1, and versions before 0.3.0 have authentication and access control bypasses. The [security policy](./SECURITY.md) says how to report a problem.

What 1.0.0 requires is in the [roadmap](./docs/ROADMAP.md).

## Features

### Core Security
- **Declarative Security** - Attribute macros like `#[secured]`, `#[pre_authorize]`, `#[post_authorize]`, `#[permit_all]`
- **Expression Language** - Write rules like `hasRole('ADMIN') OR hasAuthority('users:write')`
- **Compile-Time Validation** - Security expressions are validated at build time
- **Pluggable Architecture** - Easy to extend with custom authenticators and authorizers

### Authentication Methods
- **HTTP Basic** - Standard HTTP Basic authentication (RFC 7617)
- **JWT** - Stateless token-based authentication with RSA support and refresh tokens
- **Session** - Server-side session management with session fixation protection
- **Form Login** - Spring-like form-based authentication with redirect support
- **Remember-Me** - Persistent login functionality
- **OAuth2 / OIDC** - Social login (Google, GitHub, etc.) and enterprise SSO
- **OAuth2 Resource Server** - Bearer JWT validation against the provider's JWK Set, with key rotation, or opaque token introspection (RFC 7662)
- **LDAP** - LDAP/Active Directory authentication
- **SAML 2.0** - Enterprise Single Sign-On with support for Okta, Azure AD, ADFS

### Security Features
- **CSRF Protection** - Token-based CSRF protection middleware
- **Rate Limiting** - Brute-force protection with configurable algorithms (Fixed Window, Sliding Window, Token Bucket)
- **Error Pages** - HTML pages for a browser that gets a 403, 429 or 503, in the style of the default login page
- **Account Locking** - Account lockout after failed login attempts with progressive delays, applied by the password authenticators or called from a login handler
- **Audit Logging** - Security event logging with JSON support
- **Metrics** - Counters of logins, refusals and locks, for Prometheus or another exporter of the `metrics` facade
- **Security Headers** - Built-in middleware for CSP, HSTS, X-Frame-Options, etc.
- **Channel Security** - HTTPS enforcement and redirect

### Password Encoding
- **Argon2** - Recommended password hashing algorithm
- **BCrypt** - Compatible with existing BCrypt hashes
- **PBKDF2** - PBKDF2-HMAC-SHA256, the function of NIST SP 800-132 (the implementation is not a FIPS 140 validated module)
- **scrypt** - Memory-hard alternative to Argon2
- **Delegating Encoder** - Automatic encoder detection from hash prefix

### Utilities
- **AntMatcher** - Ant-style path patterns (`/api/**`, `/users/*/profile`), used by channel security and rate-limit exclusions
- **UserDetailsService** - Async trait for loading users from any source
- **Security Context** - Access current user from anywhere

## Quick Start

Add dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["argon2", "http-basic"] }
```

Create a secured application:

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

## Security Macros

| Macro | Spring Equivalent | Description |
|-------|------------------|-------------|
| `#[secured("ADMIN")]` | `@Secured("ROLE_ADMIN")` | Role-based access |
| `#[pre_authorize("...")]` | `@PreAuthorize("...")` | Expression-based access |
| `#[permit_all]` | `@PermitAll` | Marks a public handler (checks nothing) |
| `#[deny_all]` | `@DenyAll` | Deny all access |
| `#[roles_allowed("ADMIN")]` | `@RolesAllowed("ADMIN")` | Java EE style |

## Expression Language

```rust
// Role checks
#[pre_authorize("hasRole('ADMIN')")]
#[pre_authorize("hasAnyRole('ADMIN', 'MANAGER')")]

// Authority checks
#[pre_authorize("hasAuthority('users:write')")]
#[pre_authorize("hasAnyAuthority('read', 'write')")]

// Logical operators
#[pre_authorize("hasRole('ADMIN') OR hasAuthority('users:manage')")]
#[pre_authorize("hasRole('USER') AND hasAuthority('premium')")]
#[pre_authorize("NOT hasRole('GUEST')")]

// Complex expressions
#[pre_authorize("hasRole('ADMIN') OR (hasRole('USER') AND hasAuthority('posts:write'))")]
```

## URL-Based Authorization

```rust
use actix_security::http::security::{AuthorizationManager, Access};

// Patterns are regular expressions matched against the whole path.
// Ant-style patterns such as "/admin/**" are refused.
AuthorizationManager::request_matcher()
    .login_url("/login")
    .http_basic()
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    .add_matcher("/api/.*", Access::new().authenticated())
    .add_matcher("/user/.*", Access::new().roles(vec!["USER", "ADMIN"]))
```

## Rate Limiting

```rust
use actix_security::http::security::{RateLimiter, RateLimitConfig};
use std::time::Duration;

let rate_limiter = RateLimiter::new(
    RateLimitConfig::new()
        .requests_per_minute(60)
        .burst_size(10)
        .exclude_paths(vec!["/health", "/metrics"])
);

App::new()
    .wrap(rate_limiter)
```

## Account Locking

```rust
use std::sync::LazyLock;
use std::time::Duration;

use actix_security::http::security::{
    AccountLockManager, AuthenticationManager, LockConfig, MemoryAuthenticator,
};

// One table of failed attempts for the process
static LOCKS: LazyLock<AccountLockManager> = LazyLock::new(|| {
    AccountLockManager::new(
        LockConfig::new()
            .max_attempts(5)
            .lockout_duration(Duration::from_secs(15 * 60)),
    )
});

fn authenticator() -> MemoryAuthenticator {
    AuthenticationManager::in_memory_authentication()
        // Asked before each password check, and told how it ended
        .login_attempt_guard(LOCKS.clone())
    // .with_user(...)
}
```

Locking is off until an authenticator is given the manager. A login handler that checks passwords itself calls it around the check: see [Account Locking](./docs/src/features/account-locking.md).

## Audit Logging

```rust
use actix_security::http::security::{AuditLogger, SecurityEvent, SecurityEventType, StdoutHandler};

let logger = AuditLogger::new()
    .add_handler(StdoutHandler::new());

// Log security events
logger.log_login_success(&username, &ip);
logger.log_login_failure(&username, &ip, "Invalid password");
logger.log(SecurityEvent::new(SecurityEventType::AccountLocked)
    .username(&username)
    .ip_address(&ip));
```

## Security Headers

```rust
use actix_security::http::security::SecurityHeaders;

App::new()
    .wrap(SecurityHeaders::default())  // No HSTS, no Content-Security-Policy
    // or
    .wrap(SecurityHeaders::strict())   // Both, for pages served from one origin
```

## Documentation

- **[User Guide](https://tbounsiar.github.io/actix-security/)** - Comprehensive documentation
- **[API Docs](https://docs.rs/actix-security)** - Detailed API reference
- **[Examples](./examples/)** - Working examples

### Documentation Chapters

- [Getting Started](./docs/src/getting-started/)
- [Authentication](./docs/src/authentication/)
- [Authorization](./docs/src/authorization/)
- [Security Macros](./docs/src/macros/)
- [Expression Language](./docs/src/expressions/)
- [Security Headers](./docs/src/features/security-headers.md)
- [Advanced Topics](./docs/src/advanced/)

## Examples

All examples are in the [`examples/`](./examples/) directory with individual README files.

```bash
# Run any example
cargo run -p actix-security-examples --bin <example_name>
```

| Example | Description | Features |
|---------|-------------|----------|
| [`basic_auth`](./examples/src/basic_auth/) | HTTP Basic authentication | `http-basic`, `argon2` |
| [`jwt_auth`](./examples/src/jwt_auth/) | JWT token authentication | `jwt` |
| [`session_auth`](./examples/src/session_auth/) | Session-based authentication | `session` |
| [`form_login`](./examples/src/form_login/) | Form-based login with CSRF, default login and error pages | `form-login`, `csrf`, `error-pages` |
| [`security_headers`](./examples/src/security_headers/) | Security HTTP headers | (core) |
| [`oidc_keycloak`](./examples/src/oidc_keycloak/) | OAuth2/OIDC with Keycloak | `oauth2` |
| [`resource_server`](./examples/src/resource_server/) | API accepting Keycloak access tokens (JWK Set or introspection) | `resource-server` |
| [`rate_limiting`](./examples/src/rate_limiting/) | Rate limits by client address and by user | `rate-limit`, `http-basic`, `argon2` |
| [`account_locking`](./examples/src/account_locking/) | Account lock after repeated wrong passwords | `account-lock`, `argon2` |
| [`remember_me`](./examples/src/remember_me/) | Remember-me cookie that opens a new session | `remember-me`, `session`, `csrf`, `argon2` |
| [`api_key_auth`](./examples/src/api_key_auth/) | API keys sent in a header | `api-key` |
| [`one_time_token`](./examples/src/one_time_token/) | Login by a link sent to the user, used once | `one-time-token`, `form-login`, `rate-limit`, `error-pages` |
| [`audit_logging`](./examples/src/audit_logging/) | Audit events written to a log of their own | `audit`, `http-basic`, `argon2` |
| [`metrics`](./examples/src/metrics/) | Counters of security events, served to Prometheus on a port of their own | `metrics`, `account-lock`, `http-basic`, `argon2` |
| [`custom_expressions`](./examples/src/custom_expressions/) | `#[pre_authorize]` with your own functions and the parameters of the handler | `macros`, `http-basic`, `argon2` |
| [`ldap_auth`](./examples/src/ldap_auth/) | LDAP authentication, with a mock directory | `ldap`, `test-util` |
| [`oauth2_google`](./examples/src/oauth2_google/) | Login with Google | `oauth2`, `session`, `csrf` |
| [`saml_auth`](./examples/src/saml_auth/) | SAML 2.0 single sign-on | `saml`, `session`, `form-login`, `csrf` |
| [`websocket_auth`](./examples/src/websocket_auth/) | WebSocket handshake with a JWT and an origin check | `websocket`, `jwt`, `argon2` |
| [`security_complete`](./examples/src/security_complete/) | The main protections combined | `form-login`, `csrf`, `rate-limit`, `account-lock`, `audit` |

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `macros` | Yes | Procedural macros (`#[secured]`, `#[pre_authorize]`, etc.) |
| `argon2` | Yes | Argon2 password encoder |
| `http-basic` | Yes | HTTP Basic authentication |
| `bcrypt` | No | BCrypt password encoder |
| `pbkdf2` | No | PBKDF2-HMAC-SHA256 password encoder |
| `scrypt` | No | scrypt password encoder |
| `jwt` | No | JWT authentication (HS256, RS256, ES256) |
| `session` | No | Session-based authentication |
| `form-login` | No | Form-based login |
| `csrf` | No | CSRF protection middleware |
| `remember-me` | No | Remember-me authentication |
| `one-time-token` | No | One-time token login: a link sent to the user |
| `oauth2` | No | OAuth2/OIDC authentication |
| `resource-server` | No | Bearer JWT validation against a JWK Set, opaque token introspection (OAuth2 resource server) |
| `user-details` | No | Async UserDetailsService trait |
| `rate-limit` | No | Rate limiting middleware |
| `error-pages` | No | HTML pages for the 403, 429 and 503 answers |
| `audit` | No | Security event logging |
| `account-lock` | No | Account locking after failed attempts |
| `metrics` | No | Counters of security events, through the `metrics` facade |
| `ldap` | No | LDAP/Active Directory authentication |
| `saml` | No | SAML 2.0 Single Sign-On |
| `full` | No | All of the above |
| `test-util` | No | `MockLdapClient`, for tests; not part of `full` |

## Crate Structure

| Crate | Description |
|-------|-------------|
| `actix-security` | Unified crate (recommended) - includes core + macros |
| `actix-security-core` | Core library with middleware, auth, and authorization |
| `actix-security-codegen` | Procedural macros for declarative security |

## Compatibility

| Actix Security | Actix Web | Rust |
|----------------|-----------|------|
| 0.6.1 to 0.10.x | 4.15+ | 1.89+ |
| 0.3.x to 0.6.0 | 4.x | 1.89+ |
| 0.2.3 | 4.x | 1.85+ |
| 0.2.0 to 0.2.2 | 4.x | 1.78+ |

## Spring Security Comparison

Coming from Spring Security? See our [Migration Guide](./docs/src/reference/migration.md) and [Comparison Table](./docs/src/reference/spring-comparison.md).

### Feature Parity

"Supported" means the feature works for the common cases; it does not mean every Spring option exists. Gaps are listed in the [roadmap](./docs/ROADMAP.md).

| Spring Security | Actix Security | Status |
|-----------------|----------------|--------|
| `@Secured` | `#[secured]` | Supported |
| `@RolesAllowed` | `#[roles_allowed]` | Supported |
| `@PreAuthorize` | `#[pre_authorize]` | Partial: role, authority, authentication, `hasPermission` and `hasIpAddress` functions, `authentication.name` comparisons, `AND`/`OR`/`NOT`, custom functions; no full SpEL |
| `@PostAuthorize` | `#[post_authorize]` | Partial: `returnObject` fields compared with `==` / `!=`; no `#param` |
| `@PreFilter`, `@PostFilter` | - | Not supported |
| `@PermitAll` / `@DenyAll` | `#[permit_all]` / `#[deny_all]` | Supported |
| `RoleHierarchy` | `RoleHierarchy` | Supported, no `ROLE_` prefix handling |
| URL security (`requestMatchers`) | `RequestMatcherAuthorizer` | Supported, with regex patterns instead of Ant patterns |
| HTTP Basic | `http-basic` feature | Supported |
| Form Login | `form-login` feature | Supported |
| Default login page | `LoginPage` (`form-login` feature) | Supported |
| Error pages (`accessDeniedPage`) | `ErrorPages` (`error-pages` feature) | Supported, for the 403, 429 and 503 answers |
| Session Management | `session` feature | Supported, including `maximumSessions` with a pluggable `SessionRegistry` |
| Remember-Me | `remember-me` feature | Supported |
| CSRF Protection | `csrf` feature | Supported |
| JWT (locally configured keys) | `jwt` feature | Supported |
| OAuth2 Login | `oauth2` feature | Supported, runs in handlers rather than the filter chain |
| OAuth2 Resource Server (JWT, JWK Set URI, opaque token introspection) | `resource-server` feature | Partial: no issuer discovery document |
| OAuth2 Client (client credentials) | - | Not supported |
| LDAP Authentication | `ldap` feature | Supported |
| SAML 2.0 | `saml` feature | Partial: no single logout handling, encrypted assertions rejected |
| Password Encoding | `argon2`, `bcrypt`, `pbkdf2`, `scrypt` features | Supported; PBKDF2 and scrypt hashes use the PHC format, not Spring's |
| One-time token login | `one-time-token` feature | Supported, runs in handlers rather than the filter chain |
| Passkeys, MFA | - | Not supported |
| Security Headers | `SecurityHeaders` middleware | Supported |

## Contributing

Contributions are welcome through pull requests from a fork. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and the checks to run first, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

This project is dual-licensed under the MIT License and Apache License 2.0. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE) for details.
