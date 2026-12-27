# Authorization

Authorization determines **what** an authenticated user can do. Actix Security provides two complementary approaches:

1. **URL-Based Authorization** - Configure access rules for URL patterns
2. **Method Security** - Protect individual handlers with attribute macros

## Core Concepts

### The Authorizer Trait

```rust
pub trait Authorizer<B> {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>>;
}
```

The authorizer answers the request: it calls `next` to let it through, or returns the refusal (403, 401 with a challenge, redirect to the login page). `RequestMatcherAuthorizer` is the implementation for URL rules; see [Custom Authorizers](./custom.md) to write another.

### Roles vs Authorities

Both are permission types, but serve different purposes:

| Concept | Purpose | Example |
|---------|---------|---------|
| **Roles** | Coarse-grained access | `ADMIN`, `USER`, `GUEST` |
| **Authorities** | Fine-grained permissions | `users:read`, `posts:write` |

See [Roles vs Authorities](./roles-authorities.md) for detailed guidance.

## URL-Based Authorization

Configure access rules by URL pattern:

```rust
use actix_security::http::security::{AuthorizationManager, Access};

let authorizer = AuthorizationManager::request_matcher()
    .login_url("/login")
    .http_basic()
    // Admin section
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    // API requires authentication
    .add_matcher("/api/.*", Access::new().authenticated())
    // User section
    .add_matcher("/user/.*", Access::new().roles(vec!["USER", "ADMIN"]))
    // No rule for the other paths: any authenticated user gets through
```

The rules decide what an authenticated user may reach. An anonymous request never gets that far: whatever the path, `RequestMatcherAuthorizer` answers it `401` with a challenge, or redirects it to the login URL. Only the login URL itself is let through. See [Public routes](./url-based.md#public-routes).

`SecurityTransform` needs an authorizer: without one the application panics when it starts. An application that has no URL rules and protects each handler says so with `method_security_only()`, see [Without URL Rules](./method-security.md#without-url-rules).

## Method Security

Protect individual handlers with macros:

```rust
use actix_security::{secured, pre_authorize};

// Simple role check
#[secured("ADMIN")]
#[get("/admin/users")]
async fn list_users(user: AuthenticatedUser) -> impl Responder { /* ... */ }

// Expression-based
#[pre_authorize("hasRole('USER') AND hasAuthority('posts:write')")]
#[post("/posts")]
async fn create_post(user: AuthenticatedUser) -> impl Responder { /* ... */ }
```

## Authorization Flow

With `RequestMatcherAuthorizer`:

```
Request → Authenticator → Authorizer
                              ↓
                    ┌─────────────────────┐
                    │    Authenticated?   │
                    └─────────┬───────────┘
                              │
           ┌──────────────────┴──────────────────┐
           ↓                                     ↓
         [No]                                  [Yes]
           ↓                                     ↓
  401 with a challenge,                ┌───────────────────┐
  or redirect to the login URL         │ URL Pattern Match?│
  (the login URL itself passes)        └─────────┬─────────┘
                                                 │
                                    ┌────────────┴────────────┐
                                    ↓                         ↓
                               [Matched]                 [No Match]
                                    ↓                         ↓
                            Check roles/auth             Continue to
                                    ↓                      handler
                             ┌──────┴──────┐
                             ↓             ↓
                         [Granted]    [Denied]
                             ↓             ↓
                         Handler      403 Forbidden
                             ↓
                      Method security
                      (if applicable)
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `authorizeHttpRequests()` | `RequestMatcherAuthorizer` |
| `hasRole("ADMIN")` | `.roles(vec!["ADMIN"])` |
| `hasAuthority("read")` | `.authorities(vec!["read"])` |
| `authenticated()` | `.authenticated()` |
| `AuthorizationManagers.anyOf(...)` | `Access::any_of(vec![...])` |
| `permitAll()` | No equivalent in the rules: register the route outside the scope that `SecurityTransform` wraps (see [Public routes](./url-based.md#public-routes)) |
| `denyAll()` | `Access::new().deny_all()` |
| `anyRequest().permitAll()`, with `@EnableMethodSecurity` | `SecurityTransform::method_security_only()` |
| `@PreAuthorize` | `#[pre_authorize]` |
| `@Secured` | `#[secured]` |

## Sections

- [URL-Based Authorization](./url-based.md) - Configure access by URL pattern
- [Method Security](./method-security.md) - Protect handlers with macros
- [Roles vs Authorities](./roles-authorities.md) - When to use each
- [Custom Authorizers](./custom.md) - Build your own
