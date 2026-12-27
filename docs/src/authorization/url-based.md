# URL-Based Authorization

Configure access rules for URL patterns using `RequestMatcherAuthorizer`.

## Basic Usage

```rust
use actix_security::http::security::{AuthorizationManager, Access};

let authorizer = AuthorizationManager::request_matcher()
    .login_url("/login")
    .http_basic()
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    .add_matcher("/api/.*", Access::new().authenticated())
    .add_matcher("/user/.*", Access::new().roles(vec!["USER", "ADMIN"]));
```

## URL Patterns

Patterns use **regex** syntax:

| Pattern | Matches |
|---------|---------|
| `/admin/.*` | `/admin/`, `/admin/users`, `/admin/settings/security` |
| `/api/v[0-9]+/.*` | `/api/v1/users`, `/api/v2/posts` |
| `/user/[^/]+/profile` | `/user/john/profile`, `/user/123/profile` |
| `.*\\.json` | Any URL ending in `.json` |

### Coming From Ant Patterns

`add_matcher` does not take the Ant-style patterns of Spring Security. `/admin/**` happens to be a valid regular expression, one that matches `/admin` and `/admin/` and nothing below. Accepted, the rule would protect no handler, so `add_matcher` panics on `**` and on a `*` that follows a `/`. Write the regular expression:

| Ant pattern | `add_matcher` pattern |
|-------------|-----------------------|
| `/admin/**` | `/admin(/.*)?` |
| `/api/*` | `/api/[^/]+` |
| `/users/*/profile` | `/users/[^/]+/profile` |
| `/users/{id}` | `/users/[^/]+` |
| `/*.css` | `/[^/]*\\.css` |
| `/**` | no pattern: `.any_request(..)`, see [Unmatched Paths](#unmatched-paths) |

[Channel security](../features/channel-security.md) and the paths excluded from [rate limiting](../features/rate-limiting.md) do take Ant patterns.

## Access Rules

### Role-Based Access

```rust
// Single role
Access::new().roles(vec!["ADMIN"])

// Multiple roles (OR logic - any role grants access)
Access::new().roles(vec!["ADMIN", "MANAGER", "SUPERVISOR"])
```

### Authority-Based Access

```rust
// Single authority
Access::new().authorities(vec!["users:read"])

// Multiple authorities (OR logic)
Access::new().authorities(vec!["users:read", "users:write"])
```

### Combined Rules

Everything set on one `Access` has to hold: one of the listed roles **and**
one of the listed authorities.

```rust
// Require the USER role AND the premium:access authority
Access::new()
    .roles(vec!["USER"])
    .authorities(vec!["premium:access"])
```

For a rule that accepts one requirement **or** another, list the alternatives
with `Access::any_of`:

```rust
// Require the ADMIN role OR the users:write authority
Access::any_of(vec![
    Access::new().roles(vec!["ADMIN"]),
    Access::new().authorities(vec!["users:write"]),
])
```

An empty list grants nothing. Roles or authorities chained after `any_of`
apply on top of the alternatives.

### Authentication Only

```rust
// Any authenticated user
Access::new().authenticated()
```

`authenticated()` never widens a rule: `Access::new().roles(vec!["ADMIN"]).authenticated()`
still requires the ADMIN role.

### Deny All

```rust
// Block all access (useful for deprecated endpoints)
Access::new().deny_all()
```

`deny_all()` is final. Roles, authorities or alternatives set before or after
it on the same rule do not reopen it. A rule with nothing set
(`Access::new()`) denies everyone as well.

## Pattern Semantics

Each pattern is a regular expression matched against the **whole** request
path, after percent-decoding. The library anchors it as `^(?:pattern)$`, so:

- `/admin/.*` matches `/admin/users` but not `/admin` or `/public/admin`;
- `/%61dmin/users` is decoded to `/admin/users` before matching, exactly as
  the router decodes it, so encoding a path cannot escape a rule;
- an invalid pattern panics when the authorizer is built, never silently
  disappears. So does a pattern with an Ant-style wildcard
  ([Coming From Ant Patterns](#coming-from-ant-patterns));
- a pattern names the decoded character, `/my docs/.*` and not
  `/my%20docs/.*`. A percent-encoded character in a pattern panics too: the
  rule would miss the requests it was written for.

Paths that the router and the rules could read differently are rejected with
`400 Bad Request` before authentication: encoded slashes (`%2F`), encoded dots
(`%2E`), encoded percent signs (`%25`), null bytes, backslashes, `//`, `/./`
and `/../`. This mirrors Spring Security's `StrictHttpFirewall`.

## Pattern Order

Patterns are matched in the order they're added. First match wins, so add the
most specific patterns first.

```rust
AuthorizationManager::request_matcher()
    .add_matcher("/admin/public/.*", Access::new().authenticated())  // First
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))    // Second
```

With this configuration:
- `/admin/public/info` → Any authenticated user
- `/admin/users` → Only ADMIN role

## Unmatched Paths

Unauthenticated requests are always challenged (401 or a redirect to the
login page), whatever the path, except on the login URL itself, which is let
through. Authenticated users reach paths that match no
pattern, which lets method-level macros such as `#[secured]` protect them.
To require something for every other path, add a catch-all rule:

```rust
AuthorizationManager::request_matcher()
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    // Everything else: any authenticated user (Spring: anyRequest().authenticated())
    .any_request(Access::new().authenticated())
```

Use `Access::new().deny_all()` as the catch-all to deny everything that is not
explicitly allowed.

A request also has to satisfy the pattern that matches its path with the
trailing slash added or removed, because `NormalizePath` can route both
spellings to the same handler: a rule for `/api/admin` protects `/api/admin/`
too. A pattern without a wildcard still covers one spelling only. With
`add_matcher("/health", ..)` and a catch-all, `/health/` matches no pattern, so
it gets the catch-all as well as the rule of `/health`. Write `/health/?` to
allow both spellings.

The same goes for a plus sign sent as `%2B`. The router keeps `%2B` in the path
it matches, while the `web::Path` extractor decodes it, so a handler gets the
same name for `/files/a+b` and `/files/a%2Bb`. A request sent with `%2B` has to
satisfy the rule for the path as sent and the pattern that matches it with `+`.
Write `\+` in the pattern: `/files/a\+b` protects both spellings. `add_matcher`
panics on a pattern that contains `%2B` itself, which would not cover a request
sent with `+`.

## Unauthenticated Requests

By default an unauthenticated request is redirected to the login URL.
`http_basic()` answers `401` with `WWW-Authenticate: Basic` instead, and
`bearer_challenge()` answers `401` with `WWW-Authenticate: Bearer`, which is
what an API protected by bearer tokens should return (see
[OAuth2 Resource Server](../features/resource-server.md)). With both, the
response carries both challenges.

## Public Routes

No rule lets an anonymous request through: `RequestMatcherAuthorizer` has no
equivalent of Spring's `permitAll()`. The only path it leaves open is its
login URL (`/login` unless `login_url` names another), so that the login
page and the handler of its form can sit behind the middleware. Any other
route that everyone may reach is registered outside the scope that
`SecurityTransform` wraps:

```rust
App::new()
    // Public: not behind the security middleware
    .service(health)
    .service(
        web::scope("")
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer),
            )
            .service(admin_dashboard)
            .service(user_profile),
    )
```

Register the public routes first: the empty scope takes every path, and a
route registered after it is never reached. A handler outside the scope never
sees a user: the `AuthenticatedUser` extractor answers `401` there.

## Complete Example

```rust
use actix_web::{get, web, App, HttpServer, HttpResponse, Responder};
use actix_security::http::security::{
    Access, AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, MemoryAuthenticator, PasswordEncoder,
    RequestMatcherAuthorizer, User,
};
use actix_security::http::security::middleware::SecurityTransform;

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

#[get("/")]
async fn index(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Home: {}", user.get_username()))
}

#[get("/admin/dashboard")]
async fn admin_dashboard(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Admin: {}", user.get_username()))
}

#[get("/api/users")]
async fn api_users(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(vec!["user1", "user2"])
}

#[get("/user/profile")]
async fn user_profile(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Profile: {}", user.get_username()))
}

fn create_authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .login_url("/login")
        .http_basic()
        // No rule for `/`: any authenticated user
        // Admin section
        .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
        // API requires authentication + specific authority
        .add_matcher("/api/.*", Access::new().authorities(vec!["api:access"]))
        // User section
        .add_matcher("/user/.*", Access::new().roles(vec!["USER", "ADMIN"]))
}

// A plain function: `config_authenticator` does not take a closure that
// captures its environment
fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();
    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into()])
                .authorities(&["api:access".into()])
        )
        .with_user(
            User::with_encoded_password("user", encoder.encode("user"))
                .roles(&["USER".into()])
        )
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            // Public: registered before the scope that the middleware wraps
            .service(health)
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(create_authorizer)
                    )
                    .service(index)
                    .service(admin_dashboard)
                    .service(api_users)
                    .service(user_profile)
            )
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Testing URL Authorization

```bash
# Public - registered outside the secured scope
curl http://127.0.0.1:8080/health
# Output: OK

# No rule for / - any authenticated user
curl -i http://127.0.0.1:8080/
# Output: 401 Unauthorized, WWW-Authenticate: Basic

curl -u user:user http://127.0.0.1:8080/
# Output: Home: user

# Admin section - requires ADMIN role
curl -u admin:admin http://127.0.0.1:8080/admin/dashboard
# Output: Admin: admin

curl -u user:user http://127.0.0.1:8080/admin/dashboard
# Output: 403 Forbidden

# API - requires api:access authority
curl -u admin:admin http://127.0.0.1:8080/api/users
# Output: ["user1","user2"]

curl -u user:user http://127.0.0.1:8080/api/users
# Output: 403 Forbidden (user doesn't have api:access)

# User section - requires USER or ADMIN role
curl -u user:user http://127.0.0.1:8080/user/profile
# Output: Profile: user
```

## Spring Security Comparison

**Spring Security:**
```java
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .requestMatchers("/api/**").hasAuthority("api:access")
    .requestMatchers("/user/**").hasAnyRole("USER", "ADMIN")
    .anyRequest().authenticated()
);
```

**Actix Security:**
```rust
AuthorizationManager::request_matcher()
    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    .add_matcher("/api/.*", Access::new().authorities(vec!["api:access"]))
    .add_matcher("/user/.*", Access::new().roles(vec!["USER", "ADMIN"]))
    // No rule for the other paths: any authenticated user
```

## Best Practices

1. **Order patterns from specific to general**
2. **Use method security for complex rules** - URL patterns are best for simple role checks
3. **Don't over-complicate patterns** - Keep regex simple and readable
4. **Document your security rules** - Complex patterns can be hard to maintain
5. **Test the refusals** - For each rule, send a request that must be refused. A pattern that matches no route fails no other test.
