# Session Authentication

Traditional session-based authentication using cookies.

## Overview

Session authentication is ideal for:
- Traditional web applications
- Server-rendered pages
- Applications requiring logout/session invalidation

## Feature Flag

Enable session support in your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.5", features = ["session"] }
actix-session = { version = "0.10", features = ["cookie-session"] }
```

## Quick Start

```rust
use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_session::config::CookieContentSecurity;
use actix_web::cookie::Key;
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::middleware::SecurityTransform;

// Generate a secure key (in production, load from environment)
let secret_key = Key::generate();

// Session middleware
let session_middleware = SessionMiddleware::builder(
    CookieSessionStore::default(),
    secret_key.clone()
)
.cookie_secure(true)  // HTTPS only in production
.cookie_content_security(CookieContentSecurity::Private)
.build();

// Session authenticator
let session_config = SessionConfig::new();
let authenticator = SessionAuthenticator::new(session_config.clone());

App::new()
    .wrap(session_middleware)
    .wrap(
        SecurityTransform::new()
            .config_authenticator(move || authenticator.clone())
            .config_authorizer(|| AuthorizationManager::request_matcher())
    )
    .app_data(web::Data::new(session_config))
```

## Configuration

```rust
use actix_security::http::security::session::{SessionConfig, SessionFixationStrategy};

let config = SessionConfig::new()
    // Custom session key for user data (default: "security_user")
    .user_key("my_user")
    // Custom session key for auth flag (default: "security_authenticated")
    .authenticated_key("my_auth")
    // Session fixation protection applied by `login` (default: MigrateSession)
    .fixation_strategy(SessionFixationStrategy::MigrateSession);
```

### Session fixation

`SessionAuthenticator::login` changes the session id so that an id an attacker planted before login is worthless afterwards:

| Strategy | Effect on login |
|----------|-----------------|
| `MigrateSession` (default) | New session id, existing attributes kept |
| `NewSession` | New session id, all attributes dropped |
| `None` | Nothing; only for tests |

Session timeout is configured on `SessionMiddleware` (`session_lifecycle`), not on `SessionConfig`. A store that keeps the state on the server expires it. `CookieSessionStore` does not: the lifetime is then only the one the browser applies to its cookie, and a copy of the cookie has none. The `maximum_sessions`, `timeout` and `expire_oldest_session` setters still exist but are deprecated and do nothing; use `concurrent_sessions` below for the limit.

### Concurrent session control

`concurrent_sessions` limits how many sessions one user can hold, like Spring's `sessionManagement().maximumSessions(n)`:

```rust
use std::sync::Arc;
use actix_security::http::security::session::{
    ConcurrentSessionControl, InMemorySessionRegistry, SessionConfig,
};

let registry = Arc::new(InMemorySessionRegistry::new());

let config = SessionConfig::new().concurrent_sessions(
    ConcurrentSessionControl::new(registry.clone())
        // Default: 1
        .maximum_sessions(1)
        // false (default): a new login expires the least recently used session.
        // true: the new login fails with SessionError::MaxSessionsExceeded.
        .max_sessions_prevents_login(false),
);
```

Use the same `SessionConfig` (and so the same registry) for the `SessionAuthenticator` and for the handlers that call `login` and `logout`. `SecurityTransform::config_authenticator` takes a plain `fn`, so keep the registry in a static (`once_cell::sync::Lazy` or `std::sync::LazyLock`).

How it works:

- `login` generates a random session identifier (32 bytes from the OS-seeded CSPRNG), registers it under the username and stores it in the session (key `security_session_id`, see `session_id_key`). Counting the user's sessions and registering the new one happen under one lock, so two logins at the same moment cannot both get past a limit of one.
- On each request `SessionAuthenticator` looks the identifier up. A session that was expired, removed or never registered is emptied and the request continues as anonymous: the authorizer answers 401 with a challenge, or redirects to its login URL, as for any unauthenticated request. The browser receives the cookie of a new, empty session, so a login form posted with the old cookie logs in normally.
- The token of `CsrfProtection` is stored in the session and goes with it. A form that still shows the old token gets 403 if the session was emptied before the token was checked; loading the form again gives a valid one.
- `get_session_user` and `is_authenticated` make the same check. A handler that reads the session itself, without `SecurityTransform`, gets no user from a session the registry has ended.
- `logout` removes the identifier from the registry. `clear_session` does not; the entry then stays until it times out.
- `FormLoginHandler` goes through `login`, so a refused login redirects to the failure URL.

Unlike Spring, a session the registry does not know is rejected rather than let through. With `InMemorySessionRegistry` this means a restart logs every user out, and several instances need a shared registry: implement the `SessionRegistry` trait over your store. Its `register_new_session` must check the limit and insert atomically.

`InMemorySessionRegistry` bounds its memory:

| Setting | Default | Effect |
|---------|---------|--------|
| `idle_timeout` | 30 minutes | A session with no request for this long is forgotten (and so logged out). Set it to at least the idle timeout of `SessionMiddleware`. |
| `maximum_entries` | 100,000 | Logins are refused once this many sessions are registered. |

Sessions expired to make room for a new login are removed at once, so repeated logins by one user never hold more than `maximum_sessions` entries.

The registry also serves administration: `get_all_principals`, `get_all_sessions(user, include_expired)` and `expire_session(id)` let you list a user's sessions and end one; its next request is rejected.

With `max_sessions_prevents_login(true)`, a user who closes the browser without logging out cannot log in again until the old session times out in the registry or is expired. A login form submitted twice at once can do the same: the refused request's cookie may reach the browser last and replace the accepted one, leaving the slot taken by a session the browser no longer holds. Disable the submit button after the first click.

`SessionInformation` hides the session identifier from its `Debug` output; do not log `session_id()` yourself, it is a credential.

## Login/Logout

### Login Handler

```rust
use actix_session::Session;
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::User;

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[post("/login")]
async fn login(
    session: Session,
    form: web::Form<LoginForm>,
    config: web::Data<SessionConfig>,
    users: web::Data<MemoryAuthenticator>,
    encoder: web::Data<Argon2PasswordEncoder>,
) -> impl Responder {
    // Find user
    let user = match users.find_user(&form.username) {
        Some(u) => u,
        None => return HttpResponse::Unauthorized().body("Invalid credentials"),
    };

    // Verify password
    if !encoder.matches(&form.password, user.get_password()) {
        return HttpResponse::Unauthorized().body("Invalid credentials");
    }

    // Store user in session
    match SessionAuthenticator::login(&session, &user, &config) {
        Ok(_) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
        Err(e) => HttpResponse::InternalServerError().body(format!("Login failed: {}", e)),
    }
}
```

### Logout Handler

`logout` purges the session: the state is deleted and a removal cookie is sent. Removing only the user keys would leave the session id valid.

```rust
#[post("/logout")]
async fn logout(session: Session, config: web::Data<SessionConfig>) -> impl Responder {
    SessionAuthenticator::logout(&session, &config);
    HttpResponse::Ok().body("Logged out")
}
```

With `CookieSessionStore` the state lives inside the cookie and nothing expires it on the server: a copy of the old cookie keeps authenticating for as long as the cookie key stays the same. A server-side store (Redis) drops the state immediately. [Concurrent session control](#concurrent-session-control) rejects the copy with either store, since `logout` removes the session from the registry.

## Session Utilities

### Check Authentication

```rust
#[get("/status")]
async fn auth_status(session: Session, config: web::Data<SessionConfig>) -> impl Responder {
    if SessionAuthenticator::is_authenticated(&session, &config) {
        let user = SessionAuthenticator::get_session_user(&session, &config);
        HttpResponse::Ok().json(serde_json::json!({
            "authenticated": true,
            "username": user.map(|u| u.get_username().to_string())
        }))
    } else {
        HttpResponse::Ok().json(serde_json::json!({
            "authenticated": false
        }))
    }
}
```

With [concurrent session control](#concurrent-session-control), both calls check the session against the registry and count as a request made with it. Behind `SecurityTransform` that check has already run: take the `AuthenticatedUser` extractor instead.

## Complete Example

```rust
use actix_web::{get, post, web, App, HttpResponse, HttpServer, Responder};
use actix_session::{Session, SessionMiddleware, storage::CookieSessionStore};
use actix_web::cookie::Key;
use actix_security::secured;
use actix_security::http::security::{
    AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, PasswordEncoder, User,
};
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::middleware::SecurityTransform;

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().body("Welcome! Please login at /login")
}

#[get("/login")]
async fn login_page() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/html")
        .body(r#"
            <form method="post" action="/login">
                <input name="username" placeholder="Username">
                <input name="password" type="password" placeholder="Password">
                <button type="submit">Login</button>
            </form>
        "#)
}

#[post("/login")]
async fn do_login(
    session: Session,
    form: web::Form<LoginForm>,
    config: web::Data<SessionConfig>,
) -> impl Responder {
    // In real app, validate against database
    if form.username == "admin" && form.password == "admin" {
        let user = User::new("admin".to_string(), "".to_string())
            .roles(&["ADMIN".into(), "USER".into()]);

        SessionAuthenticator::login(&session, &user, &config).unwrap();
        HttpResponse::Found()
            .insert_header(("Location", "/dashboard"))
            .finish()
    } else {
        HttpResponse::Unauthorized().body("Invalid credentials")
    }
}

#[post("/logout")]
async fn logout(session: Session, config: web::Data<SessionConfig>) -> impl Responder {
    SessionAuthenticator::logout(&session, &config);
    HttpResponse::Found()
        .insert_header(("Location", "/"))
        .finish()
}

#[secured("USER")]
#[get("/dashboard")]
async fn dashboard(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Welcome to dashboard, {}!", user.get_username()))
}

#[secured("ADMIN")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Admin panel for {}", user.get_username()))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let secret_key = Key::generate();
    let session_config = SessionConfig::new();

    HttpServer::new(move || {
        let config = session_config.clone();
        let authenticator = SessionAuthenticator::new(config.clone());

        App::new()
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    .build()
            )
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(move || authenticator.clone())
                    .config_authorizer(|| {
                        AuthorizationManager::request_matcher()
                            .login_url("/login")
                    })
            )
            .app_data(web::Data::new(config))
            .service(index)
            .service(login_page)
            .service(do_login)
            .service(logout)
            .service(dashboard)
            .service(admin)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Session Storage Options

### Cookie Session (Default)

```rust
use actix_session::storage::CookieSessionStore;

SessionMiddleware::new(CookieSessionStore::default(), secret_key)
```

### Redis Session

```toml
[dependencies]
actix-session = { version = "0.10", features = ["redis-session"] }
```

```rust
use actix_session::storage::RedisSessionStore;

let redis_store = RedisSessionStore::new("redis://127.0.0.1:6379").await?;
SessionMiddleware::new(redis_store, secret_key)
```

## Security Best Practices

1. **Use secure cookies** - Set `cookie_secure(true)` in production
2. **Use HTTP-only cookies** - Prevents JavaScript access
3. **Set appropriate expiration** - Balance security and UX
4. **Regenerate session on login** - `login` does it with `MigrateSession` or `NewSession`
5. **Use HTTPS** - Always use HTTPS in production
6. **Implement CSRF protection** - For form submissions, see [CSRF Protection](../features/csrf-protection.md)
7. **Prefer a server-side store** - With `CookieSessionStore`, logout cannot invalidate a copied cookie

## Spring Security Comparison

**Spring Security:**
```java
@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .formLogin(form -> form
                .loginPage("/login")
                .defaultSuccessUrl("/dashboard"))
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/"));
        return http.build();
    }
}
```

**Actix Security:**
```rust
// Session middleware handles cookie management
SessionMiddleware::new(CookieSessionStore::default(), secret_key)

// Login/logout handled in handlers
SessionAuthenticator::login(&session, &user, &config)?;
SessionAuthenticator::logout(&session, &config);
```
