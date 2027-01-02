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
actix-security = { version = "0.10", features = ["session"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
```

## Quick Start

```rust
use std::sync::LazyLock;

use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_session::config::CookieContentSecurity;
use actix_web::cookie::Key;
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::middleware::SecurityTransform;

// One configuration, shared by the authenticator and the handlers
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(SessionConfig::new);

// `config_authenticator` takes a plain function, called once per worker thread
fn authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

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

App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(authenticator)
            .config_authorizer(|| AuthorizationManager::request_matcher())
    )
    // Registered last, so it runs first: the session has to be loaded
    // before the authenticator reads it
    .wrap(session_middleware)
    .app_data(web::Data::new(SESSION_CONFIG.clone()))
```

With the two `wrap` calls the other way round, the authenticator runs before the session is loaded and nobody is ever authenticated.

## Configuration

```rust
use std::time::Duration;
use actix_security::http::security::session::{SessionConfig, SessionFixationStrategy};

let config = SessionConfig::new()
    // Custom session key for user data (default: "security_user")
    .user_key("my_user")
    // Custom session key for auth flag (default: "security_authenticated")
    .authenticated_key("my_auth")
    // Session fixation protection applied by `login` (default: MigrateSession)
    .fixation_strategy(SessionFixationStrategy::MigrateSession)
    // A session not used for this long is ended (default: 30 minutes)
    .idle_timeout(Duration::from_secs(15 * 60))
    // A session is ended this long after its login (default: 12 hours)
    .max_lifetime(Duration::from_secs(8 * 60 * 60));
```

### Session fixation

`SessionAuthenticator::login` changes the session id so that an id an attacker planted before login is worthless afterwards:

| Strategy | Effect on login |
|----------|-----------------|
| `MigrateSession` (default) | New session id, existing attributes kept |
| `NewSession` | New session id, all attributes dropped |
| `None` | Nothing; only for tests |

### Timeouts

`login` writes the time into the session (key `security_timestamps`, see `timestamps_key`). Every read of the session user checks it: by `SessionAuthenticator` in `SecurityTransform`, and by `get_session_user` and `is_authenticated`.

| Setting | Default | Effect |
|---------|---------|--------|
| `idle_timeout(d)` | 30 minutes | A session with no request for this long is ended. `no_idle_timeout()` removes the limit. |
| `max_lifetime(d)` | 12 hours | A session is ended this long after its login, used or not. `no_max_lifetime()` removes the limit. |

An ended session is emptied and the request continues as anonymous: the authorizer answers 401 with a challenge, or redirects to its login URL, and the browser receives the cookie of a new, empty session. Anything else the application kept in the session goes with it. `login` makes the same check on a session that already holds a user, so a login over an ended session starts from an empty one.

The limits do not depend on the session store. `CookieSessionStore` keeps the state in the cookie and expires nothing on the server: with it, `session_lifecycle` on `SessionMiddleware` only sets the lifetime the browser gives its cookie, which a copy of the cookie ignores.

A store that keeps the state on the server applies its TTL as well. actix-session restarts that TTL every time the session changes, and recording a request is a change. For a session in use, the TTL of the store is therefore an idle limit, even in an application whose handlers only read the session; such a session used to end one TTL after the login. Set `max_lifetime` to the age at which a session has to end.

What to know:

- The time of the last request is written back at most once a minute (every tenth of the idle timeout when that is shorter), not on every request. A session can end that much earlier than the idle timeout after its last request. Each write is a change of the session: actix-session saves the state and sends the cookie again, and a store on the server counts its TTL from that save.
- A request still running while the user logs out can be the one that writes the time. actix-session then saves the session again and its cookie may reach the browser after the removal cookie, as for any write to a session that races with a logout. Do not send requests in parallel with the logout. Concurrent session control rejects such a session whatever cookie the browser holds.
- A session that holds a user but no times is not authenticated while a limit is set. Sessions created by 0.5.0 or earlier are in that case, so users log in again once after the upgrade. So are sessions written by hand: go through `login`.
- An application that writes the user into the session itself and reads it back without `SessionAuthenticator` gets none of this: its sessions have no limit.
- With `CookieSessionStore` the time of the last request travels in the cookie. A client has to send back the cookie it last received: one that keeps sending the cookie of the login (`curl -b` with a fixed file, an API client that ignores `Set-Cookie`) is ended one idle timeout after the login, however often it calls.
- The token of `CsrfProtection` is stored in the session and goes with it. A page that was given the token before its handler ended the session, a login page that checks whether the visitor is already logged in for instance, shows a token that no longer works: the form gets 403 and has to be loaded again.
- Logging in again in the same session starts both limits again.
- Servers that share the sessions need clocks that agree. A session whose times are more than a minute ahead of the clock is ended.
- With `CookieSessionStore`, the maximum lifetime is what bounds a stolen cookie: whoever uses the copy keeps it from idling, and neither `logout` nor a new login of the user reaches it. [Concurrent session control](#concurrent-session-control) or a store on the server ends it earlier.
- With concurrent session control, a session that reaches a limit leaves the registry. With `CookieSessionStore` this holds for a copy too: an old copy of the cookie presented after the idle timeout ends the login, and the session in use is rejected at its next request.

The `maximum_sessions` and `expire_oldest_session` setters still exist but are deprecated and do nothing; use `concurrent_sessions` below for the limit. `timeout` is deprecated too: it now sets the idle timeout.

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

- `login` generates a random session identifier (32 bytes from the OS-seeded CSPRNG), registers it under the username of the `User` and stores it in the session (key `security_session_id`, see `session_id_key`). Counting the user's sessions and registering the new one happen under one lock, so two logins at the same moment cannot both get past a limit of one.
- On each request `SessionAuthenticator` looks the identifier up. A session that was expired, removed or never registered is emptied and the request continues as anonymous: the authorizer answers 401 with a challenge, or redirects to its login URL, as for any unauthenticated request. The browser receives the cookie of a new, empty session, so a login form posted with the old cookie logs in normally.
- The token of `CsrfProtection` is stored in the session and goes with it. A form that still shows the old token gets 403 if the session was emptied before the token was checked; loading the form again gives a valid one.
- `get_session_user` and `is_authenticated` make the same check. A handler that reads the session itself, without `SecurityTransform`, gets no user from a session the registry has ended.
- `logout` removes the identifier from the registry. `clear_session` does not; the entry then stays until it times out.
- `FormLoginHandler` goes through `login`, so a refused login redirects to the failure URL.

Unlike Spring, a session the registry does not know is rejected rather than let through. With `InMemorySessionRegistry` this means a restart logs every user out, and several instances need a shared registry: implement the `SessionRegistry` trait over your store. Its `register_new_session` must check the limit and insert atomically.

`InMemorySessionRegistry` bounds its memory:

| Setting | Default | Effect |
|---------|---------|--------|
| `idle_timeout` | 30 minutes | A session with no request for this long is forgotten (and so logged out). Set it to at least the `idle_timeout` of `SessionConfig`. |
| `maximum_entries` | 100,000 | Logins are refused once this many sessions are registered. |

Sessions expired to make room for a new login are removed at once, so repeated logins by one user never hold more than `maximum_sessions` entries.

The registry also serves administration: `get_all_principals`, `get_all_sessions(user, include_expired)` and `expire_session(id)` let you list a user's sessions and end one; its next request is rejected.

A user is registered under the username of the `User` given to `login`, and the registry compares names exactly. Give `login` the `User` the authenticator returned, not one built from the login form: `Alice` and `alice` would each get `maximum_sessions` if the user store takes them for one account. After a password change, or to shut a user out, end the sessions of the name the store returns:

```rust
let user = users.load_user_by_username(&typed_name).await?;
if let Some(user) = user {
    for session in registry.get_all_sessions(user.get_username(), false) {
        registry.expire_session(session.session_id());
    }
}
```

With `max_sessions_prevents_login(true)`, a user who closes the browser without logging out cannot log in again until the old session times out in the registry or is expired. A login form submitted twice at once can do the same: the refused request's cookie may reach the browser last and replace the accepted one, leaving the slot taken by a session the browser no longer holds. Disable the submit button after the first click.

`SessionInformation` hides the session identifier from its `Debug` output; do not log `session_id()` yourself, it is a credential.

## Login/Logout

### Login Handler

```rust
use actix_session::Session;
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::{MemoryAuthenticator, PasswordCheckError};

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
) -> impl Responder {
    // Check the credentials. An unknown user and a wrong password get the
    // same answer, after the same check
    let user = match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => user,
        // Too many password checks at once: this one was not made
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        // Wrong credentials, or a check that did not finish
        Ok(None) | Err(_) => return HttpResponse::Unauthorized().body("Invalid credentials"),
    };

    // Store user in session
    match SessionAuthenticator::login(&session, &user, &config) {
        Ok(_) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
        Err(e) => HttpResponse::InternalServerError().body(format!("Login failed: {}", e)),
    }
}
```

`config` and `users` come from the application data, registered as in the [complete example](#complete-example).

### Form Field Names

With the `form-login` feature, the `LoginForm` of the library can replace the one above. `web::Form<LoginForm>` reads `username`, `password` and the remember-me checkbox, named `remember-me` or `remember_me`. `is_remember_me()` is true for the values `on`, which a browser sends for a checkbox without a `value`, `true` and `1`.

To give the fields other names, set them on `FormLoginConfig`, take the form as `LoginFields` and read it with the configuration:

```rust
use actix_security::http::security::{
    FormLoginConfig, FormLoginHandler, LoginFields, MemoryAuthenticator, PasswordCheckError,
    SessionConfig,
};
use actix_web::{web, HttpRequest, HttpResponse};

fn form_login() -> FormLoginHandler {
    FormLoginHandler::new(
        FormLoginConfig::new()
            .username_parameter("email")
            .password_parameter("pass")
            .remember_me_parameter("keep-me"),
        SessionConfig::new(),
    )
}

async fn login(
    req: HttpRequest,
    fields: web::Form<LoginFields>,
    handler: web::Data<FormLoginHandler>,
    users: web::Data<MemoryAuthenticator>,
) -> actix_web::Result<HttpResponse> {
    let form = handler.config().read_form(fields.into_inner())?;

    Ok(match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => handler.on_authentication_success(&req, &user, None),
        Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish(),
        Ok(None) | Err(_) => handler.on_authentication_failure(),
    })
}
```

`web::Form<LoginForm>` does not know the configuration and always reads the default names. Once `remember_me_parameter` is set, `read_form` reads that name only. If `RememberMeConfig::parameter_name` is changed, give the same name to both.

Both ways answer 400 to a form without a username or a password, or with one of them sent twice. `read_form` also refuses an empty one; `web::Form<LoginForm>` accepts it, and the authenticator gets the empty string. The checkbox may be sent more than once, for instance with a hidden input that sends `false` next to it: it is on if one of its values is. `read_form` answers 500 when the configuration gives one name to two fields. The error never contains a submitted value.

The library can also write the page of this form: see [Default Login Page](./login-page.md).

### Logout Handler

`logout` purges the session: the state is deleted and a removal cookie is sent. Removing only the user keys would leave the session id valid.

```rust
#[post("/logout")]
async fn logout(session: Session, config: web::Data<SessionConfig>) -> impl Responder {
    SessionAuthenticator::logout(&session, &config);
    HttpResponse::Ok().body("Logged out")
}
```

With `CookieSessionStore` the state lives inside the cookie: a copy of the old cookie keeps authenticating until the [idle timeout or the maximum lifetime](#timeouts) of the session ends it. A server-side store (Redis) drops the state immediately. [Concurrent session control](#concurrent-session-control) rejects the copy with either store, since `logout` removes the session from the registry.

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

Both calls check the session against its [timeouts](#timeouts) and, with [concurrent session control](#concurrent-session-control), against the registry. They count as a request made with the session and may write to it. Behind `SecurityTransform` those checks have already run: take the `AuthenticatedUser` extractor instead.

## Complete Example

```rust
use std::sync::LazyLock;

use actix_web::{get, post, web, App, HttpResponse, HttpServer, Responder};
use actix_session::{Session, SessionMiddleware, storage::CookieSessionStore};
use actix_web::cookie::Key;
use actix_security::secured;
use actix_security::http::security::{
    AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, MemoryAuthenticator, PasswordCheckError,
    PasswordEncoder, User,
};
use actix_security::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security::http::security::middleware::SecurityTransform;
use serde::Deserialize;

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

// The users, and the check of their passwords
fn users() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();
    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()])
        )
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
    users: web::Data<MemoryAuthenticator>,
) -> impl Responder {
    let user = match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => user,
        // Too many password checks at once: this one was not made
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        // Wrong credentials, or a check that did not finish
        Ok(None) | Err(_) => return HttpResponse::Unauthorized().body("Invalid credentials"),
    };

    if SessionAuthenticator::login(&session, &user, &config).is_err() {
        return HttpResponse::InternalServerError().finish();
    }
    HttpResponse::Found()
        .insert_header(("Location", "/dashboard"))
        .finish()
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

// One configuration, shared by the authenticator and the handlers
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(SessionConfig::new);

fn authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let secret_key = Key::generate();
    // Built once, shared by the workers
    let users = web::Data::new(users());

    HttpServer::new(move || {
        App::new()
            // Loads the session for every route, the secured scope included
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    .build()
            )
            .app_data(web::Data::new(SESSION_CONFIG.clone()))
            .app_data(users.clone())
            // Public: registered before the secured scope
            .service(index)
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(|| {
                                AuthorizationManager::request_matcher()
                                    .login_url("/login")
                            })
                    )
                    // The login URL is let through for anonymous requests
                    .service(login_page)
                    .service(do_login)
                    .service(logout)
                    .service(dashboard)
                    .service(admin)
            )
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
actix-session = { version = "0.12", features = ["redis-session"] }
```

```rust
use actix_session::storage::RedisSessionStore;

let redis_store = RedisSessionStore::new("redis://127.0.0.1:6379").await?;
SessionMiddleware::new(redis_store, secret_key)
```

## Security Best Practices

1. **Use secure cookies** - Set `cookie_secure(true)` in production
2. **Use HTTP-only cookies** - Prevents JavaScript access
3. **Set the timeouts for your application** - `idle_timeout` and `max_lifetime` default to 30 minutes and 12 hours
4. **Regenerate session on login** - `login` does it with `MigrateSession` or `NewSession`
5. **Use HTTPS** - Always use HTTPS in production
6. **Implement CSRF protection** - For form submissions, see [CSRF Protection](../features/csrf-protection.md)
7. **Prefer a server-side store** - With `CookieSessionStore`, logout cannot invalidate a copied cookie; it lasts until a timeout ends it, unless concurrent session control is on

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
