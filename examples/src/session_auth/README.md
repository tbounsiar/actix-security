# Session-Based Authentication Example

This example demonstrates session-based authentication using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["session", "argon2"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
log = "0.4"
env_logger = "0.11"
```

## Features

- Cookie-based session management
- Session fixation protection on login
- Sessions ended after 30 minutes without a request and 12 hours after the login
- Session invalidation on logout
- Password checks off the worker threads, at the same cost for an unknown user

## Running the Example

```bash
cargo run -p actix-security-examples --bin session_auth
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Authorization | Description |
|----------|--------|---------------|-------------|
| `/` | GET | None | List of the endpoints, as JSON |
| `/login` | POST | None | Check the credentials (JSON body) and create the session |
| `/logout` | POST | None | Destroy the session |
| `/dashboard` | GET | Session | The user of the session, or `401` |
| `/admin` | GET | Role: ADMIN | `401` without a session, `403` without the role |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

### Login

```bash
# Login and get session cookie
curl -c cookies.txt -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}'
```

### Access Protected Resources

```bash
# Use the session cookie
curl -b cookies.txt http://localhost:8080/dashboard

# Without a session (401)
curl -i http://localhost:8080/dashboard
```

### Logout

```bash
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/logout
```

## Code Overview

`SecurityTransform` reads the user of each request from its session. There are no URL rules: a handler is protected by its `AuthenticatedUser` parameter or by a macro, and is public without them.

```rust
// One configuration for the middleware and for the handlers
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        .fixation_strategy(SessionFixationStrategy::MigrateSession)
        .idle_timeout(Duration::from_secs(30 * 60))
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
});

fn session_authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(session_authenticator)
            .method_security_only(),
    )
    // Registered last, so it runs first
    .wrap(
        SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
            .cookie_secure(false) // Local development over HTTP only
            .build(),
    )

// In `login`: the check runs off the worker thread
users.authenticate(&credentials.username, &credentials.password).await
// then, with the user it returned
SessionAuthenticator::login(&session, &user, &SESSION_CONFIG)

// Protected handlers
#[get("/dashboard")]
async fn dashboard(user: AuthenticatedUser) -> impl Responder { ... }

#[secured("ADMIN")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder { ... }

// In `logout`
SessionAuthenticator::logout(&session, &SESSION_CONFIG);
```

To protect routes by URL instead, see [Session Authentication](../../../docs/src/authentication/session-auth.md) in the guide.

## Session Fixation Protection

The library supports three session fixation strategies:

| Strategy | Description |
|----------|-------------|
| `MigrateSession` | New session id, attributes kept (recommended) |
| `NewSession` | New session id, attributes dropped |
| `None` | No protection (not recommended) |

`SessionAuthenticator::logout` purges the session: state deleted, removal cookie sent. With `CookieSessionStore` the state is in the cookie, so a copy of the cookie made before the logout works until a time limit ends it. The [security_complete](../security_complete/README.md) example shows the registry that ends the copies too.

## Before Production

- Remove `cookie_secure(false)` and serve the application over HTTPS.
- Load the cookie key from a secret store. The example generates one at each start, which logs everyone out.
- Load the users from a store instead of writing them in the source.
- The example has no CSRF token. A cross-site page cannot use the session here: the cookie is `SameSite=Lax`, the default of actix-session, and `/login` takes JSON only. An application with HTML forms adds `CsrfProtection`, as [form_login](../form_login/README.md) does.
- Nothing here limits the password guesses: see [security_complete](../security_complete/README.md).

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .sessionManagement()
                .sessionFixation().migrateSession()
                .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
            .and()
            .authorizeRequests()
                .antMatchers("/dashboard").authenticated()
                .antMatchers("/admin").hasRole("ADMIN")
                .anyRequest().permitAll()
            .and()
            .formLogin()
            .and()
            .logout();
    }
}
```

## Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `user_key` | Key for storing user in session | "security_user" |
| `authenticated_key` | Key for the authenticated flag | "security_authenticated" |
| `fixation_strategy` | Session fixation protection | MigrateSession |
| `idle_timeout` | A session with no request for this long is ended | 30 minutes |
| `max_lifetime` | A session is ended this long after its login | 12 hours |

The two limits are enforced by `SessionAuthenticator` whatever the session store. This example sets both to their defaults, to show where they go.

## Related Examples

- [Form Login](../form_login/README.md) - Form-based login with CSRF
- [Basic Auth](../basic_auth/README.md) - HTTP Basic authentication
- [JWT Auth](../jwt_auth/README.md) - Token-based authentication
