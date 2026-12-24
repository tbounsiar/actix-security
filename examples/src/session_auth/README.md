# Session-Based Authentication Example

This example demonstrates session-based authentication using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.6", features = ["session", "argon2"] }
actix-session = { version = "0.10", features = ["cookie-session"] }
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Features

- Cookie-based session management
- Session fixation protection on login
- Session invalidation on logout

## Running the Example

```bash
# From the project root
cargo run --bin session_auth

# Or from the examples directory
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
```

### Logout

```bash
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/logout
```

## Code Overview

The example wraps the application in the session middleware only. Its handlers call `SessionAuthenticator` themselves:

```rust
// Session configuration, kept in the application state for the handlers
let session_config = SessionConfig::new()
    .user_key("user")
    .fixation_strategy(SessionFixationStrategy::MigrateSession);

App::new()
    .wrap(
        SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
            .cookie_secure(false) // Set to true in production with HTTPS
            .build(),
    )
    .app_data(web::Data::new(state.clone()))

// In `login`, once the password is checked
SessionAuthenticator::login(&session, user, &data.session_config)

// In `dashboard`: the user of the session, if any
SessionAuthenticator::get_session_user(&session, &data.session_config)

// In `logout`
SessionAuthenticator::logout(&session, &data.session_config);
```

To have `SecurityTransform` read the user from the session and apply URL rules, see [Session Authentication](../../../docs/src/authentication/session-auth.md) in the guide.

## Session Fixation Protection

The library supports three session fixation strategies:

| Strategy | Description |
|----------|-------------|
| `MigrateSession` | New session id, attributes kept (recommended) |
| `NewSession` | New session id, attributes dropped |
| `None` | No protection (not recommended) |

`SessionAuthenticator::logout` purges the session: state deleted, removal cookie sent.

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

The two limits are enforced by `SessionAuthenticator` whatever the session store. This example keeps their defaults.

## Related Examples

- [Form Login](../form_login/README.md) - Form-based login with CSRF
- [Basic Auth](../basic_auth/README.md) - HTTP Basic authentication
- [JWT Auth](../jwt_auth/README.md) - Token-based authentication
