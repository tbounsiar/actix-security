# HTTP Basic Authentication Example

This example demonstrates HTTP Basic Authentication using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["http-basic", "argon2"] }
serde_json = "1"
env_logger = "0.11"
```

## Features

- HTTP Basic Authentication (RFC 7617)
- In-memory user store
- Password encoding with Argon2
- Role-based and authority-based access control
- Password checks off the worker threads, at the same cost for an unknown user

## Running the Example

```bash
cargo run -p actix-security-examples --bin basic_auth
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `/` | Authenticated | Username and roles |
| `/api/users` | Authority: users:read | Protected resource |
| `/admin` | Role: ADMIN | Admin-only resource |

No route is public: `RequestMatcherAuthorizer` answers `401` to every request without valid credentials.

## Test Users

| Username | Password | Roles | Authorities |
|----------|----------|-------|-------------|
| admin | admin | ADMIN, USER | users:read, users:write |
| user | user | USER | users:read |

## Testing

### Using curl

```bash
# Without credentials (401)
curl -i http://localhost:8080/

# With a wrong password (401)
curl -i -u user:wrong http://localhost:8080/

# Any user (200)
curl -u user:user http://localhost:8080/

# Needs the users:read authority (200)
curl -u user:user http://localhost:8080/api/users

# Admin endpoint (user role - 403)
curl -i -u user:user http://localhost:8080/admin

# Admin endpoint (admin role - 200)
curl -u admin:admin http://localhost:8080/admin
```

### Using a browser

1. Navigate to `http://localhost:8080/admin`
2. Enter credentials in the browser dialog
3. Access granted or denied based on your role

## Code Overview

```rust
// Users in memory, with passwords hashed by Argon2
fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(User::with_encoded_password("admin", encoder.encode("admin"))
            .roles(&["ADMIN".into(), "USER".into()])
            .authorities(&["users:read".into(), "users:write".into()]))
        .with_user(User::with_encoded_password("user", encoder.encode("user"))
            .roles(&["USER".into()])
            .authorities(&["users:read".into()]))
}

// URL rules. The patterns are regular expressions
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().authorities(vec!["users:read"]))
}

App::new()
    .wrap(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer))
```

## Before Production

- HTTP Basic sends the password with every request: serve the application over HTTPS only.
- Load the users from a store, with `UserDetailsAuthenticator` for example, instead of writing them in the source.
- Nothing here limits the guesses. Give the authenticator an `AccountLockManager` (`login_attempt_guard`) and put a `RateLimiter` in front of it; see [Account Locking](../../../docs/src/features/account-locking.md) in the guide.

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .authorizeRequests()
                .antMatchers("/admin/**").hasRole("ADMIN")
                .antMatchers("/api/**").hasAuthority("users:read")
                .anyRequest().authenticated()
            .and()
            .httpBasic();
    }
}
```

## Related Examples

- [JWT Authentication](../jwt_auth/README.md) - Token-based authentication
- [Session Authentication](../session_auth/README.md) - Session-based authentication
- [Form Login](../form_login/README.md) - Form-based authentication
