# Complete Security Example

This example demonstrates the main protections of actix-security working together in a small web application with a login form.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = [
    "form-login",
    "csrf",
    "rate-limit",
    "account-lock",
    "audit",
    "argon2"
] }
actix-session = { version = "0.12", features = ["cookie-session"] }
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- **Rate Limiting**: 5 logins per minute for each client address
- **Account Locking**: 3 failed attempts = 15 minute lock, twice as long each time, at most 24 hours. Two hours without a failure after a lock ends, the next one is 15 minutes again
- **Audit Logging**: The events that the library reports, on the console
- **Form Login**: HTML form, one answer for every refused login
- **CSRF Protection**: `POST /login` and `POST /logout` need the token of the form
- **Password Encoding**: Argon2, checked off the worker threads
- **Security Headers**: `SecurityHeaders::strict()`, on every response
- **Session Management**: New session id at login, sessions ended after 30 minutes without a request or 12 hours after the login, logout that ends the copies of the cookie too
- **URL Rules**: Everything needs a login except the public routes, `/admin` needs a role

## Running the Example

```bash
cargo run -p actix-security-examples --bin security_complete
```

The server will start at `http://localhost:8082`.

Behind a reverse proxy, give its address, or a list of addresses and CIDR ranges separated by commas. `X-Forwarded-For` is then believed when it comes from there, and only then:

```bash
TRUSTED_PROXIES=10.0.0.5 cargo run -p actix-security-examples --bin security_complete
```

## Endpoints

| Endpoint | Method | Authorization | Description |
|----------|--------|---------------|-------------|
| `/` | GET | Authenticated | Home page |
| `/admin` | GET | Role: ADMIN | Admin area |
| `/login` | GET | None | Login page (redirects to `/` when logged in) |
| `/login` | POST | None, CSRF token | Process login |
| `/logout` | POST | Authenticated, CSRF token | Logout |
| `/style.css` | GET | None | Style sheet |
| `/health` | GET | None | Health check |

An anonymous request to a route that needs a login is redirected to `/login`.

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Security Features in Action

The commands below log in with this shell function. It loads the login page for the session cookie and the CSRF token, then sends the form:

```bash
login() {
  TOKEN=$(curl -s -c cookies.txt http://localhost:8082/login \
    | sed -n 's/.*name="_csrf" value="\([^"]*\)".*/\1/p')
  curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' \
    -b cookies.txt -c cookies.txt http://localhost:8082/login \
    -d "username=$1&password=$2&_csrf=$TOKEN"
}
```

### 1. CSRF Protection

```bash
# Without the token of the form: 403, whatever the password
curl -i http://localhost:8082/login -d "username=admin&password=admin"

login admin admin
# 302 http://localhost:8082/
```

### 2. Account Locking

```bash
# 3 failed login attempts lock the account
login user wrong1
login user wrong2
login user wrong3
# The account is now locked for 15 minutes: the right password is refused
login user user
# 302 http://localhost:8082/login?error
```

The answer is the same for a wrong password, an unknown name and a locked account, after the same password check. The visitor learns neither that the account exists, nor that it is locked, nor how many attempts remain. The audit log says it.

### 3. Rate Limiting

```bash
# The 6th login within a minute is refused, right password included
for i in {1..6}; do login "someone$i" wrong; done
# The last line is "429"
```

The logins of the sections above count too. `X-RateLimit-Remaining` in the responses says what is left.

### 4. Audit Logging

The library reports the events itself: the example only sets up a `tracing` subscriber. The console shows, without the timestamps, a login form without its token, a login of `admin`, a page, a logout, then three wrong passwords for `user` and the right one:

```text
 WARN actix_security::audit: Request refused: no CSRF token event_type="CSRF_TOKEN_MISSING" ip=127.0.0.1 client_ip=127.0.0.1 path="/login" method=POST reason=token_missing
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" client_ip=127.0.0.1 credential=password
 INFO actix_security::audit: User logged in: session created event_type="SESSION_CREATED" user="admin" client_ip=-
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" ip=127.0.0.1 client_ip=127.0.0.1 path="/" method=GET
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" ip=127.0.0.1 client_ip=127.0.0.1 path="/logout" method=POST
 INFO actix_security::audit: User logged out event_type="LOGOUT" user="admin" client_ip=-
 WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" user="user" client_ip=127.0.0.1 reason=bad_credentials credential=password
 WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" user="user" client_ip=127.0.0.1 reason=bad_credentials credential=password
 WARN actix_security::audit: Account locked after repeated failed logins event_type="ACCOUNT_LOCKED" user="user" client_ip=127.0.0.1 permanent=false
 WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" user="user" client_ip=127.0.0.1 reason=bad_credentials credential=password
 WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" user="user" client_ip=127.0.0.1 reason=account_locked credential=password
```

One more login in the same minute is refused by the rate limiter:

```text
 INFO actix_security::audit: Request refused: rate limit exceeded event_type="RATE_LIMIT_EXCEEDED" ip=127.0.0.1 client_ip=127.0.0.1 path="/login" method=POST retry_after=47
```

A login with a name that has no account is reported without the name, which may be a password typed in the wrong field:

```text
 WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" unknown_user=true client_ip=127.0.0.1 reason=bad_credentials credential=password
```

`RUST_LOG=actix_security::audit=warn` keeps the refusals and the locks only. To store the events, see the [audit_logging](../audit_logging/README.md) example.

### 5. Security Headers

```bash
curl -s -o /dev/null -D - http://localhost:8082/login
# X-Frame-Options: DENY
# X-Content-Type-Options: nosniff
# X-XSS-Protection: 0
# Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
# Strict-Transport-Security: max-age=31536000; includeSubDomains
# Referrer-Policy: no-referrer
# Permissions-Policy: geolocation=(), microphone=(), camera=()
# Cache-Control: no-cache, no-store, must-revalidate
```

The policy refuses inline styles, so the CSS of the pages is served from `/style.css`. The file is `examples/src/style.css`, common to the examples with HTML pages.

## Code Overview

```rust
// The manager is asked before each password check, and told the outcome
let locks = AccountLockManager::new(
    LockConfig::new()
        .max_attempts(3)
        .lockout_duration(Duration::from_secs(15 * 60))
        .progressive_lockout(true),
);
let users = AuthenticationManager::in_memory_authentication()
    .password_encoder(encoder.clone())
    .login_attempt_guard(locks);
    // .with_user(...)

// Sessions known to the server, so that a logout ends the copies
let session_config = SessionConfig::new()
    .idle_timeout(Duration::from_secs(30 * 60))
    .max_lifetime(Duration::from_secs(12 * 60 * 60))
    .concurrent_sessions(
        ConcurrentSessionControl::new(Arc::new(InMemorySessionRegistry::new()))
            .maximum_sessions(5),
    );

// By client address
let login_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(5))
    .trusted_proxies(trusted_proxies.clone());

App::new()
    // Public routes: outside the scope, and before it
    .service(health)
    .service(style)
    .service(
        // Reverse registration order: the session is loaded, the user is
        // read from it, then the CSRF token of a POST is checked
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(SecurityTransform::new()
                .config_authenticator(session_authenticator)
                .config_authorizer(authorizer)
                .trusted_proxies(trusted_proxies.clone()))
            .wrap(session_middleware) // SessionMiddleware, see main.rs
            .service(login_page)
            .service(web::resource("/login")
                .guard(guard::Post())
                .wrap(login_limiter.clone())
                .to(login)),
    )
    .wrap(SecurityHeaders::strict())

// In the login handler. `client_address` is the address that
// SecurityTransform resolved with its trusted proxies
match users
    .authenticate_from(&form.username, &form.password, client_address(&req))
    .await
{
    Ok(Some(user)) => form_login.on_authentication_success(&req, &user, None),
    Ok(None) => form_login.on_authentication_failure(),
    // ... 503 when too many checks are running, see main.rs
}
```

`FormLoginHandler::on_authentication_success` calls `SessionAuthenticator::login`, regenerates the CSRF token and redirects.

## Testing with Browser

1. Open `http://localhost:8082`
2. You'll be redirected to the login form
3. Log in as `user`, open the admin area (`403`), go back and log out
4. Enter invalid credentials 3 times to trigger the account lock: the right password no longer works
5. Wait 15 minutes or restart the server to unlock
6. Check console for audit logs

## Before Production

- Remove `cookie_secure(false)` and serve the application over HTTPS.
- Load the cookie key from a secret store. The example generates one at each start, which logs everyone out.
- Load the users from a store instead of writing them in the source.
- Set `TRUSTED_PROXIES` to your reverse proxies. Without it, all the clients behind one share the 5 logins per minute.
- The locks, the sessions and the rate limits live in the process: a restart forgets them, and several instances do not share them. `LoginAttemptGuard` and `SessionRegistry` are the traits to implement over a shared store.
- Anyone who knows a username can lock its account with a few wrong passwords. Choose the thresholds with that in mind; see [Account Locking](../../../docs/src/features/account-locking.md) in the guide.

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/health", "/style.css").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated())
            .formLogin(form -> form
                .loginPage("/login").permitAll()
                .defaultSuccessUrl("/"))
            .logout(logout -> logout.logoutSuccessUrl("/login"))
            .sessionManagement(session -> session
                .sessionFixation().migrateSession()
                .maximumSessions(5))
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'; ...")))
            .csrf(Customizer.withDefaults());
        return http.build();
    }
}
```

Spring Security has no rate limiter and no account locking of its own: both are filters or listeners the application writes.

## Related Examples

- [Basic Auth](../basic_auth/README.md) - HTTP Basic authentication
- [JWT Auth](../jwt_auth/README.md) - Token-based authentication
- [Session Auth](../session_auth/README.md) - Session management
- [Form Login](../form_login/README.md) - Form-based login
- [Security Headers](../security_headers/README.md) - Security headers
- [OIDC Keycloak](../oidc_keycloak/README.md) - OpenID Connect
