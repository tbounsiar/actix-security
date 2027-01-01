# Actix Security Examples

This directory contains runnable examples and integration tests demonstrating various features of actix-security.

## Directory Structure

```
examples/
├── keycloak/                   # Keycloak compose + realm imported on startup
├── src/
│   ├── lib.rs                  # Shared test utilities
│   ├── page.rs                 # HTML frame of the example pages
│   ├── style.css               # Their style sheet
│   ├── basic_auth/             # HTTP Basic authentication
│   │   ├── main.rs
│   │   └── README.md
│   ├── jwt_auth/               # JWT token authentication
│   │   ├── main.rs
│   │   └── README.md
│   ├── session_auth/           # Session-based authentication
│   │   ├── main.rs
│   │   └── README.md
│   ├── form_login/             # Form-based login with redirect
│   │   ├── main.rs
│   │   └── README.md
│   ├── security_headers/       # Security HTTP headers
│   │   ├── main.rs
│   │   └── README.md
│   ├── oidc_keycloak/          # OIDC with Keycloak
│   │   ├── main.rs
│   │   └── README.md
│   ├── rate_limiting/         # Limits by address and by user
│   │   ├── main.rs
│   │   └── README.md
│   ├── account_locking/       # Lock after repeated wrong passwords
│   │   ├── main.rs
│   │   └── README.md
│   ├── remember_me/           # Login that outlives the session
│   │   ├── main.rs
│   │   └── README.md
│   ├── one_time_token/        # Login by a link, used once
│   │   ├── main.rs
│   │   └── README.md
│   ├── api_key_auth/           # API keys for services
│   │   ├── main.rs
│   │   └── README.md
│   ├── audit_logging/          # Audit events in a log of their own
│   │   ├── main.rs
│   │   └── README.md
│   ├── metrics/                # Counters for Prometheus
│   │   ├── main.rs
│   │   └── README.md
│   ├── custom_expressions/     # #[pre_authorize] with your own functions
│   │   ├── main.rs
│   │   └── README.md
│   ├── ldap_auth/              # LDAP, with a mock directory
│   │   ├── main.rs
│   │   └── README.md
│   ├── oauth2_google/          # Login with Google
│   │   ├── main.rs
│   │   └── README.md
│   ├── resource_server/        # API that accepts Keycloak tokens
│   │   ├── main.rs
│   │   └── README.md
│   ├── saml_auth/              # SAML 2.0 single sign-on
│   │   ├── main.rs
│   │   └── README.md
│   ├── websocket_auth/         # WebSocket handshake with a JWT
│   │   ├── main.rs
│   │   └── README.md
│   └── security_complete/      # The main protections combined
│       ├── main.rs
│       └── README.md
└── tests/
    ├── support/                # Starts an example on a free port
    ├── basic_auth_tests.rs
    ├── jwt_auth_tests.rs
    ├── session_auth_tests.rs
    ├── form_login_tests.rs
    ├── security_headers_tests.rs
    ├── rate_limit_tests.rs
    ├── account_lock_tests.rs
    ├── remember_me_tests.rs
    ├── one_time_token_tests.rs
    ├── audit_tests.rs
    ├── metrics_tests.rs
    ├── custom_expressions_tests.rs
    ├── security_complete_tests.rs
    └── ...
```

## Running Examples

```bash
# From the workspace root
cargo run -p actix-security-examples --bin <example_name>

# Or from the examples directory
cargo run --bin <example_name>

# Available examples
cargo run --bin basic_auth
cargo run --bin jwt_auth
cargo run --bin session_auth
cargo run --bin form_login
cargo run --bin security_headers
cargo run --bin oidc_keycloak
cargo run --bin rate_limiting
cargo run --bin account_locking
cargo run --bin remember_me
cargo run --bin one_time_token
cargo run --bin api_key_auth
cargo run --bin audit_logging
cargo run --bin metrics
cargo run --bin custom_expressions
cargo run --bin ldap_auth
cargo run --bin oauth2_google
cargo run --bin resource_server
cargo run --bin saml_auth
cargo run --bin websocket_auth
cargo run --bin security_complete
```

## Running Tests

```bash
# Run all integration tests
cargo test -p actix-security-examples

# Run a specific test file
cargo test -p actix-security-examples --test basic_auth_tests
cargo test -p actix-security-examples --test jwt_auth_tests
cargo test -p actix-security-examples --test session_auth_tests
cargo test -p actix-security-examples --test form_login_tests
cargo test -p actix-security-examples --test security_headers_tests
cargo test -p actix-security-examples --test rate_limit_tests
cargo test -p actix-security-examples --test account_lock_tests
cargo test -p actix-security-examples --test remember_me_tests
cargo test -p actix-security-examples --test one_time_token_tests
cargo test -p actix-security-examples --test audit_tests
cargo test -p actix-security-examples --test metrics_tests
cargo test -p actix-security-examples --test api_key_tests
cargo test -p actix-security-examples --test csrf_tests
cargo test -p actix-security-examples --test custom_expressions_tests
cargo test -p actix-security-examples --test ldap_tests
cargo test -p actix-security-examples --test oauth2_tests
cargo test -p actix-security-examples --test oidc_login_tests
cargo test -p actix-security-examples --test resource_server_tests
cargo test -p actix-security-examples --test saml_tests
cargo test -p actix-security-examples --test websocket_tests
cargo test -p actix-security-examples --test security_complete_tests

# Run with verbose output
cargo test -p actix-security-examples -- --nocapture
```

## Available Examples

| Example | Description | Features Used | Port |
|---------|-------------|---------------|------|
| [`basic_auth`](src/basic_auth/) | HTTP Basic authentication | `http-basic`, `argon2` | 8080 |
| [`jwt_auth`](src/jwt_auth/) | JWT token authentication with refresh | `jwt`, `user-details` | 8080 |
| [`session_auth`](src/session_auth/) | Session-based authentication | `session` | 8080 |
| [`form_login`](src/form_login/) | Form-based login with redirect | `form-login`, `csrf` | 8080 |
| [`security_headers`](src/security_headers/) | Security HTTP headers | (core) | 8080 |
| [`oidc_keycloak`](src/oidc_keycloak/) | OIDC with Keycloak | `oauth2`, `resource-server`, `session`, `csrf` | 8081 |
| [`rate_limiting`](src/rate_limiting/) | Rate limits by client address and by user | `rate-limit`, `http-basic`, `argon2` | 8080 |
| [`account_locking`](src/account_locking/) | Account lock after repeated wrong passwords | `account-lock`, `argon2` | 8080 |
| [`remember_me`](src/remember_me/) | Remember-me cookie that opens a new session | `remember-me`, `session`, `csrf`, `argon2` | 8080 |
| [`one_time_token`](src/one_time_token/) | Login by a link sent to the user, used once | `one-time-token`, `form-login`, `rate-limit`, `error-pages` | 8080 |
| [`api_key_auth`](src/api_key_auth/) | API keys sent in a header | `api-key` | 8080 |
| [`audit_logging`](src/audit_logging/) | Audit events written to a log of their own | `audit`, `http-basic`, `argon2` | 8080 |
| [`metrics`](src/metrics/) | Counters of security events, served to Prometheus on a port of their own | `metrics`, `account-lock`, `http-basic`, `argon2` | 8080, 9000 |
| [`custom_expressions`](src/custom_expressions/) | `#[pre_authorize]` with your own functions and the parameters of the handler | `macros`, `http-basic`, `argon2` | 8080 |
| [`ldap_auth`](src/ldap_auth/) | LDAP authentication, with a mock directory | `ldap`, `test-util` | 8080 |
| [`oauth2_google`](src/oauth2_google/) | Login with Google | `oauth2`, `session`, `csrf` | 8080 |
| [`resource_server`](src/resource_server/) | API accepting Keycloak access tokens (JWK Set or introspection) | `resource-server` | 8080 |
| [`saml_auth`](src/saml_auth/) | SAML 2.0 single sign-on | `saml`, `session`, `form-login`, `csrf` | 8080 |
| [`websocket_auth`](src/websocket_auth/) | WebSocket handshake with a JWT and an origin check | `websocket`, `jwt`, `argon2` | 8080 |
| [`security_complete`](src/security_complete/) | The main protections combined | `form-login`, `csrf`, `rate-limit`, `account-lock`, `audit` | 8082 |

## Example Details

### basic_auth

Demonstrates HTTP Basic authentication with in-memory users and role-based access control.

```bash
cargo run --bin basic_auth

# Test
curl -u admin:admin http://localhost:8080/
curl -u admin:admin http://localhost:8080/admin
curl -i -u user:user http://localhost:8080/admin  # 403 Forbidden
```

See [basic_auth/README.md](src/basic_auth/README.md) for full details.

### jwt_auth

Shows JWT token generation, validation, and refresh token flow.

```bash
cargo run --bin jwt_auth

# Get token
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}'

# Use token
curl -H "Authorization: Bearer <token>" http://localhost:8080/api/me
```

See [jwt_auth/README.md](src/jwt_auth/README.md) for full details.

### session_auth

Demonstrates session-based authentication with session fixation protection.

```bash
cargo run --bin session_auth

# Login (stores cookie)
curl -c cookies.txt -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}'

# Access protected resource
curl -b cookies.txt http://localhost:8080/dashboard
```

See [session_auth/README.md](src/session_auth/README.md) for full details.

### form_login

Form-based login for browsers, with CSRF protection and security headers.

```bash
cargo run --bin form_login

# Open in browser
open http://localhost:8080
```

See [form_login/README.md](src/form_login/README.md) for full details.

### security_headers

Demonstrates adding security headers (CSP, HSTS, X-Frame-Options, etc.).

```bash
cargo run --bin security_headers

# Check headers
curl -v http://localhost:8080/ 2>&1 | grep -E "^< "
```

See [security_headers/README.md](src/security_headers/README.md) for full details.

### oidc_keycloak

OIDC authentication with Keycloak identity provider.

```bash
# Keycloak with the actix-demo realm imported on startup
docker compose -f examples/keycloak/compose.yaml up -d --wait

KEYCLOAK_CLIENT_SECRET=actix-app-local cargo run --bin oidc_keycloak

# Open in browser, sign in as alice / password
open http://localhost:8081
```

See [oidc_keycloak/README.md](src/oidc_keycloak/README.md) for full details.

### rate_limiting

Two limits on an API with HTTP Basic: 10 requests a minute for each client address, 5 for each user.

```bash
cargo run --bin rate_limiting

# The 6th request within a minute is refused (429)
for i in {1..6}; do
  curl -s -o /dev/null -w '%{http_code}\n' -u user:user http://localhost:8080/api/quote
done
```

See [rate_limiting/README.md](src/rate_limiting/README.md) for full details.

### account_locking

A login endpoint that locks an account for 15 minutes after 3 wrong passwords.

```bash
cargo run --bin account_locking

# 401, 401, then 403: the account is locked
for i in {1..3}; do
  curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/login \
    -H "Content-Type: application/json" \
    -d '{"username":"user","password":"wrong"}'
done
```

See [account_locking/README.md](src/account_locking/README.md) for full details.

### remember_me

A session login with a remember-me cookie, and a page that asks a remembered user for the password.

```bash
cargo run --bin remember_me

# Login, with the remember-me cookie
curl -c cookies.txt http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user","password":"user","remember_me":true}'

# Without the session cookie: still logged in
grep -v "session-id" cookies.txt > remembered.txt
curl -b remembered.txt http://localhost:8080/dashboard
```

See [remember_me/README.md](src/remember_me/README.md) for full details.

### one_time_token

A login without a password: the user asks for a link, and the link logs in once. The server prints the link instead of sending a mail.

```bash
cargo run --bin one_time_token

# The login page: the session cookie and the CSRF token
curl -c cookies.txt -s http://localhost:8080/login | grep _csrf

# Ask for a link: the server prints it
curl -b cookies.txt -X POST http://localhost:8080/ott/generate \
  -d "username=user&_csrf=<csrf token>"
```

Open the link in a browser and press the button, or see [one_time_token/README.md](src/one_time_token/README.md) for the rest with curl.

### security_complete

The main protections in one application with a login form:
- Rate limiting (5 logins/minute for each client address)
- Account locking (3 failed attempts = 15 min lock)
- CSRF protection of the login and logout forms
- Audit logging (check console)
- Security headers
- Argon2 password hashing

```bash
cargo run --bin security_complete

# Open in browser
open http://localhost:8082

# A login without the CSRF token of the form is refused (403)
curl -i http://localhost:8082/login -d "username=admin&password=admin"
```

The README has a shell function that logs in with the token, to try the lock and the rate limit from the command line.

See [security_complete/README.md](src/security_complete/README.md) for full details.

The other examples are described in their own README.

## Test Credentials

Most examples use these test accounts:

| Username | Password | Roles | Authorities |
|----------|----------|-------|-------------|
| admin | admin | ADMIN, USER | users:read, users:write |
| user | user | USER | users:read |
| guest | guest | GUEST | (none) |

## Shared Test Utilities

The `src/lib.rs` file provides shared test utilities:

```rust
use actix_security_examples::{TestUsers, credentials, server};

// Create standard test users
let users = TestUsers::new();
assert_eq!(users.admin.get_username(), "admin");

// Generate Basic auth header
let auth = credentials::basic_auth("admin", "admin");

// Assert response status
server::assert_ok(&response);
server::assert_unauthorized(&response);
server::assert_forbidden(&response);
```

## Dependencies

All examples share a single `Cargo.toml` with all required dependencies. The examples use the `full` feature of actix-security to have access to all features.

```toml
[dependencies]
actix-security = { path = "../actix-security", features = ["full"] }
actix-web = "4"
actix-session = { version = "0.12", features = ["cookie-session"] }
# ... more dependencies
```
