# HTTP Basic Authentication

HTTP Basic Authentication sends credentials in the `Authorization` header.

## How It Works

```
Authorization: Basic base64(username:password)
```

Example:
```
Authorization: Basic YWRtaW46YWRtaW4=  // admin:admin
```

## Enabling HTTP Basic

Configure your authorizer to use HTTP Basic:

```rust
use actix_security::http::security::AuthorizationManager;

let authorizer = AuthorizationManager::request_matcher()
    .http_basic()  // Enable HTTP Basic
    .login_url("/login");
```

## Full Example

```rust
use actix_web::{get, App, HttpServer, HttpResponse, Responder};
use actix_security::secured;
use actix_security::http::security::{
    AuthenticatedUser, AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, PasswordEncoder, User,
};
use actix_security::http::security::middleware::SecurityTransform;

#[secured("USER")]
#[get("/api/data")]
async fn get_data(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Data for {}", user.get_username()))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let encoder = Argon2PasswordEncoder::new();

    HttpServer::new(move || {
        let enc = encoder.clone();
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(move || {
                        AuthenticationManager::in_memory_authentication()
                            .password_encoder(enc.clone())
                            .with_user(
                                User::with_encoded_password("api_user", enc.encode("api_secret"))
                                    .roles(&["USER".into()])
                            )
                    })
                    .config_authorizer(|| {
                        AuthorizationManager::request_matcher()
                            .http_basic()  // Enable HTTP Basic
                    })
            )
            .service(get_data)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Testing with cURL

```bash
# Using -u flag (automatic base64 encoding)
curl -u api_user:api_secret http://127.0.0.1:8080/api/data

# Manual header
curl -H "Authorization: Basic YXBpX3VzZXI6YXBpX3NlY3JldA==" http://127.0.0.1:8080/api/data
```

## Testing in Rust

```rust
use actix_web::test;
use base64::prelude::*;

fn basic_auth(username: &str, password: &str) -> String {
    let credentials = format!("{}:{}", username, password);
    format!("Basic {}", BASE64_STANDARD.encode(credentials))
}

#[actix_web::test]
async fn test_http_basic() {
    let app = create_test_app().await;

    let req = test::TestRequest::get()
        .uri("/api/data")
        .insert_header(("Authorization", basic_auth("api_user", "api_secret")))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
}
```

## 401 Response

When authentication fails, the server returns:

```
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="Restricted"
```

## Security Considerations

### Use HTTPS

HTTP Basic sends credentials in **base64 encoding** (not encryption). Always use HTTPS in production.

```rust
// In production, bind to HTTPS
HttpServer::new(|| App::new())
    .bind_openssl("0.0.0.0:443", ssl_builder)?
    .run()
    .await
```

### Every request costs a password check

A client sends its credentials with every request, and each one is checked against the stored hash. That check takes tens of milliseconds of CPU and megabytes of memory on purpose, and anyone can ask for one: made-up credentials on any path are enough.

`MemoryAuthenticator` and `UserDetailsAuthenticator` run the checks on Actix's blocking thread pool, not on the worker thread that received the request, and through a `PasswordCheckLimit`:

| | `PasswordCheckLimit::shared()` |
|---|---|
| Checks running at once | one per core of the machine |
| Checks waiting | sixteen per running check, 64 at least |
| Beyond that | the check is not made, the request is answered `503` |

A check that is not made accepts nothing, and it refuses nothing either: the credentials were not looked at. `SecurityTransform` answers `503 Service Unavailable` with `Retry-After: 1`, and the request reaches neither the authorizer nor a handler. A `401` would tell a browser to ask for the password again and a script that its credentials are wrong.

While the limit is full, a client with the right password gets the `503` too. One client that sends enough requests can keep it full: the rate limiter below is what stops it. `PasswordCheckLimit::refused()` counts the refusals, and with the `audit` feature a `PASSWORD_CHECK_REFUSED` warning is logged for the first refusal of each minute.

The shared limit holds for the whole process. To size it yourself, keep one limit in a `static` and give it to the authenticator; `SecurityTransform` builds one authenticator per worker thread, and a limit created in the factory would be one per worker.

```rust
use std::sync::LazyLock;
use actix_security::http::security::{AuthenticationManager, MemoryAuthenticator, PasswordCheckLimit};

// 4 checks at once, 32 waiting
static PASSWORD_CHECKS: LazyLock<PasswordCheckLimit> =
    LazyLock::new(|| PasswordCheckLimit::new(4, 32));

fn authenticator() -> MemoryAuthenticator {
    AuthenticationManager::in_memory_authentication()
        .password_check_limit(PASSWORD_CHECKS.clone())
    // .password_encoder(...).with_user(...)
}
```

The limit bounds what the checks cost the server. It does not slow down a client that guesses passwords, and it does not tell clients apart: put a [rate limiter](../features/rate-limiting.md) in front, registered after `SecurityTransform` so that it runs first and a throttled request reaches no password check.

```rust
App::new()
    .wrap(SecurityTransform::new() /* ... */)
    // The last middleware registered is the first to run
    .wrap(rate_limiter.clone())
```

### Limit the attempts on an account

Nothing counts the wrong passwords sent for an account unless the authenticator is given a login attempt guard. `AccountLockManager` (feature `account-lock`) is one: it locks an account after too many wrong passwords.

```rust
fn authenticator() -> MemoryAuthenticator {
    AuthenticationManager::in_memory_authentication()
        .login_attempt_guard(LOCKS.clone())
    // .password_encoder(...).with_user(...)
}
```

`LOCKS` is a `static`, for the same reason as the limit above. See [Account Locking](../features/account-locking.md#with-the-built-in-authenticators) for its configuration and for what a locked account is answered.

### Consider Token-Based Auth

For APIs, consider using:
- JWT tokens
- API keys
- OAuth2

HTTP Basic is simple but has limitations:
- Credentials sent with every request
- No built-in expiration
- Harder to revoke access

## Spring Security Comparison

**Spring Security:**
```java
@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .httpBasic(Customizer.withDefaults())
            .authorizeHttpRequests(auth -> auth
                .anyRequest().authenticated()
            );
        return http.build();
    }
}
```

**Actix Security:**
```rust
SecurityTransform::new()
    .config_authenticator(|| /* ... */)
    .config_authorizer(|| {
        AuthorizationManager::request_matcher()
            .http_basic()
    })
```

## Feature Flag

HTTP Basic authentication requires the `http-basic` feature flag:

```toml
[dependencies]
actix-security = { version = "0.5", features = ["http-basic"] }
```

This feature is enabled by default.
