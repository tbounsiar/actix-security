# Custom Authenticators

Create custom authenticators for database-backed user stores, OAuth, JWT, and more.

## Implementing the Authenticator Trait

`Authenticator` builds the user from the request alone, on the worker thread that received it. Implement it when that takes no I/O and no password check: a signed token, a key looked up in memory, a session.

```rust
use actix_security::http::security::User;
use actix_web::dev::ServiceRequest;

pub trait Authenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User>;
}
```

Users and password hashes kept in a database need both. Implement `UserDetailsService` and let `UserDetailsAuthenticator` check the password, or implement `AsyncAuthenticator` yourself: see [Async Authenticators](#async-authenticators).

## Example: JWT Authentication

This uses the `jsonwebtoken` crate directly, with one of its two backends enabled: `jsonwebtoken = { version = "12", features = ["rust_crypto"] }`.

```rust
use actix_security::http::security::{Authenticator, User};
use actix_web::dev::ServiceRequest;
use jsonwebtoken::{decode, DecodingKey, Validation};

#[derive(Clone)]
pub struct JwtAuthenticator {
    secret: String,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,  // username
    roles: Vec<String>,
    authorities: Vec<String>,
    exp: usize,
}

impl Authenticator for JwtAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Extract Bearer token
        let auth_header = req.headers().get("Authorization")?.to_str().ok()?;
        let token = auth_header.strip_prefix("Bearer ")?;

        // Decode and validate JWT
        let token_data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()).ok()?,
            &Validation::default(),
        ).ok()?;

        let claims = token_data.claims;

        // Build User from claims. A token carries no password.
        Some(
            User::new(claims.sub, String::new())
                .roles(&claims.roles)
                .authorities(&claims.authorities),
        )
    }
}
```

## Example: API Key Authentication

```rust
use actix_security::http::security::{Authenticator, User};
use actix_web::dev::ServiceRequest;
use std::collections::HashMap;

#[derive(Clone)]
pub struct ApiKeyAuthenticator {
    api_keys: HashMap<String, User>,  // API key -> User
}

impl ApiKeyAuthenticator {
    pub fn new() -> Self {
        let mut api_keys = HashMap::new();

        // Register API keys
        api_keys.insert(
            "sk_live_abc123".to_string(),
            User::new("service_a".to_string(), String::new())
                .roles(&["SERVICE".into()])
                .authorities(&["api:read".into(), "api:write".into()]),
        );

        Self { api_keys }
    }
}

impl Authenticator for ApiKeyAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Check X-API-Key header
        let api_key = req.headers()
            .get("X-API-Key")?
            .to_str()
            .ok()?;

        self.api_keys.get(api_key).cloned()
    }
}
```

## Example: Session-Based Authentication

```rust
use actix_security::http::security::{Authenticator, User};
use actix_session::SessionExt;
use actix_web::dev::ServiceRequest;

#[derive(Clone)]
pub struct SessionAuthenticator {
    user_service: UserService,  // Your user service
}

impl Authenticator for SessionAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Get session
        let session = req.get_session();

        // Get user ID from session
        let user_id: i64 = session.get("user_id").ok()??;

        // Look the user up in memory. A database query belongs in an
        // async authenticator (see below)
        self.user_service.find_by_id(user_id)
    }
}
```

## Combining Multiple Authenticators

`DelegatingAuthenticator` tries several authenticators in the order they were added, and the first user returned wins:

```rust
use actix_security::http::security::DelegatingAuthenticator;

fn authenticator() -> DelegatingAuthenticator {
    DelegatingAuthenticator::new()
        .add_authenticator(JwtAuthenticator { secret: jwt_secret() })
        .add_authenticator(ApiKeyAuthenticator::new())
}
```

See [Combining Authenticators](#combining-authenticators) for what happens when a delegate rejects the credentials.

## Using with SecurityTransform

`config_authenticator` takes a plain function, which the middleware calls once per worker thread. It cannot capture a variable: read the secret from your configuration inside it.

```rust
use actix_security::http::security::middleware::SecurityTransform;

fn authenticator() -> JwtAuthenticator {
    JwtAuthenticator { secret: jwt_secret() }
}

App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(authenticator)
            .config_authorizer(|| {
                AuthorizationManager::request_matcher()
                    // No http_basic() needed for JWT
            })
    )
```

## Async Authenticators

`Authenticator::get_user` is synchronous and runs on the worker thread that received the request. When authentication needs I/O (a database, an LDAP server, a remote identity provider) or a password check, implement `AsyncAuthenticator` instead. `SecurityTransform` awaits it before calling the authorizer, so waiting does not block the worker thread. A password check is CPU work, not I/O: hand it to `PasswordCheckLimit::run`, as `MemoryAuthenticator` and `UserDetailsAuthenticator` do, and never call `PasswordEncoder::matches` in `get_user`.

```rust
pub trait AsyncAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>>;
}
```

Every `Authenticator` implements `AsyncAuthenticator` through a blanket implementation, so existing synchronous authenticators keep working unchanged.

```rust
use actix_security::http::security::{AsyncAuthenticator, User};
use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;
use std::sync::Arc;

#[derive(Clone)]
pub struct TokenAuthenticator {
    store: Arc<TokenStore>, // your async client
}

impl AsyncAuthenticator for TokenAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        // Copy what the future needs before it is built: it cannot borrow `req`.
        let token = req
            .headers()
            .get("X-Token")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let store = Arc::clone(&self.store);

        Box::pin(async move {
            let token = token?;
            // A lookup error is treated like a wrong token.
            store.find_user_by_token(&token).await.ok().flatten()
        })
    }
}
```

Rules:

- The future is `'static`. Copy headers, cookies or query values out of the request first, and keep shared state (pools, clients) behind an `Arc`.
- The future does not have to be `Send`. Actix Web runs it on the worker thread that received the request.
- Await only I/O inside the future. CPU-heavy work still runs on the worker thread and stalls its other connections. Check a password with `PasswordCheckLimit::shared().run(move || encoder.matches(&password, &hash))`: it runs on the blocking pool and bounds how many checks run and wait. Move other CPU-heavy work there with `actix_web::web::block`.
- Resolve to `None` for a missing credential and for any failure: wrong credentials, a storage error, an unreachable backend. The request then continues as anonymous and the authorizer denies it wherever a user is required.
- The exception is a server too busy to look at the credentials, such as a password check that `PasswordCheckLimit` refused: those credentials may be right. Take `AuthenticationUnavailable::of(req)` before building the future and call `report()` on it: the request is answered `503` with `Retry-After` and reaches neither the authorizer nor a handler.
- Report only a refusal decided on the load of the server. A failure met while looking the account up or checking its password (a storage error, a check that did not finish) may come from that one account: answered `503` where the others get `401`, it tells the account apart. Log it and resolve to `None`, as the authenticators of this crate do.
- For HTTP Basic, `actix_security::http::security::http_basic::basic_credentials(req)` returns the owned `(username, password)` pair (feature `http-basic`).

Plug it in like any other authenticator:

```rust
fn authenticator() -> TokenAuthenticator {
    TokenAuthenticator { store: token_store() }
}

SecurityTransform::new()
    .config_authenticator(authenticator)
    .config_authorizer(authorizer)
```

The library ships five async authenticators:

| Type | Credentials | Features |
|------|-------------|----------|
| `MemoryAuthenticator` | HTTP Basic, checked against users kept in memory | `http-basic` |
| `UserDetailsAuthenticator` | HTTP Basic, checked through a `UserDetailsService` | `user-details`, `http-basic` |
| `LdapAuthenticator` | HTTP Basic, bound against the directory | `ldap`, `http-basic` |
| `AsyncApiKeyAuthenticator` | API key, loaded from an `AsyncApiKeyRepository` | `api-key` |
| `BearerTokenAuthenticator` | Bearer token, validated against a JWK Set or by introspection | `resource-server` |

### Database Users with UserDetailsService

Implement `UserDetailsService` for your store and give a `UserDetailsAuthenticator` to `SecurityTransform`. It reads the `Authorization: Basic` header, loads the user and checks the password with the encoder. An unknown user costs the same password check as a known one, and a storage error leaves the request anonymous. The password check runs on Actix's blocking thread pool, so a flood of made-up Basic credentials does not stall the worker threads, and through a `PasswordCheckLimit`, so it does not start hundreds of checks either: past the limit the request is answered `503` (see [Every request costs a password check](./http-basic.md#every-request-costs-a-password-check)), and while the limit is full the store is not asked for the user. The limit covers the checks, not the lookups: give the store a connection pool with a timeout. Called from a login handler, `authenticate` returns `UserDetailsError::Overloaded` when the check was refused: answer 503, the credentials may be right.

Nothing counts the wrong passwords sent for an account unless the authenticator is given a guard with `login_attempt_guard`, such as an `AccountLockManager` (see [Account Locking](../features/account-locking.md#with-the-built-in-authenticators)). The guard counts by the username of the `User` the store returned: build it from the stored name, not from the argument of `load_user_by_username`. That name is the principal: the failed logins, the sessions of the registry and the cached users are kept by it, and a user built from the typed name gets one of each per spelling. A login handler calls `authenticate_from` with the [address of the client](../features/account-locking.md#the-address-of-the-client): `authenticate` gives the guard none.

```rust
use actix_security::http::security::{
    Argon2PasswordEncoder, User, UserDetailsAuthenticator, UserDetailsError, UserDetailsService,
};
use async_trait::async_trait;

#[derive(Clone)]
struct PgUserDetailsService {
    pool: sqlx::PgPool,
}

#[async_trait]
impl UserDetailsService for PgUserDetailsService {
    async fn load_user_by_username(&self, username: &str) -> Result<Option<User>, UserDetailsError> {
        // Query the user row and build a `User` with its stored username, its
        // encoded password and its roles.
        // Map driver errors to UserDetailsError::StorageError.
    }
}

fn authenticator() -> UserDetailsAuthenticator<PgUserDetailsService, Argon2PasswordEncoder> {
    UserDetailsAuthenticator::new(PgUserDetailsService { pool: pool() }, Argon2PasswordEncoder::new())
}

SecurityTransform::new()
    .config_authenticator(authenticator)
    .config_authorizer(|| AuthorizationManager::request_matcher().http_basic())
```

`config_authenticator` takes a plain `fn`, called once per worker when the middleware is built, so `pool()` has to return a shared pool (for example from a `std::sync::OnceLock`). `UserDetailsAuthenticator::new` hashes one random password to build the dummy hash used for unknown users; that cost is paid once per worker, not per request.

`CachingUserDetailsService::new(service)` keeps the loaded users for five minutes, or the time given with `ttl`. It caches a user under the username the store returned. `change_password`, `update_user` and `delete_user` called on it drop that entry, whichever spelling they are given. After a write made elsewhere, call `invalidate(username)`; it asks the store which user the name stands for, and drops the whole cache when the store does not know the name any more. `load_user_fresh(username)` never answers from the cache: it asks the store, then keeps the user it got in place of the cached one. When the store has no such user or refuses the account, it drops the entry under `username`; a user cached under another spelling stays until it expires. The login by one-time token loads the user with it when a link is used; password logins read the cache.

### Combining Authenticators

`SecurityTransform` takes one authenticator. To accept several kinds of credentials, for example a session for the browser and HTTP Basic checked against the database for scripts, wrap them in a `DelegatingAuthenticator`. It accepts sync `Authenticator`s and async ones alike. The example below needs the `session`, `user-details` and `http-basic` features.

```rust
use actix_security::http::security::{
    Argon2PasswordEncoder, DelegatingAuthenticator, SessionAuthenticator, SessionConfig,
    UserDetailsAuthenticator,
};

fn authenticator() -> DelegatingAuthenticator {
    DelegatingAuthenticator::new()
        .add_authenticator(SessionAuthenticator::new(SessionConfig::new()))
        .add_authenticator(UserDetailsAuthenticator::new(
            PgUserDetailsService { pool: pool() },
            Argon2PasswordEncoder::new(),
        ))
}

SecurityTransform::new()
    .config_authenticator(authenticator)
    .config_authorizer(authorizer)
```

The delegates run in the order they were added. A delegate is called only once every earlier one has resolved to `None`, and the first user returned wins, so a request with a valid session never reaches the database. When every delegate resolves to `None` the request is anonymous, or answered `503` if one of them reported through `AuthenticationUnavailable` that it was too busy to check the credentials. Rejected credentials do not stop the chain: a forged session cookie still lets the next delegate check the `Authorization` header. Put the cheapest check first, and give each delegate a different credential to look for.

Each delegate gets a `ServiceRequest` without a payload, built from the same `HttpRequest`: headers, cookies, extensions and peer address are all there. Do not keep a clone of the request (`req.request().clone()`) after your future resolves, for example in a spawned task. Actix's router panics if the request is still shared when it routes it.

This is Spring Security's `ProviderManager` (`DelegatingReactiveAuthenticationManager` on the reactive stack). There is no parent manager: add a `DelegatingAuthenticator` as a delegate of another one to get the same effect.

## Best Practices

### 1. Handle Errors Gracefully

```rust
fn get_user(&self, req: &ServiceRequest) -> Option<User> {
    // Return None on any error - don't panic
    let header = req.headers().get("Authorization")?;
    let header_str = header.to_str().ok()?;  // Use ok()? for Result
    // ...
}
```

### 2. Use Constant-Time Comparison

```rust
use subtle::ConstantTimeEq;

fn verify_api_key(provided: &str, expected: &str) -> bool {
    provided.as_bytes().ct_eq(expected.as_bytes()).into()
}
```

### 3. Log Security Events

```rust
fn get_user(&self, req: &ServiceRequest) -> Option<User> {
    let result = self.do_authenticate(req);

    // `{:?}` escapes line breaks: a value taken from the request cannot
    // forge a log line
    match &result {
        Some(user) => log::info!("User {:?} authenticated", user.get_username()),
        None => log::warn!("Authentication failed for request to {:?}", req.path()),
    }

    result
}
```

### 4. Rate Limit Authentication

Consider rate limiting authentication attempts to prevent brute force attacks.

## Spring Security Comparison

**Spring Security:**
```java
@Component
public class CustomAuthenticationProvider implements AuthenticationProvider {
    @Override
    public Authentication authenticate(Authentication authentication) {
        String username = authentication.getName();
        String password = authentication.getCredentials().toString();

        // Your authentication logic

        return new UsernamePasswordAuthenticationToken(
            username, password, authorities);
    }
}
```

**Actix Security:**
```rust
impl Authenticator for CustomAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Your authentication logic
        Some(User::new(/* ... */))
    }
}
```
