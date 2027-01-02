# JWT Authentication

JSON Web Token (JWT) authentication for stateless API security.

## Overview

JWT authentication is ideal for:
- REST APIs
- Microservices
- Single Page Applications (SPAs)
- Mobile applications

## Feature Flag

Enable JWT support in your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["jwt"] }
```

## Quick Start

```rust
use actix_security::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security::http::security::middleware::SecurityTransform;

// `config_authenticator` takes a plain function, called once per worker thread
fn authenticator() -> JwtAuthenticator {
    // Configure JWT
    let config = JwtConfig::new("your-256-bit-secret-key-minimum!")
        .issuer("my-app")
        .audience("my-api")
        .expiration_hours(24);

    JwtAuthenticator::new(config)
}

// Use with SecurityTransform
App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(authenticator)
            .config_authorizer(|| AuthorizationManager::request_matcher())
    )
```

## Configuration Options

```rust
let config = JwtConfig::new("your-256-bit-secret-key-minimum!")
    // Algorithm (default: HS256)
    .algorithm(Algorithm::HS512)

    // Issuer claim validation
    .issuer("my-app")

    // Audience claim validation
    .audience("my-api")

    // Token expiration
    .expiration_secs(3600)      // or
    .expiration_hours(1)        // or
    .expiration_days(7)

    // Validation leeway (for clock skew)
    .leeway_secs(60)

    // Custom header (default: "Authorization")
    .header_name("X-Auth-Token")

    // Custom prefix (default: "Bearer ")
    .header_prefix("Token ");
```

### Secret length

`JwtConfig::new` panics when the HMAC secret is shorter than 32 bytes
(`MIN_SECRET_LEN`). A short secret can be brute-forced offline, so this is
treated as a startup misconfiguration. Load the secret from the environment
or a secret store rather than hard-coding it.

### Asymmetric keys

RSA, EC and EdDSA keys are given as PEM text. A service that only verifies
tokens uses the public key; one that signs them uses the private key:

```rust
// Verify RS256 tokens
let verifier = JwtConfig::with_rsa_public_key(&public_key_pem);

// Sign with the private key
let signer = JwtConfig::new(&private_key_pem).algorithm(Algorithm::RS256);
```

The key has to fit the algorithm. `JwtAuthenticator::new` and
`JwtTokenService::new` panic on a PEM key used with HS256, HS384 or HS512, and
on a secret used with any other algorithm. A public key used as an HMAC secret
would let anyone who has it sign tokens. HS256 is the default of
`JwtConfig::new`, so a PEM key passed to it needs a call to `algorithm`. An RSA
key of less than 2048 bits panics as well.

### Expiration validation

`exp` is required and `nbf` is enforced when present. The
`dangerous_disable_exp_validation()` switch turns off `exp` checking: every
access token ever signed with the secret then stays valid forever, and a
refresh token until its session ends, so keep it for offline debugging only.
The former name `disable_exp_validation()` is deprecated.

### Cryptographic backend

Tokens are signed and verified by [`jsonwebtoken`](https://docs.rs/jsonwebtoken)
12 with its `rust_crypto` backend, written in Rust. There is nothing to
install.

If another crate of your build enables the `aws_lc_rs` backend of
`jsonwebtoken`, both are compiled in and `jsonwebtoken` no longer chooses by
itself. This crate then installs `rust_crypto` for the whole process, the first
time it signs or verifies a token. To use `aws_lc_rs` instead, install it at the
start of `main`:

```rust
jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER
    .install_default()
    .expect("no provider installed yet");
```

`Algorithm` is re-exported from `actix_security::http::security::jwt`, so you
need `jsonwebtoken` in your own `Cargo.toml` only for its other types.

## Token Generation

### Generate Token for User

```rust
use actix_security::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security::http::security::User;

let config = JwtConfig::new("your-256-bit-secret-key-minimum!").expiration_hours(24);
let authenticator = JwtAuthenticator::new(config);

// Create user
let user = User::new("john".to_string(), "".to_string())
    .roles(&["USER".into()])
    .authorities(&["posts:read".into()]);

// Generate token
let token = authenticator.generate_token(&user)?;
// Returns: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
```

### Generate Token with Custom Claims

```rust
use actix_security::http::security::jwt::Claims;

let claims = Claims::new("john", 3600)
    .issuer("my-app")
    .audience("my-api")
    .roles(vec!["USER".to_string()])
    .authorities(vec!["posts:read".to_string()])
    .custom(serde_json::json!({
        "tenant_id": "acme",
        "department": "engineering"
    }));

let token = authenticator.generate_token_with_claims(&claims)?;
```

Claims without an issuer or an audience get the one set on `JwtConfig`, if any. A configured issuer or audience is required when the token is validated, so leave them unset unless the token is meant for another service.

## Token Validation

```rust
// Validate and get claims
let token_data = authenticator.validate_token(&token)?;
let claims = token_data.claims;

println!("Username: {}", claims.sub);
println!("Roles: {:?}", claims.roles);
println!("Expires: {}", claims.exp);
```

`validate_token` checks the signature, `exp`, `nbf`, and the configured
`iss` and `aud`, then accepts only access tokens: a refresh token presented
as a bearer token fails with `JwtError::WrongTokenType`. The decoding key
follows the configured algorithm, so an RS256 configuration created with
`JwtConfig::with_rsa_public_key` verifies RSA signatures directly.

## Token Service (Access + Refresh Tokens)

```rust
use actix_security::http::security::jwt::JwtTokenService;

let service = JwtTokenService::new(config)
    .refresh_expiration_days(7);

// Generate access token (short-lived)
let access_token = service.generate_token(&user)?;

// At login: an access token and the refresh token of a new session
let pair = service.generate_token_pair(&user)?;

// When the access token has expired: read whose refresh token it is, load
// that user again, then exchange the token for a new pair
let claims = service.validate_refresh_token(&refresh_token)?;
let user = load_user(&claims.sub).await?; // your user store
let new_pair = service.refresh_tokens_for(&refresh_token, &user)?;
```

Access and refresh tokens are not interchangeable. Both carry a `token_type`
claim (`"access"` or `"refresh"`); the middleware and `validate_token` accept
only access tokens, while `refresh_tokens_for` and `validate_refresh_token`
accept only refresh tokens. The claim is required: a token without it is
refused by both. Refresh tokens also carry the configured issuer and
audience.

### Reloading the user

`refresh_tokens_for` takes the user as the application knows them when the
refresh happens. Refuse the refresh when the account is gone or disabled. The
new access token carries the roles and authorities of the user you pass, so a
change of roles takes effect at the next refresh. A refresh token issued to
another user fails with `JwtError::SubjectMismatch`.

`refresh_tokens(&refresh_token)` is deprecated. It rebuilds the user from the
claims of the refresh token, so a removed or demoted user keeps the roles of
the login until the session ends.

### Session lifetime

The tokens obtained from one login form a session. A refresh token carries
the time of the login (`auth_time` claim) and passes it on to its successors.

| Setting | A refresh returns a refresh token that expires | The user logs in again |
|---------|------------------------------------------------|------------------------|
| default | when the one issued at login would have | one refresh token lifetime after the login |
| `.max_session_lifetime(d)` | a full lifetime later, but not later than `d` after the login | `d` after the login, or after one refresh token lifetime without a refresh |

```rust
use std::time::Duration;

// Refresh tokens of 7 days, renewed at each refresh, for 30 days at most
let service = JwtTokenService::new(config)
    .refresh_expiration_days(7)
    .max_session_lifetime(Duration::from_secs(30 * 24 * 3600));
```

A refresh token past its expiry, or whose session has ended, fails with
`JwtError::Expired`. The access tokens of a pair do not outlive the session
either.
`TokenPair::expires_in` and `refresh_expires_in` give the lifetimes the
tokens really have.

### Rotation, reuse detection and revocation

A refresh token is a signed JWT. On its own it works for whoever holds it, as
often as it is presented, until it expires. A `RefreshTokenStore` records the
one refresh token of each session that may still be exchanged:

```rust
use actix_security::http::security::{InMemoryRefreshTokenStore, JwtTokenService};
use std::sync::Arc;

let service = JwtTokenService::new(config)
    .refresh_expiration_days(7)
    .refresh_token_store(Arc::new(InMemoryRefreshTokenStore::new()));

// Logout: the session of this refresh token cannot be refreshed any more
service.revoke_refresh_token(&refresh_token)?;

// Password change, disabled account, reduced roles: every session of the user
service.revoke_user("alice")?;
```

With a store:

- each refresh token is exchanged once, and the exchange returns its
  successor;
- a refresh token presented a second time means two parties hold it. The
  exchange fails with `JwtError::Reused` and the session is revoked, so the
  successor fails as well, with `JwtError::Revoked`;
- a refresh token presented past its expiry ends its session too. With
  `max_session_lifetime` a session outlives its first tokens, and it is
  still open only if that token was exchanged: by its owner, who then holds
  a newer one, or by someone who took a copy. `validate_refresh_token` does
  this as well, which is the one case where it writes to the store;
- `revoke_refresh_token` and `revoke_user` end sessions before their time.
  `revoke_refresh_token` also takes a refresh token that has expired.
  Access tokens already issued work until they expire, so keep them short.

What to know before turning it on:

- A refresh token the store does not know fails with `JwtError::Revoked`:
  one issued before the store was configured, by an instance that does not
  share the store, or before a restart with `InMemoryRefreshTokenStore`. For
  several instances, implement `RefreshTokenStore` over a shared database or
  cache. Its `rotate` has to be atomic. The trait, `Rotation` and `JwtError`
  are in `actix_security::http::security::jwt`.
- A client that sends the same refresh token twice loses its session: two
  tabs refreshing at the same moment, or a retry after a lost response. Make
  the client send one refresh at a time.
- `InMemoryRefreshTokenStore` holds 20 sessions per user (one more revokes
  the least recently used) and 100,000 in all (past that, logins fail with
  `JwtError::Store`). `maximum_per_user` and `maximum_entries` change the
  limits.
- Without a store, `revoke_refresh_token` and `revoke_user` fail with
  `JwtError::Store`, and a stolen refresh token works until the session
  ends.

Answer every refused refresh the same way, with a 401 that does not say
which check failed. `JwtError::Store` is the exception: the store failed
and nothing was decided about the token, so answer 503 and let the client
try again.

## Complete Example

### Login Endpoint

```rust
use actix_web::{post, web, HttpResponse, Responder};
use actix_security::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security::http::security::{MemoryAuthenticator, PasswordCheckError};

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

#[post("/auth/login")]
async fn login(
    form: web::Json<LoginRequest>,
    authenticator: web::Data<JwtAuthenticator>,
    users: web::Data<MemoryAuthenticator>,
) -> impl Responder {
    // Validate credentials. An unknown user and a wrong password get the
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

    // Generate token
    match authenticator.generate_token(&user) {
        Ok(token) => HttpResponse::Ok().json(LoginResponse {
            access_token: token,
            token_type: "Bearer".to_string(),
            expires_in: 3600,
        }),
        Err(_) => HttpResponse::InternalServerError().body("Token generation failed"),
    }
}
```

The handler takes both authenticators from the application data: wrap each in `web::Data` once, before `HttpServer::new`, and give every `App` a clone with `.app_data(...)`.

### Protected Endpoint

```rust
use actix_security::secured;
use actix_security::http::security::AuthenticatedUser;

#[secured("USER")]
#[get("/api/profile")]
async fn profile(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "username": user.get_username(),
        "roles": user.get_roles(),
    }))
}
```

### Client Usage

```bash
# Login
curl -X POST http://localhost:8080/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "john", "password": "secret"}'

# Response: {"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 3600}

# Access protected resource
curl http://localhost:8080/api/profile \
  -H "Authorization: Bearer eyJ..."
```

## JWT Claims Structure

```json
{
  "sub": "username",
  "iss": "my-app",
  "aud": "my-api",
  "exp": 1735689600,
  "iat": 1735686000,
  "roles": ["USER", "ADMIN"],
  "authorities": ["posts:read", "posts:write"],
  "token_type": "access"
}
```

## Algorithms

Supported algorithms:

| Algorithm | Description |
|-----------|-------------|
| `HS256` | HMAC-SHA256 (default) |
| `HS384` | HMAC-SHA384 |
| `HS512` | HMAC-SHA512 |
| `RS256` | RSA-SHA256 |
| `RS384` | RSA-SHA384 |
| `RS512` | RSA-SHA512 |
| `ES256` | ECDSA-SHA256 |
| `ES384` | ECDSA-SHA384 |

## Security Best Practices

1. **Use strong secrets** - At least 256 bits (32 bytes) for HMAC; shorter secrets are rejected at startup
2. **Set appropriate expiration** - Short-lived tokens (15 min - 1 hour)
3. **Use HTTPS** - Always transmit tokens over HTTPS
4. **Validate claims** - Always validate issuer and audience
5. **Store tokens securely** - Never store in localStorage for web apps
6. **Implement token refresh** - Use refresh tokens for long sessions; they are only accepted by `refresh_tokens_for`. Configure a `RefreshTokenStore` so that a stolen refresh token is detected and a logout revokes the session
7. **Never disable expiration** - `dangerous_disable_exp_validation()` is for offline debugging only

## Spring Security Comparison

**Spring Security:**
```java
@Bean
public JwtDecoder jwtDecoder() {
    return NimbusJwtDecoder.withSecretKey(secretKey).build();
}

@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
    return http.build();
}
```

**Actix Security:**
```rust
let config = JwtConfig::new("your-256-bit-secret-key-minimum!")
    .issuer("my-app")
    .expiration_hours(1);

fn authenticator() -> JwtAuthenticator {
    JwtAuthenticator::new(
        JwtConfig::new("your-256-bit-secret-key-minimum!")
            .issuer("my-app")
            .expiration_hours(1),
    )
}

SecurityTransform::new()
    .config_authenticator(authenticator)
    // `401` with `WWW-Authenticate: Bearer` for a request without a valid token
    .config_authorizer(|| AuthorizationManager::request_matcher().bearer_challenge())
```
