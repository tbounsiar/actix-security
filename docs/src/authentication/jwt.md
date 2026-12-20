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
actix-security = { version = "0.5", features = ["jwt"] }
```

## Quick Start

```rust
use actix_security::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security::http::security::middleware::SecurityTransform;

// Configure JWT
let config = JwtConfig::new("your-256-bit-secret-key-minimum!")
    .issuer("my-app")
    .audience("my-api")
    .expiration_hours(24);

let authenticator = JwtAuthenticator::new(config);

// Use with SecurityTransform
App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(move || authenticator.clone())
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

### Expiration validation

`exp` is required and `nbf` is enforced when present. The
`dangerous_disable_exp_validation()` switch turns off `exp` checking: every
token ever signed with the secret then stays valid forever, so keep it for
offline debugging only. The former name `disable_exp_validation()` is
deprecated.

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

// Generate refresh token (long-lived, token_type = "refresh")
let refresh_token = service.generate_refresh_token(&user)?;

// Or both at once
let pair = service.generate_token_pair(&user)?;

// Exchange a refresh token for a new pair; access tokens are rejected here
let new_pair = service.refresh_tokens(pair.refresh_token.as_deref().unwrap())?;
```

Access and refresh tokens are not interchangeable. Both carry a `token_type`
claim (`"access"` or `"refresh"`); the middleware and `validate_token` accept
only access tokens, while `refresh_tokens` and `validate_refresh_token`
accept only refresh tokens. Refresh tokens also carry the configured issuer
and audience and the user's roles and authorities, so the refreshed access
token keeps the same permissions. Tokens issued without a `token_type` claim
are treated as access tokens.

## Complete Example

### Login Endpoint

```rust
use actix_web::{post, web, HttpResponse, Responder};
use actix_security::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security::http::security::{
    AuthenticationManager, Argon2PasswordEncoder, PasswordEncoder, User
};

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
    // Validate credentials
    let user = match users.find_user(&form.username) {
        Some(u) if encoder.matches(&form.password, u.get_password()) => u,
        _ => return HttpResponse::Unauthorized().body("Invalid credentials"),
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
6. **Implement token refresh** - Use refresh tokens for long sessions; they are only accepted by `refresh_tokens`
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

let authenticator = JwtAuthenticator::new(config);

SecurityTransform::new()
    .config_authenticator(move || authenticator.clone())
```
