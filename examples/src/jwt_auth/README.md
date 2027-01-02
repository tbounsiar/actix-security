# JWT Authentication Example

This example demonstrates JWT (JSON Web Token) authentication using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = { version = "4", features = ["secure-cookies"] }  # Key, for the random secret
actix-security = { version = "0.10", features = ["jwt", "user-details", "argon2"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
base64 = "0.22"
log = "0.4"
env_logger = "0.11"
```

## Features

- JWT token generation and validation
- Access token and refresh token support
- Refresh tokens that work once, and a logout that revokes them
- Configurable token expiration
- Role and authority extraction from claims
- Bearer token authentication through `SecurityTransform`
- Password checks off the worker threads, at the same cost for an unknown user

## Running the Example

```bash
cargo run -p actix-security-examples --bin jwt_auth
```

The tokens are signed with the secret in `JWT_SECRET`, at least 32 bytes long. Without this variable the example signs with a random secret, which it says at startup: the tokens then stop working when it restarts.

```bash
JWT_SECRET=$(openssl rand -base64 48) cargo run -p actix-security-examples --bin jwt_auth
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Authorization | Description |
|----------|--------|---------------|-------------|
| `/` | GET | None | List of the endpoints |
| `/login` | POST | None | Get JWT token |
| `/api/me` | GET | Bearer token | Username, roles and authorities of the token |
| `/refresh` | POST | Refresh token | Refresh access token |
| `/logout` | POST | Refresh token | End the session of the refresh token |

## Test Users

| Username | Password | Roles | Authorities |
|----------|----------|-------|-------------|
| admin | admin | ADMIN, USER | users:read, users:write |
| user | user | USER | users:read |

## Testing

### Get a JWT Token

```bash
# Login and get token
curl -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "admin"}'

# Response
{
  "access_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
  "refresh_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
  "token_type": "Bearer",
  "expires_in": 3600
}
```

### Use the Token

```bash
# Store the token
TOKEN="eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9..."

# Access protected endpoint
curl http://localhost:8080/api/me \
  -H "Authorization: Bearer $TOKEN"
```

The example has no endpoint restricted to a role: `/api/me` returns the roles and authorities that the token carries.

### Without Token (401 Unauthorized)

```bash
curl -i http://localhost:8080/api/me
# Returns 401 Unauthorized, with WWW-Authenticate: Bearer
```

### Refresh and Log Out

```bash
# Exchange the refresh token for a new pair. The same one again gives 401
# and ends the session
curl -X POST http://localhost:8080/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<refresh token>"}'

# Log out (204): the refresh token stops working. An access token already
# issued works until it expires, an hour at most
curl -X POST http://localhost:8080/logout \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"<refresh token>"}'
```

## Code Overview

```rust
// One configuration for the login, which signs the tokens, and for the
// middleware, which checks them. `signing_secret` reads JWT_SECRET. The
// secret must be at least 32 bytes; JwtConfig::new panics otherwise.
static JWT_CONFIG: LazyLock<JwtConfig> = LazyLock::new(|| {
    JwtConfig::new(&signing_secret())
        .issuer("actix-security-example")
        .audience("api-users")
        .expiration_secs(3600)
});

// JWT token service. Refresh tokens last 7 days and a refresh gives a new
// one, for 30 days after the login at most. The store makes each refresh
// token work once and lets a logout revoke the session.
let token_service = JwtTokenService::new(JWT_CONFIG.clone())
    .refresh_expiration_days(7)
    .max_session_lifetime(Duration::from_secs(30 * 24 * 3600))
    .refresh_token_store(Arc::new(InMemoryRefreshTokenStore::new()));

// Login: the check runs off the worker thread
let user = users.authenticate(&username, &password).await?;
let pair = token_service.generate_token_pair(&user)?;

// Refresh tokens carry token_type = "refresh": the middleware rejects them.
// To exchange one, read whose it is, load that user again, then ask for a
// new pair.
let claims = token_service.validate_refresh_token(&refresh_token)?;
let user = users.service().load_user_by_username(&claims.sub).await?;
// ... refused when the user is gone, see main.rs
let new_pair = token_service.refresh_tokens_for(&refresh_token, &user)?;

// Logout
token_service.revoke_refresh_token(&refresh_token)?;

// The middleware reads the user from the token
fn jwt_authenticator() -> JwtAuthenticator {
    JwtAuthenticator::new(JWT_CONFIG.clone())
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .any_request(Access::new().authenticated())
}

web::scope("/api")
    .wrap(SecurityTransform::new()
        .config_authenticator(jwt_authenticator)
        .config_authorizer(authorizer))
    .service(me)

#[get("/me")]
async fn me(user: AuthenticatedUser) -> impl Responder { ... }
```

## Before Production

- Set `JWT_SECRET` from a secret store, and refuse to start without it. Whoever has the secret can log in as anyone.
- `InMemoryRefreshTokenStore` lives in the process: a restart ends the sessions, and several instances need a `RefreshTokenStore` over a shared store.
- Serve the application over HTTPS, and load the users from a store.
- Nothing here limits the password guesses: see [security_complete](../security_complete/README.md).

## Token Structure

JWT tokens contain three parts separated by dots:
- **Header**: Algorithm and token type
- **Payload**: Claims (sub, roles, authorities, exp, iat, iss, aud, token_type)
- **Signature**: Verification signature

Example decoded payload:
```json
{
  "sub": "admin",
  "roles": ["ADMIN", "USER"],
  "authorities": ["users:read", "users:write"],
  "exp": 1699999999,
  "iat": 1699996399,
  "iss": "actix-security-example",
  "aud": "api-users",
  "token_type": "access"
}
```

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/**").authenticated()
                .anyRequest().permitAll())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt());
        return http.build();
    }
}
```

## Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `secret` | HMAC secret key (min 32 bytes) | Required |
| `issuer` | Token issuer (iss claim) | None |
| `audience` | Token audience (aud claim) | None |
| `expiration` | Token lifetime | 1 hour |
| `algorithm` | Signing algorithm | HS256 |

## Related Examples

- [Basic Auth](../basic_auth/README.md) - HTTP Basic authentication
- [Session Auth](../session_auth/README.md) - Session-based authentication
- [OIDC Keycloak](../oidc_keycloak/README.md) - OpenID Connect with Keycloak
