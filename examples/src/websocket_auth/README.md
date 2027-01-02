# WebSocket Authentication Example

This example demonstrates WebSocket security with JWT authentication and CSWSH prevention.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = { version = "4", features = ["secure-cookies"] }  # Key, for the random secret
actix-ws = "0.5"
actix-security = { version = "0.10", features = ["websocket", "jwt", "argon2"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
futures-util = "0.3"
base64 = "0.22"
log = "0.4"
env_logger = "0.11"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- JWT authentication during WebSocket handshake
- Origin validation (CSWSH prevention)
- Role and authority checks
- User context available in WebSocket connection
- Browser test page included

## Running the Example

```bash
cargo run -p actix-security-examples --bin websocket_auth
```

The tokens are signed with the secret in `JWT_SECRET`, at least 32 bytes long. Without this variable the example signs with a random secret, which it says at startup: the tokens then stop working when it restarts.

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | API documentation |
| `/login` | POST | Get JWT token |
| `/ws` | WebSocket | Origin, user and `ws:connect` authority checked one by one |
| `/ws/config` | WebSocket | The same checks with `WebSocketSecurityConfig` |
| `/ws/public` | WebSocket | Public WebSocket (origin check only) |
| `/test` | GET | Browser test page |
| `/style.css` | GET | Style sheet of the examples, public |

## Test Users

| Username | Password | Roles | Authorities |
|----------|----------|-------|-------------|
| admin | admin | ADMIN, USER | ws:connect, ws:admin |
| user | user | USER | ws:connect |
| guest | guest | GUEST | (none: `/ws` and `/ws/config` answer `403`) |

## Testing

### Using websocat

```bash
# Install websocat
cargo install websocat

# Get JWT token (needs jq)
TOKEN=$(curl -s -X POST http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}' | jq -r '.token')

# Connect to secure WebSocket
websocat "ws://localhost:8080/ws" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Origin: http://localhost:8080"

# Connect to public WebSocket
websocat "ws://localhost:8080/ws/public" \
  -H "Origin: http://localhost:8080"
```

### Using a Browser

Open http://localhost:8080/test. Click "Connect to /ws/public" and send messages.

A page cannot set the `Authorization` header of a WebSocket, so it only reaches the public endpoint, as `anonymous`: "Send Admin Command" is refused, whoever logs in on the page. "Login" gives a token, with the `websocat` command that connects to `/ws` with it. Sent there with the token of `admin`, `admin-command` is accepted.

An application whose pages need `/ws` authenticates the handshake with its session cookie, which the browser sends by itself. The origin check is then what keeps the other sites out. Do not put the token in the URL: it ends up in the logs.

## Security Features

### CSWSH Prevention

Cross-Site WebSocket Hijacking is prevented by validating the `Origin` header. A handshake from another origin, another port of `localhost` included, or without an origin gets `403`:

```rust
let origins = OriginValidator::new(&["http://localhost:8080", "http://127.0.0.1:8080"]);
```

### JWT Validation

`SecurityTransform` validates the token of the `Authorization` header and gives its user to the handlers. There are no URL rules: each WebSocket handler checks the user itself.

```rust
fn jwt_authenticator() -> JwtAuthenticator {
    JwtAuthenticator::new(JWT_CONFIG.clone())
}

App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(jwt_authenticator)
        .method_security_only(),
)
```

### Authority Checks

Connecting needs an authority. A message that needs a role checks it on its own: `admin-command` is refused to `user`.

```rust
#[get("/ws")]
async fn ws_handler(
    req: HttpRequest,
    stream: web::Payload,
    origins: web::Data<OriginValidator>,
) -> Result<HttpResponse, actix_web::Error> {
    // 403 for the origin, 401 without a user, 403 without the authority
    let user =
        WebSocketUser::extract_with_origin(&req, &origins)?.require_authority("ws:connect")?;

    echo(&req, stream, Some(user.into_inner()))
}
```

`WebSocketSecurityConfig` describes the same checks once:

```rust
let ws_config = WebSocketSecurityConfig::new()
    .allowed_origins(vec!["http://localhost:8080".into(), "http://127.0.0.1:8080".into()])
    .require_authentication(true)
    .required_authorities(vec!["ws:connect".into()]);

// In the handler
let user = config.validate_upgrade(&req)?.into_user();
```

## Before Production

- Set `JWT_SECRET` from a secret store, and refuse to start without it.
- List the `https://` origins of the application, and use `wss://`.
- A connection keeps the user of its handshake until it closes, even when the token expires or the user loses a role. Close the connections that must not outlive the token.
- Load the users from a store instead of writing them in the source.
- Nothing here limits the password guesses: see [security_complete](../security_complete/README.md).

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `WebSocketSecurityConfigurer` | `WebSocketSecurityConfig` |
| `AbstractSecurityWebSocketMessageBrokerConfigurer` | Security middleware + `OriginValidator` |
| `@PreAuthorize` on message handlers | Manual checks in handler |
| CORS/Origin checking | `OriginValidator` |

## Related Examples

- [JWT Authentication](../jwt_auth/README.md) - JWT token-based auth
- [Session Authentication](../session_auth/README.md) - Cookie-based sessions
- [API Key Authentication](../api_key_auth/README.md) - Service-to-service auth
