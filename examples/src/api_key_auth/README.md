# API Key Authentication Example

This example demonstrates API Key authentication for service-to-service communication and public APIs.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["api-key"] }
serde_json = "1"
env_logger = "0.11"
```

## Features

- API Key authentication from two headers (`X-API-Key`, then `Authorization: ApiKey`)
- In-memory API key repository
- Role and authority-based access control
- Key metadata, expiration, and enabled/disabled state

## Running the Example

```bash
cargo run -p actix-security-examples --bin api_key_auth
```

The server will start at `http://localhost:8080`.

## API Keys

| Key | Roles | Authorities |
|-----|-------|-------------|
| `sk_live_abc123` | API_USER | api:read |
| `sk_live_write_key` | API_USER | api:read, api:write |
| `sk_live_admin_key` | API_USER, ADMIN | api:read, api:write, api:admin |
| `sk_test_temp_key` | API_USER | api:read (expires in 24h) |
| `sk_disabled_key` | API_USER | - (disabled) |

Requests are authenticated as the owner of the key (`service-a@example.com` for the first one). The name of a key is only a label.

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `/public` | None | Public endpoint |
| `/health` | None | Health check |
| `/api/data` | Role: API_USER | Protected API data |
| `/api/admin` | Role: ADMIN | Admin-only endpoint |
| `/api/me` | Role: API_USER | Owner, roles and authorities of the key |

## Testing

### Using curl

```bash
# Public endpoint (no auth needed)
curl http://127.0.0.1:8080/public

# With API key in header (recommended)
curl -H "X-API-Key: sk_live_abc123" http://127.0.0.1:8080/api/data

# With API key in Authorization header
curl -H "Authorization: ApiKey sk_live_abc123" http://127.0.0.1:8080/api/data

# Without a key (401 Unauthorized)
curl -i http://127.0.0.1:8080/api/data

# Admin endpoint (requires ADMIN role)
curl -H "X-API-Key: sk_live_admin_key" http://127.0.0.1:8080/api/admin

# Regular key accessing admin (403 Forbidden)
curl -i -H "X-API-Key: sk_live_abc123" http://127.0.0.1:8080/api/admin

# Disabled key (401 Unauthorized)
curl -i -H "X-API-Key: sk_disabled_key" http://127.0.0.1:8080/api/data
```

## Code Overview

```rust
// One repository for all the worker threads
static REPOSITORY: LazyLock<Arc<InMemoryApiKeyRepository>> = LazyLock::new(|| {
    Arc::new(InMemoryApiKeyRepository::new()
        .with_key(ApiKey::new("sk_live_abc123")
            .name("Production API Key")
            .owner("service-a@example.com")
            .roles(vec!["API_USER".into()])
            .authorities(vec!["api:read".into()])))
});

fn authenticator() -> ApiKeyAuthenticator<InMemoryApiKeyRepository> {
    ApiKeyAuthenticator::with_shared_repository(REPOSITORY.clone()).config(
        ApiKeyConfig::new()
            .add_location(ApiKeyLocation::header("X-API-Key"))
            .add_location(ApiKeyLocation::authorization("ApiKey")),
    )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        // 401 for a request without a valid key
        .bearer_challenge()
        .add_matcher("/api/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().roles(vec!["API_USER"]))
}

App::new()
    // Public routes: outside the scope, and before it
    .service(public_endpoint)
    .service(health)
    .service(
        web::scope("")
            .wrap(SecurityTransform::new()
                .config_authenticator(authenticator)
                .config_authorizer(authorizer))
            .service(api_data)
            .service(api_admin)
            .service(api_me),
    )
```

`ApiKeyLocation::query("api_key")` reads a key from the query string. The example does not enable it: URLs end up in access logs, browser histories and `Referer` headers.

## Before Production

- The keys of the example are written in the source. Generate yours with a cryptographic random generator, give each to its client once, and keep a hash in a store behind your own `ApiKeyRepository`.
- Serve the API over HTTPS: a key travels with every request.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| Custom `AuthenticationFilter` | `ApiKeyAuthenticator` |
| `AuthenticationProvider` | `ApiKeyRepository` |
| `AbstractPreAuthenticatedProcessingFilter` | `ApiKeyLocation` |
| `UserDetails` | `ApiKey` model |

## Related Examples

- [HTTP Basic Authentication](../basic_auth/README.md) - Username/password auth
- [JWT Authentication](../jwt_auth/README.md) - Token-based authentication
- [WebSocket Authentication](../websocket_auth/README.md) - WebSocket security
