# API Key Authentication

API Key authentication is a simple authentication method where clients include a pre-shared key in their requests. It's commonly used for:

- Service-to-service communication
- Public APIs with usage tracking
- Simple authentication without user sessions

## Feature Flag

Enable API Key authentication by adding the `api-key` feature:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["api-key"] }
```

## Key Locations

API keys can be extracted from multiple locations:

| Location | Example | Description |
|----------|---------|-------------|
| Header | `X-API-Key: sk_live_abc123` | Recommended - most secure |
| Authorization Header | `Authorization: ApiKey sk_live_abc123` | Uses custom scheme |
| Query Parameter | `?api_key=sk_live_abc123` | Avoid: keys in URLs are logged |

A key in the query string is written to web server and proxy access logs,
browser history and the `Referer` header of outgoing links. Use the
`Query` location only for clients that cannot set headers, over HTTPS, with
short-lived keys.

## Basic Setup

```rust
use actix_security::http::security::api_key::{
    ApiKeyAuthenticator, InMemoryApiKeyRepository, ApiKeyConfig, ApiKey,
};
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::{AuthorizationManager, RequestMatcherAuthorizer};

// `config_authenticator` takes a plain function, called once per worker thread
fn authenticator() -> ApiKeyAuthenticator<InMemoryApiKeyRepository> {
    // Create API key repository
    let repository = InMemoryApiKeyRepository::new()
        .with_key(ApiKey::new("sk_live_abc123")
            .name("Production Key")
            .owner("orders-service")
            .roles(vec!["API_USER".into()])
            .authorities(vec!["api:read".into(), "api:write".into()]));

    // Create authenticator
    ApiKeyAuthenticator::new(repository)
}

// The authorizer is what refuses a request without a key: with `401` here,
// where the default is a redirect to the login URL
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().bearer_challenge()
}

// Use with middleware
App::new()
    .wrap(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer))
```

Each worker thread builds its own repository here, which suits a fixed list of keys. To add or revoke keys while the server runs, keep one repository in a `static` and give it to each authenticator with `with_shared_repository`.

`config_authorizer` is required: without it the type of the authorizer cannot be inferred, and the application does not compile. The authenticator alone refuses nothing. A request without a key, or with a wrong one, goes on as an anonymous one, and the authorizer answers it.

## Configuration Options

### Custom Header Name

```rust
let config = ApiKeyConfig::header("X-Custom-API-Key");
let authenticator = ApiKeyAuthenticator::new(repository).config(config);
```

### Authorization Header with Custom Scheme

```rust
// Expects: Authorization: Bearer sk_live_abc123
let config = ApiKeyConfig::authorization("Bearer");
```

### Query Parameter

```rust
// Reads from ?api_key=... or ?token=...
let config = ApiKeyConfig::query("api_key");
```

### Multiple Locations

Check multiple locations in order of priority:

```rust
use actix_security::http::security::api_key::ApiKeyLocation;

let config = ApiKeyConfig::new()
    .add_location(ApiKeyLocation::header("X-API-Key"))        // Check first
    .add_location(ApiKeyLocation::authorization("ApiKey"))    // Then this
    .add_location(ApiKeyLocation::query("api_key"));          // Finally this
```

## API Key Model

The `ApiKey` struct holds all metadata for a key:

```rust
let key = ApiKey::new("sk_live_abc123")
    .id("key-42")                                   // Opaque id (random by default)
    .name("Production API Key")                     // Human-readable label
    .owner("service@example.com")                   // Username of the requests
    .roles(vec!["API_USER".into(), "ADMIN".into()]) // Roles for authorization
    .authorities(vec!["api:read".into()])           // Fine-grained permissions
    .enabled(true)                                  // Enable/disable the key
    .expires_in(Duration::from_secs(86400 * 365))   // Set expiration
    .with_metadata("environment", "production");    // Custom metadata
```

### Principal name

The username of the authenticated `User` is the key's owner. A key without an
owner uses its opaque id: `api-key-` followed by 16 random characters, or the
value set with `.id(..)`. The random id changes each time the key is built, at
every restart and in each worker that builds its own repository, so set an
owner or an id if you want to recognise the key in the audit log.

The name is a label. It is never the username, because users often name their
own keys: one who calls a key `admin` must not pass a rule such as
`#username == authentication.name` as `admin`. For the same reason, set the
owner from the account that creates the key, not from what they typed.
`get_name()` returns the label on the `ApiKey` your repository holds.

The key value itself is never used as the principal either, so it does not
leak into audit logs or handler output. `Debug` output of `ApiKey`,
`ApiKeyBuilder` and `InMemoryApiKeyRepository` redacts key values.

### Builder Pattern

For more complex key creation:

```rust
let key = ApiKey::builder("sk_live_abc123")
    .name("My Key")
    .owner("alice")
    .role("USER")                // Add single role
    .role("ADMIN")               // Add another role
    .authority("api:read")       // Add single authority
    .authority("api:write")      // Add another authority
    .metadata("tier", "premium") // Add metadata
    .build();
```

### Metadata

Store additional information with API keys for business logic:

```rust
let key = ApiKey::new("sk_live_abc123")
    .with_metadata("environment", "production")
    .with_metadata("tier", "premium")
    .with_metadata("rate_limit", "1000");

// Access metadata in handlers
fn handle_request(user: AuthenticatedUser, key_repo: &impl ApiKeyRepository) {
    if let Some(key) = key_repo.find_by_key(/* key value */) {
        let metadata = key.get_metadata();

        // Use metadata for business logic
        if metadata.get("tier") == Some(&"premium".to_string()) {
            // Premium features
        }

        // Rate limiting based on tier
        let limit: u32 = metadata
            .get("rate_limit")
            .and_then(|s| s.parse().ok())
            .unwrap_or(100);
    }
}
```

### Key Validation State

Keys track multiple states for comprehensive validation:

```rust
let key = ApiKey::new("sk_test")
    .enabled(true)
    .expires_in(Duration::from_secs(3600));

// Individual checks
assert!(key.is_enabled());   // Check if key is active
assert!(!key.is_expired());  // Check if key hasn't expired

// Combined validation (enabled AND not expired)
assert!(key.is_valid());
```

## Custom Repository

Implement `ApiKeyRepository` for custom storage backends. Treat keys like
passwords: store a SHA-256 digest of each key and look it up by digest, so a
leaked table does not leak usable credentials. Any direct comparison of the
presented key against a stored value must use
`actix_security::http::security::constant_time_eq_str`.

```rust
use actix_security::http::security::api_key::{ApiKey, ApiKeyRepository};
use sha2::{Digest, Sha256};

struct DatabaseApiKeyRepository {
    pool: DbPool,
}

impl ApiKeyRepository for DatabaseApiKeyRepository {
    fn find_by_key(&self, key: &str) -> Option<ApiKey> {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        let row = self.pool.query_one(
            "SELECT * FROM api_keys WHERE key_sha256 = $1 AND enabled = true",
            &[&digest]
        ).ok()?;

        Some(ApiKey::new(key)
            .id(row.get::<_, String>("id"))
            .name(row.get("name"))
            .owner(row.get("owner"))
            .roles(row.get::<_, Vec<String>>("roles"))
            .authorities(row.get::<_, Vec<String>>("authorities"))
            .enabled(row.get("enabled")))
    }
}
```

The authenticator refuses a key that is disabled or expired, and it reads both from the `ApiKey` the repository returns. A flag or an expiry date that the repository does not copy from the storage is not checked: set `enabled` and `expires_at` on the key, or filter on them in the query as above.

The bundled `InMemoryApiKeyRepository` keeps keys in clear text in memory and
compares the presented key against every stored key in constant time; it is
meant for development and tests.

### Async Repository

`ApiKeyRepository::find_by_key` is synchronous. For an async driver (sqlx,
Redis, a remote service), implement `AsyncApiKeyRepository` instead and use
`AsyncApiKeyAuthenticator`. It reads the key from the same locations, applies
the same `ApiKeyConfig` checks (expiration, enabled flag) and is awaited by the
middleware. The digest guidance above applies unchanged.

The trait can be implemented with `async fn`. The future does not have to be
`Send`. Return `None` both for an unknown key and for a storage error, so the
request is treated as unauthenticated.

```rust
use actix_security::http::security::api_key::{
    ApiKey, ApiKeyConfig, AsyncApiKeyAuthenticator, AsyncApiKeyRepository,
};
use actix_security::http::security::middleware::SecurityTransform;
use sha2::{Digest, Sha256};

struct PgApiKeyRepository {
    pool: sqlx::PgPool,
}

impl AsyncApiKeyRepository for PgApiKeyRepository {
    async fn find_by_key(&self, key: &str) -> Option<ApiKey> {
        let digest = hex::encode(Sha256::digest(key.as_bytes()));
        let row = sqlx::query!(
            "SELECT id, name, owner, roles, enabled, expires_at FROM api_keys WHERE key_sha256 = $1",
            digest
        )
        .fetch_optional(&self.pool)
        .await
        .ok()??;

        // The authenticator checks the flag and the expiry of the key
        // returned here: a column that is not copied is not checked
        let mut api_key = ApiKey::new(key)
            .id(row.id)
            .name(row.name)
            .owner(row.owner)
            .roles(row.roles)
            .enabled(row.enabled);
        if let Some(expires_at) = row.expires_at {
            api_key = api_key.expires_at(expires_at.into());
        }
        Some(api_key)
    }
}

fn authenticator() -> AsyncApiKeyAuthenticator<PgApiKeyRepository> {
    AsyncApiKeyAuthenticator::new(PgApiKeyRepository { pool: pool() })
        .config(ApiKeyConfig::header("X-API-Key"))
}

App::new()
    .wrap(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer))
```

Use `with_shared_repository(Arc<R>)` to share one repository between several
authenticators.

## Validation Options

Control what validations are performed:

```rust
let config = ApiKeyConfig::default()
    .validate_expiration(true)   // Check if key has expired (default: true)
    .validate_enabled(true);     // Check if key is enabled (default: true)
```

## Complete Example

See the full example in the repository:

```bash
cargo run -p actix-security-examples --bin api_key_auth
```

```rust
use actix_security::http::security::api_key::{
    ApiKey, ApiKeyAuthenticator, ApiKeyConfig, ApiKeyLocation, InMemoryApiKeyRepository,
};
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{AuthenticatedUser, AuthorizationManager};

fn authenticator() -> ApiKeyAuthenticator<InMemoryApiKeyRepository> {
    let repository = InMemoryApiKeyRepository::new()
        .with_key(ApiKey::new("sk_live_abc123")
            .name("Production Key")
            .owner("orders-service")
            .roles(vec!["API_USER".into()])
            .authorities(vec!["api:read".into()]));

    ApiKeyAuthenticator::new(repository).config(
        ApiKeyConfig::new()
            .add_location(ApiKeyLocation::header("X-API-Key"))
            .add_location(ApiKeyLocation::authorization("ApiKey"))
            .add_location(ApiKeyLocation::query("api_key")),
    )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .add_matcher("/api/admin.*", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().roles(vec!["API_USER"]))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(move || {
        App::new()
            .wrap(SecurityTransform::new()
                .config_authenticator(authenticator)
                .config_authorizer(authorizer))
            .service(api_endpoint)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Testing

```bash
# Without API key
curl http://127.0.0.1:8080/api/data
# -> Redirects to /login

# With API key in header
curl -H "X-API-Key: sk_live_abc123" http://127.0.0.1:8080/api/data
# -> 200 OK

# With API key in Authorization header
curl -H "Authorization: ApiKey sk_live_abc123" http://127.0.0.1:8080/api/data
# -> 200 OK

# With API key in query parameter
curl "http://127.0.0.1:8080/api/data?api_key=sk_live_abc123"
# -> 200 OK
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| Custom `AuthenticationFilter` | `ApiKeyAuthenticator` |
| `AuthenticationProvider` | `ApiKeyRepository` |
| `ReactiveAuthenticationManager` | `AsyncApiKeyAuthenticator` + `AsyncApiKeyRepository` |
| `AbstractPreAuthenticatedProcessingFilter` | `ApiKeyConfig` locations |
| `UserDetails` | `ApiKey` model |

## Security Best Practices

1. **Use HTTPS** - API keys are transmitted in plaintext
2. **Prefer Header Location** - Query parameters end up in access logs, history and `Referer` headers
3. **Hash stored keys** - Persist a SHA-256 digest, never the key itself
4. **Give keys an owner** - Set an owner, or a stable id, so audit logs show who used a key
5. **Rotate Keys Regularly** - Implement key rotation policies
6. **Limit Scope** - Use roles/authorities to restrict key capabilities
7. **Set Expiration** - Don't use keys that never expire
8. **Monitor Usage** - Log API key usage for security auditing
9. **Rate Limit** - Prevent abuse with rate limiting per key
