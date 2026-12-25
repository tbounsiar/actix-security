# Audit Logging

Audit logging captures security-relevant events for compliance, debugging, and threat detection.

## Enabling Audit Logging

Add the `audit` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.6", features = ["audit"] }
```

## Basic Usage

```rust
use actix_security::http::security::{
    AuditLogger, SecurityEvent, SecurityEventType, StdoutHandler
};

// Create audit logger with stdout handler
let logger = AuditLogger::new()
    .add_handler(StdoutHandler::new());

// Log events
logger.log_login_success("admin", "192.168.1.1");
logger.log_login_failure("admin", "192.168.1.1", "Invalid password");
```

## Event Types

```rust
use actix_security::http::security::SecurityEventType;

// Authentication events
SecurityEventType::AuthenticationSuccess
SecurityEventType::AuthenticationFailure
SecurityEventType::Logout

// Session events
SecurityEventType::SessionCreated

// Authorization events
SecurityEventType::AccessGranted
SecurityEventType::AccessDenied

// Security events
SecurityEventType::AccountLocked
SecurityEventType::RateLimitExceeded
SecurityEventType::BruteForceDetected

// Custom events
SecurityEventType::Custom("password_changed".to_string())
```

## Event Severity

```rust
use actix_security::http::security::SecurityEventSeverity;

SecurityEventSeverity::Info      // Normal operations
SecurityEventSeverity::Warning   // Potential issues
SecurityEventSeverity::Error     // Failed operations
SecurityEventSeverity::Critical  // Security incidents
```

## Creating Events

```rust
use actix_security::http::security::SecurityEvent;

let event = SecurityEvent::new(SecurityEventType::AuthenticationFailure)
    .username("admin")
    .ip_address("192.168.1.1")
    .path("/admin/dashboard")
    .error("Invalid credentials")
    .severity(SecurityEventSeverity::Warning)
    .detail("attempt_number", "3");

logger.log(event);
```

## Convenience Methods

```rust
// Login success
logger.log_login_success(&username, &ip);

// Login failure
logger.log_login_failure(&username, &ip, "Invalid password");

// Access denied
logger.log(
    SecurityEvent::new(SecurityEventType::AccessDenied)
        .username(&username)
        .path("/admin")
        .ip_address(&ip)
);
```

## Event Handlers

### TracingHandler (Recommended)

Emits events through the `tracing` crate, integrating with the Rust ecosystem's standard observability infrastructure:

```rust
use actix_security::http::security::{AuditLogger, TracingHandler};
use tracing_subscriber;

// Initialize tracing subscriber (console output)
tracing_subscriber::fmt::init();

// Create audit logger with tracing handler
let logger = AuditLogger::new()
    .add_handler(TracingHandler::new());

// Events are emitted to target "actix_security::audit"
logger.log_login_success("admin", "192.168.1.1");
// Output: INFO actix_security::audit: Security event event_type="AUTHENTICATION_SUCCESS" user="admin" ip="192.168.1.1"
```

This handler automatically maps event severity to tracing levels:
- `Info` → `tracing::info!`
- `Warning` → `tracing::warn!`
- `Error`/`Critical` → `tracing::error!`

### StdoutHandler

Prints events to standard output (simpler, no tracing dependency):

```rust
let handler = StdoutHandler::new();
```

### InMemoryEventStore

Stores events in memory (useful for testing):

```rust
use actix_security::http::security::InMemoryEventStore;

let store = InMemoryEventStore::new().max_events(1000);
let logger = AuditLogger::new().add_handler(store.clone());

// Later, retrieve events (oldest first)
let events = store.get_events();
let failures = store.get_events_by_type(&SecurityEventType::AuthenticationFailure);
```

The store records events synchronously, with or without a Tokio runtime, and drops the oldest event once `max_events` is reached.

### Custom Handler

Implement the `SecurityEventHandler` trait:

```rust
use actix_security::http::security::{SecurityEventHandler, SecurityEvent};

struct DatabaseHandler {
    // database connection
}

impl SecurityEventHandler for DatabaseHandler {
    fn handle(&self, event: &SecurityEvent) {
        // Store in database
    }
}

let logger = AuditLogger::new()
    .add_handler(DatabaseHandler::new());
```

## Global Logger

Set up a global logger accessible from anywhere:

```rust
use actix_security::http::security::{init_global_logger, audit_log, global_logger};

// Initialize once at startup, before the first audit_log() / global_logger() call
init_global_logger(AuditLogger::new().add_handler(StdoutHandler::new()))
    .expect("global audit logger already initialized");

// Use anywhere
audit_log(SecurityEvent::new(SecurityEventType::AccessGranted)
    .username("admin")
    .path("/api/users"));

// Or get the logger instance
global_logger().log_login_success("admin", "127.0.0.1");
```

`audit_log()` and `global_logger()` lazily install a logger without handlers when none was set. A later `init_global_logger()` then returns `Err(AuditError::AlreadyInitialized)` and the new logger is discarded, so call it first.

## Log Line Format

`SecurityEvent::to_log_line()` (used by `StdoutHandler`) writes one line per event: `[ERROR] [AUTHENTICATION_FAILURE] user=admin ip=192.168.1.1 error="Invalid password"`. Values come from untrusted input, so anything that is not a plain token (spaces, `=`, quotes, control characters) is quoted and escaped: a username containing a line break is rendered as `user="admin\n..."` and can not forge a second log line. The Unicode line separators (U+2028, U+2029) and the characters that change the direction of the text are escaped too. The name of a `Custom` event follows the same rule when it holds one of these characters, a quote, a backslash, `=` or a square bracket: `[INFO] ["CUSTOM_BACKUP\nDONE"]`. `TracingHandler` formats the same fields with `Debug`, which escapes them too.

## JSON Output

Events can be serialized to JSON when serde is available (via `jwt`, `session`, or `oauth2` features):

```json
{
  "event_type": "AuthenticationFailure",
  "severity": "Warning",
  "timestamp": "2024-01-15T10:30:00Z",
  "username": "admin",
  "ip_address": "192.168.1.1",
  "error": "Invalid credentials",
  "details": {
    "attempt_number": "3"
  }
}
```

## Automatic Tracing in Middleware

When the `audit` feature is enabled, the security middleware automatically emits tracing events for:

### Authentication Events
- `AUTHENTICATION_SUCCESS` - User authenticated successfully
- `AUTHENTICATION_ANONYMOUS` - Anonymous request (debug level)
- `AUTHENTICATION_UNAVAILABLE` - An authenticator reported that the server was too busy to check the credentials of the request, which is answered `503` (debug level)
- `PASSWORD_CHECK_REFUSED` - `PasswordCheckLimit` refused a password check because too many are running or waiting. Logged by the limit for the first refusal of each minute; `refused_total` is the count at that moment, so the size of a burst shows on the next line or through `PasswordCheckLimit::refused()` (warn level)
- `ACCOUNT_LOCKED` - `AccountLockManager`, given to an authenticator as its login attempt guard, locked an account after repeated failed logins; `permanent` is true for a lock that only `unlock()` lifts (warn level)
- `ACCOUNT_LOCK_RECORDS_DROPPED` - a full `AccountLockManager` table removed `dropped` records that still counted failures or held a lock, to follow a new identifier: `max_records` is too low, or failed logins are arriving on a large number of identifiers (warn level)
- `AUTHENTICATION_BACKEND_ERROR` - `MemoryAuthenticator`, `UserDetailsAuthenticator`, `LdapAuthenticator` or `BearerTokenAuthenticator` met a failure while checking credentials (storage or directory error, password check that did not finish, JWK Set or introspection endpoint unavailable); the request continues as anonymous (warn level)
- `JWKS_REFRESH_FAILED` - `JwkSetDecoder` could not fetch or parse the JWK Set; cached keys stay in use (warn level)

### Authorization Events
- `ACCESS_GRANTED` - User has required permissions (debug level)
- `ACCESS_DENIED` - User lacks required permissions (warning level)
- `AUTHENTICATION_REQUIRED` - Redirecting to login or returning 401

The `ip` field is the socket peer address. Forwarded headers are ignored, so behind a reverse proxy it is the proxy's address. Authentication events also carry `client_ip`: the address `hasIpAddress` checks, read from `X-Forwarded-For` only when the peer is listed in `SecurityTransform::trusted_proxies`, and `-` when unknown.

Example output with `tracing-subscriber`:

```
INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" ip="192.168.1.1" client_ip="192.168.1.1" path="/api/users" method="GET"
WARN actix_security::audit: Access denied: insufficient permissions event_type="ACCESS_DENIED" user="user1" path="/admin" required_roles=["ADMIN"]
```

### Filtering by Target

Use tracing's target filtering to control output:

```rust
use tracing_subscriber::EnvFilter;

tracing_subscriber::fmt()
    .with_env_filter(
        EnvFilter::from_default_env()
            // Show all security audit events
            .add_directive("actix_security::audit=info".parse().unwrap())
    )
    .init();
```

## Integration with Log Aggregation

### Sending to External Services

Implement `SecurityEventHandler` for external log services:

```rust
use actix_security::http::security::{SecurityEventHandler, SecurityEvent};

struct ElasticsearchHandler {
    client: elasticsearch::Elasticsearch,
}

impl SecurityEventHandler for ElasticsearchHandler {
    fn handle(&self, event: &SecurityEvent) {
        // Convert to JSON and send to Elasticsearch
        let doc = serde_json::json!({
            "@timestamp": event.timestamp,
            "event_type": format!("{:?}", event.event_type),
            "severity": format!("{:?}", event.severity),
            "user": event.username,
            "ip": event.ip_address,
            "resource": event.resource,
            "details": event.details,
        });

        // Send async (you'd use a channel in practice)
        let _ = self.client.index(/* ... */);
    }
}
```

### Multiple Handlers

Combine handlers for different purposes:

```rust
let logger = AuditLogger::new()
    .add_handler(TracingHandler::new())      // Local logging
    .add_handler(ElasticsearchHandler::new()) // Centralized logs
    .add_handler(AlertHandler::new());        // Alerts for critical events
```

### Structured Logging with JSON

For log aggregation systems (ELK, Splunk, Datadog), use JSON output:

```rust
use tracing_subscriber::fmt::format::FmtSpan;

tracing_subscriber::fmt()
    .json()  // Output as JSON
    .with_target(true)
    .with_current_span(false)
    .init();

// Events will be emitted as JSON:
// {"timestamp":"2024-01-15T10:30:00Z","level":"WARN","target":"actix_security::audit","message":"Access denied","event_type":"ACCESS_DENIED","user":"user1","path":"/admin"}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `AuthenticationEventPublisher` | `AuditLogger` |
| `AbstractAuthenticationEvent` | `SecurityEvent` |
| `@EventListener` | `SecurityEventHandler` trait |
| Spring AOP logging | `tracing` integration |
| `ApplicationEventPublisher` | `audit_log()` global function |
| `AuditApplicationEvent` | `SecurityEvent` with severity |
