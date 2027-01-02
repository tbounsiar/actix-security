# Audit Logging

Audit logging captures security-relevant events for compliance, debugging, and threat detection.

## Enabling Audit Logging

Add the `audit` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["audit"] }
```

With the feature on, the components of the crate report their events by themselves: see [Built-in Events](#built-in-events). They go to the `tracing` subscriber. Without one, they go to the logger of the `log` crate, such as `env_logger`. A [global logger](#global-logger) receives them as well.

## Basic Usage

The types below are for the events of your own code.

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

The list is not complete, and may grow: a `match` on the type or on the severity needs a wildcard arm.

## Event Severity

```rust
use actix_security::http::security::SecurityEventSeverity;

SecurityEventSeverity::Debug     // Normal traffic, one event or more per request
SecurityEventSeverity::Info      // Normal operations
SecurityEventSeverity::Warning   // Potential issues
SecurityEventSeverity::Error     // Failed operations
SecurityEventSeverity::Critical  // Security incidents
```

An `AuditLogger` drops the events below `Info`. `AuditLogger::new().min_severity(SecurityEventSeverity::Debug)` lets them through, and `min_severity(SecurityEventSeverity::Error)` keeps the refusals only.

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

It is for the events your code logs. It skips the built-in ones, which are in the `tracing` output already.

This handler automatically maps event severity to tracing levels:
- `Debug` → `tracing::debug!`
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

`handle` is called where the event happens. For a built-in event that is the thread that serves the request, before its response is sent:

- Return quickly. Send a clone of the event through a bounded channel to a task that writes it, and drop or count the event when the channel is full: a client decides how many events there are.
- Do the same work for every event of a type. A handler that takes longer for a name that exists makes the time of a failed login tell which names do.
- A panic on a built-in event is caught. The request goes on, the other handlers get the event, and an `AUDIT_HANDLER_PANICKED` error is emitted through `tracing` with the type of the event in `lost_event`. With `panic = "abort"` it ends the process, and a panic during `AuditLogger::log()` is not caught.

## Global Logger

The global logger receives the [built-in events](#built-in-events), as `SecurityEvent` values, and those you log with `audit_log()`:

```rust
use actix_security::http::security::{init_global_logger, audit_log, global_logger};

// Initialize once at startup, before the first audit_log() / global_logger() call
init_global_logger(AuditLogger::new().add_handler(StdoutHandler::new()))
    .expect("global audit logger already initialized");

// Use anywhere
audit_log(SecurityEvent::new(SecurityEventType::Custom("password_changed".to_string()))
    .username("admin"));

// Or get the logger instance
let logger = global_logger();
```

Do not log a login, a refusal or a lock that the crate reports itself: the global logger would have it twice.

`audit_log()` and `global_logger()` lazily install a logger without handlers when none was set. A later `init_global_logger()` then returns `Err(AuditError::AlreadyInitialized)` and the new logger is discarded, so call it first.

## Log Line Format

`SecurityEvent::to_log_line()` (used by `StdoutHandler`) writes one line per event: `[ERROR] [AUTHENTICATION_FAILURE] user=admin ip=192.168.1.1 error="Invalid password"`. Values come from untrusted input, so anything that is not a plain token (spaces, `=`, quotes, control characters) is quoted and escaped: a username containing a line break is rendered as `user="admin\n..."` and can not forge a second log line. The Unicode line separators (U+2028, U+2029) and the characters that change the direction of the text are escaped too. The name of a `Custom` event follows the same rule when it holds one of these characters, a quote, a backslash, `=` or a square bracket: `[INFO] ["CUSTOM_BACKUP\nDONE"]`. `TracingHandler` formats the same fields with `Debug`, which escapes them too.

## JSON Output

`SecurityEvent` implements `serde::Serialize` when serde is available (via `jwt`, `session`, or `oauth2` features), and `to_json()` returns the text. For the event of [Creating Events](#creating-events):

```json
{
  "id": "60ef97ef69a00-9f1c2b7d",
  "timestamp": 1705314600000,
  "event_type": "AUTHENTICATION_FAILURE",
  "severity": "WARNING",
  "username": "admin",
  "ip_address": "192.168.1.1",
  "user_agent": null,
  "path": "/admin/dashboard",
  "method": null,
  "details": {
    "attempt_number": "3"
  },
  "error": "Invalid credentials"
}
```

`timestamp` is in milliseconds since the Unix epoch. A field that is not set is `null`. Without any of these features, `to_json()` returns the line of `to_log_line()`.

## Built-in Events

With the `audit` feature, the component that takes a decision reports it: one `tracing` event with the target `actix_security::audit`, and one `SecurityEvent` for the global logger if you set one. The type of the event is in the field `event_type`. Responses do not change: a client still gets the same answer for a wrong password, a locked account and a name that does not exist.

The severity is the one of the structured event. `Debug` events reach the global logger only with `min_severity(SecurityEventSeverity::Debug)`.

### Authentication

| Event | Level | Severity | When |
|-------|-------|----------|------|
| `AUTHENTICATION_SUCCESS` | info | Info | A request was authenticated by the middleware, or a login succeeded: `authenticate()` of an authenticator, `FormLoginService`, `RememberMeServices::auto_login()`, a SAML response, an OAuth2 callback, `OneTimeTokenService::consume()`, `PendingAttempt::succeed()` |
| `AUTHENTICATION_FAILURE` | warn | Error | Credentials were presented and refused. `credential` and `reason` tell which and why |
| `AUTHENTICATION_ANONYMOUS` | debug | Debug | A request without credentials. `authorization_header` is `true` when it has an `Authorization` header that no authenticator reported on: another scheme, or an authenticator of yours that refuses in silence |
| `AUTHENTICATION_REQUIRED` | debug | Debug | An anonymous request to something that needs a user: answered 401, or redirected to the login page |
| `AUTHENTICATION_UNAVAILABLE` | debug | Debug | The server was too busy to check the credentials, `reason=overloaded`: answered 503. With `credential=one_time_token`, `OneTimeTokenService::request()` dropped a request and sent nothing: `reason=overloaded` when `max_pending_requests` requests were being handled, `reason=token_limit` when the user had `max_live_per_user` unexpired tokens |
| `PASSWORD_CHECK_REFUSED` | warn | Warning | `PasswordCheckLimit` refused a check, for the first refusal of each minute. `refused_total` is the count at that moment, with the limits in `concurrent` and `waiting` |
| `AUTHENTICATION_BACKEND_ERROR` | warn | Error | Credentials could not be checked: user store, directory, JWK Set, introspection endpoint, refresh token store or OAuth2 discovery failed, or a password check did not finish. `error` has the text of the error. The request goes on as anonymous. With `credential=one_time_token`, the user store, the token store or the clock failed, or a request took longer than `request_timeout`: no token was sent, or the token was refused. `reason=delivery_failed` when the `OneTimeTokenDelivery` failed, panicked or did not end in time; `error` says so when the entry of the token could not be removed and still counts against the user |
| `JWKS_REFRESH_FAILED` | warn | Warning | `JwkSetDecoder` could not fetch or parse the JWK Set in `jwk_set_uri`, or `OAuth2Client` could not read the signing keys of the provider `issuer` again. Cached keys stay in use for a limited time |
| `ACCOUNT_LOCKED` | warn | Error | A failed login locked an account of `AccountLockManager`. `permanent` is `true` for a lock that only `unlock()` lifts |
| `ACCOUNT_LOCK_RECORDS_DROPPED` | warn | Warning | A full `AccountLockManager` table removed `dropped` records that still counted failures or held a lock: `max_records` is too low, or failed logins arrive on many identifiers |

The reasons of `AUTHENTICATION_FAILURE`:

| `credential` | `reason` |
|--------------|----------|
| `password` | `bad_credentials`, `account_locked`, `malformed_credentials` (a `Basic` header that cannot be read), and from the errors of a `UserDetailsService`: `account_disabled`, `account_expired`, `credentials_expired` |
| `bearer_token` | `expired_token`, `wrong_token_type` (a refresh token sent as an access token), `unknown_key`, `no_principal` (no claim names the user), `malformed_credentials`, `invalid_token` for the rest |
| `refresh_token` | `expired_token`, `wrong_token_type`, `reused_token`, `revoked_token`, `subject_mismatch`, `invalid_token` |
| `api_key` | `invalid_api_key`, `expired_api_key`, `disabled_api_key` |
| `remember_me` | `expired_token`, `malformed_credentials`, `invalid_token` |
| `one_time_token` | `invalid_token` (never issued, already used, or not the text of a token), `expired_token`, `account_locked` (by the `login_attempt_guard`, or by the user store), `bad_credentials` (the user store no longer has the account), `abandoned` (the call was dropped before its answer, by a client that went away: the token is spent, or may be when the event names no user), and from the errors of a `UserDetailsService`: `account_disabled`, `account_expired`, `credentials_expired` |
| `session` | `session_limit` (the user has as many sessions as allowed) |
| `saml_response` | `invalid_signature`, `invalid_assertion`, `time_condition_not_met`, `wrong_audience`, `missing_attribute`, `refused_by_idp`, `decryption_failed`, `misconfigured`, `invalid_response` |
| `oauth2_callback` | `invalid_state`, `code_exchange_failed`, `invalid_id_token`, `invalid_nonce`, `userinfo_failed` |

`AccountLockManager::begin_attempt()` is for a handler that checks the password itself, and its `PendingAttempt` reports how the check ended. Around an authenticator of the crate, which reports too, each login would show twice, and could [wait for itself](./account-locking.md#in-a-login-handler): give the manager to the authenticator with `login_attempt_guard()` instead.

With several authenticators, a token that one refuses and another accepts is not a failure. A token that all of them refuse is one event. A refused password is always reported, even if the request also has a valid session.

`JwtAuthenticator::validate_token()`, `JwkSetDecoder::decode()`, `OpaqueTokenIntrospector::introspect()` and `ApiKeyAuthenticator::validate_key()` return their error and report nothing when you call them yourself.

`expired_token` can also be a forged remember-me cookie: its date is read before its signature. An expired JWT had a valid signature.

`OneTimeTokenService::consume()` answers every refusal with the same error, and the event is where the cause is. No event holds the token, its hash or the link. A request for a name the user store does not have, or refuses, is not reported: nothing was presented.

### Sessions

| Event | Level | Severity | When |
|-------|-------|----------|------|
| `SESSION_CREATED` | info | Info | `SessionAuthenticator::login()` stored a user in the session |
| `SESSION_EXPIRED` | info | Warning | A session was refused and ended. `reason` is `idle_timeout`, `max_lifetime`, `not_in_registry` (replaced by a newer login, or ended through the registry), `no_timestamps`, `timestamps_in_the_future` or `unusable_clock` |
| `LOGOUT` | info | Info | `SessionAuthenticator::logout()` ended the session of a user |

A session cookie that the session middleware cannot read gives an empty session, thus an anonymous request. `clear_session()` reports nothing.

### Authorization and requests

| Event | Level | Severity | When |
|-------|-------|----------|------|
| `ACCESS_GRANTED` | debug | Debug | A URL rule let a user through |
| `ACCESS_DENIED` | warn | Error | The user lacks a role or an authority. `reason` is `url_rule`, `method_security` or `websocket` |
| `PERMISSION_EVALUATION_ERROR` | warn | Error | A `PermissionEvaluator` could not decide, or none is configured. `error` has its message |
| `FIREWALL_REJECTED` | warn | Error | The path was refused before any rule: `forbidden_encoded_sequence`, `path_not_normalized` or `control_character` |
| `CSRF_TOKEN_MISSING` | warn | Error | A request that needs a CSRF token had none |
| `CSRF_VALIDATION_FAILED` | warn | Error | The CSRF token was not the one of the session |
| `RATE_LIMIT_EXCEEDED` | info | Error | `RateLimiter` refused a request. `retry_after` is in seconds. The key is not written: a custom one may be a secret |
| `WEBSOCKET_ORIGIN_REJECTED` | warn | Error | `OriginValidator` refused a handshake: `origin_not_allowed`, with the header in `origin`, or `origin_missing` |

`ACCESS_DENIED` and `AUTHENTICATION_REQUIRED` with `reason=method_security` come from the error of the security macros and of `AuthenticatedUser`. The middleware reads it from the response: a handler that turns this error into a response of its own is not seen. Refusals of `#[pre_authorize]` that happen outside a request behind `SecurityTransform` are not seen either.

### Fields

| Field | Content |
|-------|---------|
| `user` | Name of an account, see below |
| `unknown_user` | `true` when the user store has no account of the name that was sent. On `ACCOUNT_LOCKED`, also when the store refused the account with an error: the `AUTHENTICATION_FAILURE` of the same login has its name |
| `ip` | Socket peer. Behind a reverse proxy it is the proxy |
| `client_ip` | The address `hasIpAddress` checks: read from `X-Forwarded-For` only when the peer is listed in `SecurityTransform::trusted_proxies` (or `RateLimiter::trusted_proxies`), else the peer. `-` when unknown |
| `path`, `method` | Of the request, without the query string |
| `reason`, `credential`, `error` | See above |

A field that has nothing to say is absent. `ip`, `path` and `method` are absent from the events of a component that is called without the request, such as `authenticate()` in a login handler. `client_ip` is there if the caller gave the address (`authenticate_from()`, `record_failure_with_ip()`).

In the `SecurityEvent`, `client_ip` is `ip_address`, and the fields without a place of their own, such as `reason` and `credential`, are in `details`.

Passwords, tokens, keys, session identifiers, authorization codes and SAML documents are never written. A refused name may be a password typed in the wrong field, so `user` is written on a failure only when the user store knows the account. It is absent when nobody can tell: a directory that refuses a bind, a `CredentialAuthenticator`, a store that is down. `AccountLockManager` called by a handler writes the identifier it was given once it is locked. As the guard of an authenticator, it names the account it follows when another spelling of the name locks it. The `error` text comes from the store, the directory client or the permission evaluator: keep secrets out of it.

What a client sends (names, paths, origins) is cut to 256 or 512 bytes, quoted and escaped.

Example output with `tracing-subscriber`:

```
WARN actix_security::audit: Authentication failed: credentials refused event_type="AUTHENTICATION_FAILURE" user="admin" ip=192.168.1.1 client_ip=192.168.1.1 path="/api/users" method=GET reason=bad_credentials credential=password
WARN actix_security::audit: Access denied: insufficient permissions event_type="ACCESS_DENIED" user="user1" ip=192.168.1.1 client_ip=192.168.1.1 path="/admin" method=GET reason=url_rule required_roles=["ADMIN"] required_authorities=[] rule=...
```

### Noise

One client can produce as many events as it can send requests, and the crate does not limit them. Two events are made to stay readable in a flood: `RATE_LIMIT_EXCEEDED` is at the info level, and `PASSWORD_CHECK_REFUSED` replaces one warning per refused login by one per minute.

- `actix_security::audit=warn` drops successful logins, sessions, normal traffic and refused requests of a rate limiter.
- `actix_security::audit=info` adds them, without the events of every request.
- For the global logger, `min_severity()` does the same by severity. There `RATE_LIMIT_EXCEEDED` is an `Error`: filter on `event_type` in the handler to drop it.

With HTTP Basic, a JWT or a session, each request is authenticated: `AUTHENTICATION_SUCCESS` then comes with every request, at the info level. To see logins only, filter on the event type.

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
use actix_security::http::security::{SecurityEvent, SecurityEventHandler};
use tokio::sync::mpsc;

struct ElasticsearchHandler {
    // Bounded. A task of yours receives the documents and sends them
    documents: mpsc::Sender<serde_json::Value>,
}

impl SecurityEventHandler for ElasticsearchHandler {
    fn handle(&self, event: &SecurityEvent) {
        let document = serde_json::json!({
            // Milliseconds since the Unix epoch
            "@timestamp": event.timestamp,
            "event_type": event.event_type.to_string(),
            "severity": event.severity.to_string(),
            "user": event.username,
            "ip": event.ip_address,
            "path": event.path,
            "error": event.error,
            "details": event.details,
        });

        // Does not wait: this runs on the thread that serves the request
        if self.documents.try_send(document).is_err() {
            // The channel is full or closed: count the event as lost
        }
    }
}
```

### Multiple Handlers

Combine handlers for different purposes:

```rust
let logger = AuditLogger::new()
    .add_handler(TracingHandler::new())              // Local logging
    .add_handler(ElasticsearchHandler { documents }) // Centralized logs
    .add_handler(AlertHandler::new());               // Alerts for critical events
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
