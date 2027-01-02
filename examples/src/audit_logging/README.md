# Audit Logging Example

The library reports logins, refusals and locks by itself. This example shows what is left to the application: where the events go, which ones to keep, and the events that only the application can know.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["audit", "http-basic", "argon2"] }
serde_json = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

## Features

- A global logger that receives the events of the library and those of the application
- A handler that does not block the requests: a bounded channel, and a thread that writes
- A count of the events lost when the writer cannot follow
- A minimum severity
- An event of the application, sent with `audit_log()`

## Running the Example

```bash
cargo run -p actix-security-examples --bin audit_logging
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `/public` | None | Public endpoint |
| `/health` | None | Health check |
| `/api/data` | Role: USER | Protected API endpoint |
| `/admin` | Role: ADMIN | Admin-only endpoint |
| `/api/export` | Role: USER | Returns data and reports the export |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

The audit events are written to the console, one per line:

```bash
# Public endpoint (outside the middleware: no event)
curl http://127.0.0.1:8080/public

# No credentials (a Debug event: under the minimum severity, not written)
curl -i http://127.0.0.1:8080/api/data

# Successful authentication
curl -u admin:admin http://127.0.0.1:8080/api/data

# Wrong password
curl -i -u admin:wrong http://127.0.0.1:8080/api/data

# Unknown account
curl -i -u nobody:wrong http://127.0.0.1:8080/api/data

# Access denied
curl -i -u user:user http://127.0.0.1:8080/admin

# The event of the application
curl -u admin:admin http://127.0.0.1:8080/api/export
```

These requests write:

```text
1798308719348 [INFO] [AUTHENTICATION_SUCCESS] user=admin ip=127.0.0.1 path=/api/data
1798308719776 [ERROR] [AUTHENTICATION_FAILURE] user=admin ip=127.0.0.1 path=/api/data credential=password reason=bad_credentials
1798308720160 [ERROR] [AUTHENTICATION_FAILURE] ip=127.0.0.1 path=/api/data credential=password reason=bad_credentials unknown_user=true
1798308720571 [INFO] [AUTHENTICATION_SUCCESS] user=user ip=127.0.0.1 path=/admin
1798308720571 [ERROR] [ACCESS_DENIED] user=user ip=127.0.0.1 path=/admin reason=url_rule required_authorities=[] required_roles="[\"ADMIN\"]" rule="Access { roles: [\"ADMIN\"], authorities: [], authenticated: false, deny_all: false, any_of: None }"
1798308720999 [INFO] [AUTHENTICATION_SUCCESS] user=admin ip=127.0.0.1 path=/api/export
1798308721000 [INFO] [CUSTOM_DATA_EXPORTED] user=admin ip=127.0.0.1 path=/api/export data=customers rows=2
```

The first field is the time, in milliseconds since 1970. With HTTP Basic every request is authenticated, so each one has an `AUTHENTICATION_SUCCESS`.

The name `nobody` is not written: a name without an account may be a password typed in the wrong field. Keep that rule in your own events.

[Audit Logging](../../../docs/src/features/audit-logging.md) in the guide lists the events of the library. Do not log a login, a refusal or a lock yourself: it would be there twice.

## Code Overview

```rust
/// The library calls `handle` on the thread that serves the request
impl SecurityEventHandler for ChannelHandler {
    fn handle(&self, event: &SecurityEvent) {
        // Never waits: a full channel loses the event, and counts it
        if self.events.try_send(event.clone()).is_err() {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// Once, before the server starts
let (handler, trail) = channel(1024);
std::thread::spawn(move || trail.write_to(out));

init_global_logger(
    AuditLogger::new()
        // Without the events of the ordinary requests, which are `Debug`
        .min_severity(SecurityEventSeverity::Info)
        .add_handler(handler),
)
.expect("the global audit logger is set once");

// In a handler: what only the application knows
audit_log(
    SecurityEvent::new(SecurityEventType::Custom("DATA_EXPORTED".to_string()))
        .username(user.get_username())
        .path(req.path())
        .detail("data", "customers")
        .detail("rows", customers.len().to_string()),
);
```

## Before Production

- `write_to` takes any `Write`. Give it a file, or replace it with a task that sends the events to a database or a log collector.
- The events that still wait in the channel when the process stops are lost.
- Watch for `audit events lost` in the output: the writer is too slow, or a client sends many requests that are refused.
- `min_severity(SecurityEventSeverity::Warning)` drops the successful requests, and `DATA_EXPORTED` too unless it gets a higher severity with `.severity(..)`.

## Tracing

The library also writes its events to the `tracing` target `actix_security::audit`. The example filters them out, since the trail has them, and keeps the errors of this target: a handler that panicked. `RUST_LOG` replaces the filter:

```bash
# The events of the library on stderr too, those under Info included
RUST_LOG=info,actix_security::audit=debug cargo run -p actix-security-examples --bin audit_logging
```

An application that only needs a log can do without the global logger, as [security_complete](../security_complete/README.md) does.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `AuthenticationEventPublisher` | `AuditLogger` |
| `AbstractAuthenticationEvent` | `SecurityEvent` |
| `@EventListener` | `SecurityEventHandler` trait |
| Spring AOP logging | `tracing` integration |

## Related Examples

- [HTTP Basic Authentication](../basic_auth/README.md) - Basic auth
- [Form Login](../form_login/README.md) - Form-based auth
- [Security Complete](../security_complete/README.md) - Full security setup
