# Audit Logging Example

This example demonstrates security audit logging with tracing integration.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.6", features = ["audit", "http-basic", "argon2"] }
serde_json = "1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
```

## Features

- Security event logging with multiple handlers
- Tracing integration for structured logging
- Custom event types and severity levels
- Logging of authentications and authorizations by `SecurityTransform` and the authorizer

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
| `/api/action` | Role: USER | Custom audit event |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

Watch the console for security audit events:

```bash
# Public endpoint (outside the middleware: no event)
curl http://127.0.0.1:8080/public

# Successful authentication (INFO), access granted (DEBUG)
curl -u admin:admin http://127.0.0.1:8080/api/data

# Wrong password (DEBUG)
curl -u admin:wrong http://127.0.0.1:8080/api/data

# Access denied (WARN)
curl -u user:user http://127.0.0.1:8080/admin

# Custom audit event (INFO)
curl -u admin:admin http://127.0.0.1:8080/api/action
```

The console shows, without the timestamps:

```text
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" ip=127.0.0.1 client_ip=127.0.0.1 path="/api/data" method=GET
DEBUG actix_security::audit: Access granted event_type="ACCESS_GRANTED" user="admin" path="/api/data"
DEBUG actix_security::audit: Anonymous request (no valid credentials) event_type="AUTHENTICATION_ANONYMOUS" ip=127.0.0.1 client_ip=127.0.0.1 path="/api/data" method=GET
DEBUG actix_security::audit: Authentication required (WWW-Authenticate challenge) event_type="AUTHENTICATION_REQUIRED" path="/api/data" auth_method=http_basic challenges=["Basic realm=\"Restricted\""]
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="user" ip=127.0.0.1 client_ip=127.0.0.1 path="/admin" method=GET
 WARN actix_security::audit: Access denied: insufficient permissions event_type="ACCESS_DENIED" user="user" path="/admin" required_roles=["ADMIN"] ...
 INFO actix_security::audit: User authenticated successfully event_type="AUTHENTICATION_SUCCESS" user="admin" ip=127.0.0.1 client_ip=127.0.0.1 path="/api/action" method=GET
DEBUG actix_security::audit: Access granted event_type="ACCESS_GRANTED" user="admin" path="/api/action"
 INFO actix_security::audit: Security event event_type=CUSTOM_ACTION_PERFORMED user="admin" ip="-" path="/api/action" method="-"
[SECURITY] [INFO] [CUSTOM_ACTION_PERFORMED] user=admin path=/api/action action=data_export
```

The last two lines are one event, written by the two handlers of the `AuditLogger`.

A wrong password is logged like a request without credentials: the middleware does not say which name was tried. An application that has to know logs it from its login handler, as [security_complete](../security_complete/README.md) does, or from a `LoginAttemptGuard`.

## Event Types

What the library logs in this example:

| Event Type | Level | Description |
|------------|-------|-------------|
| `AUTHENTICATION_SUCCESS` | INFO | User authenticated, at each request |
| `AUTHENTICATION_ANONYMOUS` | DEBUG | No credentials, or wrong ones |
| `AUTHENTICATION_REQUIRED` | DEBUG | Anonymous request refused |
| `ACCESS_GRANTED` | DEBUG | User has required permissions |
| `ACCESS_DENIED` | WARN | User lacks required permissions |

`SecurityEventType` lists the events an application can log itself, `Custom(...)` included. Their severity comes from the type: `Custom` events are `Info`, unless `.severity(..)` says otherwise.

## Code Overview

```rust
// The library logs to the target `actix_security::audit`
tracing_subscriber::fmt()
    .with_env_filter(
        EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info,actix_security::audit=debug")),
    )
    .init();

// Create audit logger with handlers
let audit_logger = AuditLogger::new()
    .add_handler(TracingHandler::new())
    .add_handler(StdoutHandler::new());

// Log custom events
audit_logger.log(
    SecurityEvent::new(SecurityEventType::Custom("ACTION_PERFORMED".to_string()))
        .username(user.get_username())
        .path("/api/action")
        .detail("action", "data_export")
);
```

## Configuring Log Level

By default the example shows every audit event. `RUST_LOG` replaces its filter; it has no effect on the `StdoutHandler`, which prints whatever the application logs through the `AuditLogger`.

```bash
# Leave out the DEBUG events
RUST_LOG=actix_security::audit=info cargo run -p actix-security-examples --bin audit_logging

# Show only warnings and errors
RUST_LOG=actix_security::audit=warn cargo run -p actix-security-examples --bin audit_logging
```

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
