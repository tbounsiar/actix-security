# Metrics Example

The library counts logins, refusals and locks by itself. This example installs a Prometheus recorder and serves the counters on a port of their own.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["metrics", "account-lock", "http-basic", "argon2"] }
metrics-exporter-prometheus = { version = "0.19", default-features = false }
futures-util = "0.3"
env_logger = "0.11"
```

The exporter has to be built on `metrics` 0.25, as 0.19 is. One built on 0.24 receives nothing, without an error.

## Features

- Counters of the security events, in the Prometheus format
- A second server for them, on loopback
- An account lock after 3 wrong passwords, to see it counted

## Running the Example

```bash
cargo run -p actix-security-examples --bin metrics
```

The application will start at `http://127.0.0.1:8080`, and the counters at `http://127.0.0.1:9000/metrics`.

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `:8080/` | Authenticated | Name of the user |
| `:8080/admin` | Role: ADMIN | Admin-only page |
| `:9000/metrics` | None: loopback only | Counters |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

```bash
# A login (200), then a page that needs another role (403)
curl -u user:user http://127.0.0.1:8080/
curl -i -u user:user http://127.0.0.1:8080/admin

# 3 wrong passwords (401) lock the account
for i in {1..3}; do
  curl -s -o /dev/null -w '%{http_code}\n' -u user:wrong http://127.0.0.1:8080/
done

# The right password is refused too, with the same answer (401)
curl -i -u user:user http://127.0.0.1:8080/

# A path that hides a slash (400)
curl -i http://127.0.0.1:8080/admin%2fusers

# The counters
curl http://127.0.0.1:9000/metrics
```

After these requests, the last command prints:

```text
# HELP actix_security_events_total Security events, by event, credential and reason of a refusal
# TYPE actix_security_events_total counter
actix_security_events_total{event="authentication_failure",credential="password",reason="account_locked"} 1
actix_security_events_total{event="authentication_failure",credential="password",reason="bad_credentials"} 3
actix_security_events_total{event="access_denied",credential="none",reason="url_rule"} 1
actix_security_events_total{event="authentication_required",credential="none",reason="url_rule"} 4
actix_security_events_total{event="account_locked",credential="none",reason="none"} 1
actix_security_events_total{event="firewall_rejected",credential="none",reason="forbidden_encoded_sequence"} 1
actix_security_events_total{event="authentication_success",credential="none",reason="none"} 2
```

The order of the series can change. A series appears with its first event: before the first request, the answer is empty.

The answer to the last login does not say that the account is locked. The counters do, with `reason="account_locked"`: this is why they must not be public.

## Code Overview

```rust
// Once, before the servers start
let handle = PrometheusBuilder::new()
    .install_recorder()
    .expect("the metrics recorder is set once");
metrics::describe();

// The server that Prometheus reads
#[get("/metrics")]
async fn counters(handle: web::Data<PrometheusHandle>) -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4; charset=utf-8")
        .body(handle.render())
}

HttpServer::new(move || App::new().app_data(handle.clone()).service(counters))
    .workers(1)
    .listen(TcpListener::bind("127.0.0.1:9000")?)?
```

[Metrics](../../../docs/src/features/metrics.md) in the guide lists the counters and their labels, with alert queries.

## Before Production

- Keep the port of the counters private. When Prometheus runs on another machine, bind it to a private interface and let only that machine reach it.
- Load the users from a store instead of writing them in the source, and serve the application over HTTPS: HTTP Basic sends the password with every request.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| Micrometer | `metrics` facade |
| `MeterRegistry` | `PrometheusBuilder` |
| Actuator endpoint `/actuator/prometheus` | `run_metrics()` of this example |

## Related Examples

- [Audit Logging](../audit_logging/README.md) - The same events, one by one
- [Account Locking](../account_locking/README.md) - The lock in a login handler
- [HTTP Basic Authentication](../basic_auth/README.md) - Username/password auth
