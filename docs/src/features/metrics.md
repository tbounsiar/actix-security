# Metrics

With the `metrics` feature, the components of the crate count what they decide: logins, refused credentials, locked accounts, denied requests. The counters go through the [`metrics`](https://docs.rs/metrics) facade, and the application chooses the exporter: Prometheus, OpenTelemetry, StatsD.

Metrics tell how many and how fast, for graphs and alerts. To know who and where, use [Audit Logging](./audit-logging.md). Neither feature needs the other.

## Feature Flag

```toml
[dependencies]
actix-security = { version = "0.10", features = ["metrics"] }
metrics-exporter-prometheus = { version = "0.19", default-features = false }
```

### Version of the Exporter

The exporter has to be built on `metrics` 0.25, like this crate. The recorder is a global of one version of the facade: an exporter built on `metrics` 0.24 receives nothing from this crate, and there is no error. The counters are only missing.

`cargo tree -i metrics` shows the version in use. When it answers that the specification is ambiguous, two versions are in the build, and it lists them.

## Setup

Install the recorder once, before the server starts. What happens before is not counted. Without a recorder, nothing is counted.

```rust
use actix_security::http::security::metrics;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

fn install_recorder() -> PrometheusHandle {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .expect("the metrics recorder is set once");
    // The descriptions of the counters, after the recorder is installed
    metrics::describe();
    handle
}
```

Nothing else has to be configured. `handle.render()` gives the text that Prometheus reads. Serve it from a second server, on an address of its own:

```rust
#[get("/metrics")]
async fn counters(handle: web::Data<PrometheusHandle>) -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4; charset=utf-8")
        .body(handle.render())
}

let handle = web::Data::new(install_recorder());
HttpServer::new(move || App::new().app_data(handle.clone()).service(counters))
    .workers(1)
    .bind("127.0.0.1:9000")?
    .run()
```

With `install_recorder()`, the application calls `handle.run_upkeep()` from a periodic task. This crate records counters only, but the histograms of the application would grow without it.

The exporter can also run its own HTTP server, with its `http-listener` feature. Give it an address: without one, it listens on `0.0.0.0:9000`, that is on every interface.

```rust
PrometheusBuilder::new()
    .with_http_listener(([127, 0, 0, 1], 9000))
    .install()
    .expect("the metrics exporter starts");
metrics::describe();
```

## Keep the Endpoint Private

**The metrics endpoint must not be public.** The answer to a failed login does not say why it failed. The counters do: a client that sends one login and then reads them sees whether `reason="account_locked"` or `reason="account_disabled"` went up. It learns the state of the account, and a disabled account is one that exists. The counters also tell an attacker how the defences react: when the rate limiter starts to refuse, when lock records are dropped.

- Bind the endpoint to loopback or to a private interface, as above, not to the address of the application.
- When Prometheus runs on another machine, let only that machine reach the port.
- Do not make it a route of the application: one wrong URL rule would publish it.

## Counters

| Name | Constant | Labels | Counts |
|------|----------|--------|--------|
| `actix_security_events_total` | `EVENTS` | `event`, `credential`, `reason` | Security events |
| `actix_security_password_checks_refused_total` | `PASSWORD_CHECKS_REFUSED` | none | Password checks that a `PasswordCheckLimit` refused, all the limits of the process together |
| `actix_security_account_lock_records_dropped_total` | `LOCK_RECORDS_DROPPED` | none | Records in use that a full `AccountLockManager` table dropped |

The constants are in `actix_security::http::security::metrics`.

A series appears with its first event. Until then, it is absent rather than zero.

### Labels

The three labels of `actix_security_events_total` are always there, with `none` when one does not apply.

| Label | Content | Examples |
|-------|---------|----------|
| `event` | Name of a [built-in event](./audit-logging.md#built-in-events), in lower case | `authentication_failure`, `access_denied` |
| `credential` | What the client presented | `password`, `bearer_token`, `api_key`, `one_time_token`, `none` |
| `reason` | Why it was refused | `bad_credentials`, `expired_token`, `none` |

The most useful events:

| `event` | `credential` | `reason` |
|---------|--------------|----------|
| `authentication_success` | `none` for a request authenticated by the middleware, the credential for a login | `none` |
| `authentication_failure` | What was refused | See the [reasons](./audit-logging.md#authentication) |
| `authentication_unavailable` | `none`, or `one_time_token` for a dropped request for a token | `overloaded`, `token_limit` |
| `authentication_backend_error` | `none`, or the credential that could not be checked | `none`, `delivery_failed` |
| `account_locked` | `none` | `none` |
| `session_created` | `none` | `none` |
| `access_denied` | `none` | `url_rule`, `method_security`, `websocket` |
| `firewall_rejected` | `none` | `forbidden_encoded_sequence`, `path_not_normalized`, `control_character` |
| `rate_limit_exceeded` | `none` | `none` |
| `csrf_token_missing` | `none` | `token_missing` |
| `csrf_validation_failed` | `none` | `token_mismatch` |
| `websocket_origin_rejected` | `none` | `origin_not_allowed`, `origin_missing` |

The other events of the catalogue are counted too, except the two that have a counter of their own. The log level and `min_severity` of the `audit` feature change no count.

One request can give several events: a refused password on a protected page counts one `authentication_failure` and one `authentication_required`. A sum over all the events means nothing, so filter on `event`. With several authenticators, a token that one refuses and another accepts is not a failure.

No label comes from a request. Names, addresses, paths and origins are left out, so a client cannot create series.

### Refused Password Checks

Each refusal counts, where the audit event `PASSWORD_CHECK_REFUSED` comes once a minute at most. For one limit alone, read `PasswordCheckLimit::refused()`.

### Dropped Lock Records

A record is in use while it counts failures or holds a lock. When a table is full of them, the oldest are dropped, and the accounts they followed get new attempts: `max_records` is too low, or failed logins arrive on many names.

The counter goes up by the number of records dropped, like the field `dropped` of `ACCOUNT_LOCK_RECORDS_DROPPED`. It leaves out:

- idle records, which protect nothing any more and go first;
- records of names reported as unknown. They have a bound of their own and never take the place of an account.

The built-in authenticators report the names that their user store does not have, and `PendingAttempt::fail_unknown_user()` does it in your own login code. `record_failure()`, `record_failure_with_ip()` and `PendingAttempt::fail()` take every name for the one of an account: made-up names are then counted here, and can take the place of an account.

## Alerts

The thresholds are examples: look at your normal traffic first.

```promql
# Refused passwords, per second. Someone is guessing
sum(rate(actix_security_events_total{event="authentication_failure", credential="password"}[5m])) > 1

# Failures by kind of credential, for a graph
sum by (credential) (rate(actix_security_events_total{event="authentication_failure"}[5m]))

# Many accounts locked within a quarter of an hour
sum(increase(actix_security_events_total{event="account_locked"}[15m])) > 10

# A user store, a directory or a key set that does not answer
sum(rate(actix_security_events_total{event=~"authentication_backend_error|jwks_refresh_failed"}[5m])) > 0

# Logins refused because the server is busy
sum(rate(actix_security_password_checks_refused_total[5m])) > 0

# Locks and failures forgotten: raise max_records
sum(increase(actix_security_account_lock_records_dropped_total[15m])) > 0
```

`rate()` and `increase()` need two samples of a series. The event that creates a series is the first one, so they do not see it: an alert on `> 0` fires from the second event. For a rare event, add the series that were absent 15 minutes ago:

```promql
increase(actix_security_account_lock_records_dropped_total[15m]) > 0
  or (
    actix_security_account_lock_records_dropped_total
      unless actix_security_account_lock_records_dropped_total offset 15m
  )
```

Do not use the `unless` part alone. For 15 minutes after a restart, its `offset` side still finds the series of the previous process, so the alert would come late. `increase()` covers that case while the old samples are in its window. The `unless` part can also be true without a new event, when a gap in the scraping left no sample 15 minutes ago.

## Behaviour

- The recorder is called on the thread that serves the request, at the moment of the decision. The usual exporters add to an atomic number there.
- A panic of the recorder is caught, and the response does not change. With `panic = "abort"` it ends the process.
- The counters are those of one process and start again at zero with it. `rate()` and `increase()` allow for that.

## Complete Example

[`examples/src/metrics`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/metrics) is a complete program, with the application on one port and the counters on another:

```bash
cargo run -p actix-security-examples --bin metrics
```

## Testing

```bash
# A login, then a wrong password
curl -u user:user http://127.0.0.1:8080/
curl -i -u user:wrong http://127.0.0.1:8080/

# The counters
curl http://127.0.0.1:9000/metrics
```

In your own tests, `DebuggingRecorder` of the `metrics-util` crate (0.21 for `metrics` 0.25) keeps the counts in memory, and `metrics::with_local_recorder()` limits it to one thread.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| Micrometer | `metrics` facade |
| `MeterRegistry` | Recorder of the exporter |
| `ObservationAuthenticationManager` | `event="authentication_success"`, `event="authentication_failure"` |
| `ObservationAuthorizationManager` | `event="access_granted"`, `event="access_denied"` |
| Actuator endpoint `/actuator/prometheus` | Served by the application or the exporter |
