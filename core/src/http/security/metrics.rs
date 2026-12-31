//! Counters of the security events, through the [`metrics`](https://docs.rs/metrics)
//! facade.
//!
//! The components of the crate count what they decide: logins, refused
//! credentials, locked accounts, denied requests. The application installs
//! the recorder of its choice (Prometheus, OpenTelemetry, StatsD). Without
//! one, nothing is counted.
//!
//! # Usage
//!
//! ```ignore
//! use actix_security::http::security::metrics;
//!
//! // Any recorder of the `metrics` 0.25 facade. Here, the one of
//! // `metrics-exporter-prometheus`, on loopback.
//! PrometheusBuilder::new()
//!     .with_http_listener(([127, 0, 0, 1], 9000))
//!     .install()?;
//! metrics::describe();
//! ```
//!
//! The recorder is a global of one version of the facade: an exporter built
//! on `metrics` 0.24 receives nothing, and there is no error.
//!
//! # The Counters
//!
//! [`EVENTS`] has three labels, always present, with `none` when one does not
//! apply:
//!
//! - `event`: the name of a built-in event of the `audit` feature, in lower
//!   case, such as `authentication_failure`;
//! - `credential`: what the client presented, such as `password`;
//! - `reason`: why it was refused, such as `bad_credentials`.
//!
//! `authentication_success` without a credential is a request authenticated
//! by the middleware. With one, it is a login.
//!
//! A sum over all the events means nothing, since one request can give
//! several: filter on `event`.
//!
//! `password_check_refused` and `account_lock_records_dropped` are not in it:
//! the first is reported once a minute at most, and the second once for many
//! records. Each has a counter without labels, which holds the real number:
//! [`PASSWORD_CHECKS_REFUSED`] and [`LOCK_RECORDS_DROPPED`].
//!
//! The `audit` feature is not needed, and its log levels and `min_severity`
//! change no count.
//!
//! # Security
//!
//! - No label comes from a request: names, addresses, paths and origins are
//!   left out, so a client cannot create series.
//! - Keep the endpoint of the exporter private. A client that sends a login
//!   and reads the counters learns the `reason` that the response hides, such
//!   as `account_locked`.
//! - The recorder is called on the thread that serves the request. A panic in
//!   it is caught and the response does not change. With `panic = "abort"` it
//!   ends the process.
//!
//! # Spring Security Comparison
//! Spring Security records its observations through Micrometer, a facade
//! too: `ObservationAuthenticationManager` and
//! `ObservationAuthorizationManager`.

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::report::Event;

/// Name of the counter of security events.
pub const EVENTS: &str = "actix_security_events_total";

/// Name of the counter of the password checks that a
/// [`PasswordCheckLimit`](super::PasswordCheckLimit) refused, all the limits
/// of the process together.
pub const PASSWORD_CHECKS_REFUSED: &str = "actix_security_password_checks_refused_total";

/// Name of the counter of the records that full `AccountLockManager` tables
/// dropped while they still counted failures or held a lock. Idle records
/// and those of unknown names are left out, as in the audit event.
pub const LOCK_RECORDS_DROPPED: &str = "actix_security_account_lock_records_dropped_total";

/// Value of a label that does not apply. A series without the label would be
/// missed by a query that names it.
const NONE: &str = "none";

/// Gives the recorder the descriptions of the counters. Call it once, after
/// the recorder is installed.
pub fn describe() {
    ::metrics::describe_counter!(
        EVENTS,
        "Security events, by event, credential and reason of a refusal"
    );
    ::metrics::describe_counter!(
        PASSWORD_CHECKS_REFUSED,
        "Password checks refused because too many were running or waiting"
    );
    ::metrics::describe_counter!(
        LOCK_RECORDS_DROPPED,
        "Account lock records in use that were dropped from a full table"
    );
}

/// Counts one refused password check.
pub(super) fn count_refused_password_check() {
    guarded(|| ::metrics::counter!(PASSWORD_CHECKS_REFUSED).increment(1));
}

/// Counts the lock records in use that one step dropped.
#[cfg(feature = "account-lock")]
pub(super) fn count_dropped_lock_records(dropped: usize) {
    guarded(|| ::metrics::counter!(LOCK_RECORDS_DROPPED).increment(dropped as u64));
}

/// Counts one event.
pub(super) fn count(event: Event, credential: Option<&'static str>, reason: Option<&'static str>) {
    let Some(event) = label(event) else {
        return;
    };
    guarded(|| {
        ::metrics::counter!(
            EVENTS,
            "event" => event,
            "credential" => credential.unwrap_or(NONE),
            "reason" => reason.unwrap_or(NONE),
        )
        .increment(1);
    });
}

/// Calls the recorder of the application. The panic hook has already told
/// about a panic, and the decision that is being counted must stand.
fn guarded(record: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(record));
}

/// The `event` label, `None` for an event that is not counted here.
fn label(event: Event) -> Option<&'static str> {
    Some(match event {
        Event::AuthenticationSuccess => "authentication_success",
        Event::AuthenticationFailure => "authentication_failure",
        Event::AuthenticationAnonymous => "authentication_anonymous",
        Event::AuthenticationRequired => "authentication_required",
        Event::AuthenticationUnavailable => "authentication_unavailable",
        Event::AuthenticationBackendError => "authentication_backend_error",
        Event::JwksRefreshFailed => "jwks_refresh_failed",
        Event::AccountLocked => "account_locked",
        Event::SessionCreated => "session_created",
        Event::SessionExpired => "session_expired",
        Event::Logout => "logout",
        Event::AccessGranted => "access_granted",
        Event::AccessDenied => "access_denied",
        Event::PermissionEvaluationError => "permission_evaluation_error",
        Event::FirewallRejected => "firewall_rejected",
        Event::CsrfTokenMissing => "csrf_token_missing",
        Event::CsrfValidationFailed => "csrf_validation_failed",
        Event::RateLimitExceeded => "rate_limit_exceeded",
        Event::WebSocketOriginRejected => "websocket_origin_rejected",
        // Reported once a minute at most, and once for many records: a count
        // of the reports would be wrong. They have their own counters.
        Event::PasswordCheckRefused | Event::AccountLockRecordsDropped => return None,
    })
}

#[cfg(test)]
mod tests {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;
    use crate::http::security::report::Report;

    #[test]
    fn report_is_counted_when_it_is_emitted() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();

        ::metrics::with_local_recorder(&recorder, || {
            describe();
            let report = Report::new(Event::Logout);
            assert!(snapshotter.snapshot().into_vec().is_empty());
            report.emit();
        });

        let series = snapshotter.snapshot().into_vec();
        let [(key, _, description, DebugValue::Counter(1))] = series.as_slice() else {
            panic!("{series:?}");
        };
        assert_eq!(key.key().name(), "actix_security_events_total");
        let labels: Vec<_> = key.key().labels().map(|l| (l.key(), l.value())).collect();
        assert_eq!(
            labels,
            [
                ("event", "logout"),
                ("credential", "none"),
                ("reason", "none")
            ]
        );
        assert!(description.is_some());
    }

    #[test]
    fn every_counter_is_described() {
        let recorder = DebuggingRecorder::new();

        ::metrics::with_local_recorder(&recorder, || {
            describe();
            for name in [EVENTS, PASSWORD_CHECKS_REFUSED, LOCK_RECORDS_DROPPED] {
                ::metrics::counter!(name).increment(1);
            }
        });

        let series = recorder.snapshotter().snapshot().into_vec();
        assert_eq!(series.len(), 3);
        for (key, _, description, _) in series {
            assert!(description.is_some(), "{key:?}");
        }
    }

    #[test]
    fn events_that_stand_for_a_quantity_are_not_counted() {
        let recorder = DebuggingRecorder::new();

        ::metrics::with_local_recorder(&recorder, || {
            Report::new(Event::PasswordCheckRefused).emit();
            Report::new(Event::AccountLockRecordsDropped).emit();
        });

        assert!(recorder.snapshotter().snapshot().into_vec().is_empty());
    }

    /// The catalogue of the guide holds for both features.
    #[cfg(feature = "audit")]
    #[test]
    fn labels_are_the_names_of_the_audit_events() {
        for event in [
            Event::AuthenticationSuccess,
            Event::AuthenticationFailure,
            Event::AuthenticationAnonymous,
            Event::AuthenticationRequired,
            Event::AuthenticationUnavailable,
            Event::AuthenticationBackendError,
            Event::JwksRefreshFailed,
            Event::AccountLocked,
            Event::SessionCreated,
            Event::SessionExpired,
            Event::Logout,
            Event::AccessGranted,
            Event::AccessDenied,
            Event::PermissionEvaluationError,
            Event::FirewallRejected,
            Event::CsrfTokenMissing,
            Event::CsrfValidationFailed,
            Event::RateLimitExceeded,
            Event::WebSocketOriginRejected,
        ] {
            let name = event.event_type().to_string().to_lowercase();
            assert_eq!(label(event), Some(name.as_str()));
        }
    }
}
