//! The counters of refused password checks and of dropped lock records, seen
//! from an application. The counts are the same with and without the `audit`
//! feature: run this file with both.
#![cfg(all(feature = "metrics", feature = "account-lock", feature = "http-basic"))]

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, LazyLock};
use std::time::Duration;

use actix_security_core::http::security::metrics::{LOCK_RECORDS_DROPPED, PASSWORD_CHECKS_REFUSED};
use actix_security_core::http::security::middleware::SecurityTransform;
use actix_security_core::http::security::{
    AccountLockManager, LockConfig, MemoryAuthenticator, NoOpPasswordEncoder, PasswordCheckError,
    PasswordCheckLimit, User,
};
use actix_web::http::StatusCode;
use actix_web::test::{init_service, try_call_service, TestRequest};
use actix_web::{web, App, HttpResponse};
use base64::prelude::*;
use futures_util::FutureExt;
use metrics::{Counter, Gauge, Histogram, KeyName, Metadata, Recorder, SharedString, Unit};
use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

/// What the counter `name` got since the last call, `None` when it was never
/// used. It has no label.
fn count(snapshotter: &Snapshotter, name: &str) -> Option<u64> {
    let snapshot = snapshotter.snapshot().into_vec();
    let mut series = snapshot
        .into_iter()
        .filter(|(key, ..)| key.key().name() == name);
    let (key, _, _, value) = series.next()?;
    assert!(series.next().is_none(), "one series");
    assert_eq!(key.key().labels().count(), 0);
    match value {
        DebugValue::Counter(count) => Some(count),
        other => panic!("not a counter: {other:?}"),
    }
}

async fn recorded<T>(recorder: &dyn Recorder, scenario: impl Future<Output = T>) -> T {
    let _guard = metrics::set_default_local_recorder(recorder);
    scenario.await
}

/// Runs `scenario` while a check takes the only place of `limit`.
async fn while_full<T>(limit: &PasswordCheckLimit, scenario: impl Future<Output = T>) -> T {
    let (release, released) = mpsc::channel::<()>();
    let held = limit.clone();
    let check = actix_web::rt::spawn(async move { held.run(move || released.recv()).await });
    while limit.pending() == 0 {
        actix_web::rt::time::sleep(Duration::from_millis(1)).await;
    }
    let outcome = scenario.await;
    drop(release);
    assert!(check.await.unwrap().is_ok());
    outcome
}

/// All within one minute, for which the audit log has one line.
#[actix_web::test]
async fn every_refused_password_check_is_counted() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let limit = PasswordCheckLimit::new(1, 0);

    recorded(&recorder, async {
        assert_eq!(limit.run(|| true).await, Ok(true));
        assert_eq!(count(&snapshotter, PASSWORD_CHECKS_REFUSED), None);

        while_full(&limit, async {
            for _ in 0..7 {
                assert_eq!(
                    limit.run(|| true).await,
                    Err(PasswordCheckError::Overloaded)
                );
            }
        })
        .await;
    })
    .await;

    assert_eq!(count(&snapshotter, PASSWORD_CHECKS_REFUSED), Some(7));
    assert_eq!(limit.refused(), 7);
}

/// This authenticator asks the limit before it loads the user, and again for
/// the check: a refused login is one refusal.
#[cfg(feature = "user-details")]
#[actix_web::test]
async fn login_refused_before_the_lookup_is_counted_once() {
    use actix_security_core::http::security::user_details::{
        InMemoryUserDetailsService, UserDetailsAuthenticator,
    };

    let recorder = DebuggingRecorder::new();
    let limit = PasswordCheckLimit::new(1, 0);
    let service = InMemoryUserDetailsService::with_encoder(NoOpPasswordEncoder);
    let authenticator = UserDetailsAuthenticator::new(service, NoOpPasswordEncoder)
        .password_check_limit(limit.clone());

    recorded(
        &recorder,
        while_full(&limit, async {
            for _ in 0..3 {
                assert!(authenticator.authenticate("alice", "guess").await.is_err());
            }
        }),
    )
    .await;

    let snapshotter = recorder.snapshotter();
    assert_eq!(count(&snapshotter, PASSWORD_CHECKS_REFUSED), Some(3));
}

/// A manager of 20 records, all of them counting a failure.
async fn full_table() -> AccountLockManager {
    let locks = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(20));
    for i in 0..20 {
        locks.record_failure(&format!("user-{i}")).await;
    }
    locks
}

/// A full table drops a tenth of its records at once.
#[actix_web::test]
async fn dropped_lock_records_are_counted_one_by_one() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();

    recorded(&recorder, async {
        let locks = full_table().await;
        assert_eq!(count(&snapshotter, LOCK_RECORDS_DROPPED), None);

        locks.record_failure("newcomer").await;
        assert_eq!(locks.record_count().await, 19);
        assert_eq!(count(&snapshotter, LOCK_RECORDS_DROPPED), Some(2));

        for name in ["second", "third"] {
            locks.record_failure(name).await;
        }
        assert_eq!(locks.record_count().await, 19);
        assert_eq!(count(&snapshotter, LOCK_RECORDS_DROPPED), Some(2));
    })
    .await;
}

#[actix_web::test]
async fn idle_lock_records_that_make_room_are_not_counted() {
    let recorder = DebuggingRecorder::new();

    recorded(&recorder, async {
        let locks = full_table().await;
        for i in 0..20 {
            locks.record_success(&format!("user-{i}")).await;
        }
        locks.record_failure("newcomer").await;
        assert_eq!(locks.record_count().await, 19);
    })
    .await;

    assert_eq!(count(&recorder.snapshotter(), LOCK_RECORDS_DROPPED), None);
}

/// Runs a function of the test for each counter it is asked for.
struct Hook<F>(F);

impl<F: Fn(&str)> Recorder for Hook<F> {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &metrics::Key, _: &Metadata<'_>) -> Counter {
        (self.0)(key.name());
        Counter::noop()
    }

    fn register_gauge(&self, _: &metrics::Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &metrics::Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

#[actix_web::test]
async fn records_are_counted_outside_the_lock_of_the_table() {
    let locks = full_table().await;
    let answers = AtomicUsize::new(0);
    let recorder = Hook(|name: &str| {
        if name == LOCK_RECORDS_DROPPED {
            assert_eq!(locks.record_count().now_or_never(), Some(19));
            answers.fetch_add(1, Ordering::Relaxed);
        }
    });

    recorded(&recorder, locks.record_failure("newcomer")).await;

    assert_eq!(answers.load(Ordering::Relaxed), 1);
}

static LIMIT: LazyLock<PasswordCheckLimit> = LazyLock::new(|| PasswordCheckLimit::new(1, 0));

fn limited() -> MemoryAuthenticator {
    MemoryAuthenticator::with_encoder(NoOpPasswordEncoder)
        .with_user(User::with_encoded_password(
            "alice",
            "alice-password".into(),
        ))
        .password_check_limit(LIMIT.clone())
}

/// Status and `Retry-After` of a login while the server is busy.
async fn busy_login() -> (StatusCode, Option<String>) {
    let security = SecurityTransform::new()
        .config_authenticator(limited)
        .method_security_only();
    let app = App::new()
        .wrap(security)
        .default_service(web::to(HttpResponse::Ok));
    let app = init_service(app).await;
    let credentials = BASE64_STANDARD.encode("alice:alice-password");
    let request = TestRequest::default()
        .insert_header(("Authorization", format!("Basic {credentials}")))
        .to_request();
    let response = match while_full(&LIMIT, try_call_service(&app, request)).await {
        Ok(response) => response.into_parts().1.map_into_boxed_body(),
        Err(error) => error.error_response(),
    };
    let retry_after = response.headers().get("Retry-After");
    let retry_after = retry_after.map(|value| value.to_str().unwrap().to_string());
    (response.status(), retry_after)
}

#[actix_web::test]
async fn panicking_recorder_changes_no_outcome() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let recorder = Hook(move |name: &str| {
        seen.lock().unwrap().push(name.to_string());
        panic!("the recorder failed");
    });

    let expected = busy_login().await;
    assert_eq!(expected.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(recorded(&recorder, busy_login()).await, expected);

    let locks = full_table().await;
    recorded(&recorder, locks.record_failure("newcomer")).await;
    assert_eq!(locks.record_count().await, 19);
    assert_eq!(locks.get_failed_attempts("newcomer").await, 1);

    for name in [PASSWORD_CHECKS_REFUSED, LOCK_RECORDS_DROPPED] {
        let calls = calls.lock().unwrap_or_else(|e| e.into_inner());
        assert!(calls.iter().any(|call| call == name), "{name}");
    }
}
