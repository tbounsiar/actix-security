//! The counter of security events, seen from an application. The counts are
//! the same with and without the `audit` feature: run this file with both.
#![cfg(all(
    feature = "metrics",
    feature = "account-lock",
    feature = "csrf",
    feature = "http-basic",
    feature = "jwt",
    feature = "rate-limit",
    feature = "session",
    feature = "websocket"
))]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use actix_security_core::http::security::csrf::{CsrfConfig, CsrfProtection};
use actix_security_core::http::security::jwt::{JwtAuthenticator, JwtConfig};
use actix_security_core::http::security::metrics::EVENTS;
use actix_security_core::http::security::middleware::SecurityTransform;
use actix_security_core::http::security::rate_limit::{RateLimitConfig, RateLimiter};
use actix_security_core::http::security::session::{SessionAuthenticator, SessionConfig};
use actix_security_core::http::security::websocket::OriginValidator;
use actix_security_core::http::security::{
    Access, AccountLockManager, AuthorizationManager, DelegatingAuthenticator, LockConfig,
    MemoryAuthenticator, NoOpPasswordEncoder, RequestMatcherAuthorizer, User,
};
use actix_session::{storage::CookieSessionStore, SessionExt, SessionMiddleware};
use actix_web::body::to_bytes;
use actix_web::cookie::Key;
use actix_web::http::StatusCode;
use actix_web::test::{init_service, try_call_service, TestRequest};
use actix_web::{web, App, HttpResponse};
use base64::prelude::*;
use futures_util::FutureExt;
use metrics::{
    Counter, CounterFn, Gauge, Histogram, KeyName, Metadata, Recorder, SharedString, Unit,
};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

/// The count of each `event credential reason`.
type Counts = BTreeMap<String, u64>;

fn counts(expected: &[(&str, u64)]) -> Counts {
    expected
        .iter()
        .map(|(series, count)| (series.to_string(), *count))
        .collect()
}

/// What `scenario` counts. Each test has its own recorder: the one of the
/// thread.
async fn counted(scenario: impl Future<Output = ()>) -> Counts {
    let recorder = DebuggingRecorder::new();
    let guard = metrics::set_default_local_recorder(&recorder);
    scenario.await;
    drop(guard);

    let snapshot = recorder.snapshotter().snapshot().into_vec();
    let series = snapshot.into_iter().map(|(key, _, _, value)| {
        let key = key.key();
        assert_eq!(key.name(), EVENTS);
        let (names, values): (Vec<_>, Vec<_>) = key.labels().map(|l| (l.key(), l.value())).unzip();
        assert_eq!(names, ["event", "credential", "reason"]);
        let DebugValue::Counter(count) = value else {
            panic!("not a counter: {value:?}");
        };
        (values.join(" "), count)
    });
    series.collect()
}

fn alice() -> User {
    User::with_encoded_password("alice", "alice-password".into()).roles(&["USER".into()])
}

fn memory() -> MemoryAuthenticator {
    MemoryAuthenticator::with_encoder(NoOpPasswordEncoder).with_user(alice())
}

fn rules() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/home", Access::new().authenticated())
}

fn basic(username: &str, password: &str) -> String {
    let credentials = BASE64_STANDARD.encode(format!("{username}:{password}"));
    format!("Basic {credentials}")
}

/// What a client gets: status, headers and body.
type Answer = (StatusCode, Vec<(String, String)>, web::Bytes);

/// Sends requests to an application. A macro, since the type of the
/// application cannot be written.
macro_rules! answers {
    ($app:expr, $requests:expr) => {{
        let app = init_service($app.default_service(web::to(HttpResponse::Ok))).await;
        let mut answers: Vec<Answer> = Vec::new();
        for request in $requests {
            let response = match try_call_service(&app, request.to_request()).await {
                Ok(response) => response.into_parts().1.map_into_boxed_body(),
                Err(error) => error.error_response(),
            };
            let headers = response.headers().iter();
            let mut headers: Vec<_> = headers
                .map(|(name, value)| (name.to_string(), format!("{value:?}")))
                .collect();
            headers.sort();
            let status = response.status();
            answers.push((
                status,
                headers,
                to_bytes(response.into_body()).await.unwrap(),
            ));
        }
        answers
    }};
}

async fn secured(path: &str, authorization: Option<String>) -> Answer {
    let security = SecurityTransform::new()
        .config_authenticator(memory)
        .config_authorizer(rules);
    let mut request = TestRequest::with_uri(path);
    if let Some(value) = authorization {
        request = request.insert_header(("Authorization", value));
    }
    answers!(App::new().wrap(security), [request]).remove(0)
}

async fn authenticated_request() {
    let login = Some(basic("alice", "alice-password"));
    assert_eq!(secured("/home", login).await.0, StatusCode::OK);
}

async fn login_in_a_handler() {
    let user = memory().authenticate("alice", "alice-password").await;
    assert!(user.unwrap().is_some());
}

async fn refused_passwords() {
    for username in ["alice", "nobody"] {
        let answer = secured("/home", Some(basic(username, "wrong"))).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
    }
}

async fn session_login() {
    let session = TestRequest::default().to_srv_request().get_session();
    SessionAuthenticator::login(&session, &alice(), &SessionConfig::new()).unwrap();
}

async fn missing_role() {
    let login = Some(basic("alice", "alice-password"));
    assert_eq!(secured("/admin", login).await.0, StatusCode::FORBIDDEN);
}

async fn rejected_path() {
    let answer = secured("/admin%2fusers", None).await;
    assert_eq!(answer.0, StatusCode::BAD_REQUEST);
}

async fn rejected_origins() {
    let validator = OriginValidator::new(&["https://app.example.com"]);
    let missing = TestRequest::with_uri("/ws");
    let other = TestRequest::with_uri("/ws").insert_header(("Origin", "https://evil.example.com"));
    for request in [missing, other] {
        assert!(validator.validate(&request.to_http_request()).is_err());
    }
}

async fn locked_account() {
    let locks = AccountLockManager::new(LockConfig::new().max_attempts(2));
    let memory = memory().login_attempt_guard(locks);
    for password in ["wrong", "wrong", "alice-password"] {
        let user = memory.authenticate("alice", password).await;
        assert!(user.unwrap().is_none());
    }
}

async fn rate_limited() -> Vec<Answer> {
    let limiter = RateLimiter::new(RateLimitConfig::new().max_requests(1));
    let request = || TestRequest::default().peer_addr("192.0.2.10:4321".parse().unwrap());
    answers!(App::new().wrap(limiter), [request(), request(), request()])
}

async fn too_many_requests() {
    let answers = rate_limited().await;
    assert_eq!(answers[2].0, StatusCode::TOO_MANY_REQUESTS);
}

async fn without_csrf_token(token: Option<&str>) -> Answer {
    let sessions = SessionMiddleware::builder(CookieSessionStore::default(), Key::from(&[7; 64]));
    let app = App::new()
        .wrap(CsrfProtection::new(CsrfConfig::new()))
        .wrap(sessions.build());
    let mut request = TestRequest::post().uri("/transfer");
    if let Some(token) = token {
        request = request.insert_header(("X-CSRF-TOKEN", token));
    }
    answers!(app, [request]).remove(0)
}

async fn missing_csrf_token() {
    assert_eq!(without_csrf_token(None).await.0, StatusCode::FORBIDDEN);
}

async fn wrong_csrf_token() {
    let answer = without_csrf_token(Some("wrong")).await;
    assert_eq!(answer.0, StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn authentication_success() {
    assert_eq!(
        counted(authenticated_request()).await,
        counts(&[
            ("authentication_success none none", 1),
            ("access_granted none none", 1),
        ])
    );
    assert_eq!(
        counted(login_in_a_handler()).await,
        counts(&[("authentication_success password none", 1)])
    );
}

/// A name without an account counts like the one of an account.
#[actix_web::test]
async fn authentication_failure() {
    assert_eq!(
        counted(refused_passwords()).await,
        counts(&[
            ("authentication_failure password bad_credentials", 2),
            ("authentication_required none url_rule", 2),
        ])
    );
}

#[actix_web::test]
async fn session_created() {
    assert_eq!(
        counted(session_login()).await,
        counts(&[("session_created none none", 1)])
    );
}

#[actix_web::test]
async fn access_denied() {
    assert_eq!(
        counted(missing_role()).await,
        counts(&[
            ("authentication_success none none", 1),
            ("access_denied none url_rule", 1),
        ])
    );
}

#[actix_web::test]
async fn firewall_rejected() {
    assert_eq!(
        counted(rejected_path()).await,
        counts(&[("firewall_rejected none forbidden_encoded_sequence", 1)])
    );
}

#[actix_web::test]
async fn websocket_origin_rejected() {
    assert_eq!(
        counted(rejected_origins()).await,
        counts(&[
            ("websocket_origin_rejected none origin_missing", 1),
            ("websocket_origin_rejected none origin_not_allowed", 1),
        ])
    );
}

#[actix_web::test]
async fn account_locked() {
    assert_eq!(
        counted(locked_account()).await,
        counts(&[
            ("account_locked none none", 1),
            ("authentication_failure password bad_credentials", 2),
            ("authentication_failure password account_locked", 1),
        ])
    );
}

#[actix_web::test]
async fn rate_limit_exceeded() {
    assert_eq!(
        counted(too_many_requests()).await,
        counts(&[("rate_limit_exceeded none none", 2)])
    );
}

#[actix_web::test]
async fn csrf_token_missing() {
    assert_eq!(
        counted(missing_csrf_token()).await,
        counts(&[("csrf_token_missing none token_missing", 1)])
    );
}

#[actix_web::test]
async fn csrf_validation_failed() {
    assert_eq!(
        counted(wrong_csrf_token()).await,
        counts(&[("csrf_validation_failed none token_mismatch", 1)])
    );
}

/// The logger drops what is under its severity, the counter does not.
#[cfg(feature = "audit")]
#[actix_web::test]
async fn counts_do_not_depend_on_the_audit_logger() {
    use actix_security_core::http::security::audit::{
        init_global_logger, AuditLogger, InMemoryEventStore, SecurityEventSeverity,
    };

    async fn everything() {
        authenticated_request().await;
        login_in_a_handler().await;
        refused_passwords().await;
        session_login().await;
        missing_role().await;
        rejected_path().await;
        rejected_origins().await;
        locked_account().await;
        too_many_requests().await;
        missing_csrf_token().await;
        wrong_csrf_token().await;
    }

    let without_logger = counted(everything()).await;
    let store = InMemoryEventStore::new();
    let logger = AuditLogger::new()
        .min_severity(SecurityEventSeverity::Error)
        .add_handler(store.clone());
    init_global_logger(logger).unwrap();
    let with_logger = counted(everything()).await;

    assert_eq!(with_logger, without_logger);
    assert_eq!(with_logger["session_created none none"], 1);
    let events = store.get_events();
    assert!(!events.is_empty());
    let dropped = |name: &str| events.iter().all(|e| e.event_type.to_string() != name);
    assert!(dropped("SESSION_CREATED") && dropped("AUTHENTICATION_SUCCESS"));
}

const SECRET: &str = "a-secret-long-enough-for-hs256-tokens";
const OTHER_SECRET: &str = "another-secret-long-enough-for-hs256!";

fn jwt(secret: &str) -> JwtAuthenticator {
    JwtAuthenticator::new(JwtConfig::new(secret))
}

fn delegates() -> DelegatingAuthenticator {
    DelegatingAuthenticator::new()
        .add_authenticator(jwt(OTHER_SECRET))
        .add_authenticator(jwt(SECRET))
}

async fn with_token(token: &str) -> StatusCode {
    let security = SecurityTransform::new()
        .config_authenticator(delegates)
        .config_authorizer(rules);
    let request =
        TestRequest::with_uri("/home").insert_header(("Authorization", format!("Bearer {token}")));
    answers!(App::new().wrap(security), [request]).remove(0).0
}

#[actix_web::test]
async fn token_another_authenticator_accepts_is_no_failure() {
    let accepted = async {
        let token = jwt(SECRET).generate_token(&alice()).unwrap();
        assert_eq!(with_token(&token).await, StatusCode::OK);
    };
    assert_eq!(
        counted(accepted).await,
        counts(&[
            ("authentication_success none none", 1),
            ("access_granted none none", 1),
        ])
    );

    let refused = async {
        assert_eq!(with_token("garbage").await, StatusCode::UNAUTHORIZED);
    };
    assert_eq!(
        counted(refused).await,
        counts(&[
            ("authentication_failure bearer_token invalid_token", 1),
            ("authentication_required none url_rule", 1),
        ])
    );
}

/// The number of series does not grow with what clients send.
#[actix_web::test]
async fn values_of_a_request_create_no_series() {
    async fn round(name: &str) {
        let login = |password| Some(basic(name, password));
        secured(&format!("/{name}"), login("wrong")).await;
        secured(&format!("/{name}%2f"), None).await;
        with_token(name).await;
        without_csrf_token(Some(name)).await;
        let locks = AccountLockManager::new(LockConfig::new().max_attempts(1));
        locks.record_failure(name).await;
        let origin = format!("https://{name}.example.com");
        let request = TestRequest::with_uri(&format!("/{name}")).insert_header(("Origin", origin));
        let validator = OriginValidator::new(&["https://app.example.com"]);
        assert!(validator.validate(&request.to_http_request()).is_err());
    }

    let known = counted(round("alice")).await;
    let random = counted(async {
        for _ in 0..20 {
            round(&format!("x{:032x}", rand::random::<u128>())).await;
        }
    })
    .await;

    assert_eq!(known.len(), 7, "{known:?}");
    assert!(random.keys().eq(known.keys()), "{random:?}");
    assert!(random.values().all(|count| *count >= 20), "{random:?}");
}

/// Fails when a counter is asked for, or when it is incremented.
struct Panicking {
    on_register: bool,
    calls: Arc<AtomicUsize>,
}

struct PanickingCounter(Arc<AtomicUsize>);

impl CounterFn for PanickingCounter {
    fn increment(&self, _: u64) {
        self.0.fetch_add(1, Ordering::Relaxed);
        panic!("the counter failed");
    }

    fn absolute(&self, _: u64) {}
}

impl Recorder for Panicking {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, _: &metrics::Key, _: &Metadata<'_>) -> Counter {
        if self.on_register {
            self.calls.fetch_add(1, Ordering::Relaxed);
            panic!("the recorder failed");
        }
        Counter::from_arc(Arc::new(PanickingCounter(self.calls.clone())))
    }

    fn register_gauge(&self, _: &metrics::Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &metrics::Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

#[actix_web::test]
async fn panicking_recorder_changes_no_response() {
    async fn responses() -> Vec<Answer> {
        let mut answers = vec![
            secured("/home", Some(basic("alice", "alice-password"))).await,
            secured("/home", Some(basic("alice", "wrong"))).await,
            secured("/home", None).await,
            secured("/admin", Some(basic("alice", "alice-password"))).await,
            secured("/admin%2fusers", None).await,
            without_csrf_token(None).await,
            without_csrf_token(Some("wrong")).await,
        ];
        answers.extend(rate_limited().await);
        answers
    }

    let expected = responses().await;
    for on_register in [true, false] {
        let calls = Arc::new(AtomicUsize::new(0));
        let recorder = Panicking {
            on_register,
            calls: calls.clone(),
        };
        let guard = metrics::set_default_local_recorder(&recorder);
        let answers = responses().await;
        drop(guard);

        assert_eq!(answers, expected);
        assert!(calls.load(Ordering::Relaxed) >= expected.len());
    }
}

/// Asks the lock manager for the account while the lock is being counted.
struct Reentrant {
    locks: AccountLockManager,
    answered: AtomicUsize,
}

impl Recorder for Reentrant {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, _: &metrics::Key, _: &Metadata<'_>) -> Counter {
        let locked = self.locks.is_locked("alice").now_or_never();
        assert_eq!(locked, Some(true));
        self.answered.fetch_add(1, Ordering::Relaxed);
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
async fn account_lock_is_counted_outside_the_lock_of_the_table() {
    let locks = AccountLockManager::new(LockConfig::new().max_attempts(1));
    let recorder = Reentrant {
        locks: locks.clone(),
        answered: AtomicUsize::new(0),
    };

    let guard = metrics::set_default_local_recorder(&recorder);
    locks.record_failure("alice").await;
    drop(guard);

    assert_eq!(recorder.answered.load(Ordering::Relaxed), 1);
}
