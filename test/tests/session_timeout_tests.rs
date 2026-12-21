//! Session idle timeout and maximum lifetime through the security middleware,
//! with the cookie store and the real clock.
//!
//! A limit that has to be reached is a fraction of a second and the test
//! waits longer than that; a limit that must not be reached is a default
//! (30 minutes, 12 hours). One test needs a request to be made in time:
//! `session_past_its_maximum_lifetime_is_anonymous_although_it_was_used`
//! leaves it almost three seconds.

use std::time::Duration;

use actix_session::storage::CookieSessionStore;
use actix_session::{Session, SessionMiddleware};
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::ServiceResponse;
use actix_web::http::{header, StatusCode};
use actix_web::rt::time::sleep;
use actix_web::test::{call_service, init_service, read_body, TestRequest};
use actix_web::{web, App, HttpResponse};

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthenticatedUser, SessionAuthenticator, SessionConfig, User,
};

const SHORT: Duration = Duration::from_millis(300);
const LONGER_THAN_SHORT: Duration = Duration::from_millis(450);

fn default_config() -> SessionConfig {
    SessionConfig::new()
}

fn short_idle_config() -> SessionConfig {
    SessionConfig::new().idle_timeout(SHORT)
}

fn short_lifetime_config() -> SessionConfig {
    SessionConfig::new().max_lifetime(SHORT)
}

/// With an idle timeout of ten seconds a request is recorded when the last
/// one recorded is a second old.
fn recorded_use_config() -> SessionConfig {
    SessionConfig::new()
        .idle_timeout(Duration::from_secs(10))
        .max_lifetime(Duration::from_secs(4))
}

fn authorizer() -> RequestMatcherAuthorizer {
    RequestMatcherAuthorizer::new()
        .login_url("/login")
        .add_matcher("/private.*", Access::new().authenticated())
}

async fn login(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
    let user = User::new("alice".to_string(), String::new()).roles(&["USER".into()]);
    match SessionAuthenticator::login(&session, &user, &config) {
        Ok(()) => HttpResponse::Ok().finish(),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

async fn logout(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
    SessionAuthenticator::logout(&session, &config);
    HttpResponse::Ok().finish()
}

async fn private(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body(user.get_username().to_string())
}

/// Something the application keeps in the session, next to the user.
async fn keep_note(session: Session) -> HttpResponse {
    match session.insert("note", "kept by the application") {
        Ok(()) => HttpResponse::Ok().finish(),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

async fn note(session: Session) -> HttpResponse {
    HttpResponse::Ok().body(
        session
            .get::<String>("note")
            .ok()
            .flatten()
            .unwrap_or_default(),
    )
}

macro_rules! app {
    ($config:path) => {
        init_service(
            App::new()
                .wrap(
                    SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                        .cookie_secure(false)
                        .build(),
                )
                .app_data(web::Data::new($config()))
                .route("/auth/login", web::post().to(login))
                .route("/auth/logout", web::post().to(logout))
                .route("/auth/note", web::post().to(keep_note))
                .route("/auth/note", web::get().to(note))
                .service(
                    web::scope("/private")
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator(|| SessionAuthenticator::new($config()))
                                .config_authorizer(authorizer),
                        )
                        .route("", web::get().to(private)),
                ),
        )
        .await
    };
}

fn session_cookie<B>(resp: &ServiceResponse<B>) -> Option<Cookie<'static>> {
    resp.response()
        .cookies()
        .find(|c| c.name() == "id")
        .map(|c| c.into_owned())
}

macro_rules! log_in {
    ($app:expr) => {{
        let resp = call_service(&$app, TestRequest::post().uri("/auth/login").to_request()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        session_cookie(&resp).expect("login cookie")
    }};
    ($app:expr, $cookie:expr) => {{
        let req = TestRequest::post()
            .uri("/auth/login")
            .cookie($cookie.clone())
            .to_request();
        let resp = call_service(&$app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        session_cookie(&resp).expect("login cookie")
    }};
}

macro_rules! private {
    ($app:expr, $cookie:expr) => {
        call_service(
            &$app,
            TestRequest::get()
                .uri("/private")
                .cookie($cookie.clone())
                .to_request(),
        )
        .await
    };
}

/// Writes the note into the session of `$cookie`; returns the cookie that
/// holds it.
macro_rules! keep_note {
    ($app:expr, $cookie:expr) => {{
        let req = TestRequest::post()
            .uri("/auth/note")
            .cookie($cookie.clone())
            .to_request();
        let resp = call_service(&$app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        session_cookie(&resp).expect("cookie with the note")
    }};
}

macro_rules! note {
    ($app:expr, $cookie:expr) => {{
        let req = TestRequest::get()
            .uri("/auth/note")
            .cookie($cookie.clone())
            .to_request();
        read_body(call_service(&$app, req).await).await
    }};
}

fn assert_sent_to_login<B>(resp: &ServiceResponse<B>) {
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/login")
    );
}

#[actix_web::test]
async fn session_within_its_limits_reaches_the_handler() {
    let app = app!(default_config);
    let cookie = log_in!(app);

    let resp = private!(app, cookie);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body(resp).await, "alice");
}

#[actix_web::test]
async fn idle_session_is_anonymous_and_can_log_in_again() {
    let app = app!(short_idle_config);
    let cookie = log_in!(app);
    sleep(LONGER_THAN_SHORT).await;

    let resp = private!(app, cookie);
    assert_sent_to_login(&resp);
    // The browser gets the cookie of a new, empty session in place of the
    // ended one.
    let replaced = session_cookie(&resp).expect("replacement cookie");
    assert_ne!(replaced.value(), "");
    assert_sent_to_login(&private!(app, replaced));

    // A login form posted with the cookie of the ended session logs in:
    // the macro checks the answer and the cookie.
    log_in!(app, cookie);
}

/// The login route is outside the middleware, so nothing has read the ended
/// session when `login` is called on it.
#[actix_web::test]
async fn login_over_an_ended_session_keeps_nothing_of_it() {
    let app = app!(short_idle_config);
    let cookie = keep_note!(app, log_in!(app));
    assert_eq!(note!(app, cookie), "kept by the application");
    sleep(LONGER_THAN_SHORT).await;

    let fresh = log_in!(app, cookie);
    assert_eq!(note!(app, fresh), "");

    // A session within its limits keeps what it holds through a login, as
    // the default fixation strategy says.
    let app = app!(default_config);
    let cookie = keep_note!(app, log_in!(app));
    let fresh = log_in!(app, cookie);
    assert_eq!(note!(app, fresh), "kept by the application");
}

#[actix_web::test]
async fn session_past_its_maximum_lifetime_is_anonymous_although_it_was_used() {
    let app = app!(recorded_use_config);
    let cookie = log_in!(app);

    // A good second after the login the request is recorded: the browser
    // gets the cookie that holds the new time.
    sleep(Duration::from_millis(1200)).await;
    let resp = private!(app, cookie);
    assert_eq!(resp.status(), StatusCode::OK);
    let recorded = session_cookie(&resp).expect("cookie with the recorded request");

    // Three seconds on, the session was used three seconds ago, far from its
    // idle timeout, and it is more than four seconds old.
    sleep(Duration::from_millis(3000)).await;
    assert_sent_to_login(&private!(app, recorded));
}

/// The cookie store keeps the state in the cookie, so `logout` cannot reach
/// a copy of it. The guide says so; this pins it.
#[actix_web::test]
async fn cookie_copied_before_logout_still_authenticates_with_the_cookie_store() {
    let app = app!(default_config);
    let copy = log_in!(app);

    let req = TestRequest::post()
        .uri("/auth/logout")
        .cookie(copy.clone())
        .to_request();
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(session_cookie(&resp).expect("removal cookie").value(), "");

    assert_eq!(private!(app, copy).status(), StatusCode::OK);
}

/// What bounds the copy: it ends with the session's limits, whatever the
/// store.
#[actix_web::test]
async fn cookie_copied_before_logout_is_refused_once_a_limit_is_reached() {
    let app = app!(short_idle_config);
    let copy = log_in!(app);
    let req = TestRequest::post()
        .uri("/auth/logout")
        .cookie(copy.clone())
        .to_request();
    call_service(&app, req).await;
    sleep(LONGER_THAN_SHORT).await;
    assert_sent_to_login(&private!(app, copy));

    let app = app!(short_lifetime_config);
    let copy = log_in!(app);
    sleep(LONGER_THAN_SHORT).await;
    assert_sent_to_login(&private!(app, copy));
}
