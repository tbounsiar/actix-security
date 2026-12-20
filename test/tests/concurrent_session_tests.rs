//! Concurrent session control through the security middleware.
//!
//! Each scenario has its own registry and user so the tests can run in
//! parallel: `config_authenticator` takes a plain `fn`, so registries are
//! statics.

use std::sync::Arc;

use actix_session::storage::CookieSessionStore;
use actix_session::{Session, SessionMiddleware};
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::ServiceResponse;
use actix_web::http::{header, StatusCode};
use actix_web::test::{call_service, init_service, TestRequest};
use actix_web::{web, App, HttpResponse};
use once_cell::sync::Lazy;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthenticatedUser, ConcurrentSessionControl, InMemorySessionRegistry, SessionAuthenticator,
    SessionConfig, SessionRegistry, User,
};

static EXPIRE_OLDEST: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));
static PREVENT_LOGIN: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));
static ADMIN_EXPIRY: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));
static STALE_LOGIN: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));

fn config(registry: &Arc<InMemorySessionRegistry>, prevents_login: bool) -> SessionConfig {
    SessionConfig::new().concurrent_sessions(
        ConcurrentSessionControl::new(registry.clone())
            .maximum_sessions(1)
            .max_sessions_prevents_login(prevents_login),
    )
}

fn expire_oldest_config() -> SessionConfig {
    config(&EXPIRE_OLDEST, false)
}

fn prevent_login_config() -> SessionConfig {
    config(&PREVENT_LOGIN, true)
}

fn admin_expiry_config() -> SessionConfig {
    config(&ADMIN_EXPIRY, false)
}

fn stale_login_config() -> SessionConfig {
    config(&STALE_LOGIN, true)
}

fn redirecting_authorizer() -> RequestMatcherAuthorizer {
    RequestMatcherAuthorizer::new()
        .login_url("/login")
        .add_matcher("/private.*", Access::new().authenticated())
}

fn challenging_authorizer() -> RequestMatcherAuthorizer {
    redirecting_authorizer().http_basic()
}

#[derive(serde::Deserialize)]
struct LoginQuery {
    user: String,
}

async fn login(
    session: Session,
    query: web::Query<LoginQuery>,
    config: web::Data<SessionConfig>,
) -> HttpResponse {
    let user = User::new(query.user.clone(), String::new()).roles(&["USER".into()]);
    match SessionAuthenticator::login(&session, &user, &config) {
        Ok(()) => HttpResponse::Ok().finish(),
        Err(_) => HttpResponse::Unauthorized().body("login refused"),
    }
}

async fn logout(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
    SessionAuthenticator::logout(&session, &config);
    HttpResponse::Ok().finish()
}

async fn private(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body(user.get_username().to_string())
}

macro_rules! app {
    ($config:path, $authorizer:path) => {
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
                .service(
                    web::scope("/private")
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator(|| SessionAuthenticator::new($config()))
                                .config_authorizer($authorizer),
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

fn login_request(user: &str) -> actix_http::Request {
    TestRequest::post()
        .uri(&format!("/auth/login?user={user}"))
        .to_request()
}

fn private_request(cookie: &Cookie<'static>) -> actix_http::Request {
    TestRequest::get()
        .uri("/private")
        .cookie(cookie.clone())
        .to_request()
}

#[actix_web::test]
async fn second_login_expires_the_first_session() {
    let app = app!(expire_oldest_config, redirecting_authorizer);

    let first = session_cookie(&call_service(&app, login_request("erin")).await).unwrap();
    assert_eq!(
        call_service(&app, private_request(&first)).await.status(),
        StatusCode::OK
    );

    let second = session_cookie(&call_service(&app, login_request("erin")).await).unwrap();
    assert_eq!(
        call_service(&app, private_request(&second)).await.status(),
        StatusCode::OK
    );

    // The first session is gone: it follows the unauthenticated path
    // (redirect to the login page) and its cookie is replaced by the one of
    // an empty session.
    let resp = call_service(&app, private_request(&first)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/login");
    let replaced = session_cookie(&resp).unwrap();
    assert_ne!(replaced.value(), first.value());
    assert_eq!(
        call_service(&app, private_request(&replaced))
            .await
            .status(),
        StatusCode::FOUND
    );

    assert_eq!(EXPIRE_OLDEST.get_all_sessions("erin", true).len(), 1);
}

#[actix_web::test]
async fn second_login_is_refused_when_max_sessions_prevents_login() {
    let app = app!(prevent_login_config, challenging_authorizer);

    let first = session_cookie(&call_service(&app, login_request("frank")).await).unwrap();
    let resp = call_service(&app, login_request("frank")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // The first session keeps working; another user is not affected.
    assert_eq!(
        call_service(&app, private_request(&first)).await.status(),
        StatusCode::OK
    );
    let resp = call_service(&app, login_request("grace")).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // After logout the user can log in again.
    let req = TestRequest::post()
        .uri("/auth/logout")
        .cookie(first.clone())
        .to_request();
    call_service(&app, req).await;
    let second = session_cookie(&call_service(&app, login_request("frank")).await).unwrap();
    assert_eq!(
        call_service(&app, private_request(&second)).await.status(),
        StatusCode::OK
    );

    // A logged-out session cannot be replayed.
    let resp = call_service(&app, private_request(&first)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn session_expired_by_an_administrator_gets_401() {
    let app = app!(admin_expiry_config, challenging_authorizer);

    let cookie = session_cookie(&call_service(&app, login_request("heidi")).await).unwrap();
    for info in ADMIN_EXPIRY.get_all_sessions("heidi", false) {
        ADMIN_EXPIRY.expire_session(info.session_id());
    }

    let resp = call_service(&app, private_request(&cookie)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
    assert!(ADMIN_EXPIRY.get_all_sessions("heidi", true).is_empty());
}

/// The login route sits behind the middleware, as in an application that
/// wraps everything: the authenticator meets the stale session before the
/// login handler runs.
#[actix_web::test]
async fn login_with_a_stale_session_behind_the_middleware_starts_a_working_session() {
    let app = init_service(
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(|| SessionAuthenticator::new(stale_login_config()))
                    .config_authorizer(redirecting_authorizer),
            )
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(stale_login_config()))
            .route("/login", web::post().to(login))
            .route("/private", web::get().to(private)),
    )
    .await;

    let req = TestRequest::post().uri("/login?user=ivan").to_request();
    let stale = session_cookie(&call_service(&app, req).await).unwrap();
    assert_eq!(
        call_service(&app, private_request(&stale)).await.status(),
        StatusCode::OK
    );

    // The registry forgets the session, as it does after its idle timeout.
    for info in STALE_LOGIN.get_all_sessions("ivan", true) {
        STALE_LOGIN.remove_session_information(info.session_id());
    }

    // The browser still sends the old cookie with the login form.
    let req = TestRequest::post()
        .uri("/login?user=ivan")
        .cookie(stale.clone())
        .to_request();
    let resp = call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let fresh = session_cookie(&resp).unwrap();
    assert_eq!(
        call_service(&app, private_request(&fresh)).await.status(),
        StatusCode::OK
    );

    // One session is registered, the one the browser holds: a login refused
    // here would mean the slot went to a session nobody has.
    assert_eq!(STALE_LOGIN.get_all_sessions("ivan", true).len(), 1);
    assert_eq!(
        call_service(&app, private_request(&stale)).await.status(),
        StatusCode::FOUND
    );
}
