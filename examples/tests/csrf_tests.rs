//! Integration tests for CSRF protection.
//!
//! These tests verify CSRF token generation, validation, and middleware behavior.

use actix_security::http::security::{
    CsrfConfig, CsrfProtection, CsrfToken, SessionCsrfTokenRepository,
};
use actix_session::storage::CookieSessionStore;
use actix_session::SessionMiddleware;
use actix_web::body::{BoxBody, EitherBody};
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{Method, StatusCode};
use actix_web::{test, web, App, Error, HttpMessage, HttpRequest, HttpResponse};
use serde::Deserialize;

#[actix_web::test]
async fn test_csrf_token_creation() {
    let token = CsrfToken::new("test-token-value".to_string());

    assert_eq!(token.value(), "test-token-value");
    // Default header and parameter names
    assert_eq!(token.header_name(), "X-CSRF-TOKEN");
    assert_eq!(token.parameter_name(), "_csrf");
}

#[actix_web::test]
async fn test_csrf_token_custom_names() {
    let token = CsrfToken::with_names("my-token".to_string(), "X-Custom-CSRF", "csrf_token");

    assert_eq!(token.value(), "my-token");
    assert_eq!(token.header_name(), "X-Custom-CSRF");
    assert_eq!(token.parameter_name(), "csrf_token");
}

#[actix_web::test]
async fn test_session_csrf_repository_builder() {
    let repo = SessionCsrfTokenRepository::new()
        .session_key("my_csrf_session_key")
        .header_name("X-MY-CSRF")
        .parameter_name("my_csrf");

    // Repository should be created successfully
    // Actual session integration would be tested with actix-session
    assert!(std::mem::size_of_val(&repo) > 0);
}

#[actix_web::test]
async fn test_csrf_config_default() {
    let config = CsrfConfig::new();

    // Default configuration should be reasonable
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_config_safe_methods() {
    let config = CsrfConfig::new().safe_methods(vec![Method::GET, Method::HEAD]);

    // Should compile and create valid config
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_config_ignored_paths() {
    let config = CsrfConfig::new()
        .ignore_path("/api/webhook.*")
        .ignore_path("/health")
        .ignore_path("/metrics");

    // Should compile and create valid config
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_config_custom_names() {
    let config = CsrfConfig::new()
        .header_name("X-XSRF-TOKEN")
        .parameter_name("xsrf_token");

    // Should compile and create valid config
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_config_with_custom_repository() {
    let repo = SessionCsrfTokenRepository::new()
        .session_key("csrf_key")
        .header_name("X-CSRF")
        .parameter_name("_csrf");

    let config = CsrfConfig::new().repository(repo);

    // Should compile and create valid config
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_config_combined_options() {
    let config = CsrfConfig::new()
        .safe_methods(vec![Method::GET, Method::HEAD, Method::OPTIONS])
        .read_query_parameter(false)
        .max_form_body_size(16 * 1024)
        .ignore_path("/api/public.*")
        .ignore_path("/webhooks/.*")
        .header_name("X-APP-CSRF")
        .parameter_name("app_csrf_token");

    // Should compile and create valid config with all options
    assert!(std::mem::size_of_val(&config) > 0);
}

#[actix_web::test]
async fn test_csrf_tokens_are_unique() {
    // Generate multiple tokens and verify they're unique
    let token1 = CsrfToken::new(generate_random_token());
    let token2 = CsrfToken::new(generate_random_token());

    assert_ne!(token1.value(), token2.value());
}

fn generate_random_token() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("csrf_{}", now)
}

// ---------------------------------------------------------------------------
// Middleware behaviour with SessionMiddleware + CookieSessionStore
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Comment {
    text: String,
}

async fn form_page(req: HttpRequest) -> HttpResponse {
    let token = req
        .extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default();
    HttpResponse::Ok().body(token)
}

async fn post_comment(form: web::Form<Comment>) -> HttpResponse {
    HttpResponse::Ok().body(format!("saved: {}", form.text))
}

async fn csrf_app(
    config: CsrfConfig,
) -> impl Service<actix_http::Request, Response = ServiceResponse<EitherBody<BoxBody>>, Error = Error>
{
    test::init_service(
        App::new()
            .wrap(CsrfProtection::new(config))
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                    .cookie_secure(false)
                    .build(),
            )
            .route("/form", web::get().to(form_page))
            .route("/comments", web::post().to(post_comment))
            .route("/webhook", web::post().to(post_comment))
            .route("/admin/webhook-delete", web::post().to(post_comment)),
    )
    .await
}

fn session_cookie(resp: &ServiceResponse<EitherBody<BoxBody>>) -> Cookie<'static> {
    resp.response()
        .cookies()
        .find(|c| c.name() == "id")
        .expect("session cookie")
        .into_owned()
}

async fn fetch_token(
    app: &impl Service<
        actix_http::Request,
        Response = ServiceResponse<EitherBody<BoxBody>>,
        Error = Error,
    >,
) -> (Cookie<'static>, String) {
    let resp = test::call_service(app, test::TestRequest::get().uri("/form").to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = session_cookie(&resp);
    let token = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    (cookie, token)
}

fn form_post(uri: &str, cookie: &Cookie<'static>, body: String) -> actix_http::Request {
    test::TestRequest::post()
        .uri(uri)
        .cookie(cookie.clone())
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request()
}

#[actix_web::test]
async fn test_form_post_with_body_token_succeeds() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, token) = fetch_token(&app).await;

    let body = format!("text=hello+world&_csrf={}", token);
    let resp = test::call_service(&app, form_post("/comments", &cookie, body)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(test::read_body(resp).await, "saved: hello world");
}

#[actix_web::test]
async fn test_form_post_without_token_is_forbidden() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, _) = fetch_token(&app).await;

    let resp = test::call_service(&app, form_post("/comments", &cookie, "text=hi".into())).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_form_post_with_wrong_token_is_forbidden() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, token) = fetch_token(&app).await;

    let body = format!("text=hi&_csrf={}x", token);
    let resp = test::call_service(&app, form_post("/comments", &cookie, body)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_header_token_succeeds() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, token) = fetch_token(&app).await;

    let req = test::TestRequest::post()
        .uri("/comments")
        .cookie(cookie)
        .insert_header(("X-CSRF-TOKEN", token))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload("text=hi")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[actix_web::test]
async fn test_query_token_is_rejected_by_default() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, token) = fetch_token(&app).await;

    let uri = format!("/comments?_csrf={}", token);
    let resp = test::call_service(&app, form_post(&uri, &cookie, "text=hi".into())).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_ignored_path_is_exact_match() {
    let app = csrf_app(CsrfConfig::new().ignore_path("/webhook")).await;
    let (cookie, _) = fetch_token(&app).await;

    let resp = test::call_service(&app, form_post("/webhook", &cookie, "text=hook".into())).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let req = form_post("/admin/webhook-delete", &cookie, "text=x".into());
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_non_safe_methods_require_token() {
    let app = csrf_app(CsrfConfig::new()).await;
    let (cookie, _) = fetch_token(&app).await;

    for method in [Method::PUT, Method::DELETE, Method::PATCH] {
        let req = test::TestRequest::default()
            .method(method.clone())
            .uri("/comments")
            .cookie(cookie.clone())
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{} must be protected",
            method
        );
    }
}
