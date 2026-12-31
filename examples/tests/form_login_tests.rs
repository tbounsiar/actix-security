//! Integration tests for the form_login example.
//!
//! These tests verify form-based login with redirect support.

use actix_security::http::security::form_login::is_safe_redirect;
use actix_security::http::security::{
    Argon2PasswordEncoder, CsrfConfig, CsrfProtection, CsrfToken, FormLoginConfig,
    FormLoginHandler, PasswordEncoder, SessionAuthenticator, SessionConfig,
    SessionFixationStrategy, User,
};
use actix_security_examples::TestUsers;
use actix_session::storage::CookieSessionStore;
use actix_session::{Session, SessionMiddleware};
use actix_web::body::{BoxBody, EitherBody};
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::header::LOCATION;
use actix_web::http::StatusCode;
use actix_web::{test, web, App, Error, HttpMessage, HttpRequest, HttpResponse};
use serde::Deserialize;
use std::sync::Arc;

#[actix_web::test]
async fn test_form_login_config_builder() {
    let config = FormLoginConfig::new()
        .login_page("/login")
        .login_processing_url("/login")
        .default_success_url("/dashboard")
        .failure_url("/login?error")
        .logout_url("/logout")
        .logout_success_url("/login?logout");

    assert_eq!(config.get_default_success_url(), "/dashboard");
    assert_eq!(config.get_logout_success_url(), "/login?logout");
}

#[actix_web::test]
async fn test_form_login_handler_creation() {
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let form_login_config = FormLoginConfig::new()
        .login_page("/login")
        .default_success_url("/");

    let handler = FormLoginHandler::new(form_login_config, session_config);

    assert_eq!(handler.login_page_url(), "/login");
    assert_eq!(
        handler.session_config().get_fixation_strategy(),
        SessionFixationStrategy::MigrateSession
    );
}

#[actix_web::test]
async fn test_authentication_failure_redirect() {
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let form_login_config = FormLoginConfig::new()
        .login_page("/login")
        .failure_url("/login-error")
        .default_success_url("/");

    let handler = FormLoginHandler::new(form_login_config, session_config);

    let response = handler.on_authentication_failure();

    // Should redirect to failure URL
    assert_eq!(response.status(), StatusCode::FOUND);
}

#[actix_web::test]
async fn test_form_login_with_custom_parameters() {
    let config = FormLoginConfig::new()
        .login_page("/custom-login")
        .login_processing_url("/do-login")
        .default_success_url("/home")
        .failure_url("/custom-login?failed=true")
        .logout_url("/do-logout")
        .logout_success_url("/custom-login?loggedout=true");

    assert_eq!(config.get_login_page(), "/custom-login");
    assert_eq!(config.get_login_processing_url(), "/do-login");
    assert_eq!(config.get_logout_url(), "/do-logout");
}

#[actix_web::test]
async fn test_password_verification() {
    let users = TestUsers::new();

    // Verify admin password
    assert!(users.encoder.matches("admin", users.admin.get_password()));

    // Verify user password
    assert!(users.encoder.matches("user", users.user.get_password()));

    // Wrong password should fail
    assert!(!users.encoder.matches("wrong", users.admin.get_password()));
}

#[actix_web::test]
async fn test_is_safe_redirect() {
    assert!(is_safe_redirect("/"));
    assert!(is_safe_redirect("/dashboard?from=login"));
    assert!(!is_safe_redirect("//evil.example"));
    assert!(!is_safe_redirect("/\\evil.example"));
    assert!(!is_safe_redirect("https://evil.example"));
    assert!(!is_safe_redirect("javascript:alert(1)"));
}

// ---------------------------------------------------------------------------
// Full login/logout flow, as in examples/src/form_login/main.rs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    next: Option<String>,
}

struct AppState {
    users: Vec<User>,
    encoder: Argon2PasswordEncoder,
    handler: FormLoginHandler,
    session_config: SessionConfig,
}

fn csrf_token(req: &HttpRequest) -> String {
    req.extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default()
}

async fn login_page(req: HttpRequest) -> HttpResponse {
    HttpResponse::Ok().body(csrf_token(&req))
}

async fn login_submit(
    req: HttpRequest,
    data: web::Data<Arc<AppState>>,
    form: web::Form<LoginForm>,
) -> HttpResponse {
    let user = data
        .users
        .iter()
        .find(|u| u.get_username() == form.username);
    match user {
        Some(user) if data.encoder.matches(&form.password, user.get_password()) => data
            .handler
            .on_authentication_success(&req, user, form.next.clone()),
        _ => data.handler.on_authentication_failure(),
    }
}

async fn home(req: HttpRequest, session: Session, data: web::Data<Arc<AppState>>) -> HttpResponse {
    match SessionAuthenticator::get_session_user(&session, &data.session_config) {
        Some(user) => {
            HttpResponse::Ok().body(format!("{}|{}", user.get_username(), csrf_token(&req)))
        }
        None => HttpResponse::Unauthorized().finish(),
    }
}

async fn logout(session: Session, data: web::Data<Arc<AppState>>) -> HttpResponse {
    data.handler.on_logout(&session)
}

async fn login_app(
) -> impl Service<actix_http::Request, Response = ServiceResponse<EitherBody<BoxBody>>, Error = Error>
{
    let users = TestUsers::new();
    let session_config =
        SessionConfig::new().fixation_strategy(SessionFixationStrategy::MigrateSession);
    let handler = FormLoginHandler::new(
        FormLoginConfig::new()
            .default_success_url("/")
            .failure_url("/login-error")
            .logout_success_url("/login")
            .remember_me_cookie_name("remember-me")
            .remember_me_cookie_secure(false),
        session_config.clone(),
    );
    let state = Arc::new(AppState {
        users: users.authenticated(),
        encoder: users.encoder,
        handler,
        session_config,
    });

    test::init_service(
        App::new()
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(state))
            .route("/", web::get().to(home))
            .route("/login", web::get().to(login_page))
            .route("/login", web::post().to(login_submit))
            .route("/logout", web::post().to(logout)),
    )
    .await
}

fn session_cookie<B>(resp: &ServiceResponse<B>) -> Option<Cookie<'static>> {
    resp.response()
        .cookies()
        .find(|c| c.name() == "id")
        .map(|c| c.into_owned())
}

fn location<B>(resp: &ServiceResponse<B>) -> String {
    resp.headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

async fn fetch_token(
    app: &impl Service<
        actix_http::Request,
        Response = ServiceResponse<EitherBody<BoxBody>>,
        Error = Error,
    >,
) -> (Cookie<'static>, String) {
    let resp = test::call_service(app, test::TestRequest::get().uri("/login").to_request()).await;
    let cookie = session_cookie(&resp).expect("session cookie");
    let token = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    (cookie, token)
}

fn login_request(cookie: &Cookie<'static>, body: String) -> actix_http::Request {
    test::TestRequest::post()
        .uri("/login")
        .cookie(cookie.clone())
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(body)
        .to_request()
}

#[actix_web::test]
async fn test_login_with_form_token_succeeds_and_rotates_token() {
    let app = login_app().await;
    let (cookie, token) = fetch_token(&app).await;

    let body = format!("username=admin&password=admin&_csrf={}", token);
    let resp = test::call_service(&app, login_request(&cookie, body)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(location(&resp), "/");
    let logged_in = session_cookie(&resp).expect("session cookie after login");
    assert_ne!(
        logged_in.value(),
        cookie.value(),
        "session id must change on login"
    );

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/")
            .cookie(logged_in)
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    let (name, new_token) = body.split_once('|').unwrap();
    assert_eq!(name, "admin");
    assert_ne!(new_token, token, "CSRF token must be regenerated on login");
}

#[actix_web::test]
async fn test_login_without_token_is_forbidden() {
    let app = login_app().await;
    let (cookie, _) = fetch_token(&app).await;

    let body = "username=admin&password=admin".to_string();
    let resp = test::call_service(&app, login_request(&cookie, body)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_login_with_bad_password_redirects_to_failure_url() {
    let app = login_app().await;
    let (cookie, token) = fetch_token(&app).await;

    let body = format!("username=admin&password=wrong&_csrf={}", token);
    let resp = test::call_service(&app, login_request(&cookie, body)).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(location(&resp), "/login-error");
}

#[actix_web::test]
async fn test_login_ignores_offsite_redirect_targets() {
    let app = login_app().await;
    for (next, expected) in [
        ("/account", "/account"),
        ("//evil.example", "/"),
        ("https://evil.example", "/"),
        ("javascript:alert(1)", "/"),
    ] {
        let (cookie, token) = fetch_token(&app).await;
        let body = format!(
            "username=user&password=user&_csrf={}&next={}",
            token,
            urlencoding::encode(next)
        );
        let resp = test::call_service(&app, login_request(&cookie, body)).await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(location(&resp), expected, "next={:?}", next);
    }
}

#[actix_web::test]
async fn test_logout_purges_session_and_clears_remember_me_cookie() {
    let app = login_app().await;
    let (cookie, token) = fetch_token(&app).await;
    let body = format!("username=admin&password=admin&_csrf={}", token);
    let resp = test::call_service(&app, login_request(&cookie, body)).await;
    let cookie = session_cookie(&resp).expect("session cookie after login");

    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/")
            .cookie(cookie.clone())
            .to_request(),
    )
    .await;
    let body = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
    let token = body.split_once('|').unwrap().1.to_string();

    let req = test::TestRequest::post()
        .uri("/logout")
        .cookie(cookie)
        .insert_header(("X-CSRF-TOKEN", token))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(location(&resp), "/login");

    let cookies: Vec<Cookie<'static>> = resp.response().cookies().map(|c| c.into_owned()).collect();
    let session = cookies
        .iter()
        .find(|c| c.name() == "id")
        .expect("session removal cookie");
    assert_eq!(session.value(), "");
    let remember = cookies
        .iter()
        .find(|c| c.name() == "remember-me")
        .expect("remember-me removal cookie");
    assert_eq!(remember.value(), "");
    assert_eq!(remember.path(), Some("/"));
    assert!(remember
        .max_age()
        .map(|a| a.is_zero() || a.is_negative())
        .unwrap_or(false));
}

// =============================================================================
// The example itself
// =============================================================================

#[path = "../src/form_login/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

#[actix_web::test]
async fn example_sends_an_anonymous_visitor_to_the_login_page() {
    let url = support::start(example::run);
    let client = support::browser();

    let response = support::get(&client, format!("{url}/")).await;
    assert_eq!(support::location(&response), "/login");
}

#[actix_web::test]
async fn example_refuses_a_form_without_the_csrf_token() {
    let url = support::start(example::run);
    let client = support::browser();

    // The right password, in a session that has a token
    support::csrf_token(&client, &format!("{url}/login")).await;
    let response = client
        .post(format!("{url}/login"))
        .form(&[("username", "user"), ("password", "user")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    support::submit_login(&client, &url, "user", "user").await;
    let response = client.post(format!("{url}/logout")).send().await.unwrap();
    assert_eq!(response.status(), 403);
    let response = support::get(&client, format!("{url}/")).await;
    assert_eq!(response.status(), 200, "still logged in");
}

#[actix_web::test]
async fn example_gives_one_answer_to_a_wrong_password_and_an_unknown_user() {
    let url = support::start(example::run);
    let client = support::browser();

    for (username, password) in [("user", "wrong"), ("nobody", "user")] {
        let response = support::submit_login(&client, &url, username, password).await;
        assert_eq!(support::location(&response), "/login?error");
    }
    let page = support::get(&client, format!("{url}/login?error")).await;
    let html = page.text().await.unwrap();
    assert!(html.contains("Check your username and password."));
}

#[actix_web::test]
async fn example_logs_in_and_out() {
    let url = support::start(example::run);
    let client = support::browser();

    let response = support::submit_login(&client, &url, "user", "user").await;
    assert_eq!(support::location(&response), "/");
    let token = support::csrf_token(&client, &format!("{url}/")).await;

    let response = client
        .post(format!("{url}/logout"))
        .form(&[("_csrf", token)])
        .send()
        .await
        .unwrap();
    assert_eq!(support::location(&response), "/login?logout");
    let page = support::get(&client, format!("{url}/login?logout")).await;
    assert!(page.text().await.unwrap().contains("You have signed out."));
    let response = support::get(&client, format!("{url}/")).await;
    assert_eq!(support::location(&response), "/login");
}

#[actix_web::test]
async fn example_page_fits_its_security_policy() {
    let url = support::start(example::run);
    let client = support::browser();

    let page = support::get(&client, format!("{url}/login")).await;
    let policy = page.headers()["content-security-policy"].to_str().unwrap();
    assert!(!policy.contains("unsafe-inline"), "{policy}");
    let html = page.text().await.unwrap();
    assert!(!html.contains("<style") && !html.contains(" style="));

    assert!(html.contains(r#"<link rel="stylesheet" href="/login.css">"#));

    // Asked for without a session, as a browser does on the first visit
    for path in ["/login.css", "/style.css"] {
        let style = support::get(&support::browser(), format!("{url}{path}")).await;
        assert_eq!(style.status(), 200, "{path}");
        assert_eq!(style.headers()["content-type"], "text/css; charset=utf-8");
    }
}

#[actix_web::test]
async fn example_shows_its_error_pages_to_a_browser() {
    let url = support::start(example::run);
    let client = support::browser();
    support::submit_login(&client, &url, "user", "user").await;

    let requests = || {
        [
            (client.get(format!("{url}/admin")), "Access denied", ""),
            (
                client.post(format!("{url}/logout")),
                "Page expired",
                "CSRF token missing",
            ),
        ]
    };
    for (request, heading, _) in requests() {
        let response = request.header("Accept", "text/html").send().await.unwrap();
        assert_eq!(response.status(), 403, "{heading}");
        assert!(response.headers().contains_key("content-security-policy"));
        let html = response.text().await.unwrap();
        assert!(html.contains(&format!("<h1>{heading}</h1>")), "{html}");
        assert!(html.contains(r#"<link rel="stylesheet" href="/error.css">"#));
        assert!(html.contains(r#"<a class="home" href="/">"#));
    }
    for (request, _, body) in requests() {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 403);
        assert_eq!(response.text().await.unwrap(), body);
    }

    // Asked for without a session
    let style = support::get(&support::browser(), format!("{url}/error.css")).await;
    assert_eq!(style.status(), 200);
    assert_eq!(style.headers()["content-type"], "text/css; charset=utf-8");
}

/// The scenario of the README: a tab left open over a new login.
#[actix_web::test]
async fn example_form_older_than_the_login_has_expired() {
    let url = support::start(example::run);
    let client = support::browser();
    support::submit_login(&client, &url, "user", "user").await;
    let token = support::csrf_token(&client, &format!("{url}/")).await;
    let logout = || {
        client
            .post(format!("{url}/logout"))
            .header("Accept", "text/html")
            .form(&[("_csrf", &token)])
            .send()
    };
    assert_eq!(support::location(&logout().await.unwrap()), "/login?logout");
    support::submit_login(&client, &url, "user", "user").await;

    let response = logout().await.unwrap();
    assert_eq!(response.status(), 403);
    let html = response.text().await.unwrap();
    assert!(html.contains("<h1>Page expired</h1>"), "{html}");
}

#[actix_web::test]
async fn example_lets_an_administrator_in() {
    let url = support::start(example::run);
    let client = support::browser();
    support::submit_login(&client, &url, "admin", "admin").await;
    let response = support::get(&client, format!("{url}/admin")).await;
    assert_eq!(response.status(), 200);
}

// =============================================================================
// The default login page
// =============================================================================

mod default_login_page {
    use super::{location, session_cookie};
    use actix_security::http::security::{
        middleware::SecurityTransform, AccountLockManager, Argon2PasswordEncoder,
        AuthenticationManager, AuthorizationManager, CsrfConfig, CsrfProtection, FormLoginConfig,
        FormLoginHandler, LockConfig, LoginFields, LoginPage, MemoryAuthenticator, PasswordEncoder,
        RequestMatcherAuthorizer, SessionAuthenticator, SessionConfig, SessionCsrfTokenRepository,
        User,
    };
    use actix_session::{storage::CookieSessionStore, SessionMiddleware};
    use actix_web::cookie::Key;
    use actix_web::http::StatusCode;
    use actix_web::{test, web, App, HttpRequest, HttpResponse};

    async fn login_page(req: HttpRequest, page: web::Data<LoginPage>) -> HttpResponse {
        page.render(&req)
    }

    async fn login(
        req: HttpRequest,
        fields: web::Form<LoginFields>,
        users: web::Data<MemoryAuthenticator>,
        handler: web::Data<FormLoginHandler>,
    ) -> actix_web::Result<HttpResponse> {
        let form = handler.config().read_form(fields.into_inner())?;
        Ok(
            match users.authenticate(&form.username, &form.password).await {
                Ok(Some(user)) => {
                    let mut response = handler.on_authentication_success(&req, &user, None);
                    if form.is_remember_me() {
                        response
                            .headers_mut()
                            .insert("x-remember-me".parse().unwrap(), "checked".parse().unwrap());
                    }
                    response
                }
                Ok(None) | Err(_) => handler.on_authentication_failure(),
            },
        )
    }

    macro_rules! app {
        ($config:expr, $csrf:expr, $users:expr) => {{
            let config: FormLoginConfig = $config;
            test::init_service(
                App::new()
                    .app_data(web::Data::new($users))
                    .app_data(web::Data::new(LoginPage::new(&config).unwrap()))
                    .app_data(web::Data::new(FormLoginHandler::new(
                        config,
                        SessionConfig::new(),
                    )))
                    .wrap(CsrfProtection::new($csrf))
                    .wrap(
                        SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                            .cookie_secure(false)
                            .build(),
                    )
                    .route("/login", web::get().to(login_page))
                    .route("/login", web::post().to(login)),
            )
            .await
        }};
    }

    /// Loads the page at a URI and gives its cookie, its token and its HTML
    /// with the token taken out.
    macro_rules! load {
        ($app:expr, $uri:expr, $csrf_name:expr) => {{
            let resp =
                test::call_service(&$app, test::TestRequest::get().uri($uri).to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cookie = session_cookie(&resp).expect("session cookie");
            let html = String::from_utf8(test::read_body(resp).await.to_vec()).unwrap();
            let start = format!(r#"name="{}" value=""#, $csrf_name);
            let token = html
                .split_once(&start)
                .and_then(|(_, rest)| rest.split('"').next())
                .expect("token")
                .to_string();
            let html = html.replace(&token, "");
            (cookie, token, html)
        }};
    }

    fn users() -> MemoryAuthenticator {
        let encoder = Argon2PasswordEncoder::insecure_for_tests();
        AuthenticationManager::in_memory_authentication()
            .password_encoder(encoder.clone())
            .with_user(User::with_encoded_password("user", encoder.encode("right")))
            .with_user(User::with_encoded_password(
                "locked",
                encoder.encode("right"),
            ))
    }

    #[actix_web::test]
    async fn the_form_of_the_page_logs_in_with_renamed_parameters() {
        let app = app!(
            FormLoginConfig::new()
                .username_parameter("email")
                .password_parameter("pass")
                .remember_me_parameter("keep")
                .default_success_url("/home"),
            // The repository names the field of the token, the configuration
            // the one that is read
            CsrfConfig::new()
                .parameter_name("my_csrf")
                .repository(SessionCsrfTokenRepository::new().parameter_name("my_csrf")),
            users()
        );
        for (checkbox, checked) in [("&keep=true", true), ("", false)] {
            let (cookie, token, html) = load!(app, "/login", "my_csrf");
            for name in ["email", "pass", "keep"] {
                assert!(html.contains(&format!(r#"name="{name}""#)), "{html}");
            }
            let body = format!("my_csrf={token}&email=user&pass=right{checkbox}");
            let resp = test::call_service(&app, super::login_request(&cookie, body)).await;
            assert_eq!(resp.status(), StatusCode::FOUND);
            assert_eq!(location(&resp), "/home");
            assert_eq!(resp.headers().contains_key("x-remember-me"), checked);
        }

        // The right password without the token is refused
        let (cookie, _, _) = load!(app, "/login", "my_csrf");
        let body = "email=user&pass=right".to_string();
        let resp = test::call_service(&app, super::login_request(&cookie, body)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[actix_web::test]
    async fn only_the_login_url_takes_the_form_behind_the_authorizer() {
        fn session_authenticator() -> SessionAuthenticator {
            SessionAuthenticator::new(SessionConfig::new())
        }
        fn authorizer() -> RequestMatcherAuthorizer {
            AuthorizationManager::request_matcher().login_url("/login")
        }

        for (processing_url, target, logged_in) in
            [("/login", "/home", true), ("/do-login", "/login", false)]
        {
            let config = FormLoginConfig::new()
                .login_processing_url(processing_url)
                .default_success_url("/home");
            let app = test::init_service(
                App::new()
                    .app_data(web::Data::new(users()))
                    .app_data(web::Data::new(LoginPage::new(&config).unwrap()))
                    .app_data(web::Data::new(FormLoginHandler::new(
                        config,
                        SessionConfig::new(),
                    )))
                    .wrap(CsrfProtection::new(CsrfConfig::new()))
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(session_authenticator)
                            .config_authorizer(authorizer),
                    )
                    .wrap(
                        SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                            .cookie_secure(false)
                            .build(),
                    )
                    .route("/login", web::get().to(login_page))
                    .route(processing_url, web::post().to(login))
                    .route("/home", web::get().to(HttpResponse::Ok)),
            )
            .await;

            let (cookie, token, html) = load!(app, "/login", "_csrf");
            assert!(html.contains(&format!(r#"<form action="{processing_url}""#)));
            let req = test::TestRequest::post()
                .uri(processing_url)
                .cookie(cookie.clone())
                .set_form([
                    ("_csrf", token.as_str()),
                    ("username", "user"),
                    ("password", "right"),
                ])
                .to_request();
            let resp = test::call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::FOUND);
            assert_eq!(location(&resp), target);

            let cookie = session_cookie(&resp).unwrap_or(cookie);
            let req = test::TestRequest::get()
                .uri("/home")
                .cookie(cookie)
                .to_request();
            let home = test::call_service(&app, req).await;
            assert_eq!(home.status() == StatusCode::OK, logged_in);
        }
    }

    #[actix_web::test]
    async fn refusals_cannot_be_told_apart() {
        let locks = AccountLockManager::new(LockConfig::new().max_attempts(2));
        let app = app!(
            FormLoginConfig::new(),
            CsrfConfig::new(),
            users().login_attempt_guard(locks.clone())
        );
        locks.lock_permanently("locked", "test").await;

        let mut answers = Vec::new();
        for (username, password) in [
            ("nobody", "wrong"),
            ("user", "wrong"),
            ("locked", "wrong"),
            ("locked", "right"),
        ] {
            let (cookie, token, _) = load!(app, "/login", "_csrf");
            let body = format!("_csrf={token}&username={username}&password={password}");
            let resp = test::call_service(&app, super::login_request(&cookie, body)).await;
            let status = resp.status();
            let location = location(&resp);
            let (_, _, html) = load!(app, &location, "_csrf");
            answers.push((status, location, html));
        }
        assert_eq!(answers[0].0, StatusCode::FOUND);
        assert_eq!(answers[0].1, "/login?error");
        assert!(answers[0].2.contains("Sign-in failed"));
        assert!(answers.iter().all(|answer| answer == &answers[0]));

        // The account that is not locked still logs in
        let (cookie, token, _) = load!(app, "/login", "_csrf");
        let body = format!("_csrf={token}&username=user&password=right");
        let resp = test::call_service(&app, super::login_request(&cookie, body)).await;
        assert_eq!(location(&resp), "/");
    }
}
