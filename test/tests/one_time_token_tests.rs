//! Login by one-time token through the session and the CSRF middlewares.
//!
//! The application has the two routes of the feature, `POST /ott/generate`
//! and `POST /login/ott`, and the page the link opens, `GET /login/ott`,
//! which shows a form and leaves the token alone. A login ends in
//! `FormLoginHandler::on_authentication_success`.
//!
//! Sessions are kept on the server, in `MemorySessionStore`, and the cookie
//! is signed: its value is the identifier of the session with a signature,
//! the same for as long as the identifier is. With the cookie store, or with
//! an encrypted cookie, the value changes at every write and would say
//! nothing of a renewal.
//!
//! `OneTimeTokenService::request` works in a background task. The delivery
//! of the tests hands the token to a channel, and a test waits on the other
//! end: no sleep.
//!
//! `config_authenticator` takes a plain `fn`, so the registries of the two
//! scenarios with a session limit are statics.

use std::sync::Arc;
use std::time::Duration;

use actix_http::Request;
use actix_session::config::CookieContentSecurity;
use actix_session::storage::MemorySessionStore;
use actix_session::{SessionExt, SessionMiddleware};
use actix_web::body::MessageBody;
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse};
use actix_web::http::{header, StatusCode};
use actix_web::middleware::{from_fn, Next};
use actix_web::rt::time::timeout;
use actix_web::test::{call_service, init_service, read_body, TestRequest};
use actix_web::{web, App, Error, HttpMessage, HttpRequest, HttpResponse};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde::Deserialize;
use tokio::sync::mpsc;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    client_address, AuthenticatedUser, ConcurrentSessionControl, CsrfConfig, CsrfProtection,
    CsrfToken, FormLoginConfig, FormLoginHandler, InMemoryOneTimeTokenStore,
    InMemorySessionRegistry, InMemoryUserDetailsService, OneTimeToken, OneTimeTokenDelivery,
    OneTimeTokenError, OneTimeTokenService, SessionAuthenticator, SessionConfig, SessionRegistry,
    User,
};

const USER: &str = "alice";

const LOGIN_PAGE: &str = "/login";
const GENERATE: &str = "/ott/generate";
const LINK: &str = "/login/ott";
const HOME: &str = "/";
const FAILURE: &str = "/login?error";
const PRIVATE: &str = "/private";

static EXPIRE_OLDEST: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));
static PREVENT_LOGIN: Lazy<Arc<InMemorySessionRegistry>> =
    Lazy::new(|| Arc::new(InMemorySessionRegistry::new()));

fn default_config() -> SessionConfig {
    SessionConfig::new()
}

fn one_session(registry: &Arc<InMemorySessionRegistry>, prevents_login: bool) -> SessionConfig {
    SessionConfig::new().concurrent_sessions(
        ConcurrentSessionControl::new(registry.clone())
            .maximum_sessions(1)
            .max_sessions_prevents_login(prevents_login),
    )
}

fn expire_oldest_config() -> SessionConfig {
    one_session(&EXPIRE_OLDEST, false)
}

fn prevent_login_config() -> SessionConfig {
    one_session(&PREVENT_LOGIN, true)
}

fn form_login_config() -> FormLoginConfig {
    FormLoginConfig::new()
        .login_page(LOGIN_PAGE)
        .login_processing_url(LINK)
        .default_success_url(HOME)
        .failure_url(FAILURE)
}

fn authorizer() -> RequestMatcherAuthorizer {
    RequestMatcherAuthorizer::new()
        .login_url(LOGIN_PAGE)
        .add_matcher("/private.*", Access::new().authenticated())
}

/// The delivery of the tests: the token goes to the test, not into a mail.
struct ChannelDelivery(mpsc::UnboundedSender<String>);

#[async_trait]
impl OneTimeTokenDelivery for ChannelDelivery {
    async fn deliver(&self, _user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        self.0
            .send(token.value().to_string())
            .map_err(|_| OneTimeTokenError::Delivery("the mailbox is gone".into()))
    }
}

/// Where the tokens of the service arrive.
struct Mailbox(mpsc::UnboundedReceiver<String>);

impl Mailbox {
    /// The next token the service sent. Waits for the background task of
    /// `request`; the limit only keeps a test whose token never comes from
    /// hanging.
    async fn next_token(&mut self) -> String {
        timeout(Duration::from_secs(10), self.0.recv())
            .await
            .expect("no token was delivered")
            .expect("the service dropped its delivery")
    }
}

/// A service that knows `USER`, and the mailbox its tokens arrive in.
async fn token_service() -> (web::Data<OneTimeTokenService>, Mailbox) {
    let users = InMemoryUserDetailsService::new();
    users
        .add_user(User::new(USER.to_string(), String::new()).roles(&["USER".into()]))
        .await;

    let (sender, receiver) = mpsc::unbounded_channel();
    let service = OneTimeTokenService::new(
        users,
        InMemoryOneTimeTokenStore::new(),
        ChannelDelivery(sender),
    );
    (web::Data::new(service), Mailbox(receiver))
}

#[derive(Deserialize)]
struct GenerateForm {
    username: String,
}

#[derive(Deserialize)]
struct TokenParameter {
    token: String,
}

fn csrf_token(req: &HttpRequest) -> String {
    req.extensions()
        .get::<CsrfToken>()
        .map(|token| token.value().to_string())
        .unwrap_or_default()
}

/// The token of the link is whatever the query holds.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn html(body: String) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((header::REFERRER_POLICY, "no-referrer"))
        .body(body)
}

/// The login page: a form that asks for a link.
async fn login_page(req: HttpRequest) -> HttpResponse {
    html(format!(
        r#"<form action="{GENERATE}" method="post">
    <input type="hidden" name="_csrf" value="{}">
    <input type="text" name="username">
    <button type="submit">Send me a link</button>
</form>"#,
        csrf_token(&req)
    ))
}

async fn generate(
    service: web::Data<OneTimeTokenService>,
    form: web::Form<GenerateForm>,
) -> HttpResponse {
    service.request(&form.username);
    HttpResponse::Ok().body("If the account exists, a link has been sent")
}

/// The page the link opens. It shows a button and does not touch the token:
/// mail scanners open links.
async fn link_page(req: HttpRequest, query: web::Query<TokenParameter>) -> HttpResponse {
    html(format!(
        r#"<form action="{LINK}" method="post">
    <input type="hidden" name="_csrf" value="{}">
    <input type="hidden" name="token" value="{}">
    <button type="submit">Log in</button>
</form>"#,
        csrf_token(&req),
        escape_html(&query.token)
    ))
}

/// `CsrfProtection` has already checked the `_csrf` field of the form.
async fn login_by_link(
    req: HttpRequest,
    service: web::Data<OneTimeTokenService>,
    form_login: web::Data<FormLoginHandler>,
    form: web::Form<TokenParameter>,
) -> HttpResponse {
    match service.consume(&form.token, client_address(&req)).await {
        Ok(user) => form_login.on_authentication_success(&req, &user, None),
        // The one error of a token that does not log in. Any other is
        // answered apart, so that a refusal the service reports otherwise
        // does not pass for this one.
        Err(OneTimeTokenError::Refused) => form_login.on_authentication_failure(),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

async fn private(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body(user.get_username().to_string())
}

/// Keeps the page an anonymous visitor asked for, so that the login leads
/// back to it. The authorizer redirects to the login page and keeps nothing:
/// saving the request is left to the application.
async fn remember_target(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let session = req.get_session();
    let form_login = req.app_data::<web::Data<FormLoginHandler>>().cloned();
    let target = req
        .uri()
        .path_and_query()
        .map(|target| target.as_str().to_string());

    let response = next.call(req).await?;

    if response.status() == StatusCode::FOUND && location(&response) == Some(LOGIN_PAGE) {
        if let (Some(form_login), Some(target)) = (form_login, target) {
            form_login.save_request(&session, &target);
        }
    }
    Ok(response)
}

/// The routes that log in are outside the scope of `SecurityTransform`: its
/// authorizer lets an anonymous request reach the login page only. The
/// session and the CSRF check are around everything.
macro_rules! app {
    ($config:path, $service:expr) => {
        init_service(
            App::new()
                // Registered before the session middleware, so that it runs
                // after it and finds the session.
                .wrap(CsrfProtection::new(CsrfConfig::new()))
                .wrap(
                    SessionMiddleware::builder(MemorySessionStore::new(), Key::generate())
                        .cookie_secure(false)
                        .cookie_content_security(CookieContentSecurity::Signed)
                        .build(),
                )
                .app_data($service.clone())
                .app_data(web::Data::new(FormLoginHandler::new(
                    form_login_config(),
                    $config(),
                )))
                .route(LOGIN_PAGE, web::get().to(login_page))
                .route(GENERATE, web::post().to(generate))
                .route(LINK, web::get().to(link_page))
                .route(LINK, web::post().to(login_by_link))
                .service(
                    web::scope(PRIVATE)
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator(|| SessionAuthenticator::new($config()))
                                .config_authorizer(authorizer),
                        )
                        .wrap(from_fn(remember_target))
                        .route("", web::get().to(private))
                        .route("/reports", web::get().to(private)),
                ),
        )
        .await
    };
}

/// The application of a test, whatever the type `init_service` gave it.
trait TestApp<B>: Service<Request, Response = ServiceResponse<B>, Error = Error> {}

impl<S, B> TestApp<B> for S where S: Service<Request, Response = ServiceResponse<B>, Error = Error> {}

fn session_cookie<B>(response: &ServiceResponse<B>) -> Option<Cookie<'static>> {
    response
        .response()
        .cookies()
        .find(|cookie| cookie.name() == "id")
        .map(|cookie| cookie.into_owned())
}

fn location<B>(response: &ServiceResponse<B>) -> Option<&str> {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
}

#[track_caller]
fn assert_redirect<B>(response: &ServiceResponse<B>, to: &str) {
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(response), Some(to));
}

/// A refusal of the CSRF check starts no session and replaces none.
#[track_caller]
fn assert_forbidden_without_session<B>(response: &ServiceResponse<B>) {
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(session_cookie(response).is_none());
}

/// The value of a hidden field of a page.
fn hidden_field(page: &str, name: &str) -> String {
    let start = format!(r#"name="{name}" value=""#);
    let value = page
        .split_once(&start)
        .unwrap_or_else(|| panic!("the page has no field {name}"))
        .1;
    value
        .split_once('"')
        .expect("the field is not closed")
        .0
        .to_string()
}

/// What a client sees of an answer to a login: status, `Location`, whether a
/// session cookie came with it, and the body.
async fn seen<B: MessageBody>(
    response: ServiceResponse<B>,
) -> (StatusCode, Option<String>, bool, web::Bytes) {
    (
        response.status(),
        location(&response).map(str::to_string),
        session_cookie(&response).is_some(),
        read_body(response).await,
    )
}

/// What a browser keeps between two requests: its session cookie.
#[derive(Default)]
struct Browser {
    cookie: Option<Cookie<'static>>,
}

impl Browser {
    fn session(&self) -> Cookie<'static> {
        self.cookie.clone().expect("the browser has no session")
    }

    async fn send<B>(&mut self, app: &impl TestApp<B>, request: TestRequest) -> ServiceResponse<B> {
        let request = match &self.cookie {
            Some(cookie) => request.cookie(cookie.clone()),
            None => request,
        };
        let response = call_service(app, request.to_request()).await;
        if let Some(cookie) = session_cookie(&response) {
            self.cookie = Some(cookie);
        }
        response
    }

    async fn get<B>(&mut self, app: &impl TestApp<B>, uri: &str) -> ServiceResponse<B> {
        self.send(app, TestRequest::get().uri(uri)).await
    }

    /// Opens a page and returns its CSRF token.
    async fn csrf_token_of<B: MessageBody>(&mut self, app: &impl TestApp<B>, uri: &str) -> String {
        let response = self.get(app, uri).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = read_body(response).await;
        hidden_field(std::str::from_utf8(&page).unwrap(), "_csrf")
    }

    async fn post_username<B>(
        &mut self,
        app: &impl TestApp<B>,
        csrf: &str,
        username: &str,
    ) -> ServiceResponse<B> {
        let form = [("_csrf", csrf), ("username", username)];
        self.send(app, TestRequest::post().uri(GENERATE).set_form(form))
            .await
    }

    /// Opens the login page and posts its form.
    async fn ask_for_link<B: MessageBody>(&mut self, app: &impl TestApp<B>, username: &str) {
        let csrf = self.csrf_token_of(app, LOGIN_PAGE).await;
        let response = self.post_username(app, &csrf, username).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Opens the link, as a `GET`, and returns the CSRF token of its form.
    async fn open_link<B: MessageBody>(&mut self, app: &impl TestApp<B>, token: &str) -> String {
        let response = self.get(app, &format!("{LINK}?token={token}")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = read_body(response).await;
        let page = std::str::from_utf8(&page).unwrap();
        assert_eq!(hidden_field(page, "token"), token);
        hidden_field(page, "_csrf")
    }

    /// Posts the form of the link page, with or without its CSRF token.
    async fn post_token<B>(
        &mut self,
        app: &impl TestApp<B>,
        token: &str,
        csrf: Option<&str>,
    ) -> ServiceResponse<B> {
        let mut form = vec![("token", token)];
        if let Some(csrf) = csrf {
            form.push(("_csrf", csrf));
        }
        self.send(app, TestRequest::post().uri(LINK).set_form(form))
            .await
    }

    /// Opens the link and presses its button.
    async fn log_in_by_link<B: MessageBody>(
        &mut self,
        app: &impl TestApp<B>,
        token: &str,
    ) -> ServiceResponse<B> {
        let csrf = self.open_link(app, token).await;
        self.post_token(app, token, Some(&csrf)).await
    }

    /// Who the private page sees: `None` when it sends to the login page.
    ///
    /// For an anonymous browser this is also a request to remember: the
    /// login that follows leads to the private page.
    async fn user<B: MessageBody>(&mut self, app: &impl TestApp<B>) -> Option<String> {
        let response = self.get(app, PRIVATE).await;
        if response.status() == StatusCode::OK {
            let body = read_body(response).await;
            return Some(String::from_utf8(body.to_vec()).unwrap());
        }
        assert_redirect(&response, LOGIN_PAGE);
        None
    }
}

#[actix_web::test]
async fn login_by_link_renews_the_session_and_the_csrf_token() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(default_config, service);
    let mut browser = Browser::default();

    // The first request starts the session, with the CSRF token and the
    // page to go back to.
    assert_eq!(browser.user(&app).await, None);
    let started = browser.session();
    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    let csrf_started = browser.open_link(&app, &token).await;

    // Without a login, a request that writes to the session sends its cookie
    // again with the same identifier, and the CSRF token stays.
    let response = browser.get(&app, PRIVATE).await;
    assert_redirect(&response, LOGIN_PAGE);
    let before = session_cookie(&response).expect("the session was not written");
    assert_eq!(before.value(), started.value());
    let csrf_before = browser.open_link(&app, &token).await;
    assert_eq!(csrf_before, csrf_started);

    let response = browser.post_token(&app, &token, Some(&csrf_before)).await;
    assert_redirect(&response, PRIVATE);

    // Whoever knew the session of before the login does not hold the one
    // that is logged in.
    let after = browser.session();
    assert_ne!(after.value(), before.value());
    assert_eq!(browser.user(&app).await.as_deref(), Some(USER));
    let mut left_behind = Browser {
        cookie: Some(before),
    };
    assert_eq!(left_behind.user(&app).await, None);

    // The same goes for the CSRF token of before the login.
    let csrf_after = browser.csrf_token_of(&app, LOGIN_PAGE).await;
    assert_ne!(csrf_after, csrf_before);
    let response = browser.post_username(&app, &csrf_before, USER).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = browser.post_username(&app, &csrf_after, USER).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(browser.session().value(), after.value());
}

#[actix_web::test]
async fn second_login_by_link_ends_the_first_session() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(expire_oldest_config, service);

    let mut first = Browser::default();
    first.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&first.log_in_by_link(&app, &token).await, HOME);
    assert_eq!(first.user(&app).await.as_deref(), Some(USER));

    let mut second = Browser::default();
    second.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&second.log_in_by_link(&app, &token).await, HOME);
    assert_eq!(second.user(&app).await.as_deref(), Some(USER));

    // With a maximum of one session, the oldest goes.
    assert_eq!(first.user(&app).await, None);
    assert_eq!(second.user(&app).await.as_deref(), Some(USER));
    assert_eq!(EXPIRE_OLDEST.get_all_sessions(USER, true).len(), 1);
}

#[actix_web::test]
async fn login_by_link_is_refused_when_max_sessions_prevents_login() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(prevent_login_config, service);

    let mut first = Browser::default();
    first.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&first.log_in_by_link(&app, &token).await, HOME);

    // A good token, and no place left: the answer of a failed login.
    let mut second = Browser::default();
    second.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&second.log_in_by_link(&app, &token).await, FAILURE);
    assert_eq!(second.user(&app).await, None);

    assert_eq!(first.user(&app).await.as_deref(), Some(USER));
    assert_eq!(PREVENT_LOGIN.get_all_sessions(USER, true).len(), 1);
}

#[actix_web::test]
async fn login_by_link_leads_to_the_page_asked_for_before_it() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(default_config, service);
    let mut browser = Browser::default();
    let asked_for = "/private/reports?page=2";

    assert_redirect(&browser.get(&app, asked_for).await, LOGIN_PAGE);

    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&browser.log_in_by_link(&app, &token).await, asked_for);
    let response = browser.get(&app, asked_for).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Followed once: the next login has nothing to go back to.
    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&browser.log_in_by_link(&app, &token).await, HOME);
}

#[actix_web::test]
async fn opening_the_link_twice_leaves_the_token_usable() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(default_config, service);
    let mut browser = Browser::default();
    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;

    // A mail scanner follows the link, and has no cookie of the user.
    Browser::default().open_link(&app, &token).await;
    Browser::default().open_link(&app, &token).await;
    // So does the user, who looks at the page and loads it again.
    browser.open_link(&app, &token).await;
    let csrf = browser.open_link(&app, &token).await;
    assert_eq!(browser.user(&app).await, None);

    let response = browser.post_token(&app, &token, Some(&csrf)).await;
    assert_redirect(&response, PRIVATE);
    assert_eq!(browser.user(&app).await.as_deref(), Some(USER));
}

#[actix_web::test]
async fn token_used_twice_is_refused_like_one_that_never_existed() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(default_config, service);
    let mut browser = Browser::default();
    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    assert_redirect(&browser.log_in_by_link(&app, &token).await, HOME);

    // Someone who found the link, in a history or in a log.
    let mut finder = Browser::default();
    let used = seen(finder.log_in_by_link(&app, &token).await).await;

    let never_sent = OneTimeToken::generate();
    let mut guesser = Browser::default();
    let made_up = seen(guesser.log_in_by_link(&app, never_sent.value()).await).await;
    let not_a_token = seen(guesser.log_in_by_link(&app, "not-a-token").await).await;

    assert_eq!(used.0, StatusCode::FOUND);
    assert_eq!(used.1.as_deref(), Some(FAILURE));
    assert_eq!(used, made_up);
    assert_eq!(used, not_a_token);
    assert_eq!(finder.user(&app).await, None);
    assert_eq!(guesser.user(&app).await, None);

    // Nor does it log in the browser it already logged in, which keeps its
    // session.
    let response = browser.log_in_by_link(&app, &token).await;
    assert_eq!(seen(response).await, used);
    assert_eq!(browser.user(&app).await.as_deref(), Some(USER));
}

#[actix_web::test]
async fn post_without_the_csrf_token_is_refused_and_leaves_the_token_usable() {
    let (service, mut mailbox) = token_service().await;
    let app = app!(default_config, service);
    let mut browser = Browser::default();
    browser.ask_for_link(&app, USER).await;
    let token = mailbox.next_token().await;
    let csrf = browser.open_link(&app, &token).await;
    let session = browser.session();

    let response = browser.post_token(&app, &token, None).await;
    assert_forbidden_without_session(&response);
    let response = browser.post_token(&app, &token, Some("made-up")).await;
    assert_forbidden_without_session(&response);
    // The form of another site: the browser sends it without the cookie.
    let response = Browser::default()
        .post_token(&app, &token, Some(&csrf))
        .await;
    assert_forbidden_without_session(&response);

    // None of them reached the service: the session is the one the page was
    // shown in, and the token still logs in.
    assert_eq!(browser.session().value(), session.value());
    let response = browser.post_token(&app, &token, Some(&csrf)).await;
    assert_redirect(&response, HOME);
    assert_eq!(browser.user(&app).await.as_deref(), Some(USER));
}
