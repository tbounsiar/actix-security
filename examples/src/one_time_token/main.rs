//! One-Time Token Login Example
//!
//! A login without a password: the user asks for a link, the application
//! sends it, and the link logs in once. Similar to Spring Security's
//! oneTimeTokenLogin().
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin one_time_token
//! ```
//!
//! # Test
//! Open http://localhost:8080 in a browser and ask for a link as `admin` or
//! `user`. The server prints the link: open it and press the button.

use actix_security::http::security::one_time_token::{
    InMemoryOneTimeTokenStore, OneTimeToken, OneTimeTokenDelivery, OneTimeTokenError,
    OneTimeTokenService,
};
use actix_security::http::security::{
    client_address, middleware::SecurityTransform, AuthenticatedUser, AuthorizationManager,
    CsrfConfig, CsrfProtection, CsrfToken, ErrorPages, FormLoginConfig, FormLoginHandler,
    RateLimitConfig, RateLimiter, RequestMatcherAuthorizer, SecurityHeaders, SessionAuthenticator,
    SessionConfig, SessionFixationStrategy, User, UserDetailsError, UserDetailsService,
};
use actix_security_examples::page::{page, style};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::{
    cookie::Key,
    dev::Server,
    get, guard,
    http::header::{HeaderValue, CACHE_CONTROL, REFERRER_POLICY},
    post, web, App, HttpMessage, HttpRequest, HttpResponse, HttpServer, Responder,
};
use async_trait::async_trait;
use serde::Deserialize;
use std::net::TcpListener;
use std::sync::LazyLock;
use std::time::Duration;

const APPLICATION: &str = "One-Time Token Example";

/// One configuration for the middleware and for the login handler.
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        .fixation_strategy(SessionFixationStrategy::MigrateSession)
        .idle_timeout(Duration::from_secs(30 * 60))
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
});

/// The accounts. Demo only: a real application asks its user store.
pub struct Users;

#[async_trait]
impl UserDetailsService for Users {
    async fn load_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, UserDetailsError> {
        // The name as it is stored, whatever spelling was typed: the links
        // of one account are counted together.
        let user = match username.to_lowercase().as_str() {
            "admin" => {
                User::new("admin".into(), String::new()).roles(&["ADMIN".into(), "USER".into()])
            }
            "user" => User::new("user".into(), String::new()).roles(&["USER".into()]),
            _ => return Ok(None),
        };
        Ok(Some(user))
    }
}

/// Stands for the mail: prints the link to the console.
///
/// Demo only. A link logs in, and the output of a server is read by more
/// people than a mailbox.
pub struct ConsoleDelivery {
    public_url: String,
}

impl ConsoleDelivery {
    /// `public_url` is where the users reach the application. It comes from
    /// the configuration, never from a request: a link built from the `Host`
    /// header leads to whoever wrote that header, token included.
    pub fn new(public_url: &str) -> Self {
        Self {
            public_url: public_url.trim_end_matches('/').to_string(),
        }
    }

    /// The link to send: a `GET` page, which shows the button.
    pub fn link(&self, token: &OneTimeToken) -> String {
        format!("{}/login/ott?token={}", self.public_url, token.value())
    }
}

#[async_trait]
impl OneTimeTokenDelivery for ConsoleDelivery {
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        println!("Link for {}: {}", user.get_username(), self.link(token));
        Ok(())
    }
}

/// Reads the user of each request from its session.
fn session_authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

/// Sends an anonymous request to `/login`, the one URL it lets through, and
/// a logged-in user away from it.
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().login_url("/login")
}

/// CSRF token stored in the request by `CsrfProtection`, for the hidden form field.
fn csrf_token(req: &HttpRequest) -> String {
    req.extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default()
}

/// For text written into a page: a username or a token may hold markup.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Home page - requires authentication
#[get("/")]
async fn index(req: HttpRequest, user: AuthenticatedUser) -> impl Responder {
    page(
        APPLICATION,
        "Home",
        &format!(
            r#"<p>Welcome, {}!</p>
    <p>Roles: {}</p>
    <form action="/logout" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>"#,
            escape_html(user.get_username()),
            escape_html(&user.get_roles().join(", ")),
            csrf_token(&req)
        ),
    )
}

/// Login page (GET): asks for the username a link is sent to. A refused
/// link comes back here with `?error`.
#[get("/login")]
async fn login_page(req: HttpRequest) -> impl Responder {
    let error = if req.query_string() == "error" {
        r#"<div class="message">
        <p>This link does not work, or no longer. Ask for a new one.</p>
    </div>"#
    } else {
        ""
    };

    page(
        APPLICATION,
        "Login",
        &format!(
            r#"{error}
    <form action="/ott/generate" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <div class="field">
            <label for="username">Username</label>
            <input type="text" id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>
        </div>
        <button type="submit">Send me a link</button>
    </form>
    <p class="hint">Test users: admin, user. The link is printed by the server.</p>"#,
            csrf_token(&req)
        ),
    )
}

#[derive(Deserialize)]
struct RequestForm {
    username: String,
}

/// Asks for a link (POST). `CsrfProtection` and the rate limiter have
/// already let the request through.
///
/// One answer for every name. `request` returns at once and says nothing:
/// neither the page nor the time it takes tells whether the account exists.
async fn request_link(
    service: web::Data<OneTimeTokenService>,
    form: web::Form<RequestForm>,
) -> impl Responder {
    service.request(&form.username);

    page(
        APPLICATION,
        "Check your mail",
        r#"<p>If the account exists, a link has been sent. It works once, for 5 minutes.</p>
    <p><a href="/login">Back</a></p>"#,
    )
}

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

/// The page the link opens (GET). It only shows a button: the token is not
/// looked at. Mail scanners and link previews open links, and would spend
/// a token that a `GET` consumed.
#[get("/login/ott")]
async fn link_page(req: HttpRequest, query: web::Query<TokenQuery>) -> HttpResponse {
    let mut response = page(
        APPLICATION,
        "Login",
        &format!(
            r#"<p>You are about to log in to {APPLICATION} with a link that was sent to you. If you did not ask for it, close this page.</p>
    <form action="/login/ott" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <input type="hidden" name="token" value="{}">
        <button type="submit">Log in</button>
    </form>"#,
            csrf_token(&req),
            escape_html(&query.token)
        ),
    );
    // The address of this page holds the token: it must not leave in a
    // `Referer` header, nor stay in a cache. `SecurityHeaders::strict()`
    // sends both below, and writes over these. They are set here for an
    // application without that middleware; one that registers
    // `SecurityHeaders` with another `Referrer-Policy` changes it there.
    let headers = response.headers_mut();
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
struct TokenForm {
    token: String,
}

/// Logs in with the token (POST). `CsrfProtection` and the rate limiter
/// have already let the request through.
async fn login_with_link(
    req: HttpRequest,
    service: web::Data<OneTimeTokenService>,
    form_login: web::Data<FormLoginHandler>,
    form: web::Form<TokenForm>,
) -> impl Responder {
    // This route is outside `SecurityTransform`: `client_address` gives the
    // socket peer. Behind a reverse proxy, use `resolve_client_address`
    // with the addresses of the proxies.
    match service.consume(&form.token, client_address(&req)).await {
        // Stores the user in a new session, regenerates the CSRF token,
        // redirects to "/"
        Ok(user) => form_login.on_authentication_success(&req, &user, None),
        // One answer for every refusal: the audit log has the cause
        Err(_) => form_login.on_authentication_failure(),
    }
}

/// Logout: invalidates the session and redirects to the logout success URL
#[post("/logout")]
async fn logout(session: Session, form_login: web::Data<FormLoginHandler>) -> impl Responder {
    form_login.on_logout(&session)
}

/// Stylesheet of the error pages, at its default URL.
#[get("/error.css")]
async fn error_css(pages: web::Data<ErrorPages>) -> impl Responder {
    pages.stylesheet()
}

/// Builds the server on a listener, so that the tests can pick a free port
/// and read the links.
pub fn run(
    listener: TcpListener,
    delivery: impl OneTimeTokenDelivery + 'static,
) -> std::io::Result<Server> {
    // Built here and cloned below: the workers share one service, so one
    // store and one bound on the requests. The defaults are written out.
    let service = web::Data::new(
        OneTimeTokenService::new(Users, InMemoryOneTimeTokenStore::new(), delivery)
            .lifetime(Duration::from_secs(5 * 60))
            .max_live_per_user(3),
    );

    let form_login = web::Data::new(FormLoginHandler::new(
        FormLoginConfig::new()
            .login_page("/login")
            .default_success_url("/")
            .failure_url("/login?error")
            .logout_success_url("/login"),
        SESSION_CONFIG.clone(),
    ));
    let error_pages = ErrorPages::new()
        .application_name(APPLICATION)
        .home_url("/")
        .map_err(std::io::Error::other)?;

    // By client address, made here so that the workers share the counters.
    // The first bounds the mails one client can cause, the second the
    // tokens one client can try.
    let request_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(5));
    let login_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(10));

    // Demo only: with a new key at each start, a restart logs everyone out,
    // and two instances cannot read each other's cookies. Load the key from
    // a secret store in production.
    let secret_key = Key::generate();

    let server = HttpServer::new(move || {
        App::new()
            .app_data(service.clone())
            .app_data(form_login.clone())
            .app_data(web::Data::new(error_pages.clone()))
            // Public: outside the scopes below, and before them
            .service(style)
            .service(error_css)
            .service(
                // Middlewares run in reverse registration order: the session
                // is loaded first, then the CSRF token of a POST is checked.
                web::scope("")
                    .wrap(CsrfProtection::new(CsrfConfig::new()))
                    .wrap(
                        SessionMiddleware::builder(
                            CookieSessionStore::default(),
                            secret_key.clone(),
                        )
                        // Local development over HTTP only. Remove this line
                        // in production, where the cookie must travel over
                        // HTTPS.
                        .cookie_secure(false)
                        .build(),
                    )
                    // For a visitor who is not logged in yet: the authorizer
                    // lets an anonymous request reach `/login` only, so these
                    // are registered before the scope that carries it. The
                    // rate limiters run last, once the CSRF token is checked.
                    .service(
                        web::resource("/ott/generate")
                            .guard(guard::Post())
                            .wrap(request_limiter.clone())
                            .to(request_link),
                    )
                    .service(link_page)
                    .service(
                        web::resource("/login/ott")
                            .guard(guard::Post())
                            .wrap(login_limiter.clone())
                            .to(login_with_link),
                    )
                    .service(
                        web::scope("")
                            .wrap(
                                SecurityTransform::new()
                                    .config_authenticator(session_authenticator)
                                    .config_authorizer(authorizer),
                            )
                            .service(index)
                            .service(login_page)
                            .service(logout),
                    ),
            )
            // Around the middlewares above, whose refusals it shows to a browser
            .wrap(error_pages.clone())
            // On every response, redirects and errors included
            .wrap(SecurityHeaders::strict())
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    // Where the users reach the application, for the links
    let public_url =
        std::env::var("PUBLIC_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());
    let server = run(
        TcpListener::bind("127.0.0.1:8080")?,
        ConsoleDelivery::new(&public_url),
    )?;

    println!("=== One-Time Token Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Open http://localhost:8080 in your browser and ask for a link.");
    println!("Test accounts: admin, user");
    println!("The links are printed here (demo only).");
    println!();

    server.await
}
