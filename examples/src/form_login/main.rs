//! Form-based Login Example
//!
//! This example demonstrates form-based login with CSRF protection and
//! redirect support, similar to Spring Security's formLogin() + csrf().
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin form_login
//! ```
//!
//! # Test
//! Open http://localhost:8080 in a browser.
//! You will be redirected to /login page.
//! Login with admin:admin or user:user.

use actix_security::http::security::{
    middleware::SecurityTransform, Access, Argon2PasswordEncoder, AuthenticatedUser,
    AuthenticationManager, AuthorizationManager, CsrfConfig, CsrfProtection, CsrfToken, ErrorPage,
    ErrorPages, FormLoginConfig, FormLoginHandler, LoginForm, LoginPage, MemoryAuthenticator,
    PasswordCheckError, PasswordEncoder, RequestMatcherAuthorizer, SecurityHeaders,
    SessionAuthenticator, SessionConfig, SessionFixationStrategy, User,
};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::{
    cookie::Key,
    dev::Server,
    get,
    http::header::{HeaderValue, RETRY_AFTER},
    post, web, App, HttpMessage, HttpRequest, HttpResponse, HttpServer, Responder,
};
use std::net::TcpListener;
use std::sync::LazyLock;
use std::time::Duration;

/// One configuration for the middleware and for the login handler.
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        .fixation_strategy(SessionFixationStrategy::MigrateSession)
        // A session with no request for this long is ended
        .idle_timeout(Duration::from_secs(30 * 60))
        // A session is ended this long after its login, used or not
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
});

/// The users and the check of their passwords. Demo accounts: a real
/// application loads its users from a store.
fn users() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()]),
        )
        .with_user(
            User::with_encoded_password("user", encoder.encode("user")).roles(&["USER".into()]),
        )
}

/// Reads the user of each request from its session.
fn session_authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

/// Sends an anonymous request to `/login`, the one URL it lets through, and
/// a logged-in user away from it. `/admin` needs the role ADMIN.
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .login_url("/login")
        .add_matcher("/admin", Access::new().roles(vec!["ADMIN"]))
}

/// CSRF token stored in the request by `CsrfProtection`, for the hidden form field.
fn csrf_token(req: &HttpRequest) -> String {
    req.extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default()
}

/// For text written into a page: a username may hold markup.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The style sheet of the home page has its own URL:
/// `SecurityHeaders::strict()` refuses inline styles.
#[get("/style.css")]
async fn style() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/css; charset=utf-8")
        .body(include_str!("style.css"))
}

/// Home page - requires authentication
#[get("/")]
async fn index(req: HttpRequest, user: AuthenticatedUser) -> impl Responder {
    let html = format!(
        r#"<!DOCTYPE html>
<html>
<head>
    <title>Home</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <h1>Welcome, {}!</h1>
    <p>Roles: {}</p>
    <form action="/logout" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>
</body>
</html>"#,
        escape_html(user.get_username()),
        escape_html(&user.get_roles().join(", ")),
        csrf_token(&req)
    );
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html)
}

/// Login page (GET), the default one of the library. A failed login comes back
/// here with `?error`, a logout with `?logout`.
#[get("/login")]
async fn login_page(req: HttpRequest, page: web::Data<LoginPage>) -> impl Responder {
    page.render(&req)
}

/// Stylesheet of the login page, at its default URL.
#[get("/login.css")]
async fn login_css(page: web::Data<LoginPage>) -> impl Responder {
    page.stylesheet()
}

/// Stylesheet of the error pages, at its default URL.
#[get("/error.css")]
async fn error_css(pages: web::Data<ErrorPages>) -> impl Responder {
    pages.stylesheet()
}

/// For administrators: `user` gets the "Access denied" page.
#[get("/admin")]
async fn admin() -> impl Responder {
    "Only an administrator reads this."
}

/// Login processing (POST)
///
/// `CsrfProtection` has already checked the `_csrf` field of the form body.
#[post("/login")]
async fn login_submit(
    req: HttpRequest,
    users: web::Data<MemoryAuthenticator>,
    form_login: web::Data<FormLoginHandler>,
    error_pages: web::Data<ErrorPages>,
    form: web::Form<LoginForm>,
) -> impl Responder {
    // Runs the check off the worker thread, and spends the same time on a
    // name that has no account.
    match users.authenticate(&form.username, &form.password).await {
        // Stores the user in a new session, regenerates the CSRF token,
        // redirects to "/"
        Ok(Some(user)) => form_login.on_authentication_success(&req, &user, None),
        Ok(None) => form_login.on_authentication_failure(),
        // Too many checks at once: this password was not looked at.
        Err(PasswordCheckError::Overloaded) => {
            let mut response = error_pages.render(ErrorPage::Unavailable, &req);
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Err(error) => {
            log::error!("the password check of a login did not finish: {error}");
            form_login.on_authentication_failure()
        }
    }
}

/// Logout: invalidates the session and redirects to the logout success URL
#[post("/logout")]
async fn logout(session: Session, form_login: web::Data<FormLoginHandler>) -> impl Responder {
    form_login.on_logout(&session)
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let users = web::Data::new(users());

    // Form login configuration (similar to Spring Security's formLogin())
    let config = FormLoginConfig::new()
        .login_page("/login")
        .login_processing_url("/login")
        .default_success_url("/")
        .failure_url("/login?error")
        .logout_url("/logout")
        .logout_success_url("/login?logout");
    // The page posts to the URL and with the field names of the configuration
    let page = web::Data::new(
        LoginPage::new(&config)
            .map_err(std::io::Error::other)?
            .application_name("Form Login Example"),
    );
    let error_pages = ErrorPages::new()
        .application_name("Form Login Example")
        .home_url("/")
        .map_err(std::io::Error::other)?;
    let form_login = web::Data::new(FormLoginHandler::new(config, SESSION_CONFIG.clone()));

    // Demo only: with a new key at each start, a restart logs everyone out,
    // and two instances cannot read each other's cookies. Load the key from
    // a secret store in production.
    let secret_key = Key::generate();

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(form_login.clone())
            .app_data(page.clone())
            .app_data(web::Data::new(error_pages.clone()))
            // Public: outside the scope that asks for a login, and before it
            .service(style)
            .service(login_css)
            .service(error_css)
            .service(
                // Middlewares run in reverse registration order: the session
                // is loaded first, then the user is read from it, then the
                // CSRF token of a POST is checked.
                web::scope("")
                    .wrap(CsrfProtection::new(CsrfConfig::new()))
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(session_authenticator)
                            .config_authorizer(authorizer),
                    )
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
                    .service(index)
                    .service(admin)
                    .service(login_page)
                    .service(login_submit)
                    .service(logout),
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

    let server = run(TcpListener::bind("127.0.0.1:8080")?)?;

    println!("=== Form Login Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Open http://localhost:8080 in your browser.");
    println!("Test accounts: admin:admin, user:user");
    println!();

    server.await
}
