//! Complete Security Example
//!
//! This example demonstrates several security features working together:
//! - Rate Limiting (of the login, by client address)
//! - Account Locking (failed attempts)
//! - Audit Logging (security events)
//! - Form Login with CSRF protection
//! - Sessions that expire and can be ended on the server
//! - Security Headers, with a policy that refuses inline styles and scripts
//! - Password encoding (Argon2)
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin security_complete
//! ```
//!
//! # Test
//! - Open http://localhost:8082 in a browser
//! - Try logging in with admin/admin or user/user
//! - Try multiple failed logins to trigger account lock
//! - Check console for audit logs

use actix_security::http::security::{
    client_address, middleware::SecurityTransform, Access, AccountLockManager,
    Argon2PasswordEncoder, AuditLogger, AuthenticatedUser, AuthenticationManager,
    AuthorizationManager, ConcurrentSessionControl, CsrfConfig, CsrfProtection, CsrfToken,
    FormLoginConfig, FormLoginHandler, InMemorySessionRegistry, IpAddressMatcher, LockConfig,
    LoginForm, MemoryAuthenticator, PasswordCheckError, PasswordEncoder, RateLimitConfig,
    RateLimiter, RequestMatcherAuthorizer, SecurityEvent, SecurityEventType, SecurityHeaders,
    SessionAuthenticator, SessionConfig, TracingHandler, User,
};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::{
    cookie::Key, dev::Server, get, guard, post, web, App, HttpMessage, HttpRequest, HttpResponse,
    HttpServer, Responder,
};
use std::net::TcpListener;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// One configuration, and so one registry, for the middleware and for the
/// login handler.
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        // A session with no request for this long is ended
        .idle_timeout(Duration::from_secs(30 * 60))
        // A session is ended this long after its login, used or not
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
        // The session is in the cookie: without a registry on the server, a
        // copy of the cookie would outlive the logout. This one lives in
        // the process. With several instances, implement `SessionRegistry`
        // over a shared store.
        .concurrent_sessions(
            ConcurrentSessionControl::new(Arc::new(InMemorySessionRegistry::new()))
                .maximum_sessions(5),
        )
});

/// The users and the check of their passwords, which asks `locks` before it
/// accepts one. Demo accounts: a real application loads its users from a
/// store.
fn users(locks: AccountLockManager) -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .login_attempt_guard(locks)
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

/// Sends an anonymous request to `/login`, the one URL it lets through.
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .login_url("/login")
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
        .any_request(Access::new().authenticated())
}

/// CSRF token stored in the request by `CsrfProtection`, for the hidden form field.
fn csrf_token(req: &HttpRequest) -> String {
    req.extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default()
}

/// The address of the client, as text for the audit log.
///
/// `SecurityTransform` has resolved it with its trusted proxies. A header
/// such as `X-Forwarded-For` alone is whatever the client wrote. A handler
/// outside the middleware calls `resolve_client_address`.
fn client_ip(req: &HttpRequest) -> String {
    client_address(req).map_or_else(|| "unknown".to_string(), |address| address.to_string())
}

/// For text written into a page: a username may hold markup.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A page of the example. The style sheet has its own URL, because
/// `SecurityHeaders::strict()` refuses inline styles.
fn page(title: &str, body: &str) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(format!(
            r#"<!DOCTYPE html>
<html>
<head>
    <title>{title} - Security Complete Example</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
    <h1>Security Complete Example</h1>
    {body}
</body>
</html>"#
        ))
}

/// Style sheet of the pages
#[get("/style.css")]
async fn style() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/css; charset=utf-8")
        .body(include_str!("style.css"))
}

/// Home page - requires authentication
#[get("/")]
async fn index(req: HttpRequest, user: AuthenticatedUser) -> impl Responder {
    page(
        "Home",
        &format!(
            r#"<h2>Welcome, {}!</h2>
    <p><a href="/admin">Admin area</a> (ADMIN role only)</p>
    <form action="/logout" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>"#,
            escape_html(user.get_username()),
            csrf_token(&req)
        ),
    )
}

/// Admin area - the authorizer has checked the ADMIN role
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    page(
        "Admin",
        &format!(
            "<p>Welcome to the admin area, {}.</p>",
            escape_html(user.get_username())
        ),
    )
}

/// Login page. A failed login comes back here with `?error`.
#[get("/login")]
async fn login_page(req: HttpRequest) -> impl Responder {
    let error = if req.query_string() == "error" {
        r#"<p class="error">Invalid username or password</p>"#
    } else {
        ""
    };
    page(
        "Login",
        &format!(
            r#"{error}
    <form action="/login" method="post">
        <input type="hidden" name="_csrf" value="{}">
        <input type="text" name="username" placeholder="Username" required>
        <input type="password" name="password" placeholder="Password" required>
        <button type="submit">Login</button>
    </form>
    <p class="info">Test users: admin / admin, user / user</p>"#,
            csrf_token(&req)
        ),
    )
}

/// Login handler. The rate limiter and `CsrfProtection` have already let the
/// request through.
async fn login(
    req: HttpRequest,
    form: web::Form<LoginForm>,
    users: web::Data<MemoryAuthenticator>,
    form_login: web::Data<FormLoginHandler>,
    audit_logger: web::Data<AuditLogger>,
) -> impl Responder {
    // Counts the attempt before it checks the password, off the worker
    // thread. The address says whose failures a right password clears.
    match users
        .authenticate_from(&form.username, &form.password, client_address(&req))
        .await
    {
        Ok(Some(user)) => {
            audit_logger.log_login_success(user.get_username(), &client_ip(&req));
            // `SessionAuthenticator::login` (new session id), a new CSRF
            // token, then a redirect to "/"
            form_login.on_authentication_success(&req, &user, None)
        }
        // A wrong password, an unknown user or a locked account: one answer,
        // after the same time. Which one it was is not for the visitor.
        Ok(None) => {
            audit_logger.log_login_failure(
                &form.username,
                &client_ip(&req),
                "Invalid credentials or locked account",
            );
            form_login.on_authentication_failure()
        }
        // Too many checks at once: this password was not looked at.
        Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish(),
        // Answered like a wrong password: the check may have failed on the
        // stored hash of this account alone
        Err(error) => {
            tracing::error!("the password check of a login did not finish: {error}");
            form_login.on_authentication_failure()
        }
    }
}

/// Logout handler
#[post("/logout")]
async fn logout(
    req: HttpRequest,
    user: AuthenticatedUser,
    session: Session,
    form_login: web::Data<FormLoginHandler>,
    audit_logger: web::Data<AuditLogger>,
) -> impl Responder {
    audit_logger.log(
        SecurityEvent::new(SecurityEventType::Logout)
            .username(user.get_username())
            .ip_address(client_ip(&req)),
    );
    form_login.on_logout(&session)
}

/// Health check endpoint
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("OK")
}

/// The reverse proxies in front of the application, from `TRUSTED_PROXIES`:
/// addresses or CIDR ranges separated by commas. Without them, every client
/// behind a proxy would have the address of the proxy.
fn trusted_proxies() -> Vec<IpAddressMatcher> {
    std::env::var("TRUSTED_PROXIES")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|spec| !spec.is_empty())
        .map(|spec| {
            IpAddressMatcher::new(spec)
                .unwrap_or_else(|error| panic!("TRUSTED_PROXIES, {spec:?}: {error}"))
        })
        .collect()
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(
    listener: TcpListener,
    trusted_proxies: Vec<IpAddressMatcher>,
) -> std::io::Result<Server> {
    // 3 attempts, then a lock of 15 minutes that doubles each time
    let locks = AccountLockManager::new(
        LockConfig::new()
            .max_attempts(3)
            .lockout_duration(Duration::from_secs(15 * 60))
            .progressive_lockout(true),
    );
    let users = web::Data::new(users(locks.clone()));
    // Forgets the accounts that have been quiet for a while
    actix_web::rt::spawn(async move {
        loop {
            actix_web::rt::time::sleep(Duration::from_secs(60 * 60)).await;
            locks.cleanup().await;
        }
    });

    let form_login = web::Data::new(FormLoginHandler::new(
        FormLoginConfig::new()
            .login_page("/login")
            .default_success_url("/")
            .failure_url("/login?error")
            .logout_success_url("/login"),
        SESSION_CONFIG.clone(),
    ));

    // To the `tracing` target of the events that the library logs itself
    let audit_logger = web::Data::new(AuditLogger::new().add_handler(TracingHandler::new()));

    // A lock stops the guesses on one account. This stops the client that
    // tries one password on many accounts.
    let login_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(5))
        .trusted_proxies(trusted_proxies.clone());

    // Demo only: with a new key at each start, a restart logs everyone out,
    // and two instances cannot read each other's cookies. Load the key from
    // a secret store in production.
    let secret_key = Key::generate();

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(form_login.clone())
            .app_data(audit_logger.clone())
            // Public routes: outside the scope below, and before it
            .service(health)
            .service(style)
            .service(
                // Middlewares run in reverse registration order: the session
                // is loaded first, then the user is read from it, then the
                // CSRF token of a POST is checked.
                web::scope("")
                    .wrap(CsrfProtection::new(CsrfConfig::new()))
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(session_authenticator)
                            .config_authorizer(authorizer)
                            .trusted_proxies(trusted_proxies.clone()),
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
                    .service(
                        web::resource("/login")
                            .guard(guard::Post())
                            .wrap(login_limiter.clone())
                            .to(login),
                    )
                    .service(logout),
            )
            .wrap(SecurityHeaders::strict())
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    println!("=== Security Complete Example ===");
    println!("Server running at http://localhost:8082");
    println!();
    println!("Security features enabled:");
    println!("  - Rate Limiting: 5 logins/minute for each client address");
    println!("  - Account Locking: 3 failed attempts = 15 min lock");
    println!("  - Audit Logging: Check console output");
    println!("  - CSRF Protection: POST /login and POST /logout need the token of the form");
    println!("  - Security Headers: X-Frame-Options, CSP, etc.");
    println!("  - Password Hashing: Argon2");
    println!();
    println!("Test users:");
    println!("  admin / admin");
    println!("  user / user");
    println!();

    run(TcpListener::bind("127.0.0.1:8082")?, trusted_proxies())?.await
}
