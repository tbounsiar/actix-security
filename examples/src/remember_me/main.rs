//! Remember-Me Example
//!
//! This example demonstrates a session login with a remember-me cookie that
//! opens a new session once the first one is gone.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin remember_me
//! ```
//!
//! # Test
//! ```bash
//! # Login, with the remember-me cookie
//! curl -c cookies.txt http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"user","password":"user","remember_me":true}'
//!
//! # Lose the session, as a browser does when it is closed
//! grep -v "session-id" cookies.txt > remembered.txt
//!
//! # Still logged in
//! curl -b remembered.txt http://localhost:8080/dashboard
//!
//! # A sensitive page asks for the password again (403)
//! curl -i -b remembered.txt http://localhost:8080/account
//! ```

use actix_security::http::security::{
    middleware::SecurityTransform, regenerate_token, Argon2PasswordEncoder, AuthenticatedUser,
    AuthenticationManager, Authenticator, CsrfConfig, CsrfProtection, CsrfToken,
    MemoryAuthenticator, PasswordCheckError, PasswordEncoder, RememberMeConfig, RememberMeServices,
    SessionAuthenticator, SessionConfig, SessionFixationStrategy, User,
};
use actix_security::pre_authorize;
use actix_session::{storage::CookieSessionStore, Session, SessionExt, SessionMiddleware};
use actix_web::{
    cookie::{Key, SameSite},
    dev::{Server, ServiceRequest},
    get, post, web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use serde::Deserialize;
use std::net::TcpListener;
use std::sync::LazyLock;
use std::time::Duration;

/// Login credentials
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    #[serde(default)]
    remember_me: bool,
}

/// One configuration for the middleware and for the handlers that log in
/// and out.
static SESSION_CONFIG: LazyLock<SessionConfig> = LazyLock::new(|| {
    SessionConfig::new()
        // A login starts from an empty session: a CSRF token planted before it
        // is worthless, also when the login comes from the cookie
        .fixation_strategy(SessionFixationStrategy::NewSession)
        .idle_timeout(Duration::from_secs(30 * 60))
        .max_lifetime(Duration::from_secs(12 * 60 * 60))
});

/// The users. Demo accounts: a real application loads its users from a
/// store.
static USERS: LazyLock<Vec<User>> = LazyLock::new(|| {
    let encoder = Argon2PasswordEncoder::new();
    vec![
        User::with_encoded_password("admin", encoder.encode("admin"))
            .roles(&["ADMIN".into(), "USER".into()]),
        User::with_encoded_password("user", encoder.encode("user")).roles(&["USER".into()]),
    ]
});

fn find_user(username: &str) -> Option<User> {
    USERS
        .iter()
        .find(|user| user.get_username() == username)
        .cloned()
}

/// The check of the passwords, for the login.
fn password_authenticator() -> MemoryAuthenticator {
    USERS.iter().cloned().fold(
        AuthenticationManager::in_memory_authentication()
            .password_encoder(Argon2PasswordEncoder::new()),
        |users, user| users.with_user(user),
    )
}

/// The remember-me cookie. `key` signs it: whoever has the key can log in as
/// anyone.
pub fn remember_me_config(key: &str) -> RememberMeConfig {
    RememberMeConfig::new(key)
        .token_validity_days(14)
        // Out of reach of the scripts of the page (the default)
        .cookie_http_only(true)
        // Not sent with a POST from another site (the default)
        .cookie_same_site(SameSite::Lax)
        // Local development over HTTP only. Remove this line in production,
        // where the cookie must travel over HTTPS.
        .cookie_secure(false)
}

/// Reads the user of each request from its session or, without one, from its
/// remember-me cookie.
struct RememberMeAuthenticator;

impl Authenticator for RememberMeAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        if let Some(user) = SessionAuthenticator::new(SESSION_CONFIG.clone()).get_user(req) {
            return Some(user);
        }

        let remember_me = req.app_data::<web::Data<RememberMeServices>>()?;
        let cookie = req.cookie(remember_me.cookie_name())?;
        // Refuses an altered or expired cookie. The user is loaded again: the
        // cookie is worthless once the account is gone or its password
        // changed. The user comes back marked as remembered, and the session
        // keeps the mark.
        let user = remember_me.auto_login(cookie.value(), find_user)?;

        if let Err(error) = SessionAuthenticator::login(&req.get_session(), &user, &SESSION_CONFIG)
        {
            log::error!("no session for {}: {error}", user.get_username());
            return None;
        }
        Some(user)
    }
}

fn authenticator() -> RememberMeAuthenticator {
    RememberMeAuthenticator
}

/// Login endpoint. The client sends the `csrf_token` of the answer back in
/// the `X-CSRF-TOKEN` header of its later `POST` requests.
#[post("/login")]
async fn login(
    req: HttpRequest,
    session: Session,
    users: web::Data<MemoryAuthenticator>,
    remember_me: web::Data<RememberMeServices>,
    credentials: web::Json<LoginRequest>,
) -> impl Responder {
    let user = match users
        .authenticate(&credentials.username, &credentials.password)
        .await
    {
        Ok(Some(user)) => user,
        // Too many checks at once: this password was not looked at.
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        outcome => {
            if let Err(error) = outcome {
                log::error!("the password check of a login did not finish: {error}");
            }
            return HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            }));
        }
    };

    if let Err(error) = SessionAuthenticator::login(&session, &user, &SESSION_CONFIG) {
        log::error!("no session for {}: {error}", user.get_username());
        return HttpResponse::InternalServerError().finish();
    }
    let csrf_token = match regenerate_token(&req) {
        Ok(Some(token)) => token,
        _ => {
            log::error!("no CSRF token for {}", user.get_username());
            SessionAuthenticator::logout(&session, &SESSION_CONFIG);
            return HttpResponse::InternalServerError().finish();
        }
    };

    // Without the choice, a cookie left by an earlier login is removed. It
    // would bring its own user back at the end of this session.
    let cookie = if credentials.remember_me {
        remember_me.login_success(&user)
    } else {
        remember_me.logout()
    };
    HttpResponse::Ok().cookie(cookie).json(serde_json::json!({
        "message": "Login successful",
        "username": user.get_username(),
        "remembered": credentials.remember_me,
        "csrf_token": csrf_token.value()
    }))
}

/// Logout endpoint. Ends the session and removes the remember-me cookie:
/// with one of them left, the user would still be logged in.
///
/// `CsrfProtection` has checked the token. Without it, a form on another site
/// could post here, and the answer would remove the cookie of the visitor.
#[post("/logout")]
async fn logout(session: Session, remember_me: web::Data<RememberMeServices>) -> impl Responder {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    HttpResponse::Ok()
        .cookie(remember_me.logout())
        .json(serde_json::json!({
            "message": "Logged out successfully"
        }))
}

/// Protected dashboard: open to a remembered user, who gets the CSRF token
/// of the new session here
#[get("/dashboard")]
async fn dashboard(
    user: AuthenticatedUser,
    csrf_token: Option<web::ReqData<CsrfToken>>,
) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": format!("Welcome to dashboard, {}!", user.get_username()),
        "remembered": user.is_remember_me(),
        "csrf_token": csrf_token.as_ref().map(|token| token.value())
    }))
}

/// Sensitive page: `403` for a remembered user, who has to log in with the
/// password. The cookie alone may come from a stolen device.
#[pre_authorize("isFullyAuthenticated()")]
#[get("/account")]
async fn account(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": format!("Account settings of {}", user.get_username())
    }))
}

/// A random key of 64 hexadecimal digits, new at each start.
fn random_key() -> String {
    Key::generate().signing()[..32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener, remember_me: RememberMeConfig) -> std::io::Result<Server> {
    let users = web::Data::new(password_authenticator());
    let remember_me = web::Data::new(RememberMeServices::new(remember_me));

    // Demo only: with a new key at each start, a restart ends the sessions.
    // Load the key from a secret store in production.
    let session_key = Key::generate();

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(remember_me.clone())
            // Middlewares run in reverse registration order: the session is
            // loaded, then the user is read from it, or from the remember-me
            // cookie, then the CSRF token of a POST is checked.
            .wrap(CsrfProtection::new(
                // A client has no token before its login. `/login` takes JSON
                // only, which a page of another site cannot send.
                CsrfConfig::new().ignore_path("/login"),
            ))
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    // No URL rules: a handler without a macro or an
                    // `AuthenticatedUser` parameter is public.
                    .method_security_only(),
            )
            .wrap(
                // The cookie has no expiry date (the default): a browser
                // drops it when it closes. The remember-me cookie stays.
                SessionMiddleware::builder(CookieSessionStore::default(), session_key.clone())
                    .cookie_name("session-id".to_string())
                    // Local development over HTTP only. Remove this line in
                    // production, where the cookie must travel over HTTPS.
                    .cookie_secure(false)
                    .build(),
            )
            .service(login)
            .service(logout)
            .service(dashboard)
            .service(account)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    // Demo only: with a new key at each start, a restart forgets everyone.
    // In production, load at least 32 random bytes from a secret store: the
    // same key at each start and on each instance.
    let remember_me = remember_me_config(&random_key());
    let server = run(TcpListener::bind("127.0.0.1:8080")?, remember_me)?;

    println!("=== Remember-Me Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Test users: admin:admin, user:user");
    println!();
    println!("Try:");
    println!("  # Login, with the remember-me cookie");
    println!("  curl -c cookies.txt http://localhost:8080/login \\");
    println!("    -H 'Content-Type: application/json' \\");
    println!("    -d '{{\"username\":\"user\",\"password\":\"user\",\"remember_me\":true}}'");
    println!();
    println!("  # Lose the session: the remember-me cookie opens a new one");
    println!("  grep -v session-id cookies.txt > remembered.txt");
    println!("  curl -b remembered.txt http://localhost:8080/dashboard");
    println!();

    server.await
}
