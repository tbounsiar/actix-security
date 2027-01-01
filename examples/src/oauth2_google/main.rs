//! Google Login Example (OpenID Connect)
//!
//! `OAuth2Client` runs the authorization code flow: discovery, PKCE, state,
//! nonce, validation of the ID token. The user it returns is stored with
//! `SessionAuthenticator::login`.
//!
//! ## Prerequisites
//!
//! 1. Create a Google Cloud project at <https://console.cloud.google.com>
//! 2. Create OAuth2 credentials (Web application type)
//! 3. Add the authorized redirect URI: http://localhost:8080/auth/callback
//!
//! ## Running the example
//!
//! Both variables are required, the example does not start without them.
//!
//! ```bash
//! export GOOGLE_CLIENT_ID=<client id>
//! export GOOGLE_CLIENT_SECRET=<client secret>
//!
//! cargo run -p actix-security-examples --bin oauth2_google
//! ```
//!
//! ## Testing
//!
//! Open http://localhost:8080 in your browser and click "Sign in with Google"

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::oauth2::{validate_state, Nonce, PkceCodeVerifier};
use actix_security::http::security::{
    CsrfConfig, CsrfProtection, CsrfToken, OAuth2Client, OAuth2Config, OAuth2Provider,
    OptionalUser, SessionAuthenticator, SessionConfig, SessionFixationStrategy,
};
use actix_security_examples::page::{page, style};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::http::header::LOCATION;
use actix_web::{cookie::Key, get, post, web, App, HttpResponse, HttpServer};
use serde::{Deserialize, Serialize};
use std::env;
use std::net::TcpListener;
use std::sync::LazyLock;

/// Session key of the login in progress.
const PENDING_LOGIN: &str = "pending_login";
/// Session key of the address shown on the home page.
const EMAIL: &str = "email";

/// Shared by the authenticator and the handlers.
///
/// `NewSession`: a login starts from an empty session, with a new CSRF token.
/// What someone planted in this browser before is worth nothing after.
static SESSION_CONFIG: LazyLock<SessionConfig> =
    LazyLock::new(|| SessionConfig::new().fixation_strategy(SessionFixationStrategy::NewSession));

/// What the callback needs to check that it answers the login this browser
/// started.
#[derive(Serialize, Deserialize)]
struct PendingLogin {
    state: String,
    pkce_verifier: Option<String>,
    nonce: Option<String>,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

/// Home page
#[get("/")]
async fn index(
    user: OptionalUser,
    session: Session,
    csrf: web::ReqData<CsrfToken>,
) -> HttpResponse {
    let (heading, content) = match user.into_inner() {
        Some(user) => {
            let email: Option<String> = session.get(EMAIL).ok().flatten();
            (
                "Home",
                format!(
                    r#"<p>Principal: <code>{}</code></p>
    <p>Email: {}</p>
    <form method="post" action="/logout">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>"#,
                    escape_html(user.get_username()),
                    escape_html(email.as_deref().unwrap_or("not verified by Google")),
                    csrf.value(),
                ),
            )
        }
        None => (
            "Sign in",
            format!(
                r#"<form method="post" action="/auth/login">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Sign in with Google</button>
    </form>"#,
                csrf.value(),
            ),
        ),
    };

    page("Google Login Example", heading, &content)
}

/// Starts a login: redirects to Google with a new state, nonce and PKCE
/// challenge.
#[post("/auth/login")]
async fn login(session: Session, client: web::Data<OAuth2Client>) -> HttpResponse {
    let (url, state, pkce_verifier, nonce) = client.authorization_url();
    let pending = PendingLogin {
        state: state.secret().clone(),
        pkce_verifier: pkce_verifier.map(|verifier| verifier.secret().clone()),
        nonce: nonce.map(|nonce| nonce.secret().clone()),
    };
    if session.insert(PENDING_LOGIN, pending).is_err() {
        return HttpResponse::InternalServerError().finish();
    }
    see_other(url.as_str())
}

/// Google sends the browser back here with a code.
#[get("/auth/callback")]
async fn callback(
    session: Session,
    client: web::Data<OAuth2Client>,
    query: web::Query<CallbackQuery>,
) -> HttpResponse {
    // Removed before anything is checked: a pending login serves once,
    // whatever becomes of it.
    let pending = session
        .remove_as::<PendingLogin>(PENDING_LOGIN)
        .and_then(Result::ok);
    let expected_state = pending.as_ref().map(|pending| pending.state.as_str());
    if !validate_state(expected_state, query.state.as_deref()) {
        return HttpResponse::BadRequest().body("No login in progress, or not this one");
    }
    let (Some(pending), Some(code)) = (pending, query.code.as_deref()) else {
        // Google sends an `error` instead of a code when the user refuses.
        return HttpResponse::Unauthorized().body("Login refused");
    };

    let user = match client
        .exchange_code(
            code,
            pending.pkce_verifier.map(PkceCodeVerifier::new),
            pending.nonce.map(Nonce::new).as_ref(),
        )
        .await
    {
        Ok((user, _)) => user,
        Err(e) => {
            log::warn!("Google login failed: {e}");
            return HttpResponse::Unauthorized().body("Login failed");
        }
    };

    let email = user
        .email
        .as_ref()
        .filter(|_| user.email_verified == Some(true));
    if SessionAuthenticator::login(&session, &user.to_user(), &SESSION_CONFIG).is_err()
        || session.insert(EMAIL, email).is_err()
    {
        return HttpResponse::InternalServerError().finish();
    }
    see_other("/")
}

/// Ends the session of this application. The user stays signed in at Google.
#[post("/logout")]
async fn logout(session: Session) -> HttpResponse {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    see_other("/")
}

fn see_other(location: &str) -> HttpResponse {
    HttpResponse::SeeOther()
        .insert_header((LOCATION, location))
        .finish()
}

/// Names and addresses come from the provider: never write them raw in a page.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

pub fn google_config(client_id: &str, client_secret: &str, redirect_uri: &str) -> OAuth2Config {
    OAuth2Config::new(client_id, client_secret, redirect_uri)
        .provider(OAuth2Provider::Google)
        .scopes(vec!["openid", "email"])
}

/// The routes with their middlewares.
pub fn routes(cfg: &mut web::ServiceConfig, client: &OAuth2Client, session_key: &Key) {
    let session = SessionMiddleware::builder(CookieSessionStore::default(), session_key.clone())
        // Without `Secure` only for a redirect URI in http://, that is on a
        // development machine. In production the cookie must be `Secure`.
        .cookie_secure(client.config().redirect_uri.starts_with("https://"))
        .build();

    // Public: outside the scope below, and before it
    cfg.service(style);
    cfg.app_data(web::Data::new(client.clone())).service(
        web::scope("")
            // The last middleware registered runs first: the session has to
            // be loaded before the CSRF check and the authenticator read it.
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .method_security_only(),
            )
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(session)
            .service(index)
            .service(login)
            .service(callback)
            .service(logout),
    );
}

fn required(name: &str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!(
                "{name} is not set. Create the OAuth2 credentials at \
                 https://console.cloud.google.com/apis/credentials"
            )
        })
}

fn config_from_env() -> Result<OAuth2Config, String> {
    let redirect_uri = env::var("REDIRECT_URI")
        .unwrap_or_else(|_| "http://localhost:8080/auth/callback".to_string());
    Ok(google_config(
        &required("GOOGLE_CLIENT_ID")?,
        &required("GOOGLE_CLIENT_SECRET")?,
        &redirect_uri,
    ))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let config = config_from_env().unwrap_or_else(|message| {
        eprintln!("error: {message}");
        std::process::exit(1);
    });
    // Discovery: reads Google's endpoints and signing keys.
    let client = OAuth2Client::new(config).await.unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    });

    // Demo only: a key generated at startup ends every session at each
    // restart. In production, load it from your secret store.
    let session_key = Key::generate();

    let listener = TcpListener::bind("127.0.0.1:8080")?;

    println!("=== Google Login Example ===");
    println!("Redirect URI: {}", client.config().redirect_uri);
    println!("Open http://localhost:8080 in your browser.");

    HttpServer::new(move || App::new().configure(|cfg| routes(cfg, &client, &session_key)))
        .listen(listener)?
        .run()
        .await
}
