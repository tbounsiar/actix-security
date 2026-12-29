//! OIDC Login with Keycloak Example
//!
//! `OAuth2Client` runs the authorization code flow: discovery, PKCE, state,
//! nonce, validation of the ID token. The realm roles come from the access
//! token, once `JwkSetDecoder` has verified it.
//!
//! # Prerequisites
//!
//! Start Keycloak from `examples/keycloak/`. The `actix-demo` realm, the
//! `actix-app` client and the test users are imported on startup:
//! ```bash
//! docker compose -f examples/keycloak/compose.yaml up -d --wait
//! ```
//!
//! # Run
//!
//! The client secret is required. This one is the demo secret of the imported
//! realm:
//! ```bash
//! KEYCLOAK_CLIENT_SECRET=actix-app-local cargo run -p actix-security-examples --bin oidc_keycloak
//! ```
//!
//! The other settings default to the imported realm. Override them with
//! `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID` and `REDIRECT_URI`
//! to use another Keycloak.
//!
//! # Test
//! Open http://localhost:8081 in a browser, click "Login with Keycloak" and
//! sign in as `alice` / `password` (roles `user`, `admin`) or `bob` / `password`.

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::oauth2::{validate_state, Nonce, PkceCodeVerifier};
use actix_security::http::security::{
    AuthenticatedUser, CsrfConfig, CsrfProtection, CsrfToken, JwkSetConfig, JwkSetDecoder,
    OAuth2Client, OAuth2Config, OAuth2Provider, OAuth2User, OptionalUser, SessionAuthenticator,
    SessionConfig, SessionFixationStrategy,
};
use actix_security::secured;
use actix_security_examples::page::{page, style};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::http::header::LOCATION;
use actix_web::{cookie::Key, get, post, web, App, HttpResponse, HttpServer};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

pub struct Settings {
    /// `<Keycloak URL>/realms/<realm>`
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

/// The realm, as seen by this application.
#[derive(Clone)]
pub struct Keycloak {
    client: OAuth2Client,
    access_tokens: JwkSetDecoder,
    logout_url: Url,
}

impl Keycloak {
    /// Reads the endpoints and the signing keys of the realm: Keycloak has to
    /// be running.
    pub async fn connect(settings: &Settings) -> Result<Self, String> {
        let issuer = settings.issuer.as_str();
        let mut oidc = OAuth2Config::new(
            &settings.client_id,
            &settings.client_secret,
            &settings.redirect_uri,
        )
        .provider(OAuth2Provider::Keycloak)
        .issuer_uri(issuer)
        .scopes(vec!["openid", "email"]);
        // Keycloak puts no audience for the client itself in its access
        // tokens: `realm_roles` checks `azp` in its place.
        let mut access_tokens =
            JwkSetConfig::new(format!("{issuer}/protocol/openid-connect/certs"))
                .issuer(issuer)
                .allow_any_audience();
        if is_local(issuer) {
            // Not for production: the client secret and the tokens travel in
            // clear text. The demo Keycloak runs without TLS on this machine;
            // any other one has to be reached over HTTPS.
            oidc = oidc.dangerous_allow_http();
            access_tokens = access_tokens.dangerous_allow_http();
        }

        let home = Url::parse(&settings.redirect_uri)
            .and_then(|url| url.join("/"))
            .map_err(|e| format!("invalid redirect URI: {e}"))?;
        // Without an `id_token_hint`, Keycloak asks the user to confirm.
        let logout_url = Url::parse_with_params(
            &format!("{issuer}/protocol/openid-connect/logout"),
            [
                ("client_id", settings.client_id.as_str()),
                ("post_logout_redirect_uri", home.as_str()),
            ],
        )
        .map_err(|e| format!("invalid issuer: {e}"))?;

        Ok(Self {
            client: OAuth2Client::new(oidc).await.map_err(|e| e.to_string())?,
            access_tokens: JwkSetDecoder::new(access_tokens).map_err(|e| e.to_string())?,
            logout_url,
        })
    }

    /// Realm roles of a user who just logged in. They are only in the access
    /// token, which is verified before anything is read from it: signature,
    /// issuer, expiry, then that it was issued to this client for this user.
    async fn realm_roles(&self, user: &OAuth2User) -> Result<Vec<String>, String> {
        let token = user.access_token.as_deref().ok_or("no access token")?;
        let claims = self
            .access_tokens
            .decode(token)
            .await
            .map_err(|e| e.to_string())?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        if text("azp") != Some(self.client.config().client_id.as_str())
            || text("sub") != Some(user.sub.as_str())
        {
            return Err("the access token is not for this client and user".to_string());
        }

        Ok(claims
            .get("realm_access")
            .and_then(|access| access.get("roles"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|role| role.as_str().map(str::to_owned))
            .collect())
    }
}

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
    <p>Roles: {}</p>
    <p><a href="/admin">Admin page</a></p>
    <form method="post" action="/logout">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>"#,
                    escape_html(user.get_username()),
                    escape_html(email.as_deref().unwrap_or("not verified by Keycloak")),
                    escape_html(&user.get_roles().join(", ")),
                    csrf.value(),
                ),
            )
        }
        None => (
            "Sign in",
            format!(
                r#"<form method="post" action="/auth/login">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Login with Keycloak</button>
    </form>"#,
                csrf.value(),
            ),
        ),
    };

    page("OIDC Keycloak Example", heading, &content)
}

/// For users with the realm role `admin`
#[secured("admin")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body(format!("Admin page for {}", user.get_username()))
}

/// Starts a login: redirects to Keycloak with a new state, nonce and PKCE
/// challenge.
#[post("/auth/login")]
async fn login(session: Session, keycloak: web::Data<Keycloak>) -> HttpResponse {
    let (url, state, pkce_verifier, nonce) = keycloak.client.authorization_url();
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

/// Keycloak sends the browser back here with a code.
#[get("/auth/callback")]
async fn callback(
    session: Session,
    keycloak: web::Data<Keycloak>,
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
        // Keycloak sends an `error` instead of a code when the login fails.
        return HttpResponse::Unauthorized().body("Login refused");
    };

    let user = match keycloak
        .client
        .exchange_code(
            code,
            pending.pkce_verifier.map(PkceCodeVerifier::new),
            pending.nonce.map(Nonce::new).as_ref(),
        )
        .await
    {
        Ok((user, _)) => user,
        Err(e) => {
            log::warn!("Keycloak login failed: {e}");
            return HttpResponse::Unauthorized().body("Login failed");
        }
    };
    let roles = match keycloak.realm_roles(&user).await {
        Ok(roles) => roles,
        Err(e) => {
            log::warn!("Keycloak access token refused: {e}");
            return HttpResponse::Unauthorized().body("Login failed");
        }
    };

    // The principal is `keycloak|<sub>`. `preferred_username` can change and
    // be given to someone else: display it if you like, never key on it.
    let principal = user.to_user().roles(&roles);

    let email = user
        .email
        .as_ref()
        .filter(|_| user.email_verified == Some(true));
    if SessionAuthenticator::login(&session, &principal, &SESSION_CONFIG).is_err()
        || session.insert(EMAIL, email).is_err()
    {
        return HttpResponse::InternalServerError().finish();
    }
    see_other("/")
}

/// Ends the session of this application, then the one at Keycloak.
#[post("/logout")]
async fn logout(session: Session, keycloak: web::Data<Keycloak>) -> HttpResponse {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    see_other(keycloak.logout_url.as_str())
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

fn is_local(uri: &str) -> bool {
    let url = Url::parse(uri).ok();
    let host = url.as_ref().and_then(Url::host_str);
    matches!(host, Some("localhost" | "127.0.0.1"))
}

fn authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

/// The routes with their middlewares.
pub fn routes(cfg: &mut web::ServiceConfig, keycloak: &Keycloak, session_key: &Key) {
    let https = keycloak
        .client
        .config()
        .redirect_uri
        .starts_with("https://");
    let session = SessionMiddleware::builder(CookieSessionStore::default(), session_key.clone())
        // Without `Secure` only for a redirect URI in http://, that is on a
        // development machine. In production the cookie must be `Secure`.
        .cookie_secure(https)
        .build();

    // Public: outside the scope below, and before it
    cfg.service(style);
    cfg.app_data(web::Data::new(keycloak.clone())).service(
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
            .service(admin)
            .service(login)
            .service(callback)
            .service(logout),
    );
}

fn settings_from_env() -> Result<Settings, String> {
    let or_default =
        |name: &str, default: &str| env::var(name).unwrap_or_else(|_| default.to_string());
    let client_secret = env::var("KEYCLOAK_CLIENT_SECRET")
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or(
            "KEYCLOAK_CLIENT_SECRET is not set. It is in the Credentials tab of the client; \
             the README gives the one of the demo realm.",
        )?;
    Ok(Settings {
        issuer: format!(
            "{}/realms/{}",
            or_default("KEYCLOAK_URL", "http://localhost:8180").trim_end_matches('/'),
            or_default("KEYCLOAK_REALM", "actix-demo")
        ),
        client_id: or_default("KEYCLOAK_CLIENT_ID", "actix-app"),
        client_secret,
        redirect_uri: or_default("REDIRECT_URI", "http://localhost:8081/auth/callback"),
    })
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let settings = settings_from_env().unwrap_or_else(|message| {
        eprintln!("error: {message}");
        std::process::exit(1);
    });
    let keycloak = Keycloak::connect(&settings).await.unwrap_or_else(|e| {
        eprintln!("error: {e}. Is Keycloak running at {}?", settings.issuer);
        std::process::exit(1);
    });

    // Demo only: a key generated at startup ends every session at each
    // restart. In production, load it from your secret store.
    let session_key = Key::generate();

    let listener = TcpListener::bind("127.0.0.1:8081")?;

    println!("=== OIDC Keycloak Example ===");
    println!("Issuer: {}", settings.issuer);
    println!("Client ID: {}", settings.client_id);
    println!("Open http://localhost:8081 in your browser.");

    HttpServer::new(move || App::new().configure(|cfg| routes(cfg, &keycloak, &session_key)))
        .listen(listener)?
        .run()
        .await
}
