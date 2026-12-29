//! SAML 2.0 Authentication Example
//!
//! The Service Provider (SP) side of SAML 2.0 Single Sign-On, with
//! `SamlAuthenticator`.
//!
//! ## SAML Flow Overview
//!
//! 1. User clicks "Login with SAML"
//! 2. SP generates AuthnRequest and redirects to IdP (Identity Provider)
//! 3. User authenticates at IdP
//! 4. IdP sends SAML Response back to SP's ACS (Assertion Consumer Service) URL
//! 5. SP validates response, checks that it answers the request this browser
//!    started, and creates session
//!
//! ## Running the example
//!
//! It needs an IdP. `examples/keycloak/` starts a Keycloak with a ready SAML
//! client: the README gives the commands.
//!
//! `SAML_IDP_SSO_URL`, `SAML_IDP_ENTITY_ID` and `SAML_IDP_CERTIFICATE` are
//! required. The last one points at the IdP signing certificate (PEM, or the
//! bare base64 from the IdP metadata) used to verify the signature of every
//! assertion posted to `/saml/acs`.
//!
//! ```bash
//! export SAML_IDP_SSO_URL=https://idp.example.com/saml/sso
//! export SAML_IDP_ENTITY_ID=https://idp.example.com
//! export SAML_IDP_CERTIFICATE=/path/to/idp-cert.pem
//! # Optional, with their defaults
//! export SAML_ENTITY_ID=http://localhost:8080/saml/metadata
//! export SAML_ACS_URL=http://localhost:8080/saml/acs
//!
//! cargo run -p actix-security-examples --bin saml_auth
//! ```

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::{
    is_safe_redirect, AuthnContextClass, CsrfConfig, CsrfProtection, CsrfToken, NameIdFormat,
    OptionalUser, SamlAuthenticator, SamlConfig, SessionAuthenticator, SessionConfig,
    SessionFixationStrategy,
};
use actix_security_examples::page::{page, style};
use actix_session::{storage::CookieSessionStore, Session, SessionMiddleware};
use actix_web::cookie::{time::Duration, Cookie, Key, SameSite};
use actix_web::http::header::LOCATION;
use actix_web::{get, post, web, App, HttpRequest, HttpResponse, HttpServer};
use serde::Deserialize;
use std::env;
use std::net::TcpListener;
use std::sync::LazyLock;

/// Shared by the authenticator and the handlers.
///
/// `NewSession`: a login starts from an empty session, with a new CSRF token.
/// What someone planted in this browser before is worth nothing after.
static SESSION_CONFIG: LazyLock<SessionConfig> =
    LazyLock::new(|| SessionConfig::new().fixation_strategy(SessionFixationStrategy::NewSession));

/// Home page
#[get("/")]
async fn index(user: OptionalUser, csrf: web::ReqData<CsrfToken>) -> HttpResponse {
    let (heading, content) = match user.into_inner() {
        Some(user) => (
            "Home",
            format!(
                r#"<p>NameID: <code>{}</code></p>
    <p>Roles: {}</p>
    <form method="post" action="/saml/logout">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Logout</button>
    </form>"#,
                escape_html(user.get_username()),
                escape_html(&user.get_roles().join(", ")),
                csrf.value(),
            ),
        ),
        None => (
            "Sign in",
            format!(
                r#"<form method="post" action="/saml/login">
        <input type="hidden" name="_csrf" value="{}">
        <button type="submit">Login with SAML</button>
    </form>"#,
                csrf.value(),
            ),
        ),
    };

    page("SAML 2.0 Authentication Example", heading, &content)
}

/// SP Metadata endpoint
#[get("/saml/metadata")]
async fn metadata(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/xml")
        .body(saml.generate_metadata())
}

/// The cookie that carries the ID of the pending request to the ACS, where
/// `process_response_for` compares it with the response.
///
/// The IdP posts the response from its own site, and a browser attaches only
/// `SameSite=None` cookies to such a request, which it accepts only with
/// `Secure`. The `__Host-` prefix keeps another subdomain from planting an
/// ID of its own. Over plain HTTP, as with the local Keycloak on the same
/// site, neither is possible and a `Lax` cookie is enough.
fn request_cookie(request_id: String, config: &SamlConfig) -> Cookie<'static> {
    let secure = is_https(config);
    let (name, same_site) = if secure {
        ("__Host-saml-request", SameSite::None)
    } else {
        ("saml-request", SameSite::Lax)
    };
    Cookie::build(name, request_id)
        .path("/")
        .secure(secure)
        .http_only(true)
        .same_site(same_site)
        .max_age(Duration::minutes(10))
        .finish()
}

/// Initiate SAML SSO
#[post("/saml/login")]
async fn login(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    // The authenticator keeps the request as pending. Its ID goes into a
    // cookie so that the ACS accepts only the response to the request this
    // browser started.
    // The relay state is where to send the user afterwards; it must be a
    // relative path, never a value taken from the request.
    match saml.start_login(Some("/")) {
        Ok(started) => HttpResponse::SeeOther()
            .insert_header((LOCATION, started.redirect_url))
            .cookie(request_cookie(started.request_id, saml.config()))
            .finish(),
        Err(e) => {
            log::warn!("SAML login refused: {e}");
            HttpResponse::BadRequest().finish()
        }
    }
}

/// ACS form data. The posted `RelayState` is left out: the authenticator
/// returns the one it stored with the request.
#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
}

/// Assertion Consumer Service (receives SAML Response from IdP)
#[post("/saml/acs")]
async fn acs(
    req: HttpRequest,
    session: Session,
    saml: web::Data<SamlAuthenticator>,
    form: web::Form<AcsForm>,
) -> HttpResponse {
    // The ID of the request this browser started, if it started one.
    let mut cookie = request_cookie(String::new(), saml.config());
    let sent = req.cookie(cookie.name());
    let expected_request_id = sent.as_ref().map(|sent| sent.value());

    // Process and validate the SAML response. A response to another
    // request, even a pending one, is rejected: it was obtained by someone
    // else and posted from this browser.
    let result = match saml.process_response_for(&form.saml_response, expected_request_id) {
        Ok(result) => result,
        Err(e) => {
            // The error names the failed check: log it, never return it.
            // The cookie stays: a forged post must not cancel a login that
            // is still in progress.
            log::warn!("SAML validation error: {e}");
            return HttpResponse::Unauthorized().body("SAML authentication failed");
        }
    };

    if SessionAuthenticator::login(&session, &result.user, &SESSION_CONFIG).is_err() {
        return HttpResponse::InternalServerError().finish();
    }

    // Only follow the relay state we stored ourselves, and only when
    // it is a relative path (an absolute URL would be an open redirect).
    let target = result
        .relay_state
        .filter(|s| is_safe_redirect(s))
        .unwrap_or_else(|| "/".to_string());

    cookie.make_removal();
    HttpResponse::SeeOther()
        .insert_header((LOCATION, target))
        .cookie(cookie)
        .finish()
}

/// Ends the session of this application. The user stays signed in at the IdP:
/// `SamlAuthenticator::create_logout_request` is the start of a single logout.
#[post("/saml/logout")]
async fn logout(session: Session) -> HttpResponse {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    HttpResponse::SeeOther()
        .insert_header((LOCATION, "/"))
        .finish()
}

/// Names and roles come from the IdP: never write them raw in a page.
fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn is_https(config: &SamlConfig) -> bool {
    config.acs_url.starts_with("https://")
}

fn authenticator() -> SessionAuthenticator {
    SessionAuthenticator::new(SESSION_CONFIG.clone())
}

/// The routes with their middlewares.
pub fn routes(
    cfg: &mut web::ServiceConfig,
    saml: &web::Data<SamlAuthenticator>,
    session_key: &Key,
) {
    let session = SessionMiddleware::builder(CookieSessionStore::default(), session_key.clone())
        // Without `Secure` only for an ACS URL in http://, that is on a
        // development machine. In production the cookie must be `Secure`.
        .cookie_secure(is_https(saml.config()))
        .build();

    // Public: outside the scope below, and before it
    cfg.service(style);
    cfg.app_data(saml.clone()).service(
        web::scope("")
            // The last middleware registered runs first: the session has to
            // be loaded before the CSRF check and the authenticator read it.
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .method_security_only(),
            )
            // The IdP posts to the ACS and has no CSRF token: there, the
            // request ID of the cookie does that work.
            .wrap(CsrfProtection::new(
                CsrfConfig::new().ignore_path("/saml/acs"),
            ))
            .wrap(session)
            .service(index)
            .service(metadata)
            .service(login)
            .service(acs)
            .service(logout),
    );
}

/// `idp_certificate` is the content of the certificate, not its path.
pub fn saml_config(
    idp_entity_id: &str,
    idp_sso_url: &str,
    idp_certificate: &str,
    entity_id: &str,
    acs_url: &str,
) -> SamlConfig {
    SamlConfig::new()
        .entity_id(entity_id)
        .acs_url(acs_url)
        .idp_entity_id(idp_entity_id)
        .idp_sso_url(idp_sso_url)
        .idp_certificate(idp_certificate)
        .want_assertions_signed(true)
        // Matches the role list mapper of the Keycloak realm in examples/keycloak/.
        .role_attribute("Role")
        .name_id_format(NameIdFormat::EmailAddress)
        .authn_context_class(AuthnContextClass::PasswordProtectedTransport)
        // Keycloak reports this class by default. Leave it out to
        // enforce the one above with an IdP that reports it.
        .accept_authn_context_class(AuthnContextClass::Unspecified)
}

fn required(name: &str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!("{name} is not set. The README has the values for the demo Keycloak.")
        })
}

/// Builds the configuration from the environment.
///
/// Nothing about the IdP has a fallback: without its certificate no signature
/// can be verified, and the example refuses to start rather than accept
/// unsigned responses.
fn config_from_env() -> Result<SamlConfig, String> {
    let or_default =
        |name: &str, default: &str| env::var(name).unwrap_or_else(|_| default.to_string());
    let certificate_path = required("SAML_IDP_CERTIFICATE")?;
    let certificate = std::fs::read_to_string(&certificate_path)
        .map_err(|e| format!("cannot read SAML_IDP_CERTIFICATE {certificate_path}: {e}"))?;

    Ok(saml_config(
        &required("SAML_IDP_ENTITY_ID")?,
        &required("SAML_IDP_SSO_URL")?,
        &certificate,
        &or_default("SAML_ENTITY_ID", "http://localhost:8080/saml/metadata"),
        &or_default("SAML_ACS_URL", "http://localhost:8080/saml/acs"),
    ))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    // SamlError::Configuration names the offending option, e.g. an
    // unreadable or non-RSA certificate.
    let saml = config_from_env()
        .and_then(|config| SamlAuthenticator::new(config).map_err(|e| e.to_string()))
        .unwrap_or_else(|message| {
            eprintln!("error: {message}");
            std::process::exit(1);
        });
    // Built once: the workers share the pending requests.
    let saml = web::Data::new(saml);

    // Demo only: a key generated at startup ends every session at each
    // restart. In production, load it from your secret store.
    let session_key = Key::generate();

    let listener = TcpListener::bind("127.0.0.1:8080")?;

    println!("=== SAML 2.0 Authentication Example ===");
    println!("Entity ID (SP): {}", saml.config().entity_id);
    println!("IdP SSO URL: {}", saml.config().idp_sso_url);
    println!("ACS URL: {}", saml.config().acs_url);
    println!("Open http://localhost:8080 in your browser. Use the host of the ACS URL: the");
    println!("cookie that ties a response to the browser that asked for it is set for that host.");

    HttpServer::new(move || App::new().configure(|cfg| routes(cfg, &saml, &session_key)))
        .listen(listener)?
        .run()
        .await
}
