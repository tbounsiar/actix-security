//! Integration tests for the oauth2_google and oidc_keycloak examples.
//!
//! They run the routes of the examples themselves. A local HTTP server plays
//! the provider: discovery, JWK Set and token endpoint. A test plays the page
//! where the user signs in: it reads the authorization URL and registers what
//! the token endpoint gives for a code.

mod common;

#[allow(dead_code)]
#[path = "../src/oauth2_google/main.rs"]
mod google;
#[allow(dead_code)]
#[path = "../src/oidc_keycloak/main.rs"]
mod keycloak;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use actix_security::http::security::OAuth2Client;
use actix_web::cookie::Key;
use actix_web::http::StatusCode;
use actix_web::{test, web, App, HttpResponse, HttpServer};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use common::{csrf_token, refusal_to_start, Browser};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use rsa::sha2::{Digest, Sha256};
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey;
use serde_json::{json, Value};

const CLIENT_ID: &str = "actix-app";
const CLIENT_SECRET: &str = "test-secret";
const REDIRECT_URI: &str = "http://localhost:8080/auth/callback";
const SUBJECT: &str = "8d1e9f3c";

// =============================================================================
// Provider
// =============================================================================

/// What the token endpoint gives for a code.
struct Grant {
    code_challenge: String,
    id_token: String,
    access_token: String,
}

static GRANTS: Mutex<Option<HashMap<String, Grant>>> = Mutex::new(None);

fn provider_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
}

fn foreign_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
}

fn sign(key: &PrivateKey, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("demo".to_string());
    let pem = key.to_pkcs1_pem(LineEnding::LF).unwrap();
    let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    encode(&header, claims, &key).unwrap()
}

/// Issuer of the provider, started once per test binary.
fn issuer() -> &'static str {
    static ISSUER: OnceLock<String> = OnceLock::new();
    ISSUER.get_or_init(|| {
        // Generated here: it takes seconds in a debug build, and the client
        // gives the provider ten to answer.
        provider_key();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            actix_web::rt::System::new().block_on(async move {
                let server = HttpServer::new(|| {
                    App::new()
                        .route(
                            "/realms/demo/.well-known/openid-configuration",
                            web::get().to(discovery),
                        )
                        .service(
                            web::scope("/realms/demo/protocol/openid-connect")
                                .route("/certs", web::get().to(certs))
                                .route("/token", web::post().to(token)),
                        )
                })
                .workers(1)
                .bind(("127.0.0.1", 0))
                .unwrap();
                tx.send(server.addrs()[0]).unwrap();
                server.run().await.unwrap();
            });
        });
        format!("http://{}/realms/demo", rx.recv().unwrap())
    })
}

async fn discovery() -> HttpResponse {
    let issuer = issuer();
    let endpoints = format!("{issuer}/protocol/openid-connect");
    HttpResponse::Ok().json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{endpoints}/auth"),
        "token_endpoint": format!("{endpoints}/token"),
        "jwks_uri": format!("{endpoints}/certs"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
}

async fn certs() -> HttpResponse {
    let key = provider_key();
    HttpResponse::Ok().json(json!({
        "keys": [{
            "kty": "RSA",
            "kid": "demo",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(key.n_bytes()),
            "e": URL_SAFE_NO_PAD.encode(key.e_bytes()),
        }]
    }))
}

/// A code serves once, and only with the verifier of its challenge.
async fn token(form: web::Form<HashMap<String, String>>) -> HttpResponse {
    let grant = form
        .get("code")
        .and_then(|code| GRANTS.lock().unwrap().as_mut()?.remove(code));
    let challenge = form
        .get("code_verifier")
        .map(|verifier| URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)));
    match grant {
        Some(grant) if challenge.as_deref() == Some(&grant.code_challenge) => HttpResponse::Ok()
            .json(json!({
                "access_token": grant.access_token,
                "id_token": grant.id_token,
                "token_type": "Bearer",
                "expires_in": 60,
            })),
        _ => HttpResponse::BadRequest().json(json!({ "error": "invalid_grant" })),
    }
}

/// A user signing in at the provider.
struct SignIn {
    nonce: Option<&'static str>,
    access_key: &'static PrivateKey,
    access_claims: Value,
}

impl SignIn {
    fn new(roles: &[&str]) -> Self {
        Self {
            nonce: None,
            access_key: provider_key(),
            access_claims: json!({
                "azp": CLIENT_ID,
                "realm_access": { "roles": roles },
            }),
        }
    }

    /// Reads the authorization URL and returns the callback the browser is
    /// sent to.
    fn at(self, authorization_url: &str) -> String {
        let query = query(authorization_url);
        assert_eq!(query["code_challenge_method"], "S256");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let id_claims = json!({
            "iss": issuer(),
            "aud": CLIENT_ID,
            "sub": SUBJECT,
            "iat": now,
            "exp": now + 60,
            "nonce": self.nonce.unwrap_or(&query["nonce"]),
            "email": "alice@example.org",
            "email_verified": true,
            "preferred_username": "admin",
        });
        let mut access_claims = json!({
            "iss": issuer(),
            "sub": SUBJECT,
            "iat": now,
            "exp": now + 60,
        });
        for (name, value) in self.access_claims.as_object().unwrap() {
            access_claims[name] = value.clone();
        }

        // The state is random: a code made from it is unique.
        let code = format!("code-{}", query["state"]);
        GRANTS.lock().unwrap().get_or_insert_default().insert(
            code.clone(),
            Grant {
                code_challenge: query["code_challenge"].clone(),
                id_token: sign(provider_key(), &id_claims),
                access_token: sign(self.access_key, &access_claims),
            },
        );
        format!("/auth/callback?code={code}&state={}", query["state"])
    }
}

fn query(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

// =============================================================================
// Examples
// =============================================================================

macro_rules! google_app {
    () => {{
        let config = google::google_config(CLIENT_ID, CLIENT_SECRET, REDIRECT_URI)
            .issuer_uri(issuer())
            .dangerous_allow_http();
        let client = OAuth2Client::new(config).await.unwrap();
        let key = Key::generate();
        test::init_service(App::new().configure(|cfg| google::routes(cfg, &client, &key))).await
    }};
}

macro_rules! keycloak_app {
    () => {{
        let keycloak = keycloak::Keycloak::connect(&keycloak::Settings {
            issuer: issuer().to_string(),
            client_id: CLIENT_ID.to_string(),
            client_secret: CLIENT_SECRET.to_string(),
            redirect_uri: REDIRECT_URI.to_string(),
        })
        .await
        .unwrap();
        let key = Key::generate();
        test::init_service(App::new().configure(|cfg| keycloak::routes(cfg, &keycloak, &key))).await
    }};
}

macro_rules! assert_anonymous {
    ($browser:expr) => {{
        let home = $browser.get("/").await.body;
        assert!(home.contains(r#"action="/auth/login""#), "{home}");
        assert!(home.contains(r#"href="/style.css""#), "{home}");
        assert_eq!($browser.get("/style.css").await.status, StatusCode::OK);
        assert!(!home.contains(SUBJECT), "{home}");
    }};
}

/// The checks both examples have to pass.
macro_rules! login_tests {
    ($module:ident, $app:ident, $principal:expr) => {
        mod $module {
            use super::*;

            #[actix_web::test]
            async fn login_signs_the_user_in() {
                let app = $app!();
                let mut browser = Browser::new(&app);
                let before = csrf_token(&browser.get("/").await.body);

                let started = browser.submit("/auth/login").await;
                assert_eq!(started.status, StatusCode::SEE_OTHER);
                let done = browser.get(&SignIn::new(&[]).at(&started.location)).await;
                assert_eq!(done.status, StatusCode::SEE_OTHER, "{done:?}");
                assert_eq!(done.location, "/");

                let home = browser.get("/").await.body;
                assert!(
                    home.contains(&format!("<code>{}</code>", $principal)),
                    "{home}"
                );
                assert!(home.contains("alice@example.org"), "{home}");
                assert_ne!(csrf_token(&home), before);
            }

            #[actix_web::test]
            async fn login_and_logout_need_the_csrf_token() {
                let app = $app!();
                let mut browser = Browser::new(&app);
                browser.get("/").await;
                for path in ["/auth/login", "/logout"] {
                    assert_eq!(browser.post(path, &[]).await.status, StatusCode::FORBIDDEN);
                    assert_eq!(
                        browser.get(path).await.status,
                        StatusCode::METHOD_NOT_ALLOWED
                    );
                }

                let started = browser.submit("/auth/login").await;
                browser.get(&SignIn::new(&[]).at(&started.location)).await;
                browser.post("/logout", &[]).await;
                assert!(browser.get("/").await.body.contains(SUBJECT));

                let left = browser.submit("/logout").await;
                assert_eq!(left.status, StatusCode::SEE_OTHER);
                assert_anonymous!(browser);
            }

            #[actix_web::test]
            async fn callback_without_a_login_in_progress_is_refused() {
                let app = $app!();
                let mut attacker = Browser::new(&app);
                let started = attacker.submit("/auth/login").await;
                let callback = SignIn::new(&[]).at(&started.location);

                // The attacker's callback, opened in another browser.
                let mut victim = Browser::new(&app);
                let refused = victim.get(&callback).await;
                assert_eq!(refused.status, StatusCode::BAD_REQUEST);
                assert_anonymous!(victim);

                // Even when that browser has a login of its own in progress.
                victim.submit("/auth/login").await;
                let refused = victim.get(&callback).await;
                assert_eq!(refused.status, StatusCode::BAD_REQUEST);
                assert_anonymous!(victim);
            }

            #[actix_web::test]
            async fn callback_with_a_wrong_state_ends_the_login() {
                let app = $app!();
                for tampered in ["", "&state=", "&state=wrong"] {
                    let mut browser = Browser::new(&app);
                    let started = browser.submit("/auth/login").await;
                    let callback = SignIn::new(&[]).at(&started.location);
                    let (without_state, _) = callback.split_once("&state=").unwrap();

                    let refused = browser.get(&format!("{without_state}{tampered}")).await;
                    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
                    // The pending login served once: the right state is late.
                    let refused = browser.get(&callback).await;
                    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
                    assert_anonymous!(browser);
                }
            }

            #[actix_web::test]
            async fn callback_without_a_code_is_refused() {
                let app = $app!();
                let mut browser = Browser::new(&app);
                let started = browser.submit("/auth/login").await;
                let state = &query(&started.location)["state"];

                let refused = browser
                    .get(&format!("/auth/callback?error=access_denied&state={state}"))
                    .await;
                assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
                assert_anonymous!(browser);
            }

            #[actix_web::test]
            async fn id_token_of_another_login_is_refused() {
                let app = $app!();
                let mut browser = Browser::new(&app);
                let started = browser.submit("/auth/login").await;
                let sign_in = SignIn {
                    nonce: Some("another-nonce"),
                    ..SignIn::new(&[])
                };

                let refused = browser.get(&sign_in.at(&started.location)).await;
                assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
                assert_anonymous!(browser);
            }
        }
    };
}

login_tests!(oauth2_google, google_app, format!("google|{SUBJECT}"));
login_tests!(oidc_keycloak, keycloak_app, format!("keycloak|{SUBJECT}"));

#[actix_web::test]
async fn keycloak_realm_roles_open_the_admin_page() {
    let app = keycloak_app!();
    assert_eq!(
        Browser::new(&app).get("/admin").await.status,
        StatusCode::UNAUTHORIZED
    );
    for (roles, expected) in [
        (&["user", "admin"][..], StatusCode::OK),
        (&["user"][..], StatusCode::FORBIDDEN),
        (&[][..], StatusCode::FORBIDDEN),
    ] {
        let mut browser = Browser::new(&app);
        let started = browser.submit("/auth/login").await;
        browser.get(&SignIn::new(roles).at(&started.location)).await;
        assert_eq!(browser.get("/admin").await.status, expected, "{roles:?}");
    }
}

#[actix_web::test]
async fn keycloak_refuses_an_access_token_it_cannot_trust() {
    let app = keycloak_app!();
    let with = |name: &str, value: Value| {
        let mut sign_in = SignIn::new(&["admin"]);
        sign_in.access_claims[name] = value;
        sign_in
    };
    for (reason, sign_in) in [
        (
            "signed by another key",
            SignIn {
                access_key: foreign_key(),
                ..SignIn::new(&["admin"])
            },
        ),
        ("other client", with("azp", json!("other-app"))),
        ("other user", with("sub", json!("someone-else"))),
        (
            "other issuer",
            with("iss", json!("https://idp.example.com")),
        ),
        ("expired", with("exp", json!(1))),
    ] {
        let mut browser = Browser::new(&app);
        let started = browser.submit("/auth/login").await;
        let refused = browser.get(&sign_in.at(&started.location)).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{reason}");
        assert_anonymous!(browser);
    }
}

#[actix_web::test]
async fn examples_do_not_start_without_their_credentials() {
    let google = env!("CARGO_BIN_EXE_oauth2_google");
    let message = refusal_to_start(google, &["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"], &[]);
    assert!(message.contains("GOOGLE_CLIENT_ID is not set"), "{message}");
    for secret in [None, Some(("GOOGLE_CLIENT_SECRET", ""))] {
        let mut set = vec![("GOOGLE_CLIENT_ID", CLIENT_ID)];
        set.extend(secret);
        let message = refusal_to_start(google, &["GOOGLE_CLIENT_SECRET"], &set);
        assert!(
            message.contains("GOOGLE_CLIENT_SECRET is not set"),
            "{message}"
        );
    }

    let keycloak = env!("CARGO_BIN_EXE_oidc_keycloak");
    let message = refusal_to_start(keycloak, &["KEYCLOAK_CLIENT_SECRET"], &[]);
    assert!(
        message.contains("KEYCLOAK_CLIENT_SECRET is not set"),
        "{message}"
    );
}
