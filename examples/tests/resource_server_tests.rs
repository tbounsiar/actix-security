//! Integration tests for the resource_server example.
//!
//! A local HTTP server plays the provider: it publishes the JWK Set of a key
//! generated for the test run, and the tests sign tokens with that key.

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::resource_server::{
    BearerTokenAuthenticator, JwkSetConfig, JwkSetDecoder,
};
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{AuthenticatedUser, AuthorizationManager};
use actix_security_examples::server::{assert_forbidden, assert_ok, assert_unauthorized};
use actix_web::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use actix_web::{get, test, web, App, HttpResponse, HttpServer, Responder};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};

const ISSUER: &str = "https://idp.example.com/realms/demo";
const AUDIENCE: &str = "actix-api";

static PROVIDER_KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
static OTHER_KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();

fn provider_key() -> &'static RsaPrivateKey {
    PROVIDER_KEY.get_or_init(|| RsaPrivateKey::new(&mut rand_core(), 2048).unwrap())
}

fn other_key() -> &'static RsaPrivateKey {
    OTHER_KEY.get_or_init(|| RsaPrivateKey::new(&mut rand_core(), 2048).unwrap())
}

fn rand_core() -> rsa::rand_core::OsRng {
    rsa::rand_core::OsRng
}

#[get("/api/me")]
async fn me(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[get("/api/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Admin: {}", user.get_username()))
}

/// Serves the provider's JWK Set on a random local port, once per test
/// binary, and returns its URI.
fn spawn_provider() -> String {
    let key = provider_key();
    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "demo",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
        }]
    })
    .to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        actix_web::rt::System::new().block_on(async move {
            let server = HttpServer::new(move || {
                let jwks = jwks.clone();
                App::new().route(
                    "/certs",
                    web::get().to(move || {
                        let jwks = jwks.clone();
                        async move {
                            HttpResponse::Ok()
                                .content_type("application/json")
                                .body(jwks)
                        }
                    }),
                )
            })
            .workers(1)
            .bind(("127.0.0.1", 0))
            .unwrap();
            tx.send(server.addrs()[0]).unwrap();
            server.run().await.unwrap();
        });
    });
    format!("http://{}/certs", rx.recv().unwrap())
}

fn authenticator() -> BearerTokenAuthenticator {
    let decoder = DECODER.get_or_init(|| {
        JwkSetDecoder::new(
            JwkSetConfig::new(spawn_provider())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .dangerous_allow_http(),
        )
        .unwrap()
    });
    BearerTokenAuthenticator::new(decoder.clone()).roles_claim("realm_access.roles")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .add_matcher("/api/admin.*", Access::new().roles(vec!["admin"]))
        .add_matcher("/api/.*", Access::new().authenticated())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims(sub: &str, roles: &[&str]) -> Value {
    json!({
        "sub": sub,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": now() + 300,
        "realm_access": { "roles": roles },
    })
}

fn token(key: &RsaPrivateKey, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("demo".into());
    let pem = key.to_pkcs1_pem(LineEnding::LF).unwrap();
    encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

macro_rules! app {
    () => {
        test::init_service(
            App::new()
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(authenticator)
                        .config_authorizer(authorizer),
                )
                .service(me)
                .service(admin),
        )
        .await
    };
}

fn get(path: &str, bearer: Option<&str>) -> actix_http::Request {
    let mut req = test::TestRequest::get().uri(path);
    if let Some(token) = bearer {
        req = req.insert_header((AUTHORIZATION, format!("Bearer {token}")));
    }
    req.to_request()
}

#[actix_web::test]
async fn valid_token_reaches_the_handler() {
    let app = app!();
    let bearer = token(provider_key(), &claims("bob", &["user"]));
    let res = test::call_service(&app, get("/api/me", Some(&bearer))).await;
    assert_ok(&res);
    assert_eq!(test::read_body(res).await, "bob");
}

#[actix_web::test]
async fn admin_role_from_realm_access_grants_access() {
    let app = app!();
    let bearer = token(provider_key(), &claims("alice", &["user", "admin"]));
    let res = test::call_service(&app, get("/api/admin", Some(&bearer))).await;
    assert_ok(&res);
}

#[actix_web::test]
async fn missing_role_is_forbidden() {
    let app = app!();
    let bearer = token(provider_key(), &claims("bob", &["user"]));
    let res = test::call_service(&app, get("/api/admin", Some(&bearer))).await;
    assert_forbidden(&res);
}

#[actix_web::test]
async fn no_token_gets_a_bearer_challenge() {
    let app = app!();
    let res = test::call_service(&app, get("/api/me", None)).await;
    assert_unauthorized(&res);
    assert_eq!(res.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");
}

#[actix_web::test]
async fn forged_expired_or_foreign_tokens_are_unauthorized() {
    let app = app!();
    let mut expired = claims("bob", &["user"]);
    expired["exp"] = json!(now() - 3600);
    let mut other_audience = claims("bob", &["user"]);
    other_audience["aud"] = json!("another-api");
    let mut other_issuer = claims("bob", &["user"]);
    other_issuer["iss"] = json!("https://evil.example.com");

    for bearer in [
        token(other_key(), &claims("bob", &["admin"])),
        token(provider_key(), &expired),
        token(provider_key(), &other_audience),
        token(provider_key(), &other_issuer),
    ] {
        let res = test::call_service(&app, get("/api/me", Some(&bearer))).await;
        assert_unauthorized(&res);
    }
}
