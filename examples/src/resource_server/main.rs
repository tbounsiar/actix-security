//! OAuth2 Resource Server Example
//!
//! An API that accepts access tokens issued by an OpenID Connect provider. By
//! default it checks their signature against the provider's JWK Set; with
//! `INTROSPECTION_CLIENT_SECRET` set, it asks the provider's introspection
//! endpoint about each token instead (RFC 7662). The defaults match the demo
//! Keycloak realm in `examples/keycloak/`.
//!
//! ## Running the example
//!
//! ```bash
//! docker compose -f examples/keycloak/compose.yaml up -d --wait
//! cargo run -p actix-security-examples --bin resource_server
//! ```
//!
//! Override the provider with `JWK_SET_URI`, `ISSUER` and `AUDIENCE`.
//!
//! Introspection with the demo realm's confidential client:
//!
//! ```bash
//! INTROSPECTION_CLIENT_SECRET=actix-app-local cargo run -p actix-security-examples --bin resource_server
//! ```
//!
//! ## Testing with curl
//!
//! ```bash
//! TOKEN=$(curl -s -d grant_type=password -d client_id=actix-cli \
//!   -d username=bob -d password=password \
//!   http://localhost:8180/realms/actix-demo/protocol/openid-connect/token | jq -r .access_token)
//!
//! curl http://127.0.0.1:8080/health                                      # 200
//! curl http://127.0.0.1:8080/api/me                                      # 401
//! curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/me    # 200
//! curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/admin # 403 for bob
//! ```

use std::env;
use std::net::TcpListener;
use std::sync::OnceLock;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::resource_server::{
    BearerTokenAuthenticator, IntrospectionConfig, JwkSetConfig, JwkSetDecoder,
    OpaqueTokenIntrospector,
};
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{AuthenticatedUser, AuthorizationManager};
use actix_web::{get, web, App, HttpResponse, HttpServer, Responder};

const DEFAULT_ISSUER: &str = "http://localhost:8180/realms/actix-demo";
const DEFAULT_AUDIENCE: &str = "actix-api";
const DEFAULT_INTROSPECTION_CLIENT_ID: &str = "actix-app";

static AUTHENTICATOR: OnceLock<BearerTokenAuthenticator> = OnceLock::new();

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({ "status": "healthy" }))
}

#[get("/api/me")]
async fn me(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "subject": user.get_username(),
        "roles": user.get_roles(),
        "authorities": user.get_authorities(),
    }))
}

#[get("/api/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Admin area",
        "subject": user.get_username(),
    }))
}

fn authenticator() -> BearerTokenAuthenticator {
    AUTHENTICATOR
        .get()
        .expect("authenticator is set before the server starts")
        .clone()
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .add_matcher("/api/admin.*", Access::new().roles(vec!["admin"]))
        .add_matcher("/api/.*", Access::new().authenticated())
}

/// The demo Keycloak runs on localhost without TLS. Any other provider must
/// be reached over HTTPS.
fn is_local(uri: &str) -> bool {
    let host = reqwest::Url::parse(uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));
    matches!(host.as_deref(), Some("localhost" | "127.0.0.1"))
}

async fn jwt_authenticator(issuer: String, audience: String) -> BearerTokenAuthenticator {
    let jwk_set_uri = env::var("JWK_SET_URI")
        .unwrap_or_else(|_| format!("{issuer}/protocol/openid-connect/certs"));
    let mut config = JwkSetConfig::new(jwk_set_uri.clone())
        .issuer(issuer)
        .audience(audience);
    if is_local(&jwk_set_uri) {
        config = config.dangerous_allow_http();
    }
    let decoder = JwkSetDecoder::new(config).expect("valid resource server configuration");
    // Fetch the keys now so a wrong URI shows up at startup; requests would
    // fetch them anyway.
    if let Err(err) = decoder.refresh().await {
        eprintln!("Warning: JWK Set not loaded yet ({err}); requests will retry");
    }
    println!("Validating JWTs against {jwk_set_uri}");
    BearerTokenAuthenticator::new(decoder)
}

fn opaque_authenticator(
    issuer: String,
    audience: String,
    client_secret: String,
) -> BearerTokenAuthenticator {
    let uri = env::var("INTROSPECTION_URI")
        .unwrap_or_else(|_| format!("{issuer}/protocol/openid-connect/token/introspect"));
    let client_id = env::var("INTROSPECTION_CLIENT_ID")
        .unwrap_or_else(|_| DEFAULT_INTROSPECTION_CLIENT_ID.to_string());
    let mut config = IntrospectionConfig::new(uri.clone(), client_id, client_secret)
        .issuer(issuer)
        .audience(audience);
    if is_local(&uri) {
        config = config.dangerous_allow_http();
    }
    let introspector =
        OpaqueTokenIntrospector::new(config).expect("valid introspection configuration");
    println!("Introspecting tokens at {uri}");
    BearerTokenAuthenticator::opaque(introspector)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let issuer = env::var("ISSUER").unwrap_or_else(|_| DEFAULT_ISSUER.to_string());
    let audience = env::var("AUDIENCE").unwrap_or_else(|_| DEFAULT_AUDIENCE.to_string());
    let bearer = match env::var("INTROSPECTION_CLIENT_SECRET") {
        Ok(secret) => opaque_authenticator(issuer, audience, secret),
        Err(_) => jwt_authenticator(issuer, audience).await,
    };
    // Keycloak puts realm roles under `realm_access.roles`, in tokens and in
    // introspection responses alike.
    AUTHENTICATOR
        .set(bearer.roles_claim("realm_access.roles"))
        .expect("authenticator set once");

    let listener = TcpListener::bind("127.0.0.1:8080")?;

    println!("Resource server on http://127.0.0.1:8080");
    println!("  GET /health     - public");
    println!("  GET /api/me     - any valid token");
    println!("  GET /api/admin  - realm role `admin`");

    HttpServer::new(|| {
        App::new().service(health).service(
            web::scope("")
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(authenticator)
                        .config_authorizer(authorizer),
                )
                .service(me)
                .service(admin),
        )
    })
    .listen(listener)?
    .run()
    .await
}
