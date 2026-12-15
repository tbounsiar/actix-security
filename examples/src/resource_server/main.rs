//! OAuth2 Resource Server Example
//!
//! An API that accepts access tokens issued by an OpenID Connect provider and
//! checks them against the provider's JWK Set. The defaults match the demo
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
use std::sync::OnceLock;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::resource_server::{
    BearerTokenAuthenticator, JwkSetConfig, JwkSetDecoder,
};
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{AuthenticatedUser, AuthorizationManager};
use actix_web::{get, web, App, HttpResponse, HttpServer, Responder};

const DEFAULT_ISSUER: &str = "http://localhost:8180/realms/actix-demo";
const DEFAULT_AUDIENCE: &str = "actix-api";

static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();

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
    let decoder = DECODER
        .get()
        .expect("decoder is set before the server starts");
    // Keycloak puts realm roles under `realm_access.roles`.
    BearerTokenAuthenticator::new(decoder.clone()).roles_claim("realm_access.roles")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .add_matcher("/api/admin.*", Access::new().roles(vec!["admin"]))
        .add_matcher("/api/.*", Access::new().authenticated())
}

fn decoder_from_env() -> JwkSetDecoder {
    let issuer = env::var("ISSUER").unwrap_or_else(|_| DEFAULT_ISSUER.to_string());
    let jwk_set_uri = env::var("JWK_SET_URI")
        .unwrap_or_else(|_| format!("{issuer}/protocol/openid-connect/certs"));
    let audience = env::var("AUDIENCE").unwrap_or_else(|_| DEFAULT_AUDIENCE.to_string());

    let mut config = JwkSetConfig::new(jwk_set_uri.clone())
        .issuer(issuer)
        .audience(audience);
    // The demo Keycloak runs on localhost without TLS. Any other provider
    // must be reached over HTTPS.
    let host = reqwest::Url::parse(&jwk_set_uri)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned));
    if matches!(host.as_deref(), Some("localhost" | "127.0.0.1")) {
        config = config.dangerous_allow_http();
    }
    JwkSetDecoder::new(config).expect("valid resource server configuration")
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let decoder = decoder_from_env();
    // Fetch the keys now so a wrong URI shows up at startup; requests would
    // fetch them anyway.
    if let Err(err) = decoder.refresh().await {
        eprintln!("Warning: JWK Set not loaded yet ({err}); requests will retry");
    }
    DECODER.set(decoder).expect("decoder set once");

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
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
