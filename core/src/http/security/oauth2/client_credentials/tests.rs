use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};
use base64::prelude::*;
use futures_util::future::join_all;
use serde_json::json;

use super::*;

const CLIENT_ID: &str = "svc:orders";
const CLIENT_SECRET: &str = "s3cr3t+/=";

fn expected_basic() -> String {
    // RFC 6749 2.3.1: id and secret are form-URL-encoded before Basic.
    let encoded = format!("svc%3Aorders:{}", "s3cr3t%2B%2F%3D");
    format!("Basic {}", BASE64_STANDARD.encode(encoded))
}

type Hits = Arc<AtomicUsize>;

/// Token endpoint on a random local port. `/token/{mode}` checks the client
/// credentials and the grant, counts the requests that reach it and answers
/// according to `mode`.
fn spawn_token_endpoint(hits: Hits) -> String {
    async fn token(
        req: HttpRequest,
        mode: web::Path<String>,
        form: web::Form<HashMap<String, String>>,
        hits: web::Data<Hits>,
    ) -> HttpResponse {
        let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
        let user_agent = req.headers().get("user-agent");
        if user_agent.is_none_or(|v| v != concat!("actix-security/", env!("CARGO_PKG_VERSION"))) {
            return HttpResponse::Forbidden().finish();
        }
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok());
        let mode = mode.into_inner();

        let authenticated = if mode == "post" {
            auth.is_none()
                && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
                && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
        } else {
            auth == Some(expected_basic().as_str())
                && !form.contains_key("client_secret")
                && !form.contains_key("client_id")
        };
        if !authenticated || mode == "error" {
            return HttpResponse::Unauthorized().json(json!({
                "error": "invalid_client",
                "error_description": "bad secret leaked-description"
            }));
        }
        if form.get("grant_type").map(String::as_str) != Some("client_credentials") {
            return HttpResponse::BadRequest().json(json!({"error": "unsupported_grant_type"}));
        }

        let mut body = json!({
            "access_token": format!("tok-{n}"),
            "token_type": "Bearer",
            "expires_in": 3600,
        });
        match mode.as_str() {
            "basic" | "post" => {
                if form.get("scope").map(String::as_str) != Some("read write") {
                    return HttpResponse::BadRequest().json(json!({"error": "invalid_scope"}));
                }
            }
            "granted-scope" => body["scope"] = json!("read"),
            "short" => body["expires_in"] = json!(30),
            "no-expiry" => {
                body.as_object_mut().unwrap().remove("expires_in");
            }
            "huge-expiry" => body["expires_in"] = json!(u64::MAX),
            "mac" => body["token_type"] = json!("mac"),
            "empty" => body["access_token"] = json!(""),
            "slow" => actix_web::rt::time::sleep(Duration::from_millis(200)).await,
            "slow-fail" => {
                actix_web::rt::time::sleep(Duration::from_millis(200)).await;
                return HttpResponse::InternalServerError().finish();
            }
            "flaky" if n == 1 => return HttpResponse::ServiceUnavailable().finish(),
            "extension-error" => {
                return HttpResponse::BadRequest().json(json!({"error": "tok-leak-in-code"}))
            }
            "garbage" => {
                return HttpResponse::Ok()
                    .content_type("application/json")
                    .body("{\"access_token\": \"tok-partial")
            }
            "big" => {
                body["padding"] = json!("x".repeat(8192));
            }
            "redirect" => {
                return HttpResponse::TemporaryRedirect()
                    .insert_header(("Location", "/token/basic"))
                    .finish()
            }
            _ => {}
        }
        HttpResponse::Ok().json(body)
    }

    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(hits.clone()))
            .route("/token/{mode}", web::post().to(token))
    })
    .workers(1)
    .bind(("127.0.0.1", 0))
    .unwrap();
    let addr = server.addrs()[0];
    actix_web::rt::spawn(server.run());
    format!("http://{addr}")
}

fn config(base: &str, mode: &str) -> ClientCredentialsConfig {
    ClientCredentialsConfig::new(format!("{base}/token/{mode}"), CLIENT_ID, CLIENT_SECRET)
        .scopes(["read", "write"])
        .max_response_bytes(4096)
        .dangerous_allow_http()
}

fn manager(base: &str, mode: &str) -> ClientCredentialsManager {
    ClientCredentialsManager::new(config(base, mode)).unwrap()
}

fn setup(mode: &str) -> (ClientCredentialsManager, Hits) {
    let hits = Hits::default();
    let base = spawn_token_endpoint(hits.clone());
    (manager(&base, mode), hits)
}

fn assert_no_secret(error: &OAuth2Error) {
    let shown = format!("{error} {error:?}");
    for secret in [CLIENT_SECRET, "tok-", "leaked-description"] {
        assert!(!shown.contains(secret), "{shown} contains {secret}");
    }
}

#[actix_web::test]
async fn fetches_with_client_secret_basic_and_caches() {
    let (manager, hits) = setup("basic");
    let token = manager.access_token().await.unwrap();
    assert_eq!(token.secret(), "tok-1");
    assert_eq!(token.scopes(), ["read", "write"]);
    assert!(token.expires_at().is_some());

    let again = manager.access_token().await.unwrap();
    assert_eq!(again.secret(), "tok-1");
    // A clone shares the cache.
    assert_eq!(
        manager.clone().access_token().await.unwrap().secret(),
        "tok-1"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn fetches_with_client_secret_post() {
    let hits = Hits::default();
    let base = spawn_token_endpoint(hits.clone());
    let manager = ClientCredentialsManager::new(
        config(&base, "post").authentication_method(ClientAuthenticationMethod::ClientSecretPost),
    )
    .unwrap();
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-1");

    // The basic-auth endpoint refuses credentials sent in the body.
    let basic_only = ClientCredentialsManager::new(
        config(&base, "basic").authentication_method(ClientAuthenticationMethod::ClientSecretPost),
    )
    .unwrap();
    let error = basic_only.access_token().await.unwrap_err();
    assert_eq!(
        error,
        OAuth2Error::TokenExchange("token endpoint returned invalid_client".into())
    );
}

#[actix_web::test]
async fn wrong_secret_is_an_error_without_the_description() {
    let hits = Hits::default();
    let base = spawn_token_endpoint(hits.clone());
    let manager = ClientCredentialsManager::new(
        ClientCredentialsConfig::new(format!("{base}/token/basic"), CLIENT_ID, "wrong")
            .dangerous_allow_http(),
    )
    .unwrap();
    let error = manager.access_token().await.unwrap_err();
    assert_eq!(
        error,
        OAuth2Error::TokenExchange("token endpoint returned invalid_client".into())
    );
    assert_no_secret(&error);
}

#[actix_web::test]
async fn keeps_the_granted_scopes_of_the_response() {
    let (manager, _) = setup("granted-scope");
    assert_eq!(manager.access_token().await.unwrap().scopes(), ["read"]);
}

#[actix_web::test]
async fn replaces_a_token_expiring_within_the_clock_skew() {
    // expires_in 30 s with the default 60 s skew: never reused.
    let (manager, hits) = setup("short");
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-1");
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn smaller_clock_skew_keeps_a_short_token() {
    let hits = Hits::default();
    let base = spawn_token_endpoint(hits.clone());
    let manager =
        ClientCredentialsManager::new(config(&base, "short").clock_skew(Duration::from_secs(5)))
            .unwrap();
    manager.access_token().await.unwrap();
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn token_without_expiry_is_not_cached() {
    let (manager, hits) = setup("no-expiry");
    let token = manager.access_token().await.unwrap();
    assert_eq!(token.expires_at(), None);
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn overflowing_expiry_is_not_cached() {
    let (manager, hits) = setup("huge-expiry");
    manager.access_token().await.unwrap();
    manager.access_token().await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn invalidate_forces_a_new_token() {
    let (manager, hits) = setup("basic");
    let rejected = manager.access_token().await.unwrap();
    manager.invalidate(&rejected).await;
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn invalidating_a_replaced_token_keeps_the_new_one() {
    let (manager, hits) = setup("basic");
    let rejected = manager.access_token().await.unwrap();
    // Several requests failed with the same revoked token.
    manager.invalidate(&rejected).await;
    let fresh = manager.access_token().await.unwrap();
    manager.invalidate(&rejected).await;
    manager.invalidate(&rejected).await;
    assert_eq!(
        manager.access_token().await.unwrap().secret(),
        fresh.secret()
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn a_waiter_fetches_when_the_request_in_flight_is_cancelled() {
    let (manager, hits) = setup("slow");
    let cancelled = manager.access_token();
    let waiter = manager.access_token();
    let cancel_soon = async {
        // Dropping the first fetch mid-request releases the lock without
        // recording an attempt; the waiter must send its own request.
        let received = async {
            while hits.load(Ordering::SeqCst) == 0 {
                actix_web::rt::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let fetch = std::pin::pin!(cancelled);
        futures_util::future::select(fetch, std::pin::pin!(received)).await;
    };
    let (_, token) = futures_util::join!(cancel_soon, waiter);
    assert_eq!(token.unwrap().secret(), "tok-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn concurrent_callers_share_one_request() {
    let (manager, hits) = setup("slow");
    let tokens = join_all((0..16).map(|_| manager.access_token())).await;
    for token in tokens {
        assert_eq!(token.unwrap().secret(), "tok-1");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn concurrent_callers_share_one_request_without_expiry() {
    let (manager, hits) = setup("no-expiry");
    let tokens = join_all((0..8).map(|_| manager.access_token())).await;
    assert!(tokens.into_iter().all(|t| t.unwrap().secret() == "tok-1"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn concurrent_callers_share_a_failure_and_the_next_call_retries() {
    let (manager, hits) = setup("slow-fail");
    let results = join_all((0..8).map(|_| manager.access_token())).await;
    let first = results[0].clone().unwrap_err();
    assert!(matches!(first, OAuth2Error::TokenExchange(_)));
    for result in results {
        assert_eq!(result.unwrap_err(), first);
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    assert!(manager.access_token().await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn failure_is_not_cached() {
    let (manager, hits) = setup("flaky");
    assert!(manager.access_token().await.is_err());
    assert_eq!(manager.access_token().await.unwrap().secret(), "tok-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[actix_web::test]
async fn rejects_tokens_that_are_not_bearer() {
    let (manager, _) = setup("mac");
    assert_eq!(
        manager.access_token().await.unwrap_err(),
        OAuth2Error::TokenExchange("unsupported token type".into())
    );
}

#[actix_web::test]
async fn rejects_an_empty_token() {
    let (manager, _) = setup("empty");
    assert_eq!(
        manager.access_token().await.unwrap_err(),
        OAuth2Error::TokenExchange("invalid token response".into())
    );
}

#[actix_web::test]
async fn extension_error_code_is_not_echoed() {
    let (manager, _) = setup("extension-error");
    let error = manager.access_token().await.unwrap_err();
    assert_eq!(
        error,
        OAuth2Error::TokenExchange("token endpoint returned an error".into())
    );
    assert_no_secret(&error);
}

#[actix_web::test]
async fn malformed_response_does_not_leak_the_body() {
    let (manager, _) = setup("garbage");
    let error = manager.access_token().await.unwrap_err();
    assert_eq!(
        error,
        OAuth2Error::TokenExchange("invalid token response".into())
    );
    assert_no_secret(&error);
}

#[actix_web::test]
async fn oversized_response_is_refused() {
    let (manager, _) = setup("big");
    assert_eq!(
        manager.access_token().await.unwrap_err(),
        OAuth2Error::TokenExchange("token request failed".into())
    );
}

#[actix_web::test]
async fn redirects_are_not_followed() {
    let (manager, hits) = setup("redirect");
    assert!(manager.access_token().await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn unreachable_endpoint_is_an_error() {
    // Discard port: refused at once, no network access needed.
    let manager = ClientCredentialsManager::new(
        ClientCredentialsConfig::new("http://127.0.0.1:9/token", CLIENT_ID, CLIENT_SECRET)
            .dangerous_allow_http(),
    )
    .unwrap();
    assert_eq!(
        manager.access_token().await.unwrap_err(),
        OAuth2Error::TokenExchange("token request failed".into())
    );
}

#[actix_web::test]
async fn authorize_attaches_a_sensitive_bearer_header() {
    let (manager, _) = setup("basic");
    let request = manager
        .authorize(reqwest::Client::new().get("http://127.0.0.1:9/api"))
        .await
        .unwrap()
        .build()
        .unwrap();
    let header = request.headers().get("authorization").unwrap();
    assert_eq!(header, "Bearer tok-1");
    assert!(header.is_sensitive());
}

#[actix_web::test]
async fn authorize_fails_without_a_token() {
    let (manager, _) = setup("error");
    assert!(manager
        .authorize(reqwest::Client::new().get("http://127.0.0.1:9/api"))
        .await
        .is_err());
}

#[test]
fn configuration_is_checked() {
    let new = |uri: &str, id: &str, secret: &str| {
        ClientCredentialsManager::new(ClientCredentialsConfig::new(uri, id, secret))
    };
    assert_eq!(
        new("http://idp.example.com/token", "id", "secret").unwrap_err(),
        OAuth2Error::Configuration("the token URI must use https".into())
    );
    assert_eq!(
        new("not a url", "id", "secret").unwrap_err(),
        OAuth2Error::Configuration("invalid token URI".into())
    );
    assert_eq!(
        new("ftp://idp.example.com/token", "id", "secret").unwrap_err(),
        OAuth2Error::Configuration("the token URI must use https".into())
    );
    for (id, secret) in [("", "secret"), ("id", "")] {
        assert_eq!(
            new("https://idp.example.com/token", id, secret).unwrap_err(),
            OAuth2Error::Configuration("client id and client secret are required".into())
        );
    }
    assert!(new("https://idp.example.com/token", "id", "secret").is_ok());
}

#[test]
fn debug_output_redacts_secrets() {
    let config = ClientCredentialsConfig::new("https://idp.example.com/token", "id", CLIENT_SECRET);
    let shown = format!("{config:?}");
    assert!(!shown.contains(CLIENT_SECRET));
    assert!(shown.contains("<redacted>"));

    let manager = ClientCredentialsManager::new(config).unwrap();
    assert!(!format!("{manager:?}").contains(CLIENT_SECRET));

    let token = ClientCredentialsToken {
        value: Arc::from("tok-secret"),
        expires_at: None,
        scopes: vec![],
    };
    assert!(!format!("{token:?}").contains("tok-secret"));
}

#[test]
fn access_token_future_is_send() {
    fn assert_send<T: Send>(_: T) {}
    let manager = ClientCredentialsManager::new(ClientCredentialsConfig::new(
        "https://idp.example.com/token",
        "id",
        "secret",
    ))
    .unwrap();
    assert_send(manager.access_token());
    assert_send(manager.authorize(reqwest::Client::new().get("https://example.com")));
    fn assert_sync<T: Send + Sync>() {}
    assert_sync::<ClientCredentialsManager>();
}
