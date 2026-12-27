//! Integration tests for rate limiting.

use actix_security::http::security::rate_limit::{
    KeyExtractor, RateLimitAlgorithm, RateLimitConfig, RateLimiter, RateLimiterState,
};
use actix_security::http::security::web::RequestMatcherAuthorizer;
use actix_security::http::security::{
    middleware::SecurityTransform, Authenticator, AuthorizationManager, IpAddressMatcher, User,
};
use actix_web::dev::{Service, ServiceRequest, ServiceResponse};
use actix_web::http::StatusCode;
use actix_web::test::{init_service, try_call_service, TestRequest};
use actix_web::{web, App, Error};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[path = "../src/rate_limiting/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

fn peer(ip: &str) -> SocketAddr {
    format!("{}:4000", ip).parse().unwrap()
}

async fn status_of<S, R, B>(app: &S, req: R) -> StatusCode
where
    S: Service<R, Response = ServiceResponse<B>, Error = Error>,
{
    match try_call_service(app, req).await {
        Ok(resp) => resp.status(),
        Err(err) => err.error_response().status(),
    }
}

async fn ok_handler() -> &'static str {
    "ok"
}

#[tokio::test]
async fn test_fixed_window_rate_limit() {
    let config = RateLimitConfig::new()
        .max_requests(3)
        .window(Duration::from_secs(60))
        .algorithm(RateLimitAlgorithm::FixedWindow);

    let state = RateLimiterState::new(config);

    // First 3 requests should succeed
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());

    // 4th request should fail
    assert!(state.check("test-key").await.is_err());
}

#[tokio::test]
async fn test_sliding_window_rate_limit() {
    let config = RateLimitConfig::new()
        .max_requests(3)
        .window(Duration::from_secs(60))
        .algorithm(RateLimitAlgorithm::SlidingWindow);

    let state = RateLimiterState::new(config);

    // First 3 requests should succeed
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());

    // 4th request should fail
    assert!(state.check("test-key").await.is_err());
}

#[tokio::test]
async fn test_token_bucket_rate_limit() {
    let config = RateLimitConfig::new()
        .max_requests(10)
        .window(Duration::from_secs(1))
        .burst_size(3)
        .algorithm(RateLimitAlgorithm::TokenBucket);

    let state = RateLimiterState::new(config);

    // Burst of 3 should succeed
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());
    assert!(state.check("test-key").await.is_ok());

    // 4th request should fail (burst exhausted)
    assert!(state.check("test-key").await.is_err());
}

#[tokio::test]
async fn test_different_keys_independent() {
    let config = RateLimitConfig::new()
        .max_requests(2)
        .window(Duration::from_secs(60));

    let state = RateLimiterState::new(config);

    // Key A
    assert!(state.check("key-a").await.is_ok());
    assert!(state.check("key-a").await.is_ok());
    assert!(state.check("key-a").await.is_err());

    // Key B should still have quota
    assert!(state.check("key-b").await.is_ok());
    assert!(state.check("key-b").await.is_ok());
    assert!(state.check("key-b").await.is_err());
}

#[test]
fn test_config_builder() {
    let config = RateLimitConfig::new()
        .requests_per_minute(60)
        .burst_size(10)
        .add_headers(true)
        .exclude_paths(vec!["/health", "/metrics"]);

    assert_eq!(config.max_requests, 60);
    assert_eq!(config.burst_size, 10);
    assert!(config.add_headers);
    assert_eq!(config.excluded_paths.len(), 2);
    assert!(!config.trust_proxy_headers);
    assert_eq!(config.max_entries, 100_000);
}

#[test]
#[should_panic(expected = "window must be greater than zero")]
fn test_zero_window_rejected() {
    let _ = RateLimitConfig::new().window(Duration::ZERO);
}

#[test]
fn test_strict_login_config() {
    let config = RateLimitConfig::strict_login();
    assert_eq!(config.max_requests, 5);
    assert_eq!(config.window, Duration::from_secs(60));
}

#[test]
fn test_lenient_api_config() {
    let config = RateLimitConfig::lenient_api();
    assert_eq!(config.max_requests, 1000);
}

#[test]
fn test_key_extractor_debug() {
    let extractor = KeyExtractor::IpAddress;
    assert_eq!(format!("{:?}", extractor), "IpAddress");

    let extractor = KeyExtractor::Header("X-API-Key".to_string());
    assert!(format!("{:?}", extractor).contains("Header"));
}

#[tokio::test]
async fn test_rate_limit_info() {
    let config = RateLimitConfig::new()
        .max_requests(10)
        .window(Duration::from_secs(60));

    let state = RateLimiterState::new(config);

    let info = state.check("test-key").await.unwrap();
    assert_eq!(info.limit, 10);
    assert_eq!(info.remaining, 9);
}

#[actix_web::test]
async fn test_spoofed_forwarded_for_does_not_bypass() {
    let app = init_service(
        App::new()
            .wrap(RateLimiter::new(RateLimitConfig::new().max_requests(1)))
            .route("/login", web::post().to(ok_handler)),
    )
    .await;

    for (i, forged) in ["1.1.1.1", "2.2.2.2", "3.3.3.3"].iter().enumerate() {
        let req = TestRequest::post()
            .uri("/login")
            .peer_addr(peer("10.0.0.1"))
            .insert_header(("X-Forwarded-For", *forged))
            .to_request();
        let expected = if i == 0 {
            StatusCode::OK
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(status_of(&app, req).await, expected);
    }
}

#[actix_web::test]
async fn test_trust_proxy_headers_opt_in() {
    let app = init_service(
        App::new()
            .wrap(RateLimiter::new(
                RateLimitConfig::new()
                    .max_requests(1)
                    .trust_proxy_headers(true),
            ))
            .route("/login", web::post().to(ok_handler)),
    )
    .await;

    for forwarded in ["1.1.1.1", "2.2.2.2"] {
        let req = TestRequest::post()
            .uri("/login")
            .peer_addr(peer("10.0.0.1"))
            .insert_header(("X-Forwarded-For", forwarded))
            .to_request();
        assert_eq!(status_of(&app, req).await, StatusCode::OK);
    }
}

#[actix_web::test]
async fn test_missing_api_key_header_is_still_limited() {
    let app = init_service(
        App::new()
            .wrap(RateLimiter::new(
                RateLimitConfig::new()
                    .max_requests(1)
                    .key_extractor(KeyExtractor::Header("X-API-Key".to_string())),
            ))
            .route("/api", web::get().to(ok_handler)),
    )
    .await;

    let first = TestRequest::get()
        .uri("/api")
        .peer_addr(peer("10.0.0.2"))
        .to_request();
    assert_eq!(status_of(&app, first).await, StatusCode::OK);
    let second = TestRequest::get()
        .uri("/api")
        .peer_addr(peer("10.0.0.2"))
        .to_request();
    assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
}

#[actix_web::test]
async fn test_excluded_path_is_exact_match() {
    let app = init_service(
        App::new()
            .wrap(RateLimiter::new(
                RateLimitConfig::new()
                    .max_requests(1)
                    .exclude_paths(vec!["/health"]),
            ))
            .route("/health", web::get().to(ok_handler))
            .route("/healthz", web::get().to(ok_handler)),
    )
    .await;

    for _ in 0..3 {
        let req = TestRequest::get()
            .uri("/health")
            .peer_addr(peer("10.0.0.3"))
            .to_request();
        assert_eq!(status_of(&app, req).await, StatusCode::OK);
    }
    let first = TestRequest::get()
        .uri("/healthz")
        .peer_addr(peer("10.0.0.3"))
        .to_request();
    assert_eq!(status_of(&app, first).await, StatusCode::OK);
    let second = TestRequest::get()
        .uri("/healthz")
        .peer_addr(peer("10.0.0.3"))
        .to_request();
    assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn test_max_entries_bounds_memory() {
    let state = RateLimiterState::new(RateLimitConfig::new().max_entries(5));
    for i in 0..50 {
        assert!(state.check(&format!("key-{}", i)).await.is_ok());
    }
    assert!(state.entry_count().await <= 5);
}

static AUTHENTICATOR_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Counts how often authentication runs; never authenticates anyone.
struct CountingAuthenticator;

impl Authenticator for CountingAuthenticator {
    fn get_user(&self, _req: &ServiceRequest) -> Option<User> {
        AUTHENTICATOR_CALLS.fetch_add(1, Ordering::SeqCst);
        None
    }
}

fn counting_authenticator() -> CountingAuthenticator {
    CountingAuthenticator
}

fn permit_all_authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().http_basic()
}

#[actix_web::test]
async fn test_throttled_request_never_reaches_authenticator() {
    let app = init_service(
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(counting_authenticator)
                    .config_authorizer(permit_all_authorizer),
            )
            .wrap(RateLimiter::new(
                RateLimitConfig::new()
                    .max_requests(1)
                    .key_extractor(KeyExtractor::User),
            ))
            .route("/login", web::post().to(ok_handler)),
    )
    .await;

    let before = AUTHENTICATOR_CALLS.load(Ordering::SeqCst);
    let mut statuses = Vec::new();
    for i in 0..4 {
        let req = TestRequest::post()
            .uri("/login")
            .peer_addr(peer("10.2.0.1"))
            .insert_header(("Authorization", format!("Basic guess-{}", i)))
            .to_request();
        statuses.push(status_of(&app, req).await);
    }

    assert_ne!(statuses[0], StatusCode::TOO_MANY_REQUESTS);
    assert!(statuses[1..]
        .iter()
        .all(|s| *s == StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(AUTHENTICATOR_CALLS.load(Ordering::SeqCst) - before, 1);
}

// The rate_limiting example, seen from a client

fn start_example(trusted_proxies: &[&str]) -> String {
    let proxies = trusted_proxies
        .iter()
        .map(|spec| IpAddressMatcher::new(spec).unwrap())
        .collect();
    support::start(|listener| example::run(listener, proxies))
}

/// Asks for the quote as a proxy forwards the request of the client at
/// `address`.
async fn quote(url: &str, address: &str, username: &str, password: &str) -> reqwest::Response {
    support::browser()
        .get(format!("{url}/api/quote"))
        .header("X-Forwarded-For", address)
        .basic_auth(username, Some(password))
        .send()
        .await
        .unwrap()
}

#[actix_web::test]
async fn example_refuses_a_user_over_the_limit_from_any_address() {
    let url = start_example(&["127.0.0.1"]);

    for n in 1..=5 {
        let address = format!("203.0.113.{n}");
        let response = quote(&url, &address, "user", "user").await;
        assert_eq!(response.status(), 200, "request {n}");
        let remaining = response.headers()["x-ratelimit-remaining"].to_str();
        // The limiter of the address answers last: its headers are sent
        assert_eq!(remaining.unwrap(), "9");
    }

    let response = quote(&url, "203.0.113.6", "user", "user").await;
    assert_eq!(response.status(), 429);
    assert!(response.headers().contains_key("retry-after"));
    assert!(!response.text().await.unwrap().contains("quote"));

    let response = quote(&url, "203.0.113.6", "admin", "admin").await;
    assert_eq!(response.status(), 200, "another user has its own limit");
}

#[actix_web::test]
async fn example_counts_wrong_passwords_by_address() {
    let url = start_example(&["127.0.0.1"]);

    for n in 1..=10 {
        let response = quote(&url, "203.0.113.1", "user", "wrong").await;
        assert_eq!(response.status(), 401, "request {n}");
    }
    let response = quote(&url, "203.0.113.1", "user", "user").await;
    assert_eq!(response.status(), 429, "the right password is refused too");

    let response = quote(&url, "203.0.113.2", "user", "user").await;
    assert_eq!(
        response.status(),
        200,
        "wrong passwords cost the user nothing"
    );
}

#[actix_web::test]
async fn example_ignores_the_address_that_an_unknown_peer_forwards() {
    let url = start_example(&[]);

    for n in 1..=11 {
        let address = format!("203.0.113.{n}");
        let response = quote(&url, &address, "user", "wrong").await;
        let expected = if n <= 10 { 401 } else { 429 };
        assert_eq!(response.status(), expected, "request {n}");
    }

    let response = support::get(&support::browser(), format!("{url}/health")).await;
    assert_eq!(response.status(), 200, "the health check has no limit");
}
