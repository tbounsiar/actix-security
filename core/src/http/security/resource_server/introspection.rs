//! Opaque token introspection (RFC 7662).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures_util::future::BoxFuture;
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::config::IntrospectionConfig;
use super::error::ResourceServerError;
use super::jwks::TokenClaims;

/// Sends one token to the introspection endpoint and returns the raw
/// response body.
pub(crate) trait IntrospectionClient: Send + Sync {
    fn introspect(&self, token: &str) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>>;
}

struct HttpIntrospectionClient {
    client: reqwest::Client,
    url: reqwest::Url,
    authorization: HeaderValue,
    max_response_bytes: usize,
}

impl HttpIntrospectionClient {
    fn new(config: &IntrospectionConfig) -> Result<Self, ResourceServerError> {
        let url = super::http::endpoint_url(
            &config.introspection_uri,
            config.allow_http,
            "introspection URI",
        )?;
        // RFC 6749 section 2.3.1: the client id and secret are
        // form-urlencoded before being joined and base64-encoded.
        let credentials = format!(
            "{}:{}",
            form_urlencode(&config.client_id),
            form_urlencode(&config.client_secret)
        );
        let mut authorization = HeaderValue::from_str(&format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        ))
        .map_err(|_| ResourceServerError::Configuration("invalid client credentials".into()))?;
        // Keeps the credentials out of the client's debug output.
        authorization.set_sensitive(true);
        Ok(Self {
            client: super::http::client(config.http_timeout)?,
            url,
            authorization,
            max_response_bytes: config.max_response_bytes,
        })
    }
}

fn form_urlencode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

impl IntrospectionClient for HttpIntrospectionClient {
    fn introspect(&self, token: &str) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", token)
            .append_pair("token_type_hint", "access_token")
            .finish();
        let request = self
            .client
            .post(self.url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(body)
            .send();
        let max = self.max_response_bytes;
        Box::pin(async move {
            // A non-200 answer (401 for wrong client credentials, 5xx...)
            // says nothing about the token: report the endpoint as
            // unavailable, the request stays anonymous either way.
            super::http::read_ok_body(request.await, max)
                .await
                .map_err(|_| ResourceServerError::IntrospectionUnavailable)
        })
    }
}

struct CacheEntry {
    claims: TokenClaims,
    expires_at: Instant,
}

struct Inner {
    config: IntrospectionConfig,
    client: Box<dyn IntrospectionClient>,
    cache: Mutex<ResultCache>,
}

#[derive(Default)]
struct ResultCache {
    // Keyed by the SHA-256 of the token so the cache never holds tokens.
    entries: HashMap<[u8; 32], CacheEntry>,
    last_sweep: Option<Instant>,
}

/// Minimum delay between two sweeps of a full cache, so a cache full of live
/// entries does not cost a scan of every entry on each miss.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Validates opaque bearer tokens by asking the provider's introspection
/// endpoint (RFC 7662).
///
/// A token is accepted only if the response says `"active": true`, names
/// no other kind of token (`token_type` other than `Bearer`, `token_use`
/// other than `access_token`), carries no `cnf` binding, and its `exp`,
/// `nbf`, `iss` and `aud` members pass the configured checks. The
/// response members become the claims mapped by
/// [`BearerTokenAuthenticator`](super::BearerTokenAuthenticator).
///
/// Cheap to clone; clones share the result cache. Build one outside the
/// `HttpServer::new` closure.
///
/// # Spring Equivalent
/// `SpringOpaqueTokenIntrospector`.
#[derive(Clone)]
pub struct OpaqueTokenIntrospector {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for OpaqueTokenIntrospector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueTokenIntrospector")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl OpaqueTokenIntrospector {
    /// Builds an introspector.
    ///
    /// # Errors
    ///
    /// [`ResourceServerError::Configuration`] if the URI is invalid or not
    /// HTTPS (unless [`IntrospectionConfig::dangerous_allow_http`]), or if
    /// the client id is empty.
    pub fn new(config: IntrospectionConfig) -> Result<Self, ResourceServerError> {
        let client = HttpIntrospectionClient::new(&config)?;
        Self::with_client(config, Box::new(client))
    }

    pub(crate) fn with_client(
        config: IntrospectionConfig,
        client: Box<dyn IntrospectionClient>,
    ) -> Result<Self, ResourceServerError> {
        if config.client_id.is_empty() {
            return Err(ResourceServerError::Configuration(
                "a client id is required".into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                client,
                cache: Mutex::new(ResultCache::default()),
            }),
        })
    }

    /// Returns the configuration.
    pub fn config(&self) -> &IntrospectionConfig {
        &self.inner.config
    }

    /// Introspects `token` and returns the response members if the token is
    /// active and passes the `exp`, `nbf`, `iss` and `aud` checks.
    pub async fn introspect(&self, token: &str) -> Result<TokenClaims, ResourceServerError> {
        let config = &self.inner.config;
        let cache_key = config
            .cache_ttl
            .map(|_| -> [u8; 32] { Sha256::digest(token.as_bytes()).into() });
        if let Some(key) = &cache_key {
            if let Some(claims) = self.cached(key) {
                return Ok(claims);
            }
        }

        // A clock before 1970 would put every `exp` in the future and let
        // expired tokens through: refuse to check anything rather than that.
        let now =
            unix_time(SystemTime::now()).ok_or(ResourceServerError::IntrospectionUnavailable)?;
        let body = self.inner.client.introspect(token).await?;
        let claims: TokenClaims = serde_json::from_slice(&body)
            .map_err(|_| ResourceServerError::IntrospectionUnavailable)?;
        validate(&claims, config, now)?;

        if let (Some(key), Some(ttl)) = (cache_key, config.cache_ttl) {
            self.store(key, &claims, cache_lifetime(&claims, ttl, now));
        }
        Ok(claims)
    }

    fn cached(&self, key: &[u8; 32]) -> Option<TokenClaims> {
        let cache = self.lock_cache();
        cache
            .entries
            .get(key)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.claims.clone())
    }

    fn store(&self, key: [u8; 32], claims: &TokenClaims, lifetime: Duration) {
        if lifetime.is_zero() {
            return;
        }
        let now = Instant::now();
        // A TTL as large as `Duration::MAX` would overflow `Instant`.
        let Some(expires_at) = now.checked_add(lifetime) else {
            return;
        };
        let mut cache = self.lock_cache();
        let max = self.inner.config.max_cache_entries;
        if cache.entries.len() >= max {
            let due = cache
                .last_sweep
                .is_none_or(|at| now.duration_since(at) >= SWEEP_INTERVAL);
            if due {
                cache.entries.retain(|_, entry| entry.expires_at > now);
                cache.last_sweep = Some(now);
            }
            if cache.entries.len() >= max {
                return;
            }
        }
        cache.entries.insert(
            key,
            CacheEntry {
                claims: claims.clone(),
                expires_at,
            },
        );
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, ResultCache> {
        // A poisoned lock only means a panic while holding it; every entry
        // is still a complete, validated result.
        self.inner
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Seconds since the Unix epoch, `None` when `at` is before it.
fn unix_time(at: SystemTime) -> Option<f64> {
    at.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs_f64())
}

/// Checks an introspection response. Every failure is `InvalidToken`, so the
/// caller cannot tell which check failed.
fn validate(
    claims: &TokenClaims,
    config: &IntrospectionConfig,
    now: f64,
) -> Result<(), ResourceServerError> {
    let invalid = Err(ResourceServerError::InvalidToken);
    // `active` is the only required member; anything but the boolean `true`
    // (missing, "true", 1...) means inactive.
    if claims.get("active") != Some(&Value::Bool(true)) {
        return invalid;
    }
    // Providers also report refresh tokens as active, with the same audience
    // (Keycloak answers `"token_type": "Refresh"`), and DPoP-bound tokens
    // must not be usable as plain bearer tokens: when the provider names the
    // type, only `Bearer` is accepted.
    if let Some(token_type) = claims.get("token_type") {
        if !token_type
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
        {
            return invalid;
        }
    }
    // Some providers name the token kind in `token_use` instead (Ory Hydra
    // answers `"token_type": "bearer", "token_use": "refresh_token"` for a
    // refresh token).
    if let Some(token_use) = claims.get("token_use") {
        if token_use.as_str() != Some("access_token") {
            return invalid;
        }
    }
    // `cnf` binds the token to a client certificate (RFC 8705) or a DPoP key
    // (RFC 9449). This resource server cannot check that binding, so a bound
    // token is refused rather than accepted as a plain bearer token.
    if claims.contains_key("cnf") {
        return invalid;
    }
    let leeway = config.leeway_secs as f64;
    // The provider already checked these, but a token past its `exp` must
    // not be accepted because of a lenient or misconfigured provider. A
    // member that is present but not a number fails the check.
    if let Some(exp) = claims.get("exp") {
        match exp.as_f64() {
            Some(exp) if now <= exp + leeway => {}
            _ => return invalid,
        }
    }
    if let Some(nbf) = claims.get("nbf") {
        match nbf.as_f64() {
            Some(nbf) if nbf <= now + leeway => {}
            _ => return invalid,
        }
    }
    if let Some(issuer) = &config.issuer {
        if claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str()) {
            return invalid;
        }
    }
    if !config.audiences.is_empty() {
        let matches = |aud: &str| config.audiences.iter().any(|a| a == aud);
        let ok = match claims.get("aud") {
            Some(Value::String(aud)) => matches(aud),
            Some(Value::Array(auds)) => auds.iter().filter_map(Value::as_str).any(matches),
            _ => false,
        };
        if !ok {
            return invalid;
        }
    }
    Ok(())
}

/// How long a validated result may be cached: `ttl`, cut short by `exp`.
fn cache_lifetime(claims: &TokenClaims, ttl: Duration, now: f64) -> Duration {
    match claims.get("exp").and_then(Value::as_f64) {
        // `try_from` because `exp` comes from the provider: a huge value
        // would make `from_secs_f64` panic.
        Some(exp) if exp > now => {
            Duration::try_from_secs_f64(exp - now).map_or(ttl, |left| ttl.min(left))
        }
        Some(_) => Duration::ZERO,
        None => ttl,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const URI: &str = "https://idp.example.com/introspect";
    const ISSUER: &str = "https://idp.example.com";

    fn config() -> IntrospectionConfig {
        IntrospectionConfig::new(URI, "api", "secret")
    }

    #[derive(Clone, Default)]
    struct FakeClient {
        response: Arc<Mutex<Option<Value>>>,
        calls: Arc<AtomicUsize>,
        tokens: Arc<Mutex<Vec<String>>>,
    }

    impl FakeClient {
        fn answering(response: Value) -> Self {
            let client = Self::default();
            client.set(Some(response));
            client
        }

        fn set(&self, response: Option<Value>) {
            *self.response.lock().unwrap() = response;
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl IntrospectionClient for FakeClient {
        fn introspect(
            &self,
            token: &str,
        ) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.tokens.lock().unwrap().push(token.to_owned());
            let response = self.response.lock().unwrap().clone();
            Box::pin(async move {
                response
                    .map(|value| serde_json::to_vec(&value).unwrap())
                    .ok_or(ResourceServerError::IntrospectionUnavailable)
            })
        }
    }

    fn introspector(config: IntrospectionConfig, client: &FakeClient) -> OpaqueTokenIntrospector {
        OpaqueTokenIntrospector::with_client(config, Box::new(client.clone())).unwrap()
    }

    fn unix_now() -> f64 {
        unix_time(SystemTime::now()).unwrap()
    }

    fn now() -> u64 {
        unix_now() as u64
    }

    #[test]
    fn a_clock_before_the_epoch_gives_no_time() {
        assert_eq!(unix_time(UNIX_EPOCH - Duration::from_secs(1)), None);
        assert_eq!(unix_time(UNIX_EPOCH + Duration::from_secs(5)), Some(5.0));
    }

    fn active() -> Value {
        json!({
            "active": true,
            "sub": "alice",
            "scope": "read",
            "iss": ISSUER,
            "aud": ["api", "other"],
            "exp": now() + 300,
        })
    }

    fn with(mut value: Value, key: &str, member: Value) -> Value {
        value[key] = member;
        value
    }

    fn without(mut value: Value, key: &str) -> Value {
        value.as_object_mut().unwrap().remove(key);
        value
    }

    #[test]
    fn requires_https_and_a_client_id() {
        let err = OpaqueTokenIntrospector::new(IntrospectionConfig::new(
            "http://idp.example.com/introspect",
            "api",
            "secret",
        ))
        .unwrap_err();
        assert!(matches!(err, ResourceServerError::Configuration(_)));
        assert!(OpaqueTokenIntrospector::new(config()).is_ok());
        assert!(OpaqueTokenIntrospector::new(
            IntrospectionConfig::new("http://localhost:8080/introspect", "api", "secret")
                .dangerous_allow_http()
        )
        .is_ok());
        assert!(matches!(
            OpaqueTokenIntrospector::new(IntrospectionConfig::new(URI, "", "secret")),
            Err(ResourceServerError::Configuration(_))
        ));
        assert!(matches!(
            OpaqueTokenIntrospector::new(IntrospectionConfig::new("not a uri", "api", "s")),
            Err(ResourceServerError::Configuration(_))
        ));
    }

    #[test]
    fn debug_output_hides_the_client_secret() {
        let debug = format!("{:?}", OpaqueTokenIntrospector::new(config()).unwrap());
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret\""));
    }

    #[test]
    fn client_credentials_are_form_urlencoded() {
        assert_eq!(form_urlencode("a b:c/é"), "a+b%3Ac%2F%C3%A9");
    }

    #[actix_web::test]
    async fn active_token_returns_the_response_members() {
        let client = FakeClient::answering(with(active(), "token_type", json!("bearer")));
        let claims = introspector(config().issuer(ISSUER).audience("api"), &client)
            .introspect("opaque-token")
            .await
            .unwrap();
        assert_eq!(claims["sub"], "alice");
        assert_eq!(client.tokens.lock().unwrap().as_slice(), ["opaque-token"]);
    }

    #[actix_web::test]
    async fn inactive_or_ambiguous_tokens_are_rejected() {
        for response in [
            json!({"active": false, "sub": "alice"}),
            json!({"sub": "alice"}),
            with(active(), "active", json!("true")),
            with(active(), "active", json!(1)),
            json!([]),
            with(active(), "token_type", json!("Refresh")),
            with(active(), "token_type", json!("DPoP")),
            with(active(), "token_type", json!(null)),
            with(active(), "token_use", json!("refresh_token")),
            with(
                active(),
                "cnf",
                json!({"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}),
            ),
            with(
                active(),
                "cnf",
                json!({"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}),
            ),
        ] {
            let client = FakeClient::answering(response.clone());
            let result = introspector(config(), &client).introspect("t").await;
            assert!(result.is_err(), "accepted {response}");
        }
    }

    #[actix_web::test]
    async fn expired_and_not_yet_valid_tokens_are_rejected() {
        let leeway = config().leeway_secs(0);
        for response in [
            with(active(), "exp", json!(now() - 10)),
            with(active(), "exp", json!("tomorrow")),
            with(active(), "nbf", json!(now() + 600)),
            with(active(), "nbf", json!(null)),
        ] {
            let client = FakeClient::answering(response.clone());
            assert_eq!(
                introspector(leeway.clone(), &client).introspect("t").await,
                Err(ResourceServerError::InvalidToken),
                "accepted {response}"
            );
        }
        // Within the leeway.
        let client = FakeClient::answering(with(active(), "exp", json!(now() - 10)));
        assert!(introspector(config().leeway_secs(60), &client)
            .introspect("t")
            .await
            .is_ok());
    }

    #[actix_web::test]
    async fn wrong_or_missing_issuer_and_audience_are_rejected() {
        let strict = config().issuer(ISSUER).audience("api");
        for response in [
            with(active(), "iss", json!("https://evil.example.com")),
            without(active(), "iss"),
            with(active(), "aud", json!("other")),
            with(active(), "aud", json!(["other"])),
            without(active(), "aud"),
        ] {
            let client = FakeClient::answering(response.clone());
            assert_eq!(
                introspector(strict.clone(), &client).introspect("t").await,
                Err(ResourceServerError::InvalidToken),
                "accepted {response}"
            );
        }
        let client = FakeClient::answering(with(active(), "aud", json!("api")));
        assert!(introspector(strict, &client).introspect("t").await.is_ok());
    }

    #[actix_web::test]
    async fn unreadable_or_failed_responses_are_reported_as_unavailable() {
        let client = FakeClient::default();
        assert_eq!(
            introspector(config(), &client).introspect("t").await,
            Err(ResourceServerError::IntrospectionUnavailable)
        );
        struct Garbage;
        impl IntrospectionClient for Garbage {
            fn introspect(
                &self,
                _: &str,
            ) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
                Box::pin(async { Ok(b"<html>".to_vec()) })
            }
        }
        let introspector =
            OpaqueTokenIntrospector::with_client(config(), Box::new(Garbage)).unwrap();
        assert_eq!(
            introspector.introspect("t").await,
            Err(ResourceServerError::IntrospectionUnavailable)
        );
    }

    #[actix_web::test]
    async fn results_are_not_cached_by_default() {
        let client = FakeClient::answering(active());
        let introspector = introspector(config(), &client);
        introspector.introspect("t").await.unwrap();
        client.set(Some(json!({"active": false})));
        assert!(introspector.introspect("t").await.is_err());
        assert_eq!(client.calls(), 2);
    }

    #[actix_web::test]
    async fn cache_serves_active_tokens_until_the_ttl() {
        let client = FakeClient::answering(active());
        let introspector = introspector(config().cache_ttl(Duration::from_millis(50)), &client);
        introspector.introspect("t").await.unwrap();
        introspector.introspect("t").await.unwrap();
        assert_eq!(client.calls(), 1);

        // Another token is not served from the cache.
        client.set(Some(json!({"active": false})));
        assert!(introspector.introspect("other").await.is_err());

        // Revocation shows once the entry expires.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(introspector.introspect("t").await.is_err());
    }

    #[actix_web::test]
    async fn inactive_results_are_not_cached() {
        let client = FakeClient::answering(json!({"active": false}));
        let introspector = introspector(config().cache_ttl(Duration::from_secs(60)), &client);
        assert!(introspector.introspect("t").await.is_err());
        client.set(Some(active()));
        assert!(introspector.introspect("t").await.is_ok());
        assert_eq!(client.calls(), 2);
    }

    #[actix_web::test]
    async fn cache_entries_end_at_the_token_expiry() {
        // `exp` is one second away but the leeway still accepts the token:
        // it may be cached for at most that second, not the whole TTL.
        let soon = with(active(), "exp", json!(unix_now() + 1.0));
        let lifetime = cache_lifetime(
            soon.as_object().unwrap(),
            Duration::from_secs(60),
            unix_now(),
        );
        assert!(lifetime <= Duration::from_secs(1));
        let past = with(active(), "exp", json!(now() - 5));
        assert_eq!(
            cache_lifetime(
                past.as_object().unwrap(),
                Duration::from_secs(60),
                unix_now()
            ),
            Duration::ZERO
        );
        let far = with(active(), "exp", json!(1e300));
        assert_eq!(
            cache_lifetime(
                far.as_object().unwrap(),
                Duration::from_secs(60),
                unix_now()
            ),
            Duration::from_secs(60)
        );
        let no_exp = without(active(), "exp");
        assert_eq!(
            cache_lifetime(
                no_exp.as_object().unwrap(),
                Duration::from_secs(60),
                unix_now()
            ),
            Duration::from_secs(60)
        );
    }

    #[actix_web::test]
    async fn access_token_use_is_accepted() {
        let client = FakeClient::answering(with(active(), "token_use", json!("access_token")));
        assert!(introspector(config(), &client)
            .introspect("t")
            .await
            .is_ok());
    }

    #[actix_web::test]
    async fn huge_cache_ttl_does_not_panic() {
        let client = FakeClient::answering(without(active(), "exp"));
        let introspector = introspector(config().cache_ttl(Duration::MAX), &client);
        assert!(introspector.introspect("t").await.is_ok());
        assert!(introspector.introspect("t").await.is_ok());
    }

    #[actix_web::test]
    async fn full_cache_does_not_grow() {
        let client = FakeClient::answering(active());
        let introspector = introspector(
            config()
                .cache_ttl(Duration::from_secs(60))
                .max_cache_entries(2),
            &client,
        );
        for token in ["a", "b", "c"] {
            introspector.introspect(token).await.unwrap();
        }
        assert_eq!(introspector.lock_cache().entries.len(), 2);
        // "c" was not cached: it is introspected again.
        introspector.introspect("c").await.unwrap();
        assert_eq!(client.calls(), 4);
    }

    #[actix_web::test]
    async fn full_cache_drops_expired_entries_at_most_once_per_interval() {
        let client = FakeClient::answering(active());
        let introspector = introspector(
            config()
                .cache_ttl(Duration::from_millis(50))
                .max_cache_entries(2),
            &client,
        );
        let cached = |token: &str| {
            let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            introspector.lock_cache().entries.contains_key(&key)
        };
        introspector.introspect("a").await.unwrap();
        introspector.introspect("b").await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Full of expired entries and no sweep yet: they go, "c" is cached.
        introspector.introspect("c").await.unwrap();
        assert!(cached("c"));
        assert!(!cached("a") && !cached("b"));

        introspector.introspect("d").await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        // "c" and "d" have expired, but the last sweep is too recent to run
        // another one: "e" is not cached.
        introspector.introspect("e").await.unwrap();
        assert!(!cached("e"));
        assert_eq!(introspector.lock_cache().entries.len(), 2);
    }

    mod over_http {
        use super::*;
        use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};

        // base64("api%3Aorders:s%C3%A9cret+1") as sent for client id
        // "api:orders" and secret "sécret 1".
        const EXPECTED_AUTH: &str = "Basic YXBpJTNBb3JkZXJzOnMlQzMlQTljcmV0KzE=";

        /// Serves `/introspect` (active only for the token `good`, 401 on
        /// wrong client credentials), a `/redirect` to it and an oversized
        /// `/big` answer on a random local port.
        fn spawn_provider() -> String {
            async fn introspect(
                req: HttpRequest,
                form: web::Form<HashMap<String, String>>,
            ) -> HttpResponse {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                let user_agent = req.headers().get("user-agent");
                if user_agent
                    .is_none_or(|v| v != concat!("actix-security/", env!("CARGO_PKG_VERSION")))
                {
                    return HttpResponse::Forbidden().finish();
                }
                if auth != Some(EXPECTED_AUTH) {
                    return HttpResponse::Unauthorized().finish();
                }
                if form.get("token").map(String::as_str) == Some("good")
                    && form.get("token_type_hint").map(String::as_str) == Some("access_token")
                {
                    HttpResponse::Ok().json(json!({"active": true, "sub": "alice"}))
                } else {
                    HttpResponse::Ok().json(json!({"active": false}))
                }
            }
            let server = HttpServer::new(|| {
                App::new()
                    .route("/introspect", web::post().to(introspect))
                    .route(
                        "/redirect",
                        web::post().to(|| async {
                            HttpResponse::TemporaryRedirect()
                                .insert_header(("Location", "/introspect"))
                                .finish()
                        }),
                    )
                    .route(
                        "/big",
                        web::post().to(|| async { HttpResponse::Ok().body(vec![b' '; 4096]) }),
                    )
            })
            .workers(1)
            .bind(("127.0.0.1", 0))
            .unwrap();
            let addr = server.addrs()[0];
            actix_web::rt::spawn(server.run());
            format!("http://{addr}")
        }

        fn http_introspector(uri: String, secret: &str) -> OpaqueTokenIntrospector {
            OpaqueTokenIntrospector::new(
                IntrospectionConfig::new(uri, "api:orders", secret)
                    .max_response_bytes(2048)
                    .dangerous_allow_http(),
            )
            .unwrap()
        }

        #[actix_web::test]
        async fn posts_the_token_with_client_credentials() {
            let base = spawn_provider();
            let introspector = http_introspector(format!("{base}/introspect"), "sécret 1");
            let claims = introspector.introspect("good").await.unwrap();
            assert_eq!(claims["sub"], "alice");
            assert_eq!(
                introspector.introspect("bad").await,
                Err(ResourceServerError::InvalidToken)
            );
        }

        #[actix_web::test]
        async fn rejected_client_credentials_mean_unavailable() {
            let base = spawn_provider();
            let introspector = http_introspector(format!("{base}/introspect"), "wrong");
            assert_eq!(
                introspector.introspect("good").await,
                Err(ResourceServerError::IntrospectionUnavailable)
            );
        }

        #[actix_web::test]
        async fn does_not_follow_redirects() {
            let base = spawn_provider();
            let introspector = http_introspector(format!("{base}/redirect"), "sécret 1");
            assert_eq!(
                introspector.introspect("good").await,
                Err(ResourceServerError::IntrospectionUnavailable)
            );
        }

        #[actix_web::test]
        async fn caps_the_response_size() {
            let base = spawn_provider();
            let introspector = http_introspector(format!("{base}/big"), "sécret 1");
            assert_eq!(
                introspector.introspect("good").await,
                Err(ResourceServerError::IntrospectionUnavailable)
            );
        }
    }

    mod through_middleware {
        use super::*;
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::{
            Access, AuthorizationManager, BearerTokenAuthenticator, RequestMatcherAuthorizer,
        };
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, TestRequest};
        use actix_web::{web, App, HttpResponse};
        use std::sync::OnceLock;

        /// Answers from a fixed table of tokens; unknown tokens are inactive.
        struct Table;

        impl IntrospectionClient for Table {
            fn introspect(
                &self,
                token: &str,
            ) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
                let response = match token {
                    "reader" => json!({"active": true, "username": "bob", "scope": "orders:read"}),
                    "admin" => json!({
                        "active": true,
                        "username": "alice",
                        "scope": "orders:read",
                        "realm_access": {"roles": ["ADMIN"]}
                    }),
                    "expired" => json!({
                        "active": true,
                        "username": "bob",
                        "scope": "orders:read",
                        "exp": now() - 3600
                    }),
                    "nameless" => json!({"active": true, "scope": "orders:read"}),
                    _ => json!({"active": false}),
                };
                Box::pin(async move { Ok(serde_json::to_vec(&response).unwrap()) })
            }
        }

        static INTROSPECTOR: OnceLock<OpaqueTokenIntrospector> = OnceLock::new();

        fn authenticator() -> BearerTokenAuthenticator {
            let introspector = INTROSPECTOR
                .get_or_init(|| {
                    OpaqueTokenIntrospector::with_client(config(), Box::new(Table)).unwrap()
                })
                .clone();
            BearerTokenAuthenticator::opaque(introspector)
                .principal_claim("username")
                .roles_claim("realm_access.roles")
        }

        fn authorizer() -> RequestMatcherAuthorizer {
            AuthorizationManager::request_matcher()
                .bearer_challenge()
                .add_matcher("/admin.*", Access::new().roles(vec!["ADMIN"]))
                .add_matcher(
                    "/orders.*",
                    Access::new().authorities(vec!["SCOPE_orders:read"]),
                )
        }

        async fn status(token: Option<&str>, path: &str) -> StatusCode {
            let app = init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .default_service(web::to(HttpResponse::Ok)),
            )
            .await;
            let mut req = TestRequest::get().uri(path);
            if let Some(token) = token {
                req = req.insert_header(("Authorization", format!("Bearer {token}")));
            }
            call_service(&app, req.to_request()).await.status()
        }

        #[actix_web::test]
        async fn active_token_grants_its_scopes_and_roles() {
            assert_eq!(status(Some("reader"), "/orders").await, StatusCode::OK);
            assert_eq!(status(Some("admin"), "/admin").await, StatusCode::OK);
        }

        #[actix_web::test]
        async fn missing_role_is_forbidden() {
            assert_eq!(
                status(Some("reader"), "/admin").await,
                StatusCode::FORBIDDEN
            );
        }

        #[actix_web::test]
        async fn inactive_expired_nameless_or_missing_token_is_unauthorized() {
            for token in [None, Some("revoked"), Some("expired"), Some("nameless")] {
                assert_eq!(
                    status(token, "/orders").await,
                    StatusCode::UNAUTHORIZED,
                    "{token:?}"
                );
            }
        }
    }
}
