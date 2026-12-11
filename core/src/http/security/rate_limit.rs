//! Rate Limiting middleware for brute-force protection.
//!
//! Provides configurable rate limiting to protect against brute-force attacks,
//! DDoS attempts, and API abuse.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `RateLimiter` and integration with Bucket4j.
//!
//! # Example
//!
//! ```ignore
//! use actix_security::http::security::rate_limit::{RateLimiter, RateLimitConfig};
//! use actix_web::{App, HttpServer};
//!
//! let rate_limiter = RateLimiter::new(
//!     RateLimitConfig::new()
//!         .requests_per_second(10)
//!         .burst_size(20)
//! );
//!
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(rate_limiter.clone())
//!         .route("/api/login", web::post().to(login))
//! })
//! ```
//!
//! # Client identification
//!
//! By default the client is identified by the TCP peer address. Headers such
//! as `X-Forwarded-For` and `Forwarded` are ignored because any client can set
//! them and would otherwise get a fresh quota per request. Enable
//! [`RateLimitConfig::trust_proxy_headers`] only when the application sits
//! behind a reverse proxy that overwrites those headers.
//!
//! A request that carries no usable key (missing header, anonymous user) is
//! never exempt from limiting: it falls back to the client IP. Header values
//! (API keys) are hashed before being stored as keys.
//!
//! [`KeyExtractor::User`] and [`KeyExtractor::Header`] only key on the user
//! or header once the request is authenticated, so the limiter must be
//! wrapped inside `SecurityTransform` for them to have any effect; before
//! authentication they behave like [`KeyExtractor::IpAddress`].
//!
//! The limit is checked before the inner service runs. Placed outside
//! `SecurityTransform`, a throttled request never reaches authentication or
//! password hashing; placed inside, authentication has already run and
//! requests the authorizer rejects (401/403) never reach the limiter. For
//! brute-force protection, put a [`KeyExtractor::IpAddress`] limiter outside
//! `SecurityTransform`, and optionally a per-user limiter inside it.

use crate::http::security::ant_matcher::AntMatcher;
use crate::http::security::firewall::check_path;
use crate::http::security::user::User;
use actix_web::dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::http::StatusCode;
use actix_web::{Error, HttpMessage, HttpResponse};
use futures_util::future::{ok, LocalBoxFuture, Ready};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Number of `check` calls between two opportunistic cleanups.
const CLEANUP_INTERVAL: u64 = 1_000;

/// Key used when neither a peer address nor a proxy header is available.
const UNKNOWN_CLIENT_KEY: &str = "ip:unknown";

/// Rate limit exceeded error response.
#[derive(Debug, Clone)]
pub struct RateLimitExceeded {
    /// Retry after seconds
    pub retry_after: u64,
    /// Custom message
    pub message: String,
}

impl Default for RateLimitExceeded {
    fn default() -> Self {
        Self {
            retry_after: 60,
            message: "Too many requests. Please try again later.".to_string(),
        }
    }
}

/// Type alias for custom key extractor function.
pub type KeyExtractorFn = Arc<dyn Fn(&ServiceRequest) -> Option<String> + Send + Sync>;

/// Strategy for identifying clients for rate limiting.
///
/// Every strategy falls back to the client IP when it cannot produce a key,
/// so a request is never exempt from limiting because a header is missing.
#[derive(Clone, Default)]
pub enum KeyExtractor {
    /// Rate limit by IP address (default)
    #[default]
    IpAddress,
    /// Rate limit by authenticated user.
    ///
    /// Uses the username of the [`User`] placed in the request extensions by
    /// the security middleware. Without an authenticated user, the client IP
    /// is used: credentials sent by an unauthenticated client are never used
    /// as a key, since the client could change them on every request.
    ///
    /// Only meaningful when the limiter is wrapped inside `SecurityTransform`
    /// so that the [`User`] is already set when the limit is checked.
    User,
    /// Rate limit by custom header.
    ///
    /// The header value is only used as a key when the request is
    /// authenticated (a [`User`] is present in the request extensions);
    /// unauthenticated requests and requests without the header are keyed on
    /// the client IP. The value is hashed with SHA-256 so that secrets (API
    /// keys) are not kept in memory in clear text.
    ///
    /// Only meaningful when the limiter is wrapped inside `SecurityTransform`.
    Header(String),
    /// Rate limit by IP + endpoint combination
    IpAndEndpoint,
    /// Custom key extractor function.
    ///
    /// Returning `None` falls back to the client IP.
    Custom(KeyExtractorFn),
}

impl std::fmt::Debug for KeyExtractor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyExtractor::IpAddress => write!(f, "IpAddress"),
            KeyExtractor::User => write!(f, "User"),
            KeyExtractor::Header(h) => write!(f, "Header({})", h),
            KeyExtractor::IpAndEndpoint => write!(f, "IpAndEndpoint"),
            KeyExtractor::Custom(_) => write!(f, "Custom(<fn>)"),
        }
    }
}

/// Returns the client IP for `req`.
///
/// Proxy headers (`X-Forwarded-For`, `Forwarded`) are only consulted when
/// `trust_proxy_headers` is set; otherwise the TCP peer address is used.
pub fn client_ip(req: &ServiceRequest, trust_proxy_headers: bool) -> Option<String> {
    if trust_proxy_headers {
        if let Some(addr) = req.connection_info().realip_remote_addr() {
            return Some(strip_port(addr));
        }
    }
    req.peer_addr().map(|addr| addr.ip().to_string())
}

fn strip_port(addr: &str) -> String {
    match addr.parse::<SocketAddr>() {
        Ok(socket) => socket.ip().to_string(),
        Err(_) => addr.to_string(),
    }
}

fn sha256_hex(value: &[u8]) -> String {
    let digest = Sha256::digest(value);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

impl KeyExtractor {
    /// Extract the rate limit key from a request.
    ///
    /// `trust_proxy_headers` selects how the client IP is determined; see
    /// [`RateLimitConfig::trust_proxy_headers`]. The result is never empty:
    /// when the strategy cannot identify the client, the IP is used, and when
    /// even the peer address is unknown all such requests share one key.
    pub fn extract(&self, req: &ServiceRequest, trust_proxy_headers: bool) -> String {
        let ip_key = || {
            client_ip(req, trust_proxy_headers)
                .map(|ip| format!("ip:{}", ip))
                .unwrap_or_else(|| UNKNOWN_CLIENT_KEY.to_string())
        };

        match self {
            KeyExtractor::IpAddress => ip_key(),
            KeyExtractor::User => match req.extensions().get::<User>() {
                Some(user) => format!("user:{}", user.get_username()),
                // Keying on unverified credentials would give a client a
                // fresh bucket per guessed password.
                None => ip_key(),
            },
            KeyExtractor::Header(name) => {
                if req.extensions().get::<User>().is_none() {
                    return ip_key();
                }
                req.headers()
                    .get(name.as_str())
                    .map(|h| {
                        format!(
                            "hdr:{}:{}",
                            name.to_ascii_lowercase(),
                            sha256_hex(h.as_bytes())
                        )
                    })
                    .unwrap_or_else(ip_key)
            }
            // The decoded path, so `/%6cogin` and `/login` share a bucket.
            KeyExtractor::IpAndEndpoint => {
                format!("{}:{}", ip_key(), req.match_info().get_ref().path())
            }
            KeyExtractor::Custom(f) => f(req).unwrap_or_else(ip_key),
        }
    }
}

/// Rate limiting algorithm.
#[derive(Debug, Clone, Default)]
pub enum RateLimitAlgorithm {
    /// Fixed window counter (simpler, less memory)
    #[default]
    FixedWindow,
    /// Sliding window log (more accurate, more memory)
    SlidingWindow,
    /// Token bucket (smooth rate limiting)
    TokenBucket,
}

/// Rate limit configuration.
#[derive(Clone)]
pub struct RateLimitConfig {
    /// Maximum requests per window
    pub max_requests: u64,
    /// Time window duration (must not be zero)
    pub window: Duration,
    /// Burst size (for token bucket)
    pub burst_size: u64,
    /// Algorithm to use
    pub algorithm: RateLimitAlgorithm,
    /// Key extractor
    pub key_extractor: KeyExtractor,
    /// Ant-style patterns of paths excluded from rate limiting.
    ///
    /// A pattern without wildcards matches that path exactly (`/health` does
    /// not exclude `/healthz`); use `/health/**` for a subtree.
    pub excluded_paths: Vec<String>,
    /// Whether to add rate limit headers to response
    pub add_headers: bool,
    /// Custom error response
    pub error_response: Option<Arc<dyn Fn(RateLimitExceeded) -> HttpResponse + Send + Sync>>,
    /// Whether to derive the client IP from `X-Forwarded-For` / `Forwarded`.
    ///
    /// Defaults to `false`. Only enable it behind a reverse proxy that
    /// overwrites those headers; otherwise any client can bypass the limit
    /// by sending a different value on each request.
    pub trust_proxy_headers: bool,
    /// Maximum number of tracked keys kept in memory (must not be zero).
    ///
    /// When the limit is reached, the least recently seen keys are evicted.
    pub max_entries: usize,
}

impl std::fmt::Debug for RateLimitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimitConfig")
            .field("max_requests", &self.max_requests)
            .field("window", &self.window)
            .field("burst_size", &self.burst_size)
            .field("algorithm", &self.algorithm)
            .field("key_extractor", &self.key_extractor)
            .field("excluded_paths", &self.excluded_paths)
            .field("add_headers", &self.add_headers)
            .field(
                "error_response",
                &self.error_response.as_ref().map(|_| "<fn>"),
            )
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_requests: 100,
            window: Duration::from_secs(60),
            burst_size: 10,
            algorithm: RateLimitAlgorithm::default(),
            key_extractor: KeyExtractor::default(),
            excluded_paths: vec![],
            add_headers: true,
            error_response: None,
            trust_proxy_headers: false,
            max_entries: 100_000,
        }
    }
}

impl RateLimitConfig {
    /// Create a new rate limit configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set maximum requests per window.
    pub fn max_requests(mut self, max: u64) -> Self {
        self.max_requests = max;
        self
    }

    /// Set requests per second (convenience method).
    pub fn requests_per_second(mut self, rps: u64) -> Self {
        self.max_requests = rps;
        self.window = Duration::from_secs(1);
        self
    }

    /// Set requests per minute.
    pub fn requests_per_minute(mut self, rpm: u64) -> Self {
        self.max_requests = rpm;
        self.window = Duration::from_secs(60);
        self
    }

    /// Set time window.
    ///
    /// # Panics
    /// Panics if `window` is zero: a zero window would disable limiting.
    pub fn window(mut self, window: Duration) -> Self {
        assert!(
            !window.is_zero(),
            "RateLimitConfig::window must be greater than zero"
        );
        self.window = window;
        self
    }

    /// Set burst size for token bucket algorithm.
    pub fn burst_size(mut self, size: u64) -> Self {
        self.burst_size = size;
        self
    }

    /// Set the rate limiting algorithm.
    pub fn algorithm(mut self, algo: RateLimitAlgorithm) -> Self {
        self.algorithm = algo;
        self
    }

    /// Set the key extractor.
    pub fn key_extractor(mut self, extractor: KeyExtractor) -> Self {
        self.key_extractor = extractor;
        self
    }

    /// Exclude paths from rate limiting.
    ///
    /// Each entry is an Ant-style pattern (see
    /// [`AntMatcher`]).
    /// A literal pattern matches exactly; use `/prefix/**` for a subtree.
    pub fn exclude_paths(mut self, paths: Vec<&str>) -> Self {
        self.excluded_paths = paths.into_iter().map(String::from).collect();
        self
    }

    /// Whether to add rate limit headers.
    pub fn add_headers(mut self, add: bool) -> Self {
        self.add_headers = add;
        self
    }

    /// Set custom error response handler.
    pub fn error_response<F>(mut self, handler: F) -> Self
    where
        F: Fn(RateLimitExceeded) -> HttpResponse + Send + Sync + 'static,
    {
        self.error_response = Some(Arc::new(handler));
        self
    }

    /// Trust `X-Forwarded-For` / `Forwarded` headers to determine the client IP.
    ///
    /// Only enable this behind a reverse proxy that overwrites those headers
    /// on every request. With this option off (the default) the TCP peer
    /// address is used, which a client cannot forge.
    pub fn trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    /// Set the maximum number of keys tracked in memory.
    ///
    /// # Panics
    /// Panics if `max` is zero.
    pub fn max_entries(mut self, max: usize) -> Self {
        assert!(
            max > 0,
            "RateLimitConfig::max_entries must be greater than zero"
        );
        self.max_entries = max;
        self
    }

    /// Create a strict configuration for login endpoints.
    pub fn strict_login() -> Self {
        Self::new()
            .requests_per_minute(5)
            .burst_size(3)
            .algorithm(RateLimitAlgorithm::SlidingWindow)
    }

    /// Create a lenient configuration for API endpoints.
    pub fn lenient_api() -> Self {
        Self::new()
            .requests_per_minute(1000)
            .burst_size(100)
            .algorithm(RateLimitAlgorithm::TokenBucket)
    }

    fn validate(&self) {
        assert!(
            !self.window.is_zero(),
            "RateLimitConfig::window must be greater than zero"
        );
        assert!(
            self.max_entries > 0,
            "RateLimitConfig::max_entries must be greater than zero"
        );
    }
}

/// Rate limit entry for tracking requests.
#[derive(Debug, Clone)]
struct RateLimitEntry {
    /// Request count in current window
    count: u64,
    /// Window start time
    window_start: Instant,
    /// Request timestamps for sliding window
    timestamps: Vec<Instant>,
    /// Available tokens for token bucket
    tokens: f64,
    /// Last token refill time
    last_refill: Instant,
    /// Last time this key was checked
    last_seen: Instant,
}

impl RateLimitEntry {
    fn new(config: &RateLimitConfig, now: Instant) -> Self {
        Self {
            count: 0,
            window_start: now,
            timestamps: Vec::new(),
            tokens: config.burst_size as f64,
            last_refill: now,
            last_seen: now,
        }
    }
}

/// Rate limiter state.
#[derive(Clone)]
pub struct RateLimiterState {
    entries: Arc<RwLock<HashMap<String, RateLimitEntry>>>,
    config: RateLimitConfig,
    excluded: Arc<Vec<AntMatcher>>,
    calls: Arc<AtomicU64>,
}

impl RateLimiterState {
    /// Create new rate limiter state.
    ///
    /// # Panics
    /// Panics if the configuration has a zero window or zero `max_entries`.
    pub fn new(config: RateLimitConfig) -> Self {
        config.validate();
        let excluded = config
            .excluded_paths
            .iter()
            .map(|p| AntMatcher::new(p))
            .collect();
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            config,
            excluded: Arc::new(excluded),
            calls: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Returns the configuration this state was built from.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Whether `path` is excluded from rate limiting.
    ///
    /// `path` is matched as given; the middleware passes the decoded path
    /// only after [`check_path`] accepted the raw one.
    pub fn is_excluded(&self, path: &str) -> bool {
        self.excluded.iter().any(|m| m.matches(path))
    }

    fn is_request_excluded(&self, req: &ServiceRequest) -> bool {
        if self.excluded.is_empty() {
            return false;
        }
        // An unnormalized or suspiciously encoded path is limited rather
        // than excluded: fail closed instead of trusting a pattern match.
        if check_path(req.path()).is_err() {
            return false;
        }
        self.is_excluded(req.match_info().get_ref().path())
    }

    /// Number of keys currently tracked.
    pub async fn entry_count(&self) -> usize {
        self.entries.read().await.len()
    }

    /// Check if a request should be allowed.
    pub async fn check(&self, key: &str) -> Result<RateLimitInfo, RateLimitExceeded> {
        let mut entries = self.entries.write().await;
        let now = Instant::now();

        if self.calls.fetch_add(1, Ordering::Relaxed) % CLEANUP_INTERVAL == CLEANUP_INTERVAL - 1 {
            Self::evict_idle(&mut entries, now, self.idle_threshold());
        }

        if !entries.contains_key(key) && entries.len() >= self.config.max_entries {
            Self::evict_idle(&mut entries, now, self.idle_threshold());
            if entries.len() >= self.config.max_entries {
                Self::evict_least_recent(&mut entries);
            }
        }

        let entry = entries
            .entry(key.to_string())
            .or_insert_with(|| RateLimitEntry::new(&self.config, now));
        entry.last_seen = now;

        match self.config.algorithm {
            RateLimitAlgorithm::FixedWindow => self.check_fixed_window(entry, now),
            RateLimitAlgorithm::SlidingWindow => self.check_sliding_window(entry, now),
            RateLimitAlgorithm::TokenBucket => self.check_token_bucket(entry, now),
        }
    }

    fn idle_threshold(&self) -> Duration {
        // Two windows of inactivity: enough for every algorithm to have
        // reset, so evicting the entry does not grant extra quota.
        self.config.window.saturating_mul(2)
    }

    fn evict_idle(entries: &mut HashMap<String, RateLimitEntry>, now: Instant, idle: Duration) {
        entries.retain(|_, entry| now.duration_since(entry.last_seen) < idle);
    }

    /// Removes the least recently seen tenth of the entries (at least one).
    ///
    /// Evicting a batch keeps the amortised cost per insert logarithmic
    /// instead of scanning the whole map on every new key once full.
    fn evict_least_recent(entries: &mut HashMap<String, RateLimitEntry>) {
        let count = (entries.len() / 10).max(1);
        let mut by_age: Vec<(Instant, String)> = entries
            .iter()
            .map(|(k, e)| (e.last_seen, k.clone()))
            .collect();
        by_age.sort_unstable_by_key(|(seen, _)| *seen);
        for (_, key) in by_age.into_iter().take(count) {
            entries.remove(&key);
        }
    }

    fn check_fixed_window(
        &self,
        entry: &mut RateLimitEntry,
        now: Instant,
    ) -> Result<RateLimitInfo, RateLimitExceeded> {
        // Reset window if expired
        if now.duration_since(entry.window_start) >= self.config.window {
            entry.count = 0;
            entry.window_start = now;
        }

        if entry.count >= self.config.max_requests {
            let reset_time = entry.window_start + self.config.window;
            let retry_after = reset_time.saturating_duration_since(now).as_secs();
            return Err(RateLimitExceeded {
                retry_after,
                message: "Rate limit exceeded".to_string(),
            });
        }

        entry.count += 1;

        let reset_time = entry.window_start + self.config.window;
        Ok(RateLimitInfo {
            limit: self.config.max_requests,
            remaining: self.config.max_requests.saturating_sub(entry.count),
            reset: reset_time.saturating_duration_since(now).as_secs(),
        })
    }

    fn check_sliding_window(
        &self,
        entry: &mut RateLimitEntry,
        now: Instant,
    ) -> Result<RateLimitInfo, RateLimitExceeded> {
        // Remove expired timestamps
        entry
            .timestamps
            .retain(|&t| now.duration_since(t) < self.config.window);

        if entry.timestamps.len() as u64 >= self.config.max_requests {
            let oldest = entry.timestamps.first().copied().unwrap_or(now);
            let retry_after = (oldest + self.config.window)
                .saturating_duration_since(now)
                .as_secs();
            return Err(RateLimitExceeded {
                retry_after,
                message: "Rate limit exceeded".to_string(),
            });
        }

        entry.timestamps.push(now);

        Ok(RateLimitInfo {
            limit: self.config.max_requests,
            remaining: self
                .config
                .max_requests
                .saturating_sub(entry.timestamps.len() as u64),
            reset: self.config.window.as_secs(),
        })
    }

    fn check_token_bucket(
        &self,
        entry: &mut RateLimitEntry,
        now: Instant,
    ) -> Result<RateLimitInfo, RateLimitExceeded> {
        // Refill tokens based on time elapsed
        let elapsed = now.duration_since(entry.last_refill).as_secs_f64();
        let refill_rate = self.config.max_requests as f64 / self.config.window.as_secs_f64();
        let new_tokens = elapsed * refill_rate;

        entry.tokens = (entry.tokens + new_tokens).min(self.config.burst_size as f64);
        entry.last_refill = now;

        if entry.tokens < 1.0 {
            let tokens_needed = 1.0 - entry.tokens;
            let retry_after = (tokens_needed / refill_rate).ceil() as u64;
            return Err(RateLimitExceeded {
                retry_after,
                message: "Rate limit exceeded".to_string(),
            });
        }

        entry.tokens -= 1.0;

        Ok(RateLimitInfo {
            limit: self.config.max_requests,
            remaining: entry.tokens as u64,
            reset: self.config.window.as_secs(),
        })
    }

    /// Remove keys that have not been seen for two windows.
    ///
    /// The middleware already runs this every 1,000 checks
    /// and whenever `max_entries` is reached; calling it from a periodic
    /// task is optional.
    pub async fn cleanup(&self) {
        let mut entries = self.entries.write().await;
        Self::evict_idle(&mut entries, Instant::now(), self.idle_threshold());
    }
}

/// Rate limit information for headers.
#[derive(Debug, Clone)]
pub struct RateLimitInfo {
    /// Maximum requests allowed
    pub limit: u64,
    /// Remaining requests in current window
    pub remaining: u64,
    /// Seconds until rate limit resets
    pub reset: u64,
}

/// Rate limiter middleware.
#[derive(Clone)]
pub struct RateLimiter {
    state: RateLimiterState,
}

impl RateLimiter {
    /// Create a new rate limiter with the given configuration.
    ///
    /// # Panics
    /// Panics if the configuration has a zero window or zero `max_entries`.
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            state: RateLimiterState::new(config),
        }
    }

    /// Create a rate limiter for login endpoints (strict).
    pub fn for_login() -> Self {
        Self::new(RateLimitConfig::strict_login())
    }

    /// Create a rate limiter for API endpoints (lenient).
    pub fn for_api() -> Self {
        Self::new(RateLimitConfig::lenient_api())
    }

    /// Get the underlying state for manual operations.
    pub fn state(&self) -> &RateLimiterState {
        &self.state
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimiter
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = RateLimiterMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(RateLimiterMiddleware {
            service: Rc::new(service),
            state: self.state.clone(),
        })
    }
}

/// Rate limiter middleware service.
pub struct RateLimiterMiddleware<S> {
    service: Rc<S>,
    state: RateLimiterState,
}

impl<S, B> Service<ServiceRequest> for RateLimiterMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let state = self.state.clone();
        let config = state.config.clone();

        if state.is_request_excluded(&req) {
            let fut = self.service.call(req);
            return Box::pin(fut);
        }

        let key = config
            .key_extractor
            .extract(&req, config.trust_proxy_headers);

        let service = Rc::clone(&self.service);
        let add_headers = config.add_headers;
        let error_handler = config.error_response.clone();

        Box::pin(async move {
            // The inner service (authentication, password hashing, audit,
            // handler) only runs once the request is within the limit.
            match state.check(&key).await {
                Ok(info) => {
                    let mut resp = service.call(req).await?;

                    if add_headers {
                        let headers = resp.headers_mut();
                        if let Ok(v) = HeaderValue::from_str(&info.limit.to_string()) {
                            headers.insert(HeaderName::from_static("x-ratelimit-limit"), v);
                        }
                        if let Ok(v) = HeaderValue::from_str(&info.remaining.to_string()) {
                            headers.insert(HeaderName::from_static("x-ratelimit-remaining"), v);
                        }
                        if let Ok(v) = HeaderValue::from_str(&info.reset.to_string()) {
                            headers.insert(HeaderName::from_static("x-ratelimit-reset"), v);
                        }
                    }

                    Ok(resp)
                }
                Err(exceeded) => {
                    let response = if let Some(handler) = error_handler {
                        handler(exceeded.clone())
                    } else {
                        HttpResponse::build(StatusCode::TOO_MANY_REQUESTS)
                            .insert_header(("Retry-After", exceeded.retry_after.to_string()))
                            .insert_header(("X-RateLimit-Limit", config.max_requests.to_string()))
                            .insert_header(("X-RateLimit-Remaining", "0"))
                            .body(exceeded.message)
                    };

                    // The inner service's body type is not known here, so the
                    // 429 is returned through the error path.
                    Err(actix_web::error::InternalError::from_response(
                        std::io::Error::other("Rate limit exceeded"),
                        response,
                    )
                    .into())
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::{init_service, try_call_service, TestRequest};
    use actix_web::{web, App};

    fn peer(ip: &str) -> SocketAddr {
        format!("{}:12345", ip).parse().unwrap()
    }

    #[tokio::test]
    async fn test_fixed_window_rate_limit() {
        let config = RateLimitConfig::new()
            .max_requests(3)
            .window(Duration::from_secs(60));

        let state = RateLimiterState::new(config);

        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_err());
    }

    #[tokio::test]
    async fn test_sliding_window_rate_limit() {
        let config = RateLimitConfig::new()
            .max_requests(3)
            .window(Duration::from_secs(60))
            .algorithm(RateLimitAlgorithm::SlidingWindow);

        let state = RateLimiterState::new(config);

        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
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

        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_ok());
        assert!(state.check("test-key").await.is_err());
    }

    #[tokio::test]
    async fn test_different_keys_independent() {
        let config = RateLimitConfig::new()
            .max_requests(2)
            .window(Duration::from_secs(60));

        let state = RateLimiterState::new(config);

        assert!(state.check("key-a").await.is_ok());
        assert!(state.check("key-a").await.is_ok());
        assert!(state.check("key-a").await.is_err());

        assert!(state.check("key-b").await.is_ok());
        assert!(state.check("key-b").await.is_ok());
        assert!(state.check("key-b").await.is_err());
    }

    #[test]
    fn test_rate_limit_info() {
        let info = RateLimitInfo {
            limit: 100,
            remaining: 50,
            reset: 30,
        };

        assert_eq!(info.limit, 100);
        assert_eq!(info.remaining, 50);
        assert_eq!(info.reset, 30);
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
    #[should_panic(expected = "window must be greater than zero")]
    fn zero_window_panics_in_builder() {
        let _ = RateLimitConfig::new().window(Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "window must be greater than zero")]
    fn zero_window_panics_in_state() {
        let mut config = RateLimitConfig::new();
        config.window = Duration::ZERO;
        let _ = RateLimiterState::new(config);
    }

    #[test]
    #[should_panic(expected = "max_entries must be greater than zero")]
    fn zero_max_entries_panics() {
        let _ = RateLimitConfig::new().max_entries(0);
    }

    #[test]
    fn ip_extractor_ignores_forwarded_headers_by_default() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.1"))
            .insert_header(("X-Forwarded-For", "1.1.1.1"))
            .insert_header(("Forwarded", "for=2.2.2.2"))
            .to_srv_request();

        assert_eq!(KeyExtractor::IpAddress.extract(&req, false), "ip:10.0.0.1");
        assert_eq!(KeyExtractor::IpAddress.extract(&req, true), "ip:2.2.2.2");
    }

    #[test]
    fn ip_extractor_strips_port_when_trusting_proxy_without_header() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.1"))
            .to_srv_request();

        assert_eq!(KeyExtractor::IpAddress.extract(&req, true), "ip:10.0.0.1");
    }

    #[test]
    fn missing_peer_addr_uses_shared_key() {
        let req = TestRequest::default().to_srv_request();
        assert_eq!(
            KeyExtractor::IpAddress.extract(&req, false),
            UNKNOWN_CLIENT_KEY
        );
        assert_eq!(
            KeyExtractor::Header("X-API-Key".into()).extract(&req, false),
            UNKNOWN_CLIENT_KEY
        );
    }

    #[test]
    fn header_extractor_falls_back_to_ip_and_hashes_value() {
        let extractor = KeyExtractor::Header("X-API-Key".into());

        let without = TestRequest::default()
            .peer_addr(peer("10.0.0.2"))
            .to_srv_request();
        assert_eq!(extractor.extract(&without, false), "ip:10.0.0.2");

        let with = TestRequest::default()
            .peer_addr(peer("10.0.0.2"))
            .insert_header(("X-API-Key", "super-secret-key"))
            .to_srv_request();
        with.extensions_mut()
            .insert(User::new("alice".into(), "pw".into()));
        let key = extractor.extract(&with, false);
        assert!(key.starts_with("hdr:x-api-key:"));
        assert!(!key.contains("super-secret-key"));
        assert_eq!(key.len(), "hdr:x-api-key:".len() + 64);
    }

    #[test]
    fn user_extractor_prefers_authenticated_user() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.3"))
            .insert_header(("Authorization", "Bearer token-value"))
            .to_srv_request();
        req.extensions_mut()
            .insert(User::new("alice".into(), "pw".into()));

        assert_eq!(KeyExtractor::User.extract(&req, false), "user:alice");
    }

    #[test]
    fn user_extractor_ignores_unauthenticated_authorization_header() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.3"))
            .insert_header(("Authorization", "Bearer token-value"))
            .to_srv_request();

        assert_eq!(KeyExtractor::User.extract(&req, false), "ip:10.0.0.3");
    }

    #[test]
    fn header_extractor_ignores_header_when_unauthenticated() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.3"))
            .insert_header(("X-API-Key", "random-guess"))
            .to_srv_request();

        assert_eq!(
            KeyExtractor::Header("X-API-Key".into()).extract(&req, false),
            "ip:10.0.0.3"
        );
    }

    #[test]
    fn endpoint_key_uses_the_decoded_path() {
        let key = |uri: &str| {
            let req = TestRequest::with_uri(uri)
                .peer_addr(peer("10.0.0.3"))
                .to_srv_request();
            KeyExtractor::IpAndEndpoint.extract(&req, false)
        };
        assert_eq!(key("/%6cogin"), key("/login"));
        assert_eq!(key("/l%6Fgin"), key("/login"));
        assert_ne!(key("/logout"), key("/login"));
    }

    #[test]
    fn user_extractor_falls_back_to_ip() {
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.3"))
            .to_srv_request();
        assert_eq!(KeyExtractor::User.extract(&req, false), "ip:10.0.0.3");
    }

    #[test]
    fn custom_extractor_none_falls_back_to_ip() {
        let extractor = KeyExtractor::Custom(Arc::new(|_| None));
        let req = TestRequest::default()
            .peer_addr(peer("10.0.0.4"))
            .to_srv_request();
        assert_eq!(extractor.extract(&req, false), "ip:10.0.0.4");
    }

    #[test]
    fn excluded_paths_match_exactly_or_by_pattern() {
        let state = RateLimiterState::new(
            RateLimitConfig::new().exclude_paths(vec!["/health", "/static/**"]),
        );
        assert!(state.is_excluded("/health"));
        assert!(!state.is_excluded("/healthz"));
        assert!(!state.is_excluded("/health/deep"));
        assert!(state.is_excluded("/static/css/app.css"));
    }

    #[tokio::test]
    async fn max_entries_evicts_least_recently_seen() {
        let state = RateLimiterState::new(RateLimitConfig::new().max_entries(2));
        assert!(state.check("a").await.is_ok());
        assert!(state.check("b").await.is_ok());
        assert!(state.check("a").await.is_ok());
        assert!(state.check("c").await.is_ok());

        assert!(state.entry_count().await <= 2);
        let entries = state.entries.read().await;
        assert!(entries.contains_key("a"));
        assert!(entries.contains_key("c"));
        assert!(!entries.contains_key("b"));
    }

    #[tokio::test]
    async fn cleanup_evicts_on_last_seen() {
        let state = RateLimiterState::new(
            RateLimitConfig::new()
                .max_requests(100)
                .window(Duration::from_millis(10)),
        );
        assert!(state.check("old").await.is_ok());
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(state.check("fresh").await.is_ok());

        state.cleanup().await;

        let entries = state.entries.read().await;
        assert!(!entries.contains_key("old"));
        assert!(entries.contains_key("fresh"));
    }

    #[tokio::test]
    async fn opportunistic_cleanup_runs_without_calling_cleanup() {
        let state = RateLimiterState::new(
            RateLimitConfig::new()
                .max_requests(100_000)
                .window(Duration::from_millis(10)),
        );
        assert!(state.check("stale").await.is_ok());
        tokio::time::sleep(Duration::from_millis(30)).await;
        for i in 0..CLEANUP_INTERVAL {
            assert!(state.check(&format!("k{}", i)).await.is_ok());
        }
        assert!(!state.entries.read().await.contains_key("stale"));
    }

    async fn ok_handler() -> &'static str {
        "ok"
    }

    /// Status of a response, whether it came back as `Ok` or through the
    /// error path the middleware uses for 429.
    async fn status_of<S, R, B>(app: &S, req: R) -> StatusCode
    where
        S: Service<R, Response = ServiceResponse<B>, Error = Error>,
    {
        match try_call_service(app, req).await {
            Ok(resp) => resp.status(),
            Err(err) => err.error_response().status(),
        }
    }

    #[actix_web::test]
    async fn spoofed_forwarded_for_does_not_bypass_limit() {
        let limiter = RateLimiter::new(RateLimitConfig::new().max_requests(1));
        let app = init_service(
            App::new()
                .wrap(limiter)
                .route("/", web::get().to(ok_handler)),
        )
        .await;

        let first = TestRequest::get()
            .uri("/")
            .peer_addr(peer("10.0.0.9"))
            .insert_header(("X-Forwarded-For", "1.1.1.1"))
            .to_request();
        assert_eq!(status_of(&app, first).await, StatusCode::OK);

        let second = TestRequest::get()
            .uri("/")
            .peer_addr(peer("10.0.0.9"))
            .insert_header(("X-Forwarded-For", "2.2.2.2"))
            .to_request();
        assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
    }

    #[actix_web::test]
    async fn trusted_proxy_headers_separate_clients() {
        let limiter = RateLimiter::new(
            RateLimitConfig::new()
                .max_requests(1)
                .trust_proxy_headers(true),
        );
        let app = init_service(
            App::new()
                .wrap(limiter)
                .route("/", web::get().to(ok_handler)),
        )
        .await;

        for ip in ["1.1.1.1", "2.2.2.2"] {
            let req = TestRequest::get()
                .uri("/")
                .peer_addr(peer("10.0.0.9"))
                .insert_header(("X-Forwarded-For", ip))
                .to_request();
            assert_eq!(status_of(&app, req).await, StatusCode::OK);
        }
    }

    #[actix_web::test]
    async fn missing_header_is_still_limited() {
        let limiter = RateLimiter::new(
            RateLimitConfig::new()
                .max_requests(1)
                .key_extractor(KeyExtractor::Header("X-API-Key".into())),
        );
        let app = init_service(
            App::new()
                .wrap(limiter)
                .route("/", web::get().to(ok_handler)),
        )
        .await;

        let first = TestRequest::get()
            .uri("/")
            .peer_addr(peer("10.0.0.5"))
            .to_request();
        assert_eq!(status_of(&app, first).await, StatusCode::OK);

        let second = TestRequest::get()
            .uri("/")
            .peer_addr(peer("10.0.0.5"))
            .to_request();
        assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
    }

    #[actix_web::test]
    async fn excluded_path_is_exact() {
        let limiter = RateLimiter::new(
            RateLimitConfig::new()
                .max_requests(1)
                .exclude_paths(vec!["/health"]),
        );
        let app = init_service(
            App::new()
                .wrap(limiter)
                .route("/health", web::get().to(ok_handler))
                .route("/healthz", web::get().to(ok_handler)),
        )
        .await;

        for _ in 0..3 {
            let req = TestRequest::get()
                .uri("/health")
                .peer_addr(peer("10.0.0.6"))
                .to_request();
            assert_eq!(status_of(&app, req).await, StatusCode::OK);
        }

        let first = TestRequest::get()
            .uri("/healthz")
            .peer_addr(peer("10.0.0.6"))
            .to_request();
        assert_eq!(status_of(&app, first).await, StatusCode::OK);
        let second = TestRequest::get()
            .uri("/healthz")
            .peer_addr(peer("10.0.0.6"))
            .to_request();
        assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
    }
    #[actix_web::test]
    async fn throttled_request_never_reaches_inner_service() {
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let limiter = RateLimiter::new(RateLimitConfig::new().max_requests(1));
        let app = init_service(App::new().wrap(limiter).route(
            "/",
            web::get().to(move || {
                let counter = Arc::clone(&counter);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    "ok"
                }
            }),
        ))
        .await;

        let first = TestRequest::get()
            .uri("/")
            .peer_addr(peer("10.0.1.1"))
            .to_request();
        assert_eq!(status_of(&app, first).await, StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        for _ in 0..3 {
            let req = TestRequest::get()
                .uri("/")
                .peer_addr(peer("10.0.1.1"))
                .to_request();
            assert_eq!(status_of(&app, req).await, StatusCode::TOO_MANY_REQUESTS);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    async fn assert_rotating_header_is_limited(extractor: KeyExtractor, header: &str) {
        let limiter = RateLimiter::new(
            RateLimitConfig::new()
                .max_requests(2)
                .key_extractor(extractor),
        );
        let app = init_service(
            App::new()
                .wrap(limiter)
                .route("/", web::get().to(ok_handler)),
        )
        .await;

        let mut statuses = Vec::new();
        for i in 0..4 {
            let req = TestRequest::get()
                .uri("/")
                .peer_addr(peer("10.0.1.2"))
                .insert_header((header, format!("Basic guess-{}", i)))
                .to_request();
            statuses.push(status_of(&app, req).await);
        }
        assert_eq!(
            statuses,
            vec![
                StatusCode::OK,
                StatusCode::OK,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );
    }

    #[actix_web::test]
    async fn rotating_authorization_header_is_limited_by_user_extractor() {
        assert_rotating_header_is_limited(KeyExtractor::User, "Authorization").await;
    }

    #[actix_web::test]
    async fn rotating_header_is_limited_by_header_extractor() {
        assert_rotating_header_is_limited(KeyExtractor::Header("X-API-Key".into()), "X-API-Key")
            .await;
    }

    #[test]
    fn unnormalized_excluded_path_is_not_excluded() {
        let state = RateLimiterState::new(RateLimitConfig::new().exclude_paths(vec!["/health"]));

        let encoded = TestRequest::get().uri("/%68ealth").to_srv_request();
        assert!(state.is_request_excluded(&encoded));

        for uri in ["/x/../health", "/x/%2e%2e/health", "//health", "/health%2F"] {
            let req = TestRequest::get().uri(uri).to_srv_request();
            assert!(!state.is_request_excluded(&req), "{} must be limited", uri);
        }
    }

    #[actix_web::test]
    async fn excluded_path_in_unnormalized_form_is_still_limited() {
        let limiter = RateLimiter::new(
            RateLimitConfig::new()
                .max_requests(1)
                .exclude_paths(vec!["/health/**"]),
        );
        let app = init_service(
            App::new()
                .wrap(limiter)
                .default_service(web::to(ok_handler)),
        )
        .await;

        let first = TestRequest::get()
            .uri("/health/../admin")
            .peer_addr(peer("10.0.1.3"))
            .to_request();
        assert_eq!(status_of(&app, first).await, StatusCode::OK);
        let second = TestRequest::get()
            .uri("/health/%2e%2e/admin")
            .peer_addr(peer("10.0.1.3"))
            .to_request();
        assert_eq!(status_of(&app, second).await, StatusCode::TOO_MANY_REQUESTS);
    }
}
