//! Resource server configuration.

use std::time::Duration;

use jsonwebtoken::Algorithm;

/// Configuration of a [`JwkSetDecoder`](super::JwkSetDecoder).
///
/// # Spring Equivalent
/// `NimbusJwtDecoder.withJwkSetUri(...)` together with the
/// `spring.security.oauth2.resourceserver.jwt.*` properties.
///
/// # Example
///
/// ```ignore
/// use std::time::Duration;
/// use actix_security::http::security::resource_server::JwkSetConfig;
/// use jsonwebtoken::Algorithm;
///
/// let config = JwkSetConfig::new("https://idp.example.com/realms/demo/protocol/openid-connect/certs")
///     .issuer("https://idp.example.com/realms/demo")
///     .audience("orders-api")
///     .algorithms(vec![Algorithm::RS256, Algorithm::ES256])
///     .cache_ttl(Duration::from_secs(300));
/// ```
#[derive(Debug, Clone)]
pub struct JwkSetConfig {
    pub(crate) jwk_set_uri: String,
    pub(crate) issuer: Option<String>,
    pub(crate) audiences: Vec<String>,
    pub(crate) algorithms: Vec<Algorithm>,
    pub(crate) leeway_secs: u64,
    pub(crate) cache_ttl: Duration,
    pub(crate) max_stale: Duration,
    pub(crate) refresh_cooldown: Duration,
    pub(crate) http_timeout: Duration,
    pub(crate) max_response_bytes: usize,
    pub(crate) allow_http: bool,
}

impl JwkSetConfig {
    /// Default lifetime of the cached JWK Set.
    pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);
    /// Default age after which cached keys are dropped if they could not be
    /// fetched again.
    pub const DEFAULT_MAX_STALE: Duration = Duration::from_secs(3600);
    /// Default minimum delay between two fetches of the JWK Set.
    pub const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
    /// Default timeout of a JWK Set request.
    pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
    /// Default maximum size of a JWK Set response.
    pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 512 * 1024;

    /// Creates a configuration that reads signing keys from `jwk_set_uri`.
    ///
    /// Defaults: `RS256` only, no issuer or audience check, 60 seconds of
    /// clock leeway, keys cached for 5 minutes and kept at most one hour when
    /// the provider cannot be reached, at most one fetch every 30 seconds,
    /// HTTPS required.
    pub fn new(jwk_set_uri: impl Into<String>) -> Self {
        Self {
            jwk_set_uri: jwk_set_uri.into(),
            issuer: None,
            audiences: Vec::new(),
            algorithms: vec![Algorithm::RS256],
            leeway_secs: 60,
            cache_ttl: Self::DEFAULT_CACHE_TTL,
            max_stale: Self::DEFAULT_MAX_STALE,
            refresh_cooldown: Self::DEFAULT_REFRESH_COOLDOWN,
            http_timeout: Self::DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: Self::DEFAULT_MAX_RESPONSE_BYTES,
            allow_http: false,
        }
    }

    /// Requires the `iss` claim to equal `issuer`.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Requires the `aud` claim to contain `audience`. Can be called several
    /// times; the token must then carry at least one of them.
    ///
    /// Without an audience, a token the provider issued for any other client
    /// is accepted too.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Sets the accepted signature algorithms (default: `RS256`).
    ///
    /// The algorithm named in a token header must be in this list. HMAC
    /// algorithms are refused when the decoder is built: a JWK Set is public,
    /// so a symmetric key published in it would let anyone sign tokens.
    pub fn algorithms(mut self, algorithms: Vec<Algorithm>) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Clock skew tolerated on `exp` and `nbf`, in seconds (default: 60).
    pub fn leeway_secs(mut self, secs: u64) -> Self {
        self.leeway_secs = secs;
        self
    }

    /// How long a fetched JWK Set is used before it is fetched again
    /// (default: 5 minutes).
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// How long cached keys stay usable when the JWK Set cannot be fetched
    /// again (default: 1 hour), measured from the last successful fetch.
    ///
    /// Past that age every token is rejected until a fetch succeeds. Without
    /// this limit, a key the provider withdrew (because it leaked, say) would
    /// stay accepted for as long as someone can make the fetches fail.
    pub fn max_stale(mut self, max_stale: Duration) -> Self {
        self.max_stale = max_stale;
        self
    }

    /// Minimum delay between two fetches (default: 30 seconds).
    ///
    /// A token with an unknown `kid` triggers a fetch, so the provider's key
    /// rotation is picked up right away; the cooldown stops a client from
    /// making the server hammer the provider with made-up key ids.
    pub fn refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    /// Timeout of one JWK Set request (default: 10 seconds).
    pub fn http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Maximum size of a JWK Set response in bytes (default: 512 KiB).
    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Accepts a plain `http://` JWK Set URI.
    ///
    /// # Security
    ///
    /// Anyone on the network path could then substitute their own keys and
    /// sign tokens the server accepts. Only use it for a provider on the same
    /// host or in tests.
    pub fn dangerous_allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }
}
