//! Resource server configuration.

use std::time::Duration;

use jsonwebtoken::Algorithm;

use super::error::ResourceServerError;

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
    pub(crate) any_issuer: bool,
    pub(crate) audiences: Vec<String>,
    pub(crate) any_audience: bool,
    pub(crate) required_typ: Option<String>,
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
    /// An issuer and an audience have to be set:
    /// [`JwkSetDecoder::new`](super::JwkSetDecoder::new) refuses a
    /// configuration without them. See [`issuer`](Self::issuer) and
    /// [`audience`](Self::audience).
    ///
    /// Defaults: `RS256` only, 60 seconds of clock leeway, keys cached for 5
    /// minutes and kept at most one hour when the provider cannot be reached,
    /// at most one fetch every 30 seconds, HTTPS required.
    pub fn new(jwk_set_uri: impl Into<String>) -> Self {
        Self {
            jwk_set_uri: jwk_set_uri.into(),
            issuer: None,
            any_issuer: false,
            audiences: Vec::new(),
            any_audience: false,
            required_typ: None,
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
    ///
    /// Needed unless [`allow_any_issuer`](Self::allow_any_issuer) is called.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Does not check the `iss` claim.
    ///
    /// # Security
    ///
    /// Any token signed by a key of the JWK Set is then accepted, whoever it
    /// says it comes from. Some providers publish one JWK Set for all their
    /// tenants: a token of another tenant passes. Only use it when every
    /// issuer that shares the keys is trusted, or when the application checks
    /// `iss` itself.
    pub fn allow_any_issuer(mut self) -> Self {
        self.any_issuer = true;
        self
    }

    /// Requires the `aud` claim to contain `audience`. Can be called several
    /// times; the token must then carry at least one of them.
    ///
    /// Needed unless [`allow_any_audience`](Self::allow_any_audience) is
    /// called.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Does not check the `aud` claim.
    ///
    /// # Security
    ///
    /// A token the provider issued for any other API or client is then
    /// accepted, ID tokens included. Whoever receives such a token can replay
    /// it here. Only use it with a provider that puts no `aud` in its access
    /// tokens, and look at another claim (`client_id`, `azp`, `scope`) in the
    /// application.
    pub fn allow_any_audience(mut self) -> Self {
        self.any_audience = true;
        self
    }

    /// Requires the `typ` header parameter to be `typ`.
    ///
    /// By default a token without `typ` is accepted, and one that has it must
    /// say `JWT` or `at+jwt`: a logout token (`logout+jwt`) or a DPoP proof
    /// (`dpop+jwt`) signed with the same keys is not an access token. A `typ`
    /// set here replaces that rule, and the parameter becomes mandatory.
    ///
    /// With a provider that follows RFC 9068, `at+jwt` refuses anything that
    /// is not an access token, an ID token in particular. Many providers put
    /// `JWT` there whatever the token is: look at one before setting this.
    ///
    /// The comparison ignores case and an `application/` prefix, as RFC 7515
    /// (section 4.1.9) says.
    pub fn required_typ(mut self, typ: impl Into<String>) -> Self {
        self.required_typ = Some(typ.into());
        self
    }

    /// Checks that the issuer and the audience are either set or given up
    /// explicitly.
    pub(crate) fn check_token_origin(&self) -> Result<(), ResourceServerError> {
        let error = |message: &str| Err(ResourceServerError::Configuration(message.into()));
        match (&self.issuer, self.any_issuer) {
            (None, false) => {
                return error(
                    "an issuer is required: call JwkSetConfig::issuer, \
                     or allow_any_issuer to accept tokens of any issuer",
                )
            }
            (Some(_), true) => {
                return error("issuer and allow_any_issuer contradict each other: keep one")
            }
            // An unset environment variable read as an empty string, say.
            (Some(issuer), false) if issuer.trim().is_empty() => {
                return error("the issuer is blank")
            }
            _ => {}
        }
        match (self.audiences.as_slice(), self.any_audience) {
            ([], false) => error(
                "an audience is required: call JwkSetConfig::audience, \
                 or allow_any_audience to accept tokens issued for any other API",
            ),
            ([_, ..], true) => {
                error("audience and allow_any_audience contradict each other: keep one")
            }
            (audiences, false) if audiences.iter().any(|aud| aud.trim().is_empty()) => {
                error("an audience is blank")
            }
            _ => Ok(()),
        }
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

/// Configuration of an [`OpaqueTokenIntrospector`](super::OpaqueTokenIntrospector).
///
/// # Spring Equivalent
/// `SpringOpaqueTokenIntrospector` together with the
/// `spring.security.oauth2.resourceserver.opaquetoken.*` properties.
///
/// # Example
///
/// ```ignore
/// use std::time::Duration;
/// use actix_security::http::security::resource_server::IntrospectionConfig;
///
/// let config = IntrospectionConfig::new(
///     "https://idp.example.com/realms/demo/protocol/openid-connect/token/introspect",
///     "orders-api",
///     std::env::var("INTROSPECTION_CLIENT_SECRET")?,
/// )
/// .issuer("https://idp.example.com/realms/demo")
/// .audience("orders-api")
/// .cache_ttl(Duration::from_secs(30));
/// ```
#[derive(Clone)]
pub struct IntrospectionConfig {
    pub(crate) introspection_uri: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) issuer: Option<String>,
    pub(crate) audiences: Vec<String>,
    pub(crate) leeway_secs: u64,
    pub(crate) cache_ttl: Option<Duration>,
    pub(crate) max_cache_entries: usize,
    pub(crate) http_timeout: Duration,
    pub(crate) max_response_bytes: usize,
    pub(crate) allow_http: bool,
}

impl std::fmt::Debug for IntrospectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectionConfig")
            .field("introspection_uri", &self.introspection_uri)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("leeway_secs", &self.leeway_secs)
            .field("cache_ttl", &self.cache_ttl)
            .field("max_cache_entries", &self.max_cache_entries)
            .field("http_timeout", &self.http_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

impl IntrospectionConfig {
    /// Default timeout of an introspection request.
    pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
    /// Default maximum size of an introspection response.
    pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;
    /// Default maximum number of cached introspection results.
    pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 10_000;

    /// Creates a configuration that asks `introspection_uri` about each
    /// token (RFC 7662), authenticating with HTTP Basic as `client_id`.
    ///
    /// Defaults: no issuer or audience check, 60 seconds of clock leeway on
    /// `exp` and `nbf`, no caching, HTTPS required.
    ///
    /// Read the secret from the environment or a secret store, not from
    /// source code.
    pub fn new(
        introspection_uri: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            introspection_uri: introspection_uri.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            issuer: None,
            audiences: Vec::new(),
            leeway_secs: 60,
            cache_ttl: None,
            max_cache_entries: Self::DEFAULT_MAX_CACHE_ENTRIES,
            http_timeout: Self::DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: Self::DEFAULT_MAX_RESPONSE_BYTES,
            allow_http: false,
        }
    }

    /// Requires the `iss` member of the response to equal `issuer`.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Requires the `aud` member of the response to contain `audience`. Can
    /// be called several times; the token must then carry at least one.
    ///
    /// Without an audience, a token the provider issued for another API is
    /// accepted when the endpoint reports it active. It is not mandatory
    /// because `aud` is optional in a response (RFC 7662): set it whenever
    /// the provider sends it.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Clock skew tolerated on `exp` and `nbf`, in seconds (default: 60).
    pub fn leeway_secs(mut self, secs: u64) -> Self {
        self.leeway_secs = secs;
        self
    }

    /// Caches active tokens for `ttl`, or until their `exp` if sooner
    /// (default: no cache, every request is introspected).
    ///
    /// # Security
    ///
    /// A token revoked at the provider stays accepted until its cache entry
    /// expires. Keep the TTL short.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = Some(ttl);
        self
    }

    /// Maximum number of cached tokens (default: 10 000). When the cache is
    /// full, expired entries are dropped, at most once a second; while it
    /// stays full of live entries, new results are not cached.
    pub fn max_cache_entries(mut self, entries: usize) -> Self {
        self.max_cache_entries = entries;
        self
    }

    /// Timeout of one introspection request (default: 10 seconds).
    pub fn http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Maximum size of an introspection response in bytes (default: 64 KiB).
    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Accepts a plain `http://` introspection URI.
    ///
    /// # Security
    ///
    /// The client secret and every token would cross the network in clear,
    /// and anyone on the path could answer `"active": true`. Only use it for
    /// a provider on the same host or in tests.
    pub fn dangerous_allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }
}
