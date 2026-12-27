//! JWK Set fetching, caching and token decoding.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::future::BoxFuture;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyOperations, PublicKeyUse};
use jsonwebtoken::{
    decode, decode_header, Algorithm, AlgorithmFamily, DecodingKey, DecodingKeyKind, Header,
    Validation,
};
use serde_json::{Map, Value};

use super::config::JwkSetConfig;
use super::error::ResourceServerError;
use crate::http::security::jwt::{ensure_crypto_provider, modulus_bits, MIN_RSA_KEY_BITS};
use crate::http::security::report::{Event, Report};

/// Why a token was not accepted. `ResourceServerError` does not tell an
/// expired token from a forged one, since callers may show it to the client.
pub(super) enum Refused {
    /// The signature is right and the token is too old.
    Expired,
    Because(ResourceServerError),
}

impl Refused {
    fn into_error(self) -> ResourceServerError {
        match self {
            Self::Expired => ResourceServerError::InvalidToken,
            Self::Because(error) => error,
        }
    }
}

impl From<ResourceServerError> for Refused {
    fn from(error: ResourceServerError) -> Self {
        Self::Because(error)
    }
}

/// Claims of a validated token.
pub type TokenClaims = Map<String, Value>;

/// Source of the raw JWK Set document.
pub(crate) trait JwkSetFetcher: Send + Sync {
    fn fetch(&self) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>>;
}

/// Fetches the JWK Set over HTTP(S).
struct HttpFetcher {
    client: reqwest::Client,
    url: reqwest::Url,
    max_response_bytes: usize,
}

impl JwkSetFetcher for HttpFetcher {
    fn fetch(&self) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
        let request = self
            .client
            .get(self.url.clone())
            .header(
                reqwest::header::ACCEPT,
                "application/jwk-set+json, application/json",
            )
            .send();
        let max = self.max_response_bytes;
        Box::pin(async move {
            super::http::read_ok_body(request.await, max)
                .await
                .map_err(|_| ResourceServerError::JwksUnavailable)
        })
    }
}

/// A verification key taken from the JWK Set.
struct CachedKey {
    kid: Option<String>,
    alg: Option<Algorithm>,
    key: DecodingKey,
}

#[derive(Default)]
struct KeyCache {
    keys: Vec<Arc<CachedKey>>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
    last_fetch_failed: bool,
    generation: u64,
}

impl KeyCache {
    /// Picks the key for a token header, ignoring keys fetched longer than
    /// `max_stale` ago. Without a `kid`, the token is only accepted when
    /// exactly one key fits its algorithm.
    fn find(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
        max_stale: Duration,
    ) -> Option<Arc<CachedKey>> {
        let fresh_enough = self.fetched_at.is_some_and(|at| at.elapsed() < max_stale);
        if !fresh_enough {
            return None;
        }
        let mut candidates = self
            .keys
            .iter()
            .filter(|k| k.key.family() == alg.family() && k.alg.is_none_or(|a| a == alg))
            .filter(|k| match kid {
                Some(kid) => k.kid.as_deref() == Some(kid),
                None => true,
            });
        let first = candidates.next()?;
        if kid.is_none() && candidates.next().is_some() {
            return None;
        }
        Some(Arc::clone(first))
    }

    /// Error for a token whose key is not in the cache and cannot be fetched
    /// now: an outage stays visible as such until a fetch succeeds.
    fn missing_key_error(&self) -> ResourceServerError {
        if self.last_fetch_failed {
            ResourceServerError::JwksUnavailable
        } else {
            ResourceServerError::UnknownKey
        }
    }
}

/// Whether [`JwkSetDecoder::fetch_keys`] fetched the set or left it alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FetchOutcome {
    Fetched,
    Skipped,
}

struct Inner {
    config: JwkSetConfig,
    fetcher: Box<dyn JwkSetFetcher>,
    cache: RwLock<KeyCache>,
    // Serialises fetches: concurrent requests that miss the cache wait for
    // the fetch in flight instead of starting their own.
    refresh: Arc<tokio::sync::Mutex<()>>,
}

/// Validates bearer tokens with keys read from a JWK Set URI.
///
/// Cheap to clone; clones share the key cache. Build one outside the
/// `HttpServer::new` closure so every worker uses the same cache.
///
/// # Spring Equivalent
/// `NimbusJwtDecoder` built with `withJwkSetUri`.
#[derive(Clone)]
pub struct JwkSetDecoder {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for JwkSetDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwkSetDecoder")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl JwkSetDecoder {
    /// Builds a decoder. Keys are fetched on the first request.
    ///
    /// # Errors
    ///
    /// [`ResourceServerError::Configuration`] if the URI is invalid or not
    /// HTTPS (unless [`JwkSetConfig::dangerous_allow_http`]), if the issuer
    /// or the audience is missing and was not given up with
    /// [`JwkSetConfig::allow_any_issuer`] or
    /// [`JwkSetConfig::allow_any_audience`], or if the algorithm list is
    /// empty or contains an HMAC algorithm.
    pub fn new(config: JwkSetConfig) -> Result<Self, ResourceServerError> {
        let url = super::http::endpoint_url(&config.jwk_set_uri, config.allow_http, "JWK Set URI")?;
        let client = super::http::client(config.http_timeout)?;
        let fetcher = HttpFetcher {
            client,
            url,
            max_response_bytes: config.max_response_bytes,
        };
        Self::with_fetcher(config, Box::new(fetcher))
    }

    pub(crate) fn with_fetcher(
        config: JwkSetConfig,
        fetcher: Box<dyn JwkSetFetcher>,
    ) -> Result<Self, ResourceServerError> {
        config.check_token_origin()?;
        if config.algorithms.is_empty() {
            return Err(ResourceServerError::Configuration(
                "at least one algorithm is required".into(),
            ));
        }
        if config.algorithms.iter().any(|a| is_hmac(*a)) {
            return Err(ResourceServerError::Configuration(
                "HMAC algorithms cannot be used with a JWK Set".into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                fetcher,
                cache: RwLock::new(KeyCache::default()),
                refresh: Arc::default(),
            }),
        })
    }

    /// Returns the configuration.
    pub fn config(&self) -> &JwkSetConfig {
        &self.inner.config
    }

    /// Fetches the JWK Set now, for instance at startup so the first
    /// requests do not wait for it.
    pub async fn refresh(&self) -> Result<(), ResourceServerError> {
        let generation = self.read_cache().generation;
        self.fetch_keys(generation, Fetch::Now).await.map(|_| ())
    }

    /// Verifies the token signature, its `typ` header and its `exp`, `nbf`,
    /// `iss` and `aud` claims, and returns the claims.
    ///
    /// A token with a `crit` header parameter or a `cnf` claim is refused:
    /// both ask for a check that this decoder does not make.
    pub async fn decode(&self, token: &str) -> Result<TokenClaims, ResourceServerError> {
        self.check(token).await.map_err(Refused::into_error)
    }

    /// [`decode`](Self::decode), with what only the audit log may tell.
    pub(super) async fn check(&self, token: &str) -> Result<TokenClaims, Refused> {
        let header = decode_header(token).map_err(|_| ResourceServerError::InvalidToken)?;
        // The header is attacker-controlled: only an algorithm the
        // configuration allows may select the verification path.
        if !self.inner.config.algorithms.contains(&header.alg) {
            return Err(ResourceServerError::InvalidToken.into());
        }
        if !self.accepts_typ(header.typ.as_deref()) {
            return Err(ResourceServerError::InvalidToken.into());
        }
        if has_critical_extensions(token) {
            return Err(ResourceServerError::InvalidToken.into());
        }
        let key = self.key_for(&header).await?;
        let validation = self.validation(header.alg);
        ensure_crypto_provider();
        let claims = decode::<TokenClaims>(token, &key.key, &validation)
            .map(|data| data.claims)
            .map_err(|error| match error.kind() {
                ErrorKind::ExpiredSignature => Refused::Expired,
                _ => ResourceServerError::InvalidToken.into(),
            })?;
        // `cnf` binds the token to a client certificate (RFC 8705) or a DPoP
        // key (RFC 9449). The binding cannot be checked here, and a bound
        // token that was stolen must not work as a plain bearer token.
        if claims.contains_key("cnf") {
            return Err(ResourceServerError::InvalidToken.into());
        }
        Ok(claims)
    }

    /// Whether the `typ` header parameter may be the one of an access token.
    fn accepts_typ(&self, typ: Option<&str>) -> bool {
        match (&self.inner.config.required_typ, typ) {
            (Some(required), typ) => typ.is_some_and(|typ| is_same_typ(typ, required)),
            (None, Some(typ)) => ACCESS_TOKEN_TYPS.iter().any(|t| is_same_typ(typ, t)),
            (None, None) => true,
        }
    }

    fn validation(&self, alg: Algorithm) -> Validation {
        let config = &self.inner.config;
        let mut validation = Validation::new(alg);
        validation.algorithms = vec![alg];
        validation.leeway = config.leeway_secs;
        validation.validate_nbf = true;
        let mut required = vec!["exp"];
        match &config.issuer {
            Some(issuer) => {
                validation.set_issuer(&[issuer]);
                required.push("iss");
            }
            None => validation.iss = None,
        }
        if config.audiences.is_empty() {
            validation.validate_aud = false;
        } else {
            validation.set_audience(&config.audiences);
            required.push("aud");
        }
        validation.set_required_spec_claims(&required);
        validation
    }

    async fn key_for(&self, header: &Header) -> Result<Arc<CachedKey>, ResourceServerError> {
        let config = &self.inner.config;
        let kid = header.kid.as_deref();
        let (found, stale, generation, can_fetch) = {
            let cache = self.read_cache();
            let stale = cache
                .fetched_at
                .is_none_or(|at| at.elapsed() >= config.cache_ttl);
            let can_fetch = cache
                .last_attempt
                .is_none_or(|at| at.elapsed() >= config.refresh_cooldown);
            (
                cache.find(kid, header.alg, config.max_stale),
                stale,
                cache.generation,
                can_fetch,
            )
        };

        let mode = match &found {
            Some(key) if !stale || !can_fetch => return Ok(Arc::clone(key)),
            // The cached key still works: refresh only if no other task is
            // already doing it, rather than queue behind that fetch.
            Some(_) => Fetch::IfIdle,
            // Even within the cooldown, wait for a fetch that may be in
            // flight: answering at once would reject every request that
            // arrives while the first fetch is still running.
            None => Fetch::Wait,
        };

        let fetched = self.fetch_keys(generation, mode).await;
        // After a failed refresh the cached keys stay usable until they are
        // `max_stale` old, so a provider outage does not lock users out.
        let cache = self.read_cache();
        if let Some(key) = cache.find(kid, header.alg, config.max_stale) {
            return Ok(key);
        }
        match fetched {
            Err(err) => Err(err),
            // The fetch succeeded without this key: the provider removed it
            // (or never had it), so tokens it signed are not accepted.
            Ok(FetchOutcome::Fetched) => Err(ResourceServerError::UnknownKey),
            Ok(FetchOutcome::Skipped) => Err(cache.missing_key_error()),
        }
    }

    /// Fetches and installs the JWK Set unless another task already did so
    /// since `seen_generation` was read, or the cooldown forbids it.
    async fn fetch_keys(
        &self,
        seen_generation: u64,
        mode: Fetch,
    ) -> Result<FetchOutcome, ResourceServerError> {
        let refresh = Arc::clone(&self.inner.refresh);
        let lock = match mode {
            Fetch::IfIdle => match refresh.try_lock_owned() {
                Ok(lock) => lock,
                Err(_) => return Ok(FetchOutcome::Skipped),
            },
            Fetch::Wait | Fetch::Now => refresh.lock_owned().await,
        };
        {
            let mut cache = self.write_cache();
            if cache.generation != seen_generation {
                return Ok(FetchOutcome::Skipped);
            }
            let now = Instant::now();
            if mode != Fetch::Now
                && cache
                    .last_attempt
                    .is_some_and(|at| now.duration_since(at) < self.inner.config.refresh_cooldown)
            {
                return Ok(FetchOutcome::Skipped);
            }
            cache.last_attempt = Some(now);
        }

        // Not in the future of the request, which goes when its client does:
        // a fetch dropped with it would leave no keys, and clients that come
        // and go would either cause a fetch each or, within the cooldown,
        // keep the keys from being loaded.
        let fetch = FetchInProgress {
            decoder: self.clone(),
            ended: false,
            _lock: lock,
        };
        tokio::spawn(fetch.run())
            .await
            .unwrap_or(Err(ResourceServerError::JwksUnavailable))
    }

    async fn fetch_and_install(&self) -> Result<FetchOutcome, ResourceServerError> {
        let result = self
            .inner
            .fetcher
            .fetch()
            .await
            .and_then(|body| parse_jwk_set(&body, &self.inner.config.algorithms));
        let mut cache = self.write_cache();
        match result {
            Ok(keys) => {
                cache.keys = keys.into_iter().map(Arc::new).collect();
                cache.fetched_at = Some(Instant::now());
                cache.last_fetch_failed = false;
                cache.generation += 1;
                Ok(FetchOutcome::Fetched)
            }
            Err(err) => {
                cache.last_fetch_failed = true;
                // The handlers of the application run in `emit`.
                drop(cache);
                Report::new(Event::JwksRefreshFailed)
                    .detail(
                        "jwk_set_uri",
                        &format_args!("{:?}", self.inner.config.jwk_set_uri),
                    )
                    .emit();
                Err(err)
            }
        }
    }

    fn read_cache(&self) -> std::sync::RwLockReadGuard<'_, KeyCache> {
        // A poisoned lock only means a panic while holding it; the cache
        // content is still a consistent snapshot.
        self.inner
            .cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_cache(&self) -> std::sync::RwLockWriteGuard<'_, KeyCache> {
        self.inner
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A fetch that counts as failed when it stops before its end: it panicked, or
/// the runtime it ran on is gone. The other requests would otherwise take the
/// keys it did not bring for keys the provider does not have.
struct FetchInProgress {
    decoder: JwkSetDecoder,
    ended: bool,
    /// Released after `drop` has written the failure.
    _lock: tokio::sync::OwnedMutexGuard<()>,
}

impl FetchInProgress {
    async fn run(mut self) -> Result<FetchOutcome, ResourceServerError> {
        let outcome = self.decoder.fetch_and_install().await;
        self.ended = true;
        outcome
    }
}

impl Drop for FetchInProgress {
    fn drop(&mut self) {
        if !self.ended {
            self.decoder.write_cache().last_fetch_failed = true;
        }
    }
}

/// How [`JwkSetDecoder::fetch_keys`] treats a fetch already in flight and the
/// refresh cooldown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fetch {
    /// Wait for a fetch in flight, honour the cooldown.
    Wait,
    /// Skip if a fetch is in flight, honour the cooldown.
    IfIdle,
    /// Wait for a fetch in flight, ignore the cooldown.
    Now,
}

fn is_hmac(alg: Algorithm) -> bool {
    alg.family() == AlgorithmFamily::Hmac
}

/// `typ` values an access token may have when none is required: `at+jwt`
/// (RFC 9068), and `JWT`, which says nothing about the kind of token but is
/// what many providers write. The other registered types name something else
/// (`logout+jwt`, `dpop+jwt`, `secevent+jwt`...).
const ACCESS_TOKEN_TYPS: [&str; 2] = ["JWT", "at+jwt"];

/// Compares two `typ` values as media types: without regard to case, and
/// `application/` may be left out (RFC 7515, section 4.1.9).
fn is_same_typ(a: &str, b: &str) -> bool {
    const PREFIX: &str = "application/";
    fn subtype(typ: &str) -> &str {
        match typ.get(..PREFIX.len()) {
            Some(prefix) if prefix.eq_ignore_ascii_case(PREFIX) => &typ[PREFIX.len()..],
            _ => typ,
        }
    }
    subtype(a).eq_ignore_ascii_case(subtype(b))
}

/// Whether the header has a `crit` parameter. It lists extensions a recipient
/// must understand or refuse the token (RFC 7515, section 4.1.11); none is
/// implemented here, and an empty or malformed list is invalid as well.
/// `jsonwebtoken` accepts `b64` there and takes a null list for a missing
/// one, hence the second look at the header. A header that cannot be read
/// counts as critical.
fn has_critical_extensions(token: &str) -> bool {
    let header = token.split('.').next().unwrap_or_default();
    URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|json| serde_json::from_slice::<Map<String, Value>>(&json).ok())
        .is_none_or(|header| header.contains_key("crit"))
}

/// Parses a JWK Set document, keeping the signature verification keys usable
/// with `allowed` algorithms. Each key is parsed on its own so one key of an
/// unsupported type does not discard the whole set.
fn parse_jwk_set(
    body: &[u8],
    allowed: &[Algorithm],
) -> Result<Vec<CachedKey>, ResourceServerError> {
    #[derive(serde::Deserialize)]
    struct RawJwkSet {
        keys: Vec<Value>,
    }

    let raw: RawJwkSet =
        serde_json::from_slice(body).map_err(|_| ResourceServerError::JwksUnavailable)?;
    let keys: Vec<CachedKey> = raw
        .keys
        .into_iter()
        .filter_map(|value| serde_json::from_value::<Jwk>(value).ok())
        .filter_map(|jwk| to_cached_key(&jwk, allowed))
        .collect();
    if keys.is_empty() {
        return Err(ResourceServerError::JwksUnavailable);
    }
    Ok(keys)
}

fn to_cached_key(jwk: &Jwk, allowed: &[Algorithm]) -> Option<CachedKey> {
    // A symmetric key in a public document is a secret anyone can read:
    // never verify with it.
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) {
        return None;
    }
    if matches!(
        jwk.common.public_key_use,
        Some(PublicKeyUse::Encryption | PublicKeyUse::Other(_))
    ) {
        return None;
    }
    if let Some(ops) = &jwk.common.key_operations {
        if !ops.contains(&KeyOperations::Verify) {
            return None;
        }
    }
    let alg = match jwk.common.key_algorithm {
        // Encryption algorithms (RSA-OAEP...) do not map to an `Algorithm`.
        Some(key_alg) => {
            let alg = Algorithm::try_from(key_alg).ok()?;
            if !allowed.contains(&alg) {
                return None;
            }
            Some(alg)
        }
        None => None,
    };
    let key = DecodingKey::from_jwk(jwk).ok()?;
    if alg.is_some_and(|alg| alg.family() != key.family()) {
        return None;
    }
    // The backend would verify with a 1024-bit key.
    if let DecodingKeyKind::RsaModulusExponent { n, .. } = key.kind() {
        if modulus_bits(n) < MIN_RSA_KEY_BITS {
            return None;
        }
    }
    Some(CachedKey {
        kid: jwk.common.key_id.clone(),
        alg,
        key,
    })
}
