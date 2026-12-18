//! OAuth2 client credentials grant for service-to-service calls.
//!
//! [`ClientCredentialsManager`] fetches an access token from the token
//! endpoint with the client's own credentials (RFC 6749 section 4.4), keeps
//! it while it is valid and fetches a new one shortly before it expires.
//! Concurrent callers share one token request.
//!
//! ```rust,ignore
//! use std::time::Duration;
//! use actix_security_core::http::security::oauth2::{
//!     ClientAuthenticationMethod, ClientCredentialsConfig, ClientCredentialsManager,
//! };
//!
//! let manager = ClientCredentialsManager::new(
//!     ClientCredentialsConfig::new(
//!         "https://idp.example.com/realms/demo/protocol/openid-connect/token",
//!         "orders-service",
//!         std::env::var("ORDERS_CLIENT_SECRET")?,
//!     )
//!     .scopes(["inventory.read"])
//!     .authentication_method(ClientAuthenticationMethod::ClientSecretBasic)
//!     .clock_skew(Duration::from_secs(60)),
//! )?;
//!
//! // Build the manager once and share it (it is cheap to clone).
//! let http = reqwest::Client::new();
//! let response = manager
//!     .authorize(http.get("https://inventory.internal/items"))
//!     .await?
//!     .send()
//!     .await?;
//!
//! // To drop a token the resource server rejected, keep the token itself.
//! let token = manager.access_token().await?;
//! let response = http
//!     .get("https://inventory.internal/items")
//!     .bearer_auth(token.secret())
//!     .send()
//!     .await?;
//! if response.status() == reqwest::StatusCode::UNAUTHORIZED {
//!     manager.invalidate(&token).await;
//! }
//! ```
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `ClientRegistration` with `AuthorizationGrantType.CLIENT_CREDENTIALS` | `ClientCredentialsConfig` |
//! | `ClientAuthenticationMethod.CLIENT_SECRET_BASIC` / `CLIENT_SECRET_POST` | `ClientAuthenticationMethod` |
//! | `AuthorizedClientServiceOAuth2AuthorizedClientManager` with `ClientCredentialsOAuth2AuthorizedClientProvider` | `ClientCredentialsManager` |
//! | `OAuth2AuthorizedClientManager.authorize(...)` | `ClientCredentialsManager::access_token` |
//! | `OAuth2AccessToken` | `ClientCredentialsToken` |
//! | `ServletOAuth2AuthorizedClientExchangeFilterFunction` | `ClientCredentialsManager::authorize` |

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oauth2::basic::{BasicClient, BasicErrorResponseType};
use oauth2::{
    AuthType, ClientId, ClientSecret, EndpointNotSet, EndpointSet, HttpRequest, HttpResponse,
    RequestTokenError, Scope, TokenResponse, TokenUrl,
};

use super::{OAuth2Error, REDACTED};

type TokenClient =
    BasicClient<EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

/// How the client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientAuthenticationMethod {
    /// HTTP Basic with the URL-encoded client id and secret (RFC 6749
    /// section 2.3.1). The default, as in Spring.
    #[default]
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form body.
    ClientSecretPost,
}

/// Configuration of a client credentials registration.
#[derive(Clone)]
pub struct ClientCredentialsConfig {
    token_uri: String,
    client_id: String,
    client_secret: String,
    scopes: Vec<String>,
    authentication_method: ClientAuthenticationMethod,
    clock_skew: Duration,
    http_timeout: Duration,
    max_response_bytes: usize,
    allow_http: bool,
}

impl fmt::Debug for ClientCredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentialsConfig")
            .field("token_uri", &self.token_uri)
            .field("client_id", &self.client_id)
            .field("client_secret", &REDACTED)
            .field("scopes", &self.scopes)
            .field("authentication_method", &self.authentication_method)
            .field("clock_skew", &self.clock_skew)
            .field("http_timeout", &self.http_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

impl ClientCredentialsConfig {
    /// Default margin before expiry at which a new token is fetched (60
    /// seconds, Spring's default).
    pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(60);
    /// Default timeout of a token request.
    pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
    /// Default limit on the size of a token endpoint response.
    pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

    /// Creates a configuration for `token_uri` with the client's id and
    /// secret. Read the secret from the environment or a secret store, not
    /// from source code.
    pub fn new(
        token_uri: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            token_uri: token_uri.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scopes: Vec::new(),
            authentication_method: ClientAuthenticationMethod::default(),
            clock_skew: Self::DEFAULT_CLOCK_SKEW,
            http_timeout: Self::DEFAULT_HTTP_TIMEOUT,
            max_response_bytes: Self::DEFAULT_MAX_RESPONSE_BYTES,
            allow_http: false,
        }
    }

    /// Scopes requested with each token.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// How the client authenticates to the token endpoint.
    pub fn authentication_method(mut self, method: ClientAuthenticationMethod) -> Self {
        self.authentication_method = method;
        self
    }

    /// A token is replaced once it expires within this margin, so a request
    /// sent with it does not reach the resource server after it expired.
    pub fn clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Timeout of one token request. Callers that arrive while a request is
    /// in flight wait for it; if the caller that sent it is cancelled, the
    /// next one sends its own, so a wait can exceed this timeout.
    pub fn http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Largest token endpoint response read; a larger one is an error.
    pub fn max_response_bytes(mut self, max: usize) -> Self {
        self.max_response_bytes = max;
        self
    }

    /// Accepts a plain `http://` token URI.
    ///
    /// # Security
    ///
    /// The client secret and the tokens then cross the network in clear text.
    /// Only use it for a token endpoint on the same host or in tests.
    pub fn dangerous_allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }
}

/// An access token obtained with the client credentials grant.
///
/// `Debug` does not print the token value.
#[derive(Clone)]
pub struct ClientCredentialsToken {
    value: Arc<str>,
    expires_at: Option<Instant>,
    scopes: Vec<String>,
}

impl fmt::Debug for ClientCredentialsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentialsToken")
            .field("value", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl ClientCredentialsToken {
    /// The token value, to send as `Authorization: Bearer <value>`. Never log
    /// it.
    pub fn secret(&self) -> &str {
        &self.value
    }

    /// When the token expires, if the token endpoint said so.
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires_at
    }

    /// Scopes granted: those of the token response, or the requested ones
    /// when the response does not list them (RFC 6749 section 5.1).
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    fn is_usable(&self, now: Instant, clock_skew: Duration) -> bool {
        match (self.expires_at, now.checked_add(clock_skew)) {
            (Some(expires_at), Some(deadline)) => deadline < expires_at,
            _ => false,
        }
    }
}

struct TokenState {
    token: Option<ClientCredentialsToken>,
    last_error: Option<OAuth2Error>,
}

struct Inner {
    client: TokenClient,
    token_uri: String,
    client_id: String,
    scopes: Vec<String>,
    clock_skew: Duration,
    max_response_bytes: usize,
    http: reqwest::Client,
    state: tokio::sync::Mutex<TokenState>,
    // Incremented, under `state`, each time a token request completes, so a
    // caller that waited for the lock knows whether a request ran meanwhile.
    attempts: AtomicU64,
}

/// Obtains and caches access tokens with the client credentials grant.
///
/// Build one per registration at startup and share it: clones share the
/// cached token. A token is reused until it expires within the configured
/// clock skew; a token response without `expires_in` is used once and not
/// cached. Only one token request runs at a time: callers arriving meanwhile
/// wait for it and get its token, or its error. A failed request is not
/// cached, the next caller tries again.
///
/// Redirects from the token endpoint are not followed, the endpoint must use
/// HTTPS (unless [`ClientCredentialsConfig::dangerous_allow_http`]), and only
/// `Bearer` tokens are accepted. Errors never contain the client secret, the
/// token or the token endpoint's error description.
#[derive(Clone)]
pub struct ClientCredentialsManager {
    inner: Arc<Inner>,
}

impl fmt::Debug for ClientCredentialsManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentialsManager")
            .field("token_uri", &self.inner.token_uri)
            .field("client_id", &self.inner.client_id)
            .field("scopes", &self.inner.scopes)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct TransportError;

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("token request failed")
    }
}

impl std::error::Error for TransportError {}

fn token_error(message: &str) -> OAuth2Error {
    OAuth2Error::TokenExchange(message.to_string())
}

/// Sends a token request built by the `oauth2` crate and reads at most `max`
/// bytes of the answer.
async fn send_capped(
    http: reqwest::Client,
    request: HttpRequest,
    max: usize,
) -> Result<HttpResponse, TransportError> {
    let request = reqwest::Request::try_from(request).map_err(|_| TransportError)?;
    let mut response = http.execute(request).await.map_err(|_| TransportError)?;
    let status = response.status();
    let headers = std::mem::take(response.headers_mut());
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| TransportError)? {
        if body.len() + chunk.len() > max {
            return Err(TransportError);
        }
        body.extend_from_slice(&chunk);
    }
    let mut out = HttpResponse::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    Ok(out)
}

impl ClientCredentialsManager {
    /// Builds a manager. Fails if the token URI is invalid or not HTTPS, or
    /// if the client id or secret is empty. No request is made here.
    pub fn new(config: ClientCredentialsConfig) -> Result<Self, OAuth2Error> {
        let url = url::Url::parse(&config.token_uri)
            .map_err(|_| OAuth2Error::Configuration("invalid token URI".to_string()))?;
        match url.scheme() {
            "https" => {}
            "http" if config.allow_http => {}
            _ => {
                return Err(OAuth2Error::Configuration(
                    "the token URI must use https".to_string(),
                ))
            }
        }
        if config.client_id.is_empty() || config.client_secret.is_empty() {
            return Err(OAuth2Error::Configuration(
                "client id and client secret are required".to_string(),
            ));
        }

        let auth_type = match config.authentication_method {
            ClientAuthenticationMethod::ClientSecretBasic => AuthType::BasicAuth,
            ClientAuthenticationMethod::ClientSecretPost => AuthType::RequestBody,
        };
        let client = BasicClient::new(ClientId::new(config.client_id.clone()))
            .set_client_secret(ClientSecret::new(config.client_secret))
            .set_auth_type(auth_type)
            .set_token_uri(TokenUrl::from_url(url));

        let http = reqwest::ClientBuilder::new()
            // Following a redirect would send the client credentials to a host
            // the configuration never named.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.http_timeout)
            // The manager is shared by Actix workers, each with its own
            // runtime; a pooled connection is bound to the runtime that
            // opened it, so don't keep any.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|_| OAuth2Error::Configuration("failed to build HTTP client".to_string()))?;

        Ok(Self {
            inner: Arc::new(Inner {
                client,
                token_uri: config.token_uri,
                client_id: config.client_id,
                scopes: config.scopes,
                clock_skew: config.clock_skew,
                max_response_bytes: config.max_response_bytes,
                http,
                state: tokio::sync::Mutex::new(TokenState {
                    token: None,
                    last_error: None,
                }),
                attempts: AtomicU64::new(0),
            }),
        })
    }

    /// Returns a valid access token, fetching a new one if none is cached or
    /// the cached one expires within the clock skew.
    pub async fn access_token(&self) -> Result<ClientCredentialsToken, OAuth2Error> {
        let inner = &*self.inner;
        let attempts_before = inner.attempts.load(Ordering::Acquire);
        let mut state = inner.state.lock().await;

        if let Some(token) = &state.token {
            if token.is_usable(Instant::now(), inner.clock_skew) {
                return Ok(token.clone());
            }
        }
        // A request completed while this caller waited for the lock: share its
        // outcome, even a token too short-lived to cache, instead of queueing
        // one more request (behind a token endpoint that may be down).
        if inner.attempts.load(Ordering::Acquire) != attempts_before {
            if let Some(error) = &state.last_error {
                return Err(error.clone());
            }
            if let Some(token) = &state.token {
                return Ok(token.clone());
            }
        }

        let result = self.fetch().await;
        inner.attempts.fetch_add(1, Ordering::AcqRel);
        match result {
            Ok(token) => {
                state.token = Some(token.clone());
                state.last_error = None;
                Ok(token)
            }
            Err(error) => {
                state.token = None;
                state.last_error = Some(error.clone());
                Err(error)
            }
        }
    }

    /// Attaches a valid access token to an outgoing request as
    /// `Authorization: Bearer`.
    ///
    /// The header is marked sensitive, so `reqwest` does not print it.
    pub async fn authorize(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, OAuth2Error> {
        let token = self.access_token().await?;
        Ok(request.bearer_auth(token.secret()))
    }

    /// Drops `rejected` from the cache, so the next call fetches a new token.
    /// Call it when a resource server rejects a token (`401`) before it
    /// expired, for example after it was revoked.
    ///
    /// Nothing happens if the cache already holds another token: when several
    /// requests fail with the same revoked token, only one new token is
    /// fetched.
    pub async fn invalidate(&self, rejected: &ClientCredentialsToken) {
        let mut state = self.inner.state.lock().await;
        // Pointer identity, not a comparison of the secret bytes.
        if state
            .token
            .as_ref()
            .is_some_and(|cached| Arc::ptr_eq(&cached.value, &rejected.value))
        {
            state.token = None;
        }
    }

    async fn fetch(&self) -> Result<ClientCredentialsToken, OAuth2Error> {
        let inner = &*self.inner;
        let http = inner.http.clone();
        let max = inner.max_response_bytes;
        let send = move |request: HttpRequest| send_capped(http.clone(), request, max);

        let requested_at = Instant::now();
        let response = inner
            .client
            .exchange_client_credentials()
            .add_scopes(inner.scopes.iter().cloned().map(Scope::new))
            .request_async(&send)
            .await
            .map_err(|error| match error {
                RequestTokenError::ServerResponse(response) => {
                    // Only the standard error codes are reported: the
                    // description, URI and extension codes come from the
                    // token endpoint and may echo request data.
                    let code = match response.error() {
                        BasicErrorResponseType::Extension(_) => {
                            return token_error("token endpoint returned an error")
                        }
                        code => code.to_string(),
                    };
                    OAuth2Error::TokenExchange(format!("token endpoint returned {code}"))
                }
                RequestTokenError::Request(_) => token_error("token request failed"),
                RequestTokenError::Parse(_, _) | RequestTokenError::Other(_) => {
                    token_error("invalid token response")
                }
            })?;

        if !response
            .token_type()
            .as_ref()
            .eq_ignore_ascii_case("bearer")
        {
            return Err(token_error("unsupported token type"));
        }
        let value = response.access_token().secret();
        if value.is_empty() {
            return Err(token_error("invalid token response"));
        }

        // Measured from before the request, so network latency shortens the
        // lifetime instead of extending it. An overflowing `expires_in` leaves
        // the token uncached rather than valid forever.
        let expires_at = response
            .expires_in()
            .and_then(|lifetime| requested_at.checked_add(lifetime));
        let scopes = match response.scopes() {
            Some(scopes) => scopes.iter().map(|scope| scope.to_string()).collect(),
            None => inner.scopes.clone(),
        };

        Ok(ClientCredentialsToken {
            value: Arc::from(value.as_str()),
            expires_at,
            scopes,
        })
    }
}

#[cfg(test)]
mod tests;
