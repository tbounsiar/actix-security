//! JWT (JSON Web Token) Authentication.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's JWT authentication with `JwtAuthenticationToken`.
//!
//! # Features
//! - Token generation and validation
//! - Configurable claims (roles, authorities)
//! - Multiple signing algorithms (HS256, HS384, HS512, RS256, etc.)
//! - Token expiration handling
//! - Distinct access and refresh tokens (`token_type` claim)
//! - Refresh tokens bounded by the lifetime of the session, with optional
//!   rotation, reuse detection and revocation (see [`refresh`])
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::jwt::{JwtAuthenticator, JwtConfig};
//!
//! let config = JwtConfig::new("a-random-secret-of-at-least-32-bytes")
//!     .issuer("my-app")
//!     .audience("my-api")
//!     .expiration_hours(24);
//!
//! let authenticator = JwtAuthenticator::new(config);
//! ```
//!
//! # Security
//! - HMAC secrets must be at least [`MIN_SECRET_LEN`] bytes; `JwtConfig::new`
//!   panics otherwise, since a short secret is a startup misconfiguration.
//! - The key has to fit the algorithm: [`JwtAuthenticator::new`] and
//!   [`JwtTokenService::new`] panic on a PEM key used with HS256, HS384 or
//!   HS512, on an HMAC secret used with any other algorithm, and on an RSA
//!   key of less than 2048 bits.
//! - Tokens carry a `token_type` claim. The middleware and `validate_token`
//!   accept only `"access"` tokens; `JwtTokenService::refresh_tokens_for`
//!   accepts only `"refresh"` tokens, so a long-lived refresh token can never
//!   be used as a bearer credential. The claim is required: a token without
//!   it (such as one minted by 0.2) fails validation.
//! - `exp` is required and `nbf` is enforced when present.
//! - A refresh never extends the session unless
//!   [`JwtTokenService::max_session_lifetime`] says how far. A stolen refresh
//!   token is otherwise only stopped by a [`RefreshTokenStore`].
//!
//! # Cryptography
//! Signatures go through the `rust_crypto` backend of `jsonwebtoken`, written
//! in Rust: there is no C compiler to install and no provider to choose.
//!
//! `jsonwebtoken` cannot choose by itself when another crate of the build
//! enables its `aws_lc_rs` backend as well. This crate then installs
//! `rust_crypto` for the process the first time it signs or verifies a token,
//! unless a provider is already installed. To use `aws_lc_rs`, call
//! `jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default()` at the
//! start of `main`.

pub mod refresh;

pub use refresh::{InMemoryRefreshTokenStore, RefreshTokenStore, Rotation};

use crate::http::security::config::Authenticator;
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::User;
use actix_web::dev::ServiceRequest;
use jsonwebtoken::crypto::{rust_crypto, CryptoProvider};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{
    decode, encode, AlgorithmFamily, DecodingKey, DecodingKeyKind, EncodingKey, Header, TokenData,
    Validation,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Re-export Algorithm for convenience
pub use jsonwebtoken::Algorithm;

/// Minimum length in bytes of an HMAC secret accepted by [`JwtConfig::new`].
pub const MIN_SECRET_LEN: usize = 32;

/// `token_type` claim value of an access token.
pub const TOKEN_TYPE_ACCESS: &str = "access";

/// `token_type` claim value of a refresh token.
pub const TOKEN_TYPE_REFRESH: &str = "refresh";

/// Minimum size in bits of an RSA key (RFC 7518, sections 3.3 and 3.5). The
/// `rust_crypto` backend alone would take 1024 bits.
pub(crate) const MIN_RSA_KEY_BITS: usize = 2048;

/// What a PEM block starts with, the only key encoding `jsonwebtoken` is given
/// for an asymmetric algorithm.
const PEM_PREFIX: &str = "-----BEGIN ";

/// Claim of a refresh token that names the login it belongs to.
const CLAIM_SESSION_ID: &str = "sid";

/// Claim of a refresh token that holds the time of that login.
const CLAIM_AUTH_TIME: &str = "auth_time";

/// Makes sure `jsonwebtoken` has a backend; to call before signing or
/// verifying.
///
/// It panics on first use when both of its backends are compiled in, which
/// any crate of the build can cause by enabling `aws_lc_rs`. A provider the
/// application installed is kept.
pub(crate) fn ensure_crypto_provider() {
    if CryptoProvider::try_get_default().is_none() {
        // An error means another thread has just installed one.
        let _ = rust_crypto::DEFAULT_PROVIDER.install_default();
    }
}

/// Size in bits of a big-endian RSA modulus.
pub(crate) fn modulus_bits(modulus: &[u8]) -> usize {
    match modulus.iter().position(|byte| *byte != 0) {
        Some(first) => (modulus.len() - first) * 8 - modulus[first].leading_zeros() as usize,
        None => 0,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

// =============================================================================
// JWT Claims
// =============================================================================

/// Standard JWT claims with security extensions.
///
/// # Spring Security Equivalent
/// Similar to Spring's `Jwt` claims with custom attributes for roles/authorities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject (username)
    pub sub: String,

    /// Issuer
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,

    /// Audience
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,

    /// Expiration time (Unix timestamp)
    pub exp: u64,

    /// Issued at (Unix timestamp)
    pub iat: u64,

    /// Not before (Unix timestamp)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,

    /// JWT ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,

    /// User roles
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,

    /// User authorities/permissions
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<String>,

    /// Token type: [`TOKEN_TYPE_ACCESS`] or [`TOKEN_TYPE_REFRESH`].
    ///
    /// Required: a token without this claim fails to decode
    /// ([`JwtError::Decoding`]) and is accepted neither as an access token
    /// nor as a refresh token.
    pub token_type: String,

    /// Additional custom claims
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub custom: Option<serde_json::Value>,
}

impl Claims {
    /// Create new claims for a user.
    pub fn new(username: &str, expiration_secs: u64) -> Self {
        let now = now_secs();

        Self {
            sub: username.to_string(),
            iss: None,
            aud: None,
            exp: now.saturating_add(expiration_secs),
            iat: now,
            nbf: None,
            jti: None,
            roles: Vec::new(),
            authorities: Vec::new(),
            token_type: TOKEN_TYPE_ACCESS.to_string(),
            custom: None,
        }
    }

    /// Set the token type (see [`TOKEN_TYPE_ACCESS`] and [`TOKEN_TYPE_REFRESH`]).
    pub fn token_type(mut self, token_type: &str) -> Self {
        self.token_type = token_type.to_string();
        self
    }

    /// Returns true if this is an access token.
    pub fn is_access_token(&self) -> bool {
        self.token_type == TOKEN_TYPE_ACCESS
    }

    /// Returns true if this is a refresh token.
    pub fn is_refresh_token(&self) -> bool {
        self.token_type == TOKEN_TYPE_REFRESH
    }

    /// Set issuer.
    pub fn issuer(mut self, issuer: &str) -> Self {
        self.iss = Some(issuer.to_string());
        self
    }

    /// Set audience.
    pub fn audience(mut self, audience: &str) -> Self {
        self.aud = Some(audience.to_string());
        self
    }

    /// Set roles.
    pub fn roles(mut self, roles: Vec<String>) -> Self {
        self.roles = roles;
        self
    }

    /// Set authorities.
    pub fn authorities(mut self, authorities: Vec<String>) -> Self {
        self.authorities = authorities;
        self
    }

    /// Set custom claims.
    pub fn custom(mut self, custom: serde_json::Value) -> Self {
        self.custom = Some(custom);
        self
    }

    /// Identifier of the login a refresh token comes from (`sid` claim). Every
    /// refresh token obtained from one login carries the same.
    pub fn session_id(&self) -> Option<&str> {
        self.custom.as_ref()?.get(CLAIM_SESSION_ID)?.as_str()
    }

    /// Time of the login a refresh token comes from (`auth_time` claim, Unix
    /// timestamp). It is carried from a refresh token to the next, and the
    /// lifetime of the session is counted from it.
    pub fn auth_time(&self) -> Option<u64> {
        self.custom.as_ref()?.get(CLAIM_AUTH_TIME)?.as_u64()
    }

    /// Create claims from a User.
    pub fn from_user(user: &User, expiration_secs: u64) -> Self {
        Self::new(user.get_username(), expiration_secs)
            .roles(user.get_roles().to_vec())
            .authorities(user.get_authorities().to_vec())
    }
}

// =============================================================================
// JWT Configuration
// =============================================================================

/// JWT configuration.
///
/// # Example
/// ```rust,ignore
/// let config = JwtConfig::new("a-random-secret-of-at-least-32-bytes")
///     .algorithm(Algorithm::HS512)
///     .issuer("my-app")
///     .audience("my-api")
///     .expiration_hours(24)
///     .leeway_secs(60);
/// ```
#[derive(Clone)]
pub struct JwtConfig {
    /// Secret key for HMAC algorithms or public key for RSA/EC
    secret: String,
    /// Signing algorithm
    algorithm: Algorithm,
    /// Token issuer
    issuer: Option<String>,
    /// Token audience
    audience: Option<String>,
    /// Token expiration in seconds
    expiration_secs: u64,
    /// Leeway for expiration validation (seconds)
    leeway_secs: u64,
    /// Header prefix (default: "Bearer ")
    header_prefix: String,
    /// Header name (default: "Authorization")
    header_name: String,
    /// Validate expiration
    validate_exp: bool,
    /// Whether `secret` is meant for an asymmetric algorithm
    asymmetric_key: bool,
}

impl JwtConfig {
    /// Create a new JWT configuration with HMAC secret.
    ///
    /// The default algorithm is HS256. To sign with a private key, pass its
    /// PEM text here and set the matching [`algorithm`](Self::algorithm).
    ///
    /// # Arguments
    /// * `secret` - Secret key for signing/verifying tokens, at least
    ///   [`MIN_SECRET_LEN`] bytes of random data
    ///
    /// # Panics
    /// Panics if `secret` is shorter than [`MIN_SECRET_LEN`] bytes. A short
    /// HMAC secret can be brute-forced offline, so this is treated as a
    /// startup misconfiguration rather than a runtime error.
    pub fn new(secret: &str) -> Self {
        assert!(
            secret.len() >= MIN_SECRET_LEN,
            "JwtConfig: HMAC secret must be at least {} bytes (got {})",
            MIN_SECRET_LEN,
            secret.len()
        );
        Self {
            secret: secret.to_string(),
            algorithm: Algorithm::HS256,
            issuer: None,
            audience: None,
            expiration_secs: 3600, // 1 hour default
            leeway_secs: 0,
            header_prefix: "Bearer ".to_string(),
            header_name: "Authorization".to_string(),
            validate_exp: true,
            asymmetric_key: secret.contains(PEM_PREFIX),
        }
    }

    /// Set the signing algorithm.
    ///
    /// It has to fit the key: HS256, HS384 and HS512 take a secret, the
    /// others a PEM key. [`JwtAuthenticator::new`] and
    /// [`JwtTokenService::new`] panic otherwise.
    pub fn algorithm(mut self, algorithm: Algorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Set the token issuer.
    pub fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_string());
        self
    }

    /// Set the token audience.
    pub fn audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_string());
        self
    }

    /// Set expiration time in seconds.
    pub fn expiration_secs(mut self, secs: u64) -> Self {
        self.expiration_secs = secs;
        self
    }

    /// Set expiration time in hours.
    pub fn expiration_hours(mut self, hours: u64) -> Self {
        self.expiration_secs = hours.saturating_mul(3600);
        self
    }

    /// Set expiration time in days.
    pub fn expiration_days(mut self, days: u64) -> Self {
        self.expiration_secs = days.saturating_mul(86400);
        self
    }

    /// Set leeway for expiration validation.
    pub fn leeway_secs(mut self, secs: u64) -> Self {
        self.leeway_secs = secs;
        self
    }

    /// Set the header prefix (default: "Bearer ").
    pub fn header_prefix(mut self, prefix: &str) -> Self {
        self.header_prefix = prefix.to_string();
        self
    }

    /// Set the header name (default: "Authorization").
    pub fn header_name(mut self, name: &str) -> Self {
        self.header_name = name.to_string();
        self
    }

    /// Disable expiration validation.
    ///
    /// # Security
    /// With expiration disabled, every access token ever issued with the
    /// current secret stays valid forever, including leaked or stolen ones.
    /// A refresh token is then bounded only by the end of its session and by
    /// the [`RefreshTokenStore`], when there is one. Never enable this in
    /// production; it exists for offline debugging of captured tokens only.
    pub fn dangerous_disable_exp_validation(mut self) -> Self {
        self.validate_exp = false;
        self
    }

    /// Disable expiration validation.
    #[deprecated(
        since = "0.2.4",
        note = "renamed to dangerous_disable_exp_validation; see its security warning"
    )]
    pub fn disable_exp_validation(self) -> Self {
        self.dangerous_disable_exp_validation()
    }

    /// Get expiration duration.
    pub fn expiration_duration(&self) -> Duration {
        Duration::from_secs(self.expiration_secs)
    }

    /// Sets the configured issuer and audience on `claims` where it has
    /// none.
    fn apply_to(&self, mut claims: Claims) -> Claims {
        if claims.iss.is_none() {
            claims.iss = self.issuer.clone();
        }
        if claims.aud.is_none() {
            claims.aud = self.audience.clone();
        }
        claims
    }

    /// Panics when the key does not fit the algorithm.
    ///
    /// Not done in [`algorithm`](Self::algorithm): a PEM key given to
    /// [`new`](Self::new) without any call to it is a mismatch too.
    fn assert_key_fits_algorithm(&self) {
        // A public key is no secret: as an HMAC key, it lets anyone who has
        // it forge tokens.
        assert!(
            !(self.is_hmac() && self.asymmetric_key),
            "JwtConfig: a public or private key cannot be used with {:?}, \
             which takes an HMAC secret",
            self.algorithm
        );
        assert!(
            self.is_hmac() || self.asymmetric_key,
            "JwtConfig: an HMAC secret cannot be used with {:?}, which takes a PEM key",
            self.algorithm
        );
        if let Some(bits) = self.rsa_key_bits() {
            assert!(
                bits >= MIN_RSA_KEY_BITS,
                "JwtConfig: an RSA key must be at least {MIN_RSA_KEY_BITS} bits (got {bits})"
            );
        }
    }

    /// Size of the RSA key, `None` for another kind of key or one that cannot
    /// be read (every call then fails with an error).
    fn rsa_key_bits(&self) -> Option<usize> {
        if self.algorithm.family() != AlgorithmFamily::Rsa {
            return None;
        }
        // Reads a private key as well: the PEM block is only unwrapped here.
        let key = DecodingKey::from_rsa_pem(self.secret.as_bytes()).ok()?;
        let DecodingKeyKind::SecretOrDer(der) = key.kind() else {
            return None;
        };
        let keys = &rust_crypto::DEFAULT_PROVIDER.key_utils;
        let (modulus, _) = (keys.rsa_pub_components_from_public_key)(der)
            .or_else(|_| (keys.rsa_pub_components_from_private_key)(der))
            .ok()?;
        Some(modulus_bits(&modulus))
    }

    fn encoding_key(&self) -> Result<EncodingKey, JwtError> {
        let bytes = self.secret.as_bytes();
        match self.algorithm.family() {
            AlgorithmFamily::Hmac => EncodingKey::from_secret(bytes),
            AlgorithmFamily::Rsa => EncodingKey::from_rsa_pem(bytes),
            AlgorithmFamily::Ec => EncodingKey::from_ec_pem(bytes),
            AlgorithmFamily::Ed => EncodingKey::from_ed_pem(bytes),
        }
        .map_err(JwtError::Encoding)
    }

    fn decoding_key(&self) -> Result<DecodingKey, JwtError> {
        let bytes = self.secret.as_bytes();
        match self.algorithm.family() {
            AlgorithmFamily::Hmac => DecodingKey::from_secret(bytes),
            AlgorithmFamily::Rsa => DecodingKey::from_rsa_pem(bytes),
            AlgorithmFamily::Ec => DecodingKey::from_ec_pem(bytes),
            AlgorithmFamily::Ed => DecodingKey::from_ed_pem(bytes),
        }
        .map_err(JwtError::Decoding)
    }

    fn validation(&self) -> Validation {
        let mut validation = Validation::new(self.algorithm);
        validation.leeway = self.leeway_secs;
        validation.validate_exp = self.validate_exp;
        validation.validate_nbf = true;

        // jsonwebtoken compares `iss` and `aud` only when the token carries
        // them. A configured issuer or audience must therefore also be a
        // required claim: otherwise a token signed with the same key but
        // without the claim (another service, another audience) would pass
        // the restriction.
        if let Some(ref issuer) = self.issuer {
            validation.set_issuer(&[issuer]);
            validation.required_spec_claims.insert("iss".to_string());
        }
        if let Some(ref audience) = self.audience {
            validation.set_audience(&[audience]);
            validation.required_spec_claims.insert("aud".to_string());
        }
        validation
    }
}

// =============================================================================
// JWT Authenticator
// =============================================================================

/// JWT-based authenticator.
///
/// Extracts and validates JWT tokens from the Authorization header.
///
/// # Spring Security Equivalent
/// Similar to `JwtAuthenticationProvider` with `BearerTokenAuthenticationFilter`.
///
/// # Example
/// ```rust,ignore
/// use actix_security_core::http::security::jwt::{JwtAuthenticator, JwtConfig};
///
/// // `config_authenticator` takes a plain function
/// fn authenticator() -> JwtAuthenticator {
///     let config = JwtConfig::new("a-random-secret-of-at-least-32-bytes")
///         .issuer("my-app")
///         .expiration_hours(24);
///
///     JwtAuthenticator::new(config)
/// }
///
/// // Use with SecurityTransform
/// SecurityTransform::new()
///     .config_authenticator(authenticator)
///     .config_authorizer(|| /* ... */)
/// ```
#[derive(Clone)]
pub struct JwtAuthenticator {
    config: JwtConfig,
}

impl JwtAuthenticator {
    /// Create a new JWT authenticator.
    ///
    /// # Panics
    /// If the key of `config` does not fit its algorithm: a PEM key with
    /// HS256, HS384 or HS512, an HMAC secret with any other algorithm, or an
    /// RSA key of less than 2048 bits. Like a short secret, this is a startup
    /// misconfiguration.
    pub fn new(config: JwtConfig) -> Self {
        config.assert_key_fits_algorithm();
        Self { config }
    }

    /// Get the configuration.
    pub fn config(&self) -> &JwtConfig {
        &self.config
    }

    /// Generate a JWT token for a user.
    ///
    /// # Example
    /// ```rust,ignore
    /// let token = authenticator.generate_token(&user)?;
    /// // Returns: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    /// ```
    pub fn generate_token(&self, user: &User) -> Result<String, JwtError> {
        self.generate_token_with_claims(&Claims::from_user(user, self.config.expiration_secs))
    }

    /// Generate a token with custom claims.
    ///
    /// Claims without an issuer or an audience get the configured one:
    /// [`validate_token`](Self::validate_token) requires both when they are
    /// configured, so the token would otherwise be refused by this same
    /// configuration. An `iss` or `aud` set on the claims is kept. The rest is
    /// signed as given: set `token_type` yourself if the token is not an
    /// access token.
    pub fn generate_token_with_claims(&self, claims: &Claims) -> Result<String, JwtError> {
        let header = Header::new(self.config.algorithm);
        let key = self.config.encoding_key()?;
        let claims = self.config.apply_to(claims.clone());

        ensure_crypto_provider();
        encode(&header, &claims, &key).map_err(JwtError::Encoding)
    }

    /// Validate an access token and return the claims.
    ///
    /// Verifies the signature, `exp`, `nbf`, `iss` and `aud` as configured,
    /// then rejects any token whose `token_type` is not
    /// [`TOKEN_TYPE_ACCESS`] with [`JwtError::WrongTokenType`]. Use
    /// [`JwtTokenService::validate_refresh_token`] for refresh tokens.
    pub fn validate_token(&self, token: &str) -> Result<TokenData<Claims>, JwtError> {
        let token_data = self.decode_token(token)?;
        if !token_data.claims.is_access_token() {
            return Err(JwtError::WrongTokenType);
        }
        Ok(token_data)
    }

    /// Verifies signature and registered claims without checking `token_type`.
    fn decode_token(&self, token: &str) -> Result<TokenData<Claims>, JwtError> {
        let key = self.config.decoding_key()?;
        let validation = self.config.validation();
        ensure_crypto_provider();
        decode::<Claims>(token, &key, &validation).map_err(JwtError::Decoding)
    }

    /// [`decode_token`](Self::decode_token) without the `exp` check: tells
    /// whether a token that has expired is authentic. Never a reason to
    /// accept the token.
    fn decode_expired_token(&self, token: &str) -> Result<TokenData<Claims>, JwtError> {
        let key = self.config.decoding_key()?;
        let mut validation = self.config.validation();
        validation.validate_exp = false;
        ensure_crypto_provider();
        decode::<Claims>(token, &key, &validation).map_err(JwtError::Decoding)
    }

    /// Extract token from request header.
    fn extract_token(&self, req: &ServiceRequest) -> Option<String> {
        let header_value = req.headers().get(&self.config.header_name)?;
        let header_str = header_value.to_str().ok()?;

        if header_str.starts_with(&self.config.header_prefix) {
            Some(header_str[self.config.header_prefix.len()..].to_string())
        } else {
            None
        }
    }
}

impl Authenticator for JwtAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Extract token from header
        let token = self.extract_token(req)?;

        // Validate token
        let token_data = self
            .validate_token(&token)
            .map_err(|error| {
                Report::failure(credential::BEARER_TOKEN, error.audit_reason()).defer(req);
            })
            .ok()?;
        let claims = token_data.claims;

        // Build User from claims
        let roles: Vec<String> = claims.roles;
        let authorities: Vec<String> = claims.authorities;

        Some(
            User::new(claims.sub, String::new())
                .roles(&roles)
                .authorities(&authorities),
        )
    }
}

// =============================================================================
// JWT Error
// =============================================================================

/// JWT-related errors.
///
/// More variants may be added: a `match` needs a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum JwtError {
    /// Token encoding error
    Encoding(jsonwebtoken::errors::Error),
    /// Token decoding/validation error
    Decoding(jsonwebtoken::errors::Error),
    /// Token expired
    Expired,
    /// Invalid token format
    InvalidFormat,
    /// The token is valid but its `token_type` is not the one expected here
    /// (a refresh token presented as a bearer token, or the reverse)
    WrongTokenType,
    /// The refresh token belongs to a login the [`RefreshTokenStore`] does
    /// not know: revoked, ended, or never recorded there
    Revoked,
    /// The refresh token was already exchanged. Its owner and someone else
    /// both hold it: the whole login is revoked
    Reused,
    /// The user given to [`JwtTokenService::refresh_tokens_for`] is not the
    /// one the refresh token was issued to
    SubjectMismatch,
    /// The [`RefreshTokenStore`] failed, or the operation needs one and none
    /// is configured
    Store(String),
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::Encoding(e) => write!(f, "JWT encoding error: {}", e),
            JwtError::Decoding(e) => write!(f, "JWT decoding error: {}", e),
            JwtError::Expired => write!(f, "JWT token expired"),
            JwtError::InvalidFormat => write!(f, "Invalid JWT format"),
            JwtError::WrongTokenType => write!(f, "JWT token type not accepted here"),
            JwtError::Revoked => write!(f, "Refresh token revoked or unknown"),
            JwtError::Reused => write!(f, "Refresh token already used"),
            JwtError::SubjectMismatch => {
                write!(f, "Refresh token issued to another user")
            }
            JwtError::Store(e) => write!(f, "Refresh token store error: {}", e),
        }
    }
}

impl std::error::Error for JwtError {}

impl JwtError {
    /// The reason written in the audit log.
    fn audit_reason(&self) -> &'static str {
        match self {
            JwtError::Expired => reason::EXPIRED_TOKEN,
            JwtError::Decoding(e) if matches!(e.kind(), ErrorKind::ExpiredSignature) => {
                reason::EXPIRED_TOKEN
            }
            JwtError::WrongTokenType => "wrong_token_type",
            JwtError::Revoked => "revoked_token",
            JwtError::Reused => "reused_token",
            JwtError::SubjectMismatch => "subject_mismatch",
            JwtError::Decoding(_)
            | JwtError::InvalidFormat
            | JwtError::Encoding(_)
            | JwtError::Store(_) => reason::INVALID_TOKEN,
        }
    }

    /// Reports a refresh token that was not accepted. `username` is the
    /// subject of an authentic token.
    fn report_refresh(&self, username: Option<&str>) {
        let report = match self {
            JwtError::Store(_) | JwtError::Encoding(_) => {
                Report::new(Event::AuthenticationBackendError)
                    .credential(credential::REFRESH_TOKEN)
                    .error(self)
            }
            _ => Report::failure(credential::REFRESH_TOKEN, self.audit_reason()),
        };
        match username {
            Some(username) => report.user(username),
            None => report,
        }
        .emit();
    }
}

// =============================================================================
// JWT Token Service (for generating tokens)
// =============================================================================

/// Service for generating and managing JWT tokens.
///
/// A login gives an access token and a refresh token
/// ([`generate_token_pair`](Self::generate_token_pair)); the refresh token is
/// exchanged for a new pair when the access token expires
/// ([`refresh_tokens_for`](Self::refresh_tokens_for)). The tokens obtained
/// from one login form a session:
///
/// - it ends a refresh token lifetime after the login, whatever is
///   refreshed in between, unless
///   [`max_session_lifetime`](Self::max_session_lifetime) sets another
///   limit;
/// - with a [`RefreshTokenStore`]
///   ([`refresh_token_store`](Self::refresh_token_store)), each refresh token
///   is exchanged once, an exchanged token presented again ends the session,
///   and a session or all the sessions of a user can be revoked.
///
/// # Example
/// ```rust,ignore
/// let token_service = JwtTokenService::new(config)
///     .refresh_expiration_days(7)
///     .refresh_token_store(Arc::new(InMemoryRefreshTokenStore::new()));
///
/// // At login
/// let pair = token_service.generate_token_pair(&user)?;
///
/// // When the access token has expired: find out whose token it is, load
/// // that user again, then exchange
/// let claims = token_service.validate_refresh_token(&refresh_token)?;
/// let user = load_enabled_user(&claims.sub).ok_or(Unauthorized)?;
/// let pair = token_service.refresh_tokens_for(&refresh_token, &user)?;
///
/// // At logout
/// token_service.revoke_refresh_token(&refresh_token)?;
/// ```
#[derive(Clone)]
pub struct JwtTokenService {
    config: JwtConfig,
    refresh_expiration_secs: u64,
    max_session_secs: Option<u64>,
    refresh_store: Option<Arc<dyn RefreshTokenStore>>,
}

impl JwtTokenService {
    /// Create a new token service.
    ///
    /// # Panics
    /// If the key of `config` does not fit its algorithm, as
    /// [`JwtAuthenticator::new`] does.
    pub fn new(config: JwtConfig) -> Self {
        config.assert_key_fits_algorithm();
        Self {
            refresh_expiration_secs: config.expiration_secs.saturating_mul(24),
            config,
            max_session_secs: None,
            refresh_store: None,
        }
    }

    /// Set refresh token expiration.
    pub fn refresh_expiration_days(mut self, days: u64) -> Self {
        self.refresh_expiration_secs = days.saturating_mul(86400);
        self
    }

    /// Let refreshes extend the session, up to `lifetime` after the login.
    ///
    /// Without this setting a refresh extends nothing: the refresh token it
    /// returns expires when the one issued at login would have, and the user
    /// logs in again one refresh token lifetime after the login.
    ///
    /// With it, each refresh returns a refresh token with a full lifetime,
    /// cut at `lifetime` after the login. The user logs in again when
    /// `lifetime` is reached, or after not refreshing for a whole refresh
    /// token lifetime.
    ///
    /// No token of the session, access tokens included, outlives it.
    ///
    /// # Panics
    /// If `lifetime` is shorter than a second.
    pub fn max_session_lifetime(mut self, lifetime: Duration) -> Self {
        assert!(
            lifetime.as_secs() > 0,
            "max_session_lifetime must be at least one second"
        );
        self.max_session_secs = Some(lifetime.as_secs());
        self
    }

    /// Record the sessions in `store`.
    ///
    /// Every refresh token is then exchanged once: the exchange replaces it
    /// (rotation), and presenting it again ends the session with
    /// [`JwtError::Reused`], for whoever holds the tokens obtained from it.
    /// [`revoke_refresh_token`](Self::revoke_refresh_token) and
    /// [`revoke_user`](Self::revoke_user) end sessions before their time.
    ///
    /// A refresh token the store does not know is refused: one issued before
    /// the store was configured, by another instance that does not share it,
    /// or before a restart when the store is in memory. A client that sends
    /// the same refresh token twice, after a lost response for instance,
    /// loses its session: send one refresh at a time.
    ///
    /// Without a store, a refresh token can be exchanged any number of times
    /// until it expires and nothing can revoke it.
    pub fn refresh_token_store(mut self, store: Arc<dyn RefreshTokenStore>) -> Self {
        self.refresh_store = Some(store);
        self
    }

    /// [`new`](Self::new) checked the key already.
    fn authenticator(&self) -> JwtAuthenticator {
        JwtAuthenticator {
            config: self.config.clone(),
        }
    }

    fn session_lifetime_secs(&self) -> u64 {
        self.max_session_secs
            .unwrap_or(self.refresh_expiration_secs)
    }

    /// When the session of a refresh token ends. A token issued before the
    /// `auth_time` claim existed counts from its own issue time, which no
    /// refresh can move.
    fn session_end(&self, claims: &Claims) -> u64 {
        claims
            .auth_time()
            .unwrap_or(claims.iat)
            .saturating_add(self.session_lifetime_secs())
    }

    /// Claims issued at `now` for `lifetime_secs`. `now` is the reading of
    /// the clock the lifetime was computed from: a second reading could be
    /// a second later, and the token would outlive its session by as much.
    fn claims_at(user: &User, now: u64, lifetime_secs: u64) -> Claims {
        let mut claims = Claims::from_user(user, lifetime_secs);
        claims.iat = now;
        claims.exp = now.saturating_add(lifetime_secs);
        claims
    }

    fn sign_access_token(
        &self,
        user: &User,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<String, JwtError> {
        self.authenticator()
            .generate_token_with_claims(&Self::claims_at(user, now, lifetime_secs))
    }

    /// `issued` is the time of the login (`auth_time`) and the time of this
    /// token (`iat`), in that order.
    fn sign_refresh_token(
        &self,
        user: &User,
        family: &str,
        token_id: &str,
        issued: (u64, u64),
        lifetime_secs: u64,
    ) -> Result<String, JwtError> {
        let (auth_time, now) = issued;
        let mut claims = Self::claims_at(user, now, lifetime_secs)
            .token_type(TOKEN_TYPE_REFRESH)
            .custom(serde_json::json!({
                CLAIM_SESSION_ID: family,
                CLAIM_AUTH_TIME: auth_time,
            }));
        claims.jti = Some(token_id.to_string());
        self.authenticator().generate_token_with_claims(&claims)
    }

    /// Until when a refresh token issued at `now` for `lifetime_secs` passes
    /// validation: what the store keeps its entry for.
    fn accepted_until(&self, now: u64, lifetime_secs: u64) -> u64 {
        now.saturating_add(lifetime_secs)
            .saturating_add(self.config.leeway_secs)
    }

    /// Start a session at `now`: sign its first refresh token and record
    /// it. Returns the token and its lifetime in seconds.
    fn start_session(&self, user: &User, now: u64) -> Result<(String, u64), JwtError> {
        let lifetime = self
            .refresh_expiration_secs
            .min(self.session_lifetime_secs());
        let family = refresh::random_id();
        let token_id = refresh::random_id();
        let token = self.sign_refresh_token(user, &family, &token_id, (now, now), lifetime)?;
        if let Some(store) = &self.refresh_store {
            store.start(
                &family,
                &token_id,
                user.get_username(),
                self.accepted_until(now, lifetime),
            )?;
        }
        Ok((token, lifetime))
    }

    /// Generate an access token.
    pub fn generate_token(&self, user: &User) -> Result<String, JwtError> {
        let authenticator = self.authenticator();
        authenticator.generate_token(user)
    }

    /// Generate the refresh token of a new session.
    ///
    /// The token carries `token_type = "refresh"`, the configured issuer and
    /// audience, the user's roles and authorities, an identifier of its own
    /// (`jti`), the identifier of the session (`sid`) and the time of the
    /// login (`auth_time`). It is rejected by
    /// [`JwtAuthenticator::validate_token`] and by the middleware. With a
    /// [`RefreshTokenStore`], the session is recorded there; an error of the
    /// store is returned and no token is issued.
    pub fn generate_refresh_token(&self, user: &User) -> Result<String, JwtError> {
        self.start_session(user, now_secs()).map(|(token, _)| token)
    }

    /// Validate an access token and return claims.
    ///
    /// Refresh tokens are rejected with [`JwtError::WrongTokenType`].
    pub fn validate_token(&self, token: &str) -> Result<Claims, JwtError> {
        let authenticator = self.authenticator();
        authenticator.validate_token(token).map(|td| td.claims)
    }

    /// Validate a refresh token and return claims.
    ///
    /// Access tokens are rejected with [`JwtError::WrongTokenType`]; a token
    /// past its expiry, or whose session has ended, with
    /// [`JwtError::Expired`]. The [`RefreshTokenStore`] is not asked whether
    /// the token was revoked or already used: only an exchange
    /// ([`refresh_tokens_for`](Self::refresh_tokens_for)) tells.
    ///
    /// One case writes to the store: an authentic refresh token past its
    /// expiry ends its session there. The token a session expects is
    /// recorded for as long as it is accepted, so a session that outlives
    /// this token goes on with a token obtained from it: by its owner, who
    /// kept an old one, or by someone who took it. A failure of the store is
    /// then returned as [`JwtError::Store`].
    pub fn validate_refresh_token(&self, token: &str) -> Result<Claims, JwtError> {
        self.check_refresh_token(token)
            .inspect_err(|error| error.report_refresh(None))
    }

    fn check_refresh_token(&self, token: &str) -> Result<Claims, JwtError> {
        let (claims, expired) = self.authenticate_refresh_token(token)?;
        if expired {
            // Same signal as a token presented twice before its expiry: the
            // session it comes from is cut for whoever holds its successor.
            if let (Some(store), Some(family)) = (&self.refresh_store, claims.session_id()) {
                store.revoke_family(family)?;
            }
            return Err(JwtError::Expired);
        }
        if now_secs() >= self.session_end(&claims) {
            return Err(JwtError::Expired);
        }
        Ok(claims)
    }

    /// The claims of an authentic refresh token, and whether it is past its
    /// expiry. The signature and every other claim are verified either way.
    fn authenticate_refresh_token(&self, token: &str) -> Result<(Claims, bool), JwtError> {
        let authenticator = self.authenticator();
        let (claims, expired) = match authenticator.decode_token(token) {
            Ok(data) => (data.claims, false),
            Err(JwtError::Decoding(e)) if matches!(e.kind(), ErrorKind::ExpiredSignature) => {
                (authenticator.decode_expired_token(token)?.claims, true)
            }
            Err(e) => return Err(e),
        };
        if !claims.is_refresh_token() {
            return Err(JwtError::WrongTokenType);
        }
        Ok((claims, expired))
    }

    /// Get the configuration.
    pub fn config(&self) -> &JwtConfig {
        &self.config
    }
}

// =============================================================================
// Token Pair (Access + Refresh)
// =============================================================================

/// Token pair containing access and refresh tokens.
///
/// # Spring Security Equivalent
/// Similar to OAuth2 token response with access_token and refresh_token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPair {
    /// Access token for API authentication
    pub access_token: String,
    /// Refresh token for obtaining new access tokens
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Token type (typically "Bearer")
    pub token_type: String,
    /// Access token expiration in seconds
    pub expires_in: u64,
    /// Refresh token expiration in seconds (if present)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_expires_in: Option<u64>,
}

impl TokenPair {
    /// Create a new token pair.
    pub fn new(access_token: String, expires_in: u64) -> Self {
        Self {
            access_token,
            refresh_token: None,
            token_type: "Bearer".to_string(),
            expires_in,
            refresh_expires_in: None,
        }
    }

    /// Add a refresh token.
    pub fn with_refresh_token(mut self, refresh_token: String, refresh_expires_in: u64) -> Self {
        self.refresh_token = Some(refresh_token);
        self.refresh_expires_in = Some(refresh_expires_in);
        self
    }
}

impl JwtTokenService {
    /// Generate a token pair (access + refresh).
    ///
    /// # Example
    /// ```rust,ignore
    /// let token_pair = token_service.generate_token_pair(&user)?;
    /// println!("Access: {}", token_pair.access_token);
    /// println!("Refresh: {:?}", token_pair.refresh_token);
    /// ```
    pub fn generate_token_pair(&self, user: &User) -> Result<TokenPair, JwtError> {
        let now = now_secs();
        let access_lifetime = self
            .config
            .expiration_secs
            .min(self.session_lifetime_secs());
        let access_token = self.sign_access_token(user, now, access_lifetime)?;
        let (refresh_token, refresh_lifetime) = self.start_session(user, now)?;

        Ok(TokenPair::new(access_token, access_lifetime)
            .with_refresh_token(refresh_token, refresh_lifetime))
    }

    /// Exchange a refresh token for a new pair issued to `user`.
    ///
    /// `user` is the owner of the token as the application knows them now:
    /// read the username with
    /// [`validate_refresh_token`](Self::validate_refresh_token), load the
    /// user again, refuse if the account is gone or disabled, then call this.
    /// The new access token carries the roles and authorities of `user`, not
    /// those the refresh token was issued with.
    ///
    /// Fails with:
    /// - [`JwtError::Decoding`] for a token that is not authentic: forged,
    ///   malformed, or issued for another issuer or audience;
    /// - [`JwtError::WrongTokenType`] for an access token;
    /// - [`JwtError::Expired`] for a token past its expiry, and when the
    ///   session has ended (see
    ///   [`max_session_lifetime`](Self::max_session_lifetime));
    /// - [`JwtError::SubjectMismatch`] when the token was issued to another
    ///   user than `user`;
    /// - with a [`RefreshTokenStore`], [`JwtError::Reused`] when the token was
    ///   already exchanged (the session is revoked),
    ///   [`JwtError::Revoked`] when the store does not know its session, and
    ///   [`JwtError::Store`] when the store failed.
    ///
    /// Answer them the same way, the caller has to log in again, except
    /// [`JwtError::Store`]: nothing was decided and the token may still be
    /// good, so answer 503.
    ///
    /// A token past its expiry also ends its session in the store, as
    /// [`validate_refresh_token`](Self::validate_refresh_token) explains.
    pub fn refresh_tokens_for(
        &self,
        refresh_token: &str,
        user: &User,
    ) -> Result<TokenPair, JwtError> {
        let claims = self.validate_refresh_token(refresh_token)?;
        let exchanged = if claims.sub == user.get_username() {
            self.exchange(&claims, user)
        } else {
            Err(JwtError::SubjectMismatch)
        };
        exchanged.inspect_err(|error| error.report_refresh(Some(&claims.sub)))
    }

    /// Exchange a refresh token for a new pair, for the user described by
    /// the token itself.
    ///
    /// The roles and authorities are copied from the refresh token: a user
    /// who was removed, disabled or demoted since the login keeps
    /// refreshing, with the roles of that day, until the session ends.
    #[deprecated(
        note = "the user is rebuilt from the token, so a removed or demoted user keeps the roles of the login; load the user again and call refresh_tokens_for"
    )]
    pub fn refresh_tokens(&self, refresh_token: &str) -> Result<TokenPair, JwtError> {
        let claims = self.validate_refresh_token(refresh_token)?;

        let user = User::new(claims.sub.clone(), String::new())
            .roles(&claims.roles)
            .authorities(&claims.authorities);

        self.exchange(&claims, &user)
            .inspect_err(|error| error.report_refresh(Some(&claims.sub)))
    }

    /// `claims` are those of a refresh token that
    /// [`validate_refresh_token`](Self::validate_refresh_token) accepted.
    fn exchange(&self, claims: &Claims, user: &User) -> Result<TokenPair, JwtError> {
        let now = now_secs();
        let remaining = self.session_end(claims).saturating_sub(now);
        if remaining == 0 {
            return Err(JwtError::Expired);
        }

        // A token without `sid` or `jti` was issued before the store
        // existed: the store cannot know it.
        let recorded = match &self.refresh_store {
            Some(store) => match (claims.session_id(), claims.jti.as_deref()) {
                (Some(family), Some(presented)) => Some((store, family, presented)),
                _ => return Err(JwtError::Revoked),
            },
            None => None,
        };
        let family = claims
            .session_id()
            .map_or_else(refresh::random_id, str::to_string);
        let token_id = refresh::random_id();

        let access_lifetime = self.config.expiration_secs.min(remaining);
        let refresh_lifetime = self.refresh_expiration_secs.min(remaining);
        let auth_time = claims.auth_time().unwrap_or(claims.iat);
        let access_token = self.sign_access_token(user, now, access_lifetime)?;
        let refresh_token =
            self.sign_refresh_token(user, &family, &token_id, (auth_time, now), refresh_lifetime)?;

        // The store is written last: had signing failed after the rotation,
        // the presented token would be spent with nothing to replace it.
        // Tokens signed for an exchange the store refuses are dropped here.
        if let Some((store, family, presented)) = recorded {
            let expires_at = self.accepted_until(now, refresh_lifetime);
            match store.rotate(family, presented, &token_id, expires_at)? {
                Rotation::Rotated => {}
                Rotation::Reused => {
                    // The store is asked to have done it already. Ending the
                    // session must not depend on every implementation
                    // remembering to.
                    store.revoke_family(family)?;
                    return Err(JwtError::Reused);
                }
                Rotation::Unknown => return Err(JwtError::Revoked),
            }
        }

        Ok(TokenPair::new(access_token, access_lifetime)
            .with_refresh_token(refresh_token, refresh_lifetime))
    }

    /// End the session a refresh token belongs to, at logout for instance.
    ///
    /// None of the refresh tokens of that login can be exchanged afterwards.
    /// Access tokens already issued work until they expire: keep them short.
    ///
    /// A refresh token past its expiry is accepted: ending a session gives
    /// nothing to whoever asks, and the session may have gone on with the
    /// tokens obtained from this one.
    ///
    /// Needs a [`RefreshTokenStore`]; fails with [`JwtError::Store`] without
    /// one, with [`JwtError::WrongTokenType`] for an access token and with
    /// [`JwtError::Decoding`] for a token that is not authentic.
    pub fn revoke_refresh_token(&self, refresh_token: &str) -> Result<(), JwtError> {
        let store = self.store()?;
        let (claims, _) = self.authenticate_refresh_token(refresh_token)?;
        match claims.session_id() {
            Some(family) => store.revoke_family(family),
            // Issued before the store existed: it was never recorded, and an
            // exchange already refuses it.
            None => Ok(()),
        }
    }

    /// End every session of `username`: after a password change, or when the
    /// account is disabled or its roles are reduced.
    ///
    /// Needs a [`RefreshTokenStore`]; fails with [`JwtError::Store`] without
    /// one.
    pub fn revoke_user(&self, username: &str) -> Result<(), JwtError> {
        self.store()?.revoke_user(username)
    }

    fn store(&self) -> Result<&Arc<dyn RefreshTokenStore>, JwtError> {
        self.refresh_store
            .as_ref()
            .ok_or_else(|| JwtError::Store("no refresh token store is configured".into()))
    }
}

// =============================================================================
// Claims Extractor Trait
// =============================================================================

/// Trait for extracting user information from JWT claims.
///
/// Implement this trait to customize how users are built from JWT claims.
///
/// # Example
/// ```rust,ignore
/// struct CustomClaimsExtractor;
///
/// impl ClaimsExtractor for CustomClaimsExtractor {
///     fn extract_user(&self, claims: &Claims) -> Option<User> {
///         // Custom extraction logic
///         Some(User::new(claims.sub.clone(), String::new())
///             .roles(&claims.roles))
///     }
/// }
/// ```
pub trait ClaimsExtractor: Send + Sync {
    /// Extract user from JWT claims.
    fn extract_user(&self, claims: &Claims) -> Option<User>;
}

/// Default claims extractor that maps standard claims to User.
#[derive(Clone, Default)]
pub struct DefaultClaimsExtractor {
    /// Claim name for username (default: "sub")
    username_claim: Option<String>,
    /// Claim name for roles (default: "roles")
    roles_claim: Option<String>,
    /// Claim name for authorities (default: "authorities")
    authorities_claim: Option<String>,
}

impl DefaultClaimsExtractor {
    /// Create a new default claims extractor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set custom username claim name.
    pub fn username_claim(mut self, claim: &str) -> Self {
        self.username_claim = Some(claim.to_string());
        self
    }

    /// Set custom roles claim name.
    pub fn roles_claim(mut self, claim: &str) -> Self {
        self.roles_claim = Some(claim.to_string());
        self
    }

    /// Set custom authorities claim name.
    pub fn authorities_claim(mut self, claim: &str) -> Self {
        self.authorities_claim = Some(claim.to_string());
        self
    }
}

impl ClaimsExtractor for DefaultClaimsExtractor {
    fn extract_user(&self, claims: &Claims) -> Option<User> {
        let username = claims.sub.clone();
        let roles = claims.roles.clone();
        let authorities = claims.authorities.clone();

        Some(
            User::new(username, String::new())
                .roles(&roles)
                .authorities(&authorities),
        )
    }
}

// =============================================================================
// RSA Configuration (added to JwtConfig)
// =============================================================================

impl JwtConfig {
    /// Create a JWT configuration for RS256 with PEM-encoded public key.
    ///
    /// Use this for token verification when you only have the public key.
    /// For another RSA, EC or EdDSA public key, set the matching
    /// [`algorithm`](Self::algorithm). An HMAC algorithm is refused, whatever
    /// the text of the key.
    ///
    /// # Example
    /// ```rust,ignore
    /// let config = JwtConfig::with_rsa_public_key(include_str!("public_key.pem"));
    /// ```
    pub fn with_rsa_public_key(public_key_pem: &str) -> Self {
        Self {
            secret: public_key_pem.to_string(),
            algorithm: Algorithm::RS256,
            issuer: None,
            audience: None,
            expiration_secs: 3600,
            leeway_secs: 0,
            header_prefix: "Bearer ".to_string(),
            header_name: "Authorization".to_string(),
            validate_exp: true,
            asymmetric_key: true,
        }
    }

    /// Check if this config uses RSA algorithm.
    pub fn is_rsa(&self) -> bool {
        matches!(
            self.algorithm,
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512
        )
    }

    /// Check if this config uses HMAC algorithm.
    pub fn is_hmac(&self) -> bool {
        self.algorithm.family() == AlgorithmFamily::Hmac
    }
}

// Enhanced JwtAuthenticator for RSA support
impl JwtAuthenticator {
    /// Validate token with RSA public key.
    ///
    /// [`validate_token`](Self::validate_token) now picks the decoding key
    /// from the configured algorithm, so this is only an alias.
    #[deprecated(
        since = "0.2.4",
        note = "validate_token handles RSA, EC and EdDSA keys; use it instead"
    )]
    pub fn validate_token_rsa(&self, token: &str) -> Result<TokenData<Claims>, JwtError> {
        self.validate_token(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn test_user() -> User {
        User::new("testuser".to_string(), "password".to_string())
            .roles(&["USER".into(), "ADMIN".into()])
            .authorities(&["read".into(), "write".into()])
    }

    #[test]
    fn test_generate_and_validate_token() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough")
            .issuer("test-app")
            .expiration_hours(1);

        let authenticator = JwtAuthenticator::new(config);
        let user = test_user();

        // Generate token
        let token = authenticator.generate_token(&user).unwrap();
        assert!(!token.is_empty());

        // Validate token
        let token_data = authenticator.validate_token(&token).unwrap();
        assert_eq!(token_data.claims.sub, "testuser");
        assert!(token_data.claims.roles.contains(&"USER".to_string()));
        assert!(token_data.claims.roles.contains(&"ADMIN".to_string()));
        assert!(token_data.claims.authorities.contains(&"read".to_string()));
    }

    #[test]
    fn test_invalid_token() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let authenticator = JwtAuthenticator::new(config);

        let result = authenticator.validate_token("invalid-token");
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_secret() {
        let config1 = JwtConfig::new("secret-key-one-that-is-long-enough");
        let config2 = JwtConfig::new("secret-key-two-that-is-long-enough");

        let auth1 = JwtAuthenticator::new(config1);
        let auth2 = JwtAuthenticator::new(config2);

        let token = auth1.generate_token(&test_user()).unwrap();
        let result = auth2.validate_token(&token);
        assert!(result.is_err());
    }

    #[test]
    fn test_claims_from_user() {
        let user = test_user();
        let claims = Claims::from_user(&user, 3600);

        assert_eq!(claims.sub, "testuser");
        assert!(claims.roles.contains(&"USER".to_string()));
        assert!(claims.authorities.contains(&"read".to_string()));
    }

    #[test]
    fn test_token_service() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough").expiration_hours(1);

        let service = JwtTokenService::new(config).refresh_expiration_days(7);
        let user = test_user();

        let access_token = service.generate_token(&user).unwrap();
        let refresh_token = service.generate_refresh_token(&user).unwrap();

        assert!(!access_token.is_empty());
        assert!(!refresh_token.is_empty());
        assert_ne!(access_token, refresh_token);

        let claims = service.validate_token(&access_token).unwrap();
        assert!(claims.is_access_token());
        assert!(!claims.roles.is_empty());

        let refresh_claims = service.validate_refresh_token(&refresh_token).unwrap();
        assert!(refresh_claims.is_refresh_token());
        assert!(refresh_claims.roles.contains(&"ADMIN".to_string()));
    }

    #[test]
    fn refresh_token_is_rejected_as_access_token() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough")
            .issuer("test-app")
            .audience("api");
        let service = JwtTokenService::new(config.clone());
        let refresh_token = service.generate_refresh_token(&test_user()).unwrap();

        assert!(matches!(
            service.validate_token(&refresh_token),
            Err(JwtError::WrongTokenType)
        ));

        let authenticator = JwtAuthenticator::new(config);
        assert!(matches!(
            authenticator.validate_token(&refresh_token),
            Err(JwtError::WrongTokenType)
        ));

        let req = TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {}", refresh_token)))
            .to_srv_request();
        assert!(authenticator.get_user(&req).is_none());
    }

    #[test]
    fn access_token_is_rejected_by_refresh() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let service = JwtTokenService::new(config);
        let access_token = service.generate_token(&test_user()).unwrap();

        assert!(matches!(
            service.validate_refresh_token(&access_token),
            Err(JwtError::WrongTokenType)
        ));
        assert!(matches!(
            service.refresh_tokens_for(&access_token, &test_user()),
            Err(JwtError::WrongTokenType)
        ));
    }

    #[test]
    fn refreshed_access_token_has_the_user_roles_and_config_claims() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough")
            .issuer("test-app")
            .audience("api");
        let service = JwtTokenService::new(config);
        let pair = service.generate_token_pair(&test_user()).unwrap();

        let new_pair = service
            .refresh_tokens_for(&pair.refresh_token.unwrap(), &test_user())
            .unwrap();
        let claims = service.validate_token(&new_pair.access_token).unwrap();
        assert_eq!(claims.iss.as_deref(), Some("test-app"));
        assert_eq!(claims.aud.as_deref(), Some("api"));
        assert!(claims.roles.contains(&"ADMIN".to_string()));
        assert!(claims.authorities.contains(&"write".to_string()));
    }

    #[test]
    fn access_token_works_as_bearer() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let authenticator = JwtAuthenticator::new(config);
        let token = authenticator.generate_token(&test_user()).unwrap();

        let req = TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {}", token)))
            .to_srv_request();
        let user = authenticator.get_user(&req).unwrap();
        assert_eq!(user.get_username(), "testuser");
        assert!(user.has_role("ADMIN"));
    }

    fn legacy_token_without_token_type() -> String {
        let legacy = serde_json::json!({
            "sub": "legacy",
            "exp": now_secs() + 60,
            "iat": now_secs(),
            "roles": ["USER"]
        });
        encode(
            &Header::new(Algorithm::HS256),
            &legacy,
            &EncodingKey::from_secret(b"super-secret-key-that-is-long-enough").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn token_without_token_type_claim_is_rejected_as_access_token() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let authenticator = JwtAuthenticator::new(config);
        let token = legacy_token_without_token_type();

        assert!(matches!(
            authenticator.validate_token(&token),
            Err(JwtError::Decoding(_))
        ));

        let req = TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {}", token)))
            .to_srv_request();
        assert!(authenticator.get_user(&req).is_none());
    }

    #[test]
    fn token_without_token_type_claim_is_rejected_as_refresh_token() {
        let service = JwtTokenService::new(JwtConfig::new("super-secret-key-that-is-long-enough"));
        let token = legacy_token_without_token_type();

        assert!(service.validate_refresh_token(&token).is_err());
        let legacy = User::new("legacy".to_string(), String::new());
        assert!(matches!(
            service.refresh_tokens_for(&token, &legacy),
            Err(JwtError::Decoding(_))
        ));
    }

    #[test]
    fn token_with_future_nbf_is_rejected() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let authenticator = JwtAuthenticator::new(config);

        let mut claims = Claims::new("testuser", 3600);
        claims.nbf = Some(now_secs() + 600);
        let token = authenticator.generate_token_with_claims(&claims).unwrap();

        assert!(authenticator.validate_token(&token).is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough");
        let authenticator = JwtAuthenticator::new(config);

        let mut claims = Claims::new("testuser", 0);
        claims.exp = now_secs().saturating_sub(120);
        let token = authenticator.generate_token_with_claims(&claims).unwrap();

        assert!(authenticator.validate_token(&token).is_err());
    }

    fn sign_json(header: &serde_json::Value, claims: &serde_json::Value, secret: &str) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        ensure_crypto_provider();
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let key = EncodingKey::from_secret(secret.as_bytes()).unwrap();
        let signature =
            jsonwebtoken::crypto::sign(message.as_bytes(), &key, Algorithm::HS256).unwrap();
        format!("{message}.{signature}")
    }

    #[test]
    fn token_with_malformed_dates_or_a_critical_extension_is_rejected() {
        use serde_json::json;
        let secret = "super-secret-key-that-is-long-enough";
        let authenticator = JwtAuthenticator::new(JwtConfig::new(secret));
        let header = json!({"alg": "HS256"});
        let claims = json!({
            "sub": "testuser",
            "exp": now_secs() + 60,
            "nbf": now_secs() - 60,
            "iat": now_secs(),
            "token_type": "access",
        });
        assert!(authenticator
            .validate_token(&sign_json(&header, &claims, secret))
            .is_ok());

        for name in ["exp", "nbf"] {
            for value in [json!("4102444800"), json!(true), json!([4102444800u64])] {
                let mut claims = claims.clone();
                claims[name] = value;
                let token = sign_json(&header, &claims, secret);
                assert!(authenticator.validate_token(&token).is_err(), "{claims}");
            }
        }

        let critical = json!({"alg": "HS256", "crit": ["ext"], "ext": 1});
        assert!(authenticator
            .validate_token(&sign_json(&critical, &claims, secret))
            .is_err());
    }

    #[test]
    fn modulus_size_ignores_leading_zeros() {
        assert_eq!(modulus_bits(&[]), 0);
        assert_eq!(modulus_bits(&[0, 0]), 0);
        assert_eq!(modulus_bits(&[0, 1, 0]), 9);
        assert_eq!(modulus_bits(&[0x80; 256]), 2048);
        assert_eq!(modulus_bits(&[0x7f; 256]), 2047);
    }

    #[test]
    #[should_panic(expected = "at least 32 bytes")]
    fn short_secret_panics() {
        let _ = JwtConfig::new("too-short");
    }

    #[test]
    fn huge_expiration_saturates() {
        let config =
            JwtConfig::new("super-secret-key-that-is-long-enough").expiration_days(u64::MAX);
        assert_eq!(config.expiration_duration(), Duration::from_secs(u64::MAX));
        let claims = Claims::new("testuser", u64::MAX);
        assert_eq!(claims.exp, u64::MAX);
    }

    const RESTRICTED_SECRET: &str = "super-secret-key-that-is-long-enough";

    fn restricted_config() -> JwtConfig {
        JwtConfig::new(RESTRICTED_SECRET)
            .issuer("https://billing.example")
            .audience("billing-api")
    }

    /// A token signed with the shared key, as another service would mint it.
    fn foreign_token(iss: Option<&str>, aud: Option<&str>, token_type: &str) -> String {
        let mut claims = serde_json::json!({
            "sub": "mallory",
            "exp": now_secs() + 60,
            "iat": now_secs(),
            "roles": ["ADMIN"],
            "token_type": token_type
        });
        if let Some(iss) = iss {
            claims["iss"] = iss.into();
        }
        if let Some(aud) = aud {
            claims["aud"] = aud.into();
        }
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(RESTRICTED_SECRET.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn token_without_issuer_or_audience_is_rejected_when_they_are_configured() {
        let authenticator = JwtAuthenticator::new(restricted_config());

        for (iss, aud) in [
            (None, None),
            (Some("https://billing.example"), None),
            (None, Some("billing-api")),
        ] {
            let token = foreign_token(iss, aud, TOKEN_TYPE_ACCESS);
            assert!(
                authenticator.validate_token(&token).is_err(),
                "accepted a token with iss={iss:?} aud={aud:?}"
            );

            let req = TestRequest::default()
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_srv_request();
            assert!(authenticator.get_user(&req).is_none());
        }
    }

    #[test]
    fn token_with_another_issuer_or_audience_is_rejected() {
        let authenticator = JwtAuthenticator::new(restricted_config());

        let other_issuer = foreign_token(
            Some("https://other.example"),
            Some("billing-api"),
            TOKEN_TYPE_ACCESS,
        );
        assert!(authenticator.validate_token(&other_issuer).is_err());

        let other_audience = foreign_token(
            Some("https://billing.example"),
            Some("other-api"),
            TOKEN_TYPE_ACCESS,
        );
        assert!(authenticator.validate_token(&other_audience).is_err());
    }

    #[test]
    fn token_with_configured_issuer_and_audience_is_accepted() {
        let authenticator = JwtAuthenticator::new(restricted_config());

        let foreign = foreign_token(
            Some("https://billing.example"),
            Some("billing-api"),
            TOKEN_TYPE_ACCESS,
        );
        assert_eq!(
            authenticator.validate_token(&foreign).unwrap().claims.sub,
            "mallory"
        );

        // Tokens minted by the authenticator carry both claims.
        let own = authenticator.generate_token(&test_user()).unwrap();
        assert!(authenticator.validate_token(&own).is_ok());
    }

    #[test]
    fn custom_claims_get_the_configured_issuer_and_audience() {
        let authenticator = JwtAuthenticator::new(restricted_config());
        let claims = Claims::from_user(&test_user(), 3600)
            .custom(serde_json::json!({ "tenant_id": "acme" }));

        let token = authenticator.generate_token_with_claims(&claims).unwrap();
        let validated = authenticator.validate_token(&token).unwrap().claims;

        assert_eq!(validated.iss.as_deref(), Some("https://billing.example"));
        assert_eq!(validated.aud.as_deref(), Some("billing-api"));
        assert_eq!(
            validated.custom.as_ref().and_then(|c| c.get("tenant_id")),
            Some(&serde_json::json!("acme"))
        );
    }

    #[test]
    fn custom_claims_keep_an_issuer_or_audience_set_explicitly() {
        let authenticator = JwtAuthenticator::new(restricted_config());
        let other_issuer = JwtAuthenticator::new(
            JwtConfig::new(RESTRICTED_SECRET)
                .issuer("https://other.example")
                .audience("billing-api"),
        );
        let other_audience = JwtAuthenticator::new(
            JwtConfig::new(RESTRICTED_SECRET)
                .issuer("https://billing.example")
                .audience("other-api"),
        );

        let claims = Claims::new("testuser", 3600).issuer("https://other.example");
        let token = authenticator.generate_token_with_claims(&claims).unwrap();
        assert!(authenticator.validate_token(&token).is_err());
        assert!(other_issuer.validate_token(&token).is_ok());

        let claims = Claims::new("testuser", 3600).audience("other-api");
        let token = authenticator.generate_token_with_claims(&claims).unwrap();
        assert!(authenticator.validate_token(&token).is_err());
        assert!(other_audience.validate_token(&token).is_ok());
    }

    #[test]
    fn custom_claims_get_no_issuer_or_audience_when_none_is_configured() {
        let authenticator = JwtAuthenticator::new(JwtConfig::new(RESTRICTED_SECRET));

        let token = authenticator
            .generate_token_with_claims(&Claims::new("testuser", 3600))
            .unwrap();
        let validated = authenticator.validate_token(&token).unwrap().claims;

        assert_eq!(validated.iss, None);
        assert_eq!(validated.aud, None);
    }

    #[test]
    fn refresh_token_without_issuer_or_audience_is_rejected_when_they_are_configured() {
        let service = JwtTokenService::new(restricted_config());
        let token = foreign_token(None, None, TOKEN_TYPE_REFRESH);

        assert!(service.validate_refresh_token(&token).is_err());
        let mallory = User::new("mallory".to_string(), String::new());
        assert!(matches!(
            service.refresh_tokens_for(&token, &mallory),
            Err(JwtError::Decoding(_))
        ));

        // A pair minted by the service still refreshes.
        let pair = service.generate_token_pair(&test_user()).unwrap();
        let refresh = pair.refresh_token.expect("pair has a refresh token");
        assert!(service.refresh_tokens_for(&refresh, &test_user()).is_ok());
    }

    mod session {
        use super::*;

        const SECRET: &str = "super-secret-key-that-is-long-enough";
        const HOUR: u64 = 3600;
        const DAY: u64 = 24 * HOUR;

        /// Access tokens of one hour, refresh tokens of 24: the defaults.
        fn service() -> JwtTokenService {
            JwtTokenService::new(JwtConfig::new(SECRET))
        }

        fn with_store() -> (JwtTokenService, Arc<InMemoryRefreshTokenStore>) {
            let store = Arc::new(InMemoryRefreshTokenStore::new());
            (service().refresh_token_store(store.clone()), store)
        }

        fn alice() -> User {
            User::new("alice".to_string(), String::new()).roles(&["USER".into()])
        }

        fn bob() -> User {
            User::new("bob".to_string(), String::new()).roles(&["USER".into()])
        }

        fn refresh_token(pair: &TokenPair) -> &str {
            pair.refresh_token.as_deref().expect("refresh token")
        }

        fn refresh_claims(service: &JwtTokenService, pair: &TokenPair) -> Claims {
            service
                .validate_refresh_token(refresh_token(pair))
                .expect("valid refresh token")
        }

        /// A refresh token of alice whose login was `age` seconds ago and
        /// that expires in `remaining` seconds.
        fn logged_in_ago(service: &JwtTokenService, age: u64, remaining: u64) -> String {
            signed(service, "session", Some("token"), age, remaining)
        }

        fn signed(
            service: &JwtTokenService,
            session: &str,
            token_id: Option<&str>,
            age: u64,
            remaining: u64,
        ) -> String {
            let mut claims = Claims::from_user(&alice(), remaining)
                .token_type(TOKEN_TYPE_REFRESH)
                .custom(serde_json::json!({
                    "sid": session,
                    "auth_time": now_secs() - age,
                }));
            claims.jti = token_id.map(str::to_string);
            JwtAuthenticator::new(service.config().clone())
                .generate_token_with_claims(&claims)
                .unwrap()
        }

        /// A refresh token as 0.5.0 issued them, `age` seconds ago: no
        /// `jti`, `sid` or `auth_time`.
        fn issued_by_an_earlier_version(service: &JwtTokenService, age: u64) -> String {
            let mut claims = Claims::from_user(&alice(), HOUR).token_type(TOKEN_TYPE_REFRESH);
            claims.iat = now_secs() - age;
            JwtAuthenticator::new(service.config().clone())
                .generate_token_with_claims(&claims)
                .unwrap()
        }

        fn seconds_left(claims: &Claims) -> u64 {
            claims.exp.saturating_sub(now_secs())
        }

        fn session_of(service: &JwtTokenService, pair: &TokenPair) -> String {
            refresh_claims(service, pair)
                .session_id()
                .expect("session id")
                .to_string()
        }

        /// A refresh token of alice that expired an hour ago, in the session
        /// `session` that began two hours ago.
        fn expired(service: &JwtTokenService, session: &str) -> String {
            expired_under(service.config(), session)
        }

        fn expired_under(config: &JwtConfig, session: &str) -> String {
            let login = now_secs() - 2 * HOUR;
            let mut claims = Claims::from_user(&alice(), 0)
                .token_type(TOKEN_TYPE_REFRESH)
                .custom(serde_json::json!({ "sid": session, "auth_time": login }));
            claims.jti = Some("spent".to_string());
            claims.iat = login;
            claims.exp = login + HOUR;
            JwtAuthenticator::new(config.clone())
                .generate_token_with_claims(&claims)
                .unwrap()
        }

        #[test]
        fn refresh_does_not_extend_the_session() {
            let service = service();
            // Logged in 23 hours and a half ago: half an hour of session left.
            let token = logged_in_ago(&service, 23 * HOUR + HOUR / 2, HOUR);

            let pair = service.refresh_tokens_for(&token, &alice()).unwrap();

            assert!(pair.refresh_expires_in.unwrap() <= HOUR / 2);
            assert!(seconds_left(&refresh_claims(&service, &pair)) <= HOUR / 2);
            // The access token does not outlive the session either.
            assert!(pair.expires_in <= HOUR / 2);
            let access = service.validate_token(&pair.access_token).unwrap();
            assert!(seconds_left(&access) <= HOUR / 2);
        }

        #[test]
        fn refresh_keeps_the_time_of_the_login() {
            let service = service();
            let token = logged_in_ago(&service, 2 * HOUR, DAY);
            let login = service.validate_refresh_token(&token).unwrap().auth_time();

            let pair = service.refresh_tokens_for(&token, &alice()).unwrap();
            let again = service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .unwrap();

            assert!(login.is_some());
            assert_eq!(refresh_claims(&service, &pair).auth_time(), login);
            assert_eq!(refresh_claims(&service, &again).auth_time(), login);
            // 22 hours of session are left, however often it is refreshed.
            assert!(again.refresh_expires_in.unwrap() <= 22 * HOUR);
        }

        #[test]
        fn ended_session_cannot_be_refreshed() {
            let service = service();
            // Still an hour before `exp`, as if a longer session had been
            // configured when it was issued.
            let token = logged_in_ago(&service, 25 * HOUR, HOUR);

            assert!(matches!(
                service.validate_refresh_token(&token),
                Err(JwtError::Expired)
            ));
            assert!(matches!(
                service.refresh_tokens_for(&token, &alice()),
                Err(JwtError::Expired)
            ));
        }

        #[test]
        fn max_session_lifetime_lets_refreshes_extend_the_session_up_to_it() {
            let service = service()
                .refresh_expiration_days(7)
                .max_session_lifetime(Duration::from_secs(30 * DAY));

            let pair = service
                .refresh_tokens_for(&logged_in_ago(&service, DAY, HOUR), &alice())
                .unwrap();
            assert_eq!(pair.refresh_expires_in, Some(7 * DAY));
            assert!(seconds_left(&refresh_claims(&service, &pair)) > 6 * DAY);

            let pair = service
                .refresh_tokens_for(&logged_in_ago(&service, 29 * DAY, HOUR), &alice())
                .unwrap();
            assert!(pair.refresh_expires_in.unwrap() <= DAY);
            assert!(seconds_left(&refresh_claims(&service, &pair)) <= DAY);

            assert!(matches!(
                service.refresh_tokens_for(&logged_in_ago(&service, 30 * DAY, HOUR), &alice()),
                Err(JwtError::Expired)
            ));
        }

        #[test]
        fn tokens_of_a_login_do_not_outlive_a_short_session() {
            let service = service().max_session_lifetime(Duration::from_secs(600));

            let pair = service.generate_token_pair(&alice()).unwrap();

            assert_eq!(pair.expires_in, 600);
            assert_eq!(pair.refresh_expires_in, Some(600));
            let access = service.validate_token(&pair.access_token).unwrap();
            assert!(seconds_left(&access) <= 600);
            assert!(seconds_left(&refresh_claims(&service, &pair)) <= 600);
        }

        #[test]
        #[should_panic(expected = "max_session_lifetime must be at least one second")]
        fn session_shorter_than_a_second_is_refused() {
            let _ = service().max_session_lifetime(Duration::from_millis(999));
        }

        #[test]
        fn refresh_token_names_itself_and_its_session() {
            let service = service();
            let before = now_secs();
            let first = refresh_claims(&service, &service.generate_token_pair(&alice()).unwrap());
            let other_login =
                refresh_claims(&service, &service.generate_token_pair(&alice()).unwrap());

            assert_eq!(first.jti.as_deref().map(str::len), Some(32));
            assert_eq!(first.session_id().map(str::len), Some(32));
            assert!(first.auth_time().is_some_and(|at| at >= before));
            assert_ne!(first.session_id(), other_login.session_id());
            assert_ne!(first.jti, other_login.jti);

            let token = service.generate_refresh_token(&alice()).unwrap();
            let login = service.validate_refresh_token(&token).unwrap();
            let pair = service.refresh_tokens_for(&token, &alice()).unwrap();
            let refreshed = refresh_claims(&service, &pair);
            assert_eq!(refreshed.session_id(), login.session_id());
            assert_ne!(refreshed.jti, login.jti);
        }

        #[test]
        fn token_of_an_earlier_version_counts_from_its_issue_time() {
            let service = service();
            let token = issued_by_an_earlier_version(&service, 23 * HOUR + HOUR / 2);
            let issued = service.validate_refresh_token(&token).unwrap().iat;

            let pair = service.refresh_tokens_for(&token, &alice()).unwrap();
            let refreshed = refresh_claims(&service, &pair);

            assert!(pair.refresh_expires_in.unwrap() <= HOUR / 2);
            assert_eq!(refreshed.auth_time(), Some(issued));
            assert!(refreshed.session_id().is_some());
            assert!(refreshed.jti.is_some());

            assert!(matches!(
                service.refresh_tokens_for(
                    &issued_by_an_earlier_version(&service, 24 * HOUR),
                    &alice()
                ),
                Err(JwtError::Expired)
            ));
        }

        #[test]
        fn refreshed_tokens_carry_the_roles_of_the_user_given() {
            let service = service();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let demoted = User::new("alice".to_string(), String::new()).roles(&["GUEST".into()]);

            let pair = service
                .refresh_tokens_for(refresh_token(&pair), &demoted)
                .unwrap();

            let access = service.validate_token(&pair.access_token).unwrap();
            assert_eq!(access.roles, ["GUEST"]);
            assert_eq!(refresh_claims(&service, &pair).roles, ["GUEST"]);
        }

        #[test]
        fn refresh_for_another_user_is_refused_and_uses_nothing() {
            let (service, _store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &bob()),
                Err(JwtError::SubjectMismatch)
            ));
            // The token was not exchanged: its owner can still use it.
            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
        }

        #[test]
        fn refresh_tokens_are_exchanged_in_chain() {
            let (service, store) = with_store();
            let first = service.generate_token_pair(&alice()).unwrap();
            let second = service
                .refresh_tokens_for(refresh_token(&first), &alice())
                .unwrap();
            let third = service
                .refresh_tokens_for(refresh_token(&second), &alice())
                .unwrap();

            assert!(service.validate_token(&third.access_token).is_ok());
            assert_eq!(store.len(), 1);
        }

        #[test]
        fn exchanged_refresh_token_ends_the_session() {
            let (service, store) = with_store();
            let first = service.generate_token_pair(&alice()).unwrap();
            let second = service
                .refresh_tokens_for(refresh_token(&first), &alice())
                .unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&first), &alice()),
                Err(JwtError::Reused)
            ));
            // Whoever got the second pair, thief or owner, is out too.
            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&second), &alice()),
                Err(JwtError::Revoked)
            ));
            assert!(store.is_empty());
        }

        #[test]
        fn session_the_store_does_not_know_is_refused() {
            let (service, _store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();

            // Another instance, or the same one after a restart.
            let (elsewhere, _other_store) = with_store();
            assert!(matches!(
                elsewhere.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Revoked)
            ));
            // Issued before any store was configured.
            let stateless = self::service().generate_token_pair(&alice()).unwrap();
            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&stateless), &alice()),
                Err(JwtError::Revoked)
            ));
            let earlier = issued_by_an_earlier_version(&service, HOUR);
            assert!(matches!(
                service.refresh_tokens_for(&earlier, &alice()),
                Err(JwtError::Revoked)
            ));
        }

        #[test]
        fn token_without_an_identifier_is_refused_and_spends_nothing() {
            let (service, _store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let session = refresh_claims(&service, &pair)
                .session_id()
                .expect("session id")
                .to_string();

            let unnamed = signed(&service, &session, None, 0, HOUR);
            assert!(matches!(
                service.refresh_tokens_for(&unnamed, &alice()),
                Err(JwtError::Revoked)
            ));
            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
        }

        /// Keeps the expiry the service asks the store to record.
        #[derive(Default)]
        struct Recording {
            expiries: std::sync::Mutex<Vec<u64>>,
        }

        impl RefreshTokenStore for Recording {
            fn start(&self, _: &str, _: &str, _: &str, expires_at: u64) -> Result<(), JwtError> {
                self.expiries.lock().unwrap().push(expires_at);
                Ok(())
            }

            fn rotate(
                &self,
                _: &str,
                _: &str,
                _: &str,
                expires_at: u64,
            ) -> Result<Rotation, JwtError> {
                self.expiries.lock().unwrap().push(expires_at);
                Ok(Rotation::Rotated)
            }

            fn revoke_family(&self, _: &str) -> Result<(), JwtError> {
                Ok(())
            }

            fn revoke_user(&self, _: &str) -> Result<(), JwtError> {
                Ok(())
            }
        }

        #[test]
        fn store_keeps_an_entry_as_long_as_its_token_is_accepted() {
            let store = Arc::new(Recording::default());
            let service = JwtTokenService::new(JwtConfig::new(SECRET).leeway_secs(30))
                .refresh_expiration_days(7)
                .max_session_lifetime(Duration::from_secs(30 * DAY))
                .refresh_token_store(store.clone());

            let before = now_secs();
            service.generate_token_pair(&alice()).unwrap();
            // A day of session is left: the next token lasts a day, not seven.
            let token = logged_in_ago(&service, 29 * DAY, HOUR);
            service.refresh_tokens_for(&token, &alice()).unwrap();
            let after = now_secs();

            let expiries = store.expiries.lock().unwrap().clone();
            assert_eq!(expiries.len(), 2);
            assert!((before + 7 * DAY + 30..=after + 7 * DAY + 30).contains(&expiries[0]));
            assert!((before + DAY + 30..=after + DAY + 30).contains(&expiries[1]));
        }

        #[test]
        fn logout_revokes_the_session_and_no_other() {
            let (service, store) = with_store();
            let phone = service.generate_token_pair(&alice()).unwrap();
            let laptop = service.generate_token_pair(&alice()).unwrap();

            service.revoke_refresh_token(refresh_token(&phone)).unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&phone), &alice()),
                Err(JwtError::Revoked)
            ));
            assert!(service
                .refresh_tokens_for(refresh_token(&laptop), &alice())
                .is_ok());
            assert_eq!(store.len(), 1);
        }

        #[test]
        fn revoking_a_user_ends_all_their_sessions() {
            let (service, _store) = with_store();
            let phone = service.generate_token_pair(&alice()).unwrap();
            let laptop = service.generate_token_pair(&alice()).unwrap();
            let other = service.generate_token_pair(&bob()).unwrap();

            service.revoke_user("alice").unwrap();

            for pair in [&phone, &laptop] {
                assert!(matches!(
                    service.refresh_tokens_for(refresh_token(pair), &alice()),
                    Err(JwtError::Revoked)
                ));
            }
            assert!(service
                .refresh_tokens_for(refresh_token(&other), &bob())
                .is_ok());
        }

        #[test]
        fn only_a_refresh_token_revokes() {
            let (service, store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.revoke_refresh_token(&pair.access_token),
                Err(JwtError::WrongTokenType)
            ));
            assert!(service.revoke_refresh_token("not a token").is_err());
            assert_eq!(store.len(), 1);
            // Never recorded: nothing to revoke, and no error.
            let earlier = issued_by_an_earlier_version(&service, HOUR);
            assert!(service.revoke_refresh_token(&earlier).is_ok());
            assert_eq!(store.len(), 1);
        }

        #[test]
        fn revocation_needs_a_store() {
            let service = service();
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.revoke_refresh_token(refresh_token(&pair)),
                Err(JwtError::Store(_))
            ));
            assert!(matches!(
                service.revoke_user("alice"),
                Err(JwtError::Store(_))
            ));
        }

        /// Nothing records the token without a store: this is the limit the
        /// guide states.
        #[test]
        fn without_a_store_a_refresh_token_is_exchanged_as_often_as_presented() {
            let service = service();
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
        }

        #[test]
        fn full_store_refuses_the_login() {
            let store = Arc::new(InMemoryRefreshTokenStore::new().maximum_entries(1));
            let service = service().refresh_token_store(store.clone());
            service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.generate_token_pair(&bob()),
                Err(JwtError::Store(_))
            ));
            assert!(matches!(
                service.generate_refresh_token(&bob()),
                Err(JwtError::Store(_))
            ));
            assert_eq!(store.len(), 1);
        }

        /// A store whose backend is down.
        struct Unreachable;

        impl RefreshTokenStore for Unreachable {
            fn start(&self, _: &str, _: &str, _: &str, _: u64) -> Result<(), JwtError> {
                Ok(())
            }

            fn rotate(&self, _: &str, _: &str, _: &str, _: u64) -> Result<Rotation, JwtError> {
                Err(JwtError::Store("connection refused".into()))
            }

            fn revoke_family(&self, _: &str) -> Result<(), JwtError> {
                Err(JwtError::Store("connection refused".into()))
            }

            fn revoke_user(&self, _: &str) -> Result<(), JwtError> {
                Err(JwtError::Store("connection refused".into()))
            }
        }

        #[test]
        fn failing_store_refuses_the_refresh_and_reports_the_revocation() {
            let service = service().refresh_token_store(Arc::new(Unreachable));
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Store(_))
            ));
            assert!(matches!(
                service.revoke_refresh_token(refresh_token(&pair)),
                Err(JwtError::Store(_))
            ));
            assert!(matches!(
                service.revoke_user("alice"),
                Err(JwtError::Store(_))
            ));
        }

        #[test]
        fn refresh_token_past_its_expiry_is_refused_as_expired() {
            let service = service();
            let token = expired(&service, "session");

            assert!(matches!(
                service.validate_refresh_token(&token),
                Err(JwtError::Expired)
            ));
            assert!(matches!(
                service.refresh_tokens_for(&token, &alice()),
                Err(JwtError::Expired)
            ));
        }

        /// The owner comes back with a token that has expired, while a copy
        /// of it was exchanged and keeps the session alive.
        #[test]
        fn expired_refresh_token_ends_the_session_that_outlived_it() {
            let (service, store) = with_store();
            let kept_alive = service.generate_token_pair(&alice()).unwrap();
            let other = service.generate_token_pair(&alice()).unwrap();
            let token = expired(&service, &session_of(&service, &kept_alive));

            assert!(matches!(
                service.validate_refresh_token(&token),
                Err(JwtError::Expired)
            ));

            assert_eq!(store.len(), 1);
            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&kept_alive), &alice()),
                Err(JwtError::Revoked)
            ));
            assert!(service
                .refresh_tokens_for(refresh_token(&other), &alice())
                .is_ok());
        }

        #[test]
        fn exchange_of_an_expired_refresh_token_ends_its_session() {
            let (service, store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let token = expired(&service, &session_of(&service, &pair));

            assert!(matches!(
                service.refresh_tokens_for(&token, &alice()),
                Err(JwtError::Expired)
            ));
            assert!(store.is_empty());
        }

        #[test]
        fn logout_takes_a_refresh_token_that_is_no_longer_accepted() {
            let (service, store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let token = expired(&service, &session_of(&service, &pair));

            service.revoke_refresh_token(&token).unwrap();

            assert!(store.is_empty());
            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Revoked)
            ));
            // A session that has ended: nothing is left to end, and no error.
            let ended = logged_in_ago(&service, 25 * HOUR, HOUR);
            assert!(service.revoke_refresh_token(&ended).is_ok());
        }

        #[test]
        fn expired_token_that_is_not_authentic_ends_nothing() {
            let store = Arc::new(InMemoryRefreshTokenStore::new());
            let config = JwtConfig::new(SECRET).issuer("auth.example");
            let service = JwtTokenService::new(config).refresh_token_store(store.clone());
            let pair = service.generate_token_pair(&alice()).unwrap();
            let session = session_of(&service, &pair);

            let forged = expired_under(
                &JwtConfig::new("a-different-test-key-of-32-bytes-or-more").issuer("auth.example"),
                &session,
            );
            let of_another_issuer =
                expired_under(&JwtConfig::new(SECRET).issuer("someone.else"), &session);
            let without_issuer = expired_under(&JwtConfig::new(SECRET), &session);

            for token in [&forged, &of_another_issuer, &without_issuer] {
                assert!(matches!(
                    service.validate_refresh_token(token),
                    Err(JwtError::Decoding(_))
                ));
                assert!(matches!(
                    service.revoke_refresh_token(token),
                    Err(JwtError::Decoding(_))
                ));
            }
            assert_eq!(store.len(), 1);
            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
        }

        #[test]
        fn expired_access_token_is_not_taken_for_a_refresh_token() {
            let (service, store) = with_store();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let mut claims = Claims::from_user(&alice(), 0)
                .custom(serde_json::json!({ "sid": session_of(&service, &pair) }));
            claims.exp = now_secs() - HOUR;
            let access = JwtAuthenticator::new(service.config().clone())
                .generate_token_with_claims(&claims)
                .unwrap();

            assert!(matches!(
                service.validate_refresh_token(&access),
                Err(JwtError::WrongTokenType)
            ));
            assert!(matches!(
                service.revoke_refresh_token(&access),
                Err(JwtError::WrongTokenType)
            ));
            assert_eq!(store.len(), 1);
        }

        #[test]
        fn failing_store_is_reported_for_an_expired_refresh_token() {
            let service = service().refresh_token_store(Arc::new(Unreachable));

            assert!(matches!(
                service.validate_refresh_token(&expired(&service, "session")),
                Err(JwtError::Store(_))
            ));

            // Issued before sessions were recorded: the store is not asked.
            let mut claims = Claims::from_user(&alice(), 0).token_type(TOKEN_TYPE_REFRESH);
            claims.exp = now_secs() - HOUR;
            let unrecorded = JwtAuthenticator::new(service.config().clone())
                .generate_token_with_claims(&claims)
                .unwrap();
            assert!(matches!(
                service.validate_refresh_token(&unrecorded),
                Err(JwtError::Expired)
            ));
        }

        #[test]
        fn session_ends_even_when_expiry_is_not_validated() {
            let service =
                JwtTokenService::new(JwtConfig::new(SECRET).dangerous_disable_exp_validation());

            // Past its expiry in a session that goes on: accepted, since
            // that check is off.
            assert!(service
                .validate_refresh_token(&expired(&service, "session"))
                .is_ok());
            // The end of the session does not depend on it.
            assert!(matches!(
                service.validate_refresh_token(&logged_in_ago(&service, 25 * HOUR, HOUR)),
                Err(JwtError::Expired)
            ));
        }

        /// A store that reports a reuse and leaves the session in place.
        #[derive(Default)]
        struct Forgetful {
            revoked: std::sync::Mutex<Vec<String>>,
            down: bool,
        }

        impl RefreshTokenStore for Forgetful {
            fn start(&self, _: &str, _: &str, _: &str, _: u64) -> Result<(), JwtError> {
                Ok(())
            }

            fn rotate(&self, _: &str, _: &str, _: &str, _: u64) -> Result<Rotation, JwtError> {
                Ok(Rotation::Reused)
            }

            fn revoke_family(&self, family: &str) -> Result<(), JwtError> {
                if self.down {
                    return Err(JwtError::Store("connection refused".into()));
                }
                self.revoked.lock().unwrap().push(family.to_string());
                Ok(())
            }

            fn revoke_user(&self, _: &str) -> Result<(), JwtError> {
                Ok(())
            }
        }

        #[test]
        fn reused_token_ends_its_session_whatever_the_store_did() {
            let store = Arc::new(Forgetful::default());
            let service = service().refresh_token_store(store.clone());
            let pair = service.generate_token_pair(&alice()).unwrap();
            let session = session_of(&service, &pair);

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Reused)
            ));
            assert_eq!(*store.revoked.lock().unwrap(), [session]);
        }

        #[test]
        fn reuse_is_reported_once_the_session_is_ended() {
            let store = Arc::new(Forgetful {
                down: true,
                ..Forgetful::default()
            });
            let service = service().refresh_token_store(store);
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Store(_))
            ));
        }

        /// A store whose backend fails at the first exchange.
        #[derive(Default)]
        struct FailsOnce {
            store: InMemoryRefreshTokenStore,
            failed: std::sync::atomic::AtomicBool,
        }

        impl RefreshTokenStore for FailsOnce {
            fn start(
                &self,
                family: &str,
                token_id: &str,
                username: &str,
                expires_at: u64,
            ) -> Result<(), JwtError> {
                self.store.start(family, token_id, username, expires_at)
            }

            fn rotate(
                &self,
                family: &str,
                token_id: &str,
                next_token_id: &str,
                expires_at: u64,
            ) -> Result<Rotation, JwtError> {
                if !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    return Err(JwtError::Store("timeout".into()));
                }
                self.store
                    .rotate(family, token_id, next_token_id, expires_at)
            }

            fn revoke_family(&self, family: &str) -> Result<(), JwtError> {
                self.store.revoke_family(family)
            }

            fn revoke_user(&self, username: &str) -> Result<(), JwtError> {
                self.store.revoke_user(username)
            }
        }

        #[test]
        fn refresh_the_store_could_not_record_spends_nothing() {
            let service = service().refresh_token_store(Arc::new(FailsOnce::default()));
            let pair = service.generate_token_pair(&alice()).unwrap();

            assert!(matches!(
                service.refresh_tokens_for(refresh_token(&pair), &alice()),
                Err(JwtError::Store(_))
            ));
            assert!(service
                .refresh_tokens_for(refresh_token(&pair), &alice())
                .is_ok());
        }

        #[test]
        fn tokens_are_dated_from_the_time_they_are_given() {
            let claims = JwtTokenService::claims_at(&alice(), 1_000, 60);
            assert_eq!((claims.iat, claims.exp), (1_000, 1_060));
            assert_eq!(
                JwtTokenService::claims_at(&alice(), u64::MAX, 60).exp,
                u64::MAX
            );

            let service = service();
            let authenticator = JwtAuthenticator::new(service.config().clone());
            let access = service.sign_access_token(&alice(), 1_000, 60).unwrap();
            let access = authenticator.decode_expired_token(&access).unwrap().claims;
            assert_eq!((access.iat, access.exp), (1_000, 1_060));

            let refresh = service
                .sign_refresh_token(&alice(), "session", "token", (500, 1_000), 60)
                .unwrap();
            let refresh = authenticator.decode_expired_token(&refresh).unwrap().claims;
            assert_eq!(
                (refresh.auth_time(), refresh.iat, refresh.exp),
                (Some(500), 1_000, 1_060)
            );
        }

        #[test]
        fn pair_of_a_login_is_dated_from_one_reading_of_the_clock() {
            let service = service();
            let pair = service.generate_token_pair(&alice()).unwrap();
            let refresh = refresh_claims(&service, &pair);
            let access = service.validate_token(&pair.access_token).unwrap();

            assert_eq!(refresh.auth_time(), Some(refresh.iat));
            assert_eq!(access.iat, refresh.iat);
            assert_eq!(access.exp, access.iat + HOUR);
            assert_eq!(refresh.exp, refresh.iat + DAY);
        }

        #[test]
        fn refreshed_tokens_expire_when_the_session_ends_to_the_second() {
            let service = service();
            let token = logged_in_ago(&service, 23 * HOUR, HOUR);
            let login = service
                .validate_refresh_token(&token)
                .unwrap()
                .auth_time()
                .expect("auth_time");

            let pair = service.refresh_tokens_for(&token, &alice()).unwrap();

            assert_eq!(refresh_claims(&service, &pair).exp, login + DAY);
            assert_eq!(
                service.validate_token(&pair.access_token).unwrap().exp,
                login + DAY
            );
        }

        #[test]
        #[allow(deprecated)]
        fn deprecated_refresh_copies_the_roles_of_the_token_under_the_same_rules() {
            let (service, _store) = with_store();
            let first = service.generate_token_pair(&alice()).unwrap();

            let second = service.refresh_tokens(refresh_token(&first)).unwrap();
            let access = service.validate_token(&second.access_token).unwrap();
            assert_eq!(access.sub, "alice");
            assert_eq!(access.roles, ["USER"]);

            assert!(matches!(
                service.refresh_tokens(refresh_token(&first)),
                Err(JwtError::Reused)
            ));
            assert!(matches!(
                service.refresh_tokens(&logged_in_ago(&service, 25 * HOUR, HOUR)),
                Err(JwtError::Expired)
            ));
            assert!(matches!(
                service.refresh_tokens(&first.access_token),
                Err(JwtError::WrongTokenType)
            ));
        }
    }

    #[test]
    fn rsa_config_does_not_verify_with_hmac() {
        let hmac = JwtAuthenticator::new(JwtConfig::new("super-secret-key-that-is-long-enough"));
        let token = hmac.generate_token(&test_user()).unwrap();

        // Not a valid PEM: the RSA path must fail closed instead of falling
        // back to treating the PEM text as an HMAC secret.
        let rsa = JwtAuthenticator::new(JwtConfig::with_rsa_public_key("not a pem"));
        assert!(rsa.config().is_rsa());
        assert!(rsa.validate_token(&token).is_err());
    }

    mod key_and_algorithm {
        use super::*;
        use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
        use rsa::pkcs8::{EncodePublicKey, LineEnding};
        use rsa::RsaPrivateKey;
        use std::panic::{catch_unwind, AssertUnwindSafe};
        use std::sync::OnceLock;

        const SECRET: &str = "super-secret-key-that-is-long-enough";
        const HMAC: [Algorithm; 3] = [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512];
        const ASYMMETRIC: [Algorithm; 9] = [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::ES256,
            Algorithm::ES384,
            Algorithm::EdDSA,
        ];

        fn rsa_key() -> &'static RsaPrivateKey {
            static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
            KEY.get_or_init(|| RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap())
        }

        fn private_pem() -> String {
            rsa_key().to_pkcs1_pem(LineEnding::LF).unwrap().to_string()
        }

        fn public_pem() -> String {
            rsa_key()
                .to_public_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap()
        }

        /// Asserts that neither an authenticator nor a token service can be
        /// built, so no token is validated or issued.
        fn assert_refused(config: JwtConfig) {
            let algorithm = config.algorithm;
            let authenticator =
                catch_unwind(AssertUnwindSafe(|| JwtAuthenticator::new(config.clone())));
            assert!(authenticator.is_err(), "authenticator with {algorithm:?}");
            let service = catch_unwind(AssertUnwindSafe(|| JwtTokenService::new(config)));
            assert!(service.is_err(), "token service with {algorithm:?}");
        }

        #[test]
        fn public_key_is_never_an_hmac_secret() {
            let pkcs1 = rsa_key()
                .to_public_key()
                .to_pkcs1_pem(LineEnding::CRLF)
                .unwrap();
            for pem in [public_pem(), pkcs1] {
                for algorithm in HMAC {
                    assert_refused(JwtConfig::with_rsa_public_key(&pem).algorithm(algorithm));
                    assert_refused(JwtConfig::new(&pem).algorithm(algorithm));
                }
                // HS256 is the default: nothing has to be set wrong.
                assert_refused(JwtConfig::new(&pem));
            }
            assert_refused(JwtConfig::new(&private_pem()));
        }

        #[test]
        fn key_text_given_as_a_public_key_is_never_an_hmac_secret() {
            // Also the way around the minimum length of `JwtConfig::new`.
            for text in ["short", SECRET] {
                for algorithm in HMAC {
                    assert_refused(JwtConfig::with_rsa_public_key(text).algorithm(algorithm));
                }
            }
        }

        #[test]
        fn hmac_secret_is_refused_with_an_asymmetric_algorithm() {
            for algorithm in ASYMMETRIC {
                assert_refused(JwtConfig::new(SECRET).algorithm(algorithm));
            }
        }

        #[test]
        fn hmac_secret_works_with_every_hmac_algorithm() {
            for algorithm in HMAC {
                let service = JwtTokenService::new(JwtConfig::new(SECRET).algorithm(algorithm));
                let token = service.generate_token(&test_user()).unwrap();
                assert_eq!(service.validate_token(&token).unwrap().sub, "testuser");
            }
        }

        #[test]
        fn rsa_keys_sign_and_verify_with_rsa_algorithms() {
            for algorithm in [Algorithm::RS256, Algorithm::RS512, Algorithm::PS256] {
                let signer =
                    JwtAuthenticator::new(JwtConfig::new(&private_pem()).algorithm(algorithm));
                let token = signer.generate_token(&test_user()).unwrap();

                let verifier = JwtAuthenticator::new(
                    JwtConfig::with_rsa_public_key(&public_pem()).algorithm(algorithm),
                );
                let claims = verifier.validate_token(&token).unwrap().claims;
                assert_eq!(claims.sub, "testuser");
            }
        }

        #[test]
        fn short_rsa_key_is_refused() {
            let key = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
            let private = key.to_pkcs1_pem(LineEnding::LF).unwrap().to_string();
            let public = key
                .to_public_key()
                .to_public_key_pem(LineEnding::LF)
                .unwrap();
            for algorithm in [Algorithm::RS256, Algorithm::PS512] {
                assert_refused(JwtConfig::new(&private).algorithm(algorithm));
                assert_refused(JwtConfig::with_rsa_public_key(&public).algorithm(algorithm));
            }
        }

        fn pem(label: &str, prefix: &str, key: &[u8]) -> String {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let mut der: Vec<u8> = (0..prefix.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&prefix[i..i + 2], 16).unwrap())
                .collect();
            der.extend_from_slice(key);
            format!(
                "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
                STANDARD.encode(der)
            )
        }

        /// A new key pair, from the fixed DER prefixes of each kind of key.
        fn key_pair(algorithm: Algorithm) -> (String, String) {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            use jsonwebtoken::jwk::{AlgorithmParameters, Jwk};

            ensure_crypto_provider();
            let (private_prefix, public_prefix) = match algorithm {
                Algorithm::ES256 => (
                    "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420",
                    "3059301306072a8648ce3d020106082a8648ce3d03010703420004",
                ),
                Algorithm::EdDSA => (
                    "302e020100300506032b657004220420",
                    "302a300506032b6570032100",
                ),
                other => panic!("no prefix for {other:?}"),
            };
            let private = pem("PRIVATE KEY", private_prefix, &rand::random::<[u8; 32]>());
            let key = JwtConfig::new(&private)
                .algorithm(algorithm)
                .encoding_key()
                .unwrap();
            let point = match Jwk::from_encoding_key(&key, algorithm).unwrap().algorithm {
                AlgorithmParameters::EllipticCurve(ec) => [ec.x, ec.y].to_vec(),
                AlgorithmParameters::OctetKeyPair(ed) => vec![ed.x],
                other => panic!("unexpected key {other:?}"),
            };
            let point: Vec<u8> = point
                .iter()
                .flat_map(|part| URL_SAFE_NO_PAD.decode(part).unwrap())
                .collect();
            (private, pem("PUBLIC KEY", public_prefix, &point))
        }

        #[test]
        fn elliptic_curve_keys_sign_and_verify() {
            for algorithm in [Algorithm::ES256, Algorithm::EdDSA] {
                let (private, public) = key_pair(algorithm);
                let (_, other_public) = key_pair(algorithm);
                let token = JwtAuthenticator::new(JwtConfig::new(&private).algorithm(algorithm))
                    .generate_token(&test_user())
                    .unwrap();

                let verifier = |pem: &str| {
                    JwtAuthenticator::new(JwtConfig::with_rsa_public_key(pem).algorithm(algorithm))
                };
                let claims = verifier(&public).validate_token(&token).unwrap().claims;
                assert_eq!(claims.sub, "testuser");
                assert!(verifier(&other_public).validate_token(&token).is_err());
            }
        }

        #[test]
        fn rsa_key_does_not_sign_or_verify_with_another_asymmetric_family() {
            for algorithm in [Algorithm::ES256, Algorithm::ES384, Algorithm::EdDSA] {
                let signer =
                    JwtAuthenticator::new(JwtConfig::new(&private_pem()).algorithm(algorithm));
                assert!(signer.generate_token(&test_user()).is_err());

                let token = JwtAuthenticator::new(
                    JwtConfig::new(&private_pem()).algorithm(Algorithm::RS256),
                )
                .generate_token(&test_user())
                .unwrap();
                let verifier = JwtAuthenticator::new(
                    JwtConfig::with_rsa_public_key(&public_pem()).algorithm(algorithm),
                );
                assert!(verifier.validate_token(&token).is_err());
            }
        }
    }
}
