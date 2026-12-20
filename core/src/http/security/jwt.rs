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
//! - Tokens carry a `token_type` claim. The middleware and `validate_token`
//!   accept only `"access"` tokens; `JwtTokenService::refresh_tokens` accepts
//!   only `"refresh"` tokens, so a long-lived refresh token can never be used
//!   as a bearer credential. The claim is required: a token without it
//!   (such as one minted by 0.2) fails validation.
//! - `exp` is required and `nbf` is enforced when present.

use crate::http::security::config::Authenticator;
use crate::http::security::User;
use actix_web::dev::ServiceRequest;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, TokenData, Validation};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Re-export Algorithm for convenience
pub use jsonwebtoken::Algorithm;

/// Minimum length in bytes of an HMAC secret accepted by [`JwtConfig::new`].
pub const MIN_SECRET_LEN: usize = 32;

/// `token_type` claim value of an access token.
pub const TOKEN_TYPE_ACCESS: &str = "access";

/// `token_type` claim value of a refresh token.
pub const TOKEN_TYPE_REFRESH: &str = "refresh";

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
}

impl JwtConfig {
    /// Create a new JWT configuration with HMAC secret.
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
        }
    }

    /// Set the signing algorithm.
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
    /// With expiration disabled, every token ever issued with the current
    /// secret stays valid forever, including leaked or stolen ones, and
    /// refresh tokens lose their only revocation point. Never enable this in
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

    fn encoding_key(&self) -> Result<EncodingKey, JwtError> {
        let bytes = self.secret.as_bytes();
        match self.algorithm {
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
                Ok(EncodingKey::from_secret(bytes))
            }
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512 => EncodingKey::from_rsa_pem(bytes).map_err(JwtError::Encoding),
            Algorithm::ES256 | Algorithm::ES384 => {
                EncodingKey::from_ec_pem(bytes).map_err(JwtError::Encoding)
            }
            Algorithm::EdDSA => EncodingKey::from_ed_pem(bytes).map_err(JwtError::Encoding),
        }
    }

    fn decoding_key(&self) -> Result<DecodingKey, JwtError> {
        let bytes = self.secret.as_bytes();
        match self.algorithm {
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
                Ok(DecodingKey::from_secret(bytes))
            }
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512 => DecodingKey::from_rsa_pem(bytes).map_err(JwtError::Decoding),
            Algorithm::ES256 | Algorithm::ES384 => {
                DecodingKey::from_ec_pem(bytes).map_err(JwtError::Decoding)
            }
            Algorithm::EdDSA => DecodingKey::from_ed_pem(bytes).map_err(JwtError::Decoding),
        }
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
/// let config = JwtConfig::new("a-random-secret-of-at-least-32-bytes")
///     .issuer("my-app")
///     .expiration_hours(24);
///
/// let authenticator = JwtAuthenticator::new(config);
///
/// // Use with SecurityTransform
/// SecurityTransform::new()
///     .config_authenticator(move || authenticator.clone())
///     .config_authorizer(|| /* ... */)
/// ```
#[derive(Clone)]
pub struct JwtAuthenticator {
    config: JwtConfig,
}

impl JwtAuthenticator {
    /// Create a new JWT authenticator.
    pub fn new(config: JwtConfig) -> Self {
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
        let token_data = self.validate_token(&token).ok()?;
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
#[derive(Debug)]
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
}

impl std::fmt::Display for JwtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JwtError::Encoding(e) => write!(f, "JWT encoding error: {}", e),
            JwtError::Decoding(e) => write!(f, "JWT decoding error: {}", e),
            JwtError::Expired => write!(f, "JWT token expired"),
            JwtError::InvalidFormat => write!(f, "Invalid JWT format"),
            JwtError::WrongTokenType => write!(f, "JWT token type not accepted here"),
        }
    }
}

impl std::error::Error for JwtError {}

// =============================================================================
// JWT Token Service (for generating tokens)
// =============================================================================

/// Service for generating and managing JWT tokens.
///
/// # Example
/// ```rust,ignore
/// let token_service = JwtTokenService::new(config);
///
/// // Generate token for user
/// let token = token_service.generate_token(&user)?;
///
/// // Generate refresh token (longer expiration)
/// let refresh_token = token_service.generate_refresh_token(&user)?;
/// ```
#[derive(Clone)]
pub struct JwtTokenService {
    config: JwtConfig,
    refresh_expiration_secs: u64,
}

impl JwtTokenService {
    /// Create a new token service.
    pub fn new(config: JwtConfig) -> Self {
        Self {
            refresh_expiration_secs: config.expiration_secs.saturating_mul(24),
            config,
        }
    }

    /// Set refresh token expiration.
    pub fn refresh_expiration_days(mut self, days: u64) -> Self {
        self.refresh_expiration_secs = days.saturating_mul(86400);
        self
    }

    /// Generate an access token.
    pub fn generate_token(&self, user: &User) -> Result<String, JwtError> {
        let authenticator = JwtAuthenticator::new(self.config.clone());
        authenticator.generate_token(user)
    }

    /// Generate a refresh token.
    ///
    /// The token carries `token_type = "refresh"`, the configured issuer and
    /// audience, and the user's roles and authorities so that
    /// [`refresh_tokens`](Self::refresh_tokens) can mint a new access token
    /// without a user store lookup. It is rejected by
    /// [`JwtAuthenticator::validate_token`] and by the middleware.
    pub fn generate_refresh_token(&self, user: &User) -> Result<String, JwtError> {
        let claims =
            Claims::from_user(user, self.refresh_expiration_secs).token_type(TOKEN_TYPE_REFRESH);
        let authenticator = JwtAuthenticator::new(self.config.clone());
        authenticator.generate_token_with_claims(&claims)
    }

    /// Validate an access token and return claims.
    ///
    /// Refresh tokens are rejected with [`JwtError::WrongTokenType`].
    pub fn validate_token(&self, token: &str) -> Result<Claims, JwtError> {
        let authenticator = JwtAuthenticator::new(self.config.clone());
        authenticator.validate_token(token).map(|td| td.claims)
    }

    /// Validate a refresh token and return claims.
    ///
    /// Access tokens are rejected with [`JwtError::WrongTokenType`].
    pub fn validate_refresh_token(&self, token: &str) -> Result<Claims, JwtError> {
        let authenticator = JwtAuthenticator::new(self.config.clone());
        let claims = authenticator.decode_token(token)?.claims;
        if !claims.is_refresh_token() {
            return Err(JwtError::WrongTokenType);
        }
        Ok(claims)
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
        let access_token = self.generate_token(user)?;
        let refresh_token = self.generate_refresh_token(user)?;

        Ok(TokenPair::new(access_token, self.config.expiration_secs)
            .with_refresh_token(refresh_token, self.refresh_expiration_secs))
    }

    /// Refresh tokens using a valid refresh token.
    ///
    /// Returns a new token pair if the refresh token is valid. Access tokens
    /// are rejected with [`JwtError::WrongTokenType`].
    pub fn refresh_tokens(&self, refresh_token: &str) -> Result<TokenPair, JwtError> {
        let claims = self.validate_refresh_token(refresh_token)?;

        let user = User::new(claims.sub, String::new())
            .roles(&claims.roles)
            .authorities(&claims.authorities);

        self.generate_token_pair(&user)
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
        matches!(
            self.algorithm,
            Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512
        )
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
            service.refresh_tokens(&access_token),
            Err(JwtError::WrongTokenType)
        ));
    }

    #[test]
    fn refreshed_access_token_keeps_roles_and_config_claims() {
        let config = JwtConfig::new("super-secret-key-that-is-long-enough")
            .issuer("test-app")
            .audience("api");
        let service = JwtTokenService::new(config);
        let pair = service.generate_token_pair(&test_user()).unwrap();

        let new_pair = service
            .refresh_tokens(&pair.refresh_token.unwrap())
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
            &EncodingKey::from_secret(b"super-secret-key-that-is-long-enough"),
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
        assert!(service.refresh_tokens(&token).is_err());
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
            &EncodingKey::from_secret(RESTRICTED_SECRET.as_bytes()),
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
        assert!(service.refresh_tokens(&token).is_err());

        // A pair minted by the service still refreshes.
        let pair = service.generate_token_pair(&test_user()).unwrap();
        let refresh = pair.refresh_token.expect("pair has a refresh token");
        assert!(service.refresh_tokens(&refresh).is_ok());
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
}
