//! Remember-Me Authentication.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's Remember-Me authentication with `RememberMeServices`.
//!
//! # Features
//! - Persistent login via cookie
//! - Token signed with HMAC-SHA256 and bound to the user's password hash
//! - Configurable token validity
//!
//! # Security
//! The signing key must be at least 32 bytes from a CSPRNG and must not be
//! committed to source control. Tokens are invalidated by a password change
//! (the signature covers the stored password hash) but not by logout on
//! another device: the library keeps no record of the tokens it issues.
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::remember_me::{RememberMeServices, RememberMeConfig};
//!
//! let remember_me = RememberMeServices::new(
//!     RememberMeConfig::new(&std::env::var("REMEMBER_ME_KEY").expect("REMEMBER_ME_KEY"))
//!         .token_validity_days(14)
//!         .cookie_name("remember-me")
//! );
//!
//! // In login handler
//! async fn login(
//!     session: Session,
//!     form: Form<LoginForm>,
//!     remember_me: Data<RememberMeServices>,
//! ) -> impl Responder {
//!     // Validate credentials...
//!     let user = validate_user(&form.username, &form.password)?;
//!
//!     // Create remember-me cookie if checkbox is checked
//!     if form.is_remember_me() {
//!         let cookie = remember_me.login_success(&user);
//!         return HttpResponse::Ok()
//!             .cookie(cookie)
//!             .body("Logged in with remember-me");
//!     }
//!
//!     HttpResponse::Ok().body("Logged in")
//! }
//!
//! // On later requests, look the user up again so the token is checked
//! // against the current password hash
//! fn auto_login(req: &HttpRequest, remember_me: &RememberMeServices) -> Option<User> {
//!     let cookie = req.cookie(remember_me.cookie_name())?;
//!     remember_me.auto_login(cookie.value(), |username| find_user(username))
//! }
//! ```

use crate::http::security::constant_time::constant_time_eq;
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::User;
use actix_web::cookie::{Cookie, SameSite};
use base64::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// =============================================================================
// Remember-Me Configuration
// =============================================================================

/// Minimum length in bytes of the remember-me signing key.
pub const MIN_KEY_LENGTH: usize = 32;

/// Remember-Me configuration.
///
/// # Spring Security Equivalent
/// Similar to `RememberMeConfigurer` in Spring Security.
#[derive(Clone)]
pub struct RememberMeConfig {
    /// Secret key for token signing
    key: String,
    /// Token validity duration
    token_validity: Duration,
    /// Cookie name
    cookie_name: String,
    /// Cookie path
    cookie_path: String,
    /// Cookie domain (None = current domain)
    cookie_domain: Option<String>,
    /// Cookie secure flag (HTTPS only)
    cookie_secure: bool,
    /// Cookie HTTP only flag
    cookie_http_only: bool,
    /// Cookie SameSite attribute
    cookie_same_site: SameSite,
    /// Parameter name in form for remember-me checkbox
    parameter_name: String,
    /// Whether to always remember (ignore checkbox)
    always_remember: bool,
}

impl RememberMeConfig {
    /// Create a new remember-me configuration with the given secret key.
    ///
    /// The key is the HMAC-SHA256 key that signs tokens. It must be at least
    /// [`MIN_KEY_LENGTH`] bytes long and generated from a CSPRNG.
    ///
    /// # Panics
    /// Panics when the key is shorter than [`MIN_KEY_LENGTH`] bytes: a short
    /// key makes every remember-me cookie forgeable offline.
    pub fn new(key: &str) -> Self {
        assert!(
            key.len() >= MIN_KEY_LENGTH,
            "remember-me key must be at least {MIN_KEY_LENGTH} bytes"
        );
        Self {
            key: key.to_string(),
            token_validity: Duration::from_secs(14 * 24 * 60 * 60), // 14 days
            cookie_name: "remember-me".to_string(),
            cookie_path: "/".to_string(),
            cookie_domain: None,
            cookie_secure: true,
            cookie_http_only: true,
            cookie_same_site: SameSite::Lax,
            parameter_name: "remember-me".to_string(),
            always_remember: false,
        }
    }

    /// Set token validity in days.
    pub fn token_validity_days(mut self, days: u64) -> Self {
        self.token_validity = Duration::from_secs(days * 24 * 60 * 60);
        self
    }

    /// Set token validity in seconds.
    pub fn token_validity_seconds(mut self, seconds: u64) -> Self {
        self.token_validity = Duration::from_secs(seconds);
        self
    }

    /// Set the cookie name.
    pub fn cookie_name(mut self, name: &str) -> Self {
        self.cookie_name = name.to_string();
        self
    }

    /// Set the cookie path.
    pub fn cookie_path(mut self, path: &str) -> Self {
        self.cookie_path = path.to_string();
        self
    }

    /// Set the cookie domain.
    pub fn cookie_domain(mut self, domain: &str) -> Self {
        self.cookie_domain = Some(domain.to_string());
        self
    }

    /// Set whether the cookie requires HTTPS.
    pub fn cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// Set whether the cookie is HTTP only.
    pub fn cookie_http_only(mut self, http_only: bool) -> Self {
        self.cookie_http_only = http_only;
        self
    }

    /// Set the cookie SameSite attribute.
    pub fn cookie_same_site(mut self, same_site: SameSite) -> Self {
        self.cookie_same_site = same_site;
        self
    }

    /// Set the form parameter name for remember-me checkbox.
    ///
    /// This service does not read the form. With form login, give the same
    /// name to `FormLoginConfig::remember_me_parameter` and read the form with
    /// `FormLoginConfig::read_form`.
    pub fn parameter_name(mut self, name: &str) -> Self {
        self.parameter_name = name.to_string();
        self
    }

    /// Set whether to always remember (ignore checkbox).
    pub fn always_remember(mut self, always: bool) -> Self {
        self.always_remember = always;
        self
    }

    /// Get token validity duration.
    pub fn get_token_validity(&self) -> Duration {
        self.token_validity
    }

    /// Get the cookie name.
    pub fn get_cookie_name(&self) -> &str {
        &self.cookie_name
    }

    /// Get the parameter name.
    pub fn get_parameter_name(&self) -> &str {
        &self.parameter_name
    }

    /// Check if always remember is enabled.
    pub fn is_always_remember(&self) -> bool {
        self.always_remember
    }
}

// =============================================================================
// Remember-Me Token
// =============================================================================

/// Remember-Me token structure.
///
/// Token format: `base64(username:expiry_timestamp:signature)` where
/// `signature = hex(HMAC-SHA256(key, username || 0x00 || expiry || 0x00 || password_hash))`.
///
/// Binding the signature to the stored password hash means a password change
/// invalidates every outstanding token for that user, as Spring's
/// `TokenBasedRememberMeServices` does.
#[derive(Clone)]
pub struct RememberMeToken {
    /// Username
    pub username: String,
    /// Expiry timestamp (seconds since UNIX epoch)
    pub expiry: u64,
    /// Token signature (hex-encoded HMAC-SHA256)
    pub signature: String,
}

impl std::fmt::Debug for RememberMeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RememberMeToken")
            .field("username", &self.username)
            .field("expiry", &self.expiry)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

impl RememberMeToken {
    /// Create a new token for the given username, bound to the user's stored
    /// password hash.
    pub fn new(username: &str, validity: Duration, key: &str, password_hash: &str) -> Self {
        let expiry = now_secs().saturating_add(validity.as_secs());
        let signature = Self::compute_signature(username, expiry, key, password_hash);

        Self {
            username: username.to_string(),
            expiry,
            signature,
        }
    }

    fn compute_signature(username: &str, expiry: u64, key: &str, password_hash: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
            .expect("HMAC-SHA256 accepts keys of any length");
        // NUL separators keep the fields unambiguous even when the username
        // contains ':'.
        mac.update(username.as_bytes());
        mac.update(&[0]);
        mac.update(expiry.to_string().as_bytes());
        mac.update(&[0]);
        mac.update(password_hash.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }

    /// Encode token to string.
    pub fn encode(&self) -> String {
        let data = format!("{}:{}:{}", self.username, self.expiry, self.signature);
        BASE64_STANDARD.encode(data.as_bytes())
    }

    /// Decode token from string.
    ///
    /// Decoding does not validate the token; call [`RememberMeToken::validate`].
    pub fn decode(encoded: &str) -> Option<Self> {
        let decoded = BASE64_STANDARD.decode(encoded).ok()?;
        let data = String::from_utf8(decoded).ok()?;

        // Expiry and signature never contain ':', so splitting from the right
        // lets usernames contain ':'.
        let mut parts = data.rsplitn(3, ':');
        let signature = parts.next()?;
        let expiry = parts.next()?;
        let username = parts.next()?;
        if username.is_empty() {
            return None;
        }

        Some(Self {
            username: username.to_string(),
            expiry: expiry.parse().ok()?,
            signature: signature.to_string(),
        })
    }

    /// Validate the token against the signing key and the user's current
    /// password hash.
    pub fn validate(&self, key: &str, password_hash: &str) -> bool {
        if self.is_expired() {
            return false;
        }

        let expected = Self::compute_signature(&self.username, self.expiry, key, password_hash);
        constant_time_eq(self.signature.as_bytes(), expected.as_bytes())
    }

    /// Check if token is expired.
    pub fn is_expired(&self) -> bool {
        now_secs() > self.expiry
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

// =============================================================================
// Remember-Me Services
// =============================================================================

/// Remember-Me authentication services.
///
/// # Spring Security Equivalent
/// Similar to `TokenBasedRememberMeServices` in Spring Security.
///
/// Provides methods for:
/// - Creating remember-me cookies on login
/// - Validating remember-me cookies
/// - Clearing remember-me cookies on logout
#[derive(Clone)]
pub struct RememberMeServices {
    config: RememberMeConfig,
}

impl RememberMeServices {
    /// Create new remember-me services with the given configuration.
    pub fn new(config: RememberMeConfig) -> Self {
        Self { config }
    }

    /// Create a remember-me cookie for successful login.
    ///
    /// # Spring Equivalent
    /// `RememberMeServices.loginSuccess()`
    pub fn login_success(&self, user: &User) -> Cookie<'static> {
        let token = RememberMeToken::new(
            user.get_username(),
            self.config.token_validity,
            &self.config.key,
            user.get_password(),
        );

        self.create_cookie(token.encode())
    }

    /// Validate a remember-me cookie and return the user it belongs to.
    ///
    /// `lookup` loads the current user by username (from the same store the
    /// application authenticates against). The signature is verified against
    /// that user's stored password hash, so a token stops working as soon as
    /// the password changes or the user is deleted.
    ///
    /// The returned user is marked as a remember-me login
    /// ([`User::is_remember_me`]), so `isFullyAuthenticated()` denies it.
    ///
    /// # Spring Equivalent
    /// `RememberMeServices.autoLogin()`
    pub fn auto_login<F>(&self, cookie_value: &str, lookup: F) -> Option<User>
    where
        F: FnOnce(&str) -> Option<User>,
    {
        let refused = |reason| Report::failure(credential::REMEMBER_ME, reason);

        let Some(token) = RememberMeToken::decode(cookie_value) else {
            refused(reason::MALFORMED).emit();
            return None;
        };
        // The name in the cookie is not verified yet: it is only written
        // once the lookup knows it.
        let user = lookup(&token.username).filter(|user| user.get_username() == token.username);
        let Some(user) = user else {
            refused(reason::INVALID_TOKEN).account(None).emit();
            return None;
        };

        if token.validate(&self.config.key, user.get_password()) {
            Report::new(Event::AuthenticationSuccess)
                .credential(credential::REMEMBER_ME)
                .user(user.get_username())
                .emit();
            Some(user.with_remember_me(true))
        } else {
            let reason = if token.is_expired() {
                reason::EXPIRED_TOKEN
            } else {
                reason::INVALID_TOKEN
            };
            refused(reason).user(user.get_username()).emit();
            None
        }
    }

    /// Create a cookie that clears the remember-me token (for logout).
    ///
    /// # Spring Equivalent
    /// `RememberMeServices.logout()`
    pub fn logout(&self) -> Cookie<'static> {
        let mut cookie = Cookie::build(self.config.cookie_name.clone(), "")
            .path(self.config.cookie_path.clone())
            .max_age(actix_web::cookie::time::Duration::ZERO)
            .http_only(self.config.cookie_http_only)
            .same_site(self.config.cookie_same_site);

        if let Some(domain) = &self.config.cookie_domain {
            cookie = cookie.domain(domain.clone());
        }

        if self.config.cookie_secure {
            cookie = cookie.secure(true);
        }

        cookie.finish()
    }

    /// Create a remember-me cookie with the given value.
    fn create_cookie(&self, value: String) -> Cookie<'static> {
        let max_age =
            actix_web::cookie::time::Duration::seconds(self.config.token_validity.as_secs() as i64);

        let mut cookie = Cookie::build(self.config.cookie_name.clone(), value)
            .path(self.config.cookie_path.clone())
            .max_age(max_age)
            .http_only(self.config.cookie_http_only)
            .same_site(self.config.cookie_same_site);

        if let Some(domain) = &self.config.cookie_domain {
            cookie = cookie.domain(domain.clone());
        }

        if self.config.cookie_secure {
            cookie = cookie.secure(true);
        }

        cookie.finish()
    }

    /// Get the cookie name for reading from request.
    pub fn cookie_name(&self) -> &str {
        &self.config.cookie_name
    }

    /// Get the form parameter name.
    pub fn parameter_name(&self) -> &str {
        &self.config.parameter_name
    }

    /// Check if always remember is enabled.
    pub fn is_always_remember(&self) -> bool {
        self.config.always_remember
    }

    /// Get the configuration.
    pub fn config(&self) -> &RememberMeConfig {
        &self.config
    }
}

// =============================================================================
// Remember-Me Error
// =============================================================================

/// Remember-Me related errors.
#[derive(Debug)]
pub enum RememberMeError {
    /// Invalid token format
    InvalidToken,
    /// Token expired
    TokenExpired,
    /// Invalid signature
    InvalidSignature,
    /// User not found
    UserNotFound,
}

impl std::fmt::Display for RememberMeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RememberMeError::InvalidToken => write!(f, "Invalid remember-me token"),
            RememberMeError::TokenExpired => write!(f, "Remember-me token expired"),
            RememberMeError::InvalidSignature => write!(f, "Invalid token signature"),
            RememberMeError::UserNotFound => write!(f, "User not found"),
        }
    }
}

impl std::error::Error for RememberMeError {}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const OTHER_KEY: &str = "fedcba9876543210fedcba9876543210";

    fn test_user() -> User {
        User::new("testuser".to_string(), "hash-of-password".to_string()).roles(&["USER".into()])
    }

    /// Signed by 0.7.0 with `KEY` for `test_user`, valid until 2100.
    const COOKIE_OF_0_7_0: &str = "dGVzdHVzZXI6NDEwMjQ0NDgwMDplNGFkN2VjYTQ4ZmNl\
        YjU5MGM0MzJjMjQ5MTRlZjJmNzViNzI4M2Q5NjdhYTI4NWZhODhjZjUxOTIwN2FkMzRh";
    /// Same, for "test:user" and `LONG_KEY`.
    const LONG_KEY_COOKIE_OF_0_7_0: &str = "dGVzdDp1c2VyOjQxMDI0NDQ4MDA6YzliZjAw\
        NDEzMjIwYTUyNWJjZmFiNzc4Mzg5NjAwZTkyMjM2YjU3MWE3MWU0OGU1ZGM3NTM2YzA3NDMx\
        ZmQ5NQ==";
    /// Longer than a SHA-256 block: HMAC hashes such a key first.
    const LONG_KEY: &str = "not-a-real-key-not-a-real-key-not-a-real-key-\
        not-a-real-key-not-a-real-key-not-a-real-key-";

    fn lookup(username: &str) -> Option<User> {
        (username == "testuser").then(test_user)
    }

    #[test]
    fn test_remember_me_config() {
        let config = RememberMeConfig::new(KEY)
            .token_validity_days(7)
            .cookie_name("my-remember-me")
            .cookie_secure(false)
            .parameter_name("rememberMe");

        assert_eq!(
            config.get_token_validity(),
            Duration::from_secs(7 * 24 * 60 * 60)
        );
        assert_eq!(config.get_cookie_name(), "my-remember-me");
        assert_eq!(config.get_parameter_name(), "rememberMe");
    }

    #[test]
    fn auto_login_marks_the_user_as_remember_me() {
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let cookie = services.login_success(&test_user());
        assert!(!test_user().is_remember_me());
        let user = services.auto_login(cookie.value(), lookup).unwrap();
        assert!(user.is_remember_me());
        assert!(!user.is_fully_authenticated());
    }

    #[test]
    #[should_panic(expected = "at least 32 bytes")]
    fn short_key_is_rejected() {
        let _ = RememberMeConfig::new("secret");
    }

    #[test]
    fn test_token_encode_decode() {
        let token = RememberMeToken::new("test:user", Duration::from_secs(3600), KEY, "hash");
        let encoded = token.encode();

        let decoded = RememberMeToken::decode(&encoded).unwrap();
        assert_eq!(decoded.username, "test:user");
        assert_eq!(decoded.expiry, token.expiry);
        assert_eq!(decoded.signature, token.signature);
        assert!(decoded.validate(KEY, "hash"));
    }

    #[test]
    fn test_token_validation() {
        let token = RememberMeToken::new("testuser", Duration::from_secs(3600), KEY, "hash");

        assert!(token.validate(KEY, "hash"));
        assert!(!token.validate(OTHER_KEY, "hash"));
        assert!(!token.validate(KEY, "new-hash"));
    }

    #[test]
    fn tampered_token_is_rejected() {
        let token = RememberMeToken::new("testuser", Duration::from_secs(3600), KEY, "hash");

        let mut renamed = token.clone();
        renamed.username = "admin".to_string();
        assert!(!renamed.validate(KEY, "hash"));

        let mut extended = token.clone();
        extended.expiry += 3600;
        assert!(!extended.validate(KEY, "hash"));

        let mut forged = token;
        forged.signature = "00".repeat(32);
        assert!(!forged.validate(KEY, "hash"));
    }

    #[test]
    fn cookies_signed_by_0_7_0_are_still_accepted() {
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let user = services.auto_login(COOKIE_OF_0_7_0, lookup).unwrap();
        assert_eq!(user.get_username(), "testuser");

        let long_key = RememberMeServices::new(RememberMeConfig::new(LONG_KEY));
        let lookup_any = |name: &str| Some(User::new(name.into(), "hash-of-password".into()));
        let user = long_key
            .auto_login(LONG_KEY_COOKIE_OF_0_7_0, lookup_any)
            .unwrap();
        assert_eq!(user.get_username(), "test:user");
        assert!(services
            .auto_login(LONG_KEY_COOKIE_OF_0_7_0, lookup_any)
            .is_none());
    }

    #[test]
    fn altered_cookies_signed_by_0_7_0_are_refused() {
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let lookup_any = |name: &str| Some(User::new(name.into(), "hash-of-password".into()));
        let original = RememberMeToken::decode(COOKIE_OF_0_7_0).unwrap();
        assert!(services
            .auto_login(&original.encode(), lookup_any)
            .is_some());

        let mut renamed = original.clone();
        renamed.username = "admin".into();
        let mut extended = original.clone();
        extended.expiry += 1;
        let mut last_digit = original.clone();
        assert_eq!(last_digit.signature.pop(), Some('a'));
        last_digit.signature.push('b');
        let mut truncated = original.clone();
        truncated.signature.pop();
        let mut unsigned = original;
        unsigned.signature.clear();
        for altered in [renamed, extended, last_digit, truncated, unsigned] {
            assert!(
                services.auto_login(&altered.encode(), lookup_any).is_none(),
                "{}:{}:{}",
                altered.username,
                altered.expiry,
                altered.signature
            );
        }
    }

    #[test]
    fn test_token_expiry() {
        let token = RememberMeToken {
            username: "testuser".to_string(),
            expiry: 1,
            signature: RememberMeToken::compute_signature("testuser", 1, KEY, "hash"),
        };

        assert!(token.is_expired());
        assert!(!token.validate(KEY, "hash"));
    }

    #[test]
    fn test_remember_me_services() {
        let config = RememberMeConfig::new(KEY)
            .token_validity_days(14)
            .cookie_secure(false);

        let services = RememberMeServices::new(config);
        let user = test_user();

        let cookie = services.login_success(&user);
        assert_eq!(cookie.name(), "remember-me");

        let logged_in = services.auto_login(cookie.value(), lookup).unwrap();
        assert_eq!(logged_in.get_username(), "testuser");
        assert!(logged_in.has_role("USER"));
    }

    #[test]
    fn password_change_invalidates_token() {
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let cookie = services.login_success(&test_user());

        let changed = |_: &str| Some(User::new("testuser".into(), "other-hash".into()));
        assert!(services.auto_login(cookie.value(), changed).is_none());
    }

    #[test]
    fn unknown_user_is_rejected() {
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let cookie = services.login_success(&test_user());

        assert!(services.auto_login(cookie.value(), |_| None).is_none());
    }

    #[test]
    fn test_remember_me_logout() {
        let config = RememberMeConfig::new(KEY);
        let services = RememberMeServices::new(config);

        let cookie = services.logout();
        assert_eq!(cookie.name(), "remember-me");
        assert_eq!(cookie.value(), "");
    }

    #[test]
    fn test_invalid_token() {
        let config = RememberMeConfig::new(KEY);
        let services = RememberMeServices::new(config);

        assert!(services.auto_login("not-valid-base64!!!", lookup).is_none());

        let invalid = BASE64_STANDARD.encode("invalid");
        assert!(services.auto_login(&invalid, lookup).is_none());
    }

    #[test]
    fn debug_output_redacts_signature() {
        let token = RememberMeToken::new("testuser", Duration::from_secs(60), KEY, "hash");
        let out = format!("{token:?}");
        assert!(out.contains("REDACTED"));
        assert!(!out.contains(&token.signature));
    }
}
