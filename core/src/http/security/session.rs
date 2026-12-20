//! Session-based Authentication.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's session-based authentication with `HttpSession`.
//!
//! # Features
//! - Store user in session after login
//! - Session fixation protection (migrate, new session, or none)
//! - Session invalidation on logout
//! - Concurrent session control (Spring's `maximumSessions`), see [`concurrency`]
//! - Integration with actix-session
//!
//! Session timeout is configured on `SessionMiddleware` (`session_lifecycle`),
//! not here.
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::session::{
//!     SessionAuthenticator, SessionConfig, SessionFixationStrategy
//! };
//! use actix_session::SessionMiddleware;
//! use actix_session::storage::CookieSessionStore;
//!
//! // Configure session middleware (required)
//! let session_middleware = SessionMiddleware::new(
//!     CookieSessionStore::default(),
//!     cookie_key.clone()
//! );
//!
//! // Configure session authenticator with fixation protection
//! let config = SessionConfig::new()
//!     .fixation_strategy(SessionFixationStrategy::MigrateSession);
//!
//! let authenticator = SessionAuthenticator::new(config);
//!
//! App::new()
//!     .wrap(session_middleware)
//!     .wrap(SecurityTransform::new()
//!         .config_authenticator(move || authenticator.clone())
//!         .config_authorizer(|| /* ... */))
//! ```

pub mod concurrency;

pub use concurrency::{
    ConcurrentSessionControl, InMemorySessionRegistry, SessionInformation, SessionLimit,
    SessionRegistry,
};

use crate::http::security::config::Authenticator;
use crate::http::security::User;
use actix_session::SessionExt;
use actix_web::dev::ServiceRequest;
use serde::{Deserialize, Serialize};
use std::time::Duration;

// =============================================================================
// Session Fixation Strategy
// =============================================================================

/// Strategy for session fixation protection.
///
/// # Spring Security Equivalent
/// Similar to `SessionFixationProtectionStrategy` in Spring Security.
///
/// Session fixation attacks occur when an attacker sets a user's session ID
/// before they authenticate. After authentication, the attacker can hijack
/// the session using the known session ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SessionFixationStrategy {
    /// Create a new session and migrate all attributes from the old session.
    /// This is the safest option that preserves user data.
    ///
    /// # Spring Equivalent
    /// `SessionFixationProtectionStrategy.MIGRATE_SESSION`
    #[default]
    MigrateSession,

    /// Create a new session without migrating attributes.
    /// Use this when you want a completely fresh session after login.
    ///
    /// # Spring Equivalent
    /// `SessionFixationProtectionStrategy.NEW_SESSION`
    NewSession,

    /// No session fixation protection.
    /// **WARNING**: This is insecure and should only be used for testing.
    ///
    /// # Spring Equivalent
    /// `SessionFixationProtectionStrategy.NONE`
    None,
}

// =============================================================================
// Session User Data
// =============================================================================

/// Serializable user data stored in session.
///
/// This is the data structure stored in the session.
/// It's separate from `User` to ensure clean serialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionUser {
    /// Username
    pub username: String,
    /// User roles
    pub roles: Vec<String>,
    /// User authorities/permissions
    pub authorities: Vec<String>,
    /// Whether the user logged in from a remember-me cookie
    /// (`User::is_remember_me`). Absent in sessions written by older versions.
    #[serde(default)]
    pub remember_me: bool,
}

impl SessionUser {
    /// Create from a User.
    pub fn from_user(user: &User) -> Self {
        Self {
            username: user.get_username().to_string(),
            roles: user.get_roles().to_vec(),
            authorities: user.get_authorities().to_vec(),
            remember_me: user.is_remember_me(),
        }
    }

    /// Convert to User.
    pub fn to_user(&self) -> User {
        User::new(self.username.clone(), String::new())
            .roles(&self.roles)
            .authorities(&self.authorities)
            .with_remember_me(self.remember_me)
    }
}

impl From<&User> for SessionUser {
    fn from(user: &User) -> Self {
        Self::from_user(user)
    }
}

impl From<SessionUser> for User {
    fn from(session_user: SessionUser) -> Self {
        session_user.to_user()
    }
}

// =============================================================================
// Session Configuration
// =============================================================================

/// Session authentication configuration.
///
/// # Spring Security Equivalent
/// Combines `SessionManagementConfigurer` and `SessionFixationConfigurer`.
///
/// # Example
/// ```rust,ignore
/// let config = SessionConfig::new()
///     .user_key("user")
///     .fixation_strategy(SessionFixationStrategy::MigrateSession);
/// ```
#[derive(Clone)]
pub struct SessionConfig {
    /// Session key for storing user data
    user_key: String,
    /// Session key for authentication flag
    authenticated_key: String,
    /// Session key for storing the original request URL (for redirect after login)
    saved_request_key: String,
    /// Session key for the identifier registered with concurrent session control
    session_id_key: String,
    /// Session fixation protection strategy
    fixation_strategy: SessionFixationStrategy,
    /// Concurrent session control, off when `None`
    concurrency: Option<ConcurrentSessionControl>,
    /// Deprecated, never enforced
    maximum_sessions: Option<usize>,
    /// Deprecated, never enforced
    timeout: Option<Duration>,
    /// Deprecated, never enforced
    expire_oldest_session: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionConfig {
    /// Create a new session configuration with default keys.
    pub fn new() -> Self {
        Self {
            user_key: "security_user".to_string(),
            authenticated_key: "security_authenticated".to_string(),
            saved_request_key: "security_saved_request".to_string(),
            session_id_key: "security_session_id".to_string(),
            fixation_strategy: SessionFixationStrategy::MigrateSession,
            concurrency: None,
            maximum_sessions: None,
            timeout: None,
            expire_oldest_session: false,
        }
    }

    /// Set the session key for user data.
    pub fn user_key(mut self, key: &str) -> Self {
        self.user_key = key.to_string();
        self
    }

    /// Set the session key for authentication flag.
    pub fn authenticated_key(mut self, key: &str) -> Self {
        self.authenticated_key = key.to_string();
        self
    }

    /// Set the session key for saved request URL.
    pub fn saved_request_key(mut self, key: &str) -> Self {
        self.saved_request_key = key.to_string();
        self
    }

    /// Set the session fixation protection strategy.
    ///
    /// # Spring Equivalent
    /// `sessionManagement().sessionFixation().migrateSession()`
    pub fn fixation_strategy(mut self, strategy: SessionFixationStrategy) -> Self {
        self.fixation_strategy = strategy;
        self
    }

    /// Set the session key for the identifier registered with concurrent
    /// session control.
    pub fn session_id_key(mut self, key: &str) -> Self {
        self.session_id_key = key.to_string();
        self
    }

    /// Enable concurrent session control.
    ///
    /// Every login is registered in the control's [`SessionRegistry`], logins
    /// beyond the limit are refused or expire older sessions, and requests
    /// with a session the registry does not accept are anonymous.
    ///
    /// # Spring Equivalent
    /// `sessionManagement().maximumSessions(n).maxSessionsPreventsLogin(bool)`
    pub fn concurrent_sessions(mut self, control: ConcurrentSessionControl) -> Self {
        self.concurrency = Some(control);
        self
    }

    /// Store a maximum number of concurrent sessions per user.
    ///
    /// Not enforced. Use [`SessionConfig::concurrent_sessions`] with
    /// [`ConcurrentSessionControl::maximum_sessions`] instead.
    #[deprecated(note = "not enforced; use concurrent_sessions(ConcurrentSessionControl)")]
    pub fn maximum_sessions(mut self, max: usize) -> Self {
        self.maximum_sessions = Some(max);
        self
    }

    /// Store a session timeout duration.
    ///
    /// Not enforced: configure the timeout on `SessionMiddleware` with
    /// `session_lifecycle(...)`.
    #[deprecated(note = "not enforced; configure the timeout on actix-session's SessionMiddleware")]
    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = Some(duration);
        self
    }

    /// Store whether to expire the oldest session when the maximum is exceeded.
    ///
    /// Not enforced. Use [`SessionConfig::concurrent_sessions`] with
    /// [`ConcurrentSessionControl::max_sessions_prevents_login`] instead.
    #[deprecated(note = "not enforced; use concurrent_sessions(ConcurrentSessionControl)")]
    pub fn expire_oldest_session(mut self, expire: bool) -> Self {
        self.expire_oldest_session = expire;
        self
    }

    /// Get the user key.
    pub fn get_user_key(&self) -> &str {
        &self.user_key
    }

    /// Get the authenticated key.
    pub fn get_authenticated_key(&self) -> &str {
        &self.authenticated_key
    }

    /// Get the saved request key.
    pub fn get_saved_request_key(&self) -> &str {
        &self.saved_request_key
    }

    /// Get the fixation strategy.
    pub fn get_fixation_strategy(&self) -> SessionFixationStrategy {
        self.fixation_strategy
    }

    /// Get the session id key.
    pub fn get_session_id_key(&self) -> &str {
        &self.session_id_key
    }

    /// Get the concurrent session control, if enabled.
    pub fn get_concurrent_sessions(&self) -> Option<&ConcurrentSessionControl> {
        self.concurrency.as_ref()
    }

    /// Get maximum sessions (informational, not enforced).
    #[deprecated(note = "not enforced")]
    pub fn get_maximum_sessions(&self) -> Option<usize> {
        self.maximum_sessions
    }

    /// Get timeout (informational, not enforced).
    #[deprecated(note = "not enforced")]
    pub fn get_timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Check if oldest session should be expired (informational, not enforced).
    #[deprecated(note = "not enforced")]
    pub fn should_expire_oldest(&self) -> bool {
        self.expire_oldest_session
    }
}

// =============================================================================
// Session Authenticator
// =============================================================================

/// Session-based authenticator.
///
/// Reads user information from the actix-session.
///
/// # Spring Security Equivalent
/// Similar to Spring's session-based authentication where `SecurityContext`
/// is stored in the `HttpSession`.
///
/// # Requirements
/// - `SessionMiddleware` must be configured in your application
/// - User must be logged in via `SessionAuthenticator::login()`
///
/// # Example
/// ```rust,ignore
/// use actix_security_core::http::security::session::{SessionAuthenticator, SessionConfig};
///
/// let config = SessionConfig::new()
///     .fixation_strategy(SessionFixationStrategy::MigrateSession);
/// let authenticator = SessionAuthenticator::new(config);
///
/// // In login handler
/// async fn login(session: Session, form: Form<LoginForm>) -> impl Responder {
///     // Validate credentials...
///     let user = validate_user(&form.username, &form.password)?;
///
///     // Store user in session (with fixation protection)
///     SessionAuthenticator::login(&session, &user, &config)?;
///
///     HttpResponse::Ok().body("Logged in")
/// }
/// ```
#[derive(Clone)]
pub struct SessionAuthenticator {
    config: SessionConfig,
}

impl SessionAuthenticator {
    /// Create a new session authenticator.
    pub fn new(config: SessionConfig) -> Self {
        Self { config }
    }

    /// Create with default configuration.
    pub fn default_config() -> Self {
        Self::new(SessionConfig::default())
    }

    /// Store user in session (login) with session fixation protection.
    ///
    /// This method:
    /// 1. Applies session fixation protection based on configuration
    /// 2. With concurrent session control, registers a new session identifier
    ///    (refused with [`SessionError::MaxSessionsExceeded`] when the limit is
    ///    reached and `max_sessions_prevents_login` is set)
    /// 3. Stores user data in the session
    /// 4. Sets the authenticated flag
    ///
    /// Fails with [`SessionError::InsertError`] on a session that was purged
    /// earlier in the same request (after `logout`, for instance):
    /// actix-session would not store the user.
    ///
    /// # Spring Equivalent
    /// Similar to `SecurityContextHolder.getContext().setAuthentication(...)`
    /// combined with session fixation protection.
    ///
    /// # Example
    /// ```rust,ignore
    /// async fn login_handler(
    ///     session: Session,
    ///     form: Form<LoginForm>,
    ///     config: Data<SessionConfig>,
    /// ) -> impl Responder {
    ///     // Validate credentials
    ///     let user = validate_user(&form.username, &form.password)?;
    ///
    ///     // Login with session fixation protection
    ///     SessionAuthenticator::login(&session, &user, &config)?;
    ///
    ///     HttpResponse::Ok().body("Logged in")
    /// }
    /// ```
    pub fn login(
        session: &actix_session::Session,
        user: &User,
        config: &SessionConfig,
    ) -> Result<(), SessionError> {
        // actix-session ignores every write to a purged session. Reporting
        // success would leave the caller without a user in the session, and
        // with concurrent session control a registration nobody holds, which
        // counts against the user's limit until it times out.
        if session.status() == actix_session::SessionStatus::Purged {
            return Err(SessionError::InsertError(
                "the session was purged earlier in this request".to_string(),
            ));
        }

        // A login in a session that is already registered (logging in again,
        // or as another user) replaces that registration.
        let previous_id = config
            .concurrency
            .as_ref()
            .and_then(|_| session.get::<String>(&config.session_id_key).ok().flatten());

        // Apply session fixation protection
        Self::apply_fixation_protection(session, config)?;

        let registered_id = match &config.concurrency {
            Some(control) => {
                if let Some(id) = &previous_id {
                    control.registry().remove_session_information(id);
                }
                let id = concurrency::generate_session_id();
                if let Err(e) = control.registry().register_new_session(
                    &id,
                    user.get_username(),
                    control.limit(),
                ) {
                    Self::remove_security_keys(session, config);
                    return Err(e);
                }
                Some((control, id))
            }
            None => None,
        };

        if let Err(e) = Self::store_user(session, user, config, registered_id.as_ref()) {
            if let Some((control, id)) = &registered_id {
                control.registry().remove_session_information(id);
            }
            Self::remove_security_keys(session, config);
            return Err(e);
        }

        Ok(())
    }

    fn store_user(
        session: &actix_session::Session,
        user: &User,
        config: &SessionConfig,
        registered_id: Option<&(&ConcurrentSessionControl, String)>,
    ) -> Result<(), SessionError> {
        let insert_error =
            |e: actix_session::SessionInsertError| SessionError::InsertError(e.to_string());
        match registered_id {
            Some((_, id)) => session.insert(&config.session_id_key, id),
            None => {
                session.remove(&config.session_id_key);
                Ok(())
            }
        }
        .map_err(insert_error)?;
        session
            .insert(&config.user_key, SessionUser::from_user(user))
            .map_err(insert_error)?;
        session
            .insert(&config.authenticated_key, true)
            .map_err(insert_error)?;
        Ok(())
    }

    fn remove_security_keys(session: &actix_session::Session, config: &SessionConfig) {
        session.remove(&config.user_key);
        session.remove(&config.authenticated_key);
        session.remove(&config.session_id_key);
    }

    /// Check the session against the concurrent session registry.
    ///
    /// Returns `true` when concurrent session control is off, or when the
    /// session's identifier is registered, not expired and belongs to
    /// `username`; the request is then recorded in the registry. Otherwise
    /// the session is emptied and renewed (its state is dropped and
    /// actix-session issues a new session in its place), and `false` is
    /// returned. Unless it was purged before, the session stays writable: a
    /// login later in the same request is stored in the new one.
    ///
    /// # Spring Equivalent
    /// `ConcurrentSessionFilter`
    pub fn check_concurrent_session(
        session: &actix_session::Session,
        username: &str,
        config: &SessionConfig,
    ) -> bool {
        let Some(control) = &config.concurrency else {
            return true;
        };
        let registry = control.registry();
        let id = session.get::<String>(&config.session_id_key).ok().flatten();
        let info = id
            .as_deref()
            .and_then(|id| registry.get_session_information(id));

        match (id, info) {
            (Some(id), Some(info)) if !info.is_expired() && info.principal() == username => {
                registry.refresh_last_request(&id);
                true
            }
            (id, info) => {
                if let (Some(id), Some(info)) = (id, info) {
                    // Only drop the entry this session owns: a session claiming
                    // another user's identifier must not log that user out.
                    if info.principal() == username {
                        registry.remove_session_information(&id);
                    }
                }
                // Not purge(): actix-session ignores every write to a purged
                // session, so a login later in this request (a login form
                // posted with a stale cookie) would store nothing while its
                // registration stayed behind.
                session.clear();
                session.renew();
                false
            }
        }
    }

    /// Apply session fixation protection based on configuration.
    fn apply_fixation_protection(
        session: &actix_session::Session,
        config: &SessionConfig,
    ) -> Result<(), SessionError> {
        match config.fixation_strategy {
            SessionFixationStrategy::MigrateSession => {
                // Regenerate session ID but keep data
                // Note: actix-session's renew() regenerates the session ID
                session.renew();
            }
            SessionFixationStrategy::NewSession => {
                // Not purge(): actix-session ignores every insert on a purged
                // session, so the user would never be stored.
                session.clear();
                session.renew();
            }
            SessionFixationStrategy::None => {
                // No protection - do nothing
            }
        }
        Ok(())
    }

    /// Invalidate the session (logout).
    ///
    /// The whole session is purged: the server-side state is deleted and the
    /// cookie is removed from the client. Removing only the user keys would
    /// leave the session id valid.
    ///
    /// A copy of the cookie made before the logout is useless afterwards
    /// when the store keeps the state on the server. With
    /// `CookieSessionStore` the cookie is the state and the store enforces
    /// no lifetime: the copy authenticates for as long as the cookie key
    /// stays the same, unless concurrent session control
    /// ([`SessionConfig::concurrent_sessions`]) is on.
    ///
    /// # Spring Equivalent
    /// `logout().invalidateHttpSession(true)` (the default).
    ///
    /// # Example
    /// ```rust,ignore
    /// async fn logout_handler(session: Session, config: Data<SessionConfig>) -> impl Responder {
    ///     SessionAuthenticator::logout(&session, &config);
    ///     HttpResponse::Ok().body("Logged out")
    /// }
    /// ```
    pub fn logout(session: &actix_session::Session, config: &SessionConfig) {
        if let Some(control) = &config.concurrency {
            if let Some(id) = session.get::<String>(&config.session_id_key).ok().flatten() {
                control.registry().remove_session_information(&id);
            }
        }
        session.purge();
    }

    /// Clear entire session. Same effect as [`SessionAuthenticator::logout`],
    /// except that a concurrent session registry entry is left until it
    /// times out; prefer `logout`.
    pub fn clear_session(session: &actix_session::Session) {
        session.purge();
    }

    /// Check if session is authenticated.
    ///
    /// With concurrent session control, the session also has to pass
    /// [`SessionAuthenticator::check_concurrent_session`], as in
    /// [`SessionAuthenticator::get_session_user`].
    pub fn is_authenticated(session: &actix_session::Session, config: &SessionConfig) -> bool {
        if !Self::authenticated_flag(session, config) {
            return false;
        }
        config.concurrency.is_none() || Self::get_session_user(session, config).is_some()
    }

    /// Get user from session.
    ///
    /// With concurrent session control, the session is checked against the
    /// registry first ([`SessionAuthenticator::check_concurrent_session`]): a
    /// session that was expired, logged out or replaced by a newer login has
    /// no user and is emptied, and the call counts as a request made with the
    /// session. Emptying writes to the session: do not hold the guard
    /// returned by `Session::entries` across this call. A handler behind
    /// `SecurityTransform` can take the `AuthenticatedUser` extractor
    /// instead, which the same check has already filled.
    pub fn get_session_user(
        session: &actix_session::Session,
        config: &SessionConfig,
    ) -> Option<User> {
        let user = Self::stored_user(session, config)?;
        // Without this an application that reads the user here, and not
        // through the middleware, would keep serving a session the registry
        // has ended.
        Self::check_concurrent_session(session, user.get_username(), config).then_some(user)
    }

    fn authenticated_flag(session: &actix_session::Session, config: &SessionConfig) -> bool {
        session
            .get::<bool>(&config.authenticated_key)
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    fn stored_user(session: &actix_session::Session, config: &SessionConfig) -> Option<User> {
        session
            .get::<SessionUser>(&config.user_key)
            .ok()
            .flatten()
            .map(|su| su.to_user())
    }

    /// Save the current request URL for redirect after login.
    ///
    /// The URL is stored as given. Whoever redirects to it must check it is a
    /// local path first (see `form_login::is_safe_redirect`); the form login
    /// handler does.
    ///
    /// # Spring Equivalent
    /// Similar to `SavedRequest` in Spring Security.
    pub fn save_request(
        session: &actix_session::Session,
        url: &str,
        config: &SessionConfig,
    ) -> Result<(), SessionError> {
        session
            .insert(&config.saved_request_key, url)
            .map_err(|e| SessionError::InsertError(e.to_string()))
    }

    /// Get the saved request URL and remove it from session.
    ///
    /// Returns the saved URL or the default URL if none was saved.
    pub fn get_saved_request(
        session: &actix_session::Session,
        config: &SessionConfig,
        default_url: &str,
    ) -> String {
        let saved = session
            .get::<String>(&config.saved_request_key)
            .ok()
            .flatten();

        if saved.is_some() {
            session.remove(&config.saved_request_key);
        }

        saved.unwrap_or_else(|| default_url.to_string())
    }

    /// Get the configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }
}

impl Authenticator for SessionAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let session = req.get_session();

        // Check if authenticated
        if !Self::authenticated_flag(&session, &self.config) {
            return None;
        }

        // Get user from session, checked against the session registry
        Self::get_session_user(&session, &self.config)
    }
}

// =============================================================================
// Session Error
// =============================================================================

/// Session-related errors.
#[derive(Debug)]
pub enum SessionError {
    /// Error inserting data into session
    InsertError(String),
    /// Error reading data from session
    ReadError(String),
    /// Session not found
    NotFound,
    /// Maximum sessions exceeded
    MaxSessionsExceeded,
    /// Session expired
    Expired,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::InsertError(e) => write!(f, "Session insert error: {}", e),
            SessionError::ReadError(e) => write!(f, "Session read error: {}", e),
            SessionError::NotFound => write!(f, "Session not found"),
            SessionError::MaxSessionsExceeded => write!(f, "Maximum sessions exceeded"),
            SessionError::Expired => write!(f, "Session expired"),
        }
    }
}

impl std::error::Error for SessionError {}

// =============================================================================
// Session Login Service
// =============================================================================

/// Service for handling login/logout with sessions.
///
/// Combines authentication validation with session management.
///
/// # Example
/// ```rust,ignore
/// let login_service = SessionLoginService::new(
///     memory_authenticator,  // For validating credentials
///     session_config,
/// );
///
/// // In login handler
/// async fn login(
///     session: Session,
///     form: Form<LoginForm>,
///     login_service: Data<SessionLoginService<MemoryAuthenticator>>,
/// ) -> impl Responder {
///     match login_service.login(&session, &form.username, &form.password) {
///         Ok(user) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
///         Err(_) => HttpResponse::Unauthorized().body("Invalid credentials"),
///     }
/// }
/// ```
#[derive(Clone)]
pub struct SessionLoginService<A>
where
    A: Authenticator,
{
    /// Authenticator for validating credentials
    #[allow(dead_code)]
    credential_authenticator: A,
    /// Session configuration
    config: SessionConfig,
}

impl<A> SessionLoginService<A>
where
    A: Authenticator,
{
    /// Create a new login service.
    pub fn new(credential_authenticator: A, config: SessionConfig) -> Self {
        Self {
            credential_authenticator,
            config,
        }
    }

    /// Login with a validated user.
    ///
    /// This method:
    /// 1. Applies session fixation protection
    /// 2. Stores user in session
    pub fn login_with_user(
        &self,
        session: &actix_session::Session,
        user: &User,
    ) -> Result<(), SessionError> {
        SessionAuthenticator::login(session, user, &self.config)
    }

    /// Logout: invalidate the session.
    pub fn logout(&self, session: &actix_session::Session) {
        SessionAuthenticator::logout(session, &self.config);
    }

    /// Get the session configuration.
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Save the current request URL for redirect after login.
    pub fn save_request(
        &self,
        session: &actix_session::Session,
        url: &str,
    ) -> Result<(), SessionError> {
        SessionAuthenticator::save_request(session, url, &self.config)
    }

    /// Get the saved request URL.
    pub fn get_saved_request(&self, session: &actix_session::Session, default_url: &str) -> String {
        SessionAuthenticator::get_saved_request(session, &self.config, default_url)
    }
}

// =============================================================================
// Credential Authenticator Trait
// =============================================================================

/// Trait for authenticators that can validate username/password credentials.
///
/// # Spring Equivalent
/// Similar to `AuthenticationProvider` that handles username/password authentication.
///
/// This trait is separate from `Authenticator` because it validates credentials
/// directly rather than extracting them from a request.
pub trait CredentialAuthenticator: Send + Sync {
    /// Validate username and password, returning the user if valid.
    fn authenticate(&self, username: &str, password: &str) -> Option<User>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_user() -> User {
        User::new("testuser".to_string(), "password".to_string())
            .roles(&["USER".into()])
            .authorities(&["read".into()])
    }

    #[test]
    fn test_session_user_conversion() {
        let user = test_user();
        let session_user = SessionUser::from_user(&user);

        assert_eq!(session_user.username, "testuser");
        assert!(session_user.roles.contains(&"USER".to_string()));
        assert!(session_user.authorities.contains(&"read".to_string()));

        let converted = session_user.to_user();
        assert_eq!(converted.get_username(), "testuser");
        assert!(converted.has_role("USER"));
    }

    #[test]
    fn test_session_config() {
        let config = SessionConfig::new()
            .user_key("my_user")
            .authenticated_key("my_auth")
            .fixation_strategy(SessionFixationStrategy::NewSession);

        assert_eq!(config.get_user_key(), "my_user");
        assert_eq!(config.get_authenticated_key(), "my_auth");
        assert_eq!(
            config.get_fixation_strategy(),
            SessionFixationStrategy::NewSession
        );
    }

    #[test]
    fn test_session_fixation_strategy_default() {
        let strategy = SessionFixationStrategy::default();
        assert_eq!(strategy, SessionFixationStrategy::MigrateSession);
    }

    #[test]
    fn test_session_user_serialization() {
        let user = test_user();
        let session_user = SessionUser::from_user(&user);

        // Serialize to JSON
        let json = serde_json::to_string(&session_user).unwrap();
        assert!(json.contains("testuser"));

        // Deserialize back
        let deserialized: SessionUser = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.username, "testuser");
    }

    #[test]
    fn session_user_keeps_the_remember_me_flag() {
        let user = test_user().with_remember_me(true);
        let json = serde_json::to_string(&SessionUser::from_user(&user)).unwrap();
        let restored: SessionUser = serde_json::from_str(&json).unwrap();
        assert!(restored.to_user().is_remember_me());

        assert!(!SessionUser::from_user(&test_user())
            .to_user()
            .is_remember_me());

        // Sessions written before the field existed are full logins.
        let old: SessionUser =
            serde_json::from_str(r#"{"username":"u","roles":[],"authorities":[]}"#).unwrap();
        assert!(!old.remember_me);
    }

    #[test]
    #[allow(deprecated)]
    fn test_session_config_builder() {
        use std::time::Duration;

        let config = SessionConfig::new()
            .user_key("user")
            .authenticated_key("auth")
            .saved_request_key("saved")
            .fixation_strategy(SessionFixationStrategy::MigrateSession)
            .maximum_sessions(1)
            .timeout(Duration::from_secs(3600))
            .expire_oldest_session(true);

        assert_eq!(config.get_user_key(), "user");
        assert_eq!(config.get_authenticated_key(), "auth");
        assert_eq!(config.get_saved_request_key(), "saved");
        assert_eq!(
            config.get_fixation_strategy(),
            SessionFixationStrategy::MigrateSession
        );
        assert_eq!(config.get_maximum_sessions(), Some(1));
        assert_eq!(config.get_timeout(), Some(Duration::from_secs(3600)));
        assert!(config.should_expire_oldest());
    }

    mod integration {
        use super::super::*;
        use actix_session::storage::CookieSessionStore;
        use actix_session::{Session, SessionMiddleware};
        use actix_web::cookie::{Cookie, Key};
        use actix_web::dev::ServiceResponse;
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body, TestRequest};
        use actix_web::{web, App, HttpResponse};

        fn user() -> User {
            User::new("alice".to_string(), String::new()).roles(&["USER".into()])
        }

        async fn seed(session: Session) -> HttpResponse {
            session.insert("seed", "before-login").unwrap();
            HttpResponse::Ok().finish()
        }

        async fn login(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
            match SessionAuthenticator::login(&session, &user(), &config) {
                Ok(()) => HttpResponse::Ok().finish(),
                Err(_) => HttpResponse::InternalServerError().finish(),
            }
        }

        async fn me(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
            let seed = session
                .get::<String>("seed")
                .ok()
                .flatten()
                .unwrap_or_default();
            match SessionAuthenticator::get_session_user(&session, &config) {
                Some(u) if SessionAuthenticator::is_authenticated(&session, &config) => {
                    HttpResponse::Ok().body(format!("{}|{}", u.get_username(), seed))
                }
                _ => HttpResponse::Unauthorized().body(seed),
            }
        }

        async fn logout(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
            SessionAuthenticator::logout(&session, &config);
            HttpResponse::Ok().finish()
        }

        macro_rules! app {
            ($config:expr) => {
                init_service(
                    App::new()
                        .wrap(
                            SessionMiddleware::builder(
                                CookieSessionStore::default(),
                                Key::generate(),
                            )
                            .cookie_secure(false)
                            .build(),
                        )
                        .app_data(web::Data::new($config))
                        .route("/seed", web::get().to(seed))
                        .route("/login", web::post().to(login))
                        .route("/me", web::get().to(me))
                        .route("/logout", web::post().to(logout)),
                )
                .await
            };
        }

        fn session_cookie<B>(resp: &ServiceResponse<B>) -> Option<Cookie<'static>> {
            resp.response()
                .cookies()
                .find(|c| c.name() == "id")
                .map(|c| c.into_owned())
        }

        async fn login_flow(strategy: SessionFixationStrategy) -> (String, String, String) {
            let app = app!(SessionConfig::new().fixation_strategy(strategy));

            let resp = call_service(&app, TestRequest::get().uri("/seed").to_request()).await;
            let before = session_cookie(&resp).expect("seed cookie");

            let req = TestRequest::post()
                .uri("/login")
                .cookie(before.clone())
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let after = session_cookie(&resp).expect("login cookie");

            let req = TestRequest::get()
                .uri("/me")
                .cookie(after.clone())
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
            (before.value().to_string(), after.value().to_string(), body)
        }

        #[actix_web::test]
        async fn login_with_migrate_session_keeps_data_and_changes_cookie() {
            let (before, after, body) = login_flow(SessionFixationStrategy::MigrateSession).await;
            assert_ne!(before, after);
            assert_eq!(body, "alice|before-login");
        }

        #[actix_web::test]
        async fn login_with_new_session_drops_data_and_changes_cookie() {
            let (before, after, body) = login_flow(SessionFixationStrategy::NewSession).await;
            assert_ne!(before, after);
            assert_eq!(body, "alice|");
        }

        #[actix_web::test]
        async fn login_with_none_keeps_data() {
            let (_, _, body) = login_flow(SessionFixationStrategy::None).await;
            assert_eq!(body, "alice|before-login");
        }

        #[actix_web::test]
        async fn unauthenticated_request_has_no_user() {
            let app = app!(SessionConfig::new());
            let resp = call_service(&app, TestRequest::get().uri("/me").to_request()).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        #[actix_web::test]
        async fn user_without_the_authenticated_flag_is_not_authenticated() {
            let config = SessionConfig::new();
            let authenticator = SessionAuthenticator::new(config.clone());
            let req = TestRequest::default().to_srv_request();
            let session = req.get_session();
            assert!(!SessionAuthenticator::is_authenticated(&session, &config));
            assert!(authenticator.get_user(&req).is_none());

            session
                .insert("security_user", SessionUser::from_user(&user()))
                .unwrap();
            assert!(!SessionAuthenticator::is_authenticated(&session, &config));
            assert!(authenticator.get_user(&req).is_none());

            session.insert("security_authenticated", true).unwrap();
            assert!(SessionAuthenticator::is_authenticated(&session, &config));
            assert!(authenticator.get_user(&req).is_some());
        }

        mod concurrent {
            use super::*;
            use std::sync::Arc;

            fn config(registry: &Arc<InMemorySessionRegistry>, prevents: bool) -> SessionConfig {
                SessionConfig::new().concurrent_sessions(
                    ConcurrentSessionControl::new(registry.clone())
                        .maximum_sessions(1)
                        .max_sessions_prevents_login(prevents),
                )
            }

            async fn check(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
                let ok = SessionAuthenticator::get_session_user(&session, &config)
                    .filter(|_| SessionAuthenticator::is_authenticated(&session, &config))
                    .is_some_and(|u| {
                        SessionAuthenticator::check_concurrent_session(
                            &session,
                            u.get_username(),
                            &config,
                        )
                    });
                if ok {
                    HttpResponse::Ok().finish()
                } else {
                    HttpResponse::Unauthorized().finish()
                }
            }

            async fn user_only(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
                match SessionAuthenticator::get_session_user(&session, &config) {
                    Some(u) => HttpResponse::Ok().body(u.get_username().to_string()),
                    None => HttpResponse::Unauthorized().finish(),
                }
            }

            async fn flag_only(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
                if SessionAuthenticator::is_authenticated(&session, &config) {
                    HttpResponse::Ok().finish()
                } else {
                    HttpResponse::Unauthorized().finish()
                }
            }

            /// What a login page does: look for a user first, then log in.
            async fn relogin(session: Session, config: web::Data<SessionConfig>) -> HttpResponse {
                if SessionAuthenticator::get_session_user(&session, &config).is_some() {
                    return HttpResponse::Conflict().finish();
                }
                login(session, config).await
            }

            async fn purge_then_login(
                session: Session,
                config: web::Data<SessionConfig>,
            ) -> HttpResponse {
                session.purge();
                login(session, config).await
            }

            /// The two accessors, each on a route of its own.
            const ACCESSORS: [&str; 2] = ["/user", "/flag"];

            macro_rules! concurrent_app {
                ($config:expr) => {
                    init_service(
                        App::new()
                            .wrap(
                                SessionMiddleware::builder(
                                    CookieSessionStore::default(),
                                    Key::generate(),
                                )
                                .cookie_secure(false)
                                .build(),
                            )
                            .app_data(web::Data::new($config))
                            .route("/login", web::post().to(login))
                            .route("/relogin", web::post().to(relogin))
                            .route("/purge-login", web::post().to(purge_then_login))
                            .route("/check", web::get().to(check))
                            .route("/user", web::get().to(user_only))
                            .route("/flag", web::get().to(flag_only))
                            .route("/logout", web::post().to(logout)),
                    )
                    .await
                };
            }

            macro_rules! status {
                ($app:expr, $uri:expr, $cookie:expr) => {
                    call_service(
                        &$app,
                        TestRequest::get()
                            .uri($uri)
                            .cookie($cookie.clone())
                            .to_request(),
                    )
                    .await
                    .status()
                };
            }

            macro_rules! log_in {
                ($app:expr) => {{
                    let resp =
                        call_service(&$app, TestRequest::post().uri("/login").to_request()).await;
                    assert_eq!(resp.status(), StatusCode::OK);
                    session_cookie(&resp).expect("login cookie")
                }};
            }

            fn only_session_id(registry: &InMemorySessionRegistry) -> String {
                let sessions = registry.get_all_sessions("alice", true);
                assert_eq!(sessions.len(), 1);
                sessions[0].session_id().to_string()
            }

            /// Registry that counts the requests recorded for its sessions.
            #[derive(Default)]
            struct Counting {
                inner: InMemorySessionRegistry,
                refreshed: std::sync::atomic::AtomicUsize,
            }

            impl Counting {
                fn refreshed(&self) -> usize {
                    self.refreshed.load(std::sync::atomic::Ordering::SeqCst)
                }
            }

            impl SessionRegistry for Counting {
                fn register_new_session(
                    &self,
                    session_id: &str,
                    principal: &str,
                    limit: SessionLimit,
                ) -> Result<(), SessionError> {
                    self.inner
                        .register_new_session(session_id, principal, limit)
                }

                fn get_session_information(&self, session_id: &str) -> Option<SessionInformation> {
                    self.inner.get_session_information(session_id)
                }

                fn get_all_sessions(
                    &self,
                    principal: &str,
                    include_expired: bool,
                ) -> Vec<SessionInformation> {
                    self.inner.get_all_sessions(principal, include_expired)
                }

                fn get_all_principals(&self) -> Vec<String> {
                    self.inner.get_all_principals()
                }

                fn refresh_last_request(&self, session_id: &str) {
                    self.refreshed
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    self.inner.refresh_last_request(session_id);
                }

                fn expire_session(&self, session_id: &str) {
                    self.inner.expire_session(session_id);
                }

                fn remove_session_information(&self, session_id: &str) {
                    self.inner.remove_session_information(session_id);
                }
            }

            #[actix_web::test]
            async fn accessors_reject_a_session_evicted_by_a_newer_login() {
                for uri in ACCESSORS {
                    let registry = Arc::new(InMemorySessionRegistry::new());
                    let app = concurrent_app!(config(&registry, false));

                    let first = log_in!(app);
                    assert_eq!(status!(app, uri, first), StatusCode::OK, "{uri}");
                    let second = log_in!(app);

                    assert_eq!(status!(app, uri, first), StatusCode::UNAUTHORIZED, "{uri}");
                    assert_eq!(status!(app, uri, second), StatusCode::OK, "{uri}");
                    assert_eq!(registry.len(), 1, "{uri}");
                }
            }

            #[actix_web::test]
            async fn accessors_reject_a_session_expired_in_the_registry() {
                for uri in ACCESSORS {
                    let registry = Arc::new(InMemorySessionRegistry::new());
                    let app = concurrent_app!(config(&registry, false));

                    let cookie = log_in!(app);
                    registry.expire_session(&only_session_id(&registry));

                    assert_eq!(status!(app, uri, cookie), StatusCode::UNAUTHORIZED, "{uri}");
                    assert!(registry.is_empty(), "{uri}");
                }
            }

            #[actix_web::test]
            async fn accessors_reject_a_cookie_replayed_after_logout() {
                for uri in ACCESSORS {
                    let registry = Arc::new(InMemorySessionRegistry::new());
                    let app = concurrent_app!(config(&registry, false));

                    let cookie = log_in!(app);
                    let req = TestRequest::post()
                        .uri("/logout")
                        .cookie(cookie.clone())
                        .to_request();
                    call_service(&app, req).await;

                    // The cookie store keeps no state: the copy still decrypts,
                    // and only the registry knows the session is over.
                    assert_eq!(status!(app, uri, cookie), StatusCode::UNAUTHORIZED, "{uri}");
                }
            }

            #[actix_web::test]
            async fn accessors_reject_a_session_without_identifier() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = config(&registry, false);
                let req = TestRequest::default().to_http_request();
                let session = actix_session::SessionExt::get_session(&req);
                session
                    .insert("security_user", SessionUser::from_user(&user()))
                    .unwrap();
                session.insert("security_authenticated", true).unwrap();

                assert!(SessionAuthenticator::is_authenticated(
                    &session,
                    &SessionConfig::new()
                ));
                assert!(
                    SessionAuthenticator::get_session_user(&session, &SessionConfig::new())
                        .is_some()
                );

                session.insert("cart", "kept until now").unwrap();
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());
                assert!(session.entries().is_empty());

                session
                    .insert("security_user", SessionUser::from_user(&user()))
                    .unwrap();
                session.insert("security_authenticated", true).unwrap();
                assert!(!SessionAuthenticator::is_authenticated(&session, &config));
                assert!(session.entries().is_empty());
            }

            #[actix_web::test]
            async fn registered_session_without_the_flag_is_not_authenticated() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = config(&registry, false);
                let req = TestRequest::default().to_srv_request();
                let session = req.get_session();
                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                assert!(SessionAuthenticator::is_authenticated(&session, &config));
                session.remove("security_authenticated");

                assert!(!SessionAuthenticator::is_authenticated(&session, &config));
                assert!(SessionAuthenticator::new(config).get_user(&req).is_none());
            }

            #[actix_web::test]
            async fn accessors_record_the_request() {
                let registry = Arc::new(Counting::default());
                let config = SessionConfig::new()
                    .concurrent_sessions(ConcurrentSessionControl::new(registry.clone()));
                let app = concurrent_app!(config);

                let cookie = log_in!(app);
                assert_eq!(registry.refreshed(), 0);
                assert_eq!(status!(app, "/user", cookie), StatusCode::OK);
                assert_eq!(registry.refreshed(), 1);
                assert_eq!(status!(app, "/flag", cookie), StatusCode::OK);
                assert_eq!(registry.refreshed(), 2);
            }

            #[actix_web::test]
            async fn authenticator_checks_the_registry_once_per_request() {
                let registry = Arc::new(Counting::default());
                let config = SessionConfig::new()
                    .concurrent_sessions(ConcurrentSessionControl::new(registry.clone()));
                let req = TestRequest::default().to_srv_request();
                let session = req.get_session();
                SessionAuthenticator::login(&session, &user(), &config).unwrap();

                let authenticator = SessionAuthenticator::new(config);
                let found = authenticator.get_user(&req).expect("registered session");
                assert_eq!(found.get_username(), "alice");
                assert_eq!(registry.refreshed(), 1);

                registry.expire_session(
                    &registry.get_all_sessions("alice", true)[0]
                        .session_id()
                        .to_string(),
                );
                assert!(authenticator.get_user(&req).is_none());
                assert!(authenticator.get_user(&req).is_none());
            }

            #[actix_web::test]
            async fn stale_session_can_log_in_again_in_the_same_request() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, true));

                let stale = log_in!(app);
                // The registry forgot the session: idle timeout, or a restart.
                registry.remove_session_information(&only_session_id(&registry));

                let req = TestRequest::post()
                    .uri("/relogin")
                    .cookie(stale.clone())
                    .to_request();
                let resp = call_service(&app, req).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let fresh = session_cookie(&resp).expect("login cookie");
                assert_ne!(fresh.value(), "");
                assert_ne!(fresh.value(), stale.value());

                // The entry in the registry is the one of the new session, not
                // an orphan that would block the user from logging in.
                for uri in ACCESSORS {
                    assert_eq!(status!(app, uri, fresh), StatusCode::OK, "{uri}");
                    assert_eq!(status!(app, uri, stale), StatusCode::UNAUTHORIZED, "{uri}");
                }
                assert_eq!(registry.len(), 1);
            }

            #[actix_web::test]
            async fn login_in_a_purged_session_fails_and_registers_nothing() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, false));

                let resp =
                    call_service(&app, TestRequest::post().uri("/purge-login").to_request()).await;
                assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
                assert!(registry.is_empty());

                // Without concurrent session control the login is refused too:
                // actix-session would drop the user without a word.
                let app = concurrent_app!(SessionConfig::new());
                let resp =
                    call_service(&app, TestRequest::post().uri("/purge-login").to_request()).await;
                assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            }

            #[actix_web::test]
            async fn login_registers_and_logout_removes() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, true));

                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let cookie = session_cookie(&resp).expect("login cookie");
                assert_eq!(registry.get_all_sessions("alice", false).len(), 1);

                let req = TestRequest::get()
                    .uri("/check")
                    .cookie(cookie.clone())
                    .to_request();
                assert_eq!(call_service(&app, req).await.status(), StatusCode::OK);

                let req = TestRequest::post()
                    .uri("/logout")
                    .cookie(cookie)
                    .to_request();
                call_service(&app, req).await;
                assert!(registry.is_empty());
            }

            #[actix_web::test]
            async fn refused_login_stores_no_user() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, true));

                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
                if let Some(cookie) = session_cookie(&resp) {
                    let req = TestRequest::get().uri("/check").cookie(cookie).to_request();
                    assert_eq!(
                        call_service(&app, req).await.status(),
                        StatusCode::UNAUTHORIZED
                    );
                }
                assert_eq!(registry.len(), 1);
            }

            #[actix_web::test]
            async fn logging_in_again_in_the_same_session_replaces_its_entry() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, true));

                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("login cookie");
                let req = TestRequest::post()
                    .uri("/login")
                    .cookie(cookie)
                    .to_request();
                let resp = call_service(&app, req).await;
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(registry.len(), 1);
            }

            #[actix_web::test]
            async fn expired_or_unknown_session_is_emptied_and_renewed() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = concurrent_app!(config(&registry, false));

                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("login cookie");
                let id = registry.get_all_sessions("alice", false)[0]
                    .session_id()
                    .to_string();
                registry.expire_session(&id);

                let req = TestRequest::get()
                    .uri("/check")
                    .cookie(cookie.clone())
                    .to_request();
                let resp = call_service(&app, req).await;
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                // The cookie is replaced by the one of an empty session.
                let replaced = session_cookie(&resp).expect("replacement cookie");
                assert_ne!(replaced.value(), "");
                assert_ne!(replaced.value(), cookie.value());
                assert_eq!(status!(app, "/check", replaced), StatusCode::UNAUTHORIZED);
                assert!(registry.is_empty());

                // A registry that lost the session (restart) rejects it too.
                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("login cookie");
                let id = registry.get_all_sessions("alice", false)[0]
                    .session_id()
                    .to_string();
                registry.remove_session_information(&id);
                let req = TestRequest::get().uri("/check").cookie(cookie).to_request();
                assert_eq!(
                    call_service(&app, req).await.status(),
                    StatusCode::UNAUTHORIZED
                );
            }

            #[actix_web::test]
            async fn session_without_identifier_is_rejected() {
                // An authenticated session written before concurrent session
                // control was enabled carries no identifier.
                let registry = Arc::new(InMemorySessionRegistry::new());
                let req = TestRequest::default().to_http_request();
                let session = actix_session::SessionExt::get_session(&req);
                session
                    .insert("security_user", SessionUser::from_user(&user()))
                    .unwrap();
                session.insert("security_authenticated", true).unwrap();

                assert!(!SessionAuthenticator::check_concurrent_session(
                    &session,
                    "alice",
                    &config(&registry, false)
                ));
                // Nothing of the rejected session is kept, and it is renewed
                // so that a store on the server drops the old state.
                assert!(session.entries().is_empty());
                assert_eq!(session.status(), actix_session::SessionStatus::Renewed);
                assert!(SessionAuthenticator::check_concurrent_session(
                    &session,
                    "alice",
                    &SessionConfig::new()
                ));
            }

            #[actix_web::test]
            async fn identifier_of_another_user_is_rejected_without_logging_them_out() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = config(&registry, false);
                registry
                    .register_new_session(
                        "bob-session",
                        "bob",
                        config.get_concurrent_sessions().unwrap().limit(),
                    )
                    .unwrap();
                let req = TestRequest::default().to_http_request();
                let session = actix_session::SessionExt::get_session(&req);
                session
                    .insert("security_session_id", "bob-session")
                    .unwrap();

                assert!(!SessionAuthenticator::check_concurrent_session(
                    &session, "alice", &config
                ));
                assert!(registry.get_session_information("bob-session").is_some());
            }

            #[cfg(feature = "csrf")]
            mod with_csrf {
                use super::*;
                use crate::http::security::csrf::{CsrfConfig, CsrfProtection, CsrfToken};
                use actix_web::{HttpMessage, HttpRequest};

                /// A login page: answers with the token its form sends back,
                /// and 409 to a user who is already logged in.
                async fn login_page(
                    req: HttpRequest,
                    session: Session,
                    config: web::Data<SessionConfig>,
                ) -> HttpResponse {
                    let logged_in =
                        SessionAuthenticator::get_session_user(&session, &config).is_some();
                    let token = req
                        .extensions()
                        .get::<CsrfToken>()
                        .map(|token| token.value().to_string())
                        .unwrap_or_default();
                    if logged_in {
                        HttpResponse::Conflict().body(token)
                    } else {
                        HttpResponse::Ok().body(token)
                    }
                }

                macro_rules! csrf_app {
                    ($config:expr) => {
                        init_service(
                            App::new()
                                .wrap(CsrfProtection::new(CsrfConfig::new()))
                                .wrap(
                                    SessionMiddleware::builder(
                                        CookieSessionStore::default(),
                                        Key::generate(),
                                    )
                                    .cookie_secure(false)
                                    .build(),
                                )
                                .app_data(web::Data::new($config))
                                .route("/login", web::get().to(login_page))
                                .route("/login", web::post().to(relogin))
                                .route("/user", web::get().to(user_only)),
                        )
                        .await
                    };
                }

                /// Loads the login page: status, token, and the session
                /// cookie when the response sets one.
                macro_rules! page {
                    ($app:expr, $cookie:expr) => {{
                        let mut req = TestRequest::get().uri("/login");
                        if let Some(cookie) = $cookie {
                            req = req.cookie(cookie);
                        }
                        let resp = call_service(&$app, req.to_request()).await;
                        let status = resp.status();
                        let cookie = session_cookie(&resp);
                        let token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
                        (status, token, cookie)
                    }};
                }

                macro_rules! submit {
                    ($app:expr, $cookie:expr, $token:expr) => {
                        call_service(
                            &$app,
                            TestRequest::post()
                                .uri("/login")
                                .cookie($cookie.clone())
                                .insert_header(("X-CSRF-TOKEN", $token.as_str()))
                                .to_request(),
                        )
                        .await
                    };
                }

                /// Logs alice in; returns her session cookie and the token of
                /// that session.
                macro_rules! logged_in {
                    ($app:expr) => {{
                        let (status, token, cookie) = page!($app, None::<Cookie<'static>>);
                        assert_eq!(status, StatusCode::OK);
                        let resp = submit!($app, cookie.expect("anonymous session"), token);
                        assert_eq!(resp.status(), StatusCode::OK);
                        (session_cookie(&resp).expect("login cookie"), token)
                    }};
                }

                #[actix_web::test]
                async fn form_opened_before_the_session_ended_logs_in() {
                    let registry = Arc::new(InMemorySessionRegistry::new());
                    let app = csrf_app!(config(&registry, true));
                    let (stale, token) = logged_in!(app);
                    registry.remove_session_information(&only_session_id(&registry));

                    // The token is checked before the handler ends the session.
                    let resp = submit!(app, stale, token);
                    assert_eq!(resp.status(), StatusCode::OK);
                    let fresh = session_cookie(&resp).expect("cookie of the new session");
                    assert_eq!(registry.len(), 1);
                    assert_eq!(status!(app, "/user", fresh), StatusCode::OK);
                    assert_eq!(status!(app, "/user", stale), StatusCode::UNAUTHORIZED);
                }

                #[actix_web::test]
                async fn token_of_an_ended_session_goes_with_it() {
                    let registry = Arc::new(InMemorySessionRegistry::new());
                    let app = csrf_app!(config(&registry, false));
                    let (stale, token) = logged_in!(app);
                    registry.remove_session_information(&only_session_id(&registry));

                    // The page that ends the session was given the old token
                    // before the handler ran, and still shows it.
                    let (status, shown, emptied) = page!(app, Some(stale));
                    assert_eq!(status, StatusCode::OK);
                    assert_eq!(shown, token);
                    let emptied = emptied.expect("cookie of the emptied session");

                    let resp = submit!(app, emptied, shown);
                    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
                    assert!(registry.is_empty());

                    // Loading the page again gives a token that works.
                    let emptied = session_cookie(&resp).unwrap_or(emptied);
                    let (status, renewed, cookie) = page!(app, Some(emptied.clone()));
                    assert_eq!(status, StatusCode::OK);
                    assert_ne!(renewed, token);
                    let resp = submit!(app, cookie.unwrap_or(emptied), renewed);
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(registry.len(), 1);
                }
            }
        }

        #[actix_web::test]
        async fn logout_purges_the_session() {
            let app = app!(SessionConfig::new());

            let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
            let cookie = session_cookie(&resp).expect("login cookie");

            let req = TestRequest::post()
                .uri("/logout")
                .cookie(cookie.clone())
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cleared = session_cookie(&resp).expect("clearing cookie");
            assert_eq!(cleared.value(), "");
            assert!(cleared
                .max_age()
                .map(|age| age.is_zero() || age.is_negative())
                .unwrap_or(false));
        }
    }
}
