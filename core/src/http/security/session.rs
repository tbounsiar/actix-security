//! Session-based Authentication.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's session-based authentication with `HttpSession`.
//!
//! # Features
//! - Store user in session after login
//! - Session fixation protection (migrate, new session, or none)
//! - Session invalidation on logout
//! - Idle timeout and maximum lifetime, enforced whatever the session store
//! - Concurrent session control (Spring's `maximumSessions`), see [`concurrency`]
//! - Integration with actix-session
//!
//! # Timeouts
//!
//! `login` writes the time into the session, and every read of the session
//! user checks it: a session not used for [`SessionConfig::idle_timeout`]
//! (30 minutes by default) or older than [`SessionConfig::max_lifetime`]
//! (12 hours by default) is emptied and the request is anonymous. The check
//! does not depend on the store. `CookieSessionStore` keeps the state in the
//! cookie and expires nothing itself: without these limits a copy of a
//! session cookie would authenticate for as long as the cookie key is in use.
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
//! // Configure session authenticator with fixation protection.
//! // `config_authenticator` takes a plain function.
//! fn authenticator() -> SessionAuthenticator {
//!     SessionAuthenticator::new(
//!         SessionConfig::new().fixation_strategy(SessionFixationStrategy::MigrateSession),
//!     )
//! }
//!
//! App::new()
//!     .wrap(SecurityTransform::new()
//!         .config_authenticator(authenticator)
//!         .config_authorizer(|| /* ... */))
//!     // Registered last, so it runs first: the session has to be loaded
//!     // before the authenticator reads it
//!     .wrap(session_middleware)
//! ```

pub mod concurrency;

pub use concurrency::{
    ConcurrentSessionControl, InMemorySessionRegistry, SessionInformation, SessionLimit,
    SessionRegistry,
};

use crate::http::security::config::Authenticator;
use crate::http::security::report::{credential, Event, Report};
use crate::http::security::User;
use actix_session::SessionExt;
use actix_web::dev::ServiceRequest;
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How far in the future a stored time may be. Servers that share the
/// sessions do not have the same clock to the second.
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// The time of the last request is written back at most this often.
const MAX_ACTIVITY_RESOLUTION: Duration = Duration::from_secs(60);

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

/// When `login` created the session and when a request was last recorded for
/// it, in milliseconds since the Unix epoch.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct SessionTimestamps {
    created: u64,
    last_request: u64,
}

/// `None` for a clock set before 1970.
fn millis_since_epoch(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH).ok().map(as_millis)
}

fn now_millis() -> Option<u64> {
    millis_since_epoch(SystemTime::now())
}

fn as_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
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
///     .fixation_strategy(SessionFixationStrategy::MigrateSession)
///     .idle_timeout(Duration::from_secs(15 * 60))
///     .max_lifetime(Duration::from_secs(8 * 60 * 60));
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
    /// Session key for the login time and the time of the last request
    timestamps_key: String,
    /// Session fixation protection strategy
    fixation_strategy: SessionFixationStrategy,
    /// Concurrent session control, off when `None`
    concurrency: Option<ConcurrentSessionControl>,
    /// A session not used for this long is ended; no limit when `None`
    idle_timeout: Option<Duration>,
    /// A session is ended this long after its login; no limit when `None`
    max_lifetime: Option<Duration>,
    /// Deprecated, never enforced
    maximum_sessions: Option<usize>,
    /// Deprecated, never enforced
    expire_oldest_session: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionConfig {
    /// Default of [`SessionConfig::idle_timeout`]: 30 minutes.
    pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

    /// Default of [`SessionConfig::max_lifetime`]: 12 hours.
    pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);

    /// Create a new session configuration with default keys, an idle timeout
    /// of 30 minutes and a maximum lifetime of 12 hours.
    pub fn new() -> Self {
        Self {
            user_key: "security_user".to_string(),
            authenticated_key: "security_authenticated".to_string(),
            saved_request_key: "security_saved_request".to_string(),
            session_id_key: "security_session_id".to_string(),
            timestamps_key: "security_timestamps".to_string(),
            fixation_strategy: SessionFixationStrategy::MigrateSession,
            concurrency: None,
            idle_timeout: Some(Self::DEFAULT_IDLE_TIMEOUT),
            max_lifetime: Some(Self::DEFAULT_MAX_LIFETIME),
            maximum_sessions: None,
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

    /// Set the session key for the login time and the time of the last
    /// request.
    pub fn timestamps_key(mut self, key: &str) -> Self {
        self.timestamps_key = key.to_string();
        self
    }

    /// End a session that was not used for `timeout` (30 minutes by default).
    ///
    /// "Used" means that the session user was read: by `SessionAuthenticator`
    /// in `SecurityTransform`, or by
    /// [`SessionAuthenticator::get_session_user`] and
    /// [`SessionAuthenticator::is_authenticated`]. The time of the last
    /// request is kept in the session and written back at most once a minute
    /// (every tenth of the timeout when that is shorter), so a session can
    /// end that much earlier than `timeout` after its last request. Each
    /// write is a change of the session: actix-session saves the state and
    /// sends the session cookie again.
    ///
    /// The session of a user who stays active is not ended by this limit;
    /// [`SessionConfig::max_lifetime`] is the one that ends it. With
    /// `CookieSessionStore` the time of the last request travels in the
    /// cookie, so this holds for a client that sends back the cookie it
    /// last received: one that keeps sending the cookie of the login is
    /// ended `timeout` after it.
    ///
    /// # Spring Equivalent
    /// `server.servlet.session.timeout`
    ///
    /// # Panics
    /// If `timeout` is zero. Use [`SessionConfig::no_idle_timeout`] to remove
    /// the limit.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        assert!(
            !timeout.is_zero(),
            "idle_timeout must not be zero; call no_idle_timeout() to remove the limit"
        );
        self.idle_timeout = Some(timeout);
        self
    }

    /// Never end a session for being unused.
    ///
    /// With a store that expires nothing itself (`CookieSessionStore`), a
    /// copy of a session cookie then works until the maximum lifetime of the
    /// session, however long nobody used it.
    pub fn no_idle_timeout(mut self) -> Self {
        self.idle_timeout = None;
        self
    }

    /// End a session `lifetime` after its login, used or not (12 hours by
    /// default). The user has to log in again.
    ///
    /// This is the limit that holds against a stolen session cookie: whoever
    /// uses the copy keeps it from idling, and with `CookieSessionStore`
    /// neither a logout nor a new login of the user ends it (see
    /// [`SessionConfig::concurrent_sessions`] for that).
    ///
    /// # Panics
    /// If `lifetime` is zero. Use [`SessionConfig::no_max_lifetime`] to
    /// remove the limit.
    pub fn max_lifetime(mut self, lifetime: Duration) -> Self {
        assert!(
            !lifetime.is_zero(),
            "max_lifetime must not be zero; call no_max_lifetime() to remove the limit"
        );
        self.max_lifetime = Some(lifetime);
        self
    }

    /// Never end a session for its age.
    ///
    /// With a store that expires nothing itself (`CookieSessionStore`), a
    /// copy of a session cookie that is used often enough then works for as
    /// long as the cookie key is in use.
    pub fn no_max_lifetime(mut self) -> Self {
        self.max_lifetime = None;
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

    /// Set the idle timeout. Same as [`SessionConfig::idle_timeout`].
    ///
    /// Until 0.5.0 the value was stored and never enforced.
    ///
    /// # Panics
    /// If `duration` is zero.
    #[deprecated(note = "renamed to idle_timeout; the value is now enforced")]
    pub fn timeout(self, duration: Duration) -> Self {
        self.idle_timeout(duration)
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

    /// Get the key of the login time and the time of the last request.
    pub fn get_timestamps_key(&self) -> &str {
        &self.timestamps_key
    }

    /// Get the idle timeout, `None` when sessions are never ended for being
    /// unused.
    pub fn get_idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    /// Get the maximum lifetime, `None` when sessions are never ended for
    /// their age.
    pub fn get_max_lifetime(&self) -> Option<Duration> {
        self.max_lifetime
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

    /// Get the idle timeout. Same as [`SessionConfig::get_idle_timeout`].
    #[deprecated(note = "renamed to get_idle_timeout")]
    pub fn get_timeout(&self) -> Option<Duration> {
        self.idle_timeout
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
/// - User must be logged in via `SessionAuthenticator::login()`: a session
///   that holds a user but not the times `login` writes is not authenticated
///   while an idle timeout or a maximum lifetime is set, which is the default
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
    /// 1. Checks a session that already holds a user, as
    ///    [`get_session_user`](Self::get_session_user) does: one that has
    ///    ended is emptied, so nothing of it is carried into the new login
    /// 2. Applies session fixation protection based on configuration
    /// 3. With concurrent session control, registers a new session identifier
    ///    (refused with [`SessionError::MaxSessionsExceeded`] when the limit is
    ///    reached and `max_sessions_prevents_login` is set)
    /// 4. Stores user data in the session
    /// 5. Sets the authenticated flag
    /// 6. Writes the time, from which [`SessionConfig::idle_timeout`] and
    ///    [`SessionConfig::max_lifetime`] are counted; logging in again in the
    ///    same session starts both again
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

        // A session that already holds a user is checked as a read of that
        // user checks it. A login route is often outside the middleware, so
        // nothing else may have looked at it: without this, a login over a
        // session that has ended would keep whatever the application had put
        // in it.
        let _ = Self::get_session_user(session, config);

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
                    if matches!(e, SessionError::MaxSessionsExceeded) {
                        Report::failure(credential::SESSION, "session_limit")
                            .user(user.get_username())
                            .emit();
                    }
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

        Report::new(Event::SessionCreated)
            .user(user.get_username())
            .emit();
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
        // Written whatever the limits are, so that a limit set later applies
        // to the sessions that already exist. Without a clock the session
        // gets the oldest time there is: no read accepts it meanwhile (see
        // `check_lifetime`), and it is past every limit once the clock is
        // back.
        let now = now_millis().unwrap_or(0);
        session
            .insert(
                &config.timestamps_key,
                SessionTimestamps {
                    created: now,
                    last_request: now,
                },
            )
            .map_err(insert_error)?;
        Ok(())
    }

    fn remove_security_keys(session: &actix_session::Session, config: &SessionConfig) {
        session.remove(&config.user_key);
        session.remove(&config.authenticated_key);
        session.remove(&config.session_id_key);
        session.remove(&config.timestamps_key);
    }

    /// Whether the session is within its idle timeout and its maximum
    /// lifetime. Records the request when it is. The error is the reason for
    /// the audit log.
    fn check_lifetime(
        session: &actix_session::Session,
        config: &SessionConfig,
    ) -> Result<(), &'static str> {
        if config.idle_timeout.is_none() && config.max_lifetime.is_none() {
            return Ok(());
        }
        // A session without times is refused rather than given the current
        // time: when the store keeps the state in the cookie, the same cookie
        // could be presented again and again and would be new every time.
        let Some(times) = session
            .get::<SessionTimestamps>(&config.timestamps_key)
            .ok()
            .flatten()
        else {
            return Err("no_timestamps");
        };
        // Taken for 0, a clock that cannot be read would end nothing.
        let Some(now) = now_millis() else {
            return Err("unusable_clock");
        };
        // A time that far ahead of the clock was not written by a server that
        // agrees with this one: counting from it would lengthen the session.
        let latest = now.saturating_add(as_millis(MAX_CLOCK_SKEW));
        if times.created > latest || times.last_request > latest {
            return Err("timestamps_in_the_future");
        }
        if let Some(lifetime) = config.max_lifetime {
            if now.saturating_sub(times.created) >= as_millis(lifetime).max(1) {
                return Err("max_lifetime");
            }
        }
        if let Some(timeout) = config.idle_timeout {
            let timeout = as_millis(timeout).max(1);
            let unused = now.saturating_sub(times.last_request);
            if unused >= timeout {
                return Err("idle_timeout");
            }
            // Not on every request: each write makes actix-session save the
            // state and send the cookie again, which with the cookie store
            // is the whole state.
            if unused >= (timeout / 10).min(as_millis(MAX_ACTIVITY_RESOLUTION)) {
                let recorded = SessionTimestamps {
                    last_request: now,
                    ..times
                };
                // On failure the session only keeps the older time.
                let _ = session.insert(&config.timestamps_key, recorded);
            }
        }
        Ok(())
    }

    /// Empty a session that failed a check and drop its registration.
    fn end_session(session: &actix_session::Session, username: &str, config: &SessionConfig) {
        if let Some(control) = &config.concurrency {
            let registry = control.registry();
            if let Some(id) = session.get::<String>(&config.session_id_key).ok().flatten() {
                // Only drop the entry this session owns: a session claiming
                // another user's identifier must not log that user out.
                let owned = registry
                    .get_session_information(&id)
                    .is_some_and(|info| info.principal() == username);
                if owned {
                    registry.remove_session_information(&id);
                }
            }
        }
        // Not purge(): actix-session ignores every write to a purged session,
        // so a login later in this request (a login form posted with a stale
        // cookie) would store nothing while its registration stayed behind.
        session.clear();
        session.renew();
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
        Self::check_registration(session, username, config)
            .map_err(|reason| Self::ended(username, reason).emit())
            .is_ok()
    }

    /// [`check_concurrent_session`](Self::check_concurrent_session) without
    /// the audit event. The error is its reason.
    fn check_registration(
        session: &actix_session::Session,
        username: &str,
        config: &SessionConfig,
    ) -> Result<(), &'static str> {
        let Some(control) = &config.concurrency else {
            return Ok(());
        };
        let registry = control.registry();
        let id = session.get::<String>(&config.session_id_key).ok().flatten();
        let info = id
            .as_deref()
            .and_then(|id| registry.get_session_information(id));

        match (id, info) {
            (Some(id), Some(info)) if !info.is_expired() && info.principal() == username => {
                registry.refresh_last_request(&id);
                Ok(())
            }
            _ => {
                Self::end_session(session, username, config);
                // Logged out, expired, or replaced by a newer login: the
                // registry does not keep what became of a session.
                Err("not_in_registry")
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
    /// `CookieSessionStore` the cookie is the state: the copy authenticates
    /// until [`SessionConfig::idle_timeout`] or
    /// [`SessionConfig::max_lifetime`] ends it, unless concurrent session
    /// control ([`SessionConfig::concurrent_sessions`]) is on, which rejects
    /// it at once.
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
        if let Some(user) = Self::stored_user(session, config) {
            Report::new(Event::Logout).user(user.get_username()).emit();
        }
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
    /// The flag is not enough: the session also has to hold a user and to
    /// pass the checks of [`SessionAuthenticator::get_session_user`], idle
    /// timeout, maximum lifetime and, with concurrent session control, the
    /// registry.
    pub fn is_authenticated(session: &actix_session::Session, config: &SessionConfig) -> bool {
        Self::authenticated_flag(session, config)
            && Self::get_session_user(session, config).is_some()
    }

    /// Get user from session.
    ///
    /// The session is checked first, and the call counts as a request made
    /// with it:
    ///
    /// - against [`SessionConfig::idle_timeout`] and
    ///   [`SessionConfig::max_lifetime`], from the times `login` wrote. A
    ///   session that holds a user without them (written by a version up to
    ///   0.5.0, or by hand) fails while either limit is set;
    /// - with concurrent session control, against the registry
    ///   ([`SessionAuthenticator::check_concurrent_session`]): a session that
    ///   was expired, logged out or replaced by a newer login fails.
    ///
    /// A session that fails has no user and is emptied. Emptying writes to
    /// the session, and so does recording the request: do not hold the guard
    /// returned by `Session::entries` across this call. A handler behind
    /// `SecurityTransform` can take the `AuthenticatedUser` extractor
    /// instead, which the same check has already filled.
    pub fn get_session_user(
        session: &actix_session::Session,
        config: &SessionConfig,
    ) -> Option<User> {
        Self::checked_user(session, config)?
            .map_err(|ended| ended.emit())
            .ok()
    }

    /// The user of the session, `None` without one. The error is what the
    /// audit log is to say of a session that was refused.
    fn checked_user(
        session: &actix_session::Session,
        config: &SessionConfig,
    ) -> Option<Result<User, Report>> {
        let user = Self::stored_user(session, config)?;
        if let Err(reason) = Self::check_lifetime(session, config) {
            Self::end_session(session, user.get_username(), config);
            return Some(Err(Self::ended(user.get_username(), reason)));
        }
        // Without this an application that reads the user here, and not
        // through the middleware, would keep serving a session the registry
        // has ended.
        let registered = Self::check_registration(session, user.get_username(), config)
            .map_err(|reason| Self::ended(user.get_username(), reason));
        Some(registered.map(|()| user))
    }

    fn ended(username: &str, reason: &'static str) -> Report {
        Report::new(Event::SessionExpired)
            .credential(credential::SESSION)
            .reason(reason)
            .user(username)
            .regardless()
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
        Self::checked_user(&session, &self.config)?
            .map_err(|ended| ended.defer(req))
            .ok()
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
/// It writes and clears the session of a user. It checks no credentials:
/// the authenticator given to [`new`](Self::new) is kept and not used.
/// Check the password first, then call
/// [`login_with_user`](Self::login_with_user).
///
/// # Example
/// ```rust,ignore
/// let login_service = SessionLoginService::new(
///     memory_authenticator.clone(),
///     session_config,
/// );
///
/// // In login handler
/// async fn login(
///     session: Session,
///     form: Form<LoginForm>,
///     users: Data<MemoryAuthenticator>,
///     login_service: Data<SessionLoginService<MemoryAuthenticator>>,
/// ) -> impl Responder {
///     let user = match users.authenticate(&form.username, &form.password).await {
///         Ok(Some(user)) => user,
///         // Too many password checks at once: this one was not made
///         Err(PasswordCheckError::Overloaded) => {
///             return HttpResponse::ServiceUnavailable().finish()
///         }
///         // Wrong credentials, or a check that did not finish
///         Ok(None) | Err(_) => return HttpResponse::Unauthorized().body("Invalid credentials"),
///     };
///
///     match login_service.login_with_user(&session, &user) {
///         Ok(()) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
///         Err(_) => HttpResponse::InternalServerError().finish(),
///     }
/// }
/// ```
#[derive(Clone)]
pub struct SessionLoginService<A> {
    /// Authenticator for validating credentials
    #[allow(dead_code)]
    credential_authenticator: A,
    /// Session configuration
    config: SessionConfig,
}

impl<A> SessionLoginService<A> {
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
///
/// `authenticate` is synchronous, and `FormLoginService` calls it on the
/// thread that serves the request. An implementation must not hash a
/// password there: that takes tens of milliseconds during which every other
/// connection of the worker waits, and any client can ask for it. No
/// authenticator of this crate implements the trait. To check a password,
/// await `MemoryAuthenticator::authenticate` or
/// `UserDetailsAuthenticator::authenticate` in the login handler and hand the
/// result to `FormLoginHandler`.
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
        assert_eq!(config.get_idle_timeout(), Some(Duration::from_secs(3600)));
        assert!(config.should_expire_oldest());
    }

    #[test]
    fn session_limits_have_defaults_and_can_be_removed() {
        let config = SessionConfig::new();
        assert_eq!(
            config.get_idle_timeout(),
            Some(Duration::from_secs(30 * 60))
        );
        assert_eq!(
            config.get_max_lifetime(),
            Some(Duration::from_secs(12 * 60 * 60))
        );
        assert_eq!(config.get_timestamps_key(), "security_timestamps");

        let config = config
            .idle_timeout(Duration::from_secs(600))
            .max_lifetime(Duration::from_secs(7200))
            .timestamps_key("times");
        assert_eq!(config.get_idle_timeout(), Some(Duration::from_secs(600)));
        assert_eq!(config.get_max_lifetime(), Some(Duration::from_secs(7200)));
        assert_eq!(config.get_timestamps_key(), "times");

        let config = config.no_idle_timeout();
        assert_eq!(config.get_idle_timeout(), None);
        assert_eq!(config.get_max_lifetime(), Some(Duration::from_secs(7200)));
        assert_eq!(config.no_max_lifetime().get_max_lifetime(), None);
    }

    #[test]
    #[should_panic(expected = "idle_timeout must not be zero")]
    fn zero_idle_timeout_is_refused() {
        let _ = SessionConfig::new().idle_timeout(Duration::ZERO);
    }

    #[test]
    #[should_panic(expected = "max_lifetime must not be zero")]
    fn zero_max_lifetime_is_refused() {
        let _ = SessionConfig::new().max_lifetime(Duration::ZERO);
    }

    #[test]
    #[allow(deprecated)]
    #[should_panic(expected = "idle_timeout must not be zero")]
    fn zero_timeout_is_refused_by_the_deprecated_setter_too() {
        let _ = SessionConfig::new().timeout(Duration::ZERO);
    }

    #[test]
    fn clock_set_before_1970_gives_no_time() {
        assert_eq!(
            millis_since_epoch(UNIX_EPOCH + Duration::from_millis(1500)),
            Some(1500)
        );
        assert_eq!(
            millis_since_epoch(UNIX_EPOCH - Duration::from_secs(1)),
            None
        );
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

        fn now() -> u64 {
            now_millis().expect("clock set after 1970")
        }

        /// What `login` writes besides the user, the flag and the identifier.
        fn write_times(session: &Session, config: &SessionConfig) {
            let now = now();
            let times = SessionTimestamps {
                created: now,
                last_request: now,
            };
            session.insert(config.get_timestamps_key(), times).unwrap();
        }

        fn times(session: &Session, config: &SessionConfig) -> SessionTimestamps {
            session
                .get::<SessionTimestamps>(config.get_timestamps_key())
                .unwrap()
                .expect("times written by login")
        }

        /// Let `elapsed` pass for the session: its times move back by as much.
        fn pass(session: &Session, config: &SessionConfig, elapsed: Duration) {
            let stored = times(session, config);
            let aged = SessionTimestamps {
                created: stored.created - as_millis(elapsed),
                last_request: stored.last_request - as_millis(elapsed),
            };
            session.insert(config.get_timestamps_key(), aged).unwrap();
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
            // The limits are on by default: without the times `login` writes
            // the session is still not authenticated (see `lifetime`).
            assert!(!SessionAuthenticator::is_authenticated(&session, &config));
            session
                .insert("security_user", SessionUser::from_user(&user()))
                .unwrap();
            session.insert("security_authenticated", true).unwrap();
            write_times(&session, &config);
            assert!(SessionAuthenticator::is_authenticated(&session, &config));
            assert!(authenticator.get_user(&req).is_some());
        }

        /// Up to 0.5.0 the flag alone was enough.
        #[actix_web::test]
        async fn flag_without_a_user_is_not_authenticated() {
            let configs = [
                SessionConfig::new(),
                SessionConfig::new().no_idle_timeout().no_max_lifetime(),
            ];
            for config in &configs {
                let req = TestRequest::default().to_srv_request();
                let session = req.get_session();
                session
                    .insert(config.get_authenticated_key(), true)
                    .unwrap();
                write_times(&session, config);

                assert!(!SessionAuthenticator::is_authenticated(&session, config));
                assert!(SessionAuthenticator::new(config.clone())
                    .get_user(&req)
                    .is_none());
            }
        }

        mod lifetime {
            use super::*;
            use std::sync::Arc;

            const SECOND: Duration = Duration::from_secs(1);
            const MINUTE: Duration = Duration::from_secs(60);
            const HOUR: Duration = Duration::from_secs(3600);

            type Reader = fn(&ServiceRequest, &Session, &SessionConfig) -> bool;

            /// The three ways the session user is read.
            const READERS: [(&str, Reader); 3] = [
                ("get_session_user", |_, session, config| {
                    SessionAuthenticator::get_session_user(session, config).is_some()
                }),
                ("is_authenticated", |_, session, config| {
                    SessionAuthenticator::is_authenticated(session, config)
                }),
                ("Authenticator::get_user", |req, _, config| {
                    SessionAuthenticator::new(config.clone())
                        .get_user(req)
                        .is_some()
                }),
            ];

            fn logged_in(config: &SessionConfig) -> (ServiceRequest, Session) {
                let req = TestRequest::default().to_srv_request();
                let session = req.get_session();
                SessionAuthenticator::login(&session, &user(), config).unwrap();
                (req, session)
            }

            /// `prepare` runs on a session just logged in. No reader may then
            /// find a user, and nothing of the session may be left.
            fn assert_ended(config: &SessionConfig, prepare: impl Fn(&Session)) {
                // Without fixation protection `login` does not renew the
                // session itself: a renewed session was renewed by the check.
                let config = config
                    .clone()
                    .fixation_strategy(SessionFixationStrategy::None);
                for (name, read) in READERS {
                    let (req, session) = logged_in(&config);
                    session.insert("cart", "kept until now").unwrap();
                    prepare(&session);

                    assert!(!read(&req, &session, &config), "{name}");
                    assert!(session.entries().is_empty(), "{name}");
                    assert_eq!(
                        session.status(),
                        actix_session::SessionStatus::Renewed,
                        "{name}"
                    );
                }
            }

            fn assert_current(config: &SessionConfig, prepare: impl Fn(&Session)) {
                for (name, read) in READERS {
                    let (req, session) = logged_in(config);
                    prepare(&session);
                    assert!(read(&req, &session, config), "{name}");
                }
            }

            fn write(session: &Session, config: &SessionConfig, created: u64, last_request: u64) {
                let times = SessionTimestamps {
                    created,
                    last_request,
                };
                session.insert(config.get_timestamps_key(), times).unwrap();
            }

            /// The session another request with the same cookie would see.
            fn copy_of(session: &Session) -> (ServiceRequest, Session) {
                let req = TestRequest::default().to_srv_request();
                let copy = req.get_session();
                for (key, value) in session.entries().iter() {
                    let value: serde_json::Value = serde_json::from_str(value).unwrap();
                    copy.insert(key, value).unwrap();
                }
                (req, copy)
            }

            #[actix_web::test]
            async fn idle_session_is_ended() {
                let config = SessionConfig::new();
                assert_current(&config, |s| pass(s, &config, 30 * MINUTE - 5 * SECOND));
                assert_ended(&config, |s| pass(s, &config, 30 * MINUTE));

                let config = SessionConfig::new()
                    .idle_timeout(10 * MINUTE)
                    .no_max_lifetime();
                assert_current(&config, |s| pass(s, &config, 10 * MINUTE - 5 * SECOND));
                assert_ended(&config, |s| pass(s, &config, 10 * MINUTE));
            }

            #[actix_web::test]
            async fn session_past_its_maximum_lifetime_is_ended_however_recently_used() {
                let used_now = |config: &SessionConfig, session: &Session, age: Duration| {
                    let now = now();
                    write(session, config, now - as_millis(age), now);
                };

                let config = SessionConfig::new();
                assert_current(&config, |s| used_now(&config, s, 12 * HOUR - 5 * SECOND));
                assert_ended(&config, |s| used_now(&config, s, 12 * HOUR));

                let config = SessionConfig::new().max_lifetime(HOUR).no_idle_timeout();
                assert_current(&config, |s| used_now(&config, s, HOUR - 5 * SECOND));
                assert_ended(&config, |s| used_now(&config, s, HOUR));
            }

            #[actix_web::test]
            async fn used_session_lasts_until_its_maximum_lifetime() {
                let config = SessionConfig::new();
                let (_req, session) = logged_in(&config);

                // Used every 20 minutes, so never idle for 30: 35 times makes
                // 11 hours 40 minutes.
                for used in 1..=35 {
                    pass(&session, &config, 20 * MINUTE);
                    assert!(
                        SessionAuthenticator::get_session_user(&session, &config).is_some(),
                        "use {used}"
                    );
                }
                pass(&session, &config, 20 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());
            }

            #[actix_web::test]
            async fn removed_limit_ends_nothing() {
                let config = SessionConfig::new().no_max_lifetime();
                let (_req, session) = logged_in(&config);
                for _ in 0..3 * 24 * 3 {
                    pass(&session, &config, 20 * MINUTE);
                    assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                }
                pass(&session, &config, 30 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());

                let config = SessionConfig::new().no_idle_timeout();
                let (_req, session) = logged_in(&config);
                pass(&session, &config, 11 * HOUR);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                pass(&session, &config, HOUR);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());

                let config = SessionConfig::new().no_idle_timeout().no_max_lifetime();
                let (_req, session) = logged_in(&config);
                pass(&session, &config, 30 * 24 * HOUR);
                let before = times(&session, &config).last_request;
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                assert_eq!(times(&session, &config).last_request, before);
            }

            #[actix_web::test]
            async fn session_without_times_is_not_authenticated() {
                let limited = [
                    SessionConfig::new(),
                    SessionConfig::new().no_max_lifetime(),
                    SessionConfig::new().no_idle_timeout(),
                ];
                for config in &limited {
                    assert_ended(config, |s| {
                        s.remove(config.get_timestamps_key());
                    });
                }

                // Up to 0.5.0 nothing but the user and the flag was needed.
                // That still holds once both limits are removed.
                let unlimited = SessionConfig::new().no_idle_timeout().no_max_lifetime();
                assert_current(&unlimited, |s| {
                    s.remove(unlimited.get_timestamps_key());
                });
            }

            #[actix_web::test]
            async fn unreadable_times_are_refused() {
                let config = SessionConfig::new();
                assert_ended(&config, |s| {
                    s.insert(config.get_timestamps_key(), "yesterday").unwrap();
                });
            }

            #[actix_web::test]
            async fn times_ahead_of_the_clock_are_refused() {
                let config = SessionConfig::new();
                let ahead = |session: &Session, created: Duration, last_request: Duration| {
                    let now = now();
                    write(
                        session,
                        &config,
                        now + as_millis(created),
                        now + as_millis(last_request),
                    );
                };

                // Clocks of two servers are allowed to disagree by a minute.
                assert_current(&config, |s| ahead(s, 30 * SECOND, 30 * SECOND));
                assert_ended(&config, |s| ahead(s, 2 * MINUTE, 2 * MINUTE));
                assert_ended(&config, |s| ahead(s, Duration::ZERO, 2 * MINUTE));
                assert_ended(&config, |s| ahead(s, 2 * MINUTE, Duration::ZERO));
            }

            #[actix_web::test]
            async fn request_is_recorded_at_most_once_a_minute() {
                let config = SessionConfig::new();
                let (_req, session) = logged_in(&config);

                pass(&session, &config, 50 * SECOND);
                let before = times(&session, &config);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                assert_eq!(times(&session, &config).last_request, before.last_request);

                pass(&session, &config, 15 * SECOND);
                let before = times(&session, &config);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                let after = times(&session, &config);
                assert!(after.last_request >= before.last_request + as_millis(MINUTE));
                assert_eq!(after.created, before.created);
            }

            #[actix_web::test]
            async fn short_timeout_records_the_request_more_often() {
                let config = SessionConfig::new().idle_timeout(100 * SECOND);
                let (_req, session) = logged_in(&config);

                pass(&session, &config, 5 * SECOND);
                let before = times(&session, &config).last_request;
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                assert_eq!(times(&session, &config).last_request, before);

                pass(&session, &config, 8 * SECOND);
                let before = times(&session, &config).last_request;
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                assert!(times(&session, &config).last_request > before);
            }

            #[actix_web::test]
            async fn logging_in_again_starts_the_times_again() {
                let config = SessionConfig::new();
                let (_req, session) = logged_in(&config);
                pass(&session, &config, 11 * HOUR + 50 * MINUTE);

                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                pass(&session, &config, 20 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
            }

            #[actix_web::test]
            async fn ended_session_can_log_in_again_in_the_same_request() {
                let config = SessionConfig::new();
                let (_req, session) = logged_in(&config);
                pass(&session, &config, HOUR);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());

                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
            }

            #[actix_web::test]
            async fn login_over_an_ended_session_keeps_nothing_of_it() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = SessionConfig::new()
                    .concurrent_sessions(ConcurrentSessionControl::new(registry.clone()));
                let (_req, session) = logged_in(&config);
                session.insert("cart", "of the ended session").unwrap();
                pass(&session, &config, 30 * MINUTE);

                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                assert!(session.get::<String>("cart").unwrap().is_none());
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());
                assert_eq!(registry.len(), 1);

                // Within its limits a session keeps what it holds through a
                // login: that is what the default fixation strategy says.
                session.insert("cart", "of the current session").unwrap();
                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                assert_eq!(
                    session.get::<String>("cart").unwrap().as_deref(),
                    Some("of the current session")
                );
                assert_eq!(registry.len(), 1);

                // A session an earlier version created has no times: it has
                // ended as well.
                session.remove(config.get_timestamps_key());
                SessionAuthenticator::login(&session, &user(), &config).unwrap();
                assert!(session.get::<String>("cart").unwrap().is_none());
                assert_eq!(registry.len(), 1);
            }

            #[actix_web::test]
            async fn limits_at_the_ends_of_the_range() {
                // Shorter than the millisecond the times are kept in: counts
                // as one.
                let config = SessionConfig::new().idle_timeout(Duration::from_nanos(1));
                assert_ended(&config, |s| pass(s, &config, Duration::from_millis(1)));
                let config = SessionConfig::new().max_lifetime(Duration::from_nanos(1));
                assert_ended(&config, |s| pass(s, &config, Duration::from_millis(1)));

                // Longer than the clock counts: never reached, even by a
                // session dated 1970.
                let config = SessionConfig::new()
                    .idle_timeout(Duration::MAX)
                    .max_lifetime(Duration::MAX);
                assert_current(&config, |s| write(s, &config, 0, 0));
            }

            /// With the cookie store each copy of a cookie carries its own
            /// time of last use, while the registry holds one entry for the
            /// login. The guide says what follows; this pins it.
            #[actix_web::test]
            async fn copy_that_reaches_a_limit_ends_the_login_in_the_registry() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = SessionConfig::new()
                    .concurrent_sessions(ConcurrentSessionControl::new(registry.clone()));
                let (_req, in_use) = logged_in(&config);
                let (_copy_req, copy) = copy_of(&in_use);
                assert!(SessionAuthenticator::get_session_user(&copy, &config).is_some());

                pass(&copy, &config, 30 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&copy, &config).is_none());
                assert!(registry.is_empty());
                assert!(SessionAuthenticator::get_session_user(&in_use, &config).is_none());
            }

            #[actix_web::test]
            async fn times_are_kept_under_the_configured_key() {
                let config = SessionConfig::new().timestamps_key("times");
                let (_req, session) = logged_in(&config);
                assert!(session
                    .get::<String>("security_timestamps")
                    .is_ok_and(|v| v.is_none()));
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_some());

                pass(&session, &config, 30 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());
            }

            #[actix_web::test]
            async fn session_ended_by_a_limit_leaves_the_registry() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let config = SessionConfig::new()
                    .concurrent_sessions(ConcurrentSessionControl::new(registry.clone()));
                let (_req, session) = logged_in(&config);
                assert_eq!(registry.len(), 1);

                pass(&session, &config, 30 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());
                assert!(registry.is_empty());
            }

            #[actix_web::test]
            async fn ended_session_does_not_log_out_the_owner_of_a_borrowed_identifier() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let control = ConcurrentSessionControl::new(registry.clone());
                registry
                    .register_new_session("bob-session", "bob", control.limit())
                    .unwrap();
                let config = SessionConfig::new().concurrent_sessions(control);
                let (_req, session) = logged_in(&config);
                session
                    .insert(config.get_session_id_key(), "bob-session")
                    .unwrap();

                pass(&session, &config, 30 * MINUTE);
                assert!(SessionAuthenticator::get_session_user(&session, &config).is_none());
                assert!(registry.get_session_information("bob-session").is_some());
            }

            #[actix_web::test]
            async fn refused_login_leaves_no_times() {
                let registry = Arc::new(InMemorySessionRegistry::new());
                let control = ConcurrentSessionControl::new(registry.clone())
                    .max_sessions_prevents_login(true);
                registry
                    .register_new_session("bob-session", "bob", control.limit())
                    .unwrap();
                let config = SessionConfig::new().concurrent_sessions(control);
                let (_req, session) = logged_in(&config);

                let bob = User::new("bob".to_string(), String::new());
                assert!(matches!(
                    SessionAuthenticator::login(&session, &bob, &config),
                    Err(SessionError::MaxSessionsExceeded)
                ));
                assert!(session.entries().is_empty());
            }

            async fn wait(
                session: Session,
                config: web::Data<SessionConfig>,
                seconds: web::Path<u64>,
            ) -> HttpResponse {
                pass(&session, &config, Duration::from_secs(*seconds));
                HttpResponse::Ok().finish()
            }

            macro_rules! get {
                ($app:expr, $uri:expr, $cookie:expr) => {
                    call_service(
                        &$app,
                        TestRequest::get()
                            .uri($uri)
                            .cookie($cookie.clone())
                            .to_request(),
                    )
                    .await
                };
            }

            macro_rules! lifetime_app {
                () => {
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
                            .app_data(web::Data::new(SessionConfig::new()))
                            .route("/login", web::post().to(login))
                            .route("/me", web::get().to(me))
                            .route("/wait/{seconds}", web::get().to(wait)),
                    )
                    .await
                };
            }

            #[actix_web::test]
            async fn expired_cookie_is_replaced_by_the_cookie_of_an_empty_session() {
                let app = lifetime_app!();
                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("login cookie");
                let expired = session_cookie(&get!(app, "/wait/1800", cookie)).expect("cookie");

                let resp = get!(app, "/me", expired);
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                let replaced = session_cookie(&resp).expect("replacement cookie");
                assert_ne!(replaced.value(), "");
                assert_eq!(
                    get!(app, "/me", replaced).status(),
                    StatusCode::UNAUTHORIZED
                );
            }

            #[actix_web::test]
            async fn copy_of_a_cookie_ends_while_the_session_in_use_goes_on() {
                let app = lifetime_app!();
                let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("login cookie");

                // Nothing to record yet: the session is unchanged and no
                // cookie is sent.
                let resp = get!(app, "/me", cookie);
                assert_eq!(resp.status(), StatusCode::OK);
                assert!(session_cookie(&resp).is_none());

                // Two minutes later a request is recorded: the cookie the
                // browser receives holds the new time, a copy made before
                // does not.
                let copy = session_cookie(&get!(app, "/wait/120", cookie)).expect("cookie");
                let resp = get!(app, "/me", copy);
                assert_eq!(resp.status(), StatusCode::OK);
                let in_use = session_cookie(&resp).expect("cookie with the recorded request");

                let copy = session_cookie(&get!(app, "/wait/1740", copy)).expect("cookie");
                let in_use = session_cookie(&get!(app, "/wait/1740", in_use)).expect("cookie");
                assert_eq!(get!(app, "/me", copy).status(), StatusCode::UNAUTHORIZED);
                assert_eq!(get!(app, "/me", in_use).status(), StatusCode::OK);
            }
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

            /// The store decides which spellings are one account, and the
            /// sessions follow the name it returned: a login typed another
            /// way must not be a second principal, with sessions of its own
            /// that neither the limit nor an administrator reaches.
            #[cfg(feature = "user-details")]
            #[actix_web::test]
            async fn spellings_of_one_account_share_its_sessions() {
                use crate::http::security::user::User;
                use crate::http::security::{
                    NoOpPasswordEncoder, UserDetailsAuthenticator, UserDetailsError,
                    UserDetailsService,
                };

                #[derive(Clone)]
                struct CaseInsensitive;

                #[async_trait::async_trait]
                impl UserDetailsService for CaseInsensitive {
                    async fn load_user_by_username(
                        &self,
                        username: &str,
                    ) -> Result<Option<User>, UserDetailsError> {
                        Ok(username
                            .eq_ignore_ascii_case("alice")
                            .then(|| User::with_encoded_password("alice", "secret".into())))
                    }
                }

                async fn login_as(
                    name: web::Path<String>,
                    session: Session,
                    config: web::Data<SessionConfig>,
                ) -> HttpResponse {
                    let users = UserDetailsAuthenticator::new(CaseInsensitive, NoOpPasswordEncoder);
                    let user = users.authenticate(&name, "secret").await.unwrap();
                    SessionAuthenticator::login(&session, &user, &config).unwrap();
                    HttpResponse::Ok().finish()
                }

                let registry = Arc::new(InMemorySessionRegistry::new());
                let app = init_service(
                    App::new()
                        .wrap(
                            SessionMiddleware::builder(
                                CookieSessionStore::default(),
                                Key::generate(),
                            )
                            .cookie_secure(false)
                            .build(),
                        )
                        .app_data(web::Data::new(config(&registry, false)))
                        .route("/login/{name}", web::post().to(login_as))
                        .route("/user", web::get().to(user_only))
                        .route("/logout", web::post().to(logout)),
                )
                .await;

                let mut cookies = Vec::new();
                for uri in ["/login/alice", "/login/ALICE"] {
                    let login = TestRequest::post().uri(uri).to_request();
                    cookies.push(session_cookie(&call_service(&app, login).await).unwrap());
                }

                assert_eq!(registry.get_all_principals(), ["alice"]);
                assert_eq!(
                    status!(app, "/user", cookies[0]),
                    StatusCode::UNAUTHORIZED,
                    "ended by the second login, the limit being one"
                );
                assert_eq!(status!(app, "/user", cookies[1]), StatusCode::OK);

                let logout = TestRequest::post()
                    .uri("/logout")
                    .cookie(cookies[1].clone())
                    .to_request();
                call_service(&app, logout).await;
                assert!(registry.get_all_principals().is_empty());
                assert_eq!(status!(app, "/user", cookies[1]), StatusCode::UNAUTHORIZED);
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
                // Within its limits, so that only the registry can refuse it.
                write_times(&session, &config);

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
                write_times(&session, &config);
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

                registry.expire_session(registry.get_all_sessions("alice", true)[0].session_id());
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
