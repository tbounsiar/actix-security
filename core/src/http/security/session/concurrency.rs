//! Concurrent session control.
//!
//! Limits how many sessions one user may hold at the same time. Every login
//! through [`SessionAuthenticator::login`](super::SessionAuthenticator::login)
//! gets a random session identifier, stored in the session and registered in
//! a [`SessionRegistry`] under the user's name. On each request the session
//! authenticator checks the identifier against the registry: a session that
//! was expired, removed or never registered is emptied and the request is
//! treated as anonymous, so the authorizer answers 401 or redirects to its
//! login URL. Logout removes the identifier from the registry.
//!
//! [`SessionAuthenticator::get_session_user`](super::SessionAuthenticator::get_session_user)
//! and [`SessionAuthenticator::is_authenticated`](super::SessionAuthenticator::is_authenticated)
//! make the same check, for an application that reads the session in its
//! handlers instead of going through the middleware.
//!
//! When a login would exceed the limit, the registry either refuses it
//! (`max_sessions_prevents_login(true)`) or expires the least recently used
//! sessions of that user to make room (the default).
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::session::{
//!     ConcurrentSessionControl, InMemorySessionRegistry, SessionConfig,
//! };
//! use std::sync::Arc;
//!
//! let registry = Arc::new(InMemorySessionRegistry::new());
//! let config = SessionConfig::new().concurrent_sessions(
//!     ConcurrentSessionControl::new(registry.clone())
//!         .maximum_sessions(1)
//!         .max_sessions_prevents_login(false),
//! );
//! ```
//!
//! # Spring Security Comparison
//!
//! | Spring | actix-security |
//! |--------|----------------|
//! | `sessionManagement().maximumSessions(n)` | `ConcurrentSessionControl::maximum_sessions(n)` |
//! | `maxSessionsPreventsLogin(true)` | `ConcurrentSessionControl::max_sessions_prevents_login(true)` |
//! | `SessionRegistry`, `SessionRegistryImpl` | [`SessionRegistry`], [`InMemorySessionRegistry`] |
//! | `SessionInformation` | [`SessionInformation`] |
//! | `ConcurrentSessionFilter` | the check in `SessionAuthenticator::get_user`, `get_session_user` and `is_authenticated` |
//!
//! Differences: an unregistered session is rejected (Spring lets it through),
//! there is no `expiredUrl` (an expired session follows the normal
//! unauthenticated path), and the limit check and the registration happen
//! atomically in the registry, so two simultaneous logins cannot both pass a
//! limit of one.

use super::SessionError;
use rand::RngCore;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

/// Information about one registered session.
///
/// # Spring Security Equivalent
/// `SessionInformation`
#[derive(Clone, PartialEq, Eq)]
pub struct SessionInformation {
    principal: String,
    session_id: String,
    last_request: SystemTime,
    expired: bool,
}

impl SessionInformation {
    /// Create session information. Used by [`SessionRegistry`] implementations.
    pub fn new(
        principal: impl Into<String>,
        session_id: impl Into<String>,
        last_request: SystemTime,
        expired: bool,
    ) -> Self {
        Self {
            principal: principal.into(),
            session_id: session_id.into(),
            last_request,
            expired,
        }
    }

    /// The username the session belongs to.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The identifier generated at login. It is a credential: do not log it.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Time of the last request made with this session.
    pub fn last_request(&self) -> SystemTime {
        self.last_request
    }

    /// Whether the session has been expired and must be rejected.
    pub fn is_expired(&self) -> bool {
        self.expired
    }
}

// The session id is a credential: keep it out of `{:?}` output and logs.
impl std::fmt::Debug for SessionInformation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionInformation")
            .field("principal", &self.principal)
            .field("session_id", &"[REDACTED]")
            .field("last_request", &self.last_request)
            .field("expired", &self.expired)
            .finish()
    }
}

/// The limit applied when a new session is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimit {
    /// Maximum number of live sessions per user. `None` means unlimited.
    pub maximum_sessions: Option<usize>,
    /// Refuse the new login when the maximum is reached, instead of expiring
    /// the least recently used sessions.
    pub prevents_login: bool,
}

/// Registry of the sessions created by login.
///
/// A principal is the username of the [`User`](crate::http::security::User)
/// given to [`SessionAuthenticator::login`](super::SessionAuthenticator::login):
/// the one the user store returned, not the one that was typed. The registry
/// compares it exactly. To end the sessions of a user, load the user from the
/// store and ask for its username.
///
/// # Spring Security Equivalent
/// `SessionRegistry`
///
/// Methods are synchronous because they run inside `Authenticator::get_user`.
/// An implementation backed by a remote store (Redis, a database) should keep
/// its calls short or answer from a local cache.
pub trait SessionRegistry: Send + Sync {
    /// Register `session_id` for `principal`, enforcing `limit`.
    ///
    /// Counting the live sessions of `principal`, refusing or expiring the
    /// oldest ones, and inserting the new one must happen atomically:
    /// otherwise two logins at the same time can both pass a limit of one.
    ///
    /// Returns [`SessionError::MaxSessionsExceeded`] when the login is refused
    /// (limit reached with `prevents_login`, or the registry is full).
    fn register_new_session(
        &self,
        session_id: &str,
        principal: &str,
        limit: SessionLimit,
    ) -> Result<(), SessionError>;

    /// Information about a session, or `None` if it is unknown.
    fn get_session_information(&self, session_id: &str) -> Option<SessionInformation>;

    /// Sessions of `principal`, optionally including expired ones.
    fn get_all_sessions(&self, principal: &str, include_expired: bool) -> Vec<SessionInformation>;

    /// Usernames with at least one live session (not expired, not timed out).
    fn get_all_principals(&self) -> Vec<String>;

    /// Record a request made with `session_id`.
    fn refresh_last_request(&self, session_id: &str);

    /// Mark a session as expired. Its next request is rejected.
    ///
    /// # Spring Equivalent
    /// `SessionInformation.expireNow()`
    fn expire_session(&self, session_id: &str);

    /// Forget a session (logout).
    fn remove_session_information(&self, session_id: &str);
}

/// Concurrent session control settings, set with
/// [`SessionConfig::concurrent_sessions`](super::SessionConfig::concurrent_sessions).
///
/// # Spring Security Equivalent
/// `sessionManagement().maximumSessions(n).maxSessionsPreventsLogin(bool)`
#[derive(Clone)]
pub struct ConcurrentSessionControl {
    registry: Arc<dyn SessionRegistry>,
    maximum_sessions: Option<usize>,
    prevents_login: bool,
}

impl ConcurrentSessionControl {
    /// Track sessions in `registry`. Defaults: one session per user, a new
    /// login expires the older session.
    pub fn new(registry: Arc<dyn SessionRegistry>) -> Self {
        Self {
            registry,
            maximum_sessions: Some(1),
            prevents_login: false,
        }
    }

    /// Maximum number of sessions per user.
    ///
    /// # Panics
    /// If `max` is 0. Use [`ConcurrentSessionControl::unlimited_sessions`]
    /// to track sessions without a limit.
    pub fn maximum_sessions(mut self, max: usize) -> Self {
        assert!(max > 0, "maximum_sessions must be at least 1");
        self.maximum_sessions = Some(max);
        self
    }

    /// Track sessions (so they can be listed and expired) without a limit.
    ///
    /// # Spring Equivalent
    /// `maximumSessions(-1)`
    pub fn unlimited_sessions(mut self) -> Self {
        self.maximum_sessions = None;
        self
    }

    /// Refuse a login once the maximum is reached (`true`), or expire the
    /// least recently used sessions of that user (`false`, the default).
    ///
    /// With `true`, a user who closes the browser without logging out cannot
    /// log in again until the old session is removed from the registry (idle
    /// timeout, or an administrator calling `expire_session`). The same
    /// happens when a login form is submitted twice at once: the refused
    /// request's cookie can arrive last and replace the accepted one. Disable
    /// the submit button after the first click.
    pub fn max_sessions_prevents_login(mut self, prevents: bool) -> Self {
        self.prevents_login = prevents;
        self
    }

    /// The registry sessions are tracked in.
    pub fn registry(&self) -> &Arc<dyn SessionRegistry> {
        &self.registry
    }

    /// The limit passed to [`SessionRegistry::register_new_session`].
    pub fn limit(&self) -> SessionLimit {
        SessionLimit {
            maximum_sessions: self.maximum_sessions,
            prevents_login: self.prevents_login,
        }
    }
}

/// Generate a session identifier: 32 bytes from the thread CSPRNG, hex encoded.
pub(crate) fn generate_session_id() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Entry {
    principal: String,
    last_request: SystemTime,
    last_seen: Instant,
    expired: bool,
}

impl Entry {
    fn info(&self, session_id: &str) -> SessionInformation {
        SessionInformation::new(
            self.principal.clone(),
            session_id,
            self.last_request,
            self.expired,
        )
    }
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<String, Entry>,
    by_principal: HashMap<String, HashSet<String>>,
    last_sweep: Option<Instant>,
}

impl Inner {
    fn remove(&mut self, session_id: &str) {
        if let Some(entry) = self.sessions.remove(session_id) {
            if let Some(ids) = self.by_principal.get_mut(&entry.principal) {
                ids.remove(session_id);
                if ids.is_empty() {
                    self.by_principal.remove(&entry.principal);
                }
            }
        }
    }

    fn sweep(&mut self, now: Instant, idle_timeout: Duration) {
        let stale: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_seen) >= idle_timeout)
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            self.remove(&id);
        }
        self.last_sweep = Some(now);
    }
}

/// In-memory [`SessionRegistry`].
///
/// # Spring Security Equivalent
/// `SessionRegistryImpl`
///
/// Memory is bounded three ways:
/// - sessions idle for longer than `idle_timeout` (30 minutes by default)
///   count as gone and are swept regularly, so sessions that end without a
///   logout do not pile up;
/// - sessions expired to make room for a new login are removed at once, so a
///   user who logs in again and again holds at most `maximum_sessions`
///   entries;
/// - at most `maximum_entries` sessions (100,000 by default) are held; past
///   that, logins are refused.
///
/// The idle timeout acts as a session timeout: set it to at least
/// [`SessionConfig::idle_timeout`](super::SessionConfig::idle_timeout), or
/// users are logged out earlier.
///
/// The registry lives in the process. After a restart, or across several
/// instances, sessions it does not know are rejected and their users must
/// log in again; use a shared implementation for several instances.
pub struct InMemorySessionRegistry {
    inner: Mutex<Inner>,
    idle_timeout: Duration,
    maximum_entries: usize,
}

impl Default for InMemorySessionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemorySessionRegistry {
    /// Default idle timeout, the servlet session default Spring relies on.
    pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
    /// Default cap on the number of registered sessions.
    pub const DEFAULT_MAXIMUM_ENTRIES: usize = 100_000;

    /// Create an empty registry with the default limits.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            idle_timeout: Self::DEFAULT_IDLE_TIMEOUT,
            maximum_entries: Self::DEFAULT_MAXIMUM_ENTRIES,
        }
    }

    /// Forget sessions with no request for `timeout`.
    ///
    /// # Panics
    /// If `timeout` is zero.
    pub fn idle_timeout(mut self, timeout: Duration) -> Self {
        assert!(!timeout.is_zero(), "idle_timeout must not be zero");
        self.idle_timeout = timeout;
        self
    }

    /// Refuse new logins once `max` sessions are registered.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn maximum_entries(mut self, max: usize) -> Self {
        assert!(max > 0, "maximum_entries must be at least 1");
        self.maximum_entries = max;
        self
    }

    /// Number of sessions currently held, idle ones not yet swept included.
    pub fn len(&self) -> usize {
        self.lock().sessions.len()
    }

    /// Whether no session is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // No operation below can panic half-way through an update, so the
        // state behind a poisoned lock is still consistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sweep_interval(&self) -> Duration {
        self.idle_timeout.min(Duration::from_secs(60))
    }

    fn maybe_sweep(&self, inner: &mut Inner, now: Instant) {
        let due = inner
            .last_sweep
            .is_none_or(|last| now.saturating_duration_since(last) >= self.sweep_interval());
        if due {
            inner.sweep(now, self.idle_timeout);
        }
    }

    fn is_idle(&self, entry: &Entry, now: Instant) -> bool {
        now.saturating_duration_since(entry.last_seen) >= self.idle_timeout
    }
}

impl SessionRegistry for InMemorySessionRegistry {
    fn register_new_session(
        &self,
        session_id: &str,
        principal: &str,
        limit: SessionLimit,
    ) -> Result<(), SessionError> {
        let now = Instant::now();
        let mut inner = self.lock();
        self.maybe_sweep(&mut inner, now);
        inner.remove(session_id);

        if let Some(max) = limit.maximum_sessions {
            let mut live: Vec<(String, Instant)> = inner
                .by_principal
                .get(principal)
                .into_iter()
                .flatten()
                .filter_map(|id| {
                    let entry = inner.sessions.get(id)?;
                    (!entry.expired && !self.is_idle(entry, now))
                        .then(|| (id.clone(), entry.last_seen))
                })
                .collect();

            if live.len() >= max {
                if limit.prevents_login {
                    return Err(SessionError::MaxSessionsExceeded);
                }
                live.sort_by_key(|(_, seen)| *seen);
                let excess = live.len() + 1 - max;
                for (id, _) in live.into_iter().take(excess) {
                    inner.remove(&id);
                }
            }
        }

        if inner.sessions.len() >= self.maximum_entries {
            inner.sweep(now, self.idle_timeout);
            if inner.sessions.len() >= self.maximum_entries {
                return Err(SessionError::MaxSessionsExceeded);
            }
        }

        inner.sessions.insert(
            session_id.to_string(),
            Entry {
                principal: principal.to_string(),
                last_request: SystemTime::now(),
                last_seen: now,
                expired: false,
            },
        );
        inner
            .by_principal
            .entry(principal.to_string())
            .or_default()
            .insert(session_id.to_string());
        Ok(())
    }

    fn get_session_information(&self, session_id: &str) -> Option<SessionInformation> {
        let now = Instant::now();
        let inner = self.lock();
        let entry = inner.sessions.get(session_id)?;
        if self.is_idle(entry, now) {
            return None;
        }
        Some(entry.info(session_id))
    }

    fn get_all_sessions(&self, principal: &str, include_expired: bool) -> Vec<SessionInformation> {
        let now = Instant::now();
        let inner = self.lock();
        inner
            .by_principal
            .get(principal)
            .into_iter()
            .flatten()
            .filter_map(|id| {
                let entry = inner.sessions.get(id)?;
                let visible = !self.is_idle(entry, now) && (include_expired || !entry.expired);
                visible.then(|| entry.info(id))
            })
            .collect()
    }

    fn get_all_principals(&self) -> Vec<String> {
        let now = Instant::now();
        let inner = self.lock();
        inner
            .by_principal
            .iter()
            .filter(|(_, ids)| {
                ids.iter().any(|id| {
                    inner
                        .sessions
                        .get(id)
                        .is_some_and(|e| !e.expired && !self.is_idle(e, now))
                })
            })
            .map(|(principal, _)| principal.clone())
            .collect()
    }

    fn refresh_last_request(&self, session_id: &str) {
        let now = Instant::now();
        let mut inner = self.lock();
        let idle_timeout = self.idle_timeout;
        if let Some(entry) = inner.sessions.get_mut(session_id) {
            // An idle session stays idle: refreshing it would revive a
            // session that has already timed out.
            if now.saturating_duration_since(entry.last_seen) < idle_timeout {
                entry.last_seen = now;
                entry.last_request = SystemTime::now();
            }
        }
        self.maybe_sweep(&mut inner, now);
    }

    fn expire_session(&self, session_id: &str) {
        if let Some(entry) = self.lock().sessions.get_mut(session_id) {
            entry.expired = true;
        }
    }

    fn remove_session_information(&self, session_id: &str) {
        self.lock().remove(session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn limit(max: usize, prevents: bool) -> SessionLimit {
        SessionLimit {
            maximum_sessions: Some(max),
            prevents_login: prevents,
        }
    }

    #[test]
    fn session_ids_are_random_and_long() {
        let a = generate_session_id();
        let b = generate_session_id();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn register_and_look_up() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(1, false))
            .unwrap();

        let info = registry.get_session_information("s1").unwrap();
        assert_eq!(info.principal(), "alice");
        assert_eq!(info.session_id(), "s1");
        assert!(!info.is_expired());
        assert!(registry.get_session_information("unknown").is_none());
        assert_eq!(registry.get_all_principals(), vec!["alice".to_string()]);
    }

    #[test]
    fn debug_output_hides_the_session_id() {
        let info = SessionInformation::new("alice", "secret-id", SystemTime::now(), false);
        let debug = format!("{info:?}");
        assert!(debug.contains("alice"));
        assert!(!debug.contains("secret-id"));
    }

    #[test]
    fn principals_without_live_sessions_are_not_listed() {
        let registry = InMemorySessionRegistry::new().idle_timeout(Duration::from_millis(500));
        registry
            .register_new_session("s1", "alice", limit(1, false))
            .unwrap();
        registry
            .register_new_session("s2", "bob", limit(1, false))
            .unwrap();
        registry.expire_session("s2");
        assert_eq!(registry.get_all_principals(), vec!["alice".to_string()]);
        thread::sleep(Duration::from_millis(700));
        assert!(registry.get_all_principals().is_empty());
    }

    #[test]
    fn prevents_login_refuses_the_second_session() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        assert!(matches!(
            registry.register_new_session("s2", "alice", limit(1, true)),
            Err(SessionError::MaxSessionsExceeded)
        ));
        assert!(registry.get_session_information("s1").is_some());
        assert!(registry.get_session_information("s2").is_none());

        // Other users are not affected.
        registry
            .register_new_session("s3", "bob", limit(1, true))
            .unwrap();
    }

    #[test]
    fn expire_oldest_removes_the_least_recently_used_session() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(2, false))
            .unwrap();
        thread::sleep(Duration::from_millis(5));
        registry
            .register_new_session("s2", "alice", limit(2, false))
            .unwrap();
        thread::sleep(Duration::from_millis(5));
        registry.refresh_last_request("s1");

        registry
            .register_new_session("s3", "alice", limit(2, false))
            .unwrap();
        assert!(registry.get_session_information("s1").is_some());
        assert!(registry.get_session_information("s2").is_none());
        assert!(registry.get_session_information("s3").is_some());
        assert_eq!(registry.get_all_sessions("alice", true).len(), 2);
    }

    #[test]
    fn repeated_logins_stay_bounded_by_the_maximum() {
        let registry = InMemorySessionRegistry::new();
        for i in 0..1000 {
            registry
                .register_new_session(&format!("s{i}"), "alice", limit(3, false))
                .unwrap();
        }
        assert_eq!(registry.len(), 3);
    }

    #[test]
    fn re_registering_the_same_id_does_not_count_twice() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn expired_sessions_do_not_count_and_are_listed_on_request() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        registry.expire_session("s1");

        assert!(registry.get_session_information("s1").unwrap().is_expired());
        assert!(registry.get_all_sessions("alice", false).is_empty());
        assert_eq!(registry.get_all_sessions("alice", true).len(), 1);
        registry
            .register_new_session("s2", "alice", limit(1, true))
            .unwrap();
    }

    #[test]
    fn remove_forgets_the_session_and_the_principal() {
        let registry = InMemorySessionRegistry::new();
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        registry.remove_session_information("s1");
        assert!(registry.is_empty());
        assert!(registry.get_all_principals().is_empty());
        registry
            .register_new_session("s2", "alice", limit(1, true))
            .unwrap();
    }

    #[test]
    fn idle_sessions_are_gone_and_swept() {
        let registry = InMemorySessionRegistry::new().idle_timeout(Duration::from_millis(20));
        registry
            .register_new_session("s1", "alice", limit(1, true))
            .unwrap();
        thread::sleep(Duration::from_millis(40));

        assert!(registry.get_session_information("s1").is_none());
        // A refresh does not revive it.
        registry.refresh_last_request("s1");
        assert!(registry.get_session_information("s1").is_none());
        // It no longer blocks a login, and the sweep frees its memory.
        registry
            .register_new_session("s2", "bob", limit(1, true))
            .unwrap();
        registry
            .register_new_session("s3", "alice", limit(1, true))
            .unwrap();
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn full_registry_refuses_logins() {
        let registry = InMemorySessionRegistry::new().maximum_entries(2);
        let unlimited = SessionLimit {
            maximum_sessions: None,
            prevents_login: false,
        };
        registry.register_new_session("s1", "a", unlimited).unwrap();
        registry.register_new_session("s2", "b", unlimited).unwrap();
        assert!(matches!(
            registry.register_new_session("s3", "c", unlimited),
            Err(SessionError::MaxSessionsExceeded)
        ));
        registry.remove_session_information("s1");
        registry.register_new_session("s3", "c", unlimited).unwrap();
    }

    #[test]
    fn simultaneous_logins_cannot_both_pass_a_limit_of_one() {
        let registry = Arc::new(InMemorySessionRegistry::new());
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let registry = Arc::clone(&registry);
                thread::spawn(move || {
                    registry
                        .register_new_session(&format!("s{i}"), "alice", limit(1, true))
                        .is_ok()
                })
            })
            .collect();
        let accepted = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(accepted, 1);
        assert_eq!(registry.get_all_sessions("alice", false).len(), 1);
    }

    #[test]
    fn simultaneous_logins_with_expiry_leave_exactly_the_maximum() {
        let registry = Arc::new(InMemorySessionRegistry::new());
        let handles: Vec<_> = (0..16)
            .map(|i| {
                let registry = Arc::clone(&registry);
                thread::spawn(move || {
                    registry
                        .register_new_session(&format!("s{i}"), "alice", limit(2, false))
                        .unwrap()
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(registry.get_all_sessions("alice", true).len(), 2);
    }

    #[test]
    #[should_panic(expected = "maximum_sessions must be at least 1")]
    fn zero_maximum_is_rejected() {
        let _ = ConcurrentSessionControl::new(Arc::new(InMemorySessionRegistry::new()))
            .maximum_sessions(0);
    }

    #[test]
    fn control_defaults_to_one_session_expiring_the_oldest() {
        let control = ConcurrentSessionControl::new(Arc::new(InMemorySessionRegistry::new()));
        assert_eq!(control.limit(), limit(1, false));
        let control = control
            .unlimited_sessions()
            .max_sessions_prevents_login(true);
        assert_eq!(
            control.limit(),
            SessionLimit {
                maximum_sessions: None,
                prevents_login: true
            }
        );
    }
}
