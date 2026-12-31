//! Account locking and login attempt tracking.
//!
//! Provides protection against brute-force attacks by tracking failed login
//! attempts and temporarily locking accounts.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `AuthenticationFailureHandler` with
//! `LockoutPolicy` and `AccountStatusUserDetailsChecker`.
//!
//! # With the password authenticators
//!
//! [`AccountLockManager`] is a [`LoginAttemptGuard`]. Given to
//! `MemoryAuthenticator` or `UserDetailsAuthenticator` with
//! `login_attempt_guard`, it is asked about every login attempt and told how
//! it ended, HTTP Basic included (see
//! [`login_attempt`](super::login_attempt)).
//!
//! # In a login handler
//!
//! ```ignore
//! use actix_security::http::security::account::{AccountLockManager, LockConfig};
//!
//! let lock_manager = AccountLockManager::new(
//!     LockConfig::new()
//!         .max_attempts(5)
//!         .lockout_duration(Duration::from_secs(900)) // 15 minutes
//! );
//!
//! // Before the password is checked. The attempt counts from here on: a client
//! // that sends many passwords at once does not get more of them checked.
//! let Ok(attempt) = lock_manager.begin_attempt(username, address).await else {
//!     return Err(AuthError::AccountLocked);
//! };
//!
//! if password_is_right {
//!     // The account may have been locked in the meantime: the login then
//!     // does not stand.
//!     if !attempt.succeed() {
//!         return Err(AuthError::AccountLocked);
//!     }
//! } else if attempt.fail().is_locked() {
//!     // The answer of the refused login above: another one would tell which
//!     // of the passwords sent together was the right one.
//!     return Err(AuthError::AccountLocked);
//! } else {
//!     return Err(AuthError::BadCredentials);
//! }
//! // Only a login that stands gets here.
//! ```
//!
//! An attempt that is dropped, because the client went away or the password
//! could not be checked, is neither a failure nor a success.
//!
//! `address` is the text of the client address, the same for a failure and
//! for a success: a success clears the failures of its own address only, and
//! of the name exactly as it was given (see
//! [`LockConfig::reset_on_success`]). Read it with
//! [`client_address`](super::client_address), not from a header the client
//! writes.
//!
//! # Attempts in progress
//!
//! A password check takes time, and nothing keeps a client from sending the
//! next password before the answer to the first. An attempt therefore takes
//! one of the [`LockConfig::max_attempts`] of its account when it begins, and
//! gives it back when it succeeds or is dropped: at most `max_attempts`
//! passwords are being checked for one account, less the failures already
//! recorded.
//!
//! An attempt that finds them all taken waits for one to end. It is not
//! refused: its password may be right, and refusing it would let anyone turn
//! the owner of an account away by keeping a few requests in flight. If the
//! account is locked in the meantime, it is refused like any other attempt.
//! With HTTP Basic, where every request is an attempt, the parallel requests
//! of one user are served `max_attempts` at a time.
//!
//! # Which identifiers are one account
//!
//! `Alice`, `alice` and ` ALICE ` share one count and one lock: identifiers
//! are followed without surrounding spaces and in lower case. A user store
//! that takes more spellings than these for one account needs a function of
//! its own, see [`LockConfig::identifier_normalizer`].
//!
//! That holds for the spellings the store does not know too. With a store
//! that has `alice` and takes no other spelling, failures sent as `ALICE`
//! count for `alice` and can lock it. Counted apart, two spellings would share
//! their attempts when nobody has the name and not when somebody does, and a
//! client could tell which. It makes no account easier to lock: whoever sends
//! `ALICE` can send `alice`, and as many failures are needed.
//!
//! # Lockout semantics
//!
//! Failures recorded while a temporary lock is active are ignored: an
//! attacker cannot escalate a lock by hammering the login endpoint. A new
//! lockout can only start after the previous one has expired, and permanent
//! locking is opt-in ([`LockConfig::permanent_lock_threshold`], `None` by
//! default) because every lock an attacker can trigger with nothing but a
//! username is a denial of service against that user.
//!
//! # Bounded memory
//!
//! At most [`LockConfig::max_records`] identifiers are followed at once. The
//! bans set with [`AccountLockManager::lock_permanently`] come on top: they
//! do not count toward the bound and stay until
//! [`AccountLockManager::unlock`]. An identifier longer than 256 bytes is
//! followed under its first 256 bytes and a keyed hash of the whole.
//!
//! A full table makes room by dropping its least recently updated records,
//! idle ones first, so every failure is counted. When no record is idle,
//! records in use go. Failed logins on other identifiers, about nine tenths
//! of the table, then give a fresh record to every account whose record is
//! older than they are: all those counts and locks are forgotten together.
//! Keep `max_records` above the number of identifiers that can fail, which
//! is the number of accounts when failures are recorded for existing
//! accounts only.
//!
//! The names the authenticators report as unknown to their user store do not
//! count toward the bound of the accounts and never push one out: they have a
//! bound of their own, of the same size. A record that only such names made is
//! shown by no method, until an attempt on the account itself, or a method
//! that changes its state, makes it the record of an account. A lock is the
//! exception: it is hidden only for the name that made it alone. It holds for
//! the other spellings too, and one of them may be the account. Failures as
//! `BOB` and as `Bob` that make one lock therefore show it for both, even if
//! neither has an account.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures_util::future::{select, BoxFuture};
use tokio::sync::Notify;

use crate::http::security::login_attempt::{LoginAttempt, LoginAttemptGuard};
#[cfg(feature = "metrics")]
use crate::http::security::metrics;
use crate::http::security::report::{bounded, credential, reason, Event, Report};

/// Maximum number of distinct IP addresses kept per account record.
const MAX_IPS_PER_RECORD: usize = 10;

/// Longest identifier, in bytes, that is the key of its record as it is.
const MAX_IDENTIFIER_LEN: usize = 256;

/// Longest IP address text kept in a record, in bytes. An IPv6 address
/// takes at most 45.
const MAX_IP_LEN: usize = 64;

/// `now + duration`, or the farthest instant the clock can give when the
/// sum is beyond it. A lock meant to last forever must not panic on that
/// sum: the account would stay unlocked.
fn lock_end(now: Instant, mut duration: Duration) -> Instant {
    loop {
        if let Some(until) = now.checked_add(duration) {
            return until;
        }
        duration /= 2;
    }
}

/// Message safe to return to clients when a login is blocked.
const BLOCKED_CLIENT_MESSAGE: &str = "Too many failed login attempts. Please try again later.";

/// Account lock status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockStatus {
    /// Account is not locked
    Unlocked,
    /// Account is temporarily locked
    TemporarilyLocked {
        /// When the lock expires
        until: Instant,
        /// Reason for locking
        reason: String,
    },
    /// Account is permanently locked (requires admin intervention)
    PermanentlyLocked {
        /// Reason for locking
        reason: String,
    },
}

impl LockStatus {
    /// Check if the account is locked.
    pub fn is_locked(&self) -> bool {
        match self {
            LockStatus::Unlocked => false,
            LockStatus::TemporarilyLocked { until, .. } => Instant::now() < *until,
            LockStatus::PermanentlyLocked { .. } => true,
        }
    }

    /// Get remaining lock duration if temporarily locked.
    pub fn remaining_lock_duration(&self) -> Option<Duration> {
        match self {
            LockStatus::TemporarilyLocked { until, .. } => {
                let now = Instant::now();
                if now < *until {
                    Some(*until - now)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Returns `Unlocked` for a temporary lock that has expired, otherwise
    /// the status itself.
    fn normalized(self, now: Instant) -> LockStatus {
        match self {
            LockStatus::TemporarilyLocked { until, .. } if now >= until => LockStatus::Unlocked,
            other => other,
        }
    }
}

/// The name an identifier is followed under by default: without the spaces
/// around it, in lower case.
///
/// What the standard library calls lower case, whatever the language: no
/// accent is removed, and full-width letters stay full-width.
///
/// ```
/// use actix_security_core::http::security::normalize_identifier;
///
/// assert_eq!(normalize_identifier(" Alice "), "alice");
/// assert_eq!(normalize_identifier("\u{c9}LODIE"), "\u{e9}lodie");
/// assert_ne!(normalize_identifier("\u{e9}lodie"), "elodie");
/// ```
pub fn normalize_identifier(identifier: &str) -> String {
    identifier.trim().to_lowercase()
}

/// Account lock configuration.
#[derive(Debug, Clone)]
pub struct LockConfig {
    /// Maximum failed attempts before locking. Also how many attempts on one
    /// account can be in progress at once: the others wait.
    pub max_attempts: u32,
    /// Duration to lock the account
    pub lockout_duration: Duration,
    /// Window for counting failed attempts
    pub attempt_window: Duration,
    /// Whether a successful login clears the failures recorded so far.
    ///
    /// [`AccountLockManager::record_success_unless_locked`], which the
    /// authenticators call, clears the failures that came from the address
    /// of the login and leaves the others: a login says nothing about the
    /// attempts of other clients. Wrong passwords sent from elsewhere
    /// between the logins of the owner therefore add up to a lock. So do
    /// those recorded under another spelling of the name that shares its
    /// count: with a store that tells `Alice` from `alice`, the login of one
    /// clears nothing of the other. If they
    /// were cleared too, an account that logs in often, with HTTP Basic at
    /// every request, would never be locked. Clients that share an address
    /// clear each other's failures: behind one NAT, behind a reverse proxy
    /// that is not among the trusted ones, and all the logins that come
    /// without an address, which are those of a handler that gives none and
    /// every login received on a Unix domain socket listener.
    ///
    /// `false` keeps every failure for the whole `attempt_window`.
    pub reset_on_success: bool,
    /// Whether to use progressive lockout (longer each time)
    pub progressive_lockout: bool,
    /// Maximum lockout duration for progressive lockout
    pub max_lockout_duration: Duration,
    /// Number of consecutive lockouts before permanent lock.
    ///
    /// `None` (the default) disables permanent locking. Enabling it lets
    /// anyone who knows a username lock that account for good by waiting
    /// out each temporary lock; only enable it with an unlock procedure in
    /// place.
    ///
    /// A lock set this way is a record like the others: a full table can
    /// drop it with its least recently updated records (see
    /// [`LockConfig::max_records`]). A lock that has to hold whatever
    /// clients send is set with [`AccountLockManager::lock_permanently`].
    pub permanent_lock_threshold: Option<u32>,
    /// Maximum number of account records kept in memory, the bans of
    /// [`AccountLockManager::lock_permanently`] aside.
    ///
    /// When reached, up to a tenth of the records is removed to make room
    /// for a new identifier, least recently updated first. Idle records go
    /// first: not locked, no failure inside `attempt_window`, and no lockout
    /// history (`lock_count > 0`) unless they have not been updated for two
    /// attempt windows. When no record is idle, the ones that still count
    /// failures or hold a lock are removed the same way, and their accounts
    /// start again from a clean record.
    ///
    /// That takes failed logins on about nine tenths of the table, and it
    /// then reaches every record older than those failures: the counts and
    /// the locks of all these accounts are forgotten together. Size this
    /// above the number of identifiers that can fail, so that the table
    /// never fills with records in use: the number of accounts, when
    /// failures are recorded for existing accounts only, as the
    /// authenticators do. Put a rate limiter in front of the login endpoint
    /// as well. With the `audit` feature, records in use that are dropped
    /// are logged as an `ACCOUNT_LOCK_RECORDS_DROPPED` warning.
    ///
    /// The records of [`AccountLockManager::lock_permanently`] do not count
    /// toward this bound and are never removed to make room.
    pub max_records: usize,
    /// Turns an identifier into the one it is followed under.
    /// [`normalize_identifier`] by default.
    ///
    /// See [`LockConfig::identifier_normalizer`].
    pub identifier_normalizer: fn(&str) -> String,
}

impl Default for LockConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            lockout_duration: Duration::from_secs(15 * 60), // 15 minutes
            attempt_window: Duration::from_secs(60 * 60),   // 1 hour
            reset_on_success: true,
            progressive_lockout: true,
            max_lockout_duration: Duration::from_secs(24 * 60 * 60), // 24 hours
            permanent_lock_threshold: None,
            max_records: 100_000,
            identifier_normalizer: normalize_identifier,
        }
    }
}

impl LockConfig {
    /// Create a new lock configuration with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set maximum failed attempts before locking.
    pub fn max_attempts(mut self, attempts: u32) -> Self {
        self.max_attempts = attempts;
        self
    }

    /// Set lockout duration.
    pub fn lockout_duration(mut self, duration: Duration) -> Self {
        self.lockout_duration = duration;
        self
    }

    /// Set the window for counting failed attempts.
    pub fn attempt_window(mut self, window: Duration) -> Self {
        self.attempt_window = window;
        self
    }

    /// Set whether a successful login clears the failures recorded so far.
    ///
    /// See [`LockConfig::reset_on_success`] for which failures it clears.
    pub fn reset_on_success(mut self, reset: bool) -> Self {
        self.reset_on_success = reset;
        self
    }

    /// Enable/disable progressive lockout.
    pub fn progressive_lockout(mut self, enabled: bool) -> Self {
        self.progressive_lockout = enabled;
        self
    }

    /// Set maximum lockout duration for progressive lockout.
    pub fn max_lockout_duration(mut self, duration: Duration) -> Self {
        self.max_lockout_duration = duration;
        self
    }

    /// Set the function that tells which identifiers are one account.
    ///
    /// Every method of [`AccountLockManager`] goes by it: `Alice`, `alice` and
    /// ` ALICE ` have one count and one lock with the default,
    /// [`normalize_identifier`]. Counted by what was typed, each spelling
    /// would get attempts of its own.
    ///
    /// It has to merge every spelling the user store takes for one account.
    /// The default does not for a store that ignores more than case and
    /// surrounding spaces, such as accents, the width of the letters or
    /// invisible characters (the default collations of MySQL and SQL Server
    /// ignore some of them): give a function that does the same.
    ///
    /// Following the username the store returned, as
    /// `UserDetailsAuthenticator` does, keeps the count of an account in one
    /// place whatever the function is. It does not replace the function: a
    /// name the store does not have can only be followed as it was typed, so
    /// two spellings that share their attempts would tell that the account
    /// exists.
    ///
    /// Merging too much is the safe side: accounts that share a
    /// count are locked together, and none gets more attempts. A login under
    /// one name does not clear the failures recorded under the other.
    ///
    /// The function gets what the client sent and runs on the thread that
    /// serves the request: it must not block.
    ///
    /// ```
    /// use actix_security_core::http::security::{normalize_identifier, LockConfig};
    ///
    /// // A store that ignores the domain of the address
    /// let config = LockConfig::new().identifier_normalizer(|identifier| {
    ///     let name = normalize_identifier(identifier);
    ///     name.split('@').next().unwrap_or_default().to_string()
    /// });
    /// # assert_eq!((config.identifier_normalizer)("Alice@example.com"), "alice");
    /// ```
    pub fn identifier_normalizer(mut self, normalizer: fn(&str) -> String) -> Self {
        self.identifier_normalizer = normalizer;
        self
    }

    /// Set threshold for permanent lock (`None` to disable, the default).
    ///
    /// See [`LockConfig::permanent_lock_threshold`] for the trade-off.
    pub fn permanent_lock_threshold(mut self, threshold: Option<u32>) -> Self {
        self.permanent_lock_threshold = threshold;
        self
    }

    /// Set the maximum number of account records kept in memory.
    ///
    /// # Panics
    /// Panics if `max` is zero.
    pub fn max_records(mut self, max: usize) -> Self {
        assert!(max > 0, "LockConfig::max_records must be greater than zero");
        self.max_records = max;
        self
    }

    /// Create a strict configuration for sensitive applications.
    ///
    /// Enables permanent locking after 5 consecutive lockouts; make sure an
    /// administrator can call [`AccountLockManager::unlock`].
    pub fn strict() -> Self {
        Self::new()
            .max_attempts(3)
            .lockout_duration(Duration::from_secs(30 * 60)) // 30 minutes
            .permanent_lock_threshold(Some(5))
    }

    /// Create a lenient configuration for user-friendly applications.
    pub fn lenient() -> Self {
        Self::new()
            .max_attempts(10)
            .lockout_duration(Duration::from_secs(5 * 60)) // 5 minutes
            .progressive_lockout(false)
            .permanent_lock_threshold(None)
    }

    /// Lockout duration for the `lock_count`-th consecutive lockout.
    ///
    /// Doubles the base duration for each lockout when progressive lockout
    /// is enabled, capped at `max_lockout_duration`. The shift is clamped
    /// and the multiplication checked so large counts never wrap to zero.
    pub fn lockout_duration_for(&self, lock_count: u32) -> Duration {
        if !self.progressive_lockout {
            return self.lockout_duration;
        }
        let shift = lock_count.saturating_sub(1).min(31);
        let multiplier = 1u32 << shift;
        self.lockout_duration
            .checked_mul(multiplier)
            .map(|d| d.min(self.max_lockout_duration))
            .unwrap_or(self.max_lockout_duration)
    }
}

/// Whose attempt it is, as [`AccountLockManager::origin`] gives it.
///
/// Several names can share a record, and not be one account for the user
/// store: a login only answers for the failures made under its own name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Origin {
    /// The name as it was given, before `identifier_normalizer`.
    name: u64,
    /// `None` when no address was given.
    address: Option<u64>,
}

/// One failed attempt.
#[derive(Debug, Clone, Copy)]
struct FailedAttempt {
    at: Instant,
    origin: Origin,
}

/// Failed attempt record.
#[derive(Debug, Clone)]
struct AttemptRecord {
    /// Failed attempts inside the attempt window
    attempts: Vec<FailedAttempt>,
    /// Number of times account has been locked
    lock_count: u32,
    /// Current lock status
    lock_status: LockStatus,
    /// The name of the failures that made the last lock, when they all had
    /// the same one: [`Origin::name`].
    locked_by: Option<u64>,
    /// Most recent IP addresses associated with failures
    ip_addresses: Vec<String>,
    /// Last time this record was updated
    last_seen: Instant,
    /// Locked by [`AccountLockManager::lock_permanently`]. The record does
    /// not count toward `max_records` and is never dropped to make room;
    /// [`AccountLockManager::unlock`] clears the flag with the lock.
    pinned: bool,
    /// Made by attempts on names that the user store does not have, and by
    /// nothing else so far. It limits the attempts like any other record, but
    /// no method shows it and it has a bound apart. The flag goes, for good,
    /// when the account itself is named (see [`AccountLockManager::record`]).
    unknown: bool,
}

impl AttemptRecord {
    fn new(now: Instant, unknown: bool) -> Self {
        Self {
            attempts: Vec::new(),
            lock_count: 0,
            lock_status: LockStatus::Unlocked,
            locked_by: None,
            ip_addresses: Vec::new(),
            last_seen: now,
            pinned: false,
            unknown,
        }
    }

    /// How long nothing has happened to the account. Its lock is something:
    /// counted from the last failure, a lock longer than the time a record is
    /// kept would be forgotten when it ends, and the next one would be the
    /// shortest again.
    fn idle_for(&self, now: Instant) -> Duration {
        let since = match self.lock_status {
            LockStatus::TemporarilyLocked { until, .. } => until.max(self.last_seen),
            _ => self.last_seen,
        };
        now.duration_since(since)
    }

    fn remember_ip(&mut self, ip: &str) {
        let ip = bounded(ip, MAX_IP_LEN);
        if let Some(pos) = self.ip_addresses.iter().position(|known| known == ip) {
            self.ip_addresses.remove(pos);
        }
        self.ip_addresses.push(ip.to_string());
        if self.ip_addresses.len() > MAX_IPS_PER_RECORD {
            self.ip_addresses.remove(0);
        }
    }
}

/// How long an attempt that [`LoginAttemptGuard::permits`] let through keeps
/// its place when nothing tells how it ended.
///
/// The authenticators always tell. This is for a caller of the guard that does
/// not: without a limit, its attempts would make the logins of the account
/// wait for ever. It is far more than a password check takes, since a check
/// that outlasts it lets one more be made alongside.
const PLACE_LIFETIME: Duration = Duration::from_secs(60);

/// Who holds a place.
#[derive(Debug, Clone, Copy)]
enum Holder {
    /// A [`PendingAttempt`], which gives its place back when it is dropped.
    Pending,
    /// An attempt permitted by the guard: its [`LoginAttempt::id`], and when
    /// it was created.
    Guarded(u64, Instant),
}

impl Holder {
    fn guarded(attempt: &LoginAttempt) -> Self {
        Self::Guarded(attempt.id(), attempt.created())
    }
}

/// A place taken by [`LoginAttemptGuard::permits`].
struct GuardedPlace {
    attempt: u64,
    since: Instant,
}

/// The attempts in progress on one account, and those that wait for a place.
#[derive(Default)]
struct Pending {
    /// Number of [`Holder::Pending`].
    held: u32,
    /// Oldest first.
    guarded: Vec<GuardedPlace>,
    waiting: usize,
    /// Wakes one waiting attempt for each place that is given back. A woken
    /// attempt that takes its place wakes the next one if there is another.
    freed: Arc<Notify>,
}

impl Pending {
    fn running(&self) -> u32 {
        self.held.saturating_add(self.guarded.len() as u32)
    }

    fn is_idle(&self) -> bool {
        self.running() == 0 && self.waiting == 0
    }

    fn take(&mut self, holder: Holder, now: Instant) {
        match holder {
            Holder::Pending => self.held += 1,
            Holder::Guarded(attempt, _) => self.guarded.push(GuardedPlace {
                attempt,
                since: now,
            }),
        }
    }

    fn give_back(&mut self, holder: Holder) {
        match holder {
            Holder::Pending => self.held = self.held.saturating_sub(1),
            Holder::Guarded(attempt, created) => {
                let places = &self.guarded;
                let own = places.iter().rposition(|p| p.attempt == attempt);
                // A caller may build the attempt again to tell how it ended:
                // it is then most likely the last one that was permitted
                // before that. A later place is of another attempt, and the
                // one that ends has lost its own.
                let rebuilt = || places.iter().rposition(|p| p.since <= created);
                if let Some(place) = own.or_else(rebuilt) {
                    self.guarded.remove(place);
                }
            }
        }
    }

    /// Gives back the places of the guard that were taken `lifetime` ago.
    fn give_back_forgotten(&mut self, now: Instant, lifetime: Duration) {
        self.guarded
            .retain(|place| now.duration_since(place.since) < lifetime);
    }
}

/// What a request for a place gets.
enum Place {
    /// The attempt counts, until it is released.
    Taken,
    /// Every attempt the account has left is in progress: ask again once
    /// woken, or after that time, when a place may have been given back
    /// without a word. The caller is counted among those that wait.
    Wait(Arc<Notify>, Duration),
    Locked(Refusal),
}

/// Why an attempt did not begin.
struct Refusal {
    status: LockStatus,
    /// Whether the locked record is the one of an account.
    of_account: bool,
}

/// An attempt that waits for a place, whether it gets one or is dropped.
struct Waiting<'a> {
    locks: &'a AccountLockManager,
    key: &'a str,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut table = self.locks.table();
        if let Some(pending) = table.pending.get_mut(self.key) {
            pending.waiting = pending.waiting.saturating_sub(1);
            table.forget_if_idle(self.key);
        }
    }
}

/// A timer, or `None` where there is none: outside a runtime, or on one built
/// without timers. Tokio has no way to ask, and panics.
fn timer(duration: Duration) -> Option<tokio::time::Sleep> {
    tokio::runtime::Handle::try_current().ok()?;
    std::panic::catch_unwind(|| tokio::time::sleep(duration)).ok()
}

/// What a failure did.
struct Failure {
    /// The status that follows.
    status: LockStatus,
    /// Whether this failure is the one that locked the account.
    locked_now: bool,
    /// Whether the record is the one of an account.
    of_account: bool,
}

/// The records, and how many of each kind there are.
#[derive(Default)]
struct Table {
    /// The accounts that have attempts in progress or waiting. Apart from the records:
    /// most logins are of accounts without one, and the attempts must stay
    /// counted when a record is dropped. As many entries as there are
    /// attempts, at most.
    pending: HashMap<String, Pending>,
    records: HashMap<String, AttemptRecord>,
    /// Number of records with `pinned` set, kept so that the bound check
    /// does not scan the table.
    pinned: usize,
    /// Number of records with `unknown` set, kept for the same reason. None
    /// of them is pinned.
    unknown: usize,
    /// Records of accounts in use that were dropped, until the audit log is
    /// told.
    dropped_in_use: usize,
}

impl Table {
    /// Ends an attempt in progress, and wakes one that waits for its place.
    /// `lifetime` is [`AccountLockManager::place_lifetime`].
    fn release(&mut self, key: &str, holder: Holder, lifetime: Duration) {
        if let Some(pending) = self.pending.get_mut(key) {
            pending.give_back_forgotten(Instant::now(), lifetime);
            pending.give_back(holder);
            pending.freed.notify_one();
            self.forget_if_idle(key);
        }
    }

    fn forget_if_idle(&mut self, key: &str) {
        if self.pending.get(key).is_some_and(Pending::is_idle) {
            self.pending.remove(key);
        }
    }

    /// The record of an account, for the methods that show it. One that only
    /// unknown names made is not: the caller could not tell it from the one
    /// of an account.
    fn shown(&self, key: &str) -> Option<&AttemptRecord> {
        self.records.get(key).filter(|record| !record.unknown)
    }

    /// The same for the methods that tell whether an account is locked. The
    /// lock that failures under other spellings made holds for `name`, a
    /// [`Origin::name`], before any attempt on it. The one that `name` alone
    /// made is not shown: the store does not have it. One made under several
    /// spellings is shown for each of them, tried or not, and even when none
    /// has an account: nothing here tells which one the store has.
    fn shown_locked(&self, key: &str, name: u64) -> Option<&AttemptRecord> {
        self.shown(key).or_else(|| {
            self.records
                .get(key)
                .filter(|record| record.lock_status.is_locked() && record.locked_by != Some(name))
        })
    }

    /// Number of records that count toward `max_records`, among those of the
    /// accounts or those of the unknown names.
    fn counted(&self, unknown: bool) -> usize {
        if unknown {
            self.unknown
        } else {
            self.records
                .len()
                .saturating_sub(self.pinned)
                .saturating_sub(self.unknown)
        }
    }

    /// How many records one pass removes from a full table: a tenth of the
    /// counted ones, and at least what leaves room for one more record
    /// under `max_records`.
    ///
    /// Evicting a batch keeps the cost per new identifier amortised instead
    /// of scanning the whole map on every insert once full. That holds when
    /// a pass finds a batch to remove, as the one over the records in use
    /// always does. The pass over the idle records removes the idle ones
    /// only: with fewer of them than a batch, the next scan comes sooner.
    fn batch(&self, max_records: usize, unknown: bool) -> usize {
        let counted = self.counted(unknown);
        let excess = (counted + 1).saturating_sub(max_records);
        (counted / 10).max(excess)
    }

    /// Removes up to `count` records of one kind, least recently updated
    /// first, among those `candidate` accepts. A pinned record is never one.
    /// Returns how many were removed.
    fn drop_oldest(
        &mut self,
        count: usize,
        unknown: bool,
        candidate: impl Fn(&AttemptRecord) -> bool,
    ) -> usize {
        let doomed: Vec<String> = {
            let mut by_age: Vec<(Instant, &String)> = self
                .records
                .iter()
                .filter(|(_, record)| {
                    !record.pinned && record.unknown == unknown && candidate(record)
                })
                .map(|(key, record)| (record.last_seen, key))
                .collect();
            by_age.sort_unstable_by_key(|(seen, _)| *seen);
            by_age
                .into_iter()
                .take(count)
                .map(|(_, key)| key.clone())
                .collect()
        };
        for key in &doomed {
            self.records.remove(key);
        }
        if unknown {
            self.unknown = self.unknown.saturating_sub(doomed.len());
        }
        doomed.len()
    }
}

/// Account lock manager for tracking failed attempts and locking accounts.
#[derive(Clone)]
pub struct AccountLockManager {
    /// Never held across an `.await`: what it protects is updated in one
    /// step, whatever becomes of the request, and an attempt can be released
    /// from a destructor.
    ///
    /// One table for the accounts and for the names that the user store does
    /// not have, as the authenticators report them. When an attempt waits and
    /// when it is refused depend on its key and on what was sent before, never
    /// on whether the name is known: a request that is answered sooner than
    /// the one of an account would tell the two apart. Two tables do not do:
    /// two spellings of one key fall in the same one or not depending on
    /// whether the account exists.
    table: Arc<Mutex<Table>>,
    /// Keys the hash of the identifiers that are too long to be record keys
    /// as they are. Clones share it, as they share the table.
    key_hasher: RandomState,
    config: LockConfig,
    /// [`PLACE_LIFETIME`], except in tests.
    place_lifetime: Duration,
}

impl AccountLockManager {
    /// Create a new account lock manager with the given configuration.
    ///
    /// # Panics
    /// Panics if `config.max_records` is zero.
    pub fn new(config: LockConfig) -> Self {
        assert!(
            config.max_records > 0,
            "LockConfig::max_records must be greater than zero"
        );
        Self {
            table: Arc::default(),
            key_hasher: RandomState::new(),
            config,
            place_lifetime: PLACE_LIFETIME,
        }
    }

    /// Create with default configuration.
    pub fn with_defaults() -> Self {
        Self::new(LockConfig::default())
    }

    /// Returns the configuration.
    pub fn config(&self) -> &LockConfig {
        &self.config
    }

    /// Number of account records currently tracked, bans included.
    pub async fn record_count(&self) -> usize {
        let table = self.table();
        table.records.len().saturating_sub(table.unknown)
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        // Every step under the lock leaves a table that can be read: after a
        // panic elsewhere, a count that is one off beats a login page that
        // is down.
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Changes the table in one step. The audit log is told of the records
    /// that were dropped once the lock is released: its handlers run on this
    /// thread.
    fn step<R>(&self, change: impl FnOnce(&mut Table) -> R) -> R {
        let (outcome, dropped_in_use) = {
            let mut table = self.table();
            let outcome = change(&mut table);
            (outcome, std::mem::take(&mut table.dropped_in_use))
        };
        self.report_dropped(dropped_in_use);
        outcome
    }

    /// The record that limits the attempts on `key`, if there is one, for a
    /// step made in the name of an account or of an unknown user.
    ///
    /// The first step in the name of the account makes the record its own,
    /// failures and lock included: from then on it is shown, and counts
    /// toward the bound of the accounts. So no failure of a guess made on the
    /// account is ever in a record that made-up names can push out. An unknown
    /// name never takes a record back.
    fn record<'t>(
        &self,
        table: &'t mut Table,
        key: &str,
        unknown_user: bool,
    ) -> Option<&'t mut AttemptRecord> {
        if table.records.get(key)?.unknown && !unknown_user {
            if table.counted(false) >= self.config.max_records {
                self.make_room(table, Instant::now(), false);
            }
            table.unknown = table.unknown.saturating_sub(1);
            table.records.get_mut(key)?.unknown = false;
        }
        table.records.get_mut(key)
    }

    /// Takes one of the attempts an account has left, if there is one.
    fn take_place(
        &self,
        table: &mut Table,
        key: &str,
        unknown_user: bool,
        holder: Holder,
    ) -> Place {
        let now = Instant::now();
        let failures = match self.record(table, key, unknown_user) {
            Some(record) if record.lock_status.is_locked() => {
                let refusal = Refusal {
                    status: record.lock_status.clone(),
                    of_account: !record.unknown,
                };
                if let Some(pending) = table.pending.get(key).filter(|p| p.waiting > 0) {
                    // None of those that wait has anything to wait for: each
                    // one that is told comes here and tells the next. Not
                    // `notify_waiters`, which misses the ones that were
                    // counted as waiting and are not asleep yet.
                    pending.freed.notify_one();
                }
                return Place::Locked(refusal);
            }
            Some(record) => self.recent_failures(record, now),
            None => 0,
        };
        let pending = table.pending.entry(key.to_string()).or_default();
        pending.give_back_forgotten(now, self.place_lifetime);
        // An attempt goes through when none is in progress, whatever the
        // count says: nothing would wake it.
        let is_free = |running: u32| {
            running == 0 || failures.saturating_add(running) < self.config.max_attempts
        };
        if !is_free(pending.running()) {
            pending.waiting += 1;
            // Bounded even when no place can be forgotten now: the next one
            // given back may go to an attempt that is.
            let left = pending.guarded.first().map_or(self.place_lifetime, |p| {
                self.place_lifetime
                    .saturating_sub(now.duration_since(p.since))
            });
            return Place::Wait(Arc::clone(&pending.freed), left);
        }
        pending.take(holder, now);
        if pending.waiting > 0 && is_free(pending.running()) {
            pending.freed.notify_one();
        }
        Place::Taken
    }

    /// Takes a place for an attempt, waiting for one if need be. On an error
    /// the account is locked and nothing was taken.
    ///
    /// Nothing is awaited once the place is taken: a caller that goes away
    /// leaves none behind.
    async fn reserve(&self, key: &str, unknown_user: bool, holder: Holder) -> Result<(), Refusal> {
        loop {
            let place = self.step(|table| self.take_place(table, key, unknown_user, holder));
            let (freed, at_most) = match place {
                Place::Taken => return Ok(()),
                Place::Locked(refusal) => return Err(refusal),
                Place::Wait(freed, at_most) => (freed, at_most),
            };
            let _waiting = Waiting { locks: self, key };
            // A place that was given back since the table was read is not
            // missed: `notify_one` keeps a wake-up that nobody received.
            let freed = freed.notified();
            match timer(at_most) {
                Some(timer) => {
                    select(pin!(freed), pin!(timer)).await;
                }
                None => freed.await,
            }
        }
    }

    /// Begins a login attempt, before its password is checked.
    ///
    /// Tell the [`PendingAttempt`] how the check ended. Until then the
    /// attempt counts toward [`LockConfig::max_attempts`], so that passwords
    /// sent in parallel share them; dropping it gives the attempt back. When
    /// all the attempts the account has left are in progress, this waits for
    /// one of them to end.
    ///
    /// Give the client one answer for a locked account: here, after
    /// [`PendingAttempt::succeed`] returns `false`, and after
    /// [`PendingAttempt::fail`] returns a locked status. Check a password in
    /// all three cases, or the time taken tells what the answer hides.
    ///
    /// End the attempt with [`PendingAttempt::fail_unknown_user`] when no
    /// account has the name. The methods that show accounts, such as
    /// [`is_locked`](Self::is_locked), do not show such a name, and the audit
    /// log does not have it.
    ///
    /// `ip_address` is the text of the client address, used as by
    /// [`record_failure_with_ip`](Self::record_failure_with_ip) and
    /// [`record_success_unless_locked`](Self::record_success_unless_locked).
    ///
    /// Hold the attempt for the time of the password check, not while the
    /// client still has something to send. Do not begin a second attempt on
    /// an account in a task that holds one: it may wait for itself, for ever.
    /// An authenticator that has this manager as its login attempt guard
    /// begins one: call it without this method.
    ///
    /// # Errors
    /// The status of the lock when the account is locked.
    ///
    /// # Example
    /// ```
    /// use actix_security_core::http::security::{AccountLockManager, LockConfig, LockStatus};
    ///
    /// async fn login(locks: &AccountLockManager, name: &str, password: &str) -> bool {
    ///     let Ok(attempt) = locks.begin_attempt(name, None).await else {
    ///         return false;
    ///     };
    ///     if password_is_right(name, password).await {
    ///         attempt.succeed()
    ///     } else {
    ///         attempt.fail();
    ///         false
    ///     }
    /// }
    /// # async fn password_is_right(_: &str, password: &str) -> bool { password == "right" }
    /// # #[actix_web::main]
    /// # async fn main() {
    /// # let locks = AccountLockManager::new(LockConfig::new().max_attempts(2));
    /// # assert!(login(&locks, "alice", "right").await);
    /// # assert!(!login(&locks, "alice", "wrong").await);
    /// # assert!(!login(&locks, "alice", "wrong").await);
    /// # assert!(!login(&locks, "alice", "right").await);
    /// # }
    /// ```
    pub async fn begin_attempt(
        &self,
        identifier: &str,
        ip_address: Option<&str>,
    ) -> Result<PendingAttempt, LockStatus> {
        let key = self.record_key(identifier);
        // As for an unknown name: the caller tells at the end whether there is
        // an account, and nothing is to be written about a name before that.
        if let Err(refusal) = self.reserve(&key, true, Holder::Pending).await {
            report_refused(refusal.of_account.then_some(&key), ip_address);
            return Err(refusal.status);
        }
        Ok(PendingAttempt {
            locks: self.clone(),
            key,
            origin: self.origin(identifier, ip_address),
            ip_address: ip_address.map(|ip| bounded(ip, MAX_IP_LEN).to_string()),
            settled: false,
        })
    }

    /// The key of an identifier's record: one for all the spellings that the
    /// configuration takes for one account.
    ///
    /// Identifiers come from requests, and a header can carry tens of
    /// kilobytes: `max_records` of those would bound nothing. A longer one
    /// is followed under its first bytes and a hash of the whole, so that
    /// two of them do not share a record. The hash is keyed, so a client
    /// cannot compute two identifiers that collide, and such a key is
    /// longer than any identifier that is its own key.
    fn record_key(&self, identifier: &str) -> String {
        let identifier = (self.config.identifier_normalizer)(identifier);
        if identifier.len() <= MAX_IDENTIFIER_LEN {
            return identifier;
        }
        format!(
            "{}#{:016x}",
            bounded(&identifier, MAX_IDENTIFIER_LEN),
            self.key_hasher.hash_one(&identifier)
        )
    }

    /// Failures of `record` inside the attempt window.
    ///
    /// Compared as elapsed time. `now - attempt_window` falls before the
    /// origin of the clock on a host that started less than a window ago,
    /// and that subtraction panics on some platforms.
    fn recent_failures(&self, record: &AttemptRecord, now: Instant) -> u32 {
        let window = self.config.attempt_window;
        record
            .attempts
            .iter()
            .filter(|attempt| now.duration_since(attempt.at) < window)
            .count() as u32
    }

    /// What a failed attempt keeps of its name and of the address it came
    /// from, to tell later whether a successful login has the same ones.
    /// Hashes keep the record small whatever text is given, and they are
    /// keyed so that a client cannot find another text with the hash of its
    /// own.
    fn origin(&self, identifier: &str, ip_address: Option<&str>) -> Origin {
        Origin {
            name: self.key_hasher.hash_one(identifier),
            address: ip_address.map(|ip| self.key_hasher.hash_one(bounded(ip, MAX_IP_LEN))),
        }
    }

    /// Check if an account is locked.
    pub async fn is_locked(&self, identifier: &str) -> bool {
        let key = self.record_key(identifier);
        let name = self.origin(identifier, None).name;
        let table = self.table();
        if let Some(record) = table.shown_locked(&key, name) {
            record.lock_status.is_locked()
        } else {
            false
        }
    }

    /// Get the lock status for an account.
    ///
    /// An expired temporary lock is reported as [`LockStatus::Unlocked`].
    pub async fn get_lock_status(&self, identifier: &str) -> LockStatus {
        let key = self.record_key(identifier);
        let name = self.origin(identifier, None).name;
        let table = self.table();
        if let Some(record) = table.shown_locked(&key, name) {
            record.lock_status.clone().normalized(Instant::now())
        } else {
            LockStatus::Unlocked
        }
    }

    /// Get the number of recent failed attempts.
    pub async fn get_failed_attempts(&self, identifier: &str) -> u32 {
        let key = self.record_key(identifier);
        let table = self.table();
        if let Some(record) = table.shown(&key) {
            self.recent_failures(record, Instant::now())
        } else {
            0
        }
    }

    /// Get remaining attempts before lockout.
    pub async fn get_remaining_attempts(&self, identifier: &str) -> u32 {
        let failed = self.get_failed_attempts(identifier).await;
        self.config.max_attempts.saturating_sub(failed)
    }

    /// Record a failed login attempt.
    ///
    /// Returns the new lock status after recording the failure.
    ///
    /// For a failure that is known at once. Around a password check, use
    /// [`begin_attempt`](Self::begin_attempt): what is recorded once the check
    /// has ended does not bound how many are made in the meantime.
    pub async fn record_failure(&self, identifier: &str) -> LockStatus {
        self.record_failure_with_ip(identifier, None).await
    }

    /// Record a failed login attempt with IP address.
    ///
    /// Failures recorded while the account is locked are not counted; the
    /// current status is returned unchanged.
    ///
    /// A new identifier always gets a record, at the expense of the least
    /// recently updated ones when the table is full (see
    /// [`LockConfig::max_records`]).
    pub async fn record_failure_with_ip(
        &self,
        identifier: &str,
        ip_address: Option<&str>,
    ) -> LockStatus {
        let key = self.record_key(identifier);
        let origin = self.origin(identifier, ip_address);
        let failure =
            self.step(|table| self.register_failure(table, &key, origin, ip_address, false));
        if failure.locked_now {
            report_lock(&failure.status, ip_address).user(&key).emit();
        }
        failure.status
    }

    /// Records a failure, making room for its record in a full table.
    fn register_failure(
        &self,
        table: &mut Table,
        key: &str,
        origin: Origin,
        ip_address: Option<&str>,
        unknown_user: bool,
    ) -> Failure {
        let now = Instant::now();
        if let Some(record) = self.record(table, key, unknown_user) {
            return self.count_failure(record, origin, ip_address, now);
        }
        if table.counted(unknown_user) >= self.config.max_records {
            self.make_room(table, now, unknown_user);
        }
        if unknown_user {
            table.unknown += 1;
        }
        let record = table
            .records
            .entry(key.to_string())
            .or_insert_with(|| AttemptRecord::new(now, unknown_user));
        self.count_failure(record, origin, ip_address, now)
    }

    /// Ends an attempt in progress as a failure. The failure is counted and
    /// the place given back in one step: between the two, a waiting attempt
    /// would find a place that is not there.
    fn settle_failure(
        &self,
        key: &str,
        origin: Origin,
        ip_address: Option<&str>,
        unknown_user: bool,
        holder: Holder,
    ) -> Failure {
        self.step(|table| {
            let failure = self.register_failure(table, key, origin, ip_address, unknown_user);
            table.release(key, holder, self.place_lifetime);
            failure
        })
    }

    /// Ends an attempt in progress as a success. Returns whether the login
    /// stands.
    fn settle_success(
        &self,
        key: &str,
        origin: Origin,
        unknown_user: bool,
        holder: Holder,
    ) -> bool {
        self.step(|table| {
            let stands = self.confirm_success(table, key, origin, unknown_user);
            table.release(key, holder, self.place_lifetime);
            stands
        })
    }

    /// Counts a failure on `record`.
    fn count_failure(
        &self,
        record: &mut AttemptRecord,
        origin: Origin,
        ip_address: Option<&str>,
        now: Instant,
    ) -> Failure {
        let of_account = !record.unknown;
        let failure = |status: &LockStatus, locked_now| Failure {
            status: status.clone(),
            locked_now,
            of_account,
        };
        record.last_seen = now;

        record.lock_status = record.lock_status.clone().normalized(now);
        if record.lock_status.is_locked() {
            return failure(&record.lock_status, false);
        }

        record
            .attempts
            .retain(|attempt| now.duration_since(attempt.at) < self.config.attempt_window);
        record.attempts.push(FailedAttempt { at: now, origin });

        if let Some(ip) = ip_address {
            record.remember_ip(ip);
        }

        if record.attempts.len() as u32 >= self.config.max_attempts {
            record.lock_count += 1;
            record.locked_by = record
                .attempts
                .iter()
                .all(|attempt| attempt.origin.name == origin.name)
                .then_some(origin.name);

            if let Some(threshold) = self.config.permanent_lock_threshold {
                if record.lock_count >= threshold {
                    record.lock_status = LockStatus::PermanentlyLocked {
                        reason: format!(
                            "Too many failed attempts ({} lockouts)",
                            record.lock_count
                        ),
                    };
                    record.attempts.clear();
                    return failure(&record.lock_status, true);
                }
            }

            let duration = self.config.lockout_duration_for(record.lock_count);
            record.lock_status = LockStatus::TemporarilyLocked {
                until: lock_end(now, duration),
                reason: format!(
                    "Too many failed login attempts ({} attempts)",
                    record.attempts.len()
                ),
            };
            record.attempts.clear();
        }

        // An account that was locked already returned above.
        failure(&record.lock_status, record.lock_status.is_locked())
    }

    /// Tells the audit log and the metrics that records in use were dropped:
    /// counts and locks were forgotten, which `max_records` is sized to avoid.
    fn report_dropped(&self, dropped_in_use: usize) {
        if dropped_in_use > 0 {
            #[cfg(feature = "metrics")]
            metrics::count_dropped_lock_records(dropped_in_use);
            Report::new(Event::AccountLockRecordsDropped)
                .detail("dropped", &dropped_in_use)
                .detail("max_records", &self.config.max_records)
                .emit();
        }
    }

    /// Record a successful login.
    ///
    /// This resets the failed attempt counter if `reset_on_success` is
    /// enabled: every failure recorded under this very name, whichever
    /// address it came from. Those of another spelling that shares the count
    /// stay: it may be the name of another account.
    ///
    /// It also lifts a temporary lock made by failures under this name only,
    /// whoever sent them: around a password check, use
    /// [`begin_attempt`](Self::begin_attempt), or the failures of attempts
    /// made alongside this one are forgotten.
    pub async fn record_success(&self, identifier: &str) {
        if !self.config.reset_on_success {
            return;
        }

        let key = self.record_key(identifier);
        let name = self.origin(identifier, None).name;
        self.step(|table| {
            let Some(record) = self.record(table, &key, false) else {
                return;
            };
            // A permanent lock survives a correct password; lock_count is
            // kept so the lockout history stays visible in the stats.
            if !matches!(record.lock_status, LockStatus::PermanentlyLocked { .. }) {
                record
                    .attempts
                    .retain(|attempt| attempt.origin.name != name);
                if record.locked_by == Some(name) {
                    record.lock_status = LockStatus::Unlocked;
                }
                record.last_seen = Instant::now();
            }
        });
    }

    /// Records a successful login unless the account is locked, and tells
    /// whether the login stands.
    ///
    /// For an attempt that did not go through
    /// [`begin_attempt`](Self::begin_attempt), which also bounds how many
    /// passwords are checked at once.
    ///
    /// A password check takes time, and several can run at once for one
    /// account: when this one ends, the failures of the others may have
    /// locked the account. [`is_locked`](Self::is_locked) before the check
    /// does not see that, and [`record_success`](Self::record_success) after
    /// it would lift the lock. Here the test and the reset are one step: on
    /// `false` nothing changed, and the login has to be refused however
    /// right its password was.
    ///
    /// With `reset_on_success`, the failures recorded under this very name
    /// from `ip_address` are cleared, and those of other addresses stay: the
    /// owner of an account who logs in does not answer for whoever else is
    /// trying its password (see [`LockConfig::reset_on_success`]). Give the
    /// name as the user store writes it, for the failures too: those of
    /// another spelling stay. Pass the text that
    /// [`record_failure_with_ip`](Self::record_failure_with_ip) gets for the
    /// same client; `None` clears the failures recorded without an address.
    /// Two texts are one address when their first 64 bytes are the same,
    /// which is what a record keeps of an address. The answer does not
    /// depend on `reset_on_success`.
    ///
    /// When [`record_failure_with_ip`](Self::record_failure_with_ip) returns
    /// a locked status, give the client the answer you give when this method
    /// returns `false`. Passwords sent together are checked in parallel: a
    /// right one refused here must not be told from the wrong ones that
    /// found the account locked, or the client learns which one to send
    /// again once the lock has ended.
    pub async fn record_success_unless_locked(
        &self,
        identifier: &str,
        ip_address: Option<&str>,
    ) -> bool {
        let key = self.record_key(identifier);
        let origin = self.origin(identifier, ip_address);
        self.step(|table| self.confirm_success(table, &key, origin, false))
    }

    fn confirm_success(
        &self,
        table: &mut Table,
        key: &str,
        origin: Origin,
        unknown_user: bool,
    ) -> bool {
        let Some(record) = self.record(table, key, unknown_user) else {
            return true;
        };
        if record.lock_status.is_locked() {
            return false;
        }
        if self.config.reset_on_success {
            record.attempts.retain(|attempt| attempt.origin != origin);
        }
        true
    }

    /// Manually unlock an account.
    ///
    /// Lifts a temporary or a permanent lock, whoever set it. The record
    /// stays, with its lockout history, and counts toward
    /// [`LockConfig::max_records`] like any other from then on.
    ///
    /// A lock made by attempts on a name that had no account is lifted too,
    /// though [`is_locked`](Self::is_locked) does not show it: call this for
    /// a new account whose name may have been tried before.
    pub async fn unlock(&self, identifier: &str) {
        let key = self.record_key(identifier);
        self.step(|table| {
            let Some(record) = self.record(table, &key, false) else {
                return;
            };
            record.attempts.clear();
            record.lock_status = LockStatus::Unlocked;
            record.last_seen = Instant::now();
            if std::mem::take(&mut record.pinned) {
                table.pinned = table.pinned.saturating_sub(1);
            }
        });
    }

    /// Manually lock an account permanently.
    ///
    /// The lock holds until [`unlock`](Self::unlock), whatever clients send:
    /// its record does not count toward [`LockConfig::max_records`] and is
    /// never dropped to make room. Each identifier locked this way keeps a
    /// record in memory.
    pub async fn lock_permanently(&self, identifier: &str, reason: &str) {
        let key = self.record_key(identifier);
        let now = Instant::now();
        let mut table = self.table();
        let table = &mut *table;
        let record = table
            .records
            .entry(key)
            .or_insert_with(|| AttemptRecord::new(now, false));
        // Not through `record`: a ban takes no place among the accounts, so
        // none has to go.
        if std::mem::take(&mut record.unknown) {
            table.unknown = table.unknown.saturating_sub(1);
        }
        record.last_seen = now;
        record.lock_status = LockStatus::PermanentlyLocked {
            reason: reason.to_string(),
        };
        if !record.pinned {
            record.pinned = true;
            table.pinned += 1;
        }
    }

    /// Get statistics for an account.
    pub async fn get_account_stats(&self, identifier: &str) -> AccountStats {
        let key = self.record_key(identifier);
        let name = self.origin(identifier, None).name;
        let table = self.table();
        if let Some(record) = table.shown_locked(&key, name) {
            AccountStats {
                total_lockouts: record.lock_count,
                recent_failed_attempts: self.recent_failures(record, Instant::now()),
                is_locked: record.lock_status.is_locked(),
                remaining_lock_duration: record.lock_status.remaining_lock_duration(),
                associated_ips: record.ip_addresses.clone(),
            }
        } else {
            AccountStats::default()
        }
    }

    /// Clean up expired records.
    ///
    /// Drops those of the accounts that are not locked and to which nothing
    /// has happened for two attempt windows, counted from the last failure or
    /// from the end of the last lock, whichever comes last.
    pub async fn cleanup(&self) {
        self.forget_idle(Instant::now());
    }

    fn forget_idle(&self, now: Instant) {
        let cleanup_threshold = self.config.attempt_window.saturating_mul(2);

        let mut table = self.table();
        // A pinned record is locked, so none goes.
        table.records.retain(|_, record| {
            record.lock_status.clone().normalized(now).is_locked()
                || record.idle_for(now) < cleanup_threshold
        });
        table.unknown = table.records.values().filter(|r| r.unknown).count();
        let Table { pending, .. } = &mut *table;
        pending.retain(|_, pending| {
            let running = pending.running();
            pending.give_back_forgotten(now, self.place_lifetime);
            if pending.running() < running && pending.waiting > 0 {
                pending.freed.notify_one();
            }
            !pending.is_idle()
        });
    }

    /// Whether a record can be dropped without weakening a lockout: not
    /// locked, no failure inside the attempt window, and no lockout history
    /// unless it has been idle as long as [`AccountLockManager::cleanup`]
    /// tolerates.
    fn is_evictable(&self, record: &AttemptRecord, now: Instant) -> bool {
        if record.lock_status.clone().normalized(now).is_locked() {
            return false;
        }
        let window = self.config.attempt_window;
        if record
            .attempts
            .iter()
            .any(|attempt| now.duration_since(attempt.at) < window)
        {
            return false;
        }
        record.lock_count == 0 || record.idle_for(now) >= window.saturating_mul(2)
    }

    /// Makes room for one more record among those of the accounts or those of
    /// the unknown names. Neither takes a place of the other.
    ///
    /// Idle records go first. When they do not make room, the records that
    /// still count failures or hold a lock go the same way. Leaving the new
    /// identifier out instead would stop the counting for every account
    /// that has no record yet: whoever keeps the table full could then try
    /// passwords on any of them without limit. Pinned records stay: they
    /// are not counted, and nothing a client sends creates one.
    fn make_room(&self, table: &mut Table, now: Instant, unknown: bool) {
        let max_records = self.config.max_records;
        let batch = table.batch(max_records, unknown);
        table.drop_oldest(batch, unknown, |record| self.is_evictable(record, now));
        if table.counted(unknown) < max_records {
            return;
        }
        let batch = table.batch(max_records, unknown);
        let dropped = table.drop_oldest(batch, unknown, |_| true);
        if !unknown {
            table.dropped_in_use += dropped;
        }
    }
}

impl Default for AccountLockManager {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// A login attempt that counts, until it is told how its password check ended.
///
/// Made by [`AccountLockManager::begin_attempt`]. Dropped without an answer,
/// it gives its place back and records nothing: that is right for a client that
/// went away or a check that could not be made, and wrong for any other.
///
/// The methods are not `async`: an answer is recorded whole, even if the client
/// disconnects at that very moment.
#[must_use = "an attempt that is dropped is not counted"]
pub struct PendingAttempt {
    locks: AccountLockManager,
    key: String,
    origin: Origin,
    ip_address: Option<String>,
    settled: bool,
}

impl PendingAttempt {
    /// The password was wrong. Returns the status that follows: when it is
    /// locked, answer like for an account that was locked from the start.
    ///
    /// The name is taken for the one of an account: with the `audit` feature
    /// the lock is logged with it. When no account has it, call
    /// [`fail_unknown_user`](Self::fail_unknown_user).
    pub fn fail(self) -> LockStatus {
        self.end_as_failure(false)
    }

    /// The user store has no such user. Returns the status that follows, the
    /// one [`fail`](Self::fail) returns after as many failures: give the
    /// client the same answers.
    ///
    /// The name may be a password typed in the wrong field. The audit log does
    /// not have it, neither now nor when the later attempts on it are refused,
    /// unless it is another spelling of an account that is followed: the
    /// events then have the name of that account. The failure is kept apart
    /// from those of the accounts, as the ones that the authenticators report
    /// (see [`LoginAttempt::unknown_user`]).
    ///
    /// Take the answer from the lookup that gave the password check its hash,
    /// not from another one. A lookup by exact case, next to a store that
    /// ignores case, calls an account unknown: its lock holds, but
    /// [`AccountLockManager::is_locked`] hides it, and made-up names can push
    /// it out of the table.
    pub fn fail_unknown_user(self) -> LockStatus {
        self.end_as_failure(true)
    }

    fn end_as_failure(mut self, unknown_user: bool) -> LockStatus {
        self.settled = true;
        let ip_address = self.ip_address.as_deref();
        let failure = self.locks.settle_failure(
            &self.key,
            self.origin,
            ip_address,
            unknown_user,
            Holder::Pending,
        );
        let failed = Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS)
            .client(parse_address(ip_address));
        // Without the name after `fail` too: a caller may not know that the
        // name has no account.
        if unknown_user {
            failed.account(None).emit();
        } else {
            failed.emit();
        }
        if failure.locked_now {
            report_lock(&failure.status, ip_address)
                .account(failure.of_account.then_some(self.key.as_str()))
                .emit();
        }
        failure.status
    }

    /// The password was right. Returns whether the login stands: `false` when
    /// the account was locked in the meantime, and the login has to be refused.
    ///
    /// With `reset_on_success`, a login that stands clears the failures that
    /// came from its own address under its own name (see
    /// [`LockConfig::reset_on_success`]).
    #[must_use = "a login that does not stand has to be refused"]
    pub fn succeed(mut self) -> bool {
        self.settled = true;
        let ip_address = self.ip_address.as_deref();
        let stands = self
            .locks
            .settle_success(&self.key, self.origin, false, Holder::Pending);
        if stands {
            Report::new(Event::AuthenticationSuccess)
                .credential(credential::PASSWORD)
                .user(&self.key)
                .client(parse_address(ip_address))
                .emit();
        } else {
            report_refused(Some(&self.key), ip_address);
        }
        stands
    }
}

/// The address a caller gave as text. One that is not an address is left out
/// of the audit log: it may come from a header.
fn parse_address(ip_address: Option<&str>) -> Option<IpAddr> {
    ip_address.and_then(|text| text.parse().ok())
}

/// A login refused because of a lock, on `account` if it is known to be one.
/// Without it nothing is said of the name: it may be made up, or another
/// spelling of an account.
fn report_refused(account: Option<&String>, ip_address: Option<&str>) {
    let mut report = Report::failure(credential::PASSWORD, reason::ACCOUNT_LOCKED)
        .client(parse_address(ip_address));
    if let Some(account) = account {
        report = report.user(account);
    }
    report.emit();
}

/// A failure that locked an account.
fn report_lock(status: &LockStatus, ip_address: Option<&str>) -> Report {
    Report::new(Event::AccountLocked)
        .client(parse_address(ip_address))
        .detail(
            "permanent",
            &matches!(status, LockStatus::PermanentlyLocked { .. }),
        )
}

impl Drop for PendingAttempt {
    fn drop(&mut self) {
        if !self.settled {
            let lifetime = self.locks.place_lifetime;
            self.locks
                .table()
                .release(&self.key, Holder::Pending, lifetime);
        }
    }
}

impl std::fmt::Debug for PendingAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingAttempt")
            .field("identifier", &self.key)
            .field("ip_address", &self.ip_address)
            .finish_non_exhaustive()
    }
}

/// Locks accounts for the authenticators that take a login attempt guard.
///
/// - An attempt takes one of the attempts its account has left before its
///   password is checked, and waits when they are all in progress: requests
///   sent in parallel do not get more passwords checked. The authenticators
///   give it back when the attempt ends. A caller that does not, with
///   `failed`, `succeeded` or `abandoned`, holds it for one minute. That
///   limit needs a runtime with timers, as Actix's is: on a Tokio runtime
///   built without `enable_time`, an attempt waits until another one ends,
///   and each wait runs the panic hook, which ends the process with
///   `panic = "abort"`.
/// - An attempt on a locked account is refused. So is a right password
///   whose check ends after the account was locked.
/// - A wrong password counts against the name of the attempt, and its
///   client address is kept with the record (see
///   [`AccountStats::associated_ips`]).
/// - A right password clears the failures that came from its own address
///   under its own name (see [`LockConfig::reset_on_success`]): wrong passwords sent from
///   elsewhere between the logins of the owner still add up to a lock.
/// - A name the store does not have waits and is refused like an account, so
///   that the time of an answer does not tell which names exist. Made-up
///   usernames take no place among the records of the accounts, and none of
///   the methods of the manager shows them, except for a lock that failures
///   under several spellings made (see the [module](self) documentation). At
///   most [`LockConfig::max_records`] of them are followed too.
/// - Such a name that is another spelling of an account shares its attempts
///   and its lock (see the [module](self) documentation): two spellings sent
///   together tell nothing either.
///
/// With the `audit` feature, a failure that locks an account is logged as an
/// `ACCOUNT_LOCKED` warning. The lock of a name the store does not have is
/// logged as well, with `unknown_user` and without the name: a password typed
/// in the wrong field must not be written. When such a name locks an account
/// that the manager follows, the name written is the one the account is
/// followed under.
impl LoginAttemptGuard for AccountLockManager {
    fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let key = self.record_key(attempt.username());
            let holder = Holder::guarded(attempt);
            self.reserve(&key, attempt.is_unknown_user(), holder)
                .await
                .is_ok()
        })
    }

    fn failed<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let address = attempt.remote_address().map(|address| address.to_string());
            let key = self.record_key(attempt.username());
            let origin = self.origin(attempt.username(), address.as_deref());
            let failure = self.settle_failure(
                &key,
                origin,
                address.as_deref(),
                attempt.is_unknown_user(),
                Holder::guarded(attempt),
            );
            if failure.locked_now {
                let account = if !attempt.is_unknown_user() {
                    Some(attempt.username())
                } else {
                    // Not what was typed: the key of a record that an attempt
                    // on the account made its own.
                    failure.of_account.then_some(key.as_str())
                };
                // For a name without account too: reported for accounts only,
                // the time a handler takes would tell which names exist.
                report_lock(&failure.status, address.as_deref())
                    .account(account)
                    .emit();
            }
        })
    }

    fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let address = attempt.remote_address().map(|address| address.to_string());
            self.settle_success(
                &self.record_key(attempt.username()),
                self.origin(attempt.username(), address.as_deref()),
                attempt.is_unknown_user(),
                Holder::guarded(attempt),
            )
        })
    }

    fn abandoned(&self, attempt: &LoginAttempt) {
        self.table().release(
            &self.record_key(attempt.username()),
            Holder::guarded(attempt),
            self.place_lifetime,
        );
    }
}

/// Account statistics.
#[derive(Debug, Clone, Default)]
pub struct AccountStats {
    /// Total number of times this account has been locked.
    pub total_lockouts: u32,
    /// Number of recent failed attempts.
    pub recent_failed_attempts: u32,
    /// Whether the account is currently locked.
    pub is_locked: bool,
    /// Remaining lock duration if temporarily locked.
    pub remaining_lock_duration: Option<Duration>,
    /// IP addresses associated with failed attempts (most recent last, at
    /// most ten).
    pub associated_ips: Vec<String>,
}

/// Result of a login check.
#[derive(Debug, Clone)]
pub enum LoginCheckResult {
    /// Login allowed
    Allowed {
        /// Remaining attempts before lockout
        remaining_attempts: u32,
    },
    /// Login blocked due to account lock
    Blocked {
        /// Lock status
        status: LockStatus,
        /// Detailed message for logs and administrators.
        ///
        /// It states whether the lock is temporary or permanent and how long
        /// it lasts. Do not send it to the client; use
        /// [`LoginCheckResult::client_message`] instead.
        message: String,
    },
}

impl LoginCheckResult {
    /// Check if login is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, LoginCheckResult::Allowed { .. })
    }

    /// A message safe to show to the client when the login is blocked.
    ///
    /// The same text is returned for temporary and permanent locks so the
    /// response does not reveal the account's lock state.
    pub fn client_message(&self) -> Option<&'static str> {
        match self {
            LoginCheckResult::Allowed { .. } => None,
            LoginCheckResult::Blocked { .. } => Some(BLOCKED_CLIENT_MESSAGE),
        }
    }
}

/// Helper function to check login and return detailed result.
///
/// It tells the state of an account and does not begin an attempt: requests
/// sent together all find the account open. Around a password check, use
/// [`AccountLockManager::begin_attempt`].
pub async fn check_login(manager: &AccountLockManager, identifier: &str) -> LoginCheckResult {
    let status = manager.get_lock_status(identifier).await;

    match status {
        LockStatus::Unlocked => {
            let remaining = manager.get_remaining_attempts(identifier).await;
            LoginCheckResult::Allowed {
                remaining_attempts: remaining,
            }
        }
        LockStatus::TemporarilyLocked { until, ref reason } => {
            let remaining = until.saturating_duration_since(Instant::now());
            let minutes = remaining.as_secs() / 60;
            let message = format!(
                "Account temporarily locked: {}. Try again in {} minutes.",
                reason, minutes
            );
            LoginCheckResult::Blocked {
                status: LockStatus::TemporarilyLocked {
                    until,
                    reason: reason.clone(),
                },
                message,
            }
        }
        LockStatus::PermanentlyLocked { ref reason } => {
            let message = format!(
                "Account permanently locked: {}. Please contact support.",
                reason
            );
            LoginCheckResult::Blocked {
                status: LockStatus::PermanentlyLocked {
                    reason: reason.clone(),
                },
                message,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_account_not_locked_initially() {
        let manager = AccountLockManager::with_defaults();
        assert!(!manager.is_locked("user@example.com").await);
    }

    #[tokio::test]
    async fn test_lock_after_max_attempts() {
        let config = LockConfig::new()
            .max_attempts(3)
            .lockout_duration(Duration::from_secs(60));
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;
        assert!(!manager.is_locked("user@example.com").await);

        manager.record_failure("user@example.com").await;
        assert!(manager.is_locked("user@example.com").await);
    }

    #[tokio::test]
    async fn test_reset_on_success() {
        let config = LockConfig::new().max_attempts(3).reset_on_success(true);
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;
        assert_eq!(manager.get_failed_attempts("user@example.com").await, 2);

        manager.record_success("user@example.com").await;
        assert_eq!(manager.get_failed_attempts("user@example.com").await, 0);
    }

    #[tokio::test]
    async fn test_manual_unlock() {
        let config = LockConfig::new()
            .max_attempts(2)
            .lockout_duration(Duration::from_secs(3600));
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;
        assert!(manager.is_locked("user@example.com").await);

        manager.unlock("user@example.com").await;
        assert!(!manager.is_locked("user@example.com").await);
    }

    #[tokio::test]
    async fn test_permanent_lock() {
        let config = LockConfig::new()
            .max_attempts(2)
            .lockout_duration(Duration::from_millis(500))
            .permanent_lock_threshold(Some(2));
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;
        assert!(manager.is_locked("user@example.com").await);

        tokio::time::sleep(Duration::from_millis(700)).await;

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;

        let status = manager.get_lock_status("user@example.com").await;
        assert!(matches!(status, LockStatus::PermanentlyLocked { .. }));
    }

    #[tokio::test]
    async fn permanent_lock_is_opt_in() {
        assert_eq!(LockConfig::default().permanent_lock_threshold, None);

        let config = LockConfig::new()
            .max_attempts(1)
            .lockout_duration(Duration::from_millis(5));
        let manager = AccountLockManager::new(config);

        for _ in 0..20 {
            manager.record_failure("user@example.com").await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = manager.get_lock_status("user@example.com").await;
        assert!(!matches!(status, LockStatus::PermanentlyLocked { .. }));
    }

    #[tokio::test]
    async fn test_remaining_attempts() {
        let config = LockConfig::new().max_attempts(5);
        let manager = AccountLockManager::new(config);

        assert_eq!(manager.get_remaining_attempts("user@example.com").await, 5);

        manager.record_failure("user@example.com").await;
        assert_eq!(manager.get_remaining_attempts("user@example.com").await, 4);

        manager.record_failure("user@example.com").await;
        manager.record_failure("user@example.com").await;
        assert_eq!(manager.get_remaining_attempts("user@example.com").await, 2);
    }

    #[tokio::test]
    async fn test_ip_tracking() {
        let manager = AccountLockManager::with_defaults();

        manager
            .record_failure_with_ip("user@example.com", Some("192.168.1.1"))
            .await;
        manager
            .record_failure_with_ip("user@example.com", Some("10.0.0.1"))
            .await;

        let stats = manager.get_account_stats("user@example.com").await;
        assert_eq!(stats.associated_ips.len(), 2);
        assert!(stats.associated_ips.contains(&"192.168.1.1".to_string()));
        assert!(stats.associated_ips.contains(&"10.0.0.1".to_string()));
    }

    #[tokio::test]
    async fn ip_addresses_are_bounded_to_most_recent() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(1000));

        for i in 0..25 {
            manager
                .record_failure_with_ip("user@example.com", Some(&format!("10.0.0.{}", i)))
                .await;
        }

        let stats = manager.get_account_stats("user@example.com").await;
        assert_eq!(stats.associated_ips.len(), MAX_IPS_PER_RECORD);
        assert_eq!(stats.associated_ips.first().unwrap(), "10.0.0.15");
        assert_eq!(stats.associated_ips.last().unwrap(), "10.0.0.24");
    }

    #[tokio::test]
    async fn records_are_bounded_and_oldest_evicted() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_records(2)
                .attempt_window(Duration::from_millis(500)),
        );

        manager.record_failure("first").await;
        manager.record_failure("second").await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        manager.record_failure("first").await;
        manager.record_failure("third").await;

        assert!(manager.record_count().await <= 2);
        assert_eq!(manager.get_failed_attempts("first").await, 1);
        assert_eq!(manager.get_failed_attempts("third").await, 1);
    }

    /// Lets the clock move, so that two records are never updated at the
    /// same instant where a test depends on their order.
    async fn tick() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    /// The counter of pinned records has to agree with the records.
    async fn assert_pinned(manager: &AccountLockManager, expected: usize) {
        let table = manager.table();
        let pinned = table
            .records
            .values()
            .filter(|record| record.pinned)
            .count();
        assert_eq!(pinned, expected);
        assert_eq!(table.pinned, expected);
    }

    /// The same for the counter of the records that unknown names made.
    fn assert_unknown(manager: &AccountLockManager, expected: usize) {
        let table = manager.table();
        let unknown = table.records.values().filter(|r| r.unknown).count();
        assert_eq!(unknown, expected);
        assert_eq!(table.unknown, expected);
        assert!(!table.records.values().any(|r| r.unknown && r.pinned));
    }

    #[tokio::test]
    async fn locked_record_is_dropped_only_after_the_older_ones() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(10),
        );

        for i in 0..4 {
            manager.record_failure(&format!("older-{i}")).await;
            tick().await;
        }
        manager.record_failure("victim").await;
        manager.record_failure("victim").await;
        assert!(manager.is_locked("victim").await);
        tick().await;
        for i in 0..5 {
            manager.record_failure(&format!("newer-{i}")).await;
            tick().await;
        }
        assert_eq!(manager.record_count().await, 10);

        // Each new identifier takes the place of the oldest record: the
        // four that are older than the victim's go first.
        for i in 0..4 {
            manager.record_failure(&format!("flood-{i}")).await;
            tick().await;
        }
        assert!(manager.is_locked("victim").await);
        assert!(!check_login(&manager, "victim").await.is_allowed());
        assert_eq!(manager.get_account_stats("victim").await.total_lockouts, 1);

        manager.record_failure("flood-4").await;
        assert!(!manager.is_locked("victim").await);
        assert_eq!(manager.record_count().await, 10);
    }

    #[tokio::test]
    async fn full_table_drops_its_least_recently_updated_record() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(3));

        for name in ["first", "second", "third"] {
            manager.record_failure(name).await;
            tick().await;
        }
        // The oldest record becomes the most recent one.
        manager.record_failure("first").await;
        tick().await;

        let status = manager.record_failure("newcomer").await;

        assert_eq!(status, LockStatus::Unlocked);
        assert_eq!(manager.record_count().await, 3);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert_eq!(manager.get_failed_attempts("first").await, 2);
        assert_eq!(manager.get_failed_attempts("third").await, 1);
        assert_eq!(manager.get_failed_attempts("second").await, 0);
    }

    /// Records go a batch at a time, so that a full table is not scanned
    /// for every new identifier.
    #[tokio::test]
    async fn tenth_of_a_full_table_is_dropped_at_once() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(20));

        for i in 0..20 {
            manager.record_failure(&format!("user-{i}")).await;
            if i < 3 {
                tick().await;
            }
        }

        manager.record_failure("newcomer").await;

        assert_eq!(manager.record_count().await, 19);
        assert_eq!(manager.get_failed_attempts("user-0").await, 0);
        assert_eq!(manager.get_failed_attempts("user-1").await, 0);
        assert_eq!(manager.get_failed_attempts("user-2").await, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
    }

    #[tokio::test]
    async fn idle_records_go_before_the_ones_in_use() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.record_failure("in-use").await;
        tick().await;
        manager.record_failure("idle").await;
        tick().await;
        // A success empties the record. It is now the most recently updated
        // one, and the only one that protects nothing.
        manager.record_success("idle").await;
        tick().await;

        manager.record_failure("newcomer").await;

        assert_eq!(manager.record_count().await, 2);
        assert_eq!(manager.get_failed_attempts("in-use").await, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
    }

    #[tokio::test]
    async fn lock_history_keeps_a_record_in_use_for_two_windows() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_millis(20))
                .attempt_window(Duration::from_secs(3600))
                .max_records(2),
        );

        manager.record_failure("victim").await;
        manager.record_failure("victim").await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!manager.is_locked("victim").await);

        manager.record_failure("idle").await;
        manager.record_success("idle").await;
        tick().await;

        manager.record_failure("newcomer").await;

        assert_eq!(manager.get_account_stats("victim").await.total_lockouts, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert_eq!(manager.record_count().await, 2);
    }

    #[tokio::test]
    async fn failure_is_counted_when_every_record_is_locked() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(2),
        );

        for name in ["a", "b"] {
            manager.record_failure(name).await;
            manager.record_failure(name).await;
            tick().await;
        }
        assert!(manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);

        assert_eq!(
            manager.record_failure("newcomer").await,
            LockStatus::Unlocked
        );
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert!(manager.record_failure("newcomer").await.is_locked());
        // Stored, where a table that left the newcomer out would only have
        // answered "locked" to the failure itself.
        assert!(manager.is_locked("newcomer").await);

        assert_eq!(manager.record_count().await, 2);
        assert!(!manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);
    }

    #[tokio::test]
    async fn bans_do_not_count_toward_the_bound() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.lock_permanently("a", "abuse").await;
        manager.lock_permanently("b", "abuse").await;

        assert_eq!(manager.record_failure("first").await, LockStatus::Unlocked);
        assert_eq!(manager.record_failure("second").await, LockStatus::Unlocked);

        // Two bans, and the two records the bound allows: nothing went.
        assert_eq!(manager.record_count().await, 4);
        assert_eq!(manager.get_failed_attempts("first").await, 1);
        assert_eq!(manager.get_failed_attempts("second").await, 1);
        assert!(manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);
        assert_pinned(&manager, 2).await;
    }

    #[tokio::test]
    async fn ban_outlives_a_flood_of_identifiers() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.lock_permanently("banned", "abuse").await;
        for i in 0..10 {
            manager.record_failure(&format!("flood-{i}")).await;
        }

        assert!(manager.is_locked("banned").await);
        assert_eq!(manager.record_count().await, 3);
        assert_eq!(manager.get_failed_attempts("flood-9").await, 1);
        assert_pinned(&manager, 1).await;
    }

    #[tokio::test]
    async fn ban_set_twice_counts_once() {
        let manager = AccountLockManager::new(LockConfig::new().max_records(2));

        manager.lock_permanently("banned", "abuse").await;
        manager.lock_permanently("banned", "again").await;

        assert_pinned(&manager, 1).await;
        assert_eq!(
            manager.get_lock_status("banned").await,
            LockStatus::PermanentlyLocked {
                reason: "again".to_string()
            }
        );
    }

    #[tokio::test]
    async fn banning_a_followed_account_frees_its_place() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.record_failure("a").await;
        manager.record_failure("b").await;
        manager.lock_permanently("a", "abuse").await;

        manager.record_failure("newcomer").await;

        assert_eq!(manager.record_count().await, 3);
        assert_eq!(manager.get_failed_attempts("b").await, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert!(manager.is_locked("a").await);
        assert_pinned(&manager, 1).await;
    }

    /// A table brought above its bound by lifted bans comes back under it
    /// with the next new identifier.
    #[tokio::test]
    async fn unlocked_ban_counts_toward_the_bound_again() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        for name in ["a", "b"] {
            manager.record_failure(name).await;
            tick().await;
        }
        manager.lock_permanently("x", "abuse").await;
        manager.lock_permanently("y", "abuse").await;
        tick().await;

        manager.unlock("x").await;
        manager.unlock("x").await;
        assert_pinned(&manager, 1).await;
        manager.unlock("y").await;
        assert_pinned(&manager, 0).await;
        assert!(!manager.is_locked("x").await);
        assert_eq!(manager.record_count().await, 4);

        manager.record_failure("newcomer").await;

        // The two idle records went, then the older record in use.
        assert_eq!(manager.record_count().await, 2);
        assert_eq!(manager.get_failed_attempts("a").await, 0);
        assert_eq!(manager.get_failed_attempts("b").await, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
    }

    /// The batch is a tenth of the records that count: bans do not make it
    /// larger.
    #[tokio::test]
    async fn bans_do_not_widen_the_batch_that_is_dropped() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(20));

        for i in 0..30 {
            manager
                .lock_permanently(&format!("banned-{i}"), "abuse")
                .await;
        }
        for i in 0..20 {
            manager.record_failure(&format!("user-{i}")).await;
            if i < 3 {
                tick().await;
            }
        }

        manager.record_failure("newcomer").await;

        // 30 bans, 20 records less the two oldest, and the newcomer.
        assert_eq!(manager.record_count().await, 49);
        assert_eq!(manager.get_failed_attempts("user-0").await, 0);
        assert_eq!(manager.get_failed_attempts("user-1").await, 0);
        assert_eq!(manager.get_failed_attempts("user-2").await, 1);
        assert_pinned(&manager, 30).await;
    }

    #[tokio::test]
    async fn lock_made_by_the_threshold_is_dropped_like_other_records() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .permanent_lock_threshold(Some(1))
                .max_records(2),
        );

        for name in ["a", "b"] {
            let status = manager.record_failure(name).await;
            assert!(matches!(status, LockStatus::PermanentlyLocked { .. }));
            tick().await;
        }
        assert_pinned(&manager, 0).await;

        // A table full of such locks still follows a new identifier.
        let status = manager.record_failure("newcomer").await;

        assert!(matches!(status, LockStatus::PermanentlyLocked { .. }));
        assert!(manager.is_locked("newcomer").await);
        assert!(!manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);
        assert_eq!(manager.record_count().await, 2);
    }

    #[tokio::test]
    async fn idle_records_alone_go_when_they_make_room() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(20));

        for i in 0..20 {
            manager.record_failure(&format!("user-{i}")).await;
            if i < 3 {
                tick().await;
            }
        }
        // One idle record, where a batch is two.
        manager.record_success("user-10").await;

        manager.record_failure("newcomer").await;

        assert_eq!(manager.record_count().await, 20);
        assert_eq!(manager.get_failed_attempts("user-0").await, 1);
        assert_eq!(manager.get_failed_attempts("user-1").await, 1);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
    }

    #[tokio::test]
    async fn make_room_tells_how_many_records_in_use_it_dropped() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(20));

        for i in 0..20 {
            manager.record_failure(&format!("user-{i}")).await;
        }
        manager.record_success("user-5").await;
        {
            let mut table = manager.table();
            // The idle record makes room: none in use goes.
            manager.make_room(&mut table, Instant::now(), false);
            assert_eq!(table.dropped_in_use, 0);
            assert_eq!(table.records.len(), 19);
        }

        manager.record_failure("user-20").await;
        {
            let mut table = manager.table();
            manager.make_room(&mut table, Instant::now(), false);
            assert_eq!(table.dropped_in_use, 2);
            assert_eq!(table.records.len(), 18);
        }
    }

    /// The lock of `victim` was lifted and its record not updated for two
    /// windows: it protects nothing any more, and goes before a record that
    /// is older but still locked.
    #[tokio::test]
    async fn lock_history_stops_keeping_a_record_after_two_windows() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600))
                .attempt_window(Duration::from_millis(300))
                .max_records(2),
        );

        manager.record_failure("locked").await;
        manager.record_failure("locked").await;
        tick().await;
        manager.record_failure("victim").await;
        manager.record_failure("victim").await;
        manager.unlock("victim").await;
        tokio::time::sleep(Duration::from_millis(700)).await;

        manager.record_failure("newcomer").await;

        assert!(manager.is_locked("locked").await);
        assert_eq!(manager.get_account_stats("victim").await.total_lockouts, 0);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert_eq!(manager.record_count().await, 2);
    }

    /// Forgotten as soon as it ends, a lock longer than two windows would be
    /// followed by the shortest one again.
    #[tokio::test]
    async fn lock_history_is_kept_for_two_windows_after_the_lock() {
        let window = Duration::from_secs(60);
        let lockout = 4 * window;
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(lockout)
                .attempt_window(window),
        );
        manager.record_failure("alice").await;
        let locked_at = Instant::now();
        let (still_known, forgotten) = (lockout + window, lockout + 2 * window);

        let record = manager.table().records["alice"].clone();
        assert!(!manager.is_evictable(&record, locked_at + still_known));
        assert!(manager.is_evictable(&record, locked_at + forgotten));

        manager.forget_idle(locked_at + still_known);
        assert_eq!(manager.record_count().await, 1);
        manager.forget_idle(locked_at + forgotten);
        assert_eq!(manager.record_count().await, 0);
    }

    #[tokio::test]
    async fn identifiers_beyond_the_bound_have_their_own_records() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let prefix = "x".repeat(MAX_IDENTIFIER_LEN);
        let one = format!("{prefix}-one");
        let other = format!("{prefix}-other");

        manager.record_failure(&one).await;
        manager.record_failure(&one).await;
        manager.record_failure(&other).await;

        assert!(manager.is_locked(&one).await);
        assert!(!manager.is_locked(&other).await);
        assert_eq!(manager.get_failed_attempts(&other).await, 1);
        assert_eq!(manager.get_remaining_attempts(&other).await, 1);
        assert_eq!(manager.get_account_stats(&one).await.total_lockouts, 1);
        assert_eq!(manager.get_account_stats(&other).await.total_lockouts, 0);
        assert!(!check_login(&manager, &one).await.is_allowed());
        assert!(check_login(&manager, &other).await.is_allowed());

        // What is done for one leaves the other alone.
        manager.record_success(&other).await;
        assert!(manager.is_locked(&one).await);
        manager.unlock(&other).await;
        assert!(manager.is_locked(&one).await);
        manager.lock_permanently(&other, "abuse").await;
        assert!(matches!(
            manager.get_lock_status(&one).await,
            LockStatus::TemporarilyLocked { .. }
        ));
        manager.unlock(&one).await;
        assert!(manager.is_locked(&other).await);

        assert_eq!(manager.record_count().await, 2);
    }

    #[tokio::test]
    async fn spellings_of_an_identifier_share_one_record() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(3)
                .lockout_duration(Duration::from_secs(3600)),
        );
        for spelling in ["Alice", "alice", " ALICE\t"] {
            manager.record_failure(spelling).await;
        }

        assert_eq!(manager.record_count().await, 1);
        for spelling in ["alice", "aLiCe", "alice "] {
            assert!(manager.is_locked(spelling).await, "{spelling:?}");
            assert!(manager.begin_attempt(spelling, None).await.is_err());
        }
        assert_eq!(manager.get_account_stats("ALICE").await.total_lockouts, 1);

        manager.unlock("AlicE").await;
        assert!(!manager.is_locked("alice").await);
        manager.lock_permanently("ALICE", "suspended").await;
        assert!(manager.is_locked("alice").await);
    }

    #[tokio::test]
    async fn spellings_share_the_attempts_in_progress() {
        use futures_util::FutureExt;

        let manager = AccountLockManager::new(LockConfig::new().max_attempts(1));
        let _first = manager.begin_attempt("alice", None).await.unwrap();
        assert!(manager
            .begin_attempt("ALICE", None)
            .now_or_never()
            .is_none());
    }

    #[tokio::test]
    async fn long_identifiers_are_normalized_before_they_are_cut() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));
        let long = "a".repeat(MAX_IDENTIFIER_LEN * 2);
        manager.record_failure(&long).await;
        manager.record_failure(&long.to_uppercase()).await;
        manager
            .record_failure(&format!("{}{long}", " ".repeat(MAX_IDENTIFIER_LEN)))
            .await;
        assert_eq!(manager.get_failed_attempts(&long).await, 3);
    }

    #[tokio::test]
    async fn function_of_the_configuration_replaces_the_default_one() {
        let accents = AccountLockManager::new(
            LockConfig::new().identifier_normalizer(|name| name.replace('\u{e9}', "e")),
        );
        accents.record_failure("\u{e9}lodie").await;
        assert_eq!(accents.get_failed_attempts("elodie").await, 1);
        assert_eq!(accents.get_failed_attempts("Elodie").await, 0);

        let exact =
            AccountLockManager::new(LockConfig::new().identifier_normalizer(str::to_string));
        exact.record_failure("Alice").await;
        assert_eq!(exact.get_failed_attempts("alice").await, 0);
    }

    #[tokio::test]
    async fn key_of_a_long_identifier_is_bounded() {
        let manager = AccountLockManager::with_defaults();
        // `€` takes three bytes, and 256 is not a multiple of three.
        let huge = "€".repeat(20_000);

        manager.record_failure(&huge).await;

        let table = manager.table();
        let key = table.records.keys().next().unwrap();
        // The first bytes, `#` and the sixteen hex digits of the hash.
        assert_eq!(key.len(), 255 + 17);
        assert!(huge.starts_with(&key[..255]));
        assert!(key[255..].starts_with('#'));
        assert!(key[256..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn clone_follows_a_long_identifier_in_the_same_record() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let long = "x".repeat(MAX_IDENTIFIER_LEN + 1);

        manager.clone().record_failure(&long).await;

        assert!(manager.is_locked(&long).await);
        assert!(manager.clone().is_locked(&long).await);
        assert_eq!(manager.record_count().await, 1);
    }

    #[tokio::test]
    async fn identifier_within_the_bound_has_its_own_record() {
        let manager = AccountLockManager::with_defaults();
        let longest = "x".repeat(MAX_IDENTIFIER_LEN);
        let shorter = "x".repeat(MAX_IDENTIFIER_LEN - 1);

        manager.record_failure(&longest).await;

        assert_eq!(manager.get_failed_attempts(&longest).await, 1);
        assert_eq!(manager.get_failed_attempts(&shorter).await, 0);
        assert_eq!(manager.get_failed_attempts(&format!("{longest}y")).await, 0);
        // The longest identifier that is its own key.
        let table = manager.table();
        assert!(table.records.contains_key(&longest));
    }

    #[test]
    fn bound_cuts_on_a_character_boundary() {
        assert_eq!(bounded("short", 256), "short");
        assert_eq!(bounded("abcdef", 3), "abc");
        // `é` takes two bytes: cutting in its middle would not be a string.
        assert_eq!(bounded("abé", 3), "ab");
        assert_eq!(bounded("abé", 4), "abé");
        assert_eq!(bounded("é", 1), "");
    }

    #[tokio::test]
    async fn kept_ip_addresses_are_bounded_in_length() {
        let manager = AccountLockManager::with_defaults();
        let long = "9".repeat(5000);

        manager.record_failure_with_ip("user", Some(&long)).await;
        manager.record_failure_with_ip("user", Some(&long)).await;
        manager
            .record_failure_with_ip("user", Some("2001:db8::1"))
            .await;

        let stats = manager.get_account_stats("user").await;
        assert_eq!(
            stats.associated_ips,
            vec!["9".repeat(MAX_IP_LEN), "2001:db8::1".to_string()]
        );
    }

    #[tokio::test]
    async fn ban_takes_no_place_in_a_full_table() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(1),
        );

        manager.record_failure("a").await;
        manager.lock_permanently("banned", "abuse").await;

        assert!(manager.is_locked("a").await);
        assert!(manager.is_locked("banned").await);
        assert_eq!(manager.record_count().await, 2);
    }

    #[tokio::test]
    async fn cleanup_keeps_bans() {
        let manager =
            AccountLockManager::new(LockConfig::new().attempt_window(Duration::from_millis(10)));

        manager.lock_permanently("banned", "abuse").await;
        manager.record_failure("other").await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        manager.cleanup().await;

        assert!(manager.is_locked("banned").await);
        assert_eq!(manager.record_count().await, 1);
        assert_pinned(&manager, 1).await;
    }

    /// `now - attempt_window` would fall before the origin of the clock.
    #[tokio::test]
    async fn window_longer_than_the_clock_counts_every_failure() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(3)
                .attempt_window(Duration::MAX),
        );

        manager.record_failure("user").await;
        manager.record_failure("user").await;

        assert_eq!(manager.get_failed_attempts("user").await, 2);
        assert_eq!(manager.get_remaining_attempts("user").await, 1);
        assert_eq!(
            manager
                .get_account_stats("user")
                .await
                .recent_failed_attempts,
            2
        );
        assert!(check_login(&manager, "user").await.is_allowed());
        manager.cleanup().await;
        assert_eq!(manager.record_count().await, 1);
    }

    #[tokio::test]
    async fn lockout_longer_than_the_clock_still_locks() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::MAX)
                .progressive_lockout(false),
        );

        let status = manager.record_failure("user").await;

        assert!(status.is_locked());
        assert!(manager.is_locked("user").await);
        let remaining = manager
            .get_account_stats("user")
            .await
            .remaining_lock_duration
            .unwrap();
        assert!(remaining > Duration::from_secs(100 * 365 * 24 * 3600));
    }

    #[test]
    fn lock_end_is_the_sum_when_the_clock_can_give_it() {
        let now = Instant::now();

        assert_eq!(
            lock_end(now, Duration::from_secs(60)),
            now + Duration::from_secs(60)
        );
        assert_eq!(lock_end(now, Duration::ZERO), now);
    }

    #[test]
    #[should_panic(expected = "max_records must be greater than zero")]
    fn zero_max_records_panics() {
        let _ = LockConfig::new().max_records(0);
    }

    #[tokio::test]
    async fn expired_lock_reports_unlocked() {
        let config = LockConfig::new()
            .max_attempts(1)
            .lockout_duration(Duration::from_millis(500))
            .progressive_lockout(false);
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        assert!(matches!(
            manager.get_lock_status("user@example.com").await,
            LockStatus::TemporarilyLocked { .. }
        ));
        assert!(!check_login(&manager, "user@example.com").await.is_allowed());

        tokio::time::sleep(Duration::from_millis(700)).await;

        assert_eq!(
            manager.get_lock_status("user@example.com").await,
            LockStatus::Unlocked
        );
        assert!(check_login(&manager, "user@example.com").await.is_allowed());
    }

    #[tokio::test]
    async fn failures_during_lock_are_ignored() {
        let config = LockConfig::new()
            .max_attempts(2)
            .lockout_duration(Duration::from_secs(60))
            .permanent_lock_threshold(Some(2));
        let manager = AccountLockManager::new(config);

        manager.record_failure("user@example.com").await;
        let status = manager.record_failure("user@example.com").await;
        let LockStatus::TemporarilyLocked { until, .. } = status else {
            panic!("expected temporary lock");
        };

        for _ in 0..50 {
            manager
                .record_failure_with_ip("user@example.com", Some("10.0.0.1"))
                .await;
        }

        let status = manager.get_lock_status("user@example.com").await;
        assert!(
            status.remaining_lock_duration().is_some(),
            "lock must still be temporary"
        );
        assert!(matches!(status, LockStatus::TemporarilyLocked { until: u, .. } if u == until));
        let stats = manager.get_account_stats("user@example.com").await;
        assert_eq!(stats.total_lockouts, 1);
        assert_eq!(stats.recent_failed_attempts, 0);
        assert!(stats.associated_ips.is_empty());
    }

    #[test]
    fn progressive_duration_never_wraps_to_zero() {
        let config = LockConfig::new()
            .lockout_duration(Duration::from_secs(60))
            .max_lockout_duration(Duration::from_secs(24 * 60 * 60));

        assert_eq!(config.lockout_duration_for(0), Duration::from_secs(60));
        assert_eq!(config.lockout_duration_for(1), Duration::from_secs(60));
        assert_eq!(config.lockout_duration_for(2), Duration::from_secs(120));
        assert_eq!(config.lockout_duration_for(3), Duration::from_secs(240));
        for count in [32, 33, 64, 65, 100, u32::MAX] {
            assert_eq!(
                config.lockout_duration_for(count),
                config.max_lockout_duration,
                "lock_count {} must stay at the maximum",
                count
            );
        }

        let huge = LockConfig::new()
            .lockout_duration(Duration::from_secs(u64::MAX / 2))
            .max_lockout_duration(Duration::from_secs(u64::MAX - 1));
        assert_eq!(huge.lockout_duration_for(40), huge.max_lockout_duration);
    }

    #[tokio::test]
    async fn thirty_third_lockout_still_locks() {
        let config = LockConfig::new()
            .max_attempts(1)
            .lockout_duration(Duration::from_millis(1))
            .max_lockout_duration(Duration::from_millis(5));
        let manager = AccountLockManager::new(config);

        for _ in 0..33 {
            manager.record_failure("user@example.com").await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let status = manager.record_failure("user@example.com").await;
        assert!(status.is_locked());
        assert_eq!(
            status.remaining_lock_duration().map(|d| d > Duration::ZERO),
            Some(true)
        );
        assert_eq!(
            manager
                .get_account_stats("user@example.com")
                .await
                .total_lockouts,
            34
        );
    }

    #[tokio::test]
    async fn client_message_hides_lock_details() {
        let config = LockConfig::new()
            .max_attempts(1)
            .lockout_duration(Duration::from_secs(60));
        let manager = AccountLockManager::new(config);

        assert_eq!(check_login(&manager, "a").await.client_message(), None);

        manager.record_failure("a").await;
        manager.lock_permanently("b", "fraud").await;

        let temp = check_login(&manager, "a").await;
        let perm = check_login(&manager, "b").await;
        assert_eq!(temp.client_message(), perm.client_message());
        let msg = temp.client_message().unwrap();
        assert!(!msg.contains("permanent"));
        assert!(!msg.contains("minute"));
        assert!(!msg.contains("fraud"));
    }

    #[tokio::test]
    async fn success_on_an_unlocked_account_stands_and_resets_the_count() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3));

        manager.record_failure("user").await;
        manager.record_failure("user").await;

        assert!(manager.record_success_unless_locked("user", None).await);
        assert_eq!(manager.get_failed_attempts("user").await, 0);
    }

    #[tokio::test]
    async fn success_on_a_locked_account_does_not_stand_and_changes_nothing() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );

        manager.record_failure("user").await;
        manager.record_failure("user").await;
        let locked = manager.get_lock_status("user").await;
        assert!(locked.is_locked());

        assert!(!manager.record_success_unless_locked("user", None).await);

        assert_eq!(manager.get_lock_status("user").await, locked);
        assert_eq!(manager.get_account_stats("user").await.total_lockouts, 1);
    }

    #[tokio::test]
    async fn success_on_a_permanently_locked_account_does_not_stand() {
        let manager = AccountLockManager::with_defaults();
        manager.lock_permanently("user", "abuse").await;

        assert!(!manager.record_success_unless_locked("user", None).await);
        assert!(matches!(
            manager.get_lock_status("user").await,
            LockStatus::PermanentlyLocked { .. }
        ));
    }

    #[tokio::test]
    async fn success_after_the_lock_expired_stands() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_millis(20)),
        );

        manager.record_failure("user").await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        assert!(manager.record_success_unless_locked("user", None).await);
        assert_eq!(manager.get_lock_status("user").await, LockStatus::Unlocked);
        assert_eq!(manager.get_account_stats("user").await.total_lockouts, 1);
    }

    #[tokio::test]
    async fn success_without_a_record_stands_and_creates_none() {
        let manager = AccountLockManager::with_defaults();

        assert!(manager.record_success_unless_locked("user", None).await);
        assert_eq!(manager.record_count().await, 0);
    }

    #[tokio::test]
    async fn success_keeps_the_count_that_is_not_reset_on_success() {
        let manager =
            AccountLockManager::new(LockConfig::new().max_attempts(3).reset_on_success(false));

        manager.record_failure("user").await;
        manager.record_failure("user").await;

        assert!(manager.record_success_unless_locked("user", None).await);
        assert_eq!(manager.get_failed_attempts("user").await, 2);

        manager.record_failure("user").await;
        assert!(!manager.record_success_unless_locked("user", None).await);
    }

    /// A login is no reason to keep a record longer. With HTTP Basic every
    /// request is one: the record of a busy account, lockout history
    /// included, would never age.
    #[tokio::test]
    async fn success_leaves_the_age_of_its_record_alone() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager
            .record_failure_with_ip("first", Some("192.0.2.1"))
            .await;
        tick().await;
        manager
            .record_failure_with_ip("second", Some("192.0.2.2"))
            .await;
        tick().await;
        assert!(
            manager
                .record_success_unless_locked("second", Some("192.0.2.2"))
                .await
        );
        tick().await;
        assert!(
            manager
                .record_success_unless_locked("first", Some("192.0.2.1"))
                .await
        );
        tick().await;
        // Both records are idle now: the older one goes, by the time of its
        // failure and not by the time of its login.
        assert_eq!(manager.get_failed_attempts("first").await, 0);
        assert_eq!(manager.get_failed_attempts("second").await, 0);

        manager.record_failure("newcomer").await;

        let dropped = manager.get_account_stats("first").await;
        assert!(dropped.associated_ips.is_empty());
        let kept = manager.get_account_stats("second").await;
        assert_eq!(kept.associated_ips, ["192.0.2.2"]);
    }

    #[tokio::test]
    async fn success_of_a_long_identifier_does_not_answer_for_another() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let prefix = "x".repeat(MAX_IDENTIFIER_LEN);

        manager.record_failure(&format!("{prefix}-one")).await;

        assert!(
            manager
                .record_success_unless_locked(&format!("{prefix}-other"), None)
                .await
        );
        assert!(
            !manager
                .record_success_unless_locked(&format!("{prefix}-one"), None)
                .await
        );
    }

    #[tokio::test]
    async fn success_clears_the_failures_of_its_own_address_only() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));

        manager
            .record_failure_with_ip("user", Some("192.0.2.1"))
            .await;
        manager
            .record_failure_with_ip("user", Some("192.0.2.1"))
            .await;
        manager
            .record_failure_with_ip("user", Some("198.51.100.9"))
            .await;

        assert!(
            manager
                .record_success_unless_locked("user", Some("192.0.2.1"))
                .await
        );
        assert_eq!(manager.get_failed_attempts("user").await, 1);
    }

    /// A store may tell `Alice` from `alice`: whoever owns the first must not
    /// get more guesses on the second by logging in between them.
    #[tokio::test]
    async fn success_under_another_spelling_clears_nothing() {
        let address = Some("203.0.113.66");
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(3)
                .lockout_duration(Duration::from_secs(3600)),
        );

        for _ in 0..2 {
            manager.record_failure_with_ip("alice", address).await;
        }
        assert!(manager.record_success_unless_locked("Alice", address).await);
        assert!(manager
            .begin_attempt("Alice", address)
            .await
            .unwrap()
            .succeed());
        manager.record_success("Alice").await;
        assert_eq!(manager.get_failed_attempts("alice").await, 2);

        manager.record_failure_with_ip("alice", address).await;
        assert!(manager.is_locked("alice").await);
        manager.record_success("Alice").await;
        assert!(manager.is_locked("alice").await);
        manager.record_success("alice").await;
        assert!(!manager.is_locked("alice").await);
    }

    #[tokio::test]
    async fn lock_made_under_two_spellings_is_lifted_by_neither() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(2));
        manager.record_failure("alice").await;
        manager.record_failure("Alice").await;

        for name in ["alice", "Alice"] {
            manager.record_success(name).await;
            assert!(manager.is_locked("alice").await, "{name}");
        }
    }

    #[tokio::test]
    async fn guard_keeps_the_failures_of_another_spelling() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3));
        let guess = attempt_from("alice", "203.0.113.66");
        let own = attempt_from("Alice", "203.0.113.66");

        for _ in 0..2 {
            assert!(manager.permits(&guess).await);
            manager.failed(&guess).await;
            assert!(manager.permits(&own).await);
            assert!(manager.succeeded(&own).await);
        }
        assert!(manager.permits(&guess).await);
        manager.failed(&guess).await;
        assert!(!manager.permits(&guess).await);
    }

    #[tokio::test]
    async fn success_without_an_address_clears_the_failures_that_have_none() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));

        manager
            .record_failure_with_ip("user", Some("192.0.2.1"))
            .await;
        manager.record_failure("user").await;

        assert!(manager.record_success_unless_locked("user", None).await);
        assert_eq!(manager.get_failed_attempts("user").await, 1);

        manager.record_failure("user").await;
        assert!(
            manager
                .record_success_unless_locked("user", Some("192.0.2.1"))
                .await
        );
        assert_eq!(manager.get_failed_attempts("user").await, 1);
    }

    /// The owner of an account logs in all the time, as with HTTP Basic,
    /// and someone else tries passwords in between: the logins of the one
    /// must not wipe the failures of the other.
    #[tokio::test]
    async fn guesses_between_the_logins_of_the_owner_still_lock_the_account() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(3)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let owner = Some("192.0.2.1");
        let other = Some("203.0.113.66");

        for _ in 0..2 {
            let status = manager.record_failure_with_ip("user", other).await;
            assert!(!status.is_locked());
            assert!(manager.record_success_unless_locked("user", owner).await);
        }

        let status = manager.record_failure_with_ip("user", other).await;
        assert!(status.is_locked());
        assert!(!manager.record_success_unless_locked("user", owner).await);
    }

    #[tokio::test]
    async fn record_success_clears_the_failures_of_every_address() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));

        manager
            .record_failure_with_ip("user", Some("192.0.2.1"))
            .await;
        manager
            .record_failure_with_ip("user", Some("198.51.100.9"))
            .await;
        manager.record_failure("user").await;

        manager.record_success("user").await;

        assert_eq!(manager.get_failed_attempts("user").await, 0);
    }

    /// Each worker gives its authenticator a clone of the manager: a login
    /// served by one has to clear the failures another recorded.
    #[tokio::test]
    async fn clones_agree_on_the_address_of_a_failure() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));
        let clone = manager.clone();

        manager
            .record_failure_with_ip("user", Some("192.0.2.1"))
            .await;

        assert!(
            clone
                .record_success_unless_locked("user", Some("192.0.2.1"))
                .await
        );
        assert_eq!(manager.get_failed_attempts("user").await, 0);
    }

    /// An address is what a record keeps of it: texts that agree within
    /// the bound are one address.
    #[tokio::test]
    async fn address_of_a_failure_is_compared_within_its_bound() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));
        let shared = "9".repeat(MAX_IP_LEN);

        manager
            .record_failure_with_ip("user", Some(&format!("{shared}a")))
            .await;

        assert!(
            manager
                .record_success_unless_locked("user", Some(&format!("{shared}b")))
                .await
        );
        assert_eq!(manager.get_failed_attempts("user").await, 0);
    }

    fn attempt(username: &str) -> LoginAttempt {
        LoginAttempt::new(username, Some("192.0.2.7".parse().unwrap()))
    }

    fn attempt_from(username: &str, address: &str) -> LoginAttempt {
        LoginAttempt::new(username, Some(address.parse().unwrap()))
    }

    #[tokio::test]
    async fn guard_clears_the_failures_of_the_address_that_logs_in() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(3)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let owner = attempt_from("user", "192.0.2.7");
        let other = attempt_from("user", "203.0.113.66");

        manager.failed(&other).await;
        manager.failed(&owner).await;
        assert!(manager.succeeded(&owner).await);
        assert_eq!(manager.get_failed_attempts("user").await, 1);

        manager.failed(&other).await;
        assert!(manager.succeeded(&owner).await);
        manager.failed(&other).await;

        assert!(!manager.permits(&owner).await);
        assert!(!manager.succeeded(&owner).await);
    }

    /// Clients whose address could not be told are one client for the
    /// count: the login of one clears the failures of the others, and of
    /// nobody else.
    #[tokio::test]
    async fn guard_counts_the_clients_without_an_address_together() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(5));
        let unknown = LoginAttempt::new("user", None);
        let known = attempt_from("user", "203.0.113.66");

        manager.failed(&unknown).await;
        assert!(manager.succeeded(&unknown).await);
        assert_eq!(manager.get_failed_attempts("user").await, 0);

        manager.failed(&known).await;
        assert!(manager.succeeded(&unknown).await);
        assert_eq!(manager.get_failed_attempts("user").await, 1);
    }

    #[tokio::test]
    async fn guard_locks_an_account_after_the_configured_failures() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        let alice = attempt("alice");

        assert!(guard.permits(&alice).await);
        guard.failed(&alice).await;
        assert!(guard.permits(&alice).await);
        guard.failed(&alice).await;

        assert!(!guard.permits(&alice).await);
        assert!(guard.permits(&attempt("bob")).await);
        assert_eq!(
            manager.get_account_stats("alice").await.associated_ips,
            ["192.0.2.7"]
        );
    }

    #[tokio::test]
    async fn guard_confirms_a_login_and_resets_the_count() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3));
        let guard: &dyn LoginAttemptGuard = &manager;
        let alice = attempt("alice");

        guard.failed(&alice).await;
        guard.failed(&alice).await;

        assert!(guard.succeeded(&alice).await);
        assert_eq!(manager.get_failed_attempts("alice").await, 0);
    }

    /// The attempt was permitted, and the failures of the ones sent with it
    /// were recorded while its own password was being checked.
    #[tokio::test]
    async fn guard_refuses_a_login_once_the_account_is_locked() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        let alice = attempt("alice");

        assert!(guard.permits(&alice).await);
        guard.failed(&alice).await;
        guard.failed(&alice).await;

        assert!(!guard.succeeded(&alice).await);
        assert!(manager.is_locked("alice").await);
    }

    /// Refused after as many failures as an account, and followed apart from
    /// the accounts: nothing the manager shows tells about it.
    #[tokio::test]
    async fn guard_follows_a_user_the_store_does_not_have_apart() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(2),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        let ghost = attempt("ghost").unknown_user();
        manager.record_failure("alice").await;
        manager.record_failure("bob").await;

        for expected in [true, true, false, false] {
            let permitted = guard.permits(&ghost).await;
            assert_eq!(permitted, expected);
            if permitted {
                guard.failed(&ghost).await;
            }
        }
        // More made-up names than the table has places.
        for i in 0..10 {
            guard
                .failed(&attempt(&format!("ghost-{i}")).unknown_user())
                .await;
        }

        assert_eq!(manager.record_count().await, 2);
        assert_eq!(manager.get_failed_attempts("alice").await, 1);
        assert_eq!(manager.get_failed_attempts("bob").await, 1);
        assert!(!manager.is_locked("ghost").await);
        assert_unknown(&manager, 2);
    }

    #[tokio::test]
    async fn cleanup_forgets_the_names_of_no_account_too() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(5)
                .attempt_window(Duration::from_millis(5)),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        guard.failed(&attempt("ghost").unknown_user()).await;
        assert_unknown(&manager, 1);

        tokio::time::sleep(Duration::from_millis(30)).await;
        manager.cleanup().await;
        assert_unknown(&manager, 0);
    }

    mod in_progress {
        use super::*;
        use futures_util::future::{join_all, FutureExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        fn locks(max_attempts: u32) -> AccountLockManager {
            AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(max_attempts)
                    .lockout_duration(Duration::from_secs(3600)),
            )
        }

        fn pending(manager: &AccountLockManager) -> usize {
            manager.table().pending.len()
        }

        /// The password checks that were made, and the most that were made
        /// at once.
        #[derive(Default)]
        struct Checks {
            made: AtomicUsize,
            running: AtomicUsize,
            peak: AtomicUsize,
        }

        impl Checks {
            async fn check(&self) {
                self.made.fetch_add(1, Ordering::SeqCst);
                let running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(running, Ordering::SeqCst);
                tick().await;
                self.running.fetch_sub(1, Ordering::SeqCst);
            }
        }

        #[tokio::test]
        async fn parallel_wrong_passwords_share_the_attempts() {
            let manager = locks(5);
            let checks = Checks::default();

            let outcomes = join_all((0..50).map(|_| async {
                let Ok(attempt) = manager.begin_attempt("alice", None).await else {
                    return None;
                };
                checks.check().await;
                Some(attempt.fail().is_locked())
            }))
            .await;

            assert_eq!(checks.made.load(Ordering::SeqCst), 5);
            assert_eq!(
                outcomes.iter().filter(|o| **o == Some(true)).count(),
                1,
                "the last of the five locks the account"
            );
            assert!(manager.is_locked("alice").await);
            assert_eq!(pending(&manager), 0);
        }

        /// Someone whose requests come in parallel is not taken for someone
        /// who guesses.
        #[tokio::test]
        async fn parallel_right_passwords_wait_and_all_stand() {
            let manager = locks(3);
            manager
                .record_failure_with_ip("alice", Some("203.0.113.9"))
                .await;
            let checks = Checks::default();

            let outcomes = join_all((0..40).map(|_| async {
                let attempt = manager.begin_attempt("alice", Some("192.0.2.7")).await;
                checks.check().await;
                attempt.expect("not refused").succeed()
            }))
            .await;

            assert!(outcomes.into_iter().all(|stands| stands));
            assert_eq!(
                checks.peak.load(Ordering::SeqCst),
                2,
                "three attempts, less the one that failed"
            );
            assert_eq!(pending(&manager), 0);
            assert_eq!(manager.get_failed_attempts("alice").await, 1);
        }

        #[tokio::test]
        async fn attempt_on_another_account_does_not_wait() {
            let manager = locks(1);
            let _alice = manager.begin_attempt("alice", None).await.unwrap();
            assert!(manager
                .begin_attempt("bob", None)
                .now_or_never()
                .expect("no wait")
                .is_ok());
        }

        #[tokio::test]
        async fn attempt_that_is_dropped_gives_its_place_to_the_next() {
            let manager = locks(1);
            let first = manager.begin_attempt("alice", None).await.unwrap();

            let waiting = manager.begin_attempt("alice", None);
            tokio::pin!(waiting);
            assert!(waiting.as_mut().now_or_never().is_none(), "it waits");
            drop(first);
            let second = waiting.now_or_never().expect("woken").expect("permitted");

            assert_eq!(manager.get_failed_attempts("alice").await, 0);
            assert!(second.succeed());
            assert_eq!(pending(&manager), 0);
        }

        /// Each attempt that ends wakes one that waits, and none is left
        /// asleep. On several runtimes, as in the workers of Actix.
        #[test]
        fn every_waiting_attempt_is_woken() {
            async fn log_in(manager: &AccountLockManager, i: usize) {
                let attempt = manager.begin_attempt("alice", None);
                if i.is_multiple_of(3) {
                    // A client that goes away, most of them while they wait.
                    let _ = tokio::time::timeout(Duration::from_micros(50), attempt).await;
                    return;
                }
                let attempt = attempt.await.expect("not refused");
                tokio::task::yield_now().await;
                if i.is_multiple_of(2) {
                    assert!(attempt.succeed());
                }
            }

            for max_attempts in [1, 3] {
                let manager = locks(max_attempts);
                std::thread::scope(|scope| {
                    for _ in 0..4 {
                        scope.spawn(|| {
                            actix_web::rt::System::new().block_on(async {
                                let all = join_all((0..100).map(|i| log_in(&manager, i)));
                                tokio::time::timeout(Duration::from_secs(20), all)
                                    .await
                                    .expect("nobody is left waiting");
                            });
                        });
                    }
                });
                assert_eq!(pending(&manager), 0);
            }
        }

        /// All of them are told, not one for each attempt that ends.
        #[tokio::test]
        async fn lock_ends_the_wait_of_every_attempt() {
            let manager = locks(1);
            let first = manager.begin_attempt("alice", None).await.unwrap();
            let waiting = join_all((0..20).map(|_| manager.begin_attempt("alice", None)));
            let fail = async {
                tokio::task::yield_now().await;
                assert!(first.fail().is_locked());
            };
            let (outcomes, ()) = futures_util::future::join(waiting, fail).await;
            assert!(outcomes.into_iter().all(|outcome| outcome.is_err()));
            assert_eq!(pending(&manager), 0);
        }

        /// Two attempts have read the table and are about to sleep when the
        /// last one running locks the account.
        #[tokio::test]
        async fn attempts_not_yet_asleep_are_told_of_the_lock() {
            let manager = locks(1);
            let first = manager.begin_attempt("alice", None).await.unwrap();
            let about_to_wait: Vec<_> = (0..3)
                .map(|_| {
                    match manager.take_place(&mut manager.table(), "alice", false, Holder::Pending)
                    {
                        Place::Wait(freed, _) => freed,
                        _ => panic!("no place is left"),
                    }
                })
                .collect();

            assert!(first.fail().is_locked());

            for freed in about_to_wait {
                assert!(freed.notified().now_or_never().is_some(), "asleep for ever");
                drop(Waiting {
                    locks: &manager,
                    key: "alice",
                });
                assert!(matches!(
                    manager.take_place(&mut manager.table(), "alice", false, Holder::Pending),
                    Place::Locked(_)
                ));
            }
            assert_eq!(pending(&manager), 0);
        }

        /// Attempts that arrive while the account is being locked are told
        /// too: one that has seen no place left, and is not asleep yet,
        /// must not go to sleep with nothing running.
        #[test]
        fn attempts_that_arrive_during_the_lock_are_not_left_waiting() {
            const THREADS: usize = 4;
            const ROUNDS: usize = 2_000;
            let managers: Vec<_> = (0..ROUNDS).map(|_| locks(2)).collect();
            let start = std::sync::Barrier::new(THREADS);
            let start = &start;
            std::thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| {
                        actix_web::rt::System::new().block_on(async {
                            for manager in &managers {
                                start.wait();
                                let all = join_all((0..4).map(|_| async {
                                    if let Ok(attempt) = manager.begin_attempt("alice", None).await
                                    {
                                        attempt.fail();
                                    }
                                }));
                                let ended = tokio::time::timeout(Duration::from_secs(20), all);
                                if ended.await.is_err() {
                                    // The other threads wait at the barrier.
                                    eprintln!("an attempt was left waiting");
                                    std::process::abort();
                                }
                            }
                        });
                    });
                }
            });
            for manager in &managers {
                assert_eq!(pending(manager), 0);
            }
        }

        /// A client that goes away while it waits holds nothing.
        #[tokio::test]
        async fn wait_that_is_dropped_takes_no_place() {
            let manager = locks(1);
            let first = manager.begin_attempt("alice", None).await.unwrap();
            assert!(manager
                .begin_attempt("alice", None)
                .now_or_never()
                .is_none());
            assert!(first.succeed());
            assert_eq!(pending(&manager), 0);
            assert!(manager
                .begin_attempt("alice", None)
                .now_or_never()
                .expect("no wait")
                .is_ok());
        }

        #[tokio::test]
        async fn attempt_that_waits_is_refused_once_the_account_is_locked() {
            let manager = locks(1);
            let first = manager.begin_attempt("alice", None).await.unwrap();
            let waiting = manager.begin_attempt("alice", None);
            tokio::pin!(waiting);
            assert!(waiting.as_mut().now_or_never().is_none());

            assert!(first.fail().is_locked());

            let refused = waiting.now_or_never().expect("woken");
            assert!(refused.unwrap_err().is_locked());
            assert_eq!(pending(&manager), 0);
        }

        #[tokio::test]
        async fn login_does_not_stand_on_an_account_locked_meanwhile() {
            let manager = locks(3);
            let attempt = manager.begin_attempt("alice", None).await.unwrap();
            manager.lock_permanently("alice", "suspended").await;
            assert!(!attempt.succeed());
            assert_eq!(pending(&manager), 0);
        }

        #[tokio::test]
        async fn success_clears_the_failures_of_its_address_only() {
            let manager = locks(5);
            for address in ["192.0.2.7", "203.0.113.9"] {
                let attempt = manager.begin_attempt("alice", Some(address)).await;
                assert_eq!(attempt.unwrap().fail(), LockStatus::Unlocked);
            }
            let attempt = manager.begin_attempt("alice", Some("192.0.2.7")).await;
            assert!(attempt.unwrap().succeed());
            assert_eq!(manager.get_failed_attempts("alice").await, 1);
        }

        /// `max_attempts` of zero locks at the first failure; it must not
        /// leave the first attempt waiting for ever.
        #[tokio::test]
        async fn first_attempt_never_waits() {
            let attempt = locks(0).begin_attempt("alice", None).now_or_never();
            assert!(attempt.expect("no wait").unwrap().fail().is_locked());
        }

        /// A caller of the guard that never tells how its attempts ended.
        #[tokio::test]
        async fn place_that_nobody_gives_back_is_freed_after_a_while() {
            let mut manager = locks(2);
            manager.place_lifetime = Duration::from_millis(100);
            let guard: &dyn LoginAttemptGuard = &manager;
            for _ in 0..2 {
                assert!(guard.permits(&attempt("alice")).await);
            }

            let waiting = [attempt("alice"), attempt("alice")];
            let waiting = join_all(waiting.iter().map(|who| guard.permits(who)));
            tokio::pin!(waiting);
            assert!(waiting.as_mut().now_or_never().is_none());
            let permitted = tokio::time::timeout(Duration::from_secs(10), waiting).await;
            assert_eq!(permitted.expect("no wait for ever"), [true, true]);

            tokio::time::sleep(Duration::from_millis(150)).await;
            manager.cleanup().await;
            assert_eq!(pending(&manager), 0);
        }

        /// An attempt gives its own place back: the one that was forgotten
        /// does not get younger with each login.
        #[tokio::test]
        async fn attempt_that_ends_gives_its_own_place_back() {
            let manager = locks(3);
            let guard: &dyn LoginAttemptGuard = &manager;
            let who: [LoginAttempt; 3] = std::array::from_fn(|_| attempt("alice"));
            for who in &who {
                assert!(guard.permits(who).await);
            }
            let held = |manager: &AccountLockManager| -> Vec<u64> {
                let table = manager.table();
                let places = &table.pending["alice"].guarded;
                places.iter().map(|place| place.attempt).collect()
            };

            guard.abandoned(&who[1]);
            assert_eq!(held(&manager), [who[0].id(), who[2].id()]);
            // Built again by the caller.
            guard.abandoned(&attempt("alice"));
            assert_eq!(held(&manager), [who[0].id()]);
            guard.abandoned(&who[0]);
            assert_eq!(pending(&manager), 0);
        }

        /// The place a waiting attempt was woken for may go to another one that
        /// never tells how it ended.
        #[tokio::test]
        async fn wait_ends_when_the_place_goes_to_an_attempt_that_is_forgotten() {
            let mut manager = locks(1);
            manager.place_lifetime = Duration::from_millis(100);
            let guard: &dyn LoginAttemptGuard = &manager;
            let first = manager.begin_attempt("alice", None).await.unwrap();

            let waiting = [attempt("alice"), attempt("alice")];
            let waiting = join_all(waiting.iter().map(|who| guard.permits(who)));
            tokio::pin!(waiting);
            assert!(waiting.as_mut().now_or_never().is_none());
            assert!(first.succeed());

            let permitted = tokio::time::timeout(Duration::from_secs(10), waiting).await;
            assert_eq!(permitted.expect("no wait for ever"), [true, true]);
        }

        #[tokio::test]
        async fn cleanup_wakes_those_that_wait_for_a_forgotten_place() {
            let manager = locks(2);
            let guard: &dyn LoginAttemptGuard = &manager;
            for _ in 0..2 {
                assert!(guard.permits(&attempt("alice")).await);
            }
            let waiting = [attempt("alice"), attempt("alice")];
            let waiting = join_all(waiting.iter().map(|who| guard.permits(who)));
            tokio::pin!(waiting);
            assert!(waiting.as_mut().now_or_never().is_none());

            manager.forget_idle(Instant::now() + PLACE_LIFETIME);

            assert_eq!(waiting.now_or_never(), Some(vec![true, true]));
        }

        /// Its place is gone already: it must not take the one of an attempt
        /// that is still running.
        #[tokio::test]
        async fn attempt_that_outlasts_its_place_frees_no_other() {
            let mut manager = locks(2);
            let late = [attempt("alice"), attempt("alice")];
            for who in &late {
                assert!(manager.permits(who).await);
            }
            manager.place_lifetime = Duration::ZERO;
            let running = [attempt("alice"), attempt("alice")];
            assert!(manager.permits(&running[0]).await);
            manager.place_lifetime = PLACE_LIFETIME;
            assert!(manager.permits(&running[1]).await);

            for who in &late {
                manager.abandoned(who);
            }

            let fifth = attempt("alice");
            assert!(manager.permits(&fifth).now_or_never().is_none());
            for who in &running {
                manager.abandoned(who);
            }
            assert_eq!(pending(&manager), 0);
        }

        #[test]
        fn attempts_wait_on_a_runtime_without_timers() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async {
                let manager = locks(1);
                let (first, second) = (attempt("alice"), attempt("alice"));
                assert!(manager.permits(&first).await);
                let (permitted, ()) = tokio::join!(manager.permits(&second), async {
                    tokio::task::yield_now().await;
                    manager.abandoned(&first);
                });
                assert!(permitted);
            });
        }

        #[tokio::test]
        async fn attempt_begun_by_a_handler_keeps_its_place() {
            let mut manager = locks(1);
            manager.place_lifetime = Duration::ZERO;
            let first = manager.begin_attempt("alice", None).await.unwrap();
            tick().await;
            manager.cleanup().await;
            let second = manager.begin_attempt("alice", None).now_or_never();
            assert!(second.is_none(), "it waits");
            assert!(first.succeed());
            assert_eq!(pending(&manager), 0);
        }

        /// What a handler gets for a name without account is what it gets for
        /// an account, and takes no place among the accounts.
        #[tokio::test]
        async fn handler_gets_the_same_for_an_unknown_name() {
            let manager = locks(2);
            for n in 1..=3 {
                let known = manager.begin_attempt("alice", None).await;
                let unknown = manager.begin_attempt("ghost", None).await;
                assert_eq!(known.is_ok(), n < 3);
                assert_eq!(unknown.is_ok(), n < 3);
                if let (Ok(known), Ok(unknown)) = (known, unknown) {
                    let locked = known.fail().is_locked();
                    assert_eq!(locked, n == 2);
                    assert_eq!(unknown.fail_unknown_user().is_locked(), locked);
                }
            }
            assert_eq!(manager.record_count().await, 1);
            assert_unknown(&manager, 1);
            assert_eq!(pending(&manager), 0);

            // Made by both, the record is the one of the account.
            let attempt = manager.begin_attempt("bob", None).await.unwrap();
            attempt.fail_unknown_user();
            let attempt = manager.begin_attempt("bob", None).await.unwrap();
            assert!(attempt.fail().is_locked());
            assert_eq!(manager.record_count().await, 2);
        }

        #[tokio::test]
        async fn attempts_in_progress_outlive_their_record() {
            let manager = AccountLockManager::new(LockConfig::new().max_attempts(2).max_records(1));
            manager.record_failure("alice").await;
            let _one = manager.begin_attempt("alice", None).await.unwrap();
            manager.record_failure("bob").await;
            assert_eq!(manager.get_failed_attempts("alice").await, 0, "dropped");
            let _two = manager.begin_attempt("alice", None).await.unwrap();
            assert!(manager
                .begin_attempt("alice", None)
                .now_or_never()
                .is_none());
        }

        /// An attempt on a made-up name waits, and is refused, exactly where
        /// the one on an account does.
        #[tokio::test]
        async fn guard_makes_accounts_and_unknown_names_wait_alike() {
            for unknown in [false, true] {
                let manager = locks(2);
                let guard: &dyn LoginAttemptGuard = &manager;
                let mut who = attempt("alice");
                if unknown {
                    who = who.unknown_user();
                }

                assert!(guard.permits(&who).await);
                assert!(guard.permits(&who).await);
                let third = guard.permits(&who);
                tokio::pin!(third);
                assert!(third.as_mut().now_or_never().is_none(), "{unknown}");

                guard.failed(&who).await;
                assert!(third.as_mut().now_or_never().is_none(), "{unknown}");
                guard.abandoned(&who);
                assert_eq!(third.now_or_never(), Some(true), "{unknown}");
                guard.failed(&who).await;
                assert!(!guard.permits(&who).await, "{unknown}");
                assert_eq!(pending(&manager), 0);
            }
        }
    }

    /// Two spellings of one name, of which a store that compares names
    /// exactly has one at most.
    mod spellings {
        use super::*;
        use futures_util::future::FutureExt;

        const SPELLINGS: [&str; 2] = ["alice", "ALICE"];

        fn locks(max_attempts: u32) -> AccountLockManager {
            AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(max_attempts)
                    .lockout_duration(Duration::from_secs(3600)),
            )
        }

        /// The attempts on both spellings, for a store that has `alice` or
        /// that has neither.
        fn attempts(alice_exists: bool) -> [LoginAttempt; 2] {
            SPELLINGS.map(|name| {
                if alice_exists && name == "alice" {
                    attempt(name)
                } else {
                    attempt(name).unknown_user()
                }
            })
        }

        /// What a client can see of the attempts it sent, after each step.
        fn seen_by_a_client(alice_exists: bool, steps: &[usize]) -> Vec<Vec<Option<bool>>> {
            let manager = locks(3);
            let guard: &dyn LoginAttemptGuard = &manager;
            let who = attempts(alice_exists);
            let mut sent: Vec<(&LoginAttempt, BoxFuture<'_, bool>, Option<bool>)> = Vec::new();
            let mut checking = std::collections::VecDeque::new();
            let mut seen = Vec::new();
            for step in steps {
                match step {
                    0 | 1 => sent.push((&who[*step], guard.permits(&who[*step]), None)),
                    _ => {
                        if let Some(oldest) = checking.pop_front() {
                            let failed = *step == 2;
                            if failed {
                                guard.failed(oldest).now_or_never().expect("no wait");
                            } else {
                                guard.abandoned(oldest);
                            }
                        }
                    }
                }
                // Until nobody moves: an attempt that wakes can wake others.
                loop {
                    let mut moved = false;
                    for (who, permits, permitted) in &mut sent {
                        if permitted.is_none() {
                            *permitted = permits.as_mut().now_or_never();
                            moved |= permitted.is_some();
                            if *permitted == Some(true) {
                                checking.push_back(*who);
                            }
                        }
                    }
                    if !moved {
                        break;
                    }
                }
                seen.push(sent.iter().map(|(_, _, permitted)| *permitted).collect());
            }
            let shown = manager.table().shown("alice").is_some();
            assert!(alice_exists || !shown, "{steps:?}");
            let records = manager.table().records.len();
            assert_unknown(&manager, records - usize::from(shown));
            seen
        }

        /// Every order of up to seven requests and answers.
        #[test]
        fn attempts_wait_and_are_refused_alike_whether_the_account_exists() {
            for order in 0..4usize.pow(7) {
                let steps: Vec<usize> = (0..7).map(|i| order / 4usize.pow(i) % 4).collect();
                assert_eq!(
                    seen_by_a_client(true, &steps),
                    seen_by_a_client(false, &steps),
                    "{steps:?}"
                );
            }
        }

        #[tokio::test]
        async fn last_attempt_left_is_shared_by_the_spellings() {
            for alice_exists in [true, false] {
                let manager = locks(5);
                let guard: &dyn LoginAttemptGuard = &manager;
                let [alice, upper] = attempts(alice_exists);
                for _ in 0..4 {
                    assert!(guard.permits(&upper).await);
                    guard.failed(&upper).await;
                }

                assert!(guard.permits(&upper).await);
                let second = guard.permits(&alice);
                tokio::pin!(second);
                assert!(second.as_mut().now_or_never().is_none(), "{alice_exists}");
                guard.failed(&upper).await;
                assert_eq!(second.now_or_never(), Some(false), "{alice_exists}");
            }
        }

        /// Failures sent under another spelling lock the account, after as
        /// many of them as under its own name. They are shown from the first
        /// attempt on the account.
        #[tokio::test]
        async fn failures_of_another_spelling_count_for_the_account() {
            for unknown_first in [true, false] {
                let manager = locks(3);
                let guard: &dyn LoginAttemptGuard = &manager;
                let [alice, upper] = attempts(true);

                if unknown_first {
                    guard.failed(&upper).await;
                    assert_eq!(manager.get_failed_attempts("alice").await, 0, "not shown");
                    assert_eq!(manager.record_count().await, 0);
                    assert_unknown(&manager, 1);
                    assert!(guard.permits(&alice).await);
                    guard.abandoned(&alice);
                    assert_eq!(manager.get_failed_attempts("alice").await, 1);
                } else {
                    guard.failed(&alice).await;
                }
                assert_eq!(manager.record_count().await, 1);
                assert_unknown(&manager, 0);

                guard.failed(&upper).await;
                assert_eq!(manager.get_failed_attempts("alice").await, 2);
                assert!(!manager.is_locked("alice").await);
                guard.failed(&upper).await;
                assert!(manager.is_locked("alice").await);
                assert!(!guard.permits(&alice).await);
                assert_unknown(&manager, 0);
            }
        }

        /// The account is refused from then on, so the methods say so without
        /// waiting for an attempt on it.
        #[tokio::test]
        async fn lock_made_by_another_spelling_is_shown() {
            let manager = locks(2);
            let guard: &dyn LoginAttemptGuard = &manager;
            let [_, upper] = attempts(true);

            guard.failed(&upper).await;
            assert!(!manager.is_locked("alice").await);
            guard.failed(&upper).await;

            assert!(manager.is_locked("alice").await);
            assert!(manager.get_lock_status("alice").await.is_locked());
            assert!(!check_login(&manager, "alice").await.is_allowed());
            let stats = manager.get_account_stats("alice").await;
            assert!(stats.is_locked);
            assert_eq!(stats.total_lockouts, 1);
            assert!(stats.remaining_lock_duration.is_some());

            // The name that was tried has no account, and is not shown.
            assert!(!manager.is_locked("ALICE").await);
            assert!(!manager.get_account_stats("ALICE").await.is_locked);
            assert_eq!(manager.record_count().await, 0);
            assert_unknown(&manager, 1);
        }

        /// No single name made the lock, and the manager cannot tell which of
        /// them, if any, is the one of an account.
        #[tokio::test]
        async fn lock_made_under_two_spellings_is_shown_for_both() {
            let manager = locks(2);
            for name in ["BOB", "Bob"] {
                manager.failed(&attempt(name).unknown_user()).await;
            }
            for name in ["BOB", "Bob", "bob"] {
                assert!(manager.is_locked(name).await, "{name}");
            }
            assert_unknown(&manager, 1);
        }

        /// The other way round: the lock of the account refuses the other
        /// spellings.
        #[tokio::test]
        async fn lock_of_the_account_holds_for_every_spelling() {
            let manager = locks(3);
            let guard: &dyn LoginAttemptGuard = &manager;
            let [_, upper] = attempts(true);

            manager.lock_permanently("alice", "suspended").await;
            assert!(!guard.permits(&upper).await);
            manager.unlock("alice").await;
            assert!(guard.permits(&upper).await);
            assert_unknown(&manager, 0);
        }

        /// A name can be tried before somebody takes it.
        #[tokio::test]
        async fn unlock_clears_what_was_sent_before_the_account_existed() {
            let manager = locks(1);
            let guard: &dyn LoginAttemptGuard = &manager;
            let [alice, _] = attempts(true);
            let nobody = attempt("alice").unknown_user();

            guard.failed(&nobody).await;
            assert!(!manager.is_locked("alice").await, "not shown");
            assert!(check_login(&manager, "alice").await.is_allowed());
            assert_eq!(manager.get_account_stats("alice").await.total_lockouts, 0);

            manager.unlock("alice").await;
            assert!(guard.permits(&alice).await);
            assert_unknown(&manager, 0);
        }

        #[tokio::test]
        async fn ban_makes_the_record_of_an_unknown_name_its_own() {
            let manager = locks(3);
            let guard: &dyn LoginAttemptGuard = &manager;
            guard.failed(&attempt("alice").unknown_user()).await;

            manager.lock_permanently("alice", "suspended").await;

            assert!(manager.is_locked("alice").await);
            assert_pinned(&manager, 1).await;
            assert_unknown(&manager, 0);
        }

        /// Made-up names push out neither the record of an account nor one
        /// that an attempt on the account made its own.
        #[tokio::test]
        async fn unknown_names_only_push_out_each_other() {
            let manager = AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(2)
                    .lockout_duration(Duration::from_secs(3600))
                    .max_records(3),
            );
            let guard: &dyn LoginAttemptGuard = &manager;
            let [alice, upper] = attempts(true);
            manager.record_failure("bob").await;
            guard.failed(&upper).await;
            guard.failed(&upper).await;
            assert!(!guard.permits(&alice).await);

            for i in 0..20 {
                let made_up = attempt(&format!("ghost-{i}")).unknown_user();
                guard.failed(&made_up).await;
                assert!(manager.table().unknown <= 3);
            }

            assert_eq!(manager.record_count().await, 2);
            assert_eq!(manager.get_failed_attempts("bob").await, 1);
            assert!(manager.is_locked("alice").await);
        }

        /// The accounts keep their bound when one of them takes a record
        /// over, and that record is not the one that goes.
        #[tokio::test]
        async fn record_taken_over_finds_room_among_the_accounts() {
            let manager = AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(2)
                    .lockout_duration(Duration::from_secs(3600))
                    .max_records(2),
            );
            let guard: &dyn LoginAttemptGuard = &manager;
            let [alice, upper] = attempts(true);
            guard.failed(&upper).await;
            guard.failed(&upper).await;
            for name in ["bob", "carol"] {
                tick().await;
                manager.record_failure(name).await;
            }

            assert!(!guard.permits(&alice).await);

            assert_eq!(manager.record_count().await, 2);
            assert!(manager.is_locked("alice").await);
            assert_eq!(manager.get_failed_attempts("bob").await, 0);
            assert_eq!(manager.get_failed_attempts("carol").await, 1);
        }
    }

    #[tokio::test]
    async fn guard_counts_an_attempt_without_a_known_address() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        let alice = LoginAttempt::new("alice", None);

        guard.failed(&alice).await;

        assert!(!guard.permits(&alice).await);
        assert!(manager
            .get_account_stats("alice")
            .await
            .associated_ips
            .is_empty());
    }

    #[tokio::test]
    async fn failure_tells_whether_it_locked_the_account() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );

        let Failure {
            status, locked_now, ..
        } = manager.settle_failure(
            "user",
            manager.origin("user", None),
            None,
            false,
            Holder::Pending,
        );
        assert_eq!((status, locked_now), (LockStatus::Unlocked, false));

        let Failure {
            status, locked_now, ..
        } = manager.settle_failure(
            "user",
            manager.origin("user", None),
            None,
            false,
            Holder::Pending,
        );
        assert!(status.is_locked());
        assert!(locked_now);

        // Already locked: the failure changes nothing and locks nothing.
        let Failure {
            status, locked_now, ..
        } = manager.settle_failure(
            "user",
            manager.origin("user", None),
            None,
            false,
            Holder::Pending,
        );
        assert!(status.is_locked());
        assert!(!locked_now);
    }

    #[tokio::test]
    async fn failure_that_locks_for_good_tells_so() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .permanent_lock_threshold(Some(1)),
        );

        let Failure {
            status, locked_now, ..
        } = manager.settle_failure(
            "user",
            manager.origin("user", None),
            None,
            false,
            Holder::Pending,
        );

        assert!(matches!(status, LockStatus::PermanentlyLocked { .. }));
        assert!(locked_now);
    }

    #[test]
    fn test_lock_status() {
        let unlocked = LockStatus::Unlocked;
        assert!(!unlocked.is_locked());

        let temp_locked = LockStatus::TemporarilyLocked {
            until: Instant::now() + Duration::from_secs(60),
            reason: "test".to_string(),
        };
        assert!(temp_locked.is_locked());

        let perm_locked = LockStatus::PermanentlyLocked {
            reason: "test".to_string(),
        };
        assert!(perm_locked.is_locked());
    }

    #[test]
    fn test_config_builder() {
        let config = LockConfig::new()
            .max_attempts(10)
            .lockout_duration(Duration::from_secs(300))
            .progressive_lockout(false);

        assert_eq!(config.max_attempts, 10);
        assert_eq!(config.lockout_duration, Duration::from_secs(300));
        assert!(!config.progressive_lockout);
    }

    #[cfg(feature = "audit")]
    mod audit_events {
        use super::*;
        use crate::http::security::audit::testing::Captured;

        fn locks_after(max_attempts: u32) -> AccountLockManager {
            AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(max_attempts)
                    .lockout_duration(Duration::from_secs(3600)),
            )
        }

        #[tokio::test]
        async fn failure_that_locks_an_account_is_logged_once() {
            let captured = Captured::start();
            let manager = locks_after(2);
            let attempt = attempt("alice");

            manager.failed(&attempt).await;
            assert!(captured.of_type("ACCOUNT_LOCKED").is_empty());

            manager.failed(&attempt).await;
            // The account is locked already: nothing new to report.
            manager.failed(&attempt).await;

            let events = captured.of_type("ACCOUNT_LOCKED");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].field("user"), "\"alice\"");
            assert_eq!(events[0].field("client_ip"), "192.0.2.7");
            assert_eq!(events[0].field("permanent"), "false");
        }

        /// The name comes from the request: a line break in it must not
        /// start a log line of its own, and its length must not be the
        /// length of the log line.
        #[tokio::test]
        async fn logged_name_is_escaped_and_bounded() {
            let captured = Captured::start();
            let manager = locks_after(1);

            manager
                .failed(&LoginAttempt::new("eve\nevent_type=LOGIN", None))
                .await;
            manager
                .failed(&attempt(&"x".repeat(MAX_IDENTIFIER_LEN + 100)))
                .await;

            let events = captured.of_type("ACCOUNT_LOCKED");
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].field("user"), "\"eve\\nevent_type=LOGIN\"");
            assert_eq!(events[0].field("client_ip"), "-");
            // The name within its bound, and the quotes of `Debug`.
            assert_eq!(events[1].field("user").len(), MAX_IDENTIFIER_LEN + 2);
        }

        #[tokio::test]
        async fn lock_made_by_the_threshold_is_logged_as_permanent() {
            let captured = Captured::start();
            let manager = AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(1)
                    .permanent_lock_threshold(Some(1)),
            );

            manager.failed(&attempt("alice")).await;

            let events = captured.of_type("ACCOUNT_LOCKED");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].field("permanent"), "true");
        }

        /// A handler that records failures itself gets the same event.
        #[tokio::test]
        async fn lock_recorded_by_a_handler_is_logged_once() {
            let captured = Captured::start();
            let manager = locks_after(1);

            for _ in 0..2 {
                let status = manager
                    .record_failure_with_ip("alice", Some("192.0.2.7"))
                    .await;
                assert!(status.is_locked());
            }

            let (event, _) = captured.only("ACCOUNT_LOCKED", "", &[]);
            assert_eq!(event.field("user"), "\"alice\"");
            assert_eq!(event.field("client_ip"), "192.0.2.7");
        }

        /// The name may be a password typed in the wrong field. The event is
        /// there all the same: a handler that takes time must take it for
        /// every name.
        #[tokio::test]
        async fn lock_of_an_unknown_name_is_logged_without_the_name() {
            let captured = Captured::start();
            let manager = locks_after(1);

            manager.failed(&attempt("ghost").unknown_user()).await;

            let (event, _) = captured.only("ACCOUNT_LOCKED", "", &["ghost"]);
            assert_eq!(event.field("user"), "");
            assert_eq!(event.field("unknown_user"), "true");
        }

        /// The lock of an account names it, whatever the spelling that
        /// caused it, and there is one event either way.
        #[tokio::test]
        async fn lock_made_by_another_spelling_names_the_account_it_locked() {
            let captured = Captured::start();
            let manager = locks_after(2);

            manager.failed(&attempt("alice")).await;
            manager.failed(&attempt("ALICE").unknown_user()).await;

            let (event, _) = captured.only("ACCOUNT_LOCKED", "", &["ALICE"]);
            assert_eq!(event.field("user"), "\"alice\"");
            assert_eq!(event.field("unknown_user"), "");
        }

        #[tokio::test]
        async fn attempts_begun_by_a_handler_are_logged_once_each() {
            let captured = Captured::start();
            let manager = locks_after(2);
            let begin = || manager.begin_attempt("alice", Some("192.0.2.7"));

            assert!(begin().await.unwrap().succeed());
            let (event, _) = captured.only("AUTHENTICATION_SUCCESS", "", &[]);
            assert_eq!(event.field("user"), "\"alice\"");
            captured.clear();

            assert!(!begin().await.unwrap().fail().is_locked());
            // The manager does not know whether the name is an account.
            captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &["alice"]);
            captured.clear();

            assert!(begin().await.unwrap().fail().is_locked());
            assert_eq!(
                captured.types(),
                ["AUTHENTICATION_FAILURE", "ACCOUNT_LOCKED"]
            );
            captured.clear();

            assert!(begin().await.is_err());
            captured.only("AUTHENTICATION_FAILURE", "account_locked", &[]);
        }

        /// The name may be a password typed in the wrong field.
        #[tokio::test]
        async fn unknown_name_begun_by_a_handler_is_never_logged() {
            let captured = Captured::start();
            let manager = locks_after(2);
            let begin = || manager.begin_attempt("ghost", Some("192.0.2.7"));

            assert!(!begin().await.unwrap().fail_unknown_user().is_locked());
            let (event, _) = captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &["ghost"]);
            assert_eq!(event.field("unknown_user"), "true");
            captured.clear();

            let last = begin().await.unwrap();
            let late = begin();
            assert!(last.fail_unknown_user().is_locked());
            assert_eq!(
                captured.types(),
                ["AUTHENTICATION_FAILURE", "ACCOUNT_LOCKED"]
            );
            captured.assert_without(&["ghost"]);
            captured.clear();

            assert!(late.await.is_err());
            captured.only("AUTHENTICATION_FAILURE", "account_locked", &["ghost"]);
        }

        /// The record of an account names it, whatever was typed.
        #[tokio::test]
        async fn unknown_name_that_locks_an_account_names_the_account() {
            let captured = Captured::start();
            let manager = locks_after(2);
            let begin = |name| manager.begin_attempt(name, None);

            begin("alice").await.unwrap().fail();
            captured.clear();
            assert!(begin("ALICE")
                .await
                .unwrap()
                .fail_unknown_user()
                .is_locked());

            captured.assert_without(&["ALICE"]);
            let events = captured.of_type("ACCOUNT_LOCKED");
            assert_eq!(events[0].field("user"), "\"alice\"");
            captured.clear();

            assert!(begin("alice").await.is_err());
            let (event, _) = captured.only("AUTHENTICATION_FAILURE", "account_locked", &[]);
            assert_eq!(event.field("user"), "\"alice\"");
        }

        /// The address a handler gives may be a header it copied.
        #[tokio::test]
        async fn text_that_is_not_an_address_is_not_logged_as_one() {
            let captured = Captured::start();

            locks_after(1)
                .record_failure_with_ip("alice", Some("192.0.2.7\nforged"))
                .await;

            let (event, _) = captured.only("ACCOUNT_LOCKED", "", &["forged"]);
            assert_eq!(event.field("client_ip"), "-");
        }

        #[tokio::test]
        async fn records_in_use_that_are_dropped_are_logged() {
            let captured = Captured::start();
            let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

            manager.record_failure("first").await;
            tick().await;
            manager.record_failure("second").await;
            assert!(captured.of_type("ACCOUNT_LOCK_RECORDS_DROPPED").is_empty());

            manager.record_failure("third").await;

            let events = captured.of_type("ACCOUNT_LOCK_RECORDS_DROPPED");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].field("dropped"), "1");
            assert_eq!(events[0].field("max_records"), "2");
        }

        #[tokio::test]
        async fn idle_records_that_are_dropped_are_not_logged() {
            let captured = Captured::start();
            let manager = AccountLockManager::new(
                LockConfig::new()
                    .max_attempts(3)
                    .attempt_window(Duration::from_millis(10))
                    .max_records(2),
            );

            manager.record_failure("first").await;
            manager.record_failure("second").await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            manager.record_failure("third").await;

            assert_eq!(manager.record_count().await, 2);
            assert!(captured.of_type("ACCOUNT_LOCK_RECORDS_DROPPED").is_empty());
        }
    }
}
