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
//! // On login attempt
//! if lock_manager.is_locked(username).await {
//!     return Err(AuthError::AccountLocked);
//! }
//!
//! // On failed login. A failure that finds or sets a lock gets the answer
//! // of the refused login below: another answer would tell which of the
//! // passwords sent together was the right one.
//! if lock_manager.record_failure_with_ip(username, address).await.is_locked() {
//!     return Err(AuthError::AccountLocked);
//! }
//!
//! // On successful login. Failures recorded while this password was being
//! // checked may have locked the account: the login then does not stand.
//! if !lock_manager.record_success_unless_locked(username, address).await {
//!     return Err(AuthError::AccountLocked);
//! }
//! ```
//!
//! `address` is the text of the client address, the same for a failure and
//! for a success: a success clears the failures of its own address only
//! (see [`LockConfig::reset_on_success`]). Read it with
//! [`client_address`](super::client_address), not from a header the client
//! writes.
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

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use tokio::sync::RwLock;

use crate::http::security::login_attempt::{LoginAttempt, LoginAttemptGuard};

/// Maximum number of distinct IP addresses kept per account record.
const MAX_IPS_PER_RECORD: usize = 10;

/// Longest identifier, in bytes, that is the key of its record as it is.
const MAX_IDENTIFIER_LEN: usize = 256;

/// Longest IP address text kept in a record, in bytes. An IPv6 address
/// takes at most 45.
const MAX_IP_LEN: usize = 64;

/// `text` cut to at most `max` bytes, on a character boundary.
fn bounded(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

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

/// Account lock configuration.
#[derive(Debug, Clone)]
pub struct LockConfig {
    /// Maximum failed attempts before locking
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
    /// between the logins of the owner therefore add up to a lock. If they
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

/// One failed attempt.
#[derive(Debug, Clone, Copy)]
struct FailedAttempt {
    at: Instant,
    /// Where it came from, as [`AccountLockManager::address_tag`] gives it:
    /// `None` when no address was given.
    from: Option<u64>,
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
    /// Most recent IP addresses associated with failures
    ip_addresses: Vec<String>,
    /// Last time this record was updated
    last_seen: Instant,
    /// Locked by [`AccountLockManager::lock_permanently`]. The record does
    /// not count toward `max_records` and is never dropped to make room;
    /// [`AccountLockManager::unlock`] clears the flag with the lock.
    pinned: bool,
}

impl AttemptRecord {
    fn new(now: Instant) -> Self {
        Self {
            attempts: Vec::new(),
            lock_count: 0,
            lock_status: LockStatus::Unlocked,
            ip_addresses: Vec::new(),
            last_seen: now,
            pinned: false,
        }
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

/// The records, and how many of them are pinned.
#[derive(Default)]
struct Table {
    records: HashMap<String, AttemptRecord>,
    /// Number of records with `pinned` set, kept so that the bound check
    /// does not scan the table.
    pinned: usize,
}

impl Table {
    /// Number of records that count toward `max_records`.
    fn counted(&self) -> usize {
        self.records.len().saturating_sub(self.pinned)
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
    fn batch(&self, max_records: usize) -> usize {
        let counted = self.counted();
        let excess = (counted + 1).saturating_sub(max_records);
        (counted / 10).max(excess)
    }

    /// Removes up to `count` records, least recently updated first, among
    /// those `candidate` accepts. A pinned record is never one. Returns how
    /// many were removed.
    fn drop_oldest(&mut self, count: usize, candidate: impl Fn(&AttemptRecord) -> bool) -> usize {
        let doomed: Vec<String> = {
            let mut by_age: Vec<(Instant, &String)> = self
                .records
                .iter()
                .filter(|(_, record)| !record.pinned && candidate(record))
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
        doomed.len()
    }
}

/// Account lock manager for tracking failed attempts and locking accounts.
#[derive(Clone)]
pub struct AccountLockManager {
    table: Arc<RwLock<Table>>,
    /// Keys the hash of the identifiers that are too long to be record keys
    /// as they are. Clones share it, as they share the table.
    key_hasher: RandomState,
    config: LockConfig,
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
            table: Arc::new(RwLock::new(Table::default())),
            key_hasher: RandomState::new(),
            config,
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
        self.table.read().await.records.len()
    }

    /// The key of an identifier's record.
    ///
    /// Identifiers come from requests, and a header can carry tens of
    /// kilobytes: `max_records` of those would bound nothing. A longer one
    /// is followed under its first bytes and a hash of the whole, so that
    /// two of them do not share a record. The hash is keyed, so a client
    /// cannot compute two identifiers that collide, and such a key is
    /// longer than any identifier that is its own key.
    fn record_key<'a>(&self, identifier: &'a str) -> Cow<'a, str> {
        if identifier.len() <= MAX_IDENTIFIER_LEN {
            return Cow::Borrowed(identifier);
        }
        Cow::Owned(format!(
            "{}#{:016x}",
            bounded(identifier, MAX_IDENTIFIER_LEN),
            self.key_hasher.hash_one(identifier)
        ))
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

    /// What a failed attempt keeps of the address it came from, to tell
    /// later whether a successful login came from the same one. A hash
    /// keeps the record small whatever text is given, and it is keyed so
    /// that a client cannot find another address with the tag of its own.
    fn address_tag(&self, ip_address: Option<&str>) -> Option<u64> {
        ip_address.map(|ip| self.key_hasher.hash_one(bounded(ip, MAX_IP_LEN)))
    }

    /// Check if an account is locked.
    pub async fn is_locked(&self, identifier: &str) -> bool {
        let key = self.record_key(identifier);
        let table = self.table.read().await;
        if let Some(record) = table.records.get(key.as_ref()) {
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
        let table = self.table.read().await;
        if let Some(record) = table.records.get(key.as_ref()) {
            record.lock_status.clone().normalized(Instant::now())
        } else {
            LockStatus::Unlocked
        }
    }

    /// Get the number of recent failed attempts.
    pub async fn get_failed_attempts(&self, identifier: &str) -> u32 {
        let key = self.record_key(identifier);
        let table = self.table.read().await;
        if let Some(record) = table.records.get(key.as_ref()) {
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
        self.register_failure(identifier, ip_address).await.0
    }

    /// Records a failure. Returns the status that follows, and whether
    /// this failure is the one that locked the account.
    async fn register_failure(
        &self,
        identifier: &str,
        ip_address: Option<&str>,
    ) -> (LockStatus, bool) {
        let key = self.record_key(identifier);
        let now = Instant::now();

        let (outcome, dropped_in_use) = {
            let mut table = self.table.write().await;
            let dropped_in_use = if !table.records.contains_key(key.as_ref())
                && table.counted() >= self.config.max_records
            {
                self.make_room(&mut table, now)
            } else {
                0
            };
            let record = table
                .records
                .entry(key.into_owned())
                .or_insert_with(|| AttemptRecord::new(now));
            (self.count_failure(record, ip_address, now), dropped_in_use)
        };

        self.report_dropped(dropped_in_use);
        outcome
    }

    /// Counts a failure on `record`. Returns the status that follows, and
    /// whether this failure is the one that locked the account.
    fn count_failure(
        &self,
        record: &mut AttemptRecord,
        ip_address: Option<&str>,
        now: Instant,
    ) -> (LockStatus, bool) {
        record.last_seen = now;

        record.lock_status = record.lock_status.clone().normalized(now);
        if record.lock_status.is_locked() {
            return (record.lock_status.clone(), false);
        }

        record
            .attempts
            .retain(|attempt| now.duration_since(attempt.at) < self.config.attempt_window);
        record.attempts.push(FailedAttempt {
            at: now,
            from: self.address_tag(ip_address),
        });

        if let Some(ip) = ip_address {
            record.remember_ip(ip);
        }

        if record.attempts.len() as u32 >= self.config.max_attempts {
            record.lock_count += 1;

            if let Some(threshold) = self.config.permanent_lock_threshold {
                if record.lock_count >= threshold {
                    record.lock_status = LockStatus::PermanentlyLocked {
                        reason: format!(
                            "Too many failed attempts ({} lockouts)",
                            record.lock_count
                        ),
                    };
                    record.attempts.clear();
                    return (record.lock_status.clone(), true);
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
        let status = record.lock_status.clone();
        let locked_now = status.is_locked();
        (status, locked_now)
    }

    /// Tells the audit log that records in use were dropped: counts and
    /// locks were forgotten, which `max_records` is sized to avoid.
    fn report_dropped(&self, dropped_in_use: usize) {
        #[cfg(feature = "audit")]
        if dropped_in_use > 0 {
            tracing::warn!(
                target: "actix_security::audit",
                event_type = "ACCOUNT_LOCK_RECORDS_DROPPED",
                dropped = dropped_in_use,
                max_records = self.config.max_records,
                "Lock records in use were dropped to make room in a full table"
            );
        }
        #[cfg(not(feature = "audit"))]
        let _ = dropped_in_use;
    }

    /// Record a successful login.
    ///
    /// This resets the failed attempt counter if `reset_on_success` is
    /// enabled: every failure, whichever address it came from.
    ///
    /// It also lifts a temporary lock, whoever set it: after a password
    /// check, use
    /// [`record_success_unless_locked`](Self::record_success_unless_locked),
    /// or the failures of attempts made alongside this one are forgotten.
    pub async fn record_success(&self, identifier: &str) {
        if !self.config.reset_on_success {
            return;
        }

        let key = self.record_key(identifier);
        let mut table = self.table.write().await;
        if let Some(record) = table.records.get_mut(key.as_ref()) {
            // A permanent lock survives a correct password; lock_count is
            // kept so the lockout history stays visible in the stats.
            if !matches!(record.lock_status, LockStatus::PermanentlyLocked { .. }) {
                record.attempts.clear();
                record.lock_status = LockStatus::Unlocked;
                record.last_seen = Instant::now();
            }
        }
    }

    /// Records a successful login unless the account is locked, and tells
    /// whether the login stands.
    ///
    /// A password check takes time, and several can run at once for one
    /// account: when this one ends, the failures of the others may have
    /// locked the account. [`is_locked`](Self::is_locked) before the check
    /// does not see that, and [`record_success`](Self::record_success) after
    /// it would lift the lock. Here the test and the reset are one step: on
    /// `false` nothing changed, and the login has to be refused however
    /// right its password was.
    ///
    /// With `reset_on_success`, the failures recorded from `ip_address` are
    /// cleared, and those of other addresses stay: the owner of an account
    /// who logs in does not answer for whoever else is trying its password
    /// (see [`LockConfig::reset_on_success`]). Pass the text that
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
        // Most logins are of accounts that never failed: those need no
        // write lock.
        if !self.table.read().await.records.contains_key(key.as_ref()) {
            return true;
        }

        let mut table = self.table.write().await;
        let Some(record) = table.records.get_mut(key.as_ref()) else {
            return true;
        };
        if record.lock_status.is_locked() {
            return false;
        }
        if self.config.reset_on_success {
            let from = self.address_tag(ip_address);
            record.attempts.retain(|attempt| attempt.from != from);
        }
        true
    }

    /// Manually unlock an account.
    ///
    /// Lifts a temporary or a permanent lock, whoever set it. The record
    /// stays, with its lockout history, and counts toward
    /// [`LockConfig::max_records`] like any other from then on.
    pub async fn unlock(&self, identifier: &str) {
        let key = self.record_key(identifier);
        let mut table = self.table.write().await;
        let table = &mut *table;
        if let Some(record) = table.records.get_mut(key.as_ref()) {
            record.attempts.clear();
            record.lock_status = LockStatus::Unlocked;
            record.last_seen = Instant::now();
            if record.pinned {
                record.pinned = false;
                table.pinned = table.pinned.saturating_sub(1);
            }
        }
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
        let mut table = self.table.write().await;
        let table = &mut *table;
        let record = table
            .records
            .entry(key.into_owned())
            .or_insert_with(|| AttemptRecord::new(now));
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
        let table = self.table.read().await;
        if let Some(record) = table.records.get(key.as_ref()) {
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
    pub async fn cleanup(&self) {
        let mut table = self.table.write().await;
        let now = Instant::now();
        let cleanup_threshold = self.config.attempt_window.saturating_mul(2);

        table.records.retain(|_, record| {
            record.lock_status.is_locked()
                || now.duration_since(record.last_seen) < cleanup_threshold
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
        record.lock_count == 0 || now.duration_since(record.last_seen) >= window.saturating_mul(2)
    }

    /// Makes room in a full table for an identifier that just failed.
    /// Returns how many records in use were dropped.
    ///
    /// Idle records go first. When they do not make room, the records that
    /// still count failures or hold a lock go the same way. Leaving the new
    /// identifier out instead would stop the counting for every account
    /// that has no record yet: whoever keeps the table full could then try
    /// passwords on any of them without limit. Pinned records stay: they
    /// are not counted, and nothing a client sends creates one.
    fn make_room(&self, table: &mut Table, now: Instant) -> usize {
        let batch = table.batch(self.config.max_records);
        table.drop_oldest(batch, |record| self.is_evictable(record, now));
        if table.counted() < self.config.max_records {
            return 0;
        }
        let batch = table.batch(self.config.max_records);
        table.drop_oldest(batch, |_| true)
    }
}

impl Default for AccountLockManager {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Locks accounts for the authenticators that take a login attempt guard.
///
/// - An attempt on a locked account is refused. So is a right password
///   whose check ends after the failures of other attempts locked the
///   account.
/// - A wrong password counts against the name of the attempt, and its
///   client address is kept with the record (see
///   [`AccountStats::associated_ips`]).
/// - A right password clears the failures that came from its own address
///   (see [`LockConfig::reset_on_success`]): wrong passwords sent from
///   elsewhere between the logins of the owner still add up to a lock.
/// - A wrong password for a user the store does not have leaves no
///   record: there is no account to protect, and made-up usernames would
///   fill the table.
///
/// With the `audit` feature, a failure that locks an account is logged as an
/// `ACCOUNT_LOCKED` warning.
impl LoginAttemptGuard for AccountLockManager {
    fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        Box::pin(async move { !self.is_locked(attempt.username()).await })
    }

    fn failed<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if attempt.is_unknown_user() {
                return;
            }
            let address = attempt.remote_address().map(|address| address.to_string());
            let (status, locked_now) = self
                .register_failure(attempt.username(), address.as_deref())
                .await;
            #[cfg(feature = "audit")]
            if locked_now {
                // `?` (Debug) escapes line breaks and quotes: the name comes
                // from the request and must not forge log lines.
                tracing::warn!(
                    target: "actix_security::audit",
                    event_type = "ACCOUNT_LOCKED",
                    user = ?bounded(attempt.username(), MAX_IDENTIFIER_LEN),
                    client_ip = %address.as_deref().unwrap_or("-"),
                    permanent = matches!(status, LockStatus::PermanentlyLocked { .. }),
                    "Account locked after repeated failed logins"
                );
            }
            #[cfg(not(feature = "audit"))]
            let _ = (status, locked_now);
        })
    }

    fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let address = attempt.remote_address().map(|address| address.to_string());
            self.record_success_unless_locked(attempt.username(), address.as_deref())
                .await
        })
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
        let table = manager.table.read().await;
        let pinned = table
            .records
            .values()
            .filter(|record| record.pinned)
            .count();
        assert_eq!(pinned, expected);
        assert_eq!(table.pinned, expected);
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
            let mut table = manager.table.write().await;
            // The idle record makes room: none in use goes.
            assert_eq!(manager.make_room(&mut table, Instant::now()), 0);
            assert_eq!(table.records.len(), 19);
        }

        manager.record_failure("user-20").await;
        {
            let mut table = manager.table.write().await;
            assert_eq!(manager.make_room(&mut table, Instant::now()), 2);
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
    async fn key_of_a_long_identifier_is_bounded() {
        let manager = AccountLockManager::with_defaults();
        // `€` takes three bytes, and 256 is not a multiple of three.
        let huge = "€".repeat(20_000);

        manager.record_failure(&huge).await;

        let table = manager.table.read().await;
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
        let table = manager.table.read().await;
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

    #[tokio::test]
    async fn guard_keeps_no_record_of_a_user_the_store_does_not_have() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let guard: &dyn LoginAttemptGuard = &manager;
        let ghost = attempt("ghost").unknown_user();

        for _ in 0..3 {
            assert!(guard.permits(&ghost).await);
            guard.failed(&ghost).await;
        }

        assert_eq!(manager.record_count().await, 0);
        assert!(!manager.is_locked("ghost").await);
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

        let (status, locked_now) = manager.register_failure("user", None).await;
        assert_eq!((status, locked_now), (LockStatus::Unlocked, false));

        let (status, locked_now) = manager.register_failure("user", None).await;
        assert!(status.is_locked());
        assert!(locked_now);

        // Already locked: the failure changes nothing and locks nothing.
        let (status, locked_now) = manager.register_failure("user", None).await;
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

        let (status, locked_now) = manager.register_failure("user", None).await;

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
        use std::cell::RefCell;
        use std::sync::Once;
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        type Fields = Vec<(String, String)>;

        thread_local! {
            /// The audit events logged on this thread since its test called
            /// [`Captured::start`].
            static EVENTS: RefCell<Option<Vec<Fields>>> = const { RefCell::new(None) };
        }

        /// The audit events of the test that runs on this thread.
        struct Captured;

        impl Captured {
            /// Starts keeping the audit events logged on this thread.
            ///
            /// The subscriber is one for the test binary, not one per test.
            /// tracing decides once per callsite, for the whole process,
            /// whether anyone listens, and while a single subscriber exists
            /// it asks the default one of the thread that gets there first.
            /// A subscriber set for one test thread (`set_default`) then
            /// misses every event of a callsite that a test without
            /// subscriber reached before it.
            fn start() -> Self {
                static INSTALL: Once = Once::new();
                INSTALL.call_once(|| {
                    tracing::subscriber::set_global_default(Recorder)
                        .expect("one audit capture per test binary: share this one");
                });
                // Asked again by each capture: a callsite that another
                // thread was registering while the subscriber was being
                // installed may have kept the answer of before.
                tracing::callsite::rebuild_interest_cache();
                EVENTS.with(|events| *events.borrow_mut() = Some(Vec::new()));
                Captured
            }

            /// The events logged so far, in order.
            fn all(&self) -> Vec<Fields> {
                EVENTS.with(|events| events.borrow().clone().unwrap_or_default())
            }

            /// The events of one type, in the order they were logged.
            fn of_type(&self, event_type: &str) -> Vec<Fields> {
                self.all()
                    .into_iter()
                    .filter(|fields| field(fields, "event_type") == event_type)
                    .collect()
            }
        }

        impl Drop for Captured {
            fn drop(&mut self) {
                EVENTS.with(|events| *events.borrow_mut() = None);
            }
        }

        fn field<'a>(fields: &'a Fields, name: &str) -> &'a str {
            fields
                .iter()
                .find(|(field, _)| field == name)
                .map_or("", |(_, value)| value.as_str())
        }

        struct Collect(Fields);

        impl Visit for Collect {
            fn record_str(&mut self, field: &Field, value: &str) {
                self.0.push((field.name().to_string(), value.to_string()));
            }

            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0
                    .push((field.name().to_string(), format!("{value:?}")));
            }
        }

        /// Files each audit event under the thread that logged it.
        struct Recorder;

        impl Subscriber for Recorder {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                metadata.target() == "actix_security::audit"
            }

            fn new_span(&self, _span: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }

            fn record(&self, _span: &Id, _values: &Record<'_>) {}

            fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

            fn event(&self, event: &Event<'_>) {
                EVENTS.with(|events| {
                    if let Some(events) = events.borrow_mut().as_mut() {
                        let mut fields = Collect(Vec::new());
                        event.record(&mut fields);
                        events.push(fields.0);
                    }
                });
            }

            fn enter(&self, _span: &Id) {}

            fn exit(&self, _span: &Id) {}
        }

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
            assert_eq!(field(&events[0], "user"), "\"alice\"");
            assert_eq!(field(&events[0], "client_ip"), "192.0.2.7");
            assert_eq!(field(&events[0], "permanent"), "false");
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
            assert_eq!(field(&events[0], "user"), "\"eve\\nevent_type=LOGIN\"");
            assert_eq!(field(&events[0], "client_ip"), "-");
            // The name within its bound, and the quotes of `Debug`.
            assert_eq!(field(&events[1], "user").len(), MAX_IDENTIFIER_LEN + 2);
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
            assert_eq!(field(&events[0], "permanent"), "true");
        }

        /// Only the guard logs a lock: a handler that records failures
        /// itself has the status in hand and logs what it wants.
        #[tokio::test]
        async fn lock_recorded_by_a_handler_is_not_logged() {
            let captured = Captured::start();
            let manager = locks_after(1);

            assert!(manager.record_failure("alice").await.is_locked());

            assert!(captured.of_type("ACCOUNT_LOCKED").is_empty());
        }

        #[tokio::test]
        async fn failure_for_an_unknown_user_logs_nothing() {
            let captured = Captured::start();
            let manager = locks_after(1);

            manager.failed(&attempt("ghost").unknown_user()).await;

            assert!(captured.all().is_empty());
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
            assert_eq!(field(&events[0], "dropped"), "1");
            assert_eq!(field(&events[0], "max_records"), "2");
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
