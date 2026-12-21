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
//! if lock_manager.is_locked("user@example.com").await {
//!     return Err(AuthError::AccountLocked);
//! }
//!
//! // On failed login
//! lock_manager.record_failure("user@example.com").await;
//!
//! // On successful login. Failures recorded while this password was being
//! // checked may have locked the account: the login then does not stand.
//! if !lock_manager.record_success_unless_locked("user@example.com").await {
//!     return Err(AuthError::AccountLocked);
//! }
//! ```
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
//! At most [`LockConfig::max_records`] identifiers are followed at once, and
//! an identifier longer than 256 bytes shares the record of its first 256
//! bytes. A full table makes room by dropping its least recently updated
//! records, idle ones first: every failure is counted, and what a flood of
//! other identifiers can buy is a fresh record for one account, at the price
//! of failed logins on most of the table.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::BoxFuture;
use tokio::sync::RwLock;

use crate::http::security::login_attempt::{LoginAttempt, LoginAttemptGuard};

/// Maximum number of distinct IP addresses kept per account record.
const MAX_IPS_PER_RECORD: usize = 10;

/// Longest identifier, in bytes, that gets a record of its own.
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

/// The key of an identifier's record.
///
/// Identifiers come from requests, and a header can carry tens of
/// kilobytes: `max_records` of those would bound nothing. Longer ones share
/// the record of their first bytes, which gives none of them more attempts
/// than a record of its own would.
fn record_key(identifier: &str) -> &str {
    bounded(identifier, MAX_IDENTIFIER_LEN)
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
    /// Whether to reset attempts after successful login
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
    pub permanent_lock_threshold: Option<u32>,
    /// Maximum number of account records kept in memory.
    ///
    /// When reached, up to a tenth of the records is removed to make room
    /// for a new identifier, least recently updated first. Idle records go
    /// first: not locked, no failure inside `attempt_window`, and no lockout
    /// history (`lock_count > 0`) unless they have not been updated for two
    /// attempt windows. When no record is idle, the ones that still count
    /// failures or hold a temporary lock are removed the same way, and
    /// their accounts start again from a clean record.
    ///
    /// Forcing that on one account takes a failed login on about nine
    /// tenths of the table after the last failure of that account. Size
    /// this above the number of identifiers expected to fail within one
    /// window (above the number of accounts, when only known users are
    /// counted) and put a rate limiter in front of the login endpoint.
    ///
    /// Permanent locks are never removed. If they fill the table, a failure
    /// for a new identifier is not tracked, and
    /// [`AccountLockManager::record_failure`] returns a temporary lock for
    /// that attempt only. [`AccountLockManager::lock_permanently`] always
    /// stores its record, even above this bound.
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

    /// Set whether to reset attempts on successful login.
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

/// Failed attempt record.
#[derive(Debug, Clone)]
struct AttemptRecord {
    /// Timestamps of failed attempts
    attempts: Vec<Instant>,
    /// Number of times account has been locked
    lock_count: u32,
    /// Current lock status
    lock_status: LockStatus,
    /// Most recent IP addresses associated with failures
    ip_addresses: Vec<String>,
    /// Last time this record was updated
    last_seen: Instant,
}

impl AttemptRecord {
    fn new(now: Instant) -> Self {
        Self {
            attempts: Vec::new(),
            lock_count: 0,
            lock_status: LockStatus::Unlocked,
            ip_addresses: Vec::new(),
            last_seen: now,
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

/// Account lock manager for tracking failed attempts and locking accounts.
#[derive(Clone)]
pub struct AccountLockManager {
    records: Arc<RwLock<HashMap<String, AttemptRecord>>>,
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
            records: Arc::new(RwLock::new(HashMap::new())),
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

    /// Number of account records currently tracked.
    pub async fn record_count(&self) -> usize {
        self.records.read().await.len()
    }

    /// Check if an account is locked.
    pub async fn is_locked(&self, identifier: &str) -> bool {
        let records = self.records.read().await;
        if let Some(record) = records.get(record_key(identifier)) {
            record.lock_status.is_locked()
        } else {
            false
        }
    }

    /// Get the lock status for an account.
    ///
    /// An expired temporary lock is reported as [`LockStatus::Unlocked`].
    pub async fn get_lock_status(&self, identifier: &str) -> LockStatus {
        let records = self.records.read().await;
        if let Some(record) = records.get(record_key(identifier)) {
            record.lock_status.clone().normalized(Instant::now())
        } else {
            LockStatus::Unlocked
        }
    }

    /// Get the number of recent failed attempts.
    pub async fn get_failed_attempts(&self, identifier: &str) -> u32 {
        let records = self.records.read().await;
        if let Some(record) = records.get(record_key(identifier)) {
            let cutoff = Instant::now() - self.config.attempt_window;
            record.attempts.iter().filter(|&&t| t > cutoff).count() as u32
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
    /// [`LockConfig::max_records`]). The exception is a table full of
    /// permanent locks: the failure is then not tracked and a temporary
    /// lock is returned for this response only. Nothing is stored, so later
    /// checks see the identifier as unlocked.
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
        let key = record_key(identifier);
        let now = Instant::now();
        let mut records = self.records.write().await;

        if !records.contains_key(key)
            && records.len() >= self.config.max_records
            && self.make_room(&mut records, now) == 0
        {
            // Only permanent locks are left, and a flood of usernames must
            // not lift one of those.
            let untracked = LockStatus::TemporarilyLocked {
                until: now + self.config.lockout_duration,
                reason: "Account record table full; failure not tracked".to_string(),
            };
            return (untracked, false);
        }

        let record = records
            .entry(key.to_string())
            .or_insert_with(|| AttemptRecord::new(now));
        record.last_seen = now;

        record.lock_status = record.lock_status.clone().normalized(now);
        if record.lock_status.is_locked() {
            return (record.lock_status.clone(), false);
        }

        record
            .attempts
            .retain(|&t| now.duration_since(t) < self.config.attempt_window);
        record.attempts.push(now);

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
                until: now + duration,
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

    /// Record a successful login.
    ///
    /// This resets the failed attempt counter if `reset_on_success` is enabled.
    ///
    /// It also lifts a temporary lock, whoever set it: after a password
    /// check, use
    /// [`record_success_unless_locked`](Self::record_success_unless_locked),
    /// or the failures of attempts made alongside this one are forgotten.
    pub async fn record_success(&self, identifier: &str) {
        if !self.config.reset_on_success {
            return;
        }

        let mut records = self.records.write().await;
        if let Some(record) = records.get_mut(record_key(identifier)) {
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
    /// The failed attempt counter is reset only if `reset_on_success` is
    /// enabled; the answer does not depend on it.
    pub async fn record_success_unless_locked(&self, identifier: &str) -> bool {
        let key = record_key(identifier);
        // Most logins are of accounts that never failed: those need no
        // write lock.
        if !self.records.read().await.contains_key(key) {
            return true;
        }

        let mut records = self.records.write().await;
        let Some(record) = records.get_mut(key) else {
            return true;
        };
        if record.lock_status.is_locked() {
            return false;
        }
        if self.config.reset_on_success {
            record.attempts.clear();
        }
        true
    }

    /// Manually unlock an account.
    pub async fn unlock(&self, identifier: &str) {
        let mut records = self.records.write().await;
        if let Some(record) = records.get_mut(record_key(identifier)) {
            record.attempts.clear();
            record.lock_status = LockStatus::Unlocked;
            record.last_seen = Instant::now();
        }
    }

    /// Manually lock an account permanently.
    ///
    /// The record is stored even when [`LockConfig::max_records`] is reached
    /// and no record is idle: it then goes above the bound, where a failed
    /// login would take the place of a record still in use.
    pub async fn lock_permanently(&self, identifier: &str, reason: &str) {
        let key = record_key(identifier);
        let now = Instant::now();
        let mut records = self.records.write().await;
        if !records.contains_key(key) && records.len() >= self.config.max_records {
            self.evict_idle(&mut records, now);
        }
        let record = records
            .entry(key.to_string())
            .or_insert_with(|| AttemptRecord::new(now));
        record.last_seen = now;
        record.lock_status = LockStatus::PermanentlyLocked {
            reason: reason.to_string(),
        };
    }

    /// Get statistics for an account.
    pub async fn get_account_stats(&self, identifier: &str) -> AccountStats {
        let records = self.records.read().await;
        if let Some(record) = records.get(record_key(identifier)) {
            let cutoff = Instant::now() - self.config.attempt_window;
            let recent_attempts = record.attempts.iter().filter(|&&t| t > cutoff).count() as u32;

            AccountStats {
                total_lockouts: record.lock_count,
                recent_failed_attempts: recent_attempts,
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
        let mut records = self.records.write().await;
        let now = Instant::now();
        let cleanup_threshold = self.config.attempt_window.saturating_mul(2);

        records.retain(|_, record| {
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
            .any(|&t| now.duration_since(t) < window)
        {
            return false;
        }
        record.lock_count == 0 || now.duration_since(record.last_seen) >= window.saturating_mul(2)
    }

    /// Removes idle records from a full table (see
    /// [`drop_oldest`](Self::drop_oldest)). Returns how many were removed.
    fn evict_idle(&self, records: &mut HashMap<String, AttemptRecord>, now: Instant) -> usize {
        Self::drop_oldest(records, |record| self.is_evictable(record, now))
    }

    /// Makes room in a full table for an identifier that just failed.
    /// Returns how many records were removed.
    ///
    /// Idle records go first. When there is none, the records that still
    /// count failures or hold a temporary lock go the same way. Leaving the
    /// new identifier out instead would stop the counting for every account
    /// that has no record yet: whoever keeps the table full could then try
    /// passwords on any of them without limit. Dropping records gives one
    /// account a fresh count for failed logins on most of the table.
    /// Permanent locks stay: they are lifted by an administrator only.
    fn make_room(&self, records: &mut HashMap<String, AttemptRecord>, now: Instant) -> usize {
        match self.evict_idle(records, now) {
            0 => Self::drop_oldest(records, |record| {
                !matches!(record.lock_status, LockStatus::PermanentlyLocked { .. })
            }),
            removed => removed,
        }
    }

    /// Removes up to a tenth of the records (at least one), least recently
    /// updated first, among those `candidate` accepts. Returns how many
    /// were removed.
    ///
    /// Evicting a batch keeps the cost per new identifier amortised instead
    /// of scanning the whole map on every insert once full.
    fn drop_oldest(
        records: &mut HashMap<String, AttemptRecord>,
        candidate: impl Fn(&AttemptRecord) -> bool,
    ) -> usize {
        let count = (records.len() / 10).max(1);
        let doomed: Vec<String> = {
            let mut by_age: Vec<(Instant, &String)> = records
                .iter()
                .filter(|(_, record)| candidate(record))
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
            records.remove(key);
        }
        doomed.len()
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
                    user = ?record_key(attempt.username()),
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
        Box::pin(self.record_success_unless_locked(attempt.username()))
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
    async fn table_full_of_permanent_locks_does_not_follow_a_new_identifier() {
        let manager = AccountLockManager::new(LockConfig::new().max_records(2));

        manager.lock_permanently("a", "abuse").await;
        manager.lock_permanently("b", "abuse").await;

        let status = manager.record_failure("newcomer").await;

        assert!(matches!(status, LockStatus::TemporarilyLocked { .. }));
        assert_eq!(manager.record_count().await, 2);
        assert!(manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);
        assert!(!manager.is_locked("newcomer").await);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 0);
    }

    #[tokio::test]
    async fn permanent_lock_outlives_a_full_table_of_records_in_use() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.lock_permanently("banned", "abuse").await;
        tick().await;
        manager.record_failure("other").await;
        tick().await;

        manager.record_failure("newcomer").await;

        assert!(manager.is_locked("banned").await);
        assert_eq!(manager.get_failed_attempts("other").await, 0);
        assert_eq!(manager.get_failed_attempts("newcomer").await, 1);
        assert_eq!(manager.record_count().await, 2);
    }

    #[tokio::test]
    async fn identifiers_beyond_the_bound_share_a_record() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let prefix = "x".repeat(MAX_IDENTIFIER_LEN);
        let one = format!("{prefix}-one");
        let other = format!("{prefix}-other");

        manager.record_failure(&one).await;
        assert_eq!(manager.get_failed_attempts(&other).await, 1);
        assert_eq!(manager.get_remaining_attempts(&other).await, 1);
        assert_eq!(
            manager
                .get_account_stats(&other)
                .await
                .recent_failed_attempts,
            1
        );

        manager.record_success(&other).await;
        assert_eq!(manager.get_failed_attempts(&one).await, 0);

        manager.record_failure(&one).await;
        manager.record_failure(&other).await;
        assert!(manager.is_locked(&one).await);
        assert!(manager.get_lock_status(&other).await.is_locked());
        assert!(!check_login(&manager, &other).await.is_allowed());

        manager.unlock(&other).await;
        assert!(!manager.is_locked(&one).await);

        manager.lock_permanently(&one, "abuse").await;
        assert!(matches!(
            manager.get_lock_status(&other).await,
            LockStatus::PermanentlyLocked { .. }
        ));

        assert_eq!(manager.record_count().await, 1);
        let records = manager.records.read().await;
        assert!(records.keys().all(|key| key.len() == MAX_IDENTIFIER_LEN));
    }

    #[tokio::test]
    async fn identifier_within_the_bound_has_its_own_record() {
        let manager = AccountLockManager::with_defaults();
        let longest = "x".repeat(MAX_IDENTIFIER_LEN);
        let shorter = "x".repeat(MAX_IDENTIFIER_LEN - 1);

        manager.record_failure(&longest).await;

        assert_eq!(manager.get_failed_attempts(&longest).await, 1);
        assert_eq!(manager.get_failed_attempts(&shorter).await, 0);
        assert_eq!(manager.get_failed_attempts(&format!("{longest}y")).await, 1);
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
    async fn lock_permanently_is_stored_when_table_is_full() {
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
    }

    #[tokio::test]
    async fn eviction_keeps_permanently_locked_records() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_records(2)
                .attempt_window(Duration::from_millis(30)),
        );

        manager.lock_permanently("banned", "abuse").await;
        manager.record_failure("other").await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        manager.record_failure("newcomer").await;

        assert!(manager.is_locked("banned").await);
        assert_eq!(manager.get_failed_attempts("other").await, 0);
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

        assert!(manager.record_success_unless_locked("user").await);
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

        assert!(!manager.record_success_unless_locked("user").await);

        assert_eq!(manager.get_lock_status("user").await, locked);
        assert_eq!(manager.get_account_stats("user").await.total_lockouts, 1);
    }

    #[tokio::test]
    async fn success_on_a_permanently_locked_account_does_not_stand() {
        let manager = AccountLockManager::with_defaults();
        manager.lock_permanently("user", "abuse").await;

        assert!(!manager.record_success_unless_locked("user").await);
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

        assert!(manager.record_success_unless_locked("user").await);
        assert_eq!(manager.get_lock_status("user").await, LockStatus::Unlocked);
        assert_eq!(manager.get_account_stats("user").await.total_lockouts, 1);
    }

    #[tokio::test]
    async fn success_without_a_record_stands_and_creates_none() {
        let manager = AccountLockManager::with_defaults();

        assert!(manager.record_success_unless_locked("user").await);
        assert_eq!(manager.record_count().await, 0);
    }

    #[tokio::test]
    async fn success_keeps_the_count_that_is_not_reset_on_success() {
        let manager =
            AccountLockManager::new(LockConfig::new().max_attempts(3).reset_on_success(false));

        manager.record_failure("user").await;
        manager.record_failure("user").await;

        assert!(manager.record_success_unless_locked("user").await);
        assert_eq!(manager.get_failed_attempts("user").await, 2);

        manager.record_failure("user").await;
        assert!(!manager.record_success_unless_locked("user").await);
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
        assert!(manager.record_success_unless_locked("second").await);
        tick().await;
        assert!(manager.record_success_unless_locked("first").await);
        tick().await;

        manager.record_failure("newcomer").await;

        let dropped = manager.get_account_stats("first").await;
        assert!(dropped.associated_ips.is_empty());
        let kept = manager.get_account_stats("second").await;
        assert_eq!(kept.associated_ips, ["192.0.2.2"]);
    }

    #[tokio::test]
    async fn success_goes_to_the_shared_record_of_a_long_identifier() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600)),
        );
        let prefix = "x".repeat(MAX_IDENTIFIER_LEN);

        manager.record_failure(&format!("{prefix}-one")).await;

        assert!(
            !manager
                .record_success_unless_locked(&format!("{prefix}-other"))
                .await
        );
    }

    fn attempt(username: &str) -> LoginAttempt {
        LoginAttempt::new(username, Some("192.0.2.7".parse().unwrap()))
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

    #[tokio::test]
    async fn failure_that_is_not_tracked_locks_nothing() {
        let manager = AccountLockManager::new(LockConfig::new().max_records(1));
        manager.lock_permanently("banned", "abuse").await;

        let (status, locked_now) = manager.register_failure("user", None).await;

        assert!(status.is_locked());
        assert!(!locked_now);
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
}
