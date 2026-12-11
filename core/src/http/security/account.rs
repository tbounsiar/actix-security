//! Account locking and login attempt tracking.
//!
//! Provides protection against brute-force attacks by tracking failed login
//! attempts and temporarily locking accounts.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `AuthenticationFailureHandler` with
//! `LockoutPolicy` and `AccountStatusUserDetailsChecker`.
//!
//! # Example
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
//! // On successful login
//! lock_manager.record_success("user@example.com").await;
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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

/// Maximum number of distinct IP addresses kept per account record.
const MAX_IPS_PER_RECORD: usize = 10;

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
    /// When reached, the least recently updated evictable records are
    /// removed. A record is never evicted while it is locked, while it has
    /// failures inside `attempt_window`, or while it has a lockout history
    /// (`lock_count > 0`) and was updated within two attempt windows:
    /// evicting it would reset the lock or its progression.
    ///
    /// If no record is evictable, the new identifier is not tracked and
    /// [`AccountLockManager::record_failure`] fails closed: it returns a
    /// temporary lock for that attempt instead of `Unlocked`. Such
    /// identifiers are not counted until room frees up, so size this above
    /// the number of identifiers expected to fail within one window and put
    /// a rate limiter in front of the login endpoint.
    /// [`AccountLockManager::lock_permanently`] always stores its record,
    /// even above this bound.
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
        if let Some(record) = records.get(identifier) {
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
        if let Some(record) = records.get(identifier) {
            record.lock_status.clone().normalized(Instant::now())
        } else {
            LockStatus::Unlocked
        }
    }

    /// Get the number of recent failed attempts.
    pub async fn get_failed_attempts(&self, identifier: &str) -> u32 {
        let records = self.records.read().await;
        if let Some(record) = records.get(identifier) {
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
    /// When the record table is full and no record can be evicted, the
    /// failure is not tracked and a temporary lock is returned (see
    /// [`LockConfig::max_records`]). That lock applies to this response only:
    /// nothing is stored, so later checks see the identifier as unlocked.
    pub async fn record_failure_with_ip(
        &self,
        identifier: &str,
        ip_address: Option<&str>,
    ) -> LockStatus {
        let now = Instant::now();
        let mut records = self.records.write().await;

        if !records.contains_key(identifier)
            && records.len() >= self.config.max_records
            && self.evict_least_recent(&mut records, now) == 0
        {
            // Every tracked record is protected. Making room by dropping one
            // would let a flood of usernames reset a victim's lock, so the
            // new identifier is refused instead.
            return LockStatus::TemporarilyLocked {
                until: now + self.config.lockout_duration,
                reason: "Account record table full; failure not tracked".to_string(),
            };
        }

        let record = records
            .entry(identifier.to_string())
            .or_insert_with(|| AttemptRecord::new(now));
        record.last_seen = now;

        record.lock_status = record.lock_status.clone().normalized(now);
        if record.lock_status.is_locked() {
            return record.lock_status.clone();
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
                    return record.lock_status.clone();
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

        record.lock_status.clone()
    }

    /// Record a successful login.
    ///
    /// This resets the failed attempt counter if `reset_on_success` is enabled.
    pub async fn record_success(&self, identifier: &str) {
        if !self.config.reset_on_success {
            return;
        }

        let mut records = self.records.write().await;
        if let Some(record) = records.get_mut(identifier) {
            // A permanent lock survives a correct password; lock_count is
            // kept so the lockout history stays visible in the stats.
            if !matches!(record.lock_status, LockStatus::PermanentlyLocked { .. }) {
                record.attempts.clear();
                record.lock_status = LockStatus::Unlocked;
                record.last_seen = Instant::now();
            }
        }
    }

    /// Manually unlock an account.
    pub async fn unlock(&self, identifier: &str) {
        let mut records = self.records.write().await;
        if let Some(record) = records.get_mut(identifier) {
            record.attempts.clear();
            record.lock_status = LockStatus::Unlocked;
            record.last_seen = Instant::now();
        }
    }

    /// Manually lock an account permanently.
    ///
    /// The record is stored even when [`LockConfig::max_records`] is reached
    /// and nothing can be evicted.
    pub async fn lock_permanently(&self, identifier: &str, reason: &str) {
        let now = Instant::now();
        let mut records = self.records.write().await;
        if !records.contains_key(identifier) && records.len() >= self.config.max_records {
            self.evict_least_recent(&mut records, now);
        }
        let record = records
            .entry(identifier.to_string())
            .or_insert_with(|| AttemptRecord::new(now));
        record.last_seen = now;
        record.lock_status = LockStatus::PermanentlyLocked {
            reason: reason.to_string(),
        };
    }

    /// Get statistics for an account.
    pub async fn get_account_stats(&self, identifier: &str) -> AccountStats {
        let records = self.records.read().await;
        if let Some(record) = records.get(identifier) {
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

    /// Removes up to a tenth of the records (at least one), least recently
    /// updated first, among the evictable ones. Returns how many were
    /// removed.
    ///
    /// Evicting a batch keeps the cost per new identifier amortised instead
    /// of scanning the whole map on every insert once full.
    fn evict_least_recent(
        &self,
        records: &mut HashMap<String, AttemptRecord>,
        now: Instant,
    ) -> usize {
        let count = (records.len() / 10).max(1);
        let mut by_age: Vec<(Instant, String)> = records
            .iter()
            .filter(|(_, r)| self.is_evictable(r, now))
            .map(|(k, r)| (r.last_seen, k.clone()))
            .collect();
        by_age.sort_unstable_by_key(|(seen, _)| *seen);
        let mut removed = 0;
        for (_, key) in by_age.into_iter().take(count) {
            records.remove(&key);
            removed += 1;
        }
        removed
    }
}

impl Default for AccountLockManager {
    fn default() -> Self {
        Self::with_defaults()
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

    #[tokio::test]
    async fn eviction_flood_does_not_unlock_victim() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(2)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(5),
        );

        manager.record_failure("victim").await;
        manager.record_failure("victim").await;
        assert!(manager.is_locked("victim").await);

        for i in 0..20 {
            manager.record_failure(&format!("flood-{i}")).await;
        }

        assert!(manager.is_locked("victim").await);
        assert!(!check_login(&manager, "victim").await.is_allowed());
        assert_eq!(manager.get_account_stats("victim").await.total_lockouts, 1);
        assert!(manager.record_count().await <= 5);
    }

    #[tokio::test]
    async fn eviction_keeps_records_with_recent_failures() {
        let manager = AccountLockManager::new(LockConfig::new().max_attempts(3).max_records(2));

        manager.record_failure("target").await;
        manager.record_failure("target").await;
        manager.record_failure("other").await;
        manager.record_failure("newcomer").await;

        assert_eq!(manager.get_failed_attempts("target").await, 2);
        assert_eq!(manager.get_failed_attempts("other").await, 1);
    }

    #[tokio::test]
    async fn eviction_keeps_expired_lock_history_within_two_windows() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_millis(20))
                .attempt_window(Duration::from_secs(3600))
                .max_records(1),
        );

        manager.record_failure("victim").await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!manager.is_locked("victim").await);

        assert!(manager.record_failure("attacker").await.is_locked());
        assert_eq!(manager.get_account_stats("victim").await.total_lockouts, 1);
    }

    #[tokio::test]
    async fn full_table_of_locked_records_fails_closed() {
        let manager = AccountLockManager::new(
            LockConfig::new()
                .max_attempts(1)
                .lockout_duration(Duration::from_secs(3600))
                .max_records(2),
        );

        manager.record_failure("a").await;
        manager.record_failure("b").await;

        let status = manager.record_failure("newcomer").await;
        assert!(status.is_locked());
        assert!(matches!(status, LockStatus::TemporarilyLocked { .. }));
        assert_eq!(manager.record_count().await, 2);
        assert!(manager.is_locked("a").await);
        assert!(manager.is_locked("b").await);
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
