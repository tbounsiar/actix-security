//! Integration tests for account locking.

use actix_security::http::security::account::{
    check_login, AccountLockManager, LockConfig, LockStatus, LoginCheckResult,
};
use actix_security::http::security::{MemoryAuthenticator, PasswordEncoder, User};
use std::time::Duration;

#[path = "../src/account_locking/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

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

    // First 2 attempts should not lock
    manager.record_failure("user@example.com").await;
    manager.record_failure("user@example.com").await;
    assert!(!manager.is_locked("user@example.com").await);

    // 3rd attempt should lock
    manager.record_failure("user@example.com").await;
    assert!(manager.is_locked("user@example.com").await);
}

#[tokio::test]
async fn test_reset_on_success() {
    let config = LockConfig::new().max_attempts(3).reset_on_success(true);
    let manager = AccountLockManager::new(config);

    // Record 2 failures
    manager.record_failure("user@example.com").await;
    manager.record_failure("user@example.com").await;
    assert_eq!(manager.get_failed_attempts("user@example.com").await, 2);

    // Success should reset
    manager.record_success("user@example.com").await;
    assert_eq!(manager.get_failed_attempts("user@example.com").await, 0);
}

#[tokio::test]
async fn test_manual_unlock() {
    let config = LockConfig::new()
        .max_attempts(2)
        .lockout_duration(Duration::from_secs(3600));
    let manager = AccountLockManager::new(config);

    // Lock the account
    manager.record_failure("user@example.com").await;
    manager.record_failure("user@example.com").await;
    assert!(manager.is_locked("user@example.com").await);

    // Manual unlock
    manager.unlock("user@example.com").await;
    assert!(!manager.is_locked("user@example.com").await);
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

#[test]
fn test_lock_status() {
    let unlocked = LockStatus::Unlocked;
    assert!(!unlocked.is_locked());

    let temp_locked = LockStatus::TemporarilyLocked {
        until: std::time::Instant::now() + Duration::from_secs(60),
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

#[test]
fn test_strict_config() {
    let config = LockConfig::strict();
    assert_eq!(config.max_attempts, 3);
    assert_eq!(config.lockout_duration, Duration::from_secs(30 * 60));
}

#[test]
fn test_lenient_config() {
    let config = LockConfig::lenient();
    assert_eq!(config.max_attempts, 10);
    assert!(!config.progressive_lockout);
}

#[tokio::test]
async fn test_check_login_allowed() {
    let manager = AccountLockManager::with_defaults();

    let result = check_login(&manager, "new_user").await;
    assert!(result.is_allowed());

    if let LoginCheckResult::Allowed { remaining_attempts } = result {
        assert_eq!(remaining_attempts, 5); // Default max_attempts
    } else {
        panic!("Expected Allowed result");
    }
}

#[tokio::test]
async fn test_check_login_blocked() {
    let config = LockConfig::new()
        .max_attempts(2)
        .lockout_duration(Duration::from_secs(60));
    let manager = AccountLockManager::new(config);

    // Lock the account
    manager.record_failure("user@example.com").await;
    manager.record_failure("user@example.com").await;

    let result = check_login(&manager, "user@example.com").await;
    assert!(!result.is_allowed());

    if let LoginCheckResult::Blocked { message, .. } = &result {
        assert!(message.contains("locked"));
    } else {
        panic!("Expected Blocked result");
    }
    let client = result
        .client_message()
        .expect("blocked login has a client message");
    assert!(!client.contains("temporar"));
    assert!(!client.contains("minute"));
}

#[tokio::test]
async fn test_expired_lock_unlocks() {
    let config = LockConfig::new()
        .max_attempts(1)
        .lockout_duration(Duration::from_millis(500))
        .progressive_lockout(false);
    let manager = AccountLockManager::new(config);

    manager.record_failure("user@example.com").await;
    assert!(!check_login(&manager, "user@example.com").await.is_allowed());

    tokio::time::sleep(Duration::from_millis(700)).await;

    assert_eq!(
        manager.get_lock_status("user@example.com").await,
        LockStatus::Unlocked
    );
    assert!(check_login(&manager, "user@example.com").await.is_allowed());
}

#[tokio::test]
async fn test_failures_during_lock_do_not_escalate() {
    let config = LockConfig::new()
        .max_attempts(2)
        .lockout_duration(Duration::from_secs(60))
        .permanent_lock_threshold(Some(2));
    let manager = AccountLockManager::new(config);

    manager.record_failure("user@example.com").await;
    manager.record_failure("user@example.com").await;
    for _ in 0..50 {
        manager.record_failure("user@example.com").await;
    }

    let status = manager.get_lock_status("user@example.com").await;
    assert!(matches!(status, LockStatus::TemporarilyLocked { .. }));
    assert_eq!(
        manager
            .get_account_stats("user@example.com")
            .await
            .total_lockouts,
        1
    );
}

#[test]
fn test_permanent_lock_disabled_by_default() {
    assert_eq!(LockConfig::default().permanent_lock_threshold, None);
    assert_eq!(LockConfig::lenient().permanent_lock_threshold, None);
}

#[test]
fn test_progressive_lockout_clamped() {
    let config = LockConfig::new()
        .lockout_duration(Duration::from_secs(60))
        .max_lockout_duration(Duration::from_secs(3600));
    assert_eq!(config.lockout_duration_for(2), Duration::from_secs(120));
    assert_eq!(config.lockout_duration_for(33), Duration::from_secs(3600));
    assert_eq!(config.lockout_duration_for(65), Duration::from_secs(3600));
}

#[tokio::test]
async fn test_permanent_lock() {
    let manager = AccountLockManager::with_defaults();

    manager
        .lock_permanently("bad_user", "Suspicious activity")
        .await;

    let status = manager.get_lock_status("bad_user").await;
    assert!(matches!(status, LockStatus::PermanentlyLocked { .. }));

    // Cannot unlock via record_success
    manager.record_success("bad_user").await;
    assert!(manager.is_locked("bad_user").await);
}

// The account_locking example, seen from a client

fn start_example(config: LockConfig) -> String {
    support::start(|listener| example::run(listener, example::users(), config))
}

async fn log_in(url: &str, username: &str, password: &str) -> (u16, String) {
    let response = support::browser()
        .post(format!("{url}/login"))
        .json(&serde_json::json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

#[actix_web::test]
async fn example_refuses_the_right_password_of_a_locked_account() {
    let url = start_example(example::lock_config());

    assert_eq!(log_in(&url, "user", "wrong").await.0, 401);
    // Another spelling of the name counts for the same account
    assert_eq!(log_in(&url, "USER", "wrong").await.0, 401);
    let locking = log_in(&url, "user", "wrong").await;
    assert_eq!(locking.0, 403);

    // The same answer whichever password is sent
    assert_eq!(log_in(&url, "user", "user").await, locking);
    assert_eq!(log_in(&url, "user", "wrong").await, locking);

    assert_eq!(log_in(&url, "admin", "admin").await.0, 200);
}

#[actix_web::test]
async fn example_does_not_tell_which_names_exist() {
    let url = start_example(example::lock_config());

    for n in 1..=4 {
        let known = log_in(&url, "user", "wrong").await;
        assert_eq!(known.0, if n < 3 { 401 } else { 403 });
        assert_eq!(known, log_in(&url, "nobody", "wrong").await, "attempt {n}");
    }
}

#[actix_web::test]
async fn example_forgets_the_failures_after_a_login() {
    let url = start_example(example::lock_config());

    for _ in 0..2 {
        for _ in 0..2 {
            assert_eq!(log_in(&url, "user", "wrong").await.0, 401);
        }
        assert_eq!(log_in(&url, "user", "user").await.0, 200);
    }
}

#[actix_web::test]
async fn example_shares_the_attempts_between_parallel_requests() {
    let url = start_example(example::lock_config());

    let logins = (0..12).map(|_| log_in(&url, "user", "wrong"));
    let answers = futures_util::future::join_all(logins).await;

    let checked = answers.iter().filter(|(status, _)| *status == 401).count();
    let locked = answers.iter().filter(|(status, _)| *status == 403).count();
    assert_eq!((checked, locked), (2, 10));
}

#[actix_web::test]
async fn example_accepts_the_right_password_once_the_lock_ends() {
    let config = example::lock_config().lockout_duration(Duration::from_secs(2));
    let url = start_example(config);

    for _ in 0..3 {
        log_in(&url, "user", "wrong").await;
    }
    assert_eq!(log_in(&url, "user", "user").await.0, 403);

    actix_web::rt::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(log_in(&url, "user", "user").await.0, 200);
}

/// An encoder that breaks off on one stored value.
struct Fragile;

impl PasswordEncoder for Fragile {
    fn encode(&self, raw_password: &str) -> String {
        format!("encoded-{raw_password}")
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        assert_ne!(encoded_password, "unreadable");
        self.encode(raw_password) == encoded_password
    }
}

#[actix_web::test]
async fn example_locks_an_account_whose_password_check_breaks_off() {
    let users = MemoryAuthenticator::with_encoder(Fragile).with_user(User::with_encoded_password(
        "broken",
        "unreadable".to_string(),
    ));
    let url = support::start(|listener| example::run(listener, users, example::lock_config()));

    for n in 1..=4 {
        let broken = log_in(&url, "broken", "wrong").await;
        assert_eq!(broken.0, if n < 3 { 401 } else { 403 }, "attempt {n}");
        assert_eq!(broken, log_in(&url, "nobody", "wrong").await, "attempt {n}");
    }
}

/// `cleanup` drops a record two windows after its last failure: a longer lock
/// would be forgotten as soon as it ends, and the next one would be short.
#[test]
fn example_remembers_the_last_lock_after_it_ends() {
    let config = example::lock_config();
    let minutes = |n| config.lockout_duration_for(n).as_secs() / 60;

    assert_eq!([1, 2, 3, 4].map(minutes), [15, 30, 60, 60]);
    assert!(config.max_lockout_duration < config.attempt_window * 2);
}
