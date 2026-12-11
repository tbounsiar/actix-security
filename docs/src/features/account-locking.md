# Account Locking

Account locking automatically locks user accounts after multiple failed login attempts, protecting against brute-force attacks.

## Enabling Account Locking

Add the `account-lock` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.2", features = ["account-lock"] }
```

## Basic Usage

```rust
use actix_security::http::security::{
    AccountLockManager, LockConfig, check_login
};
use std::time::Duration;

// Create lock manager
let lock_manager = AccountLockManager::new(
    LockConfig::new()
        .max_attempts(5)
        .lockout_duration(Duration::from_secs(15 * 60))
);

// In your login handler:
async fn login(
    form: web::Form<LoginForm>,
    lock_manager: web::Data<AccountLockManager>,
) -> impl Responder {
    let username = &form.username;

    // Check if account is locked
    let result = check_login(&lock_manager, username).await;
    if let Some(message) = result.client_message() {
        return HttpResponse::Forbidden().body(message);
    }

    // Attempt authentication
    if authenticate(username, &form.password) {
        lock_manager.record_success(username).await;
        HttpResponse::Ok().body("Logged in")
    } else {
        lock_manager.record_failure(username).await;
        let remaining = lock_manager.get_remaining_attempts(username).await;
        HttpResponse::Unauthorized()
            .body(format!("{} attempts remaining", remaining))
    }
}
```

## Configuration Options

```rust
LockConfig::new()
    // Maximum failed attempts before lock
    .max_attempts(5)

    // How long to lock the account
    .lockout_duration(Duration::from_secs(15 * 60))

    // Reset counter on successful login
    .reset_on_success(true)

    // Progressive lockout (doubles duration each time, capped by max_lockout_duration)
    .progressive_lockout(true)
    .max_lockout_duration(Duration::from_secs(24 * 60 * 60))

    // Permanent lock after N consecutive lockouts (default: None, disabled)
    .permanent_lock_threshold(Some(10))

    // Maximum number of account records kept in memory (default: 100_000)
    .max_records(100_000)
```

Failed attempts recorded while an account is locked are ignored: they do not extend the lock, count towards the next one or add IP addresses to the record. A new lockout can only start once the previous one has expired, and each lockout clears the attempt counter.

**Permanent locking is a denial-of-service lever.** Anyone who knows a username can trigger temporary locks with wrong passwords, and with a threshold set, enough of them in a row lock the account for good. Leave `permanent_lock_threshold` at `None` unless an administrator can call `unlock()`. `LockConfig::strict()` sets it to `Some(5)`.

When `max_records` is reached, the least recently updated records are evicted first. Locked records and records with recent failures or lock history are never evicted, so flooding the table with random usernames cannot unlock an account. When nothing can be evicted, a failure for a new identifier is reported as a temporary lock for that response, but it is not tracked: `check_login` and `is_locked` still see the identifier as unlocked. Size `max_records` for your traffic and put a rate limiter in front of the login endpoint. Each record keeps the ten most recent IP addresses.

## Preset Configurations

```rust
// Strict: 3 attempts, 30 minute lockout
LockConfig::strict()

// Lenient: 10 attempts, 5 minute lockout
LockConfig::lenient()
```

## Lock Status

```rust
use actix_security::http::security::LockStatus;

let status = lock_manager.get_lock_status(&username).await;

match status {
    LockStatus::Unlocked => { /* Account is accessible */ }
    LockStatus::TemporarilyLocked { until, reason } => {
        // Locked until specified time
    }
    LockStatus::PermanentlyLocked { reason } => {
        // Requires admin intervention
    }
}
```

## IP Address Tracking

Track which IP addresses have attempted to access an account:

```rust
// Record failure with IP
lock_manager
    .record_failure_with_ip(&username, Some(&ip_address))
    .await;

// Get account statistics
let stats = lock_manager.get_account_stats(&username).await;
println!("Failed attempts: {}", stats.failed_attempts);
println!("Associated IPs: {:?}", stats.associated_ips);
```

## Manual Lock/Unlock

```rust
// Manually unlock an account
lock_manager.unlock(&username).await;

// Permanently lock an account
lock_manager
    .lock_permanently(&username, "Suspicious activity detected")
    .await;
```

## Check Result

The `check_login` function returns detailed information. An expired temporary lock is reported as `Allowed`.

```rust
let result = check_login(&lock_manager, &username).await;

match result {
    LoginCheckResult::Allowed { remaining_attempts } => {
        println!("{} attempts remaining", remaining_attempts);
    }
    LoginCheckResult::Blocked { status, message } => {
        // `message` says whether the lock is temporary or permanent and
        // how long it lasts: log it, do not send it to the client.
        log::warn!("login blocked: {}", message);
        if let Some(remaining) = status.remaining_lock_duration() {
            log::warn!("unlocks in {:?}", remaining);
        }
    }
}

// Same text for temporary and permanent locks, safe to return to the client.
if let Some(text) = result.client_message() {
    return HttpResponse::Forbidden().body(text);
}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `LockedException` | `LockStatus::TemporarilyLocked` |
| `AccountStatusUserDetailsChecker` | `check_login()` |
| `JdbcUserDetailsManager.lockUser()` | `lock_permanently()` |
