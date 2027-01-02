# Account Locking

Account locking locks a user account after repeated failed login attempts, which slows down password guessing. `AccountLockManager` keeps the count. Give it to a password authenticator, or call it from your own login handler.

## Enabling Account Locking

Add the `account-lock` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["account-lock"] }
```

## With the Built-in Authenticators

`MemoryAuthenticator` and `UserDetailsAuthenticator` take the manager as a login attempt guard. They ask it before each password check, tell it about a wrong password, ask it again before they accept a right one, and tell it when a request ends without an answer. This covers HTTP Basic, where the password is checked inside `SecurityTransform`, and `authenticate` called from a login handler.

```rust
use std::sync::LazyLock;
use std::time::Duration;

use actix_security::http::security::{
    AccountLockManager, AuthenticationManager, LockConfig, MemoryAuthenticator,
};

// One table of failed attempts for the process
static LOCKS: LazyLock<AccountLockManager> = LazyLock::new(|| {
    AccountLockManager::new(
        LockConfig::new()
            .max_attempts(5)
            .lockout_duration(Duration::from_secs(15 * 60)),
    )
});

fn authenticator() -> MemoryAuthenticator {
    AuthenticationManager::in_memory_authentication()
        .login_attempt_guard(LOCKS.clone())
    // .password_encoder(...).with_user(...)
}
```

What the authenticators do with it:

- A locked account is answered like a wrong password, after the same password check. Neither the status nor the time taken tells a client that the account is locked, or that it exists.
- A right password sent while the account is locked is refused. So is one whose check ends after the account was locked.
- Requests sent in parallel share `max_attempts`, they do not get it each (see [Requests Sent in Parallel](#requests-sent-in-parallel)). The password of a request that finds the account locked is compared with a hash that belongs to nobody, not with the one of the account.
- A failure for a user the authenticator does not have takes no place among the records of the accounts. The manager follows such names too, at most `max_records` of them on top of the accounts, so that they wait and are refused after as many failures as an account and the time of an answer does not tell which names exist. `is_locked()`, `get_account_stats()` and `record_count()` do not show them, with one exception: a lock made by failures under several spellings, `BOB` then `Bob`, is shown for all of them even if nobody is called `bob`.
- Such a name can be another spelling of an account: with `MemoryAuthenticator`, `ALICE` is unknown and `alice` is not. The two share their attempts and their lock, whether `alice` exists or not (see [Which Names Are One Account](#which-names-are-one-account)).
- A password check that was not made (the `PasswordCheckLimit` refused it, the client went away) is neither a failure nor a success, and neither is a login on which the store failed. A check that panics is a failure.
- An account that the store of `UserDetailsAuthenticator` refuses with an error, `AccountDisabled` for example, waits and is counted like the others. Whatever its password, a login on it is a failure: after `max_attempts` of them the account is locked too, and stays so for a while if it is enabled in the meantime. The manager only has the name that was typed, and follows it like a name without account: `is_locked()` does not show that lock before a login on the account once it is enabled, and `unlock()` lifts it.
- The client address kept with the record is the one `SecurityTransform` resolved with its `trusted_proxies`. A login handler gives it itself, with `authenticate_from` (see [The Address of the Client](#the-address-of-the-client)).
- A right password clears the failures that came from its own address and leaves the others (see below).
- With the `audit` feature, a failure that locks an account is logged as an `ACCOUNT_LOCKED` warning. A lock on a name that does not exist is logged with `unknown_user` and without the name; a login handler has to say that it does not exist, with `fail_unknown_user()`. When failures sent under another spelling lock an account that the manager already follows, the event names the account.

What to set up:

- Keep the manager in a `static`. `SecurityTransform` calls `authenticator` once per worker thread: a manager created there would be one per worker, and a client would get `max_attempts` from each of them.
- `UserDetailsAuthenticator` counts by the username of the `User` its store returned. A store that takes several spellings for one account has to build the `User` from the stored name, not from the name it was asked for (see [Which Names Are One Account](#which-names-are-one-account)).
- Call `cleanup()` from a periodic task. It drops the records that have been quiet for two attempt windows, counted from the last failure or from the end of the last lock, and with them the lockout history that progressive lockout builds on.

What a lock costs:

- Anyone who knows a username can lock its account with a few wrong passwords, and keep it locked by coming back. With HTTP Basic every request is a login: the clients of a locked account are refused until the lock ends, not only the new logins.
- Progressive lockout is on by default. Each lockout of an account lasts twice as long as the one before, up to `max_lockout_duration` (24 hours by default), and a successful login does not reset that progression. Set `max_lockout_duration` to the outage you accept for one user, or turn `progressive_lockout` off.
- A successful login clears the failures that came from its own address (`reset_on_success`), not those of other addresses: wrong passwords sent from elsewhere between the logins of the owner still add up to a lock. If they were cleared too, an account that logs in often, with HTTP Basic at every request, would never be locked. Clients that share an address clear each other's failures: several users behind one NAT, every client behind a reverse proxy that is missing from `trusted_proxies`, the logins of a handler that gives no address, and every client of a Unix domain socket listener. `reset_on_success(false)` keeps every failure for the whole attempt window.
- A lock does nothing against a client that tries one password on many accounts. Put a [rate limiter](./rate-limiting.md) in front of the application.

`LdapAuthenticator` takes no guard. A directory decides which spellings name one entry (case, spaces, accents in Active Directory), and a count kept by the name the client sent could be escaped with another spelling. Use the lockout policy of the directory.

`AccountLockManager` implements the `LoginAttemptGuard` trait. A caller of its methods other than the authenticators has to end each attempt that `permits` let through with `failed`, `succeeded` or `abandoned`: until then the attempt holds its place, for one minute at most, and other logins of the account may wait for it. Implement the trait yourself to count in a store shared by several instances, or by client address: its documentation says what an implementation has to guarantee.

## Requests Sent in Parallel

A password check takes tens of milliseconds, and a client can send the next password before the answer to the first. An attempt therefore counts from the moment it begins: it takes one of the `max_attempts` of its account before the password is checked, and gives it back when the password is right or the request is dropped. With `max_attempts(5)`, fifty wrong passwords sent at once get five of them compared with the hash of the account.

An attempt that finds them all taken waits for one to end, and goes on if the account is not locked by then. It is not refused: the owner may be the one who sends many requests at once, a page that loads twenty resources with HTTP Basic for example, and anyone could turn the owner away by keeping a few requests in flight. These requests are served `max_attempts` at a time, less the failures already recorded. Raise `max_attempts`, or log in once and keep a session, if that is too slow.

## Which Names Are One Account

The manager follows a name without the spaces around it and in lower case: `Alice`, `alice` and ` ALICE ` share one count and one lock, in every method, `unlock` included. Counted by what was typed, each spelling would get `max_attempts`.

This includes the spellings the store refuses. Failures sent as `ALICE` count for `alice` and can lock it, even if the store takes `alice` only. Counted apart, the two would share their attempts when nobody is called `alice` and not when somebody is, and a client that sends both at once could tell which. An account is no easier to lock for it: whoever can send `ALICE` can send `alice`, and as many failures are needed. The failures sent before the first attempt on the account itself are not shown by `get_failed_attempts()` until that attempt. The lock they make is: `is_locked()`, `get_lock_status()`, `get_account_stats()` and `check_login()` show it for `alice` at once.

A name can be tried, and locked, before somebody takes it. Call `unlock()` for an account that was just created: it clears what was sent before.

A user store may take more than case and spaces for one account. The default collation of MySQL 8 ignores accents, the one of SQL Server ignores the width of letters. `UserDetailsAuthenticator` follows the name the store returned, so `elodie` and `élodie` have one count if one account answers to both, and a login handler can load the user first to do the same. That is not enough: a name the store does not have can only be followed as it was typed. The two spellings then share their attempts when the account exists and not when it does not, which tells that it does. Give the manager a function that merges what the store merges:

```rust
use actix_security::http::security::{normalize_identifier, LockConfig};

let config = LockConfig::new().identifier_normalizer(|identifier| {
    // normalize_identifier is the default: trimmed, in lower case
    fold_accents_and_width(&normalize_identifier(identifier))
});
```

`fold_accents_and_width` is yours to write, with a Unicode normalization crate for example. Merging too much is the safe side: two accounts that share a count are locked together, and neither gets more attempts: a login clears the failures recorded under its own name, never those of the other. This happens with `MemoryAuthenticator`, which tells `Alice` from `alice`: do not give two of its users names that differ by case only. `identifier_normalizer(str::to_string)` follows the exact name, as before 0.7: use it only with a store that compares names exactly.

No function can merge names that have nothing in common. If users can log in with a username or an e-mail address, a client that has both can tell from parallel requests that they belong to one account.

## The Address of the Client

A successful login clears the failures of its own address only, so the manager has to get the same address for the failures and for the successes of one client.

The name counts too: a login as `alice` leaves the failures sent as `Alice`, which some stores take for another account. The authenticators give the name the store returned. A login handler of your own that gives what the user typed keeps the failures of the other spellings until the end of the attempt window.

Inside `SecurityTransform` (HTTP Basic) the authenticators get the address the middleware resolved: the socket peer, or the one read from `X-Forwarded-For` when the peer is one of its `trusted_proxies`.

A login handler gives the address itself, with `authenticate_from`:

```rust
use actix_security::http::security::{client_address, MemoryAuthenticator, PasswordCheckError};

async fn login(
    req: HttpRequest,
    form: web::Form<LoginForm>,
    users: web::Data<MemoryAuthenticator>,
) -> HttpResponse {
    let address = client_address(&req);
    match users
        .authenticate_from(&form.username, &form.password, address)
        .await
    {
        Ok(Some(user)) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
        Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish(),
        Ok(None) | Err(_) => HttpResponse::Unauthorized().body("Invalid credentials"),
    }
}
```

`authenticate(username, password)` gives no address. All its logins count as coming from one client: a right password clears the failures recorded without an address, whoever sent the wrong passwords. The failures recorded with an address, by `authenticate_from` or through `SecurityTransform`, stay.

`client_address(&req)` is the address the middleware resolved when `SecurityTransform` wraps the route. On a route registered outside it, as a public login route often is, it is the socket peer. Behind a reverse proxy that peer is the proxy, for every client: call `resolve_client_address(&req, &proxies)` there, with the addresses of the proxies. `ConnectionInfo::realip_remote_addr()` of actix-web returns what the `X-Forwarded-For` header says, whoever wrote it.

A Unix domain socket listener (`HttpServer::bind_uds`) gives a request no peer address, and `trusted_proxies` does not change that: `client_address` and `resolve_client_address` return `None` for every client. All the logins then count as coming from one client, as with `authenticate`, and each login of the owner of an account clears the failures of everyone else. Set `reset_on_success(false)` there.

## In a Login Handler

A handler that checks the password itself calls the manager around the check:

```rust
use actix_security::http::security::{client_address, AccountLockManager, LockConfig};
use std::time::Duration;

// Create lock manager
let lock_manager = AccountLockManager::new(
    LockConfig::new()
        .max_attempts(5)
        .lockout_duration(Duration::from_secs(15 * 60))
);

// The one answer for a locked account
fn locked() -> HttpResponse {
    HttpResponse::Forbidden().body("Too many failed login attempts. Please try again later.")
}

// In your login handler:
async fn login(
    req: HttpRequest,
    form: web::Form<LoginForm>,
    lock_manager: web::Data<AccountLockManager>,
) -> impl Responder {
    let username = &form.username;
    // Not a header the client wrote. Behind a reverse proxy, see
    // "The Address of the Client"
    let address = client_address(&req).map(|address| address.to_string());

    // Counts from here on, before the password is checked. Refused when the
    // account is locked
    let Ok(attempt) = lock_manager
        .begin_attempt(username, address.as_deref())
        .await
    else {
        return locked();
    };

    // For every login, so that the time taken is the same
    let known = account_exists(username);

    // Attempt authentication
    if authenticate(username, &form.password) {
        // The account may have been locked while the password was being
        // checked: the login then does not stand
        if !attempt.succeed() {
            return locked();
        }
        HttpResponse::Ok().body("Logged in")
    } else {
        // Without account, the name is kept out of the audit log. The status
        // is the same, and so must be the answer
        let status = if known {
            attempt.fail()
        } else {
            attempt.fail_unknown_user()
        };
        // The answer of the refused login above: another one would tell
        // which of the passwords sent together was right
        if status.is_locked() {
            return locked();
        }
        HttpResponse::Unauthorized().body("Invalid username or password")
    }
}
```

`begin_attempt` returns a `PendingAttempt`. Call `succeed()`, `fail()` or, for a name that has no account, `fail_unknown_user()` on it once the password is checked. Dropping it, by returning early with `?` or because the client went away, gives the attempt back and records nothing. Hold it for the time of the check only: other logins of the account may be waiting for it. With the `audit` feature it logs the success, the failure and the lock: do not log them again.

A name without account may be a password typed in the wrong field. After `fail()`, the manager takes the name for an account: the lock and the logins refused afterwards are logged with it. After `fail_unknown_user()` they are logged without it. Look for the account at every login, as above, and not after a wrong password only: the time it takes would tell the two apart.

**Never put `begin_attempt` around an authenticator that has the same manager as its login attempt guard.** The authenticator begins an attempt of its own. When the attempts of the handler hold all those the account has left, which one request does after `max_attempts - 1` failures, the inner attempt waits for the outer one, which waits for the authenticator: the request never ends, and neither does the next login of that account. Use one or the other:

- the authenticator checks the password: give it the manager with `login_attempt_guard`, and call `authenticate_from` alone, as in [The Address of the Client](#the-address-of-the-client). It begins and ends the attempt;
- the handler checks the password itself: call `begin_attempt` around the check, as above, with no authenticator in between.

`check_login`, `is_locked`, `record_failure_with_ip` and `record_success_unless_locked` are for a failure or a success that is known at once. Around a password check they are not enough: requests sent together all find the account open before the first failure is recorded.

Give a locked account one answer, whichever branch finds the lock: before the check, after a wrong password and after a right one. Passwords sent together are checked in parallel. If the right one is refused with another answer than the wrong ones that found the account locked, the client knows which password to send again once the lock has ended.

Give the address to `begin_attempt`: a success clears the failures of its own address only (see [The Address of the Client](#the-address-of-the-client)).

`authenticate` stands for the password check of the application. Check a password for a name that has no account too, against a hash kept for that purpose, and log in only a name that has an account: a name that is answered at once is a name that does not exist. Run the check with `PasswordCheckLimit::shared().run(...)` (see [Every request costs a password check](../authentication/http-basic.md#every-request-costs-a-password-check)). It takes the check off the worker thread and refuses it when too many are running or waiting, where `web::block` alone lets hundreds run at once. A refused check (`PasswordCheckError::Overloaded`) is answered `503`: drop the attempt, it is neither a failure nor a success. The built-in authenticators do all of this.

This handler tells the client that the account is locked, where the built-in authenticators answer a locked account like a wrong password. It also counts the failures of names that belong to no account: `max_records` bounds what they take (see below), apart from the accounts if the attempt ends with `fail_unknown_user()`. Do not show the lock state or `get_remaining_attempts` from a manager that is also the guard of an authenticator: the manager shows nothing for a user that does not exist, so these answers tell which names do.

## Configuration Options

```rust
LockConfig::new()
    // Maximum failed attempts before lock, and how many can be in progress
    // at once on one account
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

    // Which names are one account (default: trimmed, in lower case)
    .identifier_normalizer(normalize_identifier)
```

Failed attempts recorded while an account is locked are ignored: they do not extend the lock, count towards the next one or add IP addresses to the record. A new lockout can only start once the previous one has expired, and each lockout clears the attempt counter.

**Permanent locking is a denial-of-service lever.** Anyone who knows a username can trigger temporary locks with wrong passwords, and with a threshold set, enough of them in a row lock the account for good. Leave `permanent_lock_threshold` at `None` unless an administrator can call `unlock()`. `LockConfig::strict()` sets it to `Some(5)`.

When `max_records` is reached, a failure for a new identifier makes room by removing up to a tenth of the records, least recently updated first. Idle records go first: not locked, no failure within the attempt window, and either no lockout so far or nothing for two attempt windows since the last failure and the end of the last lock. When no record is idle, the ones that still count failures or hold a lock are removed the same way, and those accounts start again from a clean record. A lock set by `permanent_lock_threshold` goes like the others.

Failed logins on about nine tenths of the table therefore make it forget the failures and the locks of every account whose record is older than they are, not of one account: with the default 100,000 records, about 90,000 failed logins on as many identifiers. Two rules keep this out of reach:

- record failures only for identifiers that belong to an account, as the built-in authenticators do. Made-up usernames then take no place among the accounts, and there is at most one record per account;
- keep `max_records` above the number of accounts.

The handler above records the failure of any name it is sent, so that its answers do not tell which names exist. It cannot follow the first rule: put a [rate limiter](./rate-limiting.md) in front of it. With the `audit` feature, an `ACCOUNT_LOCK_RECORDS_DROPPED` warning is logged each time records in use are removed.

Made-up usernames sent to an authenticator push out one another, never an account. Whoever sends about `max_records` of them can therefore tell a locked account, whose lock stays, from a locked name that nobody has. This too is for a rate limiter to prevent.

A ban set with `lock_permanently()` is outside all of this: its record does not count toward `max_records` and stays until `unlock()`.

An identifier longer than 256 bytes is followed under its first 256 bytes and a keyed hash of the whole. Each record keeps the ten most recent IP addresses.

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
// Record failure with IP. `ip_address` is the text of `client_address(&req)`
lock_manager
    .record_failure_with_ip(&username, Some(&ip_address))
    .await;

// Get account statistics
let stats = lock_manager.get_account_stats(&username).await;
println!("Failed attempts: {}", stats.recent_failed_attempts);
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

A ban set with `lock_permanently()` holds until `unlock()`, whatever clients send: a full table never drops it. Each one keeps a record in memory, outside `max_records`.

## Check Result

The `check_login` function returns the state of an account, to show it or to log it. It does not begin an attempt: around a password check, use `begin_attempt`. An expired temporary lock is reported as `Allowed`.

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

## Example

[`examples/src/account_locking`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/account_locking) is a complete program with the login handler above. [`examples/src/security_complete`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/security_complete) gives the manager to the authenticator instead.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `LockedException` | `LockStatus::TemporarilyLocked` |
| `AccountStatusUserDetailsChecker` | `check_login()` |
| `AuthenticationFailureBadCredentialsEvent` listener that counts | `begin_attempt()` |
| `JdbcUserDetailsManager.lockUser()` | `lock_permanently()` |
