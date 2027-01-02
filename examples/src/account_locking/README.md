# Account Locking Example

This example is a login endpoint that locks an account after three wrong passwords, and tells the client that it is locked.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["account-lock", "argon2"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
log = "0.4"
env_logger = "0.11"
```

## Features

- 3 failed attempts within an hour lock an account for 15 minutes, the next lock lasts 30 minutes, and the following ones an hour. Two hours without a failed attempt, and the account starts again at 15 minutes
- Attempts counted before the password check, so that requests sent together do not get more of them
- One answer for a locked account, whichever password is sent
- The same answers for a name that has no account

## Running the Example

```bash
cargo run -p actix-security-examples --bin account_locking
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/login` | POST | Check the credentials (JSON body) |

| Status | Meaning |
|--------|---------|
| `200` | The password is right |
| `401` | Wrong password or unknown name |
| `403` | The account is locked |
| `503` | Too many password checks at once: try again |

The example opens no session. [session_auth](../session_auth/README.md) shows how to do it once the password is accepted.

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

```bash
login() {
  curl -s -w ' %{http_code}\n' http://localhost:8080/login \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"$1\",\"password\":\"$2\"}"
}

login user wrong1   # 401
login user wrong2   # 401
login user wrong3   # 403, locked

# The right password is refused until the lock ends
login user user     # 403

# The other accounts are not affected
login admin admin   # 200
```

Restart the server to clear the lock.

## Code Overview

```rust
// Counts from here on, before the password is checked
let Ok(attempt) = locks
    .begin_attempt(&credentials.username, address.as_deref())
    .await
else {
    return locked();
};

// For every login, so that the time taken is the same
let known = users.names.contains(&credentials.username);

match users
    .passwords
    .authenticate(&credentials.username, &credentials.password)
    .await
{
    Ok(Some(user)) => {
        // Locked during the password check: the login does not stand
        if !attempt.succeed() {
            return locked();
        }
        // ... 200
    }
    // The password was not looked at: neither a failure nor a success
    Err(PasswordCheckError::Overloaded) => {
        drop(attempt);
        // ... 503
    }
    // A wrong password, an unknown name, or a check that broke off
    outcome => {
        let status = if known {
            attempt.fail()
        } else {
            attempt.fail_unknown_user()
        };
        if status.is_locked() {
            return locked();
        }
        // ... 401
    }
}
```

`begin_attempt` takes one of the three attempts of the account. Each branch has to end it:

| How the check ended | Call | Effect |
|---------------------|------|--------|
| Right password | `succeed()` | Clears the failures sent from this address. `false` if the account was locked meanwhile |
| Wrong password, check that broke off | `fail()` | Records a failure. Returns the lock status that follows |
| Unknown name | `fail_unknown_user()` | The same, and keeps the name out of the audit log |
| Refused, too many at once | drop the attempt | Gives the attempt back and records nothing |

The client gets the same answers after `fail()` and `fail_unknown_user()`. Only the log differs: a name without account may be a password typed in the wrong field.

An attempt that is held for longer than the check keeps the other logins of the account waiting.

A check that breaks off counts as a failure because it may do so for one account alone, on its stored hash. An account that never locks while the unknown names do would show that it exists.

`authenticate` runs the check off the worker threads and takes the same time for an unknown name.

### Two Events for Each Login

With the `audit` feature, the attempt and the authenticator both write to the audit log. A login whose password was checked is there twice:

```text
AUTHENTICATION_FAILURE user="user" client_ip=- reason=bad_credentials
AUTHENTICATION_FAILURE client_ip=127.0.0.1 reason=bad_credentials
```

`authenticate` does not know the address, and `begin_attempt` writes it. To count the wrong passwords, count the `AUTHENTICATION_FAILURE` events that have an address and the reason `bad_credentials`. A login refused by the lock before the check has one event, with the reason `account_locked`.

With the guard described below, each login has one event. It has the address if the handler calls `authenticate_from`.

### Handler or Guard

`MemoryAuthenticator` and `UserDetailsAuthenticator` can count the attempts themselves, with `login_attempt_guard(locks)`. It is less code, and a locked account is answered like a wrong password. [security_complete](../security_complete/README.md) does that. Call `begin_attempt` yourself when the client has to be told about the lock.

Never do both with the same manager: the authenticator waits for the attempt that the handler holds, and the request never ends.

## Before Production

- Serve the application over HTTPS.
- Load the users from a store instead of writing them in the source.
- Anyone who knows a username can lock its account with three wrong passwords. Choose the thresholds with that in mind, and give an administrator a way to call `AccountLockManager::unlock`.
- Put a [rate limiter](../rate_limiting/README.md) in front of `/login`. A lock does nothing against one password tried on many accounts, and the names that have no account take a place in the table of the manager.
- Behind a reverse proxy, `client_address` returns the address of the proxy. Call `resolve_client_address(&req, &proxies)` with your proxies, or the login of a user clears the failures sent by everyone else.
- `cleanup` forgets an account, and how long its last lock was, two `attempt_window`s after its last failure or the end of its last lock. The next lock is then the shortest again.
- The locks live in the process. A restart clears them, and several instances do not share them.

[Account Locking](../../../docs/src/features/account-locking.md) in the guide explains each of these points.

## Spring Security Equivalent

```java
@Component
public class LoginAttemptListener {
    @EventListener
    public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
        attempts.recordFailure(event.getAuthentication().getName());
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        attempts.clear(event.getAuthentication().getName());
    }
}

// UserDetails.isAccountNonLocked() reads the attempts:
// DaoAuthenticationProvider then throws a LockedException
```

Spring Security counts nothing itself: `attempts` is a class of the application.

## Related Examples

- [Rate Limiting](../rate_limiting/README.md) - Limits by address and by user
- [Session Auth](../session_auth/README.md) - Session management
- [Security Complete](../security_complete/README.md) - The main protections combined
