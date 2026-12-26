# In-Memory Authentication

The `MemoryAuthenticator` stores users in memory. It's ideal for:
- Development and testing
- Small applications with static user lists
- Prototyping

> **Note**: For production applications with many users, implement a custom authenticator backed by a database.

## Basic Usage

```rust
use actix_security::http::security::{
    AuthenticationManager, Argon2PasswordEncoder, PasswordEncoder, User
};

let encoder = Argon2PasswordEncoder::new();

let authenticator = AuthenticationManager::in_memory_authentication()
    .password_encoder(encoder.clone())
    .with_user(
        User::with_encoded_password("admin", encoder.encode("admin"))
            .roles(&["ADMIN".into(), "USER".into()])
    )
    .with_user(
        User::with_encoded_password("user", encoder.encode("password"))
            .roles(&["USER".into()])
    );
```

`in_memory_authentication()` starts with a `DelegatingPasswordEncoder`, and `password_encoder` replaces it. `MemoryAuthenticator::with_encoder(encoder)` takes the encoder at once; it is the only constructor when no password hash feature is enabled (see [Minimal Installation](../getting-started/installation.md#minimal-installation)). A password is never stored or compared as plain text unless the encoder is one that does so.

## Creating Users

### With Roles Only

```rust
User::with_encoded_password("username", encoder.encode("password"))
    .roles(&["ROLE1".into(), "ROLE2".into()])
```

### With Authorities Only

```rust
User::with_encoded_password("username", encoder.encode("password"))
    .authorities(&["read".into(), "write".into()])
```

### With Both Roles and Authorities

```rust
User::with_encoded_password("admin", encoder.encode("admin"))
    .roles(&["ADMIN".into()])
    .authorities(&[
        "users:read".into(),
        "users:write".into(),
        "posts:read".into(),
        "posts:write".into(),
    ])
```

## Integration with SecurityTransform

`config_authenticator` takes a plain function, which the middleware calls once per worker thread. It cannot capture a variable, so the authenticator is built inside it:

```rust
use actix_security::http::security::middleware::SecurityTransform;

fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into()])
        )
}

App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(authenticator)
            .config_authorizer(|| {
                AuthorizationManager::request_matcher()
                    .http_basic()
            })
    )
```

## Spring Security Comparison

**Spring Security:**
```java
@Bean
public InMemoryUserDetailsManager userDetailsService() {
    UserDetails admin = User.withDefaultPasswordEncoder()
        .username("admin")
        .password("admin")
        .roles("ADMIN", "USER")
        .build();

    UserDetails user = User.withDefaultPasswordEncoder()
        .username("user")
        .password("password")
        .roles("USER")
        .build();

    return new InMemoryUserDetailsManager(admin, user);
}
```

**Actix Security:**
```rust
let encoder = Argon2PasswordEncoder::new();

AuthenticationManager::in_memory_authentication()
    .password_encoder(encoder.clone())
    .with_user(
        User::with_encoded_password("admin", encoder.encode("admin"))
            .roles(&["ADMIN".into(), "USER".into()])
    )
    .with_user(
        User::with_encoded_password("user", encoder.encode("password"))
            .roles(&["USER".into()])
    )
```

## Checking Credentials in a Handler

`authenticate` checks a username and a password, for a login handler that then starts a session or issues a token. It returns the user, or `Ok(None)` for an unknown user or a wrong password. An error means that the password was not checked. `PasswordCheckError::Overloaded` says that the [limit on password checks](#password-checks) is reached: answer `503`, the credentials may be right. Answer any other error like wrong credentials, and log it: a check that did not finish may have failed on the stored hash of that account, and a different answer would tell the account from the others.

```rust
#[derive(serde::Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

async fn login(
    form: web::Json<LoginRequest>,
    users: web::Data<MemoryAuthenticator>,
) -> impl Responder {
    match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => HttpResponse::Ok().body(format!("Welcome, {}!", user.get_username())),
        // Too many password checks at once: this one was not made, and the
        // password may be the right one
        Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish(),
        // Wrong credentials, or a check that did not finish
        Ok(None) | Err(_) => HttpResponse::Unauthorized().body("Invalid credentials"),
    }
}
```

## Password Checks

Passwords are checked on Actix's blocking thread pool, a bounded number at a time. Past the bound a check is not made: `SecurityTransform` answers `503`, and `authenticate` returns an error. See [Every request costs a password check](./http-basic.md#every-request-costs-a-password-check) for the bound and how to change it with `password_check_limit`.

## Locking Accounts

Nothing counts the wrong passwords sent for a user unless the authenticator is given a guard with `login_attempt_guard`. `AccountLockManager` (feature `account-lock`) locks an account after too many of them, for HTTP Basic and for `authenticate`. See [Account Locking](../features/account-locking.md#with-the-built-in-authenticators). With a guard, a login handler calls `authenticate_from` with the [address of the client](../features/account-locking.md#the-address-of-the-client): `authenticate` gives the guard none.

## Thread Safety

`MemoryAuthenticator` is thread-safe and can be shared across multiple worker threads. It implements `Clone + Send + Sync`.

## Limitations

- Users are stored in memory (lost on restart)
- Not suitable for large user bases
- No dynamic user management at runtime

For production use cases, consider implementing a [Custom Authenticator](./custom.md) backed by a database.
