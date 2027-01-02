# Remember-Me Authentication

Remember-me authentication allows users to stay logged in across browser sessions using a persistent token stored in a cookie.

## Enabling Remember-Me

Add the `remember-me` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["remember-me"] }
```

Note: The `remember-me` feature automatically enables the `session` feature.

## Basic Usage

```rust
use actix_security::http::security::{RememberMeServices, RememberMeConfig};
use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_web::{web, App, HttpServer, cookie::Key};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let secret_key = Key::generate();

    let remember_me = RememberMeServices::new(
        // At least 32 random bytes, never committed to source control
        RememberMeConfig::new(&std::env::var("REMEMBER_ME_KEY").expect("REMEMBER_ME_KEY"))
            .token_validity_days(14)
            .cookie_name("remember-me")
    );

    HttpServer::new(move || {
        App::new()
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                secret_key.clone(),
            ))
            .app_data(web::Data::new(remember_me.clone()))
            // SecurityTransform and the routes: see below
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Configuration Options

```rust
// The key (at least 32 bytes) is the HMAC-SHA256 signing key
RememberMeConfig::new(&remember_me_key)
    // Token validity period (default: 14 days)
    .token_validity_days(14)

    // Cookie name (default: "remember-me")
    .cookie_name("remember-me")

    // Cookie path (default: "/")
    .cookie_path("/")

    // Cookie domain (default: none, the host that set the cookie)
    .cookie_domain("example.com")

    // Secure cookie, HTTPS only (default: true)
    .cookie_secure(true)

    // HttpOnly cookie, not accessible via JavaScript (default: true)
    .cookie_http_only(true)

    // SameSite policy (default: Lax)
    .cookie_same_site(SameSite::Lax)
```

`SameSite` is `actix_web::cookie::SameSite`.

`parameter_name(..)` and `always_remember(..)` are kept for the application to read: `RememberMeServices` sees neither the form nor the checkbox, and `login_success` always returns a cookie.

## Login with Remember-Me

`LoginForm` comes with the `form-login` feature. `is_remember_me()` tells whether the box was checked; the login handler then adds the cookie of `login_success`:

```rust
use actix_security::http::security::{
    LoginForm, MemoryAuthenticator, PasswordCheckError, RememberMeServices, SessionAuthenticator,
    SessionConfig,
};
use actix_session::Session;
use actix_web::{web, HttpResponse};

async fn login(
    session: Session,
    form: web::Form<LoginForm>,
    users: web::Data<MemoryAuthenticator>,
    config: web::Data<SessionConfig>,
    remember_me: web::Data<RememberMeServices>,
) -> HttpResponse {
    let user = match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => user,
        // Too many password checks at once: this one was not made
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        // Wrong credentials, or a check that did not finish
        Ok(None) | Err(_) => return HttpResponse::Unauthorized().body("Invalid credentials"),
    };

    if SessionAuthenticator::login(&session, &user, &config).is_err() {
        return HttpResponse::InternalServerError().finish();
    }

    // Without the choice, remove a cookie left by an earlier login: it would
    // bring its own user back at the end of this session
    let cookie = if form.is_remember_me() {
        remember_me.login_success(&user)
    } else {
        remember_me.logout()
    };

    HttpResponse::Found()
        .cookie(cookie)
        .insert_header(("Location", "/dashboard"))
        .finish()
}
```

`users` and `config` come from the application data, as in [Session Authentication](../authentication/session-auth.md#complete-example). Behind `CsrfProtection`, also call `regenerate_token(&req)` after the login (see [CSRF Protection](./csrf-protection.md)). For other field names, see [Form Field Names](../authentication/session-auth.md#form-field-names).

## Auto-Login from Remember-Me Token

An `Authenticator` reads the user from the session or, without one, from the cookie. `find_user` stands for the lookup in your user store:

```rust
use actix_security::http::security::{
    Authenticator, RememberMeServices, SessionAuthenticator, SessionConfig, User,
};
use actix_session::SessionExt;
use actix_web::{dev::ServiceRequest, web};

struct RememberMeAuthenticator;

impl Authenticator for RememberMeAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let config = req.app_data::<web::Data<SessionConfig>>()?;
        let session = req.get_session();
        if let Some(user) = SessionAuthenticator::get_session_user(&session, config) {
            return Some(user);
        }

        // The closure loads the current user, with the stored password hash:
        // the token is checked against it. Return None for a disabled account.
        let remember_me = req.app_data::<web::Data<RememberMeServices>>()?;
        let cookie = req.cookie(remember_me.cookie_name())?;
        let user = remember_me.auto_login(cookie.value(), |username| find_user(username))?;

        SessionAuthenticator::login(&session, &user, config).ok()?;
        Some(user)
    }
}
```

Give it to `SecurityTransform::config_authenticator`, with the session middleware outside the transform.

Users returned by `auto_login` are marked as remember-me logins
(`User::is_remember_me()`). `SessionUser` keeps the mark when the user is
stored in the session. Use `isFullyAuthenticated()` to ask for a fresh login
before sensitive operations:

```rust
use actix_security::http::security::AuthenticatedUser;
use actix_security::pre_authorize;
use actix_web::{post, HttpResponse, Responder};

#[pre_authorize("isFullyAuthenticated()")]
#[post("/account/password")]
async fn change_password(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}
```

A remember-me user gets 403 here; send them to the login form. An
authenticator that restores remember-me logins without `auto_login` should
call `User::with_remember_me(true)` itself.

## Logout with Remember-Me

Remove the remember-me cookie on logout, or it opens a new session at the next request:

```rust
use actix_security::http::security::{RememberMeServices, SessionAuthenticator, SessionConfig};
use actix_session::Session;
use actix_web::{web, HttpResponse};

async fn logout(
    remember_me: web::Data<RememberMeServices>,
    config: web::Data<SessionConfig>,
    session: Session,
) -> HttpResponse {
    // End the session
    SessionAuthenticator::logout(&session, &config);

    // Clear remember-me cookie
    let removal_cookie = remember_me.logout();

    HttpResponse::Found()
        .cookie(removal_cookie)
        .insert_header(("Location", "/login"))
        .finish()
}
```

With form login, `FormLoginHandler::on_logout` removes the cookie once it knows its name. Give it the name, path and domain set on `RememberMeConfig`: a browser keeps the cookie when the domain or the path differ.

```rust
FormLoginConfig::new()
    .remember_me_cookie_name("remember-me")
    .remember_me_cookie_path("/")
    .remember_me_cookie_domain("example.com") // only if cookie_domain is set
```

## Token Format

The remember-me token contains:

```
base64(username:expiration:signature)
```

Where:
- `username`: The user's identifier
- `expiration`: Unix timestamp when token expires
- `signature`: HMAC-SHA256, keyed with the secret key, of the username, the
  expiration and the user's stored password hash

The secret key must be at least 32 bytes, generated from a CSPRNG and loaded
from the environment (`RememberMeConfig::new` panics on a shorter key).
Signatures are compared in constant time.

The token is signed, not encrypted: whoever has the cookie can read the username.

## HTML Form Example

```html
<form method="POST" action="/login">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">

    <label>
        <input type="checkbox" name="remember-me">
        Remember me for 14 days
    </label>

    <button type="submit">Login</button>
</form>
```

Behind `CsrfProtection`, the form also carries the [CSRF token](./csrf-protection.md).

## Revoking a Cookie

The library keeps no record of the cookies it issues. A token is accepted until one of these happens:

- it expires, after `token_validity_days`;
- the stored password hash of the user changes. This ends all the remember-me cookies of that user, on every device;
- the lookup given to `auto_login` returns no user, because the account was deleted or your lookup refuses it;
- the signing key changes. This ends the cookies of all users.

A logout removes the cookie from the browser that logs out. A copy of the cookie made before still works. The library cannot end one cookie among those of a user, list them, or detect that one was stolen, and it does not renew a token when it is used. There is no counterpart of Spring's `PersistentTokenBasedRememberMeServices`: an application that needs this has to store its own tokens and check them in its `Authenticator`, instead of using `RememberMeServices`.

## Example

[`examples/src/remember_me`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/remember_me) is a complete program: login, session opened from the cookie, page that needs the password, logout.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `RememberMeServices` | `RememberMeServices` |
| `RememberMeConfigurer` | `RememberMeConfig` |
| `TokenBasedRememberMeServices` | `RememberMeServices` |
| `PersistentTokenBasedRememberMeServices` | None, see [Revoking a Cookie](#revoking-a-cookie) |
| `.rememberMe().key()` | `RememberMeConfig::new(key)` |
| `.tokenValiditySeconds()` | `.token_validity_seconds()` |
| `.rememberMeParameter()` | `FormLoginConfig::remember_me_parameter()` |
| `RememberMeAuthenticationToken` | `User::is_remember_me()` |
| `isFullyAuthenticated()` / `isRememberMe()` | `isFullyAuthenticated()` / `isRememberMe()` |

## Security Considerations

1. **Strong Secret Key**: Use a cryptographically random key, at least 32 bytes
2. **Secure Cookies**: Keep `cookie_secure(true)`, the default, in production (HTTPS only)
3. **HttpOnly**: Keep `cookie_http_only(true)`, the default: scripts of the page cannot read the cookie
4. **Limited Scope**: Remember-me should not grant access to sensitive operations
5. **Stolen Cookie**: The token is not bound to a device or an address. A copy logs in until the token ends (see [Revoking a Cookie](#revoking-a-cookie))

## Best Practices

- Don't use remember-me for sensitive operations (payments, password changes)
- Tell users that changing the password ends their remember-me cookies on every device
- Monitor for suspicious remember-me usage patterns
- Consider shorter validity periods for higher security requirements
