# Remember-Me Authentication

Remember-me authentication allows users to stay logged in across browser sessions using a persistent token stored in a cookie.

## Enabling Remember-Me

Add the `remember-me` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.7", features = ["remember-me"] }
```

Note: The `remember-me` feature automatically enables the `session` feature.

## Basic Usage

```rust
use actix_security::http::security::{RememberMeServices, RememberMeConfig};
use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_web::{App, HttpServer, cookie::Key};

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
            // Configure with SecurityTransform
            // ...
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

    // Secure cookie (HTTPS only)
    .cookie_secure(true)

    // HttpOnly cookie (not accessible via JavaScript)
    .cookie_http_only(true)

    // SameSite policy
    .cookie_same_site(SameSite::Lax)
```

## Login with Remember-Me

When processing login, check if the user wants to be remembered:

```rust
use actix_security::http::security::RememberMeServices;
use actix_web::{web, HttpResponse, HttpRequest};

async fn login(
    form: web::Form<LoginForm>,
    remember_me: web::Data<RememberMeServices>,
    req: HttpRequest,
) -> HttpResponse {
    // Authenticate user
    if let Some(user) = authenticate(&form.username, &form.password) {
        // Create session
        create_session(&user);

        // If remember-me checkbox was checked
        if form.remember_me {
            // Generate and set remember-me cookie
            let cookie = remember_me.create_token(&user);

            HttpResponse::Found()
                .cookie(cookie)
                .insert_header(("Location", "/dashboard"))
                .finish()
        } else {
            HttpResponse::Found()
                .insert_header(("Location", "/dashboard"))
                .finish()
        }
    } else {
        HttpResponse::Unauthorized().body("Invalid credentials")
    }
}

#[derive(serde::Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    remember_me: bool,
}
```

## Auto-Login from Remember-Me Token

Check for remember-me token on requests:

```rust
use actix_security::http::security::RememberMeServices;

async fn check_remember_me(
    remember_me: web::Data<RememberMeServices>,
    session: Session,
    req: HttpRequest,
) -> Option<User> {
    // Check if already logged in
    if let Some(user) = session.get::<User>("user").ok().flatten() {
        return Some(user);
    }

    // Try to authenticate from remember-me cookie. The lookup closure loads
    // the current user so the token is checked against the current password
    // hash: a password change invalidates outstanding tokens.
    let cookie = req.cookie(remember_me.cookie_name())?;
    if let Some(user) = remember_me.auto_login(cookie.value(), |username| find_user(username)) {
        // Create new session
        session.insert("user", &user).ok();
        return Some(user);
    }

    None
}
```

Users returned by `auto_login` are marked as remember-me logins
(`User::is_remember_me()`). `SessionUser` keeps the mark when the user is
stored in the session. Use `isFullyAuthenticated()` to ask for a fresh login
before sensitive operations:

```rust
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

Clear the remember-me cookie on logout:

```rust
async fn logout(
    remember_me: web::Data<RememberMeServices>,
    session: Session,
) -> HttpResponse {
    // Clear session
    session.purge();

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

## HTML Form Example

```html
<form method="POST" action="/login">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">

    <label>
        <input type="checkbox" name="remember_me" value="true">
        Remember me for 14 days
    </label>

    <button type="submit">Login</button>
</form>
```

## Token Repository

For persistent token storage (more secure):

```rust
use actix_security::http::security::{
    PersistentRememberMeServices,
    PersistentTokenRepository,
};

// Implement your own token repository
struct DatabaseTokenRepository { /* ... */ }

impl PersistentTokenRepository for DatabaseTokenRepository {
    fn create_token(&self, username: &str) -> RememberMeToken;
    fn get_token(&self, series: &str) -> Option<RememberMeToken>;
    fn update_token(&self, series: &str, token_value: &str, last_used: DateTime);
    fn remove_user_tokens(&self, username: &str);
}

let remember_me = PersistentRememberMeServices::new(
    DatabaseTokenRepository::new(db_pool),
    "secret-key",
);
```

## Example

[`examples/src/remember_me`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/remember_me) is a complete program: login, session opened from the cookie, page that needs the password, logout.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `RememberMeServices` | `RememberMeServices` |
| `RememberMeConfigurer` | `RememberMeConfig` |
| `TokenBasedRememberMeServices` | `RememberMeServices` (default) |
| `PersistentTokenBasedRememberMeServices` | `PersistentRememberMeServices` |
| `PersistentTokenRepository` | `PersistentTokenRepository` trait |
| `.rememberMe().key()` | `.key()` |
| `.tokenValiditySeconds()` | `.validity_seconds()` |
| `RememberMeAuthenticationToken` | `User::is_remember_me()` |
| `isFullyAuthenticated()` / `isRememberMe()` | `isFullyAuthenticated()` / `isRememberMe()` |

## Security Considerations

1. **Strong Secret Key**: Use a cryptographically random key, at least 32 bytes
2. **Secure Cookies**: Enable `secure(true)` in production (HTTPS only)
3. **HttpOnly**: Always use `http_only(true)` to prevent XSS attacks
4. **Token Rotation**: Consider using persistent tokens with rotation for better security
5. **Limited Scope**: Remember-me should not grant access to sensitive operations
6. **Session Binding**: Optionally bind remember-me tokens to additional factors (IP, user-agent)

## Best Practices

- Don't use remember-me for sensitive operations (payments, password changes)
- Provide users a way to invalidate all remember-me tokens (logout everywhere)
- Monitor for suspicious remember-me usage patterns
- Consider shorter validity periods for higher security requirements
