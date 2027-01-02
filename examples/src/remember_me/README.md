# Remember-Me Example

This example adds a remember-me cookie to a session login. When the session is gone, the cookie opens a new one without the password.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["remember-me", "csrf", "argon2"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
log = "0.4"
env_logger = "0.11"
```

## Features

- Remember-me cookie valid for 14 days, set only when the user asks for it
- Altered and expired cookies refused
- A sensitive page that asks a remembered user for the password
- Logout that removes both cookies from the browser, protected by a CSRF token

## Running the Example

```bash
cargo run -p actix-security-examples --bin remember_me
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Authorization | Description |
|----------|--------|---------------|-------------|
| `/login` | POST | None | Check the credentials (JSON body) and create the session. `"remember_me": true` adds the cookie. Returns a CSRF token |
| `/logout` | POST | CSRF token | Remove the session and the remember-me cookie. `403` without the token |
| `/dashboard` | GET | Session or remember-me cookie | `401` without either. Returns the CSRF token of the session |
| `/account` | GET | Login with the password | `401` for an anonymous request, `403` for a remembered user |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

### Login

```bash
curl -c cookies.txt http://localhost:8080/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user","password":"user","remember_me":true}'

# Logged in with the password: both pages answer 200
curl -b cookies.txt http://localhost:8080/dashboard
curl -b cookies.txt http://localhost:8080/account
```

### Come Back Without the Session

A browser drops the session cookie when it closes and keeps the other one. Do the same with the file of curl:

```bash
grep -v "session-id" cookies.txt > remembered.txt

# 200, with "remembered": true
curl -b remembered.txt http://localhost:8080/dashboard

# 403: this page needs the password
curl -i -b remembered.txt http://localhost:8080/account
```

### Altered Cookie

```bash
# 401
curl -i -H "Cookie: remember-me=bm90OmE6dG9rZW4=" http://localhost:8080/dashboard
```

### Logout

```bash
# Without the CSRF token (403): the user stays logged in
curl -i -b cookies.txt -X POST http://localhost:8080/logout

TOKEN=$(curl -s -b cookies.txt http://localhost:8080/dashboard \
  | sed -n 's/.*"csrf_token":"\([^"]*\)".*/\1/p')
curl -b cookies.txt -c cookies.txt -X POST http://localhost:8080/logout \
  -H "X-CSRF-TOKEN: $TOKEN"

# 401
curl -i -b cookies.txt http://localhost:8080/dashboard
```

## Code Overview

The authenticator of the middleware reads the session first, then the cookie:

```rust
impl Authenticator for RememberMeAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        if let Some(user) = SessionAuthenticator::new(SESSION_CONFIG.clone()).get_user(req) {
            return Some(user);
        }

        let remember_me = req.app_data::<web::Data<RememberMeServices>>()?;
        let cookie = req.cookie(remember_me.cookie_name())?;
        // `None` for an altered or expired cookie
        let user = remember_me.auto_login(cookie.value(), find_user)?;

        // A new session: the next requests do not need the cookie.
        // `None` if it cannot be opened, see main.rs
        SessionAuthenticator::login(&req.get_session(), &user, &SESSION_CONFIG).ok()?;
        Some(user)
    }
}
```

The handlers set the cookie and remove it:

```rust
// In `login`, once the password is accepted. Without the choice, the cookie
// of an earlier login is removed: it would bring its own user back
let cookie = if credentials.remember_me {
    remember_me.login_success(&user)
} else {
    remember_me.logout()
};

// In `logout`: the session and the cookie
SessionAuthenticator::logout(&session, &SESSION_CONFIG);
HttpResponse::Ok().cookie(remember_me.logout())
```

`auto_login` marks the user as remembered, and the session keeps the mark. `isFullyAuthenticated()` refuses such a user:

```rust
#[pre_authorize("isFullyAuthenticated()")]
#[get("/account")]
async fn account(user: AuthenticatedUser) -> impl Responder { ... }
```

### CSRF Protection

`CsrfProtection` refuses a `POST` without the token of the session, `/login` aside:

```rust
.wrap(CsrfProtection::new(CsrfConfig::new().ignore_path("/login")))
```

`SameSite=Lax` is not enough for `/logout`. A form on another site can still post there without the cookies, and the answer would remove the remember-me cookie of the visitor.

A client has no token before its login. `/login` can do without because it takes JSON only: a page of another site cannot send that, as long as no CORS rule allows it. The login returns the token of the new session, and a remembered user gets one from `/dashboard`.

### The Cookie

It holds the username, the expiry date and a signature (HMAC-SHA256) of both and of the stored password hash. It is signed, not encrypted: whoever has it can read the username.

`auto_login` loads the user again. A changed password or a deleted account makes the cookie worthless, but does not end a session that is already open.

| Setting | Here | Why |
|---------|------|-----|
| `cookie_secure` | `false` | Local development over HTTP only. The default, `true`, keeps the cookie off plain HTTP |
| `cookie_http_only` | `true` | Scripts of the page cannot read it |
| `cookie_same_site` | `Lax` | Not sent with a `POST` from another site |
| `token_validity_days` | 14 | How long a stolen cookie works |

## Before Production

- Remove both `cookie_secure(false)` lines, for the session and for remember-me, and serve the application over HTTPS. Over plain HTTP, anyone on the network can copy a cookie that logs in for 14 days.
- Load the two keys from a secret store. The remember-me key is at least 32 random bytes, the same at each start and on each instance. The example generates new ones at each start, which forgets everyone.
- Load the users from a store. The example hashes the demo passwords again at each start, which also invalidates the cookies.
- A logout removes the two cookies from the browser, and ends no copy of them made before. With `CookieSessionStore` the state is in the session cookie: a copy works until a time limit ends it, 30 minutes without a request or 12 hours after the login here. The [security_complete](../security_complete/README.md) example shows the registry that ends these copies too. A copy of the remember-me cookie works until it expires or the password changes, whatever the session does.
- Ask for the password again before a sensitive operation, with `isFullyAuthenticated()`.
- With an HTML login form, remove `ignore_path("/login")` and put the token in the form, as [form_login](../form_login/README.md) does.
- Nothing here limits the password guesses: see [rate_limiting](../rate_limiting/README.md) and [account_locking](../account_locking/README.md).

## Spring Security Equivalent

```java
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/account").fullyAuthenticated()
            .anyRequest().authenticated())
        .formLogin(Customizer.withDefaults())
        .rememberMe(remember -> remember
            .key(rememberMeKey)
            .tokenValiditySeconds(14 * 24 * 60 * 60))
        .logout(Customizer.withDefaults());
    return http.build();
}
```

See [Remember-Me](../../../docs/src/features/remember-me.md) in the guide.

## Related Examples

- [Session Auth](../session_auth/README.md) - Session management
- [Form Login](../form_login/README.md) - Form-based login with CSRF
- [Security Complete](../security_complete/README.md) - The main protections combined
