# Form Login Example

This example demonstrates form-based login with CSRF protection using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["form-login", "csrf", "error-pages", "argon2"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
log = "0.4"
env_logger = "0.11"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- The default login page of the library (`LoginPage`), light and dark, with its messages after a refused login and a logout
- The error pages of the library (`ErrorPages`) for a browser that is refused, in the same style
- CSRF protection: the token is read from the hidden `_csrf` form field
- Session fixation protection and CSRF token regeneration on login
- Session invalidation on logout
- Sessions ended after 30 minutes without a request and 12 hours after the login
- Security headers of `SecurityHeaders::strict()`, with the CSS in a file of its own
- Password checks off the worker threads, at the same cost for an unknown user

## Running the Example

```bash
cargo run -p actix-security-examples --bin form_login
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Home page (redirects to `/login` when not logged in) |
| `/admin` | GET | Needs the role ADMIN |
| `/login` | GET | Login form page with the CSRF token |
| `/login` | POST | Process login (`_csrf` field required) |
| `/login?error` | GET | Login form with an error message |
| `/login?logout` | GET | Login form after a logout |
| `/logout` | POST | Invalidate the session (`_csrf` field required) |
| `/login.css` | GET | Style sheet of the login page, public |
| `/error.css` | GET | Style sheet of the error pages, public |
| `/style.css` | GET | Style sheet of the home page, public. It is `examples/src/style.css`, common to the examples |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

### Browser Testing

1. Navigate to `http://localhost:8080`
2. You'll be redirected to the login page
3. Enter credentials (admin/admin or user/user)
4. After successful login, you'll see the home page with a logout button
5. As `user`, open `http://localhost:8080/admin`: the "Access denied" page
6. Open the home page in two tabs. In the first, log out and log in again, then press Logout in the second: the "Page expired" page

### curl

```bash
# Fetch the login page: the session cookie and the CSRF token
curl -c cookies.txt -s http://localhost:8080/login | grep _csrf
# <input type="hidden" name="_csrf" value="...">

# Login with the token in the form body: 302 to /
curl -b cookies.txt -c cookies.txt -i -X POST http://localhost:8080/login \
  -d "username=admin&password=admin&_csrf=<token>"

# Without the token: 403, "CSRF token missing"
curl -i -X POST http://localhost:8080/login \
  -d "username=admin&password=admin"

# The same for a browser: 403, the "Page expired" page
curl -i -X POST http://localhost:8080/login -H "Accept: text/html" \
  -d "username=admin&password=admin"
```

### CSRF Protection

`LoginPage::render` writes the token that `CsrfProtection` put in the request extensions into a hidden field of the form. Without a token it answers 500.

## Code Overview

```rust
// Form login configuration
let config = FormLoginConfig::new()
    .login_page("/login")
    .login_processing_url("/login")
    .default_success_url("/")
    .failure_url("/login?error")
    .logout_url("/logout")
    .logout_success_url("/login?logout");
let login_page = LoginPage::new(&config)?.application_name("Form Login Example");
let error_pages = ErrorPages::new().application_name("Form Login Example").home_url("/")?;
let form_login = FormLoginHandler::new(config, SESSION_CONFIG.clone());

// Anonymous requests are sent to /login
fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .login_url("/login")
        .add_matcher("/admin", Access::new().roles(vec!["ADMIN"]))
}

App::new()
    // Public: outside the scope, and before it
    .service(style)
    .service(login_css) // page.stylesheet()
    .service(error_css) // error_pages.stylesheet()
    .service(
        // Reverse registration order: the session is loaded, the user is
        // read from it, then the CSRF token of a POST is checked
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(session_authenticator)
                    .config_authorizer(authorizer),
            )
            .wrap(session_middleware), // SessionMiddleware, see main.rs
    )
    .wrap(error_pages.clone())
    .wrap(SecurityHeaders::strict())

// In the GET /login handler
page.render(&req)

// In the POST /login handler: the check runs off the worker thread
match users.authenticate(&form.username, &form.password).await {
    // Stores the user (new session id), regenerates the CSRF token and
    // redirects
    Ok(Some(user)) => form_login.on_authentication_success(&req, &user, None),
    Ok(None) => form_login.on_authentication_failure(),
    // ... 503 when too many checks are running, see main.rs
}

// In the POST /logout handler: purges the session and redirects
form_login.on_logout(&session)
```

## Before Production

- Remove `cookie_secure(false)` and serve the application over HTTPS.
- Load the cookie key from a secret store. The example generates one at each start, which logs everyone out.
- Load the users from a store instead of writing them in the source.
- Nothing here limits the password guesses: see [security_complete](../security_complete/README.md).

## CSRF Token Usage

### In HTML Forms

```html
<form method="POST" action="/login">
    <input type="hidden" name="_csrf" value="{{ csrf_token }}">
    <!-- form fields -->
</form>
```

### In AJAX Requests

```javascript
fetch('/api/action', {
    method: 'POST',
    headers: {
        'X-CSRF-TOKEN': getCsrfToken()
    },
    body: JSON.stringify(data)
});
```

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .authorizeRequests()
                .anyRequest().authenticated()
            .and()
            .formLogin()
                .loginPage("/login")
                .loginProcessingUrl("/login")
                .defaultSuccessUrl("/")
                .failureUrl("/login?error")
            .and()
            .logout()
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout")
            .and()
            .csrf();
    }
}
```

## Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `login_page` | URL of login form | "/login" |
| `login_processing_url` | URL to submit login | "/login" |
| `default_success_url` | Redirect after success | "/" |
| `failure_url` | Redirect after failure | "/login?error" |
| `logout_url` | URL to submit logout | "/logout" |
| `logout_success_url` | Redirect after logout | "/login?logout" |
| `remember_me_cookie_name` | Remember-me cookie cleared on logout | none |

The example always redirects to `/` after a login. A saved request URL (`on_authentication_success(.., Some(url))` or `save_request`) is followed only if it is a local path: `//evil.example`, `https://evil.example` or `javascript:` targets fall back to `default_success_url`.

## Related Examples

- [Session Auth](../session_auth/README.md) - Session management basics
- [Security Headers](../security_headers/README.md) - Security headers
- [Security Complete](../security_complete/README.md) - All features combined
