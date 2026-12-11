# Form Login Example

This example demonstrates form-based login with CSRF protection using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.2", features = ["form-login", "csrf", "argon2"] }
actix-session = { version = "0.10", features = ["cookie-session"] }
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Features

- HTML form-based authentication
- CSRF protection: the token is read from the hidden `_csrf` form field
- Session fixation protection and CSRF token regeneration on login
- Session invalidation on logout
- Success/failure redirects restricted to local paths

## Running the Example

```bash
# From the project root
cargo run --bin form_login

# Or from the examples directory
cargo run -p actix-security-examples --bin form_login
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Home page (redirects to `/login` when not logged in) |
| `/login` | GET | Login form page with the CSRF token |
| `/login` | POST | Process login (`_csrf` field required) |
| `/login-error` | GET | Login form with an error message |
| `/logout` | POST | Invalidate the session (`_csrf` field required) |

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

### curl

```bash
# Fetch the login page: the session cookie and the CSRF token
curl -c cookies.txt -s http://localhost:8080/login | grep _csrf
# <input type="hidden" name="_csrf" value="...">

# Login with the token in the form body: 302 to /
curl -b cookies.txt -c cookies.txt -i -X POST http://localhost:8080/login \
  -d "username=admin&password=admin&_csrf=<token>"

# Without the token: 403
curl -b cookies.txt -i -X POST http://localhost:8080/login \
  -d "username=admin&password=admin"
```

### CSRF Protection

The login form includes a hidden CSRF token read from the request extensions:

```html
<form method="POST" action="/login">
    <input type="hidden" name="_csrf" value="generated-token-here">
    <input type="text" name="username" placeholder="Username">
    <input type="password" name="password" placeholder="Password">
    <button type="submit">Login</button>
</form>
```

## Code Overview

```rust
// Form login configuration
let form_login = FormLoginConfig::new()
    .login_page("/login")
    .login_processing_url("/login")
    .default_success_url("/")
    .failure_url("/login-error")
    .logout_url("/logout")
    .logout_success_url("/login");

let handler = FormLoginHandler::new(form_login, SessionConfig::new());

// CSRF middleware, registered before the session middleware so that the
// session wraps it
App::new()
    .wrap(CsrfProtection::new(CsrfConfig::new()))
    .wrap(SessionMiddleware::new(CookieSessionStore::default(), secret_key.clone()));

// In the POST /login handler: stores the user (new session id),
// regenerates the CSRF token and redirects
handler.on_authentication_success(&req, &user, None)

// In the POST /logout handler: purges the session and redirects
handler.on_logout(&session)
```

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
                .antMatchers("/admin/**").hasRole("ADMIN")
                .antMatchers("/dashboard/**").authenticated()
                .anyRequest().permitAll()
            .and()
            .formLogin()
                .loginPage("/login")
                .loginProcessingUrl("/login")
                .defaultSuccessUrl("/dashboard")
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

A saved request URL (`on_authentication_success(.., Some(url))` or `save_request`) is followed only if it is a local path: `//evil.example`, `https://evil.example` or `javascript:` targets fall back to `default_success_url`.

## Related Examples

- [Session Auth](../session_auth/README.md) - Session management basics
- [Security Headers](../security_headers/README.md) - Security headers
- [Security Complete](../security_complete/README.md) - All features combined
