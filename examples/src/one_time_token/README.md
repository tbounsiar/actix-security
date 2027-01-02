# One-Time Token Example

This example demonstrates a login without a password using the actix-security library: the user asks for a link, the application sends it, and the link logs in once.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["one-time-token", "form-login", "rate-limit", "error-pages"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
async-trait = "0.1"
serde = { version = "1", features = ["derive"] }
log = "0.4"
env_logger = "0.11"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- `OneTimeTokenService` with the in-memory store: tokens valid 5 minutes, used once, 3 live links for each user at most
- A delivery that prints the link to the console and builds it from a configured URL (`PUBLIC_URL`), never from the `Host` header
- One answer for every username: nothing tells whether the account exists
- A `GET` page that only shows a button: opening the link does not spend it
- `Referrer-Policy: no-referrer` and a `Cache-Control` with `no-store` on that page, whose address holds the token
- CSRF protection on both `POST` routes
- A rate limit for each client address on both `POST` routes
- The login ends in the session through `FormLoginHandler`: session fixation protection and CSRF token regeneration
- The error pages of the library (`ErrorPages`) for a browser that is refused

The delivery of the example is for a demo only. A link logs in: send it to the user by mail, and never write it to a log.

## Running the Example

```bash
cargo run -p actix-security-examples --bin one_time_token
```

The server will start at `http://localhost:8080`.

The links start with `PUBLIC_URL`, `http://localhost:8080` when it is not set.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Home page (redirects to `/login` when not logged in) |
| `/login` | GET | Form that asks for a link, with the CSRF token |
| `/login?error` | GET | The same form after a refused link |
| `/ott/generate` | POST | Asks for a link (`username` and `_csrf` fields); 5 requests a minute for each address |
| `/login/ott?token=...` | GET | The page the link opens: a button, and nothing is spent |
| `/login/ott` | POST | Logs in with the token (`token` and `_csrf` fields); 10 requests a minute for each address |
| `/logout` | POST | Invalidate the session (`_csrf` field required) |
| `/error.css` | GET | Style sheet of the error pages, public |
| `/style.css` | GET | Style sheet of the pages, public. It is `examples/src/style.css`, common to the examples |

## Test Users

| Username | Roles |
|----------|-------|
| admin | ADMIN, USER |
| user | USER |

## Testing

### Browser Testing

1. Navigate to `http://localhost:8080`
2. You'll be redirected to the login page
3. Enter `user` and press "Send me a link"
4. Copy the link the server printed (`Link for user: ...`) into the address bar
5. Reload the page: the button is still there
6. Press "Log in": the home page, with a logout button
7. Open the same link in a private window and press "Log in": the login page says that the link no longer works

### curl

```bash
# Fetch the login page: the session cookie and the CSRF token
curl -c cookies.txt -s http://localhost:8080/login | grep _csrf
# <input type="hidden" name="_csrf" value="...">

# Ask for a link with the token in the form body: 200,
# "If the account exists, a link has been sent"
curl -b cookies.txt -c cookies.txt -i -X POST http://localhost:8080/ott/generate \
  -d "username=user&_csrf=<csrf token>"
# The server prints: Link for user: http://localhost:8080/login/ott?token=<token>

# A name without account: 200 and the same page. The server prints nothing
curl -b cookies.txt -c cookies.txt -i -X POST http://localhost:8080/ott/generate \
  -d "username=nobody&_csrf=<csrf token>"

# Open the link, as many times as you like: 200, the page with the button,
# with "referrer-policy: no-referrer" and
# "cache-control: no-cache, no-store, must-revalidate"
curl -b cookies.txt -c cookies.txt -i "http://localhost:8080/login/ott?token=<token>"

# Press the button without the CSRF token: 403, "CSRF token missing"
curl -i -X POST http://localhost:8080/login/ott -d "token=<token>"

# Press the button: 302 to /
curl -b cookies.txt -c cookies.txt -i -X POST http://localhost:8080/login/ott \
  -d "token=<token>&_csrf=<csrf token>"

# The home page: 200, "Welcome, user!"
curl -b cookies.txt -i http://localhost:8080/

# The same link from another client: 200 for the page, with its own CSRF
# token, then 302 to /login?error for the button
curl -c other.txt -s "http://localhost:8080/login/ott?token=<token>" | grep _csrf
curl -b other.txt -c other.txt -i -X POST http://localhost:8080/login/ott \
  -d "token=<token>&_csrf=<other csrf token>"

# 5 requests for a link a minute from one address: 200 five times, then 429.
# The minute starts with the first request for a link: the two requests
# above count when they were made in it
for i in 1 2 3 4 5 6; do
  curl -b other.txt -s -o /dev/null -w '%{http_code}\n' -X POST \
    http://localhost:8080/ott/generate -d "username=nobody&_csrf=<other csrf token>"
done
```

The CSRF token of a session changes when it logs in: after the login, read the token again from the home page.

## Code Overview

```rust
// The link is built from a configured URL
pub struct ConsoleDelivery {
    public_url: String,
}

#[async_trait]
impl OneTimeTokenDelivery for ConsoleDelivery {
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        // Demo only: send a mail instead
        println!("Link for {}: {}", user.get_username(), self.link(token));
        Ok(())
    }
}

// Built once, before `HttpServer::new`: the workers share it
let service = web::Data::new(
    OneTimeTokenService::new(Users, InMemoryOneTimeTokenStore::new(), delivery)
        .lifetime(Duration::from_secs(5 * 60))
        .max_live_per_user(3),
);
let request_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(5));
let login_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(10));

App::new()
    .app_data(service.clone())
    .service(
        // Reverse registration order: the session is loaded, then the CSRF
        // token of a POST is checked
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(session_middleware) // SessionMiddleware, see main.rs
            // For a visitor who is not logged in: before the scope of
            // `SecurityTransform`, which lets an anonymous request reach
            // /login only
            .service(
                web::resource("/ott/generate")
                    .guard(guard::Post())
                    .wrap(request_limiter.clone())
                    .to(request_link),
            )
            .service(link_page) // GET /login/ott
            .service(
                web::resource("/login/ott")
                    .guard(guard::Post())
                    .wrap(login_limiter.clone())
                    .to(login_with_link),
            )
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(session_authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(index)
                    .service(login_page)
                    .service(logout),
            ),
    )
    .wrap(error_pages.clone())
    .wrap(SecurityHeaders::strict())

// In the POST /ott/generate handler: returns at once, says nothing
service.request(&form.username);

// In the GET /login/ott handler: a button, the token is not looked at
let headers = response.headers_mut();
headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));

// In the POST /login/ott handler
match service.consume(&form.token, client_address(&req)).await {
    // Stores the user (new session id), regenerates the CSRF token and
    // redirects
    Ok(user) => form_login.on_authentication_success(&req, &user, None),
    Err(_) => form_login.on_authentication_failure(),
}
```

## Before Production

- Replace `ConsoleDelivery` by one that sends a mail, with a timeout, and keep the link out of the logs.
- Set the public URL of the application in its configuration. Never build the link from the `Host` header.
- Remove `cookie_secure(false)` and serve the application over HTTPS: the link carries the token.
- Load the cookie key from a secret store. The example generates one at each start, which logs everyone out.
- With several instances, give the service a store they share: see the [guide](../../../docs/src/authentication/one-time-token.md#a-store-of-your-own).
- Behind a reverse proxy, give its addresses to both rate limiters with `trusted_proxies`, and read the client address of `consume` with `resolve_client_address`: see [rate_limiting](../rate_limiting/README.md).

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .oneTimeTokenLogin(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    OneTimeTokenGenerationSuccessHandler linkSender() {
        // Sends the link, then redirects to the "check your mail" page
        return new MailLinkSender();
    }
}
```

## Related Examples

- [Form Login](../form_login/README.md) - Login with a password
- [Rate Limiting](../rate_limiting/README.md) - Limits by address and by user
- [Security Complete](../security_complete/README.md) - All features combined
