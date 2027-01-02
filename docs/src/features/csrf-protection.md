# CSRF Protection

Cross-Site Request Forgery (CSRF) protection prevents attackers from tricking users into performing unwanted actions.

## Enabling CSRF Protection

Add the `csrf` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["csrf"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
```

## Basic Usage

```rust
use actix_security::http::security::{CsrfProtection, CsrfConfig};
use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_web::{App, HttpServer, cookie::Key};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let secret_key = Key::generate();

    HttpServer::new(move || {
        App::new()
            // Middlewares run in reverse registration order: register the
            // session middleware last so it wraps the CSRF middleware.
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                secret_key.clone(),
            ))
            // ... routes
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## How requests are checked

GET, HEAD, OPTIONS and TRACE are safe methods: the middleware generates a token if the session has none and lets the request through. Every other method (POST, PUT, PATCH, DELETE, and any custom method) must carry a token equal to the one in the session, or the middleware answers `403 Forbidden`. The comparison is constant time.

The token is looked up in this order:

1. the `X-CSRF-TOKEN` header;
2. the `_csrf` field of an `application/x-www-form-urlencoded` body no larger than 64 KiB. The body is buffered, inspected and handed back to the handler, so `web::Form` extractors keep working. Larger bodies and other content types (JSON, multipart) are not inspected; send the header instead;
3. the `_csrf` query parameter, only if `read_query_parameter(true)` was set. This is off by default because URLs end up in access logs, browser history and `Referer` headers.

## Configuration Options

```rust
use actix_security::http::security::{CsrfConfig, SessionCsrfTokenRepository};
use actix_web::http::Method;

CsrfConfig::new()
    // Name of the form field / query parameter (default: "_csrf")
    .parameter_name("_csrf")
    // Name of the HTTP header (default: "X-CSRF-TOKEN")
    .header_name("X-CSRF-TOKEN")
    // Methods that skip validation (default: GET, HEAD, OPTIONS, TRACE)
    .safe_methods(vec![Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE])
    // Paths exempt from validation: full-match regexes
    .ignore_path("/webhook")        // exactly /webhook
    .ignore_path("/api/public/.*")  // everything under /api/public/
    // Largest form body inspected for the token (default: 64 KiB)
    .max_form_body_size(64 * 1024)
    // Accept the token from the query string (default: false, discouraged)
    .read_query_parameter(false)
    // Where the token is stored (default: the session under "CSRF_TOKEN")
    .repository(SessionCsrfTokenRepository::new().session_key("CSRF_TOKEN"));
```

`ignore_path` patterns are anchored (`^(?:pattern)$`): `/webhook` does not exempt `/admin/webhook-delete` or `/webhook/x`. An invalid regex panics at startup instead of being dropped silently.

## Token in Forms

The middleware stores the current token in the request extensions as `CsrfToken`. Read it in the handler that renders the form and put it in a hidden field:

```rust
use actix_security::http::security::CsrfToken;
use actix_web::{HttpMessage, HttpRequest, HttpResponse, Responder};

async fn show_form(req: HttpRequest) -> impl Responder {
    let token = req
        .extensions()
        .get::<CsrfToken>()
        .map(|t| t.value().to_string())
        .unwrap_or_default();

    let html = format!(r#"
        <form method="POST" action="/submit">
            <input type="hidden" name="_csrf" value="{}">
            <button type="submit">Submit</button>
        </form>
    "#, token);

    HttpResponse::Ok().content_type("text/html").body(html)
}
```

## Token in AJAX Requests

For JavaScript requests, include the token in a header:

```javascript
// Get token from a meta tag rendered by the server
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;

fetch('/api/action', {
    method: 'POST',
    headers: {
        'Content-Type': 'application/json',
        'X-CSRF-TOKEN': csrfToken
    },
    body: JSON.stringify(data)
});
```

## Token regeneration after login

A token issued before login should not stay valid afterwards (an attacker who planted or read it before authentication could reuse it). `FormLoginHandler::on_authentication_success` regenerates it. If you write your own login handler, call `regenerate_token`:

```rust
use actix_security::http::security::csrf::regenerate_token;
use actix_web::HttpRequest;

async fn login(req: HttpRequest /* ... */) -> HttpResponse {
    // ... credentials checked, user stored in the session ...
    if regenerate_token(&req).is_err() {
        return HttpResponse::InternalServerError().finish();
    }
    HttpResponse::Found().insert_header(("Location", "/")).finish()
}
```

It also replaces the token on a path exempted with `ignore_path`, such as a callback an identity provider posts to. It returns `Ok(None)`, and replaces nothing, when no `CsrfProtection` middleware wraps the request.

## Token Repository

By default, tokens are stored in the session. Implement `CsrfTokenRepository` to store them elsewhere:

```rust
use actix_security::http::security::{CsrfError, CsrfToken, CsrfTokenRepository};
use actix_web::HttpRequest;

struct MyRepository;

impl CsrfTokenRepository for MyRepository {
    fn generate_token(&self) -> CsrfToken { /* ... */ }
    fn save_token(&self, req: &HttpRequest, token: &CsrfToken) -> Result<(), CsrfError> { /* ... */ }
    fn load_token(&self, req: &HttpRequest) -> Option<CsrfToken> { /* ... */ }
}

CsrfConfig::new().repository(MyRepository);
```

## Error Handling

A request without a valid token gets `403 Forbidden`, and nothing is written to its session. If the token cannot be saved to the session, the middleware answers `500 Internal Server Error` rather than serving a page whose form could never be submitted.

```rust
use actix_security::http::security::CsrfError;

// CsrfError variants:
CsrfError::MissingToken      // No token in request
CsrfError::InvalidToken      // Token is malformed
CsrfError::TokenMismatch     // Token doesn't match
CsrfError::StorageError(_)   // Session storage issue
```

A browser can get a page in place of the one-line `403`: see [Error Pages](./error-pages.md).

## When to Use CSRF Protection

- **Enable for**: Form submissions, state-changing operations driven by a browser session
- **Disable for**: APIs using token-based auth (JWT), webhooks, public endpoints (use `ignore_path`)

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `CsrfFilter` | `CsrfProtection` middleware |
| `CsrfToken` | `CsrfToken` |
| `CsrfTokenRepository` | `CsrfTokenRepository` trait |
| `HttpSessionCsrfTokenRepository` | `SessionCsrfTokenRepository` |
| `CsrfAuthenticationStrategy` | `regenerate_token` / `FormLoginHandler` |
| `.csrf().ignoringRequestMatchers()` | `.ignore_path()` |
| `.csrf().disable()` | Don't register the middleware |
