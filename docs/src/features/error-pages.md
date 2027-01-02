# Error Pages

By default, a browser that is refused gets an empty page or one line of text. The `ErrorPages` middleware shows a small HTML page in its place, in the style of the [default login page](../authentication/login-page.md): light and dark, without a script. It works under `SecurityHeaders::strict()`.

## Feature Flag

```toml
[dependencies]
actix-security = { version = "0.10", features = ["error-pages"] }
```

The feature has no dependency. It is part of `full`, not of the default features.

## Setup

```rust
use actix_security::http::security::ErrorPages;
use actix_web::{get, web, HttpResponse};

#[get("/error.css")]
async fn error_css(pages: web::Data<ErrorPages>) -> HttpResponse {
    pages.stylesheet()
}

let pages = ErrorPages::new()
    .application_name("Riverside Library")
    .home_url("/")?;

App::new()
    .app_data(web::Data::new(pages.clone()))
    // Public: no login, no rate limit
    .service(error_css)
    .service(
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer),
            )
            .wrap(session_middleware)
            .wrap(rate_limiter)
            .service(home),
    )
    .wrap(pages.clone())
    .wrap(SecurityHeaders::strict())
```

### Order of the middlewares

Actix runs the last registered middleware first. Register `ErrorPages` after the middlewares whose answers it replaces, and before `SecurityHeaders`, so that the pages carry the security headers.

A middleware that adds a default `Content-Type`, such as `DefaultHeaders::add_content_type`, goes after `ErrorPages` too. Registered before it, it turns the pages off: see [Answers of your application](#answers-of-your-application).

### Stylesheet route

Register `/error.css` outside the scope that `SecurityTransform` and the rate limiter wrap, and before it.

- Behind `SecurityTransform`, an anonymous visitor gets a redirect to the login page in place of the stylesheet.
- Behind the rate limiter, the stylesheet of the 429 page is refused too.

The same goes for the logo.

## Which Answers

| Answer | Page |
|--------|------|
| 403 of a URL rule, of a security macro, or `AuthError::Forbidden` from a handler | Access denied |
| 403 of `CsrfProtection`, token missing or wrong | Page expired |
| 429 of `RateLimiter`, without a custom `error_response` | Too many requests |
| 503 of `SecurityTransform`, when the credentials could not be checked | Temporarily unavailable |

The status and the headers stay, `Retry-After` and `X-RateLimit-*` included. A page has `Cache-Control: no-store`.

There is no page for a 401: it would hide the password prompt of the browser. The 400 of the request firewall and the errors of API keys and WebSockets have none either.

Nothing from the request is written into a page, and no text names a role, a rule or a limit.

### Answers of your application

A 403, 429 or 503 that your application makes itself is never replaced.

If one of your middlewares rewrites the body of an answer of the table, set a `Content-Type` on it. The library sends these answers without one, and `ErrorPages` leaves alone an answer that has one. Without it, the page replaces your body.

## Which Clients

A client gets the page if its `Accept` header names `text/html` or `application/xhtml+xml`, with a quality above 0. If it sends `Sec-Fetch-Mode`, the value must be `navigate`. Browsers do both when they open a page or send a form.

`*/*` alone is not enough: `curl` and `fetch()` send it. They get the same body as without the middleware.

```bash
# The one-line answer
curl -i -X POST http://localhost:8080/login

# The page
curl -i -X POST -H "Accept: text/html" http://localhost:8080/login
```

All these answers have `Vary: Accept, Sec-Fetch-Mode`, so that a cache keeps the two versions apart.

## From a Handler

`render` gives the same pages for a refusal that your handler decides, such as a login while too many password checks are running:

```rust
use actix_security::http::security::ErrorPage;

Err(PasswordCheckError::Overloaded) => {
    let mut response = pages.render(ErrorPage::Unavailable, &req);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}
```

The status is the one of the page. A client that does not ask for HTML gets it with an empty body. `render` adds no `Retry-After`: it does not know the delay.

The [`form_login`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/form_login) example does this, and shows the pages for a 403.

## Customization

```rust
use actix_security::http::security::{
    ErrorPageColors, ErrorPageTexts, ErrorPages, ErrorPagesError,
};

fn error_pages() -> Result<ErrorPages, ErrorPagesError> {
    Ok(ErrorPages::new()
        .application_name("Bibliothèque")
        .logo("/logo.svg", "Bibliothèque")?
        .home_url("/")?
        .lang("fr")
        .texts(
            ErrorPageTexts::new()
                .access_denied("Accès refusé", "Vous n'avez pas accès à cette page.")
                .page_expired(
                    "Page expirée",
                    "Cette page est restée ouverte trop longtemps. Revenez en arrière, \
                     rechargez-la et réessayez.",
                )
                .too_many_requests("Trop de requêtes", "Attendez un peu avant de réessayer.")
                .unavailable(
                    "Service indisponible",
                    "Le service ne peut pas répondre pour le moment. Réessayez dans \
                     quelques minutes.",
                )
                .home_link("Aller à l'accueil"),
        )
        // Accent, accent under the pointer, text on them
        .light_colors(ErrorPageColors::new("#1f7a45", "#175c34", "#ffffff")?)
        .dark_colors(ErrorPageColors::new("#6cc08b", "#8dd0a5", "#10202f")?))
}
```

- There is no link unless `home_url` is set.
- `logo` takes the text to use when there is no application name. With one, the logo is decorative and screen readers skip it.
- `direction(TextDirection::RightToLeft)` is for languages written from right to left.
- `stylesheet_url("/static/error.css")?` changes the link in the page. Register the route at the same URL.
- Texts are escaped: markup in them is shown as it is.
- Colours are written `#rrggbb`. The contrast is not checked: keep at least 4.5:1 between the text and both accents.
- The logo, the stylesheet and the home URL are paths of the same origin, such as `/logo.svg`. Another URL is an error.

Build the pages at startup, so that a wrong value stops the application there.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `exceptionHandling().accessDeniedPage(..)` | `ErrorPages` middleware |
| `AccessDeniedHandler` | `ErrorPages`, `ErrorPages::render` in a handler |
