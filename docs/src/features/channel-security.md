# Channel Security

`ChannelSecurity` is a middleware that redirects a request to the scheme its path requires, usually plain HTTP to HTTPS.

The redirect is sent after the request arrived. Whatever that request carried in clear (a cookie not marked `Secure`, a form body) was already exposed. The middleware brings browsers to HTTPS; HSTS is what makes them stop using HTTP (see [Combining with Security Headers](#combining-with-security-headers)).

## Basic Usage

Channel security is always available (no feature flag needed):

```rust
use actix_security::http::security::{ChannelSecurity, ChannelSecurityConfig};
use actix_web::{App, HttpServer};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // HTTPS for every path; the health check is also served over plain HTTP
    let channel_security = ChannelSecurity::new(
        ChannelSecurityConfig::require_https_everywhere()
            .allow_http(&["/health"])
            .canonical_host("app.example.com"),
    );

    HttpServer::new(move || {
        App::new()
            .wrap(channel_security.clone())
            // ... routes
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

`ChannelSecurity::https_everywhere()` builds the same middleware without exceptions.

## Rules

A rule gives the requirement for a list of Ant-style patterns: `?` is one character, `*` any characters within a path segment, `**` any number of segments (`/admin/**` covers `/admin` too).

| Method | Requirement | Plain HTTP request | HTTPS request |
|--------|-------------|--------------------|---------------|
| `require_https(&[..])` | `ChannelRequirement::Secure` | Redirected to `https://` | Served |
| `allow_http(&[..])`, `allow_any(&[..])` | `ChannelRequirement::Any` | Served | Served |
| `require_http(&[..])` | `ChannelRequirement::Insecure` | Served | Redirected to `http://` |

Rules are checked in the order they were added and the first pattern that matches decides, so add an exception before the wider rule it belongs to. A path that matches no rule gets the default requirement: `Any` with `ChannelSecurityConfig::new()`, `Secure` with `ChannelSecurityConfig::require_https_everywhere()`, or the one set with `default_requirement(..)`.

```rust
use actix_security::http::security::{ChannelRequirement, ChannelSecurityConfig};

ChannelSecurityConfig::new()
    .require_https(&["/login", "/admin/**", "/api/*/sensitive"])
    .allow_http(&["/public/**"])
    .default_requirement(ChannelRequirement::Any)
```

Prefer `require_https_everywhere()` with a few `allow_http` exceptions to a list of paths to protect: a path that was forgotten is then redirected to HTTPS instead of being served in clear.

`require_http` redirects HTTPS requests to plain HTTP (Spring's `requiresInsecure()`). The client repeats the request without TLS, cookies not marked `Secure` included. To exempt a health check or an ACME challenge from HTTPS, use `allow_http`, which never redirects away from HTTPS.

Patterns are matched against the percent-decoded path. A path that is not in normal form (`//`, `/../`, `%2F` and the like) is answered with `400 Bad Request` before any rule is looked at.

A plus sign sent as `%2B` is the exception: the router keeps it encoded, while `web::Path` gives the handler a `+`. `require_https(&["/files/a+b"])` covers both spellings, even when an earlier rule exempts the `%2B` one. An exemption for `/files/a+b` does not cover `/files/a%2Bb`.

## Redirects

The redirect keeps the path and the query string:

- Request: `http://example.com/login?next=/dashboard`
- Response: `301 Moved Permanently`, `Location: https://example.com/login?next=/dashboard`

The status is 301 by default. After a 301 or a 302, browsers repeat a `POST` as a `GET`; 307 and 308 keep the method and the body.

```rust
use actix_web::http::StatusCode;

ChannelSecurityConfig::new().temporary_redirect();                 // 302
ChannelSecurityConfig::new().permanent_redirect_preserve_method(); // 308
ChannelSecurityConfig::new().redirect_status(StatusCode::TEMPORARY_REDIRECT); // 307
```

### Ports

Redirects go to the standard ports by default (443 for HTTPS, 80 for HTTP), which are left out of the URL. Set the pair your server listens on when it differs:

```rust
// http://localhost:8080/login -> https://localhost:8443/login
ChannelSecurityConfig::new()
    .require_https(&["/login"])
    .port_mapper(8080, 8443)
```

### Host

The host of the redirect comes from the `Host` header of the request. Set `canonical_host` to always redirect to your own host name:

```rust
ChannelSecurityConfig::require_https_everywhere()
    .canonical_host("app.example.com")
```

## Behind a Reverse Proxy

A request counts as HTTPS when the server accepted it on a TLS listener. The scheme of the request target (`GET https://example.com/login HTTP/1.1`) is ignored, since the client writes it.

When TLS ends at a proxy or a load balancer, the application only sees plain HTTP. Give the middleware the addresses of your proxies, so that it reads the scheme and the host from their `X-Forwarded-Proto` and `X-Forwarded-Host`:

```rust
use actix_security::http::security::{ChannelSecurityConfig, IpAddressMatcher};

ChannelSecurityConfig::require_https_everywhere()
    .trusted_proxies([IpAddressMatcher::new("10.0.0.5").expect("valid address")])
    .canonical_host("app.example.com")
```

These headers are ignored for any other peer, because a client can send them itself: `X-Forwarded-Proto: https` would skip the HTTPS requirement, and `X-Forwarded-Host` would make the redirect point to another host.

The proxy has to set `X-Forwarded-Proto` on every request. If the header has several values, the request counts as HTTPS only when all of them are `https`, so a proxy must replace the header rather than append `http` to it. The redirect goes to the last value of `X-Forwarded-Host`; keep `canonical_host` set, since many proxies pass on the `X-Forwarded-Host` of the client. `Forwarded` is not read.

`trust_proxy_headers(true)` is the older option. It reads the first value of `Forwarded`, `X-Forwarded-Proto` and `X-Forwarded-Host` whoever sent them. Use it only when every request goes through a proxy that overwrites these headers, and always with `canonical_host`. It has no effect when `trusted_proxies` is set.

## Conditional Channel Security

Apply channel security based on environment:

```rust
let config = if std::env::var("PRODUCTION").is_ok() {
    ChannelSecurityConfig::require_https_everywhere()
} else {
    // Development: no HTTPS requirement
    ChannelSecurityConfig::new()
};
```

## Combining with Security Headers

HSTS tells a browser to use HTTPS for every later request, so only its first visit goes through the redirect. `SecurityHeaders` does not send it by default:

```rust
use actix_security::http::security::{ChannelSecurity, SecurityHeaders};

App::new()
    .wrap(ChannelSecurity::https_everywhere())
    .wrap(SecurityHeaders::new().hsts(true, 31_536_000))
```

`SecurityHeaders::strict()` enables it too, with `includeSubDomains`. See [Security Headers](./security-headers.md).

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `requiresChannel()` | `ChannelSecurityConfig` |
| `.requiresSecure()` | `.require_https(&[..])` |
| `.requiresInsecure()` | `.require_http(&[..])` |
| `.requires("ANY_CHANNEL")` | `.allow_http(&[..])`, `.allow_any(&[..])` |
| `.anyRequest().requiresSecure()` | `ChannelSecurityConfig::require_https_everywhere()` |
| `PortMapper` | `.port_mapper(http_port, https_port)` |
| `ChannelDecisionManager` | `ChannelSecurity` middleware |

## Example: E-Commerce Security

```rust
ChannelSecurityConfig::new()
    // Authentication
    .require_https(&["/login", "/register", "/forgot-password"])
    // Account, payment and administration
    .require_https(&["/account/**", "/checkout/**", "/api/payments/**", "/admin/**"])
    // Catalogue pages are served on either scheme
    .allow_any(&["/products/**", "/search"])
```

## Best Practices

1. Require HTTPS for every path in production and list the exceptions.
2. Use `allow_http` for exceptions such as health checks. `require_http` downgrades HTTPS requests.
3. Send HSTS and mark session cookies `Secure`: a redirect does not protect the request that triggered it.
4. Set `canonical_host`, and name your reverse proxies with `trusted_proxies`.
5. Give API clients `https://` URLs. A client that follows the redirect has already sent its credentials in clear.
