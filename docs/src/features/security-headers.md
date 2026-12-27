# Security Headers

Protect your application with HTTP security headers middleware.

## Overview

`SecurityHeaders` middleware adds security headers to all responses. Which ones depends on where the configuration starts:

| Header | Role | `default()`, `new()` | `strict()` |
|--------|------|----------------------|------------|
| X-Content-Type-Options | Prevents MIME sniffing | `nosniff` | `nosniff` |
| X-Frame-Options | Protects against clickjacking | `DENY` | `DENY` |
| X-XSS-Protection | Turns off the XSS filter of old browsers | `0` | `0` |
| Referrer-Policy | Controls referrer information | `strict-origin-when-cross-origin` | `no-referrer` |
| Content-Security-Policy | Controls resource loading | not sent | see [below](#strict-configuration) |
| Strict-Transport-Security | Enforces HTTPS | not sent | one year, subdomains included |
| Permissions-Policy | Controls browser features | not sent | no geolocation, microphone, camera |
| Cache-Control | Controls caching behavior | not sent | `no-cache, no-store, must-revalidate` |

## Quick Start

```rust
use actix_security::http::security::SecurityHeaders;

App::new()
    .wrap(SecurityHeaders::default())
    .service(/* ... */)
```

## Default Configuration

```rust
SecurityHeaders::default()
```

Adds these headers:
```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 0
Referrer-Policy: strict-origin-when-cross-origin
```

It sends neither `Strict-Transport-Security` nor `Content-Security-Policy`. The first commits the host to HTTPS for the time it states, the second depends on what your pages load. Set both yourself, or start from `strict()`.

## Strict Configuration

```rust
SecurityHeaders::strict()
```

Adds these headers:
```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 0
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), microphone=(), camera=()
Cache-Control: no-cache, no-store, must-revalidate
```

The policy is meant for an application whose pages load everything from their own origin. It refuses:

- inline scripts and inline styles (`<script>` and `<style>` blocks, `style="..."` attributes);
- anything loaded from another origin, and plugins (`object-src 'none'`);
- the `<base>` element (`base-uri 'none'`), which Angular applications use: `base-uri 'self'` allows it;
- being framed by any page (`frame-ancestors 'none'`). Browsers ignore `X-Frame-Options` when this directive is there, so `strict().frame_options(FrameOptions::SameOrigin)` does not allow framing: change the policy too;
- a form sent to another origin (`form-action 'self'`). Chromium also applies it to the redirects that follow, so a login form answered by a redirect to an external identity provider is blocked: add the origin of the provider.

`content_security_policy` replaces the whole policy, it does not add to it. Start from the strict one and change the directive your pages need:

```rust
SecurityHeaders::strict()
    .content_security_policy(
        "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
```

## Custom Configuration

### X-Frame-Options

Protect against clickjacking:

```rust
use actix_security::http::security::headers::FrameOptions;

// Block all framing (default)
SecurityHeaders::new().frame_options(FrameOptions::Deny)

// Allow same origin
SecurityHeaders::new().frame_options(FrameOptions::SameOrigin)

// Disable header
SecurityHeaders::new().frame_options(FrameOptions::Disabled)
```

### Content-Security-Policy

Control resource loading:

```rust
// Basic policy
SecurityHeaders::new()
    .content_security_policy("default-src 'self'")

// More permissive
SecurityHeaders::new()
    .content_security_policy("default-src 'self'; img-src *; script-src 'self' cdn.example.com")

// Complex policy
SecurityHeaders::new()
    .content_security_policy(
        "default-src 'self'; \
         script-src 'self' 'unsafe-inline' cdn.example.com; \
         style-src 'self' 'unsafe-inline'; \
         img-src 'self' data: https:; \
         font-src 'self' fonts.gstatic.com; \
         connect-src 'self' api.example.com"
    )
```

`base-uri`, `form-action` and `frame-ancestors` do not fall back to `default-src`. A policy that does not name them restricts nothing there.

### Strict-Transport-Security (HSTS)

Enforce HTTPS:

```rust
// Enable with 1 year max-age
SecurityHeaders::new().hsts(true, 31536000)

// With subdomains
SecurityHeaders::new()
    .hsts(true, 31536000)
    .hsts_include_subdomains(true)

// With preload (for HSTS preload list)
SecurityHeaders::new()
    .hsts(true, 31536000)
    .hsts_include_subdomains(true)
    .hsts_preload(true)
```

> **Warning**: Only enable HSTS preload if you're committed to HTTPS forever. It's difficult to reverse.

### Referrer-Policy

Control referrer information:

```rust
use actix_security::http::security::headers::ReferrerPolicy;

// No referrer (maximum privacy)
SecurityHeaders::new().referrer_policy(ReferrerPolicy::NoReferrer)

// Same origin only
SecurityHeaders::new().referrer_policy(ReferrerPolicy::SameOrigin)

// Strict origin when cross-origin (default)
SecurityHeaders::new().referrer_policy(ReferrerPolicy::StrictOriginWhenCrossOrigin)

// No referrer when downgrade
SecurityHeaders::new().referrer_policy(ReferrerPolicy::NoReferrerWhenDowngrade)
```

### Permissions-Policy

Control browser features:

```rust
// Disable geolocation, microphone, camera
SecurityHeaders::new()
    .permissions_policy("geolocation=(), microphone=(), camera=()")

// Allow geolocation for self only
SecurityHeaders::new()
    .permissions_policy("geolocation=(self), microphone=(), camera=()")
```

### Cache-Control

Control caching:

```rust
// No caching (for sensitive data)
SecurityHeaders::new()
    .cache_control("no-cache, no-store, must-revalidate")

// Private caching
SecurityHeaders::new()
    .cache_control("private, max-age=3600")
```

### Invalid Values

A header value cannot hold a line break or another control character. With such a value the application panics when it starts, and the message names the header. To report the error yourself, for a policy read from a configuration file for example, check it first:

```rust
let headers = SecurityHeaders::new()
    .content_security_policy(policy_from_configuration);
if let Err(error) = headers.validate() {
    eprintln!("configuration: {error}");
    std::process::exit(1);
}
```

`validate` checks the form of the values, not what the policies say.

## Complete Example

```rust
use actix_web::{get, App, HttpServer, HttpResponse, Responder};
use actix_security::http::security::SecurityHeaders;
use actix_security::http::security::headers::{FrameOptions, ReferrerPolicy};

#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().body("Hello!")
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .wrap(
                SecurityHeaders::new()
                    .frame_options(FrameOptions::SameOrigin)
                    .content_security_policy("default-src 'self'; img-src *")
                    .hsts(true, 31536000)
                    .hsts_include_subdomains(true)
                    .referrer_policy(ReferrerPolicy::StrictOriginWhenCrossOrigin)
                    .permissions_policy("geolocation=(), microphone=(), camera=()")
                    .cache_control("no-cache")
            )
            .service(index)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Middleware Order

Actix runs the last registered middleware first. Register `SecurityHeaders` last, so that the responses of the other middlewares (a 401, a redirect to the login page, a 429) go through it:

```rust
App::new()
    .wrap(SecurityTransform::new()     // Handles auth
        .config_authenticator(/* ... */)
        .config_authorizer(/* ... */))
    .wrap(RateLimiter::for_api())
    .wrap(SecurityHeaders::default())  // Outermost: sees every response
    .service(/* ... */)
```

Some middlewares, `RateLimiter` among them, answer with an error rather than a response. `SecurityHeaders` leaves the error, its status and its body unchanged and adds the headers when the response is made from it. A middleware registered after `SecurityHeaders` still receives the same error.

## Testing

```rust
use actix_web::{test, App, http::StatusCode};

#[actix_web::test]
async fn test_security_headers() {
    let app = test::init_service(
        App::new()
            .wrap(SecurityHeaders::default())
            .service(test_endpoint)
    ).await;

    let req = test::TestRequest::get().uri("/test").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);

    let headers = resp.headers();
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
}
```

## Spring Security Comparison

**Spring Security:**
```java
http.headers(headers -> headers
    .frameOptions(frame -> frame.deny())
    .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'"))
    .httpStrictTransportSecurity(hsts -> hsts
        .maxAgeInSeconds(31536000)
        .includeSubDomains(true))
    .referrerPolicy(referrer -> referrer
        .policy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
);
```

**Actix Security:**
```rust
SecurityHeaders::new()
    .frame_options(FrameOptions::Deny)
    .content_security_policy("default-src 'self'")
    .hsts(true, 31536000)
    .hsts_include_subdomains(true)
    .referrer_policy(ReferrerPolicy::StrictOriginWhenCrossOrigin)
```

## Security Recommendations

| Header | Recommended Value | Notes |
|--------|-------------------|-------|
| X-Content-Type-Options | `nosniff` | Always enable |
| X-Frame-Options | `DENY` or `SAMEORIGIN` | Prevent clickjacking |
| Content-Security-Policy | App-specific | Start strict, relax as needed |
| Strict-Transport-Security | `max-age=31536000` | Only for HTTPS sites |
| Referrer-Policy | `strict-origin-when-cross-origin` | Balance privacy/functionality |
| Permissions-Policy | Disable unused features | Camera, mic, geolocation |
