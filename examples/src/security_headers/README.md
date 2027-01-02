# Security Headers Example

This example demonstrates security headers middleware using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = "0.10"  # Security headers are always available (no feature flag needed)
serde_json = "1"
env_logger = "0.11"
```

## Features

- Content Security Policy (CSP)
- X-Frame-Options (Clickjacking protection)
- X-Content-Type-Options (MIME sniffing protection)
- Strict-Transport-Security (HSTS)
- Referrer-Policy
- Permissions-Policy
- Cache-Control

## Running the Example

```bash
cargo run -p actix-security-examples --bin security_headers
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `/` | JSON message, with all headers |
| `/api/data` | API endpoint, same headers |

## Testing

### Check Response Headers

```bash
# View all response headers
curl -s -o /dev/null -D - http://localhost:8080/

# Expected headers:
# X-Frame-Options: DENY
# X-Content-Type-Options: nosniff
# X-XSS-Protection: 0
# Content-Security-Policy: default-src 'self'; img-src 'self' https://images.example.com; ...
# Strict-Transport-Security: max-age=31536000; includeSubDomains
# Referrer-Policy: no-referrer
# Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
# Cache-Control: no-cache, no-store, must-revalidate
```

### Browser DevTools

1. Open Chrome/Firefox DevTools (F12)
2. Go to Network tab
3. Navigate to `http://localhost:8080`
4. Click on the request
5. View "Response Headers" section

## Code Overview

```rust
use actix_security::http::security::headers::{FrameOptions, ReferrerPolicy, SecurityHeaders};

// The example: strict security headers, with two of them replaced. A policy
// replaces the one of the preset whole.
let headers = SecurityHeaders::strict()
    .content_security_policy(
        "default-src 'self'; img-src 'self' https://images.example.com; object-src 'none'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    )
    .permissions_policy("geolocation=(), camera=(), microphone=(), payment=()");

// Or choose each header
let headers = SecurityHeaders::new()
    .frame_options(FrameOptions::Deny)
    .content_security_policy(
        "default-src 'self'; script-src 'self' https://trusted.cdn.com; \
         img-src 'self' data: https:; object-src 'none'; \
         base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    )
    .hsts(true, 31_536_000)
    .hsts_include_subdomains(true)
    .referrer_policy(ReferrerPolicy::StrictOriginWhenCrossOrigin)
    .permissions_policy("camera=(), microphone=(), geolocation=(self)");

// Apply to app
App::new()
    // Registered last when there are other middlewares, so that their
    // responses carry the headers too
    .wrap(headers)
```

## Security Headers Explained

### X-Frame-Options

Prevents clickjacking by controlling if the page can be embedded in iframes.

| Value | Description |
|-------|-------------|
| `DENY` | Never allow framing |
| `SAMEORIGIN` | Only allow same-origin framing |
| `ALLOW-FROM url` | Allow specific origin (deprecated) |

### Content-Security-Policy

Controls which resources the browser can load.

```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' https://trusted.cdn.com;
  img-src 'self' data: https:;
  connect-src 'self' https://api.example.com;
  object-src 'none';
  base-uri 'none';
  frame-ancestors 'none';
  form-action 'self'
```

This policy refuses inline scripts and styles. Serve them from a URL instead of adding `'unsafe-inline'`, which gives up most of the protection against injected markup; the [form_login](../form_login/README.md) example does that for its CSS.

### Strict-Transport-Security (HSTS)

Forces HTTPS connections. Browsers ignore the header over plain HTTP, so it has no effect on `http://localhost:8080`.

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

### Referrer-Policy

Controls referrer information sent with requests.

| Value | Description |
|-------|-------------|
| `no-referrer` | Never send referrer |
| `strict-origin-when-cross-origin` | Send origin for cross-origin requests |
| `same-origin` | Only send for same-origin requests |

### Permissions-Policy

Controls browser features.

```
Permissions-Policy: camera=(), microphone=(), geolocation=(self)
```

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {
    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http
            .headers()
                .frameOptions().deny()
                .contentTypeOptions()
                .and()
                .contentSecurityPolicy("default-src 'self'")
                .and()
                .httpStrictTransportSecurity()
                    .maxAgeInSeconds(31536000)
                    .includeSubDomains(true)
                .and()
                .referrerPolicy(ReferrerPolicy.NO_REFERRER)
                .and()
                .permissionsPolicy(policy -> policy.policy("geolocation=(), camera=(), microphone=(), payment=()"));
    }
}
```

## Preset Configurations

| Preset | Description |
|--------|-------------|
| `SecurityHeaders::new()`, `SecurityHeaders::default()` | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `X-XSS-Protection: 0`, `Referrer-Policy: strict-origin-when-cross-origin` |
| `SecurityHeaders::strict()` | The same with `Referrer-Policy: no-referrer`, plus HSTS, `Content-Security-Policy`, `Permissions-Policy` and `Cache-Control` |

See the [Security Headers](../../../docs/src/features/security-headers.md) page of the guide for the exact values and for the pages the strict policy breaks.

## Related Examples

- [Security Complete](../security_complete/README.md) - All features combined
- [Form Login](../form_login/README.md) - Pages that fit the strict policy
