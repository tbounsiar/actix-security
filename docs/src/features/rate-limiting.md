# Rate Limiting

Rate limiting protects your application from brute-force attacks, denial-of-service (DoS) attempts, and excessive API usage.

## Enabling Rate Limiting

Add the `rate-limit` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["rate-limit"] }
```

## Basic Usage

```rust
use actix_security::http::security::{RateLimiter, RateLimitConfig};
use actix_web::{App, HttpServer};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let rate_limiter = RateLimiter::new(
        RateLimitConfig::new()
            .requests_per_minute(60)
    );

    HttpServer::new(move || {
        App::new()
            .wrap(rate_limiter.clone())
            // ... routes
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Configuration Options

```rust
RateLimitConfig::new()
    // Maximum requests per window
    .max_requests(100)

    // Time window
    .window(Duration::from_secs(60))

    // Shorthand for requests_per_minute
    .requests_per_minute(60)

    // Burst capacity (for token bucket)
    .burst_size(10)

    // Algorithm selection
    .algorithm(RateLimitAlgorithm::SlidingWindow)

    // Add rate limit headers to response
    .add_headers(true)

    // Exclude paths (Ant patterns: "/health" is exact, "/static/**" a subtree)
    .exclude_paths(vec!["/health", "/static/**"])

    // Maximum number of keys kept in memory (default: 100_000)
    .max_entries(100_000)
```

`window` must be greater than zero and `max_entries` greater than zero; the builder panics otherwise.

## Client IP and proxies

By default the client is identified by the TCP peer address. `X-Forwarded-For` and `Forwarded` are ignored, because any client can set them and would get a fresh quota on every request.

Behind a reverse proxy every request has the address of the proxy, and all clients share one quota. Give the limiter the addresses of your proxies:

```rust
use actix_security::http::security::{IpAddressMatcher, RateLimiter};

let rate_limiter = RateLimiter::for_login()
    .trusted_proxies([IpAddressMatcher::new("10.0.0.5").expect("valid address")]);
```

When the peer is one of them, `X-Forwarded-For` is read from the right and the first address that is not a listed proxy is the client, as with `SecurityTransform::trusted_proxies`. This works with proxies that append to the header, which is what most do, and with those that replace it. The header is ignored for any other peer. A request from a proxy that sends no usable `X-Forwarded-For` is counted under the address of the proxy.

List the proxies themselves, not the network they are in: another host of that network could choose the address it is counted under.

`RateLimitConfig::trust_proxy_headers(true)` is the older option. It takes the leftmost address of `Forwarded` or `X-Forwarded-For` whoever sent it, so it is only safe behind a proxy that overwrites both headers on every request. A value that is not an IP address is ignored and the peer address is used. The option has no effect when `trusted_proxies` is set.

### IPv6

IPv6 clients are counted by /64 network: a client usually has a whole /64 to itself and could otherwise use a new address for each request. Change the prefix length if your clients get larger allocations:

```rust
let rate_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(60))
    .ipv6_prefix_length(56);
```

128 counts each address apart. An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) counts as the IPv4 address.

## Memory

The limiter keeps one entry per key. Entries idle for two windows are dropped automatically every 1000 requests, and when `max_entries` is reached the least recently seen keys are evicted. `RateLimiter::state().cleanup()` still exists for applications that want to run the sweep from a periodic task.

## Algorithms

### Fixed Window

Counts requests in fixed time intervals. Simple but can allow bursts at window boundaries.

```rust
.algorithm(RateLimitAlgorithm::FixedWindow)
```

### Sliding Window

Smooths out the window boundary issue by considering a weighted average.

```rust
.algorithm(RateLimitAlgorithm::SlidingWindow)
```

### Token Bucket

Allows controlled bursting while maintaining overall rate limits.

```rust
.algorithm(RateLimitAlgorithm::TokenBucket)
.burst_size(10)  // Allow burst of 10 requests
```

## Key Extraction

Rate limiting can be applied per IP address, per user, or with custom logic:

```rust
use actix_security::http::security::KeyExtractor;

RateLimitConfig::new()
    .key_extractor(KeyExtractor::IpAddress)      // Per IP (default)
    .key_extractor(KeyExtractor::User)           // Per authenticated user
    .key_extractor(KeyExtractor::IpAndEndpoint)  // Per IP + endpoint
    .key_extractor(KeyExtractor::Header("X-API-Key".to_string()))  // Per API key
```

`KeyExtractor::User` uses the username of the `User` the security middleware put in the request extensions, so the rate limiter must be wrapped inside `SecurityTransform` for that to apply. Without an authenticated user it uses the client IP. `KeyExtractor::Header` hashes the header value, so API keys are never kept in memory in clear text, and uses it only for authenticated requests; otherwise it also uses the client IP. A value the client can pick freely would give every request a fresh bucket. The limit is checked before the wrapped service runs. Outside `SecurityTransform`, a throttled request never reaches authentication or password hashing; inside it, authentication has already run, and requests the authorizer rejects with 401 or 403 never reach the limiter. To slow down password guessing, put an `IpAddress` limiter outside `SecurityTransform`, and add a per-user limiter inside it if needed. A `Custom` extractor returning `None` also falls back to the IP: a request is never exempt from limiting because it carries no key.

`KeyExtractor::IpAndEndpoint` uses the decoded path, with `%2B` read as `+`, so `/l%6Fgin` and `/login` share a count, and so do `/users/a+b` and `/users/a%2Bb`. A path that the firewall of `SecurityTransform` refuses, such as one with `%2F`, `%25`, `//` or a dot segment, is counted on the IP alone, all such paths together. Inside `SecurityTransform` such a request gets a 400 before it reaches the limiter. Outside it, a handler value that has such a spelling is reached through two counts, its own and the one of the IP, so at most twice the limit.

## Response Headers

When `add_headers` is enabled, the following headers are added:

- `X-RateLimit-Limit`: Maximum requests allowed
- `X-RateLimit-Remaining`: Requests remaining in current window
- `X-RateLimit-Reset`: Seconds until the window resets

## Preset Configurations

```rust
// Strict for login endpoints (5/minute)
RateLimitConfig::strict_login()

// Lenient for API (1000/minute)
RateLimitConfig::lenient_api()
```

## Example

[`examples/src/rate_limiting`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/rate_limiting) is a complete program with one limiter outside `SecurityTransform`, by address, and one inside it, by user.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| Custom filter or Bucket4j | `RateLimiter` middleware |
| `@RateLimiter` annotation | Configuration-based |
