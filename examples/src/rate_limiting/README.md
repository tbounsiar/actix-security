# Rate Limiting Example

This example puts two rate limits on an API protected by HTTP Basic: one for each client address, one for each user.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["http-basic", "argon2", "rate-limit"] }
serde_json = "1"
env_logger = "0.11"
```

## Features

- 10 requests per minute for each client address, counted before the password check
- 5 requests per minute for each user, from any address
- `429` with a `Retry-After` header for a refused request
- A health check without a limit
- Client addresses read from `X-Forwarded-For` behind the proxies you list, and only there

## Running the Example

```bash
cargo run -p actix-security-examples --bin rate_limiting
```

The server will start at `http://localhost:8080`.

Behind a reverse proxy, give its address, or a list of addresses and CIDR ranges separated by commas:

```bash
TRUSTED_PROXIES=10.0.0.5 cargo run -p actix-security-examples --bin rate_limiting
```

## Endpoints

| Endpoint | Method | Authorization | Limit |
|----------|--------|---------------|-------|
| `/api/quote` | GET | Authenticated | 10/minute for the address, 5/minute for the user |
| `/health` | GET | None | None |

## Test Users

| Username | Password | Roles |
|----------|----------|-------|
| admin | admin | ADMIN, USER |
| user | user | USER |

## Testing

Restart the server between the two tests, or wait a minute: the requests of the first count in the second.

### Limit of a User

```bash
for i in {1..6}; do
  curl -s -o /dev/null -w '%{http_code}\n' -u user:user http://localhost:8080/api/quote
done
# 200 five times, then 429

# Another user is not affected
curl -i -u admin:admin http://localhost:8080/api/quote
```

### Limit of an Address

```bash
for i in {1..10}; do
  curl -s -o /dev/null -w '%{http_code}\n' -u user:wrong http://localhost:8080/api/quote
done
# 401 ten times

# The right password is refused too
curl -i -u user:user http://localhost:8080/api/quote
# HTTP/1.1 429 Too Many Requests

# No limit here
curl -i http://localhost:8080/health
```

## Code Overview

```rust
// Made once, outside the closure of `HttpServer::new`: the clones share
// their counters
let by_address = RateLimiter::new(RateLimitConfig::new().requests_per_minute(10))
    .trusted_proxies(trusted_proxies);
let by_user = RateLimiter::new(
    RateLimitConfig::new()
        .requests_per_minute(5)
        .key_extractor(KeyExtractor::User),
);

web::scope("/api")
    .wrap(by_user.clone()) // runs last
    .wrap(
        SecurityTransform::new()
            .config_authenticator(authenticator)
            .config_authorizer(authorizer),
    )
    .wrap(by_address.clone()) // runs first
    .service(quote)
```

Middlewares run in reverse registration order, and the order matters:

- The limit of the address runs before `SecurityTransform`. A client over its limit costs no password check, and its wrong passwords count.
- The limit of the user runs after it, because it needs the user. A request that `SecurityTransform` refuses never gets there, so wrong passwords sent by someone else do not use up the requests of the user.

On an accepted response, `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset` are those of the limiter that runs first, here the one of the address.

To limit a login form only, wrap the limiter around that route, as [security_complete](../security_complete/README.md) does.

## Before Production

- HTTP Basic sends the password with every request: serve the application over HTTPS.
- Set `TRUSTED_PROXIES` to your reverse proxies. Without it, all the clients behind one share the limit of its address. List the proxies themselves, not their network.
- Load the users from a store instead of writing them in the source.
- Choose limits that fit your traffic: users behind one NAT share an address.
- The counters live in the process. A restart clears them, and several instances do not share them.
- A client with many addresses gets the limit of each. Add [account locking](../account_locking/README.md) against password guesses on one account.

## Spring Security Equivalent

Spring Security has no rate limiter of its own. Applications add a filter, often over Bucket4j, before `UsernamePasswordAuthenticationFilter`.

See [Rate Limiting](../../../docs/src/features/rate-limiting.md) in the guide for the algorithms and the other keys.

## Related Examples

- [Account Locking](../account_locking/README.md) - Lock an account after wrong passwords
- [Basic Auth](../basic_auth/README.md) - HTTP Basic authentication
- [Security Complete](../security_complete/README.md) - The main protections combined
