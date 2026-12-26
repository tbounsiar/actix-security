# Limits and Responsibilities

The crate authenticates a request and decides whether it may reach a handler. This page lists what it leaves to the application. Each point is a way to end up with less protection than the configuration suggests.

## Transport

The crate does not terminate TLS. HTTP Basic credentials, bearer tokens, API keys and session cookies are sent with every request and can be read on a plain HTTP connection. Serve the application over HTTPS, directly or behind a reverse proxy.

[Channel security](../features/channel-security.md) redirects HTTP requests to HTTPS, but the request that was redirected already crossed the network in clear. `SecurityHeaders::default()` sends neither `Strict-Transport-Security` nor `Content-Security-Policy`: configure them, or start from `SecurityHeaders::strict()`.

## Public and Protected Routes

Behind `SecurityTransform`, `RequestMatcherAuthorizer` answers `401`, or redirects to the login page, every request without a user, whether a rule matches the path or not. Only its login URL, `/login` unless `login_url` names another, is let through. `#[permit_all]` does not open a route. A public route is registered outside the scope that the middleware wraps: see [Public Routes](../authorization/url-based.md#public-routes).

The refusal is the authorizer's. An authenticator refuses nothing: a request without credentials, or with wrong ones, goes on as an anonymous one. A custom `Authorizer` that lets anonymous requests through, or a `SecurityTransform` built without `config_authorizer` (its type parameters then have to be written out), lets them reach the handlers: only those that take an `AuthenticatedUser`, as the security macros require, answer `401`.

A path that no rule matches is open to every authenticated user. Add `.any_request(Access::new().deny_all())` when a path without a rule has to be refused.

URL patterns are regular expressions matched against the whole path, not Ant patterns: `/admin/.*`, not `/admin/**`.

An expression that reads a handler parameter reads what the client sent. To check that a user owns an object, load the stored object and compare its owner: see [Domain Object Permissions](../authorization/permissions.md).

## Password Guessing

No authenticator limits login attempts by default. `MemoryAuthenticator` and `UserDetailsAuthenticator` count wrong passwords only when given a guard with `login_attempt_guard`: see [Account Locking](../features/account-locking.md). `LdapAuthenticator` takes no guard: use the lockout policy of the directory. The JWT and API key authenticators count nothing.

`PasswordCheckLimit` bounds how many password checks run at once. It protects the CPU and the memory of the server; it does not slow down guessing.

Put a [rate limiter](../features/rate-limiting.md) keyed on the client address outside `SecurityTransform`. An account lockout also lets anyone who knows a username lock its owner out: choose the thresholds with that in mind.

## Client Address

`hasIpAddress`, the address given to a login attempt guard and the rate limiter go by the address of the TCP peer. Behind a reverse proxy, that is the proxy. Name the proxies to believe with `trusted_proxies`, on `SecurityTransform`, `RateLimiter` and `ChannelSecurityConfig`: their addresses, not a network, and proxies that append the address of their peer to `X-Forwarded-For`. The older `trust_proxy_headers` of `RateLimitConfig` and `ChannelSecurityConfig` is only safe when the proxy overwrites `X-Forwarded-For` and the headers that go with it. A client can send these headers itself.

In a handler, read the address with `client_address(&req)`: it is the one `SecurityTransform` resolved. For a handler the middleware does not wrap, such as a public login route, it is the TCP peer: behind a reverse proxy, call `resolve_client_address(&req, &proxies)` with the addresses of the proxy. `ConnectionInfo::realip_remote_addr()` of actix-web believes `X-Forwarded-For` whoever sent it: do not count failed logins, lock accounts or limit rates by it.

## Sessions

The crate reads and writes the session that `actix-session` provides. The cookie key, the cookie flags (`Secure`, `HttpOnly`, `SameSite`) and the session store are set on `SessionMiddleware` by the application. A key made with `Key::generate()` at startup changes at every restart and differs between instances: load it from the configuration.

With `CookieSessionStore` the session lives in the cookie. A logout clears the cookie of the browser and cannot reach a copy of it: the copy authenticates until the idle timeout or the maximum lifetime ends it. Use a store that keeps the state on the server, or concurrent session control, where a logout has to hold.

The session authenticator does not look at where a request comes from. Requests that change state need [CSRF protection](../features/csrf-protection.md).

## Tokens

An access token cannot be revoked. It is accepted until it expires, after a logout and after the account is removed: keep its lifetime short.

A refresh token can be revoked only when `JwtTokenService` has a `RefreshTokenStore`. Without one, a refresh token is accepted any number of times until its session ends.

The signing key is a secret of the application: read it from the configuration, never from the source code.

## State Kept in Memory

These keep their state in the process that created them: `AccountLockManager`, `InMemorySessionRegistry`, `InMemoryRefreshTokenStore`, `InMemoryApiKeyRepository`, `InMemoryUserDetailsService`, the rate limiter and the pending requests of `SamlAuthenticator`.

A restart empties them. With several instances behind a load balancer each has its own: a limit of five attempts becomes five on each instance, a session or a refresh token registered by one is refused by the others, and a SAML response has to come back to the instance that started the login.

`LoginAttemptGuard`, `SessionRegistry`, `RefreshTokenStore`, `ApiKeyRepository` and `UserDetailsService` are traits: implement them over a shared store for such a deployment. The rate limiter and the SAML pending requests have no such trait: limit the rate at the proxy, and route a SAML login to one instance.

`AccountLockManager::cleanup()` is never called by the crate. Call it from a periodic task.

## Workers

`config_authenticator` and `config_authorizer` take a plain function that the middleware calls once per worker thread. A value created inside it exists once per worker. State that all workers have to share, such as a lock manager, a token store or a connection pool, has to come from a `static`.

## Audit Events

With the `audit` feature the middleware emits `tracing` events under the target `actix_security::audit`. Nothing is written unless the application installs a `tracing` subscriber, and keeping the logs, protecting them and sending them somewhere is its job. The events carry usernames, client addresses and paths: handle the logs as personal data.

## LDAP

The crate has no LDAP client. `LdapAuthenticator` calls an implementation of `LdapOperations` that the application provides; `MockLdapClient` is for tests. That implementation owns the connection (TLS, timeouts) and has to follow the rules of [LDAP Authentication](../features/ldap.md): refuse an empty password, escape the username.

## Request Checks

`SecurityTransform` answers `400` to a request whose path is not canonical (`//`, `/./`, `/../`, an encoded slash, dot, percent sign or NUL, a backslash). It does not check the method, the headers or the `Host` header, and it accepts `;` in a path, unlike the `StrictHttpFirewall` of Spring Security. Validate the `Host` header at the proxy.

## Security Context

`SecurityTransform` fills `SecurityContext` for the service it wraps. A spawned task, a streamed response body and an authorizer are outside that scope: see [Security Context](../features/security-context.md).

## Cryptography

`Argon2PasswordEncoder` has fixed parameters, the defaults of the `argon2` crate; the other encoders take theirs at construction (see [Password Encoding](../authentication/password-encoding.md)). The PBKDF2 encoder computes the function of NIST SP 800-132 with a crate that is not a FIPS 140 validated module.

## Examples

The programs under `examples/` show how the API is called. They use fixed users and passwords, secrets written in the source and stores kept in memory. Do not deploy one as it is.
