# Migration Guide

## Upgrading from 0.9 to 0.10

```toml
[dependencies]
actix-security = "0.10"
```

Three changes can alter what an application does, or stop it from compiling:

- **Expressions have a size limit.** `SecurityExpression::parse` and `ExpressionEvaluator::evaluate_str` refuse an expression with more than 128 operators and opening parentheses, those of function calls left out, with `ParseError::TooComplex`. A `match` on `ParseError` without a wildcard arm needs the new variant. An `Expression` built by hand has no limit.
- **A plus sign in a path has one spelling.** A `require_https` pattern of `ChannelSecurity` that names a `+` covers `+` and `%2B` alike, and `KeyExtractor::IpAndEndpoint` counts the two together. A request that was served over plain HTTP, or that had a count of its own, is now redirected or counted with the other spelling. A path the firewall refuses is counted on the IP alone.
- **Two optional dependencies move up.** The `saml` feature requires `x509-cert` 0.3 and the `bcrypt` feature requires `bcrypt` 0.19. This matters only to an application that names one of these crates itself. The format of the bcrypt hashes does not change.

0.10 adds one feature, off by default and part of `full`: [`one-time-token`](../authentication/one-time-token.md), a login by a link sent to the user. The crate adds no route for it: two handlers of the application call the service.

`UserDetailsService` has a new method, `load_user_fresh`, with a default: an existing implementation compiles as it is. A wrapper of your own around a user store forwards it to the service it wraps, so that the login by one-time token reads the account from the store and not from a cache.

## Upgrading from 0.8 to 0.9

```toml
[dependencies]
actix-security = "0.9"
```

No signature and no default changes. 0.9 adds two features, both off by default and part of `full`:

- [`metrics`](../features/metrics.md): counters of security events, through the `metrics` facade.
- [`error-pages`](../features/error-pages.md): HTML pages for the 403, 429 and 503 answers of this crate.

An application that enables `full` compiles both. Neither changes an answer on its own: the counters go nowhere until the application installs a recorder, and the pages are served only where the application wraps `ErrorPages`. If the application already installs a `metrics` 0.25 recorder for its own metrics, the counters of this crate appear on its endpoint after the upgrade: [keep that endpoint private](../features/metrics.md#keep-the-endpoint-private).

## Upgrading from 0.7 to 0.8

```toml
[dependencies]
actix-security = "0.8"
```

No signature and no default changes. Two things to check:

- With `oauth2`, a provider that signs with an RSA key of less than 1024 bits is refused.
- `saml` and `oauth2` no longer bring `rsa` 0.9. If you ignore RUSTSEC-2023-0071 in your own audit configuration because of them, check with `cargo tree -i rsa` that nothing else needs the exception, and remove it.

0.8 also adds a [default login page](../authentication/login-page.md) for form login. An application that has its own page keeps it.

## Upgrading from 0.6 to 0.7

0.7 finishes the work on the security audit. Several fixes change a default or a signature. `CHANGELOG.md` has the full list; this section covers what can break a 0.6 application or change how it behaves.

```toml
[dependencies]
actix-security = "0.7"
```

### SecurityTransform

An authorizer is required: without one the application no longer starts. If your handlers are protected by macros or extractors, say so:

```rust
// before
SecurityTransform::<_, RequestMatcherAuthorizer>::new().config_authenticator(authenticator)
// after
SecurityTransform::new().config_authenticator(authenticator).method_security_only()
```

A handler with neither a security macro nor an `AuthenticatedUser` parameter is then public, as before. A nested `SecurityTransform` needs its own call. Where the type is written out, use `SecurityTransform<MyAuthenticator, MethodSecurityOnly>`.

### URL rules and expressions

URL patterns name decoded characters. Write `/files/a\+b` instead of `/files/a%2Bb`, and `/my docs/.*` instead of `/my%20docs/.*`: `add_matcher` panics on the encoded form.

Built-in expression functions check their number of arguments. Write `hasAnyRole('A', 'B')`, not `hasRole('A', 'B')`. Read again each expression that stops compiling: the extra arguments were ignored, so the rule did not do what it said. A custom `ExpressionRoot` that answers a built-in name with another number of arguments has to rename its function. An exhaustive `match` on `ParseError` needs an arm for `InvalidArguments`.

### Types with other fields

`SamlConfig`, `SamlAssertion`, `SamlAuthResult`, `OAuth2Config`, `OAuth2User`, `IdTokenClaims` and `LdapConfig` have other public fields. Build the configurations with their constructors instead of a full struct literal. An exhaustive `match` on `SamlError` needs an arm for `RelayStateTooLong`.

### Passwords

- bcrypt read the first 72 bytes of a password only. A user whose password is longer and was hashed with bcrypt cannot log in until they reset it. The new hashes of such passwords take 83 characters, 91 with the `{bcrypt}` prefix of `DelegatingPasswordEncoder`: check the width of the column.
- Hashes made with lower costs still verify. Encode the password again at login when `upgrade_encoding` returns `true`.
- A stored hash above the new maximum never matches again, and its user has to reset the password: bcrypt above cost 16, Argon2 above 256 MiB of memory, 64 lanes, or 1 GiB of memory times iterations. The first configuration of RFC 9106 (2 GiB) is above it. Look for such hashes before the upgrade.
- `BCryptPasswordEncoder::with_cost` panics outside 10 to 16. `Pbkdf2PasswordEncoder::with_iterations` returns an error under 600,000, and `SCryptPasswordEncoder::with_params` for less than what OWASP recommends: the defaults of 0.6, 310,000 iterations and `(16, 8, 1)`, are refused. In tests, use `insecure_for_tests()`.
- scrypt takes 128 MiB for each check with its new default, instead of 64.
- A variant of `DefaultEncoder` exists only with the feature of its encoder.
- `{noop}` passwords need `DelegatingPasswordEncoder::new().allow_plain_text_passwords()`.
- Without a password hash feature, replace `MemoryAuthenticator::new()` with `MemoryAuthenticator::with_encoder(encoder)`, or enable a hash.

### Account locking

`check_login` followed by `record_failure_with_ip` or `record_success_unless_locked` still compiles, but does not bound the attempts sent in parallel. In a login handler, begin the attempt before the check:

```rust
let Ok(attempt) = locks.begin_attempt(name, ip).await else {
    return locked();
};
if password_ok {
    if !attempt.succeed() {
        return locked();
    }
} else if attempt.fail().is_locked() {
    return locked();
} else {
    return invalid_credentials();
}
// Only a login that stands gets here: create the session.
```

For a name that has no account, call `attempt.fail_unknown_user()` instead of `fail()` (0.7.1 and later): the audit log then does not have the name. The built-in authenticators do all of this already when the manager is their `login_attempt_guard`. Do not call `begin_attempt` around one of those: the inner attempt can wait for the outer one, and the login never ends. Your own `LoginAttemptGuard` has to give back in `abandoned` what `permits` reserves.

`AccountLockManager::permits` was a question, and now takes one of the attempts of the account. If you call it yourself, through the `LoginAttemptGuard` trait, follow every `true` with exactly one of `failed`, `succeeded` or `abandoned`, on an early return as well. An attempt that is not given back holds its place, and the logins of that account may wait for it: for one minute since 0.7.1, on a runtime with timers as Actix's is, and for ever before. `begin_attempt` gives its attempt back when it is dropped, and `is_locked` only asks.

`Alice` and `alice` share one lock, even if your store knows only one of them. A successful login clears the failures recorded under the same spelling only. If your store merges more than case and surrounding spaces, such as accents, give `identifier_normalizer` a function that merges the same names: otherwise parallel requests can tell which accounts exist. Use `LockConfig::new().identifier_normalizer(str::to_string)` only with a store that compares names exactly. After creating an account, call `locks.unlock(name).await` to clear what was sent under that name before. A `LockConfig { .. }` literal needs `..LockConfig::default()`.

### Audit logs

- Refused credentials are `AUTHENTICATION_FAILURE` warnings. Alert on that event instead of `AUTHENTICATION_ANONYMOUS`, and filter with `actix_security::audit=warn` to drop normal traffic.
- The logger given to `init_global_logger` now receives what the crate reports. Remove your own `audit_log(..)`, `log_login_success(..)` and `log_login_failure(..)` calls for logins, refusals, locks and logouts, or they are logged twice. The failure ones, copied from the `security_complete` example, also write what the visitor typed as a name.
- A `SecurityEventHandler` on the global logger runs during the request: hand the event to a bounded channel rather than writing to a remote service there.
- Add a `_ =>` arm to a `match` on `SecurityEventType` or `SecurityEventSeverity`, and build events with `SecurityEvent::new(..)`.

The events are listed in [Audit Logging](../features/audit-logging.md).

### Sessions

The `session` feature uses actix-session 0.12. Set `actix-session = "0.12"` in your `Cargo.toml`: with 0.10, `Session` is another type and the crate finds no session. Existing sessions are read. A session store of your own has to follow the new `SessionStore` types.

### Security headers

`SecurityHeaders::strict()` has a stricter policy. Set your own with `content_security_policy(..)`, which replaces the whole policy, if your pages:

- use `<base>`, as Angular does: `base-uri 'self'`;
- are shown in a frame: change `frame-ancestors`. `frame_options(SameOrigin)` is not enough, browsers ignore `X-Frame-Options` when the directive is present;
- send a form to another origin, or in Chromium to a handler that redirects to one, such as an identity provider: add that origin to `form-action`.

A value that cannot be sent as a header stops the application. Remove line breaks from policies, or call `validate()` first to handle the error.

### Resource server

The issuer and the audience are mandatory:

```rust
// 0.6
JwkSetConfig::new(uri)
// 0.7
JwkSetConfig::new(uri).issuer("https://idp.example.com").audience("my-api")
// the provider puts no aud in its access tokens
JwkSetConfig::new(uri).issuer("https://idp.example.com").allow_any_audience()
```

If your provider writes a `typ` of its own in access tokens, pass it to `required_typ("...")`.

### API keys

Delete `.realm(..)` on `ApiKeyConfig`: it had no effect.

The username of a request made with a key is the owner of the key, not its name:

```rust
// 0.6: username "orders"
ApiKey::new(key).name("orders")
// 0.7: username "orders-service"
ApiKey::new(key).name("orders").owner("orders-service")
```

Without an owner the username is the id. It is random and changes at each restart and in each worker, unless you set `.id(..)`. Set the owner from the account that creates the key, not from what the user typed. Look at whatever used the old name: rules on the username, rate limits per user, audit searches, stored data.

### Code copied from the examples

If your login code comes from `security_complete`, `session_auth`, `form_login`, `jwt_auth`, `websocket_auth`, `oauth2_google` or `oidc_keycloak`, compare it with the new version: log in through `SessionAuthenticator::login` or `FormLoginHandler`, check passwords with an authenticator of the library, protect the login and logout forms with `CsrfProtection`, replace a signing secret copied from the source, and do not show the visitor the state of the lock.

### JWT

- If you use `jsonwebtoken` directly, move to version 12, where `from_secret` returns a `Result`.
- Add a wildcard arm to a `match` on `Algorithm`.
- Replace RSA keys of less than 2048 bits.
- To sign with `aws_lc_rs`, call `jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default()` at the start of `main`.

### OAuth2 and OIDC

- The username names the provider: `google|12345` instead of `12345`. Rename the accounts stored under the old name, or call `.use_bare_subject_as_username(true)` when there is a single provider. `login` no longer stands in for a missing `sub`, `id` or `user_id`.
- `user.provider` becomes `user.registration_id`, and `OAuth2Provider::Custom` needs `.registration_id("acme")`.
- Delete `.jwk_set_uri(..)`. A client with an `issuer_uri` is built with `OAuth2Client::new(..).await`, and the nonce has to be passed to `exchange_code`.
- `.authorization_param("max_age", "300")` becomes `.max_authentication_age(Duration::from_secs(300))`.
- A provider in `http://`, such as a local Keycloak, needs `.dangerous_allow_http()`.
- `.username_attribute(..)` was stored and never read. It takes effect now: remove it if you do not mean to rename your users. A value the user can change, such as `preferred_username`, does not identify an account, and `email` is refused.
- The parameters given to `.authorization_param(..)` are sent now. The names the crate sets itself, such as `state` or `redirect_uri`, are refused.
- `OAuth2User::username()` returns a `String`.
- Microsoft needs `.issuer_uri("https://login.microsoftonline.com/<tenant id>/v2.0")`, with the id of the tenant.
- The discovery document of the provider has to stay reachable while the application runs: the signing keys are read again, and the former ones serve for one hour at most. `exchange_code` can return `OAuth2Error::Discovery`.
- Users stored in sessions log in again.

### SAML

- Add `.idp_entity_id("<entityID of the IdP metadata>")`. The Okta, Azure AD and ADFS presets set it, Google Workspace does not.
- Delete the calls to `sign_authn_request`, `sp_private_key`, `sp_certificate`, `sso_binding` and `session_timeout`: they did nothing.
- `start_login`, `store_pending_request` and `initiate_login` return a `Result`.
- If you set `authn_context_class`, add `.accept_authn_context_class(..)` for each other class your IdP reports. A request with a class of its own, `request.authn_context = Some(class)`, needs exactly that one.
- The `NameID` must have the format of `name_id_format`. The Okta, Azure AD and Google Workspace presets ask for `EmailAddress`: set it in the application at the IdP, or add `.accept_name_id_format(NameIdFormat::Unspecified)`. A login refused because the format is missing or unspecified returns a `SamlError` that says so; in the audit log its reason is `invalid_assertion`.
- With `force_authn(true)`, the IdP has to send `AuthnInstant`. Check that it writes the time of the authentication there: Keycloak 26.4 writes the time of the response, so the check proves nothing with it.
- `assertion.audiences` becomes `assertion.audience_restrictions`, one list for each element, and each has to name you.
- `.map_attribute(..)` accepts the field `email` only; `SamlAuthenticator::new` returns an error for any other, which had no effect.
- Role values keep the case of their non-ASCII letters: `é` is no longer `É`.

### LDAP

- `ldap://host:389` becomes `ldaps://host`, or needs `.use_starttls(true)`, or `.dangerous_allow_cleartext()` for tests.
- `LdapAuthenticator::new` returns a `Result`.
- A client implements `configure(&mut self, config: Arc<LdapConfig>)` and returns the `username_attribute` with the entry.
- Roles come from the groups under `group_search_base` only. Set `base_dn` and `group_search_base` so that they cover your groups, or name each one with `.group_role_mapping("cn=admins,ou=apps,dc=example,dc=com", "ROLE_ADMINS")`. Active Directory groups are often outside the default `ou=groups`.
- Role names keep the case of their non-ASCII letters, as with SAML.
- Accounts stored under another spelling of the username have to be renamed.
- Tests that use `MockLdapClient` enable the `test-util` feature in `[dev-dependencies]`.

## Upgrading from 0.6.0 to 0.6.1

0.6.1 is a security release without breaking API changes. It requires actix-web 4.15. These configurations worked with 0.6.0 and are refused now:

- A JWT key that does not fit the algorithm panics at startup: a PEM key with HS256, HS384 or HS512, or an HMAC secret with any other algorithm. Set the algorithm of the key.
- The resource server refuses a JWT with a `cnf` claim (bound to a client certificate or a DPoP key) or a `crit` header: it does not check them.
- A SAML IdP that signs only the assertion has to put `InResponseTo` on the `SubjectConfirmationData`. Otherwise have it sign the response.

`RateLimiter` counts IPv6 clients by /64 network. Behind a proxy that appends to `X-Forwarded-For`, replace `trust_proxy_headers(true)` with `trusted_proxies`: see [Rate Limiting](../features/rate-limiting.md).

## Upgrading from 0.5 to 0.6

0.6 fixes the most serious findings of a security audit; work on the others continues. Several fixes change a default, a signature or what a rule means. `CHANGELOG.md` has the full list; this section covers what can break a 0.5 application or change how it behaves.

```toml
[dependencies]
actix-security = "0.6"
```

### URL rules

Everything set on one `Access` has to hold. `Access::new().roles(vec!["ADMIN"]).authorities(vec!["users:write"])` accepted a user with the role or the authority; it now requires both. Read your rules again, and write the old meaning with `Access::any_of`:

```rust
Access::any_of(vec![
    Access::new().roles(vec!["ADMIN"]),
    Access::new().authorities(vec!["users:write"]),
])
```

`deny_all()` is final whatever is chained before or after it.

`add_matcher` panics at startup on a pattern that contains `**`, or a `*` right after a `/`. Patterns are regular expressions: `/admin/**` matched `/admin` and `/admin/` only, so the rule protected no handler below it. Write `/admin/.*`.

With an `any_request` rule, a path that has its own rule is no longer held to the catch-all as well.

A custom `Authorizer` has to read the path with `request_path(req)`, the decoded path that the router dispatches on. `req.path()` is the path as the client encoded it: a rule written on it lets `/%61dmin/secret` through to the `/admin/secret` handler.

### Sessions

Sessions end after 30 minutes without a request and 12 hours after the login. `SessionConfig::idle_timeout` and `max_lifetime` change the limits; `SessionConfig::new().no_idle_timeout().no_max_lifetime()` restores the earlier behaviour.

- A session created by 0.5 carries no times and is no longer authenticated: users log in again once.
- A session written by hand (the user and the flag inserted without `SessionAuthenticator::login`) is not authenticated either.
- Reading the session user may write to the session, at most once a minute (every tenth of the idle timeout when that is shorter). Code that holds the guard returned by `Session::entries` across `get_session_user` or `is_authenticated` panics when that write happens: drop the guard first.
- With a session store that keeps the state on the server, each of these writes restarts the TTL of the store. A TTL that ended a session a fixed time after the login now ends one that is not used: set `max_lifetime` when a session has to end sooner than 12 hours after the login.
- With `CookieSessionStore`, a client has to send back the cookie it last received. One that keeps sending the cookie of the login is ended 30 minutes after it.
- `SessionAuthenticator::login` on a session that has ended empties it first: nothing the application kept in it is carried into the new one.
- `is_authenticated` requires the session to hold a user and to pass the checks of `get_session_user`. It went by the flag alone.
- `SessionConfig::timeout` now sets the idle timeout and panics on a zero duration, and `get_timeout` returns the idle timeout. `timeout` stays deprecated in favour of `idle_timeout`.

### Password authentication

`MemoryAuthenticator` implements `AsyncAuthenticator` and no longer `Authenticator`: the password is checked on the blocking thread pool. `SecurityTransform` and `DelegatingAuthenticator` take it as before. Code that called `get_user` on it, returned it as `impl Authenticator` or required `Authenticator` for it has to use `AsyncAuthenticator`, or `authenticate(username, password)` for a login handler. `MemoryAuthenticator::login` and `logout` are deprecated.

Password checks go through `PasswordCheckLimit`. When the limit is reached, the request is answered `503 Service Unavailable` with `Retry-After: 1`, right credentials included, and `UserDetailsAuthenticator::authenticate` returns `UserDetailsError::Overloaded`. A client has to retry later: the answer does not mean that the credentials are wrong.

`UserDetailsError` is `#[non_exhaustive]`: a `match` on it needs a wildcard arm. `InMemoryUserDetailsService::change_password` has to be awaited inside an Actix or Tokio runtime. It returns `UserDetailsError::Overloaded` when the limit is reached, and `InvalidCredentials` when the stored password changed while it worked.

Account locking is still off unless you turn it on: give an `AccountLockManager` to the authenticator with `login_attempt_guard` (see [Account Locking](../features/account-locking.md)). `AccountLockManager` now removes its oldest records when its table is full, records that hold a lock included, those of `permanent_lock_threshold` too, and `record_failure` no longer answers with a lock that stood for "not tracked". A lock set with `lock_permanently` is never removed to make room: its record does not count toward `max_records`, and `record_count` includes it.

### JWT

A token without the `iss` or `aud` claim is rejected when `JwtConfig::issuer` or `JwtConfig::audience` is set. Tokens issued by the crate carry both: `generate_token_with_claims` now adds the configured ones to claims that have none. A token signed elsewhere with the same key has to carry them too.

A refresh no longer extends the session: the refresh token returned by an exchange expires when the one issued at login would have, so users log in again one refresh token lifetime after the login. Call `JwtTokenService::max_session_lifetime` to let refreshes extend the session up to a given age. A refresh token issued by 0.5 counts from its own issue time. Near the end of a session, `TokenPair::expires_in` and `refresh_expires_in` are shorter than the configured lifetimes: a client has to go by them, not by a constant.

`JwtTokenService::refresh_tokens` is deprecated: it copies the roles out of the refresh token. Load the user again and call `refresh_tokens_for(&refresh_token, &user)`.

`validate_refresh_token` returns `JwtError::Expired` for a refresh token past its expiry (`JwtError::Decoding` before), and for one whose session has ended. With a `RefreshTokenStore`, a refresh token presented past its expiry ends its session in the store. `JwtError` has four new variants and is `#[non_exhaustive]`: a `match` on it needs a wildcard arm. `JwtTokenService` no longer implements `UnwindSafe` and `RefUnwindSafe`: wrap it in `AssertUnwindSafe` where `catch_unwind` asks for them.

### OAuth2

`OAuth2Config::provider` no longer turns PKCE off for GitHub and Facebook, and `OAuth2Client::exchange_code` fails without the verifier when PKCE is enabled. Pass the verifier returned by `authorization_url`, or call `.use_pkce(false)` for a provider that rejects the `code_challenge` parameter.

### SAML

`SamlAuthenticator::process_response` and `initiate_login` are deprecated. `process_response` accepts the response to any pending request, whichever browser started it. Call `start_login`, keep the request ID it returns for the browser, and give it to `process_response_for` (see [SAML](../features/saml.md)).

A response larger than `SamlConfig::max_response_size` (256 KiB by default, in base64) is rejected. So is one with an element that has more than 64 attributes or more than 64 namespace declarations in scope, with a namespace URI longer than 512 bytes or a prefix longer than 64, or whose signed element is more than 16 times the size of the response once canonicalized. `SamlResponse::from_base64` and `from_xml` refuse input over 256 KiB. `SamlConfig` and `SamlAuthResult` each have a new public field: code that builds them with a struct literal has to set it. The `saml` feature requires `roxmltree` 0.21.3.

### Channel security and WebSocket

`ChannelSecurityConfig::allow_http` serves the matched paths on whichever channel the request arrived on. It redirected HTTPS requests to `http://`; `require_http` keeps that behaviour.

`WebSocketUser::extract` and `try_extract` are deprecated: they return the user without checking the `Origin` header. Use `WebSocketUser::extract_with_origin`, with `OriginValidator::allow_any()` where every origin is meant to be accepted.

### API keys

A blank key never authenticates. A repository that looks keys up by digest has to return the key it was given, not `ApiKey::new("")`.

## Upgrading from 0.4 to 0.5

0.5 adds role hierarchies, `hasPermission`, `hasIpAddress`, `isFullyAuthenticated`, `isRememberMe`, principal access in expressions, `#[post_authorize]`, and the PBKDF2 and scrypt encoders. Most applications only need the version bump. `CHANGELOG.md` has the full list.

```toml
[dependencies]
actix-security = "0.5"
```

### Expressions

`#[pre_authorize]` used to ignore anything after a complete expression: `"hasRole('USER') denyAll()"` compiled as `"hasRole('USER')"`. Trailing tokens are now a compile error, so an expression that compiled before can fail to build. Fix the expression; the old one did not check what it said.

`isAnonymous`, `isFullyAuthenticated`, `isRememberMe` and `hasIpAddress` (and their snake_case forms) are now built-in. A custom authorization function with one of these names is no longer called: rename it.

`Expression`, `EvaluationError` and `SessionUser` have new variants or fields. Code that matches them exhaustively or builds `SessionUser` with a struct literal needs updating.

### Password encoders

`DefaultEncoder` has two new variants, `Pbkdf2` and `Scrypt`. An exhaustive `match` on it needs new arms.

`DelegatingPasswordEncoder::upgrade_encoding` now also asks the default encoder when the stored hash already carries its `{id}`, as Spring does. A `{bcrypt}` hash with a lower cost than the configured one is now reported for upgrade.

## Upgrading from 0.3 to 0.4

0.4 adds asynchronous authentication and the `resource-server` feature. Most applications only need the version bump. `CHANGELOG.md` has the full list.

```toml
[dependencies]
actix-security = "0.4"
```

### Authenticators

`SecurityTransform` now takes an `AsyncAuthenticator`. Every `Authenticator` implements it through a blanket implementation, so existing authenticators work unchanged. Because of that blanket implementation, a type cannot implement both traits: implement `AsyncAuthenticator` alone when authentication needs to await I/O.

`UserDetailsAuthenticator`, `LdapAuthenticator` and the new `AsyncApiKeyAuthenticator` can be given to `SecurityTransform` directly (the first two read HTTP Basic credentials and need the `http-basic` feature). If you called them from a synchronous `Authenticator` by blocking on a nested runtime, drop that wrapper. To combine one of them with another authenticator, such as a session, use `DelegatingAuthenticator`.

### UserDetailsAuthenticator

`UserDetailsAuthenticator::authenticate` runs the password check on Actix's blocking thread pool. The encoder must now be `'static`, and the future must be awaited inside an Actix or Tokio runtime. Code that drove it with another executor, such as `futures::executor::block_on` in a test, must use `#[actix_web::test]` or `#[tokio::test]` instead.

### Audit logs

The `AUTHENTICATION_ANONYMOUS` event message reads "no valid credentials" instead of "no credentials provided", since it is also logged when credentials are rejected. Update log filters or alerts that match the old text.

## Upgrading from 0.2 to 0.3

0.3 fixes the findings of a security audit. Most fixes are internal, but some change defaults or signatures. `CHANGELOG.md` has the full list; this section covers what can break a 0.2 application.

Bump the dependency:

```toml
[dependencies]
actix-security = "0.3"
```

The minimum supported Rust version is now 1.89.

### Authentication

With the default `argon2` feature, `MemoryAuthenticator::new()` now uses `DelegatingPasswordEncoder` instead of `NoOpPasswordEncoder`. Stored passwords must be encoded (`{argon2}...`, `{bcrypt}...`) or carry the `{noop}` prefix for plain text. Existing un-prefixed `$argon2...` and `$2...` hashes keep working. Any other value never matches; there is no plain-text fallback any more.

Credentials sent in the `user_name` and `password` headers are ignored unless you call `allow_header_credentials()` on the authenticator.

Users created by the SAML, LDAP and OAuth2 integrations carry the `{null}` password, which never matches under `DelegatingPasswordEncoder`. If you store them in a user store, don't verify passwords for them with `NoOpPasswordEncoder`.

`OAuth2Authenticator` is removed. It never authenticated a request. Use the OAuth2 login flow (`OAuth2Client`) and keep the user in the session, or `JwtAuthenticator` for tokens signed with a key you hold.

### URL rules

Patterns passed to `add_matcher` are anchored (`^(?:pattern)$`) and compiled when the rule is added. A pattern that relied on matching a substring, such as `"/admin"` to cover `/admin/users`, must now say so: `"/admin/.*"`. A request must also satisfy the rule for its path with the trailing slash toggled (`/api/admin/` and `/api/admin`); when the two rules differ, the stricter wins. `.` matches any character, newline included. An invalid pattern panics at startup instead of being ignored.

Rules are evaluated in the order they are added and the first match wins. Put specific rules before general ones. `any_request(Access)` adds a catch-all at the end.

Rules match the decoded path, and the firewall rejects non-canonical paths (`//`, `/./`, `/../`, `%2F`, `%2E`, `%25`, `%00`, `%5C`, backslashes) with `400 Bad Request` before authentication.

### Remember-me

Tokens are signed with HMAC-SHA256. Tokens issued by 0.2 no longer validate, so users log in again once. The key must be at least 32 bytes (`remember_me::MIN_KEY_LENGTH`); `RememberMeConfig::new` panics otherwise. `auto_login` takes a lookup closure and returns the user:

```rust
let user = services.auto_login(&cookie_value, |username| store.find(username));
```

`RememberMeConfig::get_key()` is removed.

### CSRF and form login

`CsrfConfig::protected_methods` is replaced by `safe_methods`, the list of methods that skip the check. `CsrfTokenRepository::{save_token, load_token}`, `FormLoginHandler::on_authentication_success` and `FormLoginService::attempt_authentication*` take `&HttpRequest`.

### JWT

`validate_token` uses the configured algorithm, so RS256 setups work without `validate_token_rsa`, which is deprecated. Refresh tokens are rejected where an access token is expected (`JwtError::WrongTokenType`); use `validate_refresh_token` on your refresh endpoint. The `token_type` claim is required, so every token issued by 0.2 is rejected: users have to log in again. `disable_exp_validation` is deprecated in favour of `dangerous_disable_exp_validation`.

### OAuth2 and SAML

`OAuth2Client::new` returns an error when OIDC discovery fails, and `exchange_code` requires the nonce on the OIDC path.

SAML responses must be signed with the configured `idp_certificate`. `NotOnOrAfter`, `Destination` and `Recipient` are required, and `InResponseTo` must match a stored AuthnRequest. Assertions need a `bearer` subject confirmation, and `want_assertions_encrypted(true)` now fails at configuration time. `SamlAuthResult` has a new `relay_state` field and `SamlError` a new `InvalidTimestamp` variant, so exhaustive matches need updating.

### Channel security, rate limiting, WebSocket

`X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For` are ignored unless you opt in with `trust_proxy_headers(true)` on `ChannelSecurityConfig` or `RateLimitConfig`. Enable it only behind a proxy that overwrites these headers. Since 0.6.1, prefer `trusted_proxies` on `RateLimiter` and `ChannelSecurityConfig`, which names the proxies to believe.

`KeyExtractor::extract` takes the `trust_proxy_headers` flag and returns a `String`. `RateLimitBuilder` is removed. `KeyExtractor::User` and `KeyExtractor::Header` key unauthenticated requests on the client IP, not on a hash of the header.

`WebSocketSecurityConfig::new()` and `Default` deny all origins. List the allowed origins, or call `OriginValidator::allow_any()` explicitly.

### Other changes

- `init_global_logger` returns `Result<(), AuditError>`; the `InMemoryEventStore` accessors are no longer `async`. `SecurityEvent::session_id` is removed. The middleware logs the socket peer address as `ip`, never `X-Forwarded-For`.
- `LdapAuthenticator::with_config` is removed.
- `SessionConfig::{maximum_sessions, timeout, expire_oldest_session}` are deprecated: they were never enforced. Set the session timeout on actix-session's `SessionMiddleware`. 0.6 enforces a session timeout itself: see [Upgrading from 0.5 to 0.6](#upgrading-from-05-to-06).

## Migrating from Spring Security

This guide helps Spring Security developers transition to Actix Security.

### Step 1: Update Dependencies

**Before (Maven/Gradle):**
```xml
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-security</artifactId>
</dependency>
```

**After (Cargo.toml):**
```toml
[dependencies]
actix-security = "0.10"
```

### Step 2: Update Annotations

**Before (Java):**
```java
@Secured("ROLE_ADMIN")
@GetMapping("/admin")
public String admin() { ... }

@PreAuthorize("hasRole('USER') and hasAuthority('posts:write')")
@PostMapping("/posts")
public String createPost() { ... }

@PermitAll
@GetMapping("/public")
public String publicEndpoint() { ... }
```

**After (Rust):**
```rust
#[secured("ADMIN")]  // No ROLE_ prefix
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder { ... }

#[pre_authorize("hasRole('USER') and hasAuthority('posts:write')")]
#[post("/posts")]
async fn create_post(user: AuthenticatedUser) -> impl Responder { ... }

#[permit_all]
#[get("/public")]
async fn public_endpoint() -> impl Responder { ... }  // No AuthenticatedUser needed
```

`#[permit_all]` is a marker: it checks nothing and opens nothing. Behind `SecurityTransform`, `RequestMatcherAuthorizer` answers a request without a user with `401`, or a redirect to the login URL, before it reaches the handler. A route is public when it is registered outside the scope that the middleware wraps: see [Public Routes](../authorization/url-based.md#public-routes).

### Step 3: Update Configuration

**Before (Java):**
```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .httpBasic(Customizer.withDefaults())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/api/**").authenticated()
                .anyRequest().authenticated()
            );
        return http.build();
    }

    @Bean
    public UserDetailsService userDetailsService() {
        var admin = User.withDefaultPasswordEncoder()
            .username("admin")
            .password("admin")
            .roles("ADMIN")
            .build();
        return new InMemoryUserDetailsManager(admin);
    }
}
```

**After (Rust):**
```rust
use actix_security::http::security::{
    Access, AuthenticationManager, AuthorizationManager, Argon2PasswordEncoder,
    MemoryAuthenticator, PasswordEncoder, RequestMatcherAuthorizer, User,
};
use actix_security::http::security::middleware::SecurityTransform;

fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into()])
        )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().authenticated())
}

// Plain functions: the middleware calls them once per worker thread, and
// they cannot capture a variable
App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer),
)
```

Two differences with the Java configuration:

- Patterns are regular expressions matched against the whole path, not Ant patterns: `/admin/.*` where Spring writes `/admin/**`. `add_matcher` panics at startup on `**`.
- A request without a user is answered `401` on every path but the login URL, matched by a rule or not, as with `anyRequest().authenticated()`. Without `http_basic()` or `bearer_challenge()` it is redirected to the login URL instead. There is no `permitAll()` rule: see [Public Routes](../authorization/url-based.md#public-routes).

### Step 4: Update Expression Syntax

| Spring Security | Actix Security |
|-----------------|----------------|
| `hasRole("ADMIN")` | `hasRole('ADMIN')` or `has_role('ADMIN')` |
| `hasRole('ADMIN')` | `hasRole('ADMIN')` or `has_role('ADMIN')` |
| `expr1 and expr2` | `expr1 AND expr2` or `expr1 && expr2` |
| `expr1 or expr2` | `expr1 OR expr2` or `expr1 \|\| expr2` |
| `!expr` | `NOT expr` or `!expr` |
| `not expr` | `NOT expr` or `!expr` |

> **Note:** Since v0.2.2, both Spring-style (camelCase, AND/OR/NOT) and Rust-style (snake_case, &&/||/!) are supported.

### Step 5: Update Custom Expressions

**Before (Java):**
```java
public class CustomSecurityExpressionRoot extends SecurityExpressionRoot
    implements MethodSecurityExpressionOperations {

    public boolean isPremium() {
        return premiumService.isPremium(getAuthentication().getName());
    }
}
```

**After (Rust):**
```rust
// A function in scope of the handler: the user first, then the arguments
// written in the expression
pub async fn is_premium(user: &User) -> bool {
    premium_service().is_premium(user.get_username()).await
}

#[pre_authorize("is_premium()")]
#[get("/premium")]
async fn premium(user: AuthenticatedUser) -> impl Responder { /* ... */ }
```

`#[pre_authorize]` does not read an `ExpressionRoot`. That trait adds functions to `ExpressionEvaluator`, for expressions evaluated at run time: see [Custom Expressions](../expressions/custom.md).

### Step 6: Update Password Encoding

**Before (Java):**
```java
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
}
```

**After (Rust):**
```rust
let encoder = Argon2PasswordEncoder::new();
```

### Step 7: Update Security Context Access

**Before (Java):**
```java
Authentication auth = SecurityContextHolder.getContext().getAuthentication();
String username = auth.getName();

if (auth.getAuthorities().stream()
        .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"))) {
    // Admin logic
}
```

**After (Rust):**
```rust
async fn handler(user: AuthenticatedUser) -> impl Responder {
    let username = user.get_username();

    if user.has_role("ADMIN") {
        // Admin logic
    }

    HttpResponse::Ok()
}
```

A handler takes the user as a parameter. `SecurityContext` is for code that does not receive it: since 0.6.1 `SecurityTransform` fills it for everything it wraps (see [Security Context](../features/security-context.md)).

## Common Migration Issues

### Issue: ROLE_ prefix not working

**Problem:** `#[secured("ROLE_ADMIN")]` doesn't match users with "ADMIN" role.

**Solution:** Actix Security doesn't use the ROLE_ prefix. Use `#[secured("ADMIN")]` instead.

### Issue: Expression operators not recognized

**Problem:** `#[pre_authorize("hasRole('ADMIN') && hasAuthority('write')")]` fails.

**Solution:** Since v0.2.2, both Rust-style (`&&`/`||`/`!`) and Spring-style (`AND`/`OR`/`NOT`) operators are supported. If you're using an older version, upgrade to 0.2.2+ or use `AND`/`OR`/`NOT`.

### Issue: Double quotes in expressions

**Problem:** `#[pre_authorize("hasRole(\"ADMIN\")")]` fails.

**Solution:** Use single quotes: `#[pre_authorize("hasRole('ADMIN')")]`.

### Issue: Missing AuthenticatedUser

**Problem:** Handler doesn't compile with security macro.

**Solution:** Add `AuthenticatedUser` parameter to secured handlers:

```rust
#[secured("USER")]
#[get("/profile")]
async fn profile(user: AuthenticatedUser) -> impl Responder { ... }
```

### Issue: permit_all still requires auth

**Problem:** `#[permit_all]` endpoint returns 401.

**Solution:** `#[permit_all]` does not make a route public. Behind `SecurityTransform`, `RequestMatcherAuthorizer` answers `401`, or redirects to the login URL, every request without a user, whether a rule matches the path or not. Only the login URL itself is let through. Register the route outside the scope that the middleware wraps: see [Public Routes](../authorization/url-based.md#public-routes).

## Testing Migration

```rust
#[actix_web::test]
async fn test_migrated_security() {
    let app = create_test_app().await;

    // Test role check
    let req = test::TestRequest::get()
        .uri("/admin")
        .insert_header(("Authorization", basic_auth("admin", "admin")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Test expression
    let req = test::TestRequest::post()
        .uri("/posts")
        .insert_header(("Authorization", basic_auth("user", "user")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // Check expected status based on user's roles/authorities
}
```
