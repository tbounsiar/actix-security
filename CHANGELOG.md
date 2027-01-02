# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.10.0] - 2027-01-02

### Security
- `SecurityExpression::parse` and `ExpressionEvaluator::evaluate_str` refuse an
  expression with more than 128 operators and opening parentheses, those of
  function calls left out, with the new `ParseError::TooComplex`. The parser
  and the evaluator recurse once per operator and per group: a text nested
  about a thousand times deep overflowed the stack, which stops the process.
  An application that parses a text it does not control was exposed. The
  macros parse at build time, and the rest of the crate parses no expression.
  An `Expression` built by hand has no limit: the application has to bound its
  depth.
- `ChannelSecurity`: a `require_https` pattern that names a `+`, written `+` or
  `%2B`, now covers a request that sends either. With a rule for `/files/a+b`,
  that path was redirected while `/files/a%2Bb` was served over plain HTTP,
  and both give the handler the same path parameter.
- `KeyExtractor::IpAndEndpoint` counts `/users/a+b` and `/users/a%2Bb`
  together. Both give the handler the same path parameter and each had its own
  count, so a client got more requests than the limit on a route that takes an
  email address in its path. A path that the firewall refuses (`%2F`, `%25`,
  `//`, a dot segment) is now counted on the IP alone, all such paths
  together: a limiter that is not inside `SecurityTransform` gave one count to
  each of their spellings, and several reach the same handler with the same
  parameter.

### Added
- `one-time-token` feature, part of `full` (it enables `user-details`): the
  building blocks of a login by a link sent to the user. `OneTimeToken` is 32
  bytes from the CSPRNG in base64url, with a redacted `Debug` and no
  `Display`. A `OneTimeTokenStore` keeps a `OneTimeTokenEntry` for it: the
  SHA-256 hash of the token, the username and the expiry, never the token.
  `take` removes and returns an entry in one step, so a token is used once.
  `InMemoryOneTimeTokenStore` is bounded (100,000 entries by default), refuses
  a new entry when it is full and never drops a live one to make room.
- `OneTimeTokenService` and `OneTimeTokenDelivery`, in the `one-time-token`
  feature. `request(username)` returns at once and says nothing: the user
  lookup, the store write and the delivery run in a background task, for
  known and unknown names alike. At most `max_pending_requests` (64) run at
  once, each given up after `request_timeout` (30 seconds), with as long
  again to remove its token, and a user has at most `max_live_per_user` (3)
  unexpired tokens; past either bound, the request is dropped and the
  earlier links stay valid.
  `consume(token, client_address)` spends the token, checks its expiry
  (`lifetime`, 5 minutes), loads the user again and asks the
  `login_attempt_guard` if one is set, then removes the other tokens of the
  user and returns the `User`. Every refusal is the same
  `OneTimeTokenError::Refused`; the cause goes to the audit log and the
  `metrics` counters under the credential `one_time_token`, without the
  token, its hash or the link. The crate adds no route: two handlers of the
  application call the service.
- Guide page "One-Time Token Login" and the `one_time_token` example: the
  two routes, the `GET` page with a button that spends nothing, its
  `Referrer-Policy` and `Cache-Control` headers, the rate limiter on both
  routes, a delivery that builds the link from a configured URL, a sketch of
  a SQL store, and the limits of the feature.
- `UserDetailsService::load_user_fresh(username)`: the account as the store
  has it now, past any cache. Its default calls `load_user_by_username`, so a
  service that reads its store at each call has nothing to change.
  `CachingUserDetailsService` overrides it: it asks the service it wraps,
  keeps the user it got in place of the cached one, and drops the entry under
  `username` when the store has no such user or refuses the account; a user
  cached under another spelling stays until it expires.
  `OneTimeTokenService::consume` reloads the user with it, so an account
  disabled since the link was sent is refused behind a
  `CachingUserDetailsService` too. Password logins keep
  `load_user_by_username`.

### Changed
- **Breaking:** `SecurityExpression::parse` refuses an expression with more than
  128 operators and opening parentheses, and `ParseError` has a new variant for
  it, `TooComplex`.
- The `saml` feature requires `x509-cert` 0.3 (0.2 before). It shares `der`
  0.8 with `rsa`, so `der` 0.7 and `spki` 0.7 are no longer built.
- The `bcrypt` feature requires `bcrypt` 0.19 (0.16 before). The format of
  the hashes does not change.

## [0.9.0] - 2027-01-01

### Added
- `metrics` feature, part of `full`: the components count their security
  events in `actix_security_events_total`, through the `metrics` 0.25 facade,
  with the labels `event`, `credential` and `reason`. The application installs
  the exporter: the guide has a page about it, and `metrics` is a new example.
  It does not need `audit`, and no label holds a value of the request.
  Refused password checks and dropped account lock records have counters of
  their own, `actix_security_password_checks_refused_total` and
  `actix_security_account_lock_records_dropped_total`: the audit events
  `PASSWORD_CHECK_REFUSED` and `ACCOUNT_LOCK_RECORDS_DROPPED` stand for
  several of them.
- `error-pages` feature, part of `full`: the `ErrorPages` middleware gives a
  browser an HTML page, in the style of the default login page, in place of the
  empty or one-line body of the 403, 429 and 503 answers of this crate. The
  status and the headers of the answer stay. `Vary: Accept, Sec-Fetch-Mode` is
  added for every client, and `Cache-Control: no-store` with a page. Other
  clients get the body they had, and the answers of the application are left
  alone. The application registers the route of the stylesheet.
  `ErrorPages::render` gives the same pages from a handler. The book has a page
  on it, and the `form_login` example shows it.

### Changed
- The HTML pages of the examples share one stylesheet and one structure, those
  of the default login page: light and dark, readable on a phone, with a label
  on every field. The `form_login` and `security_complete` examples no longer
  have a stylesheet of their own.

## [0.8.0] - 2026-12-29

### Security
- `rsa` 0.9 is no longer a dependency: it is open to a timing attack on
  private keys (RUSTSEC-2023-0071). `saml` moves to `rsa` 0.10, and `oauth2`
  requires `openidconnect` 4.1.1, which does the same. Neither feature was
  exposed: they only verify signatures. Both now accept provider keys of up
  to 8192 bits, instead of 4096, and `oauth2` refuses keys of less than 1024
  bits.

### Added
- `LoginPage`, a default login page for form login: one HTML page and one
  stylesheet, light and dark, without a script, that work under
  `SecurityHeaders::strict()`. The application name, logo, language, texts and
  accent colours can be changed. The application registers the two routes: see
  the book.

## [0.7.1] - 2026-12-27

### Security
- CSRF: a refused request no longer writes to its session. A form posted from
  another site, sent without the session cookie, was answered `403` with a new
  session cookie that replaced the one of the visitor: with cookie sessions,
  any site could log a visitor out.
- Account locking: `cleanup` and a full table forget the lockouts of an account
  two attempt windows after its last lock ends. They counted from the last
  failure, so a lock longer than that was forgotten when it ended and the next
  one was the shortest again.
- `UserDetailsAuthenticator` checks a password when the user store returns an
  error, a disabled account for example. The answer came sooner than for a
  wrong password and told such accounts from the others. With a login attempt
  guard, a login on an account that the store refuses now waits like the others
  and counts as a failure. A storage error does not count.
- A login attempt whose password check panics is a failure for the login
  attempt guard of `MemoryAuthenticator` and `UserDetailsAuthenticator`. It was
  not counted.
- `PendingAttempt::fail_unknown_user` ends an attempt on a name that has no
  account, and keeps the name out of the audit log. A login handler that calls
  `begin_attempt` could only call `fail`, and the lock of a made-up name was
  logged with it: it may be a password typed in the wrong field. Call the new
  method in such a handler. If the name is another spelling of an account that
  the manager already follows, the name of that account is still logged.
- Resource server and OIDC logins: a request dropped while the signing keys are
  being fetched no longer cancels the fetch nor the delay before the next one.
  Clients that connect and leave could cause a fetch each.

### Added
- `FormLoginConfig::read_form(..)` reads a login form, taken as
  `Form<LoginFields>`, with the parameter names of the configuration. It
  refuses a username or a password that is missing, empty or sent twice, with
  a `LoginFormError`.
- Examples `rate_limiting`, `account_locking` and `remember_me`, each with a
  README and tests of the requests it refuses.

### Changed
- `argon2` 0.6. Hashes stored by earlier versions still verify, and the limits
  on stored parameters are the same.
- `hmac` 0.13 and `sha2` 0.11. Remember-me cookies signed by 0.7.0 and
  `$bcrypt-sha256$` hashes are still accepted.

### Fixed
- `LoginForm` reads the remember-me checkbox named `remember-me`, the default
  of `RememberMeConfig`. It was ignored; `remember_me` still works.
- `LoginForm` accepts a remember-me checkbox sent more than once, as with a
  hidden input next to it: it is on if one of the values is.
- `AccountLockManager` frees the place of an attempt that `permits` let through
  after one minute, when `failed`, `succeeded` or `abandoned` is never called.
  The logins of the account ended up waiting for ever. The limit needs a Tokio
  runtime with timers, as Actix's is.
- `is_locked`, `get_lock_status`, `get_account_stats` and `check_login` show a
  lock made by failures under another spelling of the name at once, not from
  the next attempt on the account.
- A shared Microsoft issuer written with capitals gets the error that says what
  to configure, not a discovery failure.
- `Debug` of `IdTokenClaims` and `OidcUser` does not print the nonce.

## [0.7.0] - 2026-12-27

### Added
- `SecurityTransform::method_security_only()`, for an application that
  protects each handler with a macro or an `AuthenticatedUser` parameter
  instead of URL rules.
- `JwkSetConfig::allow_any_issuer()` and `allow_any_audience()` give up the
  check of the `iss` or `aud` claim.
- With the `audit` feature, every component reports what it refuses:
  passwords, JWT, bearer and refresh tokens, API keys, remember-me tokens,
  sessions, LDAP, SAML, OAuth2, CSRF, rate limiting, request paths, WebSocket
  handshakes and the security macros. `SESSION_CREATED`, `SESSION_EXPIRED` and
  `LOGOUT` are reported too. The guide lists the events.
- `AuditLogger::min_severity(..)`, `SecurityEventSeverity::Debug` and the
  event types that go with the new events.
- `AccountLockManager::begin_attempt` and `PendingAttempt`: a login attempt
  that counts from before its password check. `LoginAttemptGuard::abandoned`
  is called when a permitted attempt ends without an answer.
- `LockConfig::identifier_normalizer(..)` and `normalize_identifier`.
- `MemoryAuthenticator::with_encoder(..)`, available without any password hash
  feature.
- `Argon2PasswordEncoder::with_params(memory, iterations, parallelism)`, and
  `upgrade_encoding` for Argon2.
- `DelegatingPasswordEncoder::argon2_encoder(..)`, `bcrypt_encoder(..)` and
  `allow_plain_text_passwords()`.
- `insecure_for_tests()` on the four password encoders.
- `oauth2::Nonce` and `oauth2::PkceCodeVerifier` are exported: calling
  `exchange_code` no longer takes a dependency on `openidconnect`.
- OAuth2: `OAuth2Config::required_acr_values(..)` and
  `max_authentication_age(..)` ask the provider for a kind of authentication
  and check the ID token. `acr`, `amr` and `auth_time` are exposed.
- OAuth2: `OAuth2User` carries the registration id and the issuer.
- SAML: `SamlConfig::role_mapping(value, role)`. Once it is used, a value
  without a mapping gives no role.
- SAML: `SamlConfig::accept_name_id_format(..)`, and `authn_context_class` and
  `authn_instant` in `SamlAuthResult`.
- SAML: `SamlConfig::accept_authn_context_class(..)` and
  `SamlAuthResult::session_not_on_or_after`.
- LDAP: `LdapConfig::group_role_mapping(dn, role)`, `username_attribute(..)`
  and `validate()`, and `LdapAuthResult::username(..)`.

### Changed
- **Breaking:** `SecurityTransform` panics at startup when it has no
  authorizer. It let every request reach the handlers. Call
  `config_authorizer(..)` or `method_security_only()`.
- **Breaking:** a built-in expression function called with a number of
  arguments it does not take is a compile error in `#[pre_authorize]` and
  `#[post_authorize]`, and an error in `SecurityExpression::parse`.
  `ParseError` has a new variant for it, `InvalidArguments`.
- **Breaking:** the policy of `SecurityHeaders::strict()` is
  `default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors
  'none'; form-action 'self'`.
- **Breaking:** `SecurityHeaders` panics at startup on a value that cannot be
  sent as a header. It left the header out with a warning. `validate()` still
  returns the error.
- **Breaking:** `add_matcher` panics on a percent-encoded character such as
  `%2B` or `%20`. Patterns are matched against the decoded path.
- **Breaking:** jsonwebtoken 12 replaces version 9, with its `rust_crypto`
  backend. `Algorithm`, `TokenData` and the errors inside `JwtError` are
  those of version 12, and `Algorithm` is `#[non_exhaustive]`.
- **Breaking:** `JwkSetDecoder::new` returns an error without an issuer and
  an audience. Set them, or call `allow_any_issuer()` or
  `allow_any_audience()`.
- **Breaking:** the resource server refuses a JWT whose `typ` header is
  present and is neither `JWT` nor `at+jwt`. `required_typ` replaces this
  rule.
- **Breaking:** the username of an API key is its owner, or its id without
  one. It was its name.
- **Breaking:** the `session` feature uses actix-session 0.12. Sessions stored
  by 0.10 are read.
- **Breaking:** `BCryptPasswordEncoder` accepts a cost from 10 to 16, PBKDF2
  from 600,000 to 2,000,000 iterations, and scrypt the parameters OWASP
  recommends or more, N=2^17, r=8, p=1 by default. Weaker stored hashes still
  verify, and `upgrade_encoding` reports them.
- **Breaking:** `MemoryAuthenticator::new()` and
  `AuthenticationManager::in_memory_authentication()` use the first enabled
  hash of Argon2, BCrypt, scrypt and PBKDF2, and do not exist without one.
- **Breaking:** `DelegatingPasswordEncoder` refuses `{noop}` passwords unless
  `allow_plain_text_passwords()` is called. A `DefaultEncoder` variant exists
  only with the feature of its encoder.
- **Breaking:** `SamlConfig`, `SamlAssertion`, `SamlAuthResult`,
  `OAuth2Config`, `OAuth2User`, `IdTokenClaims` and `LdapConfig` have other
  public fields, and `SamlError` a new variant, `RelayStateTooLong`: struct
  literals and exhaustive matches need updating.
- **Breaking:** `AccountLockManager` follows identifiers without surrounding
  spaces and in lower case, and counts every spelling of a name together,
  those the user store does not have included. Call `unlock()` for a new
  account whose name may have been tried before. A successful login clears the
  failures recorded under the same spelling only. `LockConfig` has a new
  public field.
- **Breaking:** `LoginAttemptGuard::permits` of `AccountLockManager` takes one
  of the attempts of the account, where it only told whether the account was
  locked. Code that calls it has to end each permitted attempt with one of
  `failed`, `succeeded` or `abandoned`. Otherwise the logins of that account
  end up waiting for ever.
- A stored password that an encoder cannot evaluate, such as `{null}`, a
  disabled algorithm or a cost above the limit, costs one hash before it is
  refused. The time of the refusal told that the account exists.
- **Breaking:** the logger given to `init_global_logger` receives the events of
  the crate. Handlers run during the request and must not block.
- **Breaking:** `SecurityEventType` and `SecurityEventSeverity` are
  `#[non_exhaustive]`, and `SecurityEvent` has a private field.
- `AUTHENTICATION_SUCCESS` is also reported for logins made by calling an
  authenticator or a login service. `ACCOUNT_LOCKED` is also reported for
  locks recorded by a handler. `AUTHENTICATION_REQUIRED` has `challenges`
  instead of `auth_method`.
- Login attempts on one account beyond `max_attempts` in progress wait for one
  to end.
- **Breaking:** OAuth2: the username is `<registration id>|<subject>`, and
  `OAuth2User::username()` returns a `String`.
  `use_bare_subject_as_username(true)` keeps the subject alone.
- **Breaking:** OAuth2: `OAuth2User::provider` is renamed `registration_id`,
  and `OAuth2Provider::Custom` needs a `registration_id`. Users stored in
  sessions have to log in again.
- **Breaking:** OAuth2: `issuer_uri` turns on OIDC for any provider.
  `authorization_param` refuses the parameters the client controls, and
  `max_age`.
- **Breaking:** OAuth2: the URLs of the provider must use HTTPS, those of the
  discovery document included, unless `dangerous_allow_http()` is called.
- **Breaking:** SAML: `idp_entity_id` is required and is a `String`.
- **Breaking:** SAML: the authentication context class of the assertion must
  be the configured one or one given to `accept_authn_context_class`. A
  request that sets `authn_context` to another class needs exactly that class.
- **Breaking:** SAML: with a `name_id_format` other than `Unspecified`, which
  the Okta, Azure AD and Google Workspace presets set, the `NameID` of the
  assertion must have that `Format`. Allow others, a missing one included,
  with `accept_name_id_format`.
- **Breaking:** SAML: the response to a request sent with `force_authn(true)`
  must have an `AuthnInstant` no older than the request, within the clock skew.
- **Breaking:** SAML: every `AudienceRestriction` must name `entity_id`.
  `SamlAssertion::audiences` is replaced by `audience_restrictions`, one list
  for each element.
- **Breaking:** SAML: `start_login`, `store_pending_request` and
  `initiate_login` return a `Result`. A relay state over 1024 bytes is
  refused.
- **Breaking:** SAML: `map_attribute` accepts only the field `email`, the only
  one it ever used.
- **Breaking:** LDAP: `LdapAuthenticator::new` returns a `Result`, and
  `LdapOperations` has a new method, `configure`, which receives the
  configuration.
- **Breaking:** LDAP: an `ldap://` URL without StartTLS is refused, unless
  `dangerous_allow_cleartext()` is called.
- **Breaking:** LDAP: the username is the one the directory returns, not the
  one the user typed.
- **Breaking:** LDAP: without a mapping, only the groups under the group
  search base give a role.
- **Breaking:** LDAP: `MockLdapClient` needs the new `test-util` feature,
  which `full` does not include.
- LDAP: a login stops after `operation_timeout`.
- `JwtAuthenticator::new` and `JwtTokenService::new` panic on an RSA key of
  less than 2048 bits. Such a key was already unusable.
- `JwtAuthenticator` refuses a token with a `crit` header it does not know.

### Removed
- **Breaking:** OAuth2: `jwk_set_uri`. Discovery gives the keys.
- **Breaking:** SAML: `sign_authn_request`, `sp_private_key`,
  `sp_certificate`, `sso_binding` and `session_timeout`. They had no effect.
- **Breaking:** API keys: `ApiKeyConfig::realm` and `get_realm`. They had no
  effect.
- The `/saml/demo-response` route of the `saml_auth` example, which signed a
  user in without a SAML response.

### Fixed
- `OAuth2Client` reads the signing keys of an OIDC provider again after a
  rotation, without a restart. A key the provider withdrew stops being
  accepted. While discovery fails, the former keys serve for one hour.
- `OAuth2Client`, `ClientCredentialsManager`, `JwkSetDecoder` and the token
  introspection send a `User-Agent`. GitHub refuses a request without one.
- `OAuth2Provider::Microsoft` without the `issuer_uri` of a tenant returns
  `OAuth2Error::Configuration`, which names the option, before any request.
- `IdTokenClaims::nonce` and `at_hash` are filled. An `at_hash` that does not
  match the access token refuses the login.
- The `openid` scope is sent once.
- SAML: redirects keep the query of the IdP URL. With a URL such as
  `https://accounts.google.com/o/saml2/idp?idpid=...` the request was lost.
- `regenerate_token` replaces the CSRF token on a path exempted with
  `ignore_path`, where it did nothing.
- `CachingUserDetailsService` keeps a user under the username the store
  returned: a write or an `invalidate` that names another spelling reaches the
  cached entry.
- A user loaded before a cache invalidation is not cached after it, and a
  write whose request is dropped invalidates the cache.
- OAuth2: `authorization_param` and `username_attribute` are honored. They
  were stored and ignored.
- OAuth2: a user with provider attributes can be read back from a session.

### Security
- `not hasRole('BANNED', 'SUSPENDED')` ignored the second role and let a
  suspended user in, and `not hasAnyRole()` was true for everyone in
  `SecurityExpression`. Both are refused.
- A URL rule written with `%2B` did not cover a request sent with `+`, which
  reaches the same handler. Such a pattern is refused.
- A JWT whose `exp` or `nbf` is not a number is refused. The resource server
  took a malformed `nbf` for a missing one (GHSA-h395-gr6q-cpjc in
  jsonwebtoken).
- The name of an API key can no longer pass for a username in an access rule.
- The login examples log in through the library: new session id, CSRF tokens
  in `form_login`, `security_complete` and the single sign-on ones, password
  checks off the worker threads at the same cost for an unknown user,
  no signing secret in the source. `security_complete` no longer tells the
  visitor that an account is locked, and `oauth2_google` and `oidc_keycloak`
  use `OAuth2Client` with PKCE, nonce and ID token validation. Compare the code
  copied from an earlier version with the new one.
- Refused credentials are logged as `AUTHENTICATION_FAILURE`, a warning with
  the fields `credential` and `reason`. They were logged like a request without
  credentials, at the debug level.
- `AUTHENTICATION_BACKEND_ERROR` writes the username only when the store found
  it: what was typed there may be a password.
- Wrong passwords sent in parallel share `max_attempts`. Each of them was
  checked.
- **Breaking:** bcrypt no longer ignores what follows the 72nd byte of a
  password. A longer password is stored in the `$bcrypt-sha256$` format and
  never matches a plain bcrypt hash.
- A stored password hash with an excessive cost, or that gives a parameter
  twice, is refused before it is computed.
- Built without `argon2`, `MemoryAuthenticator::new()` no longer keeps and
  compares passwords as plain text.
- OAuth2: the same identifier at two providers is no longer the same user, and
  `login`, which users can change, is no longer an identifier.
- OAuth2: the `Debug` output of `AuthorizationRequestState` hides the state,
  the PKCE verifier and the nonce.
- SAML: the issuer is always checked.
- SAML: the request is not signed, so the user can change what it asks for in
  the browser. The authentication context class, the `NameID` format and the
  forced authentication are now checked on the assertion. An identity provider
  that writes the time of the response in `AuthnInstant`, as Keycloak 26.4
  does, defeats the last check.
- SAML and LDAP: role names are put in upper case with ASCII rules only, so
  distinct names no longer become one role.

## [0.6.1] - 2026-12-26

### Added
- `RateLimiter::trusted_proxies(..)`: the address of the client is read from
  `X-Forwarded-For` as `SecurityTransform::trusted_proxies` does. Prefer it
  to `trust_proxy_headers`, which is only safe behind a proxy that
  overwrites the header.
- `RateLimiter::ipv6_prefix_length(n)`: the network IPv6 clients are grouped
  by, 64 by default.
- `ChannelSecurityConfig::trusted_proxies(..)`: `X-Forwarded-Proto` and
  `X-Forwarded-Host` count only when the peer is one of these proxies.
- `SecurityHeaders::validate()` returns an error when a configured value
  cannot be sent as a header.
- `FormLoginConfig::remember_me_cookie_domain(..)`, the domain of the
  remember-me cookie to remove on logout.
- `JwkSetConfig::required_typ(..)`: the resource server can require the
  `typ` header of the tokens, such as `at+jwt` (RFC 9068). Not checked by
  default.

### Changed
- Requires actix-web 4.15 or later.

### Fixed
- `SecurityTransform` fills `SecurityContext` for the service it wraps:
  `get_user`, `has_role` and the others answer for the user of the request
  in handlers and in the code they call. They used to answer as for an
  anonymous request, so a check such as `!has_role("BANNED")` let everyone
  through. A spawned task or a streamed response body still has to be given
  the user.
- `SecurityHeaders` adds its headers to the responses made from the error of
  an inner middleware, such as the `429` of `RateLimiter`. The error, its
  status and its body do not change.
- `SecurityHeaders` prints a warning at startup for a value that cannot be
  sent as a header, instead of dropping it in silence.
- The form logout handler can remove a remember-me cookie issued with a
  `Domain`: give the domain to `remember_me_cookie_domain`. The browser kept
  the cookie and the next visit logged the user in again.
- SAML: the generated metadata no longer says `AuthnRequestsSigned="true"`
  with `sign_authn_request(true)`. Requests are not signed.

### Security
- `AntMatcher` matches in a time bounded by the length of the pattern times
  the length of the path. It used to backtrack over every wildcard, so a
  pattern with several `**`, or several `*` in one segment, could hold a
  worker for minutes on a path of a few kilobytes. It is used by channel
  security and by the paths excluded from rate limiting. Matches and
  extracted variables are unchanged.
- A URL rule that names a `+` also applies to a request sent with `%2B`. The
  router keeps `%2B` in the path while `web::Path` decodes it, so
  `/files/a%2Bb` missed the rule of `/files/a\+b` and reached the handler
  with the same name. Such a request must now satisfy the rules of both
  forms. A custom authorizer that names a `+` has to check `%2B` and `%2b`
  itself.
- A `SecurityTransform` nested in another one, without `trusted_proxies` of
  its own, keeps the client address the outer one resolved. It used to
  replace it with the address of the reverse proxy, which `hasIpAddress`
  then checked.
- `RateLimiter` counts IPv6 clients by /64 network. A client could use a new
  address of its own network for each request and never reach the limit. An
  IPv4-mapped IPv6 address counts as its IPv4 address. With
  `trust_proxy_headers(true)`, a forwarded value that is not an IP address
  is ignored and the peer address is used.
- `ChannelSecurity` ignores the scheme of the request target. `GET
  https://host/path HTTP/1.1` on a plain connection was served as if it had
  arrived over TLS.
- `SecurityEvent::to_log_line` and `TracingHandler` escape the name of a
  `Custom` event, which could hold a line break or forge fields. U+2028,
  U+2029 and the bidirectional formatting characters are escaped in every
  value of the log line.
- JWT: `JwtAuthenticator::new` and `JwtTokenService::new` panic when the key
  does not fit the algorithm: a PEM key with HS256, HS384 or HS512, or an
  HMAC secret with any other algorithm.
  `with_rsa_public_key(..).algorithm(HS256)` used the public key as an HMAC
  secret, so anyone holding it could sign tokens.
- Resource server: a JWT with a `cnf` claim (bound to a client certificate
  or a DPoP key) or a `crit` header is refused. The binding and the
  extensions were ignored.
- OAuth2: the discovery, token and userinfo requests of the authorization
  code flow end after 10 seconds and refuse a response over 512 KiB. They
  had no limit.
- SAML: while unsolicited responses are refused, a signature must cover the
  request a response answers: the response is signed, or the signed
  assertion carries `InResponseTo` on a `SubjectConfirmationData`. An IdP
  that signs only the assertion and leaves the attribute out is refused.
- SAML: at most 100,000 requests wait for their response, and the oldest is
  dropped when the table is full. The table had no limit and was scanned at
  each login.
- SAML: the `Debug` output of `SamlConfig` no longer shows `sp_private_key`.

## [0.6.0] - 2026-12-24

### Added
- Login attempt guard. `MemoryAuthenticator` and `UserDetailsAuthenticator`
  take a `LoginAttemptGuard` with `login_attempt_guard(...)`: it is asked
  before each password check, told about a wrong password, and asked again
  before a right one is accepted, for HTTP Basic through `SecurityTransform`
  and for `authenticate` called from a login handler. An attempt it refuses
  is answered like wrong credentials, after the same password check.
  `AccountLockManager` implements the trait: given to an authenticator, it
  locks an account after `max_attempts` wrong passwords, keeps no record for
  a user the store does not have, and logs `ACCOUNT_LOCKED` with the `audit`
  feature. `authenticate_from(username, password, address)` gives the guard
  the address of the client; behind `SecurityTransform` it gets the address
  resolved with `trusted_proxies`. A right password clears the failures
  that came from its own address and leaves those of other addresses, so
  wrong passwords sent between the logins of the owner still add up to a
  lock. `authenticate(username, password)` gives the guard no address: its
  logins count as coming from one client, and a right password then clears
  every failure recorded without an address. The same goes for the clients
  of a Unix domain socket listener, whose requests have no peer address.
- `AccountLockManager::record_success_unless_locked(identifier,
  ip_address)`: records a successful login unless the account is locked,
  and tells whether the login stands, in one step. `record_success` after a
  password check lifts a lock that the failures of parallel requests set
  while the check was running. With `reset_on_success` it clears the
  failures recorded from `ip_address` only; `record_success` still clears
  them all. A handler has to give a refused login the answer it gives a
  failure that found the account locked, or a client that sends several
  passwords at once learns which one was right.
- `client_address(&HttpRequest)`: the client address `SecurityTransform`
  resolved for a request, for a login handler that counts failed logins by
  address or calls `authenticate_from`. `resolve_client_address(&HttpRequest,
  &[IpAddressMatcher])` resolves it the same way for a handler that the
  middleware does not wrap.
- Concurrent session control (`session` feature), Spring's
  `sessionManagement().maximumSessions(n)`:
  `SessionConfig::concurrent_sessions(ConcurrentSessionControl)` with
  `maximum_sessions(n)` (default 1), `unlimited_sessions()` and
  `max_sessions_prevents_login(bool)`. `login` registers a random session
  identifier in a `SessionRegistry`; a login over the limit either fails
  with `SessionError::MaxSessionsExceeded` or expires the user's least
  recently used sessions. `SessionAuthenticator` rejects and empties a
  session that is expired, removed or not registered, so the request is
  answered as unauthenticated (401 or redirect to the login URL);
  `get_session_user` and `is_authenticated` make the same check for
  handlers that read the session themselves. `logout` removes the session
  from the registry. The check and the registration are atomic, so
  simultaneous logins cannot exceed the limit.
- `SessionRegistry` trait and `InMemorySessionRegistry`, bounded by an idle
  timeout (30 minutes by default) and a maximum number of entries (100,000
  by default); `SessionInformation`, `SessionLimit`,
  `SessionAuthenticator::check_concurrent_session`.
- `ClientCredentialsManager` (`oauth2` feature): OAuth2 client credentials
  grant for service-to-service calls, like Spring's
  `OAuth2AuthorizedClientManager` with
  `ClientCredentialsOAuth2AuthorizedClientProvider`. Configured with
  `ClientCredentialsConfig` (token URI, client id and secret, scopes,
  `ClientSecretBasic` or `ClientSecretPost`). The token is cached and
  replaced once it expires within the clock skew (60 seconds by default);
  concurrent callers share one token request. `authorize` attaches the token
  to a `reqwest` request as a sensitive `Authorization: Bearer` header,
  `invalidate` drops a token a resource server rejected. The token URI must use HTTPS, redirects are not
  followed, responses are capped in size and time, only `Bearer` tokens are
  accepted, and the secret, the token and the endpoint's error description
  stay out of errors and `Debug` output.
- `Access::any_of(rules)`: a URL rule that grants access when at least one
  of the given rules does, for instance a role or an authority.
- `SamlConfig::max_response_size` (`saml` feature): the largest
  base64-encoded `SAMLResponse` that `process_response` accepts, 256 KiB by
  default.
- SAML (`saml` feature): `SamlAuthenticator::process_response_for(response,
  expected_request_id)` accepts only the response to the request the
  application started for this browser (see Security).
  `SamlAuthenticator::start_login` creates and stores the request like
  `initiate_login`, and returns a `SamlLogin` with the redirect URL and the
  request ID to keep. `SamlAuthResult::in_response_to` is the ID of the
  request a response answered.
- `request_path(&ServiceRequest)`: the percent-decoded request path, the
  one the router dispatches on and `RequestMatcherAuthorizer` matches its
  rules against. A custom `Authorizer` has to read the path there, not with
  `req.path()`.
- Session timeouts (`session` feature): `SessionConfig::idle_timeout` and
  `SessionConfig::max_lifetime` end a session that was not used for a
  while, or that is older than a given age, whatever the session store (see
  Security). `no_idle_timeout` and `no_max_lifetime` remove a limit;
  `get_idle_timeout`, `get_max_lifetime`, `timestamps_key` and
  `get_timestamps_key` complete the configuration. The defaults are
  `SessionConfig::DEFAULT_IDLE_TIMEOUT` and
  `SessionConfig::DEFAULT_MAX_LIFETIME`.
- JWT refresh tokens (`jwt` feature), see Security:
  - `JwtTokenService::refresh_tokens_for(refresh_token, &user)` exchanges a
    refresh token for a pair that carries the roles and authorities of the
    user given, loaded again by the application.
  - `JwtTokenService::max_session_lifetime(duration)` lets refreshes extend
    a session up to that age.
  - `JwtTokenService::refresh_token_store(store)` records the sessions in a
    `RefreshTokenStore`: a refresh token is then exchanged once, an
    exchanged token presented again ends its session
    (`JwtError::Reused`), and `revoke_refresh_token` (logout) and
    `revoke_user` end sessions before their time. A refresh token the
    store does not know is refused, so users log in again once when a
    store is first configured. `InMemoryRefreshTokenStore` keeps at most 20
    sessions per user and 100,000 in all; it lives in the process, so a
    restart or a second instance needs an implementation over a shared
    store. `Rotation` is what a store answers to an exchange.
  - Refresh tokens carry `jti`, the session (`sid`) and the time of the
    login (`auth_time`); `Claims::session_id()` and `Claims::auth_time()`
    read them.
- `PasswordCheckLimit`: runs password checks on the blocking thread pool, a
  bounded number at a time with a bounded number waiting, and refuses the
  rest with `PasswordCheckError::Overloaded` (see Security).
  `PasswordCheckError` is `#[non_exhaustive]`.
  `PasswordCheckLimit::shared()` is the limit of the process: one check per
  core at once, sixteen waiting for each (64 at least).
  `MemoryAuthenticator`, `UserDetailsAuthenticator` and
  `InMemoryUserDetailsService` use it unless `password_check_limit` gives
  them another; `run` is for a login handler that checks or encodes a
  password itself. `refused()` counts the checks that were not made, and
  with the `audit` feature a `PASSWORD_CHECK_REFUSED` warning is logged for
  the first refusal of each minute.
- `AuthenticationUnavailable`: how an authenticator tells
  `SecurityTransform` that the server was too busy to check the credentials
  of a request. The request is answered `503 Service Unavailable` with
  `Retry-After` instead of going on as anonymous, unless another
  authenticator of a `DelegatingAuthenticator` authenticates it. With the
  `audit` feature the middleware logs `AUTHENTICATION_UNAVAILABLE` at debug
  level. A failure that may come from one account (a storage error, a
  password check that did not finish) is not reported: it is answered like
  wrong credentials, and `MemoryAuthenticator` now logs it as
  `AUTHENTICATION_BACKEND_ERROR`, as `UserDetailsAuthenticator` did.
- `MemoryAuthenticator::authenticate(username, password)` checks
  credentials for a login handler. It returns
  `Result<Option<User>, PasswordCheckError>`: an error means that the
  password was not checked.

### Changed
- Sessions end after 30 minutes without a request and 12 hours after the
  login, by default (see Security). This follows for an application that
  upgrades:
  - a session created by an earlier version carries no times and is no
    longer authenticated, so users log in again once;
  - a session written by hand (the user and the flag inserted without
    `SessionAuthenticator::login`) is not authenticated either;
  - reading the session user may write to the session, at most once a
    minute (every tenth of the idle timeout when that is shorter), and
    actix-session then sends the session cookie again. Code
    that holds the guard returned by `Session::entries` across
    `get_session_user` or `is_authenticated` panics when that write
    happens: drop the guard first;
  - with a session store that keeps the state on the server, each of these
    writes restarts the TTL of the store. Where handlers only read the
    session, that TTL ended a session a fixed time after the login; it now
    ends one that is not used. Set `max_lifetime` to the age at which a
    session has to end, when it is shorter than 12 hours;
  - with `CookieSessionStore`, a client has to send back the cookie it last
    received. One that keeps sending the cookie of the login is ended 30
    minutes after it.

  `SessionConfig::new().no_idle_timeout().no_max_lifetime()` restores the
  earlier behaviour.
- `SessionAuthenticator::login` on a session that holds a user checks that
  session first, as a read of the user does. A session that has ended is
  emptied before the login, so nothing the application kept in it is
  carried into the new one. A login in a session within its limits still
  keeps the attributes, as `MigrateSession` says.
- `SessionAuthenticator::is_authenticated` requires the session to hold a
  user and to pass the checks of `get_session_user`. It went by the flag
  alone.
- `SessionConfig::timeout` sets the idle timeout and panics on a zero
  duration. It stored a value that was never enforced. It stays deprecated
  in favour of `idle_timeout`; `get_timeout` returns the idle timeout.
- `OAuth2Error` implements `PartialEq` and `Eq`.
- `Access`: everything set on one rule has to hold. A rule that lists roles
  and authorities requires one of each; it used to accept either. Rewrite a
  rule that relied on the old behaviour with `Access::any_of`. `deny_all()`
  is final whatever is chained before or after it.
- `RequestMatcherAuthorizer::add_matcher` panics on a pattern that contains
  `**`, or a `*` right after a `/`. Patterns are regexes, and these are the
  wildcards of Ant-style patterns (see Security). A regex that repeats a
  slash on purpose can say `/?`: the path firewall never lets `//` through.
  A `*` that is escaped or inside a character class is still accepted.
- `ChannelSecurityConfig::allow_http` now serves the matched paths on
  whichever channel the request arrived on. It used to redirect HTTPS
  requests to `http://`. The new `require_http` keeps that behaviour
  (Spring's `requiresInsecure()`) for applications that want it.
- `JwtAuthenticator::generate_token_with_claims` adds the issuer and the
  audience set on `JwtConfig` to claims that have none. It used to sign the
  claims as given, and such a token is now refused by `validate_token`,
  which requires the configured issuer and audience (see Security). An
  `iss` or `aud` set on the claims is kept.
- `OAuth2Config::provider` no longer changes `use_pkce`: PKCE stays enabled
  for GitHub and Facebook as for the other providers. Call
  `.use_pkce(false)` for a provider that rejects the `code_challenge`
  parameter.
- `OAuth2Client::exchange_code` returns `OAuth2Error::TokenExchange`, before
  calling the provider, when PKCE is enabled and no verifier is passed. Pass
  the verifier returned by `authorization_url`. Code written for GitHub or
  Facebook when PKCE was forced off for them, and passing `None`, has to do
  so too.
- SAML: a response is rejected when its base64 form is larger than
  `SamlConfig::max_response_size` (256 KiB by default), when an element has
  more than 64 namespace declarations in scope or more than 64 attributes,
  when a namespace URI is longer than 512 bytes or a namespace prefix
  longer than 64, or when the canonical form of a signed element is more
  than 16 times the size of the response.
  `SamlResponse::from_base64` and `from_xml` refuse input over 256 KiB.
- `SamlConfig` has a new public field, `max_response_size`. Code that builds
  the struct with a literal instead of `SamlConfig::new()` has to set it.
- `SamlAuthResult` has a new public field, `in_response_to`. Code that
  builds the struct with a literal has to set it.
- The `saml` feature requires `roxmltree` 0.21.3 (0.20 before).
- `JwtTokenService`: a refresh no longer extends the session. The refresh
  token returned by an exchange expires when the one issued at login would
  have, so users log in again one refresh token lifetime after the login
  (see Security). Call `max_session_lifetime` to let refreshes extend the
  session, up to the age given. A refresh token issued by an earlier
  version counts from its own issue time.
- `JwtTokenService::validate_refresh_token` returns `JwtError::Expired`
  for a refresh token past its expiry (`JwtError::Decoding` before), and
  for one whose session has ended although the token itself has not
  expired: a token issued before a shorter `refresh_expiration_days` or
  `max_session_lifetime` was configured. With a `RefreshTokenStore`, an
  authentic refresh token presented past its expiry ends its session in
  the store: the one case where this method writes to it.
- `JwtTokenService::revoke_refresh_token` accepts a refresh token past its
  expiry, or whose session has ended, and ends its session.
- `TokenPair::expires_in` and `refresh_expires_in` give the lifetime of the
  tokens returned, which is shorter than the configured one near the end
  of a session.
- `JwtError` has four new variants: `Revoked`, `Reused`, `SubjectMismatch`
  and `Store`, and is now `#[non_exhaustive]`: a `match` on it needs a
  wildcard arm.
- `JwtTokenService` no longer implements `UnwindSafe` and `RefUnwindSafe`,
  since it can hold a `RefreshTokenStore`. Wrap it in `AssertUnwindSafe`
  where `catch_unwind` asks for them.
- `AccountLockManager` may remove a record that counts failures or holds a
  lock when its table is full, where it used to leave the new identifier
  out (see Security). A lock set by `permanent_lock_threshold` is removed
  like the others. `record_failure` no longer returns a temporary lock that
  stood for "not tracked": every failure is recorded.
- `AccountLockManager::lock_permanently`: the record does not count toward
  `max_records` and is never removed to make room. `record_count` includes
  these records.
- `AccountLockManager`: an identifier longer than 256 bytes is followed
  under its first 256 bytes and a keyed hash of the whole.
- `MemoryAuthenticator` implements `AsyncAuthenticator` and no longer
  `Authenticator`: the password is checked on the blocking thread pool, not
  in a synchronous `get_user`. `SecurityTransform` and
  `DelegatingAuthenticator` take it as before. Code that called `get_user`
  on it, returned it as `impl Authenticator` or required `Authenticator`
  for it has to use `AsyncAuthenticator`, or `authenticate` for a username
  and a password.
- `MemoryAuthenticator` and `UserDetailsAuthenticator` have a request
  answered `503 Service Unavailable` with `Retry-After: 1` when the
  password check limit is reached, right credentials included: the
  credentials were not checked, so the request is neither authenticated
  nor anonymous. `UserDetailsAuthenticator::authenticate` returns the new
  `UserDetailsError::Overloaded` in that case, and while the limit is full
  it does not ask the store for the user. `UserDetailsError` is now
  `#[non_exhaustive]`: a `match` on it needs a wildcard arm.
- `InMemoryUserDetailsService::change_password` verifies the old password
  and encodes the new one on the blocking thread pool, through the
  password check limit, and outside the lock of the user table. It has to
  be awaited inside an Actix or Tokio runtime, returns
  `UserDetailsError::Overloaded` when the limit is reached, and
  `InvalidCredentials` when the stored password changed while it worked.
- `SessionLoginService<A>` no longer requires `A: Authenticator`.

### Deprecated
- `SamlAuthenticator::process_response`: it accepts the response to any
  pending request, whichever browser started it. Use
  `process_response_for` with the request ID kept for the browser.
- `SamlAuthenticator::initiate_login`: it does not return the request ID.
  Use `start_login`.
- `WebSocketUser::extract` and `WebSocketUser::try_extract`: they return the
  user without checking the `Origin` header. Use
  `WebSocketUser::extract_with_origin`, with `OriginValidator::allow_any()`
  where every origin is meant to be accepted.
- `JwtTokenService::refresh_tokens`: it rebuilds the user from the refresh
  token, so a user who was removed or lost a role keeps the roles of the
  login until the session ends. Load the user again and call
  `refresh_tokens_for`.
- `MemoryAuthenticator::login` and `logout`: `login` checks the password on
  the calling thread, outside the password check limit, and answers at once
  for an unknown user; nothing reads the identifier it returns. Use
  `authenticate`, and a session to remember the login.

### Fixed
- URL rules: with an `any_request` rule, a path that has its own rule was
  also held to the catch-all, on behalf of its other trailing-slash form.
  `.add_matcher("/health", Access::new().authenticated())` followed by
  `.any_request(Access::new().deny_all())` denied `/health` to everyone.
  The catch-all now applies only to a path that matches no pattern; the
  pattern matching the other form still has to be satisfied.
- `SessionAuthenticator::login` returns `SessionError::InsertError` on a
  session that was purged earlier in the same request. It returned `Ok(())`
  although actix-session stores nothing in a purged session.
- `AccountLockManager`: on Windows, `get_failed_attempts`,
  `get_remaining_attempts`, `get_account_stats` and `check_login` could
  panic for an account that has a record while the host had been up for
  less than `attempt_window`, depending on the Rust toolchain.
- `AccountLockManager`: a `lockout_duration` too long for the clock, such
  as `Duration::MAX`, made the failure that locks an account panic and left
  the account unlocked. The lock now lasts as long as the clock can tell.
- Trusted proxies: a byte outside ASCII anywhere in an `X-Forwarded-For`
  line made the client address unknown. A client behind the proxy could
  put one left of the entry its proxy appends, and appear as `-` in the
  `client_ip` of the audit log. The lines are now split first, and only
  the entries that are read, from the right, are decoded.

### Security
- Password guessing: nothing counted the wrong passwords sent to
  `MemoryAuthenticator` or `UserDetailsAuthenticator`. `AccountLockManager`
  existed, but no authenticator called it, and HTTP Basic credentials are
  checked inside `SecurityTransform`, where an application has no place to
  call it from. Both authenticators now take a login attempt guard (see
  Added). It is not set by default: call `login_attempt_guard` with an
  `AccountLockManager` kept in a `static` to limit the attempts on an
  account. `LdapAuthenticator` takes no guard: use the lockout policy of the
  directory. The README and the guide presented the lockout as automatic.
- Account locking: a full record table stopped counting. Since 0.3.0
  `AccountLockManager` never removed a record that was locked or had recent
  failures, and once `max_records` of them were in the table a failure for
  any other identifier was answered as a lock and not recorded. A client
  that kept the table full, with failed logins on made-up usernames, could
  then try passwords without limit on every account that had no record yet.
  A full table now makes room for the new identifier by removing its least
  recently updated records, idle ones first, then those that still count
  failures or hold a lock. Failed logins on about nine tenths of the table
  make it forget every record older than they are: keep `max_records` above
  the number of accounts and record failures for existing accounts only, as
  the authenticators do. With the `audit` feature, records in use that are
  removed are logged as `ACCOUNT_LOCK_RECORDS_DROPPED`. The bans of
  `lock_permanently` are kept outside the bound: no failed login removes
  one, and they no longer take the place of records that count. Record keys
  are bounded to 273 bytes and IP addresses to 64: a record could hold a
  username of the size of a request head.
- Sessions: nothing ended a session held in a `CookieSessionStore`. The
  store keeps the state in the cookie and applies no lifetime, so a copy of
  a session cookie authenticated for as long as the cookie key was in use,
  logout included, and the timeout the examples announced was not set
  anywhere. `SessionAuthenticator::login` now writes the time into the
  session, and every read of the session user (`SecurityTransform`,
  `get_session_user`, `is_authenticated`) ends a session that was not used
  for `idle_timeout` or is older than `max_lifetime`, whatever the store.
  Logout still cannot reach a copy of a cookie with that store before
  these limits do: use concurrent session control or a store that keeps the
  state on the server for that. An application that writes the user into
  the session itself and never goes through `SessionAuthenticator` is not
  covered.
- JWT: a session kept alive with refresh tokens never ended and could not
  be revoked. `JwtTokenService::refresh_tokens` returned a refresh token
  with a full lifetime at every exchange, accepted the same refresh token
  any number of times and copied the roles out of the token. A stolen
  refresh token therefore gave access for as long as its holder kept
  refreshing, with the roles of the login, after a logout and after the
  account was removed. A session now ends one refresh token lifetime after
  the login unless `max_session_lifetime` says otherwise,
  `refresh_tokens_for` takes the user as the application loads it at the
  time of the refresh, and with a `RefreshTokenStore` a refresh token works
  once and a session can be revoked: a refresh token presented a second
  time, or past its expiry, ends its session for whoever holds the tokens
  obtained from it. Without a store, a refresh token is
  still accepted any number of times until its session ends, and nothing
  revokes it: configure one where a logout has to hold.
- Password checks: a request with an `Authorization: Basic` header makes
  the server check a password, on any path and before authorization, and a
  check costs tens of milliseconds of CPU. `MemoryAuthenticator` ran it on
  the worker thread that received the request, which stalled every other
  connection of that worker meanwhile. `UserDetailsAuthenticator` handed it
  to the blocking thread pool with no bound of its own, so hundreds could
  run at once, each with the memory of the encoder. Both now run the checks
  on the blocking thread pool through `PasswordCheckLimit`. A check past
  the limit is not made and the request is answered `503`.
  The limit bounds what the checks cost; it does not slow down password
  guessing, and a client that keeps it full keeps the others out. Put a
  rate limiter in front of `SecurityTransform` for both.
- SAML: a response was not tied to the browser that started the login.
  Pending requests are one table for all browsers and `process_response`
  took the response alone, so someone with an account at the IdP could
  sign in, keep the response and have another user's browser post it to
  the ACS: that user was signed in to the attacker's account (login CSRF).
  `process_response_for` takes the request ID kept for the browser and
  rejects a response to any other request, before the pending requests
  are looked at. The guide and the `saml_auth` example carry the ID in a
  `SameSite=None` cookie with the `__Host-` prefix, a `Lax` session
  cookie not being sent with the cross-site post of the IdP; the example
  stored the ID in the session and never compared it.
- Custom authorizers: the guide decided on `req.path()`, the path as the
  client encoded it, so an authorizer written from it let `/%61dmin/secret`
  through to the `/admin/secret` handler. Its examples also called an
  `authorize` method and an `AuthorizationResult` type that do not exist.
  The page now documents `Authorizer::process` and `request_path`, and its
  examples are compiled and tested (`test/tests/custom_authorizer_tests.rs`).
- URL rules: `add_matcher` accepted Ant-style patterns such as
  `/admin/**` or `/users/*/profile`. They are valid regexes that match
  `/admin` and `/admin/`, or `/users/profile`, and nothing else, so the
  rule was registered and applied to no handler: every authenticated user
  reached `/admin/users`. Such a pattern now panics when the authorizer is
  built, with the regex to write instead, and the error for a `{name}`
  path variable says so too. The README imported `AntMatcher` next to
  `add_matcher`; it no longer does.
- SAML: the work done on a response before its signature is checked is
  bounded (see Changed). The size of a response was not limited, and both
  the XML parser and the canonicalizer took time growing with the cube of
  that size on documents with many namespace declarations or attributes: a
  33 KB response posted to the ACS URL by anyone took about a second of
  CPU, a 138 KB one more than a minute. The parser is upgraded to
  `roxmltree` 0.21.3, which fixes its share of these costs and the
  quadratic merging of text split by CDATA sections. The worst response we
  know how to build now takes about 35 ms at the largest default size.
- SAML: an attribute name of 64 KiB or more in a signed element was cut
  short by the canonicalizer, which panicked when the cut fell inside a
  multi-byte character. The name is now read whole, and such a response
  fails signature verification like any other altered one.
- URL rules: `Access` evaluated its criteria as alternatives.
  `Access::new().roles(..).authorities(..)`, documented as "role AND
  authority", let through a user holding only the role or only the
  authority; `.roles(..).authenticated()` let every authenticated user
  through; and `deny_all()` followed by `.roles(..)` reopened the rule (see
  Changed).
- JWT: a token without the `iss` or `aud` claim is rejected when
  `JwtConfig::issuer` or `JwtConfig::audience` is set. The claims were only
  compared when present, so a token signed with the same key but carrying
  neither claim passed the restriction. Applies to access and refresh
  tokens.
- API key: a blank header, query parameter or `Authorization` value is
  treated as absent, and a stored key whose value is blank never
  authenticates. An `ApiKey` built from an empty string (an unset
  environment variable, for instance) used to match an empty `X-API-Key`
  header. A repository that looks keys up by digest has to return the key
  it was given, as the examples of `ApiKeyRepository` do, not
  `ApiKey::new("")`.
- OAuth2: `OAuth2Config::provider(GitHub | Facebook)` silently turned PKCE
  off, even after an explicit `.use_pkce(true)`.
- Channel security: `allow_http` downgraded HTTPS requests to plain HTTP
  with a redirect (see Changed). The guide page described methods that do
  not exist, `require_insecure` for health checks among them, and said that
  `SecurityHeaders::default()` sends HSTS. It now documents the actual API.
- WebSocket: `WebSocketUser::extract_with_origin` validates the `Origin`
  header before returning the user. `WebSocketUser::extract` does not check
  the origin and is deprecated; the guide used it as the one-line way to
  secure a handshake, which left cookie-authenticated sockets open to
  cross-site WebSocket hijacking.
- Documentation: the README, the guide and some rustdoc described
  protections that the code does not provide. An application written from
  them had less protection than its author believed. Corrected:
  - a route behind `RequestMatcherAuthorizer` is never public. A request
    without a user is redirected to the login URL, or answered `401` with
    `http_basic()` or `bearer_challenge()`, on every path but the login
    URL, and `#[permit_all]` opens nothing. A public route is registered
    outside the scope that `SecurityTransform` wraps;
  - an authenticator refuses nothing: a request with wrong credentials
    goes on as an anonymous one, and the authorizer answers it;
  - the middleware does not fill `SecurityContext`, which holds a user
    only inside `SecurityContext::run_with`;
  - `#[pre_authorize]` never reads an `ExpressionRoot`. A function that is
    not built in is a call to a Rust function in scope, and the trait
    serves `ExpressionEvaluator` only;
  - the parameters of `Argon2PasswordEncoder` are fixed, and
    `Pbkdf2PasswordEncoder` is not a FIPS 140 validated module;
  - the path firewall accepts `;`, unlike Spring's `StrictHttpFirewall`;
  - the ownership examples compared a field sent by the caller with the
    user, not the stored object;
  - the asynchronous API key repository of the guide ignored the `enabled`
    flag and the expiry of a key;
  - a trusted proxy is listed by its own address: every address of a
    listed network is believed.

  Examples that did not compile are rewritten from the API: plain
  functions for `config_authenticator` and `config_authorizer`, the session
  middleware registered after `SecurityTransform`, password checks awaited
  instead of run on the worker thread. The README of the `session_auth`
  example described another application and is rewritten from its code.
  New in the guide: "Limits and Responsibilities", for what is left to the
  application, and "Upgrading from 0.5 to 0.6" in the migration page.

## [0.5.0] - 2026-12-18

### Added
- `Pbkdf2PasswordEncoder` (`pbkdf2` feature): PBKDF2-HMAC-SHA256 with
  Spring's `SPRING_SECURITY_v5_8` defaults (310,000 iterations, 16-byte
  random salt, 256-bit hash), written as a PHC string
  (`$pbkdf2-sha256$...`). `with_iterations` accepts 1,000 to 2,000,000;
  stored hashes above that are refused without being computed.
- `SCryptPasswordEncoder` (`scrypt` feature): scrypt with Spring's defaults
  (N = 65536, r = 8, p = 1, 32-byte key, 16-byte random salt), written as a
  PHC string (`$scrypt$...`). `with_params` and verification refuse,
  before hashing, costs above 256 MiB (128 * r * N), 8 times the default
  work (N * r * p), r above 64 or p above 16, which bounds what a tampered
  stored hash can cost.
- `DelegatingPasswordEncoder` reads `{pbkdf2}` and `{scrypt}` hashes (and
  bare `$pbkdf2-...` / `$scrypt$...` ones), and can encode with them
  (`use_pbkdf2`, `use_scrypt`, `DefaultEncoder::Pbkdf2`,
  `DefaultEncoder::Scrypt`). `pbkdf2_encoder` and `scrypt_encoder` replace
  the encoders to change their parameters. Hashes from Spring's own PBKDF2
  and scrypt encoders use a different format and are not readable.
- `RoleHierarchy`: Spring-style role hierarchy built from relations such as
  `ADMIN > STAFF > USER` (`RoleHierarchy::from_hierarchy` or
  `RoleHierarchy::builder`). Cycles, empty or whitespace-containing role
  names and lines without `>` are rejected when it is built. Configured with
  `SecurityTransform::role_hierarchy`, it is attached to every authenticated
  user, so URL rules, `#[secured]`, `#[roles_allowed]`, `#[pre_authorize]`,
  `hasRole` / `hasAnyRole` and `User::has_role` accept implied roles. Roles
  are compared exactly (no `ROLE_` prefix handling) and authorities are not
  affected. `User::get_roles` still returns the granted roles;
  `User::get_reachable_roles` adds the implied ones. Without a hierarchy,
  role checks are unchanged.
- `hasPermission` in `#[pre_authorize]` expressions, backed by a
  `PermissionEvaluator` trait: `hasPermission(#post, 'edit')` passes the
  value of a handler parameter, `hasPermission(#id, 'Post', 'edit')` passes
  its `Display` form as the target id. Evaluation is asynchronous and
  returns `Result<bool, PermissionError>`. Configured with
  `SecurityTransform::permission_evaluator`, the evaluator is attached to
  every authenticated user (`User::has_permission`,
  `User::has_permission_by_id`, `User::check_permission`,
  `User::check_permission_by_id`). An evaluator error or a missing
  evaluator refuses the request even under `not`;
  `DenyAllPermissionEvaluator` answers `false` to every check. A wrong
  number of arguments, a bare identifier as target or an unquoted
  permission is a compile error. `hasPermission` and `has_permission` are
  now built-in names: a custom authorization function called
  `has_permission` is no longer called by `#[pre_authorize]`; rename it.
- `ExpressionEvaluator::evaluate_async` evaluates runtime expressions that
  call `hasPermission`. `EvaluationError` (with the new `InvalidArguments`,
  `RequiresAsync` and `Permission` variants) and `ExpressionError` are now
  exported from `expression`; the synchronous `evaluate` returns
  `RequiresAsync` for `hasPermission`. Without a user, `evaluate_async`
  returns an error for `hasPermission`, so its negation cannot grant.
- Expression functions `hasIpAddress('10.0.0.0/8')` (IPv4 and IPv6 CIDR or
  single address, `IpAddressMatcher`), `isFullyAuthenticated()`,
  `isRememberMe()` and, in `#[pre_authorize]`, `isAnonymous()`. The client
  address is the socket peer, recorded on every authenticated user by the
  middleware (`User::get_remote_address`, `User::has_ip_address`,
  `User::check_ip_address`). `X-Forwarded-For` is read only when the peer is
  listed in `SecurityTransform::trusted_proxies`, from right to left; a
  request from a trusted proxy without that header has an unknown address.
  An unknown address refuses the request even under `not`; an invalid
  network is a compile error in `#[pre_authorize]`. With `audit`,
  authentication events carry the resolved address as `client_ip`.
- Principal access in expressions: `authentication.name` and
  `principal.username` compared with `==` / `!=` to a quoted string or, in
  `#[pre_authorize]`, to a handler parameter or one of its fields
  (`#username == authentication.name`, `#post.owner == principal.username`).
- Remember-me logins are marked: `RememberMeServices::auto_login` returns
  users with `User::is_remember_me()` set, `User::with_remember_me` sets it,
  and `SessionUser` keeps it in the session (`remember_me` field, `false`
  when absent).

- `#[post_authorize("...")]`: runs the handler, then checks the expression
  against its result, available as `returnObject` (`returnObject.owner ==
  authentication.name`, nested fields, any `Deref` wrapper such as
  `Json<T>`). A false expression replaces the response with 403; the
  handler's side effects are not undone, as with Spring's `@PostAuthorize`.
  For a `Result` return type only the `Ok` value is checked. `#param`
  references and `returnObject` as a function argument are compile errors.
  It can be combined with `#[pre_authorize]`, written below it, on the same
  handler.

### Changed
- `Expression` has a new `Comparison` variant (with `Operand` and
  `ComparisonOp`), `EvaluationError` new `IpAddress`, `UnknownProperty` and
  `Unauthenticated` variants, and `SessionUser` a new public `remember_me`
  field: exhaustive matches and struct literals need updating.
- `isAnonymous`, `isFullyAuthenticated`, `isRememberMe`, `hasIpAddress` and
  their snake_case forms are now built-in names in `#[pre_authorize]`: a
  custom authorization function with one of these names is no longer
  called; rename it.
- `DefaultEncoder` has two new variants, `Pbkdf2` and `Scrypt`: an
  exhaustive `match` on it needs new arms.
- `DelegatingPasswordEncoder::upgrade_encoding` now also asks the default
  encoder when the stored hash already has its `{id}`, so a `{bcrypt}` hash
  with a lower cost is reported for upgrade, as in Spring.

### Fixed
- `#[pre_authorize]` ignored tokens after a complete expression, so
  `"hasRole('USER') denyAll()"` compiled as `"hasRole('USER')"`. Trailing
  tokens are now a compile error.

## [0.4.0] - 2026-12-17

### Added
- `AsyncAuthenticator`: authentication that awaits I/O (a database, an LDAP
  server, a remote provider) inside the middleware. `SecurityTransform` now
  awaits it. Every `Authenticator` implements it through a blanket
  implementation, so existing synchronous authenticators work unchanged.
  Any failure resolves to an anonymous request.
- `UserDetailsAuthenticator` and `LdapAuthenticator` implement
  `AsyncAuthenticator` for HTTP Basic credentials (with the `http-basic`
  feature), so a database-backed `UserDetailsService` or an LDAP directory
  can be given directly to `SecurityTransform`. A storage or connection
  error leaves the request anonymous; with the `audit` feature it is logged
  as an `AUTHENTICATION_BACKEND_ERROR` warning.
- `AsyncApiKeyRepository` and `AsyncApiKeyAuthenticator` for API keys stored
  in an asynchronous backend, with the same extraction and checks as
  `ApiKeyAuthenticator`.
- `http_basic::basic_credentials` returns the owned username and password of
  an `Authorization: Basic` header.
- `DelegatingAuthenticator` chains several authenticators, sync or async,
  behind one `SecurityTransform`, so a session can be combined with
  `UserDetailsAuthenticator`, `LdapAuthenticator` or
  `AsyncApiKeyAuthenticator`. Delegates are tried in order and the first
  user returned wins. If every delegate resolves to `None`, the request is
  anonymous. It is also exported from the prelude.
- `resource-server` feature: OAuth2 resource server. `JwkSetDecoder`
  validates bearer JWTs with the keys published at a JWK Set URI (allowed
  algorithms, `exp`, `nbf`, `iss`, `aud`), caches them and fetches them
  again when they expire or when a token names an unknown `kid`, with a
  cooldown between fetches. Cached keys survive a failed fetch for at most
  `max_stale` (one hour by default). `BearerTokenAuthenticator` maps the claims to a
  `User`: `sub` as principal, `scope` / `scp` as `SCOPE_` authorities, roles
  from a configurable claim such as `realm_access.roles`. New
  `resource_server` example against the demo Keycloak realm, which gains an
  `actix-cli` client to get tokens from the command line.
- Opaque token introspection (RFC 7662) in the `resource-server` feature.
  `OpaqueTokenIntrospector` posts each bearer token to the provider's
  introspection endpoint with HTTP Basic client authentication and accepts
  it only if the answer is `"active": true`, does not name a refresh or
  other non-bearer token (`token_type`, `token_use`), carries no `cnf`
  binding, and `exp`, `nbf`, `iss` and `aud` pass. Results can be
  cached with a short TTL. `BearerTokenAuthenticator::opaque` maps the
  response like JWT claims. The `resource_server` example introspects
  tokens when `INTROSPECTION_CLIENT_SECRET` is set.
- `RequestMatcherAuthorizer::bearer_challenge` answers unauthenticated
  requests with `401` and `WWW-Authenticate: Bearer` instead of redirecting
  to the login page.

### Changed
- `UserDetailsAuthenticator::authenticate` runs the password check on
  Actix's blocking thread pool instead of the worker thread, and now requires
  a `'static` encoder. It must be awaited inside an Actix or Tokio runtime.
- The `AUTHENTICATION_ANONYMOUS` audit message reads "no valid
  credentials" instead of "no credentials provided": it is also logged for
  requests whose credentials were rejected.
- The `ldap_auth` example passes `LdapAuthenticator` to `SecurityTransform`
  instead of blocking on a nested runtime.
- The `ldap_auth` example serves `/health` outside the secured scope, so it
  is public as documented; it used to answer 401 without credentials.

### Security
- The middleware and `RequestMatcherAuthorizer` audit events log the username
  and path with `Debug` formatting, which escapes line breaks and quotes. A
  username containing a line break could forge a log line with `Display`.

## [0.3.0] - 2026-12-13

This release fixes the findings of a security audit. Several fixes change
behaviour or public APIs; they are listed under **Changed** and **Removed**.

### Security
- **Authorization bypass via percent-encoded paths**: `RequestMatcherAuthorizer`
  matched rules against the raw URI path while the router dispatches on the
  decoded path, so `/%61dmin/x` reached the `/admin/x` handler without the
  `ADMIN` rule applying. Rules now match the decoded path, and a request
  firewall rejects non-canonical paths (`%2F`, `%2E`, `%25`, `%00`, `%5C`,
  `\`, `//`, `/./`, `/../`) and encoded control characters (`%0A`, `%0D`,
  `%09`, any `%00`-`%1F` and `%7F`, which `.` in a rule would not match) with
  `400 Bad Request` before authentication (`firewall::check_path`, applied by
  `SecurityTransform`, `ChannelSecurity`, CSRF ignored paths and rate limit
  exclusions). Rule patterns are anchored, `.` matches a newline, and a
  request must satisfy the rules for its path both with and without a
  trailing slash, so `/api/admin/` cannot slip past an exact `/api/admin`
  rule when `NormalizePath` runs inside `SecurityTransform`.
- **Non-deterministic rule precedence**: matchers were stored in a `HashMap`,
  so overlapping patterns resolved differently from one process to another.
  Rules are now evaluated in insertion order, first match wins.
- **Remember-me tokens were not cryptographically signed**: the signature was
  a 64-bit `DefaultHasher` digest. Tokens are now signed with HMAC-SHA256,
  bound to the user's stored password hash, compared in constant time, and the
  key must be at least 32 bytes.
- **Plain-text password fallback**: `DelegatingPasswordEncoder` compared the
  submitted password with the stored value whenever the prefix was unknown,
  which made a leaked hash usable as a password. Unknown formats never match.
- **HTTPS enforcement and redirect host trusted client headers**:
  `ChannelSecurity` read `X-Forwarded-Proto` and `X-Forwarded-Host` from any
  client. Forwarded headers are now ignored unless `trust_proxy_headers(true)`
  is set; `canonical_host(..)` pins the redirect host; IPv6 hosts are handled.
- **Username enumeration by timing** in `MemoryAuthenticator`: unknown users
  now cost a password verification against a dummy hash.
- `User` and `RememberMeToken` no longer print the password hash or the
  signature in `Debug` output.
- All comparisons of secrets go through `constant_time::constant_time_eq`.
- **LDAP injection**: the `{0}` placeholder is now escaped per RFC 4515 in
  search filters (`escape_filter`) and per RFC 4514 in the user DN pattern
  (`escape_dn`).
- **LDAP empty-password bind**: `LdapAuthenticator::authenticate` rejects empty
  usernames and passwords before the bind (an empty simple bind is an anonymous
  bind, RFC 4513); unknown users get the same `AuthenticationFailed` error as a
  wrong password; `LdapConfig`'s `Debug` output redacts `bind_password`.
- **SAML signatures were never verified**: `idp_certificate` was only checked
  for presence, so a forged response authenticated any user with any role.
  Assertions and responses are now verified with XML-DSig (rsa-sha256,
  exclusive C14N with `InclusiveNamespaces` and inclusive C14N 1.0) against
  the configured certificate only (`KeyInfo` is ignored), and the signature
  must sit directly inside the element it covers with a `Reference` to that
  element's `ID`, which defeats signature wrapping. Responses are parsed with
  a namespace-aware XML parser (`roxmltree`, DTDs and entity expansion
  disabled); a response with several assertions, a nested assertion or an
  `EncryptedAssertion` is rejected. Time, audience, destination and
  `SubjectConfirmationData` checks fail closed (`NotOnOrAfter`, `Destination`
  and `Recipient` required, unparseable timestamps rejected with
  `SamlError::InvalidTimestamp`), at least one `bearer` subject
  confirmation with a matching `Recipient` and a valid `NotOnOrAfter` is
  required, the pending request matched by `InResponseTo` (10 minute TTL) is
  consumed once the signatures verify, so unsigned responses cannot burn it,
  consumed response and assertion IDs are remembered until the assertion
  expires (a full cache rejects instead of evicting), XML nesting is capped at
  64 levels so a deeply nested response cannot overflow the stack, request
  IDs come from a CSPRNG, and error `Display` output no longer echoes text
  from the response. `want_assertions_encrypted(true)` is a configuration
  error, since encrypted assertions are not supported.
- **WebSocket origin matching**: `*.myapp.com` no longer matches
  `evilmyapp.com` or `myapp.com.evil.com`; exact origins require the same
  scheme and port; scheme-less wildcards accept only `https`/`wss`; `null` or
  malformed origins are rejected. `WebSocketSecurityConfig::new()` and
  `Default` now deny all origins, `OriginValidator::allow_any()` is an explicit
  opt-in.
- **Account lockout reset by flooding**: once `max_records` was reached, the
  least recently seen records were evicted, temporarily locked ones included,
  so failures on many random usernames unlocked a victim and reset its
  progressive lockout. Locked records and records with recent failures or
  lock history are no longer evicted; when nothing can be evicted the failure
  is reported as a temporary lock for that response only, without tracking
  the new identifier.
- **Rate limiter ran the request before the limit**: a throttled request still
  went through authentication (a full password hash for HTTP Basic) and
  produced audit events. The limit is now checked before the inner service is
  called; place an `IpAddress` limiter outside `SecurityTransform` to protect
  authentication. `IpAndEndpoint` keys on the decoded path, so re-encoding
  the path no longer gives a fresh bucket.
- **Rate limit keys chosen by the client**: `KeyExtractor::User` and
  `KeyExtractor::Header` keyed unauthenticated requests on a hash of the
  `Authorization` or configured header, so a new value per request got a new
  bucket. Unauthenticated requests are now keyed on the client IP. Rate limit
  exclusions and CSRF ignored paths go through the request firewall and match
  the decoded path.
- **JWT tokens without `token_type` were accepted as access tokens**, which
  let long-lived refresh tokens issued by 0.2 act as bearer tokens. The claim
  is now required: every token issued before 0.3 is rejected.
- **Spoofable audit IP**: the audit middleware read `X-Forwarded-For` and
  `Forwarded` from any client. It now logs the socket peer address.

### Added
- `examples/keycloak/`: Docker Compose file and `actix-demo` realm export,
  imported on startup, with the clients, roles and users used by the
  `oidc_keycloak` and `saml_auth` examples. No manual Keycloak setup.
- `firewall` module (`check_path`, `FirewallError`) and `constant_time` module.
- `RequestMatcherAuthorizer::any_request(Access)` catch-all rule;
  `Access::authenticated()` and `Access::deny_all()`.
- `ChannelSecurityConfig::trust_proxy_headers(bool)` and `canonical_host(..)`.
- `MemoryAuthenticator::allow_header_credentials()`.
- `DelegatingPasswordEncoder` accepts un-prefixed `$argon2...` hashes for
  migration and treats `{null}` as a never-matching password.
- `remember_me::MIN_KEY_LENGTH`.
- `csrf::regenerate_token`, `CsrfTokenRepository::regenerate`,
  `CsrfConfig::{read_query_parameter, max_form_body_size}`;
  `form_login::is_safe_redirect`,
  `FormLoginConfig::remember_me_cookie_{name, path, secure, http_only}`.
- `jwt::{MIN_SECRET_LEN, TOKEN_TYPE_ACCESS, TOKEN_TYPE_REFRESH}`,
  `Claims::{token_type, is_access_token, is_refresh_token}`,
  `JwtTokenService::validate_refresh_token`, `JwtError::WrongTokenType`,
  `JwtConfig::dangerous_disable_exp_validation`.
- `oauth2::{validate_state, generate_state}` for hand-written callbacks;
  `OAuth2Config::use_email_as_username`.
- `ApiKey::{id, get_id, principal_name}` and `ApiKeyBuilder::id`.
- `rate_limit::client_ip`, `RateLimiterState::{config, is_excluded, entry_count}`;
  `AccountLockManager::{config, record_count}`, `LockConfig::lockout_duration_for`;
  `InMemoryEventStore::{len, is_empty}`; `CachingUserDetailsService::{inner,
  cached_count}` and its `UserDetailsManager` impl;
  `InMemoryUserDetailsService::encoder`; `csrf::DEFAULT_MAX_FORM_BODY_SIZE`.
- `ldap::escape_filter` and `ldap::escape_dn`; `OriginValidator::deny_all()`;
  `http://localhost:*` port-wildcard origins (used by `allow_localhost_in_dev`).
- `OAuth2Config::public_issuer_uri(..)`: the issuer expected in ID tokens when
  the application reaches the provider through another URL (`issuer_uri`),
  e.g. Keycloak behind Docker Compose. Discovery accepts a document advertising
  either URL and rejects any other.

### Changed
- `add_matcher` patterns are anchored (`^(?:pattern)$`) and compiled when the
  rule is added; an invalid pattern panics instead of being ignored.
- `MemoryAuthenticator::new()` defaults to `DelegatingPasswordEncoder` instead
  of `NoOpPasswordEncoder`; plain passwords must use the `{noop}` prefix.
- Credentials in the `user_name`/`password` headers are only accepted after
  `allow_header_credentials()`.
- `RememberMeServices::auto_login(cookie, lookup)` takes a user lookup closure
  and returns the `User`; `RememberMeToken::new`/`validate` take the password
  hash; `RememberMeConfig::new` panics on keys shorter than 32 bytes.
- `SamlConfig::want_response_signed` and `SamlConfig::allow_sha1`;
  `saml::SubjectConfirmationData` and `SamlAssertion::subject_confirmations`;
  `idp_certificate` accepts PEM certificates, the bare base64 from IdP
  metadata and SPKI or PKCS#1 public keys, parsed and checked (RSA, 2048 bits
  minimum) at configuration time; the HTTP-Redirect binding now
  DEFLATE-compresses requests.
- `SamlAuthResult` has a new `relay_state` field returning the value stored
  with the AuthnRequest (must be a relative path); `SamlError` has a new
  `InvalidTimestamp` variant; SAML users are created with the `{null}` encoded
  password instead of `{saml}external`.
- `CsrfTokenRepository::{save_token, load_token}` take `&HttpRequest`;
  `CsrfConfig::protected_methods` is replaced by `safe_methods`.
- `FormLoginHandler::on_authentication_success` and
  `FormLoginService::attempt_authentication*` take `&HttpRequest`.
- `validate_token` picks the decoding key from the configured algorithm, so
  RS256 configurations no longer reject every token; refresh tokens carry the
  configured issuer and audience plus roles and authorities; expiry arithmetic
  saturates.
- `OAuth2Client::new` returns an error when OIDC discovery fails or the
  provider has no issuer; `exchange_code` requires the nonce on the OIDC path.
- The Google and Keycloak examples validate `state` with `validate_state` and
  generate it with a CSPRNG.
- `OAuth2User::to_user` and the LDAP authenticator and context mapper build
  users with the `{null}` encoded password instead of an empty one, like SAML.
- `OAuth2Client` fetches user info with the shared HTTP client, which does not
  follow redirects, so the access token is never sent to a redirect target.
- `KeyExtractor::extract` takes a `trust_proxy_headers` flag and returns
  `String` (never exempts a request);
  `RateLimitConfig` gains `trust_proxy_headers` and `max_entries`;
  `excluded_paths` are Ant patterns matched exactly; a zero `window` panics at
  configuration time.
- `LockConfig` gains `max_records` (ten IPs kept per record);
  `LoginCheckResult::client_message()` gives a generic message safe for clients.
- `init_global_logger` returns `Result<(), AuditError>`; `InMemoryEventStore`
  records synchronously with a bounded queue and its accessors are no longer
  `async`.
- `InMemoryUserDetailsService` takes a `PasswordEncoder` (`with_encoder`;
  `new()`/`Default` use Argon2 and require the `argon2` feature).
- `OAuth2User` has a new public `use_email_as_username` field.
- `Claims` no longer deserializes without `token_type`; tokens issued by 0.2
  must be reissued.
- `KeyExtractor::User` puts all unauthenticated clients of one IP in a single
  bucket. Use the user and header extractors with the limiter inside
  `SecurityTransform`.
- `OriginValidator::new` and the builder panic on an entry that is not an
  origin or a `*.domain` pattern instead of silently dropping it.
- LDAP group DN to role mapping honours `group_role_attribute` and escaped
  commas instead of a hard-coded `cn`.
- Upgrade `oauth2` to 5 and `openidconnect` to 4 (`oauth2` feature). The HTTP
  stack is now a single `reqwest 0.12` / `rustls 0.23` / `hyper 1`; the
  duplicate `reqwest 0.11` / `rustls 0.21` / `hyper 0.14` dependencies are
  gone. Token and discovery requests share one `reqwest::Client` that does
  not follow redirects.
- Raise the minimum supported Rust version to 1.89, the MSRV of `actix-web`
  4.18. This lifts the `time` pin (RUSTSEC-2026-0009, stack exhaustion when
  parsing dates, fixed in 0.3.47) and the `openidconnect` pin, whose 4.1
  release moves to `crypto-bigint` 0.7 (RUSTSEC-2026-0387). The resolver is
  configured to prefer dependency versions compatible with the MSRV.
- CI runs `cargo audit`; `.cargo/audit.toml` lists the ignored advisories with
  their justification (`rsa` is used for signature verification only, `h2`
  0.3 and `cookie` 0.16 come from actix-web).
- `Cargo.lock` is committed so the audit checks the resolved versions. The
  lockfile pulls patched `actix-http` 3.22, `actix-web` 4.22, `serde_json`,
  `url`, `cookie` 0.18 and `curve25519-dalek` (RUSTSEC-2026-0446, -0447,
  -0448, -0455, -0552, -0553, -0554, -0592, -0620, -0649, -0650, -0659).
  `cookie` 0.16, still pulled by actix-web, stays on the ignore list
  (RUSTSEC-2026-0594).

### Fixed
- `oidc_keycloak` example logout used `redirect_uri`, which Keycloak 18+
  rejects; it now sends `client_id` and `post_logout_redirect_uri`.
- With `SessionFixationStrategy::NewSession`, form login redirected to the
  default URL instead of the saved request, because the session was cleared
  before the saved request was read.
- `OAuth2Client::exchange_code` returns `OAuth2Error::Configuration` instead
  of failing at request time when the discovered provider metadata has no
  token endpoint.
- SAML response parser accepts namespace-prefixed elements (`<samlp:Response>`,
  `<saml:Assertion>`), reads the assertion `ID`, and escapes values in
  generated AuthnRequest, LogoutRequest and metadata XML. The `saml_auth`
  example requires `SAML_IDP_CERTIFICATE`, has no unsigned demo mode, and
  stores the AuthnRequest so `InResponseTo` can be checked.

### Deprecated
- `SessionConfig::{maximum_sessions, timeout, expire_oldest_session}` and
  their getters: they were never enforced.
- `JwtConfig::disable_exp_validation` (use `dangerous_disable_exp_validation`)
  and `JwtAuthenticator::validate_token_rsa` (use `validate_token`).

### Removed
- `RememberMeConfig::get_key()`.
- `LdapAuthenticator::with_config`, which silently installed an empty mock client.
- `RateLimitBuilder`, which was never wired to a middleware.
- `SecurityEvent::session_id`.
- `OAuth2Authenticator`: its `get_user` never authenticated anyone, since
  validating a bearer token issued by an external provider needs an async
  call. Bearer token validation will come with async authentication.

## [0.2.3] - 2026-02-03

### Added
- **API Key Authentication** (`api-key` feature)
  - Support for header, query parameter, and Authorization header extraction
  - `ApiKeyAuthenticator` implementing the `Authenticator` trait
  - `ApiKeyRepository` trait for custom storage backends
  - `InMemoryApiKeyRepository` for development and testing
  - `ApiKey` model with roles, authorities, expiration, and metadata
  - Multiple extraction locations with configurable priority
  - Key validation (enabled status, expiration)
  - Example application demonstrating API key authentication

- **WebSocket Security** (`websocket` feature)
  - Origin validation for Cross-Site WebSocket Hijacking (CSWSH) prevention
  - `OriginValidator` with pattern matching and wildcard support
  - `WebSocketSecurityConfig` for unified security configuration
  - `WebSocketUser` and `WebSocketUpgrade` extractors
  - JWT authentication during WebSocket handshake
  - Role and authority checks for WebSocket connections
  - Example application demonstrating WebSocket security patterns

- **Integration Tests**
  - API Key authentication tests (27 tests)
  - WebSocket security tests (24 tests)
  - OAuth2/OIDC configuration tests (20 tests)

- **Unit Tests**
  - User model tests (37 tests)
  - SecurityHeaders configuration tests (27 tests)

- **Documentation**
  - README files for all examples (14 examples)
  - Enhanced mdBook documentation for OAuth2, WebSocket, API Key, and Audit features

## [0.2.2] - 2026-02-02

### Added
- **Custom Expressions with Parameter References** - Spring Security-style `#param` syntax
  - Reference handler parameters directly in `#[pre_authorize]` expressions
  - Support for `Path<T>`, `Query<T>`, `Json<T>`, and `Form<T>` extractors
  - Custom async authorization functions with signature `async fn(user: &User, ...) -> bool`
  - Combine custom functions with built-in expressions using AND/OR operators

- **Rust-style Expression Syntax** - snake_case functions and Rust operators
  - Snake_case function aliases: `has_role`, `has_any_role`, `has_authority`, `has_any_authority`, `is_authenticated`, `permit_all`, `deny_all`
  - Rust operators: `&&` (AND), `||` (OR), `!` (NOT)
  - Both Spring style (camelCase, AND/OR/NOT) and Rust style work interchangeably

- **Simplified Dependency** - Users now only need `actix-security` as a dependency
  - Macros automatically detect whether `actix-security` or `actix-security-core` is used
  - No need to add `actix-security-core` as a separate dependency

### Examples
```rust
// Define custom authorization function
pub async fn is_tenant_admin(user: &User, tenant_id: i64) -> bool {
    user.has_authority(&format!("tenant:{}:admin", tenant_id))
}

// Use with parameter reference
#[pre_authorize("is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}")]
async fn get_tenant(tenant_id: Path<i64>, user: AuthenticatedUser) -> impl Responder { }

// Combine with built-in functions
#[pre_authorize("hasRole('ADMIN') OR is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}/settings")]
async fn get_settings(tenant_id: Path<i64>, user: AuthenticatedUser) -> impl Responder { }
```

## [0.2.1] - 2026-02-02

### Fixed
- Correct minimum supported Rust version (MSRV) to 1.78 for Cargo.lock v4 compatibility
- Fix clippy warning: use `std::io::Error::other()` instead of deprecated pattern
- Fix rustdoc warning: escape generic type in documentation comments
- Fix GitHub Actions workflow using correct `dtolnay/rust-toolchain` action

### Changed
- Add versioned documentation support with version selector
- Remove generated `docs/book` from version control

## [0.2.0] - 2026-02-02

### Added

#### Authentication
- **LDAP Authentication** (`ldap` feature)
  - Full LDAP/Active Directory authentication support
  - Configurable user search filters and base DN
  - Group-to-role mapping
  - Active Directory preset configuration
  - MockLdapClient for testing

- **SAML 2.0 Authentication** (`saml` feature)
  - Complete SAML 2.0 Service Provider implementation
  - AuthnRequest generation and Response parsing
  - Assertion validation (audience, timing, signature)
  - Preset configurations for Okta, Azure AD, Google Workspace, ADFS
  - SP metadata generation
  - Single Logout (SLO) support

- **OAuth2/OIDC Authentication** (`oauth2` feature)
  - OAuth2 authorization code flow
  - OpenID Connect support
  - Provider presets (Google, GitHub, Microsoft, Keycloak, Okta)
  - Token refresh
  - User info endpoint

- **Session Authentication** (`session` feature)
  - Server-side session management
  - Session fixation protection (MigrateSession, NewSession, None)
  - Configurable session timeout
  - SessionLoginService for login/logout

- **Form Login** (`form-login` feature)
  - HTML form-based authentication
  - Success/failure URL redirects
  - Remember saved request for post-login redirect

- **Remember-Me** (`remember-me` feature)
  - Persistent login tokens
  - Configurable validity period
  - Secure token generation

- **CSRF Protection** (`csrf` feature)
  - Token-based CSRF protection
  - Session-backed token repository
  - Configurable ignored paths and methods

- **JWT Authentication** (`jwt` feature)
  - Enhanced JWT support with refresh tokens
  - RSA key support (RS256, RS384, RS512)
  - Custom claims extraction
  - Token pair generation

#### Security Features
- **Rate Limiting** (`rate-limit` feature)
  - Multiple algorithms: Fixed Window, Sliding Window, Token Bucket
  - Per-IP, per-user, or custom key extraction
  - Configurable exclusion paths
  - Rate limit headers in response

- **Account Locking** (`account-lock` feature)
  - Automatic lockout after failed attempts
  - Progressive lockout delays
  - IP address tracking
  - Manual unlock capability
  - Permanent lock support

- **Audit Logging** (`audit` feature)
  - Security event logging
  - Multiple severity levels (Info, Warning, Error, Critical)
  - JSON serialization support
  - Pluggable event handlers
  - Built-in StdoutHandler and InMemoryEventStore

- **Channel Security** (always available)
  - HTTPS enforcement middleware
  - Path-based channel requirements
  - Configurable port mapping
  - Redirect status code options

#### Utilities
- **AntMatcher** (always available)
  - Spring-style URL pattern matching
  - Wildcards: `?`, `*`, `**`
  - Path variable extraction (`{id}`)
  - Case-insensitive matching option

- **BCrypt Password Encoder** (`bcrypt` feature)
  - BCrypt password hashing support
  - Compatible with existing BCrypt hashes
  - Configurable cost parameter

- **UserDetailsService** (`user-details` feature)
  - Async trait for loading users
  - UserDetailsManager for CRUD operations
  - CachingUserDetailsService wrapper
  - InMemoryUserDetailsService implementation

### Changed
- Minimum Rust version is now 1.78
- Updated all dependencies to latest versions
- Improved error messages and documentation
- Reorganized module structure

### Fixed
- Various clippy warnings resolved
- Documentation typos corrected

## [0.1.0] - 2026-02-02

### Added
- Initial release
- HTTP Basic authentication
- In-memory user store
- Role and authority-based access control
- Security expression language
- `#[secured]` and `#[pre_authorize]` macros
- `#[permit_all]` and `#[deny_all]` macros
- URL-based authorization with regex patterns
- Argon2 password encoding
- Security headers middleware
- Security context for accessing current user

[Unreleased]: https://github.com/tbounsiar/actix-security/compare/v0.10.0...HEAD
[0.10.0]: https://github.com/tbounsiar/actix-security/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/tbounsiar/actix-security/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/tbounsiar/actix-security/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/tbounsiar/actix-security/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/tbounsiar/actix-security/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/tbounsiar/actix-security/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/tbounsiar/actix-security/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/tbounsiar/actix-security/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/tbounsiar/actix-security/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/tbounsiar/actix-security/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/tbounsiar/actix-security/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/tbounsiar/actix-security/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/tbounsiar/actix-security/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/tbounsiar/actix-security/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/tbounsiar/actix-security/releases/tag/v0.1.0
