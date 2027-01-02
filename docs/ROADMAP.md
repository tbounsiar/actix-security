# Actix Security - Roadmap

Where the project stands against Spring Security, and what comes next. The last release is 0.10.0, which adds a login by a link sent to the user, refuses an expression too large to parse safely, and treats the spellings of a plus sign in a path as one. The fixes made after the internal security audit are in 0.6.0, 0.6.1, 0.7.0 and 0.7.1. Coming from 0.6, some of them change a default or a signature: see the 0.6 to 0.7 migration guide.

## Implemented

| Area | Spring equivalent | Cargo feature |
|------|-------------------|---------------|
| Middleware, `Authenticator` / `Authorizer` traits | `SecurityFilterChain` | always |
| Async authentication (`AsyncAuthenticator`), several authenticators behind one middleware (`DelegatingAuthenticator`) | `AuthenticationProvider`, `ProviderManager` | always |
| Request firewall (rejects non-canonical paths) | `StrictHttpFirewall` | always |
| URL rules (anchored regex), first match wins | `authorizeHttpRequests()` | always |
| Method security macros: `#[secured]`, `#[pre_authorize]`, `#[permit_all]`, `#[deny_all]`, `#[roles_allowed]` | `@Secured`, `@PreAuthorize`, JSR-250 | always |
| `#[post_authorize]`: expression checked against the handler's result (`returnObject`) | `@PostAuthorize` | always |
| Role hierarchy (`ADMIN > STAFF > USER`) applied to URL rules, macros and expressions | `RoleHierarchy`, `RoleHierarchyImpl` | always |
| Expression language (`hasRole`, `hasAnyRole`, `hasAuthority`, `hasAnyAuthority`, `isAuthenticated`, `isAnonymous`, `isFullyAuthenticated`, `isRememberMe`, `hasIpAddress`, `permitAll`, `denyAll`, `hasPermission`, `authentication.name` / `principal.username` comparisons, custom functions) | SpEL in `@PreAuthorize` | always |
| Client address for `hasIpAddress`: socket peer, `X-Forwarded-For` only from trusted proxies | `IpAddressMatcher`, `RemoteIpValve` | always |
| Domain object permissions: `hasPermission(#obj, 'perm')` and `hasPermission(#id, 'Type', 'perm')` answered by an async `PermissionEvaluator` | `PermissionEvaluator`, `DenyAllPermissionEvaluator` | always |
| Security headers (HSTS, CSP, frame options, referrer and permissions policy) | `headers()` | always |
| Channel security (HTTPS redirect, trusted proxy headers) | `requiresChannel()` | always |
| Security context | `SecurityContextHolder` | always |
| Argon2, BCrypt, PBKDF2, scrypt, delegating and no-op encoders | `PasswordEncoder` | `argon2`, `bcrypt`, `pbkdf2`, `scrypt` |
| In-memory users | `InMemoryUserDetailsManager` | always |
| HTTP Basic | `httpBasic()` | `http-basic` |
| JWT access and refresh tokens | resource server JWT | `jwt` |
| Session authentication, fixation protection | `sessionManagement()` | `session` |
| Concurrent session control: per-user limit, refuse or expire the oldest, in-memory or custom registry | `maximumSessions()`, `SessionRegistry` | `session` |
| Form login and logout | `formLogin()` | `form-login` |
| Default login page and its stylesheet, customizable (0.8.0) | `DefaultLoginPageGeneratingFilter` | `form-login` |
| Default pages for the 403, 429 and 503 answers, customizable | `exceptionHandling().accessDeniedPage()` | `error-pages` |
| Remember-me (HMAC-SHA256 signed) | `rememberMe()` | `remember-me` |
| One-time token login: a link sent to the user, used once; in-memory or custom store | `oneTimeTokenLogin()` | `one-time-token` |
| CSRF tokens | `csrf()` | `csrf` |
| OAuth2 / OIDC login (authorization code, PKCE, discovery) | `oauth2Login()` | `oauth2` |
| OAuth2 client credentials for service-to-service calls, cached token | `OAuth2AuthorizedClientManager` (client credentials) | `oauth2` |
| OAuth2 resource server: bearer JWT against a JWK Set URI, key rotation | `oauth2ResourceServer().jwt()` | `resource-server` |
| OAuth2 resource server: opaque token introspection (RFC 7662) | `oauth2ResourceServer().opaqueToken()` | `resource-server` |
| API keys | custom filter | `api-key` |
| Async user details service, caching wrapper | `UserDetailsService` | `user-details` |
| LDAP / Active Directory bind and search | `ldapAuthentication()` | `ldap` |
| SAML 2.0 SP login with XML signature verification | `saml2Login()` | `saml` |
| WebSocket origin validation and handshake auth | WebSocket security | `websocket` |
| Rate limiting | none (Bucket4j and similar) | `rate-limit` |
| Account locking | `AccountStatusUserDetailsChecker` | `account-lock` |
| Audit events via `tracing` | `AuthenticationEventPublisher` | `audit` |
| Counters of security events, through the `metrics` facade | Micrometer observations | `metrics` |

## Known limitations

- SAML and OAuth2 logins are redirect flows and still run in handlers; the middleware authenticates the session they create.
- The resource server does not read the issuer's discovery document; the JWK Set URI and the introspection URI are configured directly.
- SAML: no single logout handling beyond building a `LogoutRequest`, and `EncryptedAssertion` is rejected.

## Next

### Later

- SAML single logout (IdP-initiated and `LogoutResponse`), encrypted assertions.
- Passkeys (WebAuthn), multi-factor authentication.

### 1.0.0

Stable API, every feature documented in the book with a working example, MSRV policy written down.
