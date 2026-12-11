# Actix Security - Roadmap

Where the project stands against Spring Security, and what comes next. The last release is 0.2.3. `[Unreleased]` in `CHANGELOG.md` holds the security audit fixes, several of which break the public API, so the next release is 0.3.0.

## Implemented

| Area | Spring equivalent | Cargo feature |
|------|-------------------|---------------|
| Middleware, `Authenticator` / `Authorizer` traits | `SecurityFilterChain` | always |
| Request firewall (rejects non-canonical paths) | `StrictHttpFirewall` | always |
| URL rules (anchored regex), first match wins | `authorizeHttpRequests()` | always |
| Method security macros: `#[secured]`, `#[pre_authorize]`, `#[permit_all]`, `#[deny_all]`, `#[roles_allowed]` | `@Secured`, `@PreAuthorize`, JSR-250 | always |
| Expression language (`hasRole`, `hasAnyRole`, `hasAuthority`, `hasAnyAuthority`, `isAuthenticated`, `isAnonymous`, `permitAll`, `denyAll`, custom functions) | SpEL in `@PreAuthorize` | always |
| Security headers (HSTS, CSP, frame options, referrer and permissions policy) | `headers()` | always |
| Channel security (HTTPS redirect, trusted proxy headers) | `requiresChannel()` | always |
| Security context | `SecurityContextHolder` | always |
| Argon2, BCrypt, delegating and no-op encoders | `PasswordEncoder` | `argon2`, `bcrypt` |
| In-memory users | `InMemoryUserDetailsManager` | always |
| HTTP Basic | `httpBasic()` | `http-basic` |
| JWT access and refresh tokens | resource server JWT | `jwt` |
| Session authentication, fixation protection | `sessionManagement()` | `session` |
| Form login and logout | `formLogin()` | `form-login` |
| Remember-me (HMAC-SHA256 signed) | `rememberMe()` | `remember-me` |
| CSRF tokens | `csrf()` | `csrf` |
| OAuth2 / OIDC login (authorization code, PKCE, discovery) | `oauth2Login()` | `oauth2` |
| API keys | custom filter | `api-key` |
| Async user details service, caching wrapper | `UserDetailsService` | `user-details` |
| LDAP / Active Directory bind and search | `ldapAuthentication()` | `ldap` |
| SAML 2.0 SP login with XML signature verification | `saml2Login()` | `saml` |
| WebSocket origin validation and handshake auth | WebSocket security | `websocket` |
| Rate limiting | none (Bucket4j and similar) | `rate-limit` |
| Account locking | `AccountStatusUserDetailsChecker` | `account-lock` |
| Audit events via `tracing` | `AuthenticationEventPublisher` | `audit` |

## Known limitations

- `Authenticator::get_user` is synchronous. Anything that needs I/O to authenticate (LDAP, `UserDetailsService`, SAML, OAuth2 callbacks) runs in handlers, not in the middleware.
- Because of that, there is no bearer token validation against an external provider. JWT validation works only with keys configured locally, not with a JWKS endpoint.
- SAML: no single logout handling beyond building a `LogoutRequest`, and `EncryptedAssertion` is rejected.
- No concurrent session limit (`maximumSessions`).

## Next

### 0.3.0: release the audit fixes

Done in `[Unreleased]`: the audit fixes, the removal of the `OAuth2Authenticator` stub, `{null}` passwords for LDAP and OAuth2 users, the no-redirect client for user info, the 0.2 to 0.3 migration guide and an up-to-date `ARCHITECTURE.md`. What remains is the release itself.

### 0.4.0: async authentication

- Async `Authenticator`, or an async variant the middleware can await, keeping existing sync implementations working.
- Plug `UserDetailsService`, LDAP and database-backed API key repositories directly into the middleware.
- OAuth2 resource server: JWT validation against a JWKS endpoint with key rotation, opaque token introspection (RFC 7662).

### 0.5.0: authorization

- Role hierarchy (`RoleHierarchy`).
- `hasPermission` with a `PermissionEvaluator` trait.
- More expression functions: `hasIpAddress`, `isFullyAuthenticated`, `isRememberMe`, access to the principal.
- `#[post_authorize]` on handler results.

### Later

- Concurrent session control.
- SAML single logout (IdP-initiated and `LogoutResponse`), encrypted assertions.
- PBKDF2 and scrypt encoders.
- OAuth2 client credentials for service-to-service calls.
- One-time token login, passkeys (WebAuthn), multi-factor authentication.
- Security metrics.

### 1.0.0

Stable API, every feature documented in the book with a working example, MSRV policy written down.
