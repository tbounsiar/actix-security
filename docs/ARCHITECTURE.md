# Actix Security - Architecture

How the library is put together and where each piece lives. The user guide covers usage; this page is for contributors.

## Crates

| Crate | Directory | Role |
|-------|-----------|------|
| `actix-security-core` | `core/` | The library. Everything is under `core/src/http/security/`. |
| `actix-security-codegen` | `codegen/` | Proc macros: `#[secured]`, `#[pre_authorize]`, `#[post_authorize]`, `#[permit_all]`, `#[deny_all]`, `#[roles_allowed]`. |
| `actix-security` | `actix-security/` | Re-exports core and codegen. Its Cargo features mirror core's one to one. |
| `actix-security-examples` | `examples/` | One binary per directory in `examples/src/`, integration tests in `examples/tests/`. Not published. |
| `actix-security-test` | `test/` | Test application and integration tests for the core and the macros. Not published. |

The macros emit paths through `proc-macro-crate`, so generated code works whether the application depends on `actix-security` or on `actix-security-core` directly.

## Request flow

`SecurityTransform` is the middleware factory. It wraps the inner service in a `SecurityService`, whose `call` does, in order:

1. `firewall::check_path` rejects non-canonical paths (`//`, `/./`, `/../`, `%2F`, `%2E`, `%25`, `%00`, `%5C`, backslashes) with `400 Bad Request`, so the router and the authorization rules always see the same path.
2. `AsyncAuthenticator::authenticate_request` is awaited and resolves to a `User`, or to `None` for an anonymous request. Any failure, including an unreachable backend, resolves to `None`.
3. The user, if any, goes into the request extensions, where the `AuthenticatedUser` and `OptionalUser` extractors find it.
4. `Authorizer::process` decides: forward to the handler, answer `401` (with `WWW-Authenticate` for HTTP Basic, or a redirect to the login page), or answer `403`.
5. In the handler, the macros apply method-level checks on `AuthenticatedUser`.

Other protections are separate middleware that the application adds itself: security headers (`headers.rs`), channel security (`channel.rs`, which also calls `check_path`), CSRF (`csrf.rs`), rate limiting (`rate_limit.rs`).

## Core traits

All three are in `config.rs`.

```rust
pub trait Authenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User>;
}

pub trait AsyncAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>>;
}

pub trait Authorizer<B> {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>>;
}
```

`SecurityTransform` requires `AsyncAuthenticator` (Spring's `ReactiveAuthenticationManager`). A blanket implementation covers every `Authenticator`, wrapping `get_user` in a ready future, so synchronous authenticators need no change. The future is `'static`, so implementations copy what they need from the request before building it and keep shared state behind an `Arc`; it is not `Send`, since Actix Web runs it on the worker thread that received the request.

`Authenticator` implementations: `JwtAuthenticator`, `SessionAuthenticator`, `ApiKeyAuthenticator`. `AsyncAuthenticator` implementations, which await something: `MemoryAuthenticator` (HTTP Basic against an in-memory store), `UserDetailsAuthenticator` (HTTP Basic through a `UserDetailsService`, features `user-details` and `http-basic`), `LdapAuthenticator` (HTTP Basic bind, features `ldap` and `http-basic`), `AsyncApiKeyAuthenticator` (`AsyncApiKeyRepository`), `BearerTokenAuthenticator` (bearer token validated against a JWK Set or by introspection, feature `resource-server`). The three HTTP Basic ones use `http_basic::basic_credentials` to own the credentials before awaiting. `MemoryAuthenticator` and `UserDetailsAuthenticator` check the password on the blocking thread pool through a `PasswordCheckLimit` (`password_check.rs`), which bounds the checks running and waiting in the process and refuses the rest; they report a refused check through `AuthenticationUnavailable`, and `SecurityTransform` then answers `503` instead of treating the request as anonymous. `DelegatingAuthenticator` (Spring's `ProviderManager`) chains any of them behind one `SecurityTransform`: delegates run in order and the first user returned wins. Flows built on redirects (SAML, the OAuth2 callback) still run in handlers and store the resulting `User` in the session.

`Authorizer` implementation: `RequestMatcherAuthorizer`. Rules are anchored regex patterns, evaluated in insertion order, first match wins; `any_request` adds a catch-all.

`PasswordEncoder` (`crypto.rs`) has `Argon2PasswordEncoder`, `BCryptPasswordEncoder`, `Pbkdf2PasswordEncoder`, `SCryptPasswordEncoder`, `DelegatingPasswordEncoder` (`{argon2}`, `{bcrypt}`, `{pbkdf2}`, `{scrypt}` with their features, `{noop}`, and bare `$argon2...` / `$2...` / `$pbkdf2-...` / `$scrypt$...` hashes for migration; `{null}` and anything else never match) and `NoOpPasswordEncoder`. Every comparison of a secret goes through `constant_time.rs`.

## Method security

The macros work at compile time. `#[pre_authorize]` parses its expression into an AST and generates plain Rust checks on the `AuthenticatedUser` argument: `hasRole('ADMIN') or hasAuthority('write')` becomes `user.has_role("ADMIN") || user.has_authority("write")`. A custom function becomes a call to an async function with the same name, taking `&User`. An expression that doesn't parse is a compile error. On failure the handler returns `AuthError::Forbidden` (403). `#[post_authorize]` compiles its expression the same way but runs the handler body first, in an `async` block, and checks the result, bound to `returnObject`.

The runtime expression language in `expression/` (`parser.rs`, `ast.rs`, `evaluator.rs`, `root.rs`) evaluates the same syntax for code that needs it at runtime, with custom functions provided by implementing the `ExpressionRoot` trait.

`codegen/src/legacy.rs` keeps the deprecated `#[has_role]`, `#[has_access]` and `#[authenticated]` macros.

## Modules

Each optional capability is a Cargo feature, gated with `#[cfg(feature = "...")]` in `core/src/http/security/mod.rs`. `http_basic.rs` is the exception: the module always compiles and only its re-exports are gated.

| Module | Feature | Spring equivalent |
|--------|---------|-------------------|
| `middleware.rs`, `manager.rs`, `config.rs`, `firewall.rs` | always | `SecurityFilterChain`, `StrictHttpFirewall` |
| `user.rs`, `extractor.rs`, `context.rs` | always | `UserDetails`, `SecurityContextHolder` |
| `authenticator.rs`, `authorizer.rs`, `web.rs`, `ant_matcher.rs` | always | `InMemoryUserDetailsManager`, `authorizeHttpRequests()` |
| `expression/` | always | SpEL |
| `ip_address.rs` | always | `IpAddressMatcher`, `hasIpAddress` |
| `crypto.rs`, `constant_time.rs` | `argon2`, `bcrypt`, `pbkdf2`, `scrypt` for the encoders | `PasswordEncoder` |
| `headers.rs`, `channel.rs` | always | `headers()`, `requiresChannel()` |
| `http_basic.rs` | `http-basic` | `httpBasic()` |
| `jwt.rs` | `jwt` | resource server JWT |
| `session.rs` | `session` | `sessionManagement()` |
| `form_login.rs`, `login_page.rs` | `form-login` | `formLogin()` |
| `remember_me.rs` | `remember-me` | `rememberMe()` |
| `csrf.rs` | `csrf` | `csrf()` |
| `oauth2.rs` | `oauth2` | `oauth2Login()` |
| `api_key/` | `api-key` | custom filter |
| `one_time_token/` | `one-time-token` | `oneTimeTokenLogin()` |
| `user_details.rs` | `user-details` | `UserDetailsService` |
| `ldap.rs` | `ldap` | `ldapAuthentication()` |
| `saml/` | `saml` | `saml2Login()` |
| `websocket/` | `websocket` | WebSocket security |
| `rate_limit.rs` | `rate-limit` | none |
| `error_pages.rs` | `error-pages` | `exceptionHandling()` |
| `account.rs` | `account-lock` | account status checks |
| `audit.rs` | `audit` | `AuthenticationEventPublisher` |
| `metrics.rs` | `metrics` | Micrometer observations |

The default features are `argon2` and `http-basic`; `full` enables every feature except `user-details-cache`, which gates nothing today (`CachingUserDetailsService` only needs `user-details`).

## Errors

`AuthError` (`core/src/http/error/auth_error.rs`) has three variants: `Unauthorized` and `TokenError` map to 401, `Forbidden` to 403. Feature modules have their own error enum (`JwtError`, `ApiKeyError`, `SamlError`...) built with `derive_more`, with `impl ResponseError` when the error maps to an HTTP response. Error messages never say which check failed or whether a username exists.

## Tests

Unit tests sit in each module. `test/tests/` covers the middleware, the macros, the expression language, password encoders, security headers and authorization bypass attempts. `examples/tests/` covers each example end to end. Run everything with:

```bash
cargo test --workspace --all-features
```
