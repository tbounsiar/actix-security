# Migration Guide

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

`X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Forwarded-For` are ignored unless you opt in with `trust_proxy_headers(true)` on `ChannelSecurityConfig` or `RateLimitConfig`. Enable it only behind a proxy that overwrites these headers.

`KeyExtractor::extract` takes the `trust_proxy_headers` flag and returns a `String`. `RateLimitBuilder` is removed. `KeyExtractor::User` and `KeyExtractor::Header` key unauthenticated requests on the client IP, not on a hash of the header.

`WebSocketSecurityConfig::new()` and `Default` deny all origins. List the allowed origins, or call `OriginValidator::allow_any()` explicitly.

### Other changes

- `init_global_logger` returns `Result<(), AuditError>`; the `InMemoryEventStore` accessors are no longer `async`. `SecurityEvent::session_id` is removed. The middleware logs the socket peer address as `ip`, never `X-Forwarded-For`.
- `LdapAuthenticator::with_config` is removed.
- `SessionConfig::{maximum_sessions, timeout, expire_oldest_session}` are deprecated: they were never enforced. Set the session timeout on actix-session's `SessionMiddleware`.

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
actix-security = "0.5"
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

#[pre_authorize("hasRole('USER') AND hasAuthority('posts:write')")]  // AND not and
#[post("/posts")]
async fn create_post(user: AuthenticatedUser) -> impl Responder { ... }

#[permit_all]
#[get("/public")]
async fn public_endpoint() -> impl Responder { ... }  // No AuthenticatedUser needed
```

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
                .anyRequest().permitAll()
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
    AuthenticationManager, AuthorizationManager,
    Argon2PasswordEncoder, PasswordEncoder, User, Access,
};
use actix_security::http::security::middleware::SecurityTransform;

fn configure_security(encoder: Argon2PasswordEncoder) -> SecurityTransform<...> {
    SecurityTransform::new()
        .config_authenticator(move || {
            AuthenticationManager::in_memory_authentication()
                .password_encoder(encoder.clone())
                .with_user(
                    User::with_encoded_password("admin", encoder.encode("admin"))
                        .roles(&["ADMIN".into()])
                )
        })
        .config_authorizer(|| {
            AuthorizationManager::request_matcher()
                .http_basic()
                .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
                .add_matcher("/api/.*", Access::new().authenticated())
        })
}
```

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
impl ExpressionRoot for CustomExpressionRoot {
    fn evaluate_function(
        &self,
        name: &str,
        args: &[String],
        user: Option<&User>,
    ) -> Option<bool> {
        match name {
            "isPremium" => {
                let user = user?;
                Some(self.premium_service.is_premium(&user.username))
            }
            _ => None,
        }
    }
}
```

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
if let Some(user) = SecurityContext::get_user() {
    let username = &user.username;

    if SecurityContext::has_role("ADMIN") {
        // Admin logic
    }
}
```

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

**Solution:** Check URL-based authorization rules. If your URL matcher requires authentication for that path, remove the matcher or add an exception.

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
