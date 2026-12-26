# Architecture

Understanding Actix Security's internal architecture.

## Overview

Actix Security follows a **middleware-based architecture** inspired by Spring Security's filter chain. The security flow is:

```
Request → SecurityTransform → SecurityService → Your Handler → Response
              ↓                    ↓
      AsyncAuthenticator       Authorizer
```

## Core Components

### SecurityTransform

The entry point for security. Implements Actix Web's `Transform` trait.

```rust
pub struct SecurityTransform<A, Z> {
    authenticator: Option<fn() -> A>,  // A: AsyncAuthenticator
    authorizer: Option<fn() -> Z>,     // Z: Authorizer
}
```

**Responsibilities:**
- Creates `SecurityService` for each worker
- Provides factory functions for authenticator and authorizer
- Panics at startup when neither `config_authorizer` nor `method_security_only` was called

### SecurityService

Wraps your service and applies security checks.

```rust
pub struct SecurityService<S, A, Z>
where
    A: Authenticator,
    Z: Authorizer,
{
    service: S,
    authenticator: A,
    authorizer: Z,
}
```

**Responsibilities:**
- Rejects a path that is not canonical (400)
- Extracts user via authenticator
- Stores the user in the request extensions, for the `AuthenticatedUser` extractor
- Hands the request to the authorizer, which calls your service or refuses
- Runs your service in a `SecurityContext` scope that holds the user

### Authenticator Trait

Defines how to extract user identity from requests.

```rust
pub trait Authenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User>;
}
```

**Implementations:**
- `JwtAuthenticator`, `SessionAuthenticator`, `ApiKeyAuthenticator`

### AsyncAuthenticator Trait

What the middleware actually awaits. Use it when authentication needs I/O or a password check.

```rust
pub trait AsyncAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>>;
}
```

Every `Authenticator` implements it through a blanket implementation that returns a ready future. The future is `'static` and need not be `Send`. Any failure resolves to `None`, and the request continues as anonymous, unless the authenticator reported through `AuthenticationUnavailable` that the server was too busy to check the credentials: the request is then answered `503`.

**Implementations:**
- Every `Authenticator`
- `MemoryAuthenticator` - HTTP Basic against an in-memory user store
- `UserDetailsAuthenticator` - HTTP Basic through a `UserDetailsService`
- `LdapAuthenticator` - HTTP Basic bound against an LDAP directory
- `AsyncApiKeyAuthenticator` - API keys from an `AsyncApiKeyRepository`
- `BearerTokenAuthenticator` - Bearer tokens validated against a JWK Set or by introspection

### Authorizer Trait

Decides whether the request reaches the handler, and answers it otherwise.

```rust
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

See [Custom Authorizers](../authorization/custom.md) to implement it.

**Implementations:**
- `RequestMatcherAuthorizer` - URL pattern-based authorization
- `MethodSecurityOnly` - Refuses nothing, set by `SecurityTransform::method_security_only()`

## Request Flow

```
1. Request arrives
   ↓
2. SecurityService.call() invoked
   └─ Path not canonical (firewall): 400 Bad Request
   ↓
3. AsyncAuthenticator.authenticate_request(req).await
   ├─ Success: User extracted
   └─ Failure: user = None
   ↓
4. User stored in the request extensions
   ↓
5. Authorizer.process(req, user, next)
   ├─ Granted: calls next, inside a SecurityContext scope
   ├─ Denied: 403 Forbidden
   └─ No user: 401 or redirect
   ↓
6. Your handler executes
   ├─ Method security macros check
   └─ Handler code runs
   ↓
7. Response returned
```

## Module Structure

```
actix-security/          # Unified crate (recommended)
├── Cargo.toml          # Re-exports core + codegen
└── src/lib.rs          # Unified exports

core/                    # actix-security-core
├── http/
│   ├── auth/access.rs   # Access type of the deprecated #[has_access] macro
│   ├── error/auth_error.rs # AuthError type
│   └── security/
│       ├── mod.rs       # Public exports, feature gates
│       ├── config.rs    # Traits (Authenticator, AsyncAuthenticator, Authorizer)
│       ├── middleware.rs# SecurityTransform, SecurityService
│       ├── firewall.rs  # Rejects non-canonical paths
│       ├── manager.rs   # Factory methods
│       ├── user.rs      # User model
│       ├── extractor.rs # AuthenticatedUser, OptionalUser
│       ├── context.rs   # SecurityContext
│       ├── authenticator.rs # MemoryAuthenticator
│       ├── authorizer.rs    # RequestMatcherAuthorizer, Access
│       ├── crypto.rs        # Password encoders
│       ├── constant_time.rs # Constant-time comparison
│       ├── expression/      # Runtime expression language
│       ├── headers.rs       # SecurityHeaders middleware
│       ├── channel.rs       # HTTPS enforcement
│       └── ...              # One module per feature (jwt.rs, saml/, ...)

codegen/                 # actix-security-codegen
├── lib.rs              # Macro exports
├── secured.rs          # #[secured] macro
├── pre_authorize.rs    # #[pre_authorize] macro
└── simple.rs           # permit_all, deny_all, roles_allowed
```

## Proc Macro Architecture

### Compile-Time Flow

```
#[pre_authorize("hasRole('ADMIN')")]
        ↓
    Parse expression (compile-time)
        ↓
    Build AST
        ↓
    Generate Rust code
        ↓
    Inject into handler
```

### Expression Compilation

```rust
// Input expression
"hasRole('ADMIN') OR hasAuthority('write')"

// Parsed AST
Binary {
    op: Or,
    left: Function("hasRole", ["ADMIN"]),
    right: Function("hasAuthority", ["write"]),
}

// Generated Rust
if !(user.has_role("ADMIN") || user.has_authority("write")) {
    return Err(AuthError::Forbidden);
}
```

## Thread Safety

All security components are designed to be thread-safe:

```rust
// All traits require these bounds
pub trait Authenticator: Clone + Send + Sync + 'static { }
pub trait Authorizer: Clone + Send + Sync + 'static { }
```

**SecurityContext** uses Tokio's task-local storage for safe async access. The middleware sets it for the time of the downstream call:

```rust
tokio::task_local! {
    static SECURITY_CONTEXT: RefCell<Option<User>>;
}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `SecurityFilterChain` | `SecurityTransform` |
| `AuthenticationManager` | `Authenticator` trait |
| `ReactiveAuthenticationManager` | `AsyncAuthenticator` trait |
| `AuthorizationManager` | `Authorizer` trait |
| `UserDetails` | `User` |
| `Authentication` | `AuthenticatedUser` |
| `SecurityContext` | `SecurityContext` |
| `MethodSecurityExpressionRoot` | `ExpressionRoot` trait |

## Extensibility Points

1. **Custom Authenticator** - Implement `Authenticator`, or `AsyncAuthenticator` when authentication needs I/O or a password check
2. **Custom Authorizer** - Implement `Authorizer` trait
3. **Custom Password Encoder** - Implement `PasswordEncoder` trait
4. **Custom Expressions** - Write an `async fn` and name it in `#[pre_authorize]`; implement `ExpressionRoot` for expressions evaluated at run time with `ExpressionEvaluator`

## Design Principles

1. **Compile-time safety** - Catch errors at compile time
2. **Zero-cost abstractions** - No runtime overhead for unused features
3. **Explicit over implicit** - Clear, readable security configuration
4. **Familiar API** - Similar to Spring Security for easy adoption
