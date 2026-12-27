# Extending the Framework

Actix Security is designed to be extensible. This guide covers the main extension points.

## Extension Points Overview

| Extension Point | Purpose | Trait/Type |
|-----------------|---------|------------|
| Authentication | Custom user extraction | `Authenticator`, `AsyncAuthenticator` |
| Authorization | Custom access control | `Authorizer` |
| Password Encoding | Custom hashing | `PasswordEncoder` |
| Expressions | Custom functions | an `async fn` named in `#[pre_authorize]`; `ExpressionRoot` for `ExpressionEvaluator` |

## Custom Authenticator

Extract users from custom sources (database, JWT, OAuth, etc.).

### Implement the Trait

Implement `Authenticator` when the user can be built from the request alone (a signed token, a session). When a lookup needs I/O, implement `AsyncAuthenticator`: `SecurityTransform` awaits it, so no blocking call is needed. Every `Authenticator` is also an `AsyncAuthenticator`.

```rust
use actix_security::http::security::http_basic::basic_credentials;
use actix_security::http::security::{
    Argon2PasswordEncoder, AsyncAuthenticator, AuthenticationUnavailable, PasswordCheckError,
    PasswordCheckLimit, PasswordEncoder, User,
};
use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;
use std::sync::Arc;

#[derive(Clone)]
pub struct DatabaseAuthenticator {
    pool: PgPool,
    encoder: Arc<Argon2PasswordEncoder>,
}

impl AsyncAuthenticator for DatabaseAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        // 1. Take what the future needs before building it: it is 'static
        let credentials = basic_credentials(req);
        let unavailable = AuthenticationUnavailable::of(req);
        let this = self.clone();

        Box::pin(async move {
            let (username, password) = credentials?;

            // 2. Query database; an error is treated like an unknown user
            let user_record = this.find_user(&username).await.ok()??;

            // 3. Verify password: off the worker thread, a bounded number at a time
            let encoder = Arc::clone(&this.encoder);
            let hash = user_record.password_hash.clone();
            let checked = PasswordCheckLimit::shared()
                .run(move || encoder.matches(&password, &hash))
                .await;
            match checked {
                Ok(true) => {}
                Ok(false) => return None,
                // Not checked, the password may be right: answered 503
                Err(PasswordCheckError::Overloaded) => {
                    unavailable.report();
                    return None;
                }
                // The check did not finish: nothing is accepted
                Err(_) => return None,
            }

            // 4. Build and return User
            Some(
                User::with_encoded_password(&user_record.username, user_record.password_hash)
                    .roles(&user_record.roles),
            )
        })
    }
}
```

For HTTP Basic against a database, `UserDetailsAuthenticator` already does this, including a constant-cost check for unknown users. See [Async Authenticators](../authentication/custom.md#async-authenticators).

### Register with SecurityTransform

`config_authenticator` takes a plain function, which the middleware calls once per worker thread. It cannot capture a variable: what the workers share, here the connection pool, comes from a `static`.

```rust
use std::sync::OnceLock;

// Set once in `main`, before the server starts
static POOL: OnceLock<PgPool> = OnceLock::new();

fn db_authenticator() -> DatabaseAuthenticator {
    let pool = POOL.get().expect("the pool is set before the server starts");
    DatabaseAuthenticator::new(pool.clone(), Argon2PasswordEncoder::new())
}

App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(db_authenticator)
            .config_authorizer(|| /* ... */)
    )
```

## Custom Authorizer

Implement `Authorizer::process` to decide from something other than URL patterns, roles and authorities. It receives the request, the authenticated user if there is one, and the rest of the chain. It returns the response: it calls `next(req)` to let the request through, or builds the refusal itself.

Read the path with `request_path(&req)`, not `req.path()`. The latter is the path as the client encoded it, and `/%61dmin/x` is routed to the `/admin/x` handler.

[Custom Authorizers](../authorization/custom.md) has three complete examples: one that wraps `RequestMatcherAuthorizer`, one written from scratch and one that asks a policy service.

## Custom Password Encoder

Implement custom password hashing.

### Implement the Trait

```rust
use actix_security::http::security::{Argon2PasswordEncoder, PasswordEncoder};

/// Argon2, with a key that is not in the database
#[derive(Clone)]
pub struct PepperedEncoder {
    inner: Argon2PasswordEncoder,
    pepper: [u8; 32],
}

impl PasswordEncoder for PepperedEncoder {
    fn encode(&self, raw_password: &str) -> String {
        self.inner.encode(&hmac_sha256_hex(&self.pepper, raw_password))
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.inner
            .matches(&hmac_sha256_hex(&self.pepper, raw_password), encoded_password)
    }
}
```

`encode` gets what a user typed: take the whole password, whatever its length.
bcrypt reads 72 bytes and ignores the rest, for example.

### Use with DelegatingPasswordEncoder

`DelegatingPasswordEncoder` only dispatches to the built-in encoders (`argon2`, `bcrypt`, `pbkdf2`, `scrypt`); it cannot register a custom one. Use your encoder directly wherever a `PasswordEncoder` is expected, or wrap it in your own type that reads the `{id}` prefix and delegates.

## Custom Expression Functions

Add domain-specific expression functions.

In `#[pre_authorize]`, a function that is not built in is a call to the Rust function of that name: write an `async fn` that takes `&User` first and returns `bool` (see [Custom Expressions](../expressions/custom.md)). The macro does not use `ExpressionRoot`.

`ExpressionRoot` adds functions to `ExpressionEvaluator`, which evaluates an expression given as text at run time.

### Implement ExpressionRoot

```rust
use actix_security::http::security::expression::{DefaultExpressionRoot, ExpressionRoot};
use actix_security::http::security::User;

#[derive(Clone)]
pub struct TenantExpressionRoot {
    tenant_service: TenantService,
}

impl ExpressionRoot for TenantExpressionRoot {
    fn evaluate_function(
        &self,
        name: &str,
        args: &[String],
        user: Option<&User>,
    ) -> Option<bool> {
        match name {
            "belongsToTenant" => {
                let tenant_id = args.get(0)?;
                let user = user?;
                Some(self.tenant_service.user_belongs_to(user.get_username(), tenant_id))
            }
            "isTenantAdmin" => {
                let tenant_id = args.get(0)?;
                let user = user?;
                Some(self.tenant_service.is_admin(user.get_username(), tenant_id))
            }
            "hasTenantPermission" => {
                let tenant_id = args.get(0)?;
                let permission = args.get(1)?;
                let user = user?;
                Some(self.tenant_service.has_permission(
                    user.get_username(), tenant_id, permission
                ))
            }
            // The functions of the default root. `None` would make them
            // unknown, and the evaluation fail
            _ => DefaultExpressionRoot::new().evaluate_function(name, args, user),
        }
    }
}
```

### Use in Expressions

```rust
use actix_security::http::security::expression::ExpressionEvaluator;

let evaluator = ExpressionEvaluator::with_root(tenant_root);

// `user` is an `Option<&User>`. An error (an expression that does not
// parse, an unknown function) is a refusal
let allowed = evaluator
    .evaluate_str("isTenantAdmin('acme') OR hasRole('SUPER_ADMIN')", user)
    .unwrap_or(false);
```

## Combining Extensions

```rust
// Custom components, each built by a plain function (see above)
fn db_authenticator() -> DatabaseAuthenticator { /* ... */ }
fn abac_authorizer() -> AbacAuthorizer { /* ... */ }

// Read by the handlers that evaluate expressions at run time
let evaluator = ExpressionEvaluator::with_root(TenantExpressionRoot::new(tenant_service));

// Create app
App::new()
    .wrap(
        SecurityTransform::new()
            .config_authenticator(db_authenticator)
            .config_authorizer(abac_authorizer)
    )
    // Registered last, so it runs first: the headers also go on the 401
    // and 403 answers of the security middleware
    .wrap(SecurityHeaders::strict())
    .app_data(web::Data::new(evaluator))
    .service(/* ... */)
```

## Best Practices

### 1. Clone Efficiently

All extension traits require `Clone`. Use `Arc` for shared state:

```rust
#[derive(Clone)]
pub struct MyAuthenticator {
    pool: Arc<PgPool>,  // Shared connection pool
    cache: Arc<RwLock<Cache>>,  // Shared cache
}
```

### 2. Handle Errors Gracefully

Return `None` or default values on error:

```rust
fn get_user(&self, req: &ServiceRequest) -> Option<User> {
    // Return None on any error
    let header = req.headers().get("Authorization")?;
    let token = header.to_str().ok()?;
    self.validate_token(token).ok()
}
```

### 3. Log Security Events

Log a refusal where it is decided, with the user and the decoded path. Format values taken from the request with `{:?}`, so a line break in a username or a path cannot forge a log line:

```rust
log::warn!(
    "Access denied: user={:?} path={:?} method={}",
    user.map(|u| u.get_username()),
    request_path(&req),
    req.method()
);
```

### 4. Test Extensions

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_custom_authenticator() {
        let auth = TestAuthenticator::new();
        let req = test_request_with_header("Authorization", "Basic dGVzdDp0ZXN0");

        let user = auth.get_user(&req);
        assert!(user.is_some());
        assert_eq!(user.unwrap().get_username(), "test");
    }

    #[test]
    fn test_custom_expression() {
        let root = TenantExpressionRoot::new(mock_tenant_service());
        let user = test_user();

        let result = root.evaluate_function(
            "belongsToTenant",
            &["acme".to_string()],
            Some(&user),
        );

        assert_eq!(result, Some(true));
    }
}
```
