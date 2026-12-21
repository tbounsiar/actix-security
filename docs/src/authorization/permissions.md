# Domain Object Permissions

Roles and authorities decide whether a user may call an endpoint. Some decisions depend on the object the request touches: `alice` may edit post 42 because she wrote it, `bob` may not. `hasPermission` hands that decision to a `PermissionEvaluator` that you write, usually backed by your database.

No Cargo feature is needed: `PermissionEvaluator` is always available.

## Writing an evaluator

`PermissionEvaluator` has one method per Spring form. Both return a boxed future, so the evaluator can await a database query, and both answer `Ok(false)` by default: implement only the form your expressions use.

```rust
use std::any::Any;

use actix_security::http::security::permission::BoxFuture;
use actix_security::http::security::{PermissionError, PermissionEvaluator, User};

struct PostPermissions {
    db: Database,
}

impl PermissionEvaluator for PostPermissions {
    // hasPermission(#post, 'edit')
    fn has_permission<'a>(
        &'a self,
        user: &'a User,
        target: &'a (dyn Any + Send + Sync),
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        Box::pin(async move {
            // Deny targets of a type this evaluator does not handle.
            let Some(post) = target.downcast_ref::<Post>() else {
                return Ok(false);
            };
            if permission != "edit" {
                return Ok(false);
            }
            // The post comes from the request: its `author` field is what
            // the client sent. Only its id is trusted, to read the author
            // of the stored post.
            let author = self
                .db
                .post_author(&post.id.to_string())
                .await
                .map_err(|_| PermissionError::new("post lookup failed"))?;
            Ok(author.as_deref() == Some(user.get_username()))
        })
    }

    // hasPermission(#id, 'Post', 'edit')
    fn has_permission_by_id<'a>(
        &'a self,
        user: &'a User,
        target_id: &'a str,
        target_type: &'a str,
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        Box::pin(async move {
            if target_type != "Post" || permission != "edit" {
                return Ok(false);
            }
            let author = self
                .db
                .post_author(target_id)
                .await
                .map_err(|_| PermissionError::new("post lookup failed"))?;
            Ok(author.as_deref() == Some(user.get_username()))
        })
    }
}
```

An evaluator written with `#[async_trait]` works too: the futures it produces have the same type.

Return `Ok(false)` for a target, target type or permission you do not recognise. Return `Err(PermissionError)` when you cannot decide, for example when the database is down. With the `audit` feature, errors and a missing evaluator are logged as `PERMISSION_EVALUATION_ERROR` warnings that include the message, so keep secrets out of it. Without `audit` nothing is logged: log inside your evaluator if you need it.

## Setup

Give the evaluator to the middleware:

```rust
use actix_security::http::security::middleware::SecurityTransform;

App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .permission_evaluator(PostPermissions { db }),
)
```

The middleware attaches the evaluator to every authenticated user, the same way it attaches a [role hierarchy](./role-hierarchy.md).

## Using it in expressions

```rust
use actix_web::web::{Json, Path};

#[pre_authorize("hasPermission(#id, 'Post', 'edit')")]
#[put("/posts/{id}")]
async fn edit_post(id: Path<i64>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("hasRole('ADMIN') or hasPermission(#post, 'publish')")]
#[post("/posts/publish")]
async fn publish(post: Json<Post>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}
```

- `#name` refers to a handler parameter whose type is `Path<T>`, `Query<T>`, `Json<T>` or `Form<T>`. An unknown name does not compile.
- In `hasPermission(#post, 'perm')`, the evaluator receives `&T` as `&dyn Any`. `T` must be `Send + Sync + 'static`. That object is built from the request body, query or path: every field of it is what the client sent. Do not decide from an owner or a tenant read there. Use its identifier to load the stored object, as the evaluator above does.
- In `hasPermission(#id, 'Type', 'perm')`, the evaluator receives `id.to_string()`, so `T` must implement `Display` (`i64`, `Uuid` and `String` do).
- A quoted literal can replace `#name`: `hasPermission('42', 'Post', 'read')`. In the two-argument form the literal reaches the evaluator as a `String`.
- The target type and the permission must be quoted. `hasPermission(id, 'Post', 'edit')` (missing `#`) and `hasPermission(#id, 'Post', edit)` do not compile, nor does a call with any other number of arguments.
- In `#[pre_authorize]`, `has_permission` (snake case) is accepted, like the other built-in functions. Runtime expressions (`ExpressionEvaluator`) only know `hasPermission`.

## When access is refused

Only `Ok(true)` from the evaluator grants. The rest falls into two cases:

| Situation | `hasPermission(...)` | `not hasPermission(...)` |
|-----------|----------------------|--------------------------|
| Evaluator answers `Ok(false)` (not the owner, unknown target or type) | false | true |
| `DenyAllPermissionEvaluator` configured | false | true |
| Evaluator returns `Err(_)` | 403 | 403 |
| No evaluator configured | 403 | 403 |

An error or a missing evaluator refuses the request outright instead of counting as `false`, because `not` would turn a `false` into a grant. Parts of the expression evaluated before the check still short-circuit: with `hasRole('ADMIN') or hasPermission(...)`, an admin is let in without asking the evaluator.

## In handler code

The same checks are available on the user:

```rust
async fn show(id: Path<i64>, user: AuthenticatedUser) -> impl Responder {
    if user.has_permission_by_id(*id, "Post", "read").await {
        // ...
    }
}
```

`has_permission` and `has_permission_by_id` return `false` on an error or without an evaluator. Do not negate them: `!user.has_permission(..)` would be `true` when the database is down. `check_permission` and `check_permission_by_id` return the `Result` instead.

For string expressions evaluated at runtime, use `ExpressionEvaluator::evaluate_async`. The synchronous `evaluate` cannot await the evaluator and returns an error for `hasPermission`. Without a user, `evaluate_async` returns an error for `hasPermission`, so `NOT hasPermission(...)` does not grant anonymous callers.

## Spring Security Comparison

| Spring Security | actix-security |
|-----------------|----------------|
| `PermissionEvaluator` | `PermissionEvaluator` |
| `hasPermission(Authentication, Object, Object)` | `PermissionEvaluator::has_permission` |
| `hasPermission(Authentication, Serializable, String, Object)` | `PermissionEvaluator::has_permission_by_id` |
| `DenyAllPermissionEvaluator` | `DenyAllPermissionEvaluator` |
| `DefaultMethodSecurityExpressionHandler.setPermissionEvaluator(...)` | `SecurityTransform::permission_evaluator(...)` |
| `@PreAuthorize("hasPermission(#post, 'edit')")` | `#[pre_authorize("hasPermission(#post, 'edit')")]` |
| `AclPermissionEvaluator` | none |

Differences:

- Evaluation is asynchronous and returns `Result<bool, PermissionError>`. An error refuses access, like an exception thrown by a Spring evaluator.
- Spring uses `DenyAllPermissionEvaluator` when none is configured, so `not hasPermission(...)` is true. Here a missing evaluator refuses every expression that calls `hasPermission`. Configure `DenyAllPermissionEvaluator` explicitly to get Spring's behaviour.
- The permission is a string, and the target id is passed as a string.
- The target must be a `#param` or a quoted literal; Spring evaluates any SpEL expression there.
