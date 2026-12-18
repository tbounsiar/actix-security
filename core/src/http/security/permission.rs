//! Domain object permissions: `hasPermission(...)` backed by a
//! [`PermissionEvaluator`].
//!
//! Roles and authorities answer "may this user call this endpoint?". A
//! permission evaluator answers "may this user do this to that object?":
//! may `alice` edit post 42? The answer usually comes from a database, so
//! evaluation is asynchronous.
//!
//! Configure one evaluator on the security middleware. It is attached to
//! every authenticated [`User`], like a role hierarchy, so it is available
//! wherever the user is: in `#[pre_authorize]` expressions, through
//! [`User::has_permission`] / [`User::has_permission_by_id`] in handlers, and
//! in [`ExpressionEvaluator::evaluate_async`](super::expression::ExpressionEvaluator::evaluate_async).
//!
//! # Usage
//!
//! ```ignore
//! use std::any::Any;
//! use actix_security::http::security::{
//!     AuthenticatedUser, PermissionError, PermissionEvaluator, User,
//!     middleware::SecurityTransform, permission::BoxFuture,
//! };
//! use actix_security::pre_authorize;
//!
//! struct PostPermissions {
//!     db: PgPool,
//! }
//!
//! impl PermissionEvaluator for PostPermissions {
//!     // hasPermission(#post, 'edit'): `post` is a `Json<Post>` handler parameter.
//!     fn has_permission<'a>(
//!         &'a self,
//!         user: &'a User,
//!         target: &'a (dyn Any + Send + Sync),
//!         permission: &'a str,
//!     ) -> BoxFuture<'a, Result<bool, PermissionError>> {
//!         Box::pin(async move {
//!             // A target of an unexpected type is denied.
//!             let Some(post) = target.downcast_ref::<Post>() else {
//!                 return Ok(false);
//!             };
//!             Ok(permission == "edit" && post.author == user.get_username())
//!         })
//!     }
//!
//!     // hasPermission(#id, 'Post', 'edit'): `id` is a `Path<i64>` handler parameter.
//!     fn has_permission_by_id<'a>(
//!         &'a self,
//!         user: &'a User,
//!         target_id: &'a str,
//!         target_type: &'a str,
//!         permission: &'a str,
//!     ) -> BoxFuture<'a, Result<bool, PermissionError>> {
//!         Box::pin(async move {
//!             if target_type != "Post" || permission != "edit" {
//!                 return Ok(false);
//!             }
//!             let author = self
//!                 .db
//!                 .post_author(target_id)
//!                 .await
//!                 .map_err(|_| PermissionError::new("post lookup failed"))?;
//!             Ok(author.as_deref() == Some(user.get_username()))
//!         })
//!     }
//! }
//!
//! App::new().wrap(
//!     SecurityTransform::new()
//!         .config_authenticator(authenticator)
//!         .config_authorizer(authorizer)
//!         .permission_evaluator(PostPermissions { db }),
//! );
//!
//! #[pre_authorize("hasRole('ADMIN') or hasPermission(#id, 'Post', 'edit')")]
//! #[put("/posts/{id}")]
//! async fn edit_post(id: Path<i64>, user: AuthenticatedUser) -> impl Responder {
//!     HttpResponse::Ok()
//! }
//! ```
//!
//! Evaluators written with `#[async_trait]` also implement this trait: the
//! futures it produces are the same `Pin<Box<dyn Future + Send>>`.
//!
//! # Denial rules
//!
//! Only an explicit `Ok(true)` from the evaluator grants. Two kinds of
//! denial are told apart:
//!
//! - `Ok(false)`: the user does not hold the permission. This includes a
//!   target of a type, or a target type, the evaluator does not know (it
//!   must answer `Ok(false)`), a form it does not implement (both methods
//!   answer `Ok(false)` by default) and [`DenyAllPermissionEvaluator`].
//!   `not hasPermission(...)` is then `true`, as in Spring.
//! - An error: the evaluator returned `Err(_)`, or no evaluator is
//!   configured. The check could not be decided, so the whole expression is
//!   denied, even under `not`. In `#[pre_authorize]` the handler answers 403;
//!   [`ExpressionEvaluator::evaluate_async`](super::expression::ExpressionEvaluator::evaluate_async)
//!   returns an `EvaluationError`.
//!
//! A malformed `hasPermission` call (wrong number of arguments, a bare
//! identifier as target, an unknown `#param`) is a compile error in
//! `#[pre_authorize]` and an evaluation error at runtime.
//!
//! [`User::has_permission`] and [`User::has_permission_by_id`] fold both
//! kinds into `false`, which is safe in `if user.has_permission(..)` but not
//! once negated. [`User::check_permission`] and
//! [`User::check_permission_by_id`] keep the error.
//!
//! # Targets
//!
//! - `hasPermission(#param, 'perm')` passes the value inside the `Path`,
//!   `Query`, `Json` or `Form` extractor named `param`, by reference, as
//!   `&dyn Any`. It must be `Send + Sync + 'static`.
//! - `hasPermission(#param, 'Type', 'perm')` passes that value converted with
//!   `Display` as the target id, so `i64`, `Uuid` and `String` ids all arrive
//!   as `&str`.
//! - A quoted literal in place of `#param` is passed as a `String`.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | actix-security |
//! |---|---|
//! | `PermissionEvaluator` | [`PermissionEvaluator`] |
//! | `hasPermission(Authentication, Object, Object)` | [`PermissionEvaluator::has_permission`] |
//! | `hasPermission(Authentication, Serializable, String, Object)` | [`PermissionEvaluator::has_permission_by_id`] |
//! | `DenyAllPermissionEvaluator` (default) | [`DenyAllPermissionEvaluator`] (default) |
//! | `expressionHandler.setPermissionEvaluator(...)` | `SecurityTransform::permission_evaluator(...)` |
//! | `@PreAuthorize("hasPermission(#post, 'edit')")` | `#[pre_authorize("hasPermission(#post, 'edit')")]` |
//! | `@PreAuthorize("hasPermission(#id, 'Post', 'edit')")` | `#[pre_authorize("hasPermission(#id, 'Post', 'edit')")]` |
//!
//! Differences:
//!
//! - Evaluation is asynchronous and returns `Result<bool, PermissionError>`;
//!   an error denies access, like an exception thrown by a Spring evaluator.
//! - With no evaluator configured, Spring falls back to
//!   `DenyAllPermissionEvaluator`, so `not hasPermission(...)` is `true`.
//!   Here a missing evaluator is a misconfiguration and denies every
//!   expression that calls `hasPermission`. Configure
//!   [`DenyAllPermissionEvaluator`] explicitly to get Spring's behaviour.
//! - The permission is a string. Spring accepts any object.
//! - The target id is passed as a string (its `Display` form) rather than a
//!   `Serializable`.
//! - `hasPermission` only accepts `#param` references or quoted literals as
//!   target; a bare identifier is a compile error rather than a string, so a
//!   forgotten `#` cannot silently compare against the parameter's name.
//! - Spring's `AclPermissionEvaluator` (ACL tables) has no equivalent here.

use std::any::Any;

use derive_more::{Display, Error};
/// The future returned by [`PermissionEvaluator`] methods, re-exported so
/// implementations need no direct `futures-util` dependency.
pub use futures_util::future::BoxFuture;

use crate::http::security::User;

/// Error returned by a [`PermissionEvaluator`] that could not decide, for
/// example because its database was unreachable. Access is denied.
///
/// The message must not contain secrets: it may end up in logs.
#[derive(Debug, Clone, PartialEq, Eq, Display, Error)]
#[display("permission evaluation failed: {message}")]
pub struct PermissionError {
    #[error(not(source))]
    message: String,
}

impl PermissionError {
    /// Creates an error with a short description of what failed.
    pub fn new(message: impl Into<String>) -> Self {
        PermissionError {
            message: message.into(),
        }
    }

    /// The error returned when no evaluator is configured.
    pub(crate) fn not_configured() -> Self {
        PermissionError::new("no permission evaluator configured")
    }

    /// The error returned for a permission check without a user.
    pub(crate) fn anonymous() -> Self {
        PermissionError::new("no authenticated user")
    }

    /// Returns the description given to [`PermissionError::new`].
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Decides whether a user holds a permission on a domain object.
///
/// # Spring Security Equivalent
/// `org.springframework.security.access.PermissionEvaluator`
///
/// Both methods deny by default, so an evaluator implements only the forms
/// its expressions use. Return `Ok(false)` for a target or target type the
/// evaluator does not know, and `Err(_)` when it cannot decide; both deny.
/// See the [module documentation](self) for an example.
pub trait PermissionEvaluator: Send + Sync {
    /// `hasPermission(target, permission)`: the target object itself.
    ///
    /// Use `target.downcast_ref::<T>()` to recover the concrete type, and deny when
    /// it is not one the evaluator handles.
    fn has_permission<'a>(
        &'a self,
        user: &'a User,
        target: &'a (dyn Any + Send + Sync),
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        let _ = (user, target, permission);
        Box::pin(async { Ok(false) })
    }

    /// `hasPermission(targetId, targetType, permission)`: an object named by
    /// its id and type, typically loaded from storage.
    fn has_permission_by_id<'a>(
        &'a self,
        user: &'a User,
        target_id: &'a str,
        target_type: &'a str,
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        let _ = (user, target_id, target_type, permission);
        Box::pin(async { Ok(false) })
    }
}

/// Answers `Ok(false)` to every permission check.
///
/// Unlike a missing evaluator, which fails every expression that calls
/// `hasPermission`, this one lets `not hasPermission(...)` evaluate to
/// `true`, as in Spring.
///
/// # Spring Security Equivalent
/// `DenyAllPermissionEvaluator`
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllPermissionEvaluator;

impl PermissionEvaluator for DenyAllPermissionEvaluator {}

/// Logs a permission check that could not be decided, with the `audit`
/// feature only (`tracing` is optional). The message is the evaluator's own
/// text, which must not contain secrets.
pub(crate) fn log_failure(user: &User, result: &Result<bool, PermissionError>) {
    #[cfg(feature = "audit")]
    if let Err(err) = result {
        tracing::warn!(
            target: "actix_security::audit",
            event_type = "PERMISSION_EVALUATION_ERROR",
            user = ?user.get_username(),
            error = %err,
            "Permission check failed; access denied"
        );
    }
    #[cfg(not(feature = "audit"))]
    let _ = (user, result);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    struct OwnerEvaluator;

    struct Document {
        owner: String,
    }

    impl PermissionEvaluator for OwnerEvaluator {
        fn has_permission<'a>(
            &'a self,
            user: &'a User,
            target: &'a (dyn Any + Send + Sync),
            permission: &'a str,
        ) -> BoxFuture<'a, Result<bool, PermissionError>> {
            Box::pin(async move {
                let Some(doc) = target.downcast_ref::<Document>() else {
                    return Ok(false);
                };
                Ok(permission == "read" && doc.owner == user.get_username())
            })
        }

        fn has_permission_by_id<'a>(
            &'a self,
            user: &'a User,
            target_id: &'a str,
            target_type: &'a str,
            permission: &'a str,
        ) -> BoxFuture<'a, Result<bool, PermissionError>> {
            Box::pin(async move {
                match (target_type, target_id) {
                    ("Document", "1") => Ok(permission == "read" && user.get_username() == "alice"),
                    ("Document", "500") => Err(PermissionError::new("storage unavailable")),
                    _ => Ok(false),
                }
            })
        }
    }

    /// Implements neither method: both forms must deny.
    struct EmptyEvaluator;
    impl PermissionEvaluator for EmptyEvaluator {}

    fn alice() -> User {
        User::new("alice".into(), "".into())
    }

    fn bob() -> User {
        User::new("bob".into(), "".into())
    }

    fn with(user: User, evaluator: impl PermissionEvaluator + 'static) -> User {
        user.with_permission_evaluator(Arc::new(evaluator))
    }

    fn doc(owner: &str) -> Document {
        Document {
            owner: owner.into(),
        }
    }

    #[actix_web::test]
    async fn owner_is_granted_object_permission() {
        let user = with(alice(), OwnerEvaluator);
        assert!(user.has_permission(&doc("alice"), "read").await);
    }

    #[actix_web::test]
    async fn other_user_or_other_permission_is_denied() {
        let user = with(bob(), OwnerEvaluator);
        assert!(!user.has_permission(&doc("alice"), "read").await);
        let user = with(alice(), OwnerEvaluator);
        assert!(!user.has_permission(&doc("alice"), "delete").await);
    }

    #[actix_web::test]
    async fn target_of_unknown_type_is_denied() {
        let user = with(alice(), OwnerEvaluator);
        assert!(!user.has_permission(&"alice".to_string(), "read").await);
        assert!(!user.has_permission(&42_i64, "read").await);
    }

    #[actix_web::test]
    async fn by_id_grants_only_the_known_owner() {
        let user = with(alice(), OwnerEvaluator);
        assert!(user.has_permission_by_id(1, "Document", "read").await);
        assert!(user.has_permission_by_id("1", "Document", "read").await);
        let user = with(bob(), OwnerEvaluator);
        assert!(!user.has_permission_by_id(1, "Document", "read").await);
    }

    #[actix_web::test]
    async fn by_id_unknown_target_or_type_is_denied() {
        let user = with(alice(), OwnerEvaluator);
        assert!(!user.has_permission_by_id(2, "Document", "read").await);
        assert!(!user.has_permission_by_id(1, "Folder", "read").await);
        assert!(!user.has_permission_by_id(1, "document", "read").await);
    }

    #[actix_web::test]
    async fn evaluator_error_is_denied() {
        let user = with(alice(), OwnerEvaluator);
        assert!(!user.has_permission_by_id(500, "Document", "read").await);
    }

    #[actix_web::test]
    async fn no_evaluator_denies_everything() {
        let user = alice();
        assert!(!user.has_permission(&doc("alice"), "read").await);
        assert!(!user.has_permission_by_id(1, "Document", "read").await);
    }

    #[actix_web::test]
    async fn no_evaluator_is_an_error_not_a_plain_denial() {
        let user = alice();
        let err = user
            .check_permission(&doc("alice"), "read")
            .await
            .unwrap_err();
        assert_eq!(err, PermissionError::not_configured());
        assert!(user
            .check_permission_by_id(1, "Document", "read")
            .await
            .is_err());
    }

    #[actix_web::test]
    async fn evaluator_error_is_kept_by_check() {
        let user = with(alice(), OwnerEvaluator);
        let err = user
            .check_permission_by_id(500, "Document", "read")
            .await
            .unwrap_err();
        assert_eq!(err.message(), "storage unavailable");
    }

    #[actix_web::test]
    async fn check_reports_plain_denials_as_false() {
        let user = with(bob(), OwnerEvaluator);
        assert_eq!(
            user.check_permission(&doc("alice"), "read").await,
            Ok(false)
        );
        assert_eq!(
            user.check_permission_by_id(1, "Document", "read").await,
            Ok(false)
        );
        let user = with(alice(), DenyAllPermissionEvaluator);
        assert_eq!(
            user.check_permission(&doc("alice"), "read").await,
            Ok(false)
        );
    }

    #[actix_web::test]
    async fn deny_all_evaluator_denies_everything() {
        let user = with(alice(), DenyAllPermissionEvaluator);
        assert!(!user.has_permission(&doc("alice"), "read").await);
        assert!(!user.has_permission_by_id(1, "Document", "read").await);
    }

    #[actix_web::test]
    async fn unimplemented_forms_deny() {
        let user = with(alice(), EmptyEvaluator);
        assert!(!user.has_permission(&doc("alice"), "read").await);
        assert!(!user.has_permission_by_id(1, "Document", "read").await);
    }

    #[test]
    fn error_display_carries_only_the_message() {
        let err = PermissionError::new("storage unavailable");
        assert_eq!(
            err.to_string(),
            "permission evaluation failed: storage unavailable"
        );
        assert_eq!(err.message(), "storage unavailable");
    }
}
