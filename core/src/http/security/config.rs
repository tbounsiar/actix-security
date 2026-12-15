//! Configuration traits for authentication and authorization.
//!
//! # Spring Equivalent
//! `AuthenticationProvider` and `AccessDecisionManager` interfaces

use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::Error;
use futures_util::future::LocalBoxFuture;

use crate::http::security::user::User;

/// Trait for extracting user identity from an HTTP request.
///
/// # Spring Equivalent
/// `AuthenticationProvider` / `UserDetailsService`
///
/// # Implementation Note
/// Returns an owned `User` so it can be stored in request extensions
/// for access by handlers.
pub trait Authenticator {
    /// Attempts to authenticate the request and returns the user if successful.
    fn get_user(&self, req: &ServiceRequest) -> Option<User>;
}

/// Trait for authenticating a request when that needs I/O (a database, an
/// LDAP server, a remote identity provider).
///
/// This is what [`SecurityTransform`](crate::http::security::middleware::SecurityTransform)
/// awaits. Every [`Authenticator`] implements it through a blanket
/// implementation, so synchronous authenticators keep working unchanged.
///
/// The returned future is `'static`: copy what it needs from the request
/// (headers, query string) before building it, and keep shared state behind
/// an `Arc`. It does not have to be `Send`; Actix Web runs it on the worker
/// thread that received the request.
///
/// Resolve to `None` both for a request without credentials and for any
/// failure (bad credentials, unreachable backend): the request then
/// continues as anonymous and the authorizer denies it where a user is
/// required.
///
/// The middleware applies no timeout: bound the I/O yourself (connection
/// pool or client timeouts), or a slow backend holds every request that
/// carries credentials. A backend failure is logged by the audit feature as
/// an anonymous request, not as an authentication failure; log it in the
/// implementation if operators need to see outages.
///
/// # Spring Equivalent
/// `ReactiveAuthenticationManager`
///
/// # Example
/// ```ignore
/// use actix_security::http::security::{AsyncAuthenticator, User};
/// use actix_web::dev::ServiceRequest;
/// use futures_util::future::LocalBoxFuture;
///
/// struct DbAuthenticator { pool: Arc<DbPool> }
///
/// impl AsyncAuthenticator for DbAuthenticator {
///     fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
///         let token = req.headers().get("X-Token").and_then(|v| v.to_str().ok()).map(String::from);
///         let pool = Arc::clone(&self.pool);
///         Box::pin(async move { pool.find_user_by_token(&token?).await.ok().flatten() })
///     }
/// }
/// ```
pub trait AsyncAuthenticator {
    /// Authenticates the request, resolving to the user if successful.
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>>;
}

impl<T: Authenticator> AsyncAuthenticator for T {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        let user = self.get_user(req);
        Box::pin(std::future::ready(user))
    }
}

/// Trait for deciding whether an authenticated user can access a resource.
///
/// # Spring Equivalent
/// `AccessDecisionManager` / `AuthorizationManager`
///
/// The `process` method returns a boxed future that resolves to:
/// - `EitherBody::left()` when forwarding to the inner service
/// - `EitherBody::right()` for custom responses (redirects, forbidden, etc.)
pub trait Authorizer<B> {
    /// Processes the authorization decision.
    ///
    /// # Arguments
    /// * `req` - The incoming request
    /// * `user` - The authenticated user (if any)
    /// * `next` - Closure to call the next service in the chain
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>>;
}
