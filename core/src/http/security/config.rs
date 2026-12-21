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
///
/// `get_user` runs on the worker thread that received the request. Check no
/// password in it: a check takes tens of milliseconds during which the
/// worker serves nothing else, and any client can ask for one. Implement
/// [`AsyncAuthenticator`] and run the check through
/// [`PasswordCheckLimit`](crate::http::security::PasswordCheckLimit).
pub trait Authenticator {
    /// Attempts to authenticate the request and returns the user if successful.
    fn get_user(&self, req: &ServiceRequest) -> Option<User>;
}

/// Trait for authenticating a request when that needs I/O (a database, an
/// LDAP server, a remote identity provider) or a password check.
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
///
/// # Writing an authorizer
///
/// `process` answers the request. It lets it through by calling `next(req)`
/// and mapping the response with `map_into_left_body`, refuses it with
/// `req.into_response(..)` and `map_into_right_body`, or hands it to another
/// authorizer.
///
/// Read the path with [`request_path`](crate::http::security::request_path),
/// never with `req.path()`: the latter is the path as the client encoded it,
/// and `/%61dmin/users` reaches the `/admin/users` handler without starting
/// with `/admin/`. Refuse whatever the code cannot decide.
///
/// ```
/// use actix_security_core::http::security::{
///     request_path, Authorizer, RequestMatcherAuthorizer, User,
/// };
/// use actix_web::body::EitherBody;
/// use actix_web::dev::{ServiceRequest, ServiceResponse};
/// use actix_web::{Error, HttpResponse};
/// use futures_util::future::LocalBoxFuture;
/// use std::net::IpAddr;
///
/// /// Serves `/admin` to the listed addresses only, then applies the URL
/// /// rules of `inner`.
/// struct AdminNetworkAuthorizer {
///     inner: RequestMatcherAuthorizer,
///     admin_addresses: Vec<IpAddr>,
/// }
///
/// impl<B: 'static> Authorizer<B> for AdminNetworkAuthorizer {
///     fn process(
///         &self,
///         req: ServiceRequest,
///         user: Option<&User>,
///         next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
///             + 'static,
///     ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
///         let path = request_path(&req);
///         if path == "/admin" || path.starts_with("/admin/") {
///             let from_admin_network = req
///                 .peer_addr()
///                 .is_some_and(|peer| self.admin_addresses.contains(&peer.ip()));
///             if !from_admin_network {
///                 return Box::pin(async move {
///                     Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
///                 });
///             }
///         }
///         self.inner.process(req, user, next)
///     }
/// }
/// ```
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
