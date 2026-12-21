//! Configuration traits for authentication and authorization.
//!
//! # Spring Equivalent
//! `AuthenticationProvider` and `AccessDecisionManager` interfaces

use std::cell::Cell;
use std::rc::Rc;

use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::{Error, HttpMessage};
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
/// required. The exception is a server too busy to look at the credentials:
/// report it with [`AuthenticationUnavailable`], and the request is
/// answered `503`.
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

/// How an authenticator tells
/// [`SecurityTransform`](crate::http::security::middleware::SecurityTransform)
/// that it could not check the credentials of a request, which is not the
/// same as having checked and refused them.
///
/// An authenticator resolves to `None` in both cases. Left at that, a
/// request whose credentials were not checked goes on as anonymous: it gets
/// the `401` of wrong credentials, or the anonymous variant of a route that
/// needs no user. Reported here, it is answered `503 Service Unavailable`
/// with a `Retry-After` header and reaches neither the authorizer nor a
/// handler, unless another authenticator of a
/// [`DelegatingAuthenticator`](crate::http::security::DelegatingAuthenticator)
/// authenticates the request.
///
/// `MemoryAuthenticator` and `UserDetailsAuthenticator` report a password
/// check that the
/// [`PasswordCheckLimit`](crate::http::security::PasswordCheckLimit) refused.
///
/// # What to report
///
/// Report a refusal decided on the load of the server alone, such as a full
/// `PasswordCheckLimit`: the `503` then tells a client that the server is
/// busy, and nothing about the account.
///
/// Do not report a failure met while the account was looked up or its
/// password checked: a store that fails on one row, a stored hash the
/// encoder cannot read. Answered `503` where another account gets `401`, it
/// tells that account from the others. Resolve to `None` and log it. The
/// authenticators of this crate cannot tell an outage from a failure on one
/// account, so a failing user store, directory or token verifier and a
/// password check that did not finish leave the request anonymous, and are
/// logged by the `audit` feature.
///
/// # Example
///
/// Take the handle in `authenticate_request`, since the future cannot
/// borrow the request, and report from the future:
///
/// ```
/// use actix_security_core::http::security::crypto::PasswordEncoder;
/// use actix_security_core::http::security::{
///     AsyncAuthenticator, AuthenticationUnavailable, PasswordCheckError, PasswordCheckLimit, User,
/// };
/// use actix_web::dev::ServiceRequest;
/// use futures_util::future::LocalBoxFuture;
/// use std::sync::Arc;
///
/// /// Accepts the service password sent in the `X-Service-Password` header.
/// /// A header of its own keeps the example short: proxies and servers
/// /// write such headers to their logs more readily than `Authorization`.
/// struct ServiceAuthenticator {
///     encoder: Arc<dyn PasswordEncoder>,
///     password_hash: String,
/// }
///
/// impl AsyncAuthenticator for ServiceAuthenticator {
///     fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
///         let presented = req
///             .headers()
///             .get("X-Service-Password")
///             .and_then(|value| value.to_str().ok())
///             .map(String::from);
///         let encoder = Arc::clone(&self.encoder);
///         let hash = self.password_hash.clone();
///         let unavailable = AuthenticationUnavailable::of(req);
///         Box::pin(async move {
///             let presented = presented?;
///             let check = PasswordCheckLimit::shared()
///                 .run(move || encoder.matches(&presented, &hash))
///                 .await;
///             match check {
///                 Ok(true) => Some(User::new("service".into(), String::new())),
///                 Ok(false) => None,
///                 // Not checked: the password may be the right one.
///                 Err(PasswordCheckError::Overloaded) => {
///                     unavailable.report();
///                     None
///                 }
///                 // The check did not finish: nothing is accepted, and
///                 // the answer is the one of a wrong password.
///                 Err(_) => None,
///             }
///         })
///     }
/// }
/// ```
///
/// # Spring Equivalent
/// `AuthenticationServiceException`, as opposed to `BadCredentialsException`
#[derive(Clone, Debug, Default)]
pub struct AuthenticationUnavailable {
    reported: Rc<Cell<bool>>,
}

impl AuthenticationUnavailable {
    /// The handle of `req`. Every call for one request returns a handle on
    /// the same state, so the authenticators of a `DelegatingAuthenticator`
    /// share it.
    pub fn of(req: &ServiceRequest) -> Self {
        let known = req.extensions().get::<Self>().cloned();
        known.unwrap_or_else(|| {
            let handle = Self::default();
            req.extensions_mut().insert(handle.clone());
            handle
        })
    }

    /// Records that the server was too busy to check the credentials of
    /// the request.
    pub fn report(&self) {
        self.reported.set(true);
    }

    /// Whether [`report`](Self::report) was called for the request.
    pub fn is_reported(&self) -> bool {
        self.reported.get()
    }

    /// Forgets what an earlier `SecurityTransform` on the same request was
    /// told: each one answers for its own authenticator.
    pub(crate) fn reset(req: &ServiceRequest) {
        req.extensions_mut().remove::<Self>();
    }

    pub(crate) fn reported_for(req: &ServiceRequest) -> bool {
        req.extensions()
            .get::<Self>()
            .is_some_and(Self::is_reported)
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
