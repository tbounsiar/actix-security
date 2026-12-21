//! Chains several authenticators behind one `SecurityTransform`.
//!
//! [`SecurityTransform`](crate::http::security::middleware::SecurityTransform)
//! takes a single authenticator. [`DelegatingAuthenticator`] lets an
//! application accept several kinds of credentials, mixing synchronous
//! [`Authenticator`](crate::http::security::Authenticator)s (session, JWT)
//! with async-only ones (`MemoryAuthenticator`, `UserDetailsAuthenticator`,
//! `LdapAuthenticator`, `AsyncApiKeyAuthenticator`,
//! `BearerTokenAuthenticator`).
//!
//! The delegates are tried in the order they were added. Each one is called
//! only after every earlier one has resolved to `None`, and the first user
//! returned wins. If every delegate resolves to `None`, or none was added,
//! the request is anonymous and the authorizer decides.
//!
//! A delegate that was too busy to check the credentials it was given
//! reports it
//! (see [`AuthenticationUnavailable`](crate::http::security::AuthenticationUnavailable)).
//! The next delegates are still tried, and the request is answered `503`
//! only if none of them authenticates it.
//!
//! # Usage
//!
//! ```ignore
//! use actix_security::http::security::{
//!     DelegatingAuthenticator, SessionAuthenticator, SessionConfig, UserDetailsAuthenticator,
//! };
//!
//! fn authenticator() -> DelegatingAuthenticator {
//!     DelegatingAuthenticator::new()
//!         .add_authenticator(SessionAuthenticator::new(SessionConfig::new()))
//!         .add_authenticator(UserDetailsAuthenticator::new(user_store(), encoder()))
//! }
//!
//! App::new().wrap(
//!     SecurityTransform::new()
//!         .config_authenticator(authenticator)
//!         .config_authorizer(authorizer),
//! )
//! ```
//!
//! # Spring Security Comparison
//!
//! | Spring Security                            | actix-security                         |
//! |--------------------------------------------|----------------------------------------|
//! | `ProviderManager`                          | `DelegatingAuthenticator`              |
//! | `DelegatingReactiveAuthenticationManager`  | `DelegatingAuthenticator`              |
//! | `AuthenticationProvider`                   | `Authenticator` / `AsyncAuthenticator` |
//!
//! Like `DelegatingReactiveAuthenticationManager`, a delegate that resolves
//! to nothing hands the request to the next one. Unlike `ProviderManager`,
//! there is no "this provider rejected the credentials, stop here" outcome:
//! the traits return `Option<User>`, so wrong credentials for one delegate
//! still let the next delegate try. There is no parent manager either; nest
//! a `DelegatingAuthenticator` as a delegate to get the same effect.

use std::rc::Rc;

use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;

use crate::http::security::config::AsyncAuthenticator;
use crate::http::security::user::User;

/// Authenticator that tries a list of authenticators in order and returns the
/// first user one of them resolves.
///
/// Accepts any [`AsyncAuthenticator`], which includes every synchronous
/// [`Authenticator`](crate::http::security::Authenticator) through its blanket
/// implementation, so the two kinds can be mixed.
///
/// The delegates should look for different credentials (a session cookie, a
/// `Bearer` token, an `Authorization: Basic` header). When two of them accept
/// the same request, the one added first wins.
///
/// # Spring Equivalent
/// `ProviderManager` / `DelegatingReactiveAuthenticationManager`
///
/// # Example
/// ```ignore
/// let authenticator = DelegatingAuthenticator::new()
///     .add_authenticator(jwt_authenticator)
///     .add_authenticator(AsyncApiKeyAuthenticator::new(repository));
/// ```
#[derive(Clone, Default)]
pub struct DelegatingAuthenticator {
    delegates: Vec<Rc<dyn AsyncAuthenticator>>,
}

impl DelegatingAuthenticator {
    /// Creates an authenticator with no delegates. On its own it leaves every
    /// request anonymous.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a delegate, tried after the ones already added.
    pub fn add_authenticator<A: AsyncAuthenticator + 'static>(mut self, authenticator: A) -> Self {
        self.delegates.push(Rc::new(authenticator));
        self
    }
}

impl AsyncAuthenticator for DelegatingAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        let delegates = self.delegates.clone();
        // The future must be 'static and cannot borrow `req`. Each delegate
        // gets a payload-less ServiceRequest built from a clone of the
        // HttpRequest (same head, extensions and peer address), so a delegate
        // is only called once the previous ones have resolved to None.
        let http_req = req.request().clone();

        Box::pin(async move {
            for delegate in delegates.iter() {
                // Every clone, and any future holding one, is dropped before
                // this future resolves: Actix's router needs the HttpRequest
                // to be unique again when the middleware calls the next
                // service (`Rc::get_mut(..).unwrap()` in `match_info_mut`).
                let delegate_req = ServiceRequest::from_request(http_req.clone());
                let user = delegate.authenticate_request(&delegate_req).await;
                drop(delegate_req);
                if user.is_some() {
                    return user;
                }
            }
            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::security::config::Authenticator;
    use actix_web::test::TestRequest;
    use std::cell::Cell;

    /// Synchronous authenticator accepting one header value.
    struct HeaderAuthenticator {
        header: &'static str,
        value: &'static str,
        username: &'static str,
    }

    impl Authenticator for HeaderAuthenticator {
        fn get_user(&self, req: &ServiceRequest) -> Option<User> {
            let value = req.headers().get(self.header)?.to_str().ok()?;
            (value == self.value).then(|| User::new(self.username.into(), String::new()))
        }
    }

    /// Async authenticator that yields to the runtime and counts its calls.
    struct CountingAsyncAuthenticator {
        calls: Rc<Cell<u32>>,
        user: Option<&'static str>,
    }

    impl AsyncAuthenticator for CountingAsyncAuthenticator {
        fn authenticate_request(
            &self,
            _req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            self.calls.set(self.calls.get() + 1);
            let user = self.user;
            Box::pin(async move {
                tokio::task::yield_now().await;
                user.map(|name| User::new(name.into(), String::new()))
            })
        }
    }

    fn counting(user: Option<&'static str>) -> (CountingAsyncAuthenticator, Rc<Cell<u32>>) {
        let calls = Rc::new(Cell::new(0));
        let auth = CountingAsyncAuthenticator {
            calls: Rc::clone(&calls),
            user,
        };
        (auth, calls)
    }

    async fn username(auth: &DelegatingAuthenticator, req: TestRequest) -> Option<String> {
        auth.authenticate_request(&req.to_srv_request())
            .await
            .map(|u| u.get_username().to_string())
    }

    #[actix_web::test]
    async fn first_match_wins_and_later_delegates_are_not_called() {
        let (first, first_calls) = counting(Some("first"));
        let (second, second_calls) = counting(Some("second"));
        let auth = DelegatingAuthenticator::new()
            .add_authenticator(first)
            .add_authenticator(second);

        assert_eq!(
            username(&auth, TestRequest::default()).await.as_deref(),
            Some("first")
        );
        assert_eq!(first_calls.get(), 1);
        assert_eq!(second_calls.get(), 0);
    }

    #[actix_web::test]
    async fn falls_through_to_next_delegate() {
        let (first, first_calls) = counting(None);
        let (second, second_calls) = counting(Some("second"));
        let auth = DelegatingAuthenticator::new()
            .add_authenticator(first)
            .add_authenticator(second);

        assert_eq!(
            username(&auth, TestRequest::default()).await.as_deref(),
            Some("second")
        );
        assert_eq!(first_calls.get(), 1);
        assert_eq!(second_calls.get(), 1);
    }

    #[actix_web::test]
    async fn later_delegate_sees_request_headers() {
        let (first, _) = counting(None);
        let auth = DelegatingAuthenticator::new()
            .add_authenticator(first)
            .add_authenticator(HeaderAuthenticator {
                header: "X-Session",
                value: "s1",
                username: "carol",
            });

        let req = TestRequest::default().insert_header(("X-Session", "s1"));
        assert_eq!(username(&auth, req).await.as_deref(), Some("carol"));
    }

    #[actix_web::test]
    async fn all_none_is_anonymous() {
        let (first, first_calls) = counting(None);
        let auth = DelegatingAuthenticator::new()
            .add_authenticator(first)
            .add_authenticator(HeaderAuthenticator {
                header: "X-Session",
                value: "s1",
                username: "carol",
            });

        for req in [
            TestRequest::default(),
            TestRequest::default().insert_header(("X-Session", "forged")),
        ] {
            assert_eq!(username(&auth, req).await, None);
        }
        assert_eq!(first_calls.get(), 2);
    }

    #[actix_web::test]
    async fn no_delegates_is_anonymous() {
        let auth = DelegatingAuthenticator::new();
        let req = TestRequest::default().insert_header(("X-Session", "s1"));
        assert_eq!(username(&auth, req).await, None);
    }

    #[actix_web::test]
    async fn nested_delegating_authenticator_is_a_delegate() {
        let (inner, _) = counting(Some("inner"));
        let auth = DelegatingAuthenticator::new()
            .add_authenticator(DelegatingAuthenticator::new())
            .add_authenticator(DelegatingAuthenticator::new().add_authenticator(inner));

        assert_eq!(
            username(&auth, TestRequest::default()).await.as_deref(),
            Some("inner")
        );
    }
}
