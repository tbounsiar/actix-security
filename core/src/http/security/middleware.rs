//! Security middleware for Actix Web.
//!
//! # Spring Equivalent
//! `SecurityFilterChain` / `FilterChainProxy`

use std::rc::Rc;
use std::sync::Arc;

use actix_service::{Service, Transform};
use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::RETRY_AFTER;
use actix_web::{Error, HttpMessage, HttpResponse, ResponseError};
use futures_util::future::{ok, LocalBoxFuture, Ready};

use crate::http::security::config::{AsyncAuthenticator, AuthenticationUnavailable, Authorizer};
use crate::http::security::context::SecurityContext;
use crate::http::security::firewall::check_path;
use crate::http::security::ip_address::{
    remember_client_address, remembered_client_address, resolve_client_address, IpAddressMatcher,
};
use crate::http::security::permission::PermissionEvaluator;
use crate::http::security::role_hierarchy::RoleHierarchy;
use crate::http::security::user::User;

/// IP address recorded in audit events: the socket peer, or `-` if unknown.
///
/// `X-Forwarded-For` and `Forwarded` are ignored because any client can set
/// them; behind a reverse proxy this is the proxy's address. Events also carry
/// `client_ip`, the address `hasIpAddress` uses (see
/// `SecurityTransform::trusted_proxies`).
#[cfg(feature = "audit")]
fn get_client_ip(req: &ServiceRequest) -> String {
    req.peer_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "-".to_string())
}

/// Seconds a client is told to wait when its credentials could not be
/// checked. A password check takes tens of milliseconds and the checks that
/// wait are few: the limit that refused it has room again within a second.
const RETRY_AFTER_SECS: u64 = 1;

/// Security middleware factory.
///
/// # Spring Equivalent
/// `SecurityFilterChain`
///
/// # Example
/// ```ignore
/// App::new().wrap(
///     SecurityTransform::new()
///         .config_authenticator(my_authenticator)
///         .config_authorizer(my_authorizer)
/// )
/// ```
///
/// # Panics
/// An authorizer is required: the application panics when it builds the
/// middleware, before it serves a request, if neither
/// [`config_authorizer`](SecurityTransform::config_authorizer) nor
/// [`method_security_only`](SecurityTransform::method_security_only) was
/// called. This holds for a `SecurityTransform` nested in another one too.
pub struct SecurityTransform<Auth, Autho> {
    authenticator: Option<fn() -> Auth>,
    authorizer: Option<fn() -> Autho>,
    role_hierarchy: Option<RoleHierarchy>,
    permission_evaluator: Option<Arc<dyn PermissionEvaluator>>,
    trusted_proxies: Arc<[IpAddressMatcher]>,
}

impl<Auth, Autho> SecurityTransform<Auth, Autho> {
    pub fn new() -> Self {
        SecurityTransform {
            authorizer: None,
            authenticator: None,
            role_hierarchy: None,
            permission_evaluator: None,
            trusted_proxies: Arc::from(Vec::new()),
        }
    }

    pub fn config_authenticator(mut self, authenticator: fn() -> Auth) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Sets the authorizer that decides which requests reach the service.
    ///
    /// The function is called once per worker thread. An application without
    /// URL rules calls
    /// [`method_security_only`](SecurityTransform::method_security_only)
    /// instead.
    ///
    /// # Spring Security Equivalent
    /// `HttpSecurity.authorizeHttpRequests(...)`
    pub fn config_authorizer(mut self, authorizer: fn() -> Autho) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Applies a role hierarchy to every authenticated user, before the
    /// authorizer runs and before the user reaches handlers and extractors.
    ///
    /// URL rules, `#[secured]`, `#[roles_allowed]`, `#[pre_authorize]` and
    /// `hasRole` / `hasAnyRole` expressions then accept implied roles.
    ///
    /// # Spring Security Equivalent
    /// A `RoleHierarchy` bean
    pub fn role_hierarchy(mut self, hierarchy: RoleHierarchy) -> Self {
        self.role_hierarchy = Some(hierarchy);
        self
    }

    /// Sets the evaluator that answers `hasPermission(...)` for every
    /// authenticated user, in `#[pre_authorize]` expressions and through
    /// `User::has_permission` / `User::has_permission_by_id`.
    ///
    /// Without one, every `hasPermission` check is denied.
    ///
    /// # Spring Security Equivalent
    /// `DefaultMethodSecurityExpressionHandler.setPermissionEvaluator(...)`
    pub fn permission_evaluator<E: PermissionEvaluator + 'static>(mut self, evaluator: E) -> Self {
        self.permission_evaluator = Some(Arc::new(evaluator));
        self
    }

    /// Proxies whose `X-Forwarded-For` header is believed when they are the
    /// socket peer.
    ///
    /// The client address read by `hasIpAddress(...)` and
    /// [`User::get_remote_address`](crate::http::security::User::get_remote_address)
    /// is the socket peer by default, and `X-Forwarded-For` is ignored, since
    /// any client can send it. List here only the proxies in front of the
    /// application that append to that header; the header is then read from
    /// right to left, skipping these proxies (see
    /// [`crate::http::security::ip_address`]). A request from a listed proxy
    /// without `X-Forwarded-For` (a health check, for example) has an unknown
    /// client address, so `hasIpAddress` denies it.
    ///
    /// The list is looked up with the address of the socket peer. A Unix
    /// domain socket listener (`HttpServer::bind_uds`) gives none: every
    /// client address is unknown there, whatever is listed.
    ///
    /// A `SecurityTransform` nested in another one keeps the address that
    /// one resolved, unknown included, unless it has a list of its own: it
    /// then resolves the address again with that list only.
    ///
    /// # Spring Security Equivalent
    /// Tomcat's `RemoteIpValve` `internalProxies`, or Spring's
    /// `ForwardedHeaderFilter`
    pub fn trusted_proxies(mut self, proxies: impl IntoIterator<Item = IpAddressMatcher>) -> Self {
        self.trusted_proxies = proxies.into_iter().collect::<Vec<_>>().into();
        self
    }
}

impl<Auth> SecurityTransform<Auth, MethodSecurityOnly> {
    /// Gives up URL rules: requests are authenticated and none is refused for
    /// its path, anonymous ones included.
    ///
    /// For applications that protect each handler, with a macro such as
    /// `#[secured]` or `#[pre_authorize]`, or with an
    /// [`AuthenticatedUser`](crate::http::security::AuthenticatedUser)
    /// parameter. **A handler that has neither is public**, and so is any
    /// service without a handler of its own, such as static files.
    ///
    /// Also for a `SecurityTransform` nested in another one that already
    /// applies the URL rules, and only authenticates again.
    ///
    /// It takes the place of
    /// [`config_authorizer`](SecurityTransform::config_authorizer): calling
    /// both does not compile.
    ///
    /// The middleware still answers `400` to a path the
    /// [firewall](crate::http::security::firewall) rejects, and `503` when
    /// the credentials could not be checked.
    ///
    /// # Spring Security Equivalent
    /// `@EnableMethodSecurity` with
    /// `authorizeHttpRequests(auth -> auth.anyRequest().permitAll())`
    ///
    /// # Example
    /// ```
    /// use actix_security_core::http::security::middleware::SecurityTransform;
    /// use actix_security_core::http::security::{
    ///     AuthenticatedUser, AuthenticationManager, MemoryAuthenticator,
    /// };
    /// use actix_web::{web, App};
    ///
    /// fn authenticator() -> MemoryAuthenticator {
    ///     AuthenticationManager::in_memory_authentication()
    /// }
    ///
    /// // Protected by its parameter: 401 for an anonymous request
    /// async fn profile(user: AuthenticatedUser) -> String {
    ///     user.get_username().to_string()
    /// }
    ///
    /// let app = App::new()
    ///     .wrap(
    ///         SecurityTransform::new()
    ///             .config_authenticator(authenticator)
    ///             .method_security_only(),
    ///     )
    ///     .route("/profile", web::get().to(profile));
    /// ```
    pub fn method_security_only(self) -> Self {
        self.config_authorizer(|| MethodSecurityOnly)
    }
}

/// Authorizer that refuses nothing, set by
/// [`SecurityTransform::method_security_only`].
///
/// Name it where the type of the middleware has to be written out:
/// `SecurityTransform<MyAuthenticator, MethodSecurityOnly>`.
#[derive(Debug, Clone, Copy)]
pub struct MethodSecurityOnly;

impl<B: 'static> Authorizer<B> for MethodSecurityOnly {
    fn process(
        &self,
        req: ServiceRequest,
        _user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        Box::pin(async move { Ok(next(req).await?.map_into_left_body()) })
    }
}

impl<Auth, Autho> Default for SecurityTransform<Auth, Autho> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, B, Auth, Autho> Transform<S, ServiceRequest> for SecurityTransform<Auth, Autho>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
    Auth: AsyncAuthenticator + 'static,
    Autho: Authorizer<B> + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = SecurityService<Auth, Autho, S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        // Without an authorizer every request would reach the handlers. An
        // oversight must not look like a choice.
        let Some(authorizer) = self.authorizer else {
            panic!(
                "SecurityTransform has no authorizer, so nothing would refuse a request. Call \
                 config_authorizer(..) with the rules for the URLs, or method_security_only() if \
                 every handler is protected by a macro such as #[secured] or by an \
                 AuthenticatedUser parameter"
            );
        };
        let authenticator = self.authenticator.map(|f| f());

        ok(SecurityService {
            authenticator: authenticator.map(Rc::new),
            authorizer: Rc::new(authorizer()),
            role_hierarchy: self.role_hierarchy.clone(),
            permission_evaluator: self.permission_evaluator.clone(),
            trusted_proxies: Arc::clone(&self.trusted_proxies),
            service: Rc::new(service),
        })
    }
}

/// Security middleware service.
///
/// # Spring Equivalent
/// `FilterChainProxy`
pub struct SecurityService<Auth, Autho, S> {
    authenticator: Option<Rc<Auth>>,
    authorizer: Rc<Autho>,
    role_hierarchy: Option<RoleHierarchy>,
    permission_evaluator: Option<Arc<dyn PermissionEvaluator>>,
    trusted_proxies: Arc<[IpAddressMatcher]>,
    service: Rc<S>,
}

impl<Auth, Autho, S, B> Service<ServiceRequest> for SecurityService<Auth, Autho, S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
    Auth: AsyncAuthenticator,
    Autho: Authorizer<B> + 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);

        // Step 0: Reject paths whose encoding could differ between the
        // router and the authorization rules
        if let Err(err) = check_path(req.path()) {
            let response = err.error_response().map_into_right_body();
            return Box::pin(async move { Ok(req.into_response(response)) });
        }

        // Without proxies of its own, a nested transform would take the
        // proxy the outer one saw through for the client.
        let inherited = if self.trusted_proxies.is_empty() {
            remembered_client_address(&req)
        } else {
            None
        };
        let remote_address = inherited
            .unwrap_or_else(|| resolve_client_address(req.request(), &self.trusted_proxies));
        // For the authenticator, which may hand it to a login attempt guard.
        remember_client_address(&req, remote_address);

        // Step 1: Authenticate - extract user from request
        #[cfg(feature = "audit")]
        let has_authenticator = self.authenticator.is_some();
        AuthenticationUnavailable::reset(&req);
        let authentication = self
            .authenticator
            .as_ref()
            .map(|auth| auth.authenticate_request(&req));
        let authorizer = Rc::clone(&self.authorizer);
        let role_hierarchy = self.role_hierarchy.clone();
        let permission_evaluator = self.permission_evaluator.clone();

        Box::pin(async move {
            let user = match authentication {
                Some(fut) => fut.await,
                None => None,
            };
            // Credentials that could not be checked were not refused. The
            // request is not an anonymous one, and neither the authorizer
            // nor a handler may take it for one.
            let unavailable = user.is_none() && AuthenticationUnavailable::reported_for(&req);
            // Attach the hierarchy here, the one place every user enters the
            // request, so the authorizer, extractors, macros and expressions
            // all see the same user.
            let user = match (user, &role_hierarchy) {
                (Some(u), Some(h)) => Some(u.with_role_hierarchy(h)),
                (user, _) => user,
            };
            let user = match (user, &permission_evaluator) {
                (Some(u), Some(e)) => Some(u.with_permission_evaluator(Arc::clone(e))),
                (user, _) => user,
            };
            // Always overwritten, so an address set by the authenticator or
            // kept from an earlier request is never used.
            let user = user.map(|u| u.with_remote_address(remote_address));

            // Audit log authentication result. The username and path come
            // from the request: `?` (Debug) escapes line breaks and quotes so
            // they cannot forge log lines.
            #[cfg(feature = "audit")]
            {
                let path = req.path().to_string();
                let method = req.method().to_string();
                let ip = get_client_ip(&req);
                let client_ip = remote_address.map_or_else(|| "-".to_string(), |a| a.to_string());

                if let Some(ref u) = user {
                    tracing::info!(
                        target: "actix_security::audit",
                        event_type = "AUTHENTICATION_SUCCESS",
                        user = ?u.get_username(),
                        ip = %ip,
                        client_ip = %client_ip,
                        path = ?path,
                        method = %method,
                        "User authenticated successfully"
                    );
                } else if unavailable {
                    tracing::debug!(
                        target: "actix_security::audit",
                        event_type = "AUTHENTICATION_UNAVAILABLE",
                        ip = %ip,
                        client_ip = %client_ip,
                        path = ?path,
                        method = %method,
                        "Credentials not checked, request answered 503"
                    );
                } else if has_authenticator {
                    tracing::debug!(
                        target: "actix_security::audit",
                        event_type = "AUTHENTICATION_ANONYMOUS",
                        ip = %ip,
                        client_ip = %client_ip,
                        path = ?path,
                        method = %method,
                        "Anonymous request (no valid credentials)"
                    );
                }
            }

            if unavailable {
                let response = HttpResponse::ServiceUnavailable()
                    .insert_header((RETRY_AFTER, RETRY_AFTER_SECS))
                    .finish()
                    .map_into_right_body();
                return Ok(req.into_response(response));
            }

            // Step 2: Store user in request extensions (if authenticated)
            // This makes the user available to handlers via AuthenticatedUser extractor
            if let Some(ref u) = user {
                req.extensions_mut().insert(u.clone());
            }

            // Step 3: Process authorization
            // Create a closure to call the next service
            let next = move |req: ServiceRequest| -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>> {
                Box::pin(call_in_context(service, req))
            };

            authorizer.process(req, user.as_ref(), next).await
        })
    }
}

/// Calls the wrapped service with the user of the request in the
/// [`SecurityContext`].
async fn call_in_context<S, B>(
    service: Rc<S>,
    req: ServiceRequest,
) -> Result<ServiceResponse<B>, Error>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
{
    // Read from the request, so that the context and the extractors agree: a
    // nested transform that authenticates nobody leaves the user of the
    // outer one there.
    let user = req.extensions().get::<User>().cloned();
    // Without a user, a scope the application opened further out stays
    // readable.
    let user = user.or_else(SecurityContext::get_user);
    SecurityContext::run_with(user, async move { service.call(req).await }).await
}

#[cfg(all(test, feature = "audit"))]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    #[test]
    fn audit_ip_is_socket_peer_not_forwarded_header() {
        let req = TestRequest::default()
            .peer_addr("192.0.2.10:4321".parse().unwrap())
            .insert_header(("X-Forwarded-For", "203.0.113.66"))
            .insert_header(("Forwarded", "for=198.51.100.7"))
            .insert_header(("X-Real-IP", "198.51.100.8"))
            .to_srv_request();

        assert_eq!(get_client_ip(&req), "192.0.2.10");
    }

    #[test]
    fn audit_ip_without_peer_is_dash_even_with_forwarded_header() {
        let req = TestRequest::default()
            .insert_header(("X-Forwarded-For", "203.0.113.66"))
            .to_srv_request();

        assert_eq!(get_client_ip(&req), "-");
    }
}

#[cfg(test)]
mod async_authenticator_tests {
    use super::*;
    use crate::http::security::authorizer::{Access, RequestMatcherAuthorizer};
    use crate::http::security::{AuthenticatedUser, User};
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service, read_body, TestRequest};
    use actix_web::{web, App, HttpResponse};

    /// Resolves only after yielding to the runtime, like a database lookup.
    struct TokenAuthenticator;

    impl AsyncAuthenticator for TokenAuthenticator {
        fn authenticate_request(
            &self,
            req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            let token = req
                .headers()
                .get("X-Token")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            Box::pin(async move {
                tokio::task::yield_now().await;
                match token.as_deref() {
                    Some("admin-token") => {
                        Some(User::new("alice".into(), String::new()).roles(&["ADMIN".into()]))
                    }
                    Some("user-token") => {
                        Some(User::new("bob".into(), String::new()).roles(&["USER".into()]))
                    }
                    _ => None,
                }
            })
        }
    }

    fn authorizer() -> RequestMatcherAuthorizer {
        RequestMatcherAuthorizer::new()
            .login_url("/login")
            .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    }

    async fn whoami(user: AuthenticatedUser) -> HttpResponse {
        HttpResponse::Ok().body(user.get_username().to_string())
    }

    macro_rules! app {
        () => {
            init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(|| TokenAuthenticator)
                            .config_authorizer(authorizer),
                    )
                    .route("/admin/whoami", web::get().to(whoami)),
            )
            .await
        };
    }

    #[actix_web::test]
    async fn awaited_user_reaches_authorizer_and_handler() {
        let app = app!();
        let req = TestRequest::get()
            .uri("/admin/whoami")
            .insert_header(("X-Token", "admin-token"))
            .to_request();
        let res = call_service(&app, req).await;

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_body(res).await, "alice");
    }

    #[actix_web::test]
    async fn unresolved_user_is_anonymous() {
        let app = app!();
        for token in [None, Some("forged")] {
            let mut req = TestRequest::get().uri("/admin/whoami");
            if let Some(token) = token {
                req = req.insert_header(("X-Token", token));
            }
            let res = call_service(&app, req.to_request()).await;

            assert_eq!(res.status(), StatusCode::FOUND, "token {token:?}");
        }
    }

    #[actix_web::test]
    async fn awaited_user_without_role_is_forbidden() {
        let app = app!();
        let req = TestRequest::get()
            .uri("/admin/whoami")
            .insert_header(("X-Token", "user-token"))
            .to_request();
        let res = call_service(&app, req).await;

        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[actix_web::test]
    async fn firewall_rejects_before_authenticating() {
        let app = app!();
        let req = TestRequest::get()
            .uri("/admin/%2e%2e/whoami")
            .insert_header(("X-Token", "admin-token"))
            .to_request();
        let res = call_service(&app, req).await;

        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
mod missing_authorizer_tests {
    use super::*;
    use crate::http::security::authorizer::{Access, RequestMatcherAuthorizer};
    use crate::http::security::{AuthenticatedUser, Authenticator};
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service, read_body, TestRequest};
    use actix_web::{web, App, HttpServer};

    /// Reads the user, without a role, from the `X-User` header.
    struct HeaderAuthenticator;

    impl Authenticator for HeaderAuthenticator {
        fn get_user(&self, req: &ServiceRequest) -> Option<User> {
            let name = req.headers().get("X-User")?.to_str().ok()?;
            Some(User::new(name.to_string(), String::new()))
        }
    }

    fn admin_rules() -> RequestMatcherAuthorizer {
        RequestMatcherAuthorizer::new()
            .bearer_challenge()
            .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
    }

    fn without_authorizer() -> SecurityTransform<HeaderAuthenticator, RequestMatcherAuthorizer> {
        SecurityTransform::new().config_authenticator(|| HeaderAuthenticator)
    }

    async fn whoami(user: AuthenticatedUser) -> String {
        user.get_username().to_string()
    }

    #[actix_web::test]
    #[should_panic(expected = "config_authorizer(..)")]
    async fn building_without_an_authorizer_panics() {
        init_service(App::new().wrap(without_authorizer())).await;
    }

    #[actix_web::test]
    #[should_panic(expected = "method_security_only()")]
    async fn a_nested_transform_needs_its_own_answer() {
        let outer = SecurityTransform::new()
            .config_authenticator(|| HeaderAuthenticator)
            .config_authorizer(admin_rules);
        init_service(
            App::new()
                .wrap(outer)
                .service(web::scope("/inner").wrap(without_authorizer())),
        )
        .await;
    }

    #[actix_web::test]
    async fn the_server_does_not_start_without_an_authorizer() {
        let server = HttpServer::new(|| App::new().wrap(without_authorizer()))
            .workers(1)
            .bind("127.0.0.1:0")
            .unwrap()
            .run();
        assert!(server.await.is_err());
    }

    #[actix_web::test]
    async fn method_security_only_authenticates_and_refuses_no_path() {
        let app = init_service(
            App::new()
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(|| HeaderAuthenticator)
                        .method_security_only(),
                )
                .route("/admin/whoami", web::get().to(whoami))
                .route("/admin/open", web::get().to(HttpResponse::Ok)),
        )
        .await;
        let get = |uri: &str| TestRequest::get().uri(uri);

        let req = get("/admin/whoami").insert_header(("X-User", "alice"));
        let res = call_service(&app, req.to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_body(res).await, "alice");

        // The refusal is the one of the extractor.
        let res = call_service(&app, get("/admin/whoami").to_request()).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = call_service(&app, get("/admin/open").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);

        let res = call_service(&app, get("/admin/%2e%2e/open").to_request()).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[actix_web::test]
    async fn nested_method_security_only_leaves_the_outer_rules_in_force() {
        let app = init_service(
            App::new()
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(|| HeaderAuthenticator)
                        .config_authorizer(admin_rules),
                )
                .service(
                    web::scope("")
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator(|| HeaderAuthenticator)
                                .method_security_only(),
                        )
                        .route("/admin/whoami", web::get().to(whoami))
                        .route("/whoami", web::get().to(whoami)),
                ),
        )
        .await;

        for (uri, user, status) in [
            ("/admin/whoami", None, StatusCode::UNAUTHORIZED),
            ("/admin/whoami", Some("alice"), StatusCode::FORBIDDEN),
            ("/whoami", Some("alice"), StatusCode::OK),
        ] {
            let mut req = TestRequest::get().uri(uri);
            if let Some(user) = user {
                req = req.insert_header(("X-User", user));
            }
            let res = call_service(&app, req.to_request()).await;
            assert_eq!(res.status(), status, "{uri} {user:?}");
        }
    }
}

#[cfg(test)]
mod delegating_authenticator_tests {
    use super::*;
    use crate::http::security::authorizer::{Access, RequestMatcherAuthorizer};
    use crate::http::security::{AuthenticatedUser, Authenticator, DelegatingAuthenticator, User};
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service, read_body, TestRequest};
    use actix_web::{web, App, HttpResponse};

    /// Synchronous, like `SessionAuthenticator`: covered by the blanket impl.
    struct SessionHeaderAuthenticator;

    impl Authenticator for SessionHeaderAuthenticator {
        fn get_user(&self, req: &ServiceRequest) -> Option<User> {
            match req.headers().get("X-Session")?.to_str().ok()? {
                "admin-session" => {
                    Some(User::new("alice".into(), String::new()).roles(&["ADMIN".into()]))
                }
                _ => None,
            }
        }
    }

    /// Async-only, like `AsyncApiKeyAuthenticator`.
    struct AsyncTokenAuthenticator;

    impl AsyncAuthenticator for AsyncTokenAuthenticator {
        fn authenticate_request(
            &self,
            req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            let token = req
                .headers()
                .get("X-Token")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            Box::pin(async move {
                tokio::task::yield_now().await;
                match token.as_deref() {
                    Some("admin-token") => {
                        Some(User::new("dave".into(), String::new()).roles(&["ADMIN".into()]))
                    }
                    Some("user-token") => {
                        Some(User::new("bob".into(), String::new()).roles(&["USER".into()]))
                    }
                    _ => None,
                }
            })
        }
    }

    fn authenticator() -> DelegatingAuthenticator {
        DelegatingAuthenticator::new()
            .add_authenticator(SessionHeaderAuthenticator)
            .add_authenticator(AsyncTokenAuthenticator)
    }

    fn authorizer() -> RequestMatcherAuthorizer {
        RequestMatcherAuthorizer::new()
            .login_url("/login")
            .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
    }

    async fn whoami(user: AuthenticatedUser, path: web::Path<String>) -> HttpResponse {
        HttpResponse::Ok().body(format!("{}:{}", user.get_username(), path.into_inner()))
    }

    // Routing a request to the handler goes through `match_info_mut`, which
    // panics if a clone of the HttpRequest made by the delegating
    // authenticator is still alive at that point.
    macro_rules! app {
        () => {
            init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .route("/admin/{name}", web::get().to(whoami)),
            )
            .await
        };
    }

    async fn get(headers: &[(&'static str, &'static str)]) -> (StatusCode, String) {
        let app = app!();
        let mut req = TestRequest::get().uri("/admin/whoami");
        for header in headers {
            req = req.insert_header(*header);
        }
        let res = call_service(&app, req.to_request()).await;
        let status = res.status();
        let body = String::from_utf8(read_body(res).await.to_vec()).unwrap();
        (status, body)
    }

    #[actix_web::test]
    async fn sync_delegate_authenticates() {
        assert_eq!(
            get(&[("X-Session", "admin-session")]).await,
            (StatusCode::OK, "alice:whoami".into())
        );
    }

    #[actix_web::test]
    async fn falls_through_to_async_delegate() {
        assert_eq!(
            get(&[("X-Token", "admin-token")]).await,
            (StatusCode::OK, "dave:whoami".into())
        );
        // A rejected session does not stop the next delegate.
        assert_eq!(
            get(&[("X-Session", "forged"), ("X-Token", "admin-token")]).await,
            (StatusCode::OK, "dave:whoami".into())
        );
    }

    #[actix_web::test]
    async fn first_delegate_wins_when_both_match() {
        assert_eq!(
            get(&[("X-Session", "admin-session"), ("X-Token", "user-token")]).await,
            (StatusCode::OK, "alice:whoami".into())
        );
    }

    #[actix_web::test]
    async fn no_delegate_matches_is_anonymous() {
        for headers in [
            &[][..],
            &[("X-Session", "forged")][..],
            &[("X-Token", "forged")][..],
            &[("X-Session", "forged"), ("X-Token", "forged")][..],
        ] {
            let (status, _) = get(headers).await;
            assert_eq!(status, StatusCode::FOUND, "headers {headers:?}");
        }
    }

    #[actix_web::test]
    async fn async_delegate_user_without_role_is_forbidden() {
        let (status, _) = get(&[("X-Token", "user-token")]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[actix_web::test]
    async fn firewall_rejects_before_authenticating() {
        let app = app!();
        let req = TestRequest::get()
            .uri("/admin/%2e%2e/whoami")
            .insert_header(("X-Session", "admin-session"))
            .to_request();
        let res = call_service(&app, req).await;

        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}

#[cfg(test)]
mod unavailable_authentication_tests {
    use super::*;
    use crate::http::security::{DelegatingAuthenticator, User};
    use actix_web::http::header::WWW_AUTHENTICATE;
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service, read_body, TestRequest};
    use actix_web::{web, App, HttpRequest};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Like a password authenticator under load: it cannot check the
    /// credentials it is given, here the `X-Password` header.
    struct Overloaded;

    impl AsyncAuthenticator for Overloaded {
        fn authenticate_request(
            &self,
            req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            if !req.headers().contains_key("X-Password") {
                return Box::pin(std::future::ready(None));
            }
            let unavailable = AuthenticationUnavailable::of(req);
            Box::pin(async move {
                tokio::task::yield_now().await;
                unavailable.report();
                None
            })
        }
    }

    /// Accepts one token.
    struct Token;

    impl AsyncAuthenticator for Token {
        fn authenticate_request(
            &self,
            req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            let accepted = req
                .headers()
                .get("X-Token")
                .is_some_and(|token| token == "valid");
            Box::pin(async move {
                tokio::task::yield_now().await;
                accepted.then(|| User::new("carol".into(), String::new()))
            })
        }
    }

    /// Authenticates nobody and reports nothing.
    struct Nobody;

    impl AsyncAuthenticator for Nobody {
        fn authenticate_request(
            &self,
            _: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            Box::pin(std::future::ready(None))
        }
    }

    /// Lets every request through, anonymous ones included.
    struct Open;

    impl<B: 'static> Authorizer<B> for Open {
        fn process(
            &self,
            req: ServiceRequest,
            _user: Option<&User>,
            next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
                + 'static,
        ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
            Box::pin(async move { Ok(next(req).await?.map_into_left_body()) })
        }
    }

    fn chain() -> DelegatingAuthenticator {
        DelegatingAuthenticator::new()
            .add_authenticator(Overloaded)
            .add_authenticator(Token)
    }

    async fn whoami(req: HttpRequest, calls: web::Data<AtomicUsize>) -> HttpResponse {
        calls.fetch_add(1, Ordering::SeqCst);
        let user = req.extensions().get::<User>().cloned();
        HttpResponse::Ok().body(match user {
            Some(user) => user.get_username().to_string(),
            None => "anonymous".to_string(),
        })
    }

    #[actix_web::test]
    async fn credentials_that_were_not_checked_reach_no_handler() {
        let calls = web::Data::new(AtomicUsize::new(0));
        let app = init_service(
            App::new()
                .app_data(calls.clone())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(|| Overloaded)
                        .config_authorizer(|| Open),
                )
                .route("/whoami", web::get().to(whoami)),
        )
        .await;

        let req = TestRequest::get()
            .uri("/whoami")
            .insert_header(("X-Password", "secret"))
            .to_request();
        let res = call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers().get(RETRY_AFTER).unwrap(), "1");
        assert!(!res.headers().contains_key(WWW_AUTHENTICATE));
        assert!(read_body(res).await.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0, "served as anonymous");

        // The same route, for a request that brought no credentials.
        let res = call_service(&app, TestRequest::get().uri("/whoami").to_request()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_body(res).await, "anonymous");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[actix_web::test]
    async fn user_found_by_another_authenticator_is_served() {
        let calls = web::Data::new(AtomicUsize::new(0));
        let app = init_service(
            App::new()
                .app_data(calls.clone())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(chain)
                        .config_authorizer(|| Open),
                )
                .route("/whoami", web::get().to(whoami)),
        )
        .await;
        let request = |token: &'static str| {
            TestRequest::get()
                .uri("/whoami")
                .insert_header(("X-Password", "secret"))
                .insert_header(("X-Token", token))
                .to_request()
        };

        let res = call_service(&app, request("valid")).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_body(res).await, "carol");

        let res = call_service(&app, request("forged")).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Each `SecurityTransform` answers for its own authenticator: what the
    /// outer one was told does not turn the anonymous outcome of the inner
    /// one into a 503.
    #[actix_web::test]
    async fn report_made_to_an_outer_transform_is_not_inherited() {
        let calls = web::Data::new(AtomicUsize::new(0));
        let app = init_service(
            App::new()
                .app_data(calls.clone())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(chain)
                        .config_authorizer(|| Open),
                )
                .service(
                    web::scope("/inner")
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator(|| Nobody)
                                .config_authorizer(|| Open),
                        )
                        .route("/whoami", web::get().to(whoami)),
                ),
        )
        .await;

        let req = TestRequest::get()
            .uri("/inner/whoami")
            .insert_header(("X-Password", "secret"))
            .insert_header(("X-Token", "valid"))
            .to_request();
        let res = call_service(&app, req).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(read_body(res).await, "carol");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn handles_of_one_request_share_their_state() {
        let req = TestRequest::default().to_srv_request();
        assert!(!AuthenticationUnavailable::reported_for(&req));

        let first = AuthenticationUnavailable::of(&req);
        let second = AuthenticationUnavailable::of(&req);
        assert!(!first.is_reported());
        second.report();
        assert!(first.is_reported());
        assert!(AuthenticationUnavailable::reported_for(&req));

        AuthenticationUnavailable::reset(&req);
        assert!(!AuthenticationUnavailable::reported_for(&req));
        assert!(!AuthenticationUnavailable::of(&req).is_reported());

        let other = TestRequest::default().to_srv_request();
        AuthenticationUnavailable::of(&req).report();
        assert!(!AuthenticationUnavailable::of(&other).is_reported());
    }
}
