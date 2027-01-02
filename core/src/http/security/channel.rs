//! Channel Security Module
//!
//! Provides channel security enforcement including HTTPS redirection
//! and port mapping. Similar to Spring Security's channel security.
//!
//! # Features
//!
//! - **HTTPS Enforcement**: Redirect HTTP requests to HTTPS
//! - **Port Mapping**: Configure custom HTTP/HTTPS port mappings
//! - **Path-based Rules**: Apply different security to different paths
//! - **Flexible Configuration**: Customize redirect behavior
//!
//! # Example
//!
//! ```rust,ignore
//! use actix_security::http::security::channel::{ChannelSecurity, ChannelSecurityConfig};
//! use actix_web::{App, HttpServer};
//!
//! let channel_security = ChannelSecurity::new(
//!     ChannelSecurityConfig::new()
//!         .require_https(&["/login", "/api/**"])
//!         .allow_http(&["/health", "/public/**"])
//! );
//!
//! HttpServer::new(move || {
//!     App::new()
//!         .wrap(channel_security.clone())
//!         // ... routes
//! })
//! .bind("0.0.0.0:80")?
//! .bind_rustls("0.0.0.0:443", config)?
//! .run()
//! .await
//! ```
//!
//! # Spring Equivalent
//!
//! ```java
//! http.requiresChannel()
//!     .requestMatchers("/login", "/api/**").requiresSecure()
//!     .requestMatchers("/health", "/public/**").requires("ANY_CHANNEL");
//! ```

use std::future::{ready, Ready};
use std::sync::Arc;

use actix_service::{Service, Transform};
use actix_web::{
    body::EitherBody,
    dev::{ServiceRequest, ServiceResponse},
    http::{header, StatusCode},
    Error, HttpResponse, ResponseError,
};
use futures_util::future::LocalBoxFuture;

use super::ant_matcher::AntMatcher;
use super::authorizer::decode_plus;
use super::firewall::check_path;
use super::ip_address::IpAddressMatcher;
use super::report::{Event, Report};

/// Channel security requirement
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChannelRequirement {
    /// Require HTTPS
    Secure,
    /// Require HTTP (insecure)
    Insecure,
    /// Allow any channel
    #[default]
    Any,
}

/// Port mapping for HTTP/HTTPS redirects
#[derive(Debug, Clone)]
pub struct PortMapper {
    http_port: u16,
    https_port: u16,
}

impl Default for PortMapper {
    fn default() -> Self {
        Self {
            http_port: 80,
            https_port: 443,
        }
    }
}

impl PortMapper {
    /// Create a new port mapper with custom ports
    pub fn new(http_port: u16, https_port: u16) -> Self {
        Self {
            http_port,
            https_port,
        }
    }

    /// Get the HTTPS port for redirect
    pub fn get_https_port(&self) -> u16 {
        self.https_port
    }

    /// Get the HTTP port for redirect
    pub fn get_http_port(&self) -> u16 {
        self.http_port
    }
}

/// Rule for channel security
#[derive(Debug, Clone)]
struct ChannelRule {
    matcher: AntMatcher,
    requirement: ChannelRequirement,
}

/// Configuration for channel security
#[derive(Debug, Clone)]
pub struct ChannelSecurityConfig {
    rules: Vec<ChannelRule>,
    port_mapper: PortMapper,
    default_requirement: ChannelRequirement,
    redirect_status: StatusCode,
    preserve_host: bool,
    trust_proxy_headers: bool,
    /// `None` until `trusted_proxies` is called; an empty list trusts nobody.
    trusted_proxies: Option<Arc<[IpAddressMatcher]>>,
    canonical_host: Option<String>,
}

impl Default for ChannelSecurityConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl ChannelSecurityConfig {
    /// Create a new configuration
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            port_mapper: PortMapper::default(),
            default_requirement: ChannelRequirement::Any,
            redirect_status: StatusCode::MOVED_PERMANENTLY,
            preserve_host: true,
            trust_proxy_headers: false,
            trusted_proxies: None,
            canonical_host: None,
        }
    }

    /// Require HTTPS for all paths (strict mode)
    pub fn require_https_everywhere() -> Self {
        Self::new().default_requirement(ChannelRequirement::Secure)
    }

    /// Add paths that require HTTPS
    ///
    /// A pattern that names a `+`, written `+` or `%2B`, covers a request that
    /// sends either, even when an earlier rule exempts the `%2B` spelling.
    pub fn require_https(mut self, patterns: &[&str]) -> Self {
        for pattern in patterns {
            // Not done for the exemptions: it would widen them.
            let decoded = decode_plus(pattern);
            self.rules.push(ChannelRule {
                matcher: AntMatcher::new(decoded.as_deref().unwrap_or(pattern)),
                requirement: ChannelRequirement::Secure,
            });
        }
        self
    }

    /// Add paths that are served over HTTP as well as HTTPS.
    ///
    /// The request is served on whichever channel it arrived on, so this is
    /// the way to exempt a path (a health check, an ACME challenge) from a
    /// stricter default. An HTTPS request is never redirected to HTTP; use
    /// [`require_http`](Self::require_http) for that.
    pub fn allow_http(self, patterns: &[&str]) -> Self {
        // Not `Insecure`: that requirement redirects HTTPS requests to
        // plain HTTP, which would downgrade a client that asked for TLS.
        self.allow_any(patterns)
    }

    /// Add paths that must be served over plain HTTP: an HTTPS request to
    /// them is redirected to `http://` (Spring's `requiresInsecure()`).
    ///
    /// # Security
    ///
    /// The redirect makes the client repeat the request without TLS,
    /// cookies not marked `Secure` included. Prefer
    /// [`allow_http`](Self::allow_http) unless the downgrade is intended.
    pub fn require_http(mut self, patterns: &[&str]) -> Self {
        for pattern in patterns {
            self.rules.push(ChannelRule {
                matcher: AntMatcher::new(pattern),
                requirement: ChannelRequirement::Insecure,
            });
        }
        self
    }

    /// Add paths that allow any channel
    pub fn allow_any(mut self, patterns: &[&str]) -> Self {
        for pattern in patterns {
            self.rules.push(ChannelRule {
                matcher: AntMatcher::new(pattern),
                requirement: ChannelRequirement::Any,
            });
        }
        self
    }

    /// Set the default requirement for paths not matching any rule
    pub fn default_requirement(mut self, requirement: ChannelRequirement) -> Self {
        self.default_requirement = requirement;
        self
    }

    /// Set custom port mapping
    pub fn port_mapper(mut self, http_port: u16, https_port: u16) -> Self {
        self.port_mapper = PortMapper::new(http_port, https_port);
        self
    }

    /// Set the HTTP redirect status code (default: 301 Moved Permanently)
    ///
    /// Common values:
    /// - 301: Moved Permanently (cached by browsers)
    /// - 302: Found (temporary redirect)
    /// - 307: Temporary Redirect (preserves method)
    /// - 308: Permanent Redirect (preserves method, cached)
    pub fn redirect_status(mut self, status: StatusCode) -> Self {
        self.redirect_status = status;
        self
    }

    /// Use temporary redirect (302 Found)
    pub fn temporary_redirect(self) -> Self {
        self.redirect_status(StatusCode::FOUND)
    }

    /// Use permanent redirect that preserves HTTP method (308)
    pub fn permanent_redirect_preserve_method(self) -> Self {
        self.redirect_status(StatusCode::PERMANENT_REDIRECT)
    }

    /// Set whether to preserve the Host header in redirects
    pub fn preserve_host(mut self, preserve: bool) -> Self {
        self.preserve_host = preserve;
        self
    }

    /// Trust `Forwarded`, `X-Forwarded-Proto` and `X-Forwarded-Host` to
    /// determine the request scheme and the redirect host.
    ///
    /// # Security
    /// Off by default: a client can send these headers itself, which would
    /// let it skip the HTTPS requirement or redirect users to another host.
    /// Enable only behind a reverse proxy that overwrites them, on every
    /// request, and together with [`canonical_host`](Self::canonical_host):
    /// a proxy that sets `X-Forwarded-Proto` often passes on the
    /// `X-Forwarded-Host` of the client.
    ///
    /// Prefer [`trusted_proxies`](Self::trusted_proxies), which also checks
    /// who sent the headers. Once it is set, this option has no effect.
    pub fn trust_proxy_headers(mut self, trust: bool) -> Self {
        self.trust_proxy_headers = trust;
        self
    }

    /// Addresses of the reverse proxies whose `X-Forwarded-Proto` and
    /// `X-Forwarded-Host` are believed.
    ///
    /// The headers count only when the TCP peer is one of these proxies. For
    /// any other peer, the scheme is the one of the connection and the
    /// redirect host is the `Host` header.
    ///
    /// When `X-Forwarded-Proto` has several values, the request is secure
    /// only if all of them are `https`. The last value of
    /// `X-Forwarded-Host`, the one of the closest proxy, is the redirect
    /// host. `Forwarded` is not read: a proxy that does not know this header
    /// passes on the one of the client.
    ///
    /// The proxies must still set `X-Forwarded-Proto` themselves. Set
    /// [`canonical_host`](Self::canonical_host) unless they set
    /// `X-Forwarded-Host` too.
    ///
    /// # Example
    /// ```
    /// use actix_security_core::http::security::{ChannelSecurityConfig, IpAddressMatcher};
    ///
    /// let config = ChannelSecurityConfig::require_https_everywhere()
    ///     .trusted_proxies([IpAddressMatcher::new("10.0.0.5").expect("valid address")])
    ///     .canonical_host("app.example.com");
    /// ```
    pub fn trusted_proxies(mut self, proxies: impl IntoIterator<Item = IpAddressMatcher>) -> Self {
        self.trusted_proxies = Some(proxies.into_iter().collect());
        self
    }

    /// Always redirect to this host (optionally with port) instead of the
    /// one taken from the request.
    pub fn canonical_host(mut self, host: impl Into<String>) -> Self {
        self.canonical_host = Some(host.into());
        self
    }

    /// Get the requirement for a given path
    fn get_requirement(&self, path: &str) -> ChannelRequirement {
        // The router leaves `%2B` in the path it matches, and `web::Path`
        // decodes it: the handler is given the `+` a rule may name. HTTPS is
        // required as soon as a rule for one of the two spellings requires it.
        // The default only counts for the path as sent, which may have a rule
        // of its own.
        let decoded = decode_plus(path).and_then(|path| self.rule_for(&path));
        if decoded == Some(ChannelRequirement::Secure) {
            return ChannelRequirement::Secure;
        }
        self.rule_for(path).unwrap_or(self.default_requirement)
    }

    /// The requirement of the first rule whose pattern matches `path`.
    fn rule_for(&self, path: &str) -> Option<ChannelRequirement> {
        self.rules
            .iter()
            .find(|rule| rule.matcher.matches(path))
            .map(|rule| rule.requirement)
    }

    /// Whether the client reached the application over HTTPS.
    fn is_secure(&self, req: &ServiceRequest) -> bool {
        if let Some(proxies) = &self.trusted_proxies {
            return from_trusted_proxy(req, proxies)
                .then(|| forwarded_proto_is_https(req))
                .flatten()
                .unwrap_or_else(|| req.app_config().secure());
        }
        // `ConnectionInfo::scheme` falls back to the scheme of the request
        // target, which is the client's word (`GET https://host/ HTTP/1.1`
        // on a plain connection): only ask it when a header decides.
        if self.trust_proxy_headers && has_forwarded_scheme(req) {
            return req.connection_info().scheme() == "https";
        }
        req.app_config().secure()
    }
}

fn from_trusted_proxy(req: &ServiceRequest, proxies: &[IpAddressMatcher]) -> bool {
    req.peer_addr()
        .is_some_and(|peer| proxies.iter().any(|proxy| proxy.matches(peer.ip())))
}

/// Whether every `X-Forwarded-Proto` value is `https`; `None` without the
/// header. A proxy that appends leaves the value of the client in front of
/// its own, so a single plain hop is enough to count as plain HTTP.
fn forwarded_proto_is_https(req: &ServiceRequest) -> Option<bool> {
    let mut values = req.headers().get_all("x-forwarded-proto").peekable();
    values.peek()?;
    Some(values.all(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .all(|proto| proto.trim().eq_ignore_ascii_case("https"))
        })
    }))
}

/// The host written by the closest proxy: the last `X-Forwarded-Host` value.
fn forwarded_host(req: &ServiceRequest) -> Option<&str> {
    let value = req.headers().get_all("x-forwarded-host").last()?;
    let host = value.to_str().ok()?.rsplit(',').next()?.trim();
    (!host.is_empty()).then_some(host)
}

/// Whether `ConnectionInfo` takes the scheme of `req` from a proxy header.
fn has_forwarded_scheme(req: &ServiceRequest) -> bool {
    let headers = req.headers();
    headers
        .get("x-forwarded-proto")
        .is_some_and(|value| value.to_str().is_ok())
        || headers
            .get_all(header::FORWARDED)
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split([';', ',']))
            .filter_map(|pair| pair.split_once('='))
            .any(|(name, _)| name.trim().eq_ignore_ascii_case("proto"))
}

/// Channel security middleware
#[derive(Clone)]
pub struct ChannelSecurity {
    config: Arc<ChannelSecurityConfig>,
}

impl ChannelSecurity {
    /// Create a new channel security middleware
    pub fn new(config: ChannelSecurityConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    /// Create with HTTPS required everywhere
    pub fn https_everywhere() -> Self {
        Self::new(ChannelSecurityConfig::require_https_everywhere())
    }

    /// Get the configuration
    pub fn config(&self) -> &ChannelSecurityConfig {
        &self.config
    }
}

impl<S, B> Transform<S, ServiceRequest> for ChannelSecurity
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = ChannelSecurityService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(ChannelSecurityService {
            service,
            config: Arc::clone(&self.config),
        }))
    }
}

/// Channel security service
pub struct ChannelSecurityService<S> {
    service: S,
    config: Arc<ChannelSecurityConfig>,
}

impl<S, B> Service<ServiceRequest> for ChannelSecurityService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if let Err(err) = check_path(req.path()) {
            Report::new(Event::FirewallRejected)
                .reason(err.reason())
                .request(req.request())
                .emit();
            let response = err.error_response().map_into_right_body();
            let (http_req, _) = req.into_parts();
            return Box::pin(async move { Ok(ServiceResponse::new(http_req, response)) });
        }

        let path = req.match_info().get_ref().path().to_string();
        let requirement = self.config.get_requirement(&path);

        let is_secure = self.config.is_secure(&req);

        // Check if redirect is needed
        let redirect_url = match requirement {
            ChannelRequirement::Secure if !is_secure => Some(self.build_redirect_url(&req, true)),
            ChannelRequirement::Insecure if is_secure => Some(self.build_redirect_url(&req, false)),
            _ => None,
        };

        if let Some(url) = redirect_url {
            let response = HttpResponse::build(self.config.redirect_status)
                .insert_header((header::LOCATION, url))
                .finish()
                .map_into_right_body();

            let (http_req, _) = req.into_parts();
            return Box::pin(async move { Ok(ServiceResponse::new(http_req, response)) });
        }

        // No redirect needed, proceed with request
        let fut = self.service.call(req);
        Box::pin(async move {
            let res = fut.await?;
            Ok(res.map_into_left_body())
        })
    }
}

impl<S> ChannelSecurityService<S> {
    /// Build the redirect URL
    fn build_redirect_url(&self, req: &ServiceRequest, to_https: bool) -> String {
        let scheme = if to_https { "https" } else { "http" };

        let request_host = || {
            req.headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_string)
                .unwrap_or_else(|| req.app_config().host().to_string())
        };
        let host = match (&self.config.canonical_host, &self.config.trusted_proxies) {
            (Some(host), _) => host.clone(),
            (None, Some(proxies)) if from_trusted_proxy(req, proxies) => {
                forwarded_host(req).map_or_else(request_host, str::to_string)
            }
            (None, None) if self.config.trust_proxy_headers => {
                req.connection_info().host().to_string()
            }
            _ => request_host(),
        };
        let host = if self.config.preserve_host {
            host
        } else {
            strip_port(&host).to_string()
        };

        // Get appropriate port
        let port = if to_https {
            self.config.port_mapper.get_https_port()
        } else {
            self.config.port_mapper.get_http_port()
        };

        // Build URL
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");

        let host_without_port = strip_port(&host);

        // Only include port if non-standard
        let port_str = if (to_https && port == 443) || (!to_https && port == 80) {
            String::new()
        } else {
            format!(":{}", port)
        };

        format!(
            "{}://{}{}{}",
            scheme, host_without_port, port_str, path_and_query
        )
    }
}

/// Removes the port from a host, keeping IPv6 literals such as `[::1]` intact.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host.find(']').map_or(host, |end| &host[..=end]);
    }
    host.split(':').next().unwrap_or(host)
}

/// Helper trait for building channel security rules
pub trait ChannelSecurityExt {
    /// Require HTTPS for this path pattern
    fn requires_secure(self) -> Self;

    /// Require plain HTTP for this path pattern: an HTTPS request is
    /// redirected to `http://`
    fn requires_insecure(self) -> Self;
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_channel_requirement() {
        assert_eq!(ChannelRequirement::default(), ChannelRequirement::Any);
    }

    #[test]
    fn test_port_mapper_default() {
        let mapper = PortMapper::default();
        assert_eq!(mapper.get_http_port(), 80);
        assert_eq!(mapper.get_https_port(), 443);
    }

    #[test]
    fn test_port_mapper_custom() {
        let mapper = PortMapper::new(8080, 8443);
        assert_eq!(mapper.get_http_port(), 8080);
        assert_eq!(mapper.get_https_port(), 8443);
    }

    #[test]
    fn test_config_default() {
        let config = ChannelSecurityConfig::new();
        assert_eq!(config.default_requirement, ChannelRequirement::Any);
        assert_eq!(config.redirect_status, StatusCode::MOVED_PERMANENTLY);
    }

    #[test]
    fn test_config_require_https() {
        let config = ChannelSecurityConfig::new().require_https(&["/login", "/api/**"]);

        assert_eq!(config.get_requirement("/login"), ChannelRequirement::Secure);
        assert_eq!(
            config.get_requirement("/api/users"),
            ChannelRequirement::Secure
        );
        assert_eq!(config.get_requirement("/public"), ChannelRequirement::Any);
    }

    #[test]
    fn test_config_allow_http() {
        let config = ChannelSecurityConfig::new()
            .default_requirement(ChannelRequirement::Secure)
            .allow_http(&["/health", "/public/**"]);

        assert_eq!(config.get_requirement("/health"), ChannelRequirement::Any);
        assert_eq!(
            config.get_requirement("/public/images/logo.png"),
            ChannelRequirement::Any
        );
        assert_eq!(
            config.get_requirement("/api/users"),
            ChannelRequirement::Secure
        );
    }

    #[test]
    fn test_config_require_http() {
        let config = ChannelSecurityConfig::new().require_http(&["/legacy/**"]);

        assert_eq!(
            config.get_requirement("/legacy/feed"),
            ChannelRequirement::Insecure
        );
        assert_eq!(config.get_requirement("/other"), ChannelRequirement::Any);
    }

    #[test]
    fn test_config_https_everywhere() {
        let config = ChannelSecurityConfig::require_https_everywhere();
        assert_eq!(config.default_requirement, ChannelRequirement::Secure);
    }

    #[test]
    fn test_config_redirect_status() {
        let config = ChannelSecurityConfig::new().temporary_redirect();
        assert_eq!(config.redirect_status, StatusCode::FOUND);

        let config = ChannelSecurityConfig::new().permanent_redirect_preserve_method();
        assert_eq!(config.redirect_status, StatusCode::PERMANENT_REDIRECT);
    }

    #[test]
    fn test_config_port_mapper() {
        let config = ChannelSecurityConfig::new().port_mapper(8080, 8443);

        assert_eq!(config.port_mapper.get_http_port(), 8080);
        assert_eq!(config.port_mapper.get_https_port(), 8443);
    }

    #[test]
    fn test_channel_security_creation() {
        let cs = ChannelSecurity::https_everywhere();
        assert_eq!(cs.config().default_requirement, ChannelRequirement::Secure);
    }

    #[test]
    fn test_mixed_rules() {
        let config = ChannelSecurityConfig::new()
            .require_https(&["/admin/**", "/login"])
            .allow_any(&["/public/**"])
            .allow_http(&["/health"]);

        assert_eq!(
            config.get_requirement("/admin/dashboard"),
            ChannelRequirement::Secure
        );
        assert_eq!(config.get_requirement("/login"), ChannelRequirement::Secure);
        assert_eq!(
            config.get_requirement("/public/css/style.css"),
            ChannelRequirement::Any
        );
        assert_eq!(config.get_requirement("/health"), ChannelRequirement::Any);
    }

    mod middleware {
        use super::super::*;
        use actix_web::{test, web, App, HttpResponse};

        async fn call(
            config: ChannelSecurityConfig,
            req: test::TestRequest,
        ) -> (u16, Option<String>) {
            let app = test::init_service(
                App::new()
                    .wrap(ChannelSecurity::new(config))
                    .route("/admin", web::get().to(HttpResponse::Ok))
                    .route("/public", web::get().to(HttpResponse::Ok)),
            )
            .await;
            let resp = test::call_service(&app, req.to_request()).await;
            let location = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            (resp.status().as_u16(), location)
        }

        fn require_https() -> ChannelSecurityConfig {
            ChannelSecurityConfig::new().require_https(&["/admin"])
        }

        fn https_everywhere_except_public() -> ChannelSecurityConfig {
            ChannelSecurityConfig::new()
                .default_requirement(ChannelRequirement::Secure)
                .allow_http(&["/public"])
                .trust_proxy_headers(true)
        }

        #[actix_web::test]
        async fn allow_http_never_downgrades_an_https_request() {
            let req = test::TestRequest::get()
                .uri("/public")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Proto", "https"));
            let (status, location) = call(https_everywhere_except_public(), req).await;
            assert_eq!(status, 200);
            assert_eq!(location, None);
        }

        #[actix_web::test]
        async fn allow_http_serves_plain_http_and_keeps_the_default_elsewhere() {
            let req = test::TestRequest::get()
                .uri("/public")
                .insert_header((header::HOST, "example.com"));
            let (status, _) = call(https_everywhere_except_public(), req).await;
            assert_eq!(status, 200);

            let req = test::TestRequest::get()
                .uri("/admin")
                .insert_header((header::HOST, "example.com"));
            let (status, location) = call(https_everywhere_except_public(), req).await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("https://example.com/admin"));
        }

        #[actix_web::test]
        async fn require_http_redirects_https_to_http() {
            let config = ChannelSecurityConfig::new()
                .require_http(&["/legacy"])
                .trust_proxy_headers(true);
            let req = test::TestRequest::get()
                .uri("/legacy")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Proto", "https"));
            let (status, location) = call(config, req).await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("http://example.com/legacy"));
        }

        #[actix_web::test]
        async fn plain_http_is_redirected() {
            let req = test::TestRequest::get()
                .uri("/admin?x=1")
                .insert_header((header::HOST, "example.com"));
            let (status, location) = call(require_https(), req).await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("https://example.com/admin?x=1"));
        }

        #[actix_web::test]
        async fn forwarded_proto_is_ignored_by_default() {
            let req = test::TestRequest::get()
                .uri("/admin")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Proto", "https"));
            let (status, _) = call(require_https(), req).await;
            assert_eq!(status, 301);
        }

        #[actix_web::test]
        async fn forwarded_proto_is_honoured_when_proxy_is_trusted() {
            let req = test::TestRequest::get()
                .uri("/admin")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Proto", "https"));
            let (status, _) = call(require_https().trust_proxy_headers(true), req).await;
            assert_eq!(status, 200);
        }

        #[actix_web::test]
        async fn scheme_of_the_request_target_is_ignored() {
            for config in [require_https(), require_https().trust_proxy_headers(true)] {
                let req = test::TestRequest::get()
                    .uri("https://example.com/admin")
                    .insert_header((header::HOST, "example.com"))
                    // Names no scheme, so it does not decide either
                    .insert_header((header::FORWARDED, "for=192.0.2.1"));
                let (status, location) = call(config, req).await;
                assert_eq!(status, 301);
                assert_eq!(location.as_deref(), Some("https://example.com/admin"));
            }
        }

        #[actix_web::test]
        async fn forwarded_scheme_decides_whatever_the_request_target_says() {
            let status = |name: &'static str, value: &'static str| async move {
                let req = test::TestRequest::get()
                    .uri("https://example.com/admin")
                    .insert_header((header::HOST, "example.com"))
                    .insert_header((name, value));
                call(require_https().trust_proxy_headers(true), req).await.0
            };
            assert_eq!(status("X-Forwarded-Proto", "https").await, 200);
            assert_eq!(status("X-Forwarded-Proto", "http").await, 301);
            assert_eq!(status("Forwarded", "for=192.0.2.1; Proto=https").await, 200);
            assert_eq!(status("Forwarded", "for=192.0.2.1;proto=http").await, 301);
        }

        #[actix_web::test]
        async fn tls_connection_is_secure_without_any_header() {
            let app = test::init_service(actix_service::map_config(
                App::new()
                    .wrap(ChannelSecurity::new(require_https()))
                    .route("/admin", web::get().to(HttpResponse::Ok)),
                |_| {
                    actix_web::dev::AppConfig::new("127.0.0.1:443".parse().unwrap())
                        .with_secure(true)
                        .with_host("example.com")
                },
            ))
            .await;
            let req = test::TestRequest::get().uri("/admin").to_request();
            assert_eq!(test::call_service(&app, req).await.status(), 200);
        }

        #[actix_web::test]
        async fn forwarded_host_is_ignored_by_default() {
            let req = test::TestRequest::get()
                .uri("/admin")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Host", "evil.com"));
            let (_, location) = call(require_https(), req).await;
            assert_eq!(location.as_deref(), Some("https://example.com/admin"));
        }

        #[actix_web::test]
        async fn canonical_host_overrides_request_host() {
            let req = test::TestRequest::get()
                .uri("/admin")
                .insert_header((header::HOST, "evil.com"));
            let (_, location) = call(require_https().canonical_host("app.example.com"), req).await;
            assert_eq!(location.as_deref(), Some("https://app.example.com/admin"));
        }

        /// Status and redirect of `GET /admin` sent by `peer`, with
        /// `10.0.0.5` as the only trusted proxy.
        async fn call_from(peer: &str, headers: &[(&str, &str)]) -> (u16, Option<String>) {
            let mut req = test::TestRequest::get()
                .uri("/admin")
                .peer_addr(format!("{peer}:4711").parse().unwrap())
                .insert_header((header::HOST, "example.com"));
            for header in headers {
                req = req.append_header(*header);
            }
            let proxy = IpAddressMatcher::new("10.0.0.5").unwrap();
            // The older option must not reopen what the list closes.
            let config = require_https()
                .trust_proxy_headers(true)
                .trusted_proxies([proxy]);
            call(config, req).await
        }

        #[actix_web::test]
        async fn forwarded_headers_of_a_trusted_proxy_count() {
            for peer in ["10.0.0.5", "[::ffff:10.0.0.5]"] {
                let (status, _) = call_from(peer, &[("X-Forwarded-Proto", "https")]).await;
                assert_eq!(status, 200, "{peer}");
            }

            let (status, location) = call_from(
                "10.0.0.5",
                &[
                    ("X-Forwarded-Proto", "http"),
                    ("X-Forwarded-Host", "app.example.com"),
                ],
            )
            .await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("https://app.example.com/admin"));

            let (status, location) = call_from("10.0.0.5", &[]).await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("https://example.com/admin"));
        }

        #[actix_web::test]
        async fn forwarded_headers_of_another_peer_are_ignored() {
            let (status, location) = call_from(
                "203.0.113.7",
                &[
                    ("X-Forwarded-Proto", "https"),
                    ("X-Forwarded-Host", "evil.com"),
                    ("Forwarded", "proto=https;host=evil.com"),
                ],
            )
            .await;
            assert_eq!(status, 301);
            assert_eq!(location.as_deref(), Some("https://example.com/admin"));
        }

        #[actix_web::test]
        async fn values_a_client_put_before_those_of_the_proxy_do_not_count() {
            for headers in [
                &[("X-Forwarded-Proto", "https, http")][..],
                &[("X-Forwarded-Proto", "http, https")],
                &[
                    ("X-Forwarded-Proto", "https"),
                    ("X-Forwarded-Proto", "http"),
                ],
                &[("X-Forwarded-Proto", "")],
                &[("Forwarded", "proto=https")],
            ] {
                let (status, _) = call_from("10.0.0.5", headers).await;
                assert_eq!(status, 301, "{headers:?}");
            }

            for headers in [
                &[("X-Forwarded-Host", "evil.com, app.example.com")][..],
                &[
                    ("X-Forwarded-Host", "evil.com"),
                    ("X-Forwarded-Host", "app.example.com"),
                    ("Forwarded", "host=evil.com"),
                ],
            ] {
                let (_, location) = call_from("10.0.0.5", headers).await;
                assert_eq!(
                    location.as_deref(),
                    Some("https://app.example.com/admin"),
                    "{headers:?}"
                );
            }
        }

        #[actix_web::test]
        async fn non_canonical_path_is_rejected() {
            let req = test::TestRequest::get()
                .uri("/%61dmin/../admin")
                .insert_header((header::HOST, "example.com"));
            let (status, _) = call(require_https(), req).await;
            assert_eq!(status, 400);
        }

        #[actix_web::test]
        async fn encoded_path_matches_the_rule() {
            let req = test::TestRequest::get()
                .uri("/%61dmin")
                .insert_header((header::HOST, "example.com"));
            let (status, _) = call(require_https(), req).await;
            assert_eq!(status, 301);
        }

        #[actix_web::test]
        async fn a_plus_in_a_rule_covers_its_encoded_spellings() {
            for pattern in ["/files/a+b", "/files/a%2Bb", "/files/a%2bb"] {
                for path in ["/files/a+b", "/files/a%2Bb", "/files/a%2bb"] {
                    let config = ChannelSecurityConfig::new().require_https(&[pattern]);
                    let req = test::TestRequest::get()
                        .uri(path)
                        .insert_header((header::HOST, "example.com"));
                    let (status, location) = call(config, req).await;
                    assert_eq!(status, 301, "{path} with {pattern}");
                    assert_eq!(location, Some(format!("https://example.com{path}")));
                }
            }

            let config = ChannelSecurityConfig::new().require_https(&["/a+b+c"]);
            assert_eq!(
                config.get_requirement("/a+b%2Bc"),
                ChannelRequirement::Secure
            );
        }

        #[actix_web::test]
        async fn an_https_request_with_an_encoded_plus_is_served() {
            let req = test::TestRequest::get()
                .uri("/a%2Bb")
                .insert_header((header::HOST, "example.com"))
                .insert_header(("X-Forwarded-Proto", "https"));
            // The HTTP rule of the encoded spelling must not downgrade it.
            let config = ChannelSecurityConfig::new()
                .require_http(&["/a%2Bb"])
                .require_https(&["/a+b"])
                .trust_proxy_headers(true);
            let (_, location) = call(config, req).await;
            assert_eq!(location, None);
        }

        #[actix_web::test]
        async fn exempting_a_plus_does_not_exempt_its_encoded_spelling() {
            let config = ChannelSecurityConfig::require_https_everywhere().allow_http(&["/a+b"]);
            assert_eq!(config.get_requirement("/a+b"), ChannelRequirement::Any);
            assert_eq!(config.get_requirement("/a%2Bb"), ChannelRequirement::Secure);

            let config = ChannelSecurityConfig::require_https_everywhere().require_http(&["/a+b"]);
            assert_eq!(config.get_requirement("/a%2Bb"), ChannelRequirement::Secure);

            let config = ChannelSecurityConfig::new()
                .allow_http(&["/a%2Bb"])
                .require_https(&["/a+b"]);
            assert_eq!(config.get_requirement("/a%2Bb"), ChannelRequirement::Secure);
        }

        #[actix_web::test]
        async fn strip_port_keeps_ipv6_literals() {
            assert_eq!(strip_port("example.com:8443"), "example.com");
            assert_eq!(strip_port("[::1]:8443"), "[::1]");
            assert_eq!(strip_port("[::1]"), "[::1]");
        }
    }
}
