//! Security headers middleware for HTTP security.
//!
//! # Spring Security Equivalent
//! `HttpSecurity.headers()` configuration
//!
//! # Overview
//! Adds security-related HTTP headers to responses. [`SecurityHeaders::default`]
//! sends:
//!
//! - `X-Content-Type-Options: nosniff` - Prevents MIME-sniffing
//! - `X-Frame-Options: DENY` - Prevents clickjacking
//! - `X-XSS-Protection: 0` - Disables XSS Auditor (deprecated but safe)
//! - `Referrer-Policy: strict-origin-when-cross-origin` - Controls referrer
//!   information
//!
//! It sends none of these, which depend on the application. Set them one by
//! one, or start from [`SecurityHeaders::strict`], which sends them all:
//!
//! - `Strict-Transport-Security` - Forces HTTPS (HSTS)
//! - `Content-Security-Policy` - Controls resource loading
//! - `Permissions-Policy` - Controls browser features
//! - `Cache-Control` - Controls caching
//!
//! The headers are also added to the response made from an error that an inner
//! middleware returned, such as the `429` of a rate limiter. Put the middleware
//! outermost (the last `wrap`) so that it sees every response.
//!
//! # Usage
//! ```ignore
//! use actix_web::{App, HttpServer};
//! use actix_security_core::http::security::headers::SecurityHeaders;
//!
//! HttpServer::new(|| {
//!     App::new()
//!         .wrap(SecurityHeaders::default())
//!         // ... routes
//! })
//! ```

use std::future::{ready, Future, Ready};
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};

use actix_service::{Service, Transform};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{HeaderMap, HeaderName, HeaderValue};
use actix_web::Error;
use derive_more::{Display, Error as DeriveError};

/// Content-Security-Policy of [`SecurityHeaders::strict`]. `base-uri`,
/// `form-action` and `frame-ancestors` do not fall back to `default-src`: left
/// out, they allow everything.
const STRICT_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; object-src 'none'; \
     base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// Frame options for X-Frame-Options header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameOptions {
    /// Prevents the page from being framed entirely.
    Deny,
    /// Allows framing by the same origin only.
    SameOrigin,
    /// Disables X-Frame-Options header.
    Disabled,
}

impl FrameOptions {
    fn to_header_value(&self) -> Option<&'static str> {
        match self {
            FrameOptions::Deny => Some("DENY"),
            FrameOptions::SameOrigin => Some("SAMEORIGIN"),
            FrameOptions::Disabled => None,
        }
    }
}

/// Referrer policy options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferrerPolicy {
    NoReferrer,
    NoReferrerWhenDowngrade,
    Origin,
    OriginWhenCrossOrigin,
    SameOrigin,
    StrictOrigin,
    StrictOriginWhenCrossOrigin,
    UnsafeUrl,
    Disabled,
}

impl ReferrerPolicy {
    fn to_header_value(&self) -> Option<&'static str> {
        match self {
            ReferrerPolicy::NoReferrer => Some("no-referrer"),
            ReferrerPolicy::NoReferrerWhenDowngrade => Some("no-referrer-when-downgrade"),
            ReferrerPolicy::Origin => Some("origin"),
            ReferrerPolicy::OriginWhenCrossOrigin => Some("origin-when-cross-origin"),
            ReferrerPolicy::SameOrigin => Some("same-origin"),
            ReferrerPolicy::StrictOrigin => Some("strict-origin"),
            ReferrerPolicy::StrictOriginWhenCrossOrigin => Some("strict-origin-when-cross-origin"),
            ReferrerPolicy::UnsafeUrl => Some("unsafe-url"),
            ReferrerPolicy::Disabled => None,
        }
    }
}

/// A configured value that cannot be sent as a header, found by
/// [`SecurityHeaders::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Display, DeriveError)]
#[display("invalid value for the {header} header: {value:?}")]
pub struct InvalidSecurityHeader {
    header: &'static str,
    value: String,
}

impl InvalidSecurityHeader {
    /// Name of the header, in lower case.
    pub fn header(&self) -> &str {
        self.header
    }

    /// The rejected value.
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Security headers configuration.
///
/// # Spring Security Equivalent
/// `HttpSecurity.headers()`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::headers::{SecurityHeaders, FrameOptions};
///
/// let headers = SecurityHeaders::new()
///     .frame_options(FrameOptions::SameOrigin)
///     .content_security_policy("default-src 'self'")
///     .hsts(true, 31536000); // 1 year
/// ```
///
/// # Panics
/// The application panics when it starts if a value cannot be sent as a
/// header, see [`validate`](SecurityHeaders::validate).
#[derive(Debug, Clone)]
pub struct SecurityHeaders {
    /// X-Content-Type-Options header (default: nosniff)
    pub content_type_options: bool,
    /// X-Frame-Options header (default: DENY)
    pub frame_options: FrameOptions,
    /// X-XSS-Protection header (default: 0)
    pub xss_protection: bool,
    /// Content-Security-Policy header (default: None)
    pub content_security_policy: Option<String>,
    /// Strict-Transport-Security header (default: disabled)
    pub hsts_enabled: bool,
    /// HSTS max-age in seconds (default: 31536000 = 1 year)
    pub hsts_max_age: u64,
    /// HSTS include subdomains (default: false)
    pub hsts_include_subdomains: bool,
    /// HSTS preload (default: false)
    pub hsts_preload: bool,
    /// Referrer-Policy header (default: strict-origin-when-cross-origin)
    pub referrer_policy: ReferrerPolicy,
    /// Permissions-Policy header (default: None)
    pub permissions_policy: Option<String>,
    /// Cache-Control header for sensitive content (default: None)
    pub cache_control: Option<String>,
}

impl Default for SecurityHeaders {
    /// Creates security headers with sensible defaults.
    ///
    /// # Default Values
    /// - `X-Content-Type-Options: nosniff`
    /// - `X-Frame-Options: DENY`
    /// - `X-XSS-Protection: 0` (disabled as recommended)
    /// - `Referrer-Policy: strict-origin-when-cross-origin`
    ///
    /// Nothing else is sent: neither `Strict-Transport-Security`, which
    /// commits the host to HTTPS, nor `Content-Security-Policy`, which
    /// depends on what the pages load, nor `Permissions-Policy` or
    /// `Cache-Control`. See [`hsts`](SecurityHeaders::hsts),
    /// [`content_security_policy`](SecurityHeaders::content_security_policy)
    /// and [`strict`](SecurityHeaders::strict).
    fn default() -> Self {
        SecurityHeaders {
            content_type_options: true,
            frame_options: FrameOptions::Deny,
            xss_protection: false, // XSS Auditor is deprecated
            content_security_policy: None,
            hsts_enabled: false,
            hsts_max_age: 31536000, // 1 year
            hsts_include_subdomains: false,
            hsts_preload: false,
            referrer_policy: ReferrerPolicy::StrictOriginWhenCrossOrigin,
            permissions_policy: None,
            cache_control: None,
        }
    }
}

impl SecurityHeaders {
    /// Creates a new security headers configuration with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a strict security headers configuration.
    ///
    /// # Values
    /// - `X-Content-Type-Options: nosniff`
    /// - `X-Frame-Options: DENY`
    /// - `X-XSS-Protection: 0`
    /// - `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
    /// - `Strict-Transport-Security: max-age=31536000; includeSubDomains`
    /// - `Referrer-Policy: no-referrer`
    /// - `Permissions-Policy: geolocation=(), microphone=(), camera=()`
    /// - `Cache-Control: no-cache, no-store, must-revalidate`
    ///
    /// # Pages the policy breaks
    /// The policy refuses inline scripts and styles, anything loaded from
    /// another origin, the `<base>` element, and a form sent to another
    /// origin, directly or, in some browsers, through a redirect. A page that
    /// needs one of them gets its own policy with
    /// [`content_security_policy`](Self::content_security_policy), which
    /// replaces this one whole.
    ///
    /// [`frame_options`](Self::frame_options) alone does not let the pages be
    /// framed: browsers ignore `X-Frame-Options` when the policy has
    /// `frame-ancestors`.
    pub fn strict() -> Self {
        SecurityHeaders {
            content_type_options: true,
            frame_options: FrameOptions::Deny,
            xss_protection: false,
            content_security_policy: Some(STRICT_CONTENT_SECURITY_POLICY.to_string()),
            hsts_enabled: true,
            hsts_max_age: 31536000,
            hsts_include_subdomains: true,
            hsts_preload: false,
            referrer_policy: ReferrerPolicy::NoReferrer,
            permissions_policy: Some("geolocation=(), microphone=(), camera=()".to_string()),
            cache_control: Some("no-cache, no-store, must-revalidate".to_string()),
        }
    }

    /// Sets the X-Frame-Options header.
    ///
    /// # Spring Security Equivalent
    /// `headers().frameOptions().deny()` or `.sameOrigin()`
    pub fn frame_options(mut self, options: FrameOptions) -> Self {
        self.frame_options = options;
        self
    }

    /// Sets the Content-Security-Policy header.
    ///
    /// # Spring Security Equivalent
    /// `headers().contentSecurityPolicy("policy")`
    ///
    /// # Example
    /// ```ignore
    /// let headers = SecurityHeaders::new()
    ///     .content_security_policy("default-src 'self'; script-src 'self' 'unsafe-inline'");
    /// ```
    pub fn content_security_policy(mut self, policy: impl Into<String>) -> Self {
        self.content_security_policy = Some(policy.into());
        self
    }

    /// Enables HTTP Strict Transport Security (HSTS).
    ///
    /// # Spring Security Equivalent
    /// `headers().httpStrictTransportSecurity()`
    ///
    /// # Arguments
    /// * `enabled` - Whether to enable HSTS
    /// * `max_age` - Max-age value in seconds
    pub fn hsts(mut self, enabled: bool, max_age: u64) -> Self {
        self.hsts_enabled = enabled;
        self.hsts_max_age = max_age;
        self
    }

    /// Sets HSTS to include subdomains.
    pub fn hsts_include_subdomains(mut self, include: bool) -> Self {
        self.hsts_include_subdomains = include;
        self
    }

    /// Sets HSTS preload flag.
    ///
    /// # Warning
    /// Only enable this if you've submitted your domain to the HSTS preload list.
    pub fn hsts_preload(mut self, preload: bool) -> Self {
        self.hsts_preload = preload;
        self
    }

    /// Sets the Referrer-Policy header.
    ///
    /// # Spring Security Equivalent
    /// `headers().referrerPolicy(ReferrerPolicy.STRICT_ORIGIN)`
    pub fn referrer_policy(mut self, policy: ReferrerPolicy) -> Self {
        self.referrer_policy = policy;
        self
    }

    /// Sets the Permissions-Policy header.
    ///
    /// # Example
    /// ```ignore
    /// let headers = SecurityHeaders::new()
    ///     .permissions_policy("geolocation=(), microphone=(), camera=()");
    /// ```
    pub fn permissions_policy(mut self, policy: impl Into<String>) -> Self {
        self.permissions_policy = Some(policy.into());
        self
    }

    /// Sets the Cache-Control header for sensitive content.
    pub fn cache_control(mut self, value: impl Into<String>) -> Self {
        self.cache_control = Some(value.into());
        self
    }

    /// Disables X-Content-Type-Options header.
    pub fn disable_content_type_options(mut self) -> Self {
        self.content_type_options = false;
        self
    }

    /// Checks that every configured value can be sent as a header.
    ///
    /// A header value cannot hold a control character other than a tab: a
    /// line break in a policy makes it invalid. The middleware panics on such
    /// a value when the application starts. Call this to handle the error
    /// instead, for a value that comes from a configuration file for example.
    ///
    /// Only the form of the value is checked, not the policy it states.
    ///
    /// # Example
    /// ```
    /// use actix_security_core::http::security::SecurityHeaders;
    ///
    /// let headers = SecurityHeaders::new().content_security_policy("default-src 'self'");
    /// assert!(headers.validate().is_ok());
    ///
    /// let headers = SecurityHeaders::new().content_security_policy("default-src 'self';\nimg-src *");
    /// assert_eq!(
    ///     headers.validate().unwrap_err().header(),
    ///     "content-security-policy"
    /// );
    /// ```
    pub fn validate(&self) -> Result<(), InvalidSecurityHeader> {
        self.build().map(|_| ())
    }

    /// The headers to send, or the first value that cannot be sent.
    fn build(&self) -> Result<Vec<(HeaderName, HeaderValue)>, InvalidSecurityHeader> {
        let hsts = self.hsts_enabled.then(|| self.build_hsts_value());
        let values = [
            (
                "x-content-type-options",
                self.content_type_options.then_some("nosniff"),
            ),
            ("x-frame-options", self.frame_options.to_header_value()),
            // The XSS auditor is off by default, hence 0
            (
                "x-xss-protection",
                Some(if self.xss_protection {
                    "1; mode=block"
                } else {
                    "0"
                }),
            ),
            (
                "content-security-policy",
                self.content_security_policy.as_deref(),
            ),
            ("strict-transport-security", hsts.as_deref()),
            ("referrer-policy", self.referrer_policy.to_header_value()),
            ("permissions-policy", self.permissions_policy.as_deref()),
            ("cache-control", self.cache_control.as_deref()),
        ];

        let mut headers = Vec::new();
        for (name, value) in values {
            let Some(value) = value else { continue };
            let value = HeaderValue::from_str(value).map_err(|_| InvalidSecurityHeader {
                header: name,
                value: value.to_string(),
            })?;
            headers.push((HeaderName::from_static(name), value));
        }
        Ok(headers)
    }

    fn build_hsts_value(&self) -> String {
        let mut value = format!("max-age={}", self.hsts_max_age);
        if self.hsts_include_subdomains {
            value.push_str("; includeSubDomains");
        }
        if self.hsts_preload {
            value.push_str("; preload");
        }
        value
    }
}

impl<S, B> Transform<S, ServiceRequest> for SecurityHeaders
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = SecurityHeadersMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        // Started without the header, the application would look protected.
        let headers = self
            .build()
            .unwrap_or_else(|error| panic!("SecurityHeaders cannot be sent: {error}"));
        ready(Ok(SecurityHeadersMiddleware {
            service: Rc::new(service),
            headers: headers.into(),
        }))
    }
}

/// Security headers middleware service.
pub struct SecurityHeadersMiddleware<S> {
    service: Rc<S>,
    headers: Rc<[(HeaderName, HeaderValue)]>,
}

impl<S, B> Service<ServiceRequest> for SecurityHeadersMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, ctx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(ctx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let headers = Rc::clone(&self.headers);

        Box::pin(async move {
            match service.call(req).await {
                Ok(mut response) => {
                    apply(&headers, response.headers_mut());
                    Ok(response)
                }
                // Turning the error into a response here would need another
                // body type and would hide it from the outer middlewares. The
                // mapper leaves the error as it is and only runs once a
                // response is made from it.
                Err(mut err) => {
                    err.add_response_mapper(move |mut response| {
                        apply(&headers, response.headers_mut());
                        response
                    });
                    Err(err)
                }
            }
        })
    }
}

fn apply(headers: &[(HeaderName, HeaderValue)], target: &mut HeaderMap) {
    for (name, value) in headers {
        target.insert(name.clone(), value.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =============================================================================
    // FrameOptions Tests
    // =============================================================================

    #[test]
    fn test_frame_options_deny() {
        assert_eq!(FrameOptions::Deny.to_header_value(), Some("DENY"));
    }

    #[test]
    fn test_frame_options_same_origin() {
        assert_eq!(
            FrameOptions::SameOrigin.to_header_value(),
            Some("SAMEORIGIN")
        );
    }

    #[test]
    fn test_frame_options_disabled() {
        assert_eq!(FrameOptions::Disabled.to_header_value(), None);
    }

    #[test]
    fn test_frame_options_equality() {
        assert_eq!(FrameOptions::Deny, FrameOptions::Deny);
        assert_ne!(FrameOptions::Deny, FrameOptions::SameOrigin);
    }

    // =============================================================================
    // ReferrerPolicy Tests
    // =============================================================================

    #[test]
    fn test_referrer_policy_values() {
        assert_eq!(
            ReferrerPolicy::NoReferrer.to_header_value(),
            Some("no-referrer")
        );
        assert_eq!(
            ReferrerPolicy::NoReferrerWhenDowngrade.to_header_value(),
            Some("no-referrer-when-downgrade")
        );
        assert_eq!(ReferrerPolicy::Origin.to_header_value(), Some("origin"));
        assert_eq!(
            ReferrerPolicy::OriginWhenCrossOrigin.to_header_value(),
            Some("origin-when-cross-origin")
        );
        assert_eq!(
            ReferrerPolicy::SameOrigin.to_header_value(),
            Some("same-origin")
        );
        assert_eq!(
            ReferrerPolicy::StrictOrigin.to_header_value(),
            Some("strict-origin")
        );
        assert_eq!(
            ReferrerPolicy::StrictOriginWhenCrossOrigin.to_header_value(),
            Some("strict-origin-when-cross-origin")
        );
        assert_eq!(
            ReferrerPolicy::UnsafeUrl.to_header_value(),
            Some("unsafe-url")
        );
        assert_eq!(ReferrerPolicy::Disabled.to_header_value(), None);
    }

    // =============================================================================
    // SecurityHeaders Default Tests
    // =============================================================================

    #[test]
    fn test_default_security_headers() {
        let headers = SecurityHeaders::default();

        assert!(headers.content_type_options);
        assert_eq!(headers.frame_options, FrameOptions::Deny);
        assert!(!headers.xss_protection);
        assert!(headers.content_security_policy.is_none());
        assert!(!headers.hsts_enabled);
        assert_eq!(headers.hsts_max_age, 31536000);
        assert!(!headers.hsts_include_subdomains);
        assert!(!headers.hsts_preload);
        assert_eq!(
            headers.referrer_policy,
            ReferrerPolicy::StrictOriginWhenCrossOrigin
        );
        assert!(headers.permissions_policy.is_none());
        assert!(headers.cache_control.is_none());
    }

    #[test]
    fn test_new_equals_default() {
        let new = SecurityHeaders::new();
        let default = SecurityHeaders::default();

        assert_eq!(new.content_type_options, default.content_type_options);
        assert_eq!(new.frame_options, default.frame_options);
        assert_eq!(new.hsts_enabled, default.hsts_enabled);
    }

    // =============================================================================
    // SecurityHeaders Strict Tests
    // =============================================================================

    #[test]
    fn test_strict_security_headers() {
        let headers = SecurityHeaders::strict();

        assert!(headers.content_type_options);
        assert_eq!(headers.frame_options, FrameOptions::Deny);
        assert!(headers.content_security_policy.is_some());
        assert_eq!(
            headers.content_security_policy.as_deref(),
            Some(
                "default-src 'self'; object-src 'none'; base-uri 'none'; \
                 frame-ancestors 'none'; form-action 'self'"
            )
        );
        assert!(headers.hsts_enabled);
        assert!(headers.hsts_include_subdomains);
        assert!(!headers.hsts_preload);
        assert_eq!(headers.referrer_policy, ReferrerPolicy::NoReferrer);
        assert!(headers.permissions_policy.is_some());
        assert!(headers.cache_control.is_some());
    }

    // =============================================================================
    // Builder Pattern Tests
    // =============================================================================

    #[test]
    fn test_frame_options_builder() {
        let headers = SecurityHeaders::new().frame_options(FrameOptions::SameOrigin);

        assert_eq!(headers.frame_options, FrameOptions::SameOrigin);
    }

    #[test]
    fn test_content_security_policy_builder() {
        let headers =
            SecurityHeaders::new().content_security_policy("default-src 'self'; script-src 'self'");

        assert_eq!(
            headers.content_security_policy.as_deref(),
            Some("default-src 'self'; script-src 'self'")
        );
    }

    #[test]
    fn test_hsts_builder() {
        let headers = SecurityHeaders::new().hsts(true, 86400);

        assert!(headers.hsts_enabled);
        assert_eq!(headers.hsts_max_age, 86400);
    }

    #[test]
    fn test_hsts_include_subdomains_builder() {
        let headers = SecurityHeaders::new().hsts_include_subdomains(true);

        assert!(headers.hsts_include_subdomains);
    }

    #[test]
    fn test_hsts_preload_builder() {
        let headers = SecurityHeaders::new().hsts_preload(true);

        assert!(headers.hsts_preload);
    }

    #[test]
    fn test_referrer_policy_builder() {
        let headers = SecurityHeaders::new().referrer_policy(ReferrerPolicy::NoReferrer);

        assert_eq!(headers.referrer_policy, ReferrerPolicy::NoReferrer);
    }

    #[test]
    fn test_permissions_policy_builder() {
        let headers = SecurityHeaders::new().permissions_policy("geolocation=(), camera=()");

        assert_eq!(
            headers.permissions_policy.as_deref(),
            Some("geolocation=(), camera=()")
        );
    }

    #[test]
    fn test_cache_control_builder() {
        let headers = SecurityHeaders::new().cache_control("no-cache, no-store");

        assert_eq!(headers.cache_control.as_deref(), Some("no-cache, no-store"));
    }

    #[test]
    fn test_disable_content_type_options() {
        let headers = SecurityHeaders::new().disable_content_type_options();

        assert!(!headers.content_type_options);
    }

    #[test]
    fn test_chained_builders() {
        let headers = SecurityHeaders::new()
            .frame_options(FrameOptions::SameOrigin)
            .content_security_policy("default-src 'self'")
            .hsts(true, 86400)
            .hsts_include_subdomains(true)
            .referrer_policy(ReferrerPolicy::StrictOrigin)
            .permissions_policy("geolocation=()")
            .cache_control("private");

        assert_eq!(headers.frame_options, FrameOptions::SameOrigin);
        assert!(headers.content_security_policy.is_some());
        assert!(headers.hsts_enabled);
        assert!(headers.hsts_include_subdomains);
        assert_eq!(headers.referrer_policy, ReferrerPolicy::StrictOrigin);
        assert!(headers.permissions_policy.is_some());
        assert!(headers.cache_control.is_some());
    }

    // =============================================================================
    // HSTS Value Building Tests
    // =============================================================================

    #[test]
    fn test_build_hsts_value_basic() {
        let headers = SecurityHeaders::new().hsts(true, 31536000);

        assert_eq!(headers.build_hsts_value(), "max-age=31536000");
    }

    #[test]
    fn test_build_hsts_value_with_subdomains() {
        let headers = SecurityHeaders::new()
            .hsts(true, 31536000)
            .hsts_include_subdomains(true);

        assert_eq!(
            headers.build_hsts_value(),
            "max-age=31536000; includeSubDomains"
        );
    }

    #[test]
    fn test_build_hsts_value_with_preload() {
        let headers = SecurityHeaders::new()
            .hsts(true, 31536000)
            .hsts_preload(true);

        assert_eq!(headers.build_hsts_value(), "max-age=31536000; preload");
    }

    #[test]
    fn test_build_hsts_value_full() {
        let headers = SecurityHeaders::new()
            .hsts(true, 31536000)
            .hsts_include_subdomains(true)
            .hsts_preload(true);

        assert_eq!(
            headers.build_hsts_value(),
            "max-age=31536000; includeSubDomains; preload"
        );
    }

    // =============================================================================
    // Header Value Tests
    // =============================================================================

    #[test]
    fn valid_configurations_pass_validation() {
        assert_eq!(SecurityHeaders::new().validate(), Ok(()));
        assert_eq!(SecurityHeaders::strict().validate(), Ok(()));
    }

    #[test]
    fn values_that_are_not_header_values_are_reported() {
        let base = SecurityHeaders::new;
        for (headers, name) in [
            (
                base().content_security_policy("default-src 'self';\nimg-src *"),
                "content-security-policy",
            ),
            (
                base().permissions_policy("geolocation=()\r\n"),
                "permissions-policy",
            ),
            (base().cache_control("no-store\0"), "cache-control"),
        ] {
            let error = headers.validate().unwrap_err();
            assert_eq!(error.header(), name);
            assert!(!error.to_string().contains('\n'), "{error}");
        }
    }

    #[actix_web::test]
    #[should_panic(expected = "content-security-policy")]
    async fn value_that_cannot_be_sent_stops_the_application() {
        use actix_web::{test::init_service, App};

        let headers =
            SecurityHeaders::new().content_security_policy("default-src 'self';\nimg-src *");
        init_service(App::new().wrap(headers)).await;
    }

    // =============================================================================
    // Error Response Tests
    // =============================================================================

    mod error_responses {
        use super::*;
        use actix_web::http::{header, StatusCode};
        use actix_web::test::{init_service, try_call_service, TestRequest};
        use actix_web::{web, App, HttpResponse, ResponseError};

        #[derive(Debug, Display)]
        #[display("teapot")]
        struct Teapot;

        impl ResponseError for Teapot {
            fn status_code(&self) -> StatusCode {
                StatusCode::IM_A_TEAPOT
            }
        }

        async fn body_of(response: HttpResponse) -> web::Bytes {
            actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap()
        }

        #[actix_web::test]
        async fn error_of_an_inner_middleware_gets_the_headers() {
            let app = init_service(
                App::new()
                    .wrap_fn(|_, _| ready(Err::<ServiceResponse, _>(Teapot.into())))
                    .wrap(SecurityHeaders::strict()),
            )
            .await;

            let err = try_call_service(&app, TestRequest::default().to_request())
                .await
                .unwrap_err();
            // An outer middleware still finds the error it knows
            assert!(err.as_error::<Teapot>().is_some());
            assert_eq!(err.to_string(), "teapot");

            let response = err.error_response();
            assert_eq!(response.status(), StatusCode::IM_A_TEAPOT);
            let headers = response.headers();
            assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(
                headers.get("content-security-policy").unwrap(),
                STRICT_CONTENT_SECURITY_POLICY
            );
            assert!(headers.contains_key("strict-transport-security"));
            assert!(headers.contains_key(header::CONTENT_TYPE));
            assert_eq!(body_of(response).await, Teapot.to_string());
        }

        #[actix_web::test]
        async fn outer_middleware_can_still_answer_the_error() {
            let app = init_service(
                App::new()
                    .wrap_fn(|_, _| ready(Err::<ServiceResponse, _>(Teapot.into())))
                    .wrap(SecurityHeaders::new())
                    .wrap_fn(|req, service| {
                        let request = req.request().clone();
                        let response = service.call(req);
                        async move {
                            match response.await {
                                Err(err) if err.as_error::<Teapot>().is_some() => Ok(
                                    ServiceResponse::new(request, HttpResponse::Ok().body("tea")),
                                ),
                                other => other,
                            }
                        }
                    }),
            )
            .await;

            let response = try_call_service(&app, TestRequest::default().to_request())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }

        #[cfg(feature = "rate-limit")]
        #[actix_web::test]
        async fn throttled_response_keeps_its_status_headers_and_body() {
            use crate::http::security::{RateLimitConfig, RateLimiter};

            let app = init_service(
                App::new()
                    .wrap(RateLimiter::new(RateLimitConfig::new().max_requests(1)))
                    .wrap(SecurityHeaders::new())
                    .route("/", web::get().to(HttpResponse::Ok)),
            )
            .await;

            let first = try_call_service(&app, TestRequest::default().to_request()).await;
            assert_eq!(first.unwrap().status(), StatusCode::OK);

            let err = try_call_service(&app, TestRequest::default().to_request())
                .await
                .unwrap_err();
            let response = err.error_response();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(response.headers().contains_key(header::RETRY_AFTER));
            assert_eq!(response.headers().get("x-frame-options").unwrap(), "DENY");
            assert_eq!(body_of(response).await, "Rate limit exceeded");
        }
    }

    // =============================================================================
    // Clone Tests
    // =============================================================================

    #[test]
    fn test_security_headers_clone() {
        let original = SecurityHeaders::new()
            .frame_options(FrameOptions::SameOrigin)
            .content_security_policy("default-src 'self'");

        let cloned = original.clone();

        assert_eq!(cloned.frame_options, original.frame_options);
        assert_eq!(
            cloned.content_security_policy,
            original.content_security_policy
        );
    }

    // =============================================================================
    // Debug Tests
    // =============================================================================

    #[test]
    fn test_security_headers_debug() {
        let headers = SecurityHeaders::new();
        let debug_str = format!("{:?}", headers);

        assert!(debug_str.contains("SecurityHeaders"));
    }

    #[test]
    fn test_frame_options_debug() {
        let deny = FrameOptions::Deny;
        let debug_str = format!("{:?}", deny);

        assert!(debug_str.contains("Deny"));
    }

    #[test]
    fn test_referrer_policy_debug() {
        let policy = ReferrerPolicy::StrictOriginWhenCrossOrigin;
        let debug_str = format!("{:?}", policy);

        assert!(debug_str.contains("StrictOriginWhenCrossOrigin"));
    }
}
