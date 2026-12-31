//! CSRF (Cross-Site Request Forgery) Protection.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's CSRF protection with `CsrfFilter`.
//!
//! # Features
//! - Token-based CSRF protection
//! - Session-based token storage
//! - Every method outside a configurable safe list (GET, HEAD, OPTIONS, TRACE) is protected
//! - Token read from a header, a `application/x-www-form-urlencoded` body or,
//!   when explicitly enabled, the query string
//! - Configurable ignored paths (full-match regexes)
//! - Token regeneration after login (`CsrfAuthenticationStrategy`)
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::csrf::{CsrfProtection, CsrfConfig};
//!
//! // Create CSRF protection middleware
//! let csrf = CsrfProtection::new(CsrfConfig::default());
//!
//! App::new()
//!     .wrap(csrf)  // Add CSRF protection (runs after the session middleware)
//!     .wrap(session_middleware)
//!
//! // In templates, include the CSRF token
//! // <input type="hidden" name="_csrf" value="{{csrf_token}}">
//!
//! // For AJAX, send the token in a header
//! // X-CSRF-TOKEN: {{csrf_token}}
//! ```
//!
//! # Token lookup order
//! For a protected request the middleware looks for the token in the header
//! (`X-CSRF-TOKEN`), then in the form body when the request is
//! `application/x-www-form-urlencoded` and not larger than
//! [`CsrfConfig::max_form_body_size`] (64 KiB by default), then in the query
//! string if [`CsrfConfig::read_query_parameter`] was enabled. The body is
//! buffered and handed back to the handler untouched, so `web::Form` keeps
//! working. Multipart bodies are not inspected: send the token in the header.

use crate::http::security::constant_time::constant_time_eq_str;
use crate::http::security::error_mark::{mark, ErrorPage};
use crate::http::security::firewall::check_path;
use crate::http::security::report::{Event, Report};
use actix_session::SessionExt;
use actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::CONTENT_LENGTH;
use actix_web::http::Method;
use actix_web::web::{Bytes, BytesMut};
use actix_web::{body::EitherBody, Error, HttpMessage, HttpRequest, HttpResponse};
use futures_util::future::{ok, LocalBoxFuture, Ready};
use futures_util::StreamExt;
use rand::Rng;
use regex::Regex;
use std::rc::Rc;
use std::sync::Arc;

/// Default upper bound for form bodies inspected for the CSRF token.
pub const DEFAULT_MAX_FORM_BODY_SIZE: usize = 64 * 1024;

// =============================================================================
// CSRF Token
// =============================================================================

/// CSRF Token.
///
/// # Spring Security Equivalent
/// Similar to `CsrfToken` in Spring Security.
#[derive(Clone)]
pub struct CsrfToken {
    /// The token value
    pub token: String,
    /// Header name for AJAX requests
    pub header_name: String,
    /// Parameter name for form submissions
    pub parameter_name: String,
}

impl std::fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfToken")
            .field("token", &"[REDACTED]")
            .field("header_name", &self.header_name)
            .field("parameter_name", &self.parameter_name)
            .finish()
    }
}

impl CsrfToken {
    /// Create a new CSRF token with the given value.
    pub fn new(token: String) -> Self {
        Self {
            token,
            header_name: "X-CSRF-TOKEN".to_string(),
            parameter_name: "_csrf".to_string(),
        }
    }

    /// Create with custom header and parameter names.
    pub fn with_names(token: String, header_name: &str, parameter_name: &str) -> Self {
        Self {
            token,
            header_name: header_name.to_string(),
            parameter_name: parameter_name.to_string(),
        }
    }

    /// Get the token value.
    pub fn value(&self) -> &str {
        &self.token
    }

    /// Get the header name.
    pub fn header_name(&self) -> &str {
        &self.header_name
    }

    /// Get the parameter name.
    pub fn parameter_name(&self) -> &str {
        &self.parameter_name
    }
}

// =============================================================================
// CSRF Token Repository Trait
// =============================================================================

/// Trait for storing and retrieving CSRF tokens.
///
/// # Spring Security Equivalent
/// Similar to `CsrfTokenRepository` in Spring Security.
pub trait CsrfTokenRepository: Send + Sync {
    /// Generate a new CSRF token.
    fn generate_token(&self) -> CsrfToken;

    /// Save token to storage.
    fn save_token(&self, req: &HttpRequest, token: &CsrfToken) -> Result<(), CsrfError>;

    /// Load token from storage.
    fn load_token(&self, req: &HttpRequest) -> Option<CsrfToken>;

    /// Replace the stored token with a freshly generated one.
    ///
    /// Called after a successful authentication so that a token an attacker
    /// obtained before login (session fixation, shared pre-login page) is no
    /// longer valid.
    ///
    /// # Spring Security Equivalent
    /// `CsrfAuthenticationStrategy`.
    fn regenerate(&self, req: &HttpRequest) -> Result<CsrfToken, CsrfError> {
        let token = self.generate_token();
        self.save_token(req, &token)?;
        Ok(token)
    }
}

// =============================================================================
// Session CSRF Token Repository
// =============================================================================

/// Session-based CSRF token repository.
///
/// Stores the CSRF token in the user's session.
///
/// # Spring Security Equivalent
/// Similar to `HttpSessionCsrfTokenRepository` in Spring Security.
#[derive(Clone)]
pub struct SessionCsrfTokenRepository {
    /// Session key for storing the token
    session_key: String,
    /// Header name for the token
    header_name: String,
    /// Parameter name for the token
    parameter_name: String,
}

impl Default for SessionCsrfTokenRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCsrfTokenRepository {
    /// Create a new session-based repository.
    pub fn new() -> Self {
        Self {
            session_key: "CSRF_TOKEN".to_string(),
            header_name: "X-CSRF-TOKEN".to_string(),
            parameter_name: "_csrf".to_string(),
        }
    }

    /// Set the session key.
    pub fn session_key(mut self, key: &str) -> Self {
        self.session_key = key.to_string();
        self
    }

    /// Set the header name.
    pub fn header_name(mut self, name: &str) -> Self {
        self.header_name = name.to_string();
        self
    }

    /// Set the parameter name.
    pub fn parameter_name(mut self, name: &str) -> Self {
        self.parameter_name = name.to_string();
        self
    }

    /// Generate a random token value.
    fn generate_token_value(&self) -> String {
        let mut rng = rand::thread_rng();
        let bytes: [u8; 32] = rng.gen();
        hex::encode(&bytes)
    }
}

impl CsrfTokenRepository for SessionCsrfTokenRepository {
    fn generate_token(&self) -> CsrfToken {
        CsrfToken::with_names(
            self.generate_token_value(),
            &self.header_name,
            &self.parameter_name,
        )
    }

    fn save_token(&self, req: &HttpRequest, token: &CsrfToken) -> Result<(), CsrfError> {
        let session = req.get_session();
        session
            .insert(&self.session_key, &token.token)
            .map_err(|e| CsrfError::StorageError(e.to_string()))
    }

    fn load_token(&self, req: &HttpRequest) -> Option<CsrfToken> {
        let session = req.get_session();
        session
            .get::<String>(&self.session_key)
            .ok()
            .flatten()
            .map(|token| CsrfToken::with_names(token, &self.header_name, &self.parameter_name))
    }
}

// =============================================================================
// CSRF Configuration
// =============================================================================

/// CSRF protection configuration.
///
/// # Spring Security Equivalent
/// Similar to `CsrfConfigurer` in Spring Security.
#[derive(Clone)]
pub struct CsrfConfig {
    /// Token repository
    repository: Arc<dyn CsrfTokenRepository>,
    /// Methods exempt from CSRF validation; every other method is protected
    safe_methods: Vec<Method>,
    /// Paths to ignore (anchored regex patterns)
    ignored_paths: Vec<Regex>,
    /// Header name for the token
    header_name: String,
    /// Parameter name for the token
    parameter_name: String,
    /// Whether the token may be read from the query string
    read_query_parameter: bool,
    /// Largest form body inspected for the token
    max_form_body_size: usize,
}

impl Default for CsrfConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl CsrfConfig {
    /// Create a new CSRF configuration with default settings.
    ///
    /// By default:
    /// - Uses session-based token storage
    /// - Exempts GET, HEAD, OPTIONS and TRACE; every other method is protected
    /// - Token header: X-CSRF-TOKEN
    /// - Token parameter: _csrf (header or form body; query string disabled)
    /// - Form bodies up to 64 KiB are inspected for the token
    pub fn new() -> Self {
        Self {
            repository: Arc::new(SessionCsrfTokenRepository::new()),
            safe_methods: vec![Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE],
            ignored_paths: Vec::new(),
            header_name: "X-CSRF-TOKEN".to_string(),
            parameter_name: "_csrf".to_string(),
            read_query_parameter: false,
            max_form_body_size: DEFAULT_MAX_FORM_BODY_SIZE,
        }
    }

    /// Set a custom token repository.
    pub fn repository<R: CsrfTokenRepository + 'static>(mut self, repository: R) -> Self {
        self.repository = Arc::new(repository);
        self
    }

    /// Set the methods exempt from CSRF validation.
    ///
    /// Every method not in this list requires a valid token. The default list
    /// is GET, HEAD, OPTIONS and TRACE (RFC 7231 safe methods); only shrink it
    /// if your handlers never change state on those methods.
    pub fn safe_methods(mut self, methods: Vec<Method>) -> Self {
        self.safe_methods = methods;
        self
    }

    /// Add a path pattern to ignore.
    ///
    /// The pattern is a regex matched against the whole percent-decoded
    /// request path (anchored as `^(?:pattern)$`), the string the router
    /// dispatches on: `/webhook` exempts exactly `/webhook`, not `/webhook/x`
    /// nor `/admin/webhook`. Use `/api/.*` for a prefix. A request whose raw
    /// path fails [`check_path`] (`/api/../admin`, `%2F`, encoded control
    /// characters...) is never exempt and stays protected.
    ///
    /// # Panics
    /// Panics if the pattern is not a valid regex. A silently dropped pattern
    /// would either protect too little or too much, so misconfiguration is
    /// reported at startup.
    ///
    /// # Example
    /// ```rust,ignore
    /// let config = CsrfConfig::new()
    ///     .ignore_path("/api/.*")  // Ignore all API paths
    ///     .ignore_path("/webhook");
    /// ```
    pub fn ignore_path(mut self, pattern: &str) -> Self {
        let anchored = format!("^(?:{})$", pattern);
        match Regex::new(&anchored) {
            Ok(regex) => self.ignored_paths.push(regex),
            Err(e) => panic!("invalid CSRF ignore_path pattern {:?}: {}", pattern, e),
        }
        self
    }

    /// Set the header name for the token.
    pub fn header_name(mut self, name: &str) -> Self {
        self.header_name = name.to_string();
        self
    }

    /// Set the parameter name for the token.
    pub fn parameter_name(mut self, name: &str) -> Self {
        self.parameter_name = name.to_string();
        self
    }

    /// Allow the token to be read from the query string (default: disabled).
    ///
    /// Discouraged: URLs end up in access logs, browser history and the
    /// `Referer` header, which leaks the token. Prefer the header or a form
    /// field.
    pub fn read_query_parameter(mut self, enabled: bool) -> Self {
        self.read_query_parameter = enabled;
        self
    }

    /// Set the largest `application/x-www-form-urlencoded` body that is
    /// buffered to look for the token (default: 64 KiB).
    ///
    /// Larger bodies are not inspected; such requests must carry the token
    /// in the header.
    pub fn max_form_body_size(mut self, bytes: usize) -> Self {
        self.max_form_body_size = bytes;
        self
    }

    /// Check if a decoded path matches an ignore pattern.
    fn is_path_ignored(&self, path: &str) -> bool {
        self.ignored_paths.iter().any(|regex| regex.is_match(path))
    }

    /// Check if a request is exempt from CSRF protection.
    fn is_request_ignored(&self, req: &ServiceRequest) -> bool {
        if self.ignored_paths.is_empty() {
            return false;
        }
        // Fail closed: an unnormalized path such as `/api/../admin/x` matches
        // `/api/.*` but may be routed elsewhere (e.g. behind `NormalizePath`),
        // so it never gets the exemption.
        if check_path(req.path()).is_err() {
            return false;
        }
        self.is_path_ignored(req.match_info().get_ref().path())
    }

    /// Check if a method requires CSRF protection.
    fn requires_protection(&self, method: &Method) -> bool {
        !self.safe_methods.contains(method)
    }
}

/// Replace the CSRF token of the current request with a fresh one.
///
/// Looks up the repository installed by [`CsrfProtection`] in the request
/// extensions, stores a new token and updates the `CsrfToken` extension.
///
/// It works on a path exempted with [`CsrfConfig::ignore_path`] too: the
/// token of the session is replaced there, although the request did not need
/// one. `Ok(None)` means that no CSRF middleware wraps the request, so that
/// nothing was replaced.
///
/// Call it after a successful login. [`FormLoginHandler`] does this for you.
///
/// [`FormLoginHandler`]: crate::http::security::form_login::FormLoginHandler
///
/// # Spring Security Equivalent
/// `CsrfAuthenticationStrategy`.
pub fn regenerate_token(req: &HttpRequest) -> Result<Option<CsrfToken>, CsrfError> {
    let config = req.extensions().get::<CsrfConfig>().cloned();
    match config {
        Some(config) => {
            let token = config.repository.regenerate(req)?;
            req.extensions_mut().insert(token.clone());
            Ok(Some(token))
        }
        None => Ok(None),
    }
}

// =============================================================================
// CSRF Protection Middleware
// =============================================================================

/// CSRF protection middleware.
///
/// # Spring Security Equivalent
/// Similar to `CsrfFilter` in Spring Security.
///
/// # Behavior
/// 1. For safe methods (GET, HEAD, OPTIONS, TRACE): Generate and store token
/// 2. For every other method: Validate token (header, form body, optionally query)
/// 3. Token is available in request extensions as `CsrfToken`
///
/// # Example
/// ```rust,ignore
/// use actix_security_core::http::security::csrf::{CsrfProtection, CsrfConfig};
///
/// App::new()
///     .wrap(CsrfProtection::new(CsrfConfig::default()))
/// ```
#[derive(Clone)]
pub struct CsrfProtection {
    config: CsrfConfig,
}

impl CsrfProtection {
    /// Create new CSRF protection with the given configuration.
    pub fn new(config: CsrfConfig) -> Self {
        Self { config }
    }

    /// Create with default configuration.
    pub fn default_config() -> Self {
        Self::new(CsrfConfig::default())
    }
}

impl<S, B> Transform<S, ServiceRequest> for CsrfProtection
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = CsrfMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(CsrfMiddleware {
            service: Rc::new(service),
            config: self.config.clone(),
        })
    }
}

/// CSRF middleware service.
pub struct CsrfMiddleware<S> {
    service: Rc<S>,
    config: CsrfConfig,
}

impl<S, B> Service<ServiceRequest> for CsrfMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let config = self.config.clone();

        Box::pin(async move {
            let mut req = req;
            let method = req.method().clone();

            // Also for an ignored path: the callback of a login is often one,
            // and `regenerate_token` has to replace the token there.
            req.extensions_mut().insert(config.clone());

            if config.is_request_ignored(&req) {
                let res = service.call(req).await?;
                return Ok(res.map_into_left_body());
            }

            let protected = config.requires_protection(&method);
            let token = match config.repository.load_token(req.request()) {
                Some(token) => Some(token),
                // The request will be refused. A token saved for it would
                // start a session, and a form of another site is sent without
                // the session cookie: the answer would replace the session of
                // the visitor, who is then logged out.
                None if protected => None,
                None => {
                    let token = config.repository.generate_token();
                    if config.repository.save_token(req.request(), &token).is_err() {
                        // A token that cannot be persisted would never validate
                        // on the next request; fail now rather than serve a
                        // form that cannot be submitted.
                        let response = HttpResponse::InternalServerError()
                            .finish()
                            .map_into_right_body();
                        return Ok(req.into_response(response));
                    }
                    Some(token)
                }
            };

            if let Some(token) = &token {
                req.extensions_mut().insert(token.clone());
            }

            if !protected {
                let res = service.call(req).await?;
                return Ok(res.map_into_left_body());
            }

            let request_token = get_token_from_request(&mut req, &config).await;

            match request_token {
                Some(submitted)
                    if token
                        .as_ref()
                        .is_some_and(|token| constant_time_eq_str(&submitted, &token.token)) =>
                {
                    let res = service.call(req).await?;
                    Ok(res.map_into_left_body())
                }
                Some(_) => {
                    Report::new(Event::CsrfValidationFailed)
                        .reason("token_mismatch")
                        .user_of(req.request())
                        .request(req.request())
                        .emit();
                    let response = HttpResponse::Forbidden().body("CSRF token mismatch");
                    let response = mark(response, ErrorPage::PageExpired).map_into_right_body();
                    Ok(req.into_response(response))
                }
                None => {
                    Report::new(Event::CsrfTokenMissing)
                        .reason("token_missing")
                        .user_of(req.request())
                        .request(req.request())
                        .emit();
                    let response = HttpResponse::Forbidden().body("CSRF token missing");
                    let response = mark(response, ErrorPage::PageExpired).map_into_right_body();
                    Ok(req.into_response(response))
                }
            }
        })
    }
}

/// Extract the CSRF token from the request: header, then form body, then
/// (if enabled) the query string.
async fn get_token_from_request(req: &mut ServiceRequest, config: &CsrfConfig) -> Option<String> {
    // Try header first
    if let Some(header_value) = req.headers().get(&config.header_name) {
        return header_value.to_str().ok().map(str::to_string);
    }

    if is_form_urlencoded(req) {
        match buffer_form_body(req, config.max_form_body_size).await {
            Ok(body) => {
                let found = find_form_parameter(&body, &config.parameter_name);
                req.set_payload(Payload::from(body));
                if found.is_some() {
                    return found;
                }
            }
            // Part of the body is gone: the handler could not read the form
            // anyway, so reject rather than fall back to the query string.
            Err(BodyRead::Consumed) => return None,
            Err(BodyRead::NotBuffered) => {}
        }
    }

    if config.read_query_parameter {
        return find_form_parameter(req.query_string().as_bytes(), &config.parameter_name);
    }

    None
}

fn is_form_urlencoded(req: &ServiceRequest) -> bool {
    matches!(
        req.mime_type(),
        Ok(Some(mime)) if mime.essence_str() == "application/x-www-form-urlencoded"
    )
}

enum BodyRead {
    /// The payload was left untouched (declared size over the limit).
    NotBuffered,
    /// The payload was partially read and cannot be restored.
    Consumed,
}

/// Read the whole payload if it fits in `limit` bytes.
async fn buffer_form_body(req: &mut ServiceRequest, limit: usize) -> Result<Bytes, BodyRead> {
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok());
    if matches!(declared, Some(len) if len > limit) {
        return Err(BodyRead::NotBuffered);
    }

    let mut payload = req.take_payload();
    let mut body = BytesMut::new();
    while let Some(chunk) = payload.next().await {
        let chunk = chunk.map_err(|_| BodyRead::Consumed)?;
        if body.len() + chunk.len() > limit {
            return Err(BodyRead::Consumed);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// Find a parameter in `key=value&...` data, decoding percent-escapes and
/// treating `+` as a space.
fn find_form_parameter(data: &[u8], name: &str) -> Option<String> {
    for pair in data.split(|b| *b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = match pair.iter().position(|b| *b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        if decode_form_component(key).as_deref() == Some(name) {
            return decode_form_component(value);
        }
    }
    None
}

fn decode_form_component(raw: &[u8]) -> Option<String> {
    let plus_as_space: Vec<u8> = raw
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    String::from_utf8(urlencoding::decode_binary(&plus_as_space).into_owned()).ok()
}

// =============================================================================
// CSRF Error
// =============================================================================

/// CSRF-related errors.
#[derive(Debug)]
pub enum CsrfError {
    /// Missing CSRF token
    MissingToken,
    /// Invalid CSRF token
    InvalidToken,
    /// Token mismatch
    TokenMismatch,
    /// Storage error
    StorageError(String),
}

impl std::fmt::Display for CsrfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CsrfError::MissingToken => write!(f, "CSRF token missing"),
            CsrfError::InvalidToken => write!(f, "Invalid CSRF token"),
            CsrfError::TokenMismatch => write!(f, "CSRF token mismatch"),
            CsrfError::StorageError(e) => write!(f, "CSRF storage error: {}", e),
        }
    }
}

impl std::error::Error for CsrfError {}

// =============================================================================
// Helper for hex encoding (simple implementation)
// =============================================================================

mod hex {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

    pub fn encode(bytes: &[u8]) -> String {
        let mut result = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            result.push(HEX_CHARS[(byte >> 4) as usize] as char);
            result.push(HEX_CHARS[(byte & 0x0f) as usize] as char);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    #[test]
    fn test_csrf_token() {
        let token = CsrfToken::new("test-token".to_string());
        assert_eq!(token.value(), "test-token");
        assert_eq!(token.header_name(), "X-CSRF-TOKEN");
        assert_eq!(token.parameter_name(), "_csrf");
    }

    #[test]
    fn test_csrf_token_debug_redacts_value() {
        let token = CsrfToken::new("secret-value".to_string());
        let debug = format!("{:?}", token);
        assert!(!debug.contains("secret-value"));
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_csrf_token_custom_names() {
        let token = CsrfToken::with_names("test-token".to_string(), "X-Custom-CSRF", "csrf_token");
        assert_eq!(token.header_name(), "X-Custom-CSRF");
        assert_eq!(token.parameter_name(), "csrf_token");
    }

    #[test]
    fn test_csrf_config_default() {
        let config = CsrfConfig::default();
        assert_eq!(config.header_name, "X-CSRF-TOKEN");
        assert_eq!(config.parameter_name, "_csrf");
        assert!(!config.read_query_parameter);
        assert_eq!(config.max_form_body_size, DEFAULT_MAX_FORM_BODY_SIZE);
        for method in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            assert!(config.requires_protection(&method));
        }
        for method in [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE] {
            assert!(!config.requires_protection(&method));
        }
    }

    #[test]
    fn test_unknown_methods_are_protected() {
        let config = CsrfConfig::default();
        let custom = Method::from_bytes(b"PURGE").unwrap();
        assert!(config.requires_protection(&custom));
        assert!(config.requires_protection(&Method::CONNECT));
    }

    #[test]
    fn test_csrf_config_ignore_path() {
        let config = CsrfConfig::new()
            .ignore_path("/api/.*")
            .ignore_path("/webhook");

        assert!(config.is_path_ignored("/api/users"));
        assert!(config.is_path_ignored("/api/posts/123"));
        assert!(config.is_path_ignored("/webhook"));
        assert!(!config.is_path_ignored("/admin"));
    }

    #[test]
    fn test_csrf_config_ignore_path_is_anchored() {
        let config = CsrfConfig::new().ignore_path("/webhook");

        assert!(!config.is_path_ignored("/admin/webhook-delete"));
        assert!(!config.is_path_ignored("/webhook/extra"));
        assert!(!config.is_path_ignored("/webhooks"));
        assert!(!config.is_path_ignored("/prefix/webhook"));
    }

    #[test]
    #[should_panic(expected = "invalid CSRF ignore_path pattern")]
    fn test_csrf_config_ignore_path_invalid_regex_panics() {
        let _ = CsrfConfig::new().ignore_path("/api/(");
    }

    #[test]
    fn test_csrf_config_safe_methods() {
        let config = CsrfConfig::new().safe_methods(vec![Method::GET]);

        assert!(!config.requires_protection(&Method::GET));
        assert!(config.requires_protection(&Method::HEAD));
        assert!(config.requires_protection(&Method::POST));
    }

    #[test]
    fn test_session_csrf_repository() {
        let repo = SessionCsrfTokenRepository::new()
            .session_key("MY_CSRF")
            .header_name("X-My-CSRF")
            .parameter_name("my_csrf");

        let token = repo.generate_token();
        assert_eq!(token.header_name(), "X-My-CSRF");
        assert_eq!(token.parameter_name(), "my_csrf");
        assert_eq!(token.token.len(), 64); // 32 bytes = 64 hex chars
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(hex::encode(&[0x00]), "00");
        assert_eq!(hex::encode(&[0xff]), "ff");
        assert_eq!(hex::encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn test_find_form_parameter() {
        assert_eq!(
            find_form_parameter(b"username=bob&_csrf=abc123&password=x", "_csrf"),
            Some("abc123".to_string())
        );
        assert_eq!(
            find_form_parameter(b"_csrf=a%2Bb+c%20d", "_csrf"),
            Some("a+b c d".to_string())
        );
        assert_eq!(
            find_form_parameter(b"%5Fcsrf=enc", "_csrf"),
            Some("enc".to_string())
        );
        assert_eq!(find_form_parameter(b"_csrf", "_csrf"), Some(String::new()));
        assert_eq!(find_form_parameter(b"", "_csrf"), None);
        assert_eq!(find_form_parameter(b"x_csrf=1&_csrfx=2", "_csrf"), None);
        assert_eq!(find_form_parameter(b"_csrf=%ff", "_csrf"), None);
    }

    #[test]
    fn test_is_form_urlencoded() {
        let req = TestRequest::post()
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .to_srv_request();
        assert!(is_form_urlencoded(&req));

        let req = TestRequest::post()
            .insert_header((
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ))
            .to_srv_request();
        assert!(is_form_urlencoded(&req));

        let req = TestRequest::post()
            .insert_header(("content-type", "application/json"))
            .to_srv_request();
        assert!(!is_form_urlencoded(&req));

        let req = TestRequest::post().to_srv_request();
        assert!(!is_form_urlencoded(&req));
    }

    #[actix_web::test]
    async fn test_buffer_form_body_respects_limit() {
        let mut req = TestRequest::post()
            .set_payload("_csrf=abc&x=1")
            .to_srv_request();
        let body = buffer_form_body(&mut req, 1024).await.ok();
        assert_eq!(body.as_deref(), Some(&b"_csrf=abc&x=1"[..]));

        let mut req = TestRequest::post()
            .set_payload("_csrf=abc&x=1")
            .to_srv_request();
        // `TestRequest` declares the content length, so the body is refused
        // before being read
        assert!(matches!(
            buffer_form_body(&mut req, 4).await,
            Err(BodyRead::NotBuffered)
        ));

        let mut req = TestRequest::post()
            .set_payload("_csrf=abc")
            .insert_header(("content-length", "100000"))
            .to_srv_request();
        assert!(matches!(
            buffer_form_body(&mut req, 1024).await,
            Err(BodyRead::NotBuffered)
        ));
    }

    #[actix_web::test]
    async fn test_get_token_from_request_sources() {
        let config = CsrfConfig::new();

        let mut req = TestRequest::post()
            .insert_header(("X-CSRF-TOKEN", "from-header"))
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload("_csrf=from-body")
            .to_srv_request();
        assert_eq!(
            get_token_from_request(&mut req, &config).await.as_deref(),
            Some("from-header")
        );

        let mut req = TestRequest::post()
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload("user=a&_csrf=from-body")
            .to_srv_request();
        assert_eq!(
            get_token_from_request(&mut req, &config).await.as_deref(),
            Some("from-body")
        );
        let rest = buffer_form_body(&mut req, 1024).await.ok();
        assert_eq!(rest.as_deref(), Some(&b"user=a&_csrf=from-body"[..]));

        let mut req = TestRequest::post()
            .uri("/submit?_csrf=from-query")
            .to_srv_request();
        assert_eq!(get_token_from_request(&mut req, &config).await, None);

        let query_config = CsrfConfig::new().read_query_parameter(true);
        let mut req = TestRequest::post()
            .uri("/submit?_csrf=from-query")
            .to_srv_request();
        assert_eq!(
            get_token_from_request(&mut req, &query_config)
                .await
                .as_deref(),
            Some("from-query")
        );

        let mut req = TestRequest::post()
            .insert_header(("content-type", "application/json"))
            .set_payload("{\"_csrf\":\"x\"}")
            .to_srv_request();
        assert_eq!(get_token_from_request(&mut req, &config).await, None);

        let small = CsrfConfig::new().max_form_body_size(4);
        let mut req = TestRequest::post()
            .insert_header(("content-type", "application/x-www-form-urlencoded"))
            .set_payload("_csrf=from-body")
            .to_srv_request();
        assert_eq!(get_token_from_request(&mut req, &small).await, None);
    }

    mod middleware {
        use super::super::*;
        use actix_session::storage::CookieSessionStore;
        use actix_session::SessionMiddleware;
        use actix_web::cookie::{Cookie, Key};
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body, TestRequest};
        use actix_web::{web, App, HttpRequest, HttpResponse};
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct Submission {
            name: String,
        }

        async fn form(req: HttpRequest) -> HttpResponse {
            let token = req
                .extensions()
                .get::<CsrfToken>()
                .map(|t| t.value().to_string())
                .unwrap_or_default();
            HttpResponse::Ok().body(token)
        }

        async fn submit(form: web::Form<Submission>) -> HttpResponse {
            HttpResponse::Ok().body(format!("hello {}", form.name))
        }

        async fn login(req: HttpRequest) -> HttpResponse {
            match regenerate_token(&req) {
                Ok(Some(token)) => HttpResponse::Ok().body(token.value().to_string()),
                Ok(None) => HttpResponse::Ok().body("no csrf middleware"),
                Err(_) => HttpResponse::InternalServerError().finish(),
            }
        }

        macro_rules! app {
            ($config:expr) => {
                init_service(
                    App::new()
                        .wrap(CsrfProtection::new($config))
                        .wrap(
                            SessionMiddleware::builder(
                                CookieSessionStore::default(),
                                Key::generate(),
                            )
                            .cookie_secure(false)
                            .build(),
                        )
                        .route("/form", web::get().to(form))
                        .route("/submit", web::post().to(submit))
                        .route("/login", web::post().to(login))
                        .route("/webhook", web::post().to(submit))
                        .route("/webhook/{id}", web::post().to(submit))
                        .route("/admin/webhook-delete", web::post().to(submit)),
                )
                .await
            };
        }

        /// GET the form page: evaluates to the session cookie and the token.
        macro_rules! fetch_token {
            ($app:expr) => {{
                let resp = call_service(&$app, TestRequest::get().uri("/form").to_request()).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let cookie = session_cookie(&resp);
                let token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
                assert_eq!(token.len(), 64);
                (cookie, token)
            }};
        }

        fn session_cookie<B>(resp: &ServiceResponse<B>) -> Cookie<'static> {
            resp.response()
                .cookies()
                .find(|c| c.name() == "id")
                .expect("session cookie")
                .into_owned()
        }

        fn form_post(uri: &str, cookie: &Cookie<'static>, body: &str) -> TestRequest {
            TestRequest::post()
                .uri(uri)
                .cookie(cookie.clone())
                .insert_header(("content-type", "application/x-www-form-urlencoded"))
                .set_payload(body.to_string())
        }

        #[actix_web::test]
        async fn form_body_token_is_accepted_and_body_reaches_handler() {
            let app = app!(CsrfConfig::new());
            let (cookie, token) = fetch_token!(app);

            let body = format!("name=bob&_csrf={}", token);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(read_body(resp).await, "hello bob");
        }

        #[actix_web::test]
        async fn missing_token_is_rejected() {
            let app = app!(CsrfConfig::new());
            let (cookie, _) = fetch_token!(app);

            let resp =
                call_service(&app, form_post("/submit", &cookie, "name=bob").to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn wrong_token_is_rejected() {
            let app = app!(CsrfConfig::new());
            let (cookie, token) = fetch_token!(app);

            let mut wrong = token.clone();
            wrong.replace_range(0..1, if token.starts_with('0') { "1" } else { "0" });
            let body = format!("name=bob&_csrf={}", wrong);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            let body = format!("name=bob&_csrf={}", &token[..63]);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn token_without_session_is_rejected() {
            let app = app!(CsrfConfig::new());
            let (_, token) = fetch_token!(app);

            let body = format!("name=bob&_csrf={}", token);
            let req = TestRequest::post()
                .uri("/submit")
                .insert_header(("content-type", "application/x-www-form-urlencoded"))
                .set_payload(body)
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        /// A form of another site is sent without the session cookie. An answer
        /// that sets a new one replaces the session of the visitor.
        #[actix_web::test]
        async fn refused_request_leaves_the_session_alone() {
            let app = app!(CsrfConfig::new());
            let (cookie, token) = fetch_token!(app);

            for (body, answer) in [
                ("name=bob".to_string(), "CSRF token missing"),
                (format!("name=bob&_csrf={token}"), "CSRF token mismatch"),
                ("name=bob&_csrf=".to_string(), "CSRF token mismatch"),
            ] {
                let req = TestRequest::post()
                    .uri("/submit")
                    .insert_header(("content-type", "application/x-www-form-urlencoded"))
                    .set_payload(body.clone())
                    .to_request();
                let resp = call_service(&app, req).await;
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{body}");
                assert_eq!(resp.response().cookies().count(), 0, "{body}");
                assert_eq!(read_body(resp).await, answer, "{body}");
            }

            let body = format!("name=bob&_csrf={token}");
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[actix_web::test]
        async fn header_token_is_accepted() {
            let app = app!(CsrfConfig::new());
            let (cookie, token) = fetch_token!(app);

            let req = form_post("/submit", &cookie, "name=bob")
                .insert_header(("X-CSRF-TOKEN", token))
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[actix_web::test]
        async fn oversized_form_body_is_not_inspected() {
            let app = app!(CsrfConfig::new().max_form_body_size(32));
            let (cookie, token) = fetch_token!(app);

            let body = format!("name=bob&_csrf={}", token);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            let req = form_post("/submit", &cookie, &body)
                .insert_header(("X-CSRF-TOKEN", token))
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(read_body(resp).await, "hello bob");
        }

        #[actix_web::test]
        async fn query_token_is_ignored_unless_enabled() {
            let app = app!(CsrfConfig::new());
            let (cookie, token) = fetch_token!(app);
            let uri = format!("/submit?_csrf={}", token);
            let resp = call_service(&app, form_post(&uri, &cookie, "name=bob").to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            let app = app!(CsrfConfig::new().read_query_parameter(true));
            let (cookie, token) = fetch_token!(app);
            let uri = format!("/submit?_csrf={}", token);
            let resp = call_service(&app, form_post(&uri, &cookie, "name=bob").to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[actix_web::test]
        async fn ignored_path_matches_whole_path_only() {
            let app = app!(CsrfConfig::new().ignore_path("/webhook"));
            let (cookie, _) = fetch_token!(app);

            let resp = call_service(
                &app,
                form_post("/webhook", &cookie, "name=hook").to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            let req = form_post("/admin/webhook-delete", &cookie, "name=x").to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn ignored_path_is_matched_on_the_decoded_path() {
            let app = app!(CsrfConfig::new().ignore_path("/webhook"));
            let (cookie, _) = fetch_token!(app);

            let req = form_post("/%77ebhook", &cookie, "name=hook").to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[actix_web::test]
        async fn unnormalized_variant_of_ignored_path_is_still_protected() {
            let app = app!(CsrfConfig::new().ignore_path("/webhook/.*"));
            let (cookie, _) = fetch_token!(app);

            let resp = call_service(
                &app,
                form_post("/webhook/1", &cookie, "name=hook").to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            for uri in [
                "/webhook/../admin/webhook-delete",
                "/webhook/./x",
                "/webhook//x",
                "/webhook/x%2F..%2F..%2Fadmin%2Fwebhook-delete",
                "/webhook/x%0A",
                "/webhook/x%0d",
                "/webhook/x%09",
                "/webhook/%2e%2e/admin/webhook-delete",
            ] {
                let resp = call_service(&app, form_post(uri, &cookie, "name=x").to_request()).await;
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
            }
        }

        #[actix_web::test]
        async fn safe_methods_skip_validation_and_others_do_not() {
            let app = app!(CsrfConfig::new());
            let (cookie, _) = fetch_token!(app);

            let resp = call_service(
                &app,
                TestRequest::get()
                    .uri("/form")
                    .cookie(cookie.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            let resp = call_service(
                &app,
                TestRequest::put()
                    .uri("/submit")
                    .cookie(cookie.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            let resp = call_service(
                &app,
                TestRequest::delete()
                    .uri("/submit")
                    .cookie(cookie.clone())
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn regenerate_token_invalidates_the_previous_one() {
            let app = app!(CsrfConfig::new());
            let (cookie, old_token) = fetch_token!(app);

            let body = format!("_csrf={}", old_token);
            let resp = call_service(&app, form_post("/login", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cookie = session_cookie(&resp);
            let new_token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
            assert_eq!(new_token.len(), 64);
            assert_ne!(new_token, old_token);

            let body = format!("name=bob&_csrf={}", old_token);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);

            let body = format!("name=bob&_csrf={}", new_token);
            let resp = call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        #[actix_web::test]
        async fn regenerate_token_works_on_an_ignored_path() {
            let app = app!(CsrfConfig::new().ignore_path("/login"));
            let (cookie, old_token) = fetch_token!(app);

            let resp = call_service(&app, form_post("/login", &cookie, "").to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let cookie = session_cookie(&resp);
            let new_token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
            assert_ne!(new_token, old_token);

            for (token, status) in [
                (old_token, StatusCode::FORBIDDEN),
                (new_token, StatusCode::OK),
            ] {
                let body = format!("name=bob&_csrf={token}");
                let resp =
                    call_service(&app, form_post("/submit", &cookie, &body).to_request()).await;
                assert_eq!(resp.status(), status);
            }
        }

        #[actix_web::test]
        async fn regenerate_without_middleware_returns_none() {
            let app = init_service(
                App::new()
                    .wrap(
                        SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                            .cookie_secure(false)
                            .build(),
                    )
                    .route("/login", web::post().to(login)),
            )
            .await;
            let resp = call_service(&app, TestRequest::post().uri("/login").to_request()).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(read_body(resp).await, "no csrf middleware");
        }
    }
}
