//! HTTP Basic Authentication support.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.web.authentication.www.BasicAuthenticationFilter`
//!
//! # Feature Flag
//! Requires the `http-basic` feature (enabled by default).

#[cfg(feature = "http-basic")]
use actix_web::dev::ServiceRequest;
#[cfg(feature = "http-basic")]
use actix_web::http;
#[cfg(feature = "http-basic")]
use base64::prelude::*;

#[cfg(feature = "http-basic")]
use crate::http::security::report::{credential, reason, Report};
#[cfg(feature = "http-basic")]
use crate::http::security::user::User;

/// Extracts credentials from HTTP Basic Authentication header.
///
/// # Spring Security Equivalent
/// `BasicAuthenticationFilter`
///
/// Parses the `Authorization: Basic <base64(username:password)>` header.
#[cfg(feature = "http-basic")]
pub fn extract_basic_auth<F>(req: &ServiceRequest, verify: F) -> Option<User>
where
    F: FnOnce(&str, &str) -> Option<User>,
{
    let (username, password) = basic_credentials(req)?;
    verify(&username, &password)
}

/// Returns the username and password of an `Authorization: Basic` header.
///
/// Returns `None` when the header is missing, uses another scheme, or is not
/// valid base64 of UTF-8 `username:password`. Use it in an
/// [`AsyncAuthenticator`](crate::http::security::AsyncAuthenticator), which
/// must own the credentials before it awaits.
#[cfg(feature = "http-basic")]
pub fn basic_credentials(req: &ServiceRequest) -> Option<(String, String)> {
    let auth_header = req.headers().get(http::header::AUTHORIZATION)?;
    let auth_str = auth_header.to_str().ok()?;

    // Check for "Basic " prefix
    let credentials = auth_str.strip_prefix("Basic ")?;

    let decoded = decode_credentials(credentials);
    if decoded.is_none() {
        Report::failure(credential::PASSWORD, reason::MALFORMED).defer(req);
    }
    decoded
}

#[cfg(feature = "http-basic")]
fn decode_credentials(credentials: &str) -> Option<(String, String)> {
    // Decode base64
    let decoded = BASE64_STANDARD.decode(credentials).ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;

    // Split username:password
    let (username, password) = decoded_str.split_once(':')?;

    Some((username.to_string(), password.to_string()))
}

/// HTTP Basic Authentication configuration.
///
/// # Spring Security Equivalent
/// `HttpSecurity.httpBasic()`
///
/// Provides configuration for HTTP Basic authentication including
/// custom realm names and entry points.
#[cfg(feature = "http-basic")]
#[derive(Clone)]
pub struct HttpBasicConfig {
    realm: String,
}

#[cfg(feature = "http-basic")]
impl HttpBasicConfig {
    /// Creates a new HTTP Basic configuration with default realm "Restricted".
    pub fn new() -> Self {
        HttpBasicConfig {
            realm: "Restricted".to_string(),
        }
    }

    /// Sets the realm name for the WWW-Authenticate header.
    ///
    /// # Example
    /// ```ignore
    /// let config = HttpBasicConfig::new().realm("MyApplication");
    /// ```
    pub fn realm(mut self, realm: &str) -> Self {
        self.realm = realm.to_string();
        self
    }

    /// Creates the WWW-Authenticate header value.
    pub fn www_authenticate_header(&self) -> String {
        format!("Basic realm=\"{}\"", self.realm)
    }
}

#[cfg(feature = "http-basic")]
impl Default for HttpBasicConfig {
    fn default() -> Self {
        Self::new()
    }
}
