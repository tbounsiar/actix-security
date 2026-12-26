//! Origin validation for Cross-Site WebSocket Hijacking (CSWSH) prevention.
//!
//! # Cross-Site WebSocket Hijacking (CSWSH)
//!
//! CSWSH is an attack where a malicious website establishes a WebSocket connection
//! to your server using the victim's browser. Since browsers automatically include
//! cookies with WebSocket requests, the attacker can hijack authenticated sessions.
//!
//! ## Attack Scenario
//!
//! ```text
//! 1. User logs into https://yourapp.com (session cookie set)
//! 2. User visits https://evil.com
//! 3. evil.com runs: new WebSocket('wss://yourapp.com/ws')
//! 4. Browser includes yourapp.com cookies with the request!
//! 5. Without origin validation, attacker has authenticated WebSocket
//! ```
//!
//! ## Prevention
//!
//! Validate the `Origin` header to ensure WebSocket connections only come from
//! trusted origins (your own domains).
//!
//! # Matching Rules
//!
//! An origin is parsed into scheme, host and port (lowercased, default ports
//! 80 and 443 dropped). Anything that does not parse, including the literal
//! `null` origin, is rejected.
//!
//! - `https://myapp.com` matches that scheme, host and port exactly.
//! - `https://*.myapp.com` matches `myapp.com` and any subdomain of it, over
//!   `https` only. `*.myapp.com` without a scheme accepts `https` and `wss`.
//!   `evilmyapp.com` and `myapp.com.evil.com` never match.
//! - `http://localhost:*` matches `http://localhost` on any port.
//!
//! # Usage
//!
//! ```ignore
//! use actix_security::http::security::websocket::OriginValidator;
//!
//! // Create validator with allowed origins
//! let validator = OriginValidator::new(&["https://myapp.com", "https://admin.myapp.com"]);
//!
//! // Validate a request
//! validator.validate(&req)?;
//!
//! // Or use the builder pattern
//! let validator = OriginValidator::builder()
//!     .allow("https://myapp.com")
//!     .allow("https://admin.myapp.com")
//!     .allow_localhost_in_dev(true)
//!     .build();
//! ```

use actix_web::HttpRequest;

use super::error::WebSocketSecurityError;
use crate::http::security::report::{Event, Report};

/// A parsed `Origin` value: lowercased scheme and host, explicit non-default port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedOrigin {
    scheme: String,
    host: String,
    port: Option<u16>,
}

/// Port of an allowed origin pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortRule {
    /// Only the default port of the scheme (no explicit port).
    Default,
    /// Exactly this port.
    Exact(u16),
    /// Any port (`:*` suffix).
    Any,
}

impl PortRule {
    fn matches(&self, port: Option<u16>) -> bool {
        match self {
            PortRule::Default => port.is_none(),
            PortRule::Exact(expected) => port == Some(*expected),
            PortRule::Any => true,
        }
    }
}

/// One entry of the allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AllowedOrigin {
    /// Exact scheme and host; the port follows `port`.
    Host {
        scheme: String,
        host: String,
        port: PortRule,
    },
    /// `domain` or any subdomain of it. `scheme` of `None` means `https` or `wss`.
    Subdomains {
        scheme: Option<String>,
        domain: String,
        port: PortRule,
    },
}

/// Default port of a scheme, used to drop explicit `:80` / `:443`.
fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// Split `host[:port]` into its parts, handling bracketed IPv6 literals.
///
/// Returns `None` when the host is empty or the port is not a valid number.
/// The port string is returned raw so that patterns can recognise `*`.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &authority[..end + 2];
        return match &rest[end + 1..] {
            "" => Some((host, None)),
            tail => Some((host, Some(tail.strip_prefix(':')?))),
        };
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            if host.is_empty() {
                None
            } else {
                Some((host, Some(port)))
            }
        }
        Some(_) => None,
        None => Some((authority, None)),
    }
}

/// Parse an `Origin` header value. Any deviation from `scheme://host[:port]`
/// yields `None`, so malformed values and `null` are denied.
fn parse_origin(value: &str) -> Option<ParsedOrigin> {
    let value = value.trim().trim_end_matches('/').to_ascii_lowercase();
    let (scheme, authority) = value.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    if authority
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@' | '\\') || c.is_whitespace())
    {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok()?),
        None => None,
    };
    let port = if port == default_port(scheme) {
        None
    } else {
        port
    };
    Some(ParsedOrigin {
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
    })
}

/// Parse an allowlist entry. Unparseable entries yield `None` and never match.
fn parse_allowed_or_panic(entry: &str) -> AllowedOrigin {
    parse_allowed(entry).unwrap_or_else(|| {
        panic!("invalid allowed origin {entry:?}: expected scheme://host[:port] or *.domain")
    })
}

fn parse_allowed(pattern: &str) -> Option<AllowedOrigin> {
    let pattern = pattern.trim().trim_end_matches('/').to_ascii_lowercase();
    let (scheme, authority) = match pattern.split_once("://") {
        Some((scheme, authority)) => (Some(scheme.to_string()), authority),
        None => (None, pattern.as_str()),
    };
    if let Some(scheme) = &scheme {
        if scheme.is_empty() {
            return None;
        }
    }
    if authority
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@' | '\\') || c.is_whitespace())
    {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    let port = match port {
        None => PortRule::Default,
        Some("*") => PortRule::Any,
        Some(p) => {
            let p = p.parse::<u16>().ok()?;
            if scheme.as_deref().and_then(default_port) == Some(p) {
                PortRule::Default
            } else {
                PortRule::Exact(p)
            }
        }
    };
    if let Some(domain) = host.strip_prefix("*.") {
        if domain.is_empty() || domain.contains('*') {
            return None;
        }
        return Some(AllowedOrigin::Subdomains {
            scheme,
            domain: domain.to_string(),
            port,
        });
    }
    if host.contains('*') {
        return None;
    }
    Some(AllowedOrigin::Host {
        scheme: scheme?,
        host: host.to_string(),
        port,
    })
}

impl AllowedOrigin {
    fn matches(&self, origin: &ParsedOrigin) -> bool {
        match self {
            AllowedOrigin::Host { scheme, host, port } => {
                *scheme == origin.scheme && *host == origin.host && port.matches(origin.port)
            }
            AllowedOrigin::Subdomains {
                scheme,
                domain,
                port,
            } => {
                let scheme_ok = match scheme {
                    Some(s) => *s == origin.scheme,
                    None => origin.scheme == "https" || origin.scheme == "wss",
                };
                let host_ok = origin.host == *domain
                    || origin
                        .host
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'));
                scheme_ok && host_ok && port.matches(origin.port)
            }
        }
    }
}

/// Validates the Origin header of WebSocket upgrade requests.
///
/// A validator with an empty allowlist (the [`Default`] and
/// [`deny_all`](Self::deny_all)) rejects every origin.
///
/// # Spring Security Equivalent
/// Spring's `StompSubProtocolErrorHandler` combined with `AllowedOriginPatterns`
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::websocket::OriginValidator;
///
/// let validator = OriginValidator::new(&["https://myapp.com"]);
///
/// #[get("/ws")]
/// async fn ws_handler(req: HttpRequest) -> Result<HttpResponse, Error> {
///     validator.validate(&req)?;
///     // ... upgrade to WebSocket
/// }
/// ```
#[derive(Debug, Clone, Default)]
pub struct OriginValidator {
    /// Parsed allowlist; entries that failed to parse are dropped.
    allowed_origins: Vec<AllowedOrigin>,
    /// Allow any origin (dangerous - only for development)
    allow_any: bool,
    /// Allow missing origin header (not recommended)
    allow_missing: bool,
}

impl OriginValidator {
    /// Creates a new OriginValidator with the specified allowed origins.
    ///
    /// Entries are exact origins (`https://myapp.com`, `https://myapp.com:8443`)
    /// or subdomain patterns (`*.myapp.com`, `https://*.myapp.com`); see the
    /// module documentation for the matching rules. An entry that does not
    /// parse is ignored and never matches.
    ///
    /// # Example
    /// ```ignore
    /// let validator = OriginValidator::new(&["https://myapp.com", "https://api.myapp.com"]);
    /// ```
    ///
    /// # Panics
    /// Panics when an entry is not an origin (`scheme://host[:port]`) or a
    /// `*.domain` pattern, so a typo cannot silently deny every client.
    pub fn new(origins: &[&str]) -> Self {
        Self {
            allowed_origins: origins.iter().map(|s| parse_allowed_or_panic(s)).collect(),
            allow_any: false,
            allow_missing: false,
        }
    }

    /// Creates a validator that rejects every origin, including a missing one.
    ///
    /// This is the default used by `WebSocketSecurityConfig::new()`.
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Creates a builder for more complex configuration.
    pub fn builder() -> OriginValidatorBuilder {
        OriginValidatorBuilder::default()
    }

    /// Creates a validator that allows any origin, including a missing one.
    ///
    /// # Security
    /// This disables CSWSH protection entirely: any website can open an
    /// authenticated WebSocket with the victim's cookies. Use it only for
    /// local development or for endpoints that carry no ambient credentials.
    pub fn allow_any() -> Self {
        Self {
            allowed_origins: Vec::new(),
            allow_any: true,
            allow_missing: true,
        }
    }

    /// Validates the Origin header of the request.
    ///
    /// # Errors
    /// - `WebSocketSecurityError::MissingOrigin` - If Origin header is missing and `allow_missing` is false
    /// - `WebSocketSecurityError::InvalidOrigin` - If Origin is not in the allowed list
    pub fn validate(&self, req: &HttpRequest) -> Result<(), WebSocketSecurityError> {
        if self.allow_any {
            return Ok(());
        }

        let origin = req
            .headers()
            .get("origin")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        match origin {
            Some(origin) => {
                if self.is_allowed(&origin) {
                    Ok(())
                } else {
                    Report::new(Event::WebSocketOriginRejected)
                        .reason("origin_not_allowed")
                        .untrusted("origin", &origin)
                        .user_of(req)
                        .request(req)
                        .emit();
                    Err(WebSocketSecurityError::InvalidOrigin { origin })
                }
            }
            None => {
                if self.allow_missing {
                    Ok(())
                } else {
                    Report::new(Event::WebSocketOriginRejected)
                        .reason("origin_missing")
                        .user_of(req)
                        .request(req)
                        .emit();
                    Err(WebSocketSecurityError::MissingOrigin)
                }
            }
        }
    }

    /// Checks if the given origin is in the allowed list.
    fn is_allowed(&self, origin: &str) -> bool {
        match parse_origin(origin) {
            Some(parsed) => self.allowed_origins.iter().any(|a| a.matches(&parsed)),
            None => false,
        }
    }
}

/// Builder for `OriginValidator`.
#[derive(Debug, Clone, Default)]
pub struct OriginValidatorBuilder {
    allowed_origins: Vec<String>,
    allow_any: bool,
    allow_missing: bool,
    allow_localhost_in_dev: bool,
}

impl OriginValidatorBuilder {
    /// Adds an allowed origin.
    ///
    /// # Example
    /// ```ignore
    /// let validator = OriginValidator::builder()
    ///     .allow("https://myapp.com")
    ///     .allow("https://admin.myapp.com")
    ///     .build();
    /// ```
    pub fn allow(mut self, origin: &str) -> Self {
        self.allowed_origins.push(origin.to_string());
        self
    }

    /// Adds multiple allowed origins.
    pub fn allow_all(mut self, origins: &[&str]) -> Self {
        self.allowed_origins
            .extend(origins.iter().map(|s| s.to_string()));
        self
    }

    /// Adds a wildcard pattern for subdomains.
    ///
    /// `*.myapp.com` matches `myapp.com` and every subdomain over `https` or
    /// `wss`; `https://*.myapp.com` pins the scheme. A pattern without the
    /// `*.` prefix gets one.
    ///
    /// # Example
    /// ```ignore
    /// let validator = OriginValidator::builder()
    ///     .allow_subdomain_pattern("*.myapp.com")  // Matches api.myapp.com, admin.myapp.com, etc.
    ///     .build();
    /// ```
    pub fn allow_subdomain_pattern(mut self, pattern: &str) -> Self {
        let (scheme, host) = match pattern.split_once("://") {
            Some((scheme, host)) => (Some(scheme), host),
            None => (None, pattern),
        };
        let host = if host.starts_with("*.") {
            host.to_string()
        } else {
            format!("*.{}", host)
        };
        self.allowed_origins.push(match scheme {
            Some(scheme) => format!("{}://{}", scheme, host),
            None => host,
        });
        self
    }

    /// Allows any origin.
    ///
    /// # Security
    /// This disables origin checking entirely. Only use for development or
    /// when you have other security measures in place.
    pub fn allow_any(mut self) -> Self {
        self.allow_any = true;
        self
    }

    /// Allows requests without an Origin header.
    ///
    /// # Warning
    /// Browsers always send an Origin header with WebSocket requests.
    /// Missing Origin usually indicates a non-browser client.
    pub fn allow_missing(mut self) -> Self {
        self.allow_missing = true;
        self
    }

    /// Allows localhost origins in debug builds.
    ///
    /// This adds `http://localhost:*` and `http://127.0.0.1:*` (any port) to
    /// the allowed origins only when compiled in debug mode.
    pub fn allow_localhost_in_dev(mut self, allow: bool) -> Self {
        self.allow_localhost_in_dev = allow;
        self
    }

    /// Builds the `OriginValidator`.
    pub fn build(mut self) -> OriginValidator {
        #[cfg(debug_assertions)]
        if self.allow_localhost_in_dev {
            self.allowed_origins.push("http://localhost:*".to_string());
            self.allowed_origins.push("http://127.0.0.1:*".to_string());
        }

        OriginValidator {
            allowed_origins: self
                .allowed_origins
                .iter()
                .map(|s| parse_allowed_or_panic(s))
                .collect(),
            allow_any: self.allow_any,
            allow_missing: self.allow_missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn request(origin: &str) -> HttpRequest {
        TestRequest::default()
            .insert_header(("origin", origin))
            .to_http_request()
    }

    fn assert_allowed(validator: &OriginValidator, origins: &[&str]) {
        for origin in origins {
            assert!(
                validator.validate(&request(origin)).is_ok(),
                "{origin} should be allowed"
            );
        }
    }

    fn assert_denied(validator: &OriginValidator, origins: &[&str]) {
        for origin in origins {
            assert!(
                matches!(
                    validator.validate(&request(origin)),
                    Err(WebSocketSecurityError::InvalidOrigin { .. })
                ),
                "{origin} should be denied"
            );
        }
    }

    #[test]
    fn test_parse_origin() {
        assert_eq!(
            parse_origin("HTTPS://MyApp.com:443/"),
            Some(ParsedOrigin {
                scheme: "https".into(),
                host: "myapp.com".into(),
                port: None,
            })
        );
        assert_eq!(
            parse_origin("http://localhost:8080"),
            Some(ParsedOrigin {
                scheme: "http".into(),
                host: "localhost".into(),
                port: Some(8080),
            })
        );
        assert_eq!(
            parse_origin("ws://[::1]:3000"),
            Some(ParsedOrigin {
                scheme: "ws".into(),
                host: "[::1]".into(),
                port: Some(3000),
            })
        );
        assert_eq!(
            parse_origin("http://[::1]").map(|o| o.host),
            Some("[::1]".into())
        );
        for bad in [
            "null",
            "",
            "myapp.com",
            "https://",
            "://myapp.com",
            "https://myapp.com:abc",
            "https://myapp.com:70000",
            "https://myapp.com/path",
            "https://user@myapp.com",
            "https://myapp.com?x",
            "https://my app.com",
            "https://[::1",
            "https://[::1]x",
            "http://:8080",
        ] {
            assert_eq!(parse_origin(bad), None, "{bad} should not parse");
        }
    }

    #[test]
    fn test_parse_allowed() {
        assert_eq!(
            parse_allowed("https://myapp.com:443/"),
            Some(AllowedOrigin::Host {
                scheme: "https".into(),
                host: "myapp.com".into(),
                port: PortRule::Default,
            })
        );
        assert_eq!(
            parse_allowed("http://localhost:*"),
            Some(AllowedOrigin::Host {
                scheme: "http".into(),
                host: "localhost".into(),
                port: PortRule::Any,
            })
        );
        assert_eq!(
            parse_allowed("*.myapp.com"),
            Some(AllowedOrigin::Subdomains {
                scheme: None,
                domain: "myapp.com".into(),
                port: PortRule::Default,
            })
        );
        assert_eq!(
            parse_allowed("wss://*.myapp.com:8443"),
            Some(AllowedOrigin::Subdomains {
                scheme: Some("wss".into()),
                domain: "myapp.com".into(),
                port: PortRule::Exact(8443),
            })
        );
        for bad in [
            "myapp.com",
            "*",
            "*.",
            "https://*",
            "https://*myapp.com",
            "https://a.*.com",
            "https://myapp.com/x",
        ] {
            assert_eq!(parse_allowed(bad), None, "{bad} should not parse");
        }
    }

    #[test]
    fn test_exact_origin_match() {
        let validator = OriginValidator::new(&["https://myapp.com"]);
        assert_allowed(&validator, &["https://myapp.com", "https://myapp.com:443"]);
    }

    #[test]
    fn test_exact_origin_requires_same_scheme_and_port() {
        let validator = OriginValidator::new(&["https://myapp.com"]);
        assert_denied(
            &validator,
            &[
                "http://myapp.com",
                "ws://myapp.com",
                "https://myapp.com:8443",
                "https://myapp.com.evil.com",
                "https://evilmyapp.com",
                "https://api.myapp.com",
            ],
        );

        let validator = OriginValidator::new(&["http://localhost:8080"]);
        assert_allowed(&validator, &["http://localhost:8080"]);
        assert_denied(
            &validator,
            &[
                "http://localhost",
                "http://localhost:80",
                "http://localhost:3000",
            ],
        );
    }

    #[test]
    fn test_origin_case_insensitive() {
        let validator = OriginValidator::new(&["https://MyApp.com"]);
        assert_allowed(&validator, &["https://MYAPP.COM", "HTTPS://myapp.com"]);
    }

    #[test]
    fn test_invalid_origin() {
        let validator = OriginValidator::new(&["https://myapp.com"]);

        let result = validator.validate(&request("https://evil.com"));
        assert!(matches!(
            result,
            Err(WebSocketSecurityError::InvalidOrigin { origin }) if origin == "https://evil.com"
        ));
    }

    #[test]
    fn test_null_and_malformed_origins_denied() {
        let validator = OriginValidator::builder()
            .allow("https://myapp.com")
            .allow_subdomain_pattern("*.myapp.com")
            .allow_localhost_in_dev(true)
            .build();
        assert_denied(
            &validator,
            &[
                "null",
                "",
                "myapp.com",
                "https://myapp.com/path",
                "https://myapp.com@evil.com",
                "https://myapp.com:bad",
            ],
        );
    }

    #[test]
    fn test_missing_origin_rejected() {
        let validator = OriginValidator::new(&["https://myapp.com"]);

        let req = TestRequest::default().to_http_request();

        assert!(matches!(
            validator.validate(&req),
            Err(WebSocketSecurityError::MissingOrigin)
        ));
    }

    #[test]
    fn test_missing_origin_allowed() {
        let validator = OriginValidator::builder()
            .allow("https://myapp.com")
            .allow_missing()
            .build();

        let req = TestRequest::default().to_http_request();

        assert!(validator.validate(&req).is_ok());
    }

    #[test]
    fn test_deny_all() {
        for validator in [
            OriginValidator::deny_all(),
            OriginValidator::default(),
            OriginValidator::new(&[]),
        ] {
            assert_denied(&validator, &["https://myapp.com", "http://localhost"]);
            assert!(matches!(
                validator.validate(&TestRequest::default().to_http_request()),
                Err(WebSocketSecurityError::MissingOrigin)
            ));
        }
    }

    #[test]
    fn test_allow_any() {
        let validator = OriginValidator::allow_any();
        assert_allowed(&validator, &["https://any-origin.com", "null"]);
        assert!(validator
            .validate(&TestRequest::default().to_http_request())
            .is_ok());
    }

    #[test]
    fn test_wildcard_subdomain() {
        let validator = OriginValidator::builder()
            .allow_subdomain_pattern("*.myapp.com")
            .build();

        assert_allowed(
            &validator,
            &[
                "https://api.myapp.com",
                "https://admin.myapp.com",
                "https://deep.nested.myapp.com",
                "https://myapp.com",
                "wss://api.myapp.com",
                "https://API.MYAPP.COM",
            ],
        );
        assert_denied(
            &validator,
            &[
                "https://evil.com",
                "https://evilmyapp.com",
                "https://myapp.com.evil.com",
                "https://api.myapp.com.evil.com",
                "http://api.myapp.com",
                "ws://api.myapp.com",
                "https://api.myapp.com:8443",
                "null",
            ],
        );
    }

    #[test]
    fn test_wildcard_subdomain_with_scheme() {
        let validator = OriginValidator::builder()
            .allow_subdomain_pattern("http://*.myapp.com")
            .build();

        assert_allowed(&validator, &["http://api.myapp.com", "http://myapp.com"]);
        assert_denied(
            &validator,
            &[
                "https://api.myapp.com",
                "http://evilmyapp.com",
                "http://myapp.com.evil.com",
            ],
        );

        let validator = OriginValidator::new(&["https://*.myapp.com:8443"]);
        assert_allowed(&validator, &["https://api.myapp.com:8443"]);
        assert_denied(
            &validator,
            &["https://api.myapp.com", "http://api.myapp.com:8443"],
        );
    }

    #[test]
    fn test_subdomain_pattern_prefix_added() {
        let validator = OriginValidator::builder()
            .allow_subdomain_pattern("myapp.com")
            .allow_subdomain_pattern("https://other.com")
            .build();
        assert_allowed(
            &validator,
            &["https://api.myapp.com", "https://api.other.com"],
        );
        assert_denied(
            &validator,
            &["https://evilmyapp.com", "http://api.other.com"],
        );
    }

    #[test]
    fn test_port_wildcard() {
        let validator = OriginValidator::new(&["http://localhost:*"]);
        assert_allowed(
            &validator,
            &[
                "http://localhost",
                "http://localhost:80",
                "http://localhost:3000",
                "http://localhost:8080",
            ],
        );
        assert_denied(
            &validator,
            &[
                "https://localhost:3000",
                "http://localhost.evil.com:3000",
                "http://127.0.0.1:3000",
            ],
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn test_allow_localhost_in_dev() {
        let validator = OriginValidator::builder()
            .allow("https://myapp.com")
            .allow_localhost_in_dev(true)
            .build();
        assert_allowed(
            &validator,
            &[
                "http://localhost",
                "http://localhost:3000",
                "http://127.0.0.1:5173",
            ],
        );
        assert_denied(
            &validator,
            &["https://localhost:3000", "http://localhost.evil.com"],
        );

        let validator = OriginValidator::builder()
            .allow("https://myapp.com")
            .allow_localhost_in_dev(false)
            .build();
        assert_denied(&validator, &["http://localhost:3000"]);
    }

    #[test]
    fn test_multiple_allowed_origins() {
        let validator = OriginValidator::builder()
            .allow("https://myapp.com")
            .allow("https://api.myapp.com")
            .allow("https://admin.myapp.com")
            .build();

        assert_allowed(
            &validator,
            &[
                "https://myapp.com",
                "https://api.myapp.com",
                "https://admin.myapp.com",
            ],
        );
        assert_denied(&validator, &["https://other.myapp.com"]);
    }

    #[test]
    fn test_trailing_slash_normalization() {
        let validator = OriginValidator::new(&["https://myapp.com/"]);
        assert_allowed(&validator, &["https://myapp.com", "https://myapp.com/"]);
    }

    #[test]
    #[should_panic(expected = "invalid allowed origin")]
    fn test_unparseable_allowlist_entry_panics() {
        let _ = OriginValidator::new(&["myapp.com"]);
    }

    #[test]
    #[should_panic(expected = "invalid allowed origin")]
    fn test_wildcard_without_domain_panics() {
        let _ = OriginValidator::new(&["https://*"]);
    }

    #[test]
    fn test_ipv6_origin() {
        let validator = OriginValidator::new(&["http://[::1]:*", "https://[2001:db8::1]"]);
        assert_allowed(
            &validator,
            &["http://[::1]:3000", "http://[::1]", "https://[2001:db8::1]"],
        );
        assert_denied(&validator, &["https://[::1]:3000", "https://[2001:db8::2]"]);
    }
}
