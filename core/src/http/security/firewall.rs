//! Request firewall: rejects requests whose path cannot be matched safely.
//!
//! The authorizer compares its rules against the decoded request path, but a
//! client controls how that path is encoded. This module rejects the encodings
//! that would let a path mean one thing to the router and another to the
//! authorization rules (encoded slashes, encoded dots, double slashes,
//! backslashes, null bytes, encoded percent signs, raw or percent-encoded
//! control characters and path traversal).
//!
//! The security middleware applies [`check_path`] before authentication, so
//! every request reaching an authorizer or a handler has a canonical path.
//!
//! ```ignore
//! use actix_security_core::http::security::firewall::check_path;
//!
//! assert!(check_path("/admin/users").is_ok());
//! assert!(check_path("/admin/%2e%2e/users").is_err());
//! assert!(check_path("/admin//users").is_err());
//! ```
//!
//! # Spring Security Comparison
//! The counterpart of `StrictHttpFirewall` for the request path: a rejected
//! request gets `400 Bad Request` before any security processing. The checks
//! are not the same list. A semicolon is accepted: Actix has no path
//! parameters, so `/admin;x` is neither routed nor matched as `/admin`. The
//! HTTP method, header and host name checks of `StrictHttpFirewall` have no
//! counterpart here.

use actix_web::http::StatusCode;
use actix_web::{HttpResponse, ResponseError};
use derive_more::{Display, Error};

/// Reason a request path was rejected.
#[derive(Debug, Display, Error, Clone, PartialEq, Eq)]
pub enum FirewallError {
    /// The path contains a percent-encoded character that would change its meaning once decoded.
    #[display("request path contains a forbidden encoded sequence")]
    ForbiddenEncodedSequence,
    /// The path contains `//`, `/./`, `/../`, a backslash or a trailing `/.`.
    #[display("request path is not normalized")]
    NotNormalized,
    /// The path contains a control character, raw or percent-encoded (`%0A`, `%7F`...).
    #[display("request path contains a control character")]
    ControlCharacter,
}

impl FirewallError {
    /// The reason written in the audit log.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            FirewallError::ForbiddenEncodedSequence => "forbidden_encoded_sequence",
            FirewallError::NotNormalized => "path_not_normalized",
            FirewallError::ControlCharacter => "control_character",
        }
    }
}

impl ResponseError for FirewallError {
    fn status_code(&self) -> StatusCode {
        StatusCode::BAD_REQUEST
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::BadRequest().finish()
    }
}

/// Percent-encoded sequences that must never appear in a raw request path.
///
/// `%2e` (dot), `%2f` (slash) and `%5c` (backslash) would survive the router's
/// decoding or change path semantics; `%25` (percent) allows double encoding;
/// `%00` is a null byte.
const FORBIDDEN_ENCODED: [&str; 5] = ["2e", "2f", "5c", "25", "00"];

/// Checks a raw (undecoded) request path.
///
/// Returns an error when the path contains a forbidden encoded sequence, is
/// not normalized, or contains control characters.
pub fn check_path(raw_path: &str) -> Result<(), FirewallError> {
    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(FirewallError::ControlCharacter);
    }
    if raw_path.contains('\\') {
        return Err(FirewallError::NotNormalized);
    }

    let bytes = raw_path.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'%' {
            continue;
        }
        let Some(hex) = raw_path.get(i + 1..i + 3) else {
            // A trailing lone `%` is a malformed escape.
            return Err(FirewallError::ForbiddenEncodedSequence);
        };
        if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(FirewallError::ForbiddenEncodedSequence);
        }
        let lower = hex.to_ascii_lowercase();
        if FORBIDDEN_ENCODED.contains(&lower.as_str()) {
            return Err(FirewallError::ForbiddenEncodedSequence);
        }
        // The router decodes these, so they would reach the rule regexes and
        // the audit log as raw control characters.
        let decoded =
            u8::from_str_radix(hex, 16).map_err(|_| FirewallError::ForbiddenEncodedSequence)?;
        if decoded < 0x20 || decoded == 0x7f {
            return Err(FirewallError::ControlCharacter);
        }
    }

    if raw_path.contains("//")
        || raw_path.contains("/./")
        || raw_path.contains("/../")
        || raw_path.ends_with("/.")
        || raw_path.ends_with("/..")
        || raw_path.starts_with("./")
        || raw_path.starts_with("../")
    {
        return Err(FirewallError::NotNormalized);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_paths() {
        for p in [
            "/",
            "/admin",
            "/admin/users/42",
            "/a-b_c.d~e",
            "/caf%C3%A9",
            "/x%20y",
        ] {
            assert_eq!(check_path(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn rejects_encoded_special_characters() {
        for p in [
            "/admin%2Fusers",
            "/admin%2fusers",
            "/%2e%2e/admin",
            "/%2E%2E/admin",
            "/admin%5c",
            "/admin%25",
            "/admin%00",
            "/admin%",
            "/admin%zz",
        ] {
            let got = check_path(p);
            assert!(got.is_err(), "{p} should be rejected, got {got:?}");
        }
    }

    #[test]
    fn rejects_non_normalized_paths() {
        for p in [
            "//admin",
            "/admin//users",
            "/admin/./users",
            "/admin/../users",
            "/admin/.",
            "/admin/..",
            "/admin\\users",
            "../admin",
        ] {
            assert_eq!(check_path(p), Err(FirewallError::NotNormalized), "{p}");
        }
    }

    #[test]
    fn rejects_percent_encoded_control_characters() {
        for p in [
            "/admin/x%0a",
            "/admin/x%0A",
            "/admin/x%0d",
            "/admin/x%0D",
            "/admin/x%09",
            "/admin/%01x",
            "/admin/x%1f",
            "/admin/x%1F",
            "/admin/x%7f",
            "/admin/x%7F",
        ] {
            assert_eq!(check_path(p), Err(FirewallError::ControlCharacter), "{p}");
        }
        // bytes around the control ranges stay allowed
        for p in ["/x%20", "/x%7e", "/x%7E", "/x%80"] {
            assert_eq!(check_path(p), Ok(()), "{p}");
        }
    }

    #[test]
    fn rejects_control_characters() {
        assert_eq!(check_path("/admin\n"), Err(FirewallError::ControlCharacter));
        assert_eq!(
            check_path("/ad\x7fmin"),
            Err(FirewallError::ControlCharacter)
        );
    }
}
