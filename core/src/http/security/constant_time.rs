//! Constant-time comparison of secrets.
//!
//! Every comparison of a token, signature, API key or password in this crate
//! goes through [`constant_time_eq`] so that the time taken does not depend on
//! how many leading bytes match.
//!
//! ```ignore
//! use actix_security_core::http::security::constant_time::constant_time_eq;
//!
//! assert!(constant_time_eq(b"token", b"token"));
//! assert!(!constant_time_eq(b"token", b"tokem"));
//! ```
//!
//! # Spring Security Comparison
//! Equivalent to `MessageDigest.isEqual` as used by Spring's
//! `CsrfTokenRepository` and `TokenBasedRememberMeServices`.

use subtle::ConstantTimeEq;

/// Compares two byte strings in constant time.
///
/// Inputs of different lengths compare unequal; the length check itself is
/// not hidden, which is standard practice (the length of a token is not a
/// secret).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Compares two strings in constant time. See [`constant_time_eq`].
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_inputs_match() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(constant_time_eq_str("", ""));
    }

    #[test]
    fn different_inputs_do_not_match() {
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq_str("abc", "abcd"));
    }
}
