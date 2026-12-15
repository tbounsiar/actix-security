//! Resource server error types.

use derive_more::{Display, Error};

/// Errors raised while validating a bearer token against a JWK Set.
///
/// Messages are deliberately generic: they never include the token, the
/// claims or which check failed, so they are safe to log.
#[derive(Debug, Display, Error, Clone, PartialEq, Eq)]
pub enum ResourceServerError {
    /// The configuration is unusable (bad URI, forbidden algorithm...).
    #[display("resource server misconfigured: {_0}")]
    Configuration(#[error(not(source))] String),

    /// The token is malformed, expired, not yet valid, signed with a
    /// disallowed algorithm, or fails signature or claim checks.
    #[display("invalid bearer token")]
    InvalidToken,

    /// No key in the JWK Set matches the token, even after a refresh.
    #[display("no matching key in the JWK Set")]
    UnknownKey,

    /// The JWK Set could not be fetched or parsed and no cached key matches.
    #[display("JWK Set unavailable")]
    JwksUnavailable,
}
