//! One-time token error type.

use derive_more::{Display, Error};

/// Errors of the one-time token code.
///
/// No message holds a token or a hash of one. Whatever the error, the caller
/// refuses the operation: a token that could not be saved is not sent, and
/// one that could not be taken does not log in.
#[derive(Debug, Display, Error)]
#[non_exhaustive]
pub enum OneTimeTokenError {
    /// The store holds as many entries as it may. Nothing was saved, and the
    /// entries it held are still there.
    #[display("one-time token store is full")]
    StoreFull,

    /// The store failed.
    ///
    /// The text is written by the store and ends up in logs: it must not
    /// hold a token, a hash or any other value of an entry.
    #[display("one-time token store error: {_0}")]
    Store(#[error(not(source))] String),

    /// The system clock could not be read, so nothing can be said about
    /// which entries have expired.
    #[display("system clock is not readable")]
    ClockUnavailable,

    /// The hash of the entry is not a SHA-256 in lowercase hex, which is
    /// what the text of a token would be if it were passed in place of its
    /// hash. Nothing was saved.
    #[display("one-time token entry has a hash that is not 64 lowercase hex characters")]
    InvalidHash,

    /// The entry had already expired when it was given to the store: the
    /// link would be dead when sent. Nothing was saved.
    #[display("one-time token entry has already expired")]
    AlreadyExpired,

    /// The token was not sent.
    ///
    /// The text is written by the
    /// [`OneTimeTokenDelivery`](super::OneTimeTokenDelivery) and ends up in
    /// logs: it must not hold the token or the link.
    #[display("one-time token delivery error: {_0}")]
    Delivery(#[error(not(source))] String),

    /// The token does not log in.
    ///
    /// The one answer of
    /// [`OneTimeTokenService::consume`](super::OneTimeTokenService::consume)
    /// to every refusal: an unknown, used or expired token, an account that
    /// is disabled or locked, a store that failed. Which one it was is in the
    /// audit log, and must not reach the client.
    #[display("one-time token refused")]
    Refused,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_fixed_texts() {
        assert_eq!(
            OneTimeTokenError::StoreFull.to_string(),
            "one-time token store is full"
        );
        assert_eq!(
            OneTimeTokenError::Store("connection lost".into()).to_string(),
            "one-time token store error: connection lost"
        );
        assert_eq!(
            OneTimeTokenError::ClockUnavailable.to_string(),
            "system clock is not readable"
        );
        assert_eq!(
            OneTimeTokenError::InvalidHash.to_string(),
            "one-time token entry has a hash that is not 64 lowercase hex characters"
        );
        assert_eq!(
            OneTimeTokenError::AlreadyExpired.to_string(),
            "one-time token entry has already expired"
        );
        assert_eq!(
            OneTimeTokenError::Delivery("relay refused".into()).to_string(),
            "one-time token delivery error: relay refused"
        );
        assert_eq!(
            OneTimeTokenError::Refused.to_string(),
            "one-time token refused"
        );
    }
}
