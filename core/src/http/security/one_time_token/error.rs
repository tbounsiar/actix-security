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
    }
}
