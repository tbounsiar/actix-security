//! What a store keeps of a one-time token.

use std::fmt;

use super::token::{hash_token_value, OneTimeToken};

/// Whether an entry that expires at `expires_at` has expired at `now`, both
/// in seconds since the Unix epoch. One rule for the entry and the stores.
pub(crate) fn has_expired(expires_at: u64, now: u64) -> bool {
    expires_at <= now
}

/// What a [`OneTimeTokenStore`](super::OneTimeTokenStore) keeps of a token:
/// its hash, the user it logs in and when it stops being accepted. Never the
/// token.
///
/// The three fields are a string, a string and an integer, so that a store
/// over SQL or Redis persists an entry without a conversion of its own. The
/// expiry is in seconds since the Unix epoch, like the `exp` of a JWT and
/// the expiry given to `RefreshTokenStore`.
///
/// The hash is left out of the `Debug` output: it is what a store is asked
/// for, and has no place in a log.
#[derive(Clone)]
pub struct OneTimeTokenEntry {
    token_hash: String,
    username: String,
    expires_at: u64,
}

impl OneTimeTokenEntry {
    /// The entry of a token that was just generated.
    ///
    /// `username` is the name the user store returned, so that one account
    /// is counted once whatever spelling was typed. `expires_at` is in
    /// seconds since the Unix epoch.
    pub fn for_token(token: &OneTimeToken, username: impl Into<String>, expires_at: u64) -> Self {
        Self::new(hash_token_value(token.value()), username, expires_at)
    }

    /// An entry from its stored parts, for a store that reads one back.
    ///
    /// `token_hash` is the value [`token_hash`](Self::token_hash) gave when
    /// the entry was saved. Never pass the text of a token here.
    pub fn new(
        token_hash: impl Into<String>,
        username: impl Into<String>,
        expires_at: u64,
    ) -> Self {
        Self {
            token_hash: token_hash.into(),
            username: username.into(),
            expires_at,
        }
    }

    /// SHA-256 of the text of the token, as 64 lowercase hex characters: the
    /// key of the entry in a store.
    pub fn token_hash(&self) -> &str {
        &self.token_hash
    }

    /// The user the token logs in.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// When the token stops being accepted, in seconds since the Unix epoch.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Whether the token is no longer accepted at `now`, in seconds since
    /// the Unix epoch. It is accepted until the second before
    /// [`expires_at`](Self::expires_at).
    pub fn is_expired_at(&self, now: u64) -> bool {
        has_expired(self.expires_at, now)
    }
}

impl fmt::Debug for OneTimeTokenEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeTokenEntry")
            .field("token_hash", &"[REDACTED]")
            .field("username", &self.username)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_of_a_token_holds_its_hash_and_not_the_token() {
        let token = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&token, "alice", 1_300);

        assert_eq!(entry.token_hash(), hash_token_value(token.value()));
        assert_ne!(entry.token_hash(), token.value());
        assert_eq!(entry.username(), "alice");
        assert_eq!(entry.expires_at(), 1_300);
    }

    #[test]
    fn entry_is_rebuilt_from_its_stored_parts() {
        let token = OneTimeToken::generate();
        let saved = OneTimeTokenEntry::for_token(&token, "alice", 1_300);

        let read = OneTimeTokenEntry::new(saved.token_hash(), saved.username(), saved.expires_at());

        assert_eq!(read.token_hash(), saved.token_hash());
        assert_eq!(read.username(), "alice");
        assert_eq!(read.expires_at(), 1_300);
    }

    #[test]
    fn entry_expires_at_its_expiry_second() {
        let entry = OneTimeTokenEntry::new("hash", "alice", 1_300);

        assert!(!entry.is_expired_at(0));
        assert!(!entry.is_expired_at(1_299));
        assert!(entry.is_expired_at(1_300));
        assert!(entry.is_expired_at(u64::MAX));
    }

    #[test]
    fn debug_shows_neither_the_token_nor_the_hash() {
        let token = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&token, "alice", 1_300);

        let debug = format!("{entry:?} {entry:#?}");

        assert!(!debug.contains(token.value()));
        assert!(!debug.contains(entry.token_hash()));
        assert!(debug.contains("alice"));
        assert!(debug.contains("1300"));
    }
}
