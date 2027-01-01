//! The one-time token and its hash.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Number of random bytes in a token: 256 bits.
const TOKEN_BYTES: usize = 32;

/// A one-time token: the secret sent to the user.
///
/// 32 bytes from the thread CSPRNG, encoded as 43 base64url characters
/// without padding, so it fits in a URL as it is.
///
/// [`value`](Self::value) is the only way to the text. `Debug` is redacted
/// and there is no `Display`, so a token does not reach a log through
/// `{:?}` or `{}`. It cannot be cloned or compared either: the one copy goes
/// to the user, and the store keeps a hash
/// ([`OneTimeTokenEntry::for_token`](super::OneTimeTokenEntry::for_token)).
pub struct OneTimeToken {
    value: String,
}

impl OneTimeToken {
    /// Generate a new token.
    pub fn generate() -> Self {
        let mut bytes = [0u8; TOKEN_BYTES];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self {
            value: URL_SAFE_NO_PAD.encode(bytes),
        }
    }

    /// The text of the token, to put in the link sent to the user.
    ///
    /// Do not log it and do not store it.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for OneTimeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OneTimeToken([REDACTED])")
    }
}

/// SHA-256 of the text of a token, as 64 lowercase hex characters: what a
/// store keeps and is asked for.
///
/// Not a password hash, on purpose: a token is 256 random bits, so there is
/// nothing to guess and no need to slow a guesser down.
pub(crate) fn hash_token_value(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let mut hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hash.push_str(&format!("{byte:02x}"));
    }
    hash
}

/// Whether `text` has the shape of a token: 43 base64url characters. Anything
/// else was not generated here, whatever a store says.
pub(crate) fn is_token_text(text: &str) -> bool {
    // 32 bytes in base64 without padding.
    text.len() == 43
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `hash` has the shape [`hash_token_value`] gives: 64 lowercase hex
/// characters. The text of a token, 43 characters, does not.
pub(crate) fn is_token_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn token_is_32_random_bytes_in_base64url() {
        let token = OneTimeToken::generate();

        assert_eq!(token.value().len(), 43);
        assert!(token
            .value()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(
            URL_SAFE_NO_PAD.decode(token.value()).unwrap().len(),
            TOKEN_BYTES
        );
    }

    #[test]
    fn tokens_are_distinct() {
        let values: HashSet<String> = (0..1_000)
            .map(|_| OneTimeToken::generate().value().to_string())
            .collect();
        assert_eq!(values.len(), 1_000);
    }

    #[test]
    fn debug_does_not_show_the_token() {
        let token = OneTimeToken::generate();

        assert_eq!(format!("{token:?}"), "OneTimeToken([REDACTED])");
        assert!(!format!("{token:#?}").contains(token.value()));
        assert!(!format!("{:?}", Some(&token)).contains(token.value()));
    }

    #[test]
    fn token_has_no_display() {
        // Resolves only while `OneTimeToken` has one of the two impls below,
        // the one without `Display`: with a `Display` impl the call is
        // ambiguous and this test stops compiling.
        trait NotDisplay<Marker> {
            fn check() {}
        }
        impl<T: ?Sized> NotDisplay<()> for T {}
        impl<T: ?Sized + fmt::Display> NotDisplay<u8> for T {}

        <OneTimeToken as NotDisplay<_>>::check();
    }

    #[test]
    fn hash_is_sha256_in_lowercase_hex() {
        assert_eq!(
            hash_token_value("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hash_does_not_hold_the_token() {
        let token = OneTimeToken::generate();
        let hash = hash_token_value(token.value());

        assert_eq!(hash.len(), 64);
        assert_ne!(hash, token.value());
        assert!(!hash.contains(token.value()));
        assert_eq!(hash, hash_token_value(token.value()));
        assert_ne!(hash, hash_token_value(OneTimeToken::generate().value()));
    }

    #[test]
    fn only_43_base64url_characters_have_the_shape_of_a_token() {
        let token = OneTimeToken::generate();
        let value = token.value();

        assert!(is_token_text(value));
        assert!(is_token_text(&"A".repeat(43)));
        assert!(is_token_text(&format!("{}-", "_".repeat(42))));

        assert!(!is_token_text(""));
        assert!(!is_token_text(&value[..42]));
        assert!(!is_token_text(&format!("{value}A")));
        assert!(!is_token_text(&format!("{}=", &value[..42])));
        assert!(!is_token_text(&format!("{}+", &value[..42])));
        assert!(!is_token_text(&format!("{}/", &value[..42])));
        assert!(!is_token_text(&format!("{} ", &value[..42])));
        assert!(!is_token_text(&hash_token_value(value)));
        // 43 bytes that are not 43 characters
        assert!(!is_token_text(&format!("{}\u{e9}", &value[..41])));
    }

    #[test]
    fn only_a_lowercase_hex_sha256_has_the_shape_of_a_hash() {
        let token = OneTimeToken::generate();
        let hash = hash_token_value(token.value());

        assert!(is_token_hash(&hash));
        assert!(is_token_hash(&"0".repeat(64)));

        assert!(!is_token_hash(token.value()));
        assert!(!is_token_hash(""));
        assert!(!is_token_hash(&hash[..63]));
        assert!(!is_token_hash(&format!("{hash}0")));
        assert!(!is_token_hash(&"A".repeat(64)));
        assert!(!is_token_hash(&"g".repeat(64)));
        assert!(!is_token_hash(&format!("{}-", &hash[..63])));
        // 64 bytes, 32 characters
        assert!(!is_token_hash(&"\u{e9}".repeat(32)));
    }
}
