#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
use crate::http::security::web::MemoryAuthenticator;
use crate::http::security::web::RequestMatcherAuthorizer;

pub struct AuthenticationManager {}

impl AuthenticationManager {
    /// An in-memory authenticator with the default password encoder (see
    /// `MemoryAuthenticator::new`).
    ///
    /// Exists with one of the `argon2`, `bcrypt`, `scrypt` and `pbkdf2`
    /// features. Without them, name the encoder with
    /// `MemoryAuthenticator::with_encoder`.
    #[cfg(any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    ))]
    pub fn in_memory_authentication() -> MemoryAuthenticator {
        MemoryAuthenticator::new()
    }
}

pub struct AuthorizationManager {}

impl AuthorizationManager {
    pub fn request_matcher() -> RequestMatcherAuthorizer {
        RequestMatcherAuthorizer::new()
    }
}
