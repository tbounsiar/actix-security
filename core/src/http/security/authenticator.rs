//! In-Memory User Details Manager.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.provisioning.InMemoryUserDetailsManager`

use std::collections::HashMap;
use std::sync::Arc;

use actix_web::dev::ServiceRequest;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};

use crate::http::security::config::Authenticator;
#[cfg(feature = "argon2")]
use crate::http::security::crypto::DelegatingPasswordEncoder;
#[cfg(not(feature = "argon2"))]
use crate::http::security::crypto::NoOpPasswordEncoder;
use crate::http::security::crypto::PasswordEncoder;
use crate::http::security::user::User;

#[cfg(feature = "http-basic")]
use crate::http::security::http_basic::extract_basic_auth;

/// In-memory user store for authentication.
///
/// # Spring Security Equivalent
/// `InMemoryUserDetailsManager`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::{AuthenticationManager, User};
/// use actix_security_core::http::security::crypto::Argon2PasswordEncoder;
///
/// let encoder = Argon2PasswordEncoder::new();
/// let authenticator = AuthenticationManager::in_memory_authentication()
///     .password_encoder(encoder.clone())
///     .with_user(
///         User::with_encoded_password("admin", encoder.encode("secret"))
///             .roles(&["ADMIN".into()])
///     );
/// ```
pub struct MemoryAuthenticator {
    users: HashMap<String, User>,
    logged_users: HashMap<String, String>,
    password_encoder: Arc<dyn PasswordEncoder>,
    /// Hash verified when the username is unknown, so that a failed login
    /// takes the same time whether or not the user exists.
    dummy_hash: String,
    allow_header_credentials: bool,
}

impl MemoryAuthenticator {
    /// Creates a new in-memory authenticator with no users.
    ///
    /// The default password encoder is [`DelegatingPasswordEncoder`] (with
    /// the `argon2` feature), so stored passwords must carry an `{id}` prefix
    /// such as `{argon2}` or `{noop}`; a bare value never matches.
    pub fn new() -> Self {
        #[cfg(feature = "argon2")]
        let encoder: Arc<dyn PasswordEncoder> = Arc::new(DelegatingPasswordEncoder::new());
        #[cfg(not(feature = "argon2"))]
        let encoder: Arc<dyn PasswordEncoder> = Arc::new(NoOpPasswordEncoder);
        let dummy_hash = encoder.encode("dummy-password-for-timing-mitigation");
        MemoryAuthenticator {
            users: HashMap::new(),
            logged_users: HashMap::new(),
            password_encoder: encoder,
            dummy_hash,
            allow_header_credentials: false,
        }
    }

    /// Sets the password encoder for verifying passwords.
    ///
    /// # Spring Security Equivalent
    /// `AuthenticationManagerBuilder.passwordEncoder(PasswordEncoder)`
    ///
    /// # Example
    /// ```ignore
    /// let encoder = Argon2PasswordEncoder::new();
    /// let authenticator = MemoryAuthenticator::new()
    ///     .password_encoder(encoder);
    /// ```
    pub fn password_encoder<E: PasswordEncoder + 'static>(mut self, encoder: E) -> Self {
        self.dummy_hash = encoder.encode("dummy-password-for-timing-mitigation");
        self.password_encoder = Arc::new(encoder);
        self
    }

    /// Accepts credentials sent in the plain `user_name` and `password`
    /// request headers, in addition to HTTP Basic.
    ///
    /// # Security
    /// Custom headers are not treated as credentials by proxies and log
    /// pipelines, so the password is more likely to be recorded in clear
    /// text. Prefer HTTP Basic or a session; this is off by default.
    pub fn allow_header_credentials(mut self) -> Self {
        self.allow_header_credentials = true;
        self
    }

    /// Adds a user to the in-memory store.
    ///
    /// # Example
    /// ```ignore
    /// let authenticator = MemoryAuthenticator::new()
    ///     .with_user(User::new("admin".into(), "password".into()));
    /// ```
    pub fn with_user(mut self, user: User) -> Self {
        use std::collections::hash_map::Entry;
        let user_name = user.get_username().to_string();
        match self.users.entry(user_name) {
            Entry::Occupied(e) => {
                eprintln!("Warning: User {} already exists, skipping", e.key());
            }
            Entry::Vacant(e) => {
                e.insert(user);
            }
        }
        self
    }

    /// Logs in a user and returns a session ID.
    ///
    /// Returns `None` if credentials are invalid.
    pub fn login(&mut self, user_name: String, password: String) -> Option<String> {
        self.users.get(&user_name).and_then(|u| {
            if self.password_encoder.matches(&password, u.get_password()) {
                let id: String = thread_rng()
                    .sample_iter(&Alphanumeric)
                    .take(30)
                    .map(char::from)
                    .collect();
                self.logged_users.insert(id.clone(), user_name);
                Some(id)
            } else {
                None
            }
        })
    }

    /// Logs out a user by session ID.
    pub fn logout(&mut self, id: &str) {
        self.logged_users.remove(id);
    }

    /// Verifies credentials and returns the user if valid.
    pub(crate) fn verify_credentials(&self, username: &str, password: &str) -> Option<User> {
        match self.users.get(username) {
            Some(user) if self.password_encoder.matches(password, user.get_password()) => {
                Some(user.clone())
            }
            Some(_) => None,
            None => {
                // Spend the same time as a real verification so response
                // timing does not reveal whether the username exists.
                let _ = self.password_encoder.matches(password, &self.dummy_hash);
                None
            }
        }
    }
}

impl Default for MemoryAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for MemoryAuthenticator {
    fn clone(&self) -> Self {
        MemoryAuthenticator {
            logged_users: self
                .logged_users
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            users: self
                .users
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            password_encoder: Arc::clone(&self.password_encoder),
            dummy_hash: self.dummy_hash.clone(),
            allow_header_credentials: self.allow_header_credentials,
        }
    }
}

impl Authenticator for MemoryAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        // Try HTTP Basic Auth first (if feature enabled)
        #[cfg(feature = "http-basic")]
        if let Some(user) = extract_basic_auth(req, |username, password| {
            self.verify_credentials(username, password)
        }) {
            return Some(user);
        }

        if !self.allow_header_credentials {
            return None;
        }
        let user_name = req.headers().get("user_name")?.to_str().ok()?;
        let password = req.headers().get("password")?.to_str().ok()?;
        self.verify_credentials(user_name, password)
    }
}
