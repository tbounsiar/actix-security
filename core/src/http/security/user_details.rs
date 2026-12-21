//! User Details Service for loading users from any data source.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `UserDetailsService` and `UserDetailsManager` interfaces.
//!
//! # Features
//! - Async trait for loading users
//! - Support for any data source (database, LDAP, API, etc.)
//! - User management operations (create, update, delete)
//! - Caching layer support
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::user_details::{UserDetailsService, UserDetailsError};
//! use async_trait::async_trait;
//!
//! struct MyUserDetailsService {
//!     pool: PgPool,
//! }
//!
//! #[async_trait]
//! impl UserDetailsService for MyUserDetailsService {
//!     async fn load_user_by_username(&self, username: &str) -> Result<Option<User>, UserDetailsError> {
//!         // Load from database...
//!         Ok(Some(user))
//!     }
//! }
//! ```

#[cfg(feature = "argon2")]
use crate::http::security::crypto::Argon2PasswordEncoder;
use crate::http::security::crypto::PasswordEncoder;
use crate::http::security::password_check::PasswordCheckLimit;
use crate::http::security::User;
use async_trait::async_trait;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

// =============================================================================
// User Details Error
// =============================================================================

/// Errors that can occur when loading or managing user details.
///
/// More variants may be added: a `match` needs a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum UserDetailsError {
    /// User not found
    NotFound,
    /// User already exists
    AlreadyExists,
    /// Invalid credentials
    InvalidCredentials,
    /// Account is disabled
    AccountDisabled,
    /// Account is locked
    AccountLocked,
    /// Account is expired
    AccountExpired,
    /// Credentials are expired
    CredentialsExpired,
    /// Database or storage error
    StorageError(String),
    /// The password was not checked: too many checks are running or
    /// waiting (see [`PasswordCheckLimit`]).
    Overloaded,
    /// Other error
    Other(String),
}

impl std::fmt::Display for UserDetailsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UserDetailsError::NotFound => write!(f, "User not found"),
            UserDetailsError::AlreadyExists => write!(f, "User already exists"),
            UserDetailsError::InvalidCredentials => write!(f, "Invalid credentials"),
            UserDetailsError::AccountDisabled => write!(f, "Account is disabled"),
            UserDetailsError::AccountLocked => write!(f, "Account is locked"),
            UserDetailsError::AccountExpired => write!(f, "Account is expired"),
            UserDetailsError::CredentialsExpired => write!(f, "Credentials are expired"),
            UserDetailsError::StorageError(e) => write!(f, "Storage error: {}", e),
            UserDetailsError::Overloaded => write!(f, "Too many password checks are waiting"),
            UserDetailsError::Other(e) => write!(f, "Error: {}", e),
        }
    }
}

impl std::error::Error for UserDetailsError {}

// =============================================================================
// User Details Service Trait
// =============================================================================

/// Async trait for loading user details from any data source.
///
/// # Spring Security Equivalent
/// Similar to `UserDetailsService` in Spring Security.
///
/// # Example
/// ```rust,ignore
/// use actix_security_core::http::security::user_details::{UserDetailsService, UserDetailsError};
/// use async_trait::async_trait;
///
/// struct DatabaseUserDetailsService {
///     pool: sqlx::PgPool,
/// }
///
/// #[async_trait]
/// impl UserDetailsService for DatabaseUserDetailsService {
///     async fn load_user_by_username(&self, username: &str) -> Result<Option<User>, UserDetailsError> {
///         let row = sqlx::query!("SELECT * FROM users WHERE username = $1", username)
///             .fetch_optional(&self.pool)
///             .await
///             .map_err(|e| UserDetailsError::StorageError(e.to_string()))?;
///
///         Ok(row.map(|r| User::with_encoded_password(&r.username, r.password)
///             .roles(&r.roles.split(',').map(String::from).collect::<Vec<_>>())))
///     }
/// }
/// ```
#[async_trait]
pub trait UserDetailsService: Send + Sync {
    /// Load user by username.
    ///
    /// Returns `Ok(Some(user))` if found, `Ok(None)` if not found,
    /// or `Err(...)` if an error occurred.
    async fn load_user_by_username(&self, username: &str)
        -> Result<Option<User>, UserDetailsError>;

    /// Check if a user exists.
    async fn user_exists(&self, username: &str) -> Result<bool, UserDetailsError> {
        Ok(self.load_user_by_username(username).await?.is_some())
    }
}

// =============================================================================
// User Details Manager Trait
// =============================================================================

/// Extended trait for managing users (CRUD operations).
///
/// # Spring Security Equivalent
/// Similar to `UserDetailsManager` in Spring Security.
///
/// # Example
/// ```rust,ignore
/// #[async_trait]
/// impl UserDetailsManager for DatabaseUserDetailsService {
///     async fn create_user(&self, user: &User) -> Result<(), UserDetailsError> {
///         sqlx::query!("INSERT INTO users ...")
///             .execute(&self.pool)
///             .await
///             .map_err(|e| UserDetailsError::StorageError(e.to_string()))?;
///         Ok(())
///     }
///     // ... other methods
/// }
/// ```
#[async_trait]
pub trait UserDetailsManager: UserDetailsService {
    /// Create a new user.
    async fn create_user(&self, user: &User) -> Result<(), UserDetailsError>;

    /// Update an existing user.
    async fn update_user(&self, user: &User) -> Result<(), UserDetailsError>;

    /// Delete a user by username.
    async fn delete_user(&self, username: &str) -> Result<(), UserDetailsError>;

    /// Change user's password.
    ///
    /// Implementations must verify `old_password` against the stored
    /// credential and return [`UserDetailsError::InvalidCredentials`] on
    /// mismatch; `new_password` is the raw password and is encoded before
    /// being stored.
    ///
    /// # Arguments
    /// * `username` - The username
    /// * `old_password` - The current raw password (for verification)
    /// * `new_password` - The new raw password
    async fn change_password(
        &self,
        username: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), UserDetailsError>;
}

// =============================================================================
// In-Memory User Details Service
// =============================================================================

/// In-memory implementation of UserDetailsService.
///
/// Useful for testing or small applications. Stored users must carry
/// passwords encoded with the service's [`PasswordEncoder`]
/// (`User::with_encoded_password`), which is what
/// [`UserDetailsManager::change_password`] verifies against.
#[derive(Clone)]
pub struct InMemoryUserDetailsService {
    users: Arc<RwLock<HashMap<String, User>>>,
    encoder: Arc<dyn PasswordEncoder>,
}

#[cfg(feature = "argon2")]
impl Default for InMemoryUserDetailsService {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryUserDetailsService {
    /// Create a new in-memory service using [`Argon2PasswordEncoder`].
    #[cfg(feature = "argon2")]
    pub fn new() -> Self {
        Self::with_encoder(Argon2PasswordEncoder::new())
    }

    /// Create a new in-memory service with the given password encoder.
    pub fn with_encoder<E: PasswordEncoder + 'static>(encoder: E) -> Self {
        Self {
            users: Arc::new(RwLock::new(HashMap::new())),
            encoder: Arc::new(encoder),
        }
    }

    /// The password encoder used to verify and store passwords.
    pub fn encoder(&self) -> &dyn PasswordEncoder {
        self.encoder.as_ref()
    }

    /// Add a user.
    pub async fn add_user(&self, user: User) {
        let mut users = self.users.write().await;
        users.insert(user.get_username().to_string(), user);
    }

    /// Add multiple users.
    pub async fn add_users(&self, users: Vec<User>) {
        let mut store = self.users.write().await;
        for user in users {
            store.insert(user.get_username().to_string(), user);
        }
    }
}

#[async_trait]
impl UserDetailsService for InMemoryUserDetailsService {
    async fn load_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, UserDetailsError> {
        let users = self.users.read().await;
        Ok(users.get(username).cloned())
    }
}

#[async_trait]
impl UserDetailsManager for InMemoryUserDetailsService {
    async fn create_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let mut users = self.users.write().await;
        let username = user.get_username().to_string();
        if users.contains_key(&username) {
            return Err(UserDetailsError::AlreadyExists);
        }
        users.insert(username, user.clone());
        Ok(())
    }

    async fn update_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let mut users = self.users.write().await;
        let username = user.get_username().to_string();
        if !users.contains_key(&username) {
            return Err(UserDetailsError::NotFound);
        }
        users.insert(username, user.clone());
        Ok(())
    }

    async fn delete_user(&self, username: &str) -> Result<(), UserDetailsError> {
        let mut users = self.users.write().await;
        if users.remove(username).is_none() {
            return Err(UserDetailsError::NotFound);
        }
        Ok(())
    }

    async fn change_password(
        &self,
        username: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), UserDetailsError> {
        let mut users = self.users.write().await;
        let user = users.get_mut(username).ok_or(UserDetailsError::NotFound)?;
        if !self.encoder.matches(old_password, user.get_password()) {
            return Err(UserDetailsError::InvalidCredentials);
        }
        let encoded = self.encoder.encode(new_password);
        let updated = User::with_encoded_password(user.get_username(), encoded)
            .roles(user.get_roles())
            .authorities(user.get_authorities());
        *user = updated;
        Ok(())
    }
}

// =============================================================================
// Caching User Details Service
// =============================================================================

/// Cached entry for user details.
struct CachedUser {
    user: User,
    cached_at: Instant,
}

/// Caching wrapper for UserDetailsService.
///
/// Caches loaded users for a configurable duration to reduce database calls.
///
/// # Invalidation
///
/// When the inner service is a [`UserDetailsManager`], the wrapper is one
/// too: every write (`create_user`, `update_user`, `delete_user`,
/// `change_password`) goes to the inner service and then drops the cached
/// entry for that username, so the next lookup sees the change. Writes
/// made directly on the inner service, or by another process, are not
/// seen until the entry expires or [`invalidate`](Self::invalidate) /
/// [`clear_cache`](Self::clear_cache) is called. Expired entries are
/// evicted on every cache miss.
///
/// # Example
/// ```rust,ignore
/// let cached_service = CachingUserDetailsService::new(my_service)
///     .ttl(Duration::from_secs(300));  // Cache for 5 minutes
/// ```
#[derive(Clone)]
pub struct CachingUserDetailsService<S>
where
    S: UserDetailsService,
{
    inner: S,
    cache: Arc<RwLock<HashMap<String, CachedUser>>>,
    ttl: Duration,
}

impl<S> CachingUserDetailsService<S>
where
    S: UserDetailsService,
{
    /// Create a new caching service with default TTL (5 minutes).
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            cache: Arc::new(RwLock::new(HashMap::new())),
            ttl: Duration::from_secs(300),
        }
    }

    /// Set the cache TTL (time-to-live).
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Clear the cache.
    pub async fn clear_cache(&self) {
        let mut cache = self.cache.write().await;
        cache.clear();
    }

    /// Invalidate a specific user from cache.
    pub async fn invalidate(&self, username: &str) {
        let mut cache = self.cache.write().await;
        cache.remove(username);
    }

    /// Access the wrapped service.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Number of entries currently cached, expired ones included.
    pub async fn cached_count(&self) -> usize {
        self.cache.read().await.len()
    }

    /// Check if a cached entry is still valid.
    fn is_valid(&self, entry: &CachedUser) -> bool {
        entry.cached_at.elapsed() < self.ttl
    }
}

#[async_trait]
impl<S> UserDetailsService for CachingUserDetailsService<S>
where
    S: UserDetailsService + Send + Sync,
{
    async fn load_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, UserDetailsError> {
        // Check cache first
        {
            let cache = self.cache.read().await;
            if let Some(cached) = cache.get(username) {
                if self.is_valid(cached) {
                    return Ok(Some(cached.user.clone()));
                }
            }
        }

        let result = self.inner.load_user_by_username(username).await?;

        let mut cache = self.cache.write().await;
        cache.retain(|_, entry| self.is_valid(entry));
        match result {
            Some(ref user) => {
                cache.insert(
                    username.to_string(),
                    CachedUser {
                        user: user.clone(),
                        cached_at: Instant::now(),
                    },
                );
            }
            None => {
                cache.remove(username);
            }
        }

        Ok(result)
    }
}

#[async_trait]
impl<S> UserDetailsManager for CachingUserDetailsService<S>
where
    S: UserDetailsManager + Send + Sync,
{
    async fn create_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let result = self.inner.create_user(user).await;
        self.invalidate(user.get_username()).await;
        result
    }

    async fn update_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let result = self.inner.update_user(user).await;
        self.invalidate(user.get_username()).await;
        result
    }

    async fn delete_user(&self, username: &str) -> Result<(), UserDetailsError> {
        let result = self.inner.delete_user(username).await;
        self.invalidate(username).await;
        result
    }

    async fn change_password(
        &self,
        username: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), UserDetailsError> {
        let result = self
            .inner
            .change_password(username, old_password, new_password)
            .await;
        self.invalidate(username).await;
        result
    }
}

// =============================================================================
// User Details Authenticator
// =============================================================================

/// Authenticator that uses a UserDetailsService for credential validation.
///
/// An unknown username and a wrong password both yield
/// [`UserDetailsError::InvalidCredentials`], and the unknown-user path
/// still runs one password verification against a hash computed at
/// construction, so response time does not reveal whether the account
/// exists.
///
/// With the `http-basic` feature it implements
/// [`AsyncAuthenticator`](crate::http::security::AsyncAuthenticator) and can
/// be given to `SecurityTransform` directly. Without it, call
/// [`authenticate`](Self::authenticate) from your own login flow.
///
/// Passwords are checked on the blocking thread pool, through a
/// [`PasswordCheckLimit`]: a few at a time, a bounded number waiting, the
/// rest refused with [`UserDetailsError::Overloaded`] before the user is
/// loaded.
///
/// # Spring Equivalent
/// Similar to `DaoAuthenticationProvider` in Spring Security.
///
/// # Example
/// ```rust,ignore
/// let authenticator = UserDetailsAuthenticator::new(
///     my_user_details_service,
///     Argon2PasswordEncoder::new(),
/// );
///
/// // Authenticate user
/// let user = authenticator.authenticate("username", "password").await?;
/// ```
#[derive(Clone)]
pub struct UserDetailsAuthenticator<S, E>
where
    S: UserDetailsService + Clone,
    E: PasswordEncoder + Clone,
{
    service: Arc<S>,
    encoder: Arc<E>,
    /// Hash of a random password, verified against when the user does not
    /// exist so that path costs as much as a real password check.
    dummy_hash: Arc<String>,
    password_checks: PasswordCheckLimit,
}

impl<S, E> UserDetailsAuthenticator<S, E>
where
    S: UserDetailsService + Clone,
    E: PasswordEncoder + Clone,
{
    /// Create a new authenticator with the given service and encoder.
    ///
    /// Encodes one random password with `encoder`, so construction costs
    /// one hash computation.
    pub fn new(service: S, encoder: E) -> Self {
        let random: String = thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();
        let dummy_hash = encoder.encode(&random);
        Self {
            service: Arc::new(service),
            encoder: Arc::new(encoder),
            dummy_hash: Arc::new(dummy_hash),
            password_checks: PasswordCheckLimit::shared(),
        }
    }

    /// Checks passwords through `limit` instead of
    /// [`PasswordCheckLimit::shared`].
    ///
    /// `SecurityTransform` builds one authenticator per worker thread: keep
    /// the limit in a `static` and give each a clone, or every worker gets a
    /// bound of its own.
    pub fn password_check_limit(mut self, limit: PasswordCheckLimit) -> Self {
        self.password_checks = limit;
        self
    }

    /// Authenticate a user with username and password.
    ///
    /// Returns [`UserDetailsError::InvalidCredentials`] for both an unknown
    /// username and a wrong password. Storage errors are passed through.
    /// [`UserDetailsError::Overloaded`] means that nothing was checked, and
    /// the user was not loaded, because too many password checks are
    /// running or waiting: answer 503, the credentials may be right.
    ///
    /// The password check runs on the runtime's blocking thread pool, so it
    /// must be awaited inside a Tokio (Actix) runtime.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<User, UserDetailsError>
    where
        E: 'static,
    {
        // Taken before the store is asked, so that a flood of made-up
        // credentials is refused here and does not become a flood of
        // queries.
        let check = self
            .password_checks
            .reserve()
            .map_err(|_| UserDetailsError::Overloaded)?;

        let user = self.service.load_user_by_username(username).await?;
        let hash = match &user {
            Some(user) => user.get_password().to_string(),
            None => self.dummy_hash.as_ref().clone(),
        };

        // A hash check costs tens of milliseconds of CPU (Argon2, bcrypt).
        // Run inline, it would stall every connection on the worker, and any
        // client can trigger it with made-up Basic credentials.
        let encoder = Arc::clone(&self.encoder);
        let password = password.to_string();
        let matches = check
            .run(move || encoder.matches(&password, &hash))
            .await
            .map_err(|e| UserDetailsError::Other(format!("password check failed: {e}")))?;

        match user {
            Some(user) if matches => Ok(user),
            // The unknown-user path verified the dummy hash above, so it costs
            // the same as a wrong password and does not reveal the account.
            _ => Err(UserDetailsError::InvalidCredentials),
        }
    }

    /// Get the user details service.
    pub fn service(&self) -> &S {
        &self.service
    }

    /// Get the password encoder.
    pub fn encoder(&self) -> &E {
        &self.encoder
    }
}

/// Whether a failed authentication is worth a warning: the store or the
/// check failed, not the credentials. A refused check is left out. The
/// limit logs its refusals itself, at most once a minute, where a line for
/// each refused request would let a flood of requests fill the log.
#[cfg(any(test, all(feature = "http-basic", feature = "audit")))]
fn is_backend_failure(error: &UserDetailsError) -> bool {
    !matches!(
        error,
        UserDetailsError::InvalidCredentials | UserDetailsError::Overloaded
    )
}

/// Authenticates `Authorization: Basic` credentials through the
/// [`UserDetailsService`], so a database-backed user store can be given
/// directly to `SecurityTransform`.
///
/// A storage error leaves the request anonymous, like wrong credentials.
/// With the `audit` feature, errors other than wrong credentials are logged
/// as `AUTHENTICATION_BACKEND_ERROR` warnings.
///
/// # Spring Equivalent
/// `DaoAuthenticationProvider` behind `BasicAuthenticationFilter`
#[cfg(feature = "http-basic")]
impl<S, E> crate::http::security::AsyncAuthenticator for UserDetailsAuthenticator<S, E>
where
    S: UserDetailsService + Clone + 'static,
    E: PasswordEncoder + Clone + 'static,
{
    fn authenticate_request(
        &self,
        req: &actix_web::dev::ServiceRequest,
    ) -> futures_util::future::LocalBoxFuture<'static, Option<User>> {
        let credentials = crate::http::security::http_basic::basic_credentials(req);
        let authenticator = self.clone();
        Box::pin(async move {
            let (username, password) = credentials?;
            match authenticator.authenticate(&username, &password).await {
                Ok(user) => Some(user),
                Err(err) => {
                    // Without this, a storage outage only shows up as
                    // anonymous requests at debug level.
                    #[cfg(feature = "audit")]
                    if is_backend_failure(&err) {
                        tracing::warn!(
                            target: "actix_security::audit",
                            event_type = "AUTHENTICATION_BACKEND_ERROR",
                            user = ?username,
                            error = ?err,
                            "User details authentication failed on a backend error"
                        );
                    }
                    #[cfg(not(feature = "audit"))]
                    let _ = err;
                    None
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::security::crypto::NoOpPasswordEncoder;

    fn service() -> InMemoryUserDetailsService {
        InMemoryUserDetailsService::with_encoder(NoOpPasswordEncoder)
    }

    fn test_user() -> User {
        User::new("testuser".to_string(), "password".to_string())
            .roles(&["USER".into()])
            .authorities(&["read".into()])
    }

    #[tokio::test]
    async fn test_in_memory_service() {
        let service = service();
        let user = test_user();

        service.add_user(user.clone()).await;

        let loaded = service.load_user_by_username("testuser").await.unwrap();
        assert!(loaded.is_some());
        assert_eq!(loaded.unwrap().get_username(), "testuser");

        assert!(service.user_exists("testuser").await.unwrap());
        assert!(!service.user_exists("unknown").await.unwrap());
    }

    #[tokio::test]
    async fn test_in_memory_manager() {
        let service = service();
        let user = test_user();

        service.create_user(&user).await.unwrap();
        assert!(service.user_exists("testuser").await.unwrap());

        let result = service.create_user(&user).await;
        assert!(matches!(result, Err(UserDetailsError::AlreadyExists)));

        let updated =
            User::new("testuser".to_string(), "newpass".to_string()).roles(&["ADMIN".into()]);
        service.update_user(&updated).await.unwrap();

        let loaded = service
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert!(loaded.has_role("ADMIN"));

        service.delete_user("testuser").await.unwrap();
        assert!(!service.user_exists("testuser").await.unwrap());

        let result = service.delete_user("testuser").await;
        assert!(matches!(result, Err(UserDetailsError::NotFound)));
    }

    #[tokio::test]
    async fn change_password_rejects_wrong_old_password() {
        let service = service();
        service.add_user(test_user()).await;

        let result = service
            .change_password("testuser", "not-the-password", "newpass")
            .await;
        assert!(matches!(result, Err(UserDetailsError::InvalidCredentials)));

        let user = service
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert!(service.encoder().matches("password", user.get_password()));
    }

    #[tokio::test]
    async fn change_password_verifies_old_and_encodes_new() {
        let service = service();
        service.add_user(test_user()).await;

        service
            .change_password("testuser", "password", "newpass")
            .await
            .unwrap();

        let user = service
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert!(service.encoder().matches("newpass", user.get_password()));
        assert!(!service.encoder().matches("password", user.get_password()));
        assert!(user.has_role("USER"));
        assert_eq!(user.get_authorities(), ["read".to_string()]);

        let result = service.change_password("nobody", "x", "y").await;
        assert!(matches!(result, Err(UserDetailsError::NotFound)));
    }

    #[cfg(feature = "argon2")]
    #[tokio::test]
    async fn change_password_with_argon2_encoder() {
        let service = InMemoryUserDetailsService::new();
        let encoded = service.encoder().encode("s3cret");
        service
            .add_user(User::with_encoded_password("alice", encoded))
            .await;

        assert!(matches!(
            service.change_password("alice", "wrong", "other").await,
            Err(UserDetailsError::InvalidCredentials)
        ));
        service
            .change_password("alice", "s3cret", "other")
            .await
            .unwrap();
        let user = service
            .load_user_by_username("alice")
            .await
            .unwrap()
            .unwrap();
        assert!(user.get_password().starts_with("$argon2"));
        assert!(service.encoder().matches("other", user.get_password()));
    }

    #[tokio::test]
    async fn test_caching_service() {
        let inner = service();
        inner.add_user(test_user()).await;

        let cached = CachingUserDetailsService::new(inner).ttl(Duration::from_secs(60));

        let user1 = cached.load_user_by_username("testuser").await.unwrap();
        assert!(user1.is_some());

        let user2 = cached.load_user_by_username("testuser").await.unwrap();
        assert!(user2.is_some());

        cached.invalidate("testuser").await;

        let user3 = cached.load_user_by_username("testuser").await.unwrap();
        assert!(user3.is_some());
    }

    #[tokio::test]
    async fn caching_service_serves_stale_entry_for_direct_inner_writes() {
        let inner = service();
        inner.add_user(test_user()).await;
        let cached = CachingUserDetailsService::new(inner.clone()).ttl(Duration::from_secs(60));

        cached.load_user_by_username("testuser").await.unwrap();
        inner.delete_user("testuser").await.unwrap();

        assert!(cached
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn caching_service_invalidates_on_writes() {
        let inner = service();
        inner.add_user(test_user()).await;
        let cached = CachingUserDetailsService::new(inner).ttl(Duration::from_secs(60));

        let before = cached
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert!(!before.has_role("ADMIN"));

        let updated =
            User::new("testuser".to_string(), "password".to_string()).roles(&["ADMIN".into()]);
        cached.update_user(&updated).await.unwrap();
        let after = cached
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert!(after.has_role("ADMIN"));

        cached
            .change_password("testuser", "password", "newpass")
            .await
            .unwrap();
        let after = cached
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.get_password(), "newpass");

        cached.delete_user("testuser").await.unwrap();
        assert!(cached
            .load_user_by_username("testuser")
            .await
            .unwrap()
            .is_none());
        assert_eq!(cached.cached_count().await, 0);

        cached
            .create_user(&User::new("fresh".into(), "pw".into()))
            .await
            .unwrap();
        assert!(cached
            .load_user_by_username("fresh")
            .await
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn caching_service_evicts_expired_entries_on_miss() {
        let inner = service();
        inner.add_user(test_user()).await;
        inner.add_user(User::new("other".into(), "pw".into())).await;
        let cached = CachingUserDetailsService::new(inner).ttl(Duration::from_millis(10));

        cached.load_user_by_username("testuser").await.unwrap();
        assert_eq!(cached.cached_count().await, 1);

        tokio::time::sleep(Duration::from_millis(30)).await;
        cached.load_user_by_username("other").await.unwrap();

        assert_eq!(cached.cached_count().await, 1);
    }

    #[tokio::test]
    async fn authenticator_hides_unknown_users() {
        let service = service();
        service.add_user(test_user()).await;
        let authenticator = UserDetailsAuthenticator::new(service, NoOpPasswordEncoder);

        let ok = authenticator.authenticate("testuser", "password").await;
        assert!(ok.is_ok());

        let wrong = authenticator.authenticate("testuser", "nope").await;
        let unknown = authenticator.authenticate("ghost", "password").await;
        assert!(matches!(wrong, Err(UserDetailsError::InvalidCredentials)));
        assert!(matches!(unknown, Err(UserDetailsError::InvalidCredentials)));
        assert_eq!(
            wrong.unwrap_err().to_string(),
            unknown.unwrap_err().to_string()
        );
    }

    /// Encoder that remembers the hashes it compared, and on which thread.
    #[derive(Clone, Default)]
    struct Recording {
        checks: Arc<std::sync::Mutex<Vec<(String, std::thread::ThreadId)>>>,
    }

    impl Recording {
        fn checks(&self) -> Vec<(String, std::thread::ThreadId)> {
            self.checks.lock().unwrap().clone()
        }
    }

    impl PasswordEncoder for Recording {
        fn encode(&self, raw_password: &str) -> String {
            format!("encoded:{raw_password}")
        }

        fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
            self.checks
                .lock()
                .unwrap()
                .push((encoded_password.to_string(), std::thread::current().id()));
            encoded_password == self.encode(raw_password)
        }
    }

    #[tokio::test]
    async fn authenticator_checks_the_password_off_the_calling_thread() {
        let encoder = Recording::default();
        let service = InMemoryUserDetailsService::with_encoder(encoder.clone());
        service
            .add_user(User::with_encoded_password(
                "alice",
                encoder.encode("secret"),
            ))
            .await;
        let authenticator = UserDetailsAuthenticator::new(service, encoder.clone());

        assert!(authenticator.authenticate("alice", "secret").await.is_ok());

        let checks = encoder.checks();
        assert_eq!(checks.len(), 1);
        assert_ne!(checks[0].1, std::thread::current().id());
    }

    #[test]
    fn refused_check_is_not_logged_as_a_backend_failure() {
        assert!(!is_backend_failure(&UserDetailsError::Overloaded));
        assert!(!is_backend_failure(&UserDetailsError::InvalidCredentials));
        assert!(is_backend_failure(&UserDetailsError::StorageError(
            "connection refused".into()
        )));
        assert!(is_backend_failure(&UserDetailsError::Other(
            "password check failed".into()
        )));
    }

    #[tokio::test]
    async fn authenticator_checks_an_unknown_user_against_the_dummy_hash() {
        let encoder = Recording::default();
        let service = InMemoryUserDetailsService::with_encoder(encoder.clone());
        let authenticator = UserDetailsAuthenticator::new(service, encoder.clone());

        assert!(matches!(
            authenticator.authenticate("ghost", "guess").await,
            Err(UserDetailsError::InvalidCredentials)
        ));

        let checks = encoder.checks();
        assert_eq!(checks.len(), 1, "one check, as for a known user");
        assert_eq!(checks[0].0, *authenticator.dummy_hash);
    }

    #[cfg(feature = "argon2")]
    #[tokio::test]
    async fn authenticator_dummy_hash_is_a_real_argon2_hash() {
        let service = service();
        let authenticator = UserDetailsAuthenticator::new(service, Argon2PasswordEncoder::new());
        assert!(authenticator.dummy_hash.starts_with("$argon2"));
        assert!(matches!(
            authenticator.authenticate("ghost", "password").await,
            Err(UserDetailsError::InvalidCredentials)
        ));
    }
}

#[cfg(all(test, feature = "http-basic"))]
mod async_authenticator_tests {
    use super::*;
    use crate::http::security::crypto::NoOpPasswordEncoder;
    use crate::http::security::AsyncAuthenticator;
    use actix_web::test::TestRequest;
    use base64::prelude::*;

    fn basic(username: &str, password: &str) -> String {
        format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!("{username}:{password}"))
        )
    }

    async fn authenticator(
    ) -> UserDetailsAuthenticator<InMemoryUserDetailsService, NoOpPasswordEncoder> {
        let service = InMemoryUserDetailsService::with_encoder(NoOpPasswordEncoder);
        service
            .add_user(User::with_encoded_password("alice", "secret".into()).roles(&["USER".into()]))
            .await;
        UserDetailsAuthenticator::new(service, NoOpPasswordEncoder)
    }

    async fn authenticate<A: AsyncAuthenticator>(auth: &A, header: Option<String>) -> Option<User> {
        let mut req = TestRequest::default();
        if let Some(header) = header {
            req = req.insert_header(("Authorization", header));
        }
        auth.authenticate_request(&req.to_srv_request()).await
    }

    #[derive(Clone)]
    struct FailingService;

    #[async_trait]
    impl UserDetailsService for FailingService {
        async fn load_user_by_username(
            &self,
            _username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            Err(UserDetailsError::StorageError("unreachable".into()))
        }
    }

    #[tokio::test]
    async fn valid_basic_credentials_load_the_user() {
        let auth = authenticator().await;
        let user = authenticate(&auth, Some(basic("alice", "secret")))
            .await
            .expect("authenticated");

        assert_eq!(user.get_username(), "alice");
        assert!(user.has_role("USER"));
    }

    #[tokio::test]
    async fn bad_or_missing_credentials_are_anonymous() {
        let auth = authenticator().await;

        assert!(authenticate(&auth, Some(basic("alice", "wrong")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some(basic("mallory", "secret")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some(basic("alice", "")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some("Bearer secret".into()))
            .await
            .is_none());
        assert!(authenticate(&auth, Some("Basic !!!".into()))
            .await
            .is_none());
        assert!(authenticate(&auth, None).await.is_none());
    }

    #[tokio::test]
    async fn storage_error_is_anonymous() {
        let auth = UserDetailsAuthenticator::new(FailingService, NoOpPasswordEncoder);

        assert!(authenticate(&auth, Some(basic("alice", "secret")))
            .await
            .is_none());
    }

    /// Store that counts how often it is asked for a user.
    #[derive(Clone, Default)]
    struct CountingService {
        lookups: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingService {
        fn lookups(&self) -> usize {
            self.lookups.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl UserDetailsService for CountingService {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            self.lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok((username == "alice").then(|| {
                User::with_encoded_password("alice", "secret".into()).roles(&["USER".into()])
            }))
        }
    }

    #[tokio::test]
    async fn check_that_is_refused_accepts_nothing_and_asks_the_store_nothing() {
        let service = CountingService::default();
        let limit = PasswordCheckLimit::new(1, 0);
        let auth = UserDetailsAuthenticator::new(service.clone(), NoOpPasswordEncoder)
            .password_check_limit(limit.clone());

        let taken = limit.reserve().unwrap();
        assert!(matches!(
            auth.authenticate("alice", "secret").await,
            Err(UserDetailsError::Overloaded)
        ));
        assert!(authenticate(&auth, Some(basic("alice", "secret")))
            .await
            .is_none());
        assert_eq!(service.lookups(), 0, "the store was asked for nothing");
        assert_eq!(limit.refused(), 2);

        drop(taken);
        let user = auth.authenticate("alice", "secret").await.unwrap();
        assert_eq!(user.get_username(), "alice");
        assert_eq!(service.lookups(), 1);
        assert_eq!(limit.pending(), 0);
    }

    #[tokio::test]
    async fn place_is_given_back_whatever_the_outcome() {
        let limit = PasswordCheckLimit::new(1, 0);
        let failing = UserDetailsAuthenticator::new(FailingService, NoOpPasswordEncoder)
            .password_check_limit(limit.clone());
        let auth = authenticator().await.password_check_limit(limit.clone());

        assert!(matches!(
            failing.authenticate("alice", "secret").await,
            Err(UserDetailsError::StorageError(_))
        ));
        assert_eq!(limit.pending(), 0);
        assert!(matches!(
            auth.authenticate("alice", "wrong").await,
            Err(UserDetailsError::InvalidCredentials)
        ));
        assert!(matches!(
            auth.authenticate("mallory", "secret").await,
            Err(UserDetailsError::InvalidCredentials)
        ));
        assert!(auth.authenticate("alice", "secret").await.is_ok());
        assert_eq!(limit.pending(), 0);
        assert_eq!(limit.refused(), 0);
    }

    /// Store holding one user, built without awaiting so a plain `fn` can
    /// create it for `SecurityTransform`.
    #[derive(Clone)]
    struct SingleUserService;

    #[async_trait]
    impl UserDetailsService for SingleUserService {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            Ok((username == "alice").then(|| {
                User::with_encoded_password("alice", "secret".into()).roles(&["USER".into()])
            }))
        }
    }

    mod through_middleware {
        use super::*;
        use crate::http::security::authorizer::{Access, RequestMatcherAuthorizer};
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::AuthenticatedUser;
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body};
        use actix_web::{web, App, HttpResponse};

        fn authorizer() -> RequestMatcherAuthorizer {
            RequestMatcherAuthorizer::new()
                .http_basic()
                .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
        }

        async fn whoami(user: AuthenticatedUser) -> HttpResponse {
            HttpResponse::Ok().body(user.get_username().to_string())
        }

        macro_rules! app {
            ($authenticator:expr) => {
                init_service(
                    App::new()
                        .wrap(
                            SecurityTransform::new()
                                .config_authenticator($authenticator)
                                .config_authorizer(authorizer),
                        )
                        .route("/whoami", web::get().to(whoami))
                        .route("/admin/whoami", web::get().to(whoami)),
                )
                .await
            };
        }

        fn single_user() -> UserDetailsAuthenticator<SingleUserService, NoOpPasswordEncoder> {
            UserDetailsAuthenticator::new(SingleUserService, NoOpPasswordEncoder)
        }

        fn failing() -> UserDetailsAuthenticator<FailingService, NoOpPasswordEncoder> {
            UserDetailsAuthenticator::new(FailingService, NoOpPasswordEncoder)
        }

        static LIMIT: std::sync::LazyLock<PasswordCheckLimit> =
            std::sync::LazyLock::new(|| PasswordCheckLimit::new(1, 0));

        fn limited() -> UserDetailsAuthenticator<SingleUserService, NoOpPasswordEncoder> {
            single_user().password_check_limit(LIMIT.clone())
        }

        #[actix_web::test]
        async fn check_that_is_refused_is_answered_as_unauthenticated() {
            let app = app!(limited);
            let request = || get("/whoami", Some(basic("alice", "secret"))).to_request();

            let taken = LIMIT.reserve().unwrap();
            let res = call_service(&app, request()).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(LIMIT.refused(), 1);

            drop(taken);
            let res = call_service(&app, request()).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(read_body(res).await, "alice");
        }

        fn get(uri: &str, header: Option<String>) -> TestRequest {
            let mut req = TestRequest::get().uri(uri);
            if let Some(header) = header {
                req = req.insert_header(("Authorization", header));
            }
            req
        }

        #[actix_web::test]
        async fn valid_credentials_reach_the_handler() {
            let app = app!(single_user);
            let res = call_service(
                &app,
                get("/whoami", Some(basic("alice", "secret"))).to_request(),
            )
            .await;

            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(read_body(res).await, "alice");
        }

        #[actix_web::test]
        async fn missing_role_is_forbidden() {
            let app = app!(single_user);
            let res = call_service(
                &app,
                get("/admin/whoami", Some(basic("alice", "secret"))).to_request(),
            )
            .await;

            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn bad_or_missing_credentials_are_unauthorized() {
            let app = app!(single_user);
            for header in [
                Some(basic("alice", "wrong")),
                Some(basic("mallory", "secret")),
                None,
            ] {
                let res = call_service(&app, get("/whoami", header).to_request()).await;

                assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            }
        }

        #[actix_web::test]
        async fn storage_error_is_unauthorized() {
            let app = app!(failing);
            let res = call_service(
                &app,
                get("/whoami", Some(basic("alice", "secret"))).to_request(),
            )
            .await;

            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
    }
}
