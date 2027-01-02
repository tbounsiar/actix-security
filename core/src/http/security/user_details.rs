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

use crate::http::security::constant_time::constant_time_eq_str;
#[cfg(feature = "argon2")]
use crate::http::security::crypto::Argon2PasswordEncoder;
use crate::http::security::crypto::PasswordEncoder;
use crate::http::security::login_attempt::{AttemptGuard, LoginAttempt, LoginAttemptGuard};
use crate::http::security::password_check::{PasswordCheckError, PasswordCheckLimit};
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::User;
use async_trait::async_trait;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};
use std::collections::HashMap;
use std::net::IpAddr;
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

/// What a password check that was not made becomes for a caller.
fn not_checked(error: PasswordCheckError) -> UserDetailsError {
    match error {
        PasswordCheckError::Overloaded => UserDetailsError::Overloaded,
        other => UserDetailsError::Other(format!("password check failed: {other}")),
    }
}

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
    ///
    /// `username` is what the client typed. Give the [`User`] the name as it
    /// is stored: a store that takes `Alice` and `alice` for one account
    /// returns one name for both. That name is the principal, and what the
    /// failed logins, the sessions and the cached users are kept by. Built
    /// from the argument, each spelling is a user of its own there: it gets
    /// its own login attempts and its own sessions, and the ones of another
    /// spelling outlive a password change.
    async fn load_user_by_username(&self, username: &str)
        -> Result<Option<User>, UserDetailsError>;

    /// Load the account as the store has it now, past any cache.
    ///
    /// A service that reads its store at each call has nothing to override:
    /// the default calls [`load_user_by_username`](Self::load_user_by_username).
    /// An implementation that delegates to another service overrides it and
    /// forwards it to the service it wraps, whether it answers from a cache
    /// or only traces or counts the calls: the default would call its own
    /// `load_user_by_username`, and so the cached path of whatever it wraps.
    ///
    /// The crate calls it where a stale account would let someone in: the
    /// login by one-time token, which reloads the user when the link is used.
    /// Password logins keep `load_user_by_username`, because sparing the
    /// store at login is what a cache is for.
    async fn load_user_fresh(&self, username: &str) -> Result<Option<User>, UserDetailsError> {
        self.load_user_by_username(username).await
    }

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
    /// Verifying and encoding each cost tens of milliseconds of CPU: run
    /// them through a [`PasswordCheckLimit`], not on the thread that serves
    /// the request.
    ///
    /// Nothing counts the wrong `old_password`s given here: the login
    /// attempt guard of an authenticator does not see them. Call it for the
    /// user who is logged in, and limit the attempts in that handler.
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
///
/// `change_password` verifies and encodes on the blocking thread pool,
/// through a [`PasswordCheckLimit`], and fails with
/// [`UserDetailsError::Overloaded`] when the limit refuses.
#[derive(Clone)]
pub struct InMemoryUserDetailsService {
    users: Arc<RwLock<HashMap<String, User>>>,
    encoder: Arc<dyn PasswordEncoder>,
    password_checks: PasswordCheckLimit,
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
            password_checks: PasswordCheckLimit::shared(),
        }
    }

    /// Runs the password work of `change_password` through `limit` instead
    /// of [`PasswordCheckLimit::shared`].
    pub fn password_check_limit(mut self, limit: PasswordCheckLimit) -> Self {
        self.password_checks = limit;
        self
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
        let verified = {
            let users = self.users.read().await;
            let user = users.get(username).ok_or(UserDetailsError::NotFound)?;
            user.get_password().to_string()
        };

        // Verifying and encoding cost tens of milliseconds of CPU each.
        // Neither is done on the calling thread, nor under the lock, which
        // would hold up every lookup in the meantime.
        let encoder = Arc::clone(&self.encoder);
        let (stored, old_password, new_password) = (
            verified.clone(),
            old_password.to_string(),
            new_password.to_string(),
        );
        let encoded = self
            .password_checks
            .run(move || {
                encoder
                    .matches(&old_password, &stored)
                    .then(|| encoder.encode(&new_password))
            })
            .await
            .map_err(not_checked)?
            .ok_or(UserDetailsError::InvalidCredentials)?;

        let mut users = self.users.write().await;
        let user = users.get_mut(username).ok_or(UserDetailsError::NotFound)?;
        // The lock was released while the passwords were worked on. If the
        // credential changed in the meantime, the old password was verified
        // against one that is no longer stored.
        if !constant_time_eq_str(user.get_password(), &verified) {
            return Err(UserDetailsError::InvalidCredentials);
        }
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
/// entry of that user, so the next lookup sees the change. Writes
/// made directly on the inner service, or by another process, are not
/// seen until the entry expires or [`invalidate`](Self::invalidate) /
/// [`clear_cache`](Self::clear_cache) is called. Expired entries are
/// evicted on every cache miss.
///
/// [`load_user_fresh`](UserDetailsService::load_user_fresh) never answers
/// from the cache: it asks the inner service, then keeps the user it got in
/// place of the cached one. When the store has no such user or refuses the
/// account (disabled, locked), the entry dropped is the one under
/// `username`, so a user cached under another spelling stays until it
/// expires. A lookup that was still waiting for the store when it ended
/// does not cache what it read, which may be the account as it was before.
///
/// # Which name is cached
///
/// A user is cached under the username of the [`User`] the inner service
/// returned, never under the one it was asked for. A lookup by another
/// spelling that the store accepts goes to the store each time. In exchange,
/// one user has one entry, and a write or an [`invalidate`](Self::invalidate)
/// that names another spelling still reaches it: the store is asked which
/// user that is, and the whole cache is dropped when it cannot tell.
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
    cache: Arc<Cache>,
    ttl: Duration,
}

/// Never held across an `.await`, so that [`Forget`] can use it on drop.
#[derive(Default)]
struct Cache(std::sync::RwLock<CacheTable>);

#[derive(Default)]
struct CacheTable {
    /// By the username of the user itself.
    users: HashMap<String, CachedUser>,
    /// Changes at each invalidation, at the end of each fresh load and when
    /// the store answers a load with an error. A user whose load began
    /// before one may be the old one, and is not cached.
    generation: u64,
}

impl Cache {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, CacheTable> {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, CacheTable> {
        self.0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn clear(&self) {
        let mut table = self.write();
        table.users.clear();
        table.generation = table.generation.wrapping_add(1);
    }
}

/// Drops a user from the cache when it goes out of scope: at the end of a
/// write, whether it succeeded or not, and also when the request is dropped
/// in the middle of it, since the store may have gone through with it.
struct Forget<'a> {
    cache: &'a Cache,
    username: &'a str,
    /// The name the user is cached under. `None` when the store could not
    /// tell: any entry may be the one, and all of them go.
    cached_as: Option<String>,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        let Some(cached_as) = &self.cached_as else {
            return self.cache.clear();
        };
        let mut table = self.cache.write();
        table.users.remove(cached_as);
        table.users.remove(self.username);
        table.generation = table.generation.wrapping_add(1);
    }
}

impl<S> CachingUserDetailsService<S>
where
    S: UserDetailsService,
{
    /// Create a new caching service with default TTL (5 minutes).
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            cache: Arc::default(),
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
        self.cache.clear();
    }

    /// Drops a user from the cache, whichever of its spellings `username` is.
    ///
    /// When no user is cached under that very name, the inner service is
    /// asked which user it stands for. If it has none, or cannot answer, the
    /// whole cache is dropped: the user may just have been deleted, and be
    /// cached under another spelling.
    pub async fn invalidate(&self, username: &str) {
        drop(self.forget(username).await);
    }

    /// Finds the entry of `username` now, and drops it when the returned
    /// value is dropped.
    async fn forget<'a>(&'a self, username: &'a str) -> Forget<'a> {
        let is_cached = self.cache.read().users.contains_key(username);
        let cached_as = if is_cached {
            Some(username.to_string())
        } else {
            let user = self.inner.load_user_by_username(username).await;
            user.ok()
                .flatten()
                .map(|user| user.get_username().to_string())
        };
        Forget {
            cache: &self.cache,
            username,
            cached_as,
        }
    }

    /// Access the wrapped service.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Number of entries currently cached, expired ones included.
    pub async fn cached_count(&self) -> usize {
        self.cache.read().users.len()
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
        let generation = {
            let table = self.cache.read();
            if let Some(cached) = table.users.get(username) {
                if self.is_valid(cached) {
                    return Ok(Some(cached.user.clone()));
                }
            }
            table.generation
        };

        let result = match self.inner.load_user_by_username(username).await {
            Ok(result) => result,
            Err(error) => {
                // A refusal invalidates what was read before it: a fresh
                // load that is still waiting for the store must not cache
                // the account as it was.
                let mut table = self.cache.write();
                table.generation = table.generation.wrapping_add(1);
                return Err(error);
            }
        };

        let mut table = self.cache.write();
        table.users.retain(|_, entry| self.is_valid(entry));
        match &result {
            Some(user) if table.generation == generation => {
                table.users.insert(
                    user.get_username().to_string(),
                    CachedUser {
                        user: user.clone(),
                        cached_at: Instant::now(),
                    },
                );
            }
            Some(_) => {}
            None => {
                table.users.remove(username);
            }
        }

        Ok(result)
    }

    async fn load_user_fresh(&self, username: &str) -> Result<Option<User>, UserDetailsError> {
        let generation = self.cache.read().generation;

        let result = self.inner.load_user_fresh(username).await;

        let mut table = self.cache.write();
        table.users.retain(|_, entry| self.is_valid(entry));
        match &result {
            Ok(Some(user)) if table.generation == generation => {
                table.users.insert(
                    user.get_username().to_string(),
                    CachedUser {
                        user: user.clone(),
                        cached_at: Instant::now(),
                    },
                );
            }
            // Loaded before an invalidation: not cached. The entry in place
            // goes, since it may be older than this answer.
            Ok(Some(user)) => {
                table.users.remove(user.get_username());
            }
            // An account the store refuses now (disabled, locked) must not be
            // answered from the cache at the next password login.
            Ok(None) | Err(_) => {
                table.users.remove(username);
            }
        }
        // An invalidation for the loads still in flight: an account refused
        // a moment ago must not come back into the cache from a read made
        // before the refusal.
        table.generation = table.generation.wrapping_add(1);

        result
    }
}

#[async_trait]
impl<S> UserDetailsManager for CachingUserDetailsService<S>
where
    S: UserDetailsManager + Send + Sync,
{
    async fn create_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let result = self.inner.create_user(user).await;
        // Not before: the store has no such user yet, and the whole cache
        // would go with each new one.
        self.invalidate(user.get_username()).await;
        result
    }

    async fn update_user(&self, user: &User) -> Result<(), UserDetailsError> {
        let _forget = self.forget(user.get_username()).await;
        self.inner.update_user(user).await
    }

    async fn delete_user(&self, username: &str) -> Result<(), UserDetailsError> {
        let _forget = self.forget(username).await;
        self.inner.delete_user(username).await
    }

    async fn change_password(
        &self,
        username: &str,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), UserDetailsError> {
        let _forget = self.forget(username).await;
        self.inner
            .change_password(username, old_password, new_password)
            .await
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
/// exists. So does a login that ends on an error of the service, such as
/// [`UserDetailsError::AccountDisabled`] or a storage error. The time the
/// service takes to answer is not hidden: one that looks up a disabled
/// account more slowly than a missing one shows it.
///
/// With the `http-basic` feature it implements
/// [`AsyncAuthenticator`](crate::http::security::AsyncAuthenticator) and can
/// be given to `SecurityTransform` directly. Without it, call
/// [`authenticate`](Self::authenticate) from your own login flow.
///
/// Passwords are checked on the blocking thread pool, through a
/// [`PasswordCheckLimit`]: a few at a time, a bounded number waiting, the
/// rest refused with [`UserDetailsError::Overloaded`]. While the limit is
/// full, a request is refused before its user is loaded. The lookup itself
/// is outside the limit: give the store its own timeouts and connection
/// pool.
///
/// Nothing limits the attempts on an account unless a
/// [`login_attempt_guard`](Self::login_attempt_guard) is set.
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
    login_attempts: AttemptGuard,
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
            login_attempts: AttemptGuard::default(),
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

    /// Asks `guard` about every login attempt: before the password check,
    /// after a wrong password, and before a right one is accepted.
    ///
    /// `AccountLockManager` (feature `account-lock`) is a guard that locks
    /// an account after too many wrong passwords. An attempt the guard
    /// refuses is answered like wrong credentials, after the same password
    /// check: neither the answer nor its timing tells the two apart.
    ///
    /// The guard is given the name the store returned the user under, so
    /// that two spellings a store takes for one account count as one. A
    /// name the store does not know is given as the client sent it, marked
    /// as an unknown user.
    ///
    /// An account the store refuses with an error, disabled or expired for
    /// example, is given as the client sent it, marked as an unknown user: the
    /// store returned no other name. Its attempts are failures, whatever the
    /// password. A store that
    /// fails ([`UserDetailsError::StorageError`],
    /// [`UserDetailsError::Other`]) makes no failure, so that an outage locks
    /// nobody. Two differences remain, for a client that sends enough wrong
    /// passwords in parallel: a name on which the store always fails is never
    /// locked, and the spellings of a refused account that only the store
    /// takes for one do not share their attempts.
    ///
    /// `SecurityTransform` builds one authenticator per worker thread: keep
    /// the guard in a `static` and give each a clone, or every worker
    /// counts on its own (see
    /// [`login_attempt`](crate::http::security::login_attempt)).
    ///
    /// # Spring Equivalent
    /// `DaoAuthenticationProvider.setPreAuthenticationChecks(UserDetailsChecker)`
    pub fn login_attempt_guard(mut self, guard: impl LoginAttemptGuard + 'static) -> Self {
        self.login_attempts = AttemptGuard::new(guard);
        self
    }

    /// Authenticate a user with username and password.
    ///
    /// Returns [`UserDetailsError::InvalidCredentials`] for an unknown
    /// username, a wrong password and an attempt that the
    /// [`login_attempt_guard`](Self::login_attempt_guard) refuses. Storage
    /// errors are passed through.
    /// [`UserDetailsError::Overloaded`] means that the password was not
    /// checked, because too many password checks are running or waiting:
    /// answer 503, the credentials may be right. Answer any other error
    /// like wrong credentials, and log it: it may come from that one
    /// account (a row that does not load, a stored hash the encoder cannot
    /// read), and another answer would tell the account from the others.
    ///
    /// The [`login_attempt_guard`](Self::login_attempt_guard) is given no
    /// client address. Every login made this way then counts as coming
    /// from one client: with `AccountLockManager`, a right password clears
    /// the failures recorded without an address, whoever sent the wrong
    /// passwords, and leaves those recorded with one. A handler that can
    /// tell the address calls [`authenticate_from`](Self::authenticate_from).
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
        self.authenticate_from(username, password, None).await
    }

    /// [`authenticate`](Self::authenticate) for a client whose address is
    /// known. The address goes to the
    /// [`login_attempt_guard`](Self::login_attempt_guard) and nowhere else.
    ///
    /// Read it with [`client_address`](crate::http::security::client_address),
    /// not from a header that the client writes. Behind a reverse proxy, a
    /// handler that `SecurityTransform` does not wrap reads it with
    /// [`resolve_client_address`](crate::http::security::resolve_client_address):
    /// the socket peer is the proxy there, for every client.
    /// `AccountLockManager` goes by the address when a login succeeds: the
    /// failures that came from it are cleared, and the clients without an
    /// address count as one.
    pub async fn authenticate_from(
        &self,
        username: &str,
        password: &str,
        remote_address: Option<IpAddr>,
    ) -> Result<User, UserDetailsError>
    where
        E: 'static,
    {
        let checked = self.check(username, password, remote_address).await;
        // No middleware sees this login: it is reported here.
        match checked {
            Ok(user) => {
                Report::new(Event::AuthenticationSuccess)
                    .credential(credential::PASSWORD)
                    .user(user.get_username())
                    .client(remote_address)
                    .emit();
                Ok(user)
            }
            Err((error, report)) => {
                report.client(remote_address).emit();
                Err(error)
            }
        }
    }

    /// The check, with what the audit log is to say when there is no user.
    async fn check(
        &self,
        username: &str,
        password: &str,
        remote_address: Option<IpAddr>,
    ) -> Result<User, (UserDetailsError, Report)>
    where
        E: 'static,
    {
        // Refused before the store is asked, so that a flood of made-up
        // credentials does not become a flood of queries once the limit is
        // full. No place is held while the store answers: one that stops
        // answering would keep them all, and every other password check of
        // the process would be refused.
        self.password_checks
            .refuse_if_full()
            .map_err(|error| (not_checked(error), error.report()))?;

        let loaded = self.service.load_user_by_username(username).await;
        let attempt = match &loaded {
            // The answer of a full limit, not of an account.
            Err(error @ UserDetailsError::Overloaded) => {
                return Err((UserDetailsError::Overloaded, store_report(error, username)));
            }
            Ok(Some(user)) => LoginAttempt::new(user.get_username(), remote_address),
            // With an error too: the name is the one that was typed. A store may
            // take many spellings for the account it refuses, and each would
            // have a place among the accounts.
            Ok(None) | Err(_) => LoginAttempt::new(username, remote_address).unknown_user(),
        };
        let admission = self.login_attempts.admit(attempt).await;
        let user = match loaded {
            Ok(user) => user,
            Err(error) => {
                // The store may refuse this one account, or fail on it: it
                // waits for the guard and costs a password check like the
                // others, or the time of the answer tells it from them.
                let decoy = admission.hash_to_check(None, &self.dummy_hash);
                match self.matches(password, decoy).await {
                    Err(full @ PasswordCheckError::Overloaded) => {
                        return Err((not_checked(full), full.report()));
                    }
                    Ok(_) if refuses_the_login(&error) => {
                        let _ = admission.settle(None::<&User>).await;
                    }
                    // An outage must not lock the accounts it hides.
                    _ => drop(admission),
                }
                let report = store_report(&error, username);
                return Err((error, report));
            }
        };
        let account = user.as_ref().map(User::get_username);
        let hash = admission.hash_to_check(user.as_ref().map(User::get_password), &self.dummy_hash);

        let refused =
            |error: PasswordCheckError| (not_checked(error), error.report().account(account));
        let Some(matches) = self.matches(password, hash).await.map_err(refused)? else {
            // The password was given to the encoder: a client whose attempts
            // end this way would otherwise have as many as it wants.
            let _ = admission.settle(None::<&User>).await;
            return Err(refused(PasswordCheckError::Interrupted));
        };

        // The unknown-user path verified the dummy hash above, and so did an
        // attempt the guard refused: each costs the same as a wrong
        // password, and reveals neither the account nor its lock.
        admission
            .settle(user.as_ref().filter(|_| matches))
            .await
            .cloned()
            .map_err(|reason| {
                let report = Report::failure(credential::PASSWORD, reason)
                    .account(account)
                    .regardless();
                (UserDetailsError::InvalidCredentials, report)
            })
    }

    /// Checks a password against a hash, `None` when the encoder panics.
    async fn matches(
        &self,
        password: &str,
        hash: String,
    ) -> Result<Option<bool>, PasswordCheckError>
    where
        E: 'static,
    {
        // A hash check costs tens of milliseconds of CPU (Argon2, bcrypt).
        // Run inline, it would stall every connection on the worker, and any
        // client can trigger it with made-up Basic credentials.
        let encoder = Arc::clone(&self.encoder);
        let password = password.to_string();
        self.password_checks
            .run_catching(move || encoder.matches(&password, &hash))
            .await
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

/// Whether an error of the store is an answer about the credentials, and not a
/// failure of the store.
fn refuses_the_login(error: &UserDetailsError) -> bool {
    matches!(
        error,
        UserDetailsError::NotFound
            | UserDetailsError::InvalidCredentials
            | UserDetailsError::AccountLocked
            | UserDetailsError::AccountDisabled
            | UserDetailsError::AccountExpired
            | UserDetailsError::CredentialsExpired
    )
}

/// What the audit log says of a store that gave an error instead of a user:
/// an account it refuses, or a failure of its own.
///
/// `username` is only written when the answer of the store tells that such an
/// account exists.
fn store_report(error: &UserDetailsError, username: &str) -> Report {
    let refused = |reason| Report::failure(credential::PASSWORD, reason);
    match error {
        UserDetailsError::NotFound => refused(reason::BAD_CREDENTIALS).account(None),
        UserDetailsError::InvalidCredentials => refused(reason::BAD_CREDENTIALS),
        UserDetailsError::AccountLocked => refused(reason::ACCOUNT_LOCKED).user(username),
        UserDetailsError::AccountDisabled => refused(reason::ACCOUNT_DISABLED).user(username),
        UserDetailsError::AccountExpired => refused(reason::ACCOUNT_EXPIRED).user(username),
        UserDetailsError::CredentialsExpired => refused(reason::CREDENTIALS_EXPIRED).user(username),
        UserDetailsError::Overloaded => PasswordCheckError::Overloaded.report(),
        UserDetailsError::AlreadyExists
        | UserDetailsError::StorageError(_)
        | UserDetailsError::Other(_) => Report::new(Event::AuthenticationBackendError)
            .credential(credential::PASSWORD)
            .error(error),
    }
    .regardless()
}

/// Authenticates `Authorization: Basic` credentials through the
/// [`UserDetailsService`], so a database-backed user store can be given
/// directly to `SecurityTransform`.
///
/// A password check that the [`PasswordCheckLimit`] refused is reported as
/// [`AuthenticationUnavailable`](crate::http::security::AuthenticationUnavailable):
/// the request is answered `503`. Any other failure, a storage error or a
/// password check that did not finish, leaves the request anonymous like
/// wrong credentials, since it may come from one account and not from the
/// others. With the `audit` feature it is logged as an
/// `AUTHENTICATION_BACKEND_ERROR` warning.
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
        let Some((username, password)) = crate::http::security::http_basic::basic_credentials(req)
        else {
            return Box::pin(std::future::ready(None));
        };
        let unavailable = crate::http::security::AuthenticationUnavailable::of(req);
        let refusals = crate::http::security::report::Refusals::of(req);
        let remote_address = crate::http::security::ip_address::client_address(req.request());
        let authenticator = self.clone();
        Box::pin(async move {
            match authenticator
                .check(&username, &password, remote_address)
                .await
            {
                Ok(user) => Some(user),
                Err((err, report)) => {
                    // Not checked, so not refused: the credentials may be
                    // right. Only the refusal of the limit is reported: it
                    // comes from the load of the server alone. A storage
                    // error or a check that failed may come from this one
                    // account, and is answered like wrong credentials.
                    if matches!(err, UserDetailsError::Overloaded) {
                        unavailable.report();
                    } else {
                        refusals.add(report);
                    }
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

    /// Encoder that remembers what it did, and on which thread.
    #[derive(Clone, Default)]
    struct Threads {
        seen: Arc<std::sync::Mutex<Vec<(&'static str, std::thread::ThreadId)>>>,
    }

    impl Threads {
        fn seen(&self) -> Vec<(&'static str, std::thread::ThreadId)> {
            self.seen.lock().unwrap().clone()
        }

        fn note(&self, work: &'static str) {
            let thread = std::thread::current().id();
            self.seen.lock().unwrap().push((work, thread));
        }
    }

    impl PasswordEncoder for Threads {
        fn encode(&self, raw_password: &str) -> String {
            self.note("encode");
            format!("encoded:{raw_password}")
        }

        fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
            self.note("matches");
            encoded_password == format!("encoded:{raw_password}")
        }
    }

    async fn stored_password(service: &InMemoryUserDetailsService, username: &str) -> String {
        let user = service.load_user_by_username(username).await.unwrap();
        user.expect("stored").get_password().to_string()
    }

    #[tokio::test]
    async fn change_password_works_off_the_calling_thread() {
        let encoder = Threads::default();
        let service = InMemoryUserDetailsService::with_encoder(encoder.clone());
        service
            .add_user(User::with_encoded_password(
                "alice",
                "encoded:secret".into(),
            ))
            .await;

        service
            .change_password("alice", "secret", "next")
            .await
            .unwrap();

        assert_eq!(stored_password(&service, "alice").await, "encoded:next");
        let seen = encoder.seen();
        let work: Vec<&str> = seen.iter().map(|(work, _)| *work).collect();
        assert_eq!(work, ["matches", "encode"]);
        let here = std::thread::current().id();
        assert!(seen.iter().all(|(_, thread)| *thread != here));
    }

    #[tokio::test]
    async fn change_password_encodes_nothing_for_a_wrong_old_password() {
        let encoder = Threads::default();
        let service = InMemoryUserDetailsService::with_encoder(encoder.clone());
        service
            .add_user(User::with_encoded_password(
                "alice",
                "encoded:secret".into(),
            ))
            .await;

        let result = service.change_password("alice", "guess", "next").await;
        assert!(matches!(result, Err(UserDetailsError::InvalidCredentials)));
        let work: Vec<&str> = encoder.seen().iter().map(|(work, _)| *work).collect();
        assert_eq!(work, ["matches"]);
        assert_eq!(stored_password(&service, "alice").await, "encoded:secret");
    }

    #[tokio::test]
    async fn change_password_goes_through_the_limit() {
        let encoder = Threads::default();
        let limit = PasswordCheckLimit::new(1, 0);
        let service = InMemoryUserDetailsService::with_encoder(encoder.clone())
            .password_check_limit(limit.clone());
        service
            .add_user(User::with_encoded_password(
                "alice",
                "encoded:secret".into(),
            ))
            .await;

        let taken = limit.occupy();
        let result = service.change_password("alice", "secret", "next").await;
        assert!(matches!(result, Err(UserDetailsError::Overloaded)));
        assert!(encoder.seen().is_empty(), "a refused check was made");
        assert_eq!(stored_password(&service, "alice").await, "encoded:secret");
        assert_eq!(limit.refused(), 1);

        drop(taken);
        service
            .change_password("alice", "secret", "next")
            .await
            .unwrap();
        assert_eq!(limit.pending(), 0);
    }

    #[test]
    fn in_memory_service_uses_the_limit_of_the_process_by_default() {
        let service = service();
        assert!(service
            .password_checks
            .same_as(&PasswordCheckLimit::shared()));

        let own = PasswordCheckLimit::new(1, 0);
        let given = service.password_check_limit(own.clone());
        assert!(given.clone().password_checks.same_as(&own));
    }

    /// Encoder whose check waits until the test lets it go on.
    struct Gated {
        started: tokio::sync::mpsc::UnboundedSender<()>,
        proceed: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl PasswordEncoder for Gated {
        fn encode(&self, raw_password: &str) -> String {
            format!("encoded:{raw_password}")
        }

        fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
            let _ = self.started.send(());
            let _ = self.proceed.lock().unwrap().recv();
            encoded_password == self.encode(raw_password)
        }
    }

    /// The old password is verified outside the lock. A credential replaced
    /// in the meantime must not be overwritten on the strength of a
    /// password that no longer opens the account.
    #[tokio::test]
    async fn change_password_gives_up_when_the_credential_changed_meanwhile() {
        let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
        let (proceed, may_proceed) = std::sync::mpsc::channel();
        let service = InMemoryUserDetailsService::with_encoder(Gated {
            started,
            proceed: std::sync::Mutex::new(may_proceed),
        })
        .password_check_limit(PasswordCheckLimit::new(1, 0));
        service
            .add_user(User::with_encoded_password(
                "alice",
                "encoded:secret".into(),
            ))
            .await;

        let change = {
            let service = service.clone();
            tokio::spawn(async move { service.change_password("alice", "secret", "next").await })
        };
        tokio::time::timeout(Duration::from_secs(10), has_started.recv())
            .await
            .expect("the old password is being verified");
        // The user table is not locked while the passwords are worked on.
        let reset = User::with_encoded_password("alice", "encoded:reset-by-an-admin".into());
        tokio::time::timeout(Duration::from_secs(10), service.update_user(&reset))
            .await
            .expect("the user table is not locked")
            .unwrap();
        proceed.send(()).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), change)
            .await
            .expect("finished")
            .unwrap();
        assert!(matches!(result, Err(UserDetailsError::InvalidCredentials)));
        assert_eq!(
            stored_password(&service, "alice").await,
            "encoded:reset-by-an-admin"
        );
    }

    #[tokio::test]
    async fn change_password_reports_a_user_deleted_meanwhile() {
        let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
        let (proceed, may_proceed) = std::sync::mpsc::channel();
        let service = InMemoryUserDetailsService::with_encoder(Gated {
            started,
            proceed: std::sync::Mutex::new(may_proceed),
        })
        .password_check_limit(PasswordCheckLimit::new(1, 0));
        service
            .add_user(User::with_encoded_password(
                "alice",
                "encoded:secret".into(),
            ))
            .await;

        let change = {
            let service = service.clone();
            tokio::spawn(async move { service.change_password("alice", "secret", "next").await })
        };
        tokio::time::timeout(Duration::from_secs(10), has_started.recv())
            .await
            .expect("the old password is being verified");
        tokio::time::timeout(Duration::from_secs(10), service.delete_user("alice"))
            .await
            .expect("the user table is not locked")
            .unwrap();
        proceed.send(()).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), change)
            .await
            .expect("finished")
            .unwrap();
        assert!(matches!(result, Err(UserDetailsError::NotFound)));
        assert!(!service.user_exists("alice").await.unwrap());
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

    /// Store that takes the spellings of a name that differ by case for one
    /// account and knows it by the lower case one, as a database column with
    /// a case-insensitive collation does.
    #[derive(Clone)]
    struct CaseInsensitive {
        users: InMemoryUserDetailsService,
        lookups: Arc<std::sync::atomic::AtomicUsize>,
        /// Lookups fail while set.
        down: Arc<std::sync::atomic::AtomicBool>,
        /// Every account is refused while set.
        disabled: Arc<std::sync::atomic::AtomicBool>,
    }

    impl CaseInsensitive {
        async fn with(names: &[&str]) -> Self {
            let users = service();
            for name in names {
                users
                    .add_user(User::with_encoded_password(name, "password".into()))
                    .await;
            }
            Self {
                users,
                lookups: Arc::default(),
                down: Arc::default(),
                disabled: Arc::default(),
            }
        }

        fn lookups(&self) -> usize {
            self.lookups.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn disable(&self) {
            self.disabled
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl UserDetailsService for CaseInsensitive {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            use std::sync::atomic::Ordering;
            self.lookups.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(UserDetailsError::StorageError("down".into()));
            }
            if self.disabled.load(Ordering::SeqCst) {
                return Err(UserDetailsError::AccountDisabled);
            }
            self.users
                .load_user_by_username(&username.to_lowercase())
                .await
        }
    }

    #[async_trait]
    impl UserDetailsManager for CaseInsensitive {
        async fn create_user(&self, user: &User) -> Result<(), UserDetailsError> {
            self.users.create_user(user).await
        }

        async fn update_user(&self, user: &User) -> Result<(), UserDetailsError> {
            let name = user.get_username().to_lowercase();
            self.users
                .update_user(&User::with_encoded_password(
                    &name,
                    user.get_password().to_string(),
                ))
                .await
        }

        async fn delete_user(&self, username: &str) -> Result<(), UserDetailsError> {
            self.users.delete_user(&username.to_lowercase()).await
        }

        async fn change_password(
            &self,
            username: &str,
            old_password: &str,
            new_password: &str,
        ) -> Result<(), UserDetailsError> {
            self.users
                .change_password(&username.to_lowercase(), old_password, new_password)
                .await
        }
    }

    async fn password_of<S: UserDetailsService>(service: &S, username: &str) -> Option<String> {
        let user = service.load_user_by_username(username).await.unwrap();
        user.map(|user| user.get_password().to_string())
    }

    #[tokio::test]
    async fn user_is_cached_once_under_the_name_of_the_store() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());

        for spelling in ["Alice", "ALICE", "alice", "alice"] {
            let user = cached.load_user_by_username(spelling).await.unwrap();
            assert_eq!(user.unwrap().get_username(), "alice");
        }

        assert_eq!(cached.cached_count().await, 1);
        assert_eq!(inner.lookups(), 2, "the name of the store is cached");
    }

    /// The old password must not go on working under the spelling that was
    /// cached.
    #[tokio::test]
    async fn write_under_another_spelling_reaches_the_cached_user() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner);
        let spellings = ["alice", "Alice", "ALICE"];

        for spelling in spellings {
            password_of(&cached, spelling).await;
        }
        cached
            .change_password("ALICE", "password", "changed")
            .await
            .unwrap();
        for spelling in spellings {
            let password = password_of(&cached, spelling).await;
            assert_eq!(password.as_deref(), Some("changed"), "{spelling}");
        }

        cached
            .update_user(&User::with_encoded_password("Alice", "reset".into()))
            .await
            .unwrap();
        assert_eq!(
            password_of(&cached, "alice").await.as_deref(),
            Some("reset")
        );

        cached.delete_user("aLICE").await.unwrap();
        for spelling in spellings {
            assert_eq!(password_of(&cached, spelling).await, None, "{spelling}");
        }
    }

    #[tokio::test]
    async fn invalidate_goes_by_the_user_and_not_by_the_spelling() {
        let inner = CaseInsensitive::with(&["alice", "bob"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());
        password_of(&cached, "alice").await;
        password_of(&cached, "bob").await;

        // Written without the wrapper, as another process would.
        inner
            .change_password("alice", "password", "changed")
            .await
            .unwrap();
        cached.invalidate("ALICE").await;

        assert_eq!(cached.cached_count().await, 1, "the others stay");
        assert_eq!(
            password_of(&cached, "alice").await.as_deref(),
            Some("changed")
        );
    }

    #[tokio::test]
    async fn invalidate_drops_everything_when_the_store_cannot_tell_the_user() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());

        password_of(&cached, "alice").await;
        inner.delete_user("alice").await.unwrap();
        cached.invalidate("ALICE").await;
        assert_eq!(password_of(&cached, "alice").await, None, "deleted");

        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());
        password_of(&cached, "alice").await;
        inner.down.store(true, std::sync::atomic::Ordering::SeqCst);
        cached.invalidate("ALICE").await;
        assert_eq!(cached.cached_count().await, 0, "unreachable");
    }

    #[tokio::test]
    async fn new_user_leaves_the_cached_ones() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner);
        password_of(&cached, "alice").await;

        cached
            .create_user(&User::with_encoded_password("bob", "pw".into()))
            .await
            .unwrap();
        assert_eq!(cached.cached_count().await, 1);
    }

    /// Store whose answer is held back until the test lets it go.
    struct Slow {
        users: InMemoryUserDetailsService,
        asked: tokio::sync::Notify,
        answer: tokio::sync::Notify,
    }

    #[async_trait]
    impl UserDetailsService for Slow {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            let user = self.users.load_user_by_username(username).await;
            self.asked.notify_one();
            self.answer.notified().await;
            user
        }
    }

    /// The store answered with the old user, and the cache was invalidated
    /// before that answer arrived.
    #[tokio::test]
    async fn user_loaded_before_an_invalidation_is_not_cached_after_it() {
        let users = service();
        users.add_user(test_user()).await;
        let cached = CachingUserDetailsService::new(Slow {
            users,
            asked: Default::default(),
            answer: Default::default(),
        });

        let load = cached.load_user_by_username("testuser");
        let invalidate = async {
            cached.inner().asked.notified().await;
            cached.clear_cache().await;
            cached.inner().answer.notify_one();
        };
        let (loaded, ()) = futures_util::future::join(load, invalidate).await;

        assert!(loaded.unwrap().is_some());
        assert_eq!(cached.cached_count().await, 0);
    }

    #[tokio::test]
    async fn plain_service_loads_fresh_as_it_loads_by_username() {
        let store = CaseInsensitive::with(&["alice"]).await;

        let user = store.load_user_fresh("ALICE").await.unwrap();
        assert_eq!(user.unwrap().get_username(), "alice");
        assert!(store.load_user_fresh("nobody").await.unwrap().is_none());
        assert_eq!(store.lookups(), 2);

        store.disable();
        let refused = store.load_user_fresh("alice").await;
        assert!(matches!(refused, Err(UserDetailsError::AccountDisabled)));
    }

    /// The account was disabled without the wrapper, as another process
    /// would: the cached path goes on answering with the account as it was.
    #[tokio::test]
    async fn fresh_load_drops_the_entry_of_an_account_the_store_refuses() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());
        password_of(&cached, "alice").await;
        inner.disable();

        let stale = cached.load_user_by_username("alice").await.unwrap();
        assert!(stale.is_some(), "the cache does not know yet");
        assert_eq!(inner.lookups(), 1);

        let fresh = cached.load_user_fresh("alice").await;
        assert!(matches!(fresh, Err(UserDetailsError::AccountDisabled)));
        assert_eq!(cached.cached_count().await, 0);

        let next = cached.load_user_by_username("alice").await;
        assert!(matches!(next, Err(UserDetailsError::AccountDisabled)));
        assert_eq!(inner.lookups(), 3, "the store is asked again");
    }

    #[tokio::test]
    async fn fresh_load_replaces_the_cached_user() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());
        password_of(&cached, "alice").await;

        // Written without the wrapper, as another process would.
        let promoted =
            User::with_encoded_password("alice", "password".into()).roles(&["ADMIN".into()]);
        inner.users.update_user(&promoted).await.unwrap();

        let fresh = cached.load_user_fresh("ALICE").await.unwrap().unwrap();
        assert!(fresh.has_role("ADMIN"));
        assert_eq!(inner.lookups(), 2, "the cache is not read");

        let next = cached.load_user_by_username("alice").await.unwrap();
        assert!(next.unwrap().has_role("ADMIN"));
        assert_eq!(inner.lookups(), 2, "answered from the cache");
        assert_eq!(cached.cached_count().await, 1);
    }

    #[tokio::test]
    async fn fresh_load_drops_the_entry_of_a_user_the_store_no_longer_has() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(inner.clone());
        password_of(&cached, "alice").await;
        inner.users.delete_user("alice").await.unwrap();

        let fresh = cached.load_user_fresh("alice").await.unwrap();
        assert!(fresh.is_none());
        assert_eq!(cached.cached_count().await, 0);
        assert_eq!(password_of(&cached, "alice").await, None);
    }

    #[tokio::test]
    async fn fresh_load_goes_through_a_cache_inside_a_cache() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let cached = CachingUserDetailsService::new(CachingUserDetailsService::new(inner.clone()));
        password_of(&cached, "alice").await;
        inner.disable();

        let fresh = cached.load_user_fresh("alice").await;
        assert!(matches!(fresh, Err(UserDetailsError::AccountDisabled)));
        assert_eq!(cached.cached_count().await, 0);
        assert_eq!(cached.inner().cached_count().await, 0);
    }

    #[tokio::test]
    async fn user_loaded_fresh_before_an_invalidation_is_not_cached_after_it() {
        let users = service();
        users.add_user(test_user()).await;
        let cached = CachingUserDetailsService::new(Slow {
            users,
            asked: Default::default(),
            answer: Default::default(),
        });

        let load = cached.load_user_fresh("testuser");
        let invalidate = async {
            cached.inner().asked.notified().await;
            cached.clear_cache().await;
            cached.inner().answer.notify_one();
        };
        let (loaded, ()) = futures_util::future::join(load, invalidate).await;

        assert!(loaded.unwrap().is_some());
        assert_eq!(cached.cached_count().await, 0);
    }

    /// The invalidation of another user leaves the entry of this one, which
    /// may be older than what the store answered: it is not kept either.
    #[tokio::test]
    async fn fresh_load_that_crossed_an_invalidation_drops_the_entry_in_place() {
        let users = service();
        users.add_user(test_user()).await;
        users.add_user(User::new("other".into(), "pw".into())).await;
        let cached = CachingUserDetailsService::new(Slow {
            users,
            asked: Default::default(),
            answer: Default::default(),
        });
        for name in ["testuser", "other"] {
            let load = cached.load_user_by_username(name);
            let answer = async {
                cached.inner().asked.notified().await;
                cached.inner().answer.notify_one();
            };
            futures_util::future::join(load, answer).await.0.unwrap();
        }
        assert_eq!(cached.cached_count().await, 2);

        let load = cached.load_user_fresh("testuser");
        let invalidate = async {
            cached.inner().asked.notified().await;
            // Cached under that very name: the store is not asked.
            cached.invalidate("other").await;
            cached.inner().answer.notify_one();
        };
        let (loaded, ()) = futures_util::future::join(load, invalidate).await;

        assert!(loaded.unwrap().is_some());
        assert_eq!(cached.cached_count().await, 0);
    }

    /// Store that holds back the answer of its first lookup, read before the
    /// hold, until the test lets it go.
    struct HeldOnce {
        store: CaseInsensitive,
        held: std::sync::atomic::AtomicBool,
        asked: tokio::sync::Notify,
        answer: tokio::sync::Notify,
    }

    impl HeldOnce {
        async fn with(names: &[&str]) -> Self {
            Self {
                store: CaseInsensitive::with(names).await,
                held: Default::default(),
                asked: Default::default(),
                answer: Default::default(),
            }
        }
    }

    #[async_trait]
    impl UserDetailsService for HeldOnce {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            let user = self.store.load_user_by_username(username).await;
            if !self.held.swap(true, std::sync::atomic::Ordering::SeqCst) {
                self.asked.notify_one();
                self.answer.notified().await;
            }
            user
        }
    }

    /// The held load read the store while the account was still accepted.
    /// Its caller gets that user, and the cache must not.
    #[tokio::test]
    async fn load_that_read_the_store_before_a_refusal_is_not_cached_after_a_fresh_load() {
        let cached = CachingUserDetailsService::new(HeldOnce::with(&["alice"]).await);
        let inner = cached.inner();

        let held = cached.load_user_by_username("alice");
        let fresh = async {
            inner.asked.notified().await;
            inner.store.disable();
            let fresh = cached.load_user_fresh("alice").await;
            inner.answer.notify_one();
            fresh
        };
        let (held, fresh) = futures_util::future::join(held, fresh).await;

        assert!(matches!(fresh, Err(UserDetailsError::AccountDisabled)));
        assert!(held.unwrap().is_some(), "read before the refusal");
        assert_eq!(cached.cached_count().await, 0);
        let next = cached.load_user_by_username("alice").await;
        assert!(matches!(next, Err(UserDetailsError::AccountDisabled)));
        assert_eq!(inner.store.lookups(), 3, "the store is asked again");
    }

    #[tokio::test]
    async fn load_that_read_the_store_before_a_change_does_not_replace_a_fresh_load() {
        let cached = CachingUserDetailsService::new(HeldOnce::with(&["alice"]).await);
        let inner = cached.inner();

        let held = cached.load_user_by_username("alice");
        let fresh = async {
            inner.asked.notified().await;
            let promoted =
                User::with_encoded_password("alice", "password".into()).roles(&["ADMIN".into()]);
            inner.store.users.update_user(&promoted).await.unwrap();
            let fresh = cached.load_user_fresh("alice").await;
            inner.answer.notify_one();
            fresh
        };
        let (held, fresh) = futures_util::future::join(held, fresh).await;

        assert!(fresh.unwrap().unwrap().has_role("ADMIN"));
        assert!(!held.unwrap().unwrap().has_role("ADMIN"), "read before");
        let next = cached.load_user_by_username("alice").await.unwrap();
        assert!(next.unwrap().has_role("ADMIN"));
        assert_eq!(inner.store.lookups(), 2, "the fresh user is the cached one");
    }

    /// The held fresh load read the store while the account was still
    /// accepted. Its caller gets that user, and the cache must not.
    #[tokio::test]
    async fn fresh_load_that_read_the_store_before_a_refused_load_is_not_cached_after_it() {
        let cached = CachingUserDetailsService::new(HeldOnce::with(&["alice"]).await);
        let inner = cached.inner();

        let held = cached.load_user_fresh("alice");
        let refused = async {
            inner.asked.notified().await;
            inner.store.disable();
            let refused = cached.load_user_by_username("alice").await;
            inner.answer.notify_one();
            refused
        };
        let (held, refused) = futures_util::future::join(held, refused).await;

        assert!(matches!(refused, Err(UserDetailsError::AccountDisabled)));
        assert!(held.unwrap().is_some(), "read before the refusal");
        assert_eq!(cached.cached_count().await, 0);
        let next = cached.load_user_by_username("alice").await;
        assert!(matches!(next, Err(UserDetailsError::AccountDisabled)));
        assert_eq!(inner.store.lookups(), 3, "the store is asked again");
    }

    /// Store that goes through with a password change nobody waits for.
    #[tokio::test]
    async fn write_that_is_dropped_invalidates_all_the_same() {
        use futures_util::FutureExt;

        struct NeverAnswers(CaseInsensitive);

        #[async_trait]
        impl UserDetailsService for NeverAnswers {
            async fn load_user_by_username(
                &self,
                username: &str,
            ) -> Result<Option<User>, UserDetailsError> {
                self.0.load_user_by_username(username).await
            }
        }

        #[async_trait]
        impl UserDetailsManager for NeverAnswers {
            async fn create_user(&self, _: &User) -> Result<(), UserDetailsError> {
                std::future::pending().await
            }
            async fn update_user(&self, _: &User) -> Result<(), UserDetailsError> {
                std::future::pending().await
            }
            async fn delete_user(&self, _: &str) -> Result<(), UserDetailsError> {
                std::future::pending().await
            }
            async fn change_password(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<(), UserDetailsError> {
                std::future::pending().await
            }
        }

        let inner = NeverAnswers(CaseInsensitive::with(&["alice"]).await);
        let cached = CachingUserDetailsService::new(inner);
        password_of(&cached, "alice").await;

        let change = cached.change_password("Alice", "password", "changed");
        assert!(change.now_or_never().is_none());

        assert_eq!(cached.cached_count().await, 0);
    }

    #[tokio::test]
    async fn principal_is_the_name_of_the_store() {
        let inner = CaseInsensitive::with(&["alice"]).await;
        let auth = UserDetailsAuthenticator::new(
            CachingUserDetailsService::new(inner),
            NoOpPasswordEncoder,
        );
        for spelling in ["Alice", "alice", "ALICE"] {
            let user = auth.authenticate(spelling, "password").await.unwrap();
            assert_eq!(user.get_username(), "alice");
        }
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
    fn authenticator_uses_the_limit_of_the_process_by_default() {
        let authenticator = UserDetailsAuthenticator::new(service(), NoOpPasswordEncoder);
        assert!(authenticator
            .password_checks
            .same_as(&PasswordCheckLimit::shared()));

        let own = PasswordCheckLimit::new(1, 0);
        let given = authenticator.password_check_limit(own.clone());
        assert!(given.clone().password_checks.same_as(&own));
    }

    /// Encoder whose check never returns.
    #[derive(Clone)]
    struct Panicking;

    impl PasswordEncoder for Panicking {
        fn encode(&self, raw_password: &str) -> String {
            raw_password.to_string()
        }

        fn matches(&self, _: &str, _: &str) -> bool {
            panic!("encoder failure")
        }
    }

    #[tokio::test]
    async fn check_that_does_not_finish_accepts_nothing() {
        let service = InMemoryUserDetailsService::with_encoder(Panicking);
        service
            .add_user(User::with_encoded_password("alice", "secret".into()))
            .await;
        let limit = PasswordCheckLimit::new(1, 0);
        let authenticator =
            UserDetailsAuthenticator::new(service, Panicking).password_check_limit(limit.clone());

        for username in ["alice", "ghost"] {
            let result = authenticator.authenticate(username, "secret").await;
            assert!(
                matches!(&result, Err(UserDetailsError::Other(_))),
                "{username}: {result:?}"
            );
        }
        assert_eq!(limit.pending(), 0);
        assert_eq!(limit.refused(), 0);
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

    /// Store that refuses an account, or fails on it.
    #[derive(Clone)]
    pub(super) struct Refusing(pub(super) fn() -> UserDetailsError);

    #[async_trait]
    impl UserDetailsService for Refusing {
        async fn load_user_by_username(&self, _: &str) -> Result<Option<User>, UserDetailsError> {
            Err((self.0)())
        }
    }

    /// Answered at once, such an account would be told from the others.
    #[tokio::test]
    async fn account_the_store_refuses_costs_a_password_check() {
        let errors: [fn() -> UserDetailsError; 8] = [
            || UserDetailsError::NotFound,
            || UserDetailsError::InvalidCredentials,
            || UserDetailsError::AccountLocked,
            || UserDetailsError::AccountDisabled,
            || UserDetailsError::AccountExpired,
            || UserDetailsError::CredentialsExpired,
            || UserDetailsError::StorageError("one row".into()),
            || UserDetailsError::Other("one row".into()),
        ];
        for error in errors {
            let encoder = Recording::default();
            let authenticator = UserDetailsAuthenticator::new(Refusing(error), encoder.clone());

            let result = authenticator.authenticate("alice", "secret").await;

            assert_eq!(result.unwrap_err().to_string(), error().to_string());
            let checks = encoder.checks();
            assert_eq!(checks.len(), 1, "{}", error());
            assert_eq!(checks[0].0, *authenticator.dummy_hash);
        }
    }

    /// The error of the store stands when that check does not finish.
    #[tokio::test]
    async fn error_of_the_store_outlives_a_check_that_panics() {
        let store = Refusing(|| UserDetailsError::AccountDisabled);
        let result = UserDetailsAuthenticator::new(store, Panicking)
            .authenticate("alice", "secret")
            .await;
        assert!(matches!(result, Err(UserDetailsError::AccountDisabled)));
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
        attempt(auth, header).await.0
    }

    /// The user, and whether the credentials were reported as not checked.
    async fn attempt<A: AsyncAuthenticator>(
        auth: &A,
        header: Option<String>,
    ) -> (Option<User>, bool) {
        let mut req = TestRequest::default();
        if let Some(header) = header {
            req = req.insert_header(("Authorization", header));
        }
        let req = req.to_srv_request();
        let user = auth.authenticate_request(&req).await;
        let unavailable = crate::http::security::AuthenticationUnavailable::of(&req);
        (user, unavailable.is_reported())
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
    async fn credentials_that_were_checked_are_not_reported_as_unchecked() {
        let auth = authenticator().await;

        for header in [
            Some(basic("alice", "secret")),
            Some(basic("alice", "wrong")),
            Some(basic("mallory", "secret")),
            Some("Bearer secret".to_string()),
            None,
        ] {
            let (_, unavailable) = attempt(&auth, header.clone()).await;
            assert!(!unavailable, "{header:?}");
        }
    }

    #[tokio::test]
    async fn storage_error_is_anonymous() {
        let auth = UserDetailsAuthenticator::new(FailingService, NoOpPasswordEncoder);

        let (user, unavailable) = attempt(&auth, Some(basic("alice", "secret"))).await;
        assert!(user.is_none());
        assert!(!unavailable);
    }

    /// Encoder whose check never returns.
    #[derive(Clone)]
    struct Panicking;

    impl PasswordEncoder for Panicking {
        fn encode(&self, raw_password: &str) -> String {
            raw_password.to_string()
        }

        fn matches(&self, _: &str, _: &str) -> bool {
            panic!("encoder failure")
        }
    }

    /// A check may fail on the stored hash of one account: answered
    /// otherwise than a wrong password, it would tell that account from the
    /// others.
    #[tokio::test]
    async fn check_that_does_not_finish_is_anonymous() {
        let service = InMemoryUserDetailsService::with_encoder(Panicking);
        service
            .add_user(User::with_encoded_password("alice", "secret".into()))
            .await;
        let limit = PasswordCheckLimit::new(1, 0);
        let auth =
            UserDetailsAuthenticator::new(service, Panicking).password_check_limit(limit.clone());

        for username in ["alice", "ghost"] {
            let (user, unavailable) = attempt(&auth, Some(basic(username, "secret"))).await;
            assert!(user.is_none(), "{username}");
            assert!(!unavailable, "{username}");
        }
        assert_eq!(limit.pending(), 0);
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

        let taken = limit.occupy();
        assert!(matches!(
            auth.authenticate("alice", "secret").await,
            Err(UserDetailsError::Overloaded)
        ));
        let (user, unavailable) = attempt(&auth, Some(basic("alice", "secret"))).await;
        assert!(user.is_none());
        assert!(
            unavailable,
            "credentials that were not checked pass for refused"
        );
        assert_eq!(service.lookups(), 0, "the store was asked for nothing");
        assert_eq!(limit.refused(), 2);

        drop(taken);
        let user = auth.authenticate("alice", "secret").await.unwrap();
        assert_eq!(user.get_username(), "alice");
        assert_eq!(service.lookups(), 1);
        assert_eq!(limit.pending(), 0);
    }

    /// Store that answers only once the test lets it.
    #[derive(Clone)]
    struct SlowService {
        asked: tokio::sync::mpsc::UnboundedSender<()>,
        answer: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl UserDetailsService for SlowService {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            let _ = self.asked.send(());
            self.answer.notified().await;
            Ok(
                (username == "alice")
                    .then(|| User::with_encoded_password("alice", "secret".into())),
            )
        }
    }

    /// A store that stops answering must not keep every other password
    /// check of the process out.
    #[tokio::test]
    async fn store_that_does_not_answer_holds_no_place() {
        let (asked, mut was_asked) = tokio::sync::mpsc::unbounded_channel();
        let answer = Arc::new(tokio::sync::Notify::new());
        let limit = PasswordCheckLimit::new(1, 0);
        let auth = UserDetailsAuthenticator::new(
            SlowService {
                asked,
                answer: Arc::clone(&answer),
            },
            NoOpPasswordEncoder,
        )
        .password_check_limit(limit.clone());

        let login = {
            let auth = auth.clone();
            tokio::spawn(async move { auth.authenticate("alice", "secret").await })
        };
        tokio::time::timeout(Duration::from_secs(10), was_asked.recv())
            .await
            .expect("the store was asked");

        assert_eq!(limit.pending(), 0);
        assert_eq!(limit.run(|| true).await, Ok(true));
        assert_eq!(limit.refused(), 0);

        answer.notify_one();
        let user = tokio::time::timeout(Duration::from_secs(10), login)
            .await
            .expect("finished")
            .unwrap();
        assert_eq!(user.unwrap().get_username(), "alice");
    }

    /// Store during whose lookup the limit fills up.
    #[derive(Clone)]
    struct FillingService {
        limit: PasswordCheckLimit,
        taken: Arc<std::sync::Mutex<Vec<Box<dyn std::any::Any + Send>>>>,
    }

    #[async_trait]
    impl UserDetailsService for FillingService {
        async fn load_user_by_username(
            &self,
            username: &str,
        ) -> Result<Option<User>, UserDetailsError> {
            let place = Box::new(self.limit.occupy());
            self.taken.lock().unwrap().push(place);
            Ok(
                (username == "alice")
                    .then(|| User::with_encoded_password("alice", "secret".into())),
            )
        }
    }

    #[tokio::test]
    async fn check_refused_once_the_user_is_loaded_accepts_nothing() {
        let limit = PasswordCheckLimit::new(1, 0);
        let service = FillingService {
            limit: limit.clone(),
            taken: Arc::default(),
        };
        let auth = UserDetailsAuthenticator::new(service.clone(), NoOpPasswordEncoder)
            .password_check_limit(limit.clone());

        assert!(matches!(
            auth.authenticate("alice", "secret").await,
            Err(UserDetailsError::Overloaded)
        ));
        assert_eq!(limit.refused(), 1);

        service.taken.lock().unwrap().clear();
        let (user, unavailable) = attempt(&auth, Some(basic("alice", "secret"))).await;
        assert!(user.is_none());
        assert!(unavailable);
        assert_eq!(limit.refused(), 2);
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

    mod login_attempts {
        use super::tests::Refusing;
        use super::*;
        use crate::http::security::login_attempt::testing::Recording as RecordingGuard;
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        type Guarded = UserDetailsAuthenticator<InMemoryUserDetailsService, NoOpPasswordEncoder>;

        async fn guarded(guard: &Arc<RecordingGuard>) -> Guarded {
            authenticator().await.login_attempt_guard(Arc::clone(guard))
        }

        fn alice() -> LoginAttempt {
            LoginAttempt::new("alice", None)
        }

        fn invalid<T: std::fmt::Debug>(result: &Result<T, UserDetailsError>) -> bool {
            matches!(result, Err(UserDetailsError::InvalidCredentials))
        }

        #[tokio::test]
        async fn guard_is_asked_first_and_told_of_a_wrong_password() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = guarded(&guard).await;

            assert!(invalid(&auth.authenticate("alice", "wrong").await));

            assert_eq!(guard.calls(), [("permits", alice()), ("failed", alice())]);
        }

        #[tokio::test]
        async fn guard_confirms_a_right_password() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = guarded(&guard).await;

            let user = auth.authenticate("alice", "secret").await;
            assert_eq!(user.expect("authenticated").get_username(), "alice");

            assert_eq!(
                guard.calls(),
                [("permits", alice()), ("succeeded", alice())]
            );
        }

        /// Encoder that counts its checks.
        #[derive(Clone, Default)]
        struct Counting {
            checks: Arc<AtomicUsize>,
            /// Those made against the hash of the only user.
            of_the_account: Arc<AtomicUsize>,
        }

        impl PasswordEncoder for Counting {
            fn encode(&self, raw_password: &str) -> String {
                raw_password.to_string()
            }

            fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
                self.checks.fetch_add(1, Ordering::SeqCst);
                if encoded_password == "secret" {
                    self.of_the_account.fetch_add(1, Ordering::SeqCst);
                }
                raw_password == encoded_password
            }
        }

        /// A refusal that skipped the check would be answered sooner than a
        /// wrong password, and tell a locked account from the others.
        #[tokio::test]
        async fn refused_attempt_is_checked_and_answered_like_wrong_credentials() {
            let encoder = Counting::default();
            let guard = Arc::new(RecordingGuard::refusing());
            let auth = UserDetailsAuthenticator::new(SingleUserService, encoder.clone())
                .login_attempt_guard(Arc::clone(&guard));

            let refused = auth.authenticate("alice", "secret").await;
            let wrong = UserDetailsAuthenticator::new(SingleUserService, NoOpPasswordEncoder)
                .authenticate("alice", "wrong")
                .await;
            assert!(invalid(&refused));
            assert_eq!(
                refused.unwrap_err().to_string(),
                wrong.unwrap_err().to_string()
            );
            assert_eq!(encoder.checks.load(Ordering::SeqCst), 1);

            let (user, unavailable) = attempt(&auth, Some(basic("alice", "secret"))).await;
            assert!(user.is_none());
            assert!(!unavailable, "a refusal is answered like wrong credentials");
            assert_eq!(encoder.checks.load(Ordering::SeqCst), 2);
            assert_eq!(guard.names(), ["permits", "permits"]);
        }

        #[tokio::test]
        async fn login_the_guard_does_not_confirm_is_refused() {
            let guard = Arc::new(RecordingGuard::rejecting_success());
            let auth = guarded(&guard).await;

            assert!(invalid(&auth.authenticate("alice", "secret").await));
            assert!(authenticate(&auth, Some(basic("alice", "secret")))
                .await
                .is_none());

            assert_eq!(
                guard.names(),
                ["permits", "succeeded", "permits", "succeeded"]
            );
        }

        #[tokio::test]
        async fn user_the_store_does_not_have_is_reported_as_unknown() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = guarded(&guard).await;

            assert!(invalid(&auth.authenticate("ghost", "secret").await));

            let ghost = LoginAttempt::new("ghost", None).unknown_user();
            assert_eq!(
                guard.calls(),
                [("permits", ghost.clone()), ("failed", ghost)]
            );
        }

        /// Store that does not tell the case of a username, as a database
        /// column with a case-insensitive collation does not.
        #[derive(Clone)]
        struct CaseBlind;

        #[async_trait]
        impl UserDetailsService for CaseBlind {
            async fn load_user_by_username(
                &self,
                username: &str,
            ) -> Result<Option<User>, UserDetailsError> {
                Ok(username
                    .eq_ignore_ascii_case("alice")
                    .then(|| User::with_encoded_password("alice", "secret".into())))
            }
        }

        /// Counted by the name the client sent, each spelling of one account
        /// would get attempts of its own.
        #[tokio::test]
        async fn guard_is_given_the_name_the_store_knows_the_user_by() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = UserDetailsAuthenticator::new(CaseBlind, NoOpPasswordEncoder)
                .login_attempt_guard(Arc::clone(&guard));

            for spelling in ["Alice", "ALICE", "alice"] {
                assert!(invalid(&auth.authenticate(spelling, "wrong").await));
            }

            let calls = guard.calls();
            assert_eq!(calls.len(), 6);
            for (_, attempt) in calls {
                assert_eq!(attempt, alice());
            }
        }

        #[tokio::test]
        async fn guard_is_told_of_an_account_the_store_refuses() {
            let cases: [(fn() -> UserDetailsError, _); 9] = [
                (|| UserDetailsError::AccountLocked, "failed"),
                (|| UserDetailsError::AccountDisabled, "failed"),
                (|| UserDetailsError::AccountExpired, "failed"),
                (|| UserDetailsError::CredentialsExpired, "failed"),
                (|| UserDetailsError::NotFound, "failed"),
                (|| UserDetailsError::InvalidCredentials, "failed"),
                // Nothing is known of these: an outage must lock nobody.
                (|| UserDetailsError::AlreadyExists, "abandoned"),
                (
                    || UserDetailsError::StorageError("down".into()),
                    "abandoned",
                ),
                (|| UserDetailsError::Other("down".into()), "abandoned"),
            ];
            for (error, end) in cases {
                let who = || alice().unknown_user();
                let guard = Arc::new(RecordingGuard::default());
                let auth = UserDetailsAuthenticator::new(Refusing(error), NoOpPasswordEncoder)
                    .login_attempt_guard(Arc::clone(&guard));

                let failed = auth.authenticate("alice", "secret").await;

                assert_eq!(failed.unwrap_err().to_string(), error().to_string());
                assert_eq!(guard.calls(), [("permits", who()), (end, who())]);
            }
        }

        #[tokio::test]
        async fn refused_attempt_on_an_account_the_store_refuses_ends_alike() {
            let guard = Arc::new(RecordingGuard::refusing());
            let encoder = Counting::default();
            let store = Refusing(|| UserDetailsError::AccountDisabled);
            let auth = UserDetailsAuthenticator::new(store, encoder.clone())
                .login_attempt_guard(Arc::clone(&guard));

            let refused = auth.authenticate("alice", "secret").await;

            assert!(matches!(refused, Err(UserDetailsError::AccountDisabled)));
            assert_eq!(encoder.checks.load(Ordering::SeqCst), 1);
            assert_eq!(guard.names(), ["permits"]);
        }

        #[tokio::test]
        async fn check_refused_before_the_lookup_is_not_reported_to_the_guard() {
            let guard = Arc::new(RecordingGuard::default());
            let limit = PasswordCheckLimit::new(1, 0);
            let auth = guarded(&guard).await.password_check_limit(limit.clone());

            let _taken = limit.occupy();
            assert!(matches!(
                auth.authenticate("alice", "wrong").await,
                Err(UserDetailsError::Overloaded)
            ));
            assert!(guard.calls().is_empty());
        }

        #[tokio::test]
        async fn check_refused_once_the_user_is_loaded_is_not_reported_as_a_failure() {
            let guard = Arc::new(RecordingGuard::default());
            let limit = PasswordCheckLimit::new(1, 0);
            let service = FillingService {
                limit: limit.clone(),
                taken: Arc::default(),
            };
            let auth = UserDetailsAuthenticator::new(service, NoOpPasswordEncoder)
                .password_check_limit(limit)
                .login_attempt_guard(Arc::clone(&guard));

            assert!(matches!(
                auth.authenticate("alice", "wrong").await,
                Err(UserDetailsError::Overloaded)
            ));
            assert_eq!(
                guard.names(),
                ["permits", "abandoned"],
                "neither a failure nor a success"
            );
        }

        #[tokio::test]
        async fn check_that_panics_is_reported_as_a_failure() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = UserDetailsAuthenticator::new(SingleUserService, Panicking)
                .password_check_limit(PasswordCheckLimit::new(1, 0))
                .login_attempt_guard(Arc::clone(&guard));

            assert!(matches!(
                auth.authenticate("alice", "secret").await,
                Err(UserDetailsError::Other(_))
            ));
            assert_eq!(guard.names(), ["permits", "failed"]);
        }

        #[tokio::test]
        async fn guard_is_given_the_address_of_the_client() {
            let guard = Arc::new(RecordingGuard::default());
            let auth = guarded(&guard).await;
            let given: IpAddr = "192.0.2.7".parse().unwrap();
            let peer: IpAddr = "198.51.100.4".parse().unwrap();

            let wrong = auth.authenticate_from("alice", "wrong", Some(given)).await;
            assert!(invalid(&wrong));

            let req = TestRequest::default()
                .peer_addr(SocketAddr::new(peer, 4000))
                .insert_header(("Authorization", basic("alice", "wrong")))
                .to_srv_request();
            assert!(auth.authenticate_request(&req).await.is_none());

            // Behind the middleware: the address it resolved, not the peer,
            // which is the proxy there.
            let resolved: IpAddr = "203.0.113.9".parse().unwrap();
            let req = TestRequest::default()
                .peer_addr(SocketAddr::new(peer, 4000))
                .insert_header(("Authorization", basic("alice", "wrong")))
                .to_srv_request();
            crate::http::security::ip_address::remember_client_address(&req, Some(resolved));
            assert!(auth.authenticate_request(&req).await.is_none());

            let addresses: Vec<_> = guard
                .calls()
                .into_iter()
                .map(|(_, attempt)| attempt.remote_address())
                .collect();
            assert_eq!(
                addresses,
                [
                    Some(given),
                    Some(given),
                    Some(peer),
                    Some(peer),
                    Some(resolved),
                    Some(resolved)
                ]
            );
        }

        /// A guard is a trait object, which carries neither trait: the
        /// authenticator must not lose them for holding one.
        #[test]
        fn authenticator_keeps_the_unwind_safety_of_its_store_and_encoder() {
            #[derive(Clone)]
            struct NoUsers;

            #[async_trait]
            impl UserDetailsService for NoUsers {
                async fn load_user_by_username(
                    &self,
                    _username: &str,
                ) -> Result<Option<User>, UserDetailsError> {
                    Ok(None)
                }
            }

            fn unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
            unwind_safe::<UserDetailsAuthenticator<NoUsers, NoOpPasswordEncoder>>();
        }

        #[cfg(feature = "account-lock")]
        mod with_account_locks {
            use super::*;
            use crate::http::security::account::{AccountLockManager, LockConfig};
            use std::time::Duration;

            fn locks(max_attempts: u32) -> AccountLockManager {
                AccountLockManager::new(
                    LockConfig::new()
                        .max_attempts(max_attempts)
                        .lockout_duration(Duration::from_secs(3600)),
                )
            }

            #[tokio::test]
            async fn account_is_locked_after_the_configured_failures() {
                let encoder = Counting::default();
                let locks = locks(2);
                let auth = UserDetailsAuthenticator::new(SingleUserService, encoder.clone())
                    .login_attempt_guard(locks.clone());

                for _ in 0..2 {
                    assert!(invalid(&auth.authenticate("alice", "wrong").await));
                }
                assert!(locks.is_locked("alice").await);

                assert!(
                    invalid(&auth.authenticate("alice", "secret").await),
                    "the right password of a locked account"
                );
                assert_eq!(
                    encoder.checks.load(Ordering::SeqCst),
                    3,
                    "checked all the same"
                );

                locks.unlock("alice").await;
                assert!(auth.authenticate("alice", "secret").await.is_ok());
            }

            /// An account the store refuses waits for the attempts in
            /// progress like the others: answered sooner, it would be told
            /// from them.
            #[tokio::test]
            async fn every_name_waits_for_the_attempts_in_progress() {
                async fn waits<S>(store: S)
                where
                    S: UserDetailsService + Clone + 'static,
                {
                    let locks = locks(2);
                    let auth = UserDetailsAuthenticator::new(store, NoOpPasswordEncoder)
                        .login_attempt_guard(locks.clone());
                    let running = locks.begin_attempt("alice", None).await.unwrap();
                    let _other = locks.begin_attempt("alice", None).await.unwrap();

                    let login = auth.authenticate("alice", "wrong");
                    tokio::pin!(login);
                    let early = tokio::time::timeout(Duration::from_millis(100), &mut login).await;
                    assert!(early.is_err(), "it did not wait: {early:?}");
                    drop(running);
                    assert!(login.await.is_err());
                }

                waits(SingleUserService).await;
                waits(Refusing(|| UserDetailsError::NotFound)).await;
                waits(Refusing(|| UserDetailsError::AccountDisabled)).await;
                waits(Refusing(|| UserDetailsError::StorageError("row".into()))).await;
            }

            #[tokio::test]
            async fn account_the_store_refuses_is_locked_and_an_outage_locks_nobody() {
                for (error, locked) in [
                    (
                        (|| UserDetailsError::AccountDisabled) as fn() -> UserDetailsError,
                        true,
                    ),
                    (|| UserDetailsError::StorageError("down".into()), false),
                ] {
                    let locks = locks(2);
                    let auth = UserDetailsAuthenticator::new(Refusing(error), NoOpPasswordEncoder)
                        .login_attempt_guard(locks.clone());
                    for _ in 0..4 {
                        let refused = auth.authenticate("alice", "secret").await;
                        assert_eq!(refused.unwrap_err().to_string(), error().to_string());
                    }
                    let next = locks.begin_attempt("alice", None).await;
                    assert_eq!(next.is_err(), locked, "{}", error());
                }
            }

            /// The store may take any number of spellings for the account it
            /// refuses: they are names a client makes up.
            #[tokio::test]
            async fn spellings_of_a_refused_account_push_out_no_account() {
                let locks =
                    AccountLockManager::new(LockConfig::new().max_attempts(2).max_records(10));
                for _ in 0..2 {
                    locks.record_failure("bob").await;
                }
                let store = Refusing(|| UserDetailsError::AccountDisabled);
                let auth = UserDetailsAuthenticator::new(store, NoOpPasswordEncoder)
                    .login_attempt_guard(locks.clone());

                for i in 0..40 {
                    let refused = auth.authenticate(&format!("alice{i}"), "wrong").await;
                    assert!(matches!(refused, Err(UserDetailsError::AccountDisabled)));
                }

                assert!(locks.is_locked("bob").await);
                assert_eq!(locks.record_count().await, 1);
            }

            /// The refusal names the account, the lock does not: the guard
            /// only has what was typed.
            #[cfg(feature = "audit")]
            #[tokio::test]
            async fn login_on_a_refused_account_is_logged_with_its_reason() {
                let captured = crate::http::security::audit::testing::Captured::start();
                let store = Refusing(|| UserDetailsError::AccountDisabled);
                let auth = UserDetailsAuthenticator::new(store, NoOpPasswordEncoder)
                    .login_attempt_guard(locks(1));

                assert!(auth.authenticate("alice", "wrong").await.is_err());

                let lock = &captured.of_type("ACCOUNT_LOCKED")[0];
                assert_eq!(lock.field("user"), "");
                assert_eq!(lock.field("unknown_user"), "true");
                let refusal = &captured.of_type("AUTHENTICATION_FAILURE")[0];
                assert_eq!(refusal.field("reason"), "account_disabled");
                assert_eq!(refusal.field("user"), "\"alice\"");
            }

            /// The passwords beyond the attempts cost a check, against a hash
            /// that belongs to nobody.
            #[tokio::test]
            async fn parallel_wrong_passwords_share_the_attempts() {
                let encoder = Counting::default();
                let locks = locks(5);
                let auth = UserDetailsAuthenticator::new(SingleUserService, encoder.clone())
                    .password_check_limit(PasswordCheckLimit::new(16, 100))
                    .login_attempt_guard(locks.clone());

                let guesses: Vec<String> = (0..50).map(|i| format!("guess-{i}")).collect();
                let outcomes = futures_util::future::join_all(
                    guesses
                        .iter()
                        .map(|guess| auth.authenticate("alice", guess)),
                )
                .await;

                assert!(outcomes.iter().all(invalid));
                assert_eq!(encoder.of_the_account.load(Ordering::SeqCst), 5);
                assert_eq!(encoder.checks.load(Ordering::SeqCst), 50);
                assert!(locks.is_locked("alice").await);
            }

            #[tokio::test]
            async fn right_password_resets_the_count() {
                let locks = locks(2);
                let auth = authenticator().await.login_attempt_guard(locks.clone());

                for password in ["wrong", "secret", "wrong"] {
                    let _ = auth.authenticate("alice", password).await;
                }

                assert!(!locks.is_locked("alice").await);
                assert!(auth.authenticate("alice", "secret").await.is_ok());
            }

            #[tokio::test]
            async fn spellings_of_one_account_share_its_lock() {
                let locks = locks(2);
                let auth = UserDetailsAuthenticator::new(CaseBlind, NoOpPasswordEncoder)
                    .login_attempt_guard(locks.clone());

                assert!(invalid(&auth.authenticate("Alice", "wrong").await));
                assert!(invalid(&auth.authenticate("ALICE", "wrong").await));

                assert!(locks.is_locked("alice").await);
                assert!(invalid(&auth.authenticate("aLiCe", "secret").await));
                assert_eq!(locks.record_count().await, 1);
            }

            /// Names the store compares exactly, and the guard does not: two
            /// spellings sent together must not be checked together when the account
            /// exists if they wait for each other when it does not.
            #[tokio::test]
            async fn spellings_sent_together_are_checked_alike_whether_the_account_exists() {
                /// Encoder that remembers how many checks ran at once.
                #[derive(Clone, Default)]
                struct Overlap {
                    running: Arc<AtomicUsize>,
                    peak: Arc<AtomicUsize>,
                    made: Arc<AtomicUsize>,
                }

                impl PasswordEncoder for Overlap {
                    fn encode(&self, raw_password: &str) -> String {
                        raw_password.to_string()
                    }

                    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
                        self.made.fetch_add(1, Ordering::SeqCst);
                        let running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
                        self.peak.fetch_max(running, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        self.running.fetch_sub(1, Ordering::SeqCst);
                        raw_password == encoded_password
                    }
                }

                for existing in ["alice", "bob"] {
                    let encoder = Overlap::default();
                    let locks = AccountLockManager::new(LockConfig::new().max_attempts(5));
                    let store = InMemoryUserDetailsService::with_encoder(encoder.clone());
                    store
                        .add_user(User::with_encoded_password(existing, "secret".to_string()))
                        .await;
                    let auth = UserDetailsAuthenticator::new(store, encoder.clone())
                        .password_check_limit(PasswordCheckLimit::new(4, 4))
                        .login_attempt_guard(locks);

                    for _ in 0..4 {
                        let _ = auth.authenticate("ALICE", "wrong").await;
                    }
                    let _ = futures_util::future::join(
                        auth.authenticate("ALICE", "wrong"),
                        auth.authenticate("alice", "wrong"),
                    )
                    .await;

                    assert_eq!(encoder.made.load(Ordering::SeqCst), 6);
                    assert_eq!(encoder.peak.load(Ordering::SeqCst), 1, "{existing} exists");
                }
            }

            /// Made-up usernames must not fill the table of the locks.
            #[tokio::test]
            async fn unknown_users_leave_no_record() {
                let locks = locks(1);
                let auth = authenticator().await.login_attempt_guard(locks.clone());

                for username in ["mallory", "trudy", "mallory"] {
                    assert!(invalid(&auth.authenticate(username, "guess").await));
                }

                assert_eq!(locks.record_count().await, 0);
                assert!(!locks.is_locked("mallory").await);
            }

            /// Encoder whose check waits until the test lets it go on.
            #[derive(Clone)]
            struct Gated {
                started: tokio::sync::mpsc::UnboundedSender<()>,
                proceed: Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
            }

            impl PasswordEncoder for Gated {
                fn encode(&self, raw_password: &str) -> String {
                    raw_password.to_string()
                }

                fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
                    let _ = self.started.send(());
                    let _ = self.proceed.lock().unwrap().recv();
                    raw_password == encoded_password
                }
            }

            /// The guard permitted the attempt, and the failures of others
            /// locked the account while its password was being checked.
            #[tokio::test]
            async fn lock_set_during_the_check_refuses_the_right_password() {
                let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
                let (proceed, gate) = std::sync::mpsc::channel();
                let encoder = Gated {
                    started,
                    proceed: Arc::new(std::sync::Mutex::new(gate)),
                };
                let locks = locks(2);
                let auth = UserDetailsAuthenticator::new(SingleUserService, encoder)
                    .password_check_limit(PasswordCheckLimit::new(1, 0))
                    .login_attempt_guard(locks.clone());

                let login = auth.authenticate("alice", "secret");
                let lock = async {
                    has_started.recv().await.expect("the check started");
                    locks.record_failure("alice").await;
                    locks.record_failure("alice").await;
                    proceed.send(()).expect("the check is waiting");
                };
                let (outcome, ()) = futures_util::future::join(login, lock).await;

                assert!(
                    invalid(&outcome),
                    "the account was locked before the check ended"
                );
                assert!(
                    locks.is_locked("alice").await,
                    "a refused login lifts no lock"
                );
            }
        }
    }

    mod through_middleware {
        use super::*;
        use crate::http::security::authorizer::{Access, RequestMatcherAuthorizer};
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::AuthenticatedUser;
        use actix_web::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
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

        /// The credentials were not looked at: a 401 would tell a browser
        /// to ask for them again and a script that they are wrong.
        #[actix_web::test]
        async fn check_that_is_refused_is_answered_as_unavailable() {
            let app = app!(limited);
            let request = || get("/whoami", Some(basic("alice", "secret"))).to_request();

            let taken = LIMIT.occupy();
            let res = call_service(&app, request()).await;
            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(res.headers().get(RETRY_AFTER).unwrap(), "1");
            assert!(!res.headers().contains_key(WWW_AUTHENTICATE));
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
            assert!(res.headers().contains_key(WWW_AUTHENTICATE));
        }
    }
}
