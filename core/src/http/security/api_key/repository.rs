//! API Key repository trait and implementations.

use super::key::ApiKey;
use crate::http::security::constant_time::constant_time_eq_str;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::RwLock;

/// Trait for loading API keys.
///
/// Implement this trait to provide custom storage backends for API keys
/// (e.g., database, Redis, external service).
///
/// # Security
///
/// Treat API keys like passwords: do not store them in clear text. Store a
/// SHA-256 digest of each key, hash the presented key and look the digest up,
/// so a leaked table does not leak usable credentials. Any comparison of the
/// presented key against a stored value must be constant time
/// ([`constant_time_eq_str`]); a hashed lookup by exact digest match in the
/// database is fine, since the digest is not secret. Give each stored key an
/// opaque [`id`](ApiKey::id) and an [`owner`](ApiKey::owner): one of them is
/// the principal name reported to the application.
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::api_key::{ApiKey, ApiKeyRepository};
/// use sha2::{Digest, Sha256};
///
/// struct DatabaseApiKeyRepository {
///     pool: DbPool,
/// }
///
/// impl ApiKeyRepository for DatabaseApiKeyRepository {
///     fn find_by_key(&self, key: &str) -> Option<ApiKey> {
///         let digest = hex::encode(Sha256::digest(key.as_bytes()));
///         self.pool.query("SELECT * FROM api_keys WHERE key_sha256 = ?", &[&digest])
///             .ok()
///             .map(|row| ApiKey::new(key)
///                 .id(row.id)
///                 .name(row.name)
///                 .owner(row.owner)
///                 .roles(row.roles)
///                 .authorities(row.authorities)
///                 .enabled(row.enabled))
///     }
/// }
/// ```
pub trait ApiKeyRepository: Send + Sync {
    /// Finds an API key by its value.
    ///
    /// Returns `Some(ApiKey)` if found, `None` otherwise.
    ///
    /// The authenticator never passes a blank `key`: a blank header or
    /// parameter is treated as absent. The key returned must have a value
    /// too, normally `key` itself as in the example above. One whose value
    /// is blank is refused, whatever it was matched on, so a repository that
    /// looks keys up by digest must not return `ApiKey::new("")`.
    fn find_by_key(&self, key: &str) -> Option<ApiKey>;
}

/// Trait for loading API keys from an asynchronous store (a database pool,
/// Redis, a remote service).
///
/// Used by [`AsyncApiKeyAuthenticator`](super::AsyncApiKeyAuthenticator).
/// The [security guidance](ApiKeyRepository#security) of
/// [`ApiKeyRepository`] applies unchanged: look keys up by digest, never
/// store them in clear text.
///
/// The future does not have to be `Send`. Return `None` both for an unknown
/// key and for a storage error, so the request is treated as unauthenticated.
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::api_key::{ApiKey, AsyncApiKeyRepository};
/// use sha2::{Digest, Sha256};
///
/// struct PgApiKeyRepository {
///     pool: sqlx::PgPool,
/// }
///
/// impl AsyncApiKeyRepository for PgApiKeyRepository {
///     async fn find_by_key(&self, key: &str) -> Option<ApiKey> {
///         let digest = hex::encode(Sha256::digest(key.as_bytes()));
///         let row = sqlx::query!("SELECT id, owner, roles FROM api_keys WHERE key_sha256 = $1", digest)
///             .fetch_optional(&self.pool)
///             .await
///             .ok()??;
///         Some(ApiKey::new(key).id(row.id).owner(row.owner).roles(row.roles))
///     }
/// }
/// ```
pub trait AsyncApiKeyRepository {
    /// Finds an API key by its value.
    ///
    /// As for [`ApiKeyRepository::find_by_key`], `key` is never blank and
    /// the key returned must have a value.
    fn find_by_key(&self, key: &str) -> impl Future<Output = Option<ApiKey>>;
}

/// In-memory implementation of `ApiKeyRepository`.
///
/// Useful for development, testing, and simple applications. Keys are held
/// in clear text in memory; lookups compare the presented key against every
/// stored key in constant time. The `Debug` output shows only the key count.
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::api_key::{ApiKey, InMemoryApiKeyRepository};
///
/// let repository = InMemoryApiKeyRepository::new()
///     .with_key(ApiKey::new("sk_live_abc123")
///         .name("Production Key")
///         .roles(vec!["API_USER".into()])
///         .authorities(vec!["api:read".into()]))
///     .with_key(ApiKey::new("sk_test_xyz789")
///         .name("Test Key")
///         .roles(vec!["API_USER".into(), "API_ADMIN".into()])
///         .authorities(vec!["api:read".into(), "api:write".into()]));
/// ```
pub struct InMemoryApiKeyRepository {
    keys: RwLock<HashMap<String, ApiKey>>,
}

impl fmt::Debug for InMemoryApiKeyRepository {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryApiKeyRepository")
            .field("keys", &self.len())
            .finish()
    }
}

impl Default for InMemoryApiKeyRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryApiKeyRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self {
            keys: RwLock::new(HashMap::new()),
        }
    }

    /// Adds an API key to the repository.
    pub fn with_key(self, key: ApiKey) -> Self {
        self.add_key(key);
        self
    }

    /// Adds an API key to the repository.
    pub fn add_key(&self, key: ApiKey) {
        let mut keys = self.keys.write().unwrap();
        keys.insert(key.get_key().to_string(), key);
    }

    /// Removes an API key from the repository.
    pub fn remove_key(&self, key: &str) -> Option<ApiKey> {
        let mut keys = self.keys.write().unwrap();
        keys.remove(key)
    }

    /// Returns the number of keys in the repository.
    pub fn len(&self) -> usize {
        let keys = self.keys.read().unwrap();
        keys.len()
    }

    /// Returns true if the repository is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all keys from the repository.
    pub fn clear(&self) {
        let mut keys = self.keys.write().unwrap();
        keys.clear();
    }

    /// Returns all API keys in the repository.
    pub fn get_all_keys(&self) -> Vec<ApiKey> {
        let keys = self.keys.read().unwrap();
        keys.values().cloned().collect()
    }
}

impl ApiKeyRepository for InMemoryApiKeyRepository {
    fn find_by_key(&self, key: &str) -> Option<ApiKey> {
        let keys = self.keys.read().unwrap();
        // Scan every entry without an early return so the time taken does not
        // reveal where (or whether) the key sits in the map.
        let mut found = None;
        for (stored, api_key) in keys.iter() {
            if constant_time_eq_str(stored, key) {
                found = Some(api_key);
            }
        }
        found.cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_repository() {
        let repo = InMemoryApiKeyRepository::new();
        assert!(repo.is_empty());
        assert_eq!(repo.len(), 0);
        assert!(repo.find_by_key("nonexistent").is_none());
    }

    #[test]
    fn test_add_and_find_key() {
        let repo =
            InMemoryApiKeyRepository::new().with_key(ApiKey::new("sk_test_123").name("Test Key"));

        assert_eq!(repo.len(), 1);

        let found = repo.find_by_key("sk_test_123");
        assert!(found.is_some());

        let key = found.unwrap();
        assert_eq!(key.get_key(), "sk_test_123");
        assert_eq!(key.get_name(), Some("Test Key"));
    }

    #[test]
    fn test_add_key_method() {
        let repo = InMemoryApiKeyRepository::new();
        repo.add_key(ApiKey::new("sk_test_123"));
        assert_eq!(repo.len(), 1);
    }

    #[test]
    fn lookup_rejects_prefixes_and_near_misses() {
        let repo = InMemoryApiKeyRepository::new().with_key(ApiKey::new("sk_test_123"));
        assert!(repo.find_by_key("sk_test_12").is_none());
        assert!(repo.find_by_key("sk_test_1234").is_none());
        assert!(repo.find_by_key("sk_test_124").is_none());
        assert!(repo.find_by_key("").is_none());
    }

    #[test]
    fn debug_output_hides_keys() {
        let repo = InMemoryApiKeyRepository::new().with_key(ApiKey::new("sk_live_secret_value"));
        let debug = format!("{:?}", repo);
        assert!(!debug.contains("sk_live_secret_value"));
        assert!(debug.contains("keys: 1"));
    }

    #[test]
    fn test_remove_key() {
        let repo = InMemoryApiKeyRepository::new().with_key(ApiKey::new("sk_test_123"));

        let removed = repo.remove_key("sk_test_123");
        assert!(removed.is_some());
        assert!(repo.is_empty());
    }

    #[test]
    fn test_clear() {
        let repo = InMemoryApiKeyRepository::new()
            .with_key(ApiKey::new("key1"))
            .with_key(ApiKey::new("key2"))
            .with_key(ApiKey::new("key3"));

        assert_eq!(repo.len(), 3);
        repo.clear();
        assert!(repo.is_empty());
    }

    #[test]
    fn test_get_all_keys() {
        let repo = InMemoryApiKeyRepository::new()
            .with_key(ApiKey::new("key1"))
            .with_key(ApiKey::new("key2"));

        let all_keys = repo.get_all_keys();
        assert_eq!(all_keys.len(), 2);
    }

    #[test]
    fn test_key_with_full_metadata() {
        let repo = InMemoryApiKeyRepository::new().with_key(
            ApiKey::new("sk_live_abc123")
                .name("Production API Key")
                .owner("admin@example.com")
                .roles(vec!["API_USER".into(), "API_ADMIN".into()])
                .authorities(vec!["api:read".into(), "api:write".into()])
                .with_metadata("environment", "production"),
        );

        let found = repo.find_by_key("sk_live_abc123").unwrap();
        assert_eq!(found.get_name(), Some("Production API Key"));
        assert_eq!(found.get_owner(), Some("admin@example.com"));
        assert!(found.has_role("API_USER"));
        assert!(found.has_role("API_ADMIN"));
        assert!(found.has_authority("api:read"));
        assert!(found.has_authority("api:write"));
        assert_eq!(
            found.get_metadata().get("environment"),
            Some(&"production".to_string())
        );
    }
}
