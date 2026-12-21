//! Server-side record of the refresh tokens in use.
//!
//! A refresh token is a signed JWT. On its own it works until it expires,
//! for whoever holds it, as many times as it is presented. A
//! [`RefreshTokenStore`] keeps one entry per login, a token *family*, with
//! the identifier of the only refresh token of that login that may still be
//! exchanged:
//!
//! - an exchange replaces that token by its successor (rotation);
//! - a token that was already exchanged is a sign of theft, since either the
//!   thief or the owner used it first: the whole family is revoked;
//! - a logout, or an administrator, revokes a family or every family of a
//!   user.
//!
//! [`JwtTokenService::refresh_token_store`](super::JwtTokenService::refresh_token_store)
//! turns it on. Without a store none of this is possible: a refresh token is
//! then bounded only by its expiry and by the lifetime of the session.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use rand::RngCore;

use super::{now_secs, JwtError};
use crate::http::security::constant_time::constant_time_eq_str;

/// What [`RefreshTokenStore::rotate`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// The token was the one its family expected; its successor took its
    /// place.
    Rotated,
    /// The family is known but expected another token: this one was already
    /// exchanged. The family has been revoked.
    Reused,
    /// The family is not known: revoked, expired, or never recorded in this
    /// store.
    Unknown,
}

/// Record of the refresh tokens that may still be exchanged, one entry per
/// login.
///
/// The methods are synchronous, like those of `SessionRegistry`: when an
/// implementation does blocking I/O, call the token service from
/// `actix_web::web::block`. An implementation over a database or a cache has
/// to make [`rotate`](Self::rotate) atomic: of two calls with the same
/// token, at most one may return [`Rotation::Rotated`].
///
/// Errors are returned as [`JwtError::Store`]. Whatever fails, the token
/// service refuses the operation.
pub trait RefreshTokenStore: Send + Sync {
    /// Record a login: `token_id` is the refresh token of the new `family`
    /// that may be exchanged. `expires_at` (seconds since the Unix epoch) is
    /// when that token stops being accepted; the entry is of no use after
    /// it.
    fn start(
        &self,
        family: &str,
        token_id: &str,
        username: &str,
        expires_at: u64,
    ) -> Result<(), JwtError>;

    /// Exchange `token_id` for `next_token_id` in one step. `expires_at` is
    /// when the new token stops being accepted, and replaces the one
    /// recorded.
    ///
    /// When the family expects another token, the family is revoked and
    /// [`Rotation::Reused`] is returned.
    fn rotate(
        &self,
        family: &str,
        token_id: &str,
        next_token_id: &str,
        expires_at: u64,
    ) -> Result<Rotation, JwtError>;

    /// Revoke one login: none of its refresh tokens can be exchanged any
    /// more. Revoking an unknown family is not an error.
    fn revoke_family(&self, family: &str) -> Result<(), JwtError>;

    /// Revoke every login of `username`.
    fn revoke_user(&self, username: &str) -> Result<(), JwtError>;
}

/// Identifier of a token or of a family: 16 bytes from the thread CSPRNG,
/// hex encoded.
pub(super) fn random_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Family {
    username: String,
    current: String,
    expires_at: u64,
    /// Position in the order of use, for evicting the least recently used.
    used: u64,
}

#[derive(Default)]
struct Inner {
    families: HashMap<String, Family>,
    by_user: HashMap<String, HashSet<String>>,
    uses: u64,
}

impl Inner {
    fn next_use(&mut self) -> u64 {
        self.uses += 1;
        self.uses
    }

    fn remove(&mut self, family: &str) {
        if let Some(removed) = self.families.remove(family) {
            if let Some(of_user) = self.by_user.get_mut(&removed.username) {
                of_user.remove(family);
                if of_user.is_empty() {
                    self.by_user.remove(&removed.username);
                }
            }
        }
    }

    fn sweep(&mut self, now: u64) {
        let ended: Vec<String> = self
            .families
            .iter()
            .filter(|(_, family)| family.expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ended {
            self.remove(&id);
        }
    }

    fn least_recently_used(&self, username: &str) -> Option<String> {
        self.by_user
            .get(username)?
            .iter()
            .filter_map(|id| Some((id, self.families.get(id)?.used)))
            .min_by_key(|(_, used)| *used)
            .map(|(id, _)| id.clone())
    }
}

/// In-memory [`RefreshTokenStore`].
///
/// Memory is bounded three ways:
/// - an entry is dropped once its refresh token has expired;
/// - a user holds at most `maximum_per_user` logins (20 by default); one
///   more revokes the login whose token was exchanged the longest ago, so a
///   single account cannot fill the store;
/// - at most `maximum_entries` logins (100,000 by default) are held; past
///   that, new logins are refused.
///
/// The store lives in the process. After a restart, or on another instance,
/// refresh tokens it does not know are refused and their users log in
/// again; implement [`RefreshTokenStore`] over a shared store for several
/// instances.
pub struct InMemoryRefreshTokenStore {
    inner: Mutex<Inner>,
    maximum_entries: usize,
    maximum_per_user: usize,
}

impl Default for InMemoryRefreshTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryRefreshTokenStore {
    /// Default cap on the number of logins held.
    pub const DEFAULT_MAXIMUM_ENTRIES: usize = 100_000;
    /// Default cap on the number of logins one user holds.
    pub const DEFAULT_MAXIMUM_PER_USER: usize = 20;

    /// Create an empty store with the default limits.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            maximum_entries: Self::DEFAULT_MAXIMUM_ENTRIES,
            maximum_per_user: Self::DEFAULT_MAXIMUM_PER_USER,
        }
    }

    /// Refuse new logins once `max` are held.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn maximum_entries(mut self, max: usize) -> Self {
        assert!(max > 0, "maximum_entries must be at least 1");
        self.maximum_entries = max;
        self
    }

    /// Let one user hold `max` logins; one more revokes the least recently
    /// used.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn maximum_per_user(mut self, max: usize) -> Self {
        assert!(max > 0, "maximum_per_user must be at least 1");
        self.maximum_per_user = max;
        self
    }

    /// Number of logins currently held, expired ones not yet dropped
    /// included.
    pub fn len(&self) -> usize {
        self.lock().families.len()
    }

    /// Whether no login is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // No operation below can panic half-way through an update, so the
        // state behind a poisoned lock is still consistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl RefreshTokenStore for InMemoryRefreshTokenStore {
    fn start(
        &self,
        family: &str,
        token_id: &str,
        username: &str,
        expires_at: u64,
    ) -> Result<(), JwtError> {
        let mut inner = self.lock();
        if inner.families.contains_key(family) {
            // Identifiers are random: a second login under a known one is
            // refused rather than allowed to take the first one over.
            return Err(JwtError::Store(
                "refresh token family already recorded".into(),
            ));
        }

        while inner
            .by_user
            .get(username)
            .is_some_and(|of_user| of_user.len() >= self.maximum_per_user)
        {
            match inner.least_recently_used(username) {
                Some(oldest) => inner.remove(&oldest),
                None => break,
            }
        }

        if inner.families.len() >= self.maximum_entries {
            inner.sweep(now_secs());
            if inner.families.len() >= self.maximum_entries {
                return Err(JwtError::Store("refresh token store is full".into()));
            }
        }

        let used = inner.next_use();
        inner.families.insert(
            family.to_string(),
            Family {
                username: username.to_string(),
                current: token_id.to_string(),
                expires_at,
                used,
            },
        );
        inner
            .by_user
            .entry(username.to_string())
            .or_default()
            .insert(family.to_string());
        Ok(())
    }

    fn rotate(
        &self,
        family: &str,
        token_id: &str,
        next_token_id: &str,
        expires_at: u64,
    ) -> Result<Rotation, JwtError> {
        let mut inner = self.lock();
        let Some(known) = inner.families.get(family) else {
            return Ok(Rotation::Unknown);
        };
        if known.expires_at <= now_secs() {
            inner.remove(family);
            return Ok(Rotation::Unknown);
        }
        if !constant_time_eq_str(&known.current, token_id) {
            inner.remove(family);
            return Ok(Rotation::Reused);
        }

        let used = inner.next_use();
        if let Some(known) = inner.families.get_mut(family) {
            known.current = next_token_id.to_string();
            known.expires_at = expires_at;
            known.used = used;
        }
        Ok(Rotation::Rotated)
    }

    fn revoke_family(&self, family: &str) -> Result<(), JwtError> {
        self.lock().remove(family);
        Ok(())
    }

    fn revoke_user(&self, username: &str) -> Result<(), JwtError> {
        let mut inner = self.lock();
        let families: Vec<String> = inner
            .by_user
            .get(username)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        for family in families {
            inner.remove(&family);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAR: u64 = u64::MAX;

    fn store() -> InMemoryRefreshTokenStore {
        InMemoryRefreshTokenStore::new()
    }

    /// Every family is listed under its user, and nothing else is.
    fn assert_consistent(store: &InMemoryRefreshTokenStore) {
        let inner = store.lock();
        let listed: usize = inner.by_user.values().map(HashSet::len).sum();
        assert_eq!(listed, inner.families.len());
        for (id, family) in &inner.families {
            assert!(inner
                .by_user
                .get(&family.username)
                .is_some_and(|of_user| of_user.contains(id)));
        }
    }

    #[test]
    fn current_token_is_exchanged_once() {
        let store = store();
        store.start("f", "t1", "alice", FAR).unwrap();

        assert_eq!(
            store.rotate("f", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(
            store.rotate("f", "t2", "t3", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(store.len(), 1);
        assert_consistent(&store);
    }

    #[test]
    fn exchanged_token_revokes_its_family() {
        let store = store();
        store.start("f", "t1", "alice", FAR).unwrap();
        store.rotate("f", "t1", "t2", FAR).unwrap();

        assert_eq!(
            store.rotate("f", "t1", "t3", FAR).unwrap(),
            Rotation::Reused
        );
        // The token the thief or the owner got from the first exchange is
        // gone with the family.
        assert_eq!(
            store.rotate("f", "t2", "t3", FAR).unwrap(),
            Rotation::Unknown
        );
        assert!(store.is_empty());
        assert_consistent(&store);
    }

    #[test]
    fn token_that_was_never_issued_revokes_its_family() {
        let store = store();
        store.start("f", "t1", "alice", FAR).unwrap();

        assert_eq!(
            store.rotate("f", "other", "t2", FAR).unwrap(),
            Rotation::Reused
        );
        assert_eq!(
            store.rotate("f", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_consistent(&store);
    }

    #[test]
    fn unknown_family_is_reported() {
        let store = store();
        assert_eq!(
            store.rotate("f", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert!(store.is_empty());
        assert_consistent(&store);
    }

    #[test]
    fn ended_family_is_unknown_and_dropped() {
        let store = store();
        store.start("past", "t1", "alice", now_secs()).unwrap();
        store
            .start("future", "t1", "alice", now_secs() + 3600)
            .unwrap();

        assert_eq!(
            store.rotate("past", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.rotate("future", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_consistent(&store);
    }

    #[test]
    fn rotation_records_the_expiry_of_the_new_token() {
        let store = store();
        store.start("short", "t1", "alice", FAR).unwrap();
        store.start("long", "t1", "alice", now_secs() + 1).unwrap();

        assert_eq!(
            store.rotate("short", "t1", "t2", now_secs()).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(
            store.rotate("long", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );

        // The token "short" now expects has expired, so nothing can be
        // exchanged for it any more.
        assert_eq!(
            store.rotate("short", "t2", "t3", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(store.len(), 1);
        assert_consistent(&store);
    }

    #[test]
    fn known_family_is_not_taken_over() {
        let store = store();
        store.start("f", "t1", "alice", FAR).unwrap();

        assert!(matches!(
            store.start("f", "mine", "mallory", FAR),
            Err(JwtError::Store(_))
        ));
        assert_eq!(
            store.rotate("f", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_consistent(&store);
    }

    #[test]
    fn revoked_family_cannot_be_exchanged() {
        let store = store();
        store.start("f", "t1", "alice", FAR).unwrap();
        store.start("g", "t1", "alice", FAR).unwrap();

        store.revoke_family("f").unwrap();
        store.revoke_family("never recorded").unwrap();

        assert_eq!(
            store.rotate("f", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(
            store.rotate("g", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_consistent(&store);
    }

    #[test]
    fn revoking_a_user_leaves_the_others() {
        let store = store();
        store.start("a1", "t1", "alice", FAR).unwrap();
        store.start("a2", "t1", "alice", FAR).unwrap();
        store.start("b1", "t1", "bob", FAR).unwrap();

        store.revoke_user("alice").unwrap();
        store.revoke_user("nobody").unwrap();

        assert_eq!(
            store.rotate("a1", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(
            store.rotate("a2", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(
            store.rotate("b1", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(store.len(), 1);
        assert_consistent(&store);
    }

    #[test]
    fn one_more_login_than_allowed_revokes_the_least_recently_used() {
        let store = store().maximum_per_user(2);
        store.start("first", "t1", "alice", FAR).unwrap();
        store.start("second", "t1", "alice", FAR).unwrap();
        // "first" is exchanged after "second" started: "second" is now the
        // one used the longest ago.
        store.rotate("first", "t1", "t2", FAR).unwrap();
        store.start("other user", "t1", "bob", FAR).unwrap();

        store.start("third", "t1", "alice", FAR).unwrap();

        assert_eq!(
            store.rotate("second", "t1", "t2", FAR).unwrap(),
            Rotation::Unknown
        );
        assert_eq!(
            store.rotate("first", "t2", "t3", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(
            store.rotate("third", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(
            store.rotate("other user", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(store.len(), 3);
        assert_consistent(&store);
    }

    #[test]
    fn full_store_refuses_logins_until_sessions_end() {
        let store = store().maximum_entries(2);
        store.start("a", "t1", "alice", FAR).unwrap();
        store.start("b", "t1", "bob", now_secs()).unwrap();

        // "b" has ended: it is dropped to make room.
        store.start("c", "t1", "carol", FAR).unwrap();
        assert_eq!(store.len(), 2);

        assert!(matches!(
            store.start("d", "t1", "dave", FAR),
            Err(JwtError::Store(_))
        ));
        assert_eq!(
            store.rotate("a", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_eq!(
            store.rotate("c", "t1", "t2", FAR).unwrap(),
            Rotation::Rotated
        );
        assert_consistent(&store);
    }

    #[test]
    #[should_panic(expected = "maximum_entries must be at least 1")]
    fn zero_entries_is_refused() {
        let _ = store().maximum_entries(0);
    }

    #[test]
    #[should_panic(expected = "maximum_per_user must be at least 1")]
    fn zero_logins_per_user_is_refused() {
        let _ = store().maximum_per_user(0);
    }

    #[test]
    fn random_ids_are_distinct_and_long() {
        let a = random_id();
        let b = random_id();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
