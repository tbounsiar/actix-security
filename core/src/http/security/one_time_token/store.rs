//! Where the entries of the one-time tokens live.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use async_trait::async_trait;

use super::clock::Clock;
use super::entry::has_expired;
use super::token::is_token_hash;
use super::{OneTimeTokenEntry, OneTimeTokenError};
use crate::http::security::constant_time::constant_time_eq_str;

/// Store of the one-time tokens that can still log in, one
/// [`OneTimeTokenEntry`] per token.
///
/// A store is given hashes and never a token. Whatever it answers with an
/// error is refused by its caller.
///
/// # Implementing
///
/// - [`take`](Self::take) has to be one atomic operation: `DELETE ...
///   RETURNING` in SQL, `GETDEL` in Redis, a removal under a lock in memory.
///   A read followed by a delete lets two requests log in with one token.
/// - [`save`](Self::save) counts and inserts in one step too, or requests
///   sent together all pass the count. In SQL a transaction is not enough at
///   the default isolation level: make it serializable, or lock the row of
///   the user first.
/// - An entry is unexpired while `expires_at`, in seconds since the Unix
///   epoch, is greater than the current time
///   ([`OneTimeTokenEntry::is_expired_at`]). Expired entries are of no use:
///   drop them when it suits the store (a TTL, a periodic delete).
/// - [`save`](Self::save) answers an entry that has already expired with
///   [`OneTimeTokenError::AlreadyExpired`], and one whose hash is not 64
///   lowercase hex characters with [`OneTimeTokenError::InvalidHash`] (in
///   SQL, a `CHECK` on the column). Neither is saved, and neither gets
///   `Ok(true)`: its caller sends the link on that answer.
/// - A store that is full refuses with an error. It must not drop an
///   unexpired entry to make room: whoever fills it would cancel the links
///   of other users.
/// - Error messages end up in logs: no token, no hash, no value of an entry.
///
/// ```ignore
/// use actix_security::http::security::one_time_token::{
///     OneTimeTokenEntry, OneTimeTokenError, OneTimeTokenStore,
/// };
/// use async_trait::async_trait;
///
/// #[async_trait]
/// impl OneTimeTokenStore for RedisStore {
///     async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
///         // GETDEL ott:<hash>
///         // ...
///     }
///     // ...
/// }
/// ```
#[async_trait]
pub trait OneTimeTokenStore: Send + Sync {
    /// Save the entry of a new token, unless its user already has `max_live`
    /// unexpired entries.
    ///
    /// Returns `Ok(true)` when the entry was saved and `Ok(false)` when the
    /// user is at the limit: nothing is saved then, and the earlier entries
    /// stay, so asking for more links cannot cancel the ones already sent.
    /// Expired entries do not count.
    ///
    /// `Ok(true)` means that the token can log in from now on: the caller
    /// sends the link on that answer and on no other.
    ///
    /// # Errors
    /// Nothing was saved:
    /// - [`OneTimeTokenError::AlreadyExpired`] when `entry` is not accepted
    ///   any more at the time of the store: a link to it would be dead;
    /// - [`OneTimeTokenError::InvalidHash`] when its hash is not 64 lowercase
    ///   hex characters, as the text of a token passed by mistake;
    /// - another error when the store is full or failed.
    async fn save(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError>;

    /// Remove the entry saved under `hash` and return it, in one step: of
    /// any number of calls with one hash, one gets the entry and the others
    /// get `None`.
    ///
    /// `hash` is the [`token_hash`](OneTimeTokenEntry::token_hash) of the
    /// entry. An expired entry the store still holds is returned like any
    /// other, and is gone afterwards: the caller checks the expiry.
    ///
    /// # Errors
    /// When the store failed. The caller refuses the token.
    async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError>;

    /// Remove every entry of `username`, the name the entries were saved
    /// with. Removing the entries of a user that has none is not an error.
    ///
    /// # Errors
    /// When the store failed. Entries of the user may be left.
    async fn remove_user(&self, username: &str) -> Result<(), OneTimeTokenError>;
}

#[async_trait]
impl<S: OneTimeTokenStore + ?Sized> OneTimeTokenStore for Arc<S> {
    async fn save(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError> {
        (**self).save(entry, max_live).await
    }

    async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
        (**self).take(hash).await
    }

    async fn remove_user(&self, username: &str) -> Result<(), OneTimeTokenError> {
        (**self).remove_user(username).await
    }
}

/// What is held under a hash.
struct Held {
    username: String,
    expires_at: u64,
}

struct Inner {
    /// By token hash.
    entries: HashMap<String, Held>,
    /// The hashes of each user, to count and remove them without a scan.
    by_user: HashMap<String, HashSet<String>>,
    /// No entry held expires before this second. Exact after a scan, and a
    /// lower bound after removals, which is the safe side: the next scan
    /// comes too early, never too late.
    earliest_expiry: u64,
    /// Number of walks over every entry, for the tests of the skip.
    #[cfg(test)]
    scans: usize,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            by_user: HashMap::new(),
            earliest_expiry: u64::MAX,
            #[cfg(test)]
            scans: 0,
        }
    }
}

impl Inner {
    fn insert(&mut self, entry: OneTimeTokenEntry) {
        self.earliest_expiry = self.earliest_expiry.min(entry.expires_at());
        self.by_user
            .entry(entry.username().to_string())
            .or_default()
            .insert(entry.token_hash().to_string());
        self.entries.insert(
            entry.token_hash().to_string(),
            Held {
                username: entry.username().to_string(),
                expires_at: entry.expires_at(),
            },
        );
    }

    fn remove(&mut self, hash: &str) -> Option<Held> {
        let held = self.entries.remove(hash)?;
        if let Some(of_user) = self.by_user.get_mut(&held.username) {
            of_user.remove(hash);
            if of_user.is_empty() {
                self.by_user.remove(&held.username);
            }
        }
        Some(held)
    }

    fn remove_user(&mut self, username: &str) {
        for hash in self.by_user.remove(username).into_iter().flatten() {
            self.entries.remove(&hash);
        }
    }

    fn remove_expired(&mut self, now: u64) {
        // Nothing can have expired yet: no walk. A store full of live
        // entries would otherwise walk all of them at every save, under
        // the lock that `take` needs.
        if !has_expired(self.earliest_expiry, now) {
            return;
        }
        #[cfg(test)]
        {
            self.scans += 1;
        }

        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, held)| has_expired(held.expires_at, now))
            .map(|(hash, _)| hash.clone())
            .collect();
        for hash in expired {
            self.remove(&hash);
        }
        self.earliest_expiry = self
            .entries
            .values()
            .map(|held| held.expires_at)
            .min()
            .unwrap_or(u64::MAX);
    }

    fn remove_expired_of(&mut self, username: &str, now: u64) {
        let expired: Vec<String> = self
            .by_user
            .get(username)
            .into_iter()
            .flatten()
            .filter(|hash| {
                self.entries
                    .get(*hash)
                    .is_some_and(|held| has_expired(held.expires_at, now))
            })
            .cloned()
            .collect();
        for hash in expired {
            self.remove(&hash);
        }
    }

    fn held_by(&self, username: &str) -> usize {
        self.by_user.get(username).map_or(0, HashSet::len)
    }
}

/// In-memory [`OneTimeTokenStore`], for an application that runs as one
/// instance.
///
/// Memory is bounded:
/// - at most `maximum_entries` entries are held (100,000 by default, a few
///   hundred bytes each). Past that a new entry is refused with
///   [`OneTimeTokenError::StoreFull`]; an unexpired entry is never dropped
///   to make room;
/// - the expired entries of a user are dropped when an entry is saved for
///   that user, and every expired entry when the store is full. A full
///   store is walked only when one of its entries can have expired.
///
/// The store lives in the process. After a restart, or on another instance,
/// the tokens it does not know are refused and their users ask for a new
/// link; implement [`OneTimeTokenStore`] over a shared store for several
/// instances.
///
/// Its `Debug` output is the number of entries, nothing of their content.
pub struct InMemoryOneTimeTokenStore {
    inner: Mutex<Inner>,
    maximum_entries: usize,
    clock: Clock,
}

impl Default for InMemoryOneTimeTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryOneTimeTokenStore {
    /// Default cap on the number of entries held.
    pub const DEFAULT_MAXIMUM_ENTRIES: usize = 100_000;

    /// Create an empty store with the default limit.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            maximum_entries: Self::DEFAULT_MAXIMUM_ENTRIES,
            clock: Clock::default(),
        }
    }

    /// Refuse new entries once `max` are held.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn maximum_entries(mut self, max: usize) -> Self {
        assert!(max > 0, "maximum_entries must be at least 1");
        self.maximum_entries = max;
        self
    }

    /// Number of entries currently held, expired ones not yet dropped
    /// included.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether no entry is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // No operation below can panic half-way through an update, so the
        // state behind a poisoned lock is still consistent.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save_entry(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError> {
        // The text of a token is not a hash: given in its place, it would
        // sit in the store as it is.
        if !is_token_hash(entry.token_hash()) {
            return Err(OneTimeTokenError::InvalidHash);
        }

        // Before anything is touched: without the time, expired entries
        // cannot be told from live ones.
        let now = self.clock.now()?;
        if entry.is_expired_at(now) {
            // Never `Ok(true)` for it: the caller would send a dead link.
            return Err(OneTimeTokenError::AlreadyExpired);
        }
        let mut inner = self.lock();

        if inner.entries.contains_key(entry.token_hash()) {
            // Hashes of random tokens do not repeat: a second entry under a
            // known hash is refused rather than allowed to take the first
            // one over, with its user and its expiry.
            return Err(OneTimeTokenError::Store(
                "an entry is already saved under this hash".into(),
            ));
        }

        // Expired entries go first, so that what is left of the user is
        // what counts against `max_live`.
        inner.remove_expired_of(entry.username(), now);
        if inner.held_by(entry.username()) >= max_live {
            return Ok(false);
        }

        if inner.entries.len() >= self.maximum_entries {
            inner.remove_expired(now);
            if inner.entries.len() >= self.maximum_entries {
                // Refused, and no entry is dropped to make room: evicting
                // a live one would let whoever fills the store cancel the
                // links sent to other users.
                return Err(OneTimeTokenError::StoreFull);
            }
        }

        inner.insert(entry);
        Ok(true)
    }

    fn take_entry(&self, hash: &str) -> Option<OneTimeTokenEntry> {
        // One lock for the lookup and the removal: of the calls that
        // present one hash, only the first finds the entry.
        let mut inner = self.lock();

        let (stored, _) = inner.entries.get_key_value(hash)?;
        // The map found the entry with `==`, which stops at the first byte
        // that differs. That says nothing usable here, the hash of a
        // 256-bit random token cannot be approached byte by byte, but the
        // last word on a value derived from a secret stays a constant-time
        // comparison.
        if !constant_time_eq_str(stored, hash) {
            return None;
        }

        let held = inner.remove(hash)?;
        Some(OneTimeTokenEntry::new(hash, held.username, held.expires_at))
    }
}

impl fmt::Debug for InMemoryOneTimeTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryOneTimeTokenStore")
            .field("entries", &self.len())
            .field("maximum_entries", &self.maximum_entries)
            .finish()
    }
}

#[async_trait]
impl OneTimeTokenStore for InMemoryOneTimeTokenStore {
    async fn save(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError> {
        self.save_entry(entry, max_live)
    }

    async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
        Ok(self.take_entry(hash))
    }

    async fn remove_user(&self, username: &str) -> Result<(), OneTimeTokenError> {
        self.lock().remove_user(username);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;
    use std::thread;

    use super::super::clock::testing::ManualClock;
    use super::super::token::hash_token_value;
    use super::super::OneTimeToken;
    use super::*;

    const NOW: u64 = 1_000_000;
    const LIFETIME: u64 = 300;
    const MAX_LIVE: usize = 3;

    fn store() -> (InMemoryOneTimeTokenStore, ManualClock) {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new().with_clock(clock.clock());
        (store, clock)
    }

    /// Save a new token for `username`, valid for [`LIFETIME`] from the
    /// current time of `clock`, and return it.
    async fn issue(
        store: &InMemoryOneTimeTokenStore,
        clock: &ManualClock,
        username: &str,
    ) -> OneTimeToken {
        let token = OneTimeToken::generate();
        let expires_at = clock.clock().now().unwrap() + LIFETIME;
        let entry = OneTimeTokenEntry::for_token(&token, username, expires_at);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());
        token
    }

    async fn take(
        store: &InMemoryOneTimeTokenStore,
        token: &OneTimeToken,
    ) -> Option<OneTimeTokenEntry> {
        store.take(&hash_token_value(token.value())).await.unwrap()
    }

    /// Both indexes describe the same entries.
    fn assert_consistent(store: &InMemoryOneTimeTokenStore) {
        let inner = store.lock();
        let indexed: usize = inner.by_user.values().map(HashSet::len).sum();
        assert_eq!(indexed, inner.entries.len());
        for (username, hashes) in &inner.by_user {
            assert!(!hashes.is_empty());
            for hash in hashes {
                assert_eq!(&inner.entries[hash].username, username);
            }
        }
    }

    #[tokio::test]
    async fn saved_token_is_taken_once() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;

        let entry = take(&store, &token).await.expect("first take");
        assert_eq!(entry.username(), "alice");
        assert_eq!(entry.expires_at(), NOW + LIFETIME);
        assert_eq!(entry.token_hash(), hash_token_value(token.value()));

        assert!(take(&store, &token).await.is_none());
        assert!(store.is_empty());
        assert_consistent(&store);
    }

    #[test]
    fn hundred_concurrent_takes_give_the_entry_once() {
        const CALLS: usize = 100;
        // One round passes by luck of scheduling: a lookup and a removal
        // under two locks only show when two threads meet between them.
        const ROUNDS: usize = 300;

        let (store, clock) = store();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let hashes: Vec<String> = (0..ROUNDS)
            .map(|round| {
                let token = runtime.block_on(issue(&store, &clock, &format!("user-{round}")));
                hash_token_value(token.value())
            })
            .collect();
        let taken: Vec<AtomicUsize> = (0..ROUNDS).map(|_| AtomicUsize::new(0)).collect();

        // One thread per call; the barrier holds them all before each round.
        // No assertion inside a thread: one that stops would leave the
        // others at the barrier.
        let barrier = Barrier::new(CALLS);
        thread::scope(|scope| {
            for _ in 0..CALLS {
                scope.spawn(|| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    for (hash, taken) in hashes.iter().zip(&taken) {
                        barrier.wait();
                        if let Ok(Some(_)) = runtime.block_on(store.take(hash)) {
                            taken.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });

        for (round, taken) in taken.iter().enumerate() {
            assert_eq!(taken.load(Ordering::SeqCst), 1, "round {round}");
        }
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn store_holds_the_hash_and_not_the_token() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;
        let hash = hash_token_value(token.value());

        {
            let inner = store.lock();
            let keys: Vec<&String> = inner.entries.keys().collect();
            assert_eq!(keys, [&hash]);
            let of_alice: Vec<&String> = inner.by_user["alice"].iter().collect();
            assert_eq!(of_alice, [&hash]);

            // Everything the store holds, as text.
            let content = format!(
                "{:?} {:?}",
                inner
                    .entries
                    .iter()
                    .map(|(hash, held)| (hash, &held.username, held.expires_at))
                    .collect::<Vec<_>>(),
                inner.by_user
            );
            assert!(content.contains(&hash));
            assert!(!content.contains(token.value()));
        }

        // The token itself is not a key of the store.
        assert!(store.take(token.value()).await.unwrap().is_none());
        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn unknown_or_altered_hash_takes_nothing() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;
        let hash = hash_token_value(token.value());

        let mut altered = hash.clone();
        let last = if altered.ends_with('0') { '1' } else { '0' };
        altered.pop();
        altered.push(last);

        for presented in [
            altered.as_str(),
            &hash[..63],
            &hash.to_uppercase(),
            &format!("{hash}0"),
            &hash_token_value(OneTimeToken::generate().value()),
            "",
        ] {
            if presented == hash {
                continue;
            }
            assert!(store.take(presented).await.unwrap().is_none());
        }

        // None of them spent the token.
        assert!(take(&store, &token).await.is_some());
    }

    #[tokio::test]
    async fn expired_entry_is_returned_and_spent() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;

        clock.advance(LIFETIME);

        let entry = take(&store, &token).await.expect("still held");
        assert!(entry.is_expired_at(clock.clock().now().unwrap()));
        assert!(take(&store, &token).await.is_none());
    }

    #[tokio::test]
    async fn user_at_the_limit_gets_no_new_entry_and_keeps_the_earlier_ones() {
        let (store, clock) = store();
        let mut tokens = Vec::new();
        for _ in 0..MAX_LIVE {
            tokens.push(issue(&store, &clock, "alice").await);
        }

        let refused = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&refused, "alice", NOW + LIFETIME);
        assert!(!store.save(entry, MAX_LIVE).await.unwrap());

        assert_eq!(store.len(), MAX_LIVE);
        assert!(take(&store, &refused).await.is_none());
        // Another user is not held back by alice.
        issue(&store, &clock, "bob").await;
        for token in &tokens {
            assert_eq!(take(&store, token).await.unwrap().username(), "alice");
        }
        assert_consistent(&store);
    }

    #[tokio::test]
    async fn limit_of_zero_saves_nothing() {
        let (store, _clock) = store();
        let entry = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "alice", NOW + 1);

        assert!(!store.save(entry, 0).await.unwrap());
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn expired_entries_do_not_count_against_their_user() {
        let (store, clock) = store();
        for _ in 0..MAX_LIVE {
            issue(&store, &clock, "alice").await;
        }

        // One second before the expiry they all still count.
        clock.advance(LIFETIME - 1);
        let early = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "alice", NOW + 900);
        assert!(!store.save(early, MAX_LIVE).await.unwrap());
        assert_eq!(store.len(), MAX_LIVE);

        clock.advance(1);
        let token = issue(&store, &clock, "alice").await;

        // The expired ones went when the new one was saved.
        assert_eq!(store.len(), 1);
        assert!(take(&store, &token).await.is_some());
        assert_consistent(&store);
    }

    #[tokio::test]
    async fn live_and_expired_entries_of_one_user_are_told_apart() {
        let (store, clock) = store();
        let old = issue(&store, &clock, "alice").await;
        clock.advance(LIFETIME - 10);
        let recent = [
            issue(&store, &clock, "alice").await,
            issue(&store, &clock, "alice").await,
        ];

        // `old` expires, the two others do not: one place is free, not
        // three.
        clock.advance(10);
        let third = issue(&store, &clock, "alice").await;
        let fourth = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "alice", NOW + 900);
        assert!(!store.save(fourth, MAX_LIVE).await.unwrap());

        assert!(take(&store, &old).await.is_none());
        for token in recent.iter().chain([&third]) {
            assert!(take(&store, token).await.is_some());
        }
    }

    #[tokio::test]
    async fn full_store_refuses_and_keeps_the_earlier_entries() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(2)
            .with_clock(clock.clock());
        let alice = issue(&store, &clock, "alice").await;
        let bob = issue(&store, &clock, "bob").await;

        let refused = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&refused, "carol", NOW + LIFETIME);
        assert!(matches!(
            store.save(entry, MAX_LIVE).await,
            Err(OneTimeTokenError::StoreFull)
        ));

        assert_eq!(store.len(), 2);
        assert_consistent(&store);
        assert!(take(&store, &refused).await.is_none());
        assert_eq!(take(&store, &alice).await.unwrap().username(), "alice");
        assert_eq!(take(&store, &bob).await.unwrap().username(), "bob");
    }

    #[tokio::test]
    async fn full_store_drops_expired_entries_and_only_those() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(3)
            .with_clock(clock.clock());
        let expired = [
            issue(&store, &clock, "alice").await,
            issue(&store, &clock, "bob").await,
        ];
        clock.advance(LIFETIME - 1);
        let live = issue(&store, &clock, "carol").await;
        clock.advance(1);

        // Full, with two expired entries of other users: they go, the live
        // one stays.
        let dave = issue(&store, &clock, "dave").await;

        assert_eq!(store.len(), 2);
        assert_consistent(&store);
        for token in &expired {
            assert!(take(&store, token).await.is_none());
        }
        assert!(take(&store, &live).await.is_some());
        assert!(take(&store, &dave).await.is_some());
    }

    #[tokio::test]
    async fn remove_user_removes_the_entries_of_that_user_only() {
        let (store, clock) = store();
        let of_alice = [
            issue(&store, &clock, "alice").await,
            issue(&store, &clock, "alice").await,
        ];
        let of_bob = issue(&store, &clock, "bob").await;
        // A name that only differs by case is another user for the store.
        let of_upper = issue(&store, &clock, "ALICE").await;

        store.remove_user("alice").await.unwrap();

        assert_eq!(store.len(), 2);
        assert_consistent(&store);
        for token in &of_alice {
            assert!(take(&store, token).await.is_none());
        }
        assert_eq!(take(&store, &of_bob).await.unwrap().username(), "bob");
        assert_eq!(take(&store, &of_upper).await.unwrap().username(), "ALICE");

        // The places of alice are free again.
        for _ in 0..MAX_LIVE {
            issue(&store, &clock, "alice").await;
        }
    }

    #[tokio::test]
    async fn removing_a_user_without_entries_is_not_an_error() {
        let (store, clock) = store();
        issue(&store, &clock, "alice").await;

        store.remove_user("nobody").await.unwrap();

        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn known_hash_is_not_saved_twice() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;

        let again = OneTimeTokenEntry::for_token(&token, "mallory", NOW + 9_000);
        assert!(matches!(
            store.save(again, MAX_LIVE).await,
            Err(OneTimeTokenError::Store(_))
        ));

        assert_consistent(&store);
        let entry = take(&store, &token).await.unwrap();
        assert_eq!(entry.username(), "alice");
        assert_eq!(entry.expires_at(), NOW + LIFETIME);
    }

    #[tokio::test]
    async fn unreadable_clock_saves_nothing() {
        let (store, clock) = store();
        let earlier = issue(&store, &clock, "alice").await;
        clock.fail();

        let entry = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "bob", NOW + LIFETIME);
        assert!(matches!(
            store.save(entry, MAX_LIVE).await,
            Err(OneTimeTokenError::ClockUnavailable)
        ));

        assert_eq!(store.len(), 1);
        assert!(take(&store, &earlier).await.is_some());
    }

    #[tokio::test]
    async fn error_messages_hold_neither_the_token_nor_the_hash() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(1)
            .with_clock(clock.clock());
        let token = issue(&store, &clock, "alice").await;
        let other = OneTimeToken::generate();

        let duplicate = store
            .save(
                OneTimeTokenEntry::for_token(&token, "alice", NOW + LIFETIME),
                MAX_LIVE,
            )
            .await
            .unwrap_err();
        let full = store
            .save(
                OneTimeTokenEntry::for_token(&other, "bob", NOW + LIFETIME),
                MAX_LIVE,
            )
            .await
            .unwrap_err();
        let wrong_hash = store
            .save(
                OneTimeTokenEntry::new(other.value(), "bob", NOW + LIFETIME),
                MAX_LIVE,
            )
            .await
            .unwrap_err();
        let expired = store
            .save(OneTimeTokenEntry::for_token(&other, "bob", NOW), MAX_LIVE)
            .await
            .unwrap_err();
        clock.fail();
        let no_clock = store
            .save(
                OneTimeTokenEntry::for_token(&other, "bob", NOW + LIFETIME),
                MAX_LIVE,
            )
            .await
            .unwrap_err();

        assert!(matches!(duplicate, OneTimeTokenError::Store(_)));
        assert!(matches!(full, OneTimeTokenError::StoreFull));
        assert!(matches!(no_clock, OneTimeTokenError::ClockUnavailable));
        assert!(matches!(wrong_hash, OneTimeTokenError::InvalidHash));
        assert!(matches!(expired, OneTimeTokenError::AlreadyExpired));
        for error in [duplicate, full, no_clock, wrong_hash, expired] {
            let text = format!("{error} {error:?}");
            for token in [&token, &other] {
                assert!(!text.contains(token.value()));
                assert!(!text.contains(&hash_token_value(token.value())));
            }
        }
    }

    fn scans(store: &InMemoryOneTimeTokenStore) -> usize {
        store.lock().scans
    }

    async fn refused_as_full(store: &InMemoryOneTimeTokenStore, username: &str) -> bool {
        let entry = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), username, u64::MAX);
        matches!(
            store.save(entry, MAX_LIVE).await,
            Err(OneTimeTokenError::StoreFull)
        )
    }

    #[tokio::test]
    async fn hash_of_the_wrong_shape_is_not_saved() {
        let (store, _clock) = store();
        let token = OneTimeToken::generate();
        let hash = hash_token_value(token.value());

        for wrong in [
            // The token in place of its hash.
            token.value().to_string(),
            String::new(),
            hash[..63].to_string(),
            format!("{hash}0"),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            let entry = OneTimeTokenEntry::new(wrong, "alice", NOW + LIFETIME);
            assert!(matches!(
                store.save(entry, MAX_LIVE).await,
                Err(OneTimeTokenError::InvalidHash)
            ));
        }
        assert!(store.is_empty());
        assert_consistent(&store);

        let entry = OneTimeTokenEntry::new(hash, "alice", NOW + LIFETIME);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());
        assert!(take(&store, &token).await.is_some());
    }

    #[tokio::test]
    async fn entry_already_expired_is_not_saved() {
        let (store, _clock) = store();

        for expires_at in [0, NOW - 1, NOW] {
            let entry =
                OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "alice", expires_at);
            assert!(matches!(
                store.save(entry, MAX_LIVE).await,
                Err(OneTimeTokenError::AlreadyExpired)
            ));
        }
        assert!(store.is_empty());

        // One second of life is enough.
        let token = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&token, "alice", NOW + 1);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());
        assert!(take(&store, &token).await.is_some());
    }

    #[tokio::test]
    async fn full_store_of_live_entries_is_not_walked_at_every_save() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(3)
            .with_clock(clock.clock());
        for username in ["alice", "bob", "carol"] {
            issue(&store, &clock, username).await;
        }

        for _ in 0..5 {
            assert!(refused_as_full(&store, "dave").await);
        }
        clock.advance(LIFETIME - 1);
        for _ in 0..5 {
            assert!(refused_as_full(&store, "dave").await);
        }

        assert_eq!(scans(&store), 0);
        assert_eq!(store.len(), 3);
    }

    #[tokio::test]
    async fn skipped_walk_does_not_keep_expired_entries_once_time_has_moved() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(3)
            .with_clock(clock.clock());
        let first = [
            issue(&store, &clock, "alice").await,
            issue(&store, &clock, "bob").await,
        ];
        clock.advance(10);
        let carol = issue(&store, &clock, "carol").await;

        // Full of live entries: refused without a walk.
        clock.advance(LIFETIME - 11);
        assert!(refused_as_full(&store, "dave").await);
        assert_eq!(scans(&store), 0);

        // The second the first two expire, they go and there is room.
        clock.advance(1);
        let dave = issue(&store, &clock, "dave").await;
        assert_eq!(scans(&store), 1);
        assert_eq!(store.len(), 2);
        for token in &first {
            assert!(take(&store, token).await.is_none());
        }

        // Full again. The walk left the expiry of carol as the earliest one:
        // no walk before it, one walk at it.
        let erin = issue(&store, &clock, "erin").await;
        assert!(refused_as_full(&store, "frank").await);
        clock.advance(9);
        assert!(refused_as_full(&store, "frank").await);
        assert_eq!(scans(&store), 1);

        clock.advance(1);
        let frank = issue(&store, &clock, "frank").await;
        assert_eq!(scans(&store), 2);
        assert_consistent(&store);
        assert!(take(&store, &carol).await.is_none());
        for token in [&dave, &erin, &frank] {
            assert!(take(&store, token).await.is_some());
        }
    }

    #[tokio::test]
    async fn entry_saved_after_a_walk_with_an_earlier_expiry_is_purged_in_time() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(2)
            .with_clock(clock.clock());
        let long = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&long, "alice", NOW + 1_000);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());
        let short = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&short, "bob", NOW + 50);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());

        // A first walk, at the expiry of the short one.
        clock.advance(50);
        let carol = issue(&store, &clock, "carol").await;
        assert_eq!(scans(&store), 1);
        assert!(take(&store, &short).await.is_none());
        assert!(take(&store, &carol).await.is_some());

        // An entry saved after that walk, which expires before everything
        // the walk saw.
        let shorter = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&shorter, "dave", NOW + 60);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());

        clock.advance(9);
        assert!(refused_as_full(&store, "erin").await);
        assert_eq!(scans(&store), 1);

        clock.advance(1);
        let erin = issue(&store, &clock, "erin").await;
        assert_eq!(scans(&store), 2);
        assert!(take(&store, &shorter).await.is_none());
        assert!(take(&store, &long).await.is_some());
        assert!(take(&store, &erin).await.is_some());
    }

    #[tokio::test]
    async fn walk_after_the_earliest_entry_was_taken_comes_early_and_once() {
        let clock = ManualClock::at(NOW);
        let store = InMemoryOneTimeTokenStore::new()
            .maximum_entries(2)
            .with_clock(clock.clock());
        let early = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&early, "alice", NOW + 100);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());
        let entry = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "bob", NOW + 500);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());

        // The entry the bound came from leaves; the bound stays.
        assert!(take(&store, &early).await.is_some());
        let entry = OneTimeTokenEntry::for_token(&OneTimeToken::generate(), "carol", NOW + 500);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());

        // At the old bound a walk finds nothing to drop, and sets the bound
        // right: the next saves do not walk.
        clock.advance(100);
        assert!(refused_as_full(&store, "dave").await);
        assert_eq!(scans(&store), 1);
        assert!(refused_as_full(&store, "dave").await);
        clock.advance(399);
        assert!(refused_as_full(&store, "dave").await);
        assert_eq!(scans(&store), 1);
        assert_eq!(store.len(), 2);

        clock.advance(1);
        issue(&store, &clock, "dave").await;
        assert_eq!(scans(&store), 2);
        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn debug_of_the_store_shows_only_a_count() {
        let (store, clock) = store();
        let token = issue(&store, &clock, "alice").await;

        let debug = format!("{store:?} {store:#?}");

        assert!(debug.contains("entries: 1"));
        assert!(!debug.contains(token.value()));
        assert!(!debug.contains(&hash_token_value(token.value())));
        assert!(!debug.contains("alice"));
    }

    #[tokio::test]
    async fn store_is_used_behind_an_arc_and_as_a_trait_object() {
        let store: Arc<dyn OneTimeTokenStore> = Arc::new(InMemoryOneTimeTokenStore::new());
        let token = OneTimeToken::generate();
        let hash = hash_token_value(token.value());

        // Far in the future for the system clock of this store.
        let entry = OneTimeTokenEntry::for_token(&token, "alice", u64::MAX);
        assert!(store.save(entry, MAX_LIVE).await.unwrap());

        fn shared<S: OneTimeTokenStore + 'static>(store: S) -> S {
            store
        }
        let store = shared(store);
        assert_eq!(
            store.take(&hash).await.unwrap().unwrap().username(),
            "alice"
        );
        assert!(store.take(&hash).await.unwrap().is_none());
        store.remove_user("alice").await.unwrap();
    }

    #[test]
    fn default_store_is_empty_and_bounded() {
        let store = InMemoryOneTimeTokenStore::default();

        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(
            store.maximum_entries,
            InMemoryOneTimeTokenStore::DEFAULT_MAXIMUM_ENTRIES
        );
    }

    #[test]
    #[should_panic(expected = "maximum_entries must be at least 1")]
    fn zero_entries_is_refused() {
        let _ = InMemoryOneTimeTokenStore::new().maximum_entries(0);
    }
}
