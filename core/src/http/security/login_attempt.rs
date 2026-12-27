//! Guard asked about each login attempt of the password authenticators.
//!
//! [`MemoryAuthenticator`](super::MemoryAuthenticator) and
//! `UserDetailsAuthenticator` count nothing by themselves: a client may try
//! as many passwords as the server can check. Given a [`LoginAttemptGuard`],
//! an authenticator asks it before it checks a password, tells it about a
//! wrong one, asks it again before it accepts a right one, and tells it when an
//! attempt ends without an answer.
//! `AccountLockManager` (feature `account-lock`) is such a guard: it locks an
//! account after too many wrong passwords.
//!
//! # Usage
//!
//! ```
//! # #[cfg(all(feature = "account-lock", feature = "argon2"))]
//! # {
//! use std::sync::LazyLock;
//!
//! use actix_security_core::http::security::{
//!     AccountLockManager, AuthenticationManager, LockConfig, MemoryAuthenticator, User,
//! };
//!
//! // One table of failed attempts for the process, whatever the number of
//! // worker threads.
//! static LOCKS: LazyLock<AccountLockManager> =
//!     LazyLock::new(|| AccountLockManager::new(LockConfig::new().max_attempts(5)));
//!
//! fn authenticator() -> MemoryAuthenticator {
//!     AuthenticationManager::in_memory_authentication()
//!         .with_user(User::with_encoded_password("admin", stored_hash()))
//!         .login_attempt_guard(LOCKS.clone())
//! }
//! # fn stored_hash() -> String { String::new() }
//! # let _ = authenticator();
//! # }
//! ```
//!
//! # One guard for the process
//!
//! `SecurityTransform` calls the function it is given once per worker thread.
//! A guard built there is one guard per worker, and a client gets as many
//! times its attempts as there are workers. Keep the guard in a `static` and
//! give each authenticator a clone of it, as above.
//!
//! # What the client sees
//!
//! An attempt the guard refuses is answered like wrong credentials: the same
//! status, after the same password check, so that neither the answer nor the
//! time it takes tells a locked account from a wrong password. The password of
//! such an attempt is compared with a hash that belongs to nobody, never with
//! the one of the account.
//!
//! A guard may also make an attempt wait. `AccountLockManager` does while as
//! many attempts as the account has left are being checked.
//!
//! # Which name is counted
//!
//! `MemoryAuthenticator` knows a user by one exact name. `AccountLockManager`
//! follows a name without surrounding spaces and in lower case: two users
//! whose names differ by case only share one count, and so does a name that
//! only differs that way from the one of a user.
//! `UserDetailsAuthenticator` gives the guard the name its store returned the
//! user under: a store that takes `Alice` and `alice` for one account has to
//! return one name for both. Built from what the client typed, a name reaches
//! the guard in as many spellings as the store accepts.
//!
//! `LdapAuthenticator` takes no guard. A directory decides which spellings
//! name one entry (case, spaces, accents in Active Directory) and says
//! nothing about the entry when a bind fails: a count kept by the name the
//! client sent is escaped with another spelling. Use the lockout policy of
//! the directory.
//!
//! The token and API key authenticators take none either: limit their
//! clients by rate.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | actix-security |
//! |---|---|
//! | `UserDetailsChecker` run before the password check | [`LoginAttemptGuard::permits`] |
//! | listener of `AuthenticationFailureBadCredentialsEvent` | [`LoginAttemptGuard::failed`] |
//! | listener of `AuthenticationSuccessEvent` | [`LoginAttemptGuard::succeeded`] |
//!
//! Spring leaves the counting to the application and answers a locked
//! account with its own `LockedException`. Here the authenticators do the
//! calls, and a refusal is not told apart from wrong credentials.

use std::net::IpAddr;
use std::panic::{RefUnwindSafe, UnwindSafe};
#[cfg(feature = "account-lock")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(feature = "account-lock")]
use std::time::Instant;

use futures_util::future::BoxFuture;

use crate::http::security::report::reason;

/// One attempt to log in with a username and a password.
///
/// It carries no password: a guard decides on who tries, and from where.
#[derive(Clone)]
pub struct LoginAttempt {
    username: String,
    remote_address: Option<IpAddr>,
    unknown_user: bool,
    /// Tells this attempt from the others of the process, for a guard that
    /// has to know which one ended. Clones share it.
    #[cfg(feature = "account-lock")]
    id: u64,
    #[cfg(feature = "account-lock")]
    created: Instant,
}

/// Two attempts are equal when they say the same of who tries and from where.
impl PartialEq for LoginAttempt {
    fn eq(&self, other: &Self) -> bool {
        self.username == other.username
            && self.remote_address == other.remote_address
            && self.unknown_user == other.unknown_user
    }
}

impl Eq for LoginAttempt {}

impl std::fmt::Debug for LoginAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginAttempt")
            .field("username", &self.username)
            .field("remote_address", &self.remote_address)
            .field("unknown_user", &self.unknown_user)
            .finish()
    }
}

impl LoginAttempt {
    /// An attempt to log in as `username`, from `remote_address` when the
    /// address is known.
    pub fn new(username: impl Into<String>, remote_address: Option<IpAddr>) -> Self {
        Self {
            username: username.into(),
            remote_address,
            unknown_user: false,
            #[cfg(feature = "account-lock")]
            id: {
                static NEXT: AtomicU64 = AtomicU64::new(0);
                NEXT.fetch_add(1, Ordering::Relaxed)
            },
            #[cfg(feature = "account-lock")]
            created: Instant::now(),
        }
    }

    #[cfg(feature = "account-lock")]
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    #[cfg(feature = "account-lock")]
    pub(crate) fn created(&self) -> Instant {
        self.created
    }

    /// Marks the attempt as one for a user the store does not have, or for
    /// which it returned an error: its name is only what the client sent.
    ///
    /// No account stands behind such an attempt. `AccountLockManager` limits
    /// it like any other and gives it no place among the accounts, so that
    /// made-up usernames push none of them out.
    pub fn unknown_user(mut self) -> Self {
        self.unknown_user = true;
        self
    }

    /// The name the attempt is for.
    ///
    /// The built-in authenticators give the name the user store knows the
    /// account by, and the name the client sent when the store has no such
    /// user. That one comes from a request as it is: bound what is kept of
    /// it.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The address of the client, when it is known.
    ///
    /// Behind `SecurityTransform` it is the address `hasIpAddress` uses: the
    /// socket peer, or the one read from `X-Forwarded-For` when the peer is
    /// one of the `trusted_proxies`. `None` stands for a client that could
    /// not be told, as with a trusted proxy that sent no such header. A
    /// guard that limits attempts by address has to count those together or
    /// refuse them.
    pub fn remote_address(&self) -> Option<IpAddr> {
        self.remote_address
    }

    /// Whether the user store was asked and returned no such user: it has
    /// none, or it answered with an error, for a disabled account for example.
    pub fn is_unknown_user(&self) -> bool {
        self.unknown_user
    }
}

/// Decides whether a login attempt may go on, and is told how it ended.
///
/// The password authenticators call it around each password check:
///
/// 1. [`permits`](Self::permits) before the check. `false` refuses the
///    attempt, whatever its password.
/// 2. After the check of a permitted attempt, [`failed`](Self::failed) for
///    wrong credentials or [`succeeded`](Self::succeeded) for right ones.
///    `succeeded` has the last word: `false` refuses the login.
/// 3. [`abandoned`](Self::abandoned) instead of these two when a permitted
///    attempt ends without an answer: the
///    [`PasswordCheckLimit`](super::PasswordCheckLimit) refused the check, or
///    the client went away. Such an attempt is neither a failure nor a
///    success.
///
/// Nothing is called after an attempt that `permits` refused.
///
/// # Implementing
///
/// - Count the attempts in progress. Password checks take time and run in
///   parallel: a guard that counts the failures alone lets a client have as
///   many passwords checked as it sends at once. Take an attempt in `permits`,
///   settle it in `failed` or `succeeded`, and give it back in `abandoned`.
///   When all of them are taken, wait in `permits` rather than refuse: the
///   password that waits may be right.
/// - Answer `succeeded` from what `failed` wrote, in one step. Password
///   checks take time and run in parallel: when a right password is known
///   at last, the wrong ones sent alongside it may have used up what the
///   account was allowed. A guard that only looks before the check lets a
///   client multiply its attempts by the number of requests it sends at
///   once.
/// - Refuse when the answer cannot be had, from an unreachable store for
///   instance.
/// - Treat an unknown user like an account, when an attempt has to wait as
///   when it is refused, and count the spellings of one name together whether
///   the store knows them or not: a difference tells which names exist.
/// - Keep what is stored bounded: the names come from requests.
/// - Do not block: the methods run on the threads that serve requests.
/// - Expect a call that does not finish. The methods run in the future of
///   the request, and Actix drops that future when the client goes away:
///   what follows an `.await` may never run. Write what has to hold in one
///   step, and leave nothing half-written across an `.await`. `abandoned` is
///   called after a `failed` or a `succeeded` that did not finish, and not
///   after a `permits` that did not: hold no attempt across an `.await` there.
/// - Answer after a panic in one of the methods, or refuse from then on.
///   The panic ends one request, and the next ones call the same guard. An
///   authenticator keeps its `UnwindSafe` and `RefUnwindSafe` markers
///   whatever guard it holds: they say nothing about the guard.
///
/// # Example
///
/// A guard for the accounts an administrator suspended:
///
/// ```
/// use std::collections::HashSet;
/// use std::sync::RwLock;
///
/// use actix_security_core::http::security::{LoginAttempt, LoginAttemptGuard};
/// use futures_util::future::BoxFuture;
///
/// #[derive(Default)]
/// struct Suspended(RwLock<HashSet<String>>);
///
/// impl Suspended {
///     fn has(&self, username: &str) -> bool {
///         // A poisoned lock cannot answer: refuse.
///         self.0.read().map_or(true, |names| names.contains(username))
///     }
/// }
///
/// impl LoginAttemptGuard for Suspended {
///     fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
///         Box::pin(async move { !self.has(attempt.username()) })
///     }
///
///     fn failed<'a>(&'a self, _attempt: &'a LoginAttempt) -> BoxFuture<'a, ()> {
///         Box::pin(async {})
///     }
///
///     // Asked again: the account may have been suspended while its
///     // password was being checked.
///     fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
///         Box::pin(async move { !self.has(attempt.username()) })
///     }
/// }
/// ```
///
/// # Spring Security Equivalent
/// `UserDetailsChecker` for `permits`, and listeners of
/// `AuthenticationFailureBadCredentialsEvent` and
/// `AuthenticationSuccessEvent` for the two others.
pub trait LoginAttemptGuard: Send + Sync {
    /// Whether the attempt may go on. Called before the password check.
    fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool>;

    /// A permitted attempt had wrong credentials: a wrong password, or a
    /// user that does not exist (see [`LoginAttempt::is_unknown_user`]). Also
    /// called when the password encoder panicked on the check.
    fn failed<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, ()>;

    /// A permitted attempt had the right credentials. Returns whether the
    /// login stands.
    fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool>;

    /// A permitted attempt ended without an answer: its password was not
    /// checked, or the request was dropped, while it waited for its answer or
    /// inside [`failed`](Self::failed) or [`succeeded`](Self::succeeded).
    ///
    /// A guard that takes something in [`permits`](Self::permits) gives it back
    /// here. The default does nothing, for a guard that takes nothing.
    ///
    /// Called from a destructor, on the thread that serves the request: it
    /// must neither block nor panic.
    fn abandoned(&self, _attempt: &LoginAttempt) {}
}

impl<T: LoginAttemptGuard + ?Sized> LoginAttemptGuard for Arc<T> {
    fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        (**self).permits(attempt)
    }

    fn failed<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, ()> {
        (**self).failed(attempt)
    }

    fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
        (**self).succeeded(attempt)
    }

    fn abandoned(&self, attempt: &LoginAttempt) {
        (**self).abandoned(attempt)
    }
}

/// The guard of an authenticator, or none.
#[derive(Clone, Default)]
pub(crate) struct AttemptGuard(Option<Arc<dyn LoginAttemptGuard>>);

// An authenticator only calls its guard and keeps nothing of its own across
// the call: a panic inside a guard leaves the authenticator as it was. What
// state the guard is in after that is for the guard to say, as for anything
// else a request can panic in, and the documentation of the trait tells
// implementors so. Stated here because a trait object carries neither
// trait, and an authenticator would lose them for holding a guard.
impl UnwindSafe for AttemptGuard {}
impl RefUnwindSafe for AttemptGuard {}

impl AttemptGuard {
    pub(crate) fn new(guard: impl LoginAttemptGuard + 'static) -> Self {
        Self(Some(Arc::new(guard)))
    }

    /// Asks the guard about an attempt, before its password is checked.
    /// Without a guard every attempt is admitted.
    ///
    /// The future borrows nothing, so that it can outlive the request the
    /// attempt came with.
    pub(crate) fn admit(
        &self,
        attempt: LoginAttempt,
    ) -> impl std::future::Future<Output = Admission> + Send + 'static {
        let guard = self.0.clone();
        async move {
            let permitted = match &guard {
                Some(guard) => guard.permits(&attempt).await,
                None => true,
            };
            Admission {
                guard,
                attempt,
                permitted,
                settled: false,
            }
        }
    }
}

/// An attempt the guard was asked about, until its credentials are checked.
///
/// Dropped without [`settle`](Self::settle), it reports an attempt without an
/// answer: that is right for a check that could not be made or a request that
/// was dropped, and wrong for any other.
#[must_use = "an attempt that is not settled is not counted"]
pub(crate) struct Admission {
    guard: Option<Arc<dyn LoginAttemptGuard>>,
    attempt: LoginAttempt,
    permitted: bool,
    /// The guard was told how the attempt ended.
    settled: bool,
}

impl Admission {
    /// The hash to check the password against: `stored`, the one of the
    /// account, or `decoy` for an attempt that has no account or that the
    /// guard refused.
    ///
    /// A refused attempt is to be checked like any other, so that it takes
    /// the same time, but its password is not compared with the one of the
    /// account.
    pub(crate) fn hash_to_check(&self, stored: Option<&str>, decoy: &str) -> String {
        stored
            .filter(|_| self.permitted)
            .unwrap_or(decoy)
            .to_string()
    }

    /// What becomes of the attempt now that its credentials were checked:
    /// `user` is who they belong to, `None` when they were wrong.
    ///
    /// A refused attempt yields nobody and is not reported: its credentials
    /// were only checked so that it costs what any other attempt costs.
    /// Right credentials yield their user only if the guard still agrees.
    ///
    /// The error is the reason for the audit log. It must not reach the
    /// client, nor change what an authenticator does.
    pub(crate) async fn settle<U>(mut self, user: Option<U>) -> Result<U, &'static str> {
        let Some(guard) = &self.guard else {
            return user.ok_or(reason::BAD_CREDENTIALS);
        };
        if !self.permitted {
            return Err(reason::ACCOUNT_LOCKED);
        }
        let stands = match &user {
            Some(_) => guard.succeeded(&self.attempt).await,
            None => {
                guard.failed(&self.attempt).await;
                false
            }
        };
        // Not before the guard has answered: a request dropped until then is
        // one it was not told about.
        self.settled = true;
        match user {
            Some(user) if stands => Ok(user),
            Some(_) => Err(reason::ACCOUNT_LOCKED),
            None => Err(reason::BAD_CREDENTIALS),
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(guard) = &self.guard {
            if self.permitted && !self.settled {
                guard.abandoned(&self.attempt);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use super::*;

    /// Guard that remembers what it was told and answers what the test set.
    #[derive(Default)]
    pub(crate) struct Recording {
        calls: Mutex<Vec<(&'static str, LoginAttempt)>>,
        refuses: AtomicBool,
        rejects_success: AtomicBool,
    }

    impl Recording {
        /// A guard that refuses every attempt before its check.
        pub(crate) fn refusing() -> Self {
            let guard = Self::default();
            guard.refuses.store(true, Ordering::SeqCst);
            guard
        }

        /// A guard that permits every attempt and lets no login stand.
        pub(crate) fn rejecting_success() -> Self {
            let guard = Self::default();
            guard.rejects_success.store(true, Ordering::SeqCst);
            guard
        }

        pub(crate) fn calls(&self) -> Vec<(&'static str, LoginAttempt)> {
            self.calls.lock().unwrap().clone()
        }

        /// The calls without their attempts.
        pub(crate) fn names(&self) -> Vec<&'static str> {
            self.calls().into_iter().map(|(name, _)| name).collect()
        }

        fn record(&self, name: &'static str, attempt: &LoginAttempt) {
            self.calls.lock().unwrap().push((name, attempt.clone()));
        }
    }

    impl LoginAttemptGuard for Recording {
        fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
            Box::pin(async move {
                self.record("permits", attempt);
                !self.refuses.load(Ordering::SeqCst)
            })
        }

        fn failed<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, ()> {
            Box::pin(async move { self.record("failed", attempt) })
        }

        fn succeeded<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
            Box::pin(async move {
                self.record("succeeded", attempt);
                !self.rejects_success.load(Ordering::SeqCst)
            })
        }

        fn abandoned(&self, attempt: &LoginAttempt) {
            self.record("abandoned", attempt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Recording;
    use super::*;

    fn attempt() -> LoginAttempt {
        LoginAttempt::new("alice", Some("192.0.2.7".parse().unwrap()))
    }

    #[test]
    fn attempt_tells_who_and_from_where() {
        let attempt = attempt();
        assert_eq!(attempt.username(), "alice");
        assert_eq!(attempt.remote_address(), Some("192.0.2.7".parse().unwrap()));
        assert!(!attempt.is_unknown_user());

        let unknown = LoginAttempt::new(String::from("ghost"), None).unknown_user();
        assert_eq!(unknown.username(), "ghost");
        assert_eq!(unknown.remote_address(), None);
        assert!(unknown.is_unknown_user());
    }

    #[test]
    fn guard_keeps_the_unwind_safety_of_what_holds_it() {
        fn unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}
        unwind_safe::<AttemptGuard>();
    }

    #[tokio::test]
    async fn without_a_guard_every_attempt_goes_through() {
        let guard = AttemptGuard::default();

        let admission = guard.admit(attempt()).await;
        assert_eq!(admission.settle(Some("user")).await, Ok("user"));

        let admission = guard.admit(attempt()).await;
        assert_eq!(
            admission.settle(None::<&str>).await,
            Err(reason::BAD_CREDENTIALS)
        );
    }

    #[tokio::test]
    async fn wrong_credentials_are_reported_as_a_failure() {
        let recording = Arc::new(Recording::default());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        let admission = guard.admit(attempt()).await;
        assert_eq!(
            admission.settle(None::<&str>).await,
            Err(reason::BAD_CREDENTIALS)
        );

        assert_eq!(
            recording.calls(),
            [("permits", attempt()), ("failed", attempt())]
        );
    }

    #[tokio::test]
    async fn right_credentials_are_confirmed_by_the_guard() {
        let recording = Arc::new(Recording::default());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        let admission = guard.admit(attempt()).await;
        assert_eq!(admission.settle(Some("user")).await, Ok("user"));

        assert_eq!(
            recording.calls(),
            [("permits", attempt()), ("succeeded", attempt())]
        );
    }

    #[tokio::test]
    async fn login_the_guard_does_not_confirm_does_not_stand() {
        let recording = Arc::new(Recording::rejecting_success());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        let admission = guard.admit(attempt()).await;
        assert_eq!(
            admission.settle(Some("user")).await,
            Err(reason::ACCOUNT_LOCKED)
        );

        assert_eq!(recording.names(), ["permits", "succeeded"]);
    }

    #[tokio::test]
    async fn refused_attempt_yields_nobody_and_is_not_reported() {
        let recording = Arc::new(Recording::refusing());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        let admission = guard.admit(attempt()).await;
        assert_eq!(
            admission.settle(Some("user")).await,
            Err(reason::ACCOUNT_LOCKED)
        );

        let admission = guard.admit(attempt()).await;
        assert_eq!(
            admission.settle(None::<&str>).await,
            Err(reason::ACCOUNT_LOCKED)
        );

        assert_eq!(recording.names(), ["permits", "permits"]);
    }

    #[tokio::test]
    async fn attempt_that_is_not_settled_is_abandoned() {
        let recording = Arc::new(Recording::default());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        drop(guard.admit(attempt()).await);
        assert_eq!(
            recording.calls(),
            [("permits", attempt()), ("abandoned", attempt())]
        );

        // Never polled: the request was dropped before the guard was told.
        drop(guard.admit(attempt()).await.settle(Some("user")));
        assert_eq!(
            recording.names(),
            ["permits", "abandoned", "permits", "abandoned"]
        );
    }

    #[tokio::test]
    async fn refused_attempt_is_not_abandoned() {
        let recording = Arc::new(Recording::refusing());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        drop(guard.admit(attempt()).await);

        assert_eq!(recording.names(), ["permits"]);
    }

    /// Guard that never gets to the end of what it is told.
    struct Stuck(Arc<Recording>);

    impl LoginAttemptGuard for Stuck {
        fn permits<'a>(&'a self, attempt: &'a LoginAttempt) -> BoxFuture<'a, bool> {
            self.0.permits(attempt)
        }

        fn failed<'a>(&'a self, _: &'a LoginAttempt) -> BoxFuture<'a, ()> {
            Box::pin(std::future::pending())
        }

        fn succeeded<'a>(&'a self, _: &'a LoginAttempt) -> BoxFuture<'a, bool> {
            Box::pin(std::future::pending())
        }

        fn abandoned(&self, attempt: &LoginAttempt) {
            self.0.abandoned(attempt)
        }
    }

    #[tokio::test]
    async fn request_dropped_while_the_guard_answers_is_abandoned() {
        use futures_util::FutureExt;

        for user in [Some("user"), None] {
            let recording = Arc::new(Recording::default());
            let guard = AttemptGuard::new(Stuck(Arc::clone(&recording)));

            let admission = guard.admit(attempt()).await;
            assert!(admission.settle(user).now_or_never().is_none());

            assert_eq!(recording.names(), ["permits", "abandoned"]);
        }
    }

    #[tokio::test]
    async fn refused_attempt_is_checked_against_the_decoy() {
        for (guard, stored, expected) in [
            (AttemptGuard::default(), Some("stored"), "stored"),
            (AttemptGuard::default(), None, "decoy"),
            (
                AttemptGuard::new(Recording::default()),
                Some("stored"),
                "stored",
            ),
            (
                AttemptGuard::new(Recording::refusing()),
                Some("stored"),
                "decoy",
            ),
        ] {
            let admission = guard.admit(attempt()).await;
            assert_eq!(admission.hash_to_check(stored, "decoy"), expected);
        }
    }

    #[tokio::test]
    async fn attempt_for_an_unknown_user_is_reported_as_such() {
        let recording = Arc::new(Recording::default());
        let guard = AttemptGuard::new(Arc::clone(&recording));

        let admission = guard.admit(attempt().unknown_user()).await;
        assert_eq!(
            admission.settle(None::<&str>).await,
            Err(reason::BAD_CREDENTIALS)
        );

        assert_eq!(
            recording.calls(),
            [
                ("permits", attempt().unknown_user()),
                ("failed", attempt().unknown_user())
            ]
        );
    }
}
