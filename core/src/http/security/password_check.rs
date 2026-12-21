//! Bounds the password checks that run at the same time.
//!
//! Checking a password costs tens of milliseconds of CPU and megabytes of
//! memory on purpose (Argon2, bcrypt, scrypt), and any client can ask for
//! one: an `Authorization: Basic` header with made-up credentials is enough.
//! Run where the request is handled, a check stalls every other connection of
//! that worker thread; handed to the blocking thread pool without a bound,
//! hundreds run at once.
//!
//! [`PasswordCheckLimit`] runs the checks on the blocking thread pool, a few
//! at a time, lets a bounded number wait, and refuses the rest. A refused
//! check is not made: the credentials are not accepted.
//!
//! [`MemoryAuthenticator`](crate::http::security::MemoryAuthenticator) and
//! `UserDetailsAuthenticator` go through [`PasswordCheckLimit::shared`]
//! unless they are given another limit. A login handler that checks a
//! password itself can use it too:
//!
//! ```
//! use actix_security_core::http::security::crypto::PasswordEncoder;
//! use actix_security_core::http::security::{PasswordCheckError, PasswordCheckLimit};
//!
//! async fn password_matches<E: PasswordEncoder + 'static>(
//!     encoder: E,
//!     password: String,
//!     stored_hash: String,
//! ) -> Result<bool, PasswordCheckError> {
//!     PasswordCheckLimit::shared()
//!         .run(move || encoder.matches(&password, &stored_hash))
//!         .await
//! }
//! ```
//!
//! The limit is about the cost of one check. It does not count attempts:
//! put a rate limiter in front of the application for that.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "audit")]
use std::time::Instant;

use tokio::sync::Semaphore;

/// Checks that may wait for each one that runs, in the shared limit.
const SHARED_WAITING_PER_CHECK: usize = 16;

/// Smallest number of waiting checks in the shared limit, so that a machine
/// with one or two cores still takes a page that sends its requests together.
const SHARED_WAITING_MINIMUM: usize = 64;

/// Seconds between two log lines about refused checks.
#[cfg(feature = "audit")]
const LOG_INTERVAL_SECS: u64 = 60;

#[cfg(feature = "audit")]
const NEVER_LOGGED: u64 = u64::MAX;

/// Why a password was not checked.
///
/// Either way the password was not compared with anything: treat the
/// credentials as not accepted.
///
/// More variants may be added: a `match` needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordCheckError {
    /// As many checks as the limit allows are running or waiting.
    Overloaded,
    /// The check did not finish: it panicked, or the runtime is shutting
    /// down.
    Interrupted,
}

impl std::fmt::Display for PasswordCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PasswordCheckError::Overloaded => {
                write!(f, "too many password checks are running or waiting")
            }
            PasswordCheckError::Interrupted => write!(f, "the password check did not finish"),
        }
    }
}

impl std::error::Error for PasswordCheckError {}

/// Runs password checks on the blocking thread pool, a bounded number at a
/// time, with a bounded number waiting.
///
/// Clones share the same bound. [`PasswordCheckLimit::shared`] is the one
/// the authenticators of this crate use by default, so the bound holds for
/// the whole process whatever the number of worker threads.
///
/// # Spring Equivalent
/// None. Spring Security checks passwords on the request thread and leaves
/// the bound to the size of the servlet container's thread pool.
#[derive(Clone)]
pub struct PasswordCheckLimit {
    inner: Arc<Inner>,
}

struct Inner {
    permits: Arc<Semaphore>,
    concurrent: usize,
    waiting: usize,
    /// Checks running or waiting.
    pending: AtomicUsize,
    refused: AtomicU64,
    #[cfg(feature = "audit")]
    created: Instant,
    #[cfg(feature = "audit")]
    last_logged: AtomicU64,
}

/// A place among the checks running or waiting, given back when dropped.
pub(crate) struct Place {
    inner: Arc<Inner>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.inner.pending.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PasswordCheckLimit {
    /// A limit of `concurrent` checks running at once and `waiting` more
    /// waiting for their turn.
    ///
    /// Size `concurrent` on the cores and the memory the machine can give to
    /// password hashing: each running check takes one core and the memory of
    /// the encoder (19 MiB with the default Argon2 parameters). With
    /// `waiting` at zero, a check that cannot start at once is refused.
    ///
    /// # Panics
    /// If `concurrent` is zero.
    pub fn new(concurrent: usize, waiting: usize) -> Self {
        assert!(
            concurrent > 0,
            "PasswordCheckLimit needs at least one concurrent check"
        );
        let concurrent = concurrent.min(Semaphore::MAX_PERMITS);
        Self {
            inner: Arc::new(Inner {
                permits: Arc::new(Semaphore::new(concurrent)),
                concurrent,
                waiting,
                pending: AtomicUsize::new(0),
                refused: AtomicU64::new(0),
                #[cfg(feature = "audit")]
                created: Instant::now(),
                #[cfg(feature = "audit")]
                last_logged: AtomicU64::new(NEVER_LOGGED),
            }),
        }
    }

    /// The limit of the process, used by every authenticator that is not
    /// given its own.
    ///
    /// It runs as many checks at once as the machine has cores (one when
    /// that is unknown) and lets sixteen times as many wait, 64 at least.
    pub fn shared() -> Self {
        static SHARED: OnceLock<PasswordCheckLimit> = OnceLock::new();
        SHARED
            .get_or_init(|| {
                let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
                Self::new(cores, shared_waiting(cores))
            })
            .clone()
    }

    /// How many checks run at once.
    pub fn concurrent(&self) -> usize {
        self.inner.concurrent
    }

    /// How many checks may wait for their turn.
    pub fn waiting(&self) -> usize {
        self.inner.waiting
    }

    /// Checks running or waiting now.
    pub fn pending(&self) -> usize {
        self.inner.pending.load(Ordering::Acquire)
    }

    /// Checks refused since the limit was created, for monitoring. With the
    /// `audit` feature a warning (`PASSWORD_CHECK_REFUSED`) is also logged,
    /// at most once a minute.
    pub fn refused(&self) -> u64 {
        self.inner.refused.load(Ordering::Relaxed)
    }

    /// Runs `check` on the blocking thread pool and returns its result, or
    /// refuses with [`PasswordCheckError::Overloaded`] when the limit is
    /// reached.
    ///
    /// `check` is the comparison itself, typically
    /// `move || encoder.matches(&password, &hash)`. Do the lookup of the
    /// stored hash before: whatever `check` does holds one of the
    /// `concurrent` places.
    ///
    /// Has to be awaited inside the Actix (Tokio) runtime.
    pub async fn run<F>(&self, check: F) -> Result<bool, PasswordCheckError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.reserve()?.run(check).await
    }

    /// Takes a place before the check can be made, so that what precedes it
    /// (loading the user from a store) is refused with it when the limit is
    /// reached, and not paid for a check that will not run.
    pub(crate) fn reserve(&self) -> Result<Reservation, PasswordCheckError> {
        let capacity = self.inner.concurrent.saturating_add(self.inner.waiting);
        let mut pending = self.inner.pending.load(Ordering::Acquire);
        loop {
            if pending >= capacity {
                self.refuse();
                return Err(PasswordCheckError::Overloaded);
            }
            match self.inner.pending.compare_exchange_weak(
                pending,
                pending + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(Reservation {
                        place: Place {
                            inner: Arc::clone(&self.inner),
                        },
                    })
                }
                Err(current) => pending = current,
            }
        }
    }

    fn refuse(&self) {
        let refused = self.inner.refused.fetch_add(1, Ordering::Relaxed) + 1;
        #[cfg(feature = "audit")]
        self.log_refusal(refused);
        #[cfg(not(feature = "audit"))]
        let _ = refused;
    }

    #[cfg(feature = "audit")]
    fn log_refusal(&self, refused: u64) {
        if self.takes_the_log_line(self.inner.created.elapsed().as_secs()) {
            tracing::warn!(
                target: "actix_security::audit",
                event_type = "PASSWORD_CHECK_REFUSED",
                refused_total = refused,
                concurrent = self.inner.concurrent,
                waiting = self.inner.waiting,
                "Password checks refused: too many are running or waiting"
            );
        }
    }

    /// Whether the refusal made `now` seconds after the limit was created is
    /// the one that gets logged. One line a minute at most: a flood of
    /// refused checks must not turn into a flood of log lines.
    #[cfg(feature = "audit")]
    fn takes_the_log_line(&self, now: u64) -> bool {
        let last = self.inner.last_logged.load(Ordering::Relaxed);
        let due = last == NEVER_LOGGED || now.saturating_sub(last) >= LOG_INTERVAL_SECS;
        due && self
            .inner
            .last_logged
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

/// Checks that may wait in the shared limit of a machine with `cores` cores.
fn shared_waiting(cores: usize) -> usize {
    cores
        .saturating_mul(SHARED_WAITING_PER_CHECK)
        .max(SHARED_WAITING_MINIMUM)
}

impl std::fmt::Debug for PasswordCheckLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordCheckLimit")
            .field("concurrent", &self.inner.concurrent)
            .field("waiting", &self.inner.waiting)
            .field("pending", &self.pending())
            .field("refused", &self.refused())
            .finish()
    }
}

/// A place taken with [`PasswordCheckLimit::reserve`].
pub(crate) struct Reservation {
    place: Place,
}

impl Reservation {
    pub(crate) async fn run<F>(self, check: F) -> Result<bool, PasswordCheckError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let permits = Arc::clone(&self.place.inner.permits);
        let permit = permits
            .acquire_owned()
            .await
            .map_err(|_| PasswordCheckError::Interrupted)?;
        let place = self.place;
        // The place and the permit go with the computation, not with this
        // future. A caller that stops waiting, a client that closes its
        // connection for instance, leaves its check running: giving the
        // place back then would let any number of abandoned checks run at
        // once.
        actix_web::web::block(move || {
            let _held = (place, permit);
            check()
        })
        .await
        .map_err(|_| PasswordCheckError::Interrupted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A check that says when it has started and waits to be told to end.
    struct Held {
        started: mpsc::Receiver<()>,
        release: mpsc::Sender<bool>,
        result: actix_web::rt::task::JoinHandle<Result<bool, PasswordCheckError>>,
    }

    fn hold(limit: &PasswordCheckLimit) -> Held {
        let (started_tx, started) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<bool>();
        let limit = limit.clone();
        let result = actix_web::rt::spawn(async move {
            limit
                .run(move || {
                    let _ = started_tx.send(());
                    release_rx.recv().unwrap_or(false)
                })
                .await
        });
        Held {
            started,
            release,
            result,
        }
    }

    async fn until(mut condition: impl FnMut() -> bool) {
        for _ in 0..2000 {
            if condition() {
                return;
            }
            actix_web::rt::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("condition not reached");
    }

    /// Fails where a check that should be refused, or run at once, would
    /// wait for ever.
    async fn promptly<T>(outcome: impl std::future::Future<Output = T>) -> T {
        actix_web::rt::time::timeout(Duration::from_secs(10), outcome)
            .await
            .expect("still waiting after ten seconds")
    }

    impl Held {
        async fn running(&self) {
            until(|| self.started.try_recv().is_ok()).await;
        }

        async fn finish(self, matched: bool) -> Result<bool, PasswordCheckError> {
            self.release.send(matched).unwrap();
            promptly(self.result).await.unwrap()
        }
    }

    #[actix_web::test]
    async fn check_returns_what_the_closure_returns() {
        let limit = PasswordCheckLimit::new(1, 0);
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
        assert_eq!(promptly(limit.run(|| false)).await, Ok(false));
        assert_eq!(limit.pending(), 0);
        assert_eq!(limit.refused(), 0);
    }

    #[actix_web::test]
    async fn check_runs_off_the_calling_thread() {
        let caller = std::thread::current().id();
        let limit = PasswordCheckLimit::new(1, 0);
        let elsewhere = promptly(limit.run(move || std::thread::current().id() != caller)).await;
        assert_eq!(elsewhere, Ok(true));
    }

    #[actix_web::test]
    async fn check_beyond_the_limit_is_refused_without_running() {
        let limit = PasswordCheckLimit::new(1, 0);
        let held = hold(&limit);
        held.running().await;

        let (ran_tx, ran) = mpsc::channel();
        let refused = promptly(limit.run(move || {
            let _ = ran_tx.send(());
            true
        }))
        .await;
        assert_eq!(refused, Err(PasswordCheckError::Overloaded));
        assert!(ran.try_recv().is_err(), "a refused check was run");
        assert_eq!(limit.refused(), 1);
        assert_eq!(limit.pending(), 1);

        assert_eq!(held.finish(true).await, Ok(true));
        until(|| limit.pending() == 0).await;
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
        assert_eq!(limit.refused(), 1);
    }

    #[actix_web::test]
    async fn waiting_checks_run_one_after_the_other() {
        let limit = PasswordCheckLimit::new(1, 2);
        let first = hold(&limit);
        first.running().await;
        let second = hold(&limit);
        let third = hold(&limit);
        until(|| limit.pending() == 3).await;

        // Both wait: neither has started while the first one runs.
        assert!(second.started.try_recv().is_err());
        assert!(third.started.try_recv().is_err());
        assert_eq!(
            promptly(limit.run(|| true)).await,
            Err(PasswordCheckError::Overloaded)
        );

        assert_eq!(first.finish(true).await, Ok(true));
        second.running().await;
        assert!(third.started.try_recv().is_err());
        assert_eq!(second.finish(false).await, Ok(false));
        third.running().await;
        assert_eq!(third.finish(true).await, Ok(true));
        until(|| limit.pending() == 0).await;
    }

    #[actix_web::test]
    async fn as_many_checks_run_at_once_as_the_limit_says() {
        let limit = PasswordCheckLimit::new(2, 1);
        let first = hold(&limit);
        let second = hold(&limit);
        first.running().await;
        second.running().await;
        let third = hold(&limit);
        until(|| limit.pending() == 3).await;
        assert!(third.started.try_recv().is_err());

        assert_eq!(first.finish(true).await, Ok(true));
        third.running().await;
        assert_eq!(second.finish(true).await, Ok(true));
        assert_eq!(third.finish(true).await, Ok(true));
    }

    #[actix_web::test]
    async fn abandoned_check_keeps_its_place_until_it_ends() {
        let limit = PasswordCheckLimit::new(1, 0);
        let held = hold(&limit);
        held.running().await;

        // The caller goes away; the computation is still running.
        held.result.abort();
        actix_web::rt::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(limit.pending(), 1);
        assert_eq!(
            promptly(limit.run(|| true)).await,
            Err(PasswordCheckError::Overloaded)
        );

        held.release.send(true).unwrap();
        until(|| limit.pending() == 0).await;
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
    }

    #[actix_web::test]
    async fn caller_that_gives_up_while_waiting_frees_its_place() {
        let limit = PasswordCheckLimit::new(1, 1);
        let running = hold(&limit);
        running.running().await;
        let waiting = hold(&limit);
        until(|| limit.pending() == 2).await;

        waiting.result.abort();
        until(|| limit.pending() == 1).await;
        assert!(waiting.started.try_recv().is_err());

        assert_eq!(running.finish(true).await, Ok(true));
    }

    #[actix_web::test]
    async fn check_that_panics_is_reported_and_frees_its_place() {
        let limit = PasswordCheckLimit::new(1, 0);
        let outcome = promptly(limit.run(|| panic!("encoder failure"))).await;
        assert_eq!(outcome, Err(PasswordCheckError::Interrupted));
        until(|| limit.pending() == 0).await;
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
    }

    #[actix_web::test]
    async fn reservation_counts_before_the_check_runs() {
        let limit = PasswordCheckLimit::new(1, 0);
        let reservation = limit.reserve().unwrap();
        assert_eq!(limit.pending(), 1);
        assert!(matches!(
            limit.reserve(),
            Err(PasswordCheckError::Overloaded)
        ));
        assert_eq!(promptly(reservation.run(|| true)).await, Ok(true));
        until(|| limit.pending() == 0).await;

        drop(limit.reserve().unwrap());
        assert_eq!(limit.pending(), 0);
    }

    #[test]
    #[should_panic(expected = "at least one concurrent check")]
    fn limit_without_a_running_check_is_refused() {
        let _ = PasswordCheckLimit::new(0, 8);
    }

    #[test]
    fn shared_limit_is_one_for_the_process() {
        let limit = PasswordCheckLimit::shared();
        assert!(limit.concurrent() >= 1);
        assert_eq!(limit.waiting(), shared_waiting(limit.concurrent()));
        assert!(Arc::ptr_eq(
            &limit.inner,
            &PasswordCheckLimit::shared().inner
        ));
    }

    #[test]
    fn shared_limit_lets_sixteen_checks_wait_for_each_core_and_64_at_least() {
        assert_eq!(shared_waiting(1), 64);
        assert_eq!(shared_waiting(2), 64);
        assert_eq!(shared_waiting(4), 64);
        assert_eq!(shared_waiting(5), 80);
        assert_eq!(shared_waiting(8), 128);
        assert_eq!(shared_waiting(64), 1024);
        assert_eq!(shared_waiting(usize::MAX), usize::MAX);
    }

    #[test]
    fn limit_counts_its_bounds_without_overflowing() {
        let limit = PasswordCheckLimit::new(usize::MAX, usize::MAX);
        assert_eq!(limit.concurrent(), Semaphore::MAX_PERMITS);
        assert_eq!(limit.waiting(), usize::MAX);
        let _place = limit.reserve().unwrap();
        assert_eq!(limit.pending(), 1);
    }

    #[cfg(feature = "audit")]
    #[test]
    fn refusals_are_logged_once_a_minute_at_most() {
        let limit = PasswordCheckLimit::new(1, 0);

        assert!(limit.takes_the_log_line(0), "the first refusal is logged");
        assert!(!limit.takes_the_log_line(0));
        assert!(!limit.takes_the_log_line(LOG_INTERVAL_SECS - 1));
        assert!(limit.takes_the_log_line(LOG_INTERVAL_SECS));
        assert!(!limit.takes_the_log_line(LOG_INTERVAL_SECS + 1));
        assert!(!limit.takes_the_log_line(2 * LOG_INTERVAL_SECS - 1));
        assert!(limit.takes_the_log_line(2 * LOG_INTERVAL_SECS));
        // A reading that goes back in time logs nothing and breaks nothing.
        assert!(!limit.takes_the_log_line(0));
    }

    #[test]
    fn clones_share_the_bound() {
        let limit = PasswordCheckLimit::new(1, 0);
        let clone = limit.clone();
        let _place = limit.reserve().unwrap();
        assert!(clone.reserve().is_err());
        assert_eq!(clone.refused(), 1);
    }

    #[test]
    fn errors_say_nothing_about_the_credentials() {
        assert_eq!(
            PasswordCheckError::Overloaded.to_string(),
            "too many password checks are running or waiting"
        );
        assert_eq!(
            PasswordCheckError::Interrupted.to_string(),
            "the password check did not finish"
        );
    }
}
