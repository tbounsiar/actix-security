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
//! check is not made: the credentials are not accepted, and they are not
//! rejected either, since they may be right.
//!
//! [`MemoryAuthenticator`](crate::http::security::MemoryAuthenticator) and
//! `UserDetailsAuthenticator` go through [`PasswordCheckLimit::shared`]
//! unless they are given another limit, and have a request whose check was
//! refused answered `503` (see
//! [`AuthenticationUnavailable`](crate::http::security::AuthenticationUnavailable)).
//! A login handler that checks a password itself can use the limit too:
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
//! put a rate limiter in front of the application for that. A rate limiter
//! also keeps one client from filling the limit: while it is full, right
//! credentials are refused like the others.
//!
//! # Spring Security Comparison
//!
//! Spring Security has no equivalent. It checks a password on the thread
//! that handles the request, and the size of the servlet container's thread
//! pool is the only bound.

use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, RefUnwindSafe, UnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
#[cfg(feature = "audit")]
use std::time::Instant;

use tokio::sync::Semaphore;

#[cfg(feature = "metrics")]
use crate::http::security::metrics;
use crate::http::security::report::{credential, Event, Report};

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
/// Either way the password was not compared with anything, and nobody is
/// authenticated. What to answer depends on the variant.
///
/// More variants may be added: a `match` needs a wildcard arm, which should
/// answer as for wrong credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[non_exhaustive]
pub enum PasswordCheckError {
    /// As many checks as the limit allows are running or waiting. Answer
    /// `503`: the credentials may be right. The refusal comes from the load
    /// of the server alone, so the answer says nothing about the account.
    #[display("too many password checks are running or waiting")]
    Overloaded,
    /// The check did not finish: it panicked, or the runtime is shutting
    /// down. Answer as for wrong credentials, and log it: a check can fail
    /// on the stored hash of one account, and another answer would tell
    /// that account from the others.
    #[display("the password check did not finish")]
    Interrupted,
}

impl PasswordCheckError {
    /// What the audit log says of a password that was not checked.
    pub(crate) fn report(self) -> Report {
        match self {
            Self::Overloaded => Report::new(Event::AuthenticationUnavailable).reason("overloaded"),
            Self::Interrupted => Report::new(Event::AuthenticationBackendError)
                .credential(credential::PASSWORD)
                .error(&self)
                .regardless(),
        }
    }
}

/// Runs password checks on the blocking thread pool, a bounded number at a
/// time, with a bounded number waiting.
///
/// Clones share the same bound. [`PasswordCheckLimit::shared`] is the one
/// the authenticators of this crate use by default, so the bound holds for
/// the whole process whatever the number of worker threads.
///
/// A check runs on the blocking thread pool of the worker thread that
/// asked for it. Actix gives each worker 512 blocking threads divided by
/// the number of cores (`HttpServer::worker_max_blocking_threads`). Where
/// that is fewer than the checks the limit runs at once (the shared limit,
/// from 23 cores up), a worker that receives most of the logins at one
/// moment runs only as many as its pool has threads, and the rest wait
/// there. The bounds hold either way.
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
struct Place {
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

    /// How many checks the limit runs at once.
    pub fn max_concurrent(&self) -> usize {
        self.inner.concurrent
    }

    /// How many checks the limit lets wait for their turn.
    pub fn max_waiting(&self) -> usize {
        self.inner.waiting
    }

    /// Checks running or waiting now.
    pub fn pending(&self) -> usize {
        self.inner.pending.load(Ordering::Acquire)
    }

    /// Checks refused since the limit was created, for monitoring.
    ///
    /// With the `audit` feature a warning (`PASSWORD_CHECK_REFUSED`) is also
    /// logged, for the first refusal of each minute. Its `refused_total` is
    /// this count at that moment: what a burst refused after it shows on
    /// the next line, or here. The `metrics` feature counts every refusal.
    pub fn refused(&self) -> u64 {
        self.inner.refused.load(Ordering::Relaxed)
    }

    /// Runs `check` on the blocking thread pool and returns its result, or
    /// refuses with [`PasswordCheckError::Overloaded`] when the limit is
    /// reached.
    ///
    /// `check` is the comparison itself, typically
    /// `move || encoder.matches(&password, &hash)`, or the encoding of a new
    /// password, which costs as much: `move || encoder.encode(&password)`.
    /// Do the lookup of the stored hash before: whatever `check` does holds
    /// one of the places of a running check.
    ///
    /// Has to be awaited inside the Actix (Tokio) runtime.
    pub async fn run<T, F>(&self, check: F) -> Result<T, PasswordCheckError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let place = self.reserve()?;
        let permit = Arc::clone(&self.inner.permits)
            .acquire_owned()
            .await
            .map_err(|_| PasswordCheckError::Interrupted)?;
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

    /// [`run`](Self::run) for a check that may panic: `None` tells that it
    /// did, and [`PasswordCheckError::Interrupted`] that it was never made.
    pub(crate) async fn run_catching<T, F>(&self, check: F) -> Result<Option<T>, PasswordCheckError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        // Nothing of `check` is used after a panic.
        self.run(move || std::panic::catch_unwind(AssertUnwindSafe(check)).ok())
            .await
    }

    /// Refuses, without taking a place, when the limit is reached. For what
    /// precedes a check (loading the user from a store): not worth doing for
    /// a check that would be refused. A place is not held across that work
    /// instead, or a store that stops answering would keep them all and
    /// every other password check of the process would be refused.
    #[cfg(any(test, feature = "user-details"))]
    pub(crate) fn refuse_if_full(&self) -> Result<(), PasswordCheckError> {
        if self.pending() >= self.capacity() {
            self.refuse();
            return Err(PasswordCheckError::Overloaded);
        }
        Ok(())
    }

    /// Takes a place and keeps it until the value is dropped, for the tests
    /// of what goes through a limit.
    #[cfg(all(test, any(feature = "http-basic", feature = "user-details")))]
    pub(crate) fn occupy(&self) -> impl Send + 'static {
        self.reserve().expect("a free place")
    }

    /// Whether `other` is this limit, not just one of the same size.
    #[cfg(test)]
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    fn capacity(&self) -> usize {
        self.inner.concurrent.saturating_add(self.inner.waiting)
    }

    fn reserve(&self) -> Result<Place, PasswordCheckError> {
        let capacity = self.capacity();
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
                    return Ok(Place {
                        inner: Arc::clone(&self.inner),
                    })
                }
                Err(current) => pending = current,
            }
        }
    }

    fn refuse(&self) {
        let refused = self.inner.refused.fetch_add(1, Ordering::Relaxed) + 1;
        // Here and not with the log line, which stands for a whole minute.
        #[cfg(feature = "metrics")]
        metrics::count_refused_password_check();
        #[cfg(feature = "audit")]
        self.log_refusal(refused);
        #[cfg(not(feature = "audit"))]
        let _ = refused;
    }

    #[cfg(feature = "audit")]
    fn log_refusal(&self, refused: u64) {
        if self.takes_the_log_line(self.inner.created.elapsed().as_secs()) {
            Report::new(Event::PasswordCheckRefused)
                .detail("refused_total", &refused)
                .detail("concurrent", &self.inner.concurrent)
                .detail("waiting", &self.inner.waiting)
                .emit();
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

// The state is counters and a semaphore, and what holds a place or a permit
// gives it back when a panic unwinds: nothing is left half-updated. Stated
// here because Tokio's semaphore implements the traits or not depending on
// the mutex Tokio is built with, which another crate of the build decides.
impl UnwindSafe for PasswordCheckLimit {}
impl RefUnwindSafe for PasswordCheckLimit {}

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
    async fn check_can_return_something_else_than_a_verdict() {
        let limit = PasswordCheckLimit::new(1, 0);
        let encoded = promptly(limit.run(|| String::from("encoded"))).await;
        assert_eq!(encoded.as_deref(), Ok("encoded"));
        assert_eq!(limit.pending(), 0);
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
    async fn no_more_checks_run_at_once_than_the_limit_says() {
        let limit = PasswordCheckLimit::new(2, 10);
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let checks: Vec<_> = (0..12)
            .map(|_| {
                let limit = limit.clone();
                let running = Arc::clone(&running);
                let most = Arc::clone(&most);
                actix_web::rt::spawn(async move {
                    limit
                        .run(move || {
                            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(5));
                            running.fetch_sub(1, Ordering::SeqCst);
                            true
                        })
                        .await
                })
            })
            .collect();
        for check in checks {
            assert_eq!(promptly(check).await.unwrap(), Ok(true));
        }
        let most = most.load(Ordering::SeqCst);
        assert!((1..=2).contains(&most), "{most} checks ran at once");
        assert_eq!(limit.refused(), 0);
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
        until(|| limit.pending() == 0).await;
        // The turn it was waiting for goes to the next check, and the
        // abandoned one is never run.
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
        assert!(waiting.started.try_recv().is_err());
    }

    #[actix_web::test]
    async fn check_that_panics_is_reported_and_frees_its_place() {
        let limit = PasswordCheckLimit::new(1, 0);
        let outcome = promptly(limit.run(|| -> bool { panic!("encoder failure") })).await;
        assert_eq!(outcome, Err(PasswordCheckError::Interrupted));
        until(|| limit.pending() == 0).await;
        assert_eq!(promptly(limit.run(|| true)).await, Ok(true));
    }

    #[test]
    fn place_counts_until_it_is_given_back() {
        let limit = PasswordCheckLimit::new(1, 0);
        let place = limit.reserve().unwrap();
        assert_eq!(limit.pending(), 1);
        assert!(matches!(
            limit.reserve(),
            Err(PasswordCheckError::Overloaded)
        ));

        drop(place);
        assert_eq!(limit.pending(), 0);
        assert!(limit.reserve().is_ok());
    }

    #[test]
    fn full_limit_refuses_ahead_of_a_check_without_taking_a_place() {
        let limit = PasswordCheckLimit::new(1, 1);
        assert_eq!(limit.refuse_if_full(), Ok(()));
        let _running = limit.reserve().unwrap();
        assert_eq!(limit.refuse_if_full(), Ok(()));
        assert_eq!(limit.pending(), 1);
        assert_eq!(limit.refused(), 0);

        let _waiting = limit.reserve().unwrap();
        assert_eq!(limit.refuse_if_full(), Err(PasswordCheckError::Overloaded));
        assert_eq!(limit.pending(), 2);
        assert_eq!(limit.refused(), 1);
    }

    #[test]
    fn places_taken_from_several_threads_never_exceed_the_limit() {
        const THREADS: usize = 8;
        const ATTEMPTS: usize = 200;
        let limit = PasswordCheckLimit::new(3, 4);
        let start = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let limit = limit.clone();
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    (0..ATTEMPTS)
                        .filter_map(|_| limit.reserve().ok())
                        .collect::<Vec<Place>>()
                })
            })
            .collect();
        let places: Vec<Place> = threads
            .into_iter()
            .flat_map(|thread| thread.join().unwrap())
            .collect();

        // Nothing was given back while the threads ran: 7 places, and every
        // other attempt refused.
        assert_eq!(places.len(), 7);
        assert_eq!(limit.pending(), 7);
        assert_eq!(limit.refused(), (THREADS * ATTEMPTS - 7) as u64);
        drop(places);
        assert_eq!(limit.pending(), 0);
    }

    #[test]
    fn limit_keeps_the_unwind_safety_of_what_holds_it() {
        fn unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}
        unwind_safe::<PasswordCheckLimit>();
    }

    #[test]
    #[should_panic(expected = "at least one concurrent check")]
    fn limit_without_a_running_check_is_refused() {
        let _ = PasswordCheckLimit::new(0, 8);
    }

    #[test]
    fn shared_limit_is_one_for_the_process() {
        let limit = PasswordCheckLimit::shared();
        assert!(limit.max_concurrent() >= 1);
        assert_eq!(limit.max_waiting(), shared_waiting(limit.max_concurrent()));
        assert!(limit.same_as(&PasswordCheckLimit::shared()));
        assert!(!limit.same_as(&PasswordCheckLimit::new(
            limit.max_concurrent(),
            limit.max_waiting()
        )));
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
        assert_eq!(limit.max_concurrent(), Semaphore::MAX_PERMITS);
        assert_eq!(limit.max_waiting(), usize::MAX);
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
