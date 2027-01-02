//! The service that issues and consumes one-time tokens.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::{select, Either};
use futures_util::FutureExt;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

use super::clock::Clock;
use super::token::{hash_token_value, is_token_text};
use super::{
    OneTimeToken, OneTimeTokenDelivery, OneTimeTokenEntry, OneTimeTokenError, OneTimeTokenStore,
};
use crate::http::security::constant_time::constant_time_eq_str;
use crate::http::security::login_attempt::{LoginAttempt, LoginAttemptGuard};
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::user_details::{UserDetailsError, UserDetailsService};
use crate::http::security::User;

/// Issues one-time tokens and logs in the users who present them.
///
/// Two handlers of the application call it: one that takes a username and
/// calls [`request`](Self::request), one that takes a token and calls
/// [`consume`](Self::consume). The crate adds no route.
///
/// ```ignore
/// use actix_security::http::security::one_time_token::{
///     InMemoryOneTimeTokenStore, OneTimeTokenService,
/// };
///
/// // Once, before `HttpServer::new`: the workers share one service
/// let service = OneTimeTokenService::new(users, InMemoryOneTimeTokenStore::new(), MailDelivery::new())
///     .lifetime(Duration::from_secs(300))
///     .max_live_per_user(3)
///     .login_attempt_guard(LOCKS.clone());
/// let service = web::Data::new(service);
///
/// HttpServer::new(move || App::new().app_data(service.clone()) /* ... */)
/// ```
///
/// Build it once and share it, through `web::Data` or by cloning it: the
/// clones are one service. One built for each worker would have as many
/// bounds on the requests it runs as there are workers, and with the
/// in-memory store as many stores.
///
/// A `CachingUserDetailsService` in front of the user store is fine. A
/// token is only as good as the account is when it is presented, so
/// [`consume`](Self::consume) asks the store itself, through
/// [`UserDetailsService::load_user_fresh`]. A wrapper of the application's
/// own around the store, cache or not, must forward that method to the
/// service it wraps: without it `consume` can get the account of some
/// minutes ago, and one disabled since would still log in.
///
/// # What it does not do
///
/// - Limit the requests of one client: put a `RateLimiter` by address on
///   both routes. [`max_live_per_user`](Self::max_live_per_user) only bounds
///   what one account is sent.
/// - Bind a token to the browser that asked for it: a link opened on
///   another device logs in there.
///
/// # Spring Security Equivalent
/// `OneTimeTokenService` (`generate`, `consume`) together with the
/// `OneTimeTokenGenerationSuccessHandler` that sends the token.
#[derive(Clone)]
pub struct OneTimeTokenService {
    users: Arc<dyn UserDetailsService>,
    store: Arc<dyn OneTimeTokenStore>,
    delivery: Arc<dyn OneTimeTokenDelivery>,
    guard: Option<Arc<dyn LoginAttemptGuard>>,
    lifetime: Duration,
    max_live_per_user: usize,
    /// One place for each request being handled in the background.
    places: Arc<Semaphore>,
    max_pending_requests: usize,
    request_timeout: Duration,
    clock: Clock,
}

impl OneTimeTokenService {
    /// Default lifetime of a token: 5 minutes.
    pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(300);
    /// Default number of unexpired tokens one user may have.
    pub const DEFAULT_MAX_LIVE_PER_USER: usize = 3;
    /// Default number of requests handled at once in the background.
    pub const DEFAULT_MAX_PENDING_REQUESTS: usize = 64;
    /// Default time the background work of one request may take.
    pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    /// Create a service over a user store, a token store and a delivery.
    pub fn new(
        users: impl UserDetailsService + 'static,
        store: impl OneTimeTokenStore + 'static,
        delivery: impl OneTimeTokenDelivery + 'static,
    ) -> Self {
        Self {
            users: Arc::new(users),
            store: Arc::new(store),
            delivery: Arc::new(delivery),
            guard: None,
            lifetime: Self::DEFAULT_LIFETIME,
            max_live_per_user: Self::DEFAULT_MAX_LIVE_PER_USER,
            places: Arc::new(Semaphore::new(Self::DEFAULT_MAX_PENDING_REQUESTS)),
            max_pending_requests: Self::DEFAULT_MAX_PENDING_REQUESTS,
            request_timeout: Self::DEFAULT_REQUEST_TIMEOUT,
            clock: Clock::default(),
        }
    }

    /// How long a token is accepted after it was issued. Counted in whole
    /// seconds.
    ///
    /// A longer life gives a slow mail more time, and whoever reads the
    /// mailbox or the access log more time too.
    ///
    /// # Panics
    /// If `lifetime` is under one second.
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        assert!(
            lifetime.as_secs() > 0,
            "lifetime must be at least one second"
        );
        self.lifetime = lifetime;
        self
    }

    /// How many unexpired tokens one user may have. A request past that is
    /// dropped and the earlier tokens stay valid: whoever asks for links in
    /// the name of a user can neither flood the mailbox nor cancel the link
    /// the user is about to open.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn max_live_per_user(mut self, max: usize) -> Self {
        assert!(max > 0, "max_live_per_user must be at least 1");
        self.max_live_per_user = max;
        self
    }

    /// How many requests are handled at once in the background: each is a
    /// lookup in the user store, a write in the token store and a send. A
    /// request that finds them all busy is dropped.
    ///
    /// # Panics
    /// If `max` is 0.
    pub fn max_pending_requests(mut self, max: usize) -> Self {
        assert!(max > 0, "max_pending_requests must be at least 1");
        let max = max.min(Semaphore::MAX_PERMITS);
        self.places = Arc::new(Semaphore::new(max));
        self.max_pending_requests = max;
        self
    }

    /// How long the background work of one request may take: the lookup,
    /// the store write and the delivery together. Past it the request is
    /// given up, its token is removed and the failure is reported. A mail
    /// that left all the same carries a link that no longer works.
    ///
    /// Removing the token is one more call to the store, which gets as long
    /// again: a request holds its place for twice `timeout` at most.
    ///
    /// Without it, a user store or a delivery that never answers would keep
    /// its place for ever, and
    /// [`max_pending_requests`](Self::max_pending_requests) of them would
    /// end every request.
    ///
    /// That limit needs a runtime with timers, as Actix's is. On a Tokio
    /// runtime built without `enable_time`, a request is not limited, and
    /// each one runs the panic hook, which ends the process with
    /// `panic = "abort"`.
    ///
    /// # Panics
    /// If `timeout` is zero.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        assert!(!timeout.is_zero(), "request_timeout must not be zero");
        self.request_timeout = timeout;
        self
    }

    /// Refuse the token of an account the guard has locked, an
    /// `AccountLockManager` for instance.
    ///
    /// The guard is only asked whether the account may log in. A refused
    /// token is not reported to it as a failure: it names no account and is
    /// not a password guess. A login is not reported as a success: a link
    /// says nothing about the password, and must neither lift a lock nor
    /// clear the count of wrong passwords. A guard that holds something
    /// for the attempt it permitted, as `AccountLockManager` holds a place,
    /// gets it back through `abandoned`.
    ///
    /// The cost: whoever locks an account with wrong passwords also blocks
    /// its links for the time of the lock. Without a guard, a lock of that
    /// kind does not touch this login.
    ///
    /// The guard is asked once the token is spent, and may take its time.
    /// `AccountLockManager` makes the attempt wait, for a minute at most,
    /// while password checks hold all the attempts the account has left. A
    /// client that gives up during that wait has burnt its link: the call
    /// is reported with the reason `abandoned`, and the place it waited for
    /// is not taken.
    pub fn login_attempt_guard(mut self, guard: impl LoginAttemptGuard + 'static) -> Self {
        self.guard = Some(Arc::new(guard));
        self
    }

    /// Ask for a token to be sent to `username`.
    ///
    /// Returns at once and says nothing, whatever `username` is: the answer
    /// of the handler, and the time it takes, are the same for an account
    /// that exists and for one that does not. Answer with something like
    /// "If the account exists, a link has been sent".
    ///
    /// The lookup, the store write and the delivery run in a background
    /// task of the current Tokio runtime. Nothing is sent when:
    ///
    /// - the user store has no such account, or refuses it (disabled,
    ///   locked);
    /// - the user already has
    ///   [`max_live_per_user`](Self::max_live_per_user) unexpired tokens;
    /// - [`max_pending_requests`](Self::max_pending_requests) requests are
    ///   already being handled;
    /// - the user store, the token store, the clock or the delivery failed,
    ///   or took longer than [`request_timeout`](Self::request_timeout)
    ///   together, or there is no Tokio runtime.
    ///
    /// Every case but the first is reported to the audit log and the
    /// `metrics` counters.
    pub fn request(&self, username: &str) {
        // Judged before the user store is asked, so that a flood of
        // requests does not become a flood of queries and of mails.
        let Ok(place) = Arc::clone(&self.places).try_acquire_owned() else {
            unavailable("overloaded").emit();
            return;
        };
        let Ok(runtime) = Handle::try_current() else {
            backend_error()
                .error(&"no Tokio runtime to issue the token on")
                .emit();
            return;
        };

        let service = self.clone();
        let username = username.to_string();
        // Not in the future of the request. The handler would wait for the
        // store write and the send, which only happen for a name that
        // exists: the time of its answer would tell which names do. And a
        // client that goes away would cancel a send half-way.
        runtime.spawn(async move {
            service.issue_in_time(&username).await;
            drop(place);
        });
    }

    /// [`issue`](Self::issue), given up after the `request_timeout`.
    async fn issue_in_time(&self, username: &str) {
        let mut progress = Progress::default();
        let issue = self.issue(username, &mut progress);
        if in_time(self.request_timeout, issue).await.is_some() {
            return;
        }

        let mut report = backend_error();
        if progress.delivering {
            report = report.reason("delivery_failed");
        }
        if let Some(name) = &progress.user {
            report = report.user(name);
        }
        let mut left = None;
        if let Some(hash) = &progress.hash {
            // The save or the send was cut short: the entry may be there,
            // for a token that may not have left. The store gets as long
            // again to remove it.
            let taking = self.take_back(hash, [hash, hash]);
            left = in_time(self.request_timeout, taking)
                .await
                .unwrap_or_else(|| {
                    Some(format!("{NOT_REMOVED}: the store did not answer in time"))
                });
        }
        let cause = "the request did not end within request_timeout";
        report.error(&failure(cause, left)).emit();
    }

    /// Takes back the entry of a token that nobody received: it would only
    /// take one of the places of the user until it expires. Returns what to
    /// add to the report when the entry was not removed.
    async fn take_back(&self, hash: &str, secrets: [&str; 2]) -> Option<String> {
        let error = self.store.take(hash).await.err()?;
        Some(format!("{NOT_REMOVED}: {}", ErrorText::of(&error, secrets)))
    }

    /// What a request does in the background.
    async fn issue(&self, username: &str, progress: &mut Progress) {
        let user = match self.users.load_user_by_username(username).await {
            Ok(Some(user)) => user,
            Ok(None) => return,
            Err(error) => {
                // An account the store refuses gets no link and no report:
                // nothing was presented yet. Its failure is reported,
                // without the name, which nobody confirmed.
                if !refuses_the_account(&error) {
                    backend_error().error(&error).emit();
                }
                return;
            }
        };
        // The name the store gave, not the one that was typed: two
        // spellings of one account share its `max_live_per_user`.
        let name = user.get_username();
        progress.user = Some(name.to_string());

        let expires_at = match self.clock.now() {
            Ok(now) => now.checked_add(self.lifetime.as_secs()),
            Err(error) => {
                backend_error().user(name).error(&error).emit();
                return;
            }
        };
        let Some(expires_at) = expires_at else {
            backend_error()
                .user(name)
                .error(&"the expiry of the token is out of range")
                .emit();
            return;
        };

        let token = OneTimeToken::generate();
        let entry = OneTimeTokenEntry::for_token(&token, name, expires_at);
        let hash = entry.token_hash().to_string();
        let secrets = [token.value(), hash.as_str()];

        progress.hash = Some(hash.clone());
        match self.store.save(entry, self.max_live_per_user).await {
            Ok(true) => {}
            Ok(false) => {
                unavailable("token_limit").user(name).emit();
                return;
            }
            Err(error) => {
                backend_error()
                    .user(name)
                    .error(&ErrorText::of(&error, secrets))
                    .emit();
                return;
            }
        }

        progress.delivering = true;
        let delivery = AssertUnwindSafe(self.delivery.deliver(&user, &token)).catch_unwind();
        let cause = match delivery.await {
            Ok(Ok(())) => return,
            Ok(Err(error)) => ErrorText::of(&error, secrets).to_string(),
            // Caught, or the entry of a token nobody received would stay.
            // The message of the panic is not written: the delivery had
            // the token.
            Err(_) => "the delivery panicked".to_string(),
        };
        let left = self.take_back(&hash, secrets).await;
        backend_error()
            .reason("delivery_failed")
            .user(name)
            .error(&failure(&cause, left))
            .emit();
    }

    /// Log in the user `token` was sent to.
    ///
    /// `token` is the text the client sent. `client_address` goes to the
    /// [`login_attempt_guard`](Self::login_attempt_guard) and to the audit
    /// log: read it with
    /// [`client_address`](crate::http::security::client_address), not from a
    /// header that the client writes.
    ///
    /// The token is spent by this call, whatever comes of it: it is taken
    /// from the store first, and an expired token, or the token of an
    /// account that is refused, is gone. The user is loaded again, so an
    /// account disabled since the link was sent does not log in. A login
    /// removes the other tokens of the user.
    ///
    /// A call that is dropped once the store was asked, because the client
    /// went away for instance, has spent the token too, or may have when
    /// the store had not answered yet. It is reported with the reason
    /// `abandoned`.
    ///
    /// Call it from a `POST` handler only. A `GET` must show a page with a
    /// button: mail scanners open links, and would spend the token.
    ///
    /// The [`User`] is not in a session yet: give it to
    /// `FormLoginHandler::on_authentication_success`, to
    /// `SessionAuthenticator::login`, or issue a JWT for it.
    ///
    /// # Errors
    /// [`OneTimeTokenError::Refused`], the same for every cause. The cause
    /// is reported to the audit log and the `metrics` counters, with the
    /// credential `one_time_token`.
    pub async fn consume(
        &self,
        token: &str,
        client_address: Option<IpAddr>,
    ) -> Result<User, OneTimeTokenError> {
        // A text that was not generated here has no entry: the store is
        // not asked, and a text of any length is not hashed.
        let outcome = if is_token_text(token) {
            let hash = hash_token_value(token);
            // From before the store is asked: a call that is dropped while
            // a remote store answers may have spent the token.
            let mut unanswered = Unanswered {
                user: None,
                client: client_address,
                answered: false,
            };
            let outcome = self
                .check([token, hash.as_str()], client_address, &mut unanswered.user)
                .await;
            unanswered.answered = true;
            outcome
        } else {
            Err(refused(reason::INVALID_TOKEN))
        };
        match outcome {
            Ok(user) => {
                Report::new(Event::AuthenticationSuccess)
                    .credential(credential::ONE_TIME_TOKEN)
                    .user(user.get_username())
                    .client(client_address)
                    .emit();
                Ok(user)
            }
            Err(report) => {
                report.client(client_address).emit();
                // One answer for every refusal: which check failed is for
                // the audit log, not for the client.
                Err(OneTimeTokenError::Refused)
            }
        }
    }

    /// Spends a token and tells whether it logs its user in, with what to
    /// report when it does not. `secrets` are the token and its hash.
    /// `spent_for` gets the name of the user once the entry is taken.
    async fn check(
        &self,
        secrets: [&str; 2],
        client_address: Option<IpAddr>,
        spent_for: &mut Option<String>,
    ) -> Result<User, Report> {
        let hash = secrets[1];

        // Taken before anything is looked at. Whatever is refused
        // afterwards, the token is spent: a check that fails after a read
        // would leave it to be tried again.
        let entry = match self.store.take(hash).await {
            Ok(Some(entry)) => entry,
            Ok(None) => return Err(refused(reason::INVALID_TOKEN)),
            Err(error) => return Err(backend_error().error(&ErrorText::of(&error, secrets))),
        };
        // A store answers for the hash it was asked. One that gives the
        // entry of another token would log in another user.
        if !constant_time_eq_str(entry.token_hash(), hash) {
            return Err(refused(reason::INVALID_TOKEN));
        }
        let name = entry.username();
        *spent_for = Some(name.to_string());

        // After the take, so that an expired token is spent too. Without
        // the time nothing tells that the token is still good: refused.
        let now = self
            .clock
            .now()
            .map_err(|error| backend_error().user(name).error(&error))?;
        if entry.is_expired_at(now) {
            return Err(refused(reason::EXPIRED_TOKEN).user(name));
        }

        // Loaded again, from the store itself and not from a cache in front
        // of it: the account may have been disabled, locked or removed since
        // the link was sent.
        let user = match self.users.load_user_fresh(name).await {
            Ok(Some(user)) => user,
            Ok(None) => return Err(refused(reason::BAD_CREDENTIALS).account(None)),
            Err(error) => return Err(user_store_report(&error, name)),
        };

        if let Some(guard) = &self.guard {
            let attempt = LoginAttempt::new(user.get_username(), client_address);
            if !guard.permits(&attempt).await {
                return Err(refused(reason::ACCOUNT_LOCKED).user(user.get_username()));
            }
            // A guard may take a place in `permits` and hold it until it is
            // told how the attempt ended. No password was checked, so it
            // ends without an answer. Never `failed`: a token is not a
            // password guess. Never `succeeded`: a link says nothing about
            // the password and must not lift a lock or clear its count.
            guard.abandoned(&attempt);
        }

        // A login ends the other links of the user. If that cannot be
        // done, they would outlive it: refused.
        self.store.remove_user(name).await.map_err(|error| {
            backend_error()
                .user(name)
                .error(&ErrorText::of(&error, secrets))
        })?;

        Ok(user)
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Waits until no request is being handled in the background.
    #[cfg(test)]
    pub(crate) async fn idle(&self) {
        let all = u32::try_from(self.max_pending_requests).unwrap();
        drop(self.places.acquire_many(all).await.unwrap());
    }
}

impl fmt::Debug for OneTimeTokenService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeTokenService")
            .field("lifetime", &self.lifetime)
            .field("max_live_per_user", &self.max_live_per_user)
            .field("max_pending_requests", &self.max_pending_requests)
            .field("request_timeout", &self.request_timeout)
            .field("login_attempt_guard", &self.guard.is_some())
            .finish_non_exhaustive()
    }
}

/// How far a request went, for the report of one that is given up.
#[derive(Default)]
struct Progress {
    /// The name of the user, once the user store gave it.
    user: Option<String>,
    /// The hash of the token, from the moment the store may hold its entry.
    hash: Option<String>,
    delivering: bool,
}

/// `work`, given up after `limit`. On a runtime built without timers it is
/// not limited: Tokio has no way to ask, and panics.
async fn in_time<F: Future>(limit: Duration, work: F) -> Option<F::Output> {
    let Ok(timer) = std::panic::catch_unwind(|| tokio::time::sleep(limit)) else {
        return Some(work.await);
    };
    match select(pin!(work), pin!(timer)).await {
        Either::Left((output, _)) => Some(output),
        Either::Right(_) => None,
    }
}

/// Start of what a report says of an undelivered token whose entry stays.
const NOT_REMOVED: &str =
    "the entry of the token was not removed and counts against the user until it expires";

/// The text of a failure, with what it left behind.
fn failure(cause: &str, left: Option<String>) -> String {
    match left {
        Some(left) => format!("{cause}; {left}"),
        None => cause.to_string(),
    }
}

/// Reports the token of a `consume` that is dropped before its answer: the
/// client went away, or a timeout of the server ended the handler. The token
/// is spent, or may be, and nothing else would say where it went.
struct Unanswered {
    /// The user of the token, once its entry is taken.
    user: Option<String>,
    client: Option<IpAddr>,
    answered: bool,
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        if self.answered {
            return;
        }
        let mut report = refused("abandoned").client(self.client);
        if let Some(user) = &self.user {
            report = report.user(user);
        }
        report.emit();
    }
}

/// A token was presented and refused.
fn refused(reason: &'static str) -> Report {
    Report::failure(credential::ONE_TIME_TOKEN, reason)
}

/// Something the service depends on failed.
fn backend_error() -> Report {
    Report::new(Event::AuthenticationBackendError).credential(credential::ONE_TIME_TOKEN)
}

/// A request for a token was dropped.
fn unavailable(reason: &'static str) -> Report {
    Report::new(Event::AuthenticationUnavailable)
        .credential(credential::ONE_TIME_TOKEN)
        .reason(reason)
}

/// Whether an error of the user store is an answer about the account, and
/// not a failure of the store.
fn refuses_the_account(error: &UserDetailsError) -> bool {
    match error {
        UserDetailsError::NotFound
        | UserDetailsError::InvalidCredentials
        | UserDetailsError::AccountLocked
        | UserDetailsError::AccountDisabled
        | UserDetailsError::AccountExpired
        | UserDetailsError::CredentialsExpired => true,
        UserDetailsError::AlreadyExists
        | UserDetailsError::StorageError(_)
        | UserDetailsError::Overloaded
        | UserDetailsError::Other(_) => false,
    }
}

/// What to report when the user store gave an error for the account of a
/// token: the reasons are the ones a password login gives for the same
/// errors. `name` comes from the entry, so from the user store itself.
fn user_store_report(error: &UserDetailsError, name: &str) -> Report {
    match error {
        UserDetailsError::NotFound => refused(reason::BAD_CREDENTIALS).account(None),
        UserDetailsError::InvalidCredentials => refused(reason::BAD_CREDENTIALS),
        UserDetailsError::AccountLocked => refused(reason::ACCOUNT_LOCKED).user(name),
        UserDetailsError::AccountDisabled => refused(reason::ACCOUNT_DISABLED).user(name),
        UserDetailsError::AccountExpired => refused(reason::ACCOUNT_EXPIRED).user(name),
        UserDetailsError::CredentialsExpired => refused(reason::CREDENTIALS_EXPIRED).user(name),
        UserDetailsError::AlreadyExists
        | UserDetailsError::StorageError(_)
        | UserDetailsError::Overloaded
        | UserDetailsError::Other(_) => backend_error().error(error),
    }
}

/// The text of an error of the token store or of the delivery, for the
/// audit log.
///
/// Both were given the token or its hash, and the text is theirs: one that
/// holds either is not written.
struct ErrorText<'a> {
    error: &'a OneTimeTokenError,
    secrets: [&'a str; 2],
}

impl<'a> ErrorText<'a> {
    fn of(error: &'a OneTimeTokenError, secrets: [&'a str; 2]) -> Self {
        Self { error, secrets }
    }
}

impl fmt::Display for ErrorText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.error.to_string();
        if self.secrets.iter().any(|secret| text.contains(secret)) {
            f.write_str("error text withheld: it held the token or its hash")
        } else {
            f.write_str(&text)
        }
    }
}

#[cfg(test)]
mod tests;
