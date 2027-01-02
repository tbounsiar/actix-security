use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use crate::http::security::login_attempt::testing::Recording;
use crate::http::security::one_time_token::clock::testing::ManualClock;
use crate::http::security::one_time_token::InMemoryOneTimeTokenStore;
use crate::http::security::user_details::CachingUserDetailsService;

const NOW: u64 = 1_800_000_000;
const REFUSED: &str = "one-time token refused";

/// An error of the user store.
type Refusal = fn() -> UserDetailsError;

/// What the user store answers for a name.
#[derive(Clone, Copy)]
enum Account {
    Active,
    Refused(Refusal),
}

/// User store that takes any spelling of a name for one account and returns
/// the name in lower case.
#[derive(Clone, Default)]
struct Users {
    accounts: Arc<Mutex<HashMap<String, Account>>>,
    lookups: Arc<AtomicUsize>,
    /// When set, a lookup waits for a permit.
    gate: Option<Arc<Semaphore>>,
}

impl Users {
    fn set(&self, name: &str, account: Account) {
        self.accounts
            .lock()
            .unwrap()
            .insert(name.to_string(), account);
    }

    fn remove(&self, name: &str) {
        self.accounts.lock().unwrap().remove(name);
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl UserDetailsService for Users {
    async fn load_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, UserDetailsError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.gate {
            gate.acquire().await.unwrap().forget();
        }
        let name = username.to_lowercase();
        let account = self.accounts.lock().unwrap().get(&name).copied();
        match account {
            Some(Account::Active) => Ok(Some(User::new(name, String::new()))),
            Some(Account::Refused(error)) => Err(error()),
            None => Ok(None),
        }
    }
}

/// Delivery that keeps what it was given.
#[derive(Clone, Default)]
struct Outbox {
    given: Arc<Mutex<Vec<(String, String)>>>,
    fails: Arc<AtomicBool>,
    /// Never answers.
    hangs: Arc<AtomicBool>,
    panics: Arc<AtomicBool>,
}

impl Outbox {
    /// The tokens it was given, in order.
    fn tokens(&self) -> Vec<String> {
        let given = self.given.lock().unwrap();
        given.iter().map(|(_, token)| token.clone()).collect()
    }

    /// The names of the users it was given, in order.
    fn names(&self) -> Vec<String> {
        let given = self.given.lock().unwrap();
        given.iter().map(|(name, _)| name.clone()).collect()
    }
}

#[async_trait]
impl OneTimeTokenDelivery for Outbox {
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        self.given
            .lock()
            .unwrap()
            .push((user.get_username().to_string(), token.value().to_string()));
        if self.hangs.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        assert!(!self.panics.load(Ordering::SeqCst), "delivery failure");
        if self.fails.load(Ordering::SeqCst) {
            // The text a careless implementation would give.
            return Err(OneTimeTokenError::Delivery(format!(
                "relay refused https://example.com/login/ott?token={}",
                token.value()
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Operation {
    Save,
    Take,
    RemoveUser,
}

/// The in-memory store, with what a test needs to see and to break.
#[derive(Clone)]
struct Watched {
    inner: Arc<InMemoryOneTimeTokenStore>,
    takes: Arc<AtomicUsize>,
    fails: Arc<Mutex<Option<Operation>>>,
    /// `take` answers with the entry of another token.
    answers_another: Arc<AtomicBool>,
    /// `take` never answers.
    hangs_on_take: Arc<AtomicBool>,
}

impl Watched {
    fn new(clock: &ManualClock) -> Self {
        Self {
            inner: Arc::new(InMemoryOneTimeTokenStore::new().with_clock(clock.clock())),
            takes: Arc::default(),
            fails: Arc::default(),
            answers_another: Arc::default(),
            hangs_on_take: Arc::default(),
        }
    }

    fn fail(&self, operation: Operation) {
        *self.fails.lock().unwrap() = Some(operation);
    }

    fn failure(&self, operation: Operation, hash: &str) -> Result<(), OneTimeTokenError> {
        if *self.fails.lock().unwrap() == Some(operation) {
            // The text a careless implementation would give.
            return Err(OneTimeTokenError::Store(format!("no row for {hash}")));
        }
        Ok(())
    }

    fn takes(&self) -> usize {
        self.takes.load(Ordering::SeqCst)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[async_trait]
impl OneTimeTokenStore for Watched {
    async fn save(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError> {
        self.failure(Operation::Save, entry.token_hash())?;
        self.inner.save(entry, max_live).await
    }

    async fn take(&self, token_hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
        self.takes.fetch_add(1, Ordering::SeqCst);
        self.failure(Operation::Take, token_hash)?;
        if self.hangs_on_take.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.answers_another.load(Ordering::SeqCst) {
            let other = OneTimeToken::generate();
            return Ok(Some(OneTimeTokenEntry::for_token(
                &other,
                "alice",
                u64::MAX,
            )));
        }
        self.inner.take(token_hash).await
    }

    async fn remove_user(&self, username: &str) -> Result<(), OneTimeTokenError> {
        self.failure(Operation::RemoveUser, "")?;
        self.inner.remove_user(username).await
    }
}

/// The audit events of the test, when the `audit` feature is on. Without
/// it, every check passes.
struct Reports {
    #[cfg(feature = "audit")]
    captured: crate::http::security::audit::testing::Captured,
}

impl Reports {
    fn start() -> Self {
        Self {
            #[cfg(feature = "audit")]
            captured: crate::http::security::audit::testing::Captured::start(),
        }
    }

    fn clear(&self) {
        #[cfg(feature = "audit")]
        self.captured.clear();
    }

    /// One event and no other, for the credential `one_time_token`, with
    /// this reason and this user, and none of `secrets`. `user` is empty for
    /// an event that names nobody.
    #[track_caller]
    #[cfg_attr(not(feature = "audit"), allow(unused_variables))]
    fn only(&self, event_type: &str, reason: &str, user: &str, secrets: &[&str]) {
        #[cfg(feature = "audit")]
        {
            let (event, _) = self.captured.only(event_type, reason, secrets);
            assert_eq!(event.field("credential"), "one_time_token");
            let user = if user.is_empty() {
                String::new()
            } else {
                format!("{user:?}")
            };
            assert_eq!(event.field("user"), user);
        }
    }

    /// The `error` of the last event holds `text`.
    #[track_caller]
    #[cfg_attr(not(feature = "audit"), allow(unused_variables))]
    fn error_holds(&self, text: &str) {
        #[cfg(feature = "audit")]
        {
            let event = self.captured.all().pop().expect("an event");
            assert!(event.field("error").contains(text), "{event:?}");
        }
    }

    #[track_caller]
    fn none(&self) {
        #[cfg(feature = "audit")]
        assert_eq!(self.captured.types(), [""; 0]);
    }
}

struct Fixture {
    users: Users,
    store: Watched,
    outbox: Outbox,
    clock: ManualClock,
    service: OneTimeTokenService,
}

impl Fixture {
    /// A service with one account, `alice`.
    fn new() -> Self {
        Self::over(Users::default())
    }

    fn over(users: Users) -> Self {
        Self::behind(users.clone(), users)
    }

    /// With a cache in front of the user store.
    fn cached() -> Self {
        let users = Users::default();
        Self::behind(CachingUserDetailsService::new(users.clone()), users)
    }

    /// `front` is what the service is given: `users`, or a wrapper of it.
    fn behind(front: impl UserDetailsService + 'static, users: Users) -> Self {
        users.set("alice", Account::Active);
        let clock = ManualClock::at(NOW);
        let store = Watched::new(&clock);
        let outbox = Outbox::default();
        let service = OneTimeTokenService::new(front, store.clone(), outbox.clone())
            .with_clock(clock.clock());
        Self {
            users,
            store,
            outbox,
            clock,
            service,
        }
    }

    /// With a user store that answers when `gate` gets permits.
    fn gated() -> (Self, Arc<Semaphore>) {
        let gate = Arc::new(Semaphore::new(0));
        let users = Users {
            gate: Some(gate.clone()),
            ..Users::default()
        };
        (Self::over(users), gate)
    }

    fn configured(
        mut self,
        configure: impl FnOnce(OneTimeTokenService) -> OneTimeTokenService,
    ) -> Self {
        self.service = configure(self.service);
        self
    }

    /// Asks for a token and waits for the background task.
    async fn request(&self, username: &str) {
        self.service.request(username);
        self.service.idle().await;
    }

    /// The token `alice` was sent.
    async fn token(&self) -> String {
        self.request("alice").await;
        self.outbox.tokens().pop().expect("a token was delivered")
    }

    /// Presents `token` and checks that it is refused like any other.
    #[track_caller]
    fn refused(outcome: Result<User, OneTimeTokenError>) {
        let error = outcome.expect_err("the token is refused");
        assert!(matches!(error, OneTimeTokenError::Refused), "{error:?}");
        assert_eq!(error.to_string(), REFUSED);
    }
}

fn address() -> Option<IpAddr> {
    Some("192.0.2.7".parse().unwrap())
}

/// Another token of the right shape.
fn altered(token: &str) -> String {
    let last = if token.ends_with('A') { "B" } else { "A" };
    format!("{}{last}", &token[..token.len() - 1])
}

mod request {
    use super::*;

    #[tokio::test]
    async fn returns_before_the_user_store_is_asked() {
        for name in ["alice", "nobody"] {
            let (fixture, gate) = Fixture::gated();

            fixture.service.request(name);
            assert_eq!(fixture.users.lookups(), 0, "{name}");

            // The lookup runs in the background, and the request did not
            // wait for its answer.
            tokio::task::yield_now().await;
            assert_eq!(fixture.users.lookups(), 1, "{name}");
            assert!(fixture.outbox.tokens().is_empty());

            gate.add_permits(1);
            fixture.service.idle().await;
            assert_eq!(fixture.outbox.names().len(), usize::from(name == "alice"));
        }
    }

    #[tokio::test]
    async fn sends_the_user_a_token_that_logs_in() {
        let fixture = Fixture::new();

        let token = fixture.token().await;

        assert_eq!(fixture.outbox.names(), ["alice"]);
        assert_eq!(token.len(), 43);
        assert_eq!(fixture.store.len(), 1);
        let user = fixture.service.consume(&token, None).await.unwrap();
        assert_eq!(user.get_username(), "alice");
    }

    #[tokio::test]
    async fn unknown_name_gets_nothing_and_is_not_reported() {
        let reports = Reports::start();
        let fixture = Fixture::new();

        fixture.request("nobody").await;

        assert!(fixture.outbox.tokens().is_empty());
        assert_eq!(fixture.store.len(), 0);
        reports.none();
    }

    #[tokio::test]
    async fn account_the_user_store_refuses_gets_nothing() {
        let errors: [Refusal; 6] = [
            || UserDetailsError::NotFound,
            || UserDetailsError::InvalidCredentials,
            || UserDetailsError::AccountLocked,
            || UserDetailsError::AccountDisabled,
            || UserDetailsError::AccountExpired,
            || UserDetailsError::CredentialsExpired,
        ];
        for error in errors {
            let reports = Reports::start();
            let fixture = Fixture::new();
            fixture.users.set("alice", Account::Refused(error));

            fixture.request("alice").await;

            assert!(fixture.outbox.tokens().is_empty(), "{}", error());
            assert_eq!(fixture.store.len(), 0);
            reports.none();
        }
    }

    /// The name that was typed is not written: nobody confirmed it.
    #[tokio::test]
    async fn user_store_failure_is_reported_without_the_name() {
        let errors: [Refusal; 2] = [
            || UserDetailsError::StorageError("connection reset".into()),
            || UserDetailsError::Other("connection reset".into()),
        ];
        for error in errors {
            let reports = Reports::start();
            let fixture = Fixture::new();
            fixture.users.set("alice", Account::Refused(error));

            fixture.request("alice").await;

            assert!(fixture.outbox.tokens().is_empty());
            reports.only("AUTHENTICATION_BACKEND_ERROR", "", "", &["alice"]);
        }
    }

    /// Two spellings of one account count once.
    #[tokio::test]
    async fn token_is_saved_under_the_name_the_user_store_gave() {
        let fixture = Fixture::new();

        for spelling in ["ALICE", "Alice", "aLiCe"] {
            fixture.request(spelling).await;
        }
        assert_eq!(fixture.outbox.names(), ["alice", "alice", "alice"]);

        fixture.request("alice").await;
        assert_eq!(fixture.outbox.names().len(), 3);
    }

    #[tokio::test]
    async fn fourth_live_token_is_not_delivered_and_the_first_three_still_work() {
        // A login removes the other tokens of the user: one service for
        // each of the three.
        for kept in 0..3 {
            let reports = Reports::start();
            let fixture = Fixture::new();
            for _ in 0..3 {
                fixture.request("alice").await;
            }
            reports.none();

            fixture.request("alice").await;

            let tokens = fixture.outbox.tokens();
            assert_eq!(tokens.len(), 3);
            assert_eq!(fixture.store.len(), 3);
            reports.only("AUTHENTICATION_UNAVAILABLE", "token_limit", "alice", &[]);
            let user = fixture.service.consume(&tokens[kept], None).await.unwrap();
            assert_eq!(user.get_username(), "alice");
        }
    }

    #[tokio::test]
    async fn max_live_per_user_sets_how_many_tokens_a_user_has() {
        let fixture = Fixture::new().configured(|service| service.max_live_per_user(1));

        fixture.request("alice").await;
        fixture.request("alice").await;

        assert_eq!(fixture.outbox.tokens().len(), 1);
    }

    #[tokio::test]
    async fn expired_token_leaves_its_place_to_a_new_one() {
        let fixture = Fixture::new();
        for _ in 0..3 {
            fixture.request("alice").await;
        }

        fixture.clock.advance(300);
        fixture.request("alice").await;

        assert_eq!(fixture.outbox.tokens().len(), 4);
    }

    #[tokio::test]
    async fn token_lives_five_minutes_by_default() {
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.clock.advance(299);
        assert!(fixture.service.consume(&token, None).await.is_ok());

        let token = fixture.token().await;
        fixture.clock.advance(300);
        Fixture::refused(fixture.service.consume(&token, None).await);
    }

    #[tokio::test]
    async fn lifetime_sets_how_long_a_token_lives() {
        let fixture =
            Fixture::new().configured(|service| service.lifetime(Duration::from_secs(60)));
        let token = fixture.token().await;
        fixture.clock.advance(59);
        assert!(fixture.service.consume(&token, None).await.is_ok());

        let token = fixture.token().await;
        fixture.clock.advance(60);
        Fixture::refused(fixture.service.consume(&token, None).await);
    }

    #[tokio::test]
    async fn expiry_out_of_range_sends_nothing() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        fixture.clock.advance(u64::MAX - NOW - 10);

        fixture.request("alice").await;

        assert!(fixture.outbox.tokens().is_empty());
        assert_eq!(fixture.store.len(), 0);
        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "alice", &[]);
    }

    #[tokio::test]
    async fn unreadable_clock_sends_nothing() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        fixture.clock.fail();

        fixture.request("alice").await;

        assert!(fixture.outbox.tokens().is_empty());
        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "alice", &[]);
    }

    #[tokio::test]
    async fn refused_save_sends_nothing_and_is_reported() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        fixture.store.fail(Operation::Save);

        fixture.request("alice").await;

        assert!(fixture.outbox.tokens().is_empty());
        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "alice", &[]);
    }

    /// A token nobody received must not take one of the places of the user.
    #[tokio::test]
    async fn failed_delivery_is_reported_and_its_token_is_removed() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        fixture.outbox.fails.store(true, Ordering::SeqCst);

        fixture.request("alice").await;

        let token = fixture.outbox.tokens().pop().unwrap();
        assert_eq!(fixture.store.len(), 0);
        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "delivery_failed",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
        Fixture::refused(fixture.service.consume(&token, None).await);
    }

    /// It would keep its place for ever.
    #[tokio::test]
    async fn user_store_that_does_not_answer_is_given_up_and_reported() {
        let reports = Reports::start();
        let (fixture, _gate) = Fixture::gated();
        let fixture = fixture.configured(|service| {
            service
                .max_pending_requests(1)
                .request_timeout(Duration::from_millis(50))
        });

        fixture.request("alice").await;

        assert_eq!(fixture.users.lookups(), 1);
        assert!(fixture.outbox.tokens().is_empty());
        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "", &["alice"]);
    }

    #[tokio::test]
    async fn delivery_that_does_not_answer_is_given_up_and_its_token_is_removed() {
        let reports = Reports::start();
        let fixture = Fixture::new().configured(|service| {
            service
                .max_pending_requests(1)
                .request_timeout(Duration::from_millis(50))
        });
        fixture.outbox.hangs.store(true, Ordering::SeqCst);

        fixture.request("alice").await;

        let token = fixture.outbox.tokens().pop().unwrap();
        assert_eq!(fixture.store.len(), 0);
        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "delivery_failed",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
        Fixture::refused(fixture.service.consume(&token, None).await);
    }

    #[tokio::test]
    async fn request_that_ends_in_time_is_not_given_up() {
        let fixture =
            Fixture::new().configured(|service| service.request_timeout(Duration::from_millis(50)));

        let token = fixture.token().await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(fixture.service.consume(&token, None).await.is_ok());
    }

    /// Three entries left behind would block the links of the user for
    /// their lifetime.
    #[tokio::test]
    async fn delivery_that_panics_is_reported_and_its_token_is_removed() {
        let reports = Reports::start();
        let fixture = Fixture::new().configured(|service| service.max_pending_requests(1));
        fixture.outbox.panics.store(true, Ordering::SeqCst);

        fixture.request("alice").await;

        let token = fixture.outbox.tokens().pop().unwrap();
        assert_eq!(fixture.store.len(), 0);
        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "delivery_failed",
            "alice",
            &[&token, &hash_token_value(&token), "delivery failure"],
        );

        // Neither a place of the service nor one of the user is kept.
        fixture.request("alice").await;
        fixture.request("alice").await;
        fixture.outbox.panics.store(false, Ordering::SeqCst);
        fixture.request("alice").await;
        assert_eq!(fixture.outbox.tokens().len(), 4);
        assert_eq!(fixture.store.len(), 1);
    }

    /// The entry counts against the user until it expires: the report
    /// says so.
    #[tokio::test]
    async fn entry_that_cannot_be_taken_back_is_reported() {
        let failures: [fn(&Fixture); 3] = [
            |fixture| fixture.outbox.fails.store(true, Ordering::SeqCst),
            |fixture| fixture.outbox.panics.store(true, Ordering::SeqCst),
            |fixture| fixture.outbox.hangs.store(true, Ordering::SeqCst),
        ];
        for fail in failures {
            let reports = Reports::start();
            let fixture = Fixture::new()
                .configured(|service| service.request_timeout(Duration::from_millis(50)));
            fail(&fixture);
            fixture.store.fail(Operation::Take);

            fixture.request("alice").await;

            let token = fixture.outbox.tokens().pop().unwrap();
            assert_eq!(fixture.store.len(), 1);
            reports.only(
                "AUTHENTICATION_BACKEND_ERROR",
                "delivery_failed",
                "alice",
                &[&token, &hash_token_value(&token)],
            );
            reports.error_holds("was not removed and counts against the user");
        }
    }

    #[tokio::test]
    async fn store_that_does_not_take_the_entry_back_in_time_is_reported() {
        let reports = Reports::start();
        let fixture =
            Fixture::new().configured(|service| service.request_timeout(Duration::from_millis(50)));
        fixture.outbox.hangs.store(true, Ordering::SeqCst);
        fixture.store.hangs_on_take.store(true, Ordering::SeqCst);

        fixture.request("alice").await;

        assert_eq!(fixture.store.len(), 1);
        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "delivery_failed",
            "alice",
            &[],
        );
        reports.error_holds("the store did not answer in time");
    }

    #[tokio::test]
    async fn request_past_the_bound_is_dropped_and_reported() {
        let reports = Reports::start();
        let (fixture, gate) = Fixture::gated();
        let fixture = fixture.configured(|service| service.max_pending_requests(2));

        for _ in 0..3 {
            fixture.service.request("alice");
        }

        // Judged before the user store is asked.
        assert_eq!(fixture.users.lookups(), 0);
        reports.only("AUTHENTICATION_UNAVAILABLE", "overloaded", "", &["alice"]);

        gate.add_permits(2);
        fixture.service.idle().await;
        assert_eq!(fixture.users.lookups(), 2);
        assert_eq!(fixture.outbox.tokens().len(), 2);
    }

    #[tokio::test]
    async fn finished_request_gives_its_place_back() {
        let fixture = Fixture::new().configured(|service| service.max_pending_requests(1));

        fixture.request("alice").await;
        fixture.request("nobody").await;
        fixture.request("alice").await;

        assert_eq!(fixture.outbox.tokens().len(), 2);
    }

    /// The clones are one service: one bound, one store.
    #[tokio::test]
    async fn clones_share_the_bound() {
        let (fixture, gate) = Fixture::gated();
        let fixture = fixture.configured(|service| service.max_pending_requests(1));
        let clone = fixture.service.clone();

        fixture.service.request("alice");
        clone.request("alice");

        gate.add_permits(2);
        fixture.service.idle().await;
        assert_eq!(fixture.users.lookups(), 1);
    }

    #[test]
    fn outside_a_runtime_sends_nothing_and_does_not_panic() {
        let reports = Reports::start();
        let fixture = Fixture::new();

        fixture.service.request("alice");

        assert_eq!(fixture.users.lookups(), 0);
        assert_eq!(
            fixture.service.places.available_permits(),
            OneTimeTokenService::DEFAULT_MAX_PENDING_REQUESTS
        );
        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "", &["alice"]);
    }
}

mod consume {
    use super::*;

    #[tokio::test]
    async fn token_logs_in_once() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;

        let user = fixture.service.consume(&token, address()).await.unwrap();

        assert_eq!(user.get_username(), "alice");
        assert_eq!(fixture.store.len(), 0);
        reports.only(
            "AUTHENTICATION_SUCCESS",
            "",
            "alice",
            &[&token, &hash_token_value(&token)],
        );

        reports.clear();
        Fixture::refused(fixture.service.consume(&token, address()).await);
        reports.only(
            "AUTHENTICATION_FAILURE",
            "invalid_token",
            "",
            &[&token, &hash_token_value(&token)],
        );
    }

    #[tokio::test]
    async fn token_that_was_never_issued_is_refused() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;

        let unknown = OneTimeToken::generate();
        Fixture::refused(fixture.service.consume(unknown.value(), None).await);
        reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);

        reports.clear();
        Fixture::refused(fixture.service.consume(&altered(&token), None).await);
        reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);

        // Neither cost alice her token.
        assert!(fixture.service.consume(&token, None).await.is_ok());
    }

    #[tokio::test]
    async fn text_that_cannot_be_a_token_does_not_reach_the_store() {
        let fixture = Fixture::new();
        let token = fixture.token().await;
        let texts = [
            String::new(),
            "token".to_string(),
            token[..42].to_string(),
            format!("{token}A"),
            format!("{}+", &token[..42]),
            format!("{} ", &token[..42]),
            format!("{}é", &token[..41]),
            "a".repeat(1 << 20),
        ];

        for text in &texts {
            let reports = Reports::start();
            Fixture::refused(fixture.service.consume(text, None).await);
            reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);
        }

        assert_eq!(fixture.store.takes(), 0);
        assert_eq!(fixture.store.len(), 1);
    }

    #[tokio::test]
    async fn expired_token_is_refused_and_spent() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.clock.advance(300);

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only(
            "AUTHENTICATION_FAILURE",
            "expired_token",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
        assert_eq!(fixture.store.len(), 0);
        assert_eq!(fixture.users.lookups(), 1);

        reports.clear();
        Fixture::refused(fixture.service.consume(&token, None).await);
        reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);
    }

    #[tokio::test]
    async fn login_removes_the_other_tokens_of_the_user() {
        let fixture = Fixture::new();
        for _ in 0..3 {
            fixture.request("alice").await;
        }
        let tokens = fixture.outbox.tokens();

        assert!(fixture.service.consume(&tokens[1], None).await.is_ok());

        assert_eq!(fixture.store.len(), 0);
        Fixture::refused(fixture.service.consume(&tokens[0], None).await);
        Fixture::refused(fixture.service.consume(&tokens[2], None).await);
    }

    #[tokio::test]
    async fn refused_token_leaves_the_other_tokens_of_the_user() {
        let fixture = Fixture::new();
        fixture.request("alice").await;
        fixture.request("alice").await;
        let tokens = fixture.outbox.tokens();
        fixture.users.set(
            "alice",
            Account::Refused(|| UserDetailsError::StorageError("down".into())),
        );

        Fixture::refused(fixture.service.consume(&tokens[0], None).await);

        fixture.users.set("alice", Account::Active);
        assert!(fixture.service.consume(&tokens[1], None).await.is_ok());
    }

    /// The account is looked at when the token is presented, not when it
    /// was sent.
    #[tokio::test]
    async fn account_refused_since_the_link_was_sent_does_not_log_in() {
        let cases: [(Refusal, &str); 4] = [
            (|| UserDetailsError::AccountDisabled, "account_disabled"),
            (|| UserDetailsError::AccountLocked, "account_locked"),
            (|| UserDetailsError::AccountExpired, "account_expired"),
            (
                || UserDetailsError::CredentialsExpired,
                "credentials_expired",
            ),
        ];
        for (error, reason) in cases {
            let reports = Reports::start();
            let fixture = Fixture::new();
            let token = fixture.token().await;
            fixture.users.set("alice", Account::Refused(error));

            Fixture::refused(fixture.service.consume(&token, None).await);

            reports.only(
                "AUTHENTICATION_FAILURE",
                reason,
                "alice",
                &[&token, &hash_token_value(&token)],
            );
            // Spent: it does not log in once the account is back.
            fixture.users.set("alice", Account::Active);
            Fixture::refused(fixture.service.consume(&token, None).await);
        }
    }

    /// The request of the link left the account in the cache, as it was
    /// then.
    #[tokio::test]
    async fn account_disabled_since_the_link_was_sent_does_not_log_in_behind_a_cache() {
        let reports = Reports::start();
        let fixture = Fixture::cached();
        let token = fixture.token().await;
        fixture.users.set(
            "alice",
            Account::Refused(|| UserDetailsError::AccountDisabled),
        );

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only(
            "AUTHENTICATION_FAILURE",
            "account_disabled",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
    }

    #[tokio::test]
    async fn user_store_is_asked_at_consume_behind_a_cache() {
        let fixture = Fixture::cached();
        let token = fixture.token().await;
        fixture.request("alice").await;
        assert_eq!(fixture.users.lookups(), 1, "requests read the cache");

        fixture.service.consume(&token, None).await.unwrap();

        assert_eq!(fixture.users.lookups(), 2);
    }

    #[tokio::test]
    async fn account_removed_since_the_link_was_sent_does_not_log_in() {
        let gone: [fn(&Users); 3] = [
            |users| users.remove("alice"),
            |users| users.set("alice", Account::Refused(|| UserDetailsError::NotFound)),
            |users| {
                users.set(
                    "alice",
                    Account::Refused(|| UserDetailsError::InvalidCredentials),
                )
            },
        ];
        for remove in gone {
            let reports = Reports::start();
            let fixture = Fixture::new();
            let token = fixture.token().await;
            remove(&fixture.users);

            Fixture::refused(fixture.service.consume(&token, None).await);

            reports.only("AUTHENTICATION_FAILURE", "bad_credentials", "", &["alice"]);
        }
    }

    #[tokio::test]
    async fn user_store_failure_refuses_like_a_wrong_token() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.users.set(
            "alice",
            Account::Refused(|| UserDetailsError::StorageError("connection reset".into())),
        );

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "",
            "",
            &[&token, &hash_token_value(&token)],
        );
    }

    #[tokio::test]
    async fn token_store_failure_refuses_like_a_wrong_token() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.store.fail(Operation::Take);

        Fixture::refused(fixture.service.consume(&token, None).await);

        // The text of the store held the hash.
        reports.only(
            "AUTHENTICATION_BACKEND_ERROR",
            "",
            "",
            &[&token, &hash_token_value(&token)],
        );
        assert_eq!(fixture.users.lookups(), 1);
    }

    /// The other links would outlive the login.
    #[tokio::test]
    async fn login_is_refused_when_the_other_tokens_cannot_be_removed() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.store.fail(Operation::RemoveUser);

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "alice", &[]);
    }

    /// Without the time, nothing tells that the token is still good.
    #[tokio::test]
    async fn unreadable_clock_refuses_and_spends_the_token() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.clock.fail();

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only("AUTHENTICATION_BACKEND_ERROR", "", "alice", &[]);
        assert_eq!(fixture.store.len(), 0);
        assert_eq!(fixture.users.lookups(), 1);
    }

    /// Actix drops the handler of a client that went away.
    #[tokio::test]
    async fn call_dropped_before_its_answer_is_reported_and_its_token_is_spent() {
        use futures_util::FutureExt;

        let reports = Reports::start();
        let (fixture, gate) = Fixture::gated();
        gate.add_permits(1);
        let token = fixture.token().await;

        // The user store does not answer, and the call is dropped.
        let outcome = fixture.service.consume(&token, address()).now_or_never();

        assert!(outcome.is_none());
        reports.only(
            "AUTHENTICATION_FAILURE",
            "abandoned",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
        assert_eq!(fixture.store.len(), 0);
    }

    /// A remote store may have removed the entry by then.
    #[tokio::test]
    async fn call_dropped_while_the_store_answers_is_reported() {
        use futures_util::FutureExt;

        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.store.hangs_on_take.store(true, Ordering::SeqCst);

        let outcome = fixture.service.consume(&token, address()).now_or_never();

        assert!(outcome.is_none());
        assert_eq!(fixture.store.takes(), 1);
        reports.only(
            "AUTHENTICATION_FAILURE",
            "abandoned",
            "",
            &[&token, &hash_token_value(&token), "alice"],
        );
    }

    /// Nothing was asked of the store: nothing can be spent.
    #[tokio::test]
    async fn text_that_cannot_be_a_token_is_never_reported_as_abandoned() {
        use futures_util::FutureExt;

        let reports = Reports::start();
        let fixture = Fixture::new();
        fixture.store.hangs_on_take.store(true, Ordering::SeqCst);

        let outcome = fixture.service.consume("nothing", None).now_or_never();

        Fixture::refused(outcome.expect("answered at once"));
        reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);
    }

    #[tokio::test]
    async fn entry_of_another_token_logs_nobody_in() {
        let reports = Reports::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;
        fixture.store.answers_another.store(true, Ordering::SeqCst);

        Fixture::refused(fixture.service.consume(&token, None).await);

        reports.only("AUTHENTICATION_FAILURE", "invalid_token", "", &[]);
        assert_eq!(fixture.users.lookups(), 1);
    }

    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn reports_carry_the_address_of_the_client() {
        let captured = crate::http::security::audit::testing::Captured::start();
        let fixture = Fixture::new();
        let token = fixture.token().await;

        Fixture::refused(fixture.service.consume("nothing", address()).await);
        fixture.service.consume(&token, address()).await.unwrap();

        let events = captured.all();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].field("client_ip"), "192.0.2.7");
        assert_eq!(events[1].field("client_ip"), "192.0.2.7");
    }

    /// The token, its hash and the link, through a whole life: sent,
    /// refused, failed and accepted.
    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn nothing_reported_holds_a_token_or_a_hash() {
        let captured = crate::http::security::audit::testing::Captured::start();
        let fixture = Fixture::new();

        fixture.outbox.fails.store(true, Ordering::SeqCst);
        fixture.request("alice").await;
        fixture.outbox.fails.store(false, Ordering::SeqCst);
        for _ in 0..4 {
            fixture.request("alice").await;
        }
        let tokens = fixture.outbox.tokens();
        assert_eq!(tokens.len(), 4);

        Fixture::refused(fixture.service.consume(&tokens[0], address()).await);
        Fixture::refused(
            fixture
                .service
                .consume(&altered(&tokens[1]), address())
                .await,
        );
        fixture.store.fail(Operation::Take);
        Fixture::refused(fixture.service.consume(&tokens[1], address()).await);
        fixture.store.fail(Operation::RemoveUser);
        Fixture::refused(fixture.service.consume(&tokens[1], address()).await);
        *fixture.store.fails.lock().unwrap() = None;
        fixture.clock.advance(1);
        fixture
            .service
            .consume(&tokens[2], address())
            .await
            .unwrap();
        fixture.request("alice").await;
        fixture.clock.advance(300);
        let expired = fixture.outbox.tokens().pop().unwrap();
        Fixture::refused(fixture.service.consume(&expired, address()).await);

        assert_eq!(
            captured.types(),
            [
                "AUTHENTICATION_BACKEND_ERROR",
                "AUTHENTICATION_UNAVAILABLE",
                "AUTHENTICATION_FAILURE",
                "AUTHENTICATION_FAILURE",
                "AUTHENTICATION_BACKEND_ERROR",
                "AUTHENTICATION_BACKEND_ERROR",
                "AUTHENTICATION_SUCCESS",
                "AUTHENTICATION_FAILURE",
            ]
        );
        let mut secrets = fixture.outbox.tokens();
        secrets.push(altered(&tokens[1]));
        let hashes: Vec<String> = secrets
            .iter()
            .map(|token| hash_token_value(token))
            .collect();
        secrets.extend(hashes);
        secrets.push("login/ott".to_string());
        let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
        captured.assert_without(&secrets);
    }

    /// The store and the delivery write their own error texts.
    #[cfg(feature = "audit")]
    #[tokio::test]
    async fn error_text_that_holds_the_token_or_its_hash_is_withheld() {
        let captured = crate::http::security::audit::testing::Captured::start();
        let fixture = Fixture::new();

        fixture.outbox.fails.store(true, Ordering::SeqCst);
        fixture.request("alice").await;
        let delivery = captured.all().pop().unwrap();
        assert!(delivery.field("error").contains("error text withheld"));

        fixture.outbox.fails.store(false, Ordering::SeqCst);
        let token = fixture.token().await;
        captured.clear();
        fixture.store.fail(Operation::Take);
        Fixture::refused(fixture.service.consume(&token, None).await);
        let store = captured.all().pop().unwrap();
        assert!(store.field("error").contains("error text withheld"));

        // A text without them is written as it is.
        captured.clear();
        fixture.store.fail(Operation::RemoveUser);
        Fixture::refused(fixture.service.consume(&token, None).await);
        let store = captured.all().pop().unwrap();
        assert!(store.field("error").contains("no row for"));
    }
}

mod guard {
    use super::*;

    fn guarded(guard: &Arc<Recording>) -> Fixture {
        let guard = Arc::clone(guard);
        Fixture::new().configured(|service| service.login_attempt_guard(guard))
    }

    /// `abandoned` gives back what `permits` may have reserved. `failed`
    /// would count a wrong password, `succeeded` would lift a lock.
    #[tokio::test]
    async fn is_asked_and_never_told_of_a_failure_or_a_success() {
        let guard = Arc::new(Recording::default());
        let fixture = guarded(&guard);
        let token = fixture.token().await;

        fixture.service.consume(&token, address()).await.unwrap();

        assert_eq!(guard.names(), ["permits", "abandoned"]);
        let attempt = LoginAttempt::new("alice", address());
        for (_, asked) in guard.calls() {
            assert_eq!(asked, attempt);
        }
    }

    #[tokio::test]
    async fn locked_account_is_refused_like_a_wrong_token() {
        let reports = Reports::start();
        let guard = Arc::new(Recording::refusing());
        let fixture = guarded(&guard);
        let token = fixture.token().await;

        Fixture::refused(fixture.service.consume(&token, address()).await);

        assert_eq!(guard.names(), ["permits"]);
        reports.only(
            "AUTHENTICATION_FAILURE",
            "account_locked",
            "alice",
            &[&token, &hash_token_value(&token)],
        );
        // Spent, like any refused token.
        assert_eq!(fixture.store.len(), 0);
    }

    /// The guard is not asked in the name of a token that names no account.
    #[tokio::test]
    async fn is_not_asked_for_a_token_that_is_refused_before() {
        let guard = Arc::new(Recording::default());
        let fixture = guarded(&guard);
        let token = fixture.token().await;
        let expiring = fixture.token().await;

        Fixture::refused(fixture.service.consume("nothing", None).await);
        Fixture::refused(fixture.service.consume(&altered(&token), None).await);
        fixture.users.set(
            "alice",
            Account::Refused(|| UserDetailsError::AccountDisabled),
        );
        Fixture::refused(fixture.service.consume(&token, None).await);
        fixture.users.set("alice", Account::Active);
        fixture.clock.advance(300);
        Fixture::refused(fixture.service.consume(&expiring, None).await);

        assert_eq!(guard.names(), [""; 0]);
    }

    #[tokio::test]
    async fn is_asked_under_the_name_of_the_user_store() {
        let guard = Arc::new(Recording::default());
        let fixture = guarded(&guard);
        fixture.request("ALICE").await;
        let token = fixture.outbox.tokens().pop().unwrap();

        fixture.service.consume(&token, None).await.unwrap();

        assert_eq!(guard.calls()[0].1.username(), "alice");
        assert!(!guard.calls()[0].1.is_unknown_user());
    }

    #[cfg(feature = "account-lock")]
    mod account_lock {
        use std::time::Duration;

        use super::*;
        use crate::http::security::account::{AccountLockManager, LockConfig};

        fn locks(max_attempts: u32) -> Arc<AccountLockManager> {
            Arc::new(AccountLockManager::new(
                LockConfig::new().max_attempts(max_attempts),
            ))
        }

        fn locked_by(locks: &Arc<AccountLockManager>) -> Fixture {
            let locks = Arc::clone(locks);
            Fixture::new().configured(|service| service.login_attempt_guard(locks))
        }

        #[tokio::test]
        async fn link_of_a_locked_account_is_refused_and_does_not_unlock_it() {
            let locks = locks(2);
            let fixture = locked_by(&locks);
            let token = fixture.token().await;
            locks.record_failure("alice").await;
            locks.record_failure("alice").await;
            assert!(locks.is_locked("alice").await);

            Fixture::refused(fixture.service.consume(&token, None).await);

            assert!(locks.is_locked("alice").await);
        }

        #[tokio::test]
        async fn login_with_a_link_keeps_the_count_of_wrong_passwords() {
            let locks = locks(3);
            let fixture = locked_by(&locks);
            locks.record_failure("alice").await;
            locks.record_failure("alice").await;
            let token = fixture.token().await;

            fixture.service.consume(&token, None).await.unwrap();

            assert_eq!(locks.get_failed_attempts("alice").await, 2);
            assert!(!locks.is_locked("alice").await);
        }

        /// A password check in progress on the account: it holds a place.
        async fn password_check(locks: &AccountLockManager) -> LoginAttempt {
            let attempt = LoginAttempt::new("alice", None);
            assert!(locks.permits(&attempt).await);
            attempt
        }

        /// The token is spent by then: the login is late, not lost.
        #[tokio::test]
        async fn link_waits_while_password_checks_hold_the_places_of_the_account() {
            let locks = locks(1);
            let fixture = locked_by(&locks);
            let token = fixture.token().await;
            let checking = password_check(&locks).await;

            let mut login = std::pin::pin!(fixture.service.consume(&token, None));
            assert!(futures_util::poll!(&mut login).is_pending());
            assert_eq!(fixture.store.len(), 0);

            locks.abandoned(&checking);
            let login = tokio::time::timeout(Duration::from_secs(5), login).await;
            assert!(login.expect("the place was given back").is_ok());
        }

        /// The link is burnt, and the wait leaves nothing behind.
        #[tokio::test]
        async fn link_dropped_during_the_wait_is_reported_and_takes_no_place() {
            let reports = Reports::start();
            let locks = locks(1);
            let fixture = locked_by(&locks);
            let token = fixture.token().await;
            let checking = password_check(&locks).await;

            {
                let mut login = std::pin::pin!(fixture.service.consume(&token, address()));
                assert!(futures_util::poll!(&mut login).is_pending());
            }

            reports.only(
                "AUTHENTICATION_FAILURE",
                "abandoned",
                "alice",
                &[&token, &hash_token_value(&token)],
            );
            Fixture::refused(fixture.service.consume(&altered(&token), None).await);

            // The one place of the account is free again once the password
            // check ends: the dropped login holds none.
            locks.abandoned(&checking);
            let next = LoginAttempt::new("alice", None);
            let permitted = tokio::time::timeout(Duration::from_secs(5), locks.permits(&next));
            assert!(permitted.await.expect("the guard answers"));
            locks.abandoned(&next);
            assert_eq!(locks.get_failed_attempts("alice").await, 0);
        }

        /// A place kept by each login would leave none to the passwords.
        #[tokio::test]
        async fn logins_with_a_link_hold_no_place_of_the_account() {
            let locks = locks(2);
            let fixture = locked_by(&locks);

            for _ in 0..5 {
                let token = fixture.token().await;
                let login = fixture.service.consume(&token, None);
                let login = tokio::time::timeout(Duration::from_secs(5), login).await;
                assert!(login.expect("the guard answers").is_ok());
            }

            assert_eq!(locks.get_failed_attempts("alice").await, 0);
            assert!(!locks.is_locked("alice").await);
        }
    }
}

mod configuration {
    use super::*;

    #[test]
    #[should_panic(expected = "lifetime must be at least one second")]
    fn lifetime_under_a_second_is_refused() {
        let _ = Fixture::new().service.lifetime(Duration::from_millis(999));
    }

    #[test]
    #[should_panic(expected = "max_live_per_user must be at least 1")]
    fn no_live_token_is_refused() {
        let _ = Fixture::new().service.max_live_per_user(0);
    }

    #[test]
    #[should_panic(expected = "max_pending_requests must be at least 1")]
    fn no_pending_request_is_refused() {
        let _ = Fixture::new().service.max_pending_requests(0);
    }

    #[test]
    #[should_panic(expected = "request_timeout must not be zero")]
    fn no_time_for_a_request_is_refused() {
        let _ = Fixture::new().service.request_timeout(Duration::ZERO);
    }

    #[test]
    fn service_is_shared_between_threads() {
        fn shared<T: Clone + Send + Sync + 'static>() {}
        shared::<OneTimeTokenService>();
    }

    #[test]
    fn debug_output_shows_the_settings_only() {
        let service = Fixture::new().service;

        assert_eq!(
            format!("{service:?}"),
            "OneTimeTokenService { lifetime: 300s, max_live_per_user: 3, \
             max_pending_requests: 64, request_timeout: 30s, login_attempt_guard: false, .. }"
        );
    }
}
