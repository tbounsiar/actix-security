//! In-Memory User Details Manager.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.provisioning.InMemoryUserDetailsManager`

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};

use crate::http::security::config::{AsyncAuthenticator, AuthenticationUnavailable};
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
use crate::http::security::crypto::DelegatingPasswordEncoder;
use crate::http::security::crypto::PasswordEncoder;
use crate::http::security::ip_address::client_address;
use crate::http::security::login_attempt::{AttemptGuard, LoginAttempt, LoginAttemptGuard};
use crate::http::security::password_check::{PasswordCheckError, PasswordCheckLimit};
use crate::http::security::report::{credential, Event, Refusals, Report};
use crate::http::security::user::User;

#[cfg(feature = "http-basic")]
use crate::http::security::http_basic::basic_credentials;

/// In-memory user store for authentication.
///
/// Given to `SecurityTransform`, it authenticates `Authorization: Basic`
/// credentials. [`authenticate`](Self::authenticate) checks a username and a
/// password for a login handler.
///
/// Passwords are checked on the blocking thread pool, through a
/// [`PasswordCheckLimit`]: a few at a time, a bounded number waiting, the
/// rest refused. A request whose check is refused is answered `503` by
/// `SecurityTransform` (see [`AuthenticationUnavailable`]): its credentials
/// were not looked at and may be right.
///
/// Nothing limits the attempts on an account unless a
/// [`login_attempt_guard`](Self::login_attempt_guard) is set.
///
/// # Spring Security Equivalent
/// `InMemoryUserDetailsManager`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::{AuthenticationManager, User};
/// use actix_security_core::http::security::crypto::Argon2PasswordEncoder;
///
/// let encoder = Argon2PasswordEncoder::new();
/// let authenticator = AuthenticationManager::in_memory_authentication()
///     .password_encoder(encoder.clone())
///     .with_user(
///         User::with_encoded_password("admin", encoder.encode("secret"))
///             .roles(&["ADMIN".into()])
///     );
/// ```
#[derive(Clone)]
pub struct MemoryAuthenticator {
    users: Arc<HashMap<String, User>>,
    logged_users: HashMap<String, String>,
    password_encoder: Arc<dyn PasswordEncoder>,
    /// Hash verified when the username is unknown, so that a failed login
    /// takes the same time whether or not the user exists.
    dummy_hash: Arc<str>,
    allow_header_credentials: bool,
    password_checks: PasswordCheckLimit,
    login_attempts: AttemptGuard,
}

impl MemoryAuthenticator {
    /// Creates a new in-memory authenticator with no users.
    ///
    /// The default password encoder is [`DelegatingPasswordEncoder`], so
    /// stored passwords must carry an `{id}` prefix such as `{argon2}`; a
    /// bare value never matches, and neither does a `{noop}` one.
    ///
    /// Exists with one of the `argon2`, `bcrypt`, `scrypt` and `pbkdf2`
    /// features. Without a password hash there is no safe default: use
    /// [`with_encoder`](Self::with_encoder).
    #[cfg(any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    ))]
    pub fn new() -> Self {
        Self::with_encoder(DelegatingPasswordEncoder::new())
    }

    /// Creates a new in-memory authenticator with no users, that verifies
    /// passwords with `encoder`.
    pub fn with_encoder<E: PasswordEncoder + 'static>(encoder: E) -> Self {
        let dummy_hash = encoder.encode("dummy-password-for-timing-mitigation");
        MemoryAuthenticator {
            users: Arc::new(HashMap::new()),
            logged_users: HashMap::new(),
            password_encoder: Arc::new(encoder),
            dummy_hash: dummy_hash.into(),
            allow_header_credentials: false,
            password_checks: PasswordCheckLimit::shared(),
            login_attempts: AttemptGuard::default(),
        }
    }

    /// Sets the password encoder for verifying passwords.
    ///
    /// # Spring Security Equivalent
    /// `AuthenticationManagerBuilder.passwordEncoder(PasswordEncoder)`
    ///
    /// # Example
    /// ```ignore
    /// let encoder = Argon2PasswordEncoder::new();
    /// let authenticator = MemoryAuthenticator::new()
    ///     .password_encoder(encoder);
    /// ```
    pub fn password_encoder<E: PasswordEncoder + 'static>(mut self, encoder: E) -> Self {
        self.dummy_hash = encoder
            .encode("dummy-password-for-timing-mitigation")
            .into();
        self.password_encoder = Arc::new(encoder);
        self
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
    /// `SecurityTransform` builds one authenticator per worker thread: keep
    /// the guard in a `static` and give each a clone, or every worker
    /// counts on its own (see
    /// [`login_attempt`](crate::http::security::login_attempt)).
    ///
    /// The deprecated `login` does not ask the guard.
    ///
    /// # Spring Security Equivalent
    /// `DaoAuthenticationProvider.setPreAuthenticationChecks(UserDetailsChecker)`
    pub fn login_attempt_guard(mut self, guard: impl LoginAttemptGuard + 'static) -> Self {
        self.login_attempts = AttemptGuard::new(guard);
        self
    }

    /// Accepts credentials sent in the plain `user_name` and `password`
    /// request headers, in addition to HTTP Basic.
    ///
    /// # Security
    /// Custom headers are not treated as credentials by proxies and log
    /// pipelines, so the password is more likely to be recorded in clear
    /// text. Prefer HTTP Basic or a session; this is off by default.
    pub fn allow_header_credentials(mut self) -> Self {
        self.allow_header_credentials = true;
        self
    }

    /// Adds a user to the in-memory store.
    ///
    /// # Example
    /// ```ignore
    /// let encoder = Argon2PasswordEncoder::new();
    /// let authenticator = MemoryAuthenticator::with_encoder(encoder.clone())
    ///     .with_user(User::with_encoded_password("admin", encoder.encode("password")));
    /// ```
    pub fn with_user(mut self, user: User) -> Self {
        use std::collections::hash_map::Entry;
        let user_name = user.get_username().to_string();
        match Arc::make_mut(&mut self.users).entry(user_name) {
            Entry::Occupied(e) => {
                eprintln!("Warning: User {} already exists, skipping", e.key());
            }
            Entry::Vacant(e) => {
                e.insert(user);
            }
        }
        self
    }

    /// Logs in a user and returns a session ID.
    ///
    /// Returns `None` if credentials are invalid.
    #[deprecated(
        note = "checks the password on the calling thread, outside the PasswordCheckLimit, and answers at once for an unknown user; nothing in this crate reads the identifier it returns. Use authenticate, and a session to remember the login"
    )]
    pub fn login(&mut self, user_name: String, password: String) -> Option<String> {
        self.users.get(&user_name).and_then(|u| {
            if self.password_encoder.matches(&password, u.get_password()) {
                let id: String = thread_rng()
                    .sample_iter(&Alphanumeric)
                    .take(30)
                    .map(char::from)
                    .collect();
                self.logged_users.insert(id.clone(), user_name);
                Some(id)
            } else {
                None
            }
        })
    }

    /// Logs out a user by session ID.
    #[deprecated(note = "goes with login, which is deprecated")]
    pub fn logout(&mut self, id: &str) {
        self.logged_users.remove(id);
    }

    /// Checks a username and a password, for a login handler.
    ///
    /// Returns the user when the password is right, and `Ok(None)` for an
    /// unknown user, a wrong password or an attempt that the
    /// [`login_attempt_guard`](Self::login_attempt_guard) refuses. Each of
    /// them costs the same check, so the time taken does not tell them
    /// apart.
    ///
    /// An error means that the password was not checked.
    /// [`PasswordCheckError::Overloaded`] is the [`PasswordCheckLimit`]
    /// refusing one more check: answer `503`, not the `401` of wrong
    /// credentials. Answer any other error like wrong credentials, and log
    /// it: a check that did not finish may have failed on the stored hash
    /// of that account, and another answer would tell it from the others.
    ///
    /// The [`login_attempt_guard`](Self::login_attempt_guard) is given no
    /// client address. Every login made this way then counts as coming
    /// from one client: with `AccountLockManager`, a right password clears
    /// the failures recorded without an address, whoever sent the wrong
    /// passwords, and leaves those recorded with one. A handler that can
    /// tell the address calls [`authenticate_from`](Self::authenticate_from).
    ///
    /// Has to be awaited inside the Actix (Tokio) runtime.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, PasswordCheckError> {
        self.authenticate_from(username, password, None).await
    }

    /// [`authenticate`](Self::authenticate) for a client whose address is
    /// known. The address goes to the
    /// [`login_attempt_guard`](Self::login_attempt_guard) and nowhere else.
    ///
    /// Read it with [`client_address`], not from a header that the client
    /// writes. Behind a reverse proxy, a handler that `SecurityTransform`
    /// does not wrap reads it with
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
    ) -> Result<Option<User>, PasswordCheckError> {
        let checked = self
            .check(username, password.to_string(), remote_address)
            .await;
        // No middleware sees this login: it is reported here.
        match checked {
            Ok(user) => {
                Report::new(Event::AuthenticationSuccess)
                    .credential(credential::PASSWORD)
                    .user(user.get_username())
                    .client(remote_address)
                    .emit();
                Ok(Some(user))
            }
            Err((error, report)) => {
                report.client(remote_address).emit();
                error.map_or(Ok(None), Err)
            }
        }
    }

    /// The check as a future that borrows nothing, so that it can outlive
    /// the request it was built from.
    ///
    /// Without a user, the error when the password was not checked, and what
    /// the audit log is to say.
    fn check(
        &self,
        username: &str,
        password: String,
        remote_address: Option<IpAddr>,
    ) -> impl Future<Output = Result<User, (Option<PasswordCheckError>, Report)>> + 'static {
        let user = self.users.get(username).cloned();
        let dummy_hash = Arc::clone(&self.dummy_hash);
        let attempt = LoginAttempt::new(username, remote_address);
        let admission = self.login_attempts.admit(match &user {
            Some(_) => attempt,
            None => attempt.unknown_user(),
        });
        let encoder = Arc::clone(&self.password_encoder);
        let limit = self.password_checks.clone();
        async move {
            let admission = admission.await;
            // Spend the same time as a real verification for an unknown user
            // and for an attempt the guard refused: without the check, the
            // response time would tell them from a wrong password.
            let hash = admission.hash_to_check(user.as_ref().map(User::get_password), &dummy_hash);
            let account = user.as_ref().map(User::get_username);
            let refused =
                |error: PasswordCheckError| (Some(error), error.report().account(account));
            let checked = limit
                .run_catching(move || encoder.matches(&password, &hash))
                .await
                .map_err(refused)?;
            let Some(matched) = checked else {
                // The password was given to the encoder: a client whose
                // attempts end this way would otherwise have as many as it
                // wants.
                let _ = admission.settle(None::<&User>).await;
                return Err(refused(PasswordCheckError::Interrupted));
            };
            admission
                .settle(user.as_ref().filter(|_| matched))
                .await
                .cloned()
                .map_err(|reason| {
                    let report = Report::failure(credential::PASSWORD, reason);
                    (None, report.account(account).regardless())
                })
        }
    }

    /// The `user_name` and `password` headers, when they are accepted.
    fn header_credentials(&self, req: &ServiceRequest) -> Option<(String, String)> {
        if !self.allow_header_credentials {
            return None;
        }
        let user_name = req.headers().get("user_name")?.to_str().ok()?;
        let password = req.headers().get("password")?.to_str().ok()?;
        Some((user_name.to_string(), password.to_string()))
    }
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl Default for MemoryAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

/// Authenticates `Authorization: Basic` credentials, then the `user_name`
/// and `password` headers when
/// [`allow_header_credentials`](MemoryAuthenticator::allow_header_credentials)
/// is set.
///
/// The password is checked on the blocking thread pool, not on the worker
/// thread that received the request. A check that the
/// [`PasswordCheckLimit`] refuses is reported as
/// [`AuthenticationUnavailable`]. A check that does not finish leaves the
/// request anonymous, like a wrong password; with the `audit` feature it is
/// logged as an `AUTHENTICATION_BACKEND_ERROR` warning.
impl AsyncAuthenticator for MemoryAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        #[cfg(feature = "http-basic")]
        let basic = basic_credentials(req);
        #[cfg(not(feature = "http-basic"))]
        let basic: Option<(String, String)> = None;

        let remote_address = client_address(req.request());
        let checks: Vec<_> = basic
            .into_iter()
            .chain(self.header_credentials(req))
            .map(|(username, password)| self.check(&username, password, remote_address))
            .collect();

        if checks.is_empty() {
            return Box::pin(std::future::ready(None));
        }
        let unavailable = AuthenticationUnavailable::of(req);
        let refusals = Refusals::of(req);

        Box::pin(async move {
            for check in checks {
                match check.await {
                    Ok(user) => return Some(user),
                    // Not checked, so not refused: these credentials may
                    // be right. The refusal comes from the load of the
                    // server alone, so saying so tells nothing about the
                    // account.
                    Err((Some(PasswordCheckError::Overloaded), _)) => unavailable.report(),
                    // A check that did not finish accepts nothing and is
                    // answered like a wrong password: it may have failed on
                    // the stored hash of this account, and another answer
                    // would tell the account from the others.
                    Err((_, report)) => refusals.add(report),
                }
            }
            None
        })
    }
}

/// Without a password hash there is no default encoder to fall back to:
///
/// ```compile_fail,E0599
/// actix_security_core::http::security::MemoryAuthenticator::new();
/// ```
#[cfg(all(
    doctest,
    not(any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    ))
))]
struct NoDefaultEncoderWithoutHash;

#[cfg(all(test, feature = "http-basic"))]
mod tests {
    use super::*;
    use crate::http::security::crypto::NoOpPasswordEncoder;
    use actix_web::test::TestRequest;
    use base64::prelude::*;
    use std::sync::Mutex;
    use std::thread::ThreadId;

    /// Encoder that remembers what it was asked to compare, and where.
    #[derive(Clone, Default)]
    struct Recording {
        checks: Arc<Mutex<Vec<(String, String, ThreadId)>>>,
    }

    impl Recording {
        fn checks(&self) -> Vec<(String, String, ThreadId)> {
            self.checks.lock().unwrap().clone()
        }
    }

    impl PasswordEncoder for Recording {
        fn encode(&self, raw_password: &str) -> String {
            format!("encoded:{raw_password}")
        }

        fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
            self.checks.lock().unwrap().push((
                raw_password.to_string(),
                encoded_password.to_string(),
                std::thread::current().id(),
            ));
            encoded_password == self.encode(raw_password)
        }
    }

    fn authenticator(encoder: &Recording) -> MemoryAuthenticator {
        MemoryAuthenticator::with_encoder(encoder.clone())
            .password_check_limit(PasswordCheckLimit::new(2, 2))
            .with_user(
                User::with_encoded_password("alice", encoder.encode("secret"))
                    .roles(&["USER".into()]),
            )
    }

    fn basic(username: &str, password: &str) -> (&'static str, String) {
        (
            "Authorization",
            format!(
                "Basic {}",
                BASE64_STANDARD.encode(format!("{username}:{password}"))
            ),
        )
    }

    async fn request(
        authenticator: &MemoryAuthenticator,
        headers: &[(&'static str, String)],
    ) -> Option<User> {
        attempt(authenticator, headers).await.0
    }

    /// The user, and whether the credentials were reported as not checked.
    async fn attempt(
        authenticator: &MemoryAuthenticator,
        headers: &[(&'static str, String)],
    ) -> (Option<User>, bool) {
        let mut req = TestRequest::default();
        for (name, value) in headers {
            req = req.insert_header((*name, value.clone()));
        }
        let req = req.to_srv_request();
        let user = authenticator.authenticate_request(&req).await;
        (user, AuthenticationUnavailable::reported_for(&req))
    }

    /// Encoder whose check never returns.
    struct Panicking;

    impl PasswordEncoder for Panicking {
        fn encode(&self, raw_password: &str) -> String {
            raw_password.to_string()
        }

        fn matches(&self, _: &str, _: &str) -> bool {
            panic!("encoder failure")
        }
    }

    /// Encoder whose check waits until the test lets it go on.
    #[cfg(feature = "account-lock")]
    struct Gated {
        started: tokio::sync::mpsc::UnboundedSender<()>,
        proceed: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    #[cfg(feature = "account-lock")]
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

    fn header_credentials(username: &str, password: &str) -> [(&'static str, String); 2] {
        [
            ("user_name", username.to_string()),
            ("password", password.to_string()),
        ]
    }

    #[actix_web::test]
    async fn right_credentials_give_the_user() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        let user = request(&authenticator, &[basic("alice", "secret")])
            .await
            .expect("authenticated");
        assert_eq!(user.get_username(), "alice");
        assert!(user.has_role("USER"));
    }

    #[actix_web::test]
    async fn wrong_or_missing_credentials_are_anonymous() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        assert!(request(&authenticator, &[basic("alice", "wrong")])
            .await
            .is_none());
        assert!(request(&authenticator, &[basic("alice", "")])
            .await
            .is_none());
        assert!(request(&authenticator, &[basic("mallory", "secret")])
            .await
            .is_none());
        assert!(request(
            &authenticator,
            &[("Authorization", "Bearer secret".to_string())]
        )
        .await
        .is_none());

        let before = encoder.checks().len();
        assert!(request(&authenticator, &[]).await.is_none());
        assert_eq!(encoder.checks().len(), before, "nothing to check");
    }

    #[actix_web::test]
    async fn unknown_user_costs_the_check_of_a_known_one() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        assert!(request(&authenticator, &[basic("mallory", "guess")])
            .await
            .is_none());

        let checks = encoder.checks();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].0, "guess");
        assert_eq!(
            checks[0].1,
            encoder.encode("dummy-password-for-timing-mitigation")
        );
    }

    /// A password that happens to be the one the dummy hash was made from
    /// authenticates nobody.
    #[actix_web::test]
    async fn dummy_password_authenticates_no_one() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        let found = request(
            &authenticator,
            &[basic("mallory", "dummy-password-for-timing-mitigation")],
        )
        .await;
        assert!(found.is_none());
        assert_eq!(encoder.checks().len(), 1);
    }

    #[actix_web::test]
    async fn password_is_checked_off_the_thread_of_the_request() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        assert!(request(&authenticator, &[basic("alice", "secret")])
            .await
            .is_some());

        let checks = encoder.checks();
        assert_eq!(checks.len(), 1);
        assert_ne!(checks[0].2, std::thread::current().id());
    }

    #[actix_web::test]
    async fn check_that_is_refused_accepts_nothing_and_is_reported() {
        let encoder = Recording::default();
        let limit = PasswordCheckLimit::new(1, 0);
        let authenticator = authenticator(&encoder).password_check_limit(limit.clone());

        let taken = limit.occupy();
        let (user, unavailable) = attempt(&authenticator, &[basic("alice", "secret")]).await;
        assert!(user.is_none());
        assert!(
            unavailable,
            "credentials that were not checked pass for refused"
        );
        assert_eq!(
            authenticator.authenticate("alice", "secret").await.err(),
            Some(PasswordCheckError::Overloaded)
        );
        assert!(encoder.checks().is_empty(), "a refused check was made");
        assert_eq!(limit.refused(), 2);

        drop(taken);
        let (user, unavailable) = attempt(&authenticator, &[basic("alice", "secret")]).await;
        assert!(user.is_some());
        assert!(!unavailable);
    }

    #[actix_web::test]
    async fn credentials_that_were_checked_are_not_reported_as_unchecked() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder).allow_header_credentials();
        let [user_name, password] = header_credentials("alice", "wrong");

        for headers in [
            vec![basic("alice", "wrong")],
            vec![basic("mallory", "secret")],
            vec![user_name, password],
            vec![],
        ] {
            let (user, unavailable) = attempt(&authenticator, &headers).await;
            assert!(user.is_none());
            assert!(!unavailable, "{headers:?}");
        }
    }

    #[actix_web::test]
    async fn refused_check_of_the_headers_is_reported_too() {
        let encoder = Recording::default();
        let limit = PasswordCheckLimit::new(1, 0);
        let authenticator = authenticator(&encoder)
            .password_check_limit(limit.clone())
            .allow_header_credentials();

        let _taken = limit.occupy();
        let (user, unavailable) =
            attempt(&authenticator, &header_credentials("alice", "secret")).await;
        assert!(user.is_none());
        assert!(unavailable);
    }

    /// The limit may have room again for the second credential.
    #[actix_web::test]
    async fn refused_check_does_not_keep_the_other_credential_from_being_tried() {
        let encoder = Recording::default();
        let limit = PasswordCheckLimit::new(1, 0);
        let authenticator = authenticator(&encoder)
            .password_check_limit(limit.clone())
            .allow_header_credentials();
        let [user_name, password] = header_credentials("alice", "secret");

        let _taken = limit.occupy();
        let (user, unavailable) = attempt(
            &authenticator,
            &[basic("alice", "secret"), user_name, password],
        )
        .await;
        assert!(user.is_none());
        assert!(unavailable);
        assert_eq!(limit.refused(), 2, "one refusal for each credential");
    }

    #[actix_web::test]
    async fn check_that_does_not_finish_accepts_nothing() {
        let limit = PasswordCheckLimit::new(1, 0);
        let authenticator = MemoryAuthenticator::with_encoder(Panicking)
            .password_check_limit(limit.clone())
            .with_user(User::with_encoded_password("alice", "secret".to_string()));

        assert_eq!(
            authenticator.authenticate("alice", "secret").await.err(),
            Some(PasswordCheckError::Interrupted)
        );
        let (user, unavailable) = attempt(&authenticator, &[basic("alice", "secret")]).await;
        assert!(user.is_none());
        assert!(
            !unavailable,
            "a check that failed is answered like a wrong password"
        );
        assert_eq!(limit.pending(), 0);
        assert_eq!(limit.refused(), 0);
    }

    #[test]
    fn passwords_go_through_the_limit_of_the_process_by_default() {
        let encoder = Recording::default();
        let by_default = MemoryAuthenticator::with_encoder(encoder.clone());
        assert!(by_default
            .password_checks
            .same_as(&PasswordCheckLimit::shared()));

        let own = PasswordCheckLimit::new(1, 0);
        let given = by_default.password_check_limit(own.clone());
        assert!(given.password_checks.same_as(&own));
        assert!(given.clone().password_checks.same_as(&own));
    }

    #[actix_web::test]
    async fn header_credentials_are_ignored_unless_allowed() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        assert!(
            request(&authenticator, &header_credentials("alice", "secret"))
                .await
                .is_none()
        );
        assert!(encoder.checks().is_empty());

        let authenticator = authenticator.allow_header_credentials();
        let user = request(&authenticator, &header_credentials("alice", "secret"))
            .await
            .expect("authenticated");
        assert_eq!(user.get_username(), "alice");
        assert!(
            request(&authenticator, &header_credentials("alice", "wrong"))
                .await
                .is_none()
        );
    }

    #[actix_web::test]
    async fn headers_are_tried_after_basic_credentials() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder).allow_header_credentials();
        let [user_name, password] = header_credentials("alice", "secret");

        let user = request(
            &authenticator,
            &[basic("alice", "wrong"), user_name, password],
        )
        .await
        .expect("authenticated by the headers");
        assert_eq!(user.get_username(), "alice");

        let tried: Vec<String> = encoder.checks().into_iter().map(|c| c.0).collect();
        assert_eq!(tried, ["wrong", "secret"]);
    }

    #[actix_web::test]
    async fn headers_are_not_checked_once_basic_credentials_are_accepted() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder)
            .with_user(User::with_encoded_password(
                "bob",
                encoder.encode("hunter2"),
            ))
            .allow_header_credentials();
        let [user_name, password] = header_credentials("bob", "hunter2");

        let user = request(
            &authenticator,
            &[basic("alice", "secret"), user_name, password],
        )
        .await
        .expect("authenticated");
        assert_eq!(user.get_username(), "alice");
        assert_eq!(encoder.checks().len(), 1, "one check is enough");
    }

    #[actix_web::test]
    async fn authenticate_checks_a_username_and_a_password() {
        let encoder = Recording::default();
        let authenticator = authenticator(&encoder);

        let user = authenticator.authenticate("alice", "secret").await;
        let user = user.expect("checked").expect("authenticated");
        assert_eq!(user.get_username(), "alice");
        for (username, password) in [
            ("alice", "wrong"),
            ("alice", ""),
            ("mallory", "secret"),
            ("", ""),
        ] {
            let refused = authenticator.authenticate(username, password).await;
            assert!(refused.expect("checked").is_none(), "{username}");
        }
        assert_eq!(encoder.checks().len(), 5, "one check per attempt");
    }

    #[actix_web::test]
    async fn clone_keeps_its_own_users() {
        let encoder = Recording::default();
        let first = authenticator(&encoder);
        let second = first.clone().with_user(User::with_encoded_password(
            "bob",
            encoder.encode("hunter2"),
        ));

        let known_to = |authenticator: MemoryAuthenticator, username, password| async move {
            let found = authenticator.authenticate(username, password).await;
            found.expect("checked").is_some()
        };
        assert!(known_to(second.clone(), "bob", "hunter2").await);
        assert!(known_to(second, "alice", "secret").await);
        assert!(!known_to(first, "bob", "hunter2").await);
    }

    #[actix_web::test]
    async fn changing_the_encoder_changes_the_dummy_hash() {
        let encoder = Recording::default();
        let authenticator = MemoryAuthenticator::with_encoder(NoOpPasswordEncoder)
            .password_check_limit(PasswordCheckLimit::new(1, 0))
            .password_encoder(encoder.clone());

        let found = authenticator.authenticate("mallory", "guess").await;
        assert!(found.expect("checked").is_none());
        assert_eq!(
            encoder.checks()[0].1,
            encoder.encode("dummy-password-for-timing-mitigation")
        );
    }

    #[cfg(any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    ))]
    #[actix_web::test]
    async fn plain_text_passwords_never_match_by_default() {
        let authenticator = MemoryAuthenticator::new()
            .with_user(User::with_encoded_password("alice", "secret".to_string()))
            .with_user(User::with_encoded_password(
                "bob",
                "{noop}secret".to_string(),
            ));

        for username in ["alice", "bob"] {
            let found = authenticator.authenticate(username, "secret").await;
            assert!(found.expect("checked").is_none(), "{username}");
        }
    }

    #[test]
    fn authenticator_can_be_shared_between_threads() {
        fn shared<T: Clone + Send + Sync + 'static>() {}
        shared::<MemoryAuthenticator>();
    }

    mod login_attempts {
        use super::*;
        use crate::http::security::login_attempt::testing::Recording as RecordingGuard;

        fn guarded(encoder: &Recording, guard: &Arc<RecordingGuard>) -> MemoryAuthenticator {
            authenticator(encoder).login_attempt_guard(Arc::clone(guard))
        }

        fn alice() -> LoginAttempt {
            LoginAttempt::new("alice", None)
        }

        #[actix_web::test]
        async fn guard_is_asked_first_and_told_of_a_wrong_password() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard);

            assert!(request(&authenticator, &[basic("alice", "wrong")])
                .await
                .is_none());

            assert_eq!(guard.calls(), [("permits", alice()), ("failed", alice())]);
        }

        #[actix_web::test]
        async fn guard_confirms_a_right_password() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard);

            let user = request(&authenticator, &[basic("alice", "secret")]).await;
            assert_eq!(user.expect("authenticated").get_username(), "alice");

            assert_eq!(
                guard.calls(),
                [("permits", alice()), ("succeeded", alice())]
            );
        }

        /// A refusal that skipped the check would be answered sooner than a
        /// wrong password, and tell a locked account from the others.
        #[actix_web::test]
        async fn refused_attempt_is_checked_and_authenticates_nobody() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::refusing());
            let authenticator = guarded(&encoder, &guard);

            let (user, unavailable) = attempt(&authenticator, &[basic("alice", "secret")]).await;
            assert!(user.is_none());
            assert!(!unavailable, "a refusal is answered like wrong credentials");
            let checked = authenticator.authenticate("alice", "secret").await;
            assert!(checked.expect("checked").is_none());

            let checks = encoder.checks();
            assert_eq!(checks.len(), 2, "a refused attempt costs the same check");
            assert_eq!(
                checks[0].1,
                encoder.encode("dummy-password-for-timing-mitigation"),
                "but not against the hash of the account"
            );
            assert_eq!(guard.names(), ["permits", "permits"]);
        }

        #[actix_web::test]
        async fn login_the_guard_does_not_confirm_authenticates_nobody() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::rejecting_success());
            let authenticator = guarded(&encoder, &guard);

            assert!(request(&authenticator, &[basic("alice", "secret")])
                .await
                .is_none());
            let checked = authenticator.authenticate("alice", "secret").await;
            assert!(checked.expect("checked").is_none());

            assert_eq!(
                guard.names(),
                ["permits", "succeeded", "permits", "succeeded"]
            );
        }

        #[actix_web::test]
        async fn user_the_authenticator_does_not_have_is_reported_as_unknown() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard);

            assert!(request(&authenticator, &[basic("mallory", "guess")])
                .await
                .is_none());

            let mallory = LoginAttempt::new("mallory", None).unknown_user();
            assert_eq!(
                guard.calls(),
                [("permits", mallory.clone()), ("failed", mallory)]
            );
        }

        /// The password of the dummy hash logs nobody in, guard or not.
        #[actix_web::test]
        async fn unknown_user_is_never_reported_as_a_success() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard);

            let found = request(
                &authenticator,
                &[basic("mallory", "dummy-password-for-timing-mitigation")],
            )
            .await;
            assert!(found.is_none());
            assert_eq!(guard.names(), ["permits", "failed"]);
        }

        #[actix_web::test]
        async fn check_that_was_refused_is_not_reported_to_the_guard() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let limit = PasswordCheckLimit::new(1, 0);
            let authenticator = guarded(&encoder, &guard).password_check_limit(limit.clone());

            let _taken = limit.occupy();
            let (user, unavailable) = attempt(&authenticator, &[basic("alice", "wrong")]).await;
            assert!(user.is_none());
            assert!(unavailable);
            assert_eq!(
                guard.names(),
                ["permits", "abandoned"],
                "neither a failure nor a success"
            );
        }

        #[actix_web::test]
        async fn check_that_panics_is_reported_as_a_failure() {
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = MemoryAuthenticator::with_encoder(Panicking)
                .password_check_limit(PasswordCheckLimit::new(1, 0))
                .with_user(User::with_encoded_password("alice", "secret".to_string()))
                .login_attempt_guard(Arc::clone(&guard));

            assert_eq!(
                authenticator.authenticate("alice", "secret").await.err(),
                Some(PasswordCheckError::Interrupted)
            );
            assert_eq!(guard.names(), ["permits", "failed"]);
        }

        #[actix_web::test]
        async fn guard_is_given_the_address_of_the_client() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard);
            let given: IpAddr = "192.0.2.7".parse().unwrap();
            let peer: IpAddr = "198.51.100.4".parse().unwrap();

            let found = authenticator
                .authenticate_from("alice", "wrong", Some(given))
                .await;
            assert!(found.expect("checked").is_none());

            let req = TestRequest::default()
                .peer_addr(std::net::SocketAddr::new(peer, 4000))
                .insert_header(basic("alice", "wrong"))
                .to_srv_request();
            assert!(authenticator.authenticate_request(&req).await.is_none());

            let addresses: Vec<_> = guard
                .calls()
                .into_iter()
                .map(|(_, attempt)| attempt.remote_address())
                .collect();
            assert_eq!(
                addresses,
                [Some(given), Some(given), Some(peer), Some(peer)]
            );
        }

        #[actix_web::test]
        async fn each_credential_of_a_request_is_an_attempt() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard).allow_header_credentials();
            let [user_name, password] = header_credentials("alice", "secret");

            let user = request(
                &authenticator,
                &[basic("alice", "wrong"), user_name, password],
            )
            .await;
            assert!(user.is_some());
            assert_eq!(guard.names(), ["permits", "failed", "permits", "succeeded"]);
        }

        #[actix_web::test]
        async fn clone_keeps_the_guard() {
            let encoder = Recording::default();
            let guard = Arc::new(RecordingGuard::default());
            let authenticator = guarded(&encoder, &guard).clone();

            assert!(request(&authenticator, &[basic("alice", "wrong")])
                .await
                .is_none());
            assert_eq!(guard.names(), ["permits", "failed"]);
        }

        #[cfg(feature = "account-lock")]
        mod with_account_locks {
            use super::*;
            use crate::http::security::account::{AccountLockManager, LockConfig};
            use futures_util::future::join_all;
            use std::time::Duration;

            fn locks(max_attempts: u32) -> AccountLockManager {
                AccountLockManager::new(
                    LockConfig::new()
                        .max_attempts(max_attempts)
                        .lockout_duration(Duration::from_secs(3600)),
                )
            }

            #[actix_web::test]
            async fn account_is_locked_after_the_configured_failures() {
                let encoder = Recording::default();
                let locks = locks(2);
                let authenticator = authenticator(&encoder).login_attempt_guard(locks.clone());

                for _ in 0..2 {
                    assert!(request(&authenticator, &[basic("alice", "wrong")])
                        .await
                        .is_none());
                }
                assert!(locks.is_locked("alice").await);

                let (user, unavailable) =
                    attempt(&authenticator, &[basic("alice", "secret")]).await;
                assert!(user.is_none(), "the right password of a locked account");
                assert!(!unavailable);
                assert_eq!(encoder.checks().len(), 3, "checked all the same");

                locks.unlock("alice").await;
                assert!(request(&authenticator, &[basic("alice", "secret")])
                    .await
                    .is_some());
            }

            /// Names the store compares exactly, and the guard does not: two
            /// spellings sent together must not be checked together when the account
            /// exists if they wait for each other when it does not.
            #[actix_web::test]
            async fn spellings_sent_together_are_checked_alike_whether_the_account_exists() {
                use std::sync::atomic::{AtomicUsize, Ordering};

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
                    let auth = MemoryAuthenticator::with_encoder(encoder.clone())
                        .with_user(User::with_encoded_password(existing, "secret".to_string()))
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

            /// The passwords beyond the attempts cost a check, against a hash
            /// that belongs to nobody.
            #[actix_web::test]
            async fn parallel_wrong_passwords_share_the_attempts() {
                let encoder = Recording::default();
                let locks = locks(5);
                let authenticator = authenticator(&encoder)
                    .password_check_limit(PasswordCheckLimit::new(16, 100))
                    .login_attempt_guard(locks.clone());

                let guesses: Vec<String> = (0..50).map(|i| format!("guess-{i}")).collect();
                let outcomes = join_all(
                    guesses
                        .iter()
                        .map(|guess| authenticator.authenticate("alice", guess)),
                )
                .await;

                assert!(outcomes.into_iter().all(|o| o.expect("checked").is_none()));
                let stored = encoder.encode("secret");
                let checks = encoder.checks();
                let reached = checks.iter().filter(|check| check.1 == stored).count();
                assert_eq!(reached, 5);
                assert_eq!(checks.len(), 50, "each costs the same check");
                assert!(locks.is_locked("alice").await);
            }

            #[actix_web::test]
            async fn parallel_requests_of_the_owner_all_get_through() {
                let encoder = Recording::default();
                let authenticator = authenticator(&encoder)
                    .password_check_limit(PasswordCheckLimit::new(16, 100))
                    .login_attempt_guard(locks(2));

                let outcomes =
                    join_all((0..30).map(|_| authenticator.authenticate("alice", "secret"))).await;

                assert!(outcomes.into_iter().all(|o| o.expect("checked").is_some()));
            }

            /// Actix drops the future of a request whose client went away.
            #[actix_web::test]
            async fn request_that_is_dropped_leaves_no_attempt_behind() {
                let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
                let (proceed, gate) = std::sync::mpsc::channel();
                let locks = locks(1);
                let authenticator = MemoryAuthenticator::with_encoder(Gated {
                    started,
                    proceed: Mutex::new(gate),
                })
                .password_check_limit(PasswordCheckLimit::new(2, 0))
                .with_user(User::with_encoded_password(
                    "alice",
                    "encoded:secret".to_string(),
                ))
                .login_attempt_guard(locks.clone());

                {
                    let gone = authenticator.authenticate("alice", "wrong");
                    let started = has_started.recv();
                    futures_util::pin_mut!(gone, started);
                    let first = futures_util::future::select(gone, started).await;
                    assert!(
                        matches!(first, futures_util::future::Either::Right(_)),
                        "dropped in the middle of its check"
                    );
                }

                proceed.send(()).unwrap();
                proceed.send(()).unwrap();
                let found = authenticator.authenticate("alice", "secret").await;
                assert!(found.expect("checked").is_some());
                assert_eq!(locks.get_failed_attempts("alice").await, 0);
            }

            #[actix_web::test]
            async fn right_password_resets_the_count() {
                let encoder = Recording::default();
                let locks = locks(2);
                let authenticator = authenticator(&encoder).login_attempt_guard(locks.clone());

                for password in ["wrong", "secret", "wrong"] {
                    request(&authenticator, &[basic("alice", password)]).await;
                }

                assert!(!locks.is_locked("alice").await);
                assert!(request(&authenticator, &[basic("alice", "secret")])
                    .await
                    .is_some());
            }

            /// Made-up usernames must not fill the table of the locks.
            #[actix_web::test]
            async fn unknown_users_leave_no_record() {
                let encoder = Recording::default();
                let locks = locks(1);
                let authenticator = authenticator(&encoder).login_attempt_guard(locks.clone());

                for username in ["mallory", "trudy", "mallory"] {
                    assert!(request(&authenticator, &[basic(username, "guess")])
                        .await
                        .is_none());
                }

                assert_eq!(locks.record_count().await, 0);
                assert!(!locks.is_locked("mallory").await);
            }

            /// The guard permitted the attempt, and the failures of others
            /// locked the account while its password was being checked.
            #[actix_web::test]
            async fn lock_set_during_the_check_refuses_the_right_password() {
                let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
                let (proceed, gate) = std::sync::mpsc::channel();
                let encoder = Gated {
                    started,
                    proceed: Mutex::new(gate),
                };
                let locks = locks(2);
                let authenticator = MemoryAuthenticator::with_encoder(encoder)
                    .password_check_limit(PasswordCheckLimit::new(1, 0))
                    .with_user(User::with_encoded_password(
                        "alice",
                        "encoded:secret".to_string(),
                    ))
                    .login_attempt_guard(locks.clone());

                let login = authenticator.authenticate("alice", "secret");
                let lock = async {
                    has_started.recv().await.expect("the check started");
                    locks.record_failure("alice").await;
                    locks.record_failure("alice").await;
                    proceed.send(()).expect("the check is waiting");
                };
                let (outcome, ()) = futures_util::future::join(login, lock).await;

                let user = outcome.expect("checked");
                assert!(
                    user.is_none(),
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
        use crate::http::security::authorizer::RequestMatcherAuthorizer;
        use crate::http::security::ip_address::IpAddressMatcher;
        use crate::http::security::login_attempt::testing::Recording as RecordingGuard;
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::AuthenticatedUser;
        use actix_web::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body};
        use actix_web::{web, App, HttpResponse};
        use std::sync::LazyLock;

        static LIMIT: LazyLock<PasswordCheckLimit> =
            LazyLock::new(|| PasswordCheckLimit::new(1, 0));

        static GUARD: LazyLock<Arc<RecordingGuard>> =
            LazyLock::new(|| Arc::new(RecordingGuard::default()));

        fn guarded() -> MemoryAuthenticator {
            authenticator(&Recording::default()).login_attempt_guard(Arc::clone(&GUARD))
        }

        fn limited() -> MemoryAuthenticator {
            authenticator(&Recording::default()).password_check_limit(LIMIT.clone())
        }

        fn authorizer() -> RequestMatcherAuthorizer {
            RequestMatcherAuthorizer::new().http_basic()
        }

        async fn whoami(user: AuthenticatedUser) -> HttpResponse {
            HttpResponse::Ok().body(user.get_username().to_string())
        }

        fn unguarded() -> MemoryAuthenticator {
            authenticator(&Recording::default())
        }

        async fn address(req: actix_web::HttpRequest) -> HttpResponse {
            let address = crate::http::security::client_address(&req);
            HttpResponse::Ok().body(address.map_or("unknown".to_string(), |ip| ip.to_string()))
        }

        /// A login handler has to count by the address the guard is given:
        /// the one the trusted proxy reported, not what the client wrote to
        /// the left of it, and not the address of the proxy.
        #[actix_web::test]
        async fn handler_reads_the_address_the_transform_resolved() {
            let proxy = std::net::SocketAddr::new("10.0.0.1".parse().unwrap(), 4000);
            let app = init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(unguarded)
                            .config_authorizer(authorizer)
                            .trusted_proxies([IpAddressMatcher::new("10.0.0.0/8").unwrap()]),
                    )
                    .route("/address", web::get().to(address)),
            )
            .await;

            let req = TestRequest::get()
                .uri("/address")
                .peer_addr(proxy)
                .insert_header(("X-Forwarded-For", "198.51.100.77, 203.0.113.9"))
                .insert_header(basic("alice", "secret"))
                .to_request();
            let res = call_service(&app, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(read_body(res).await, "203.0.113.9");

            // The proxy named no client: unknown, not the proxy.
            let req = TestRequest::get()
                .uri("/address")
                .peer_addr(proxy)
                .insert_header(basic("alice", "secret"))
                .to_request();
            let res = call_service(&app, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(read_body(res).await, "unknown");
        }

        /// Behind a proxy every client has the address of the proxy: the
        /// guard needs the one the transform read from the header.
        #[actix_web::test]
        async fn guard_is_given_the_address_the_transform_resolved() {
            let proxy: IpAddr = "10.0.0.1".parse().unwrap();
            let client: IpAddr = "203.0.113.9".parse().unwrap();
            let app = init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(guarded)
                            .config_authorizer(authorizer)
                            .trusted_proxies([IpAddressMatcher::new("10.0.0.0/8").unwrap()]),
                    )
                    .route("/whoami", web::get().to(whoami)),
            )
            .await;

            let req = TestRequest::get()
                .uri("/whoami")
                .peer_addr(std::net::SocketAddr::new(proxy, 4000))
                .insert_header(("X-Forwarded-For", "203.0.113.9"))
                .insert_header(basic("alice", "wrong"))
                .to_request();
            let res = call_service(&app, req).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

            let alice = LoginAttempt::new("alice", Some(client));
            assert_eq!(
                GUARD.calls(),
                [("permits", alice.clone()), ("failed", alice)]
            );
        }

        /// The credentials were not looked at: a 401 would tell a browser
        /// to ask for them again and a script that they are wrong.
        #[actix_web::test]
        async fn check_that_is_refused_is_answered_as_unavailable() {
            let app = init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(limited)
                            .config_authorizer(authorizer),
                    )
                    .route("/whoami", web::get().to(whoami)),
            )
            .await;
            let request = || {
                TestRequest::get()
                    .uri("/whoami")
                    .insert_header(basic("alice", "secret"))
                    .to_request()
            };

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
    }
}
