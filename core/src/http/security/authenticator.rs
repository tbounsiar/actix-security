//! In-Memory User Details Manager.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.provisioning.InMemoryUserDetailsManager`

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;
use rand::distributions::Alphanumeric;
use rand::{thread_rng, Rng};

use crate::http::security::config::{AsyncAuthenticator, AuthenticationUnavailable};
#[cfg(feature = "argon2")]
use crate::http::security::crypto::DelegatingPasswordEncoder;
#[cfg(not(feature = "argon2"))]
use crate::http::security::crypto::NoOpPasswordEncoder;
use crate::http::security::crypto::PasswordEncoder;
use crate::http::security::password_check::{PasswordCheckError, PasswordCheckLimit};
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
}

impl MemoryAuthenticator {
    /// Creates a new in-memory authenticator with no users.
    ///
    /// The default password encoder is [`DelegatingPasswordEncoder`] (with
    /// the `argon2` feature), so stored passwords must carry an `{id}` prefix
    /// such as `{argon2}` or `{noop}`; a bare value never matches.
    pub fn new() -> Self {
        #[cfg(feature = "argon2")]
        let encoder: Arc<dyn PasswordEncoder> = Arc::new(DelegatingPasswordEncoder::new());
        #[cfg(not(feature = "argon2"))]
        let encoder: Arc<dyn PasswordEncoder> = Arc::new(NoOpPasswordEncoder);
        let dummy_hash = encoder.encode("dummy-password-for-timing-mitigation");
        MemoryAuthenticator {
            users: Arc::new(HashMap::new()),
            logged_users: HashMap::new(),
            password_encoder: encoder,
            dummy_hash: dummy_hash.into(),
            allow_header_credentials: false,
            password_checks: PasswordCheckLimit::shared(),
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
    /// let authenticator = MemoryAuthenticator::new()
    ///     .with_user(User::new("admin".into(), "password".into()));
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
    /// unknown user or a wrong password. An unknown user costs the same
    /// check as a known one, so the time taken does not tell them apart.
    ///
    /// An error means that the password was not checked.
    /// [`PasswordCheckError::Overloaded`] is the [`PasswordCheckLimit`]
    /// refusing one more check: answer `503`, not the `401` of wrong
    /// credentials. Answer any other error like wrong credentials, and log
    /// it: a check that did not finish may have failed on the stored hash
    /// of that account, and another answer would tell it from the others.
    ///
    /// Has to be awaited inside the Actix (Tokio) runtime.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, PasswordCheckError> {
        self.check(username, password.to_string()).await
    }

    /// The check as a future that borrows nothing, so that it can outlive
    /// the request it was built from.
    fn check(
        &self,
        username: &str,
        password: String,
    ) -> impl Future<Output = Result<Option<User>, PasswordCheckError>> + 'static {
        let user = self.users.get(username).cloned();
        // Spend the same time as a real verification so response timing
        // does not reveal whether the username exists.
        let hash = match &user {
            Some(user) => user.get_password().to_string(),
            None => self.dummy_hash.to_string(),
        };
        let encoder = Arc::clone(&self.password_encoder);
        let limit = self.password_checks.clone();
        async move {
            let matched = limit.run(move || encoder.matches(&password, &hash)).await?;
            Ok(user.filter(|_| matched))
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

        let checks: Vec<_> = basic
            .into_iter()
            .chain(self.header_credentials(req))
            .map(|(username, password)| {
                let check = self.check(&username, password);
                (username, check)
            })
            .collect();

        if checks.is_empty() {
            return Box::pin(std::future::ready(None));
        }
        let unavailable = AuthenticationUnavailable::of(req);

        Box::pin(async move {
            for (username, check) in checks {
                match check.await {
                    Ok(Some(user)) => return Some(user),
                    Ok(None) => {}
                    // Not checked, so not refused: these credentials may
                    // be right. The refusal comes from the load of the
                    // server alone, so saying so tells nothing about the
                    // account.
                    Err(PasswordCheckError::Overloaded) => unavailable.report(),
                    // A check that did not finish accepts nothing and is
                    // answered like a wrong password: it may have failed on
                    // the stored hash of this account, and another answer
                    // would tell the account from the others.
                    Err(err) => {
                        #[cfg(feature = "audit")]
                        tracing::warn!(
                            target: "actix_security::audit",
                            event_type = "AUTHENTICATION_BACKEND_ERROR",
                            user = ?username,
                            error = ?err,
                            "Password check did not finish"
                        );
                        #[cfg(not(feature = "audit"))]
                        let _ = (&username, err);
                    }
                }
            }
            None
        })
    }
}

#[cfg(all(test, feature = "http-basic"))]
mod tests {
    use super::*;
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
        MemoryAuthenticator::new()
            .password_encoder(encoder.clone())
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
        let authenticator = MemoryAuthenticator::new()
            .password_encoder(Panicking)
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
        let by_default = MemoryAuthenticator::new().password_encoder(encoder.clone());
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
        let authenticator = MemoryAuthenticator::new()
            .password_check_limit(PasswordCheckLimit::new(1, 0))
            .password_encoder(encoder.clone());

        let found = authenticator.authenticate("mallory", "guess").await;
        assert!(found.expect("checked").is_none());
        assert_eq!(
            encoder.checks()[0].1,
            encoder.encode("dummy-password-for-timing-mitigation")
        );
    }

    #[test]
    fn authenticator_can_be_shared_between_threads() {
        fn shared<T: Clone + Send + Sync + 'static>() {}
        shared::<MemoryAuthenticator>();
    }

    mod through_middleware {
        use super::*;
        use crate::http::security::authorizer::RequestMatcherAuthorizer;
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::AuthenticatedUser;
        use actix_web::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body};
        use actix_web::{web, App, HttpResponse};
        use std::sync::LazyLock;

        static LIMIT: LazyLock<PasswordCheckLimit> =
            LazyLock::new(|| PasswordCheckLimit::new(1, 0));

        fn limited() -> MemoryAuthenticator {
            authenticator(&Recording::default()).password_check_limit(LIMIT.clone())
        }

        fn authorizer() -> RequestMatcherAuthorizer {
            RequestMatcherAuthorizer::new().http_basic()
        }

        async fn whoami(user: AuthenticatedUser) -> HttpResponse {
            HttpResponse::Ok().body(user.get_username().to_string())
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
