//! What each component reports, checked on the `tracing` event and on the
//! structured one. The components with fixtures of their own (SAML, OAuth2,
//! resource server, account locking) have these tests next to the fixtures.

use actix_web::test::TestRequest;
use tracing::Level;

use super::*;
use crate::http::security::audit::testing::Captured;
use crate::http::security::audit::{SecurityEventSeverity, SecurityEventType};
use crate::http::security::User;

const PEER: &str = "192.0.2.10:4321";

fn alice() -> User {
    User::with_encoded_password("alice", "alice-password".into())
}

#[test]
fn event_is_handed_over_once_in_each_form() {
    let captured = Captured::start();

    Report::failure(credential::API_KEY, "invalid_api_key")
        .account(None)
        .emit();

    let (traced, event) = captured.only("AUTHENTICATION_FAILURE", "invalid_api_key", &[]);
    assert_eq!(traced.level, Level::WARN);
    assert_eq!(traced.field("credential"), "api_key");
    assert_eq!(traced.field("client_ip"), "-");
    assert_eq!(traced.field("unknown_user"), "true");
    assert_eq!(event.event_type, SecurityEventType::AuthenticationFailure);
    assert_eq!(event.severity, SecurityEventSeverity::Error);
    assert_eq!(event.details["credential"], "api_key");
    assert_eq!(event.details["unknown_user"], "true");
}

/// A request must not fail because a handler of the application did, and the
/// other handlers still get the event.
#[test]
fn panicking_handler_does_not_reach_the_component() {
    let captured = Captured::start();
    captured.handler_panics();

    Report::new(Event::Logout).user("alice").emit();

    assert_eq!(captured.types(), ["LOGOUT", "AUDIT_HANDLER_PANICKED"]);
    assert_eq!(captured.all()[1].field("lost_event"), "LOGOUT");
    assert_eq!(captured.structured().len(), 1);
}

#[test]
fn values_of_the_request_are_escaped_and_bounded() {
    let captured = Captured::start();
    let long = "é".repeat(1000);
    let req = TestRequest::with_uri("/a%0Ab").to_http_request();

    Report::new(Event::WebSocketOriginRejected)
        .untrusted("origin", "https://evil\nevent_type=LOGOUT")
        .user(&long)
        .request(&req)
        .path("/a\nb")
        .emit();
    Report::new(Event::WebSocketOriginRejected)
        .untrusted("origin", &long)
        .path(&long)
        .emit();

    let events = captured.all();
    assert_eq!(
        events[0].field("origin"),
        "\"https://evil\\nevent_type=LOGOUT\""
    );
    assert_eq!(events[0].field("path"), "\"/a\\nb\"");
    // 256 and 512 bytes, and the quotes.
    assert_eq!(events[0].field("user").len(), 258);
    assert_eq!(events[1].field("origin").len(), 514);
    assert_eq!(events[1].field("path").len(), 514);
}

#[test]
fn address_is_the_socket_peer_not_a_header() {
    let captured = Captured::start();
    let forged = |req: TestRequest| {
        req.insert_header(("X-Forwarded-For", "203.0.113.66"))
            .insert_header(("Forwarded", "for=198.51.100.7"))
            .insert_header(("X-Real-IP", "198.51.100.8"))
            .to_http_request()
    };

    let req = forged(TestRequest::default().peer_addr(PEER.parse().unwrap()));
    Report::new(Event::Logout).request(&req).emit();
    let req = forged(TestRequest::default());
    Report::new(Event::Logout).request(&req).emit();

    captured.assert_without(&["203.0.113.66", "198.51.100."]);
    let events = captured.all();
    assert_eq!(events[0].field("ip"), "192.0.2.10");
    assert_eq!(events[0].field("client_ip"), "192.0.2.10");
    assert_eq!(events[1].field("ip"), "-");
    assert_eq!(events[1].field("client_ip"), "-");
    let structured = captured.structured();
    assert_eq!(structured[0].ip_address.as_deref(), Some("192.0.2.10"));
    assert_eq!(structured[1].ip_address, None);
}

/// Two authenticators that try one token refuse it once, with the reason
/// that says the most.
#[test]
fn one_credential_is_refused_once() {
    let captured = Captured::start();
    let req = TestRequest::default().to_srv_request();

    for reason in [reason::INVALID_TOKEN, reason::EXPIRED_TOKEN, "unknown_key"] {
        Report::failure(credential::BEARER_TOKEN, reason).defer(&req);
    }
    Report::failure(credential::API_KEY, "invalid_api_key").defer(&req);
    assert!(captured.all().is_empty());
    authentication(&req, None, false, true);

    let events = captured.all();
    let reasons: Vec<_> = events.iter().map(|event| event.field("reason")).collect();
    assert_eq!(reasons, ["expired_token", "invalid_api_key"]);
}

#[test]
fn refusal_is_forgotten_when_other_credentials_are_accepted() {
    let captured = Captured::start();
    let req = TestRequest::default().to_srv_request();

    Report::failure(credential::BEARER_TOKEN, reason::INVALID_TOKEN).defer(&req);
    authentication(&req, Some(&alice()), false, true);

    captured.only("AUTHENTICATION_SUCCESS", "", &["alice-password"]);
}

/// A password that failed for one account is written even if the session of
/// another one is accepted: the guess happened.
#[test]
fn refused_password_is_reported_next_to_a_success() {
    let captured = Captured::start();
    let req = TestRequest::default().to_srv_request();

    Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS)
        .regardless()
        .defer(&req);
    authentication(&req, Some(&alice()), false, true);

    assert_eq!(
        captured.types(),
        ["AUTHENTICATION_FAILURE", "AUTHENTICATION_SUCCESS"]
    );
}

#[test]
fn busy_server_is_not_a_failure() {
    let captured = Captured::start();
    let req = TestRequest::default().to_srv_request();

    authentication(&req, None, true, true);

    let (event, _) = captured.only("AUTHENTICATION_UNAVAILABLE", "overloaded", &[]);
    assert_eq!(event.level, Level::DEBUG);
}

#[cfg(feature = "http-basic")]
mod password {
    use super::*;
    use crate::http::error::AuthError;
    use crate::http::security::crypto::NoOpPasswordEncoder;
    use crate::http::security::middleware::SecurityTransform;
    use crate::http::security::{
        Access, AuthenticatedUser, AuthorizationManager, IpAddressMatcher, MemoryAuthenticator,
        RequestMatcherAuthorizer,
    };
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service};
    use actix_web::{web, App, HttpResponse};
    use base64::prelude::*;

    fn memory() -> MemoryAuthenticator {
        MemoryAuthenticator::with_encoder(NoOpPasswordEncoder)
            .with_user(alice().roles(&["USER".into()]))
    }

    fn rules() -> RequestMatcherAuthorizer {
        AuthorizationManager::request_matcher()
            .http_basic()
            .add_matcher("/admin", Access::new().roles(vec!["ADMIN"]))
            .add_matcher("/home", Access::new().authenticated())
    }

    fn basic(username: &str, password: &str) -> String {
        let credentials = BASE64_STANDARD.encode(format!("{username}:{password}"));
        format!("Basic {credentials}")
    }

    async fn profile(user: AuthenticatedUser) -> String {
        user.get_username().to_string()
    }

    /// What the security macros answer to a user without the role.
    async fn forbidden(_: AuthenticatedUser) -> Result<HttpResponse, AuthError> {
        Err(AuthError::Forbidden)
    }

    /// Status of a request through the whole middleware.
    async fn get(transform: Transformed, path: &str, authorization: Option<String>) -> StatusCode {
        let mut req = TestRequest::with_uri(path)
            .peer_addr(PEER.parse().unwrap())
            .insert_header(("X-Forwarded-For", "203.0.113.66"));
        if let Some(value) = authorization {
            req = req.insert_header(("Authorization", value));
        }
        let app = App::new()
            .route("/profile", web::get().to(profile))
            .route("/forbidden", web::get().to(forbidden));
        let app = app.default_service(web::to(HttpResponse::Ok));
        match transform {
            Transformed::Rules => {
                let security = SecurityTransform::new()
                    .config_authenticator(memory)
                    .config_authorizer(rules);
                let app = init_service(app.wrap(security)).await;
                call_service(&app, req.to_request()).await.status()
            }
            Transformed::Methods => {
                let security = SecurityTransform::new()
                    .config_authenticator(memory)
                    .trusted_proxies([IpAddressMatcher::new("192.0.2.0/24").unwrap()])
                    .method_security_only();
                let app = init_service(app.wrap(security)).await;
                call_service(&app, req.to_request()).await.status()
            }
        }
    }

    enum Transformed {
        /// With URL rules.
        Rules,
        /// Without, behind a trusted proxy.
        Methods,
    }
    use Transformed::{Methods, Rules};

    #[actix_web::test]
    async fn wrong_password_is_a_failure_with_the_name_of_the_account() {
        let captured = Captured::start();

        let status = get(Methods, "/", Some(basic("alice", "guess-1"))).await;

        assert_eq!(status, StatusCode::OK);
        let (event, structured) =
            captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &["guess-1"]);
        assert_eq!(event.level, Level::WARN);
        assert_eq!(event.field("user"), "\"alice\"");
        assert_eq!(event.field("credential"), "password");
        assert_eq!(event.field("ip"), "192.0.2.10");
        // The address behind the trusted proxy.
        assert_eq!(event.field("client_ip"), "203.0.113.66");
        assert_eq!(event.field("method"), "GET");
        assert_eq!(event.field("path"), "\"/\"");
        assert_eq!(structured.username.as_deref(), Some("alice"));
        assert_eq!(structured.ip_address.as_deref(), Some("203.0.113.66"));
        assert_eq!(structured.path.as_deref(), Some("/"));
    }

    /// A password typed in the wrong field is not written, and the unknown
    /// name gives as many events as the known one.
    #[actix_web::test]
    async fn unknown_name_is_a_failure_without_the_name() {
        let captured = Captured::start();

        get(Methods, "/", Some(basic("hunter2", "guess-1"))).await;

        let secrets = ["hunter2", "guess-1"];
        let (event, _) = captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
        assert_eq!(event.field("unknown_user"), "true");
    }

    #[actix_web::test]
    async fn malformed_basic_header_is_a_failure() {
        let captured = Captured::start();

        get(Methods, "/", Some("Basic not-base64!".into())).await;

        let secrets = ["not-base64"];
        captured.only("AUTHENTICATION_FAILURE", "malformed_credentials", &secrets);
    }

    #[actix_web::test]
    async fn request_without_credentials_is_not_a_failure() {
        let captured = Captured::start();

        get(Methods, "/", None).await;
        let (event, structured) = captured.only("AUTHENTICATION_ANONYMOUS", "", &[]);
        assert_eq!(event.level, Level::DEBUG);
        assert_eq!(event.field("authorization_header"), "false");
        assert_eq!(structured.severity, SecurityEventSeverity::Debug);
        captured.clear();

        // A scheme no authenticator reads.
        get(Methods, "/", Some("Digest zzz".into())).await;
        let (event, _) = captured.only("AUTHENTICATION_ANONYMOUS", "", &["zzz"]);
        assert_eq!(event.field("authorization_header"), "true");
    }

    #[actix_web::test]
    async fn access_decision_is_reported_with_the_login() {
        let captured = Captured::start();
        let login = || Some(basic("alice", "alice-password"));

        assert_eq!(get(Rules, "/home", login()).await, StatusCode::OK);
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_SUCCESS", "ACCESS_GRANTED"]
        );
        assert_eq!(captured.all()[1].level, Level::DEBUG);
        captured.clear();

        assert_eq!(get(Rules, "/admin", login()).await, StatusCode::FORBIDDEN);
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_SUCCESS", "ACCESS_DENIED"]
        );
        let denied = &captured.all()[1];
        assert_eq!(denied.level, Level::WARN);
        assert_eq!(denied.field("reason"), "url_rule");
        assert_eq!(denied.field("user"), "\"alice\"");
        assert_eq!(denied.field("required_roles"), "[\"ADMIN\"]");
        captured.assert_without(&["alice-password", "203.0.113.66"]);
        captured.clear();

        assert_eq!(get(Rules, "/home", None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_ANONYMOUS", "AUTHENTICATION_REQUIRED"]
        );
    }

    #[actix_web::test]
    async fn refusal_of_a_handler_is_reported() {
        let captured = Captured::start();

        let status = get(Methods, "/profile", None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_ANONYMOUS", "AUTHENTICATION_REQUIRED"]
        );
        assert_eq!(captured.all()[1].field("reason"), "method_security");
        captured.clear();

        let login = Some(basic("alice", "alice-password"));
        let status = get(Methods, "/forbidden", login).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_SUCCESS", "ACCESS_DENIED"]
        );
        let denied = &captured.all()[1];
        assert_eq!(denied.field("reason"), "method_security");
        assert_eq!(denied.field("user"), "\"alice\"");
    }

    #[actix_web::test]
    async fn rejected_path_is_reported_with_the_client() {
        let captured = Captured::start();

        let status = get(Methods, "/admin%2fusers", None).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let reason = "forbidden_encoded_sequence";
        let (event, _) = captured.only("FIREWALL_REJECTED", reason, &[]);
        assert_eq!(event.level, Level::WARN);
        assert_eq!(event.field("path"), "\"/admin%2fusers\"");
        assert_eq!(event.field("client_ip"), "203.0.113.66");
    }

    /// Called by a login handler: no middleware reports for it.
    #[actix_web::test]
    async fn login_handler_gets_its_events_too() {
        let captured = Captured::start();
        let address = Some("203.0.113.9".parse().unwrap());
        let memory = memory();

        for (username, password) in [("alice", "guess-1"), ("hunter2", "guess-1")] {
            let user = memory.authenticate_from(username, password, address).await;
            assert!(user.unwrap().is_none());
            let secrets = ["guess-1", "hunter2"];
            let (event, _) = captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
            assert_eq!(event.field("client_ip"), "203.0.113.9");
            captured.clear();
        }

        let user = memory.authenticate_from("alice", "alice-password", address);
        assert!(user.await.unwrap().is_some());
        captured.only("AUTHENTICATION_SUCCESS", "", &["alice-password"]);
    }

    #[cfg(feature = "account-lock")]
    #[actix_web::test]
    async fn locked_account_has_its_own_reason() {
        use crate::http::security::{AccountLockManager, LockConfig};

        let captured = Captured::start();
        let locks = AccountLockManager::new(LockConfig::new().max_attempts(1));
        let memory = memory().login_attempt_guard(locks);

        for _ in 0..2 {
            let user = memory.authenticate("alice", "guess-1").await;
            assert!(user.unwrap().is_none());
        }
        let user = memory.authenticate("alice", "alice-password").await;
        assert!(user.unwrap().is_none());

        captured.assert_without(&["guess-1", "alice-password"]);
        let events = captured.all();
        let seen: Vec<_> = events
            .iter()
            .map(|event| (event.field("event_type"), event.field("reason")))
            .collect();
        assert_eq!(
            seen,
            [
                ("ACCOUNT_LOCKED", ""),
                ("AUTHENTICATION_FAILURE", "bad_credentials"),
                ("AUTHENTICATION_FAILURE", "account_locked"),
                ("AUTHENTICATION_FAILURE", "account_locked"),
            ]
        );
    }

    #[cfg(feature = "user-details")]
    mod user_details {
        use super::*;
        use crate::http::security::user_details::{
            InMemoryUserDetailsService, UserDetailsAuthenticator, UserDetailsError,
            UserDetailsService,
        };
        use crate::http::security::AsyncAuthenticator;
        use async_trait::async_trait;

        #[actix_web::test]
        async fn refused_password_is_reported_once_by_each_way_in() {
            let captured = Captured::start();
            let service = InMemoryUserDetailsService::with_encoder(NoOpPasswordEncoder);
            service.add_user(alice()).await;
            let authenticator = UserDetailsAuthenticator::new(service, NoOpPasswordEncoder);

            for (username, unknown) in [("alice", ""), ("hunter2", "true")] {
                assert!(authenticator
                    .authenticate(username, "guess-1")
                    .await
                    .is_err());
                let secrets = ["guess-1", "hunter2"];
                let (event, _) =
                    captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
                assert_eq!(event.field("unknown_user"), unknown);
                captured.clear();

                let req = TestRequest::default()
                    .insert_header(("Authorization", basic(username, "guess-1")))
                    .to_srv_request();
                assert!(authenticator.authenticate_request(&req).await.is_none());
                authentication(&req, None, false, true);
                let (event, _) =
                    captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
                assert_eq!(event.field("unknown_user"), unknown);
                captured.clear();
            }
        }

        #[derive(Clone)]
        struct Refusing(fn() -> UserDetailsError);

        #[async_trait]
        impl UserDetailsService for Refusing {
            async fn load_user_by_username(
                &self,
                _: &str,
            ) -> Result<Option<User>, UserDetailsError> {
                Err((self.0)())
            }
        }

        #[actix_web::test]
        async fn error_of_the_store_is_a_failure_or_an_outage() {
            let captured = Captured::start();
            let check = |error| async move {
                let authenticator =
                    UserDetailsAuthenticator::new(Refusing(error), NoOpPasswordEncoder);
                assert!(authenticator
                    .authenticate("alice", "guess-1")
                    .await
                    .is_err());
            };

            check(|| UserDetailsError::AccountDisabled).await;
            let (event, _) =
                captured.only("AUTHENTICATION_FAILURE", "account_disabled", &["guess-1"]);
            assert_eq!(event.field("user"), "\"alice\"");
            captured.clear();

            // Nothing tells whether the name is one.
            check(|| UserDetailsError::StorageError("connection refused".into())).await;
            let (event, structured) =
                captured.only("AUTHENTICATION_BACKEND_ERROR", "", &["guess-1", "alice"]);
            assert_eq!(
                event.field("error"),
                "\"Storage error: connection refused\""
            );
            assert_eq!(
                structured.error.as_deref(),
                Some("Storage error: connection refused")
            );
        }
    }

    #[cfg(feature = "jwt")]
    mod delegates {
        use super::*;
        use crate::http::security::jwt::{Claims, JwtAuthenticator, JwtConfig};
        use crate::http::security::{AsyncAuthenticator, DelegatingAuthenticator};

        const SECRET: &str = "a-secret-long-enough-for-hs256-tokens";
        const OTHER: &str = "another-secret-long-enough-for-hs256!";

        fn jwt(secret: &str) -> JwtAuthenticator {
            JwtAuthenticator::new(JwtConfig::new(secret))
        }

        async fn authenticate(token: &str) -> Option<User> {
            let authenticator = DelegatingAuthenticator::new()
                .add_authenticator(jwt(OTHER))
                .add_authenticator(jwt(SECRET));
            let req = TestRequest::default()
                .insert_header(("Authorization", format!("Bearer {token}")))
                .to_srv_request();
            let user = authenticator.authenticate_request(&req).await;
            authentication(&req, user.as_ref(), false, true);
            user
        }

        #[actix_web::test]
        async fn token_one_delegate_accepts_is_no_failure() {
            let captured = Captured::start();
            let token = jwt(SECRET).generate_token(&alice()).unwrap();

            assert!(authenticate(&token).await.is_some());

            captured.only("AUTHENTICATION_SUCCESS", "", &[&token]);
        }

        #[actix_web::test]
        async fn token_every_delegate_refuses_is_one_failure() {
            let captured = Captured::start();
            let mut claims = Claims::new("alice", 3600);
            claims.exp = 1;
            let token = jwt(SECRET).generate_token_with_claims(&claims).unwrap();

            assert!(authenticate(&token).await.is_none());

            let secrets = [token.as_str(), "alice"];
            captured.only("AUTHENTICATION_FAILURE", "expired_token", &secrets);
        }
    }
}

#[cfg(feature = "jwt")]
#[test]
fn refused_jwt() {
    use crate::http::security::jwt::{JwtConfig, JwtTokenService};

    let captured = Captured::start();
    let service = JwtTokenService::new(JwtConfig::new("a-secret-long-enough-for-hs256-tokens"));
    let pair = service.generate_token_pair(&alice()).unwrap();
    let refresh = pair.refresh_token.as_deref().unwrap();
    assert!(captured.all().is_empty());

    assert!(service
        .refresh_tokens_for("garbage-token", &alice())
        .is_err());
    let (event, _) = captured.only("AUTHENTICATION_FAILURE", "invalid_token", &["garbage"]);
    assert_eq!(event.field("credential"), "refresh_token");
    captured.clear();

    let access = pair.access_token.as_str();
    assert!(service.validate_refresh_token(access).is_err());
    captured.only("AUTHENTICATION_FAILURE", "wrong_token_type", &[access]);
    captured.clear();

    let bob = User::with_encoded_password("bob", String::new());
    assert!(service.refresh_tokens_for(refresh, &bob).is_err());
    let (event, _) = captured.only("AUTHENTICATION_FAILURE", "subject_mismatch", &[refresh]);
    assert_eq!(event.field("user"), "\"alice\"");
    captured.clear();

    assert!(service.refresh_tokens_for(refresh, &alice()).is_ok());
    assert!(captured.all().is_empty());
}

#[cfg(feature = "api-key")]
#[actix_web::test]
async fn refused_api_key() {
    use crate::http::security::api_key::{ApiKey, ApiKeyAuthenticator, InMemoryApiKeyRepository};
    use crate::http::security::Authenticator;
    use std::time::{Duration, SystemTime};

    let captured = Captured::start();
    let repository = InMemoryApiKeyRepository::new()
        .with_key(ApiKey::new("key-valid").name("service"))
        .with_key(ApiKey::new("key-disabled").enabled(false))
        .with_key(
            ApiKey::new("key-expired").expires_at(SystemTime::now() - Duration::from_secs(1)),
        );
    let authenticator = ApiKeyAuthenticator::new(repository);

    for (key, reason) in [
        ("key-wrong", "invalid_api_key"),
        ("key-disabled", "disabled_api_key"),
        ("key-expired", "expired_api_key"),
    ] {
        let req = TestRequest::default()
            .insert_header(("X-API-Key", key))
            .to_srv_request();
        assert!(authenticator.get_user(&req).is_none());
        authentication(&req, None, false, true);
        let (event, _) = captured.only("AUTHENTICATION_FAILURE", reason, &[key]);
        assert_eq!(event.field("credential"), "api_key");
        captured.clear();
    }

    let req = TestRequest::default()
        .insert_header(("X-API-Key", "key-valid"))
        .to_srv_request();
    let user = authenticator.get_user(&req);
    authentication(&req, user.as_ref(), false, true);
    captured.only("AUTHENTICATION_SUCCESS", "", &["key-valid"]);
}

#[cfg(feature = "session")]
mod session {
    use super::*;
    use crate::http::security::session::{
        ConcurrentSessionControl, InMemorySessionRegistry, SessionAuthenticator, SessionConfig,
    };
    use crate::http::security::Authenticator;
    use actix_session::SessionExt;
    use std::sync::Arc;
    use std::time::Duration;

    fn control() -> ConcurrentSessionControl {
        ConcurrentSessionControl::new(Arc::new(InMemorySessionRegistry::new())).maximum_sessions(1)
    }

    #[actix_web::test]
    async fn login_and_logout() {
        let captured = Captured::start();
        let config = SessionConfig::new();
        let nobody = TestRequest::default().to_srv_request().get_session();
        SessionAuthenticator::logout(&nobody, &config);
        assert!(captured.all().is_empty());

        let session = TestRequest::default().to_srv_request().get_session();
        SessionAuthenticator::login(&session, &alice(), &config).unwrap();
        let (event, _) = captured.only("SESSION_CREATED", "", &["alice-password"]);
        assert_eq!(event.field("user"), "\"alice\"");
        captured.clear();

        SessionAuthenticator::logout(&session, &config);
        let (event, _) = captured.only("LOGOUT", "", &[]);
        assert_eq!(event.field("user"), "\"alice\"");
    }

    #[actix_web::test]
    async fn session_past_its_lifetime() {
        let captured = Captured::start();
        let millisecond = Duration::from_millis(1);
        for (config, reason) in [
            (
                SessionConfig::new().idle_timeout(millisecond),
                "idle_timeout",
            ),
            (
                SessionConfig::new().max_lifetime(millisecond),
                "max_lifetime",
            ),
        ] {
            let req = TestRequest::default().to_srv_request();
            SessionAuthenticator::login(&req.get_session(), &alice(), &config).unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            captured.clear();

            let authenticator = SessionAuthenticator::new(config);
            assert!(authenticator.get_user(&req).is_none());
            authentication(&req, None, false, true);
            let (event, _) = captured.only("SESSION_EXPIRED", reason, &[]);
            assert_eq!(event.level, Level::INFO);
            assert_eq!(event.field("user"), "\"alice\"");
            captured.clear();

            // The session is gone: nothing more to say about it.
            assert!(authenticator.get_user(&req).is_none());
            authentication(&req, None, false, true);
            captured.only("AUTHENTICATION_ANONYMOUS", "", &[]);
            captured.clear();
        }
    }

    #[actix_web::test]
    async fn session_replaced_by_a_newer_one() {
        let captured = Captured::start();
        let config = SessionConfig::new().concurrent_sessions(control());
        let first = TestRequest::default().to_srv_request().get_session();
        let second = TestRequest::default().to_srv_request().get_session();
        SessionAuthenticator::login(&first, &alice(), &config).unwrap();
        SessionAuthenticator::login(&second, &alice(), &config).unwrap();
        captured.clear();

        assert!(SessionAuthenticator::get_session_user(&second, &config).is_some());
        assert!(captured.all().is_empty());

        assert!(SessionAuthenticator::get_session_user(&first, &config).is_none());
        captured.only("SESSION_EXPIRED", "not_in_registry", &[]);
    }

    #[actix_web::test]
    async fn login_over_the_session_limit() {
        let captured = Captured::start();
        let control = control().max_sessions_prevents_login(true);
        let config = SessionConfig::new().concurrent_sessions(control);
        let first = TestRequest::default().to_srv_request().get_session();
        let second = TestRequest::default().to_srv_request().get_session();
        SessionAuthenticator::login(&first, &alice(), &config).unwrap();
        captured.clear();

        assert!(SessionAuthenticator::login(&second, &alice(), &config).is_err());

        let (event, _) = captured.only("AUTHENTICATION_FAILURE", "session_limit", &[]);
        assert_eq!(event.field("user"), "\"alice\"");
    }

    #[cfg(feature = "form-login")]
    #[actix_web::test]
    async fn form_login() {
        use crate::http::security::form_login::{FormLoginConfig, FormLoginService};
        use crate::http::security::session::CredentialAuthenticator;

        #[derive(Clone)]
        struct Fixed;

        impl CredentialAuthenticator for Fixed {
            fn authenticate(&self, _: &str, password: &str) -> Option<User> {
                (password == "alice-password").then(alice)
            }
        }

        let captured = Captured::start();
        let service = FormLoginService::new(Fixed, FormLoginConfig::new(), SessionConfig::new());
        let req = TestRequest::with_uri("/login").to_http_request();

        service.attempt_authentication(&req, "hunter2", "guess-1");
        let secrets = ["hunter2", "guess-1"];
        let (event, _) = captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
        assert_eq!(event.field("path"), "\"/login\"");
        captured.clear();

        service.attempt_authentication(&req, "alice", "alice-password");
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_SUCCESS", "SESSION_CREATED"]
        );
        captured.assert_without(&["alice-password"]);
    }

    #[cfg(feature = "csrf")]
    #[actix_web::test]
    async fn refused_csrf_token() {
        use crate::http::security::csrf::{CsrfConfig, CsrfProtection};
        use actix_web::cookie::Key;
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service};
        use actix_web::{web, App, HttpResponse};

        let captured = Captured::start();
        let sessions = actix_session::SessionMiddleware::new(
            actix_session::storage::CookieSessionStore::default(),
            Key::generate(),
        );
        let app = init_service(
            App::new()
                .wrap(CsrfProtection::new(CsrfConfig::new()))
                .wrap(sessions)
                .default_service(web::to(HttpResponse::Ok)),
        )
        .await;

        let req = TestRequest::post().uri("/transfer").to_request();
        assert_eq!(
            call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
        let (event, _) = captured.only("CSRF_TOKEN_MISSING", "token_missing", &[]);
        assert_eq!(event.level, Level::WARN);
        assert_eq!(event.field("path"), "\"/transfer\"");
        captured.clear();

        let req = TestRequest::post()
            .uri("/transfer")
            .insert_header(("X-CSRF-TOKEN", "wrong-token"))
            .to_request();
        assert_eq!(
            call_service(&app, req).await.status(),
            StatusCode::FORBIDDEN
        );
        captured.only("CSRF_VALIDATION_FAILED", "token_mismatch", &["wrong-token"]);
        captured.clear();

        let req = TestRequest::get().uri("/").to_request();
        assert_eq!(call_service(&app, req).await.status(), StatusCode::OK);
        assert!(captured.all().is_empty());
    }

    #[cfg(feature = "remember-me")]
    #[test]
    fn refused_remember_me_cookie() {
        use crate::http::security::remember_me::{
            RememberMeConfig, RememberMeServices, RememberMeToken,
        };

        const KEY: &str = "a-remember-me-key-that-is-long-enough";
        let captured = Captured::start();
        let services = RememberMeServices::new(RememberMeConfig::new(KEY));
        let known = |name: &str| (name == "alice").then(alice);
        let token = |name: &str, password: &str| {
            RememberMeToken::new(name, Duration::from_secs(60), KEY, password)
        };
        let mut expired = token("alice", "alice-password");
        expired.expiry = 1;

        for (cookie, reason) in [
            ("not a token".to_string(), "malformed_credentials"),
            (token("hunter2", "alice-password").encode(), "invalid_token"),
            (token("alice", "old-password").encode(), "invalid_token"),
            (expired.encode(), "expired_token"),
        ] {
            assert!(services.auto_login(&cookie, known).is_none());
            let secrets = [cookie.as_str(), "hunter2", "alice-password"];
            let (event, _) = captured.only("AUTHENTICATION_FAILURE", reason, &secrets);
            assert_eq!(event.field("credential"), "remember_me");
            captured.clear();
        }

        let cookie = token("alice", "alice-password").encode();
        assert!(services.auto_login(&cookie, known).is_some());
        captured.only("AUTHENTICATION_SUCCESS", "", &[&cookie, "alice-password"]);
    }
}

#[cfg(feature = "rate-limit")]
#[actix_web::test]
async fn exceeded_rate_limit() {
    use crate::http::security::rate_limit::{KeyExtractor, RateLimitConfig, RateLimiter};
    use crate::http::security::IpAddressMatcher;
    use actix_web::test::{init_service, try_call_service};
    use actix_web::{web, App, HttpResponse};

    async fn exceed(limiter: RateLimiter) {
        let app = init_service(
            App::new()
                .wrap(limiter)
                .default_service(web::to(HttpResponse::Ok)),
        )
        .await;
        for _ in 0..2 {
            let req = TestRequest::with_uri("/login")
                .peer_addr(PEER.parse().unwrap())
                .insert_header(("X-Forwarded-For", "203.0.113.66"))
                .insert_header(("X-Client-Key", "client-secret"))
                .to_request();
            let _ = try_call_service(&app, req).await;
        }
    }

    let captured = Captured::start();
    let config = RateLimitConfig::new()
        .max_requests(1)
        .key_extractor(KeyExtractor::Header("X-Client-Key".into()));
    // Deprecated way to read the header for the key: the event does not.
    exceed(RateLimiter::new(config.clone())).await;
    let secrets = ["client-secret", "203.0.113.66"];
    let (event, structured) = captured.only("RATE_LIMIT_EXCEEDED", "", &secrets);
    assert_eq!(event.level, Level::INFO);
    assert_eq!(event.field("client_ip"), "192.0.2.10");
    assert!(event.field("retry_after").parse::<u64>().is_ok());
    assert_eq!(structured.severity, SecurityEventSeverity::Error);
    captured.clear();

    let proxies = [IpAddressMatcher::new("192.0.2.0/24").unwrap()];
    exceed(RateLimiter::new(config).trusted_proxies(proxies)).await;
    let (event, _) = captured.only("RATE_LIMIT_EXCEEDED", "", &["client-secret"]);
    assert_eq!(event.field("ip"), "192.0.2.10");
    assert_eq!(event.field("client_ip"), "203.0.113.66");
}

#[cfg(feature = "ldap")]
mod ldap {
    use super::*;
    use crate::http::security::ldap::{LdapAuthenticator, LdapConfig, MockLdapClient};
    use std::collections::HashMap;

    fn directory() -> LdapAuthenticator {
        let client = MockLdapClient::new();
        client.add_user("alice", "alice-password", HashMap::new(), Vec::new());
        let config = LdapConfig::new("ldaps://ldap.example.com").base_dn("dc=example,dc=com");
        LdapAuthenticator::new(config, client).unwrap()
    }

    #[actix_web::test]
    async fn refused_ldap_login() {
        let captured = Captured::start();
        let directory = directory();

        // The directory does not tell a wrong password from a wrong name.
        for username in ["alice", "hunter2"] {
            assert!(directory.authenticate(username, "guess-1").await.is_err());
            let secrets = ["guess-1", "alice", "hunter2"];
            captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &secrets);
            captured.clear();
        }

        assert!(directory
            .authenticate("alice", "alice-password")
            .await
            .is_ok());
        let (event, _) = captured.only("AUTHENTICATION_SUCCESS", "", &["alice-password"]);
        assert_eq!(event.field("user"), "\"alice\"");
    }

    #[cfg(feature = "http-basic")]
    #[actix_web::test]
    async fn refused_ldap_login_of_a_request() {
        use crate::http::security::AsyncAuthenticator;
        use base64::prelude::*;

        let captured = Captured::start();
        let credentials = BASE64_STANDARD.encode("alice:guess-1");
        let req = TestRequest::default()
            .insert_header(("Authorization", format!("Basic {credentials}")))
            .to_srv_request();

        assert!(directory().authenticate_request(&req).await.is_none());
        authentication(&req, None, false, true);

        captured.only("AUTHENTICATION_FAILURE", "bad_credentials", &["guess-1"]);
    }
}

#[cfg(feature = "websocket")]
#[test]
fn refused_websocket_handshake() {
    use crate::http::security::websocket::{
        OriginValidator, WebSocketSecurityConfig, WebSocketUser,
    };
    use actix_web::HttpMessage;

    let captured = Captured::start();
    let origins = || OriginValidator::new(&["https://app.example.com"]);
    let request = |origin: Option<&str>, user: Option<User>| {
        let mut req = TestRequest::with_uri("/ws");
        if let Some(origin) = origin {
            req = req.insert_header(("Origin", origin));
        }
        let req = req.to_http_request();
        if let Some(user) = user {
            req.extensions_mut().insert(user);
        }
        req
    };
    let config = WebSocketSecurityConfig::new()
        .origin_validator(origins())
        .require_authentication(true)
        .required_roles(vec!["CHAT".into()]);
    let app = Some("https://app.example.com");

    let req = request(Some("https://evil.example.com"), Some(alice()));
    assert!(config.validate_upgrade(&req).is_err());
    let (event, _) = captured.only("WEBSOCKET_ORIGIN_REJECTED", "origin_not_allowed", &[]);
    assert_eq!(event.field("origin"), "\"https://evil.example.com\"");
    assert_eq!(event.field("user"), "\"alice\"");
    captured.clear();

    assert!(config.validate_upgrade(&request(None, None)).is_err());
    captured.only("WEBSOCKET_ORIGIN_REJECTED", "origin_missing", &[]);
    captured.clear();

    assert!(config.validate_upgrade(&request(app, None)).is_err());
    let (event, _) = captured.only("AUTHENTICATION_REQUIRED", "websocket", &[]);
    assert_eq!(event.level, Level::DEBUG);
    captured.clear();

    assert!(config
        .validate_upgrade(&request(app, Some(alice())))
        .is_err());
    let (event, _) = captured.only("ACCESS_DENIED", "websocket", &["alice-password"]);
    assert_eq!(event.field("required_roles"), "[\"CHAT\"]");
    captured.clear();

    let user = WebSocketUser::extract_with_origin(&request(app, Some(alice())), &origins());
    assert!(captured.all().is_empty());
    assert!(user.unwrap().require_authority("chat:write").is_err());
    let (event, _) = captured.only("ACCESS_DENIED", "websocket", &[]);
    assert_eq!(event.field("required_authorities"), "[\"chat:write\"]");
}
