//! Integration tests for the session_auth example.
//!
//! These tests verify session-based authentication and session fixation protection.

use actix_security::http::security::{
    Argon2PasswordEncoder, PasswordEncoder, SessionAuthenticator, SessionConfig,
    SessionFixationStrategy, User,
};
use actix_security_examples::TestUsers;
use actix_session::storage::CookieSessionStore;
use actix_session::{Session, SessionMiddleware};
use actix_web::cookie::{Cookie, Key};
use actix_web::dev::ServiceResponse;
use actix_web::http::StatusCode;
use actix_web::{test, web, App, HttpResponse};
use std::sync::Arc;

/// Application state for tests.
struct TestAppState {
    users: Vec<User>,
    encoder: Argon2PasswordEncoder,
    session_config: SessionConfig,
}

#[actix_web::test]
async fn test_unauthenticated_dashboard_returns_401() {
    let test_users = TestUsers::new();
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let state = Arc::new(TestAppState {
        users: test_users.authenticated(),
        encoder: test_users.encoder,
        session_config,
    });

    let secret_key = Key::generate();

    let app = test::init_service(
        App::new()
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(state.clone()))
            .route(
                "/dashboard",
                web::get().to(
                    |session: Session, data: web::Data<Arc<TestAppState>>| async move {
                        match SessionAuthenticator::get_session_user(&session, &data.session_config)
                        {
                            Some(user) => HttpResponse::Ok().json(serde_json::json!({
                                "username": user.get_username()
                            })),
                            None => HttpResponse::Unauthorized().json(serde_json::json!({
                                "error": "Not authenticated"
                            })),
                        }
                    },
                ),
            ),
    )
    .await;

    let req = test::TestRequest::get().uri("/dashboard").to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn test_login_with_valid_credentials() {
    let test_users = TestUsers::new();
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let state = Arc::new(TestAppState {
        users: test_users.authenticated(),
        encoder: test_users.encoder,
        session_config,
    });

    let secret_key = Key::generate();

    let app = test::init_service(
        App::new()
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(state.clone()))
            .route(
                "/login",
                web::post().to(
                    |session: Session,
                     data: web::Data<Arc<TestAppState>>,
                     body: web::Json<serde_json::Value>| async move {
                        let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
                        let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");

                        let user = data.users.iter().find(|u| u.get_username() == username);

                        match user {
                            Some(user) if data.encoder.matches(password, user.get_password()) => {
                                match SessionAuthenticator::login(
                                    &session,
                                    user,
                                    &data.session_config,
                                ) {
                                    Ok(()) => HttpResponse::Ok().json(serde_json::json!({
                                        "message": "Login successful"
                                    })),
                                    Err(e) => HttpResponse::InternalServerError()
                                        .body(format!("Session error: {}", e)),
                                }
                            }
                            _ => HttpResponse::Unauthorized().json(serde_json::json!({
                                "error": "Invalid credentials"
                            })),
                        }
                    },
                ),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/login")
        .insert_header(("Content-Type", "application/json"))
        .set_json(serde_json::json!({
            "username": "admin",
            "password": "admin"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
}

#[actix_web::test]
async fn test_login_with_invalid_credentials() {
    let test_users = TestUsers::new();
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let state = Arc::new(TestAppState {
        users: test_users.authenticated(),
        encoder: test_users.encoder,
        session_config,
    });

    let secret_key = Key::generate();

    let app = test::init_service(
        App::new()
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), secret_key.clone())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(state.clone()))
            .route(
                "/login",
                web::post().to(
                    |session: Session,
                     data: web::Data<Arc<TestAppState>>,
                     body: web::Json<serde_json::Value>| async move {
                        let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
                        let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");

                        let user = data.users.iter().find(|u| u.get_username() == username);

                        match user {
                            Some(user) if data.encoder.matches(password, user.get_password()) => {
                                match SessionAuthenticator::login(
                                    &session,
                                    user,
                                    &data.session_config,
                                ) {
                                    Ok(()) => HttpResponse::Ok().json(serde_json::json!({
                                        "message": "Login successful"
                                    })),
                                    Err(e) => HttpResponse::InternalServerError()
                                        .body(format!("Session error: {}", e)),
                                }
                            }
                            _ => HttpResponse::Unauthorized().json(serde_json::json!({
                                "error": "Invalid credentials"
                            })),
                        }
                    },
                ),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/login")
        .insert_header(("Content-Type", "application/json"))
        .set_json(serde_json::json!({
            "username": "admin",
            "password": "wrong"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn test_session_fixation_strategy_config() {
    // Test that different session fixation strategies can be configured
    let config_migrate = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::MigrateSession);

    let config_new = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::NewSession);

    let config_none = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(SessionFixationStrategy::None);

    // Verify configurations are correctly set
    assert_eq!(
        config_migrate.get_fixation_strategy(),
        SessionFixationStrategy::MigrateSession
    );
    assert_eq!(
        config_new.get_fixation_strategy(),
        SessionFixationStrategy::NewSession
    );
    assert_eq!(
        config_none.get_fixation_strategy(),
        SessionFixationStrategy::None
    );
}

#[actix_web::test]
async fn test_password_verification() {
    let users = TestUsers::new();

    // Verify admin password
    assert!(users.encoder.matches("admin", users.admin.get_password()));

    // Verify user password
    assert!(users.encoder.matches("user", users.user.get_password()));

    // Wrong password should fail
    assert!(!users.encoder.matches("wrong", users.admin.get_password()));
}

fn session_cookie<B>(resp: &ServiceResponse<B>) -> Option<Cookie<'static>> {
    resp.response()
        .cookies()
        .find(|c| c.name() == "id")
        .map(|c| c.into_owned())
}

/// Login then read the dashboard with the returned cookie, for a given fixation strategy.
async fn login_and_read_dashboard(strategy: SessionFixationStrategy) {
    let test_users = TestUsers::new();
    let session_config = SessionConfig::new()
        .user_key("user")
        .fixation_strategy(strategy);

    let state = Arc::new(TestAppState {
        users: test_users.authenticated(),
        encoder: test_users.encoder,
        session_config,
    });

    let app = test::init_service(
        App::new()
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), Key::generate())
                    .cookie_secure(false)
                    .build(),
            )
            .app_data(web::Data::new(state.clone()))
            .route(
                "/login",
                web::post().to(
                    |session: Session,
                     data: web::Data<Arc<TestAppState>>,
                     body: web::Json<serde_json::Value>| async move {
                        let username = body.get("username").and_then(|v| v.as_str()).unwrap_or("");
                        let password = body.get("password").and_then(|v| v.as_str()).unwrap_or("");
                        let user = data.users.iter().find(|u| u.get_username() == username);
                        match user {
                            Some(user) if data.encoder.matches(password, user.get_password()) => {
                                match SessionAuthenticator::login(
                                    &session,
                                    user,
                                    &data.session_config,
                                ) {
                                    Ok(()) => HttpResponse::Ok().finish(),
                                    Err(_) => HttpResponse::InternalServerError().finish(),
                                }
                            }
                            _ => HttpResponse::Unauthorized().finish(),
                        }
                    },
                ),
            )
            .route(
                "/dashboard",
                web::get().to(
                    |session: Session, data: web::Data<Arc<TestAppState>>| async move {
                        match SessionAuthenticator::get_session_user(&session, &data.session_config)
                        {
                            Some(user) => HttpResponse::Ok().body(user.get_username().to_string()),
                            None => HttpResponse::Unauthorized().finish(),
                        }
                    },
                ),
            )
            .route(
                "/logout",
                web::post().to(
                    |session: Session, data: web::Data<Arc<TestAppState>>| async move {
                        SessionAuthenticator::logout(&session, &data.session_config);
                        HttpResponse::Ok().finish()
                    },
                ),
            ),
    )
    .await;

    let req = test::TestRequest::post()
        .uri("/login")
        .set_json(serde_json::json!({"username": "admin", "password": "admin"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = session_cookie(&resp).expect("session cookie after login");

    let req = test::TestRequest::get()
        .uri("/dashboard")
        .cookie(cookie.clone())
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK, "strategy {:?}", strategy);
    assert_eq!(test::read_body(resp).await, "admin");

    let req = test::TestRequest::post()
        .uri("/logout")
        .cookie(cookie)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let removed = session_cookie(&resp).expect("session removal cookie");
    assert_eq!(removed.value(), "");
}

#[actix_web::test]
async fn test_login_stores_user_with_migrate_session() {
    login_and_read_dashboard(SessionFixationStrategy::MigrateSession).await;
}

#[actix_web::test]
async fn test_login_stores_user_with_new_session() {
    login_and_read_dashboard(SessionFixationStrategy::NewSession).await;
}

#[actix_web::test]
async fn test_login_stores_user_with_no_fixation_protection() {
    login_and_read_dashboard(SessionFixationStrategy::None).await;
}

// =============================================================================
// The example itself
// =============================================================================

#[path = "../src/session_auth/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

async fn example_login(
    client: &reqwest::Client,
    url: &str,
    username: &str,
    password: &str,
) -> reqwest::Response {
    client
        .post(format!("{url}/login"))
        .json(&serde_json::json!({ "username": username, "password": password }))
        .send()
        .await
        .unwrap()
}

#[actix_web::test]
async fn example_refuses_a_request_without_a_session() {
    let url = support::start(example::run);
    let client = support::browser();

    for path in ["/dashboard", "/admin"] {
        let response = support::get(&client, format!("{url}{path}")).await;
        assert_eq!(response.status(), 401, "{path}");
    }
}

#[actix_web::test]
async fn example_gives_one_answer_to_a_wrong_password_and_an_unknown_user() {
    let url = support::start(example::run);
    let client = support::browser();

    let mut answers = Vec::new();
    for (username, password) in [("admin", "wrong"), ("nobody", "admin")] {
        let response = example_login(&client, &url, username, password).await;
        assert_eq!(response.status(), 401);
        answers.push(response.text().await.unwrap());
    }
    assert_eq!(answers[0], answers[1]);

    let response = support::get(&client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 401);
}

#[actix_web::test]
async fn example_session_opens_what_its_roles_allow_until_the_logout() {
    let url = support::start(example::run);
    let client = support::browser();

    let response = example_login(&client, &url, "user", "user").await;
    assert_eq!(response.status(), 200);
    let response = support::get(&client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 200);
    let response = support::get(&client, format!("{url}/admin")).await;
    assert_eq!(response.status(), 403);

    let response = client.post(format!("{url}/logout")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let response = support::get(&client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 401);
}

#[actix_web::test]
async fn example_sets_the_timeouts_it_announces() {
    let minutes = |n: u64| Some(std::time::Duration::from_secs(n * 60));
    assert_eq!(example::SESSION_CONFIG.get_idle_timeout(), minutes(30));
    assert_eq!(example::SESSION_CONFIG.get_max_lifetime(), minutes(12 * 60));
}
