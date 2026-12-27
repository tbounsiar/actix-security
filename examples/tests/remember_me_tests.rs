//! Integration tests for remember-me authentication.
//!
//! These tests verify the remember-me token creation, validation, and cookie handling.

use actix_security::http::security::{RememberMeConfig, RememberMeServices, User};
use std::time::Duration;

#[path = "../src/remember_me/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

const KEY: &str = "an-example-remember-me-key-of-32-bytes!";
const OTHER_KEY: &str = "another-remember-me-key-of-32-bytes!!";

fn users() -> Vec<User> {
    vec![
        User::new("alice".to_string(), "alice-hash".to_string()).roles(&["USER".into()]),
        User::new("bob".to_string(), "bob-hash".to_string()),
    ]
}

fn lookup(username: &str) -> Option<User> {
    users().into_iter().find(|u| u.get_username() == username)
}

#[test]
fn test_remember_me_config_builder() {
    let config = RememberMeConfig::new(KEY)
        .token_validity_days(30)
        .cookie_name("app-remember-me")
        .cookie_secure(true)
        .cookie_http_only(true)
        .parameter_name("remember");

    assert_eq!(
        config.get_token_validity(),
        Duration::from_secs(30 * 24 * 60 * 60)
    );
    assert_eq!(config.get_cookie_name(), "app-remember-me");
    assert_eq!(config.get_parameter_name(), "remember");
}

#[test]
#[should_panic(expected = "at least 32 bytes")]
fn test_remember_me_short_key_rejected() {
    let _ = RememberMeConfig::new("secret");
}

#[test]
fn test_remember_me_config_validity_seconds() {
    let config = RememberMeConfig::new(KEY).token_validity_seconds(7200);

    assert_eq!(config.get_token_validity(), Duration::from_secs(7200));
}

#[test]
fn test_remember_me_always_remember() {
    let config_default = RememberMeConfig::new(KEY);
    assert!(!config_default.is_always_remember());

    let config_always = RememberMeConfig::new(KEY).always_remember(true);
    assert!(config_always.is_always_remember());
}

#[test]
fn test_remember_me_login_creates_valid_cookie() {
    let config = RememberMeConfig::new(KEY)
        .token_validity_days(7)
        .cookie_secure(false);

    let services = RememberMeServices::new(config);
    let cookie = services.login_success(&lookup("alice").unwrap());

    assert_eq!(cookie.name(), "remember-me");
    assert!(!cookie.value().is_empty());

    let user = services.auto_login(cookie.value(), lookup).unwrap();
    assert_eq!(user.get_username(), "alice");
    assert!(user.has_role("USER"));
}

#[test]
fn test_remember_me_logout_clears_cookie() {
    let config = RememberMeConfig::new(KEY).cookie_name("my-remember-me");

    let services = RememberMeServices::new(config);
    let logout_cookie = services.logout();

    assert_eq!(logout_cookie.name(), "my-remember-me");
    assert_eq!(logout_cookie.value(), "");
}

#[test]
fn test_remember_me_invalid_tokens_rejected() {
    let config = RememberMeConfig::new(KEY);
    let services = RememberMeServices::new(config);

    assert!(services.auto_login("", lookup).is_none());
    assert!(services
        .auto_login("random-invalid-string", lookup)
        .is_none());

    let invalid_base64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "not:a:valid:token:format",
    );
    assert!(services.auto_login(&invalid_base64, lookup).is_none());
}

#[test]
fn test_remember_me_wrong_secret_rejected() {
    let services1 = RememberMeServices::new(RememberMeConfig::new(KEY));
    let services2 = RememberMeServices::new(RememberMeConfig::new(OTHER_KEY));

    let cookie = services1.login_success(&lookup("bob").unwrap());

    assert!(services2.auto_login(cookie.value(), lookup).is_none());
}

#[test]
fn test_remember_me_password_change_rejected() {
    let services = RememberMeServices::new(RememberMeConfig::new(KEY));
    let cookie = services.login_success(&lookup("bob").unwrap());

    let changed = |_: &str| Some(User::new("bob".to_string(), "new-hash".to_string()));
    assert!(services.auto_login(cookie.value(), changed).is_none());
}

#[test]
fn test_remember_me_unknown_user_rejected() {
    let services = RememberMeServices::new(RememberMeConfig::new(KEY));
    let cookie = services.login_success(&lookup("bob").unwrap());

    assert!(services.auto_login(cookie.value(), |_| None).is_none());
}

#[test]
fn test_remember_me_services_accessors() {
    let config = RememberMeConfig::new(KEY)
        .cookie_name("custom-cookie")
        .parameter_name("rememberMe")
        .always_remember(true);

    let services = RememberMeServices::new(config);

    assert_eq!(services.cookie_name(), "custom-cookie");
    assert_eq!(services.parameter_name(), "rememberMe");
    assert!(services.is_always_remember());
}

#[test]
fn test_remember_me_multiple_users() {
    let services = RememberMeServices::new(RememberMeConfig::new(KEY));

    let cookie1 = services.login_success(&lookup("alice").unwrap());
    let cookie2 = services.login_success(&lookup("bob").unwrap());

    assert_eq!(
        services
            .auto_login(cookie1.value(), lookup)
            .map(|u| u.get_username().to_string()),
        Some("alice".to_string())
    );
    assert_eq!(
        services
            .auto_login(cookie2.value(), lookup)
            .map(|u| u.get_username().to_string()),
        Some("bob".to_string())
    );

    assert_ne!(cookie1.value(), cookie2.value());
}

// The remember_me example, seen from a client

fn start_example(config: RememberMeConfig) -> String {
    support::start(|listener| example::run(listener, config))
}

/// Logs in and returns the `Set-Cookie` header of the remember-me cookie.
async fn log_in(client: &reqwest::Client, url: &str, remember_me: bool) -> String {
    let response = client
        .post(format!("{url}/login"))
        .json(&serde_json::json!({
            "username": "user", "password": "user", "remember_me": remember_me
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    remember_me_cookie(&response)
}

fn remember_me_cookie(response: &reqwest::Response) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|cookie| cookie.to_str().unwrap())
        .find(|cookie| cookie.starts_with("remember-me="))
        .expect("remember-me cookie")
        .to_string()
}

fn cookie_value(cookie: &str) -> &str {
    let pair = cookie.split(';').next().unwrap();
    pair.strip_prefix("remember-me=").unwrap()
}

/// The status of a page for a client that has the remember-me cookie and no
/// session.
async fn status_with(url: &str, path: &str, token: &str) -> u16 {
    let response = support::browser()
        .get(format!("{url}{path}"))
        .header("Cookie", format!("remember-me={token}"))
        .send()
        .await
        .unwrap();
    response.status().as_u16()
}

#[actix_web::test]
async fn example_opens_a_session_from_the_cookie() {
    let url = start_example(example::remember_me_config(KEY));
    let cookie = log_in(&support::browser(), &url, true).await;
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"));
    let token = cookie_value(&cookie);

    let client = support::browser();
    let response = client
        .get(format!("{url}/dashboard"))
        .header("Cookie", format!("remember-me={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);

    // From now on the session is enough, and it keeps the mark
    let response = support::get(&client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 200);
    let page: serde_json::Value = response.json().await.unwrap();
    assert_eq!(page["remembered"], true);
    let response = support::get(&client, format!("{url}/account")).await;
    assert_eq!(response.status(), 403);
}

#[actix_web::test]
async fn example_asks_for_the_password_before_a_sensitive_page() {
    let url = start_example(example::remember_me_config(KEY));
    let client = support::browser();

    let response = support::get(&client, format!("{url}/account")).await;
    assert_eq!(response.status(), 401);

    let cookie = log_in(&client, &url, true).await;
    let response = support::get(&client, format!("{url}/account")).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        status_with(&url, "/account", cookie_value(&cookie)).await,
        403
    );
}

#[actix_web::test]
async fn example_refuses_an_altered_cookie() {
    use base64::prelude::*;

    let url = start_example(example::remember_me_config(KEY));
    let cookie = log_in(&support::browser(), &url, true).await;
    let token = String::from_utf8(BASE64_STANDARD.decode(cookie_value(&cookie)).unwrap()).unwrap();
    let [username, expiry, signature] = token.split(':').collect::<Vec<_>>()[..] else {
        panic!("three parts");
    };
    let later = expiry.parse::<u64>().unwrap() + 1;
    let flipped = if signature.starts_with('0') { '1' } else { '0' };

    for altered in [
        format!("admin:{expiry}:{signature}"),
        format!("{username}:{later}:{signature}"),
        format!("{username}:{expiry}:{flipped}{}", &signature[1..]),
        format!("{username}:{expiry}:"),
    ] {
        let value = BASE64_STANDARD.encode(&altered);
        assert_eq!(
            status_with(&url, "/dashboard", &value).await,
            401,
            "{altered}"
        );
    }
    assert_eq!(status_with(&url, "/dashboard", "not-a-token").await, 401);
    // The one that was not altered, to show that the format above is right
    let value = BASE64_STANDARD.encode(&token);
    assert_eq!(status_with(&url, "/dashboard", &value).await, 200);
}

#[actix_web::test]
async fn example_refuses_an_expired_cookie() {
    // Counted in whole seconds: valid for 2 to 3 seconds
    let url = start_example(example::remember_me_config(KEY).token_validity_seconds(2));
    let cookie = log_in(&support::browser(), &url, true).await;
    let token = cookie_value(&cookie);
    assert_eq!(status_with(&url, "/dashboard", token).await, 200);

    // A client can keep the cookie longer than its Max-Age
    actix_web::rt::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(status_with(&url, "/dashboard", token).await, 401);
}

async fn csrf_token(client: &reqwest::Client, url: &str) -> String {
    let response = support::get(client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 200);
    let page: serde_json::Value = response.json().await.unwrap();
    page["csrf_token"].as_str().expect("token").to_string()
}

async fn log_out(client: &reqwest::Client, url: &str, token: &str) -> reqwest::Response {
    client
        .post(format!("{url}/logout"))
        .header("X-CSRF-TOKEN", token)
        .send()
        .await
        .unwrap()
}

#[actix_web::test]
async fn example_removes_the_cookie_at_logout_and_when_not_chosen() {
    let url = start_example(example::remember_me_config(KEY));
    let client = support::browser();

    log_in(&client, &url, true).await;
    let token = csrf_token(&client, &url).await;
    let response = log_out(&client, &url, &token).await;
    assert_eq!(response.status(), 200);
    let removal = remember_me_cookie(&response);
    assert_eq!(cookie_value(&removal), "");
    assert!(removal.contains("Max-Age=0"));
    let response = support::get(&client, format!("{url}/dashboard")).await;
    assert_eq!(response.status(), 401);

    log_in(&client, &url, true).await;
    let cookie = log_in(&client, &url, false).await;
    assert_eq!(cookie_value(&cookie), "");
}

#[actix_web::test]
async fn example_refuses_a_logout_without_the_csrf_token() {
    let url = start_example(example::remember_me_config(KEY));
    let client = support::browser();
    let cookie = log_in(&client, &url, true).await;
    let remember_me = format!("remember-me={}", cookie_value(&cookie));

    // From the page of the user, from another site, which sends no cookie, and
    // from a client that only has the remember-me cookie
    let stranger = support::browser();
    for request in [
        client.post(format!("{url}/logout")),
        client
            .post(format!("{url}/logout"))
            .header("X-CSRF-TOKEN", "wrong"),
        stranger.post(format!("{url}/logout")),
        support::browser()
            .post(format!("{url}/logout"))
            .header("Cookie", remember_me),
    ] {
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 403);
        let removed = response
            .headers()
            .get_all("set-cookie")
            .iter()
            .any(|cookie| cookie.to_str().unwrap().starts_with("remember-me="));
        assert!(!removed, "the remember-me cookie stays");
    }

    let response = support::get(&client, format!("{url}/account")).await;
    assert_eq!(response.status(), 200, "still logged in");
}

#[actix_web::test]
async fn example_replaces_the_session_at_login() {
    let url = start_example(example::remember_me_config(KEY));
    let client = support::browser();
    log_in(&client, &url, false).await;
    let before = csrf_token(&client, &url).await;

    let response = client
        .post(format!("{url}/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let session = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .find_map(|cookie| cookie.to_str().unwrap().strip_prefix("session-id="))
        .expect("a new session cookie");
    assert!(session.contains("HttpOnly") && session.contains("SameSite=Lax"));

    let response = support::get(&client, format!("{url}/dashboard")).await;
    let page = response.text().await.unwrap();
    assert!(page.contains("admin"), "{page}");

    // Nothing of the session before is left in the new one
    let after = csrf_token(&client, &url).await;
    assert_ne!(before, after);
    assert_eq!(log_out(&client, &url, &before).await.status(), 403);
    assert_eq!(log_out(&client, &url, &after).await.status(), 200);
}
