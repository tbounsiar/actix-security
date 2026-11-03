//! Integration tests for remember-me authentication.
//!
//! These tests verify the remember-me token creation, validation, and cookie handling.

use actix_security::http::security::{RememberMeConfig, RememberMeServices, User};
use std::time::Duration;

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
