//! Tests of the security_complete example: each protection it announces,
//! seen from a client.

use actix_security::http::security::IpAddressMatcher;
use reqwest::Client;
use std::io::Write;
use std::sync::{LazyLock, Mutex};

#[path = "../src/security_complete/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

fn start(trusted_proxies: &[&str]) -> String {
    let proxies = trusted_proxies
        .iter()
        .map(|spec| IpAddressMatcher::new(spec).unwrap())
        .collect();
    support::start(|listener| example::run(listener, proxies))
}

/// A login as a proxy forwards it, for the client at `address`.
async fn login_from(
    client: &Client,
    url: &str,
    address: &str,
    username: &str,
    password: &str,
) -> reqwest::Response {
    let token = support::csrf_token(client, &format!("{url}/login")).await;
    client
        .post(format!("{url}/login"))
        .header("X-Forwarded-For", address)
        .form(&[
            ("username", username),
            ("password", password),
            ("_csrf", &token),
        ])
        .send()
        .await
        .unwrap()
}

#[actix_web::test]
async fn public_routes_need_no_session() {
    let url = start(&[]);
    let client = support::browser();

    for path in ["/health", "/style.css", "/login"] {
        let response = support::get(&client, format!("{url}{path}")).await;
        assert_eq!(response.status(), 200, "{path}");
    }
    for path in ["/", "/admin", "/missing"] {
        let response = support::get(&client, format!("{url}{path}")).await;
        assert_eq!(support::location(&response), "/login", "{path}");
    }
}

#[actix_web::test]
async fn forms_without_the_csrf_token_are_refused() {
    let url = start(&[]);
    let client = support::browser();

    support::csrf_token(&client, &format!("{url}/login")).await;
    let response = client
        .post(format!("{url}/login"))
        .form(&[("username", "admin"), ("password", "admin")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);

    let response = support::submit_login(&client, &url, "admin", "admin").await;
    assert_eq!(support::location(&response), "/");
    let response = client.post(format!("{url}/logout")).send().await.unwrap();
    assert_eq!(response.status(), 403);
    let response = support::get(&client, format!("{url}/")).await;
    assert_eq!(response.status(), 200, "still logged in");
}

#[actix_web::test]
async fn the_admin_area_needs_the_admin_role() {
    let url = start(&[]);

    for (username, expected) in [("user", 403), ("admin", 200)] {
        let client = support::browser();
        support::submit_login(&client, &url, username, username).await;
        let response = support::get(&client, format!("{url}/admin")).await;
        assert_eq!(response.status(), expected, "{username}");
    }
}

#[actix_web::test]
async fn login_changes_the_session_and_logout_ends_every_copy_of_it() {
    let url = start(&[]);
    let client = support::browser();
    let cookie = |response: &reqwest::Response| {
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        cookie.split(';').next().unwrap().to_string()
    };

    let page = support::get(&client, format!("{url}/login")).await;
    let before = cookie(&page);
    let response = support::submit_login(&client, &url, "user", "user").await;
    let session = cookie(&response);
    assert_ne!(before, session);

    let copy = || {
        support::browser()
            .get(format!("{url}/"))
            .header("Cookie", &session)
    };
    assert_eq!(copy().send().await.unwrap().status(), 200);

    let token = support::csrf_token(&client, &format!("{url}/")).await;
    let response = client
        .post(format!("{url}/logout"))
        .form(&[("_csrf", token)])
        .send()
        .await
        .unwrap();
    assert_eq!(support::location(&response), "/login");
    let response = copy().send().await.unwrap();
    assert_eq!(support::location(&response), "/login");
}

/// The visitor cannot tell a wrong password, an unknown name and a locked
/// account from each other.
#[actix_web::test]
async fn locked_account_is_answered_like_a_wrong_password() {
    let url = start(&[]);
    let client = support::browser();

    let mut answers = Vec::new();
    for (username, password) in [
        ("user", "wrong-1"),
        ("user", "wrong-2"),
        ("user", "wrong-3"),
        // Locked by now
        ("user", "user"),
        ("nobody", "user"),
    ] {
        let response = support::submit_login(&client, &url, username, password).await;
        assert_eq!(support::location(&response), "/login?error");
        answers.push(response.text().await.unwrap());
    }
    answers.dedup();
    assert_eq!(answers.len(), 1);

    let page = support::get(&client, format!("{url}/login?error")).await;
    let html = page.text().await.unwrap();
    assert!(html.contains("Invalid username or password"));
    assert!(!html.contains("locked") && !html.contains("remaining"));
}

#[actix_web::test]
async fn logins_are_limited_by_address_whatever_the_client_forwards() {
    let url = start(&[]);
    let client = support::browser();

    for n in 1..=6 {
        let address = format!("203.0.113.{n}");
        let name = format!("name-{n}");
        let response = login_from(&client, &url, &address, &name, "wrong").await;
        let expected = if n <= 5 { 302 } else { 429 };
        assert_eq!(response.status(), expected, "login {n}");
    }
    // The limit is on the login, not on the pages
    let response = support::get(&client, format!("{url}/login")).await;
    assert_eq!(response.status(), 200);
}

#[actix_web::test]
async fn clients_behind_a_trusted_proxy_are_told_apart() {
    let url = start(&["127.0.0.1"]);
    let client = support::browser();

    for n in 1..=5 {
        let name = format!("name-{n}");
        login_from(&client, &url, "203.0.113.1", &name, "wrong").await;
    }
    let response = login_from(&client, &url, "203.0.113.1", "admin", "admin").await;
    assert_eq!(response.status(), 429);
    let response = login_from(&client, &url, "203.0.113.2", "admin", "admin").await;
    assert_eq!(support::location(&response), "/");
}

#[actix_web::test]
async fn pages_fit_the_strict_policy() {
    let url = start(&[]);
    let client = support::browser();
    let login = support::get(&client, format!("{url}/login?error")).await;
    let mut pages = vec![login];

    support::submit_login(&client, &url, "admin", "admin").await;
    for path in ["/", "/admin"] {
        pages.push(support::get(&client, format!("{url}{path}")).await);
    }
    for page in pages {
        let path = page.url().path().to_string();
        let policy = page.headers()["content-security-policy"].to_str().unwrap();
        assert!(!policy.contains("unsafe-inline"), "{policy}");
        let html = page.text().await.unwrap();
        for inline in ["<style", " style=", "<script", " onclick="] {
            assert!(!html.contains(inline), "{path} {inline}");
        }
        assert!(html.contains(r#"href="/style.css""#));
    }
}

/// What the process logs, for all the tests of this file.
static LOG: LazyLock<&'static Mutex<Vec<u8>>> = LazyLock::new(|| {
    struct Log(&'static Mutex<Vec<u8>>);
    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let log: &'static Mutex<Vec<u8>> = Box::leak(Box::default());
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || Log(log))
        .init();
    log
});

fn log_lines() -> Vec<String> {
    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    log.lines().map(str::to_string).collect()
}

/// The library reports each login. A second report by the example would show
/// here, and so would the name that the visitor typed.
#[actix_web::test]
async fn each_login_is_reported_once_without_a_name_that_has_no_account() {
    LazyLock::force(&LOG);
    // The other tests log too: these addresses are only used here
    let url = start(&["127.0.0.1"]);
    let client = support::browser();
    let typed = "typed-in-the-wrong-field";

    for (address, username, password, event, user) in [
        ("198.51.100.1", "admin", "wrong", "FAILURE", true),
        ("198.51.100.2", typed, "wrong", "FAILURE", false),
        ("198.51.100.3", "admin", "admin", "SUCCESS", true),
    ] {
        login_from(&client, &url, address, username, password).await;

        let lines: Vec<_> = log_lines()
            .into_iter()
            .filter(|line| line.contains("AUTHENTICATION_FAILURE") || line.contains("_SUCCESS"))
            .filter(|line| line.contains(address))
            .collect();
        assert_eq!(lines.len(), 1, "{address}: {lines:#?}");
        assert!(lines[0].contains(&format!("AUTHENTICATION_{event}")));
        assert_eq!(lines[0].contains(r#"user="admin""#), user, "{}", lines[0]);
    }
    assert!(!log_lines().iter().any(|line| line.contains(typed)));
}
