//! Tests of the security_complete example: each protection it announces,
//! seen from a client.

use actix_security::http::security::IpAddressMatcher;
use reqwest::Client;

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

    support::submit_login(&client, &url, "admin", "admin").await;
    for path in ["/", "/admin"] {
        let page = support::get(&client, format!("{url}{path}")).await;
        let policy = page.headers()["content-security-policy"].to_str().unwrap();
        assert!(!policy.contains("unsafe-inline"), "{policy}");
        let html = page.text().await.unwrap();
        for inline in ["<style", " style=", "<script", " onclick="] {
            assert!(!html.contains(inline), "{path} {inline}");
        }
        assert!(html.contains(r#"href="/style.css""#));
    }
}
