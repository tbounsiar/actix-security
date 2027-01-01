//! Integration tests for the one_time_token example: the real server on a
//! free port, with a delivery that keeps the links instead of printing them.

use actix_security::http::security::one_time_token::{
    OneTimeToken, OneTimeTokenDelivery, OneTimeTokenError,
};
use actix_security::http::security::User;
use async_trait::async_trait;
use reqwest::{Client, Response, StatusCode};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[path = "../src/one_time_token/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

/// Builds the links as the example does, and keeps them.
#[derive(Clone)]
struct Mailbox {
    links: Arc<Mutex<Vec<(String, String)>>>,
    console: Arc<example::ConsoleDelivery>,
}

impl Mailbox {
    /// The links sent so far, with the name of their user.
    fn links(&self) -> Vec<(String, String)> {
        self.links.lock().unwrap().clone()
    }

    /// The next link, which the server sends in the background.
    async fn next_link(&self, sent_before: usize) -> String {
        for _ in 0..200 {
            if let Some((_, link)) = self.links().get(sent_before) {
                return link.clone();
            }
            actix_web::rt::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no link was sent");
    }
}

#[async_trait]
impl OneTimeTokenDelivery for Mailbox {
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        let link = self.console.link(token);
        self.links
            .lock()
            .unwrap()
            .push((user.get_username().to_string(), link));
        Ok(())
    }
}

/// Starts the example. Returns its URL and where its links arrive.
fn start_example() -> (String, Mailbox) {
    let (listener, url) = support::free_port();
    let mailbox = Mailbox {
        links: Arc::default(),
        console: Arc::new(example::ConsoleDelivery::new(&url)),
    };
    actix_web::rt::spawn(example::run(listener, mailbox.clone()).expect("server"));
    (url, mailbox)
}

/// Sends the form of the login page: asks for a link.
async fn ask_for_link(client: &Client, url: &str, username: &str) -> Response {
    let csrf = support::csrf_token(client, &format!("{url}/login")).await;
    client
        .post(format!("{url}/ott/generate"))
        .form(&[("username", username), ("_csrf", &csrf)])
        .send()
        .await
        .expect("response")
}

/// Asks for a link as `username` and waits for it.
async fn link_for(url: &str, mailbox: &Mailbox, username: &str) -> String {
    let sent_before = mailbox.links().len();
    let response = ask_for_link(&support::browser(), url, username).await;
    assert_eq!(response.status(), StatusCode::OK);
    mailbox.next_link(sent_before).await
}

fn token_of(link: &str) -> &str {
    link.split_once("token=").expect("a token in the link").1
}

/// Opens the link and presses the button of its page.
async fn press_button(client: &Client, url: &str, link: &str) -> Response {
    let csrf = support::csrf_token(client, link).await;
    client
        .post(format!("{url}/login/ott"))
        .form(&[("token", token_of(link)), ("_csrf", &csrf)])
        .send()
        .await
        .expect("response")
}

/// What a client can tell two answers apart by.
#[derive(Debug, PartialEq)]
struct Answer {
    status: StatusCode,
    /// Sorted. Without `date`, and without the count of the rate limiter,
    /// which goes down with each request whatever the name.
    header_names: Vec<String>,
    content_type: Option<String>,
    body: String,
}

async fn answer(response: Response) -> Answer {
    let mut header_names: Vec<String> = response
        .headers()
        .keys()
        .map(|name| name.as_str().to_string())
        .filter(|name| name != "date" && !name.starts_with("x-ratelimit-"))
        .collect();
    header_names.sort();
    Answer {
        status: response.status(),
        header_names,
        content_type: response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().unwrap().to_string()),
        body: response.text().await.unwrap(),
    }
}

async fn home_status(client: &Client, url: &str) -> StatusCode {
    support::get(client, format!("{url}/")).await.status()
}

#[actix_web::test]
async fn answer_is_the_same_for_a_known_and_an_unknown_name() {
    let (url, mailbox) = start_example();
    let client = support::browser();

    let known = answer(ask_for_link(&client, &url, "user").await).await;
    let link = mailbox.next_link(0).await;
    let unknown = answer(ask_for_link(&client, &url, "nobody").await).await;

    assert_eq!(known.status, StatusCode::OK);
    assert!(known
        .body
        .contains("If the account exists, a link has been sent"));
    assert_eq!(known, unknown);

    // Only the account got a link.
    actix_web::rt::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mailbox.links(), [("user".to_string(), link)]);
}

#[actix_web::test]
async fn link_opened_twice_still_logs_in_with_the_button() {
    let (url, mailbox) = start_example();
    let link = link_for(&url, &mailbox, "user").await;
    // Another browser than the one that asked, as for a mail read elsewhere
    let client = support::browser();

    for _ in 0..2 {
        let page = support::get(&client, link.clone()).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()["referrer-policy"], "no-referrer");
        let cache_control = page.headers()["cache-control"].to_str().unwrap();
        assert!(cache_control.contains("no-store"), "{cache_control}");
    }
    assert_eq!(home_status(&client, &url).await, StatusCode::FOUND);

    let login = press_button(&client, &url, &link).await;

    assert_eq!(support::location(&login), "/");
    let home = support::get(&client, format!("{url}/")).await;
    assert_eq!(home.status(), StatusCode::OK);
    assert!(home.text().await.unwrap().contains("Welcome, user!"));
}

#[actix_web::test]
async fn link_logs_in_once() {
    let (url, mailbox) = start_example();
    let link = link_for(&url, &mailbox, "admin").await;
    let first = support::browser();
    let second = support::browser();

    let login = press_button(&first, &url, &link).await;
    assert_eq!(support::location(&login), "/");

    let again = press_button(&second, &url, &link).await;
    assert_eq!(support::location(&again), "/login?error");
    assert_eq!(home_status(&second, &url).await, StatusCode::FOUND);
    assert_eq!(home_status(&first, &url).await, StatusCode::OK);
}

#[actix_web::test]
async fn altered_token_is_refused_like_a_used_one() {
    let (url, mailbox) = start_example();
    let link = link_for(&url, &mailbox, "user").await;
    let client = support::browser();
    let last = if link.ends_with('A') { "B" } else { "A" };
    let altered = format!("{}{last}", &link[..link.len() - 1]);

    let refused = press_button(&client, &url, &altered).await;

    assert_eq!(support::location(&refused), "/login?error");
    let page = support::get(&client, format!("{url}/login?error")).await;
    assert!(page.text().await.unwrap().contains("Ask for a new one"));
    // The link of the user still works.
    let login = press_button(&client, &url, &link).await;
    assert_eq!(support::location(&login), "/");
}

#[actix_web::test]
async fn post_without_csrf_token_is_refused() {
    let (url, mailbox) = start_example();
    let link = link_for(&url, &mailbox, "user").await;
    let client = support::browser();
    support::get(&client, link.clone()).await;

    let login = client
        .post(format!("{url}/login/ott"))
        .form(&[("token", token_of(&link))])
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::FORBIDDEN);
    assert_eq!(home_status(&client, &url).await, StatusCode::FOUND);

    let request = client
        .post(format!("{url}/ott/generate"))
        .form(&[("username", "admin")])
        .send()
        .await
        .unwrap();
    assert_eq!(request.status(), StatusCode::FORBIDDEN);
    actix_web::rt::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mailbox.links().len(), 1, "no link for a forged request");

    // The refused request did not spend the token.
    let login = press_button(&client, &url, &link).await;
    assert_eq!(support::location(&login), "/");
}

#[actix_web::test]
async fn link_starts_with_the_configured_url() {
    let (url, mailbox) = start_example();
    let client = support::browser();
    let csrf = support::csrf_token(&client, &format!("{url}/login")).await;

    let response = client
        .post(format!("{url}/ott/generate"))
        // A delivery is given no request: nothing of this one can reach
        // the link, whatever it claims.
        .header("Host", "evil.example")
        .form(&[("username", "user"), ("_csrf", &csrf)])
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let link = mailbox.next_link(0).await;
    assert!(
        link.starts_with(&format!("{url}/login/ott?token=")),
        "{link}"
    );
}

#[actix_web::test]
async fn page_of_the_link_escapes_the_token_and_does_not_look_at_it() {
    let (url, _mailbox) = start_example();

    let page = support::get(
        &support::browser(),
        format!("{url}/login/ott?token=%22%3E%3Cscript%3E"),
    )
    .await;

    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.unwrap();
    assert!(html.contains(r#"name="token" value="&quot;&gt;&lt;script&gt;""#));
    assert!(!html.contains("<script>"));
}

#[actix_web::test]
async fn requests_for_links_are_limited_by_address() {
    let (url, mailbox) = start_example();
    let client = support::browser();

    for n in 1..=5 {
        let response = ask_for_link(&client, &url, "nobody").await;
        assert_eq!(response.status(), StatusCode::OK, "request {n}");
    }
    // Another session, the same address
    let response = ask_for_link(&support::browser(), &url, "user").await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    actix_web::rt::time::sleep(Duration::from_millis(200)).await;
    assert!(mailbox.links().is_empty());
}

#[actix_web::test]
async fn logins_with_a_link_are_limited_by_address() {
    let (url, _mailbox) = start_example();
    let client = support::browser();
    let guess = format!("{url}/login/ott?token={}", "A".repeat(43));

    for n in 1..=10 {
        let response = press_button(&client, &url, &guess).await;
        assert_eq!(support::location(&response), "/login?error", "guess {n}");
    }
    // Another session, the same address
    let response = press_button(&support::browser(), &url, &guess).await;

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}
