//! Runs an example as it is, on a free port, for the tests that send it
//! requests.
//!
//! A test file takes the example in with
//! `#[path = "../src/<name>/main.rs"] mod example;`.

#![allow(dead_code)]

use actix_web::dev::Server;
use reqwest::{redirect, Client, Response, StatusCode};
use std::net::TcpListener;

/// A listener on a free port, and the URL that reaches it.
pub fn free_port() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("free port");
    let address = listener.local_addr().expect("local address");
    (listener, format!("http://{address}"))
}

/// Starts the server that `build` makes and returns its URL.
pub fn start(build: impl FnOnce(TcpListener) -> std::io::Result<Server>) -> String {
    let (listener, url) = free_port();
    actix_web::rt::spawn(build(listener).expect("server"));
    url
}

/// A client that keeps the cookies and shows the redirects.
pub fn browser() -> Client {
    Client::builder()
        .cookie_store(true)
        .redirect(redirect::Policy::none())
        .build()
        .expect("client")
}

pub async fn get(client: &Client, url: String) -> Response {
    client.get(url).send().await.expect("response")
}

pub fn location(response: &Response) -> &str {
    assert_eq!(response.status(), StatusCode::FOUND);
    response.headers()["location"].to_str().expect("location")
}

/// The CSRF token in the form of the page at `url`.
pub async fn csrf_token(client: &Client, url: &str) -> String {
    let page = get(client, url.to_string()).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.expect("page");
    let (_, rest) = html
        .split_once(r#"name="_csrf" value=""#)
        .expect("a form with a token");
    rest.split('"').next().expect("token").to_string()
}

/// Sends the login form of the page at `{url}/login`, token included.
pub async fn submit_login(client: &Client, url: &str, username: &str, password: &str) -> Response {
    let token = csrf_token(client, &format!("{url}/login")).await;
    client
        .post(format!("{url}/login"))
        .form(&[
            ("username", username),
            ("password", password),
            ("_csrf", &token),
        ])
        .send()
        .await
        .expect("response")
}
