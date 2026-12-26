//! Channel security tests against a real server.
//!
//! `TestRequest` builds the request head itself: these tests send the request
//! line as a client would and let the server parse it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use actix_security::http::security::{ChannelSecurity, ChannelSecurityConfig};
use actix_web::{web, App, HttpServer};

/// Sends `request` to a server on a plain TCP port and returns the status
/// line and the headers of the answer.
async fn exchange(config: ChannelSecurityConfig, request: &'static str) -> String {
    let channel = ChannelSecurity::new(config);
    let server = HttpServer::new(move || {
        App::new()
            .wrap(channel.clone())
            .route("/account", web::get().to(|| async { "private" }))
    })
    .workers(1)
    .disable_signals()
    .bind(("127.0.0.1", 0))
    .expect("bind");
    let address = server.addrs()[0];
    let server = server.run();
    let handle = server.handle();
    let running = actix_web::rt::spawn(server);

    let answer = web::block(move || send(address, request))
        .await
        .expect("blocking task");

    handle.stop(false).await;
    running.await.expect("server task").expect("server");
    answer
}

fn send(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("send");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("receive");
    answer
}

fn https_everywhere() -> ChannelSecurityConfig {
    ChannelSecurityConfig::require_https_everywhere()
}

fn assert_redirected(answer: &str) {
    assert!(answer.starts_with("HTTP/1.1 301"), "{answer}");
    assert!(
        answer.contains("location: https://shop.example/account\r\n"),
        "{answer}"
    );
    assert!(!answer.contains("private"), "{answer}");
}

#[actix_web::test]
async fn origin_form_target_on_a_plain_connection_is_redirected() {
    let answer = exchange(
        https_everywhere(),
        "GET /account HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_redirected(&answer);
}

#[actix_web::test]
async fn https_target_on_a_plain_connection_is_redirected() {
    for config in [
        https_everywhere(),
        https_everywhere().trust_proxy_headers(true),
    ] {
        let answer = exchange(
            config,
            "GET https://shop.example/account HTTP/1.1\r\nHost: shop.example\r\n\
             Connection: close\r\n\r\n",
        )
        .await;
        assert_redirected(&answer);
    }
}
