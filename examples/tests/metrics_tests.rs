//! Integration test for the metrics example: it sends requests to the
//! application and reads the counters as Prometheus does.
//!
//! One test: the recorder and its counters are those of the process.

use reqwest::StatusCode;

#[path = "../src/metrics/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

async fn status(url: String, username: &str, password: &str) -> StatusCode {
    let request = support::browser().get(url);
    let request = request.basic_auth(username, Some(password));
    request.send().await.expect("response").status()
}

/// The value of a series of `actix_security_events_total`.
fn events(counters: &str, event: &str, credential: &str, reason: &str) -> Option<u64> {
    let series = format!(
        r#"actix_security_events_total{{event="{event}",credential="{credential}",reason="{reason}"}} "#
    );
    let value = counters.lines().find_map(|line| line.strip_prefix(&series));
    value.map(|value| value.parse().expect("a count"))
}

#[actix_web::test]
async fn example_serves_its_counters_on_a_port_of_their_own() {
    let handle = example::install_recorder();
    let url = support::start(example::run);
    let metrics_url = support::start(|listener| example::run_metrics(listener, handle));

    assert_eq!(status(format!("{url}/"), "user", "user").await, 200);
    assert_eq!(status(format!("{url}/admin"), "user", "user").await, 403);
    // The third wrong password locks the account, and the right one is refused
    for password in ["wrong", "wrong", "wrong", "user"] {
        assert_eq!(status(format!("{url}/"), "user", password).await, 401);
    }
    assert_eq!(status(format!("{url}/"), "nobody", "wrong").await, 401);

    let client = support::browser();
    let response = support::get(&client, format!("{metrics_url}/metrics")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = &response.headers()["content-type"];
    assert_eq!(content_type, "text/plain; version=0.0.4; charset=utf-8");
    let counters = response.text().await.unwrap();

    let count = |event, credential, reason| events(&counters, event, credential, reason);
    assert_eq!(count("authentication_success", "none", "none"), Some(2));
    assert_eq!(count("access_denied", "none", "url_rule"), Some(1));
    let failures = |reason| count("authentication_failure", "password", reason);
    assert_eq!(failures("bad_credentials"), Some(4));
    assert_eq!(failures("account_locked"), Some(1));
    assert_eq!(count("account_locked", "none", "none"), Some(1));

    assert!(counters.contains("# HELP actix_security_events_total Security events"));
    assert!(counters.contains("# TYPE actix_security_events_total counter"));
    // Nothing of what the clients sent
    for sent in ["user", "nobody", "wrong", "127.0.0.1"] {
        assert!(!counters.contains(sent), "{sent} is in {counters}");
    }

    // The application itself does not serve them
    assert_eq!(
        status(format!("{url}/metrics"), "admin", "admin").await,
        404
    );
}
