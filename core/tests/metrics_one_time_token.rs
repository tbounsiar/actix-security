//! The counters of a login by one-time token, seen from an application. The
//! counts are the same with and without the `audit` feature.
#![cfg(all(feature = "metrics", feature = "one-time-token"))]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use actix_security_core::http::security::metrics::EVENTS;
use actix_security_core::http::security::one_time_token::{
    InMemoryOneTimeTokenStore, OneTimeToken, OneTimeTokenDelivery, OneTimeTokenError,
    OneTimeTokenService,
};
use actix_security_core::http::security::user_details::{UserDetailsError, UserDetailsService};
use actix_security_core::http::security::User;
use async_trait::async_trait;
use metrics_util::debugging::{DebugValue, DebuggingRecorder};

struct Users;

#[async_trait]
impl UserDetailsService for Users {
    async fn load_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<User>, UserDetailsError> {
        Ok((username == "alice").then(|| User::new("alice".into(), String::new())))
    }
}

#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<String>>>);

impl Outbox {
    fn tokens(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl OneTimeTokenDelivery for Outbox {
    async fn deliver(&self, _: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        self.0.lock().unwrap().push(token.value().to_string());
        Ok(())
    }
}

/// Lets the background task of a request run: nothing in it waits.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn login_by_one_time_token_is_counted_by_outcome() {
    let recorder = DebuggingRecorder::new();
    let guard = metrics::set_default_local_recorder(&recorder);
    let outbox = Outbox::default();
    let service = OneTimeTokenService::new(Users, InMemoryOneTimeTokenStore::new(), outbox.clone());

    service.request("alice");
    service.request("nobody");
    settle().await;
    let token = outbox.tokens().pop().expect("alice was sent a token");
    assert!(service.consume(&token, None).await.is_ok());
    assert!(service.consume(&token, None).await.is_err());
    assert!(service.consume("nothing", None).await.is_err());

    for _ in 0..4 {
        service.request("alice");
    }
    settle().await;
    assert_eq!(outbox.tokens().len(), 4);
    drop(guard);

    let snapshot = recorder.snapshotter().snapshot().into_vec();
    let counts: BTreeMap<String, u64> = snapshot
        .into_iter()
        .map(|(key, _, _, value)| {
            let key = key.key();
            assert_eq!(key.name(), EVENTS);
            let labels: Vec<_> = key.labels().map(|label| label.value()).collect();
            let DebugValue::Counter(count) = value else {
                panic!("not a counter: {value:?}");
            };
            (labels.join(" "), count)
        })
        .collect();
    let expected = [
        ("authentication_success one_time_token none", 1),
        ("authentication_failure one_time_token invalid_token", 2),
        ("authentication_unavailable one_time_token token_limit", 1),
    ];
    assert_eq!(
        counts,
        expected
            .iter()
            .map(|(series, count)| (series.to_string(), *count))
            .collect()
    );
}
