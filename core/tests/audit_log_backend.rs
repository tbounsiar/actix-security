//! An application that logs with the `log` crate and has no `tracing`
//! subscriber, in a process of its own: both are global.
#![cfg(all(feature = "audit", feature = "account-lock"))]

use std::sync::Mutex;

use actix_security_core::http::security::{AccountLockManager, LockConfig};

struct Lines(Mutex<Vec<(log::Level, String)>>);

static LINES: Lines = Lines(Mutex::new(Vec::new()));

impl log::Log for Lines {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.target() == "actix_security::audit"
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let line = (record.level(), record.args().to_string());
            self.0.lock().unwrap().push(line);
        }
    }

    fn flush(&self) {}
}

#[tokio::test]
async fn built_in_events_reach_the_log_crate_without_a_subscriber() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let locks = AccountLockManager::new(LockConfig::new().max_attempts(1));

    locks.record_failure("alice").await;

    let lines = LINES.0.lock().unwrap();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let (level, text) = &lines[0];
    assert_eq!(*level, log::Level::Warn);
    assert!(text.contains("ACCOUNT_LOCKED"), "{text}");
    assert!(text.contains("alice"), "{text}");
}
