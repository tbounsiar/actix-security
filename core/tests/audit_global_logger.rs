//! The global logger of an application, set in a process of its own: the unit
//! tests share one logger.
#![cfg(all(feature = "audit", feature = "account-lock"))]

use actix_security_core::http::security::audit::{
    init_global_logger, AuditLogger, InMemoryEventStore, SecurityEventType,
};
use actix_security_core::http::security::{AccountLockManager, LockConfig};

/// No `tracing` subscriber is installed: the logger must get the events all
/// the same.
#[tokio::test]
async fn built_in_events_reach_the_logger_of_the_application() {
    let locks = AccountLockManager::new(LockConfig::new().max_attempts(1));

    // An event that comes before the logger must not install an empty one.
    locks.record_failure("early").await;

    let store = InMemoryEventStore::new();
    init_global_logger(AuditLogger::new().add_handler(store.clone())).unwrap();
    locks
        .record_failure_with_ip("alice", Some("192.0.2.7"))
        .await;

    let events = store.get_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, SecurityEventType::AccountLocked);
    assert_eq!(events[0].username.as_deref(), Some("alice"));
    assert_eq!(events[0].ip_address.as_deref(), Some("192.0.2.7"));
    assert_eq!(events[0].details["permanent"], "false");
}
