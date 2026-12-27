//! Integration tests for security audit logging.

use actix_security::http::security::audit::{
    AuditLogger, InMemoryEventStore, SecurityEvent, SecurityEventSeverity, SecurityEventType,
    StdoutHandler,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[test]
fn test_event_creation() {
    let event = SecurityEvent::login_success("admin", "192.168.1.1");
    assert_eq!(event.event_type, SecurityEventType::AuthenticationSuccess);
    assert_eq!(event.username, Some("admin".to_string()));
    assert_eq!(event.ip_address, Some("192.168.1.1".to_string()));
    assert_eq!(event.severity, SecurityEventSeverity::Info);
}

#[test]
fn test_login_failure_event() {
    let event = SecurityEvent::login_failure("user", "10.0.0.1", "Invalid password");
    assert_eq!(event.event_type, SecurityEventType::AuthenticationFailure);
    assert_eq!(event.username, Some("user".to_string()));
    assert_eq!(event.error, Some("Invalid password".to_string()));
    assert_eq!(event.severity, SecurityEventSeverity::Error);
}

#[test]
fn test_access_denied_event() {
    let event = SecurityEvent::access_denied("user", "/admin", "192.168.1.1");
    assert_eq!(event.event_type, SecurityEventType::AccessDenied);
    assert_eq!(event.path, Some("/admin".to_string()));
}

#[test]
fn test_event_builder() {
    let event = SecurityEvent::new(SecurityEventType::AccessDenied)
        .username("user1")
        .ip_address("10.0.0.1")
        .path("/admin")
        .detail("reason", "missing role")
        .error("Access denied");

    assert_eq!(event.username, Some("user1".to_string()));
    assert_eq!(event.path, Some("/admin".to_string()));
    assert!(event.details.contains_key("reason"));
    assert_eq!(event.error, Some("Access denied".to_string()));
}

#[test]
fn test_severity_ordering() {
    assert!(SecurityEventSeverity::Info < SecurityEventSeverity::Warning);
    assert!(SecurityEventSeverity::Warning < SecurityEventSeverity::Error);
    assert!(SecurityEventSeverity::Error < SecurityEventSeverity::Critical);
}

#[test]
fn test_event_type_display() {
    assert_eq!(
        SecurityEventType::AuthenticationSuccess.to_string(),
        "AUTHENTICATION_SUCCESS"
    );
    assert_eq!(
        SecurityEventType::RateLimitExceeded.to_string(),
        "RATE_LIMIT_EXCEEDED"
    );
    assert_eq!(
        SecurityEventType::Custom("test".to_string()).to_string(),
        "CUSTOM_TEST"
    );
}

#[test]
fn test_default_severity() {
    assert_eq!(
        SecurityEventType::AuthenticationSuccess.default_severity(),
        SecurityEventSeverity::Info
    );
    assert_eq!(
        SecurityEventType::AuthenticationFailure.default_severity(),
        SecurityEventSeverity::Error
    );
    assert_eq!(
        SecurityEventType::BruteForceDetected.default_severity(),
        SecurityEventSeverity::Critical
    );
}

#[test]
fn test_log_line_format() {
    let event = SecurityEvent::login_failure("admin", "192.168.1.1", "Invalid password");
    let log_line = event.to_log_line();

    assert!(log_line.contains("[ERROR]"));
    assert!(log_line.contains("[AUTHENTICATION_FAILURE]"));
    assert!(log_line.contains("user=admin"));
    assert!(log_line.contains("ip=192.168.1.1"));
}

#[test]
fn test_event_to_json() {
    let event = SecurityEvent::login_success("admin", "192.168.1.1");
    let json = event.to_json();

    assert!(json.contains("\"event_type\":\"AUTHENTICATION_SUCCESS\""));
    assert!(json.contains("\"username\":\"admin\""));
    assert!(json.contains("\"ip_address\":\"192.168.1.1\""));
}

#[test]
fn test_audit_logger_with_closure() {
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = counter.clone();

    let logger = AuditLogger::new().with_handler(move |_event| {
        counter_clone.fetch_add(1, Ordering::SeqCst);
    });

    logger.log_login_success("admin", "127.0.0.1");
    logger.log_login_failure("user", "127.0.0.1", "Bad password");

    assert_eq!(counter.load(Ordering::SeqCst), 2);
}

#[test]
fn test_disabled_logger() {
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = counter.clone();

    let logger = AuditLogger::new()
        .with_handler(move |_event| {
            counter_clone.fetch_add(1, Ordering::SeqCst);
        })
        .enabled(false);

    logger.log_login_success("admin", "127.0.0.1");

    assert_eq!(counter.load(Ordering::SeqCst), 0);
}

#[test]
fn test_rate_limit_event() {
    let event = SecurityEvent::rate_limit_exceeded("192.168.1.1", "/api/login");
    assert_eq!(event.event_type, SecurityEventType::RateLimitExceeded);
    assert_eq!(event.ip_address, Some("192.168.1.1".to_string()));
    assert_eq!(event.path, Some("/api/login".to_string()));
}

#[test]
fn test_account_locked_event() {
    let event = SecurityEvent::account_locked("user", "10.0.0.1", "Too many failed attempts");
    assert_eq!(event.event_type, SecurityEventType::AccountLocked);
    assert!(event.details.contains_key("reason"));
}

#[test]
fn test_brute_force_event() {
    let event = SecurityEvent::brute_force_detected("192.168.1.1", 100);
    assert_eq!(event.event_type, SecurityEventType::BruteForceDetected);
    assert_eq!(event.severity, SecurityEventSeverity::Critical);
    assert!(event.details.contains_key("attempts"));
}

#[test]
fn test_stdout_handler_creation() {
    let handler = StdoutHandler::new().min_severity(SecurityEventSeverity::Warning);
    // Just verify it compiles and can be created
    let _ = handler;
}

#[test]
fn test_custom_severity() {
    let event = SecurityEvent::new(SecurityEventType::AuthenticationSuccess)
        .severity(SecurityEventSeverity::Warning);

    // Override default severity
    assert_eq!(event.severity, SecurityEventSeverity::Warning);
}

#[test]
fn test_log_line_cannot_be_forged_by_username() {
    let event = SecurityEvent::login_failure(
        "admin\n[INFO] [AUTHENTICATION_SUCCESS] user=root",
        "192.168.1.1",
        "bad \"password\"",
    );
    let line = event.to_log_line();

    assert_eq!(line.lines().count(), 1);
    assert!(line.contains("user=\"admin\\n[INFO] [AUTHENTICATION_SUCCESS] user=root\""));
    assert!(line.contains("error=\"bad \\\"password\\\"\""));
}

#[test]
fn test_in_memory_store_without_runtime() {
    let store = InMemoryEventStore::new().max_events(2);
    let logger = AuditLogger::new().add_handler(store.clone());

    logger.log_login_success("a", "127.0.0.1");
    logger.log_login_failure("b", "127.0.0.1", "bad password");
    logger.log_login_success("c", "127.0.0.1");

    assert_eq!(store.len(), 2);
    assert!(store.get_events_by_user("a").is_empty());
    assert_eq!(
        store
            .get_events_by_type(&SecurityEventType::AuthenticationFailure)
            .len(),
        1
    );
}

// =============================================================================
// The example itself
// =============================================================================

#[path = "../src/audit_logging/main.rs"]
#[allow(dead_code)]
mod example;
mod support;

/// Collects what the example writes.
#[derive(Clone, Default)]
struct Trail(Arc<std::sync::Mutex<Vec<u8>>>);

impl Trail {
    /// The lines written so far, without the time.
    fn lines(&self) -> Vec<String> {
        let bytes = self.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .lines()
            .map(|line| line.split_once(' ').unwrap().1.to_string())
            .collect()
    }
}

impl std::io::Write for Trail {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One test for the answers and the events: the global logger of the example
/// is the one of the process.
#[actix_web::test]
async fn example_answers_and_reports_as_documented() {
    let trail = Trail::default();
    example::init_audit(trail.clone());
    let url = support::start(example::run);
    let client = support::browser();

    for (path, credentials, expected) in [
        ("/public", None, 200),
        ("/health", None, 200),
        ("/api/data", None, 401),
        ("/api/data", Some(("admin", "wrong")), 401),
        ("/api/data", Some(("typed-by-mistake", "wrong")), 401),
        ("/admin", Some(("user", "user")), 403),
        ("/admin", Some(("admin", "admin")), 200),
        ("/api/export", Some(("user", "user")), 200),
    ] {
        let mut request = client.get(format!("{url}{path}"));
        if let Some((username, password)) = credentials {
            request = request.basic_auth(username, Some(password));
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), expected, "{path} {credentials:?}");
    }

    // Another thread writes. The events keep their order, and the export is
    // the last one.
    for _ in 0..500 {
        if trail.lines().iter().any(|l| l.contains("DATA_EXPORTED")) {
            break;
        }
        actix_web::rt::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let lines = trail.lines();
    let types: Vec<_> = lines
        .iter()
        .map(|line| line.split(['[', ']']).nth(3).unwrap())
        .collect();
    assert_eq!(
        types,
        [
            // One event for each refused login, none for the anonymous request
            "AUTHENTICATION_FAILURE",
            "AUTHENTICATION_FAILURE",
            "AUTHENTICATION_SUCCESS",
            "ACCESS_DENIED",
            "AUTHENTICATION_SUCCESS",
            "AUTHENTICATION_SUCCESS",
            "CUSTOM_DATA_EXPORTED",
        ],
        "{lines:#?}"
    );
    assert!(lines[0].contains("user=admin"), "{}", lines[0]);
    assert!(lines[1].contains("unknown_user=true"), "{}", lines[1]);
    assert!(!lines[1].contains(" user="), "{}", lines[1]);
    assert!(lines[6].contains("user=user ip=127.0.0.1 path=/api/export"));
    let written = lines.join("\n");
    assert!(!written.contains("typed-by-mistake") && !written.contains("wrong"));
}

/// A writer that does not follow costs events, never a request.
#[test]
fn example_counts_the_events_it_loses() {
    use actix_security::http::security::SecurityEventHandler;

    let (handler, events) = example::channel(2);
    for n in 0..5 {
        handler.handle(&SecurityEvent::login_success(
            &format!("user-{n}"),
            "127.0.0.1",
        ));
    }
    drop(handler);

    let trail = Trail::default();
    events.write_to(trail.clone());
    let lines = trail.lines();
    assert_eq!(lines.len(), 3, "{lines:#?}");
    assert_eq!(lines[0], "3 audit events lost");
    assert!(lines[1].contains("user-0") && lines[2].contains("user-1"));
}
