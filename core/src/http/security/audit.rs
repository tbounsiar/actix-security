//! Security Audit Logging system.
//!
//! Provides comprehensive logging of security-related events for compliance,
//! debugging, and threat detection.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `AuthenticationEventPublisher` and
//! `ApplicationEventPublisher` for security events.
//!
//! # Example
//!
//! ```ignore
//! use actix_security::http::security::audit::{AuditLogger, SecurityEvent};
//!
//! // Create an audit logger
//! let audit_logger = AuditLogger::new()
//!     .with_handler(|event| {
//!         println!("[AUDIT] {:?}", event);
//!     });
//!
//! // Log events
//! audit_logger.log(SecurityEvent::login_success("admin", "192.168.1.1"));
//! ```
//!
//! # Built-in Events
//!
//! The components of the crate report their own events: failed logins,
//! refused tokens, locked accounts, ended sessions, rejected requests. Each
//! one is a `tracing` event of the target `actix_security::audit`, and goes to
//! the logger given to [`init_global_logger`] when there is one. The guide
//! has the catalogue: name, level, when, fields.
//!
//! An application that sets a global logger does not log these facts itself,
//! or it would have them twice. [`TracingHandler`] skips them for the same
//! reason: they are in the `tracing` output already.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use derive_more::{Display, Error};

/// Target of the `tracing` events of this crate.
pub(crate) const TARGET: &str = "actix_security::audit";

/// Errors raised by the audit module.
#[derive(Debug, Display, Error, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// The global logger was already initialized, explicitly or lazily by
    /// a call to [`global_logger`] / [`audit_log`].
    #[display("global audit logger already initialized")]
    AlreadyInitialized,
}

/// Security event types for audit logging.
///
/// More variants may be added: a `match` needs a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityEventType {
    // Authentication events
    /// Successful login
    AuthenticationSuccess,
    /// Credentials were presented and refused
    AuthenticationFailure,
    /// Request without credentials
    AuthenticationAnonymous,
    /// Anonymous request to a resource that needs a user
    AuthenticationRequired,
    /// Credentials not checked: the server is too busy
    AuthenticationUnavailable,
    /// Credentials not checked: the store, the directory, the token verifier
    /// or the check itself failed
    AuthenticationBackendError,
    /// The limit on concurrent password checks refused some
    PasswordCheckRefused,
    /// The JWK Set could not be fetched
    JwksRefreshFailed,
    /// User logout
    Logout,
    /// Session created
    SessionCreated,
    /// Session destroyed
    SessionDestroyed,
    /// Session expired
    SessionExpired,

    // Authorization events
    /// Access granted to resource
    AccessGranted,
    /// Access denied to resource
    AccessDenied,
    /// Insufficient permissions
    InsufficientPermissions,
    /// A permission check could not be decided
    PermissionEvaluationError,

    // Request events
    /// Request path rejected by the firewall
    FirewallRejected,
    /// WebSocket handshake from an origin that is not accepted
    WebSocketOriginRejected,

    // Account events
    /// Account locked due to failed attempts
    AccountLocked,
    /// A full table of failed attempts dropped records in use
    AccountLockRecordsDropped,
    /// Account unlocked
    AccountUnlocked,
    /// Password changed
    PasswordChanged,
    /// Password reset requested
    PasswordResetRequested,

    // Token events
    /// Token generated
    TokenGenerated,
    /// Token refreshed
    TokenRefreshed,
    /// Token revoked
    TokenRevoked,
    /// Token expired
    TokenExpired,
    /// Invalid token used
    InvalidToken,

    // Rate limiting events
    /// Rate limit exceeded
    RateLimitExceeded,
    /// Rate limit warning (approaching limit)
    RateLimitWarning,

    // CSRF events
    /// CSRF validation failed
    CsrfValidationFailed,
    /// Missing CSRF token
    CsrfTokenMissing,

    // Suspicious activity
    /// Potential brute force attack detected
    BruteForceDetected,
    /// Suspicious IP address
    SuspiciousIp,
    /// Multiple failed attempts from same source
    MultipleFailures,

    // Custom events
    /// Custom security event
    Custom(String),
}

impl fmt::Display for SecurityEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecurityEventType::AuthenticationSuccess => write!(f, "AUTHENTICATION_SUCCESS"),
            SecurityEventType::AuthenticationFailure => write!(f, "AUTHENTICATION_FAILURE"),
            SecurityEventType::AuthenticationAnonymous => write!(f, "AUTHENTICATION_ANONYMOUS"),
            SecurityEventType::AuthenticationRequired => write!(f, "AUTHENTICATION_REQUIRED"),
            SecurityEventType::AuthenticationUnavailable => write!(f, "AUTHENTICATION_UNAVAILABLE"),
            SecurityEventType::AuthenticationBackendError => {
                write!(f, "AUTHENTICATION_BACKEND_ERROR")
            }
            SecurityEventType::PasswordCheckRefused => write!(f, "PASSWORD_CHECK_REFUSED"),
            SecurityEventType::JwksRefreshFailed => write!(f, "JWKS_REFRESH_FAILED"),
            SecurityEventType::Logout => write!(f, "LOGOUT"),
            SecurityEventType::SessionCreated => write!(f, "SESSION_CREATED"),
            SecurityEventType::SessionDestroyed => write!(f, "SESSION_DESTROYED"),
            SecurityEventType::SessionExpired => write!(f, "SESSION_EXPIRED"),
            SecurityEventType::AccessGranted => write!(f, "ACCESS_GRANTED"),
            SecurityEventType::AccessDenied => write!(f, "ACCESS_DENIED"),
            SecurityEventType::InsufficientPermissions => write!(f, "INSUFFICIENT_PERMISSIONS"),
            SecurityEventType::PermissionEvaluationError => {
                write!(f, "PERMISSION_EVALUATION_ERROR")
            }
            SecurityEventType::FirewallRejected => write!(f, "FIREWALL_REJECTED"),
            SecurityEventType::WebSocketOriginRejected => write!(f, "WEBSOCKET_ORIGIN_REJECTED"),
            SecurityEventType::AccountLocked => write!(f, "ACCOUNT_LOCKED"),
            SecurityEventType::AccountLockRecordsDropped => {
                write!(f, "ACCOUNT_LOCK_RECORDS_DROPPED")
            }
            SecurityEventType::AccountUnlocked => write!(f, "ACCOUNT_UNLOCKED"),
            SecurityEventType::PasswordChanged => write!(f, "PASSWORD_CHANGED"),
            SecurityEventType::PasswordResetRequested => write!(f, "PASSWORD_RESET_REQUESTED"),
            SecurityEventType::TokenGenerated => write!(f, "TOKEN_GENERATED"),
            SecurityEventType::TokenRefreshed => write!(f, "TOKEN_REFRESHED"),
            SecurityEventType::TokenRevoked => write!(f, "TOKEN_REVOKED"),
            SecurityEventType::TokenExpired => write!(f, "TOKEN_EXPIRED"),
            SecurityEventType::InvalidToken => write!(f, "INVALID_TOKEN"),
            SecurityEventType::RateLimitExceeded => write!(f, "RATE_LIMIT_EXCEEDED"),
            SecurityEventType::RateLimitWarning => write!(f, "RATE_LIMIT_WARNING"),
            SecurityEventType::CsrfValidationFailed => write!(f, "CSRF_VALIDATION_FAILED"),
            SecurityEventType::CsrfTokenMissing => write!(f, "CSRF_TOKEN_MISSING"),
            SecurityEventType::BruteForceDetected => write!(f, "BRUTE_FORCE_DETECTED"),
            SecurityEventType::SuspiciousIp => write!(f, "SUSPICIOUS_IP"),
            SecurityEventType::MultipleFailures => write!(f, "MULTIPLE_FAILURES"),
            SecurityEventType::Custom(name) => write!(f, "CUSTOM_{}", name.to_uppercase()),
        }
    }
}

/// Severity level of security events.
///
/// More variants may be added: a `match` needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum SecurityEventSeverity {
    /// Normal traffic, one event or more for each request (anonymous request,
    /// access granted)
    Debug,
    /// Informational (successful operations)
    #[default]
    Info,
    /// Warning (potential issues)
    Warning,
    /// Error (failed operations)
    Error,
    /// Critical (security threats)
    Critical,
}

impl fmt::Display for SecurityEventSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecurityEventSeverity::Debug => write!(f, "DEBUG"),
            SecurityEventSeverity::Info => write!(f, "INFO"),
            SecurityEventSeverity::Warning => write!(f, "WARNING"),
            SecurityEventSeverity::Error => write!(f, "ERROR"),
            SecurityEventSeverity::Critical => write!(f, "CRITICAL"),
        }
    }
}

impl SecurityEventType {
    /// Get the default severity for this event type.
    pub fn default_severity(&self) -> SecurityEventSeverity {
        match self {
            SecurityEventType::AuthenticationAnonymous
            | SecurityEventType::AuthenticationRequired
            | SecurityEventType::AuthenticationUnavailable => SecurityEventSeverity::Debug,

            SecurityEventType::AuthenticationSuccess
            | SecurityEventType::Logout
            | SecurityEventType::SessionCreated
            | SecurityEventType::AccessGranted
            | SecurityEventType::TokenGenerated
            | SecurityEventType::TokenRefreshed
            | SecurityEventType::PasswordChanged => SecurityEventSeverity::Info,

            SecurityEventType::SessionExpired
            | SecurityEventType::TokenExpired
            | SecurityEventType::PasswordCheckRefused
            | SecurityEventType::JwksRefreshFailed
            | SecurityEventType::AccountLockRecordsDropped
            | SecurityEventType::RateLimitWarning => SecurityEventSeverity::Warning,

            SecurityEventType::AuthenticationFailure
            | SecurityEventType::SessionDestroyed
            | SecurityEventType::AuthenticationBackendError
            | SecurityEventType::AccessDenied
            | SecurityEventType::InsufficientPermissions
            | SecurityEventType::PermissionEvaluationError
            | SecurityEventType::FirewallRejected
            | SecurityEventType::WebSocketOriginRejected
            | SecurityEventType::TokenRevoked
            | SecurityEventType::InvalidToken
            | SecurityEventType::RateLimitExceeded
            | SecurityEventType::CsrfValidationFailed
            | SecurityEventType::CsrfTokenMissing
            | SecurityEventType::AccountLocked
            | SecurityEventType::PasswordResetRequested => SecurityEventSeverity::Error,

            SecurityEventType::BruteForceDetected
            | SecurityEventType::SuspiciousIp
            | SecurityEventType::MultipleFailures => SecurityEventSeverity::Critical,

            SecurityEventType::AccountUnlocked | SecurityEventType::Custom(_) => {
                SecurityEventSeverity::Info
            }
        }
    }
}

/// A security audit event.
#[derive(Debug, Clone)]
pub struct SecurityEvent {
    /// Unique event ID
    pub id: String,
    /// Event timestamp (Unix epoch milliseconds)
    pub timestamp: u64,
    /// Event type
    pub event_type: SecurityEventType,
    /// Event severity
    pub severity: SecurityEventSeverity,
    /// Username (if applicable)
    pub username: Option<String>,
    /// Source IP address
    pub ip_address: Option<String>,
    /// User agent
    pub user_agent: Option<String>,
    /// Request path
    pub path: Option<String>,
    /// HTTP method
    pub method: Option<String>,
    /// Additional details
    pub details: HashMap<String, String>,
    /// Error message (for failure events)
    pub error: Option<String>,
    /// Reported by a component of the crate, which also emitted it through
    /// `tracing`: [`TracingHandler`] would write it a second time.
    already_traced: bool,
}

impl SecurityEvent {
    /// Create a new security event.
    pub fn new(event_type: SecurityEventType) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            id: generate_event_id(),
            timestamp: now,
            severity: event_type.default_severity(),
            event_type,
            username: None,
            ip_address: None,
            user_agent: None,
            path: None,
            method: None,
            details: HashMap::new(),
            error: None,
            already_traced: false,
        }
    }

    /// An event that its component emits through `tracing` itself.
    pub(crate) fn already_traced(
        event_type: SecurityEventType,
        severity: SecurityEventSeverity,
    ) -> Self {
        let mut event = Self::new(event_type).severity(severity);
        event.already_traced = true;
        event
    }

    /// Set the username.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Set the IP address.
    pub fn ip_address(mut self, ip: impl Into<String>) -> Self {
        self.ip_address = Some(ip.into());
        self
    }

    /// Set the user agent.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    /// Set the request path.
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Set the HTTP method.
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Set the severity (overrides default).
    pub fn severity(mut self, severity: SecurityEventSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Add a detail.
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    /// Set the error message.
    pub fn error(mut self, error: impl Into<String>) -> Self {
        self.error = Some(error.into());
        self
    }

    // Convenience constructors

    /// Create a login success event.
    pub fn login_success(username: &str, ip: &str) -> Self {
        Self::new(SecurityEventType::AuthenticationSuccess)
            .username(username)
            .ip_address(ip)
    }

    /// Create a login failure event.
    pub fn login_failure(username: &str, ip: &str, reason: &str) -> Self {
        Self::new(SecurityEventType::AuthenticationFailure)
            .username(username)
            .ip_address(ip)
            .error(reason)
    }

    /// Create an access denied event.
    pub fn access_denied(username: &str, path: &str, ip: &str) -> Self {
        Self::new(SecurityEventType::AccessDenied)
            .username(username)
            .path(path)
            .ip_address(ip)
    }

    /// Create a rate limit exceeded event.
    pub fn rate_limit_exceeded(ip: &str, path: &str) -> Self {
        Self::new(SecurityEventType::RateLimitExceeded)
            .ip_address(ip)
            .path(path)
    }

    /// Create an account locked event.
    pub fn account_locked(username: &str, ip: &str, reason: &str) -> Self {
        Self::new(SecurityEventType::AccountLocked)
            .username(username)
            .ip_address(ip)
            .detail("reason", reason)
    }

    /// Create a brute force detected event.
    pub fn brute_force_detected(ip: &str, attempts: u32) -> Self {
        Self::new(SecurityEventType::BruteForceDetected)
            .ip_address(ip)
            .detail("attempts", attempts.to_string())
    }

    /// Format the event as a single log line.
    ///
    /// Values are taken from untrusted input (a username is whatever the
    /// client typed), so they are escaped: control characters, quotes,
    /// spaces and `=` cause the value to be quoted with `\n`, `\"`, `\u{..}`
    /// style escapes. The Unicode line and paragraph separators and the
    /// bidirectional formatting characters are escaped too. The output never
    /// contains a line break.
    ///
    /// The name of a [`Custom`](SecurityEventType::Custom) event is written as
    /// it is unless it holds one of these characters, a quote, a backslash,
    /// `=` or a square bracket; it is then quoted and escaped as well.
    pub fn to_log_line(&self) -> String {
        let mut parts = vec![
            format!("[{}]", self.severity),
            format!("[{}]", log_event_type(&self.event_type)),
        ];

        if let Some(ref username) = self.username {
            parts.push(format!("user={}", log_value(username)));
        }
        if let Some(ref ip) = self.ip_address {
            parts.push(format!("ip={}", log_value(ip)));
        }
        if let Some(ref path) = self.path {
            parts.push(format!("path={}", log_value(path)));
        }
        if let Some(ref error) = self.error {
            parts.push(format!("error={}", log_quoted(error)));
        }
        let mut details: Vec<_> = self.details.iter().collect();
        details.sort();
        for (k, v) in details {
            parts.push(format!("{}={}", log_value(k), log_value(v)));
        }

        parts.join(" ")
    }

    /// Format the event as JSON.
    ///
    /// Requires features that include serde (e.g., `jwt` or `session` features).
    #[cfg(any(feature = "jwt", feature = "session", feature = "oauth2"))]
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.to_log_line())
    }

    /// Format the event as a simple JSON-like string (without serde).
    #[cfg(not(any(feature = "jwt", feature = "session", feature = "oauth2")))]
    pub fn to_json(&self) -> String {
        self.to_log_line()
    }
}

#[cfg(any(feature = "jwt", feature = "session", feature = "oauth2"))]
impl serde::Serialize for SecurityEvent {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("SecurityEvent", 11)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("timestamp", &self.timestamp)?;
        state.serialize_field("event_type", &self.event_type.to_string())?;
        state.serialize_field("severity", &self.severity.to_string())?;
        state.serialize_field("username", &self.username)?;
        state.serialize_field("ip_address", &self.ip_address)?;
        state.serialize_field("user_agent", &self.user_agent)?;
        state.serialize_field("path", &self.path)?;
        state.serialize_field("method", &self.method)?;
        state.serialize_field("details", &self.details)?;
        state.serialize_field("error", &self.error)?;
        state.end()
    }
}

/// Generate a unique event ID.
fn generate_event_id() -> String {
    use rand::Rng;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    let random: u32 = rand::thread_rng().gen();
    format!("{:x}-{:08x}", timestamp, random)
}

fn is_plain_log_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '-' | '_' | '.' | ':' | '@' | '/' | '[' | ']' | '+' | ',')
}

/// Renders a value for `to_log_line`: bare when it only contains plain
/// characters, quoted and escaped otherwise.
fn log_value(value: &str) -> String {
    if !value.is_empty() && value.chars().all(is_plain_log_char) {
        value.to_string()
    } else {
        log_quoted(value)
    }
}

/// Renders an event type for a log. Only a `Custom` name can need quoting.
/// Brackets are escaped as well: they delimit the event type in the line.
fn log_event_type(event_type: &SecurityEventType) -> String {
    let name = event_type.to_string();
    if name
        .chars()
        .any(|c| matches!(c, '[' | ']' | '=' | '"' | '\\') || is_unsafe_log_char(c))
    {
        log_quoted(&name)
            .replace('[', "\\u{5b}")
            .replace(']', "\\u{5d}")
    } else {
        name
    }
}

/// Characters that end a line, move the cursor or reorder the text around
/// them for whoever reads the log.
fn is_unsafe_log_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Quotes a value and escapes everything that could break the line or the
/// quoting: backslash, double quote and the unsafe characters.
fn log_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_log_char(c) => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Trait for handling security events.
///
/// # Implementing
///
/// - Return quickly. `handle` runs where the event happened: for a built-in
///   event, on the thread that serves the request and before its response is
///   sent. A handler that writes to a database or calls a service delays
///   every request of that worker: send a clone of the event through a
///   channel to a thread or a task that does the work.
/// - The channel must be bounded, or refuse when it is full: a client decides
///   how many events there are.
/// - Do the same work whoever the event is about. A handler that is slower
///   for a name that exists tells which names do, through the time of the
///   failed logins.
/// - A panic of the handler on a built-in event is caught: the request goes
///   on, the other handlers get the event, and an `AUDIT_HANDLER_PANICKED`
///   error is emitted through `tracing`. It is not caught in
///   [`AuditLogger::log`], nor with `panic = "abort"`.
pub trait SecurityEventHandler: Send + Sync {
    /// Handle a security event.
    fn handle(&self, event: &SecurityEvent);
}

/// Simple logging handler that prints to stdout.
#[derive(Default)]
pub struct StdoutHandler {
    min_severity: SecurityEventSeverity,
}

impl StdoutHandler {
    /// Create a new stdout handler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set minimum severity to log.
    pub fn min_severity(mut self, severity: SecurityEventSeverity) -> Self {
        self.min_severity = severity;
        self
    }
}

impl SecurityEventHandler for StdoutHandler {
    fn handle(&self, event: &SecurityEvent) {
        if event.severity >= self.min_severity {
            println!("[SECURITY] {}", event.to_log_line());
        }
    }
}

/// Handler that emits security events using the `tracing` crate.
///
/// This integrates security audit logging with the broader Rust ecosystem's
/// tracing infrastructure, allowing security events to be processed by any
/// tracing subscriber (console, file, OpenTelemetry, etc.).
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::audit::{AuditLogger, TracingHandler};
/// use tracing_subscriber;
///
/// // Initialize tracing subscriber
/// tracing_subscriber::fmt::init();
///
/// // Create audit logger with tracing handler
/// let logger = AuditLogger::new().add_handler(TracingHandler::new());
/// ```
///
/// For the events of the application. The built-in ones are emitted through
/// `tracing` by the component that reports them, and this handler skips them
/// so that each is written once.
#[derive(Default, Clone, Copy)]
pub struct TracingHandler;

impl TracingHandler {
    /// Create a new tracing handler.
    ///
    /// Events are emitted to the `actix_security::audit` target.
    pub fn new() -> Self {
        Self
    }
}

impl SecurityEventHandler for TracingHandler {
    fn handle(&self, event: &SecurityEvent) {
        if event.already_traced {
            return;
        }

        // Debug formatting quotes and escapes the values, so a username
        // containing a line break cannot forge a log record.
        let username = event.username.as_deref().unwrap_or("-");
        let ip = event.ip_address.as_deref().unwrap_or("-");
        let path = event.path.as_deref().unwrap_or("-");
        let method = event.method.as_deref().unwrap_or("-");
        let event_type = log_event_type(&event.event_type);
        let error_msg = event.error.as_deref().unwrap_or("");

        match event.severity {
            SecurityEventSeverity::Debug => {
                tracing::debug!(
                    target: "actix_security::audit",
                    event_type = %event_type,
                    user = ?username,
                    ip = ?ip,
                    path = ?path,
                    method = ?method,
                    "Security event"
                );
            }
            SecurityEventSeverity::Info => {
                tracing::info!(
                    target: "actix_security::audit",
                    event_type = %event_type,
                    user = ?username,
                    ip = ?ip,
                    path = ?path,
                    method = ?method,
                    "Security event"
                );
            }
            SecurityEventSeverity::Warning => {
                tracing::warn!(
                    target: "actix_security::audit",
                    event_type = %event_type,
                    user = ?username,
                    ip = ?ip,
                    path = ?path,
                    method = ?method,
                    "Security warning"
                );
            }
            SecurityEventSeverity::Error => {
                tracing::error!(
                    target: "actix_security::audit",
                    event_type = %event_type,
                    user = ?username,
                    ip = ?ip,
                    path = ?path,
                    method = ?method,
                    error = ?error_msg,
                    "Security error"
                );
            }
            SecurityEventSeverity::Critical => {
                tracing::error!(
                    target: "actix_security::audit",
                    event_type = %event_type,
                    user = ?username,
                    ip = ?ip,
                    path = ?path,
                    method = ?method,
                    error = ?error_msg,
                    severity = "CRITICAL",
                    "Critical security event"
                );
            }
        }
    }
}

/// Handler that calls a closure.
pub struct ClosureHandler<F>
where
    F: Fn(&SecurityEvent) + Send + Sync,
{
    handler: F,
}

impl<F> ClosureHandler<F>
where
    F: Fn(&SecurityEvent) + Send + Sync,
{
    /// Create a new closure handler.
    pub fn new(handler: F) -> Self {
        Self { handler }
    }
}

impl<F> SecurityEventHandler for ClosureHandler<F>
where
    F: Fn(&SecurityEvent) + Send + Sync,
{
    fn handle(&self, event: &SecurityEvent) {
        (self.handler)(event);
    }
}

/// In-memory event store for testing and debugging.
///
/// Events are kept in a bounded queue guarded by a `std::sync::Mutex`, so
/// `handle` records them synchronously whether or not a Tokio runtime is
/// running. When the store is full the oldest event is dropped.
#[derive(Clone)]
pub struct InMemoryEventStore {
    events: Arc<Mutex<VecDeque<SecurityEvent>>>,
    max_events: usize,
}

impl Default for InMemoryEventStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryEventStore {
    /// Create a new in-memory store.
    pub fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(VecDeque::new())),
            max_events: 10000,
        }
    }

    /// Set maximum events to keep.
    pub fn max_events(mut self, max: usize) -> Self {
        self.max_events = max;
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<SecurityEvent>> {
        // A poisoned lock only means a handler panicked mid-push; the queue
        // itself is still consistent.
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Get all stored events, oldest first.
    pub fn get_events(&self) -> Vec<SecurityEvent> {
        self.lock().iter().cloned().collect()
    }

    /// Get events filtered by type.
    pub fn get_events_by_type(&self, event_type: &SecurityEventType) -> Vec<SecurityEvent> {
        self.lock()
            .iter()
            .filter(|e| &e.event_type == event_type)
            .cloned()
            .collect()
    }

    /// Get events for a specific user.
    pub fn get_events_by_user(&self, username: &str) -> Vec<SecurityEvent> {
        self.lock()
            .iter()
            .filter(|e| e.username.as_deref() == Some(username))
            .cloned()
            .collect()
    }

    /// Number of stored events.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Clear all events.
    pub fn clear(&self) {
        self.lock().clear();
    }
}

impl SecurityEventHandler for InMemoryEventStore {
    fn handle(&self, event: &SecurityEvent) {
        let mut events = self.lock();
        events.push_back(event.clone());
        while events.len() > self.max_events {
            events.pop_front();
        }
    }
}

/// The main audit logger.
#[derive(Clone)]
pub struct AuditLogger {
    handlers: Arc<Vec<Arc<dyn SecurityEventHandler>>>,
    enabled: bool,
    min_severity: SecurityEventSeverity,
}

impl Default for AuditLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLogger {
    /// Create a new audit logger with no handlers.
    pub fn new() -> Self {
        Self {
            handlers: Arc::new(Vec::new()),
            enabled: true,
            min_severity: SecurityEventSeverity::Info,
        }
    }

    /// Create an audit logger with stdout logging.
    pub fn with_stdout() -> Self {
        Self::new().add_handler(StdoutHandler::new())
    }

    /// Add an event handler.
    pub fn add_handler<H: SecurityEventHandler + 'static>(mut self, handler: H) -> Self {
        let handlers = Arc::make_mut(&mut self.handlers);
        handlers.push(Arc::new(handler));
        self
    }

    /// Add a closure as event handler.
    pub fn with_handler<F>(self, handler: F) -> Self
    where
        F: Fn(&SecurityEvent) + Send + Sync + 'static,
    {
        self.add_handler(ClosureHandler::new(handler))
    }

    /// Enable or disable the logger.
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Drop the events below `severity` (default: `Info`).
    ///
    /// `Debug` lets through the events of normal traffic: each anonymous
    /// request, each access granted.
    pub fn min_severity(mut self, severity: SecurityEventSeverity) -> Self {
        self.min_severity = severity;
        self
    }

    fn accepts(&self, severity: SecurityEventSeverity) -> bool {
        self.enabled && !self.handlers.is_empty() && severity >= self.min_severity
    }

    /// Log a security event.
    pub fn log(&self, event: SecurityEvent) {
        if !self.accepts(event.severity) {
            return;
        }

        for handler in self.handlers.iter() {
            handler.handle(&event);
        }
    }

    /// Hands a built-in event to every handler. A handler that panics must
    /// not end a request, nor keep the event from the other handlers.
    fn log_built_in(&self, event: &SecurityEvent) {
        for handler in self.handlers.iter() {
            if catch_unwind(AssertUnwindSafe(|| handler.handle(event))).is_err() {
                tracing::error!(
                    target: TARGET,
                    event_type = "AUDIT_HANDLER_PANICKED",
                    lost_event = %event.event_type,
                    "An audit event handler panicked"
                );
            }
        }
    }

    /// Log a login success event.
    pub fn log_login_success(&self, username: &str, ip: &str) {
        self.log(SecurityEvent::login_success(username, ip));
    }

    /// Log a login failure event.
    pub fn log_login_failure(&self, username: &str, ip: &str, reason: &str) {
        self.log(SecurityEvent::login_failure(username, ip, reason));
    }

    /// Log an access denied event.
    pub fn log_access_denied(&self, username: &str, path: &str, ip: &str) {
        self.log(SecurityEvent::access_denied(username, path, ip));
    }

    /// Log a rate limit exceeded event.
    pub fn log_rate_limit_exceeded(&self, ip: &str, path: &str) {
        self.log(SecurityEvent::rate_limit_exceeded(ip, path));
    }
}

/// Global audit logger instance.
static GLOBAL_LOGGER: std::sync::OnceLock<AuditLogger> = std::sync::OnceLock::new();

/// Initialize the global audit logger.
///
/// It receives the events the application logs with [`audit_log`] and those
/// the components of the crate report by themselves. Call it at startup,
/// before the server takes requests: nothing is kept for a logger that comes
/// later.
///
/// Must be called before the first [`global_logger`] or [`audit_log`] call:
/// those lazily install a logger without handlers, after which this
/// function returns [`AuditError::AlreadyInitialized`] and the given logger
/// is discarded.
pub fn init_global_logger(logger: AuditLogger) -> Result<(), AuditError> {
    GLOBAL_LOGGER
        .set(logger)
        .map_err(|_| AuditError::AlreadyInitialized)
}

/// Whether the global logger takes the events of this severity.
///
/// Reads the logger without installing one: a component that reports an
/// event early must not make a later [`init_global_logger`] fail.
pub(crate) fn listens(severity: SecurityEventSeverity) -> bool {
    GLOBAL_LOGGER
        .get()
        .is_some_and(|logger| logger.accepts(severity))
}

/// Hands a built-in event to the global logger, if there is one.
pub(crate) fn deliver(event: impl FnOnce() -> SecurityEvent) {
    if let Some(logger) = GLOBAL_LOGGER.get() {
        let event = event();
        if logger.accepts(event.severity) {
            logger.log_built_in(&event);
        }
    }
}

/// Get the global audit logger.
pub fn global_logger() -> &'static AuditLogger {
    GLOBAL_LOGGER.get_or_init(AuditLogger::new)
}

/// Log a security event using the global logger.
pub fn audit_log(event: SecurityEvent) {
    global_logger().log(event);
}

// Which helpers are used depends on the components that are enabled.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod testing;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_creation() {
        let event = SecurityEvent::login_success("admin", "192.168.1.1");
        assert_eq!(event.event_type, SecurityEventType::AuthenticationSuccess);
        assert_eq!(event.username, Some("admin".to_string()));
        assert_eq!(event.ip_address, Some("192.168.1.1".to_string()));
        assert_eq!(event.severity, SecurityEventSeverity::Info);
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
            SecurityEventType::Custom("test".to_string()).to_string(),
            "CUSTOM_TEST"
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
    fn log_line_escapes_control_characters() {
        let forged = "admin\n[INFO] [AUTHENTICATION_SUCCESS] user=root";
        let event = SecurityEvent::login_failure(forged, "192.168.1.1", "bad \"quote\"\r\n")
            .detail("note", "tab\there\u{1b}[0m");
        let line = event.to_log_line();

        assert_eq!(line.lines().count(), 1);
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(!line.contains('\u{1b}'));
        assert!(line.contains("user=\"admin\\n[INFO] [AUTHENTICATION_SUCCESS] user=root\""));
        assert!(line.contains("error=\"bad \\\"quote\\\"\\r\\n\""));
        assert!(line.contains("note=\"tab\\there\\u{1b}[0m\""));
    }

    #[test]
    fn log_line_quotes_values_with_spaces_and_equals() {
        let event = SecurityEvent::new(SecurityEventType::AccessDenied)
            .username("john doe")
            .detail("k=v", "a=b");
        let line = event.to_log_line();
        assert!(line.contains("user=\"john doe\""));
        assert!(line.contains("\"k=v\"=\"a=b\""));
    }

    #[test]
    fn log_line_escapes_a_custom_event_name() {
        let line = |name: &str| {
            SecurityEvent::new(SecurityEventType::Custom(name.to_string())).to_log_line()
        };

        assert_eq!(
            line("backup\n[CRITICAL] [LOGIN_SUCCESS] user=admin"),
            "[INFO] [\"CUSTOM_BACKUP\\n\\u{5b}CRITICAL\\u{5d} \
             \\u{5b}LOGIN_SUCCESS\\u{5d} USER=ADMIN\"]"
        );
        assert_eq!(
            line("a] user=admin"),
            "[INFO] [\"CUSTOM_A\\u{5d} USER=ADMIN\"]"
        );
        assert_eq!(line("a\"\\"), "[INFO] [\"CUSTOM_A\\\"\\\\\"]");

        // Names that cannot be mistaken for something else stay as they were
        assert_eq!(line("password_changed"), "[INFO] [CUSTOM_PASSWORD_CHANGED]");
        assert_eq!(line("clé changée"), "[INFO] [CUSTOM_CLÉ CHANGÉE]");
    }

    #[test]
    fn log_line_escapes_unicode_separators_and_bidi_formatting() {
        for c in [
            '\u{85}', '\u{2028}', '\u{2029}', '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}',
            '\u{202e}', '\u{2066}', '\u{2069}',
        ] {
            let hostile = format!("a{c}b");
            let mut event = SecurityEvent::new(SecurityEventType::Custom(hostile.clone()))
                .username(hostile.clone())
                .ip_address(hostile.clone())
                .path(hostile.clone())
                .error(hostile.clone());
            event = event.detail(hostile.clone(), hostile);

            let line = event.to_log_line();
            assert!(!line.contains(c), "{line:?}");
            let escaped = format!("\\u{{{:x}}}", c as u32);
            assert_eq!(line.matches(&escaped).count(), 7, "{line}");
        }

        let event = SecurityEvent::login_success("josé", "::1");
        assert_eq!(
            event.to_log_line(),
            "[INFO] [AUTHENTICATION_SUCCESS] user=\"josé\" ip=::1"
        );
    }

    #[test]
    fn tracing_handler_escapes_a_custom_event_name() {
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};
        use tracing::span;

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<String>>);

        impl Visit for Capture {
            fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
                if field.name() == "event_type" {
                    *self.0.lock().unwrap() = format!("{value:?}");
                }
            }
        }

        impl tracing::Subscriber for Capture {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
                span::Id::from_u64(1)
            }
            fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
            fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                event.record(&mut self.clone());
            }
            fn enter(&self, _: &span::Id) {}
            fn exit(&self, _: &span::Id) {}
        }

        let capture = Capture::default();
        tracing::subscriber::with_default(capture.clone(), || {
            TracingHandler::new().handle(&SecurityEvent::new(SecurityEventType::Custom(
                "a\nb".to_string(),
            )));
        });
        assert_eq!(*capture.0.lock().unwrap(), "\"CUSTOM_A\\nB\"");
    }

    #[test]
    fn in_memory_store_records_without_runtime() {
        let store = InMemoryEventStore::new().max_events(2);
        let logger = AuditLogger::new().add_handler(store.clone());

        logger.log_login_success("a", "127.0.0.1");
        logger.log_login_success("b", "127.0.0.1");
        logger.log_login_success("c", "127.0.0.1");

        assert_eq!(store.len(), 2);
        let users: Vec<_> = store
            .get_events()
            .into_iter()
            .map(|e| e.username.unwrap())
            .collect();
        assert_eq!(users, vec!["b", "c"]);
        assert_eq!(store.get_events_by_user("c").len(), 1);
        store.clear();
        assert!(store.is_empty());
    }

    #[test]
    fn init_global_logger_reports_already_initialized() {
        // Installs the logger the tests of this crate share.
        let _captured = testing::Captured::start();
        assert_eq!(
            init_global_logger(AuditLogger::new()),
            Err(AuditError::AlreadyInitialized)
        );
    }

    #[test]
    fn test_default_severity() {
        assert_eq!(
            SecurityEventType::AuthenticationSuccess.default_severity(),
            SecurityEventSeverity::Info
        );
        assert_eq!(
            SecurityEventType::BruteForceDetected.default_severity(),
            SecurityEventSeverity::Critical
        );
    }

    #[test]
    fn test_audit_logger_with_closure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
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
        use std::sync::atomic::{AtomicUsize, Ordering};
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
}
