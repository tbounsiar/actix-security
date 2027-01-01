//! How the components of the crate report a security event (internal).
//!
//! A component that refuses something builds a [`Report`] and emits it. With
//! the `audit` feature that gives one `tracing` event, and one
//! `SecurityEvent` for the global logger when the application set one. With
//! the `metrics` feature it is counted.
//!
//! The callers need no `cfg`:
//!
//! - with `audit` or `metrics`, a report holds what happened, and
//!   [`Refusals`] keeps it until the end of the request is known;
//! - with `audit`, it also holds the record to write: account, address,
//!   path, details;
//! - without either, the types are empty and their methods do nothing.
//!
//! Rules for a caller:
//!
//! - One report for one fact. The component that knows the reason reports,
//!   the ones that call it do not.
//! - An authenticator hands its report to [`Refusals`] instead of emitting
//!   it: only the middleware knows whether another authenticator accepted
//!   the request.
//! - Never pass a password, a token, a key, a session identifier or a SAML
//!   document. Reasons and credential kinds are `&'static str` for that.
//! - [`Report::user`] takes the name of an account. A name nobody confirmed
//!   may be a password typed in the wrong field: use [`Report::account`].
//! - Emit outside any lock: the handlers and the metrics recorder of the
//!   application run in `emit`.

// Which items are used depends on the enabled features, and the disabled
// variant reads nothing.
#![allow(dead_code)]

#[cfg(not(any(feature = "audit", feature = "metrics")))]
pub(crate) use disabled::{authentication, handler_refusal, Refusals, Report};
#[cfg(any(feature = "audit", feature = "metrics"))]
pub(crate) use enabled::{authentication, handler_refusal, Refusals, Report};

/// What happened. The catalogue in `docs/src/features/audit-logging.md` has
/// one line for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    AuthenticationSuccess,
    AuthenticationFailure,
    AuthenticationAnonymous,
    AuthenticationRequired,
    AuthenticationUnavailable,
    AuthenticationBackendError,
    PasswordCheckRefused,
    JwksRefreshFailed,
    AccountLocked,
    AccountLockRecordsDropped,
    SessionCreated,
    SessionExpired,
    Logout,
    AccessGranted,
    AccessDenied,
    PermissionEvaluationError,
    FirewallRejected,
    CsrfTokenMissing,
    CsrfValidationFailed,
    RateLimitExceeded,
    WebSocketOriginRejected,
}

/// What the client presented, for [`Report::credential`].
pub(crate) mod credential {
    pub(crate) const PASSWORD: &str = "password";
    pub(crate) const BEARER_TOKEN: &str = "bearer_token";
    pub(crate) const REFRESH_TOKEN: &str = "refresh_token";
    pub(crate) const API_KEY: &str = "api_key";
    pub(crate) const SESSION: &str = "session";
    pub(crate) const REMEMBER_ME: &str = "remember_me";
    pub(crate) const SAML_RESPONSE: &str = "saml_response";
    pub(crate) const OAUTH2_CALLBACK: &str = "oauth2_callback";
    pub(crate) const ONE_TIME_TOKEN: &str = "one_time_token";
}

/// Reasons that several components give, for [`Report::reason`].
pub(crate) mod reason {
    pub(crate) const BAD_CREDENTIALS: &str = "bad_credentials";
    pub(crate) const MALFORMED: &str = "malformed_credentials";
    pub(crate) const ACCOUNT_LOCKED: &str = "account_locked";
    pub(crate) const INVALID_TOKEN: &str = "invalid_token";
    pub(crate) const EXPIRED_TOKEN: &str = "expired_token";
    pub(crate) const ACCOUNT_DISABLED: &str = "account_disabled";
    pub(crate) const ACCOUNT_EXPIRED: &str = "account_expired";
    pub(crate) const CREDENTIALS_EXPIRED: &str = "credentials_expired";
}

/// `text` cut to at most `max` bytes, on a character boundary.
pub(crate) fn bounded(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// What the `audit` feature writes of a report.
#[cfg(feature = "audit")]
mod record {
    use std::fmt::{self, Display};
    use std::net::IpAddr;

    use actix_web::{HttpMessage, HttpRequest};
    use tracing::field::{debug, DebugValue};
    use tracing::Level;

    use super::{bounded, Event, Report};
    use crate::http::security::audit::{
        deliver, listens, SecurityEvent, SecurityEventSeverity, SecurityEventType, TARGET,
    };
    use crate::http::security::ip_address::client_address;
    use crate::http::security::user::User;

    /// Longest username written, in bytes. A Basic header can carry tens of
    /// kilobytes.
    const MAX_USER_LEN: usize = 256;
    /// Longest path, origin or error text written, in bytes.
    const MAX_TEXT_LEN: usize = 512;

    impl Event {
        pub(in crate::http::security) fn event_type(self) -> SecurityEventType {
            match self {
                Event::AuthenticationSuccess => SecurityEventType::AuthenticationSuccess,
                Event::AuthenticationFailure => SecurityEventType::AuthenticationFailure,
                Event::AuthenticationAnonymous => SecurityEventType::AuthenticationAnonymous,
                Event::AuthenticationRequired => SecurityEventType::AuthenticationRequired,
                Event::AuthenticationUnavailable => SecurityEventType::AuthenticationUnavailable,
                Event::AuthenticationBackendError => SecurityEventType::AuthenticationBackendError,
                Event::PasswordCheckRefused => SecurityEventType::PasswordCheckRefused,
                Event::JwksRefreshFailed => SecurityEventType::JwksRefreshFailed,
                Event::AccountLocked => SecurityEventType::AccountLocked,
                Event::AccountLockRecordsDropped => SecurityEventType::AccountLockRecordsDropped,
                Event::SessionCreated => SecurityEventType::SessionCreated,
                Event::SessionExpired => SecurityEventType::SessionExpired,
                Event::Logout => SecurityEventType::Logout,
                Event::AccessGranted => SecurityEventType::AccessGranted,
                Event::AccessDenied => SecurityEventType::AccessDenied,
                Event::PermissionEvaluationError => SecurityEventType::PermissionEvaluationError,
                Event::FirewallRejected => SecurityEventType::FirewallRejected,
                Event::CsrfTokenMissing => SecurityEventType::CsrfTokenMissing,
                Event::CsrfValidationFailed => SecurityEventType::CsrfValidationFailed,
                Event::RateLimitExceeded => SecurityEventType::RateLimitExceeded,
                Event::WebSocketOriginRejected => SecurityEventType::WebSocketOriginRejected,
            }
        }

        /// The level of the `tracing` event: one per event type, so that a
        /// filter on the level keeps or drops a type as a whole.
        fn level(self) -> Level {
            match self {
                Event::AuthenticationAnonymous
                | Event::AuthenticationRequired
                | Event::AuthenticationUnavailable
                | Event::AccessGranted => Level::DEBUG,

                // One line for each refused request: in a flood it is the
                // most frequent event, and the flood is already contained.
                Event::RateLimitExceeded
                | Event::AuthenticationSuccess
                | Event::SessionCreated
                | Event::SessionExpired
                | Event::Logout => Level::INFO,

                Event::AuthenticationFailure
                | Event::AuthenticationBackendError
                | Event::PasswordCheckRefused
                | Event::JwksRefreshFailed
                | Event::AccountLocked
                | Event::AccountLockRecordsDropped
                | Event::AccessDenied
                | Event::PermissionEvaluationError
                | Event::FirewallRejected
                | Event::CsrfTokenMissing
                | Event::CsrfValidationFailed
                | Event::WebSocketOriginRejected => Level::WARN,
            }
        }

        fn severity(self) -> SecurityEventSeverity {
            if self.level() == Level::DEBUG {
                SecurityEventSeverity::Debug
            } else {
                self.event_type().default_severity()
            }
        }

        fn message(self) -> &'static str {
            match self {
                Event::AuthenticationSuccess => "User authenticated successfully",
                Event::AuthenticationFailure => "Authentication failed: credentials refused",
                Event::AuthenticationAnonymous => "Anonymous request (no valid credentials)",
                Event::AuthenticationRequired => "Authentication required",
                Event::AuthenticationUnavailable => {
                    "Credentials not checked: the server is too busy"
                }
                Event::AuthenticationBackendError => {
                    "Credentials not checked: a backend or the check failed"
                }
                Event::PasswordCheckRefused => {
                    "Password checks refused: too many are running or waiting"
                }
                Event::JwksRefreshFailed => {
                    "JWK Set could not be fetched; cached keys stay in use until max_stale"
                }
                Event::AccountLocked => "Account locked after repeated failed logins",
                Event::AccountLockRecordsDropped => {
                    "Lock records in use were dropped to make room in a full table"
                }
                Event::SessionCreated => "User logged in: session created",
                Event::SessionExpired => "Session refused and ended",
                Event::Logout => "User logged out",
                Event::AccessGranted => "Access granted",
                Event::AccessDenied => "Access denied: insufficient permissions",
                Event::PermissionEvaluationError => "Permission check failed; access denied",
                Event::FirewallRejected => "Request path rejected",
                Event::CsrfTokenMissing => "Request refused: no CSRF token",
                Event::CsrfValidationFailed => "Request refused: wrong CSRF token",
                Event::RateLimitExceeded => "Request refused: rate limit exceeded",
                Event::WebSocketOriginRejected => "WebSocket handshake refused: origin",
            }
        }

        /// Whether anyone listens. Nothing is formatted otherwise.
        fn is_wanted(self) -> bool {
            let level = self.level();
            // Without a subscriber, `tracing` hands its events to the `log`
            // crate, and `tracing::enabled!` does not tell.
            let traced = if level == Level::DEBUG {
                tracing::enabled!(target: TARGET, Level::DEBUG)
                    || log::log_enabled!(target: TARGET, log::Level::Debug)
            } else if level == Level::INFO {
                tracing::enabled!(target: TARGET, Level::INFO)
                    || log::log_enabled!(target: TARGET, log::Level::Info)
            } else {
                tracing::enabled!(target: TARGET, Level::WARN)
                    || log::log_enabled!(target: TARGET, log::Level::Warn)
            };
            traced || listens(self.severity())
        }
    }

    /// The value of a detail. What comes from the request is quoted and
    /// escaped in the `tracing` event, the rest is written as it is.
    #[derive(Clone)]
    struct Value {
        text: String,
        untrusted: bool,
    }

    impl fmt::Debug for Value {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if self.untrusted {
                fmt::Debug::fmt(&self.text, f)
            } else {
                f.write_str(&self.text)
            }
        }
    }

    #[derive(Clone)]
    struct Fields {
        event: Event,
        user: Option<String>,
        unknown_user: bool,
        ip: Option<String>,
        client_ip: Option<IpAddr>,
        path: Option<String>,
        method: Option<String>,
        error: Option<String>,
        details: Vec<(&'static str, Value)>,
    }

    impl Fields {
        fn detail(&self, name: &str) -> Option<DebugValue<&Value>> {
            self.details
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| debug(value))
        }

        fn client_ip(&self) -> String {
            self.client_ip
                .map_or_else(|| "-".to_string(), |ip| ip.to_string())
        }

        fn into_security_event(self) -> SecurityEvent {
            let mut event =
                SecurityEvent::already_traced(self.event.event_type(), self.event.severity());
            event.username = self.user;
            event.ip_address = self.client_ip.map(|ip| ip.to_string());
            event.path = self.path;
            event.method = self.method;
            event.error = self.error;
            if self.unknown_user {
                event = event.detail("unknown_user", "true");
            }
            for (name, value) in self.details {
                event = event.detail(name, value.text);
            }
            event
        }
    }

    macro_rules! emit {
        ($level:ident, $fields:ident; $($detail:ident),+) => {
            tracing::$level!(
                target: TARGET,
                event_type = $fields.event.event_type().to_string().as_str(),
                user = $fields.user.as_deref().map(debug),
                unknown_user = $fields.unknown_user.then_some(true),
                ip = $fields.ip.as_deref().map(display),
                client_ip = %$fields.client_ip(),
                path = $fields.path.as_deref().map(debug),
                method = $fields.method.as_deref().map(display),
                error = $fields.error.as_deref().map(debug),
                $($detail = $fields.detail(stringify!($detail)),)+
                "{}",
                $fields.event.message()
            )
        };
    }

    /// The names of the fields of a `tracing` event are fixed at compile
    /// time: a detail has to be listed here to be written.
    macro_rules! details {
        ($($detail:ident),+ $(,)?) => {
            const DETAILS: &[&str] = &[$(stringify!($detail)),+];

            fn trace(fields: &Fields) {
                let level = fields.event.level();
                if level == Level::DEBUG {
                    emit!(debug, fields; $($detail),+);
                } else if level == Level::INFO {
                    emit!(info, fields; $($detail),+);
                } else {
                    emit!(warn, fields; $($detail),+);
                }
            }
        };
    }

    details!(
        reason,
        credential,
        authorization_header,
        permanent,
        dropped,
        max_records,
        required_roles,
        required_authorities,
        rule,
        challenges,
        redirect_to,
        origin,
        retry_after,
        refused_total,
        concurrent,
        waiting,
        jwk_set_uri,
        issuer,
    );

    /// The record of a report. Empty when nobody listens.
    #[derive(Clone)]
    pub(super) struct Record(Option<Box<Fields>>);

    impl Record {
        pub(super) fn new(event: Event) -> Self {
            Self(event.is_wanted().then(|| {
                Box::new(Fields {
                    event,
                    user: None,
                    unknown_user: false,
                    ip: None,
                    client_ip: None,
                    path: None,
                    method: None,
                    error: None,
                    details: Vec::new(),
                })
            }))
        }

        pub(super) fn write(self) {
            if let Some(fields) = self.0 {
                trace(&fields);
                deliver(|| fields.into_security_event());
            }
        }
    }

    impl Report {
        fn with(mut self, change: impl FnOnce(&mut Fields)) -> Self {
            if let Some(fields) = &mut self.record.0 {
                change(fields);
            }
            self
        }

        fn value(self, name: &'static str, text: String, untrusted: bool) -> Self {
            debug_assert!(DETAILS.contains(&name), "{name} is not listed in details!");
            self.with(|fields| fields.details.push((name, Value { text, untrusted })))
        }

        /// A detail that holds nothing the client wrote.
        pub(crate) fn detail(self, name: &'static str, value: &dyn Display) -> Self {
            if self.record.0.is_none() {
                return self;
            }
            self.value(name, value.to_string(), false)
        }

        /// A detail the client wrote: bounded, quoted and escaped.
        pub(crate) fn untrusted(self, name: &'static str, value: &str) -> Self {
            if self.record.0.is_none() {
                return self;
            }
            self.value(name, bounded(value, MAX_TEXT_LEN).to_string(), true)
        }

        /// The error of a backend. Its text must hold no secret.
        pub(crate) fn error(self, error: &dyn Display) -> Self {
            self.with(|fields| {
                fields.error = Some(bounded(&error.to_string(), MAX_TEXT_LEN).to_string());
            })
        }

        /// The name of an account the application knows.
        pub(crate) fn user(self, name: &str) -> Self {
            self.with(|fields| fields.user = Some(bounded(name, MAX_USER_LEN).to_string()))
        }

        /// The account the credentials were for: its name in the store, or
        /// `None` when the store has no such user. What the client sent is
        /// not written then, since it may be a password typed in the wrong
        /// field.
        pub(crate) fn account(self, name: Option<&str>) -> Self {
            match name {
                Some(name) => self.user(name),
                None => self.with(|fields| fields.unknown_user = true),
            }
        }

        /// The user already authenticated on `req`, if any.
        pub(crate) fn user_of(self, req: &HttpRequest) -> Self {
            self.with(|fields| {
                fields.user = req
                    .extensions()
                    .get::<User>()
                    .map(|user| bounded(user.get_username(), MAX_USER_LEN).to_string());
            })
        }

        /// The address of the client, for a component that has no request.
        pub(crate) fn client(self, address: Option<IpAddr>) -> Self {
            self.with(|fields| fields.client_ip = address)
        }

        /// Where the event happened: path, method, socket peer, and the
        /// client address resolved for the request. No header is read.
        pub(crate) fn request(self, req: &HttpRequest) -> Self {
            self.with(|fields| {
                fields.ip = Some(
                    req.peer_addr()
                        .map_or_else(|| "-".to_string(), |peer| peer.ip().to_string()),
                );
                fields.client_ip = client_address(req);
                fields.path = Some(bounded(req.path(), MAX_TEXT_LEN).to_string());
                fields.method = Some(bounded(req.method().as_str(), MAX_TEXT_LEN).to_string());
            })
        }

        /// The path the rules saw, when it is not the raw one.
        pub(crate) fn path(self, path: &str) -> Self {
            self.with(|fields| fields.path = Some(bounded(path, MAX_TEXT_LEN).to_string()))
        }
    }
}

/// Without `audit` nothing is written, so the description is not kept.
/// Arguments are references: describing a report formats and allocates
/// nothing.
#[cfg(not(feature = "audit"))]
mod no_record {
    use std::fmt::Display;
    use std::net::IpAddr;

    use actix_web::HttpRequest;

    use super::Report;

    #[rustfmt::skip]
    impl Report {
        #[inline(always)] pub(crate) fn detail(self, _: &'static str, _: &dyn Display) -> Self { self }
        #[inline(always)] pub(crate) fn untrusted(self, _: &'static str, _: &str) -> Self { self }
        #[inline(always)] pub(crate) fn error(self, _: &dyn Display) -> Self { self }
        #[inline(always)] pub(crate) fn user(self, _: &str) -> Self { self }
        #[inline(always)] pub(crate) fn account(self, _: Option<&str>) -> Self { self }
        #[inline(always)] pub(crate) fn user_of(self, _: &HttpRequest) -> Self { self }
        #[inline(always)] pub(crate) fn client(self, _: Option<IpAddr>) -> Self { self }
        #[inline(always)] pub(crate) fn request(self, _: &HttpRequest) -> Self { self }
        #[inline(always)] pub(crate) fn path(self, _: &str) -> Self { self }
    }
}

#[cfg(any(feature = "audit", feature = "metrics"))]
mod enabled {
    use std::cell::RefCell;
    use std::rc::Rc;

    use actix_web::dev::{ServiceRequest, ServiceResponse};
    use actix_web::http::header::AUTHORIZATION;
    use actix_web::HttpMessage;

    #[cfg(feature = "audit")]
    use super::record::Record;
    use super::{reason, Event};
    use crate::http::error::AuthError;
    #[cfg(feature = "metrics")]
    use crate::http::security::metrics;
    use crate::http::security::user::User;

    /// A security event being reported.
    #[must_use = "a report that is neither emitted nor deferred is lost"]
    #[derive(Clone)]
    pub(crate) struct Report {
        event: Event,
        credential: Option<&'static str>,
        reason: Option<&'static str>,
        /// Reported even when the request ends up authenticated.
        regardless: bool,
        #[cfg(feature = "audit")]
        pub(super) record: Record,
    }

    impl Report {
        pub(crate) fn new(event: Event) -> Self {
            Self {
                event,
                credential: None,
                reason: None,
                regardless: false,
                #[cfg(feature = "audit")]
                record: Record::new(event),
            }
        }

        /// Credentials were presented and refused.
        pub(crate) fn failure(credential: &'static str, reason: &'static str) -> Self {
            Self::new(Event::AuthenticationFailure)
                .credential(credential)
                .reason(reason)
        }

        pub(crate) fn reason(mut self, reason: &'static str) -> Self {
            self.reason = Some(reason);
            self.detail("reason", &reason)
        }

        pub(crate) fn credential(mut self, credential: &'static str) -> Self {
            self.credential = Some(credential);
            self.detail("credential", &credential)
        }

        /// Reports a deferred event even if the request ends up
        /// authenticated by other credentials. A password refused for one
        /// account must not go unseen because the client is also logged in
        /// as someone else.
        pub(crate) fn regardless(mut self) -> Self {
            self.regardless = true;
            self
        }

        pub(crate) fn emit(self) {
            // Whether somebody listens to the audit events changes no count.
            #[cfg(feature = "metrics")]
            metrics::count(self.event, self.credential, self.reason);
            #[cfg(feature = "audit")]
            self.record.write();
        }

        /// Leaves the report to the middleware, for a synchronous
        /// authenticator.
        pub(crate) fn defer(self, req: &ServiceRequest) {
            Refusals::of(req).add(self);
        }
    }

    /// What the authenticators of a request refused, until the middleware
    /// knows how the request ended.
    ///
    /// Shared through the request extensions like
    /// [`AuthenticationUnavailable`](crate::http::security::AuthenticationUnavailable),
    /// for the same reason: the signature of an authenticator only tells
    /// that there is no user.
    #[derive(Clone, Default)]
    pub(crate) struct Refusals(Rc<RefCell<Vec<Report>>>);

    impl Refusals {
        /// The handle of `req`. Taken before the future of an authenticator
        /// is built, since the future cannot borrow the request.
        pub(crate) fn of(req: &ServiceRequest) -> Self {
            let known = req.extensions().get::<Self>().cloned();
            known.unwrap_or_else(|| {
                let handle = Self::default();
                req.extensions_mut().insert(handle.clone());
                handle
            })
        }

        /// Forgets what an outer `SecurityTransform` already reported.
        pub(crate) fn reset(req: &ServiceRequest) {
            req.extensions_mut().remove::<Self>();
        }

        /// Adds a refusal. Authenticators chained for one credential (a JWT
        /// verifier, then an introspection endpoint) each refuse the same
        /// token: that is one fact, kept once with the most precise reason.
        pub(crate) fn add(&self, report: Report) {
            let mut reports = self.0.borrow_mut();
            if !report.regardless {
                let same = reports
                    .iter_mut()
                    .find(|known| !known.regardless && known.credential == report.credential);
                if let Some(same) = same {
                    if same.reason == Some(reason::INVALID_TOKEN) {
                        *same = report;
                    }
                    return;
                }
            }
            reports.push(report);
        }
    }

    /// Reports how the authentication of a request ended.
    pub(crate) fn authentication(
        req: &ServiceRequest,
        user: Option<&User>,
        unavailable: bool,
        has_authenticator: bool,
    ) {
        let refusals = req
            .extensions_mut()
            .remove::<Refusals>()
            .map(|refusals| refusals.0.take())
            .unwrap_or_default();
        let refused = !refusals.is_empty();
        for report in refusals {
            if user.is_none() || report.regardless {
                report.request(req.request()).emit();
            }
        }

        if let Some(user) = user {
            Report::new(Event::AuthenticationSuccess)
                .user(user.get_username())
                .request(req.request())
                .emit();
        } else if unavailable {
            Report::new(Event::AuthenticationUnavailable)
                .reason("overloaded")
                .request(req.request())
                .emit();
        } else if has_authenticator && !refused {
            Report::new(Event::AuthenticationAnonymous)
                // An authenticator of the application refuses in silence:
                // this tells such a request from one without credentials.
                .detail(
                    "authorization_header",
                    &req.headers().contains_key(AUTHORIZATION),
                )
                .request(req.request())
                .emit();
        }
    }

    /// Set on a request whose refusal by a handler was reported.
    struct RefusalReported;

    /// Reports the refusal of a handler: the security macros and the
    /// `AuthenticatedUser` extractor answer with an [`AuthError`], which the
    /// response still carries here.
    pub(crate) fn handler_refusal<B>(res: &ServiceResponse<B>) {
        let error = res.response().error();
        let Some(error) = error.and_then(|error| error.as_error::<AuthError>()) else {
            return;
        };
        let req = res.request();
        // Seen again by the outer one of two nested transforms.
        if req.extensions().contains::<RefusalReported>() {
            return;
        }
        req.extensions_mut().insert(RefusalReported);
        match error {
            AuthError::Forbidden => Report::new(Event::AccessDenied)
                .reason("method_security")
                .user_of(req),
            AuthError::Unauthorized | AuthError::TokenError => {
                Report::new(Event::AuthenticationRequired).reason("method_security")
            }
        }
        .request(req)
        .emit();
    }

    /// What holds whether or not `audit` is enabled and somebody listens.
    /// The records are tested in `report/tests.rs`.
    #[cfg(test)]
    mod tests {
        use actix_web::test::TestRequest;

        use super::*;
        use crate::http::security::report::credential;

        fn kept(req: &ServiceRequest) -> Vec<(Option<&'static str>, Option<&'static str>)> {
            let refusals = Refusals::of(req);
            let reports = refusals.0.borrow();
            reports
                .iter()
                .map(|report| (report.credential, report.reason))
                .collect()
        }

        #[test]
        fn deferred_refusals_keep_one_reason_for_each_credential() {
            let req = TestRequest::default().to_srv_request();

            for reason in [reason::INVALID_TOKEN, reason::EXPIRED_TOKEN, "unknown_key"] {
                Report::failure(credential::BEARER_TOKEN, reason).defer(&req);
            }
            Report::failure(credential::API_KEY, "invalid_api_key").defer(&req);

            assert_eq!(
                kept(&req),
                [
                    (Some("bearer_token"), Some("expired_token")),
                    (Some("api_key"), Some("invalid_api_key")),
                ]
            );
        }

        #[test]
        fn report_to_emit_regardless_is_never_merged() {
            let req = TestRequest::default().to_srv_request();
            let refused = || Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS);

            refused().regardless().defer(&req);
            refused().defer(&req);
            refused().regardless().defer(&req);

            assert_eq!(kept(&req).len(), 3);
        }

        #[test]
        fn end_of_the_authentication_takes_the_refusals() {
            let req = TestRequest::default().to_srv_request();
            Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS).defer(&req);

            authentication(&req, None, false, true);

            assert!(kept(&req).is_empty());
        }
    }
}

#[cfg(not(any(feature = "audit", feature = "metrics")))]
mod disabled {
    use actix_web::dev::{ServiceRequest, ServiceResponse};

    use super::Event;
    use crate::http::security::user::User;

    /// Same methods as in `enabled`.
    #[must_use = "a report that is neither emitted nor deferred is lost"]
    #[derive(Clone)]
    pub(crate) struct Report;

    #[rustfmt::skip]
    impl Report {
        #[inline(always)] pub(crate) fn new(_: Event) -> Self { Self }
        #[inline(always)] pub(crate) fn failure(_: &'static str, _: &'static str) -> Self { Self }
        #[inline(always)] pub(crate) fn reason(self, _: &'static str) -> Self { self }
        #[inline(always)] pub(crate) fn credential(self, _: &'static str) -> Self { self }
        #[inline(always)] pub(crate) fn regardless(self) -> Self { self }
        #[inline(always)] pub(crate) fn emit(self) {}
        #[inline(always)] pub(crate) fn defer(self, _: &ServiceRequest) {}
    }

    #[derive(Clone)]
    pub(crate) struct Refusals;

    #[rustfmt::skip]
    impl Refusals {
        #[inline(always)] pub(crate) fn of(_: &ServiceRequest) -> Self { Self }
        #[inline(always)] pub(crate) fn reset(_: &ServiceRequest) {}
        #[inline(always)] pub(crate) fn add(&self, _: Report) {}
    }

    #[inline(always)]
    pub(crate) fn authentication(_: &ServiceRequest, _: Option<&User>, _: bool, _: bool) {}

    #[inline(always)]
    pub(crate) fn handler_refusal<B>(_: &ServiceResponse<B>) {}
}

#[cfg(all(test, feature = "audit"))]
mod tests;
