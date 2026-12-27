//! What the components report, as seen by the tests.

use std::cell::{Cell, RefCell};
use std::sync::Once;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use super::{
    init_global_logger, AuditLogger, SecurityEvent, SecurityEventHandler, SecurityEventSeverity,
    TracingHandler, TARGET,
};

thread_local! {
    /// The events of this thread since its test called [`Captured::start`].
    static TRACED: RefCell<Option<Vec<Traced>>> = const { RefCell::new(None) };
    static STRUCTURED: RefCell<Vec<SecurityEvent>> = const { RefCell::new(Vec::new()) };
    static HANDLER_PANICS: Cell<bool> = const { Cell::new(false) };
}

/// One `tracing` event.
#[derive(Clone, Debug)]
pub(crate) struct Traced {
    pub(crate) level: Level,
    fields: Vec<(String, String)>,
}

impl Traced {
    /// The value of a field, empty when the event has no such field.
    pub(crate) fn field(&self, name: &str) -> &str {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map_or("", |(_, value)| value.as_str())
    }
}

/// The audit events of the test that runs on this thread.
pub(crate) struct Captured;

impl Captured {
    /// Starts keeping the audit events of this thread.
    ///
    /// The subscriber is one for the test binary, not one per test. tracing
    /// decides once per callsite, for the whole process, whether anyone
    /// listens, and while a single subscriber exists it asks the default one
    /// of the thread that gets there first. A subscriber set for one test
    /// thread (`set_default`) then misses every event of a callsite that a
    /// test without subscriber reached before it.
    pub(crate) fn start() -> Self {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            tracing::subscriber::set_global_default(Recorder)
                .expect("one audit capture per test binary: share this one");
            // `TracingHandler` shows an event that would be written twice.
            init_global_logger(
                AuditLogger::new()
                    .min_severity(SecurityEventSeverity::Debug)
                    .add_handler(Panicking)
                    .add_handler(TracingHandler::new())
                    .add_handler(Keep),
            )
            .expect("one audit capture per test binary: share this one");
        });
        // Asked again by each capture: a callsite that another thread was
        // registering while the subscriber was being installed may have kept
        // the answer of before.
        tracing::callsite::rebuild_interest_cache();
        TRACED.with(|events| *events.borrow_mut() = Some(Vec::new()));
        STRUCTURED.with(|events| events.borrow_mut().clear());
        Captured
    }

    /// Makes the first handler of the global logger panic.
    pub(crate) fn handler_panics(&self) {
        HANDLER_PANICS.set(true);
    }

    /// The events so far, in order.
    pub(crate) fn all(&self) -> Vec<Traced> {
        TRACED.with(|events| events.borrow().clone().unwrap_or_default())
    }

    /// The events of one type, in order.
    pub(crate) fn of_type(&self, event_type: &str) -> Vec<Traced> {
        let mut events = self.all();
        events.retain(|event| event.field("event_type") == event_type);
        events
    }

    /// The types of the events so far, in order.
    pub(crate) fn types(&self) -> Vec<String> {
        let events = self.all();
        events
            .iter()
            .map(|event| event.field("event_type").to_string())
            .collect()
    }

    /// The events the global logger received, in order.
    pub(crate) fn structured(&self) -> Vec<SecurityEvent> {
        STRUCTURED.with(|events| events.borrow().clone())
    }

    /// The one event of a type and reason, in both forms, with nothing else
    /// reported and none of `secrets` anywhere.
    #[track_caller]
    pub(crate) fn only(
        &self,
        event_type: &str,
        reason: &str,
        secrets: &[&str],
    ) -> (Traced, SecurityEvent) {
        let (traced, structured) = (self.all(), self.structured());
        assert_eq!(self.types(), [event_type]);
        assert_eq!(structured.len(), 1, "{structured:?}");
        self.assert_without(secrets);

        let (traced, structured) = (traced[0].clone(), structured[0].clone());
        assert_eq!(traced.field("reason"), reason);
        assert_eq!(structured.event_type.to_string(), event_type);
        assert_eq!(
            structured.details.get("reason").map_or("", String::as_str),
            reason
        );
        (traced, structured)
    }

    /// Nothing reported holds one of `secrets`.
    #[track_caller]
    pub(crate) fn assert_without(&self, secrets: &[&str]) {
        let written = format!("{:?}{:?}", self.all(), self.structured());
        for secret in secrets {
            assert!(!written.contains(secret), "{secret} in {written}");
        }
    }

    /// Forgets the events so far.
    pub(crate) fn clear(&self) {
        TRACED.with(|events| *events.borrow_mut() = Some(Vec::new()));
        STRUCTURED.with(|events| events.borrow_mut().clear());
    }
}

impl Drop for Captured {
    fn drop(&mut self) {
        TRACED.with(|events| *events.borrow_mut() = None);
        STRUCTURED.with(|events| events.borrow_mut().clear());
        HANDLER_PANICS.set(false);
    }
}

struct Panicking;

impl SecurityEventHandler for Panicking {
    fn handle(&self, _: &SecurityEvent) {
        assert!(!HANDLER_PANICS.get(), "handler failure");
    }
}

struct Keep;

impl SecurityEventHandler for Keep {
    fn handle(&self, event: &SecurityEvent) {
        if TRACED.with(|events| events.borrow().is_some()) {
            STRUCTURED.with(|events| events.borrow_mut().push(event.clone()));
        }
    }
}

struct Collect(Vec<(String, String)>);

impl Visit for Collect {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push((field.name().to_string(), value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0
            .push((field.name().to_string(), format!("{value:?}")));
    }
}

/// Files each audit event under the thread that logged it.
struct Recorder;

impl Subscriber for Recorder {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == TARGET
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        TRACED.with(|events| {
            if let Some(events) = events.borrow_mut().as_mut() {
                let mut fields = Collect(Vec::new());
                event.record(&mut fields);
                events.push(Traced {
                    level: *event.metadata().level(),
                    fields: fields.0,
                });
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}
