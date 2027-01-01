//! Clock of the one-time token code, replaceable in tests.

use std::time::{SystemTime, UNIX_EPOCH};

use super::OneTimeTokenError;

/// Where the current time is read from: the system, or in tests a clock the
/// test moves.
#[derive(Clone, Default)]
pub(crate) enum Clock {
    #[default]
    System,
    #[cfg(test)]
    Manual(testing::ManualClock),
}

impl Clock {
    /// Seconds since the Unix epoch.
    pub(crate) fn now(&self) -> Result<u64, OneTimeTokenError> {
        match self {
            // An error, never a default: read as zero, a clock set before
            // the epoch would make every entry look unexpired.
            Clock::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|since_epoch| since_epoch.as_secs())
                .map_err(|_| OneTimeTokenError::ClockUnavailable),
            #[cfg(test)]
            Clock::Manual(clock) => clock.read(),
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    use super::{Clock, OneTimeTokenError};

    /// Clock that a test sets, moves forward and breaks. Clones share one
    /// time.
    #[derive(Clone)]
    pub(crate) struct ManualClock(Arc<Mutex<Option<u64>>>);

    impl ManualClock {
        pub(crate) fn at(now: u64) -> Self {
            Self(Arc::new(Mutex::new(Some(now))))
        }

        /// The [`Clock`] to give to the code under test.
        pub(crate) fn clock(&self) -> Clock {
            Clock::Manual(self.clone())
        }

        pub(crate) fn advance(&self, seconds: u64) {
            let mut now = self.0.lock().unwrap();
            *now = Some(now.expect("the clock is readable") + seconds);
        }

        /// From now on the clock cannot be read.
        pub(crate) fn fail(&self) {
            *self.0.lock().unwrap() = None;
        }

        pub(super) fn read(&self) -> Result<u64, OneTimeTokenError> {
            self.0
                .lock()
                .unwrap()
                .ok_or(OneTimeTokenError::ClockUnavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::ManualClock;
    use super::*;

    #[test]
    fn system_clock_is_past_2020() {
        assert!(Clock::System.now().unwrap() > 1_577_836_800);
    }

    #[test]
    fn manual_clock_moves_and_fails() {
        let manual = ManualClock::at(1_000);
        let clock = manual.clock();
        assert_eq!(clock.now().unwrap(), 1_000);

        manual.advance(30);
        assert_eq!(clock.now().unwrap(), 1_030);

        manual.fail();
        assert!(matches!(
            clock.now(),
            Err(OneTimeTokenError::ClockUnavailable)
        ));
    }
}
