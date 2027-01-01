//! Deterministic manual clock for stateful protocol fuzz targets.

use std::time::Duration;

/// Default per-step cap when advancing synthetic fuzz clocks (`1 day`).
pub const DEFAULT_MAX_ADVANCE_SECS: u64 = 86_400;

/// Monotonic elapsed duration paired with a synthetic Unix wall timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualClock {
    monotonic: Duration,
    wall_unix_secs: i64,
}

impl ManualClock {
    #[must_use]
    pub fn new(wall_unix_secs: i64) -> Self {
        Self {
            monotonic: Duration::ZERO,
            wall_unix_secs,
        }
    }

    #[must_use]
    pub fn monotonic_elapsed(&self) -> Duration {
        self.monotonic
    }

    #[must_use]
    pub fn wall_unix_secs(&self) -> i64 {
        self.wall_unix_secs
    }

    pub fn advance(&mut self, delta: Duration) {
        self.monotonic = self.monotonic.saturating_add(delta);
        let secs = i64::try_from(delta.as_secs()).unwrap_or(i64::MAX);
        self.wall_unix_secs = self.wall_unix_secs.saturating_add(secs);
    }

    pub fn advance_capped(&mut self, delta: Duration, max_delta: Duration) {
        self.advance(delta.min(max_delta));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_and_caps_safely() {
        let mut clock = ManualClock::new(1_700_000_000);
        clock.advance_capped(
            Duration::from_secs(DEFAULT_MAX_ADVANCE_SECS * 10),
            Duration::from_secs(DEFAULT_MAX_ADVANCE_SECS),
        );
        assert_eq!(
            clock.monotonic_elapsed(),
            Duration::from_secs(DEFAULT_MAX_ADVANCE_SECS)
        );
        assert_eq!(
            clock.wall_unix_secs(),
            1_700_000_000 + DEFAULT_MAX_ADVANCE_SECS as i64
        );
        clock.advance(Duration::MAX);
        assert_eq!(clock.wall_unix_secs(), i64::MAX);
    }
}
