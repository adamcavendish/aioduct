//! Monotonic clock cursor for shared rate and bandwidth limiters.
//!
//! Shares one continuous OS monotonic timeline across multi-thread Tokio,
//! `BlockingTokioClient`, `SmolRuntime`, `CompioRuntime`, and standalone
//! limiter calls without re-anchoring, while isolating distinct
//! `current_thread` Tokio runtimes (`tokio::runtime::Id`) and scoped
//! `FakeRuntime` / `test_hook` clocks and guarding against backward clock
//! jitter without minting phantom time.

#![forbid(unsafe_code)]

use std::any::TypeId;
use std::time::Instant;

#[cfg(feature = "tokio")]
use super::entry::in_tokio_blocking_client_session;
use super::fallback_instant_nanos;
#[cfg(test)]
use super::test_hook;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClockSource {
    /// Process-global OS monotonic nanosecond clock. Shared seamlessly by
    /// multi-thread `TokioRuntime`, `BlockingTokioClient`, `SmolRuntime`,
    /// `CompioRuntime`, and standalone limiter calls.
    SystemMonotonic,
    /// A `current_thread` (or future non-multi-thread) Tokio runtime instance
    /// whose clock may be paused via `tokio::time::pause()`.
    #[cfg(feature = "tokio")]
    TokioInstance(tokio::runtime::Id),
    /// A scoped virtual clock (`FakeRuntime` / `FakeLocalRuntime`), keyed by a
    /// unique monotonic clock ID so sibling `FakeRuntime`/`FakeLocalRuntime`
    /// calls in one `enter(...)` share a timeline while distinct scopes never
    /// conflate clocks.
    #[cfg(test)]
    Fake(u64),
    /// An explicit `install_test_clock` hook installed outside `FakeRuntime`,
    /// keyed by its monotonic installation ID.
    #[cfg(test)]
    TestHook(u64),
    /// A custom `RuntimeCompletion` implementation, keyed by `TypeId`.
    Custom(TypeId),
}

#[derive(Clone, Copy)]
enum Anchor {
    Nanos(u64),
    Instant(Instant),
}

struct RuntimeClockState {
    source: ClockSource,
    anchor: Anchor,
    virtual_ns: u64,
}

/// Tracks a monotonic nanosecond timeline inside a limiter's state lock.
///
/// Callers MUST invoke [`system_now_ns`](Self::system_now_ns) and
/// [`now_ns`](Self::now_ns) while holding their bucket mutex so concurrent
/// callers on the same clock source are totally ordered and a preempted thread
/// cannot observe a stale earlier instant and double-credit time.
pub(crate) struct RuntimeClockTracker {
    state: RuntimeClockState,
}

impl RuntimeClockTracker {
    /// Anchor a new tracker to the current standalone clock (`Fake` when inside
    /// `FakeRuntime::enter`, `TestHook` when a test clock is installed,
    /// otherwise `SystemMonotonic`), returning `(tracker, initial_ns)`.
    pub(crate) fn new() -> (Self, u64) {
        let (source, anchor, initial_ns) = sample_standalone();
        (
            Self {
                state: RuntimeClockState {
                    source,
                    anchor,
                    virtual_ns: initial_ns,
                },
            },
            initial_ns,
        )
    }

    /// Advance the tracked timeline from a standalone call site (`try_acquire`,
    /// `try_consume`, `wait_duration`).
    ///
    /// If the limiter is currently driven by a `current_thread` Tokio runtime
    /// and this standalone call executes inside that exact runtime instance,
    /// stay on that runtime's clock so read/try operations on the same runtime
    /// never clobber the clock anchor or cause oversleep/starvation.
    pub(crate) fn system_now_ns(&mut self, floor_ns: u64) -> u64 {
        let (source, anchor) = self.sample_for_standalone();
        self.advance_to(source, anchor, floor_ns)
    }

    fn sample_for_standalone(&self) -> (ClockSource, Anchor) {
        #[cfg(test)]
        if let Some((source, anchor, _)) = sample_test_override() {
            return (source, anchor);
        }
        #[cfg(feature = "tokio")]
        if let ClockSource::TokioInstance(owner_id) = self.state.source
            && let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.id() == owner_id
            && !in_tokio_blocking_client_session(handle.id())
        {
            return (
                ClockSource::TokioInstance(owner_id),
                Anchor::Instant(tokio::time::Instant::now().into_std()),
            );
        }
        sample_system_monotonic()
    }

    /// Advance the tracked timeline from runtime `R`.
    pub(crate) fn now_ns<R: crate::runtime::RuntimeCompletion>(&mut self, floor_ns: u64) -> u64 {
        let (source, anchor) = sample_runtime::<R>();
        self.advance_to(source, anchor, floor_ns)
    }

    #[cfg(test)]
    pub(crate) fn is_system_monotonic(&self) -> bool {
        self.state.source == ClockSource::SystemMonotonic
    }

    fn advance_to(&mut self, source: ClockSource, anchor: Anchor, floor_ns: u64) -> u64 {
        if self.state.source == source {
            match (self.state.anchor, anchor) {
                (Anchor::Nanos(prev), Anchor::Nanos(curr)) if curr >= prev => {
                    let delta = curr - prev;
                    self.state.anchor = Anchor::Nanos(curr);
                    self.state.virtual_ns = self.state.virtual_ns.saturating_add(delta);
                }
                (Anchor::Instant(prev), Anchor::Instant(curr)) if curr >= prev => {
                    let delta = u64::try_from(curr.saturating_duration_since(prev).as_nanos())
                        .unwrap_or(u64::MAX);
                    self.state.anchor = Anchor::Instant(curr);
                    self.state.virtual_ns = self.state.virtual_ns.saturating_add(delta);
                }
                // Anti-rewind guard: if a clock source ever reports an earlier
                // reading than its high-water mark, accrue zero delta and keep
                // the existing high-water anchor so oscillating clock jitter
                // can never mint phantom time.
                _ => {}
            }
            self.state.virtual_ns = self.state.virtual_ns.max(floor_ns);
            self.state.virtual_ns
        } else {
            // Clock domain switch (e.g., `TokioInstance(1)` -> `TokioInstance(2)`,
            // `Fake` -> `SystemMonotonic`, or `Fake` -> `TokioInstance`):
            // preserve accrued `virtual_ns` monotonically without crediting
            // cross-domain offset differences, and re-anchor on the new clock
            // so future progress on the new clock counts immediately.
            let virtual_ns = self.state.virtual_ns.max(floor_ns);
            self.state = RuntimeClockState {
                source,
                anchor,
                virtual_ns,
            };
            virtual_ns
        }
    }
}

#[cfg(test)]
fn sample_test_override() -> Option<(ClockSource, Anchor, u64)> {
    if let Some((now, fake_id, nanos)) = crate::runtime::fake::try_capture_current_clock_with_id() {
        return Some((ClockSource::Fake(fake_id), Anchor::Instant(now), nanos));
    }
    if let Some((hook_id, nanos)) = test_hook::current_nanos_with_id() {
        return Some((ClockSource::TestHook(hook_id), Anchor::Nanos(nanos), nanos));
    }
    None
}

fn sample_standalone() -> (ClockSource, Anchor, u64) {
    #[cfg(test)]
    if let Some(sample) = sample_test_override() {
        return sample;
    }
    let nanos = fallback_instant_nanos();
    (ClockSource::SystemMonotonic, Anchor::Nanos(nanos), nanos)
}

fn sample_system_monotonic() -> (ClockSource, Anchor) {
    (
        ClockSource::SystemMonotonic,
        Anchor::Nanos(fallback_instant_nanos()),
    )
}

fn sample_runtime<R: crate::runtime::RuntimeCompletion>() -> (ClockSource, Anchor) {
    let ty = TypeId::of::<R>();

    #[cfg(feature = "tokio")]
    if ty == TypeId::of::<crate::runtime::TokioRuntime>() {
        return match tokio::runtime::Handle::try_current() {
            Ok(handle)
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) || in_tokio_blocking_client_session(handle.id()) =>
            {
                sample_system_monotonic()
            }
            Ok(handle) => (
                ClockSource::TokioInstance(handle.id()),
                Anchor::Instant(tokio::time::Instant::now().into_std()),
            ),
            Err(_) => sample_system_monotonic(),
        };
    }

    #[cfg(feature = "smol")]
    if ty == TypeId::of::<crate::runtime::SmolRuntime>() {
        return sample_system_monotonic();
    }

    #[cfg(feature = "compio")]
    if ty == TypeId::of::<crate::runtime::CompioRuntime>() {
        return sample_system_monotonic();
    }

    #[cfg(test)]
    if ty == TypeId::of::<crate::runtime::fake::FakeRuntime>()
        || ty == TypeId::of::<crate::runtime::fake::FakeLocalRuntime>()
    {
        return match crate::runtime::fake::try_capture_current_clock_with_id() {
            Some((now, fake_id, _)) => (ClockSource::Fake(fake_id), Anchor::Instant(now)),
            None => sample_system_monotonic(),
        };
    }

    (ClockSource::Custom(ty), Anchor::Instant(R::now()))
}
