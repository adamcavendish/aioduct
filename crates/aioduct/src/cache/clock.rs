use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
use std::any::TypeId;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::VecDeque;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
const MAX_CLOSED_EPOCHS: usize = 64;

#[cfg(not(target_arch = "wasm32"))]
static NEXT_CACHE_CLOCK_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
struct WallClock;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
struct ClosedClockEpoch {
    epoch: u64,
    clock_id: TypeId,
    end_instant: Instant,
    accumulated_after: Duration,
}

#[cfg(not(target_arch = "wasm32"))]
struct CacheClockState {
    clock_id: TypeId,
    now: fn() -> Instant,
    current_epoch: u64,
    current_epoch_start: Option<Instant>,
    closed_epochs: VecDeque<ClosedClockEpoch>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for CacheClockState {
    fn default() -> Self {
        Self {
            clock_id: TypeId::of::<WallClock>(),
            now: Instant::now,
            current_epoch: 0,
            current_epoch_start: None,
            closed_epochs: VecDeque::new(),
        }
    }
}

/// Clock provenance recorded on each [`super::CacheEntry`] so resident-time
/// calculations never mix unrelated monotonic clock domains.
#[derive(Clone, Copy)]
pub(crate) struct EntryClockMeta {
    #[cfg(not(target_arch = "wasm32"))]
    chain_epoch: Option<(u64, u64)>,
    #[cfg(not(target_arch = "wasm32"))]
    clock_id: TypeId,
    now: fn() -> Instant,
}

impl EntryClockMeta {
    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn wall_clock() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            chain_epoch: None,
            #[cfg(not(target_arch = "wasm32"))]
            clock_id: TypeId::of::<WallClock>(),
            now: Instant::now,
        }
    }

    pub(super) fn now_fn(self) -> fn() -> Instant {
        self.now
    }
}

/// Shared monotonic clock handle owned by [`super::HttpCache`] and all its
/// clones.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub(super) struct CacheClock {
    inner: Arc<CacheClockInner>,
}

#[cfg(not(target_arch = "wasm32"))]
struct CacheClockInner {
    chain_id: u64,
    state: Mutex<CacheClockState>,
}

#[cfg(not(target_arch = "wasm32"))]
impl CacheClock {
    pub(super) fn new() -> Self {
        Self {
            inner: Arc::new(CacheClockInner {
                chain_id: NEXT_CACHE_CLOCK_ID.fetch_add(1, Ordering::Relaxed),
                state: Mutex::new(CacheClockState::default()),
            }),
        }
    }

    /// Bind this cache and all its clones to runtime `R`'s monotonic clock.
    ///
    /// Records an epoch anchor so entries stored before binding (including
    /// entries inside custom [`super::CacheStore`] backends) preserve elapsed
    /// resident time across the clock-domain transition.
    pub(super) fn bind<R: crate::runtime::RuntimeCompletion>(&self) {
        let clock_id = TypeId::of::<R>();
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        if state.clock_id == clock_id {
            return;
        }
        let old_now = (state.now)();
        let new_now = R::now();
        let prev_span = state.current_epoch_start.map_or(Duration::ZERO, |start| {
            old_now.saturating_duration_since(start)
        });
        for closed in &mut state.closed_epochs {
            closed.accumulated_after = closed.accumulated_after.saturating_add(prev_span);
        }
        let closed = ClosedClockEpoch {
            epoch: state.current_epoch,
            clock_id: state.clock_id,
            end_instant: old_now,
            accumulated_after: Duration::ZERO,
        };
        if state.closed_epochs.len() >= MAX_CLOSED_EPOCHS {
            state.closed_epochs.pop_front();
        }
        state.closed_epochs.push_back(closed);
        state.current_epoch = state.current_epoch.saturating_add(1);
        state.clock_id = clock_id;
        state.now = R::now;
        state.current_epoch_start = Some(new_now);
    }

    pub(super) fn now(&self) -> Instant {
        let now_fn = self
            .inner
            .state
            .lock()
            .map(|state| state.now)
            .unwrap_or(Instant::now);
        (now_fn)()
    }

    pub(super) fn capture_store(&self) -> (Instant, EntryClockMeta) {
        let Ok(state) = self.inner.state.lock() else {
            let now = Instant::now();
            return (
                now,
                EntryClockMeta {
                    chain_epoch: None,
                    clock_id: TypeId::of::<WallClock>(),
                    now: Instant::now,
                },
            );
        };
        let stored_at = (state.now)();
        let meta = EntryClockMeta {
            chain_epoch: Some((self.inner.chain_id, state.current_epoch)),
            clock_id: state.clock_id,
            now: state.now,
        };
        (stored_at, meta)
    }

    /// Execute `f` with a linearizable view of the cache clock for measuring
    /// candidate entries during a single lookup.
    pub(super) fn with_lookup<T>(&self, f: impl FnOnce(&LookupClock<'_>) -> T) -> T {
        match self.inner.state.lock() {
            Ok(state) => {
                let captured_at = (state.now)();
                let lookup = LookupClock {
                    chain_id: self.inner.chain_id,
                    state: Some(&*state),
                    captured_at,
                };
                f(&lookup)
            }
            Err(_) => {
                let lookup = LookupClock {
                    chain_id: self.inner.chain_id,
                    state: None,
                    captured_at: Instant::now(),
                };
                f(&lookup)
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) struct LookupClock<'a> {
    chain_id: u64,
    state: Option<&'a CacheClockState>,
    captured_at: Instant,
}

#[cfg(not(target_arch = "wasm32"))]
impl LookupClock<'_> {
    /// Measure an entry's resident time in a coherent monotonic clock domain,
    /// returning `(captured_at, clock_now, resident_time)`.
    pub(super) fn measure(
        &self,
        stored_at: Instant,
        entry_clock: EntryClockMeta,
    ) -> (Instant, fn() -> Instant, Duration) {
        let Some(state) = self.state else {
            let now = (entry_clock.now)();
            return (
                now,
                entry_clock.now,
                now.saturating_duration_since(stored_at),
            );
        };

        // Fast path: stored on this cache in the current epoch, or stored on
        // another cache / direct store in the same monotonic clock domain.
        let same_current_epoch =
            entry_clock.chain_epoch == Some((self.chain_id, state.current_epoch));
        let external_same_domain = entry_clock.clock_id == state.clock_id
            && entry_clock
                .chain_epoch
                .is_none_or(|(id, _)| id != self.chain_id);
        if same_current_epoch || external_same_domain {
            return (
                self.captured_at,
                state.now,
                self.captured_at.saturating_duration_since(stored_at),
            );
        }

        // Re-anchored path 1: stored on this cache in an earlier epoch before
        // `bind_clock` switched domains.
        if let Some((id, old_epoch)) = entry_clock.chain_epoch
            && id == self.chain_id
            && let Some(closed) = state
                .closed_epochs
                .iter()
                .find(|closed| closed.epoch == old_epoch)
        {
            return self.measure_from_closed(stored_at, state, closed);
        }

        // Re-anchored path 2: inserted directly into a `CacheStore` (no chain
        // id) before `bind_clock` switched away from that clock domain.
        if entry_clock.chain_epoch.is_none()
            && let Some(closed) = state
                .closed_epochs
                .iter()
                .rev()
                .find(|closed| closed.clock_id == entry_clock.clock_id)
        {
            return self.measure_from_closed(stored_at, state, closed);
        }

        // Fallback: entry belongs to an unrelated clock domain (e.g., two
        // separate `HttpCache` handles on different runtimes sharing one custom
        // `CacheStore`). Stay within the entry's own clock domain.
        let entry_now = (entry_clock.now)();
        (
            entry_now,
            entry_clock.now,
            entry_now.saturating_duration_since(stored_at),
        )
    }

    fn measure_from_closed(
        &self,
        stored_at: Instant,
        state: &CacheClockState,
        closed: &ClosedClockEpoch,
    ) -> (Instant, fn() -> Instant, Duration) {
        let before_switch = closed.end_instant.saturating_duration_since(stored_at);
        let since_current_start = state.current_epoch_start.map_or(Duration::ZERO, |start| {
            self.captured_at.saturating_duration_since(start)
        });
        let resident = before_switch
            .saturating_add(closed.accumulated_after)
            .saturating_add(since_current_start);
        (self.captured_at, state.now, resident)
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone)]
pub(super) struct CacheClock;

#[cfg(target_arch = "wasm32")]
impl CacheClock {
    pub(super) fn new() -> Self {
        Self
    }

    pub(super) fn now(&self) -> Instant {
        Instant::now()
    }

    pub(super) fn capture_store(&self) -> (Instant, EntryClockMeta) {
        (Instant::now(), EntryClockMeta::wall_clock())
    }

    pub(super) fn with_lookup<T>(&self, f: impl FnOnce(&LookupClock) -> T) -> T {
        let lookup = LookupClock {
            captured_at: Instant::now(),
        };
        f(&lookup)
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) struct LookupClock {
    captured_at: Instant,
}

#[cfg(target_arch = "wasm32")]
impl LookupClock {
    pub(super) fn measure(
        &self,
        stored_at: Instant,
        entry_clock: EntryClockMeta,
    ) -> (Instant, fn() -> Instant, Duration) {
        (
            self.captured_at,
            entry_clock.now,
            self.captured_at.saturating_duration_since(stored_at),
        )
    }
}
