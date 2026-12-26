//! Thread-local test clock overrides and WASM virtual nanosecond clock helper.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_arch = "wasm32")]
use std::time::Duration;

type NanosReader = Arc<dyn Fn() -> u64 + Send + Sync>;
type InstantReader = Arc<dyn Fn() -> std::time::Instant + Send + Sync>;

#[cfg(not(target_arch = "wasm32"))]
static NEXT_HOOK_ID: AtomicU64 = AtomicU64::new(1);

struct Hook {
    #[cfg(not(target_arch = "wasm32"))]
    id: u64,
    nanos: NanosReader,
    instant: Option<InstantReader>,
}

thread_local! {
    static OVERRIDE: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previous thread-local test clock override.
pub(crate) struct TestClockGuard {
    previous: Option<Hook>,
}

impl Drop for TestClockGuard {
    fn drop(&mut self) {
        // Move the displaced hook out before releasing the `RefCell`
        // borrow so any captured `Drop` impl can re-entrantly query or
        // modify the test clock without a `BorrowMutError`.
        let displaced = OVERRIDE
            .try_with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.previous.take()))
            .ok()
            .flatten();
        drop(displaced);
    }
}

fn install(nanos: NanosReader, instant: Option<InstantReader>) -> TestClockGuard {
    let hook = Hook {
        #[cfg(not(target_arch = "wasm32"))]
        id: NEXT_HOOK_ID.fetch_add(1, Ordering::Relaxed),
        nanos,
        instant,
    };
    let previous = OVERRIDE.with(|slot| slot.borrow_mut().replace(hook));
    TestClockGuard { previous }
}

pub(super) fn current_nanos() -> Option<u64> {
    let reader = OVERRIDE
        .try_with(|slot| slot.borrow().as_ref().map(|hook| Arc::clone(&hook.nanos)))
        .ok()
        .flatten()?;
    Some(reader())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn current_nanos_with_id() -> Option<(u64, u64)> {
    let (id, reader) = OVERRIDE
        .try_with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|hook| (hook.id, Arc::clone(&hook.nanos)))
        })
        .ok()
        .flatten()?;
    Some((id, reader()))
}

pub(super) fn current_instant() -> Option<std::time::Instant> {
    let reader = OVERRIDE
        .try_with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|hook| hook.instant.as_ref().map(Arc::clone))
        })
        .ok()
        .flatten()?;
    Some(reader())
}

pub(crate) fn install_test_clock(reader: NanosReader) -> TestClockGuard {
    install(reader, None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn install_test_clock_with_instant(
    nanos: NanosReader,
    instant: InstantReader,
) -> TestClockGuard {
    install(nanos, Some(instant))
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct VirtualNanosClock(Arc<AtomicU64>);

#[cfg(target_arch = "wasm32")]
impl VirtualNanosClock {
    pub(crate) fn advance(&self, duration: Duration) {
        let delta_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |now| {
                Some(now.saturating_add(delta_ns))
            });
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn with_virtual_clock<T>(f: impl FnOnce(&VirtualNanosClock) -> T) -> T {
    let now_ns = Arc::new(AtomicU64::new(0));
    let reader = Arc::clone(&now_ns);
    let _guard = install_test_clock(Arc::new(move || reader.load(Ordering::Acquire)));
    let clock = VirtualNanosClock(now_ns);
    f(&clock)
}
