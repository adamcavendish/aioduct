//! Thread-local test clock overrides for coarse and monotonic clock tests.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::sync::Arc;

type NanosReader = Arc<dyn Fn() -> u64 + Send + Sync>;
type InstantReader = Arc<dyn Fn() -> std::time::Instant + Send + Sync>;

struct Hook {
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
    let hook = Hook { nanos, instant };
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
