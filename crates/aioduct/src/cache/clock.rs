#[cfg(not(target_arch = "wasm32"))]
use std::any::TypeId;
use std::time::Instant;

/// Monotonic clock provenance recorded on each [`super::CacheEntry`] and
/// carried by [`super::CachedResponse`] so entries always age on their writing
/// clock instance without implicit cross-client migration.
#[derive(Clone)]
pub(crate) struct EntryClock(EntryClockKind);

#[derive(Clone)]
enum EntryClockKind {
    /// Process-global OS monotonic clock (`std::time::Instant::now()`).
    /// Always alive and accessible across threads and runtimes.
    #[cfg(any(
        target_arch = "wasm32",
        feature = "tokio",
        feature = "smol",
        feature = "compio",
        test,
        feature = "__fuzz"
    ))]
    SystemMonotonic,

    /// A `current_thread` (or future non-multi-thread) Tokio runtime instance
    /// whose clock may be paused via `tokio::time::pause()`. Accessible only
    /// while executing inside that exact runtime instance (`handle.id()`).
    #[cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]
    TokioInstance(tokio::runtime::Id),

    /// A scoped virtual clock (`FakeRuntime` / `FakeLocalRuntime`) whose
    /// liveness is bound to its `enter(...)` scope.
    #[cfg(all(not(target_arch = "wasm32"), test))]
    Fake(crate::runtime::fake::FakeClockWeak),

    /// A custom `RuntimeCompletion` implementation's monotonic clock function.
    #[cfg(not(target_arch = "wasm32"))]
    RuntimeFn(fn() -> Instant),

    /// A clock source known to be unavailable or destroyed.
    #[cfg(any(test, feature = "__fuzz"))]
    Unavailable,
}

impl EntryClock {
    /// Return the process-global OS monotonic clock provenance.
    #[cfg(any(
        target_arch = "wasm32",
        feature = "tokio",
        feature = "smol",
        feature = "compio",
        test,
        feature = "__fuzz"
    ))]
    pub(crate) const fn system_monotonic() -> Self {
        Self(EntryClockKind::SystemMonotonic)
    }

    /// Return a permanently unavailable clock provenance (for testing and
    /// fuzzing destroyed-clock fallback).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) const fn unavailable() -> Self {
        Self(EntryClockKind::Unavailable)
    }

    /// Sample the writing clock instance, returning `None` if that clock
    /// instance has been destroyed or is inaccessible from this context.
    pub(crate) fn try_now(&self) -> Option<Instant> {
        match &self.0 {
            #[cfg(any(
                target_arch = "wasm32",
                feature = "tokio",
                feature = "smol",
                feature = "compio",
                test,
                feature = "__fuzz"
            ))]
            EntryClockKind::SystemMonotonic => Some(Instant::now()),
            #[cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]
            EntryClockKind::TokioInstance(owner_id) => {
                match tokio::runtime::Handle::try_current() {
                    Ok(handle) if handle.id() == *owner_id => {
                        Some(tokio::time::Instant::now().into_std())
                    }
                    _ => None,
                }
            }
            #[cfg(all(not(target_arch = "wasm32"), test))]
            EntryClockKind::Fake(weak) => weak.try_now(),
            #[cfg(not(target_arch = "wasm32"))]
            EntryClockKind::RuntimeFn(now) => Some(now()),
            #[cfg(any(test, feature = "__fuzz"))]
            EntryClockKind::Unavailable => None,
        }
    }
}

/// Capture the current timestamp and provenance from the process-global OS
/// monotonic clock.
#[cfg(any(
    target_arch = "wasm32",
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(crate) fn capture_system_clock() -> (Instant, EntryClock) {
    (Instant::now(), EntryClock::system_monotonic())
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]
fn in_tokio_blocking_client_send(runtime_id: tokio::runtime::Id) -> bool {
    #[cfg(feature = "blocking")]
    {
        crate::blocking::in_tokio_blocking_send(runtime_id)
    }
    #[cfg(not(feature = "blocking"))]
    {
        let _ = runtime_id;
        false
    }
}

/// Capture the current timestamp and clock provenance from runtime `R`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn capture_runtime_clock<R: crate::runtime::RuntimeCompletion>() -> (Instant, EntryClock)
{
    let ty = TypeId::of::<R>();

    #[cfg(feature = "tokio")]
    if ty == TypeId::of::<crate::runtime::TokioRuntime>() {
        return match tokio::runtime::Handle::try_current() {
            Ok(handle)
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) || in_tokio_blocking_client_send(handle.id()) =>
            {
                // Multi-thread Tokio runtimes cannot pause time, and
                // `BlockingTokioClient` drives requests on a private, unpaused
                // session runtime; both track the process-global OS monotonic
                // clock.
                capture_system_clock()
            }
            Ok(handle) => (
                tokio::time::Instant::now().into_std(),
                EntryClock(EntryClockKind::TokioInstance(handle.id())),
            ),
            Err(_) => capture_system_clock(),
        };
    }

    #[cfg(feature = "smol")]
    if ty == TypeId::of::<crate::runtime::SmolRuntime>() {
        return capture_system_clock();
    }

    #[cfg(feature = "compio")]
    if ty == TypeId::of::<crate::runtime::CompioRuntime>() {
        return capture_system_clock();
    }

    #[cfg(test)]
    if ty == TypeId::of::<crate::runtime::fake::FakeRuntime>()
        || ty == TypeId::of::<crate::runtime::fake::FakeLocalRuntime>()
    {
        return match crate::runtime::fake::try_capture_current_clock() {
            Some((now, weak)) => (now, EntryClock(EntryClockKind::Fake(weak))),
            None => (Instant::now(), EntryClock::unavailable()),
        };
    }

    let _ = ty;
    (R::now(), EntryClock(EntryClockKind::RuntimeFn(R::now)))
}
