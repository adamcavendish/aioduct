//! Monotonic clock primitives for observation, connection pools, and shared
//! stores.
//!
//! Two monotonic precisions coexist in `aioduct` rather than being toggled by a
//! compile-time feature flag:
//!
//! - **Precise monotonic timing** ([`MonoClock`] / [`OnceMonoClock`] /
//!   [`LazyMonoClock`]): always used for protocol deadlines, timers, caches,
//!   HSTS, pools, DNS, HTTP/2, HTTP/3, and token-bucket limiters, as well as
//!   observers opting into
//!   [`TimingPrecision::Precise`](crate::observer::TimingPrecision::Precise).
//! - **Coarse monotonic timing** ([`CoarseInstant`]): low-overhead OS coarse
//!   monotonic timestamps (`CLOCK_MONOTONIC_COARSE` on Linux/Android,
//!   `clock_gettime_nsec_np(CLOCK_UPTIME_RAW_APPROX)` on Apple platforms,
//!   `CLOCK_MONOTONIC_FAST` on FreeBSD/DragonFly, `GetTickCount64` on Windows,
//!   native `wasi:clocks/monotonic-clock` on WASI-P2, and a strictly monotonic
//!   `std::time::Instant` epoch fallback on Miri and all other targets). Used
//!   by default for [`Observer`](crate::observer::Observer) timestamps.

mod coarse;
#[cfg(feature = "__fuzz")]
pub(crate) mod fuzz_shim;
mod mono;
#[cfg(test)]
mod test_hook;
#[cfg(test)]
mod tests;

#[cfg(any(
    test,
    miri,
    not(any(
        windows,
        all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-p2")
    ))
))]
use std::sync::OnceLock;
use std::time::Duration;

pub(crate) use coarse::CoarseInstant;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use mono::LazyMonoClock;
#[cfg(any(not(target_arch = "wasm32"), test, feature = "__fuzz"))]
pub(crate) use mono::MonoClock;
pub(crate) use mono::OnceMonoClock;
#[cfg(test)]
pub(crate) use test_hook::install_test_clock;
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use test_hook::{TestClockGuard, install_test_clock_with_instant};

/// Marker type identifying shared stores and resolvers bound to the
/// process-global OS monotonic clock.
///
/// Stores constructed with `::new()` (defaulting to `Store<SystemClock>`) and
/// cross-runtime `DnsResolver<SystemClock>` instances read process-global
/// monotonic time and can be shared safely across multiple clients and
/// runtimes via explicit `.system_*` builder setters or
/// `HttpEngineBuilder::resolver`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SystemClock(());

/// Marker type identifying a shared store handle borrowed from a built
/// `HttpEngine`.
///
/// Handles typed as `Store<AttachedClock>` support inspection and standalone
/// operations (`len`, `clear`, `should_upgrade`, `store_from_response`,
/// `try_acquire`, `try_consume`, `wait_duration`). Cloning a borrowed handle
/// keeps the `AttachedClock` domain so it can never be re-attached to another
/// builder with a potentially mismatched clock contract. Kept portable so
/// cross-target code naming `Store<AttachedClock>` compiles cleanly on
/// `wasm32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AttachedClock(());

/// Convert a `u128` nanosecond count into a [`Duration`], saturating cleanly at
/// [`Duration::MAX`] without `u128 as u64` truncation.
#[inline]
pub(crate) const fn duration_from_nanos_u128(nanos: u128) -> Duration {
    let secs = nanos / 1_000_000_000;
    if secs > u64::MAX as u128 {
        Duration::MAX
    } else {
        Duration::new(secs as u64, (nanos % 1_000_000_000) as u32)
    }
}

/// Returns a precise monotonic nanosecond count anchored to an internal process
/// epoch, saturating at `u64::MAX` (~584.5 years).
#[cfg(test)]
#[inline]
pub(crate) fn monotonic_nanos() -> u64 {
    if let Some(nanos) = test_hook::current_nanos() {
        return nanos;
    }
    fallback_instant_nanos()
}

/// Returns a precise `std::time::Instant`, honoring the active test clock hook
/// when running inside `FakeRuntime::enter` / `FakeLocalRuntime::enter`.
#[inline]
pub(crate) fn precise_now() -> std::time::Instant {
    #[cfg(test)]
    if let Some(instant) = test_hook::current_instant() {
        return instant;
    }
    std::time::Instant::now()
}

#[cfg(any(
    test,
    miri,
    not(any(
        windows,
        all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-p2")
    ))
))]
#[inline]
pub(super) fn fallback_instant_nanos() -> u64 {
    static EPOCH: OnceLock<std::time::Instant> = OnceLock::new();
    u64::try_from(
        EPOCH
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}
