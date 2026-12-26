//! Platform coarse monotonic clock FFI and internal [`CoarseInstant`].
//!
//! This is the sole submodule under `clock/` permitted to execute `unsafe` OS
//! clock FFI calls; every call site is guarded with `not(miri)` and a
//! `// SAFETY:` justification.

use std::time::Duration;

#[cfg(test)]
use super::test_hook;

#[cfg(any(
    test,
    all(
        not(miri),
        any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
        )
    )
))]
#[inline]
pub(super) fn timespec_parts_to_nanos<S, N>(tv_sec: S, tv_nsec: N) -> Option<u64>
where
    u64: TryFrom<S> + TryFrom<N>,
{
    let secs = u64::try_from(tv_sec).ok()?;
    let nsecs = u64::try_from(tv_nsec).ok()?;
    if nsecs >= 1_000_000_000 {
        return None;
    }
    // Saturate rather than falling back to a different epoch if uptime ever
    // exceeds 584.5 years.
    Some(secs.saturating_mul(1_000_000_000).saturating_add(nsecs))
}

#[cfg(all(
    not(miri),
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
    )
))]
#[inline]
fn timespec_to_nanos(tp: libc::timespec) -> Option<u64> {
    timespec_parts_to_nanos(tp.tv_sec, tp.tv_nsec)
}

#[cfg(all(
    not(miri),
    any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
    )
))]
#[inline]
fn clock_gettime_nanos(clock_id: libc::clockid_t) -> Option<u64> {
    let mut tp = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `tp.as_mut_ptr()` points to valid writable storage for one
    // `libc::timespec`, and we only read `tp.assume_init()` when
    // `clock_gettime` returns `0`.
    let rc = unsafe { libc::clock_gettime(clock_id, tp.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `clock_gettime` returned `0`, so `tp` is fully initialized.
    let tp = unsafe { tp.assume_init() };
    timespec_to_nanos(tp)
}

#[cfg(all(not(miri), any(target_os = "linux", target_os = "android")))]
#[inline]
fn coarse_os_nanos() -> u64 {
    clock_gettime_nanos(libc::CLOCK_MONOTONIC_COARSE)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_MONOTONIC))
        .unwrap_or_else(super::fallback_instant_nanos)
}

#[cfg(all(not(miri), target_vendor = "apple"))]
#[inline]
fn coarse_os_nanos() -> u64 {
    // `libSystem` exports `clock_gettime_nsec_np` on macOS 10.12+, iOS 10+,
    // tvOS 10+, watchOS 3+, and visionOS 1+. `libc` does not declare it.
    unsafe extern "C" {
        fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
    }
    // `CLOCK_UPTIME_RAW_APPROX` is a commpage fast-path read that pauses during
    // system sleep, matching Apple `std::time::Instant` and Linux
    // `CLOCK_MONOTONIC_COARSE`. A return value of `0` signals an error.
    // SAFETY: `CLOCK_UPTIME_RAW_APPROX` is a valid Apple `clockid_t`, and
    // `clock_gettime_nsec_np` has no pointer arguments or aliasing preconditions.
    let nsec = unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW_APPROX) };
    if nsec != 0 {
        return nsec;
    }
    clock_gettime_nanos(libc::CLOCK_UPTIME_RAW_APPROX)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_UPTIME_RAW))
        .unwrap_or_else(super::fallback_instant_nanos)
}

#[cfg(all(not(miri), any(target_os = "freebsd", target_os = "dragonfly")))]
#[inline]
fn coarse_os_nanos() -> u64 {
    clock_gettime_nanos(libc::CLOCK_MONOTONIC_FAST)
        .or_else(|| clock_gettime_nanos(libc::CLOCK_MONOTONIC))
        .unwrap_or_else(super::fallback_instant_nanos)
}

#[cfg(all(not(miri), windows))]
#[inline]
fn coarse_os_nanos() -> u64 {
    // SAFETY: `GetTickCount64` takes no arguments and reads kernel-maintained
    // monotonic uptime milliseconds from user-space `KUSER_SHARED_DATA`.
    let ms = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
    ms.saturating_mul(1_000_000)
}

#[cfg(all(
    not(miri),
    target_arch = "wasm32",
    target_os = "wasi",
    feature = "wasi-p2"
))]
#[inline]
fn coarse_os_nanos() -> u64 {
    wasi::clocks::monotonic_clock::now()
}

#[cfg(any(
    miri,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "dragonfly",
        windows,
        all(target_arch = "wasm32", target_os = "wasi", feature = "wasi-p2"),
    ))
))]
#[inline]
fn coarse_os_nanos() -> u64 {
    super::fallback_instant_nanos()
}

/// Internal coarse monotonic instant backed directly by `u64` nanoseconds.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CoarseInstant(u64);

#[cfg(not(test))]
impl CoarseInstant {
    #[inline]
    pub(crate) fn now() -> Self {
        Self(coarse_os_nanos())
    }

    #[inline]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.0.checked_sub(earlier.0).map(Duration::from_nanos)
    }

    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    #[inline]
    pub(crate) fn elapsed(self) -> Duration {
        Self::now().saturating_duration_since(self)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CoarseRepr {
    Real(u64),
    Virtual(u64),
}

/// Internal coarse monotonic instant backed by `u64` nanoseconds, tagging
/// real vs virtual-hook samples under `#[cfg(test)]` so unrelated epochs never
/// alias.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CoarseInstant(CoarseRepr);

#[cfg(test)]
impl PartialOrd for CoarseInstant {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        match (self.0, other.0) {
            (CoarseRepr::Real(a), CoarseRepr::Real(b))
            | (CoarseRepr::Virtual(a), CoarseRepr::Virtual(b)) => Some(a.cmp(&b)),
            _ => None,
        }
    }
}

#[cfg(test)]
impl CoarseInstant {
    #[inline]
    pub(crate) fn now() -> Self {
        match test_hook::current_nanos() {
            Some(nanos) => Self(CoarseRepr::Virtual(nanos)),
            None => Self(CoarseRepr::Real(coarse_os_nanos())),
        }
    }

    #[inline]
    pub(crate) fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        match (self.0, earlier.0) {
            (CoarseRepr::Real(later), CoarseRepr::Real(earlier))
            | (CoarseRepr::Virtual(later), CoarseRepr::Virtual(earlier)) => {
                later.checked_sub(earlier).map(Duration::from_nanos)
            }
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        match (self.0, earlier.0) {
            (CoarseRepr::Real(later), CoarseRepr::Real(earlier))
            | (CoarseRepr::Virtual(later), CoarseRepr::Virtual(earlier)) => {
                Duration::from_nanos(later.saturating_sub(earlier))
            }
            _ => Duration::ZERO,
        }
    }

    #[inline]
    pub(crate) fn elapsed(self) -> Duration {
        match self.0 {
            CoarseRepr::Real(start) => {
                Duration::from_nanos(coarse_os_nanos().saturating_sub(start))
            }
            CoarseRepr::Virtual(start) => {
                let now = test_hook::current_nanos().unwrap_or(start);
                Duration::from_nanos(now.saturating_sub(start))
            }
        }
    }
}
