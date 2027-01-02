//! Portable monotonic clock handles shared across stores, pools, and runtime
//! drivers.
//!
//! Because [`RuntimeCompletion::now`](crate::runtime::RuntimeCompletion::now)
//! returns [`MonoTime`] directly, [`MonoClock`] is `Copy`, `const`-constructible
//! without reading the runtime clock at build time, and requires neither lazy
//! `Timeline` anchoring nor heap `Arc` allocations.

#![forbid(unsafe_code)]

#[cfg(all(debug_assertions, not(target_arch = "wasm32")))]
use std::any::TypeId;
use std::sync::OnceLock;
use std::time::Instant;

use crate::core::time::{MonoTime, Timeline};
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::RuntimeCompletion;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::time::{LimiterSleep, SleepUntilMono};

pub(crate) fn system_timeline() -> Timeline {
    static SYSTEM_TIMELINE: OnceLock<Timeline> = OnceLock::new();
    *SYSTEM_TIMELINE.get_or_init(|| Timeline::new(Instant::now()))
}

#[derive(Clone, Copy)]
enum MonoClockInner {
    System,
    #[cfg(not(target_arch = "wasm32"))]
    Runtime {
        now: fn() -> MonoTime,
        #[cfg(debug_assertions)]
        runtime_type: TypeId,
    },
    #[cfg(any(test, feature = "__fuzz"))]
    Virtual {
        now: fn() -> MonoTime,
    },
}

/// Portable `Copy` monotonic clock sampling [`MonoTime`] values directly
/// without exposing raw `std::time::Instant` to policy code.
///
/// Constructible via `const fn` outside any entered runtime context with zero
/// heap allocation and zero eager clock reads.
#[derive(Clone, Copy)]
pub(crate) struct MonoClock {
    inner: MonoClockInner,
}

impl std::fmt::Debug for MonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.inner {
            MonoClockInner::System => f.debug_struct("MonoClock").field("system", &true).finish(),
            #[cfg(not(target_arch = "wasm32"))]
            MonoClockInner::Runtime { .. } => f
                .debug_struct("MonoClock")
                .field("runtime", &true)
                .finish_non_exhaustive(),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                f.debug_struct("MonoClock").field("virtual", &true).finish()
            }
        }
    }
}

impl MonoClock {
    /// Bind a [`MonoClock`] to runtime `R` without calling `R::now()` until
    /// the first time sample.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) const fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: MonoClockInner::Runtime {
                now: R::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<R>(),
            },
        }
    }

    /// Return the process-global OS monotonic clock anchored to a single shared
    /// [`Timeline`].
    #[inline]
    pub(crate) const fn system() -> Self {
        Self {
            inner: MonoClockInner::System,
        }
    }

    /// Construct a pure virtual [`MonoTime`] clock for deterministic tests and
    /// fuzz harnesses that do not drive `RuntimeCompletion` timers.
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) const fn from_mono_fn(now: fn() -> MonoTime) -> Self {
        Self {
            inner: MonoClockInner::Virtual { now },
        }
    }

    /// Returns `true` when this clock is bound to [`Self::system`].
    #[cfg(test)]
    #[inline]
    pub(crate) const fn is_system(self) -> bool {
        matches!(self.inner, MonoClockInner::System)
    }

    /// Returns `true` when this clock is a pure virtual [`Self::from_mono_fn`]
    /// clock rather than a system or `RuntimeCompletion` clock.
    #[cfg(all(
        not(target_arch = "wasm32"),
        feature = "dns",
        any(test, feature = "__fuzz")
    ))]
    #[inline]
    pub(crate) const fn is_virtual(self) -> bool {
        matches!(self.inner, MonoClockInner::Virtual { .. })
    }

    /// Sample the current monotonic point on this clock's timeline.
    #[inline]
    pub(crate) fn now(self) -> MonoTime {
        match self.inner {
            MonoClockInner::System => system_timeline().at(Instant::now()),
            #[cfg(not(target_arch = "wasm32"))]
            MonoClockInner::Runtime { now, .. } => now(),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { now } => now(),
        }
    }

    /// Assert in debug builds that two [`MonoClock`] values share the same
    /// clock source, so [`MonoTime`] values from one can be compared
    /// meaningfully against samples from the other.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if the two clocks belong to different runtimes,
    /// mix system and runtime clocks, or use distinct virtual clock functions.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_same_timeline(self, other: Self) {
        #[cfg(debug_assertions)]
        match (self.inner, other.inner) {
            (MonoClockInner::System, MonoClockInner::System) => {}
            (
                MonoClockInner::Runtime {
                    runtime_type: rt_a, ..
                },
                MonoClockInner::Runtime {
                    runtime_type: rt_b, ..
                },
            ) => {
                debug_assert_eq!(
                    rt_a, rt_b,
                    "MonoClock instances must belong to the same RuntimeCompletion"
                );
            }
            #[cfg(any(test, feature = "__fuzz"))]
            (MonoClockInner::Virtual { now: a }, MonoClockInner::Virtual { now: b }) => {
                debug_assert!(
                    std::ptr::fn_addr_eq(a, b),
                    "virtual MonoClock instances must share one virtual clock function"
                );
            }
            _ => debug_assert!(
                false,
                "MonoClock instances must share one monotonic Timeline"
            ),
        }
        #[cfg(not(debug_assertions))]
        let _ = other;
    }

    /// Assert in debug builds that this clock was created for runtime `R`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was created for a different
    /// [`RuntimeCompletion`] type, via [`Self::system`], or via
    /// [`Self::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_runtime<R: RuntimeCompletion>(self) {
        #[cfg(debug_assertions)]
        match self.inner {
            MonoClockInner::System => {
                debug_assert!(false, "MonoClock must match the driving RuntimeCompletion")
            }
            MonoClockInner::Runtime { runtime_type, .. } => debug_assert_eq!(
                runtime_type,
                TypeId::of::<R>(),
                "MonoClock must match the driving RuntimeCompletion"
            ),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => debug_assert!(
                false,
                "virtual MonoClock::from_mono_fn cannot drive RuntimeCompletion timers"
            ),
        }
    }

    /// Assert in debug builds that this clock was created for runtime `R`, then
    /// return `self`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was not created for runtime `R`.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn clock_for_runtime<R: RuntimeCompletion>(self) -> Self {
        self.assert_runtime::<R>();
        self
    }

    /// Arm a [`SleepUntilMono`] timer on runtime `R` for `end`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was not created for runtime `R`,
    /// and panics in all builds if called on a pure virtual clock created via
    /// [`Self::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn sleep_until<R: RuntimeCompletion>(self, end: MonoTime) -> SleepUntilMono<R> {
        self.assert_runtime::<R>();
        match self.inner {
            MonoClockInner::System | MonoClockInner::Runtime { .. } => SleepUntilMono::new(end),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!(
                    "virtual MonoClock::from_mono_fn cannot drive RuntimeCompletion timers"
                )
            }
        }
    }

    /// Assert in debug builds that this clock is coherent for an async limiter
    /// driven by runtime `R`: either the process-global OS monotonic clock
    /// (`SystemClock`) or a runtime clock bound to `R`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock belongs to a different
    /// [`RuntimeCompletion`] type or is a pure virtual clock created via
    /// [`Self::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_limiter_runtime<R: RuntimeCompletion>(self) {
        #[cfg(debug_assertions)]
        match self.inner {
            MonoClockInner::System => {}
            MonoClockInner::Runtime { runtime_type, .. } => debug_assert_eq!(
                runtime_type,
                TypeId::of::<R>(),
                "limiter MonoClock must be SystemClock or match the driving RuntimeCompletion"
            ),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => debug_assert!(
                false,
                "virtual MonoClock::from_mono_fn cannot drive async limiter timers"
            ),
        }
    }

    /// Arm a coherent async limiter timer matching this clock's timeline:
    /// runtime-bound clocks sleep via [`SleepUntilMono<R>`], while system-bound
    /// clocks sleep via OS-monotonic `SegmentedAsyncIoSleep`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if a runtime-bound clock does not match `R`, and
    /// panics in all builds if called on a pure virtual clock created via
    /// [`Self::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn sleep_for_limiter<R: RuntimeCompletion>(self, end: MonoTime) -> LimiterSleep<R> {
        match self.inner {
            MonoClockInner::System => LimiterSleep::system(end),
            MonoClockInner::Runtime { .. } => {
                self.assert_runtime::<R>();
                LimiterSleep::runtime(SleepUntilMono::new(end))
            }
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!("virtual MonoClock::from_mono_fn cannot drive async limiter timers")
            }
        }
    }
}
