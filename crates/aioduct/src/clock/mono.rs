//! Portable monotonic clock handles shared across stores, pools, and runtime
//! drivers.
//!
//! Three layers avoid unnecessary reference counting:
//! - [`MonoClock`]: `Copy` anchored clock paired with its owning timeline.
//! - [`OnceMonoClock`]: inline lazily-anchored clock with zero internal `Arc`,
//!   embedded directly inside already-`Arc`-backed store and resolver interiors
//!   (`HttpCache`, `HstsStore`, `RateLimiter`, `BandwidthLimiter`,
//!   `DnsResolver`).
//! - [`LazyMonoClock`]: cheaply cloneable handle sharing one [`OnceMonoClock`]
//!   across independently cloned client and pool components (`HttpEngineCore`,
//!   `ConnectionPool`, `Scheduler`, `Discovery`).

#![forbid(unsafe_code)]

#[cfg(all(debug_assertions, not(target_arch = "wasm32")))]
use std::any::TypeId;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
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
    System {
        timeline: Timeline,
    },
    #[cfg(not(target_arch = "wasm32"))]
    Runtime {
        timeline: Timeline,
        now: fn() -> Instant,
        #[cfg(debug_assertions)]
        runtime_type: TypeId,
    },
    #[cfg(any(test, feature = "__fuzz"))]
    Virtual {
        now: fn() -> MonoTime,
    },
}

/// Monotonic clock anchored to one [`Timeline`], sampling [`MonoTime`] values
/// directly without exposing raw `std::time::Instant` to policy code.
///
/// Pairing the [`Timeline`] origin with its owning clock source at construction
/// guarantees every [`MonoTime`] sample shares one monotonic timeline.
#[derive(Clone, Copy)]
pub(crate) struct MonoClock {
    inner: MonoClockInner,
}

impl std::fmt::Debug for MonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.inner {
            MonoClockInner::System { timeline } => f
                .debug_struct("MonoClock")
                .field("system", &timeline)
                .finish(),
            #[cfg(not(target_arch = "wasm32"))]
            MonoClockInner::Runtime { timeline, .. } => f
                .debug_struct("MonoClock")
                .field("timeline", &timeline)
                .finish_non_exhaustive(),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                f.debug_struct("MonoClock").field("virtual", &true).finish()
            }
        }
    }
}

impl MonoClock {
    /// Anchor a new [`MonoClock`] at `R::now()` (`MonoTime::ZERO`).
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: MonoClockInner::Runtime {
                timeline: Timeline::new(R::now()),
                now: R::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<R>(),
            },
        }
    }

    /// Return the process-global OS monotonic clock anchored to a single shared
    /// [`Timeline`].
    #[inline]
    pub(crate) fn system() -> Self {
        Self {
            inner: MonoClockInner::System {
                timeline: system_timeline(),
            },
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
        matches!(self.inner, MonoClockInner::System { .. })
    }

    /// Sample the current monotonic point on this clock's timeline.
    #[inline]
    pub(crate) fn now(self) -> MonoTime {
        match self.inner {
            MonoClockInner::System { timeline } => timeline.at(Instant::now()),
            #[cfg(not(target_arch = "wasm32"))]
            MonoClockInner::Runtime { timeline, now, .. } => timeline.at(now()),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { now } => now(),
        }
    }

    /// Map a platform `instant` sampled from this same clock source onto this
    /// clock's timeline.
    ///
    /// # Panics
    ///
    /// Panics if called on a pure virtual clock created via
    /// [`Self::from_mono_fn`].
    #[cfg(test)]
    #[inline]
    pub(crate) fn at(self, instant: Instant) -> MonoTime {
        match self.inner {
            MonoClockInner::System { timeline } => timeline.at(instant),
            #[cfg(not(target_arch = "wasm32"))]
            MonoClockInner::Runtime { timeline, .. } => timeline.at(instant),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!("MonoClock::from_mono_fn cannot convert raw Instant values")
            }
        }
    }

    /// Assert in debug builds that two [`MonoClock`] values share the same
    /// clock source and [`Timeline`] origin, so [`MonoTime`] values from one
    /// can be compared meaningfully against samples from the other.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if the two clocks belong to different runtimes,
    /// mix system and runtime clocks, or were anchored at different [`Timeline`]
    /// origins.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_same_timeline(self, other: Self) {
        #[cfg(debug_assertions)]
        match (self.inner, other.inner) {
            (MonoClockInner::System { timeline: a }, MonoClockInner::System { timeline: b }) => {
                debug_assert_eq!(
                    a, b,
                    "MonoClock instances must share one monotonic Timeline"
                )
            }
            (
                MonoClockInner::Runtime {
                    timeline: a,
                    runtime_type: rt_a,
                    ..
                },
                MonoClockInner::Runtime {
                    timeline: b,
                    runtime_type: rt_b,
                    ..
                },
            ) => {
                debug_assert_eq!(
                    rt_a, rt_b,
                    "MonoClock instances must belong to the same RuntimeCompletion"
                );
                debug_assert_eq!(
                    a, b,
                    "MonoClock instances must share one monotonic Timeline"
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

    /// Assert in debug builds that this clock was anchored for runtime `R`.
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
            MonoClockInner::System { .. } => {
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

    /// Arm a [`SleepUntilMono`] timer on runtime `R` anchored to this clock's
    /// timeline.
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
            MonoClockInner::System { timeline } | MonoClockInner::Runtime { timeline, .. } => {
                SleepUntilMono::new(timeline, end)
            }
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
    /// (`SystemClock`) or a runtime clock anchored for `R`.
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
            MonoClockInner::System { .. } => {}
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
            MonoClockInner::System { timeline } => LimiterSleep::system(timeline, end),
            MonoClockInner::Runtime { timeline, .. } => {
                self.assert_runtime::<R>();
                LimiterSleep::runtime(SleepUntilMono::new(timeline, end))
            }
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!("virtual MonoClock::from_mono_fn cannot drive async limiter timers")
            }
        }
    }
}

enum OnceMonoClockInner {
    Fixed(MonoClock),
    #[cfg(not(target_arch = "wasm32"))]
    LazyRuntime {
        timeline: OnceLock<Timeline>,
        now: fn() -> Instant,
        #[cfg(debug_assertions)]
        runtime_type: TypeId,
    },
}

/// Inline lazily-anchored monotonic clock with zero internal `Arc`.
///
/// Embed inside already-`Arc`-backed store and resolver interiors
/// (`HttpCache`, `HstsStore`, `RateLimiter`, `BandwidthLimiter`,
/// `DnsResolver`) so builders can construct them outside an entered runtime
/// context without paying a second `Arc` allocation.
pub(crate) struct OnceMonoClock {
    inner: OnceMonoClockInner,
}

impl std::fmt::Debug for OnceMonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => f
                .debug_struct("OnceMonoClock")
                .field("fixed", clock)
                .finish(),
            #[cfg(not(target_arch = "wasm32"))]
            OnceMonoClockInner::LazyRuntime { timeline, .. } => f
                .debug_struct("OnceMonoClock")
                .field("timeline", &timeline.get())
                .finish_non_exhaustive(),
        }
    }
}

impl OnceMonoClock {
    /// Wrap the process-global OS monotonic clock with zero heap allocation.
    #[inline]
    pub(crate) fn system() -> Self {
        Self::fixed(MonoClock::system())
    }

    /// Wrap an already-anchored [`MonoClock`] with zero heap allocation.
    #[inline]
    pub(crate) const fn fixed(clock: MonoClock) -> Self {
        Self {
            inner: OnceMonoClockInner::Fixed(clock),
        }
    }

    /// Bind an inline lazy clock to runtime `R` without calling `R::now()`
    /// until the first time sample or conversion.
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) const fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: OnceMonoClockInner::LazyRuntime {
                timeline: OnceLock::new(),
                now: R::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<R>(),
            },
        }
    }

    /// Returns `true` when this clock is bound to [`MonoClock::system`].
    #[cfg(test)]
    #[inline]
    pub(crate) const fn is_system(&self) -> bool {
        matches!(self.inner, OnceMonoClockInner::Fixed(clock) if clock.is_system())
    }

    /// Assert in debug builds that this clock belongs to runtime `R`, without
    /// forcing lazy [`Timeline`] initialization.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was created for a different
    /// [`RuntimeCompletion`] type, via [`MonoClock::system`], or via
    /// [`MonoClock::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_runtime<R: RuntimeCompletion>(&self) {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => clock.assert_runtime::<R>(),
            OnceMonoClockInner::LazyRuntime {
                #[cfg(debug_assertions)]
                runtime_type,
                ..
            } => {
                #[cfg(debug_assertions)]
                debug_assert_eq!(
                    *runtime_type,
                    TypeId::of::<R>(),
                    "MonoClock must match the driving RuntimeCompletion"
                );
            }
        }
    }

    /// Resolve (lazily anchoring on first call) to a `Copy` [`MonoClock`]
    /// sharing this clock's single [`Timeline`].
    #[inline]
    pub(crate) fn resolve(&self) -> MonoClock {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => *clock,
            #[cfg(not(target_arch = "wasm32"))]
            OnceMonoClockInner::LazyRuntime {
                timeline,
                now,
                #[cfg(debug_assertions)]
                runtime_type,
            } => {
                let timeline = *timeline.get_or_init(|| Timeline::new((*now)()));
                MonoClock {
                    inner: MonoClockInner::Runtime {
                        timeline,
                        now: *now,
                        #[cfg(debug_assertions)]
                        runtime_type: *runtime_type,
                    },
                }
            }
        }
    }

    /// Resolve (lazily anchoring on first call with a single clock sample) to
    /// a `Copy` [`MonoClock`], its underlying [`Timeline`] when backed by a
    /// platform clock, and the initial [`MonoTime`] sampled during resolution.
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    #[inline]
    pub(crate) fn resolve_with_timeline(&self) -> (MonoClock, Option<Timeline>, MonoTime) {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => {
                let (timeline, sample) = match clock.inner {
                    MonoClockInner::System { timeline } => {
                        (Some(timeline), timeline.at(Instant::now()))
                    }
                    MonoClockInner::Runtime { timeline, now, .. } => {
                        (Some(timeline), timeline.at(now()))
                    }
                    #[cfg(any(test, feature = "__fuzz"))]
                    MonoClockInner::Virtual { now } => (None, now()),
                };
                (*clock, timeline, sample)
            }
            OnceMonoClockInner::LazyRuntime {
                timeline,
                now,
                #[cfg(debug_assertions)]
                runtime_type,
            } => {
                let instant = (*now)();
                let timeline = *timeline.get_or_init(|| Timeline::new(instant));
                let clock = MonoClock {
                    inner: MonoClockInner::Runtime {
                        timeline,
                        now: *now,
                        #[cfg(debug_assertions)]
                        runtime_type: *runtime_type,
                    },
                };
                (clock, Some(timeline), timeline.at(instant))
            }
        }
    }

    /// Return the anchored [`Timeline`] if initialized, without forcing lazy
    /// initialization.
    #[cfg(all(test, feature = "dns", not(target_arch = "wasm32")))]
    #[inline]
    pub(crate) fn anchored_timeline(&self) -> Option<Timeline> {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => match clock.inner {
                MonoClockInner::System { timeline } | MonoClockInner::Runtime { timeline, .. } => {
                    Some(timeline)
                }
                MonoClockInner::Virtual { .. } => None,
            },
            OnceMonoClockInner::LazyRuntime { timeline, .. } => timeline.get().copied(),
        }
    }

    /// Sample the current monotonic point on this clock's timeline.
    #[inline]
    pub(crate) fn now(&self) -> MonoTime {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => clock.now(),
            #[cfg(not(target_arch = "wasm32"))]
            OnceMonoClockInner::LazyRuntime { timeline, now, .. } => {
                if let Some(timeline) = timeline.get() {
                    return timeline.at((*now)());
                }
                let instant = (*now)();
                timeline.get_or_init(|| Timeline::new(instant)).at(instant)
            }
        }
    }

    /// Assert in debug builds that this clock is coherent for an async limiter
    /// driven by runtime `R`, without forcing lazy [`Timeline`] initialization.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock belongs to a different
    /// [`RuntimeCompletion`] type or is a pure virtual clock created via
    /// [`MonoClock::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn assert_limiter_runtime<R: RuntimeCompletion>(&self) {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => clock.assert_limiter_runtime::<R>(),
            OnceMonoClockInner::LazyRuntime {
                #[cfg(debug_assertions)]
                runtime_type,
                ..
            } => {
                #[cfg(debug_assertions)]
                debug_assert_eq!(
                    *runtime_type,
                    TypeId::of::<R>(),
                    "limiter MonoClock must be SystemClock or match the driving RuntimeCompletion"
                );
            }
        }
    }

    /// Arm a coherent async limiter timer matching this clock's timeline
    /// without forcing lazy runtime anchoring before checking runtime
    /// coherence.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if a runtime-bound clock does not match `R`, and
    /// panics in all builds if called on a pure virtual clock created via
    /// [`MonoClock::from_mono_fn`].
    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn sleep_for_limiter<R: RuntimeCompletion>(&self, end: MonoTime) -> LimiterSleep<R> {
        match &self.inner {
            OnceMonoClockInner::Fixed(clock) => clock.sleep_for_limiter::<R>(end),
            OnceMonoClockInner::LazyRuntime { .. } => {
                self.assert_runtime::<R>();
                self.resolve().sleep_for_limiter::<R>(end)
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
enum LazyMonoClockInner {
    Fixed(MonoClock),
    Shared(Arc<OnceMonoClock>),
}

/// Cloneable lazily-anchored monotonic clock sharing one [`OnceMonoClock`]
/// across independently cloned handles (such as `HttpEngineCore`,
/// `ConnectionPool`, `Scheduler`, and `Discovery`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub(crate) struct LazyMonoClock {
    inner: LazyMonoClockInner,
}

#[cfg(not(target_arch = "wasm32"))]
impl std::fmt::Debug for LazyMonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            LazyMonoClockInner::Fixed(clock) => f
                .debug_struct("LazyMonoClock")
                .field("fixed", clock)
                .finish(),
            LazyMonoClockInner::Shared(shared) => match &shared.inner {
                OnceMonoClockInner::Fixed(clock) => f
                    .debug_struct("LazyMonoClock")
                    .field("fixed", clock)
                    .finish(),
                OnceMonoClockInner::LazyRuntime { timeline, .. } => f
                    .debug_struct("LazyMonoClock")
                    .field("timeline", &timeline.get())
                    .finish_non_exhaustive(),
            },
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<MonoClock> for LazyMonoClock {
    #[inline]
    fn from(clock: MonoClock) -> Self {
        Self::fixed(clock)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl LazyMonoClock {
    /// Bind a shared lazy clock to runtime `R` without calling `R::now()`
    /// until the first time sample or conversion.
    #[inline]
    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: LazyMonoClockInner::Shared(Arc::new(OnceMonoClock::for_runtime::<R>())),
        }
    }

    /// Wrap an already-anchored [`MonoClock`] with zero heap allocation.
    #[inline]
    pub(crate) const fn fixed(clock: MonoClock) -> Self {
        Self {
            inner: LazyMonoClockInner::Fixed(clock),
        }
    }

    /// Assert in debug builds that this clock belongs to runtime `R`, without
    /// forcing lazy [`Timeline`] initialization.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was created for a different
    /// [`RuntimeCompletion`] type, via [`MonoClock::system`], or via
    /// [`MonoClock::from_mono_fn`].
    #[inline]
    pub(crate) fn assert_runtime<R: RuntimeCompletion>(&self) {
        match &self.inner {
            LazyMonoClockInner::Fixed(clock) => clock.assert_runtime::<R>(),
            LazyMonoClockInner::Shared(shared) => shared.assert_runtime::<R>(),
        }
    }

    /// Resolve (lazily anchoring on first call) to a `Copy` [`MonoClock`]
    /// sharing this clock's single [`Timeline`].
    #[inline]
    pub(crate) fn resolve(&self) -> MonoClock {
        match &self.inner {
            LazyMonoClockInner::Fixed(clock) => *clock,
            LazyMonoClockInner::Shared(shared) => shared.resolve(),
        }
    }

    /// Assert in debug builds that this clock belongs to runtime `R`, then
    /// resolve to a `Copy` [`MonoClock`].
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was not created for runtime `R`.
    #[inline]
    pub(crate) fn clock_for_runtime<R: RuntimeCompletion>(&self) -> MonoClock {
        self.assert_runtime::<R>();
        self.resolve()
    }

    /// Sample the current monotonic point on this clock's timeline.
    #[inline]
    pub(crate) fn now(&self) -> MonoTime {
        match &self.inner {
            LazyMonoClockInner::Fixed(clock) => clock.now(),
            LazyMonoClockInner::Shared(shared) => shared.now(),
        }
    }

    /// Arm a [`SleepUntilMono`] timer on runtime `R` anchored to this clock's
    /// timeline.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was not created for runtime `R`,
    /// and panics in all builds if called on a pure virtual clock created via
    /// [`MonoClock::from_mono_fn`].
    #[inline]
    pub(crate) fn sleep_until<R: RuntimeCompletion>(&self, end: MonoTime) -> SleepUntilMono<R> {
        self.clock_for_runtime::<R>().sleep_until::<R>(end)
    }
}
