//! Runtime-coherent monotonic clocks and deadline timers shared across the crate.
//!
//! All helpers here read time exclusively through the runtime's own clock
//! (`R::now()`, `R::sleep_until(...)`) so virtual-clock runtimes (paused Tokio,
//! `FakeRuntime`, `FakeLocalRuntime`, or custom simulators) never mix
//! wall-clock `std::time::Instant::now()` with virtual sleeps.

#![forbid(unsafe_code)]

#[cfg(debug_assertions)]
use std::any::TypeId;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pin_project_lite::pin_project;

use super::RuntimeCompletion;
use crate::core::time::{MonoTime, Timeline};

#[cfg(debug_assertions)]
struct SystemClockMarker;

fn system_timeline() -> Timeline {
    static SYSTEM_TIMELINE: OnceLock<Timeline> = OnceLock::new();
    *SYSTEM_TIMELINE.get_or_init(|| Timeline::new(Instant::now()))
}

#[derive(Clone, Copy)]
enum MonoClockInner {
    Timeline {
        timeline: Timeline,
        now: fn() -> Instant,
        #[cfg(debug_assertions)]
        runtime_type: TypeId,
    },
    #[cfg(any(test, feature = "__fuzz"))]
    Virtual { now: fn() -> MonoTime },
}

/// Runtime-coherent monotonic clock anchored to one [`Timeline`], sampling
/// [`MonoTime`] values directly without exposing raw `std::time::Instant` to
/// callers.
///
/// Pairing the [`Timeline`] origin with its owning runtime's clock function at
/// construction guarantees every [`MonoTime`] sample and [`Self::at`]
/// conversion shares one monotonic clock source.
#[derive(Clone, Copy)]
pub(crate) struct MonoClock {
    inner: MonoClockInner,
}

impl std::fmt::Debug for MonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.inner {
            MonoClockInner::Timeline { timeline, .. } => f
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
    #[inline]
    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: MonoClockInner::Timeline {
                timeline: Timeline::new(R::now()),
                now: R::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<R>(),
            },
        }
    }

    /// Return the process-global OS monotonic clock anchored to a single shared
    /// [`Timeline`].
    #[allow(
        dead_code,
        reason = "shared system clock reused across sync stores and tests"
    )]
    #[inline]
    pub(crate) fn system() -> Self {
        Self {
            inner: MonoClockInner::Timeline {
                timeline: system_timeline(),
                now: Instant::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<SystemClockMarker>(),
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

    /// Sample the current monotonic point on this clock's timeline.
    #[inline]
    pub(crate) fn now(self) -> MonoTime {
        match self.inner {
            MonoClockInner::Timeline { timeline, now, .. } => timeline.at(now()),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { now } => now(),
        }
    }

    /// Map a platform `instant` sampled from this same runtime clock onto this
    /// clock's timeline.
    ///
    /// # Panics
    ///
    /// Panics if called on a pure virtual clock created via
    /// [`Self::from_mono_fn`].
    #[inline]
    pub(crate) fn at(self, instant: Instant) -> MonoTime {
        match self.inner {
            MonoClockInner::Timeline { timeline, .. } => timeline.at(instant),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!("MonoClock::from_mono_fn cannot convert raw Instant values")
            }
        }
    }

    /// Assert in debug builds that this clock was anchored for runtime `R`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if this clock was created for a different
    /// [`RuntimeCompletion`] type, via [`Self::system`], or via
    /// [`Self::from_mono_fn`].
    #[inline]
    pub(crate) fn assert_runtime<R: RuntimeCompletion>(self) {
        #[cfg(debug_assertions)]
        match self.inner {
            MonoClockInner::Timeline { runtime_type, .. } => debug_assert_eq!(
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
    #[inline]
    pub(crate) fn sleep_until<R: RuntimeCompletion>(self, end: MonoTime) -> SleepUntilMono<R> {
        self.assert_runtime::<R>();
        match self.inner {
            MonoClockInner::Timeline { timeline, .. } => SleepUntilMono::new(timeline, end),
            #[cfg(any(test, feature = "__fuzz"))]
            MonoClockInner::Virtual { .. } => {
                unreachable!(
                    "virtual MonoClock::from_mono_fn cannot drive RuntimeCompletion timers"
                )
            }
        }
    }
}

struct LazyRuntimeClock {
    timeline: OnceLock<Timeline>,
    now: fn() -> Instant,
    #[cfg(debug_assertions)]
    runtime_type: TypeId,
}

#[derive(Clone)]
enum LazyMonoClockInner {
    Fixed(MonoClock),
    Lazy(Arc<LazyRuntimeClock>),
}

/// Lazily anchored monotonic clock that binds its [`Timeline`] origin on first
/// time access so long-lived builders (such as `ConnectionPool::for_runtime`
/// and `HttpEngineBuilder::build`) can run outside an entered runtime context
/// while still sharing one runtime-coherent [`Timeline`] across all clones.
#[derive(Clone)]
pub(crate) struct LazyMonoClock {
    inner: LazyMonoClockInner,
}

impl std::fmt::Debug for LazyMonoClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            LazyMonoClockInner::Fixed(clock) => f
                .debug_struct("LazyMonoClock")
                .field("fixed", clock)
                .finish(),
            LazyMonoClockInner::Lazy(lazy) => f
                .debug_struct("LazyMonoClock")
                .field("timeline", &lazy.timeline.get())
                .finish_non_exhaustive(),
        }
    }
}

impl From<MonoClock> for LazyMonoClock {
    #[inline]
    fn from(clock: MonoClock) -> Self {
        Self::fixed(clock)
    }
}

impl LazyMonoClock {
    /// Bind a lazy clock to runtime `R` without calling `R::now()` until the
    /// first time sample or conversion.
    #[inline]
    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self {
            inner: LazyMonoClockInner::Lazy(Arc::new(LazyRuntimeClock {
                timeline: OnceLock::new(),
                now: R::now,
                #[cfg(debug_assertions)]
                runtime_type: TypeId::of::<R>(),
            })),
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
            LazyMonoClockInner::Lazy(_lazy) => {
                #[cfg(debug_assertions)]
                debug_assert_eq!(
                    _lazy.runtime_type,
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
            LazyMonoClockInner::Fixed(clock) => *clock,
            LazyMonoClockInner::Lazy(lazy) => {
                let timeline = *lazy.timeline.get_or_init(|| Timeline::new((lazy.now)()));
                MonoClock {
                    inner: MonoClockInner::Timeline {
                        timeline,
                        now: lazy.now,
                        #[cfg(debug_assertions)]
                        runtime_type: lazy.runtime_type,
                    },
                }
            }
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
        self.resolve().now()
    }

    /// Map a platform `instant` sampled from this same runtime clock onto this
    /// clock's timeline.
    ///
    /// # Panics
    ///
    /// Panics if called on a pure virtual clock created via
    /// [`MonoClock::from_mono_fn`].
    #[inline]
    pub(crate) fn at(&self, instant: Instant) -> MonoTime {
        self.resolve().at(instant)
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

/// Maximum duration armed in a single OS/runtime timer registration.
///
/// 24 days (`2_073_600 s` = `2_073_600_000 ms`) stays safely below every
/// backend/platform ceiling simultaneously:
/// - Linux `epoll_wait` / `poll(2)` / `mio` epoll: `i32::MAX` ms (~24.855 days)
/// - Windows IOCP (`mio`, `polling`, `compio-driver`): `u32::MAX` ms == `INFINITE` (~49.71 days)
/// - macOS `kevent` / FreeBSD `SBT_MAX` / 32-bit `time_t`: `i32::MAX` s (~68.1 years)
/// - Tokio timer wheel (`2^36` ms ~795 days) and `safe_delay` (30 years)
pub(crate) const MAX_SLEEP_SEGMENT: Duration = Duration::from_secs(24 * 86_400);

/// Poll an optional timer future until `now()` reaches `end`.
///
/// If the underlying timer wakes early before `end`, this re-arms once per poll
/// and cooperatively yields via `cx.waker().wake_by_ref()` if a second
/// immediate wake still precedes `end`, preventing busy-spin loops on faulty
/// or mock timers.
pub(crate) fn poll_until_deadline<S: Future>(
    mut now: impl FnMut() -> Instant,
    mut arm: impl FnMut(Instant) -> S,
    end: Instant,
    mut timer: Pin<&mut Option<S>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let mut rearmed = false;
    loop {
        let now_instant = now();
        if now_instant >= end {
            timer.set(None);
            return Poll::Ready(());
        }
        if timer.is_none() {
            // Segment far-future deadlines at `MAX_SLEEP_SEGMENT` so custom
            // `RuntimeCompletion` implementations also stay below OS reactor
            // timeout ceilings.
            let target = if end.saturating_duration_since(now_instant) <= MAX_SLEEP_SEGMENT {
                end
            } else {
                now_instant.checked_add(MAX_SLEEP_SEGMENT).unwrap_or(end)
            };
            timer.set(Some(arm(target)));
        }
        if let Some(sleep) = timer.as_mut().as_pin_mut() {
            if sleep.poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer.set(None);
            if rearmed {
                if now() >= end {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            rearmed = true;
        }
    }
}

/// Poll an optional timer future until `timeline.at(now())` reaches `end`,
/// arming bounded segments of at most [`MAX_SLEEP_SEGMENT`] so far-future
/// [`MonoTime`] deadlines never overflow platform `Instant` or hit OS reactor
/// timeout ceilings, and parking cleanly without arming or spinning if `end`
/// exceeds the host platform's representable [`Instant`] range.
pub(crate) fn poll_until_mono_deadline<S: Future>(
    mut now: impl FnMut() -> Instant,
    mut arm_until: impl FnMut(Instant) -> S,
    timeline: Timeline,
    end: MonoTime,
    mut timer: Pin<&mut Option<S>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let mut rearmed = false;
    loop {
        let now_instant = now();
        let now_mono = timeline.at(now_instant);
        if now_mono >= end {
            timer.set(None);
            return Poll::Ready(());
        }
        if timer.is_none() {
            let remaining = end.saturating_duration_since(now_mono);
            let target = if remaining <= MAX_SLEEP_SEGMENT
                && let Some(exact) = timeline.to_instant(end)
            {
                exact
            } else {
                let segment = remaining.min(MAX_SLEEP_SEGMENT);
                let Some(next_target) = now_instant.checked_add(segment) else {
                    // Since `segment <= remaining`, `now_instant + remaining`
                    // also overflows host `Instant`: `end` is unreachable on
                    // this clock, so park cleanly with zero timer and zero wake.
                    return Poll::Pending;
                };
                next_target
            };
            timer.set(Some(arm_until(target)));
        }
        if let Some(sleep) = timer.as_mut().as_pin_mut() {
            if sleep.poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer.set(None);
            if rearmed {
                if timeline.at(now()) >= end {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            rearmed = true;
        }
    }
}

#[cfg(any(feature = "smol", feature = "compio"))]
pub(crate) struct SegmentedAsyncIoSleep {
    timeline: Timeline,
    end: MonoTime,
    inner: Option<async_io::Timer>,
}

#[cfg(any(feature = "smol", feature = "compio"))]
impl SegmentedAsyncIoSleep {
    pub(crate) fn after(duration: Duration) -> Self {
        let timeline = Timeline::new(Instant::now());
        let end = MonoTime::ZERO.saturating_add(duration);
        Self {
            timeline,
            end,
            inner: None,
        }
    }

    pub(crate) fn until(deadline: Instant) -> Self {
        let timeline = Timeline::new(Instant::now());
        let end = timeline.at(deadline);
        Self {
            timeline,
            end,
            inner: None,
        }
    }

    pub(crate) fn poll_sleep(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut rearmed = false;
        loop {
            let now = Instant::now();
            let now_mono = self.timeline.at(now);
            if now_mono >= self.end {
                self.inner = None;
                return Poll::Ready(());
            }
            if self.inner.is_none() {
                let remaining = self.end.saturating_duration_since(now_mono);
                let target = if remaining <= MAX_SLEEP_SEGMENT
                    && let Some(exact) = self.timeline.to_instant(self.end)
                {
                    Some(exact)
                } else {
                    now.checked_add(remaining.min(MAX_SLEEP_SEGMENT))
                };
                let timer = target.map_or_else(async_io::Timer::never, async_io::Timer::at);
                self.inner = Some(timer);
            }
            if let Some(timer) = self.inner.as_mut() {
                if Pin::new(timer).poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.inner = None;
                if rearmed {
                    if self.timeline.at(Instant::now()) >= self.end {
                        return Poll::Ready(());
                    }
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                rearmed = true;
            }
        }
    }
}

pin_project! {
    /// Sleep until an absolute monotonic `end` on runtime `R`, re-arming if
    /// `R::sleep_until` wakes early before `end`.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) struct SleepUntil<R: RuntimeCompletion> {
        end: Instant,
        #[pin]
        sleep: Option<R::Sleep>,
    }
}

impl<R: RuntimeCompletion> SleepUntil<R> {
    /// Create a timer that resolves once `R::now() >= end`.
    pub(crate) const fn new(end: Instant) -> Self {
        Self { end, sleep: None }
    }

    /// Return the absolute monotonic deadline of this timer.
    pub(crate) const fn deadline(&self) -> Instant {
        self.end
    }
}

impl<R: RuntimeCompletion> Future for SleepUntil<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        poll_until_deadline(R::now, R::sleep_until, *this.end, this.sleep, cx)
    }
}

pin_project! {
    /// Sleep until a [`MonoTime`] deadline anchored to `timeline` on runtime
    /// `R`, waiting in bounded segments of at most [`MAX_SLEEP_SEGMENT`] when
    /// the target lies beyond the segment cap or outside host `Instant` range.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) struct SleepUntilMono<R: RuntimeCompletion> {
        timeline: Timeline,
        end: MonoTime,
        #[pin]
        sleep: Option<R::Sleep>,
    }
}

impl<R: RuntimeCompletion> SleepUntilMono<R> {
    /// Create a timer resolving once `timeline.at(R::now()) >= end`.
    pub(crate) const fn new(timeline: Timeline, end: MonoTime) -> Self {
        Self {
            timeline,
            end,
            sleep: None,
        }
    }

    /// Create a timer resolving once `duration` has elapsed since `origin`.
    pub(crate) fn after_from(origin: Instant, duration: Duration) -> Self {
        Self {
            timeline: Timeline::new(origin),
            end: MonoTime::ZERO.saturating_add(duration),
            sleep: None,
        }
    }

    /// Create a timer resolving once `duration` has elapsed since `R::now()`.
    pub(crate) fn after(duration: Duration) -> Self {
        Self::after_from(R::now(), duration)
    }
}

impl<R: RuntimeCompletion> Future for SleepUntilMono<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        poll_until_mono_deadline(
            R::now,
            R::sleep_until,
            *this.timeline,
            *this.end,
            this.sleep,
            cx,
        )
    }
}

pin_project! {
    /// Sleep until an optional absolute monotonic deadline via [`SleepUntil`],
    /// falling back to bounded-segment [`SleepUntilMono`] when deadline
    /// arithmetic overflowed or exceeds [`MAX_SLEEP_SEGMENT`].
    #[project = DeadlineSleepProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) enum DeadlineSleep<R: RuntimeCompletion> {
        Until {
            #[pin]
            sleep: SleepUntil<R>,
        },
        Mono {
            #[pin]
            sleep: SleepUntilMono<R>,
        },
    }
}

impl<R: RuntimeCompletion> DeadlineSleep<R> {
    /// Arm an absolute deadline timer for `R::now() + duration`, switching to
    /// segmented [`SleepUntilMono`] when `duration > MAX_SLEEP_SEGMENT` or
    /// `checked_add` overflows.
    pub(crate) fn after(duration: Duration) -> Self {
        let now = R::now();
        if duration <= MAX_SLEEP_SEGMENT
            && let Some(end) = now.checked_add(duration)
        {
            Self::Until {
                sleep: SleepUntil::new(end),
            }
        } else {
            Self::Mono {
                sleep: SleepUntilMono::after_from(now, duration),
            }
        }
    }

    /// Arm an absolute deadline timer when `end` is present, or a segmented
    /// [`SleepUntilMono`] sleep of `fallback` when `checked_add` overflowed.
    pub(crate) fn new(end: Option<Instant>, fallback: Duration) -> Self {
        match end {
            Some(end) => Self::Until {
                sleep: SleepUntil::new(end),
            },
            None => Self::Mono {
                sleep: SleepUntilMono::after(fallback),
            },
        }
    }

    /// Arm a sleep for the remaining budget since `start` out of `duration`, or
    /// return `None` if `duration` has already elapsed on `R::now()`.
    pub(crate) fn for_elapsed(start: Instant, duration: Duration) -> Option<Self> {
        let remaining = duration.saturating_sub(R::now().saturating_duration_since(start));
        (!remaining.is_zero()).then(|| match start.checked_add(duration) {
            Some(end) if remaining <= MAX_SLEEP_SEGMENT => Self::Until {
                sleep: SleepUntil::new(end),
            },
            _ => Self::Mono {
                sleep: SleepUntilMono::after_from(start, duration),
            },
        })
    }
}

impl<R: RuntimeCompletion> Future for DeadlineSleep<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            DeadlineSleepProj::Until { sleep } => sleep.poll(cx),
            DeadlineSleepProj::Mono { sleep } => sleep.poll(cx),
        }
    }
}

pin_project! {
    /// Race a future `F` against an absolute monotonic `deadline` on runtime
    /// `R`, returning `None` if `deadline` has already elapsed or elapses
    /// before `F` completes.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) struct RaceDeadline<R: RuntimeCompletion, F> {
        #[pin]
        fut: F,
        #[pin]
        timer: SleepUntil<R>,
    }
}

impl<R: RuntimeCompletion, F: Future> RaceDeadline<R, F> {
    /// Create a race between `fut` and `deadline` on runtime `R`.
    pub(crate) const fn new(deadline: Instant, fut: F) -> Self {
        Self {
            fut,
            timer: SleepUntil::new(deadline),
        }
    }
}

impl<R: RuntimeCompletion, F: Future> Future for RaceDeadline<R, F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if R::now() >= this.timer.deadline() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(output) = this.fut.poll(cx) {
            return Poll::Ready(Some(output));
        }
        if this.timer.poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::pin::pin;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::{Duration, Instant};

    use super::{
        DeadlineSleep, LazyMonoClock, MonoClock, RaceDeadline, SleepUntil, poll_until_deadline,
    };
    use crate::AioductError;
    use crate::core::time::MonoTime;
    use crate::mode::SendMode;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeClock, FakeLocalRuntime, FakeRuntime};

    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn sleep_until_tracks_fake_runtime_and_fake_local_runtime_deterministically() {
        fn check<R: RuntimeCompletion>() {
            FakeRuntime::enter(|rt| {
                let start = R::now();
                let end = start + Duration::from_secs(5);
                let mut timer = pin!(SleepUntil::<R>::new(end));
                assert_eq!(timer.deadline(), end);

                let wake_count = Arc::new(CountingWaker::default());
                let waker = Waker::from(Arc::clone(&wake_count));
                let mut cx = Context::from_waker(&waker);

                assert!(timer.as_mut().poll(&mut cx).is_pending());
                assert_eq!(rt.pending_timers(), 1);

                rt.advance(Duration::from_secs(4));
                assert_eq!(wake_count.0.load(Ordering::SeqCst), 0);
                assert!(timer.as_mut().poll(&mut cx).is_pending());

                rt.advance(Duration::from_secs(1));
                assert_eq!(wake_count.0.load(Ordering::SeqCst), 1);
                assert!(timer.as_mut().poll(&mut cx).is_ready());
                assert_eq!(rt.pending_timers(), 0);
                assert_eq!(R::now(), end);

                // Past deadline resolves immediately without registering a timer.
                let mut past = pin!(SleepUntil::<R>::new(start));
                assert!(past.as_mut().poll(&mut cx).is_ready());
                assert_eq!(rt.pending_timers(), 0);
            });
        }

        check::<FakeRuntime>();
        check::<FakeLocalRuntime>();
    }

    #[test]
    fn race_deadline_handles_expired_ready_and_timeout_outcomes() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();

            // Already-expired deadline returns None without polling the future.
            let polled = Rc::new(Cell::new(false));
            let polled_inner = Rc::clone(&polled);
            let expired = rt.block_on(RaceDeadline::<FakeRuntime, _>::new(start, async move {
                polled_inner.set(true);
                42
            }));
            assert_eq!(expired, None);
            assert!(!polled.get());

            // Ready future wins before deadline.
            let won = rt.block_on(RaceDeadline::<FakeRuntime, _>::new(
                FakeRuntime::now() + Duration::from_secs(10),
                async { 99 },
            ));
            assert_eq!(won, Some(99));
            assert_eq!(rt.pending_timers(), 0);

            // Pending future loses when virtual time reaches deadline.
            let end = FakeRuntime::now() + Duration::from_secs(3);
            let mut race = pin!(RaceDeadline::<FakeRuntime, _>::new(
                end,
                std::future::pending::<u32>(),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(race.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(2));
            assert!(race.as_mut().poll(&mut cx).is_pending());

            rt.advance(Duration::from_secs(1));
            assert_eq!(race.as_mut().poll(&mut cx), Poll::Ready(None));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn early_wake_rearms_once_then_cooperatively_yields_without_busy_spin() {
        let clock = FakeClock::new();
        let end = clock.now() + Duration::from_secs(5);
        let arm_calls = Cell::new(0usize);
        let timer: Option<std::future::Ready<()>> = None;
        let wake_count = Arc::new(CountingWaker::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut cx = Context::from_waker(&waker);
        let arm = |_| {
            arm_calls.set(arm_calls.get() + 1);
            std::future::ready(())
        };

        let mut slot = pin!(timer);
        // First poll arms twice (initial + one re-arm), then cooperatively yields.
        assert!(poll_until_deadline(|| clock.now(), arm, end, slot.as_mut(), &mut cx).is_pending());
        assert_eq!(arm_calls.get(), 2);
        assert_eq!(wake_count.0.load(Ordering::SeqCst), 1);

        // Once the clock catches up, the next poll completes immediately without re-arming.
        clock.advance(Duration::from_secs(5));
        assert!(poll_until_deadline(|| clock.now(), arm, end, slot.as_mut(), &mut cx).is_ready());
        assert_eq!(arm_calls.get(), 2);
    }

    #[test]
    fn sleep_until_with_early_waking_runtime_completes_when_clock_advances() {
        thread_local! {
            static CLOCK: std::cell::RefCell<Option<FakeClock>> = const { std::cell::RefCell::new(None) };
        }
        struct EarlyRuntime;

        impl RuntimeCompletion for EarlyRuntime {
            type Mode = SendMode;
            type Sleep = std::future::Ready<()>;

            fn now() -> Instant {
                CLOCK.with(|slot| slot.borrow().as_ref().unwrap().now())
            }

            fn system_time() -> std::time::SystemTime {
                CLOCK.with(|slot| slot.borrow().as_ref().unwrap().system_time())
            }

            fn sleep(duration: Duration) -> Self::Sleep {
                Self::sleep_until(Self::now().checked_add(duration).unwrap_or_else(Self::now))
            }

            fn sleep_until(_deadline: Instant) -> Self::Sleep {
                std::future::ready(())
            }

            fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, AioductError> {
                FakeRuntime::block_on(future)
            }
        }

        struct ClearClockGuard;
        impl Drop for ClearClockGuard {
            fn drop(&mut self) {
                CLOCK.with(|slot| *slot.borrow_mut() = None);
            }
        }

        let clock = FakeClock::new();
        CLOCK.with(|slot| *slot.borrow_mut() = Some(clock.clone()));
        let _clear = ClearClockGuard;
        let end = clock.now() + Duration::from_secs(2);
        let mut fut = pin!(SleepUntil::<EarlyRuntime>::new(end));
        let wake_count = Arc::new(CountingWaker::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut cx = Context::from_waker(&waker);

        assert!(
            pin!(EarlyRuntime::sleep(Duration::MAX))
                .poll(&mut cx)
                .is_ready()
        );
        assert_eq!(EarlyRuntime::block_on(async { 7usize }).unwrap(), 7);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(wake_count.0.load(Ordering::SeqCst), 1);

        clock.advance(Duration::from_secs(2));
        assert!(fut.as_mut().poll(&mut cx).is_ready());
    }

    #[test]
    fn deadline_sleep_covers_absolute_and_relative_fallback_paths() {
        FakeRuntime::enter(|rt| {
            let t0 = FakeRuntime::now();
            let end = t0 + Duration::from_secs(4);
            rt.block_on(DeadlineSleep::<FakeRuntime>::new(
                Some(end),
                Duration::from_secs(99),
            ));
            assert_eq!(FakeRuntime::now(), end);

            let t1 = FakeRuntime::now();
            rt.block_on(DeadlineSleep::<FakeRuntime>::new(
                None,
                Duration::from_secs(6),
            ));
            assert_eq!(FakeRuntime::now(), t1 + Duration::from_secs(6));

            // `for_elapsed` returns `Some` for remaining budget and `None` once elapsed.
            let t2 = FakeRuntime::now();
            rt.advance(Duration::from_secs(2));
            let sleep = DeadlineSleep::<FakeRuntime>::for_elapsed(t2, Duration::from_secs(5))
                .expect("3s remaining");
            rt.block_on(sleep);
            assert_eq!(FakeRuntime::now(), t2 + Duration::from_secs(5));
            assert!(
                DeadlineSleep::<FakeRuntime>::for_elapsed(t2, Duration::from_secs(5)).is_none()
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn poll_until_deadline_and_race_deadline_handle_clock_advance_during_poll() {
        // When the underlying sleep advances the clock to `end` during `poll`,
        // `poll_until_deadline` completes immediately without re-arming.
        let clock = FakeClock::new();
        let end = clock.now() + Duration::from_secs(3);
        let timer = None;
        let mut slot = pin!(timer);
        let mut cx = Context::from_waker(Waker::noop());
        let outcome = poll_until_deadline(
            || clock.now(),
            |_| {
                let clock = clock.clone();
                std::future::poll_fn(move |_| {
                    clock.advance(Duration::from_secs(3));
                    Poll::Ready(())
                })
            },
            end,
            slot.as_mut(),
            &mut cx,
        );
        assert!(outcome.is_ready());
        assert_eq!(clock.now(), end);

        // When polling the raced future advances the clock past `deadline` and
        // still returns `Pending`, `RaceDeadline` observes the elapsed timer on
        // the same poll and returns `None`.
        FakeRuntime::enter(|rt| {
            let clock = rt.clock();
            let deadline = FakeRuntime::now() + Duration::from_secs(2);
            let mut race = pin!(RaceDeadline::<FakeRuntime, _>::new(
                deadline,
                std::future::poll_fn(move |_| {
                    clock.advance(Duration::from_secs(2));
                    Poll::Pending::<u32>
                }),
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(race.as_mut().poll(&mut cx), Poll::Ready(None));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn deadline_sleep_after_tracks_virtual_clock_and_handles_overflow() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let mut timer = pin!(DeadlineSleep::<FakeRuntime>::after(Duration::from_secs(3)));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(timer.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(2));
            assert!(timer.as_mut().poll(&mut cx).is_pending());

            rt.advance(Duration::from_secs(1));
            assert!(timer.as_mut().poll(&mut cx).is_ready());
            assert_eq!(FakeRuntime::now(), start + Duration::from_secs(3));
            assert_eq!(rt.pending_timers(), 0);

            // Overflowing duration falls back cleanly to segmented `SleepUntilMono`.
            {
                let wake_hits = Arc::new(CountingWaker::default());
                let waker = Waker::from(Arc::clone(&wake_hits));
                let mut wake_cx = Context::from_waker(&waker);
                let mut overflowing = pin!(DeadlineSleep::<FakeRuntime>::after(Duration::MAX));
                assert!(overflowing.as_mut().poll(&mut wake_cx).is_pending());
                // Advancing multiple `MAX_SLEEP_SEGMENT` chunks re-arms cleanly
                // without completing early.
                rt.advance(super::MAX_SLEEP_SEGMENT);
                assert!(overflowing.as_mut().poll(&mut wake_cx).is_pending());
                rt.advance(super::MAX_SLEEP_SEGMENT);
                assert!(overflowing.as_mut().poll(&mut wake_cx).is_pending());
                // Even if virtual clock clamps at host `Instant::MAX`, polling
                // parks cleanly with zero spurious wakes and zero busy-spin.
                rt.advance(Duration::MAX);
                let before_wakes = wake_hits.0.load(Ordering::SeqCst);
                assert!(overflowing.as_mut().poll(&mut wake_cx).is_pending());
                assert_eq!(wake_hits.0.load(Ordering::SeqCst), before_wakes);
            }
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn sleep_until_mono_handles_reachable_past_segmented_and_early_wake() {
        use super::{MAX_SLEEP_SEGMENT, SleepUntilMono, poll_until_mono_deadline};
        use crate::core::time::{MonoTime, Timeline};

        FakeRuntime::enter(|rt| {
            let mut cx = Context::from_waker(Waker::noop());
            let timeline = Timeline::new(FakeRuntime::now());

            // Past deadline resolves immediately without arming a timer.
            let mut past = pin!(SleepUntilMono::<FakeRuntime>::new(timeline, MonoTime::ZERO));
            assert!(past.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);

            // Reachable deadline (> MAX_SLEEP_SEGMENT) completes at exact target
            // across bounded segments.
            let long_dur = MAX_SLEEP_SEGMENT + Duration::from_secs(123);
            let target_mono = MonoTime::ZERO.checked_add(long_dur).unwrap();
            let mut segmented = pin!(SleepUntilMono::<FakeRuntime>::new(timeline, target_mono));
            assert!(segmented.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(segmented.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            rt.advance(Duration::from_secs(122));
            assert!(segmented.as_mut().poll(&mut cx).is_pending());
            rt.advance(Duration::from_secs(1));
            assert!(segmented.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);

            // Early-wake protection re-arms once then cooperatively yields.
            let waker_hits = Arc::new(CountingWaker::default());
            let waker = Waker::from(Arc::clone(&waker_hits));
            let mut wake_cx = Context::from_waker(&waker);
            let now = FakeRuntime::now();
            let mut timer: Option<std::future::Ready<()>> = None;
            let armed_count = std::cell::Cell::new(0usize);
            let poll = poll_until_mono_deadline(
                || now,
                |_| {
                    armed_count.set(armed_count.get() + 1);
                    std::future::ready(())
                },
                Timeline::new(now),
                MonoTime::ZERO.checked_add(Duration::from_secs(5)).unwrap(),
                std::pin::Pin::new(&mut timer),
                &mut wake_cx,
            );
            assert!(poll.is_pending());
            assert_eq!(armed_count.get(), 2);
            assert_eq!(waker_hits.0.load(Ordering::SeqCst), 1);

            // `poll_until_deadline` also segments deadlines > `MAX_SLEEP_SEGMENT`.
            let seg_start = FakeRuntime::now();
            let seg_end = seg_start + MAX_SLEEP_SEGMENT + Duration::from_secs(17);
            let armed_targets = std::cell::RefCell::new(Vec::new());
            let mut seg_timer_pin = pin!(None);
            assert!(
                poll_until_deadline(
                    FakeRuntime::now,
                    |target| {
                        armed_targets.borrow_mut().push(target);
                        FakeRuntime::sleep_until(target)
                    },
                    seg_end,
                    seg_timer_pin.as_mut(),
                    &mut cx,
                )
                .is_pending()
            );
            assert_eq!(*armed_targets.borrow(), vec![seg_start + MAX_SLEEP_SEGMENT]);
            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(
                poll_until_deadline(
                    FakeRuntime::now,
                    |target| {
                        armed_targets.borrow_mut().push(target);
                        FakeRuntime::sleep_until(target)
                    },
                    seg_end,
                    seg_timer_pin.as_mut(),
                    &mut cx,
                )
                .is_pending()
            );
            assert_eq!(
                *armed_targets.borrow(),
                vec![seg_start + MAX_SLEEP_SEGMENT, seg_end]
            );
            rt.advance(Duration::from_secs(17));
            assert!(
                poll_until_deadline(
                    FakeRuntime::now,
                    |target| {
                        armed_targets.borrow_mut().push(target);
                        FakeRuntime::sleep_until(target)
                    },
                    seg_end,
                    seg_timer_pin.as_mut(),
                    &mut cx,
                )
                .is_ready()
            );
        });
    }

    #[cfg(all(feature = "tokio", not(miri)))]
    #[tokio::test(start_paused = true)]
    async fn tokio_paused_time_advances_sleep_until_and_race_deadline_without_busy_spin() {
        use crate::runtime::TokioRuntime;

        let start = TokioRuntime::now();
        let end = start + Duration::from_secs(60);

        let polls = Arc::new(AtomicUsize::new(0));
        let polls_check = Arc::clone(&polls);
        let mut timer = pin!(SleepUntil::<TokioRuntime>::new(end));
        std::future::poll_fn(|cx| {
            polls_check.fetch_add(1, Ordering::SeqCst);
            timer.as_mut().poll(cx)
        })
        .await;

        assert_eq!(TokioRuntime::now(), end);
        assert!(polls.load(Ordering::SeqCst) <= 2);

        let race_end = TokioRuntime::now() + Duration::from_secs(30);
        let outcome =
            RaceDeadline::<TokioRuntime, _>::new(race_end, std::future::pending::<()>()).await;
        assert_eq!(outcome, None);
        assert_eq!(TokioRuntime::now(), race_end);

        // `DeadlineSleep::after(Duration::MAX)` must NOT complete early after
        // Tokio's internal 30-year `safe_delay` cap (advance 31 years).
        let mut cx = Context::from_waker(Waker::noop());
        let mut max_sleep = pin!(DeadlineSleep::<TokioRuntime>::after(Duration::MAX));
        assert!(max_sleep.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(Duration::from_secs(31 * 365 * 86_400)).await;
        assert!(max_sleep.as_mut().poll(&mut cx).is_pending());
    }

    fn assert_mono_clock_basics<R: RuntimeCompletion>(rt: &crate::runtime::fake::FakeHandle) {
        let earlier = R::now();
        rt.advance(Duration::from_millis(40));
        let clock = MonoClock::for_runtime::<R>();
        assert_eq!(clock.now(), MonoTime::ZERO);
        assert_eq!(
            clock.at(earlier),
            MonoTime::ZERO.minus(Duration::from_millis(40))
        );

        let target = MonoTime::ZERO.plus(Duration::from_millis(25));
        let mut sleep = pin!(clock.sleep_until::<R>(target));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        rt.advance(Duration::from_millis(24));
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        rt.advance(Duration::from_millis(1));
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
        assert_eq!(clock.now(), target);
    }

    #[test]
    fn mono_clock_anchors_samples_and_sleeps_coherently() {
        FakeRuntime::enter(assert_mono_clock_basics::<FakeRuntime>);
        FakeLocalRuntime::enter(assert_mono_clock_basics::<FakeLocalRuntime>);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn mono_clock_detects_mismatched_runtime_in_debug_builds() {
        FakeRuntime::enter(|_| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            drop(clock.sleep_until::<FakeLocalRuntime>(MonoTime::ZERO));
        });
    }

    #[test]
    fn mono_clock_system_shares_one_timeline_and_is_monotonic() {
        let a = MonoClock::system();
        let b = MonoClock::system();
        let t1 = a.now();
        let t2 = b.now();
        assert!(t2 >= t1);
        let sample = Instant::now();
        assert_eq!(a.at(sample), b.at(sample));
    }

    #[test]
    fn mono_clock_from_mono_fn_samples_virtual_timeline() {
        thread_local! {
            static VIRTUAL: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
        }
        fn read_virtual() -> MonoTime {
            VIRTUAL.with(Cell::get)
        }
        VIRTUAL.with(|c| c.set(MonoTime::ZERO));
        let clock = MonoClock::from_mono_fn(read_virtual);
        assert_eq!(clock.now(), MonoTime::ZERO);
        VIRTUAL.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(42))));
        assert_eq!(clock.now(), MonoTime::ZERO.plus(Duration::from_secs(42)));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn mono_clock_system_rejects_driving_fake_runtime_in_debug_builds() {
        FakeRuntime::enter(|_| {
            MonoClock::system().assert_runtime::<FakeRuntime>();
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(
        expected = "virtual MonoClock::from_mono_fn cannot drive RuntimeCompletion timers"
    )]
    fn mono_clock_virtual_rejects_driving_fake_runtime_in_debug_builds() {
        FakeRuntime::enter(|_| {
            MonoClock::from_mono_fn(|| MonoTime::ZERO).assert_runtime::<FakeRuntime>();
        });
    }

    #[test]
    #[should_panic(expected = "MonoClock::from_mono_fn cannot convert raw Instant values")]
    fn mono_clock_virtual_at_panics_in_all_builds() {
        let _ = MonoClock::from_mono_fn(|| MonoTime::ZERO).at(Instant::now());
    }

    #[test]
    #[should_panic(
        expected = "virtual MonoClock::from_mono_fn cannot drive RuntimeCompletion timers"
    )]
    fn mono_clock_virtual_sleep_until_panics_in_all_builds() {
        FakeRuntime::enter(|_| {
            drop(
                MonoClock::from_mono_fn(|| MonoTime::ZERO)
                    .sleep_until::<FakeRuntime>(MonoTime::ZERO),
            );
        });
    }

    #[test]
    fn lazy_mono_clock_constructs_outside_runtime_and_anchors_once_across_clones() {
        // Construction, cloning, and Debug formatting must succeed outside any
        // `FakeRuntime::enter` / `FakeLocalRuntime::enter` scope.
        let send_a = LazyMonoClock::for_runtime::<FakeRuntime>();
        let send_b = send_a.clone();
        assert!(format!("{send_a:?}").contains("None"));

        let local_a = LazyMonoClock::for_runtime::<FakeLocalRuntime>();
        let local_b = local_a.clone();
        assert!(format!("{local_a:?}").contains("None"));

        #[cfg(debug_assertions)]
        {
            let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                send_a.assert_runtime::<FakeLocalRuntime>();
            }))
            .expect_err("mismatched runtime must panic even before lazy anchoring");
            let msg = err
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("<non-string>");
            assert!(
                msg.contains("MonoClock must match the driving RuntimeCompletion"),
                "unexpected panic payload: {msg}"
            );
            // Rejected assertion must not have anchored the timeline.
            assert!(format!("{send_a:?}").contains("None"));
        }

        FakeRuntime::enter(|rt| {
            let earlier = FakeRuntime::now();
            rt.advance(Duration::from_millis(30));
            // First time access anchors lazily and shares one timeline across clones.
            assert_eq!(send_a.now(), MonoTime::ZERO);
            assert_eq!(send_b.now(), MonoTime::ZERO);
            assert_eq!(
                send_b.at(earlier),
                MonoTime::ZERO.minus(Duration::from_millis(30))
            );
            let target = MonoTime::ZERO.plus(Duration::from_millis(15));
            let mut sleep = pin!(send_b.sleep_until::<FakeRuntime>(target));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            rt.advance(Duration::from_millis(15));
            assert!(sleep.as_mut().poll(&mut cx).is_ready());
            assert_eq!(send_a.now(), target);
        });

        FakeLocalRuntime::enter(|rt| {
            rt.advance(Duration::from_millis(10));
            let t0 = local_a.now();
            assert_eq!(t0, MonoTime::ZERO);
            rt.advance(Duration::from_millis(20));
            assert_eq!(
                local_b.now(),
                MonoTime::ZERO.plus(Duration::from_millis(20))
            );
        });
    }
}
