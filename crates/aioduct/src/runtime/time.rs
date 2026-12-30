//! Runtime-coherent monotonic clocks and deadline timers shared across the crate.
//!
//! All helpers here read time exclusively through the runtime's own clock
//! (`R::now()`, `R::sleep_until(...)`) so virtual-clock runtimes (paused Tokio,
//! `FakeRuntime`, `FakeLocalRuntime`, or custom simulators) never mix
//! wall-clock `std::time::Instant::now()` with virtual sleeps.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pin_project_lite::pin_project;

use super::RuntimeCompletion;
pub(crate) use crate::clock::{LazyMonoClock, MonoClock};
use crate::core::time::{MonoTime, Timeline};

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

#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct SegmentedAsyncIoSleep {
    timeline: Timeline,
    end: MonoTime,
    inner: Option<async_io::Timer>,
}

impl SegmentedAsyncIoSleep {
    #[cfg(any(feature = "smol", feature = "compio"))]
    pub(crate) fn after(duration: Duration) -> Self {
        let timeline = Timeline::new(Instant::now());
        let end = MonoTime::ZERO.saturating_add(duration);
        Self {
            timeline,
            end,
            inner: None,
        }
    }

    #[cfg(any(feature = "smol", feature = "compio"))]
    pub(crate) fn until(deadline: Instant) -> Self {
        let timeline = Timeline::new(Instant::now());
        let end = timeline.at(deadline);
        Self {
            timeline,
            end,
            inner: None,
        }
    }

    /// Create an OS-monotonic segmented timer resolving once
    /// `timeline.at(Instant::now()) >= end`.
    pub(crate) const fn until_mono(timeline: Timeline, end: MonoTime) -> Self {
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

impl Future for SegmentedAsyncIoSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().poll_sleep(cx)
    }
}

pin_project! {
    /// Coherent sleep future for shared token-bucket limiters: sleeps on
    /// runtime `R`'s timer when bound to `R`, or on an OS-monotonic
    /// [`SegmentedAsyncIoSleep`] when bound to [`MonoClock::system`].
    #[project = LimiterSleepProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) enum LimiterSleep<R: RuntimeCompletion> {
        Runtime {
            #[pin]
            sleep: SleepUntilMono<R>,
        },
        System {
            #[pin]
            sleep: SegmentedAsyncIoSleep,
        },
    }
}

impl<R: RuntimeCompletion> LimiterSleep<R> {
    #[inline]
    pub(crate) const fn runtime(sleep: SleepUntilMono<R>) -> Self {
        Self::Runtime { sleep }
    }

    #[inline]
    pub(crate) const fn system(timeline: Timeline, end: MonoTime) -> Self {
        Self::System {
            sleep: SegmentedAsyncIoSleep::until_mono(timeline, end),
        }
    }
}

impl<R: RuntimeCompletion> Future for LimiterSleep<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            LimiterSleepProj::Runtime { sleep } => sleep.poll(cx),
            LimiterSleepProj::System { sleep } => sleep.poll(cx),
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
    #[cfg(test)]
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

    /// Return `true` if `R::now()` mapped onto this timer's timeline has
    /// already reached or passed `self.end`.
    #[inline]
    pub(crate) fn is_elapsed(&self) -> bool {
        self.timeline.at(R::now()) >= self.end
    }

    /// Return the target [`MonoTime`] deadline of this timer.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn deadline(&self) -> MonoTime {
        self.end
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
    /// Race a future `F` against a [`MonoTime`] deadline anchored to a
    /// [`MonoClock`] on runtime `R`, returning `None` if `end` has already
    /// elapsed or elapses before `F` completes.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) struct RaceDeadline<R: RuntimeCompletion, F> {
        #[pin]
        fut: F,
        #[pin]
        timer: SleepUntilMono<R>,
    }
}

impl<R: RuntimeCompletion, F: Future> RaceDeadline<R, F> {
    /// Create a race between `fut` and `end` anchored to `clock` on runtime `R`.
    ///
    /// # Panics
    ///
    /// Panics in debug builds if `clock` was not created for runtime `R`, and
    /// panics in all builds if called on a pure virtual clock created via
    /// [`MonoClock::from_mono_fn`].
    pub(crate) fn new(clock: MonoClock, end: MonoTime, fut: F) -> Self {
        Self {
            fut,
            timer: clock.sleep_until::<R>(end),
        }
    }
}

impl<R: RuntimeCompletion, F: Future> Future for RaceDeadline<R, F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if this.timer.is_elapsed() {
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
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let start = clock.now();

            // Already-expired deadline returns None without polling the future.
            let polled = Rc::new(Cell::new(false));
            let polled_inner = Rc::clone(&polled);
            let expired = rt.block_on(RaceDeadline::<FakeRuntime, _>::new(
                clock,
                start,
                async move {
                    polled_inner.set(true);
                    42
                },
            ));
            assert_eq!(expired, None);
            assert!(!polled.get());

            // Ready future wins before deadline.
            let won = rt.block_on(RaceDeadline::<FakeRuntime, _>::new(
                clock,
                clock.now().plus(Duration::from_secs(10)),
                async { 99 },
            ));
            assert_eq!(won, Some(99));
            assert_eq!(rt.pending_timers(), 0);

            // Pending future loses when virtual time reaches deadline.
            let end = clock.now().plus(Duration::from_secs(3));
            let mut race = pin!(RaceDeadline::<FakeRuntime, _>::new(
                clock,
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

            // Far-future `MonoTime::MAX` parks cleanly across segments without
            // panicking or completing early.
            {
                let mut far_race = pin!(RaceDeadline::<FakeRuntime, _>::new(
                    clock,
                    MonoTime::MAX,
                    std::future::pending::<u32>(),
                ));
                assert!(far_race.as_mut().poll(&mut cx).is_pending());
                rt.advance(super::MAX_SLEEP_SEGMENT);
                assert!(far_race.as_mut().poll(&mut cx).is_pending());
            }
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
            let mono_clock = MonoClock::for_runtime::<FakeRuntime>();
            let deadline = mono_clock.now().plus(Duration::from_secs(2));
            let mut race = pin!(RaceDeadline::<FakeRuntime, _>::new(
                mono_clock,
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

        let mono_clock = MonoClock::for_runtime::<TokioRuntime>();
        let race_start = TokioRuntime::now();
        let race_end = mono_clock.now().plus(Duration::from_secs(30));
        let outcome = RaceDeadline::<TokioRuntime, _>::new(
            mono_clock,
            race_end,
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(outcome, None);
        assert_eq!(TokioRuntime::now(), race_start + Duration::from_secs(30));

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
        assert_eq!(sleep.deadline(), target);
        assert!(!sleep.is_elapsed());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        rt.advance(Duration::from_millis(24));
        assert!(!sleep.is_elapsed());
        assert!(sleep.as_mut().poll(&mut cx).is_pending());
        rt.advance(Duration::from_millis(1));
        assert!(sleep.is_elapsed());
        assert!(sleep.as_mut().poll(&mut cx).is_ready());
        assert_eq!(clock.now(), target);

        // `to_instant_clamped` round-trips exact points and clamps monotonically on overflow.
        assert_eq!(clock.to_instant_clamped(target), R::now());
        assert!(clock.to_instant_clamped(MonoTime::MAX) >= R::now());
        clock.assert_same_timeline(clock);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn mono_clock_detects_different_timeline_origins_in_debug_builds() {
        FakeRuntime::enter(|rt| {
            let a = MonoClock::for_runtime::<FakeRuntime>();
            rt.advance(Duration::from_millis(1));
            let b = MonoClock::for_runtime::<FakeRuntime>();
            a.assert_same_timeline(b);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must belong to the same RuntimeCompletion")]
    fn mono_clock_detects_different_runtimes_in_same_timeline_check() {
        FakeRuntime::enter(|_| {
            let a = MonoClock::for_runtime::<FakeRuntime>();
            let b = MonoClock::for_runtime::<FakeLocalRuntime>();
            a.assert_same_timeline(b);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn mono_clock_detects_system_vs_runtime_in_same_timeline_check() {
        FakeRuntime::enter(|_| {
            let a = MonoClock::system();
            let b = MonoClock::for_runtime::<FakeRuntime>();
            a.assert_same_timeline(b);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "virtual MonoClock instances must share one virtual clock function")]
    fn mono_clock_detects_distinct_virtual_clock_fns_in_same_timeline_check() {
        fn clock_a() -> MonoTime {
            MonoTime::ZERO
        }
        fn clock_b() -> MonoTime {
            MonoTime::ZERO.plus(Duration::from_secs(1))
        }
        MonoClock::from_mono_fn(clock_a).assert_same_timeline(MonoClock::from_mono_fn(clock_b));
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

    #[cfg(not(miri))]
    #[test]
    fn segmented_async_io_sleep_and_limiter_sleep_system_boundary_cases() {
        let clock = MonoClock::system();
        let now = clock.now();
        let mut noop_cx = Context::from_waker(Waker::noop());

        // Past, pre-origin, and MonoTime::MIN deadlines complete immediately
        // and stay Ready if polled again.
        for past in [
            MonoTime::MIN,
            MonoTime::ZERO.minus(Duration::from_secs(60)),
            now,
        ] {
            let mut sleep = pin!(clock.sleep_for_limiter::<FakeRuntime>(past));
            assert!(sleep.as_mut().poll(&mut noop_cx).is_ready());
            assert!(sleep.as_mut().poll(&mut noop_cx).is_ready());
        }

        // MonoTime::MAX parks cleanly with zero spurious wakes, accepts a waker
        // swap across polls, and drops cleanly while armed.
        {
            let wakes1 = Arc::new(CountingWaker::default());
            let waker1 = Waker::from(Arc::clone(&wakes1));
            let mut cx1 = Context::from_waker(&waker1);
            let mut far = pin!(clock.sleep_for_limiter::<FakeRuntime>(MonoTime::MAX));
            assert!(far.as_mut().poll(&mut cx1).is_pending());
            assert_eq!(wakes1.0.load(Ordering::SeqCst), 0);

            let wakes2 = Arc::new(CountingWaker::default());
            let waker2 = Waker::from(Arc::clone(&wakes2));
            let mut cx2 = Context::from_waker(&waker2);
            assert!(far.as_mut().poll(&mut cx2).is_pending());
            assert_eq!(wakes1.0.load(Ordering::SeqCst), 0);
            assert_eq!(wakes2.0.load(Ordering::SeqCst), 0);
        }

        // A far future finite deadline (> MAX_SLEEP_SEGMENT) parks cleanly and
        // drops cleanly while armed.
        {
            let wakes = Arc::new(CountingWaker::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);
            let far_finite = now.saturating_add(Duration::from_secs(86_400 * 60));
            let mut sleep = pin!(clock.sleep_for_limiter::<FakeRuntime>(far_finite));
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        }
    }
}
