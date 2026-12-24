//! Runtime-coherent monotonic deadline timers shared across the crate.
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
        if now() >= end {
            timer.set(None);
            return Poll::Ready(());
        }
        if timer.is_none() {
            timer.set(Some(arm(end)));
        }
        if let Some(sleep) = timer.as_mut().as_pin_mut() {
            if sleep.poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer.set(None);
            if now() >= end {
                return Poll::Ready(());
            }
            if rearmed {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            rearmed = true;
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
    /// Sleep until an optional absolute monotonic deadline via [`SleepUntil`],
    /// falling back to relative `R::sleep` when deadline arithmetic overflowed.
    #[project = DeadlineSleepProj]
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(crate) enum DeadlineSleep<R: RuntimeCompletion> {
        Until {
            #[pin]
            sleep: SleepUntil<R>,
        },
        Relative {
            #[pin]
            sleep: R::Sleep,
        },
    }
}

impl<R: RuntimeCompletion> DeadlineSleep<R> {
    /// Arm an absolute deadline timer for `R::now() + duration`, falling back
    /// to relative `R::sleep(duration)` if `checked_add` overflows.
    pub(crate) fn after(duration: Duration) -> Self {
        Self::new(R::now().checked_add(duration), duration)
    }

    /// Arm an absolute deadline timer when `end` is present, or a relative
    /// sleep of `fallback` when `checked_add` overflowed.
    pub(crate) fn new(end: Option<Instant>, fallback: Duration) -> Self {
        match end {
            Some(end) => Self::Until {
                sleep: SleepUntil::new(end),
            },
            None => Self::Relative {
                sleep: R::sleep(fallback),
            },
        }
    }

    /// Arm a sleep for the remaining budget since `start` out of `duration`, or
    /// return `None` if `duration` has already elapsed on `R::now()`.
    pub(crate) fn for_elapsed(start: Instant, duration: Duration) -> Option<Self> {
        let remaining = duration.saturating_sub(R::now().saturating_duration_since(start));
        (!remaining.is_zero()).then(|| Self::new(start.checked_add(duration), remaining))
    }
}

impl<R: RuntimeCompletion> Future for DeadlineSleep<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            DeadlineSleepProj::Until { sleep } => sleep.poll(cx),
            DeadlineSleepProj::Relative { sleep } => sleep.poll(cx),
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

    use super::{DeadlineSleep, RaceDeadline, SleepUntil, poll_until_deadline};
    use crate::AioductError;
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

            // Overflowing duration falls back cleanly to relative `R::sleep`.
            {
                let mut overflowing = pin!(DeadlineSleep::<FakeRuntime>::after(Duration::MAX));
                assert!(overflowing.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(rt.pending_timers(), 0);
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
    }
}
