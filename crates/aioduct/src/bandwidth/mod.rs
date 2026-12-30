#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod body;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use body::BandwidthBody;

use std::marker::PhantomData;
use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::sync::Mutex;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::AttachedClock;
#[cfg(any(test, feature = "__fuzz"))]
use crate::clock::MonoClock;
use crate::clock::{OnceMonoClock, SystemClock, duration_from_nanos_u128};
use crate::core::time::MonoTime;
use crate::error::AioductError;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::time::LimiterSleep;

const ONE_SECOND: Duration = Duration::from_secs(1);

/// Token-bucket bandwidth limiter for throttling download throughput.
///
/// Cheap to clone — clones share the same bucket state and monotonic clock.
///
/// # Clock ownership
///
/// - [`BandwidthLimiter::new`] binds to the process-global OS monotonic clock
///   ([`SystemClock`]) and can be shared safely across multiple clients and
///   runtimes via `HttpEngineBuilder::system_bandwidth_limiter`. When a
///   response body awaits refill on a system-bound limiter, it uses an
///   OS-monotonic timer matching that clock.
/// - `BandwidthLimiter::for_runtime` (on native targets) binds to runtime
///   `R`'s monotonic clock (including `tokio::time::pause()` and custom
///   `RuntimeCompletion` simulators) and attaches to matching clients via
///   `HttpEngineBuilder::bandwidth_limiter`.
/// - Builder shortcuts such as `HttpEngineBuilder::max_download_speed`
///   automatically construct a runtime-bound limiter for the client's runtime.
///
/// Do **not** share a runtime-bound `BandwidthLimiter<TokioRuntime>` across
/// multiple clients or runtimes under `tokio::time::pause()`; paused Tokio
/// clocks are only supported for single-runtime tests.
pub struct BandwidthLimiter<D = SystemClock> {
    inner: Arc<BandwidthInner>,
    _clock: PhantomData<fn(D) -> D>,
}

impl<D> Clone for BandwidthLimiter<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _clock: PhantomData,
        }
    }
}

struct BandwidthInner {
    clock: OnceMonoClock,
    bytes_per_sec: u64,
    state: Mutex<BandwidthState>,
}

struct BandwidthState {
    tokens: u64,
    last_refill: Option<MonoTime>,
}

impl BandwidthState {
    fn refill_at(&mut self, bytes_per_sec: u64, now: MonoTime) {
        let Some(last) = self.last_refill else {
            self.last_refill = Some(now);
            return;
        };
        // While the bucket is already full, idle time cannot bank fractional
        // refill credit beyond the one-second burst capacity.
        if self.tokens >= bytes_per_sec {
            if now > last {
                self.last_refill = Some(now);
            }
            return;
        }
        let elapsed = now.saturating_duration_since(last);
        if elapsed.is_zero() {
            return;
        }

        // Fill the 1-second burst capacity directly before multiplying so
        // large 96-bit `MonoTime` spans can never overflow `u128`.
        if elapsed >= ONE_SECOND {
            self.tokens = bytes_per_sec;
            self.last_refill = Some(now);
            return;
        }

        // `elapsed < 1s`, so `elapsed_ns * bytes_per_sec < 10^9 * 2^64 < 2^94`.
        let elapsed_ns = u128::from(elapsed.subsec_nanos());
        let raw_bytes = elapsed_ns * u128::from(bytes_per_sec) / 1_000_000_000;
        if raw_bytes == 0 {
            return;
        }

        let new_bytes = raw_bytes as u64;
        if self.tokens.saturating_add(new_bytes) >= bytes_per_sec {
            self.tokens = bytes_per_sec;
            self.last_refill = Some(now);
        } else {
            // Round up so `1 <= consumed_ns <= elapsed_ns` whenever
            // `new_bytes >= 1`, preventing `consumed_ns == 0` from minting
            // unbounded free bytes at a single timestamp for rates > 1 GB/s.
            let consumed_ns =
                (u128::from(new_bytes) * 1_000_000_000).div_ceil(u128::from(bytes_per_sec));
            self.tokens += new_bytes;
            self.last_refill = Some(last.saturating_add(duration_from_nanos_u128(consumed_ns)));
        }
    }

    fn try_consume_at(&mut self, bytes_per_sec: u64, n: u64, now: MonoTime) -> u64 {
        self.refill_at(bytes_per_sec, now);
        let take = self.tokens.min(n);
        self.tokens -= take;
        take
    }

    fn wait_duration_at(
        &mut self,
        bytes_per_sec: u64,
        bytes_needed: u64,
        now: MonoTime,
    ) -> Duration {
        self.refill_at(bytes_per_sec, now);
        if self.tokens >= bytes_needed {
            return Duration::ZERO;
        }
        let deficit = bytes_needed - self.tokens;
        let bps = u128::from(bytes_per_sec);
        let total_ns = (u128::from(deficit) * 1_000_000_000u128).div_ceil(bps);
        // Subtract fractional sub-byte time already accrued since `last_refill`
        // so callers do not oversleep by up to a full byte interval.
        let last = self.last_refill.unwrap_or(now);
        let elapsed_ns = now.saturating_duration_since(last).as_nanos();
        duration_from_nanos_u128(total_ns.saturating_sub(elapsed_ns))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn consume_or_body_deadline_at(
        &mut self,
        bytes_per_sec: u64,
        n: u64,
        now: MonoTime,
    ) -> (u64, Option<MonoTime>) {
        let granted = self.try_consume_at(bytes_per_sec, n, now);
        if granted == n {
            return (granted, None);
        }
        let remaining = n - granted;
        let batch = BandwidthLimiter::<SystemClock>::body_batch_size(bytes_per_sec, remaining);
        let wait = self.wait_duration_at(bytes_per_sec, batch, now);
        let last = self.last_refill.unwrap_or(now);
        let base = now.max(last);
        (granted, Some(base.saturating_add(wait)))
    }
}

impl BandwidthLimiter<SystemClock> {
    /// Create a bandwidth limiter on the process-global OS monotonic clock
    /// that allows `bytes_per_sec` bytes per second.
    ///
    /// # Errors
    ///
    /// - [`AioductError::ZeroLimit`] (`field: "bytes_per_sec"`) if
    ///   `bytes_per_sec` is `0`.
    pub fn new(bytes_per_sec: u64) -> Result<Self, AioductError> {
        Self::from_once_clock(bytes_per_sec, OnceMonoClock::system())
    }

    /// Create a bandwidth limiter bound to runtime `R`'s monotonic clock.
    ///
    /// Anchors lazily on first timed operation so builders and tests can
    /// construct the limiter outside an entered runtime context.
    ///
    /// # Errors
    ///
    /// - [`AioductError::ZeroLimit`] (`field: "bytes_per_sec"`) if
    ///   `bytes_per_sec` is `0`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn for_runtime<R: crate::runtime::RuntimeCompletion>(
        bytes_per_sec: u64,
    ) -> Result<BandwidthLimiter<R>, AioductError> {
        BandwidthLimiter::<R>::from_once_clock(bytes_per_sec, OnceMonoClock::for_runtime::<R>())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_clock(bytes_per_sec: u64, clock: MonoClock) -> Result<Self, AioductError> {
        Self::from_once_clock(bytes_per_sec, OnceMonoClock::fixed(clock))
    }
}

impl<D> BandwidthLimiter<D> {
    fn from_once_clock(bytes_per_sec: u64, clock: OnceMonoClock) -> Result<Self, AioductError> {
        if bytes_per_sec == 0 {
            return Err(AioductError::ZeroLimit {
                field: "bytes_per_sec",
            });
        }
        Ok(Self {
            inner: Arc::new(BandwidthInner {
                clock,
                bytes_per_sec,
                state: Mutex::new(BandwidthState {
                    tokens: bytes_per_sec,
                    last_refill: None,
                }),
            }),
            _clock: PhantomData,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_attached(self) -> BandwidthLimiter<AttachedClock> {
        BandwidthLimiter {
            inner: self.inner,
            _clock: PhantomData,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn lock_state(&self) -> parking_lot::MutexGuard<'_, BandwidthState> {
        self.inner.state.lock()
    }

    #[cfg(target_arch = "wasm32")]
    fn lock_state(&self) -> std::sync::MutexGuard<'_, BandwidthState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn assert_limiter_runtime<R: crate::runtime::RuntimeCompletion>(&self) {
        self.inner.clock.assert_limiter_runtime::<R>();
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_consume_or_body_deadline(&self, n: u64) -> (u64, Option<MonoTime>) {
        let mut state = self.lock_state();
        let now = self.inner.clock.now();
        state.consume_or_body_deadline_at(self.inner.bytes_per_sec, n, now)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn sleep_for_limiter<R: crate::runtime::RuntimeCompletion>(
        &self,
        deadline: MonoTime,
    ) -> LimiterSleep<R> {
        self.inner.clock.sleep_for_limiter::<R>(deadline)
    }

    /// Try to consume `n` bytes. Returns the number of bytes actually granted
    /// (may be less than requested or zero).
    pub fn try_consume(&self, n: u64) -> u64 {
        let mut state = self.lock_state();
        let now = self.inner.clock.now();
        state.try_consume_at(self.inner.bytes_per_sec, n, now)
    }

    /// Returns the duration to wait before bytes become available.
    pub fn wait_duration(&self, bytes_needed: u64) -> Duration {
        let mut state = self.lock_state();
        let now = self.inner.clock.now();
        state.wait_duration_at(self.inner.bytes_per_sec, bytes_needed, now)
    }

    #[cfg(test)]
    pub(crate) fn is_system_clock(&self) -> bool {
        self.inner.clock.is_system()
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn body_batch_size(rate: u64, remaining: u64) -> u64 {
        // A short grant drained the bucket. Aim for 10 ms of data, or the
        // rest of this frame if smaller. Even at 1 B/s a batch fits the bucket.
        const BATCHES_PER_SECOND: u64 = 100;
        remaining.min(rate.div_ceil(BATCHES_PER_SECOND))
    }
}

impl<D> std::fmt::Debug for BandwidthLimiter<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let available = self.lock_state().tokens;
        f.debug_struct("BandwidthLimiter")
            .field("bytes_per_sec", &self.inner.bytes_per_sec)
            .field("available", &available)
            .finish()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::time::Duration;

    use crate::clock::MonoClock;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::clock::SystemClock;
    use crate::core::time::MonoTime;

    use super::BandwidthLimiter;

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzBandwidthLimiterOp {
        TryConsume(u64),
        TryConsumeViaClone(u64),
        WaitDuration(u64),
        WaitAndVerifyProgress(u64),
        BodyRefillDelay(u64),
        AdvanceNanos(u64),
    }

    /// Drives `BandwidthLimiter` across edge rates (`1..=u64::MAX`) under a
    /// deterministic synthetic clock, verifying token bounds, exact rate
    /// conservation, single-timestamp anti-minting, and bounded wait/refill math.
    pub fn run_bandwidth_limiter_sequence(bytes_per_sec: u64, ops: &[FuzzBandwidthLimiterOp]) {
        thread_local! {
            static NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
        }
        fn read_now() -> MonoTime {
            NOW.with(Cell::get)
        }

        let Ok(limiter) =
            BandwidthLimiter::with_clock(bytes_per_sec, MonoClock::from_mono_fn(read_now))
        else {
            assert_eq!(bytes_per_sec, 0);
            return;
        };

        let shared_clone = limiter.clone();
        let start = MonoTime::ZERO;
        NOW.with(|c| c.set(start));
        let mut now = start;
        let mut prev_last = start;
        let mut total_granted: u128 = 0;

        for &op in ops.iter().take(96) {
            match op {
                FuzzBandwidthLimiterOp::TryConsume(n) => {
                    let granted = limiter.try_consume(n);
                    assert!(
                        granted <= n && granted <= bytes_per_sec,
                        "granted ({granted}) exceeded request ({n}) or capacity ({bytes_per_sec})"
                    );
                    total_granted = total_granted.saturating_add(u128::from(granted));
                    if granted < n {
                        assert_eq!(
                            limiter.try_consume(1),
                            0,
                            "partial grant must leave zero bytes available at the same timestamp"
                        );
                    }
                }
                FuzzBandwidthLimiterOp::TryConsumeViaClone(n) => {
                    let granted = shared_clone.try_consume(n);
                    assert!(
                        granted <= n && granted <= bytes_per_sec,
                        "clone granted ({granted}) exceeded request ({n}) or capacity ({bytes_per_sec})"
                    );
                    total_granted = total_granted.saturating_add(u128::from(granted));
                    if granted < n {
                        assert_eq!(
                            limiter.try_consume(1),
                            0,
                            "clone partial grant must share bucket state with original"
                        );
                    }
                }
                FuzzBandwidthLimiterOp::WaitDuration(bytes_needed) => {
                    let wait = limiter.wait_duration(bytes_needed);
                    let available = limiter.lock_state().tokens;
                    if available >= bytes_needed {
                        assert_eq!(wait, Duration::ZERO);
                    } else {
                        assert!(
                            wait >= Duration::from_nanos(1),
                            "deficient wait_duration({bytes_needed}) must be positive (available={available}, rate={bytes_per_sec})"
                        );
                        if bytes_needed <= bytes_per_sec {
                            assert!(
                                wait <= Duration::from_secs(1),
                                "wait for <= 1s burst ({bytes_needed}/{bytes_per_sec}) exceeded 1s: {wait:?}"
                            );
                        }
                    }
                }
                FuzzBandwidthLimiterOp::WaitAndVerifyProgress(bytes_needed) => {
                    let wait = limiter.wait_duration(bytes_needed);
                    let available = limiter.lock_state().tokens;
                    if available < bytes_needed {
                        assert!(wait >= Duration::from_nanos(1));
                        if bytes_needed <= bytes_per_sec
                            && let Some(next_now) = now.checked_add(wait)
                        {
                            now = next_now;
                            NOW.with(|c| c.set(now));
                            let got = limiter.try_consume(bytes_needed);
                            assert_eq!(
                                got, bytes_needed,
                                "advancing by wait_duration({bytes_needed})={wait:?} must refill needed bytes at rate={bytes_per_sec}"
                            );
                            total_granted = total_granted.saturating_add(u128::from(got));
                        }
                    }
                }
                FuzzBandwidthLimiterOp::BodyRefillDelay(remaining) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let batch = BandwidthLimiter::<SystemClock>::body_batch_size(
                            bytes_per_sec,
                            remaining,
                        );
                        let mut state = limiter.lock_state();
                        let wait = state.wait_duration_at(bytes_per_sec, batch, now);
                        if batch == 0 || state.tokens >= batch {
                            assert_eq!(wait, Duration::ZERO);
                        } else {
                            assert!(
                                wait >= Duration::from_nanos(1) && wait <= Duration::from_secs(1),
                                "body batch wait({remaining} -> batch={batch}) out of [1ns, 1s] for rate={bytes_per_sec}: {wait:?}"
                            );
                        }
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        let _ = remaining;
                    }
                }
                FuzzBandwidthLimiterOp::AdvanceNanos(delta) => {
                    now = now.saturating_add(Duration::from_nanos(delta));
                    NOW.with(|c| c.set(now));
                }
            }

            let state = limiter.lock_state();
            assert!(
                state.tokens <= bytes_per_sec,
                "tokens ({}) exceeded burst capacity ({bytes_per_sec})",
                state.tokens
            );
            if let Some(last) = state.last_refill {
                assert!(
                    last >= prev_last && last <= now,
                    "last_refill ({last:?}) out of monotonic range [{prev_last:?}, {now:?}]"
                );
                prev_last = last;
            }

            let elapsed_ns = now.saturating_duration_since(start).as_nanos();
            let max_allowed = u128::from(bytes_per_sec).saturating_add(
                elapsed_ns.saturating_mul(u128::from(bytes_per_sec)) / 1_000_000_000,
            );
            assert!(
                total_granted <= max_allowed,
                "token conservation violated: total_granted={total_granted} > max_allowed={max_allowed} (elapsed_ns={elapsed_ns}, rate={bytes_per_sec})"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod body_fuzz {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        use std::future::Future;
        use std::pin::{Pin, pin};
        use std::task::{Context, Poll, Waker};
        use std::time::{Duration, Instant};

        use bytes::Bytes;
        use http::HeaderMap;
        use http::header::{HeaderName, HeaderValue};
        use http_body::{Body, Frame, SizeHint};

        use crate::bandwidth::{BandwidthBody, BandwidthLimiter};
        use crate::error::AioductError;
        use crate::mode::SendMode;
        use crate::runtime::RuntimeCompletion;

        const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;

        #[derive(Clone, Debug)]
        pub enum FuzzBodyFrameSpec {
            Data(Vec<u8>),
            Trailers(Vec<(String, String)>),
            PendingOnce,
            Error,
        }

        #[derive(Clone, Copy, Debug)]
        pub enum FuzzBodyPollOp {
            Poll,
            AdvanceNanos(u64),
            AdvanceToNextTimer,
            CompetingConsume(u64),
            DropEarly,
        }

        struct FuzzClockState {
            base: Instant,
            elapsed_ns: u64,
            active_timers: usize,
            next_deadline_ns: Option<u64>,
        }

        thread_local! {
            static FUZZ_CLOCK: RefCell<Option<FuzzClockState>> = const { RefCell::new(None) };
        }

        struct ClockGuard;

        impl ClockGuard {
            fn enter() -> Self {
                FUZZ_CLOCK.with(|slot| {
                    *slot.borrow_mut() = Some(FuzzClockState {
                        base: Instant::now(),
                        elapsed_ns: 0,
                        active_timers: 0,
                        next_deadline_ns: None,
                    });
                });
                Self
            }

            fn advance(&self, delta_ns: u64) {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.elapsed_ns = state
                            .elapsed_ns
                            .saturating_add(delta_ns)
                            .min(MAX_VIRTUAL_ELAPSED_NS);
                    }
                });
            }

            fn advance_to_next_timer(&self) -> bool {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut()
                        && let Some(deadline) = state.next_deadline_ns.take()
                    {
                        let target = deadline.min(MAX_VIRTUAL_ELAPSED_NS);
                        if target > state.elapsed_ns {
                            state.elapsed_ns = target;
                            return true;
                        }
                    }
                    false
                })
            }

            fn active_timers(&self) -> usize {
                FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |s| s.active_timers))
            }
        }

        impl Drop for ClockGuard {
            fn drop(&mut self) {
                FUZZ_CLOCK.with(|slot| {
                    *slot.borrow_mut() = None;
                });
            }
        }

        struct FuzzSleep {
            deadline_ns: u64,
        }

        impl FuzzSleep {
            fn new(deadline_ns: u64) -> Self {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.active_timers = state.active_timers.saturating_add(1);
                    }
                });
                Self { deadline_ns }
            }
        }

        impl Drop for FuzzSleep {
            fn drop(&mut self) {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.active_timers = state.active_timers.saturating_sub(1);
                    }
                });
            }
        }

        impl Future for FuzzSleep {
            type Output = ();

            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                FUZZ_CLOCK.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let Some(state) = borrow.as_mut() else {
                        return Poll::Ready(());
                    };
                    if state.elapsed_ns >= self.deadline_ns {
                        Poll::Ready(())
                    } else {
                        state.next_deadline_ns = Some(
                            state
                                .next_deadline_ns
                                .map_or(self.deadline_ns, |cur| cur.min(self.deadline_ns)),
                        );
                        Poll::Pending
                    }
                })
            }
        }

        struct FuzzBandwidthRuntime;

        impl RuntimeCompletion for FuzzBandwidthRuntime {
            type Mode = SendMode;
            type Sleep = FuzzSleep;

            fn system_time() -> std::time::SystemTime {
                std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
            }

            fn now() -> Instant {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow().as_ref() {
                        state
                            .base
                            .checked_add(Duration::from_nanos(state.elapsed_ns))
                            .unwrap_or(state.base)
                    } else {
                        Instant::now()
                    }
                })
            }

            fn sleep(duration: Duration) -> Self::Sleep {
                let deadline_ns = FUZZ_CLOCK.with(|slot| {
                    let elapsed = slot.borrow().as_ref().map_or(0, |s| s.elapsed_ns);
                    let delta = duration.as_nanos().min(u128::from(u64::MAX)) as u64;
                    elapsed.saturating_add(delta)
                });
                FuzzSleep::new(deadline_ns)
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                let deadline_ns = FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow().as_ref() {
                        deadline
                            .saturating_duration_since(state.base)
                            .as_nanos()
                            .min(u128::from(u64::MAX)) as u64
                    } else {
                        0
                    }
                });
                FuzzSleep::new(deadline_ns)
            }

            fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
                Err(AioductError::Unsupported(
                    "FuzzBandwidthRuntime does not support block_on".to_owned(),
                ))
            }
        }

        enum ScriptEvent {
            Data(Bytes),
            Trailers(HeaderMap),
            PendingOnce,
            Error,
        }

        struct FuzzScriptBody {
            events: VecDeque<ScriptEvent>,
            remaining_data: u64,
            exact_hint: bool,
            errored: bool,
        }

        impl Body for FuzzScriptBody {
            type Data = Bytes;
            type Error = AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if self.errored {
                    return Poll::Ready(None);
                }
                let Some(event) = self.events.pop_front() else {
                    return Poll::Ready(None);
                };
                match event {
                    ScriptEvent::Data(bytes) => {
                        self.remaining_data =
                            self.remaining_data.saturating_sub(bytes.len() as u64);
                        Poll::Ready(Some(Ok(Frame::data(bytes))))
                    }
                    ScriptEvent::Trailers(map) => Poll::Ready(Some(Ok(Frame::trailers(map)))),
                    ScriptEvent::PendingOnce => Poll::Pending,
                    ScriptEvent::Error => {
                        self.errored = true;
                        Poll::Ready(Some(Err(AioductError::Timeout)))
                    }
                }
            }

            fn is_end_stream(&self) -> bool {
                self.errored || self.events.is_empty()
            }

            fn size_hint(&self) -> SizeHint {
                if self.exact_hint {
                    SizeHint::with_exact(self.remaining_data)
                } else {
                    let mut hint = SizeHint::new();
                    hint.set_lower(self.remaining_data / 2);
                    hint
                }
            }
        }

        /// Drives `BandwidthBody` over an arbitrary sequence of data frames,
        /// empty frames, trailer frames, pending polls, errors, competing bucket
        /// consumers, and early drops under a deterministic virtual clock.
        pub fn run_bandwidth_body_sequence(
            bytes_per_sec: u64,
            exact_hint: bool,
            initial_drain: u64,
            frames: &[FuzzBodyFrameSpec],
            ops: &[FuzzBodyPollOp],
        ) {
            let Ok(limiter) = BandwidthLimiter::for_runtime::<FuzzBandwidthRuntime>(bytes_per_sec)
            else {
                assert_eq!(bytes_per_sec, 0);
                return;
            };
            const MAX_TOTAL_BYTES: usize = 512;

            let clock = ClockGuard::enter();
            let mut events = VecDeque::new();
            let mut expected_data = Vec::new();
            let mut expected_trailers: Vec<HeaderMap> = Vec::new();
            let mut expected_error = false;
            let mut remaining_budget = MAX_TOTAL_BYTES;

            for spec in frames.iter().take(24) {
                match spec {
                    FuzzBodyFrameSpec::Data(bytes) => {
                        let take = bytes.len().min(remaining_budget);
                        let slice = &bytes[..take];
                        remaining_budget = remaining_budget.saturating_sub(take);
                        if !expected_error {
                            expected_data.extend_from_slice(slice);
                        }
                        events.push_back(ScriptEvent::Data(Bytes::copy_from_slice(slice)));
                    }
                    FuzzBodyFrameSpec::Trailers(pairs) => {
                        let mut map = HeaderMap::new();
                        for (k, v) in pairs.iter().take(4) {
                            if let (Ok(name), Ok(val)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_bytes(v.as_bytes()),
                            ) {
                                map.append(name, val);
                            }
                        }
                        if !expected_error {
                            expected_trailers.push(map.clone());
                        }
                        events.push_back(ScriptEvent::Trailers(map));
                    }
                    FuzzBodyFrameSpec::PendingOnce => {
                        events.push_back(ScriptEvent::PendingOnce);
                    }
                    FuzzBodyFrameSpec::Error => {
                        expected_error = true;
                        events.push_back(ScriptEvent::Error);
                        break;
                    }
                }
            }

            let total_data_before_error = expected_data.len() as u64;
            let inner = FuzzScriptBody {
                events,
                remaining_data: total_data_before_error,
                exact_hint,
                errored: false,
            };

            let mut body = Some(Box::pin(BandwidthBody::<
                FuzzScriptBody,
                FuzzBandwidthRuntime,
            >::new(
                inner, limiter.clone().into_attached()
            )));
            if initial_drain > 0 {
                let _ = limiter.try_consume(initial_drain);
            }

            let mut cx = Context::from_waker(Waker::noop());
            let mut collected_data = Vec::new();
            let mut collected_trailers = Vec::new();
            let mut saw_error = false;
            let mut saw_eof = false;
            let mut dropped_early = false;

            let check_hint = |b: &BandwidthBody<FuzzScriptBody, FuzzBandwidthRuntime>,
                              delivered: usize,
                              errored: bool| {
                let expected_rem = total_data_before_error.saturating_sub(delivered as u64);
                let hint = b.size_hint();
                if exact_hint && !errored {
                    assert_eq!(
                        hint.exact(),
                        Some(expected_rem),
                        "exact size_hint mismatch (delivered={delivered}, total={total_data_before_error})"
                    );
                } else if !errored {
                    assert!(
                        hint.lower() <= expected_rem,
                        "lower size_hint ({}) exceeded remaining bytes ({expected_rem})",
                        hint.lower()
                    );
                }
                if expected_rem > 0 && !errored {
                    assert!(
                        !b.is_end_stream(),
                        "is_end_stream() must be false while {expected_rem} data bytes remain"
                    );
                }
            };

            for &op in ops.iter().take(64) {
                if saw_eof || saw_error || dropped_early {
                    break;
                }
                match op {
                    FuzzBodyPollOp::Poll => {
                        if let Some(ref mut pinned) = body {
                            check_hint(pinned.as_ref().get_ref(), collected_data.len(), saw_error);
                            match pinned.as_mut().poll_frame(&mut cx) {
                                Poll::Pending => {}
                                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                                    Ok(chunk) => {
                                        assert!(
                                            (chunk.len() as u64) <= bytes_per_sec,
                                            "emitted chunk ({}) exceeded bytes_per_sec ({bytes_per_sec})",
                                            chunk.len()
                                        );
                                        collected_data.extend_from_slice(&chunk);
                                    }
                                    Err(frame) => {
                                        if let Ok(trailers) = frame.into_trailers() {
                                            collected_trailers.push(trailers);
                                        }
                                    }
                                },
                                Poll::Ready(Some(Err(_))) => {
                                    saw_error = true;
                                }
                                Poll::Ready(None) => {
                                    saw_eof = true;
                                }
                            }
                        }
                    }
                    FuzzBodyPollOp::AdvanceNanos(delta) => {
                        clock.advance(delta.min(2_000_000_000));
                    }
                    FuzzBodyPollOp::AdvanceToNextTimer => {
                        let _ = clock.advance_to_next_timer();
                    }
                    FuzzBodyPollOp::CompetingConsume(n) => {
                        let _ = limiter.try_consume(n);
                    }
                    FuzzBodyPollOp::DropEarly => {
                        body = None;
                        dropped_early = true;
                        assert_eq!(
                            clock.active_timers(),
                            0,
                            "early BandwidthBody drop leaked active timer(s)"
                        );
                    }
                }
            }

            // Drain any remaining frames to completion to prove bounded progress
            // and exact byte-for-byte data + trailer preservation.
            if !dropped_early {
                let mut steps = 0usize;
                const MAX_DRAIN_STEPS: usize = 4096;
                while !saw_eof && !saw_error {
                    steps += 1;
                    assert!(
                        steps <= MAX_DRAIN_STEPS,
                        "BandwidthBody failed to make bounded progress (rate={bytes_per_sec}, delivered={}/{total_data_before_error})",
                        collected_data.len()
                    );
                    if let Some(ref mut pinned) = body {
                        check_hint(pinned.as_ref().get_ref(), collected_data.len(), saw_error);
                        match pinned.as_mut().poll_frame(&mut cx) {
                            Poll::Pending => {
                                if !clock.advance_to_next_timer() {
                                    // Inner `PendingOnce` frame: next poll immediately yields.
                                    clock.advance(1_000_000);
                                }
                            }
                            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                                Ok(chunk) => {
                                    assert!(
                                        (chunk.len() as u64) <= bytes_per_sec,
                                        "emitted chunk ({}) exceeded bytes_per_sec ({bytes_per_sec})",
                                        chunk.len()
                                    );
                                    collected_data.extend_from_slice(&chunk);
                                }
                                Err(frame) => {
                                    if let Ok(trailers) = frame.into_trailers() {
                                        collected_trailers.push(trailers);
                                    }
                                }
                            },
                            Poll::Ready(Some(Err(_))) => {
                                saw_error = true;
                            }
                            Poll::Ready(None) => {
                                saw_eof = true;
                            }
                        }
                    } else {
                        break;
                    }
                }

                assert_eq!(
                    collected_data, expected_data,
                    "BandwidthBody corrupted or lost data bytes"
                );
                assert_eq!(
                    collected_trailers, expected_trailers,
                    "BandwidthBody corrupted or reordered trailer frames"
                );
                assert_eq!(
                    saw_error, expected_error,
                    "BandwidthBody error propagation mismatch"
                );
                if saw_eof && let Some(ref pinned) = body {
                    assert!(
                        pinned.is_end_stream(),
                        "is_end_stream() must be true at EOF"
                    );
                    if exact_hint {
                        assert_eq!(pinned.size_hint().exact(), Some(0));
                    }
                }
            }

            // Also smoke-test pinning directly on the stack with a zero-length frame.
            {
                let empty_inner = FuzzScriptBody {
                    events: VecDeque::from([ScriptEvent::Data(Bytes::new())]),
                    remaining_data: 0,
                    exact_hint: true,
                    errored: false,
                };
                let mut empty_body =
                    pin!(BandwidthBody::<FuzzScriptBody, FuzzBandwidthRuntime>::new(
                        empty_inner,
                        limiter.into_attached(),
                    ));
                let _ = empty_body.as_mut().poll_frame(&mut cx);
            }

            drop(body);
            assert_eq!(
                clock.active_timers(),
                0,
                "BandwidthBody leaked active timer(s) after drop"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub use body_fuzz::{FuzzBodyFrameSpec, FuzzBodyPollOp, run_bandwidth_body_sequence};
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        static TEST_NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn read_test_now() -> MonoTime {
        TEST_NOW.with(Cell::get)
    }

    fn with_virtual_clock(f: impl FnOnce(MonoClock, &dyn Fn(Duration))) {
        TEST_NOW.with(|c| c.set(MonoTime::ZERO));
        let advance = |dur: Duration| {
            TEST_NOW.with(|c| c.set(c.get().saturating_add(dur)));
        };
        f(MonoClock::from_mono_fn(read_test_now), &advance);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn body_batch_wait_bounds_batches_and_subtracts_fractional_time() {
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            // Exhausted 1_000 B/s bucket: batch caps at 10 ms (10 B) for large
            // remainders, shrinks for small remainders, and subtracts elapsed time.
            let limiter = BandwidthLimiter::for_runtime::<FakeRuntime>(1_000).unwrap();
            let t0 = limiter.inner.clock.now();
            assert_eq!(limiter.try_consume(1_000), 1_000);
            assert_eq!(
                limiter.try_consume_or_body_deadline(2_000),
                (0, Some(t0.plus(Duration::from_millis(10))))
            );
            assert_eq!(
                limiter.try_consume_or_body_deadline(3),
                (0, Some(t0.plus(Duration::from_millis(3))))
            );
            rt.advance(Duration::from_micros(500));
            assert_eq!(
                limiter.try_consume_or_body_deadline(3),
                (0, Some(t0.plus(Duration::from_millis(3))))
            );

            // Extreme 1 B/s and u64::MAX B/s rates remain within [1ns, 1s].
            let slow = BandwidthLimiter::for_runtime::<FakeRuntime>(1).unwrap();
            let s0 = slow.inner.clock.now();
            assert_eq!(slow.try_consume(1), 1);
            assert_eq!(
                slow.try_consume_or_body_deadline(2),
                (0, Some(s0.plus(Duration::from_secs(1))))
            );

            let max = BandwidthLimiter::for_runtime::<FakeRuntime>(u64::MAX).unwrap();
            let m0 = max.inner.clock.now();
            assert_eq!(max.try_consume(u64::MAX), u64::MAX);
            assert_eq!(
                max.try_consume_or_body_deadline(1),
                (0, Some(m0.plus(Duration::from_nanos(1))))
            );
        });
    }

    #[test]
    fn new_starts_with_full_bandwidth() {
        with_virtual_clock(|clock, _| {
            let bw = BandwidthLimiter::with_clock(1, clock).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn wait_duration_zero_when_available() {
        let bw = BandwidthLimiter::new(1000).unwrap();
        assert!(bw.is_system_clock());
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn wait_duration_nonzero_when_exhausted() {
        with_virtual_clock(|clock, advance| {
            let bw = BandwidthLimiter::with_clock(1000, clock).unwrap();
            assert_eq!(bw.try_consume(1000), 1000);
            assert_eq!(bw.wait_duration(100), Duration::from_millis(100));
            advance(Duration::from_millis(40));
            assert_eq!(bw.wait_duration(100), Duration::from_millis(60));
        });
    }

    #[test]
    fn refill_preserves_sub_byte_remainder_and_caps_at_rate() {
        with_virtual_clock(|clock, advance| {
            let bw = BandwidthLimiter::with_clock(100, clock).unwrap();
            assert_eq!(bw.try_consume(100), 100);

            advance(Duration::from_millis(5));
            assert_eq!(bw.try_consume(1), 0);

            advance(Duration::from_millis(5));
            assert_eq!(bw.try_consume(10), 1);

            advance(Duration::from_secs(2));
            assert_eq!(bw.try_consume(200), 100);
        });
    }

    #[test]
    fn refill_replenishes() {
        let bw = BandwidthLimiter::new(10_000).unwrap();
        bw.try_consume(10_000);
        std::thread::sleep(Duration::from_millis(110));
        let got = bw.try_consume(5000);
        assert!(got > 0, "expected some tokens after refill, got {got}");
    }

    #[test]
    fn clone_shares_state() {
        with_virtual_clock(|clock, _| {
            let a = BandwidthLimiter::with_clock(100, clock).unwrap();
            let b = a.clone();
            assert_eq!(a.try_consume(50), 50);
            assert_eq!(b.try_consume(50), 50);
            assert_eq!(b.try_consume(1), 0);
        });
    }

    #[test]
    fn debug_output() {
        let bw = BandwidthLimiter::new(500).unwrap();
        let dbg = format!("{bw:?}");
        assert!(dbg.contains("BandwidthLimiter"));
        assert!(dbg.contains("500"));
    }

    #[test]
    fn try_consume_zero() {
        let bw = BandwidthLimiter::new(100).unwrap();
        assert_eq!(bw.try_consume(0), 0);
    }

    #[test]
    fn wait_duration_zero_bytes() {
        let bw = BandwidthLimiter::new(100).unwrap();
        assert_eq!(bw.wait_duration(0), Duration::ZERO);
    }

    #[test]
    fn wait_duration_exact_boundary() {
        let bw = BandwidthLimiter::new(100).unwrap();
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn partial_consumption() {
        with_virtual_clock(|clock, _| {
            let bw = BandwidthLimiter::with_clock(100, clock).unwrap();
            assert_eq!(bw.try_consume(60), 60);
            assert_eq!(bw.try_consume(60), 40);
        });
    }

    #[test]
    fn wait_duration_does_not_overflow_for_large_deficit() {
        with_virtual_clock(|clock, _| {
            let bw = BandwidthLimiter::with_clock(1, clock).unwrap();
            assert_eq!(bw.try_consume(1), 1);
            let wait = bw.wait_duration(20_000_000_000);
            assert_eq!(wait, Duration::from_secs(20_000_000_000));
            assert_eq!(bw.wait_duration(u64::MAX), Duration::from_secs(u64::MAX));
        });
    }

    #[test]
    fn refill_saturates_without_wrapping_at_u64_max_rate_and_large_jump() {
        with_virtual_clock(|clock, advance| {
            let bw = BandwidthLimiter::with_clock(u64::MAX, clock).unwrap();
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw.try_consume(1), 0);

            // Huge multi-century jump (> u64::MAX ns) must fill cleanly without u128 overflow.
            advance(Duration::from_secs(10_000_000_000));
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn backward_clock_step_never_mints_phantom_bytes() {
        with_virtual_clock(|clock, advance| {
            let bw = BandwidthLimiter::with_clock(100, clock).unwrap();
            advance(Duration::from_secs(10));
            assert_eq!(bw.try_consume(100), 100);

            TEST_NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(5))));
            assert_eq!(bw.try_consume(10), 0);
            assert_eq!(bw.wait_duration(100), Duration::from_secs(1));

            TEST_NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(10))));
            assert_eq!(bw.try_consume(10), 0);

            advance(Duration::from_millis(500));
            assert_eq!(bw.try_consume(100), 50);
        });
    }

    #[test]
    fn refill_does_not_mint_free_bytes_above_one_gb_per_sec() {
        with_virtual_clock(|clock, advance| {
            let rate = 1_500_000_000;
            let bw = BandwidthLimiter::with_clock(rate, clock).unwrap();
            assert_eq!(bw.try_consume(rate), rate);
            assert_eq!(bw.try_consume(1), 0);

            // 1ns at 1.5 GB/s accrues 1 byte and must advance `last_refill`
            // by 1ns so repeated calls at the same timestamp cannot mint free bytes.
            advance(Duration::from_nanos(1));
            assert_eq!(bw.try_consume(10), 1);
            assert_eq!(bw.try_consume(10), 0);
            assert_eq!(bw.try_consume(10), 0);

            // 2ns at 1.5 GB/s accrues 3 bytes and advances `last_refill` by 2ns.
            advance(Duration::from_nanos(2));
            assert_eq!(bw.try_consume(10), 3);
            assert_eq!(bw.try_consume(10), 0);
        });
    }

    #[test]
    fn wait_duration_rounds_up_so_waiting_refills_needed_bytes() {
        with_virtual_clock(|clock, advance| {
            // Non-dividing rate: 1 byte at 3 B/s requires ceil(1e9 / 3) = 333_333_334 ns.
            // Floor division (333_333_333 ns) refills 0 bytes.
            let bw_slow = BandwidthLimiter::with_clock(3, clock).unwrap();
            assert_eq!(bw_slow.try_consume(3), 3);
            let wait_slow = bw_slow.wait_duration(1);
            assert_eq!(wait_slow, Duration::from_nanos(333_333_334));
            advance(wait_slow);
            assert_eq!(bw_slow.try_consume(1), 1);

            // Above 1 GB/s: a 1-byte deficit must still report >= 1 ns instead of ZERO.
            let bw_fast = BandwidthLimiter::with_clock(2_000_000_000, clock).unwrap();
            assert_eq!(bw_fast.try_consume(2_000_000_000), 2_000_000_000);
            let wait_fast = bw_fast.wait_duration(1);
            assert_eq!(wait_fast, Duration::from_nanos(1));
            advance(wait_fast);
            assert_eq!(bw_fast.try_consume(1), 1);

            // Extreme u64::MAX rate and u64::MAX deficit never overflow.
            let bw_max = BandwidthLimiter::with_clock(u64::MAX, clock).unwrap();
            assert_eq!(bw_max.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw_max.wait_duration(1), Duration::from_nanos(1));
            assert_eq!(bw_max.wait_duration(u64::MAX), Duration::from_secs(1));
        });
    }

    #[test]
    fn wait_duration_subtracts_fractional_elapsed_time_without_oversleep() {
        with_virtual_clock(|clock, advance| {
            // 1 byte/sec: after consuming 1 byte and waiting 900 ms, only 100 ms remain.
            let slow = BandwidthLimiter::with_clock(1, clock).unwrap();
            assert_eq!(slow.try_consume(1), 1);
            advance(Duration::from_millis(900));
            assert_eq!(slow.wait_duration(1), Duration::from_millis(100));
            advance(Duration::from_millis(100));
            assert_eq!(slow.wait_duration(1), Duration::ZERO);
            assert_eq!(slow.try_consume(1), 1);

            // 1000 bytes/sec: after consuming 1000 bytes and advancing 40.5 ms,
            // 40 bytes refill and 0.5 ms of sub-byte credit remains, so 60 more
            // bytes require 59.5 ms (not 60 ms).
            let fast = BandwidthLimiter::with_clock(1_000, clock).unwrap();
            assert_eq!(fast.try_consume(1_000), 1_000);
            advance(Duration::from_micros(40_500));
            assert_eq!(fast.wait_duration(100), Duration::from_micros(59_500));
            advance(Duration::from_micros(59_500));
            assert_eq!(fast.try_consume(100), 100);
        });
    }

    #[test]
    fn full_bucket_idle_time_does_not_bank_extra_fractional_credit() {
        with_virtual_clock(|clock, advance| {
            // 1 byte/sec starts full (1 byte). Waiting 999 ms while full must
            // NOT allow draining 2 bytes within 1 ms.
            let bw = BandwidthLimiter::with_clock(1, clock).unwrap();
            advance(Duration::from_millis(999));
            assert_eq!(bw.try_consume(1), 1);
            assert_eq!(bw.try_consume(1), 0);

            advance(Duration::from_millis(1));
            assert_eq!(bw.try_consume(1), 0);
            assert_eq!(bw.wait_duration(1), Duration::from_millis(999));

            advance(Duration::from_millis(999));
            assert_eq!(bw.try_consume(1), 1);

            // Idle for 2.9s refills to full capacity and discards excess 0.9s.
            advance(Duration::from_millis(2_900));
            assert_eq!(bw.try_consume(1), 1);
            advance(Duration::from_millis(200));
            assert_eq!(bw.try_consume(1), 0);
            assert_eq!(bw.wait_duration(1), Duration::from_millis(800));
        });
    }

    #[test]
    fn zero_bytes_per_sec_returns_zero_limit_error() {
        let err = BandwidthLimiter::new(0).unwrap_err();
        assert_eq!(
            err,
            AioductError::ZeroLimit {
                field: "bytes_per_sec"
            }
        );
        assert_eq!(err.clone(), err);
        assert!(err.to_string().contains("bytes_per_sec"));

        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::runtime::fake::FakeRuntime;

            assert_eq!(
                BandwidthLimiter::for_runtime::<FakeRuntime>(0).unwrap_err(),
                err
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn for_runtime_constructs_outside_fake_runtime_and_anchors_lazily() {
        use crate::runtime::fake::FakeRuntime;

        let bw = BandwidthLimiter::for_runtime::<FakeRuntime>(1_000).unwrap();
        let clone = bw.clone();
        assert!(!bw.is_system_clock());

        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_secs(3));
            assert_eq!(bw.try_consume(1_000), 1_000);
            assert_eq!(clone.try_consume(1), 0);

            rt.advance(Duration::from_millis(400));
            assert_eq!(clone.wait_duration(1_000), Duration::from_millis(600));
            assert_eq!(clone.try_consume(1_000), 400);
        });
    }
}
