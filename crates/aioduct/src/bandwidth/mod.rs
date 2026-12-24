#[cfg(not(target_arch = "wasm32"))]
mod body;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use body::BandwidthBody;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::RuntimeClockTracker;

/// A token-bucket bandwidth limiter for throttling download throughput.
///
/// Unlike [`RateLimiter`](crate::RateLimiter) which limits requests per second,
/// this limits bytes per second. It is designed to be attached to the client
/// and applied to response bodies.
#[derive(Clone)]
pub struct BandwidthLimiter {
    inner: Arc<BandwidthInner>,
}

struct BandwidthInner {
    bytes_per_sec: u64,
    tokens: AtomicU64,
    last_refill_ns: AtomicU64,
    #[cfg(not(target_arch = "wasm32"))]
    tracker: RuntimeClockTracker,
}

impl BandwidthLimiter {
    /// Create a bandwidth limiter that allows `bytes_per_sec` bytes per second.
    ///
    /// # Panics
    ///
    /// Panics if `bytes_per_sec` is 0.
    pub fn new(bytes_per_sec: u64) -> Self {
        assert!(bytes_per_sec > 0, "bytes_per_sec must be greater than 0");
        let now_ns = crate::clock::monotonic_nanos();
        Self {
            inner: Arc::new(BandwidthInner {
                bytes_per_sec,
                tokens: AtomicU64::new(bytes_per_sec),
                last_refill_ns: AtomicU64::new(now_ns),
                #[cfg(not(target_arch = "wasm32"))]
                tracker: RuntimeClockTracker::new(),
            }),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn anchor_runtime_clock<R: crate::runtime::RuntimeCompletion>(&self) {
        let last = self.inner.last_refill_ns.load(Ordering::Acquire);
        let _ = self.inner.tracker.now_ns::<R>(last);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_consume_on<R: crate::runtime::RuntimeCompletion>(&self, n: u64) -> u64 {
        let last = self.inner.last_refill_ns.load(Ordering::Acquire);
        let now = self.inner.tracker.now_ns::<R>(last);
        self.try_consume_at(n, now)
    }

    /// Try to consume `n` bytes. Returns the number of bytes actually granted
    /// (may be less than requested or zero).
    pub fn try_consume(&self, n: u64) -> u64 {
        self.try_consume_at(n, crate::clock::monotonic_nanos())
    }

    fn try_consume_at(&self, n: u64, now: u64) -> u64 {
        self.refill_at(now);
        let mut consumed = 0;
        self.inner
            .tokens
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                let take = current.min(n);
                consumed = take;
                Some(current - take)
            })
            .ok();
        consumed
    }

    /// Returns the duration to wait before bytes become available.
    pub fn wait_duration(&self, bytes_needed: u64) -> Duration {
        self.wait_duration_at(bytes_needed, crate::clock::monotonic_nanos())
    }

    fn wait_duration_at(&self, bytes_needed: u64, now: u64) -> Duration {
        self.refill_at(now);
        let available = self.inner.tokens.load(Ordering::Relaxed);
        if available >= bytes_needed {
            return Duration::ZERO;
        }
        let deficit = bytes_needed - available;
        let bps = u128::from(self.inner.bytes_per_sec.max(1));
        let nanos = (u128::from(deficit) * 1_000_000_000u128)
            .div_ceil(bps)
            .min(u128::from(u64::MAX)) as u64;
        Duration::from_nanos(nanos)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn body_refill_delay(&self, remaining: u64) -> Duration {
        // A short grant drained the bucket. Aim for 10 ms of data, or the
        // rest of this frame if smaller. Even at 1 B/s a batch fits the bucket.
        const BATCHES_PER_SECOND: u64 = 100;
        let rate = self.inner.bytes_per_sec;
        let batch = remaining.min(rate.div_ceil(BATCHES_PER_SECOND));
        let nanos = (u128::from(batch) * 1_000_000_000).div_ceil(u128::from(rate));
        Duration::from_nanos(nanos as u64)
    }

    fn refill_at(&self, now: u64) {
        let inner = &self.inner;
        let last = inner.last_refill_ns.load(Ordering::Acquire);
        let elapsed_ns = now.saturating_sub(last);
        if elapsed_ns == 0 {
            return;
        }

        let raw_bytes = u128::from(elapsed_ns) * u128::from(inner.bytes_per_sec) / 1_000_000_000;
        if raw_bytes == 0 {
            return;
        }

        let (new_bytes, next_last) = if raw_bytes >= u128::from(inner.bytes_per_sec) {
            // At least one full bucket accrued: saturate tokens to capacity and
            // advance `last_refill_ns` to `now` without `u64` truncation.
            (inner.bytes_per_sec, now)
        } else {
            let new_bytes = raw_bytes as u64;
            // Round up so `1 <= consumed_ns <= elapsed_ns` whenever
            // `new_bytes >= 1`, preventing `consumed_ns == 0` from minting
            // unbounded free bytes at a single timestamp for rates > 1 GB/s.
            let consumed_ns = (u128::from(new_bytes) * 1_000_000_000)
                .div_ceil(u128::from(inner.bytes_per_sec.max(1)))
                as u64;
            (new_bytes, last.saturating_add(consumed_ns))
        };
        let won_refill = inner
            .last_refill_ns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |l| {
                if l == last { Some(next_last) } else { None }
            })
            .is_ok();

        if won_refill {
            inner
                .tokens
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    Some(current.saturating_add(new_bytes).min(inner.bytes_per_sec))
                })
                .ok();
        }
    }
}

impl std::fmt::Debug for BandwidthLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BandwidthLimiter")
            .field("bytes_per_sec", &self.inner.bytes_per_sec)
            .field("available", &self.inner.tokens.load(Ordering::Relaxed))
            .finish()
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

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
        if bytes_per_sec == 0 {
            return;
        }

        let limiter = BandwidthLimiter::new(bytes_per_sec);
        let shared_clone = limiter.clone();
        let start_ns = limiter.inner.last_refill_ns.load(Ordering::Acquire);
        let mut now_ns = start_ns;
        let mut prev_last_ns = start_ns;
        let mut total_granted: u128 = 0;

        for &op in ops.iter().take(96) {
            match op {
                FuzzBandwidthLimiterOp::TryConsume(n) => {
                    let granted = limiter.try_consume_at(n, now_ns);
                    assert!(
                        granted <= n && granted <= bytes_per_sec,
                        "granted ({granted}) exceeded request ({n}) or capacity ({bytes_per_sec})"
                    );
                    total_granted = total_granted.saturating_add(u128::from(granted));
                    if granted < n {
                        assert_eq!(
                            limiter.try_consume_at(1, now_ns),
                            0,
                            "partial grant must leave zero bytes available at the same timestamp"
                        );
                    }
                }
                FuzzBandwidthLimiterOp::TryConsumeViaClone(n) => {
                    let granted = shared_clone.try_consume_at(n, now_ns);
                    assert!(
                        granted <= n && granted <= bytes_per_sec,
                        "clone granted ({granted}) exceeded request ({n}) or capacity ({bytes_per_sec})"
                    );
                    total_granted = total_granted.saturating_add(u128::from(granted));
                    if granted < n {
                        assert_eq!(
                            limiter.try_consume_at(1, now_ns),
                            0,
                            "clone partial grant must share bucket state with original"
                        );
                    }
                }
                FuzzBandwidthLimiterOp::WaitDuration(bytes_needed) => {
                    let wait = limiter.wait_duration_at(bytes_needed, now_ns);
                    let available = limiter.inner.tokens.load(Ordering::Relaxed);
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
                    let wait = limiter.wait_duration_at(bytes_needed, now_ns);
                    let available = limiter.inner.tokens.load(Ordering::Relaxed);
                    if available < bytes_needed {
                        assert!(wait >= Duration::from_nanos(1));
                        let wait_ns = wait.as_nanos().min(u128::from(u64::MAX)) as u64;
                        if bytes_needed <= bytes_per_sec
                            && let Some(next_now) = now_ns.checked_add(wait_ns)
                        {
                            now_ns = next_now;
                            let got = limiter.try_consume_at(bytes_needed, now_ns);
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
                        let delay = limiter.body_refill_delay(remaining);
                        if remaining == 0 {
                            assert_eq!(delay, Duration::ZERO);
                        } else {
                            assert!(
                                delay >= Duration::from_nanos(1) && delay <= Duration::from_secs(1),
                                "body_refill_delay({remaining}) out of [1ns, 1s] for rate={bytes_per_sec}: {delay:?}"
                            );
                        }
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        let _ = remaining;
                    }
                }
                FuzzBandwidthLimiterOp::AdvanceNanos(delta) => {
                    now_ns = now_ns.saturating_add(delta);
                }
            }

            let available = limiter.inner.tokens.load(Ordering::Relaxed);
            assert!(
                available <= bytes_per_sec,
                "tokens ({available}) exceeded burst capacity ({bytes_per_sec})"
            );
            let last = limiter.inner.last_refill_ns.load(Ordering::Acquire);
            assert!(
                last >= prev_last_ns && last <= now_ns,
                "last_refill_ns ({last}) out of monotonic range [{prev_last_ns}, {now_ns}]"
            );
            prev_last_ns = last;

            let elapsed_ns = u128::from(now_ns - start_ns);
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
            if bytes_per_sec == 0 {
                return;
            }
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

            let limiter = BandwidthLimiter::new(bytes_per_sec);
            let mut body = Some(Box::pin(BandwidthBody::<
                FuzzScriptBody,
                FuzzBandwidthRuntime,
            >::new(inner, limiter.clone())));
            if initial_drain > 0 {
                let _ = limiter.try_consume_on::<FuzzBandwidthRuntime>(initial_drain);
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
                        let _ = limiter.try_consume_on::<FuzzBandwidthRuntime>(n);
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
                        limiter,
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
    use super::*;

    fn with_virtual_clock(f: impl FnOnce(&dyn Fn(Duration))) {
        #[cfg(not(target_arch = "wasm32"))]
        crate::runtime::fake::FakeRuntime::enter(|rt| {
            let advance = |dur: Duration| {
                let _ = rt.advance(dur);
            };
            f(&advance);
        });

        #[cfg(target_arch = "wasm32")]
        crate::clock::with_virtual_clock(|clock| {
            let advance = |dur: Duration| clock.advance(dur);
            f(&advance);
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn body_refill_delay_bounds_batches_and_rounds_up() {
        let limiter = BandwidthLimiter::new(1_000);
        assert_eq!(limiter.body_refill_delay(2_000), Duration::from_millis(10));
        assert_eq!(limiter.body_refill_delay(3), Duration::from_millis(3));
        assert_eq!(
            BandwidthLimiter::new(1).body_refill_delay(2),
            Duration::from_secs(1)
        );
        assert_eq!(
            BandwidthLimiter::new(u64::MAX).body_refill_delay(1),
            Duration::from_nanos(1)
        );
    }

    #[test]
    fn new_starts_with_full_bandwidth() {
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(1);
            assert_eq!(bw.try_consume(1), 1);
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn wait_duration_zero_when_available() {
        let bw = BandwidthLimiter::new(1000);
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn wait_duration_nonzero_when_exhausted() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(1000);
            assert_eq!(bw.try_consume(1000), 1000);
            assert_eq!(bw.wait_duration(100), Duration::from_millis(100));
            advance(Duration::from_millis(40));
            assert_eq!(bw.wait_duration(100), Duration::from_millis(60));
        });
    }

    #[test]
    fn refill_preserves_sub_byte_remainder_and_caps_at_rate() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(100);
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
        let bw = BandwidthLimiter::new(10_000);
        bw.try_consume(10_000);
        std::thread::sleep(Duration::from_millis(110));
        let got = bw.try_consume(5000);
        assert!(got > 0, "expected some tokens after refill, got {got}");
    }

    #[test]
    fn clone_shares_state() {
        with_virtual_clock(|_| {
            let a = BandwidthLimiter::new(100);
            let b = a.clone();
            assert_eq!(a.try_consume(50), 50);
            assert_eq!(b.try_consume(50), 50);
            assert_eq!(b.try_consume(1), 0);
        });
    }

    #[test]
    fn debug_output() {
        let bw = BandwidthLimiter::new(500);
        let dbg = format!("{bw:?}");
        assert!(dbg.contains("BandwidthLimiter"));
        assert!(dbg.contains("500"));
    }

    #[test]
    fn try_consume_zero() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.try_consume(0), 0);
    }

    #[test]
    fn wait_duration_zero_bytes() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.wait_duration(0), Duration::ZERO);
    }

    #[test]
    fn wait_duration_exact_boundary() {
        let bw = BandwidthLimiter::new(100);
        assert_eq!(bw.wait_duration(100), Duration::ZERO);
    }

    #[test]
    fn partial_consumption() {
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(100);
            assert_eq!(bw.try_consume(60), 60);
            assert_eq!(bw.try_consume(60), 40);
        });
    }

    #[test]
    fn wait_duration_does_not_overflow_for_large_deficit() {
        with_virtual_clock(|_| {
            let bw = BandwidthLimiter::new(1);
            assert_eq!(bw.try_consume(1), 1);
            let wait = bw.wait_duration(20_000_000_000);
            assert!(
                wait >= Duration::from_secs(1_000_000),
                "expected large non-overflowing wait duration, got {wait:?}"
            );
        });
    }

    #[test]
    fn refill_saturates_without_wrapping_at_u64_max_rate_and_large_jump() {
        with_virtual_clock(|advance| {
            let bw = BandwidthLimiter::new(u64::MAX);
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw.try_consume(1), 0);

            advance(Duration::from_secs(10));
            assert_eq!(bw.try_consume(u64::MAX), u64::MAX);
            // Advancing `last_refill_ns` to `now` ensures stale elapsed time
            // cannot grant a second full burst immediately afterwards.
            assert_eq!(bw.try_consume(1), 0);
        });
    }

    #[test]
    fn refill_does_not_mint_free_bytes_above_one_gb_per_sec() {
        with_virtual_clock(|advance| {
            let rate = 1_500_000_000;
            let bw = BandwidthLimiter::new(rate);
            assert_eq!(bw.try_consume(rate), rate);
            assert_eq!(bw.try_consume(1), 0);

            // 1ns at 1.5 GB/s accrues 1 byte and must advance `last_refill_ns`
            // by 1ns so repeated calls at the same timestamp cannot mint free bytes.
            advance(Duration::from_nanos(1));
            assert_eq!(bw.try_consume(10), 1);
            assert_eq!(bw.try_consume(10), 0);
            assert_eq!(bw.try_consume(10), 0);

            // 2ns at 1.5 GB/s accrues 3 bytes and advances `last_refill_ns` by 2ns.
            advance(Duration::from_nanos(2));
            assert_eq!(bw.try_consume(10), 3);
            assert_eq!(bw.try_consume(10), 0);
        });
    }

    #[test]
    fn wait_duration_rounds_up_so_waiting_refills_needed_bytes() {
        with_virtual_clock(|advance| {
            // Non-dividing rate: 1 byte at 3 B/s requires ceil(1e9 / 3) = 333_333_334 ns.
            // Floor division (333_333_333 ns) refills 0 bytes.
            let bw_slow = BandwidthLimiter::new(3);
            assert_eq!(bw_slow.try_consume(3), 3);
            let wait_slow = bw_slow.wait_duration(1);
            assert_eq!(wait_slow, Duration::from_nanos(333_333_334));
            advance(wait_slow);
            assert_eq!(bw_slow.try_consume(1), 1);

            // Above 1 GB/s: a 1-byte deficit must still report >= 1 ns instead of ZERO.
            let bw_fast = BandwidthLimiter::new(2_000_000_000);
            assert_eq!(bw_fast.try_consume(2_000_000_000), 2_000_000_000);
            let wait_fast = bw_fast.wait_duration(1);
            assert_eq!(wait_fast, Duration::from_nanos(1));
            advance(wait_fast);
            assert_eq!(bw_fast.try_consume(1), 1);

            // Extreme u64::MAX rate and u64::MAX deficit never overflow.
            let bw_max = BandwidthLimiter::new(u64::MAX);
            assert_eq!(bw_max.try_consume(u64::MAX), u64::MAX);
            assert_eq!(bw_max.wait_duration(1), Duration::from_nanos(1));
            assert_eq!(bw_max.wait_duration(u64::MAX), Duration::from_secs(1));
        });
    }

    #[test]
    #[should_panic(expected = "bytes_per_sec must be greater than 0")]
    fn zero_bytes_per_sec() {
        BandwidthLimiter::new(0);
    }
}
