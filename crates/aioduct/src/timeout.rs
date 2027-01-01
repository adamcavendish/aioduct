use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::Body;
use http_body::Frame;
use pin_project_lite::pin_project;

use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::runtime::time::SleepUntilMono;

mod upload;
pub(crate) use upload::UploadProgress;

/// Mode-specific body boxing seam for [`FirstByte`] and [`UploadProgress`]
/// wrappers, keeping `BodyCompletion` and `TrackedUpload` boxing internal to
/// `timeout`.
pub(crate) trait TimeoutBodyMode: crate::mode::ExecutionMode {
    fn box_body_completion(body: BodyCompletion<Self::BoxBody>) -> Self::BoxBody;

    fn box_tracked_upload(body: upload::TrackedUpload<Self::BoxBody>) -> Self::BoxBody;
}

impl TimeoutBodyMode for crate::mode::SendMode {
    #[inline]
    fn box_body_completion(body: BodyCompletion<Self::BoxBody>) -> Self::BoxBody {
        crate::body::box_send_body(body)
    }

    #[inline]
    fn box_tracked_upload(body: upload::TrackedUpload<Self::BoxBody>) -> Self::BoxBody {
        crate::body::box_send_body(body)
    }
}

impl TimeoutBodyMode for crate::mode::LocalMode {
    #[inline]
    fn box_body_completion(body: BodyCompletion<Self::BoxBody>) -> Self::BoxBody {
        Box::pin(body)
    }

    #[inline]
    fn box_tracked_upload(body: upload::TrackedUpload<Self::BoxBody>) -> Self::BoxBody {
        Box::pin(body)
    }
}

pin_project! {
    #[project = TimeoutProj]
    pub enum Timeout<F, S> {
        NoTimeout { #[pin] future: F },
        WithTimeout { #[pin] future: F, #[pin] sleep: S },
    }
}

impl<F, S, T, E> Future for Timeout<F, S>
where
    F: Future<Output = Result<T, E>>,
    S: Future<Output = ()>,
    E: From<crate::error::AioductError>,
{
    type Output = Result<T, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            TimeoutProj::NoTimeout { future } => future.poll(cx),
            TimeoutProj::WithTimeout { future, sleep } => {
                if let Poll::Ready(result) = future.poll(cx) {
                    return Poll::Ready(result);
                }
                if let Poll::Ready(()) = sleep.poll(cx) {
                    return Poll::Ready(Err(crate::error::AioductError::Timeout.into()));
                }
                Poll::Pending
            }
        }
    }
}

struct CompletionSignal {
    clock: MonoClock,
    completed_at: OnceLock<MonoTime>,
    changed: event_listener::Event,
}

impl CompletionSignal {
    fn deadline(&self, duration: Duration) -> Option<MonoTime> {
        Some(self.completed_at.get()?.saturating_add(duration))
    }

    /// The upload driver can finish while the caller is parked. Charge the
    /// elapsed time even if the caller first observes completion much later.
    async fn first_byte_deadline<R: crate::runtime::RuntimeCompletion>(
        self: Arc<Self>,
        duration: Duration,
    ) {
        self.clock.assert_runtime::<R>();
        let completed_at = loop {
            if let Some(at) = self.completed_at.get() {
                break *at;
            }
            let listener = self.changed.listen();
            if self.completed_at.get().is_none() {
                listener.await;
            }
        };
        let end = completed_at.saturating_add(duration);
        self.clock.sleep_until::<R>(end).await;
    }

    fn finish(&self) {
        if self.completed_at.get().is_none() && self.completed_at.set(self.clock.now()).is_ok() {
            self.changed.notify(usize::MAX);
        }
    }
}

/// Tracks the upload whose final response headers the forwarder is waiting for.
/// Hyper can return that exact body before submission. A reconstructed request
/// starts a separate wait when its new body reaches the transport.
pub(crate) struct FirstByte {
    clock: MonoClock,
    duration: Duration,
    active: parking_lot::Mutex<Option<Arc<CompletionSignal>>>,
}

impl FirstByte {
    #[cfg(test)]
    pub(crate) fn new(duration: Duration) -> Self {
        Self::with_clock(MonoClock::system(), duration)
    }

    pub(crate) fn with_clock(clock: MonoClock, duration: Duration) -> Self {
        Self {
            clock,
            duration,
            active: Default::default(),
        }
    }

    #[inline]
    pub(crate) fn prepare_for_mode<M: TimeoutBodyMode>(
        &self,
        request: http::Request<M::BoxBody>,
    ) -> http::Request<M::BoxBody> {
        self.prepare(request, M::box_body_completion)
    }

    fn prepare<B: Body>(
        &self,
        request: http::Request<B>,
        wrap: impl FnOnce(BodyCompletion<B>) -> B,
    ) -> http::Request<B> {
        if let Some(signal) = request.extensions().get::<Arc<CompletionSignal>>() {
            signal.clock.assert_same_timeline(self.clock);
            *self.active.lock() = Some(signal.clone());
            return request;
        }
        let (mut head, body) = request.into_parts();
        let (body, signal) = mark_body_completion(body, self.clock);
        *self.active.lock() = Some(signal.clone());
        head.extensions.insert(signal);
        http::Request::from_parts(head, wrap(body))
    }

    pub(crate) fn clear(&self) {
        self.active.lock().take();
    }

    /// Disarm the active first-byte clock and strip the completion signal from
    /// an unsent request so a pre-submit reacquisition does not carry an armed
    /// empty-body deadline across subsequent connection setup.
    pub(crate) fn clear_request<B>(&self, request: &mut http::Request<B>) {
        self.clear();
        request.extensions_mut().remove::<Arc<CompletionSignal>>();
    }

    #[cfg(test)]
    pub(crate) fn has_active(&self) -> bool {
        self.active.lock().is_some()
    }

    pub(crate) fn clock(&self) -> MonoClock {
        self.clock
    }

    pub(crate) fn deadline(&self) -> Option<MonoTime> {
        self.active.lock().as_ref()?.deadline(self.duration)
    }

    pub(crate) async fn expired<R: crate::runtime::RuntimeCompletion>(&self) {
        self.clock.assert_runtime::<R>();
        let mut active = None;
        std::future::poll_fn(|cx| {
            let selected = self.active.lock().clone();
            match selected {
                Some(signal) => {
                    if active
                        .as_ref()
                        .is_none_or(|(old, _)| !Arc::ptr_eq(old, &signal))
                    {
                        let deadline = signal.clone().first_byte_deadline::<R>(self.duration);
                        active = Some((signal, Box::pin(deadline)));
                    }
                }
                None => active = None,
            }
            if let Some((_, timer)) = active.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await
    }
}

pin_project! {
    /// Body wrapper that records when request upload has ended.
    pub(crate) struct BodyCompletion<B> {
        #[pin]
        inner: B,
        complete: Arc<CompletionSignal>,
    }
}

fn mark_body_completion<B>(body: B, clock: MonoClock) -> (BodyCompletion<B>, Arc<CompletionSignal>)
where
    B: Body,
{
    let complete = Arc::new(CompletionSignal {
        clock,
        completed_at: OnceLock::new(),
        changed: Default::default(),
    });
    if body.is_end_stream() {
        complete.finish();
    }
    (
        BodyCompletion {
            inner: body,
            complete: complete.clone(),
        },
        complete,
    )
}

impl<B> Body for BodyCompletion<B>
where
    B: Body<Data = Bytes, Error = crate::error::AioductError>,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                this.complete.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.complete.finish();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                if frame.is_trailers() || this.inner.is_end_stream() {
                    this.complete.finish();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Body wrapper that enforces a timeout between data chunks.
    ///
    /// Generic over the inner body type `B` — works with both `BoxBodySend`
    /// (Send path) and `ResponseBody<LocalMode>` (Local path).
    pub(crate) struct ReadTimeoutBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        duration: Duration,
        #[pin]
        sleep: Option<SleepUntilMono<S>>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> ReadTimeoutBody<B, S> {
    pub fn new(inner: B, duration: Duration) -> Self {
        Self {
            inner,
            duration,
            sleep: None,
        }
    }
}

impl<B, S> http_body::Body for ReadTimeoutBody<B, S>
where
    B: http_body::Body<Data = Bytes, Error = crate::error::AioductError>,
    S: crate::runtime::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        match this.inner.poll_frame(cx) {
            Poll::Ready(result) => {
                this.sleep.set(None);
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.sleep.as_ref().get_ref().is_none() {
                    this.sleep
                        .set(Some(SleepUntilMono::<S>::after(*this.duration)));
                }
                if let Some(sleep) = this.sleep.as_mut().as_pin_mut()
                    && let Poll::Ready(()) = sleep.poll(cx)
                {
                    this.sleep.set(None);
                    return Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// Limits time waiting for the request body source to produce a frame.
    /// Hyper backpressure is tracked separately by `UploadProgress`.
    pub(crate) struct WriteTimeoutBody<B, S: crate::runtime::RuntimeCompletion> {
        #[pin]
        inner: B,
        duration: Duration,
        #[pin]
        sleep: Option<SleepUntilMono<S>>,
    }
}

impl<B, S: crate::runtime::RuntimeCompletion> WriteTimeoutBody<B, S> {
    pub fn new(inner: B, duration: Duration) -> Self {
        Self {
            inner,
            duration,
            sleep: None,
        }
    }
}

impl<B, S> http_body::Body for WriteTimeoutBody<B, S>
where
    B: http_body::Body<Data = Bytes, Error = crate::error::AioductError>,
    S: crate::runtime::RuntimeCompletion,
{
    type Data = Bytes;
    type Error = crate::error::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();

        match this.inner.poll_frame(cx) {
            Poll::Ready(result) => {
                this.sleep.set(None);
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.sleep.as_ref().get_ref().is_none() {
                    this.sleep
                        .set(Some(SleepUntilMono::<S>::after(*this.duration)));
                }
                if let Some(sleep) = this.sleep.as_mut().as_pin_mut()
                    && let Poll::Ready(()) = sleep.poll(cx)
                {
                    this.sleep.set(None);
                    return Poll::Ready(Some(Err(crate::error::AioductError::WriteTimeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Races a future against a deadline. Returns `Some(value)` if the future
/// completes first, or `None` if the deadline fires (timeout).
pub(crate) async fn race_deadline<F, S, T>(future: F, deadline: S) -> Option<T>
where
    F: Future<Output = T>,
    S: Future<Output = ()>,
{
    pin_project! {
        struct SelectLeft<F, S> {
            #[pin]
            left: F,
            #[pin]
            deadline: S,
        }
    }

    impl<F: Future<Output = T>, S: Future<Output = ()>, T> Future for SelectLeft<F, S> {
        type Output = Option<T>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let proj = self.project();
            if let Poll::Ready(val) = proj.left.poll(cx) {
                return Poll::Ready(Some(val));
            }
            if let Poll::Ready(()) = proj.deadline.poll(cx) {
                return Poll::Ready(None);
            }
            Poll::Pending
        }
    }

    SelectLeft {
        left: future,
        deadline,
    }
    .await
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Version};
    use http_body::{Body, Frame, SizeHint};

    use super::upload::UploadProgress;
    use super::{FirstByte, ReadTimeoutBody, Timeout, WriteTimeoutBody, race_deadline};
    use crate::clock::MonoClock;
    use crate::error::AioductError;
    use crate::mode::{LocalMode, SendMode};
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::time::RaceDeadline;

    const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;
    const UPLOAD_SLICE_LIMIT: usize = 16 * 1024;
    const MAX_OPS: usize = 96;

    struct FuzzClockState {
        base: Instant,
        elapsed_ns: u64,
        next_timer_id: u64,
        timers: BTreeMap<(u64, u64), Waker>,
        never_timers: usize,
    }

    thread_local! {
        static FUZZ_CLOCK: RefCell<Option<FuzzClockState>> = const { RefCell::new(None) };
    }

    struct ClockGuard {
        previous: Option<FuzzClockState>,
    }

    impl ClockGuard {
        fn enter() -> Self {
            let fresh = FuzzClockState {
                base: Instant::now(),
                elapsed_ns: 0,
                next_timer_id: 0,
                timers: BTreeMap::new(),
                never_timers: 0,
            };
            let previous = FUZZ_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
            Self { previous }
        }

        fn now_ns(&self) -> u64 {
            FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |s| s.elapsed_ns))
        }

        fn advance(&self, delta_ns: u64) {
            let wakers = FUZZ_CLOCK.with(|slot| {
                let mut wakers = Vec::new();
                if let Some(state) = slot.borrow_mut().as_mut() {
                    state.elapsed_ns = state
                        .elapsed_ns
                        .saturating_add(delta_ns)
                        .min(MAX_VIRTUAL_ELAPSED_NS);
                    let now_ns = state.elapsed_ns;
                    while let Some((&(deadline_ns, id), _)) = state.timers.first_key_value() {
                        if deadline_ns > now_ns {
                            break;
                        }
                        if let Some(waker) = state.timers.remove(&(deadline_ns, id)) {
                            wakers.push(waker);
                        }
                    }
                }
                wakers
            });
            for waker in wakers {
                waker.wake();
            }
        }

        fn pending_timers(&self) -> usize {
            FUZZ_CLOCK.with(|slot| {
                slot.borrow()
                    .as_ref()
                    .map_or(0, |s| s.timers.len() + s.never_timers)
            })
        }
    }

    impl Drop for ClockGuard {
        fn drop(&mut self) {
            FUZZ_CLOCK.with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    #[derive(Clone, Copy)]
    enum SleepTarget {
        At(u64),
        Never,
    }

    struct FuzzSleep {
        target: SleepTarget,
        registered_id: Option<u64>,
        registered_never: bool,
    }

    impl FuzzSleep {
        fn at(deadline_ns: u64) -> Self {
            Self {
                target: SleepTarget::At(deadline_ns),
                registered_id: None,
                registered_never: false,
            }
        }

        fn never() -> Self {
            Self {
                target: SleepTarget::Never,
                registered_id: None,
                registered_never: false,
            }
        }
    }

    impl Future for FuzzSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.as_mut().get_mut();
            FUZZ_CLOCK.with(|slot| {
                let mut borrow = slot.borrow_mut();
                let Some(state) = borrow.as_mut() else {
                    return Poll::Ready(());
                };
                match this.target {
                    SleepTarget::At(deadline_ns) => {
                        if state.elapsed_ns >= deadline_ns {
                            if let Some(id) = this.registered_id.take() {
                                state.timers.remove(&(deadline_ns, id));
                            }
                            return Poll::Ready(());
                        }
                        let id = match this.registered_id {
                            Some(id) => id,
                            None => {
                                let id = state.next_timer_id;
                                state.next_timer_id = state.next_timer_id.wrapping_add(1);
                                this.registered_id = Some(id);
                                id
                            }
                        };
                        state.timers.insert((deadline_ns, id), cx.waker().clone());
                        Poll::Pending
                    }
                    SleepTarget::Never => {
                        if !this.registered_never {
                            state.never_timers = state.never_timers.saturating_add(1);
                            this.registered_never = true;
                        }
                        Poll::Pending
                    }
                }
            })
        }
    }

    impl Drop for FuzzSleep {
        fn drop(&mut self) {
            if let Some(id) = self.registered_id.take()
                && let SleepTarget::At(deadline_ns) = self.target
            {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.timers.remove(&(deadline_ns, id));
                    }
                });
            }
            if self.registered_never {
                FUZZ_CLOCK.with(|slot| {
                    if let Some(state) = slot.borrow_mut().as_mut() {
                        state.never_timers = state.never_timers.saturating_sub(1);
                    }
                });
                self.registered_never = false;
            }
        }
    }

    fn runtime_now() -> Instant {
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

    fn runtime_sleep(duration: Duration) -> FuzzSleep {
        FUZZ_CLOCK.with(|slot| {
            let Some(state) = slot.borrow().as_ref().map(|s| (s.base, s.elapsed_ns)) else {
                return FuzzSleep::never();
            };
            let (base, elapsed_ns) = state;
            let Some(delta) = u64::try_from(duration.as_nanos()).ok() else {
                return FuzzSleep::never();
            };
            let Some(deadline_ns) = elapsed_ns.checked_add(delta) else {
                return FuzzSleep::never();
            };
            if deadline_ns > MAX_VIRTUAL_ELAPSED_NS
                || base
                    .checked_add(Duration::from_nanos(deadline_ns))
                    .is_none()
            {
                return FuzzSleep::never();
            }
            FuzzSleep::at(deadline_ns)
        })
    }

    fn runtime_sleep_until(deadline: Instant) -> FuzzSleep {
        FUZZ_CLOCK.with(|slot| {
            let Some(base) = slot.borrow().as_ref().map(|s| s.base) else {
                return FuzzSleep::never();
            };
            let delta = deadline.saturating_duration_since(base);
            match u64::try_from(delta.as_nanos()) {
                Ok(deadline_ns) => FuzzSleep::at(deadline_ns),
                Err(_) => FuzzSleep::never(),
            }
        })
    }

    struct FuzzSendRuntime;

    impl RuntimeCompletion for FuzzSendRuntime {
        type Mode = SendMode;
        type Sleep = FuzzSleep;

        fn now() -> Instant {
            runtime_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            runtime_sleep(duration)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            runtime_sleep_until(deadline)
        }

        fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
            Err(AioductError::Unsupported(
                "FuzzSendRuntime does not support block_on".to_owned(),
            ))
        }
    }

    struct FuzzLocalRuntime;

    impl RuntimeCompletion for FuzzLocalRuntime {
        type Mode = LocalMode;
        type Sleep = FuzzSleep;

        fn now() -> Instant {
            runtime_now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            runtime_sleep(duration)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            runtime_sleep_until(deadline)
        }

        fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
            Err(AioductError::Unsupported(
                "FuzzLocalRuntime does not support block_on".to_owned(),
            ))
        }
    }

    struct TrackedWakerState {
        alive: AtomicUsize,
        wakes: AtomicUsize,
    }

    struct TrackedWaker {
        state: Arc<TrackedWakerState>,
    }

    impl TrackedWaker {
        fn new_pair() -> (Arc<TrackedWakerState>, Waker) {
            let state = Arc::new(TrackedWakerState {
                alive: AtomicUsize::new(1),
                wakes: AtomicUsize::new(0),
            });
            let waker = Waker::from(Arc::new(Self {
                state: Arc::clone(&state),
            }));
            (state, waker)
        }
    }

    impl Drop for TrackedWaker {
        fn drop(&mut self) {
            self.state.alive.fetch_sub(1, Ordering::AcqRel);
        }
    }

    impl Wake for TrackedWaker {
        fn wake(self: Arc<Self>) {
            self.state.wakes.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.state.wakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Operation driving `Timeout<F, S>`, `RaceDeadline`, and `race_deadline`.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzTimeoutFutureOp {
        Poll,
        AdvanceNanos(u64),
        ResolveOk(u32),
        ResolveErr(bool),
        DropEarly,
    }

    /// Outcome mode for `Timeout<F, S>` and deadline racers.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzTimeoutKind {
        NoTimeout,
        WithTimeout,
        RaceMonoDeadline,
        RaceDeadline,
    }

    /// Drives `Timeout`, `RaceDeadline`, and `race_deadline` against a
    /// deterministic virtual clock, verifying deadline accuracy and zero leaked
    /// timers or wakers on completion or early drop.
    pub fn run_timeout_future_sequence(
        kind: FuzzTimeoutKind,
        duration_ns: u64,
        local_mode: bool,
        ops: &[FuzzTimeoutFutureOp],
    ) {
        if local_mode {
            run_timeout_future_inner::<FuzzLocalRuntime>(kind, duration_ns, ops);
        } else {
            run_timeout_future_inner::<FuzzSendRuntime>(kind, duration_ns, ops);
        }
    }

    fn run_timeout_future_inner<R: RuntimeCompletion>(
        kind: FuzzTimeoutKind,
        duration_ns: u64,
        ops: &[FuzzTimeoutFutureOp],
    ) {
        let clock = ClockGuard::enter();
        let (waker_state, waker) = TrackedWaker::new_pair();
        let duration = Duration::from_nanos(duration_ns);
        let start_ns = clock.now_ns();
        let deadline_ns = start_ns.saturating_add(duration_ns);

        let slot: Arc<parking_lot::Mutex<Option<Result<u32, AioductError>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let slot_for_fut = Arc::clone(&slot);
        let inner_fut = std::future::poll_fn(move |_cx| match slot_for_fut.lock().take() {
            Some(res) => Poll::Ready(res),
            None => Poll::Pending,
        });

        let mut resolved_ok: Option<u32> = None;
        let mut resolved_err: Option<AioductError> = None;
        let mut finished = false;

        match kind {
            FuzzTimeoutKind::NoTimeout => {
                let mut fut = pin!(Timeout::NoTimeout::<_, FuzzSleep> { future: inner_fut });
                for &op in ops.iter().take(MAX_OPS) {
                    if finished {
                        break;
                    }
                    match op {
                        FuzzTimeoutFutureOp::AdvanceNanos(d) => clock.advance(d),
                        FuzzTimeoutFutureOp::ResolveOk(v) => {
                            *slot.lock() = Some(Ok(v));
                            resolved_ok = Some(v);
                            resolved_err = None;
                        }
                        FuzzTimeoutFutureOp::ResolveErr(is_body) => {
                            let err = if is_body {
                                AioductError::BodyStream {
                                    message: "body".to_owned(),
                                }
                            } else {
                                AioductError::ReadTimeout
                            };
                            *slot.lock() = Some(Err(err.clone()));
                            resolved_err = Some(err);
                            resolved_ok = None;
                        }
                        FuzzTimeoutFutureOp::DropEarly => break,
                        FuzzTimeoutFutureOp::Poll => {
                            let mut cx = Context::from_waker(&waker);
                            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                                finished = true;
                                match res {
                                    Ok(v) => assert_eq!(Some(v), resolved_ok),
                                    Err(err) => assert_eq!(Some(err), resolved_err),
                                }
                                assert_eq!(clock.pending_timers(), 0);
                            }
                        }
                    }
                }
            }
            FuzzTimeoutKind::WithTimeout => {
                let mut fut = pin!(Timeout::WithTimeout {
                    future: inner_fut,
                    sleep: crate::runtime::time::SleepUntilMono::<R>::after(duration),
                });
                for &op in ops.iter().take(MAX_OPS) {
                    if finished {
                        break;
                    }
                    match op {
                        FuzzTimeoutFutureOp::AdvanceNanos(d) => clock.advance(d),
                        FuzzTimeoutFutureOp::ResolveOk(v) => {
                            *slot.lock() = Some(Ok(v));
                            resolved_ok = Some(v);
                            resolved_err = None;
                        }
                        FuzzTimeoutFutureOp::ResolveErr(is_body) => {
                            let err = if is_body {
                                AioductError::BodyStream {
                                    message: "body".to_owned(),
                                }
                            } else {
                                AioductError::ReadTimeout
                            };
                            *slot.lock() = Some(Err(err.clone()));
                            resolved_err = Some(err);
                            resolved_ok = None;
                        }
                        FuzzTimeoutFutureOp::DropEarly => break,
                        FuzzTimeoutFutureOp::Poll => {
                            let mut cx = Context::from_waker(&waker);
                            let now_ns = clock.now_ns();
                            match fut.as_mut().poll(&mut cx) {
                                Poll::Ready(Ok(v)) => {
                                    finished = true;
                                    assert_eq!(Some(v), resolved_ok);
                                }
                                Poll::Ready(Err(AioductError::Timeout)) => {
                                    finished = true;
                                    assert!(
                                        resolved_ok.is_none() && resolved_err.is_none(),
                                        "ready future must take precedence over timeout"
                                    );
                                    assert!(
                                        now_ns >= deadline_ns,
                                        "timeout fired early: now={now_ns} < deadline={deadline_ns}"
                                    );
                                }
                                Poll::Ready(Err(err)) => {
                                    finished = true;
                                    assert_eq!(Some(err), resolved_err);
                                }
                                Poll::Pending => {
                                    assert!(
                                        now_ns < deadline_ns
                                            || deadline_ns == MAX_VIRTUAL_ELAPSED_NS,
                                        "timeout stayed pending past deadline: now={now_ns} >= deadline={deadline_ns}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            FuzzTimeoutKind::RaceMonoDeadline => {
                let mono_clock = MonoClock::for_runtime::<R>();
                let end = mono_clock.now().saturating_add(duration);
                let mut fut = pin!(RaceDeadline::<R, _>::new(mono_clock, end, inner_fut));
                for &op in ops.iter().take(MAX_OPS) {
                    if finished {
                        break;
                    }
                    match op {
                        FuzzTimeoutFutureOp::AdvanceNanos(d) => clock.advance(d),
                        FuzzTimeoutFutureOp::ResolveOk(v) => {
                            *slot.lock() = Some(Ok(v));
                            resolved_ok = Some(v);
                            resolved_err = None;
                        }
                        FuzzTimeoutFutureOp::ResolveErr(is_body) => {
                            let err = if is_body {
                                AioductError::BodyStream {
                                    message: "connect".to_owned(),
                                }
                            } else {
                                AioductError::Timeout
                            };
                            *slot.lock() = Some(Err(err.clone()));
                            resolved_err = Some(err);
                            resolved_ok = None;
                        }
                        FuzzTimeoutFutureOp::DropEarly => break,
                        FuzzTimeoutFutureOp::Poll => {
                            let mut cx = Context::from_waker(&waker);
                            let now_ns = clock.now_ns();
                            match fut.as_mut().poll(&mut cx) {
                                Poll::Ready(Some(Ok(v))) => {
                                    finished = true;
                                    assert!(
                                        now_ns < deadline_ns,
                                        "RaceDeadline must not poll inner future once expired"
                                    );
                                    assert_eq!(Some(v), resolved_ok);
                                }
                                Poll::Ready(Some(Err(err))) => {
                                    finished = true;
                                    assert!(
                                        now_ns < deadline_ns,
                                        "RaceDeadline must not poll inner future once expired"
                                    );
                                    assert_eq!(Some(err), resolved_err);
                                }
                                Poll::Ready(None) => {
                                    finished = true;
                                    assert!(
                                        now_ns >= deadline_ns,
                                        "RaceDeadline fired early: now={now_ns} < deadline={deadline_ns}"
                                    );
                                }
                                Poll::Pending => {
                                    assert!(
                                        now_ns < deadline_ns
                                            || deadline_ns == MAX_VIRTUAL_ELAPSED_NS
                                    );
                                }
                            }
                        }
                    }
                }
            }
            FuzzTimeoutKind::RaceDeadline => {
                let mut fut = pin!(race_deadline(
                    inner_fut,
                    crate::runtime::time::SleepUntilMono::<R>::after(duration),
                ));
                for &op in ops.iter().take(MAX_OPS) {
                    if finished {
                        break;
                    }
                    match op {
                        FuzzTimeoutFutureOp::AdvanceNanos(d) => clock.advance(d),
                        FuzzTimeoutFutureOp::ResolveOk(v) => {
                            *slot.lock() = Some(Ok(v));
                            resolved_ok = Some(v);
                            resolved_err = None;
                        }
                        FuzzTimeoutFutureOp::ResolveErr(is_body) => {
                            let err = if is_body {
                                AioductError::BodyStream {
                                    message: "race".to_owned(),
                                }
                            } else {
                                AioductError::Timeout
                            };
                            *slot.lock() = Some(Err(err.clone()));
                            resolved_err = Some(err);
                            resolved_ok = None;
                        }
                        FuzzTimeoutFutureOp::DropEarly => break,
                        FuzzTimeoutFutureOp::Poll => {
                            let mut cx = Context::from_waker(&waker);
                            let now_ns = clock.now_ns();
                            match fut.as_mut().poll(&mut cx) {
                                Poll::Ready(Some(Ok(v))) => {
                                    finished = true;
                                    assert_eq!(Some(v), resolved_ok);
                                }
                                Poll::Ready(Some(Err(err))) => {
                                    finished = true;
                                    assert_eq!(Some(err), resolved_err);
                                }
                                Poll::Ready(None) => {
                                    finished = true;
                                    assert!(
                                        resolved_ok.is_none() && resolved_err.is_none(),
                                        "left future must win when ready"
                                    );
                                    assert!(
                                        now_ns >= deadline_ns,
                                        "race_deadline fired early: now={now_ns} < deadline={deadline_ns}"
                                    );
                                }
                                Poll::Pending => {
                                    assert!(
                                        now_ns < deadline_ns
                                            || deadline_ns == MAX_VIRTUAL_ELAPSED_NS
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        drop(waker);
        assert_eq!(clock.pending_timers(), 0, "timer leaked after timeout run");
        assert_eq!(
            Arc::strong_count(&waker_state),
            1,
            "waker leaked after timeout run"
        );
    }

    /// Scripted body frame event for timeout body harnesses.
    #[derive(Clone, Debug)]
    pub enum FuzzBodyEvent {
        Data(Vec<u8>),
        Trailers(Vec<(String, String)>),
        Pending,
        WriteTimeoutErr,
        StreamErr,
    }

    struct ScriptBody {
        events: VecDeque<FuzzBodyEvent>,
        remaining_bytes: u64,
        exact_hint: bool,
        done: bool,
        emitted_write_timeout: Option<Arc<AtomicBool>>,
    }

    impl ScriptBody {
        fn new(events: Vec<FuzzBodyEvent>, exact_hint: bool) -> Self {
            Self::with_flag(events, exact_hint, None)
        }

        fn with_flag(
            events: Vec<FuzzBodyEvent>,
            exact_hint: bool,
            emitted_write_timeout: Option<Arc<AtomicBool>>,
        ) -> Self {
            let remaining_bytes = events
                .iter()
                .filter_map(|e| match e {
                    FuzzBodyEvent::Data(d) => Some(d.len() as u64),
                    _ => None,
                })
                .sum();
            Self {
                events: events.into(),
                remaining_bytes,
                exact_hint,
                done: false,
                emitted_write_timeout,
            }
        }
    }

    impl Body for ScriptBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            if self.done {
                return Poll::Ready(None);
            }
            let Some(event) = self.events.pop_front() else {
                self.done = true;
                return Poll::Ready(None);
            };
            match event {
                FuzzBodyEvent::Data(bytes) => {
                    self.remaining_bytes = self.remaining_bytes.saturating_sub(bytes.len() as u64);
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes)))))
                }
                FuzzBodyEvent::Trailers(pairs) => {
                    let mut map = HeaderMap::new();
                    for (k, v) in pairs {
                        if let (Ok(name), Ok(val)) = (
                            http::header::HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            map.append(name, val);
                        }
                    }
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                FuzzBodyEvent::Pending => Poll::Pending,
                FuzzBodyEvent::WriteTimeoutErr => {
                    self.done = true;
                    if let Some(flag) = &self.emitted_write_timeout {
                        flag.store(true, Ordering::Release);
                    }
                    Poll::Ready(Some(Err(AioductError::WriteTimeout)))
                }
                FuzzBodyEvent::StreamErr => {
                    self.done = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "scripted error".to_owned(),
                    })))
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.done || self.events.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            let mut hint = SizeHint::new();
            if self.exact_hint {
                hint.set_exact(self.remaining_bytes);
            } else {
                hint.set_lower(0);
                hint.set_upper(self.remaining_bytes.saturating_add(16));
            }
            hint
        }
    }

    /// Operations driving `ReadTimeoutBody` or `WriteTimeoutBody`.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzStallBodyOp {
        Poll,
        AdvanceNanos(u64),
        DropEarly,
    }

    /// Drives `ReadTimeoutBody` and `WriteTimeoutBody` across both `SendMode`
    /// and `LocalMode`, verifying stall timing, reset on progress, metadata
    /// passthrough, and zero leaked timers or wakers.
    pub fn run_stall_timeout_body_sequence(
        is_write: bool,
        local_mode: bool,
        duration_ns: u64,
        exact_hint: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzStallBodyOp],
    ) {
        if local_mode {
            run_stall_body_inner::<FuzzLocalRuntime>(
                is_write,
                duration_ns,
                exact_hint,
                events,
                ops,
            );
        } else {
            run_stall_body_inner::<FuzzSendRuntime>(is_write, duration_ns, exact_hint, events, ops);
        }
    }

    fn run_stall_body_inner<R: RuntimeCompletion>(
        is_write: bool,
        duration_ns: u64,
        exact_hint: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzStallBodyOp],
    ) {
        let clock = ClockGuard::enter();
        let (waker_state, waker) = TrackedWaker::new_pair();
        let duration = Duration::from_nanos(duration_ns);
        let expected_err = if is_write {
            AioductError::WriteTimeout
        } else {
            AioductError::ReadTimeout
        };
        let expected_data: Vec<u8> = events
            .iter()
            .take_while(|e| !matches!(e, FuzzBodyEvent::WriteTimeoutErr | FuzzBodyEvent::StreamErr))
            .filter_map(|e| match e {
                FuzzBodyEvent::Data(d) => Some(d.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        let has_error = events
            .iter()
            .any(|e| matches!(e, FuzzBodyEvent::WriteTimeoutErr | FuzzBodyEvent::StreamErr));

        let inner_write_timeout = Arc::new(AtomicBool::new(false));
        let inner = ScriptBody::with_flag(
            events.to_vec(),
            exact_hint,
            Some(Arc::clone(&inner_write_timeout)),
        );
        let init_end = inner.is_end_stream();
        let init_hint = inner.size_hint();

        let mut got_data = Vec::new();
        let mut timed_out = false;
        let mut errored = false;
        let mut eof = false;
        let mut pending_since: Option<u64> = None;

        if is_write {
            let mut body = pin!(WriteTimeoutBody::<_, R>::new(inner, duration));
            assert_eq!(body.is_end_stream(), init_end);
            assert_eq!(body.size_hint().lower(), init_hint.lower());
            assert_eq!(body.size_hint().upper(), init_hint.upper());
            drive_stall_body(
                &clock,
                &waker,
                body.as_mut(),
                duration_ns,
                &expected_err,
                &inner_write_timeout,
                ops,
                &mut got_data,
                &mut timed_out,
                &mut errored,
                &mut eof,
                &mut pending_since,
            );
        } else {
            let mut body = pin!(ReadTimeoutBody::<_, R>::new(inner, duration));
            assert_eq!(body.is_end_stream(), init_end);
            assert_eq!(body.size_hint().lower(), init_hint.lower());
            assert_eq!(body.size_hint().upper(), init_hint.upper());
            drive_stall_body(
                &clock,
                &waker,
                body.as_mut(),
                duration_ns,
                &expected_err,
                &inner_write_timeout,
                ops,
                &mut got_data,
                &mut timed_out,
                &mut errored,
                &mut eof,
                &mut pending_since,
            );
        }

        if eof && !timed_out && !errored && !has_error {
            assert_eq!(got_data, expected_data, "stall wrapper altered body bytes");
        }

        drop(waker);
        assert_eq!(clock.pending_timers(), 0, "timer leaked after stall body");
        assert_eq!(
            Arc::strong_count(&waker_state),
            1,
            "waker leaked after stall body"
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_stall_body<B: Body<Data = Bytes, Error = AioductError>>(
        clock: &ClockGuard,
        waker: &Waker,
        mut body: Pin<&mut B>,
        duration_ns: u64,
        expected_err: &AioductError,
        inner_write_timeout: &AtomicBool,
        ops: &[FuzzStallBodyOp],
        got_data: &mut Vec<u8>,
        timed_out: &mut bool,
        errored: &mut bool,
        eof: &mut bool,
        pending_since: &mut Option<u64>,
    ) {
        for &op in ops.iter().take(MAX_OPS) {
            if *eof {
                break;
            }
            match op {
                FuzzStallBodyOp::AdvanceNanos(d) => clock.advance(d),
                FuzzStallBodyOp::DropEarly => break,
                FuzzStallBodyOp::Poll => {
                    let mut cx = Context::from_waker(waker);
                    let now_ns = clock.now_ns();
                    match body.as_mut().poll_frame(&mut cx) {
                        Poll::Ready(Some(Ok(frame))) => {
                            *pending_since = None;
                            assert_eq!(clock.pending_timers(), 0);
                            if let Ok(data) = frame.into_data() {
                                got_data.extend_from_slice(&data);
                            }
                        }
                        Poll::Ready(Some(Err(err))) if &err == expected_err => {
                            if inner_write_timeout.swap(false, Ordering::AcqRel) {
                                // Inner body itself emitted WriteTimeout error.
                                *pending_since = None;
                                *errored = true;
                            } else if duration_ns == 0 && pending_since.is_none() {
                                // A zero-duration stall timeout expires synchronously on the
                                // same poll that observes `Poll::Pending` from the inner body.
                                *timed_out = true;
                            } else {
                                assert!(
                                    pending_since.is_some(),
                                    "wrapper emitted timeout without prior pending poll"
                                );
                                if let Some(started) = pending_since.take() {
                                    let deadline = started.saturating_add(duration_ns);
                                    assert!(
                                        now_ns >= deadline,
                                        "stall timeout fired early: now={now_ns} < deadline={deadline}"
                                    );
                                    *timed_out = true;
                                }
                            }
                            assert_eq!(clock.pending_timers(), 0);
                        }
                        Poll::Ready(Some(Err(_))) => {
                            *pending_since = None;
                            *errored = true;
                            assert_eq!(clock.pending_timers(), 0);
                        }
                        Poll::Ready(None) => {
                            *pending_since = None;
                            *eof = true;
                            assert_eq!(clock.pending_timers(), 0);
                        }
                        Poll::Pending => {
                            let started = *pending_since.get_or_insert(now_ns);
                            let deadline = started.saturating_add(duration_ns);
                            assert!(
                                now_ns < deadline || deadline == MAX_VIRTUAL_ELAPSED_NS,
                                "stall timeout missed deadline: now={now_ns} >= deadline={deadline}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Operations driving `FirstByte` + `BodyCompletion`.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzFirstByteOp {
        PollBody,
        PollExpired,
        AdvanceNanos(u64),
        ReprepareSame,
        Clear,
        DropBody,
        DropExpired,
    }

    /// Drives `FirstByte` and `BodyCompletion` in both `SendMode` and
    /// `LocalMode`, verifying deadline activation on upload end, late
    /// observation charging elapsed time, re-prepare deduplication, and zero
    /// leaked timers or wakers.
    pub fn run_first_byte_sequence(
        local_mode: bool,
        duration_ns: u64,
        initially_empty: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzFirstByteOp],
    ) {
        if local_mode {
            run_first_byte_inner::<FuzzLocalRuntime, LocalMode>(
                duration_ns,
                initially_empty,
                events,
                ops,
            );
        } else {
            run_first_byte_inner::<FuzzSendRuntime, SendMode>(
                duration_ns,
                initially_empty,
                events,
                ops,
            );
        }
    }

    fn run_first_byte_inner<R, M>(
        duration_ns: u64,
        initially_empty: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzFirstByteOp],
    ) where
        R: RuntimeCompletion,
        M: super::TimeoutBodyMode,
    {
        let clock = ClockGuard::enter();
        let (waker_state, waker) = TrackedWaker::new_pair();
        let duration = Duration::from_nanos(duration_ns);
        let fb = FirstByte::with_clock(MonoClock::for_runtime::<R>(), duration);

        let initial_events = if initially_empty {
            Vec::new()
        } else {
            events.to_vec()
        };
        let is_empty_body = initial_events.is_empty();
        let boxed = M::box_send_body(ScriptBody::new(initial_events, false));
        let req = http::Request::new(boxed);
        let prepared = fb.prepare_for_mode::<M>(req);
        let (head, body) = prepared.into_parts();
        let mut head_opt = Some(head);
        let mut body_opt = Some(body);

        let mut completed_at_ns: Option<u64> = if is_empty_body {
            Some(clock.now_ns())
        } else {
            None
        };
        let mut cleared = false;
        let mut expired_ready = false;
        let mut expired_fut = Some(Box::pin(fb.expired::<R>()));

        if is_empty_body {
            assert!(
                fb.deadline().is_some(),
                "empty body must mark completion immediately"
            );
        } else {
            assert!(
                fb.deadline().is_none(),
                "non-empty body must not have a deadline before completion"
            );
        }

        for &op in ops.iter().take(MAX_OPS) {
            match op {
                FuzzFirstByteOp::AdvanceNanos(d) => clock.advance(d),
                FuzzFirstByteOp::PollBody => {
                    if let Some(body) = body_opt.as_mut() {
                        let mut cx = Context::from_waker(&waker);
                        match Pin::new(&mut *body).poll_frame(&mut cx) {
                            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                                if completed_at_ns.is_none() {
                                    completed_at_ns = Some(clock.now_ns());
                                }
                            }
                            Poll::Ready(Some(Ok(frame))) => {
                                if (frame.is_trailers() || body.is_end_stream())
                                    && completed_at_ns.is_none()
                                {
                                    completed_at_ns = Some(clock.now_ns());
                                }
                            }
                            Poll::Pending => {}
                        }
                        if !cleared && completed_at_ns.is_some() {
                            assert!(
                                fb.deadline().is_some(),
                                "completed body must publish a FirstByte deadline"
                            );
                        }
                    }
                }
                FuzzFirstByteOp::PollExpired => {
                    if !expired_ready && let Some(fut) = expired_fut.as_mut() {
                        let mut cx = Context::from_waker(&waker);
                        let now_ns = clock.now_ns();
                        match fut.as_mut().poll(&mut cx) {
                            Poll::Ready(()) => {
                                expired_ready = true;
                                assert!(
                                    completed_at_ns.is_some(),
                                    "FirstByte expired before upload completed"
                                );
                                let Some(done_ns) = completed_at_ns else {
                                    return;
                                };
                                assert!(!cleared, "FirstByte must not expire after clear()");
                                let deadline_ns = done_ns.saturating_add(duration_ns);
                                assert!(
                                    now_ns >= deadline_ns,
                                    "FirstByte fired early: now={now_ns} < deadline={deadline_ns} (done={done_ns}, dur={duration_ns})"
                                );
                            }
                            Poll::Pending => {
                                if !cleared && let Some(done_ns) = completed_at_ns {
                                    let deadline_ns = done_ns.saturating_add(duration_ns);
                                    assert!(
                                        now_ns < deadline_ns
                                            || deadline_ns == MAX_VIRTUAL_ELAPSED_NS,
                                        "FirstByte stayed pending past late-observed deadline: now={now_ns} >= deadline={deadline_ns} (done={done_ns}, dur={duration_ns})"
                                    );
                                }
                            }
                        }
                    }
                }
                FuzzFirstByteOp::ReprepareSame => {
                    if let Some(head) = head_opt.take()
                        && let Some(body) = body_opt.take()
                    {
                        let req = http::Request::from_parts(head, body);
                        let re = fb.prepare_for_mode::<M>(req);
                        let (new_head, new_body) = re.into_parts();
                        head_opt = Some(new_head);
                        body_opt = Some(new_body);
                        cleared = false;
                    }
                }
                FuzzFirstByteOp::Clear => {
                    fb.clear();
                    cleared = true;
                    assert!(fb.deadline().is_none());
                }
                FuzzFirstByteOp::DropBody => {
                    body_opt.take();
                }
                FuzzFirstByteOp::DropExpired => {
                    expired_fut.take();
                }
            }
        }

        drop(expired_fut);
        drop(body_opt);
        drop(head_opt);
        drop(fb);
        drop(waker);

        assert_eq!(clock.pending_timers(), 0, "timer leaked after FirstByte");
        assert_eq!(
            Arc::strong_count(&waker_state),
            1,
            "waker leaked after FirstByte"
        );
    }

    /// Operations driving `UploadProgress` + `TrackedUpload`.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzUploadOp {
        PollBody,
        PollWatch,
        AdvanceNanos(u64),
        ReprepareSame,
        SendOk(u32),
        SendErr(bool),
        DropBody,
        DropWatch,
    }

    /// Drives `UploadProgress` and `TrackedUpload` across both `SendMode` and
    /// `LocalMode`, verifying 16 KiB frame slicing, byte preservation, progress
    /// clock resets, `Producing` pause semantics, `WriteTimeout` precedence,
    /// and zero leaked timers or wakers.
    pub fn run_upload_progress_sequence(
        local_mode: bool,
        version_idx: u8,
        timeout_opt: Option<u64>,
        exact_hint: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzUploadOp],
    ) {
        if local_mode {
            run_upload_inner::<FuzzLocalRuntime, LocalMode>(
                version_idx,
                timeout_opt,
                exact_hint,
                events,
                ops,
            );
        } else {
            run_upload_inner::<FuzzSendRuntime, SendMode>(
                version_idx,
                timeout_opt,
                exact_hint,
                events,
                ops,
            );
        }
    }

    fn run_upload_inner<R, M>(
        version_idx: u8,
        timeout_opt: Option<u64>,
        exact_hint: bool,
        events: &[FuzzBodyEvent],
        ops: &[FuzzUploadOp],
    ) where
        R: RuntimeCompletion,
        M: super::TimeoutBodyMode,
    {
        let clock = ClockGuard::enter();
        let (waker_state, waker) = TrackedWaker::new_pair();
        let version = match version_idx % 3 {
            0 => Version::HTTP_11,
            1 => Version::HTTP_2,
            _ => Version::HTTP_3,
        };
        let timeout = timeout_opt.map(Duration::from_nanos);

        let inner = ScriptBody::new(events.to_vec(), exact_hint);
        let initially_empty = inner.is_end_stream();
        let expected_data: Vec<u8> = events
            .iter()
            .take_while(|e| !matches!(e, FuzzBodyEvent::WriteTimeoutErr | FuzzBodyEvent::StreamErr))
            .filter_map(|e| match e {
                FuzzBodyEvent::Data(d) => Some(d.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        let has_error = events
            .iter()
            .any(|e| matches!(e, FuzzBodyEvent::WriteTimeoutErr | FuzzBodyEvent::StreamErr));

        let mono_clock = crate::clock::MonoClock::for_runtime::<R>();
        let req = http::Request::new(M::box_send_body(inner));
        let (prepared, upload_clock) =
            UploadProgress::prepare_for_mode::<M>(mono_clock, req, version, timeout);

        let should_skip = timeout.is_none() || version == Version::HTTP_3 || initially_empty;
        if should_skip {
            assert!(
                upload_clock.is_none(),
                "UploadProgress must skip None timeout, HTTP/3, or empty body"
            );
            drop(prepared);
            drop(waker);
            assert_eq!(clock.pending_timers(), 0);
            assert_eq!(Arc::strong_count(&waker_state), 1);
            return;
        }

        let Some(duration_ns) = timeout_opt else {
            return;
        };
        assert!(upload_clock.is_some(), "expected UploadProgress clock");
        let Some(uclock) = upload_clock else {
            return;
        };

        let (head, body) = prepared.into_parts();
        let mut head_opt = Some(head);
        let mut body_opt = Some(body);

        let send_slot: Arc<parking_lot::Mutex<Option<Result<u32, AioductError>>>> =
            Arc::new(parking_lot::Mutex::new(None));
        let send_slot_fut = Arc::clone(&send_slot);
        let send_fut = std::future::poll_fn(move |_cx| match send_slot_fut.lock().take() {
            Some(res) => Poll::Ready(res),
            None => Poll::Pending,
        });
        let mut watch_fut = Some(Box::pin(UploadProgress::watch::<R, u32, AioductError>(
            Some(Arc::clone(&uclock)),
            send_fut,
        )));

        let mut got_data = Vec::new();
        let mut body_finished = false;
        let mut source_timed_out = false;
        let mut source_timed_out_from_producing = false;
        let mut watch_finished = false;
        let mut last_upload_at_ns = clock.now_ns();
        let mut is_producing = false;
        let mut send_ok: Option<u32> = None;
        let mut send_err: Option<AioductError> = None;

        for &op in ops.iter().take(MAX_OPS) {
            match op {
                FuzzUploadOp::AdvanceNanos(d) => clock.advance(d),
                FuzzUploadOp::PollBody => {
                    if let Some(body) = body_opt.as_mut() {
                        let mut cx = Context::from_waker(&waker);
                        match Pin::new(&mut *body).poll_frame(&mut cx) {
                            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                                Ok(data) => {
                                    assert!(
                                        data.len() <= UPLOAD_SLICE_LIMIT,
                                        "TrackedUpload emitted slice > 16 KiB: {}",
                                        data.len()
                                    );
                                    got_data.extend_from_slice(&data);
                                    if !body_finished {
                                        if body.is_end_stream() {
                                            body_finished = true;
                                            is_producing = false;
                                        } else if !data.is_empty() {
                                            last_upload_at_ns = clock.now_ns();
                                            is_producing = false;
                                        }
                                    }
                                }
                                Err(_) => {
                                    body_finished = true;
                                    is_producing = false;
                                }
                            },
                            Poll::Ready(Some(Err(AioductError::WriteTimeout))) => {
                                if !body_finished {
                                    source_timed_out = true;
                                    // `UploadProgress::record` notifies `expired()` when transitioning
                                    // out of `Producing`; real `WriteTimeoutBody` always yields
                                    // `Pending` before firing `WriteTimeout`.
                                    source_timed_out_from_producing = is_producing;
                                    body_finished = true;
                                    is_producing = false;
                                }
                            }
                            Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                                body_finished = true;
                                is_producing = false;
                            }
                            Poll::Pending => {
                                if !body_finished {
                                    is_producing = true;
                                }
                            }
                        }
                    }
                }
                FuzzUploadOp::PollWatch => {
                    if !watch_finished && let Some(watch) = watch_fut.as_mut() {
                        let mut cx = Context::from_waker(&waker);
                        let now_ns = clock.now_ns();
                        match watch.as_mut().poll(&mut cx) {
                            Poll::Ready(Ok(v)) => {
                                watch_finished = true;
                                assert_eq!(Some(v), send_ok);
                            }
                            Poll::Ready(Err(AioductError::WriteTimeout)) => {
                                watch_finished = true;
                                let stall_deadline = last_upload_at_ns.saturating_add(duration_ns);
                                let allowed_by_stall =
                                    !body_finished && !is_producing && now_ns >= stall_deadline;
                                let allowed_by_send =
                                    matches!(send_err, Some(AioductError::WriteTimeout));
                                assert!(
                                    source_timed_out || allowed_by_stall || allowed_by_send,
                                    "UploadProgress fired WriteTimeout unexpectedly: now={now_ns}, last_upload={last_upload_at_ns}, dur={duration_ns}, finished={body_finished}, producing={is_producing}, source_to={source_timed_out}"
                                );
                            }
                            Poll::Ready(Err(err)) => {
                                watch_finished = true;
                                assert!(!source_timed_out);
                                assert_eq!(Some(err), send_err);
                            }
                            Poll::Pending => {
                                // If `expired()` was already parked on the earlier `Uploading`
                                // sleep before `Producing`, a synthetic `WriteTimeout` arriving
                                // before `last_upload + duration` wakes `watch` only once that
                                // sleep finishes (or `send` returns an error).
                                assert!(
                                    !(source_timed_out_from_producing
                                        && now_ns >= last_upload_at_ns.saturating_add(duration_ns)),
                                    "watch must finish once source timed out while producing"
                                );
                            }
                        }
                    }
                }
                FuzzUploadOp::ReprepareSame => {
                    if let Some(head) = head_opt.take()
                        && let Some(body) = body_opt.take()
                    {
                        let req = http::Request::from_parts(head, body);
                        let (re, re_clock) = UploadProgress::prepare_for_mode::<M>(
                            mono_clock, req, version, timeout,
                        );
                        if let Some(rc) = re_clock {
                            assert!(
                                Arc::ptr_eq(&rc, &uclock),
                                "reprepare must reuse existing UploadProgress"
                            );
                            last_upload_at_ns = clock.now_ns();
                            body_finished = false;
                            source_timed_out = false;
                            source_timed_out_from_producing = false;
                            is_producing = false;
                        }
                        let (new_head, new_body) = re.into_parts();
                        head_opt = Some(new_head);
                        body_opt = Some(new_body);
                    }
                }
                FuzzUploadOp::SendOk(v) => {
                    *send_slot.lock() = Some(Ok(v));
                    send_ok = Some(v);
                    send_err = None;
                }
                FuzzUploadOp::SendErr(is_write_to) => {
                    let err = if is_write_to {
                        AioductError::WriteTimeout
                    } else {
                        AioductError::BodyStream {
                            message: "send err".to_owned(),
                        }
                    };
                    *send_slot.lock() = Some(Err(err.clone()));
                    send_err = Some(err);
                    send_ok = None;
                }
                FuzzUploadOp::DropBody => {
                    body_opt.take();
                    if !source_timed_out {
                        body_finished = true;
                        is_producing = false;
                    }
                }
                FuzzUploadOp::DropWatch => {
                    watch_fut.take();
                }
            }
        }

        if body_finished && !source_timed_out && !has_error && body_opt.is_some() {
            // Only compare when the body actually drained to EOF.
            let body_drained = body_opt
                .as_ref()
                .is_some_and(http_body::Body::is_end_stream);
            if body_drained {
                assert_eq!(got_data, expected_data, "TrackedUpload altered bytes");
            }
        }

        drop(watch_fut);
        drop(body_opt);
        drop(head_opt);
        drop(uclock);
        drop(waker);

        assert_eq!(
            clock.pending_timers(),
            0,
            "timer leaked after UploadProgress"
        );
        assert_eq!(
            Arc::strong_count(&waker_state),
            1,
            "waker leaked after UploadProgress"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll};

    use super::*;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    #[test]
    fn no_timeout_passes_through() {
        FakeRuntime::enter(|rt| {
            let t: Timeout<_, std::future::Ready<()>> = Timeout::NoTimeout {
                future: async { Ok::<i32, crate::error::AioductError>(42) },
            };
            let result = rt.block_on(t);
            assert_eq!(result.unwrap(), 42);
        });
    }

    #[test]
    fn with_timeout_completes_before_deadline() {
        FakeRuntime::enter(|rt| {
            let t = Timeout::WithTimeout {
                future: async { Ok::<i32, crate::error::AioductError>(42) },
                sleep: FakeRuntime::sleep(Duration::from_secs(10)),
            };
            let result = rt.block_on(t);
            assert_eq!(result.unwrap(), 42);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn with_timeout_fires_on_slow_future() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let t = Timeout::WithTimeout {
                future: async {
                    FakeRuntime::sleep(Duration::from_secs(10)).await;
                    Ok::<i32, crate::error::AioductError>(42)
                },
                sleep: FakeRuntime::sleep(Duration::from_millis(10)),
            };
            let result = rt.block_on(t);
            assert!(matches!(result, Err(crate::error::AioductError::Timeout)));
            assert_eq!(FakeRuntime::now(), start + Duration::from_millis(10));
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn read_timeout_body_end_stream() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Empty::new().map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_secs(1));
        assert!(body.is_end_stream());
    }

    #[test]
    fn read_timeout_body_size_hint() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("hello")).map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_secs(1));
        assert_eq!(body.size_hint().exact(), Some(5));
    }

    #[test]
    fn read_timeout_body_passes_data() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let body = ReadTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_secs(1));
        let mut boxed = pin!(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[test]
    fn read_timeout_body_fires_on_pending() {
        use http_body::Body;

        struct PendingBody;

        impl http_body::Body for PendingBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }

            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|rt| {
            let inner: crate::body::BoxBodySend = crate::body::box_send_body(PendingBody);
            let body = ReadTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_millis(50));
            let mut boxed = pin!(body);

            // Advancing before the first pending poll does not start the timer early.
            rt.advance(Duration::from_millis(100));

            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(49));
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(1));
            let result = boxed.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(
                    result,
                    Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)))
                ),
                "expected ReadTimeout, got {:?}",
                result
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn read_timeout_with_response_body_send() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let resp_body = crate::response::ResponseBody::<crate::mode::SendMode>::from_boxed(inner);
        let body = ReadTimeoutBody::<_, FakeRuntime>::new(resp_body, Duration::from_secs(1));
        let mut boxed = pin!(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[test]
    fn read_timeout_with_response_body_local_passes_data() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let local_body =
            crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(Box::pin(
                http_body_util::Full::new(Bytes::from("local data"))
                    .map_err(|never| match never {}),
            ));
        let body = ReadTimeoutBody::<_, FakeLocalRuntime>::new(local_body, Duration::from_secs(1));
        let mut boxed = pin!(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("local data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[test]
    fn read_timeout_with_response_body_local_fires_on_pending() {
        use http_body::Body;

        struct PendingLocalBody;
        impl http_body::Body for PendingLocalBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }

            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|rt| {
            let local_body = crate::response::ResponseBody::<crate::mode::LocalMode>::from_boxed(
                Box::pin(PendingLocalBody),
            );
            let body =
                ReadTimeoutBody::<_, FakeLocalRuntime>::new(local_body, Duration::from_millis(50));
            let mut boxed = pin!(body);

            rt.advance(Duration::from_millis(100));

            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(49));
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(1));
            let result = boxed.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(
                    result,
                    Poll::Ready(Some(Err(crate::error::AioductError::ReadTimeout)))
                ),
                "expected ReadTimeout on local body, got {:?}",
                result
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn write_timeout_body_passes_data() {
        use http_body::Body;
        use http_body_util::BodyExt;

        let inner: crate::body::BoxBodySend = crate::body::box_send_body(
            http_body_util::Full::new(Bytes::from("data")).map_err(|never| match never {}),
        );
        let body = WriteTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_secs(1));
        let mut boxed = pin!(body);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let frame = boxed.as_mut().poll_frame(&mut cx);
        match frame {
            Poll::Ready(Some(Ok(f))) => {
                let data = f.into_data().unwrap();
                assert_eq!(data, Bytes::from("data"));
            }
            other => panic!("expected data frame, got {:?}", other),
        }
    }

    #[test]
    fn write_timeout_body_fires_on_pending() {
        use http_body::Body;

        struct PendingBody;

        impl http_body::Body for PendingBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }

            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|rt| {
            let inner: crate::body::BoxBodySend = crate::body::box_send_body(PendingBody);
            let body = WriteTimeoutBody::<_, FakeRuntime>::new(inner, Duration::from_millis(50));
            let mut boxed = pin!(body);

            rt.advance(Duration::from_millis(100));

            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(49));
            assert!(boxed.as_mut().poll_frame(&mut cx).is_pending());

            rt.advance(Duration::from_millis(1));
            let result = boxed.as_mut().poll_frame(&mut cx);
            assert!(
                matches!(
                    result,
                    Poll::Ready(Some(Err(crate::error::AioductError::WriteTimeout)))
                ),
                "expected WriteTimeout, got {:?}",
                result
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn first_byte_deadline_saturates_on_duration_max_instead_of_dropping() {
        use http_body_util::BodyExt;

        FakeRuntime::enter(|_rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let fb = FirstByte::with_clock(clock, Duration::MAX);
            let req = http::Request::new(crate::body::box_send_body(
                http_body_util::Empty::new().map_err(|never| match never {}),
            ));
            let _prepared = fb.prepare_for_mode::<crate::mode::SendMode>(req);
            assert_eq!(
                fb.deadline(),
                Some(MonoTime::ZERO.saturating_add(Duration::MAX))
            );
        });
    }

    #[test]
    fn upload_read_and_write_timeouts_handle_duration_max_without_dropping_or_leaking() {
        use http_body::Body;

        struct OneChunkThenPending {
            chunk: Option<Bytes>,
        }
        impl Body for OneChunkThenPending {
            type Data = Bytes;
            type Error = crate::error::AioductError;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if let Some(chunk) = self.chunk.take() {
                    Poll::Ready(Some(Ok(Frame::data(chunk))))
                } else {
                    Poll::Pending
                }
            }
            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let mut cx = Context::from_waker(std::task::Waker::noop());

            // 1. UploadProgress with `Duration::MAX` parks on segmented sleep and drops cleanly.
            {
                let req = http::Request::new(crate::body::box_send_body(OneChunkThenPending {
                    chunk: Some(Bytes::from_static(b"hi")),
                }));
                let (mut tracked, progress) =
                    UploadProgress::prepare_for_mode::<crate::mode::SendMode>(
                        clock,
                        req,
                        http::Version::HTTP_11,
                        Some(Duration::MAX),
                    );
                assert!(progress.is_some());
                assert!(Pin::new(tracked.body_mut()).poll_frame(&mut cx).is_ready());
                let mut watch = pin!(UploadProgress::watch::<
                    FakeRuntime,
                    (),
                    crate::error::AioductError,
                >(progress, std::future::pending()));
                assert!(watch.as_mut().poll(&mut cx).is_pending());
                rt.advance(Duration::from_secs(86_400 * 30));
                assert!(watch.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(rt.pending_timers(), 0);

            // 2. ReadTimeoutBody with `Duration::MAX` parks on segmented sleep and drops cleanly.
            {
                let inner = crate::response::ResponseBody::<crate::mode::SendMode>::from_boxed(
                    crate::body::box_send_body(OneChunkThenPending { chunk: None }),
                );
                let mut body = pin!(ReadTimeoutBody::<_, FakeRuntime>::new(inner, Duration::MAX));
                assert!(body.as_mut().poll_frame(&mut cx).is_pending());
                rt.advance(Duration::from_secs(86_400 * 30));
                assert!(body.as_mut().poll_frame(&mut cx).is_pending());
            }
            assert_eq!(rt.pending_timers(), 0);

            // 3. WriteTimeoutBody with `Duration::MAX` parks on segmented sleep and drops cleanly.
            {
                let inner = crate::body::box_send_body(OneChunkThenPending { chunk: None });
                let mut body = pin!(WriteTimeoutBody::<_, FakeRuntime>::new(
                    inner,
                    Duration::MAX,
                ));
                assert!(body.as_mut().poll_frame(&mut cx).is_pending());
                rt.advance(Duration::from_secs(86_400 * 30));
                assert!(body.as_mut().poll_frame(&mut cx).is_pending());
            }
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn first_byte_reprepare_rejects_mismatched_timeline_in_debug_builds() {
        use http_body_util::BodyExt;

        FakeRuntime::enter(|rt| {
            let clock_a = MonoClock::for_runtime::<FakeRuntime>();
            rt.advance(Duration::from_millis(1));
            let clock_b = MonoClock::for_runtime::<FakeRuntime>();
            let fb_a = FirstByte::with_clock(clock_a, Duration::from_secs(1));
            let fb_b = FirstByte::with_clock(clock_b, Duration::from_secs(1));
            let req = http::Request::new(crate::body::box_send_body(
                http_body_util::Empty::new().map_err(|never| match never {}),
            ));
            let prepared = fb_a.prepare_for_mode::<crate::mode::SendMode>(req);
            let _ = fb_b.prepare_for_mode::<crate::mode::SendMode>(prepared);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "MonoClock instances must share one monotonic Timeline")]
    fn upload_progress_reprepare_rejects_mismatched_timeline_in_debug_builds() {
        use http_body_util::BodyExt;

        FakeRuntime::enter(|rt| {
            let clock_a = MonoClock::for_runtime::<FakeRuntime>();
            rt.advance(Duration::from_millis(1));
            let clock_b = MonoClock::for_runtime::<FakeRuntime>();
            let req = http::Request::new(crate::body::box_send_body(
                http_body_util::Full::new(Bytes::from_static(b"x")).map_err(|never| match never {}),
            ));
            let (prepared, _) = UploadProgress::prepare_for_mode::<crate::mode::SendMode>(
                clock_a,
                req,
                http::Version::HTTP_11,
                Some(Duration::from_secs(1)),
            );
            let _ = UploadProgress::prepare_for_mode::<crate::mode::SendMode>(
                clock_b,
                prepared,
                http::Version::HTTP_11,
                Some(Duration::from_secs(1)),
            );
        });
    }

    #[test]
    fn body_completion_finishes_on_trailers_even_when_is_end_stream_is_false() {
        struct TrailersNeverEndStream {
            emitted: bool,
        }

        impl Body for TrailersNeverEndStream {
            type Data = Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                if !self.emitted {
                    self.emitted = true;
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("x-checksum", http::HeaderValue::from_static("done"));
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                } else {
                    Poll::Pending
                }
            }

            fn is_end_stream(&self) -> bool {
                false
            }
        }

        FakeRuntime::enter(|rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let fb = FirstByte::with_clock(clock, Duration::from_secs(2));
            let req = http::Request::new(crate::body::box_send_body(TrailersNeverEndStream {
                emitted: false,
            }));
            let prepared = fb.prepare_for_mode::<crate::mode::SendMode>(req);
            assert!(fb.deadline().is_none());

            rt.advance(Duration::from_millis(500));
            let emitted_at = clock.now();
            let mut body = pin!(prepared.into_body());
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let frame = body.as_mut().poll_frame(&mut cx);
            assert!(matches!(frame, Poll::Ready(Some(Ok(f))) if f.is_trailers()));
            assert_eq!(
                fb.deadline(),
                Some(emitted_at.saturating_add(Duration::from_secs(2)))
            );
        });
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn first_byte_fuzz_harness_tracks_trailers_before_eof() {
        let events = [
            fuzz_harness::FuzzBodyEvent::Trailers(vec![("x-checksum".to_owned(), "v1".to_owned())]),
            fuzz_harness::FuzzBodyEvent::Pending,
        ];
        let ops = [
            fuzz_harness::FuzzFirstByteOp::PollBody,
            fuzz_harness::FuzzFirstByteOp::AdvanceNanos(1_000),
            fuzz_harness::FuzzFirstByteOp::PollExpired,
        ];
        for local_mode in [false, true] {
            fuzz_harness::run_first_byte_sequence(local_mode, 1_000, false, &events, &ops);
        }
    }
}
