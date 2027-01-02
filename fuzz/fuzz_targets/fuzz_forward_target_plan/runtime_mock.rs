use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use aioduct::__fuzz::digest_fields::{CONTENT_DIGEST, compute_sha256};
use aioduct::MonoTime;
use aioduct::error::AioductError;

pub(crate) type BoxBodySend = Pin<Box<dyn Body<Data = Bytes, Error = AioductError> + Send>>;
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::message_signatures::{
    MessageSignatureComponent, MessageSignatureConfig, MessageSignatureSigner,
};
use aioduct::mode::{LocalMode, SendMode};
use aioduct::observer::{
    AttemptEvent, Interest, NoopConnectionObservation, Observer, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, ResponseHeaders,
};
use aioduct::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};
use bytes::Bytes;
use http::header::HeaderName;
use http_body::{Body, Frame, SizeHint};

/// Minimal zero-dependency replacement for `http_body_util::Empty<Bytes>`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EmptyBody<E = Infallible>(PhantomData<fn() -> E>);

impl<E> EmptyBody<E> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<E> Body for EmptyBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(0)
    }
}

/// Minimal zero-dependency replacement for `http_body_util::Full<Bytes>`.
#[derive(Clone, Debug)]
pub(crate) struct FullBody<E = Infallible> {
    data: Option<Bytes>,
    _err: PhantomData<fn() -> E>,
}

impl<E> FullBody<E> {
    pub(crate) fn new(bytes: Bytes) -> Self {
        let data = (!bytes.is_empty()).then_some(bytes);
        Self {
            data,
            _err: PhantomData,
        }
    }
}

impl<E: Unpin> Body for FullBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.data.take().map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let len = self.data.as_ref().map_or(0, Bytes::len) as u64;
        SizeHint::with_exact(len)
    }
}

// ── Deterministic HMAC-SHA256 signer (zero RNG / wall-clock surprises) ──────

const FUZZ_FIXED_EPOCH_SECS: u64 = 1_700_000_000;
pub(crate) const FUZZ_HMAC_KEY: &[u8] = b"aioduct-forward-fuzz-hmac-key-v1";
pub(crate) const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000;
pub(crate) const MAX_POLL_ROUNDS: usize = 1_024;
pub(crate) const MAX_DRAIN_FRAMES: usize = 16;

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = compute_sha256(key);
        key_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + message.len());
    for byte in key_block {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = compute_sha256(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + inner_hash.len());
    for byte in key_block {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    compute_sha256(&outer)
}

#[derive(Clone, Copy)]
pub(crate) struct DeterministicHmacSigner;

impl MessageSignatureSigner for DeterministicHmacSigner {
    fn sign(&self, signature_base: &[u8]) -> Result<Vec<u8>, AioductError> {
        Ok(hmac_sha256(FUZZ_HMAC_KEY, signature_base).to_vec())
    }
}

pub(crate) fn deterministic_sig_config(label: &str, mode: u8) -> Option<MessageSignatureConfig> {
    let mut cfg = MessageSignatureConfig::new(label)
        .ok()?
        .created(FUZZ_FIXED_EPOCH_SECS)
        .algorithm("hmac-sha256")
        .key_id("fuzz-key-1");
    cfg = match mode % 5 {
        0 => cfg.component(MessageSignatureComponent::method()),
        1 => cfg.component(MessageSignatureComponent::status()),
        2 => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::header(HeaderName::from_static(
                CONTENT_DIGEST,
            ))),
        3 => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::method().related_request())
            .component(MessageSignatureComponent::path().related_request()),
        _ => cfg
            .component(MessageSignatureComponent::status())
            .component(MessageSignatureComponent::method().related_request())
            .component(MessageSignatureComponent::scheme().related_request())
            .component(MessageSignatureComponent::authority().related_request())
            .component(MessageSignatureComponent::target_uri().related_request()),
    };
    Some(cfg)
}

pub(crate) fn deterministic_trailer_sig_config(label: &str) -> Option<MessageSignatureConfig> {
    Some(
        MessageSignatureConfig::new(label)
            .ok()?
            .created(FUZZ_FIXED_EPOCH_SECS)
            .component(
                MessageSignatureComponent::header(HeaderName::from_static("x-tr")).trailer(),
            ),
    )
}

// ── Self-contained deterministic single-threaded runtime (no fake.rs) ───────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()>>>;

struct FuzzClockState {
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
    never_timers: usize,
    send_tasks: VecDeque<BoxSendTask>,
    local_tasks: VecDeque<BoxLocalTask>,
}

thread_local! {
    static FUZZ_CLOCK: RefCell<Option<FuzzClockState>> = const { RefCell::new(None) };
}

pub(crate) struct ClockGuard {
    previous: Option<FuzzClockState>,
}

impl ClockGuard {
    pub(crate) fn enter() -> Self {
        let fresh = FuzzClockState {
            elapsed_ns: 0,
            next_timer_id: 0,
            timers: BTreeMap::new(),
            never_timers: 0,
            send_tasks: VecDeque::new(),
            local_tasks: VecDeque::new(),
        };
        let previous = FUZZ_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
    }

    pub(crate) fn next_deadline_ns(&self) -> Option<u64> {
        FUZZ_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|s| s.timers.first_key_value().map(|(&(d, _), _)| d))
        })
    }

    pub(crate) fn advance_to(&self, target_ns: u64) {
        let wakers = FUZZ_CLOCK.with(|slot| {
            let mut wakers = Vec::new();
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.elapsed_ns = state.elapsed_ns.max(target_ns).min(MAX_VIRTUAL_ELAPSED_NS);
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

    pub(crate) fn poll_tasks_once(&self) -> bool {
        let (send_batch, local_batch) = FUZZ_CLOCK.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return (VecDeque::new(), VecDeque::new());
            };
            (
                std::mem::take(&mut state.send_tasks),
                std::mem::take(&mut state.local_tasks),
            )
        });
        let had_any = !send_batch.is_empty() || !local_batch.is_empty();
        let mut cx = Context::from_waker(Waker::noop());
        let mut keep_send = VecDeque::new();
        for mut task in send_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_send.push_back(task);
            }
        }
        let mut keep_local = VecDeque::new();
        for mut task in local_batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                keep_local.push_back(task);
            }
        }
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                let new_send = std::mem::take(&mut state.send_tasks);
                state.send_tasks = keep_send;
                state.send_tasks.extend(new_send);
                let new_local = std::mem::take(&mut state.local_tasks);
                state.local_tasks = keep_local;
                state.local_tasks.extend(new_local);
            }
        });
        had_any
    }

    pub(crate) fn drive<F: Future>(&self, future: F) -> Option<F::Output> {
        let mut pinned = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_POLL_ROUNDS {
            self.poll_tasks_once();
            if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
                return Some(out);
            }
            let _ = self.poll_tasks_once();
            if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
                return Some(out);
            }
            if let Some(deadline_ns) = self.next_deadline_ns() {
                self.advance_to(deadline_ns);
            }
        }
        None
    }

    pub(crate) fn drain_tasks(&self) {
        for _ in 0..16 {
            if !self.poll_tasks_once() {
                break;
            }
        }
    }
}

impl Drop for ClockGuard {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

fn fuzz_now() -> MonoTime {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return MonoTime::ZERO;
        };
        MonoTime::ZERO.saturating_add(Duration::from_nanos(state.elapsed_ns))
    })
}

fn fuzz_sleep(duration: Duration) -> FuzzSleep {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return FuzzSleep::at(0);
        };
        let Ok(delta_ns) = u64::try_from(duration.as_nanos()) else {
            return FuzzSleep::never();
        };
        match state.elapsed_ns.checked_add(delta_ns) {
            Some(deadline_ns) if deadline_ns <= MAX_VIRTUAL_ELAPSED_NS => {
                FuzzSleep::at(deadline_ns)
            }
            _ => FuzzSleep::never(),
        }
    })
}

#[derive(Clone, Copy)]
enum SleepTarget {
    At(u64),
    Never,
}

pub(crate) struct FuzzSleep {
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
                        this.registered_never = true;
                        state.never_timers = state.never_timers.saturating_add(1);
                    }
                    Poll::Pending
                }
            }
        })
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                match self.target {
                    SleepTarget::At(deadline_ns) => {
                        if let Some(id) = self.registered_id.take() {
                            state.timers.remove(&(deadline_ns, id));
                        }
                    }
                    SleepTarget::Never => {
                        if self.registered_never {
                            self.registered_never = false;
                            state.never_timers = state.never_timers.saturating_sub(1);
                        }
                    }
                }
            }
        });
    }
}

pub(crate) struct FuzzPollRuntime;

impl RuntimeCompletion for FuzzPollRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> MonoTime {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_FIXED_EPOCH_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz poll runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimePoll for FuzzPollRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.send_tasks.push_back(Box::pin(future));
            }
        });
    }
}

pub(crate) struct FuzzLocalRuntime;

impl RuntimeCompletion for FuzzLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FuzzSleep;

    fn now() -> MonoTime {
        fuzz_now()
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_FIXED_EPOCH_SECS)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz local runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimeLocal for FuzzLocalRuntime {
    fn spawn_local<F: Future<Output = ()> + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.local_tasks.push_back(Box::pin(future));
            }
        });
    }
}

// ── In-memory HTTP/1.1 stub transport (modeled on chunk_download/driver.rs) ─

struct StubDisposal(Option<TransportLifetime>);

impl Drop for StubDisposal {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(lifetime) = self.0.take()
        {
            lifetime.finish(Ok(()));
        }
    }
}

pub(crate) struct StubTcpTransport<S> {
    stream: S,
    _disposal: StubDisposal,
}

impl<S> StubTcpTransport<S> {
    fn connected(result: io::Result<S>, lifetime: TransportLifetime) -> io::Result<Self> {
        match result {
            Ok(stream) => Ok(Self {
                stream,
                _disposal: StubDisposal(Some(lifetime)),
            }),
            Err(error) => {
                lifetime.finish(Ok(()));
                Err(error)
            }
        }
    }
}

impl<S: PollRead> PollRead for StubTcpTransport<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.stream.poll_read(cx, buf)
    }
}

impl<S: PollWrite> PollWrite for StubTcpTransport<S> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.stream.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.stream.poll_write_vectored(cx, bufs)
    }
}

impl<S: SocketConfig> SocketConfig for StubTcpTransport<S> {
    fn set_keepalive(&self, t: Duration, i: Option<Duration>, r: Option<u32>) -> io::Result<()> {
        self.stream.set_keepalive(t, i, r)
    }
}

pub(crate) fn box_full_send(bytes: Bytes) -> BoxBodySend {
    Box::pin(FullBody::<AioductError>::new(bytes))
}

pub(crate) fn box_empty_send() -> BoxBodySend {
    box_full_send(Bytes::new())
}

#[derive(Clone)]
pub(crate) struct ForwardStubPlan {
    pub(crate) steps: VecDeque<StubStep>,
    pub(crate) connect_fail: bool,
}

#[derive(Clone)]
pub(crate) enum StubStep {
    WaitHeaders,
    Bytes(Bytes),
    Pending,
    Error,
}

pub(crate) struct ForwardStubStream {
    steps: VecDeque<StubStep>,
    written: Vec<u8>,
    read_waker: Option<Waker>,
    chunk_limit: usize,
}

impl ForwardStubStream {
    fn new(steps: VecDeque<StubStep>, chunk_limit: usize) -> Self {
        Self {
            steps,
            written: Vec::new(),
            read_waker: None,
            chunk_limit: chunk_limit.max(1),
        }
    }
}

impl PollRead for ForwardStubStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PollRead::poll_read requires a non-empty buffer",
            )));
        }
        let chunk_limit = self.chunk_limit;
        loop {
            match self.steps.front_mut() {
                Some(StubStep::WaitHeaders) => {
                    if self.written.windows(4).any(|w| w == b"\r\n\r\n") {
                        self.steps.pop_front();
                        continue;
                    }
                    self.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(StubStep::Bytes(chunk)) => {
                    if chunk.is_empty() {
                        self.steps.pop_front();
                        continue;
                    }
                    let n = chunk.len().min(buf.len()).min(chunk_limit);
                    let part = chunk.split_to(n);
                    buf[..n].copy_from_slice(&part);
                    if chunk.is_empty() {
                        self.steps.pop_front();
                    }
                    return Poll::Ready(Ok(ReadStatus::Bytes(n)));
                }
                Some(StubStep::Pending) => {
                    self.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(StubStep::Error) => {
                    self.steps.pop_front();
                    self.read_waker = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "fuzz upstream read error",
                    )));
                }
                None => {
                    self.read_waker = None;
                    return Poll::Ready(Ok(ReadStatus::Eof));
                }
            }
        }
    }
}

impl PollWrite for ForwardStubStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.written.extend_from_slice(buf);
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for ForwardStubStream {
    fn set_keepalive(&self, _: Duration, _: Option<Duration>, _: Option<u32>) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct LocalForwardStubStream {
    inner: ForwardStubStream,
    _local: PhantomData<Rc<()>>,
}

impl PollRead for LocalForwardStubStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.inner.poll_read(cx, buf)
    }
}

impl PollWrite for LocalForwardStubStream {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.inner.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_write_vectored(cx, bufs)
    }
}

impl SocketConfig for LocalForwardStubStream {
    fn set_keepalive(&self, t: Duration, i: Option<Duration>, r: Option<u32>) -> io::Result<()> {
        self.inner.set_keepalive(t, i, r)
    }
}

#[derive(Clone)]
pub(crate) struct ForwardStubConnector {
    pub(crate) plan: ForwardStubPlan,
    pub(crate) chunk_limit: usize,
}

impl ConnectorSend for ForwardStubConnector {
    type Stream = StubTcpTransport<ForwardStubStream>;

    async fn connect(
        &self,
        _: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        if self.plan.connect_fail {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "fuzz upstream refused",
            ));
        }
        StubTcpTransport::connected(
            Ok(ForwardStubStream::new(
                self.plan.steps.clone(),
                self.chunk_limit,
            )),
            lifetime,
        )
    }
}

#[derive(Clone)]
pub(crate) struct LocalForwardStubConnector {
    pub(crate) plan: ForwardStubPlan,
    pub(crate) chunk_limit: usize,
    pub(crate) _local: Rc<()>,
}

impl ConnectorLocal for LocalForwardStubConnector {
    type Stream = StubTcpTransport<LocalForwardStubStream>;

    async fn connect(
        &self,
        _: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        if self.plan.connect_fail {
            lifetime.finish(Ok(()));
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "fuzz upstream refused",
            ));
        }
        let inner = ForwardStubStream::new(self.plan.steps.clone(), self.chunk_limit);
        StubTcpTransport::connected(
            Ok(LocalForwardStubStream {
                inner,
                _local: PhantomData,
            }),
            lifetime,
        )
    }
}

#[derive(Default)]
pub(crate) struct ObsState {
    pub(crate) begins: usize,
    pub(crate) finishes: Vec<RequestFinishReasonKind>,
    pub(crate) headers_seen: usize,
    pub(crate) attempt_failures: usize,
    pub(crate) body_events: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestFinishReasonKind {
    Ended,
    Failed,
    ConsumerAbandoned,
    ExecutionAbandoned,
    HandedOff,
}

#[derive(Clone, Default)]
pub(crate) struct ForwardFuzzObserver(pub(crate) Arc<Mutex<ObsState>>);

pub(crate) struct ForwardFuzzObsHandle(Arc<Mutex<ObsState>>);

impl Observer for ForwardFuzzObserver {
    type Context = u32;
    type Observation = ForwardFuzzObsHandle;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _info: RequestInfo<'_>, _ctx: Option<u32>) -> (Interest, Self::Observation) {
        if let Ok(mut state) = self.0.lock() {
            state.begins = state.begins.saturating_add(1);
        }
        (
            Interest::ATTEMPT
                | Interest::REQUEST_BODY
                | Interest::RESPONSE_HEADERS
                | Interest::REQUEST_FINISH,
            ForwardFuzzObsHandle(self.0.clone()),
        )
    }
}

impl RequestObservation for ForwardFuzzObsHandle {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        if matches!(event, AttemptEvent::Failed { .. })
            && let Ok(mut state) = self.0.lock()
        {
            state.attempt_failures = state.attempt_failures.saturating_add(1);
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        if matches!(event, RequestBodyEvent::Ended { .. })
            && let Ok(mut state) = self.0.lock()
        {
            state.body_events = state.body_events.saturating_add(1);
        }
    }

    fn on_response_headers(&self, _event: &ResponseHeaders) {
        if let Ok(mut state) = self.0.lock() {
            state.headers_seen = state.headers_seen.saturating_add(1);
        }
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let kind = match event.reason {
            RequestFinishReason::Ended => RequestFinishReasonKind::Ended,
            RequestFinishReason::Failed { .. } => RequestFinishReasonKind::Failed,
            RequestFinishReason::ConsumerAbandoned => RequestFinishReasonKind::ConsumerAbandoned,
            RequestFinishReason::ExecutionAbandoned => RequestFinishReasonKind::ExecutionAbandoned,
            RequestFinishReason::HandedOff => RequestFinishReasonKind::HandedOff,
            _ => return,
        };
        if let Ok(mut state) = self.0.lock() {
            state.finishes.push(kind);
        }
    }
}

pub(crate) struct LocalBody {
    pub(crate) inner: FullBody,
    pub(crate) _local: PhantomData<Rc<()>>,
}

impl Body for LocalBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) struct ScriptedTrailerBody {
    pub(crate) frames: VecDeque<Result<Frame<Bytes>, TrailerBodyErr>>,
    pub(crate) declared_hint: SizeHint,
}

#[derive(Debug)]
struct InnerForeignErr;

impl fmt::Display for InnerForeignErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("inner foreign cause")
    }
}

impl std::error::Error for InnerForeignErr {}

#[derive(Debug)]
struct OuterForeignErr(InnerForeignErr);

impl fmt::Display for OuterForeignErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outer foreign error")
    }
}

impl std::error::Error for OuterForeignErr {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

pub(crate) enum TrailerBodyErr {
    Aioduct(AioductError),
    Foreign,
}

impl Body for ScriptedTrailerBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(Ok(frame)) => Poll::Ready(Some(Ok(frame))),
            Some(Err(TrailerBodyErr::Aioduct(err))) => Poll::Ready(Some(Err(Box::new(err)))),
            Some(Err(TrailerBodyErr::Foreign)) => {
                Poll::Ready(Some(Err(Box::new(OuterForeignErr(InnerForeignErr)))))
            }
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        self.declared_hint
    }
}

pub(crate) struct OneShotSendBody {
    pub(crate) chunks: VecDeque<Bytes>,
    pub(crate) stalled: bool,
    pub(crate) woken: bool,
}

impl Body for OneShotSendBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.stalled && !self.woken {
            self.woken = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(self.chunks.pop_front().map(|b| Ok(Frame::data(b))))
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::new()
    }
}
