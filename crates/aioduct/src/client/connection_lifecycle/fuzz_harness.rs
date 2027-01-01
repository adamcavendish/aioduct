//! Deterministic fuzz harnesses for `client::connection_deadline`,
//! `client::connection_lifecycle::h1` (and `h1/local`), and
//! `client::connection_lifecycle` observation, recovery, and dispatch helpers.
//!
//! Uses self-contained virtual-clock runtimes (`FuzzSendRuntime`,
//! `FuzzLocalRuntime`) and synchronous in-memory Hyper HTTP/1.1 and HTTP/2 mock
//! transports — zero OS sockets, zero wall-clock sleeps, and zero
//! `unwrap`/`expect`/`panic`.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::uri::{Authority, Scheme};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty};

use super::{
    AutomaticHost, ConnectionSource, H2Recovery, HttpEngineCore, LocalH1Returns, PooledSendOutcome,
    SendH1Returns, observe_connection_acquired, observe_pool_lookup_result,
    observe_pool_lookup_start, observe_transport_retry, strip_automatic_host,
};
use crate::address_family::AddressFamily;
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::client::connection_deadline::ProxyStepResult;
use crate::client::replay::{ReplayReason, StaleReplayBudget};
use crate::client::request_replay::ReplayableRequestHead;
use crate::client::{
    AttemptTimeouts, BodyReplayability, DispatchDeadline, HttpEngineInner, RetryDispatch,
};
use crate::core::time::MonoTime;
use crate::decompress::AcceptEncoding;
use crate::error::{AioductError, HttpProtocolError, IoError, PeerOrigin};
use crate::h2c_probe::H2cProbeCache;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, AttemptObserver, ConnectionAcquisitionEvent, ConnectionAcquisitionPhase,
    ConnectionAcquisitionResource, ConnectionAssociation, EndpointIdentity, Interest,
    NoopConnectionObservation, Observer, PhaseSkipReason, PoolLookupResult, RequestInfo,
    RequestObservation, RequestObservationHandle, RetryReason,
};
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::redirect::RedirectPolicy;
use crate::response::{Response, ResponseBody};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::FirstByte;

const MAX_VIRTUAL_ELAPSED_NS: u64 = 1_000_000_000_000_000;
const MAX_DRAIN_ITERS: usize = 512;
const MAX_OPS: usize = 64;

// ── Deterministic virtual-clock runtime ──────────────────────────────────────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxLocalTask = Pin<Box<dyn Future<Output = ()>>>;

struct FuzzClockState {
    base: Instant,
    elapsed_ns: u64,
    next_timer_id: u64,
    timers: BTreeMap<(u64, u64), Waker>,
    never_timers: usize,
    send_tasks: VecDeque<BoxSendTask>,
    local_tasks: VecDeque<BoxLocalTask>,
    send_spawns: usize,
    local_spawns: usize,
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
            send_tasks: VecDeque::new(),
            local_tasks: VecDeque::new(),
            send_spawns: 0,
            local_spawns: 0,
        };
        let previous = FUZZ_CLOCK.with(|slot| slot.borrow_mut().replace(fresh));
        Self { previous }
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
                .map_or(0, |state| state.timers.len() + state.never_timers)
        })
    }

    fn pending_tasks(&self) -> usize {
        FUZZ_CLOCK.with(|slot| {
            slot.borrow()
                .as_ref()
                .map_or(0, |state| state.send_tasks.len() + state.local_tasks.len())
        })
    }

    fn send_spawns(&self) -> usize {
        FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.send_spawns))
    }

    fn local_spawns(&self) -> usize {
        FUZZ_CLOCK.with(|slot| slot.borrow().as_ref().map_or(0, |state| state.local_spawns))
    }

    fn poll_tasks_once(&self) {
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
                // Any newly spawned tasks remain queued behind existing pending tasks.
                let new_send = std::mem::take(&mut state.send_tasks);
                state.send_tasks = keep_send;
                state.send_tasks.extend(new_send);
                let new_local = std::mem::take(&mut state.local_tasks);
                state.local_tasks = keep_local;
                state.local_tasks.extend(new_local);
            }
        });
    }

    fn drain_tasks(&self) {
        for _ in 0..MAX_DRAIN_ITERS {
            let before = self.pending_tasks();
            if before == 0 {
                break;
            }
            self.poll_tasks_once();
            let after = self.pending_tasks();
            if after == before {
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

fn fuzz_now() -> Instant {
    FUZZ_CLOCK.with(|slot| {
        let borrow = slot.borrow();
        let Some(state) = borrow.as_ref() else {
            return Instant::now();
        };
        state
            .base
            .checked_add(Duration::from_nanos(state.elapsed_ns))
            .unwrap_or(state.base)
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

fn fuzz_sleep_until(deadline: Instant) -> FuzzSleep {
    fuzz_sleep(deadline.saturating_duration_since(fuzz_now()))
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

struct FuzzSendRuntime;

impl RuntimeCompletion for FuzzSendRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        fuzz_now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        fuzz_sleep_until(deadline)
    }

    fn block_on<F: Future>(_future: F) -> Result<F::Output, AioductError> {
        Err(AioductError::Unsupported(
            "fuzz runtime drives futures synchronously".to_owned(),
        ))
    }
}

impl RuntimePoll for FuzzSendRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_CLOCK.with(|slot| {
            if let Some(state) = slot.borrow_mut().as_mut() {
                state.send_spawns = state.send_spawns.saturating_add(1);
                state.send_tasks.push_back(Box::pin(future));
            }
        });
    }
}

struct FuzzLocalRuntime;

impl RuntimeCompletion for FuzzLocalRuntime {
    type Mode = LocalMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        fuzz_now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        fuzz_sleep(duration)
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        fuzz_sleep_until(deadline)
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
                state.local_spawns = state.local_spawns.saturating_add(1);
                state.local_tasks.push_back(Box::pin(future));
            }
        });
    }
}

// ── Synchronous in-memory Hyper H1 / H2 mock transports ──────────────────────

struct MockIoState {
    read_buf: VecDeque<u8>,
    read_eof: bool,
    closed: bool,
    read_waker: Option<Waker>,
}

#[derive(Clone)]
struct MockIo(Arc<Mutex<MockIoState>>);

impl MockIo {
    fn new(initial_read: &[u8]) -> Self {
        Self(Arc::new(Mutex::new(MockIoState {
            read_buf: initial_read.iter().copied().collect(),
            read_eof: false,
            closed: false,
            read_waker: None,
        })))
    }

    fn push_read(&self, bytes: &[u8]) {
        let waker = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.read_buf.extend(bytes);
            state.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn finish_read(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.read_eof = true;
            state.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn close(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            state.read_eof = true;
            state.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl hyper::rt::Read for MockIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Poll::Ready(Ok(()));
        }
        if state.read_buf.is_empty() {
            if state.read_eof {
                return Poll::Ready(Ok(()));
            }
            state.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let remaining = buf.remaining();
        let mut copied = 0usize;
        while copied < remaining {
            let Some(byte) = state.read_buf.pop_front() else {
                break;
            };
            buf.put_slice(&[byte]);
            copied += 1;
        }
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for MockIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mock transport closed",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct MockDriver {
    io: MockIo,
    conn: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl MockDriver {
    fn poll_step(&mut self) {
        if let Some(conn) = self.conn.as_mut() {
            let mut cx = Context::from_waker(Waker::noop());
            if conn.as_mut().poll(&mut cx).is_ready() {
                self.conn = None;
            }
        }
    }

    fn close(&mut self) {
        self.io.close();
        self.poll_step();
        self.conn = None;
    }
}

struct UploadControlState {
    finished: bool,
    waker: Option<Waker>,
}

#[derive(Clone)]
struct UploadControl(Arc<Mutex<UploadControlState>>);

impl UploadControl {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(UploadControlState {
            finished: false,
            waker: None,
        })))
    }

    fn finish(&self) {
        let waker = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.finished = true;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct GatedUploadBody(UploadControl);

impl Body for GatedUploadBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.finished {
            Poll::Ready(None)
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

const FUZZ_ENTROPY_SEED: u64 = 0xC044_11FE_0000_0001;

thread_local! {
    static FUZZ_RNG: std::cell::Cell<crate::core::entropy::SplitMix64> =
        const { std::cell::Cell::new(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)) };
}

fn fuzz_deterministic_random(dest: &mut [u8]) -> Result<(), AioductError> {
    FUZZ_RNG.with(|cell| {
        let mut rng = cell.get();
        rng.fill_bytes(dest);
        cell.set(rng);
    });
    Ok(())
}

fn empty_core<R: RuntimeCompletion, B: 'static>(no_reuse: bool) -> HttpEngineCore<B> {
    FUZZ_RNG.with(|cell| cell.set(crate::core::entropy::SplitMix64::new(FUZZ_ENTROPY_SEED)));
    let clock = crate::clock::LazyMonoClock::for_runtime::<R>();
    #[cfg(all(feature = "http3", feature = "rustls"))]
    let alt_svc_cache = crate::alt_svc::AltSvcCache::new_with_clock(clock.clone());
    HttpEngineCore {
        clock: clock.clone(),
        pool: ConnectionPool::from_lazy_clock(clock.clone()).without_reaper(),
        wall_now: R::system_time,
        fill_random: fuzz_deterministic_random,
        base_url: None,
        address_family: AddressFamily::default(),
        redirect_policy: RedirectPolicy::default(),
        timeout: None,
        connect_timeout: None,
        read_timeout: None,
        write_timeout: None,
        tcp_keepalive: None,
        tcp_keepalive_interval: None,
        tcp_keepalive_retries: None,
        local_address: None,
        #[cfg(target_os = "linux")]
        interface: None,
        #[cfg(unix)]
        unix_socket: None,
        https_only: false,
        https_service_binding: true,
        referer: false,
        no_connection_reuse: no_reuse,
        tcp_fast_open: false,
        accept_encoding: AcceptEncoding::default(),
        accept_encoding_header: None,
        default_headers: Arc::new(HeaderMap::new()),
        default_headers_with_accept_encoding: Arc::new(HeaderMap::new()),
        default_headers_has_framing: false,
        retry: None,
        cookie_jar: None,
        proxy: None,
        proxy_chain: None,
        client_side_load_balancing: false,
        resolver: None,
        auto_tune: None,
        http2: None,
        netrc: None,
        rate_limiter: None,
        bandwidth_limiter: None,
        digest_auth: None,
        message_signature: None,
        automatic_content_digest: false,
        cache: None,
        hsts: None,
        adaptive_h2c: false,
        h2c_probe_cache: H2cProbeCache::new_with_clock(clock),
        connection_coalescing: false,
        sensitive_headers: HashSet::new(),
        #[cfg(feature = "rustls")]
        tls: None,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        h3_enabled: false,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        prefer_h3: false,
        #[cfg(all(feature = "http3", feature = "rustls"))]
        alt_svc_cache,
    }
}

fn make_send_engine(no_reuse: bool) -> HttpEngineInner<FuzzSendRuntime, (), SendMode> {
    HttpEngineInner {
        core: empty_core::<FuzzSendRuntime, _>(no_reuse),
        discovery: None,
        h1_returns: SendH1Returns::default(),
        #[cfg(all(feature = "http3", feature = "rustls"))]
        h3_endpoint: None,
        connector: (),
        connection_observer: None,
        timing_precision: crate::observer::TimingPrecision::Coarse,
        #[cfg(feature = "tower")]
        tower_connector: None,
        _phantom: std::marker::PhantomData,
    }
}

fn make_local_engine(no_reuse: bool) -> HttpEngineInner<FuzzLocalRuntime, (), LocalMode> {
    HttpEngineInner {
        core: empty_core::<FuzzLocalRuntime, _>(no_reuse),
        discovery: None,
        h1_returns: LocalH1Returns::default(),
        #[cfg(all(feature = "http3", feature = "rustls"))]
        h3_endpoint: None,
        connector: (),
        connection_observer: None,
        timing_precision: crate::observer::TimingPrecision::Coarse,
        #[cfg(feature = "tower")]
        tower_connector: None,
        _phantom: std::marker::PhantomData,
    }
}

fn make_h1_conn<B: Body<Data = Bytes, Error = AioductError> + Unpin + Send + 'static>(
    created_at: MonoTime,
    with_task_group: bool,
    initial_read: &[u8],
) -> Option<(PooledConnection<B>, MockDriver, Option<TaskGroup>, MockIo)> {
    let io = MockIo::new(initial_read);
    let mut handshake = pin!(hyper::client::conn::http1::handshake::<_, B>(io.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok((sender, conn))) = handshake.as_mut().poll(&mut cx) else {
        return None;
    };
    let group = with_task_group.then(TaskGroup::default);
    let driver_fut: Pin<Box<dyn Future<Output = ()> + Send>> = match &group {
        Some(group) => Box::pin(group.track(async move {
            let _ = conn.await;
        })?),
        None => Box::pin(async move {
            let _ = conn.await;
        }),
    };
    let mut driver = MockDriver {
        io: io.clone(),
        conn: Some(driver_fut),
    };
    driver.poll_step();
    let mut pooled = PooledConnection::new_h1_with_observation(sender, None, created_at);
    pooled.task_group = group.clone();
    Some((pooled, driver, group, io))
}

struct LocalMockDriver {
    io: MockIo,
    conn: Option<Pin<Box<dyn Future<Output = ()>>>>,
}

impl LocalMockDriver {
    fn poll_step(&mut self) {
        if let Some(conn) = self.conn.as_mut() {
            let mut cx = Context::from_waker(Waker::noop());
            if conn.as_mut().poll(&mut cx).is_ready() {
                self.conn = None;
            }
        }
    }

    fn close(&mut self) {
        self.io.close();
        self.poll_step();
        self.conn = None;
    }
}

fn make_h1_local_pair(
    created_at: MonoTime,
    with_task_group: bool,
    initial_read: &[u8],
) -> Option<(
    PooledConnection<BoxBodyLocal>,
    LocalMockDriver,
    Option<TaskGroup>,
    MockIo,
)> {
    let io = MockIo::new(initial_read);
    let mut handshake = pin!(hyper::client::conn::http1::handshake::<_, BoxBodyLocal>(
        io.clone()
    ));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok((sender, conn))) = handshake.as_mut().poll(&mut cx) else {
        return None;
    };
    let group = with_task_group.then(TaskGroup::default);
    let driver_fut: Pin<Box<dyn Future<Output = ()>>> = match &group {
        Some(group) => Box::pin(group.track(async move {
            let _ = conn.await;
        })?),
        None => Box::pin(async move {
            let _ = conn.await;
        }),
    };
    let mut driver = LocalMockDriver {
        io: io.clone(),
        conn: Some(driver_fut),
    };
    driver.poll_step();
    let mut pooled = PooledConnection::new_h1_with_observation(sender, None, created_at);
    pooled.task_group = group.clone();
    Some((pooled, driver, group, io))
}

type H2ConnFixture = (PooledConnection<BoxBodySend>, MockDriver, Option<TaskGroup>);

fn make_h2_conn(created_at: MonoTime, with_task_group: bool) -> Option<H2ConnFixture> {
    // Empty server SETTINGS frame followed by SETTINGS ACK so the client
    // completes its synchronous preface exchange cleanly.
    const H2_INIT: [u8; 18] = [
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // SETTINGS
        0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, // SETTINGS ACK
    ];
    let io = MockIo::new(&H2_INIT);
    let (sender, conn) = crate::h2_transport::handshake_with_clock_instance::<
        _,
        _,
        crate::pool::H2Body<BoxBodySend>,
    >(
        crate::h2_transport::FnNowH2Clock::new(fuzz_now),
        io.clone(),
        crate::h2_proto::settings::LocalSettings::default(),
    );
    let group = with_task_group.then(TaskGroup::default);
    let driver_fut: Pin<Box<dyn Future<Output = ()> + Send>> = match &group {
        Some(group) => Box::pin(group.track(conn)?),
        None => Box::pin(conn),
    };
    let mut driver = MockDriver {
        io,
        conn: Some(driver_fut),
    };
    driver.poll_step();
    driver.poll_step();
    let mut pooled = PooledConnection::new_h2_with_observation(sender, None, created_at);
    pooled.task_group = group.clone();
    Some((pooled, driver, group))
}

fn gate_h1_send(
    conn: &mut PooledConnection<BoxBodySend>,
    driver: &mut MockDriver,
    io: &MockIo,
    response_head: &[u8],
) -> Option<(Response<ResponseBody<SendMode>>, UploadControl)> {
    let upload = UploadControl::new();
    let body: BoxBodySend = crate::body::box_send_body(GatedUploadBody(upload.clone()));
    let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(http::header::HOST, "example.com")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(body)
    else {
        return None;
    };
    let crate::pool::HttpConnection::H1(sender) = &mut conn.conn else {
        return None;
    };
    let mut send_fut = pin!(sender.send_request(req));
    let mut cx = Context::from_waker(Waker::noop());
    let _ = send_fut.as_mut().poll(&mut cx);
    driver.poll_step();
    io.push_read(response_head);
    for _ in 0..8 {
        driver.poll_step();
        if let Poll::Ready(Ok(resp)) = send_fut.as_mut().poll(&mut cx) {
            let Ok(uri) = "http://example.com/upload".parse::<Uri>() else {
                return None;
            };
            let resp = resp.map(ResponseBody::from_incoming);
            return Some((Response::new(resp, uri), upload));
        }
    }
    None
}

fn gate_h1_local(
    conn: &mut PooledConnection<BoxBodyLocal>,
    driver: &mut LocalMockDriver,
    io: &MockIo,
    response_head: &[u8],
) -> Option<(Response<ResponseBody<LocalMode>>, UploadControl)> {
    let upload = UploadControl::new();
    let body: BoxBodyLocal = Box::pin(GatedUploadBody(upload.clone()));
    let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(http::header::HOST, "example.com")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(body)
    else {
        return None;
    };
    let crate::pool::HttpConnection::H1(sender) = &mut conn.conn else {
        return None;
    };
    let mut send_fut = pin!(sender.send_request(req));
    let mut cx = Context::from_waker(Waker::noop());
    let _ = send_fut.as_mut().poll(&mut cx);
    driver.poll_step();
    io.push_read(response_head);
    for _ in 0..8 {
        driver.poll_step();
        if let Poll::Ready(Ok(resp)) = send_fut.as_mut().poll(&mut cx) {
            let Ok(uri) = "http://example.com/upload".parse::<Uri>() else {
                return None;
            };
            let resp = resp.map(ResponseBody::from_incoming);
            return Some((Response::new(resp, uri), upload));
        }
    }
    None
}

fn poll_ready_fut<F: Future>(future: F) -> Option<F::Output> {
    let mut fut = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Some(out),
        Poll::Pending => None,
    }
}

fn http_pool_key(host: &str) -> Option<PoolKey> {
    let authority: Authority = host.parse().ok()?;
    Some(PoolKey::new(Scheme::HTTP, authority))
}

fn assert_pool_empty<B: 'static>(pool: &ConnectionPool<B>, context: &str) {
    let stats = pool.snapshot();
    assert_eq!(stats.connections, 0, "{context}: leaked connections");
    assert_eq!(
        stats.reusable_connections, 0,
        "{context}: leaked reusable_connections"
    );
    assert_eq!(
        stats.in_flight_requests, 0,
        "{context}: leaked in_flight_requests"
    );
    assert_eq!(
        stats.draining_connections, 0,
        "{context}: leaked draining_connections"
    );
    assert_eq!(stats.waiters, 0, "{context}: leaked waiters");
}

// ── Track A: `client/connection_deadline.rs` ─────────────────────────────────

/// Duration selection covering zero, overflow-inducing `MAX`, and finite values.
#[derive(Clone, Copy, Debug)]
pub enum FuzzDurationSpec {
    /// No timeout configured (`None`).
    None,
    /// Zero duration (`Duration::ZERO`).
    Zero,
    /// Maximum representable duration (`Duration::MAX`).
    Max,
    /// Finite nanosecond duration.
    Nanos(u64),
}

impl FuzzDurationSpec {
    fn to_option(self) -> Option<Duration> {
        match self {
            Self::None => None,
            Self::Zero => Some(Duration::ZERO),
            Self::Max => Some(Duration::MAX),
            Self::Nanos(ns) => Some(Duration::from_nanos(ns)),
        }
    }
}

/// Scripted operation for Track A deadline state machines.
#[derive(Clone, Copy, Debug)]
pub enum FuzzDeadlineOp {
    /// Advance the virtual clock by `delta_ns`.
    AdvanceNanos(u64),
    /// Assert `check()`, `remaining()`, `timeout_error()`, and `with_earlier` ordering.
    CheckInvariants,
    /// Poll `before_dispatch` over a ready future and assert fail-closed expiry.
    PollBeforeDispatch {
        /// Which deadline to guard (`0` = request, `1` = recovery, `2` = acquisition, `3` = admission).
        target: u8,
        /// Optional pool-wait duration in ns when `target == 3`.
        pool_wait_ns: Option<u64>,
    },
    /// Drive `ConnectionDeadline::run` with a delayed or pending inner future.
    RunConnection {
        /// `None` = pending forever, `Some(ns)` = sleeps `ns` then returns `inner_err_kind`.
        inner_delay_ns: Option<u64>,
        /// `0` = `Ok(7)`, `1` = `Err(Timeout)`, `2` = `Err(ConnectTimeout)`, `3` = `Err(InvalidUrl)`.
        inner_outcome: u8,
    },
    /// Drive `ConnectionDeadline::run_proxy_step` with a delayed or pending inner future.
    RunProxyStep {
        /// `None` = pending forever, `Some(ns)` = sleeps `ns` then returns `inner_outcome`.
        inner_delay_ns: Option<u64>,
        /// `0` = `Ok(9)`, `1` = `Err(Timeout)`, `2` = `Err(InvalidUrl)`.
        inner_outcome: u8,
    },
    /// Prepare and finish a `FirstByte` upload signal (alternating `SendMode`/`LocalMode`).
    StartFirstByte {
        /// Whether to use `LocalMode` for `FirstByte::prepare_for_mode`.
        local_mode: bool,
        /// Duration for `FirstByte::with_clock`.
        duration: FuzzDurationSpec,
    },
    /// Clear the active `FirstByte` signal.
    ClearFirstByte,
    /// Call `ConnectionDeadline::end_pool_wait`.
    EndPoolWait,
    /// Start a new `ConnectionDeadline` from the current recovery deadline.
    RestartConnection,
}

fn finish_first_byte_send(first_byte: &FirstByte) {
    let body: BoxBodySend =
        crate::body::box_send_body(Empty::<Bytes>::new().map_err(|never| match never {}));
    if let Ok(req) = Request::builder().method(Method::POST).uri("/").body(body) {
        let mut prepared = first_byte.prepare_for_mode::<SendMode>(req);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(prepared.body_mut()).poll_frame(&mut cx);
    }
}

fn finish_first_byte_local(first_byte: &FirstByte) {
    let body: BoxBodyLocal = Box::pin(Empty::<Bytes>::new().map_err(|never| match never {}));
    if let Ok(req) = Request::builder().method(Method::POST).uri("/").body(body) {
        let mut prepared = first_byte.prepare_for_mode::<LocalMode>(req);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(prepared.body_mut()).poll_frame(&mut cx);
    }
}

fn saturating_deadline(start: MonoTime, dur: Option<Duration>) -> Option<MonoTime> {
    dur.map(|limit| start.saturating_add(limit))
}

/// Expected `(earliest_end, expected_timeout_error)` from racing `(end, err)` pairs in priority
/// order — strictly earlier replaces prior, ties keep prior (matching `with_earlier`).
fn fold_earlier(
    candidates: &[(Option<MonoTime>, AioductError)],
) -> (Option<MonoTime>, AioductError) {
    let mut best_end: Option<MonoTime> = None;
    let mut best_err = AioductError::Timeout;
    for (end_opt, err) in candidates {
        if let Some(end) = *end_opt
            && best_end.is_none_or(|current| end < current)
        {
            best_end = Some(end);
            best_err = err.clone();
        }
    }
    (best_end, best_err)
}

fn assert_deadline_matches(
    actual: DispatchDeadline,
    expected_end: Option<MonoTime>,
    expected_err: &AioductError,
    now: MonoTime,
    label: &str,
) {
    assert_eq!(actual.end(), expected_end, "{label}: end mismatch");
    if expected_end.is_some() {
        assert_eq!(
            &actual.timeout_error(),
            expected_err,
            "{label}: timeout_error mismatch"
        );
        assert_eq!(
            actual.connect_end(),
            expected_end.filter(|_| matches!(expected_err, AioductError::ConnectTimeout)),
            "{label}: connect_end mismatch"
        );
    } else {
        assert_eq!(actual.connect_end(), None, "{label}: unset connect_end");
    }
    let expired = expected_end.is_some_and(|end| now >= end);
    if expired {
        assert_eq!(
            actual.check(),
            Err(expected_err.clone()),
            "{label}: expired check() must fail with winning error"
        );
    } else {
        assert!(
            actual.check().is_ok(),
            "{label}: unexpired check() must pass"
        );
    }
}

/// Exercise `AttemptTimeouts`, `ConnectionDeadline`, and `DispatchDeadline` under
/// a deterministic virtual clock, including `Duration::ZERO`, `Duration::MAX`,
/// clock jumps, and racing request/first-byte/connect/pool-wait deadlines.
pub fn run_connection_deadline_sequence(
    connect: FuzzDurationSpec,
    total: FuzzDurationSpec,
    initial_first_byte: FuzzDurationSpec,
    ops: &[FuzzDeadlineOp],
) {
    let clock = ClockGuard::enter();
    let mono_clock = crate::clock::MonoClock::for_runtime::<FuzzSendRuntime>();
    let connect_dur = connect.to_option();
    let total_dur = total.to_option();
    let start = mono_clock.now();

    let timeouts = AttemptTimeouts::with_clock(mono_clock, connect_dur, total_dur);
    assert_eq!(timeouts.now(), start);

    let no_recovery = timeouts.no_recovery_deadline();
    assert_eq!(no_recovery.end(), None);
    assert_eq!(no_recovery.connect_end(), None);
    assert!(no_recovery.check().is_ok());

    let mut first_byte_opt = initial_first_byte
        .to_option()
        .map(|dur| FirstByte::with_clock(mono_clock, dur));
    let mut dial_started = mono_clock.now();
    let initial_recovery = timeouts.recovery_deadline(first_byte_opt.as_ref());
    let mut dial = timeouts.start_connection_for(initial_recovery);

    let request_end = saturating_deadline(start, total_dur);
    let mut active_recovery_base = if initial_recovery.end().is_some() {
        initial_recovery
    } else {
        timeouts.request_deadline()
    };

    for op in ops.iter().take(MAX_OPS) {
        let now = mono_clock.now();
        match *op {
            FuzzDeadlineOp::AdvanceNanos(delta_ns) => {
                // Keep advances bounded to avoid saturating the virtual clock instantly.
                clock.advance(delta_ns.min(100_000_000_000));
            }
            FuzzDeadlineOp::CheckInvariants => {
                let expected_req_rem = total_dur
                    .map(|limit| limit.saturating_sub(now.saturating_duration_since(start)));
                assert_eq!(timeouts.request_remaining(), expected_req_rem);

                let req_dl = timeouts.request_deadline();
                assert_deadline_matches(
                    req_dl,
                    request_end,
                    &AioductError::Timeout,
                    now,
                    "request_deadline",
                );

                // `request_timed_out` matches only `AioductError::Timeout` at zero remaining.
                let zero_rem = expected_req_rem == Some(Duration::ZERO);
                assert_eq!(timeouts.request_timed_out(&AioductError::Timeout), zero_rem);
                assert!(!timeouts.request_timed_out(&AioductError::ConnectTimeout));
                assert!(!timeouts.request_timed_out(&AioductError::ReadTimeout));
                assert!(!timeouts.request_timed_out(&AioductError::PoolWaitTimeout));

                let fb_end = first_byte_opt.as_ref().and_then(FirstByte::deadline);
                let rec_dl = timeouts.recovery_deadline(first_byte_opt.as_ref());
                let (exp_rec_end, exp_rec_err) = fold_earlier(&[
                    (request_end, AioductError::Timeout),
                    (fb_end, AioductError::ReadTimeout),
                ]);
                assert_deadline_matches(
                    rec_dl,
                    exp_rec_end,
                    &exp_rec_err,
                    now,
                    "recovery_deadline",
                );

                // `pool_wait_deadline` returns `None` for zero and preserves `Duration::MAX`.
                assert_eq!(dial.pool_wait_deadline(Duration::ZERO), None);
                assert_eq!(
                    dial.pool_wait_deadline(Duration::MAX),
                    Some(now.saturating_add(Duration::MAX))
                );

                let conn_end = saturating_deadline(dial_started, connect_dur);
                let (exp_acq_end, exp_acq_err) = fold_earlier(&[
                    (
                        active_recovery_base.end(),
                        active_recovery_base.timeout_error(),
                    ),
                    (conn_end, AioductError::ConnectTimeout),
                ]);
                let acq = dial.acquisition_deadline();
                assert_deadline_matches(
                    acq,
                    exp_acq_end,
                    &exp_acq_err,
                    now,
                    "acquisition_deadline",
                );

                let elapsed = now.saturating_duration_since(dial_started);
                match connect_dur {
                    None => assert_eq!(dial.remaining(), Ok(None)),
                    Some(limit) if elapsed >= limit => {
                        assert_eq!(dial.remaining(), Err(AioductError::ConnectTimeout));
                    }
                    Some(limit) => {
                        assert_eq!(dial.remaining(), Ok(Some(limit - elapsed)));
                    }
                }
            }
            FuzzDeadlineOp::PollBeforeDispatch {
                target,
                pool_wait_ns,
            } => {
                let dl = match target % 4 {
                    0 => timeouts.request_deadline(),
                    1 => timeouts.recovery_deadline(first_byte_opt.as_ref()),
                    2 => dial.acquisition_deadline(),
                    _ => {
                        let pool_end = pool_wait_ns
                            .map(Duration::from_nanos)
                            .and_then(|d| dial.pool_wait_deadline(d));
                        let adm = dial.admission_deadline(pool_end);
                        let (exp_end, exp_err) = fold_earlier(&[
                            (
                                dial.acquisition_deadline().end(),
                                dial.acquisition_deadline().timeout_error(),
                            ),
                            (pool_end, AioductError::PoolWaitTimeout),
                        ]);
                        assert_deadline_matches(adm, exp_end, &exp_err, now, "admission_deadline");
                        adm
                    }
                };
                let polled = Arc::new(AtomicBool::new(false));
                let polled_inner = Arc::clone(&polled);
                let result = poll_ready_fut(dl.before_dispatch(async move {
                    polled_inner.store(true, Ordering::SeqCst);
                    123u32
                }));
                if dl.end().is_some_and(|end| now >= end) {
                    assert_eq!(result, Some(Err(dl.timeout_error())));
                    assert!(
                        !polled.load(Ordering::SeqCst),
                        "expired before_dispatch must fail closed without polling inner future"
                    );
                } else {
                    assert_eq!(result, Some(Ok(123u32)));
                    assert!(polled.load(Ordering::SeqCst));
                }
            }
            FuzzDeadlineOp::RunConnection {
                inner_delay_ns,
                inner_outcome,
            } => {
                let acq = dial.acquisition_deadline();
                let delay = inner_delay_ns.map(|ns| Duration::from_nanos(ns.min(5_000_000_000)));
                let outcome = {
                    let mut fut = pin!(dial.run::<FuzzSendRuntime, _, u32>(async move {
                        match delay {
                            Some(d) => FuzzSendRuntime::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                        match inner_outcome % 4 {
                            0 => Ok(7u32),
                            1 => Err(AioductError::Timeout),
                            2 => Err(AioductError::ConnectTimeout),
                            _ => Err(AioductError::InvalidUrl("inner".to_owned())),
                        }
                    }));
                    let mut cx = Context::from_waker(Waker::noop());
                    let mut out = None;
                    for _ in 0..4 {
                        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                            out = Some(res);
                            break;
                        }
                        // Step virtual clock to either inner delay or outer expiry.
                        let step_ns = delay
                            .and_then(|d| u64::try_from(d.as_nanos()).ok())
                            .unwrap_or(5_000_000_000)
                            .min(5_000_000_000);
                        let acq_rem = acq.end().and_then(|end| {
                            u64::try_from(
                                end.saturating_duration_since(mono_clock.now()).as_nanos(),
                            )
                            .ok()
                        });
                        let jump = match (delay, acq_rem) {
                            (None, Some(rem)) => rem,
                            (Some(_), Some(rem)) => rem.min(step_ns),
                            _ => step_ns,
                        };
                        if jump == 0 {
                            break;
                        }
                        clock.advance(jump);
                    }
                    out
                };
                assert_eq!(
                    clock.pending_timers(),
                    0,
                    "ConnectionDeadline::run must leak zero timers"
                );
                if let Some(res) = outcome {
                    if acq.end().is_some_and(|end| now >= end) {
                        assert_eq!(res, Err(acq.timeout_error()));
                    } else if let Err(err) = res
                        && err.is_timeout()
                        && acq.end().is_some_and(|end| mono_clock.now() >= end)
                    {
                        assert_eq!(err, acq.timeout_error());
                    }
                }
            }
            FuzzDeadlineOp::RunProxyStep {
                inner_delay_ns,
                inner_outcome,
            } => {
                let acq = dial.acquisition_deadline();
                let delay = inner_delay_ns.map(|ns| Duration::from_nanos(ns.min(5_000_000_000)));
                let step_out = {
                    let mut fut = pin!(
                        dial.run_proxy_step::<FuzzSendRuntime, _, u32, AioductError>(async move {
                            match delay {
                                Some(d) => FuzzSendRuntime::sleep(d).await,
                                None => std::future::pending::<()>().await,
                            }
                            match inner_outcome % 3 {
                                0 => Ok(9u32),
                                1 => Err(AioductError::Timeout),
                                _ => Err(AioductError::InvalidUrl("proxy".to_owned())),
                            }
                        })
                    );
                    let mut cx = Context::from_waker(Waker::noop());
                    let mut out = None;
                    for _ in 0..4 {
                        if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                            out = Some(res);
                            break;
                        }
                        let acq_rem = acq.end().and_then(|end| {
                            u64::try_from(
                                end.saturating_duration_since(mono_clock.now()).as_nanos(),
                            )
                            .ok()
                        });
                        let jump = acq_rem.unwrap_or(1_000_000).min(5_000_000_000);
                        if jump == 0 {
                            break;
                        }
                        clock.advance(jump);
                    }
                    out
                };
                assert_eq!(
                    clock.pending_timers(),
                    0,
                    "ConnectionDeadline::run_proxy_step must leak zero timers"
                );
                if let Some(res) = step_out {
                    match res {
                        ProxyStepResult::Ready(Ok(val)) => assert_eq!(val, 9u32),
                        ProxyStepResult::Ready(Err(err)) => {
                            assert!(matches!(
                                err,
                                AioductError::Timeout | AioductError::InvalidUrl(_)
                            ));
                        }
                        ProxyStepResult::DeadlineExpired(err) => {
                            assert!(err.is_timeout());
                            if acq.end().is_some_and(|end| now >= end) {
                                assert_eq!(err, acq.timeout_error());
                            }
                        }
                    }
                }
            }
            FuzzDeadlineOp::StartFirstByte {
                local_mode,
                duration,
            } => {
                if let Some(dur) = duration.to_option() {
                    let fb = FirstByte::with_clock(mono_clock, dur);
                    if local_mode {
                        finish_first_byte_local(&fb);
                    } else {
                        finish_first_byte_send(&fb);
                    }
                    let expected_end = saturating_deadline(mono_clock.now(), Some(dur));
                    assert_eq!(fb.deadline(), expected_end);
                    first_byte_opt = Some(fb);
                } else {
                    first_byte_opt = None;
                }
            }
            FuzzDeadlineOp::ClearFirstByte => {
                if let Some(fb) = first_byte_opt.as_ref() {
                    fb.clear();
                    assert_eq!(fb.deadline(), None);
                }
            }
            FuzzDeadlineOp::EndPoolWait => {
                dial.end_pool_wait();
            }
            FuzzDeadlineOp::RestartConnection => {
                dial_started = mono_clock.now();
                let recovery = timeouts.recovery_deadline(first_byte_opt.as_ref());
                dial = timeouts.start_connection_for(recovery);
                active_recovery_base = if recovery.end().is_some() {
                    recovery
                } else {
                    timeouts.request_deadline()
                };
            }
        }
    }

    drop(first_byte_opt);
    assert_eq!(clock.pending_timers(), 0);
}

// ── Track B: `client/connection_lifecycle/h1.rs` & `h1/local.rs` ─────────────

/// Scripted frame yielded by the mock response body inside `H1Body`.
#[derive(Clone, Debug)]
pub enum FuzzH1Frame {
    /// Data frame carrying arbitrary bytes (including empty).
    Data(Vec<u8>),
    /// Trailers frame carrying header key/value pairs.
    Trailers(Vec<(String, String)>),
    /// Returns `Poll::Pending` once before advancing.
    PendingOnce,
    /// Returns `Err(AioductError::BodyStream { .. })`.
    Error,
}

/// How the H1 connection is configured before `finish_response`.
#[derive(Clone, Copy, Debug)]
pub enum FuzzH1ConnMode {
    /// Idle H1 sender reporting `is_ready() == true`.
    Ready,
    /// H1 sender with an in-flight streaming upload (`is_ready() == false` until released).
    GatedUpload,
    /// H1 sender with `conn.h1_request_close = true` (RFC 9112 §9.6).
    RequestClose,
    /// H1 sender with response `Connection: close` (RFC 9112 §9.6).
    ResponseClose,
    /// Engine configured with `no_connection_reuse = true`.
    NoConnectionReuse,
    /// `101 Switching Protocols` handoff response.
    UpgradeHandoff,
}

/// Action performed against `H1Body` and its mock driver.
#[derive(Clone, Copy, Debug)]
pub enum FuzzH1PollOp {
    /// Poll `H1Body::poll_frame` once.
    PollBody,
    /// Complete the gated upload body and step the Hyper driver.
    ReleaseUpload,
    /// Step the Hyper driver without releasing the upload.
    StepDriver,
    /// Close the underlying mock I/O transport.
    CloseTransport,
    /// Close the connection's `TaskGroup`.
    CloseTaskGroup,
    /// Poll any spawned deferred return workers.
    DrainWorkers,
    /// Drop the `H1Body` early (or while awaiting readiness).
    DropBody,
}

struct MockResponseBody {
    frames: VecDeque<FuzzH1Frame>,
    pending_returned: bool,
    emitted_error: bool,
    report_end_after_last: bool,
    hint_lower: u64,
    hint_upper: Option<u64>,
    sent_bytes: u64,
    completed: Arc<AtomicBool>,
}

impl MockResponseBody {
    fn new(
        frames: &[FuzzH1Frame],
        report_end_after_last: bool,
        hint_lower: u64,
        hint_upper: Option<u64>,
        completed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            frames: frames.iter().cloned().collect(),
            pending_returned: false,
            emitted_error: false,
            report_end_after_last,
            hint_lower,
            hint_upper,
            sent_bytes: 0,
            completed,
        }
    }
}

impl Body for MockResponseBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.emitted_error {
            return Poll::Ready(None);
        }
        loop {
            let Some(front) = self.frames.front() else {
                self.completed.store(true, Ordering::Release);
                return Poll::Ready(None);
            };
            if matches!(front, FuzzH1Frame::PendingOnce) {
                if !self.pending_returned {
                    self.pending_returned = true;
                    return Poll::Pending;
                }
                self.pending_returned = false;
                let _ = self.frames.pop_front();
                continue;
            }
            self.pending_returned = false;
            return match self.frames.pop_front() {
                Some(FuzzH1Frame::Data(data)) => {
                    self.sent_bytes = self.sent_bytes.saturating_add(data.len() as u64);
                    if self.report_end_after_last && self.frames.is_empty() {
                        self.completed.store(true, Ordering::Release);
                    }
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(data)))))
                }
                Some(FuzzH1Frame::Trailers(pairs)) => {
                    let mut map = HeaderMap::new();
                    for (name, value) in pairs {
                        if let (Ok(k), Ok(v)) = (
                            HeaderName::from_bytes(name.as_bytes()),
                            HeaderValue::from_str(&value),
                        ) {
                            map.append(k, v);
                        }
                    }
                    self.completed.store(true, Ordering::Release);
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                Some(FuzzH1Frame::PendingOnce) => continue,
                Some(FuzzH1Frame::Error) => {
                    self.emitted_error = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "fuzz body error".to_owned(),
                    })))
                }
                None => {
                    self.completed.store(true, Ordering::Release);
                    Poll::Ready(None)
                }
            };
        }
    }

    fn is_end_stream(&self) -> bool {
        self.report_end_after_last && self.frames.is_empty() && !self.emitted_error
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.hint_lower.saturating_sub(self.sent_bytes));
        if let Some(upper) = self.hint_upper {
            hint.set_upper(upper.saturating_sub(self.sent_bytes));
        }
        hint
    }
}

fn expected_headers_from_frames(frames: &[FuzzH1Frame]) -> (Vec<u8>, Vec<HeaderMap>, bool) {
    let mut data = Vec::new();
    let mut trailers = Vec::new();
    let mut saw_trailer_boundary = false;
    for frame in frames {
        match frame {
            FuzzH1Frame::Data(bytes) => {
                if !saw_trailer_boundary {
                    data.extend_from_slice(bytes);
                }
            }
            FuzzH1Frame::Trailers(pairs) => {
                let mut map = HeaderMap::new();
                for (name, value) in pairs {
                    if let (Ok(k), Ok(v)) = (
                        HeaderName::from_bytes(name.as_bytes()),
                        HeaderValue::from_str(value),
                    ) {
                        map.append(k, v);
                    }
                }
                trailers.push(map);
                // Per RFC 9112 §7.1.2, trailers terminate an HTTP/1.1 message body;
                // `H1Body` enters `AwaitingReady` on the first trailer frame and
                // returns EOF `None` once the driver is ready without polling further.
                saw_trailer_boundary = true;
            }
            FuzzH1Frame::PendingOnce => {}
            FuzzH1Frame::Error => break,
        }
    }
    (data, trailers, saw_trailer_boundary)
}

fn build_response_head(conn_mode: FuzzH1ConnMode) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    let status = match conn_mode {
        FuzzH1ConnMode::ResponseClose => {
            headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
            StatusCode::OK
        }
        FuzzH1ConnMode::UpgradeHandoff => {
            headers.insert(
                http::header::CONNECTION,
                HeaderValue::from_static("upgrade"),
            );
            headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
            StatusCode::SWITCHING_PROTOCOLS
        }
        _ => {
            headers.insert(
                http::header::CONNECTION,
                HeaderValue::from_static("keep-alive"),
            );
            StatusCode::OK
        }
    };
    (status, headers)
}

#[allow(clippy::too_many_arguments)]
fn poll_h1_body_sequence_inner<M: ExecutionMode>(
    body: ResponseBody<M>,
    expected_data: &[u8],
    expected_trailers: &[HeaderMap],
    has_trailer_boundary: bool,
    expected_initial_hint: (u64, Option<u64>),
    ops: &[FuzzH1PollOp],
    upload: Option<UploadControl>,
    mut driver_op: impl FnMut(bool),
    group: Option<&TaskGroup>,
    clock: &ClockGuard,
) -> (bool, bool, bool, bool, bool, bool) {
    let mut saw_error = false;
    let mut saw_error_before_complete = false;
    let mut saw_eof = false;
    let mut saw_trailer = false;
    let mut saw_end_stream_after_frame = false;
    let mut dropped_early = false;
    let mut transport_closed = false;
    let mut group_closed_by_op = false;
    let mut got_data = Vec::new();
    let mut got_trailers = Vec::new();

    if !body.is_end_stream() {
        let initial_hint = body.size_hint();
        assert_eq!(initial_hint.lower(), expected_initial_hint.0);
        assert_eq!(initial_hint.upper(), expected_initial_hint.1);
    }

    let mut body_slot = Some(body);
    let mut cx = Context::from_waker(Waker::noop());

    for op in ops.iter().take(MAX_OPS) {
        match *op {
            FuzzH1PollOp::PollBody => {
                if let Some(body) = body_slot.as_mut()
                    && !saw_eof
                {
                    match Pin::new(&mut *body).poll_frame(&mut cx) {
                        Poll::Ready(Some(Ok(frame))) => {
                            match frame.into_data() {
                                Ok(bytes) => got_data.extend_from_slice(&bytes),
                                Err(frame) => {
                                    if let Ok(tr) = frame.into_trailers() {
                                        saw_trailer = true;
                                        got_trailers.push(tr);
                                    }
                                }
                            }
                            if body.is_end_stream() {
                                saw_end_stream_after_frame = true;
                            }
                        }
                        Poll::Ready(Some(Err(_))) => {
                            saw_error = true;
                            if !saw_trailer && !saw_end_stream_after_frame {
                                saw_error_before_complete = true;
                            }
                        }
                        Poll::Ready(None) => {
                            saw_eof = true;
                        }
                        Poll::Pending => {}
                    }
                }
            }
            FuzzH1PollOp::ReleaseUpload => {
                if let Some(ctrl) = upload.as_ref() {
                    ctrl.finish();
                }
                driver_op(false);
            }
            FuzzH1PollOp::StepDriver => {
                driver_op(false);
            }
            FuzzH1PollOp::CloseTransport => {
                driver_op(true);
                transport_closed = true;
            }
            FuzzH1PollOp::CloseTaskGroup => {
                if let Some(g) = group {
                    g.close();
                    group_closed_by_op = true;
                }
            }
            FuzzH1PollOp::DrainWorkers => {
                clock.drain_tasks();
            }
            FuzzH1PollOp::DropBody => {
                if body_slot.take().is_some() && !saw_eof && !saw_error {
                    dropped_early = true;
                }
            }
        }
    }

    if body_slot.is_some() {
        let mut guard = 0usize;
        while !saw_eof && !saw_error && guard < 32 {
            guard += 1;
            let Some(body) = body_slot.as_mut() else {
                break;
            };
            match Pin::new(&mut *body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    match frame.into_data() {
                        Ok(bytes) => got_data.extend_from_slice(&bytes),
                        Err(frame) => {
                            if let Ok(tr) = frame.into_trailers() {
                                saw_trailer = true;
                                got_trailers.push(tr);
                            }
                        }
                    }
                    if body.is_end_stream() {
                        saw_end_stream_after_frame = true;
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    saw_error = true;
                    if !saw_trailer && !saw_end_stream_after_frame {
                        saw_error_before_complete = true;
                    }
                }
                Poll::Ready(None) => {
                    saw_eof = true;
                }
                Poll::Pending => {
                    if let Some(ctrl) = upload.as_ref() {
                        ctrl.finish();
                    }
                    driver_op(false);
                    clock.poll_tasks_once();
                }
            }
        }
        if !saw_eof && !saw_error {
            dropped_early = true;
        }
        body_slot.take();
    }

    // When a mock body violates RFC 9112 §7.1.2 by appending frames after a
    // trailer, `H1Body` stops at the trailer only when entering `AwaitingReady`;
    // otherwise it forwards frames unchanged. Assert strict byte equality for
    // valid trailer-terminated streams and verify the pre-trailer prefix always.
    if !has_trailer_boundary {
        assert!(
            got_data.len() <= expected_data.len() && expected_data.starts_with(&got_data),
            "H1Body corrupted response DATA bytes"
        );
        assert!(
            got_trailers.len() <= expected_trailers.len()
                && expected_trailers.starts_with(&got_trailers),
            "H1Body corrupted response trailers"
        );
        if saw_eof && !saw_error {
            assert_eq!(
                got_data.as_slice(),
                expected_data,
                "completed H1Body must deliver all DATA bytes"
            );
            assert_eq!(
                got_trailers.as_slice(),
                expected_trailers,
                "completed H1Body must deliver all trailers"
            );
        }
    } else if saw_eof && !saw_error {
        assert!(
            got_data.starts_with(expected_data),
            "H1Body corrupted pre-trailer DATA bytes"
        );
        assert!(
            !got_trailers.is_empty() && got_trailers[0] == expected_trailers[0],
            "H1Body corrupted terminating trailer frame"
        );
    }

    let body_completed_cleanly = saw_eof || saw_trailer || saw_end_stream_after_frame;
    (
        saw_eof,
        saw_error_before_complete,
        dropped_early,
        body_completed_cleanly,
        transport_closed,
        group_closed_by_op,
    )
}

/// Exercise `H1Body` / `H1Terminal`, `wait_for_ready_on_eof`, `SendH1Returns` /
/// `LocalH1Returns`, `CloseOnDrop`, and `ConnectionPool` checkin/accounting across
/// arbitrary frame sequences, poll interleavings, and early drops.
#[allow(clippy::too_many_arguments)]
pub fn run_h1_body_lifecycle_sequence(
    local_mode: bool,
    conn_mode: FuzzH1ConnMode,
    wait_for_ready_on_eof: bool,
    report_end_after_last: bool,
    hint_lower: u64,
    hint_upper: Option<u64>,
    frames: &[FuzzH1Frame],
    ops: &[FuzzH1PollOp],
) {
    let clock = ClockGuard::enter();
    let Some(key) = http_pool_key("example.com:80") else {
        return;
    };
    let no_reuse = matches!(conn_mode, FuzzH1ConnMode::NoConnectionReuse);
    let (status, headers) = build_response_head(conn_mode);
    let (expected_data, expected_trailers, has_trailer_boundary) =
        expected_headers_from_frames(frames);
    let expected_hint = (hint_lower, hint_upper);
    let response_head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
    let method = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
        Method::POST
    } else {
        Method::GET
    };
    let Ok(uri) = "http://example.com/test".parse::<Uri>() else {
        return;
    };

    if local_mode {
        let engine = make_local_engine(no_reuse);
        let Some((mut conn, mut driver, group, io)) =
            make_h1_local_pair(engine.core.pool.now(), true, &[])
        else {
            return;
        };
        if matches!(conn_mode, FuzzH1ConnMode::RequestClose) {
            conn.h1_request_close = true;
        }
        let upload = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
            let Some((_, ctrl)) = gate_h1_local(&mut conn, &mut driver, &io, response_head) else {
                driver.close();
                return;
            };
            Some(ctrl)
        } else {
            None
        };
        let inner_completed = Arc::new(AtomicBool::new(false));
        let body: BoxBodyLocal = Box::pin(MockResponseBody::new(
            frames,
            report_end_after_last,
            hint_lower,
            hint_upper,
            Arc::clone(&inner_completed),
        ));
        let mut builder = http::Response::builder().status(status);
        for (k, v) in &headers {
            builder = builder.header(k, v);
        }
        let Ok(raw_resp) = builder.body(ResponseBody::<LocalMode>::from_boxed(body)) else {
            driver.close();
            return;
        };
        let resp = Response::new(raw_resp, uri);
        let Some(finished) = poll_ready_fut(engine.finish_response(
            key.clone(),
            conn,
            resp,
            &method,
            wait_for_ready_on_eof,
        )) else {
            driver.close();
            return;
        };
        let (
            saw_eof,
            saw_error,
            dropped_early,
            body_completed_cleanly,
            transport_closed,
            group_closed_by_op,
        ) = poll_h1_body_sequence_inner(
            finished.into_body(),
            &expected_data,
            &expected_trailers,
            has_trailer_boundary,
            expected_hint,
            ops,
            upload.clone(),
            |close| {
                if close {
                    driver.close();
                } else {
                    driver.poll_step();
                }
            },
            group.as_ref(),
            &clock,
        );
        if let Some(ctrl) = upload {
            ctrl.finish();
        }
        driver.poll_step();
        clock.drain_tasks();

        let must_not_reuse = matches!(
            conn_mode,
            FuzzH1ConnMode::RequestClose
                | FuzzH1ConnMode::ResponseClose
                | FuzzH1ConnMode::NoConnectionReuse
                | FuzzH1ConnMode::UpgradeHandoff
        );
        let body_completed_cleanly =
            body_completed_cleanly || inner_completed.load(Ordering::Acquire);
        let initially_empty = report_end_after_last && frames.is_empty();
        if must_not_reuse
            || saw_error
            || (dropped_early && !body_completed_cleanly && !initially_empty)
        {
            assert!(
                engine.core.pool.checkout(&key).is_none(),
                "non-reusable, errored, or abandoned local H1 connection must never return to pool (mode={conn_mode:?}, wait_ready={wait_for_ready_on_eof}, report_end={report_end_after_last}, saw_eof={saw_eof}, saw_error={saw_error}, dropped_early={dropped_early}, completed={body_completed_cleanly}, initially_empty={initially_empty})"
            );
        }
        if dropped_early
            && !saw_eof
            && !body_completed_cleanly
            && !initially_empty
            && !matches!(conn_mode, FuzzH1ConnMode::UpgradeHandoff)
            && let Some(g) = &group
        {
            assert!(
                g.is_closing(),
                "abandoned local H1 body must arm CloseOnDrop"
            );
        }
        let _ = (transport_closed, group_closed_by_op);
        if let Some(checked) = engine.core.pool.checkout(&key) {
            drop(checked);
        }
        assert_pool_empty(&engine.core.pool, "local H1 teardown");
        assert!(clock.local_spawns() <= 2);
        drop(engine);
        driver.close();
        clock.drain_tasks();
        assert_eq!(clock.pending_tasks(), 0, "local H1 tasks leaked");
        assert_eq!(clock.pending_timers(), 0, "local H1 timers leaked");
    } else {
        let engine = make_send_engine(no_reuse);
        let Some((mut conn, mut driver, group, io)) =
            make_h1_conn::<BoxBodySend>(engine.core.pool.now(), true, &[])
        else {
            return;
        };
        if matches!(conn_mode, FuzzH1ConnMode::RequestClose) {
            conn.h1_request_close = true;
        }
        let upload = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
            let Some((_, ctrl)) = gate_h1_send(&mut conn, &mut driver, &io, response_head) else {
                driver.close();
                return;
            };
            Some(ctrl)
        } else {
            None
        };
        let inner_completed = Arc::new(AtomicBool::new(false));
        let body: BoxBodySend = crate::body::box_send_body(MockResponseBody::new(
            frames,
            report_end_after_last,
            hint_lower,
            hint_upper,
            Arc::clone(&inner_completed),
        ));
        let mut builder = http::Response::builder().status(status);
        for (k, v) in &headers {
            builder = builder.header(k, v);
        }
        let Ok(raw_resp) = builder.body(ResponseBody::<SendMode>::from_boxed(body)) else {
            driver.close();
            return;
        };
        let resp = Response::new(raw_resp, uri);
        let Some(finished) = poll_ready_fut(engine.finish_response(
            key.clone(),
            conn,
            resp,
            &method,
            wait_for_ready_on_eof,
        )) else {
            driver.close();
            return;
        };
        let (
            saw_eof,
            saw_error,
            dropped_early,
            body_completed_cleanly,
            transport_closed,
            group_closed_by_op,
        ) = poll_h1_body_sequence_inner(
            finished.into_body(),
            &expected_data,
            &expected_trailers,
            has_trailer_boundary,
            expected_hint,
            ops,
            upload.clone(),
            |close| {
                if close {
                    driver.close();
                } else {
                    driver.poll_step();
                }
            },
            group.as_ref(),
            &clock,
        );
        if let Some(ctrl) = upload {
            ctrl.finish();
        }
        driver.poll_step();
        clock.drain_tasks();

        let must_not_reuse = matches!(
            conn_mode,
            FuzzH1ConnMode::RequestClose
                | FuzzH1ConnMode::ResponseClose
                | FuzzH1ConnMode::NoConnectionReuse
                | FuzzH1ConnMode::UpgradeHandoff
        );
        let body_completed_cleanly =
            body_completed_cleanly || inner_completed.load(Ordering::Acquire);
        let initially_empty = report_end_after_last && frames.is_empty();
        if must_not_reuse
            || saw_error
            || (dropped_early && !body_completed_cleanly && !initially_empty)
        {
            assert!(
                engine.core.pool.checkout(&key).is_none(),
                "non-reusable, errored, or abandoned send H1 connection must never return to pool (mode={conn_mode:?}, wait_ready={wait_for_ready_on_eof}, report_end={report_end_after_last}, saw_eof={saw_eof}, saw_error={saw_error}, dropped_early={dropped_early}, completed={body_completed_cleanly}, initially_empty={initially_empty})"
            );
        }
        if dropped_early
            && !saw_eof
            && !body_completed_cleanly
            && !initially_empty
            && !matches!(conn_mode, FuzzH1ConnMode::UpgradeHandoff)
            && let Some(g) = &group
        {
            assert!(
                g.is_closing(),
                "abandoned send H1 body must arm CloseOnDrop"
            );
        }
        let _ = (transport_closed, group_closed_by_op);
        if let Some(checked) = engine.core.pool.checkout(&key) {
            drop(checked);
        }
        assert_pool_empty(&engine.core.pool, "send H1 teardown");
        assert!(clock.send_spawns() <= 2);
        drop(engine);
        driver.close();
        clock.drain_tasks();
        assert_eq!(clock.pending_tasks(), 0, "send H1 tasks leaked");
        assert_eq!(clock.pending_timers(), 0, "send H1 timers leaked");
    }
}

/// Exercise `H1Body` wrapping real Hyper `Incoming` wire responses (keep-alive,
/// chunked, `Connection: close`, truncated) with gated streaming uploads.
pub fn run_h1_wire_lifecycle_scenario(
    response_kind: u8,
    wait_for_ready_on_eof: bool,
    drop_after_first_frame: bool,
    release_upload_before_eof: bool,
    payload: &[u8],
) {
    let clock = ClockGuard::enter();
    let Some(key) = http_pool_key("example.com:80") else {
        return;
    };
    let bounded = &payload[..payload.len().min(64)];
    let (wire, expect_reusable, expect_truncated) = match response_kind % 4 {
        0 => {
            // Content-Length keep-alive
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                bounded.len()
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, true, false)
        }
        1 => {
            // Chunked keep-alive with optional trailer
            let mut buf =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                    .to_vec();
            if !bounded.is_empty() {
                buf.extend_from_slice(format!("{:x}\r\n", bounded.len()).as_bytes());
                buf.extend_from_slice(bounded);
                buf.extend_from_slice(b"\r\n");
            }
            buf.extend_from_slice(b"0\r\nx-fuzz: ok\r\n\r\n");
            (buf, true, false)
        }
        2 => {
            // Connection: close
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bounded.len()
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, false, false)
        }
        _ => {
            // Truncated Content-Length body (error on EOF)
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                bounded.len().saturating_add(16)
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, false, true)
        }
    };

    let engine = make_send_engine(false);
    let Some((mut conn, mut driver, group, io)) =
        make_h1_conn::<BoxBodySend>(engine.core.pool.now(), true, &[])
    else {
        return;
    };
    let Some((resp, upload)) = gate_h1_send(&mut conn, &mut driver, &io, &wire) else {
        driver.close();
        return;
    };
    if expect_truncated {
        io.finish_read();
    }
    let Some(finished) = poll_ready_fut(engine.finish_response(
        key.clone(),
        conn,
        resp,
        &Method::POST,
        wait_for_ready_on_eof,
    )) else {
        driver.close();
        return;
    };

    let mut body = finished.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let mut collected = Vec::new();
    let mut saw_error = false;
    let mut saw_eof = false;
    let mut saw_first = false;

    for _ in 0..32 {
        driver.poll_step();
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    collected.extend_from_slice(&data);
                }
                saw_first = true;
                if drop_after_first_frame {
                    break;
                }
            }
            Poll::Ready(Some(Err(_))) => {
                saw_error = true;
                break;
            }
            Poll::Ready(None) => {
                saw_eof = true;
                break;
            }
            Poll::Pending => {
                if release_upload_before_eof {
                    upload.finish();
                    driver.poll_step();
                } else {
                    break;
                }
            }
        }
    }

    if saw_first && drop_after_first_frame && !saw_eof && !saw_error {
        drop(body);
        if let Some(g) = &group {
            // If a non-empty response body was dropped before EOF, CloseOnDrop fires
            // unless Hyper had already flagged `is_end_stream()` on the single frame.
            let _ = g.is_closing();
        }
    } else {
        drop(body);
    }

    upload.finish();
    driver.poll_step();
    clock.drain_tasks();

    if saw_eof && !saw_error && !expect_truncated {
        assert_eq!(collected.as_slice(), bounded);
    }
    if expect_truncated || saw_error {
        assert!(
            engine.core.pool.checkout(&key).is_none(),
            "truncated/errored wire H1 connection must never return to pool"
        );
    } else if !expect_reusable {
        assert!(
            engine.core.pool.checkout(&key).is_none(),
            "Connection: close wire H1 connection must never return to pool"
        );
    }
    if let Some(checked) = engine.core.pool.checkout(&key) {
        drop(checked);
    }
    assert_pool_empty(&engine.core.pool, "wire H1 teardown");
    drop(engine);
    driver.close();
    clock.drain_tasks();
    assert_eq!(clock.pending_tasks(), 0, "wire H1 tasks leaked");
    assert_eq!(clock.pending_timers(), 0, "wire H1 timers leaked");
}

// ── Track C: `client/connection_lifecycle.rs` observation & recovery helpers ─

/// Error category exercised by Track C recovery and classification checks.
#[derive(Clone, Copy, Debug)]
pub enum FuzzLifecycleErrorKind {
    /// `IoError(ConnectionReset)`.
    ConnectionReset,
    /// `IoError(BrokenPipe)`.
    BrokenPipe,
    /// `IoError(ConnectionAborted)`.
    ConnectionAborted,
    /// `IoError(TimedOut)` (non-stale).
    IoTimedOut,
    /// `AioductError::Timeout`.
    Timeout,
    /// `HttpProtocolError::H2RemoteGoaway`.
    H2Goaway,
    /// `HttpProtocolError::H2RefusedStream`.
    H2Refused,
    /// `AioductError::Status(NOT_FOUND)`.
    Status404,
}

impl FuzzLifecycleErrorKind {
    fn to_error(self) -> AioductError {
        match self {
            Self::ConnectionReset => {
                AioductError::Io(IoError::new(io::ErrorKind::ConnectionReset, "reset"))
            }
            Self::BrokenPipe => AioductError::Io(IoError::new(io::ErrorKind::BrokenPipe, "pipe")),
            Self::ConnectionAborted => {
                AioductError::Io(IoError::new(io::ErrorKind::ConnectionAborted, "aborted"))
            }
            Self::IoTimedOut => {
                AioductError::Io(IoError::new(io::ErrorKind::TimedOut, "timed out"))
            }
            Self::Timeout => AioductError::Timeout,
            Self::H2Goaway => AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 0,
                message: "goaway".to_owned(),
            }),
            Self::H2Refused => AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_REFUSED_STREAM,
                message: "refused stream".to_owned(),
            }),
            Self::Status404 => AioductError::Status(StatusCode::NOT_FOUND),
        }
    }
}

/// Replay reason variant for Track C recovery and observer checks.
#[derive(Clone, Copy, Debug)]
pub enum FuzzReplayReason {
    /// `ReplayReason::AmbiguousTransportFailure`.
    AmbiguousTransportFailure,
    /// `ReplayReason::ProvenUnprocessed`.
    ProvenUnprocessed,
    /// `ReplayReason::VersionFallback`.
    VersionFallback,
}

impl FuzzReplayReason {
    fn to_reason(self) -> ReplayReason {
        match self {
            Self::AmbiguousTransportFailure => ReplayReason::AmbiguousTransportFailure,
            Self::ProvenUnprocessed => ReplayReason::ProvenUnprocessed,
            Self::VersionFallback => ReplayReason::ExactRequestRecovered,
        }
    }
}

/// Individual Track C observation/recovery/dispatch step.
#[derive(Clone, Copy, Debug)]
pub enum FuzzLifecycleOp {
    /// Exercise `observe_pool_lookup_start` and `observe_pool_lookup_result`.
    ObservePoolLookup {
        /// Whether pooled connections are allowed.
        can_use_pool: bool,
        /// Whether pool lookup hit.
        hit: bool,
    },
    /// Exercise `observe_connection_acquired` for H1/H2 and fresh/reused.
    ObserveAcquired {
        /// `true` for H2 (`Stream`), `false` for H1 (`Connection`).
        is_h2: bool,
        /// `true` for `ConnectionSource::Reused`, `false` for `Fresh`.
        reused: bool,
    },
    /// Exercise `observe_transport_retry` with optional `ReplayReason`.
    ObserveTransportRetry {
        /// Error kind to report.
        error: FuzzLifecycleErrorKind,
        /// Optional replay reason (`None` must emit zero events).
        reason: Option<FuzzReplayReason>,
    },
    /// Exercise `start_observed_attempt` idempotency.
    StartObservedAttemptTwice,
    /// Exercise `H2Recovery::new` and `H2Recovery::claim`.
    ClaimH2Recovery {
        /// Whether a `ReplayableRequestHead` is present.
        has_head: bool,
        /// `0` = GET, `1` = POST.
        is_post: bool,
        /// `0` = Empty, `1` = Replayable, `2` = OneShot.
        body_kind: u8,
        /// Replay reason.
        reason: FuzzReplayReason,
        /// Whether request deadline is already expired.
        request_expired: bool,
        /// Error kind carried by `H2Recovery`.
        error: FuzzLifecycleErrorKind,
        /// Whether stale budget is already exhausted.
        exhaust_budget: bool,
    },
    /// Exercise `is_stale_connection_error`, `stale_replay_reason`, `is_h2_goaway`,
    /// `is_h2_proven_unprocessed`, `should_evict_after_send_failure`, and `H2Control` GOAWAY state.
    ClassifyError {
        /// `true` for H2, `false` for H1.
        is_h2: bool,
        /// Error kind to classify.
        error: FuzzLifecycleErrorKind,
    },
    /// Exercise `prepare_request_target_for_connection` and `strip_automatic_host`.
    PrepareTarget {
        /// `true` for H2, `false` for H1.
        is_h2: bool,
        /// `0` = GET, `1` = CONNECT, `2` = OPTIONS `*`.
        method_kind: u8,
        /// Whether request already has an explicit `Host` header.
        explicit_host: bool,
    },
    /// Exercise `share_multiplex` + `checkin_connection` on H2 and confirm zero leaks.
    ShareMultiplexH2 {
        /// Whether `reuse` is true.
        reuse: bool,
        /// Whether `no_connection_reuse` is enabled on the engine.
        no_reuse: bool,
    },
    /// Exercise `try_send_on_pooled_connection` on closed H1/H2 senders for exact recovery.
    RecoverClosedSender {
        /// `true` for H2, `false` for H1.
        is_h2: bool,
        /// Whether request already passed `RetryDispatch::hand_to_hyper()`.
        already_submitted: bool,
        /// Whether request carries an explicit `Host` header.
        explicit_host: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum RecordedEvent {
    AttemptStarted(u64),
    AttemptFailed(u64),
    RetryScheduled {
        attempt: u64,
        next_attempt: u64,
        stale_conn: bool,
    },
    PoolLookupStarted,
    PoolLookupCompleted,
    PoolLookupSkipped(PhaseSkipReason),
    PoolLookupResult(PoolLookupResult),
    ConnectionAcquired {
        resource: ConnectionAcquisitionResource,
        association: ConnectionAssociation,
        version: Version,
        endpoint: Option<EndpointIdentity>,
        reused: bool,
    },
}

#[derive(Clone, Default)]
struct RecordingObserver {
    interest: Interest,
    events: Arc<Mutex<Vec<RecordedEvent>>>,
}

struct RecordingRequestObs(Arc<Mutex<Vec<RecordedEvent>>>);

impl RequestObservation for RecordingRequestObs {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        let mut events = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            AttemptEvent::Started { attempt, .. } => {
                events.push(RecordedEvent::AttemptStarted(*attempt));
            }
            AttemptEvent::Failed { attempt, .. } => {
                events.push(RecordedEvent::AttemptFailed(*attempt));
            }
            AttemptEvent::RetryScheduled {
                attempt,
                next_attempt,
                reason,
                ..
            } => {
                events.push(RecordedEvent::RetryScheduled {
                    attempt: *attempt,
                    next_attempt: *next_attempt,
                    stale_conn: matches!(reason, RetryReason::StaleConnection),
                });
            }
            _ => {}
        }
    }

    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        let mut events = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match event {
            ConnectionAcquisitionEvent::PhaseStarted {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                ..
            } => events.push(RecordedEvent::PoolLookupStarted),
            ConnectionAcquisitionEvent::PhaseCompleted {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                ..
            } => events.push(RecordedEvent::PoolLookupCompleted),
            ConnectionAcquisitionEvent::PhaseSkipped {
                phase: ConnectionAcquisitionPhase::PoolLookup,
                reason,
                ..
            } => events.push(RecordedEvent::PoolLookupSkipped(*reason)),
            ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                events.push(RecordedEvent::PoolLookupResult(*result));
            }
            ConnectionAcquisitionEvent::ConnectionAcquired {
                resource,
                connection,
                version,
                endpoint,
                reused,
                ..
            } => events.push(RecordedEvent::ConnectionAcquired {
                resource: *resource,
                association: *connection,
                version: *version,
                endpoint: *endpoint,
                reused: *reused,
            }),
            _ => {}
        }
    }
}

impl Observer for RecordingObserver {
    type Context = ();
    type Observation = RecordingRequestObs;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<()>,
    ) -> (Interest, Self::Observation) {
        (self.interest, RecordingRequestObs(Arc::clone(&self.events)))
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

fn make_attempt_observer(
    observer: &RecordingObserver,
    uri: &Uri,
) -> Option<(RequestObservationHandle, AttemptObserver)> {
    let handle = RequestObservationHandle::new(
        observer,
        RequestInfo {
            method: &Method::GET,
            initial_uri: uri,
        },
        None,
    )?;
    let attempt = handle.attempt_observer()?;
    Some((handle, attempt))
}

fn drain_events(observer: &RecordingObserver) -> Vec<RecordedEvent> {
    std::mem::take(&mut *observer.events.lock().unwrap_or_else(|e| e.into_inner()))
}

/// Exercise `client/connection_lifecycle.rs` observation helpers, `H2Recovery`,
/// error classifiers, target preparation, `share_multiplex`, and closed-sender recovery.
pub fn run_lifecycle_helpers_sequence(interest_bits: u8, ops: &[FuzzLifecycleOp]) {
    let clock = ClockGuard::enter();
    let Ok(uri) = "http://example.com/resource".parse::<Uri>() else {
        return;
    };
    let Some(key) = http_pool_key("example.com:80") else {
        return;
    };
    let mut interest = Interest::EMPTY;
    if interest_bits & 1 != 0 {
        interest |= Interest::CONNECTION_ACQUISITION;
    }
    if interest_bits & 2 != 0 {
        interest |= Interest::ATTEMPT;
    }
    let recorder = RecordingObserver {
        interest,
        events: Arc::new(Mutex::new(Vec::new())),
    };
    let obs_pair = make_attempt_observer(&recorder, &uri);
    let attempt_obs = obs_pair.as_ref().map(|(_, attempt)| attempt);
    let mut last_failed_attempt = 0u64;

    for op in ops.iter().take(MAX_OPS) {
        let _ = drain_events(&recorder);
        match *op {
            FuzzLifecycleOp::ObservePoolLookup { can_use_pool, hit } => {
                observe_pool_lookup_start(can_use_pool, attempt_obs);
                observe_pool_lookup_result(can_use_pool, hit, attempt_obs);
                let events = drain_events(&recorder);
                if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                    assert!(events.is_empty());
                } else if !can_use_pool {
                    assert_eq!(
                        events,
                        vec![RecordedEvent::PoolLookupSkipped(
                            PhaseSkipReason::BypassedByConfiguration
                        )]
                    );
                } else {
                    assert_eq!(
                        events,
                        vec![
                            RecordedEvent::PoolLookupStarted,
                            RecordedEvent::PoolLookupCompleted,
                            RecordedEvent::PoolLookupResult(if hit {
                                PoolLookupResult::Hit
                            } else {
                                PoolLookupResult::Miss
                            }),
                        ]
                    );
                }
            }
            FuzzLifecycleOp::ObserveAcquired { is_h2, reused } => {
                let source = if reused {
                    ConnectionSource::Reused
                } else {
                    ConnectionSource::Fresh
                };
                if is_h2 {
                    if let Some((conn, mut driver, _)) = make_h2_conn(MonoTime::ZERO, false) {
                        let expected_assoc = conn.metrics.association();
                        let expected_endpoint = conn.endpoint();
                        observe_connection_acquired(&conn, source, attempt_obs);
                        let events = drain_events(&recorder);
                        if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                            assert!(events.is_empty());
                        } else {
                            assert_eq!(
                                events,
                                vec![RecordedEvent::ConnectionAcquired {
                                    resource: ConnectionAcquisitionResource::Stream,
                                    association: expected_assoc,
                                    version: Version::HTTP_2,
                                    endpoint: expected_endpoint,
                                    reused,
                                }]
                            );
                        }
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((conn, mut driver, _, _)) =
                    make_h1_conn::<BoxBodySend>(MonoTime::ZERO, false, &[])
                {
                    let expected_assoc = conn.metrics.association();
                    let expected_endpoint = conn.endpoint();
                    observe_connection_acquired(&conn, source, attempt_obs);
                    let events = drain_events(&recorder);
                    if !interest.contains(Interest::CONNECTION_ACQUISITION) {
                        assert!(events.is_empty());
                    } else {
                        assert_eq!(
                            events,
                            vec![RecordedEvent::ConnectionAcquired {
                                resource: ConnectionAcquisitionResource::Connection,
                                association: expected_assoc,
                                version: Version::HTTP_11,
                                endpoint: expected_endpoint,
                                reused,
                            }]
                        );
                    }
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::ObserveTransportRetry { error, reason } => {
                let err = error.to_error();
                let replay = reason.map(FuzzReplayReason::to_reason);
                let current_attempt = obs_pair
                    .as_ref()
                    .and_then(|(handle, _)| handle.attempt_counter())
                    .map_or(0, |counter| counter.current());
                observe_transport_retry(&err, replay, attempt_obs);
                let events = drain_events(&recorder);
                match (interest.contains(Interest::ATTEMPT), replay) {
                    (false, _) | (_, None) => assert!(events.is_empty()),
                    (true, Some(r)) => {
                        // `AttemptObserver::failed` suppresses `Failed` when no attempt
                        // has started (`attempt == 0`) or when the same attempt already
                        // emitted a failure event (once-per-attempt deduplication).
                        let expect_failed =
                            current_attempt > 0 && current_attempt > last_failed_attempt;
                        if expect_failed {
                            last_failed_attempt = current_attempt;
                        }
                        let expect_stale = r == ReplayReason::AmbiguousTransportFailure;
                        if expect_failed {
                            assert_eq!(events.len(), 2);
                            assert_eq!(events[0], RecordedEvent::AttemptFailed(current_attempt));
                            assert!(matches!(
                                events[1],
                                RecordedEvent::RetryScheduled {
                                    attempt,
                                    next_attempt,
                                    stale_conn,
                                } if attempt == current_attempt
                                    && next_attempt == attempt.saturating_add(1)
                                    && stale_conn == expect_stale
                            ));
                        } else {
                            assert_eq!(events.len(), 1);
                            assert!(matches!(
                                events[0],
                                RecordedEvent::RetryScheduled {
                                    attempt,
                                    next_attempt,
                                    stale_conn,
                                } if attempt == current_attempt
                                    && next_attempt == attempt.saturating_add(1)
                                    && stale_conn == expect_stale
                            ));
                        }
                    }
                }
            }
            FuzzLifecycleOp::StartObservedAttemptTwice => {
                if let Some((handle, attempt)) = &obs_pair {
                    let body: BoxBodySend = crate::body::box_send_body(
                        Empty::<Bytes>::new().map_err(|never| match never {}),
                    );
                    if let (Some(counter), Ok(mut req)) = (
                        handle.attempt_counter(),
                        Request::builder().method(Method::GET).uri("/").body(body),
                    ) {
                        req.extensions_mut().insert(counter.clone());
                        req.extensions_mut().insert(attempt.clone());
                        let before = counter.current();
                        HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut req, &uri);
                        HttpEngineCore::<BoxBodySend>::start_observed_attempt(&mut req, &uri);
                        let after = counter.current();
                        assert_eq!(after, before.saturating_add(1));
                        let events = drain_events(&recorder);
                        if interest.contains(Interest::ATTEMPT) {
                            assert_eq!(events, vec![RecordedEvent::AttemptStarted(after)]);
                        } else {
                            assert!(events.is_empty());
                        }
                    }
                }
            }
            FuzzLifecycleOp::ClaimH2Recovery {
                has_head,
                is_post,
                body_kind,
                reason,
                request_expired,
                error,
                exhaust_budget,
            } => {
                let err = error.to_error();
                let replay_reason = reason.to_reason();
                let head = has_head
                    .then(|| {
                        let method = if is_post { Method::POST } else { Method::GET };
                        let req = Request::builder()
                            .method(method)
                            .uri("/h2")
                            .body(Empty::<Bytes>::new())
                            .ok();
                        req.map(|r| ReplayableRequestHead::capture(&r))
                    })
                    .flatten();
                if head.is_none() {
                    assert_eq!(
                        H2Recovery::new(err.clone(), None, replay_reason).err(),
                        Some(err)
                    );
                    continue;
                }
                let Ok(recovery) = H2Recovery::new(err.clone(), head, replay_reason) else {
                    continue;
                };
                let pool = ConnectionPool::<BoxBodySend>::for_runtime::<FuzzSendRuntime>()
                    .without_reaper();
                let mut budget = StaleReplayBudget::default();
                let body = match body_kind % 3 {
                    0 => BodyReplayability::Empty,
                    1 => BodyReplayability::Replayable,
                    _ => BodyReplayability::OneShot,
                };
                if exhaust_budget {
                    let policy = crate::client::replay::RequestReplayPolicy::new(
                        &Method::GET,
                        BodyReplayability::Empty,
                    );
                    let _ = budget.claim(policy, replay_reason);
                }
                let total = request_expired.then_some(Duration::ZERO);
                let timeouts = AttemptTimeouts::with_clock(pool.clock(), None, total);
                let first_byte = FirstByte::with_clock(pool.clock(), Duration::from_secs(5));
                finish_first_byte_send(&first_byte);
                assert!(first_byte.deadline().is_some());

                let mut retried = false;
                let mut got_stale = false;
                let result = recovery.claim(
                    &mut budget,
                    &pool,
                    body,
                    timeouts,
                    Some(&first_byte),
                    |_e, r| {
                        retried = true;
                        got_stale = matches!(r, RetryReason::StaleConnection);
                    },
                );
                match result {
                    Ok((_, dl)) => {
                        assert!(retried);
                        assert!(!request_expired);
                        assert!(dl.check().is_ok());
                        if replay_reason == ReplayReason::ProvenUnprocessed {
                            assert_eq!(
                                first_byte.deadline(),
                                None,
                                "ProvenUnprocessed must clear FirstByte clock"
                            );
                            assert_eq!(pool.snapshot().stale_reuse_retries, 0);
                            assert!(!got_stale);
                        } else if replay_reason == ReplayReason::AmbiguousTransportFailure {
                            assert_eq!(pool.snapshot().stale_reuse_retries, 1);
                            assert!(got_stale);
                        } else {
                            assert_eq!(pool.snapshot().stale_reuse_retries, 0);
                            assert!(!got_stale);
                        }
                    }
                    Err(claim_err) => {
                        assert!(!retried);
                        assert_eq!(pool.snapshot().stale_reuse_retries, 0);
                        // Budget rejection runs before `deadline.check()` and returns `self.error`
                        // verbatim (which may itself be an `Io(TimedOut)` error); deadline expiry
                        // returns `AioductError::Timeout`.
                        assert!(
                            claim_err == err
                                || (request_expired && claim_err == AioductError::Timeout),
                            "H2Recovery::claim returned unexpected error: {claim_err:?} (original={err:?}, request_expired={request_expired})"
                        );
                    }
                }
            }
            FuzzLifecycleOp::ClassifyError { is_h2, error } => {
                let err = error.to_error();
                let expect_stale = matches!(
                    error,
                    FuzzLifecycleErrorKind::ConnectionReset
                        | FuzzLifecycleErrorKind::BrokenPipe
                        | FuzzLifecycleErrorKind::ConnectionAborted
                );
                assert_eq!(
                    HttpEngineCore::<BoxBodySend>::is_stale_connection_error(&err),
                    expect_stale
                );
                if is_h2 {
                    if let Some((mut conn, mut driver, _group)) = make_h2_conn(MonoTime::ZERO, true)
                    {
                        let is_goaway = matches!(error, FuzzLifecycleErrorKind::H2Goaway);
                        let is_refusal = matches!(error, FuzzLifecycleErrorKind::H2Refused);
                        assert_eq!(
                            HttpEngineCore::<BoxBodySend>::is_h2_goaway(&conn, &err),
                            is_goaway
                        );
                        // Without transport proof (`h2_stream_proven_unprocessed == false`),
                        // even `REFUSED_STREAM` must not be treated as proven unprocessed
                        // (e.g. a peer reset after a `1xx` interim response).
                        assert!(!HttpEngineCore::<BoxBodySend>::is_h2_proven_unprocessed(
                            &conn
                        ));
                        let reason_unproven =
                            HttpEngineCore::<BoxBodySend>::stale_replay_reason(&conn, &err);
                        assert_eq!(reason_unproven.is_some(), expect_stale || is_goaway);
                        let evict_unproven =
                            HttpEngineCore::<BoxBodySend>::should_evict_after_send_failure(
                                &conn, &err,
                            );
                        assert_eq!(evict_unproven, reason_unproven.is_some());
                        if is_refusal {
                            conn.h2_stream_proven_unprocessed = true;
                            assert!(HttpEngineCore::<BoxBodySend>::is_h2_proven_unprocessed(
                                &conn
                            ));
                            assert_eq!(
                                HttpEngineCore::<BoxBodySend>::stale_replay_reason(&conn, &err),
                                Some(ReplayReason::ProvenUnprocessed)
                            );
                            conn.h2_stream_proven_unprocessed = false;
                        }
                        if let crate::pool::HttpConnection::H2(sender) = &conn.conn {
                            if is_goaway {
                                sender.control().mark_goaway(
                                    crate::h2_transport::state::RemoteGoAwayInfo {
                                        last_stream_id: 1,
                                        error_code: 0,
                                    },
                                    MonoTime::ZERO,
                                );
                            }
                            assert_eq!(sender.control().remote_goaway().is_some(), is_goaway);
                        }
                        conn.metrics.observe_closed(Some(err));
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((conn, mut driver, _, _)) =
                    make_h1_conn::<BoxBodySend>(MonoTime::ZERO, false, &[])
                {
                    assert!(!HttpEngineCore::<BoxBodySend>::is_h2_goaway(&conn, &err));
                    assert!(!HttpEngineCore::<BoxBodySend>::is_h2_proven_unprocessed(
                        &conn
                    ));
                    assert!(
                        !HttpEngineCore::<BoxBodySend>::should_evict_after_send_failure(
                            &conn, &err
                        )
                    );
                    assert_eq!(
                        HttpEngineCore::<BoxBodySend>::stale_replay_reason(&conn, &err).is_some(),
                        expect_stale
                    );
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::PrepareTarget {
                is_h2,
                method_kind,
                explicit_host,
            } => {
                let (method, req_uri) = match method_kind % 3 {
                    0 => (Method::GET, uri.clone()),
                    1 => (
                        Method::CONNECT,
                        Uri::builder()
                            .path_and_query("/")
                            .build()
                            .unwrap_or_else(|_| uri.clone()),
                    ),
                    _ => (
                        Method::OPTIONS,
                        Uri::builder()
                            .path_and_query("*")
                            .build()
                            .unwrap_or_else(|_| uri.clone()),
                    ),
                };
                let mut builder = Request::builder().method(method).uri(req_uri);
                if explicit_host {
                    builder = builder.header(http::header::HOST, "custom.example");
                }
                let Ok(mut req) = builder.body(Empty::<Bytes>::new()) else {
                    continue;
                };
                if is_h2 {
                    if let Some((conn, mut driver, _)) = make_h2_conn(MonoTime::ZERO, false) {
                        let res =
                            HttpEngineCore::<BoxBodySend>::prepare_request_target_for_connection(
                                &mut req, &conn, &uri,
                            );
                        if let Ok(auto) = res {
                            assert_eq!(auto, AutomaticHost::None);
                        }
                        drop(conn);
                        driver.close();
                    }
                } else if let Some((conn, mut driver, _, _)) =
                    make_h1_conn::<BoxBodySend>(MonoTime::ZERO, false, &[])
                {
                    let res = HttpEngineCore::<BoxBodySend>::prepare_request_target_for_connection(
                        &mut req, &conn, &uri,
                    );
                    if let Ok(auto) = res {
                        if explicit_host {
                            assert_eq!(auto, AutomaticHost::None);
                            strip_automatic_host(&mut req, &uri, auto);
                            assert_eq!(
                                req.headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok()),
                                Some("custom.example")
                            );
                        } else {
                            assert_eq!(auto, AutomaticHost::Synthesized);
                            strip_automatic_host(&mut req, &uri, auto);
                            assert!(!req.headers().contains_key(http::header::HOST));
                        }
                    }
                    drop(conn);
                    driver.close();
                }
            }
            FuzzLifecycleOp::ShareMultiplexH2 { reuse, no_reuse } => {
                let engine = make_send_engine(no_reuse);
                if let Some((conn, mut driver, _)) = make_h2_conn(engine.core.pool.now(), true) {
                    let (first, _notify) = engine.core.share_multiplex(&key, conn, reuse);
                    if reuse {
                        assert!(first.is_multiplex_clone);
                        // Checking in a multiplex clone must be a no-op.
                        engine.core.checkin_connection(key.clone(), first);
                    } else {
                        assert!(!first.is_multiplex_clone);
                        drop(first);
                    }
                    if let Some(checked) = engine.core.pool.checkout(&key) {
                        drop(checked);
                    }
                    assert_pool_empty(&engine.core.pool, "share_multiplex H2 teardown");
                    driver.close();
                }
            }
            FuzzLifecycleOp::RecoverClosedSender {
                is_h2,
                already_submitted,
                explicit_host,
            } => {
                let retry = RetryDispatch::default();
                if already_submitted {
                    assert!(retry.hand_to_hyper());
                }
                let mut builder = Request::builder()
                    .method(Method::POST)
                    .uri("/upload")
                    .extension(retry.clone());
                if explicit_host {
                    builder = builder.header(http::header::HOST, "explicit.example");
                }
                let body: BoxBodySend = crate::body::box_send_body(
                    Empty::<Bytes>::new().map_err(|never| match never {}),
                );
                let Ok(req) = builder.body(body) else {
                    continue;
                };
                if is_h2 {
                    if let Some((mut conn, mut driver, _)) = make_h2_conn(MonoTime::ZERO, false) {
                        driver.close();
                        let res =
                            poll_ready_fut(
                                HttpEngineCore::<BoxBodySend>::try_send_on_pooled_connection::<
                                    SendMode,
                                >(&mut conn, req, uri.clone()),
                            );
                        if let Some(Err(
                            PooledSendOutcome::PreSubmitRejected { request, .. }
                            | PooledSendOutcome::Recovered { request, .. },
                        )) = res
                        {
                            assert_eq!(retry.is_submitted(), already_submitted);
                            assert_eq!(conn.metrics.requests_served.load(Ordering::Relaxed), 0);
                            if explicit_host {
                                assert_eq!(
                                    request
                                        .headers()
                                        .get(http::header::HOST)
                                        .and_then(|v| v.to_str().ok()),
                                    Some("explicit.example")
                                );
                            }
                        }
                    }
                } else if let Some((mut conn, mut driver, _, _)) =
                    make_h1_conn::<BoxBodySend>(MonoTime::ZERO, false, &[])
                {
                    driver.close();
                    let res = poll_ready_fut(
                        HttpEngineCore::<BoxBodySend>::try_send_on_pooled_connection::<SendMode>(
                            &mut conn,
                            req,
                            uri.clone(),
                        ),
                    );
                    if let Some(Err(PooledSendOutcome::Recovered { request, .. })) = res {
                        assert_eq!(retry.is_submitted(), already_submitted);
                        assert_eq!(conn.metrics.requests_served.load(Ordering::Relaxed), 0);
                        if explicit_host {
                            assert_eq!(
                                request
                                    .headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok()),
                                Some("explicit.example")
                            );
                        } else {
                            assert!(!request.headers().contains_key(http::header::HOST));
                        }
                    }
                }
            }
        }
    }

    drop(obs_pair);
    clock.drain_tasks();
    assert_eq!(clock.pending_timers(), 0);
}
