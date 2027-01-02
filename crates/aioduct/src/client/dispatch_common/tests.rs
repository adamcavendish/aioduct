use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use futures_channel::mpsc;
use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, StreamBody};

use crate::body::box_send_body;
use crate::client::connect_protocol::ConnectProtocolMode;
use crate::client::connection_lifecycle::{DispatchOutcome, PooledSendOutcome};
use crate::client::direct::DirectRoute;
use crate::client::dispatch_machine::{
    AdaptiveProxyPlan, DispatchRouteInput, DispatchRoutePlan, ProxyPlan,
};
use crate::client::proxy_connect::ProxyMode;
use crate::client::replay::{RequestReplayPolicy, StaleReplayBudget};
use crate::client::{AttemptTimeouts, BodyReplayability, HttpEngineBuilder, HttpEngineInner};
use crate::error::{AioductError, HttpProtocolError, HttpProtocolVersion};
use crate::h2_proto::frame::{self, Reason};
use crate::h2c_probe::H2cProbeKey;
use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, AttemptObserver, ConnectionAcquisitionEvent, ConnectionAcquisitionPhase,
    ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent, Interest,
    NoopObserver, Observer, PhaseSkipReason, PoolLookupResult, RequestInfo, RequestObservation,
    RequestObservationHandle, RetryReason,
};
use crate::pool::{
    ActiveReservation, DialCandidates, PoolKey, PooledConnection, ProtocolHint, ProxyRoute,
    RejectedAlias, RetryPeers,
};
use crate::proxy::{ProxyConfig, ProxyDispatchRoute, ProxySettings};
use crate::response::Response;
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::task_group::TaskGroup;
use crate::runtime::tcp_transport::TcpTransport;
use crate::runtime::{
    ConnectorLocal, ConnectorSend, Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion,
    RuntimeLocal, RuntimePoll, SocketConfig, TransportLifetime,
};
use crate::timeout::{FirstByte, TimeoutBodyMode, UploadProgress};

use super::{
    DispatchTransportMode, EstablishTcpContext, FreshSendContext, PooledDispatchContext,
    PooledDispatchStep,
};

// ── Test helpers ──────────────────────────────────────────────────────────────

enum ReadStep {
    WaitForWritten(&'static [u8]),
    WaitForH2StreamHeaders(u32),
    Bytes(Bytes),
    Pending,
}

fn h2_client_sent_stream_headers(written: &[u8], target_stream_id: u32) -> bool {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let Some(mut rest) = written.strip_prefix(PREFACE) else {
        return false;
    };
    while rest.len() >= 9 {
        let len = ((rest[0] as usize) << 16) | ((rest[1] as usize) << 8) | (rest[2] as usize);
        let frame_type = rest[3];
        let stream_id = u32::from_be_bytes([rest[5] & 0x7f, rest[6], rest[7], rest[8]]);
        if rest.len() < 9 + len {
            return false;
        }
        if frame_type == 1 && stream_id == target_stream_id {
            return true;
        }
        rest = &rest[9 + len..];
    }
    false
}

struct ScriptedStreamState {
    steps: VecDeque<ReadStep>,
    written: Vec<u8>,
    read_waker: Option<Waker>,
}

#[derive(Clone)]
struct ScriptedHttpStream {
    state: Arc<Mutex<ScriptedStreamState>>,
}

impl ScriptedHttpStream {
    fn new(steps: impl IntoIterator<Item = ReadStep>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ScriptedStreamState {
                steps: steps.into_iter().collect(),
                written: Vec::new(),
                read_waker: None,
            })),
        }
    }

    fn written_len(&self) -> usize {
        self.state.lock().unwrap().written.len()
    }
}

impl PollRead for ScriptedHttpStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(empty_read_buf_error()));
        }
        let mut state = self.state.lock().unwrap();
        loop {
            match state.steps.front_mut() {
                Some(ReadStep::WaitForWritten(needle)) => {
                    let needle = *needle;
                    if needle.is_empty() || state.written.windows(needle.len()).any(|w| w == needle)
                    {
                        state.steps.pop_front();
                        continue;
                    }
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ReadStep::WaitForH2StreamHeaders(stream_id)) => {
                    let stream_id = *stream_id;
                    if h2_client_sent_stream_headers(&state.written, stream_id) {
                        state.steps.pop_front();
                        continue;
                    }
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Some(ReadStep::Bytes(chunk)) => {
                    if chunk.is_empty() {
                        state.steps.pop_front();
                        continue;
                    }
                    let n = chunk.len().min(buf.len());
                    let part = chunk.split_to(n);
                    buf[..n].copy_from_slice(&part);
                    if chunk.is_empty() {
                        state.steps.pop_front();
                    }
                    return Poll::Ready(Ok(ReadStatus::Bytes(n)));
                }
                Some(ReadStep::Pending) => {
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                None => return Poll::Ready(Ok(ReadStatus::Eof)),
            }
        }
    }
}

impl PollWrite for ScriptedHttpStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let waker = {
            let mut state = self.state.lock().unwrap();
            state.written.extend_from_slice(buf);
            state.read_waker.take()
        };
        if let Some(waker) = waker {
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

impl SocketConfig for ScriptedHttpStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

struct LocalStream<S> {
    inner: S,
    _local: PhantomData<Rc<()>>,
}

impl<S> LocalStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            _local: PhantomData,
        }
    }
}

impl<S: PollRead> PollRead for LocalStream<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.inner.poll_read(cx, buf)
    }
}

impl<S: PollWrite> PollWrite for LocalStream<S> {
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

impl<S: SocketConfig> SocketConfig for LocalStream<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.inner.set_keepalive(time, interval, retries)
    }
}

#[derive(Clone)]
struct ScriptedConnector {
    plans: Arc<Mutex<VecDeque<Vec<ReadStep>>>>,
    dialed: Arc<Mutex<Vec<SocketAddr>>>,
}

impl ScriptedConnector {
    fn new(plans: impl IntoIterator<Item = Vec<ReadStep>>) -> Self {
        Self {
            plans: Arc::new(Mutex::new(plans.into_iter().collect())),
            dialed: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn dialed(&self) -> Vec<SocketAddr> {
        self.dialed.lock().unwrap().clone()
    }

    fn next_stream(&self, addr: SocketAddr) -> ScriptedHttpStream {
        self.dialed.lock().unwrap().push(addr);
        let steps = self
            .plans
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted connector plan exhausted");
        ScriptedHttpStream::new(steps)
    }
}

impl ConnectorSend for ScriptedConnector {
    type Stream = TcpTransport<ScriptedHttpStream>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(self.next_stream(addr)), lifetime)
    }
}

impl ConnectorLocal for ScriptedConnector {
    type Stream = TcpTransport<LocalStream<ScriptedHttpStream>>;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(LocalStream::new(self.next_stream(addr))), lifetime)
    }
}

#[derive(Clone)]
struct ScriptedResolver {
    result: Arc<Mutex<Result<Vec<SocketAddr>, String>>>,
    calls: Arc<AtomicUsize>,
}

impl ScriptedResolver {
    fn ok(addr: SocketAddr) -> Self {
        Self {
            result: Arc::new(Mutex::new(Ok(vec![addr]))),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn err(msg: &str) -> Self {
        Self {
            result: Arc::new(Mutex::new(Err(msg.to_owned()))),
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Resolve for ScriptedResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let res = self.result.lock().unwrap().clone().map_err(|msg| {
            AioductError::Io(crate::IoError::new(
                io::ErrorKind::Other,
                format!("dns: {msg}"),
            ))
        });
        ResolvePlan::from_future(async move { res }).with_timeout(request.timeout)
    }
}

#[derive(Clone, Default)]
struct PendingConnector;

impl ConnectorSend for PendingConnector {
    type Stream = TcpTransport<ScriptedHttpStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        _lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        std::future::pending().await
    }
}

impl ConnectorLocal for PendingConnector {
    type Stream = TcpTransport<LocalStream<ScriptedHttpStream>>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        _lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        std::future::pending().await
    }
}

struct PendingResolver;

impl Resolve for PendingResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::from_future(std::future::pending()).with_timeout(request.timeout)
    }
}

#[derive(Clone)]
struct RecordingObserver {
    events: Arc<Mutex<Vec<String>>>,
}

impl RecordingObserver {
    fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl Observer for RecordingObserver {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = Self;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_ESTABLISHMENT, self.clone())
    }

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (
            Interest::CONNECTION_ACQUISITION | Interest::ATTEMPT,
            self.clone(),
        )
    }
}

impl RequestObservation for RecordingObserver {
    fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        let entry = match event {
            ConnectionAcquisitionEvent::PhaseSkipped { phase, reason, .. } => {
                format!("acq_skip:{phase:?}:{reason:?}")
            }
            ConnectionAcquisitionEvent::PhaseStarted { phase, .. } => {
                format!("acq_start:{phase:?}")
            }
            ConnectionAcquisitionEvent::PhaseCompleted { phase, .. } => {
                format!("acq_done:{phase:?}")
            }
            ConnectionAcquisitionEvent::Failed { phase, .. } => {
                format!("acq_fail:{phase:?}")
            }
            ConnectionAcquisitionEvent::Cancelled { phase, .. } => {
                format!("acq_cancelled:{phase:?}")
            }
            ConnectionAcquisitionEvent::PoolLookup { result, .. } => {
                format!("pool_lookup:{result:?}")
            }
            ConnectionAcquisitionEvent::ConnectionAcquired { reused, .. } => {
                format!("acquired:reused={reused}")
            }
            _ => return,
        };
        self.events.lock().unwrap().push(entry);
    }

    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        if let AttemptEvent::RetryScheduled { reason, .. } = event {
            let kind = match reason {
                RetryReason::StaleConnection => "stale",
                RetryReason::Error { .. } => "error",
                RetryReason::ResponseStatus(_) => "status",
                RetryReason::Policy => "policy",
            };
            self.events.lock().unwrap().push(format!("retry:{kind}"));
        }
    }
}

impl ConnectionObservation for RecordingObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        let entry = match event {
            ConnectionObservationEvent::PhaseStarted { phase, .. } => {
                format!("conn_start:{phase:?}")
            }
            ConnectionObservationEvent::PhaseCompleted { phase, .. } => {
                format!("conn_done:{phase:?}")
            }
            ConnectionObservationEvent::EstablishmentFailed { .. } => "conn_est_failed".to_owned(),
            ConnectionObservationEvent::EstablishmentCancelled { .. } => {
                "conn_est_cancelled".to_owned()
            }
            ConnectionObservationEvent::Established { .. } => "conn_established".to_owned(),
            _ => return,
        };
        self.events.lock().unwrap().push(entry);
    }
}

fn build_engine<R, C, O, M>(builder: HttpEngineBuilder<R, C, O, M>) -> HttpEngineInner<R, C, M>
where
    R: RuntimeCompletion,
    M: EngineMode<R, C, O>,
{
    builder
        .build()
        .expect("test engine should build")
        .into_inner_for_test()
}

fn engine_timeouts<R, C, M>(engine: &HttpEngineInner<R, C, M>) -> AttemptTimeouts
where
    R: RuntimeCompletion,
    M: ExecutionMode,
{
    AttemptTimeouts::with_clock(engine.core.clock.clock_for_runtime::<R>(), None, None)
}

fn make_attempt_observer(
    observer: &RecordingObserver,
    uri: &Uri,
) -> (RequestObservationHandle, AttemptObserver) {
    let handle = RequestObservationHandle::new(
        observer,
        RequestInfo {
            method: &Method::GET,
            initial_uri: uri,
        },
        None,
    )
    .unwrap();
    let attempt = handle.attempt_observer().unwrap();
    (handle, attempt)
}

fn http_pool_key(host_port: &str, hint: ProtocolHint) -> PoolKey {
    PoolKey::with_hint_and_route(
        Scheme::HTTP,
        host_port.parse().unwrap(),
        hint,
        ProxyRoute::DIRECT,
    )
}

fn make_get_request<M: ExecutionMode>(path: &str, host: &str) -> Request<M::BoxBody> {
    Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(http::header::HOST, host)
        .body(M::empty_body())
        .unwrap()
}

type BodyFrameResult = Result<Frame<Bytes>, AioductError>;
type BodyFrameSender = mpsc::UnboundedSender<BodyFrameResult>;
type BodyPollStep = Poll<Option<BodyFrameResult>>;

fn make_post_stream_request<M: ExecutionMode>(
    path: &str,
    host: &str,
    box_body: impl FnOnce(StreamBody<mpsc::UnboundedReceiver<BodyFrameResult>>) -> M::BoxBody,
) -> (Request<M::BoxBody>, BodyFrameSender) {
    let (tx, rx) = mpsc::unbounded();
    let req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(http::header::HOST, host)
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .body(box_body(StreamBody::new(rx)))
        .unwrap();
    (req, tx)
}

const H2_SERVER_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const H2_SETTINGS_WINDOW_1: &[u8] = &[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1];
const H2_OK_200_HEADERS: &[u8] = &[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88];
const H2_RST_REFUSED_STREAM_1: &[u8] = &[0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];

// ── 1. Compile-time Send / !Send contract proof ───────────────────────────────

#[test]
fn unified_dispatch_helpers_and_finish_response_preserve_send_and_accept_local_modes() {
    fn assert_send<F: Future + Send>(_fut: F) {}
    fn assert_future<F: Future>(_fut: F) {}

    struct ProofInputs<'a, M: ExecutionMode> {
        pool_key: PoolKey,
        conn_ref: &'a mut PooledConnection<M::BoxBody>,
        owned_conn_1: PooledConnection<M::BoxBody>,
        owned_conn_2: PooledConnection<M::BoxBody>,
        owned_conn_3: PooledConnection<M::BoxBody>,
        req_1: Request<M::BoxBody>,
        req_2: Request<M::BoxBody>,
        req_3: Request<M::BoxBody>,
        req_4: Request<M::BoxBody>,
        uri: Uri,
        resp: Response<crate::response::ResponseBody<M>>,
        method: &'a Method,
        first_byte: Option<&'a FirstByte>,
        pooled_ctx: PooledDispatchContext<'a>,
        dials: &'a mut DialCandidates<PooledConnection<M::BoxBody>>,
        reservation_ref: &'a mut ActiveReservation<M::BoxBody>,
        owned_reservation: ActiveReservation<M::BoxBody>,
        establish_ctx: EstablishTcpContext<'a>,
        fresh_ctx: FreshSendContext<'a>,
    }

    #[allow(dead_code)]
    fn check_send_mode<R: RuntimePoll, C: ConnectorSend>(
        engine: &HttpEngineInner<R, C, SendMode>,
        inputs: ProofInputs<'_, SendMode>,
    ) {
        assert_send(engine.finish_response(
            inputs.pool_key.clone(),
            inputs.owned_conn_1,
            inputs.resp,
            inputs.method,
            true,
        ));
        assert_send(engine.send_on_connection_with_first_byte_timeout(
            inputs.conn_ref,
            inputs.req_1,
            inputs.uri.clone(),
            None,
            inputs.first_byte,
        ));
        assert_send(
            engine.try_send_on_pooled_connection_with_first_byte_timeout(
                inputs.conn_ref,
                inputs.req_2,
                inputs.uri,
                None,
                inputs.first_byte,
            ),
        );
        assert_send(engine.dispatch_pooled_connection(
            inputs.pool_key.clone(),
            inputs.owned_conn_2,
            inputs.req_3,
            inputs.pooled_ctx,
        ));
        assert_send(engine.establish_direct_or_proxy_tcp(
            inputs.dials,
            inputs.reservation_ref,
            inputs.establish_ctx,
        ));
        assert_send(engine.publish_and_send_fresh_connection(
            inputs.pool_key,
            inputs.owned_reservation,
            (inputs.owned_conn_3, None),
            inputs.req_4,
            inputs.fresh_ctx,
        ));
    }

    #[allow(dead_code)]
    fn check_local_mode<R: RuntimeLocal, C: ConnectorLocal + Clone>(
        engine: &HttpEngineInner<R, C, LocalMode>,
        inputs: ProofInputs<'_, LocalMode>,
    ) {
        assert_future(engine.finish_response(
            inputs.pool_key.clone(),
            inputs.owned_conn_1,
            inputs.resp,
            inputs.method,
            true,
        ));
        assert_future(engine.send_on_connection_with_first_byte_timeout(
            inputs.conn_ref,
            inputs.req_1,
            inputs.uri.clone(),
            None,
            inputs.first_byte,
        ));
        assert_future(
            engine.try_send_on_pooled_connection_with_first_byte_timeout(
                inputs.conn_ref,
                inputs.req_2,
                inputs.uri,
                None,
                inputs.first_byte,
            ),
        );
        assert_future(engine.dispatch_pooled_connection(
            inputs.pool_key.clone(),
            inputs.owned_conn_2,
            inputs.req_3,
            inputs.pooled_ctx,
        ));
        assert_future(engine.establish_direct_or_proxy_tcp(
            inputs.dials,
            inputs.reservation_ref,
            inputs.establish_ctx,
        ));
        assert_future(engine.publish_and_send_fresh_connection(
            inputs.pool_key,
            inputs.owned_reservation,
            (inputs.owned_conn_3, None),
            inputs.req_4,
            inputs.fresh_ctx,
        ));
    }
}

// ── 2. TimeoutBodyMode dual-mode tests ────────────────────────────────────────

struct QueueBody {
    frames: VecDeque<BodyPollStep>,
}

impl Body for QueueBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        self.frames.pop_front().unwrap_or(Poll::Pending)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

struct NonSendQueueBody {
    inner: QueueBody,
    polls: Rc<Cell<usize>>,
}

impl Body for NonSendQueueBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        self.polls.set(self.polls.get() + 1);
        Pin::new(&mut self.inner).poll_frame(cx)
    }
}

#[test]
fn timeout_body_mode_prepares_first_byte_and_upload_progress_in_both_modes() {
    fn verify_mode<R, M>(rt: &FakeHandle, make_body: impl Fn(Vec<BodyPollStep>) -> M::BoxBody)
    where
        R: RuntimeCompletion,
        M: TimeoutBodyMode,
    {
        let mut cx = Context::from_waker(Waker::noop());

        // FirstByte::prepare_for_mode arms on EOF and re-prepare reuses the existing signal.
        let clock = crate::clock::MonoClock::for_runtime::<R>();
        let fb = FirstByte::with_clock(clock, Duration::from_millis(50));
        let req = Request::new(make_body(vec![
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
            Poll::Ready(None),
        ]));
        let mut prepared = fb.prepare_for_mode::<M>(req);
        assert!(fb.deadline().is_none(), "not finished before EOF");
        let first_frame = Pin::new(prepared.body_mut()).poll_frame(&mut cx);
        let Poll::Ready(Some(Ok(frame))) = first_frame else {
            panic!("expected first data frame");
        };
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"hi"));
        assert!(fb.deadline().is_none(), "not finished after first chunk");
        // Re-preparing an already-marked request reuses the signal without double-wrapping.
        let mut reprepared = fb.prepare_for_mode::<M>(prepared);
        rt.advance(Duration::from_millis(10));
        let eof = Pin::new(reprepared.body_mut()).poll_frame(&mut cx);
        assert!(matches!(eof, Poll::Ready(None)));
        assert_eq!(
            fb.deadline(),
            Some(clock.now().plus(Duration::from_millis(50))),
            "deadline must start at EOF virtual timestamp"
        );

        // UploadProgress::prepare_for_mode enforces write timeout on stalled upload.
        let stall_req = Request::new(make_body(vec![
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk"))))),
            Poll::Pending,
        ]));
        let (mut tracked, progress) = UploadProgress::prepare_for_mode::<M>(
            clock,
            stall_req,
            Version::HTTP_11,
            Some(Duration::from_millis(30)),
        );
        assert!(progress.is_some());
        let first = Pin::new(tracked.body_mut()).poll_frame(&mut cx);
        assert!(matches!(first, Poll::Ready(Some(Ok(_)))));

        let mut watch = pin!(UploadProgress::watch::<R, (), AioductError>(
            progress,
            std::future::pending(),
        ));
        assert!(rt.poll_until_stalled(watch.as_mut()).is_pending());
        rt.advance(Duration::from_millis(29));
        assert!(rt.poll_until_stalled(watch.as_mut()).is_pending());
        rt.advance(Duration::from_millis(1));
        assert!(matches!(
            rt.poll_until_stalled(watch.as_mut()),
            Poll::Ready(Err(AioductError::WriteTimeout))
        ));
    }

    FakeRuntime::enter(|rt| {
        verify_mode::<FakeRuntime, SendMode>(rt, |frames| {
            box_send_body(QueueBody {
                frames: frames.into(),
            })
        });
    });

    FakeLocalRuntime::enter(|rt| {
        let local_polls = Rc::new(Cell::new(0_usize));
        let polls_ref = local_polls.clone();
        verify_mode::<FakeLocalRuntime, LocalMode>(rt, move |frames| {
            Box::pin(NonSendQueueBody {
                inner: QueueBody {
                    frames: frames.into(),
                },
                polls: polls_ref.clone(),
            })
        });
        assert!(
            local_polls.get() >= 3,
            "!Send LocalMode body must actually be polled"
        );
    });
}

// ── 3. HttpEngine::finish_response dual-mode tests ────────────────────────────

#[test]
fn finish_response_handles_keepalive_close_no_reuse_deferred_upload_and_upgrade_in_both_modes() {
    fn run_mode<R, M, S>(
        rt: &FakeHandle,
        wrap_stream: impl Fn(ScriptedHttpStream) -> S,
        box_stream_body: impl Fn(StreamBody<mpsc::UnboundedReceiver<BodyFrameResult>>) -> M::BoxBody,
    ) where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, NoopObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://example.test/item");
        let key = http_pool_key("example.test:80", ProtocolHint::Http1);

        // 3a. Keep-alive empty response + empty request -> checked in immediately.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = make_get_request::<M>("/item", "example.test");
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::GET, true));
            assert_eq!(finished.status(), StatusCode::OK);
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "keep-alive empty response must check connection back into pool"
            );
        }

        // 3a-ii. Keep-alive empty response while `exchange.complete()` parks on `pending.await`:
        // stamps `RetryAfterReceivedAt` before `pending.await` strictly when capture is enabled
        // and the response carries `Retry-After` or is `304 Not Modified` (which can inherit
        // `Retry-After` from a cached entry), and performs zero extra monotonic reads otherwise.
        // Uses an open streaming request body only to deterministically hold Hyper's H1
        // `SendRequest::is_ready()` false while calling the `request_body_empty = true` branch.
        {
            const RETRY_AFTER_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 5\r\nConnection: keep-alive\r\n\r\n";
            const NOT_MODIFIED_304: &[u8] =
                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: keep-alive\r\n\r\n";
            const OK_200: &[u8] =
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

            for (label, response_bytes, expected_status, capture, expect_stamp) in [
                (
                    "capture-disabled-503",
                    RETRY_AFTER_503,
                    StatusCode::SERVICE_UNAVAILABLE,
                    false,
                    false,
                ),
                (
                    "capture-disabled-304",
                    NOT_MODIFIED_304,
                    StatusCode::NOT_MODIFIED,
                    false,
                    false,
                ),
                (
                    "capture-enabled-200-no-retry-after",
                    OK_200,
                    StatusCode::OK,
                    true,
                    false,
                ),
                (
                    "capture-enabled-503-retry-after",
                    RETRY_AFTER_503,
                    StatusCode::SERVICE_UNAVAILABLE,
                    true,
                    true,
                ),
                (
                    "capture-enabled-304-no-retry-after",
                    NOT_MODIFIED_304,
                    StatusCode::NOT_MODIFIED,
                    true,
                    true,
                ),
            ] {
                let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                    ScriptedConnector::new([]),
                ));
                let stream = ScriptedHttpStream::new([
                    ReadStep::WaitForWritten(b"\r\n\r\n"),
                    ReadStep::Bytes(Bytes::from_static(response_bytes)),
                    ReadStep::Pending,
                ]);
                let mut conn = rt
                    .block_on(engine.connect_h1_with_observation(
                        wrap_stream(stream),
                        None,
                        TaskGroup::default(),
                    ))
                    .unwrap();
                let (req, body_tx) =
                    make_post_stream_request::<M>("/item", "example.test", &box_stream_body);
                let resp = rt
                    .block_on(engine.send_on_connection_with_first_byte_timeout(
                        &mut conn,
                        req,
                        uri.clone(),
                        None,
                        None,
                    ))
                    .unwrap();
                assert!(
                    !conn.is_ready(),
                    "{label}: open upload must hold H1 connection not yet ready so pending.await parks"
                );
                let clock = engine.core.clock.clock_for_runtime::<R>();
                let t_before = clock.now();
                let reads_before = rt.mono_reads();
                let mut fin_fut = pin!(engine.finish_response_with_receipt(
                    key.clone(),
                    conn,
                    resp,
                    &Method::POST,
                    true,
                    crate::client::RetryAfterReceipt::from_bool(capture),
                ));
                assert!(
                    rt.poll_until_stalled(fin_fut.as_mut()).is_pending(),
                    "{label}: finish_response_with_receipt must park on pending.await before H1 becomes ready"
                );
                // While still parked on `pending.await`, exactly 1 monotonic read must have
                // happened when stamping `RetryAfterReceivedAt`, and 0 otherwise.
                assert_eq!(
                    rt.mono_reads(),
                    reads_before + u64::from(expect_stamp),
                    "{label}: receipt capture clock-read count before pending.await"
                );
                rt.advance(Duration::from_secs(2));
                drop(body_tx);
                let Poll::Ready(finished) = rt.poll_until_stalled(fin_fut.as_mut()) else {
                    panic!(
                        "{label}: finish_response_with_receipt must resolve once H1 becomes ready"
                    );
                };
                assert_eq!(finished.status(), expected_status);
                assert!(
                    engine.core.pool.checkout(&key).is_some(),
                    "{label}: connection must return to pool once H1 becomes ready"
                );
                let stamp = finished
                    .extensions()
                    .get::<crate::client::RetryAfterReceivedAt>()
                    .map(|s| s.0);
                if expect_stamp {
                    assert_eq!(stamp, Some(t_before), "{label}");
                    assert_eq!(
                        clock.now().saturating_duration_since(t_before),
                        Duration::from_secs(2),
                        "{label}: stamp must precede the 2s pending.await delay"
                    );
                } else {
                    assert_eq!(stamp, None, "{label}");
                }
            }
        }

        // 3b. Connection: close (non-empty body) -> hits ready_to_finish() == true -> deferred = None
        // and must NOT check back in (RFC 9112 §9.6).
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nclose",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = make_get_request::<M>("/close", "example.test");
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::GET, true));
            assert_eq!(finished.status(), StatusCode::OK);
            assert_eq!(
                rt.block_on(finished.bytes()).unwrap(),
                Bytes::from_static(b"close")
            );
            assert!(engine.core.pool.checkout(&key).is_none());
        }

        // 3c. no_connection_reuse -> must NOT check back in even with keep-alive.
        {
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .no_connection_reuse(),
            );
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = make_get_request::<M>("/noreuse", "example.test");
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::GET, true));
            assert_eq!(finished.status(), StatusCode::OK);
            assert!(engine.core.pool.checkout(&key).is_none());
        }

        // 3d. Non-empty response body -> checked in only after response body is drained.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = make_get_request::<M>("/body", "example.test");
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::GET, true));
            assert!(
                engine.core.pool.checkout(&key).is_none(),
                "connection must not return before response body is drained"
            );
            let body = rt.block_on(finished.bytes()).unwrap();
            assert_eq!(body, Bytes::from_static(b"hello"));
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "connection must return once response body reaches EOF"
            );
        }

        // 3e. Empty response body while upload is still open (request_body_empty == false) ->
        // finish_response spawns return completion rather than blocking, and checks in after upload ends.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let (req, body_tx) =
                make_post_stream_request::<M>("/up", "example.test", &box_stream_body);
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::POST, false));
            assert_eq!(finished.status(), StatusCode::OK);
            rt.run_until_stalled();
            assert!(
                engine.core.pool.checkout(&key).is_none(),
                "open upload prevents premature checkin"
            );
            body_tx
                .unbounded_send(Ok(Frame::data(Bytes::from_static(b"tail"))))
                .unwrap();
            drop(body_tx);
            rt.run_until_stalled();
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "spawned return completion must check in once upload ends"
            );
        }

        // 3f. Non-empty response body while upload is still open -> deferred H1 returns worker checks in.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let (req, body_tx) =
                make_post_stream_request::<M>("/up-body", "example.test", &box_stream_body);
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::POST, false));
            let body = rt.block_on(finished.bytes()).unwrap();
            assert_eq!(body, Bytes::from_static(b"done"));
            rt.run_until_stalled();
            assert!(engine.core.pool.checkout(&key).is_none());
            body_tx
                .unbounded_send(Ok(Frame::data(Bytes::from_static(b"end"))))
                .unwrap();
            drop(body_tx);
            rt.run_until_stalled();
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "deferred H1 returns worker must check in after upload ends"
            );
        }

        // 3g. 101 Switching Protocols -> attaches upgrade handoff and detaches from pool.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header(http::header::HOST, "example.test")
                .header(http::header::CONNECTION, "Upgrade")
                .header(http::header::UPGRADE, "websocket")
                .body(M::empty_body())
                .unwrap();
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let finished =
                rt.block_on(engine.finish_response(key.clone(), conn, resp, &Method::GET, true));
            assert_eq!(finished.status(), StatusCode::SWITCHING_PROTOCOLS);
            assert!(
                finished.pending_upgrade.is_some(),
                "101 response must attach mode-appropriate upgrade handoff"
            );
            assert!(engine.core.pool.checkout(&key).is_none());
        }

        // 3h. Sequential H1 reuse across two ordinary responses then a 101 upgrade on the
        // same connection (pins LocalMode begin_send + finish_headers(false) state reset).
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"GET /seq-1 "),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\none",
                )),
                ReadStep::WaitForWritten(b"GET /seq-2 "),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: keep-alive\r\n\r\ntwo",
                )),
                ReadStep::WaitForWritten(b"GET /seq-ws "),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();

            let resp1 = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    make_get_request::<M>("/seq-1", "example.test"),
                    uri.clone(),
                    None,
                    None,
                ))
                .unwrap();
            let fin1 =
                rt.block_on(engine.finish_response(key.clone(), conn, resp1, &Method::GET, true));
            assert_eq!(fin1.status(), StatusCode::OK);
            assert_eq!(
                rt.block_on(fin1.bytes()).unwrap(),
                Bytes::from_static(b"one")
            );

            let mut reused = engine
                .core
                .pool
                .checkout(&key)
                .expect("first H1 response must return connection to pool");
            let resp2 = rt
                .block_on(
                    engine.try_send_on_pooled_connection_with_first_byte_timeout(
                        &mut reused,
                        make_get_request::<M>("/seq-2", "example.test"),
                        uri.clone(),
                        None,
                        None,
                    ),
                )
                .map_err(PooledSendOutcome::into_error)
                .unwrap();
            let fin2 =
                rt.block_on(engine.finish_response(key.clone(), reused, resp2, &Method::GET, true));
            assert_eq!(fin2.status(), StatusCode::OK);
            assert_eq!(
                rt.block_on(fin2.bytes()).unwrap(),
                Bytes::from_static(b"two")
            );

            let mut upgraded = engine
                .core
                .pool
                .checkout(&key)
                .expect("second H1 response must return connection to pool");
            let ws_req = Request::builder()
                .method(Method::GET)
                .uri("/seq-ws")
                .header(http::header::HOST, "example.test")
                .header(http::header::CONNECTION, "Upgrade")
                .header(http::header::UPGRADE, "websocket")
                .body(M::empty_body())
                .unwrap();
            let resp3 = rt
                .block_on(
                    engine.try_send_on_pooled_connection_with_first_byte_timeout(
                        &mut upgraded,
                        ws_req,
                        uri.clone(),
                        None,
                        None,
                    ),
                )
                .map_err(PooledSendOutcome::into_error)
                .unwrap();
            let fin3 = rt.block_on(engine.finish_response(
                key.clone(),
                upgraded,
                resp3,
                &Method::GET,
                true,
            ));
            assert_eq!(fin3.status(), StatusCode::SWITCHING_PROTOCOLS);
            assert!(fin3.pending_upgrade.is_some());
            assert!(engine.core.pool.checkout(&key).is_none());
        }

        // 3i. H1 CONNECT 200 handoff -> attaches upgrade handoff and detaches from pool.
        {
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let stream = ScriptedHttpStream::new([
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )),
                ReadStep::Pending,
            ]);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let req = Request::builder()
                .method(Method::CONNECT)
                .uri("tunnel.test:443")
                .header(http::header::HOST, "tunnel.test:443")
                .body(M::empty_body())
                .unwrap();
            let resp = rt
                .block_on(engine.send_on_connection_with_first_byte_timeout(
                    &mut conn,
                    req,
                    Uri::from_static("http://tunnel.test:443/"),
                    None,
                    None,
                ))
                .unwrap();
            let finished = rt.block_on(engine.finish_response(
                key.clone(),
                conn,
                resp,
                &Method::CONNECT,
                true,
            ));
            assert_eq!(finished.status(), StatusCode::OK);
            assert!(
                finished.pending_upgrade.is_some(),
                "H1 CONNECT 200 response must attach mode-appropriate upgrade handoff"
            );
            assert!(engine.core.pool.checkout(&key).is_none());
        }
    }

    FakeRuntime::enter(|rt| {
        run_mode::<FakeRuntime, SendMode, _>(rt, |s| s, box_send_body);
    });
    FakeLocalRuntime::enter(|rt| {
        run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new, |b| Box::pin(b));
    });
}

// ── 4. FirstByte clearing asymmetry on pooled vs fresh send ───────────────────

#[test]
fn pooled_send_clears_first_byte_on_failed_error_while_fresh_send_preserves_it_in_both_modes() {
    fn run_mode<R, M, S>(rt: &FakeHandle, wrap_stream: impl Fn(ScriptedHttpStream) -> S)
    where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, NoopObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://example.test/fail");
        let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
            ScriptedConnector::new([]),
        ));

        // Pooled send: EOF after request write -> PooledSendOutcome::Failed -> clears FirstByte.
        let mut pooled_conn = rt
            .block_on(engine.connect_h1_with_observation(
                wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                    b"\r\n\r\n",
                )])),
                None,
                TaskGroup::default(),
            ))
            .unwrap();
        let pooled_fb = FirstByte::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        let pooled_res = rt.block_on(
            engine.try_send_on_pooled_connection_with_first_byte_timeout(
                &mut pooled_conn,
                make_get_request::<M>("/fail", "example.test"),
                uri.clone(),
                None,
                Some(&pooled_fb),
            ),
        );
        assert!(
            matches!(pooled_res, Err(PooledSendOutcome::Failed(_))),
            "expected PooledSendOutcome::Failed, got {:?}",
            pooled_res.err().map(PooledSendOutcome::into_error)
        );
        assert!(
            pooled_fb.deadline().is_none(),
            "pooled send failure must clear FirstByte"
        );

        // Fresh send: EOF after request write -> Err(AioductError) -> preserves FirstByte.
        let mut fresh_conn = rt
            .block_on(engine.connect_h1_with_observation(
                wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                    b"\r\n\r\n",
                )])),
                None,
                TaskGroup::default(),
            ))
            .unwrap();
        let fresh_fb = FirstByte::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        let fresh_res = rt.block_on(engine.send_on_connection_with_first_byte_timeout(
            &mut fresh_conn,
            make_get_request::<M>("/fail", "example.test"),
            uri,
            None,
            Some(&fresh_fb),
        ));
        assert!(
            matches!(fresh_res, Err(AioductError::HttpProtocol(_))),
            "expected Hyper EOF error, got {:?}",
            fresh_res.err()
        );
        assert!(
            fresh_fb.deadline().is_some(),
            "fresh send must leave FirstByte intact for H2Recovery::claim"
        );

        // Pooled send: closed sender before submit -> PooledSendOutcome::Recovered -> preserves FirstByte.
        let group = TaskGroup::default();
        let mut recovered_conn = rt
            .block_on(engine.connect_h1_with_observation(
                wrap_stream(ScriptedHttpStream::new([ReadStep::Pending])),
                None,
                group.clone(),
            ))
            .unwrap();
        group.close();
        rt.run_until_stalled();
        let recovered_fb = FirstByte::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        let recovered_res = rt.block_on(
            engine.try_send_on_pooled_connection_with_first_byte_timeout(
                &mut recovered_conn,
                make_get_request::<M>("/recovered", "example.test"),
                Uri::from_static("http://example.test/recovered"),
                None,
                Some(&recovered_fb),
            ),
        );
        assert!(matches!(
            recovered_res,
            Err(PooledSendOutcome::Recovered { .. })
        ));
        assert!(
            recovered_fb.deadline().is_some(),
            "pooled send Recovered must preserve FirstByte for the returned request"
        );
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s));
    FakeLocalRuntime::enter(|rt| run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new));
}

#[test]
fn send_on_connection_enforces_write_timeout_on_stalled_upload_in_both_modes() {
    fn run_mode<R, M, S>(
        rt: &FakeHandle,
        wrap_stream: impl Fn(ScriptedHttpStream) -> S,
        box_body: impl Fn(QueueBody) -> M::BoxBody,
    ) where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, NoopObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://example.test/stall-upload");
        let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
            ScriptedConnector::new([]),
        ));
        // Peer advertises SETTINGS_INITIAL_WINDOW_SIZE=1 so Hyper's H2 sender stalls on
        // flow control after sending 1 byte without allocating a large H1 write buffer.
        let make_stalled_h2 = || {
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SETTINGS_WINDOW_1)),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            rt.run_until_stalled();
            conn
        };
        let make_stalled_req = || {
            let body = box_body(QueueBody {
                frames: VecDeque::from([
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"a"))))),
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"b"))))),
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"c"))))),
                    Poll::Ready(None),
                ]),
            });
            Request::builder()
                .method(Method::POST)
                .uri("/stall-upload")
                .header(http::header::HOST, "example.test")
                .body(body)
                .unwrap()
        };

        // 1. Fresh send enforces WriteTimeout at 30ms.
        let mut fresh_conn = make_stalled_h2();
        {
            let mut fut = pin!(engine.send_on_connection_with_first_byte_timeout(
                &mut fresh_conn,
                make_stalled_req(),
                uri.clone(),
                Some(Duration::from_millis(30)),
                None,
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(29));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected WriteTimeout once upload stalls for 30ms");
            };
            assert!(matches!(err, AioductError::WriteTimeout), "got {err:?}");
        }
        assert_eq!(rt.pending_timers(), 0);

        // 2. Pooled send enforces WriteTimeout as PooledSendOutcome::Failed and clears FirstByte.
        let mut pooled_conn = make_stalled_h2();
        let pooled_fb = FirstByte::with_clock(
            engine.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        {
            let mut fut = pin!(
                engine.try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut pooled_conn,
                    make_stalled_req(),
                    uri,
                    Some(Duration::from_millis(30)),
                    Some(&pooled_fb),
                )
            );
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert!(
                pooled_fb.has_active(),
                "FirstByte must be armed while pooled send is in flight"
            );
            rt.advance(Duration::from_millis(29));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert!(pooled_fb.has_active());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(PooledSendOutcome::Failed(err))) =
                rt.poll_until_stalled(fut.as_mut())
            else {
                panic!("expected PooledSendOutcome::Failed(WriteTimeout)");
            };
            assert!(matches!(err, AioductError::WriteTimeout), "got {err:?}");
        }
        assert!(
            !pooled_fb.has_active(),
            "pooled WriteTimeout must clear FirstByte::active"
        );
        assert!(pooled_fb.deadline().is_none());
        assert_eq!(rt.pending_timers(), 0);
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s, box_send_body));
    FakeLocalRuntime::enter(|rt| {
        run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new, |b| Box::pin(b));
    });
}

// ── 5. dispatch_pooled_connection dual-mode tests ─────────────────────────────

#[test]
fn dispatch_pooled_connection_handles_response_continue_rebuild_retry_and_recover_h2_in_both_modes()
{
    fn run_mode<R, M, S>(rt: &FakeHandle, wrap_stream: impl Fn(ScriptedHttpStream) -> S)
    where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://example.test/res");

        // 5a. Healthy pooled H1 response -> Outcome::Response + checkout hit + ConnectionAcquired.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("example.test:80", ProtocolHint::Http1);
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                        )),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    key.clone(),
                    conn,
                    make_get_request::<M>("/res", "example.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "example.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let PooledDispatchStep::Outcome(DispatchOutcome::Response(resp)) = step else {
                panic!("expected PooledDispatchStep::Outcome(Response)");
            };
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                rt.block_on(resp.bytes()).unwrap(),
                Bytes::from_static(b"ok")
            );
            assert_eq!(engine.pool_stats().checkout_hits, 1);
            assert!(engine.core.pool.checkout(&key).is_some());
            assert!(
                observer
                    .events()
                    .contains(&"acquired:reused=true".to_owned())
            );
        }

        // 5b. Dead pooled H1 connection on replayable GET -> RebuildAndRetry -> ContinueFresh + RetryScheduled.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("example.test:80", ProtocolHint::Http1);
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                        b"\r\n\r\n",
                    )])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    key.clone(),
                    conn,
                    make_get_request::<M>("/stale", "example.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "example.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let PooledDispatchStep::ContinueFresh {
                pool_key: returned_key,
                request: rebuilt,
                clear_h3_alt_svc,
                ..
            } = step
            else {
                panic!("expected PooledDispatchStep::ContinueFresh after stale H1 rebuild");
            };
            assert_eq!(returned_key, key);
            assert_eq!(rebuilt.uri().path(), "/stale");
            assert!(!clear_h3_alt_svc);
            assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
            assert!(observer.events().contains(&"retry:stale".to_owned()));
        }

        // 5c. Pooled H2 sender closed before submit -> exact Recovered -> Outcome::Retry (zero rebuild).
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("example.test:80", ProtocolHint::H2c);
            let group = TaskGroup::default();
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                        ReadStep::Pending,
                    ])),
                    None,
                    group.clone(),
                ))
                .unwrap();
            rt.run_until_stalled();
            group.close();
            rt.run_until_stalled();

            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(
                    engine.dispatch_pooled_connection(
                        key,
                        conn,
                        Request::builder()
                            .method(Method::POST)
                            .uri("/unsent")
                            .header(http::header::HOST, "example.test")
                            .body(M::empty_body())
                            .unwrap(),
                        PooledDispatchContext {
                            original_uri: &uri,
                            host: "example.test",
                            replay_body: None,
                            timeouts,
                            connection_deadline: &mut timeouts.start_connection(),
                            write_timeout: None,
                            first_byte_timeout: None,
                            sign_stale_retries: false,
                            replay_policy: RequestReplayPolicy::new(
                                &Method::POST,
                                BodyReplayability::OneShot,
                            ),
                            can_stale_retry: false,
                            allow_h3_version_fallback: false,
                            h3_advertised: false,
                            alt_svc_match_key: None,
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: Some(&attempt_observer),
                            budget: &mut budget,
                            retry_peers: None,
                            capture_retry_after_receipt: false,
                            capture_cache_request_time: false,
                        },
                    ),
                )
                .unwrap();
            let PooledDispatchStep::Outcome(DispatchOutcome::Retry(recovered)) = step else {
                panic!("expected PooledDispatchStep::Outcome(Retry) for closed H2 sender");
            };
            assert_eq!(recovered.uri().path(), "/unsent");
            assert!(
                !observer.events().iter().any(|e| e.starts_with("retry:")),
                "exact H2 return must not emit transport retry rebuild event"
            );
        }

        // 5d. Pooled H2 REFUSED_STREAM -> Outcome::RecoverH2.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let key = http_pool_key("example.test:80", ProtocolHint::H2c);
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                        ReadStep::WaitForH2StreamHeaders(1),
                        ReadStep::Bytes(Bytes::from_static(H2_RST_REFUSED_STREAM_1)),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            rt.run_until_stalled();
            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    key,
                    conn,
                    make_get_request::<M>("/refused", "example.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "example.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            assert!(
                matches!(
                    step,
                    PooledDispatchStep::Outcome(DispatchOutcome::RecoverH2(_))
                ),
                "expected PooledDispatchStep::Outcome(RecoverH2)"
            );
        }

        // 5e. Closed H1 pooled sender before submit -> PooledSendOutcome::Recovered ->
        // PooledDispatchStep::ContinueFresh without rebuild (one-shot POST, zero retry events).
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("example.test:80", ProtocolHint::Http1);
            let group = TaskGroup::default();
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::Pending])),
                    None,
                    group.clone(),
                ))
                .unwrap();
            group.close();
            rt.run_until_stalled();

            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(
                    engine.dispatch_pooled_connection(
                        key.clone(),
                        conn,
                        Request::builder()
                            .method(Method::POST)
                            .uri("/h1-recovered")
                            .header(http::header::HOST, "example.test")
                            .body(M::empty_body())
                            .unwrap(),
                        PooledDispatchContext {
                            original_uri: &uri,
                            host: "example.test",
                            replay_body: None,
                            timeouts,
                            connection_deadline: &mut timeouts.start_connection(),
                            write_timeout: None,
                            first_byte_timeout: None,
                            sign_stale_retries: false,
                            replay_policy: RequestReplayPolicy::new(
                                &Method::POST,
                                BodyReplayability::OneShot,
                            ),
                            can_stale_retry: false,
                            allow_h3_version_fallback: false,
                            h3_advertised: false,
                            alt_svc_match_key: None,
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: Some(&attempt_observer),
                            budget: &mut budget,
                            retry_peers: None,
                            capture_retry_after_receipt: false,
                            capture_cache_request_time: false,
                        },
                    ),
                )
                .unwrap();
            let PooledDispatchStep::ContinueFresh {
                pool_key: returned_key,
                request: recovered,
                clear_h3_alt_svc,
                ..
            } = step
            else {
                panic!("expected PooledDispatchStep::ContinueFresh for closed H1 sender");
            };
            assert_eq!(returned_key, key);
            assert_eq!(recovered.uri().path(), "/h1-recovered");
            assert!(!clear_h3_alt_svc);
            assert_eq!(engine.pool_stats().stale_reuse_retries, 1);
            assert!(
                !observer.events().iter().any(|e| e.starts_with("retry:")),
                "exact H1 recovery must not emit transport retry rebuild event"
            );
        }

        // 5f. Already-expired recovery deadline aborts before writing any bytes to the socket.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([])).observer(observer),
            );
            let key = http_pool_key("example.test:80", ProtocolHint::Http1);
            let stream = ScriptedHttpStream::new([ReadStep::Pending]);
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream.clone()),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let bounded = AttemptTimeouts::with_clock(
                engine.core.clock.clock_for_runtime::<R>(),
                None,
                Some(Duration::from_millis(5)),
            );
            let recovery = bounded.request_deadline();
            rt.advance(Duration::from_millis(5));

            let mut budget = StaleReplayBudget::default();
            let err = rt
                .block_on(engine.dispatch_pooled_connection(
                    key,
                    conn,
                    make_get_request::<M>("/expired", "example.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "example.test",
                        replay_body: None,
                        timeouts: bounded,
                        connection_deadline: &mut bounded.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .err()
                .expect("expired recovery deadline must fail");
            assert!(matches!(err, AioductError::Timeout), "got {err:?}");
            assert_eq!(stream.written_len(), 0);
        }

        // 5g. Non-replayable POST EOF on pooled H1 propagates Err cleanly without retry.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([])).observer(observer),
            );
            let timeouts = engine_timeouts(&engine);
            let key = http_pool_key("example.test:80", ProtocolHint::Http1);
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                        b"\r\n\r\n",
                    )])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let mut budget = StaleReplayBudget::default();
            let err = rt
                .block_on(
                    engine.dispatch_pooled_connection(
                        key,
                        conn,
                        Request::builder()
                            .method(Method::POST)
                            .uri("/non-replayable")
                            .header(http::header::HOST, "example.test")
                            .body(M::empty_body())
                            .unwrap(),
                        PooledDispatchContext {
                            original_uri: &uri,
                            host: "example.test",
                            replay_body: None,
                            timeouts,
                            connection_deadline: &mut timeouts.start_connection(),
                            write_timeout: None,
                            first_byte_timeout: None,
                            sign_stale_retries: false,
                            replay_policy: RequestReplayPolicy::new(
                                &Method::POST,
                                BodyReplayability::OneShot,
                            ),
                            can_stale_retry: false,
                            allow_h3_version_fallback: false,
                            h3_advertised: false,
                            alt_svc_match_key: None,
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: None,
                            budget: &mut budget,
                            retry_peers: None,
                            capture_retry_after_receipt: false,
                            capture_cache_request_time: false,
                        },
                    ),
                )
                .err()
                .expect("non-replayable POST EOF must propagate error");
            assert!(matches!(err, AioductError::HttpProtocol(_)), "got {err:?}");
            assert_eq!(engine.pool_stats().stale_reuse_retries, 0);
        }
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s));
    FakeLocalRuntime::enter(|rt| run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new));
}

#[test]
fn dispatch_pooled_connection_tracks_coalesced_421_and_auto_h1_owner_in_both_modes() {
    fn run_mode<R, M, S>(rt: &FakeHandle, wrap_stream: impl Fn(ScriptedHttpStream) -> S)
    where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + EngineMode<R, ScriptedConnector, NoopObserver>
            + ConnectProtocolMode<R, S>,
    {
        // 1. Coalesced checkout hit + 421 Misdirected Request -> records coalesced hit,
        //    emits PoolLookupResult::Coalesced, and inserts RejectedAlias extension.
        {
            let uri = Uri::from_static("http://alias.test/coalesced");
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let timeouts = engine_timeouts(&engine);
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let owner_key = http_pool_key("origin.test:80", ProtocolHint::Http1);
            let alias_key = http_pool_key("alias.test:80", ProtocolHint::Http1);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            conn.key = Some(owner_key);

            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    alias_key,
                    conn,
                    make_get_request::<M>("/coalesced", "alias.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "alias.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let PooledDispatchStep::Outcome(DispatchOutcome::Response(resp)) = step else {
                panic!("expected 421 response");
            };
            assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
            assert!(
                resp.extensions().get::<Arc<RejectedAlias>>().is_some(),
                "421 on coalesced connection must attach RejectedAlias extension"
            );
            assert_eq!(engine.pool_stats().checkout_coalesced_hits, 1);
            assert_eq!(engine.pool_stats().checkout_hits, 0);
            assert!(
                observer
                    .events()
                    .contains(&format!("pool_lookup:{:?}", PoolLookupResult::Coalesced))
            );
        }

        // 2. End-to-end auto_h1_owner contract: matching conn.key returns to auto_owner,
        //    whereas non-matching conn.key (None) stays under h1_key.
        {
            let uri = Uri::from_static("http://fallback.test/h1");
            let engine = build_engine(HttpEngineBuilder::<R, _, _, M>::new(
                ScriptedConnector::new([]),
            ));
            let timeouts = engine_timeouts(&engine);
            let h1_key = http_pool_key("fallback.test:80", ProtocolHint::Http1);
            let auto_owner = http_pool_key("fallback.test:80", ProtocolHint::Auto);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            conn.key = Some(auto_owner.clone());

            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    h1_key.clone(),
                    conn,
                    make_get_request::<M>("/h1", "fallback.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "fallback.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: Some(&auto_owner),
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let PooledDispatchStep::Outcome(DispatchOutcome::Response(resp)) = step else {
                panic!("expected auto_h1_owner response");
            };
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(engine.core.pool.checkout(&h1_key).is_none());
            assert!(
                engine.core.pool.checkout(&auto_owner).is_some(),
                "connection must return to auto_h1_owner pool key"
            );

            // Mismatch case (conn.key == None): must NOT overwrite pool_key with auto_owner.
            let unowned_conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            assert!(unowned_conn.key.is_none());
            let mut budget = StaleReplayBudget::default();
            let step = rt
                .block_on(engine.dispatch_pooled_connection(
                    h1_key.clone(),
                    unowned_conn,
                    make_get_request::<M>("/h1-unowned", "fallback.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "fallback.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut timeouts.start_connection(),
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: Some(&auto_owner),
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let PooledDispatchStep::Outcome(DispatchOutcome::Response(resp)) = step else {
                panic!("expected unowned auto_h1_owner mismatch response");
            };
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(
                engine.core.pool.checkout(&auto_owner).is_none(),
                "unowned connection must not be checked in under auto_h1_owner"
            );
            assert!(
                engine.core.pool.checkout(&h1_key).is_some(),
                "unowned connection must return to h1_key"
            );
        }
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s));
    FakeLocalRuntime::enter(|rt| run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new));
}

// ── 6. establish_direct_or_proxy_tcp dual-mode tests ──────────────────────────

#[test]
fn establish_direct_or_proxy_tcp_handles_force_addr_preresolved_and_dns_observation_in_both_modes()
{
    fn run_mode<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ProxyMode<R, ScriptedConnector>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let uri = Uri::from_static("http://direct.test/ping");
        let destination = ProxyDispatchRoute::resolve(&uri, None, None, ProtocolHint::Http1, None)
            .unwrap()
            .destination()
            .clone();
        let forced: SocketAddr = "192.0.2.10:80".parse().unwrap();
        let pre_addr: SocketAddr = "192.0.2.20:80".parse().unwrap();
        let dns_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));
        let dns_addr = SocketAddr::new(dns_ip, 80);

        // 6a. force_addr skips DNS (BypassedByConfiguration) and dials forced addr directly.
        {
            let observer = RecordingObserver::new();
            let resolver = ScriptedResolver::ok(dns_addr);
            let connector = ScriptedConnector::new([vec![ReadStep::Pending]]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                    .observer(observer.clone())
                    .resolver(resolver.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: Some(&attempt_observer),
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let (conn, token) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: Some(forced),
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert!(token.is_none());
            assert_eq!(conn.remote_addr, Some(forced));
            assert_eq!(connector.dialed(), vec![forced]);
            assert_eq!(resolver.calls(), 0);
            assert!(observer.events().contains(&format!(
                "acq_skip:{:?}:{:?}",
                ConnectionAcquisitionPhase::Dns,
                PhaseSkipReason::BypassedByConfiguration
            )));
        }

        // 6b. pre_resolved_addrs Ok reuses addresses without invoking resolver.
        {
            let observer = RecordingObserver::new();
            let resolver = ScriptedResolver::ok(dns_addr);
            let connector = ScriptedConnector::new([vec![ReadStep::Pending]]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                    .observer(observer.clone())
                    .resolver(resolver.clone()),
            );
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let (conn, _) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: Some(Ok(vec![pre_addr])),
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert_eq!(conn.remote_addr, Some(pre_addr));
            assert_eq!(connector.dialed(), vec![pre_addr]);
            assert_eq!(resolver.calls(), 0);
            let recorded = observer.events();
            assert!(recorded.contains(&"conn_established".to_owned()));
            assert!(!recorded.contains(&format!(
                "conn_start:{:?}",
                ConnectionEstablishmentPhase::Dns
            )));
            assert!(!recorded.contains(&"conn_est_failed".to_owned()));
        }

        // 6c. pre_resolved_addrs Err emits EstablishmentFailed and never dials.
        {
            let observer = RecordingObserver::new();
            let resolver = ScriptedResolver::ok(dns_addr);
            let connector = ScriptedConnector::new([]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                    .observer(observer.clone())
                    .resolver(resolver.clone()),
            );
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let err = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: Some(Err(AioductError::Io(crate::IoError::new(
                            io::ErrorKind::Other,
                            "dns: pre-dns boom",
                        )))),
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .err()
                .expect("pre-resolved error must propagate");
            assert!(err.is_dns() && err.to_string().contains("pre-dns boom"));
            assert!(connector.dialed().is_empty());
            assert_eq!(resolver.calls(), 0);
            let recorded = observer.events();
            assert!(recorded.contains(&"conn_est_failed".to_owned()));
            assert!(
                !recorded.contains(&"conn_est_cancelled".to_owned()),
                "reported failure must not also emit cancellation on drop"
            );
        }

        // 6d. Fresh DNS resolution emits DNS start/done on success and EstablishmentFailed on error.
        {
            let observer = RecordingObserver::new();
            let resolver = ScriptedResolver::ok(dns_addr);
            let connector = ScriptedConnector::new([vec![ReadStep::Pending]]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                    .observer(observer.clone())
                    .resolver(resolver.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: Some(&attempt_observer),
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let (conn, _) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert_eq!(conn.remote_addr, Some(dns_addr));
            assert_eq!(resolver.calls(), 1);
            assert_eq!(connector.dialed(), vec![dns_addr]);
            let recorded = observer.events();
            assert!(recorded.contains(&format!(
                "conn_start:{:?}",
                ConnectionEstablishmentPhase::Dns
            )));
            assert!(recorded.contains(&format!(
                "conn_done:{:?}",
                ConnectionEstablishmentPhase::Dns
            )));
            assert!(recorded.contains(&format!("acq_start:{:?}", ConnectionAcquisitionPhase::Dns)));
            assert!(recorded.contains(&format!("acq_done:{:?}", ConnectionAcquisitionPhase::Dns)));
        }

        {
            let observer = RecordingObserver::new();
            let resolver = ScriptedResolver::err("nxdomain");
            let connector = ScriptedConnector::new([]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone())
                    .observer(observer.clone())
                    .resolver(resolver.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: Some(&attempt_observer),
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let err = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .err()
                .expect("dns failure must propagate");
            assert!(err.is_dns(), "expected dns error, got {err:?}");
            assert_eq!(resolver.calls(), 1);
            assert!(connector.dialed().is_empty());
            let recorded = observer.events();
            assert!(recorded.contains(&"conn_est_failed".to_owned()));
            assert!(recorded.contains(&format!("acq_fail:{:?}", ConnectionAcquisitionPhase::Dns)));
        }

        // 6e. ProxyPlan::Standard dials the proxy endpoint and returns an established connection.
        {
            let proxy_addr: SocketAddr = "192.0.2.99:8080".parse().unwrap();
            let settings = ProxySettings::all(ProxyConfig::http("http://192.0.2.99:8080").unwrap());
            let route =
                ProxyDispatchRoute::resolve(&uri, None, Some(&settings), ProtocolHint::Http1, None)
                    .unwrap();
            let proxy_plan = ProxyPlan::Standard(Box::new(
                route
                    .establishment_plan()
                    .unwrap()
                    .expect("standard proxy plan"),
            ));
            let observer = RecordingObserver::new();
            let connector = ScriptedConnector::new([vec![
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )),
                ReadStep::Pending,
            ]]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).observer(observer),
            );
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let (conn, token) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: Some(&proxy_plan),
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert!(token.is_none());
            assert_eq!(conn.remote_addr, Some(proxy_addr));
            assert_eq!(connector.dialed(), vec![proxy_addr]);
        }

        // 6f. ProxyPlan::AdaptiveH2c handles both H2c probe success and H1 fallback token handoff.
        {
            let proxy_addr: SocketAddr = "192.0.2.99:8080".parse().unwrap();
            let settings = ProxySettings::all(ProxyConfig::http("http://192.0.2.99:8080").unwrap());
            let route = ProxyDispatchRoute::resolve(
                &uri,
                None,
                Some(&settings),
                ProtocolHint::AdaptiveH2c,
                None,
            )
            .unwrap();
            let make_adaptive_plan = || {
                ProxyPlan::AdaptiveH2c(Box::new(AdaptiveProxyPlan {
                    h2_plan: route
                        .establishment_plan_with_protocol(ProtocolHint::H2c)
                        .unwrap()
                        .expect("h2 proxy plan"),
                    h1_plan: route
                        .establishment_plan_with_protocol(ProtocolHint::Http1)
                        .unwrap()
                        .expect("h1 proxy plan"),
                    probe_key: H2cProbeKey::new(
                        Scheme::HTTP,
                        uri.authority().unwrap().clone(),
                        route.pool_identity(),
                        None,
                    ),
                }))
            };
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let key = http_pool_key("direct.test:80", ProtocolHint::AdaptiveH2c);

            // H2c probe succeeds directly through proxy tunnel.
            let observer = RecordingObserver::new();
            let h2_connector = ScriptedConnector::new([vec![
                ReadStep::WaitForWritten(b"\r\n\r\n"),
                ReadStep::Bytes(Bytes::from_static(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )),
                ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                ReadStep::Pending,
            ]]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(h2_connector.clone()).observer(observer),
            );
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let adaptive_plan = make_adaptive_plan();
            let (conn, token) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: Some(&adaptive_plan),
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert_eq!(conn.version(), Version::HTTP_2);
            assert!(token.is_none());
            assert_eq!(h2_connector.dialed(), vec![proxy_addr]);

            // H2c probe rejected (EOF before SETTINGS) -> falls back to H1 with pending probe token.
            let observer = RecordingObserver::new();
            let fallback_connector = ScriptedConnector::new([
                vec![
                    ReadStep::WaitForWritten(b"\r\n\r\n"),
                    ReadStep::Bytes(Bytes::from_static(
                        b"HTTP/1.1 200 Connection Established\r\n\r\n",
                    )),
                ],
                vec![
                    ReadStep::WaitForWritten(b"\r\n\r\n"),
                    ReadStep::Bytes(Bytes::from_static(
                        b"HTTP/1.1 200 Connection Established\r\n\r\n",
                    )),
                    ReadStep::Pending,
                ],
            ]);
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(fallback_connector.clone()).observer(observer),
            );
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let adaptive_plan = make_adaptive_plan();
            let (conn, token) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: Some(&adaptive_plan),
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            assert_eq!(conn.version(), Version::HTTP_11);
            assert!(
                token.is_some(),
                "AdaptiveH2c H1 fallback must surface probe token"
            );
            assert_eq!(fallback_connector.dialed(), vec![proxy_addr, proxy_addr]);
        }
    }

    FakeRuntime::enter(run_mode::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run_mode::<FakeLocalRuntime, LocalMode>);
}

// ── 7. publish_and_send_fresh_connection dual-mode tests ──────────────────────

#[test]
fn publish_and_send_fresh_connection_shares_h2_multiplex_and_finishes_h1_in_both_modes() {
    fn run_mode<R, M, S>(rt: &FakeHandle, wrap_stream: impl Fn(ScriptedHttpStream) -> S)
    where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://fresh.test/data");

        // 7a. Fresh H1 connection: attaches reservation, sends, emits ConnectionAcquired(Fresh),
        //     and checks back into pool via finish_response.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("fresh.test:80", ProtocolHint::Http1);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfresh",
                        )),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let mut budget = StaleReplayBudget::default();
            let outcome = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key.clone(),
                    active,
                    (conn, None),
                    make_get_request::<M>("/data", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: true,
                        recovery: crate::client::DispatchDeadline::none(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let DispatchOutcome::Response(resp) = outcome else {
                panic!("expected fresh H1 response");
            };
            assert_eq!(
                rt.block_on(resp.bytes()).unwrap(),
                Bytes::from_static(b"fresh")
            );
            assert!(
                observer
                    .events()
                    .contains(&"acquired:reused=false".to_owned())
            );
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "fresh H1 connection must check into pool after body EOF"
            );
        }

        // 7b. Fresh H2 connection: share_and_spawn_multiplex immediately publishes the H2
        //     connection for concurrent multiplexing, and returns Response on 200 OK.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let key = http_pool_key("fresh.test:80", ProtocolHint::H2c);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                        ReadStep::WaitForH2StreamHeaders(1),
                        ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            rt.run_until_stalled();
            let mut budget = StaleReplayBudget::default();
            let outcome = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key.clone(),
                    active,
                    (conn, None),
                    make_get_request::<M>("/data", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: true,
                        recovery: crate::client::DispatchDeadline::none(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let DispatchOutcome::Response(resp) = outcome else {
                panic!("expected fresh H2 response");
            };
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(
                observer
                    .events()
                    .contains(&"acquired:reused=false".to_owned())
            );
            assert!(
                engine.core.pool.is_reaper_spawned(),
                "reusable H2 publish must spawn the pool idle reaper"
            );
            assert!(
                engine.core.pool.checkout(&key).is_some(),
                "fresh H2 connection must be shared in pool for concurrent multiplexers"
            );
        }

        // 7c. Fresh H2 REFUSED_STREAM -> Outcome::RecoverH2.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([])).observer(observer),
            );
            let key = http_pool_key("fresh.test:80", ProtocolHint::H2c);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                        ReadStep::WaitForH2StreamHeaders(1),
                        ReadStep::Bytes(Bytes::from_static(H2_RST_REFUSED_STREAM_1)),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            rt.run_until_stalled();
            let mut budget = StaleReplayBudget::default();
            let outcome = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key,
                    active,
                    (conn, None),
                    make_get_request::<M>("/refused", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: true,
                        recovery: crate::client::DispatchDeadline::none(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            assert!(
                matches!(outcome, DispatchOutcome::RecoverH2(_)),
                "fresh H2 REFUSED_STREAM must yield RecoverH2"
            );
        }

        // 7d. Fresh H2 with no_connection_reuse / can_use_pooled_connection == false ->
        //     returns 200 OK without checking the H2 sender into the pool or spawning a reaper.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer)
                    .no_connection_reuse(),
            );
            let key = http_pool_key("fresh.test:80", ProtocolHint::H2c);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let conn = rt
                .block_on(engine.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(ScriptedHttpStream::new([
                        ReadStep::Bytes(Bytes::from_static(H2_SERVER_SETTINGS)),
                        ReadStep::WaitForH2StreamHeaders(1),
                        ReadStep::Bytes(Bytes::from_static(H2_OK_200_HEADERS)),
                        ReadStep::Pending,
                    ])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            rt.run_until_stalled();
            let mut budget = StaleReplayBudget::default();
            let outcome = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key.clone(),
                    active,
                    (conn, None),
                    make_get_request::<M>("/noreuse-h2", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: false,
                        recovery: crate::client::DispatchDeadline::none(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .unwrap();
            let DispatchOutcome::Response(resp) = outcome else {
                panic!("expected fresh H2 response with no_connection_reuse");
            };
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(
                engine.core.pool.checkout(&key).is_none(),
                "can_use_pooled_connection == false must not publish H2 connection to pool"
            );
            assert!(
                !engine.core.pool.is_reaper_spawned(),
                "no_connection_reuse H2 publish must not spawn the pool idle reaper"
            );
        }

        // 7e. Already-expired recovery deadline aborts before writing any request bytes.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([])).observer(observer),
            );
            let key = http_pool_key("fresh.test:80", ProtocolHint::Http1);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let stream = ScriptedHttpStream::new([ReadStep::Pending]);
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(stream.clone()),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let bounded = AttemptTimeouts::with_clock(
                engine.core.clock.clock_for_runtime::<R>(),
                None,
                Some(Duration::from_millis(5)),
            );
            let recovery = bounded.request_deadline();
            rt.advance(Duration::from_millis(5));
            let mut budget = StaleReplayBudget::default();
            let err = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key,
                    active,
                    (conn, None),
                    make_get_request::<M>("/expired", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: true,
                        recovery,
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .err()
                .expect("expired fresh recovery deadline must fail");
            assert!(matches!(err, AioductError::Timeout), "got {err:?}");
            assert_eq!(stream.written_len(), 0);
        }

        // 7f. Fresh H1 EOF after request write propagates Err cleanly through classify_fresh_send_result.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([])).observer(observer),
            );
            let key = http_pool_key("fresh.test:80", ProtocolHint::Http1);
            let (_dials, active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                        b"\r\n\r\n",
                    )])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let mut budget = StaleReplayBudget::default();
            let err = rt
                .block_on(engine.publish_and_send_fresh_connection(
                    key.clone(),
                    active,
                    (conn, None),
                    make_get_request::<M>("/eof", "fresh.test"),
                    FreshSendContext {
                        original_uri: &uri,
                        write_timeout: None,
                        first_byte_timeout: None,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_use_pooled_connection: true,
                        recovery: crate::client::DispatchDeadline::none(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ))
                .err()
                .expect("fresh H1 EOF must propagate error");
            assert!(matches!(err, AioductError::HttpProtocol(_)), "got {err:?}");
            assert!(engine.core.pool.checkout(&key).is_none());
        }
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s));
    FakeLocalRuntime::enter(|rt| run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new));
}

// ── 8. Cancellation & LocalH1Handoff error-cleanup dual-mode tests ────────────

#[test]
fn dispatch_common_cancellation_and_local_handoff_error_cleanup_in_both_modes() {
    fn run_mode<R, M, S>(
        rt: &FakeHandle,
        wrap_stream: impl Fn(ScriptedHttpStream) -> S,
        expect_local_handoff: bool,
    ) where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, PendingConnector, RecordingObserver>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ProxyMode<R, PendingConnector>
            + ProxyMode<R, ScriptedConnector>
            + ConnectProtocolMode<
                R,
                <M as crate::client::tcp_dial::TcpMode<R, PendingConnector>>::Stream,
            > + ConnectProtocolMode<R, <M as ProxyMode<R, PendingConnector>>::ProxyStream>
            + ConnectProtocolMode<
                R,
                <M as crate::client::tcp_dial::TcpMode<R, ScriptedConnector>>::Stream,
            > + ConnectProtocolMode<R, <M as ProxyMode<R, ScriptedConnector>>::ProxyStream>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://cancel.test/item");
        let destination = ProxyDispatchRoute::resolve(&uri, None, None, ProtocolHint::Http1, None)
            .unwrap()
            .destination()
            .clone();
        let pre_addr: SocketAddr = "192.0.2.44:80".parse().unwrap();

        // 8a. Dropping establish_direct_or_proxy_tcp mid-DNS emits acq_cancelled:Dns then
        //     conn_est_cancelled and cancels the registered connect-deadline timer.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(PendingConnector)
                    .observer(observer.clone())
                    .resolver(PendingResolver),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: Some(&attempt_observer),
            };
            let timed = AttemptTimeouts::with_clock(
                engine.core.clock.clock_for_runtime::<R>(),
                Some(Duration::from_secs(5)),
                None,
            );
            let timed_deadline = timed.start_connection_for(timed.request_deadline());
            let key = http_pool_key("cancel.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            {
                let mut fut = pin!(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: None,
                        connection_deadline: timed_deadline,
                    },
                ));
                assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                assert_eq!(
                    rt.pending_timers(),
                    2,
                    "connect and resolver deadline timers must be registered while DNS lookup is pending"
                );
            }
            let recorded = observer.events();
            let acq_idx = recorded
                .iter()
                .position(|e| e == &format!("acq_cancelled:{:?}", ConnectionAcquisitionPhase::Dns))
                .expect("mid-DNS cancel must emit acq_cancelled:Dns");
            let est_idx = recorded
                .iter()
                .position(|e| e == "conn_est_cancelled")
                .expect("mid-DNS cancel must emit conn_est_cancelled");
            assert!(
                acq_idx < est_idx,
                "DNS acquisition scope must drop before EstablishmentScope: {recorded:?}"
            );
            assert_eq!(rt.pending_timers(), 0);
        }

        // 8b. Dropping establish_direct_or_proxy_tcp mid-dial with pre_resolved_addrs: Some(Ok)
        //     parks in TcpConnect, keeps EstablishmentScope armed, and emits conn_est_cancelled.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(PendingConnector).observer(observer.clone()),
            );
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let key = http_pool_key("cancel.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            {
                let mut fut = pin!(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: None,
                        pre_resolved_addrs: Some(Ok(vec![pre_addr])),
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ));
                assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            }
            let recorded = observer.events();
            assert!(recorded.contains(&format!(
                "conn_start:{:?}",
                ConnectionEstablishmentPhase::TcpConnect
            )));
            assert!(
                recorded.contains(&"conn_est_cancelled".to_owned()),
                "mid-dial drop after pre_resolved_addrs Ok must emit conn_est_cancelled: {recorded:?}"
            );
            assert!(!recorded.contains(&"conn_est_failed".to_owned()));
        }

        // 8c. Dropping dispatch_pooled_connection mid-send on a real pool-attached H1 connection
        //     releases pool occupancy and closes the connection's task group.
        {
            let observer = RecordingObserver::new();
            let connector = ScriptedConnector::new([vec![ReadStep::Pending]]);
            let engine =
                build_engine(HttpEngineBuilder::<R, _, _, M>::new(connector).observer(observer));
            let direct = DirectRoute {
                uri: &uri,
                destination: &destination,
                probe_key: None,
                auto_h1_owner: None,
                observer: None,
            };
            let mut key = http_pool_key("cancel.test:80", ProtocolHint::Http1);
            let (mut dials, mut active) = engine.core.pool.reserve_tcp(&key).unwrap();
            let (mut conn, _) = rt
                .block_on(engine.establish_direct_or_proxy_tcp(
                    &mut dials,
                    &mut active,
                    EstablishTcpContext {
                        direct: &direct,
                        proxy_plan: None,
                        force_addr: Some(pre_addr),
                        pre_resolved_addrs: None,
                        connection_deadline: engine_timeouts(&engine).start_connection(),
                    },
                ))
                .unwrap();
            engine
                .core
                .pool
                .attach_tcp(&mut key, &mut conn, &mut active);
            active.established(&conn);
            drop(active);
            engine.core.pool.checkin(key.clone(), conn);
            let conn = engine
                .core
                .pool
                .checkout(&key)
                .expect("checked-in H1 connection must check out");
            let group = conn
                .task_group
                .clone()
                .expect("established H1 connection must own a TaskGroup");
            let mut budget = StaleReplayBudget::default();
            {
                let timeouts = engine_timeouts(&engine);
                let mut connection_deadline = timeouts.start_connection();
                let mut fut = pin!(engine.dispatch_pooled_connection(
                    key.clone(),
                    conn,
                    make_get_request::<M>("/pending", "cancel.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "cancel.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut connection_deadline,
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::GET,
                            BodyReplayability::Empty,
                        ),
                        can_stale_retry: true,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ));
                assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                let active_stats = engine.pool_stats();
                assert_eq!(active_stats.connections, 1);
                assert_eq!(active_stats.in_flight_requests, 1);
                assert!(!group.is_closing());
            }
            rt.run_until_stalled();
            assert!(
                group.is_closing(),
                "cancelled H1 send must close task group"
            );
            assert!(engine.core.pool.checkout(&key).is_none());
            let stats = engine.pool_stats();
            assert_eq!(stats.connections, 0);
            assert_eq!(stats.in_flight_requests, 0);
        }

        // 8d. LocalH1SendGuard resets LocalH1Handoff back to Idle on pooled Err (Failed &
        //     Recovered), fresh Err, and mid-send future cancellation while conn stays alive.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(PendingConnector).observer(observer),
            );
            // Pooled send: EOF (Failed) then closed sender (Recovered).
            let mut pooled_conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                        b"\r\n\r\n",
                    )])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            let first_err = rt.block_on(
                engine.try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut pooled_conn,
                    make_get_request::<M>("/err-1", "cancel.test"),
                    uri.clone(),
                    None,
                    None,
                ),
            );
            assert!(matches!(first_err, Err(PooledSendOutcome::Failed(_))));
            assert_eq!(pooled_conn.local_h1_handoff.is_some(), expect_local_handoff);
            if let Some(handoff) = &pooled_conn.local_h1_handoff {
                assert!(handoff.is_idle(), "Failed send must reset handoff to Idle");
            }
            let second_err = rt.block_on(
                engine.try_send_on_pooled_connection_with_first_byte_timeout(
                    &mut pooled_conn,
                    make_get_request::<M>("/err-2", "cancel.test"),
                    uri.clone(),
                    None,
                    None,
                ),
            );
            assert!(matches!(
                second_err,
                Err(PooledSendOutcome::Recovered { .. })
            ));
            if let Some(handoff) = &pooled_conn.local_h1_handoff {
                assert!(
                    handoff.is_idle(),
                    "Recovered send must reset handoff to Idle"
                );
            }

            // Fresh send error resets handoff to Idle.
            let mut fresh_conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::WaitForWritten(
                        b"\r\n\r\n",
                    )])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            assert_eq!(fresh_conn.local_h1_handoff.is_some(), expect_local_handoff);
            let fresh_err = rt.block_on(engine.send_on_connection_with_first_byte_timeout(
                &mut fresh_conn,
                make_get_request::<M>("/fresh-err", "cancel.test"),
                uri.clone(),
                None,
                None,
            ));
            assert!(matches!(fresh_err, Err(AioductError::HttpProtocol(_))));
            if let Some(handoff) = &fresh_conn.local_h1_handoff {
                assert!(
                    handoff.is_idle(),
                    "fresh send error must reset handoff to Idle"
                );
            }

            // Mid-send cancellation while conn remains alive resets handoff to Idle immediately.
            let mut cancel_conn = rt
                .block_on(engine.connect_h1_with_observation(
                    wrap_stream(ScriptedHttpStream::new([ReadStep::Pending])),
                    None,
                    TaskGroup::default(),
                ))
                .unwrap();
            assert_eq!(cancel_conn.local_h1_handoff.is_some(), expect_local_handoff);
            let handoff_clone = cancel_conn.local_h1_handoff.clone();
            {
                let mut fut = pin!(
                    engine.try_send_on_pooled_connection_with_first_byte_timeout(
                        &mut cancel_conn,
                        make_get_request::<M>("/cancel-in-flight", "cancel.test"),
                        uri,
                        None,
                        None,
                    )
                );
                assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
                if let Some(handoff) = &handoff_clone {
                    assert!(
                        !handoff.is_idle(),
                        "handoff must be AwaitingHeaders while send is in flight"
                    );
                }
            }
            if let Some(handoff) = &cancel_conn.local_h1_handoff {
                assert!(
                    handoff.is_idle(),
                    "RAII SendGuard must reset handoff to Idle on mid-send cancellation"
                );
            }
        }
    }

    FakeRuntime::enter(|rt| run_mode::<FakeRuntime, SendMode, _>(rt, |s| s, false));
    FakeLocalRuntime::enter(|rt| {
        run_mode::<FakeLocalRuntime, LocalMode, _>(rt, LocalStream::new, true);
    });
}

#[test]
fn adaptive_h2c_reuse_settings_ack_broken_pipe_and_pre_submit_window_keep_deadline_and_zero_retries()
 {
    // Scripted H2 wire stream supporting delayed SETTINGS, injected BrokenPipe
    // specifically on SETTINGS ACK, and post-submit RST_STREAM / BrokenPipe.
    struct AckFaultStreamState {
        incoming: VecDeque<u8>,
        written: Vec<u8>,
        read_waker: Option<Waker>,
        fail_settings_ack: bool,
        ack_failed: bool,
        fail_next_write: bool,
        eof: bool,
    }

    #[derive(Clone)]
    struct AckFaultStream {
        state: Arc<Mutex<AckFaultStreamState>>,
    }

    impl AckFaultStream {
        fn new() -> Self {
            Self::with_settings_ack_fault(false)
        }

        fn failing_settings_ack() -> Self {
            Self::with_settings_ack_fault(true)
        }

        fn with_settings_ack_fault(fail_settings_ack: bool) -> Self {
            Self {
                state: Arc::new(Mutex::new(AckFaultStreamState {
                    incoming: VecDeque::new(),
                    written: Vec::new(),
                    read_waker: None,
                    fail_settings_ack,
                    ack_failed: false,
                    fail_next_write: false,
                    eof: false,
                })),
            }
        }

        fn push_incoming(&self, bytes: &[u8]) {
            let waker = {
                let mut st = self.state.lock().unwrap();
                st.incoming.extend(bytes);
                st.read_waker.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        fn written_snapshot(&self) -> Vec<u8> {
            self.state.lock().unwrap().written.clone()
        }

        fn ack_failed(&self) -> bool {
            self.state.lock().unwrap().ack_failed
        }

        fn inject_write_failure(&self) {
            self.state.lock().unwrap().fail_next_write = true;
        }
    }

    impl PollRead for AckFaultStream {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            let mut st = self.state.lock().unwrap();
            if !st.incoming.is_empty() {
                let n = st.incoming.len().min(buf.len());
                for slot in &mut buf[..n] {
                    *slot = st.incoming.pop_front().unwrap();
                }
                return Poll::Ready(Ok(ReadStatus::Bytes(n)));
            }
            if st.eof {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            st.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl PollWrite for AckFaultStream {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            const SETTINGS_ACK: [u8; 9] = [0, 0, 0, 4, 1, 0, 0, 0, 0];
            let mut st = self.state.lock().unwrap();
            if st.fail_next_write {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected post-submit write failure",
                )));
            }
            if st.fail_settings_ack && buf.starts_with(&SETTINGS_ACK) {
                st.ack_failed = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "injected SETTINGS ACK failure",
                )));
            }
            st.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for AckFaultStream {
        fn set_keepalive(
            &self,
            _time: Duration,
            _interval: Option<Duration>,
            _retries: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    fn settings_empty() -> Vec<u8> {
        let mut buf = bytes::BytesMut::new();
        frame::encode_settings(&[], &mut buf);
        buf.to_vec()
    }

    fn rst_refused_wire(stream_id: u32) -> Vec<u8> {
        let mut wire = bytes::BytesMut::new();
        frame::encode_rst_stream(stream_id, Reason::RefusedStream, &mut wire);
        wire.to_vec()
    }

    fn goaway_calm_wire() -> Vec<u8> {
        let mut wire = bytes::BytesMut::new();
        frame::encode_goaway(0, Reason::EnhanceYourCalm, &mut wire);
        wire.to_vec()
    }

    /// One-shot body that fires an injected hook on the second `is_end_stream()`
    /// call (inside `UploadProgress::prepare_for_mode` right after `budget.sending`),
    /// exercising the post-`is_ready()` `PreSubmitRejected` rollback deterministically.
    struct CloseOnSecondCheckBody {
        chunk: Option<Bytes>,
        checks: AtomicUsize,
        on_second_check: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl CloseOnSecondCheckBody {
        fn new(chunk: &'static [u8], hook: impl FnOnce() + Send + 'static) -> Self {
            Self {
                chunk: Some(Bytes::from_static(chunk)),
                checks: AtomicUsize::new(0),
                on_second_check: Mutex::new(Some(Box::new(hook))),
            }
        }
    }

    impl Body for CloseOnSecondCheckBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.chunk.take().map(|bytes| Ok(Frame::data(bytes))))
        }

        fn is_end_stream(&self) -> bool {
            let n = self.checks.fetch_add(1, Ordering::SeqCst);
            if n == 1
                && let Some(cb) = self.on_second_check.lock().unwrap().take()
            {
                cb();
            }
            self.chunk.is_none()
        }
    }

    fn make_one_shot_post<M: ExecutionMode>(
        uri: &str,
        box_body: impl FnOnce(StreamBody<mpsc::UnboundedReceiver<BodyFrameResult>>) -> M::BoxBody,
    ) -> Request<M::BoxBody> {
        let (tx, rx) = mpsc::unbounded();
        tx.unbounded_send(Ok(Frame::data(Bytes::from_static(b"once"))))
            .unwrap();
        tx.close_channel();
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .body(box_body(StreamBody::new(rx)))
            .unwrap()
    }

    type OnAcquiredHook = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

    #[derive(Clone, Default)]
    struct CloseDriverOnAcquired {
        fired: Arc<AtomicBool>,
        on_acquired: OnAcquiredHook,
    }

    impl CloseDriverOnAcquired {
        fn set_hook(&self, hook: impl FnOnce() + Send + 'static) {
            *self.on_acquired.lock().unwrap() = Some(Box::new(hook));
        }

        fn fired(&self) -> bool {
            self.fired.load(Ordering::SeqCst)
        }
    }

    impl Observer for CloseDriverOnAcquired {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = crate::observer::NoopConnectionObservation;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (Interest::CONNECTION_ACQUISITION, self.clone())
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, crate::observer::NoopConnectionObservation)
        }
    }

    impl RequestObservation for CloseDriverOnAcquired {
        fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
            if matches!(event, ConnectionAcquisitionEvent::ConnectionAcquired { .. })
                && let Some(cb) = self.on_acquired.lock().unwrap().take()
            {
                self.fired.store(true, Ordering::SeqCst);
                cb();
            }
        }
    }

    fn run_mode<R, M, S>(
        rt: &FakeHandle,
        wrap_stream: impl Fn(AckFaultStream) -> S,
        box_body: impl Fn(StreamBody<mpsc::UnboundedReceiver<BodyFrameResult>>) -> M::BoxBody,
        box_hook_body: impl Fn(CloseOnSecondCheckBody) -> M::BoxBody,
    ) where
        R: RuntimeCompletion,
        S: PollRead + PollWrite + Unpin + 'static,
        M: EngineMode<R, ScriptedConnector, NoopObserver>
            + EngineMode<R, ScriptedConnector, CloseDriverOnAcquired>
            + ConnectProtocolMode<R, S>
            + DispatchTransportMode<R>,
    {
        // 1. Both poll orders (driver-first AND waiter-first) after SETTINGS ACK
        //    BrokenPipe must return `PooledDispatchStep::Reacquire` with 0 stale retries,
        //    preserving the original virtual-clock connection deadline and intact body.
        for driver_first in [true, false] {
            let engine = HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                .build()
                .unwrap();
            let stream = AckFaultStream::failing_settings_ack();
            let group = TaskGroup::default();
            let conn = rt
                .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                    wrap_stream(stream.clone()),
                    None,
                    group.clone(),
                ))
                .unwrap();
            let uri = Uri::from_static("http://adaptive.test/upload");
            let pool_key = http_pool_key("adaptive.test:80", ProtocolHint::AdaptiveH2c);
            let conn = M::share_and_spawn_multiplex(&engine.inner.core, &pool_key, conn, true);

            let timeouts = AttemptTimeouts::with_clock(
                engine.inner.core.clock.clock_for_runtime::<R>(),
                Some(Duration::from_millis(165)),
                None,
            );
            let recovery = timeouts.request_deadline();
            let mut connection_deadline = timeouts.start_connection_for(recovery);
            let original_deadline = connection_deadline.acquisition_deadline().end();
            let mut budget = StaleReplayBudget::default();

            let step = {
                let mut dispatch = pin!(engine.inner.dispatch_pooled_connection(
                    pool_key.clone(),
                    conn,
                    make_one_shot_post::<M>("http://adaptive.test/upload", &box_body),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "adaptive.test",
                        replay_body: None,
                        timeouts,
                        connection_deadline: &mut connection_deadline,
                        write_timeout: None,
                        first_byte_timeout: None,
                        sign_stale_retries: false,
                        replay_policy: RequestReplayPolicy::new(
                            &Method::POST,
                            BodyReplayability::OneShot,
                        ),
                        can_stale_retry: false,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
                        capture_retry_after_receipt: false,
                        capture_cache_request_time: false,
                    },
                ));
                assert!(
                    rt.poll_until_stalled(dispatch.as_mut()).is_pending(),
                    "adaptive reuse must wait for peer SETTINGS"
                );

                // Advance 110ms (simulating dial delay) and deliver peer SETTINGS so
                // H2Driver attempts SETTINGS ACK and fails with BrokenPipe.
                rt.advance(Duration::from_millis(110));
                stream.push_incoming(&settings_empty());
                if driver_first {
                    rt.run_until_stalled();
                }
                rt.block_on(dispatch)
                    .expect("preface failure on reuse must return Reacquire, not fatal error")
            };
            let PooledDispatchStep::Reacquire(_, unsent) = step else {
                panic!("expected Reacquire on driver_first={driver_first}");
            };
            assert!(stream.ack_failed());
            assert!(
                !h2_client_sent_stream_headers(&stream.written_snapshot(), 1),
                "broken sender must never serialize request headers"
            );
            assert_eq!(engine.inner.core.pool.snapshot().stale_reuse_retries, 0);
            assert_eq!(
                connection_deadline.acquisition_deadline().end(),
                original_deadline,
                "connection_deadline must NOT be restarted on pre-submit Reacquire"
            );
            assert_eq!(
                rt.block_on(unsent.into_body().collect())
                    .unwrap()
                    .to_bytes(),
                Bytes::from_static(b"once")
            );
            rt.run_until_stalled();
            group.close();
            rt.block_on(group.drained());
        }

        // 2. Micro-window across observation callback: SETTINGS already confirmed
        //    Valid, then driver closes with BrokenPipe during `ConnectionAcquired`
        //    callback BEFORE `try_send_request` runs -> pre-submit check maps to
        //    `Reacquire` with 0 stale retries, unchanged deadline, and unarmed FirstByte.
        let observer = CloseDriverOnAcquired::default();
        let engine = HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
            .observer(observer.clone())
            .build()
            .unwrap();

        let stream = AckFaultStream::new();
        let group = TaskGroup::default();
        let conn = rt
            .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream.clone()),
                None,
                group.clone(),
            ))
            .unwrap();
        stream.push_incoming(&settings_empty());
        rt.run_until_stalled();

        let control = match &conn.conn {
            crate::pool::HttpConnection::H2(h2) => Arc::clone(h2.control()),
            _ => panic!("expected H2"),
        };
        let obs_clock = engine.inner.core.clock.clock_for_runtime::<R>();
        observer.set_hook(move || {
            control.mark_transport_closing(
                Some(AioductError::HttpProtocol(HttpProtocolError::Io {
                    kind: io::ErrorKind::BrokenPipe,
                    os_code: None,
                    message: "closed during ConnectionAcquired callback".to_owned(),
                })),
                obs_clock.now(),
            );
        });

        let uri = Uri::from_static("http://adaptive.test/micro-window");
        let pool_key = http_pool_key("adaptive.test:80", ProtocolHint::AdaptiveH2c);
        let conn = M::share_and_spawn_multiplex(&engine.inner.core, &pool_key, conn, true);

        let handle = RequestObservationHandle::new(
            &*engine.observer,
            RequestInfo {
                method: &Method::POST,
                initial_uri: &uri,
            },
            None,
        );
        let attempt_observer = handle
            .as_ref()
            .and_then(RequestObservationHandle::attempt_observer);

        let timeouts = AttemptTimeouts::with_clock(
            engine.inner.core.clock.clock_for_runtime::<R>(),
            Some(Duration::from_millis(165)),
            None,
        );
        let recovery = timeouts.request_deadline();
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let original_deadline = connection_deadline.acquisition_deadline().end();
        let first_byte = FirstByte::with_clock(
            engine.inner.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        let mut budget = StaleReplayBudget::default();

        let step = rt
            .block_on(engine.inner.dispatch_pooled_connection(
                pool_key.clone(),
                conn,
                make_one_shot_post::<M>("http://adaptive.test/micro-window", &box_body),
                PooledDispatchContext {
                    original_uri: &uri,
                    host: "adaptive.test",
                    replay_body: None,
                    timeouts,
                    connection_deadline: &mut connection_deadline,
                    write_timeout: None,
                    first_byte_timeout: Some(&first_byte),
                    sign_stale_retries: false,
                    replay_policy: RequestReplayPolicy::new(
                        &Method::POST,
                        BodyReplayability::OneShot,
                    ),
                    can_stale_retry: false,
                    allow_h3_version_fallback: false,
                    h3_advertised: false,
                    alt_svc_match_key: None,
                    auto_h1_owner: None,
                    recovery,
                    attempt_observer: attempt_observer.as_ref(),
                    budget: &mut budget,
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("synchronous pre-submit rejection on adaptive reuse must Reacquire");

        assert!(observer.fired());
        assert!(
            !first_byte.has_active(),
            "FirstByte must stay disarmed across pre-submit Reacquire"
        );
        let PooledDispatchStep::Reacquire(_, unsent) = step else {
            panic!("expected Reacquire on pre-submit rejection");
        };
        assert_eq!(engine.inner.core.pool.snapshot().stale_reuse_retries, 0);
        assert_eq!(
            connection_deadline.acquisition_deadline().end(),
            original_deadline
        );
        assert_eq!(
            rt.block_on(unsent.into_body().collect())
                .unwrap()
                .to_bytes(),
            Bytes::from_static(b"once")
        );
        group.close();
        rt.block_on(group.drained());

        // 2b. Micro-window AFTER `budget.sending` (between `is_ready()` and
        //     `try_send_request`): `PreSubmitRejected -> Reacquire` rolls back
        //     `RetryPeers` + `budget.peers`, clears `FirstByte`, and preserves the
        //     intact one-shot body with 0 stale retries.
        let engine_rb = HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
            .build()
            .unwrap();
        let stream_rb = AckFaultStream::new();
        let group_rb = TaskGroup::default();
        let mut conn_rb = rt
            .block_on(engine_rb.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream_rb.clone()),
                None,
                group_rb.clone(),
            ))
            .unwrap();
        conn_rb.set_test_member(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080), 1);
        stream_rb.push_incoming(&settings_empty());
        rt.run_until_stalled();
        let rb_control = match &conn_rb.conn {
            crate::pool::HttpConnection::H2(h2) => Arc::clone(h2.control()),
            _ => panic!("expected H2"),
        };
        let conn_rb = M::share_and_spawn_multiplex(&engine_rb.inner.core, &pool_key, conn_rb, true);

        let rb_clock = engine_rb.inner.core.clock.clock_for_runtime::<R>();
        let rb_req = Request::builder()
            .method(Method::POST)
            .uri("http://adaptive.test/rollback")
            .body(box_hook_body(CloseOnSecondCheckBody::new(
                b"once",
                move || {
                    rb_control.mark_transport_closing(
                        Some(AioductError::HttpProtocol(HttpProtocolError::Io {
                            kind: io::ErrorKind::BrokenPipe,
                            os_code: None,
                            message: "closed after budget.sending".to_owned(),
                        })),
                        rb_clock.now(),
                    );
                },
            )))
            .unwrap();
        let timeouts_rb = AttemptTimeouts::with_clock(
            engine_rb.inner.core.clock.clock_for_runtime::<R>(),
            Some(Duration::from_millis(200)),
            None,
        );
        let recovery_rb = timeouts_rb.request_deadline();
        let mut deadline_rb = timeouts_rb.start_connection_for(recovery_rb);
        let first_byte_rb = FirstByte::with_clock(
            engine_rb.inner.core.clock.clock_for_runtime::<R>(),
            Duration::from_millis(50),
        );
        let mut retry_peers = RetryPeers::default();
        let mut budget_rb = StaleReplayBudget::for_dispatch(Some(&retry_peers));
        let step_rb = rt
            .block_on(engine_rb.inner.dispatch_pooled_connection(
                pool_key.clone(),
                conn_rb,
                rb_req,
                PooledDispatchContext {
                    original_uri: &uri,
                    host: "adaptive.test",
                    replay_body: None,
                    timeouts: timeouts_rb,
                    connection_deadline: &mut deadline_rb,
                    write_timeout: Some(Duration::from_secs(5)),
                    first_byte_timeout: Some(&first_byte_rb),
                    sign_stale_retries: false,
                    replay_policy: RequestReplayPolicy::new(
                        &Method::POST,
                        BodyReplayability::OneShot,
                    ),
                    can_stale_retry: false,
                    allow_h3_version_fallback: false,
                    h3_advertised: false,
                    alt_svc_match_key: None,
                    auto_h1_owner: None,
                    recovery: recovery_rb,
                    attempt_observer: None,
                    budget: &mut budget_rb,
                    retry_peers: Some(&mut retry_peers),
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ))
            .expect("PreSubmitRejected after budget.sending must Reacquire");
        let PooledDispatchStep::Reacquire(_, unsent_rb) = step_rb else {
            panic!("expected Reacquire after PreSubmitRejected");
        };
        assert!(
            retry_peers.is_empty(),
            "RetryPeers must roll back on PreSubmitRejected -> Reacquire"
        );
        assert!(
            !first_byte_rb.has_active(),
            "FirstByte must be cleared on PreSubmitRejected -> Reacquire"
        );
        assert_eq!(engine_rb.inner.core.pool.snapshot().stale_reuse_retries, 0);
        assert_eq!(
            rt.block_on(unsent_rb.into_body().collect())
                .unwrap()
                .to_bytes(),
            Bytes::from_static(b"once")
        );
        group_rb.close();
        rt.block_on(group_rb.drained());

        // 2c. Same-read SETTINGS + GOAWAY on a reused adaptive h2c sender retires
        //     and returns Reacquire with 0 stale retries and intact one-shot body.
        let engine_sg = HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
            .build()
            .unwrap();
        let stream_sg = AckFaultStream::new();
        let group_sg = TaskGroup::default();
        let conn_sg = rt
            .block_on(engine_sg.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream_sg.clone()),
                None,
                group_sg.clone(),
            ))
            .unwrap();
        let conn_sg = M::share_and_spawn_multiplex(&engine_sg.inner.core, &pool_key, conn_sg, true);
        let timeouts_sg = AttemptTimeouts::with_clock(
            engine_sg.inner.core.clock.clock_for_runtime::<R>(),
            Some(Duration::from_millis(200)),
            None,
        );
        let recovery_sg = timeouts_sg.request_deadline();
        let mut deadline_sg = timeouts_sg.start_connection_for(recovery_sg);
        let mut budget_sg = StaleReplayBudget::default();
        let step_sg = {
            let mut dispatch_sg = pin!(engine_sg.inner.dispatch_pooled_connection(
                pool_key.clone(),
                conn_sg,
                make_one_shot_post::<M>("http://adaptive.test/same-read", &box_body),
                PooledDispatchContext {
                    original_uri: &uri,
                    host: "adaptive.test",
                    replay_body: None,
                    timeouts: timeouts_sg,
                    connection_deadline: &mut deadline_sg,
                    write_timeout: None,
                    first_byte_timeout: None,
                    sign_stale_retries: false,
                    replay_policy: RequestReplayPolicy::new(
                        &Method::POST,
                        BodyReplayability::OneShot,
                    ),
                    can_stale_retry: false,
                    allow_h3_version_fallback: false,
                    h3_advertised: false,
                    alt_svc_match_key: None,
                    auto_h1_owner: None,
                    recovery: recovery_sg,
                    attempt_observer: None,
                    budget: &mut budget_sg,
                    retry_peers: None,
                    capture_retry_after_receipt: false,
                    capture_cache_request_time: false,
                },
            ));
            assert!(rt.poll_until_stalled(dispatch_sg.as_mut()).is_pending());
            let mut combined = settings_empty();
            combined.extend_from_slice(&goaway_calm_wire());
            stream_sg.push_incoming(&combined);
            rt.block_on(dispatch_sg)
                .expect("same-read SETTINGS + GOAWAY on reuse must Reacquire")
        };
        let PooledDispatchStep::Reacquire(_, unsent_sg) = step_sg else {
            panic!("expected Reacquire on same-read SETTINGS + GOAWAY");
        };
        assert!(!h2_client_sent_stream_headers(
            &stream_sg.written_snapshot(),
            1
        ));
        assert_eq!(engine_sg.inner.core.pool.snapshot().stale_reuse_retries, 0);
        assert_eq!(
            rt.block_on(unsent_sg.into_body().collect())
                .unwrap()
                .to_bytes(),
            Bytes::from_static(b"once")
        );
        group_sg.close();
        rt.block_on(group_sg.drained());

        // 3. Shared H2 dying from KeepAliveTimeout (HttpProtocolError::Timeout) during
        //    `wait_preface_for_reuse` must retire and return Reacquire rather than aborting
        //    the adaptive caller as a connect timeout; caller's own deadline still aborts.
        let engine = HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
            .build()
            .unwrap();
        let stream_ka = AckFaultStream::new();
        let group_ka = TaskGroup::default();
        let conn_ka = rt
            .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream_ka),
                None,
                group_ka.clone(),
            ))
            .unwrap();
        let ka_control = match &conn_ka.conn {
            crate::pool::HttpConnection::H2(h2) => Arc::clone(h2.control()),
            _ => panic!("expected H2"),
        };
        let conn_ka = M::share_and_spawn_multiplex(&engine.inner.core, &pool_key, conn_ka, true);

        let timeouts_ka = AttemptTimeouts::with_clock(
            engine.inner.core.clock.clock_for_runtime::<R>(),
            Some(Duration::from_millis(200)),
            None,
        );
        let recovery_ka = timeouts_ka.request_deadline();
        let mut deadline_ka = timeouts_ka.start_connection_for(recovery_ka);
        let mut budget_ka = StaleReplayBudget::default();
        let mut dispatch_ka = pin!(engine.inner.dispatch_pooled_connection(
            pool_key.clone(),
            conn_ka,
            make_one_shot_post::<M>("http://adaptive.test/keepalive", &box_body),
            PooledDispatchContext {
                original_uri: &uri,
                host: "adaptive.test",
                replay_body: None,
                timeouts: timeouts_ka,
                connection_deadline: &mut deadline_ka,
                write_timeout: None,
                first_byte_timeout: None,
                sign_stale_retries: false,
                replay_policy: RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot),
                can_stale_retry: false,
                allow_h3_version_fallback: false,
                h3_advertised: false,
                alt_svc_match_key: None,
                auto_h1_owner: None,
                recovery: recovery_ka,
                attempt_observer: None,
                budget: &mut budget_ka,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
        assert!(rt.poll_until_stalled(dispatch_ka.as_mut()).is_pending());
        rt.advance(Duration::from_millis(50));
        ka_control.mark_transport_closing(
            Some(AioductError::HttpProtocol(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                message: "HTTP/2 keep-alive ping timed out".to_owned(),
            })),
            engine.inner.core.clock.clock_for_runtime::<R>().now(),
        );
        let step_ka = rt
            .block_on(dispatch_ka)
            .expect("shared connection KeepAliveTimeout must trigger Reacquire, not abort caller");
        assert!(matches!(step_ka, PooledDispatchStep::Reacquire(_, _)));
        assert_eq!(engine.inner.core.pool.snapshot().stale_reuse_retries, 0);
        group_ka.close();
        rt.block_on(group_ka.drained());

        // 4. Control group: failure AFTER submission (RST_STREAM(REFUSED_STREAM) or
        //    post-submit BrokenPipe) follows existing replay evidence & StaleReplayBudget
        //    instead of free Reacquire.
        let stream = AckFaultStream::new();
        let group = TaskGroup::default();
        let conn = rt
            .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream.clone()),
                None,
                group.clone(),
            ))
            .unwrap();
        stream.push_incoming(&settings_empty());
        rt.run_until_stalled();

        let uri = Uri::from_static("http://adaptive.test/post-submit");
        let conn = M::share_and_spawn_multiplex(&engine.inner.core, &pool_key, conn, true);

        let timeouts = AttemptTimeouts::with_clock(
            engine.inner.core.clock.clock_for_runtime::<R>(),
            None,
            None,
        );
        let recovery = timeouts.request_deadline();
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut budget = StaleReplayBudget::default();

        // 4a. One-shot POST rejected via REFUSED_STREAM AFTER submission -> fails
        //     (cannot rebuild one-shot body) instead of free Reacquire.
        let mut dispatch = pin!(engine.inner.dispatch_pooled_connection(
            pool_key.clone(),
            conn,
            make_one_shot_post::<M>("http://adaptive.test/post-submit", &box_body),
            PooledDispatchContext {
                original_uri: &uri,
                host: "adaptive.test",
                replay_body: None,
                timeouts,
                connection_deadline: &mut connection_deadline,
                write_timeout: None,
                first_byte_timeout: None,
                sign_stale_retries: false,
                replay_policy: RequestReplayPolicy::new(&Method::POST, BodyReplayability::OneShot),
                can_stale_retry: false,
                allow_h3_version_fallback: false,
                h3_advertised: false,
                alt_svc_match_key: None,
                auto_h1_owner: None,
                recovery,
                attempt_observer: None,
                budget: &mut budget,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
        assert!(rt.poll_until_stalled(dispatch.as_mut()).is_pending());
        assert!(h2_client_sent_stream_headers(&stream.written_snapshot(), 1));
        stream.push_incoming(&rst_refused_wire(1));
        let err = rt
            .block_on(dispatch)
            .err()
            .expect("one-shot POST cannot replay after post-submit REFUSED_STREAM");
        assert!(
            err.http_protocol()
                .is_some_and(HttpProtocolError::is_remote_h2_refused_stream)
        );
        assert_eq!(engine.inner.core.pool.snapshot().stale_reuse_retries, 0);

        // 4b. Replayable GET on a post-submit BrokenPipe uses StaleReplayBudget
        //     (increments stale_reuse_retries and restarts connection_deadline).
        let stream2 = AckFaultStream::new();
        let group2 = TaskGroup::default();
        let conn2 = rt
            .block_on(engine.inner.connect_h2_prior_knowledge_with_observation(
                wrap_stream(stream2.clone()),
                None,
                group2.clone(),
            ))
            .unwrap();
        stream2.push_incoming(&settings_empty());
        rt.run_until_stalled();
        let conn2 = M::share_and_spawn_multiplex(&engine.inner.core, &pool_key, conn2, true);

        let mut budget2 = StaleReplayBudget::default();
        let mut deadline2 = timeouts.start_connection_for(recovery);
        let mut dispatch2 = pin!(engine.inner.dispatch_pooled_connection(
            pool_key,
            conn2,
            make_get_request::<M>("http://adaptive.test/post-submit", "adaptive.test"),
            PooledDispatchContext {
                original_uri: &uri,
                host: "adaptive.test",
                replay_body: None,
                timeouts,
                connection_deadline: &mut deadline2,
                write_timeout: None,
                first_byte_timeout: None,
                sign_stale_retries: false,
                replay_policy: RequestReplayPolicy::new(&Method::GET, BodyReplayability::Empty),
                can_stale_retry: true,
                allow_h3_version_fallback: false,
                h3_advertised: false,
                alt_svc_match_key: None,
                auto_h1_owner: None,
                recovery,
                attempt_observer: None,
                budget: &mut budget2,
                retry_peers: None,
                capture_retry_after_receipt: false,
                capture_cache_request_time: false,
            },
        ));
        assert!(rt.poll_until_stalled(dispatch2.as_mut()).is_pending());
        assert!(h2_client_sent_stream_headers(
            &stream2.written_snapshot(),
            1
        ));
        stream2.inject_write_failure();
        stream2.push_incoming(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        let step2 = rt
            .block_on(dispatch2)
            .expect("replayable GET recovers from post-submit BrokenPipe via StaleReplayBudget");
        assert!(
            matches!(step2, PooledDispatchStep::ContinueFresh { .. }),
            "post-submit GET failure must go through stale rebuild/recovery"
        );
        assert_eq!(engine.inner.core.pool.snapshot().stale_reuse_retries, 1);

        group.close();
        group2.close();
        rt.block_on(group.drained());
        rt.block_on(group2.drained());
    }

    FakeRuntime::enter(|rt| {
        run_mode::<FakeRuntime, SendMode, AckFaultStream>(rt, |s| s, box_send_body, box_send_body);
    });
    FakeLocalRuntime::enter(|rt| {
        run_mode::<FakeLocalRuntime, LocalMode, LocalStream<AckFaultStream>>(
            rt,
            LocalStream::new,
            |b| Box::pin(b),
            |b| Box::pin(b),
        );
    });
}

#[test]
fn adaptive_h2c_normalizes_https_route_and_first_byte_clears_on_pre_submit_reacquire() {
    FakeRuntime::enter(|rt| {
        let engine =
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(ScriptedConnector::new([]))
                .build()
                .unwrap();

        // Direct HTTPS with AdaptiveH2c normalizes to ProtocolHint::Auto so it
        // shares the normal HTTPS pool and never constructs an h2c probe key.
        let https_uri = Uri::from_static("https://secure.example.test/resource");
        let timeouts = AttemptTimeouts::with_clock(
            engine.inner.core.clock.clock_for_runtime::<FakeRuntime>(),
            None,
            None,
        );
        let budget = StaleReplayBudget::default();
        let plan = DispatchRoutePlan::resolve(
            &engine.inner.core,
            DispatchRouteInput {
                original_uri: &https_uri,
                request_method: &Method::GET,
                request_version: Version::HTTP_11,
                fresh_connection_required: false,
                recovering_421: false,
                protocol_hint: ProtocolHint::AdaptiveH2c,
                force_addr: None,
                body_replayability: BodyReplayability::Empty,
                budget: &budget,
                timeouts,
                first_byte_timeout: None,
            },
        )
        .unwrap();
        assert_eq!(plan.effective_protocol, ProtocolHint::Auto);
        assert_eq!(plan.pool_key.protocol, ProtocolHint::Auto);
        assert!(plan.h2c_probe_key.is_none());

        // `FirstByte::clear_request` disarms an armed empty-body completion
        // signal so subsequent reacquire does not carry a stale timer.
        let clock = engine.inner.core.clock.clock_for_runtime::<FakeRuntime>();
        let first_byte = FirstByte::with_clock(clock, Duration::from_millis(50));
        let req = make_get_request::<SendMode>("http://adaptive.test/empty", "adaptive.test");
        let mut prepared = first_byte.prepare_for_mode::<SendMode>(req);
        assert!(first_byte.has_active());
        assert!(first_byte.deadline().is_some());
        first_byte.clear_request(&mut prepared);
        assert!(!first_byte.has_active());
        assert!(first_byte.deadline().is_none());
        let mut expired = pin!(first_byte.expired::<FakeRuntime>());
        rt.advance(Duration::from_millis(100));
        assert!(rt.poll_until_stalled(expired.as_mut()).is_pending());
        // Re-preparing on a new connection arms a fresh deadline relative to current clock.
        let _reprepared = first_byte.prepare_for_mode::<SendMode>(prepared);
        assert_eq!(
            first_byte.deadline(),
            Some(clock.now().plus(Duration::from_millis(50)))
        );
    });
}

#[cfg(feature = "rustls")]
#[test]
fn service_binding_tier1_waits_for_disposal_before_tier2_under_cap_one() {
    use std::net::Ipv6Addr;

    use super::service_binding::{ServiceBindingTcpAttempt, ServiceBindingTcpContext};
    use crate::client::service_binding::{
        ServiceBindingHttp3Mode, client_alpn_support, plan_https_candidates,
    };
    use crate::error::PoolLimitKind;
    use crate::{ServiceBindingAnswer, ServiceEndpoint};

    #[derive(Clone)]
    struct DelayedTier1Connector {
        seen: Arc<Mutex<Vec<SocketAddr>>>,
        held_tier1_lifetime: Arc<Mutex<Option<TransportLifetime>>>,
    }

    impl ConnectorSend for DelayedTier1Connector {
        type Stream = TcpTransport<ScriptedHttpStream>;

        async fn connect(
            &self,
            addr: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            self.seen.lock().unwrap().push(addr);
            if addr.is_ipv6() {
                // Simulate delayed background disposal after a fast Tier 1 ECONNREFUSED:
                // hold `TransportLifetime` until the test finishes it explicitly.
                *self.held_tier1_lifetime.lock().unwrap() = Some(lifetime);
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                TcpTransport::connected(Ok(ScriptedHttpStream::new([ReadStep::Pending])), lifetime)
            }
        }
    }

    let tier1_addr: SocketAddr = (IpAddr::V6(Ipv6Addr::LOCALHOST), 443).into();
    let tier2_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 443).into();

    FakeRuntime::enter(|rt| {
        let connector = DelayedTier1Connector {
            seen: Arc::new(Mutex::new(Vec::new())),
            held_tier1_lifetime: Arc::new(Mutex::new(None)),
        };
        let resolver = ScriptedResolver::ok(tier2_addr);
        let engine = HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector.clone())
            .resolver(resolver)
            .pool_max_connections_per_key(1)
            .pool_connection_wait_timeout(Duration::ZERO)
            .build()
            .unwrap();

        let mut answer = ServiceBindingAnswer::empty();
        answer
            .endpoints
            .push(ServiceEndpoint::new(1, "stale-edge.example."));
        answer
            .additional_addresses
            .insert("stale-edge.example.".to_owned(), vec![tier1_addr.ip()]);

        let support = client_alpn_support(
            ProtocolHint::Auto,
            ServiceBindingHttp3Mode::Disabled,
            &[b"h2".to_vec(), b"http/1.1".to_vec()],
        );
        let candidates = plan_https_candidates(&answer, 443, support, false);
        assert_eq!(candidates.len(), 1);
        let candidate = &candidates[0];

        let uri = Uri::from_static("http://stale-glue.example:443/");
        let destination = ProxyDispatchRoute::resolve(&uri, None, None, ProtocolHint::Http1, None)
            .unwrap()
            .destination()
            .clone();
        let cand_key = PoolKey::with_hint(
            Scheme::HTTP,
            uri.authority().unwrap().clone(),
            ProtocolHint::Auto,
        );
        let direct = DirectRoute {
            uri: &uri,
            destination: &destination,
            probe_key: None,
            auto_h1_owner: None,
            observer: None,
        };
        let mut pool_miss_recorded = false;
        let mut connection_deadline =
            AttemptTimeouts::for_runtime::<FakeRuntime>(Some(Duration::from_secs(2)), None)
                .start_connection();

        let mut attempt = pin!(engine.inner.try_establish_service_binding_tcp_candidate(
            ServiceBindingTcpContext {
                candidate,
                answer: &answer,
                cand_key: &cand_key,
                direct: &direct,
                reuse: true,
                version_fallback: false,
                alias_tls: None,
                excluded: None,
                pool_miss_recorded: &mut pool_miss_recorded,
                connection_deadline: &mut connection_deadline,
            },
        ));

        // While Tier 1's failed candidate has not finished disposing, Tier 2
        // MUST wait for disposal instead of failing with `PoolLimit`.
        match rt.poll_until_stalled(attempt.as_mut()) {
            Poll::Pending => {}
            Poll::Ready(Ok(ServiceBindingTcpAttempt::Failed { error, .. })) => {
                panic!("Tier 2 raced Tier 1 disposal and failed with: {error:?}");
            }
            Poll::Ready(Err(error)) => {
                assert!(
                    !matches!(
                        error.unwrap_context(),
                        AioductError::PoolLimit {
                            kind: PoolLimitKind::MaxConnectionsPerKey,
                            limit: Some(1),
                        }
                    ),
                    "Tier 2 hit PoolLimit before Tier 1 disposed: {error:?}"
                );
                panic!("unexpected error: {error:?}");
            }
            Poll::Ready(Ok(_)) => panic!("Tier 2 ran before Tier 1 finished disposing"),
        }
        assert_eq!(connector.seen.lock().unwrap().as_slice(), &[tier1_addr]);

        let lifetime = connector
            .held_tier1_lifetime
            .lock()
            .unwrap()
            .take()
            .expect("Tier 1 must have captured TransportLifetime");
        lifetime.finish(Ok(()));

        match rt.block_on(attempt).expect("Tier 2 should succeed") {
            ServiceBindingTcpAttempt::Established(_) => {}
            ServiceBindingTcpAttempt::Reused(_) => panic!("expected fresh Tier 2 connection"),
            ServiceBindingTcpAttempt::Failed { error, .. } => {
                panic!("Tier 2 failed after Tier 1 disposal: {error:?}");
            }
        }
        assert_eq!(
            connector.seen.lock().unwrap().as_slice(),
            &[tier1_addr, tier2_addr]
        );
    });
}
