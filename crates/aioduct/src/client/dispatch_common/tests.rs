use std::cell::Cell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use futures_channel::mpsc;
use http::uri::Scheme;
use http::{Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::StreamBody;
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::body::box_send_body;
use crate::client::connect_protocol::ConnectProtocolMode;
use crate::client::connection_lifecycle::{DispatchOutcome, PooledSendOutcome};
use crate::client::direct::DirectRoute;
use crate::client::dispatch_machine::{AdaptiveProxyPlan, ProxyPlan};
use crate::client::proxy_connect::ProxyMode;
use crate::client::replay::{RequestReplayPolicy, StaleReplayBudget};
use crate::client::{AttemptTimeouts, BodyReplayability, HttpEngine, HttpEngineBuilder};
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeKey;
use crate::mode::{EngineMode, ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, AttemptObserver, ConnectionAcquisitionEvent, ConnectionAcquisitionPhase,
    ConnectionEstablishmentPhase, ConnectionObservation, ConnectionObservationEvent, Interest,
    NoopObserver, Observer, PhaseSkipReason, PoolLookupResult, RequestInfo, RequestObservation,
    RequestObservationHandle, RetryReason,
};
use crate::pool::{
    ActiveReservation, DialCandidates, PoolKey, PooledConnection, ProtocolHint, ProxyRoute,
    RejectedAlias,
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

impl Read for ScriptedHttpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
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
                    let n = chunk.len().min(buf.remaining());
                    let part = chunk.split_to(n);
                    buf.put_slice(&part);
                    if chunk.is_empty() {
                        state.steps.pop_front();
                    }
                    return Poll::Ready(Ok(()));
                }
                Some(ReadStep::Pending) => {
                    state.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl Write for ScriptedHttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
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

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

impl<S: Read + Unpin> Read for LocalStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Write + Unpin> Write for LocalStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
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
        ResolvePlan::from_future(async move { res }).with_deadline(request.deadline)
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
        ResolvePlan::from_future(std::future::pending()).with_deadline(request.deadline)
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

fn build_engine<R, C, O, M>(builder: HttpEngineBuilder<R, C, O, M>) -> HttpEngine<R, C, O, M>
where
    R: RuntimeCompletion,
    M: EngineMode<R, C, O>,
{
    builder.build().expect("test engine should build")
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
    fn check_send_mode<R: RuntimePoll, C: ConnectorSend, O: Observer>(
        engine: &HttpEngine<R, C, O, SendMode>,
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
    fn check_local_mode<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer>(
        engine: &HttpEngine<R, C, O, LocalMode>,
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
        let fb = FirstByte::for_runtime::<R>(Duration::from_millis(50));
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
            Some(R::now() + Duration::from_millis(50)),
            "deadline must start at EOF virtual timestamp"
        );

        // UploadProgress::prepare_for_mode enforces write timeout on stalled upload.
        let stall_req = Request::new(make_body(vec![
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk"))))),
            Poll::Pending,
        ]));
        let (mut tracked, clock) = UploadProgress::prepare_for_mode::<R, M>(
            stall_req,
            Version::HTTP_11,
            Some(Duration::from_millis(30)),
        );
        assert!(clock.is_some());
        let first = Pin::new(tracked.body_mut()).poll_frame(&mut cx);
        assert!(matches!(first, Poll::Ready(Some(Ok(_)))));

        let mut watch = pin!(UploadProgress::watch::<R, (), AioductError>(
            clock,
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
        S: Read + Write + Unpin + 'static,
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
        S: Read + Write + Unpin + 'static,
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
        let pooled_fb = FirstByte::for_runtime::<R>(Duration::from_millis(50));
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
        let fresh_fb = FirstByte::for_runtime::<R>(Duration::from_millis(50));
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
        let recovered_fb = FirstByte::for_runtime::<R>(Duration::from_millis(50));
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
        S: Read + Write + Unpin + 'static,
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
        let pooled_fb = FirstByte::for_runtime::<R>(Duration::from_millis(50));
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
        S: Read + Write + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://example.test/res");
        let timeouts = AttemptTimeouts::for_runtime::<R>(None, None);

        // 5a. Healthy pooled H1 response -> Outcome::Response + checkout hit + ConnectionAcquired.
        {
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<R, _, _, M>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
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
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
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
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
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
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: Some(&attempt_observer),
                            budget: &mut budget,
                            retry_peers: None,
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
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: Some(&attempt_observer),
                            budget: &mut budget,
                            retry_peers: None,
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
            let bounded = AttemptTimeouts::for_runtime::<R>(None, Some(Duration::from_millis(5)));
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
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
                            auto_h1_owner: None,
                            recovery: timeouts.request_deadline(),
                            attempt_observer: None,
                            budget: &mut budget,
                            retry_peers: None,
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
fn dispatch_pooled_connection_send_mode_tracks_coalesced_421_and_auto_h1_owner() {
    FakeRuntime::enter(|rt| {
        let timeouts = AttemptTimeouts::for_runtime::<FakeRuntime>(None, None);

        // 1. Coalesced checkout hit + 421 Misdirected Request -> records coalesced hit,
        //    emits PoolLookupResult::Coalesced, and inserts RejectedAlias extension.
        {
            let uri = Uri::from_static("http://alias.test/coalesced");
            let observer = RecordingObserver::new();
            let engine = build_engine(
                HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(ScriptedConnector::new([]))
                    .observer(observer.clone()),
            );
            let (_handle, attempt_observer) = make_attempt_observer(&observer, &uri);
            let owner_key = http_pool_key("origin.test:80", ProtocolHint::Http1);
            let alias_key = http_pool_key("alias.test:80", ProtocolHint::Http1);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ]),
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
                    make_get_request::<SendMode>("/coalesced", "alias.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "alias.test",
                        replay_body: None,
                        timeouts,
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
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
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
            let engine = build_engine(HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(
                ScriptedConnector::new([]),
            ));
            let h1_key = http_pool_key("fallback.test:80", ProtocolHint::Http1);
            let auto_owner = http_pool_key("fallback.test:80", ProtocolHint::Auto);
            let mut conn = rt
                .block_on(engine.connect_h1_with_observation(
                    ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ]),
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
                    make_get_request::<SendMode>("/h1", "fallback.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "fallback.test",
                        replay_body: None,
                        timeouts,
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
                        auto_h1_owner: Some(&auto_owner),
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
                    ScriptedHttpStream::new([
                        ReadStep::WaitForWritten(b"\r\n\r\n"),
                        ReadStep::Bytes(Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        ReadStep::Pending,
                    ]),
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
                    make_get_request::<SendMode>("/h1-unowned", "fallback.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "fallback.test",
                        replay_body: None,
                        timeouts,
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
                        auto_h1_owner: Some(&auto_owner),
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
    });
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
        let timeouts = AttemptTimeouts::for_runtime::<R>(None, None);
        let deadline = timeouts.start_connection_for(timeouts.request_deadline());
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
        S: Read + Write + Unpin + 'static,
        M: DispatchTransportMode<R>
            + EngineMode<R, ScriptedConnector, RecordingObserver>
            + ConnectProtocolMode<R, S>,
    {
        let uri = Uri::from_static("http://fresh.test/data");
        let timeouts = AttemptTimeouts::for_runtime::<R>(None, None);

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
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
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
                        recovery: timeouts.request_deadline(),
                        attempt_observer: Some(&attempt_observer),
                        budget: &mut budget,
                        retry_peers: None,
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
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
            let bounded = AttemptTimeouts::for_runtime::<R>(None, Some(Duration::from_millis(5)));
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
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
        S: Read + Write + Unpin + 'static,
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
        let timeouts = AttemptTimeouts::for_runtime::<R>(None, None);
        let deadline = timeouts.start_connection_for(timeouts.request_deadline());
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
            let timed = AttemptTimeouts::for_runtime::<R>(Some(Duration::from_secs(5)), None);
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
                        connection_deadline: deadline,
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
                        connection_deadline: deadline,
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
                let mut fut = pin!(engine.dispatch_pooled_connection(
                    key.clone(),
                    conn,
                    make_get_request::<M>("/pending", "cancel.test"),
                    PooledDispatchContext {
                        original_uri: &uri,
                        host: "cancel.test",
                        replay_body: None,
                        timeouts,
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
                        auto_h1_owner: None,
                        recovery: timeouts.request_deadline(),
                        attempt_observer: None,
                        budget: &mut budget,
                        retry_peers: None,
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
