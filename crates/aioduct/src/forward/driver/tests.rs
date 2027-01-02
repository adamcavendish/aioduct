use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{Empty, Full};

use crate::client::{HttpEngine, HttpEngineBuilder};
use crate::error::AioductError;
use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
use crate::message_signatures::{
    MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig,
};
use crate::mode::{EngineMode, LocalMode, SendMode};
use crate::observer::{
    AttemptEvent, Interest, NoopConnectionObservation, Observer, RequestBodyEvent, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, ResponseHeaders, ResponseSource,
};
use crate::response::{Response, ResponseBody};
use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
use crate::runtime::tcp_transport::TcpTransport;
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
    TransportLifetime,
};

use super::super::ForwardH3Policy;
use super::{ForwardBuilder, ForwardDriverMode, send_prepared};

#[derive(Clone)]
enum ReadStep {
    WaitForWritten(&'static [u8]),
    Bytes(Bytes),
    Pending,
}

struct StreamState {
    steps: VecDeque<ReadStep>,
    written: Vec<u8>,
    read_waker: Option<Waker>,
}

#[derive(Clone)]
struct ScriptedWire(Arc<Mutex<StreamState>>);

impl ScriptedWire {
    fn written_utf8(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().written.clone()).unwrap()
    }
}

struct ScriptedHttpStream {
    state: Arc<Mutex<StreamState>>,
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

struct LocalBody {
    inner: Full<Bytes>,
    _local: PhantomData<Rc<()>>,
}

impl LocalBody {
    fn new(bytes: &'static [u8]) -> Self {
        Self {
            inner: Full::new(Bytes::from_static(bytes)),
            _local: PhantomData,
        }
    }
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

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
struct ScriptedConnector {
    plans: Arc<Mutex<VecDeque<Arc<Mutex<StreamState>>>>>,
    dials: Arc<AtomicUsize>,
}

impl ScriptedConnector {
    fn new() -> Self {
        Self {
            plans: Arc::new(Mutex::new(VecDeque::new())),
            dials: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn push_plan(&self, steps: Vec<ReadStep>) -> ScriptedWire {
        let state = Arc::new(Mutex::new(StreamState {
            steps: VecDeque::from(steps),
            written: Vec::new(),
            read_waker: None,
        }));
        self.plans.lock().unwrap().push_back(state.clone());
        ScriptedWire(state)
    }

    fn dial_count(&self) -> usize {
        self.dials.load(Ordering::Relaxed)
    }

    fn next_stream(&self) -> ScriptedHttpStream {
        self.dials.fetch_add(1, Ordering::Relaxed);
        let state = self
            .plans
            .lock()
            .unwrap()
            .pop_front()
            .expect("scripted forward connector plan exhausted");
        ScriptedHttpStream { state }
    }
}

impl ConnectorSend for ScriptedConnector {
    type Stream = TcpTransport<ScriptedHttpStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(self.next_stream()), lifetime)
    }
}

impl ConnectorLocal for ScriptedConnector {
    type Stream = TcpTransport<LocalStream<ScriptedHttpStream>>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        TcpTransport::connected(Ok(LocalStream::new(self.next_stream())), lifetime)
    }
}

struct ForwardRecorder {
    begins: Arc<AtomicUsize>,
    events: Arc<Mutex<Vec<String>>>,
}

impl ForwardRecorder {
    fn new() -> (Self, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
        let begins = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                begins: begins.clone(),
                events: events.clone(),
            },
            begins,
            events,
        )
    }
}

struct ForwardObservation(Arc<Mutex<Vec<String>>>);

impl Observer for ForwardRecorder {
    type Context = ();
    type Observation = ForwardObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn begin(&self, _info: RequestInfo<'_>, _ctx: Option<()>) -> (Interest, Self::Observation) {
        self.begins.fetch_add(1, Ordering::Relaxed);
        self.events.lock().unwrap().push("begin".to_owned());
        (
            Interest::ATTEMPT
                | Interest::REQUEST_BODY
                | Interest::RESPONSE_HEADERS
                | Interest::REQUEST_FINISH,
            ForwardObservation(self.events.clone()),
        )
    }
}

impl RequestObservation for ForwardObservation {
    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        if let AttemptEvent::Failed { attempt, error, .. } = event {
            self.0
                .lock()
                .unwrap()
                .push(format!("attempt_failed:{attempt}:{error}"));
        }
    }

    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        if let RequestBodyEvent::Ended { attempt, bytes, .. } = event {
            self.0
                .lock()
                .unwrap()
                .push(format!("request_body_ended:{attempt}:{bytes:?}"));
        }
    }

    fn on_response_headers(&self, event: &ResponseHeaders) {
        let source = match event.response.source {
            ResponseSource::Transport => "Transport",
            _ => "Other",
        };
        self.0.lock().unwrap().push(format!(
            "headers:{}:{source}",
            event.response.status.as_u16()
        ));
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        let reason = match event.reason {
            RequestFinishReason::Ended => "Ended",
            RequestFinishReason::Failed { .. } => "Failed",
            RequestFinishReason::ConsumerAbandoned => "ConsumerAbandoned",
            RequestFinishReason::ExecutionAbandoned => "ExecutionAbandoned",
            RequestFinishReason::HandedOff => "HandedOff",
        };
        self.0
            .lock()
            .unwrap()
            .push(format!("finish:{reason}:attempts={}", event.attempt_count));
    }
}

fn build_test_engine<R, C, O, M>(builder: HttpEngineBuilder<R, C, O, M>) -> HttpEngine<R, C, O, M>
where
    O: Observer,
    M: EngineMode<R, C, O>,
{
    #[cfg(feature = "rustls")]
    let builder = builder.danger_accept_invalid_certs();
    builder.build().unwrap()
}

fn sign_config(label: &str) -> MessageSignatureConfig {
    MessageSignatureConfig::new(label)
        .unwrap()
        .component(MessageSignatureComponent::method())
}

fn response_sign_config(label: &str) -> MessageSignatureConfig {
    MessageSignatureConfig::new(label)
        .unwrap()
        .component(MessageSignatureComponent::status())
}

fn sample_request<B>(body: B) -> Request<B> {
    Request::builder()
        .method(Method::POST)
        .uri("/api/users?q=1")
        .header(http::header::HOST, "downstream.test")
        .header(http::header::CONNECTION, "keep-alive, x-hop")
        .header(HeaderName::from_static("x-hop"), "strip-me")
        .header(HeaderName::from_static("x-keep"), "keep-me")
        .body(body)
        .unwrap()
}

fn upgrade_request<B>(body: B) -> Request<B> {
    Request::builder()
        .method(Method::GET)
        .uri("/ws")
        .header(http::header::HOST, "downstream.test")
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "custom")
        .body(body)
        .unwrap()
}

trait TestForwardMode<R: RuntimeCompletion>: EngineMode<R, ScriptedConnector, ForwardRecorder> {
    type EmptyBody: Body<Data = Bytes, Error = std::convert::Infallible> + 'static;

    fn test_empty_body() -> Self::EmptyBody;

    fn send_builder<'a>(
        builder: ForwardBuilder<'a, R, ScriptedConnector, Self::EmptyBody, ForwardRecorder, Self>,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> + 'a;

    fn with_delayed_response_signer(
        builder: ForwardBuilder<'_, R, ScriptedConnector, Self::EmptyBody, ForwardRecorder, Self>,
        delay: Duration,
    ) -> ForwardBuilder<'_, R, ScriptedConnector, Self::EmptyBody, ForwardRecorder, Self>;

    fn make_signed_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        sign_calls: Arc<AtomicUsize>,
    ) -> HttpEngine<R, ScriptedConnector, ForwardRecorder, Self>;

    fn make_failing_signer_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        error_message: &'static str,
    ) -> HttpEngine<R, ScriptedConnector, ForwardRecorder, Self>;
}

impl TestForwardMode<FakeRuntime> for SendMode {
    type EmptyBody = Empty<Bytes>;

    fn test_empty_body() -> Self::EmptyBody {
        Empty::new()
    }

    fn send_builder<'a>(
        builder: ForwardBuilder<
            'a,
            FakeRuntime,
            ScriptedConnector,
            Self::EmptyBody,
            ForwardRecorder,
            Self,
        >,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> + 'a {
        builder.send()
    }

    fn with_delayed_response_signer(
        builder: ForwardBuilder<
            '_,
            FakeRuntime,
            ScriptedConnector,
            Self::EmptyBody,
            ForwardRecorder,
            Self,
        >,
        delay: Duration,
    ) -> ForwardBuilder<'_, FakeRuntime, ScriptedConnector, Self::EmptyBody, ForwardRecorder, Self>
    {
        builder.response_message_signature_async(
            response_sign_config("slow-resp"),
            move |_base: MessageSignatureBase| async move {
                FakeRuntime::sleep(delay).await;
                Ok(vec![0xAA, 0xBB])
            },
        )
    }

    fn make_signed_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        sign_calls: Arc<AtomicUsize>,
    ) -> HttpEngine<FakeRuntime, ScriptedConnector, ForwardRecorder, Self> {
        build_test_engine(
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                .observer(observer)
                .message_signature_async(sign_config(label), move |_base: MessageSignatureBase| {
                    let calls = sign_calls.clone();
                    async move {
                        FakeRuntime::sleep(Duration::from_millis(5)).await;
                        calls.fetch_add(1, Ordering::Relaxed);
                        Ok(vec![0xAA, 0xBB])
                    }
                }),
        )
    }

    fn make_failing_signer_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        error_message: &'static str,
    ) -> HttpEngine<FakeRuntime, ScriptedConnector, ForwardRecorder, Self> {
        build_test_engine(
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector)
                .observer(observer)
                .message_signature_async(
                    sign_config(label),
                    move |_base: MessageSignatureBase| async move {
                        Err(AioductError::MessageSignature(
                            crate::MessageSignatureError::InvalidLabel(error_message.into()),
                        ))
                    },
                ),
        )
    }
}

impl TestForwardMode<FakeLocalRuntime> for LocalMode {
    type EmptyBody = LocalBody;

    fn test_empty_body() -> Self::EmptyBody {
        LocalBody::new(b"")
    }

    fn send_builder<'a>(
        builder: ForwardBuilder<
            'a,
            FakeLocalRuntime,
            ScriptedConnector,
            Self::EmptyBody,
            ForwardRecorder,
            Self,
        >,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> + 'a {
        builder.send()
    }

    fn with_delayed_response_signer(
        builder: ForwardBuilder<
            '_,
            FakeLocalRuntime,
            ScriptedConnector,
            Self::EmptyBody,
            ForwardRecorder,
            Self,
        >,
        delay: Duration,
    ) -> ForwardBuilder<
        '_,
        FakeLocalRuntime,
        ScriptedConnector,
        Self::EmptyBody,
        ForwardRecorder,
        Self,
    > {
        builder.response_message_signature_async(
            response_sign_config("slow-resp-local"),
            move |_base: MessageSignatureBase| {
                let marker = Rc::new(Cell::new(0_usize));
                async move {
                    FakeLocalRuntime::sleep(delay).await;
                    marker.set(marker.get() + 1);
                    Ok(vec![0xCC, 0xDD])
                }
            },
        )
    }

    fn make_signed_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        sign_calls: Arc<AtomicUsize>,
    ) -> HttpEngine<FakeLocalRuntime, ScriptedConnector, ForwardRecorder, Self> {
        build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
                .observer(observer)
                .message_signature_async(sign_config(label), move |_base: MessageSignatureBase| {
                    let calls = sign_calls.clone();
                    // Hold a !Send Rc across .await to prove local-only signing future.
                    let marker = Rc::new(Cell::new(0_usize));
                    async move {
                        FakeLocalRuntime::sleep(Duration::from_millis(5)).await;
                        marker.set(marker.get() + 1);
                        calls.fetch_add(marker.get(), Ordering::Relaxed);
                        Ok(vec![0x11, 0x22])
                    }
                }),
        )
    }

    fn make_failing_signer_engine(
        connector: ScriptedConnector,
        observer: ForwardRecorder,
        label: &'static str,
        error_message: &'static str,
    ) -> HttpEngine<FakeLocalRuntime, ScriptedConnector, ForwardRecorder, Self> {
        build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector)
                .observer(observer)
                .message_signature_async(
                    sign_config(label),
                    move |_base: MessageSignatureBase| async move {
                        Err(AioductError::MessageSignature(
                            crate::MessageSignatureError::InvalidLabel(error_message.into()),
                        ))
                    },
                ),
        )
    }
}

#[test]
fn unified_forward_driver_preserves_send_and_accepts_local_modes() {
    fn assert_send<F: Future + Send>(_fut: F) {}
    fn assert_future<F: Future>(_fut: F) {}
    fn assert_send_type<T: Send>() {}
    fn assert_future_type<T: Future>() {}

    #[allow(dead_code)]
    fn check_send_mode<'a, R, C, B, O>(engine: &'a HttpEngine<R, C, O, SendMode>, req: Request<B>)
    where
        R: RuntimePoll,
        C: ConnectorSend,
        O: Observer,
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        assert_send_type::<<SendMode as ForwardDriverMode<R, C>>::DispatchFuture<'a>>();
        assert_send(
            ForwardBuilder::new(engine, req)
                .upstream("http://192.0.2.77:8080")
                .on_request(|_| {})
                .on_response(|_| {})
                .send(),
        );
    }

    #[allow(dead_code)]
    fn check_local_mode<'a, R, C, B, O>(engine: &'a HttpEngine<R, C, O, LocalMode>, req: Request<B>)
    where
        R: RuntimeLocal,
        C: ConnectorLocal + Clone,
        O: Observer,
        B: Body<Data = Bytes> + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        assert_future_type::<<LocalMode as ForwardDriverMode<R, C>>::DispatchFuture<'a>>();
        let marker = Rc::new(Cell::new(0_u8));
        let marker2 = marker.clone();
        assert_future(
            ForwardBuilder::new(engine, req)
                .upstream("http://192.0.2.77:8080")
                .on_request(move |_| marker.set(1))
                .on_response(move |_| marker2.set(2))
                .send(),
        );
    }

    // Stack-footprint guard: boxing the inner dispatch+finalization state machine
    // keeps both `send_prepared` and the public `ForwardBuilder::send()` future
    // compact on concurrent broker handler stacks.
    FakeRuntime::enter(|_rt| {
        let connector = ScriptedConnector::new();
        let engine = build_test_engine(HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(
            connector,
        ));
        let prepared = ForwardBuilder::new(&engine, sample_request(Empty::new()))
            .upstream("http://192.0.2.77:8080")
            .prepare_request(ForwardH3Policy::Disabled, |b| Box::pin(b))
            .unwrap();
        let inner_fut = send_prepared(prepared);
        assert!(
            std::mem::size_of_val(&inner_fut) <= 512,
            "SendMode send_prepared future grew unexpectedly: {} bytes",
            std::mem::size_of_val(&inner_fut)
        );
        let builder_ref = ForwardBuilder::new(&engine, sample_request(Empty::new()))
            .upstream("http://192.0.2.77:8080");
        let builder_size = std::mem::size_of_val(&builder_ref);
        let outer_fut = builder_ref.send();
        assert!(
            std::mem::size_of_val(&outer_fut) <= builder_size + 256,
            "SendMode ForwardBuilder::send future ({} B) exceeds builder ({} B) + 256 B",
            std::mem::size_of_val(&outer_fut),
            builder_size,
        );
    });

    FakeLocalRuntime::enter(|_rt| {
        let connector = ScriptedConnector::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector),
        );
        let prepared = ForwardBuilder::new(&engine, sample_request(LocalBody::new(b"")))
            .upstream("http://192.0.2.77:8080")
            .prepare_request(ForwardH3Policy::Disabled, |b| Box::pin(b))
            .unwrap();
        let inner_fut = send_prepared(prepared);
        assert!(
            std::mem::size_of_val(&inner_fut) <= 512,
            "LocalMode send_prepared future grew unexpectedly: {} bytes",
            std::mem::size_of_val(&inner_fut)
        );
        let builder_ref = ForwardBuilder::new(&engine, sample_request(LocalBody::new(b"")))
            .upstream("http://192.0.2.77:8080");
        let builder_size = std::mem::size_of_val(&builder_ref);
        let outer_fut = builder_ref.send();
        assert!(
            std::mem::size_of_val(&outer_fut) <= builder_size + 256,
            "LocalMode ForwardBuilder::send future ({} B) exceeds builder ({} B) + 256 B",
            std::mem::size_of_val(&outer_fut),
            builder_size,
        );
    });
}

#[test]
fn forward_send_is_lazy_before_first_poll_and_short_circuits_builder_errors_in_both_modes() {
    // SendMode
    FakeRuntime::enter(|rt| {
        let connector = ScriptedConnector::new();
        let (observer, begins, events) = ForwardRecorder::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeRuntime, _, _, SendMode>::new(connector.clone())
                .observer(observer),
        );

        let hook_ran = Arc::new(AtomicUsize::new(0));
        let hook_ran_ref = hook_ran.clone();
        let fut = ForwardBuilder::new(&engine, sample_request(Empty::new()))
            .upstream("http://192.0.2.77:8080")
            .on_request(move |_| {
                hook_ran_ref.fetch_add(1, Ordering::Relaxed);
            })
            .send();
        drop(fut);
        assert_eq!(hook_ran.load(Ordering::Relaxed), 0);
        assert_eq!(begins.load(Ordering::Relaxed), 0);
        assert_eq!(connector.dial_count(), 0);
        assert!(events.lock().unwrap().is_empty());

        let err = rt
            .block_on(ForwardBuilder::new(&engine, sample_request(Empty::new())).send())
            .unwrap_err();
        assert!(matches!(err, AioductError::InvalidUrl(_)), "got {err:?}");
        assert_eq!(begins.load(Ordering::Relaxed), 0);
        assert_eq!(connector.dial_count(), 0);
        assert!(events.lock().unwrap().is_empty());
    });

    // LocalMode
    FakeLocalRuntime::enter(|rt| {
        let connector = ScriptedConnector::new();
        let (observer, begins, events) = ForwardRecorder::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<FakeLocalRuntime, _, _, LocalMode>::new(connector.clone())
                .observer(observer),
        );

        let hook_ran = Rc::new(Cell::new(0_usize));
        let hook_ran_ref = hook_ran.clone();
        let fut = ForwardBuilder::new(&engine, sample_request(LocalBody::new(b"")))
            .upstream("http://192.0.2.77:8080")
            .on_request(move |_| hook_ran_ref.set(hook_ran_ref.get() + 1))
            .send();
        drop(fut);
        assert_eq!(hook_ran.get(), 0);
        assert_eq!(begins.load(Ordering::Relaxed), 0);
        assert_eq!(connector.dial_count(), 0);
        assert!(events.lock().unwrap().is_empty());

        let err = rt
            .block_on(ForwardBuilder::new(&engine, sample_request(LocalBody::new(b""))).send())
            .unwrap_err();
        assert!(matches!(err, AioductError::InvalidUrl(_)), "got {err:?}");
        assert_eq!(begins.load(Ordering::Relaxed), 0);
        assert_eq!(connector.dial_count(), 0);
        assert!(events.lock().unwrap().is_empty());
    });
}

#[test]
fn forward_send_rewrites_hooks_signs_and_observes_end_to_end_in_both_modes() {
    // SendMode
    FakeRuntime::enter(|rt| {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let req_sign_calls = Arc::new(AtomicUsize::new(0));
        let engine = SendMode::make_signed_engine(
            connector.clone(),
            observer,
            "req1",
            req_sign_calls.clone(),
        );
        let wire = connector.push_plan(vec![
            ReadStep::WaitForWritten(b"payload"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close, x-up-hop\r\nx-up-hop: gone\r\nx-up: stay\r\n\r\nupstream-ok",
            )),
        ]);
        let resp_sign_calls = Arc::new(AtomicUsize::new(0));
        let resp_sign_calls_ref = resp_sign_calls.clone();
        let resp = rt
            .block_on(
                ForwardBuilder::new(
                    &engine,
                    sample_request(Full::new(Bytes::from_static(b"payload"))),
                )
                .upstream("http://192.0.2.77:8080")
                .strip_prefix("/api")
                .header(
                    HeaderName::from_static("x-added"),
                    HeaderValue::from_static("yes"),
                )
                .on_request(|parts| {
                    parts.headers.insert(
                        HeaderName::from_static("x-req-hook"),
                        HeaderValue::from_static("ran"),
                    );
                })
                .on_response(|resp| {
                    resp.headers_mut().insert(
                        HeaderName::from_static("x-resp-hook"),
                        HeaderValue::from_static("ran"),
                    );
                })
                .response_message_signature_async(
                    response_sign_config("resp1"),
                    move |_base: MessageSignatureBase| {
                        let calls = resp_sign_calls_ref.clone();
                        async move {
                            FakeRuntime::sleep(Duration::from_millis(5)).await;
                            calls.fetch_add(1, Ordering::Relaxed);
                            Ok(vec![0xCC, 0xDD])
                        }
                    },
                )
                .send(),
            )
            .expect("SendMode forward should succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-up"], "stay");
        assert!(!resp.headers().contains_key("x-up-hop"));
        assert_eq!(resp.headers()["x-resp-hook"], "ran");
        assert!(resp.headers().contains_key("signature"));
        assert!(resp.headers().contains_key("signature-input"));
        assert_eq!(req_sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(resp_sign_calls.load(Ordering::Relaxed), 1);
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"upstream-ok"));
        drop(engine);
        rt.run_until_stalled();
        let rendered = wire.written_utf8();
        assert!(
            rendered.starts_with("POST /users?q=1 HTTP/1.1\r\n"),
            "{rendered}"
        );
        assert!(rendered.contains("x-added: yes\r\n"), "{rendered}");
        assert!(rendered.contains("x-req-hook: ran\r\n"), "{rendered}");
        assert!(rendered.contains("x-keep: keep-me\r\n"), "{rendered}");
        assert!(!rendered.contains("x-hop"), "{rendered}");
        assert!(rendered.contains("signature: req1="), "{rendered}");
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "request_body_ended:1:Some(7)",
                "headers:200:Transport",
                "finish:Ended:attempts=1",
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    });

    // LocalMode (!Send body, !Send hooks, !Send async signer futures)
    FakeLocalRuntime::enter(|rt| {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let req_sign_calls = Arc::new(AtomicUsize::new(0));
        let engine = LocalMode::make_signed_engine(
            connector.clone(),
            observer,
            "req-local",
            req_sign_calls.clone(),
        );
        let wire = connector.push_plan(vec![
            ReadStep::WaitForWritten(b"local-body"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close, x-up-hop\r\nx-up-hop: gone\r\nx-up: local\r\n\r\nlocal-ok",
            )),
        ]);
        let hook_log = Rc::new(RefCell::new(Vec::<&'static str>::new()));
        let hook_log_req = hook_log.clone();
        let hook_log_resp = hook_log.clone();
        let resp_sign_calls = Arc::new(AtomicUsize::new(0));
        let resp_sign_calls_ref = resp_sign_calls.clone();
        let resp = rt
            .block_on(
                ForwardBuilder::new(&engine, sample_request(LocalBody::new(b"local-body")))
                    .upstream("http://192.0.2.77:8080")
                    .strip_prefix("/api")
                    .header(
                        HeaderName::from_static("x-added"),
                        HeaderValue::from_static("local"),
                    )
                    .on_request(move |parts| {
                        hook_log_req.borrow_mut().push("req");
                        parts.headers.insert(
                            HeaderName::from_static("x-req-hook"),
                            HeaderValue::from_static("local"),
                        );
                    })
                    .on_response(move |resp| {
                        hook_log_resp.borrow_mut().push("resp");
                        resp.headers_mut().insert(
                            HeaderName::from_static("x-resp-hook"),
                            HeaderValue::from_static("local"),
                        );
                    })
                    .response_message_signature_async(
                        response_sign_config("resp-local"),
                        move |_base: MessageSignatureBase| {
                            let calls = resp_sign_calls_ref.clone();
                            let marker = Rc::new(Cell::new(0_usize));
                            async move {
                                FakeLocalRuntime::sleep(Duration::from_millis(5)).await;
                                marker.set(marker.get() + 1);
                                calls.fetch_add(marker.get(), Ordering::Relaxed);
                                Ok(vec![0x33, 0x44])
                            }
                        },
                    )
                    .send(),
            )
            .expect("LocalMode forward should succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-up"], "local");
        assert!(!resp.headers().contains_key("x-up-hop"));
        assert_eq!(resp.headers()["x-resp-hook"], "local");
        assert!(resp.headers().contains_key("signature"));
        assert!(resp.headers().contains_key("signature-input"));
        assert_eq!(req_sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(resp_sign_calls.load(Ordering::Relaxed), 1);
        assert_eq!(*hook_log.borrow(), vec!["req", "resp"]);
        let body = rt.block_on(resp.bytes()).unwrap();
        assert_eq!(body, Bytes::from_static(b"local-ok"));
        drop(engine);
        rt.run_until_stalled();
        let rendered = wire.written_utf8();
        assert!(
            rendered.starts_with("POST /users?q=1 HTTP/1.1\r\n"),
            "{rendered}"
        );
        assert!(rendered.contains("x-added: local\r\n"), "{rendered}");
        assert!(rendered.contains("x-req-hook: local\r\n"), "{rendered}");
        assert!(rendered.contains("signature: req-local="), "{rendered}");
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "request_body_ended:1:Some(10)",
                "headers:200:Transport",
                "finish:Ended:attempts=1",
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    });
}

#[test]
fn forward_send_disables_observation_and_signing_and_reports_consumer_abandonment_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle, label: &'static str)
    where
        R: RuntimeCompletion,
        M: TestForwardMode<R>,
    {
        let connector = ScriptedConnector::new();
        let (observer, begins, events) = ForwardRecorder::new();
        let req_sign_calls = Arc::new(AtomicUsize::new(0));
        let engine =
            M::make_signed_engine(connector.clone(), observer, label, req_sign_calls.clone());

        // 1. `without_message_signature()` + `disable_observation()` suppresses both.
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )),
        ]);
        let resp = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .without_message_signature()
                    .disable_observation(),
            ))
            .expect("disabled-observation forward should succeed");
        assert_eq!(
            rt.block_on(resp.bytes()).unwrap(),
            Bytes::from_static(b"ok")
        );
        assert_eq!(req_sign_calls.load(Ordering::Relaxed), 0);
        assert_eq!(begins.load(Ordering::Relaxed), 0);
        assert!(events.lock().unwrap().is_empty());

        // 2. Dropping an unread response emits `ConsumerAbandoned`.
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\npart1",
            )),
            ReadStep::Pending,
        ]);
        let resp = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .without_message_signature(),
            ))
            .expect("headers should arrive");
        drop(resp);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(req_sign_calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "headers:200:Transport",
                "finish:ConsumerAbandoned:attempts=1",
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, "req1"));
    FakeLocalRuntime::enter(|rt| run::<FakeLocalRuntime, LocalMode>(rt, "req-local"));
}

#[test]
fn forward_send_enforces_first_byte_and_zero_timeouts_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: TestForwardMode<R>,
    {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).observer(observer),
        );

        // 1. first_byte_timeout fires at 50ms on virtual clock.
        connector.push_plan(vec![ReadStep::Pending]);
        {
            let mut fut = pin!(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .first_byte_timeout(Duration::from_millis(50)),
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(49));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected first_byte_timeout ReadTimeout");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "attempt_failed:1:read timeout",
                "finish:Failed:attempts=1",
            ]
        );

        // 2. first_byte_timeout(Duration::ZERO) expires immediately for an empty body.
        events.lock().unwrap().clear();
        connector.push_plan(vec![ReadStep::Pending]);
        {
            let mut fut = pin!(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .first_byte_timeout(Duration::ZERO),
            ));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected zero first_byte_timeout ReadTimeout on first poll");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "attempt_failed:1:read timeout",
                "finish:Failed:attempts=1",
            ]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn forward_send_enforces_total_timeout_tie_break_and_read_timeout_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: TestForwardMode<R>,
    {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).observer(observer),
        );

        // 1. Total timeout (40ms) preempts longer first_byte_timeout (200ms).
        connector.push_plan(vec![ReadStep::Pending]);
        {
            let mut fut = pin!(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .first_byte_timeout(Duration::from_millis(200))
                    .timeout(Duration::from_millis(40)),
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(39));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected total Timeout");
            };
            assert!(matches!(err, AioductError::Timeout), "got {err:?}");
        }
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "finish:Failed:attempts=1"]
        );

        // 2. Equal first_byte_timeout == total_timeout tie polls the inner
        //    dispatch future first, so `ReadTimeout` wins deterministically.
        events.lock().unwrap().clear();
        connector.push_plan(vec![ReadStep::Pending]);
        {
            let mut fut = pin!(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .first_byte_timeout(Duration::from_millis(40))
                    .timeout(Duration::from_millis(40)),
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(39));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Err(err)) = rt.poll_until_stalled(fut.as_mut()) else {
                panic!("expected ReadTimeout on equal first_byte/total tie");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "attempt_failed:1:read timeout",
                "finish:Failed:attempts=1",
            ]
        );

        // 3. Response read_timeout applies to the returned response body stream
        //    and finishes observation with `Failed`.
        events.lock().unwrap().clear();
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\npart1",
            )),
            ReadStep::Pending,
        ]);
        let resp = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .read_timeout(Duration::from_millis(30)),
            ))
            .expect("headers should succeed before read_timeout");
        let mut stream = resp.into_bytes_stream();
        let first = rt
            .block_on(stream.next())
            .expect("first chunk")
            .expect("first chunk ok");
        assert_eq!(first, Bytes::from_static(b"part1"));
        {
            let mut next_fut = pin!(stream.next());
            assert!(rt.poll_until_stalled(next_fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(29));
            assert!(rt.poll_until_stalled(next_fut.as_mut()).is_pending());
            rt.advance(Duration::from_millis(1));
            let Poll::Ready(Some(Err(err))) = rt.poll_until_stalled(next_fut.as_mut()) else {
                panic!("expected response body ReadTimeout");
            };
            assert!(matches!(err, AioductError::ReadTimeout), "got {err:?}");
        }
        drop(stream);
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "headers:200:Transport", "finish:Failed:attempts=1"]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}

#[test]
fn forward_send_handles_signing_error_and_cancellation_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle, label: &'static str, error_message: &'static str)
    where
        R: RuntimeCompletion,
        M: TestForwardMode<R>,
    {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let engine =
            M::make_failing_signer_engine(connector.clone(), observer, label, error_message);

        // 1. Pre-dispatch signing error emits `finish:Failed:attempts=0` with zero dials.
        let err = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080"),
            ))
            .unwrap_err();
        assert!(err.to_string().contains(error_message), "got {err:?}");
        assert_eq!(connector.dial_count(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "finish:Failed:attempts=0"]
        );

        // 2. Dropping an in-flight forward during dispatch cancels timers and emits
        //    `ExecutionAbandoned`.
        events.lock().unwrap().clear();
        connector.push_plan(vec![ReadStep::Pending]);
        {
            let mut fut = pin!(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .without_message_signature()
                    .first_byte_timeout(Duration::from_millis(50))
                    .timeout(Duration::from_millis(100)),
            ));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert!(rt.pending_timers() >= 1);
        }
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "finish:ExecutionAbandoned:attempts=1"]
        );

        // 3. Dropping an in-flight forward during pending async response finalization
        //    (after `observe_headers` ran) still emits `ExecutionAbandoned` (not
        //    `ConsumerAbandoned`) and cancels the pending signer timer.
        events.lock().unwrap().clear();
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )),
        ]);
        {
            let builder = M::with_delayed_response_signer(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .without_message_signature(),
                Duration::from_millis(50),
            );
            let mut fut = pin!(M::send_builder(builder));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            assert_eq!(
                *events.lock().unwrap(),
                vec!["begin", "headers:200:Transport"]
            );
            assert!(rt.pending_timers() >= 1);
        }
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "headers:200:Transport",
                "finish:ExecutionAbandoned:attempts=1",
            ]
        );
    }

    FakeRuntime::enter(|rt| run::<FakeRuntime, SendMode>(rt, "fail", "signer boom"));
    FakeLocalRuntime::enter(|rt| {
        run::<FakeLocalRuntime, LocalMode>(rt, "fail-local", "local signer boom")
    });
}

#[test]
fn forward_send_handles_upgrade_handoff_and_finalization_error_in_both_modes() {
    fn run<R, M>(rt: &FakeHandle)
    where
        R: RuntimeCompletion,
        M: TestForwardMode<R>,
    {
        let connector = ScriptedConnector::new();
        let (observer, _begins, events) = ForwardRecorder::new();
        let engine = build_test_engine(
            HttpEngineBuilder::<R, _, _, M>::new(connector.clone()).observer(observer),
        );

        // 1. 101 Switching Protocols upgrade honors `awaiting_handoff` -> `HandedOff`.
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: custom\r\n\r\n",
            )),
            ReadStep::Pending,
        ]);
        let resp = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, upgrade_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .upgrade(),
            ))
            .expect("101 Switching Protocols upgrade forward should succeed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "headers:101:Transport"]
        );
        let upgraded = rt
            .block_on(resp.upgrade())
            .expect("response upgrade handoff should succeed");
        drop(upgraded);
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "begin",
                "headers:101:Transport",
                "finish:HandedOff:attempts=1",
            ]
        );

        // 2. Post-dispatch finalization failure (101 + digest) emits `finish:Failed`.
        events.lock().unwrap().clear();
        connector.push_plan(vec![
            ReadStep::WaitForWritten(b"\r\n\r\n"),
            ReadStep::Bytes(Bytes::from_static(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: custom\r\n\r\n",
            )),
        ]);
        let err = rt
            .block_on(M::send_builder(
                ForwardBuilder::new(&engine, sample_request(M::test_empty_body()))
                    .upstream("http://192.0.2.77:8080")
                    .response_content_digest(1024),
            ))
            .unwrap_err();
        assert!(matches!(err, AioductError::Unsupported(_)), "got {err:?}");
        drop(engine);
        rt.run_until_stalled();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["begin", "headers:101:Transport", "finish:Failed:attempts=1"]
        );
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    }

    FakeRuntime::enter(run::<FakeRuntime, SendMode>);
    FakeLocalRuntime::enter(run::<FakeLocalRuntime, LocalMode>);
}
