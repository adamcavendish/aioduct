#[cfg(feature = "compio")]
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
#[cfg(feature = "compio")]
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "compio")]
use std::sync::mpsc as std_mpsc;
use std::task::{Context, Poll};
use std::time::Duration;

use ::wasmtime_wasi_http::p2::body::HyperIncomingBody;
use bytes::Bytes;
#[cfg(feature = "compio")]
use futures_channel::{mpsc, oneshot};
#[cfg(feature = "compio")]
use futures_util::{SinkExt, StreamExt};
use http::Uri;
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use pin_project_lite::pin_project;

#[cfg(feature = "compio")]
use super::WasiHostError;
use super::{DeadlineBody, RejectionReason, sealed};
#[cfg(feature = "compio")]
use crate::clock::LazyMonoClock;
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::runtime::time::{RaceDeadline, SleepUntilMono};

/// Tokio transport builder accepted by
/// [`crate::wasmtime::WasiHttpHostBuilder::transport_builder`].
#[cfg(feature = "tokio")]
pub type TokioTransportBuilder<O = crate::observer::NoopObserver> =
    crate::client::HttpEngineBuilder<
        crate::runtime::tokio_rt::TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
        O,
    >;

/// Smol transport builder for constructing a transport accepted by
/// [`crate::wasmtime::WasiHttpHostBuilder::transport`].
#[cfg(feature = "smol")]
pub type SmolTransportBuilder<O = crate::observer::NoopObserver> = crate::client::HttpEngineBuilder<
    crate::runtime::smol_rt::SmolRuntime,
    crate::runtime::smol_rt::TcpConnector,
    O,
>;

/// Compio transport builder accepted by [`crate::wasmtime::CompioHostTransport`].
#[cfg(feature = "compio")]
pub type CompioTransportBuilder<O = crate::observer::NoopObserver> =
    crate::client::HttpEngineBuilder<
        crate::runtime::compio_rt::CompioRuntime,
        crate::runtime::compio_rt::TcpConnector,
        O,
        crate::mode::LocalMode,
    >;

/// Boxed future returned by host transports.
pub(super) type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Native response returned by host transports.
pub(super) struct HostResponse {
    pub(crate) response: http::Response<crate::body::BoxBodySend>,
    pub(crate) worker: Option<::wasmtime_wasi::runtime::AbortOnDropJoinHandle<()>>,
}

impl HostResponse {
    pub(crate) fn new(response: http::Response<crate::body::BoxBodySend>) -> Self {
        Self {
            response,
            worker: None,
        }
    }

    #[cfg(feature = "compio")]
    pub(crate) fn with_worker(
        mut self,
        worker: ::wasmtime_wasi::runtime::AbortOnDropJoinHandle<()>,
    ) -> Self {
        self.worker = Some(worker);
        self
    }
}

/// Forwarding options passed from the Wasmtime host hook to the native transport.
#[derive(Clone)]
pub(super) struct HostForwardOptions {
    pub(crate) upstream: Uri,
    pub(crate) deadline: Option<MonoTime>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) connect_timeout: Duration,
    pub(crate) first_byte_timeout: Duration,
    pub(crate) write_timeout: Option<Duration>,
    pub(crate) read_timeout: Duration,
}

fn cap_options_for_deadline(
    mut options: HostForwardOptions,
    now: MonoTime,
) -> Result<HostForwardOptions, crate::AioductError> {
    if let Some(deadline) = options.deadline {
        if now >= deadline {
            return Err(crate::AioductError::Timeout);
        }
        let remaining = deadline.saturating_duration_since(now);
        options.timeout = Some(options.timeout.map_or(remaining, |t| t.min(remaining)));
        options.connect_timeout = options.connect_timeout.min(remaining);
        options.first_byte_timeout = options.first_byte_timeout.min(remaining);
        options.write_timeout = Some(
            options
                .write_timeout
                .map_or(remaining, |t| t.min(remaining)),
        );
        options.read_timeout = options.read_timeout.min(remaining);
    }
    Ok(options)
}

/// Sealed native transport used by [`crate::wasmtime::WasiHttpHost`] to service WASI HTTP calls.
///
/// This trait is public so the host type can name its transport boundary, but
/// it is sealed because aioduct still owns the compatibility contract for the
/// bridge. Built-in implementations cover `HttpEngine<R, C, O, SendMode>` for
/// `RuntimePoll` runtimes such as Tokio and smol, plus `CompioHostTransport`
/// when the `compio` feature is enabled.
pub trait WasiHostTransport: sealed::Sealed + Send + Sync + 'static {}

fn is_request_body_isolation_error(error: &crate::AioductError) -> bool {
    match error {
        crate::AioductError::HttpProtocol(
            crate::HttpProtocolError::RequestBody { .. }
            | crate::HttpProtocolError::BodyWriteAborted { .. }
            | crate::HttpProtocolError::Http2Reset {
                origin: crate::PeerOrigin::Local,
                ..
            },
        ) => true,
        crate::AioductError::Context { source, .. } => is_request_body_isolation_error(source),
        _ => false,
    }
}

fn normalize_request_deadline_error(
    error: crate::AioductError,
    deadline_tripped: &AtomicBool,
) -> crate::AioductError {
    if deadline_tripped.load(Ordering::Acquire) && is_request_body_isolation_error(&error) {
        crate::AioductError::Timeout
    } else {
        error
    }
}

#[allow(private_interfaces)]
impl<R, C, O> sealed::Sealed for crate::HttpEngine<R, C, O, crate::SendMode>
where
    R: crate::RuntimePoll,
    C: crate::ConnectorSend,
    O: crate::observer::Observer,
{
    fn forward_wasi_http(
        &self,
        request: http::Request<crate::body::BoxBodySend>,
        options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        let transport = self.clone();
        Box::pin(async move {
            let deadline_clock = options
                .deadline
                .map(|end| (transport.inner.core.clock.clock_for_runtime::<R>(), end));
            let options = match deadline_clock {
                Some((clock, _)) => cap_options_for_deadline(options, clock.now())?,
                None => options,
            };
            let deadline_tripped = deadline_clock
                .filter(|_| !request.body().is_end_stream())
                .map(|_| Arc::new(AtomicBool::new(false)));
            let request = match (deadline_clock, &deadline_tripped) {
                (Some((clock, deadline)), Some(tripped)) => {
                    let tripped = Arc::clone(tripped);
                    request.map(|body| {
                        crate::body::box_send_body(RequestDeadlineBody::<R>::new(
                            body, clock, deadline, tripped,
                        ))
                    })
                }
                _ => request,
            };
            let mut forward = transport
                .forward(request)
                .upstream(options.upstream)
                .without_message_signature()
                .connect_timeout(options.connect_timeout)
                .first_byte_timeout(options.first_byte_timeout)
                .read_timeout(options.read_timeout);

            if let Some(timeout) = options.timeout {
                forward = forward.timeout(timeout);
            }
            if let Some(write_timeout) = options.write_timeout {
                forward = forward.write_timeout(write_timeout);
            }

            let response = match deadline_clock {
                Some((clock, deadline)) => {
                    RaceDeadline::<R, _>::new(clock, deadline, forward.send())
                        .await
                        .ok_or(crate::AioductError::Timeout)?
                        .map_err(|err| match &deadline_tripped {
                            Some(tripped) => normalize_request_deadline_error(err, tripped),
                            None => err,
                        })?
                }
                None => forward.send().await?,
            };
            let (parts, body) = response.into_http_response().into_parts();
            let body: crate::body::BoxBodySend = match deadline_tripped {
                Some(tripped) => Box::pin(
                    body.map_err(move |err| normalize_request_deadline_error(err, &tripped)),
                ),
                None => Box::pin(body),
            };
            Ok(HostResponse::new(http::Response::from_parts(parts, body)))
        })
    }

    fn clock(&self) -> MonoClock {
        self.inner.core.clock.clock_for_runtime::<R>()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
    ) -> HyperIncomingBody {
        let clock = self.inner.core.clock.clock_for_runtime::<R>();
        DeadlineBody::<_, R>::new(body, clock, deadline, rejection_observer).boxed_unsync()
    }
}

impl<R, C, O> WasiHostTransport for crate::HttpEngine<R, C, O, crate::SendMode>
where
    R: crate::RuntimePoll,
    C: crate::ConnectorSend,
    O: crate::observer::Observer,
{
}

#[cfg(feature = "compio")]
const LOCAL_WORKER_QUEUE: usize = 64;
#[cfg(feature = "compio")]
const BODY_CHANNEL_CAPACITY: usize = 16;

#[cfg(feature = "compio")]
enum BodyChannelItem {
    Frame(Frame<Bytes>),
    Err(crate::AioductError),
    Eof,
}

#[cfg(feature = "compio")]
type BodyFrameSender = mpsc::Sender<BodyChannelItem>;
#[cfg(feature = "compio")]
type BodyFrameReceiver = mpsc::Receiver<BodyChannelItem>;

/// Host transport wrapper for compio's thread-local native runtime.
///
/// `CompioClient` uses `HttpEngine<..., LocalMode>`, so it cannot implement
/// [`crate::wasmtime::WasiHostTransport`] directly. This wrapper owns a dedicated compio worker
/// thread and moves request and response body frames across bounded channels.
#[cfg(feature = "compio")]
pub struct CompioHostTransport {
    requests: std::sync::Mutex<mpsc::Sender<LocalForwardRequest>>,
    clock: LazyMonoClock,
}

#[cfg(feature = "compio")]
impl std::fmt::Debug for CompioHostTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompioHostTransport")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "compio")]
impl CompioHostTransport {
    /// Start a host transport worker from a factory that creates the compio
    /// transport builder on the worker thread.
    pub fn from_builder_factory<O>(
        transport: impl FnOnce() -> CompioTransportBuilder<O> + Send + 'static,
    ) -> Result<Self, crate::AioductError>
    where
        O: crate::observer::Observer,
    {
        let (sender, receiver) = mpsc::channel(LOCAL_WORKER_QUEUE);
        let clock = LazyMonoClock::for_runtime::<crate::runtime::compio_rt::CompioRuntime>();
        spawn_compio_worker(transport, receiver, clock.clone())?;
        Ok(Self {
            requests: std::sync::Mutex::new(sender),
            clock,
        })
    }

    /// Start a host transport worker with the default compio transport.
    pub fn new() -> Result<Self, crate::AioductError> {
        Self::from_builder_factory(crate::CompioClient::builder)
    }
}

#[cfg(feature = "compio")]
#[allow(private_interfaces)]
impl sealed::Sealed for CompioHostTransport {
    fn forward_wasi_http(
        &self,
        request: http::Request<crate::body::BoxBodySend>,
        options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>> {
        let request_sender = match self.requests.lock() {
            Ok(sender) => sender.clone(),
            Err(_) => {
                return Box::pin(async { Err(local_worker_closed_error()) });
            }
        };
        let lazy_clock = self.clock.clone();

        Box::pin(async move {
            let deadline_clock = options.deadline.map(|end| {
                (
                    lazy_clock.clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>(),
                    end,
                )
            });
            let options = match deadline_clock {
                Some((clock, _)) => cap_options_for_deadline(options, clock.now())?,
                None => options,
            };
            let (parts, body) = request.into_parts();
            let body_is_end_stream = body.is_end_stream();
            let (body_sender, body_receiver) = mpsc::channel(BODY_CHANNEL_CAPACITY);
            let (req_cancel_tx, req_cancel_rx) = oneshot::channel();
            let (upload_done_tx, upload_done_rx) = if body_is_end_stream {
                (None, None)
            } else {
                let (tx, rx) = oneshot::channel();
                (Some(tx), Some(rx))
            };
            let deadline_tripped = deadline_clock
                .filter(|_| !body_is_end_stream)
                .map(|_| Arc::new(AtomicBool::new(false)));
            let body_pump = spawn_send_body_pump(
                body,
                body_sender,
                deadline_clock,
                req_cancel_rx,
                upload_done_tx,
            );
            let request = http::Request::from_parts(
                parts,
                ChannelBody::new(
                    body_receiver,
                    body_is_end_stream,
                    deadline_clock,
                    Some(req_cancel_tx),
                    deadline_tripped.as_ref().map(Arc::clone),
                    None,
                ),
            );
            let (response_sender, response_receiver) = oneshot::channel();

            let mut request_sender = request_sender;
            let req_tripped_for_worker = deadline_tripped.as_ref().map(Arc::clone);
            let exchange = async move {
                request_sender
                    .send(LocalForwardRequest {
                        request,
                        options,
                        response_sender,
                        upload_done_rx,
                        request_deadline_tripped: req_tripped_for_worker,
                    })
                    .await
                    .map_err(|_| local_worker_closed_error())?;
                response_receiver
                    .await
                    .map_err(|_| local_worker_closed_error())?
            };
            let response = match deadline_clock {
                Some((clock, deadline)) => RaceDeadline::<
                    crate::runtime::compio_rt::CompioRuntime,
                    _,
                >::new(clock, deadline, exchange)
                .await
                .ok_or(crate::AioductError::Timeout)?,
                None => exchange.await,
            };
            match response {
                Ok(response) => {
                    // A full-duplex peer can return headers before upload drain.
                    // Keep pumping until the response body is consumed or dropped.
                    Ok(response.with_worker(body_pump))
                }
                Err(error) => {
                    drop(body_pump);
                    Err(match &deadline_tripped {
                        Some(tripped) => normalize_request_deadline_error(error, tripped),
                        None => error,
                    })
                }
            }
        })
    }

    fn clock(&self) -> MonoClock {
        self.clock
            .clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: MonoTime,
        rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
    ) -> HyperIncomingBody {
        let clock = self
            .clock
            .clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>();
        DeadlineBody::<_, crate::runtime::compio_rt::CompioRuntime>::new(
            body,
            clock,
            deadline,
            rejection_observer,
        )
        .boxed_unsync()
    }
}

#[cfg(feature = "compio")]
impl WasiHostTransport for CompioHostTransport {}

#[cfg(feature = "compio")]
struct LocalForwardRequest {
    request: http::Request<ChannelBody>,
    options: HostForwardOptions,
    response_sender: oneshot::Sender<Result<HostResponse, crate::AioductError>>,
    upload_done_rx: Option<oneshot::Receiver<bool>>,
    request_deadline_tripped: Option<Arc<AtomicBool>>,
}

#[cfg(feature = "compio")]
fn spawn_compio_worker<O>(
    transport: impl FnOnce() -> CompioTransportBuilder<O> + Send + 'static,
    mut receiver: mpsc::Receiver<LocalForwardRequest>,
    lazy_clock: LazyMonoClock,
) -> Result<(), crate::AioductError>
where
    O: crate::observer::Observer,
{
    let (ready_sender, ready_receiver) = std_mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("aioduct-wasi-host-compio".into())
        .spawn(move || {
            let transport = transport();
            let ready_sender_for_task = ready_sender.clone();
            let result = <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeCompletion>::block_on(async move {
                let transport = match transport.build() {
                    Ok(transport) => transport,
                    Err(error) => {
                        let _ = ready_sender_for_task.send(Err(error));
                        return;
                    }
                };
                let _ = ready_sender_for_task.send(Ok(()));
                let (drain_tx, mut drain_rx) = mpsc::unbounded::<()>();
                let flush_deadline: Rc<Cell<Option<MonoTime>>> = Rc::new(Cell::new(None));
                while let Some(request) = receiver.next().await {
                    let transport = transport.clone();
                    let active = drain_tx.clone();
                    let flush_deadline = Rc::clone(&flush_deadline);
                    let lazy_clock = lazy_clock.clone();
                    <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeLocal>::spawn_local(
                        async move {
                            let LocalForwardRequest {
                                request,
                                options,
                                mut response_sender,
                                upload_done_rx,
                                request_deadline_tripped,
                            } = request;
                            if response_sender.is_canceled() {
                                return;
                            }
                            let deadline_clock = options.deadline.map(|end| {
                                (
                                    lazy_clock.clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>(),
                                    end,
                                )
                            });
                            if let Some(upload_done_rx) = upload_done_rx {
                                let upload_active = active.clone();
                                let upload_clock = lazy_clock.clone();
                                <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeLocal>::spawn_local(
                                    async move {
                                        let completed_cleanly = match deadline_clock {
                                            Some((clock, deadline)) => RaceDeadline::<
                                                crate::runtime::compio_rt::CompioRuntime,
                                                _,
                                            >::new(clock, deadline, upload_done_rx)
                                            .await
                                            .is_some_and(|res| res == Ok(true)),
                                            None => upload_done_rx.await == Ok(true),
                                        };
                                        if completed_cleanly {
                                            let clock = match deadline_clock {
                                                Some((clock, _)) => clock,
                                                None => upload_clock.clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>(),
                                            };
                                            let cap =
                                                clock.now().saturating_add(Duration::from_secs(5));
                                            let end = deadline_clock
                                                .map_or(cap, |(_, deadline)| deadline.min(cap));
                                            flush_deadline.set(Some(
                                                flush_deadline
                                                    .get()
                                                    .map_or(end, |existing| existing.max(end)),
                                            ));
                                        }
                                        drop(upload_active);
                                    },
                                );
                            }
                            let response = crate::timeout::race_deadline(
                                forward_compio_request(
                                    transport,
                                    request,
                                    options,
                                    deadline_clock,
                                    active.clone(),
                                    request_deadline_tripped,
                                ),
                                response_sender.cancellation(),
                            )
                            .await;
                            if let Some(response) = response {
                                let _ = response_sender.send(response);
                            }
                            drop(active);
                        },
                    );
                }
                let pool = transport.inner.core.pool.clone();
                drop(transport);
                drop(drain_tx);
                // Keep the compio worker runtime alive until all in-flight
                // requests, streaming response pumps, and active uploads finish,
                // cancel, or hit their deadline.
                while drain_rx.next().await.is_some() {}
                // If any streaming upload completed cleanly via `Eof`, let the
                // local runtime finish flushing final buffered chunks /
                // `0\r\n\r\n` / `END_STREAM` onto the socket before exiting,
                // bounded by each upload's `min(deadline, now + 5s)`.
                if let Some(flush_deadline) = flush_deadline.get() {
                    let clock = lazy_clock
                        .clock_for_runtime::<crate::runtime::compio_rt::CompioRuntime>();
                    while pool.snapshot().in_flight_requests > 0 && clock.now() < flush_deadline {
                        <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeCompletion>::sleep(
                            Duration::from_millis(5),
                        )
                        .await;
                    }
                }
            });
            if let Err(error) = result {
                let _ = ready_sender.send(Err(error));
            }
        })
        .map_err(|error| {
            crate::AioductError::from(WasiHostError::WorkerThread {
                kind: error.kind(),
                os_code: error.raw_os_error(),
                message: error.to_string(),
            })
        })?;
    ready_receiver
        .recv()
        .map_err(|_| crate::AioductError::from(WasiHostError::WorkerStartup))??;
    Ok(())
}

#[cfg(feature = "compio")]
async fn forward_compio_request<O>(
    transport: crate::CompioClient<O>,
    request: http::Request<ChannelBody>,
    options: HostForwardOptions,
    deadline_clock: Option<(MonoClock, MonoTime)>,
    active: mpsc::UnboundedSender<()>,
    request_deadline_tripped: Option<Arc<AtomicBool>>,
) -> Result<HostResponse, crate::AioductError>
where
    O: crate::observer::Observer,
{
    let options = match deadline_clock {
        Some((clock, _)) => cap_options_for_deadline(options, clock.now())?,
        None => options,
    };
    let mut forward = transport
        .forward(request)
        .upstream(options.upstream)
        .without_message_signature()
        .connect_timeout(options.connect_timeout)
        .first_byte_timeout(options.first_byte_timeout)
        .read_timeout(options.read_timeout);

    if let Some(timeout) = options.timeout {
        forward = forward.timeout(timeout);
    }
    if let Some(write_timeout) = options.write_timeout {
        forward = forward.write_timeout(write_timeout);
    }

    let response = match deadline_clock {
        Some((clock, deadline)) => {
            RaceDeadline::<crate::runtime::compio_rt::CompioRuntime, _>::new(
                clock,
                deadline,
                forward.send(),
            )
            .await
            .ok_or(crate::AioductError::Timeout)??
        }
        None => forward.send().await?,
    };
    let (parts, body) = response.into_http_response().into_parts();
    let (body_sender, body_receiver) = mpsc::channel(BODY_CHANNEL_CAPACITY);
    let (cancel_tx, cancel_rx) = oneshot::channel();
    <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeLocal>::spawn_local(
        pump_local_response_body(body, body_sender, deadline_clock, cancel_rx, active),
    );
    Ok(HostResponse::new(http::Response::from_parts(
        parts,
        Box::pin(ChannelBody::new(
            body_receiver,
            false,
            deadline_clock,
            Some(cancel_tx),
            None,
            request_deadline_tripped,
        )),
    )))
}

#[cfg(feature = "compio")]
async fn race_cancel_first<F, T>(mut cancel_rx: oneshot::Receiver<()>, future: F) -> Option<T>
where
    F: Future<Output = T>,
{
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        if Pin::new(&mut cancel_rx).poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        future.as_mut().poll(cx).map(Some)
    })
    .await
}

#[cfg(feature = "compio")]
fn spawn_send_body_pump(
    body: crate::body::BoxBodySend,
    sender: BodyFrameSender,
    deadline_clock: Option<(MonoClock, MonoTime)>,
    cancel_rx: oneshot::Receiver<()>,
    upload_done_tx: Option<oneshot::Sender<bool>>,
) -> ::wasmtime_wasi::runtime::AbortOnDropJoinHandle<()> {
    ::wasmtime_wasi::runtime::spawn(async move {
        pump_send_body(body, sender, deadline_clock, cancel_rx, upload_done_tx).await;
    })
}

#[cfg(feature = "compio")]
async fn pump_send_body(
    mut body: crate::body::BoxBodySend,
    mut sender: BodyFrameSender,
    deadline_clock: Option<(MonoClock, MonoTime)>,
    cancel_rx: oneshot::Receiver<()>,
    upload_done_tx: Option<oneshot::Sender<bool>>,
) {
    let pump = async {
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if sender.feed(BodyChannelItem::Frame(frame)).await.is_err() {
                        return false;
                    }
                }
                Some(Err(error)) => {
                    let _ = sender.feed(BodyChannelItem::Err(error)).await;
                    return false;
                }
                None => {
                    // Use `feed` (not `send`) so `Eof` returns synchronously
                    // right after enqueueing rather than parking in
                    // `poll_flush` while `ChannelBody` consumes `Eof` and drops
                    // `cancel_on_drop`.
                    return sender.feed(BodyChannelItem::Eof).await.is_ok();
                }
            }
        }
    };
    let cancelable = race_cancel_first(cancel_rx, pump);
    let completed_cleanly = match deadline_clock {
        Some((clock, deadline)) => {
            RaceDeadline::<crate::runtime::compio_rt::CompioRuntime, _>::new(
                clock, deadline, cancelable,
            )
            .await
            .flatten()
            .unwrap_or(false)
        }
        None => cancelable.await.unwrap_or(false),
    };
    if completed_cleanly && let Some(tx) = upload_done_tx {
        let _ = tx.send(true);
    }
}

#[cfg(feature = "compio")]
async fn pump_local_response_body(
    mut body: crate::response::ResponseBody<crate::mode::LocalMode>,
    mut sender: BodyFrameSender,
    deadline_clock: Option<(MonoClock, MonoTime)>,
    cancel_rx: oneshot::Receiver<()>,
    _active: mpsc::UnboundedSender<()>,
) {
    let timed_out = {
        let pump = async {
            loop {
                match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                    Some(Ok(frame)) => {
                        if sender.feed(BodyChannelItem::Frame(frame)).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(error)) => {
                        let _ = sender.feed(BodyChannelItem::Err(error)).await;
                        break;
                    }
                    None => {
                        let _ = sender.feed(BodyChannelItem::Eof).await;
                        break;
                    }
                }
            }
        };
        let cancelable = race_cancel_first(cancel_rx, pump);
        if let Some((clock, deadline)) = deadline_clock {
            RaceDeadline::<crate::runtime::compio_rt::CompioRuntime, _>::new(
                clock, deadline, cancelable,
            )
            .await
            .is_none()
        } else {
            let _ = cancelable.await;
            false
        }
    };
    if timed_out {
        // Queue an explicit timeout before dropping `sender` so the receiver
        // never observes a prematurely closed channel on a deadline-aborted
        // body. If `try_send` returns `Full`, unread frames remain ahead of
        // channel closure and the next `poll_frame` will observe
        // `now >= deadline` (or fail closed with `WorkerClosed`).
        let _ = sender.try_send(BodyChannelItem::Err(crate::AioductError::Timeout));
    }
}

pin_project! {
    struct RequestDeadlineBody<R: crate::RuntimeCompletion> {
        #[pin]
        inner: crate::body::BoxBodySend,
        clock: MonoClock,
        deadline: MonoTime,
        deadline_tripped: Arc<AtomicBool>,
        #[pin]
        timer: Option<SleepUntilMono<R>>,
        finished: bool,
    }
}

impl<R: crate::RuntimeCompletion> RequestDeadlineBody<R> {
    fn new(
        inner: crate::body::BoxBodySend,
        clock: MonoClock,
        deadline: MonoTime,
        deadline_tripped: Arc<AtomicBool>,
    ) -> Self {
        clock.assert_runtime::<R>();
        Self {
            inner,
            clock,
            deadline,
            deadline_tripped,
            timer: None,
            finished: false,
        }
    }
}

impl<R: crate::RuntimeCompletion> Body for RequestDeadlineBody<R> {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.finished {
            return Poll::Ready(None);
        }
        if this.clock.now() >= *this.deadline {
            this.deadline_tripped.store(true, Ordering::Release);
            *this.finished = true;
            this.timer.set(None);
            return Poll::Ready(Some(Err(crate::AioductError::Timeout)));
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(result) => {
                if result.is_none() || matches!(result, Some(Err(_))) || this.inner.is_end_stream()
                {
                    *this.finished = true;
                    this.timer.set(None);
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                if this.timer.as_ref().get_ref().is_none() {
                    this.timer
                        .set(Some(this.clock.sleep_until::<R>(*this.deadline)));
                }
                if let Some(timer) = this.timer.as_mut().as_pin_mut()
                    && timer.poll(cx).is_ready()
                {
                    this.deadline_tripped.store(true, Ordering::Release);
                    *this.finished = true;
                    this.timer.set(None);
                    return Poll::Ready(Some(Err(crate::AioductError::Timeout)));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(feature = "compio")]
pin_project! {
    struct ChannelBody {
        #[pin]
        receiver: BodyFrameReceiver,
        #[pin]
        deadline: Option<SleepUntilMono<crate::runtime::compio_rt::CompioRuntime>>,
        mark_deadline_tripped: Option<Arc<AtomicBool>>,
        normalize_deadline_tripped: Option<Arc<AtomicBool>>,
        _cancel_on_drop: Option<oneshot::Sender<()>>,
        end_stream: bool,
    }
}

#[cfg(feature = "compio")]
impl ChannelBody {
    fn new(
        receiver: BodyFrameReceiver,
        end_stream: bool,
        deadline: Option<(MonoClock, MonoTime)>,
        cancel_on_drop: Option<oneshot::Sender<()>>,
        mark_deadline_tripped: Option<Arc<AtomicBool>>,
        normalize_deadline_tripped: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            receiver,
            deadline: deadline.map(|(clock, end)| {
                clock.sleep_until::<crate::runtime::compio_rt::CompioRuntime>(end)
            }),
            mark_deadline_tripped,
            normalize_deadline_tripped,
            _cancel_on_drop: cancel_on_drop,
            end_stream,
        }
    }

    fn finish_on_deadline(
        mut receiver: Pin<&mut BodyFrameReceiver>,
        mut deadline: Pin<&mut Option<SleepUntilMono<crate::runtime::compio_rt::CompioRuntime>>>,
        mark_deadline_tripped: Option<&AtomicBool>,
        normalize_deadline_tripped: Option<&AtomicBool>,
        cancel_on_drop: &mut Option<oneshot::Sender<()>>,
        end_stream: &mut bool,
    ) -> Poll<Option<Result<Frame<Bytes>, crate::AioductError>>> {
        *end_stream = true;
        *cancel_on_drop = None;
        deadline.set(None);
        // Close the channel BEFORE draining buffered items so a concurrent
        // sender on another thread cannot push post-deadline frames/errors or
        // live-lock against `try_recv()`.
        let rx = receiver.as_mut().get_mut();
        rx.close();
        // Preserve any non-timeout terminal error (e.g. request body limit or
        // upstream protocol error) already queued before the deadline, while
        // never delivering buffered data frames or clean EOF past it.
        while let Ok(item) = rx.try_recv() {
            if let BodyChannelItem::Err(error) = item {
                let error = match normalize_deadline_tripped {
                    Some(tripped) => normalize_request_deadline_error(error, tripped),
                    None => error,
                };
                if !error.is_timeout() {
                    return Poll::Ready(Some(Err(error)));
                }
            }
        }
        if let Some(tripped) = mark_deadline_tripped {
            tripped.store(true, Ordering::Release);
        }
        Poll::Ready(Some(Err(crate::AioductError::Timeout)))
    }
}

#[cfg(feature = "compio")]
impl Body for ChannelBody {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.end_stream {
            return Poll::Ready(None);
        }
        if let Some(deadline) = this.deadline.as_ref().as_pin_ref()
            && deadline.is_elapsed()
        {
            return Self::finish_on_deadline(
                this.receiver,
                this.deadline,
                this.mark_deadline_tripped.as_deref(),
                this.normalize_deadline_tripped.as_deref(),
                this._cancel_on_drop,
                this.end_stream,
            );
        }
        match futures_core::Stream::poll_next(this.receiver.as_mut(), cx) {
            Poll::Ready(Some(BodyChannelItem::Eof)) => {
                *this.end_stream = true;
                *this._cancel_on_drop = None;
                this.deadline.set(None);
                this.receiver.as_mut().get_mut().close();
                Poll::Ready(None)
            }
            Poll::Ready(None) => {
                // Sender dropped without sending `BodyChannelItem::Eof`. Never
                // report a clean EOF on an aborted or disconnected pump.
                let expired = this
                    .deadline
                    .as_ref()
                    .as_pin_ref()
                    .is_some_and(|deadline| deadline.is_elapsed());
                *this.end_stream = true;
                *this._cancel_on_drop = None;
                this.deadline.set(None);
                if expired {
                    if let Some(tripped) = this.mark_deadline_tripped.as_ref() {
                        tripped.store(true, Ordering::Release);
                    }
                    Poll::Ready(Some(Err(crate::AioductError::Timeout)))
                } else {
                    Poll::Ready(Some(Err(local_worker_closed_error())))
                }
            }
            Poll::Ready(Some(BodyChannelItem::Err(error))) => {
                *this.end_stream = true;
                *this._cancel_on_drop = None;
                this.deadline.set(None);
                this.receiver.as_mut().get_mut().close();
                let error = match this.normalize_deadline_tripped.as_ref() {
                    Some(tripped) => normalize_request_deadline_error(error, tripped),
                    None => error,
                };
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(BodyChannelItem::Frame(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Pending => {
                if let Some(deadline) = this.deadline.as_mut().as_pin_mut()
                    && deadline.poll(cx).is_ready()
                {
                    return Self::finish_on_deadline(
                        this.receiver,
                        this.deadline,
                        this.mark_deadline_tripped.as_deref(),
                        this.normalize_deadline_tripped.as_deref(),
                        this._cancel_on_drop,
                        this.end_stream,
                    );
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.end_stream
    }
}

#[cfg(feature = "compio")]
fn local_worker_closed_error() -> crate::AioductError {
    crate::AioductError::WasiHost(WasiHostError::WorkerClosed)
}

#[cfg(test)]
mod deadline_error_tests {
    use super::*;

    #[test]
    fn normalize_request_deadline_error_maps_only_isolated_body_errors_when_tripped() {
        let tripped = AtomicBool::new(true);
        let untripped = AtomicBool::new(false);

        let body_err = crate::AioductError::HttpProtocol(crate::HttpProtocolError::RequestBody {
            message: "request timeout".to_owned(),
        });
        assert!(matches!(
            normalize_request_deadline_error(body_err.clone(), &tripped),
            crate::AioductError::Timeout
        ));
        assert!(matches!(
            normalize_request_deadline_error(body_err, &untripped),
            crate::AioductError::HttpProtocol(crate::HttpProtocolError::RequestBody { .. })
        ));

        let aborted =
            crate::AioductError::HttpProtocol(crate::HttpProtocolError::BodyWriteAborted {
                message: "request timeout".to_owned(),
            });
        assert!(matches!(
            normalize_request_deadline_error(aborted, &tripped),
            crate::AioductError::Timeout
        ));

        let local_rst = crate::AioductError::HttpProtocol(crate::HttpProtocolError::Http2Reset {
            origin: crate::PeerOrigin::Local,
            reason_code: 0x8,
            message: "stream canceled".to_owned(),
        });
        assert!(matches!(
            normalize_request_deadline_error(local_rst, &tripped),
            crate::AioductError::Timeout
        ));

        let remote_rst = crate::AioductError::HttpProtocol(crate::HttpProtocolError::Http2Reset {
            origin: crate::PeerOrigin::Remote,
            reason_code: 0x8,
            message: "stream canceled".to_owned(),
        });
        assert!(matches!(
            normalize_request_deadline_error(remote_rst, &tripped),
            crate::AioductError::HttpProtocol(crate::HttpProtocolError::Http2Reset {
                origin: crate::PeerOrigin::Remote,
                ..
            })
        ));

        let limit_err =
            crate::AioductError::WasiHost(super::super::WasiHostError::RequestBodyLimitExceeded {
                limit: 16,
            });
        assert!(matches!(
            normalize_request_deadline_error(limit_err, &tripped),
            crate::AioductError::WasiHost(super::super::WasiHostError::RequestBodyLimitExceeded {
                limit: 16
            })
        ));

        let wrapped = crate::AioductError::Context {
            url: None,
            remote_addr: None,
            source: Box::new(crate::AioductError::HttpProtocol(
                crate::HttpProtocolError::RequestBody {
                    message: "request timeout".to_owned(),
                },
            )),
        };
        assert!(matches!(
            normalize_request_deadline_error(wrapped, &tripped),
            crate::AioductError::Timeout
        ));
    }

    #[test]
    fn cap_options_for_deadline_handles_none_timeouts_and_zero_remaining() {
        let now = MonoTime::ZERO;
        let base = HostForwardOptions {
            upstream: "http://example.test".parse().expect("uri"),
            deadline: Some(now.plus(Duration::from_secs(3))),
            timeout: None,
            connect_timeout: Duration::from_secs(10),
            first_byte_timeout: Duration::from_secs(10),
            write_timeout: None,
            read_timeout: Duration::from_secs(10),
        };
        let capped = cap_options_for_deadline(base.clone(), now).expect("future deadline");
        assert_eq!(capped.timeout, Some(Duration::from_secs(3)));
        assert_eq!(capped.write_timeout, Some(Duration::from_secs(3)));
        assert_eq!(capped.connect_timeout, Duration::from_secs(3));
        assert_eq!(capped.first_byte_timeout, Duration::from_secs(3));
        assert_eq!(capped.read_timeout, Duration::from_secs(3));

        // Exact zero remaining fails immediately with Timeout.
        let at_deadline = HostForwardOptions {
            deadline: Some(now),
            ..base.clone()
        };
        assert!(matches!(
            cap_options_for_deadline(at_deadline, now),
            Err(crate::AioductError::Timeout)
        ));

        // Far-future `MonoTime::MAX` saturates cleanly instead of failing closed.
        let far_future = HostForwardOptions {
            deadline: Some(MonoTime::MAX),
            ..base
        };
        let capped_far = cap_options_for_deadline(far_future, now).expect("far future deadline");
        assert_eq!(capped_far.timeout, Some(Duration::MAX));
        assert_eq!(capped_far.connect_timeout, Duration::from_secs(10));
    }

    #[test]
    fn request_deadline_body_tracks_fake_runtime_eof_errors_and_pending_timeout() {
        use crate::runtime::fake::FakeRuntime;

        type PollFrameItem = Poll<Option<Result<Frame<Bytes>, crate::AioductError>>>;

        struct ScriptedBody {
            items: std::collections::VecDeque<PollFrameItem>,
            exact_len: Option<u64>,
        }

        impl Body for ScriptedBody {
            type Data = Bytes;
            type Error = crate::AioductError;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                self.items.pop_front().unwrap_or(Poll::Ready(None))
            }

            fn is_end_stream(&self) -> bool {
                self.items.is_empty()
            }

            fn size_hint(&self) -> http_body::SizeHint {
                let mut hint = http_body::SizeHint::new();
                if let Some(len) = self.exact_len {
                    hint.set_exact(len);
                }
                hint
            }
        }

        FakeRuntime::enter(|rt| {
            let clock = MonoClock::for_runtime::<FakeRuntime>();
            let mut cx = Context::from_waker(std::task::Waker::noop());

            // 1. Clean data frame + EOF preserves size_hint, disarms timer,
            //    does not trip deadline, and returns None on subsequent re-poll.
            let tripped1 = Arc::new(AtomicBool::new(false));
            let inner1 = ScriptedBody {
                items: std::collections::VecDeque::from([
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"hi"))))),
                    Poll::Ready(None),
                ]),
                exact_len: Some(2),
            };
            let mut body1 = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(inner1),
                clock,
                clock.now().plus(Duration::from_secs(5)),
                Arc::clone(&tripped1),
            ));
            assert_eq!(body1.size_hint().exact(), Some(2));
            assert!(!body1.is_end_stream());
            assert!(matches!(
                body1.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Ok(_)))
            ));
            assert!(matches!(
                body1.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert!(body1.is_end_stream());
            // Re-poll after finished hits the `if *this.finished` fast-path.
            assert!(matches!(
                body1.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert!(!tripped1.load(Ordering::Acquire));

            // 2. Non-timeout inner error finishes cleanly without tripping deadline.
            let tripped2 = Arc::new(AtomicBool::new(false));
            let inner2 = ScriptedBody {
                items: std::collections::VecDeque::from([Poll::Ready(Some(Err(
                    crate::AioductError::WasiHost(
                        super::super::WasiHostError::RequestBodyLimitExceeded { limit: 8 },
                    ),
                )))]),
                exact_len: None,
            };
            let mut body2 = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(inner2),
                clock,
                clock.now().plus(Duration::from_secs(5)),
                Arc::clone(&tripped2),
            ));
            assert!(matches!(
                body2.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(crate::AioductError::WasiHost(
                    super::super::WasiHostError::RequestBodyLimitExceeded { limit: 8 }
                ))))
            ));
            assert!(body2.is_end_stream());
            assert!(!tripped2.load(Ordering::Acquire));

            // 3. Pending body arms deadline timer and fires Timeout at deadline.
            let tripped3 = Arc::new(AtomicBool::new(false));
            let inner3 = ScriptedBody {
                items: std::collections::VecDeque::from([Poll::Pending, Poll::Pending]),
                exact_len: None,
            };
            let deadline3 = clock.now().plus(Duration::from_secs(3));
            let mut body3 = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(inner3),
                clock,
                deadline3,
                Arc::clone(&tripped3),
            ));
            assert!(body3.as_mut().poll_frame(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            rt.advance(Duration::from_secs(3));
            assert!(matches!(
                body3.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(crate::AioductError::Timeout)))
            ));
            assert!(tripped3.load(Ordering::Acquire));
            assert!(body3.is_end_stream());
            assert_eq!(rt.pending_timers(), 0);

            // 4. Entry check when clock is already at deadline fails immediately.
            let tripped4 = Arc::new(AtomicBool::new(false));
            let inner4 = ScriptedBody {
                items: std::collections::VecDeque::from([Poll::Pending]),
                exact_len: None,
            };
            let mut body4 = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(inner4),
                clock,
                clock.now(),
                Arc::clone(&tripped4),
            ));
            assert!(matches!(
                body4.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(crate::AioductError::Timeout)))
            ));
            assert!(tripped4.load(Ordering::Acquire));
            assert_eq!(rt.pending_timers(), 0);

            // 5. Final `Some(Ok(frame))` that flips `inner.is_end_stream()` to true
            //    disarms the armed timer immediately and prevents spurious post-deadline
            //    timeouts on subsequent re-poll.
            let tripped5 = Arc::new(AtomicBool::new(false));
            let inner5 = ScriptedBody {
                items: std::collections::VecDeque::from([
                    Poll::Pending,
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"done"))))),
                ]),
                exact_len: Some(4),
            };
            let deadline5 = clock.now().plus(Duration::from_secs(5));
            let mut body5 = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(inner5),
                clock,
                deadline5,
                Arc::clone(&tripped5),
            ));
            assert!(body5.as_mut().poll_frame(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            assert!(matches!(
                body5.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Ok(_)))
            ));
            assert!(body5.is_end_stream());
            assert_eq!(rt.pending_timers(), 0);
            rt.advance(Duration::from_secs(10));
            assert!(matches!(
                body5.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            assert!(!tripped5.load(Ordering::Acquire));

            // 6. `is_end_stream()` must stay `false` until `finished` is latched,
            //    even if `inner.is_end_stream()` is initially true or flips true
            //    asynchronously past the deadline while a timer is armed.
            struct AsyncEndStreamBody {
                ended: Arc<AtomicBool>,
            }
            impl Body for AsyncEndStreamBody {
                type Data = Bytes;
                type Error = crate::AioductError;

                fn poll_frame(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                    if self.ended.load(Ordering::Acquire) {
                        Poll::Ready(None)
                    } else {
                        Poll::Pending
                    }
                }

                fn is_end_stream(&self) -> bool {
                    self.ended.load(Ordering::Acquire)
                }
            }

            let tripped6a = Arc::new(AtomicBool::new(false));
            let mut body6a = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(AsyncEndStreamBody {
                    ended: Arc::new(AtomicBool::new(true)),
                }),
                clock,
                clock.now(),
                Arc::clone(&tripped6a),
            ));
            assert!(!body6a.is_end_stream());
            assert!(matches!(
                body6a.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(crate::AioductError::Timeout)))
            ));
            assert!(tripped6a.load(Ordering::Acquire));
            assert!(body6a.is_end_stream());

            let async_ended = Arc::new(AtomicBool::new(false));
            let tripped6b = Arc::new(AtomicBool::new(false));
            let mut body6b = std::pin::pin!(RequestDeadlineBody::<FakeRuntime>::new(
                crate::body::box_send_body(AsyncEndStreamBody {
                    ended: Arc::clone(&async_ended),
                }),
                clock,
                clock.now().plus(Duration::from_secs(5)),
                Arc::clone(&tripped6b),
            ));
            assert!(body6b.as_mut().poll_frame(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            rt.advance(Duration::from_secs(5));
            async_ended.store(true, Ordering::Release);
            assert!(!body6b.is_end_stream());
            assert!(matches!(
                body6b.as_mut().poll_frame(&mut cx),
                Poll::Ready(Some(Err(crate::AioductError::Timeout)))
            ));
            assert!(tripped6b.load(Ordering::Acquire));
            assert!(body6b.is_end_stream());
            assert_eq!(rt.pending_timers(), 0);
        });
    }
}

#[cfg(all(test, feature = "compio"))]
mod channel_body_tests {
    use super::*;

    #[test]
    fn channel_body_requires_explicit_eof_and_fails_closed_on_abrupt_sender_drop() {
        let clock = MonoClock::for_runtime::<crate::runtime::compio_rt::CompioRuntime>();
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // 1. Abrupt sender drop before deadline returns `WorkerClosed`, never clean EOF.
        let (mut tx, rx) = mpsc::channel(4);
        tx.try_send(BodyChannelItem::Frame(Frame::data(Bytes::from_static(
            b"part",
        ))))
        .expect("channel has capacity");
        drop(tx);
        let mut body = std::pin::pin!(ChannelBody::new(
            rx,
            false,
            Some((clock, clock.now().plus(Duration::from_secs(60)))),
            None,
            None,
            None,
        ));
        assert!(matches!(
            body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(matches!(
            body.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::WasiHost(
                WasiHostError::WorkerClosed
            ))))
        ));
        assert!(body.is_end_stream());

        // 2. Abrupt sender drop at or past deadline returns `Timeout` and marks tripped.
        let (tx2, rx2) = mpsc::channel(4);
        drop(tx2);
        let tripped2 = Arc::new(AtomicBool::new(false));
        let mut body2 = std::pin::pin!(ChannelBody::new(
            rx2,
            false,
            Some((clock, clock.now())),
            None,
            Some(Arc::clone(&tripped2)),
            None,
        ));
        assert!(matches!(
            body2.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::Timeout)))
        ));
        assert!(tripped2.load(Ordering::Acquire));

        // 3. Explicit `BodyChannelItem::Eof` ends the stream cleanly.
        let (mut tx3, rx3) = mpsc::channel(4);
        tx3.try_send(BodyChannelItem::Frame(Frame::data(Bytes::from_static(
            b"full",
        ))))
        .expect("channel has capacity");
        tx3.try_send(BodyChannelItem::Eof)
            .expect("channel has capacity");
        drop(tx3);
        let mut body3 = std::pin::pin!(ChannelBody::new(rx3, false, None, None, None, None));
        assert!(matches!(
            body3.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert!(matches!(
            body3.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert!(body3.is_end_stream());

        // 4. Non-timeout terminal error already queued before deadline is
        //    preserved instead of being masked into `Timeout`, and channel is
        //    closed immediately against subsequent sends.
        let (mut tx4, rx4) = mpsc::channel(4);
        tx4.try_send(BodyChannelItem::Frame(Frame::data(Bytes::from_static(
            b"chunk",
        ))))
        .expect("channel has capacity");
        tx4.try_send(BodyChannelItem::Err(crate::AioductError::WasiHost(
            WasiHostError::RequestBodyLimitExceeded { limit: 4 },
        )))
        .expect("channel has capacity");
        let tripped4 = Arc::new(AtomicBool::new(false));
        let mut body4 = std::pin::pin!(ChannelBody::new(
            rx4,
            false,
            Some((clock, clock.now())),
            None,
            Some(Arc::clone(&tripped4)),
            None,
        ));
        assert!(matches!(
            body4.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::WasiHost(
                WasiHostError::RequestBodyLimitExceeded { limit: 4 }
            ))))
        ));
        assert!(!tripped4.load(Ordering::Acquire));
        assert!(body4.is_end_stream());
        assert!(
            tx4.try_send(BodyChannelItem::Eof).is_err(),
            "receiver must be closed on deadline termination"
        );

        // 5. Buffered data frames and clean `Eof` are never delivered past deadline.
        let (mut tx5, rx5) = mpsc::channel(4);
        tx5.try_send(BodyChannelItem::Frame(Frame::data(Bytes::from_static(
            b"stale",
        ))))
        .expect("channel has capacity");
        tx5.try_send(BodyChannelItem::Eof)
            .expect("channel has capacity");
        let tripped5 = Arc::new(AtomicBool::new(false));
        let mut body5 = std::pin::pin!(ChannelBody::new(
            rx5,
            false,
            Some((clock, clock.now())),
            None,
            Some(Arc::clone(&tripped5)),
            None,
        ));
        assert!(matches!(
            body5.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::Timeout)))
        ));
        assert!(tripped5.load(Ordering::Acquire));
        assert!(body5.is_end_stream());

        // 6. Response-side `ChannelBody` normalizes upload-deadline-triggered
        //    `HttpProtocolError::RequestBody` to `Timeout` when
        //    `normalize_deadline_tripped` is set.
        let (mut tx6, rx6) = mpsc::channel(4);
        tx6.try_send(BodyChannelItem::Err(crate::AioductError::HttpProtocol(
            crate::HttpProtocolError::RequestBody {
                message: "request timeout".to_owned(),
            },
        )))
        .expect("channel has capacity");
        let req_tripped = Arc::new(AtomicBool::new(true));
        let mut body6 = std::pin::pin!(ChannelBody::new(
            rx6,
            false,
            Some((clock, clock.now())),
            None,
            None,
            Some(req_tripped),
        ));
        assert!(matches!(
            body6.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::Timeout)))
        ));
        // Re-polling after terminal state hits `if *this.end_stream`.
        assert!(matches!(
            body6.as_mut().poll_frame(&mut cx),
            Poll::Ready(None)
        ));

        // 7. Pre-deadline `BodyChannelItem::Err` flows through `poll_next`,
        //    preserving non-deadline errors and normalizing upload-deadline
        //    `RequestBody` errors when `normalize_deadline_tripped` is true.
        let (mut tx7, rx7) = mpsc::channel(4);
        tx7.try_send(BodyChannelItem::Err(crate::AioductError::WasiHost(
            WasiHostError::RequestBodyLimitExceeded { limit: 10 },
        )))
        .expect("channel has capacity");
        let mut body7 = std::pin::pin!(ChannelBody::new(
            rx7,
            false,
            Some((clock, clock.now().plus(Duration::from_secs(60)))),
            None,
            None,
            None,
        ));
        assert!(matches!(
            body7.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::WasiHost(
                WasiHostError::RequestBodyLimitExceeded { limit: 10 }
            ))))
        ));
        assert!(body7.is_end_stream());

        let (mut tx8, rx8) = mpsc::channel(4);
        tx8.try_send(BodyChannelItem::Err(crate::AioductError::HttpProtocol(
            crate::HttpProtocolError::RequestBody {
                message: "request timeout".to_owned(),
            },
        )))
        .expect("channel has capacity");
        let mut body8 = std::pin::pin!(ChannelBody::new(
            rx8,
            false,
            Some((clock, clock.now().plus(Duration::from_secs(60)))),
            None,
            None,
            Some(Arc::new(AtomicBool::new(true))),
        ));
        assert!(matches!(
            body8.as_mut().poll_frame(&mut cx),
            Poll::Ready(Some(Err(crate::AioductError::Timeout)))
        ));
        assert!(body8.is_end_stream());
    }

    #[tokio::test]
    async fn channel_body_pending_deadline_timer_fires_and_marks_tripped() {
        let clock = MonoClock::for_runtime::<crate::runtime::compio_rt::CompioRuntime>();
        let (_tx, rx) = mpsc::channel(4);
        let tripped = Arc::new(AtomicBool::new(false));
        let mut body = std::pin::pin!(ChannelBody::new(
            rx,
            false,
            Some((clock, clock.now().plus(Duration::from_millis(20)))),
            None,
            Some(Arc::clone(&tripped)),
            None,
        ));
        let frame = body.as_mut().frame().await;
        assert!(matches!(frame, Some(Err(crate::AioductError::Timeout))));
        assert!(tripped.load(Ordering::Acquire));
        assert!(body.is_end_stream());
    }
}
