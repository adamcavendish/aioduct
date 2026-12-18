use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "compio")]
use std::sync::mpsc as std_mpsc;
#[cfg(feature = "compio")]
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ::wasmtime_wasi_http::p2::body::HyperIncomingBody;
#[cfg(feature = "compio")]
use bytes::Bytes;
#[cfg(feature = "compio")]
use futures_channel::{mpsc, oneshot};
#[cfg(feature = "compio")]
use futures_util::{SinkExt, StreamExt};
use http::Uri;
#[cfg(feature = "compio")]
use http_body::{Body, Frame};
use http_body_util::BodyExt;
#[cfg(feature = "compio")]
use pin_project_lite::pin_project;

#[cfg(feature = "compio")]
use super::WasiHostError;
use super::{DeadlineBody, RejectionReason, sealed};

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
#[doc(hidden)]
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Native response returned by host transports.
#[doc(hidden)]
pub struct HostResponse {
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
#[doc(hidden)]
#[derive(Clone)]
pub struct HostForwardOptions {
    pub(crate) upstream: Uri,
    pub(crate) timeout: Option<Duration>,
    pub(crate) connect_timeout: Duration,
    pub(crate) first_byte_timeout: Duration,
    pub(crate) write_timeout: Option<Duration>,
    pub(crate) read_timeout: Duration,
}

/// Sealed native transport used by [`crate::wasmtime::WasiHttpHost`] to service WASI HTTP calls.
///
/// This trait is public so the host type can name its transport boundary, but
/// it is sealed because aioduct still owns the compatibility contract for the
/// bridge. Built-in implementations cover `HttpEngine<R, C, O, SendMode>` for
/// `RuntimePoll` runtimes such as Tokio and smol, plus `CompioHostTransport`
/// when the `compio` feature is enabled.
pub trait WasiHostTransport: sealed::Sealed + Send + Sync + 'static {
    /// Forward a validated WASI HTTP request through native aioduct.
    #[doc(hidden)]
    fn forward_wasi_http(
        &self,
        request: http::Request<crate::body::BoxBodySend>,
        options: HostForwardOptions,
    ) -> BoxFuture<Result<HostResponse, crate::AioductError>>;

    /// Return the current monotonic instant on this transport's runtime clock.
    #[doc(hidden)]
    fn clock_now(&self) -> Instant;

    /// Enforce an absolute host deadline on a response body using this
    /// transport's runtime clock and timer.
    #[doc(hidden)]
    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: Instant,
        rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
    ) -> HyperIncomingBody;
}

impl<R, C, O> WasiHostTransport for crate::HttpEngine<R, C, O, crate::SendMode>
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

            let response = forward.send().await?;
            let (parts, body) = response.into_http_response().into_parts();
            Ok(HostResponse::new(http::Response::from_parts(
                parts,
                Box::pin(body),
            )))
        })
    }

    fn clock_now(&self) -> Instant {
        R::now()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: Instant,
        rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
    ) -> HyperIncomingBody {
        DeadlineBody::<_, R>::new(body, deadline, rejection_observer).boxed_unsync()
    }
}

#[cfg(feature = "compio")]
const LOCAL_WORKER_QUEUE: usize = 64;
#[cfg(feature = "compio")]
const BODY_CHANNEL_CAPACITY: usize = 16;

#[cfg(feature = "compio")]
type BodyFrameSender = mpsc::Sender<Result<Frame<Bytes>, crate::AioductError>>;
#[cfg(feature = "compio")]
type BodyFrameReceiver = mpsc::Receiver<Result<Frame<Bytes>, crate::AioductError>>;

/// Host transport wrapper for compio's thread-local native runtime.
///
/// `CompioClient` uses `HttpEngine<..., LocalMode>`, so it cannot implement
/// [`crate::wasmtime::WasiHostTransport`] directly. This wrapper owns a dedicated compio worker
/// thread and moves request and response body frames across bounded channels.
#[cfg(feature = "compio")]
pub struct CompioHostTransport {
    requests: std::sync::Mutex<mpsc::Sender<LocalForwardRequest>>,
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
        spawn_compio_worker(transport, receiver)?;
        Ok(Self {
            requests: std::sync::Mutex::new(sender),
        })
    }

    /// Start a host transport worker with the default compio transport.
    pub fn new() -> Result<Self, crate::AioductError> {
        Self::from_builder_factory(crate::CompioClient::builder)
    }
}

#[cfg(feature = "compio")]
impl WasiHostTransport for CompioHostTransport {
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

        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body_is_end_stream = body.is_end_stream();
            let (body_sender, body_receiver) = mpsc::channel(BODY_CHANNEL_CAPACITY);
            let body_pump = spawn_send_body_pump(body, body_sender);
            let request = http::Request::from_parts(
                parts,
                ChannelBody::new(body_receiver, body_is_end_stream),
            );
            let (response_sender, response_receiver) = oneshot::channel();

            let mut request_sender = request_sender;
            request_sender
                .send(LocalForwardRequest {
                    request,
                    options,
                    response_sender,
                })
                .await
                .map_err(|_| local_worker_closed_error())?;
            let response = response_receiver
                .await
                .map_err(|_| local_worker_closed_error())?;
            match response {
                Ok(response) => {
                    // A full-duplex peer can return headers before upload drain.
                    // Keep pumping until the response body is consumed or dropped.
                    Ok(response.with_worker(body_pump))
                }
                Err(error) => {
                    drop(body_pump);
                    Err(error)
                }
            }
        })
    }

    fn clock_now(&self) -> Instant {
        <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeCompletion>::now()
    }

    fn apply_response_deadline(
        &self,
        body: HyperIncomingBody,
        deadline: Instant,
        rejection_observer: Option<Arc<dyn Fn(RejectionReason) + Send + Sync>>,
    ) -> HyperIncomingBody {
        DeadlineBody::<_, crate::runtime::compio_rt::CompioRuntime>::new(
            body,
            deadline,
            rejection_observer,
        )
        .boxed_unsync()
    }
}

#[cfg(feature = "compio")]
struct LocalForwardRequest {
    request: http::Request<ChannelBody>,
    options: HostForwardOptions,
    response_sender: oneshot::Sender<Result<HostResponse, crate::AioductError>>,
}

#[cfg(feature = "compio")]
fn spawn_compio_worker<O>(
    transport: impl FnOnce() -> CompioTransportBuilder<O> + Send + 'static,
    mut receiver: mpsc::Receiver<LocalForwardRequest>,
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
                while let Some(request) = receiver.next().await {
                    let transport = transport.clone();
                    <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeLocal>::spawn_local(
                        async move {
                            let response =
                                forward_compio_request(transport, request.request, request.options)
                                    .await;
                            let _ = request.response_sender.send(response);
                        },
                    );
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
) -> Result<HostResponse, crate::AioductError>
where
    O: crate::observer::Observer,
{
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

    let response = forward.send().await?;
    let (parts, body) = response.into_http_response().into_parts();
    let (body_sender, body_receiver) = mpsc::channel(BODY_CHANNEL_CAPACITY);
    <crate::runtime::compio_rt::CompioRuntime as crate::RuntimeLocal>::spawn_local(
        pump_local_response_body(body, body_sender),
    );
    Ok(HostResponse::new(http::Response::from_parts(
        parts,
        Box::pin(ChannelBody::new(body_receiver, false)),
    )))
}

#[cfg(feature = "compio")]
fn spawn_send_body_pump(
    body: crate::body::BoxBodySend,
    sender: BodyFrameSender,
) -> ::wasmtime_wasi::runtime::AbortOnDropJoinHandle<()> {
    ::wasmtime_wasi::runtime::spawn(async move {
        pump_send_body(body, sender).await;
    })
}

#[cfg(feature = "compio")]
async fn pump_send_body(mut body: crate::body::BoxBodySend, mut sender: BodyFrameSender) {
    while let Some(frame) = body.frame().await {
        let should_stop = frame.is_err();
        if sender.send(frame).await.is_err() || should_stop {
            break;
        }
    }
}

#[cfg(feature = "compio")]
async fn pump_local_response_body(
    mut body: crate::response::ResponseBody<crate::mode::LocalMode>,
    mut sender: BodyFrameSender,
) {
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let should_stop = frame.is_err();
        if sender.send(frame).await.is_err() || should_stop {
            break;
        }
    }
}

#[cfg(feature = "compio")]
pin_project! {
    struct ChannelBody {
        #[pin]
        receiver: BodyFrameReceiver,
        end_stream: bool,
    }
}

#[cfg(feature = "compio")]
impl ChannelBody {
    fn new(receiver: BodyFrameReceiver, end_stream: bool) -> Self {
        Self {
            receiver,
            end_stream,
        }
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
        let this = self.project();
        match futures_core::Stream::poll_next(this.receiver, cx) {
            Poll::Ready(None) => {
                *this.end_stream = true;
                Poll::Ready(None)
            }
            other => other,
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
