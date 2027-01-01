#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future as _;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::Pin;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::sync::Arc;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::Poll;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::time::Duration;

#[cfg(all(feature = "http3", feature = "rustls"))]
use bytes::Bytes;
#[cfg(not(all(feature = "http3", feature = "rustls")))]
use http::Request;
#[cfg(all(feature = "http3", feature = "rustls"))]
use http::{Request, Uri};

#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::body::BoxBodyLocal;
use crate::body::BoxBodySend;
use crate::error::AioductError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_proto::error::H3ErrorCode;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::mode::{ExecutionMode, LocalMode, SendMode};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::response::{Response, ResponseBody};
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::executor::yield_once;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::{HttpProtocolError, PeerOrigin};

#[cfg(all(feature = "http3", feature = "rustls"))]
use super::connection::{H3RequestSendStream, StoppedWatcher, StreamWriteRejection, WriteProgress};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::control_sync::ControlSync;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::error::map_h3_stream_reset;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H3ReplayEvidence {
    ProvenUnprocessed,
    VersionFallback,
    Ambiguous,
}

/// Internal response extension marker stamped when an HTTP/3 request stream
/// was opened in QUIC 0-RTT early data, stripped by dispatch before returning
/// the response to the caller (RFC 8470 §5.2).
#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct SentInEarlyData;

/// Outcome of a pooled HTTP/3 send failure, carrying an unsent request back
/// when the stream failed cleanly during `OpenRequest` or reporting 0-RTT
/// rejection for automatic 1-RTT recovery.
pub(crate) enum H3SendOutcome<B = BoxBodySend> {
    Recovered {
        error: AioductError,
        request: Box<Request<B>>,
    },
    /// The server rejected QUIC 0-RTT early data; the connection remains open
    /// at 1-RTT and the caller should perform automatic 1-RTT recovery.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    ZeroRttRejected,
    Failed(AioductError),
}

impl<B> std::fmt::Debug for H3SendOutcome<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Recovered { error, .. } => f
                .debug_struct("Recovered")
                .field("error", error)
                .finish_non_exhaustive(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Self::ZeroRttRejected => f.write_str("ZeroRttRejected"),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl<B> H3SendOutcome<B> {
    pub(crate) fn into_error(self) -> AioductError {
        match self {
            Self::Recovered { error, .. } | Self::Failed(error) => error,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Self::ZeroRttRejected => AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                code: None,
                message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum H3Operation {
    OpenRequest,
    SendData,
    SendTrailers,
    FinishUpload,
    ReceiveResponse,
    ReceiveData,
}

impl std::fmt::Display for H3Operation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OpenRequest => "open request stream",
            Self::SendData => "send request data",
            Self::SendTrailers => "send request trailers",
            Self::FinishUpload => "finish request upload",
            Self::ReceiveResponse => "receive response headers",
            Self::ReceiveData => "receive response data",
        })
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadControl {
    Cancel,
    Detach,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct UploadControlGuard {
    sender: Option<futures_channel::oneshot::Sender<UploadControl>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl UploadControlGuard {
    fn new(sender: futures_channel::oneshot::Sender<UploadControl>) -> Self {
        Self {
            sender: Some(sender),
        }
    }

    pub(super) fn detach(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(UploadControl::Detach);
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for UploadControlGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(UploadControl::Cancel);
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct UploadFailure {
    operation: Option<H3Operation>,
    error: AioductError,
    zero_rtt_rejected: bool,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum RequestProgress {
    Response(Result<(http::Response<()>, crate::QuicConnectionStats), AioductError>),
    Upload(Result<(), UploadFailure>),
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum UploadCompletion {
    FinSubmitted,
    Delivered,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum UploadInterruption {
    PeerStopped(H3Operation, H3ErrorCode),
    Cancelled,
    ZeroRttRejected,
    Transport(H3Operation, HttpProtocolError),
    Failed(AioductError),
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl From<AioductError> for UploadInterruption {
    fn from(error: AioductError) -> Self {
        Self::Failed(error)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
trait H3RequestMode<R: RuntimeCompletion>: ExecutionMode {
    #[allow(
        clippy::too_many_arguments,
        reason = "internal HTTP/3 upload task spawning bridge"
    )]
    fn spawn_upload(
        tasks: &crate::runtime::task_group::TaskGroup,
        send: H3RequestSendStream,
        stopped: StoppedWatcher,
        body: Self::BoxBody,
        expected_length: Option<u64>,
        write_timeout: Option<Duration>,
        control_receiver: futures_channel::oneshot::Receiver<UploadControl>,
        result_sender: futures_channel::oneshot::Sender<Result<(), UploadFailure>>,
        connection_owner: super::ownership::Sender,
        lease: Option<Arc<crate::pool::H3Lease>>,
    ) -> bool;
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimePoll> H3RequestMode<R> for SendMode {
    fn spawn_upload(
        tasks: &crate::runtime::task_group::TaskGroup,
        send: H3RequestSendStream,
        stopped: StoppedWatcher,
        body: BoxBodySend,
        expected_length: Option<u64>,
        write_timeout: Option<Duration>,
        control_receiver: futures_channel::oneshot::Receiver<UploadControl>,
        result_sender: futures_channel::oneshot::Sender<Result<(), UploadFailure>>,
        connection_owner: super::ownership::Sender,
        lease: Option<Arc<crate::pool::H3Lease>>,
    ) -> bool {
        let upload = supervise_upload::<R, BoxBodySend>(
            send,
            stopped,
            body,
            expected_length,
            write_timeout,
            control_receiver,
            result_sender,
            lease.is_some(),
        );
        let Some(task) = tasks.track(async move {
            let finished = upload.await;
            // The H3 driver closes QUIC when its last sender handle drops. An
            // early response can leave this task as the only owner of a
            // detached upload.
            drop(connection_owner);
            if finished && let Some(lease) = lease {
                lease.upload_finished();
            }
        }) else {
            return false;
        };
        R::spawn_send(task);
        true
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<R: RuntimeLocal> H3RequestMode<R> for LocalMode {
    fn spawn_upload(
        tasks: &crate::runtime::task_group::TaskGroup,
        send: H3RequestSendStream,
        stopped: StoppedWatcher,
        body: BoxBodyLocal,
        expected_length: Option<u64>,
        write_timeout: Option<Duration>,
        control_receiver: futures_channel::oneshot::Receiver<UploadControl>,
        result_sender: futures_channel::oneshot::Sender<Result<(), UploadFailure>>,
        connection_owner: super::ownership::Sender,
        lease: Option<Arc<crate::pool::H3Lease>>,
    ) -> bool {
        let upload = supervise_upload::<R, BoxBodyLocal>(
            send,
            stopped,
            body,
            expected_length,
            write_timeout,
            control_receiver,
            result_sender,
            lease.is_some(),
        );
        let Some(task) = tasks.track(async move {
            let finished = upload.await;
            drop(connection_owner);
            if finished && let Some(lease) = lease {
                lease.upload_finished();
            }
        }) else {
            return false;
        };
        R::spawn_local(task);
        true
    }
}

#[cfg(all(
    test,
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "http3",
    feature = "rustls"
))]
pub(crate) fn send_on_h3<R>(
    connection: &mut super::H3Connection<BoxBodySend>,
    request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
) -> impl std::future::Future<Output = Result<Response, AioductError>> + Send + use<R>
where
    R: RuntimePoll,
{
    send_request::<R, _>(connection, request, url, write_timeout, lease, || {})
}

#[cfg(all(test, feature = "compio", feature = "http3", feature = "rustls"))]
pub(crate) fn send_on_h3_local<R>(
    connection: &mut super::H3Connection<BoxBodyLocal>,
    request: Request<BoxBodyLocal>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
) -> impl std::future::Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> + use<R>
where
    R: RuntimeLocal,
{
    send_request_local::<R, _>(connection, request, url, write_timeout, lease, || {})
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn send_request<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection<BoxBodySend>,
    request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response, AioductError>> + Send + use<R, F>
where
    R: RuntimePoll,
{
    let future = send_request_inner::<R, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        false,
        headers_sent,
    );
    async move { future.await.map_err(H3SendOutcome::into_error) }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn send_request_pooled<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection<BoxBodySend>,
    request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response, H3SendOutcome<BoxBodySend>>> + Send + use<R, F>
where
    R: RuntimePoll,
{
    send_request_inner::<R, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        true,
        headers_sent,
    )
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn send_request_local<R, F: FnOnce() + 'static>(
    connection: &mut super::H3Connection<BoxBodyLocal>,
    request: Request<BoxBodyLocal>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> + use<R, F>
where
    R: RuntimeLocal,
{
    let future = send_request_inner_local::<R, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        false,
        headers_sent,
    );
    async move { future.await.map_err(H3SendOutcome::into_error) }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn send_request_pooled_local<R, F: FnOnce() + 'static>(
    connection: &mut super::H3Connection<BoxBodyLocal>,
    request: Request<BoxBodyLocal>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    headers_sent: F,
) -> impl std::future::Future<
    Output = Result<Response<ResponseBody<LocalMode>>, H3SendOutcome<BoxBodyLocal>>,
> + use<R, F>
where
    R: RuntimeLocal,
{
    send_request_inner_local::<R, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        true,
        headers_sent,
    )
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn send_request_inner<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection<BoxBodySend>,
    request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    enable_recovery: bool,
    headers_sent: F,
) -> Pin<Box<dyn std::future::Future<Output = Result<Response, H3SendOutcome<BoxBodySend>>> + Send>>
where
    R: RuntimePoll,
{
    Box::pin(send_request_core::<R, SendMode, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        enable_recovery,
        headers_sent,
    ))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
type LocalSendFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = Result<Response<ResponseBody<LocalMode>>, H3SendOutcome<BoxBodyLocal>>,
            >,
    >,
>;

#[cfg(all(feature = "http3", feature = "rustls"))]
fn send_request_inner_local<R, F: FnOnce() + 'static>(
    connection: &mut super::H3Connection<BoxBodyLocal>,
    request: Request<BoxBodyLocal>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    enable_recovery: bool,
    headers_sent: F,
) -> LocalSendFuture
where
    R: RuntimeLocal,
{
    Box::pin(send_request_core::<R, LocalMode, F>(
        connection,
        request,
        url,
        write_timeout,
        lease,
        enable_recovery,
        headers_sent,
    ))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
async fn await_opening_with_write_timeout<R, B>(
    mut opening: super::ownership::OpeningHandle<B>,
    write_progress: &WriteProgress,
    write_timeout: Option<Duration>,
) -> Result<super::ownership::OpeningOpened<B>, AioductError>
where
    R: RuntimeCompletion,
{
    let Some(duration) = write_timeout else {
        return opening.await;
    };
    let mut observed_progress = 0u64;
    let mut sleep = std::pin::pin!(None::<crate::runtime::time::SleepUntilMono<R>>);
    futures_util::future::poll_fn(|cx| {
        if let Poll::Ready(result) = Pin::new(&mut opening).poll(cx) {
            return Poll::Ready(result);
        }
        if write_progress.headers_write_started() {
            let current_progress = write_progress.load();
            if sleep.is_none() || current_progress != observed_progress {
                observed_progress = current_progress;
                sleep
                    .as_mut()
                    .set(Some(crate::runtime::time::SleepUntilMono::<R>::after(
                        duration,
                    )));
            }
            if let Some(timer) = sleep.as_mut().as_pin_mut()
                && timer.poll(cx).is_ready()
            {
                opening.cancel_for_write_timeout();
                return Poll::Ready(Err(
                    super::connection::OpenRejection::WriteTimeout.into_error()
                ));
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn send_request_core<R, M, F>(
    connection: &mut super::H3Connection<M::BoxBody>,
    mut request: Request<M::BoxBody>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    enable_recovery: bool,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response<ResponseBody<M>>, H3SendOutcome<M::BoxBody>>>
+ use<R, M, F>
where
    R: RuntimeCompletion,
    M: H3RequestMode<R>,
    F: FnOnce() + 'static,
{
    let is_connect = *request.method() == http::Method::CONNECT;
    let body_exact = http_body::Body::size_hint(request.body()).exact();
    let connect_body_check =
        if is_connect && !http_body::Body::is_end_stream(request.body()) && body_exact != Some(0) {
            Err(AioductError::InvalidHeader(
                "HTTP/3 CONNECT request must not have a non-empty request body".to_owned(),
            ))
        } else {
            Ok(())
        };
    let prepared = connect_body_check
        .and_then(|()| {
            crate::h3_proto::headers::validate_h3_request_head(
                request.method(),
                request.uri(),
                request.headers(),
                request.extensions().get::<crate::Protocol>(),
                body_exact,
            )
        })
        .map(|expected_length| {
            let recovery = request
                .extensions_mut()
                .remove::<crate::client::DispatchDeadline>()
                .unwrap_or_else(crate::client::DispatchDeadline::none);
            let lifecycle = Arc::clone(&connection.lifecycle.core);
            let admission = connection.admission.clone();
            let control_sync = connection.control_sync.clone();
            let connection_owner = connection.send_request.clone();
            let retry = request
                .extensions()
                .get::<crate::client::RetryDispatch>()
                .cloned();
            let (return_to, recovered) = if enable_recovery {
                let (tx, rx) = futures_channel::oneshot::channel();
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let upload = super::request_open::OpeningBody::prepare(request, return_to);
            let clock = connection.clock;
            clock.assert_runtime::<R>();
            let sender = connection_owner.clone_raw();
            let driver = lifecycle.driver.clone();
            let write_progress = WriteProgress::with_clock(clock);
            // Register before returning a future. A caller that never polls it must
            // not keep the body, opener or raw sender alive after terminal cleanup.
            let opening = connection.lifecycle.openings.open(
                upload,
                super::ownership::OpeningInit {
                    sender,
                    driver,
                    lease,
                    retry,
                    write_progress: write_progress.clone(),
                    connection_owner,
                },
            );
            (
                opening,
                recovered,
                write_progress,
                recovery,
                lifecycle,
                admission,
                control_sync,
                expected_length,
                clock,
            )
        });
    async move {
        let (
            opening,
            recovered,
            write_progress,
            recovery,
            lifecycle,
            admission,
            control_sync,
            expected_length,
            clock,
        ) = prepared.map_err(H3SendOutcome::Failed)?;
        let opened = match recovery
            .before_dispatch(await_opening_with_write_timeout::<R, M::BoxBody>(
                opening,
                &write_progress,
                write_timeout,
            ))
            .await
        {
            Ok(Ok(opened)) => Ok(opened),
            Ok(Err(error)) => Err(prefer_driver_error(
                H3Operation::OpenRequest,
                error,
                &lifecycle,
            )),
            Err(error) => Err(error),
        };
        let opening_result = match opened {
            Ok(super::ownership::OpeningOpened {
                value: Ok((opened, body, connection_owner, lease)),
                registration: handoff,
            }) => {
                headers_sent();
                Ok((opened, body, connection_owner, lease, handoff))
            }
            Ok(super::ownership::OpeningOpened {
                value: Err(error),
                registration: handoff,
            }) => {
                drop(handoff);
                if write_progress.was_zero_rtt_rejected() {
                    return Err(H3SendOutcome::ZeroRttRejected);
                }
                Err(prefer_driver_error(
                    H3Operation::OpenRequest,
                    error,
                    &lifecycle,
                ))
            }
            Err(error) => {
                if write_progress.was_zero_rtt_rejected() {
                    return Err(H3SendOutcome::ZeroRttRejected);
                }
                Err(error)
            }
        };
        let (opened, body, connection_owner, lease, handoff) = match opening_result {
            Ok(opened) => opened,
            Err(error) => {
                return Err(Box::pin(
                    ExchangeFailureContext::for_opening(
                        &write_progress,
                        &admission,
                        &control_sync,
                        &lifecycle,
                    )
                    .finish_opening_failure(error, recovered),
                )
                .await);
            }
        };
        drop(recovered);
        let super::connection::OpenedRequest {
            send,
            stopped,
            recv,
            stream_id,
            first_headers: started,
            sent_in_early_data,
        } = opened;
        let failure_ctx = ExchangeFailureContext {
            stream_id: Some(stream_id),
            admission: &admission,
            control_sync: &control_sync,
            lifecycle: &lifecycle,
        };

        // Retain a lease clone across response-header receipt and error
        // classification (`finish_send_failure` / `ControlSync::sync`) so
        // dropping `Receiving` or the upload task on an error cannot release
        // the final `H3Lease` and trigger `TaskGroup::retire()` before
        // `H3ClientDriver` drains a coalesced peer `GOAWAY` (RFC 9114 §5.2).
        // On success, this clone drops as `send_request_core` returns while
        // the returned `Response`'s `ReceiveBody` or `H3UpgradeIo` retains its
        // own clone.
        let _exchange_lease = lease.clone();

        if is_connect {
            drop(body);
            let mut pending = super::upgrade::ConnectPending::new(
                send,
                stopped,
                recv,
                &lifecycle,
                connection_owner,
                lease,
                write_progress.clone(),
            );
            drop(handoff);
            match pending.await_headers().await {
                Ok((head, quic_stats)) if head.status().is_success() => {
                    let upgrade_io = pending.into_upgrade_io();
                    let (parts, ()) = head.into_parts();
                    let mut response = Response::from_boxed(
                        http::Response::from_parts(parts, M::empty_body()),
                        url,
                    );
                    response.set_quic_stats(Some(quic_stats));
                    response.attach_h3_upgrade(upgrade_io);
                    crate::alt_svc::RequestTime::record(started, clock, &mut response);
                    if sent_in_early_data {
                        response.extensions_mut().insert(SentInEarlyData);
                    }
                    return Ok(response);
                }
                Ok((head, quic_stats)) => {
                    let mut response =
                        pending.into_non_2xx_response::<M>(head, quic_stats, url, started, clock);
                    if sent_in_early_data {
                        response.extensions_mut().insert(SentInEarlyData);
                    }
                    return Ok(response);
                }
                Err(error) => {
                    if write_progress.was_zero_rtt_rejected() {
                        if let Some(lease) = &_exchange_lease {
                            lease.zero_rtt_rejected();
                        }
                        drop(pending);
                        return Err(H3SendOutcome::ZeroRttRejected);
                    }
                    drop(pending);
                    let saw_interim = write_progress.saw_interim();
                    return Err(Box::pin(failure_ctx.finish_send_failure::<M::BoxBody>(
                        H3Operation::ReceiveResponse,
                        error,
                        saw_interim,
                    ))
                    .await);
                }
            }
        }

        let (control_sender, control_receiver) = futures_channel::oneshot::channel();
        let (result_sender, mut result_receiver) = futures_channel::oneshot::channel();
        let mut receive_response = super::response::Receiving::new(
            recv,
            url,
            UploadControlGuard::new(control_sender),
            &lifecycle,
            connection_owner.clone(),
            lease.clone(),
            write_progress.clone(),
        );
        enum ExchangeOutcome {
            Response(http::Response<()>, crate::QuicConnectionStats),
            ZeroRttRejected,
            Failure {
                operation: H3Operation,
                error: AioductError,
            },
        }

        let outcome = if M::spawn_upload(
            &lifecycle.tasks,
            send,
            stopped,
            body,
            expected_length,
            write_timeout,
            control_receiver,
            result_sender,
            connection_owner,
            lease,
        ) {
            drop(handoff);

            let progress = futures_util::future::poll_fn(|context| {
                match Pin::new(&mut result_receiver).poll(context) {
                    Poll::Ready(Ok(Err(failure)))
                        if failure.operation.is_some()
                            && connection_is_unusable(&failure.error) =>
                    {
                        if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context)
                        {
                            return Poll::Ready(RequestProgress::Response(response));
                        }
                        return Poll::Ready(RequestProgress::Upload(Err(failure)));
                    }
                    Poll::Ready(Ok(result)) => return Poll::Ready(RequestProgress::Upload(result)),
                    Poll::Ready(Err(_)) => {
                        // A terminal driver can dispose the upload before the caller
                        // observes its result. Preserve an already available response
                        // and let its receive side decide whether it is complete.
                        if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context)
                        {
                            return Poll::Ready(RequestProgress::Response(response));
                        }
                        if let Some(cause) = lifecycle.cause() {
                            return Poll::Ready(RequestProgress::Upload(Err(UploadFailure {
                                operation: Some(H3Operation::SendData),
                                error: AioductError::HttpProtocol(cause),
                                zero_rtt_rejected: false,
                            })));
                        }
                        if lifecycle.tasks.is_closing() {
                            // An upload task can be destroyed before the cancelled H3
                            // driver is polled. The receive owner above registered our
                            // waker; driver cleanup will detach it and publish the
                            // persistent outcome. Do not invent an internal failure in
                            // this scheduling gap.
                            return Poll::Pending;
                        }
                        return Poll::Ready(RequestProgress::Upload(Err(UploadFailure {
                            operation: None,
                            error: AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 upload supervision ended without a result"
                                    .to_owned(),
                            }),
                            zero_rtt_rejected: false,
                        })));
                    }
                    Poll::Pending => {}
                }
                if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context) {
                    return Poll::Ready(RequestProgress::Response(response));
                }
                Poll::Pending
            })
            .await;

            match progress {
                RequestProgress::Response(Ok((response, quic_stats))) => {
                    ExchangeOutcome::Response(response, quic_stats)
                }
                RequestProgress::Response(Err(error)) => {
                    if write_progress.was_zero_rtt_rejected() {
                        ExchangeOutcome::ZeroRttRejected
                    } else {
                        ExchangeOutcome::Failure {
                            operation: H3Operation::ReceiveResponse,
                            error,
                        }
                    }
                }
                RequestProgress::Upload(Ok(())) => {
                    // Keep polling the same response future. Restarting a pending read
                    // can lose the wakeup that delivers the response headers.
                    match (&mut receive_response).await {
                        Ok((response, quic_stats)) => {
                            ExchangeOutcome::Response(response, quic_stats)
                        }
                        Err(error) => {
                            if write_progress.was_zero_rtt_rejected() {
                                ExchangeOutcome::ZeroRttRejected
                            } else {
                                ExchangeOutcome::Failure {
                                    operation: H3Operation::ReceiveResponse,
                                    error,
                                }
                            }
                        }
                    }
                }
                RequestProgress::Upload(Err(failure)) if failure.zero_rtt_rejected => {
                    ExchangeOutcome::ZeroRttRejected
                }
                RequestProgress::Upload(Err(failure)) => {
                    let buffered = if failure.error.http_protocol().is_some_and(|protocol| {
                        matches!(
                            protocol,
                            HttpProtocolError::Http3StreamReset {
                                code: HttpProtocolError::H3_REQUEST_REJECTED
                                    | HttpProtocolError::H3_VERSION_FALLBACK,
                                ..
                            }
                        ) || can_promote_to_goaway(protocol)
                    }) {
                        // Drain any already-buffered response stream state before
                        // accepting upload-side `H3_REQUEST_REJECTED`,
                        // `H3_VERSION_FALLBACK`, or a `GOAWAY`-promotable failure:
                        // preserve a complete response (RFC 9114 §4.1), respect a
                        // contradictory response-stream reset, and capture any
                        // buffered 1xx interim response that proves processing
                        // began.
                        futures_util::FutureExt::now_or_never(&mut receive_response)
                    } else {
                        None
                    };
                    match buffered {
                        Some(Ok((response, quic_stats))) => {
                            ExchangeOutcome::Response(response, quic_stats)
                        }
                        Some(Err(error)) => ExchangeOutcome::Failure {
                            operation: H3Operation::ReceiveResponse,
                            error,
                        },
                        None => {
                            let operation = failure.operation.unwrap_or(H3Operation::SendData);
                            let error = match failure.operation {
                                Some(op) => prefer_driver_error(op, failure.error, &lifecycle),
                                None => failure.error,
                            };
                            ExchangeOutcome::Failure { operation, error }
                        }
                    }
                }
            }
        } else {
            drop(handoff);
            // Shutdown may have raced the handoff. The registered receive owner
            // still preserves a response already buffered by the terminal QUIC core.
            match (&mut receive_response).await {
                Ok((response, quic_stats)) => ExchangeOutcome::Response(response, quic_stats),
                Err(error) => ExchangeOutcome::Failure {
                    operation: H3Operation::ReceiveResponse,
                    error,
                },
            }
        };

        match outcome {
            ExchangeOutcome::Response(response, quic_stats) => {
                let mut finished = receive_response
                    .finish::<M>(response, quic_stats, started, clock)
                    .map_err(H3SendOutcome::Failed)?;
                if sent_in_early_data {
                    finished.extensions_mut().insert(SentInEarlyData);
                }
                Ok(finished)
            }
            ExchangeOutcome::ZeroRttRejected => {
                if let Some(lease) = &_exchange_lease {
                    lease.zero_rtt_rejected();
                }
                drop(receive_response);
                Err(H3SendOutcome::ZeroRttRejected)
            }
            ExchangeOutcome::Failure { operation, error } => {
                if write_progress.was_zero_rtt_rejected() {
                    if let Some(lease) = &_exchange_lease {
                        lease.zero_rtt_rejected();
                    }
                    drop(receive_response);
                    return Err(H3SendOutcome::ZeroRttRejected);
                }
                drop(receive_response);
                let saw_interim = write_progress.saw_interim();
                Err(Box::pin(failure_ctx.finish_send_failure::<M::BoxBody>(
                    operation,
                    error,
                    saw_interim,
                ))
                .await)
            }
        }
    }
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) fn can_promote_to_goaway(protocol: &HttpProtocolError) -> bool {
    is_graceful_goaway_companion(protocol)
        || matches!(
            protocol,
            HttpProtocolError::Http3StreamReset { code, .. }
                if *code != HttpProtocolError::H3_REQUEST_REJECTED
                    && *code != HttpProtocolError::H3_VERSION_FALLBACK
        )
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) fn downgrade_error_after_interim(error: AioductError) -> AioductError {
    match error {
        AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            message,
        }) => AioductError::HttpProtocol(HttpProtocolError::Http3AmbiguousRejection {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            message,
        }),
        AioductError::HttpProtocol(HttpProtocolError::Http3GoAway { message, .. }) => {
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message,
            })
        }
        other => other,
    }
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(super) fn can_recover_opening_request(
    stream_id: Option<u64>,
    protocol: &HttpProtocolError,
) -> bool {
    if stream_id.is_none() {
        protocol.is_h3_eligible_opening_error()
    } else {
        //= references/rfc/rfc9114.txt#section-5.4
        //# If a connection terminates without a GOAWAY frame, clients MUST
        //# assume that any request that was sent, whether in whole or in part,
        //# might have been processed.
        matches!(
            protocol,
            HttpProtocolError::Http3GoAway { .. }
                | HttpProtocolError::Http3StreamReset {
                    code: HttpProtocolError::H3_REQUEST_REJECTED,
                    ..
                }
        )
    }
}

/// Shared RFC 9114 §5.2 `GOAWAY` synchronization and precedence decision used
/// by both `SharedState::promote_goaway_if_excluded` (during `OpenRequest`)
/// and [`ExchangeFailureContext`] (during opening and post-open failure
/// classification).
///
/// Returns `Some(replacement)` when `mapped` should be promoted to
/// `HttpProtocolError::Http3GoAway { last_stream_id }` or superseded by a
/// fatal authoritative connection cause, and `None` when `mapped` stays as-is.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) async fn resolve_goaway_promotion(
    mapped: &HttpProtocolError,
    stream_id: Option<u64>,
    control_sync: &ControlSync,
    read_goaway: impl Fn() -> Option<u64>,
    read_authoritative_cause: impl Fn() -> Option<HttpProtocolError>,
    should_sync_for_cause: impl Fn(&HttpProtocolError) -> bool,
) -> Option<HttpProtocolError> {
    if !can_promote_to_goaway(mapped) {
        return None;
    }
    let mut goaway_id = read_goaway();
    let excluded = goaway_id.is_some_and(|last_id| stream_id.is_none_or(|id| id >= last_id));
    // RFC 9114 §5.2: synchronize whenever no observed GOAWAY yet excludes
    // `stream_id` (including two-phase `GOAWAY(2^62 - 4) -> GOAWAY(id)`), or
    // when a connection-unusable close may be racing `H3ClientDriver` before
    // the authoritative cause is published (so fatal causes are never masked).
    if !excluded || should_sync_for_cause(mapped) {
        control_sync.sync().await;
        goaway_id = read_goaway();
    }
    // After synchronizing with the driver, check whether the driver published
    // an authoritative connection cause:
    // - If `goaway_id` excludes `stream_id`, only a non-graceful fatal cause
    //   (such as `H3_VERSION_FALLBACK` or a protocol violation) supersedes
    //   `Http3GoAway` promotion.
    // - Otherwise, only replace a connection-unusable error (never a
    //   stream-level reset such as `H3_REQUEST_INCOMPLETE` racing with
    //   graceful pool retirement).
    let excluded_by_goaway = goaway_id.filter(|&last_id| stream_id.is_none_or(|id| id >= last_id));
    if let Some(cause) = read_authoritative_cause()
        && should_replace_with_driver_cause(mapped, &cause)
        && if excluded_by_goaway.is_some() {
            !is_graceful_goaway_companion(&cause)
        } else {
            mapped.is_h3_connection_unusable()
        }
    {
        return Some(cause);
    }
    excluded_by_goaway.map(super::error::map_h3_remote_closing)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct ExchangeFailureContext<'a> {
    pub(super) stream_id: Option<u64>,
    pub(super) admission: &'a super::admission::Admission,
    pub(super) control_sync: &'a ControlSync,
    pub(super) lifecycle: &'a super::lifecycle::Lifecycle,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<'a> ExchangeFailureContext<'a> {
    fn for_opening(
        write_progress: &WriteProgress,
        admission: &'a super::admission::Admission,
        control_sync: &'a ControlSync,
        lifecycle: &'a super::lifecycle::Lifecycle,
    ) -> Self {
        Self {
            stream_id: write_progress.submitted_stream_id(),
            admission,
            control_sync,
            lifecycle,
        }
    }

    async fn promote_error(&self, operation: H3Operation, error: AioductError) -> AioductError {
        //= references/rfc/rfc9114.txt#section-5.2
        //# Upon receipt of a GOAWAY frame, if the client has already sent
        //# requests with a stream ID greater than or equal to the identifier
        //# contained in the GOAWAY frame, those requests will not be
        //# processed.  Clients can safely retry unprocessed requests on a
        //# different HTTP connection.
        if let Some(protocol) = error.http_protocol() {
            if let Some(promoted) = resolve_goaway_promotion(
                protocol,
                self.stream_id,
                self.control_sync,
                || self.admission.goaway_id(),
                || self.lifecycle.cause(),
                |proto| proto.is_h3_connection_unusable() && self.lifecycle.cause().is_none(),
            )
            .await
            {
                return h3_protocol_error(operation, promoted);
            }
            if matches!(protocol, HttpProtocolError::QuicDriver { .. })
                && self.lifecycle.cause().is_none()
            {
                // `EndpointDriver::teardown` can wake `driver.terminated()`
                // before `ConnectionDriver` drains a buffered peer close
                // (such as `H3_VERSION_FALLBACK`) from `inbox` into
                // `lifecycle.cause()`. Sync once with the H3 supervisor before
                // surfacing `QuicDriver`.
                self.control_sync.sync().await;
                if let Some(cause) = self.lifecycle.cause()
                    && should_replace_with_driver_cause(protocol, &cause)
                {
                    return h3_protocol_error(operation, cause);
                }
            }
        }
        error
    }

    pub(super) async fn finish_send_failure<B>(
        &self,
        operation: H3Operation,
        error: AioductError,
        saw_interim: bool,
    ) -> H3SendOutcome<B> {
        if saw_interim {
            return H3SendOutcome::Failed(downgrade_error_after_interim(error));
        }

        H3SendOutcome::Failed(self.promote_error(operation, error).await)
    }

    fn can_recover_opening_request(&self, protocol: &HttpProtocolError) -> bool {
        can_recover_opening_request(self.stream_id, protocol)
    }

    // A driver can publish a more precise cause or a peer GOAWAY after the opening
    // returned its body or was revoked. Apply GOAWAY promotion (preserving fatal
    // causes and stream-ID exclusion bounds) before checking opening recovery.
    async fn finish_opening_failure<B>(
        &self,
        error: AioductError,
        recovered: Option<futures_channel::oneshot::Receiver<Box<Request<B>>>>,
    ) -> H3SendOutcome<B> {
        let error = self.promote_error(H3Operation::OpenRequest, error).await;
        if let Some(recovered) = recovered
            && error
                .http_protocol()
                .is_some_and(|proto| self.can_recover_opening_request(proto))
            && let Ok(request) = recovered.await
        {
            return H3SendOutcome::Recovered { error, request };
        }
        H3SendOutcome::Failed(error)
    }
}

/// Consult the persisted transport cause only on the error path, resolve
/// endpoint/driver loss diagnostics before formatting, and apply the operation
/// prefix to the winning [`HttpProtocolError`].
pub(super) fn prefer_driver_error(
    operation: H3Operation,
    error: AioductError,
    lifecycle: &super::lifecycle::Lifecycle,
) -> AioductError {
    match error {
        AioductError::HttpProtocol(protocol) => {
            let winning = if protocol.is_h3_connection_unusable() {
                if let Some(cause) = lifecycle.cause() {
                    if should_replace_with_driver_cause(&protocol, &cause) {
                        cause
                    } else {
                        protocol
                    }
                } else {
                    super::lifecycle::prefer_driver_cause(protocol, &lifecycle.driver)
                }
            } else {
                protocol
            };
            h3_protocol_error(operation, winning)
        }
        other => other,
    }
}

/// Returns `true` when `cause` (from `H3ClientDriver` / `Lifecycle`) should
/// supersede an unusable `protocol` error observed on a request stream.
///
/// Preserves:
/// - `HttpProtocolError::Http3GoAway { last_stream_id }` over companion graceful
///   closes (`H3_NO_ERROR`, `Reset`, `LocallyClosed`), while allowing distinct
///   fatal causes (such as `H3_VERSION_FALLBACK`) to supersede `GOAWAY`.
/// - Recognized local protocol violations (`H3_FRAME_ERROR`,
///   `QPACK_DECOMPRESSION_FAILED`, etc.) over graceful closes, stateless resets,
///   local closes, or idle timeouts so a corrupt peer cannot downgrade a
///   non-retryable framing error into a retryable close or timeout.
pub(super) fn should_replace_with_driver_cause(
    protocol: &HttpProtocolError,
    cause: &HttpProtocolError,
) -> bool {
    if matches!(protocol, HttpProtocolError::Http3GoAway { .. })
        && is_graceful_goaway_companion(cause)
    {
        return false;
    }
    if matches!(
        protocol,
        HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Local,
            code: Some(code),
            ..
        } if crate::error::http_protocol::is_recognized_h3_failure_code(*code)
    ) && (is_graceful_goaway_companion(cause)
        || matches!(cause, HttpProtocolError::Timeout { .. }))
    {
        return false;
    }
    true
}

pub(super) fn is_graceful_goaway_companion(cause: &HttpProtocolError) -> bool {
    match cause {
        HttpProtocolError::Http3Connection { .. } => cause.is_h3_no_error_equivalent(),
        HttpProtocolError::QuicClosed {
            kind: crate::QuicCloseKind::Reset | crate::QuicCloseKind::LocallyClosed,
            ..
        } => true,
        _ => false,
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[allow(clippy::too_many_arguments)]
async fn supervise_upload<R, B>(
    mut stream: H3RequestSendStream,
    mut stopped: StoppedWatcher,
    body: B,
    expected_length: Option<u64>,
    write_timeout: Option<Duration>,
    control: futures_channel::oneshot::Receiver<UploadControl>,
    result: futures_channel::oneshot::Sender<Result<(), UploadFailure>>,
    await_delivery: bool,
) -> bool
where
    R: RuntimeCompletion,
    B: http_body::Body<Data = Bytes, Error = AioductError> + Unpin,
{
    let write_progress = stream.write_progress();
    let mut cancelled = std::pin::pin!(async move {
        if matches!(control.await, Ok(UploadControl::Detach)) {
            std::future::pending::<()>().await;
        }
    });
    let progress = {
        let mut upload = std::pin::pin!(upload_body::<R, _>(
            &mut stream,
            body,
            expected_length,
            &write_progress,
            write_timeout,
        ));
        futures_util::future::poll_fn(|context| {
            if let Poll::Ready(result) = upload.as_mut().poll(context) {
                return Poll::Ready(result.map(|()| UploadCompletion::FinSubmitted));
            }
            if let Poll::Ready(stopped_result) = Pin::new(&mut stopped).poll(context) {
                return Poll::Ready(match stopped_result {
                    Ok(Some(code)) => Err(UploadInterruption::PeerStopped(
                        H3Operation::SendData,
                        H3ErrorCode(code.into_inner()),
                    )),
                    Ok(None) => Ok(UploadCompletion::Delivered),
                    Err(crate::quic::StoppedRejection::ZeroRttRejected) => {
                        Err(UploadInterruption::ZeroRttRejected)
                    }
                    Err(crate::quic::StoppedRejection::ConnectionLost(error)) => {
                        Err(UploadInterruption::Transport(
                            H3Operation::SendData,
                            stopped.resolve_error(error),
                        ))
                    }
                });
            }
            cancelled
                .as_mut()
                .poll(context)
                .map(|()| Err(UploadInterruption::Cancelled))
        })
        .await
    };

    let outcome = match progress {
        Ok(completion) => {
            drop(stream);
            let _ = result.send(Ok(()));
            if await_delivery && matches!(completion, UploadCompletion::FinSubmitted) {
                // Local finish can leave DATA and FIN queued behind UDP writes.
                // Keep the exchange live through delivery, without holding up
                // the response. This ACK cannot refund an opened stream slot.
                return matches!(
                    crate::timeout::race_deadline(stopped, cancelled).await,
                    Some(Ok(None))
                );
            }
            return true;
        }
        Err(UploadInterruption::ZeroRttRejected) => {
            drop(stream);
            let _ = result.send(Err(UploadFailure {
                operation: Some(H3Operation::SendData),
                error: AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 0-RTT early data rejected by peer".to_owned(),
                }),
                zero_rtt_rejected: true,
            }));
            return false;
        }
        Err(UploadInterruption::Cancelled) => {
            //= references/rfc/rfc9114.txt#section-4.1.1
            //# Implementations SHOULD cancel requests by abruptly terminating any
            //# directions of a stream that are still open.  To do so, an
            //# implementation resets the sending parts of streams and aborts reading
            //# on the receiving parts of streams; see Section 2.4 of
            //# [QUIC-TRANSPORT].
            //
            //= references/rfc/rfc9114.txt#section-4.1.1
            //# Client SHOULD use the error code H3_REQUEST_CANCELLED to cancel
            //# requests.  Upon receipt of this error code, a server MAY abruptly
            //# terminate the response using the error code H3_REQUEST_REJECTED if no
            //# processing was performed.  Clients MUST NOT use the
            //# H3_REQUEST_REJECTED error code, except when a server has requested
            //# closure of the request stream with this error code.
            stream.reset(H3ErrorCode::H3_REQUEST_CANCELLED);
            return false;
        }
        Err(UploadInterruption::PeerStopped(operation, code)) => {
            stream.reset(code);
            //= references/rfc/rfc9114.txt#section-4.1
            //# Clients MUST NOT discard complete responses as a
            //# result of having their request terminated abruptly, though clients
            //# can always discard responses at their discretion for other reasons.
            //# If the server sends a partial or complete response but does not abort
            //# reading the request, clients SHOULD continue sending the content of
            //# the request and close the stream normally.
            //
            // RFC 9114 §§4.1, 4.1.1, 8:
            // - `H3_REQUEST_REJECTED` (0x10b) and `H3_VERSION_FALLBACK` (0x110)
            //   carry explicit replay/fallback semantics even if the peer leaves
            //   the response direction open; surface the stream reset promptly
            //   (while `send_request_inner` still checks for any already-buffered
            //   complete response or contradictory reset).
            // - For all other STOP_SENDING codes (including `H3_NO_ERROR`, unknown
            //   codes, and recognized upload-abort codes like `H3_REQUEST_CANCELLED`,
            //   `H3_MESSAGE_ERROR`, or `H3_EXCESSIVE_LOAD`), defer to the response
            //   direction so an early complete response (e.g. `413` / `401`) arriving
            //   after `STOP_SENDING` is never discarded, while a peer response
            //   `RESET_STREAM` still surfaces the stream error.
            if matches!(
                code.value(),
                HttpProtocolError::H3_REQUEST_REJECTED | HttpProtocolError::H3_VERSION_FALLBACK
            ) {
                Err(UploadFailure {
                    operation: Some(operation),
                    error: AioductError::HttpProtocol(map_h3_stream_reset(code.value())),
                    zero_rtt_rejected: false,
                })
            } else {
                Ok(())
            }
        }
        Err(UploadInterruption::Transport(operation, protocol)) => {
            stream.reset(H3ErrorCode::H3_REQUEST_CANCELLED);
            Err(UploadFailure {
                operation: Some(operation),
                error: AioductError::HttpProtocol(protocol),
                zero_rtt_rejected: false,
            })
        }
        Err(UploadInterruption::Failed(error)) => {
            stream.reset(H3ErrorCode::H3_REQUEST_CANCELLED);
            Err(UploadFailure {
                operation: None,
                error,
                zero_rtt_rejected: false,
            })
        }
    };
    drop(stream);
    let _ = result.send(outcome);
    false
}

#[cfg(all(feature = "http3", feature = "rustls"))]
/// Isolates panics in a user-supplied request body's `poll_frame` and `Drop`
/// so a panicking upload resets only its own HTTP/3 stream rather than
/// unwinding `GroupTask` and tearing down a shared pooled connection.
struct IsolatedUploadBody<B>(Option<B>);

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> IsolatedUploadBody<B>
where
    B: http_body::Body<Data = Bytes, Error = AioductError> + Unpin,
{
    fn next_frame(
        &mut self,
    ) -> impl std::future::Future<Output = Option<Result<http_body::Frame<Bytes>, AioductError>>> + '_
    {
        std::future::poll_fn(move |cx| {
            let Some(body) = self.0.as_mut() else {
                return Poll::Ready(None);
            };
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Pin::new(body).poll_frame(cx)
            })) {
                Ok(poll) => poll,
                Err(_) => {
                    let panicked = self.0.take();
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        drop(panicked);
                    }));
                    Poll::Ready(Some(Err(AioductError::HttpProtocol(
                        HttpProtocolError::RequestBody {
                            message: "HTTP/3 request body panicked".to_owned(),
                        },
                    ))))
                }
            }
        })
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<B> Drop for IsolatedUploadBody<B> {
    fn drop(&mut self) {
        if let Some(body) = self.0.take() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(body);
            }));
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
async fn upload_body<R, B>(
    stream: &mut H3RequestSendStream,
    body: B,
    expected_length: Option<u64>,
    write_progress: &WriteProgress,
    write_timeout: Option<Duration>,
) -> Result<(), UploadInterruption>
where
    R: RuntimeCompletion,
    B: http_body::Body<Data = Bytes, Error = AioductError> + Unpin,
{
    let mut body = IsolatedUploadBody(Some(body));
    let mut validator = crate::message_framing::BodyLengthValidator::from_expected(expected_length);
    while let Some(frame) = body.next_frame().await {
        let frame = frame.map_err(crate::error::http_protocol::isolate_request_body_error)?;
        match frame.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    validator.record(data.len(), "HTTP/3 request")?;
                    transport_write::<R, _>(
                        H3Operation::SendData,
                        write_progress,
                        write_timeout,
                        stream.send_data(data),
                    )
                    .await?;
                }
            }
            Err(frame) => {
                let trailers = frame.into_trailers().map_err(|_| {
                    AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                        code: None,
                        message: "HTTP/3 request body emitted an unsupported frame".to_owned(),
                    })
                })?;
                validator.finish("HTTP/3 request")?;
                if !trailers.is_empty() {
                    let wire_frame = crate::h3_proto::headers::encode_request_trailers(
                        &trailers,
                        stream.peer_max_field_section_size(),
                    )?;
                    transport_write::<R, _>(
                        H3Operation::SendTrailers,
                        write_progress,
                        write_timeout,
                        stream.send_trailers(wire_frame),
                    )
                    .await?;
                }
                //= references/rfc/rfc9114.txt#section-4.1
                //# After sending a request, a client MUST
                //# close the stream for sending.  Unless using the CONNECT method (see
                //# Section 4.4), clients MUST NOT make stream closure dependent on
                //# receiving a response to their request.
                return map_stream_write_result(H3Operation::FinishUpload, stream.finish());
            }
        }
        yield_once().await;
    }

    validator.finish("HTTP/3 request")?;

    //= references/rfc/rfc9114.txt#section-4.1
    //# After sending a request, a client MUST
    //# close the stream for sending.  Unless using the CONNECT method (see
    //# Section 4.4), clients MUST NOT make stream closure dependent on
    //# receiving a response to their request.
    map_stream_write_result(H3Operation::FinishUpload, stream.finish())
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn map_stream_write_result(
    operation: H3Operation,
    result: Result<(), StreamWriteRejection>,
) -> Result<(), UploadInterruption> {
    result.map_err(|error| match error {
        StreamWriteRejection::PeerStopped(code) => UploadInterruption::PeerStopped(operation, code),
        StreamWriteRejection::ZeroRttRejected => UploadInterruption::ZeroRttRejected,
        StreamWriteRejection::Transport(protocol) => {
            UploadInterruption::Transport(operation, protocol)
        }
    })
}

#[cfg(all(feature = "http3", feature = "rustls"))]
async fn transport_write<R, F>(
    operation: H3Operation,
    write_progress: &WriteProgress,
    write_timeout: Option<Duration>,
    future: F,
) -> Result<(), UploadInterruption>
where
    R: RuntimeCompletion,
    F: std::future::Future<Output = Result<(), StreamWriteRejection>>,
{
    let mut future = std::pin::pin!(future);
    let result = if let Some(duration) = write_timeout {
        let mut observed_progress = write_progress.load();
        let mut sleep = std::pin::pin!(crate::runtime::time::SleepUntilMono::<R>::after(duration));
        futures_util::future::poll_fn(|context| {
            if let Poll::Ready(result) = future.as_mut().poll(context) {
                return Poll::Ready(Ok(result));
            }

            let current_progress = write_progress.load();
            if current_progress != observed_progress {
                observed_progress = current_progress;
                sleep
                    .as_mut()
                    .set(crate::runtime::time::SleepUntilMono::<R>::after(duration));
            }
            if sleep.as_mut().poll(context).is_ready() {
                return Poll::Ready(Err(AioductError::WriteTimeout));
            }
            Poll::Pending
        })
        .await?
    } else {
        future.await
    };

    map_stream_write_result(operation, result)
}

pub(crate) fn replay_evidence(error: &AioductError) -> Option<H3ReplayEvidence> {
    //= references/rfc/rfc9114.txt#section-4.1.1
    //# If a stream is cancelled after receiving a complete response, the
    //# client MAY ignore the cancellation and use the response.  However, if
    //# a stream is cancelled after receiving a partial response, the
    //# response SHOULD NOT be used.  Only idempotent actions such as GET,
    //# PUT, or DELETE can be safely retried; a client SHOULD NOT
    //# automatically retry a request with a non-idempotent method unless it
    //# has some means to know that the request semantics are idempotent
    //# independent of the method or some means to detect that the original
    //# request was never applied.
    match error.http_protocol()? {
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            ..
        }
        | HttpProtocolError::Http3GoAway { .. } => Some(H3ReplayEvidence::ProvenUnprocessed),
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_VERSION_FALLBACK,
            ..
        }
        | HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        } => Some(H3ReplayEvidence::VersionFallback),
        protocol if protocol.is_h3_or_quic() => Some(H3ReplayEvidence::Ambiguous),
        _ => None,
    }
}

pub(crate) fn is_endpoint_failure(error: &AioductError) -> bool {
    error
        .http_protocol()
        .is_some_and(HttpProtocolError::is_h3_endpoint_failure)
}

pub(crate) fn connection_is_unusable(error: &AioductError) -> bool {
    error
        .http_protocol()
        .is_some_and(HttpProtocolError::is_h3_connection_unusable)
}

pub(super) fn h3_protocol_error(operation: H3Operation, cause: HttpProtocolError) -> AioductError {
    AioductError::HttpProtocol(cause.with_operation_prefix(&format!("HTTP/3 {operation} failed")))
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
fn h3_stopped_error(err: quinn_proto::ConnectionError) -> AioductError {
    h3_protocol_error(
        H3Operation::SendData,
        super::error::from_quic_connection_error(err),
    )
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests {
    use super::*;

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn peer_stop_during_data_or_finish_interrupts_the_write_with_its_code() {
        let progress = WriteProgress::default();
        for operation in [
            H3Operation::SendData,
            H3Operation::SendTrailers,
            H3Operation::FinishUpload,
        ] {
            for code in [
                H3ErrorCode::H3_NO_ERROR,
                H3ErrorCode(0x21),
                H3ErrorCode::H3_REQUEST_REJECTED,
            ] {
                let write = std::future::ready(Err(StreamWriteRejection::PeerStopped(code)));
                let result = transport_write::<crate::runtime::TokioRuntime, _>(
                    operation, &progress, None, write,
                )
                .await;
                assert!(matches!(result,
                    Err(UploadInterruption::PeerStopped(write_operation, stop_code))
                        if write_operation == operation && stop_code == code));
            }
        }
    }

    #[test]
    fn helper_errors_preserve_value_typed_http_protocol_variants() {
        let error = h3_protocol_error(
            H3Operation::ReceiveResponse,
            super::super::error::map_h3_remote_closing(4),
        );
        assert!(matches!(
            error.http_protocol(),
            Some(HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                message,
            }) if message.contains("HTTP/3 receive response headers failed")
        ));
        assert_eq!(
            error
                .http_protocol()
                .and_then(HttpProtocolError::h3_last_stream_id),
            Some(4)
        );
    }

    #[test]
    fn prefer_driver_error_promotes_endpoint_loss_and_preserves_operation_prefix() {
        use std::io::ErrorKind;
        use std::sync::Arc;

        use quinn_proto::{ConnectionError as QuinnConnectionError, TransportErrorCode};

        use super::super::lifecycle::{Lifecycle, transport_cause};
        use crate::QuicDriverErrorKind;
        use crate::quic::driver_state::{Driver, DriverTermination};
        use crate::runtime::task_group::TaskGroup;

        let driver = Driver::endpoint();
        driver.record_for_test(DriverTermination::EndpointLost(Arc::new(
            DriverTermination::Io(std::io::Error::from(ErrorKind::HostUnreachable)),
        )));
        let lifecycle = Lifecycle::new(driver, TaskGroup::default());

        // Unprefixed local close promoted by EndpointLost must preserve the
        // operation context on the winning QuicDriver error.
        let promoted = prefer_driver_error(
            H3Operation::ReceiveResponse,
            AioductError::HttpProtocol(transport_cause(QuinnConnectionError::LocallyClosed)),
            &lifecycle,
        );
        assert!(
            matches!(
                promoted.http_protocol(),
                Some(HttpProtocolError::QuicDriver {
                    kind: QuicDriverErrorKind::Io {
                        kind: ErrorKind::HostUnreachable,
                        ..
                    },
                    endpoint_lost: true,
                    message,
                }) if message.contains("HTTP/3 receive response headers failed")
            ),
            "expected promoted EndpointLost QuicDriver with operation prefix, got {promoted:?}"
        );

        // Unpromoted QuicTransport error must keep its semantic reason phrase intact.
        let crypto = QuinnConnectionError::TransportError(TransportErrorCode::crypto(42).into());
        let preserved = prefer_driver_error(
            H3Operation::ReceiveResponse,
            AioductError::HttpProtocol(transport_cause(crypto.clone())),
            &lifecycle,
        );
        assert_eq!(preserved.http_protocol(), Some(&transport_cause(crypto)));
    }

    #[test]
    fn h3_request_body_errors_are_isolated_from_downstream_connection_health() {
        use crate::error::http_protocol::isolate_request_body_error;

        for upstream in [
            AioductError::HttpProtocol(HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_INTERNAL_ERROR),
                message: "HTTP/3 peer closed".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_REQUEST_REJECTED,
                message: "upstream rejected".to_owned(),
            }),
            AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
                code: HttpProtocolError::H3_VERSION_FALLBACK,
                message: "upstream fallback".to_owned(),
            }),
            AioductError::Io(crate::error::IoError::new(
                std::io::ErrorKind::ConnectionReset,
                "upstream reset",
            )),
        ] {
            let isolated = isolate_request_body_error(upstream);
            assert!(
                matches!(
                    isolated.http_protocol(),
                    Some(HttpProtocolError::RequestBody { .. })
                ),
                "expected RequestBody isolation, got {isolated:?}"
            );
            assert!(!connection_is_unusable(&isolated));
            assert!(!is_endpoint_failure(&isolated));
            assert_eq!(replay_evidence(&isolated), None);
            assert!(!crate::retry::is_retryable_error(&isolated));
        }

        // Upload-local errors still pass through unchanged.
        assert!(matches!(
            isolate_request_body_error(AioductError::WriteTimeout),
            AioductError::WriteTimeout
        ));
        assert!(matches!(
            isolate_request_body_error(AioductError::InvalidHeader("bad".into())),
            AioductError::InvalidHeader(_)
        ));
        assert!(matches!(
            isolate_request_body_error(AioductError::Unsupported("trailers".into())),
            AioductError::Unsupported(_)
        ));
    }

    #[test]
    fn goaway_with_validated_stream_boundary_is_proven_unprocessed() {
        for operation in [H3Operation::OpenRequest, H3Operation::ReceiveResponse] {
            let error = h3_protocol_error(operation, super::super::error::map_h3_remote_closing(8));
            assert_eq!(
                replay_evidence(&error),
                Some(H3ReplayEvidence::ProvenUnprocessed)
            );
            assert!(connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
            assert_eq!(
                error
                    .http_protocol()
                    .and_then(HttpProtocolError::h3_last_stream_id),
                Some(8)
            );
        }
    }

    #[test]
    fn finish_send_failure_promotes_only_excluded_streams_without_interim_response() {
        let admission = super::super::admission::Admission::default();
        let control_sync = ControlSync::default();
        let lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        let ctx = |stream_id: u64| ExchangeFailureContext {
            stream_id: Some(stream_id),
            admission: &admission,
            control_sync: &control_sync,
            lifecycle: &lifecycle,
        };
        // Phase 1 RFC 9114 §5.2 GOAWAY(2^62 - 4) followed by Phase 2 GOAWAY(4)
        // must still synchronize via `control_sync` before rejecting promotion.
        let max_bidi_id = (1u64 << 62) - 4;
        assert!(
            admission
                .drive(|| (Poll::Pending, Some(max_bidi_id)))
                .is_pending()
        );

        let cancelled = AioductError::HttpProtocol(map_h3_stream_reset(
            H3ErrorCode::H3_REQUEST_CANCELLED.value(),
        ));
        let ctx4 = ctx(4);
        let mut two_phase = std::pin::pin!(ctx4.finish_send_failure::<BoxBodySend>(
            H3Operation::ReceiveResponse,
            cancelled.clone(),
            false,
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(two_phase.as_mut().poll(&mut cx).is_pending());
        // Phase 2 GOAWAY(4) arrives on control stream and driver completes poll.
        assert!(admission.drive(|| (Poll::Pending, Some(4))).is_pending());
        control_sync.finish();
        let Poll::Ready(two_phase_out) = two_phase.as_mut().poll(&mut cx) else {
            panic!("two-phase GOAWAY sync must complete once driver finishes");
        };
        let two_phase_err = two_phase_out.into_error();
        assert_eq!(
            replay_evidence(&two_phase_err),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );
        assert_eq!(
            two_phase_err
                .http_protocol()
                .and_then(HttpProtocolError::h3_last_stream_id),
            Some(4)
        );

        // Stream 4 >= GOAWAY(4) without 1xx -> promoted immediately to Http3GoAway(4).
        let promoted =
            futures_util::FutureExt::now_or_never(ctx4.finish_send_failure::<BoxBodySend>(
                H3Operation::SendData,
                cancelled.clone(),
                false,
            ))
            .expect("already-observed GOAWAY resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&promoted),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );
        assert_eq!(
            promoted
                .http_protocol()
                .and_then(HttpProtocolError::h3_last_stream_id),
            Some(4)
        );

        // Local H3_NO_ERROR (pool_retired) also promotes to Http3GoAway(4) for
        // excluded streams while remaining Ambiguous for non-excluded streams.
        let pool_retired_err = AioductError::HttpProtocol(super::super::lifecycle::pool_retired());
        let promoted_local =
            futures_util::FutureExt::now_or_never(ctx4.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                pool_retired_err.clone(),
                false,
            ))
            .expect("already-observed GOAWAY promotes Local H3_NO_ERROR")
            .into_error();
        assert_eq!(
            replay_evidence(&promoted_local),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );
        assert_eq!(
            promoted_local
                .http_protocol()
                .and_then(HttpProtocolError::h3_last_stream_id),
            Some(4)
        );

        let ctx0 = ctx(0);
        let unpromoted_local =
            futures_util::FutureExt::now_or_never(ctx0.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                pool_retired_err,
                false,
            ))
            .expect("finished control_sync resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&unpromoted_local),
            Some(H3ReplayEvidence::Ambiguous)
        );

        // Stream 0 < GOAWAY(4) -> remains Ambiguous (and preserves stream reset).
        let unpromoted =
            futures_util::FutureExt::now_or_never(ctx0.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                cancelled.clone(),
                false,
            ))
            .expect("finished control_sync resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&unpromoted),
            Some(H3ReplayEvidence::Ambiguous)
        );

        // Stream 4 after 1xx interim -> NEVER promoted, and Http3GoAway downgrades to Ambiguous.
        let after_interim =
            futures_util::FutureExt::now_or_never(ctx4.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                cancelled.clone(),
                true,
            ))
            .expect("interim rejection resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&after_interim),
            Some(H3ReplayEvidence::Ambiguous)
        );
        let goaway_after_interim =
            futures_util::FutureExt::now_or_never(ctx4.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                AioductError::HttpProtocol(super::super::error::map_h3_remote_closing(4)),
                true,
            ))
            .expect("interim GOAWAY downgrade resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&goaway_after_interim),
            Some(H3ReplayEvidence::Ambiguous)
        );
        assert_eq!(
            goaway_after_interim
                .http_protocol()
                .and_then(HttpProtocolError::h3_error_code),
            Some(HttpProtocolError::H3_NO_ERROR)
        );

        // Fatal connection cause (H3_VERSION_FALLBACK) supersedes GOAWAY in finish_send_failure,
        // and upgrades connection-unusable errors on non-excluded streams while leaving
        // stream-level resets intact.
        lifecycle.terminate_with(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
                message: "peer requested fallback".to_owned(),
            },
            || None,
            |_| {},
        );
        let fatal_wins =
            futures_util::FutureExt::now_or_never(ctx4.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                cancelled.clone(),
                false,
            ))
            .expect("already-observed GOAWAY resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&fatal_wins),
            Some(H3ReplayEvidence::VersionFallback)
        );
        let reset_preserved = futures_util::FutureExt::now_or_never(
            ctx0.finish_send_failure::<BoxBodySend>(H3Operation::ReceiveResponse, cancelled, false),
        )
        .expect("finished control_sync resolves immediately")
        .into_error();
        assert_eq!(
            reset_preserved
                .http_protocol()
                .and_then(HttpProtocolError::h3_error_code),
            Some(HttpProtocolError::H3_REQUEST_CANCELLED)
        );
        let unusable_upgraded =
            futures_util::FutureExt::now_or_never(ctx0.finish_send_failure::<BoxBodySend>(
                H3Operation::ReceiveResponse,
                AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
                    kind: crate::QuicCloseKind::Reset,
                    message: "stateless reset".to_owned(),
                }),
                false,
            ))
            .expect("finished control_sync resolves immediately")
            .into_error();
        assert_eq!(
            replay_evidence(&unusable_upgraded),
            Some(H3ReplayEvidence::VersionFallback)
        );

        // Even when GOAWAY(4) already excluded stream 4, a connection-unusable
        // close with `lifecycle.cause() == None` must still sync via
        // `control_sync` so a concurrent fatal cause is never masked.
        let racing_lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        let racing_sync = ControlSync::default();
        let racing_ctx = ExchangeFailureContext {
            stream_id: Some(4),
            admission: &admission,
            control_sync: &racing_sync,
            lifecycle: &racing_lifecycle,
        };
        let mut racing = std::pin::pin!(racing_ctx.finish_send_failure::<BoxBodySend>(
            H3Operation::FinishUpload,
            AioductError::HttpProtocol(HttpProtocolError::QuicClosed {
                kind: crate::QuicCloseKind::LocallyClosed,
                message: "closing".to_owned(),
            }),
            false,
        ));
        assert!(racing.as_mut().poll(&mut cx).is_pending());
        racing_lifecycle.terminate_with(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
                message: "fallback".to_owned(),
            },
            || None,
            |_| {},
        );
        racing_sync.finish();
        let Poll::Ready(racing_out) = racing.as_mut().poll(&mut cx) else {
            panic!("racing finish_send_failure must complete once driver finishes");
        };
        assert!(format!("{racing_out:?}").contains("Failed"));
        assert_eq!(
            replay_evidence(&racing_out.into_error()),
            Some(H3ReplayEvidence::VersionFallback)
        );

        let recovered_debug = H3SendOutcome::Recovered {
            error: h3_protocol_error(
                H3Operation::FinishUpload,
                super::super::error::map_h3_remote_closing(4),
            ),
            request: Box::new(
                http::Request::get("https://example.test/")
                    .body(crate::body::box_send_body(
                        http_body_util::BodyExt::map_err(
                            http_body_util::Empty::<Bytes>::new(),
                            |never| match never {},
                        ),
                    ))
                    .unwrap(),
            ),
        };
        assert!(format!("{recovered_debug:?}").contains("Recovered"));
    }

    #[test]
    fn prefer_driver_error_preserves_goaway_and_local_protocol_errors_over_graceful_close() {
        let graceful_lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        graceful_lifecycle.terminate_with(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message: "peer graceful shutdown".to_owned(),
            },
            || None,
            |_| {},
        );
        let goaway = AioductError::HttpProtocol(super::super::error::map_h3_remote_closing(4));
        let preserved = prefer_driver_error(
            H3Operation::OpenRequest,
            goaway.clone(),
            &graceful_lifecycle,
        );
        assert_eq!(
            preserved
                .http_protocol()
                .and_then(HttpProtocolError::h3_last_stream_id),
            Some(4)
        );
        assert_eq!(
            replay_evidence(&preserved),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );

        // Local protocol violation (e.g. H3_FRAME_ERROR) must NOT be downgraded
        // to peer's graceful H3_NO_ERROR close, QUIC Reset, LocallyClosed, or Timeout.
        let frame_proto = crate::h3_proto::error::H3ConnectionClose::frame_error("truncated DATA")
            .into_protocol_error();
        let frame_err = AioductError::HttpProtocol(frame_proto.clone());
        let preserved_local =
            prefer_driver_error(H3Operation::ReceiveData, frame_err, &graceful_lifecycle);
        assert_eq!(
            preserved_local
                .http_protocol()
                .and_then(HttpProtocolError::h3_error_code),
            Some(HttpProtocolError::H3_FRAME_ERROR)
        );
        assert!(!crate::retry::is_retryable_error(&preserved_local));
        for downgraded in [
            HttpProtocolError::QuicClosed {
                kind: crate::QuicCloseKind::Reset,
                message: "reset".to_owned(),
            },
            HttpProtocolError::QuicClosed {
                kind: crate::QuicCloseKind::LocallyClosed,
                message: "locally closed".to_owned(),
            },
            HttpProtocolError::Timeout {
                version: Some(crate::HttpProtocolVersion::Http3),
                message: "idle timeout".to_owned(),
            },
        ] {
            assert!(
                !should_replace_with_driver_cause(&frame_proto, &downgraded),
                "local H3_FRAME_ERROR must not be replaced by {downgraded:?}"
            );
        }

        let fatal_lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        fatal_lifecycle.terminate_with(
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
                message: "peer requested HTTP/1.1 fallback".to_owned(),
            },
            || None,
            |_| {},
        );
        let superseded = prefer_driver_error(H3Operation::OpenRequest, goaway, &fatal_lifecycle);
        assert_eq!(
            replay_evidence(&superseded),
            Some(H3ReplayEvidence::VersionFallback)
        );
    }

    //= references/rfc/rfc9114.txt#section-4.1.1
    //= type=test
    //# If a stream is cancelled after receiving a complete response, the
    //# client MAY ignore the cancellation and use the response.  However, if
    //# a stream is cancelled after receiving a partial response, the
    //# response SHOULD NOT be used.  Only idempotent actions such as GET,
    //# PUT, or DELETE can be safely retried; a client SHOULD NOT
    //# automatically retry a request with a non-idempotent method unless it
    //# has some means to know that the request semantics are idempotent
    //# independent of the method or some means to detect that the original
    //# request was never applied.
    #[test]
    fn request_rejected_is_proven_unprocessed() {
        let error = h3_protocol_error(
            H3Operation::ReceiveResponse,
            map_h3_stream_reset(H3ErrorCode::H3_REQUEST_REJECTED.value()),
        );
        assert_eq!(
            replay_evidence(&error),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );
    }

    #[test]
    fn version_fallback_is_distinct_replay_evidence() {
        let code = H3ErrorCode::H3_VERSION_FALLBACK;
        for (source, closed) in [
            (map_h3_stream_reset(code.value()), false),
            (
                HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(code.value()),
                    message: "version fallback".to_owned(),
                },
                true,
            ),
        ] {
            let error = h3_protocol_error(H3Operation::OpenRequest, source);
            assert_eq!(
                replay_evidence(&error),
                Some(H3ReplayEvidence::VersionFallback)
            );
            assert_eq!(connection_is_unusable(&error), closed);
            assert_eq!(is_endpoint_failure(&error), closed);
            assert!(
                !error
                    .http_protocol()
                    .is_some_and(HttpProtocolError::is_h3_eligible_opening_error)
            );
        }
    }

    #[test]
    fn request_scoped_failures_do_not_poison_the_endpoint() {
        for (source, expected_unusable) in [
            (super::super::error::map_h3_remote_closing(0), true),
            (
                map_h3_stream_reset(H3ErrorCode::H3_REQUEST_REJECTED.value()),
                false,
            ),
        ] {
            let error = h3_protocol_error(H3Operation::ReceiveResponse, source);
            assert!(!is_endpoint_failure(&error));
            assert_eq!(connection_is_unusable(&error), expected_unusable);
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn idle_timeout_allows_an_intact_return_only_while_opening() {
        let error = h3_protocol_error(
            H3Operation::OpenRequest,
            HttpProtocolError::Timeout {
                version: Some(crate::HttpProtocolVersion::Http3),
                message: "timed out".to_owned(),
            },
        );
        assert!(is_endpoint_failure(&error));
        assert!(connection_is_unusable(&error));
        assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));
        assert!(
            error
                .http_protocol()
                .is_some_and(HttpProtocolError::is_h3_eligible_opening_error)
        );
        let admission = super::super::admission::Admission::default();
        let control_sync = ControlSync::default();
        control_sync.finish();
        let lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        let opening_ctx = ExchangeFailureContext {
            stream_id: None,
            admission: &admission,
            control_sync: &control_sync,
            lifecycle: &lifecycle,
        };
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Box::new(empty_request(
            http::Method::GET,
            "https://example.com/",
        )));
        assert!(matches!(
            opening_ctx.finish_opening_failure(error, Some(rx)).await,
            H3SendOutcome::Recovered { .. }
        ));

        // Non-eligible opening error (such as version fallback) must never return the request.
        let fallback = h3_protocol_error(
            H3Operation::OpenRequest,
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(H3ErrorCode::H3_VERSION_FALLBACK.value()),
                message: "version fallback".to_owned(),
            },
        );
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Box::new(empty_request(
            http::Method::GET,
            "https://example.com/",
        )));
        assert!(matches!(
            opening_ctx.finish_opening_failure(fallback, Some(rx)).await,
            H3SendOutcome::Failed(_)
        ));
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn partial_headers_opening_recovers_only_on_promoted_goaway_or_rejected() {
        let control_sync = ControlSync::default();
        control_sync.finish();
        let lifecycle = super::super::lifecycle::Lifecycle::new(
            crate::quic::driver_state::Driver::endpoint().connection(),
            crate::runtime::task_group::TaskGroup::default(),
        );
        let make_rx = || {
            let (tx, rx) = futures_channel::oneshot::channel();
            let _ = tx.send(Box::new(empty_request(
                http::Method::POST,
                "https://example.com/submit",
            )));
            Some(rx)
        };

        // 1. Stream 4 excluded by GOAWAY(4): Remote H3_NO_ERROR, pool_retired()
        //    (Local H3_NO_ERROR), and H3_REQUEST_CANCELLED all promote to
        //    Http3GoAway(4) and recover the untouched request (RFC 9114 §5.2).
        let excluded_admission = super::super::admission::Admission::default();
        let _ = excluded_admission.drive(|| (Poll::Pending, Some(4)));
        let excluded_ctx = ExchangeFailureContext {
            stream_id: Some(4),
            admission: &excluded_admission,
            control_sync: &control_sync,
            lifecycle: &lifecycle,
        };
        for raw in [
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message: "draining".to_owned(),
            },
            super::super::lifecycle::pool_retired(),
            map_h3_stream_reset(H3ErrorCode::H3_REQUEST_CANCELLED.value()),
        ] {
            let outcome = excluded_ctx
                .finish_opening_failure(h3_protocol_error(H3Operation::OpenRequest, raw), make_rx())
                .await;
            match outcome {
                H3SendOutcome::Recovered { error, .. } => {
                    assert_eq!(
                        error
                            .http_protocol()
                            .and_then(HttpProtocolError::h3_last_stream_id),
                        Some(4)
                    );
                }
                other => panic!("expected Recovered(Http3GoAway(4)), got {other:?}"),
            }
        }

        // 2. Stream 4 NOT excluded by GOAWAY(8): Remote H3_NO_ERROR,
        //    H3_INTERNAL_ERROR, Timeout, H3_REQUEST_CANCELLED, and
        //    H3_VERSION_FALLBACK must NOT recover (RFC 9114 §5.4).
        let included_admission = super::super::admission::Admission::default();
        let _ = included_admission.drive(|| (Poll::Pending, Some(8)));
        let included_ctx = ExchangeFailureContext {
            stream_id: Some(4),
            admission: &included_admission,
            control_sync: &control_sync,
            lifecycle: &lifecycle,
        };
        for raw in [
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_NO_ERROR),
                message: "closing".to_owned(),
            },
            HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(HttpProtocolError::H3_INTERNAL_ERROR),
                message: "internal".to_owned(),
            },
            HttpProtocolError::Timeout {
                version: Some(crate::HttpProtocolVersion::Http3),
                message: "idle timeout".to_owned(),
            },
            map_h3_stream_reset(H3ErrorCode::H3_REQUEST_CANCELLED.value()),
            map_h3_stream_reset(H3ErrorCode::H3_VERSION_FALLBACK.value()),
        ] {
            let outcome = included_ctx
                .finish_opening_failure(h3_protocol_error(H3Operation::OpenRequest, raw), make_rx())
                .await;
            assert!(
                matches!(outcome, H3SendOutcome::Failed(_)),
                "non-excluded partial HEADERS must not recover: {outcome:?}"
            );
        }

        // 3. Explicit H3_REQUEST_REJECTED on stream 4 recovers even without GOAWAY exclusion.
        let rejected = included_ctx
            .finish_opening_failure(
                h3_protocol_error(
                    H3Operation::OpenRequest,
                    map_h3_stream_reset(H3ErrorCode::H3_REQUEST_REJECTED.value()),
                ),
                make_rx(),
            )
            .await;
        assert!(matches!(rejected, H3SendOutcome::Recovered { .. }));
    }

    #[test]
    fn h3_and_quic_report_the_same_endpoint_disposition() {
        for (code, endpoint_failure) in [
            (0x100, false), // H3_NO_ERROR
            (0x40, false),  // second reserved code
            (0x111, false), // beyond the HTTP/3 core codes
            (0x203, false), // beyond the QPACK codes
            (0x101, true),  // H3_GENERAL_PROTOCOL_ERROR
            (0x110, true),  // H3_VERSION_FALLBACK
            (0x200, true),  // QPACK_DECOMPRESSION_FAILED
            (0x202, true),  // QPACK_DECODER_STREAM_ERROR
            (0x33, true),   // H3_DATAGRAM_ERROR
        ] {
            let cause =
                quinn_proto::ConnectionError::ApplicationClosed(quinn_proto::ApplicationClose {
                    error_code: quinn_proto::VarInt::from_u32(code),
                    reason: Bytes::from_static(b"peer close"),
                });
            let stopped = h3_stopped_error(cause.clone());
            assert!(matches!(
                stopped.http_protocol(),
                Some(HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(c),
                    ..
                }) if *c == u64::from(code)
            ));
            let normalized = h3_protocol_error(
                H3Operation::ReceiveResponse,
                super::super::lifecycle::transport_cause(cause),
            );
            for error in [stopped, normalized] {
                assert!(connection_is_unusable(&error));
                assert_eq!(
                    is_endpoint_failure(&error),
                    endpoint_failure,
                    "{code:#x}: {error:?}"
                );
                assert_eq!(
                    replay_evidence(&error) == Some(H3ReplayEvidence::VersionFallback),
                    u64::from(code) == H3ErrorCode::H3_VERSION_FALLBACK.value()
                );
            }
        }
    }

    fn validate_h3_request(request: &Request<BoxBodySend>) -> Result<Option<u64>, AioductError> {
        crate::h3_proto::headers::validate_h3_request_head(
            request.method(),
            request.uri(),
            request.headers(),
            request.extensions().get::<crate::Protocol>(),
            http_body::Body::size_hint(request.body()).exact(),
        )
    }

    fn empty_request(method: http::Method, uri: &str) -> Request<BoxBodySend> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(
                crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::new())
                    .into_box_body(),
            )
            .unwrap()
    }

    //= references/rfc/rfc9114.txt#section-3.1.2
    //= type=test
    //# Prior to making requests for an origin whose scheme is not "https",
    //# the client MUST ensure the server is willing to serve that scheme.
    #[test]
    fn validate_h3_request_rejects_non_https_schemes_and_malformed_connect() {
        for uri in ["http://example.com/", "ftp://example.com/resource"] {
            let err = validate_h3_request(&empty_request(http::Method::GET, uri)).unwrap_err();
            assert!(matches!(err, AioductError::Unsupported(_)), "{uri}: {err}");
        }
        // Plain CONNECT must omit :scheme and :path (authority-form only).
        let err = validate_h3_request(&empty_request(
            http::Method::CONNECT,
            "https://example.com:443",
        ))
        .unwrap_err();
        assert!(matches!(err, AioductError::InvalidUrl(_)), "{err}");
        assert!(
            validate_h3_request(&empty_request(http::Method::CONNECT, "example.com:443")).is_ok()
        );
        // Extended CONNECT accepts https scheme + authority + path with :protocol.
        let mut ext = empty_request(http::Method::CONNECT, "https://example.com:443/ws");
        ext.extensions_mut()
            .insert(crate::Protocol::from_static("websocket"));
        assert!(validate_h3_request(&ext).is_ok());
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //= type=test
    //# The authority MUST NOT include the
    //# deprecated userinfo subcomponent for URIs of scheme "http" or
    //# "https".
    #[test]
    fn validate_h3_request_rejects_userinfo_in_authority_or_host() {
        let err = validate_h3_request(&empty_request(
            http::Method::GET,
            "https://alice:secret@example.com/path",
        ))
        .unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidUrl(ref msg) if msg.contains("userinfo")),
            "{err}"
        );

        let mut host_only = empty_request(http::Method::GET, "/path");
        host_only.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("alice@example.com"),
        );
        let err = validate_h3_request(&host_only).unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidUrl(ref msg) if msg.contains("userinfo")),
            "{err}"
        );
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //= type=test
    //# If the :scheme pseudo-header field identifies a scheme that has a
    //# mandatory authority component (including "http" and "https"), the
    //# request MUST contain either an :authority pseudo-header field or a
    //# Host header field.  If these fields are present, they MUST NOT be
    //# empty.  If both fields are present, they MUST contain the same value.
    #[test]
    fn validate_h3_request_enforces_authority_and_host_consistency() {
        // Neither authority nor Host -> rejected.
        let err =
            validate_h3_request(&empty_request(http::Method::GET, "/no-authority")).unwrap_err();
        assert!(matches!(err, AioductError::InvalidHeader(_)), "{err}");

        // Empty Host -> rejected.
        let mut empty_host = empty_request(http::Method::GET, "https://example.com/");
        empty_host
            .headers_mut()
            .insert(http::header::HOST, http::HeaderValue::from_static(""));
        assert!(matches!(
            validate_h3_request(&empty_host),
            Err(AioductError::InvalidHeader(_))
        ));

        // Duplicate Host -> rejected.
        let mut dup_host = empty_request(http::Method::GET, "https://example.com/");
        dup_host.headers_mut().append(
            http::header::HOST,
            http::HeaderValue::from_static("example.com"),
        );
        dup_host.headers_mut().append(
            http::header::HOST,
            http::HeaderValue::from_static("example.com"),
        );
        assert!(matches!(
            validate_h3_request(&dup_host),
            Err(AioductError::InvalidHeader(_))
        ));

        // Mismatched authority and Host -> rejected.
        let mut mismatch = empty_request(http::Method::GET, "https://example.com/");
        mismatch.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("other.example"),
        );
        assert!(matches!(
            validate_h3_request(&mismatch),
            Err(AioductError::InvalidHeader(_))
        ));

        // Authority alone or matching authority + Host -> accepted.
        assert_eq!(
            validate_h3_request(&empty_request(http::Method::GET, "https://example.com/")).unwrap(),
            None
        );
        let mut matched = empty_request(http::Method::GET, "https://example.com/");
        matched.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("example.com"),
        );
        assert_eq!(validate_h3_request(&matched).unwrap(), None);
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //= type=test
    //# This pseudo-header field MUST NOT be empty for "http" or "https"
    //# URIs; "http" or "https" URIs that do not contain a path component
    //# MUST include a value of / (ASCII 0x2f).  An OPTIONS request that
    //# does not include a path component includes the value * (ASCII
    //# 0x2a) for the :path pseudo-header field; see Section 7.1 of
    //# [HTTP].
    #[test]
    fn validate_h3_request_restricts_asterisk_path_to_options() {
        let mut get_star = empty_request(http::Method::GET, "*");
        get_star.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("example.com"),
        );
        assert!(matches!(
            validate_h3_request(&get_star),
            Err(AioductError::InvalidUrl(_))
        ));

        let mut options_star = empty_request(http::Method::OPTIONS, "*");
        options_star.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_static("example.com"),
        );
        assert!(validate_h3_request(&options_star).is_ok());
    }

    #[test]
    fn validate_h3_request_rejects_mismatched_exact_content_length_and_connection_headers() {
        let mut bad_cl = Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/upload")
            .header(http::header::CONTENT_LENGTH, "10")
            .body(
                crate::body::RequestBody::<crate::mode::SendMode>::Buffered(Bytes::from_static(
                    b"short",
                ))
                .into_box_body(),
            )
            .unwrap();
        assert!(matches!(
            validate_h3_request(&bad_cl),
            Err(AioductError::InvalidHeader(_))
        ));
        bad_cl.headers_mut().insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("5"),
        );
        assert_eq!(validate_h3_request(&bad_cl).unwrap(), Some(5));

        let mut conn_hdr = empty_request(http::Method::GET, "https://example.com/");
        conn_hdr.headers_mut().insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        assert!(matches!(
            validate_h3_request(&conn_hdr),
            Err(AioductError::InvalidHeader(_))
        ));
    }

    //= references/rfc/rfc9114.txt#section-8
    //= type=test
    //# Because new error codes can be defined without negotiation (see
    //# Section 9), use of an error code in an unexpected context or receipt
    //# of an unknown error code MUST be treated as equivalent to
    //# H3_NO_ERROR.  However, closing a stream can have other effects
    //# regardless of the error code; for example, see Section 4.1.
    #[test]
    fn unknown_and_reserved_connection_close_codes_are_equivalent_to_h3_no_error() {
        for (code, expected) in [
            (0x100, true),  // H3_NO_ERROR
            (0x21, true),   // first reserved code (0x1f * 0 + 0x21)
            (0x40, true),   // second reserved code (0x1f * 1 + 0x21)
            (0xdead, true), // unknown application error code
            (0x101, false), // H3_GENERAL_PROTOCOL_ERROR
            (0x108, false), // H3_ID_ERROR
            (0x10e, false), // H3_MESSAGE_ERROR
            (0x110, false), // H3_VERSION_FALLBACK
            (0x200, false), // QPACK_DECOMPRESSION_FAILED
            (0x33, false),  // H3_DATAGRAM_ERROR
        ] {
            let remote = HttpProtocolError::Http3Connection {
                origin: PeerOrigin::Remote,
                code: Some(code),
                message: "remote close".to_owned(),
            };
            assert_eq!(
                remote.is_h3_no_error_equivalent(),
                expected,
                "remote code {code:#x}"
            );
            let local = crate::h3_proto::error::H3ConnectionClose::new(H3ErrorCode(code), "test")
                .into_protocol_error();
            assert_eq!(
                local.is_h3_no_error_equivalent(),
                expected,
                "local code {code:#x}"
            );
        }
        assert!(
            !HttpProtocolError::Timeout {
                version: Some(crate::HttpProtocolVersion::Http3),
                message: "timed out".to_owned(),
            }
            .is_h3_no_error_equivalent()
        );
    }

    #[test]
    fn remote_quic_connection_closed_maps_to_remote_quic_transport_error() {
        let mapped = super::super::error::from_quic_connection_error(
            quinn_proto::ConnectionError::ConnectionClosed(quinn_proto::ConnectionClose {
                error_code: quinn_proto::TransportErrorCode::PROTOCOL_VIOLATION,
                frame_type: None,
                reason: bytes::Bytes::new(),
            }),
        );
        assert_eq!(
            mapped,
            HttpProtocolError::QuicTransport {
                origin: crate::error::PeerOrigin::Remote,
                error_code: 0x0a,
                frame_type: None,
                reason: String::new(),
            }
        );
        assert!(!mapped.is_h3_no_error_equivalent());
    }

    #[test]
    fn h3_admission_error_code_constants_match_h3_proto_codes() {
        assert_eq!(
            crate::h3_admission::H3_GENERAL_PROTOCOL_ERROR_CODE,
            H3ErrorCode::H3_GENERAL_PROTOCOL_ERROR.value()
        );
        assert_eq!(
            crate::h3_admission::H3_VERSION_FALLBACK_CODE,
            H3ErrorCode::H3_VERSION_FALLBACK.value()
        );
        assert_eq!(
            crate::h3_admission::QPACK_DECOMPRESSION_FAILED_CODE,
            H3ErrorCode::QPACK_DECOMPRESSION_FAILED.value()
        );
        assert_eq!(
            crate::h3_admission::QPACK_DECODER_STREAM_ERROR_CODE,
            H3ErrorCode::QPACK_DECODER_STREAM_ERROR.value()
        );
        assert_eq!(
            crate::h3_admission::H3_DATAGRAM_ERROR_CODE,
            H3ErrorCode::H3_DATAGRAM_ERROR.value()
        );
    }
}
