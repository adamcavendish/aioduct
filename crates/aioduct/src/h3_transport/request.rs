#[cfg(all(feature = "http3", feature = "rustls"))]
use bytes::Bytes;
#[cfg(not(all(feature = "http3", feature = "rustls")))]
use http::Request;
#[cfg(all(feature = "http3", feature = "rustls"))]
use http::{Request, Uri};
#[cfg(all(feature = "http3", feature = "rustls"))]
use http_body_util::BodyExt as _;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future as _;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::pin::Pin;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::task::Poll;
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::time::Duration;

#[cfg(all(feature = "http3", feature = "rustls"))]
use super::error::{from_h3_stream_error, from_quinn_stopped_error};
use crate::body::BoxBodySend;
use crate::error::AioductError;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::error::UnsupportedCapability;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::response::Response;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::RuntimePoll;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::runtime::executor::yield_once;
use crate::{HttpProtocolError, PeerOrigin};

#[cfg(all(feature = "http3", feature = "rustls"))]
type H3SendStream = h3::client::RequestStream<super::quinn_adapter::SendStream<Bytes>, Bytes>;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) type H3RecvStream = h3::client::RequestStream<super::quinn_adapter::RecvStream, Bytes>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H3ReplayEvidence {
    ProvenUnprocessed,
    VersionFallback,
    Ambiguous,
}

/// Outcome of a pooled HTTP/3 send failure, carrying an unsent request back
/// when the stream failed cleanly during `OpenRequest`.
pub(crate) enum H3SendOutcome {
    Recovered {
        error: AioductError,
        request: Box<Request<BoxBodySend>>,
    },
    Failed(AioductError),
}

impl std::fmt::Debug for H3SendOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Recovered { error, .. } => f
                .debug_struct("Recovered")
                .field("error", error)
                .finish_non_exhaustive(),
            Self::Failed(error) => f.debug_tuple("Failed").field(error).finish(),
        }
    }
}

impl H3SendOutcome {
    pub(crate) fn into_error(self) -> AioductError {
        match self {
            Self::Recovered { error, .. } | Self::Failed(error) => error,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum H3Operation {
    OpenRequest,
    SendData,
    FinishUpload,
    ReceiveResponse,
    ReceiveData,
    ReceiveTrailers,
}

impl std::fmt::Display for H3Operation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OpenRequest => "open request stream",
            Self::SendData => "send request data",
            Self::FinishUpload => "finish request upload",
            Self::ReceiveResponse => "receive response headers",
            Self::ReceiveData => "receive response data",
            Self::ReceiveTrailers => "receive response trailers",
        })
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn is_recognized_h3_failure(code: u64) -> bool {
    crate::h3_admission::is_recognized_h3_failure_code(code)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn validate_h3_request(request: &Request<BoxBodySend>) -> Result<Option<u64>, AioductError> {
    crate::h3_admission::validate_h3_request_head(
        request.method(),
        request.uri(),
        request.headers(),
        http_body::Body::size_hint(request.body()).exact(),
    )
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
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum RequestProgress {
    Response(Result<http::Response<()>, AioductError>),
    Upload(Result<(), UploadFailure>),
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum UploadCompletion {
    FinSubmitted,
    Delivered,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
enum UploadInterruption {
    PeerStopped(H3Operation, h3::error::Code),
    Cancelled,
    Transport(H3Operation, HttpProtocolError),
    Failed(AioductError),
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl From<AioductError> for UploadInterruption {
    fn from(error: AioductError) -> Self {
        Self::Failed(error)
    }
}

#[cfg(all(test, feature = "tokio", feature = "http3", feature = "rustls"))]
pub(crate) fn send_on_h3<R>(
    connection: &mut super::H3Connection,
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

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) fn send_request<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection,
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
    connection: &mut super::H3Connection,
    request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response, H3SendOutcome>> + Send + use<R, F>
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
fn send_request_inner<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection,
    mut request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    enable_recovery: bool,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response, H3SendOutcome>> + Send + use<R, F>
where
    R: RuntimePoll,
{
    let prepared = validate_h3_request(&request).map(|expected_length| {
        let request_method = request.method().clone();
        let recovery = request
            .extensions_mut()
            .remove::<crate::client::DispatchDeadline>()
            .unwrap_or_else(crate::client::DispatchDeadline::none_for_runtime::<R>);
        let lifecycle = connection.lifecycle.clone();
        let connection_owner = connection.send_request.clone();
        let request_streams = connection.request_streams.clone();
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
        let (wire, mut upload) =
            super::request_open::OpeningBody::prepare(request, return_to, &lifecycle, R::now);
        let sender = connection_owner.clone_raw(
            &request_streams,
            super::quinn_adapter::RequestContext {
                lease: lease.clone(),
                progress: upload.progress(),
                retry,
            },
        );
        let quinn = lifecycle.quinn.clone();
        // Register before returning a future. A caller that never polls it must
        // not keep the body, opener or raw sender alive after terminal cleanup.
        let opening = lifecycle.requests.opening(async move {
            let mut sender = sender?;
            let mut stream =
                match super::lifecycle::until_quinn_ends(&quinn, sender.send_request(wire)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        return Err(AioductError::HttpProtocol(upload.failed(error)));
                    }
                    Err(outcome) => {
                        let cause = super::lifecycle::quinn_cause(outcome);
                        upload.terminated(&cause);
                        return Err(AioductError::HttpProtocol(cause));
                    }
                };
            headers_sent();
            let Some(request_stream) = request_streams.take(stream.id()) else {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                    message: "HTTP/3 request stream transport state was unavailable".to_owned(),
                }));
            };
            Ok((
                stream,
                upload.into_body(),
                request_stream,
                connection_owner,
                lease,
            ))
        });
        (
            opening,
            recovered,
            recovery,
            lifecycle,
            request_method,
            expected_length,
        )
    });
    async move {
        let (opening, recovered, recovery, lifecycle, request_method, expected_length) =
            prepared.map_err(H3SendOutcome::Failed)?;
        let opened = match recovery.before_dispatch(opening).await {
            Ok(Ok(opened)) => Ok(opened),
            Ok(Err(error)) => Err(prefer_driver_error(
                H3Operation::OpenRequest,
                error,
                &lifecycle,
            )),
            Err(error) => Err(error),
        };
        let (stream, body, request_stream, connection_owner, lease, handoff) = match opened {
            Ok(super::ownership::Opened {
                value: Ok((stream, body, request_stream, connection_owner, lease)),
                registration: handoff,
            }) => (
                stream,
                body,
                request_stream,
                connection_owner,
                lease,
                handoff,
            ),
            Ok(super::ownership::Opened {
                value: Err(error),
                registration: handoff,
            }) => {
                drop(handoff);
                let error = prefer_driver_error(H3Operation::OpenRequest, error, &lifecycle);
                return Err(finish_opening_failure(error, recovered).await);
            }
            Err(error) => return Err(finish_opening_failure(error, recovered).await),
        };
        drop(recovered);
        let started = request_stream.first_headers_write();
        let (send, recv) = stream.split();

        let (control_sender, control_receiver) = futures_channel::oneshot::channel();
        let (result_sender, mut result_receiver) = futures_channel::oneshot::channel();
        let mut receive_response = super::response::Receiving::new(
            recv,
            request_method,
            url,
            UploadControlGuard::new(control_sender),
            &lifecycle,
            connection_owner.clone(),
            lease.clone(),
        );
        let upload = supervise_upload::<R>(
            send,
            body,
            expected_length,
            request_stream,
            write_timeout,
            control_receiver,
            result_sender,
            lease.is_some(),
        );
        let Some(upload) = lifecycle.tasks.track(async move {
            let finished = upload.await;
            // h3 closes QUIC when its last sender goes away. An early response
            // can leave this task as the only owner of a detached upload.
            drop(connection_owner);
            if finished && let Some(lease) = lease {
                lease.upload_finished();
            }
        }) else {
            drop(handoff);
            // Shutdown may have raced the handoff. The registered receive owner
            // still preserves a response already buffered by the terminal QUIC core.
            let response = (&mut receive_response)
                .await
                .map_err(|error| finish_send_failure(error, receive_response.saw_interim()))?;
            return receive_response
                .finish(response, started, R::now)
                .map_err(H3SendOutcome::Failed);
        };
        R::spawn_send(upload);
        drop(handoff);

        let progress = futures_util::future::poll_fn(|context| {
            match Pin::new(&mut result_receiver).poll(context) {
                Poll::Ready(Ok(Err(failure)))
                    if failure.operation.is_some() && connection_is_unusable(&failure.error) =>
                {
                    if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context) {
                        return Poll::Ready(RequestProgress::Response(response));
                    }
                    return Poll::Ready(RequestProgress::Upload(Err(failure)));
                }
                Poll::Ready(Ok(result)) => return Poll::Ready(RequestProgress::Upload(result)),
                Poll::Ready(Err(_)) => {
                    // A terminal driver can dispose the upload before the caller
                    // observes its result. Preserve an already available response
                    // and let its receive side decide whether it is complete.
                    if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context) {
                        return Poll::Ready(RequestProgress::Response(response));
                    }
                    if let Some(cause) = lifecycle.cause() {
                        return Poll::Ready(RequestProgress::Upload(Err(UploadFailure {
                            operation: Some(H3Operation::SendData),
                            error: AioductError::HttpProtocol(cause),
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
                            message: "HTTP/3 upload supervision ended without a result".to_owned(),
                        }),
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
            RequestProgress::Response(response) => {
                let response = response
                    .map_err(|error| finish_send_failure(error, receive_response.saw_interim()))?;
                receive_response
                    .finish(response, started, R::now)
                    .map_err(H3SendOutcome::Failed)
            }
            RequestProgress::Upload(Ok(())) => {
                // Keep polling the same response future. Restarting a pending read
                // can lose the wakeup that delivers the response headers.
                let response = (&mut receive_response)
                    .await
                    .map_err(|error| finish_send_failure(error, receive_response.saw_interim()))?;
                receive_response
                    .finish(response, started, R::now)
                    .map_err(H3SendOutcome::Failed)
            }
            RequestProgress::Upload(Err(failure)) => {
                if matches!(
                    failure.error.http_protocol(),
                    Some(HttpProtocolError::Http3StreamReset {
                        code: HttpProtocolError::H3_REQUEST_REJECTED,
                        ..
                    })
                ) {
                    // Drain any already-buffered response stream state before
                    // accepting upload-side `H3_REQUEST_REJECTED` as unprocessed:
                    // preserve a complete response (RFC 9114 §4.1), respect a
                    // contradictory response-stream reset (e.g.
                    // `H3_REQUEST_CANCELLED`), and capture any buffered 1xx
                    // interim response that proves processing began.
                    match futures_util::FutureExt::now_or_never(&mut receive_response) {
                        Some(Ok(response)) => {
                            return receive_response
                                .finish(response, started, R::now)
                                .map_err(H3SendOutcome::Failed);
                        }
                        Some(Err(resp_error)) => {
                            let saw_interim = receive_response.saw_interim();
                            drop(receive_response);
                            return Err(finish_send_failure(resp_error, saw_interim));
                        }
                        None => {}
                    }
                }
                let saw_interim = receive_response.saw_interim();
                drop(receive_response);
                let error = match failure.operation {
                    Some(operation) => prefer_driver_error(operation, failure.error, &lifecycle),
                    None => failure.error,
                };
                Err(finish_send_failure(error, saw_interim))
            }
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
fn finish_send_failure(error: AioductError, saw_interim: bool) -> H3SendOutcome {
    if !saw_interim {
        return H3SendOutcome::Failed(error);
    }
    let error = match error {
        AioductError::HttpProtocol(HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            message,
        }) => AioductError::HttpProtocol(HttpProtocolError::Http3AmbiguousRejection {
            code: HttpProtocolError::H3_REQUEST_REJECTED,
            message,
        }),
        other => other,
    };
    H3SendOutcome::Failed(error)
}

// A driver can publish a more precise cause after the opening returned its
// body. Apply the version-fallback and driver-error policy to that final cause
// on the `OpenRequest` failure branch only.
#[cfg(all(feature = "http3", feature = "rustls"))]
async fn finish_opening_failure(
    error: AioductError,
    recovered: Option<futures_channel::oneshot::Receiver<Box<Request<BoxBodySend>>>>,
) -> H3SendOutcome {
    if let Some(recovered) = recovered
        && error
            .http_protocol()
            .is_some_and(HttpProtocolError::is_h3_eligible_opening_error)
        && let Ok(request) = recovered.await
    {
        return H3SendOutcome::Recovered { error, request };
    }
    H3SendOutcome::Failed(error)
}

/// Consult the persisted transport cause only on the error path, resolve
/// Quinn's endpoint-drop diagnostic before formatting, and apply the operation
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
                    cause
                } else {
                    super::lifecycle::prefer_quinn_cause(protocol, &lifecycle.quinn)
                }
            } else {
                protocol
            };
            h3_protocol_error(operation, winning)
        }
        other => other,
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn prefer_driver_stream_error(
    operation: H3Operation,
    error: h3::error::StreamError,
    lifecycle: &super::lifecycle::Lifecycle,
) -> AioductError {
    prefer_driver_error(
        operation,
        AioductError::HttpProtocol(from_h3_stream_error(error)),
        lifecycle,
    )
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[allow(clippy::too_many_arguments)]
async fn supervise_upload<R: RuntimePoll>(
    mut stream: H3SendStream,
    body: BoxBodySend,
    expected_length: Option<u64>,
    mut request_stream: super::quinn_adapter::RequestStreamState,
    write_timeout: Option<Duration>,
    control: futures_channel::oneshot::Receiver<UploadControl>,
    result: futures_channel::oneshot::Sender<Result<(), UploadFailure>>,
    await_delivery: bool,
) -> bool {
    let write_progress = request_stream.write_progress();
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
            if let Poll::Ready(stopped) = Pin::new(&mut request_stream).poll(context) {
                return Poll::Ready(match stopped {
                    Ok(Some(code)) => Err(UploadInterruption::PeerStopped(
                        H3Operation::SendData,
                        code.into_inner().into(),
                    )),
                    Ok(None) => Ok(UploadCompletion::Delivered),
                    Err(error) => Err(UploadInterruption::Transport(
                        H3Operation::SendData,
                        from_quinn_stopped_error(error),
                    )),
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
                    crate::timeout::race_deadline(request_stream, cancelled).await,
                    Some(Ok(None))
                );
            }
            return true;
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
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            return false;
        }
        Err(UploadInterruption::PeerStopped(operation, code)) => {
            stream.stop_stream(code);
            //= references/rfc/rfc9114.txt#section-4.1
            //# Clients MUST NOT discard complete responses as a
            //# result of having their request terminated abruptly, though clients
            //# can always discard responses at their discretion for other reasons.
            //# If the server sends a partial or complete response but does not abort
            //# reading the request, clients SHOULD continue sending the content of
            //# the request and close the stream normally.
            // RFC 9114 §8: an unknown stop code has H3_NO_ERROR semantics.
            if is_recognized_h3_failure(code.value()) {
                Err(UploadFailure {
                    operation: Some(operation),
                    error: AioductError::HttpProtocol(from_h3_stream_error(
                        h3::error::StreamError::RemoteTerminate { code },
                    )),
                })
            } else {
                Ok(())
            }
        }
        Err(UploadInterruption::Transport(operation, protocol)) => {
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            Err(UploadFailure {
                operation: Some(operation),
                error: AioductError::HttpProtocol(protocol),
            })
        }
        Err(UploadInterruption::Failed(error)) => {
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            Err(UploadFailure {
                operation: None,
                error,
            })
        }
    };
    drop(stream);
    let _ = result.send(outcome);
    false
}

#[cfg(all(feature = "http3", feature = "rustls"))]
async fn upload_body<R, B>(
    stream: &mut H3SendStream,
    body: B,
    expected_length: Option<u64>,
    write_progress: &super::quinn_adapter::WriteProgress,
    write_timeout: Option<Duration>,
) -> Result<(), UploadInterruption>
where
    R: RuntimePoll,
    B: http_body::Body<Data = Bytes, Error = AioductError>,
{
    let mut body = std::pin::pin!(body);
    let mut validator = crate::message_framing::BodyLengthValidator::from_expected(expected_length);
    // TODO(http3-trailers): validate trailer fields, ordering, timeout, and
    // cancellation end to end before sending trailers through upstream h3.
    while let Some(frame) = body.as_mut().frame().await {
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
                let _trailers = frame.into_trailers().map_err(|_| {
                    AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                        message: "HTTP/3 request body emitted an unsupported frame".to_owned(),
                    })
                })?;
                return Err(UnsupportedCapability::Http3RequestTrailers
                    .into_error()
                    .into());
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
    transport_write::<R, _>(
        H3Operation::FinishUpload,
        write_progress,
        write_timeout,
        stream.finish(),
    )
    .await
}

#[cfg(all(feature = "http3", feature = "rustls"))]
async fn transport_write<R, F>(
    operation: H3Operation,
    write_progress: &super::quinn_adapter::WriteProgress,
    write_timeout: Option<Duration>,
    future: F,
) -> Result<(), UploadInterruption>
where
    R: RuntimePoll,
    F: std::future::Future<Output = Result<(), h3::error::StreamError>>,
{
    let mut future = std::pin::pin!(future);
    let result = if let Some(duration) = write_timeout {
        let mut observed_progress = write_progress.load();
        let mut sleep = Box::pin(crate::runtime::time::DeadlineSleep::<R>::after(duration));
        futures_util::future::poll_fn(|context| {
            if let Poll::Ready(result) = future.as_mut().poll(context) {
                return Poll::Ready(Ok(result));
            }

            let current_progress = write_progress.load();
            if current_progress != observed_progress {
                observed_progress = current_progress;
                sleep = Box::pin(crate::runtime::time::DeadlineSleep::<R>::after(duration));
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

    result.map_err(|error| match error {
        h3::error::StreamError::RemoteTerminate { code, .. } => {
            UploadInterruption::PeerStopped(operation, code)
        }
        error => UploadInterruption::Transport(operation, from_h3_stream_error(error)),
    })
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
        } => Some(H3ReplayEvidence::ProvenUnprocessed),
        HttpProtocolError::Http3StreamReset {
            code: HttpProtocolError::H3_VERSION_FALLBACK,
            ..
        }
        | HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Remote,
            code: Some(HttpProtocolError::H3_VERSION_FALLBACK),
            ..
        } => Some(H3ReplayEvidence::VersionFallback),
        // TODO(http3-goaway-replay): upstream h3 does not expose the
        // validated GOAWAY stream-id boundary. Treat RemoteClosing as
        // ambiguous rather than risking a duplicate request.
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
fn h3_error(operation: H3Operation, error: h3::error::StreamError) -> AioductError {
    h3_protocol_error(operation, from_h3_stream_error(error))
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
fn h3_stopped_error(error: quinn::StoppedError) -> AioductError {
    h3_protocol_error(H3Operation::SendData, from_quinn_stopped_error(error))
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests {
    use super::*;

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn peer_stop_during_data_or_finish_interrupts_the_write_with_its_code() {
        let progress = super::super::quinn_adapter::WriteProgress::default();
        for operation in [H3Operation::SendData, H3Operation::FinishUpload] {
            for code in [
                h3::error::Code::H3_NO_ERROR,
                h3::error::Code::from(0x21),
                h3::error::Code::H3_REQUEST_REJECTED,
            ] {
                let write =
                    std::future::ready(Err(h3::error::StreamError::RemoteTerminate { code }));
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
        let error = h3_error(
            H3Operation::ReceiveResponse,
            h3::error::StreamError::RemoteClosing,
        );
        assert!(matches!(
            error.http_protocol(),
            Some(HttpProtocolError::Http3GoAway { message })
                if message.contains("HTTP/3 receive response headers failed")
        ));
    }

    #[test]
    fn prefer_driver_error_promotes_endpoint_loss_and_preserves_operation_prefix() {
        use std::io::ErrorKind;
        use std::sync::Arc;

        use quinn::{ConnectionError as QuinnConnectionError, TransportErrorCode};

        use super::super::driver::{Driver, DriverTermination};
        use super::super::lifecycle::{Lifecycle, transport_cause};
        use crate::QuicDriverErrorKind;
        use crate::runtime::task_group::TaskGroup;

        let driver = Driver::endpoint();
        driver.record_for_test(DriverTermination::EndpointLost(Arc::new(
            DriverTermination::Io(Arc::new(std::io::Error::from(ErrorKind::HostUnreachable))),
        )));
        let lifecycle = Lifecycle::new(driver, TaskGroup::default());

        let mut dropped =
            QuinnConnectionError::TransportError(TransportErrorCode::INTERNAL_ERROR.into());
        let QuinnConnectionError::TransportError(transport) = &mut dropped else {
            unreachable!()
        };
        transport.reason = "endpoint driver future was dropped".into();

        // Unprefixed transport error promoted by EndpointLost must preserve the
        // operation context on the winning QuicDriver error.
        let promoted = prefer_driver_error(
            H3Operation::ReceiveResponse,
            AioductError::HttpProtocol(transport_cause(dropped)),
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
                message: "upstream h3 closed".to_owned(),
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
    fn goaway_is_ambiguous_without_a_validated_stream_boundary() {
        for operation in [H3Operation::OpenRequest, H3Operation::ReceiveResponse] {
            let error = h3_error(operation, h3::error::StreamError::RemoteClosing);
            assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));
            assert!(connection_is_unusable(&error));
            assert!(!is_endpoint_failure(&error));
        }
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
        let error = h3_error(
            H3Operation::ReceiveResponse,
            h3::error::StreamError::RemoteTerminate {
                code: h3::error::Code::H3_REQUEST_REJECTED,
            },
        );
        assert_eq!(
            replay_evidence(&error),
            Some(H3ReplayEvidence::ProvenUnprocessed)
        );
    }

    #[test]
    fn version_fallback_is_distinct_replay_evidence() {
        let code = h3::error::Code::H3_VERSION_FALLBACK;
        for (source, closed) in [
            (h3::error::StreamError::RemoteTerminate { code }, false),
            (
                h3::error::StreamError::ConnectionError(h3::error::ConnectionError::Remote(
                    h3::quic::ConnectionErrorIncoming::ApplicationClose {
                        error_code: code.value(),
                    },
                )),
                true,
            ),
        ] {
            let error = h3_error(H3Operation::OpenRequest, source);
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
            (h3::error::StreamError::RemoteClosing, true),
            (
                h3::error::StreamError::RemoteTerminate {
                    code: h3::error::Code::H3_REQUEST_REJECTED,
                },
                false,
            ),
        ] {
            let error = h3_error(H3Operation::ReceiveResponse, source);
            assert!(!is_endpoint_failure(&error));
            assert_eq!(connection_is_unusable(&error), expected_unusable);
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn idle_timeout_allows_an_intact_return_only_while_opening() {
        let error = h3_error(
            H3Operation::OpenRequest,
            h3::error::StreamError::ConnectionError(h3::error::ConnectionError::Timeout),
        );
        assert!(is_endpoint_failure(&error));
        assert!(connection_is_unusable(&error));
        assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));
        assert!(
            error
                .http_protocol()
                .is_some_and(HttpProtocolError::is_h3_eligible_opening_error)
        );
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Box::new(empty_request(
            http::Method::GET,
            "https://example.com/",
        )));
        assert!(matches!(
            finish_opening_failure(error, Some(rx)).await,
            H3SendOutcome::Recovered { .. }
        ));

        // Non-eligible opening error (such as version fallback) must never return the request.
        let fallback = h3_error(
            H3Operation::OpenRequest,
            h3::error::StreamError::ConnectionError(h3::error::ConnectionError::Remote(
                h3::quic::ConnectionErrorIncoming::ApplicationClose {
                    error_code: h3::error::Code::H3_VERSION_FALLBACK.value(),
                },
            )),
        );
        let (tx, rx) = futures_channel::oneshot::channel();
        let _ = tx.send(Box::new(empty_request(
            http::Method::GET,
            "https://example.com/",
        )));
        assert!(matches!(
            finish_opening_failure(fallback, Some(rx)).await,
            H3SendOutcome::Failed(_)
        ));
    }

    #[test]
    fn h3_and_quinn_report_the_same_endpoint_disposition() {
        use h3::error::StreamError;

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
            let cause = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: quinn::VarInt::from_u32(code),
                reason: Bytes::from_static(b"peer close"),
            });
            let stopped = h3_stopped_error(quinn::StoppedError::ConnectionLost(cause.clone()));
            assert!(matches!(
                stopped.http_protocol(),
                Some(HttpProtocolError::Http3Connection {
                    origin: PeerOrigin::Remote,
                    code: Some(c),
                    ..
                }) if *c == u64::from(code)
            ));
            let read = h3_error(
                H3Operation::ReceiveData,
                StreamError::Undefined(Box::new(quinn::ReadError::ConnectionLost(cause.clone()))),
            );
            let normalized = h3_protocol_error(
                H3Operation::ReceiveResponse,
                super::super::lifecycle::transport_cause(cause),
            );
            for error in [stopped, read, normalized] {
                assert!(connection_is_unusable(&error));
                assert_eq!(
                    is_endpoint_failure(&error),
                    endpoint_failure,
                    "{code:#x}: {error:?}"
                );
                assert_eq!(
                    replay_evidence(&error) == Some(H3ReplayEvidence::VersionFallback),
                    u64::from(code) == h3::error::Code::H3_VERSION_FALLBACK.value()
                );
            }
        }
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
    fn validate_h3_request_rejects_non_https_schemes_and_connect() {
        for uri in ["http://example.com/", "ftp://example.com/resource"] {
            let err = validate_h3_request(&empty_request(http::Method::GET, uri)).unwrap_err();
            assert!(matches!(err, AioductError::Unsupported(_)), "{uri}: {err}");
        }
        let err = validate_h3_request(&empty_request(
            http::Method::CONNECT,
            "https://example.com:443",
        ))
        .unwrap_err();
        assert!(matches!(err, AioductError::Unsupported(_)), "{err}");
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
        use h3::error::ConnectionError;
        use h3::quic::ConnectionErrorIncoming;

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
            let remote = super::super::error::from_h3_connection_error(ConnectionError::Remote(
                ConnectionErrorIncoming::ApplicationClose { error_code: code },
            ));
            assert_eq!(
                remote.is_h3_no_error_equivalent(),
                expected,
                "remote code {code:#x}"
            );
            let local = super::super::error::from_h3_connection_error(ConnectionError::Local {
                error: h3::error::internal_error::InternalConnectionError::new(
                    h3::error::Code::from(code),
                    "test".into(),
                )
                .into(),
            });
            assert_eq!(
                local.is_h3_no_error_equivalent(),
                expected,
                "local code {code:#x}"
            );
        }
        assert!(
            !super::super::error::from_h3_connection_error(ConnectionError::Timeout)
                .is_h3_no_error_equivalent()
        );
    }

    #[test]
    fn remote_quic_connection_closed_maps_to_remote_quic_transport_error() {
        use h3::error::ConnectionError;
        use h3::quic::ConnectionErrorIncoming;

        let mapped = super::super::error::from_h3_connection_error(ConnectionError::Remote(
            ConnectionErrorIncoming::ConnectionClosed { error_code: 0x0a },
        ));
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
    fn h3_admission_error_code_constants_match_upstream_h3_codes() {
        use h3::error::Code;

        assert_eq!(
            crate::h3_admission::H3_GENERAL_PROTOCOL_ERROR_CODE,
            Code::H3_GENERAL_PROTOCOL_ERROR.value()
        );
        assert_eq!(
            crate::h3_admission::H3_VERSION_FALLBACK_CODE,
            Code::H3_VERSION_FALLBACK.value()
        );
        assert_eq!(
            crate::h3_admission::QPACK_DECOMPRESSION_FAILED_CODE,
            Code::QPACK_DECOMPRESSION_FAILED.value()
        );
        assert_eq!(
            crate::h3_admission::QPACK_DECODER_STREAM_ERROR_CODE,
            Code::QPACK_DECODER_STREAM_ERROR.value()
        );
        assert_eq!(
            crate::h3_admission::H3_DATAGRAM_ERROR_CODE,
            Code::H3_DATAGRAM_ERROR.value()
        );
    }
}
