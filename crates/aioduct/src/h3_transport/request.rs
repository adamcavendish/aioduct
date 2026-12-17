use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::BodyExt as _;
use std::future::Future as _;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use crate::body::BoxBodySend;
use crate::error::{AioductError, UnsupportedCapability};
use crate::response::Response;
use crate::runtime::RuntimePoll;
use crate::runtime::executor::yield_once;

type H3SendStream = h3::client::RequestStream<super::quinn_adapter::SendStream<Bytes>, Bytes>;
pub(super) type H3RecvStream = h3::client::RequestStream<super::quinn_adapter::RecvStream, Bytes>;

#[derive(Debug)]
enum UploadFrameError {
    UnsupportedFrame,
}

impl std::fmt::Display for UploadFrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedFrame => "HTTP/3 request body emitted an unsupported frame",
        })
    }
}

impl std::error::Error for UploadFrameError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H3ReplayEvidence {
    ProvenUnprocessed,
    VersionFallback,
    Ambiguous,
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

#[derive(Debug)]
struct H3DispatchError {
    operation: H3Operation,
    source: h3::error::StreamError,
}

impl H3DispatchError {
    fn replay_evidence(&self) -> H3ReplayEvidence {
        use h3::error::{Code, StreamError};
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
        match &self.source {
            StreamError::RemoteTerminate { code, .. } if *code == Code::H3_REQUEST_REJECTED => {
                H3ReplayEvidence::ProvenUnprocessed
            }
            StreamError::RemoteTerminate { code, .. } if *code == Code::H3_VERSION_FALLBACK => {
                H3ReplayEvidence::VersionFallback
            }
            _ if self.peer_close_code() == Some(Code::H3_VERSION_FALLBACK.value()) => {
                H3ReplayEvidence::VersionFallback
            }
            // TODO(http3-goaway-replay): upstream h3 does not expose the
            // validated GOAWAY stream-id boundary. Treat RemoteClosing as
            // ambiguous rather than risking a duplicate request.
            _ => H3ReplayEvidence::Ambiguous,
        }
    }

    fn is_endpoint_failure(&self) -> bool {
        if let Some(code) = self.peer_close_code() {
            return is_recognized_h3_failure(code);
        }
        match &self.source {
            h3::error::StreamError::ConnectionError(error) => !is_h3_no_error_equivalent(error),
            _ => self.quinn_connection_loss().is_some(),
        }
    }

    fn peer_close_code(&self) -> Option<u64> {
        use h3::error::{ConnectionError, StreamError};
        use h3::quic::ConnectionErrorIncoming;

        match &self.source {
            StreamError::ConnectionError(ConnectionError::Remote(
                ConnectionErrorIncoming::ApplicationClose { error_code },
            )) => Some(*error_code),
            _ => match self.quinn_connection_loss()? {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    Some(close.error_code.into_inner())
                }
                _ => None,
            },
        }
    }

    fn connection_is_unusable(&self) -> bool {
        matches!(
            self.source,
            h3::error::StreamError::ConnectionError(_) | h3::error::StreamError::RemoteClosing
        ) || self.quinn_connection_loss().is_some()
    }

    fn quinn_connection_loss(&self) -> Option<&quinn::ConnectionError> {
        let h3::error::StreamError::Undefined(source) = &self.source else {
            return None;
        };
        if let Some(quinn::WriteError::ConnectionLost(cause)) = source.downcast_ref() {
            return Some(cause);
        }
        match source.downcast_ref() {
            Some(quinn::ReadError::ConnectionLost(cause)) => Some(cause),
            _ => None,
        }
    }
}

fn is_recognized_h3_failure(code: u64) -> bool {
    use h3::error::Code;

    //= references/rfc/rfc9114.txt#section-8
    //# Because new error codes can be defined without negotiation (see
    //# Section 9), use of an error code in an unexpected context or receipt
    //# of an unknown error code MUST be treated as equivalent to
    //# H3_NO_ERROR.  However, closing a stream can have other effects
    //# regardless of the error code; for example, see Section 4.1.
    // These are the HTTP/3, QPACK and datagram error codes recognized by h3.
    (Code::H3_GENERAL_PROTOCOL_ERROR.value()..=Code::H3_VERSION_FALLBACK.value()).contains(&code)
        || (Code::QPACK_DECOMPRESSION_FAILED.value()..=Code::QPACK_DECODER_STREAM_ERROR.value())
            .contains(&code)
        || code == Code::H3_DATAGRAM_ERROR.value()
}

pub(super) fn is_h3_no_error_equivalent(cause: &h3::error::ConnectionError) -> bool {
    use h3::error::{ConnectionError, LocalError};
    use h3::quic::ConnectionErrorIncoming;

    match cause {
        ConnectionError::Local {
            error: LocalError::Application { code, .. },
        } => !is_recognized_h3_failure(code.value()),
        ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose { error_code }) => {
            !is_recognized_h3_failure(*error_code)
        }
        _ => cause.is_h3_no_error(),
    }
}

fn validate_h3_request(request: &Request<BoxBodySend>) -> Result<Option<u64>, AioductError> {
    if request.method() == http::Method::CONNECT {
        return Err(AioductError::Unsupported(
            "HTTP/3 CONNECT is not supported".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-3.1.2
    //# Prior to making requests for an origin whose scheme is not "https",
    //# the client MUST ensure the server is willing to serve that scheme.
    if let Some(scheme) = request.uri().scheme()
        && !scheme.as_str().eq_ignore_ascii_case("https")
    {
        return Err(AioductError::Unsupported(
            "HTTP/3 requires an HTTPS origin".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# This pseudo-header field MUST NOT be empty for "http" or "https"
    //# URIs; "http" or "https" URIs that do not contain a path component
    //# MUST include a value of / (ASCII 0x2f).  An OPTIONS request that
    //# does not include a path component includes the value * (ASCII
    //# 0x2a) for the :path pseudo-header field; see Section 7.1 of
    //# [HTTP].
    if request.uri().path() == "*" && request.method() != http::Method::OPTIONS {
        return Err(AioductError::InvalidUrl(
            "HTTP/3 asterisk-form :path is valid only for OPTIONS".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# The authority MUST NOT include the
    //# deprecated userinfo subcomponent for URIs of scheme "http" or
    //# "https".
    //
    //= references/rfc/rfc9114.txt#section-4.3.1
    //# If the :scheme pseudo-header field identifies a scheme that has a
    //# mandatory authority component (including "http" and "https"), the
    //# request MUST contain either an :authority pseudo-header field or a
    //# Host header field.  If these fields are present, they MUST NOT be
    //# empty.  If both fields are present, they MUST contain the same value.
    let mut hosts = request.headers().get_all(http::header::HOST).iter();
    match (request.uri().authority(), hosts.next()) {
        (None, None) => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 request requires an authority or Host field".to_owned(),
            ));
        }
        (Some(authority), _) if authority.as_str().contains('@') => {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority must not contain userinfo".to_owned(),
            ));
        }
        (_, Some(host)) if host.is_empty() || hosts.next().is_some() => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 Host must be a single nonempty field".to_owned(),
            ));
        }
        (None, Some(host)) if host.as_bytes().contains(&b'@') => {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority must not contain userinfo".to_owned(),
            ));
        }
        (Some(authority), Some(host)) if authority.as_str().as_bytes() != host.as_bytes() => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 authority and Host field disagree".to_owned(),
            ));
        }
        _ => {}
    }

    crate::h2_h3_field_policy::H2H3FieldPolicy::new(
        crate::h2_h3_field_policy::FieldProtocol::Http3,
        crate::h2_h3_field_policy::FieldDirection::Request,
    )
    .validate_headers(request.headers())?;

    let expected_length =
        crate::message_framing::parse_content_length(request.headers(), "HTTP/3 request")?;
    if let Some(expected) = expected_length
        && let Some(exact) = http_body::Body::size_hint(request.body()).exact()
        && exact != expected
    {
        return Err(AioductError::InvalidHeader(format!(
            "HTTP/3 request body length {exact} does not match Content-Length {expected}"
        )));
    }
    Ok(expected_length)
}

impl std::fmt::Display for H3DispatchError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "HTTP/3 {} failed: {}",
            self.operation, self.source
        )
    }
}

impl std::error::Error for H3DispatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match &self.source {
            h3::error::StreamError::ConnectionError(cause) => {
                super::lifecycle::connection_error_source(cause)
            }
            h3::error::StreamError::Undefined(source) => &**source,
            source => source,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadControl {
    Cancel,
    Detach,
}

pub(super) struct UploadControlGuard {
    sender: Option<futures_channel::oneshot::Sender<UploadControl>>,
}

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

impl Drop for UploadControlGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(UploadControl::Cancel);
        }
    }
}

enum RequestProgress {
    Response(Result<http::Response<()>, AioductError>),
    Upload(Result<(), AioductError>),
}

enum UploadCompletion {
    FinSubmitted,
    Delivered,
}

enum UploadInterruption {
    PeerStopped(H3Operation, h3::error::Code),
    Cancelled,
    Failed(AioductError),
}

impl From<AioductError> for UploadInterruption {
    fn from(error: AioductError) -> Self {
        Self::Failed(error)
    }
}

#[cfg(all(test, feature = "tokio"))]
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
    send_request::<R, _>(connection, request, url, write_timeout, lease, None, || {})
}

pub(crate) fn send_request<R, F: FnOnce() + Send + 'static>(
    connection: &mut super::H3Connection,
    mut request: Request<BoxBodySend>,
    url: Uri,
    write_timeout: Option<Duration>,
    lease: Option<std::sync::Arc<crate::pool::H3Lease>>,
    return_to: Option<super::ReturnRequest>,
    headers_sent: F,
) -> impl std::future::Future<Output = Result<Response, AioductError>> + Send + use<R, F>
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
                        return Err(h3_error(H3Operation::OpenRequest, upload.failed(error)));
                    }
                    Err(outcome) => {
                        let cause = super::lifecycle::quinn_cause(outcome);
                        upload.terminated(&cause);
                        return Err(h3_error(
                            H3Operation::OpenRequest,
                            h3::error::StreamError::ConnectionError(cause),
                        ));
                    }
                };
            headers_sent();
            let Some(request_stream) = request_streams.take(stream.id()) else {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err(AioductError::Other(
                    "HTTP/3 request stream transport state was unavailable".into(),
                ));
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
            recovery,
            lifecycle,
            request_method,
            expected_length,
        )
    });
    async move {
        let (opening, recovery, lifecycle, request_method, expected_length) = prepared?;
        let super::ownership::Opened {
            value,
            registration: handoff,
        } = recovery
            .before_dispatch(opening)
            .await?
            .map_err(|error| prefer_driver_error(error, &lifecycle))?;
        let (stream, body, request_stream, connection_owner, lease) =
            value.map_err(|error| prefer_driver_error(error, &lifecycle))?;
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
            let response = (&mut receive_response).await?;
            return receive_response.finish(response, started, R::now);
        };
        R::spawn_send(upload);
        drop(handoff);

        let progress = futures_util::future::poll_fn(|context| {
            match Pin::new(&mut result_receiver).poll(context) {
                Poll::Ready(Ok(Err(error))) if connection_is_unusable(&error) => {
                    if let Poll::Ready(response) = Pin::new(&mut receive_response).poll(context) {
                        return Poll::Ready(RequestProgress::Response(response));
                    }
                    return Poll::Ready(RequestProgress::Upload(Err(error)));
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
                        return Poll::Ready(RequestProgress::Upload(Err(h3_error(
                            H3Operation::SendData,
                            h3::error::StreamError::ConnectionError(cause),
                        ))));
                    }
                    if lifecycle.tasks.is_closing() {
                        // An upload task can be destroyed before the cancelled H3
                        // driver is polled. The receive owner above registered our
                        // waker; driver cleanup will detach it and publish the
                        // persistent outcome. Do not invent an internal failure in
                        // this scheduling gap.
                        return Poll::Pending;
                    }
                    return Poll::Ready(RequestProgress::Upload(Err(AioductError::Other(
                        Box::new(std::io::Error::other(
                            "HTTP/3 upload supervision ended without a result",
                        )),
                    ))));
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
                receive_response.finish(response?, started, R::now)
            }
            RequestProgress::Upload(Ok(())) => {
                // Keep polling the same response future. Restarting a pending read
                // can lose the wakeup that delivers the response headers.
                let response = (&mut receive_response).await?;
                receive_response.finish(response, started, R::now)
            }
            RequestProgress::Upload(Err(error)) => {
                drop(receive_response);
                Err(prefer_driver_error(error, &lifecycle))
            }
        }
    }
}

/// Consult the persisted transport cause only on the error path. Keep the
/// operation context, stream-local errors and successful response data intact.
pub(super) fn prefer_driver_error(
    mut error: AioductError,
    lifecycle: &super::lifecycle::Lifecycle,
) -> AioductError {
    if let AioductError::Other(source) = &mut error
        && let Some(dispatch) = source.downcast_mut::<H3DispatchError>()
        && dispatch.connection_is_unusable()
    {
        if let Some(cause) = lifecycle.cause() {
            dispatch.source = h3::error::StreamError::ConnectionError(cause);
        } else if let h3::error::StreamError::ConnectionError(cause) = &mut dispatch.source {
            *cause = super::lifecycle::prefer_quinn_cause(cause.clone(), &lifecycle.quinn);
        } else if matches!(&dispatch.source, h3::error::StreamError::Undefined(_))
            && let Some(cause) = super::lifecycle::failed_driver_cause(&lifecycle.quinn)
        {
            dispatch.source = h3::error::StreamError::ConnectionError(cause);
        }
    }
    error
}

#[allow(clippy::too_many_arguments)]
async fn supervise_upload<R: RuntimePoll>(
    mut stream: H3SendStream,
    body: BoxBodySend,
    expected_length: Option<u64>,
    mut request_stream: super::quinn_adapter::RequestStreamState,
    write_timeout: Option<Duration>,
    control: futures_channel::oneshot::Receiver<UploadControl>,
    result: futures_channel::oneshot::Sender<Result<(), AioductError>>,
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
                    Err(error) => Err(h3_stopped_error(error).into()),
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
                Err(h3_error(
                    operation,
                    h3::error::StreamError::RemoteTerminate { code },
                ))
            } else {
                Ok(())
            }
        }
        Err(UploadInterruption::Failed(error)) => {
            stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            Err(error)
        }
    };
    drop(stream);
    let _ = result.send(outcome);
    false
}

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
        let frame = frame?;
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
                let _trailers = frame
                    .into_trailers()
                    .map_err(|_| upload_frame_error(UploadFrameError::UnsupportedFrame))?;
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
        error => h3_error(operation, error).into(),
    })
}

fn dispatch_error(error: &AioductError) -> Option<&H3DispatchError> {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        if let Some(dispatch) = error.downcast_ref::<H3DispatchError>() {
            return Some(dispatch);
        }
        source = error.source();
    }
    None
}

pub(crate) fn replay_evidence(error: &AioductError) -> Option<H3ReplayEvidence> {
    dispatch_error(error).map(H3DispatchError::replay_evidence)
}

pub(crate) fn is_endpoint_failure(error: &AioductError) -> bool {
    dispatch_error(error).is_some_and(H3DispatchError::is_endpoint_failure)
}

pub(crate) fn connection_is_unusable(error: &AioductError) -> bool {
    dispatch_error(error).is_some_and(H3DispatchError::connection_is_unusable)
}

// A driver can publish a more precise cause after the opening returned its
// body. Apply the version-fallback and driver-error policy to that final cause.
pub(crate) fn allows_returned_request(error: &AioductError) -> bool {
    dispatch_error(error).is_some_and(|error| {
        matches!(error.operation, H3Operation::OpenRequest)
            && super::request_open::eligible_opening_error(&error.source)
    })
}

pub(super) fn h3_error(operation: H3Operation, error: h3::error::StreamError) -> AioductError {
    AioductError::Other(Box::new(H3DispatchError {
        operation,
        source: error,
    }))
}

fn h3_stopped_error(error: quinn::StoppedError) -> AioductError {
    h3_error(
        H3Operation::SendData,
        h3::error::StreamError::Undefined(Box::new(quinn::WriteError::from(error))),
    )
}

fn upload_frame_error(error: UploadFrameError) -> AioductError {
    AioductError::Other(Box::new(error))
}

#[cfg(test)]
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
    fn helper_errors_preserve_their_sources() {
        let error = h3_error(
            H3Operation::ReceiveResponse,
            h3::error::StreamError::RemoteClosing,
        );
        let AioductError::Other(source) = error else {
            panic!("h3 errors must retain their concrete source");
        };
        let dispatch = source
            .downcast_ref::<H3DispatchError>()
            .expect("h3 errors must retain dispatch context");
        assert_eq!(dispatch.operation, H3Operation::ReceiveResponse);
        assert!(matches!(
            &dispatch.source,
            h3::error::StreamError::RemoteClosing
        ));

        let error = upload_frame_error(UploadFrameError::UnsupportedFrame);
        let AioductError::Other(source) = error else {
            panic!("unsupported frames must retain their concrete source");
        };
        assert_eq!(
            source.to_string(),
            "HTTP/3 request body emitted an unsupported frame"
        );
    }

    #[test]
    fn goaway_is_ambiguous_without_a_validated_stream_boundary() {
        for operation in [H3Operation::OpenRequest, H3Operation::ReceiveResponse] {
            let error = H3DispatchError {
                operation,
                source: h3::error::StreamError::RemoteClosing,
            };
            assert_eq!(error.replay_evidence(), H3ReplayEvidence::Ambiguous);
            assert!(error.connection_is_unusable());
            assert!(!error.is_endpoint_failure());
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
        let error = H3DispatchError {
            operation: H3Operation::ReceiveResponse,
            source: h3::error::StreamError::RemoteTerminate {
                code: h3::error::Code::H3_REQUEST_REJECTED,
            },
        };
        assert_eq!(error.replay_evidence(), H3ReplayEvidence::ProvenUnprocessed);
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
            assert!(!allows_returned_request(&error));
        }
    }

    #[test]
    fn request_scoped_failures_do_not_poison_the_endpoint() {
        for source in [
            h3::error::StreamError::RemoteClosing,
            h3::error::StreamError::RemoteTerminate {
                code: h3::error::Code::H3_REQUEST_REJECTED,
            },
        ] {
            let error = H3DispatchError {
                operation: H3Operation::ReceiveResponse,
                source,
            };
            assert!(!error.is_endpoint_failure());
            assert_eq!(
                error.connection_is_unusable(),
                matches!(error.source, h3::error::StreamError::RemoteClosing)
            );
        }
    }

    #[test]
    fn idle_timeout_allows_an_intact_return_only_while_opening() {
        for operation in [H3Operation::OpenRequest, H3Operation::ReceiveResponse] {
            let error = h3_error(
                operation,
                h3::error::StreamError::ConnectionError(h3::error::ConnectionError::Timeout),
            );
            assert!(is_endpoint_failure(&error));
            assert!(connection_is_unusable(&error));
            assert_eq!(replay_evidence(&error), Some(H3ReplayEvidence::Ambiguous));
            assert_eq!(
                allows_returned_request(&error),
                operation == H3Operation::OpenRequest
            );
        }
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
            assert_eq!(stopped.root_cause().downcast_ref(), Some(&cause));
            let read = h3_error(
                H3Operation::ReceiveData,
                StreamError::Undefined(Box::new(quinn::ReadError::ConnectionLost(cause.clone()))),
            );
            let normalized = h3_error(
                H3Operation::ReceiveResponse,
                StreamError::ConnectionError(super::super::lifecycle::transport_cause(cause)),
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
            let remote = ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose {
                error_code: code,
            });
            assert_eq!(
                is_h3_no_error_equivalent(&remote),
                expected,
                "remote code {code:#x}"
            );
            let local = ConnectionError::Local {
                error: h3::error::internal_error::InternalConnectionError::new(
                    h3::error::Code::from(code),
                    "test".into(),
                )
                .into(),
            };
            assert_eq!(
                is_h3_no_error_equivalent(&local),
                expected,
                "local code {code:#x}"
            );
        }
        assert!(!is_h3_no_error_equivalent(&ConnectionError::Timeout));
    }
}
