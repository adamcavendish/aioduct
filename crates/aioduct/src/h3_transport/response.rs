//! Detachable response owners. Receipts may outlive their transport owners.

use std::collections::{HashMap, VecDeque};
#[cfg(all(feature = "http3", feature = "rustls"))]
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http_body::{Body, Frame};

#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_proto::error::H3ErrorCode;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::h3_proto::stream::ResponseEvent;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::response::Response;
use crate::{AioductError, HttpProtocolError};

#[cfg(all(feature = "http3", feature = "rustls"))]
use super::connection::H3RequestRecvStream;
use super::request::{H3Operation, h3_protocol_error};
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::request::{UploadControlGuard, prefer_driver_error};

type Cause = HttpProtocolError;
type FrameResult = Poll<Option<Result<Frame<Bytes>, AioductError>>>;

#[derive(Clone, Default)]
pub(super) struct ResponseOwners(Arc<Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    next_id: u64,
    cause: Option<Cause>,
    owners: HashMap<u64, Weak<dyn Revoke>>,
}

trait Revoke: Send + Sync {
    fn revoke(&self, cause: Cause);
}

impl ResponseOwners {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn active(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .len()
    }

    pub(super) fn register<B>(&self, body: B) -> ResponseBody<B>
    where
        B: Body<Data = Bytes, Error = AioductError> + Unpin + Send + 'static,
    {
        let record = Arc::new(Record(Mutex::new(State {
            owner: Some(Owner {
                body: Some(body),
                registration: None,
            }),
            frames: VecDeque::new(),
            error: None,
            finished: false,
            cause: None,
            reader: None,
        })));
        let cause = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let id = loop {
                let id = registry.next_id;
                registry.next_id = id.wrapping_add(1);
                if !registry.owners.contains_key(&id) {
                    break id;
                }
            };
            if let Some(owner) = record
                .0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .owner
                .as_mut()
            {
                // Even a late handoff remains registered while its destructor
                // runs. Admission/parent ownership must separately prevent
                // creating new owners after the full connection join.
                owner.registration = Some(Registration {
                    registry: self.clone(),
                    id,
                });
            }
            let erased: Arc<dyn Revoke> = record.clone();
            registry.owners.insert(id, Arc::downgrade(&erased));
            registry.cause.clone()
        };
        if let Some(cause) = cause {
            record.revoke(cause);
        }
        ResponseBody(record)
    }

    /// QUIC must already be terminal: draining ready frames must not grant
    /// credit to an unbounded stream of new network data.
    pub(super) fn close(&self, cause: Cause) {
        let (owners, cause) = {
            let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let cause = registry.cause.get_or_insert(cause).clone();
            // Keep retrying still-owned records on duplicate close. In
            // particular, unwinding one snapshot must not strand its siblings.
            (
                registry
                    .owners
                    .values()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>(),
                cause,
            )
        };
        for owner in owners {
            owner.revoke(cause.clone());
        }
    }
}

struct Registration {
    registry: ResponseOwners,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owners
            .remove(&self.id);
    }
}

struct Owner<B> {
    body: Option<B>,
    registration: Option<Registration>,
}

impl<B> Drop for Owner<B> {
    fn drop(&mut self) {
        // A removed body is still charged while its destructor runs.
        drop(self.body.take());
        drop(self.registration.take());
    }
}

struct State<B> {
    // None can also mean an in-progress poll or destructor, not disposal.
    owner: Option<Owner<B>>,
    frames: VecDeque<Frame<Bytes>>,
    error: Option<AioductError>,
    finished: bool,
    cause: Option<Cause>,
    reader: Option<Waker>,
}

struct Record<B>(Mutex<State<B>>);

/// An unwinding poll must not leave a retained result wrapper pending forever.
/// This publishes a result only; `Owner` still acknowledges disposal separately,
/// after destroying the body. No arbitrary poll/destructor runs under our lock.
struct PollGuard<'a, B> {
    record: &'a Record<B>,
    armed: bool,
}

impl<B> Drop for PollGuard<'_, B> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let reader = {
            let mut state = self.record.0.lock().unwrap_or_else(|e| e.into_inner());
            if !state.finished {
                state.error = Some(match state.cause.clone() {
                    Some(cause) => closed_error(cause),
                    None => AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                        code: None,
                        message: "HTTP/3 response polling was interrupted".to_owned(),
                    }),
                });
                state.finished = true;
            }
            state.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl<B> Record<B>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin,
{
    fn snapshot(&self, mut owner: Owner<B>, cause: Cause) {
        let mut guard = PollGuard {
            record: self,
            armed: true,
        };
        let mut frames = VecDeque::new();
        let mut error = None;
        if let Some(body) = owner.body.as_mut() {
            let mut cx = Context::from_waker(Waker::noop());
            loop {
                match Pin::new(&mut *body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(frame))) => frames.push_back(frame),
                    Poll::Ready(None) => break,
                    Poll::Ready(Some(Err(e))) => {
                        error = Some(if should_replace_with_cause(&e, &cause) {
                            closed_error(cause.clone())
                        } else {
                            e
                        });
                        break;
                    }
                    Poll::Pending => {
                        error = Some(closed_error(cause));
                        break;
                    }
                }
            }
        }
        let wake = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if !state.finished {
                state.frames.append(&mut frames);
                state.error = error.take();
                state.finished = true;
            }
            state.reader.take()
        };
        guard.armed = false;
        drop(owner);
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

impl<B> Revoke for Record<B>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin + Send,
{
    fn revoke(&self, cause: Cause) {
        let owner = {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if state.finished {
                return;
            }
            state.cause.get_or_insert_with(|| cause.clone());
            state.owner.take()
        };
        if let Some(owner) = owner {
            self.snapshot(owner, cause);
        }
        // An active poll owns the missing body and will perform the snapshot.
    }
}

pub(super) struct ResponseBody<B>(Arc<Record<B>>);

impl<B> Drop for ResponseBody<B> {
    fn drop(&mut self) {
        let (owner, frames, error, reader) = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            state.finished = true;
            (
                state.owner.take(),
                std::mem::take(&mut state.frames),
                state.error.take(),
                state.reader.take(),
            )
        };
        drop((owner, frames, error, reader));
    }
}

impl<B> Body for ResponseBody<B>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin,
{
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> FrameResult {
        self.get_mut()
            .poll_with(cx, |body, cx| Pin::new(body).poll_frame(cx))
    }
}

impl<B> ResponseBody<B>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin,
{
    fn poll_with(
        &mut self,
        cx: &mut Context<'_>,
        poll_body: impl FnOnce(&mut B, &mut Context<'_>) -> FrameResult,
    ) -> FrameResult {
        let reader = cx.waker().clone();
        let (owner, old_reader) = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(frame) = state.frames.pop_front() {
                return Poll::Ready(Some(Ok(frame)));
            }
            if let Some(error) = state.error.take() {
                return Poll::Ready(Some(Err(error)));
            }
            if state.finished {
                return Poll::Ready(None);
            }
            (state.owner.take(), state.reader.replace(reader))
        };
        drop(old_reader);
        let Some(mut owner) = owner else {
            return Poll::Pending;
        };
        let mut guard = PollGuard {
            record: &self.0,
            armed: true,
        };
        let result = match owner.body.as_mut() {
            Some(body) => poll_body(body, cx),
            None => Poll::Ready(None),
        };
        let terminal = matches!(result, Poll::Ready(None | Some(Err(_))));
        let (cause, reader) = {
            let mut state = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
            if terminal {
                state.finished = true;
                (state.cause.clone(), state.reader.take())
            } else if let Some(cause) = state.cause.clone() {
                (Some(cause), None)
            } else {
                state.owner = Some(owner);
                guard.armed = false;
                let reader = if result.is_ready() {
                    state.reader.take()
                } else {
                    None
                };
                drop(state);
                drop(reader);
                return result;
            }
        };
        guard.armed = false;
        drop(reader);
        if terminal {
            drop(owner);
            if let (Poll::Ready(Some(Err(error))), Some(cause)) = (&result, cause)
                && should_replace_with_cause(error, &cause)
            {
                return Poll::Ready(Some(Err(closed_error(cause))));
            }
        } else if let Some(cause) = cause {
            self.0.snapshot(owner, cause);
        } else {
            drop(owner);
        }
        result
    }
}

fn should_replace_with_cause(error: &AioductError, cause: &Cause) -> bool {
    error.http_protocol().is_some_and(|proto| {
        proto.is_h3_connection_unusable()
            && super::request::should_replace_with_driver_cause(proto, cause)
    })
}

pub(super) fn closed_error(cause: Cause) -> AioductError {
    h3_protocol_error(H3Operation::ReceiveData, cause)
}

#[cfg(all(feature = "http3", feature = "rustls"))]
struct ReceiveBody {
    lifecycle: Arc<super::lifecycle::Lifecycle>,
    stream: H3RequestRecvStream,
    response: Option<futures_channel::oneshot::Sender<Result<http::Response<()>, AioductError>>>,
    saw_interim: Arc<std::sync::atomic::AtomicBool>,
    upload: Option<UploadControlGuard>,
    complete: bool,
    // Keep the connection sender alive while a response body is still streaming
    // after the pool cache entry and upload task have finished.
    _connection_owner: super::ownership::Sender,
    lease: Option<Arc<crate::pool::H3Lease>>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Body for ReceiveBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> FrameResult {
        let this = self.get_mut();
        if !futures_util::ready!(this.poll_headers(cx)) {
            return Poll::Ready(None);
        }
        match this.stream.poll_next_event(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(ResponseEvent::Data(bytes)))) => {
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Poll::Ready(Ok(Some(ResponseEvent::Trailers(_)))) => {
                this.stream.stop_sending(H3ErrorCode::H3_REQUEST_CANCELLED);
                this.complete = true;
                Poll::Ready(Some(Err(AioductError::Unsupported(
                    "HTTP/3 response trailers are not supported by aioduct".to_owned(),
                ))))
            }
            Poll::Ready(Ok(Some(ResponseEvent::Interim(_) | ResponseEvent::Head(_)))) => {
                this.complete = true;
                Poll::Ready(Some(Err(prefer_driver_error(
                    H3Operation::ReceiveData,
                    AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                        code: None,
                        message: "unexpected HTTP/3 response head after final headers".to_owned(),
                    }),
                    &this.lifecycle,
                ))))
            }
            Poll::Ready(Ok(None)) => {
                this.complete = true;
                if let Some(lease) = &this.lease {
                    lease.response_finished();
                }
                if let Some(upload) = this.upload.as_mut() {
                    upload.detach();
                }
                Poll::Ready(None)
            }
            Poll::Ready(Err(error)) => {
                this.complete = true;
                Poll::Ready(Some(Err(prefer_driver_error(
                    H3Operation::ReceiveData,
                    error,
                    &this.lifecycle,
                ))))
            }
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl ReceiveBody {
    fn poll_headers(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.response.is_none() {
            return Poll::Ready(!self.complete);
        }
        //= references/rfc/rfc9114.txt#section-4.1
        //# A response MAY consist of multiple messages when and only when one or
        //# more interim responses (1xx; see Section 15.2 of [HTTP]) precede a
        //# final response to the same request.  Interim responses do not contain
        //# content or trailer sections.
        loop {
            match futures_util::ready!(self.stream.poll_next_event(cx)) {
                Ok(Some(ResponseEvent::Interim(_))) => {
                    self.saw_interim
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                Ok(Some(ResponseEvent::Head(head))) => {
                    if let Some(sender) = self.response.take() {
                        let _ = sender.send(Ok(head));
                    }
                    return Poll::Ready(true);
                }
                Ok(Some(ResponseEvent::Data(_) | ResponseEvent::Trailers(_))) => {
                    self.complete = true;
                    if let Some(sender) = self.response.take() {
                        let _ = sender.send(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 response emitted body before final headers"
                                    .to_owned(),
                            }),
                            &self.lifecycle,
                        )));
                    }
                    return Poll::Ready(false);
                }
                Ok(None) => {
                    self.complete = true;
                    if let Some(sender) = self.response.take() {
                        let _ = sender.send(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                                code: None,
                                message: "HTTP/3 response stream ended before final headers"
                                    .to_owned(),
                            }),
                            &self.lifecycle,
                        )));
                    }
                    return Poll::Ready(false);
                }
                Err(error) => {
                    self.complete = true;
                    if let Some(sender) = self.response.take() {
                        let _ = sender.send(Err(prefer_driver_error(
                            H3Operation::ReceiveResponse,
                            error,
                            &self.lifecycle,
                        )));
                    }
                    return Poll::Ready(false);
                }
            }
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for ReceiveBody {
    fn drop(&mut self) {
        if !self.complete {
            self.stream.stop_sending(H3ErrorCode::H3_REQUEST_CANCELLED);
        }
    }
}

/// The header wait and the returned body share one revocable receive owner.
/// A caller that stops polling before headers must not keep the stream alive.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct Receiving {
    body: Option<ResponseBody<ReceiveBody>>,
    headers: futures_channel::oneshot::Receiver<Result<http::Response<()>, AioductError>>,
    url: http::Uri,
    saw_interim: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Receiving {
    pub(super) fn new(
        stream: H3RequestRecvStream,
        url: http::Uri,
        upload: UploadControlGuard,
        lifecycle: &Arc<super::lifecycle::Lifecycle>,
        connection_owner: super::ownership::Sender,
        lease: Option<Arc<crate::pool::H3Lease>>,
    ) -> Self {
        let (response, headers) = futures_channel::oneshot::channel();
        let saw_interim = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let body = lifecycle.responses.register(ReceiveBody {
            lifecycle: lifecycle.clone(),
            stream,
            response: Some(response),
            saw_interim: Arc::clone(&saw_interim),
            upload: Some(upload),
            complete: false,
            _connection_owner: connection_owner,
            lease,
        });
        Self {
            body: Some(body),
            headers,
            url,
            saw_interim,
        }
    }

    pub(super) fn saw_interim(&self) -> bool {
        self.saw_interim.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn finish(
        &mut self,
        response: http::Response<()>,
        started: Option<std::time::Instant>,
        now: fn() -> std::time::Instant,
    ) -> Result<Response, AioductError> {
        let Some(body) = self.body.take() else {
            return Err(AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                code: None,
                message: "HTTP/3 response already consumed".to_owned(),
            }));
        };
        let (parts, ()) = response.into_parts();
        let mut response = Response::from_boxed(
            http::Response::from_parts(parts, crate::body::box_send_body(body)),
            self.url.clone(),
        );
        crate::alt_svc::RequestTime::record(started, now, &mut response);
        Ok(response)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Future for Receiving {
    type Output = Result<http::Response<()>, AioductError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let headers = match Pin::new(&mut self.headers).poll(cx) {
            Poll::Ready(result) => result,
            Poll::Pending => {
                if let Some(body) = self.body.as_mut() {
                    // Drive headers through the same owner used during close.
                    // Ordinary header waits do not read DATA ahead of the
                    // caller. A concurrent close snapshot can already have
                    // saved data/errors; keep those ahead of the remaining body.
                    let result = body.poll_with(cx, |body, cx| match body.poll_headers(cx) {
                        Poll::Ready(false) => Poll::Ready(None),
                        _ => Poll::Pending,
                    });
                    let mut state = body.0.0.lock().unwrap_or_else(|e| e.into_inner());
                    match result {
                        Poll::Ready(Some(Ok(frame))) => state.frames.push_front(frame),
                        Poll::Ready(Some(Err(error))) => state.error = Some(error),
                        _ => {}
                    }
                }
                futures_util::ready!(Pin::new(&mut self.headers).poll(cx))
            }
        };
        let Some(body) = self.body.take() else {
            return Poll::Ready(Err(AioductError::HttpProtocol(
                HttpProtocolError::Http3Stream {
                    code: None,
                    message: "HTTP/3 response already consumed".to_owned(),
                },
            )));
        };
        let response = match headers {
            Ok(result) => result,
            Err(_) => {
                let mut state = body.0.0.lock().unwrap_or_else(|e| e.into_inner());
                Err(state.error.take().unwrap_or_else(|| {
                    h3_protocol_error(
                        H3Operation::ReceiveResponse,
                        state
                            .cause
                            .clone()
                            .unwrap_or_else(super::lifecycle::driver_lost),
                    )
                }))
            }
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                let cause = body
                    .0
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cause
                    .clone();
                return Poll::Ready(Err(match cause {
                    Some(cause) if should_replace_with_cause(&error, &cause) => {
                        h3_protocol_error(H3Operation::ReceiveResponse, cause)
                    }
                    _ => error,
                }));
            }
        };
        self.body = Some(body);
        Poll::Ready(Ok(response))
    }
}

#[cfg(all(test, feature = "http3", feature = "rustls"))]
mod tests;
