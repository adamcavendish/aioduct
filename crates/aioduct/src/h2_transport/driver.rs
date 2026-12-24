//! Single-task, zero-`unsafe`, runtime-agnostic HTTP/2 connection driver.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Buf, Bytes};
use futures_channel::oneshot;
use http_body::Body;
use hyper::rt::{Read, ReadBuf, Write};

use crate::error::{AioductError, HttpProtocolError};
use crate::h2_proto::client::{
    ClientConnection, ClientEvent, ConnectionFault, OpenStreamRejection, PrefaceState,
};
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::{LocalSettings, PeerConnectProtocolState};
use crate::pool::connection::ConnectionMetrics;
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::SleepUntil;

use super::body::H2RecvBody;
use super::error::{
    H2ReplayEvidence, IntoH2BodyError, connection_closed_error, isolate_upload_error,
    map_connection_fault, map_io_error, map_stream_fault, remote_goaway_error,
};
use super::state::{
    ControlCommand, DriverExit, H2Control, H2OpenedResponse, H2SubmitQueue, RemoteGoAwayInfo,
    StreamChannel, StreamSubmitFailure, SubmittedRequest,
};
use super::upgrade::H2UpgradeIo;

/// Maximum consecutive internal passes inside one `H2Driver::poll` invocation
/// before cooperatively re-waking the executor so sibling tasks are never starved.
const MAX_DRIVER_PASSES: usize = 32;

/// Clock and timer interface abstracting `RuntimeCompletion` and custom
/// drivers (such as DoH's `DnsTransport`) without runtime-specific branching.
pub(crate) trait H2Clock {
    type Sleep: Future<Output = ()> + Unpin;

    fn now() -> Instant;
    fn sleep_until(deadline: Instant) -> Self::Sleep;
}

/// [`H2Clock`] backed by any [`RuntimeCompletion`] runtime.
pub(crate) struct RuntimeH2Clock<R>(PhantomData<fn() -> R>);

impl<R: RuntimeCompletion> H2Clock for RuntimeH2Clock<R> {
    type Sleep = Pin<Box<SleepUntil<R>>>;

    #[inline]
    fn now() -> Instant {
        R::now()
    }

    #[inline]
    fn sleep_until(deadline: Instant) -> Self::Sleep {
        Box::pin(SleepUntil::<R>::new(deadline))
    }
}

/// [`H2Clock`] backed by `std::time::Instant::now` with no keep-alive timer
/// (used by DoH and synchronous mocks where `keep_alive_interval` is `None`).
#[cfg(any(feature = "doh", test, feature = "__fuzz"))]
pub(crate) struct WallH2Clock;

#[cfg(any(feature = "doh", test, feature = "__fuzz"))]
impl H2Clock for WallH2Clock {
    type Sleep = std::future::Pending<()>;

    #[inline]
    fn now() -> Instant {
        Instant::now()
    }

    #[inline]
    fn sleep_until(_deadline: Instant) -> Self::Sleep {
        std::future::pending()
    }
}

struct ActiveUpload<B: Body> {
    body: Option<B>,
    /// Retained empty handle to the last `B::Data` chunk (e.g. `UploadData`
    /// carrying `Arc<Exchange>`) kept alive until the stream's local side has
    /// been fully written out to the underlying socket.
    retained_data: Option<B::Data>,
    /// Monotonic `proto.outgoing_watermark()` recorded once `body` finished and
    /// `proto` closed the local stream side; `retained_data` is released once
    /// `proto.bytes_written_out()` reaches this watermark.
    flush_watermark: Option<u64>,
}

struct ActiveStream<B: Body> {
    responder: Option<oneshot::Sender<Result<H2OpenedResponse, StreamSubmitFailure<B>>>>,
    channel: Option<Arc<StreamChannel>>,
    upload: Option<ActiveUpload<B>>,
    is_tunnel: bool,
}

/// Single-task HTTP/2 connection driver owning the Sans-IO protocol machine and
/// underlying transport stream directly (zero helper tasks, zero `unsafe`).
pub(crate) struct H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    proto: ClientConnection,
    io: S,
    control: Arc<H2Control>,
    submit_queue: Arc<H2SubmitQueue<B>>,
    pending_open: VecDeque<SubmittedRequest<B>>,
    streams: HashMap<u32, ActiveStream<B>>,
    read_buf: Box<[u8; 16_384]>,
    cmd_scratch: Vec<ControlCommand>,
    upload_ids_scratch: Vec<u32>,
    keep_alive_sleep: Option<(Instant, C::Sleep)>,
    pending_preface_valid: Option<Instant>,
    pending_invalid_connect_protocol: bool,
    transport_error: Option<(AioductError, Instant)>,
    eof_at: Option<Instant>,
    last_proto_at: Option<Instant>,
    protocol_terminal: Option<Option<ConnectionFault>>,
    write_failed: bool,
    needs_flush: bool,
    read_ended: bool,
    finished: bool,
    _clock: PhantomData<fn() -> C>,
}

impl<C, S, B> Unpin for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
}

impl<C, S, B> H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    pub(crate) fn new(
        local: LocalSettings,
        io: S,
        control: Arc<H2Control>,
        submit_queue: Arc<H2SubmitQueue<B>>,
    ) -> Self {
        let now = C::now();
        let proto = ClientConnection::new(local, now);
        Self {
            proto,
            io,
            control,
            submit_queue,
            pending_open: VecDeque::new(),
            streams: HashMap::new(),
            read_buf: Box::new([0u8; 16_384]),
            cmd_scratch: Vec::with_capacity(16),
            upload_ids_scratch: Vec::with_capacity(8),
            keep_alive_sleep: None,
            pending_preface_valid: None,
            pending_invalid_connect_protocol: false,
            transport_error: None,
            eof_at: None,
            last_proto_at: None,
            protocol_terminal: None,
            write_failed: false,
            needs_flush: false,
            read_ended: false,
            finished: false,
            _clock: PhantomData,
        }
    }

    fn transport_error(&self) -> Option<&AioductError> {
        self.transport_error.as_ref().map(|(err, _)| err)
    }

    fn transport_error_at(&self) -> Option<Instant> {
        self.transport_error.as_ref().map(|(_, at)| *at)
    }

    /// Attach connection lifecycle metrics before spawning the driver task.
    pub(crate) fn set_metrics(&mut self, metrics: Arc<ConnectionMetrics>) {
        self.control.attach_metrics(metrics);
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn pending_open_count(&self) -> usize {
        self.pending_open.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn queued_submit_count(&self) -> usize {
        self.submit_queue.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_keep_alive_timer(&self) -> bool {
        self.keep_alive_sleep.is_some()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn is_finished(&self) -> bool {
        self.finished
    }

    /// Write the initial client HTTP/2 preface and `SETTINGS` frame onto the
    /// transport socket, surfacing immediate socket write failures (such as a
    /// closed peer) while leaving buffered TLS flush errors to the driver task.
    pub(crate) async fn flush_initial_preface(&mut self) -> Result<(), AioductError> {
        std::future::poll_fn(|cx| {
            while !self.write_failed && !self.proto.outgoing_bytes().is_empty() {
                match Pin::new(&mut self.io).poll_write(cx, self.proto.outgoing_bytes()) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(0)) => {
                        let io_err = io::Error::new(
                            io::ErrorKind::WriteZero,
                            "HTTP/2 socket write returned 0 bytes",
                        );
                        self.on_write_error(&io_err);
                        break;
                    }
                    Poll::Ready(Ok(n)) => {
                        self.proto.advance_outgoing(n);
                        self.needs_flush = true;
                    }
                    Poll::Ready(Err(io_err)) => {
                        self.on_write_error(&io_err);
                        break;
                    }
                }
            }
            if self.write_failed {
                let err = self
                    .transport_error()
                    .cloned()
                    .unwrap_or_else(connection_closed_error);
                self.finish_driver(DriverExit::Cancelled);
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    fn make_submit_failure(
        error: AioductError,
        request: http::Request<B>,
        recover_on_pre_submit: bool,
    ) -> StreamSubmitFailure<B> {
        if recover_on_pre_submit {
            StreamSubmitFailure::Recovered {
                error,
                request: Box::new(request),
            }
        } else if error
            .http_protocol()
            .is_some_and(HttpProtocolError::is_remote_h2_goaway)
        {
            StreamSubmitFailure::ProvenUnprocessed(error)
        } else {
            StreamSubmitFailure::Failed(error)
        }
    }

    fn reject_unsent_requests(&mut self, error: &AioductError) {
        let queued = self.submit_queue.close_and_drain(error.clone());
        let pending: Vec<_> = self.pending_open.drain(..).collect();
        for submitted in pending.into_iter().chain(queued) {
            let failure = Self::make_submit_failure(
                error.clone(),
                submitted.request,
                submitted.recover_on_pre_submit,
            );
            let _ = submitted.responder.send(Err(failure));
        }
    }

    fn process_commands(&mut self, cx: &mut Context<'_>) -> bool {
        self.cmd_scratch.clear();
        self.control
            .drain_commands(&mut self.cmd_scratch, cx.waker());
        if self.cmd_scratch.is_empty() {
            return false;
        }
        let now = C::now();
        let mut commands = mem::take(&mut self.cmd_scratch);
        for cmd in commands.drain(..) {
            match cmd {
                ControlCommand::ReleaseRecvCapacity { stream_id, bytes } => {
                    self.proto.release_recv_capacity(stream_id, bytes);
                }
                ControlCommand::TunnelWrite {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    let len = data.len();
                    self.proto.send_data(stream_id, data, end_stream);
                    let buffered = self.proto.stream_send_buffered(stream_id);
                    let mut remove_closed_tunnel = false;
                    if let Some(stream) = self.streams.get(&stream_id)
                        && let Some(channel) = &stream.channel
                    {
                        channel.on_driver_took_tunnel_write(len, buffered);
                        if stream.is_tunnel
                            && channel.is_remote_closed()
                            && self.proto.is_local_closed(stream_id)
                            && buffered == 0
                        {
                            remove_closed_tunnel = true;
                        }
                    }
                    if remove_closed_tunnel {
                        self.streams.remove(&stream_id);
                    }
                }
                ControlCommand::ResetStream { stream_id, reason } => {
                    self.proto.reset_stream(stream_id, reason, now);
                }
                ControlCommand::GracefulShutdown => {
                    self.proto.begin_graceful_shutdown();
                    let err = connection_closed_error();
                    self.reject_unsent_requests(&err);
                }
            }
        }
        self.cmd_scratch = commands;
        true
    }

    fn open_submitted_requests(&mut self) -> bool {
        self.submit_queue.drain_into(&mut self.pending_open);
        if self.pending_open.is_empty() {
            return false;
        }
        let mut progressed = false;
        while let Some(submitted) = self.pending_open.pop_front() {
            if submitted.responder.is_canceled() {
                progressed = true;
                continue;
            }

            let is_connect = submitted.request.method() == http::Method::CONNECT;
            let end_stream = !is_connect && submitted.request.body().is_end_stream();
            let exact_body_len = (!is_connect)
                .then(|| submitted.request.body().size_hint().exact())
                .flatten();

            let SubmittedRequest {
                request,
                responder,
                stream_id_slot,
                recover_on_pre_submit,
            } = submitted;
            let (parts, body) = request.into_parts();
            let head = http::Request::from_parts(parts, ());

            match self.proto.open_stream(&head, end_stream, exact_body_len) {
                Ok(stream_id) => {
                    // Publish stream_id BEFORE checking responder cancellation
                    // (paired with `drop(rx)` -> `load(SeqCst)` in
                    // `PendingH2Response::drop`) so a concurrent drop can never
                    // leave an uncancelled stream on the wire.
                    stream_id_slot.store(stream_id, std::sync::atomic::Ordering::SeqCst);
                    if responder.is_canceled() {
                        self.proto.reset_stream(stream_id, Reason::Cancel, C::now());
                    } else {
                        let upload = (!is_connect && !end_stream).then_some(ActiveUpload {
                            body: Some(body),
                            retained_data: None,
                            flush_watermark: None,
                        });
                        self.streams.insert(
                            stream_id,
                            ActiveStream {
                                responder: Some(responder),
                                channel: None,
                                upload,
                                is_tunnel: false,
                            },
                        );
                    }
                    if !self.proto.is_accepting_streams() {
                        let err = connection_closed_error();
                        self.control
                            .mark_transport_closing(Some(err.clone()), C::now());
                        self.reject_unsent_requests(&err);
                    }
                    progressed = true;
                }
                Err(OpenStreamRejection::ConcurrencyLimit) => {
                    let (parts, ()) = head.into_parts();
                    self.pending_open.push_front(SubmittedRequest {
                        request: http::Request::from_parts(parts, body),
                        responder,
                        stream_id_slot,
                        recover_on_pre_submit,
                    });
                    break;
                }
                Err(OpenStreamRejection::AdmissionClosed) => {
                    let (parts, ()) = head.into_parts();
                    let err = self.control.rejection_error();
                    let failure = Self::make_submit_failure(
                        err,
                        http::Request::from_parts(parts, body),
                        recover_on_pre_submit,
                    );
                    let _ = responder.send(Err(failure));
                    progressed = true;
                }
                Err(OpenStreamRejection::InvalidRequest(err)) => {
                    let _ = responder.send(Err(StreamSubmitFailure::Failed(err)));
                    progressed = true;
                }
            }
        }
        progressed
    }

    fn try_release_finished_upload(&mut self, stream_id: u32) -> bool {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let Some(upload) = stream.upload.as_mut() else {
            return false;
        };
        if upload.body.is_some()
            || !self.proto.is_local_closed(stream_id)
            || self.proto.stream_send_buffered(stream_id) != 0
        {
            return false;
        }
        let watermark = *upload
            .flush_watermark
            .get_or_insert_with(|| self.proto.outgoing_watermark());
        if !self.write_failed && self.proto.bytes_written_out() < watermark {
            return false;
        }
        stream.upload = None;
        let remove_stream = stream.responder.is_none()
            && !stream.is_tunnel
            && stream
                .channel
                .as_ref()
                .is_some_and(|ch| ch.is_remote_closed());
        if remove_stream {
            self.streams.remove(&stream_id);
        }
        true
    }

    fn poll_uploads(&mut self, cx: &mut Context<'_>) -> bool {
        if self.streams.is_empty() {
            return false;
        }
        let mut progressed = false;
        let mut stream_ids = mem::take(&mut self.upload_ids_scratch);
        stream_ids.clear();
        stream_ids.extend(
            self.streams
                .iter()
                .filter_map(|(&id, stream)| stream.upload.is_some().then_some(id)),
        );

        for &stream_id in &stream_ids {
            // Release retained upload handles once the stream's local side has
            // been fully written out to the underlying socket.
            if self.try_release_finished_upload(stream_id) {
                progressed = true;
                continue;
            }
            if self
                .streams
                .get(&stream_id)
                .is_none_or(|s| s.upload.as_ref().is_none_or(|u| u.body.is_none()))
            {
                continue;
            }

            while self.proto.can_queue_data(stream_id) {
                let poll_result = {
                    let Some(stream) = self.streams.get_mut(&stream_id) else {
                        break;
                    };
                    let Some(upload) = stream.upload.as_mut() else {
                        break;
                    };
                    let Some(body) = upload.body.as_mut() else {
                        break;
                    };
                    match Pin::new(&mut *body).poll_frame(cx) {
                        Poll::Pending => break,
                        Poll::Ready(item) => {
                            let body_done_after = body.is_end_stream();
                            (item, body_done_after)
                        }
                    }
                };

                progressed = true;
                match poll_result.0 {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(mut data) => {
                            let len = data.remaining();
                            let bytes = if len > 0 {
                                data.copy_to_bytes(len)
                            } else {
                                Bytes::new()
                            };
                            let end_stream = poll_result.1;
                            if let Some(stream) = self.streams.get_mut(&stream_id)
                                && let Some(upload) = stream.upload.as_mut()
                            {
                                upload.retained_data = Some(data);
                                if end_stream {
                                    upload.body = None;
                                }
                            }
                            if !bytes.is_empty() || end_stream {
                                self.proto.send_data(stream_id, bytes, end_stream);
                            }
                            if end_stream {
                                self.try_release_finished_upload(stream_id);
                                break;
                            }
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                if let Some(stream) = self.streams.get_mut(&stream_id)
                                    && let Some(upload) = stream.upload.as_mut()
                                {
                                    upload.body = None;
                                }
                                if let Err(err) = self.proto.send_trailers(stream_id, trailers) {
                                    self.fail_stream_from_upload_error(stream_id, err);
                                } else {
                                    self.try_release_finished_upload(stream_id);
                                }
                                break;
                            }
                        }
                    },
                    None => {
                        if let Some(stream) = self.streams.get_mut(&stream_id)
                            && let Some(upload) = stream.upload.as_mut()
                        {
                            upload.body = None;
                        }
                        self.proto.send_data(stream_id, Bytes::new(), true);
                        self.try_release_finished_upload(stream_id);
                        break;
                    }
                    Some(Err(err)) => {
                        let isolated = isolate_upload_error(err);
                        self.fail_stream_from_upload_error(stream_id, isolated);
                        break;
                    }
                }
            }
        }
        self.upload_ids_scratch = stream_ids;
        progressed
    }

    fn fail_stream_from_upload_error(&mut self, stream_id: u32, error: AioductError) {
        let now = C::now();
        self.proto.reset_stream_for_upload_error(stream_id, now);
        if let Some(mut stream) = self.streams.remove(&stream_id) {
            stream.upload = None;
            if let Some(responder) = stream.responder.take() {
                let _ = responder.send(Err(StreamSubmitFailure::Failed(error)));
            } else if let Some(channel) = stream.channel.take()
                && !channel.is_recv_end_stream()
            {
                channel.fail(error);
            }
        }
    }

    fn poll_keep_alive(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(deadline) = self.proto.next_deadline() else {
            self.keep_alive_sleep = None;
            return false;
        };
        let needs_reset = self
            .keep_alive_sleep
            .as_ref()
            .is_none_or(|(existing, _)| *existing != deadline);
        if needs_reset {
            self.keep_alive_sleep = Some((deadline, C::sleep_until(deadline)));
        }
        if let Some((_, sleep)) = self.keep_alive_sleep.as_mut()
            && Pin::new(sleep).poll(cx).is_ready()
        {
            self.keep_alive_sleep = None;
            let now = C::now();
            self.last_proto_at = Some(now);
            self.proto.handle_timeout(now);
            return true;
        }
        false
    }

    fn poll_write_outgoing(&mut self, cx: &mut Context<'_>) -> bool {
        if self.write_failed || (!self.proto.has_outgoing_bytes() && !self.needs_flush) {
            return false;
        }
        let mut progressed = false;
        while !self.proto.outgoing_bytes().is_empty() {
            let poll = Pin::new(&mut self.io).poll_write(cx, self.proto.outgoing_bytes());
            match poll {
                Poll::Pending => break,
                Poll::Ready(Ok(0)) => {
                    let io_err = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP/2 socket write returned 0 bytes",
                    );
                    self.on_write_error(&io_err);
                    return true;
                }
                Poll::Ready(Ok(n)) => {
                    self.proto.advance_outgoing(n);
                    self.needs_flush = true;
                    progressed = true;
                }
                Poll::Ready(Err(io_err)) => {
                    self.on_write_error(&io_err);
                    return true;
                }
            }
        }
        if self.needs_flush && !self.write_failed && !self.proto.has_outgoing_bytes() {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    progressed = true;
                }
                Poll::Ready(Err(io_err)) => {
                    self.needs_flush = false;
                    self.on_write_error(&io_err);
                    return true;
                }
            }
        }
        progressed
    }

    fn record_io_error(&mut self, io_err: &io::Error) {
        let observed_at = C::now();
        let err = map_io_error(io_err);
        if self.transport_error.is_none() {
            self.transport_error = Some((err.clone(), observed_at));
        }
        self.control
            .mark_transport_closing(Some(err.clone()), observed_at);
        self.reject_unsent_requests(&err);
    }

    fn on_write_error(&mut self, io_err: &io::Error) {
        self.write_failed = true;
        self.record_io_error(io_err);
    }

    fn poll_read_incoming(&mut self, cx: &mut Context<'_>) -> bool {
        if self.read_ended || self.proto.is_terminated() {
            return false;
        }
        let mut read_buf = ReadBuf::new(&mut *self.read_buf);
        match Pin::new(&mut self.io).poll_read(cx, read_buf.unfilled()) {
            Poll::Pending => false,
            Poll::Ready(Ok(())) => {
                let now = C::now();
                self.last_proto_at = Some(now);
                let filled = read_buf.filled();
                if filled.is_empty() {
                    self.read_ended = true;
                    if self.eof_at.is_none() {
                        self.eof_at = Some(now);
                    }
                    self.proto.feed_eof(now);
                } else {
                    self.proto.feed_bytes(filled, now);
                }
                true
            }
            Poll::Ready(Err(io_err)) => {
                self.read_ended = true;
                self.record_io_error(&io_err);
                true
            }
        }
    }

    fn drain_proto_events(&mut self) -> bool {
        let mut progressed = false;
        while let Some(event) = self.proto.poll_event() {
            progressed = true;
            match event {
                ClientEvent::PrefaceConfirmed { observed_at } => {
                    // Defer publishing `PrefaceState::Valid` until immediately
                    // readable frames and the post-read `SETTINGS ACK` write
                    // attempt have been processed without fatal error.
                    self.pending_preface_valid = Some(observed_at);
                }
                ClientEvent::ConnectProtocolChanged(state) => {
                    if state == PeerConnectProtocolState::Invalid {
                        // Defer until `ConnectionTerminated` so `connect_protocol`,
                        // `preface`, `terminal_error`, `terminal_error_at`, and
                        // `admission` transition atomically under one lock.
                        self.pending_invalid_connect_protocol = true;
                    } else {
                        self.control.set_connect_protocol(state);
                    }
                }
                ClientEvent::RemoteGoAway {
                    last_stream_id,
                    error_code,
                } => {
                    let observed_at = self.last_proto_at.unwrap_or_else(C::now);
                    self.control.mark_goaway(
                        RemoteGoAwayInfo {
                            last_stream_id,
                            error_code,
                        },
                        observed_at,
                    );
                    let err = remote_goaway_error(last_stream_id, error_code);
                    self.reject_unsent_requests(&err);
                }
                ClientEvent::ResponseHeaders {
                    stream_id,
                    response,
                    content_length,
                    end_stream,
                    is_tunnel,
                } => {
                    let channel = Arc::new(StreamChannel::new(
                        stream_id,
                        Arc::clone(&self.control),
                        content_length,
                        end_stream,
                    ));
                    let opened = if is_tunnel {
                        H2OpenedResponse {
                            response,
                            body: H2RecvBody::empty(),
                            upgrade: Some(H2UpgradeIo::new(Arc::clone(&channel))),
                        }
                    } else {
                        H2OpenedResponse {
                            response,
                            body: H2RecvBody::new(Arc::clone(&channel)),
                            upgrade: None,
                        }
                    };
                    let delivered = if let Some(stream) = self.streams.get_mut(&stream_id) {
                        stream.channel = Some(channel);
                        stream.is_tunnel = is_tunnel;
                        stream
                            .responder
                            .take()
                            .is_some_and(|tx| tx.send(Ok(opened)).is_ok())
                    } else {
                        false
                    };
                    if !delivered {
                        self.proto.reset_stream(stream_id, Reason::Cancel, C::now());
                        self.streams.remove(&stream_id);
                    }
                }
                ClientEvent::ResponseData {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    let accepted = self
                        .streams
                        .get(&stream_id)
                        .and_then(|s| s.channel.as_ref())
                        .is_some_and(|ch| ch.push_data(data, end_stream));
                    if !accepted && len > 0 {
                        self.proto.release_recv_capacity(stream_id, len);
                    }
                }
                ClientEvent::ResponseTrailers {
                    stream_id,
                    trailers,
                } => {
                    if let Some(ch) = self
                        .streams
                        .get(&stream_id)
                        .and_then(|s| s.channel.as_ref())
                    {
                        ch.push_trailers(trailers);
                    }
                }
                ClientEvent::UploadAborted { stream_id } => {
                    // RFC 9113 §8.1: peer sent RST_STREAM(NO_ERROR) after a
                    // complete response, so the wire stream is completely
                    // closed even if unread response chunks remain in channel.
                    if let Some(mut stream) = self.streams.remove(&stream_id) {
                        stream.upload = None;
                    }
                }
                ClientEvent::StreamEnded { stream_id } => {
                    if let Some(stream) = self.streams.get(&stream_id)
                        && let Some(ch) = &stream.channel
                    {
                        ch.mark_recv_ended();
                    }
                    self.try_release_finished_upload(stream_id);
                    let remove = self.streams.get(&stream_id).is_some_and(|stream| {
                        stream.responder.is_none()
                            && stream.upload.is_none()
                            && self.proto.is_local_closed(stream_id)
                            && self.proto.stream_send_buffered(stream_id) == 0
                    });
                    if remove {
                        self.streams.remove(&stream_id);
                    }
                }
                ClientEvent::StreamFailed { stream_id, fault } => {
                    if let Some(mut stream) = self.streams.remove(&stream_id) {
                        stream.upload = None;
                        let awaiting_body = stream.responder.is_none();
                        let (err, evidence) =
                            map_stream_fault(&fault, self.transport_error(), awaiting_body);
                        if let Some(responder) = stream.responder.take() {
                            let failure = match evidence {
                                H2ReplayEvidence::ProvenUnprocessed => {
                                    StreamSubmitFailure::ProvenUnprocessed(err)
                                }
                                H2ReplayEvidence::Ambiguous => StreamSubmitFailure::Failed(err),
                            };
                            let _ = responder.send(Err(failure));
                        } else if let Some(ch) = stream.channel.take() {
                            ch.fail(err);
                        }
                    }
                }
                ClientEvent::SendCapacityAvailable { stream_id } => {
                    if let Some(stream) = self.streams.get(&stream_id)
                        && stream.is_tunnel
                        && let Some(ch) = &stream.channel
                    {
                        ch.sync_tunnel_driver_buffered(self.proto.stream_send_buffered(stream_id));
                    }
                }
                ClientEvent::OpenCapacityAvailable => {}
                ClientEvent::ConnectionTerminated { fault } => {
                    let mapped = fault.as_ref().map(map_connection_fault);
                    self.protocol_terminal = Some(fault);
                    let mut observed_at = self
                        .last_proto_at
                        .or(self.eof_at)
                        .or_else(|| self.transport_error_at())
                        .unwrap_or_else(C::now);
                    let invalid_preface = match self.proto.preface_state() {
                        preface @ PrefaceState::Invalid {
                            observed_at: inv_at,
                            ..
                        } => {
                            observed_at = inv_at;
                            Some(preface)
                        }
                        _ => None,
                    };
                    let connect_protocol = mem::take(&mut self.pending_invalid_connect_protocol)
                        .then_some(PeerConnectProtocolState::Invalid);
                    let close_err = mapped
                        .clone()
                        .or_else(|| self.transport_error().cloned())
                        .unwrap_or_else(connection_closed_error);
                    self.control.terminate_admission(
                        mapped,
                        observed_at,
                        invalid_preface,
                        connect_protocol,
                    );
                    self.reject_unsent_requests(&close_err);
                }
            }
        }
        progressed
    }

    fn maybe_publish_preface_valid(&mut self) {
        if let Some(observed_at) = self.pending_preface_valid.take()
            && !self.write_failed
            && self.proto.is_accepting_streams()
        {
            self.control
                .set_preface(PrefaceState::Valid { observed_at });
        }
    }

    fn finish_driver(&mut self, exit: DriverExit) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.keep_alive_sleep = None;
        self.pending_preface_valid = None;
        if mem::take(&mut self.pending_invalid_connect_protocol) {
            self.control
                .set_connect_protocol(PeerConnectProtocolState::Invalid);
        }

        let terminal_error = self
            .protocol_terminal
            .as_ref()
            .and_then(|fault| fault.as_ref().map(map_connection_fault))
            .or_else(|| self.transport_error().cloned());

        let close_err = terminal_error
            .clone()
            .unwrap_or_else(connection_closed_error);
        self.reject_unsent_requests(&close_err);

        for (_, mut stream) in self.streams.drain() {
            stream.upload = None;
            if let Some(responder) = stream.responder.take() {
                let _ = responder.send(Err(StreamSubmitFailure::Failed(close_err.clone())));
            } else if let Some(ch) = stream.channel.take() {
                ch.fail(close_err.clone());
            }
        }

        let observed_at = self
            .transport_error_at()
            .or(self.eof_at)
            .or(self.last_proto_at)
            .unwrap_or_else(C::now);
        let (metrics, final_error) = self
            .control
            .finish_driver(terminal_error, observed_at, exit);
        if exit == DriverExit::Natural
            && let Some(metrics) = metrics
        {
            metrics.observe_closed(final_error);
        }
    }
}

impl<C, S, B> Future for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }

        for pass in 0..MAX_DRIVER_PASSES {
            let mut progressed = false;

            this.control.register_driver_waker(cx.waker());
            progressed |= this.process_commands(cx);
            progressed |= this.open_submitted_requests();
            progressed |= this.poll_uploads(cx);
            progressed |= this.poll_keep_alive(cx);
            progressed |= this.drain_proto_events();
            let mut write_progressed = this.poll_write_outgoing(cx);
            progressed |= write_progressed;

            let read_progressed = this.poll_read_incoming(cx);
            progressed |= read_progressed;
            progressed |= this.drain_proto_events();

            // Flush any control frames generated in response to incoming frames
            // (SETTINGS ACK, PING ACK, WINDOW_UPDATE, RST_STREAM, GOAWAY).
            if !this.write_failed && (this.proto.has_outgoing_bytes() || this.needs_flush) {
                let extra_write = this.poll_write_outgoing(cx);
                write_progressed |= extra_write;
                progressed |= extra_write;
            }

            // Re-sync active tunnel write-buffer accounting whenever writes
            // drain `out_buf` or incoming frames open flow-control windows, and
            // prune any tunnel that finished both halves.
            if read_progressed || write_progressed {
                let mut closed_tunnels = Vec::new();
                for (&stream_id, stream) in &this.streams {
                    if stream.is_tunnel
                        && let Some(ch) = &stream.channel
                    {
                        let buffered = this.proto.stream_send_buffered(stream_id);
                        ch.sync_tunnel_driver_buffered(buffered);
                        if ch.is_remote_closed()
                            && this.proto.is_local_closed(stream_id)
                            && buffered == 0
                        {
                            closed_tunnels.push(stream_id);
                        }
                    }
                }
                for stream_id in closed_tunnels {
                    this.streams.remove(&stream_id);
                }
            }

            // Check natural termination conditions:
            // 1. Protocol terminated (GOAWAY drained, clean EOF, local protocol error, keep-alive timeout)
            //    and either no outgoing/buffered bytes remain or write side already failed.
            if this.proto.is_terminated()
                && (this.write_failed || (!this.proto.has_outgoing_bytes() && !this.needs_flush))
            {
                this.finish_driver(DriverExit::Natural);
                return Poll::Ready(());
            }

            // 2. Socket read error (not clean EOF) -> fatal transport error.
            if this.read_ended && this.transport_error.is_some() {
                this.finish_driver(DriverExit::Natural);
                return Poll::Ready(());
            }

            // 3. Socket write error: we already attempted a non-blocking read
            //    above so any peer GOAWAY buffered in the socket was processed.
            //    If nothing more was immediately readable, terminate now.
            if this.write_failed && !read_progressed {
                this.finish_driver(DriverExit::Natural);
                return Poll::Ready(());
            }

            if !progressed {
                this.maybe_publish_preface_valid();
                return Poll::Pending;
            }
            if pass + 1 == MAX_DRIVER_PASSES {
                this.maybe_publish_preface_valid();
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}

impl<C, S, B> Drop for H2Driver<C, S, B>
where
    C: H2Clock,
    S: Read + Write + Unpin,
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: IntoH2BodyError,
{
    fn drop(&mut self) {
        // Explicit cancellation / pool retirement drops the driver without
        // synthesizing a fake natural `Closed` metric event, while still
        // waking any waiting streams or callers so nothing can hang.
        self.finish_driver(DriverExit::Cancelled);
    }
}
