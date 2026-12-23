//! Shared synchronization state between [`H2Connection`](super::H2Connection),
//! [`H2Driver`](super::H2Driver), [`H2RecvBody`](super::H2RecvBody), and
//! [`H2UpgradeIo`](super::H2UpgradeIo).
//!
//! All control and stream channel structures are non-generic (`Send + Sync`),
//! keeping request-body generic parameter `B` isolated exclusively to
//! [`H2SubmitQueue<B>`] so `SendMode` and `LocalMode` (`!Send`) share one
//! unified implementation with zero `unsafe`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use event_listener::Event;
use futures_channel::oneshot;
use http::HeaderMap;
use parking_lot::Mutex;

use crate::error::AioductError;
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::PeerConnectProtocolState;

use super::body::H2RecvBody;
use super::error::connection_closed_error;
use super::upgrade::H2UpgradeIo;

/// Admission lifecycle of an HTTP/2 connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionPhase {
    /// Connection is open and accepting new streams.
    Open,
    /// Peer sent `GOAWAY`; existing streams with `id <= last_stream_id` may
    /// continue draining, but no new streams may be opened.
    GoAway,
    /// Transport encountered a fatal read/write/protocol error or peer EOF;
    /// no new streams may be opened.
    TransportClosing,
    /// All local [`H2Connection`](super::H2Connection) handles were dropped or
    /// local graceful shutdown was requested; no new streams may be opened,
    /// while pool retirement may still cancel the driver once idle.
    LocalShutdown,
    /// Connection driver has exited and disposed the transport.
    DriverFinished,
}

/// Summary of the most recent remote `GOAWAY` frame observed on the connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RemoteGoAwayInfo {
    pub(crate) last_stream_id: u32,
    pub(crate) error_code: u32,
}

/// Asynchronous command pushed from a stream consumer (`H2RecvBody`,
/// `H2UpgradeIo`, cancellation guard, or `H2Connection`) to `H2Driver`.
pub(crate) enum ControlCommand {
    /// Consumer drained `bytes` of response DATA; release flow-control credit.
    ReleaseRecvCapacity { stream_id: u32, bytes: u32 },
    /// Tunnel writer queued outgoing DATA bytes and/or `END_STREAM`.
    TunnelWrite {
        stream_id: u32,
        data: Bytes,
        end_stream: bool,
    },
    /// Stream was dropped or canceled locally; emit `RST_STREAM(reason)`.
    ResetStream { stream_id: u32, reason: Reason },
    /// Stop admitting new streams and shut down once active streams finish.
    GracefulShutdown,
}

struct ControlState {
    admission: AdmissionPhase,
    preface: PrefaceState,
    connect_protocol: PeerConnectProtocolState,
    remote_goaway: Option<RemoteGoAwayInfo>,
    terminal_error: Option<AioductError>,
    commands: VecDeque<ControlCommand>,
    driver_waker: Option<Waker>,
}

/// Non-generic, always-`Send + Sync` control plane shared between
/// `H2Connection`, `H2Driver`, `H2RecvBody`, `H2UpgradeIo`, and pool budgets.
pub(crate) struct H2Control {
    max_send_buf_size: usize,
    state: Mutex<ControlState>,
    admission_changed: Event,
    preface_changed: Event,
    connect_protocol_changed: Event,
    driver_finished: Event,
}

impl H2Control {
    pub(crate) fn new(max_send_buf_size: usize) -> Self {
        Self {
            max_send_buf_size: max_send_buf_size.max(16_384),
            state: Mutex::new(ControlState {
                admission: AdmissionPhase::Open,
                preface: PrefaceState::Pending,
                connect_protocol: PeerConnectProtocolState::Pending,
                remote_goaway: None,
                terminal_error: None,
                commands: VecDeque::new(),
                driver_waker: None,
            }),
            admission_changed: Event::new(),
            preface_changed: Event::new(),
            connect_protocol_changed: Event::new(),
            driver_finished: Event::new(),
        }
    }

    #[inline]
    pub(crate) fn max_send_buf_size(&self) -> usize {
        self.max_send_buf_size
    }

    pub(crate) fn is_accepting(&self) -> bool {
        self.state.lock().admission == AdmissionPhase::Open
    }

    pub(crate) fn admission_phase(&self) -> AdmissionPhase {
        self.state.lock().admission
    }

    pub(crate) fn remote_goaway(&self) -> Option<RemoteGoAwayInfo> {
        self.state.lock().remote_goaway
    }

    pub(crate) fn terminal_error(&self) -> Option<AioductError> {
        self.state.lock().terminal_error.clone()
    }

    pub(crate) async fn admission_closed(&self) {
        loop {
            if !self.is_accepting() {
                return;
            }
            let listener = self.admission_changed.listen();
            if !self.is_accepting() {
                return;
            }
            listener.await;
        }
    }

    pub(crate) async fn wait_connect_protocol(&self) -> PeerConnectProtocolState {
        loop {
            let (state, done) = {
                let guard = self.state.lock();
                (
                    guard.connect_protocol,
                    guard.connect_protocol != PeerConnectProtocolState::Pending
                        || guard.admission != AdmissionPhase::Open,
                )
            };
            if done {
                return state;
            }
            let listener = self.connect_protocol_changed.listen();
            let (state, done) = {
                let guard = self.state.lock();
                (
                    guard.connect_protocol,
                    guard.connect_protocol != PeerConnectProtocolState::Pending
                        || guard.admission != AdmissionPhase::Open,
                )
            };
            if done {
                return state;
            }
            listener.await;
        }
    }

    pub(crate) fn set_preface(&self, preface: PrefaceState) {
        {
            let mut guard = self.state.lock();
            guard.preface = preface;
        }
        self.preface_changed.notify(usize::MAX);
    }

    pub(crate) fn set_connect_protocol(&self, connect_protocol: PeerConnectProtocolState) {
        let notify_admission = {
            let mut guard = self.state.lock();
            guard.connect_protocol = connect_protocol;
            if connect_protocol == PeerConnectProtocolState::Invalid
                && guard.admission == AdmissionPhase::Open
            {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            }
        };
        self.connect_protocol_changed.notify(usize::MAX);
        if notify_admission {
            self.admission_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn mark_goaway(&self, info: RemoteGoAwayInfo) {
        let changed = {
            let mut guard = self.state.lock();
            guard.remote_goaway = Some(info);
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::GoAway;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn mark_transport_closing(&self, error: Option<AioductError>) {
        let changed = {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn finish_driver(&self, error: Option<AioductError>) {
        {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            guard.admission = AdmissionPhase::DriverFinished;
            guard.commands.clear();
            guard.driver_waker = None;
        }
        self.admission_changed.notify(usize::MAX);
        self.preface_changed.notify(usize::MAX);
        self.connect_protocol_changed.notify(usize::MAX);
        self.driver_finished.notify(usize::MAX);
    }

    pub(crate) fn push_command(&self, cmd: ControlCommand) {
        let waker = {
            let mut guard = self.state.lock();
            if guard.admission == AdmissionPhase::DriverFinished {
                return;
            }
            guard.commands.push_back(cmd);
            guard.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn release_recv_capacity(&self, stream_id: u32, bytes: u32) {
        if bytes == 0 {
            return;
        }
        self.push_command(ControlCommand::ReleaseRecvCapacity { stream_id, bytes });
    }

    pub(crate) fn reset_stream(&self, stream_id: u32, reason: Reason) {
        self.push_command(ControlCommand::ResetStream { stream_id, reason });
    }

    pub(crate) fn request_graceful_shutdown(&self) {
        let (changed, waker) = {
            let mut guard = self.state.lock();
            if guard.admission == AdmissionPhase::DriverFinished {
                return;
            }
            let changed = if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::LocalShutdown;
                true
            } else {
                false
            };
            guard.commands.push_back(ControlCommand::GracefulShutdown);
            (changed, guard.driver_waker.take())
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn wake_driver(&self) {
        let waker = self.state.lock().driver_waker.take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn register_driver_waker(&self, waker: &Waker) {
        let mut guard = self.state.lock();
        if guard
            .driver_waker
            .as_ref()
            .is_none_or(|existing| !existing.will_wake(waker))
        {
            guard.driver_waker = Some(waker.clone());
        }
    }

    pub(crate) fn drain_commands(&self, out: &mut Vec<ControlCommand>, waker: &Waker) {
        let mut guard = self.state.lock();
        if guard
            .driver_waker
            .as_ref()
            .is_none_or(|existing| !existing.will_wake(waker))
        {
            guard.driver_waker = Some(waker.clone());
        }
        out.extend(guard.commands.drain(..));
    }
}

/// Successful HTTP/2 stream response head plus body and optional `2xx CONNECT`
/// bidirectional tunnel handle.
pub(crate) struct H2OpenedResponse {
    pub(crate) response: http::Response<()>,
    pub(crate) body: H2RecvBody,
    pub(crate) upgrade: Option<H2UpgradeIo>,
}

impl std::fmt::Debug for H2OpenedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2OpenedResponse")
            .field("status", &self.response.status())
            .field("has_upgrade", &self.upgrade.is_some())
            .finish()
    }
}

/// Internal delivery error from `H2Driver` back to a waiting caller.
pub(crate) enum StreamSubmitFailure<B> {
    PreSubmitRejected {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    ProvenUnprocessed(AioductError),
    Failed(AioductError),
}

pub(crate) struct SubmittedRequest<B> {
    pub(crate) request: http::Request<B>,
    pub(crate) responder: oneshot::Sender<Result<H2OpenedResponse, StreamSubmitFailure<B>>>,
    pub(crate) stream_id_slot: Arc<AtomicU32>,
    pub(crate) recover_on_pre_submit: bool,
}

struct SubmitQueueInner<B> {
    closed_error: Option<AioductError>,
    queue: VecDeque<SubmittedRequest<B>>,
}

/// Request submission queue parameterized by request body `B`.
///
/// Automatically `Send + Sync` when `B: Send` (`SendMode`) and `!Send` when
/// `B` is local (`LocalMode`).
pub(crate) struct H2SubmitQueue<B> {
    inner: Mutex<SubmitQueueInner<B>>,
}

impl<B> H2SubmitQueue<B> {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(SubmitQueueInner {
                closed_error: None,
                queue: VecDeque::new(),
            }),
        }
    }

    /// Atomically check pre-submit admission and enqueue `req`.
    ///
    /// If the driver has already closed admission (e.g. write/read error,
    /// GOAWAY, or shutdown), returns `Err((req, error))` synchronously without
    /// enqueuing.
    pub(crate) fn try_submit(
        &self,
        req: SubmittedRequest<B>,
        control: &H2Control,
    ) -> Result<(), Box<(SubmittedRequest<B>, AioductError)>> {
        {
            let mut guard = self.inner.lock();
            if let Some(err) = &guard.closed_error {
                return Err(Box::new((req, err.clone())));
            }
            if !control.is_accepting() {
                let err = control
                    .terminal_error()
                    .unwrap_or_else(connection_closed_error);
                guard.closed_error = Some(err.clone());
                return Err(Box::new((req, err)));
            }
            guard.queue.push_back(req);
        }
        control.wake_driver();
        Ok(())
    }

    pub(crate) fn drain_into(&self, out: &mut VecDeque<SubmittedRequest<B>>) {
        let mut guard = self.inner.lock();
        out.extend(guard.queue.drain(..));
    }

    pub(crate) fn close_and_drain(&self, error: AioductError) -> Vec<SubmittedRequest<B>> {
        let mut guard = self.inner.lock();
        if guard.closed_error.is_none() {
            guard.closed_error = Some(error);
        }
        guard.queue.drain(..).collect()
    }
}

/// Shared non-generic per-stream channel connecting `H2Driver` to either
/// `H2RecvBody` or `H2UpgradeIo`.
pub(crate) struct StreamChannel {
    stream_id: u32,
    control: Arc<H2Control>,
    content_length: Option<u64>,
    state: Mutex<StreamChannelState>,
}

struct StreamChannelState {
    recv_chunks: VecDeque<Bytes>,
    recv_trailers: Option<HeaderMap>,
    recv_ended: bool,
    recv_error: Option<AioductError>,
    recv_waker: Option<Waker>,
    recv_open: bool,

    // Tunnel write tracking (used exclusively by H2UpgradeIo).
    tunnel_queued_bytes: usize,
    tunnel_driver_buffered: usize,
    tunnel_write_shutdown: bool,
    tunnel_write_error: Option<AioductError>,
    tunnel_write_waker: Option<Waker>,
}

impl StreamChannel {
    pub(crate) fn new(
        stream_id: u32,
        control: Arc<H2Control>,
        content_length: Option<u64>,
        end_stream: bool,
    ) -> Self {
        Self {
            stream_id,
            control,
            content_length,
            state: Mutex::new(StreamChannelState {
                recv_chunks: VecDeque::new(),
                recv_trailers: None,
                recv_ended: end_stream,
                recv_error: None,
                recv_waker: None,
                recv_open: true,
                tunnel_queued_bytes: 0,
                tunnel_driver_buffered: 0,
                tunnel_write_shutdown: false,
                tunnel_write_error: None,
                tunnel_write_waker: None,
            }),
        }
    }

    #[inline]
    pub(crate) fn stream_id(&self) -> u32 {
        self.stream_id
    }

    #[inline]
    pub(crate) fn control(&self) -> &Arc<H2Control> {
        &self.control
    }

    #[inline]
    pub(crate) fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub(crate) fn push_data(&self, data: Bytes, end_stream: bool) -> bool {
        let (accepted, waker) = {
            let mut guard = self.state.lock();
            if !guard.recv_open {
                return false;
            }
            if !data.is_empty() {
                guard.recv_chunks.push_back(data);
            }
            if end_stream {
                guard.recv_ended = true;
            }
            (true, guard.recv_waker.take())
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        accepted
    }

    pub(crate) fn push_trailers(&self, trailers: HeaderMap) {
        let waker = {
            let mut guard = self.state.lock();
            if !guard.recv_open {
                return;
            }
            guard.recv_trailers = Some(trailers);
            guard.recv_ended = true;
            guard.recv_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn mark_recv_ended(&self) {
        let waker = {
            let mut guard = self.state.lock();
            guard.recv_ended = true;
            guard.recv_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn fail(&self, error: AioductError) {
        let (recv_waker, write_waker) = {
            let mut guard = self.state.lock();
            if guard.recv_error.is_none() {
                guard.recv_error = Some(error.clone());
            }
            if guard.tunnel_write_error.is_none() {
                guard.tunnel_write_error = Some(error);
            }
            (guard.recv_waker.take(), guard.tunnel_write_waker.take())
        };
        if let Some(waker) = recv_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }

    pub(crate) fn poll_next_frame(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>> {
        let mut guard = self.state.lock();
        if let Some(chunk) = guard.recv_chunks.pop_front() {
            let len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
            drop(guard);
            if len > 0 {
                self.control.release_recv_capacity(self.stream_id, len);
            }
            return Poll::Ready(Some(Ok(http_body::Frame::data(chunk))));
        }
        if let Some(trailers) = guard.recv_trailers.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers))));
        }
        if let Some(error) = guard.recv_error.take() {
            guard.recv_ended = true;
            return Poll::Ready(Some(Err(error)));
        }
        if guard.recv_ended {
            return Poll::Ready(None);
        }
        guard.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn is_recv_end_stream(&self) -> bool {
        let guard = self.state.lock();
        guard.recv_ended
            && guard.recv_chunks.is_empty()
            && guard.recv_trailers.is_none()
            && guard.recv_error.is_none()
    }

    /// True once the remote peer sent `END_STREAM` on the wire (even if
    /// buffered chunks have not yet been drained by the local body consumer).
    pub(crate) fn is_remote_closed(&self) -> bool {
        self.state.lock().recv_ended
    }

    pub(crate) fn poll_tunnel_read_chunk(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, AioductError>> {
        let mut guard = self.state.lock();
        if let Some(chunk) = guard.recv_chunks.pop_front() {
            return Poll::Ready(Ok(Some(chunk)));
        }
        if let Some(error) = guard.recv_error.clone() {
            return Poll::Ready(Err(error));
        }
        if guard.recv_ended {
            return Poll::Ready(Ok(None));
        }
        guard.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) fn poll_tunnel_write_slot(
        &self,
        cx: &mut Context<'_>,
        want: usize,
    ) -> Poll<Result<usize, AioductError>> {
        let max_buf = self.control.max_send_buf_size();
        let mut guard = self.state.lock();
        if let Some(error) = guard
            .tunnel_write_error
            .as_ref()
            .or(guard.recv_error.as_ref())
        {
            return Poll::Ready(Err(error.clone()));
        }
        if guard.tunnel_write_shutdown {
            return Poll::Ready(Err(AioductError::HttpProtocol(
                crate::HttpProtocolError::Io {
                    kind: std::io::ErrorKind::BrokenPipe,
                    os_code: None,
                    message: "HTTP/2 tunnel write side already shut down".to_owned(),
                },
            )));
        }
        let in_flight = guard
            .tunnel_queued_bytes
            .saturating_add(guard.tunnel_driver_buffered);
        if in_flight >= max_buf {
            guard.tunnel_write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let avail = (max_buf - in_flight).min(want).min(65_536);
        guard.tunnel_queued_bytes = guard.tunnel_queued_bytes.saturating_add(avail);
        Poll::Ready(Ok(avail))
    }

    pub(crate) fn tunnel_error(&self) -> Option<AioductError> {
        let guard = self.state.lock();
        guard
            .tunnel_write_error
            .as_ref()
            .or(guard.recv_error.as_ref())
            .cloned()
    }

    pub(crate) fn mark_tunnel_shutdown(&self) -> Result<bool, AioductError> {
        let mut guard = self.state.lock();
        if let Some(error) = guard
            .tunnel_write_error
            .as_ref()
            .or(guard.recv_error.as_ref())
        {
            return Err(error.clone());
        }
        if guard.tunnel_write_shutdown {
            return Ok(false);
        }
        guard.tunnel_write_shutdown = true;
        Ok(true)
    }

    pub(crate) fn on_driver_took_tunnel_write(&self, len: usize, driver_buffered: usize) {
        let max_buf = self.control.max_send_buf_size();
        let waker = {
            let mut guard = self.state.lock();
            guard.tunnel_queued_bytes = guard.tunnel_queued_bytes.saturating_sub(len);
            guard.tunnel_driver_buffered = driver_buffered;
            let in_flight = guard
                .tunnel_queued_bytes
                .saturating_add(guard.tunnel_driver_buffered);
            if in_flight < max_buf {
                guard.tunnel_write_waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn sync_tunnel_driver_buffered(&self, driver_buffered: usize) {
        let max_buf = self.control.max_send_buf_size();
        let waker = {
            let mut guard = self.state.lock();
            guard.tunnel_driver_buffered = driver_buffered;
            let in_flight = guard
                .tunnel_queued_bytes
                .saturating_add(guard.tunnel_driver_buffered);
            if in_flight < max_buf {
                guard.tunnel_write_waker.take()
            } else {
                None
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn close_recv_consumer(&self, extra_unread_bytes: usize, check_tunnel_write: bool) {
        let (unread, needs_reset) = {
            let mut guard = self.state.lock();
            guard.recv_open = false;
            guard.recv_waker = None;
            guard.tunnel_write_waker = None;
            let mut unread = extra_unread_bytes;
            for chunk in guard.recv_chunks.drain(..) {
                unread = unread.saturating_add(chunk.len());
            }
            guard.recv_trailers = None;
            let needs_reset = if check_tunnel_write {
                (!guard.recv_ended || !guard.tunnel_write_shutdown)
                    && guard.recv_error.is_none()
                    && guard.tunnel_write_error.is_none()
            } else {
                !guard.recv_ended && guard.recv_error.is_none()
            };
            (unread, needs_reset)
        };
        if unread > 0 {
            let clamped = u32::try_from(unread).unwrap_or(u32::MAX);
            self.control.release_recv_capacity(self.stream_id, clamped);
        }
        if needs_reset {
            self.control.reset_stream(self.stream_id, Reason::Cancel);
        }
    }
}
