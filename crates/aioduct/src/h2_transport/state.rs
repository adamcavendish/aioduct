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
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use event_listener::Event;
use futures_channel::oneshot;
use http::HeaderMap;
use parking_lot::Mutex;

use crate::error::AioductError;
use crate::h2_proto::client::PrefaceState;
use crate::h2_proto::frame::Reason;
use crate::h2_proto::settings::PeerConnectProtocolState;
use crate::pool::connection::ConnectionMetrics;
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::DeadlineSleep;

use super::body::H2RecvBody;
use super::error::{
    connection_closed_error, preface_timeout_error, protocol_error, remote_goaway_error,
};
use super::upgrade::H2UpgradeIo;

/// Whether `H2Driver` exited naturally (socket/protocol termination) or was
/// cancelled explicitly (pool retirement or drop).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DriverExit {
    /// Driver finished naturally; emit `Closed` on attached lifecycle metrics.
    Natural,
    /// Driver was cancelled/dropped; suppress synthetic natural `Closed`.
    Cancelled,
}

/// Outcome of attaching lifecycle metrics after an adaptive probe emits
/// `Established`.
#[derive(Debug)]
pub(crate) enum MetricsAttachOutcome {
    /// Connection is still open and `metrics` is now owned by the driver.
    AttachedOpen,
    /// Connection already closed/closing due to peer or transport action;
    /// caller owns emitting the single `Closed` event and rejecting the probe.
    EmitClosed(Option<AioductError>),
    /// Connection was already cancelled or shut down locally; caller rejects
    /// the probe without emitting a natural `Closed` event.
    AlreadyCancelled,
}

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
        seq: u64,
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
    terminal_error_at: Option<Instant>,
    stream_id_exhausted: bool,
    natural_close: bool,
    metrics: Option<Arc<ConnectionMetrics>>,
    commands: VecDeque<ControlCommand>,
    driver_waker: Option<Waker>,
}

impl ControlState {
    fn rejection_error(&self) -> AioductError {
        if let Some(err) = &self.terminal_error {
            return err.clone();
        }
        if let Some(goaway) = self.remote_goaway {
            return remote_goaway_error(goaway.last_stream_id, goaway.error_code);
        }
        connection_closed_error()
    }

    fn evaluate_preface_for_probe(
        &self,
        deadline: Option<Instant>,
    ) -> Option<Result<Instant, AioductError>> {
        let is_timely = |at: Instant| deadline.is_none_or(|end| at < end);
        match self.preface {
            PrefaceState::Valid { observed_at } => {
                if !is_timely(observed_at) {
                    return Some(Err(preface_timeout_error()));
                }
                if self.admission != AdmissionPhase::Open {
                    return Some(Err(self.rejection_error()));
                }
                Some(Ok(observed_at))
            }
            PrefaceState::Invalid {
                reason,
                observed_at,
                message,
            } => {
                if !is_timely(observed_at) {
                    return Some(Err(preface_timeout_error()));
                }
                Some(Err(protocol_error(reason, message)))
            }
            PrefaceState::Pending => {
                if self.admission == AdmissionPhase::Open {
                    return None;
                }
                if let Some(at) = self.terminal_error_at
                    && !is_timely(at)
                {
                    return Some(Err(preface_timeout_error()));
                }
                Some(Err(self.rejection_error()))
            }
        }
    }

    fn evaluate_preface_for_reuse(&self) -> Option<Result<(), AioductError>> {
        if self.admission != AdmissionPhase::Open {
            return Some(Err(self.rejection_error()));
        }
        match self.preface {
            PrefaceState::Valid { .. } => Some(Ok(())),
            PrefaceState::Invalid {
                reason, message, ..
            } => Some(Err(protocol_error(reason, message))),
            PrefaceState::Pending => None,
        }
    }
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
                terminal_error_at: None,
                stream_id_exhausted: false,
                natural_close: false,
                metrics: None,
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

    pub(crate) fn is_stream_id_exhausted(&self) -> bool {
        self.state.lock().stream_id_exhausted
    }

    pub(crate) fn rejection_error(&self) -> AioductError {
        self.state.lock().rejection_error()
    }

    pub(super) fn attach_metrics(&self, metrics: Arc<ConnectionMetrics>) {
        self.state.lock().metrics = Some(metrics);
    }

    /// Install lifecycle metrics after `Established` has been emitted.
    ///
    /// Only attaches `metrics` when the connection is still accepting streams.
    /// If the connection already entered closing/finished state in the window
    /// between probe confirmation and `observe_established()`, leaves `metrics`
    /// detached and tells the caller whether to emit a single `Closed` event
    /// outside the lock before tearing down the connection.
    pub(crate) fn attach_metrics_or_take_natural_close(
        &self,
        metrics: Arc<ConnectionMetrics>,
    ) -> MetricsAttachOutcome {
        let mut guard = self.state.lock();
        match guard.admission {
            AdmissionPhase::Open => {
                guard.metrics = Some(metrics);
                MetricsAttachOutcome::AttachedOpen
            }
            AdmissionPhase::GoAway => {
                let err = guard.terminal_error.clone().or_else(|| {
                    guard.remote_goaway.and_then(|goaway| {
                        (goaway.error_code != Reason::NoError.code())
                            .then(|| remote_goaway_error(goaway.last_stream_id, goaway.error_code))
                    })
                });
                MetricsAttachOutcome::EmitClosed(err)
            }
            AdmissionPhase::TransportClosing => {
                MetricsAttachOutcome::EmitClosed(guard.terminal_error.clone())
            }
            AdmissionPhase::LocalShutdown => MetricsAttachOutcome::AlreadyCancelled,
            AdmissionPhase::DriverFinished => {
                if guard.natural_close {
                    guard.natural_close = false;
                    MetricsAttachOutcome::EmitClosed(guard.terminal_error.clone())
                } else {
                    MetricsAttachOutcome::AlreadyCancelled
                }
            }
        }
    }

    /// Wait for the peer's initial RFC 9113 §3.4 `SETTINGS` frame on a fresh
    /// adaptive h2c probe, enforcing strict `< deadline` semantics on the
    /// observation timestamp of the final frame byte (or rejection/close).
    pub(crate) async fn wait_preface_within<R: RuntimeCompletion>(
        &self,
        timeout: Duration,
    ) -> Result<Instant, AioductError> {
        let deadline = R::now().checked_add(timeout);
        let mut sleep = pin!(DeadlineSleep::<R>::new(deadline, timeout));
        loop {
            if let Some(decision) = self.state.lock().evaluate_preface_for_probe(deadline) {
                return decision;
            }
            let mut listener = pin!(self.preface_changed.listen());
            if let Some(decision) = self.state.lock().evaluate_preface_for_probe(deadline) {
                return decision;
            }
            let timed_out = poll_fn(|cx| {
                if listener.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(true);
                }
                Poll::Pending
            })
            .await;
            if timed_out {
                return self
                    .state
                    .lock()
                    .evaluate_preface_for_probe(deadline)
                    .unwrap_or_else(|| Err(preface_timeout_error()));
            }
        }
    }

    /// Wait for the peer's initial `SETTINGS` preface before submitting a reused
    /// adaptive h2c request onto a shared connection (no 200 ms probe cap).
    pub(crate) async fn wait_preface_for_reuse(&self) -> Result<(), AioductError> {
        loop {
            if let Some(decision) = self.state.lock().evaluate_preface_for_reuse() {
                return decision;
            }
            let listener = self.preface_changed.listen();
            if let Some(decision) = self.state.lock().evaluate_preface_for_reuse() {
                return decision;
            }
            listener.await;
        }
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
        self.state.lock().connect_protocol = connect_protocol;
        self.connect_protocol_changed.notify(usize::MAX);
    }

    pub(crate) fn mark_goaway(&self, info: RemoteGoAwayInfo, observed_at: Instant) {
        let changed = {
            let mut guard = self.state.lock();
            guard.remote_goaway = Some(info);
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::GoAway;
                true
            } else {
                false
            }
        };
        if changed {
            self.admission_changed.notify(usize::MAX);
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    /// Atomically commit terminal failure metadata (`preface`,
    /// `connect_protocol`, `terminal_error`, `terminal_error_at`, and
    /// `admission = TransportClosing`) under a single lock acquisition before
    /// notifying waiters.
    ///
    /// An authoritative protocol fault (`error.is_some()`) supersedes an
    /// earlier transport write error so buffered peer `GOAWAY` or protocol
    /// errors are not masked by `BrokenPipe`.
    pub(super) fn terminate_admission(
        &self,
        error: Option<AioductError>,
        observed_at: Instant,
        invalid_preface: Option<PrefaceState>,
        connect_protocol: Option<PeerConnectProtocolState>,
    ) {
        let (notify_admission, notify_preface, notify_connect_protocol) = {
            let mut guard = self.state.lock();
            let mut notify_preface = false;
            let mut notify_connect_protocol = false;
            if let Some(preface) = invalid_preface {
                guard.preface = preface;
                notify_preface = true;
            }
            if let Some(state) = connect_protocol {
                guard.connect_protocol = state;
                notify_connect_protocol = true;
            }
            if let Some(err) = error {
                guard.terminal_error = Some(err);
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            let notify_admission = if guard.admission == AdmissionPhase::Open {
                guard.admission = AdmissionPhase::TransportClosing;
                true
            } else {
                false
            };
            (notify_admission, notify_preface, notify_connect_protocol)
        };
        if notify_admission {
            self.admission_changed.notify(usize::MAX);
        }
        if notify_admission || notify_preface {
            self.preface_changed.notify(usize::MAX);
        }
        if notify_admission || notify_connect_protocol {
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn mark_transport_closing(&self, error: Option<AioductError>, observed_at: Instant) {
        let changed = {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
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
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    /// Close new-stream admission cleanly after allocating `MAX_STREAM_ID`
    /// without recording a synthetic transport error so natural close observes
    /// `Ok(None)`.
    pub(super) fn mark_stream_id_exhausted(&self, observed_at: Instant) {
        let changed = {
            let mut guard = self.state.lock();
            guard.stream_id_exhausted = true;
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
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
            self.preface_changed.notify(usize::MAX);
            self.connect_protocol_changed.notify(usize::MAX);
        }
    }

    pub(crate) fn finish_driver(
        &self,
        error: Option<AioductError>,
        observed_at: Instant,
        exit: DriverExit,
    ) -> (Option<Arc<ConnectionMetrics>>, Option<AioductError>) {
        let natural_close = exit == DriverExit::Natural;
        let (metrics, final_error) = {
            let mut guard = self.state.lock();
            if guard.terminal_error.is_none() {
                guard.terminal_error = error;
            }
            if guard.terminal_error_at.is_none() {
                guard.terminal_error_at = Some(observed_at);
            }
            guard.admission = AdmissionPhase::DriverFinished;
            if natural_close {
                guard.natural_close = true;
            }
            guard.commands.clear();
            guard.driver_waker = None;
            let metrics = if natural_close {
                guard.metrics.take()
            } else {
                guard.metrics = None;
                None
            };
            (metrics, guard.terminal_error.clone())
        };
        self.admission_changed.notify(usize::MAX);
        self.preface_changed.notify(usize::MAX);
        self.connect_protocol_changed.notify(usize::MAX);
        self.driver_finished.notify(usize::MAX);
        (metrics, final_error)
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
            self.preface_changed.notify(usize::MAX);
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

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn pending_command_count(&self) -> usize {
        self.state.lock().commands.len()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_driver_waker(&self) -> bool {
        self.state.lock().driver_waker.is_some()
    }

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn has_metrics(&self) -> bool {
        self.state.lock().metrics.is_some()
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
///
/// Requests rejected synchronously at submission time never reach `H2Driver`
/// and surface as [`H2SendOutcome::PreSubmitRejected`](super::H2SendOutcome::PreSubmitRejected).
pub(crate) enum StreamSubmitFailure<B> {
    Recovered {
        error: AioductError,
        request: Box<http::Request<B>>,
    },
    ProvenUnprocessed(AioductError),
    /// Single-stream failure cleanly removed from both `ClientConnection` and
    /// `H2Driver` while the parent HTTP/2 connection remained healthy (local
    /// request validation error, isolated upload error, oversized response
    /// headers, or single-stream protocol error). Peer `RST_STREAM` resets use
    /// `ProvenUnprocessed` or `Failed` so the pool's reset-retirement policy
    /// still applies.
    StreamRejected(AioductError),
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
                let err = control.rejection_error();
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

    #[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
    pub(super) fn len(&self) -> usize {
        self.inner.lock().queue.len()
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
    tunnel_write_seq: u64,
    tunnel_taken_seq: u64,
    tunnel_queued_bytes: usize,
    tunnel_driver_buffered: usize,
    tunnel_wire_flushed: bool,
    tunnel_write_shutdown: bool,
    tunnel_shutdown_flushed: bool,
    tunnel_stream_retired: bool,
    tunnel_write_error: Option<AioductError>,
    tunnel_write_waker: Option<Waker>,
    tunnel_flush_waker: Option<Waker>,
}

/// Write/flush progress for a `CONNECT` / extended `CONNECT` tunnel stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelFlushState {
    /// Queued tunnel bytes or `DATA(END_STREAM)` are still waiting to drain
    /// through the protocol buffer or underlying socket `poll_flush`.
    Pending,
    /// All queued tunnel payload bytes taken by the driver have flushed through
    /// socket `poll_flush` (local write half still open).
    WireFlushed,
    /// Local `DATA(END_STREAM)` has been framed and flushed through socket
    /// `poll_flush`.
    ShutdownFlushed,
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
                tunnel_write_seq: 0,
                tunnel_taken_seq: 0,
                tunnel_queued_bytes: 0,
                tunnel_driver_buffered: 0,
                tunnel_wire_flushed: true,
                tunnel_write_shutdown: false,
                tunnel_shutdown_flushed: false,
                tunnel_stream_retired: false,
                tunnel_write_error: None,
                tunnel_write_waker: None,
                tunnel_flush_waker: None,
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
        let (recv_waker, write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            guard.tunnel_stream_retired = true;
            if guard.recv_error.is_none() {
                guard.recv_error = Some(error.clone());
            }
            if guard.tunnel_write_error.is_none() {
                guard.tunnel_write_error = Some(error);
            }
            (
                guard.recv_waker.take(),
                guard.tunnel_write_waker.take(),
                guard.tunnel_flush_waker.take(),
            )
        };
        if let Some(waker) = recv_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
            waker.wake();
        }
    }

    /// Fail only the tunnel write half (e.g. peer reset or connection close
    /// after remote `END_STREAM`) so any unread incoming tunnel bytes and clean
    /// read EOF remain intact.
    pub(crate) fn fail_tunnel_write(&self, error: AioductError) {
        let (write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            guard.tunnel_stream_retired = true;
            if guard.tunnel_write_error.is_none() {
                guard.tunnel_write_error = Some(error);
            }
            (
                guard.tunnel_write_waker.take(),
                guard.tunnel_flush_waker.take(),
            )
        };
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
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
    ) -> Poll<Result<(usize, u64), AioductError>> {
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
        guard.tunnel_write_seq = guard.tunnel_write_seq.saturating_add(1);
        guard.tunnel_wire_flushed = false;
        let seq = guard.tunnel_write_seq;
        Poll::Ready(Ok((avail, seq)))
    }

    pub(crate) fn poll_tunnel_flush(&self, cx: &mut Context<'_>) -> Poll<Result<(), AioductError>> {
        let mut guard = self.state.lock();
        if let Some(error) = guard
            .tunnel_write_error
            .as_ref()
            .or(guard.recv_error.as_ref())
        {
            return Poll::Ready(Err(error.clone()));
        }
        if guard.tunnel_taken_seq == guard.tunnel_write_seq
            && guard.tunnel_queued_bytes == 0
            && guard.tunnel_driver_buffered == 0
            && guard.tunnel_wire_flushed
        {
            return Poll::Ready(Ok(()));
        }
        guard.tunnel_flush_waker = Some(cx.waker().clone());
        drop(guard);
        self.control.wake_driver();
        Poll::Pending
    }

    pub(crate) fn poll_tunnel_shutdown(
        &self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), AioductError>> {
        let mut send_end_stream_seq = None;
        {
            let mut guard = self.state.lock();
            if let Some(error) = guard
                .tunnel_write_error
                .as_ref()
                .or(guard.recv_error.as_ref())
            {
                return Poll::Ready(Err(error.clone()));
            }
            if !guard.tunnel_write_shutdown {
                guard.tunnel_write_shutdown = true;
                guard.tunnel_write_seq = guard.tunnel_write_seq.saturating_add(1);
                guard.tunnel_wire_flushed = false;
                send_end_stream_seq = Some(guard.tunnel_write_seq);
            } else if guard.tunnel_taken_seq == guard.tunnel_write_seq
                && guard.tunnel_queued_bytes == 0
                && guard.tunnel_driver_buffered == 0
                && guard.tunnel_shutdown_flushed
            {
                return Poll::Ready(Ok(()));
            }
            guard.tunnel_flush_waker = Some(cx.waker().clone());
        }
        if let Some(seq) = send_end_stream_seq {
            self.control.push_command(ControlCommand::TunnelWrite {
                stream_id: self.stream_id,
                seq,
                data: Bytes::new(),
                end_stream: true,
            });
        } else {
            self.control.wake_driver();
        }
        Poll::Pending
    }

    fn apply_tunnel_progress(
        &self,
        took: Option<(u64, usize)>,
        driver_buffered: usize,
        flush_state: TunnelFlushState,
    ) {
        let max_buf = self.control.max_send_buf_size();
        let (write_waker, flush_waker) = {
            let mut guard = self.state.lock();
            if let Some((seq, len)) = took {
                if seq > guard.tunnel_taken_seq {
                    guard.tunnel_taken_seq = seq;
                }
                guard.tunnel_queued_bytes = guard.tunnel_queued_bytes.saturating_sub(len);
            }
            guard.tunnel_driver_buffered = driver_buffered;
            let caught_up = guard.tunnel_taken_seq == guard.tunnel_write_seq;
            if caught_up && flush_state == TunnelFlushState::ShutdownFlushed {
                guard.tunnel_shutdown_flushed = true;
            }
            guard.tunnel_wire_flushed = guard.tunnel_shutdown_flushed
                || (caught_up && flush_state == TunnelFlushState::WireFlushed);
            let in_flight = guard
                .tunnel_queued_bytes
                .saturating_add(guard.tunnel_driver_buffered);
            let write_waker = if in_flight < max_buf {
                guard.tunnel_write_waker.take()
            } else {
                None
            };
            let flush_ready = caught_up
                && guard.tunnel_queued_bytes == 0
                && guard.tunnel_driver_buffered == 0
                && if guard.tunnel_write_shutdown {
                    guard.tunnel_shutdown_flushed
                } else {
                    guard.tunnel_wire_flushed
                };
            let flush_waker = if flush_ready {
                guard.tunnel_flush_waker.take()
            } else {
                None
            };
            (write_waker, flush_waker)
        };
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = flush_waker {
            waker.wake();
        }
    }

    pub(crate) fn on_driver_took_tunnel_write(
        &self,
        seq: u64,
        len: usize,
        driver_buffered: usize,
        flush_state: TunnelFlushState,
    ) {
        self.apply_tunnel_progress(Some((seq, len)), driver_buffered, flush_state);
    }

    pub(crate) fn sync_tunnel_state(&self, driver_buffered: usize, flush_state: TunnelFlushState) {
        self.apply_tunnel_progress(None, driver_buffered, flush_state);
    }

    pub(crate) fn close_recv_consumer(&self, extra_unread_bytes: usize) {
        let (unread, needs_reset) = {
            let mut guard = self.state.lock();
            guard.recv_open = false;
            guard.recv_waker = None;
            let mut unread = extra_unread_bytes;
            for chunk in guard.recv_chunks.drain(..) {
                unread = unread.saturating_add(chunk.len());
            }
            guard.recv_trailers = None;
            let needs_reset = !guard.recv_ended && guard.recv_error.is_none();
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

    /// Close a tunnel consumer (`H2UpgradeIo::drop`).
    ///
    /// Returns `true` ONLY when both halves completed cleanly without error
    /// (remote `END_STREAM` drained with zero unread bytes and local shutdown
    /// flushed to the wire) so a pooled exchange lease can be released cleanly.
    /// Peer resets and transport failures still suppress redundant `RST_STREAM`
    /// frames on drop, but return `false` so the pool's reset-retirement
    /// policy applies consistently with ordinary HTTP/2 responses.
    pub(crate) fn close_tunnel_consumer(&self, extra_unread_bytes: usize) -> bool {
        let (unread, needs_reset, both_halves_clean) = {
            let mut guard = self.state.lock();
            guard.recv_open = false;
            guard.recv_waker = None;
            guard.tunnel_write_waker = None;
            guard.tunnel_flush_waker = None;
            let had_unread_chunks = !guard.recv_chunks.is_empty();
            let mut unread = extra_unread_bytes;
            for chunk in guard.recv_chunks.drain(..) {
                unread = unread.saturating_add(chunk.len());
            }
            guard.recv_trailers = None;
            let both_halves_clean = guard.recv_ended
                && !had_unread_chunks
                && extra_unread_bytes == 0
                && guard.recv_error.is_none()
                && guard.tunnel_write_error.is_none()
                && guard.tunnel_shutdown_flushed
                && guard.tunnel_taken_seq == guard.tunnel_write_seq
                && guard.tunnel_queued_bytes == 0
                && guard.tunnel_driver_buffered == 0;
            let needs_reset = !both_halves_clean
                && !guard.tunnel_stream_retired
                && guard.recv_error.is_none()
                && guard.tunnel_write_error.is_none();
            (unread, needs_reset, both_halves_clean)
        };
        if unread > 0 {
            let clamped = u32::try_from(unread).unwrap_or(u32::MAX);
            self.control.release_recv_capacity(self.stream_id, clamped);
        }
        if needs_reset {
            self.control.reset_stream(self.stream_id, Reason::Cancel);
        }
        both_halves_clean
    }
}
