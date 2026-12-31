//! Unified single-task QUIC + HTTP/3 connection driver, handshake future, and
//! connection handles built directly over pure Sans-IO `quinn_proto::Connection`.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use atomic_waker::AtomicWaker;
use bytes::Bytes;
use parking_lot::Mutex;
#[cfg(all(test, feature = "tokio"))]
use quinn_proto::ConnectionStats;
use quinn_proto::{
    Connection, ConnectionError, ConnectionEvent, ConnectionHandle, Dir, Event, FinishError,
    ReadError, ReadableError, StreamEvent, StreamId, Transmit, VarInt, WriteError,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
use rustls::pki_types::CertificateDer;

use super::driver_state::{Driver, DriverRole, HandleOwner, SocketOperation, should_record_io};
use super::endpoint::EndpointShared;
use super::runtime::{BoxUnitFuture, QuicRuntime};
use super::stream::{
    FinishRejection, QuicChunk, QuicRecvStream, QuicSendStream, ReadRejection, RecvState,
    WriteRejection,
};
use super::udp::ecn_from_proto;
use super::udp_api::{H3UdpSender, H3UdpSocket, UdpTransmit};

/// Maximum segments requested in a single GSO transmit batch (matches upstream
/// `quinn` to bound per-connection buffer allocation and avoid kernel GSO limits).
const MAX_TRANSMIT_SEGMENTS: usize = 10;

/// Maximum UDP payload size for a single GSO `sendmsg` (`65535 - 48`, safely
/// below both IPv4's 65,507-byte and IPv6's 65,487-byte datagram ceilings),
/// preventing `EMSGSIZE` / `WSAEMSGSIZE` even on jumbo-MTU links.
const MAX_GSO_PAYLOAD_BYTES: usize = 65_487;

/// Maximum individual datagrams transmitted per `drive_transmits` pass before
/// cooperatively yielding to the executor so receive ACKs and sibling tasks
/// stay responsive.
const MAX_TRANSMIT_DATAGRAMS: usize = 20;

/// Maximum consecutive `ErrorKind::Interrupted` retries inside one
/// `drive_transmits` pass before cooperatively yielding to the executor.
const MAX_DRIVE_EINTR_RETRIES: usize = 8;

/// Maximum consecutive drive rounds inside one `ConnectionDriver::poll` before
/// self-waking and yielding.
const MAX_DRIVE_ROUNDS_PER_POLL: usize = 8;

pub(super) struct ConnectionShared {
    handle: ConnectionHandle,
    endpoint: Weak<EndpointShared>,
    runtime: Arc<dyn QuicRuntime>,
    driver: Driver,
    driver_waker: AtomicWaker,
    tx_flush_in_progress: AtomicBool,
    state: Mutex<ConnState>,
}

impl fmt::Debug for ConnectionShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionShared")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

struct ConnState {
    conn: Connection,
    inbox: VecDeque<ConnectionEvent>,
    connected: bool,
    close_reason: Option<ConnectionError>,
    endpoint_lost: bool,
    driver_finished: bool,
    needs_drive: bool,
    pending_attachment: Option<BoxUnitFuture>,
    next_waiter_id: u64,
    handshake_waiter: Option<Waker>,
    closed_waiters: HashMap<u64, Waker>,
    open_bi_waiters: HashMap<u64, Waker>,
    open_uni_waiters: HashMap<u64, Waker>,
    accept_bi_waiters: HashMap<u64, Waker>,
    accept_uni_waiters: HashMap<u64, Waker>,
    send_writable: HashMap<StreamId, Waker>,
    send_stopped: HashMap<StreamId, Vec<(u64, Waker)>>,
    recv_readable: HashMap<StreamId, Waker>,
}

impl ConnState {
    fn alloc_waiter_id(&mut self) -> u64 {
        let id = self.next_waiter_id;
        self.next_waiter_id = id.wrapping_add(1);
        id
    }

    fn take_all_waiters(&mut self, out: &mut Vec<Waker>) {
        if let Some(w) = self.handshake_waiter.take() {
            out.push(w);
        }
        out.extend(self.closed_waiters.drain().map(|(_, w)| w));
        out.extend(self.open_bi_waiters.drain().map(|(_, w)| w));
        out.extend(self.open_uni_waiters.drain().map(|(_, w)| w));
        out.extend(self.accept_bi_waiters.drain().map(|(_, w)| w));
        out.extend(self.accept_uni_waiters.drain().map(|(_, w)| w));
        out.extend(self.send_writable.drain().map(|(_, w)| w));
        for (_, list) in self.send_stopped.drain() {
            out.extend(list.into_iter().map(|(_, w)| w));
        }
        out.extend(self.recv_readable.drain().map(|(_, w)| w));
    }

    fn open_waiters_mut(&mut self, dir: Dir) -> &mut HashMap<u64, Waker> {
        match dir {
            Dir::Bi => &mut self.open_bi_waiters,
            Dir::Uni => &mut self.open_uni_waiters,
        }
    }

    fn accept_waiters_mut(&mut self, dir: Dir) -> &mut HashMap<u64, Waker> {
        match dir {
            Dir::Bi => &mut self.accept_bi_waiters,
            Dir::Uni => &mut self.accept_uni_waiters,
        }
    }

    fn remove_stopped_waiter(&mut self, stream_id: StreamId, waiter_id: u64) -> Option<Waker> {
        let list = self.send_stopped.get_mut(&stream_id)?;
        let pos = list.iter().position(|(id, _)| *id == waiter_id)?;
        let (_, removed) = list.swap_remove(pos);
        if list.is_empty() {
            self.send_stopped.remove(&stream_id);
        }
        Some(removed)
    }
}

impl ConnectionShared {
    #[cfg(test)]
    pub(super) fn wake_driver(&self) {
        self.state.lock().needs_drive = true;
        self.driver_waker.wake();
    }

    #[cfg(test)]
    pub(super) fn send_stopped_waiter_count(&self, stream_id: Option<StreamId>) -> usize {
        let state = self.state.lock();
        match stream_id {
            Some(id) => state.send_stopped.get(&id).map_or(0, Vec::len),
            None => state.send_stopped.len(),
        }
    }

    pub(super) fn push_event(&self, event: ConnectionEvent) {
        let mut state = self.state.lock();
        state.inbox.push_back(event);
        state.needs_drive = true;
        drop(state);
        self.driver_waker.wake();
    }

    pub(super) fn on_endpoint_lost(&self) {
        let mut wakers = Vec::new();
        {
            let mut state = self.state.lock();
            state.endpoint_lost = true;
            state.needs_drive = true;
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.take_all_waiters(&mut wakers);
        }
        for waker in wakers {
            waker.wake();
        }
        self.driver_waker.wake();
    }

    pub(super) fn close_local(&self, now: Instant, error_code: VarInt, reason: Bytes) {
        let mut wakers = Vec::new();
        {
            let mut state = self.state.lock();
            state.conn.close(now, error_code, reason);
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.needs_drive = true;
            state.take_all_waiters(&mut wakers);
        }
        for waker in wakers {
            waker.wake();
        }
        self.driver_waker.wake();
    }

    pub(super) fn poll_send_write(
        &self,
        id: StreamId,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, WriteRejection>> {
        let (outcome, old_waker, wake) = {
            let mut state = self.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = state.send_writable.remove(&id);
                (
                    Poll::Ready(Err(WriteRejection::ConnectionLost(err))),
                    removed,
                    false,
                )
            } else {
                match state.conn.send_stream(id).write(buf) {
                    Ok(n) => {
                        state.needs_drive = true;
                        (Poll::Ready(Ok(n)), None, true)
                    }
                    Err(WriteError::Blocked) => {
                        let old = state.send_writable.insert(id, cx.waker().clone());
                        // Wake driver so DATA_BLOCKED / STREAM_DATA_BLOCKED can flush.
                        state.needs_drive = true;
                        (Poll::Pending, old, true)
                    }
                    Err(WriteError::Stopped(code)) => {
                        let removed = state.send_writable.remove(&id);
                        (
                            Poll::Ready(Err(WriteRejection::Stopped(code))),
                            removed,
                            false,
                        )
                    }
                    Err(WriteError::ClosedStream) => {
                        let removed = state.send_writable.remove(&id);
                        (
                            Poll::Ready(Err(WriteRejection::ClosedStream)),
                            removed,
                            false,
                        )
                    }
                }
            }
        };
        drop(old_waker);
        if wake {
            self.driver_waker.wake();
        }
        outcome
    }

    pub(super) fn finish_send_stream(&self, id: StreamId) -> Result<(), FinishRejection> {
        let result = {
            let mut state = self.state.lock();
            match state.conn.send_stream(id).finish() {
                Ok(()) => {
                    state.needs_drive = true;
                    Ok(())
                }
                Err(FinishError::ClosedStream) => Err(FinishRejection::ClosedStream),
                Err(FinishError::Stopped(code)) => Err(FinishRejection::Stopped(code)),
            }
        };
        if result.is_ok() {
            self.driver_waker.wake();
        }
        result
    }

    pub(super) fn reset_send_stream(
        &self,
        id: StreamId,
        locally_reset: &AtomicBool,
        error_code: VarInt,
    ) -> bool {
        let (sent, old_writable, stopped_wakers) = {
            let mut state = self.state.lock();
            let old_writable = state.send_writable.remove(&id);
            let sent = match state.conn.send_stream(id).reset(error_code) {
                Ok(()) => {
                    state.needs_drive = true;
                    locally_reset.store(true, Ordering::Release);
                    true
                }
                Err(_) => false,
            };
            let stopped_wakers = state.send_stopped.remove(&id);
            (sent, old_writable, stopped_wakers)
        };
        drop(old_writable);
        if let Some(list) = stopped_wakers {
            for (_, waker) in list {
                waker.wake();
            }
        }
        if sent {
            self.driver_waker.wake();
        }
        sent
    }

    pub(super) fn drop_send_stream(&self, id: StreamId) {
        let (old_writable, wake) = {
            let mut state = self.state.lock();
            let old_writable = state.send_writable.remove(&id);
            let wake = if state.close_reason.is_some() {
                false
            } else {
                match state.conn.send_stream(id).finish() {
                    Ok(()) => {
                        state.needs_drive = true;
                        true
                    }
                    Err(FinishError::Stopped(reason)) => {
                        // RFC 9000 §3.5: an endpoint that receives STOP_SENDING
                        // MUST send RESET_STREAM so the peer can release its
                        // receive half and replenish MAX_STREAMS credit.
                        if state.conn.send_stream(id).reset(reason).is_ok() {
                            state.needs_drive = true;
                            true
                        } else {
                            false
                        }
                    }
                    Err(FinishError::ClosedStream) => false,
                }
            };
            (old_writable, wake)
        };
        drop(old_writable);
        if wake {
            self.driver_waker.wake();
        }
    }

    pub(super) fn poll_send_stopped(
        &self,
        id: StreamId,
        locally_reset: &AtomicBool,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<VarInt>, ConnectionError>> {
        let (outcome, old_waker) = {
            let mut state = self.state.lock();
            match state.conn.send_stream(id).stopped() {
                Ok(Some(code)) => {
                    let removed = waiter_id
                        .take()
                        .and_then(|wid| state.remove_stopped_waiter(id, wid));
                    (Poll::Ready(Ok(Some(code))), removed)
                }
                // `quinn-proto` returns `Err(ClosedStream)` only when the send
                // stream has been fully acknowledged and removed (or reset ACKed),
                // even if the connection subsequently closed.
                Err(_) => {
                    let removed = waiter_id
                        .take()
                        .and_then(|wid| state.remove_stopped_waiter(id, wid));
                    (Poll::Ready(Ok(None)), removed)
                }
                Ok(None) if locally_reset.load(Ordering::Acquire) => {
                    let removed = waiter_id
                        .take()
                        .and_then(|wid| state.remove_stopped_waiter(id, wid));
                    (Poll::Ready(Ok(None)), removed)
                }
                Ok(None) => {
                    if let Some(err) = state.close_reason.clone() {
                        let removed = waiter_id
                            .take()
                            .and_then(|wid| state.remove_stopped_waiter(id, wid));
                        (Poll::Ready(Err(err)), removed)
                    } else {
                        let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                        let list = state.send_stopped.entry(id).or_default();
                        let old =
                            if let Some((_, existing)) = list.iter_mut().find(|(k, _)| *k == wid) {
                                Some(std::mem::replace(existing, cx.waker().clone()))
                            } else {
                                list.push((wid, cx.waker().clone()));
                                None
                            };
                        (Poll::Pending, old)
                    }
                }
            }
        };
        drop(old_waker);
        outcome
    }

    pub(super) fn cancel_send_stopped(&self, id: StreamId, waiter_id: u64) {
        let removed = self.state.lock().remove_stopped_waiter(id, waiter_id);
        drop(removed);
    }

    pub(super) fn poll_recv_chunk(
        &self,
        id: StreamId,
        recv_state: &mut RecvState,
        cx: &mut Context<'_>,
        max_length: usize,
    ) -> Poll<Result<Option<QuicChunk>, ReadRejection>> {
        let (outcome, old_waker, should_transmit) = {
            let mut state = self.state.lock();
            let read_result = match state.conn.recv_stream(id).read(true) {
                Err(err) => Err(err),
                Ok(mut chunks) => {
                    let next = chunks.next(max_length);
                    let should_transmit = chunks.finalize().should_transmit();
                    Ok((next, should_transmit))
                }
            };
            match read_result {
                Err(ReadableError::ClosedStream | ReadableError::IllegalOrderedRead) => {
                    let removed = state.recv_readable.remove(&id);
                    let err = match state.close_reason.clone() {
                        Some(cause) => {
                            *recv_state = RecvState::ConnectionLost(cause.clone());
                            ReadRejection::ConnectionLost(cause)
                        }
                        None => {
                            *recv_state = RecvState::Stopped;
                            ReadRejection::ClosedStream
                        }
                    };
                    (Poll::Ready(Err(err)), removed, false)
                }
                Ok((next, should_transmit)) => {
                    let (outcome, old_waker) = match next {
                        Ok(Some(chunk)) => (Poll::Ready(Ok(Some(chunk))), None),
                        Ok(None) => {
                            *recv_state = RecvState::Eof;
                            let removed = state.recv_readable.remove(&id);
                            (Poll::Ready(Ok(None)), removed)
                        }
                        Err(ReadError::Blocked) => {
                            if let Some(cause) = state.close_reason.clone() {
                                *recv_state = RecvState::ConnectionLost(cause.clone());
                                let removed = state.recv_readable.remove(&id);
                                (
                                    Poll::Ready(Err(ReadRejection::ConnectionLost(cause))),
                                    removed,
                                )
                            } else {
                                let old = state.recv_readable.insert(id, cx.waker().clone());
                                (Poll::Pending, old)
                            }
                        }
                        Err(ReadError::Reset(code)) => {
                            *recv_state = RecvState::Reset(code);
                            let removed = state.recv_readable.remove(&id);
                            (Poll::Ready(Err(ReadRejection::Reset(code))), removed)
                        }
                    };
                    if should_transmit {
                        state.needs_drive = true;
                    }
                    (outcome, old_waker, should_transmit)
                }
            }
        };

        drop(old_waker);
        if should_transmit {
            self.driver_waker.wake();
        }
        outcome
    }

    pub(super) fn stop_recv_stream(
        &self,
        id: StreamId,
        recv_state: &mut RecvState,
        error_code: VarInt,
    ) -> bool {
        if !matches!(recv_state, RecvState::Open) {
            return false;
        }
        let (sent, old_waker) = {
            let mut state = self.state.lock();
            let old_waker = state.recv_readable.remove(&id);
            let sent = match state.conn.recv_stream(id).stop(error_code) {
                Ok(()) => {
                    state.needs_drive = true;
                    true
                }
                Err(_) => false,
            };
            (sent, old_waker)
        };
        drop(old_waker);
        *recv_state = RecvState::Stopped;
        if sent {
            self.driver_waker.wake();
        }
        sent
    }

    pub(super) fn drop_recv_stream(&self, id: StreamId, recv_state: &RecvState) {
        let (old_waker, wake) = {
            let mut state = self.state.lock();
            let old_waker = state.recv_readable.remove(&id);
            let wake = if state.close_reason.is_none()
                && matches!(recv_state, RecvState::Open)
                && state.conn.recv_stream(id).stop(VarInt::from_u32(0)).is_ok()
            {
                state.needs_drive = true;
                true
            } else {
                false
            };
            (old_waker, wake)
        };
        drop(old_waker);
        if wake {
            self.driver_waker.wake();
        }
    }

    fn poll_open_id(
        &self,
        dir: Dir,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamId, ConnectionError>> {
        let (outcome, old_waker, wake_driver) = {
            let mut state = self.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = waiter_id
                    .take()
                    .and_then(|id| state.open_waiters_mut(dir).remove(&id));
                (Poll::Ready(Err(err)), removed, false)
            } else if let Some(id) = state.conn.streams().open(dir) {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.open_waiters_mut(dir).remove(&wid));
                state.needs_drive = true;
                (Poll::Ready(Ok(id)), removed, true)
            } else {
                let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                let old = state.open_waiters_mut(dir).insert(wid, cx.waker().clone());
                // Wake driver so `STREAMS_BLOCKED` is transmitted promptly.
                state.needs_drive = true;
                (Poll::Pending, old, true)
            }
        };
        drop(old_waker);
        if wake_driver {
            self.driver_waker.wake();
        }
        outcome
    }

    fn cancel_open_waiter(&self, dir: Dir, waiter_id: u64) {
        let removed = self.state.lock().open_waiters_mut(dir).remove(&waiter_id);
        drop(removed);
    }

    fn poll_accept_id(
        &self,
        dir: Dir,
        waiter_id: &mut Option<u64>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamId, ConnectionError>> {
        let (outcome, old_waker) = {
            let mut state = self.state.lock();
            if let Some(id) = state.conn.streams().accept(dir) {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.accept_waiters_mut(dir).remove(&wid));
                (Poll::Ready(Ok(id)), removed)
            } else if let Some(err) = state.close_reason.clone() {
                let removed = waiter_id
                    .take()
                    .and_then(|wid| state.accept_waiters_mut(dir).remove(&wid));
                (Poll::Ready(Err(err)), removed)
            } else {
                let wid = *waiter_id.get_or_insert_with(|| state.alloc_waiter_id());
                let old = state
                    .accept_waiters_mut(dir)
                    .insert(wid, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }

    fn cancel_accept_waiter(&self, dir: Dir, waiter_id: u64) {
        let removed = self.state.lock().accept_waiters_mut(dir).remove(&waiter_id);
        drop(removed);
    }

    fn close_state_and_wake_waiters(
        &self,
        before_unlock: impl FnOnce(Option<&ConnectionError>),
    ) -> Option<ConnectionError> {
        let mut wakers = Vec::new();
        let close_reason = {
            let mut state = self.state.lock();
            state.driver_finished = true;
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.take_all_waiters(&mut wakers);
            before_unlock(state.close_reason.as_ref());
            state.close_reason.clone()
        };
        // Publish `DriverState::exit` under `state.lock()` above (lock-free
        // `OnceLock::set`) and notify observers outside the lock so neither a
        // `driver.terminated()` observer nor a woken stream waiter can ever
        // observe a half-closed state.
        self.driver.notify_changed();
        for waker in wakers {
            waker.wake();
        }
        close_reason
    }
}

/// Shared lifetime guard held by `QuicConnecting`, `QuicConnection`, streams,
/// and waiters. Declared so `HandleOwner` fires only after every application
/// handle has dropped, and closes the QUIC connection cleanly if still open
/// when the final handle drops.
#[derive(Debug)]
pub(super) struct ConnectionHandles {
    shared: Arc<ConnectionShared>,
    _owner: HandleOwner,
}

impl Drop for ConnectionHandles {
    fn drop(&mut self) {
        let should_close = self.shared.state.lock().close_reason.is_none();
        if should_close {
            let now = self.shared.runtime.now();
            self.shared
                .close_local(now, VarInt::from_u32(0), Bytes::new());
        }
    }
}

/// Future resolving to an established [`QuicConnection`] once the QUIC TLS 1.3
/// handshake completes.
///
/// Field declaration order puts `shared` before `handles`: dropping an
/// unpromoted `QuicConnecting` drops the sole `ConnectionHandles` guard, which
/// closes the QUIC handshake promptly and fires `handles_disposed()`.
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicConnecting {
    shared: Arc<ConnectionShared>,
    handles: Option<Arc<ConnectionHandles>>,
}

impl QuicConnecting {
    pub(super) fn new(
        handle: ConnectionHandle,
        conn: Connection,
        endpoint: Weak<EndpointShared>,
        runtime: Arc<dyn QuicRuntime>,
        driver: Driver,
    ) -> (Self, Arc<ConnectionShared>) {
        let shared = Arc::new(ConnectionShared {
            handle,
            endpoint,
            runtime,
            driver: driver.clone(),
            driver_waker: AtomicWaker::new(),
            tx_flush_in_progress: AtomicBool::new(false),
            state: Mutex::new(ConnState {
                conn,
                inbox: VecDeque::new(),
                connected: false,
                close_reason: None,
                endpoint_lost: false,
                driver_finished: false,
                needs_drive: true,
                pending_attachment: None,
                next_waiter_id: 1,
                handshake_waiter: None,
                closed_waiters: HashMap::new(),
                open_bi_waiters: HashMap::new(),
                open_uni_waiters: HashMap::new(),
                accept_bi_waiters: HashMap::new(),
                accept_uni_waiters: HashMap::new(),
                send_writable: HashMap::new(),
                send_stopped: HashMap::new(),
                recv_readable: HashMap::new(),
            }),
        });
        let handles = Arc::new(ConnectionHandles {
            shared: Arc::clone(&shared),
            _owner: HandleOwner { driver },
        });
        (
            Self {
                shared: Arc::clone(&shared),
                handles: Some(handles),
            },
            shared,
        )
    }

    /// Return the connection driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        &self.shared.driver
    }
}

impl Future for QuicConnecting {
    type Output = Result<QuicConnection, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let old_waker;
        {
            let mut state = self.shared.state.lock();
            if let Some(err) = state.close_reason.clone() {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                return Poll::Ready(Err(err));
            }
            if state.connected {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                let Some(handles) = self.handles.take() else {
                    return Poll::Ready(Err(ConnectionError::LocallyClosed));
                };
                return Poll::Ready(Ok(QuicConnection {
                    shared: Arc::clone(&self.shared),
                    handles,
                }));
            }
            old_waker = state.handshake_waiter.replace(cx.waker().clone());
        }
        drop(old_waker);
        Poll::Pending
    }
}

/// Cloneable handle to an established QUIC connection backed by `quinn-proto`.
#[derive(Clone, Debug)]
pub(crate) struct QuicConnection {
    pub(super) shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
}

impl QuicConnection {
    /// Return the connection driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        &self.shared.driver
    }

    /// Attach a protocol-level driver future (such as HTTP/3 control/QPACK
    /// supervision) directly onto this connection's single background driver
    /// task so no second per-connection task is spawned.
    ///
    /// If the QUIC driver has already finished, `task` is dropped immediately
    /// outside the connection lock so its destructor finalizes synchronously.
    pub(crate) fn attach_driver_task(&self, task: BoxUnitFuture) {
        let (dropped_task, wake) = {
            let mut state = self.shared.state.lock();
            if state.driver_finished {
                (Some(task), false)
            } else {
                let prev = state.pending_attachment.replace(task);
                state.needs_drive = true;
                (prev, true)
            }
        };
        drop(dropped_task);
        if wake {
            self.shared.driver_waker.wake();
        }
    }

    /// Return `true` while the QUIC driver just hit its per-poll transmit
    /// datagram budget (`more_possible: true`) and is actively flushing queued
    /// frames on the next immediate turn.
    pub(crate) fn tx_flush_in_progress(&self) -> bool {
        self.shared.tx_flush_in_progress.load(Ordering::Acquire)
    }

    /// Close the QUIC connection with application `error_code` and `reason`.
    pub(crate) fn close(&self, error_code: VarInt, reason: &[u8]) {
        let now = self.shared.runtime.now();
        self.shared
            .close_local(now, error_code, Bytes::copy_from_slice(reason));
    }

    /// Return the terminal [`ConnectionError`] if this connection has already closed.
    pub(crate) fn close_reason(&self) -> Option<ConnectionError> {
        self.shared.state.lock().close_reason.clone()
    }

    /// Wait until this QUIC connection closes and return the [`ConnectionError`].
    pub(crate) fn closed(&self) -> QuicClosed {
        QuicClosed {
            shared: Arc::clone(&self.shared),
            _handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Open a client-initiated bidirectional QUIC stream, waiting for peer
    /// `MAX_STREAMS` credit when exhausted.
    pub(crate) fn open_bi(&self) -> QuicOpenBi {
        QuicOpenBi {
            shared: Arc::clone(&self.shared),
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Open a client-initiated unidirectional QUIC stream, waiting for peer
    /// `MAX_STREAMS` credit when exhausted.
    pub(crate) fn open_uni(&self) -> QuicOpenUni {
        QuicOpenUni {
            shared: Arc::clone(&self.shared),
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Create a reusable acceptor for peer-initiated bidirectional QUIC streams.
    pub(crate) fn accept_bi(&self) -> QuicAcceptBi {
        QuicAcceptBi {
            shared: Arc::clone(&self.shared),
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Create a reusable acceptor for peer-initiated unidirectional QUIC streams.
    pub(crate) fn accept_uni(&self) -> QuicAcceptUni {
        QuicAcceptUni {
            shared: Arc::clone(&self.shared),
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    /// Return the negotiated TLS ALPN protocol bytes (for example `b"h3"`).
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn alpn_protocol(&self) -> Option<Vec<u8>> {
        let state = self.shared.state.lock();
        state
            .conn
            .crypto_session()
            .handshake_data()
            .and_then(|hs| {
                hs.downcast::<quinn_proto::crypto::rustls::HandshakeData>()
                    .ok()
            })
            .and_then(|hs| hs.protocol)
    }

    /// Return the peer's TLS certificate chain once the handshake completes.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        let state = self.shared.state.lock();
        state
            .conn
            .crypto_session()
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .map(|chain| *chain)
    }

    /// Send an unreliable QUIC datagram (RFC 9221), waking the connection driver.
    #[cfg(test)]
    pub(crate) fn send_datagram(&self, data: Bytes) -> Result<(), quinn_proto::SendDatagramError> {
        let res = {
            let mut state = self.shared.state.lock();
            state.conn.datagrams().send(data, true)
        };
        if res.is_ok() {
            self.shared.wake_driver();
        }
        res
    }

    /// Return current QUIC connection statistics.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn stats(&self) -> ConnectionStats {
        self.shared.state.lock().conn.stats()
    }

    /// Override the connection's maximum unacknowledged send window (test helper).
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn set_send_window(&self, send_window: u64) {
        self.shared.state.lock().conn.set_send_window(send_window);
        self.shared.wake_driver();
    }
}

/// Future returned by [`QuicConnection::closed`]. Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicClosed {
    shared: Arc<ConnectionShared>,
    _handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicClosed {
    type Output = ConnectionError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut state = this.shared.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = this
                    .waiter_id
                    .take()
                    .and_then(|id| state.closed_waiters.remove(&id));
                (Poll::Ready(err), removed)
            } else {
                let id = *this
                    .waiter_id
                    .get_or_insert_with(|| state.alloc_waiter_id());
                let old = state.closed_waiters.insert(id, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }
}

impl Drop for QuicClosed {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.shared.state.lock().closed_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Future returned by [`QuicConnection::open_bi`]. Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicOpenBi {
    shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicOpenBi {
    type Output = Result<(QuicSendStream, QuicRecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.shared
            .poll_open_id(Dir::Bi, &mut this.waiter_id, cx)
            .map_ok(|id| {
                (
                    QuicSendStream::new(id, Arc::clone(&this.shared), Arc::clone(&this.handles)),
                    QuicRecvStream::new(id, Arc::clone(&this.shared), Arc::clone(&this.handles)),
                )
            })
    }
}

impl Drop for QuicOpenBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel_open_waiter(Dir::Bi, id);
        }
    }
}

/// Future returned by [`QuicConnection::open_uni`]. Cleans up its waiter slot on drop.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub(crate) struct QuicOpenUni {
    shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for QuicOpenUni {
    type Output = Result<QuicSendStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.shared
            .poll_open_id(Dir::Uni, &mut this.waiter_id, cx)
            .map_ok(|id| {
                QuicSendStream::new(id, Arc::clone(&this.shared), Arc::clone(&this.handles))
            })
    }
}

impl Drop for QuicOpenUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel_open_waiter(Dir::Uni, id);
        }
    }
}

/// Reusable multi-waiter acceptor for peer-initiated bidirectional QUIC streams.
/// Cleans up its waiter slot on drop.
#[must_use = "stream acceptors do nothing unless polled"]
pub(crate) struct QuicAcceptBi {
    shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl QuicAcceptBi {
    /// Poll for the next peer-initiated bidirectional stream.
    pub(crate) fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(QuicSendStream, QuicRecvStream), ConnectionError>> {
        self.shared
            .poll_accept_id(Dir::Bi, &mut self.waiter_id, cx)
            .map_ok(|id| {
                (
                    QuicSendStream::new(id, Arc::clone(&self.shared), Arc::clone(&self.handles)),
                    QuicRecvStream::new(id, Arc::clone(&self.shared), Arc::clone(&self.handles)),
                )
            })
    }
}

impl Drop for QuicAcceptBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel_accept_waiter(Dir::Bi, id);
        }
    }
}

/// Reusable multi-waiter acceptor for peer-initiated unidirectional QUIC streams.
/// Cleans up its waiter slot on drop.
#[must_use = "stream acceptors do nothing unless polled"]
pub(crate) struct QuicAcceptUni {
    shared: Arc<ConnectionShared>,
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl QuicAcceptUni {
    /// Poll for the next peer-initiated unidirectional receive stream.
    pub(crate) fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<QuicRecvStream, ConnectionError>> {
        self.shared
            .poll_accept_id(Dir::Uni, &mut self.waiter_id, cx)
            .map_ok(|id| {
                QuicRecvStream::new(id, Arc::clone(&self.shared), Arc::clone(&self.handles))
            })
    }
}

impl Drop for QuicAcceptUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.shared.cancel_accept_waiter(Dir::Uni, id);
        }
    }
}

pub(super) fn spawn_connection_driver(
    shared: Arc<ConnectionShared>,
    socket: Arc<dyn H3UdpSocket>,
    runtime: Arc<dyn QuicRuntime>,
) {
    let sender = Arc::clone(&socket).create_sender();
    let driver = ConnectionDriver {
        shared,
        socket: Some(socket),
        sender: Some(sender),
        runtime: Arc::clone(&runtime),
        attached_task: None,
        timer: None,
        timer_deadline: None,
        transmit_buf: Vec::new(),
        pending_transmit: None,
        pending_transmit_closed: false,
        drained_sent: false,
        finished: false,
    };
    runtime.spawn(Box::pin(driver));
}

struct ConnectionDriver {
    shared: Arc<ConnectionShared>,
    socket: Option<Arc<dyn H3UdpSocket>>,
    sender: Option<Pin<Box<dyn H3UdpSender>>>,
    runtime: Arc<dyn QuicRuntime>,
    attached_task: Option<BoxUnitFuture>,
    timer: Option<BoxUnitFuture>,
    timer_deadline: Option<Instant>,
    transmit_buf: Vec<u8>,
    pending_transmit: Option<Transmit>,
    pending_transmit_closed: bool,
    drained_sent: bool,
    finished: bool,
}

enum TransmitStep {
    Idle,
    Sent { more_possible: bool },
    Blocked,
}

enum ConnectionExit {
    Finished(Option<ConnectionError>),
    EndpointLost,
    Io(io::Error),
    Stopped,
}

impl ConnectionDriver {
    fn send_drained_once(&mut self) {
        if self.drained_sent {
            return;
        }
        self.drained_sent = true;
        if let Some(endpoint) = self.shared.endpoint.upgrade() {
            endpoint.notify_connection_dropped_without_drain(self.shared.handle);
        }
    }

    fn poll_attached_task(&mut self, cx: &mut Context<'_>) {
        if let Some(task) = self.attached_task.as_mut()
            && task.as_mut().poll(cx).is_ready()
        {
            self.attached_task = None;
        }
    }

    fn finish_attached_task(&mut self, cx: Option<&mut Context<'_>>) {
        let late = {
            let mut state = self.shared.state.lock();
            state.driver_finished = true;
            state.pending_attachment.take()
        };
        if let Some(task) = late {
            let prev = self.attached_task.replace(task);
            drop(prev);
        }
        if let Some(cx) = cx {
            self.poll_attached_task(cx);
        }
        // Drop any still-pending attached task BEFORE releasing socket/driver
        // resources so its destructor (`ActivatedDriver::drop`) drains buffered
        // streams and drops its `TaskGroup` guard synchronously.
        drop(self.attached_task.take());
    }

    fn release_resources(&mut self) {
        // Wake termination observers BEFORE dropping sender/socket handles so
        // `terminated()` never stalls behind a slow destructor.
        self.shared.driver.notify_changed();
        drop(self.timer.take());
        drop(self.sender.take());
        drop(self.socket.take());
        self.shared.driver.mark_disposed();
    }

    fn teardown(&mut self, exit: ConnectionExit, cx: Option<&mut Context<'_>>) {
        self.finished = true;
        self.shared
            .tx_flush_in_progress
            .store(false, Ordering::Release);
        match exit {
            ConnectionExit::Finished(close_reason) => {
                self.send_drained_once();
                let _ = self.shared.close_state_and_wake_waiters(|final_reason| {
                    self.shared.driver.set_finished_without_notify(
                        close_reason.or_else(|| final_reason.cloned()),
                    );
                });
                self.finish_attached_task(cx);
            }
            ConnectionExit::EndpointLost => {
                let _ = self.shared.close_state_and_wake_waiters(|final_reason| {
                    self.shared
                        .driver
                        .set_finished_without_notify(final_reason.cloned());
                });
                self.finish_attached_task(cx);
            }
            ConnectionExit::Io(error) => {
                let _ = self.shared.close_state_and_wake_waiters(|_| {
                    self.shared.driver.set_io_without_notify(error);
                });
                self.finish_attached_task(cx);
                self.send_drained_once();
            }
            ConnectionExit::Stopped => {
                let _ = self.shared.close_state_and_wake_waiters(|_| {
                    self.shared.driver.set_stopped_without_notify();
                });
                self.finish_attached_task(None);
                self.send_drained_once();
            }
        }
        self.release_resources();
    }

    fn drive_transmits(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> Result<TransmitStep, io::Error> {
        let Some(socket) = self.socket.as_ref() else {
            return Ok(TransmitStep::Idle);
        };
        let Some(sender) = self.sender.as_mut() else {
            return Ok(TransmitStep::Idle);
        };

        let mut sent_datagrams = 0usize;
        let mut eintr_retries = 0usize;

        while sent_datagrams < MAX_TRANSMIT_DATAGRAMS {
            let transmit = match self.pending_transmit.take() {
                Some(tx) => tx,
                None => {
                    self.transmit_buf.clear();
                    let mut state = self.shared.state.lock();
                    let mtu = usize::from(state.conn.current_mtu()).max(1);
                    let max_gso = socket
                        .max_transmit_segments()
                        .clamp(1, MAX_TRANSMIT_SEGMENTS)
                        .min((MAX_GSO_PAYLOAD_BYTES / mtu).max(1))
                        .max(1);
                    let is_closed = state.conn.is_closed();
                    match state
                        .conn
                        .poll_transmit(now, max_gso, &mut self.transmit_buf)
                    {
                        Some(tx) => {
                            self.pending_transmit_closed = is_closed;
                            tx
                        }
                        None => {
                            return Ok(if sent_datagrams > 0 {
                                TransmitStep::Sent {
                                    more_possible: false,
                                }
                            } else {
                                TransmitStep::Idle
                            });
                        }
                    }
                }
            };

            let end = transmit.size.min(self.transmit_buf.len());
            let udp_tx = UdpTransmit {
                destination: transmit.destination,
                ecn: ecn_from_proto(transmit.ecn),
                contents: &self.transmit_buf[..end],
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };

            match sender.as_mut().poll_send(cx, &udp_tx) {
                Poll::Ready(Ok(())) => {
                    eintr_retries = 0;
                    let count = match transmit.segment_size {
                        Some(seg) if seg > 0 => end.div_ceil(seg).max(1),
                        _ => 1,
                    };
                    sent_datagrams = sent_datagrams.saturating_add(count);
                }
                Poll::Pending => {
                    self.pending_transmit = Some(transmit);
                    return Ok(TransmitStep::Blocked);
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                    self.pending_transmit = Some(transmit);
                    eintr_retries += 1;
                    if eintr_retries >= MAX_DRIVE_EINTR_RETRIES {
                        cx.waker().wake_by_ref();
                        return Ok(TransmitStep::Blocked);
                    }
                    continue;
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => {
                    // Defensive fallback for custom `H3UdpSender` implementations
                    // that surface `WouldBlock` instead of `Poll::Pending`.
                    self.pending_transmit = Some(transmit);
                    cx.waker().wake_by_ref();
                    return Ok(TransmitStep::Blocked);
                }
                Poll::Ready(Err(err)) => {
                    if should_record_io(DriverRole::Connection, SocketOperation::Send, err.kind()) {
                        return Err(err);
                    }
                }
            }
        }

        Ok(TransmitStep::Sent {
            more_possible: true,
        })
    }

    fn arm_or_check_timer(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let next_timeout = self.shared.state.lock().conn.poll_timeout();
        match next_timeout {
            Some(deadline) if deadline <= now => {
                self.timer_deadline = None;
                self.timer = None;
                true
            }
            Some(deadline) => {
                if self.timer_deadline != Some(deadline) {
                    self.timer_deadline = Some(deadline);
                    self.timer = Some(self.runtime.sleep_until(deadline));
                }
                if let Some(timer) = self.timer.as_mut()
                    && timer.as_mut().poll(cx).is_ready()
                {
                    self.timer_deadline = None;
                    self.timer = None;
                    return true;
                }
                false
            }
            None => {
                self.timer_deadline = None;
                self.timer = None;
                false
            }
        }
    }
}

impl Future for ConnectionDriver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }

        this.shared.driver_waker.register(cx.waker());
        let mut timeout_due = false;
        if let Some(timer) = this.timer.as_mut()
            && timer.as_mut().poll(cx).is_ready()
        {
            this.timer_deadline = None;
            this.timer = None;
            timeout_due = true;
        }

        for round in 0..MAX_DRIVE_ROUNDS_PER_POLL {
            let now = this.runtime.now();
            if this.timer_deadline.is_some_and(|d| d <= now) {
                this.timer_deadline = None;
                this.timer = None;
                timeout_due = true;
            }

            let mut wakers = Vec::new();
            let mut ep_events = Vec::new();
            let mut ep_events_has_drained = false;
            let mut drained = false;
            let mut received_while_closed = false;
            let mut endpoint_lost;
            let close_reason;
            let new_attachment;

            {
                let mut state = this.shared.state.lock();
                state.needs_drive = false;
                new_attachment = state.pending_attachment.take();
                endpoint_lost = state.endpoint_lost;

                // Handle any due timeout atomically inside the state lock BEFORE
                // polling `conn` so a concurrent `close()` cannot overwrite
                // `ConnectionError::TimedOut` with `LocallyClosed` and a due
                // deadline can never be lost across cooperative `Poll::Pending`
                // yields.
                if timeout_due || state.conn.poll_timeout().is_some_and(|d| d <= now) {
                    timeout_due = false;
                    state.conn.handle_timeout(now);
                }

                // Always drain already-queued `inbox` events and `conn.poll()`
                // even when `endpoint_lost` is set so buffered TLS alerts or
                // coalesced GOAWAY + CONNECTION_CLOSE frames are never lost.
                while let Some(ev) = state.inbox.pop_front() {
                    if state.conn.is_closed() {
                        received_while_closed = true;
                    }
                    state.conn.handle_event(ev);
                }

                while let Some(ep_ev) = state.conn.poll_endpoint_events() {
                    if ep_ev.is_drained() {
                        ep_events_has_drained = true;
                        drained = true;
                    }
                    ep_events.push(ep_ev);
                }

                while let Some(ev) = state.conn.poll() {
                    match ev {
                        Event::HandshakeDataReady => {}
                        Event::Connected => {
                            state.connected = true;
                            if let Some(w) = state.handshake_waiter.take() {
                                wakers.push(w);
                            }
                        }
                        Event::ConnectionLost { reason } => {
                            // A real protocol close decoded from buffered
                            // datagrams must supersede a synthetic
                            // `endpoint_lost` `LocallyClosed`.
                            let replace_synthetic = state.endpoint_lost
                                && matches!(
                                    state.close_reason,
                                    Some(ConnectionError::LocallyClosed)
                                );
                            if state.close_reason.is_none() || replace_synthetic {
                                state.close_reason = Some(reason);
                            }
                            state.take_all_waiters(&mut wakers);
                        }
                        Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                            wakers.extend(state.accept_bi_waiters.drain().map(|(_, w)| w));
                        }
                        Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                            wakers.extend(state.accept_uni_waiters.drain().map(|(_, w)| w));
                        }
                        Event::Stream(StreamEvent::Available { dir: Dir::Bi }) => {
                            wakers.extend(state.open_bi_waiters.drain().map(|(_, w)| w));
                        }
                        Event::Stream(StreamEvent::Available { dir: Dir::Uni }) => {
                            wakers.extend(state.open_uni_waiters.drain().map(|(_, w)| w));
                        }
                        Event::Stream(StreamEvent::Readable { id }) => {
                            if let Some(w) = state.recv_readable.remove(&id) {
                                wakers.push(w);
                            }
                        }
                        Event::Stream(StreamEvent::Writable { id }) => {
                            if let Some(w) = state.send_writable.remove(&id) {
                                wakers.push(w);
                            }
                        }
                        Event::Stream(StreamEvent::Stopped { id, .. }) => {
                            if let Some(w) = state.send_writable.remove(&id) {
                                wakers.push(w);
                            }
                            if let Some(list) = state.send_stopped.remove(&id) {
                                wakers.extend(list.into_iter().map(|(_, w)| w));
                            }
                        }
                        Event::Stream(StreamEvent::Finished { id }) => {
                            if let Some(list) = state.send_stopped.remove(&id) {
                                wakers.extend(list.into_iter().map(|(_, w)| w));
                            }
                        }
                        Event::DatagramReceived | Event::DatagramsUnblocked => {}
                    }
                }

                if drained || state.conn.is_drained() {
                    drained = true;
                }
                if endpoint_lost {
                    state
                        .close_reason
                        .get_or_insert(ConnectionError::LocallyClosed);
                    state.take_all_waiters(&mut wakers);
                }
                close_reason = state.close_reason.clone();
            }

            if let Some(task) = new_attachment {
                let prev = this.attached_task.replace(task);
                drop(prev);
            }

            if !ep_events.is_empty() {
                if ep_events_has_drained {
                    this.drained_sent = true;
                }
                if let Some(endpoint) = this.shared.endpoint.upgrade() {
                    endpoint.push_endpoint_events(this.shared.handle, ep_events);
                } else {
                    endpoint_lost = true;
                }
            }

            for waker in wakers {
                waker.wake();
            }

            if endpoint_lost {
                this.teardown(ConnectionExit::EndpointLost, Some(cx));
                return Poll::Ready(());
            }

            if drained {
                this.teardown(ConnectionExit::Finished(close_reason), Some(cx));
                return Poll::Ready(());
            }

            //= references/rfc/rfc9000.txt#section-10.2.2
            //# While otherwise identical to the closing state, an
            //# endpoint in the draining state MUST NOT send any packets.
            // Discard any cached pre-close STREAM/GSO datagram on transition to
            // Closing/Draining, and discard any cached Closing packet when a
            // peer event arrives while already closed (`Closed -> Draining`
            // suppresses further packets; non-close packets in `Closed` re-arm
            // `quinn-proto`'s close packet cleanly).
            if this.pending_transmit.is_some()
                && ((!this.pending_transmit_closed && close_reason.is_some())
                    || (this.pending_transmit_closed && received_while_closed))
            {
                this.pending_transmit = None;
            }

            // Flush already-queued QUIC frames (such as stream `RESET_STREAM`,
            // `STOP_SENDING`, or `FIN`) BEFORE polling the attached protocol
            // supervisor so a concurrent graceful shutdown (`all_senders_dropped`
            // or pool retirement) cannot call `conn.close(H3_NO_ERROR)` and
            // discard unsent stream frames before they hit the wire.
            let tx_step = match this.drive_transmits(cx, now) {
                Ok(step) => step,
                Err(err) => {
                    this.teardown(ConnectionExit::Io(err), Some(cx));
                    return Poll::Ready(());
                }
            };

            // Drive any attached protocol supervisor (HTTP/3 control/QPACK/GOAWAY
            // and retirement) on EVERY pass — including when TX hit its batch
            // budget (`more_possible: true`) or is backpressured (`Blocked`) —
            // so GOAWAY, control errors, and retirement are never starved during
            // sustained uploads. Expose active TX burst flushing so graceful
            // `all_senders_dropped` waits for the finite tail to hit the wire.
            let flushing_burst = matches!(
                tx_step,
                TransmitStep::Sent {
                    more_possible: true
                }
            );
            this.shared
                .tx_flush_in_progress
                .store(flushing_burst, Ordering::Release);
            this.poll_attached_task(cx);
            if flushing_burst {
                this.shared
                    .tx_flush_in_progress
                    .store(false, Ordering::Release);
            }

            let mut should_loop = false;
            match tx_step {
                TransmitStep::Sent {
                    more_possible: true,
                } => {
                    let _ = this.arm_or_check_timer(cx, this.runtime.now());
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                TransmitStep::Blocked => {
                    if this.arm_or_check_timer(cx, this.runtime.now()) {
                        timeout_due = true;
                        should_loop = true;
                    } else {
                        return Poll::Pending;
                    }
                }
                TransmitStep::Sent {
                    more_possible: false,
                } => {
                    should_loop = true;
                }
                TransmitStep::Idle => {}
            }

            if !matches!(tx_step, TransmitStep::Blocked) {
                let state = this.shared.state.lock();
                if state.needs_drive
                    || !state.inbox.is_empty()
                    || state.endpoint_lost
                    || state.pending_attachment.is_some()
                {
                    should_loop = true;
                }
                drop(state);

                if this.arm_or_check_timer(cx, this.runtime.now()) {
                    timeout_due = true;
                    should_loop = true;
                }
            }

            if !should_loop {
                return Poll::Pending;
            }
            if round + 1 == MAX_DRIVE_ROUNDS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown(ConnectionExit::Stopped, None);
        }
    }
}
