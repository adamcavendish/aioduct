//! Server-side QUIC connection driver, handshake future, and connection handles
//! built directly over `quinn_proto::Connection`.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use atomic_waker::AtomicWaker;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn_proto::{
    Chunk, Connection as ProtoConnection, ConnectionError, ConnectionEvent, ConnectionHandle,
    ConnectionStats, Dir, Event, FinishError, ReadError as ProtoReadError, ReadableError,
    StreamEvent, StreamId, Transmit, VarInt, WriteError as ProtoWriteError,
};

use super::endpoint::EndpointShared;
use super::runtime::{BoxUnitFuture, ServerRuntime};
use super::stream::{ClosedStream, ReadError, RecvState, RecvStream, SendStream, WriteError};
use super::udp::{ServerUdpSender, ServerUdpSocket, UdpTransmit, ecn_from_proto};

const MAX_TRANSMIT_SEGMENTS: usize = 10;
const MAX_GSO_PAYLOAD_BYTES: usize = 65_487;
const MAX_TRANSMIT_DATAGRAMS: usize = 20;
const MAX_DRIVE_EINTR_RETRIES: usize = 8;
const MAX_DRIVE_ROUNDS_PER_POLL: usize = 8;

static NEXT_STABLE_ID: AtomicUsize = AtomicUsize::new(1);

pub(super) struct ConnectionShared {
    stable_id: usize,
    handle: ConnectionHandle,
    endpoint: Weak<EndpointShared>,
    runtime: Arc<dyn ServerRuntime>,
    driver_waker: AtomicWaker,
    state: Mutex<ConnState>,
}

impl fmt::Debug for ConnectionShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionShared")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

struct ConnState {
    conn: ProtoConnection,
    inbox: VecDeque<ConnectionEvent>,
    connected: bool,
    close_reason: Option<ConnectionError>,
    endpoint_lost: bool,
    needs_drive: bool,
    next_waiter_id: u64,
    handshake_waiter: Option<Waker>,
    handshake_data_waiter: Option<Waker>,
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
        if let Some(w) = self.handshake_data_waiter.take() {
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
    ) -> Poll<Result<usize, WriteError>> {
        let (outcome, old_waker, wake) = {
            let mut state = self.state.lock();
            if let Some(err) = state.close_reason.clone() {
                let removed = state.send_writable.remove(&id);
                (
                    Poll::Ready(Err(WriteError::ConnectionLost(err))),
                    removed,
                    false,
                )
            } else {
                match state.conn.send_stream(id).write(buf) {
                    Ok(n) => {
                        state.needs_drive = true;
                        (Poll::Ready(Ok(n)), None, true)
                    }
                    Err(ProtoWriteError::Blocked) => {
                        let old = state.send_writable.insert(id, cx.waker().clone());
                        state.needs_drive = true;
                        (Poll::Pending, old, true)
                    }
                    Err(ProtoWriteError::Stopped(code)) => {
                        let removed = state.send_writable.remove(&id);
                        (Poll::Ready(Err(WriteError::Stopped(code))), removed, false)
                    }
                    Err(ProtoWriteError::ClosedStream) => {
                        let removed = state.send_writable.remove(&id);
                        (Poll::Ready(Err(WriteError::ClosedStream)), removed, false)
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

    pub(super) fn finish_send_stream(&self, id: StreamId) -> Result<(), ClosedStream> {
        let (res, wake) = {
            let mut state = self.state.lock();
            match state.conn.send_stream(id).finish() {
                Ok(()) => {
                    state.needs_drive = true;
                    (Ok(()), true)
                }
                Err(FinishError::Stopped(code)) => {
                    let wake = state.conn.send_stream(id).reset(code).is_ok();
                    if wake {
                        state.needs_drive = true;
                    }
                    // Match `quinn::SendStream::finish`: `Stopped` still resolves `Ok(())`
                    // and surfaces the stop code through `stopped()` / `write()`.
                    (Ok(()), wake)
                }
                Err(FinishError::ClosedStream) => (Err(ClosedStream), false),
            }
        };
        if wake {
            self.driver_waker.wake();
        }
        res
    }

    pub(super) fn reset_send_stream(
        &self,
        id: StreamId,
        locally_reset: &std::sync::atomic::AtomicBool,
        error_code: VarInt,
    ) -> Result<(), ClosedStream> {
        let (res, old_writable, stopped_wakers) = {
            let mut state = self.state.lock();
            let old_writable = state.send_writable.remove(&id);
            let res = match state.conn.send_stream(id).reset(error_code) {
                Ok(()) => {
                    state.needs_drive = true;
                    locally_reset.store(true, std::sync::atomic::Ordering::Release);
                    Ok(())
                }
                Err(_) => Err(ClosedStream),
            };
            let stopped_wakers = state.send_stopped.remove(&id);
            (res, old_writable, stopped_wakers)
        };
        drop(old_writable);
        if let Some(list) = stopped_wakers {
            for (_, waker) in list {
                waker.wake();
            }
        }
        if res.is_ok() {
            self.driver_waker.wake();
        }
        res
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
        locally_reset: &std::sync::atomic::AtomicBool,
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
                Err(_) => {
                    let removed = waiter_id
                        .take()
                        .and_then(|wid| state.remove_stopped_waiter(id, wid));
                    (Poll::Ready(Ok(None)), removed)
                }
                Ok(None) if locally_reset.load(std::sync::atomic::Ordering::Acquire) => {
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
        ordered: bool,
    ) -> Poll<Result<Option<Chunk>, ReadError>> {
        let (outcome, old_waker, should_transmit) = {
            let mut state = self.state.lock();
            let read_result = match state.conn.recv_stream(id).read(ordered) {
                Err(err) => Err(err),
                Ok(mut chunks) => {
                    let next = chunks.next(max_length);
                    let should_transmit = chunks.finalize().should_transmit();
                    Ok((next, should_transmit))
                }
            };
            match read_result {
                Err(ReadableError::IllegalOrderedRead) => {
                    let removed = state.recv_readable.remove(&id);
                    (
                        Poll::Ready(Err(ReadError::IllegalOrderedRead)),
                        removed,
                        false,
                    )
                }
                Err(ReadableError::ClosedStream) => {
                    let removed = state.recv_readable.remove(&id);
                    let err = match state.close_reason.clone() {
                        Some(cause) => {
                            *recv_state = RecvState::ConnectionLost(cause.clone());
                            ReadError::ConnectionLost(cause)
                        }
                        None => {
                            *recv_state = RecvState::Stopped;
                            ReadError::ClosedStream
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
                        Err(ProtoReadError::Blocked) => {
                            if let Some(cause) = state.close_reason.clone() {
                                *recv_state = RecvState::ConnectionLost(cause.clone());
                                let removed = state.recv_readable.remove(&id);
                                (Poll::Ready(Err(ReadError::ConnectionLost(cause))), removed)
                            } else {
                                let old = state.recv_readable.insert(id, cx.waker().clone());
                                (Poll::Pending, old)
                            }
                        }
                        Err(ProtoReadError::Reset(code)) => {
                            *recv_state = RecvState::Reset(code);
                            let removed = state.recv_readable.remove(&id);
                            (Poll::Ready(Err(ReadError::Reset(code))), removed)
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
    ) -> Result<(), ClosedStream> {
        if !matches!(recv_state, RecvState::Open) {
            return Err(ClosedStream);
        }
        let (res, old_waker) = {
            let mut state = self.state.lock();
            let old_waker = state.recv_readable.remove(&id);
            let res = match state.conn.recv_stream(id).stop(error_code) {
                Ok(()) => {
                    state.needs_drive = true;
                    Ok(())
                }
                Err(_) => Err(ClosedStream),
            };
            (res, old_waker)
        };
        drop(old_waker);
        *recv_state = RecvState::Stopped;
        if res.is_ok() {
            self.driver_waker.wake();
        }
        res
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
}

#[derive(Debug)]
pub(super) struct ConnectionHandles {
    shared: Arc<ConnectionShared>,
}

impl Deref for ConnectionHandles {
    type Target = ConnectionShared;

    fn deref(&self) -> &ConnectionShared {
        &self.shared
    }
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

/// In-progress server-side QUIC handshake future.
#[derive(Debug)]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Connecting {
    shared: Arc<ConnectionShared>,
    handles: Option<Arc<ConnectionHandles>>,
}

impl Connecting {
    pub(super) fn new(
        handle: ConnectionHandle,
        conn: ProtoConnection,
        endpoint: Weak<EndpointShared>,
        runtime: Arc<dyn ServerRuntime>,
    ) -> (Self, Arc<ConnectionShared>) {
        let shared = Arc::new(ConnectionShared {
            stable_id: NEXT_STABLE_ID.fetch_add(1, Ordering::Relaxed),
            handle,
            endpoint,
            runtime,
            driver_waker: AtomicWaker::new(),
            state: Mutex::new(ConnState {
                conn,
                inbox: VecDeque::new(),
                connected: false,
                close_reason: None,
                endpoint_lost: false,
                needs_drive: true,
                next_waiter_id: 1,
                handshake_waiter: None,
                handshake_data_waiter: None,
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
        });
        (
            Self {
                shared: Arc::clone(&shared),
                handles: Some(handles),
            },
            shared,
        )
    }

    /// Enter 0-RTT early-data mode immediately if the server accepted early data
    /// on this handshake, returning `(Connection, ZeroRttAccepted)` or `Err(self)`
    /// when 0-RTT was not enabled/accepted.
    pub fn into_0rtt(mut self) -> Result<(Connection, ZeroRttAccepted), Self> {
        let has_0rtt = self.shared.state.lock().conn.has_0rtt();
        if !has_0rtt {
            return Err(self);
        }
        let Some(handles) = self.handles.take() else {
            return Err(self);
        };
        let conn = Connection {
            handles: Arc::clone(&handles),
        };
        let accepted = ZeroRttAccepted { handles };
        Ok((conn, accepted))
    }

    /// Wait until TLS handshake data (including SNI and ALPN) becomes available.
    pub async fn handshake_data(&mut self) -> Result<Box<dyn Any>, ConnectionError> {
        std::future::poll_fn(|cx| {
            let (outcome, old_waker) = {
                let mut state = self.shared.state.lock();
                if let Some(data) = state.conn.crypto_session().handshake_data() {
                    let old = state.handshake_data_waiter.take();
                    (Poll::Ready(Ok(data)), old)
                } else if let Some(err) = state.close_reason.clone() {
                    let old = state.handshake_data_waiter.take();
                    (Poll::Ready(Err(err)), old)
                } else {
                    let old = state.handshake_data_waiter.replace(cx.waker().clone());
                    (Poll::Pending, old)
                }
            };
            drop(old_waker);
            outcome
        })
        .await
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;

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
                return Poll::Ready(Ok(Connection { handles }));
            }
            old_waker = state.handshake_waiter.replace(cx.waker().clone());
        }
        drop(old_waker);
        Poll::Pending
    }
}

/// Future returned by [`Connecting::into_0rtt`] that resolves once the 1-RTT
/// handshake completes (or fails).
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct ZeroRttAccepted {
    handles: Arc<ConnectionHandles>,
}

impl Future for ZeroRttAccepted {
    type Output = Result<(), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let old_waker;
        {
            let mut state = self.handles.state.lock();
            if state.connected {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = state.close_reason.clone() {
                old_waker = state.handshake_waiter.take();
                drop(state);
                drop(old_waker);
                return Poll::Ready(Err(err));
            }
            old_waker = state.handshake_waiter.replace(cx.waker().clone());
        }
        drop(old_waker);
        Poll::Pending
    }
}

/// Cloneable handle to an established server-side QUIC connection.
#[derive(Clone, Debug)]
pub struct Connection {
    handles: Arc<ConnectionHandles>,
}

impl Connection {
    pub(crate) fn runtime(&self) -> &dyn ServerRuntime {
        self.handles.runtime.as_ref()
    }

    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let now = self.handles.runtime.now();
        self.handles
            .close_local(now, error_code, Bytes::copy_from_slice(reason));
    }

    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.handles.state.lock().close_reason.clone()
    }

    pub fn closed(&self) -> Closed {
        Closed {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    pub fn open_bi(&self) -> OpenBi {
        OpenBi {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    pub fn open_uni(&self) -> OpenUni {
        OpenUni {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    pub fn accept_bi(&self) -> AcceptBi {
        AcceptBi {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    pub fn accept_uni(&self) -> AcceptUni {
        AcceptUni {
            handles: Arc::clone(&self.handles),
            waiter_id: None,
        }
    }

    pub fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.handles
            .state
            .lock()
            .conn
            .crypto_session()
            .handshake_data()
    }

    pub fn set_max_concurrent_bi_streams(&self, count: VarInt) {
        {
            let mut state = self.handles.state.lock();
            state.conn.set_max_concurrent_streams(Dir::Bi, count);
            state.needs_drive = true;
        }
        self.handles.driver_waker.wake();
    }

    pub fn set_max_concurrent_uni_streams(&self, count: VarInt) {
        {
            let mut state = self.handles.state.lock();
            state.conn.set_max_concurrent_streams(Dir::Uni, count);
            state.needs_drive = true;
        }
        self.handles.driver_waker.wake();
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.handles.state.lock().conn.remote_address()
    }

    pub fn stats(&self) -> ConnectionStats {
        self.handles.state.lock().conn.stats()
    }

    pub fn stable_id(&self) -> usize {
        self.handles.stable_id
    }

    /// Return `true` if 0-RTT early data was enabled/accepted on this server connection.
    pub fn has_0rtt(&self) -> bool {
        self.handles.state.lock().conn.has_0rtt()
    }

    /// Return `true` while the TLS/QUIC handshake is still in progress.
    pub fn is_handshaking(&self) -> bool {
        self.handles.state.lock().conn.is_handshaking()
    }
}

/// Future returned by [`Connection::closed`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Closed {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for Closed {
    type Output = ConnectionError;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut state = this.handles.state.lock();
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

impl Drop for Closed {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.handles.state.lock().closed_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Future returned by [`Connection::open_bi`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct OpenBi {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for OpenBi {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_open_id(Dir::Bi, &mut this.waiter_id, cx)
            .map_ok(|id| {
                (
                    SendStream::new(id, Arc::clone(&this.handles)),
                    RecvStream::new(id, Arc::clone(&this.handles)),
                )
            })
    }
}

impl Drop for OpenBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_open_waiter(Dir::Bi, id);
        }
    }
}

/// Future returned by [`Connection::open_uni`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct OpenUni {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for OpenUni {
    type Output = Result<SendStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_open_id(Dir::Uni, &mut this.waiter_id, cx)
            .map_ok(|id| SendStream::new(id, Arc::clone(&this.handles)))
    }
}

impl Drop for OpenUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_open_waiter(Dir::Uni, id);
        }
    }
}

/// Future returned by [`Connection::accept_bi`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct AcceptBi {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for AcceptBi {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_accept_id(Dir::Bi, &mut this.waiter_id, cx)
            .map_ok(|id| {
                (
                    SendStream::new(id, Arc::clone(&this.handles)),
                    RecvStream::new(id, Arc::clone(&this.handles)),
                )
            })
    }
}

impl Drop for AcceptBi {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_accept_waiter(Dir::Bi, id);
        }
    }
}

/// Future returned by [`Connection::accept_uni`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct AcceptUni {
    handles: Arc<ConnectionHandles>,
    waiter_id: Option<u64>,
}

impl Future for AcceptUni {
    type Output = Result<RecvStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        this.handles
            .poll_accept_id(Dir::Uni, &mut this.waiter_id, cx)
            .map_ok(|id| RecvStream::new(id, Arc::clone(&this.handles)))
    }
}

impl Drop for AcceptUni {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            self.handles.cancel_accept_waiter(Dir::Uni, id);
        }
    }
}

pub(super) fn spawn_connection_driver(
    shared: Arc<ConnectionShared>,
    socket: Arc<dyn ServerUdpSocket>,
) {
    let runtime = Arc::clone(&shared.runtime);
    let sender = Arc::clone(&socket).create_sender();
    let driver = ConnectionDriver {
        shared,
        socket: Some(socket),
        sender: Some(sender),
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
    socket: Option<Arc<dyn ServerUdpSocket>>,
    sender: Option<Pin<Box<dyn ServerUdpSender>>>,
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

    fn teardown(&mut self) {
        self.finished = true;
        self.send_drained_once();
        let mut wakers = Vec::new();
        {
            let mut state = self.shared.state.lock();
            state
                .close_reason
                .get_or_insert(ConnectionError::LocallyClosed);
            state.take_all_waiters(&mut wakers);
        }
        for waker in wakers {
            waker.wake();
        }
        drop(self.timer.take());
        drop(self.sender.take());
        drop(self.socket.take());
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
                    self.pending_transmit = Some(transmit);
                    cx.waker().wake_by_ref();
                    return Ok(TransmitStep::Blocked);
                }
                Poll::Ready(Err(err)) => {
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::PermissionDenied
                    ) {
                        // Treat transient peer unreachable / ICMP errors as packet loss on the server.
                        continue;
                    }
                    return Err(err);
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
                    self.timer = Some(self.shared.runtime.sleep_until(deadline));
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
            let now = this.shared.runtime.now();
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

            {
                let mut state = this.shared.state.lock();
                state.needs_drive = false;
                endpoint_lost = state.endpoint_lost;

                if timeout_due || state.conn.poll_timeout().is_some_and(|d| d <= now) {
                    timeout_due = false;
                    state.conn.handle_timeout(now);
                }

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
                        Event::HandshakeDataReady => {
                            if let Some(w) = state.handshake_data_waiter.take() {
                                wakers.push(w);
                            }
                        }
                        Event::Connected => {
                            state.connected = true;
                            if let Some(w) = state.handshake_waiter.take() {
                                wakers.push(w);
                            }
                            if let Some(w) = state.handshake_data_waiter.take() {
                                wakers.push(w);
                            }
                        }
                        Event::ConnectionLost { reason } => {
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

            if endpoint_lost || drained {
                this.teardown();
                return Poll::Ready(());
            }

            if this.pending_transmit.is_some()
                && ((!this.pending_transmit_closed && close_reason.is_some())
                    || (this.pending_transmit_closed && received_while_closed))
            {
                this.pending_transmit = None;
            }

            let tx_step = match this.drive_transmits(cx, now) {
                Ok(step) => step,
                Err(_) => {
                    this.teardown();
                    return Poll::Ready(());
                }
            };

            let mut should_loop = false;
            match tx_step {
                TransmitStep::Sent {
                    more_possible: true,
                } => {
                    let _ = this.arm_or_check_timer(cx, this.shared.runtime.now());
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                TransmitStep::Blocked => {
                    if this.arm_or_check_timer(cx, this.shared.runtime.now()) {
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
                if state.needs_drive || !state.inbox.is_empty() || state.endpoint_lost {
                    should_loop = true;
                }
                drop(state);
                if this.arm_or_check_timer(cx, this.shared.runtime.now()) {
                    timeout_due = true;
                    should_loop = true;
                }
            }

            if !should_loop {
                break;
            }
            if round + 1 == MAX_DRIVE_ROUNDS_PER_POLL {
                cx.waker().wake_by_ref();
                break;
            }
        }

        Poll::Pending
    }
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown();
        }
    }
}
