//! Server-side async QUIC endpoint driver built directly on `quinn_proto::Endpoint`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::{Future, IntoFuture};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use atomic_waker::AtomicWaker;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_proto::{
    ConnectionError, ConnectionHandle, DatagramEvent, Endpoint as ProtoEndpoint, EndpointConfig,
    EndpointEvent, Incoming as ProtoIncoming, ServerConfig, VarInt,
};

use super::connection::{Connecting, Connection, ConnectionShared, spawn_connection_driver};
use super::runtime::{ServerRuntime, TokioServerRuntime};
use super::udp::{
    EcnCodepoint, ServerUdpSender, ServerUdpSocket, UDP_BATCH_SIZE, UdpRecvMeta, UdpTransmit,
    ecn_from_proto, ecn_to_proto,
};

const MAX_RECV_LOOPS_PER_POLL: usize = 32;
const MAX_STATELESS_RESPONSES: usize = 64;
const MAX_GRO_SEGMENTS: usize = 64;

/// Basic operational counters exposed by [`Endpoint::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndpointStats {
    pub accepted_handshakes: u64,
}

struct OwnedTransmit {
    destination: SocketAddr,
    ecn: Option<EcnCodepoint>,
    contents: Vec<u8>,
    segment_size: Option<usize>,
    src_ip: Option<IpAddr>,
}

pub(super) struct EndpointShared {
    inner: Mutex<EndpointInner>,
    driver_waker: AtomicWaker,
    socket: Arc<dyn ServerUdpSocket>,
    runtime: Arc<dyn ServerRuntime>,
}

impl fmt::Debug for EndpointShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointShared").finish_non_exhaustive()
    }
}

struct EndpointInner {
    endpoint: ProtoEndpoint,
    connections: HashMap<ConnectionHandle, Arc<ConnectionShared>>,
    events: VecDeque<(ConnectionHandle, EndpointEvent)>,
    incoming: VecDeque<ProtoIncoming>,
    stateless_responses: VecDeque<OwnedTransmit>,
    next_waiter_id: u64,
    accept_waiters: HashMap<u64, Waker>,
    idle_waiters: HashMap<u64, Waker>,
    closing: bool,
    alive_handles: usize,
    driver_alive: bool,
    stats: EndpointStats,
}

impl EndpointInner {
    fn alloc_waiter_id(&mut self) -> u64 {
        let id = self.next_waiter_id;
        self.next_waiter_id = id.wrapping_add(1);
        id
    }

    fn queue_response(&mut self, tx: quinn_proto::Transmit, buf: &[u8]) {
        if self.stateless_responses.len() < MAX_STATELESS_RESPONSES {
            let end = tx.size.min(buf.len());
            self.stateless_responses.push_back(OwnedTransmit {
                destination: tx.destination,
                ecn: ecn_from_proto(tx.ecn),
                contents: buf[..end].to_vec(),
                segment_size: tx.segment_size,
                src_ip: tx.src_ip,
            });
        }
    }
}

impl EndpointShared {
    pub(super) fn push_endpoint_events(
        &self,
        handle: ConnectionHandle,
        events: impl IntoIterator<Item = EndpointEvent>,
    ) {
        let mut inner = self.inner.lock();
        if !inner.driver_alive {
            return;
        }
        for event in events {
            inner.events.push_back((handle, event));
        }
        drop(inner);
        self.driver_waker.wake();
    }

    pub(super) fn notify_connection_dropped_without_drain(&self, handle: ConnectionHandle) {
        let mut inner = self.inner.lock();
        if !inner.driver_alive {
            return;
        }
        inner.events.push_back((handle, EndpointEvent::drained()));
        drop(inner);
        self.driver_waker.wake();
    }

    fn ignore_incoming(&self, incoming: ProtoIncoming) {
        let mut inner = self.inner.lock();
        inner.endpoint.ignore(incoming);
    }

    fn refuse_incoming(&self, incoming: ProtoIncoming) {
        let mut buf = Vec::new();
        let wake = {
            let mut inner = self.inner.lock();
            let tx = inner.endpoint.refuse(incoming, &mut buf);
            inner.queue_response(tx, &buf);
            inner.driver_alive
        };
        if wake {
            self.driver_waker.wake();
        }
    }

    fn accept_incoming(
        self: &Arc<Self>,
        incoming: ProtoIncoming,
    ) -> Result<Connecting, ConnectionError> {
        let now = self.runtime.now();
        let mut buf = Vec::new();
        let accepted = {
            let mut inner = self.inner.lock();
            if inner.closing || !inner.driver_alive {
                inner.endpoint.ignore(incoming);
                return Err(ConnectionError::LocallyClosed);
            }
            match inner.endpoint.accept(incoming, now, &mut buf, None) {
                Ok((handle, conn)) => {
                    inner.stats.accepted_handshakes =
                        inner.stats.accepted_handshakes.saturating_add(1);
                    let (connecting, conn_shared) = Connecting::new(
                        handle,
                        conn,
                        Arc::downgrade(self),
                        Arc::clone(&self.runtime),
                    );
                    inner.connections.insert(handle, Arc::clone(&conn_shared));
                    Ok((connecting, conn_shared))
                }
                Err(err) => {
                    if let Some(tx) = err.response {
                        inner.queue_response(tx, &buf);
                    }
                    Err(err.cause)
                }
            }
        };

        match accepted {
            Ok((connecting, conn_shared)) => {
                spawn_connection_driver(conn_shared, Arc::clone(&self.socket));
                Ok(connecting)
            }
            Err(cause) => {
                self.driver_waker.wake();
                Err(cause)
            }
        }
    }
}

/// Cloneable handle to an async server QUIC endpoint.
#[derive(Debug)]
pub struct Endpoint {
    shared: Arc<EndpointShared>,
}

impl Clone for Endpoint {
    fn clone(&self) -> Self {
        let mut inner = self.shared.inner.lock();
        inner.alive_handles = inner.alive_handles.saturating_add(1);
        drop(inner);
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let wake = {
            let mut inner = self.shared.inner.lock();
            inner.alive_handles = inner.alive_handles.saturating_sub(1);
            inner.alive_handles == 0
        };
        if wake {
            self.shared.driver_waker.wake();
        }
    }
}

impl Endpoint {
    /// Bind a Tokio OS UDP socket at `addr` and start a server endpoint.
    pub fn server(server_config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        Self::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(TokioServerRuntime),
        )
    }

    /// Wrap a standard [`UdpSocket`] using `runtime` and start a server endpoint.
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: UdpSocket,
        runtime: Arc<dyn ServerRuntime>,
    ) -> io::Result<Self> {
        let wrapped = runtime.wrap_udp_socket(socket)?;
        Self::new_with_socket(config, server_config, wrapped, runtime)
    }

    /// Start a server endpoint over any custom [`ServerUdpSocket`] (such as DPDK).
    pub fn new_with_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn ServerUdpSocket>,
        runtime: Arc<dyn ServerRuntime>,
    ) -> io::Result<Self> {
        let allow_mtud = !socket.may_fragment();
        let max_udp = (config.get_max_udp_payload_size().min(64 * 1024) as usize).max(1200);
        let gro = socket.max_receive_segments().clamp(1, MAX_GRO_SEGMENTS);
        let slot_len = max_udp.saturating_mul(gro);

        let endpoint = ProtoEndpoint::new(
            Arc::new(config),
            server_config.map(Arc::new),
            allow_mtud,
            None,
        );
        let shared = Arc::new(EndpointShared {
            inner: Mutex::new(EndpointInner {
                endpoint,
                connections: HashMap::new(),
                events: VecDeque::new(),
                incoming: VecDeque::new(),
                stateless_responses: VecDeque::new(),
                next_waiter_id: 1,
                accept_waiters: HashMap::new(),
                idle_waiters: HashMap::new(),
                closing: false,
                alive_handles: 1,
                driver_alive: true,
                stats: EndpointStats::default(),
            }),
            driver_waker: AtomicWaker::new(),
            socket,
            runtime,
        });

        let recv_buf = vec![0u8; slot_len.saturating_mul(UDP_BATCH_SIZE)].into_boxed_slice();
        let recv_meta = vec![UdpRecvMeta::default(); UDP_BATCH_SIZE].into_boxed_slice();
        let driver = EndpointDriver {
            shared: Some(Arc::clone(&shared)),
            stateless_sender: None,
            recv_buf,
            recv_meta,
            slot_len,
            response_buf: Vec::new(),
            finished: false,
        };
        shared.runtime.spawn(Box::pin(driver));

        Ok(Self { shared })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }

    pub fn stats(&self) -> EndpointStats {
        self.shared.inner.lock().stats
    }

    /// Replace the server configuration used for subsequent incoming QUIC handshakes.
    pub fn set_server_config(&self, server_config: Option<Arc<ServerConfig>>) {
        self.shared
            .inner
            .lock()
            .endpoint
            .set_server_config(server_config);
    }

    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            waiter_id: None,
        }
    }

    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let (conns, accept_wakers) = {
            let mut inner = self.shared.inner.lock();
            inner.closing = true;
            while let Some(inc) = inner.incoming.pop_front() {
                inner.endpoint.ignore(inc);
            }
            let conns = inner.connections.values().cloned().collect::<Vec<_>>();
            let accept_wakers = inner
                .accept_waiters
                .drain()
                .map(|(_, w)| w)
                .collect::<Vec<_>>();
            (conns, accept_wakers)
        };
        let now = self.shared.runtime.now();
        for conn in conns {
            conn.close_local(now, error_code, reason.clone());
        }
        for waker in accept_wakers {
            waker.wake();
        }
        self.shared.driver_waker.wake();
    }

    pub async fn wait_idle(&self) {
        WaitIdle {
            shared: &self.shared,
            waiter_id: None,
        }
        .await;
    }
}

struct WaitIdle<'a> {
    shared: &'a EndpointShared,
    waiter_id: Option<u64>,
}

impl Future for WaitIdle<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut inner = this.shared.inner.lock();
            if inner.connections.is_empty() || !inner.driver_alive {
                let removed = this
                    .waiter_id
                    .take()
                    .and_then(|id| inner.idle_waiters.remove(&id));
                (Poll::Ready(()), removed)
            } else {
                let id = *this
                    .waiter_id
                    .get_or_insert_with(|| inner.alloc_waiter_id());
                let old = inner.idle_waiters.insert(id, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }
}

impl Drop for WaitIdle<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.shared.inner.lock().idle_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Future returned by [`Endpoint::accept`].
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Accept<'a> {
    endpoint: &'a Endpoint,
    waiter_id: Option<u64>,
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let (outcome, old_waker) = {
            let mut inner = this.endpoint.shared.inner.lock();
            if let Some(raw) = inner.incoming.pop_front() {
                let removed = this
                    .waiter_id
                    .take()
                    .and_then(|id| inner.accept_waiters.remove(&id));
                (
                    Poll::Ready(Some(Incoming {
                        inner: Some(raw),
                        shared: Arc::clone(&this.endpoint.shared),
                    })),
                    removed,
                )
            } else if inner.closing || !inner.driver_alive {
                let removed = this
                    .waiter_id
                    .take()
                    .and_then(|id| inner.accept_waiters.remove(&id));
                (Poll::Ready(None), removed)
            } else {
                let id = *this
                    .waiter_id
                    .get_or_insert_with(|| inner.alloc_waiter_id());
                let old = inner.accept_waiters.insert(id, cx.waker().clone());
                (Poll::Pending, old)
            }
        };
        drop(old_waker);
        outcome
    }
}

impl Drop for Accept<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.waiter_id.take() {
            let removed = self.endpoint.shared.inner.lock().accept_waiters.remove(&id);
            drop(removed);
        }
    }
}

/// Pending incoming QUIC handshake awaiting acceptance, refusal, or ignore.
#[derive(Debug)]
pub struct Incoming {
    inner: Option<ProtoIncoming>,
    shared: Arc<EndpointShared>,
}

impl Incoming {
    pub fn remote_address(&self) -> SocketAddr {
        self.inner.as_ref().map_or_else(
            || SocketAddr::from(([0, 0, 0, 0], 0)),
            ProtoIncoming::remote_address,
        )
    }

    pub fn accept(mut self) -> Result<Connecting, ConnectionError> {
        let Some(raw) = self.inner.take() else {
            return Err(ConnectionError::LocallyClosed);
        };
        self.shared.accept_incoming(raw)
    }

    pub fn refuse(mut self) {
        if let Some(raw) = self.inner.take() {
            self.shared.refuse_incoming(raw);
        }
    }

    pub fn ignore(mut self) {
        if let Some(raw) = self.inner.take() {
            self.shared.ignore_incoming(raw);
        }
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if let Some(raw) = self.inner.take() {
            self.shared.ignore_incoming(raw);
        }
    }
}

/// Future returned by awaiting an [`Incoming`] directly.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct IncomingFuture {
    state: Result<Connecting, Option<ConnectionError>>,
}

impl Future for IncomingFuture {
    type Output = Result<Connection, ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match &mut this.state {
            Ok(connecting) => Pin::new(connecting).poll(cx),
            Err(err) => Poll::Ready(Err(err.take().unwrap_or(ConnectionError::LocallyClosed))),
        }
    }
}

impl IntoFuture for Incoming {
    type Output = Result<Connection, ConnectionError>;
    type IntoFuture = IncomingFuture;

    fn into_future(self) -> Self::IntoFuture {
        IncomingFuture {
            state: self.accept().map_err(Some),
        }
    }
}

struct EndpointDriver {
    shared: Option<Arc<EndpointShared>>,
    stateless_sender: Option<Pin<Box<dyn ServerUdpSender>>>,
    recv_buf: Box<[u8]>,
    recv_meta: Box<[UdpRecvMeta]>,
    slot_len: usize,
    response_buf: Vec<u8>,
    finished: bool,
}

impl EndpointDriver {
    fn drain_endpoint_events(shared: &EndpointShared) {
        let mut to_notify = Vec::new();
        let mut dropped_conns = Vec::new();
        let mut idle_wakers = Vec::new();

        {
            let mut inner = shared.inner.lock();
            while let Some((handle, event)) = inner.events.pop_front() {
                if event.is_drained()
                    && let Some(removed) = inner.connections.remove(&handle)
                {
                    dropped_conns.push(removed);
                }
                if let Some(conn_event) = inner.endpoint.handle_event(handle, event)
                    && let Some(conn) = inner.connections.get(&handle)
                {
                    to_notify.push((Arc::clone(conn), conn_event));
                }
            }
            if inner.connections.is_empty() && !inner.idle_waiters.is_empty() {
                idle_wakers.extend(inner.idle_waiters.drain().map(|(_, w)| w));
            }
        }

        drop(dropped_conns);
        for (conn, event) in to_notify {
            conn.push_event(event);
        }
        for waker in idle_wakers {
            waker.wake();
        }
    }

    fn flush_stateless_responses(
        stateless_sender: &mut Option<Pin<Box<dyn ServerUdpSender>>>,
        shared: &EndpointShared,
    ) {
        let mut queued = Vec::new();
        {
            let mut inner = shared.inner.lock();
            queued.extend(inner.stateless_responses.drain(..));
        }
        if queued.is_empty() {
            return;
        }
        let mut sender_blocked = false;
        {
            let sender =
                stateless_sender.get_or_insert_with(|| Arc::clone(&shared.socket).create_sender());
            let mut noop_cx = Context::from_waker(Waker::noop());
            for tx in queued {
                let udp_tx = UdpTransmit {
                    destination: tx.destination,
                    ecn: tx.ecn,
                    contents: &tx.contents,
                    segment_size: tx.segment_size,
                    src_ip: tx.src_ip,
                };
                if sender
                    .as_mut()
                    .poll_send(&mut noop_cx, &udp_tx)
                    .is_pending()
                {
                    sender_blocked = true;
                    break;
                }
            }
        }
        if sender_blocked {
            *stateless_sender = None;
        }
    }

    fn teardown(&mut self) {
        self.finished = true;
        let Some(shared) = self.shared.take() else {
            return;
        };

        let (conns, accept_wakers, idle_wakers) = {
            let mut inner = shared.inner.lock();
            inner.driver_alive = false;
            while let Some(inc) = inner.incoming.pop_front() {
                inner.endpoint.ignore(inc);
            }
            let conns = inner
                .connections
                .drain()
                .map(|(_, c)| c)
                .collect::<Vec<_>>();
            inner.events.clear();
            inner.stateless_responses.clear();
            let accept_wakers = inner
                .accept_waiters
                .drain()
                .map(|(_, w)| w)
                .collect::<Vec<_>>();
            let idle_wakers = inner
                .idle_waiters
                .drain()
                .map(|(_, w)| w)
                .collect::<Vec<_>>();
            (conns, accept_wakers, idle_wakers)
        };

        for conn in conns {
            conn.on_endpoint_lost();
        }
        for waker in accept_wakers {
            waker.wake();
        }
        for waker in idle_wakers {
            waker.wake();
        }
        drop(self.stateless_sender.take());
        drop(shared);
    }
}

impl Future for EndpointDriver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }
        // Borrow `this.shared` rather than cloning the `Arc` across `poll` so
        // `teardown()` releases `EndpointShared` and its socket immediately.
        let Some(shared) = this.shared.as_deref() else {
            return Poll::Ready(());
        };

        shared.driver_waker.register(cx.waker());
        Self::drain_endpoint_events(shared);
        Self::flush_stateless_responses(&mut this.stateless_sender, shared);

        let mut saw_pending = false;
        let slot_len = this.slot_len;
        let mut to_notify = Vec::new();
        let mut accept_wakers = Vec::new();

        for _ in 0..MAX_RECV_LOOPS_PER_POLL {
            let mut chunks = this.recv_buf.chunks_exact_mut(slot_len);
            let mut slices: [IoSliceMut<'_>; UDP_BATCH_SIZE] =
                std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or(&mut [])));

            let count = match shared
                .socket
                .poll_recv(cx, &mut slices, &mut this.recv_meta)
            {
                Poll::Pending => {
                    saw_pending = true;
                    break;
                }
                Poll::Ready(Err(err)) => {
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    this.teardown();
                    return Poll::Ready(());
                }
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => n.min(UDP_BATCH_SIZE),
            };

            let now = shared.runtime.now();
            to_notify.clear();
            accept_wakers.clear();

            {
                let mut inner = shared.inner.lock();
                for idx in 0..count {
                    let meta = this.recv_meta[idx];
                    let base = idx.saturating_mul(slot_len);
                    let total_len = meta.len.min(slot_len);
                    if total_len == 0 {
                        continue;
                    }
                    let stride = if meta.stride == 0 {
                        total_len
                    } else {
                        meta.stride.min(total_len)
                    };
                    let ecn = ecn_to_proto(meta.ecn);
                    let mut offset = 0usize;
                    while offset < total_len {
                        let end = offset.saturating_add(stride).min(total_len);
                        let data = BytesMut::from(&this.recv_buf[base + offset..base + end]);
                        this.response_buf.clear();
                        match inner.endpoint.handle(
                            now,
                            meta.addr,
                            meta.dst_ip,
                            ecn,
                            data,
                            &mut this.response_buf,
                        ) {
                            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                                if let Some(conn) = inner.connections.get(&handle) {
                                    to_notify.push((Arc::clone(conn), event));
                                }
                            }
                            Some(DatagramEvent::Response(tx)) => {
                                inner.queue_response(tx, &this.response_buf);
                            }
                            Some(DatagramEvent::NewConnection(incoming)) => {
                                if inner.closing {
                                    inner.endpoint.ignore(incoming);
                                } else {
                                    inner.incoming.push_back(incoming);
                                    if let Some((_, waker)) = inner
                                        .accept_waiters
                                        .keys()
                                        .next()
                                        .copied()
                                        .and_then(|k| inner.accept_waiters.remove_entry(&k))
                                    {
                                        accept_wakers.push(waker);
                                    }
                                }
                            }
                            None => {}
                        }
                        offset = end;
                    }
                }
            }

            for (conn, event) in to_notify.drain(..) {
                conn.push_event(event);
            }
            for waker in accept_wakers.drain(..) {
                waker.wake();
            }
            Self::flush_stateless_responses(&mut this.stateless_sender, shared);
        }

        Self::drain_endpoint_events(shared);
        Self::flush_stateless_responses(&mut this.stateless_sender, shared);

        let (should_exit, has_pending) = {
            let inner = shared.inner.lock();
            (
                inner.alive_handles == 0 && inner.connections.is_empty(),
                !inner.events.is_empty() || !inner.stateless_responses.is_empty(),
            )
        };
        if should_exit {
            this.teardown();
            return Poll::Ready(());
        }

        if !saw_pending || has_pending {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown();
        }
    }
}
