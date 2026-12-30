//! Async QUIC client endpoint driver built directly on pure Sans-IO
//! `quinn-proto` and [`H3UdpSocket`].

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use atomic_waker::AtomicWaker;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_proto::{
    ClientConfig, ConnectError, ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig,
    EndpointEvent, VarInt,
};

use super::connection::{ConnectionShared, QuicConnecting, spawn_connection_driver};
use super::driver_state::{Driver, DriverRole, SocketOperation, should_record_io};
use super::runtime::QuicRuntime;
use super::udp::{UDP_BATCH_SIZE, ecn_from_proto, ecn_to_proto};
use super::udp_api::{EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};

/// Maximum `poll_recv` iterations processed per endpoint driver poll before
/// cooperatively yielding to the executor.
pub(super) const MAX_RECV_LOOPS_PER_POLL: usize = 32;

/// Maximum stateless response datagrams queued per receive pass.
const MAX_STATELESS_RESPONSES: usize = 16;

/// Upper bound on GRO segment multiplier when sizing receive buffer slots.
const MAX_GRO_SEGMENTS: usize = 64;

/// Basic operational counters exposed by [`QuicEndpoint::stats`] in tests.
#[cfg(all(test, feature = "tokio"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EndpointStats {
    /// Total outbound QUIC handshakes initiated on this endpoint.
    pub(crate) outgoing_handshakes: u64,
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
    socket: Arc<dyn H3UdpSocket>,
    runtime: Arc<dyn QuicRuntime>,
    local_is_ipv4: Option<bool>,
    pub(super) driver: Driver,
}

impl fmt::Debug for EndpointShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointShared")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

struct EndpointInner {
    endpoint: Endpoint,
    default_client_config: Option<ClientConfig>,
    connections: HashMap<ConnectionHandle, Arc<ConnectionShared>>,
    events: VecDeque<(ConnectionHandle, EndpointEvent)>,
    closing: bool,
    #[cfg(all(test, feature = "tokio"))]
    idle_waiters: Vec<Waker>,
    alive_handles: usize,
    driver_alive: bool,
    #[cfg(all(test, feature = "tokio"))]
    stats: EndpointStats,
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
}

/// Cloneable handle to an async QUIC client endpoint driving one [`H3UdpSocket`].
#[derive(Debug)]
pub(crate) struct QuicEndpoint {
    shared: Arc<EndpointShared>,
}

impl Clone for QuicEndpoint {
    fn clone(&self) -> Self {
        let mut inner = self.shared.inner.lock();
        inner.alive_handles = inner.alive_handles.saturating_add(1);
        drop(inner);
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl Drop for QuicEndpoint {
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

impl QuicEndpoint {
    /// Construct a new QUIC client endpoint over `socket` and spawn its
    /// background receive/demux driver on `runtime`.
    pub(crate) fn new(
        config: EndpointConfig,
        socket: Arc<dyn H3UdpSocket>,
        runtime: Arc<dyn QuicRuntime>,
    ) -> Self {
        Self::new_with_rng_seed(config, socket, runtime, None)
    }

    /// Construct a new QUIC client endpoint with an optional deterministic RNG seed.
    pub(super) fn new_with_rng_seed(
        config: EndpointConfig,
        socket: Arc<dyn H3UdpSocket>,
        runtime: Arc<dyn QuicRuntime>,
        rng_seed: Option<[u8; 32]>,
    ) -> Self {
        let allow_mtud = !socket.may_fragment();
        let max_udp = (config.get_max_udp_payload_size().min(64 * 1024) as usize).max(1200);
        let gro = socket.max_receive_segments().clamp(1, MAX_GRO_SEGMENTS);
        let slot_len = max_udp.saturating_mul(gro);
        let local_is_ipv4 = socket.local_addr().ok().map(|addr| addr.is_ipv4());

        let endpoint = Endpoint::new(Arc::new(config), None, allow_mtud, rng_seed);
        let driver = Driver::endpoint();
        let shared = Arc::new(EndpointShared {
            inner: Mutex::new(EndpointInner {
                endpoint,
                default_client_config: None,
                connections: HashMap::new(),
                events: VecDeque::new(),
                closing: false,
                #[cfg(all(test, feature = "tokio"))]
                idle_waiters: Vec::new(),
                alive_handles: 1,
                driver_alive: true,
                #[cfg(all(test, feature = "tokio"))]
                stats: EndpointStats::default(),
            }),
            driver_waker: AtomicWaker::new(),
            socket,
            runtime: Arc::clone(&runtime),
            local_is_ipv4,
            driver: driver.clone(),
        });

        let recv_buf = vec![0u8; slot_len.saturating_mul(UDP_BATCH_SIZE)].into_boxed_slice();
        let recv_meta = vec![UdpRecvMeta::default(); UDP_BATCH_SIZE].into_boxed_slice();
        let ep_driver = EndpointDriver {
            shared: Some(Arc::clone(&shared)),
            driver,
            stateless_sender: None,
            recv_buf,
            recv_meta,
            slot_len,
            response_buf: Vec::new(),
            finished: false,
        };
        runtime.spawn(Box::pin(ep_driver));

        Self { shared }
    }

    /// Return the endpoint driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        &self.shared.driver
    }

    /// Configure the default [`ClientConfig`] used by [`Self::connect`].
    pub(crate) fn set_default_client_config(&mut self, config: ClientConfig) {
        self.shared.inner.lock().default_client_config = Some(config);
    }

    /// Initiate an outbound QUIC connection to `addr` using SNI `server_name`.
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicConnecting, ConnectError> {
        let config = {
            let inner = self.shared.inner.lock();
            if inner.closing || !inner.driver_alive {
                return Err(ConnectError::EndpointStopping);
            }
            inner
                .default_client_config
                .clone()
                .ok_or(ConnectError::NoDefaultClientConfig)?
        };
        self.connect_with(config, addr, server_name)
    }

    /// Initiate an outbound QUIC connection with an explicit [`ClientConfig`].
    fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicConnecting, ConnectError> {
        if self
            .shared
            .local_is_ipv4
            .is_some_and(|local_v4| local_v4 != addr.is_ipv4())
        {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let now = self.shared.runtime.now();
        let (connecting, conn_shared) = {
            let mut inner = self.shared.inner.lock();
            if inner.closing || !inner.driver_alive {
                return Err(ConnectError::EndpointStopping);
            }
            let (handle, conn) = inner.endpoint.connect(now, config, addr, server_name)?;
            #[cfg(all(test, feature = "tokio"))]
            {
                inner.stats.outgoing_handshakes = inner.stats.outgoing_handshakes.saturating_add(1);
            }
            let conn_driver = self.shared.driver.connection();
            let (connecting, conn_shared) = QuicConnecting::new(
                handle,
                conn,
                Arc::downgrade(&self.shared),
                Arc::clone(&self.shared.runtime),
                conn_driver,
            );
            inner.connections.insert(handle, Arc::clone(&conn_shared));
            (connecting, conn_shared)
        };

        spawn_connection_driver(
            conn_shared,
            Arc::clone(&self.shared.socket),
            Arc::clone(&self.shared.runtime),
        );
        Ok(connecting)
    }

    /// Close all active connections on this endpoint with `error_code` and `reason`.
    pub(crate) fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let conns = {
            let mut inner = self.shared.inner.lock();
            inner.closing = true;
            inner.connections.values().cloned().collect::<Vec<_>>()
        };
        let now = self.shared.runtime.now();
        for conn in conns {
            conn.close_local(now, error_code, reason.clone());
        }
        self.shared.driver_waker.wake();
    }

    /// Return the local socket address bound to this endpoint's UDP socket.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.socket.local_addr()
    }

    /// Return operational counters for this endpoint.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn stats(&self) -> EndpointStats {
        self.shared.inner.lock().stats
    }

    /// Return the number of currently tracked connections on this endpoint.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn open_connections(&self) -> usize {
        self.shared.inner.lock().connections.len()
    }

    /// Wait until all active connections on this endpoint have drained.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) async fn wait_idle(&self) {
        std::future::poll_fn(|cx| {
            let mut inner = self.shared.inner.lock();
            if inner.connections.is_empty() || !inner.driver_alive {
                Poll::Ready(())
            } else {
                inner.idle_waiters.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

enum EndpointExit {
    Finished,
    Stopped,
    Io(io::Error),
}

struct EndpointDriver {
    shared: Option<Arc<EndpointShared>>,
    driver: Driver,
    stateless_sender: Option<Pin<Box<dyn H3UdpSender>>>,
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
        #[cfg(all(test, feature = "tokio"))]
        let mut idle_wakers = Vec::new();

        {
            let mut inner = shared.inner.lock();
            while let Some((handle, event)) = inner.events.pop_front() {
                let is_drained = event.is_drained();
                if is_drained && let Some(removed) = inner.connections.remove(&handle) {
                    dropped_conns.push(removed);
                }
                if let Some(conn_event) = inner.endpoint.handle_event(handle, event)
                    && let Some(conn) = inner.connections.get(&handle)
                {
                    to_notify.push((Arc::clone(conn), conn_event));
                }
            }
            #[cfg(all(test, feature = "tokio"))]
            if inner.connections.is_empty() && !inner.idle_waiters.is_empty() {
                idle_wakers.append(&mut inner.idle_waiters);
            }
        }

        // Drop removed `ConnectionShared` handles and wake idle waiters outside
        // `shared.inner.lock()` to prevent reentrant mutex deadlocks.
        drop(dropped_conns);
        for (conn, event) in to_notify {
            conn.push_event(event);
        }
        #[cfg(all(test, feature = "tokio"))]
        for waker in idle_wakers {
            waker.wake();
        }
    }

    fn teardown(&mut self, exit: EndpointExit) {
        self.finished = true;
        let Some(shared) = self.shared.take() else {
            return;
        };

        let conns: Vec<Arc<ConnectionShared>>;
        #[cfg(all(test, feature = "tokio"))]
        let idle_wakers: Vec<Waker>;
        {
            let mut inner = shared.inner.lock();
            inner.driver_alive = false;
            conns = inner.connections.drain().map(|(_, c)| c).collect();
            inner.events.clear();
            #[cfg(all(test, feature = "tokio"))]
            {
                idle_wakers = std::mem::take(&mut inner.idle_waiters);
            }
        }

        // Record termination on the endpoint driver BEFORE notifying child
        // connections or dropping socket resources so `outcome()` / `terminated()`
        // immediately observe the root endpoint cause.
        match exit {
            EndpointExit::Io(err) => self.driver.record_io(err),
            EndpointExit::Stopped => self.driver.record_stopped(),
            EndpointExit::Finished => self.driver.record_finished(None),
        }

        for conn in conns {
            conn.on_endpoint_lost();
        }
        #[cfg(all(test, feature = "tokio"))]
        for waker in idle_wakers {
            waker.wake();
        }

        // Drop sender and `shared` (releasing our `Arc<dyn H3UdpSocket>`) BEFORE
        // marking disposed so exclusive endpoint disposal observes the released socket.
        drop(self.stateless_sender.take());
        drop(shared);
        self.driver.mark_disposed();
    }
}

impl Future for EndpointDriver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }
        // Borrow `this.shared` rather than cloning the `Arc` across `poll`:
        // `teardown()` drops `self.shared` before calling `mark_disposed()`, so
        // keeping a stack-local `Arc<EndpointShared>` in `poll()` would retain
        // the `H3UdpSocket` after `endpoint_driver.disposed()` wakes another
        // thread.
        let Some(shared) = this.shared.as_deref() else {
            return Poll::Ready(());
        };

        shared.driver_waker.register(cx.waker());
        Self::drain_endpoint_events(shared);

        let mut saw_pending = false;
        let slot_len = this.slot_len;
        let mut stateless_to_send: Vec<OwnedTransmit> = Vec::new();
        let mut to_notify = Vec::new();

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
                    if should_record_io(DriverRole::Endpoint, SocketOperation::Receive, err.kind())
                    {
                        this.teardown(EndpointExit::Io(err));
                        return Poll::Ready(());
                    }
                    // Transient non-fatal receive error (e.g. EINTR or
                    // unconnected ICMP ConnectionReset): retry within budget.
                    continue;
                }
                Poll::Ready(Ok(0)) => {
                    // Do not set `saw_pending`: re-wake cooperatively below so
                    // we never park without a registered socket read waker.
                    break;
                }
                Poll::Ready(Ok(n)) => n.min(UDP_BATCH_SIZE),
            };

            let now = shared.runtime.now();
            stateless_to_send.clear();
            to_notify.clear();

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
                                if stateless_to_send.len() < MAX_STATELESS_RESPONSES {
                                    let end_tx = tx.size.min(this.response_buf.len());
                                    stateless_to_send.push(OwnedTransmit {
                                        destination: tx.destination,
                                        ecn: ecn_from_proto(tx.ecn),
                                        contents: this.response_buf[..end_tx].to_vec(),
                                        segment_size: tx.segment_size,
                                        src_ip: tx.src_ip,
                                    });
                                }
                            }
                            Some(DatagramEvent::NewConnection(_)) | None => {
                                // Client-only endpoint ignores unsolicited
                                // incoming handshakes.
                            }
                        }
                        offset = end;
                    }
                }
            }

            for (conn, event) in to_notify.drain(..) {
                conn.push_event(event);
            }
            if !stateless_to_send.is_empty() {
                let mut sender_blocked = false;
                {
                    let sender = this
                        .stateless_sender
                        .get_or_insert_with(|| Arc::clone(&shared.socket).create_sender());
                    let mut noop_cx = Context::from_waker(Waker::noop());
                    for tx in stateless_to_send.drain(..) {
                        let udp_tx = UdpTransmit {
                            destination: tx.destination,
                            ecn: tx.ecn,
                            contents: &tx.contents,
                            segment_size: tx.segment_size,
                            src_ip: tx.src_ip,
                        };
                        // Stateless responses are best-effort (never fail the
                        // endpoint driver on transmit errors or backpressure).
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
                    // Drop the sender immediately so a `Waker::noop()` wait
                    // registration (and any epoll/kqueue WRITE interest) does
                    // not linger on the shared socket.
                    this.stateless_sender = None;
                }
            }
        }

        Self::drain_endpoint_events(shared);

        let (should_exit, has_pending_events) = {
            let inner = shared.inner.lock();
            (
                inner.alive_handles == 0 && inner.connections.is_empty(),
                !inner.events.is_empty(),
            )
        };
        if should_exit {
            this.teardown(EndpointExit::Finished);
            return Poll::Ready(());
        }

        if !saw_pending || has_pending_events {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown(EndpointExit::Stopped);
        }
    }
}
