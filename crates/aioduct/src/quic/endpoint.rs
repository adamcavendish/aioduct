//! Sans-IO QUIC client endpoint core plus thin Poll (readiness) and Completion
//! (`compio`) I/O driver shells built directly on `quinn-proto`.

#![forbid(unsafe_code)]

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use atomic_waker::AtomicWaker;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_proto::{
    ClientConfig, ConnectError, ConnectionEvent, ConnectionHandle, DatagramEvent, Endpoint,
    EndpointConfig, EndpointEvent, VarInt,
};

use super::QuinnInstantBridge;
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
use super::compio_udp::{CompioUdpCloseHandle, CompioUdpSocket};
use super::connection::{
    ConnectionShared, LocalQuicConnecting, QuicConnecting, spawn_connection_driver,
    spawn_local_connection_driver,
};
use super::driver_state::{Driver, DriverRole, SocketOperation, should_record_io};
use super::runtime::{LocalQuicRuntime, QuicNow, QuicRuntime};
use super::udp::{UDP_BATCH_SIZE, ecn_from_proto, ecn_to_proto};
use super::udp_api::{EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};
use crate::core::time::MonoTime;

/// Maximum `poll_recv` / `recv_msg` iterations processed per endpoint driver
/// poll before cooperatively yielding to the executor.
pub(super) const MAX_RECV_LOOPS_PER_POLL: usize = 32;

/// Maximum stateless response datagrams queued per receive pass.
const MAX_STATELESS_RESPONSES: usize = 16;

/// Upper bound on GRO segment multiplier when sizing receive buffer slots.
const MAX_GRO_SEGMENTS: usize = 64;

/// Basic operational counters exposed by endpoint `stats()` helpers in tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EndpointStats {
    /// Total outbound QUIC handshakes initiated on this endpoint.
    pub(crate) outgoing_handshakes: u64,
}

/// Owned outbound UDP datagram (or GSO-segmented batch) emitted by the Sans-IO
/// QUIC endpoint and connection cores for any Poll or Completion I/O shell to
/// transmit.
#[derive(Debug)]
pub(super) struct QuicDatagram {
    pub(super) destination: SocketAddr,
    pub(super) ecn: Option<EcnCodepoint>,
    pub(super) segment_size: Option<usize>,
    pub(super) src_ip: Option<IpAddr>,
    pub(super) payload: Vec<u8>,
    /// True when produced while the QUIC connection was already closed
    /// (for example a `CONNECTION_CLOSE` packet in Closing state).
    pub(super) generated_while_closed: bool,
}

impl QuicDatagram {
    /// Borrow this datagram as a zero-copy [`UdpTransmit`] for readiness-based
    /// [`H3UdpSender`] implementations.
    #[inline]
    pub(super) fn as_udp_transmit(&self) -> UdpTransmit<'_> {
        UdpTransmit {
            destination: self.destination,
            ecn: self.ecn,
            contents: &self.payload,
            segment_size: self.segment_size,
            src_ip: self.src_ip,
        }
    }

    /// Number of individual UDP packets represented (accounting for GSO).
    #[inline]
    pub(super) fn datagram_count(&self) -> usize {
        match self.segment_size {
            Some(seg) if seg > 0 => self.payload.len().div_ceil(seg).max(1),
            _ => 1,
        }
    }
}

/// Pure Sans-IO QUIC endpoint core shared across `SendMode` ([`QuicEndpoint`])
/// and `LocalMode` ([`LocalQuicEndpoint`]).
///
/// Holds zero sockets, zero task spawners, and zero clocks: external I/O shells
/// feed `(now, datagrams)` into the core and transmit any emitted
/// [`QuicDatagram`]s.
pub(super) struct EndpointCore {
    inner: Mutex<EndpointInner>,
    driver_waker: AtomicWaker,
    local_is_ipv4: Option<bool>,
    pub(super) driver: Driver,
}

impl fmt::Debug for EndpointCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointCore")
            .field("driver", &self.driver)
            .finish_non_exhaustive()
    }
}

struct EndpointInner {
    endpoint: Endpoint,
    endpoint_config: Arc<EndpointConfig>,
    allow_mtud: bool,
    rng_seed: Option<[u8; 32]>,
    bridge: Option<QuinnInstantBridge>,
    default_client_config: Option<ClientConfig>,
    connections: HashMap<ConnectionHandle, Arc<ConnectionShared>>,
    events: VecDeque<(ConnectionHandle, EndpointEvent)>,
    closing: bool,
    #[cfg(test)]
    idle_waiters: Vec<Waker>,
    alive_handles: usize,
    driver_alive: bool,
    #[cfg(test)]
    stats: EndpointStats,
}

impl EndpointInner {
    #[inline]
    fn quinn_now(&mut self, now: MonoTime) -> (QuinnInstantBridge, Instant) {
        if self.connections.is_empty() && self.bridge.is_some_and(|b| b.should_reanchor(now)) {
            if let Some(seed) = self.rng_seed.as_mut() {
                seed[0] = seed[0].wrapping_add(1);
            }
            // Reconstruct `quinn_proto::Endpoint` with the same `Arc<EndpointConfig>`
            // (preserving `reset_key` for RFC 9000 §10.3 stateless reset tokens) so
            // `last_stateless_reset` cannot outlive the re-anchored `base` Instant.
            self.endpoint = Endpoint::new(
                Arc::clone(&self.endpoint_config),
                None,
                self.allow_mtud,
                self.rng_seed,
            );
            self.bridge = Some(QuinnInstantBridge::new(now));
        }
        let bridge = *self
            .bridge
            .get_or_insert_with(|| QuinnInstantBridge::new(now));
        (bridge, bridge.to_quinn(now))
    }

    fn handle_datagram_slice(
        &mut self,
        now: MonoTime,
        meta: UdpRecvMeta,
        payload: &[u8],
        response_buf: &mut Vec<u8>,
        to_notify: &mut Vec<(Arc<ConnectionShared>, ConnectionEvent)>,
        stateless_out: &mut Vec<QuicDatagram>,
    ) {
        let total_len = meta.len.min(payload.len());
        if total_len == 0 {
            return;
        }
        let (_, quinn_now) = self.quinn_now(now);
        let stride = if meta.stride == 0 {
            total_len
        } else {
            meta.stride.min(total_len)
        };
        let ecn = ecn_to_proto(meta.ecn);
        let mut offset = 0usize;
        while offset < total_len {
            let end = offset.saturating_add(stride).min(total_len);
            let data = BytesMut::from(&payload[offset..end]);
            response_buf.clear();
            match self
                .endpoint
                .handle(quinn_now, meta.addr, meta.dst_ip, ecn, data, response_buf)
            {
                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                    if let Some(conn) = self.connections.get(&handle) {
                        to_notify.push((Arc::clone(conn), event));
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    if stateless_out.len() < MAX_STATELESS_RESPONSES {
                        let end_tx = tx.size.min(response_buf.len());
                        stateless_out.push(QuicDatagram {
                            destination: tx.destination,
                            ecn: ecn_from_proto(tx.ecn),
                            segment_size: tx.segment_size,
                            src_ip: tx.src_ip,
                            payload: response_buf[..end_tx].to_vec(),
                            generated_while_closed: false,
                        });
                    }
                }
                Some(DatagramEvent::NewConnection(_)) | None => {
                    // Client-only endpoint ignores unsolicited incoming handshakes.
                }
            }
            offset = end;
        }
    }
}

impl EndpointCore {
    pub(super) fn new(
        config: EndpointConfig,
        allow_mtud: bool,
        local_is_ipv4: Option<bool>,
        rng_seed: Option<[u8; 32]>,
    ) -> Arc<Self> {
        let endpoint_config = Arc::new(config);
        let endpoint = Endpoint::new(Arc::clone(&endpoint_config), None, allow_mtud, rng_seed);
        let driver = Driver::endpoint();
        Arc::new(Self {
            inner: Mutex::new(EndpointInner {
                endpoint,
                endpoint_config,
                allow_mtud,
                rng_seed,
                bridge: None,
                default_client_config: None,
                connections: HashMap::new(),
                events: VecDeque::new(),
                closing: false,
                #[cfg(test)]
                idle_waiters: Vec::new(),
                alive_handles: 1,
                driver_alive: true,
                #[cfg(test)]
                stats: EndpointStats::default(),
            }),
            driver_waker: AtomicWaker::new(),
            local_is_ipv4,
            driver,
        })
    }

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

    pub(super) fn set_default_client_config(&self, config: ClientConfig) {
        self.inner.lock().default_client_config = Some(config);
    }

    fn resolve_default_client_config(&self) -> Result<ClientConfig, ConnectError> {
        let inner = self.inner.lock();
        if inner.closing || !inner.driver_alive {
            return Err(ConnectError::EndpointStopping);
        }
        inner
            .default_client_config
            .clone()
            .ok_or(ConnectError::NoDefaultClientConfig)
    }

    pub(super) fn connect_core(
        self: &Arc<Self>,
        now: MonoTime,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<(QuicConnecting, Arc<ConnectionShared>), ConnectError> {
        if self
            .local_is_ipv4
            .is_some_and(|local_v4| local_v4 != addr.is_ipv4())
        {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let mut inner = self.inner.lock();
        if inner.closing || !inner.driver_alive {
            return Err(ConnectError::EndpointStopping);
        }
        let (bridge, quinn_now) = inner.quinn_now(now);
        let (handle, conn) = inner
            .endpoint
            .connect(quinn_now, config, addr, server_name)?;
        #[cfg(test)]
        {
            inner.stats.outgoing_handshakes = inner.stats.outgoing_handshakes.saturating_add(1);
        }
        let conn_driver = self.driver.connection();
        let (connecting, conn_shared) =
            QuicConnecting::new(handle, conn, bridge, Arc::downgrade(self), conn_driver);
        inner.connections.insert(handle, Arc::clone(&conn_shared));
        Ok((connecting, conn_shared))
    }

    pub(super) fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let conns = {
            let mut inner = self.inner.lock();
            inner.closing = true;
            inner.connections.values().cloned().collect::<Vec<_>>()
        };
        for conn in conns {
            conn.close_local(error_code, reason.clone());
        }
        self.driver_waker.wake();
    }

    /// Pure synchronous Sans-IO event drain: processes all pending
    /// `EndpointEvent`s and forwards resulting `ConnectionEvent`s outside the
    /// endpoint lock.
    pub(super) fn drain_endpoint_events(&self) {
        let mut to_notify = Vec::new();
        let mut dropped_conns = Vec::new();
        #[cfg(test)]
        let mut idle_wakers = Vec::new();

        {
            let mut inner = self.inner.lock();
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
            #[cfg(test)]
            if inner.connections.is_empty() && !inner.idle_waiters.is_empty() {
                idle_wakers.append(&mut inner.idle_waiters);
            }
        }

        // Drop removed `ConnectionShared` handles and wake idle waiters outside
        // `self.inner.lock()` to prevent reentrant mutex deadlocks.
        drop(dropped_conns);
        for (conn, event) in to_notify {
            conn.push_event(event);
        }
        #[cfg(test)]
        for waker in idle_wakers {
            waker.wake();
        }
    }

    /// Pure synchronous Sans-IO datagram ingestion for a single received buffer
    /// (splitting GRO segments as indicated by `meta.stride`).
    #[cfg(any(all(feature = "compio", feature = "http3", feature = "rustls"), test))]
    pub(super) fn ingest_datagram(
        &self,
        now: MonoTime,
        meta: UdpRecvMeta,
        payload: &[u8],
        response_buf: &mut Vec<u8>,
        stateless_out: &mut Vec<QuicDatagram>,
    ) {
        let mut to_notify = Vec::new();
        {
            let mut inner = self.inner.lock();
            inner.handle_datagram_slice(
                now,
                meta,
                payload,
                response_buf,
                &mut to_notify,
                stateless_out,
            );
        }
        for (conn, event) in to_notify {
            conn.push_event(event);
        }
    }

    /// Pure synchronous Sans-IO batch datagram ingestion acquiring the endpoint
    /// lock once across an entire `poll_recv` batch.
    fn ingest_datagram_batch(
        &self,
        now: MonoTime,
        metas: &[UdpRecvMeta],
        recv_buf: &[u8],
        slot_len: usize,
        response_buf: &mut Vec<u8>,
        stateless_out: &mut Vec<QuicDatagram>,
    ) {
        let mut to_notify = Vec::new();
        {
            let mut inner = self.inner.lock();
            for (idx, &meta) in metas.iter().enumerate() {
                let base = idx.saturating_mul(slot_len);
                let end = base.saturating_add(slot_len).min(recv_buf.len());
                inner.handle_datagram_slice(
                    now,
                    meta,
                    &recv_buf[base..end],
                    response_buf,
                    &mut to_notify,
                    stateless_out,
                );
            }
        }
        for (conn, event) in to_notify {
            conn.push_event(event);
        }
    }

    fn should_exit_and_has_events(&self) -> (bool, bool) {
        let inner = self.inner.lock();
        (
            inner.alive_handles == 0 && inner.connections.is_empty(),
            !inner.events.is_empty(),
        )
    }

    fn teardown(&self, exit: EndpointExit) {
        let conns: Vec<Arc<ConnectionShared>>;
        #[cfg(test)]
        let idle_wakers: Vec<Waker>;
        {
            let mut inner = self.inner.lock();
            inner.driver_alive = false;
            conns = inner.connections.drain().map(|(_, c)| c).collect();
            inner.events.clear();
            #[cfg(test)]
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
        #[cfg(test)]
        for waker in idle_wakers {
            waker.wake();
        }
    }

    #[cfg(test)]
    async fn wait_idle(&self) {
        std::future::poll_fn(|cx| {
            let mut inner = self.inner.lock();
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

/// Refcounted handle guard keeping `EndpointInner::alive_handles` synchronized
/// across clones and drops for both [`QuicEndpoint`] and [`LocalQuicEndpoint`].
#[derive(Debug)]
struct EndpointHandleGuard(Arc<EndpointCore>);

impl Clone for EndpointHandleGuard {
    fn clone(&self) -> Self {
        let mut inner = self.0.inner.lock();
        inner.alive_handles = inner.alive_handles.saturating_add(1);
        drop(inner);
        Self(Arc::clone(&self.0))
    }
}

impl Drop for EndpointHandleGuard {
    fn drop(&mut self) {
        let wake = {
            let mut inner = self.0.inner.lock();
            inner.alive_handles = inner.alive_handles.saturating_sub(1);
            inner.alive_handles == 0
        };
        if wake {
            self.0.driver_waker.wake();
        }
    }
}

/// Compute per-slot receive buffer size from endpoint config and GRO capability.
fn compute_slot_len(config: &EndpointConfig, max_receive_segments: usize) -> usize {
    let max_udp = (config.get_max_udp_payload_size().min(64 * 1024) as usize).max(1200);
    let gro = max_receive_segments.clamp(1, MAX_GRO_SEGMENTS);
    max_udp.saturating_mul(gro)
}

/// Cloneable `Send + Sync` handle to an async QUIC client endpoint driving one
/// readiness-based [`H3UdpSocket`].
#[derive(Clone, Debug)]
pub(crate) struct QuicEndpoint {
    handle: EndpointHandleGuard,
    socket: Arc<dyn H3UdpSocket>,
    runtime: Arc<dyn QuicRuntime>,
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
        let slot_len = compute_slot_len(&config, socket.max_receive_segments());
        let local_is_ipv4 = socket.local_addr().ok().map(|addr| addr.is_ipv4());

        let core = EndpointCore::new(config, allow_mtud, local_is_ipv4, rng_seed);
        let ep_driver = PollEndpointDriver::new(
            Arc::clone(&core),
            Arc::clone(&socket),
            Arc::clone(&runtime),
            slot_len,
        );
        runtime.spawn(Box::pin(ep_driver));

        Self {
            handle: EndpointHandleGuard(core),
            socket,
            runtime,
        }
    }

    /// Return the endpoint driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        &self.handle.0.driver
    }

    /// Configure the default [`ClientConfig`] used by [`Self::connect`].
    pub(crate) fn set_default_client_config(&mut self, config: ClientConfig) {
        self.handle.0.set_default_client_config(config);
    }

    /// Initiate an outbound QUIC connection to `addr` using SNI `server_name`.
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicConnecting, ConnectError> {
        let config = self.handle.0.resolve_default_client_config()?;
        self.connect_with(config, addr, server_name)
    }

    /// Initiate an outbound QUIC connection using an explicit [`ClientConfig`].
    pub(crate) fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<QuicConnecting, ConnectError> {
        let now = self.runtime.now();
        let (connecting, conn_shared) =
            self.handle.0.connect_core(now, config, addr, server_name)?;
        spawn_connection_driver(
            conn_shared,
            Arc::clone(&self.socket),
            Arc::clone(&self.runtime),
        );
        Ok(connecting)
    }

    /// Close all active connections on this endpoint with `error_code` and `reason`.
    pub(crate) fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.handle.0.close(error_code, reason);
    }

    /// Return the local socket address bound to this endpoint's UDP socket.
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Return operational counters for this endpoint.
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn stats(&self) -> EndpointStats {
        self.handle.0.inner.lock().stats
    }

    /// Return the number of currently tracked connections on this endpoint.
    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn open_connections(&self) -> usize {
        self.handle.0.inner.lock().connections.len()
    }

    /// Wait until all active connections on this endpoint have drained.
    #[cfg(all(test, feature = "http3", feature = "rustls"))]
    pub(crate) async fn wait_idle(&self) {
        self.handle.0.wait_idle().await;
    }
}

/// UDP socket backend backing a [`LocalQuicEndpoint`] and its thread-local
/// connection shells.
#[derive(Clone, Debug)]
#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
pub(crate) enum LocalUdpSocket {
    /// Native completion-based `compio_net::UdpSocket` (strictly `!Send`).
    #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
    Compio(CompioUdpSocket),
    /// Readiness-based [`H3UdpSocket`] (custom `H3UdpSocketFactory` or
    /// non-Compio [`RuntimeLocal`](crate::runtime::RuntimeLocal) runtimes).
    Poll(Arc<dyn H3UdpSocket>),
}

impl LocalUdpSocket {
    #[allow(dead_code)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
            Self::Compio(sock) => sock.local_addr(),
            Self::Poll(sock) => sock.local_addr(),
        }
    }

    fn max_receive_segments(&self) -> usize {
        match self {
            #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
            Self::Compio(sock) => sock.max_receive_segments(),
            Self::Poll(sock) => sock.max_receive_segments(),
        }
    }

    fn may_fragment(&self) -> bool {
        match self {
            #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
            Self::Compio(sock) => sock.may_fragment(),
            Self::Poll(sock) => sock.may_fragment(),
        }
    }

    /// Obtain a deterministic asynchronous close handle when backed by
    /// [`CompioUdpSocket`].
    #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
    #[allow(dead_code)] // Consumed by exclusive endpoint disposal and compio QUIC tests.
    pub(crate) fn compio_close_handle(&self) -> Option<CompioUdpCloseHandle> {
        match self {
            Self::Compio(sock) => Some(sock.close_handle()),
            Self::Poll(_) => None,
        }
    }
}

/// Cloneable `!Send` handle to a thread-local async QUIC client endpoint
/// driving one [`LocalUdpSocket`] on a [`LocalQuicRuntime`].
#[derive(Clone, Debug)]
#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
pub(crate) struct LocalQuicEndpoint {
    handle: EndpointHandleGuard,
    socket: LocalUdpSocket,
    runtime: Rc<dyn LocalQuicRuntime>,
}

#[allow(dead_code)] // Consumed by thread-local HTTP/3 transport and local QUIC unit tests.
impl LocalQuicEndpoint {
    /// Construct a new thread-local QUIC client endpoint over `socket` and
    /// spawn its background receive/demux shell via `runtime.spawn_local`.
    pub(crate) fn new(
        config: EndpointConfig,
        socket: LocalUdpSocket,
        runtime: Rc<dyn LocalQuicRuntime>,
    ) -> Self {
        Self::new_with_rng_seed(config, socket, runtime, None)
    }

    /// Construct a new thread-local QUIC client endpoint with an optional
    /// deterministic RNG seed.
    pub(super) fn new_with_rng_seed(
        config: EndpointConfig,
        socket: LocalUdpSocket,
        runtime: Rc<dyn LocalQuicRuntime>,
        rng_seed: Option<[u8; 32]>,
    ) -> Self {
        let allow_mtud = !socket.may_fragment();
        let slot_len = compute_slot_len(&config, socket.max_receive_segments());
        let local_is_ipv4 = socket.local_addr().ok().map(|addr| addr.is_ipv4());

        let core = EndpointCore::new(config, allow_mtud, local_is_ipv4, rng_seed);
        match &socket {
            #[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
            LocalUdpSocket::Compio(sock) => {
                runtime.spawn_local(Box::pin(run_compio_endpoint(
                    Arc::clone(&core),
                    sock.clone(),
                    Rc::clone(&runtime),
                    slot_len,
                )));
            }
            LocalUdpSocket::Poll(sock) => {
                let ep_driver = PollEndpointDriver::new(
                    Arc::clone(&core),
                    Arc::clone(sock),
                    Rc::clone(&runtime),
                    slot_len,
                );
                runtime.spawn_local(Box::pin(ep_driver));
            }
        }

        Self {
            handle: EndpointHandleGuard(core),
            socket,
            runtime,
        }
    }

    /// Return the endpoint driver's lifecycle tracker.
    pub(crate) fn driver(&self) -> &Driver {
        &self.handle.0.driver
    }

    /// Configure the default [`ClientConfig`] used by [`Self::connect`].
    pub(crate) fn set_default_client_config(&mut self, config: ClientConfig) {
        self.handle.0.set_default_client_config(config);
    }

    /// Initiate an outbound QUIC connection to `addr` using SNI `server_name`.
    pub(crate) fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<LocalQuicConnecting, ConnectError> {
        let config = self.handle.0.resolve_default_client_config()?;
        self.connect_with(config, addr, server_name)
    }

    /// Initiate an outbound thread-local QUIC connection using an explicit
    /// [`ClientConfig`].
    pub(crate) fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<LocalQuicConnecting, ConnectError> {
        let now = self.runtime.now();
        let (connecting, conn_shared) =
            self.handle.0.connect_core(now, config, addr, server_name)?;
        let (local_connecting, local_attachment) = LocalQuicConnecting::from_quic(connecting);
        spawn_local_connection_driver(
            conn_shared,
            local_attachment,
            self.socket.clone(),
            Rc::clone(&self.runtime),
        );
        Ok(local_connecting)
    }

    /// Close all active connections on this endpoint with `error_code` and `reason`.
    pub(crate) fn close(&self, error_code: VarInt, reason: &[u8]) {
        self.handle.0.close(error_code, reason);
    }

    /// Return the local socket address bound to this endpoint's UDP socket.
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Return operational counters for this endpoint.
    #[cfg(test)]
    pub(crate) fn stats(&self) -> EndpointStats {
        self.handle.0.inner.lock().stats
    }

    /// Return the number of currently tracked connections on this endpoint.
    #[cfg(test)]
    pub(crate) fn open_connections(&self) -> usize {
        self.handle.0.inner.lock().connections.len()
    }

    /// Wait until all active connections on this endpoint have drained.
    #[cfg(test)]
    pub(crate) async fn wait_idle(&self) {
        self.handle.0.wait_idle().await;
    }
}

enum EndpointExit {
    Finished,
    Stopped,
    Io(io::Error),
}

// ── Poll (readiness) I/O shell (shared by `SendMode` and `LocalUdpSocket::Poll`) ──

struct PollEndpointDriver<N: QuicNow> {
    core: Option<Arc<EndpointCore>>,
    now: N,
    socket: Option<Arc<dyn H3UdpSocket>>,
    stateless_sender: Option<Pin<Box<dyn H3UdpSender>>>,
    recv_buf: Box<[u8]>,
    recv_meta: Box<[UdpRecvMeta]>,
    slot_len: usize,
    response_buf: Vec<u8>,
    finished: bool,
}

impl<N: QuicNow> PollEndpointDriver<N> {
    fn new(core: Arc<EndpointCore>, socket: Arc<dyn H3UdpSocket>, now: N, slot_len: usize) -> Self {
        let recv_buf = vec![0u8; slot_len.saturating_mul(UDP_BATCH_SIZE)].into_boxed_slice();
        let recv_meta = vec![UdpRecvMeta::default(); UDP_BATCH_SIZE].into_boxed_slice();
        Self {
            core: Some(core),
            now,
            socket: Some(socket),
            stateless_sender: None,
            recv_buf,
            recv_meta,
            slot_len,
            response_buf: Vec::new(),
            finished: false,
        }
    }

    fn teardown(&mut self, exit: EndpointExit) {
        self.finished = true;
        let Some(core) = self.core.take() else {
            return;
        };
        core.teardown(exit);
        let driver = core.driver.clone();
        // Drop sender, socket, and `core` BEFORE marking disposed so exclusive
        // endpoint disposal immediately observes the released socket.
        drop(self.stateless_sender.take());
        drop(self.socket.take());
        drop(core);
        driver.mark_disposed();
    }
}

impl<N: QuicNow> Future for PollEndpointDriver<N> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(());
        }

        // Borrow `this.core` and `this.socket` in-place rather than cloning
        // `Arc`s across `poll` so `teardown()` releases every reference before
        // `mark_disposed()` wakes observers.
        let mut saw_pending = false;
        let mut fatal_err = None;
        let slot_len = this.slot_len;
        let mut stateless_to_send = Vec::new();

        {
            let (Some(core), Some(socket)) = (this.core.as_deref(), this.socket.as_ref()) else {
                return Poll::Ready(());
            };
            core.driver_waker.register(cx.waker());
            core.drain_endpoint_events();

            for _ in 0..MAX_RECV_LOOPS_PER_POLL {
                let mut chunks = this.recv_buf.chunks_exact_mut(slot_len);
                let mut slices: [IoSliceMut<'_>; UDP_BATCH_SIZE] =
                    std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or(&mut [])));

                let count = match socket.poll_recv(cx, &mut slices, &mut this.recv_meta) {
                    Poll::Pending => {
                        saw_pending = true;
                        break;
                    }
                    Poll::Ready(Err(err)) => {
                        if should_record_io(
                            DriverRole::Endpoint,
                            SocketOperation::Receive,
                            err.kind(),
                        ) {
                            fatal_err = Some(err);
                            break;
                        }
                        // Transient non-fatal receive error (e.g. EINTR or
                        // unconnected ICMP ConnectionReset): retry within budget.
                        continue;
                    }
                    Poll::Ready(Ok(0)) => {
                        // Do not set `saw_pending`: re-wake cooperatively so we
                        // never park without a registered socket read waker.
                        break;
                    }
                    Poll::Ready(Ok(n)) => n.min(UDP_BATCH_SIZE),
                };

                stateless_to_send.clear();
                core.ingest_datagram_batch(
                    this.now.now(),
                    &this.recv_meta[..count],
                    &this.recv_buf,
                    slot_len,
                    &mut this.response_buf,
                    &mut stateless_to_send,
                );

                if !stateless_to_send.is_empty() {
                    let mut sender_blocked = false;
                    {
                        let sender = this
                            .stateless_sender
                            .get_or_insert_with(|| Arc::clone(socket).create_sender());
                        let mut noop_cx = Context::from_waker(Waker::noop());
                        for tx in stateless_to_send.drain(..) {
                            let udp_tx = tx.as_udp_transmit();
                            // Stateless responses are best-effort (never fail
                            // the endpoint driver on transmit errors or backpressure).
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
                        // registration does not linger on the shared socket.
                        this.stateless_sender = None;
                    }
                }
            }
        }

        if let Some(err) = fatal_err {
            this.teardown(EndpointExit::Io(err));
            return Poll::Ready(());
        }

        let (should_exit, has_pending_events) = {
            let Some(core) = this.core.as_deref() else {
                return Poll::Ready(());
            };
            core.drain_endpoint_events();
            core.should_exit_and_has_events()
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

impl<N: QuicNow> Drop for PollEndpointDriver<N> {
    fn drop(&mut self) {
        if !self.finished {
            self.teardown(EndpointExit::Stopped);
        }
    }
}

// ── Native Completion I/O shell for `CompioRuntime` (zero per-packet `Box::pin`) ──

/// Yield cooperatively once without cancelling any sibling stack-pinned I/O op.
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// RAII teardown guard ensuring `run_compio_endpoint` drops in-flight ops and
/// its `CompioUdpSocket` clone BEFORE calling `driver.mark_disposed()` on both
/// normal exit and external cancellation.
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
struct CompioEndpointTeardown {
    core: Option<Arc<EndpointCore>>,
    torn_down: bool,
    disposed: bool,
}

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
impl CompioEndpointTeardown {
    fn new(core: Arc<EndpointCore>) -> Self {
        Self {
            core: Some(core),
            torn_down: false,
            disposed: false,
        }
    }

    fn record_and_teardown(&mut self, exit: EndpointExit) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        if let Some(core) = self.core.as_deref() {
            core.teardown(exit);
        }
    }

    fn mark_disposed(&mut self) {
        if !self.disposed {
            self.disposed = true;
            if let Some(core) = self.core.take() {
                let driver = core.driver.clone();
                drop(core);
                driver.mark_disposed();
            }
        }
    }

    fn finish_disposed(mut self) {
        self.mark_disposed();
    }
}

#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
impl Drop for CompioEndpointTeardown {
    fn drop(&mut self) {
        if !self.torn_down {
            self.record_and_teardown(EndpointExit::Stopped);
        }
        self.mark_disposed();
    }
}

/// Single-task completion-native QUIC endpoint I/O shell over [`CompioUdpSocket`].
///
/// Stack-pins straight-line `recv_msg` and best-effort `stateless` send loops
/// directly on `&socket`, achieving zero per-packet `Box::pin`, zero per-packet
/// `socket.clone()`, and never cancelling the active receive SQE on wakeup.
#[cfg(all(feature = "compio", feature = "http3", feature = "rustls"))]
async fn run_compio_endpoint(
    core: Arc<EndpointCore>,
    socket: CompioUdpSocket,
    runtime: Rc<dyn LocalQuicRuntime>,
    slot_len: usize,
) {
    // Declaration order guarantees reverse drop order on cancellation:
    // inner `recv_fut`/`stateless_fut` drop first -> `socket` drops second ->
    // `teardown` drops last (dropping `core` and calling `driver.mark_disposed()`).
    let mut teardown = CompioEndpointTeardown::new(core);
    let socket = socket;

    let exit = {
        let Some(core_ref) = teardown.core.as_deref() else {
            return;
        };
        let socket_ref = &socket;
        let runtime_ref = &*runtime;
        let stateless_queue: RefCell<VecDeque<QuicDatagram>> = RefCell::new(VecDeque::new());

        let mut recv_fut = std::pin::pin!(async {
            let mut recv_buf = Vec::with_capacity(slot_len);
            let mut response_buf = Vec::new();
            let mut stateless_out = Vec::new();
            let mut budget = 0usize;
            loop {
                if budget >= MAX_RECV_LOOPS_PER_POLL {
                    budget = 0;
                    yield_once().await;
                }
                match socket_ref.recv_msg(recv_buf).await {
                    (Ok(Some(meta)), buf) => {
                        recv_buf = buf;
                        budget += 1;
                        stateless_out.clear();
                        core_ref.ingest_datagram(
                            runtime_ref.now(),
                            meta,
                            &recv_buf,
                            &mut response_buf,
                            &mut stateless_out,
                        );
                        if !stateless_out.is_empty() {
                            let mut queue = stateless_queue.borrow_mut();
                            for tx in stateless_out.drain(..) {
                                if queue.len() < MAX_STATELESS_RESPONSES {
                                    queue.push_back(tx);
                                }
                            }
                        }
                    }
                    (Ok(None), buf) => {
                        // Truncated/oversized datagram discarded; reuse buffer.
                        recv_buf = buf;
                        budget += 1;
                    }
                    (Err(err), buf) => {
                        recv_buf = buf;
                        budget += 1;
                        if should_record_io(
                            DriverRole::Endpoint,
                            SocketOperation::Receive,
                            err.kind(),
                        ) {
                            return EndpointExit::Io(err);
                        }
                    }
                }
            }
        });

        let mut stateless_fut = std::pin::pin!(async {
            loop {
                let tx =
                    std::future::poll_fn(|_cx| match stateless_queue.borrow_mut().pop_front() {
                        Some(tx) => Poll::Ready(tx),
                        None => Poll::Pending,
                    })
                    .await;
                let _ = socket_ref.send_datagram(tx).await;
            }
        });

        std::future::poll_fn(|cx| {
            core_ref.driver_waker.register(cx.waker());
            core_ref.drain_endpoint_events();

            if let Poll::Ready(exit) = recv_fut.as_mut().poll(cx) {
                return Poll::Ready(exit);
            }
            let _ = stateless_fut.as_mut().poll(cx);

            core_ref.drain_endpoint_events();
            let (should_exit, has_pending_events) = core_ref.should_exit_and_has_events();
            if should_exit {
                return Poll::Ready(EndpointExit::Finished);
            }
            if has_pending_events {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    };

    // Inner `recv_fut` and `stateless_fut` have already dropped, cancelling any
    // in-flight completion ops. Record termination, drop our `CompioUdpSocket`
    // clone, drop `core`, and finally mark disposed.
    teardown.record_and_teardown(exit);
    drop(socket);
    teardown.finish_disposed();
}
