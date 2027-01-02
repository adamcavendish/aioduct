//! Deterministic and multi-runtime unit tests for aioduct's `quinn-proto`
//! async QUIC driver and UDP socket abstractions.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
#[cfg(any(feature = "tokio", feature = "smol"))]
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use atomic_waker::AtomicWaker;
use bytes::BytesMut;
#[cfg(any(feature = "tokio", feature = "smol"))]
use futures_util::future::join;
use parking_lot::Mutex;
use quinn_proto::{
    ClientConfig, ConnectError, ConnectionError, DatagramEvent, Endpoint, EndpointConfig,
    ServerConfig, TransportConfig, VarInt,
};

use super::connection::should_discard_pending_tx;
use super::driver_state::{DriverRole, DriverTermination, SocketOperation, should_record_io};
use super::endpoint::{EndpointCore, MAX_RECV_LOOPS_PER_POLL};
use super::runtime::{BoxUnitFuture, LocalBoxUnitFuture};
use super::udp::{MAX_POLL_SEND_RETRIES, poll_send_loop};
use super::{
    EcnCodepoint, H3UdpSender, H3UdpSocket, LocalQuicEndpoint, LocalQuicRuntime, LocalUdpSocket,
    QuicEndpoint, QuicRuntime, QuinnInstantBridge, ReadRejection, UdpRecvMeta, UdpTransmit,
    WriteRejection,
};
#[cfg(feature = "compio")]
use super::{RuntimeLocalQuic, spawn_blocking_bind_local};
use crate::core::time::MonoTime;
#[cfg(any(feature = "tokio", feature = "smol"))]
use crate::runtime::RuntimePoll;

#[derive(Default)]
struct FlagWaker(AtomicBool);

impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Debug)]
struct VirtualDatagram {
    from: SocketAddr,
    payload: Vec<u8>,
    ecn: Option<EcnCodepoint>,
}

type SentDatagram = (SocketAddr, Vec<u8>, Option<EcnCodepoint>);

#[derive(Debug)]
struct VirtualUdpSocket {
    local: SocketAddr,
    rx: Mutex<VecDeque<VirtualDatagram>>,
    rx_waker: AtomicWaker,
    tx: Mutex<VecDeque<SentDatagram>>,
    tx_blocked: AtomicBool,
    tx_waker: AtomicWaker,
    fail_send: Mutex<Option<io::ErrorKind>>,
    fail_recv: Mutex<Option<io::ErrorKind>>,
    eintr_sends_remaining: AtomicUsize,
    ignored_recv_errors_remaining: AtomicUsize,
    empty_recvs_remaining: AtomicUsize,
    max_mtu_payload: Option<usize>,
    max_tx_segments: AtomicUsize,
    max_seen_tx_bytes: AtomicUsize,
    tx_count: AtomicUsize,
}

impl VirtualUdpSocket {
    fn new(local: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            local,
            rx: Mutex::new(VecDeque::new()),
            rx_waker: AtomicWaker::new(),
            tx: Mutex::new(VecDeque::new()),
            tx_blocked: AtomicBool::new(false),
            tx_waker: AtomicWaker::new(),
            fail_send: Mutex::new(None),
            fail_recv: Mutex::new(None),
            eintr_sends_remaining: AtomicUsize::new(0),
            ignored_recv_errors_remaining: AtomicUsize::new(0),
            empty_recvs_remaining: AtomicUsize::new(0),
            max_mtu_payload: None,
            max_tx_segments: AtomicUsize::new(1),
            max_seen_tx_bytes: AtomicUsize::new(0),
            tx_count: AtomicUsize::new(0),
        })
    }

    fn push_rx(&self, from: SocketAddr, payload: Vec<u8>, ecn: Option<EcnCodepoint>) {
        self.rx
            .lock()
            .push_back(VirtualDatagram { from, payload, ecn });
        self.rx_waker.wake();
    }

    fn pop_tx(&self) -> Option<SentDatagram> {
        let item = self.tx.lock().pop_front();
        if item.is_some() {
            self.tx_waker.wake();
        }
        item
    }

    fn take_tx(&self) -> Vec<SentDatagram> {
        let items: Vec<_> = self.tx.lock().drain(..).collect();
        if !items.is_empty() {
            self.tx_waker.wake();
        }
        items
    }
}

fn driver_is_disposed(driver: &super::driver_state::Driver) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    std::pin::pin!(driver.disposed()).poll(&mut cx).is_ready()
}

#[derive(Debug)]
struct VirtualSender(Arc<VirtualUdpSocket>);

impl H3UdpSender for VirtualSender {
    fn poll_send(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        transmit: &UdpTransmit<'_>,
    ) -> Poll<io::Result<()>> {
        let mut remaining = self.0.eintr_sends_remaining.load(Ordering::Acquire);
        while let Some(next) = remaining.checked_sub(1) {
            match self.0.eintr_sends_remaining.compare_exchange_weak(
                remaining,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted))),
                Err(actual) => remaining = actual,
            }
        }
        if let Some(kind) = *self.0.fail_send.lock() {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        if self.0.tx_blocked.load(Ordering::Acquire) {
            self.0.tx_waker.register(cx.waker());
            if self.0.tx_blocked.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        self.0
            .max_seen_tx_bytes
            .fetch_max(transmit.contents.len(), Ordering::Relaxed);
        if let Some(limit) = self.0.max_mtu_payload
            && transmit.segment_size.is_none()
            && transmit.contents.len() > limit
        {
            // Simulate DPLPMTUD EMSGSIZE probe drop.
            return Poll::Ready(Ok(()));
        }
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or_else(|| transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            self.0.tx_count.fetch_add(1, Ordering::Relaxed);
            self.0
                .tx
                .lock()
                .push_back((transmit.destination, chunk.to_vec(), transmit.ecn));
        }
        Poll::Ready(Ok(()))
    }
}

impl H3UdpSocket for VirtualUdpSocket {
    fn create_sender(self: Arc<Self>) -> Pin<Box<dyn H3UdpSender>> {
        Box::pin(VirtualSender(self))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [UdpRecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut ignored = self.ignored_recv_errors_remaining.load(Ordering::Acquire);
        while let Some(next) = ignored.checked_sub(1) {
            match self.ignored_recv_errors_remaining.compare_exchange_weak(
                ignored,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                }
                Err(actual) => ignored = actual,
            }
        }
        let mut empties = self.empty_recvs_remaining.load(Ordering::Acquire);
        while let Some(next) = empties.checked_sub(1) {
            match self.empty_recvs_remaining.compare_exchange_weak(
                empties,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Poll::Ready(Ok(0)),
                Err(actual) => empties = actual,
            }
        }
        if let Some(kind) = *self.fail_recv.lock() {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        let mut rx = self.rx.lock();
        if let Some(dgram) = rx.pop_front() {
            let copy_len = dgram.payload.len().min(bufs[0].len());
            bufs[0][..copy_len].copy_from_slice(&dgram.payload[..copy_len]);
            meta[0] = UdpRecvMeta {
                addr: dgram.from,
                len: copy_len,
                stride: copy_len.max(1),
                ecn: dgram.ecn,
                dst_ip: Some(self.local.ip()),
            };
            return Poll::Ready(Ok(1));
        }
        self.rx_waker.register(cx.waker());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        self.max_tx_segments.load(Ordering::Acquire).max(1)
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Pure in-process manual executor + virtual clock implementing [`QuicRuntime`]
/// for deterministic, wall-clock-free QUIC driver testing.
struct ManualQuicRuntime {
    now: Mutex<MonoTime>,
    server_bridge: QuinnInstantBridge,
    tasks: Mutex<Vec<Option<BoxUnitFuture>>>,
    timer_wakers: Mutex<Vec<(MonoTime, Waker)>>,
}

impl fmt::Debug for ManualQuicRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualQuicRuntime")
            .field("tasks", &self.tasks.lock().len())
            .finish_non_exhaustive()
    }
}

impl ManualQuicRuntime {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(MonoTime::ZERO),
            server_bridge: QuinnInstantBridge::new(MonoTime::ZERO),
            tasks: Mutex::new(Vec::new()),
            timer_wakers: Mutex::new(Vec::new()),
        })
    }

    fn server_now(&self) -> Instant {
        self.server_bridge.to_quinn(*self.now.lock())
    }

    fn advance(&self, delta: Duration) {
        let now = {
            let mut guard = self.now.lock();
            *guard = guard.saturating_add(delta);
            *guard
        };
        let due: Vec<Waker> = {
            let mut timers = self.timer_wakers.lock();
            let mut ready = Vec::new();
            let mut idx = 0;
            while idx < timers.len() {
                if timers[idx].0 <= now {
                    ready.push(timers.swap_remove(idx).1);
                } else {
                    idx += 1;
                }
            }
            ready
        };
        for w in due {
            w.wake();
        }
    }

    fn poll_all(&self) {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for _ in 0..8 {
            let count = self.tasks.lock().len();
            for idx in 0..count {
                let task = self.tasks.lock()[idx].take();
                if let Some(mut fut) = task
                    && fut.as_mut().poll(&mut cx).is_pending()
                {
                    self.tasks.lock()[idx] = Some(fut);
                }
            }
        }
    }

    fn drop_task(&self, index: usize) {
        let task = self.tasks.lock()[index].take();
        drop(task);
    }
}

struct ManualSleep {
    rt: Arc<ManualQuicRuntime>,
    deadline: MonoTime,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if *self.rt.now.lock() >= self.deadline {
            Poll::Ready(())
        } else {
            self.rt
                .timer_wakers
                .lock()
                .push((self.deadline, cx.waker().clone()));
            Poll::Pending
        }
    }
}

#[derive(Debug)]
struct ArcManualRuntime(Arc<ManualQuicRuntime>);

impl QuicRuntime for ArcManualRuntime {
    fn now(&self) -> MonoTime {
        *self.0.now.lock()
    }

    fn sleep_until(&self, deadline: MonoTime) -> BoxUnitFuture {
        Box::pin(ManualSleep {
            rt: Arc::clone(&self.0),
            deadline,
        })
    }

    fn spawn(&self, future: BoxUnitFuture) {
        self.0.tasks.lock().push(Some(future));
    }

    fn wrap_udp_socket(&self, _socket: std::net::UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "manual runtime uses VirtualUdpSocket directly",
        ))
    }
}

fn make_tls_pair() -> (ClientConfig, ServerConfig) {
    crate::tls::install_default_crypto_provider();
    let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let provider = crate::tls::crypto_provider();

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server = quinn_proto::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server));
    let mut server_transport = TransportConfig::default();
    server_transport.initial_rtt(Duration::from_millis(10));
    server_transport.stream_receive_window(VarInt::from_u32(4096));
    server_cfg.transport_config(Arc::new(server_transport));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client = quinn_proto::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    let mut client_transport = TransportConfig::default();
    client_transport.initial_rtt(Duration::from_millis(10));
    client_transport.stream_receive_window(VarInt::from_u32(4096));
    client_cfg.transport_config(Arc::new(client_transport));

    (client_cfg, server_cfg)
}

fn pump_client_and_proto_server(
    rt: &ManualQuicRuntime,
    client_sock: &VirtualUdpSocket,
    server_addr: SocketAddr,
    server_ep: &mut Endpoint,
    server_conn: &mut Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)>,
) {
    let mut buf = Vec::new();
    for _ in 0..16 {
        rt.poll_all();
        let now = rt.server_now();
        let mut moved = false;

        while let Some((_dst, pkt, ecn)) = client_sock.pop_tx() {
            moved = true;
            buf.clear();
            let proto_ecn = super::udp::ecn_to_proto(ecn);
            match server_ep.handle(
                now,
                client_sock.local,
                Some(server_addr.ip()),
                proto_ecn,
                BytesMut::from(pkt.as_slice()),
                &mut buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    buf.clear();
                    let (ch, conn) = server_ep.accept(incoming, now, &mut buf, None).unwrap();
                    if !buf.is_empty() {
                        client_sock.push_rx(server_addr, buf.clone(), None);
                    }
                    *server_conn = Some((ch, conn));
                }
                Some(DatagramEvent::ConnectionEvent(_ch, ev)) => {
                    if let Some((_, conn)) = server_conn.as_mut() {
                        conn.handle_event(ev);
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    client_sock.push_rx(
                        server_addr,
                        buf[..tx.size].to_vec(),
                        super::udp::ecn_from_proto(tx.ecn),
                    );
                }
                None => {}
            }
        }

        if let Some((ch, conn)) = server_conn.as_mut() {
            while let Some(ep_ev) = conn.poll_endpoint_events() {
                if let Some(ev) = server_ep.handle_event(*ch, ep_ev) {
                    conn.handle_event(ev);
                }
            }
            while let Some(_ev) = conn.poll() {}
            loop {
                buf.clear();
                let Some(tx) = conn.poll_transmit(now, 1, &mut buf) else {
                    break;
                };
                moved = true;
                client_sock.push_rx(
                    server_addr,
                    buf[..tx.size].to_vec(),
                    super::udp::ecn_from_proto(tx.ecn),
                );
            }
        }

        if !moved {
            break;
        }
    }
    rt.poll_all();
}

#[test]
fn deterministic_in_memory_handshake_stream_flow_control_and_stopped_cleanup() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41001).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41443).into();
    let client_sock = VirtualUdpSocket::new(client_addr);
    // Inject transient EINTR on the first two sends to verify automatic retry.
    client_sock
        .eintr_sends_remaining
        .store(2, Ordering::Release);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([7u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([9u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Verify ALPN and peer certificate identity are available immediately.
    assert_eq!(
        client_conn.alpn_protocol().as_deref(),
        Some(b"h3".as_slice())
    );
    let peer_certs = client_conn.peer_certificates().unwrap();
    assert_eq!(peer_certs.len(), 1);

    // Verify `QuicSendStream::stopped()` allocates zero state until polled and
    // cleans up its waiter immediately on drop.
    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut send, mut recv))) = open_bi.as_mut().poll(&mut cx) else {
        panic!("expected immediate bidi stream open");
    };
    let unpolled = send.stopped();
    assert_eq!(client_conn.shared().send_stopped_waiter_count(None), 0);
    drop(unpolled);

    let mut stopped_a = Box::pin(send.stopped());
    let mut stopped_b = Box::pin(send.stopped());
    assert!(stopped_a.as_mut().poll(&mut cx).is_pending());
    assert!(stopped_b.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        client_conn
            .shared()
            .send_stopped_waiter_count(Some(send.id())),
        2
    );
    drop(stopped_a);
    assert_eq!(
        client_conn
            .shared()
            .send_stopped_waiter_count(Some(send.id())),
        1
    );
    drop(stopped_b);
    assert_eq!(client_conn.shared().send_stopped_waiter_count(None), 0);

    // Stream transfer > 4x the 4 KiB stream_receive_window proves `Chunks::finalize()`
    // emits MAX_STREAM_DATA updates across multiple flow-control windows.
    let payload = vec![0x42u8; 20 * 1024];
    let mut sent = 0usize;
    let mut received_on_server = Vec::new();
    let mut server_stream_id = None;
    let mut received_on_client = Vec::new();
    let mut server_replied = 0usize;
    let mut client_fin_sent = false;
    let mut server_fin_sent = false;

    let mut client_saw_fin = false;

    for _ in 0..128 {
        if sent < payload.len()
            && let Poll::Ready(Ok(n)) = Pin::new(&mut send).poll_write(&mut cx, &payload[sent..])
        {
            sent += n;
        }
        if sent == payload.len() && !client_fin_sent {
            send.finish().unwrap();
            client_fin_sent = true;
        }

        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );

        if let Some((_, sc)) = server_conn.as_mut() {
            if server_stream_id.is_none() {
                server_stream_id = sc.streams().accept(quinn_proto::Dir::Bi);
            }
            if let Some(sid) = server_stream_id {
                if let Ok(mut chunks) = sc.recv_stream(sid).read(true) {
                    while let Ok(Some(ch)) = chunks.next(usize::MAX) {
                        received_on_server.extend_from_slice(&ch.bytes);
                    }
                    let _ = chunks.finalize();
                }
                if server_replied < payload.len()
                    && let Ok(n) = sc.send_stream(sid).write(&payload[server_replied..])
                {
                    server_replied += n;
                }
                if server_replied == payload.len() && !server_fin_sent {
                    sc.send_stream(sid).finish().unwrap();
                    server_fin_sent = true;
                }
            }
        }

        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );

        loop {
            match recv.poll_read_chunk(&mut cx, usize::MAX) {
                Poll::Ready(Ok(Some(ch))) => received_on_client.extend_from_slice(&ch.bytes),
                Poll::Ready(Ok(None)) => {
                    client_saw_fin = true;
                    break;
                }
                Poll::Pending => break,
                Poll::Ready(Err(err)) => panic!("unexpected recv error: {err:?}"),
            }
        }
        if client_saw_fin && received_on_server.len() == payload.len() {
            break;
        }
        rt_inner.advance(Duration::from_millis(5));
    }

    assert_eq!(received_on_server, payload);
    assert_eq!(received_on_client, payload);
    assert!(client_saw_fin);

    // Clean FIN remains sticky on repeated polls.
    assert!(matches!(
        recv.poll_read_chunk(&mut cx, usize::MAX),
        Poll::Ready(Ok(None))
    ));

    // RFC 9000 §3.5: dropping a send stream after peer STOP_SENDING must send
    // RESET_STREAM with the peer's stop code so the server observes the reset.
    let mut open_stop = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut stop_send, _stop_recv))) = open_stop.as_mut().poll(&mut cx) else {
        panic!("expected stop-sending test stream open");
    };
    let stop_sid = stop_send.id();
    assert!(matches!(
        Pin::new(&mut stop_send).poll_write(&mut cx, b"hello"),
        Poll::Ready(Ok(5))
    ));
    pump_client_and_proto_server(
        &rt_inner,
        &client_sock,
        server_addr,
        &mut server_ep,
        &mut server_conn,
    );
    let stop_code = VarInt::from_u32(0x10b);
    if let Some((_, sc)) = server_conn.as_mut() {
        assert_eq!(sc.streams().accept(quinn_proto::Dir::Bi), Some(stop_sid));
        sc.recv_stream(stop_sid).stop(stop_code).unwrap();
    }
    pump_client_and_proto_server(
        &rt_inner,
        &client_sock,
        server_addr,
        &mut server_ep,
        &mut server_conn,
    );
    assert!(matches!(
        Pin::new(&mut stop_send).poll_write(&mut cx, b"more"),
        Poll::Ready(Err(WriteRejection::Stopped(code))) if code == stop_code
    ));
    drop(stop_send);
    pump_client_and_proto_server(
        &rt_inner,
        &client_sock,
        server_addr,
        &mut server_ep,
        &mut server_conn,
    );
    if let Some((_, sc)) = server_conn.as_mut() {
        // Server recv_stream was already stopped and freed upon receiving RESET_STREAM.
        assert!(matches!(
            sc.recv_stream(stop_sid).read(true),
            Err(quinn_proto::ReadableError::ClosedStream)
        ));
    }

    // `QuicSendStream::reset()` must wake any pending `QuicStopped` future
    // with `Ok(None)`, and a cleanly ACKed stream must keep reporting `Ok(None)`
    // even after the connection subsequently closes.
    let mut open_reset = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut reset_send, _reset_recv))) = open_reset.as_mut().poll(&mut cx) else {
        panic!("expected reset test stream open");
    };
    let reset_wake = Arc::new(FlagWaker::default());
    let reset_waker = Waker::from(Arc::clone(&reset_wake));
    let mut reset_cx = Context::from_waker(&reset_waker);
    let mut reset_stopped = std::pin::pin!(reset_send.stopped());
    assert!(reset_stopped.as_mut().poll(&mut reset_cx).is_pending());
    assert!(reset_send.reset(VarInt::from_u32(0x10c)));
    assert!(reset_wake.0.load(Ordering::Acquire));
    assert!(matches!(
        reset_stopped.as_mut().poll(&mut reset_cx),
        Poll::Ready(Ok(None))
    ));

    // Repeated polls on a connection-lost recv stream must keep reporting
    // `ConnectionLost` and never degrade into a synthetic clean FIN (`Ok(None)`).
    let mut open_bi2 = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((_send2, mut recv2))) = open_bi2.as_mut().poll(&mut cx) else {
        panic!("expected second bidi stream open");
    };
    let close_code = VarInt::from_u32(0x102);
    if let Some((_, sc)) = server_conn.as_mut() {
        sc.close(
            rt_inner.server_now(),
            close_code,
            bytes::Bytes::from_static(b"bye"),
        );
    }
    for _ in 0..8 {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if client_conn.close_reason().is_some() {
            break;
        }
        rt_inner.advance(Duration::from_millis(5));
    }
    // The earlier cleanly-ACKed `send` stream must report `Ok(None)`, not `ConnectionLost`.
    let mut acked_stopped = std::pin::pin!(send.stopped());
    assert!(matches!(
        acked_stopped.as_mut().poll(&mut cx),
        Poll::Ready(Ok(None))
    ));
    for _ in 0..2 {
        assert!(matches!(
            recv2.poll_read_chunk(&mut cx, usize::MAX),
            Poll::Ready(Err(ReadRejection::ConnectionLost(
                ConnectionError::ApplicationClosed(close)
            ))) if close.error_code == close_code
        ));
    }
}

#[test]
fn gso_transmit_caps_payload_under_udp_datagram_limit_and_dead_conn_poll_write_fails_fast() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41501).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41943).into();
    let client_sock = VirtualUdpSocket::new(client_addr);
    // Simulate Windows' huge 512-segment GSO advertisement; ConnectionDriver
    // must cap total transmit payload <= 65,487 bytes (safe for both IPv4 & IPv6).
    client_sock.max_tx_segments.store(512, Ordering::Release);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([11u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([13u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut send, _recv))) = open_bi.as_mut().poll(&mut cx) else {
        panic!("expected bidi stream open");
    };
    let big = vec![0x77u8; 32 * 1024];
    let mut written = 0usize;
    for _ in 0..16 {
        if written < big.len()
            && let Poll::Ready(Ok(n)) = Pin::new(&mut send).poll_write(&mut cx, &big[written..])
        {
            written += n;
        }
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
    }
    assert!(
        client_sock.max_seen_tx_bytes.load(Ordering::Relaxed) <= 65_487,
        "GSO transmit exceeded UDP datagram limit: {}",
        client_sock.max_seen_tx_bytes.load(Ordering::Relaxed)
    );

    // After a fatal UDP send error kills the connection driver,
    // `QuicSendStream::poll_write` must immediately return ConnectionLost rather
    // than silently buffering bytes into a dead connection.
    *client_sock.fail_send.lock() = Some(io::ErrorKind::PermissionDenied);
    let _ = client_conn.send_datagram(bytes::Bytes::from_static(b"trigger"));
    rt_inner.poll_all();
    assert!(matches!(
        Pin::new(&mut send).poll_write(&mut cx, b"after-death"),
        Poll::Ready(Err(WriteRejection::ConnectionLost(_)))
    ));
}

#[test]
fn endpoint_driver_does_not_deadlock_on_ignored_error_burst_or_empty_recv() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41601).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41643).into();
    let client_sock = VirtualUdpSocket::new(client_addr);
    // Exceed `EndpointDriver`'s `MAX_RECV_LOOPS_PER_POLL` (32) with ignored
    // ICMP ConnectionReset errors and empty Ok(0) returns so the cooperative
    // re-wake path is genuinely exercised; the handshake must still complete.
    client_sock
        .ignored_recv_errors_remaining
        .store(MAX_RECV_LOOPS_PER_POLL + 8, Ordering::Release);
    client_sock
        .empty_recvs_remaining
        .store(4, Ordering::Release);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([17u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([19u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let _client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };
    assert_eq!(
        client_sock
            .ignored_recv_errors_remaining
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(client_sock.empty_recvs_remaining.load(Ordering::Acquire), 0);
}

#[test]
fn connection_driver_yields_on_persistent_eintr_and_drives_attached_task_under_tx_burst() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41701).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41743).into();
    let client_sock = VirtualUdpSocket::new(client_addr);
    // Persistent EINTR burst larger than `MAX_DRIVE_EINTR_RETRIES` (8) must
    // yield cooperatively instead of spinning forever on one poll.
    client_sock
        .eintr_sends_remaining
        .store(24, Ordering::Release);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([23u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([29u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };
    assert_eq!(client_sock.eintr_sends_remaining.load(Ordering::Acquire), 0);

    // Attach a supervisor future and blast a multi-datagram burst (> 20 packets)
    // to verify `ConnectionDriver` still polls the attached task on TX budget
    // yields instead of starving HTTP/3 control supervision.
    let supervisor_polls = Arc::new(AtomicUsize::new(0));
    let polls_clone = Arc::clone(&supervisor_polls);
    client_conn.attach_driver_task(Box::pin(std::future::poll_fn(move |_cx| {
        polls_clone.fetch_add(1, Ordering::SeqCst);
        Poll::<()>::Pending
    })));
    rt_inner.poll_all();
    let baseline = supervisor_polls.load(Ordering::SeqCst);
    assert!(baseline >= 1);

    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut send, _recv))) = open_bi.as_mut().poll(&mut cx) else {
        panic!("expected bidi stream open");
    };
    let burst = vec![0x33u8; 64 * 1024];
    let _ = Pin::new(&mut send).poll_write(&mut cx, &burst);
    // One direct poll of the connection task (index 1) must still invoke the
    // attached supervisor even when TX hits the per-poll datagram budget.
    let mut task = rt_inner.tasks.lock()[1].take().unwrap();
    assert!(task.as_mut().poll(&mut cx).is_pending());
    rt_inner.tasks.lock()[1] = Some(task);
    assert!(
        supervisor_polls.load(Ordering::SeqCst) > baseline,
        "attached protocol supervisor was starved when TX hit its batch budget"
    );
}

#[test]
fn endpoint_connect_rejects_mismatched_ipv4_and_ipv6_families() {
    let (client_cfg, _server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let v4_sock = VirtualUdpSocket::new((IpAddr::V4(Ipv4Addr::LOCALHOST), 41801).into());
    let mut v4_ep = QuicEndpoint::new(EndpointConfig::default(), v4_sock, Arc::clone(&rt));
    v4_ep.set_default_client_config(client_cfg.clone());
    assert!(matches!(
        v4_ep.connect("[::1]:443".parse().unwrap(), "localhost"),
        Err(ConnectError::InvalidRemoteAddress(_))
    ));

    let v6_sock = VirtualUdpSocket::new("[::1]:41802".parse().unwrap());
    let mut v6_ep = QuicEndpoint::new(EndpointConfig::default(), v6_sock, rt);
    v6_ep.set_default_client_config(client_cfg);
    assert!(matches!(
        v6_ep.connect("127.0.0.1:443".parse().unwrap(), "localhost"),
        Err(ConnectError::InvalidRemoteAddress(_))
    ));
}

#[test]
fn fatal_send_and_recv_udp_errors_record_driver_termination_directly() {
    let (client_cfg, _server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42001).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42443).into();
    let sock = VirtualUdpSocket::new(client_addr);
    *sock.fail_send.lock() = Some(io::ErrorKind::PermissionDenied);

    let mut ep = QuicEndpoint::new(
        EndpointConfig::default(),
        Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
        Arc::clone(&rt),
    );
    ep.set_default_client_config(client_cfg.clone());
    let conn = ep.connect(server_addr, "localhost").unwrap();
    let conn_driver = conn.driver().clone();
    rt_inner.poll_all();

    assert!(matches!(
        conn_driver.outcome().as_deref(),
        Some(DriverTermination::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied
    ));
    // Endpoint driver must remain healthy when a single connection's send fails.
    assert!(ep.driver().outcome().is_none());

    // Now fail endpoint recv -> cascades EndpointLost to a second connection.
    *sock.fail_send.lock() = None;
    let conn2 = ep.connect(server_addr, "localhost").unwrap();
    let conn2_driver = conn2.driver().clone();
    *sock.fail_recv.lock() = Some(io::ErrorKind::HostUnreachable);
    sock.rx_waker.wake();
    rt_inner.poll_all();

    assert!(matches!(
        ep.driver().outcome().as_deref(),
        Some(DriverTermination::Io(err)) if err.kind() == io::ErrorKind::HostUnreachable
    ));
    assert!(matches!(
        conn2_driver.outcome().as_deref(),
        Some(DriverTermination::EndpointLost(inner))
            if matches!(&**inner, DriverTermination::Io(err) if err.kind() == io::ErrorKind::HostUnreachable)
    ));
    // First connection keeps its original send error intact.
    assert!(matches!(
        conn_driver.outcome().as_deref(),
        Some(DriverTermination::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn should_record_io_exempts_eintr_would_block_and_icmp_reset() {
    assert!(!should_record_io(
        DriverRole::Endpoint,
        SocketOperation::Receive,
        io::ErrorKind::Interrupted
    ));
    assert!(!should_record_io(
        DriverRole::Connection,
        SocketOperation::Send,
        io::ErrorKind::Interrupted
    ));
    assert!(!should_record_io(
        DriverRole::Connection,
        SocketOperation::Send,
        io::ErrorKind::WouldBlock
    ));
    assert!(!should_record_io(
        DriverRole::Endpoint,
        SocketOperation::Receive,
        io::ErrorKind::ConnectionReset
    ));
    assert!(!should_record_io(
        DriverRole::Endpoint,
        SocketOperation::Send,
        io::ErrorKind::PermissionDenied
    ));
    assert!(!should_record_io(
        DriverRole::Connection,
        SocketOperation::Receive,
        io::ErrorKind::PermissionDenied
    ));
    assert!(should_record_io(
        DriverRole::Endpoint,
        SocketOperation::Receive,
        io::ErrorKind::PermissionDenied
    ));
    assert!(should_record_io(
        DriverRole::Connection,
        SocketOperation::Send,
        io::ErrorKind::PermissionDenied
    ));
}

#[test]
fn driver_drop_wakes_terminated_before_disposed_completes() {
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));
    let sock = VirtualUdpSocket::new((IpAddr::V4(Ipv4Addr::LOCALHOST), 43001).into());
    let ep = QuicEndpoint::new(EndpointConfig::default(), sock, rt);
    let driver = ep.driver().clone();

    let wake = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut ended = std::pin::pin!(driver.terminated());
    let mut disposed = std::pin::pin!(driver.disposed());
    assert!(ended.as_mut().poll(&mut cx).is_pending());
    assert!(disposed.as_mut().poll(&mut cx).is_pending());

    rt_inner.drop_task(0);
    assert!(wake.0.load(Ordering::Acquire));
    assert!(matches!(
        ended.as_mut().poll(&mut cx),
        Poll::Ready(exit) if matches!(*exit, DriverTermination::Stopped)
    ));
    assert!(disposed.as_mut().poll(&mut cx).is_ready());
}

#[test]
fn ecn_codepoint_bit_roundtrip_matches_rfc3168() {
    assert_eq!(EcnCodepoint::from_bits(0b00), None);
    assert_eq!(EcnCodepoint::from_bits(0b01), Some(EcnCodepoint::Ect1));
    assert_eq!(EcnCodepoint::from_bits(0b10), Some(EcnCodepoint::Ect0));
    assert_eq!(EcnCodepoint::from_bits(0b11), Some(EcnCodepoint::Ce));
    assert!(EcnCodepoint::Ect0.is_ect());
    assert!(EcnCodepoint::Ect1.is_ect());
    assert!(!EcnCodepoint::Ce.is_ect());
    assert!(EcnCodepoint::Ce.is_ce());
    assert!(!EcnCodepoint::Ect0.is_ce());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn marked_stream(
    peer: aioduct_test_server::h3::Connection,
) -> (
    u8,
    aioduct_test_server::h3::Connection,
    aioduct_test_server::h3::SendStream,
) {
    let (send, mut recv) = peer.accept_bi().await.unwrap();
    let mut mark = [0];
    recv.read_exact(&mut mark).await.unwrap();
    (mark[0], peer, send)
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn concurrent_dials<R: RuntimePoll>() {
    let test = async {
        let peer_ep = crate::h3_transport::test_peer::endpoint::<R>(16, 16);
        let remote = peer_ep.local_addr().unwrap();
        let gate = Barrier::new(2);
        #[cfg(feature = "tokio")]
        let handle = tokio::runtime::Handle::try_current().ok();
        let dial = || {
            #[cfg(feature = "tokio")]
            let _enter = handle.as_ref().map(tokio::runtime::Handle::enter);
            gate.wait();
            peer_ep.connect(remote, "localhost").unwrap()
        };
        let (a, b) = std::thread::scope(|scope| {
            let first = scope.spawn(dial);
            let second = dial();
            (first.join().unwrap(), second)
        });
        let (clients, peers) = join(join(a, b), async {
            let first = peer_ep.accept().await.unwrap().accept().unwrap();
            let second = peer_ep.accept().await.unwrap().accept().unwrap();
            join(first, second).await
        })
        .await;
        let (a, b) = (clients.0.unwrap(), clients.1.unwrap());
        let (mut tx_a, _rx_a) = a.open_bi().await.unwrap();
        let (mut tx_b, mut rx_b) = b.open_bi().await.unwrap();
        tx_a.write_all(b"A").await.unwrap();
        tx_b.write_all(b"B").await.unwrap();
        let (first, second) = join(
            marked_stream(peers.0.unwrap()),
            marked_stream(peers.1.unwrap()),
        )
        .await;
        let (peer_a, mut peer_b) = if first.0 == b'A' {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!((peer_a.0, peer_b.0), (b'A', b'B'));
        peer_a.1.close(0x110u32.into(), b"A");
        assert!(matches!(&*a.driver().terminated().await,
            DriverTermination::Finished(Some(ConnectionError::ApplicationClosed(close)))
            if close.error_code == 0x110u32.into() && close.reason.as_ref() == b"A"
        ));
        assert!(b.driver().outcome().is_none());
        assert!(peer_ep.driver().outcome().is_none());
        peer_b.2.write_all(b"B").await.unwrap();
        let mut reply = [0];
        rx_b.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, *b"B");
    };
    crate::timeout::race_deadline(test, R::sleep(Duration::from_secs(15)))
        .await
        .expect("concurrent QUIC dials stalled");
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokio_concurrent_same_address_dials_have_independent_drivers() {
    concurrent_dials::<crate::runtime::TokioRuntime>().await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_concurrent_same_address_dials_have_independent_drivers() {
    smol::block_on(concurrent_dials::<crate::runtime::SmolRuntime>());
}

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn concurrent_multi_sender_transmits<R: RuntimePoll>(payload_a: &[u8], payload_b: &[u8]) {
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = sink.local_addr().unwrap();
    let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let wrapped: Arc<dyn H3UdpSocket> =
        Arc::from(super::wrap_h3_udp_socket::<R>(std_sock).unwrap());

    let mut sender_a = Arc::clone(&wrapped).create_sender();
    let mut sender_b = Arc::clone(&wrapped).create_sender();
    let tx_a = UdpTransmit {
        destination: dst,
        ecn: None,
        contents: payload_a,
        segment_size: None,
        src_ip: None,
    };
    let tx_b = UdpTransmit {
        destination: dst,
        ecn: None,
        contents: payload_b,
        segment_size: None,
        src_ip: None,
    };
    let (res_a, res_b) = join(
        std::future::poll_fn(|cx| sender_a.as_mut().poll_send(cx, &tx_a)),
        std::future::poll_fn(|cx| sender_b.as_mut().poll_send(cx, &tx_b)),
    )
    .await;
    res_a.unwrap();
    res_b.unwrap();

    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    for _ in 0..2 {
        let n = sink.recv(&mut buf).unwrap();
        got.push(buf[..n].to_vec());
    }
    got.sort();
    let mut expected = vec![payload_a.to_vec(), payload_b.to_vec()];
    expected.sort();
    assert_eq!(got, expected);
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_shared_udp_socket_supports_concurrent_multi_sender_transmits() {
    concurrent_multi_sender_transmits::<crate::runtime::TokioRuntime>(b"sender-a", b"sender-b")
        .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_shared_async_io_udp_socket_supports_concurrent_multi_sender_transmits() {
    smol::block_on(concurrent_multi_sender_transmits::<
        crate::runtime::SmolRuntime,
    >(b"smol-a", b"smol-b"));
}

#[test]
fn poll_send_loop_clears_failed_waiter_and_yields_after_retry_cap() {
    struct OnceFuture {
        result: Option<io::Result<()>>,
    }

    impl Future for OnceFuture {
        type Output = io::Result<()>;

        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            let res = self
                .result
                .take()
                .expect("completed wait future must never be polled again");
            Poll::Ready(res)
        }
    }

    let wake = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);

    // 1. WouldBlock -> failed wait -> subsequent poll_send_loop succeeds
    // without re-polling the completed waiter future.
    let mut wait: Option<OnceFuture> = None;
    let mut send_calls = 0usize;
    let res = poll_send_loop(
        &mut wait,
        &mut cx,
        || {
            send_calls += 1;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        },
        || OnceFuture {
            result: Some(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        },
    );
    assert!(matches!(
        res,
        Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe
    ));
    assert_eq!(send_calls, 1);
    assert!(wait.is_none());

    let res = poll_send_loop(
        &mut wait,
        &mut cx,
        || Ok(()),
        || unreachable!("fast-path send must not allocate a waiter"),
    );
    assert!(matches!(res, Poll::Ready(Ok(()))));

    // 2. Repeated WouldBlock + immediately-ready wait yields Pending with
    // waker notified after exactly MAX_POLL_SEND_RETRIES attempts.
    wake.0.store(false, Ordering::Release);
    let mut wait: Option<OnceFuture> = None;
    let mut retries = 0usize;
    let res = poll_send_loop(
        &mut wait,
        &mut cx,
        || {
            retries += 1;
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        },
        || OnceFuture {
            result: Some(Ok(())),
        },
    );
    assert!(res.is_pending());
    assert_eq!(retries, MAX_POLL_SEND_RETRIES);
    assert!(wake.0.load(Ordering::Acquire));
}

#[test]
fn draining_connection_discards_cached_pending_transmit() {
    //= references/rfc/rfc9000.txt#section-10.2.2
    //= type=test
    //# While otherwise identical to the closing state, an
    //# endpoint in the draining state MUST NOT send any packets.
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41851).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41893).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([31u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([37u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Block client UDP TX, queue a large STREAM payload, and poll so
    // `ConnectionDriver` caches an unsent pre-close datagram (>= 1000 bytes)
    // in `pending_transmit`.
    client_sock.tx_blocked.store(true, Ordering::Release);
    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut send, _recv))) = open_bi.as_mut().poll(&mut cx) else {
        panic!("expected bidi stream open");
    };
    let pre_close_payload = vec![0x5au8; 1024];
    assert!(matches!(
        Pin::new(&mut send).poll_write(&mut cx, &pre_close_payload),
        Poll::Ready(Ok(n)) if n == pre_close_payload.len()
    ));
    rt_inner.poll_all();

    // Have the server close the connection and feed its CONNECTION_CLOSE
    // packet directly to the client while client TX is still blocked.
    let close_code = VarInt::from_u32(0x102);
    let now = rt_inner.server_now();
    let (_, sc) = server_conn.as_mut().unwrap();
    sc.close(now, close_code, bytes::Bytes::from_static(b"drain"));
    let mut buf = Vec::new();
    while let Some(tx) = sc.poll_transmit(now, 1, &mut buf) {
        client_sock.push_rx(server_addr, buf[..tx.size].to_vec(), None);
        buf.clear();
    }

    // Drain any prior handshake datagrams, unblock client TX, and poll client
    // drivers. Entering Draining MUST discard the cached >= 1000-byte pre-close
    // STREAM datagram: RFC 9000 §10.2.2 permits at most a single small
    // `CONNECTION_CLOSE(NO_ERROR)` packet before entering Draining, and zero
    // packets thereafter.
    client_sock.tx.lock().clear();
    client_sock.tx_blocked.store(false, Ordering::Release);
    client_sock.tx_waker.wake();
    rt_inner.poll_all();

    assert!(matches!(
        client_conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(close)) if close.error_code == close_code
    ));
    let post_close_tx: Vec<SentDatagram> = client_sock.tx.lock().drain(..).collect();
    assert!(
        post_close_tx.len() <= 1,
        "expected at most one RFC 9000 §10.2.2 CONNECTION_CLOSE reply, got {} packets",
        post_close_tx.len()
    );
    assert!(
        post_close_tx
            .iter()
            .all(|(_, payload, _)| payload.len() < 128),
        "cached pre-close STREAM datagram leaked into Draining state: lens={:?}",
        post_close_tx
            .iter()
            .map(|(_, payload, _)| payload.len())
            .collect::<Vec<_>>()
    );
    // Subsequent polls in Draining state must send zero packets.
    rt_inner.poll_all();
    assert!(
        client_sock.tx.lock().is_empty(),
        "endpoint transmitted packets while in Draining state"
    );
}

#[test]
fn closing_to_draining_discards_cached_close_packet() {
    //= references/rfc/rfc9000.txt#section-10.2.2
    //= type=test
    //# While otherwise identical to the closing state, an
    //# endpoint in the draining state MUST NOT send any packets.
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41951).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 41993).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([41u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([43u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Block client UDP TX, locally close the client so `ConnectionDriver`
    // caches the local `CONNECTION_CLOSE` packet (`pending_transmit_closed = true`).
    client_sock.tx_blocked.store(true, Ordering::Release);
    client_conn.close(VarInt::from_u32(0x100), b"local-close");
    rt_inner.poll_all();

    // While client TX is still blocked, the server also closes and its
    // `CONNECTION_CLOSE` transitions the client from `Closed` -> `Draining`.
    let now = rt_inner.server_now();
    let (_, sc) = server_conn.as_mut().unwrap();
    sc.close(
        now,
        VarInt::from_u32(0x100),
        bytes::Bytes::from_static(b"peer-close"),
    );
    let mut buf = Vec::new();
    while let Some(tx) = sc.poll_transmit(now, 1, &mut buf) {
        client_sock.push_rx(server_addr, buf[..tx.size].to_vec(), None);
        buf.clear();
    }

    // Unblock TX and poll: having transitioned `Closed` -> `Draining`, the
    // cached local `CONNECTION_CLOSE` MUST be discarded and 0 packets sent.
    client_sock.tx.lock().clear();
    client_sock.tx_blocked.store(false, Ordering::Release);
    client_sock.tx_waker.wake();
    rt_inner.poll_all();

    assert!(
        client_sock.tx.lock().is_empty(),
        "endpoint transmitted cached CONNECTION_CLOSE after entering Draining state"
    );
}

#[test]
fn endpoint_and_connection_drivers_drop_socket_before_marking_disposed() {
    use std::sync::Weak;

    struct StrongCountWaker {
        socket: Weak<VirtualUdpSocket>,
        observed_count: AtomicUsize,
        woken: AtomicBool,
    }

    impl StrongCountWaker {
        fn new(socket: &Arc<VirtualUdpSocket>) -> Arc<Self> {
            Arc::new(Self {
                socket: Arc::downgrade(socket),
                observed_count: AtomicUsize::new(usize::MAX),
                woken: AtomicBool::new(false),
            })
        }

        fn record(&self) {
            self.observed_count
                .store(self.socket.strong_count(), Ordering::Release);
            self.woken.store(true, Ordering::Release);
        }
    }

    impl Wake for StrongCountWaker {
        fn wake(self: Arc<Self>) {
            self.record();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.record();
        }
    }

    // 1. Normal endpoint exit (`EndpointExit::Finished`): `EndpointDriver` must
    // release its `Arc<EndpointShared>` (and thus `Arc<dyn H3UdpSocket>`) BEFORE
    // `mark_disposed()` wakes any observer — not when `EndpointDriver::poll`
    // unwinds its stack frame afterwards.
    {
        let rt_inner = ManualQuicRuntime::new();
        let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));
        let sock = VirtualUdpSocket::new((IpAddr::V4(Ipv4Addr::LOCALHOST), 42051).into());
        let ep = QuicEndpoint::new_with_rng_seed(
            EndpointConfig::default(),
            Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
            rt,
            Some([51u8; 32]),
        );
        let ep_driver = ep.driver().clone();
        let observer = StrongCountWaker::new(&sock);
        let observer_waker = Waker::from(Arc::clone(&observer));
        let mut observer_cx = Context::from_waker(&observer_waker);
        let mut disposed = std::pin::pin!(ep_driver.disposed());
        assert!(disposed.as_mut().poll(&mut observer_cx).is_pending());

        drop(ep);
        rt_inner.poll_all();

        assert!(observer.woken.load(Ordering::Acquire));
        assert_eq!(
            observer.observed_count.load(Ordering::Acquire),
            1,
            "EndpointDriver still held a socket reference when mark_disposed() woke observers"
        );
        assert!(disposed.as_mut().poll(&mut observer_cx).is_ready());
    }

    // 2. Fatal receive error exit (`EndpointExit::Io`): same invariant holds on
    // the I/O-error teardown path inside `EndpointDriver::poll`.
    {
        let rt_inner = ManualQuicRuntime::new();
        let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));
        let sock = VirtualUdpSocket::new((IpAddr::V4(Ipv4Addr::LOCALHOST), 42052).into());
        let ep = QuicEndpoint::new_with_rng_seed(
            EndpointConfig::default(),
            Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
            rt,
            Some([53u8; 32]),
        );
        let ep_driver = ep.driver().clone();
        let observer = StrongCountWaker::new(&sock);
        let observer_waker = Waker::from(Arc::clone(&observer));
        let mut observer_cx = Context::from_waker(&observer_waker);
        let mut disposed = std::pin::pin!(ep_driver.disposed());
        assert!(disposed.as_mut().poll(&mut observer_cx).is_pending());

        *sock.fail_recv.lock() = Some(io::ErrorKind::BrokenPipe);
        drop(ep);
        rt_inner.poll_all();

        assert!(matches!(
            ep_driver.outcome().as_deref(),
            Some(DriverTermination::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(observer.woken.load(Ordering::Acquire));
        assert_eq!(
            observer.observed_count.load(Ordering::Acquire),
            1,
            "EndpointDriver still held a socket reference on fatal recv error when mark_disposed() woke observers"
        );
        assert!(disposed.as_mut().poll(&mut observer_cx).is_ready());
    }

    // 3. Connection driver + endpoint driver disposal together: `ConnectionDriver`
    // drops both `sender` and `socket` before `conn_driver.mark_disposed()`, and
    // `EndpointDriver` drops the last driver reference before `ep_driver.mark_disposed()`.
    {
        let (client_cfg, _server_cfg) = make_tls_pair();
        let rt_inner = ManualQuicRuntime::new();
        let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));
        let sock = VirtualUdpSocket::new((IpAddr::V4(Ipv4Addr::LOCALHOST), 42053).into());
        let mut ep = QuicEndpoint::new_with_rng_seed(
            EndpointConfig::default(),
            Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
            rt,
            Some([59u8; 32]),
        );
        ep.set_default_client_config(client_cfg);
        let ep_driver = ep.driver().clone();
        let connecting = ep
            .connect((IpAddr::V4(Ipv4Addr::LOCALHOST), 42099).into(), "localhost")
            .unwrap();
        let conn_driver = connecting.driver().clone();

        let conn_observer = StrongCountWaker::new(&sock);
        let conn_waker = Waker::from(Arc::clone(&conn_observer));
        let mut conn_cx = Context::from_waker(&conn_waker);
        let mut conn_disposed = std::pin::pin!(conn_driver.disposed());
        assert!(conn_disposed.as_mut().poll(&mut conn_cx).is_pending());

        let ep_observer = StrongCountWaker::new(&sock);
        let ep_waker = Waker::from(Arc::clone(&ep_observer));
        let mut ep_cx = Context::from_waker(&ep_waker);
        let mut ep_disposed = std::pin::pin!(ep_driver.disposed());
        assert!(ep_disposed.as_mut().poll(&mut ep_cx).is_pending());

        // Trigger a fatal send error on the connection and retire the endpoint.
        *sock.fail_send.lock() = Some(io::ErrorKind::BrokenPipe);
        drop(ep);
        rt_inner.poll_all();

        assert!(conn_observer.woken.load(Ordering::Acquire));
        assert!(
            conn_observer.observed_count.load(Ordering::Acquire) <= 2,
            "ConnectionDriver still held socket/sender references when mark_disposed() woke observers"
        );
        assert!(ep_observer.woken.load(Ordering::Acquire));
        assert_eq!(
            ep_observer.observed_count.load(Ordering::Acquire),
            1,
            "EndpointDriver still held a socket reference after connection teardown when mark_disposed() woke observers"
        );
        drop(connecting);
        assert!(conn_disposed.as_mut().poll(&mut conn_cx).is_ready());
        assert!(ep_disposed.as_mut().poll(&mut ep_cx).is_ready());
        assert_eq!(Arc::strong_count(&sock), 1);
    }
}

#[test]
fn pure_sans_io_endpoint_and_connection_handshake_pending_close_and_draining_discard() {
    // Pure synchronous Sans-IO test: drives `EndpointCore` + `ConnectionShared`
    // through a full QUIC TLS 1.3 handshake, clock-free `close_local` intent
    // application, and RFC 9000 §10.2.2 Draining packet discard with zero
    // runtime, zero executor, zero socket, and zero `Future` polling.
    let (client_cfg, server_cfg) = make_tls_pair();
    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42101).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42143).into();

    let mut now = MonoTime::ZERO;
    let server_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
    let client_core =
        EndpointCore::new(EndpointConfig::default(), true, Some(true), Some([71; 32]));
    let (_connecting, conn_shared) = client_core
        .connect_core(now, client_cfg, server_addr, "localhost")
        .unwrap();

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([73; 32]),
    );
    let mut server_conn = None;
    let mut tx_recycle = Vec::new();
    let mut response_buf = Vec::new();
    let mut stateless_out = Vec::new();
    let mut server_buf = Vec::new();

    // Pump pure synchronous Sans-IO steps until the client finishes handshake.
    let mut established = false;
    for _ in 0..32 {
        let server_now = server_bridge.to_quinn(now);
        let step = conn_shared.step_protocol(now, false);
        assert!(!step.endpoint_lost && !step.drained);
        if !step.ep_events.is_empty() {
            client_core.push_endpoint_events(conn_shared.handle(), step.ep_events);
            client_core.drain_endpoint_events();
        }
        while let Some(dgram) = conn_shared.poll_next_datagram(now, 1, &mut tx_recycle) {
            assert!(!dgram.generated_while_closed);
            server_buf.clear();
            let proto_ecn = super::udp::ecn_to_proto(dgram.ecn);
            match server_ep.handle(
                server_now,
                client_addr,
                Some(server_addr.ip()),
                proto_ecn,
                BytesMut::from(dgram.payload.as_slice()),
                &mut server_buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    server_buf.clear();
                    let (ch, conn) = server_ep
                        .accept(incoming, server_now, &mut server_buf, None)
                        .unwrap();
                    if !server_buf.is_empty() {
                        client_core.ingest_datagram(
                            now,
                            UdpRecvMeta {
                                addr: server_addr,
                                len: server_buf.len(),
                                stride: server_buf.len(),
                                ecn: None,
                                dst_ip: Some(client_addr.ip()),
                            },
                            &server_buf,
                            &mut response_buf,
                            &mut stateless_out,
                        );
                    }
                    server_conn = Some((ch, conn));
                }
                Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                    if let Some((_, sc)) = server_conn.as_mut() {
                        sc.handle_event(ev);
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    client_core.ingest_datagram(
                        now,
                        UdpRecvMeta {
                            addr: server_addr,
                            len: tx.size,
                            stride: tx.size,
                            ecn: super::udp::ecn_from_proto(tx.ecn),
                            dst_ip: Some(client_addr.ip()),
                        },
                        &server_buf[..tx.size],
                        &mut response_buf,
                        &mut stateless_out,
                    );
                }
                None => {}
            }
            tx_recycle = dgram.payload;
        }

        if let Some((ch, sc)) = server_conn.as_mut() {
            while let Some(ep_ev) = sc.poll_endpoint_events() {
                if let Some(ev) = server_ep.handle_event(*ch, ep_ev) {
                    sc.handle_event(ev);
                }
            }
            while let Some(ev) = sc.poll() {
                if matches!(ev, quinn_proto::Event::Connected) {
                    established = true;
                }
            }
            loop {
                server_buf.clear();
                let Some(tx) = sc.poll_transmit(server_now, 1, &mut server_buf) else {
                    break;
                };
                client_core.ingest_datagram(
                    now,
                    UdpRecvMeta {
                        addr: server_addr,
                        len: tx.size,
                        stride: tx.size,
                        ecn: super::udp::ecn_from_proto(tx.ecn),
                        dst_ip: Some(client_addr.ip()),
                    },
                    &server_buf[..tx.size],
                    &mut response_buf,
                    &mut stateless_out,
                );
            }
        }

        if established {
            let _ = conn_shared.step_protocol(now, false);
            break;
        }
        now = now.plus(Duration::from_millis(5));
    }
    assert!(
        established,
        "pure Sans-IO QUIC handshake failed to establish"
    );

    // Clock-free `close_local` queues a `pending_close` intent without needing
    // a clock; the next `step_protocol(now, false)` applies it and produces a
    // `CONNECTION_CLOSE` datagram tagged `generated_while_closed == true`.
    conn_shared.close_local(
        VarInt::from_u32(0x105),
        bytes::Bytes::from_static(b"sync-bye"),
    );
    let close_step = conn_shared.step_protocol(now, false);
    assert!(matches!(
        close_step.close_reason,
        Some(ConnectionError::LocallyClosed)
    ));
    let close_dgram = conn_shared
        .poll_next_datagram(now, 1, &mut tx_recycle)
        .expect("expected CONNECTION_CLOSE datagram after pending_close step");
    assert!(close_dgram.generated_while_closed);

    // Verify the single shared RFC 9000 §10.2.2 discard predicate across all
    // state transitions.
    assert!(!should_discard_pending_tx(false, false, false));
    assert!(should_discard_pending_tx(false, true, false));
    assert!(!should_discard_pending_tx(true, true, false));
    assert!(should_discard_pending_tx(true, true, true));
}

/// Strictly `!Send` in-process manual executor + virtual clock implementing
/// [`LocalQuicRuntime`] for deterministic `LocalMode` QUIC driver tests.
struct ManualLocalRuntime {
    now: RefCell<MonoTime>,
    server_bridge: QuinnInstantBridge,
    tasks: RefCell<Vec<Option<LocalBoxUnitFuture>>>,
    timer_wakers: RefCell<Vec<(MonoTime, Waker)>>,
}

impl fmt::Debug for ManualLocalRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualLocalRuntime")
            .field("tasks", &self.tasks.borrow().len())
            .finish_non_exhaustive()
    }
}

impl ManualLocalRuntime {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            now: RefCell::new(MonoTime::ZERO),
            server_bridge: QuinnInstantBridge::new(MonoTime::ZERO),
            tasks: RefCell::new(Vec::new()),
            timer_wakers: RefCell::new(Vec::new()),
        })
    }

    fn server_now(&self) -> Instant {
        self.server_bridge.to_quinn(*self.now.borrow())
    }

    fn advance(&self, delta: Duration) {
        let now = {
            let mut guard = self.now.borrow_mut();
            *guard = guard.saturating_add(delta);
            *guard
        };
        let due: Vec<Waker> = {
            let mut timers = self.timer_wakers.borrow_mut();
            let mut ready = Vec::new();
            let mut idx = 0;
            while idx < timers.len() {
                if timers[idx].0 <= now {
                    ready.push(timers.swap_remove(idx).1);
                } else {
                    idx += 1;
                }
            }
            ready
        };
        for w in due {
            w.wake();
        }
    }

    fn poll_all(&self) {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for _ in 0..8 {
            let count = self.tasks.borrow().len();
            for idx in 0..count {
                let task = self.tasks.borrow_mut()[idx].take();
                if let Some(mut fut) = task
                    && fut.as_mut().poll(&mut cx).is_pending()
                {
                    self.tasks.borrow_mut()[idx] = Some(fut);
                }
            }
        }
    }
}

struct ManualLocalSleep {
    rt: Rc<ManualLocalRuntime>,
    deadline: MonoTime,
}

impl Future for ManualLocalSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if *self.rt.now.borrow() >= self.deadline {
            Poll::Ready(())
        } else {
            self.rt
                .timer_wakers
                .borrow_mut()
                .push((self.deadline, cx.waker().clone()));
            Poll::Pending
        }
    }
}

#[derive(Debug)]
struct RcManualLocalRuntime(Rc<ManualLocalRuntime>);

impl LocalQuicRuntime for RcManualLocalRuntime {
    fn now(&self) -> MonoTime {
        *self.0.now.borrow()
    }

    fn sleep_until(&self, deadline: MonoTime) -> LocalBoxUnitFuture {
        Box::pin(ManualLocalSleep {
            rt: Rc::clone(&self.0),
            deadline,
        })
    }

    fn spawn_local(&self, future: LocalBoxUnitFuture) {
        self.0.tasks.borrow_mut().push(Some(future));
    }

    fn wrap_udp_socket(&self, _socket: std::net::UdpSocket) -> io::Result<LocalUdpSocket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "manual local runtime uses VirtualUdpSocket directly",
        ))
    }
}

fn pump_local_client_and_proto_server(
    rt: &ManualLocalRuntime,
    client_sock: &VirtualUdpSocket,
    server_addr: SocketAddr,
    server_ep: &mut Endpoint,
    server_conn: &mut Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)>,
) {
    let mut buf = Vec::new();
    for _ in 0..16 {
        rt.poll_all();
        let now = rt.server_now();
        let mut moved = false;

        while let Some((_dst, pkt, ecn)) = client_sock.pop_tx() {
            moved = true;
            buf.clear();
            let proto_ecn = super::udp::ecn_to_proto(ecn);
            match server_ep.handle(
                now,
                client_sock.local,
                Some(server_addr.ip()),
                proto_ecn,
                BytesMut::from(pkt.as_slice()),
                &mut buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    buf.clear();
                    let (ch, conn) = server_ep.accept(incoming, now, &mut buf, None).unwrap();
                    if !buf.is_empty() {
                        client_sock.push_rx(server_addr, buf.clone(), None);
                    }
                    *server_conn = Some((ch, conn));
                }
                Some(DatagramEvent::ConnectionEvent(_ch, ev)) => {
                    if let Some((_, conn)) = server_conn.as_mut() {
                        conn.handle_event(ev);
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    client_sock.push_rx(
                        server_addr,
                        buf[..tx.size].to_vec(),
                        super::udp::ecn_from_proto(tx.ecn),
                    );
                }
                None => {}
            }
        }

        if let Some((ch, conn)) = server_conn.as_mut() {
            while let Some(ep_ev) = conn.poll_endpoint_events() {
                if let Some(ev) = server_ep.handle_event(*ch, ep_ev) {
                    conn.handle_event(ev);
                }
            }
            while let Some(_ev) = conn.poll() {}
            loop {
                buf.clear();
                let Some(tx) = conn.poll_transmit(now, 1, &mut buf) else {
                    break;
                };
                moved = true;
                client_sock.push_rx(
                    server_addr,
                    buf[..tx.size].to_vec(),
                    super::udp::ecn_from_proto(tx.ecn),
                );
            }
        }

        if !moved {
            break;
        }
    }
    rt.poll_all();
}

#[test]
fn local_poll_endpoint_handshake_non_send_attached_task_and_socket_disposal() {
    use std::sync::Weak;

    struct DropFlag(Rc<Cell<bool>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    struct StrongCountWaker {
        socket: Weak<VirtualUdpSocket>,
        observed_count: AtomicUsize,
        woken: AtomicBool,
    }

    impl Wake for StrongCountWaker {
        fn wake(self: Arc<Self>) {
            self.observed_count
                .store(self.socket.strong_count(), Ordering::Release);
            self.woken.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.observed_count
                .store(self.socket.strong_count(), Ordering::Release);
            self.woken.store(true, Ordering::Release);
        }
    }

    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualLocalRuntime::new();
    let rt: Rc<dyn LocalQuicRuntime> = Rc::new(RcManualLocalRuntime(Rc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42201).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 42243).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = LocalQuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        LocalUdpSocket::Poll(Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>),
        Rc::clone(&rt),
        Some([61u8; 32]),
    );
    assert_eq!(client_ep.local_addr().unwrap(), client_addr);
    assert_eq!(client_ep.open_connections(), 0);
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([67u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    assert_eq!(client_ep.stats().outgoing_handshakes, 1);
    assert_eq!(client_ep.open_connections(), 1);
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_local_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    assert_eq!(
        client_conn.alpn_protocol().as_deref(),
        Some(b"h3".as_slice())
    );
    assert_eq!(client_conn.peer_certificates().unwrap().len(), 1);

    // Attach a genuinely `!Send` task (`Rc<Cell<_>>`) onto the local connection
    // driver and verify live polling + drop on teardown + synchronous drop on
    // late attach.
    let task_polls = Rc::new(Cell::new(0usize));
    let task_dropped = Rc::new(Cell::new(false));
    {
        let polls = Rc::clone(&task_polls);
        let guard = DropFlag(Rc::clone(&task_dropped));
        client_conn.attach_driver_task(Box::pin(std::future::poll_fn(move |_cx| {
            let _keep = &guard;
            polls.set(polls.get() + 1);
            Poll::<()>::Pending
        })));
    }
    rt_inner.poll_all();
    assert!(
        task_polls.get() >= 1,
        "attached !Send task was not polled by local connection driver"
    );
    assert!(!task_dropped.get());

    // Stream transfer > 4x the 4 KiB window over LocalUdpSocket::Poll.
    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let Poll::Ready(Ok((mut send, mut recv))) = open_bi.as_mut().poll(&mut cx) else {
        panic!("expected local bidi stream open");
    };
    let payload = vec![0x5Au8; 20 * 1024];
    let mut sent = 0usize;
    let mut server_rx = Vec::new();
    let mut server_tx = 0usize;
    let mut client_rx = Vec::new();
    let mut server_sid = None;
    let mut client_fin = false;
    let mut server_fin = false;
    let mut client_saw_fin = false;

    for _ in 0..128 {
        if sent < payload.len()
            && let Poll::Ready(Ok(n)) = Pin::new(&mut send).poll_write(&mut cx, &payload[sent..])
        {
            sent += n;
        }
        if sent == payload.len() && !client_fin {
            send.finish().unwrap();
            client_fin = true;
        }
        pump_local_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Some((_, sc)) = server_conn.as_mut() {
            if server_sid.is_none() {
                server_sid = sc.streams().accept(quinn_proto::Dir::Bi);
            }
            if let Some(sid) = server_sid {
                if let Ok(mut chunks) = sc.recv_stream(sid).read(true) {
                    while let Ok(Some(ch)) = chunks.next(usize::MAX) {
                        server_rx.extend_from_slice(&ch.bytes);
                    }
                    let _ = chunks.finalize();
                }
                if server_tx < payload.len()
                    && let Ok(n) = sc.send_stream(sid).write(&payload[server_tx..])
                {
                    server_tx += n;
                }
                if server_tx == payload.len() && !server_fin {
                    sc.send_stream(sid).finish().unwrap();
                    server_fin = true;
                }
            }
        }
        pump_local_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        loop {
            match recv.poll_read_chunk(&mut cx, usize::MAX) {
                Poll::Ready(Ok(Some(ch))) => client_rx.extend_from_slice(&ch.bytes),
                Poll::Ready(Ok(None)) => {
                    client_saw_fin = true;
                    break;
                }
                Poll::Pending => break,
                Poll::Ready(Err(err)) => panic!("unexpected local recv error: {err:?}"),
            }
        }
        if client_saw_fin && server_rx.len() == payload.len() {
            break;
        }
        rt_inner.advance(Duration::from_millis(5));
    }
    assert_eq!(server_rx, payload);
    assert_eq!(client_rx, payload);
    assert!(client_saw_fin);
    drop(send);
    drop(recv);

    // Close the endpoint and verify wait_idle + attached !Send task drop +
    // socket Arc release BEFORE mark_disposed().
    let ep_driver = client_ep.driver().clone();
    let conn_driver = client_conn.driver().clone();

    let ep_observer = Arc::new(StrongCountWaker {
        socket: Arc::downgrade(&client_sock),
        observed_count: AtomicUsize::new(usize::MAX),
        woken: AtomicBool::new(false),
    });
    let ep_waker = Waker::from(Arc::clone(&ep_observer));
    let mut ep_cx = Context::from_waker(&ep_waker);
    let mut ep_disposed = std::pin::pin!(ep_driver.disposed());
    assert!(ep_disposed.as_mut().poll(&mut ep_cx).is_pending());

    {
        let mut idle_fut = std::pin::pin!(client_ep.wait_idle());
        assert!(idle_fut.as_mut().poll(&mut cx).is_pending());

        client_ep.close(VarInt::from_u32(0x100), b"local-close");
        let mut conn_disposed = std::pin::pin!(conn_driver.disposed());
        let mut disposed_ready = false;
        for _ in 0..64 {
            pump_local_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            if conn_disposed.as_mut().poll(&mut cx).is_ready() {
                disposed_ready = true;
                break;
            }
            rt_inner.advance(Duration::from_millis(50));
        }
        assert!(disposed_ready);
        assert!(
            task_dropped.get(),
            "attached !Send task must be dropped before local connection driver marks disposed"
        );
        assert!(idle_fut.as_mut().poll(&mut cx).is_ready());
    }
    assert_eq!(client_ep.open_connections(), 0);

    // Late attach after driver finished must drop the !Send task synchronously.
    let late_dropped = Rc::new(Cell::new(false));
    {
        let guard = DropFlag(Rc::clone(&late_dropped));
        client_conn.attach_driver_task(Box::pin(async move {
            let _keep = guard;
        }));
    }
    assert!(
        late_dropped.get(),
        "late attach_driver_task must drop !Send task synchronously after driver finished"
    );

    drop(client_conn);
    drop(client_ep);
    rt_inner.poll_all();

    assert!(ep_observer.woken.load(Ordering::Acquire));
    assert_eq!(
        ep_observer.observed_count.load(Ordering::Acquire),
        1,
        "LocalEndpointDriver still held socket reference when mark_disposed() woke observers"
    );
    assert!(ep_disposed.as_mut().poll(&mut ep_cx).is_ready());
    assert_eq!(Arc::strong_count(&client_sock), 1);
}

#[cfg(feature = "compio")]
async fn quic_write_all(send: &mut super::QuicSendStream, mut data: &[u8]) {
    while !data.is_empty() {
        let n = std::future::poll_fn(|cx| Pin::new(&mut *send).poll_write(cx, data))
            .await
            .unwrap();
        assert!(n > 0);
        data = &data[n..];
    }
}

#[cfg(feature = "compio")]
async fn quic_read_to_end(recv: &mut super::QuicRecvStream) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = std::future::poll_fn(|cx| recv.poll_read_chunk(cx, usize::MAX))
        .await
        .unwrap()
    {
        out.extend_from_slice(&chunk.bytes);
    }
    out
}

#[cfg(feature = "compio")]
#[test]
fn compio_quic_loopback_handshake_bi_uni_streams_attached_task_and_port_release() {
    struct DropFlag(Rc<Cell<bool>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let (client_cfg, server_cfg) = make_tls_pair();

    // Start a real loopback `quinn-proto` QUIC server on `peer_runtime()`'s
    // background thread so the `compio` client thread has zero ambient Tokio.
    let server_ep = aioduct_test_server::peer_runtime().block_on(async {
        aioduct_test_server::h3::quic::Endpoint::server(
            server_cfg,
            (IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into(),
        )
        .unwrap()
    });
    let server_addr = server_ep.local_addr().unwrap();

    // Server task handles two independent connections:
    // - Conn 1: echoes 32 KiB bi stream, receives client uni stream, opens
    //   server uni stream back to client.
    // - Conn 2: echoes 1 byte bi stream, then waits for client close (verifying
    //   independent connection isolation when Conn 1 closes with an app error).
    let server_task = aioduct_test_server::peer_runtime().spawn({
        let server_ep = server_ep.clone();
        async move {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let incoming = server_ep.accept().await.unwrap();
                let conn = incoming.accept().unwrap().await.unwrap();
                handlers.push(tokio::spawn(async move {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let data = recv.read_to_end(128 * 1024).await.unwrap();
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();

                    if data.len() > 16 {
                        // Also exercise both uni stream directions on Conn 1.
                        let mut client_uni = conn.accept_uni().await.unwrap();
                        let uni_in = client_uni.read_to_end(4096).await.unwrap();
                        assert_eq!(uni_in, b"client-uni-payload");

                        let mut server_uni = conn.open_uni().await.unwrap();
                        server_uni.write_all(b"server-uni-payload").await.unwrap();
                        server_uni.finish().unwrap();
                        let _ = server_uni.stopped().await;
                        conn.close(VarInt::from_u32(0x110), b"conn1-done");
                    } else {
                        let _ = conn.closed().await;
                    }
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
            server_ep.close(VarInt::from_u32(0), b"shutdown");
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        #[cfg(feature = "tokio")]
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "compio test must run without any ambient Tokio runtime"
        );

        let std_sock = spawn_blocking_bind_local::<crate::runtime::CompioRuntime, _>(|| {
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        })
        .await
        .unwrap()
        .unwrap();
        let client_local_addr = std_sock.local_addr().unwrap();

        let local_rt: Rc<dyn LocalQuicRuntime> =
            Rc::new(RuntimeLocalQuic::<crate::runtime::CompioRuntime>::new());
        let local_sock = local_rt.wrap_udp_socket(std_sock).unwrap();
        let close_handle = local_sock
            .compio_close_handle()
            .expect("CompioRuntime must wrap UDP socket as LocalUdpSocket::Compio");

        let mut client_ep = LocalQuicEndpoint::new(EndpointConfig::default(), local_sock, local_rt);
        client_ep.set_default_client_config(client_cfg);

        let test_body = async {
            let conn_a = client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let conn_b = client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();

            assert_eq!(conn_a.alpn_protocol().as_deref(), Some(b"h3".as_slice()));
            assert_eq!(conn_a.peer_certificates().unwrap().len(), 1);
            assert!(conn_a.stats().udp_tx.datagrams >= 1);

            // Attach a `!Send` task onto `conn_a` (`CompioDriverMode`).
            let task_polls = Rc::new(Cell::new(0usize));
            let task_dropped = Rc::new(Cell::new(false));
            {
                let polls = Rc::clone(&task_polls);
                let guard = DropFlag(Rc::clone(&task_dropped));
                conn_a.attach_driver_task(Box::pin(std::future::poll_fn(move |_cx| {
                    let _keep = &guard;
                    polls.set(polls.get() + 1);
                    Poll::<()>::Pending
                })));
            }

            // 32 KiB bi stream (> 8x 4 KiB window) on conn_a.
            let payload = vec![0xA5u8; 32 * 1024];
            let (mut send_a, mut recv_a) = conn_a.open_bi().await.unwrap();
            quic_write_all(&mut send_a, &payload).await;
            send_a.finish().unwrap();

            let echoed = quic_read_to_end(&mut recv_a).await;
            assert_eq!(echoed, payload);
            assert!(
                task_polls.get() >= 1,
                "attached !Send task was not polled on CompioDriverMode"
            );

            // Client-initiated + server-initiated uni streams on conn_a.
            let mut client_uni = conn_a.open_uni().await.unwrap();
            quic_write_all(&mut client_uni, b"client-uni-payload").await;
            client_uni.finish().unwrap();

            let mut accept_uni = conn_a.accept_uni();
            let mut server_uni = std::future::poll_fn(|cx| accept_uni.poll_accept(cx))
                .await
                .unwrap();
            let uni_out = quic_read_to_end(&mut server_uni).await;
            assert_eq!(uni_out, b"server-uni-payload");

            // Server closes conn_a with 0x110; conn_b and endpoint stay healthy.
            let conn_a_driver = conn_a.driver().clone();
            assert!(matches!(
                &*conn_a_driver.terminated().await,
                DriverTermination::Finished(Some(ConnectionError::ApplicationClosed(close)))
                    if close.error_code == VarInt::from_u32(0x110)
                        && close.reason.as_ref() == b"conn1-done"
            ));
            assert!(conn_b.driver().outcome().is_none());
            assert!(client_ep.driver().outcome().is_none());

            // Conn B independently exchanges data after Conn A closes.
            let (mut send_b, mut recv_b) = conn_b.open_bi().await.unwrap();
            quic_write_all(&mut send_b, b"ok").await;
            send_b.finish().unwrap();
            let b_reply = quic_read_to_end(&mut recv_b).await;
            assert_eq!(b_reply, b"ok");
            conn_b.close(VarInt::from_u32(0), b"client-b-done");

            // Drop all handles and verify deterministic exclusive UDP port
            // release via `CompioUdpCloseHandle::close().await`.
            let conn_b_driver = conn_b.driver().clone();
            let ep_driver = client_ep.driver().clone();
            drop(send_a);
            drop(recv_a);
            drop(client_uni);
            drop(server_uni);
            drop(accept_uni);
            drop(conn_a);
            drop(send_b);
            drop(recv_b);
            drop(conn_b);
            drop(client_ep);

            conn_a_driver.handles_disposed().await;
            conn_a_driver.disposed().await;
            assert!(
                task_dropped.get(),
                "attached !Send task must be dropped before Compio connection driver marks disposed"
            );
            conn_b_driver.handles_disposed().await;
            conn_b_driver.disposed().await;
            ep_driver.disposed().await;

            close_handle.close().await.unwrap();
            std::net::UdpSocket::bind(client_local_addr)
                .expect("exclusive compio UDP port must be immediately rebindable after close()");
        };

        crate::timeout::race_deadline(
            test_body,
            <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::sleep(
                Duration::from_secs(15),
            ),
        )
        .await
        .expect("compio QUIC loopback test stalled");
    });

    aioduct_test_server::peer_runtime()
        .block_on(server_task)
        .unwrap();
}

#[cfg(feature = "compio")]
#[test]
fn compio_quic_idle_timeout_cancellation_and_blocking_bind_guard() {
    // Outside a compio runtime, `spawn_blocking_bind_local::<CompioRuntime>`
    // must return `Unsupported` instead of panicking.
    let mut cx = Context::from_waker(Waker::noop());
    let mut bind_fut =
        std::pin::pin!(spawn_blocking_bind_local::<crate::runtime::CompioRuntime, _>(|| 1usize));
    let Poll::Ready(Err(err)) = bind_fut.as_mut().poll(&mut cx) else {
        panic!("expected immediate Unsupported outside compio runtime");
    };
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    let (mut client_cfg, _server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(VarInt::from_u32(150).into()));
    transport.initial_rtt(Duration::from_millis(10));
    client_cfg.transport_config(Arc::new(transport));

    // Silent UDP blackhole (reads nothing, never replies) to deterministically
    // exercise handshake timeout and handshake cancellation on CompioRuntime.
    let blackhole = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let std_sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local_addr = std_sock.local_addr().unwrap();
        let local_rt: Rc<dyn LocalQuicRuntime> =
            Rc::new(RuntimeLocalQuic::<crate::runtime::CompioRuntime>::new());
        let local_sock = local_rt.wrap_udp_socket(std_sock).unwrap();
        let close_handle = local_sock.compio_close_handle().unwrap();

        let mut ep = LocalQuicEndpoint::new(EndpointConfig::default(), local_sock, local_rt);
        ep.set_default_client_config(client_cfg);

        let test_body = async {
            // 1. Handshake cancellation: dropping `LocalQuicConnecting` closes
            // and disposes the connection promptly.
            let cancelled = ep.connect(blackhole_addr, "localhost").unwrap();
            let cancel_driver = cancelled.driver().clone();
            drop(cancelled);
            cancel_driver.handles_disposed().await;
            cancel_driver.disposed().await;

            // 2. Idle/handshake timeout driven by `CompioRuntime` timers.
            let timed_out = ep.connect(blackhole_addr, "localhost").unwrap();
            let timeout_driver = timed_out.driver().clone();
            let err = timed_out.await.unwrap_err();
            assert!(
                matches!(err, ConnectionError::TimedOut),
                "expected ConnectionError::TimedOut, got {err:?}"
            );
            timeout_driver.handles_disposed().await;
            timeout_driver.disposed().await;

            let ep_driver = ep.driver().clone();
            drop(ep);
            ep_driver.disposed().await;
            close_handle.close().await.unwrap();
            std::net::UdpSocket::bind(local_addr).unwrap();
        };

        crate::timeout::race_deadline(
            test_body,
            <crate::runtime::CompioRuntime as crate::runtime::RuntimeCompletion>::sleep(
                Duration::from_secs(10),
            ),
        )
        .await
        .expect("compio timeout/cancellation test stalled");
    });

    drop(blackhole);
}

#[test]
fn quinn_instant_bridge_preserves_offsets_and_saturates_monotonically() {
    // Anchoring at a far-future `MonoTime` (e.g. 500 years past epoch) maps
    // relative deltas cleanly onto host `Instant` and round-trips losslessly.
    let origin = MonoTime::ZERO.plus(Duration::from_secs(500 * 365 * 86_400));
    let bridge = QuinnInstantBridge::new(origin);

    let (t0, sat0) = bridge.to_quinn_checked(origin);
    assert!(!sat0);
    let step = Duration::from_millis(137);
    let (t1, sat1) = bridge.to_quinn_checked(origin.plus(step));
    assert!(!sat1);
    assert_eq!(t1.duration_since(t0), step);
    assert_eq!(bridge.to_mono_checked(t0), Some(origin));
    assert_eq!(bridge.to_mono_checked(t1), Some(origin.plus(step)));

    // Samples slightly before `origin` clamp monotonically to `t0` without
    // underflowing host `Instant` and must NOT trigger idle re-anchoring
    // (avoiding spurious endpoint resets under concurrent multi-threaded reads).
    let before_mono = origin.minus(Duration::from_secs(10));
    let before = bridge.to_quinn(before_mono);
    assert_eq!(before, t0);
    assert!(!bridge.should_reanchor(before_mono));

    // Multi-century synthetic jumps saturate monotonically while retaining
    // at least `15 * max_delta` headroom below host `Instant::MAX` so
    // `quinn-proto`'s unchecked `now + duration` arithmetic (including
    // `set_close_timer` `3 * PTO` after a saturated RTT ACK sample) never
    // panics.
    let (huge, huge_sat) = bridge.to_quinn_checked(MonoTime::MAX);
    assert!(huge_sat);
    assert!(huge >= t1);
    #[cfg(target_pointer_width = "64")]
    assert!(
        bridge.max_delta() >= Duration::from_secs(10 * 365 * 86_400),
        "bridge should offer at least a decade of lossless span on 64-bit targets"
    );
    assert!(
        bridge.max_delta() >= Duration::from_secs(365 * 86_400),
        "bridge should offer at least a year of lossless span"
    );
    assert!(
        huge.checked_add(bridge.max_delta().saturating_mul(15))
            .is_some(),
        "saturated quinn Instant must retain at least 15 * max_delta headroom below host Instant::MAX"
    );
    let larger = bridge.to_quinn(origin.saturating_add(Duration::MAX));
    assert!(larger >= t1);
    assert!(huge >= larger);

    // Deadlines mapping past `MonoTime::MAX` return `None` instead of
    // saturating to `MonoTime::MAX` and causing timer livelocks.
    let near_max = QuinnInstantBridge::new(MonoTime::MAX.minus(Duration::from_secs(5)));
    let future_quinn =
        near_max.to_quinn(MonoTime::MAX.minus(Duration::from_secs(5))) + Duration::from_secs(30);
    assert_eq!(near_max.to_mono_checked(future_quinn), None);
}

#[test]
fn multi_century_jump_to_mono_time_max_does_not_panic_or_livelock_active_connection() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43201).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43243).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([95u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg.clone());

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([97u8; 32]),
    );
    let mut server_conn = None;

    // Establish a live QUIC connection at `t = 0`.
    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Jump straight to `MonoTime::MAX` while the connection is active with
    // idle/loss timers armed, then close and pump: `quinn-proto` must neither
    // panic on `now + duration` nor livelock. (`MonoTime`'s 96-bit span above
    // `MonoTime::ZERO` exceeds one `Duration::MAX`, so advance until it
    // saturates at `MonoTime::MAX`.)
    for _ in 0..3 {
        rt_inner.advance(Duration::MAX);
    }
    assert_eq!(*rt_inner.now.lock(), MonoTime::MAX);
    rt_inner.poll_all();
    assert!(
        matches!(client_conn.close_reason(), Some(ConnectionError::TimedOut)),
        "active connection should time out cleanly without panicking, got {:?}",
        client_conn.close_reason()
    );
    drop(client_conn);
    rt_inner.poll_all();

    // Once connections drain, a fresh `connect()` on the same `QuicEndpoint`
    // at `MonoTime::MAX` re-anchors cleanly without panicking inside
    // `quinn_proto::Endpoint::connect`.
    let next_connecting = client_ep.connect(server_addr, "localhost").unwrap();
    rt_inner.poll_all();
    drop(next_connecting);
    rt_inner.poll_all();
}

#[test]
fn near_mono_time_max_origin_parks_unreachable_quinn_timeout_without_livelock() {
    let (mut client_cfg, _server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    client_cfg.transport_config(Arc::new(transport));

    let rt_inner = ManualQuicRuntime::new();
    // Start 5s before `MonoTime::MAX` so `quinn-proto`'s 30s idle timeout lies
    // beyond `MonoTime::MAX`.
    *rt_inner.now.lock() = MonoTime::MAX.minus(Duration::from_secs(5));
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43301).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43343).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([99u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let connecting = client_ep.connect(server_addr, "localhost").unwrap();
    // Advance 5s so `now == MonoTime::MAX` while the handshake's future timer
    // exceeds `MonoTime::MAX`.
    rt_inner.advance(Duration::from_secs(5));
    assert_eq!(*rt_inner.now.lock(), MonoTime::MAX);

    // Drain any initial handshake packets/PTOs that are due at `origin + 5s`,
    // then verify the connection driver (task 1) parks with ZERO self-wakes
    // rather than spinning at 100% CPU when `poll_timeout()` maps past
    // `MonoTime::MAX`.
    rt_inner.poll_all();

    let wakes = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut wake_cx = Context::from_waker(&waker);
    let mut conn_task = rt_inner.tasks.lock()[1]
        .take()
        .expect("connection driver task");
    let poll = conn_task.as_mut().poll(&mut wake_cx);
    assert!(
        poll.is_pending(),
        "connection driver must stay pending while handshake timer exceeds MonoTime::MAX"
    );
    assert!(
        !wakes.0.load(Ordering::Acquire),
        "unreachable timeout past MonoTime::MAX must park cleanly without self-waking"
    );
    rt_inner.tasks.lock()[1] = Some(conn_task);
    let conn_driver = connecting.driver().clone();
    drop(connecting);
    rt_inner.poll_all();
    assert!(
        driver_is_disposed(&conn_driver),
        "closing a connection at MonoTime::MAX must still drain cleanly instead of leaking"
    );
}

#[test]
fn saturated_connection_local_close_drains_deterministically_and_reanchors_endpoint() {
    let (mut client_cfg, mut server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(None);
    let transport = Arc::new(transport);
    client_cfg.transport_config(Arc::clone(&transport));
    server_cfg.transport_config(transport);

    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43401).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43443).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([101u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([103u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };
    let conn_driver = client_conn.driver().clone();

    // Jump past the bridge's saturation point (still far below `MonoTime::MAX`)
    // while `max_idle_timeout(None)` keeps the connection alive.
    let probe_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
    let sat_jump = probe_bridge
        .max_delta()
        .saturating_add(Duration::from_secs(60));
    rt_inner.advance(sat_jump);
    rt_inner.poll_all();
    assert!(
        !driver_is_disposed(&conn_driver),
        "connection with max_idle_timeout(None) should remain alive until closed"
    );

    // Local close after saturation must send `CONNECTION_CLOSE`, wait for
    // `Timer::Close` on `MonoTime`, drain cleanly, and allow endpoint re-anchor.
    let tx_before_close = client_sock.tx_count.load(Ordering::Acquire);
    client_conn.close(0u32.into(), b"bye");
    rt_inner.poll_all();
    assert!(
        client_sock.tx_count.load(Ordering::Acquire) > tx_before_close,
        "local close after saturation must transmit CONNECTION_CLOSE before draining"
    );
    assert!(
        !driver_is_disposed(&conn_driver),
        "Timer::Close should wait its 3*PTO drain duration before disposing"
    );

    // Advance past 3*PTO: `overflowed_close` must fire and drain the driver.
    rt_inner.advance(Duration::from_secs(5));
    rt_inner.poll_all();
    assert!(
        driver_is_disposed(&conn_driver),
        "saturated connection's Timer::Close must drain deterministically"
    );
    drop(client_conn);
    rt_inner.poll_all();

    // Endpoint must now be idle and re-anchor cleanly for a fresh connection.
    let mut idle = std::pin::pin!(client_ep.wait_idle());
    assert!(
        idle.as_mut().poll(&mut cx).is_ready(),
        "endpoint must reach idle once saturated connection drains"
    );
    let next_connecting = client_ep.connect(server_addr, "localhost").unwrap();
    rt_inner.poll_all();
    drop(next_connecting);
    rt_inner.poll_all();
}

#[test]
fn blocked_tx_with_max_pto_backoff_does_not_livelock_or_flood_loss_probes() {
    let (mut client_cfg, mut server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(None);
    transport.initial_rtt(Duration::from_millis(1));
    let transport = Arc::new(transport);
    client_cfg.transport_config(Arc::clone(&transport));
    server_cfg.transport_config(transport);

    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43501).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43543).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([105u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([107u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Send an ACK-eliciting stream frame and drop it on the floor so an
    // unacked packet stays in flight while we block outbound UDP sends.
    let mut open_uni = std::pin::pin!(client_conn.open_uni());
    let mut uni = match open_uni.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(s)) => s,
        other => panic!("expected open_uni Ready(Ok), got {other:?}"),
    };
    {
        let mut write_fut = std::pin::pin!(uni.write_all(b"unacked-probe-payload"));
        assert!(matches!(
            write_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    rt_inner.poll_all();
    let _dropped_pkts = client_sock.take_tx();

    // Now block outbound TX and queue a second write so `drive_transmits` hits
    // `PollTxOutcome::Blocked`, then jump past max PTO backoff (`pto * 2^16`).
    client_sock.tx_blocked.store(true, Ordering::Release);
    {
        let mut write2 = std::pin::pin!(uni.write_all(b"blocked-send"));
        let _ = write2.as_mut().poll(&mut cx);
    }
    rt_inner.poll_all();

    rt_inner.advance(Duration::from_secs(7200));

    // Poll the connection driver (task 1) directly with a `FlagWaker`: it must
    // fire `handle_timeout` once and park on the blocked socket waker with
    // ZERO self-wakes instead of livelocking at 100% CPU.
    let wakes = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut wake_cx = Context::from_waker(&waker);
    let mut conn_task = rt_inner.tasks.lock()[1]
        .take()
        .expect("connection driver task");
    let poll = conn_task.as_mut().poll(&mut wake_cx);
    assert!(poll.is_pending(), "blocked connection driver must park");
    assert!(
        !wakes.0.load(Ordering::Acquire),
        "blocked TX with stuck Timer::LossDetection must not self-wake or spin"
    );
    rt_inner.tasks.lock()[1] = Some(conn_task);

    // Unblock TX and verify clean close/teardown still works.
    client_sock.tx_blocked.store(false, Ordering::Release);
    client_sock.tx_waker.wake();
    let conn_driver = client_conn.driver().clone();
    drop(uni);
    client_conn.close(0u32.into(), b"done");
    rt_inner.poll_all();
    rt_inner.advance(Duration::from_secs(5));
    rt_inner.poll_all();
    assert!(driver_is_disposed(&conn_driver));
}

#[test]
fn blocked_tx_with_stuck_pto_still_fires_idle_timeout() {
    let (mut client_cfg, mut server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.initial_rtt(Duration::from_millis(10));
    let transport = Arc::new(transport);
    client_cfg.transport_config(Arc::clone(&transport));
    server_cfg.transport_config(transport);

    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43551).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43593).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([111u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([113u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };
    let conn_driver = client_conn.driver().clone();

    // Send an ACK-eliciting stream packet and drop it, then block outbound TX.
    let mut open_uni = std::pin::pin!(client_conn.open_uni());
    let mut uni = match open_uni.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(s)) => s,
        other => panic!("expected open_uni Ready(Ok), got {other:?}"),
    };
    {
        let mut write_fut = std::pin::pin!(uni.write_all(b"unacked-idle-check"));
        assert!(matches!(
            write_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    rt_inner.poll_all();
    let _dropped = client_sock.take_tx();

    client_sock.tx_blocked.store(true, Ordering::Release);
    {
        let mut write2 = std::pin::pin!(uni.write_all(b"blocked-idle-check"));
        let _ = write2.as_mut().poll(&mut cx);
    }
    rt_inner.poll_all();

    // Advance 1s (past PTO so `Timer::LossDetection <= now` masks `Timer::Idle`
    // in `quinn-proto::poll_timeout()`), and verify the driver parks cleanly
    // with ZERO self-wakes while keeping a backed-off watchdog timer armed.
    rt_inner.advance(Duration::from_secs(1));
    let wakes = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut wake_cx = Context::from_waker(&waker);
    let mut conn_task = rt_inner.tasks.lock()[1]
        .take()
        .expect("connection driver task");
    assert!(conn_task.as_mut().poll(&mut wake_cx).is_pending());
    assert!(
        !wakes.0.load(Ordering::Acquire),
        "blocked TX with stuck PTO must park cleanly via backed-off timer without self-waking"
    );

    // An unrelated wakeup at +50ms must keep parking AND must not push out the
    // already-armed +100ms watchdog deadline.
    rt_inner.advance(Duration::from_millis(50));
    assert!(
        !wakes.0.load(Ordering::Acquire),
        "100ms backed-off watchdog must not fire early at 50ms"
    );
    assert!(conn_task.as_mut().poll(&mut wake_cx).is_pending());
    assert!(!wakes.0.load(Ordering::Acquire));

    // Reaching +100ms must wake the driver via its armed timer on a wake-driven
    // executor (proving we do not rely on blind polling).
    rt_inner.advance(Duration::from_millis(50));
    assert!(
        wakes.0.swap(false, Ordering::AcqRel),
        "100ms backed-off watchdog must wake the connection driver without pushing its deadline"
    );
    assert!(conn_task.as_mut().poll(&mut wake_cx).is_pending());
    assert!(!wakes.0.load(Ordering::Acquire));

    // Advance past the 30s idle timeout while TX stays blocked: the armed
    // watchdog timer must wake `conn_task` directly, and polling `conn_task`
    // once must fire `Timer::Idle` and dispose the connection promptly.
    rt_inner.advance(Duration::from_secs(35));
    assert!(
        wakes.0.swap(false, Ordering::AcqRel),
        "backed-off watchdog must wake the driver once time passes Timer::Idle"
    );
    assert!(
        conn_task.as_mut().poll(&mut wake_cx).is_ready(),
        "woken connection driver must fire Timer::Idle and exit cleanly"
    );
    assert!(
        matches!(client_conn.close_reason(), Some(ConnectionError::TimedOut)),
        "RFC 9000 idle timeout must still fire while TX is blocked, got {:?}",
        client_conn.close_reason()
    );
    assert!(driver_is_disposed(&conn_driver));
    drop(uni);
}

#[test]
fn local_close_at_mono_time_max_while_tx_blocked_yields_once_then_drains() {
    let (client_cfg, _server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    *rt_inner.now.lock() = MonoTime::MAX;
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43571).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43573).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([115u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let connecting = client_ep.connect(server_addr, "localhost").unwrap();
    let conn_driver = connecting.driver().clone();
    // Drain initial handshake TX, then block outbound TX before triggering a
    // local close at `MonoTime::MAX`.
    rt_inner.poll_all();
    let _initial = client_sock.take_tx();
    client_sock.tx_blocked.store(true, Ordering::Release);

    let mut conn_task = rt_inner.tasks.lock()[1]
        .take()
        .expect("connection driver task");
    drop(connecting);

    // Poll 1: queues and submits `CONNECTION_CLOSE` into blocked TX, latches
    // `overflowed_close` at `MonoTime::MAX`, and yields once (`YieldOnce`)
    // instead of aborting the in-flight send synchronously inside Poll 1.
    let wakes = Arc::new(FlagWaker::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut wake_cx = Context::from_waker(&waker);
    assert!(
        conn_task.as_mut().poll(&mut wake_cx).is_pending(),
        "blocked TX close at MonoTime::MAX must yield once instead of aborting TX in the same poll"
    );
    assert!(
        wakes.0.swap(false, Ordering::AcqRel),
        "TimerAction::YieldOnce must schedule a wakeup so a permanently wedged socket still drains"
    );
    assert!(!driver_is_disposed(&conn_driver));

    // Poll 2: `step_protocol` fires the latched `overflowed_close` and drains
    // cleanly even if the blocked socket never becomes writable.
    assert!(
        conn_task.as_mut().poll(&mut wake_cx).is_ready(),
        "second poll after YieldOnce must drain the closed connection at MonoTime::MAX"
    );
    assert!(driver_is_disposed(&conn_driver));
}

#[test]
fn idle_endpoint_reanchor_resets_stateless_reset_rate_limiter() {
    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43601).into();
    let peer_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43643).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut ep_cfg = EndpointConfig::default();
    ep_cfg.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::default()));
    let client_ep = QuicEndpoint::new_with_rng_seed(
        ep_cfg,
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([109u8; 32]),
    );

    // An unrecognized short-header packet (>= 43 bytes so `quinn-proto` can
    // emit a smaller RFC 9000 §10.3 stateless reset).
    let make_unknown_short_packet = || {
        let mut pkt = vec![0x40u8; 64];
        pkt[1..9].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4]);
        pkt
    };

    // Anchor at `t = 0`, then jump to just below reanchor threshold and trigger
    // a stateless reset so `Endpoint::last_stateless_reset` sits far in the
    // future of `bridge.base`.
    let probe_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
    let quarter_span = probe_bridge.max_delta() / 4;
    client_sock.push_rx(peer_addr, make_unknown_short_packet(), None);
    rt_inner.poll_all();
    let first_tx = client_sock.take_tx();
    assert!(
        !first_tx.is_empty(),
        "initial unknown short packet should emit a stateless reset"
    );

    rt_inner.advance(quarter_span);
    client_sock.push_rx(peer_addr, make_unknown_short_packet(), None);
    rt_inner.poll_all();
    let second_tx = client_sock.take_tx();
    assert!(
        !second_tx.is_empty(),
        "stateless reset at quarter_span should succeed and advance last_stateless_reset"
    );

    // Now advance past the reanchor threshold while the endpoint is idle:
    // `EndpointInner::quinn_now` re-anchors `bridge` AND reconstructs the
    // `quinn_proto::Endpoint` with the same `Arc<EndpointConfig>`, so stateless
    // resets are NOT suppressed by the stale future `last_stateless_reset` and
    // preserve the exact RFC 9000 §10.3 reset token derived from `reset_key`.
    rt_inner.advance(probe_bridge.max_delta());
    client_sock.push_rx(peer_addr, make_unknown_short_packet(), None);
    rt_inner.poll_all();
    let third_tx = client_sock.take_tx();
    assert!(
        !third_tx.is_empty(),
        "re-anchored idle endpoint must still emit stateless resets"
    );
    let first_token = &first_tx[0].1[first_tx[0].1.len() - 16..];
    let third_token = &third_tx[0].1[third_tx[0].1.len() - 16..];
    assert_eq!(
        first_token, third_token,
        "re-anchoring must preserve EndpointConfig::reset_key for stateless reset tokens"
    );

    drop(client_ep);
}

#[test]
fn manual_quic_handshake_succeeds_from_far_future_mono_time_origin() {
    let (client_cfg, server_cfg) = make_tls_pair();
    let rt_inner = ManualQuicRuntime::new();
    // Advance virtual clock by 500 years before creating the endpoint so
    // `EndpointInner` anchors `QuinnInstantBridge` at a far-future `MonoTime`.
    rt_inner.advance(Duration::from_secs(500 * 365 * 86_400));
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43101).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43143).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([91u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    // Anchor a separate server bridge at the same far-future starting point.
    let server_bridge = QuinnInstantBridge::new(*rt_inner.now.lock());
    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([93u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let mut buf = Vec::new();
    let client_conn = loop {
        for _ in 0..16 {
            rt_inner.poll_all();
            let now = server_bridge.to_quinn(*rt_inner.now.lock());
            let mut moved = false;
            while let Some((_dst, pkt, ecn)) = client_sock.pop_tx() {
                moved = true;
                buf.clear();
                let proto_ecn = super::udp::ecn_to_proto(ecn);
                match server_ep.handle(
                    now,
                    client_sock.local,
                    Some(server_addr.ip()),
                    proto_ecn,
                    BytesMut::from(pkt.as_slice()),
                    &mut buf,
                ) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        buf.clear();
                        let (ch, conn) = server_ep.accept(incoming, now, &mut buf, None).unwrap();
                        if !buf.is_empty() {
                            client_sock.push_rx(server_addr, buf.clone(), None);
                        }
                        server_conn = Some((ch, conn));
                    }
                    Some(DatagramEvent::ConnectionEvent(_ch, ev)) => {
                        if let Some((_, conn)) = server_conn.as_mut() {
                            conn.handle_event(ev);
                        }
                    }
                    Some(DatagramEvent::Response(tx)) => {
                        client_sock.push_rx(
                            server_addr,
                            buf[..tx.size].to_vec(),
                            super::udp::ecn_from_proto(tx.ecn),
                        );
                    }
                    None => {}
                }
            }
            if let Some((ch, conn)) = server_conn.as_mut() {
                while let Some(ep_ev) = conn.poll_endpoint_events() {
                    if let Some(ev) = server_ep.handle_event(*ch, ep_ev) {
                        conn.handle_event(ev);
                    }
                }
                while let Some(_ev) = conn.poll() {}
                loop {
                    buf.clear();
                    let Some(tx) = conn.poll_transmit(now, 1, &mut buf) else {
                        break;
                    };
                    moved = true;
                    client_sock.push_rx(
                        server_addr,
                        buf[..tx.size].to_vec(),
                        super::udp::ecn_from_proto(tx.ecn),
                    );
                }
            }
            if !moved {
                break;
            }
        }
        rt_inner.poll_all();
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };
    assert!(client_conn.close_reason().is_none());
}

#[test]
fn deterministic_0rtt_accept_and_reject_stream_id_reuse_and_waiter_wakeup() {
    crate::tls::install_default_crypto_provider();
    let cert = aioduct_test_server::tls::generate_self_signed(&["localhost"]);
    let provider = crate::tls::crypto_provider();

    let make_server_cfg = |max_early_data_size: u32| {
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        server_tls.max_early_data_size = max_early_data_size;
        let quic_server =
            quinn_proto::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut cfg = ServerConfig::with_crypto(Arc::new(quic_server));
        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.stream_receive_window(VarInt::from_u32(4096));
        // Cap concurrent streams to 1 so Conn 3 exhausts 0-RTT stream credit
        // after opening one bi and one uni stream, exercising `Event::Connected`
        // waking parked `open_bi_waiters` and `open_uni_waiters`.
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1));
        cfg.transport_config(Arc::new(transport));
        cfg
    };

    let shared_session_store: Arc<dyn rustls::client::ClientSessionStore> =
        Arc::new(rustls::client::ClientSessionMemoryCache::new(32));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).unwrap();
    let mut base_client_tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    base_client_tls.alpn_protocols = vec![b"h3".to_vec()];
    base_client_tls.resumption =
        rustls::client::Resumption::store(Arc::clone(&shared_session_store));
    let make_client_cfg = |enable_early_data: bool| {
        let mut client_tls = base_client_tls.clone();
        client_tls.enable_early_data = enable_early_data;
        let quic_client =
            quinn_proto::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut cfg = ClientConfig::new(Arc::new(quic_client));
        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.stream_receive_window(VarInt::from_u32(4096));
        // Cap concurrent streams to 1 so Conn 3 exhausts 0-RTT stream credit
        // after opening one bi and one uni stream, exercising `Event::Connected`
        // waking parked `open_bi_waiters` and `open_uni_waiters`.
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
        transport.max_concurrent_uni_streams(VarInt::from_u32(1));
        cfg.transport_config(Arc::new(transport));
        cfg
    };

    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));
    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43201).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43243).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([71u8; 32]),
    );
    client_ep.set_default_client_config(make_client_cfg(false));

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(make_server_cfg(u32::MAX))),
        false,
        Some([73u8; 32]),
    );
    let mut server_conn = None;
    let mut cx = Context::from_waker(Waker::noop());

    // 1. Connection 1 completes at 1-RTT and receives a 0-RTT-capable NewSessionTicket.
    {
        let mut connecting = std::pin::pin!(
            client_ep
                .connect_with(make_client_cfg(false), server_addr, "localhost")
                .unwrap()
        );
        let conn1 = loop {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
                break res.unwrap();
            }
            rt_inner.advance(Duration::from_millis(5));
        };
        assert!(conn1.is_connected());
        // Pump a few rounds so the server's post-handshake NewSessionTicket is delivered.
        for _ in 0..8 {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            rt_inner.advance(Duration::from_millis(5));
        }
        conn1.close(VarInt::from_u32(0), b"warmed");
        drop(conn1);
        for _ in 0..4 {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            rt_inner.advance(Duration::from_millis(5));
        }
        server_conn = None;
    }

    // 2. Connection 2 enters 0-RTT and is accepted by the server.
    {
        let connecting = client_ep
            .connect_with(make_client_cfg(true), server_addr, "localhost")
            .unwrap();
        let (conn2, accepted2) = connecting
            .into_0rtt()
            .expect("warmed TLS 1.3 ticket must enable 0-RTT");
        assert!(!conn2.is_connected());

        let (mut send0, recv0) = match std::pin::pin!(conn2.open_bi()).poll(&mut cx) {
            Poll::Ready(Ok(pair)) => pair,
            other => panic!("expected immediate 0-RTT bi stream, got {other:?}"),
        };
        assert!(send0.is_0rtt());
        assert!(recv0.is_0rtt());
        assert_eq!(send0.id(), quinn_proto::StreamId::from(VarInt::from_u32(0)));

        assert_eq!(
            Pin::new(&mut send0).poll_write(&mut cx, b"early-hello"),
            Poll::Ready(Ok(11))
        );
        send0.finish().unwrap();

        let mut accepted2 = std::pin::pin!(accepted2);
        let accepted = loop {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            if let Poll::Ready(res) = accepted2.as_mut().poll(&mut cx) {
                break res.unwrap();
            }
            rt_inner.advance(Duration::from_millis(5));
        };
        assert!(
            accepted,
            "server with max_early_data_size=u32::MAX must accept 0-RTT"
        );
        assert!(conn2.is_connected());
        let (_, sconn) = server_conn.as_mut().unwrap();
        assert!(sconn.has_0rtt());
        let sid = sconn
            .streams()
            .accept(quinn_proto::Dir::Bi)
            .expect("server must observe 0-RTT stream 0");
        let mut received = Vec::new();
        {
            let mut recv = sconn.recv_stream(sid);
            let mut chunks = recv.read(true).unwrap();
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                received.extend_from_slice(&chunk.bytes);
            }
        }
        assert_eq!(received, b"early-hello");
        drop((send0, recv0));
        conn2.close(VarInt::from_u32(0), b"done-accept");
        drop(conn2);
        for _ in 0..4 {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            rt_inner.advance(Duration::from_millis(5));
        }
        server_conn = None;
    }

    // 3. Server rejects 0-RTT (max_early_data_size = 0): parked 0-RTT waiters wake
    //    with ZeroRttRejected, and dropping old rejected 0-RTT StreamId(0)/StreamId(2)
    //    AFTER opening recycled 1-RTT StreamId(0)/StreamId(2) must be a no-op!
    server_ep.set_server_config(Some(Arc::new(make_server_cfg(0))));
    {
        let connecting = client_ep
            .connect_with(make_client_cfg(true), server_addr, "localhost")
            .unwrap();
        let (conn3, accepted3) = connecting
            .into_0rtt()
            .expect("second ticket must enable 0-RTT attempt");

        let (mut old_send0, mut old_recv0) = match std::pin::pin!(conn3.open_bi()).poll(&mut cx) {
            Poll::Ready(Ok(pair)) => pair,
            other => panic!("expected immediate 0-RTT bi stream, got {other:?}"),
        };
        let mut old_uni2 = match std::pin::pin!(conn3.open_uni()).poll(&mut cx) {
            Poll::Ready(Ok(s)) => s,
            other => panic!("expected immediate 0-RTT uni stream, got {other:?}"),
        };
        assert!(old_send0.is_0rtt() && old_recv0.is_0rtt() && old_uni2.is_0rtt());
        assert_eq!(
            old_send0.id(),
            quinn_proto::StreamId::from(VarInt::from_u32(0))
        );
        assert_eq!(
            old_uni2.id(),
            quinn_proto::StreamId::from(VarInt::from_u32(2))
        );
        assert_eq!(
            Pin::new(&mut old_send0).poll_write(&mut cx, b"discarded-0rtt"),
            Poll::Ready(Ok(14))
        );
        assert_eq!(
            Pin::new(&mut old_uni2).poll_write(&mut cx, &[0x00, 0x04, 0x00]),
            Poll::Ready(Ok(3))
        );

        // Park BOTH a `recv.poll_read_chunk` waiter and a `send.stopped()` waiter on
        // the 0-RTT stream before rejection arrives.
        let recv_flag = Arc::new(FlagWaker::default());
        let recv_waker = Waker::from(Arc::clone(&recv_flag));
        let mut recv_cx = Context::from_waker(&recv_waker);
        assert!(
            Pin::new(&mut old_recv0)
                .poll_read_chunk(&mut recv_cx, 1024)
                .is_pending()
        );

        let stop_flag = Arc::new(FlagWaker::default());
        let stop_waker = Waker::from(Arc::clone(&stop_flag));
        let mut stop_cx = Context::from_waker(&stop_waker);
        let mut old_stopped = std::pin::pin!(old_send0.stopped());
        assert!(old_stopped.as_mut().poll(&mut stop_cx).is_pending());

        // Park BOTH `open_bi()` and `open_uni()` while 0-RTT stream credit is
        // exhausted (limit = 1). `Event::Connected` must wake both waiters when
        // 1-RTT resets stream counters without emitting `StreamEvent::Available`.
        let open_bi_flag = Arc::new(FlagWaker::default());
        let open_bi_waker = Waker::from(Arc::clone(&open_bi_flag));
        let mut open_bi_cx = Context::from_waker(&open_bi_waker);
        let mut parked_open_bi = std::pin::pin!(conn3.open_bi());
        assert!(parked_open_bi.as_mut().poll(&mut open_bi_cx).is_pending());

        let open_uni_flag = Arc::new(FlagWaker::default());
        let open_uni_waker = Waker::from(Arc::clone(&open_uni_flag));
        let mut open_uni_cx = Context::from_waker(&open_uni_waker);
        let mut parked_open_uni = std::pin::pin!(conn3.open_uni());
        assert!(parked_open_uni.as_mut().poll(&mut open_uni_cx).is_pending());

        let mut accepted3 = std::pin::pin!(accepted3);
        let accepted = loop {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            if let Poll::Ready(res) = accepted3.as_mut().poll(&mut cx) {
                break res.unwrap();
            }
            rt_inner.advance(Duration::from_millis(5));
        };
        assert!(
            !accepted,
            "server with max_early_data_size=0 must reject 0-RTT"
        );
        assert!(conn3.is_connected());
        assert!(
            recv_flag.0.load(Ordering::Acquire),
            "0-RTT rejection must wake parked recv_readable waiter"
        );
        assert!(
            stop_flag.0.load(Ordering::Acquire),
            "0-RTT rejection must wake parked send_stopped waiter"
        );
        assert!(
            open_bi_flag.0.load(Ordering::Acquire),
            "Event::Connected must wake parked open_bi waiter"
        );
        assert!(
            open_uni_flag.0.load(Ordering::Acquire),
            "Event::Connected must wake parked open_uni waiter"
        );
        assert!(matches!(
            Pin::new(&mut old_recv0).poll_read_chunk(&mut cx, 1024),
            Poll::Ready(Err(ReadRejection::ZeroRttRejected))
        ));
        assert!(matches!(
            old_stopped.as_mut().poll(&mut cx),
            Poll::Ready(Err(super::StoppedRejection::ZeroRttRejected))
        ));
        assert!(matches!(
            Pin::new(&mut old_send0).poll_write(&mut cx, b"more"),
            Poll::Ready(Err(WriteRejection::ZeroRttRejected))
        ));

        // Complete the woken parked `open_bi()` and `open_uni()` futures into
        // recycled 1-RTT StreamId(0) and StreamId(2) BEFORE dropping/resetting
        // the old rejected 0-RTT handles that share those exact numeric IDs!
        let (mut new_send0, mut new_recv0) = match parked_open_bi.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(pair)) => pair,
            other => panic!("expected recycled 1-RTT bi stream 0, got {other:?}"),
        };
        let mut new_uni2 = match parked_open_uni.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(s)) => s,
            other => panic!("expected recycled 1-RTT uni stream 2, got {other:?}"),
        };
        assert!(!new_send0.is_0rtt() && !new_recv0.is_0rtt() && !new_uni2.is_0rtt());
        assert_eq!(new_send0.id(), old_send0.id());
        assert_eq!(new_uni2.id(), old_uni2.id());

        // Explicitly reset, stop, and drop the OLD rejected 0-RTT handles.
        let _ = old_send0.reset(VarInt::from_u32(0x10c));
        let _ = old_recv0.stop(VarInt::from_u32(0x10c));
        let _ = old_uni2.reset(VarInt::from_u32(0x10c));
        drop((old_stopped, old_send0, old_recv0, old_uni2));

        // Recycled 1-RTT StreamId(0) and StreamId(2) must still work cleanly!
        assert_eq!(
            Pin::new(&mut new_uni2).poll_write(&mut cx, &[0x00, 0x04, 0x00]),
            Poll::Ready(Ok(3))
        );
        assert_eq!(
            Pin::new(&mut new_send0).poll_write(&mut cx, b"1rtt-retry-ok"),
            Poll::Ready(Ok(13))
        );
        new_send0.finish().unwrap();

        for _ in 0..8 {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            rt_inner.advance(Duration::from_millis(5));
        }

        let (_, sconn) = server_conn.as_mut().unwrap();
        assert!(!sconn.has_0rtt());
        let sid_bi = sconn
            .streams()
            .accept(quinn_proto::Dir::Bi)
            .expect("server must receive recycled 1-RTT bi stream 0");
        assert_eq!(sid_bi, new_send0.id());
        let mut bi_data = Vec::new();
        {
            let mut recv = sconn.recv_stream(sid_bi);
            let mut chunks = recv.read(true).unwrap();
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                bi_data.extend_from_slice(&chunk.bytes);
            }
        }
        assert_eq!(bi_data, b"1rtt-retry-ok");
        sconn.send_stream(sid_bi).write(b"1rtt-reply").unwrap();
        sconn.send_stream(sid_bi).finish().unwrap();

        let sid_uni = sconn
            .streams()
            .accept(quinn_proto::Dir::Uni)
            .expect("server must receive recycled 1-RTT uni stream 2");
        assert_eq!(sid_uni, new_uni2.id());

        for _ in 0..8 {
            pump_client_and_proto_server(
                &rt_inner,
                &client_sock,
                server_addr,
                &mut server_ep,
                &mut server_conn,
            );
            rt_inner.advance(Duration::from_millis(5));
        }
        let reply = match Pin::new(&mut new_recv0).poll_read_chunk(&mut cx, 1024) {
            Poll::Ready(Ok(Some(chunk))) => chunk.bytes,
            other => panic!("expected 1-RTT reply on recycled stream 0, got {other:?}"),
        };
        assert_eq!(&reply[..], b"1rtt-reply");
        drop((new_send0, new_recv0, new_uni2, conn3));
    }
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
fn runtime_poll_quic_with_clock_rejects_mismatched_runtime_in_debug() {
    use crate::clock::MonoClock;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    let mismatched = MonoClock::for_runtime::<FakeLocalRuntime>();
    let _ = super::RuntimePollQuic::<FakeRuntime>::with_clock(mismatched);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
fn runtime_local_quic_with_clock_rejects_mismatched_runtime_in_debug() {
    use crate::clock::MonoClock;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};

    let mismatched = MonoClock::for_runtime::<FakeRuntime>();
    let _ = super::RuntimeLocalQuic::<FakeLocalRuntime>::with_clock(mismatched);
}

#[test]
fn poll_driver_defers_attached_pool_retirement_until_tx_flush_completes() {
    use crate::runtime::task_group::TaskGroup;

    let (mut client_cfg, mut server_cfg) = make_tls_pair();
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    let mut cubic = quinn_proto::congestion::CubicConfig::default();
    cubic.initial_window(128 * 1024);
    transport.congestion_controller_factory(Arc::new(cubic));
    let transport = Arc::new(transport);
    client_cfg.transport_config(Arc::clone(&transport));
    server_cfg.transport_config(transport);

    let rt_inner = ManualQuicRuntime::new();
    let rt: Arc<dyn QuicRuntime> = Arc::new(ArcManualRuntime(Arc::clone(&rt_inner)));

    let client_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43601).into();
    let server_addr: SocketAddr = (IpAddr::V4(Ipv4Addr::LOCALHOST), 43643).into();
    let client_sock = VirtualUdpSocket::new(client_addr);

    let mut client_ep = QuicEndpoint::new_with_rng_seed(
        EndpointConfig::default(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        rt,
        Some([121u8; 32]),
    );
    client_ep.set_default_client_config(client_cfg);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        Some([123u8; 32]),
    );
    let mut server_conn = None;

    let mut connecting = std::pin::pin!(client_ep.connect(server_addr, "localhost").unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let client_conn = loop {
        pump_client_and_proto_server(
            &rt_inner,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
        );
        if let Poll::Ready(res) = connecting.as_mut().poll(&mut cx) {
            break res.unwrap();
        }
        rt_inner.advance(Duration::from_millis(5));
    };

    // Open a bidirectional stream and send headers-like bytes so the server
    // observes the stream before the client resets and retires.
    let mut open_bi = std::pin::pin!(client_conn.open_bi());
    let (mut send, _recv) = match open_bi.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(pair)) => pair,
        other => panic!("expected open_bi Ready(Ok), got {other:?}"),
    };
    {
        let mut write_fut = std::pin::pin!(send.write_all(b"connect-head"));
        assert!(matches!(
            write_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    pump_client_and_proto_server(
        &rt_inner,
        &client_sock,
        server_addr,
        &mut server_ep,
        &mut server_conn,
    );
    let server_stream = server_conn
        .as_mut()
        .and_then(|(_, sc)| sc.streams().accept(quinn_proto::Dir::Bi))
        .expect("server must accept bi stream");

    // Verify attached retirement is deferred while the atomic TX-flush flag is
    // held (matching an in-progress burst or completion-I/O send).
    let group = TaskGroup::default();
    let attached_dropped = Arc::new(AtomicBool::new(false));
    let dropped_flag = Arc::clone(&attached_dropped);
    let close_conn = client_conn.clone();
    let flush_conn = client_conn.clone();
    let task = group
        .track_with_retirement_deferral(
            move || {
                struct CloseOnDrop {
                    conn: super::QuicConnection,
                    dropped: Arc<AtomicBool>,
                }
                impl Drop for CloseOnDrop {
                    fn drop(&mut self) {
                        self.dropped.store(true, Ordering::Release);
                        self.conn.close(VarInt::from_u32(0x100), b"H3 driver ended");
                    }
                }
                let guard = CloseOnDrop {
                    conn: close_conn,
                    dropped: dropped_flag,
                };
                async move {
                    let _guard = guard;
                    std::future::pending::<()>().await;
                }
            },
            move || flush_conn.tx_flush_in_progress(),
        )
        .expect("task group must accept supervisor task");
    client_conn.attach_driver_task(Box::pin(task));
    rt_inner.poll_all();
    assert!(!attached_dropped.load(Ordering::Acquire));

    // Queue a real multi-datagram burst (> MAX_TRANSMIT_DATAGRAMS = 20) on a
    // sibling stream alongside RESET_STREAM (0x10c = H3_REQUEST_CANCELLED) on
    // the target stream, then retire the group before polling the driver.
    let mut open_burst = std::pin::pin!(client_conn.open_bi());
    let (mut burst_send, _burst_recv) = match open_burst.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(pair)) => pair,
        other => panic!("expected sibling open_bi Ready(Ok), got {other:?}"),
    };
    let burst = vec![0x33u8; 64 * 1024];
    let _ = Pin::new(&mut burst_send).poll_write(&mut cx, &burst);
    send.reset(VarInt::from_u32(0x10c));
    assert!(
        client_conn.tx_flush_in_progress(),
        "queued local RESET_STREAM (needs_drive) must keep tx_flush_in_progress true"
    );
    group.retire();

    // First single poll of the connection task (index 1) hits the per-poll
    // datagram budget (`more_possible: true`, `tx_flush_in_progress == true`)
    // and polls the attached GroupTask; retirement MUST stay deferred so the
    // connection does not close before the burst + RESET_STREAM flush.
    let mut conn_task = rt_inner.tasks.lock()[1]
        .take()
        .expect("connection driver task");
    assert!(conn_task.as_mut().poll(&mut cx).is_pending());
    rt_inner.tasks.lock()[1] = Some(conn_task);
    assert!(
        !attached_dropped.load(Ordering::Acquire),
        "pool retirement must stay deferred while PollConnectionDriver is flushing a TX burst"
    );
    assert!(
        client_conn.close_reason().is_none(),
        "connection must not close while PollConnectionDriver is flushing a TX burst"
    );

    // Flush the remaining datagrams and deliver them to the server.
    pump_client_and_proto_server(
        &rt_inner,
        &client_sock,
        server_addr,
        &mut server_ep,
        &mut server_conn,
    );
    let mut drained = std::pin::pin!(group.drained());
    // Trigger one more driver poll if needed so the cleared guard drops the task.
    client_conn.shared().notify_driver_waker();
    rt_inner.poll_all();
    assert!(
        drained.as_mut().poll(&mut cx).is_ready(),
        "deferred pool retirement must drain after TX flush completes"
    );
    assert!(attached_dropped.load(Ordering::Acquire));

    // Server must observe RESET_STREAM(0x10c), not just CONNECTION_CLOSE(0x100).
    let (_, sc) = server_conn.as_mut().expect("server connection");
    let mut got_reset = None;
    loop {
        match sc.recv_stream(server_stream).read(true) {
            Ok(mut chunks) => match chunks.next(1024) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(quinn_proto::ReadError::Reset(code)) => {
                    got_reset = Some(code);
                    break;
                }
                Err(other) => panic!("unexpected server read error: {other:?}"),
            },
            Err(other) => panic!("unexpected server readable error: {other:?}"),
        }
    }
    assert_eq!(
        got_reset,
        Some(VarInt::from_u32(0x10c)),
        "server must observe H3_REQUEST_CANCELLED reset before H3 driver ended close"
    );

    // Calling close() overrides needs_drive so tx_flush_in_progress() clears.
    client_conn.close(VarInt::from_u32(0x100), b"done");
    assert!(
        !client_conn.tx_flush_in_progress(),
        "pending local close must not keep tx_flush_in_progress true"
    );
}
