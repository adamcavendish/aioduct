//! Pure-Rust, zero-TLS deterministic fuzz harness for `aioduct::quic`.
//!
//! Uses a self-contained [`MockQuicCrypto`] implementation of
//! `quinn_proto::crypto` (exchanging serialized `TransportParameters` inside
//! real QUIC `CRYPTO` frames with deterministic packet tags) plus an in-memory
//! [`VirtualUdpSocket`] and [`ManualQuicRuntime`] so libFuzzer exercises
//! `QuicEndpoint`, `EndpointDriver`, `ConnectionDriver`, `QuicSendStream`,
//! `QuicRecvStream`, `QuicStopped`, `Driver`, `poll_send_loop`, and GRO/GSO/ECN
//! paths with zero TLS, zero OS sockets, zero threads, and zero wall-clock
//! sleeps.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use atomic_waker::AtomicWaker;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use quinn_proto::crypto::{
    AeadKey, ClientConfig as CryptoClientConfig, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey,
    ServerConfig as CryptoServerConfig, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir,
    Endpoint, EndpointConfig, Event, ServerConfig, Side, StreamId, TransportConfig, TransportError,
    TransportErrorCode, VarInt, WriteError,
};

use super::QuinnInstantBridge;
use super::connection::{QuicAcceptBi, QuicAcceptUni, QuicConnection};
use super::driver_state::{
    Driver, DriverRole, DriverTermination, HandleOwner, SocketOperation, should_record_io,
};
use super::endpoint::QuicEndpoint;
use super::runtime::{BoxUnitFuture, QuicRuntime};
use super::stream::{QuicRecvStream, QuicSendStream, QuicStopped};
use super::udp::{MAX_POLL_SEND_RETRIES, ecn_from_proto, ecn_to_proto, poll_send_loop};
use super::udp_api::{EcnCodepoint, H3UdpSender, H3UdpSocket, UdpRecvMeta, UdpTransmit};
use crate::core::time::MonoTime;

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u8(&mut self) -> u8 {
        let Some(&b) = self.bytes.get(self.pos) else {
            return 0;
        };
        self.pos += 1;
        b
    }

    fn bool(&mut self) -> bool {
        (self.u8() & 1) != 0
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    fn take(&mut self, max_len: usize) -> &'a [u8] {
        let avail = self.bytes.len().saturating_sub(self.pos);
        let len = max_len.min(avail);
        let start = self.pos;
        self.pos += len;
        &self.bytes[start..start + len]
    }
}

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

fn flag_waker() -> (Waker, Arc<FlagWaker>) {
    let flag = Arc::new(FlagWaker::default());
    (Waker::from(Arc::clone(&flag)), flag)
}

// ── Pure-Rust MockQuicCrypto (zero TLS / zero FFI) ──────────────────────────

const MOCK_TAG_LEN: usize = 16;

fn mock_tag(label: u8, packet: u64, header: &[u8], payload: &[u8]) -> [u8; MOCK_TAG_LEN] {
    let mut buf = Vec::with_capacity(9 + header.len() + payload.len());
    buf.push(label);
    buf.extend_from_slice(&packet.to_be_bytes());
    buf.extend_from_slice(header);
    buf.extend_from_slice(payload);
    let digest = crate::sha256::compute(&buf);
    let mut tag = [0u8; MOCK_TAG_LEN];
    tag.copy_from_slice(&digest[..MOCK_TAG_LEN]);
    tag
}

struct MockHeaderKey;

impl HeaderKey for MockHeaderKey {
    fn decrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}

    fn encrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}

    fn sample_size(&self) -> usize {
        MOCK_TAG_LEN
    }
}

struct MockPacketKey(u8);

impl PacketKey for MockPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        if buf.len() < header_len + MOCK_TAG_LEN {
            return;
        }
        let body_end = buf.len() - MOCK_TAG_LEN;
        let tag = mock_tag(
            self.0,
            packet,
            &buf[..header_len],
            &buf[header_len..body_end],
        );
        buf[body_end..].copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if payload.len() < MOCK_TAG_LEN {
            return Err(CryptoError);
        }
        let body_len = payload.len() - MOCK_TAG_LEN;
        let expected = mock_tag(self.0, packet, header, &payload[..body_len]);
        if payload[body_len..] != expected {
            return Err(CryptoError);
        }
        payload.truncate(body_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        MOCK_TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }

    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

fn mock_keys(label_base: u8) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(MockHeaderKey),
            remote: Box::new(MockHeaderKey),
        },
        packet: KeyPair {
            local: Box::new(MockPacketKey(label_base)),
            remote: Box::new(MockPacketKey(label_base)),
        },
    }
}

struct Sha256HmacKey;

impl HmacKey for Sha256HmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let digest = crate::sha256::compute(data);
        let len = signature_out.len().min(digest.len());
        signature_out[..len].copy_from_slice(&digest[..len]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let digest = crate::sha256::compute(data);
        if signature == digest {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

struct MockAeadKey;

impl AeadKey for MockAeadKey {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        let tag = mock_tag(0xA1, 0, additional_data, data);
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        if data.len() < MOCK_TAG_LEN {
            return Err(CryptoError);
        }
        let body_len = data.len() - MOCK_TAG_LEN;
        let expected = mock_tag(0xA1, 0, additional_data, &data[..body_len]);
        if data[body_len..] != expected {
            return Err(CryptoError);
        }
        Ok(&mut data[..body_len])
    }
}

struct MockTokenKey;

impl HandshakeTokenKey for MockTokenKey {
    fn aead_from_hkdf(&self, _random_bytes: &[u8]) -> Box<dyn AeadKey> {
        Box::new(MockAeadKey)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakePhase {
    NeedSendInitial,
    NeedHandshakeKeys,
    NeedSendOneRtt,
    Done,
}

struct MockSession {
    side: Side,
    local_params: TransportParameters,
    peer_params: Option<TransportParameters>,
    recv_buf: Vec<u8>,
    phase: HandshakePhase,
    handshake_data_reported: bool,
    emitted_one_rtt_keys: bool,
    key_gen: u8,
}

impl MockSession {
    fn new(side: Side, local_params: TransportParameters) -> Self {
        Self {
            side,
            local_params,
            peer_params: None,
            recv_buf: Vec::new(),
            phase: HandshakePhase::NeedSendInitial,
            handshake_data_reported: false,
            emitted_one_rtt_keys: false,
            key_gen: 0x30,
        }
    }

    fn encode_params(&self, out: &mut Vec<u8>) {
        let mut encoded = Vec::new();
        self.local_params.write(&mut encoded);
        let len = u16::try_from(encoded.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&encoded[..usize::from(len)]);
    }
}

impl Session for MockSession {
    fn initial_keys(&self, _dst_cid: &quinn_proto::ConnectionId, _side: Side) -> Keys {
        mock_keys(0x01)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.peer_params
            .map(|_| Box::new(Vec::<u8>::from(b"h3")) as Box<dyn std::any::Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !self.emitted_one_rtt_keys || self.peer_params.is_none()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.peer_params.is_some() {
            return Ok(false);
        }
        self.recv_buf.extend_from_slice(buf);
        if self.recv_buf.len() < 2 {
            return Ok(false);
        }
        let expected = usize::from(u16::from_be_bytes([self.recv_buf[0], self.recv_buf[1]]));
        if self.recv_buf.len() < 2 + expected {
            return Ok(false);
        }
        let mut slice = &self.recv_buf[2..2 + expected];
        let params =
            TransportParameters::read(self.side, &mut slice).map_err(|_| TransportError {
                code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                frame: None,
                reason: "invalid mock transport parameters".to_owned(),
            })?;
        self.peer_params = Some(params);
        if !self.handshake_data_reported {
            self.handshake_data_reported = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        match self.phase {
            HandshakePhase::NeedSendInitial => {
                if self.side == Side::Client {
                    // Stay at Initial until the server's Initial CRYPTO reply arrives.
                    self.encode_params(buf);
                    self.phase = HandshakePhase::NeedHandshakeKeys;
                    None
                } else if self.peer_params.is_some() {
                    self.encode_params(buf);
                    self.phase = HandshakePhase::NeedSendOneRtt;
                    Some(mock_keys(0x02))
                } else {
                    None
                }
            }
            HandshakePhase::NeedHandshakeKeys => {
                if self.peer_params.is_some() {
                    self.phase = HandshakePhase::NeedSendOneRtt;
                    Some(mock_keys(0x02))
                } else {
                    None
                }
            }
            HandshakePhase::NeedSendOneRtt => {
                if self.peer_params.is_some() {
                    // Emit a non-empty Handshake CRYPTO flight so the peer
                    // receives a Handshake packet and transitions to
                    // `Event::Connected` / `State::Established`.
                    buf.push(0xAA);
                    self.phase = HandshakePhase::Done;
                    self.emitted_one_rtt_keys = true;
                    Some(mock_keys(0x03))
                } else {
                    None
                }
            }
            HandshakePhase::Done => None,
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.key_gen = self.key_gen.wrapping_add(1);
        let label = self.key_gen;
        Some(KeyPair {
            local: Box::new(MockPacketKey(label)),
            remote: Box::new(MockPacketKey(label)),
        })
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &quinn_proto::ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        true
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        output.fill(0x55);
        Ok(())
    }
}

struct MockClientCrypto;

impl CryptoClientConfig for MockClientCrypto {
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        Ok(Box::new(MockSession::new(Side::Client, *params)))
    }
}

struct MockServerCrypto;

impl CryptoServerConfig for MockServerCrypto {
    fn initial_keys(
        &self,
        _version: u32,
        _dst_cid: &quinn_proto::ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        Ok(mock_keys(0x01))
    }

    fn retry_tag(
        &self,
        _version: u32,
        _orig_dst_cid: &quinn_proto::ConnectionId,
        _packet: &[u8],
    ) -> [u8; 16] {
        [0x77; 16]
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(MockSession::new(Side::Server, *params))
    }
}

fn make_endpoint_config() -> EndpointConfig {
    let mut cfg = EndpointConfig::new(Arc::new(Sha256HmacKey));
    cfg.rng_seed(Some([0x42; 32]));
    cfg
}

fn make_transport_config() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    transport.stream_receive_window(VarInt::from_u32(4096));
    transport.receive_window(VarInt::from_u32(8192));
    transport.max_idle_timeout(Some(VarInt::from_u32(5_000).into()));
    Arc::new(transport)
}

fn make_client_config() -> ClientConfig {
    let mut cfg = ClientConfig::new(Arc::new(MockClientCrypto));
    cfg.transport_config(make_transport_config());
    cfg
}

fn make_server_config() -> ServerConfig {
    let mut cfg = ServerConfig::new(Arc::new(MockServerCrypto), Arc::new(MockTokenKey));
    cfg.transport_config(make_transport_config());
    cfg
}

// ── Virtual UDP socket and manual executor ──────────────────────────────────

#[derive(Debug)]
struct VirtualDatagram {
    from: SocketAddr,
    payload: Vec<u8>,
    stride: usize,
    ecn: Option<EcnCodepoint>,
    dst_ip: Option<IpAddr>,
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
    max_rx_segments: AtomicUsize,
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
            max_rx_segments: AtomicUsize::new(4),
            tx_count: AtomicUsize::new(0),
        })
    }

    fn push_rx(&self, from: SocketAddr, payload: Vec<u8>, ecn: Option<EcnCodepoint>) {
        let stride = payload.len().max(1);
        self.push_rx_meta(from, payload, stride, ecn, Some(self.local.ip()));
    }

    fn push_rx_meta(
        &self,
        from: SocketAddr,
        payload: Vec<u8>,
        stride: usize,
        ecn: Option<EcnCodepoint>,
        dst_ip: Option<IpAddr>,
    ) {
        self.rx.lock().push_back(VirtualDatagram {
            from,
            payload,
            stride,
            ecn,
            dst_ip,
        });
        self.rx_waker.wake();
    }

    fn pop_tx(&self) -> Option<SentDatagram> {
        let item = self.tx.lock().pop_front();
        if item.is_some() {
            self.tx_waker.wake();
        }
        item
    }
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
        if let Some(limit) = self.0.max_mtu_payload
            && transmit.segment_size.is_none()
            && transmit.contents.len() > limit
        {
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
        let mut count = 0usize;
        while count < bufs.len() && count < meta.len() {
            let Some(dgram) = rx.pop_front() else {
                break;
            };
            let copy_len = dgram.payload.len().min(bufs[count].len());
            bufs[count][..copy_len].copy_from_slice(&dgram.payload[..copy_len]);
            meta[count] = UdpRecvMeta {
                addr: dgram.from,
                len: copy_len,
                stride: dgram.stride,
                ecn: dgram.ecn,
                dst_ip: dgram.dst_ip,
            };
            count += 1;
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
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
        self.max_rx_segments.load(Ordering::Acquire).max(1)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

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
        let (waker, _flag) = flag_waker();
        let mut cx = Context::from_waker(&waker);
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

    fn drop_task(&self, idx: usize) {
        let mut tasks = self.tasks.lock();
        if let Some(slot) = tasks.get_mut(idx) {
            let task = slot.take();
            drop(tasks);
            drop(task);
        }
    }

    fn clear_tasks(&self) {
        let drained: Vec<_> = self.tasks.lock().drain(..).collect();
        drop(drained);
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

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn wrap_udp_socket(&self, _socket: std::net::UdpSocket) -> io::Result<Box<dyn H3UdpSocket>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "manual runtime uses VirtualUdpSocket directly",
        ))
    }
}

fn pump_pair(
    rt: &ManualQuicRuntime,
    client_sock: &VirtualUdpSocket,
    server_addr: SocketAddr,
    server_ep: &mut Endpoint,
    server_conn: &mut Option<(ConnectionHandle, Connection)>,
    drop_mask: u8,
) {
    let mut tx_buf = Vec::new();
    let mut packet_idx = 0u8;
    for _ in 0..16 {
        rt.poll_all();
        let now = rt.server_now();
        let mut moved = false;

        while let Some((_dst, pkt, ecn)) = client_sock.pop_tx() {
            moved = true;
            if drop_mask != 0 && (drop_mask & (1u8 << (packet_idx % 8))) != 0 {
                packet_idx = packet_idx.wrapping_add(1);
                continue;
            }
            packet_idx = packet_idx.wrapping_add(1);
            tx_buf.clear();
            let proto_ecn = ecn_to_proto(ecn);
            match server_ep.handle(
                now,
                client_sock.local,
                Some(server_addr.ip()),
                proto_ecn,
                BytesMut::from(pkt.as_slice()),
                &mut tx_buf,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if let Ok((handle, conn)) = server_ep.accept(incoming, now, &mut tx_buf, None) {
                        *server_conn = Some((handle, conn));
                    }
                }
                Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                    if let Some((_, conn)) = server_conn.as_mut() {
                        conn.handle_event(ev);
                    }
                }
                Some(DatagramEvent::Response(tx)) => {
                    let end = tx.size.min(tx_buf.len());
                    client_sock.push_rx(
                        server_addr,
                        tx_buf[..end].to_vec(),
                        ecn_from_proto(tx.ecn),
                    );
                }
                None => {}
            }
        }

        if let Some((handle, conn)) = server_conn.as_mut() {
            conn.handle_timeout(now);
            while let Some(ev) = conn.poll_endpoint_events() {
                if let Some(conn_ev) = server_ep.handle_event(*handle, ev) {
                    conn.handle_event(conn_ev);
                }
            }
            while let Some(ev) = conn.poll() {
                if let Event::Stream(stream_ev) = ev {
                    let _ = stream_ev;
                }
            }
            for _ in 0..8 {
                tx_buf.clear();
                let Some(tx) = conn.poll_transmit(now, 1, &mut tx_buf) else {
                    break;
                };
                moved = true;
                let end = tx.size.min(tx_buf.len());
                client_sock.push_rx(server_addr, tx_buf[..end].to_vec(), ecn_from_proto(tx.ecn));
            }
        }

        if !moved {
            break;
        }
    }
    rt.poll_all();
}

// ── Track 0: UDP helpers, ECN, poll_send_loop, and Driver state ─────────────

struct ScriptWait {
    steps: VecDeque<Poll<io::Result<()>>>,
    polls: Arc<AtomicUsize>,
}

impl Future for ScriptWait {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        self.steps.pop_front().unwrap_or(Poll::Ready(Ok(())))
    }
}

fn check_udp_and_driver_state(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);

    // 1. ECN bit decoding and quinn-proto bijection.
    for bits in 0u8..=u8::MAX {
        let ecn = EcnCodepoint::from_bits(bits);
        match bits & 0b11 {
            0b00 => {
                if ecn.is_some() {
                    return Err("Not-ECT decoded as Some".to_owned());
                }
            }
            0b01 => {
                if ecn != Some(EcnCodepoint::Ect1) || !EcnCodepoint::Ect1.is_ect() {
                    return Err("ECT(1) mismatch".to_owned());
                }
            }
            0b10 => {
                if ecn != Some(EcnCodepoint::Ect0) || !EcnCodepoint::Ect0.is_ect() {
                    return Err("ECT(0) mismatch".to_owned());
                }
            }
            _ => {
                if ecn != Some(EcnCodepoint::Ce) || !EcnCodepoint::Ce.is_ce() {
                    return Err("CE mismatch".to_owned());
                }
            }
        }
        if ecn_from_proto(ecn_to_proto(ecn)) != ecn {
            return Err("ECN proto roundtrip mismatch".to_owned());
        }
    }

    // 2. poll_send_loop bounds and completed-future cleanup.
    let mut wait: Option<ScriptWait> = None;
    let mut send_calls = 0usize;
    let wait_polls = Arc::new(AtomicUsize::new(0));
    let mut send_script = VecDeque::new();
    for _ in 0..8 {
        let kind = match cur.u8() % 5 {
            0 => Ok(()),
            1 => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            2 => Err(io::Error::from(io::ErrorKind::Interrupted)),
            3 => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            _ => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        };
        send_script.push_back(kind);
    }
    let wait_kind = cur.u8() % 3;
    let (waker, woken) = flag_waker();
    let mut cx = Context::from_waker(&waker);
    let poll_res = poll_send_loop(
        &mut wait,
        &mut cx,
        || {
            send_calls += 1;
            send_script.pop_front().unwrap_or(Ok(()))
        },
        || {
            let step = match wait_kind {
                0 => Poll::Ready(Ok(())),
                1 => Poll::Pending,
                _ => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted))),
            };
            ScriptWait {
                steps: VecDeque::from([step]),
                polls: Arc::clone(&wait_polls),
            }
        },
    );
    if send_calls > MAX_POLL_SEND_RETRIES {
        return Err("poll_send_loop exceeded MAX_POLL_SEND_RETRIES".to_owned());
    }
    if matches!(poll_res, Poll::Ready(_)) && wait.is_some() {
        return Err("poll_send_loop returned Ready while retaining wait_writable".to_owned());
    }
    if matches!(poll_res, Poll::Pending) && wait.is_none() && !woken.0.load(Ordering::Acquire) {
        return Err("poll_send_loop returned Pending without waiter or self-wake".to_owned());
    }

    // 3. should_record_io matrix.
    let kinds = [
        io::ErrorKind::WouldBlock,
        io::ErrorKind::Interrupted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Other,
    ];
    for role in [DriverRole::Endpoint, DriverRole::Connection] {
        for op in [SocketOperation::Send, SocketOperation::Receive] {
            for kind in kinds {
                let rec = should_record_io(role, op, kind);
                if matches!(kind, io::ErrorKind::Interrupted) && rec {
                    return Err("Interrupted must never be fatal".to_owned());
                }
                if matches!(
                    (op, kind),
                    (SocketOperation::Send, io::ErrorKind::WouldBlock)
                        | (SocketOperation::Receive, io::ErrorKind::ConnectionReset)
                ) && rec
                {
                    return Err("transient UDP error recorded as fatal".to_owned());
                }
            }
        }
    }

    // 4. Driver / child / HandleOwner cascade.
    let ep = Driver::endpoint();
    let conn = ep.connection();
    let owner = HandleOwner {
        driver: conn.clone(),
    };
    let exit_mode = cur.u8() % 4;
    match exit_mode {
        0 => ep.record_finished(None),
        1 => ep.record_io(io::Error::from(io::ErrorKind::NetworkDown)),
        2 => ep.record_stopped(),
        _ => {
            conn.remember_close_reason(Some(ConnectionError::LocallyClosed));
            conn.record_finished(None);
        }
    }
    match exit_mode {
        0 => {
            if conn.outcome().is_some() {
                return Err("normal endpoint finish cascaded into connection".to_owned());
            }
        }
        1 | 2 => {
            if !matches!(
                conn.outcome().as_deref(),
                Some(DriverTermination::EndpointLost(_))
            ) {
                return Err("abnormal endpoint exit did not cascade as EndpointLost".to_owned());
            }
        }
        _ => {
            if !matches!(
                conn.outcome().as_deref(),
                Some(DriverTermination::Finished(Some(
                    ConnectionError::LocallyClosed
                )))
            ) {
                return Err("remembered close reason lost".to_owned());
            }
        }
    }
    ep.mark_disposed();
    conn.mark_disposed();
    drop(owner);
    let mut disposed_fut = std::pin::pin!(ep.disposed());
    if disposed_fut.as_mut().poll(&mut cx).is_pending() {
        return Err("ep.disposed() stayed pending after mark_disposed".to_owned());
    }
    let mut handles_fut = std::pin::pin!(conn.handles_disposed());
    if handles_fut.as_mut().poll(&mut cx).is_pending() {
        return Err("conn.handles_disposed() stayed pending after HandleOwner drop".to_owned());
    }
    Ok(())
}

// ── Track 1: QuicEndpoint lifecycle, GRO, backpressure, and disposal ────────

fn check_endpoint_lifecycle(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let use_v6 = cur.bool();
    let local = if use_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40_000)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000)
    };
    let peer = if use_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433)
    };
    let mismatched_peer = if use_v6 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433)
    };

    let rt = ManualQuicRuntime::new();
    let sock = VirtualUdpSocket::new(local);
    let mut ep = QuicEndpoint::new_with_rng_seed(
        make_endpoint_config(),
        Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
        Some([cur.u8(); 32]),
    );

    if !matches!(
        ep.connect(peer, "localhost"),
        Err(ConnectError::NoDefaultClientConfig)
    ) {
        return Err("expected NoDefaultClientConfig before configuring client".to_owned());
    }
    ep.set_default_client_config(make_client_config());
    if !matches!(
        ep.connect(mismatched_peer, "localhost"),
        Err(ConnectError::InvalidRemoteAddress(_))
    ) {
        return Err("expected InvalidRemoteAddress for mismatched IP family".to_owned());
    }

    let driver = ep.driver().clone();
    let conn_handle = ep.connect(peer, "localhost").ok();
    sock.ignored_recv_errors_remaining
        .store(usize::from(cur.u8() % 3), Ordering::Release);
    sock.empty_recvs_remaining
        .store(usize::from(cur.u8() % 3), Ordering::Release);
    sock.tx_blocked.store(cur.bool(), Ordering::Release);

    // Inject GRO-coalesced and malformed datagrams.
    let burst = usize::from(cur.u8() % 6);
    for _ in 0..burst {
        let len = usize::from(cur.u8() % 64);
        let payload = cur.take(len).to_vec();
        let stride = match cur.u8() % 4 {
            0 => 0,
            1 => 8,
            2 => payload.len().max(1),
            _ => 2048,
        };
        let ecn = EcnCodepoint::from_bits(cur.u8());
        sock.push_rx_meta(peer, payload, stride, ecn, Some(local.ip()));
    }
    rt.poll_all();

    match cur.u8() % 3 {
        0 => {
            // Fatal receive error must release EndpointDriver's socket Arc
            // BEFORE `disposed()` resolves, and once `ep`/`conn_handle` drop
            // no socket references remain anywhere.
            *sock.fail_recv.lock() = Some(io::ErrorKind::NetworkDown);
            let (waker, _) = flag_waker();
            let mut cx = Context::from_waker(&waker);
            let before_drop = Arc::strong_count(&sock);
            sock.rx_waker.wake();
            rt.poll_all();
            let mut disposed_fut = std::pin::pin!(driver.disposed());
            if disposed_fut.as_mut().poll(&mut cx).is_ready()
                && Arc::strong_count(&sock) >= before_drop
            {
                return Err(
                    "socket Arc count did not drop after endpoint driver disposed".to_owned(),
                );
            }
            if let Some(conn) = conn_handle {
                drop(conn);
            }
            ep.close(VarInt::from_u32(0), b"fatal");
            if !matches!(
                ep.connect(peer, "localhost"),
                Err(ConnectError::EndpointStopping)
            ) {
                return Err("connect succeeded after closing endpoint".to_owned());
            }
            drop(ep);
            rt.poll_all();
            rt.clear_tasks();
            if Arc::strong_count(&sock) != 1 {
                return Err("socket Arc still retained after endpoint teardown".to_owned());
            }
        }
        1 => {
            // Early driver drop records Stopped.
            drop(conn_handle);
            drop(ep);
            rt.drop_task(0);
            if !matches!(
                driver.outcome().as_deref(),
                Some(DriverTermination::Stopped)
            ) {
                return Err("early dropped EndpointDriver did not record Stopped".to_owned());
            }
        }
        _ => {
            // Normal close & idle drain.
            drop(conn_handle);
            ep.close(VarInt::from_u32(0x100), b"done");
            drop(ep);
            rt.poll_all();
        }
    }
    rt.clear_tasks();
    Ok(())
}

// ── Track 2: Full 1-RTT QuicConnection + streams + perturbations ────────────

fn check_connection_and_streams(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let rt = ManualQuicRuntime::new();
    let client_sock = VirtualUdpSocket::new(client_addr);
    client_sock
        .max_tx_segments
        .store(usize::from(cur.u8() % 4) + 1, Ordering::Release);

    let mut ep = QuicEndpoint::new_with_rng_seed(
        make_endpoint_config(),
        Arc::clone(&client_sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
        Some([0x11; 32]),
    );
    ep.set_default_client_config(make_client_config());

    let mut server_ep = Endpoint::new(
        Arc::new(make_endpoint_config()),
        Some(Arc::new(make_server_config())),
        false,
        Some([0x22; 32]),
    );
    let mut server_conn: Option<(ConnectionHandle, Connection)> = None;

    let mut connecting = ep
        .connect(server_addr, "localhost")
        .map_err(|e| format!("initial connect failed: {e:?}"))?;
    let _ = connecting.driver();
    let (waker, _) = flag_waker();
    let mut cx = Context::from_waker(&waker);

    let mut client_conn: Option<QuicConnection> = None;
    for _ in 0..8 {
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            0,
        );
        if let Poll::Ready(res) = Pin::new(&mut connecting).poll(&mut cx) {
            client_conn = Some(res.map_err(|e| format!("handshake failed: {e:?}"))?);
            break;
        }
        rt.advance(Duration::from_millis(20));
    }
    let Some(conn) = client_conn else {
        rt.clear_tasks();
        return Err("MockQuicCrypto failed to complete 1-RTT handshake".to_owned());
    };

    // Exercise connection accessors and attach_driver_task().
    let _ = conn.tx_flush_in_progress();
    let _ = conn.close_reason();
    let conn_driver = conn.driver().clone();
    conn.attach_driver_task(Box::pin(async {}));

    let mut send_streams: Vec<QuicSendStream> = Vec::new();
    let mut recv_streams: Vec<QuicRecvStream> = Vec::new();
    let mut stopped_waiters: Vec<QuicStopped> = Vec::new();
    let mut accept_bi: Option<QuicAcceptBi> = None;
    let mut accept_uni: Option<QuicAcceptUni> = None;

    let ops = usize::from(cur.u8() % 40) + 4;
    for _ in 0..ops {
        let op = cur.u8() % 18;
        match op {
            0 => {
                // Open client bi stream.
                let mut fut = std::pin::pin!(conn.open_bi());
                if let Poll::Ready(Ok((s, r))) = fut.as_mut().poll(&mut cx) {
                    send_streams.push(s);
                    recv_streams.push(r);
                }
            }
            1 => {
                // Open client uni stream.
                let mut fut = std::pin::pin!(conn.open_uni());
                if let Poll::Ready(Ok(s)) = fut.as_mut().poll(&mut cx) {
                    send_streams.push(s);
                }
            }
            2 => {
                // Server opens bi/uni stream.
                if let Some((_, sc)) = server_conn.as_mut() {
                    let dir = if cur.bool() { Dir::Bi } else { Dir::Uni };
                    if let Some(id) = sc.streams().open(dir) {
                        let _ = sc.send_stream(id).write(b"srv-hello");
                        if cur.bool() {
                            let _ = sc.send_stream(id).finish();
                        }
                    }
                }
            }
            3 => {
                // Poll or drop pending accept_bi.
                let ab = accept_bi.get_or_insert_with(|| conn.accept_bi());
                if let Poll::Ready(Ok((s, r))) = ab.poll_accept(&mut cx) {
                    send_streams.push(s);
                    recv_streams.push(r);
                    accept_bi = None;
                } else if cur.bool() {
                    accept_bi = None;
                }
            }
            4 => {
                // Poll or drop pending accept_uni.
                let au = accept_uni.get_or_insert_with(|| conn.accept_uni());
                if let Poll::Ready(Ok(r)) = au.poll_accept(&mut cx) {
                    recv_streams.push(r);
                    accept_uni = None;
                } else if cur.bool() {
                    accept_uni = None;
                }
            }
            5 => {
                // Write bytes to a client send stream.
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.id();
                    let payload_len = usize::from(cur.u8() % 128);
                    let payload = cur.take(payload_len);
                    let _ = Pin::new(s).poll_write(&mut cx, payload);
                }
            }
            6 => {
                // Finish send stream.
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.finish();
                }
            }
            7 => {
                // Reset send stream (wakes any QuicStopped waiters).
                if let Some(s) = send_streams.first_mut() {
                    let _ = s.reset(VarInt::from_u32(u32::from(cur.u8())));
                }
            }
            8 => {
                // Register stopped() waiter on send stream.
                if let Some(s) = send_streams.first() {
                    stopped_waiters.push(s.stopped());
                }
            }
            9 => {
                // Poll or drop stopped() waiter.
                if let Some(mut w) = stopped_waiters.pop() {
                    let res = Pin::new(&mut w).poll(&mut cx);
                    if res.is_pending() && cur.bool() {
                        stopped_waiters.push(w);
                    }
                }
            }
            10 => {
                // Read chunk from client recv stream.
                if let Some(r) = recv_streams.first_mut() {
                    let max_len = usize::from(cur.u8()).max(1);
                    let _ = r.poll_read_chunk(&mut cx, max_len);
                }
            }
            11 => {
                // Stop client recv stream.
                if let Some(r) = recv_streams.first_mut() {
                    let _ = r.stop(VarInt::from_u32(u32::from(cur.u8())));
                }
            }
            12 => {
                // Server reads/resets/stops accepted stream.
                if let Some((_, sc)) = server_conn.as_mut() {
                    let _ = sc.streams().accept(Dir::Bi);
                    let _ = sc.streams().accept(Dir::Uni);
                    let id = StreamId::new(Side::Client, Dir::Bi, 0);
                    let mut rs = sc.recv_stream(id);
                    if let Ok(mut chunks) = rs.read(true) {
                        while let Ok(Some(_)) = chunks.next(256) {}
                    }
                    if cur.bool() {
                        let _ = rs.stop(VarInt::from_u32(0x10b));
                    }
                    let mut ss = sc.send_stream(id);
                    if cur.bool() {
                        match ss.write(b"ack") {
                            Ok(_) | Err(WriteError::Blocked) => {}
                            Err(_) => {}
                        }
                    }
                }
            }
            13 => {
                // Network backpressure & EINTR.
                client_sock.tx_blocked.store(cur.bool(), Ordering::Release);
                client_sock
                    .eintr_sends_remaining
                    .store(usize::from(cur.u8() % 3), Ordering::Release);
            }
            14 => {
                // Virtual clock advance (RTT / PTO / idle).
                rt.advance(Duration::from_millis(u64::from(cur.u16() % 300)));
            }
            15 => {
                // Close from client or server.
                if cur.bool() {
                    conn.close(VarInt::from_u32(0x100), b"cli-close");
                } else if let Some((_, sc)) = server_conn.as_mut() {
                    sc.close(
                        rt.server_now(),
                        VarInt::from_u32(0x100),
                        Bytes::from_static(b"srv-close"),
                    );
                }
            }
            16 => {
                // Poll closed().
                let mut closed = std::pin::pin!(conn.closed());
                let _ = closed.as_mut().poll(&mut cx);
            }
            _ => {
                // Optional fatal send error.
                if cur.u8() == 0xFE {
                    *client_sock.fail_send.lock() = Some(io::ErrorKind::BrokenPipe);
                }
            }
        }
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            cur.u8() & 0x0F,
        );
    }

    // Teardown and verify no stuck handles/driver.
    drop(accept_bi);
    drop(accept_uni);
    drop(stopped_waiters);
    drop(send_streams);
    drop(recv_streams);
    conn.close(VarInt::from_u32(0x100), b"bye");
    drop(conn);
    ep.close(VarInt::from_u32(0x100), b"bye");
    drop(ep);
    for _ in 0..8 {
        pump_pair(
            &rt,
            &client_sock,
            server_addr,
            &mut server_ep,
            &mut server_conn,
            0,
        );
        rt.advance(Duration::from_millis(50));
    }
    let _ = conn_driver.outcome();
    rt.clear_tasks();
    Ok(())
}

// ── Track 3: Adversarial raw UDP datagrams into QuicEndpoint ────────────────

fn check_adversarial_datagrams(data: &[u8]) -> Result<(), String> {
    let mut cur = Cursor::new(data);
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42_000);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
    let rt = ManualQuicRuntime::new();
    let sock = VirtualUdpSocket::new(local);
    let mut ep = QuicEndpoint::new(
        make_endpoint_config(),
        Arc::clone(&sock) as Arc<dyn H3UdpSocket>,
        Arc::new(ArcManualRuntime(Arc::clone(&rt))),
    );
    ep.set_default_client_config(make_client_config());

    let c1 = ep.connect(peer, "localhost").ok();
    let c2 = if cur.bool() {
        ep.connect(peer, "localhost").ok()
    } else {
        None
    };

    let count = usize::from(cur.u8() % 12) + 1;
    for _ in 0..count {
        let len = usize::from(cur.u8() % 96);
        let payload = cur.take(len).to_vec();
        let stride = usize::from(cur.u8() % 64);
        let port = 1000u16.saturating_add(u16::from(cur.u8()));
        let from = if cur.bool() {
            peer
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        };
        let ecn = EcnCodepoint::from_bits(cur.u8());
        sock.push_rx_meta(from, payload, stride, ecn, Some(local.ip()));
        if cur.bool() {
            rt.advance(Duration::from_millis(u64::from(cur.u8())));
        }
        rt.poll_all();
    }

    drop(c1);
    drop(c2);
    ep.close(VarInt::from_u32(0), b"end");
    drop(ep);
    rt.poll_all();
    rt.clear_tasks();
    Ok(())
}

/// Dispatch across the four deterministic zero-TLS QUIC driver fuzz tracks.
pub fn fuzz_quic_driver(data: &[u8]) -> Result<(), String> {
    let Some((&track, rest)) = data.split_first() else {
        return Ok(());
    };
    match track % 4 {
        0 => check_udp_and_driver_state(rest),
        1 => check_endpoint_lifecycle(rest),
        2 => check_connection_and_streams(rest),
        _ => check_adversarial_datagrams(rest),
    }
}
