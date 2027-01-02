use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Wake, Waker};
use std::time::Duration;

use aioduct::__fuzz::digest_fields::compute_sha256;
use bytes::BytesMut;
use quinn_proto::crypto::{
    AeadKey, ClientConfig as CryptoClientConfig, CryptoError, ExportKeyingMaterialError,
    HandshakeTokenKey, HeaderKey, HmacKey, KeyPair, Keys, PacketKey,
    ServerConfig as CryptoServerConfig, Session, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, ConnectError, EndpointConfig, ServerConfig, Side, TransportConfig,
    TransportError, TransportErrorCode, VarInt,
};

#[derive(Debug)]
pub(crate) struct FastMutex<T>(Mutex<T>);

impl<T> FastMutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn u8(&mut self) -> u8 {
        let Some(&b) = self.bytes.get(self.pos) else {
            return 0;
        };
        self.pos += 1;
        b
    }

    pub(crate) fn bool(&mut self) -> bool {
        (self.u8() & 1) != 0
    }

    pub(crate) fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    pub(crate) fn take(&mut self, max_len: usize) -> &'a [u8] {
        let avail = self.bytes.len().saturating_sub(self.pos);
        let len = max_len.min(avail);
        let start = self.pos;
        self.pos += len;
        &self.bytes[start..start + len]
    }
}

#[derive(Default)]
pub(crate) struct FlagWaker(pub(crate) AtomicBool);

impl Wake for FlagWaker {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

pub(crate) fn flag_waker() -> (Waker, Arc<FlagWaker>) {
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
    let digest = compute_sha256(&buf);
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
        let digest = compute_sha256(data);
        let len = signature_out.len().min(digest.len());
        signature_out[..len].copy_from_slice(&digest[..len]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let digest = compute_sha256(data);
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

pub(crate) fn make_endpoint_config() -> EndpointConfig {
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

pub(crate) fn make_client_config() -> ClientConfig {
    let mut cfg = ClientConfig::new(Arc::new(MockClientCrypto));
    cfg.transport_config(make_transport_config());
    cfg
}

pub(crate) fn make_server_config() -> ServerConfig {
    let mut cfg = ServerConfig::new(Arc::new(MockServerCrypto), Arc::new(MockTokenKey));
    cfg.transport_config(make_transport_config());
    cfg
}
