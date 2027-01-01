//! Runtime-agnostic Sans-IO QUIC session driver over [`DnsTransport`].
//!
//! Drives pure Sans-IO `quinn_proto::Endpoint` + `quinn_proto::Connection`
//! directly on top of [`DnsTransport::UdpSocket`], [`DnsTransport::now`], and
//! [`DnsTransport::sleep_until`] with:
//! - `#![forbid(unsafe_code)]`
//! - Zero `+ Send` requirements (100% symmetric across `TokioTransport`,
//!   `SmolTransport`, `CompioTransport`, `AsyncIoTransport<R>`, `FakeRuntime`,
//!   and `FakeLocalRuntime`)
//! - Zero `quinn-udp` dependency (connected per-session UDP socket with
//!   `max_udp_payload_size = UDP_RECV_BUF_LEN` so loopback/jumbo MTUs never
//!   truncate datagrams)
//! - Clean [`QuicSessionHandler`] seam driving RFC 9250 DoQ sessions.

#![forbid(unsafe_code)]

use std::any::Any;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
#[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio", test)))]
use std::time::Instant;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use quinn_proto::FrameStats;
use quinn_proto::crypto::rustls::{HandshakeData, QuicClientConfig};
use quinn_proto::crypto::{
    ClientConfig as CryptoClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys,
    PacketKey, Session as CryptoSession,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle, ConnectionId,
    DatagramEvent, Endpoint, EndpointConfig, Event, NoneTokenStore, Side, StreamEvent, StreamId,
    TransportConfig, TransportError, TransportErrorCode, VarInt,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{WSAEMSGSIZE, WSAENOBUFS};

use super::transport::{DnsTransport, UDP_RECV_BUF_LEN, map_connect_error, map_io_error};
use crate::core::time::{MonoTime, Timeline};
use crate::dns::{DnsError, DnsQuicKind, DnsTlsKind};
use crate::error::HttpProtocolError;
use crate::runtime::time::poll_until_mono_deadline;

/// Maximum consecutive active I/O / event passes inside one `poll_fn` turn
/// before cooperatively yielding to single-threaded executors (`CompioRuntime`,
/// `SmolRuntime`, `FakeRuntime`).
const MAX_QUIC_DRIVER_PASSES: usize = 16;

/// Maximum stateless response datagrams queued in response to incoming packets.
const MAX_STATELESS_TX_QUEUE: usize = 8;

/// Maximum best-effort transmits flushed when closing a QUIC connection locally.
pub(super) const MAX_CLOSE_FLUSH_PACKETS: usize = 2;

/// RFC 9001 §4.8 base code for QUIC `CRYPTO_ERROR` transport errors (`0x0100`).
const QUIC_CRYPTO_ERROR_BASE: u64 = 0x0100;
/// RFC 9001 §4.8 upper bound for QUIC `CRYPTO_ERROR` (`0x01ff`).
const QUIC_CRYPTO_ERROR_MAX: u64 = 0x01ff;
/// TLS 1.3 `no_application_protocol` alert description (RFC 7301 §3.2).
const TLS_ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;
/// RFC 9000 §18.2 transport parameter ID for `max_idle_timeout`.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
const QUIC_TP_MAX_IDLE_TIMEOUT: u64 = 0x01;

/// Wrapper around `quinn_proto::crypto::rustls::QuicClientConfig` enforcing
/// RFC 9001 §8.1 strict ALPN negotiation at the QUIC handshake boundary.
///
/// `build_dns_quic_client_config` disables `rustls`'s `check_selected_alpn`
/// (`illegal_parameter` / `0x012f`) so this wrapper uniformly terminates ANY
/// missing, unoffered, or incompatible server ALPN with QUIC transport
/// `CONNECTION_CLOSE(0x1c, 0x0178)` (`no_application_protocol`, surfaced as
/// [`DnsTlsKind::AlpnMismatch`]) before `Event::Connected` can ever fire.
struct StrictAlpnQuicClientConfig {
    inner: Arc<QuicClientConfig>,
    expected_alpn: &'static [u8],
}

impl CryptoClientConfig for StrictAlpnQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn CryptoSession>, ConnectError> {
        let inner = Arc::clone(&self.inner).start_session(version, server_name, params)?;
        Ok(Box::new(StrictAlpnQuicSession {
            inner,
            expected_alpn: self.expected_alpn,
            alpn_checked: false,
        }))
    }
}

struct StrictAlpnQuicSession {
    inner: Box<dyn CryptoSession>,
    expected_alpn: &'static [u8],
    alpn_checked: bool,
}

impl CryptoSession for StrictAlpnQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let ready = self.inner.read_handshake(buf)?;
        if !self.alpn_checked && (ready || !self.inner.is_handshaking()) {
            self.alpn_checked = true;
            let negotiated = self
                .inner
                .handshake_data()
                .and_then(|any| any.downcast::<HandshakeData>().ok())
                .and_then(|data| data.protocol);
            if negotiated.as_deref() != Some(self.expected_alpn) {
                //= references/rfc/rfc9001.txt#section-8.1
                //# When using ALPN, endpoints MUST immediately close a connection (see
                //# Section 10.2 of [QUIC-TRANSPORT]) with a no_application_protocol TLS
                //# alert (QUIC error code 0x0178; see Section 4.8) if an application
                //# protocol is not negotiated.  While [ALPN] only specifies that servers
                //# use this alert, QUIC clients MUST use error 0x0178 to terminate a
                //# connection when ALPN negotiation fails.
                let reason = match negotiated {
                    Some(other) => format!(
                        "QUIC handshake negotiated unexpected ALPN `{}` (expected `{}`)",
                        String::from_utf8_lossy(&other),
                        String::from_utf8_lossy(self.expected_alpn)
                    ),
                    None => format!(
                        "QUIC handshake omitted required ALPN `{}`",
                        String::from_utf8_lossy(self.expected_alpn)
                    ),
                };
                return Err(TransportError {
                    code: TransportErrorCode::crypto(TLS_ALERT_NO_APPLICATION_PROTOCOL),
                    frame: None,
                    reason,
                });
            }
        }
        Ok(ready)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

/// Build a `quinn_proto::ClientConfig` from an ALPN-isolated
/// `rustls::ClientConfig`, protocol-specific `TransportConfig`, and required
/// ALPN token `expected_alpn`.
///
/// Validates QUIC + TLS 1.3 compatibility up front so callers passing a
/// TLS 1.2-only `RustlsConnector` receive [`DnsTlsKind::InvalidInput`] instead
/// of a panic inside `quinn_proto::Endpoint::connect`, enforces RFC 9001 §8.1
/// `0x0178` (`no_application_protocol`) during handshake when the server omits
/// or mismatches `expected_alpn`, and disables QUIC address-validation token
/// storage (`NoneTokenStore`) per RFC 9250 §§5.5.3, 7.3 to prevent
/// cross-connection client correlation.
pub(super) fn build_dns_quic_client_config(
    tls_config: Arc<rustls::ClientConfig>,
    transport: TransportConfig,
    expected_alpn: &'static [u8],
) -> Result<ClientConfig, DnsError> {
    // Delegate ALPN verification to `StrictAlpnQuicSession` so both omitted
    // ALPN and an unoffered/incompatible server-selected ALPN emit RFC 9001
    // §8.1 `0x0178` (`no_application_protocol` -> `DnsTlsKind::AlpnMismatch`)
    // rather than rustls's default `0x012f` (`illegal_parameter`).
    let mut cfg = (*tls_config).clone();
    cfg.check_selected_alpn = false;
    let tls_config = Arc::new(cfg);

    // Dry-run rustls's internal `check_quic()` validation because
    // `QuicClientConfig::try_from` does not reject TLS 1.2-only configs and
    // `quinn_proto::Endpoint::connect` unwraps `rustls::quic::ClientConnection::new`.
    let probe_name =
        rustls::pki_types::ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    rustls::quic::ClientConnection::new(
        Arc::clone(&tls_config),
        rustls::quic::Version::V1,
        probe_name,
        Vec::new(),
    )
    .map_err(|err| DnsError::Tls {
        kind: DnsTlsKind::InvalidInput,
        message: format!("invalid QUIC TLS client configuration: {err}"),
    })?;

    let quic_crypto = QuicClientConfig::try_from(tls_config).map_err(|err| DnsError::Tls {
        kind: DnsTlsKind::InvalidInput,
        message: format!("invalid QUIC TLS client configuration: {err}"),
    })?;
    let strict_crypto = StrictAlpnQuicClientConfig {
        inner: Arc::new(quic_crypto),
        expected_alpn,
    };
    let mut client_config = ClientConfig::new(Arc::new(strict_crypto));
    client_config.transport_config(Arc::new(transport));
    client_config.token_store(Arc::new(NoneTokenStore));
    Ok(client_config)
}

/// Map a `quinn_proto::ConnectError` into a value-typed [`DnsError`].
pub(super) fn map_quic_connect_error(err: &ConnectError) -> DnsError {
    match err {
        ConnectError::InvalidServerName(_) => DnsError::Tls {
            kind: DnsTlsKind::InvalidInput,
            message: err.to_string(),
        },
        ConnectError::UnsupportedVersion => DnsError::Quic {
            kind: DnsQuicKind::VersionMismatch,
            message: err.to_string(),
        },
        ConnectError::EndpointStopping
        | ConnectError::CidsExhausted
        | ConnectError::NoDefaultClientConfig
        | ConnectError::InvalidRemoteAddress(_) => DnsError::Quic {
            kind: DnsQuicKind::Closed,
            message: err.to_string(),
        },
    }
}

/// Decode the TLS alert description byte carried by an RFC 9001 §4.8 QUIC
/// `CRYPTO_ERROR` transport error code (`0x0100..=0x01ff`).
const fn decode_quic_crypto_alert(code: u64) -> Option<u8> {
    if code >= QUIC_CRYPTO_ERROR_BASE && code <= QUIC_CRYPTO_ERROR_MAX {
        Some((code & 0xff) as u8)
    } else {
        None
    }
}

/// Map a `quinn_proto::ConnectionError` into a value-typed [`DnsError`],
/// routing RFC 9001 §4.8 `CRYPTO_ERROR` failures through [`DnsError::Tls`] so
/// certificate, ALPN, and peer TLS alert errors classify identically across
/// DoT, DoH, and DoQ.
pub(super) fn map_quic_connection_error(err: &ConnectionError) -> DnsError {
    match err {
        ConnectionError::TimedOut => DnsError::Quic {
            kind: DnsQuicKind::TimedOut,
            message: err.to_string(),
        },
        ConnectionError::Reset => DnsError::Quic {
            kind: DnsQuicKind::StatelessReset,
            message: err.to_string(),
        },
        ConnectionError::VersionMismatch => DnsError::Quic {
            kind: DnsQuicKind::VersionMismatch,
            message: err.to_string(),
        },
        ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => DnsError::Quic {
            kind: DnsQuicKind::Closed,
            message: err.to_string(),
        },
        ConnectionError::ApplicationClosed(close) => DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: close.error_code.into_inner(),
            },
            message: err.to_string(),
        },
        ConnectionError::TransportError(transport) => {
            let code = u64::from(transport.code);
            if let Some(alert) = decode_quic_crypto_alert(code) {
                let kind = if alert == TLS_ALERT_NO_APPLICATION_PROTOCOL {
                    DnsTlsKind::AlpnMismatch
                } else if HttpProtocolError::is_tls_certificate_alert(alert) {
                    DnsTlsKind::Certificate
                } else {
                    DnsTlsKind::Handshake
                };
                DnsError::Tls {
                    kind,
                    message: err.to_string(),
                }
            } else {
                DnsError::Quic {
                    kind: DnsQuicKind::Transport { code },
                    message: err.to_string(),
                }
            }
        }
        ConnectionError::ConnectionClosed(close) => {
            let code = u64::from(close.error_code);
            if let Some(alert) = decode_quic_crypto_alert(code) {
                let kind = if alert == TLS_ALERT_NO_APPLICATION_PROTOCOL {
                    DnsTlsKind::AlpnMismatch
                } else {
                    DnsTlsKind::PeerAlert(alert)
                };
                DnsError::Tls {
                    kind,
                    message: err.to_string(),
                }
            } else {
                DnsError::Quic {
                    kind: DnsQuicKind::Transport { code },
                    message: err.to_string(),
                }
            }
        }
    }
}

/// Decode one RFC 9000 §16 QUIC variable-length integer from `input`, returning
/// `(value, remaining_slice)` or `None` when truncated.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn decode_quic_varint(input: &[u8]) -> Option<(u64, &[u8])> {
    let &first = input.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if input.len() < len {
        return None;
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, input[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3f,
            input[1],
            input[2],
            input[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            input[1],
            input[2],
            input[3],
            input[4],
            input[5],
            input[6],
            input[7],
        ]),
        _ => return None,
    };
    Some((val, &input[len..]))
}

/// Parse the peer's advertised `max_idle_timeout` (`0x01`, RFC 9000 §18.2)
/// from serialized QUIC transport parameters.
///
/// Returns `None` when `max_idle_timeout` is absent, zero (idle timeout
/// disabled by peer per RFC 9000 §10.1), or malformed.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) fn parse_peer_max_idle_timeout(mut bytes: &[u8]) -> Option<Duration> {
    while !bytes.is_empty() {
        let (param_id, rest) = decode_quic_varint(bytes)?;
        let (param_len_u64, rest) = decode_quic_varint(rest)?;
        let param_len = usize::try_from(param_len_u64).ok()?;
        if rest.len() < param_len {
            return None;
        }
        let (value, tail) = rest.split_at(param_len);
        if param_id == QUIC_TP_MAX_IDLE_TIMEOUT {
            let (ms, leftover) = decode_quic_varint(value)?;
            if !leftover.is_empty() || ms == 0 {
                return None;
            }
            return Some(Duration::from_millis(ms));
        }
        bytes = tail;
    }
    None
}

/// Sum all received authenticated QUIC frame counters to detect whether an
/// incoming UDP datagram decrypted and delivered at least one authentic QUIC
/// frame (preventing unauthenticated/spoofed packets from resetting idle
/// tracking).
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
const fn frame_rx_total(stats: &FrameStats) -> u64 {
    stats
        .acks
        .wrapping_add(stats.ack_frequency)
        .wrapping_add(stats.crypto)
        .wrapping_add(stats.connection_close)
        .wrapping_add(stats.data_blocked)
        .wrapping_add(stats.datagram)
        .wrapping_add(stats.handshake_done as u64)
        .wrapping_add(stats.immediate_ack)
        .wrapping_add(stats.max_data)
        .wrapping_add(stats.max_stream_data)
        .wrapping_add(stats.max_streams_bidi)
        .wrapping_add(stats.max_streams_uni)
        .wrapping_add(stats.new_connection_id)
        .wrapping_add(stats.new_token)
        .wrapping_add(stats.path_challenge)
        .wrapping_add(stats.path_response)
        .wrapping_add(stats.ping)
        .wrapping_add(stats.reset_stream)
        .wrapping_add(stats.retire_connection_id)
        .wrapping_add(stats.stream_data_blocked)
        .wrapping_add(stats.streams_blocked_bidi)
        .wrapping_add(stats.streams_blocked_uni)
        .wrapping_add(stats.stop_sending)
        .wrapping_add(stats.stream)
}

/// Pure Sans-IO QUIC endpoint + single-connection state decoupled from the
/// underlying [`DnsTransport::UdpSocket`] so callers can destructure
/// `(sock, proto)` and pin concurrent `udp_recv` / `udp_send` futures safely
/// with zero `unsafe`.
pub(super) struct DnsQuicProto {
    server_addr: SocketAddr,
    endpoint: Endpoint,
    conn_handle: ConnectionHandle,
    pub(super) conn: Connection,
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    pub(super) last_server_activity: Instant,
    connected: bool,
    tx_queue: VecDeque<Vec<u8>>,
    tx_scratch: Vec<u8>,
    response_buf: Vec<u8>,
}

impl DnsQuicProto {
    /// Initiate a new client QUIC handshake state targeting `server_addr` with
    /// TLS SNI `server_name` and `client_config` (constructed via
    /// [`build_dns_quic_client_config`] for strict RFC 9001 §8.1 ALPN enforcement).
    pub(super) fn new_client(
        now: Instant,
        server_addr: SocketAddr,
        server_name: &str,
        client_config: ClientConfig,
    ) -> Result<Self, DnsError> {
        let mut endpoint_config = EndpointConfig::default();
        // Advertise our exact connected UDP receive buffer ceiling so peers on
        // jumbo-MTU or loopback links never emit datagrams larger than
        // `UDP_RECV_BUF_LEN`.
        let max_udp = u16::try_from(UDP_RECV_BUF_LEN).unwrap_or(1200);
        let _ = endpoint_config.max_udp_payload_size(max_udp);
        let mut endpoint = Endpoint::new(Arc::new(endpoint_config), None, false, None);
        let (conn_handle, conn) = endpoint
            .connect(now, client_config, server_addr, server_name)
            .map_err(|err| map_quic_connect_error(&err))?;

        Ok(Self {
            server_addr,
            endpoint,
            conn_handle,
            conn,
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
            last_server_activity: now,
            connected: false,
            tx_queue: VecDeque::new(),
            tx_scratch: Vec::with_capacity(1500),
            response_buf: Vec::new(),
        })
    }

    /// Return whether the QUIC + TLS 1.3 handshake has completed and passed ALPN
    /// verification.
    pub(super) const fn is_connected(&self) -> bool {
        self.connected
    }

    /// Return the negotiated TLS ALPN protocol token, if any.
    #[cfg(test)]
    pub(super) fn negotiated_alpn(&self) -> Option<Vec<u8>> {
        self.conn
            .crypto_session()
            .handshake_data()
            .and_then(|hs| hs.downcast::<HandshakeData>().ok())
            .and_then(|hs| hs.protocol)
    }

    /// Return the peer's advertised QUIC `max_idle_timeout` transport
    /// parameter, if negotiated and non-zero (RFC 9000 §10.1, RFC 9250 §4.4).
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    pub(super) fn peer_max_idle_timeout(&self) -> Option<Duration> {
        let params = self.conn.crypto_session().transport_parameters().ok()??;
        let mut encoded = Vec::with_capacity(64);
        params.write(&mut encoded);
        parse_peer_max_idle_timeout(&encoded)
    }

    /// Initiate a local QUIC `CONNECTION_CLOSE` with application `error_code`
    /// and `reason`.
    pub(super) fn close_local(&mut self, now: Instant, error_code: VarInt, reason: &[u8]) {
        self.conn
            .close(now, error_code, Bytes::copy_from_slice(reason));
    }

    /// Returns `true` if the peer has delivered any QUIC `STOP_SENDING` frame
    /// on this connection (including after a short request stream has already
    /// reached `DataRecvd` where `quinn-proto` no longer emits
    /// `StreamEvent::Stopped`).
    pub(super) fn peer_sent_stop_sending(&self) -> bool {
        self.conn.stats().frame_rx.stop_sending > 0
    }

    /// Inspect the exact peer `STOP_SENDING` application error code recorded on
    /// `stream_id`, if still available in `quinn-proto`'s send stream state.
    pub(super) fn peer_stop_sending_code(&mut self, stream_id: Option<StreamId>) -> Option<u64> {
        let id = stream_id?;
        self.conn
            .send_stream(id)
            .stopped()
            .ok()
            .flatten()
            .map(VarInt::into_inner)
    }

    fn handle_datagram(&mut self, now: Instant, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.response_buf.clear();
        let data = BytesMut::from(bytes);
        match self.endpoint.handle(
            now,
            self.server_addr,
            None,
            None,
            data,
            &mut self.response_buf,
        ) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) if handle == self.conn_handle => {
                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
                let frames_before = frame_rx_total(&self.conn.stats().frame_rx);
                self.conn.handle_event(event);
                #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
                {
                    let frames_after = frame_rx_total(&self.conn.stats().frame_rx);
                    if frames_after != frames_before {
                        self.last_server_activity = now;
                    }
                }
            }
            Some(DatagramEvent::Response(tx)) => {
                if self.tx_queue.len() < MAX_STATELESS_TX_QUEUE {
                    let end = tx.size.min(self.response_buf.len());
                    if end > 0 {
                        self.tx_queue.push_back(self.response_buf[..end].to_vec());
                    }
                }
            }
            Some(DatagramEvent::ConnectionEvent(_, _) | DatagramEvent::NewConnection(_)) | None => {
                // Client-only single-connection endpoint ignores unrelated packets.
            }
        }
    }

    fn pump_endpoint_events(&mut self) {
        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(conn_ev) = self.endpoint.handle_event(self.conn_handle, ev) {
                self.conn.handle_event(conn_ev);
            }
        }
    }

    fn next_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(pkt) = self.tx_queue.pop_front() {
            return Some(pkt);
        }
        let mut buf = std::mem::take(&mut self.tx_scratch);
        buf.clear();
        if let Some(tx) = self.conn.poll_transmit(now, 1, &mut buf) {
            let end = tx.size.min(buf.len());
            buf.truncate(end);
            if !buf.is_empty() {
                return Some(buf);
            }
        }
        self.tx_scratch = buf;
        None
    }

    fn recycle_tx_buf(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        if buf.capacity() > self.tx_scratch.capacity() && buf.capacity() <= UDP_RECV_BUF_LEN {
            self.tx_scratch = buf;
        }
    }
}

/// Established QUIC connection paired with its connected runtime UDP socket.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) struct EstablishedDnsQuic<T: DnsTransport> {
    pub(super) sock: T::UdpSocket,
    pub(super) proto: DnsQuicProto,
}

/// Protocol-specific callback hooks driven by [`drive_dns_quic`].
pub(super) trait QuicSessionHandler {
    type Output;

    /// Invoked at the start of every driver pass to admit queued requests,
    /// handle cancellations, enforce idle timeouts, and register external
    /// wakeups (such as shared-queue or shutdown wakers).
    fn on_poll(
        &mut self,
        proto: &mut DnsQuicProto,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> ControlFlow<Self::Output>;

    /// Invoked once when the QUIC + TLS 1.3 handshake completes and ALPN
    /// verification succeeds.
    fn on_connected(
        &mut self,
        _proto: &mut DnsQuicProto,
        _now: Instant,
    ) -> ControlFlow<Self::Output> {
        ControlFlow::Continue(())
    }

    /// Invoked for each `quinn_proto::StreamEvent` emitted by the connection.
    fn on_stream_event(
        &mut self,
        proto: &mut DnsQuicProto,
        event: StreamEvent,
        now: Instant,
    ) -> ControlFlow<Self::Output>;

    /// Invoked when the QUIC connection terminates or encounters a fatal socket
    /// or ALPN error.
    fn on_terminal_error(&mut self, error: DnsError, now: Instant) -> Self::Output;
}

/// Connect a UDP socket to `server_addr` and drive a verified QUIC + TLS 1.3
/// handshake until `Event::Connected` and strict ALPN verification succeed.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) async fn connect_dns_quic<T: DnsTransport>(
    server_addr: SocketAddr,
    server_name: &str,
    client_config: ClientConfig,
) -> Result<EstablishedDnsQuic<T>, DnsError> {
    let sock = T::udp_connect(server_addr)
        .await
        .map_err(map_connect_error)?;
    let mut proto = DnsQuicProto::new_client(T::now(), server_addr, server_name, client_config)?;

    struct HandshakeHandler;
    impl QuicSessionHandler for HandshakeHandler {
        type Output = Result<(), DnsError>;

        fn on_poll(
            &mut self,
            _proto: &mut DnsQuicProto,
            _cx: &mut Context<'_>,
            _now: Instant,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_connected(
            &mut self,
            _proto: &mut DnsQuicProto,
            _now: Instant,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Break(Ok(()))
        }

        fn on_stream_event(
            &mut self,
            _proto: &mut DnsQuicProto,
            _event: StreamEvent,
            _now: Instant,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_terminal_error(&mut self, error: DnsError, _now: Instant) -> Self::Output {
            Err(error)
        }
    }

    let mut handler = HandshakeHandler;
    let res = drive_dns_quic::<T, _>(&sock, &mut proto, &mut handler).await;
    match res {
        Ok(()) => {
            // Flush any TLS Finished / handshake ACK datagrams immediately
            // before handing the established connection to the session driver.
            flush_pending_transmits::<T>(&sock, &mut proto, 4).await;
            Ok(EstablishedDnsQuic { sock, proto })
        }
        Err(err) => {
            flush_pending_transmits::<T>(&sock, &mut proto, MAX_CLOSE_FLUSH_PACKETS).await;
            Err(err)
        }
    }
}

/// Best-effort close and transmit up to `MAX_CLOSE_FLUSH_PACKETS` datagrams so
/// peers promptly observe `CONNECTION_CLOSE` (`DOQ_NO_ERROR` /
/// `DOQ_PROTOCOL_ERROR`).
pub(super) async fn close_and_flush_dns_quic<T: DnsTransport>(
    sock: &T::UdpSocket,
    proto: &mut DnsQuicProto,
    error_code: VarInt,
    reason: &[u8],
) {
    proto.close_local(T::now(), error_code, reason);
    flush_pending_transmits::<T>(sock, proto, MAX_CLOSE_FLUSH_PACKETS).await;
}

/// Best-effort synchronous close and non-blocking transmit used inside `Drop`
/// when a QUIC driver future is cancelled (for example when a per-session
/// blocking runtime shuts down) so the peer receives `CONNECTION_CLOSE`
/// immediately rather than waiting for idle timeout expiry.
pub(super) fn close_and_try_flush_dns_quic_sync<T: DnsTransport>(
    sock: &T::UdpSocket,
    proto: &mut DnsQuicProto,
    error_code: VarInt,
    reason: &[u8],
) {
    proto.close_local(T::now(), error_code, reason);
    for _ in 0..MAX_CLOSE_FLUSH_PACKETS {
        proto.pump_endpoint_events();
        let Some(pkt) = proto.next_transmit(T::now()) else {
            break;
        };
        let res = T::udp_try_send(sock, &pkt);
        proto.recycle_tx_buf(pkt);
        if res.is_err() {
            break;
        }
    }
}

/// Best-effort flush up to `max_packets` ready outbound QUIC datagrams on `sock`.
pub(super) async fn flush_pending_transmits<T: DnsTransport>(
    sock: &T::UdpSocket,
    proto: &mut DnsQuicProto,
    max_packets: usize,
) {
    for _ in 0..max_packets {
        proto.pump_endpoint_events();
        let Some(pkt) = proto.next_transmit(T::now()) else {
            break;
        };
        let (res, buf) = T::udp_send(sock, pkt).await;
        proto.recycle_tx_buf(buf);
        if res.is_err() {
            break;
        }
    }
}

fn is_transient_udp_buffer_exhaustion(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ENOBUFS)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(WSAENOBUFS)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

fn is_udp_msg_size_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(WSAEMSGSIZE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = err;
        false
    }
}

fn classify_udp_recv_error(err: io::Error, connected: bool) -> Option<DnsError> {
    // On Windows, `recv` / `WSARecv` returns `WSAEMSGSIZE` when an inbound UDP
    // datagram exceeds `UDP_RECV_BUF_LEN`, whereas Unix truncates silently so
    // `quinn-proto` ignores the undecryptable datagram. Discard oversized
    // datagrams without tearing down the QUIC session (RFC 9000 §§12.2, 14.1, 21.1).
    if is_udp_msg_size_error(&err) {
        return None;
    }
    match err.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => None,
        // On connected UDP sockets, ICMP Port Unreachable surfaces as
        // `ConnectionRefused` (Unix/macOS) or `ConnectionReset` (Windows
        // WSAECONNRESET). During handshake fail fast; on an established QUIC
        // session treat unauthenticated ICMP non-fatally per RFC 9000 §14.2.1
        // and RFC 8085 §5.2 so QUIC loss detection / stateless reset decides.
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => {
            if connected {
                None
            } else {
                Some(map_connect_error(err))
            }
        }
        _ => Some(if connected {
            map_io_error(err)
        } else {
            map_connect_error(err)
        }),
    }
}

fn classify_udp_send_error(err: io::Error, connected: bool) -> Option<DnsError> {
    // Treat transient kernel buffer exhaustion (`ENOBUFS` / `WSAENOBUFS`) as a
    // dropped datagram so QUIC congestion control and loss recovery handle it
    // without tearing down the session; all remaining UDP classifications
    // (`EMSGSIZE`/`WSAEMSGSIZE` per RFC 9000 §14.3, `Interrupted`/`WouldBlock`,
    // and connected-socket ICMP errors) match `classify_udp_recv_error`.
    if is_transient_udp_buffer_exhaustion(&err) {
        return None;
    }
    classify_udp_recv_error(err, connected)
}

/// Drive one QUIC connection over `sock` until `handler` breaks or a fatal
/// QUIC/TLS/UDP error terminates the session.
///
/// Keeps at most one pinned `udp_recv` future, one pinned `udp_send` future,
/// and one pinned `T::Sleep` timer future alive across polls so both poll-based
/// (`tokio`, `smol`, `async-io`) and completion-based (`compio`) sockets run
/// with zero `unsafe` and zero `+ Send` bounds.
pub(super) async fn drive_dns_quic<T: DnsTransport, H: QuicSessionHandler>(
    sock: &T::UdpSocket,
    proto: &mut DnsQuicProto,
    handler: &mut H,
) -> H::Output {
    let mut recv_slot = pin!(None);
    let mut send_slot = pin!(None);
    let mut timer_slot = pin!(ArmedTimer::<T::Sleep>::new());
    let mut spare_recv_buf = Some(Vec::with_capacity(UDP_RECV_BUF_LEN));

    poll_fn(|cx| {
        for _ in 0..MAX_QUIC_DRIVER_PASSES {
            let now = T::now();
            if let ControlFlow::Break(out) = handler.on_poll(proto, cx, now) {
                return Poll::Ready(out);
            }

            let mut progressed = false;

            // 1. Arm and poll UDP receive.
            if recv_slot.is_none() {
                let buf = spare_recv_buf
                    .take()
                    .unwrap_or_else(|| Vec::with_capacity(UDP_RECV_BUF_LEN));
                recv_slot.set(Some(T::udp_recv(sock, buf)));
            }
            if let Some(fut) = recv_slot.as_mut().as_pin_mut()
                && let Poll::Ready((res, mut buf)) = fut.poll(cx)
            {
                recv_slot.set(None);
                match res {
                    Ok(n) => {
                        let recv_now = T::now();
                        proto.handle_datagram(recv_now, &buf[..n.min(buf.len())]);
                        buf.clear();
                        spare_recv_buf = Some(buf);
                        progressed = true;
                    }
                    Err(err) => {
                        buf.clear();
                        spare_recv_buf = Some(buf);
                        if let Some(fatal) = classify_udp_recv_error(err, proto.connected) {
                            return Poll::Ready(handler.on_terminal_error(fatal, T::now()));
                        }
                        progressed = true;
                    }
                }
            }

            // 2. Drive QUIC timers (loss detection, PTO, handshake & idle timeouts).
            if poll_quic_timer::<T>(proto, timer_slot.as_mut(), cx) {
                progressed = true;
            }

            // 3. Exchange internal endpoint <-> connection events.
            proto.pump_endpoint_events();

            // 4. Drain connection-level and stream-level events.
            while let Some(ev) = proto.conn.poll() {
                progressed = true;
                let ev_now = T::now();
                match ev {
                    Event::HandshakeDataReady => {}
                    Event::Connected => {
                        proto.connected = true;
                        if let ControlFlow::Break(out) = handler.on_connected(proto, ev_now) {
                            return Poll::Ready(out);
                        }
                    }
                    Event::ConnectionLost { reason } => {
                        return Poll::Ready(
                            handler.on_terminal_error(map_quic_connection_error(&reason), ev_now),
                        );
                    }
                    Event::Stream(stream_ev) => {
                        if let ControlFlow::Break(out) =
                            handler.on_stream_event(proto, stream_ev, ev_now)
                        {
                            return Poll::Ready(out);
                        }
                    }
                    Event::DatagramReceived | Event::DatagramsUnblocked => {}
                }
            }

            // 5. Flush outbound QUIC datagrams (at most one active `udp_send`
            //    at a time so completion-based runtimes retain natural
            //    backpressure and zero buffer churn).
            if send_slot.is_none() {
                proto.pump_endpoint_events();
                if let Some(pkt) = proto.next_transmit(T::now()) {
                    send_slot.set(Some(T::udp_send(sock, pkt)));
                }
            }
            if let Some(fut) = send_slot.as_mut().as_pin_mut()
                && let Poll::Ready((res, buf)) = fut.poll(cx)
            {
                send_slot.set(None);
                proto.recycle_tx_buf(buf);
                if let Err(err) = res
                    && let Some(fatal) = classify_udp_send_error(err, proto.connected)
                {
                    return Poll::Ready(handler.on_terminal_error(fatal, T::now()));
                }
                progressed = true;
            }

            // 6. Re-arm QUIC timer AFTER `poll_transmit` so newly armed PTO /
            //    loss-detection / idle deadlines are ALWAYS registered before
            //    returning `Poll::Pending`.
            if poll_quic_timer::<T>(proto, timer_slot.as_mut(), cx) {
                progressed = true;
            }

            if !progressed {
                return Poll::Pending;
            }
        }

        // Cooperative yield after hitting per-poll pass budget.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

pin_project! {
    /// Pinned monotonic timer state paired with its target absolute deadline
    /// so QUIC driver loops re-arm only when `poll_timeout()` changes, while
    /// routing sleeps through [`poll_until_mono_deadline`] (bounded by
    /// `MAX_SLEEP_SEGMENT` with early-wake protection, zero `unsafe`, and zero
    /// heap allocation).
    struct ArmedTimer<S> {
        deadline: Option<Instant>,
        #[pin]
        sleep: Option<S>,
    }
}

impl<S: Future> ArmedTimer<S> {
    const fn new() -> Self {
        Self {
            deadline: None,
            sleep: None,
        }
    }

    fn clear(self: Pin<&mut Self>) {
        let mut this = self.project();
        *this.deadline = None;
        if this.sleep.is_some() {
            this.sleep.set(None);
        }
    }

    fn poll_deadline(
        self: Pin<&mut Self>,
        deadline: Instant,
        now: impl FnMut() -> Instant,
        arm: impl FnMut(Instant) -> S,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let mut this = self.project();
        if *this.deadline != Some(deadline) {
            *this.deadline = Some(deadline);
            this.sleep.set(None);
        }
        let ready = poll_until_mono_deadline(
            now,
            arm,
            Timeline::new(deadline),
            MonoTime::ZERO,
            this.sleep.as_mut(),
            cx,
        );
        if ready.is_ready() {
            *this.deadline = None;
        }
        ready
    }
}

fn poll_quic_timer<T: DnsTransport>(
    proto: &mut DnsQuicProto,
    timer: Pin<&mut ArmedTimer<T::Sleep>>,
    cx: &mut Context<'_>,
) -> bool {
    let Some(deadline) = proto.conn.poll_timeout() else {
        timer.clear();
        return false;
    };

    if timer
        .poll_deadline(deadline, T::now, T::sleep_until, cx)
        .is_ready()
    {
        proto.conn.handle_timeout(T::now());
        return true;
    }
    false
}

/// Deterministic in-memory virtual UDP + Sans-IO QUIC server harness shared by
/// `quic.rs` and `pool/tests.rs` on `FakeRuntime` and `FakeLocalRuntime`.
#[cfg(all(test, any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")))]
pub(super) mod virtual_quic_test {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::future::poll_fn;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::task::{Poll, Waker};
    use std::time::{Duration, Instant, SystemTime};

    use bytes::BytesMut;
    use parking_lot::Mutex;
    use quinn_proto::crypto::rustls::QuicServerConfig;
    use quinn_proto::{
        Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint,
        EndpointConfig, Event, IdleTimeout, ReadError, ServerConfig, StreamEvent, StreamId,
        TransportConfig, VarInt,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::{ArmedTimer, DnsTransport};
    use crate::dns::DnsError;
    use crate::dns::driver::tls::DnsTlsConfig;
    use crate::dns::driver::transport::FramedDnsQuery;
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeRuntime, FakeSleep};
    use crate::tls::{Certificate, RustlsConnector};

    struct TestCert {
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    }

    fn cached_cert() -> &'static TestCert {
        static CERT: OnceLock<TestCert> = OnceLock::new();
        CERT.get_or_init(|| {
            let certified =
                rcgen::generate_simple_self_signed(vec!["virtual.doq.test".to_owned()]).unwrap();
            TestCert {
                cert_der: certified.cert.der().to_vec(),
                key_der: certified.signing_key.serialize_der(),
            }
        })
    }

    pub(in crate::dns::driver) fn build_virtual_doq_tls(
        peer_idle_timeout: Option<Duration>,
        alpns: &[&[u8]],
    ) -> (DnsTlsConfig, ServerConfig) {
        let cert = cached_cert();
        let connector =
            RustlsConnector::with_extra_roots(&[Certificate::from_der(cert.cert_der.clone())]);
        let client_tls = DnsTlsConfig::from_connector(&connector);
        let provider = Arc::clone(client_tls.doq_client_config().crypto_provider());

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone())),
            )
            .unwrap();
        server_tls.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
        server_tls.max_early_data_size = 0;

        let mut transport = TransportConfig::default();
        transport.initial_rtt(Duration::from_millis(10));
        transport.keep_alive_interval(None);
        transport.max_idle_timeout(peer_idle_timeout.and_then(|d| IdleTimeout::try_from(d).ok()));

        let mut server_cfg =
            ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
        server_cfg.transport_config(Arc::new(transport));
        (client_tls, server_cfg)
    }

    #[derive(Default)]
    struct QueueState {
        c2s: VecDeque<(SocketAddr, Vec<u8>)>,
        s2c: HashMap<SocketAddr, VecDeque<Vec<u8>>>,
        server_waker: Option<Waker>,
        client_wakers: HashMap<SocketAddr, Waker>,
        drop_next_c2s: usize,
        next_client_port: u16,
    }

    /// In-memory virtual UDP fabric linking [`VirtualUdpTransport`] client
    /// sockets to an in-process Sans-IO `quinn_proto::Endpoint` server on
    /// `FakeRuntime` or `FakeLocalRuntime`.
    #[derive(Clone)]
    pub(in crate::dns::driver) struct VirtualUdpFabric {
        inner: Arc<Mutex<QueueState>>,
    }

    impl VirtualUdpFabric {
        pub(in crate::dns::driver) fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(QueueState {
                    next_client_port: 40_000,
                    ..QueueState::default()
                })),
            }
        }

        pub(in crate::dns::driver) fn drop_next_client_packets(&self, count: usize) {
            self.inner.lock().drop_next_c2s = count;
        }

        fn alloc_client_socket(&self) -> VirtualUdpSocket {
            let mut state = self.inner.lock();
            let port = state.next_client_port;
            state.next_client_port = state.next_client_port.wrapping_add(1).max(40_000);
            let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            state.s2c.entry(local_addr).or_default();
            VirtualUdpSocket {
                fabric: self.clone(),
                local_addr,
            }
        }

        fn send_c2s(&self, from: SocketAddr, pkt: Vec<u8>) {
            let waker = {
                let mut state = self.inner.lock();
                if state.drop_next_c2s > 0 {
                    state.drop_next_c2s -= 1;
                    return;
                }
                state.c2s.push_back((from, pkt));
                state.server_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn send_s2c(&self, to: SocketAddr, pkt: Vec<u8>) {
            let waker = {
                let mut state = self.inner.lock();
                if let Some(q) = state.s2c.get_mut(&to) {
                    q.push_back(pkt);
                }
                state.client_wakers.remove(&to)
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    pub(in crate::dns::driver) struct VirtualUdpSocket {
        fabric: VirtualUdpFabric,
        local_addr: SocketAddr,
    }

    impl Drop for VirtualUdpSocket {
        fn drop(&mut self) {
            let mut state = self.fabric.inner.lock();
            state.s2c.remove(&self.local_addr);
            state.client_wakers.remove(&self.local_addr);
        }
    }

    thread_local! {
        static ACTIVE_FABRIC: RefCell<Option<VirtualUdpFabric>> = const { RefCell::new(None) };
    }

    pub(in crate::dns::driver) struct FabricScope;

    impl Drop for FabricScope {
        fn drop(&mut self) {
            ACTIVE_FABRIC.with(|slot| *slot.borrow_mut() = None);
        }
    }

    pub(in crate::dns::driver) fn install_virtual_fabric(fabric: VirtualUdpFabric) -> FabricScope {
        ACTIVE_FABRIC.with(|slot| *slot.borrow_mut() = Some(fabric));
        FabricScope
    }

    /// `DnsTransport` backed purely by `FakeRuntime` virtual time and
    /// `VirtualUdpFabric` (zero real sockets, zero wall-clock sleeps).
    pub(in crate::dns::driver) struct VirtualUdpTransport;

    impl DnsTransport for VirtualUdpTransport {
        type Sleep = FakeSleep;
        type UdpSocket = VirtualUdpSocket;
        type TcpStream = crate::dns::driver::transport::AsyncIoTcpStream;

        fn now() -> Instant {
            FakeRuntime::now()
        }

        fn system_time() -> SystemTime {
            FakeRuntime::system_time()
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            FakeRuntime::sleep_until(deadline)
        }

        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
            let fabric = ACTIVE_FABRIC
                .with(|slot| slot.borrow().clone())
                .ok_or_else(|| io::Error::other("no active virtual UDP fabric"))?;
            Ok(fabric.alloc_client_socket())
        }

        async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            let len = packet.len();
            sock.fabric.send_c2s(sock.local_addr, packet.clone());
            (Ok(len), packet)
        }

        fn udp_try_send(sock: &Self::UdpSocket, packet: &[u8]) -> io::Result<usize> {
            sock.fabric.send_c2s(sock.local_addr, packet.to_vec());
            Ok(packet.len())
        }

        async fn udp_recv(
            sock: &Self::UdpSocket,
            mut buf: Vec<u8>,
        ) -> (io::Result<usize>, Vec<u8>) {
            let pkt = poll_fn(|cx| {
                let mut state = sock.fabric.inner.lock();
                if let Some(q) = state.s2c.get_mut(&sock.local_addr)
                    && let Some(pkt) = q.pop_front()
                {
                    return Poll::Ready(pkt);
                }
                state
                    .client_wakers
                    .insert(sock.local_addr, cx.waker().clone());
                Poll::Pending
            })
            .await;
            buf.clear();
            buf.extend_from_slice(&pkt);
            let len = buf.len();
            (Ok(len), buf)
        }

        async fn tcp_exchange(
            _server: SocketAddr,
            _query: FramedDnsQuery,
        ) -> Result<Vec<u8>, DnsError> {
            Err(DnsError::UnsupportedTransport)
        }

        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unused in virtual QUIC tests",
            ))
        }
    }

    #[derive(Clone, Copy)]
    pub(in crate::dns::driver) enum VirtualDoqAction {
        Echo,
        ResetStream(u64),
        HoldForCancel,
    }

    #[derive(Default)]
    pub(in crate::dns::driver) struct VirtualServerStats {
        pub(in crate::dns::driver) accepted_connections: AtomicUsize,
        observed_close_codes: Mutex<Vec<u64>>,
        observed_transport_close_codes: Mutex<Vec<u64>>,
        observed_stop_sending_codes: Mutex<Vec<u64>>,
        observed_client_reset_codes: Mutex<Vec<u64>>,
        early_reply_once: Mutex<Option<Vec<u8>>>,
        pub(in crate::dns::driver) queries_received: AtomicUsize,
        pub(in crate::dns::driver) server_open_uni_blocked: AtomicUsize,
        pub(in crate::dns::driver) server_open_bidi_blocked: AtomicUsize,
    }

    impl VirtualServerStats {
        fn record_close_code(&self, code: u64) {
            self.observed_close_codes.lock().push(code);
        }

        fn record_transport_close_code(&self, code: u64) {
            self.observed_transport_close_codes.lock().push(code);
        }

        fn record_stop_sending_code(&self, code: u64) {
            self.observed_stop_sending_codes.lock().push(code);
        }

        fn record_client_reset_code(&self, code: u64) {
            self.observed_client_reset_codes.lock().push(code);
        }

        fn take_early_reply_once(&self) -> Option<Vec<u8>> {
            self.early_reply_once.lock().take()
        }

        pub(in crate::dns::driver) fn clear_close_codes(&self) {
            self.observed_close_codes.lock().clear();
        }

        pub(in crate::dns::driver) fn close_codes(&self) -> Vec<u64> {
            self.observed_close_codes.lock().clone()
        }

        pub(in crate::dns::driver) fn has_close_code(&self, code: u64) -> bool {
            self.observed_close_codes.lock().contains(&code)
        }

        pub(in crate::dns::driver) fn transport_close_codes(&self) -> Vec<u64> {
            self.observed_transport_close_codes.lock().clone()
        }

        pub(in crate::dns::driver) fn has_transport_close_code(&self, code: u64) -> bool {
            self.observed_transport_close_codes.lock().contains(&code)
        }

        pub(in crate::dns::driver) fn has_stop_sending_code(&self, code: u64) -> bool {
            self.observed_stop_sending_codes.lock().contains(&code)
        }

        pub(in crate::dns::driver) fn has_client_reset_code(&self, code: u64) -> bool {
            self.observed_client_reset_codes.lock().contains(&code)
        }

        pub(in crate::dns::driver) fn set_early_reply_once(&self, framed: Vec<u8>) {
            *self.early_reply_once.lock() = Some(framed);
        }
    }

    fn drain_virtual_doq_stream<F>(
        handle: ConnectionHandle,
        conn: &mut Connection,
        id: StreamId,
        stream_bufs: &mut HashMap<(ConnectionHandle, StreamId), Vec<u8>>,
        stats: &VirtualServerStats,
        on_query: &mut F,
    ) where
        F: FnMut(&[u8]) -> VirtualDoqAction,
    {
        let entry = stream_bufs.entry((handle, id)).or_default();
        let mut finished = false;
        loop {
            let step = match conn.recv_stream(id).read(true) {
                Ok(mut chunks) => {
                    let next = chunks.next(4096);
                    let _ = chunks.finalize();
                    next
                }
                Err(_) => break,
            };
            match step {
                Ok(Some(chunk)) => entry.extend_from_slice(&chunk.bytes),
                Ok(None) => {
                    finished = true;
                    break;
                }
                Err(ReadError::Reset(code)) => {
                    stats.record_client_reset_code(code.into_inner());
                    stream_bufs.remove(&(handle, id));
                    return;
                }
                Err(_) => break,
            }
        }
        if finished && let Some(framed) = stream_bufs.remove(&(handle, id)) {
            stats.queries_received.fetch_add(1, Ordering::SeqCst);
            let payload = if framed.len() >= 2 {
                &framed[2..]
            } else {
                &framed[..]
            };
            match on_query(payload) {
                VirtualDoqAction::Echo => {
                    let _ = conn.send_stream(id).write(&framed);
                    let _ = conn.send_stream(id).finish();
                }
                VirtualDoqAction::ResetStream(code) => {
                    let _ = conn
                        .send_stream(id)
                        .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
                }
                VirtualDoqAction::HoldForCancel => {}
            }
        }
    }

    /// Drive a pure in-memory Sans-IO `quinn_proto::Endpoint` server over
    /// `fabric`.
    pub(in crate::dns::driver) async fn run_virtual_doq_server<F>(
        fabric: VirtualUdpFabric,
        server_cfg: ServerConfig,
        stats: Arc<VirtualServerStats>,
        mut on_query: F,
    ) where
        F: FnMut(&[u8]) -> VirtualDoqAction,
    {
        let mut endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::new(server_cfg)),
            false,
            None,
        );
        let mut conns: HashMap<ConnectionHandle, (SocketAddr, Connection)> = HashMap::new();
        let mut stream_bufs: HashMap<(ConnectionHandle, StreamId), Vec<u8>> = HashMap::new();
        let mut early_replied_streams: HashSet<(ConnectionHandle, StreamId)> = HashSet::new();
        let mut response_buf = Vec::new();
        let mut tx_buf = Vec::new();
        let mut timer_slot = pin!(ArmedTimer::<FakeSleep>::new());

        poll_fn::<(), _>(|cx| {
            for _ in 0..32 {
                let mut progressed = false;

                // 1. Drain inbound client datagrams.
                loop {
                    let pkt = {
                        let mut state = fabric.inner.lock();
                        if let Some(pkt) = state.c2s.pop_front() {
                            Some(pkt)
                        } else {
                            state.server_waker = Some(cx.waker().clone());
                            None
                        }
                    };
                    let Some((remote, bytes)) = pkt else {
                        break;
                    };
                    progressed = true;
                    let now = FakeRuntime::now();
                    response_buf.clear();
                    match endpoint.handle(
                        now,
                        remote,
                        None,
                        None,
                        BytesMut::from(bytes.as_slice()),
                        &mut response_buf,
                    ) {
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            response_buf.clear();
                            if let Ok((handle, conn)) =
                                endpoint.accept(incoming, now, &mut response_buf, None)
                            {
                                stats.accepted_connections.fetch_add(1, Ordering::SeqCst);
                                conns.insert(handle, (remote, conn));
                            }
                            if !response_buf.is_empty() {
                                fabric.send_s2c(remote, response_buf.clone());
                            }
                        }
                        Some(DatagramEvent::ConnectionEvent(handle, ev)) => {
                            if let Some((_, conn)) = conns.get_mut(&handle) {
                                conn.handle_event(ev);
                            }
                        }
                        Some(DatagramEvent::Response(tx)) => {
                            let end = tx.size.min(response_buf.len());
                            if end > 0 {
                                fabric.send_s2c(remote, response_buf[..end].to_vec());
                            }
                        }
                        None => {}
                    }
                }

                // 2. Drive connection timeouts, endpoint events, app events, and transmits.
                let handles: Vec<ConnectionHandle> = conns.keys().copied().collect();
                let mut to_remove = Vec::new();
                let mut earliest_deadline: Option<Instant> = None;

                for handle in handles {
                    let Some((remote, conn)) = conns.get_mut(&handle) else {
                        continue;
                    };
                    let remote = *remote;
                    let now = FakeRuntime::now();
                    if let Some(dl) = conn.poll_timeout() {
                        if dl <= now {
                            conn.handle_timeout(now);
                            progressed = true;
                        } else {
                            earliest_deadline = Some(match earliest_deadline {
                                Some(cur) => cur.min(dl),
                                None => dl,
                            });
                        }
                    }

                    while let Some(ev) = conn.poll_endpoint_events() {
                        progressed = true;
                        if let Some(conn_ev) = endpoint.handle_event(handle, ev) {
                            conn.handle_event(conn_ev);
                        }
                    }

                    while let Some(ev) = conn.poll() {
                        progressed = true;
                        match ev {
                            Event::Connected => {
                                // Probe RFC 9250 §4.3.3 / RFC 9000 §4.6 server-stream
                                // limits advertised by the DoQ client (`0` uni, `0` bidi).
                                if conn.streams().open(Dir::Uni).is_none() {
                                    stats.server_open_uni_blocked.fetch_add(1, Ordering::SeqCst);
                                }
                                if conn.streams().open(Dir::Bi).is_none() {
                                    stats
                                        .server_open_bidi_blocked
                                        .fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                                while let Some(sid) = conn.streams().accept(Dir::Bi) {
                                    if let Some(early_framed) = stats.take_early_reply_once() {
                                        // Reply immediately with FIN without reading client bytes
                                        // so tight server `stream_receive_window` keeps client
                                        // send half flow-control blocked (`!writer.finished`).
                                        let _ = conn.send_stream(sid).write(&early_framed);
                                        let _ = conn.send_stream(sid).finish();
                                        early_replied_streams.insert((handle, sid));
                                        continue;
                                    }
                                    stream_bufs.insert((handle, sid), Vec::new());
                                    drain_virtual_doq_stream(
                                        handle,
                                        conn,
                                        sid,
                                        &mut stream_bufs,
                                        &stats,
                                        &mut on_query,
                                    );
                                }
                            }
                            Event::Stream(StreamEvent::Readable { id }) => {
                                if early_replied_streams.contains(&(handle, id)) {
                                    if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
                                        if let Err(ReadError::Reset(code)) = chunks.next(0) {
                                            stats.record_client_reset_code(code.into_inner());
                                            early_replied_streams.remove(&(handle, id));
                                        }
                                        let _ = chunks.finalize();
                                    }
                                    continue;
                                }
                                drain_virtual_doq_stream(
                                    handle,
                                    conn,
                                    id,
                                    &mut stream_bufs,
                                    &stats,
                                    &mut on_query,
                                );
                            }
                            Event::Stream(StreamEvent::Stopped { error_code, .. }) => {
                                stats.record_stop_sending_code(error_code.into_inner());
                            }
                            Event::ConnectionLost { reason } => {
                                match reason {
                                    ConnectionError::ApplicationClosed(app) => {
                                        stats.record_close_code(app.error_code.into_inner());
                                    }
                                    ConnectionError::ConnectionClosed(close) => {
                                        stats.record_transport_close_code(u64::from(
                                            close.error_code,
                                        ));
                                    }
                                    _ => {}
                                }
                                to_remove.push(handle);
                            }
                            _ => {}
                        }
                    }

                    loop {
                        tx_buf.clear();
                        if let Some(tx) = conn.poll_transmit(FakeRuntime::now(), 1, &mut tx_buf) {
                            let end = tx.size.min(tx_buf.len());
                            if end > 0 {
                                fabric.send_s2c(remote, tx_buf[..end].to_vec());
                                progressed = true;
                            }
                        } else {
                            break;
                        }
                    }

                    if let Some(dl) = conn.poll_timeout() {
                        earliest_deadline = Some(match earliest_deadline {
                            Some(cur) => cur.min(dl),
                            None => dl,
                        });
                    }
                }

                for handle in to_remove {
                    conns.remove(&handle);
                    stream_bufs.retain(|(h, _), _| *h != handle);
                    early_replied_streams.retain(|(h, _)| *h != handle);
                }

                if let Some(dl) = earliest_deadline {
                    if timer_slot
                        .as_mut()
                        .poll_deadline(dl, FakeRuntime::now, FakeRuntime::sleep_until, cx)
                        .is_ready()
                    {
                        progressed = true;
                    }
                } else {
                    timer_slot.as_mut().clear();
                }

                if !progressed {
                    return Poll::Pending;
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;

    use quinn_proto::{ApplicationClose, ConnectionClose, TransportError, TransportErrorCode};

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use super::virtual_quic_test::{
        VirtualDoqAction, VirtualServerStats, VirtualUdpFabric, VirtualUdpTransport,
        build_virtual_doq_tls, install_virtual_fabric, run_virtual_doq_server,
    };
    use super::*;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::dns::driver::tls::DnsTlsConfig;
    use crate::runtime::RuntimeCompletion;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::runtime::fake::FakeLocalRuntime;
    use crate::runtime::fake::FakeRuntime;
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::runtime::{RuntimeLocal, RuntimePoll};
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::tls::RustlsConnector;

    #[test]
    fn map_quic_connection_error_routes_rfc9001_crypto_errors_to_dns_tls() {
        // Local CRYPTO_ERROR(48 = unknown_ca) -> DnsError::Tls(Certificate).
        let cert_err =
            ConnectionError::TransportError(TransportError::from(TransportErrorCode::crypto(48)));
        assert_eq!(
            map_quic_connection_error(&cert_err).tls_kind(),
            Some(DnsTlsKind::Certificate)
        );

        // Local CRYPTO_ERROR(51 = decrypt_error) -> DnsError::Tls(Certificate).
        let sig_err =
            ConnectionError::TransportError(TransportError::from(TransportErrorCode::crypto(51)));
        assert_eq!(
            map_quic_connection_error(&sig_err).tls_kind(),
            Some(DnsTlsKind::Certificate)
        );

        // Local CRYPTO_ERROR(120 = no_application_protocol) -> DnsError::Tls(AlpnMismatch).
        let alpn_err =
            ConnectionError::TransportError(TransportError::from(TransportErrorCode::crypto(120)));
        assert_eq!(
            map_quic_connection_error(&alpn_err).tls_kind(),
            Some(DnsTlsKind::AlpnMismatch)
        );

        // Peer CRYPTO_ERROR(40 = handshake_failure) -> DnsError::Tls(PeerAlert(40)).
        let peer_alert = ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: TransportErrorCode::crypto(40),
            frame_type: None,
            reason: Bytes::new(),
        });
        assert_eq!(
            map_quic_connection_error(&peer_alert).tls_kind(),
            Some(DnsTlsKind::PeerAlert(40))
        );

        // Peer CRYPTO_ERROR(120 = no_application_protocol) -> DnsError::Tls(AlpnMismatch).
        let peer_alpn = ConnectionError::ConnectionClosed(ConnectionClose {
            error_code: TransportErrorCode::crypto(120),
            frame_type: None,
            reason: Bytes::new(),
        });
        assert_eq!(
            map_quic_connection_error(&peer_alpn).tls_kind(),
            Some(DnsTlsKind::AlpnMismatch)
        );

        // Non-crypto transport error -> DnsError::Quic(Transport).
        let proto_violation = ConnectionError::TransportError(TransportError::from(
            TransportErrorCode::PROTOCOL_VIOLATION,
        ));
        assert_eq!(
            map_quic_connection_error(&proto_violation).quic_kind(),
            Some(DnsQuicKind::Transport {
                code: u64::from(TransportErrorCode::PROTOCOL_VIOLATION),
            })
        );

        // TimedOut, Reset, VersionMismatch, ApplicationClosed, LocallyClosed.
        assert!(map_quic_connection_error(&ConnectionError::TimedOut).is_timeout());
        assert_eq!(
            map_quic_connection_error(&ConnectionError::Reset).quic_kind(),
            Some(DnsQuicKind::StatelessReset)
        );
        assert_eq!(
            map_quic_connection_error(&ConnectionError::VersionMismatch).quic_kind(),
            Some(DnsQuicKind::VersionMismatch)
        );
        assert_eq!(
            map_quic_connection_error(&ConnectionError::LocallyClosed).quic_kind(),
            Some(DnsQuicKind::Closed)
        );
        let app_close = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(DnsQuicKind::DOQ_PROTOCOL_ERROR as u32),
            reason: Bytes::from_static(b"bad"),
        });
        assert_eq!(
            map_quic_connection_error(&app_close).quic_kind(),
            Some(DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_PROTOCOL_ERROR,
            })
        );
    }

    #[test]
    fn parse_peer_max_idle_timeout_decodes_varints_and_handles_zero_and_malformed() {
        // Absent -> None.
        assert_eq!(parse_peer_max_idle_timeout(&[]), None);
        // Param 0x01, len 1, value 0 (disabled) -> None.
        assert_eq!(parse_peer_max_idle_timeout(&[0x01, 0x01, 0x00]), None);
        // Param 0x01, len 1, value 50 ms (1-byte varint).
        assert_eq!(
            parse_peer_max_idle_timeout(&[0x01, 0x01, 50]),
            Some(Duration::from_millis(50))
        );
        // Preceding param 0x03 (max_udp_payload_size = 1200) followed by 2-byte varint 5000 ms.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x03, 0x02, 0x44, 0xb0]); // 1200
        buf.extend_from_slice(&[0x01, 0x02, 0x53, 0x88]); // 5000 = 0x1388 -> 0x4000 | 0x1388 = 0x5388
        assert_eq!(
            parse_peer_max_idle_timeout(&buf),
            Some(Duration::from_millis(5_000))
        );
        // 4-byte varint 300_000 ms (0x0004_93e0 -> 0x8004_93e0).
        assert_eq!(
            parse_peer_max_idle_timeout(&[0x01, 0x04, 0x80, 0x04, 0x93, 0xe0]),
            Some(Duration::from_millis(300_000))
        );
        // Truncated or trailing value bytes -> None.
        assert_eq!(parse_peer_max_idle_timeout(&[0x01, 0x02, 0x53]), None);
        assert_eq!(parse_peer_max_idle_timeout(&[0x01, 0x02, 0x10, 0x00]), None);
    }

    #[test]
    fn udp_recv_and_send_error_classification_handles_icmp_buffer_and_msg_size_symmetrically() {
        for connected in [false, true] {
            assert!(
                classify_udp_recv_error(io::Error::from(io::ErrorKind::WouldBlock), connected)
                    .is_none()
            );
            assert!(
                classify_udp_send_error(io::Error::from(io::ErrorKind::Interrupted), connected)
                    .is_none()
            );
            #[cfg(unix)]
            {
                assert!(
                    classify_udp_recv_error(
                        io::Error::from_raw_os_error(libc::EMSGSIZE),
                        connected
                    )
                    .is_none(),
                    "oversized UDP datagram error must be ignored on recv"
                );
                assert!(
                    classify_udp_send_error(
                        io::Error::from_raw_os_error(libc::EMSGSIZE),
                        connected
                    )
                    .is_none(),
                    "path-MTU EMSGSIZE must be dropped non-fatally on send"
                );
                assert!(
                    classify_udp_send_error(io::Error::from_raw_os_error(libc::ENOBUFS), connected)
                        .is_none(),
                    "transient ENOBUFS must be dropped non-fatally on send"
                );
            }
            #[cfg(windows)]
            {
                assert!(
                    classify_udp_recv_error(io::Error::from_raw_os_error(WSAEMSGSIZE), connected)
                        .is_none(),
                    "oversized UDP datagram WSAEMSGSIZE must be ignored on recv"
                );
                assert!(
                    classify_udp_send_error(io::Error::from_raw_os_error(WSAEMSGSIZE), connected)
                        .is_none(),
                    "path-MTU WSAEMSGSIZE must be dropped non-fatally on send"
                );
                assert!(
                    classify_udp_send_error(io::Error::from_raw_os_error(WSAENOBUFS), connected)
                        .is_none(),
                    "transient WSAENOBUFS must be dropped non-fatally on send"
                );
            }
        }
        // ICMP Port Unreachable fails fast during handshake, non-fatal once connected.
        assert!(
            classify_udp_recv_error(io::Error::from(io::ErrorKind::ConnectionRefused), false)
                .is_some()
        );
        assert!(
            classify_udp_recv_error(io::Error::from(io::ErrorKind::ConnectionReset), false)
                .is_some()
        );
        assert!(
            classify_udp_recv_error(io::Error::from(io::ErrorKind::ConnectionRefused), true)
                .is_none()
        );
        assert!(
            classify_udp_recv_error(io::Error::from(io::ErrorKind::ConnectionReset), true)
                .is_none()
        );
        assert!(
            classify_udp_send_error(io::Error::from(io::ErrorKind::ConnectionRefused), true)
                .is_none()
        );
        assert!(
            classify_udp_send_error(io::Error::from(io::ErrorKind::ConnectionReset), true)
                .is_none()
        );
    }

    #[test]
    fn armed_timer_segments_beyond_max_sleep_segment_and_handles_early_wake() {
        // 1. Far-future deadline > MAX_SLEEP_SEGMENT segments cleanly without
        //    firing prematurely.
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let target = start + MAX_SLEEP_SEGMENT + Duration::from_secs(30);
            let mut timer = pin!(ArmedTimer::new());
            let mut cx = Context::from_waker(Waker::noop());

            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_pending()
            );
            assert_eq!(rt.clock().next_deadline(), Some(start + MAX_SLEEP_SEGMENT));

            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_pending(),
                "ArmedTimer must not fire after only one MAX_SLEEP_SEGMENT"
            );
            assert_eq!(rt.clock().next_deadline(), Some(target));

            rt.advance(Duration::from_secs(30));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_ready()
            );
        });

        // 2. Early-waking mock sleep future re-arms once and cooperatively
        //    yields instead of prematurely firing or busy-spinning.
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let target = start + Duration::from_secs(5);
            let mut timer = pin!(ArmedTimer::<std::future::Ready<()>>::new());
            let arm_count = AtomicUsize::new(0);
            let mut cx = Context::from_waker(Waker::noop());

            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        target,
                        FakeRuntime::now,
                        |_dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            std::future::ready(())
                        },
                        &mut cx,
                    )
                    .is_pending()
            );
            assert_eq!(
                arm_count.load(Ordering::SeqCst),
                2,
                "poll_until_mono_deadline must re-arm once then yield cooperatively"
            );

            rt.advance(Duration::from_secs(5));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        target,
                        FakeRuntime::now,
                        |_dl| std::future::ready(()),
                        &mut cx,
                    )
                    .is_ready()
            );
        });
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn build_dns_quic_client_config_rejects_tls12_only_connector_without_panicking() {
        let tls12_only = RustlsConnector::with_webpki_roots_versioned(&[&rustls::version::TLS12]);
        let dns_tls = DnsTlsConfig::from_connector(&tls12_only);
        let err = build_dns_quic_client_config(
            dns_tls.doq_client_config(),
            TransportConfig::default(),
            b"doq",
        )
        .unwrap_err();
        assert_eq!(err.tls_kind(), Some(DnsTlsKind::InvalidInput));
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn virtual_quic_handshake_pto_recovery_idle_param_and_spoof_guard_on_fake_runtimes() {
        // 1. Send runtime (`FakeRuntime`): drop first Client Initial so QUIC
        //    PTO timer must fire on virtual clock advance, then verify peer
        //    `max_idle_timeout` extraction and spoofed-datagram immunity.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            // Drop the first client Initial packet to force PTO retransmission!
            fabric.drop_next_client_packets(1);

            let (client_tls, server_cfg) =
                build_virtual_doq_tls(Some(Duration::from_secs(7)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric.clone(),
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let client_cfg = build_dns_quic_client_config(
                client_tls.doq_client_config(),
                TransportConfig::default(),
                b"doq",
            )
            .unwrap();
            let connect_res = Arc::new(parking_lot::Mutex::new(None));
            let connect_res_bg = Arc::clone(&connect_res);
            FakeRuntime::spawn_send(async move {
                let est = connect_dns_quic::<VirtualUdpTransport>(
                    "127.0.0.1:853".parse().unwrap(),
                    "virtual.doq.test",
                    client_cfg,
                )
                .await
                .unwrap();
                *connect_res_bg.lock() = Some(est);
            });

            // Before advancing virtual clock, Initial was dropped so handshake is still pending.
            rt.run_until_stalled();
            assert!(connect_res.lock().is_none());

            // Advance virtual clock across PTO -> handshake completes with 0 ms wall time!
            for _ in 0..5 {
                rt.advance_and_drive(Duration::from_millis(500));
                if connect_res.lock().is_some() {
                    break;
                }
            }
            let mut est = connect_res
                .lock()
                .take()
                .expect("QUIC handshake must recover from lost Initial via PTO");
            assert!(est.proto.is_connected());
            assert_eq!(
                est.proto.negotiated_alpn().as_deref(),
                Some(b"doq".as_slice())
            );
            assert_eq!(
                est.proto.peer_max_idle_timeout(),
                Some(Duration::from_secs(7)),
                "must extract server's negotiated max_idle_timeout transport parameter"
            );
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // Injecting a spoofed unauthenticated datagram must NOT advance
            // `last_server_activity`.
            let activity_before = est.proto.last_server_activity;
            rt.advance(Duration::from_secs(2));
            let later = FakeRuntime::now();
            est.proto
                .handle_datagram(later, &[0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
            assert_eq!(
                est.proto.last_server_activity, activity_before,
                "unauthenticated datagram must not reset last_server_activity"
            );
        });

        // 2. !Send local runtime (`FakeLocalRuntime`): verifies zero + Send bounds.
        FakeLocalRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_doq_tls(Some(Duration::from_secs(12)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeLocalRuntime::spawn_local(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let client_cfg = build_dns_quic_client_config(
                client_tls.doq_client_config(),
                crate::dns::driver::doq::doq_transport_config(Duration::from_secs(30)),
                b"doq",
            )
            .unwrap();
            let est = rt.block_on(async move {
                connect_dns_quic::<VirtualUdpTransport>(
                    "127.0.0.1:853".parse().unwrap(),
                    "virtual.doq.test",
                    client_cfg,
                )
                .await
                .unwrap()
            });
            rt.run_until_stalled();
            assert!(est.proto.is_connected());
            assert_eq!(
                est.proto.peer_max_idle_timeout(),
                Some(Duration::from_secs(12))
            );
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            //= references/rfc/rfc9250.txt#section-4.3.3
            //= type=test
            //# *  a client or a server attempts to open a unidirectional QUIC stream
            //#
            //# *  a server attempts to open a server-initiated bidirectional QUIC
            //#    stream
            assert_eq!(
                stats.server_open_uni_blocked.load(Ordering::SeqCst),
                1,
                "DoQ client must advertise 0 server-initiated unidirectional streams (RFC 9250 §4.3.3 / RFC 9000 §4.6)"
            );
            assert_eq!(
                stats.server_open_bidi_blocked.load(Ordering::SeqCst),
                1,
                "DoQ client must advertise 0 server-initiated bidirectional streams (RFC 9250 §4.3.3 / RFC 9000 §4.6)"
            );
        });

        // 3. RFC 9001 §8.1: when a server selects an incompatible ALPN (or omits
        //    ALPN when rustls does not fail first), `StrictAlpnQuicSession` MUST
        //    immediately abort the handshake with QUIC transport CONNECTION_CLOSE
        //    error 0x0178 (no_application_protocol) and surface AlpnMismatch.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_doq_tls(Some(Duration::from_secs(30)), &[b"h2"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            // Offer both `doq` and `h2` in rustls so the server accepts `h2`
            // without a server-side alert, exercising `StrictAlpnQuicSession`'s
            // client-side RFC 9001 §8.1 `0x0178` abort directly.
            let mut multi_alpn_tls = (*client_tls.doq_client_config()).clone();
            multi_alpn_tls.alpn_protocols = vec![b"doq".to_vec(), b"h2".to_vec()];
            let client_cfg = build_dns_quic_client_config(
                Arc::new(multi_alpn_tls),
                crate::dns::driver::doq::doq_transport_config(Duration::from_secs(30)),
                b"doq",
            )
            .unwrap();
            let err = rt
                .block_on(connect_dns_quic::<VirtualUdpTransport>(
                    "127.0.0.1:853".parse().unwrap(),
                    "virtual.doq.test",
                    client_cfg,
                ))
                .err()
                .expect("server selecting incompatible ALPN `h2` must fail with AlpnMismatch");
            rt.run_until_stalled();
            assert_eq!(err.tls_kind(), Some(DnsTlsKind::AlpnMismatch));
            //= references/rfc/rfc9001.txt#section-8.1
            //= type=test
            //# When using ALPN, endpoints MUST immediately close a connection (see
            //# Section 10.2 of [QUIC-TRANSPORT]) with a no_application_protocol TLS
            //# alert (QUIC error code 0x0178; see Section 4.8) if an application
            //# protocol is not negotiated.  While [ALPN] only specifies that servers
            //# use this alert, QUIC clients MUST use error 0x0178 to terminate a
            //# connection when ALPN negotiation fails.
            let expected_0x0178 = u64::from(TransportErrorCode::crypto(
                TLS_ALERT_NO_APPLICATION_PROTOCOL,
            ));
            assert_eq!(expected_0x0178, 0x0178);
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            assert!(
                stats.has_transport_close_code(expected_0x0178),
                "server must observe client RFC 9001 §8.1 transport close 0x0178, saw {:?}, app={:?}, client_err={err:?}",
                stats.transport_close_codes(),
                stats.close_codes(),
            );
            assert!(
                stats.close_codes().is_empty(),
                "must send transport CONNECTION_CLOSE(0x0178), not application DOQ_PROTOCOL_ERROR"
            );
        });

        // 4. Real `doq_client_config()` (`alpn_protocols = ["doq"]`) against a
        //    server that omits ALPN also terminates with RFC 9001 §8.1 `0x0178`
        //    (`DnsTlsKind::AlpnMismatch`), even with `check_selected_alpn = false`
        //    delegated to `StrictAlpnQuicSession`.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_doq_tls(Some(Duration::from_secs(30)), &[]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let client_cfg = build_dns_quic_client_config(
                client_tls.doq_client_config(),
                crate::dns::driver::doq::doq_transport_config(Duration::from_secs(30)),
                b"doq",
            )
            .unwrap();
            let err = rt
                .block_on(connect_dns_quic::<VirtualUdpTransport>(
                    "127.0.0.1:853".parse().unwrap(),
                    "virtual.doq.test",
                    client_cfg,
                ))
                .err()
                .expect("server omitting ALPN must fail with AlpnMismatch");
            rt.run_until_stalled();
            assert_eq!(err.tls_kind(), Some(DnsTlsKind::AlpnMismatch));
        });
    }
}
