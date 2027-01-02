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
//! - Clean [`QuicSessionHandler`] seam driving RFC 9250 DoQ and RFC 8484 DoH3
//!   sessions.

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
    DatagramEvent, Endpoint, EndpointConfig, Event, FinishError, IdleTimeout, NoneTokenStore,
    ReadError, ReadableError, Side, StreamEvent, StreamId, TransportConfig, TransportError,
    TransportErrorCode, VarInt, WriteError,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{WSAEMSGSIZE, WSAENOBUFS};

use super::transport::{DnsTransport, UDP_RECV_BUF_LEN, map_connect_error, map_io_error};
use crate::core::time::MonoTime;
use crate::dns::proto::pool_conn::clamp_dns_quic_idle_timeout;
use crate::dns::{DnsError, DnsQuicKind, DnsTlsKind};
use crate::error::HttpProtocolError;
use crate::quic::QuinnInstantBridge;
use crate::runtime::time::poll_until_mono_deadline;

/// Maximum consecutive active I/O / event passes inside one `poll_fn` turn
/// before cooperatively yielding to single-threaded executors (`CompioRuntime`,
/// `SmolRuntime`, `FakeRuntime`).
const MAX_QUIC_DRIVER_PASSES: usize = 16;

/// Maximum stateless response datagrams queued in response to incoming packets.
const MAX_STATELESS_TX_QUEUE: usize = 8;

/// Maximum best-effort transmits flushed when closing a QUIC connection locally.
pub(super) const MAX_CLOSE_FLUSH_PACKETS: usize = 2;

/// Default QUIC idle timeout for unpooled inline DNS-over-QUIC / DoH3 exchanges.
pub(super) const DEFAULT_INLINE_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-stream QUIC receive window (128 KiB > 65,537-byte maximum framed DNS
/// message size / 65,535-byte DoH3 payload + 16 KiB HTTP/3 header cap).
const DNS_QUIC_STREAM_RECV_WINDOW_BYTES: u32 = 128 * 1024;

/// Connection-level QUIC receive window (1 MiB) allowing concurrent in-flight
/// DNS queries while bounding peer memory consumption.
const DNS_QUIC_CONN_RECV_WINDOW_BYTES: u32 = 1024 * 1024;

/// Maximum bytes read per `chunks.next(...)` pull on a DNS QUIC receive stream.
const DNS_QUIC_STREAM_READ_CHUNK_BYTES: usize = 8192;

/// Construct a hardened `quinn_proto::TransportConfig` shared by DNS-over-QUIC
/// (`max_concurrent_uni_streams = 0`) and DNS-over-HTTP/3
/// (`max_concurrent_uni_streams = 16`):
/// - Clamps and negotiates `idle_timeout` without spurious keep-alive probes
/// - Advertises `0` server-initiated bidirectional streams
/// - Disables QUIC DATAGRAM frames and DPLPMTUD probes
/// - Bounds per-stream and connection receive windows.
pub(super) fn dns_quic_transport_config(
    idle_timeout: Duration,
    max_concurrent_uni_streams: u32,
) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    let clamped = clamp_dns_quic_idle_timeout(idle_timeout);
    if let Ok(timeout) = IdleTimeout::try_from(clamped) {
        cfg.max_idle_timeout(Some(timeout));
    }
    cfg.keep_alive_interval(None);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(0));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(max_concurrent_uni_streams));
    cfg.datagram_receive_buffer_size(None);
    cfg.mtu_discovery_config(None);
    cfg.stream_receive_window(VarInt::from_u32(DNS_QUIC_STREAM_RECV_WINDOW_BYTES));
    cfg.receive_window(VarInt::from_u32(DNS_QUIC_CONN_RECV_WINDOW_BYTES));
    cfg
}

/// Ordered chunk read outcome returned by [`read_dns_quic_chunk`].
pub(super) enum DnsQuicChunk {
    Data(Bytes),
    Fin,
    Blocked,
    Reset(VarInt),
    IllegalOrderedRead,
    ClosedStream,
}

/// Pull one ordered chunk from QUIC receive stream `id` and finalize the read
/// cursor immediately so `quinn-proto` issues `MAX_STREAM_DATA` / `MAX_DATA`
/// flow-control updates promptly.
pub(super) fn read_dns_quic_chunk(proto: &mut DnsQuicProto, id: StreamId) -> DnsQuicChunk {
    let step = match proto.conn.recv_stream(id).read(true) {
        Ok(mut chunks) => {
            let next = chunks.next(DNS_QUIC_STREAM_READ_CHUNK_BYTES);
            let _ = chunks.finalize();
            next
        }
        Err(ReadableError::IllegalOrderedRead) => return DnsQuicChunk::IllegalOrderedRead,
        Err(ReadableError::ClosedStream) => return DnsQuicChunk::ClosedStream,
    };
    match step {
        Ok(Some(chunk)) => DnsQuicChunk::Data(chunk.bytes),
        Ok(None) => DnsQuicChunk::Fin,
        Err(ReadError::Blocked) => DnsQuicChunk::Blocked,
        Err(ReadError::Reset(code)) => DnsQuicChunk::Reset(code),
    }
}

/// Drop guard ensuring any cancelled inline or pooled DNS QUIC driver future
/// sends a best-effort synchronous `CONNECTION_CLOSE(close_code)` before
/// closing its UDP socket.
pub(super) struct CloseOnDropQuic<T: DnsTransport> {
    pub(super) sock: T::UdpSocket,
    pub(super) proto: DnsQuicProto,
    pub(super) close_code: VarInt,
    pub(super) closed: bool,
}

impl<T: DnsTransport> Drop for CloseOnDropQuic<T> {
    fn drop(&mut self) {
        if !self.closed && self.proto.is_connected() {
            //= references/rfc/rfc9250.txt#section-4.4
            //# A client that has outstanding queries SHOULD close
            //# the connection explicitly using QUIC's CONNECTION_CLOSE mechanism and
            //# the DoQ error code DOQ_NO_ERROR.
            close_and_try_flush_dns_quic_sync::<T>(
                &self.sock,
                &mut self.proto,
                self.close_code,
                b"cancelled",
            );
        }
    }
}

/// Progress reported by [`QuicStreamWriter::drive`].
pub(super) enum SendProgress {
    Complete,
    Blocked,
    Stopped(VarInt),
    ClosedStream,
}

/// Shared non-blocking writer driving one contiguous payload onto a QUIC send
/// stream, optionally terminating it with `STREAM FIN`.
pub(super) struct QuicStreamWriter {
    frame: Bytes,
    written: usize,
    finish_on_complete: bool,
    pub(super) finished: bool,
}

impl QuicStreamWriter {
    /// Construct a writer that sends `frame` and closes the send half with
    /// `STREAM FIN` (used by DoQ query streams and DoH3 request streams).
    pub(super) fn new_with_fin(frame: Bytes) -> Self {
        Self {
            frame,
            written: 0,
            finish_on_complete: true,
            finished: false,
        }
    }

    /// Construct a writer that sends `frame` while leaving the send half open
    /// (used by the client HTTP/3 unidirectional control stream, RFC 9114 §6.2.1).
    #[cfg(feature = "doh3")]
    pub(super) fn new_without_fin(frame: Bytes) -> Self {
        Self {
            frame,
            written: 0,
            finish_on_complete: false,
            finished: false,
        }
    }

    /// Mark the send half finished (for example after an HTTP/3 server sends
    /// `STOP_SENDING` on a request stream to emit an early response per
    /// RFC 9114 §4.1).
    #[cfg(feature = "doh3")]
    pub(super) fn mark_finished(&mut self) {
        self.finished = true;
    }

    pub(super) fn drive(&mut self, proto: &mut DnsQuicProto, id: StreamId) -> SendProgress {
        if self.finished {
            return SendProgress::Complete;
        }
        while self.written < self.frame.len() {
            match proto
                .conn
                .send_stream(id)
                .write(&self.frame[self.written..])
            {
                Ok(n) => self.written += n,
                Err(WriteError::Blocked) => return SendProgress::Blocked,
                Err(WriteError::Stopped(code)) => return SendProgress::Stopped(code),
                Err(WriteError::ClosedStream) => return SendProgress::ClosedStream,
            }
        }
        if !self.finish_on_complete {
            self.finished = true;
            return SendProgress::Complete;
        }
        //= references/rfc/rfc9250.txt#section-4.2
        //# The client MUST send the DNS query over the selected stream and MUST
        //# indicate through the STREAM FIN mechanism that no further data will
        //# be sent on that stream.
        match proto.conn.send_stream(id).finish() {
            Ok(()) => {
                self.finished = true;
                SendProgress::Complete
            }
            Err(FinishError::Stopped(code)) => SendProgress::Stopped(code),
            Err(FinishError::ClosedStream) => SendProgress::ClosedStream,
        }
    }
}

/// RFC 9001 §4.8 base code for QUIC `CRYPTO_ERROR` transport errors (`0x0100`).
const QUIC_CRYPTO_ERROR_BASE: u64 = 0x0100;
/// RFC 9001 §4.8 upper bound for QUIC `CRYPTO_ERROR` (`0x01ff`).
const QUIC_CRYPTO_ERROR_MAX: u64 = 0x01ff;
/// TLS 1.3 `no_application_protocol` alert description (RFC 7301 §3.2).
#[cfg(test)]
pub(in crate::dns::driver) const TLS_ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;
#[cfg(not(test))]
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
    tls_config: &rustls::ClientConfig,
    transport: TransportConfig,
    expected_alpn: &'static [u8],
) -> Result<ClientConfig, DnsError> {
    // Delegate ALPN verification to `StrictAlpnQuicSession` so both omitted
    // ALPN and an unoffered/incompatible server-selected ALPN emit RFC 9001
    // §8.1 `0x0178` (`no_application_protocol` -> `DnsTlsKind::AlpnMismatch`)
    // rather than rustls's default `0x012f` (`illegal_parameter`).
    let mut cfg = tls_config.clone();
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
///
/// Quarantines `quinn-proto`'s `std::time::Instant` strictly behind
/// [`QuinnInstantBridge`] so all DNS-over-QUIC state and driver timestamps
/// operate exclusively on [`MonoTime`].
pub(super) struct DnsQuicProto {
    server_addr: SocketAddr,
    endpoint: Endpoint,
    conn_handle: ConnectionHandle,
    pub(super) conn: Connection,
    bridge: QuinnInstantBridge,
    /// Latched `(mono_target, quinn_deadline)` for `Timer::Close` when a closed
    /// connection's drain timer lies past bridge saturation or `MonoTime::MAX`.
    overflowed_close: Option<(MonoTime, Instant)>,
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    pub(super) last_server_activity: MonoTime,
    connected: bool,
    tx_queue: VecDeque<Vec<u8>>,
    tx_scratch: Vec<u8>,
    response_buf: Vec<u8>,
}

enum DnsQuicTimeout {
    None,
    Due {
        /// Underlying `quinn-proto` deadline when `deadline_quinn <= quinn_now`,
        /// or `None` when a latched `overflowed_close` is ready to drain.
        deadline_quinn: Option<Instant>,
        saturated: bool,
    },
    At(MonoTime),
}

impl DnsQuicProto {
    /// Initiate a new client QUIC handshake state targeting `server_addr` with
    /// TLS SNI `server_name` and `client_config` (constructed via
    /// [`build_dns_quic_client_config`] for strict RFC 9001 §8.1 ALPN enforcement).
    pub(super) fn new_client(
        now: MonoTime,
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
        let bridge = QuinnInstantBridge::new(now);
        let quinn_now = bridge.to_quinn(now);
        let mut endpoint = Endpoint::new(Arc::new(endpoint_config), None, false, None);
        let (conn_handle, conn) = endpoint
            .connect(quinn_now, client_config, server_addr, server_name)
            .map_err(|err| map_quic_connect_error(&err))?;

        Ok(Self {
            server_addr,
            endpoint,
            conn_handle,
            conn,
            bridge,
            overflowed_close: None,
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
    pub(super) fn close_local(&mut self, now: MonoTime, error_code: VarInt, reason: &[u8]) {
        self.overflowed_close = None;
        let quinn_now = self.bridge.to_quinn(now);
        self.conn
            .close(quinn_now, error_code, Bytes::copy_from_slice(reason));
    }

    /// Returns `true` if the peer has delivered any QUIC `STOP_SENDING` frame
    /// on this connection (including after a short request stream has already
    /// reached `DataRecvd` where `quinn-proto` no longer emits
    /// `StreamEvent::Stopped`).
    #[cfg(feature = "doq")]
    pub(super) fn peer_sent_stop_sending(&self) -> bool {
        self.conn.stats().frame_rx.stop_sending > 0
    }

    /// Inspect the exact peer `STOP_SENDING` application error code recorded on
    /// `stream_id`, if still available in `quinn-proto`'s send stream state.
    #[cfg(feature = "doq")]
    pub(super) fn peer_stop_sending_code(&mut self, stream_id: Option<StreamId>) -> Option<u64> {
        let id = stream_id?;
        self.conn
            .send_stream(id)
            .stopped()
            .ok()
            .flatten()
            .map(VarInt::into_inner)
    }

    fn handle_datagram(&mut self, now: MonoTime, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let quinn_now = self.bridge.to_quinn(now);
        self.response_buf.clear();
        let data = BytesMut::from(bytes);
        match self.endpoint.handle(
            quinn_now,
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
                        self.last_server_activity = self.last_server_activity.max(now);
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

    pub(super) fn next_transmit(&mut self, now: MonoTime) -> Option<Vec<u8>> {
        if let Some(pkt) = self.tx_queue.pop_front() {
            return Some(pkt);
        }
        let quinn_now = self.bridge.to_quinn(now);
        let mut buf = std::mem::take(&mut self.tx_scratch);
        buf.clear();
        if let Some(tx) = self.conn.poll_transmit(quinn_now, 1, &mut buf) {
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

    /// Evaluate the next `quinn-proto` timer deadline safely on [`MonoTime`],
    /// checking due-ness in `quinn-proto`'s `Instant` domain, latching
    /// `overflowed_close` when a closed connection's `Timer::Close` lies past
    /// bridge saturation or [`MonoTime::MAX`], and returning
    /// [`DnsQuicTimeout::None`] for unreachable open-connection deadlines.
    fn poll_timeout_status(&mut self, now: MonoTime) -> DnsQuicTimeout {
        let Some(deadline_quinn) = self.conn.poll_timeout() else {
            self.overflowed_close = None;
            return DnsQuicTimeout::None;
        };
        let (quinn_now, saturated) = self.bridge.to_quinn_checked(now);
        if deadline_quinn <= quinn_now {
            self.overflowed_close = None;
            return DnsQuicTimeout::Due {
                deadline_quinn: Some(deadline_quinn),
                saturated,
            };
        }
        if !saturated && let Some(target) = self.bridge.to_mono_checked(deadline_quinn) {
            self.overflowed_close = None;
            return DnsQuicTimeout::At(target);
        }
        // Either the bridge saturated at its host `Instant` headroom ceiling or
        // `deadline_quinn` maps past `MonoTime::MAX`.
        //
        // For a closed (Closing/Draining) connection, `Timer::Close` is the
        // sole armed timer in `quinn-proto`: latch its relative duration onto
        // `MonoTime` so the connection deterministically transitions to
        // `State::Drained` instead of leaking.
        if self.conn.is_closed() && !self.conn.is_drained() {
            let target = match self.overflowed_close {
                Some((latched_target, latched_q)) if latched_q == deadline_quinn => latched_target,
                _ => {
                    let delta = deadline_quinn.saturating_duration_since(quinn_now);
                    let target = now.saturating_add(delta);
                    self.overflowed_close = Some((target, deadline_quinn));
                    target
                }
            };
            return if now >= target {
                DnsQuicTimeout::Due {
                    deadline_quinn: None,
                    saturated,
                }
            } else {
                DnsQuicTimeout::At(target)
            };
        }
        // Open connection with an unreachable deadline past bridge saturation
        // or `MonoTime::MAX`: park cleanly rather than busy-spinning.
        self.overflowed_close = None;
        DnsQuicTimeout::None
    }

    /// Return the next reachable [`MonoTime`] deadline (returning `Some(now)`
    /// when already due and `None` when no timer is armed or an open
    /// connection's timer is unreachable past saturation or [`MonoTime::MAX`]).
    #[cfg(test)]
    pub(super) fn poll_timeout(&mut self, now: MonoTime) -> Option<MonoTime> {
        match self.poll_timeout_status(now) {
            DnsQuicTimeout::None => None,
            DnsQuicTimeout::Due { .. } => Some(now),
            DnsQuicTimeout::At(target) => Some(target),
        }
    }

    /// Fire any due `quinn-proto` timer at `now`, including a previously
    /// latched `overflowed_close` once `now >= target`.
    ///
    /// Returns `(ran_timeout, stuck_timeout_quinn_now)` where
    /// `stuck_timeout_quinn_now` is `Some(quinn_now)` when
    /// `conn.handle_timeout(quinn_now)` ran on a still-undrained connection.
    fn handle_timeout_if_due(
        &mut self,
        now: MonoTime,
        timeout_due: bool,
    ) -> (bool, Option<Instant>) {
        if let Some((target, fire_quinn)) = self.overflowed_close {
            if !self.conn.is_closed()
                || self.conn.is_drained()
                || self.conn.poll_timeout() != Some(fire_quinn)
            {
                self.overflowed_close = None;
            } else if now >= target {
                self.overflowed_close = None;
                self.conn.handle_timeout(fire_quinn);
                return (true, None);
            } else {
                return (false, None);
            }
        }
        if self.conn.is_drained() {
            return (false, None);
        }
        let quinn_now = self.bridge.to_quinn(now);
        if timeout_due || self.conn.poll_timeout().is_some_and(|d| d <= quinn_now) {
            self.conn.handle_timeout(quinn_now);
            let stuck = (!self.conn.is_drained()).then_some(quinn_now);
            return (true, stuck);
        }
        (false, None)
    }

    /// Advance `quinn-proto` timers at `now`.
    #[cfg(test)]
    pub(super) fn handle_timeout(&mut self, now: MonoTime) {
        let _ = self.handle_timeout_if_due(now, true);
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
        now: MonoTime,
    ) -> ControlFlow<Self::Output>;

    /// Invoked once when the QUIC + TLS 1.3 handshake completes and ALPN
    /// verification succeeds.
    fn on_connected(
        &mut self,
        _proto: &mut DnsQuicProto,
        _now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        ControlFlow::Continue(())
    }

    /// Invoked for each `quinn_proto::StreamEvent` emitted by the connection.
    fn on_stream_event(
        &mut self,
        proto: &mut DnsQuicProto,
        event: StreamEvent,
        now: MonoTime,
    ) -> ControlFlow<Self::Output>;

    /// Invoked when the QUIC connection terminates or encounters a fatal socket
    /// or ALPN error. Receives `proto` so HTTP/3 handlers can drain buffered
    /// control-stream `GOAWAY` frames before failing active streams.
    fn on_terminal_error(
        &mut self,
        proto: &mut DnsQuicProto,
        error: DnsError,
        now: MonoTime,
    ) -> Self::Output;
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
            _now: MonoTime,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_connected(
            &mut self,
            _proto: &mut DnsQuicProto,
            _now: MonoTime,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Break(Ok(()))
        }

        fn on_stream_event(
            &mut self,
            _proto: &mut DnsQuicProto,
            _event: StreamEvent,
            _now: MonoTime,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_terminal_error(
            &mut self,
            _proto: &mut DnsQuicProto,
            error: DnsError,
            _now: MonoTime,
        ) -> Self::Output {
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

/// Backoff bounds when `quinn-proto` keeps returning an already-expired
/// deadline (`deadline <= handled_quinn_now`) with zero transmit/receive
/// progress (e.g. `Timer::LossDetection` masked by `Timer::Pacing` or blocked
/// TX), consistent with `crate::quic::connection`.
const STUCK_IDLE_BACKOFF_MIN: Duration = Duration::from_millis(1);
const STUCK_IDLE_BACKOFF_MAX: Duration = Duration::from_millis(100);
const STUCK_TX_BLOCKED_BACKOFF_MIN: Duration = Duration::from_millis(100);
const STUCK_TX_BLOCKED_BACKOFF_MAX: Duration = Duration::from_secs(1);
const MAX_STUCK_BACKOFF_SHIFT: u8 = 10;

/// Poll an active outbound `udp_send` slot, recycling its buffer and mapping
/// fatal UDP send errors on completion.
///
/// Returns `Poll::Pending` while the send is still in flight,
/// `Poll::Ready(Ok(true))` when a send completed (or suffered a non-fatal
/// transient UDP error such as `ENOBUFS`), `Poll::Ready(Ok(false))` when no
/// send was active, or `Poll::Ready(Err(fatal))` on a fatal socket error.
fn poll_dns_quic_send_slot<F>(
    mut send_slot: Pin<&mut Option<F>>,
    proto: &mut DnsQuicProto,
    cx: &mut Context<'_>,
) -> Poll<Result<bool, DnsError>>
where
    F: Future<Output = (io::Result<usize>, Vec<u8>)>,
{
    let Some(fut) = send_slot.as_mut().as_pin_mut() else {
        return Poll::Ready(Ok(false));
    };
    match fut.poll(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready((res, buf)) => {
            send_slot.set(None);
            proto.recycle_tx_buf(buf);
            match res {
                Ok(_) => Poll::Ready(Ok(true)),
                Err(err) => match classify_udp_send_error(err, proto.connected) {
                    Some(fatal) => Poll::Ready(Err(fatal)),
                    None => Poll::Ready(Ok(true)),
                },
            }
        }
    }
}

/// Drive a latched `deferred_connect_out` to completion once any already-active
/// outbound `send_slot` finishes, mapping fatal UDP send errors through
/// `handler.on_terminal_error`.
fn poll_deferred_connect_out<F, H>(
    deferred_connect_out: &mut Option<H::Output>,
    send_slot: Pin<&mut Option<F>>,
    proto: &mut DnsQuicProto,
    handler: &mut H,
    now: MonoTime,
    cx: &mut Context<'_>,
) -> Option<Poll<H::Output>>
where
    F: Future<Output = (io::Result<usize>, Vec<u8>)>,
    H: QuicSessionHandler,
{
    let out = deferred_connect_out.take()?;
    Some(match poll_dns_quic_send_slot(send_slot, proto, cx) {
        Poll::Pending => {
            *deferred_connect_out = Some(out);
            Poll::Pending
        }
        Poll::Ready(Ok(_)) => Poll::Ready(out),
        Poll::Ready(Err(fatal)) => Poll::Ready(handler.on_terminal_error(proto, fatal, now)),
    })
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
    let mut flush_before_overflow_drain = false;
    let mut deferred_connect_out: Option<H::Output> = None;

    poll_fn(|cx| {
        if let Some(poll) = poll_deferred_connect_out(
            &mut deferred_connect_out,
            send_slot.as_mut(),
            proto,
            handler,
            T::now(),
            cx,
        ) {
            return poll;
        }
        if flush_before_overflow_drain {
            flush_before_overflow_drain = false;
            if let Poll::Ready(Err(fatal)) = poll_dns_quic_send_slot(send_slot.as_mut(), proto, cx)
            {
                return Poll::Ready(handler.on_terminal_error(proto, fatal, T::now()));
            }
        }
        let mut timeout_due = timer_slot
            .as_mut()
            .poll_existing(T::now, T::sleep_until, cx);

        for pass in 0..MAX_QUIC_DRIVER_PASSES {
            let now = T::now();
            if timer_slot.as_mut().take_if_due(now) {
                timeout_due = true;
            }
            if let ControlFlow::Break(out) = handler.on_poll(proto, cx, now) {
                return Poll::Ready(out);
            }

            let mut progressed = false;
            let mut received_datagram = false;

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
                        received_datagram = true;
                        timer_slot.as_mut().reset_stuck_backoff();
                    }
                    Err(err) => {
                        buf.clear();
                        spare_recv_buf = Some(buf);
                        if let Some(fatal) = classify_udp_recv_error(err, proto.connected) {
                            return Poll::Ready(handler.on_terminal_error(proto, fatal, T::now()));
                        }
                        progressed = true;
                    }
                }
            }

            // 2. Drive due QUIC timers (loss detection, PTO, handshake, idle,
            //    and previously latched overflowed-close timers).
            let timer_now = T::now();
            let (ran_timeout, raw_stuck) = proto.handle_timeout_if_due(timer_now, timeout_due);
            timeout_due = false;
            let stuck_timeout_quinn_now = if ran_timeout && !received_datagram {
                raw_stuck
            } else {
                None
            };
            if ran_timeout {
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
                            if send_slot.is_none() {
                                return Poll::Ready(out);
                            }
                            // Wait for the already-submitted outbound `send_slot`
                            // future to finish before returning so completion-based
                            // I/O (io_uring/IOCP) never drops an in-flight
                            // handshake transmit, while immediately stopping
                            // `proto.conn.poll()` and `recv_slot` so early
                            // 0.5-RTT/1-RTT stream events remain queued for the
                            // session driver.
                            deferred_connect_out = Some(out);
                            break;
                        }
                    }
                    Event::ConnectionLost { reason } => {
                        return Poll::Ready(handler.on_terminal_error(
                            proto,
                            map_quic_connection_error(&reason),
                            ev_now,
                        ));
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

            if let Some(poll) = poll_deferred_connect_out(
                &mut deferred_connect_out,
                send_slot.as_mut(),
                proto,
                handler,
                T::now(),
                cx,
            ) {
                return poll;
            }

            if proto.conn.is_drained() {
                return Poll::Ready(handler.on_terminal_error(
                    proto,
                    map_quic_connection_error(&ConnectionError::LocallyClosed),
                    T::now(),
                ));
            }

            // 5. Flush outbound QUIC datagrams (at most one active `udp_send`
            //    at a time so completion-based runtimes retain natural
            //    backpressure and zero buffer churn).
            let mut tx_progressed = false;
            if send_slot.is_none() {
                proto.pump_endpoint_events();
                if let Some(pkt) = proto.next_transmit(T::now()) {
                    send_slot.set(Some(T::udp_send(sock, pkt)));
                }
            }
            match poll_dns_quic_send_slot(send_slot.as_mut(), proto, cx) {
                Poll::Ready(Ok(true)) => {
                    progressed = true;
                    tx_progressed = true;
                }
                Poll::Ready(Ok(false)) | Poll::Pending => {}
                Poll::Ready(Err(fatal)) => {
                    return Poll::Ready(handler.on_terminal_error(proto, fatal, T::now()));
                }
            }
            let tx_blocked = send_slot.is_some();

            // 6. Re-arm QUIC timer AFTER `poll_transmit` so newly armed PTO /
            //    loss-detection / idle / overflowed-close deadlines are ALWAYS
            //    registered before returning `Poll::Pending`, while guarding
            //    against stuck `deadline_quinn <= handled_quinn_now` spinning.
            let arm_now = T::now();
            let timer_context = if tx_progressed {
                TimerContext::TxProgressed
            } else if tx_blocked {
                TimerContext::TxBlocked {
                    stuck_at: stuck_timeout_quinn_now,
                }
            } else {
                TimerContext::Idle {
                    stuck_at: stuck_timeout_quinn_now,
                }
            };
            match arm_or_check_quic_timer::<T>(
                proto,
                timer_slot.as_mut(),
                arm_now,
                timer_context,
                cx,
            ) {
                TimerAction::FireNow => {
                    timeout_due = true;
                    progressed = true;
                }
                TimerAction::YieldOnce => {
                    flush_before_overflow_drain = true;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                TimerAction::ParkStuck => {
                    if recv_slot.is_some() {
                        return Poll::Pending;
                    }
                }
                TimerAction::Park => {}
            }

            if !progressed {
                return Poll::Pending;
            }
            if pass + 1 == MAX_QUIC_DRIVER_PASSES {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    })
    .await
}

#[derive(Clone, Copy)]
enum TimerContext {
    TxProgressed,
    TxBlocked { stuck_at: Option<Instant> },
    Idle { stuck_at: Option<Instant> },
}

enum TimerAction {
    FireNow,
    YieldOnce,
    ParkStuck,
    Park,
}

pin_project! {
    /// Pinned monotonic timer state carrying its target [`MonoTime`] deadline
    /// so QUIC driver loops re-arm only when the deadline changes, while
    /// routing sleeps through [`poll_until_mono_deadline`] (bounded by
    /// `MAX_SLEEP_SEGMENT` with early-wake protection, zero `unsafe`, and zero
    /// heap allocation).
    struct ArmedTimer<S> {
        deadline: Option<MonoTime>,
        #[pin]
        sleep: Option<S>,
        stuck_shift: u8,
    }
}

impl<S: Future> ArmedTimer<S> {
    const fn new() -> Self {
        Self {
            deadline: None,
            sleep: None,
            stuck_shift: 0,
        }
    }

    fn clear(self: Pin<&mut Self>) {
        let mut this = self.project();
        *this.deadline = None;
        if this.sleep.is_some() {
            this.sleep.set(None);
        }
    }

    fn reset_stuck_backoff(self: Pin<&mut Self>) {
        *self.project().stuck_shift = 0;
    }

    fn poll_existing(
        self: Pin<&mut Self>,
        now: impl FnMut() -> MonoTime,
        arm: impl FnMut(MonoTime) -> S,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut this = self.project();
        let Some(target) = *this.deadline else {
            return false;
        };
        let ready = poll_until_mono_deadline(now, arm, target, this.sleep.as_mut(), cx);
        if ready.is_ready() {
            *this.deadline = None;
            return true;
        }
        false
    }

    fn take_if_due(self: Pin<&mut Self>, now: MonoTime) -> bool {
        let mut this = self.project();
        if this.deadline.is_some_and(|d| d <= now) {
            *this.deadline = None;
            if this.sleep.is_some() {
                this.sleep.set(None);
            }
            return true;
        }
        false
    }

    fn poll_deadline(
        self: Pin<&mut Self>,
        deadline: MonoTime,
        now: impl FnMut() -> MonoTime,
        arm: impl FnMut(MonoTime) -> S,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let mut this = self.project();
        if *this.deadline != Some(deadline) {
            *this.deadline = Some(deadline);
            this.sleep.set(None);
        }
        let ready = poll_until_mono_deadline(now, arm, deadline, this.sleep.as_mut(), cx);
        if ready.is_ready() {
            *this.deadline = None;
        }
        ready
    }

    /// Arm a backed-off wake timer for a stuck `deadline <= handled_quinn_now`
    /// without pushing an already-armed future deadline further out on
    /// unrelated wakeups.
    fn arm_stuck_backoff(
        self: Pin<&mut Self>,
        now_mono: MonoTime,
        min_backoff: Duration,
        max_backoff: Duration,
        now: impl FnMut() -> MonoTime,
        arm: impl FnMut(MonoTime) -> S,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut this = self.project();
        if let Some(existing) = *this.deadline
            && existing > now_mono
            && existing <= now_mono.saturating_add(max_backoff)
        {
            let ready = poll_until_mono_deadline(now, arm, existing, this.sleep.as_mut(), cx);
            if ready.is_ready() {
                *this.deadline = None;
                return true;
            }
            return false;
        }
        let shift = u32::from((*this.stuck_shift).min(MAX_STUCK_BACKOFF_SHIFT));
        let factor = 1u32 << shift;
        let backoff = min_backoff.saturating_mul(factor).min(max_backoff);
        *this.stuck_shift = (*this.stuck_shift)
            .saturating_add(1)
            .min(MAX_STUCK_BACKOFF_SHIFT);
        if now_mono == MonoTime::MAX {
            *this.deadline = None;
            if this.sleep.is_some() {
                this.sleep.set(None);
            }
            return false;
        }
        let target = now_mono.saturating_add(backoff);
        *this.deadline = Some(target);
        this.sleep.set(None);
        let ready = poll_until_mono_deadline(now, arm, target, this.sleep.as_mut(), cx);
        if ready.is_ready() {
            *this.deadline = None;
            true
        } else {
            false
        }
    }
}

fn arm_or_check_quic_timer<T: DnsTransport>(
    proto: &mut DnsQuicProto,
    mut timer: Pin<&mut ArmedTimer<T::Sleep>>,
    now: MonoTime,
    context: TimerContext,
    cx: &mut Context<'_>,
) -> TimerAction {
    match proto.poll_timeout_status(now) {
        DnsQuicTimeout::Due {
            deadline_quinn: None,
            ..
        } => {
            timer.as_mut().clear();
            timer.reset_stuck_backoff();
            if matches!(context, TimerContext::TxBlocked { .. }) {
                TimerAction::YieldOnce
            } else {
                TimerAction::FireNow
            }
        }
        DnsQuicTimeout::Due {
            deadline_quinn: Some(deadline_q),
            saturated,
        } => {
            let stuck_bounds = match context {
                TimerContext::TxBlocked {
                    stuck_at: Some(handled),
                } if deadline_q <= handled => {
                    Some((STUCK_TX_BLOCKED_BACKOFF_MIN, STUCK_TX_BLOCKED_BACKOFF_MAX))
                }
                TimerContext::Idle {
                    stuck_at: Some(handled),
                } if deadline_q <= handled => {
                    Some((STUCK_IDLE_BACKOFF_MIN, STUCK_IDLE_BACKOFF_MAX))
                }
                _ => None,
            };
            if let Some((min_backoff, max_backoff)) = stuck_bounds {
                if saturated {
                    timer.as_mut().clear();
                    timer.reset_stuck_backoff();
                    return TimerAction::ParkStuck;
                }
                return if timer.arm_stuck_backoff(
                    now,
                    min_backoff,
                    max_backoff,
                    T::now,
                    T::sleep_until,
                    cx,
                ) {
                    TimerAction::FireNow
                } else {
                    TimerAction::ParkStuck
                };
            }
            timer.as_mut().clear();
            timer.reset_stuck_backoff();
            TimerAction::FireNow
        }
        DnsQuicTimeout::At(deadline) => {
            timer.as_mut().reset_stuck_backoff();
            if timer
                .poll_deadline(deadline, T::now, T::sleep_until, cx)
                .is_ready()
            {
                TimerAction::FireNow
            } else {
                TimerAction::Park
            }
        }
        DnsQuicTimeout::None => {
            timer.as_mut().clear();
            timer.reset_stuck_backoff();
            TimerAction::Park
        }
    }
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::task::{Poll, Waker};
    use std::time::{Duration, Instant, SystemTime};

    #[cfg(feature = "doh3")]
    use bytes::Bytes;
    use bytes::BytesMut;
    use parking_lot::Mutex;
    use quinn_proto::crypto::rustls::QuicServerConfig;
    use quinn_proto::{
        Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint,
        EndpointConfig, Event, IdleTimeout, ReadError, ServerConfig, StreamEvent, StreamId,
        TransportConfig, VarInt,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::{ArmedTimer, DnsTransport, QuinnInstantBridge};
    use crate::core::time::MonoTime;
    use crate::dns::DnsError;
    use crate::dns::driver::tls::DnsTlsConfig;
    use crate::dns::driver::transport::FramedDnsQuery;
    #[cfg(feature = "doh3")]
    use crate::h3_proto::error::H3ConnectionClose;
    #[cfg(feature = "doh3")]
    use crate::h3_proto::frame::{
        CONTROL_STREAM_TYPE, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS, FrameAction, FrameDecoder,
        FrameItem, PUSH_STREAM_TYPE, encode_data_header, encode_goaway_frame, encode_headers_frame,
    };
    #[cfg(feature = "doh3")]
    use crate::h3_proto::qpack::{Indexing, encode_empty_prefix, encode_field_line};
    #[cfg(feature = "doh3")]
    use crate::h3_proto::varint;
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
            let certified = rcgen::generate_simple_self_signed(vec![
                "virtual.doq.test".to_owned(),
                "virtual.doh3.test".to_owned(),
            ])
            .unwrap();
            TestCert {
                cert_der: certified.cert.der().to_vec(),
                key_der: certified.signing_key.serialize_der(),
            }
        })
    }

    pub(in crate::dns::driver) fn build_virtual_quic_tls(
        peer_idle_timeout: Option<Duration>,
        alpns: &[&[u8]],
    ) -> (DnsTlsConfig, ServerConfig) {
        let cert = cached_cert();
        let connector =
            RustlsConnector::with_extra_roots(&[Certificate::from_der(cert.cert_der.clone())]);
        let provider = Arc::clone(connector.config().crypto_provider());
        let client_tls = DnsTlsConfig::from_connector(&connector);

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
        recv_errors: HashMap<SocketAddr, VecDeque<io::ErrorKind>>,
        server_waker: Option<Waker>,
        client_wakers: HashMap<SocketAddr, Waker>,
        tx_blocked: bool,
        tx_wakers: Vec<Waker>,
        advance_on_blocked_send: Option<(crate::runtime::fake::FakeClock, Duration)>,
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

        pub(in crate::dns::driver) fn wake_server(&self) {
            let waker = self.inner.lock().server_waker.take();
            if let Some(w) = waker {
                w.wake();
            }
        }

        pub(in crate::dns::driver) fn set_tx_blocked(&self, blocked: bool) {
            let wakers = {
                let mut state = self.inner.lock();
                state.tx_blocked = blocked;
                if blocked {
                    Vec::new()
                } else {
                    std::mem::take(&mut state.tx_wakers)
                }
            };
            for w in wakers {
                w.wake();
            }
        }

        pub(super) fn set_advance_on_blocked_send(
            &self,
            clock: crate::runtime::fake::FakeClock,
            delta: Duration,
        ) {
            self.inner.lock().advance_on_blocked_send = Some((clock, delta));
        }

        pub(super) fn inject_recv_error(&self, to: SocketAddr, kind: io::ErrorKind) {
            let waker = {
                let mut state = self.inner.lock();
                state.recv_errors.entry(to).or_default().push_back(kind);
                state.client_wakers.remove(&to)
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        pub(super) fn alloc_client_socket(&self) -> VirtualUdpSocket {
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

        pub(super) fn take_c2s(&self) -> Vec<(SocketAddr, Vec<u8>)> {
            self.inner.lock().c2s.drain(..).collect()
        }

        #[cfg(feature = "doq")]
        pub(super) fn poll_c2s(
            &self,
            cx: &mut std::task::Context<'_>,
        ) -> Option<(SocketAddr, Vec<u8>)> {
            let mut state = self.inner.lock();
            if let Some(pkt) = state.c2s.pop_front() {
                Some(pkt)
            } else {
                state.server_waker = Some(cx.waker().clone());
                None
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

        pub(super) fn send_s2c(&self, to: SocketAddr, pkt: Vec<u8>) {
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

    impl VirtualUdpSocket {
        pub(super) fn local_addr(&self) -> SocketAddr {
            self.local_addr
        }
    }

    impl Drop for VirtualUdpSocket {
        fn drop(&mut self) {
            let mut state = self.fabric.inner.lock();
            state.s2c.remove(&self.local_addr);
            state.recv_errors.remove(&self.local_addr);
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

        fn now() -> MonoTime {
            FakeRuntime::now()
        }

        fn system_time() -> SystemTime {
            FakeRuntime::system_time()
        }

        fn sleep_until(deadline: MonoTime) -> Self::Sleep {
            FakeRuntime::sleep_until(deadline)
        }

        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
            let fabric = ACTIVE_FABRIC
                .with(|slot| slot.borrow().clone())
                .ok_or_else(|| io::Error::other("no active virtual UDP fabric"))?;
            Ok(fabric.alloc_client_socket())
        }

        async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            poll_fn(|cx| {
                let advance = {
                    let mut state = sock.fabric.inner.lock();
                    if state.tx_blocked {
                        state.tx_wakers.push(cx.waker().clone());
                        state.advance_on_blocked_send.take()
                    } else {
                        return Poll::Ready(());
                    }
                };
                if let Some((clock, delta)) = advance {
                    clock.advance(delta);
                }
                Poll::Pending
            })
            .await;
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
            let outcome = poll_fn(|cx| {
                let mut state = sock.fabric.inner.lock();
                if let Some(errs) = state.recv_errors.get_mut(&sock.local_addr)
                    && let Some(kind) = errs.pop_front()
                {
                    return Poll::Ready(Err(io::Error::from(kind)));
                }
                if let Some(q) = state.s2c.get_mut(&sock.local_addr)
                    && let Some(pkt) = q.pop_front()
                {
                    return Poll::Ready(Ok(pkt));
                }
                state
                    .client_wakers
                    .insert(sock.local_addr, cx.waker().clone());
                Poll::Pending
            })
            .await;
            match outcome {
                Ok(pkt) => {
                    buf.clear();
                    buf.extend_from_slice(&pkt);
                    let len = buf.len();
                    (Ok(len), buf)
                }
                Err(err) => (Err(err), buf),
            }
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

    #[cfg(feature = "doq")]
    #[derive(Clone, Copy)]
    pub(in crate::dns::driver) enum VirtualDoqAction {
        Echo,
        ResetStream(u64),
        HoldForCancel,
        HoldUntilReleased,
        SendMalformedFrame,
    }

    #[cfg(feature = "doh3")]
    #[derive(Clone, Copy)]
    pub(in crate::dns::driver) enum VirtualDoh3Action {
        Echo {
            age: Option<u64>,
            send_1xx: bool,
            send_set_cookie: bool,
        },
        ResetStream(u64),
        PostHeaderReset(u64),
        HoldForCancel,
        Goaway {
            last_stream_id: u64,
        },
        GoawayAndReset {
            last_stream_id: u64,
            reset_code: u64,
        },
        GoawayAndClose {
            last_stream_id: u64,
            close_code: u64,
        },
        PushAndClose {
            close_code: u64,
        },
        CloseConnection(u64),
    }

    #[cfg(feature = "doh3")]
    #[derive(Clone, Default)]
    pub(in crate::dns::driver) struct VirtualDoh3ServerOptions {
        pub(in crate::dns::driver) send_grease_uni_stream: bool,
        pub(in crate::dns::driver) send_grease_control_frame: bool,
        pub(in crate::dns::driver) send_push_stream: bool,
        pub(in crate::dns::driver) close_control_stream: bool,
        pub(in crate::dns::driver) stop_client_control_stream: bool,
        pub(in crate::dns::driver) early_reply_stop_sending: Option<(u64, Vec<u8>)>,
        pub(in crate::dns::driver) peer_max_field_section_size: Option<u64>,
        pub(in crate::dns::driver) goaway_on_connect: Option<u64>,
        pub(in crate::dns::driver) close_on_handshake: Option<u64>,
    }

    #[derive(Default)]
    pub(in crate::dns::driver) struct VirtualServerStats {
        pub(in crate::dns::driver) accepted_connections: AtomicUsize,
        observed_close_codes: Mutex<Vec<u64>>,
        observed_transport_close_codes: Mutex<Vec<u64>>,
        observed_stop_sending_codes: Mutex<Vec<u64>>,
        observed_client_reset_codes: Mutex<Vec<u64>>,
        #[cfg(feature = "doq")]
        early_reply_once: Mutex<Option<Vec<u8>>>,
        #[cfg(feature = "doq")]
        held_doq_released: AtomicBool,
        pub(in crate::dns::driver) queries_received: AtomicUsize,
        #[cfg(feature = "doh3")]
        pub(in crate::dns::driver) client_reset_frames: AtomicUsize,
        #[cfg(feature = "doq")]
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

        #[cfg(feature = "doq")]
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

        #[cfg(feature = "doq")]
        pub(in crate::dns::driver) fn has_client_reset_code(&self, code: u64) -> bool {
            self.observed_client_reset_codes.lock().contains(&code)
        }

        #[cfg(feature = "doq")]
        pub(in crate::dns::driver) fn set_early_reply_once(&self, framed: Vec<u8>) {
            *self.early_reply_once.lock() = Some(framed);
        }

        #[cfg(feature = "doq")]
        pub(in crate::dns::driver) fn release_held_doq(&self) {
            self.held_doq_released.store(true, Ordering::Release);
        }
    }

    #[cfg(feature = "doq")]
    fn drain_virtual_doq_stream<F>(
        handle: ConnectionHandle,
        conn: &mut Connection,
        id: StreamId,
        stream_bufs: &mut HashMap<(ConnectionHandle, StreamId), Vec<u8>>,
        held_replies: &mut Vec<(ConnectionHandle, StreamId, Vec<u8>)>,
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
                VirtualDoqAction::HoldUntilReleased => {
                    held_replies.push((handle, id, framed));
                }
                VirtualDoqAction::SendMalformedFrame => {
                    let _ = conn.send_stream(id).write(&[0x00, 0x00]);
                    let _ = conn.send_stream(id).finish();
                }
            }
        }
    }

    /// Drive a pure in-memory Sans-IO `quinn_proto::Endpoint` server over
    /// `fabric`.
    #[cfg(feature = "doq")]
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
        let mut held_replies: Vec<(ConnectionHandle, StreamId, Vec<u8>)> = Vec::new();
        let mut early_replied_streams: HashSet<(ConnectionHandle, StreamId)> = HashSet::new();
        let mut response_buf = Vec::new();
        let mut tx_buf = Vec::new();
        let server_bridge = QuinnInstantBridge::new(FakeRuntime::now());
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
                    let now = server_bridge.to_quinn(FakeRuntime::now());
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
                    let now = server_bridge.to_quinn(FakeRuntime::now());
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
                                        &mut held_replies,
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
                                    &mut held_replies,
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

                    if stats.held_doq_released.load(Ordering::Acquire) && !held_replies.is_empty() {
                        let mut remaining = Vec::new();
                        for (h, sid, framed) in held_replies.drain(..) {
                            if h == handle {
                                let _ = conn.send_stream(sid).write(&framed);
                                let _ = conn.send_stream(sid).finish();
                                progressed = true;
                            } else {
                                remaining.push((h, sid, framed));
                            }
                        }
                        held_replies = remaining;
                    }

                    loop {
                        tx_buf.clear();
                        if let Some(tx) = conn.poll_transmit(
                            server_bridge.to_quinn(FakeRuntime::now()),
                            1,
                            &mut tx_buf,
                        ) {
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
                    held_replies.retain(|(h, _, _)| *h != handle);
                    early_replied_streams.retain(|(h, _)| *h != handle);
                }

                if let Some(dl) = earliest_deadline {
                    if timer_slot
                        .as_mut()
                        .poll_deadline(
                            server_bridge.to_mono_checked(dl).unwrap_or(MonoTime::MAX),
                            FakeRuntime::now,
                            FakeRuntime::sleep_until,
                            cx,
                        )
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

    #[cfg(feature = "doh3")]
    #[derive(Clone, Copy, Default)]
    struct VirtualH3ResponseOpts {
        age: Option<u64>,
        send_1xx: bool,
        send_set_cookie: bool,
    }

    #[cfg(feature = "doh3")]
    fn encode_virtual_h3_response(body: &[u8], opts: VirtualH3ResponseOpts) -> Vec<u8> {
        let mut out = Vec::new();
        if opts.send_1xx {
            let mut qpack = Vec::new();
            encode_empty_prefix(&mut qpack);
            encode_field_line(&mut qpack, b":status", b"103", Indexing::Default);
            let frame = encode_headers_frame(&qpack).unwrap();
            out.extend_from_slice(&frame);
        }
        let mut qpack = Vec::new();
        encode_empty_prefix(&mut qpack);
        encode_field_line(&mut qpack, b":status", b"200", Indexing::Default);
        encode_field_line(
            &mut qpack,
            b"content-type",
            b"application/dns-message",
            Indexing::Default,
        );
        if let Some(age_secs) = opts.age {
            let age_str = age_secs.to_string();
            encode_field_line(&mut qpack, b"age", age_str.as_bytes(), Indexing::Default);
        }
        if opts.send_set_cookie {
            encode_field_line(
                &mut qpack,
                b"set-cookie",
                b"tracker=ignored; Path=/",
                Indexing::Default,
            );
        }
        let headers_frame = encode_headers_frame(&qpack).unwrap();
        out.extend_from_slice(&headers_frame);
        if !body.is_empty() {
            let (hdr, hdr_len) = encode_data_header(body.len() as u64).unwrap();
            out.extend_from_slice(&hdr[..hdr_len]);
            out.extend_from_slice(body);
        }
        out
    }

    #[cfg(feature = "doh3")]
    fn extract_virtual_h3_request_body(wire: &[u8]) -> Option<Vec<u8>> {
        let mut decoder = FrameDecoder::new();
        let mut unread = Bytes::copy_from_slice(wire);
        let mut body = Vec::new();
        while !unread.is_empty() {
            let item = decoder
                .decode_next(&mut unread, |ft, len| match ft {
                    FRAME_DATA => Ok::<_, H3ConnectionClose>(FrameAction::StreamData),
                    FRAME_HEADERS => Ok(FrameAction::Buffer(len as usize)),
                    _ => Ok(FrameAction::Skip),
                })
                .ok()?;
            match item {
                Some(FrameItem::Data(chunk)) => body.extend_from_slice(&chunk),
                Some(FrameItem::EmptyData | FrameItem::Buffered { .. }) => {}
                None => break,
            }
        }
        Some(body)
    }

    #[cfg(feature = "doh3")]
    struct VirtualDoh3State<'a, F> {
        fabric: &'a VirtualUdpFabric,
        remote: SocketAddr,
        tx_buf: &'a mut Vec<u8>,
        stream_bufs: &'a mut HashMap<(ConnectionHandle, StreamId), Vec<u8>>,
        held_replies: &'a mut HashMap<(ConnectionHandle, StreamId), Vec<u8>>,
        stats: &'a VirtualServerStats,
        bridge: QuinnInstantBridge,
        on_query: &'a mut F,
    }

    #[cfg(feature = "doh3")]
    fn flush_virtual_server_tx(
        conn: &mut Connection,
        fabric: &VirtualUdpFabric,
        remote: SocketAddr,
        tx_buf: &mut Vec<u8>,
        bridge: QuinnInstantBridge,
    ) {
        loop {
            tx_buf.clear();
            if let Some(tx) = conn.poll_transmit(bridge.to_quinn(FakeRuntime::now()), 1, tx_buf) {
                let end = tx.size.min(tx_buf.len());
                if end > 0 {
                    fabric.send_s2c(remote, tx_buf[..end].to_vec());
                }
            } else {
                break;
            }
        }
    }

    #[cfg(feature = "doh3")]
    fn drain_virtual_doh3_stream<F>(
        handle: ConnectionHandle,
        conn: &mut Connection,
        control_stream: Option<StreamId>,
        id: StreamId,
        state: &mut VirtualDoh3State<'_, F>,
    ) where
        F: FnMut(u64, &[u8]) -> VirtualDoh3Action,
    {
        let entry = state.stream_bufs.entry((handle, id)).or_default();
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
                    state.stats.record_client_reset_code(code.into_inner());
                    state.stream_bufs.remove(&(handle, id));
                    return;
                }
                Err(_) => break,
            }
        }
        if finished && let Some(raw) = state.stream_bufs.remove(&(handle, id)) {
            state.stats.queries_received.fetch_add(1, Ordering::SeqCst);
            let dns_body = extract_virtual_h3_request_body(&raw).unwrap_or_default();
            match (state.on_query)(u64::from(id), &dns_body) {
                VirtualDoh3Action::Echo {
                    age,
                    send_1xx,
                    send_set_cookie,
                } => {
                    let wire = encode_virtual_h3_response(
                        &dns_body,
                        VirtualH3ResponseOpts {
                            age,
                            send_1xx,
                            send_set_cookie,
                        },
                    );
                    let _ = conn.send_stream(id).write(&wire);
                    let _ = conn.send_stream(id).finish();
                }
                VirtualDoh3Action::ResetStream(code) => {
                    let _ = conn
                        .send_stream(id)
                        .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
                }
                VirtualDoh3Action::PostHeaderReset(code) => {
                    let headers_only =
                        encode_virtual_h3_response(&[], VirtualH3ResponseOpts::default());
                    let _ = conn.send_stream(id).write(&headers_only);
                    flush_virtual_server_tx(
                        conn,
                        state.fabric,
                        state.remote,
                        state.tx_buf,
                        state.bridge,
                    );
                    let _ = conn
                        .send_stream(id)
                        .reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
                }
                VirtualDoh3Action::HoldForCancel => {
                    state.held_replies.insert(
                        (handle, id),
                        encode_virtual_h3_response(&dns_body, VirtualH3ResponseOpts::default()),
                    );
                }
                VirtualDoh3Action::Goaway { last_stream_id } => {
                    if let Some(ctrl) = control_stream
                        && let Some(goaway) = encode_goaway_frame(last_stream_id)
                    {
                        let _ = conn.send_stream(ctrl).write(&goaway);
                    }
                    state.held_replies.insert(
                        (handle, id),
                        encode_virtual_h3_response(&dns_body, VirtualH3ResponseOpts::default()),
                    );
                }
                VirtualDoh3Action::GoawayAndReset {
                    last_stream_id,
                    reset_code,
                } => {
                    if let Some(ctrl) = control_stream
                        && let Some(goaway) = encode_goaway_frame(last_stream_id)
                    {
                        let _ = conn.send_stream(ctrl).write(&goaway);
                    }
                    let _ = conn
                        .send_stream(id)
                        .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
                }
                VirtualDoh3Action::GoawayAndClose {
                    last_stream_id,
                    close_code,
                } => {
                    if let Some(ctrl) = control_stream
                        && let Some(goaway) = encode_goaway_frame(last_stream_id)
                    {
                        let _ = conn.send_stream(ctrl).write(&goaway);
                        flush_virtual_server_tx(
                            conn,
                            state.fabric,
                            state.remote,
                            state.tx_buf,
                            state.bridge,
                        );
                    }
                    conn.close(
                        state.bridge.to_quinn(FakeRuntime::now()),
                        VarInt::from_u64(close_code).unwrap_or(VarInt::MAX),
                        Bytes::from_static(b"goaway and close"),
                    );
                }
                VirtualDoh3Action::PushAndClose { close_code } => {
                    if let Some(push_id) = conn.streams().open(Dir::Uni) {
                        let _ = conn
                            .send_stream(push_id)
                            .write(&[PUSH_STREAM_TYPE as u8, 0x00]);
                        flush_virtual_server_tx(
                            conn,
                            state.fabric,
                            state.remote,
                            state.tx_buf,
                            state.bridge,
                        );
                    }
                    conn.close(
                        state.bridge.to_quinn(FakeRuntime::now()),
                        VarInt::from_u64(close_code).unwrap_or(VarInt::MAX),
                        Bytes::from_static(b"push and close"),
                    );
                }
                VirtualDoh3Action::CloseConnection(code) => {
                    conn.close(
                        state.bridge.to_quinn(FakeRuntime::now()),
                        VarInt::from_u64(code).unwrap_or(VarInt::MAX),
                        Bytes::from_static(b"virtual doh3 close"),
                    );
                }
            }
        }
    }

    /// Drive a pure in-memory Sans-IO HTTP/3 server over `fabric` with optional
    /// release trigger for held streams (used to test RFC 9114 §5.2 GOAWAY
    /// draining deterministically under `FakeRuntime` and `FakeLocalRuntime`).
    #[cfg(feature = "doh3")]
    pub(in crate::dns::driver) async fn run_virtual_doh3_server<F>(
        fabric: VirtualUdpFabric,
        server_cfg: ServerConfig,
        stats: Arc<VirtualServerStats>,
        options: VirtualDoh3ServerOptions,
        release_held: Option<Arc<AtomicBool>>,
        mut on_query: F,
    ) where
        F: FnMut(u64, &[u8]) -> VirtualDoh3Action,
    {
        let mut endpoint = Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::new(server_cfg)),
            false,
            None,
        );
        let mut conns: HashMap<ConnectionHandle, (SocketAddr, Connection, Option<StreamId>, u64)> =
            HashMap::new();
        let mut stream_bufs: HashMap<(ConnectionHandle, StreamId), Vec<u8>> = HashMap::new();
        let mut held_replies: HashMap<(ConnectionHandle, StreamId), Vec<u8>> = HashMap::new();
        let mut early_replied_streams: HashSet<(ConnectionHandle, StreamId)> = HashSet::new();
        let mut response_buf = Vec::new();
        let mut tx_buf = Vec::new();
        let server_bridge = QuinnInstantBridge::new(FakeRuntime::now());
        let mut timer_slot = pin!(ArmedTimer::<FakeSleep>::new());

        poll_fn::<(), _>(|cx| {
            for _ in 0..32 {
                let mut progressed = false;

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
                    let now = server_bridge.to_quinn(FakeRuntime::now());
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
                                conns.insert(handle, (remote, conn, None, 0));
                            }
                            if !response_buf.is_empty() {
                                fabric.send_s2c(remote, response_buf.clone());
                            }
                        }
                        Some(DatagramEvent::ConnectionEvent(handle, ev)) => {
                            if let Some((_, conn, _, last_resets)) = conns.get_mut(&handle) {
                                conn.handle_event(ev);
                                let total_resets = conn.stats().frame_rx.reset_stream;
                                if total_resets > *last_resets {
                                    let delta = (total_resets - *last_resets) as usize;
                                    *last_resets = total_resets;
                                    stats.client_reset_frames.fetch_add(delta, Ordering::SeqCst);
                                }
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

                // Release any held stream replies if caller flipped the release latch.
                if let Some(flag) = &release_held
                    && flag.load(Ordering::Acquire)
                    && !held_replies.is_empty()
                {
                    let drained: Vec<_> = held_replies.drain().collect();
                    for ((h, sid), wire) in drained {
                        if let Some((_, conn, _, _)) = conns.get_mut(&h) {
                            let _ = conn.send_stream(sid).write(&wire);
                            let _ = conn.send_stream(sid).finish();
                            progressed = true;
                        }
                    }
                }

                let handles: Vec<ConnectionHandle> = conns.keys().copied().collect();
                let mut to_remove = Vec::new();
                let mut earliest_deadline: Option<Instant> = None;

                for handle in handles {
                    let Some((remote, conn, control_stream, _)) = conns.get_mut(&handle) else {
                        continue;
                    };
                    let remote = *remote;
                    let now = server_bridge.to_quinn(FakeRuntime::now());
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
                            Event::HandshakeDataReady => {
                                if let Some(code) = options.close_on_handshake {
                                    // Flush Server Initial + Handshake Finished, then
                                    // immediately send 1-RTT CONNECTION_CLOSE(code) so the
                                    // client observes `Event::Connected` with
                                    // `conn.is_closed() == true` before `Event::ConnectionLost`.
                                    flush_virtual_server_tx(
                                        conn,
                                        &fabric,
                                        remote,
                                        &mut tx_buf,
                                        server_bridge,
                                    );
                                    conn.close(
                                        now,
                                        VarInt::from_u64(code).unwrap_or(VarInt::MAX),
                                        Bytes::from_static(b"close on handshake"),
                                    );
                                }
                            }
                            Event::Connected => {
                                // DoH3 client must forbid server-initiated bidi streams (`0`).
                                if conn.streams().open(Dir::Bi).is_none() {
                                    stats
                                        .server_open_bidi_blocked
                                        .fetch_add(1, Ordering::SeqCst);
                                }
                                // Open server control stream (`0x00` + `SETTINGS`).
                                if let Some(ctrl_id) = conn.streams().open(Dir::Uni) {
                                    *control_stream = Some(ctrl_id);
                                    let mut settings_payload = Vec::new();
                                    if let Some(max_hdr) = options.peer_max_field_section_size {
                                        // SETTINGS_MAX_FIELD_SECTION_SIZE = 0x06
                                        settings_payload.push(0x06);
                                        let (v, vw) = varint::encode_to_array(max_hdr).unwrap();
                                        settings_payload.extend_from_slice(&v[..vw]);
                                    }
                                    let (sl, slw) =
                                        varint::encode_to_array(settings_payload.len() as u64)
                                            .unwrap();
                                    let mut preface =
                                        Vec::with_capacity(2 + slw + settings_payload.len() + 16);
                                    preface.push(CONTROL_STREAM_TYPE as u8);
                                    preface.push(FRAME_SETTINGS as u8);
                                    preface.extend_from_slice(&sl[..slw]);
                                    preface.extend_from_slice(&settings_payload);
                                    if let Some(goaway_id) = options.goaway_on_connect
                                        && let Some(goaway) = encode_goaway_frame(goaway_id)
                                    {
                                        preface.extend_from_slice(&goaway);
                                    }
                                    if options.send_grease_control_frame {
                                        // Unknown/GREASE frame type 0x21, len 3, payload "xyz".
                                        preface.extend_from_slice(&[0x21, 0x03, b'x', b'y', b'z']);
                                    }
                                    let _ = conn.send_stream(ctrl_id).write(&preface);
                                    if options.close_control_stream {
                                        let _ = conn.send_stream(ctrl_id).finish();
                                    }
                                }
                                if options.send_grease_uni_stream
                                    && let Some(grease_id) = conn.streams().open(Dir::Uni)
                                {
                                    let _ = conn
                                        .send_stream(grease_id)
                                        .write(&[0x21, b'g', b'r', b'e']);
                                    let _ = conn.send_stream(grease_id).finish();
                                }
                                if options.send_push_stream
                                    && let Some(push_id) = conn.streams().open(Dir::Uni)
                                {
                                    let _ = conn
                                        .send_stream(push_id)
                                        .write(&[PUSH_STREAM_TYPE as u8, 0x00]);
                                }
                            }
                            Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                                while let Some(sid) = conn.streams().accept(Dir::Uni) {
                                    if options.stop_client_control_stream {
                                        let _ =
                                            conn.recv_stream(sid).stop(VarInt::from_u32(0x0100));
                                    } else if let Ok(mut chunks) = conn.recv_stream(sid).read(true)
                                    {
                                        let _ = chunks.next(4096);
                                        let _ = chunks.finalize();
                                    }
                                }
                            }
                            Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                                while let Some(sid) = conn.streams().accept(Dir::Bi) {
                                    if let Some((stop_code, ref early_body)) =
                                        options.early_reply_stop_sending
                                    {
                                        stats.queries_received.fetch_add(1, Ordering::SeqCst);
                                        let _ = conn.recv_stream(sid).stop(
                                            VarInt::from_u64(stop_code).unwrap_or(VarInt::MAX),
                                        );
                                        let wire = encode_virtual_h3_response(
                                            early_body,
                                            VirtualH3ResponseOpts::default(),
                                        );
                                        let _ = conn.send_stream(sid).write(&wire);
                                        let _ = conn.send_stream(sid).finish();
                                        early_replied_streams.insert((handle, sid));
                                        continue;
                                    }
                                    stream_bufs.insert((handle, sid), Vec::new());
                                    let mut state = VirtualDoh3State {
                                        fabric: &fabric,
                                        remote,
                                        tx_buf: &mut tx_buf,
                                        stream_bufs: &mut stream_bufs,
                                        held_replies: &mut held_replies,
                                        stats: &stats,
                                        bridge: server_bridge,
                                        on_query: &mut on_query,
                                    };
                                    drain_virtual_doh3_stream(
                                        handle,
                                        conn,
                                        *control_stream,
                                        sid,
                                        &mut state,
                                    );
                                }
                            }
                            Event::Stream(StreamEvent::Readable { id }) => {
                                if id.dir() == Dir::Uni {
                                    if options.stop_client_control_stream {
                                        let _ = conn.recv_stream(id).stop(VarInt::from_u32(0x0100));
                                    } else if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
                                        let _ = chunks.next(4096);
                                        let _ = chunks.finalize();
                                    }
                                    continue;
                                }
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
                                let mut state = VirtualDoh3State {
                                    fabric: &fabric,
                                    remote,
                                    tx_buf: &mut tx_buf,
                                    stream_bufs: &mut stream_bufs,
                                    held_replies: &mut held_replies,
                                    stats: &stats,
                                    bridge: server_bridge,
                                    on_query: &mut on_query,
                                };
                                drain_virtual_doh3_stream(
                                    handle,
                                    conn,
                                    *control_stream,
                                    id,
                                    &mut state,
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
                        if let Some(tx) = conn.poll_transmit(
                            server_bridge.to_quinn(FakeRuntime::now()),
                            1,
                            &mut tx_buf,
                        ) {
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
                    held_replies.retain(|(h, _), _| *h != handle);
                    early_replied_streams.retain(|(h, _)| *h != handle);
                }

                if let Some(dl) = earliest_deadline {
                    if timer_slot
                        .as_mut()
                        .poll_deadline(
                            server_bridge.to_mono_checked(dl).unwrap_or(MonoTime::MAX),
                            FakeRuntime::now,
                            FakeRuntime::sleep_until,
                            cx,
                        )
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
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use std::task::Wake;
    use std::task::Waker;

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use quinn_proto::ServerConfig;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use quinn_proto::crypto::rustls::QuicServerConfig;
    use quinn_proto::{ApplicationClose, ConnectionClose, TransportError, TransportErrorCode};
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    #[cfg(all(
        feature = "doq",
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
    ))]
    use super::virtual_quic_test::{
        VirtualDoqAction, VirtualServerStats, install_virtual_fabric, run_virtual_doq_server,
    };
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use super::virtual_quic_test::{VirtualUdpFabric, VirtualUdpTransport, build_virtual_quic_tls};
    use super::*;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::Certificate;
    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    use crate::dns::driver::tls::DnsTlsConfig;
    use crate::runtime::RuntimeCompletion;
    #[cfg(all(
        feature = "doq",
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
    ))]
    use crate::runtime::fake::FakeLocalRuntime;
    use crate::runtime::fake::FakeRuntime;
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    #[cfg(all(
        feature = "doq",
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
    ))]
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
    fn armed_timer_mono_time_past_future_rearm_segmentation_and_early_wake() {
        // 1. Past deadline resolves immediately with zero timer arms.
        FakeRuntime::enter(|rt| {
            let arm_count = AtomicUsize::new(0);
            let mut timer = pin!(ArmedTimer::new());
            let mut cx = Context::from_waker(Waker::noop());

            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        MonoTime::ZERO.minus(Duration::from_secs(1)),
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_ready()
            );
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        MonoTime::ZERO,
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_ready()
            );
            assert_eq!(arm_count.load(Ordering::SeqCst), 0);
            assert_eq!(rt.clock().next_deadline(), None);
        });

        // 2. Future deadline + re-arming to later and earlier MonoTime targets.
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let arm_count = AtomicUsize::new(0);
            let mut timer = pin!(ArmedTimer::new());
            let mut cx = Context::from_waker(Waker::noop());

            let d1 = MonoTime::ZERO.plus(Duration::from_secs(10));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        d1,
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_pending()
            );
            assert_eq!(arm_count.load(Ordering::SeqCst), 1);
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(Duration::from_secs(10)))
            );

            // Polling with the same deadline must NOT re-arm.
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        d1,
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_pending()
            );
            assert_eq!(arm_count.load(Ordering::SeqCst), 1);

            // Re-arming to an earlier deadline replaces the sleep immediately.
            let d2 = MonoTime::ZERO.plus(Duration::from_secs(4));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        d2,
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_pending()
            );
            assert_eq!(arm_count.load(Ordering::SeqCst), 2);
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(Duration::from_secs(4)))
            );

            // Re-arming to a later deadline replaces the sleep again.
            let d3 = MonoTime::ZERO.plus(Duration::from_secs(7));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(
                        d3,
                        FakeRuntime::now,
                        |dl| {
                            arm_count.fetch_add(1, Ordering::SeqCst);
                            FakeRuntime::sleep_until(dl)
                        },
                        &mut cx,
                    )
                    .is_pending()
            );
            assert_eq!(arm_count.load(Ordering::SeqCst), 3);
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(Duration::from_secs(7)))
            );

            rt.advance(Duration::from_secs(4));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(d3, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_pending(),
                "re-armed timer must not fire at superseded earlier deadline"
            );
            rt.advance(Duration::from_secs(3));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(d3, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_ready()
            );
        });

        // 3. Far-future deadline > MAX_SLEEP_SEGMENT segments cleanly without
        //    firing prematurely.
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let target = MonoTime::ZERO.plus(MAX_SLEEP_SEGMENT + Duration::from_secs(30));
            let mut timer = pin!(ArmedTimer::new());
            let mut cx = Context::from_waker(Waker::noop());

            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_pending()
            );
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT))
            );

            rt.advance(MAX_SLEEP_SEGMENT);
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_pending(),
                "ArmedTimer must not fire after only one MAX_SLEEP_SEGMENT"
            );
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT + Duration::from_secs(30)))
            );

            rt.advance(Duration::from_secs(30));
            assert!(
                timer
                    .as_mut()
                    .poll_deadline(target, FakeRuntime::now, FakeRuntime::sleep_until, &mut cx)
                    .is_ready()
            );
        });

        // 4. Early-waking mock sleep future re-arms once and cooperatively
        //    yields instead of prematurely firing or busy-spinning.
        FakeRuntime::enter(|rt| {
            let target = MonoTime::ZERO.plus(Duration::from_secs(5));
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

        // 5. `arm_stuck_backoff` clamps to `MonoTime::MAX` when within `backoff`
        //    of `MonoTime::MAX` instead of parking timerless, and parks timerless
        //    only once `now_mono == MonoTime::MAX`.
        FakeRuntime::enter(|_rt| {
            let mut timer = pin!(ArmedTimer::new());
            let mut cx = Context::from_waker(Waker::noop());

            let near_max = MonoTime::MAX.minus(Duration::from_millis(50));
            assert!(!timer.as_mut().arm_stuck_backoff(
                near_max,
                Duration::from_millis(100),
                Duration::from_secs(1),
                FakeRuntime::now,
                FakeRuntime::sleep_until,
                &mut cx,
            ));
            assert_eq!(
                timer.deadline,
                Some(MonoTime::MAX),
                "stuck backoff within backoff of MonoTime::MAX must clamp to MonoTime::MAX instead of parking timerless"
            );

            assert!(!timer.as_mut().arm_stuck_backoff(
                MonoTime::MAX,
                Duration::from_millis(100),
                Duration::from_secs(1),
                FakeRuntime::now,
                FakeRuntime::sleep_until,
                &mut cx,
            ));
            assert_eq!(
                timer.deadline, None,
                "stuck backoff at MonoTime::MAX must park timerless"
            );
        });
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn build_dns_quic_client_config_rejects_tls12_only_connector_without_panicking() {
        let tls12_only = RustlsConnector::with_webpki_roots_versioned(&[&rustls::version::TLS12]);
        let dns_tls = DnsTlsConfig::from_connector(&tls12_only);
        #[cfg(feature = "doq")]
        let (cfg, alpn) = (dns_tls.doq_client_config(), b"doq".as_slice());
        #[cfg(all(not(feature = "doq"), feature = "doh3"))]
        let (cfg, alpn) = (dns_tls.doh3_client_config(), b"h3".as_slice());
        let err = build_dns_quic_client_config(cfg, TransportConfig::default(), alpn).unwrap_err();
        assert_eq!(err.tls_kind(), Some(DnsTlsKind::InvalidInput));
    }

    #[cfg(all(
        feature = "doq",
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
    ))]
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
                build_virtual_quic_tls(Some(Duration::from_secs(7)), &[b"doq"]);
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
                build_virtual_quic_tls(Some(Duration::from_secs(12)), &[b"doq"]);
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
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h2"]);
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
            let mut multi_alpn_tls = client_tls.doq_client_config().clone();
            multi_alpn_tls.alpn_protocols = vec![b"doq".to_vec(), b"h2".to_vec()];
            let client_cfg = build_dns_quic_client_config(
                &multi_alpn_tls,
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
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[]);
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

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[derive(Default)]
    struct FlagWaker(AtomicBool);

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    impl Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    fn pump_proto_handshake_outcome(
        proto: &mut DnsQuicProto,
        server_ep: &mut Endpoint,
        server_bridge: QuinnInstantBridge,
        client_addr: SocketAddr,
        now: MonoTime,
    ) -> (
        Option<(ConnectionHandle, Connection)>,
        Option<ConnectionError>,
    ) {
        let mut server_conn: Option<(ConnectionHandle, Connection)> = None;
        let mut lost_reason: Option<ConnectionError> = None;
        let mut resp_buf = Vec::new();
        let mut server_tx_buf = Vec::new();
        let mut t = now;

        for _ in 0..32 {
            let mut moved = false;
            proto.pump_endpoint_events();
            while let Some(pkt) = proto.next_transmit(t) {
                moved = true;
                resp_buf.clear();
                let server_now = server_bridge.to_quinn(t);
                match server_ep.handle(
                    server_now,
                    client_addr,
                    None,
                    None,
                    BytesMut::from(pkt.as_slice()),
                    &mut resp_buf,
                ) {
                    Some(DatagramEvent::NewConnection(incoming)) => {
                        resp_buf.clear();
                        if let Ok((ch, conn)) =
                            server_ep.accept(incoming, server_now, &mut resp_buf, None)
                        {
                            if !resp_buf.is_empty() {
                                proto.handle_datagram(t, &resp_buf);
                            }
                            server_conn = Some((ch, conn));
                        }
                    }
                    Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                        if let Some((_, sc)) = server_conn.as_mut() {
                            sc.handle_event(ev);
                        }
                    }
                    Some(DatagramEvent::Response(tx)) => {
                        let end = tx.size.min(resp_buf.len());
                        if end > 0 {
                            proto.handle_datagram(t, &resp_buf[..end]);
                        }
                    }
                    None => {}
                }
                proto.recycle_tx_buf(pkt);
            }

            if let Some((ch, sc)) = server_conn.as_mut() {
                while let Some(ev) = sc.poll_endpoint_events() {
                    if let Some(cev) = server_ep.handle_event(*ch, ev) {
                        sc.handle_event(cev);
                    }
                }
                while let Some(_ev) = sc.poll() {}
                loop {
                    server_tx_buf.clear();
                    let Some(tx) =
                        sc.poll_transmit(server_bridge.to_quinn(t), 1, &mut server_tx_buf)
                    else {
                        break;
                    };
                    let end = tx.size.min(server_tx_buf.len());
                    if end > 0 {
                        moved = true;
                        proto.handle_datagram(t, &server_tx_buf[..end]);
                    }
                }
            }

            proto.pump_endpoint_events();
            while let Some(ev) = proto.conn.poll() {
                moved = true;
                match ev {
                    Event::Connected => proto.connected = true,
                    Event::ConnectionLost { reason } => lost_reason = Some(reason),
                    _ => {}
                }
            }
            if (proto.is_connected() && !moved) || lost_reason.is_some() {
                break;
            }
            if !moved {
                t = t.saturating_add(Duration::from_millis(5));
                proto.handle_timeout(t);
            }
        }
        (server_conn, lost_reason)
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    fn pump_proto_handshake(
        proto: &mut DnsQuicProto,
        server_ep: &mut Endpoint,
        server_bridge: QuinnInstantBridge,
        client_addr: SocketAddr,
        now: MonoTime,
    ) -> Option<(ConnectionHandle, Connection)> {
        pump_proto_handshake_outcome(proto, server_ep, server_bridge, client_addr, now).0
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    fn test_quic_client_tls_and_alpn(
        dns_tls: &DnsTlsConfig,
    ) -> (&rustls::ClientConfig, &'static [u8], &'static str) {
        #[cfg(feature = "doq")]
        {
            (dns_tls.doq_client_config(), b"doq", "virtual.doq.test")
        }
        #[cfg(all(not(feature = "doq"), feature = "doh3"))]
        {
            (dns_tls.doh3_client_config(), b"h3", "virtual.doh3.test")
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn dns_quic_proto_far_future_origin_multi_century_jump_and_saturated_local_close() {
        let client_addr: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();

        // 1. Handshake succeeds from a 500-year far-future `MonoTime` origin,
        //    and a multi-century jump straight to `MonoTime::MAX` triggers
        //    `ConnectionError::TimedOut` cleanly without panicking or livelocking.
        {
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq", b"h3"]);
            let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);
            let client_cfg = build_dns_quic_client_config(
                rustls_cfg,
                dns_quic_transport_config(Duration::from_secs(30), 0),
                alpn,
            )
            .unwrap();

            let far_future = MonoTime::ZERO.plus(Duration::from_secs(500 * 365 * 86_400));
            let mut proto =
                DnsQuicProto::new_client(far_future, server_addr, server_name, client_cfg).unwrap();
            let mut server_ep = Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::new(server_cfg)),
                false,
                Some([17u8; 32]),
            );
            let server_bridge = QuinnInstantBridge::new(far_future);
            let _server_conn = pump_proto_handshake(
                &mut proto,
                &mut server_ep,
                server_bridge,
                client_addr,
                far_future,
            );
            assert!(
                proto.is_connected(),
                "DNS QUIC handshake must succeed from a 500-year far-future MonoTime origin"
            );
            assert_eq!(proto.negotiated_alpn().as_deref(), Some(alpn));
            assert!(proto.last_server_activity >= far_future);

            // Jump straight to `MonoTime::MAX`: due idle timer fires cleanly.
            assert_eq!(proto.poll_timeout(MonoTime::MAX), Some(MonoTime::MAX));
            proto.handle_timeout(MonoTime::MAX);
            proto.pump_endpoint_events();
            let mut saw_timed_out = false;
            while let Some(ev) = proto.conn.poll() {
                if matches!(
                    ev,
                    Event::ConnectionLost {
                        reason: ConnectionError::TimedOut
                    }
                ) {
                    saw_timed_out = true;
                }
            }
            assert!(
                saw_timed_out,
                "multi-century jump to MonoTime::MAX must fire idle timeout cleanly"
            );
            assert_eq!(
                proto.poll_timeout(MonoTime::MAX),
                None,
                "drained timed-out connection must report no pending timer"
            );
        }

        // 2. Open connection starting 5s before `MonoTime::MAX`: unreachable
        //    future timers past `MonoTime::MAX` return `None` from
        //    `poll_timeout`, and local close at `MonoTime::MAX` transmits
        //    `CONNECTION_CLOSE`, latches `overflowed_close`, and drains cleanly.
        {
            let (client_tls, _server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq", b"h3"]);
            let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);
            let client_cfg = build_dns_quic_client_config(
                rustls_cfg,
                dns_quic_transport_config(Duration::from_secs(30), 0),
                alpn,
            )
            .unwrap();

            let near_max = MonoTime::MAX.minus(Duration::from_secs(5));
            let mut proto =
                DnsQuicProto::new_client(near_max, server_addr, server_name, client_cfg).unwrap();
            assert!(proto.next_transmit(near_max).is_some());

            // Advance to `MonoTime::MAX` and drain any due handshake PTOs.
            for _ in 0..8 {
                if proto.poll_timeout(MonoTime::MAX) != Some(MonoTime::MAX) {
                    break;
                }
                proto.handle_timeout(MonoTime::MAX);
                while let Some(pkt) = proto.next_transmit(MonoTime::MAX) {
                    proto.recycle_tx_buf(pkt);
                }
            }
            assert_eq!(
                proto.poll_timeout(MonoTime::MAX),
                None,
                "unreachable open-connection deadline past MonoTime::MAX must return None"
            );

            // Local close at `MonoTime::MAX` emits `CONNECTION_CLOSE`, latches
            // `overflowed_close` at `MonoTime::MAX`, and drains cleanly.
            proto.close_local(MonoTime::MAX, VarInt::from_u32(0), b"max-close");
            assert!(
                proto.next_transmit(MonoTime::MAX).is_some(),
                "local close at MonoTime::MAX must emit CONNECTION_CLOSE before draining"
            );
            assert_eq!(proto.poll_timeout(MonoTime::MAX), Some(MonoTime::MAX));
            proto.handle_timeout(MonoTime::MAX);
            assert!(
                proto.conn.is_drained(),
                "local close at MonoTime::MAX must drain cleanly via overflowed_close"
            );
        }

        // 3. Saturated connection with `max_idle_timeout(None)` jumping past
        //    `bridge.max_delta()`: open connection parks cleanly (`None`), and
        //    local close transmits `CONNECTION_CLOSE`, waits its latched
        //    `3 * PTO` drain duration on `MonoTime`, and drains deterministically.
        {
            let (client_tls, mut server_cfg) = build_virtual_quic_tls(None, &[b"doq", b"h3"]);
            let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);
            let make_transport = || {
                let mut transport = TransportConfig::default();
                transport.initial_rtt(Duration::from_millis(10));
                transport.keep_alive_interval(None);
                transport.max_idle_timeout(None);
                transport
            };
            server_cfg.transport_config(Arc::new(make_transport()));

            let client_cfg =
                build_dns_quic_client_config(rustls_cfg, make_transport(), alpn).unwrap();

            let mut proto =
                DnsQuicProto::new_client(MonoTime::ZERO, server_addr, server_name, client_cfg)
                    .unwrap();
            let mut server_ep = Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::new(server_cfg)),
                false,
                Some([23u8; 32]),
            );
            let server_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
            let _server_conn = pump_proto_handshake(
                &mut proto,
                &mut server_ep,
                server_bridge,
                client_addr,
                MonoTime::ZERO,
            );
            assert!(proto.is_connected());

            let sat_now = MonoTime::ZERO
                .saturating_add(proto.bridge.max_delta())
                .saturating_add(Duration::from_secs(60));
            assert!(
                proto.bridge.to_quinn_checked(sat_now).1,
                "sat_now must exceed QuinnInstantBridge::max_delta()"
            );
            assert!(!proto.conn.is_drained());
            // Drain any pre-saturation timers (e.g. handshake KeyDiscard / PTO)
            // and their outbound packets; once only post-saturation future
            // timers remain, an open connection returns `None` cleanly without
            // panicking or spinning.
            for _ in 0..8 {
                if proto.poll_timeout(sat_now) != Some(sat_now) {
                    break;
                }
                proto.handle_timeout(sat_now);
                while let Some(pkt) = proto.next_transmit(sat_now) {
                    proto.recycle_tx_buf(pkt);
                }
            }
            assert!(!proto.conn.is_drained());
            assert_eq!(proto.poll_timeout(sat_now), None);

            proto.close_local(sat_now, VarInt::from_u32(0), b"sat-close");
            assert!(
                proto.next_transmit(sat_now).is_some(),
                "local close past saturation must transmit CONNECTION_CLOSE"
            );
            let drain_target = proto
                .poll_timeout(sat_now)
                .expect("closed saturated connection must latch Timer::Close onto MonoTime");
            assert!(
                drain_target > sat_now,
                "saturated Timer::Close must wait 3*PTO after sat_now"
            );

            // Firing before `drain_target` must not drain prematurely.
            proto.handle_timeout(sat_now);
            assert!(!proto.conn.is_drained());

            // Reaching `drain_target` drains cleanly.
            proto.handle_timeout(drain_target);
            assert!(
                proto.conn.is_drained(),
                "latched overflowed_close past saturation must drain deterministically"
            );
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn drive_dns_quic_blocked_tx_stuck_pto_backs_off_and_fires_idle_timeout() {
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let sock = fabric.alloc_client_socket();
            let client_addr = sock.local_addr();
            let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();

            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq", b"h3"]);
            let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);

            let mut transport = dns_quic_transport_config(Duration::from_secs(30), 0);
            transport.initial_rtt(Duration::from_millis(10));
            let client_cfg = build_dns_quic_client_config(rustls_cfg, transport, alpn).unwrap();
            let mut proto =
                DnsQuicProto::new_client(MonoTime::ZERO, server_addr, server_name, client_cfg)
                    .unwrap();
            let mut server_ep = Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::new(server_cfg)),
                false,
                Some([29u8; 32]),
            );
            let server_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
            let _server_conn = pump_proto_handshake(
                &mut proto,
                &mut server_ep,
                server_bridge,
                client_addr,
                MonoTime::ZERO,
            )
            .expect("handshake must establish server connection");
            assert!(proto.is_connected());

            // Open a stream, emit an unacked packet dropped on the wire, then
            // block outbound TX and write a second chunk so `send_slot` stays
            // pending while `Timer::LossDetection <= quinn_now` masks `Timer::Idle`.
            let sid = proto.conn.streams().open(quinn_proto::Dir::Bi).unwrap();
            assert!(proto.conn.send_stream(sid).write(b"unacked").is_ok());
            while let Some(pkt) = proto.next_transmit(MonoTime::ZERO) {
                proto.recycle_tx_buf(pkt);
            }

            fabric.set_tx_blocked(true);
            assert!(proto.conn.send_stream(sid).write(b"blocked").is_ok());

            let mut handler = TerminalCaptureHandler;
            let mut driver = pin!(drive_dns_quic::<VirtualUdpTransport, _>(
                &sock,
                &mut proto,
                &mut handler,
            ));

            let wakes = Arc::new(FlagWaker::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut wake_cx = Context::from_waker(&waker);

            // Initial poll queues `b"blocked"` into blocked `send_slot` and parks.
            assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
            assert!(!wakes.0.swap(false, Ordering::AcqRel));

            // Advance 1s (past PTO): driver handles PTO once, arms backed-off
            // watchdog, and parks cleanly with ZERO self-wakes.
            rt.advance(Duration::from_secs(1));
            wakes.0.store(false, Ordering::Release);
            assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
            assert!(
                !wakes.0.load(Ordering::Acquire),
                "blocked TX with stuck PTO must park cleanly without self-waking"
            );

            // Unrelated early wakeup at +50ms must not push out the +100ms timer.
            rt.advance(Duration::from_millis(50));
            assert!(!wakes.0.load(Ordering::Acquire));
            assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
            assert!(!wakes.0.load(Ordering::Acquire));

            // Reaching +100ms wakes the driver via its armed backoff timer and
            // doubles the exponential backoff step to +200ms.
            rt.advance(Duration::from_millis(50));
            assert!(
                wakes.0.swap(false, Ordering::AcqRel),
                "100ms backed-off watchdog must wake drive_dns_quic"
            );
            assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
            assert!(!wakes.0.load(Ordering::Acquire));

            // Second exponential backoff step: no wake at +100ms, wake at +200ms.
            rt.advance(Duration::from_millis(100));
            assert!(
                !wakes.0.load(Ordering::Acquire),
                "second backoff step (200ms) must not wake early at +100ms"
            );
            rt.advance(Duration::from_millis(100));
            assert!(
                wakes.0.swap(false, Ordering::AcqRel),
                "second backoff step must wake drive_dns_quic at +200ms"
            );
            assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
            assert!(!wakes.0.load(Ordering::Acquire));

            // Advance past the 30s idle timeout while TX remains blocked:
            // watchdog wakes the driver and fires `Timer::Idle` cleanly.
            rt.advance(Duration::from_secs(35));
            assert!(wakes.0.swap(false, Ordering::AcqRel));
            match driver.as_mut().poll(&mut wake_cx) {
                Poll::Ready(err) => {
                    assert_eq!(
                        err.quic_kind(),
                        Some(DnsQuicKind::TimedOut),
                        "expected TimedOut once idle timeout elapses under blocked TX, got {err:?}"
                    );
                }
                Poll::Pending => {
                    panic!("drive_dns_quic must exit with TimedOut after idle timeout")
                }
            }
        });
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    struct TerminalCaptureHandler;

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    impl QuicSessionHandler for TerminalCaptureHandler {
        type Output = DnsError;

        fn on_poll(
            &mut self,
            _proto: &mut DnsQuicProto,
            _cx: &mut Context<'_>,
            _now: MonoTime,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_stream_event(
            &mut self,
            _proto: &mut DnsQuicProto,
            _event: StreamEvent,
            _now: MonoTime,
        ) -> ControlFlow<Self::Output> {
            ControlFlow::Continue(())
        }

        fn on_terminal_error(
            &mut self,
            _proto: &mut DnsQuicProto,
            error: DnsError,
            _now: MonoTime,
        ) -> Self::Output {
            error
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn drive_dns_quic_non_fatal_recv_error_under_stuck_pto_rearms_recv_normal_and_saturated() {
        for saturated in [false, true] {
            FakeRuntime::enter(|rt| {
                let fabric = VirtualUdpFabric::new();
                let sock = fabric.alloc_client_socket();
                let client_addr = sock.local_addr();
                let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();

                let idle = if saturated {
                    None
                } else {
                    Some(Duration::from_secs(30))
                };
                let (client_tls, mut server_cfg) = build_virtual_quic_tls(idle, &[b"doq", b"h3"]);
                let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);
                let make_transport = || {
                    let mut transport = TransportConfig::default();
                    transport.initial_rtt(Duration::from_millis(10));
                    transport.keep_alive_interval(None);
                    transport.max_idle_timeout(
                        idle.and_then(|d| quinn_proto::IdleTimeout::try_from(d).ok()),
                    );
                    transport
                };
                server_cfg.transport_config(Arc::new(make_transport()));
                let client_cfg =
                    build_dns_quic_client_config(rustls_cfg, make_transport(), alpn).unwrap();

                let mut proto =
                    DnsQuicProto::new_client(MonoTime::ZERO, server_addr, server_name, client_cfg)
                        .unwrap();
                let mut server_ep = Endpoint::new(
                    Arc::new(EndpointConfig::default()),
                    Some(Arc::new(server_cfg)),
                    false,
                    Some([31u8; 32]),
                );
                let server_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
                let (_ch, mut server_conn) = pump_proto_handshake(
                    &mut proto,
                    &mut server_ep,
                    server_bridge,
                    client_addr,
                    MonoTime::ZERO,
                )
                .expect("handshake must establish server connection");
                assert!(proto.is_connected());

                // Emit one unacked stream packet (dropped on the wire), then
                // block outbound TX and write another chunk so `send_slot`
                // stays pending under stuck PTO.
                let sid = proto.conn.streams().open(quinn_proto::Dir::Bi).unwrap();
                assert!(proto.conn.send_stream(sid).write(b"unacked").is_ok());
                while let Some(pkt) = proto.next_transmit(MonoTime::ZERO) {
                    proto.recycle_tx_buf(pkt);
                }
                fabric.set_tx_blocked(true);
                assert!(proto.conn.send_stream(sid).write(b"blocked").is_ok());

                let mut handler = TerminalCaptureHandler;
                let mut driver = pin!(drive_dns_quic::<VirtualUdpTransport, _>(
                    &sock,
                    &mut proto,
                    &mut handler,
                ));

                let wakes = Arc::new(FlagWaker::default());
                let waker = Waker::from(Arc::clone(&wakes));
                let mut wake_cx = Context::from_waker(&waker);

                // Initial poll queues `b"blocked"` into blocked `send_slot` and parks.
                assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
                assert!(!wakes.0.swap(false, Ordering::AcqRel));

                // Advance past PTO (normal) or past bridge saturation (saturated).
                if saturated {
                    let sat_jump = QuinnInstantBridge::new(MonoTime::ZERO)
                        .max_delta()
                        .saturating_add(Duration::from_secs(60));
                    rt.advance(sat_jump);
                } else {
                    rt.advance(Duration::from_secs(1));
                }
                wakes.0.store(false, Ordering::Release);
                assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
                assert!(
                    !wakes.0.load(Ordering::Acquire),
                    "stuck PTO (saturated={saturated}) must park without self-waking"
                );

                // Inject a non-fatal connected-socket recv error (`ConnectionRefused`)
                // while parked on stuck PTO: `drive_dns_quic` MUST re-arm `recv_slot`
                // before returning `Poll::Pending`.
                if !saturated {
                    rt.advance(Duration::from_millis(10));
                }
                fabric.inject_recv_error(client_addr, io::ErrorKind::ConnectionRefused);
                assert!(wakes.0.swap(false, Ordering::AcqRel));
                assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
                assert!(
                    !wakes.0.load(Ordering::Acquire),
                    "non-fatal recv error under stuck PTO (saturated={saturated}) must re-arm recv and park cleanly"
                );

                // Immediately deliver a real server `CONNECTION_CLOSE(DOQ_NO_ERROR)`
                // datagram with ZERO clock advance: must wake `drive_dns_quic`
                // immediately (no 100ms deafness in normal mode, no permanent
                // deadlock in saturated mode!).
                let server_now = server_bridge.to_quinn(FakeRuntime::now());
                server_conn.close(
                    server_now,
                    VarInt::from_u32(DnsQuicKind::DOQ_NO_ERROR as u32),
                    Bytes::from_static(b"server-close"),
                );
                let mut tx_buf = Vec::new();
                let tx = server_conn
                    .poll_transmit(server_now, 1, &mut tx_buf)
                    .expect("server must emit CONNECTION_CLOSE");
                fabric.send_s2c(client_addr, tx_buf[..tx.size].to_vec());

                assert!(
                    wakes.0.swap(false, Ordering::AcqRel),
                    "server datagram after non-fatal recv error (saturated={saturated}) must wake recv_slot immediately"
                );
                match driver.as_mut().poll(&mut wake_cx) {
                    Poll::Ready(err) => {
                        assert_eq!(
                            err.quic_kind(),
                            Some(DnsQuicKind::ApplicationClose {
                                code: DnsQuicKind::DOQ_NO_ERROR,
                            }),
                            "expected server ApplicationClose(DOQ_NO_ERROR), got {err:?}"
                        );
                    }
                    Poll::Pending => {
                        panic!("drive_dns_quic must process server CONNECTION_CLOSE immediately")
                    }
                }
            });
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn drive_dns_quic_yield_once_flushes_unblocked_send_or_drains_blocked_send() {
        for unblock_before_poll_2 in [true, false] {
            FakeRuntime::enter(|rt| {
                let fabric = VirtualUdpFabric::new();
                let sock = fabric.alloc_client_socket();
                let client_addr = sock.local_addr();
                let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();

                let (client_tls, mut server_cfg) = build_virtual_quic_tls(None, &[b"doq", b"h3"]);
                let (rustls_cfg, alpn, server_name) = test_quic_client_tls_and_alpn(&client_tls);
                let make_transport = || {
                    let mut transport = TransportConfig::default();
                    transport.initial_rtt(Duration::from_millis(10));
                    transport.keep_alive_interval(None);
                    transport.max_idle_timeout(None);
                    transport
                };
                server_cfg.transport_config(Arc::new(make_transport()));
                let client_cfg =
                    build_dns_quic_client_config(rustls_cfg, make_transport(), alpn).unwrap();

                let mut proto =
                    DnsQuicProto::new_client(MonoTime::ZERO, server_addr, server_name, client_cfg)
                        .unwrap();
                let mut server_ep = Endpoint::new(
                    Arc::new(EndpointConfig::default()),
                    Some(Arc::new(server_cfg)),
                    false,
                    Some([37u8; 32]),
                );
                let server_bridge = QuinnInstantBridge::new(MonoTime::ZERO);
                let (_ch, mut server_conn) = pump_proto_handshake(
                    &mut proto,
                    &mut server_ep,
                    server_bridge,
                    client_addr,
                    MonoTime::ZERO,
                )
                .expect("handshake must establish server connection");
                assert!(proto.is_connected());

                // Jump past bridge saturation and drain any pre-saturation timers.
                let sat_jump = proto
                    .bridge
                    .max_delta()
                    .saturating_add(Duration::from_secs(60));
                rt.advance(sat_jump);
                let sat_now = FakeRuntime::now();
                for _ in 0..8 {
                    if proto.poll_timeout(sat_now) != Some(sat_now) {
                        break;
                    }
                    proto.handle_timeout(sat_now);
                    while let Some(pkt) = proto.next_transmit(sat_now) {
                        proto.recycle_tx_buf(pkt);
                    }
                }
                assert!(!proto.conn.is_drained());

                // Block TX and locally close: Poll 1a queues `CONNECTION_CLOSE`
                // into blocked `send_slot` and latches `overflowed_close` at
                // `drain_target = sat_now + 3*PTO`.
                fabric.set_tx_blocked(true);
                proto.close_local(
                    sat_now,
                    VarInt::from_u32(DnsQuicKind::DOQ_NO_ERROR as u32),
                    b"yield-once",
                );

                {
                    let mut handler = TerminalCaptureHandler;
                    let mut driver = pin!(drive_dns_quic::<VirtualUdpTransport, _>(
                        &sock,
                        &mut proto,
                        &mut handler,
                    ));

                    let wakes = Arc::new(FlagWaker::default());
                    let waker = Waker::from(Arc::clone(&wakes));
                    let mut wake_cx = Context::from_waker(&waker);

                    assert!(driver.as_mut().poll(&mut wake_cx).is_pending());
                    assert!(!wakes.0.swap(false, Ordering::AcqRel));
                    assert!(fabric.take_c2s().is_empty());

                    // Advance clock past `3*PTO` during blocked `send_slot` poll so
                    // Step 6 observes `Due { deadline_quinn: None }` under `TxBlocked`
                    // and returns `TimerAction::YieldOnce` (scheduling Poll 2).
                    fabric.set_advance_on_blocked_send(rt.clock(), Duration::from_secs(5));
                    assert!(
                        driver.as_mut().poll(&mut wake_cx).is_pending(),
                        "TimerAction::YieldOnce must yield once before draining overflowed_close"
                    );
                    assert!(
                        wakes.0.swap(false, Ordering::AcqRel),
                        "TimerAction::YieldOnce must schedule a wakeup for Poll 2"
                    );

                    if unblock_before_poll_2 {
                        fabric.set_tx_blocked(false);
                    }

                    // Poll 2: if unblocked, flushes `CONNECTION_CLOSE` BEFORE firing
                    // `overflowed_close`; if still blocked, drains cleanly on Poll 2.
                    match driver.as_mut().poll(&mut wake_cx) {
                        Poll::Ready(err) => {
                            assert_eq!(err.quic_kind(), Some(DnsQuicKind::Closed));
                        }
                        Poll::Pending => {
                            panic!("Poll 2 after YieldOnce must drain deterministically")
                        }
                    }
                }
                assert!(proto.conn.is_drained());

                let sent = fabric.take_c2s();
                if unblock_before_poll_2 {
                    assert!(
                        !sent.is_empty(),
                        "unblocked send_slot before Poll 2 must transmit CONNECTION_CLOSE"
                    );
                    let server_now = server_bridge.to_quinn(FakeRuntime::now());
                    let mut resp = Vec::new();
                    let mut saw_app_close = false;
                    for (from, pkt) in sent {
                        if let Some(DatagramEvent::ConnectionEvent(_, ev)) = server_ep.handle(
                            server_now,
                            from,
                            None,
                            None,
                            BytesMut::from(pkt.as_slice()),
                            &mut resp,
                        ) {
                            server_conn.handle_event(ev);
                        }
                        while let Some(ev) = server_conn.poll() {
                            if matches!(
                                ev,
                                Event::ConnectionLost {
                                    reason: ConnectionError::ApplicationClosed(close)
                                } if close.error_code == VarInt::from_u32(DnsQuicKind::DOQ_NO_ERROR as u32)
                            ) {
                                saw_app_close = true;
                            }
                        }
                    }
                    assert!(
                        saw_app_close,
                        "server must decode client's flushed CONNECTION_CLOSE(DOQ_NO_ERROR)"
                    );
                } else {
                    assert!(
                        sent.is_empty(),
                        "still-blocked socket must drain cleanly on Poll 2 with zero sent packets"
                    );
                }
            });
        }
    }

    #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
    #[test]
    fn dns_quic_proto_ip_literal_verifies_ip_san_and_rejects_wrong_ip_and_dns_only_sans() {
        crate::tls::install_default_crypto_provider();
        let mut ca_params = rcgen::CertificateParams::new(vec!["DNS QUIC CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .push(rcgen::KeyUsagePurpose::KeyCertSign);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

        let connector =
            RustlsConnector::with_extra_roots(&[Certificate::from_der(ca_cert.der().to_vec())]);
        let provider = Arc::clone(connector.config().crypto_provider());
        let client_tls = DnsTlsConfig::from_connector(&connector);

        struct IpSanQuicCase {
            label: &'static str,
            raw_name: &'static str,
            client_addr: SocketAddr,
            server_addr: SocketAddr,
            sans: Vec<rcgen::SanType>,
            should_succeed: bool,
        }

        let protocols: Vec<(&str, &rustls::ClientConfig, &'static [u8])> = vec![
            #[cfg(feature = "doq")]
            ("doq", client_tls.doq_client_config(), b"doq"),
            #[cfg(feature = "doh3")]
            ("doh3", client_tls.doh3_client_config(), b"h3"),
        ];

        let cases = vec![
            IpSanQuicCase {
                label: "IPv4 matching SAN",
                raw_name: "127.0.0.1",
                client_addr: "127.0.0.1:41234".parse().unwrap(),
                server_addr: "127.0.0.1:853".parse().unwrap(),
                sans: vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())],
                should_succeed: true,
            },
            IpSanQuicCase {
                label: "IPv4 wrong IP SAN",
                raw_name: "127.0.0.1",
                client_addr: "127.0.0.1:41235".parse().unwrap(),
                server_addr: "127.0.0.1:853".parse().unwrap(),
                sans: vec![rcgen::SanType::IpAddress("127.0.0.2".parse().unwrap())],
                should_succeed: false,
            },
            IpSanQuicCase {
                label: "IPv4 DNS-only SAN including dNSName 127.0.0.1",
                raw_name: "127.0.0.1",
                client_addr: "127.0.0.1:41236".parse().unwrap(),
                server_addr: "127.0.0.1:853".parse().unwrap(),
                sans: vec![
                    rcgen::SanType::DnsName("localhost".try_into().unwrap()),
                    rcgen::SanType::DnsName("127.0.0.1".try_into().unwrap()),
                ],
                should_succeed: false,
            },
            IpSanQuicCase {
                label: "IPv6 matching SAN",
                raw_name: "[::1]",
                client_addr: "[::1]:41234".parse().unwrap(),
                server_addr: "[::1]:853".parse().unwrap(),
                sans: vec![rcgen::SanType::IpAddress("::1".parse().unwrap())],
                should_succeed: true,
            },
            IpSanQuicCase {
                label: "IPv6 wrong IP SAN",
                raw_name: "[::1]",
                client_addr: "[::1]:41235".parse().unwrap(),
                server_addr: "[::1]:853".parse().unwrap(),
                sans: vec![rcgen::SanType::IpAddress("::2".parse().unwrap())],
                should_succeed: false,
            },
            IpSanQuicCase {
                label: "IPv6 DNS-only SAN",
                raw_name: "[::1]",
                client_addr: "[::1]:41236".parse().unwrap(),
                server_addr: "[::1]:853".parse().unwrap(),
                sans: vec![rcgen::SanType::DnsName("localhost".try_into().unwrap())],
                should_succeed: false,
            },
        ];

        for &(proto_label, rustls_cfg, alpn) in &protocols {
            for IpSanQuicCase {
                label,
                raw_name,
                client_addr,
                server_addr,
                sans,
                should_succeed,
            } in &cases
            {
                let validated_name = crate::dns::config::parse_tls_server_name(raw_name).unwrap();
                let mut leaf_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
                leaf_params.is_ca = rcgen::IsCa::NoCa;
                leaf_params.subject_alt_names = sans.clone();
                let leaf_key = rcgen::KeyPair::generate().unwrap();
                let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

                let mut server_tls =
                    rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            vec![CertificateDer::from(leaf_cert.der().to_vec())],
                            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                                leaf_key.serialize_der(),
                            )),
                        )
                        .unwrap();
                server_tls.alpn_protocols = vec![alpn.to_vec()];
                let mut transport = TransportConfig::default();
                transport.initial_rtt(Duration::from_millis(10));
                let mut server_cfg = ServerConfig::with_crypto(Arc::new(
                    QuicServerConfig::try_from(server_tls).unwrap(),
                ));
                server_cfg.transport_config(Arc::new(transport));

                let client_cfg = build_dns_quic_client_config(
                    rustls_cfg,
                    dns_quic_transport_config(Duration::from_secs(10), 0),
                    alpn,
                )
                .unwrap();

                let t0 = MonoTime::ZERO;
                let mut proto =
                    DnsQuicProto::new_client(t0, *server_addr, validated_name.as_str(), client_cfg)
                        .unwrap();
                let mut server_ep = Endpoint::new(
                    Arc::new(EndpointConfig::default()),
                    Some(Arc::new(server_cfg)),
                    false,
                    Some([23u8; 32]),
                );
                let server_bridge = QuinnInstantBridge::new(t0);
                let (server_conn, lost_reason) = pump_proto_handshake_outcome(
                    &mut proto,
                    &mut server_ep,
                    server_bridge,
                    *client_addr,
                    t0,
                );

                // RFC 6066 §3: literal IPv4/IPv6 targets must omit SNI on the wire.
                let (_, sc) = server_conn
                    .as_ref()
                    .unwrap_or_else(|| panic!("{proto_label} / {label}: server never saw Initial"));
                let hs = sc
                    .crypto_session()
                    .handshake_data()
                    .expect("handshake_data must be populated on server")
                    .downcast::<HandshakeData>()
                    .expect("rustls HandshakeData");
                assert_eq!(
                    hs.server_name, None,
                    "{proto_label} / {label}: IP literal must omit SNI per RFC 6066 §3"
                );

                if *should_succeed {
                    assert!(
                        proto.is_connected(),
                        "{proto_label} / {label}: expected QUIC handshake to succeed, lost={lost_reason:?}"
                    );
                } else {
                    assert!(
                        !proto.is_connected(),
                        "{proto_label} / {label}: mismatched IP/DNS SAN must not complete QUIC handshake"
                    );
                    let reason = lost_reason.unwrap_or_else(|| {
                        panic!("{proto_label} / {label}: expected ConnectionLost on cert failure")
                    });
                    let mapped = map_quic_connection_error(&reason);
                    assert_eq!(
                        mapped.tls_kind(),
                        Some(DnsTlsKind::Certificate),
                        "{proto_label} / {label}: expected DnsTlsKind::Certificate, got {mapped:?} (raw: {reason:?})"
                    );
                }
            }
        }
    }

    #[cfg(all(
        feature = "doq",
        any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
    ))]
    #[test]
    fn connect_dns_quic_waits_for_in_flight_tx_before_completing_handshake() {
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _guard = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(10)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            // Block client outbound sends right after the Initial reaches the
            // server so the client receives Server Handshake Finished and enters
            // `Event::Connected` while its TLS Finished send is still `Pending`.
            let block_after_initial = Arc::new(AtomicBool::new(true));
            let block_bg = Arc::clone(&block_after_initial);
            let fabric_server = fabric.clone();
            let stats_bg = Arc::clone(&stats);
            FakeRuntime::spawn_send(async move {
                let mut ep = Endpoint::new(
                    Arc::new(EndpointConfig::default()),
                    Some(Arc::new(server_cfg)),
                    false,
                    Some([29u8; 32]),
                );
                let server_bridge = QuinnInstantBridge::new(FakeRuntime::now());
                let mut conn: Option<(ConnectionHandle, Connection)> = None;
                let mut buf = Vec::new();
                poll_fn::<(), _>(|cx| {
                    let mut progressed = false;
                    while let Some((client_addr, pkt)) = fabric_server.poll_c2s(cx) {
                        progressed = true;
                        let now = server_bridge.to_quinn(FakeRuntime::now());
                        buf.clear();
                        if let Some(ev) = ep.handle(
                            now,
                            client_addr,
                            None,
                            None,
                            BytesMut::from(pkt.as_slice()),
                            &mut buf,
                        ) {
                            match ev {
                                DatagramEvent::NewConnection(incoming) => {
                                    buf.clear();
                                    if let Ok((ch, mut c)) =
                                        ep.accept(incoming, now, &mut buf, None)
                                    {
                                        // Open an early 0.5-RTT server-initiated
                                        // unidirectional stream in the same flight
                                        // as Server Finished to verify `connect_dns_quic`
                                        // never swallows early `StreamEvent::Opened`
                                        // events (RFC 9250 §4.3.3 / RFC 9114 §6.1).
                                        if let Some(sid) = c.streams().open(quinn_proto::Dir::Uni) {
                                            let _ = c.send_stream(sid).write(b"early");
                                            let _ = c.send_stream(sid).finish();
                                        }
                                        conn = Some((ch, c));
                                        if block_bg.swap(false, Ordering::SeqCst) {
                                            fabric_server.set_tx_blocked(true);
                                        }
                                    }
                                    if !buf.is_empty() {
                                        fabric_server.send_s2c(client_addr, buf.clone());
                                    }
                                }
                                DatagramEvent::ConnectionEvent(ch, cev) => {
                                    if let Some((cur, ref mut c)) = conn
                                        && cur == ch
                                    {
                                        c.handle_event(cev);
                                    }
                                }
                                DatagramEvent::Response(t) => {
                                    let end = t.size.min(buf.len());
                                    if end > 0 {
                                        fabric_server.send_s2c(t.destination, buf[..end].to_vec());
                                    }
                                }
                            }
                        }
                        if let Some((ch, ref mut c)) = conn {
                            let now = server_bridge.to_quinn(FakeRuntime::now());
                            while let Some(ev) = c.poll_endpoint_events() {
                                if let Some(cev) = ep.handle_event(ch, ev) {
                                    c.handle_event(cev);
                                }
                            }
                            while let Some(ev) = c.poll() {
                                if matches!(ev, Event::Connected) {
                                    stats_bg.accepted_connections.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            loop {
                                buf.clear();
                                let Some(t) = c.poll_transmit(now, 1, &mut buf) else {
                                    break;
                                };
                                let end = t.size.min(buf.len());
                                if end > 0 {
                                    fabric_server.send_s2c(t.destination, buf[..end].to_vec());
                                }
                            }
                        }
                    }
                    if progressed {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                })
                .await;
            });

            let client_cfg = build_dns_quic_client_config(
                client_tls.doq_client_config(),
                TransportConfig::default(),
                b"doq",
            )
            .unwrap();
            let connect_res = Arc::new(parking_lot::Mutex::new(None));
            let connect_res_bg = Arc::clone(&connect_res);
            FakeRuntime::spawn_send(async move {
                let res = connect_dns_quic::<VirtualUdpTransport>(
                    "127.0.0.1:853".parse().unwrap(),
                    "virtual.doq.test",
                    client_cfg,
                )
                .await;
                *connect_res_bg.lock() = Some(res);
            });

            // Client received Server Handshake Finished (`Event::Connected`)
            // while outbound `send_slot` is blocked (`Pending`): `connect_dns_quic`
            // MUST wait for `send_slot` to finish rather than returning early
            // and dropping the in-flight handshake packet.
            rt.run_until_stalled();
            assert!(
                connect_res.lock().is_none(),
                "connect_dns_quic must defer breaking until in-flight send_slot finishes"
            );

            // Unblocking TX lets the in-flight TLS Finished send complete and
            // finishes the handshake cleanly on both client and server.
            fabric.set_tx_blocked(false);
            rt.run_until_stalled();
            let mut est = connect_res
                .lock()
                .take()
                .expect("connect_dns_quic must complete once send_slot finishes")
                .expect("handshake should succeed");
            assert!(est.proto.is_connected());
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // The server's 0.5-RTT unidirectional stream MUST still be queued
            // in `est.proto.conn` for the session driver (`PooledDoqHandler` /
            // `PooledDoh3Handler`) rather than silently swallowed during
            // handshake flush.
            let mut saw_early_stream = false;
            while let Some(ev) = est.proto.conn.poll() {
                if matches!(
                    ev,
                    Event::Stream(StreamEvent::Opened {
                        dir: quinn_proto::Dir::Uni
                    })
                ) {
                    saw_early_stream = true;
                }
            }
            assert!(
                saw_early_stream,
                "connect_dns_quic must preserve early 0.5-RTT StreamEvent::Opened for the session driver"
            );
        });
    }
}
