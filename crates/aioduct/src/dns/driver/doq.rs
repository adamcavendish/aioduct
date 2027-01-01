//! Runtime-agnostic inline DNS-over-QUIC (RFC 9250) exchange driver and shared
//! DoQ stream helpers built over [`super::quic`] and
//! [`super::transport::DnsTransport`].
//!
//! Enforces every RFC 9250 client requirement uniformly across `TokioRuntime`,
//! `SmolRuntime`, `CompioRuntime`, custom `RuntimeCompletion` runtimes, and
//! deterministic `FakeRuntime` / `FakeLocalRuntime`:
//! - Strict ALPN `"doq"` negotiation (RFC 9250 §§4.1, 8.1; RFC 9001 §8.1)
//! - UDP port 53 prohibition (RFC 9250 §4.1.1)
//! - One client-initiated bidirectional stream per DNS query with 2-octet
//!   length prefix + `STREAM FIN` (RFC 9250 §4.2)
//! - DNS Message ID `0` on outbound queries and inbound responses (RFC 9250
//!   §§4.2.1, 4.3.3)
//! - Peer `RESET_STREAM` handling (RFC 9250 §§4.3.2, 4.3.4)
//! - Fatal `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` on server-initiated streams,
//!   peer `STOP_SENDING`, non-zero Message ID, malformed/truncated/extra stream
//!   bytes, and `edns-tcp-keepalive` (RFC 9250 §§4.3.3, 5.5.2)
//! - Graceful `CONNECTION_CLOSE(DOQ_NO_ERROR)` teardown (RFC 9250 §4.4).
//!
//! Pooled multiplexed DoQ connection management lives in [`super::pool::doq`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::task::Context;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_proto::{
    Dir, FinishError, IdleTimeout, ReadError, ReadableError, StreamEvent, StreamId,
    TransportConfig, VarInt, WriteError,
};

use super::quic::{
    DnsQuicProto, MAX_CLOSE_FLUSH_PACKETS, QuicSessionHandler, build_dns_quic_client_config,
    close_and_flush_dns_quic, close_and_try_flush_dns_quic_sync, drive_dns_quic,
    flush_pending_transmits,
};
use super::tls::DnsTlsConfig;
use super::transport::{DnsTransport, map_connect_error};
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::doq_proto::{
    DOQ_ALPN, DoqStreamDecoder, DoqStreamViolation, encode_doq_query_frame, validate_doq_port,
};
use crate::dns::{DnsError, DnsQuicKind};

/// Upper bound on QUIC `max_idle_timeout` passed into `quinn-proto` (365 days).
///
/// Stays far below host `Instant` overflow limits on macOS (`~584 yr`), Linux,
/// and Windows while remaining comfortably above `MAX_SLEEP_SEGMENT` (24 days)
/// so multi-segment pool idle timers exercise full segmentation.
const MAX_DOQ_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(365 * 86_400);

/// Default QUIC idle timeout for unpooled inline DoQ exchanges (RFC 9250 §4.4).
const DEFAULT_INLINE_DOQ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Per-stream QUIC receive window (128 KiB > 65,537-byte maximum framed DNS
/// message size per RFC 9250 §4.6).
const DOQ_STREAM_RECV_WINDOW_BYTES: u32 = 128 * 1024;

/// Connection-level QUIC receive window (1 MiB) allowing concurrent in-flight
/// DNS queries while bounding peer memory consumption (RFC 9250 §5.8).
const DOQ_CONN_RECV_WINDOW_BYTES: u32 = 1024 * 1024;

/// Maximum bytes read per `chunks.next(...)` pull on a DoQ receive stream.
const DOQ_STREAM_READ_CHUNK_BYTES: usize = 8192;

/// Close reason payload sent in `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` when
/// a DoQ server violates RFC 9250 §4.3.3 by sending `STOP_SENDING` to a client.
pub(super) const REASON_UNEXPECTED_STOP_SENDING: &[u8] = b"unexpected STOP_SENDING";

/// Close reason payload sent in `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` when
/// a DoQ server violates RFC 9250 §4.3.3 by opening a server-initiated stream.
pub(super) const REASON_UNEXPECTED_SERVER_STREAM: &[u8] = b"unexpected server stream";

/// Clamp a DoQ QUIC idle timeout into `1 ms..=MAX_DOQ_QUIC_IDLE_TIMEOUT` so
/// `quinn-proto`'s internal `now + dt` idle timer can never overflow host
/// `Instant`, and both transport negotiation and pool idle accounting agree.
pub(super) fn clamp_doq_idle_timeout(idle_timeout: Duration) -> Duration {
    idle_timeout.clamp(Duration::from_millis(1), MAX_DOQ_QUIC_IDLE_TIMEOUT)
}

/// Construct a hardened `quinn_proto::TransportConfig` for RFC 9250 DoQ:
/// - Negotiates `idle_timeout` (clamped via [`clamp_doq_idle_timeout`]) without
///   spurious keep-alive probes (RFC 9250 §§4.4, 5.5.2)
/// - Advertises 0 server-initiated bidi/uni streams (enforced at the QUIC
///   transport layer via `STREAM_LIMIT_ERROR` per RFC 9000 §4.6, backed by
///   defense-in-depth `StreamEvent::Opened` rejection per RFC 9250 §4.3.3)
/// - Disables QUIC DATAGRAM frames and DPLPMTUD probes
/// - Bounds per-stream and connection receive windows (RFC 9250 §5.8).
pub(super) fn doq_transport_config(idle_timeout: Duration) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    let clamped = clamp_doq_idle_timeout(idle_timeout);
    if let Ok(timeout) = IdleTimeout::try_from(clamped) {
        cfg.max_idle_timeout(Some(timeout));
    }
    cfg.keep_alive_interval(None);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(0));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(0));
    cfg.datagram_receive_buffer_size(None);
    cfg.mtu_discovery_config(None);
    cfg.stream_receive_window(VarInt::from_u32(DOQ_STREAM_RECV_WINDOW_BYTES));
    cfg.receive_window(VarInt::from_u32(DOQ_CONN_RECV_WINDOW_BYTES));
    cfg
}

pub(super) fn doq_code_varint(code: u64) -> VarInt {
    VarInt::from_u64(code).unwrap_or(VarInt::from_u32(DnsQuicKind::DOQ_PROTOCOL_ERROR as u32))
}

pub(super) fn unexpected_stop_sending_error(code: Option<u64>) -> DnsError {
    let message = match code {
        Some(c) => {
            format!("DoQ server sent unexpected STOP_SENDING (code 0x{c:x}, RFC 9250 §4.3.3)")
        }
        None => "DoQ server sent unexpected STOP_SENDING (RFC 9250 §4.3.3)".to_owned(),
    };
    DnsError::Quic {
        kind: DnsQuicKind::StreamStopped { code },
        message,
    }
}

pub(super) fn forbidden_server_stream_error(dir: Dir) -> DnsError {
    DnsError::Quic {
        kind: DnsQuicKind::Protocol,
        message: format!("DoQ server opened forbidden {dir:?} stream (RFC 9250 §4.3.3)"),
    }
}

pub(super) fn stream_reset_error(code: u64) -> DnsError {
    DnsError::Quic {
        kind: DnsQuicKind::StreamReset { code },
        message: format!(
            "DoQ server reset transaction stream with code 0x{code:x} (RFC 9250 §4.3.2)"
        ),
    }
}

/// Drop guard ensuring any cancelled inline or pooled DoQ driver future sends
/// a best-effort synchronous `CONNECTION_CLOSE(DOQ_NO_ERROR)` before closing
/// its UDP socket (RFC 9250 §4.4).
pub(super) struct CloseOnDropQuic<T: DnsTransport> {
    pub(super) sock: T::UdpSocket,
    pub(super) proto: DnsQuicProto,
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
                doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                b"cancelled",
            );
        }
    }
}

/// Execute one RFC 9250 DNS-over-QUIC exchange completely inline over
/// transport `T` with zero background tasks.
///
/// The caller (`engine.rs`) wraps this future in `MonoDeadline::race` so UDP
/// connect, QUIC + TLS 1.3 handshake, framed query write + `FIN`, and response
/// read + `FIN` are all bounded by the active attempt deadline.
pub(super) async fn exchange_doq<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_doq_port(server_addr)?;
    let framed = Bytes::from(encode_doq_query_frame(packet)?);
    exchange_doq_framed::<T>(server_addr, tls_server_name, framed, tls_config).await
}

/// Inline DoQ exchange accepting an already port-validated, 2-octet framed
/// query payload (avoids double-framing on unpooled runtime fallbacks).
pub(super) async fn exchange_doq_framed<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    framed: Bytes,
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    let client_config = build_dns_quic_client_config(
        tls_config.doq_client_config(),
        doq_transport_config(DEFAULT_INLINE_DOQ_IDLE_TIMEOUT),
        DOQ_ALPN,
    )?;

    let sock = T::udp_connect(server_addr)
        .await
        .map_err(map_connect_error)?;
    let proto = DnsQuicProto::new_client(
        T::now(),
        server_addr,
        tls_server_name.as_str(),
        client_config,
    )?;
    let mut session = CloseOnDropQuic::<T> {
        sock,
        proto,
        closed: false,
    };

    let mut handler = InlineDoqHandler {
        writer: DoqStreamWriter::new(framed),
        stream_id: None,
        decoder: Some(DoqStreamDecoder::new()),
        protocol_close_reason: None,
        connection_lost: false,
    };

    let result = drive_dns_quic::<T, _>(&session.sock, &mut session.proto, &mut handler).await;
    session.closed = true;

    match (&result, handler.protocol_close_reason) {
        (Ok(_), _) => {
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                b"done",
            )
            .await;
        }
        (Err(_), Some(reason)) => {
            //= references/rfc/rfc9250.txt#section-4.3.3
            //# If a peer encounters such an error condition, it is considered a
            //# fatal error.  It SHOULD forcibly abort the connection using QUIC's
            //# CONNECTION_CLOSE mechanism and SHOULD use the DoQ error code
            //# DOQ_PROTOCOL_ERROR.
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                doq_code_varint(DnsQuicKind::DOQ_PROTOCOL_ERROR),
                reason,
            )
            .await;
        }
        (Err(_), None) if !handler.connection_lost && session.proto.is_connected() => {
            // Stream-only failure (such as `RESET_STREAM` or `ClosedStream`)
            // while the QUIC connection itself is still open: tear it down
            // explicitly with `CONNECTION_CLOSE(DOQ_NO_ERROR)` per RFC 9250 §4.4.
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                doq_code_varint(DnsQuicKind::DOQ_NO_ERROR),
                b"done",
            )
            .await;
        }
        (Err(_), None) => {
            // Flush any `CONNECTION_CLOSE` already queued by `quinn-proto`
            // (for example RFC 9001 §8.1 `0x0178` ALPN mismatch or TLS alert).
            flush_pending_transmits::<T>(
                &session.sock,
                &mut session.proto,
                MAX_CLOSE_FLUSH_PACKETS,
            )
            .await;
        }
    }

    result
}

// ── Shared stream send/recv helpers ──────────────────────────────────────────

pub(super) enum SendProgress {
    Complete,
    Blocked,
    Stopped(VarInt),
    ClosedStream,
}

/// Shared non-blocking writer driving a single 2-octet length-framed DoQ query
/// onto one QUIC send stream and terminating it with `STREAM FIN`
/// (RFC 9250 §4.2).
pub(super) struct DoqStreamWriter {
    frame: Bytes,
    written: usize,
    pub(super) finished: bool,
}

impl DoqStreamWriter {
    pub(super) fn new(frame: Bytes) -> Self {
        Self {
            frame,
            written: 0,
            finished: false,
        }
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

pub(super) enum RecvProgress {
    Pending,
    Finished(Vec<u8>),
    Reset(VarInt),
    Violation(DoqStreamViolation),
    ClosedStream,
}

/// Drain all currently buffered ordered chunks from `id` into `decoder_slot`,
/// honoring `STREAM FIN` and `RESET_STREAM`.
pub(super) fn drive_doq_stream_recv(
    proto: &mut DnsQuicProto,
    id: StreamId,
    decoder_slot: &mut Option<DoqStreamDecoder>,
) -> RecvProgress {
    loop {
        let step = match proto.conn.recv_stream(id).read(true) {
            Ok(mut chunks) => {
                let next = chunks.next(DOQ_STREAM_READ_CHUNK_BYTES);
                // Always finalize so `quinn-proto` issues `MAX_STREAM_DATA` /
                // `MAX_DATA` flow-control updates promptly.
                let _ = chunks.finalize();
                next
            }
            Err(ReadableError::IllegalOrderedRead) => {
                return RecvProgress::Violation(DoqStreamViolation::EmptyStream);
            }
            Err(ReadableError::ClosedStream) => return RecvProgress::ClosedStream,
        };

        match step {
            Ok(Some(chunk)) => {
                let Some(decoder) = decoder_slot.as_mut() else {
                    return RecvProgress::ClosedStream;
                };
                if let Err(violation) = decoder.push(&chunk.bytes) {
                    return RecvProgress::Violation(violation);
                }
            }
            Ok(None) => {
                let Some(decoder) = decoder_slot.take() else {
                    return RecvProgress::ClosedStream;
                };
                return match decoder.finish() {
                    Ok(payload) => RecvProgress::Finished(payload),
                    Err(violation) => RecvProgress::Violation(violation),
                };
            }
            Err(ReadError::Blocked) => return RecvProgress::Pending,
            Err(ReadError::Reset(code)) => return RecvProgress::Reset(code),
        }
    }
}

// ── Inline single-query DoQ session handler ──────────────────────────────────

struct InlineDoqHandler {
    writer: DoqStreamWriter,
    stream_id: Option<StreamId>,
    decoder: Option<DoqStreamDecoder>,
    protocol_close_reason: Option<&'static [u8]>,
    connection_lost: bool,
}

impl InlineDoqHandler {
    fn check_peer_stop_sending(
        &mut self,
        proto: &mut DnsQuicProto,
    ) -> ControlFlow<Result<Vec<u8>, DnsError>> {
        // RFC 9250 §4.3.3: a DoQ client MUST NEVER receive a `STOP_SENDING`
        // frame from the server. Checking `frame_rx.stop_sending` also catches
        // `STOP_SENDING` received after our short query + FIN reached `DataRecvd`
        // (where `quinn-proto` no longer emits `StreamEvent::Stopped`).
        if proto.peer_sent_stop_sending() {
            let code = proto.peer_stop_sending_code(self.stream_id);
            self.protocol_close_reason = Some(REASON_UNEXPECTED_STOP_SENDING);
            return ControlFlow::Break(Err(unexpected_stop_sending_error(code)));
        }
        ControlFlow::Continue(())
    }

    fn try_open_and_send(
        &mut self,
        proto: &mut DnsQuicProto,
    ) -> ControlFlow<Result<Vec<u8>, DnsError>> {
        if !proto.is_connected() {
            return ControlFlow::Continue(());
        }
        let id = match self.stream_id {
            Some(id) => id,
            None => {
                let Some(opened) = proto.conn.streams().open(Dir::Bi) else {
                    return ControlFlow::Continue(());
                };
                self.stream_id = Some(opened);
                opened
            }
        };

        if !self.writer.finished {
            match self.writer.drive(proto, id) {
                SendProgress::Complete | SendProgress::Blocked => {}
                SendProgress::Stopped(code) => {
                    self.protocol_close_reason = Some(REASON_UNEXPECTED_STOP_SENDING);
                    return ControlFlow::Break(Err(unexpected_stop_sending_error(Some(
                        code.into_inner(),
                    ))));
                }
                SendProgress::ClosedStream => {
                    return ControlFlow::Break(Err(DnsError::UnexpectedEof));
                }
            }
        }
        ControlFlow::Continue(())
    }
}

impl QuicSessionHandler for InlineDoqHandler {
    type Output = Result<Vec<u8>, DnsError>;

    fn on_poll(
        &mut self,
        proto: &mut DnsQuicProto,
        _cx: &mut Context<'_>,
        _now: Instant,
    ) -> ControlFlow<Self::Output> {
        self.check_peer_stop_sending(proto)?;
        self.try_open_and_send(proto)
    }

    fn on_connected(
        &mut self,
        proto: &mut DnsQuicProto,
        _now: Instant,
    ) -> ControlFlow<Self::Output> {
        self.try_open_and_send(proto)
    }

    fn on_stream_event(
        &mut self,
        proto: &mut DnsQuicProto,
        event: StreamEvent,
        _now: Instant,
    ) -> ControlFlow<Self::Output> {
        match event {
            StreamEvent::Opened { dir } => {
                let _ = proto.conn.streams().accept(dir);
                self.protocol_close_reason = Some(REASON_UNEXPECTED_SERVER_STREAM);
                //= references/rfc/rfc9250.txt#section-4.3.3
                //# *  a client or a server attempts to open a unidirectional QUIC stream
                //#
                //# *  a server attempts to open a server-initiated bidirectional QUIC
                //#    stream
                ControlFlow::Break(Err(forbidden_server_stream_error(dir)))
            }
            StreamEvent::Available { dir: Dir::Bi } => self.try_open_and_send(proto),
            StreamEvent::Available { dir: Dir::Uni } => ControlFlow::Continue(()),
            StreamEvent::Writable { id } if self.stream_id == Some(id) => {
                self.try_open_and_send(proto)
            }
            StreamEvent::Readable { id } if self.stream_id == Some(id) => {
                match drive_doq_stream_recv(proto, id, &mut self.decoder) {
                    RecvProgress::Pending => ControlFlow::Continue(()),
                    RecvProgress::Finished(payload) => {
                        self.check_peer_stop_sending(proto)?;
                        ControlFlow::Break(Ok(payload))
                    }
                    RecvProgress::Reset(code) => {
                        self.check_peer_stop_sending(proto)?;
                        if !self.writer.finished {
                            let _ = proto
                                .conn
                                .send_stream(id)
                                .reset(doq_code_varint(DnsQuicKind::DOQ_REQUEST_CANCELLED));
                        }
                        //= references/rfc/rfc9250.txt#section-4.3.2
                        //# If a server is incapable of sending a DNS response due to an internal
                        //# error, it SHOULD issue a QUIC RESET_STREAM frame.  The error code
                        //# SHOULD be set to DOQ_INTERNAL_ERROR.  The corresponding DNS
                        //# transaction MUST be abandoned.
                        ControlFlow::Break(Err(stream_reset_error(code.into_inner())))
                    }
                    RecvProgress::Violation(violation) => {
                        self.protocol_close_reason = Some(violation.close_reason());
                        ControlFlow::Break(Err(violation.into_dns_error()))
                    }
                    RecvProgress::ClosedStream => ControlFlow::Break(Err(DnsError::UnexpectedEof)),
                }
            }
            StreamEvent::Stopped { error_code, .. } => {
                self.protocol_close_reason = Some(REASON_UNEXPECTED_STOP_SENDING);
                //= references/rfc/rfc9250.txt#section-4.3.3
                //# *  a client receives a STOP_SENDING request
                ControlFlow::Break(Err(unexpected_stop_sending_error(Some(
                    error_code.into_inner(),
                ))))
            }
            StreamEvent::Writable { .. }
            | StreamEvent::Readable { .. }
            | StreamEvent::Finished { .. } => ControlFlow::Continue(()),
        }
    }

    fn on_terminal_error(&mut self, error: DnsError, _now: Instant) -> Self::Output {
        self.connection_lost = true;
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doq_transport_config_clamps_zero_and_duration_max_safely_for_quinn_proto() {
        let _ = doq_transport_config(Duration::ZERO);
        let max_cfg = doq_transport_config(Duration::MAX);

        // Verify passing `doq_transport_config(Duration::MAX)` into a real
        // `quinn_proto::Endpoint::connect` + initial transmit never overflows
        // host `Instant` inside `quinn-proto`'s `reset_idle_timeout`.
        #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
        {
            let connector = crate::tls::RustlsConnector::with_webpki_roots();
            let dns_tls = DnsTlsConfig::from_connector(&connector);
            let client_cfg =
                build_dns_quic_client_config(dns_tls.doq_client_config(), max_cfg, DOQ_ALPN)
                    .unwrap();
            let now = Instant::now();
            let mut proto = DnsQuicProto::new_client(
                now,
                "127.0.0.1:853".parse().unwrap(),
                "max-idle.doq.test",
                client_cfg,
            )
            .unwrap();
            let mut scratch = Vec::new();
            let _ = proto.conn.poll_transmit(now, 1, &mut scratch);
            let _ = proto.conn.poll_timeout();
        }
    }
}
