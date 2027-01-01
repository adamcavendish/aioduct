//! Runtime-agnostic inline DNS-over-HTTP/3 (RFC 8484 over RFC 9114 / RFC 9204)
//! exchange driver and shared DoH3 QUIC stream helpers built over
//! [`super::quic`] and [`crate::dns::proto::doh3`].
//!
//! Enforces every RFC 8484 and RFC 9114 client requirement uniformly across
//! `TokioRuntime`, `SmolRuntime`, `CompioRuntime`, custom `RuntimeCompletion`
//! runtimes, and deterministic `FakeRuntime` / `FakeLocalRuntime` with zero
//! `+ Send` bounds and zero `quinn-udp` dependency:
//! - Strict ALPN `"h3"` negotiation (RFC 9114 §3.1, RFC 9001 §8.1)
//! - Client unidirectional control stream (`0x00`) + `SETTINGS` (16 KiB
//!   `SETTINGS_MAX_FIELD_SECTION_SIZE`, zero QPACK dynamic table) kept open
//!   without `FIN` (RFC 9114 §6.2.1)
//! - Peer control, QPACK encoder/decoder, push rejection (`H3_ID_ERROR`),
//!   bounded unknown/GREASE uni stream ignoring (`STOP_SENDING`), and
//!   monotonic `GOAWAY(last_stream_id)` validation
//! - Server-initiated bidirectional stream prohibition (`max_concurrent_bidi_streams = 0`
//!   plus defense-in-depth `H3_STREAM_CREATION_ERROR`, RFC 9114 §6.1)
//! - Request stream `STOP_SENDING` tolerance for early responses (RFC 9114 §4.1)
//!   contrasted with fatal `H3_CLOSED_CRITICAL_STREAM` on the client control stream
//! - RFC 8484 `POST` + `application/dns-message`, strict `200 OK` /
//!   `Content-Type` / `Content-Encoding` / 65,535-byte cap / `Age` extraction
//! - Graceful `CONNECTION_CLOSE(H3_NO_ERROR)` teardown.
//!
//! Pooled multiplexed DoH3 connection management lives in [`super::pool::doh3`].

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::task::Context;
use std::time::Duration;

use quinn_proto::{Dir, Side, StreamEvent, StreamId, TransportConfig, VarInt};

use super::quic::{
    CloseOnDropQuic, DEFAULT_INLINE_QUIC_IDLE_TIMEOUT, DnsQuicChunk, DnsQuicProto,
    MAX_CLOSE_FLUSH_PACKETS, QuicSessionHandler, QuicStreamWriter, SendProgress,
    build_dns_quic_client_config, close_and_flush_dns_quic, dns_quic_transport_config,
    drive_dns_quic, flush_pending_transmits, read_dns_quic_chunk,
};
use super::tls::DnsTlsConfig;
use super::transport::{DnsTransport, map_connect_error};
use crate::core::time::{MonoTime, Timeline};
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::proto::doh::{DohExchangeReply, MAX_DOH_RESPONSE_BYTES};
use crate::dns::proto::doh3::{
    DOH3_ALPN, Doh3ConnectionState, Doh3ResponseDecoder, Doh3StreamRejection,
    encode_doh3_control_preface, encode_doh3_request, h3_goaway_error, h3_stream_reset_error,
    map_doh3_quic_error, map_h3_connection_close_to_dns_error,
};
use crate::dns::{DnsError, DnsWireKind};
use crate::h3_proto::error::{H3ConnectionClose, H3ErrorCode};

/// Maximum concurrent server-initiated unidirectional streams advertised for
/// HTTP/3 (Control + QPACK encoder + QPACK decoder + GREASE/extension headroom).
const DOH3_MAX_CONCURRENT_PEER_UNI_STREAMS: u32 = 16;

/// Convert an [`H3ErrorCode`] into a `quinn_proto::VarInt`.
pub(super) fn h3_code_varint(code: H3ErrorCode) -> VarInt {
    VarInt::from_u64(code.value()).unwrap_or(VarInt::from_u32(
        H3ErrorCode::H3_GENERAL_PROTOCOL_ERROR.value() as u32,
    ))
}

/// Construct a hardened `quinn_proto::TransportConfig` for DNS-over-HTTP/3:
/// - Negotiates `idle_timeout` (clamped via [`super::quic::clamp_dns_quic_idle_timeout`])
///   without spurious keep-alive probes
/// - Advertises 0 server-initiated bidirectional streams (RFC 9114 §6.1)
/// - Advertises bounded server-initiated unidirectional streams for peer
///   control, QPACK, and GREASE streams (RFC 9114 §6.2)
/// - Disables QUIC DATAGRAM frames and DPLPMTUD probes
/// - Bounds per-stream and connection receive windows.
pub(super) fn doh3_transport_config(idle_timeout: Duration) -> TransportConfig {
    //= references/rfc/rfc9114.txt#section-6.1
    //# Clients MUST treat
    //# receipt of a server-initiated bidirectional stream as a connection
    //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
    //# been negotiated.
    dns_quic_transport_config(idle_timeout, DOH3_MAX_CONCURRENT_PEER_UNI_STREAMS)
}

/// Client HTTP/3 unidirectional control stream (`0x00` + `SETTINGS`) kept open
/// without `STREAM FIN` for the lifetime of the connection (RFC 9114 §6.2.1).
pub(super) struct ClientControlStream {
    id: Option<StreamId>,
    writer: QuicStreamWriter,
}

impl ClientControlStream {
    pub(super) fn new() -> Self {
        Self {
            id: None,
            writer: QuicStreamWriter::new_without_fin(encode_doh3_control_preface()),
        }
    }

    pub(super) const fn id(&self) -> Option<StreamId> {
        self.id
    }

    /// Returns `true` once the client control stream has been opened and its
    /// initial `SETTINGS` preface has been written to QUIC (RFC 9114 §6.2.1).
    pub(super) const fn is_ready(&self) -> bool {
        self.id.is_some() && self.writer.finished
    }

    /// Open (once) and flush the client HTTP/3 unidirectional control stream
    /// without sending `STREAM FIN` (RFC 9114 §6.2.1).
    ///
    /// Fails closed with `H3_STREAM_CREATION_ERROR` if the peer advertised zero
    /// unidirectional stream credit (`initial_max_streams_uni == 0`, violating
    /// RFC 9114 §6.2), and with `H3_CLOSED_CRITICAL_STREAM` on any peer
    /// `STOP_SENDING` or unexpected closure of the client control stream.
    pub(super) fn open_and_drive(
        &mut self,
        proto: &mut DnsQuicProto,
    ) -> Result<(), H3ConnectionClose> {
        if !proto.is_connected() || proto.conn.is_closed() {
            return Ok(());
        }
        let id = match self.id {
            Some(id) => id,
            None => {
                //= references/rfc/rfc9114.txt#section-6.2
                //# Therefore, the transport parameters sent by both clients
                //# and servers MUST allow the peer to create at least three
                //# unidirectional streams.
                // RFC 9114 §6.2.1: each side initiates a single control stream
                // at connection start and sends its SETTINGS frame first.
                let Some(opened) = proto.conn.streams().open(Dir::Uni) else {
                    return Err(H3ConnectionClose::stream_creation(
                        "HTTP/3 server advertised zero unidirectional stream credit for client control stream (RFC 9114 §6.2)",
                    ));
                };
                self.id = Some(opened);
                opened
            }
        };

        if matches!(proto.conn.send_stream(id).stopped(), Ok(Some(_)) | Err(_)) {
            //= references/rfc/rfc9114.txt#section-6.2.1
            //# If either control
            //# stream is closed at any point, this MUST be treated as a connection
            //# error of type H3_CLOSED_CRITICAL_STREAM.
            return Err(H3ConnectionClose::closed_critical_stream(
                "peer stopped or closed client HTTP/3 control stream",
            ));
        }

        if !self.writer.finished {
            match self.writer.drive(proto, id) {
                SendProgress::Complete | SendProgress::Blocked => {}
                SendProgress::Stopped(code) => {
                    return Err(H3ConnectionClose::closed_critical_stream(format!(
                        "client HTTP/3 control stream stopped with code 0x{:x}",
                        code.into_inner()
                    )));
                }
                SendProgress::ClosedStream => {
                    return Err(H3ConnectionClose::closed_critical_stream(
                        "client HTTP/3 control stream closed unexpectedly",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Drain all currently buffered ordered chunks from peer unidirectional stream
/// `id` through `h3`, issuing `STOP_SENDING(H3_STREAM_CREATION_ERROR)` on
/// ignored unknown/GREASE stream types and returning the lowest `GOAWAY`
/// `last_stream_id` observed during this pass.
pub(super) fn drive_peer_uni_stream(
    proto: &mut DnsQuicProto,
    id: StreamId,
    h3: &mut Doh3ConnectionState,
) -> Result<Option<u64>, H3ConnectionClose> {
    let raw_id = u64::from(id);
    let mut latest_goaway = None;

    loop {
        match read_dns_quic_chunk(proto, id) {
            DnsQuicChunk::Data(chunk) => {
                let effect = h3.on_peer_uni_bytes(raw_id, chunk)?;
                if let Some(goaway_id) = effect.goaway_last_stream_id {
                    latest_goaway = Some(goaway_id);
                }
                if effect.stop_ignored_stream {
                    //= references/rfc/rfc9114.txt#section-6.2
                    //# If reading is aborted, the recipient SHOULD use
                    //# the H3_STREAM_CREATION_ERROR error code or a reserved error code
                    //# (Section 8.1).
                    let _ = proto
                        .conn
                        .recv_stream(id)
                        .stop(h3_code_varint(H3ErrorCode::H3_STREAM_CREATION_ERROR));
                    break;
                }
            }
            DnsQuicChunk::Fin | DnsQuicChunk::Reset(_) | DnsQuicChunk::ClosedStream => {
                h3.on_peer_uni_eof_or_reset(raw_id)?;
                break;
            }
            DnsQuicChunk::Blocked => break,
            DnsQuicChunk::IllegalOrderedRead => {
                return Err(H3ConnectionClose::frame_error(
                    "illegal ordered read on peer HTTP/3 unidirectional stream",
                ));
            }
        }
    }

    Ok(latest_goaway)
}

/// Accept every newly opened peer unidirectional stream AND drain every
/// already-tracked peer unidirectional stream (control + QPACK streams) so
/// buffered `SETTINGS`, `GOAWAY`, or critical-stream violations are always
/// observed before opening request streams or classifying coalesced request
/// resets / connection closes (RFC 9114 §§5.2, 6).
pub(super) fn drive_all_peer_uni_streams(
    proto: &mut DnsQuicProto,
    h3: &mut Doh3ConnectionState,
    scratch: &mut Vec<u64>,
) -> Result<Option<u64>, H3ConnectionClose> {
    let mut lowest_goaway: Option<u64> = None;
    let mut record_goaway = |id: u64| {
        lowest_goaway = Some(match lowest_goaway {
            Some(prev) => prev.min(id),
            None => id,
        });
    };

    while let Some(id) = proto.conn.streams().accept(Dir::Uni) {
        h3.on_peer_uni_opened(u64::from(id));
        if let Some(goaway_id) = drive_peer_uni_stream(proto, id, h3)? {
            record_goaway(goaway_id);
        }
    }
    h3.copy_tracked_peer_uni_ids(scratch);
    for &raw_id in scratch.iter() {
        // Server-initiated unidirectional QUIC stream IDs have low bits `0b11`
        // (RFC 9000 §2.1: bit 0 = server initiator, bit 1 = unidirectional).
        if (raw_id & 0b11) != 0b11 {
            continue;
        }
        let id = StreamId::new(Side::Server, Dir::Uni, raw_id >> 2);
        if let Some(goaway_id) = drive_peer_uni_stream(proto, id, h3)? {
            record_goaway(goaway_id);
        }
    }
    Ok(lowest_goaway)
}

/// Progress reported by [`drive_doh3_response_stream`].
pub(super) enum Doh3RecvProgress {
    Pending,
    Finished(DohExchangeReply),
    Reset(VarInt),
    Rejection(Doh3StreamRejection),
    ClosedStream,
}

/// Drain all currently buffered ordered chunks from client bidirectional
/// request stream `id` into `decoder_slot`.
pub(super) fn drive_doh3_response_stream(
    proto: &mut DnsQuicProto,
    id: StreamId,
    decoder_slot: &mut Option<Doh3ResponseDecoder>,
) -> Doh3RecvProgress {
    loop {
        match read_dns_quic_chunk(proto, id) {
            DnsQuicChunk::Data(chunk) => {
                let Some(decoder) = decoder_slot.as_mut() else {
                    return Doh3RecvProgress::ClosedStream;
                };
                if let Err(rejection) = decoder.push(chunk) {
                    return Doh3RecvProgress::Rejection(rejection);
                }
            }
            DnsQuicChunk::Fin => {
                let Some(decoder) = decoder_slot.take() else {
                    return Doh3RecvProgress::ClosedStream;
                };
                return match decoder.finish() {
                    Ok(reply) => Doh3RecvProgress::Finished(reply),
                    Err(rejection) => Doh3RecvProgress::Rejection(rejection),
                };
            }
            DnsQuicChunk::Blocked => return Doh3RecvProgress::Pending,
            DnsQuicChunk::Reset(code) => return Doh3RecvProgress::Reset(code),
            DnsQuicChunk::IllegalOrderedRead => {
                let close = H3ConnectionClose::frame_error(
                    "illegal ordered read on HTTP/3 response stream",
                );
                let error = map_h3_connection_close_to_dns_error(&close);
                return Doh3RecvProgress::Rejection(Doh3StreamRejection::Connection {
                    close,
                    error,
                });
            }
            DnsQuicChunk::ClosedStream => return Doh3RecvProgress::ClosedStream,
        }
    }
}

/// Execute one RFC 8484 DNS-over-HTTP/3 exchange completely inline over
/// transport `T` with zero background tasks.
///
/// The caller (`engine.rs`) wraps this future in `MonoDeadline::race` so UDP
/// connect, QUIC + TLS 1.3 handshake (`ALPN = "h3"`), HTTP/3 control preface,
/// `POST` request `HEADERS` + `DATA` + `FIN`, and response decoding are all
/// strictly bounded by the attempt deadline.
pub(super) async fn exchange_doh3<T: DnsTransport>(
    server_addr: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DOH_RESPONSE_BYTES,
        }));
    }

    let client_config = build_dns_quic_client_config(
        tls_config.doh3_client_config(),
        doh3_transport_config(DEFAULT_INLINE_QUIC_IDLE_TIMEOUT),
        DOH3_ALPN,
    )?;

    let sock = T::udp_connect(server_addr)
        .await
        .map_err(map_connect_error)?;
    let timeline = Timeline::new(T::now());
    let proto = DnsQuicProto::new_client(
        MonoTime::ZERO,
        server_addr,
        endpoint.tls_server_name.as_str(),
        client_config,
    )?;
    let mut session = CloseOnDropQuic::<T> {
        sock,
        proto,
        timeline,
        close_code: h3_code_varint(H3ErrorCode::H3_NO_ERROR),
        closed: false,
    };

    let mut handler = InlineDoh3Handler {
        endpoint,
        packet,
        h3: Doh3ConnectionState::new(),
        control: ClientControlStream::new(),
        peer_uni_ids_scratch: Vec::new(),
        stream_id: None,
        request_writer: None,
        decoder: Some(Doh3ResponseDecoder::new()),
        protocol_close: None,
        connection_lost: false,
    };

    let result = drive_dns_quic::<T, _>(
        &session.sock,
        &mut session.proto,
        session.timeline,
        &mut handler,
    )
    .await;

    match (&result, &handler.protocol_close) {
        (Ok(_), _) => {
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                session.timeline,
                h3_code_varint(H3ErrorCode::H3_NO_ERROR),
                b"done",
            )
            .await;
            session.closed = true;
        }
        (Err(_), Some(close)) => {
            session.close_code = h3_code_varint(close.code);
            if session.proto.is_connected() && handler.stream_id.is_none() {
                // Flush Client TLS Finished before sending a 1-RTT HTTP/3
                // application `CONNECTION_CLOSE` so peers can decrypt the
                // HTTP/3 error code even on immediate post-handshake errors
                // (such as `initial_max_streams_uni == 0` or 0.5-RTT
                // critical-stream violations).
                flush_pending_transmits::<T>(
                    &session.sock,
                    &mut session.proto,
                    session.timeline,
                    4,
                )
                .await;
            }
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                session.timeline,
                session.close_code,
                close.reason.as_bytes(),
            )
            .await;
            session.closed = true;
        }
        (Err(_), None) if !handler.connection_lost && session.proto.is_connected() => {
            // Flush any queued Client TLS Finished or stream-local
            // `STOP_SENDING`/`RESET_STREAM` frames before closing with
            // `H3_NO_ERROR` so `conn.close()` does not discard them.
            flush_pending_transmits::<T>(&session.sock, &mut session.proto, session.timeline, 4)
                .await;
            close_and_flush_dns_quic::<T>(
                &session.sock,
                &mut session.proto,
                session.timeline,
                h3_code_varint(H3ErrorCode::H3_NO_ERROR),
                b"done",
            )
            .await;
            session.closed = true;
        }
        (Err(_), None) => {
            // Connection already lost or failed pre-handshake: mark closed
            // and flush any `CONNECTION_CLOSE` already queued by `quinn-proto`
            // (such as RFC 9001 §8.1 `0x0178` ALPN mismatch or TLS alert).
            session.closed = true;
            flush_pending_transmits::<T>(
                &session.sock,
                &mut session.proto,
                session.timeline,
                MAX_CLOSE_FLUSH_PACKETS,
            )
            .await;
        }
    }

    result
}

// ── Inline single-query DoH3 session handler ─────────────────────────────────

struct InlineDoh3Handler<'a> {
    endpoint: &'a ValidatedDohEndpoint,
    packet: &'a [u8],
    h3: Doh3ConnectionState,
    control: ClientControlStream,
    peer_uni_ids_scratch: Vec<u64>,
    stream_id: Option<StreamId>,
    request_writer: Option<QuicStreamWriter>,
    decoder: Option<Doh3ResponseDecoder>,
    protocol_close: Option<H3ConnectionClose>,
    connection_lost: bool,
}

impl InlineDoh3Handler<'_> {
    fn fail_connection_close(
        &mut self,
        close: H3ConnectionClose,
    ) -> ControlFlow<Result<DohExchangeReply, DnsError>> {
        let err = map_h3_connection_close_to_dns_error(&close);
        self.protocol_close = Some(close);
        ControlFlow::Break(Err(err))
    }

    fn check_goaway(&self, last_stream_id: u64) -> ControlFlow<Result<DohExchangeReply, DnsError>> {
        let rejected = match self.stream_id {
            Some(sid) => u64::from(sid) >= last_stream_id,
            None => true,
        };
        if rejected {
            ControlFlow::Break(Err(h3_goaway_error(last_stream_id)))
        } else {
            ControlFlow::Continue(())
        }
    }

    fn drive_peer_uni(
        &mut self,
        proto: &mut DnsQuicProto,
    ) -> ControlFlow<Result<DohExchangeReply, DnsError>> {
        match drive_all_peer_uni_streams(proto, &mut self.h3, &mut self.peer_uni_ids_scratch) {
            Ok(Some(goaway_id)) => self.check_goaway(goaway_id),
            Ok(None) => ControlFlow::Continue(()),
            Err(close) => self.fail_connection_close(close),
        }
    }

    fn try_drive_streams(
        &mut self,
        proto: &mut DnsQuicProto,
    ) -> ControlFlow<Result<DohExchangeReply, DnsError>> {
        if !proto.is_connected() || proto.conn.is_closed() {
            return ControlFlow::Continue(());
        }

        // 1. Open and write client control stream (`SETTINGS`, NO FIN) first,
        //    and drain all peer unidirectional streams (including split 0.5-RTT
        //    server SETTINGS/GOAWAY frames) before opening any request stream.
        if let Err(close) = self.control.open_and_drive(proto) {
            return self.fail_connection_close(close);
        }
        self.drive_peer_uni(proto)?;

        // RFC 9114 §§3.2, 6.2.1: do not open a request stream until the client
        // control stream + SETTINGS preface has been written.
        if !self.control.is_ready() {
            return ControlFlow::Continue(());
        }

        // 2. Open and write the single client bidirectional request stream.
        if self.stream_id.is_none() {
            if let Some(goaway_id) = self.h3.goaway_id() {
                return ControlFlow::Break(Err(h3_goaway_error(goaway_id)));
            }
            let encoded = match encode_doh3_request(
                self.endpoint,
                self.packet,
                self.h3.peer_max_field_section_size(),
            ) {
                Ok(bytes) => bytes,
                Err(err) => return ControlFlow::Break(Err(err)),
            };
            let Some(opened) = proto.conn.streams().open(Dir::Bi) else {
                return ControlFlow::Continue(());
            };
            self.h3.record_opened_request_stream();
            self.stream_id = Some(opened);
            self.request_writer = Some(QuicStreamWriter::new_with_fin(encoded));
        }

        if let (Some(id), Some(writer)) = (self.stream_id, self.request_writer.as_mut())
            && !writer.finished
        {
            match writer.drive(proto, id) {
                SendProgress::Complete | SendProgress::Blocked => {}
                SendProgress::Stopped(code) => {
                    // RFC 9000 §3.5 & RFC 9114 §§4.1, 4.1.1: receiving peer
                    // STOP_SENDING requires replying with RESET_STREAM
                    // mirroring the peer's error code while continuing to read
                    // any complete response.
                    let _ = proto.conn.send_stream(id).reset(code);
                    writer.mark_finished();
                }
                SendProgress::ClosedStream => {
                    writer.mark_finished();
                }
            }
        }

        ControlFlow::Continue(())
    }
}

impl QuicSessionHandler for InlineDoh3Handler<'_> {
    type Output = Result<DohExchangeReply, DnsError>;

    fn on_poll(
        &mut self,
        proto: &mut DnsQuicProto,
        _cx: &mut Context<'_>,
        _now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        self.try_drive_streams(proto)
    }

    fn on_connected(
        &mut self,
        proto: &mut DnsQuicProto,
        _now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        self.try_drive_streams(proto)
    }

    fn on_stream_event(
        &mut self,
        proto: &mut DnsQuicProto,
        event: StreamEvent,
        _now: MonoTime,
    ) -> ControlFlow<Self::Output> {
        match event {
            StreamEvent::Opened { dir: Dir::Bi } => {
                let _ = proto.conn.streams().accept(Dir::Bi);
                self.fail_connection_close(H3ConnectionClose::stream_creation(
                    "HTTP/3 server initiated forbidden bidirectional stream (RFC 9114 §6.1)",
                ))
            }
            StreamEvent::Opened { dir: Dir::Uni } => self.drive_peer_uni(proto),
            StreamEvent::Available {
                dir: Dir::Bi | Dir::Uni,
            } => self.try_drive_streams(proto),
            StreamEvent::Writable { id }
                if self.control.id() == Some(id) || self.stream_id == Some(id) =>
            {
                self.try_drive_streams(proto)
            }
            StreamEvent::Readable { id } => {
                if self.h3.is_tracked_peer_uni(u64::from(id)) {
                    return match drive_peer_uni_stream(proto, id, &mut self.h3) {
                        Ok(Some(goaway_id)) => self.check_goaway(goaway_id),
                        Ok(None) => ControlFlow::Continue(()),
                        Err(close) => self.fail_connection_close(close),
                    };
                }
                if self.stream_id != Some(id) {
                    return ControlFlow::Continue(());
                }
                match drive_doh3_response_stream(proto, id, &mut self.decoder) {
                    Doh3RecvProgress::Pending => ControlFlow::Continue(()),
                    Doh3RecvProgress::Finished(reply) => ControlFlow::Break(Ok(reply)),
                    Doh3RecvProgress::Reset(code) => {
                        self.drive_peer_uni(proto)?;
                        if let Some(writer) = self.request_writer.as_mut()
                            && !writer.finished
                        {
                            let _ = proto
                                .conn
                                .send_stream(id)
                                .reset(h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED));
                            writer.mark_finished();
                        }
                        ControlFlow::Break(Err(h3_stream_reset_error(code.into_inner())))
                    }
                    Doh3RecvProgress::Rejection(Doh3StreamRejection::Stream {
                        stop_code,
                        error,
                    }) => {
                        let _ = proto.conn.recv_stream(id).stop(h3_code_varint(stop_code));
                        if let Some(writer) = self.request_writer.as_mut()
                            && !writer.finished
                        {
                            let _ = proto
                                .conn
                                .send_stream(id)
                                .reset(h3_code_varint(H3ErrorCode::H3_REQUEST_CANCELLED));
                            writer.mark_finished();
                        }
                        ControlFlow::Break(Err(error))
                    }
                    Doh3RecvProgress::Rejection(Doh3StreamRejection::Connection {
                        close,
                        error,
                    }) => {
                        self.protocol_close = Some(close);
                        ControlFlow::Break(Err(error))
                    }
                    Doh3RecvProgress::ClosedStream => {
                        self.drive_peer_uni(proto)?;
                        ControlFlow::Break(Err(DnsError::UnexpectedEof))
                    }
                }
            }
            StreamEvent::Stopped { id, error_code } => {
                if self.control.id() == Some(id) {
                    return self.fail_connection_close(H3ConnectionClose::closed_critical_stream(
                        "peer sent STOP_SENDING on client HTTP/3 control stream",
                    ));
                }
                if self.stream_id == Some(id)
                    && let Some(writer) = self.request_writer.as_mut()
                {
                    // RFC 9000 §3.5 & RFC 9114 §§4.1, 4.1.1: acknowledge peer
                    // STOP_SENDING with RESET_STREAM(error_code) and keep
                    // reading the response stream.
                    let _ = proto.conn.send_stream(id).reset(error_code);
                    writer.mark_finished();
                }
                ControlFlow::Continue(())
            }
            StreamEvent::Writable { .. } | StreamEvent::Finished { .. } => {
                ControlFlow::Continue(())
            }
        }
    }

    fn on_terminal_error(
        &mut self,
        proto: &mut DnsQuicProto,
        error: DnsError,
        _now: MonoTime,
    ) -> Self::Output {
        self.connection_lost = true;
        if let ControlFlow::Break(res) = self.drive_peer_uni(proto) {
            return res;
        }
        Err(map_doh3_quic_error(error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh3_transport_config_clamps_idle_timeout_safely_for_quinn_proto() {
        let _ = doh3_transport_config(Duration::ZERO);
        let max_cfg = doh3_transport_config(Duration::MAX);

        #[cfg(any(feature = "rustls-ring", feature = "rustls-aws-lc-rs"))]
        {
            let connector = crate::tls::RustlsConnector::with_webpki_roots();
            let dns_tls = DnsTlsConfig::from_connector(&connector);
            let client_cfg =
                build_dns_quic_client_config(dns_tls.doh3_client_config(), max_cfg, DOH3_ALPN)
                    .unwrap();
            let now = MonoTime::ZERO;
            let mut proto = DnsQuicProto::new_client(
                now,
                "127.0.0.1:443".parse().unwrap(),
                "max-idle.doh3.test",
                client_cfg,
            )
            .unwrap();
            let _ = proto.next_transmit(now);
            let _ = proto.poll_timeout(now);
        }
    }
}
