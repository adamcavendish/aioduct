//! Pure Sans-IO RFC 9250 DNS-over-QUIC framing, error codes, and stream
//! protocol validation.
//!
//! Runtime-free, socket-free, and `#![forbid(unsafe_code)]` so every stream
//! framing boundary, Message ID `0` check, `edns-tcp-keepalive` rejection, and
//! error classification rule is deterministically verifiable under unit tests,
//! fuzzers, and Miri.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use super::{ConnReuse, QUIC_TRANSPORT_NO_ERROR, RetryDisposition, is_retryable_reused_io_kind};
use crate::dns::config::DEFAULT_DNS_PORT;
use crate::dns::wire::{
    HEADER_LEN, MAX_DNS_MESSAGE_LEN, RecordType, TCP_LENGTH_PREFIX_LEN, WireMode, decode_header,
    decode_message_resilient, encode_tcp_frame, wire_has_edns_tcp_keepalive,
};
use crate::dns::{DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsQuicKind, DnsWireKind};

/// ALPN protocol token identifying DNS-over-QUIC (RFC 9250 §§4.1, 8.1).
//= references/rfc/rfc9250.txt#section-8.1
//# The "doq" string identifies DoQ:
//#
//# Protocol:  DoQ
//#
//# Identification Sequence:  0x64 0x6F 0x71 ("doq")
#[cfg(any(feature = "doq", test))]
pub(crate) const DOQ_ALPN: &[u8] = b"doq";

/// RFC 9250 §4.3: Reserved alternative error code for testing unknown error
/// code handling.
#[cfg(test)]
const DOQ_ERROR_RESERVED: u64 = 0xd098_ea5e;

/// Classify whether a DoQ connection failure on an in-flight stream permits
/// one transparent retry on a fresh QUIC connection.
pub(crate) fn classify_doq_connection_retry(
    error: &DnsError,
    reuse: ConnReuse,
) -> RetryDisposition {
    if reuse != ConnReuse::Reused {
        return RetryDisposition::Terminal;
    }
    match error {
        DnsError::UnexpectedEof => RetryDisposition::Retryable,
        DnsError::Io { kind, .. } if is_retryable_reused_io_kind(*kind) => {
            RetryDisposition::Retryable
        }
        DnsError::Quic { kind, .. } => match kind {
            DnsQuicKind::TimedOut
            | DnsQuicKind::StatelessReset
            | DnsQuicKind::Closed
            | DnsQuicKind::Transport {
                code: QUIC_TRANSPORT_NO_ERROR,
            } => RetryDisposition::Retryable,
            // RFC 9250 §4.4: a graceful server idle close (`DOQ_NO_ERROR`, or
            // QUIC transport `NO_ERROR` `0x0` above) racing a query sent on a
            // reused connection is safe to retry once on a fresh connection.
            // All other application error codes — including `DOQ_EXCESSIVE_LOAD`,
            // `DOQ_PROTOCOL_ERROR`, and unknown/unexpected codes treated as
            // `DOQ_UNSPECIFIED_ERROR` per RFC 9250 §4.3.4 — plus single-stream
            // `RESET_STREAM` (RFC 9250 §4.3.2) stay terminal.
            DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_NO_ERROR,
            } => RetryDisposition::Retryable,
            DnsQuicKind::Protocol
            | DnsQuicKind::VersionMismatch
            | DnsQuicKind::StreamReset { .. }
            | DnsQuicKind::StreamStopped { .. }
            | DnsQuicKind::ApplicationClose { .. }
            | DnsQuicKind::Transport { .. } => RetryDisposition::Terminal,
        },
        _ => RetryDisposition::Terminal,
    }
}

/// Reject plaintext DNS port 53 for DNS-over-QUIC per RFC 9250 §4.1.1.
pub(crate) fn validate_doq_port(server_addr: SocketAddr) -> Result<(), DnsError> {
    //= references/rfc/rfc9250.txt#section-4.1.1
    //# DoQ connections MUST NOT use UDP port 53.
    if server_addr.port() == DEFAULT_DNS_PORT {
        return Err(DnsError::ForbiddenPlaintextPort {
            protocol: DnsEncryptedProtocol::DoQ,
            port: DEFAULT_DNS_PORT,
        });
    }
    Ok(())
}

/// Validate and 2-octet length-frame an outbound DNS-over-QUIC query payload
/// (RFC 9250 §§4.2, 4.2.1, 4.6, 5.5.2).
///
/// Enforces:
/// - Message length is in `2..=65_535` octets (RFC 9250 §4.6).
/// - Leading 16-bit DNS Message ID is `0` (RFC 9250 §4.2.1).
/// - Absence of `edns-tcp-keepalive` EDNS(0) option (RFC 9250 §5.5.2).
/// - Encodes the 2-octet big-endian length prefix required by RFC 9250 §4.2.
pub(crate) fn encode_doq_query_frame(packet: &[u8]) -> Result<Vec<u8>, DnsError> {
    if packet.len() > MAX_DNS_MESSAGE_LEN {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DNS_MESSAGE_LEN,
        }));
    }
    if packet.len() < 2 {
        return Err(DnsError::Framing(DnsFramingKind::QueryFrameTooShort {
            actual: packet.len(),
        }));
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != 0 {
        return Err(DnsError::Quic {
            kind: DnsQuicKind::Protocol,
            message: format!(
                "outbound DoQ query must carry Message ID 0 (RFC 9250 §4.2.1), got 0x{txid:04x}"
            ),
        });
    }
    if wire_has_edns_tcp_keepalive(packet) {
        //= references/rfc/rfc9250.txt#section-5.5.2
        //# Clients and servers MUST NOT send
        //# the edns-tcp-keepalive EDNS(0) Option [RFC7828] in any messages sent
        //# on a DoQ connection (because it is specific to the use of TCP/TLS as
        //# a transport).
        return Err(DnsError::Quic {
            kind: DnsQuicKind::Protocol,
            message:
                "outbound DoQ query must not contain edns-tcp-keepalive EDNS(0) option (RFC 9250 §5.5.2)"
                    .to_owned(),
        });
    }
    //= references/rfc/rfc9250.txt#section-4.2
    //# All DNS messages (queries and responses) sent over DoQ connections
    //# MUST be encoded as a 2-octet length field followed by the message
    //# content as specified in [RFC1035].
    encode_tcp_frame(packet)
}

/// Returns `true` for wire errors that should fail only the individual DNS
/// transaction in `ExchangeMachine` rather than aborting a pooled DoQ
/// connection with `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)`:
/// - Local safety caps on valid large RFC 9250 §4.6 messages;
/// - Relayed single-RR authoritative RDATA defects (excluding hop-by-hop
///   EDNS0 OPT `TYPE = 41` records generated by the DoQ server itself).
fn is_non_fatal_doq_wire_error(kind: &DnsWireKind) -> bool {
    if let DnsWireKind::InvalidRdataLength { rtype, .. } = kind {
        return *rtype != RecordType::Opt.to_u16();
    }
    matches!(
        kind,
        DnsWireKind::QuestionLimitExceeded { .. }
            | DnsWireKind::RecordLimitExceeded { .. }
            | DnsWireKind::CompressedNameNotAllowed { .. }
            | DnsWireKind::InvalidClassForRdata { .. }
    )
}

/// Structured RFC 9250 §4.3.3 protocol violation observed while decoding a DoQ
/// response stream.
///
/// Every violation requires forcibly aborting the QUIC connection with
/// `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` (RFC 9250 §4.3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DoqStreamViolation {
    /// Stream carried a zero-byte length prefix (`0x0000`).
    ZeroLengthFrame,
    /// Stream declared a DNS payload shorter than the 12-octet RFC 1035 header.
    FrameTooShort { declared: usize },
    /// Stream received `FIN` before any complete response arrived.
    EmptyStream,
    /// Stream received `FIN` before the 2-octet length prefix completed.
    TruncatedLengthPrefix,
    /// Stream received `FIN` before all declared payload octets arrived.
    TruncatedPayload { expected: usize, actual: usize },
    /// Stream carried trailing octets or a second response message after a
    /// single-query DNS response (RFC 9250 §4.3.3).
    UnexpectedTrailingBytes { declared: usize },
    /// Response carried a non-zero DNS Message ID (RFC 9250 §§4.2.1, 4.3.3).
    NonZeroMessageId { actual: u16 },
    /// Response carried the forbidden `edns-tcp-keepalive` EDNS(0) option
    /// (RFC 9250 §§4.3.3, 5.5.2, RFC 7828).
    ForbiddenTcpKeepalive,
    /// Response carried a malformed DNS wire payload (RFC 9250 §4.3.3).
    MalformedDnsMessage,
}

impl DoqStreamViolation {
    /// Convert this DoQ stream violation into a structured `DnsError::Quic`.
    #[cfg(any(feature = "doq", test))]
    pub(crate) fn into_dns_error(self) -> DnsError {
        let message = match self {
            Self::ZeroLengthFrame => {
                "DoQ response carried zero-length frame prefix (RFC 9250 §4.2)".to_owned()
            }
            Self::FrameTooShort { declared } => format!(
                "DoQ response declared {declared}-byte DNS message shorter than {HEADER_LEN}-byte header (RFC 9250 §4.3.3)"
            ),
            Self::EmptyStream => {
                "DoQ server closed stream with FIN before sending a response (RFC 9250 §4.3.3)"
                    .to_owned()
            }
            Self::TruncatedLengthPrefix => {
                "DoQ server closed stream mid-length prefix (RFC 9250 §4.3.3)".to_owned()
            }
            Self::TruncatedPayload { expected, actual } => format!(
                "DoQ server closed stream after {actual} of {expected} declared response bytes (RFC 9250 §4.3.3)"
            ),
            Self::UnexpectedTrailingBytes { declared } => format!(
                "DoQ stream carried unexpected bytes after {declared}-byte DNS response (RFC 9250 §4.3.3)"
            ),
            Self::NonZeroMessageId { actual } => format!(
                "DoQ response carried non-zero DNS Message ID 0x{actual:04x} (RFC 9250 §§4.2.1, 4.3.3)"
            ),
            Self::ForbiddenTcpKeepalive => {
                "DoQ response contained forbidden edns-tcp-keepalive EDNS(0) option (RFC 9250 §§4.3.3, 5.5.2)"
                    .to_owned()
            }
            Self::MalformedDnsMessage => {
                "DoQ response carried malformed DNS wire message (RFC 9250 §4.3.3)".to_owned()
            }
        };
        DnsError::Quic {
            kind: DnsQuicKind::Protocol,
            message,
        }
    }

    /// Short ASCII close reason for QUIC `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)`.
    #[cfg(any(feature = "doq", test))]
    pub(crate) const fn close_reason(self) -> &'static [u8] {
        match self {
            Self::ZeroLengthFrame => b"zero-length DoQ frame",
            Self::FrameTooShort { .. } => b"short DoQ DNS header",
            Self::EmptyStream => b"empty DoQ response stream",
            Self::TruncatedLengthPrefix => b"truncated DoQ length prefix",
            Self::TruncatedPayload { .. } => b"truncated DoQ response message",
            Self::UnexpectedTrailingBytes { .. } => b"unexpected extra DoQ stream bytes",
            Self::NonZeroMessageId { .. } => b"non-zero DoQ message ID",
            Self::ForbiddenTcpKeepalive => b"forbidden edns-tcp-keepalive",
            Self::MalformedDnsMessage => b"malformed DoQ DNS message",
        }
    }
}

/// Pure Sans-IO incremental decoder for a single client-initiated RFC 9250
/// DoQ transaction response stream.
///
/// Enforces:
/// - Exact 2-octet length prefix framing (RFC 9250 §4.2), rejecting zero length.
/// - Bounded allocation (`<= declared_len <= 65_535`).
/// - Immediate rejection of any trailing bytes / extra responses beyond the
///   single expected DNS response (RFC 9250 §4.3.3).
/// - Strict completion on QUIC `STREAM FIN` (RFC 9250 §§4.2, 4.3.3).
/// - Non-zero Message ID rejection (RFC 9250 §§4.2.1, 4.3.3).
/// - `edns-tcp-keepalive` EDNS(0) option rejection (RFC 9250 §§4.3.3, 5.5.2).
#[derive(Debug, Default)]
pub(crate) struct DoqStreamDecoder {
    prefix: [u8; TCP_LENGTH_PREFIX_LEN],
    prefix_len: usize,
    declared_len: Option<usize>,
    payload: Vec<u8>,
}

impl DoqStreamDecoder {
    /// Create a fresh decoder awaiting the 2-octet length prefix and response
    /// payload on one DoQ stream.
    pub(crate) const fn new() -> Self {
        Self {
            prefix: [0u8; TCP_LENGTH_PREFIX_LEN],
            prefix_len: 0,
            declared_len: None,
            payload: Vec::new(),
        }
    }

    /// Returns `true` once all declared response octets have arrived and only
    /// the peer's QUIC `STREAM FIN` remains.
    #[cfg(test)]
    pub(crate) fn is_payload_complete(&self) -> bool {
        self.declared_len
            .is_some_and(|declared| self.payload.len() == declared)
    }

    /// Feed a chunk of ordered bytes received from the QUIC receive stream.
    pub(crate) fn push(&mut self, mut chunk: &[u8]) -> Result<(), DoqStreamViolation> {
        if chunk.is_empty() {
            return Ok(());
        }

        if self.declared_len.is_none() {
            let need = TCP_LENGTH_PREFIX_LEN - self.prefix_len;
            let take = need.min(chunk.len());
            self.prefix[self.prefix_len..self.prefix_len + take].copy_from_slice(&chunk[..take]);
            self.prefix_len += take;
            chunk = &chunk[take..];

            if self.prefix_len == TCP_LENGTH_PREFIX_LEN {
                let declared = usize::from(u16::from_be_bytes(self.prefix));
                if declared == 0 {
                    return Err(DoqStreamViolation::ZeroLengthFrame);
                }
                if declared < HEADER_LEN {
                    return Err(DoqStreamViolation::FrameTooShort { declared });
                }
                self.declared_len = Some(declared);
                // Cap upfront reservation to avoid a 64 KiB allocation on a
                // tiny or truncated frame while avoiding extra reallocs for
                // ordinary DNS responses.
                self.payload.reserve(declared.min(4096));
            }
        }

        if chunk.is_empty() {
            return Ok(());
        }

        let Some(declared) = self.declared_len else {
            return Ok(());
        };
        let remaining = declared.saturating_sub(self.payload.len());
        let take = chunk.len().min(remaining);
        self.payload.extend_from_slice(&chunk[..take]);

        // Fail fast as soon as the 2-byte Message ID has arrived without
        // waiting for the rest of a potentially 64 KiB invalid payload.
        // Checking Message ID before trailing-byte rejection guarantees exact
        // chunk-boundary invariance across arbitrary stream splits.
        if self.payload.len() >= 2 {
            let txid = u16::from_be_bytes([self.payload[0], self.payload[1]]);
            if txid != 0 {
                //= references/rfc/rfc9250.txt#section-4.3.3
                //# *  a client or server receives a message with a non-zero Message ID
                return Err(DoqStreamViolation::NonZeroMessageId { actual: txid });
            }
        }

        if chunk.len() > remaining {
            //= references/rfc/rfc9250.txt#section-4.3.3
            //# *  a client receives a different number of responses on a stream than
            //#    expected (e.g., multiple responses to a query for an A record)
            return Err(DoqStreamViolation::UnexpectedTrailingBytes { declared });
        }

        Ok(())
    }

    /// Finalize decoding upon observing QUIC `STREAM FIN` (RFC 9250 §§4.2, 4.3.3).
    pub(crate) fn finish(self) -> Result<Vec<u8>, DoqStreamViolation> {
        let Some(declared) = self.declared_len else {
            if self.prefix_len == 0 {
                //= references/rfc/rfc9250.txt#section-4.3.3
                //# *  a client receives a STREAM FIN before receiving all the expected
                //#    responses
                return Err(DoqStreamViolation::EmptyStream);
            }
            //= references/rfc/rfc9250.txt#section-4.3.3
            //# *  a client or server receives a STREAM FIN before receiving all the
            //#    bytes for a message indicated in the 2-octet length field
            return Err(DoqStreamViolation::TruncatedLengthPrefix);
        };

        if self.payload.len() < declared {
            return Err(DoqStreamViolation::TruncatedPayload {
                expected: declared,
                actual: self.payload.len(),
            });
        }

        if self.payload.len() >= 2 {
            let txid = u16::from_be_bytes([self.payload[0], self.payload[1]]);
            if txid != 0 {
                return Err(DoqStreamViolation::NonZeroMessageId { actual: txid });
            }
        }

        // RFC 9250 §§4.3.3, 5.5.2: unconditionally reject `edns-tcp-keepalive`
        // even when combined with duplicate OPT records, `TC=1`, >1,024 RRs, or
        // malformed RDATA in another record.
        if wire_has_edns_tcp_keepalive(&self.payload) {
            //= references/rfc/rfc9250.txt#section-4.3.3
            //# *  an implementation receives a message containing the edns-tcp-
            //#    keepalive EDNS(0) Option [RFC7828] (see Section 5.5.2)
            return Err(DoqStreamViolation::ForbiddenTcpKeepalive);
        }

        // Let `ExchangeMachine` classify `TC=1` truncated responses (including
        // mid-RR truncation from a UDP-to-DoQ forwarder) per query without
        // aborting sibling healthy streams on a pooled QUIC connection.
        if decode_header(&self.payload).is_ok_and(|hdr| hdr.tc) {
            return Ok(self.payload);
        }

        // Reject structural DNS wire corruption and malformed hop-by-hop OPT
        // RDATA on `!TC` responses as fatal RFC 9250 §4.3.3 protocol errors,
        // while allowing local safety caps (valid >1,024-RR RFC 9250 §4.6
        // responses) and relayed single-RR authoritative RDATA defects to fail
        // only this transaction in `ExchangeMachine` without tearing down
        // sibling streams.
        match decode_message_resilient(&self.payload, WireMode::Unicast) {
            Ok(msg) if msg.has_edns_tcp_keepalive() => {
                return Err(DoqStreamViolation::ForbiddenTcpKeepalive);
            }
            Ok(_) => {}
            Err(DnsError::Wire(kind)) if is_non_fatal_doq_wire_error(&kind) => {}
            Err(_) => {
                return Err(DoqStreamViolation::MalformedDnsMessage);
            }
        }

        Ok(self.payload)
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::{
        DoqStreamDecoder, DoqStreamViolation, encode_doq_query_frame, is_non_fatal_doq_wire_error,
        validate_doq_port,
    };
    use crate::dns::DnsError;
    use crate::dns::wire::{
        DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, EDNS_OPT_PADDING, EdnsOption, HEADER_LEN,
        MAX_DNS_MESSAGE_LEN, Name, OptRecord, QueryOptions, RecordType, WireMode, build_query,
        decode_header, decode_message_resilient, encode_message, encode_message_with_block_padding,
        wire_has_edns_tcp_keepalive,
    };

    fn run_decoder(data: &[u8], chunk_size: usize) -> Result<Vec<u8>, DoqStreamViolation> {
        let mut decoder = DoqStreamDecoder::new();
        for chunk in data.chunks(chunk_size.max(1)) {
            decoder.push(chunk)?;
        }
        decoder.finish()
    }

    /// Fuzz raw DoQ stream decoding across chunk boundaries, EDNS(0) block
    /// padding, query frame encoding, port validation, and error-code
    /// classification (RFC 9250 / RFC 7828 / RFC 7830 / RFC 8467).
    pub fn check_doq_proto(data: &[u8]) -> Result<(), String> {
        // 1. Chunk-boundary invariance for DoqStreamDecoder.
        let whole = run_decoder(data, data.len().max(1));
        let by_one = run_decoder(data, 1);
        let by_seven = run_decoder(data, 7);
        if whole != by_one {
            return Err(format!(
                "DoqStreamDecoder whole vs 1-byte chunk mismatch: whole={whole:?}, by_one={by_one:?}"
            ));
        }
        if whole != by_seven {
            return Err(format!(
                "DoqStreamDecoder whole vs 7-byte chunk mismatch: whole={whole:?}, by_seven={by_seven:?}"
            ));
        }

        if let Ok(payload) = &whole {
            if data.len() < 2 || payload.len() + 2 != data.len() {
                return Err(format!(
                    "decoded DoQ payload length {} inconsistent with input len {}",
                    payload.len(),
                    data.len()
                ));
            }
            if payload.len() < HEADER_LEN {
                return Err(format!(
                    "DoqStreamDecoder accepted payload shorter than {HEADER_LEN}-byte header: {}",
                    payload.len()
                ));
            }
            if payload[0] != 0 || payload[1] != 0 {
                return Err("DoqStreamDecoder accepted non-zero Message ID".to_owned());
            }
            if wire_has_edns_tcp_keepalive(payload) {
                return Err("DoqStreamDecoder accepted forbidden edns-tcp-keepalive".to_owned());
            }
            if decode_header(payload).is_ok_and(|hdr| !hdr.tc) {
                match decode_message_resilient(payload, WireMode::Unicast) {
                    Ok(msg) if msg.has_edns_tcp_keepalive() => {
                        return Err(
                            "DoqStreamDecoder accepted forbidden edns-tcp-keepalive".to_owned()
                        );
                    }
                    Ok(_) => {}
                    Err(DnsError::Wire(kind)) if is_non_fatal_doq_wire_error(&kind) => {}
                    Err(err) => {
                        return Err(format!(
                            "DoqStreamDecoder accepted structurally malformed DNS wire payload: {err}"
                        ));
                    }
                }
            }
            let reencoded = encode_doq_query_frame(payload)
                .map_err(|err| format!("re-encoding decoded DoQ payload failed: {err}"))?;
            if reencoded.as_slice() != data {
                return Err("DoQ frame round-trip mismatch".to_owned());
            }
        }

        // 2. Direct encode_doq_query_frame invariants.
        let encoded = encode_doq_query_frame(data);
        if data.len() < 2 || data.len() > MAX_DNS_MESSAGE_LEN {
            if encoded.is_ok() {
                return Err(format!(
                    "encode_doq_query_frame accepted out-of-bounds len {}",
                    data.len()
                ));
            }
        } else if data[0] != 0 || data[1] != 0 {
            if encoded.is_ok() {
                return Err("encode_doq_query_frame accepted non-zero Message ID".to_owned());
            }
        } else if wire_has_edns_tcp_keepalive(data) {
            if encoded.is_ok() {
                return Err(
                    "encode_doq_query_frame accepted forbidden edns-tcp-keepalive".to_owned(),
                );
            }
        } else {
            let frame = encoded.map_err(|err| {
                format!(
                    "encode_doq_query_frame rejected valid zero-ID query of len {}: {err}",
                    data.len()
                )
            })?;
            if frame.len() != data.len() + 2 {
                return Err("encode_doq_query_frame wrong output length".to_owned());
            }
            let _ = run_decoder(&frame, 13);
        }

        // 3. Port validation invariants.
        let mut code_bytes = [0u8; 8];
        let copy_len = data.len().min(8);
        code_bytes[..copy_len].copy_from_slice(&data[..copy_len]);
        let port = u16::from_be_bytes([code_bytes[0], code_bytes[1]]);
        let port_res = validate_doq_port(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        if (port == 53) != port_res.is_err() {
            return Err(format!(
                "validate_doq_port({port}) returned unexpected {port_res:?}"
            ));
        }

        // 4. Structured RFC 7830 / RFC 8467 128-octet block padding round-trip.
        let label_len = usize::from(code_bytes[2] % 63) + 1;
        let label = "a".repeat(label_len);
        let qname = Name::from_ascii(&format!("{label}.doq.test."))
            .map_err(|err| format!("valid synthetic name rejected: {err}"))?;
        let mut edns = OptRecord::new(1232);
        edns.dnssec_ok = (code_bytes[5] & 4) != 0;
        if (code_bytes[5] & 8) != 0 {
            edns.options.push(EdnsOption {
                code: 10,
                data: code_bytes[..8].to_vec(),
            });
        }
        let mut query = build_query(
            0,
            qname,
            RecordType::from_u16(u16::from_be_bytes([code_bytes[3], code_bytes[4]])),
            DnsClass::In,
            &QueryOptions {
                rd: true,
                cd: (code_bytes[5] & 1) != 0,
                ad: (code_bytes[5] & 2) != 0,
                edns: Some(edns),
                mode: WireMode::Unicast,
                unicast_response: false,
            },
        );
        // Exercise RFC 7830 §4 ceiling fallback when padded size exceeds cap.
        let unpadded = encode_message(&query, WireMode::Unicast)
            .map_err(|err| format!("unpadded DoQ query encode failed: {err}"))?;
        let mut capped_query = query.clone();
        let capped = encode_message_with_block_padding(
            &mut capped_query,
            WireMode::Unicast,
            DOQ_QUERY_PADDING_BLOCK_SIZE,
            unpadded.len() + 3,
        )
        .map_err(|err| format!("capped DoQ block padding failed: {err}"))?;
        if capped != unpadded {
            return Err("capped DoQ block padding exceeded max_payload_len ceiling".to_owned());
        }
        let padded = encode_message_with_block_padding(
            &mut query,
            WireMode::Unicast,
            DOQ_QUERY_PADDING_BLOCK_SIZE,
            MAX_DNS_MESSAGE_LEN,
        )
        .map_err(|err| format!("DoQ block padding failed: {err}"))?;
        if padded.len() % DOQ_QUERY_PADDING_BLOCK_SIZE != 0 {
            return Err(format!(
                "padded DoQ query len {} is not a multiple of {}",
                padded.len(),
                DOQ_QUERY_PADDING_BLOCK_SIZE
            ));
        }
        let decoded = decode_message_resilient(&padded, WireMode::Unicast)
            .map_err(|err| format!("decoding padded DoQ query failed: {err}"))?;
        let opt = decoded
            .edns
            .as_ref()
            .ok_or_else(|| "padded DoQ query missing OPT RR".to_owned())?;
        let pad_opts: Vec<_> = opt
            .options
            .iter()
            .filter(|o| o.code == EDNS_OPT_PADDING)
            .collect();
        if pad_opts.len() != 1 || !pad_opts[0].data.iter().all(|&b| b == 0) {
            return Err(
                "padded DoQ query must carry exactly one zero-filled Padding option".to_owned(),
            );
        }
        if opt.options.last().map(|o| o.code) != Some(EDNS_OPT_PADDING) {
            return Err(
                "padded DoQ query Padding option must be last EDNS(0) option (RFC 8467 §3)"
                    .to_owned(),
            );
        }
        let second = encode_message_with_block_padding(
            &mut query,
            WireMode::Unicast,
            DOQ_QUERY_PADDING_BLOCK_SIZE,
            MAX_DNS_MESSAGE_LEN,
        )
        .map_err(|err| format!("idempotent DoQ block padding failed: {err}"))?;
        if second != padded {
            return Err("DoQ block padding was not idempotent".to_owned());
        }
        let framed = encode_doq_query_frame(&padded)
            .map_err(|err| format!("framing padded DoQ query failed: {err}"))?;
        let roundtripped = run_decoder(&framed, 19)
            .map_err(|err| format!("decoding framed padded DoQ query failed: {err:?}"))?;
        if roundtripped != padded {
            return Err("framed padded DoQ query round-trip mismatch".to_owned());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{
        DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, EDNS_OPT_PADDING, EDNS_OPT_TCP_KEEPALIVE,
        EdnsOption, Name, OptRecord, QueryOptions, RecordType, build_query, encode_message,
        encode_message_with_block_padding,
    };

    #[test]
    fn validate_doq_port_rejects_port_53_and_allows_853_and_custom() {
        assert_eq!(
            validate_doq_port("1.1.1.1:53".parse().unwrap()),
            Err(DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoQ,
                port: 53,
            })
        );
        assert!(validate_doq_port("1.1.1.1:853".parse().unwrap()).is_ok());
        assert!(validate_doq_port("1.1.1.1:443".parse().unwrap()).is_ok());
        assert!(validate_doq_port("[2606:4700:4700::1111]:8853".parse().unwrap()).is_ok());
    }

    #[test]
    fn encode_doq_query_frame_enforces_zero_txid_and_size_bounds() {
        let mut msg = build_query(
            0,
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
            DnsClass::In,
            &QueryOptions::standard(),
        );
        let wire = encode_message_with_block_padding(
            &mut msg,
            WireMode::Unicast,
            DOQ_QUERY_PADDING_BLOCK_SIZE,
            MAX_DNS_MESSAGE_LEN,
        )
        .unwrap();
        assert_eq!(wire.len() % 128, 0);
        let framed = encode_doq_query_frame(&wire).unwrap();
        assert_eq!(framed.len(), 2 + wire.len());
        assert_eq!(
            u16::from_be_bytes([framed[0], framed[1]]) as usize,
            wire.len()
        );
        assert_eq!(&framed[2..], wire.as_slice());

        // Non-zero Message ID rejected.
        let mut bad_id = wire.clone();
        bad_id[0] = 0x12;
        bad_id[1] = 0x34;
        assert_eq!(
            encode_doq_query_frame(&bad_id).unwrap_err().quic_kind(),
            Some(DnsQuicKind::Protocol)
        );

        // Short and oversized packets rejected.
        assert_eq!(
            encode_doq_query_frame(&[0]).unwrap_err(),
            DnsError::Framing(DnsFramingKind::QueryFrameTooShort { actual: 1 })
        );
        assert_eq!(
            encode_doq_query_frame(&vec![0u8; 65_536]).unwrap_err(),
            DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: 65_536,
                max: 65_535,
            })
        );
    }

    #[test]
    fn doq_stream_decoder_handles_chunked_valid_response_and_all_rfc9250_violations() {
        let q = build_query(
            0,
            Name::from_ascii("doq.example.test.").unwrap(),
            RecordType::Aaaa,
            DnsClass::In,
            &QueryOptions::standard(),
        );
        let mut resp = q.clone();
        resp.header.qr = true;
        let wire = encode_message(&resp, WireMode::Unicast).unwrap();
        let framed = encode_tcp_frame(&wire).unwrap();

        // 1. Byte-by-byte delivery decodes identically on FIN.
        let mut dec = DoqStreamDecoder::new();
        for (idx, b) in framed.iter().enumerate() {
            dec.push(&[*b]).unwrap();
            assert_eq!(dec.is_payload_complete(), idx + 1 == framed.len());
        }
        assert_eq!(dec.finish().unwrap(), wire);

        // 2. Empty stream on FIN -> EmptyStream.
        assert_eq!(
            DoqStreamDecoder::new().finish(),
            Err(DoqStreamViolation::EmptyStream)
        );

        // 3. Truncated 1-byte length prefix -> TruncatedLengthPrefix.
        let mut dec = DoqStreamDecoder::new();
        dec.push(&[0x00]).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::TruncatedLengthPrefix));

        // 4. Zero-length frame prefix -> ZeroLengthFrame immediately.
        let mut dec = DoqStreamDecoder::new();
        assert_eq!(
            dec.push(&[0x00, 0x00]),
            Err(DoqStreamViolation::ZeroLengthFrame)
        );

        // 4b. Declared payload shorter than 12-octet DNS header -> FrameTooShort immediately.
        for short_len in [1u16, 2, 11] {
            let mut dec = DoqStreamDecoder::new();
            assert_eq!(
                dec.push(&short_len.to_be_bytes()),
                Err(DoqStreamViolation::FrameTooShort {
                    declared: usize::from(short_len),
                })
            );
        }

        // 5. Truncated payload -> TruncatedPayload.
        let mut dec = DoqStreamDecoder::new();
        dec.push(&framed[..framed.len() - 1]).unwrap();
        assert_eq!(
            dec.finish(),
            Err(DoqStreamViolation::TruncatedPayload {
                expected: wire.len(),
                actual: wire.len() - 1,
            })
        );

        // 6. Extra trailing bytes (second response on same stream) -> UnexpectedTrailingBytes.
        let mut dec = DoqStreamDecoder::new();
        dec.push(&framed).unwrap();
        assert_eq!(
            dec.push(&[0x00, 0x0c]),
            Err(DoqStreamViolation::UnexpectedTrailingBytes {
                declared: wire.len(),
            })
        );

        // 7. Non-zero Message ID -> NonZeroMessageId immediately on first 2 payload bytes.
        let mut bad_id_wire = wire.clone();
        bad_id_wire[1] = 1;
        let bad_id_framed = encode_tcp_frame(&bad_id_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        assert_eq!(
            dec.push(&bad_id_framed[..4]),
            Err(DoqStreamViolation::NonZeroMessageId { actual: 1 })
        );

        // 8. Forbidden edns-tcp-keepalive option -> ForbiddenTcpKeepalive on finish.
        let mut keepalive_resp = resp;
        keepalive_resp.edns = Some(OptRecord::new(1232).with_option(EdnsOption {
            code: EDNS_OPT_TCP_KEEPALIVE,
            data: vec![0x00, 0x64],
        }));
        let ka_wire = encode_message(&keepalive_resp, WireMode::Unicast).unwrap();
        let ka_framed = encode_tcp_frame(&ka_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&ka_framed).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::ForbiddenTcpKeepalive));

        // 9. Malformed DNS wire message (e.g. duplicate OPT / truncated section)
        //    aborts with MalformedDnsMessage -> DOQ_PROTOCOL_ERROR (RFC 9250 §4.3.3).
        let mut malformed_wire = vec![0u8; HEADER_LEN];
        malformed_wire[7] = 1; // ANCOUNT = 1 with zero body bytes
        let malformed_framed = encode_tcp_frame(&malformed_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&malformed_framed).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::MalformedDnsMessage));

        // Duplicate OPT RR combined with edns-tcp-keepalive MUST still report
        // ForbiddenTcpKeepalive -> DOQ_PROTOCOL_ERROR (RFC 9250 §§4.3.3, 5.5.2).
        let mut dup_opt_wire = ka_wire.clone();
        dup_opt_wire[11] = dup_opt_wire[11].saturating_add(1); // ARCOUNT += 1
        dup_opt_wire.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let dup_opt_framed = encode_tcp_frame(&dup_opt_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&dup_opt_framed).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::ForbiddenTcpKeepalive));

        // 10. Valid >1,024-RR RFC 9250 §4.6 responses, `TC=1` truncated messages,
        //     and single-RR relayed RDATA defects pass through to ExchangeMachine
        //     without tearing down sibling streams on a pooled QUIC connection.
        let mut many_rrs_wire = vec![0u8; HEADER_LEN];
        many_rrs_wire[2] = 0x80; // QR = 1
        many_rrs_wire[6..8].copy_from_slice(&1025u16.to_be_bytes());
        for _ in 0..1025 {
            many_rrs_wire.extend_from_slice(&[
                0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 1,
            ]);
        }
        let many_rrs_framed = encode_tcp_frame(&many_rrs_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&many_rrs_framed).unwrap();
        assert_eq!(dec.finish().unwrap(), many_rrs_wire);

        // `TC=1` truncated mid-RR passes through (unless it carries keepalive).
        let mut tc_wire = vec![0u8; HEADER_LEN];
        tc_wire[2] = 0x82; // QR = 1, TC = 1
        tc_wire[7] = 1; // ANCOUNT = 1, truncated mid-section
        let tc_framed = encode_tcp_frame(&tc_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&tc_framed).unwrap();
        assert_eq!(dec.finish().unwrap(), tc_wire);

        // Relayed malformed A RDATA (3 bytes instead of 4) fails only that query.
        let mut bad_a_wire = vec![0u8; HEADER_LEN];
        bad_a_wire[2] = 0x80;
        bad_a_wire[7] = 1;
        bad_a_wire.extend_from_slice(&[
            0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x03, 192, 0, 2,
        ]);
        let bad_a_framed = encode_tcp_frame(&bad_a_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&bad_a_framed).unwrap();
        assert_eq!(dec.finish().unwrap(), bad_a_wire);

        // Hop-by-hop OPT RR (TYPE = 41) with truncated non-keepalive TLV is
        // generated by the DoQ peer itself and MUST abort with MalformedDnsMessage.
        let mut bad_opt_wire = vec![0u8; HEADER_LEN];
        bad_opt_wire[2] = 0x80;
        bad_opt_wire[11] = 1; // ARCOUNT = 1
        bad_opt_wire.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // OPT rdlen=5
            0x00, 0x63, 0x00, 0x04, 0xaa, // option 99 claims 4 bytes, only 1 byte present
        ]);
        let bad_opt_framed = encode_tcp_frame(&bad_opt_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&bad_opt_framed).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::MalformedDnsMessage));

        // Truncated `edns-tcp-keepalive` (code = 11) TLV MUST still be caught
        // as `ForbiddenTcpKeepalive`.
        let mut trunc_ka_wire = vec![0u8; HEADER_LEN];
        trunc_ka_wire[2] = 0x80;
        trunc_ka_wire[11] = 1; // ARCOUNT = 1
        trunc_ka_wire.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // OPT rdlen=5
            0x00, 0x0b, 0x00, 0x02, 0x00, // code=11 claims 2 bytes, only 1 byte present
        ]);
        let trunc_ka_framed = encode_tcp_frame(&trunc_ka_wire).unwrap();
        let mut dec = DoqStreamDecoder::new();
        dec.push(&trunc_ka_framed).unwrap();
        assert_eq!(dec.finish(), Err(DoqStreamViolation::ForbiddenTcpKeepalive));
    }

    #[test]
    fn edns_block_padding_aligns_to_128_bytes_with_single_zero_filled_option() {
        for label_len in [1usize, 10, 63] {
            let label = "a".repeat(label_len);
            let name = Name::from_ascii(&format!("{label}.example.test.")).unwrap();
            let mut msg = build_query(
                0,
                name,
                RecordType::A,
                DnsClass::In,
                &QueryOptions::standard(),
            );
            // Attach a pre-existing EDNS(0) option to verify Padding is always
            // appended last (RFC 8467 §3).
            msg.edns.as_mut().unwrap().options.push(EdnsOption {
                code: 10, // EDNS Cookie (RFC 7873)
                data: vec![1, 2, 3, 4, 5, 6, 7, 8],
            });
            let padded = encode_message_with_block_padding(
                &mut msg,
                WireMode::Unicast,
                DOQ_QUERY_PADDING_BLOCK_SIZE,
                MAX_DNS_MESSAGE_LEN,
            )
            .unwrap();
            //= references/rfc/rfc8467.txt#section-3
            //= type=test
            //# Transport Protocol Independence: The message size used as input to
            //# the various padding strategies MUST be calculated excluding the
            //# potential extra 2-octet length field used in TCP transport.
            assert_eq!(padded.len() % 128, 0, "label_len={label_len}");
            let framed = encode_doq_query_frame(&padded).unwrap();
            assert_eq!(framed.len(), padded.len() + 2);
            let decoded = decode_message_resilient(&padded, WireMode::Unicast).unwrap();
            let opt = decoded.edns.as_ref().unwrap();
            let pad_opts: Vec<&EdnsOption> = opt
                .options
                .iter()
                .filter(|o| o.code == EDNS_OPT_PADDING)
                .collect();
            //= references/rfc/rfc7830.txt#section-3
            //= type=test
            //# The "Padding" option MUST occur at most, once per OPT meta-RR (and hence,
            //# at most once per message).
            assert_eq!(pad_opts.len(), 1);
            //= references/rfc/rfc8467.txt#section-3
            //= type=test
            //# Since padding will
            //# reduce the message space available to other EDNS(0) options, the
            //# "Padding" option MUST be the last EDNS(0) option applied before a DNS
            //# message is sent.
            assert_eq!(
                opt.options.last().map(|o| o.code),
                Some(EDNS_OPT_PADDING),
                "Padding MUST be the last EDNS(0) option"
            );
            assert!(pad_opts[0].data.iter().all(|&b| b == 0));

            // Idempotent: calling again does not add a second Padding option (RFC 7830 §3).
            let second = encode_message_with_block_padding(
                &mut msg,
                WireMode::Unicast,
                DOQ_QUERY_PADDING_BLOCK_SIZE,
                MAX_DNS_MESSAGE_LEN,
            )
            .unwrap();
            assert_eq!(second, padded);
        }

        // RFC 7830 §4: padding must never exceed the caller's max_payload_len ceiling.
        //= references/rfc/rfc7830.txt#section-4
        //= type=test
        //# However, padded DNS messages MUST NOT exceed the number of
        //# octets specified in the Requestor's Payload Size field encoded in the
        //# RR Class Field (see Sections 6.2.3 and 6.2.4 of [RFC6891]).
        let mut small_cap = build_query(
            0,
            Name::from_ascii("cap.example.test.").unwrap(),
            RecordType::A,
            DnsClass::In,
            &QueryOptions::standard(),
        );
        let unpadded_len = encode_message(&small_cap, WireMode::Unicast).unwrap().len();
        let capped = encode_message_with_block_padding(
            &mut small_cap,
            WireMode::Unicast,
            DOQ_QUERY_PADDING_BLOCK_SIZE,
            unpadded_len + 8,
        )
        .unwrap();
        assert_eq!(capped.len(), unpadded_len);
    }

    #[test]
    fn doq_stream_violations_and_outbound_keepalive_guard() {
        assert_eq!(DOQ_ALPN, b"doq");
        for violation in [
            DoqStreamViolation::ZeroLengthFrame,
            DoqStreamViolation::FrameTooShort { declared: 5 },
            DoqStreamViolation::EmptyStream,
            DoqStreamViolation::TruncatedLengthPrefix,
            DoqStreamViolation::TruncatedPayload {
                expected: 16,
                actual: 8,
            },
            DoqStreamViolation::UnexpectedTrailingBytes { declared: 12 },
            DoqStreamViolation::NonZeroMessageId { actual: 0x1234 },
            DoqStreamViolation::ForbiddenTcpKeepalive,
            DoqStreamViolation::MalformedDnsMessage,
        ] {
            assert_eq!(
                violation.into_dns_error().quic_kind(),
                Some(DnsQuicKind::Protocol)
            );
            assert!(!violation.close_reason().is_empty());
        }

        // RFC 9250 §5.5.2: outbound query encoder MUST reject edns-tcp-keepalive.
        let mut ka_query = build_query(
            0,
            Name::from_ascii("example.test.").unwrap(),
            RecordType::A,
            DnsClass::In,
            &QueryOptions::standard(),
        );
        ka_query.edns.as_mut().unwrap().options.push(EdnsOption {
            code: EDNS_OPT_TCP_KEEPALIVE,
            data: vec![0x00, 0x64],
        });
        let ka_wire = encode_message(&ka_query, WireMode::Unicast).unwrap();
        //= references/rfc/rfc9250.txt#section-5.5.2
        //= type=test
        //# Clients and servers MUST NOT send
        //# the edns-tcp-keepalive EDNS(0) Option [RFC7828] in any messages sent
        //# on a DoQ connection (because it is specific to the use of TCP/TLS as
        //# a transport).
        assert_eq!(
            encode_doq_query_frame(&ka_wire).unwrap_err().quic_kind(),
            Some(DnsQuicKind::Protocol)
        );
    }

    #[test]
    fn classify_doq_connection_retry_respects_rfc9250_abandonment_and_idle_close() {
        let idle_close = DnsError::Quic {
            kind: DnsQuicKind::ApplicationClose {
                code: DnsQuicKind::DOQ_NO_ERROR,
            },
            message: "idle close".to_owned(),
        };
        assert_eq!(
            classify_doq_connection_retry(&idle_close, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doq_connection_retry(&idle_close, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let transport_no_error = DnsError::Quic {
            kind: DnsQuicKind::Transport { code: 0 },
            message: "QUIC transport NO_ERROR".to_owned(),
        };
        assert_eq!(
            classify_doq_connection_retry(&transport_no_error, ConnReuse::Reused),
            RetryDisposition::Retryable
        );
        assert_eq!(
            classify_doq_connection_retry(&transport_no_error, ConnReuse::Fresh),
            RetryDisposition::Terminal
        );

        let stateless_reset = DnsError::Quic {
            kind: DnsQuicKind::StatelessReset,
            message: "stateless reset".to_owned(),
        };
        assert_eq!(
            classify_doq_connection_retry(&stateless_reset, ConnReuse::Reused),
            RetryDisposition::Retryable
        );

        // RFC 9250 §4.3.2: single-stream RESET_STREAM must abandon the
        // transaction instead of evicting the pooled connection for a retry.
        for code in [
            DnsQuicKind::DOQ_INTERNAL_ERROR,
            DnsQuicKind::DOQ_PROTOCOL_ERROR,
            DnsQuicKind::DOQ_UNSPECIFIED_ERROR,
            DOQ_ERROR_RESERVED,
        ] {
            let reset = DnsError::Quic {
                kind: DnsQuicKind::StreamReset { code },
                message: "reset".to_owned(),
            };
            assert_eq!(
                classify_doq_connection_retry(&reset, ConnReuse::Reused),
                RetryDisposition::Terminal,
                "StreamReset code 0x{code:x} must not trigger pooled reconnect retry"
            );
        }

        // Excessive load / protocol error / internal error connection closes stay terminal
        // so ExchangeMachine fails over cleanly instead of hammering the same peer.
        for code in [
            DnsQuicKind::DOQ_EXCESSIVE_LOAD,
            DnsQuicKind::DOQ_PROTOCOL_ERROR,
            DnsQuicKind::DOQ_INTERNAL_ERROR,
        ] {
            let app_close = DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose { code },
                message: "app close".to_owned(),
            };
            assert_eq!(
                classify_doq_connection_retry(&app_close, ConnReuse::Reused),
                RetryDisposition::Terminal
            );
        }
    }
}
