//! Deterministic zero-TLS fuzz harness for the Sans-IO HTTP/2 protocol engine
//! (`h2_proto::{hpack/*, frame, settings, headers, flow_control, client}`).
//!
//! Uses virtual [`MonoTime`] clocks and in-memory frame buffers with zero OS
//! sockets, zero wall-clock sleeps, and zero `rustls`/`ring` dependencies.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, COOKIE, HeaderMap, HeaderName, HeaderValue, TE};
use http::{Method, Request, StatusCode, Uri, Version};

use crate::core::time::MonoTime;
use crate::h2_h3_field_policy::{FieldDirection, is_forbidden_trailer_field};
use crate::http2::{Http2Config, Protocol};

use super::client::{
    ClientConnection, ClientEvent, FuzzPeerWireEvent, FuzzPeerWireEventKind,
    MAX_CONTINUATION_FRAMES, MAX_NON_PRODUCTIVE_FRAMES, MAX_PENDING_CONTROL_RESPONSES,
    OpenStreamRejection, PrefaceState, StreamFault,
};
use super::flow_control::{
    BDP_MIN_WINDOW, BdpEstimator, BdpPingAck, MAX_ADAPTIVE_WINDOW, MAX_WINDOW_SIZE, RecvWindow,
    SendWindow,
};
use super::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY,
    FRAME_HEADER_LEN, Frame, FrameHeader, FrameRejection, MAX_STREAM_ID, Reason, TYPE_CONTINUATION,
    TYPE_DATA, TYPE_GOAWAY, TYPE_HEADERS, TYPE_PING, TYPE_PRIORITY, TYPE_PUSH_PROMISE,
    TYPE_RST_STREAM, TYPE_SETTINGS, TYPE_WINDOW_UPDATE,
};
use super::headers::{
    HeaderBlockRejection, OutgoingBodyLength, build_response_head, decode_response_headers,
    decode_response_trailers, encode_request_headers, encode_request_trailers,
};
use super::hpack::fuzz_access::{
    FUZZ_ENTRY_OVERHEAD, FUZZ_STATIC_TABLE_LEN, FuzzDynamicTable, fuzz_decode_integer,
    fuzz_decode_string, fuzz_encode_integer, fuzz_entry_size, fuzz_huffman_decode,
    fuzz_huffman_encode, fuzz_huffman_encoded_len, fuzz_static_find_exact, fuzz_static_get,
};
use super::hpack::{Decoder, Encoder, HpackRejection, Indexing};
use super::settings::{
    DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings, PeerConnectProtocolState, PeerSettings,
    SETTINGS_ENABLE_PUSH, SETTINGS_MAX_CONCURRENT_STREAMS,
};

const MAX_ENCODER_TABLE_CAP: usize = 64 * 1024;
const MAX_RETAINED_GOAWAY_DEBUG: usize = 256;

// ── Track A: HPACK types ────────────────────────────────────────────────────

/// Indexing policy mirror for HPACK fuzz inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzHpackIndexing {
    /// Incremental dynamic-table indexing (RFC 7541 §6.2.1).
    Incremental,
    /// Literal without indexing (RFC 7541 §6.2.2).
    Without,
    /// Literal never indexed (RFC 7541 §6.2.3).
    NeverIndexed,
}

impl FuzzHpackIndexing {
    fn into_internal(self) -> Indexing {
        match self {
            Self::Incremental => Indexing::Incremental,
            Self::Without => Indexing::Without,
            Self::NeverIndexed => Indexing::NeverIndexed,
        }
    }
}

/// One header field for HPACK encoder/decoder round-trip fuzzing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FuzzHpackField {
    /// Raw field name bytes.
    pub name: Vec<u8>,
    /// Raw field value bytes.
    pub value: Vec<u8>,
    /// Indexing representation.
    pub indexing: FuzzHpackIndexing,
}

/// Operation applied to a paired HPACK encoder and decoder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FuzzHpackOp {
    /// Encode and decode one header block.
    Block {
        /// Fields in wire order.
        fields: Vec<FuzzHpackField>,
        /// Whether to allow Huffman coding for string literals.
        use_huffman: bool,
    },
    /// Update the peer-advertised `SETTINGS_HEADER_TABLE_SIZE`.
    Resize {
        /// New advertised maximum table size.
        new_max: u32,
    },
}

/// Operation applied directly to `DynamicTable`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FuzzDynTableOp {
    /// Insert an entry.
    Insert {
        /// Entry name bytes.
        name: Vec<u8>,
        /// Entry value bytes.
        value: Vec<u8>,
    },
    /// Resize the maximum dynamic table capacity.
    SetMaxSize {
        /// New maximum size in octets.
        max_size: usize,
    },
    /// Look up by `(name, value)`.
    Find {
        /// Name bytes to match.
        name: Vec<u8>,
        /// Value bytes to match.
        value: Vec<u8>,
    },
    /// Look up newest entry by `name` only.
    FindName {
        /// Name bytes to match.
        name: Vec<u8>,
    },
    /// Fetch by 0-based dynamic index.
    Get {
        /// 0-based index (0 = newest).
        index: usize,
    },
}

// ── Track B: Frame, Settings, Headers types ─────────────────────────────────

/// Structured frame encoding operation for round-trip verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FuzzFrameEncodeOp {
    /// `SETTINGS` frame with entries.
    Settings(Vec<(u16, u32)>),
    /// Empty `SETTINGS ACK` frame.
    SettingsAck,
    /// `HEADERS` (and optional `CONTINUATION`) block.
    HeadersBlock {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// Header block bytes.
        block: Vec<u8>,
        /// Whether `END_STREAM` is set.
        end_stream: bool,
        /// Peer max frame size for splitting into `CONTINUATION` frames.
        max_frame_size: usize,
    },
    /// `DATA` frame.
    Data {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// Payload bytes.
        data: Vec<u8>,
        /// Whether `END_STREAM` is set.
        end_stream: bool,
    },
    /// `RST_STREAM` frame.
    RstStream {
        /// Non-zero stream identifier.
        stream_id: u32,
        /// Reason code selector.
        reason_code: u8,
    },
    /// `PING` or `PING ACK` frame.
    Ping {
        /// Whether `ACK` is set.
        ack: bool,
        /// 8-byte opaque payload.
        payload: [u8; 8],
    },
    /// `WINDOW_UPDATE` frame.
    WindowUpdate {
        /// Stream identifier (0 for connection).
        stream_id: u32,
        /// Non-zero increment (`1..=2^31 - 1`).
        increment: u32,
    },
    /// `GOAWAY` frame.
    GoAway {
        /// Last stream identifier.
        last_stream_id: u32,
        /// Reason code selector.
        reason_code: u8,
    },
}

/// Request method choices for header encoding and client fuzzing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FuzzH2Method {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
    /// `OPTIONS`
    Options,
    /// `CONNECT`
    Connect,
}

impl FuzzH2Method {
    fn into_http(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Head => Method::HEAD,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Patch => Method::PATCH,
            Self::Delete => Method::DELETE,
            Self::Options => Method::OPTIONS,
            Self::Connect => Method::CONNECT,
        }
    }
}

/// Raw header pair used in header validation fuzzing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FuzzHeaderField {
    /// Raw field name bytes.
    pub name: Vec<u8>,
    /// Raw field value bytes.
    pub value: Vec<u8>,
    /// Whether the field is marked sensitive (`NeverIndexed`).
    pub sensitive: bool,
}

/// Request header construction spec for Track B.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FuzzRequestHeaderSpec {
    /// HTTP method.
    pub method: FuzzH2Method,
    /// Optional URI scheme.
    pub scheme: Option<String>,
    /// Optional URI authority.
    pub authority: Option<String>,
    /// Optional path and query.
    pub path: Option<String>,
    /// Optional RFC 8441 `:protocol` extension value.
    pub protocol: Option<String>,
    /// Whether to mark request version as HTTP/1.1 (tests translation mode).
    pub http1_version: bool,
    /// Optional exact body size hint.
    pub exact_body_len: Option<u64>,
    /// Exercise `OutgoingBodyLength::EmptyHeadersOnly` when true.
    pub empty_headers_only: bool,
    /// Extra request headers (may include hop-by-hop, `TE`, `Connection`, `Content-Length`).
    pub headers: Vec<FuzzHeaderField>,
}

// ── Track C: Flow Control & Sans-IO Client types ────────────────────────────

/// Direct flow-control and BDP estimator operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FuzzFlowControlOp {
    /// Consume bytes from the send window (only when `<= available`).
    SendConsume(u32),
    /// Increase send window via `WINDOW_UPDATE`.
    SendIncrease(u32),
    /// Apply signed `SETTINGS_INITIAL_WINDOW_SIZE` delta to send window.
    SendInitialDelta(i64),
    /// Record received bytes on recv window.
    RecvRecord(u32),
    /// Release consumed bytes on recv window.
    RecvRelease(u32),
    /// Adjust recv window target.
    RecvSetTarget(u32),
    /// Grow recv window from local `SETTINGS_INITIAL_WINDOW_SIZE`.
    RecvGrowLocalSettings(u32),
    /// Advance virtual clock by `ms` milliseconds.
    AdvanceMs(u32),
    /// Record incoming data in the BDP estimator.
    BdpRecordData(usize),
    /// Acknowledge a BDP ping (either the last emitted payload or an arbitrary one).
    BdpPingAck {
        /// When true, ACK the most recently emitted BDP ping payload if any.
        match_last: bool,
        /// Arbitrary payload when `match_last` is false.
        payload: [u8; 8],
    },
}

/// Configuration for a fuzzed `ClientConnection`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FuzzClientConfig {
    /// Local initial stream receive window size.
    pub initial_stream_window_size: u32,
    /// Local initial connection receive window size.
    pub initial_connection_window_size: u32,
    /// Local advertised `SETTINGS_MAX_FRAME_SIZE`.
    pub max_frame_size: u32,
    /// Local advertised `SETTINGS_MAX_HEADER_LIST_SIZE`.
    pub max_header_list_size: u32,
    /// Local per-stream outgoing buffer cap.
    pub max_send_buf_size: usize,
    /// Maximum locally reset streams tracked for late-frame tolerance.
    pub max_concurrent_reset_streams: usize,
    /// Enable PING-based BDP adaptive receive window.
    pub adaptive_window: bool,
    /// Optional keep-alive PING interval in milliseconds.
    pub keep_alive_interval_ms: Option<u32>,
    /// Keep-alive PING timeout in milliseconds.
    pub keep_alive_timeout_ms: u32,
    /// Whether keep-alive PINGs run while idle.
    pub keep_alive_while_idle: bool,
    /// Optionally start `next_stream_id` near `MAX_STREAM_ID` to exercise exhaustion.
    pub start_near_stream_id_limit: bool,
}

/// Interleaved client operation or server frame for `ClientConnection` fuzzing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FuzzClientOp {
    /// Open a new client request stream.
    OpenRequest {
        /// Request method.
        method: FuzzH2Method,
        /// URI scheme.
        scheme: String,
        /// URI authority.
        authority: String,
        /// URI path and query.
        path: String,
        /// Optional RFC 8441 `:protocol` value.
        extended_connect_protocol: Option<String>,
        /// Whether to send `END_STREAM` on `HEADERS`.
        end_stream: bool,
        /// Optional exact body size hint.
        exact_body_len: Option<u64>,
        /// Extra headers.
        headers: Vec<FuzzHeaderField>,
    },
    /// Queue outgoing `DATA` bytes on an open stream.
    SendData {
        /// Index into tracked stream IDs.
        stream_idx: u8,
        /// Payload bytes.
        data: Vec<u8>,
        /// Whether to close the send side with this chunk.
        end_stream: bool,
    },
    /// Queue outgoing request trailers on an open stream.
    SendTrailers {
        /// Index into tracked stream IDs.
        stream_idx: u8,
        /// Trailer fields.
        trailers: Vec<FuzzHeaderField>,
    },
    /// Locally reset/cancel a stream.
    ResetStream {
        /// Index into tracked stream IDs.
        stream_idx: u8,
        /// Use `reset_stream_for_upload_error` when true.
        upload_error: bool,
    },
    /// Release consumed receive window capacity on a stream.
    ReleaseRecv {
        /// Index into tracked stream IDs.
        stream_idx: u8,
        /// Bytes to release.
        bytes: u32,
    },
    /// Drain outgoing wire buffer bytes (simulating partial or full socket writes).
    AdvanceOutgoing {
        /// When true, drain the entire outgoing buffer.
        drain_all: bool,
        /// Maximum bytes to drain when `drain_all` is false.
        max_bytes: usize,
    },
    /// Advance the virtual clock and run `handle_timeout`.
    Tick {
        /// Milliseconds to advance.
        advance_ms: u32,
    },
    /// Initiate graceful client shutdown.
    BeginGracefulShutdown,
    /// Feed transport EOF.
    FeedEof,
    /// Feed arbitrary raw wire bytes across variable chunk boundaries.
    ServerRawBytes {
        /// Raw bytes to inject.
        bytes: Vec<u8>,
        /// Chunk size (`0` means single chunk).
        chunk_size: u8,
    },
    /// Server `SETTINGS` frame.
    ServerSettings {
        /// `ACK` flag.
        ack: bool,
        /// Setting entries `(id, value)`.
        entries: Vec<(u16, u32)>,
        /// Chunk size (`0` means single chunk).
        chunk_size: u8,
    },
    /// Server `HEADERS` frame (with optional padding, priority, and continuation splitting).
    ServerHeaders {
        /// Target stream ID.
        stream_id: u32,
        /// `END_STREAM` flag.
        end_stream: bool,
        /// `END_HEADERS` flag.
        end_headers: bool,
        /// Optional padding length.
        pad_len: Option<u8>,
        /// Set `PRIORITY` flag with 5 dependency bytes.
        with_priority: bool,
        /// Structured fields encoded with server HPACK encoder when non-empty;
        /// otherwise `raw_fragment` is sent verbatim.
        fields: Vec<FuzzHeaderField>,
        /// Raw fragment fallback when `fields` is empty.
        raw_fragment: Vec<u8>,
        /// Chunk size (`0` means single chunk).
        chunk_size: u8,
    },
    /// Server `CONTINUATION` frame.
    ServerContinuation {
        /// Target stream ID.
        stream_id: u32,
        /// `END_HEADERS` flag.
        end_headers: bool,
        /// Fragment payload.
        fragment: Vec<u8>,
        /// Chunk size (`0` means single chunk).
        chunk_size: u8,
        /// Repeat count (clamped to `1..=40`) to exercise `MAX_CONTINUATION_FRAMES`.
        repeat: u8,
    },
    /// Server `DATA` frame.
    ServerData {
        /// Target stream ID.
        stream_id: u32,
        /// `END_STREAM` flag.
        end_stream: bool,
        /// Optional padding length.
        pad_len: Option<u8>,
        /// Payload bytes.
        data: Vec<u8>,
        /// Chunk size (`0` means single chunk).
        chunk_size: u8,
        /// Repeat count (clamped to `1..=270`) to exercise tiny-DATA burst limits.
        repeat: u16,
    },
    /// Server `WINDOW_UPDATE` frame.
    ServerWindowUpdate {
        /// Target stream ID (0 for connection).
        stream_id: u32,
        /// Window increment.
        increment: u32,
        /// Repeat count (clamped to `1..=80`) to exercise flood guards.
        repeat: u8,
    },
    /// Server `PING` frame.
    ServerPing {
        /// `ACK` flag.
        ack: bool,
        /// Optional opaque payload.
        payload: [u8; 8],
        /// When true and `ack` is true, echo the last outgoing client `PING` payload.
        ack_last_client_ping: bool,
        /// Repeat count (clamped to `1..=270`) to exercise control-burst & watermark limits.
        repeat: u16,
    },
    /// Server `RST_STREAM` frame.
    ServerRstStream {
        /// Target stream ID.
        stream_id: u32,
        /// Error code.
        error_code: u32,
        /// Repeat count (clamped to `1..=80`) to exercise non-productive limits.
        repeat: u8,
    },
    /// Server `GOAWAY` frame.
    ServerGoAway {
        /// `last_stream_id` field.
        last_stream_id: u32,
        /// Error code.
        error_code: u32,
        /// Debug data payload.
        debug_data: Vec<u8>,
    },
    /// Server `PUSH_PROMISE` frame (must always be rejected).
    ServerPushPromise {
        /// Target stream ID.
        stream_id: u32,
        /// Payload bytes.
        payload: Vec<u8>,
    },
    /// Server `PRIORITY` frame.
    ServerPriority {
        /// Target stream ID.
        stream_id: u32,
        /// Payload bytes (normally 5; other lengths test STREAM FRAME_SIZE_ERROR).
        payload: Vec<u8>,
    },
    /// Server unknown extension frame type (`>= 0x0a`).
    ServerUnknown {
        /// Frame type byte.
        frame_type: u8,
        /// Target stream ID.
        stream_id: u32,
        /// Payload bytes.
        payload: Vec<u8>,
    },
}

// ── Track A implementation ──────────────────────────────────────────────────

/// Fuzz raw HPACK decoding, Huffman codec, integer prefix codec, and string decoding.
pub fn check_hpack_raw(
    raw: &[u8],
    max_table_size: usize,
    max_header_list_size: usize,
    new_max_allowed: Option<usize>,
) {
    let bounded_table = max_table_size.min(MAX_ENCODER_TABLE_CAP);
    let mut decoder = Decoder::new(bounded_table);
    let mut emitted_size: usize = 0;

    let res = decoder.decode(raw, max_header_list_size, |field| {
        emitted_size =
            emitted_size.saturating_add(fuzz_entry_size(field.name.len(), field.value.len()));
    });
    assert!(decoder.table_size() <= decoder.table_max_size());
    assert!(decoder.table_max_size() <= decoder.max_allowed_table_size());
    match res {
        Ok(()) => assert!(emitted_size <= max_header_list_size),
        Err(HpackRejection::HeaderListTooLarge) => assert!(emitted_size <= max_header_list_size),
        Err(_) => {}
    }

    if let Some(next_max) = new_max_allowed {
        let bounded_next = next_max.min(MAX_ENCODER_TABLE_CAP);
        decoder.set_max_allowed_table_size(bounded_next);
        assert!(decoder.table_max_size() <= bounded_next);
        assert!(decoder.table_size() <= decoder.table_max_size());
        let _ = decoder.decode(raw, max_header_list_size, |_| {});
        assert!(decoder.table_size() <= decoder.table_max_size());
    }

    // Huffman decode/encode parity & invalid EOS/padding rejection.
    if let Ok(decoded) = fuzz_huffman_decode(raw) {
        let mut reencoded = Vec::with_capacity(decoded.len());
        fuzz_huffman_encode(&decoded, &mut reencoded);
        assert_eq!(reencoded.len(), fuzz_huffman_encoded_len(&decoded));
        assert_eq!(fuzz_huffman_decode(&reencoded), Ok(decoded));
    }

    let mut encoded = Vec::with_capacity(raw.len() * 2);
    fuzz_huffman_encode(raw, &mut encoded);
    assert_eq!(encoded.len(), fuzz_huffman_encoded_len(raw));
    assert_eq!(fuzz_huffman_decode(&encoded), Ok(raw.to_vec()));

    // Appending the 30-bit EOS symbol (0x3fffffff << 2 = 0xff, 0xff, 0xff, 0xfc)
    // to any valid Huffman string MUST fail decoding (RFC 7541 §5.2).
    let mut with_eos = encoded.clone();
    with_eos.extend_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
    assert_eq!(
        fuzz_huffman_decode(&with_eos),
        Err(HpackRejection::InvalidHuffman)
    );

    // Appending 0xff (8+ bits of padding) to any valid Huffman string MUST fail.
    let mut with_overlong_pad = encoded;
    with_overlong_pad.push(0xff);
    assert_eq!(
        fuzz_huffman_decode(&with_overlong_pad),
        Err(HpackRejection::InvalidHuffman)
    );

    // Integer prefix codec across all widths 1..=8.
    for prefix in 1..=8 {
        let mut slice = raw;
        if let Ok(value) = fuzz_decode_integer(&mut slice, prefix) {
            let mut buf = Vec::new();
            fuzz_encode_integer(value, prefix, 0x00, &mut buf);
            let mut round = buf.as_slice();
            assert_eq!(fuzz_decode_integer(&mut round, prefix), Ok(value));
            assert!(round.is_empty());
        }
    }

    // String literal decoder on raw input.
    let mut str_slice = raw;
    let _ = fuzz_decode_string(&mut str_slice);
}

/// Fuzz paired HPACK encoder/decoder round-trips, table resizes, and indexing modes.
pub fn check_hpack_roundtrip(initial_max_table: usize, ops: &[FuzzHpackOp]) {
    let init = initial_max_table.min(MAX_ENCODER_TABLE_CAP);
    let mut encoder = Encoder::new(init);
    let mut decoder = Decoder::new(init);
    let mut protocol_max = init;
    let mut pending_max_increase: Option<usize> = None;

    for op in ops {
        match op {
            FuzzHpackOp::Resize { new_max } => {
                let target = (*new_max as usize).min(MAX_ENCODER_TABLE_CAP);
                encoder.update_max_table_size(*new_max as usize);
                assert!(encoder.table_max_size() <= MAX_ENCODER_TABLE_CAP);
                if target <= protocol_max {
                    decoder.set_max_allowed_table_size(target);
                    protocol_max = target;
                    pending_max_increase = None;
                } else {
                    // When the peer raises SETTINGS_HEADER_TABLE_SIZE, the decoder
                    // allows the new size before decoding the next header block.
                    pending_max_increase = Some(target);
                }
                assert!(encoder.table_size() <= encoder.table_max_size());
                assert!(decoder.table_size() <= decoder.table_max_size());
            }
            FuzzHpackOp::Block {
                fields,
                use_huffman,
            } => {
                encoder = encoder.with_huffman(*use_huffman);
                if let Some(raised) = pending_max_increase.take() {
                    decoder.set_max_allowed_table_size(raised);
                    protocol_max = raised;
                }
                let mut wire = Vec::new();
                encoder.begin_block(&mut wire);
                for f in fields {
                    encoder.encode_field(&f.name, &f.value, f.indexing.into_internal(), &mut wire);
                }

                let mut decoded = Vec::with_capacity(fields.len());
                let res = decoder.decode(&wire, usize::MAX, |field| decoded.push(field));
                assert_eq!(res, Ok(()), "HPACK round-trip failed for encoded block");
                assert_eq!(decoded.len(), fields.len());
                for (expected, actual) in fields.iter().zip(decoded.iter()) {
                    assert_eq!(actual.name.as_ref(), expected.name.as_slice());
                    assert_eq!(actual.value.as_ref(), expected.value.as_slice());
                    if expected.indexing == FuzzHpackIndexing::NeverIndexed {
                        assert!(actual.sensitive, "NeverIndexed lost sensitive flag");
                    }
                }
                assert!(encoder.table_size() <= encoder.table_max_size());
                assert!(decoder.table_size() <= decoder.table_max_size());
                assert!(encoder.table_max_size() <= protocol_max.min(MAX_ENCODER_TABLE_CAP));
            }
        }
    }
}

/// Fuzz HPACK static table consistency and dynamic table FIFO/eviction invariants.
pub fn check_hpack_static_and_dynamic_table(initial_max_size: usize, ops: &[FuzzDynTableOp]) {
    // Verify static table bounds and exact lookup bijection.
    assert_eq!(fuzz_static_get(0), None);
    assert_eq!(fuzz_static_get(FUZZ_STATIC_TABLE_LEN + 1), None);
    for idx in 1..=FUZZ_STATIC_TABLE_LEN {
        let Some((name, value)) = fuzz_static_get(idx) else {
            #[allow(clippy::panic)]
            {
                panic!("missing static table entry at index {idx}");
            }
        };
        assert_eq!(fuzz_static_find_exact(name, value), Some((idx, true)));
    }

    let mut table = FuzzDynamicTable::new(initial_max_size.min(MAX_ENCODER_TABLE_CAP));
    let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();

    for op in ops {
        match op {
            FuzzDynTableOp::Insert { name, value } => {
                let added = fuzz_entry_size(name.len(), value.len());
                table.insert(Bytes::copy_from_slice(name), Bytes::copy_from_slice(value));
                if added > table.max_size() {
                    model.clear();
                    assert_eq!(table.len(), 0);
                    assert_eq!(table.size(), 0);
                } else {
                    while model_size(&model).saturating_add(added) > table.max_size() {
                        model.pop_back();
                    }
                    model.push_front((name.clone(), value.clone()));
                }
            }
            FuzzDynTableOp::SetMaxSize { max_size } => {
                let bounded = (*max_size).min(MAX_ENCODER_TABLE_CAP);
                table.set_max_size(bounded);
                while model_size(&model) > bounded {
                    model.pop_back();
                }
            }
            FuzzDynTableOp::Find { name, value } => {
                let expected = linear_find(&model, name, value);
                let got = table.find(name, value);
                assert_eq!(
                    got, expected,
                    "DynamicTable::find diverged from FIFO linear scan"
                );
            }
            FuzzDynTableOp::FindName { name } => {
                let expected = model
                    .iter()
                    .position(|(entry_name, _)| entry_name.as_slice() == name.as_slice());
                let got = table.find_name(name);
                assert_eq!(
                    got, expected,
                    "DynamicTable::find_name diverged from FIFO linear scan"
                );
            }
            FuzzDynTableOp::Get { index } => {
                let got = table.get(*index);
                match model.get(*index) {
                    Some((exp_n, exp_v)) => {
                        assert_eq!(
                            got.map(|(n, v)| (n.as_ref(), v.as_ref())),
                            Some((exp_n.as_slice(), exp_v.as_slice()))
                        );
                    }
                    None => assert!(got.is_none()),
                }
            }
        }

        // Strict FIFO and octet-size invariants after every operation.
        assert!(table.size() <= table.max_size());
        assert_eq!(table.len(), model.len());
        let expected_size = model_size(&model);
        assert_eq!(table.size(), expected_size);
        let mut recomputed: usize = 0;
        for i in 0..table.len() {
            let Some((n, v)) = table.get(i) else {
                #[allow(clippy::panic)]
                {
                    panic!("DynamicTable::get({i}) missing while len={}", table.len());
                }
            };
            recomputed = recomputed.saturating_add(n.len() + v.len() + FUZZ_ENTRY_OVERHEAD);
        }
        assert_eq!(recomputed, table.size());
    }
}

fn model_size(model: &VecDeque<(Vec<u8>, Vec<u8>)>) -> usize {
    model.iter().fold(0usize, |acc, (n, v)| {
        acc.saturating_add(fuzz_entry_size(n.len(), v.len()))
    })
}

fn linear_find(
    model: &VecDeque<(Vec<u8>, Vec<u8>)>,
    name: &[u8],
    value: &[u8],
) -> Option<(usize, bool)> {
    let mut name_match = None;
    for (idx, (entry_name, entry_value)) in model.iter().enumerate() {
        if entry_name.as_slice() == name {
            if entry_value.as_slice() == value {
                return Some((idx, true));
            }
            if name_match.is_none() {
                name_match = Some(idx);
            }
        }
    }
    name_match.map(|idx| (idx, false))
}

// ── Track B implementation ──────────────────────────────────────────────────

/// Fuzz raw HTTP/2 frame wire parsing across arbitrary chunk boundaries.
pub fn check_frames_raw(raw: &[u8], chunk_sizes: &[u8]) {
    let mut buf = BytesMut::new();
    let mut offset = 0usize;
    let mut chunk_idx = 0usize;

    while offset < raw.len() {
        let step = chunk_sizes
            .get(chunk_idx)
            .copied()
            .map_or(raw.len() - offset, |c| usize::from(c).max(1));
        chunk_idx = chunk_idx.wrapping_add(1);
        let end = offset.saturating_add(step).min(raw.len());
        buf.extend_from_slice(&raw[offset..end]);
        offset = end;

        while buf.len() >= FRAME_HEADER_LEN {
            let mut raw_header = [0u8; FRAME_HEADER_LEN];
            raw_header.copy_from_slice(&buf[..FRAME_HEADER_LEN]);
            let header = FrameHeader::parse(&raw_header);
            assert!(header.stream_id <= MAX_STREAM_ID);

            if header.length > Http2Config::MIN_MAX_FRAME_SIZE {
                // Skip oversized payloads without OOMing.
                buf.clear();
                break;
            }
            let total = FRAME_HEADER_LEN + (header.length as usize);
            if buf.len() < total {
                break;
            }
            let _ = buf.split_to(FRAME_HEADER_LEN);
            let payload = buf.split_to(header.length as usize).freeze();

            // Header encode/parse round-trip clears reserved bit and preserves fields.
            let mut hdr_buf = BytesMut::with_capacity(FRAME_HEADER_LEN);
            header.encode(&mut hdr_buf);
            let mut encoded_hdr = [0u8; FRAME_HEADER_LEN];
            encoded_hdr.copy_from_slice(&hdr_buf);
            assert_eq!(FrameHeader::parse(&encoded_hdr), header);

            let decoded = frame::decode_frame(header, payload);
            assert_frame_decode_contract(header, &decoded);
        }
    }
}

fn assert_frame_decode_contract(header: FrameHeader, result: &Result<Frame, FrameRejection>) {
    match header.frame_type {
        TYPE_PUSH_PROMISE => assert_eq!(
            result,
            &Err(FrameRejection::Connection {
                reason: Reason::ProtocolError,
                message: "server sent PUSH_PROMISE despite SETTINGS_ENABLE_PUSH=0",
            })
        ),
        TYPE_DATA | TYPE_HEADERS | TYPE_PRIORITY | TYPE_RST_STREAM | TYPE_CONTINUATION
            if header.stream_id == 0 =>
        {
            assert!(matches!(
                result,
                Err(FrameRejection::Connection {
                    reason: Reason::ProtocolError,
                    ..
                })
            ));
        }
        TYPE_SETTINGS | TYPE_PING | TYPE_GOAWAY if header.stream_id != 0 => {
            assert!(matches!(
                result,
                Err(FrameRejection::Connection {
                    reason: Reason::ProtocolError,
                    ..
                })
            ));
        }
        _ => {}
    }

    match result {
        Ok(Frame::Data {
            flow_controlled_len,
            data,
            ..
        }) => {
            assert_eq!(*flow_controlled_len, header.length);
            assert!(data.len() <= header.length as usize);
        }
        Ok(Frame::GoAway {
            last_stream_id,
            debug_data,
            ..
        }) => {
            assert!(*last_stream_id <= MAX_STREAM_ID);
            assert!(debug_data.len() <= MAX_RETAINED_GOAWAY_DEBUG);
        }
        Ok(Frame::WindowUpdate { increment, .. }) => {
            assert!(*increment > 0 && *increment <= MAX_STREAM_ID);
        }
        Ok(Frame::Settings { ack: true, entries }) => {
            assert!(entries.is_empty());
        }
        _ => {}
    }
}

/// Fuzz structured HTTP/2 frame encode/decode round-trips.
pub fn check_frame_roundtrips(ops: &[FuzzFrameEncodeOp]) {
    for op in ops {
        let mut out = BytesMut::new();
        match op {
            FuzzFrameEncodeOp::Settings(entries) => {
                let capped: Vec<(u16, u32)> = entries.iter().copied().take(64).collect();
                frame::encode_settings(&capped, &mut out);
                let frame = decode_single_frame(&mut out);
                assert_eq!(
                    frame,
                    Ok(Frame::Settings {
                        ack: false,
                        entries: capped,
                    })
                );
            }
            FuzzFrameEncodeOp::SettingsAck => {
                frame::encode_settings_ack(&mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::Settings {
                        ack: true,
                        entries: Vec::new(),
                    })
                );
            }
            FuzzFrameEncodeOp::HeadersBlock {
                stream_id,
                block,
                end_stream,
                max_frame_size,
            } => {
                let sid = sanitize_nonzero_stream_id(*stream_id);
                let max_frame = (*max_frame_size).clamp(
                    Http2Config::MIN_MAX_FRAME_SIZE as usize,
                    Http2Config::DEFAULT_MAX_FRAME_SIZE * 4,
                );
                let capped = &block[..block.len().min(max_frame * 4)];
                frame::encode_headers_block(sid, capped, *end_stream, max_frame, &mut out);

                let mut reassembled = Vec::new();
                let mut saw_end_headers = false;
                let mut first = true;
                while !out.is_empty() {
                    let f = decode_single_frame(&mut out);
                    match f {
                        Ok(Frame::Headers {
                            stream_id: fsid,
                            end_stream: fes,
                            end_headers,
                            fragment,
                        }) => {
                            assert!(first);
                            first = false;
                            assert_eq!(fsid, sid);
                            assert_eq!(fes, *end_stream);
                            assert!(fragment.len() <= max_frame);
                            reassembled.extend_from_slice(&fragment);
                            saw_end_headers = end_headers;
                        }
                        Ok(Frame::Continuation {
                            stream_id: fsid,
                            end_headers,
                            fragment,
                        }) => {
                            assert!(!first);
                            assert!(!saw_end_headers);
                            assert_eq!(fsid, sid);
                            assert!(fragment.len() <= max_frame);
                            reassembled.extend_from_slice(&fragment);
                            saw_end_headers = end_headers;
                        }
                        other => {
                            #[allow(clippy::panic)]
                            {
                                panic!("unexpected frame in HEADERS round-trip: {other:?}");
                            }
                        }
                    }
                }
                assert!(saw_end_headers);
                assert_eq!(reassembled, capped);
            }
            FuzzFrameEncodeOp::Data {
                stream_id,
                data,
                end_stream,
            } => {
                let sid = sanitize_nonzero_stream_id(*stream_id);
                let capped = &data[..data.len().min(Http2Config::DEFAULT_MAX_FRAME_SIZE)];
                frame::encode_data(sid, capped, *end_stream, &mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::Data {
                        stream_id: sid,
                        end_stream: *end_stream,
                        flow_controlled_len: capped.len() as u32,
                        data: Bytes::copy_from_slice(capped),
                    })
                );
            }
            FuzzFrameEncodeOp::RstStream {
                stream_id,
                reason_code,
            } => {
                let sid = sanitize_nonzero_stream_id(*stream_id);
                let reason = reason_from_byte(*reason_code);
                frame::encode_rst_stream(sid, reason, &mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::RstStream {
                        stream_id: sid,
                        error_code: reason.code(),
                    })
                );
            }
            FuzzFrameEncodeOp::Ping { ack, payload } => {
                frame::encode_ping(*ack, *payload, &mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::Ping {
                        ack: *ack,
                        payload: *payload,
                    })
                );
            }
            FuzzFrameEncodeOp::WindowUpdate {
                stream_id,
                increment,
            } => {
                let sid = stream_id & MAX_STREAM_ID;
                let inc = (*increment & MAX_STREAM_ID).max(1);
                frame::encode_window_update(sid, inc, &mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::WindowUpdate {
                        stream_id: sid,
                        increment: inc,
                    })
                );
            }
            FuzzFrameEncodeOp::GoAway {
                last_stream_id,
                reason_code,
            } => {
                let sid = last_stream_id & MAX_STREAM_ID;
                let reason = reason_from_byte(*reason_code);
                frame::encode_goaway(sid, reason, &mut out);
                assert_eq!(
                    decode_single_frame(&mut out),
                    Ok(Frame::GoAway {
                        last_stream_id: sid,
                        error_code: reason.code(),
                        debug_data: Bytes::new(),
                    })
                );
            }
        }
    }
}

fn decode_single_frame(buf: &mut BytesMut) -> Result<Frame, FrameRejection> {
    let mut raw_header = [0u8; FRAME_HEADER_LEN];
    raw_header.copy_from_slice(&buf[..FRAME_HEADER_LEN]);
    let _ = buf.split_to(FRAME_HEADER_LEN);
    let header = FrameHeader::parse(&raw_header);
    let payload = buf.split_to(header.length as usize).freeze();
    frame::decode_frame(header, payload)
}

/// Fuzz `PeerSettings::apply_remote_settings` validation and atomicity.
pub fn check_settings_invariants(initial: &[(u16, u32)], updates: &[Vec<(u16, u32)>]) {
    let mut settings = PeerSettings::default();
    let mut saw_initial = false;

    for entries in std::iter::once(initial).chain(updates.iter().map(Vec::as_slice)) {
        let prev_window = settings.initial_window_size;
        let prev_max_frame = settings.max_frame_size;
        let prev_connect = settings.connect_protocol;
        let result = settings.apply_remote_settings(entries);

        let expect_enable_push_err = entries
            .iter()
            .any(|&(id, val)| id == SETTINGS_ENABLE_PUSH && val != 0);
        match result {
            Ok(diff) => {
                assert!(!expect_enable_push_err);
                assert!(settings.initial_window_size <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                assert!(
                    (Http2Config::MIN_MAX_FRAME_SIZE..=Http2Config::MAX_MAX_FRAME_SIZE)
                        .contains(&settings.max_frame_size)
                );
                assert_ne!(settings.connect_protocol, PeerConnectProtocolState::Pending);
                assert_ne!(settings.connect_protocol, PeerConnectProtocolState::Invalid);
                assert_eq!(
                    diff.initial_window_delta,
                    i64::from(settings.initial_window_size) - i64::from(prev_window)
                );
                if prev_connect == PeerConnectProtocolState::Enabled {
                    assert_eq!(settings.connect_protocol, PeerConnectProtocolState::Enabled);
                }
                if !saw_initial
                    && !entries
                        .iter()
                        .any(|&(id, _)| id == SETTINGS_MAX_CONCURRENT_STREAMS)
                {
                    assert_eq!(settings.max_concurrent_streams, u32::MAX);
                }
                saw_initial = true;
            }
            Err((reason, _)) => {
                assert!(matches!(
                    reason,
                    Reason::ProtocolError | Reason::FlowControlError
                ));
                // Non-connect-protocol fields MUST remain unchanged on atomic failure.
                assert_eq!(settings.initial_window_size, prev_window);
                assert_eq!(settings.max_frame_size, prev_max_frame);
                // Any SETTINGS error is connection-terminal (RFC 9113 §6.5).
                break;
            }
        }
    }
}

struct SeededHpackPair {
    encoder: Encoder,
    decoder: Decoder,
    pre_size: usize,
    pre_len: usize,
}

impl SeededHpackPair {
    fn new() -> Self {
        let mut encoder = Encoder::default();
        let mut seed_block = Vec::new();
        encoder.begin_block(&mut seed_block);
        encoder.encode_field(
            b"x-seed",
            b"seed-val",
            Indexing::Incremental,
            &mut seed_block,
        );
        let mut decoder = Decoder::default();
        assert_eq!(decoder.decode(&seed_block, usize::MAX, |_| {}), Ok(()));
        let pre_size = encoder.table_size();
        let pre_len = encoder.table_len();
        Self {
            encoder,
            decoder,
            pre_size,
            pre_len,
        }
    }

    fn assert_unchanged_on_err(&self, block: &[u8], op_name: &str) {
        assert_eq!(
            self.encoder.table_size(),
            self.pre_size,
            "{op_name} mutated HPACK dynamic table size on error"
        );
        assert_eq!(
            self.encoder.table_len(),
            self.pre_len,
            "{op_name} mutated HPACK dynamic table len on error"
        );
        assert!(block.is_empty(), "{op_name} wrote partial bytes on error");
    }
}

/// Fuzz request/response/trailer header encoding, pseudo-header ordering, and validation.
pub fn check_headers_invariants(
    req_spec: &FuzzRequestHeaderSpec,
    resp_fields: &[FuzzHeaderField],
    trailer_fields: &[FuzzHeaderField],
    is_head: bool,
    is_connect: bool,
    max_list_size: usize,
) {
    // 1. Outgoing request header encoding -> HPACK decode & no-mutation-on-error verification.
    if let Some(req) = build_fuzz_request(req_spec) {
        let mut pair = SeededHpackPair::new();
        let mut block = Vec::new();
        let peer_limit =
            (max_list_size != usize::MAX).then(|| u32::try_from(max_list_size).unwrap_or(u32::MAX));
        let body_length = if req_spec.empty_headers_only {
            OutgoingBodyLength::EmptyHeadersOnly
        } else {
            OutgoingBodyLength::from_exact(req_spec.exact_body_len)
        };
        match encode_request_headers(&mut pair.encoder, &req, body_length, peer_limit, &mut block) {
            Ok(expected_len) => {
                if req_spec.method == FuzzH2Method::Connect {
                    assert_eq!(
                        expected_len, None,
                        "CONNECT must never enforce a Content-Length body limit"
                    );
                }
                let mut decoded = Vec::new();
                let decode_limit = peer_limit.map_or(usize::MAX, |limit| limit as usize);
                assert_eq!(
                    pair.decoder
                        .decode(&block, decode_limit, |f| decoded.push(f)),
                    Ok(())
                );
                let mut saw_regular = false;
                let mut saw_method = false;
                let mut saw_scheme = false;
                let mut saw_path = false;
                let mut saw_protocol = false;
                let mut emitted_content_length_value: Option<Bytes> = None;
                for f in &decoded {
                    if f.name.starts_with(b":") {
                        assert!(!saw_regular, "encoded pseudo-header after regular header");
                        match f.name.as_ref() {
                            b":method" => saw_method = true,
                            b":scheme" => saw_scheme = true,
                            b":path" => saw_path = true,
                            b":protocol" => saw_protocol = true,
                            _ => {}
                        }
                    } else {
                        saw_regular = true;
                        if f.name.as_ref() == b"content-length" {
                            emitted_content_length_value = Some(f.value.clone());
                        }
                        assert!(
                            !matches!(
                                f.name.as_ref(),
                                b"connection"
                                    | b"keep-alive"
                                    | b"proxy-connection"
                                    | b"transfer-encoding"
                                    | b"upgrade"
                                    | b"http2-settings"
                            ),
                            "connection-specific header leaked into encoded H2 block"
                        );
                        assert!(
                            !matches!(f.value.first(), Some(b' ' | b'\t'))
                                && !matches!(f.value.last(), Some(b' ' | b'\t')),
                            "surrounding OWS leaked into encoded H2 header value"
                        );
                        if matches!(f.name.as_ref(), b"authorization" | b"proxy-authorization")
                            || (f.name.as_ref() == b"cookie" && f.value.len() <= 20)
                        {
                            assert!(
                                f.sensitive,
                                "sensitive header {:?} must be encoded as NeverIndexed",
                                String::from_utf8_lossy(&f.name)
                            );
                        }
                    }
                }
                assert!(saw_method);
                if req_spec.empty_headers_only {
                    assert!(
                        expected_len.is_none_or(|len| len == 0),
                        "EmptyHeadersOnly must never accept non-zero Content-Length: {expected_len:?}"
                    );
                    if !req.headers().contains_key(CONTENT_LENGTH) {
                        assert!(
                            emitted_content_length_value.is_none(),
                            "EmptyHeadersOnly must not synthesize Content-Length when absent"
                        );
                        assert_eq!(expected_len, None);
                    } else if let Some(val) = &emitted_content_length_value {
                        assert_eq!(
                            val.as_ref(),
                            b"0",
                            "EmptyHeadersOnly emitted non-zero Content-Length value"
                        );
                        assert_eq!(expected_len, Some(0));
                    }
                }
                if req_spec.method == FuzzH2Method::Connect {
                    assert!(
                        emitted_content_length_value.is_none(),
                        "CONNECT must never emit Content-Length on the HTTP/2 wire"
                    );
                    if req_spec.protocol.is_some() {
                        assert!(saw_protocol && saw_scheme && saw_path);
                    } else {
                        assert!(!saw_scheme && !saw_path);
                    }
                } else {
                    assert!(saw_scheme && saw_path);
                }
            }
            Err(_) => {
                pair.assert_unchanged_on_err(&block, "encode_request_headers");
            }
        }
    }

    // 2. Outgoing request trailer encoding & no-mutation-on-error verification.
    let mut trailer_map = HeaderMap::new();
    for f in trailer_fields {
        if let (Ok(name), Ok(mut val)) = (
            HeaderName::from_bytes(&f.name),
            HeaderValue::from_bytes(&f.value),
        ) {
            if f.sensitive {
                val.set_sensitive(true);
            }
            trailer_map.append(name, val);
        }
    }
    let mut t_pair = SeededHpackPair::new();
    let mut t_block = Vec::new();
    let peer_limit =
        (max_list_size != usize::MAX).then(|| u32::try_from(max_list_size).unwrap_or(u32::MAX));
    match encode_request_trailers(&mut t_pair.encoder, &trailer_map, peer_limit, &mut t_block) {
        Ok(()) => {
            let mut decoded_trailers = Vec::new();
            let decode_limit = peer_limit.map_or(usize::MAX, |limit| limit as usize);
            assert_eq!(
                t_pair
                    .decoder
                    .decode(&t_block, decode_limit, |f| decoded_trailers.push(f)),
                Ok(())
            );
            for f in &decoded_trailers {
                assert!(!f.name.starts_with(b":"));
                assert!(
                    !matches!(f.value.first(), Some(b' ' | b'\t'))
                        && !matches!(f.value.last(), Some(b' ' | b'\t'))
                );
            }
        }
        Err(_) => {
            t_pair.assert_unchanged_on_err(&t_block, "encode_request_trailers");
        }
    }

    // 3. Incoming response header block validation.
    let resp_block = encode_fuzz_fields(resp_fields);
    let mut resp_dec = Decoder::default();
    if let Ok(head) = decode_response_headers(
        &mut resp_dec,
        &resp_block,
        max_list_size,
        is_head,
        is_connect,
    ) {
        assert_ne!(head.status, StatusCode::SWITCHING_PROTOCOLS);
        assert!(
            head.headers.get_all(COOKIE).iter().count() <= 1,
            "multiple Cookie headers must be concatenated per RFC 9113 §8.2.3"
        );
        if (is_connect && head.status.is_success())
            || head.status.is_informational()
            || head.status == StatusCode::NO_CONTENT
        {
            assert_eq!(head.content_length, None);
            assert!(!head.headers.contains_key(CONTENT_LENGTH));
        } else if head.status == StatusCode::RESET_CONTENT {
            assert!(head.content_length.is_none_or(|len| len == 0));
        } else if is_head || head.status == StatusCode::NOT_MODIFIED {
            assert_eq!(head.content_length, None);
        }
        let response = build_response_head(head);
        assert_eq!(response.version(), Version::HTTP_2);
    }

    // 4. Incoming response trailer block validation.
    let resp_trailer_block = encode_fuzz_fields(trailer_fields);
    let mut tr_dec = Decoder::default();
    match decode_response_trailers(&mut tr_dec, &resp_trailer_block, max_list_size) {
        Ok(trailers) => {
            for (name, _) in &trailers {
                assert!(!name.as_str().starts_with(':'));
                assert_ne!(name, TE);
                assert_ne!(name, CONNECTION);
                assert!(
                    !is_forbidden_trailer_field(FieldDirection::Response, name),
                    "forbidden response trailer `{name}` leaked past decode_response_trailers"
                );
            }
        }
        Err(HeaderBlockRejection::Malformed(_))
        | Err(HeaderBlockRejection::TooLarge)
        | Err(HeaderBlockRejection::Compression(_)) => {}
    }
}

fn build_fuzz_request(spec: &FuzzRequestHeaderSpec) -> Option<Request<()>> {
    let mut uri_builder = Uri::builder();
    if let Some(scheme) = &spec.scheme {
        uri_builder = uri_builder.scheme(scheme.as_str());
    }
    if let Some(authority) = &spec.authority {
        uri_builder = uri_builder.authority(authority.as_str());
    }
    if let Some(path) = &spec.path {
        uri_builder = uri_builder.path_and_query(path.as_str());
    }
    let uri = uri_builder.build().ok()?;

    let mut req = Request::builder()
        .method(spec.method.into_http())
        .uri(uri)
        .version(if spec.http1_version {
            Version::HTTP_11
        } else {
            Version::HTTP_2
        })
        .body(())
        .ok()?;
    for f in &spec.headers {
        if let (Ok(name), Ok(mut val)) = (
            HeaderName::from_bytes(&f.name),
            HeaderValue::from_bytes(&f.value),
        ) {
            if f.sensitive {
                val.set_sensitive(true);
            }
            req.headers_mut().append(name, val);
        }
    }
    if let Some(proto) = &spec.protocol {
        req.extensions_mut().insert(Protocol::from(proto.as_str()));
    }
    Some(req)
}

fn encode_fuzz_fields(fields: &[FuzzHeaderField]) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut out = Vec::new();
    enc.begin_block(&mut out);
    for f in fields {
        let indexing = if f.sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Incremental
        };
        enc.encode_field(&f.name, &f.value, indexing, &mut out);
    }
    out
}

// ── Track C implementation ──────────────────────────────────────────────────

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExactRecvScope {
    Stream,
    Connection,
}

struct ExactRecvTracker {
    scope: ExactRecvScope,
    window: RecvWindow,
    initial_gap: i128,
    in_flight: i128,
}

impl ExactRecvTracker {
    fn new_stream(wire_initial: u32, target: u32) -> Self {
        Self::new(
            ExactRecvScope::Stream,
            RecvWindow::new_stream(wire_initial, target),
        )
    }

    fn new_connection(wire_initial: u32, target: u32) -> Self {
        Self::new(
            ExactRecvScope::Connection,
            RecvWindow::new_connection(wire_initial, target),
        )
    }

    fn new(scope: ExactRecvScope, window: RecvWindow) -> Self {
        let initial_gap = i128::from(window.target()) + i128::from(window.shrink_credit())
            - i128::from(window.remaining());
        Self {
            scope,
            window,
            initial_gap,
            in_flight: 0,
        }
    }

    fn record(&mut self, len: u32) {
        if self.window.record_received(len).is_ok() {
            self.in_flight += i128::from(len);
            if self.scope == ExactRecvScope::Connection {
                let _ = self.window.flush_if_low();
            }
        }
    }

    fn release(&mut self, bytes: u32) {
        let bounded = u32::try_from(i128::from(bytes).min(self.in_flight)).unwrap_or(0);
        if bounded > 0 {
            self.in_flight -= i128::from(bounded);
            if let Some(inc) = self.window.release(bounded) {
                assert!(inc > 0 && inc <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
            }
        }
    }

    fn set_target(&mut self, new_target: u32) {
        let _ = self.window.set_target(new_target);
        if self.scope == ExactRecvScope::Connection {
            let _ = self.window.flush_if_low();
        }
    }

    fn grow_from_local_settings(&mut self, delta: u32) {
        if self.scope == ExactRecvScope::Stream {
            self.window.grow_from_local_settings(delta);
        }
    }

    fn assert_invariants(&self) {
        let label = match self.scope {
            ExactRecvScope::Stream => "stream",
            ExactRecvScope::Connection => "connection",
        };
        assert_eq!(
            i128::from(self.window.remaining())
                + self.in_flight
                + i128::from(self.window.unreleased())
                + self.initial_gap,
            i128::from(self.window.target()) + i128::from(self.window.shrink_credit()),
            "{label} RecvWindow conservation law violated"
        );
        if self.scope == ExactRecvScope::Connection
            && self.window.remaining() < Http2Config::MAX_FLOW_CONTROL_WINDOW
        {
            assert!(
                self.window.unreleased() == 0
                    || self.window.unreleased() < u64::from(self.window.remaining()),
                "connection RecvWindow stalled with unreleased >= remaining"
            );
        }
    }
}

/// Fuzz `SendWindow`, `RecvWindow`, and `BdpEstimator` invariants directly.
pub fn check_flow_control_invariants(initial_window: u32, ops: &[FuzzFlowControlOp]) {
    let init = initial_window.min(Http2Config::MAX_FLOW_CONTROL_WINDOW);
    let mut send = SendWindow::new(init);
    let mut recv = RecvWindow::new_stream(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    // Parallel stream and connection RecvWindows tracking exact in-flight bytes
    // so every valid sequence verifies algebraic window conservation:
    //   remaining + in_flight + unreleased + initial_gap == target + shrink_credit
    // and the shared connection window never stalls with `unreleased >= remaining`.
    let mut exact_stream = ExactRecvTracker::new_stream(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    let mut exact_conn = ExactRecvTracker::new_connection(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    let mut now = MonoTime::ZERO;
    let mut bdp = BdpEstimator::new(true, init, now);
    let mut last_bdp_ping: Option<[u8; 8]> = None;
    let mut last_bdp_window = init.max(BDP_MIN_WINDOW);

    for op in ops {
        match op {
            FuzzFlowControlOp::SendConsume(bytes) => {
                let take = (*bytes).min(send.available() as u32);
                let before = send.available_raw();
                send.consume(take);
                assert_eq!(send.available_raw(), before - i64::from(take));
            }
            FuzzFlowControlOp::SendIncrease(inc) => {
                let before = send.available_raw();
                match send.increase(*inc) {
                    Ok(()) => {
                        assert!(send.available_raw() <= MAX_WINDOW_SIZE);
                        assert_eq!(send.available_raw(), before + i64::from(*inc));
                    }
                    Err(Reason::FlowControlError) => {
                        assert_eq!(send.available_raw(), before);
                        assert!(before.saturating_add(i64::from(*inc)) > MAX_WINDOW_SIZE);
                    }
                    Err(_) => {}
                }
            }
            FuzzFlowControlOp::SendInitialDelta(delta) => {
                let can = send.can_apply_initial_window_delta(*delta);
                let before = send.available_raw();
                let res = send.apply_initial_window_delta(*delta);
                assert_eq!(res.is_ok(), can);
                if res.is_ok() {
                    assert!(send.available_raw() <= MAX_WINDOW_SIZE);
                } else {
                    assert_eq!(send.available_raw(), before);
                }
            }
            FuzzFlowControlOp::RecvRecord(len) => {
                let before = recv.remaining();
                match recv.record_received(*len) {
                    Ok(()) => assert_eq!(recv.remaining(), before - *len),
                    Err(Reason::FlowControlError) => {
                        assert_eq!(recv.remaining(), before);
                        assert!(*len > before);
                    }
                    Err(_) => {}
                }
                exact_stream.record(*len);
                exact_conn.record(*len);
            }
            FuzzFlowControlOp::RecvRelease(bytes) => {
                if let Some(inc) = recv.release(*bytes) {
                    assert!(inc > 0 && inc <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                }
                assert!(recv.remaining() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                exact_stream.release(*bytes);
                exact_conn.release(*bytes);
            }
            FuzzFlowControlOp::RecvSetTarget(new_target) => {
                if let Some(inc) = recv.set_target(*new_target) {
                    assert!(inc > 0 && inc <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                }
                assert!(recv.target() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                assert!(recv.remaining() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                exact_stream.set_target(*new_target);
                exact_conn.set_target(*new_target);
            }
            FuzzFlowControlOp::RecvGrowLocalSettings(delta) => {
                recv.grow_from_local_settings(*delta);
                assert!(recv.remaining() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                assert!(recv.target() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
                exact_stream.grow_from_local_settings(*delta);
            }
            FuzzFlowControlOp::AdvanceMs(ms) => {
                now = now
                    .checked_add(Duration::from_millis(u64::from((*ms).min(60_000))))
                    .unwrap_or(MonoTime::MAX);
            }
            FuzzFlowControlOp::BdpRecordData(bytes) => {
                if let Some(payload) = bdp.record_data(*bytes, now) {
                    assert_eq!(payload[0], 0xBD);
                    last_bdp_ping = Some(payload);
                }
            }
            FuzzFlowControlOp::BdpPingAck {
                match_last,
                payload,
            } => {
                let target_payload = if *match_last {
                    last_bdp_ping.unwrap_or(*payload)
                } else {
                    *payload
                };
                match bdp.on_ping_ack(target_payload, now) {
                    BdpPingAck::WindowIncreased(next_window) => {
                        assert!(next_window > last_bdp_window);
                        assert!(next_window <= MAX_ADAPTIVE_WINDOW);
                        last_bdp_window = next_window;
                        last_bdp_ping = None;
                    }
                    BdpPingAck::MatchedNoChange => {
                        last_bdp_ping = None;
                    }
                    BdpPingAck::NotMatched => {}
                }
            }
        }
        assert!(send.available() <= Http2Config::MAX_FLOW_CONTROL_WINDOW as usize);
        let _ = recv.unreleased();
        exact_stream.assert_invariants();
        exact_conn.assert_invariants();
    }
}

/// Fuzz the Sans-IO `ClientConnection` state machine across arbitrary interleaved
/// client operations and raw/structured server frames under a virtual clock.
pub fn run_h2_client_sequence(config: FuzzClientConfig, ops: &[FuzzClientOp]) {
    let initial_stream_window_size = config
        .initial_stream_window_size
        .clamp(1, Http2Config::MAX_FLOW_CONTROL_WINDOW);
    let initial_connection_window_size = config.initial_connection_window_size.clamp(
        DEFAULT_INITIAL_WINDOW_SIZE,
        Http2Config::MAX_FLOW_CONTROL_WINDOW,
    );
    let max_frame_size = config.max_frame_size.clamp(
        Http2Config::MIN_MAX_FRAME_SIZE,
        Http2Config::MIN_MAX_FRAME_SIZE * 4,
    );
    let max_header_list_size = config.max_header_list_size.clamp(64, 64 * 1024);

    let local = LocalSettings {
        header_table_size: 4_096,
        initial_stream_window_size,
        initial_connection_window_size,
        max_frame_size,
        max_header_list_size,
        max_send_buf_size: config.max_send_buf_size.clamp(1, 256 * 1024),
        max_concurrent_reset_streams: config.max_concurrent_reset_streams.min(128),
        adaptive_window: config.adaptive_window,
        keep_alive_interval: config
            .keep_alive_interval_ms
            .map(|ms| Duration::from_millis(u64::from(ms.clamp(1, 10_000)))),
        keep_alive_timeout: Duration::from_millis(u64::from(
            config.keep_alive_timeout_ms.clamp(1, 20_000),
        )),
        keep_alive_while_idle: config.keep_alive_while_idle,
    };

    let mut now = MonoTime::ZERO;
    let mut conn = ClientConnection::new(local.clone(), now);
    if config.start_near_stream_id_limit {
        conn.set_next_stream_id_for_test(MAX_STREAM_ID - 4);
    }

    assert_eq!(conn.preface_state(), PrefaceState::Pending);
    assert!(conn.outgoing_bytes().starts_with(CLIENT_PREFACE));

    let mut out_scanner = OutgoingFrameScanner::new();
    let mut server_hpack = Encoder::default();
    let mut server_hpack_max: usize = 4_096;
    let mut seen_stream_ids: Vec<u32> = Vec::new();
    let mut stream_id_max_seen: u32 = 0;
    let mut terminal_count: usize = 0;
    let mut goaway_last_seen: Option<u32> = None;
    let mut last_client_ping: Option<[u8; 8]> = None;

    for op in ops {
        match op {
            FuzzClientOp::OpenRequest {
                method,
                scheme,
                authority,
                path,
                extended_connect_protocol,
                end_stream,
                exact_body_len,
                headers,
            } => {
                let spec = FuzzRequestHeaderSpec {
                    method: *method,
                    scheme: Some(scheme.clone()),
                    authority: Some(authority.clone()),
                    path: Some(path.clone()),
                    protocol: extended_connect_protocol.clone(),
                    http1_version: false,
                    exact_body_len: *exact_body_len,
                    empty_headers_only: false,
                    headers: headers.clone(),
                };
                if let Some(req) = build_fuzz_request(&spec) {
                    let res = conn.open_stream(&req, *end_stream, *exact_body_len, now);
                    match res {
                        Ok(stream_id) => {
                            assert!(stream_id > 0 && stream_id <= MAX_STREAM_ID);
                            assert_eq!(stream_id % 2, 1, "client stream IDs must be odd");
                            assert!(stream_id > stream_id_max_seen);
                            assert!(
                                goaway_last_seen.is_none(),
                                "opened stream after remote GOAWAY"
                            );
                            stream_id_max_seen = stream_id;
                            seen_stream_ids.push(stream_id);
                        }
                        Err(OpenStreamRejection::AdmissionClosed) => {}
                        Err(OpenStreamRejection::ConcurrencyLimit) => {
                            assert!(goaway_last_seen.is_none());
                        }
                        Err(OpenStreamRejection::InvalidRequest(_)) => {}
                    }
                }
            }
            FuzzClientOp::SendData {
                stream_idx,
                data,
                end_stream,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    let capped = if data.len() > 64 * 1024 {
                        &data[..64 * 1024]
                    } else {
                        data.as_slice()
                    };
                    conn.send_data(sid, Bytes::copy_from_slice(capped), *end_stream);
                }
            }
            FuzzClientOp::SendTrailers {
                stream_idx,
                trailers,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    let mut map = HeaderMap::new();
                    for f in trailers {
                        if let (Ok(n), Ok(mut v)) = (
                            HeaderName::from_bytes(&f.name),
                            HeaderValue::from_bytes(&f.value),
                        ) {
                            if f.sensitive {
                                v.set_sensitive(true);
                            }
                            map.append(n, v);
                        }
                    }
                    let _ = conn.send_trailers(sid, map);
                }
            }
            FuzzClientOp::ResetStream {
                stream_idx,
                upload_error,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    if *upload_error {
                        conn.reset_stream_for_upload_error(sid, now);
                    } else {
                        conn.reset_stream(sid, Reason::Cancel, now);
                    }
                }
            }
            FuzzClientOp::ReleaseRecv { stream_idx, bytes } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    conn.release_recv_capacity(sid, *bytes, now);
                }
            }
            FuzzClientOp::AdvanceOutgoing {
                drain_all,
                max_bytes,
            } => {
                let avail = conn.outgoing_bytes().len();
                let take = if *drain_all {
                    avail
                } else {
                    (*max_bytes).min(avail)
                };
                if take > 0 {
                    out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());
                    let chunk = conn.outgoing_bytes()[..take].to_vec();
                    if let Some(ping) = out_scanner.feed(&chunk) {
                        last_client_ping = Some(ping);
                    }
                    conn.advance_outgoing(take);
                }
            }
            FuzzClientOp::Tick { advance_ms } => {
                now = now
                    .checked_add(Duration::from_millis(u64::from((*advance_ms).min(35_000))))
                    .unwrap_or(MonoTime::MAX);
                let _ = conn.next_deadline();
                conn.handle_timeout(now);
            }
            FuzzClientOp::BeginGracefulShutdown => {
                conn.begin_graceful_shutdown();
            }
            FuzzClientOp::FeedEof => {
                conn.feed_eof(now);
            }
            FuzzClientOp::ServerRawBytes { bytes, chunk_size } => {
                feed_chunked(&mut conn, bytes, *chunk_size, now);
            }
            FuzzClientOp::ServerSettings {
                ack,
                entries,
                chunk_size,
            } => {
                let mut frame_buf = BytesMut::new();
                if *ack {
                    frame::encode_settings_ack(&mut frame_buf);
                } else {
                    let capped: Vec<(u16, u32)> = entries.iter().copied().take(80).collect();
                    frame::encode_settings(&capped, &mut frame_buf);
                }
                feed_chunked(&mut conn, &frame_buf, *chunk_size, now);
            }
            FuzzClientOp::ServerHeaders {
                stream_id,
                end_stream,
                end_headers,
                pad_len,
                with_priority,
                fields,
                raw_fragment,
                chunk_size,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let fragment = if !fields.is_empty() {
                    if server_hpack_max != local.header_table_size as usize {
                        server_hpack_max = local.header_table_size as usize;
                        server_hpack.update_max_table_size(server_hpack_max);
                    }
                    let mut wire = Vec::new();
                    server_hpack.begin_block(&mut wire);
                    for f in fields {
                        let idx = if f.sensitive {
                            Indexing::NeverIndexed
                        } else {
                            Indexing::Incremental
                        };
                        server_hpack.encode_field(&f.name, &f.value, idx, &mut wire);
                    }
                    wire
                } else {
                    raw_fragment.clone()
                };

                let mut payload = BytesMut::new();
                let mut flags = 0u8;
                if *end_stream {
                    flags |= FLAG_END_STREAM;
                }
                if *end_headers {
                    flags |= FLAG_END_HEADERS;
                }
                if let Some(pad) = pad_len {
                    flags |= FLAG_PADDED;
                    payload.put_u8(*pad);
                }
                if *with_priority {
                    flags |= FLAG_PRIORITY;
                    payload.put_slice(&[0, 0, 0, 0, 16]);
                }
                payload.put_slice(&fragment);
                if let Some(pad) = pad_len {
                    payload.put_bytes(0, usize::from(*pad));
                }

                let mut frame_buf = BytesMut::new();
                if payload.len() <= Http2Config::MAX_MAX_FRAME_SIZE as usize {
                    FrameHeader {
                        length: payload.len() as u32,
                        frame_type: TYPE_HEADERS,
                        flags,
                        stream_id: sid & MAX_STREAM_ID,
                    }
                    .encode(&mut frame_buf);
                    frame_buf.extend_from_slice(&payload);
                    feed_chunked(&mut conn, &frame_buf, *chunk_size, now);
                }
            }
            FuzzClientOp::ServerContinuation {
                stream_id,
                end_headers,
                fragment,
                chunk_size,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let capped = &fragment[..fragment.len().min(local.max_frame_size as usize)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_CONTINUATION,
                    flags: if *end_headers { FLAG_END_HEADERS } else { 0 },
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.extend_from_slice(capped);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    *chunk_size,
                    usize::from((*repeat).clamp(1, 40)),
                    now,
                );
            }
            FuzzClientOp::ServerData {
                stream_id,
                end_stream,
                pad_len,
                data,
                chunk_size,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let max_data = (local.max_frame_size as usize).saturating_sub(256);
                let capped = &data[..data.len().min(max_data)];
                let mut payload = BytesMut::new();
                let mut flags = 0u8;
                if *end_stream {
                    flags |= FLAG_END_STREAM;
                }
                if let Some(pad) = pad_len {
                    flags |= FLAG_PADDED;
                    payload.put_u8(*pad);
                }
                payload.put_slice(capped);
                if let Some(pad) = pad_len {
                    payload.put_bytes(0, usize::from(*pad));
                }
                let mut frame_buf = BytesMut::new();
                if payload.len() <= Http2Config::MAX_MAX_FRAME_SIZE as usize {
                    FrameHeader {
                        length: payload.len() as u32,
                        frame_type: TYPE_DATA,
                        flags,
                        stream_id: sid & MAX_STREAM_ID,
                    }
                    .encode(&mut frame_buf);
                    frame_buf.extend_from_slice(&payload);
                    feed_repeated(
                        &mut conn,
                        &frame_buf,
                        *chunk_size,
                        usize::from((*repeat).clamp(1, 270)),
                        now,
                    );
                }
            }
            FuzzClientOp::ServerWindowUpdate {
                stream_id,
                increment,
                repeat,
            } => {
                let sid = if *stream_id == 0 {
                    0
                } else {
                    resolve_server_stream_id(*stream_id, &seen_stream_ids)
                };
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: 4,
                    frame_type: TYPE_WINDOW_UPDATE,
                    flags: 0,
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*increment);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 80)),
                    now,
                );
            }
            FuzzClientOp::ServerPing {
                ack,
                payload,
                ack_last_client_ping,
                repeat,
            } => {
                let opaque = if *ack && *ack_last_client_ping {
                    last_client_ping.unwrap_or(*payload)
                } else {
                    *payload
                };
                let mut frame_buf = BytesMut::new();
                frame::encode_ping(*ack, opaque, &mut frame_buf);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 270)),
                    now,
                );
            }
            FuzzClientOp::ServerRstStream {
                stream_id,
                error_code,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: 4,
                    frame_type: TYPE_RST_STREAM,
                    flags: 0,
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*error_code);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 80)),
                    now,
                );
            }
            FuzzClientOp::ServerGoAway {
                last_stream_id,
                error_code,
                debug_data,
            } => {
                let capped = &debug_data[..debug_data.len().min(512)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: (8 + capped.len()) as u32,
                    frame_type: TYPE_GOAWAY,
                    flags: 0,
                    stream_id: 0,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*last_stream_id);
                frame_buf.put_u32(*error_code);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerPushPromise { stream_id, payload } => {
                let capped = &payload[..payload.len().min(128)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_PUSH_PROMISE,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerPriority { stream_id, payload } => {
                let capped = &payload[..payload.len().min(16)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_PRIORITY,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerUnknown {
                frame_type,
                stream_id,
                payload,
            } => {
                let ftype = (*frame_type).max(0x0a);
                let capped = &payload[..payload.len().min(64)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: ftype,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
        }

        out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());

        // Drain events and check all protocol/DoS/GOAWAY invariants.
        let _ = drain_and_verify_events(&mut conn, &mut terminal_count, &mut goaway_last_seen);
        verify_connection_invariants(&conn, &local, goaway_last_seen);
    }

    // Verify clean teardown.
    conn.begin_graceful_shutdown();
    if !conn.is_terminated() {
        conn.feed_eof(now);
    }
    let _ = drain_and_verify_events(&mut conn, &mut terminal_count, &mut goaway_last_seen);
    assert!(conn.is_terminated());
    assert_eq!(conn.active_stream_count(), 0);
    assert_eq!(terminal_count, 1);

    // Flush any remaining outgoing frames through our wire scanner.
    out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());
    let remaining = conn.outgoing_bytes().to_vec();
    if !remaining.is_empty() {
        let _ = out_scanner.feed(&remaining);
        conn.advance_outgoing(remaining.len());
    }
    assert!(!conn.has_outgoing_bytes());
    out_scanner.assert_complete();
}

fn drain_and_verify_events(
    conn: &mut ClientConnection,
    terminal_count: &mut usize,
    goaway_last_seen: &mut Option<u32>,
) -> usize {
    let mut count = 0usize;
    while let Some(event) = conn.poll_event() {
        count += 1;
        match event {
            ClientEvent::RemoteGoAway { last_stream_id, .. } => {
                if let Some(prev) = *goaway_last_seen {
                    assert!(
                        last_stream_id <= prev,
                        "accepted increasing GOAWAY last_stream_id"
                    );
                }
                *goaway_last_seen = Some(last_stream_id);
            }
            ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::UnprocessedGoAway { last_stream_id, .. },
            } => {
                assert!(
                    stream_id > last_stream_id,
                    "marked stream {stream_id} <= last_stream_id {last_stream_id} as unprocessed"
                );
            }
            ClientEvent::ConnectionTerminated { .. } => {
                *terminal_count += 1;
                assert!(
                    *terminal_count <= 1,
                    "emitted duplicate ConnectionTerminated"
                );
            }
            _ => {}
        }
    }
    count
}

fn verify_connection_invariants(
    conn: &ClientConnection,
    local: &LocalSettings,
    goaway_last_seen: Option<u32>,
) {
    assert!(
        conn.conn_send_window_raw() >= 0 && conn.conn_send_window_raw() <= MAX_WINDOW_SIZE,
        "connection send window out of bounds: {}",
        conn.conn_send_window_raw()
    );
    assert!(conn.conn_recv_window_remaining() <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
    if !conn.is_terminated()
        && conn.conn_recv_window_remaining() < Http2Config::MAX_FLOW_CONTROL_WINDOW
    {
        assert!(
            conn.conn_recv_window_unreleased() == 0
                || conn.conn_recv_window_unreleased()
                    < u64::from(conn.conn_recv_window_remaining()),
            "connection RecvWindow stalled with unreleased >= remaining"
        );
    }
    assert!(conn.pending_continuation_count() <= MAX_CONTINUATION_FRAMES);
    assert!(conn.pending_control_responses() <= MAX_PENDING_CONTROL_RESPONSES);
    assert!(conn.non_productive_frames() <= MAX_NON_PRODUCTIVE_FRAMES);
    assert!(conn.recently_reset_len() <= local.max_concurrent_reset_streams);

    if let Some(last_id) = conn.remote_goaway_last_stream_id() {
        assert!(!conn.is_accepting_streams());
        assert_eq!(goaway_last_seen, Some(last_id));
        for sid in conn.active_stream_ids() {
            assert!(
                sid <= last_id,
                "active stream {sid} survived GOAWAY last_stream_id={last_id}"
            );
        }
    }

    for sid in conn.active_stream_ids() {
        assert!(sid > 0 && sid <= MAX_STREAM_ID && sid % 2 == 1);
        if let Some(sw) = conn.stream_send_window_raw(sid) {
            assert!(sw <= MAX_WINDOW_SIZE);
        }
        if let Some(rw) = conn.stream_recv_window_remaining(sid) {
            assert!(rw <= Http2Config::MAX_FLOW_CONTROL_WINDOW);
        }
    }

    let _ = conn.peer_max_frame_size();
    let _ = conn.next_stream_id();
}

fn feed_chunked(conn: &mut ClientConnection, bytes: &[u8], chunk_size: u8, now: MonoTime) {
    if chunk_size == 0 || bytes.len() <= usize::from(chunk_size) {
        conn.feed_bytes(bytes, now);
        return;
    }
    let step = usize::from(chunk_size);
    for chunk in bytes.chunks(step) {
        conn.feed_bytes(chunk, now);
    }
}

fn feed_repeated(
    conn: &mut ClientConnection,
    bytes: &[u8],
    chunk_size: u8,
    repeat: usize,
    now: MonoTime,
) {
    for _ in 0..repeat {
        feed_chunked(conn, bytes, chunk_size, now);
        if conn.is_terminated() {
            break;
        }
    }
}

fn pick_stream_id(seen: &[u32], conn: &ClientConnection, idx: u8) -> Option<u32> {
    let active = conn.active_stream_ids();
    if !active.is_empty() && (idx & 1) == 0 {
        return Some(active[usize::from(idx / 2) % active.len()]);
    }
    if seen.is_empty() {
        return None;
    }
    Some(seen[usize::from(idx) % seen.len()])
}

fn resolve_server_stream_id(raw: u32, seen: &[u32]) -> u32 {
    if raw < 16 && !seen.is_empty() {
        return seen[raw as usize % seen.len()];
    }
    raw
}

fn sanitize_nonzero_stream_id(raw: u32) -> u32 {
    let masked = raw & MAX_STREAM_ID;
    if masked == 0 { 1 } else { masked }
}

fn reason_from_byte(code: u8) -> Reason {
    match code % 14 {
        0 => Reason::NoError,
        1 => Reason::ProtocolError,
        2 => Reason::InternalError,
        3 => Reason::FlowControlError,
        4 => Reason::SettingsTimeout,
        5 => Reason::StreamClosed,
        6 => Reason::FrameSizeError,
        7 => Reason::RefusedStream,
        8 => Reason::Cancel,
        9 => Reason::CompressionError,
        10 => Reason::ConnectError,
        11 => Reason::EnhanceYourCalm,
        12 => Reason::InadequateSecurity,
        _ => Reason::Http11Required,
    }
}

/// Validate RFC 9113 structural and `CONTINUATION`-continuity invariants for
/// one client-emitted HTTP/2 frame header and payload.
///
/// Shared between [`OutgoingFrameScanner`] and `h2_transport::fuzz_harness`.
pub(crate) fn validate_outgoing_client_frame(
    header: FrameHeader,
    payload: &[u8],
    open_header_stream: &mut Option<u32>,
) {
    if let Some(expected_sid) = *open_header_stream {
        assert_eq!(
            header.frame_type, TYPE_CONTINUATION,
            "expected CONTINUATION while header block is open on stream {expected_sid}"
        );
        assert_eq!(
            header.stream_id, expected_sid,
            "CONTINUATION stream_id {} did not match open header block stream {expected_sid}",
            header.stream_id
        );
        if (header.flags & FLAG_END_HEADERS) != 0 {
            *open_header_stream = None;
        }
        return;
    }

    assert_ne!(
        header.frame_type, TYPE_CONTINUATION,
        "client emitted CONTINUATION without preceding HEADERS"
    );

    match header.frame_type {
        TYPE_HEADERS => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client HEADERS used non-odd stream_id {}",
                header.stream_id
            );
            if (header.flags & FLAG_END_HEADERS) == 0 {
                *open_header_stream = Some(header.stream_id);
            }
        }
        TYPE_DATA => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client DATA used non-odd stream_id {}",
                header.stream_id
            );
        }
        TYPE_RST_STREAM => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client RST_STREAM used non-odd stream_id {}",
                header.stream_id
            );
            assert_eq!(header.length, 4, "client RST_STREAM length must be 4");
        }
        TYPE_SETTINGS => {
            assert_eq!(header.stream_id, 0, "client SETTINGS must use stream 0");
            if (header.flags & FLAG_ACK) != 0 {
                assert_eq!(header.length, 0, "client SETTINGS ACK must be empty");
            } else {
                assert_eq!(
                    header.length % 6,
                    0,
                    "client SETTINGS length must be a multiple of 6"
                );
            }
        }
        TYPE_PING => {
            assert_eq!(header.stream_id, 0, "client PING must use stream 0");
            assert_eq!(header.length, 8, "client PING length must be 8");
        }
        TYPE_GOAWAY => {
            assert_eq!(header.stream_id, 0, "client GOAWAY must use stream 0");
            assert!(header.length >= 8, "client GOAWAY length must be >= 8");
        }
        TYPE_WINDOW_UPDATE => {
            assert_eq!(header.length, 4, "client WINDOW_UPDATE length must be 4");
            assert!(
                header.stream_id == 0 || header.stream_id % 2 == 1,
                "client WINDOW_UPDATE used non-odd stream_id {}",
                header.stream_id
            );
            let raw_inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let inc = raw_inc & 0x7fff_ffff;
            assert!(
                inc > 0 && (raw_inc & 0x8000_0000) == 0,
                "client emitted invalid WINDOW_UPDATE increment {raw_inc:#x}"
            );
        }
        _ => {}
    }
}

struct OutgoingFrameScanner {
    preface_remaining: usize,
    bytes_consumed: usize,
    buf: BytesMut,
    peer_max_frame_size: u32,
    peer_conn_send_window: i64,
    peer_initial_stream_window: u32,
    peer_stream_send_windows: BTreeMap<u32, i64>,
    wire_events: VecDeque<FuzzPeerWireEvent>,
    peer_hpack: Decoder,
    open_header_stream: Option<u32>,
    header_block_buf: Vec<u8>,
    local_ended_streams: BTreeSet<u32>,
}

impl OutgoingFrameScanner {
    fn new() -> Self {
        Self {
            preface_remaining: CLIENT_PREFACE.len(),
            bytes_consumed: 0,
            buf: BytesMut::new(),
            peer_max_frame_size: Http2Config::MIN_MAX_FRAME_SIZE,
            peer_conn_send_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
            peer_initial_stream_window: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_stream_send_windows: BTreeMap::new(),
            wire_events: VecDeque::new(),
            peer_hpack: Decoder::default(),
            open_header_stream: None,
            header_block_buf: Vec::new(),
            local_ended_streams: BTreeSet::new(),
        }
    }

    fn extend_wire_events(&mut self, events: Vec<FuzzPeerWireEvent>) {
        self.wire_events.extend(events);
    }

    fn apply_wire_events(&mut self, frame_offset: usize) {
        while let Some(&event) = self.wire_events.front() {
            if event.wire_offset > frame_offset {
                break;
            }
            self.wire_events.pop_front();
            match event.kind {
                FuzzPeerWireEventKind::MaxFrameSize(limit) => {
                    self.peer_max_frame_size = limit;
                }
                FuzzPeerWireEventKind::HeaderTableSize(limit) => {
                    self.peer_hpack.set_max_allowed_table_size(limit);
                }
                FuzzPeerWireEventKind::InitialWindowSize(limit) => {
                    let delta = i64::from(limit) - i64::from(self.peer_initial_stream_window);
                    self.peer_initial_stream_window = limit;
                    for window in self.peer_stream_send_windows.values_mut() {
                        *window += delta;
                    }
                }
                FuzzPeerWireEventKind::ConnWindowUpdate(increment) => {
                    self.peer_conn_send_window += i64::from(increment);
                }
                FuzzPeerWireEventKind::StreamWindowUpdate {
                    stream_id,
                    increment,
                } => {
                    if let Some(window) = self.peer_stream_send_windows.get_mut(&stream_id) {
                        *window += i64::from(increment);
                    }
                }
            }
        }
    }

    fn finish_header_block(&mut self) {
        assert_eq!(
            self.peer_hpack
                .decode(&self.header_block_buf, usize::MAX, |_| {}),
            Ok(()),
            "peer HPACK decoder rejected client-encoded header block"
        );
        self.header_block_buf.clear();
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Option<[u8; 8]> {
        if self.preface_remaining > 0 {
            let take = bytes.len().min(self.preface_remaining);
            let start = CLIENT_PREFACE.len() - self.preface_remaining;
            assert_eq!(
                &bytes[..take],
                &CLIENT_PREFACE[start..start + take],
                "client emitted invalid preface bytes"
            );
            self.preface_remaining -= take;
            self.bytes_consumed = self.bytes_consumed.saturating_add(take);
            bytes = &bytes[take..];
        }
        self.buf.extend_from_slice(bytes);

        let mut last_ping = None;
        while self.buf.len() >= FRAME_HEADER_LEN {
            let mut raw_header = [0u8; FRAME_HEADER_LEN];
            raw_header.copy_from_slice(&self.buf[..FRAME_HEADER_LEN]);
            // Client MUST keep reserved stream ID bit unset (RFC 9113 §4.1).
            assert_eq!(
                raw_header[5] & 0x80,
                0,
                "client set reserved stream ID bit in outgoing frame"
            );
            let header = FrameHeader::parse(&raw_header);
            let total = FRAME_HEADER_LEN + (header.length as usize);
            if self.buf.len() < total {
                break;
            }
            let frame_start_offset = self.bytes_consumed;
            self.apply_wire_events(frame_start_offset);
            assert!(
                header.length <= self.peer_max_frame_size,
                "client frame length {} exceeded peer_max_frame_size {}",
                header.length,
                self.peer_max_frame_size
            );

            let _ = self.buf.split_to(FRAME_HEADER_LEN);
            let payload = self.buf.split_to(header.length as usize);
            self.bytes_consumed = self.bytes_consumed.saturating_add(total);

            let was_in_header_block = self.open_header_stream.is_some();
            validate_outgoing_client_frame(header, &payload, &mut self.open_header_stream);

            if was_in_header_block {
                self.header_block_buf.extend_from_slice(&payload);
                if self.open_header_stream.is_none() {
                    self.finish_header_block();
                }
                continue;
            }

            match header.frame_type {
                TYPE_HEADERS => {
                    assert!(
                        !self.local_ended_streams.contains(&header.stream_id),
                        "client emitted HEADERS after END_STREAM on stream {}",
                        header.stream_id
                    );
                    if (header.flags & FLAG_END_STREAM) != 0 {
                        self.peer_stream_send_windows.remove(&header.stream_id);
                        self.local_ended_streams.insert(header.stream_id);
                    } else {
                        self.peer_stream_send_windows
                            .entry(header.stream_id)
                            .or_insert_with(|| i64::from(self.peer_initial_stream_window));
                    }
                    self.header_block_buf.clear();
                    self.header_block_buf.extend_from_slice(&payload);
                    if self.open_header_stream.is_none() {
                        self.finish_header_block();
                    }
                }
                TYPE_DATA => {
                    assert!(
                        !self.local_ended_streams.contains(&header.stream_id),
                        "client emitted DATA after END_STREAM on stream {}",
                        header.stream_id
                    );
                    if header.length > 0 {
                        let len = i64::from(header.length);
                        assert!(
                            self.peer_conn_send_window >= len,
                            "client DATA length {len} exceeded peer connection send window {}",
                            self.peer_conn_send_window
                        );
                        self.peer_conn_send_window -= len;
                        let Some(stream_win) =
                            self.peer_stream_send_windows.get_mut(&header.stream_id)
                        else {
                            #[allow(clippy::panic)]
                            {
                                panic!(
                                    "client emitted DATA for stream {} without an open send window",
                                    header.stream_id
                                );
                            }
                        };
                        assert!(
                            *stream_win >= len,
                            "client DATA length {len} on stream {} exceeded peer stream send window {}",
                            header.stream_id,
                            *stream_win
                        );
                        *stream_win -= len;
                    }
                    if (header.flags & FLAG_END_STREAM) != 0 {
                        self.peer_stream_send_windows.remove(&header.stream_id);
                        self.local_ended_streams.insert(header.stream_id);
                    }
                }
                TYPE_RST_STREAM => {
                    self.peer_stream_send_windows.remove(&header.stream_id);
                    self.local_ended_streams.insert(header.stream_id);
                }
                TYPE_PING if (header.flags & FLAG_ACK) == 0 => {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&payload);
                    last_ping = Some(opaque);
                }
                _ => {}
            }
        }
        last_ping
    }

    fn assert_complete(&self) {
        assert_eq!(
            self.preface_remaining, 0,
            "client failed to emit full connection preface"
        );
        assert!(
            self.open_header_stream.is_none(),
            "client left an unterminated HEADERS/CONTINUATION block on the wire"
        );
        assert!(
            self.buf.is_empty(),
            "client left {} trailing partial frame bytes on the wire",
            self.buf.len()
        );
    }
}
