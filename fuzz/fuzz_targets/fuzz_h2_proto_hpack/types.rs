use aioduct::__fuzz::h2_proto::hpack::Indexing;
use http::Method;

pub(crate) const MAX_ENCODER_TABLE_CAP: usize = 64 * 1024;
pub(crate) const MAX_RETAINED_GOAWAY_DEBUG: usize = 256;

// ── Track A: HPACK types ────────────────────────────────────────────────────

/// Indexing policy mirror for HPACK fuzz inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FuzzHpackIndexing {
    /// Incremental dynamic-table indexing (RFC 7541 §6.2.1).
    Incremental,
    /// Literal without indexing (RFC 7541 §6.2.2).
    Without,
    /// Literal never indexed (RFC 7541 §6.2.3).
    NeverIndexed,
}

impl FuzzHpackIndexing {
    pub(crate) fn into_internal(self) -> Indexing {
        match self {
            Self::Incremental => Indexing::Incremental,
            Self::Without => Indexing::Without,
            Self::NeverIndexed => Indexing::NeverIndexed,
        }
    }
}

/// One header field for HPACK encoder/decoder round-trip fuzzing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FuzzHpackField {
    /// Raw field name bytes.
    pub name: Vec<u8>,
    /// Raw field value bytes.
    pub value: Vec<u8>,
    /// Indexing representation.
    pub indexing: FuzzHpackIndexing,
}

/// Operation applied to a paired HPACK encoder and decoder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FuzzHpackOp {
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
pub(crate) enum FuzzDynTableOp {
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
pub(crate) enum FuzzFrameEncodeOp {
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
pub(crate) enum FuzzH2Method {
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
    pub(crate) fn into_http(self) -> Method {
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
pub(crate) struct FuzzHeaderField {
    /// Raw field name bytes.
    pub name: Vec<u8>,
    /// Raw field value bytes.
    pub value: Vec<u8>,
    /// Whether the field is marked sensitive (`NeverIndexed`).
    pub sensitive: bool,
}

/// Request header construction spec for Track B.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FuzzRequestHeaderSpec {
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
pub(crate) enum FuzzFlowControlOp {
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
pub(crate) struct FuzzClientConfig {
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
pub(crate) enum FuzzClientOp {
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
