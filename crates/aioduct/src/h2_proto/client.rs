//! Pure Sans-IO HTTP/2 client connection and stream state machine
//! (RFC 9113, RFC 7541, and RFC 8441).

use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::mem;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Method, Request, Response, StatusCode};

use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::http2::{Http2Config, Protocol};

use super::flow_control::{
    BdpEstimator, BdpPingAck, MAX_ADAPTIVE_CONN_WINDOW, RecvWindow, SendFrameFit, SendWindow,
    WindowUpdateGuard, WindowUpdateVerdict,
};
use super::frame::{
    self, BorrowedFrame, CLIENT_PREFACE, FLAG_ACK, FLAG_END_STREAM, FLAG_PADDED, FRAME_HEADER_LEN,
    FrameHeader, FrameRejection, MAX_STREAM_ID, Reason, SETTING_ENTRY_LEN, TYPE_CONTINUATION,
    TYPE_DATA, TYPE_SETTINGS,
};
use super::headers::{
    HeaderBlockRejection, OutgoingBodyLength, build_response_head, decode_response_headers,
    decode_response_trailers, encode_request_headers, encode_validated_request_trailers,
    validate_request_trailers,
};
use super::hpack::{Decoder, Encoder, HpackRejection};
use super::settings::{
    DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings, PeerConnectProtocolState, PeerSettings,
    SETTINGS_INITIAL_WINDOW_SIZE,
};

/// Maximum number of `CONTINUATION` frames accepted for a single header block
/// (DoS guard against CONTINUATION floods).
pub(super) const MAX_CONTINUATION_FRAMES: usize = 32;

/// Maximum number of un-flushed peer-triggered control responses (`PING ACK`,
/// `SETTINGS ACK`, peer-triggered `RST_STREAM`) before treating the peer as
/// flooding (`ENHANCE_YOUR_CALM`).
pub(super) const MAX_PENDING_CONTROL_RESPONSES: usize = 256;

/// Maximum number of non-productive frames (empty non-`END_STREAM` `DATA`,
/// `PRIORITY`, unknown frame types, unsolicited `SETTINGS`/`PING` ACKs,
/// post-preface empty `SETTINGS`, redundant `GOAWAY`s, sustained tiny
/// non-`END_STREAM` `DATA` floods, or closed-stream control/malformed frames)
/// tolerated without sufficient productive progress before failing with
/// `ENHANCE_YOUR_CALM`.
pub(super) const MAX_NON_PRODUCTIVE_FRAMES: usize = 64;

/// Maximum number of setting parameters accepted inside a single remote
/// `SETTINGS` frame before treating the peer as flooding (`ENHANCE_YOUR_CALM`).
const MAX_SETTINGS_ENTRIES_PER_FRAME: usize = 64;

/// Burst allowance for peer-triggered `PING(ack=false)` and post-preface
/// `SETTINGS(ack=false)` frames independent of socket writability.
const MAX_PEER_CONTROL_BURST: u32 = 64;

/// Refill interval for the peer control-frame rate budget (20 frames/s).
const PEER_CONTROL_REFILL_INTERVAL: Duration = Duration::from_millis(50);

/// Payload length threshold below which non-`END_STREAM` `DATA` frames on
/// unconstrained non-tunnel streams draw from the tiny-frame burst budget.
const TINY_DATA_PAYLOAD_THRESHOLD: usize = 128;

/// Burst allowance for small non-`END_STREAM` `DATA` frames before charging
/// `non_productive_frames` (accommodates SSE/gRPC/streaming bursts).
const MAX_TINY_DATA_BURST: u32 = 256;

/// Refill interval for the tiny non-`END_STREAM` `DATA` budget (125 frames/s).
const TINY_DATA_REFILL_INTERVAL: Duration = Duration::from_millis(8);

/// Productive received `DATA` or replenished send-window bytes required to
/// decay `non_productive_frames` by one credit.
const PRODUCTIVE_BYTES_PER_DECAY: usize = 4 * 1024;

/// Maximum number of `HEADERS` blocks tolerated on a single locally-reset
/// stream before treating the peer as flooding HPACK work (`ENHANCE_YOUR_CALM`).
const MAX_HEADERS_PER_RESET_STREAM: u8 = 8;

/// Maximum number of late `WINDOW_UPDATE` frames tolerated on a single
/// locally-reset stream before treating the peer as flooding
/// (`ENHANCE_YOUR_CALM`).
const MAX_WINDOW_UPDATES_PER_RESET_STREAM: u8 = 4;

/// Upper cap on the number of late `DATA` frames tolerated on one locally-reset
/// stream regardless of configured stream window size (prevents tiny-frame CPU
/// floods on large windows).
const MAX_DATA_FRAMES_PER_RESET_STREAM: u32 = 1_024;

/// Initial connection-level `WINDOW_UPDATE` allowance prior to sending `DATA`
/// (accommodates peer handshake connection-window expansion).
const INITIAL_CONN_WU_ALLOWANCE: u32 = 4;

/// Capacity threshold above which an empty `in_buf` or `out_buf` is reset to
/// [`IDLE_BUF_RESET_CAPACITY`] so temporary bursts do not pin large buffers on
/// idle pooled connections.
const IDLE_BUF_SHRINK_THRESHOLD: usize = 256 * 1024;

/// Baseline capacity restored when shrinking an oversized idle wire buffer.
const IDLE_BUF_RESET_CAPACITY: usize = 8 * 1024;

/// Capacity threshold above which the reusable HPACK encode scratch buffer is
/// shrunk back down after encoding an unusually large header block.
const SCRATCH_SHRINK_THRESHOLD: usize = 16 * 1024;

/// Initial per-stream `WINDOW_UPDATE` allowance prior to sending `DATA`.
const INITIAL_STREAM_WU_ALLOWANCE: u32 = 2;

/// Maximum number of `1xx` informational responses accepted per stream before
/// rejecting the stream (`ENHANCE_YOUR_CALM`).
const MAX_INTERIM_RESPONSES: u8 = 16;

/// Soft high-water cap on serialized outgoing wire bytes before pausing new
/// `DATA` frame serialization so stalled sockets exert backpressure early.
const OUT_BUF_DATA_HIGH_WATER: usize = 64 * 1024;

/// How long locally-reset stream IDs remain in the late-frame tolerance set.
const RESET_STREAM_TTL: Duration = Duration::from_secs(30);

/// State of the server's initial RFC 9113 §3.4 `SETTINGS` connection preface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrefaceState {
    /// Waiting for the server's initial non-ACK `SETTINGS` frame.
    Pending,
    /// Server delivered a complete, valid initial `SETTINGS` frame at `observed_at`.
    Valid { observed_at: MonoTime },
    /// Server violated the initial `SETTINGS` preface rule at `observed_at`.
    Invalid {
        reason: Reason,
        observed_at: MonoTime,
        message: &'static str,
    },
}

/// Information recorded from the remote peer's `GOAWAY` frame (RFC 9113 §6.8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RemoteGoAway {
    pub(crate) last_stream_id: u32,
    pub(crate) error_code: u32,
    pub(crate) debug_data: Bytes,
}

/// Terminal connection fault produced by the protocol state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ConnectionFault {
    /// Remote peer sent a fatal non-`NO_ERROR` `GOAWAY` or closed after `GOAWAY`.
    RemoteGoAway {
        last_stream_id: u32,
        error_code: u32,
        debug_data: Bytes,
    },
    /// Local endpoint detected a protocol violation and sent `GOAWAY`.
    LocalProtocol {
        reason: Reason,
        message: &'static str,
    },
    /// Keep-alive `PING` was not acknowledged within `keep_alive_timeout`.
    KeepAliveTimeout,
    /// Peer closed the transport (EOF) cleanly or unexpectedly.
    PeerEof,
}

/// Stream-level failure delivered to the owning stream consumer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum StreamFault {
    /// Peer sent `GOAWAY` with `last_stream_id < stream_id`: provably
    /// unprocessed by the server per RFC 9113 §6.8.
    UnprocessedGoAway {
        last_stream_id: u32,
        error_code: u32,
    },
    /// Peer sent `RST_STREAM(REFUSED_STREAM)` before any response frame
    /// (including `1xx` interim headers) arrived: provably unprocessed per
    /// RFC 9113 §8.7.
    UnprocessedRefusedStream,
    /// Peer sent `RST_STREAM(error_code)` for this stream.
    RemoteReset { error_code: u32 },
    /// Stream exceeded `SETTINGS_MAX_HEADER_LIST_SIZE`.
    HeaderTooLarge,
    /// Malformed response/trailer headers or stream-level protocol violation.
    Protocol {
        reason: Reason,
        message: Cow<'static, str>,
    },
    /// Stream cancelled locally.
    Cancelled,
    /// Connection terminated while this stream was still open.
    ConnectionClosed(Option<ConnectionFault>),
}

/// High-level events emitted by [`ClientConnection`] to its transport driver.
#[derive(Clone, Debug)]
pub(crate) enum ClientEvent {
    /// Initial server `SETTINGS` preface was accepted at `observed_at`.
    PrefaceConfirmed { observed_at: MonoTime },
    /// Extended CONNECT capability changed (`Disabled`, `Enabled`, or `Invalid`).
    ConnectProtocolChanged(PeerConnectProtocolState),
    /// Remote peer sent a `GOAWAY` frame at `observed_at`; no new streams may be opened.
    RemoteGoAway {
        last_stream_id: u32,
        error_code: u32,
        observed_at: MonoTime,
    },
    /// Stream received final HTTP response headers.
    ResponseHeaders {
        stream_id: u32,
        response: Response<()>,
        content_length: Option<u64>,
        end_stream: bool,
        is_tunnel: bool,
    },
    /// Stream received a `DATA` payload chunk.
    ResponseData {
        stream_id: u32,
        data: Bytes,
        end_stream: bool,
    },
    /// Stream received response trailers (`END_STREAM` is always set).
    ResponseTrailers { stream_id: u32, trailers: HeaderMap },
    /// Server sent `RST_STREAM(NO_ERROR)` after a complete response
    /// (RFC 9113 §8.1): abort client request-body upload without discarding the
    /// response.
    UploadAborted { stream_id: u32 },
    /// Stream completed normally (`end_stream` observed in both directions or
    /// remote response completed).
    StreamEnded { stream_id: u32 },
    /// Stream failed with a structured fault.
    StreamFailed { stream_id: u32, fault: StreamFault },
    /// A stream now has send-buffer room below `max_send_buf_size`.
    SendCapacityAvailable,
    /// Connection now has stream concurrency capacity to open queued requests.
    OpenCapacityAvailable,
    /// Connection reached a terminal state (after any final `GOAWAY` was queued
    /// into `out_buf`).
    ConnectionTerminated { fault: Option<ConnectionFault> },
}

/// Rejection when attempting to open a new stream synchronously.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum OpenStreamRejection {
    /// Peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is currently saturated.
    ConcurrencyLimit,
    /// Connection is no longer accepting new streams (`GOAWAY`, stream ID
    /// exhaustion, or terminal fault).
    AdmissionClosed,
    /// Request head failed local validation before any bytes were emitted.
    InvalidRequest(AioductError),
}

#[derive(Debug)]
struct PendingHeaders {
    stream_id: u32,
    end_stream: bool,
    continuation_count: usize,
    buf: BytesMut,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DataAccountingOutcome {
    SuppressedOrFailed,
    Deliver { fully_closed: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamRecvState {
    AwaitingHeaders,
    ReceivingBody,
    TunnelActive,
    Closed,
}

#[derive(Debug)]
struct StreamEntry {
    is_head: bool,
    is_connect: bool,
    send_window: SendWindow,
    recv_window: RecvWindow,
    wu_guard: WindowUpdateGuard,
    send_queue: VecDeque<Bytes>,
    send_buffered: usize,
    send_trailers: Option<HeaderMap>,
    local_end_queued: bool,
    local_closed: bool,
    in_send_schedule: bool,
    expected_send_content_length: Option<u64>,
    sent_body_bytes: u64,
    recv_state: StreamRecvState,
    expected_content_length: Option<u64>,
    received_body_bytes: u64,
    response_status: Option<StatusCode>,
    interim_responses: u8,
}

impl StreamEntry {
    fn is_fully_closed(&self) -> bool {
        self.local_closed && self.recv_state == StreamRecvState::Closed
    }

    fn is_unprocessed(&self) -> bool {
        self.recv_state == StreamRecvState::AwaitingHeaders && self.interim_responses == 0
    }
}

#[derive(Clone, Copy, Default)]
struct DataRunPreview {
    frames: usize,
    payload_bytes: usize,
}

#[derive(Clone, Copy)]
struct CoalescedDataRun {
    consumed: usize,
    ended: bool,
}

#[inline]
fn parse_frame_header(bytes: &[u8]) -> FrameHeader {
    let mut raw = [0u8; FRAME_HEADER_LEN];
    raw.copy_from_slice(&bytes[..FRAME_HEADER_LEN]);
    FrameHeader::parse(&raw)
}

/// Fixed-interval integer token bucket bounding peer-triggered control frames
/// (`PING`, post-preface `SETTINGS`) and tiny non-`END_STREAM` `DATA` bursts
/// independent of socket writability.
#[derive(Clone, Copy, Debug)]
struct RateBudget {
    tokens: u32,
    capacity: u32,
    refill_interval: Duration,
    last_refill: MonoTime,
}

impl RateBudget {
    fn new(capacity: u32, refill_interval: Duration, now: MonoTime) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_interval,
            last_refill: now,
        }
    }

    fn consume(&mut self, now: MonoTime) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let interval_nanos = self.refill_interval.as_nanos();
        if let Some(gained_u128) = elapsed.as_nanos().checked_div(interval_nanos)
            && gained_u128 > 0
        {
            let gained = u32::try_from(gained_u128).unwrap_or(u32::MAX);
            self.tokens = self.tokens.saturating_add(gained).min(self.capacity);
            if self.tokens == self.capacity {
                self.last_refill = now;
            } else {
                let consumed_nanos =
                    u64::try_from(gained_u128.saturating_mul(interval_nanos)).unwrap_or(u64::MAX);
                self.last_refill = self
                    .last_refill
                    .checked_add(Duration::from_nanos(consumed_nanos))
                    .unwrap_or(now);
            }
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[derive(Debug)]
struct KeepAliveState {
    interval: Option<Duration>,
    timeout: Duration,
    while_idle: bool,
    last_activity: MonoTime,
    in_flight: Option<([u8; 8], MonoTime)>,
    next_seq: u64,
}

impl KeepAliveState {
    fn new(local: &LocalSettings, now: MonoTime) -> Self {
        let timeout = if local.keep_alive_timeout.is_zero() {
            LocalSettings::default().keep_alive_timeout
        } else {
            local.keep_alive_timeout
        };
        Self {
            interval: local.keep_alive_interval.filter(|d| !d.is_zero()),
            timeout,
            while_idle: local.keep_alive_while_idle,
            last_activity: now,
            in_flight: None,
            next_seq: 1,
        }
    }

    fn record_read(&mut self, now: MonoTime) {
        self.last_activity = now;
    }

    fn on_stream_opened(&mut self, was_idle: bool, now: MonoTime) {
        // When keep-alive is paused while idle (`!while_idle`), re-anchor the
        // idle-interval clock on the `0 -> 1` active-stream transition so a
        // connection reused after a long idle period waits a full interval
        // instead of firing an immediate 0 ms PING. Never postpone an already
        // in-flight PING or active-stream interval (`!was_idle`).
        if was_idle && !self.while_idle && self.in_flight.is_none() {
            self.last_activity = now;
        }
    }

    fn on_ping_ack(&mut self, payload: [u8; 8], now: MonoTime) -> bool {
        if let Some((expected, _)) = self.in_flight
            && expected == payload
        {
            self.in_flight = None;
            self.last_activity = now;
            return true;
        }
        false
    }

    fn next_deadline(&self, has_active_streams: bool) -> Option<MonoTime> {
        if let Some((_, sent_at)) = self.in_flight {
            return sent_at.checked_add(self.timeout);
        }
        let interval = self.interval?;
        if !has_active_streams && !self.while_idle {
            return None;
        }
        self.last_activity.checked_add(interval)
    }

    fn poll_timeout(
        &mut self,
        now: MonoTime,
        has_active_streams: bool,
    ) -> Result<Option<[u8; 8]>, ()> {
        if let Some((_, sent_at)) = self.in_flight {
            if now.saturating_duration_since(sent_at) >= self.timeout {
                return Err(());
            }
            return Ok(None);
        }
        let Some(interval) = self.interval else {
            return Ok(None);
        };
        if !has_active_streams && !self.while_idle {
            return Ok(None);
        }
        if now.saturating_duration_since(self.last_activity) >= interval {
            let mut payload = self.next_seq.to_be_bytes();
            payload[0] = 0x4B; // 'K' for keep-alive
            self.next_seq = self.next_seq.wrapping_add(1);
            self.in_flight = Some((payload, now));
            return Ok(Some(payload));
        }
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug)]
struct ResetStreamRecord {
    stream_id: u32,
    reset_at: MonoTime,
    remote_state: RemoteStreamState,
    remaining_data_budget: u64,
    remaining_data_frames: u32,
    tolerated_headers: u8,
    tolerated_window_updates: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResetStreamDisposition {
    NotFound,
    Tolerated,
    Flooded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RemoteStreamState {
    Open,
    Closed,
}

impl RemoteStreamState {
    const fn from_end_stream(end_stream: bool) -> Self {
        if end_stream { Self::Closed } else { Self::Open }
    }
}

impl ResetStreamRecord {
    fn mark_remote_closed(&mut self) {
        self.remote_state = RemoteStreamState::Closed;
        self.remaining_data_budget = 0;
        self.remaining_data_frames = 0;
    }
}

/// Bounded TTL cache of locally-reset stream IDs for tolerating legitimate
/// in-flight frames while defending against late `DATA` and HPACK `HEADERS`
/// floods.
#[derive(Debug, Default)]
struct RecentlyResetStreams {
    entries: VecDeque<ResetStreamRecord>,
}

impl RecentlyResetStreams {
    #[cfg(feature = "__fuzz")]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn prune(&mut self, now: MonoTime) {
        while let Some(rec) = self.entries.front() {
            if now.saturating_duration_since(rec.reset_at) >= RESET_STREAM_TTL {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn record(
        &mut self,
        stream_id: u32,
        remaining_recv_window: u32,
        remote_state: RemoteStreamState,
        max_frame_size: u32,
        max_entries: usize,
        now: MonoTime,
    ) {
        if max_entries == 0 {
            return;
        }
        self.prune(now);
        if let Some(pos) = self.entries.iter().position(|r| r.stream_id == stream_id) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= max_entries {
            self.entries.pop_front();
        }
        let (remaining_data_budget, remaining_data_frames) = match remote_state {
            RemoteStreamState::Open => (
                u64::from(remaining_recv_window)
                    .saturating_add(u64::from(max_frame_size).saturating_mul(4)),
                (remaining_recv_window / Http2Config::MIN_MAX_FRAME_SIZE)
                    .saturating_add(32)
                    .min(MAX_DATA_FRAMES_PER_RESET_STREAM),
            ),
            // Remote already sent END_STREAM: no late DATA/HEADERS are valid
            // (consume_data/consume_headers report `NotFound` -> STREAM_CLOSED),
            // only bounded in-flight WINDOW_UPDATE/RST_STREAM while canceling
            // a local upload.
            RemoteStreamState::Closed => (0, 0),
        };
        self.entries.push_back(ResetStreamRecord {
            stream_id,
            reset_at: now,
            remote_state,
            remaining_data_budget,
            remaining_data_frames,
            tolerated_headers: 0,
            tolerated_window_updates: 0,
        });
    }

    fn evict(&mut self, stream_id: u32, now: MonoTime) -> bool {
        self.prune(now);
        if let Some(pos) = self.entries.iter().position(|r| r.stream_id == stream_id) {
            self.entries.remove(pos);
            return true;
        }
        false
    }

    fn find_entry_mut(
        &mut self,
        stream_id: u32,
        now: MonoTime,
    ) -> Option<(usize, &mut ResetStreamRecord)> {
        self.prune(now);
        self.entries
            .iter_mut()
            .enumerate()
            .find(|(_, r)| r.stream_id == stream_id)
    }

    fn consume_data(
        &mut self,
        stream_id: u32,
        flow_controlled_len: u32,
        end_stream: bool,
        now: MonoTime,
    ) -> ResetStreamDisposition {
        let Some((pos, rec)) = self.find_entry_mut(stream_id, now) else {
            return ResetStreamDisposition::NotFound;
        };
        if rec.remote_state == RemoteStreamState::Closed {
            return ResetStreamDisposition::NotFound;
        }
        let Some(next_budget) = rec
            .remaining_data_budget
            .checked_sub(u64::from(flow_controlled_len))
        else {
            self.entries.remove(pos);
            return ResetStreamDisposition::Flooded;
        };
        if rec.remaining_data_frames == 0 {
            self.entries.remove(pos);
            return ResetStreamDisposition::Flooded;
        }
        rec.remaining_data_budget = next_budget;
        rec.remaining_data_frames -= 1;
        if end_stream {
            rec.mark_remote_closed();
        }
        ResetStreamDisposition::Tolerated
    }

    fn consume_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        now: MonoTime,
    ) -> ResetStreamDisposition {
        let Some((pos, rec)) = self.find_entry_mut(stream_id, now) else {
            return ResetStreamDisposition::NotFound;
        };
        if rec.remote_state == RemoteStreamState::Closed {
            return ResetStreamDisposition::NotFound;
        }
        rec.tolerated_headers = rec.tolerated_headers.saturating_add(1);
        if rec.tolerated_headers > MAX_HEADERS_PER_RESET_STREAM {
            self.entries.remove(pos);
            return ResetStreamDisposition::Flooded;
        }
        if end_stream {
            rec.mark_remote_closed();
        }
        ResetStreamDisposition::Tolerated
    }

    fn consume_window_update(&mut self, stream_id: u32, now: MonoTime) -> ResetStreamDisposition {
        let Some((pos, rec)) = self.find_entry_mut(stream_id, now) else {
            return ResetStreamDisposition::NotFound;
        };
        rec.tolerated_window_updates = rec.tolerated_window_updates.saturating_add(1);
        if rec.tolerated_window_updates > MAX_WINDOW_UPDATES_PER_RESET_STREAM {
            self.entries.remove(pos);
            return ResetStreamDisposition::Flooded;
        }
        ResetStreamDisposition::Tolerated
    }
}

/// Peer settings and window credit event recorded at the exact client outgoing
/// wire offset where it took effect, enabling exact fuzz-oracle verification
/// across arbitrary raw chunks and same-frame flushes.
#[cfg(feature = "__fuzz")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct FuzzPeerWireEvent {
    pub(crate) wire_offset: usize,
    pub(crate) kind: FuzzPeerWireEventKind,
}

#[cfg(feature = "__fuzz")]
#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzPeerWireEventKind {
    MaxFrameSize(u32),
    HeaderTableSize(usize),
    InitialWindowSize(u32),
    ConnWindowUpdate(u32),
    StreamWindowUpdate { stream_id: u32, increment: u32 },
}

/// Sans-IO RFC 9113 HTTP/2 client connection state machine.
pub(crate) struct ClientConnection {
    local: LocalSettings,
    peer: PeerSettings,
    preface: PrefaceState,
    hpack_encoder: Encoder,
    hpack_decoder: Decoder,
    header_block_scratch: Vec<u8>,
    in_buf: BytesMut,
    out_buf: BytesMut,
    bytes_written_out: u64,
    conn_send_window: SendWindow,
    conn_recv_window: RecvWindow,
    conn_wu_guard: WindowUpdateGuard,
    bdp: BdpEstimator,
    keep_alive: KeepAliveState,
    next_stream_id: u32,
    streams: BTreeMap<u32, StreamEntry>,
    send_schedule: VecDeque<u32>,
    pending_headers: Option<PendingHeaders>,
    recently_reset: RecentlyResetStreams,
    remote_goaway: Option<RemoteGoAway>,
    goaway_aborted_processed_stream: bool,
    local_goaway_sent: bool,
    graceful_shutdown: bool,
    terminal: Option<Option<ConnectionFault>>,
    pending_control_watermarks: VecDeque<u64>,
    peer_control_budget: RateBudget,
    tiny_data_budget: RateBudget,
    unacked_local_settings: usize,
    non_productive_frames: usize,
    productive_byte_remainder: usize,
    events: VecDeque<ClientEvent>,
    #[cfg(feature = "__fuzz")]
    fuzz_wire_events: Vec<FuzzPeerWireEvent>,
}

impl ClientConnection {
    /// Create a new client HTTP/2 connection and immediately enqueue the
    /// 24-byte client preface, initial `SETTINGS`, and any connection
    /// `WINDOW_UPDATE` needed above 65,535 octets.
    pub(crate) fn new(local: LocalSettings, now: MonoTime) -> Self {
        let mut out_buf = BytesMut::with_capacity(256);
        out_buf.extend_from_slice(CLIENT_PREFACE);
        let wire_settings = local.initial_wire_entries();
        frame::encode_settings(&wire_settings, &mut out_buf);

        let mut conn_recv_window = RecvWindow::new_connection(
            DEFAULT_INITIAL_WINDOW_SIZE,
            local.initial_connection_window_size,
        );
        if let Some(inc) = conn_recv_window.initial_connection_increment() {
            frame::encode_window_update(0, inc, &mut out_buf);
        }

        let initial_bdp_window = local
            .initial_stream_window_size
            .min(local.initial_connection_window_size);
        let bdp = BdpEstimator::new(local.adaptive_window, initial_bdp_window, now);
        let keep_alive = KeepAliveState::new(&local, now);
        let hpack_decoder = Decoder::new(local.header_table_size as usize);

        Self {
            local,
            peer: PeerSettings::default(),
            preface: PrefaceState::Pending,
            hpack_encoder: Encoder::default(),
            hpack_decoder,
            header_block_scratch: Vec::with_capacity(256),
            in_buf: BytesMut::with_capacity(IDLE_BUF_RESET_CAPACITY),
            out_buf,
            bytes_written_out: 0,
            conn_send_window: SendWindow::new(DEFAULT_INITIAL_WINDOW_SIZE),
            conn_recv_window,
            conn_wu_guard: WindowUpdateGuard::new(INITIAL_CONN_WU_ALLOWANCE),
            bdp,
            keep_alive,
            next_stream_id: 1,
            streams: BTreeMap::new(),
            send_schedule: VecDeque::new(),
            pending_headers: None,
            recently_reset: RecentlyResetStreams::default(),
            remote_goaway: None,
            goaway_aborted_processed_stream: false,
            local_goaway_sent: false,
            graceful_shutdown: false,
            terminal: None,
            pending_control_watermarks: VecDeque::new(),
            peer_control_budget: RateBudget::new(
                MAX_PEER_CONTROL_BURST,
                PEER_CONTROL_REFILL_INTERVAL,
                now,
            ),
            tiny_data_budget: RateBudget::new(MAX_TINY_DATA_BURST, TINY_DATA_REFILL_INTERVAL, now),
            unacked_local_settings: 1,
            non_productive_frames: 0,
            productive_byte_remainder: 0,
            events: VecDeque::new(),
            #[cfg(feature = "__fuzz")]
            fuzz_wire_events: Vec::new(),
        }
    }

    pub(crate) fn preface_state(&self) -> PrefaceState {
        self.preface
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn connect_protocol_state(&self) -> PeerConnectProtocolState {
        self.peer.connect_protocol
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn set_next_stream_id_for_test(&mut self, next_stream_id: u32) {
        self.next_stream_id = next_stream_id;
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn conn_send_window_raw(&self) -> i64 {
        self.conn_send_window.available_raw()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn conn_recv_window_remaining(&self) -> u32 {
        self.conn_recv_window.remaining()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn conn_recv_window_unreleased(&self) -> u64 {
        self.conn_recv_window.unreleased()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn stream_send_window_raw(&self, stream_id: u32) -> Option<i64> {
        self.streams
            .get(&stream_id)
            .map(|s| s.send_window.available_raw())
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn stream_recv_window_remaining(&self, stream_id: u32) -> Option<u32> {
        self.streams
            .get(&stream_id)
            .map(|s| s.recv_window.remaining())
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn active_stream_ids(&self) -> Vec<u32> {
        self.streams.keys().copied().collect()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn remote_goaway_last_stream_id(&self) -> Option<u32> {
        self.remote_goaway.as_ref().map(|g| g.last_stream_id)
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn pending_continuation_count(&self) -> usize {
        self.pending_headers
            .as_ref()
            .map_or(0, |p| p.continuation_count)
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn pending_control_responses(&self) -> usize {
        self.pending_control_watermarks.len()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn non_productive_frames(&self) -> usize {
        self.non_productive_frames
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn recently_reset_len(&self) -> usize {
        self.recently_reset.len()
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn peer_max_frame_size(&self) -> u32 {
        self.peer.max_frame_size
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn drain_fuzz_wire_events(&mut self) -> Vec<FuzzPeerWireEvent> {
        std::mem::take(&mut self.fuzz_wire_events)
    }

    #[cfg(feature = "__fuzz")]
    fn record_fuzz_wire_event(&mut self, kind: FuzzPeerWireEventKind) {
        let wire_offset = (self.bytes_written_out as usize).saturating_add(self.out_buf.len());
        self.fuzz_wire_events
            .push(FuzzPeerWireEvent { wire_offset, kind });
    }

    #[cfg(feature = "__fuzz")]
    pub(crate) fn next_stream_id(&self) -> u32 {
        self.next_stream_id
    }

    #[cfg(test)]
    pub(crate) fn wire_buffer_capacities(&self) -> (usize, usize) {
        (self.in_buf.capacity(), self.out_buf.capacity())
    }

    pub(crate) fn is_terminated(&self) -> bool {
        self.terminal.is_some()
    }

    /// True if the connection is still eligible to open new client streams
    /// (ignoring transient `MAX_CONCURRENT_STREAMS` saturation).
    pub(crate) fn is_accepting_streams(&self) -> bool {
        self.terminal.is_none()
            && self.remote_goaway.is_none()
            && !self.graceful_shutdown
            && !self.local_goaway_sent
            && self.next_stream_id <= MAX_STREAM_ID
    }

    /// True if a new stream can be opened immediately without waiting for
    /// `MAX_CONCURRENT_STREAMS` capacity.
    pub(crate) fn has_open_capacity(&self) -> bool {
        self.is_accepting_streams()
            && self.streams.len() < (self.peer.max_concurrent_streams as usize)
    }

    pub(crate) fn is_stream_id_exhausted(&self) -> bool {
        self.next_stream_id > MAX_STREAM_ID
    }

    pub(crate) fn out_buf_data_high_water(&self) -> usize {
        OUT_BUF_DATA_HIGH_WATER.min(self.local.max_send_buf_size)
    }

    /// True when the shared connection receive window has fallen below a
    /// quarter of its target size (for example, while paused streams pin
    /// unread data).
    pub(crate) fn is_conn_recv_window_low(&self) -> bool {
        self.conn_recv_window.is_low()
    }

    /// Current local stream and connection receive window targets (may grow
    /// dynamically under adaptive BDP estimation).
    pub(crate) fn local_recv_window_targets(&self) -> (u32, u32) {
        (
            self.local.initial_stream_window_size,
            self.conn_recv_window.target(),
        )
    }

    /// True if `stream_id` has room for another request body chunk without
    /// buffering ahead of a zero peer flow-control window or a saturated wire
    /// output buffer.
    #[cfg(test)]
    pub(crate) fn can_queue_data(&self, stream_id: u32) -> bool {
        self.send_queue_headroom(stream_id) > 0
    }

    /// Remaining request-body bytes `stream_id` may queue in a single driver
    /// pass before hitting peer flow control, `max_send_buf_size`, or the
    /// wire output high-water mark (`0` means blocked; `>= 1` accepts at least
    /// one chunk when `send_buffered == 0`, matching `can_queue_data`).
    pub(crate) fn send_queue_headroom(&self, stream_id: u32) -> usize {
        let high_water = self.out_buf_data_high_water();
        self.streams.get(&stream_id).map_or(0, |s| {
            if s.local_end_queued || s.local_closed {
                return 0;
            }
            if self.out_buf.len() >= high_water {
                return usize::from(s.send_buffered == 0);
            }
            let cap = s
                .send_window
                .available()
                .min(self.conn_send_window.available())
                .min(self.local.max_send_buf_size);
            if s.send_buffered == 0 {
                cap.max(1)
            } else {
                cap.saturating_sub(s.send_buffered)
            }
        })
    }

    pub(crate) fn is_local_closed(&self, stream_id: u32) -> bool {
        self.streams.get(&stream_id).is_none_or(|s| s.local_closed)
    }

    pub(crate) fn stream_send_buffered(&self, stream_id: u32) -> usize {
        self.streams.get(&stream_id).map_or(0, |s| s.send_buffered)
    }

    pub(crate) fn has_outgoing_bytes(&self) -> bool {
        !self.out_buf.is_empty()
    }

    /// Total wire bytes already handed off to the underlying transport via
    /// [`Self::advance_outgoing`].
    pub(crate) fn bytes_written_out(&self) -> u64 {
        self.bytes_written_out
    }

    /// Monotonic outgoing byte watermark corresponding to the current end of
    /// `out_buf` (flushed once [`Self::bytes_written_out`] reaches this value).
    pub(crate) fn outgoing_watermark(&self) -> u64 {
        self.bytes_written_out
            .saturating_add(self.out_buf.len() as u64)
    }

    /// Reset a stream locally after an upload body error without emitting a
    /// duplicate `Cancelled` event (the driver delivers the isolated body error
    /// directly).
    pub(crate) fn reset_stream_for_upload_error(&mut self, stream_id: u32, now: MonoTime) {
        if self.terminal.is_some() {
            return;
        }
        if let Some(stream) = self.streams.remove(&stream_id) {
            frame::encode_rst_stream(stream_id, Reason::Cancel, &mut self.out_buf);
            self.record_recently_reset(stream_id, &stream, now);
            self.on_stream_removed();
        }
    }

    /// Inspect buffered outgoing wire bytes waiting to be written to the socket.
    pub(crate) fn outgoing_bytes(&self) -> &[u8] {
        &self.out_buf
    }

    /// Advance the outgoing wire buffer after `n` bytes were written to the socket.
    pub(crate) fn advance_outgoing(&mut self, n: usize) {
        let take = n.min(self.out_buf.len());
        if take == self.out_buf.len() {
            // Clearing on full drain keeps `BytesMut`'s base pointer pinned so
            // subsequent writes avoid `reserve_inner` offset reclamation.
            self.out_buf.clear();
        } else {
            self.out_buf.advance(take);
        }
        self.bytes_written_out = self.bytes_written_out.saturating_add(take as u64);
        while let Some(&watermark) = self.pending_control_watermarks.front() {
            if watermark <= self.bytes_written_out {
                self.pending_control_watermarks.pop_front();
            } else {
                break;
            }
        }
        if !self.send_schedule.is_empty() && self.out_buf.len() < self.out_buf_data_high_water() {
            self.flush_outgoing_data();
        }
        if self.out_buf.is_empty() && self.out_buf.capacity() > IDLE_BUF_SHRINK_THRESHOLD {
            self.out_buf = BytesMut::with_capacity(IDLE_BUF_RESET_CAPACITY);
        }
    }

    /// Pop the next protocol event emitted by the state machine.
    pub(crate) fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// Inspect the next pending protocol event without removing it.
    #[inline]
    pub(crate) fn peek_event(&self) -> Option<&ClientEvent> {
        self.events.front()
    }

    /// Pop the next queued event if it is a complete `ResponseData { end_stream: true }`
    /// matching `stream_id`, enabling the transport's single-read inline body fast path.
    pub(crate) fn take_complete_response_data(&mut self, stream_id: u32) -> Option<Bytes> {
        let matches = matches!(
            self.events.front(),
            Some(ClientEvent::ResponseData {
                stream_id: next_id,
                end_stream: true,
                ..
            }) if *next_id == stream_id
        );
        if !matches {
            return None;
        }
        match self.events.pop_front() {
            Some(ClientEvent::ResponseData { data, .. }) => Some(data),
            _ => None,
        }
    }

    /// Earliest timer deadline needed by keep-alive PING logic.
    pub(crate) fn next_deadline(&self) -> Option<MonoTime> {
        if self.terminal.is_some() {
            return None;
        }
        self.keep_alive.next_deadline(!self.streams.is_empty())
    }

    /// Drive keep-alive timers at `now`.
    pub(crate) fn handle_timeout(&mut self, now: MonoTime) {
        if self.terminal.is_some() {
            return;
        }
        self.recently_reset.prune(now);
        match self.keep_alive.poll_timeout(now, !self.streams.is_empty()) {
            Ok(Some(payload)) => {
                frame::encode_ping(false, payload, &mut self.out_buf);
            }
            Ok(None) => {}
            Err(()) => {
                self.fail_connection(ConnectionFault::KeepAliveTimeout);
            }
        }
    }

    /// Open a new client stream, encode its request `HEADERS` (and any
    /// `CONTINUATION` frames), and return its allocated odd stream ID.
    pub(crate) fn open_stream(
        &mut self,
        request: &Request<()>,
        end_stream: bool,
        exact_body_len: Option<u64>,
        now: MonoTime,
    ) -> Result<u32, OpenStreamRejection> {
        if !self.is_accepting_streams() {
            return Err(OpenStreamRejection::AdmissionClosed);
        }
        //= references/rfc/rfc9113.txt#section-5.1.2
        //# Endpoints MUST NOT exceed the limit set by their peer.
        if self.streams.len() >= (self.peer.max_concurrent_streams as usize) {
            return Err(OpenStreamRejection::ConcurrencyLimit);
        }

        let is_connect = request.method() == Method::CONNECT;
        let is_head = request.method() == Method::HEAD;
        let wire_end_stream = !is_connect && end_stream;

        if is_connect
            && request.extensions().get::<Protocol>().is_some()
            && self.peer.connect_protocol != PeerConnectProtocolState::Enabled
        {
            //= references/rfc/rfc8441.txt#section-3
            //# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
            //# client MAY use the Extended CONNECT as defined in this document when
            //# creating new streams.
            return Err(OpenStreamRejection::InvalidRequest(
                AioductError::Unsupported(
                    "HTTP/2 extended CONNECT requires peer SETTINGS_ENABLE_CONNECT_PROTOCOL = 1"
                        .to_owned(),
                ),
            ));
        }

        if wire_end_stream && exact_body_len.is_some_and(|len| len != 0) {
            return Err(OpenStreamRejection::InvalidRequest(
                AioductError::InvalidHeader(
                    "HTTP/2 empty request cannot advertise a non-zero body length".to_owned(),
                ),
            ));
        }
        let body_length = match (exact_body_len, wire_end_stream) {
            (Some(len), _) => OutgoingBodyLength::Exact(len),
            (None, true) => OutgoingBodyLength::EmptyHeadersOnly,
            (None, false) => OutgoingBodyLength::Streaming,
        };

        self.header_block_scratch.clear();
        let expected_send_content_length = encode_request_headers(
            &mut self.hpack_encoder,
            request,
            body_length,
            self.peer.max_header_list_size,
            &mut self.header_block_scratch,
        )
        .map_err(OpenStreamRejection::InvalidRequest)?;

        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);

        frame::encode_headers_block(
            stream_id,
            &self.header_block_scratch,
            wire_end_stream,
            self.peer.max_frame_size as usize,
            &mut self.out_buf,
        );
        if self.header_block_scratch.capacity() > SCRATCH_SHRINK_THRESHOLD {
            self.header_block_scratch = Vec::with_capacity(256);
        }

        let stream = StreamEntry {
            is_head,
            is_connect,
            send_window: SendWindow::new(self.peer.initial_window_size),
            recv_window: RecvWindow::new_stream(
                self.local.initial_stream_window_size,
                self.local.initial_stream_window_size,
            ),
            wu_guard: WindowUpdateGuard::new(INITIAL_STREAM_WU_ALLOWANCE),
            send_queue: VecDeque::new(),
            send_buffered: 0,
            send_trailers: None,
            local_end_queued: wire_end_stream,
            local_closed: wire_end_stream,
            in_send_schedule: false,
            expected_send_content_length,
            sent_body_bytes: 0,
            recv_state: StreamRecvState::AwaitingHeaders,
            expected_content_length: None,
            received_body_bytes: 0,
            response_status: None,
            interim_responses: 0,
        };
        let was_idle = self.streams.is_empty();
        self.streams.insert(stream_id, stream);
        self.keep_alive.on_stream_opened(was_idle, now);
        Ok(stream_id)
    }

    /// Queue outgoing `DATA` bytes (and optional `end_stream`) on an open stream
    /// without immediately framing into `out_buf`. Call [`Self::flush_queued_data`]
    /// after queuing a batch so adjacent small chunks coalesce into a single `DATA` frame.
    ///
    /// Returns `Err(AioductError::InvalidHeader)` if queuing `data` or ending the
    /// stream violates the request's advertised `Content-Length`.
    pub(crate) fn queue_data(
        &mut self,
        stream_id: u32,
        data: Bytes,
        end_stream: bool,
    ) -> Result<(), AioductError> {
        if self.terminal.is_some() {
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if stream.local_end_queued || stream.local_closed {
            return Ok(());
        }
        if let Some(expected) = stream.expected_send_content_length {
            let next_sent = stream
                .sent_body_bytes
                .checked_add(data.len() as u64)
                .ok_or_else(|| {
                    AioductError::InvalidHeader(
                        "HTTP/2 request body length overflowed Content-Length".to_owned(),
                    )
                })?;
            if next_sent > expected {
                return Err(AioductError::InvalidHeader(format!(
                    "HTTP/2 request body length exceeds Content-Length {expected}"
                )));
            }
            if end_stream && next_sent < expected {
                return Err(AioductError::InvalidHeader(format!(
                    "HTTP/2 request body ended after {next_sent} bytes but Content-Length is {expected}"
                )));
            }
            stream.sent_body_bytes = next_sent;
        }
        if !data.is_empty() {
            stream.send_buffered = stream.send_buffered.saturating_add(data.len());
            stream.send_queue.push_back(data);
        }
        if end_stream {
            stream.local_end_queued = true;
        }
        if !stream.in_send_schedule && (!stream.send_queue.is_empty() || stream.local_end_queued) {
            stream.in_send_schedule = true;
            self.send_schedule.push_back(stream_id);
        }
        Ok(())
    }

    /// Frame queued outgoing stream data/trailers into `out_buf` within peer
    /// flow-control windows and `max_frame_size`.
    pub(crate) fn flush_queued_data(&mut self) {
        self.flush_outgoing_data();
    }

    /// Queue outgoing `DATA` bytes (and optional `end_stream`) on an open stream
    /// and immediately frame ready bytes into `out_buf`.
    #[cfg(any(test, feature = "__fuzz", feature = "__bench"))]
    pub(crate) fn send_data(&mut self, stream_id: u32, data: Bytes, end_stream: bool) {
        if self.queue_data(stream_id, data, end_stream).is_ok() {
            self.flush_outgoing_data();
        }
    }

    /// Validate and queue outgoing request trailers (implicitly sets
    /// `END_STREAM`) on an open stream without immediately flushing into
    /// `out_buf`. Call [`Self::flush_queued_data`] after queuing a batch.
    pub(crate) fn queue_trailers(
        &mut self,
        stream_id: u32,
        trailers: HeaderMap,
    ) -> Result<(), AioductError> {
        if self.terminal.is_some() {
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if stream.local_end_queued || stream.local_closed {
            return Ok(());
        }
        if stream.is_connect {
            return Err(AioductError::InvalidHeader(
                "HTTP/2 CONNECT streams do not support trailers".to_owned(),
            ));
        }
        if let Some(expected) = stream.expected_send_content_length
            && stream.sent_body_bytes != expected
        {
            return Err(AioductError::InvalidHeader(format!(
                "HTTP/2 request body ended on trailers after {} bytes but Content-Length is {expected}",
                stream.sent_body_bytes
            )));
        }
        // Validate trailers before accepting them into the queue.
        validate_request_trailers(&trailers, self.peer.max_header_list_size)?;
        stream.send_trailers = Some(trailers);
        stream.local_end_queued = true;
        if !stream.in_send_schedule {
            stream.in_send_schedule = true;
            self.send_schedule.push_back(stream_id);
        }
        Ok(())
    }

    /// Queue outgoing request trailers (implicitly sets `END_STREAM`) on an
    /// open stream and immediately flush ready bytes into `out_buf`.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn send_trailers(
        &mut self,
        stream_id: u32,
        trailers: HeaderMap,
    ) -> Result<(), AioductError> {
        self.queue_trailers(stream_id, trailers)?;
        self.flush_outgoing_data();
        Ok(())
    }

    /// Locally cancel/reset a stream (sending `RST_STREAM(reason)` and tracking
    /// the stream ID in the late-frame tolerance window).
    pub(crate) fn reset_stream(&mut self, stream_id: u32, reason: Reason, now: MonoTime) {
        if self.terminal.is_some() {
            return;
        }
        if let Some(stream) = self.streams.remove(&stream_id) {
            frame::encode_rst_stream(stream_id, reason, &mut self.out_buf);
            self.record_recently_reset(stream_id, &stream, now);
            self.events.push_back(ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::Cancelled,
            });
            self.on_stream_removed();
        }
    }

    /// Release stream-level receive capacity for `stream_id` without yet
    /// updating `conn_recv_window`, allowing callers processing a batch of
    /// stream releases to emit at most one connection `WINDOW_UPDATE(0)` via
    /// [`Self::finish_recv_capacity_batch`].
    pub(crate) fn release_stream_recv_capacity_only(&mut self, stream_id: u32, bytes: u32) {
        if bytes == 0 || self.terminal.is_some() {
            return;
        }
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && stream.recv_state != StreamRecvState::Closed
            && let Some(inc) = stream.recv_window.release(bytes)
        {
            frame::encode_window_update(stream_id, inc, &mut self.out_buf);
        }
    }

    /// Release accumulated connection-level receive capacity for a batch of
    /// stream releases, emitting at most one connection `WINDOW_UPDATE(0)` and
    /// advancing BDP estimation once for the application-consumed portion.
    pub(crate) fn finish_recv_capacity_batch(
        &mut self,
        total_bytes: u32,
        consumed_bytes: u32,
        now: MonoTime,
    ) {
        if total_bytes == 0 || self.terminal.is_some() {
            return;
        }
        if let Some(inc) = self.conn_recv_window.release(total_bytes) {
            frame::encode_window_update(0, inc, &mut self.out_buf);
        }
        if consumed_bytes > 0
            && let Some(bdp_ping) = self.bdp.record_data(consumed_bytes as usize, now)
        {
            frame::encode_ping(false, bdp_ping, &mut self.out_buf);
        }
    }

    /// Release application-consumed response `DATA` bytes for connection and
    /// stream receive flow control (emitting `WINDOW_UPDATE` frames when
    /// thresholds are met) and advance BDP estimation from real consumption
    /// rather than wire arrival.
    #[cfg(any(test, feature = "__fuzz", feature = "__bench"))]
    pub(crate) fn release_recv_capacity(&mut self, stream_id: u32, bytes: u32, now: MonoTime) {
        if bytes == 0 || self.terminal.is_some() {
            return;
        }
        self.release_stream_recv_capacity_only(stream_id, bytes);
        self.finish_recv_capacity_batch(bytes, bytes, now);
    }

    /// Release discarded `DATA` or padding bytes (such as padding or unread
    /// chunks from a dropped body) without driving BDP window growth.
    pub(crate) fn release_discarded_recv_capacity(&mut self, stream_id: u32, bytes: u32) {
        if bytes == 0 || self.terminal.is_some() {
            return;
        }
        if let Some(inc) = self.conn_recv_window.release(bytes) {
            frame::encode_window_update(0, inc, &mut self.out_buf);
        }
        self.release_stream_recv_capacity_only(stream_id, bytes);
    }

    /// Stop accepting new streams and close gracefully once all active streams finish.
    pub(crate) fn begin_graceful_shutdown(&mut self) {
        self.graceful_shutdown = true;
        self.maybe_finish_graceful_shutdown();
    }

    /// Feed raw bytes read from the transport at `now` into the protocol engine.
    pub(crate) fn feed_bytes(&mut self, mut bytes: &[u8], now: MonoTime) {
        if self.terminal.is_some() || bytes.is_empty() {
            return;
        }
        self.keep_alive.record_read(now);
        // When `in_buf` holds a trailing partial frame from a previous read,
        // complete ONLY that single split frame rather than copying the entire
        // incoming 68 KiB read into `in_buf` (avoids a full extra copy across
        // multi-read downloads while keeping `in_buf` small and uniquely owned).
        if !self.in_buf.is_empty() {
            let mut in_buf = mem::take(&mut self.in_buf);
            if in_buf.len() < FRAME_HEADER_LEN {
                let take = (FRAME_HEADER_LEN - in_buf.len()).min(bytes.len());
                in_buf.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if in_buf.len() < FRAME_HEADER_LEN {
                    self.in_buf = in_buf;
                    return;
                }
            }
            let header = parse_frame_header(&in_buf);
            if !self.validate_incoming_header(header, now) {
                self.in_buf = in_buf;
                self.flush_outgoing_data();
                self.maybe_finish_graceful_shutdown();
                return;
            }
            let total_len = FRAME_HEADER_LEN + header.length as usize;
            let need = total_len.saturating_sub(in_buf.len());
            if bytes.len() < need {
                in_buf.extend_from_slice(bytes);
                self.in_buf = in_buf;
                return;
            }

            let part2 = &bytes[..need];
            bytes = &bytes[need..];

            if header.frame_type == TYPE_DATA
                && (header.flags & FLAG_PADDED) == 0
                && header.stream_id != 0
            {
                // Unpadded split `DATA` frame: assemble directly from
                // `&in_buf[9..]` + `part2` (plus any immediately following
                // same-stream `DATA` frames in `bytes`) into a single
                // `BytesMut`, avoiding copying `part2` into `in_buf` first.
                let end_stream = (header.flags & FLAG_END_STREAM) != 0;
                let stream_id = header.stream_id;
                let part1 = &in_buf[FRAME_HEADER_LEN..];
                let payload_len = header.length as usize;
                let preview = if !end_stream
                    && bytes.len() >= FRAME_HEADER_LEN
                    && bytes[3] == TYPE_DATA
                    && self.streams.contains_key(&stream_id)
                {
                    self.peek_same_stream_data_run(bytes, stream_id)
                } else {
                    DataRunPreview::default()
                };
                if let DataAccountingOutcome::Deliver { fully_closed } = self.account_incoming_data(
                    stream_id,
                    end_stream,
                    header.length,
                    payload_len,
                    now,
                ) {
                    if preview.frames > 0 {
                        let mut coalesced =
                            BytesMut::with_capacity(payload_len + preview.payload_bytes);
                        coalesced.extend_from_slice(part1);
                        coalesced.extend_from_slice(part2);
                        let run = self.consume_coalesced_data_run(
                            bytes,
                            stream_id,
                            preview.frames,
                            &mut coalesced,
                            now,
                        );
                        bytes = &bytes[run.consumed..];
                        if !run.ended && !coalesced.is_empty() {
                            self.events.push_back(ClientEvent::ResponseData {
                                stream_id,
                                data: coalesced.freeze(),
                                end_stream: false,
                            });
                        }
                    } else {
                        let data = if payload_len == 0 {
                            Bytes::new()
                        } else {
                            let mut buf = BytesMut::with_capacity(payload_len);
                            buf.extend_from_slice(part1);
                            buf.extend_from_slice(part2);
                            buf.freeze()
                        };
                        self.emit_data_event(stream_id, data, end_stream, fully_closed);
                    }
                }
                in_buf.clear();
            } else {
                in_buf.extend_from_slice(part2);
                let _ = self.process_borrowed_slice(&in_buf, now);
                in_buf.clear();
            }

            if in_buf.capacity() > IDLE_BUF_SHRINK_THRESHOLD {
                in_buf = BytesMut::with_capacity(IDLE_BUF_RESET_CAPACITY);
            }
            self.in_buf = in_buf;
            if self.terminal.is_some() || bytes.is_empty() {
                self.flush_outgoing_data();
                self.maybe_finish_graceful_shutdown();
                return;
            }
        }

        // `self.in_buf` is now guaranteed empty: parse all remaining complete
        // frames directly from `bytes` and buffer only a trailing partial frame.
        let consumed = self.process_borrowed_slice(bytes, now);
        if consumed < bytes.len() && self.terminal.is_none() {
            self.in_buf.extend_from_slice(&bytes[consumed..]);
        }
        self.flush_outgoing_data();
        self.maybe_finish_graceful_shutdown();
    }

    /// Notify the protocol engine that the peer closed its write side (EOF) at `now`.
    pub(crate) fn feed_eof(&mut self, now: MonoTime) {
        if self.terminal.is_some() {
            return;
        }
        // RFC 9113 §6.5: EOF mid-SETTINGS preface is a protocol error, whereas
        // EOF before any preface byte arrived is an ordinary transport close.
        if self.preface == PrefaceState::Pending && !self.in_buf.is_empty() {
            let msg = "peer closed connection mid-SETTINGS preface";
            self.preface = PrefaceState::Invalid {
                reason: Reason::ProtocolError,
                observed_at: now,
                message: msg,
            };
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: msg,
            });
            return;
        }
        if self.pending_headers.is_some() {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "peer closed connection mid-HEADERS/CONTINUATION block",
            });
            return;
        }
        if !self.in_buf.is_empty() {
            self.terminate_with_fault(ConnectionFault::PeerEof);
            return;
        }
        if let Some(goaway) = self.remote_goaway.clone() {
            self.terminate_for_remote_goaway(goaway);
            return;
        }
        if self.streams.is_empty()
            && (self.graceful_shutdown || matches!(self.preface, PrefaceState::Valid { .. }))
        {
            self.terminate_clean();
        } else {
            self.terminate_with_fault(ConnectionFault::PeerEof);
        }
    }

    fn validate_incoming_header(&mut self, header: FrameHeader, now: MonoTime) -> bool {
        // Early validation of the server's mandatory initial SETTINGS preface
        // (RFC 9113 §3.4 & §6.5) before checking generic frame limits so
        // non-HTTP/2 bytes (such as `HTTP/1.1 ...`, whose first 3 bytes look
        // like a huge length) fail with PROTOCOL_ERROR rather than FRAME_SIZE_ERROR.
        if self.preface == PrefaceState::Pending
            && let Err((reason, msg)) = validate_preface_header(header, self.local.max_frame_size)
        {
            self.preface = PrefaceState::Invalid {
                reason,
                observed_at: now,
                message: msg,
            };
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason,
                message: msg,
            });
            return false;
        }

        // Enforce local SETTINGS_MAX_FRAME_SIZE before waiting for the payload.
        //= references/rfc/rfc9113.txt#section-4.2
        //# An endpoint MUST send an error code of FRAME_SIZE_ERROR if a frame
        //# exceeds the size defined in SETTINGS_MAX_FRAME_SIZE, exceeds any
        //# limit defined for the frame type, or is too small to contain
        //# mandatory frame data.
        if header.length > self.local.max_frame_size {
            let msg = "incoming frame exceeds local SETTINGS_MAX_FRAME_SIZE";
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::FrameSizeError,
                message: msg,
            });
            return false;
        }

        // Enforce CONTINUATION frame continuity (RFC 9113 §6.10) before
        // accepting any other frame type or stream ID.
        //= references/rfc/rfc9113.txt#section-6.10
        //# If the END_HEADERS flag is not set, this frame MUST be followed by
        //# another CONTINUATION frame.  A receiver MUST treat the receipt of
        //# any other type of frame or a frame on a different stream as a
        //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
        if let Some(pending) = &self.pending_headers
            && (header.frame_type != TYPE_CONTINUATION || header.stream_id != pending.stream_id)
        {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "expected CONTINUATION frame for open header block",
            });
            return false;
        }
        true
    }

    /// Handle a frame-level rejection; returns `true` if parsing may continue.
    fn handle_frame_rejection(&mut self, rejection: FrameRejection, now: MonoTime) -> bool {
        match rejection {
            FrameRejection::Connection { reason, message } => {
                if self.preface == PrefaceState::Pending {
                    self.preface = PrefaceState::Invalid {
                        reason,
                        observed_at: now,
                        message,
                    };
                }
                self.fail_connection(ConnectionFault::LocalProtocol { reason, message });
                false
            }
            FrameRejection::Stream {
                stream_id,
                reason,
                message,
            } => {
                // RFC 9113 §§5.1, 6.4: never send RST_STREAM for an idle or
                // already-closed stream. Idle-stream errors escalate to a
                // connection error; closed-stream rejections are charged
                // against the connection flood guard without writing wire bytes.
                if self.is_idle_stream(stream_id) {
                    self.fail_connection(ConnectionFault::LocalProtocol { reason, message });
                    false
                } else if self.streams.contains_key(&stream_id) {
                    self.fail_stream_with_rst(
                        stream_id,
                        reason,
                        message,
                        RemoteStreamState::Open,
                        now,
                    );
                    true
                } else {
                    self.charge_non_productive_frame("peer flooded malformed closed-stream frames")
                }
            }
        }
    }

    fn dispatch_borrowed_frame(
        &mut self,
        header: FrameHeader,
        payload: &[u8],
        now: MonoTime,
    ) -> Option<FrameRejection> {
        match frame::decode_borrowed_frame(header, payload) {
            Ok(frame) => {
                self.handle_borrowed_frame(frame, now);
                None
            }
            Err(err) => Some(err),
        }
    }

    fn emit_data_event(
        &mut self,
        stream_id: u32,
        data: Bytes,
        end_stream: bool,
        fully_closed: bool,
    ) {
        self.events.push_back(ClientEvent::ResponseData {
            stream_id,
            data,
            end_stream,
        });
        if end_stream {
            self.events
                .push_back(ClientEvent::StreamEnded { stream_id });
        }
        if fully_closed {
            self.streams.remove(&stream_id);
            self.on_stream_removed();
        }
    }

    /// Count how many unpadded payload bytes exist across a contiguous run of
    /// complete `TYPE_DATA` frames for `target_stream_id` starting at `cursor`,
    /// stopping after `END_STREAM` or at any non-matching/oversized/malformed frame.
    fn peek_same_stream_data_run(&self, cursor: &[u8], target_stream_id: u32) -> DataRunPreview {
        let mut rest = cursor;
        let mut frames = 0usize;
        let mut payload_bytes = 0usize;
        while rest.len() >= FRAME_HEADER_LEN {
            let h = parse_frame_header(rest);
            if h.frame_type != TYPE_DATA
                || h.stream_id != target_stream_id
                || h.length > self.local.max_frame_size
            {
                break;
            }
            let total_len = FRAME_HEADER_LEN + h.length as usize;
            if rest.len() < total_len {
                break;
            }
            let payload = &rest[FRAME_HEADER_LEN..total_len];
            let Ok(data_slice) = frame::decode_data_payload_slice(h, payload) else {
                break;
            };
            frames += 1;
            payload_bytes = payload_bytes.saturating_add(data_slice.len());
            rest = &rest[total_len..];
            if (h.flags & FLAG_END_STREAM) != 0 {
                break;
            }
        }
        DataRunPreview {
            frames,
            payload_bytes,
        }
    }

    /// Consume `run_frames` contiguous same-stream `DATA` frames from `bytes`
    /// into `coalesced`, running every per-frame RFC check identically.
    ///
    /// Precondition: `peek_same_stream_data_run` already verified that each of
    /// the `run_frames` frames is a complete `TYPE_DATA` frame for `stream_id`
    /// within `self.local.max_frame_size` whose padding decodes cleanly.
    fn consume_coalesced_data_run(
        &mut self,
        bytes: &[u8],
        stream_id: u32,
        run_frames: usize,
        coalesced: &mut BytesMut,
        now: MonoTime,
    ) -> CoalescedDataRun {
        let mut cursor = bytes;
        let mut ended = false;
        for _ in 0..run_frames {
            let h = parse_frame_header(cursor);
            debug_assert_eq!(h.frame_type, TYPE_DATA);
            debug_assert_eq!(h.stream_id, stream_id);
            debug_assert!(h.length <= self.local.max_frame_size);
            let frame_len = FRAME_HEADER_LEN + h.length as usize;
            let payload = &cursor[FRAME_HEADER_LEN..frame_len];
            cursor = &cursor[frame_len..];
            let Ok(data_slice) = frame::decode_data_payload_slice(h, payload) else {
                break;
            };
            let end_stream = (h.flags & FLAG_END_STREAM) != 0;
            let events_before = self.events.len();
            match self.account_incoming_data(stream_id, end_stream, h.length, data_slice.len(), now)
            {
                DataAccountingOutcome::Deliver { fully_closed } => {
                    coalesced.extend_from_slice(data_slice);
                    if end_stream {
                        ended = true;
                        self.emit_data_event(
                            stream_id,
                            coalesced.split().freeze(),
                            true,
                            fully_closed,
                        );
                        break;
                    }
                }
                DataAccountingOutcome::SuppressedOrFailed => {
                    if self.events.len() > events_before && !coalesced.is_empty() {
                        self.events.insert(
                            events_before,
                            ClientEvent::ResponseData {
                                stream_id,
                                data: coalesced.split().freeze(),
                                end_stream: false,
                            },
                        );
                    }
                    if self.terminal.is_some() || !self.streams.contains_key(&stream_id) {
                        break;
                    }
                }
            }
        }
        CoalescedDataRun {
            consumed: bytes.len() - cursor.len(),
            ended,
        }
    }

    /// Parse complete frames directly from a borrowed wire slice, coalescing
    /// contiguous same-stream `DATA` bursts into a single exact-sized `Bytes`
    /// allocation while running every per-frame RFC check identically.
    ///
    /// Returns the number of bytes consumed from `bytes`.
    fn process_borrowed_slice(&mut self, bytes: &[u8], now: MonoTime) -> usize {
        let mut cursor = bytes;
        while self.terminal.is_none() && cursor.len() >= FRAME_HEADER_LEN {
            let header = parse_frame_header(cursor);
            if !self.validate_incoming_header(header, now) {
                break;
            }
            let total_len = FRAME_HEADER_LEN + header.length as usize;
            if cursor.len() < total_len {
                break;
            }

            if header.frame_type == TYPE_DATA {
                // Fast check for a multi-frame contiguous same-stream `DATA`
                // burst (e.g. 64 KiB / 1 MiB downloads) without extra work on
                // single-frame responses (`get_small`, `post_4k`).
                let may_coalesce = (header.flags & FLAG_END_STREAM) == 0
                    && header.stream_id != 0
                    && cursor.len() >= total_len + FRAME_HEADER_LEN
                    && cursor[total_len + 3] == TYPE_DATA
                    && self.streams.contains_key(&header.stream_id);
                if may_coalesce {
                    let preview = self.peek_same_stream_data_run(cursor, header.stream_id);
                    if preview.frames >= 2 && preview.payload_bytes > 0 {
                        let stream_id = header.stream_id;
                        let mut coalesced = BytesMut::with_capacity(preview.payload_bytes);
                        let run = self.consume_coalesced_data_run(
                            cursor,
                            stream_id,
                            preview.frames,
                            &mut coalesced,
                            now,
                        );
                        cursor = &cursor[run.consumed..];
                        if !run.ended && !coalesced.is_empty() {
                            self.events.push_back(ClientEvent::ResponseData {
                                stream_id,
                                data: coalesced.freeze(),
                                end_stream: false,
                            });
                        }
                        continue;
                    }
                }

                let payload = &cursor[FRAME_HEADER_LEN..total_len];
                cursor = &cursor[total_len..];
                let data_slice = match frame::decode_data_payload_slice(header, payload) {
                    Ok(slice) => slice,
                    Err(rej) => {
                        if !self.handle_frame_rejection(rej, now) {
                            break;
                        }
                        continue;
                    }
                };
                let end_stream = (header.flags & FLAG_END_STREAM) != 0;
                if let DataAccountingOutcome::Deliver { fully_closed } = self.account_incoming_data(
                    header.stream_id,
                    end_stream,
                    header.length,
                    data_slice.len(),
                    now,
                ) {
                    let data = if data_slice.is_empty() {
                        Bytes::new()
                    } else {
                        Bytes::copy_from_slice(data_slice)
                    };
                    self.emit_data_event(header.stream_id, data, end_stream, fully_closed);
                }
                continue;
            }

            let payload = &cursor[FRAME_HEADER_LEN..total_len];
            let rejection = self.dispatch_borrowed_frame(header, payload, now);
            cursor = &cursor[total_len..];
            if let Some(rejection) = rejection
                && !self.handle_frame_rejection(rejection, now)
            {
                break;
            }
        }
        bytes.len() - cursor.len()
    }

    fn handle_borrowed_frame(&mut self, frame: BorrowedFrame<'_>, now: MonoTime) {
        match frame {
            BorrowedFrame::Priority { .. } | BorrowedFrame::Unknown { .. } => {
                let _ = self
                    .charge_non_productive_frame("peer flooded ignored PRIORITY or unknown frames");
            }
            BorrowedFrame::Settings { ack, raw_entries } => {
                self.handle_settings(ack, raw_entries, now);
            }
            BorrowedFrame::Headers {
                stream_id,
                end_stream,
                end_headers,
                fragment,
            } => self.handle_headers(stream_id, end_stream, end_headers, fragment, now),
            BorrowedFrame::Continuation {
                stream_id,
                end_headers,
                fragment,
            } => self.handle_continuation(stream_id, end_headers, fragment, now),
            BorrowedFrame::RstStream {
                stream_id,
                error_code,
            } => self.handle_rst_stream(stream_id, error_code, now),
            BorrowedFrame::Ping { ack, payload } => self.handle_ping(ack, payload, now),
            BorrowedFrame::GoAway {
                last_stream_id,
                error_code,
                debug_data,
            } => self.handle_goaway(
                last_stream_id,
                error_code,
                Bytes::copy_from_slice(debug_data),
                now,
            ),
            BorrowedFrame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment, now),
        }
    }

    fn handle_settings(
        &mut self,
        ack: bool,
        raw_entries: &[[u8; SETTING_ENTRY_LEN]],
        now: MonoTime,
    ) {
        if ack {
            if self.unacked_local_settings > 0 {
                self.unacked_local_settings -= 1;
            } else {
                let _ = self
                    .charge_non_productive_frame("peer flooded unsolicited SETTINGS ACK frames");
            }
            return;
        }
        if raw_entries.len() > MAX_SETTINGS_ENTRIES_PER_FRAME {
            let msg = "SETTINGS frame exceeded maximum entry count";
            if self.preface == PrefaceState::Pending {
                self.preface = PrefaceState::Invalid {
                    reason: Reason::EnhanceYourCalm,
                    observed_at: now,
                    message: msg,
                };
            }
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: msg,
            });
            return;
        }
        if self.preface != PrefaceState::Pending {
            if !self.peer_control_budget.consume(now) {
                self.fail_connection(ConnectionFault::LocalProtocol {
                    reason: Reason::EnhanceYourCalm,
                    message: "peer flooded SETTINGS frames",
                });
                return;
            }
            if raw_entries.is_empty()
                && !self.charge_non_productive_frame("peer flooded empty SETTINGS frames")
            {
                return;
            }
        }
        let prev_connect = self.peer.connect_protocol;
        let entries = raw_entries.iter().map(|chunk| {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            (id, value)
        });
        let diff = match self.peer.apply_remote_settings_iter(entries) {
            Ok(diff) => diff,
            Err((reason, message)) => {
                if self.peer.connect_protocol != prev_connect {
                    self.events.push_back(ClientEvent::ConnectProtocolChanged(
                        self.peer.connect_protocol,
                    ));
                }
                if self.preface == PrefaceState::Pending {
                    self.preface = PrefaceState::Invalid {
                        reason,
                        observed_at: now,
                        message,
                    };
                }
                self.fail_connection(ConnectionFault::LocalProtocol { reason, message });
                return;
            }
        };

        // Update HPACK encoder dynamic table limit, applying the minimum
        // intermediate size first when multiple SETTINGS_HEADER_TABLE_SIZE
        // entries appeared in a single SETTINGS frame (RFC 7541 §4.2).
        if let Some(min_size) = diff.min_header_table_size {
            self.hpack_encoder.update_max_table_size(min_size as usize);
        }
        if let Some(table_size) = diff.header_table_size
            && Some(table_size) != diff.min_header_table_size
        {
            self.hpack_encoder
                .update_max_table_size(table_size as usize);
        }

        // Validate and apply SETTINGS_INITIAL_WINDOW_SIZE delta to every active
        // stream atomically (RFC 9113 §6.5 & §6.9.2), checking the maximum
        // intermediate delta first to catch duplicate-setting overflows.
        if diff.max_initial_window_delta > 0 || diff.initial_window_delta != 0 {
            let check_delta = diff.max_initial_window_delta.max(diff.initial_window_delta);
            if self.streams.values().any(|stream| {
                !stream.local_closed
                    && !stream
                        .send_window
                        .can_apply_initial_window_delta(check_delta)
            }) {
                let msg = "SETTINGS_INITIAL_WINDOW_SIZE delta overflowed stream send window";
                if self.preface == PrefaceState::Pending {
                    self.preface = PrefaceState::Invalid {
                        reason: Reason::FlowControlError,
                        observed_at: now,
                        message: msg,
                    };
                }
                self.fail_connection(ConnectionFault::LocalProtocol {
                    reason: Reason::FlowControlError,
                    message: msg,
                });
                return;
            }
            if diff.initial_window_delta != 0 {
                for stream in self.streams.values_mut() {
                    if !stream.local_closed {
                        let _ = stream
                            .send_window
                            .apply_initial_window_delta(diff.initial_window_delta);
                    }
                }
            }
        }

        #[cfg(feature = "__fuzz")]
        {
            self.record_fuzz_wire_event(FuzzPeerWireEventKind::MaxFrameSize(
                self.peer.max_frame_size,
            ));
            self.record_fuzz_wire_event(FuzzPeerWireEventKind::HeaderTableSize(
                self.peer.header_table_size as usize,
            ));
            self.record_fuzz_wire_event(FuzzPeerWireEventKind::InitialWindowSize(
                self.peer.initial_window_size,
            ));
        }

        // Enqueue SETTINGS ACK (guard against SETTINGS floods).
        if !self.charge_control_response() {
            return;
        }
        //= references/rfc/rfc9113.txt#section-6.5.3
        //# Once all values have been processed, the
        //# recipient MUST immediately emit a SETTINGS frame with the ACK flag
        //# set.
        frame::encode_settings_ack(&mut self.out_buf);
        self.record_control_response_watermark();

        if self.peer.connect_protocol != prev_connect {
            self.events.push_back(ClientEvent::ConnectProtocolChanged(
                self.peer.connect_protocol,
            ));
        }

        if self.preface == PrefaceState::Pending {
            self.preface = PrefaceState::Valid { observed_at: now };
            self.events
                .push_back(ClientEvent::PrefaceConfirmed { observed_at: now });
        }

        if diff.max_streams_changed && self.has_open_capacity() {
            self.events.push_back(ClientEvent::OpenCapacityAvailable);
        }
        if diff.initial_window_delta > 0 && self.conn_send_window.available() > 0 {
            self.schedule_all_blocked_streams();
        }
    }

    fn account_incoming_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        flow_controlled_len: u32,
        payload_len: usize,
        now: MonoTime,
    ) -> DataAccountingOutcome {
        // RFC 9113 §6.9.1: connection flow control applies to EVERY DATA frame,
        // even for closed or locally-reset streams.
        //= references/rfc/rfc9113.txt#section-6.9
        //# A receiver that receives a flow-controlled frame MUST always account
        //# for its contribution against the connection flow-control window,
        //# unless the receiver treats this as a connection error
        //# (Section 5.4.1).  This is necessary even if the frame is in error.
        let conn_window_unconstrained =
            self.conn_recv_window.remaining() >= TINY_DATA_PAYLOAD_THRESHOLD as u32;
        if self
            .conn_recv_window
            .record_received(flow_controlled_len)
            .is_err()
        {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::FlowControlError,
                message: "peer exceeded connection receive flow-control window",
            });
            return DataAccountingOutcome::SuppressedOrFailed;
        }

        enum StreamDataOutcome {
            EmptyContinue,
            Deliver {
                fully_closed: bool,
                is_tunnel: bool,
                window_unconstrained: bool,
            },
            Reset {
                reason: Reason,
                message: &'static str,
            },
        }

        // Single `BTreeMap` lookup for the active-stream fast path: check
        // idle/closed/recently-reset only on miss, and perform validation,
        // state transition, and padding accounting under one mutable borrow.
        let padding_bytes = flow_controlled_len.saturating_sub(payload_len as u32);
        let is_empty_non_end = payload_len == 0 && !end_stream;

        let stream_outcome = if let Some(stream) = self.streams.get_mut(&stream_id) {
            let stream_window_unconstrained =
                stream.recv_window.remaining() >= TINY_DATA_PAYLOAD_THRESHOLD as u32;
            let is_tunnel = stream.recv_state == StreamRecvState::TunnelActive;
            // RFC 9113 §5.1: validate stream receive state before checking the
            // stream flow-control window so post-END_STREAM DATA always reports
            // STREAM_CLOSED rather than FLOW_CONTROL_ERROR.
            if stream.recv_state == StreamRecvState::AwaitingHeaders {
                StreamDataOutcome::Reset {
                    reason: Reason::ProtocolError,
                    message: "DATA frame received before response HEADERS",
                }
            } else if stream.recv_state == StreamRecvState::Closed {
                StreamDataOutcome::Reset {
                    reason: Reason::StreamClosed,
                    message: "DATA frame received after remote END_STREAM",
                }
            } else if stream
                .recv_window
                .record_received(flow_controlled_len)
                .is_err()
            {
                StreamDataOutcome::Reset {
                    reason: Reason::FlowControlError,
                    message: "peer exceeded stream receive flow-control window",
                }
            } else if stream.is_head && payload_len != 0 {
                StreamDataOutcome::Reset {
                    reason: Reason::ProtocolError,
                    message: "non-empty DATA frame received on HEAD response",
                }
            } else if !is_tunnel
                && matches!(
                    stream.response_status,
                    Some(
                        StatusCode::NO_CONTENT
                            | StatusCode::RESET_CONTENT
                            | StatusCode::NOT_MODIFIED
                    )
                )
                && payload_len != 0
            {
                StreamDataOutcome::Reset {
                    reason: Reason::ProtocolError,
                    message: "non-empty DATA frame received on 204/205/304 response",
                }
            } else {
                stream.received_body_bytes = stream
                    .received_body_bytes
                    .saturating_add(payload_len as u64);
                let cl_err = if let Some(expected) = stream.expected_content_length {
                    //= references/rfc/rfc9113.txt#section-8.1.1
                    //# A request or response is also malformed
                    //# if the value of a content-length header field does not equal the sum
                    //# of the DATA frame payload lengths that form the content, unless the
                    //# message is defined as having no content.
                    if stream.received_body_bytes > expected {
                        Some((
                            Reason::ProtocolError,
                            "DATA exceeds response Content-Length",
                        ))
                    } else if end_stream && stream.received_body_bytes < expected {
                        Some((
                            Reason::ProtocolError,
                            "response ended before advertised Content-Length",
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some((reason, message)) = cl_err {
                    StreamDataOutcome::Reset { reason, message }
                } else if is_empty_non_end {
                    StreamDataOutcome::EmptyContinue
                } else {
                    if end_stream {
                        stream.recv_state = StreamRecvState::Closed;
                    }
                    let fully_closed = stream.is_fully_closed();
                    StreamDataOutcome::Deliver {
                        fully_closed,
                        is_tunnel,
                        window_unconstrained: conn_window_unconstrained
                            && stream_window_unconstrained,
                    }
                }
            }
        } else {
            if self.is_idle_stream(stream_id) {
                self.fail_connection(ConnectionFault::LocalProtocol {
                    reason: Reason::ProtocolError,
                    message: "DATA frame received for idle stream",
                });
            } else {
                match self.recently_reset.consume_data(
                    stream_id,
                    flow_controlled_len,
                    end_stream,
                    now,
                ) {
                    ResetStreamDisposition::Tolerated => {
                        if is_empty_non_end
                            && !self.charge_non_productive_frame("peer flooded empty DATA frames")
                        {
                            return DataAccountingOutcome::SuppressedOrFailed;
                        }
                        // Release connection window only when the connection
                        // survives, avoiding a spurious WINDOW_UPDATE(0) ahead
                        // of GOAWAY on protocol/flood termination.
                        if let Some(inc) = self.conn_recv_window.release(flow_controlled_len) {
                            frame::encode_window_update(0, inc, &mut self.out_buf);
                        }
                    }
                    ResetStreamDisposition::Flooded => {
                        self.fail_connection(ConnectionFault::LocalProtocol {
                            reason: Reason::EnhanceYourCalm,
                            message: "peer flooded late DATA on locally reset stream",
                        });
                    }
                    ResetStreamDisposition::NotFound => {
                        self.fail_connection(ConnectionFault::LocalProtocol {
                            reason: Reason::StreamClosed,
                            message: "DATA frame received for closed stream",
                        });
                    }
                }
            }
            return DataAccountingOutcome::SuppressedOrFailed;
        };

        let (fully_closed, is_tunnel, window_unconstrained) = match stream_outcome {
            StreamDataOutcome::Reset { reason, message } => {
                self.fail_stream_with_rst(
                    stream_id,
                    reason,
                    message,
                    RemoteStreamState::from_end_stream(end_stream),
                    now,
                );
                if self.terminal.is_none()
                    && let Some(inc) = self.conn_recv_window.release(flow_controlled_len)
                {
                    frame::encode_window_update(0, inc, &mut self.out_buf);
                }
                return DataAccountingOutcome::SuppressedOrFailed;
            }
            StreamDataOutcome::EmptyContinue => {
                if !self.charge_non_productive_frame("peer flooded empty DATA frames") {
                    return DataAccountingOutcome::SuppressedOrFailed;
                }
                if padding_bytes > 0 {
                    self.release_discarded_recv_capacity(stream_id, padding_bytes);
                }
                return DataAccountingOutcome::SuppressedOrFailed;
            }
            StreamDataOutcome::Deliver {
                fully_closed,
                is_tunnel,
                window_unconstrained,
            } => (fully_closed, is_tunnel, window_unconstrained),
        };

        if !is_tunnel
            && !end_stream
            && payload_len != 0
            && payload_len < TINY_DATA_PAYLOAD_THRESHOLD
            && window_unconstrained
            && !self.tiny_data_budget.consume(now)
        {
            if !self.charge_non_productive_frame("peer flooded tiny DATA frames") {
                return DataAccountingOutcome::SuppressedOrFailed;
            }
        } else {
            self.credit_productive_bytes(payload_len);
            if end_stream {
                self.credit_productive_work(1);
            }
        }

        if padding_bytes > 0 {
            self.release_discarded_recv_capacity(stream_id, padding_bytes);
        } else if let Some(inc) = self.conn_recv_window.flush_if_low() {
            frame::encode_window_update(0, inc, &mut self.out_buf);
        }

        DataAccountingOutcome::Deliver { fully_closed }
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        fragment: &[u8],
        now: MonoTime,
    ) {
        //= references/rfc/rfc9113.txt#section-5.1
        //# Receiving any frame other than HEADERS or PRIORITY on a stream in
        //# this state MUST be treated as a connection error (Section 5.4.1)
        //# of type PROTOCOL_ERROR.  If this stream is initiated by the
        //# server, as described in Section 5.1.1, then receiving a HEADERS
        //# frame MUST also be treated as a connection error (Section 5.4.1)
        //# of type PROTOCOL_ERROR.
        if self.is_idle_stream(stream_id) {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "HEADERS frame received on idle or server-initiated stream",
            });
            return;
        }

        let max_raw = self.max_raw_header_block_bytes();
        if fragment.len() > max_raw {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: "header block exceeded safety size ceiling",
            });
            return;
        }

        if end_headers {
            self.finish_header_block(stream_id, end_stream, fragment, now);
        } else {
            let mut buf = BytesMut::with_capacity(fragment.len().saturating_mul(2));
            buf.extend_from_slice(fragment);
            self.pending_headers = Some(PendingHeaders {
                stream_id,
                end_stream,
                continuation_count: 0,
                buf,
            });
        }
    }

    fn handle_continuation(
        &mut self,
        stream_id: u32,
        end_headers: bool,
        fragment: &[u8],
        now: MonoTime,
    ) {
        let Some(mut pending) = self.pending_headers.take() else {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "unexpected CONTINUATION frame without open header block",
            });
            return;
        };
        if pending.stream_id != stream_id {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "CONTINUATION frame stream ID mismatch",
            });
            return;
        }
        pending.continuation_count += 1;
        if pending.continuation_count > MAX_CONTINUATION_FRAMES {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: "excessive CONTINUATION frames in one header block",
            });
            return;
        }
        if pending.buf.len().saturating_add(fragment.len()) > self.max_raw_header_block_bytes() {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: "CONTINUATION header block exceeded safety size ceiling",
            });
            return;
        }
        pending.buf.extend_from_slice(fragment);
        if end_headers {
            self.finish_header_block(pending.stream_id, pending.end_stream, &pending.buf, now);
        } else {
            self.pending_headers = Some(pending);
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        now: MonoTime,
    ) {
        let max_list = self.local.max_header_list_size as usize;

        // Even for a recently locally-reset stream, we MUST still decode the
        // HPACK block to keep the connection-wide dynamic table in sync.
        if !self.streams.contains_key(&stream_id) {
            match self.hpack_decoder.decode_discard(block, max_list) {
                Ok(()) | Err(HpackRejection::HeaderListTooLarge) => {}
                Err(_) => {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::CompressionError,
                        message: "HPACK decoding error on closed stream",
                    });
                    return;
                }
            }
            match self
                .recently_reset
                .consume_headers(stream_id, end_stream, now)
            {
                ResetStreamDisposition::Tolerated => {}
                ResetStreamDisposition::Flooded => {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::EnhanceYourCalm,
                        message: "peer flooded HEADERS on locally reset stream",
                    });
                }
                ResetStreamDisposition::NotFound => {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::StreamClosed,
                        message: "HEADERS frame received for closed stream",
                    });
                }
            }
            return;
        }

        let (recv_state, is_head, is_connect, response_status, expected_cl, received_bytes) = {
            let Some(stream) = self.streams.get(&stream_id) else {
                return;
            };
            (
                stream.recv_state,
                stream.is_head,
                stream.is_connect,
                stream.response_status,
                stream.expected_content_length,
                stream.received_body_bytes,
            )
        };

        match recv_state {
            StreamRecvState::Closed => {
                // Keep HPACK synchronized first, then reject half-closed (remote).
                if let Err(err) = self.hpack_decoder.decode_discard(block, max_list)
                    && err != HpackRejection::HeaderListTooLarge
                {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::CompressionError,
                        message: "HPACK decoding error on half-closed stream",
                    });
                    return;
                }
                //= references/rfc/rfc9113.txt#section-5.1
                //# half-closed (remote):  A stream that is "half-closed (remote)" is no
                //#       longer being used by the peer to send frames.  In this state, an
                //#       endpoint is no longer obligated to maintain a receiver flow-
                //#       control window.
                //#
                //#       If an endpoint receives additional frames, other than
                //#       WINDOW_UPDATE, PRIORITY, or RST_STREAM, for a stream that is in
                //#       this state, it MUST respond with a stream error (Section 5.4.2) of
                //#       type STREAM_CLOSED.
                self.fail_stream_with_rst(
                    stream_id,
                    Reason::StreamClosed,
                    "HEADERS frame received after remote END_STREAM",
                    RemoteStreamState::Closed,
                    now,
                );
            }
            StreamRecvState::AwaitingHeaders => {
                let frame_remote_state = RemoteStreamState::from_end_stream(end_stream);
                let decoded = match decode_response_headers(
                    &mut self.hpack_decoder,
                    block,
                    max_list,
                    is_head,
                    is_connect,
                ) {
                    Ok(head) => head,
                    Err(HeaderBlockRejection::Compression(msg)) => {
                        self.fail_connection(ConnectionFault::LocalProtocol {
                            reason: Reason::CompressionError,
                            message: msg,
                        });
                        return;
                    }
                    Err(HeaderBlockRejection::TooLarge) => {
                        self.fail_stream_too_large(stream_id, frame_remote_state, now);
                        return;
                    }
                    Err(HeaderBlockRejection::Malformed(msg)) => {
                        //= references/rfc/rfc9113.txt#section-8.1.1
                        //# Malformed requests or responses that are
                        //# detected MUST be treated as a stream error (Section 5.4.2) of type
                        //# PROTOCOL_ERROR.
                        self.fail_stream_with_rst(
                            stream_id,
                            Reason::ProtocolError,
                            msg,
                            frame_remote_state,
                            now,
                        );
                        return;
                    }
                };

                //= references/rfc/rfc9113.txt#section-8.1
                //# A HEADERS frame with the END_STREAM flag set that carries
                //# an informational status code is malformed (Section 8.1.1).
                if decoded.status.is_informational() {
                    if end_stream {
                        self.fail_stream_with_rst(
                            stream_id,
                            Reason::ProtocolError,
                            "1xx interim response must not set END_STREAM",
                            RemoteStreamState::Closed,
                            now,
                        );
                        return;
                    }
                    if let Some(stream) = self.streams.get_mut(&stream_id) {
                        stream.interim_responses = stream.interim_responses.saturating_add(1);
                        if stream.interim_responses > MAX_INTERIM_RESPONSES {
                            self.fail_stream_with_rst(
                                stream_id,
                                Reason::EnhanceYourCalm,
                                "peer sent excessive 1xx informational responses",
                                RemoteStreamState::Open,
                                now,
                            );
                        }
                    }
                    return;
                }

                // If END_STREAM arrived on final headers with non-zero Content-Length
                // (not HEAD, not 204/304, not 2xx CONNECT), reject as malformed.
                if end_stream
                    && let Some(cl) = decoded.content_length
                    && cl != 0
                {
                    self.fail_stream_with_rst(
                        stream_id,
                        Reason::ProtocolError,
                        "response ended on HEADERS with non-zero Content-Length",
                        RemoteStreamState::Closed,
                        now,
                    );
                    return;
                }

                let is_tunnel = is_connect && decoded.status.is_success();
                let mut close_rejected_connect = false;
                let mut fully_closed = false;
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.response_status = Some(decoded.status);
                    stream.expected_content_length = decoded.content_length;
                    stream.recv_state = if end_stream {
                        StreamRecvState::Closed
                    } else if is_tunnel {
                        StreamRecvState::TunnelActive
                    } else {
                        StreamRecvState::ReceivingBody
                    };
                    if is_connect && !decoded.status.is_success() && !stream.local_closed {
                        stream.send_queue.clear();
                        stream.send_buffered = 0;
                        stream.send_trailers = None;
                        stream.local_end_queued = true;
                        stream.local_closed = true;
                        close_rejected_connect = true;
                    }
                    fully_closed = stream.is_fully_closed();
                }
                if close_rejected_connect {
                    frame::encode_data(stream_id, &[], true, &mut self.out_buf);
                }

                if end_stream {
                    self.credit_productive_work(1);
                }
                let response_content_length = decoded.content_length;
                let response = build_response_head(decoded);
                self.events.push_back(ClientEvent::ResponseHeaders {
                    stream_id,
                    response,
                    content_length: response_content_length,
                    end_stream,
                    is_tunnel,
                });
                if end_stream {
                    self.events
                        .push_back(ClientEvent::StreamEnded { stream_id });
                }
                if fully_closed {
                    self.streams.remove(&stream_id);
                    self.on_stream_removed();
                }
            }
            StreamRecvState::TunnelActive => {
                //= references/rfc/rfc9113.txt#section-8.5
                //# Frame types other than DATA or stream management frames (RST_STREAM,
                //# WINDOW_UPDATE, and PRIORITY) MUST NOT be sent on a connected stream
                //# and MUST be treated as a stream error (Section 5.4.2) if received.
                // Keep connection-wide HPACK dynamic table synchronized first
                // without allocating a discarded HeaderMap.
                if let Err(err) = self.hpack_decoder.decode_discard(block, max_list)
                    && err != HpackRejection::HeaderListTooLarge
                {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::CompressionError,
                        message: "HPACK decoding error on active CONNECT tunnel",
                    });
                    return;
                }
                self.fail_stream_with_rst(
                    stream_id,
                    Reason::ProtocolError,
                    "HEADERS frame is not permitted on an active CONNECT tunnel",
                    RemoteStreamState::from_end_stream(end_stream),
                    now,
                );
            }
            StreamRecvState::ReceivingBody => {
                // RFC 9113 §8.1: a trailing HEADERS frame MUST carry END_STREAM.
                let frame_remote_state = RemoteStreamState::from_end_stream(end_stream);
                let trailers =
                    match decode_response_trailers(&mut self.hpack_decoder, block, max_list) {
                        Ok(t) => t,
                        Err(HeaderBlockRejection::Compression(msg)) => {
                            self.fail_connection(ConnectionFault::LocalProtocol {
                                reason: Reason::CompressionError,
                                message: msg,
                            });
                            return;
                        }
                        Err(HeaderBlockRejection::TooLarge) => {
                            self.fail_stream_too_large(stream_id, frame_remote_state, now);
                            return;
                        }
                        Err(HeaderBlockRejection::Malformed(msg)) => {
                            self.fail_stream_with_rst(
                                stream_id,
                                Reason::ProtocolError,
                                msg,
                                frame_remote_state,
                                now,
                            );
                            return;
                        }
                    };

                //= references/rfc/rfc9113.txt#section-8.1
                //# An endpoint that receives a HEADERS frame without the END_STREAM flag
                //# set after receiving the HEADERS frame that opens a request or after
                //# receiving a final (non-informational) status code MUST treat the
                //# corresponding request or response as malformed (Section 8.1.1).
                if !end_stream {
                    self.fail_stream_with_rst(
                        stream_id,
                        Reason::ProtocolError,
                        "trailing HEADERS frame must set END_STREAM",
                        RemoteStreamState::Open,
                        now,
                    );
                    return;
                }

                if is_head
                    || matches!(
                        response_status,
                        Some(StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
                    )
                {
                    let msg = if is_head {
                        "HEAD response must not contain trailers"
                    } else {
                        "204/304 response must not contain trailers"
                    };
                    self.fail_stream_with_rst(
                        stream_id,
                        Reason::ProtocolError,
                        msg,
                        RemoteStreamState::Closed,
                        now,
                    );
                    return;
                }

                if let Some(expected) = expected_cl
                    && received_bytes != expected
                {
                    self.fail_stream_with_rst(
                        stream_id,
                        Reason::ProtocolError,
                        "response ended on trailers before advertised Content-Length",
                        RemoteStreamState::Closed,
                        now,
                    );
                    return;
                }

                self.credit_productive_work(1);
                let mut fully_closed = false;
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.recv_state = StreamRecvState::Closed;
                    fully_closed = stream.is_fully_closed();
                }
                if !trailers.is_empty() {
                    self.events.push_back(ClientEvent::ResponseTrailers {
                        stream_id,
                        trailers,
                    });
                }
                self.events
                    .push_back(ClientEvent::StreamEnded { stream_id });
                if fully_closed {
                    self.streams.remove(&stream_id);
                    self.on_stream_removed();
                }
            }
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32, error_code: u32, now: MonoTime) {
        //= references/rfc/rfc9113.txt#section-6.4
        //# RST_STREAM frames MUST NOT be sent for a stream in the "idle" state.
        //# If a RST_STREAM frame identifying an idle stream is received, the
        //# recipient MUST treat this as a connection error (Section 5.4.1) of
        //# type PROTOCOL_ERROR.
        if self.is_idle_stream(stream_id) {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "RST_STREAM received for idle stream",
            });
            return;
        }
        //= references/rfc/rfc9113.txt#section-5.4.2
        //# To avoid looping, an endpoint MUST NOT send a RST_STREAM in response
        //# to a RST_STREAM frame.
        if let Some(stream) = self.streams.remove(&stream_id) {
            //= references/rfc/rfc9113.txt#section-8.1
            //# When this is true, a server MAY
            //# request that the client abort transmission of a request without error
            //# by sending a RST_STREAM with an error code of NO_ERROR after sending
            //# a complete response (i.e., a frame with the END_STREAM flag set).
            //# Clients MUST NOT discard responses as a result of receiving such a
            //# RST_STREAM, though clients can always discard responses at their
            //# discretion for other reasons.
            if !stream.is_connect
                && stream.recv_state == StreamRecvState::Closed
                && error_code == Reason::NoError.code()
            {
                self.events
                    .push_back(ClientEvent::UploadAborted { stream_id });
            } else {
                let fault = if error_code == Reason::RefusedStream.code() && stream.is_unprocessed()
                {
                    StreamFault::UnprocessedRefusedStream
                } else {
                    StreamFault::RemoteReset { error_code }
                };
                self.events
                    .push_back(ClientEvent::StreamFailed { stream_id, fault });
            }
            self.on_stream_removed();
        } else if !self.recently_reset.evict(stream_id, now) {
            let _ = self.charge_non_productive_frame("peer flooded RST_STREAM on closed stream");
        }
    }

    fn handle_ping(&mut self, ack: bool, payload: [u8; 8], now: MonoTime) {
        if ack {
            //= references/rfc/rfc9113.txt#section-6.7
            //# An endpoint MUST NOT respond to PING frames containing
            //# this flag.
            if self.keep_alive.on_ping_ack(payload, now) {
                return;
            }
            match self.bdp.on_ping_ack(payload, now) {
                BdpPingAck::NotMatched => {
                    let _ = self
                        .charge_non_productive_frame("peer flooded unsolicited PING ACK frames");
                }
                BdpPingAck::MatchedNoChange => {}
                BdpPingAck::WindowIncreased(new_window) => {
                    // Maintain 2:1 connection-to-stream window headroom so one
                    // paused stream cannot pin more than half of the shared
                    // connection window.
                    let conn_target = new_window
                        .saturating_mul(2)
                        .min(MAX_ADAPTIVE_CONN_WINDOW)
                        .max(self.conn_recv_window.target());
                    if let Some(inc) = self.conn_recv_window.set_target(conn_target) {
                        frame::encode_window_update(0, inc, &mut self.out_buf);
                    }
                    if new_window > self.local.initial_stream_window_size {
                        let delta = new_window - self.local.initial_stream_window_size;
                        let fits_all_streams = self.streams.values().all(|stream| {
                            stream.recv_state == StreamRecvState::Closed
                                || stream.recv_window.can_grow_from_local_settings(delta)
                        });
                        if fits_all_streams {
                            self.local.initial_stream_window_size = new_window;
                            frame::encode_settings(
                                &[(SETTINGS_INITIAL_WINDOW_SIZE, new_window)],
                                &mut self.out_buf,
                            );
                            self.unacked_local_settings =
                                self.unacked_local_settings.saturating_add(1);
                            // RFC 9113 §6.9.2: the remote peer adds `delta` to every
                            // active stream's send window when it processes our
                            // SETTINGS_INITIAL_WINDOW_SIZE update, so grow our receive
                            // window tracking on already-open streams to match.
                            for stream in self.streams.values_mut() {
                                if stream.recv_state != StreamRecvState::Closed {
                                    stream.recv_window.grow_from_local_settings(delta);
                                }
                            }
                        }
                    }
                }
            }
            return;
        }
        if !self.peer_control_budget.consume(now) {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: "peer flooded PING frames",
            });
            return;
        }
        if !self.charge_control_response() {
            return;
        }
        //= references/rfc/rfc9113.txt#section-6.7
        //# Receivers of a PING frame that does not include an ACK flag MUST send
        //# a PING frame with the ACK flag set in response, with an identical
        //# frame payload.
        frame::encode_ping(true, payload, &mut self.out_buf);
        self.record_control_response_watermark();
    }

    fn handle_goaway(
        &mut self,
        last_stream_id: u32,
        error_code: u32,
        debug_data: Bytes,
        now: MonoTime,
    ) {
        //= references/rfc/rfc9113.txt#section-6.8
        //# Endpoints MUST NOT increase the
        //# value they send in the last stream identifier, since the peers might
        //# already have retried unprocessed requests on another connection.
        if let Some(prev) = &self.remote_goaway {
            if last_stream_id > prev.last_stream_id {
                self.fail_connection(ConnectionFault::LocalProtocol {
                    reason: Reason::ProtocolError,
                    message: "peer increased GOAWAY last_stream_id",
                });
                return;
            }
            if last_stream_id == prev.last_stream_id && error_code == prev.error_code {
                let _ = self.charge_non_productive_frame("peer flooded duplicate GOAWAY frames");
                return;
            }
            if error_code == Reason::NoError.code()
                && !self.charge_non_productive_frame("peer flooded redundant GOAWAY frames")
            {
                return;
            }
        }

        self.remote_goaway = Some(RemoteGoAway {
            last_stream_id,
            error_code,
            debug_data: debug_data.clone(),
        });
        self.events.push_back(ClientEvent::RemoteGoAway {
            last_stream_id,
            error_code,
            observed_at: now,
        });

        //= references/rfc/rfc9113.txt#section-6.8
        //# Receivers of a GOAWAY frame MUST NOT open additional streams on the
        //# connection, although a new connection can be established for new
        //# streams.
        //#
        //# If the receiver of the GOAWAY has sent data on streams with a higher
        //# stream identifier than what is indicated in the GOAWAY frame, those
        //# streams are not or will not be processed.  The receiver of the GOAWAY
        //# frame can treat the streams as though they had never been created at
        //# all, thereby allowing those streams to be retried later on a new
        //# connection.
        let above_last: Vec<u32> = self
            .streams
            .keys()
            .copied()
            .filter(|&id| id > last_stream_id)
            .collect();
        for stream_id in above_last {
            if let Some(stream) = self.streams.remove(&stream_id) {
                // Only classify a stream as provably unprocessed if the peer
                // has never delivered any response (including 1xx interim
                // responses) on it.
                let fault = if stream.is_unprocessed() {
                    StreamFault::UnprocessedGoAway {
                        last_stream_id,
                        error_code,
                    }
                } else {
                    self.goaway_aborted_processed_stream = true;
                    StreamFault::ConnectionClosed(Some(ConnectionFault::RemoteGoAway {
                        last_stream_id,
                        error_code,
                        debug_data: debug_data.clone(),
                    }))
                };
                self.events
                    .push_back(ClientEvent::StreamFailed { stream_id, fault });
            }
        }

        if error_code != Reason::NoError.code() {
            //= references/rfc/rfc9113.txt#section-5.4.1
            //# An endpoint that encounters a connection error SHOULD first send a
            //# GOAWAY frame (Section 6.8) with the stream identifier of the last
            //# stream that it successfully received from its peer.  The GOAWAY frame
            //# includes an error code (Section 7) that indicates why the connection
            //# is terminating.  After sending the GOAWAY frame for an error
            //# condition, the endpoint MUST close the TCP connection.
            self.terminate_with_fault(ConnectionFault::RemoteGoAway {
                last_stream_id,
                error_code,
                debug_data,
            });
            return;
        }

        if self.streams.is_empty() {
            self.terminate_for_remote_goaway(RemoteGoAway {
                last_stream_id,
                error_code,
                debug_data,
            });
        }
    }

    fn apply_window_update_verdict(
        &mut self,
        verdict: WindowUpdateVerdict,
        flood_message: &'static str,
    ) {
        match verdict {
            WindowUpdateVerdict::Replenished(bytes) => {
                self.credit_productive_bytes(bytes as usize);
            }
            WindowUpdateVerdict::InitialAllowance => {}
            WindowUpdateVerdict::NonProductive => {
                let _ = self.charge_non_productive_frame(flood_message);
            }
        }
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32, now: MonoTime) {
        if stream_id == 0 {
            let was_blocked = self.conn_send_window.available() == 0;
            if self.conn_send_window.increase(increment).is_err() {
                self.fail_connection(ConnectionFault::LocalProtocol {
                    reason: Reason::FlowControlError,
                    message: "connection WINDOW_UPDATE overflowed 2^31-1",
                });
                return;
            }
            #[cfg(feature = "__fuzz")]
            self.record_fuzz_wire_event(FuzzPeerWireEventKind::ConnWindowUpdate(increment));
            if was_blocked && self.conn_send_window.available() > 0 {
                self.schedule_all_blocked_streams();
            }
            let verdict = self.conn_wu_guard.on_window_update(increment);
            self.apply_window_update_verdict(
                verdict,
                "peer flooded connection WINDOW_UPDATE frames",
            );
            return;
        }

        if self.is_idle_stream(stream_id) {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                message: "WINDOW_UPDATE received for idle stream",
            });
            return;
        }

        //= references/rfc/rfc9113.txt#section-6.9
        //# WINDOW_UPDATE can be sent by a peer that has sent a frame with the
        //# END_STREAM flag set.  This means that a receiver could receive a
        //# WINDOW_UPDATE frame on a stream in a "half-closed (remote)" or
        //# "closed" state.  A receiver MUST NOT treat this as an error (see
        //# Section 5.1).
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            match self.recently_reset.consume_window_update(stream_id, now) {
                ResetStreamDisposition::Tolerated => {}
                ResetStreamDisposition::Flooded => {
                    self.fail_connection(ConnectionFault::LocalProtocol {
                        reason: Reason::EnhanceYourCalm,
                        message: "peer flooded WINDOW_UPDATE on locally reset stream",
                    });
                }
                ResetStreamDisposition::NotFound => {
                    let _ = self
                        .charge_non_productive_frame("peer flooded WINDOW_UPDATE on closed stream");
                }
            }
            return;
        };

        if stream.local_closed {
            //= references/rfc/rfc9113.txt#section-5.1
            //# In this
            //# state, a receiver can ignore WINDOW_UPDATE frames, which might
            //# arrive for a short period after a frame with the END_STREAM flag
            //# set is sent.
            // Ignore send-window arithmetic once `half-closed (local)` so this
            // stays consistent with `handle_settings` (RFC 9113 §6.9.2), while
            // still enforcing flood protection via `wu_guard`.
            let verdict = stream.wu_guard.on_window_update(increment);
            self.apply_window_update_verdict(verdict, "peer flooded stream WINDOW_UPDATE frames");
            return;
        }

        if stream.send_window.increase(increment).is_err() {
            self.fail_stream_with_rst(
                stream_id,
                Reason::FlowControlError,
                "stream WINDOW_UPDATE overflowed 2^31-1",
                RemoteStreamState::Open,
                now,
            );
            return;
        }
        let verdict = stream.wu_guard.on_window_update(increment);
        if !stream.in_send_schedule
            && !stream.local_closed
            && (!stream.send_queue.is_empty() || stream.local_end_queued)
            && stream.send_window.available() > 0
            && self.conn_send_window.available() > 0
        {
            stream.in_send_schedule = true;
            self.send_schedule.push_back(stream_id);
        }
        #[cfg(feature = "__fuzz")]
        self.record_fuzz_wire_event(FuzzPeerWireEventKind::StreamWindowUpdate {
            stream_id,
            increment,
        });
        self.apply_window_update_verdict(verdict, "peer flooded stream WINDOW_UPDATE frames");
    }

    fn flush_outgoing_data(&mut self) {
        if self.terminal.is_some() {
            return;
        }
        let max_frame = self.peer.max_frame_size as usize;
        let out_buf_high_water = self.out_buf_data_high_water();
        // Cap each outgoing DATA frame at `out_buf_high_water` even when a peer
        // advertises a multi-megabyte `SETTINGS_MAX_FRAME_SIZE` so one stream
        // cannot monopolize `out_buf` and HOL-block sibling streams or control
        // frames (PING ACK, RST_STREAM, WINDOW_UPDATE).
        let max_data_frame = max_frame.min(out_buf_high_water).max(1);
        let mut remaining_rounds = self.send_schedule.len();

        while remaining_rounds > 0 {
            remaining_rounds -= 1;
            let Some(stream_id) = self.send_schedule.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                continue;
            };
            stream.in_send_schedule = false;
            if stream.local_closed {
                continue;
            }

            let was_full = stream.send_buffered >= self.local.max_send_buf_size;
            let mut progress = false;

            if !stream.send_queue.is_empty() && self.out_buf.len() >= out_buf_high_water {
                stream.in_send_schedule = true;
                self.send_schedule.push_front(stream_id);
                break;
            }

            if let Some(mut first) = stream.send_queue.pop_front() {
                let conn_avail = self.conn_send_window.available();
                let stream_avail = stream.send_window.available();
                let limit = conn_avail.min(stream_avail).min(max_data_frame);
                if limit == 0 {
                    // Blocked on flow control; restore chunk and leave unscheduled
                    // until WINDOW_UPDATE / SETTINGS raises the window.
                    stream.send_queue.push_front(first);
                    continue;
                }
                let fit = if conn_avail.min(stream_avail) < stream.send_buffered.min(max_data_frame)
                {
                    SendFrameFit::WindowTruncated
                } else {
                    SendFrameFit::Complete
                };

                let sent_len = if first.len() >= limit || stream.send_queue.is_empty() {
                    let to_send = if first.len() > limit {
                        let head = first.split_to(limit);
                        stream.send_queue.push_front(first);
                        head
                    } else {
                        first
                    };
                    let len = to_send.len();
                    let finish_with_data = stream.local_end_queued
                        && stream.send_queue.is_empty()
                        && stream.send_trailers.is_none();
                    frame::encode_data(stream_id, &to_send, finish_with_data, &mut self.out_buf);
                    if finish_with_data {
                        stream.local_closed = true;
                    }
                    len
                } else {
                    encode_coalesced_data_frame(stream_id, first, stream, limit, &mut self.out_buf)
                };

                stream.send_buffered = stream.send_buffered.saturating_sub(sent_len);
                self.conn_send_window.consume(sent_len as u32);
                stream.send_window.consume(sent_len as u32);
                let peer_init_win = self.peer.initial_window_size;
                self.conn_wu_guard
                    .on_data_sent(sent_len, fit, peer_init_win);
                stream.wu_guard.on_data_sent(sent_len, fit, peer_init_win);
                progress = true;
            }

            if !stream.local_closed && stream.send_queue.is_empty() {
                if let Some(trailers) = stream.send_trailers.take() {
                    self.header_block_scratch.clear();
                    // Trailers were already validated upon admission in `send_trailers`.
                    encode_validated_request_trailers(
                        &mut self.hpack_encoder,
                        &trailers,
                        &mut self.header_block_scratch,
                    );
                    frame::encode_headers_block(
                        stream_id,
                        &self.header_block_scratch,
                        true,
                        max_frame,
                        &mut self.out_buf,
                    );
                    if self.header_block_scratch.capacity() > SCRATCH_SHRINK_THRESHOLD {
                        self.header_block_scratch = Vec::with_capacity(256);
                    }
                    stream.local_closed = true;
                } else if stream.local_end_queued {
                    frame::encode_data(stream_id, &[], true, &mut self.out_buf);
                    stream.local_closed = true;
                }
            }

            let now_has_room = was_full
                && !stream.local_closed
                && stream.send_buffered < self.local.max_send_buf_size;
            let reschedule = !stream.local_closed
                && (!stream.send_queue.is_empty()
                    || stream.send_trailers.is_some()
                    || stream.local_end_queued)
                && self.conn_send_window.available() > 0
                && stream.send_window.available() > 0;
            if reschedule {
                stream.in_send_schedule = true;
            }
            let fully_closed = stream.is_fully_closed();

            if reschedule {
                self.send_schedule.push_back(stream_id);
                if progress {
                    remaining_rounds += 1;
                }
            }
            if now_has_room {
                self.events.push_back(ClientEvent::SendCapacityAvailable);
            }
            if fully_closed {
                self.streams.remove(&stream_id);
                self.on_stream_removed();
            }
        }
    }

    fn schedule_all_blocked_streams(&mut self) {
        for (&stream_id, stream) in &mut self.streams {
            if !stream.local_closed
                && !stream.in_send_schedule
                && ((stream.send_queue.is_empty()
                    && (stream.send_trailers.is_some() || stream.local_end_queued))
                    || (!stream.send_queue.is_empty() && stream.send_window.available() > 0))
            {
                stream.in_send_schedule = true;
                self.send_schedule.push_back(stream_id);
            }
        }
    }

    fn on_stream_removed(&mut self) {
        if self.has_open_capacity() {
            self.events.push_back(ClientEvent::OpenCapacityAvailable);
        }
        self.maybe_finish_graceful_shutdown();
    }

    fn maybe_finish_graceful_shutdown(&mut self) {
        if self.terminal.is_some() || !self.streams.is_empty() {
            return;
        }
        if let Some(goaway) = self.remote_goaway.clone() {
            self.terminate_for_remote_goaway(goaway);
        } else if self.graceful_shutdown || self.next_stream_id > MAX_STREAM_ID {
            self.send_local_goaway(Reason::NoError);
            self.terminate_clean();
        }
    }

    fn terminate_for_remote_goaway(&mut self, goaway: RemoteGoAway) {
        if goaway.error_code == Reason::NoError.code()
            && !self.goaway_aborted_processed_stream
            && self.streams.is_empty()
        {
            //= references/rfc/rfc9113.txt#section-6.8
            //# A GOAWAY frame might not immediately precede closing of the
            //# connection; a receiver of a GOAWAY that has no more use for the
            //# connection SHOULD still send a GOAWAY frame before terminating the
            //# connection.
            self.send_local_goaway(Reason::NoError);
            self.terminate_clean();
        } else {
            self.terminate_with_fault(ConnectionFault::RemoteGoAway {
                last_stream_id: goaway.last_stream_id,
                error_code: goaway.error_code,
                debug_data: goaway.debug_data,
            });
        }
    }

    fn fail_stream_with_charged_rst(
        &mut self,
        stream_id: u32,
        reason: Reason,
        fault: StreamFault,
        remote_state: RemoteStreamState,
        now: MonoTime,
    ) {
        if !self.streams.contains_key(&stream_id) || !self.charge_control_response() {
            return;
        }
        if let Some(stream) = self.streams.remove(&stream_id) {
            frame::encode_rst_stream(stream_id, reason, &mut self.out_buf);
            self.record_control_response_watermark();
            if remote_state != RemoteStreamState::Closed
                && stream.recv_state != StreamRecvState::Closed
            {
                self.record_recently_reset(stream_id, &stream, now);
            }
            self.events
                .push_back(ClientEvent::StreamFailed { stream_id, fault });
            self.on_stream_removed();
        }
    }

    fn fail_stream_too_large(
        &mut self,
        stream_id: u32,
        remote_state: RemoteStreamState,
        now: MonoTime,
    ) {
        self.fail_stream_with_charged_rst(
            stream_id,
            Reason::Cancel,
            StreamFault::HeaderTooLarge,
            remote_state,
            now,
        );
    }

    fn fail_stream_with_rst(
        &mut self,
        stream_id: u32,
        reason: Reason,
        message: impl Into<Cow<'static, str>>,
        remote_state: RemoteStreamState,
        now: MonoTime,
    ) {
        self.fail_stream_with_charged_rst(
            stream_id,
            reason,
            StreamFault::Protocol {
                reason,
                message: message.into(),
            },
            remote_state,
            now,
        );
    }

    fn fail_connection(&mut self, fault: ConnectionFault) {
        if let ConnectionFault::LocalProtocol { reason, .. } = fault {
            self.send_local_goaway(reason);
        }
        self.terminate_with_fault(fault);
    }

    fn send_local_goaway(&mut self, reason: Reason) {
        if !self.local_goaway_sent {
            self.local_goaway_sent = true;
            // Client never accepts server-initiated streams, so last_stream_id is 0.
            frame::encode_goaway(0, reason, &mut self.out_buf);
        }
    }

    fn terminate_clean(&mut self) {
        if self.terminal.is_some() {
            return;
        }
        self.terminal = Some(None);
        self.events
            .push_back(ClientEvent::ConnectionTerminated { fault: None });
    }

    fn terminate_with_fault(&mut self, fault: ConnectionFault) {
        if self.terminal.is_some() {
            return;
        }
        self.terminal = Some(Some(fault.clone()));
        let active: Vec<u32> = self.streams.keys().copied().collect();
        self.streams.clear();
        self.send_schedule.clear();
        for stream_id in active {
            self.events.push_back(ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::ConnectionClosed(Some(fault.clone())),
            });
        }
        self.events
            .push_back(ClientEvent::ConnectionTerminated { fault: Some(fault) });
    }

    fn charge_control_response(&mut self) -> bool {
        if self.pending_control_watermarks.len() >= MAX_PENDING_CONTROL_RESPONSES {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message: "peer flooded control frames requiring responses",
            });
            return false;
        }
        true
    }

    fn record_control_response_watermark(&mut self) {
        self.pending_control_watermarks
            .push_back(self.outgoing_watermark());
    }

    fn charge_non_productive_frame(&mut self, message: &'static str) -> bool {
        if self.non_productive_frames >= MAX_NON_PRODUCTIVE_FRAMES {
            self.fail_connection(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                message,
            });
            return false;
        }
        self.non_productive_frames += 1;
        true
    }

    fn credit_productive_work(&mut self, credits: usize) {
        if self.non_productive_frames == 0 || credits == 0 {
            return;
        }
        self.non_productive_frames = self.non_productive_frames.saturating_sub(credits);
        if self.non_productive_frames == 0 {
            self.productive_byte_remainder = 0;
        }
    }

    fn credit_productive_bytes(&mut self, bytes: usize) {
        if self.non_productive_frames == 0 || bytes == 0 {
            return;
        }
        let total = self.productive_byte_remainder.saturating_add(bytes);
        let decay = total / PRODUCTIVE_BYTES_PER_DECAY;
        self.productive_byte_remainder = total % PRODUCTIVE_BYTES_PER_DECAY;
        self.credit_productive_work(decay);
    }

    fn max_raw_header_block_bytes(&self) -> usize {
        (self.local.max_header_list_size as usize)
            .saturating_mul(4)
            .max(64 * 1024)
    }

    fn is_idle_stream(&self, stream_id: u32) -> bool {
        //= references/rfc/rfc9113.txt#section-5.1.1
        //# Streams are identified by an unsigned 31-bit integer.  Streams
        //# initiated by a client MUST use odd-numbered stream identifiers; those
        //# initiated by the server MUST use even-numbered stream identifiers.  A
        //# stream identifier of zero (0x00) is used for connection control
        //# messages; the stream identifier of zero cannot be used to establish a
        //# new stream.
        stream_id == 0 || stream_id.is_multiple_of(2) || stream_id >= self.next_stream_id
    }

    fn record_recently_reset(&mut self, stream_id: u32, stream: &StreamEntry, now: MonoTime) {
        let remote_state = if stream.recv_state == StreamRecvState::Closed {
            RemoteStreamState::Closed
        } else {
            RemoteStreamState::Open
        };
        self.recently_reset.record(
            stream_id,
            stream.recv_window.remaining(),
            remote_state,
            self.local.max_frame_size,
            self.local.max_concurrent_reset_streams,
            now,
        );
    }
}

/// Coalesce `first` with adjacent queued chunks on `stream` up to `limit` bytes
/// into a single `DATA` frame so small streaming uploads avoid redundant 9-byte
/// frame headers.
#[inline(never)]
fn encode_coalesced_data_frame(
    stream_id: u32,
    first: Bytes,
    stream: &mut StreamEntry,
    limit: usize,
    out_buf: &mut BytesMut,
) -> usize {
    let mut coalesced_len = first.len();
    let mut full_extra_chunks = 0usize;
    let mut partial_tail_len = 0usize;
    for queued in &stream.send_queue {
        let rem = limit - coalesced_len;
        if rem == 0 {
            break;
        }
        if queued.len() <= rem {
            coalesced_len += queued.len();
            full_extra_chunks += 1;
        } else {
            coalesced_len += rem;
            partial_tail_len = rem;
            break;
        }
    }
    let queue_will_be_empty = partial_tail_len == 0 && full_extra_chunks == stream.send_queue.len();
    let finish_with_data =
        stream.local_end_queued && queue_will_be_empty && stream.send_trailers.is_none();
    out_buf.reserve(FRAME_HEADER_LEN + coalesced_len);
    FrameHeader {
        length: coalesced_len as u32,
        frame_type: TYPE_DATA,
        flags: if finish_with_data { FLAG_END_STREAM } else { 0 },
        stream_id,
    }
    .encode(out_buf);
    out_buf.extend_from_slice(&first);
    for _ in 0..full_extra_chunks {
        if let Some(chunk) = stream.send_queue.pop_front() {
            out_buf.extend_from_slice(&chunk);
        }
    }
    if partial_tail_len > 0
        && let Some(front) = stream.send_queue.front_mut()
    {
        let head = front.split_to(partial_tail_len);
        out_buf.extend_from_slice(&head);
    }
    if finish_with_data {
        stream.local_closed = true;
    }
    coalesced_len
}

fn validate_preface_header(
    header: FrameHeader,
    max_frame_size: u32,
) -> Result<(), (Reason, &'static str)> {
    //= references/rfc/rfc9113.txt#section-3.4
    //# The server connection preface consists of a potentially empty
    //# SETTINGS frame (Section 6.5) that MUST be the first frame the server
    //# sends in the HTTP/2 connection.
    //
    //= references/rfc/rfc9113.txt#section-3.4
    //# Clients and servers MUST treat an invalid connection preface as a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    if header.frame_type != TYPE_SETTINGS || header.stream_id != 0 {
        return Err((
            Reason::ProtocolError,
            "server connection preface must begin with a SETTINGS frame on stream 0",
        ));
    }
    let ack = (header.flags & FLAG_ACK) != 0;
    if header.length > max_frame_size
        || (ack && header.length != 0)
        || (!ack && !header.length.is_multiple_of(6))
    {
        return Err((
            Reason::FrameSizeError,
            "invalid server SETTINGS preface frame length",
        ));
    }
    if ack {
        return Err((
            Reason::ProtocolError,
            "server connection preface cannot be a SETTINGS ACK frame",
        ));
    }
    Ok(())
}
