use std::cell::Cell;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use aioduct::__fuzz::h2_proto::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FRAME_HEADER_LEN, FrameHeader, Reason,
    TYPE_CONTINUATION, TYPE_DATA, TYPE_GOAWAY, TYPE_HEADERS, TYPE_PING, TYPE_RST_STREAM,
    TYPE_SETTINGS, TYPE_WINDOW_UPDATE,
};
use aioduct::__fuzz::h2_proto::hpack::{Encoder, Indexing};
use aioduct::__fuzz::h2_proto::shim::H2_MAX_MAX_FRAME_SIZE;
use aioduct::error::{AioductError, HttpProtocolError};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use http_body::{Body, Frame, SizeHint};

/// Validate RFC 9113 structural and `CONTINUATION`-continuity invariants for
/// one client-emitted HTTP/2 frame header and payload.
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

// ── Wire helpers ─────────────────────────────────────────────────────────────

pub(crate) fn reason_from_byte(b: u8) -> Reason {
    match b % 14 {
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

pub(crate) fn io_error_kind_from_byte(b: u8) -> io::ErrorKind {
    match b % 7 {
        0 => io::ErrorKind::ConnectionReset,
        1 => io::ErrorKind::BrokenPipe,
        2 => io::ErrorKind::UnexpectedEof,
        3 => io::ErrorKind::TimedOut,
        4 => io::ErrorKind::ConnectionAborted,
        5 => io::ErrorKind::WriteZero,
        _ => io::ErrorKind::Other,
    }
}

pub(crate) fn settings_wire(entries: &[(u16, u32)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    frame::encode_settings(entries, &mut buf);
    buf.to_vec()
}

pub(crate) fn response_headers_wire(
    stream_id: u32,
    status: StatusCode,
    content_length: Option<u64>,
    end_stream: bool,
) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_field(
        b":status",
        status.as_str().as_bytes(),
        Indexing::Without,
        &mut block,
    );
    if let Some(len) = content_length {
        enc.encode_field(
            b"content-length",
            len.to_string().as_bytes(),
            Indexing::Without,
            &mut block,
        );
    }
    let mut out = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, end_stream, 16_384, &mut out);
    out.to_vec()
}

pub(crate) fn trailers_wire(stream_id: u32, trailers: &[(&str, &str)]) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    for (name, value) in trailers {
        enc.encode_field(
            name.as_bytes(),
            value.as_bytes(),
            Indexing::Without,
            &mut block,
        );
    }
    let mut out = BytesMut::new();
    frame::encode_headers_block(stream_id, &block, true, 16_384, &mut out);
    out.to_vec()
}

pub(crate) fn data_wire(stream_id: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_data(stream_id, payload, end_stream, &mut out);
    out.to_vec()
}

pub(crate) fn goaway_wire(last_stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_goaway(last_stream_id, reason, &mut out);
    out.to_vec()
}

pub(crate) fn rst_wire(stream_id: u32, reason: Reason) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_rst_stream(stream_id, reason, &mut out);
    out.to_vec()
}

pub(crate) fn ping_wire(ack: bool, payload: [u8; 8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    frame::encode_ping(ack, payload, &mut out);
    out.to_vec()
}

pub(crate) fn window_update_wire(stream_id: u32, increment: u32) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + 4);
    FrameHeader {
        length: 4,
        frame_type: TYPE_WINDOW_UPDATE,
        flags: 0,
        stream_id: stream_id & 0x7fff_ffff,
    }
    .encode(&mut out);
    out.put_u32(increment & 0x7fff_ffff);
    out.to_vec()
}

pub(crate) fn parse_client_frames(wire: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    if wire.is_empty() {
        return Vec::new();
    }
    let preface_check_len = wire.len().min(CLIENT_PREFACE.len());
    assert_eq!(
        &wire[..preface_check_len],
        &CLIENT_PREFACE[..preface_check_len],
        "client wire stream began with invalid HTTP/2 preface bytes"
    );
    if wire.len() < CLIENT_PREFACE.len() {
        return Vec::new();
    }
    let mut rest = &wire[CLIENT_PREFACE.len()..];
    let mut out = Vec::new();
    let mut open_header_stream: Option<u32> = None;
    while rest.len() >= FRAME_HEADER_LEN {
        let mut raw = [0u8; FRAME_HEADER_LEN];
        raw.copy_from_slice(&rest[..FRAME_HEADER_LEN]);
        assert_eq!(
            raw[5] & 0x80,
            0,
            "client set reserved bit on outgoing frame stream_id"
        );
        let hdr = FrameHeader::parse(&raw);
        assert!(
            hdr.length <= H2_MAX_MAX_FRAME_SIZE,
            "client emitted frame exceeding protocol max length: {}",
            hdr.length
        );
        let len = hdr.length as usize;
        if rest.len() < FRAME_HEADER_LEN + len {
            break;
        }
        let payload = rest[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
        rest = &rest[FRAME_HEADER_LEN + len..];
        validate_outgoing_client_frame(hdr, &payload, &mut open_header_stream);
        out.push((hdr, payload));
    }
    out
}

pub(crate) fn last_client_ping_payload(wire: &[u8]) -> Option<[u8; 8]> {
    parse_client_frames(wire)
        .into_iter()
        .rev()
        .find_map(|(hdr, payload)| {
            if hdr.frame_type == TYPE_PING && (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 {
                let mut opaque = [0u8; 8];
                opaque.copy_from_slice(&payload);
                Some(opaque)
            } else {
                None
            }
        })
}

// ── Upload lease tokens & Send/Local request bodies ──────────────────────────

pub(crate) struct LeaseToken {
    live: Arc<AtomicUsize>,
}

impl LeaseToken {
    pub(crate) fn acquire(live: &Arc<AtomicUsize>) -> Self {
        live.fetch_add(1, Ordering::SeqCst);
        Self {
            live: Arc::clone(live),
        }
    }
}

impl Drop for LeaseToken {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct LeasedBytes {
    bytes: Bytes,
    _lease: Option<LeaseToken>,
}

impl Buf for LeasedBytes {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    fn advance(&mut self, cnt: usize) {
        self.bytes.advance(cnt);
    }
}

#[derive(Clone, Debug)]
pub(crate) enum BodyStep {
    Data {
        bytes: Vec<u8>,
        set_end_stream_on_last: bool,
    },
    Pending,
    Trailers {
        forbidden: bool,
    },
    Error,
}

/// Fuzz request body specification.
#[derive(Clone, Debug)]
pub(crate) struct FuzzBodySpec {
    /// Whether `is_end_stream()` reports `true` initially (empty body).
    pub initially_empty: bool,
    /// Optional exact `size_hint`.
    pub exact_hint: Option<u64>,
    /// Sequence of body frames/faults yielded by `poll_frame`.
    pub steps: Vec<u8>,
    /// Payload bytes sliced across data steps.
    pub payload: Vec<u8>,
    /// Attach a `LeaseToken` to yielded data chunks to check socket-flush retention.
    pub track_lease: bool,
}

impl FuzzBodySpec {
    pub(crate) fn data_step_len(raw: u8, rem: usize) -> usize {
        if rem == 0 {
            0
        } else {
            (usize::from(raw) % rem.min(64)).max(1)
        }
    }

    pub(crate) fn into_steps(self) -> (bool, Option<u64>, VecDeque<BodyStep>, bool) {
        if self.initially_empty {
            return (true, Some(0), VecDeque::new(), self.track_lease);
        }
        let mut out = VecDeque::new();
        let mut offset = 0usize;
        let payload_len = self.payload.len();
        for (idx, raw) in self.steps.iter().take(8).enumerate() {
            let is_last = idx + 1 == self.steps.len().min(8);
            match raw % 6 {
                0..=2 => {
                    let take = Self::data_step_len(*raw, payload_len.saturating_sub(offset));
                    let slice = if take > 0 {
                        let s = self.payload[offset..offset + take].to_vec();
                        offset += take;
                        s
                    } else {
                        Vec::new()
                    };
                    out.push_back(BodyStep::Data {
                        bytes: slice,
                        set_end_stream_on_last: is_last && (raw & 0x08 != 0),
                    });
                }
                3 => out.push_back(BodyStep::Pending),
                4 => out.push_back(BodyStep::Trailers {
                    forbidden: raw & 0x10 != 0,
                }),
                _ => out.push_back(BodyStep::Error),
            }
        }
        (false, self.exact_hint, out, self.track_lease)
    }
}

pub(crate) struct CoreFuzzBody {
    empty_initial: bool,
    exact_hint: Option<u64>,
    steps: VecDeque<BodyStep>,
    live_leases: Arc<AtomicUsize>,
    track_lease: bool,
    ended: bool,
    waker_seen: bool,
    body_drop_count: Arc<AtomicUsize>,
}

impl CoreFuzzBody {
    pub(crate) fn new(
        spec: FuzzBodySpec,
        live_leases: Arc<AtomicUsize>,
        body_drop_count: Arc<AtomicUsize>,
    ) -> Self {
        let (empty_initial, exact_hint, steps, track_lease) = spec.into_steps();
        Self {
            empty_initial,
            exact_hint,
            steps,
            live_leases,
            track_lease,
            ended: empty_initial,
            waker_seen: false,
            body_drop_count,
        }
    }

    pub(crate) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<LeasedBytes>, AioductError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        while let Some(step) = self.steps.pop_front() {
            match step {
                BodyStep::Pending => {
                    if !self.waker_seen {
                        self.waker_seen = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                BodyStep::Data {
                    bytes,
                    set_end_stream_on_last,
                } => {
                    let lease = self
                        .track_lease
                        .then(|| LeaseToken::acquire(&self.live_leases));
                    if set_end_stream_on_last && self.steps.is_empty() {
                        self.ended = true;
                    }
                    let data = LeasedBytes {
                        bytes: Bytes::from(bytes),
                        _lease: lease,
                    };
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                BodyStep::Trailers { forbidden } => {
                    self.ended = true;
                    let mut trailers = HeaderMap::new();
                    if forbidden {
                        trailers.insert(
                            HeaderName::from_static("content-length"),
                            HeaderValue::from_static("4"),
                        );
                    } else {
                        trailers.insert(
                            HeaderName::from_static("x-checksum"),
                            HeaderValue::from_static("ok"),
                        );
                    }
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                BodyStep::Error => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(AioductError::HttpProtocol(
                        HttpProtocolError::ConnectionClosed {
                            message: "upstream body fault".to_owned(),
                        },
                    ))));
                }
            }
        }
        self.ended = true;
        Poll::Ready(None)
    }
}

impl Drop for CoreFuzzBody {
    fn drop(&mut self) {
        self.body_drop_count.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) struct SendFuzzBody {
    pub(crate) core: CoreFuzzBody,
}

impl Body for SendFuzzBody {
    type Data = LeasedBytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.get_mut().core.poll_next(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.core.empty_initial || self.core.ended
    }

    fn size_hint(&self) -> SizeHint {
        match self.core.exact_hint {
            Some(exact) => SizeHint::with_exact(exact),
            None => SizeHint::default(),
        }
    }
}

/// `!Send + !Sync` request body exercising `LocalMode` through `H2Connection`
/// and `H2Driver`.
pub(crate) struct LocalFuzzBody {
    pub(crate) core: CoreFuzzBody,
    pub(crate) _not_send: Rc<Cell<usize>>,
}

impl Body for LocalFuzzBody {
    type Data = LeasedBytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        this._not_send.set(this._not_send.get().saturating_add(1));
        this.core.poll_next(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.core.empty_initial || self.core.ended
    }

    fn size_hint(&self) -> SizeHint {
        match self.core.exact_hint {
            Some(exact) => SizeHint::with_exact(exact),
            None => SizeHint::default(),
        }
    }
}
