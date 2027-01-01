//! Pure Sans-IO RFC 9114 §6.2 & §7.2 peer unidirectional stream classification
//! and control-stream state machine.

use bytes::Bytes;

use super::error::H3ConnectionClose;
use super::frame::{
    CONTROL_STREAM_TYPE, FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS,
    FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem,
    PUSH_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE,
    decode_single_varint_payload, is_reserved_h2_frame,
};
use super::settings::{MAX_SETTINGS_FRAME_LEN, PeerSettings};
use super::varint::VarIntDecoder;

/// Maximum unknown/GREASE unidirectional streams tolerated per connection
/// before flagging peer flooding with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_IGNORED_UNI_STREAMS: u32 = 64;

/// Maximum consecutive non-productive control frames (unknown/GREASE frames or
/// redundant identical `GOAWAY` frames) tolerated before closing with
/// `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_NON_PRODUCTIVE_CONTROL_FRAMES: u32 = 64;

/// Maximum consecutive skipped unknown/GREASE control-stream payload bytes
/// tolerated before closing with `H3_EXCESSIVE_LOAD` (RFC 9114 §10.5).
pub(crate) const MAX_NON_PRODUCTIVE_CONTROL_BYTES: u64 = 64 * 1024;

/// Maximum total `GOAWAY` frames tolerated per connection before closing with
/// `H3_EXCESSIVE_LOAD` (RFC 9114 §§5.2, 10.5). A compliant two-phase graceful
/// shutdown sends at most 2 `GOAWAY` frames (`2^62 - 4` then the final ID).
pub(crate) const MAX_GOAWAY_FRAMES: u32 = 64;

/// Classification of a peer-initiated unidirectional stream (RFC 9114 §6.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UniStreamKind {
    /// Control stream (`0x00`, RFC 9114 §6.2.1).
    Control,
    /// Push stream (`0x01`, RFC 9114 §6.2.2).
    Push,
    /// QPACK encoder stream (`0x02`, RFC 9204 §4.2).
    QpackEncoder,
    /// QPACK decoder stream (`0x03`, RFC 9204 §4.2).
    QpackDecoder,
    /// Unknown or reserved GREASE stream type (RFC 9114 §6.2 / §9).
    Unknown(u64),
}

impl UniStreamKind {
    #[inline]
    pub(crate) const fn from_wire(stream_type: u64) -> Self {
        match stream_type {
            CONTROL_STREAM_TYPE => Self::Control,
            PUSH_STREAM_TYPE => Self::Push,
            QPACK_ENCODER_STREAM_TYPE => Self::QpackEncoder,
            QPACK_DECODER_STREAM_TYPE => Self::QpackDecoder,
            other => Self::Unknown(other),
        }
    }
}

/// Incremental decoder for the leading QUIC varint stream type on an incoming
/// peer unidirectional stream.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UniStreamHeaderDecoder {
    varint: VarIntDecoder,
}

impl UniStreamHeaderDecoder {
    pub(crate) const fn new() -> Self {
        Self {
            varint: VarIntDecoder::new(),
        }
    }

    /// Feed bytes from `input` (advancing `input` past consumed bytes), returning
    /// `Some(kind)` once the leading stream type integer is complete.
    pub(crate) fn decode(&mut self, input: &mut Bytes) -> Option<UniStreamKind> {
        let (decoded, consumed) = self.varint.feed(input);
        let _ = input.split_to(consumed);
        decoded.map(UniStreamKind::from_wire)
    }
}

/// Decision made by [`PeerUniStreams`] when a peer-initiated unidirectional
/// stream's leading type header completes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UniStreamDecision {
    /// Attach this stream as the peer's single HTTP/3 control stream.
    Control,
    /// Attach this stream as the peer's single QPACK encoder stream.
    QpackEncoder,
    /// Attach this stream as the peer's single QPACK decoder stream.
    QpackDecoder,
    /// Ignore unknown or GREASE stream type (abort reading with
    /// `H3_STREAM_CREATION_ERROR`, never a connection error; RFC 9114 §6.2).
    Ignore,
}

/// Tracks singleton peer unidirectional critical streams on a client HTTP/3
/// connection (RFC 9114 §6.2 / RFC 9204 §4.2).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PeerUniStreams {
    has_control: bool,
    has_qpack_encoder: bool,
    has_qpack_decoder: bool,
    ignored_unknown_streams: u32,
}

impl PeerUniStreams {
    /// Record a peer unidirectional stream that was closed or reset before its
    /// leading stream-type varint completed (RFC 9114 §6.2). Bounded by
    /// [`MAX_IGNORED_UNI_STREAMS`] so a peer cannot churn empty streams
    /// indefinitely (RFC 9114 §10.5).
    pub(crate) fn record_aborted_before_type(&mut self) -> Result<(), H3ConnectionClose> {
        self.ignored_unknown_streams = self.ignored_unknown_streams.saturating_add(1);
        if self.ignored_unknown_streams > MAX_IGNORED_UNI_STREAMS {
            return Err(H3ConnectionClose::excessive_load(
                "peer flooded aborted pre-header HTTP/3 unidirectional streams",
            ));
        }
        Ok(())
    }

    /// Admit a newly identified peer unidirectional stream or return the
    /// required connection-fatal RFC 9114 / RFC 9204 error.
    pub(crate) fn accept(
        &mut self,
        kind: UniStreamKind,
    ) -> Result<UniStreamDecision, H3ConnectionClose> {
        match kind {
            UniStreamKind::Control => {
                //= references/rfc/rfc9114.txt#section-6.2.1
                //# Only one control stream per peer is permitted;
                //# receipt of a second stream claiming to be a control stream MUST be
                //# treated as a connection error of type H3_STREAM_CREATION_ERROR.
                if self.has_control {
                    return Err(H3ConnectionClose::stream_creation(
                        "peer opened duplicate HTTP/3 control stream",
                    ));
                }
                self.has_control = true;
                Ok(UniStreamDecision::Control)
            }
            UniStreamKind::Push => {
                //= references/rfc/rfc9114.txt#section-4.6
                //# A client MUST treat receipt of a push stream as a connection
                //# error of type H3_ID_ERROR when no MAX_PUSH_ID frame has been sent or
                //# when the stream references a push ID that is greater than the maximum
                //# push ID.
                Err(H3ConnectionClose::id_error(
                    "peer opened push stream without client MAX_PUSH_ID",
                ))
            }
            UniStreamKind::QpackEncoder => {
                if self.has_qpack_encoder {
                    return Err(H3ConnectionClose::stream_creation(
                        "peer opened duplicate QPACK encoder stream",
                    ));
                }
                self.has_qpack_encoder = true;
                Ok(UniStreamDecision::QpackEncoder)
            }
            UniStreamKind::QpackDecoder => {
                if self.has_qpack_decoder {
                    return Err(H3ConnectionClose::stream_creation(
                        "peer opened duplicate QPACK decoder stream",
                    ));
                }
                self.has_qpack_decoder = true;
                Ok(UniStreamDecision::QpackDecoder)
            }
            UniStreamKind::Unknown(_) => {
                //= references/rfc/rfc9114.txt#section-6.2
                //# Recipients of unknown stream types MUST
                //# either abort reading of the stream or discard incoming data without
                //# further processing.  If reading is aborted, the recipient SHOULD use
                //# the H3_STREAM_CREATION_ERROR error code or a reserved error code
                //# (Section 8.1).  The recipient MUST NOT consider unknown stream types
                //# to be a connection error of any kind.
                // RFC 9114 §10.5: bound unknown stream-type floods with H3_EXCESSIVE_LOAD.
                self.ignored_unknown_streams = self.ignored_unknown_streams.saturating_add(1);
                if self.ignored_unknown_streams > MAX_IGNORED_UNI_STREAMS {
                    return Err(H3ConnectionClose::excessive_load(
                        "peer flooded unknown HTTP/3 unidirectional streams",
                    ));
                }
                Ok(UniStreamDecision::Ignore)
            }
        }
    }
}

/// Validated events emitted by [`ControlStreamState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ControlEvent {
    /// Initial `SETTINGS` frame received and validated (RFC 9114 §7.2.4).
    Settings(PeerSettings),
    /// Validated `GOAWAY` frame received with monotonically non-increasing
    /// client-initiated bidirectional `last_stream_id` (RFC 9114 §§5.2, 7.2.6).
    GoAway { last_stream_id: u64 },
}

/// Pure Sans-IO state machine for the peer's HTTP/3 control stream (RFC 9114
/// §§5.2, 6.2.1, 7.2).
pub(crate) struct ControlStreamState {
    decoder: FrameDecoder,
    peer_settings: Option<PeerSettings>,
    goaway_id: Option<u64>,
    goaway_frames: u32,
    non_productive_frames: u32,
    non_productive_bytes: u64,
}

impl Default for ControlStreamState {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlStreamState {
    pub(crate) const fn new() -> Self {
        Self {
            decoder: FrameDecoder::new(),
            peer_settings: None,
            goaway_id: None,
            goaway_frames: 0,
            non_productive_frames: 0,
            non_productive_bytes: 0,
        }
    }

    /// Returns the validated peer settings once received.
    #[cfg(any(feature = "doh3", test))]
    pub(crate) const fn peer_settings(&self) -> Option<PeerSettings> {
        self.peer_settings
    }

    /// Returns the lowest validated `GOAWAY` stream ID received so far, if any.
    #[cfg(any(feature = "doh3", test))]
    pub(crate) const fn goaway_id(&self) -> Option<u64> {
        self.goaway_id
    }

    /// Feed a received byte chunk from the peer's control stream, appending any
    /// emitted [`ControlEvent`]s into `events`.
    pub(crate) fn feed(
        &mut self,
        mut input: Bytes,
        events: &mut Vec<ControlEvent>,
    ) -> Result<(), H3ConnectionClose> {
        while !input.is_empty() {
            let awaiting_settings = self.peer_settings.is_none();
            let non_productive_frames = &mut self.non_productive_frames;
            let non_productive_bytes = &mut self.non_productive_bytes;
            let Some(item) = self.decoder.decode_next(&mut input, |frame_type, length| {
                classify_control_frame(
                    frame_type,
                    length,
                    awaiting_settings,
                    non_productive_frames,
                    non_productive_bytes,
                )
            })?
            else {
                break;
            };

            let FrameItem::Buffered {
                frame_type,
                payload,
            } = item
            else {
                return Err(H3ConnectionClose::frame_unexpected(
                    "DATA frame is not permitted on HTTP/3 control stream",
                ));
            };

            match frame_type {
                FRAME_SETTINGS => {
                    let settings = PeerSettings::decode(&payload)?;
                    self.peer_settings = Some(settings);
                    self.non_productive_frames = 0;
                    self.non_productive_bytes = 0;
                    events.push(ControlEvent::Settings(settings));
                }
                FRAME_GOAWAY => {
                    let id = decode_single_varint_payload(&payload, "GOAWAY")?;
                    //= references/rfc/rfc9114.txt#section-7.2.6
                    //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
                    //# of any other type as a connection error of type H3_ID_ERROR.
                    // Client-initiated bidirectional QUIC stream IDs have low 2 bits == 0b00 (RFC 9000 §2.1).
                    if (id & 0x03) != 0 {
                        return Err(H3ConnectionClose::id_error(format!(
                            "GOAWAY frame carried non-client-bidirectional stream ID {id}"
                        )));
                    }
                    self.goaway_frames = self.goaway_frames.saturating_add(1);
                    if self.goaway_frames > MAX_GOAWAY_FRAMES {
                        return Err(H3ConnectionClose::excessive_load(
                            "peer flooded HTTP/3 GOAWAY frames",
                        ));
                    }
                    //= references/rfc/rfc9114.txt#section-5.2
                    //# Receiving a GOAWAY containing a larger identifier than previously
                    //# received MUST be treated as a connection error of type H3_ID_ERROR.
                    if let Some(prev) = self.goaway_id {
                        if id > prev {
                            return Err(H3ConnectionClose::id_error(format!(
                                "GOAWAY stream ID {id} increased above previous {prev}"
                            )));
                        }
                        if id == prev {
                            self.non_productive_frames =
                                self.non_productive_frames.saturating_add(1);
                            if self.non_productive_frames > MAX_NON_PRODUCTIVE_CONTROL_FRAMES {
                                return Err(H3ConnectionClose::excessive_load(
                                    "peer flooded redundant identical GOAWAY frames",
                                ));
                            }
                        } else {
                            self.non_productive_frames = 0;
                            self.non_productive_bytes = 0;
                        }
                    } else {
                        self.non_productive_frames = 0;
                        self.non_productive_bytes = 0;
                    }
                    self.goaway_id = Some(id);
                    events.push(ControlEvent::GoAway { last_stream_id: id });
                }
                FRAME_CANCEL_PUSH => {
                    let push_id = decode_single_varint_payload(&payload, "CANCEL_PUSH")?;
                    // RFC 9114 §7.2.3: client never sends MAX_PUSH_ID, so any
                    // push ID referenced by CANCEL_PUSH exceeds the allowed max.
                    return Err(H3ConnectionClose::id_error(format!(
                        "received CANCEL_PUSH for push ID {push_id} without client MAX_PUSH_ID"
                    )));
                }
                _ => {
                    return Err(H3ConnectionClose::frame_unexpected(format!(
                        "unexpected frame type 0x{frame_type:x} on HTTP/3 control stream"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Closure or reset of the peer's control stream is always a critical-stream
    /// connection error (RFC 9114 §6.2.1).
    pub(crate) fn on_eof(&self) -> H3ConnectionClose {
        //= references/rfc/rfc9114.txt#section-6.2.1
        //# If either control
        //# stream is closed at any point, this MUST be treated as a connection
        //# error of type H3_CLOSED_CRITICAL_STREAM.
        H3ConnectionClose::closed_critical_stream("peer closed HTTP/3 control stream")
    }
}

fn classify_control_frame(
    frame_type: u64,
    length: u64,
    awaiting_settings: bool,
    non_productive_frames: &mut u32,
    non_productive_bytes: &mut u64,
) -> Result<FrameAction, H3ConnectionClose> {
    if awaiting_settings {
        //= references/rfc/rfc9114.txt#section-6.2.1
        //# If the first frame of the control stream is any other frame
        //# type, this MUST be treated as a connection error of type
        //# H3_MISSING_SETTINGS.
        if frame_type != FRAME_SETTINGS {
            return Err(H3ConnectionClose::missing_settings(format!(
                "expected SETTINGS as first control frame, got frame type 0x{frame_type:x}"
            )));
        }
        if length > MAX_SETTINGS_FRAME_LEN {
            return Err(H3ConnectionClose::excessive_load(format!(
                "SETTINGS frame length {length} exceeds maximum {MAX_SETTINGS_FRAME_LEN}"
            )));
        }
        let len = usize::try_from(length).map_err(|_| {
            H3ConnectionClose::excessive_load("SETTINGS frame length exceeds platform usize")
        })?;
        return Ok(FrameAction::Buffer(len));
    }

    if is_reserved_h2_frame(frame_type) {
        return Err(H3ConnectionClose::frame_unexpected(format!(
            "received reserved HTTP/2 frame type 0x{frame_type:x} on control stream"
        )));
    }

    match frame_type {
        //= references/rfc/rfc9114.txt#section-7.2.4
        //# If an endpoint receives a second SETTINGS
        //# frame on the control stream, the endpoint MUST respond with a
        //# connection error of type H3_FRAME_UNEXPECTED.
        FRAME_SETTINGS => Err(H3ConnectionClose::frame_unexpected(
            "received duplicate SETTINGS frame on control stream",
        )),
        //= references/rfc/rfc9114.txt#section-7.2.5
        //# If a PUSH_PROMISE frame is received on the control stream, the client
        //# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.
        FRAME_PUSH_PROMISE | FRAME_DATA | FRAME_HEADERS | FRAME_MAX_PUSH_ID => {
            Err(H3ConnectionClose::frame_unexpected(format!(
                "frame type 0x{frame_type:x} is not permitted on HTTP/3 control stream"
            )))
        }
        FRAME_GOAWAY | FRAME_CANCEL_PUSH => {
            if length == 0 || length > 8 {
                return Err(H3ConnectionClose::frame_error(format!(
                    "control frame 0x{frame_type:x} payload length {length} is invalid for a single varint"
                )));
            }
            Ok(FrameAction::Buffer(length as usize))
        }
        // RFC 9114 §7.2.8 / §9: unknown and GREASE frames MUST be ignored,
        // subject to RFC 9114 §10.5 non-productive frame-count and payload-byte
        // flood protection.
        _ => {
            *non_productive_frames = non_productive_frames.saturating_add(1);
            if *non_productive_frames > MAX_NON_PRODUCTIVE_CONTROL_FRAMES {
                return Err(H3ConnectionClose::excessive_load(
                    "peer flooded unknown or GREASE HTTP/3 control frames",
                ));
            }
            *non_productive_bytes = non_productive_bytes.saturating_add(length);
            if *non_productive_bytes > MAX_NON_PRODUCTIVE_CONTROL_BYTES {
                return Err(H3ConnectionClose::excessive_load(
                    "peer sent oversized unknown or GREASE HTTP/3 control frame",
                ));
            }
            Ok(FrameAction::Skip)
        }
    }
}
