//! Zero-TLS, deterministic Sans-IO fuzz harness for `h3_proto`.

use std::collections::HashSet;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};

use super::control::{
    ControlEvent, ControlStreamState, MAX_GOAWAY_FRAMES, MAX_IGNORED_UNI_STREAMS,
    MAX_NON_PRODUCTIVE_CONTROL_BYTES, MAX_NON_PRODUCTIVE_CONTROL_FRAMES, PeerUniStreams,
    UniStreamDecision, UniStreamHeaderDecoder, UniStreamKind,
};
use super::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use super::frame::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem,
    decode_single_varint_payload, encode_data_header, encode_headers_frame, is_reserved_h2_frame,
};
use super::headers::{
    decode_response_headers, decode_response_trailers, encode_request_headers,
    encode_request_trailers, response_forbids_content, validate_h3_request_head,
    validate_h3_request_trailers,
};
use super::qpack::{
    DecodeSectionOutcome, DecoderStreamValidator, EncoderStreamValidator, Indexing,
    MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS, MAX_UNPROMPTED_DECODER_CANCELLATIONS,
    decode_field_section, encode_empty_prefix, encode_field_line, encode_prefixed_int,
    static_table::{STATIC_TABLE, STATIC_TABLE_LEN, StaticMatch, lookup as static_lookup},
};
use super::settings::{
    LocalSettings, MAX_SETTINGS_FRAME_LEN, PRESENT_ENABLE_CONNECT_PROTOCOL, PRESENT_H3_DATAGRAM,
    PRESENT_MAX_FIELD_SECTION_SIZE, PRESENT_QPACK_BLOCKED_STREAMS,
    PRESENT_QPACK_MAX_TABLE_CAPACITY, PeerSettings, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM, SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY, is_reserved_h2_setting,
};
use super::stream::{
    MAX_INTERIM_RESPONSES, MAX_NON_PRODUCTIVE_STREAM_BYTES, MAX_NON_PRODUCTIVE_STREAM_FRAMES,
    ResponseEvent, ResponseStream,
};
use super::varint::{self, MAX_VARINT, VarIntDecoder};

/// Structured HTTP/3 frame spec for `frame.rs` and `control.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct FuzzFrameSpec {
    pub frame_type: u64,
    pub payload: Vec<u8>,
}

/// Structured HTTP/3 `SETTINGS` entry spec for `settings.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct FuzzSettingSpec {
    pub id: u64,
    pub value: u64,
}

/// Structured response stream event for `stream.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub enum FuzzStreamStep {
    RawFrame(FuzzFrameSpec),
    Interim(u16),
    FinalHead {
        status: u16,
        headers: Vec<(String, String, bool)>,
    },
    Data(Vec<u8>),
    EmptyData,
    Trailers(Vec<(String, String, bool)>),
    Grease {
        slot: u8,
        len: u16,
    },
    ReservedH2(u8),
    PushPromise(Vec<u8>),
    ControlFrame(u8),
}

fn push_frame(out: &mut Vec<u8>, frame_type: u64, payload: &[u8]) {
    let clamped_type = frame_type.min(MAX_VARINT);
    let _ = varint::encode_vec(clamped_type, out);
    let _ = varint::encode_vec(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn encode_varint_bytes(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let _ = varint::encode_vec(value.min(MAX_VARINT), &mut out);
    out
}

fn encode_non_minimal_varint(value: u64, width_idx: u8) -> Vec<u8> {
    let val = value.min(MAX_VARINT);
    let width = match width_idx % 4 {
        0 => 1usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if width == 1 && val < (1u64 << 6) {
        return vec![val as u8];
    }
    if width <= 2 && val < (1u64 << 14) {
        return ((val as u16) | 0x4000).to_be_bytes().to_vec();
    }
    if width <= 4 && val < (1u64 << 30) {
        return ((val as u32) | 0x8000_0000).to_be_bytes().to_vec();
    }
    (val | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
}

fn encode_qpack_fields(fields: &[(String, String, bool)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_empty_prefix(&mut out);
    for (name, value, sensitive) in fields.iter().take(24) {
        let indexing = if *sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(&mut out, name.as_bytes(), value.as_bytes(), indexing);
    }
    out
}

fn method_from_idx(idx: u8) -> Method {
    match idx % 6 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        4 => Method::DELETE,
        _ => Method::CONNECT,
    }
}

/// Fuzz RFC 9000 §16 QUIC varint roundtrip, non-minimal encodings, overflow
/// boundaries, and arbitrary chunk-split invariance (`varint.rs`).
pub fn fuzz_varint_invariants(
    values: &[u64],
    non_minimal_widths: &[u8],
    data: &[u8],
    splits: &[u8],
) {
    // 1. Canonical boundary roundtrips including MAX_VARINT and MAX_VARINT + 1.
    for &boundary in &[
        0u64,
        1,
        63,
        64,
        16_383,
        16_384,
        (1u64 << 30) - 1,
        1u64 << 30,
        MAX_VARINT,
    ] {
        let Some((encoded, len)) = varint::encode_to_array(boundary) else {
            unreachable!("valid varint {boundary} must encode");
        };
        assert_eq!(varint::decode(&encoded[..len]), Some((boundary, len)));
        for trunc in 0..len {
            assert_eq!(varint::decode(&encoded[..trunc]), None);
        }
    }
    assert_eq!(varint::encode_to_array(MAX_VARINT + 1), None);
    let mut unchanged = vec![0xaa, 0xbb];
    assert!(!varint::encode_vec(MAX_VARINT + 1, &mut unchanged));
    assert_eq!(unchanged, vec![0xaa, 0xbb]);

    // 2. Arbitrary value roundtrips and non-minimal encodings.
    for (idx, &raw) in values.iter().take(24).enumerate() {
        let masked = raw & MAX_VARINT;
        let Some((encoded, min_len)) = varint::encode_to_array(masked) else {
            unreachable!("masked varint {masked} must encode");
        };
        assert_eq!(varint::decode(&encoded[..min_len]), Some((masked, min_len)));
        let mut vec_out = Vec::new();
        assert!(varint::encode_vec(masked, &mut vec_out));
        assert_eq!(&vec_out[..], &encoded[..min_len]);

        let width_idx = non_minimal_widths.get(idx).copied().unwrap_or(3);
        let non_min = encode_non_minimal_varint(masked, width_idx);
        assert!(non_min.len() >= min_len);
        assert_eq!(varint::decode(&non_min), Some((masked, non_min.len())));
        for trunc in 0..non_min.len() {
            assert_eq!(varint::decode(&non_min[..trunc]), None);
        }
    }

    // 3. Raw varint decoding and streaming chunk-boundary invariance.
    fuzz_varint_and_framing(data, splits);
}

/// Fuzz RFC 9000 §16 QUIC varint roundtrip and arbitrary chunk-split invariance.
pub fn fuzz_varint_and_framing(data: &[u8], split_sizes: &[u8]) {
    if data.is_empty() {
        return;
    }
    if let Some((val, consumed)) = varint::decode(data) {
        let encoded = varint::encode_to_array(val);
        assert!(encoded.is_some());
        if let Some((encoded, len)) = encoded {
            assert!(len <= consumed);
            assert_eq!(varint::decode(&encoded[..len]), Some((val, len)));
            let data_hdr = encode_data_header(val);
            assert!(data_hdr.is_some());
            if let Some((hdr, hdr_len)) = data_hdr {
                assert_eq!(hdr[0], FRAME_DATA as u8);
                assert_eq!(hdr_len, 1 + len);
            }
        }
    }

    let mut whole = VarIntDecoder::new();
    let mut whole_vals = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let (decoded, consumed) = whole.feed(&data[pos..]);
        pos += consumed;
        if let Some(v) = decoded {
            whole_vals.push(v);
        }
        if consumed == 0 {
            break;
        }
    }

    let mut split = VarIntDecoder::new();
    let mut split_vals = Vec::new();
    let mut offset = 0usize;
    let mut step = 0usize;
    while offset < data.len() {
        let n = usize::from(split_sizes.get(step).copied().unwrap_or(1)).max(1);
        step += 1;
        let end = offset.saturating_add(n).min(data.len());
        let mut sub = offset;
        while sub < end {
            let (decoded, consumed) = split.feed(&data[sub..end]);
            sub += consumed;
            if let Some(v) = decoded {
                split_vals.push(v);
            }
            if consumed == 0 {
                break;
            }
        }
        offset = end;
    }
    assert_eq!(whole_vals, split_vals);
    assert_eq!(whole.has_partial_bytes(), split.has_partial_bytes());

    let run_frames = |chunks: &[Bytes]| -> (Vec<FrameItem>, bool) {
        let mut dec = FrameDecoder::new();
        let mut out = Vec::new();
        for chunk in chunks {
            let mut buf = chunk.clone();
            while let Ok(Some(item)) = dec.decode_next(&mut buf, |ft, len| -> Result<_, ()> {
                match ft {
                    FRAME_DATA => Ok(FrameAction::StreamData),
                    FRAME_HEADERS | FRAME_SETTINGS | FRAME_GOAWAY if len <= 4096 => {
                        Ok(FrameAction::Buffer(len as usize))
                    }
                    _ => Ok(FrameAction::Skip),
                }
            }) {
                out.push(item);
            }
        }
        (out, dec.on_eof().is_ok())
    };

    let whole_chunks = [Bytes::copy_from_slice(data)];
    let mut split_chunks = Vec::new();
    let mut offset = 0usize;
    let mut step = 0usize;
    while offset < data.len() {
        let n = usize::from(split_sizes.get(step).copied().unwrap_or(1)).max(1);
        step += 1;
        let end = offset.saturating_add(n).min(data.len());
        split_chunks.push(Bytes::copy_from_slice(&data[offset..end]));
        offset = end;
    }
    let (a_items, a_eof) = run_frames(&whole_chunks);
    let (b_items, b_eof) = run_frames(&split_chunks);
    assert_eq!(a_eof, b_eof);
    let flatten = |items: Vec<FrameItem>| -> (Vec<u8>, Vec<(u64, Bytes)>) {
        let mut data_bytes = Vec::new();
        let mut buffered = Vec::new();
        for item in items {
            match item {
                FrameItem::Data(chunk) => data_bytes.extend_from_slice(&chunk),
                FrameItem::EmptyData => {}
                FrameItem::Buffered {
                    frame_type,
                    payload,
                } => buffered.push((frame_type, payload)),
            }
        }
        (data_bytes, buffered)
    };
    assert_eq!(flatten(a_items), flatten(b_items));
}

/// Fuzz RFC 9114 §7 frame encoding, decoding, reserved HTTP/2 frame checks,
/// GREASE/unknown frame skipping (`0x41`/`0x54` included), and single-varint
/// payload validation (`frame.rs`).
pub fn fuzz_frame_invariants(frames: &[FuzzFrameSpec], raw_payload: &[u8], split_sizes: &[u8]) {
    // 1. Validate reserved HTTP/2 frame registry and single-varint payloads.
    for reserved in [0x02u64, 0x06, 0x08, 0x09] {
        assert!(is_reserved_h2_frame(reserved));
    }
    for allowed in [
        FRAME_DATA,
        FRAME_HEADERS,
        FRAME_CANCEL_PUSH,
        FRAME_SETTINGS,
        FRAME_PUSH_PROMISE,
        FRAME_GOAWAY,
        FRAME_MAX_PUSH_ID,
        0x21,
        0x41,
        0x54,
    ] {
        assert!(!is_reserved_h2_frame(allowed));
    }

    match decode_single_varint_payload(raw_payload, "FUZZ") {
        Ok(val) => {
            let Some((_, consumed)) = varint::decode(raw_payload) else {
                unreachable!("decode_single_varint_payload succeeded without varint");
            };
            assert_eq!(consumed, raw_payload.len());
            assert!(val <= MAX_VARINT);
        }
        Err(close) => {
            assert_eq!(close.code, H3ErrorCode::H3_FRAME_ERROR);
        }
    }
    // Truncated & trailing payload probes.
    assert_eq!(
        decode_single_varint_payload(&[], "GOAWAY")
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_FRAME_ERROR)
    );
    assert_eq!(
        decode_single_varint_payload(&[0x04, 0x00], "GOAWAY")
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_FRAME_ERROR)
    );

    // 2. Roundtrip encode_headers_frame and encode_data_header.
    if raw_payload.len() <= 4096
        && let Some(mut framed) = encode_headers_frame(raw_payload)
    {
        let mut dec = FrameDecoder::new();
        let item = dec.decode_next(&mut framed, |ft, len| -> Result<_, ()> {
            assert_eq!(ft, FRAME_HEADERS);
            assert_eq!(len, raw_payload.len() as u64);
            Ok(FrameAction::Buffer(len as usize))
        });
        assert!(matches!(
            item,
            Ok(Some(FrameItem::Buffered { frame_type: FRAME_HEADERS, ref payload }))
                if payload.as_ref() == raw_payload
        ));
        assert!(framed.is_empty());
        assert!(dec.on_eof().is_ok());
    }

    // 3. Serialize structured frames (including GREASE, 0x41, 0x54, reserved H2,
    //    0-length DATA, PUSH_PROMISE, CANCEL_PUSH, MAX_PUSH_ID) and verify
    //    chunk-boundary invariance.
    let mut wire = Vec::new();
    for spec in frames.iter().take(24) {
        let len = spec.payload.len().min(512);
        push_frame(&mut wire, spec.frame_type, &spec.payload[..len]);
    }
    fuzz_varint_and_framing(&wire, split_sizes);

    // Ensure truncated payload at EOF always produces H3_FRAME_ERROR.
    if !wire.is_empty() {
        let mut dec = FrameDecoder::new();
        let mut truncated = Bytes::copy_from_slice(&wire[..wire.len() - 1]);
        let _ = dec.decode_next(&mut truncated, |ft, len| -> Result<_, ()> {
            match ft {
                FRAME_DATA => Ok(FrameAction::StreamData),
                FRAME_HEADERS | FRAME_SETTINGS | FRAME_GOAWAY | FRAME_CANCEL_PUSH
                | FRAME_PUSH_PROMISE | FRAME_MAX_PUSH_ID
                    if len <= 4096 =>
                {
                    Ok(FrameAction::Buffer(len as usize))
                }
                _ => Ok(FrameAction::Skip),
            }
        });
        if truncated.is_empty() {
            let _ = dec.on_eof().inspect_err(|close| {
                assert_eq!(close.code, H3ErrorCode::H3_FRAME_ERROR);
            });
        }
    }
}

/// Fuzz RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220 §3, and RFC 9297 §2.1.1
/// `SETTINGS` decoding, validation, and preface roundtrip (`settings.rs`).
pub fn fuzz_settings_invariants(
    entries: &[FuzzSettingSpec],
    raw_payload: &[u8],
    local_max_hdr: u64,
) {
    // 1. Raw decoding check.
    if let Err(close) = PeerSettings::decode(raw_payload) {
        assert!(
            close.code == H3ErrorCode::H3_FRAME_ERROR
                || close.code == H3ErrorCode::H3_SETTINGS_ERROR
        );
    }

    // 2. Structured encoding + expected outcome oracle.
    let mut payload = Vec::new();
    let mut seen = HashSet::new();
    let mut expect_err: Option<H3ErrorCode> = None;
    let mut expect_settings = PeerSettings::default();

    for spec in entries.iter().take(24) {
        let id = spec.id & MAX_VARINT;
        let value = spec.value & MAX_VARINT;
        let _ = varint::encode_vec(id, &mut payload);
        let _ = varint::encode_vec(value, &mut payload);

        if expect_err.is_none() {
            if is_reserved_h2_setting(id) || !seen.insert(id) {
                expect_err = Some(H3ErrorCode::H3_SETTINGS_ERROR);
                continue;
            }
            match id {
                SETTINGS_QPACK_MAX_TABLE_CAPACITY => {
                    expect_settings.present_mask |= PRESENT_QPACK_MAX_TABLE_CAPACITY;
                    expect_settings.qpack_max_table_capacity = value;
                }
                SETTINGS_MAX_FIELD_SECTION_SIZE => {
                    expect_settings.present_mask |= PRESENT_MAX_FIELD_SECTION_SIZE;
                    expect_settings.max_field_section_size = Some(value);
                }
                SETTINGS_QPACK_BLOCKED_STREAMS => {
                    expect_settings.present_mask |= PRESENT_QPACK_BLOCKED_STREAMS;
                    expect_settings.qpack_blocked_streams = value;
                }
                SETTINGS_ENABLE_CONNECT_PROTOCOL => match value {
                    0 => {
                        expect_settings.present_mask |= PRESENT_ENABLE_CONNECT_PROTOCOL;
                        expect_settings.enable_connect_protocol = false;
                    }
                    1 => {
                        expect_settings.present_mask |= PRESENT_ENABLE_CONNECT_PROTOCOL;
                        expect_settings.enable_connect_protocol = true;
                    }
                    _ => expect_err = Some(H3ErrorCode::H3_SETTINGS_ERROR),
                },
                SETTINGS_H3_DATAGRAM => match value {
                    0 => {
                        expect_settings.present_mask |= PRESENT_H3_DATAGRAM;
                        expect_settings.enable_h3_datagram = false;
                    }
                    1 => {
                        expect_settings.present_mask |= PRESENT_H3_DATAGRAM;
                        expect_settings.enable_h3_datagram = true;
                    }
                    _ => expect_err = Some(H3ErrorCode::H3_SETTINGS_ERROR),
                },
                _ => {}
            }
        }
    }

    match (PeerSettings::decode(&payload), expect_err) {
        (Ok(actual), None) => assert_eq!(actual, expect_settings),
        (Err(close), Some(expected_code)) => assert_eq!(close.code, expected_code),
        (Ok(_), Some(expected_code)) => {
            unreachable!(
                "PeerSettings::decode unexpectedly accepted payload expecting {expected_code:?}"
            );
        }
        (Err(close), None) => {
            unreachable!("PeerSettings::decode unexpectedly rejected valid payload: {close:?}");
        }
    }

    // 3. LocalSettings preface roundtrip including MAX_VARINT clamping.
    let mut preface = LocalSettings {
        max_field_section_size: local_max_hdr,
    }
    .encode_control_stream_preface();
    let mut uni_dec = UniStreamHeaderDecoder::new();
    assert_eq!(uni_dec.decode(&mut preface), Some(UniStreamKind::Control));
    let mut ctrl = ControlStreamState::new();
    let mut events = Vec::new();
    assert!(ctrl.feed(preface, &mut events).is_ok());
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0],
        ControlEvent::Settings(PeerSettings {
            max_field_section_size: Some(local_max_hdr.min(MAX_VARINT)),
            present_mask: PRESENT_MAX_FIELD_SECTION_SIZE,
            ..PeerSettings::default()
        })
    );

    // 4. Exercise 0-RTT settings compatibility validation against decoded settings.
    if let Ok(actual) = PeerSettings::decode(&payload) {
        assert!(PeerSettings::validate_zero_rtt_compatibility(actual, actual).is_ok());
        let _ = PeerSettings::validate_zero_rtt_compatibility(actual, PeerSettings::default());
        let _ = PeerSettings::validate_zero_rtt_compatibility(PeerSettings::default(), actual);
    }
}

/// Fuzz RFC 9114 control stream, peer uni-stream classification, and RFC 9204
/// QPACK encoder/decoder unidirectional stream validators (`control.rs`).
pub fn fuzz_control_and_uni_streams(data: &[u8], split_sizes: &[u8]) {
    let mut control = ControlStreamState::new();
    let mut events = Vec::new();
    let mut offset = 0usize;
    let mut step = 0usize;
    let mut last_goaway: Option<u64> = None;

    while offset < data.len() {
        let n = usize::from(split_sizes.get(step).copied().unwrap_or(1)).max(1);
        step += 1;
        let end = offset.saturating_add(n).min(data.len());
        if control
            .feed(Bytes::copy_from_slice(&data[offset..end]), &mut events)
            .is_err()
        {
            break;
        }
        for ev in events.drain(..) {
            if let ControlEvent::GoAway { last_stream_id } = ev {
                assert_eq!(last_stream_id & 0x03, 0);
                if let Some(prev) = last_goaway {
                    assert!(last_stream_id <= prev);
                }
                last_goaway = Some(last_stream_id);
            }
        }
        offset = end;
    }

    // Exercise LocalSettings preface roundtrip through UniStreamHeaderDecoder + ControlStreamState.
    let mut preface = LocalSettings::default().encode_control_stream_preface();
    let mut uni_dec = UniStreamHeaderDecoder::new();
    let kind = uni_dec.decode(&mut preface);
    assert!(kind.is_some());
    if let Some(kind) = kind {
        let mut tracker = PeerUniStreams::default();
        assert!(tracker.accept(kind).is_ok());
        let mut preface_ctrl = ControlStreamState::new();
        let mut preface_events = Vec::new();
        assert!(preface_ctrl.feed(preface, &mut preface_events).is_ok());
        assert_eq!(preface_events.len(), 1);
    }

    // Exercise PeerUniStreams classification across arbitrary decoded stream
    // types and pre-header aborted stream tracking (RFC 9114 §§4.6, 6.2, 10.5).
    let mut tracker = PeerUniStreams::default();
    let mut saw_control = false;
    let mut saw_enc = false;
    let mut saw_dec = false;
    let mut ignored = 0u32;
    let mut uni_bytes = Bytes::copy_from_slice(data);
    while !uni_bytes.is_empty() {
        let mut hdr = UniStreamHeaderDecoder::new();
        let Some(kind) = hdr.decode(&mut uni_bytes) else {
            break;
        };
        match tracker.accept(kind) {
            Ok(UniStreamDecision::Control) => {
                assert!(!saw_control);
                saw_control = true;
            }
            Ok(UniStreamDecision::QpackEncoder) => {
                assert!(!saw_enc);
                saw_enc = true;
            }
            Ok(UniStreamDecision::QpackDecoder) => {
                assert!(!saw_dec);
                saw_dec = true;
            }
            Ok(UniStreamDecision::Ignore) => {
                assert!(matches!(kind, UniStreamKind::Unknown(_)));
                ignored += 1;
                assert!(ignored <= MAX_IGNORED_UNI_STREAMS);
            }
            Err(close) => match kind {
                UniStreamKind::Push => assert_eq!(close.code, H3ErrorCode::H3_ID_ERROR),
                UniStreamKind::Control
                | UniStreamKind::QpackEncoder
                | UniStreamKind::QpackDecoder => {
                    assert_eq!(close.code, H3ErrorCode::H3_STREAM_CREATION_ERROR);
                }
                UniStreamKind::Unknown(_) => {
                    assert_eq!(close.code, H3ErrorCode::H3_EXCESSIVE_LOAD);
                    break;
                }
            },
        }
    }

    let mut aborted_tracker = PeerUniStreams::default();
    let abort_count = split_sizes
        .first()
        .map_or(0usize, |&b| usize::from(b))
        .min((MAX_IGNORED_UNI_STREAMS as usize) + 4);
    for idx in 0..abort_count {
        let res = aborted_tracker.record_aborted_before_type();
        if idx < MAX_IGNORED_UNI_STREAMS as usize {
            assert!(res.is_ok());
        } else {
            assert_eq!(
                res.err().map(|c| c.code),
                Some(H3ErrorCode::H3_EXCESSIVE_LOAD)
            );
        }
    }

    // Exercise direct PeerSettings, QPACK encoder stream, and QPACK decoder stream validators.
    let _ = PeerSettings::decode(data);
    assert_eq!(
        control.on_eof().code,
        H3ErrorCode::H3_CLOSED_CRITICAL_STREAM
    );
    let mut enc_val = EncoderStreamValidator::default();
    let _ = enc_val.feed(data);
    assert_eq!(
        enc_val.on_eof().code,
        H3ErrorCode::H3_CLOSED_CRITICAL_STREAM
    );
    let mut dec_val = DecoderStreamValidator::default();
    let _ = dec_val.feed(data);
    assert_eq!(
        dec_val.on_eof().code,
        H3ErrorCode::H3_CLOSED_CRITICAL_STREAM
    );
}

/// Fuzz structured RFC 9114 §6.2 / §7.2 control-stream state transitions:
/// missing/duplicate/oversized `SETTINGS`, `GOAWAY` monotonicity & floods,
/// `CANCEL_PUSH`, reserved HTTP/2 frames, unknown/GREASE floods, and push
/// stream rejection (`control.rs`).
pub fn fuzz_control_structured_sequence(
    frames: &[FuzzFrameSpec],
    split_sizes: &[u8],
    flood_mode: u8,
) {
    // 1. Structured control sequence after valid SETTINGS or raw from byte 0.
    let mut wire = Vec::new();
    if flood_mode & 1 == 0 {
        push_frame(&mut wire, FRAME_SETTINGS, &[]);
    }
    for spec in frames.iter().take(24) {
        let len = spec.payload.len().min(256);
        push_frame(&mut wire, spec.frame_type, &spec.payload[..len]);
    }
    fuzz_control_and_uni_streams(&wire, split_sizes);

    // 2. Targeted protocol boundary probes.
    let mut ctrl = ControlStreamState::new();
    let mut events = Vec::new();
    // Non-SETTINGS first frame -> H3_MISSING_SETTINGS.
    let mut unexpected_first = Vec::new();
    push_frame(&mut unexpected_first, FRAME_GOAWAY, &[0x00]);
    assert_eq!(
        ctrl.feed(Bytes::from(unexpected_first), &mut events)
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_MISSING_SETTINGS)
    );

    // Oversized SETTINGS -> H3_EXCESSIVE_LOAD.
    let mut huge_settings = Vec::new();
    let _ = varint::encode_vec(FRAME_SETTINGS, &mut huge_settings);
    let _ = varint::encode_vec(MAX_SETTINGS_FRAME_LEN + 1, &mut huge_settings);
    let mut ctrl = ControlStreamState::new();
    assert_eq!(
        ctrl.feed(Bytes::from(huge_settings), &mut events)
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_EXCESSIVE_LOAD)
    );

    // Duplicate SETTINGS -> H3_FRAME_UNEXPECTED.
    let mut dup_settings = Vec::new();
    push_frame(&mut dup_settings, FRAME_SETTINGS, &[]);
    push_frame(&mut dup_settings, FRAME_SETTINGS, &[]);
    let mut ctrl = ControlStreamState::new();
    assert_eq!(
        ctrl.feed(Bytes::from(dup_settings), &mut events)
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_FRAME_UNEXPECTED)
    );

    // Specific flood modes bounded tightly.
    match flood_mode % 5 {
        0 => {
            // Identical redundant GOAWAY flood -> H3_EXCESSIVE_LOAD.
            let mut ctrl = ControlStreamState::new();
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_SETTINGS, &[]);
            for _ in 0..=(MAX_NON_PRODUCTIVE_CONTROL_FRAMES + 1) {
                push_frame(&mut buf, FRAME_GOAWAY, &encode_varint_bytes(8));
            }
            let err = ctrl.feed(Bytes::from(buf), &mut events).err();
            assert_eq!(err.map(|c| c.code), Some(H3ErrorCode::H3_EXCESSIVE_LOAD));
        }
        1 => {
            // Strictly decreasing GOAWAY flood -> H3_EXCESSIVE_LOAD after MAX_GOAWAY_FRAMES.
            let mut ctrl = ControlStreamState::new();
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_SETTINGS, &[]);
            for i in 0..=(MAX_GOAWAY_FRAMES + 1) {
                let id = ((MAX_GOAWAY_FRAMES + 2 - i) as u64) * 4;
                push_frame(&mut buf, FRAME_GOAWAY, &encode_varint_bytes(id));
            }
            let err = ctrl.feed(Bytes::from(buf), &mut events).err();
            assert_eq!(err.map(|c| c.code), Some(H3ErrorCode::H3_EXCESSIVE_LOAD));
        }
        2 => {
            // Non-productive GREASE frame-count flood -> H3_EXCESSIVE_LOAD.
            let mut ctrl = ControlStreamState::new();
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_SETTINGS, &[]);
            for i in 0..=(MAX_NON_PRODUCTIVE_CONTROL_FRAMES + 1) {
                let grease = 0x1f * u64::from(i) + 0x21;
                push_frame(&mut buf, grease, &[]);
            }
            let err = ctrl.feed(Bytes::from(buf), &mut events).err();
            assert_eq!(err.map(|c| c.code), Some(H3ErrorCode::H3_EXCESSIVE_LOAD));
        }
        3 => {
            // Non-productive skipped-byte flood -> H3_EXCESSIVE_LOAD.
            let mut ctrl = ControlStreamState::new();
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_SETTINGS, &[]);
            let _ = varint::encode_vec(0x21, &mut buf);
            let _ = varint::encode_vec(MAX_NON_PRODUCTIVE_CONTROL_BYTES + 1, &mut buf);
            let err = ctrl.feed(Bytes::from(buf), &mut events).err();
            assert_eq!(err.map(|c| c.code), Some(H3ErrorCode::H3_EXCESSIVE_LOAD));
        }
        _ => {
            // Duplicate Push / Control / QPACK uni streams -> RFC errors.
            let mut tracker = PeerUniStreams::default();
            assert_eq!(
                tracker.accept(UniStreamKind::Push).err().map(|c| c.code),
                Some(H3ErrorCode::H3_ID_ERROR)
            );
            for kind in [
                UniStreamKind::Control,
                UniStreamKind::QpackEncoder,
                UniStreamKind::QpackDecoder,
            ] {
                assert!(tracker.accept(kind).is_ok());
                assert_eq!(
                    tracker.accept(kind).err().map(|c| c.code),
                    Some(H3ErrorCode::H3_STREAM_CREATION_ERROR)
                );
            }
        }
    }
}

/// Fuzz RFC 9204 QPACK static table, field-section decoding/encoding, integer
/// prefix overflow, dynamic-table rejection, and QPACK encoder/decoder stream
/// validators (`qpack/{mod,static_table}.rs`).
pub fn fuzz_qpack_invariants(
    fields: &[(String, String, bool)],
    raw_section: &[u8],
    raw_enc_stream: &[u8],
    raw_dec_stream: &[u8],
    max_field_section_size: u64,
    opened_streams: u64,
    table_idx_probe: u8,
) {
    let cap = max_field_section_size.min(64 * 1024);

    // 1. Static table lookup consistency check.
    let idx = usize::from(table_idx_probe) % STATIC_TABLE_LEN;
    let (sname, sval) = STATIC_TABLE[idx];
    match static_lookup(sname, sval) {
        StaticMatch::Exact(found) => {
            assert_eq!(STATIC_TABLE[usize::from(found)], (sname, sval));
        }
        other => {
            assert!(
                matches!(other, StaticMatch::Exact(_)),
                "static_lookup failed exact match for index {idx}: {other:?}"
            );
        }
    }
    for (name, value, _) in fields.iter().take(12) {
        match static_lookup(name.as_bytes(), value.as_bytes()) {
            StaticMatch::Exact(i) => {
                assert_eq!(
                    STATIC_TABLE[usize::from(i)],
                    (name.as_bytes(), value.as_bytes())
                );
            }
            StaticMatch::NameOnly(i) => {
                assert_eq!(STATIC_TABLE[usize::from(i)].0, name.as_bytes());
                assert_ne!(STATIC_TABLE[usize::from(i)].1, value.as_bytes());
            }
            StaticMatch::None => {
                assert!(!STATIC_TABLE.iter().any(|(n, _)| *n == name.as_bytes()));
            }
        }
    }

    // 2. Raw QPACK field section decode with strict size/error invariants.
    match decode_field_section(raw_section, cap, |_n, _v, _i| Ok::<(), ()>(())) {
        Ok(()) => {}
        Err(DecodeSectionOutcome::Connection(close)) => {
            assert_eq!(close.code, H3ErrorCode::QPACK_DECOMPRESSION_FAILED);
        }
        Err(DecodeSectionOutcome::TooLarge {
            actual_size,
            max_size,
        }) => {
            assert_eq!(max_size, cap);
            assert!(actual_size > cap);
        }
        Err(DecodeSectionOutcome::Callback(())) => unreachable!(),
    }

    // 3. Structured roundtrip across static exact, static name-only, literal,
    //    Huffman, raw, and NeverIndexed, checking exact boundary enforcement.
    let mut encoded = Vec::new();
    encode_empty_prefix(&mut encoded);
    let mut expected_total = 0u64;
    for (name, value, sensitive) in fields.iter().take(16) {
        let indexing = if *sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(&mut encoded, name.as_bytes(), value.as_bytes(), indexing);
        expected_total = expected_total
            .saturating_add(name.len() as u64)
            .saturating_add(value.len() as u64)
            .saturating_add(32);
    }

    let mut count = 0usize;
    let exact_res = decode_field_section(&encoded, expected_total, |n, v, indexing| {
        let (ek, ev, es) = &fields[count];
        assert_eq!(n, ek.as_bytes());
        assert_eq!(v, ev.as_bytes());
        if *es {
            assert_eq!(indexing, Indexing::NeverIndexed);
        }
        count += 1;
        Ok::<(), ()>(())
    });
    assert!(exact_res.is_ok());
    assert_eq!(count, fields.len().min(16));

    if expected_total > 0 {
        let too_small =
            decode_field_section(&encoded, expected_total - 1, |_, _, _| Ok::<(), ()>(()));
        assert!(matches!(
            too_small,
            Err(DecodeSectionOutcome::TooLarge {
                max_size,
                ..
            }) if max_size == expected_total - 1
        ));
    }

    // 4. Prefixed integer encoding boundary & dynamic-table rejection probes.
    for prefix_bits in [3u8, 4, 6, 7, 8] {
        let mut buf = Vec::new();
        encode_prefixed_int(&mut buf, 0x00, prefix_bits, cap);
        assert!(!buf.is_empty());
    }
    for invalid_dynamic in [
        &[0x01u8, 0x00][..],       // Required Insert Count != 0
        &[0x00, 0x80],             // Sign = 1 with RIC = 0
        &[0x00, 0x00, 0x80],       // Dynamic indexed field line
        &[0x00, 0x00, 0x40],       // Dynamic name reference
        &[0x00, 0x00, 0x10],       // Post-base indexed
        &[0x00, 0x00, 0x00],       // Post-base name reference
        &[0x00, 0x00, 0xff, 0x24], // Static index 99 (out of range)
        &[
            0x00, 0x00, 0xff, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ],
    ] {
        let res = decode_field_section(invalid_dynamic, u64::MAX, |_, _, _| Ok::<(), ()>(()));
        assert!(matches!(
            res,
            Err(DecodeSectionOutcome::Connection(close))
                if close.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
        ));
    }

    // 5. EncoderStreamValidator (0x20 valid up to cap, flood -> H3_EXCESSIVE_LOAD).
    let mut enc = EncoderStreamValidator::default();
    if let Err(close) = enc.feed(raw_enc_stream) {
        assert!(
            close.code == H3ErrorCode::QPACK_ENCODER_STREAM_ERROR
                || close.code == H3ErrorCode::H3_EXCESSIVE_LOAD
        );
    }
    let mut enc_flood = EncoderStreamValidator::default();
    let flood_bytes = vec![0x20u8; (MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS as usize) + 1];
    assert_eq!(
        enc_flood.feed(&flood_bytes).err().map(|c| c.code),
        Some(H3ErrorCode::H3_EXCESSIVE_LOAD)
    );
    assert_eq!(enc.on_eof().code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);

    // 6. DecoderStreamValidator (Section Ack, Insert Count Increment, Stream Cancellation).
    let opened_clamped = opened_streams.min(32);
    let mut dec = DecoderStreamValidator::default();
    if let Err(close) = dec.feed_with_opened_streams(raw_dec_stream, opened_clamped) {
        assert!(
            close.code == H3ErrorCode::QPACK_DECODER_STREAM_ERROR
                || close.code == H3ErrorCode::H3_EXCESSIVE_LOAD
        );
    }
    let mut dec_flood = DecoderStreamValidator::default();
    let cancel_budget = MAX_UNPROMPTED_DECODER_CANCELLATIONS.saturating_add(opened_clamped);
    let cancels = vec![0x40u8; (cancel_budget as usize) + 1];
    assert_eq!(
        dec_flood
            .feed_with_opened_streams(&cancels, opened_clamped)
            .err()
            .map(|c| c.code),
        Some(H3ErrorCode::H3_EXCESSIVE_LOAD)
    );
    assert_eq!(dec.on_eof().code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);
}

/// Fuzz RFC 9114 §§4.1.2, 4.2, 4.3, and 4.5 request/response/trailer header
/// validation and encoding (`headers.rs`).
pub fn fuzz_headers_invariants(
    method_idx: u8,
    uri_str: &str,
    status_code: u16,
    req_headers: &[(String, String, bool)],
    resp_fields: &[(String, String, bool)],
    exact_body_len: Option<u64>,
    max_field_section_size: u64,
) {
    let method = method_from_idx(method_idx);
    let cap = max_field_section_size.min(64 * 1024);

    // 1. Outgoing request head validation & encoding.
    let mut header_map = HeaderMap::new();
    for (k, v, sensitive) in req_headers.iter().take(24) {
        if let (Ok(name), Ok(mut val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            if *sensitive {
                val.set_sensitive(true);
            }
            header_map.append(name, val);
        }
    }
    if let Ok(uri) = uri_str.parse::<Uri>() {
        let protocol = (method == Method::CONNECT && (method_idx & 0x80) != 0)
            .then(|| crate::Protocol::from_static("websocket"));
        let head_res = validate_h3_request_head(
            &method,
            &uri,
            &header_map,
            protocol.as_ref(),
            exact_body_len,
        );
        let enc_res = encode_request_headers(
            &method,
            &uri,
            &header_map,
            protocol.as_ref(),
            exact_body_len,
            Some(cap),
        );
        if head_res.is_err() {
            assert!(enc_res.is_err());
        }
        if let Ok(mut wire) = enc_res {
            let mut dec = FrameDecoder::new();
            let item = dec.decode_next(&mut wire, |ft, len| -> Result<_, ()> {
                assert_eq!(ft, FRAME_HEADERS);
                Ok(FrameAction::Buffer(len as usize))
            });
            assert!(matches!(item, Ok(Some(FrameItem::Buffered { .. }))));
            assert!(wire.is_empty());
        }
    }

    // 1b. Outgoing request trailer validation, encoding, and QPACK round-trip.
    let trailer_val_res = validate_h3_request_trailers(&header_map, Some(cap));
    let trailer_enc_res = encode_request_trailers(&header_map, Some(cap));
    assert_eq!(trailer_val_res.is_ok(), trailer_enc_res.is_ok());
    if let Ok(mut wire) = trailer_enc_res {
        let mut dec = FrameDecoder::new();
        let item = dec.decode_next(&mut wire, |ft, len| -> Result<_, ()> {
            assert_eq!(ft, FRAME_HEADERS);
            Ok(FrameAction::Buffer(len as usize))
        });
        assert!(wire.is_empty());
        let Ok(Some(FrameItem::Buffered { payload, .. })) = item else {
            unreachable!("encoded request trailers must decode as one HEADERS frame");
        };
        let roundtrip = match decode_response_trailers(&payload, &Method::POST, StatusCode::OK, cap)
        {
            Ok(roundtrip) => roundtrip,
            Err(err) => unreachable!(
                "valid encoded request trailers must decode as valid response trailers: {err:?}"
            ),
        };
        assert_eq!(roundtrip.len(), header_map.len());
        for (name, expected_value) in &header_map {
            let matching = roundtrip
                .get_all(name)
                .iter()
                .any(|v| v.as_bytes() == expected_value.as_bytes());
            assert!(
                matching,
                "round-tripped trailers missing value for `{name}`"
            );
        }
    }

    // 2. Incoming response head decode with exact status + arbitrary fields.
    let mut resp_qpack = encode_qpack_fields(resp_fields);
    let _ = decode_response_headers(&resp_qpack, &method, cap);
    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
    resp_qpack.clear();
    encode_empty_prefix(&mut resp_qpack);
    encode_field_line(
        &mut resp_qpack,
        b":status",
        status.as_str().as_bytes(),
        Indexing::Default,
    );
    for (k, v, sensitive) in resp_fields.iter().take(20) {
        let idx = if *sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(&mut resp_qpack, k.as_bytes(), v.as_bytes(), idx);
    }
    let forbids = response_forbids_content(&method, status);
    if let Ok(decoded) = decode_response_headers(&resp_qpack, &method, cap) {
        assert_eq!(decoded.response.status(), status);
        assert_ne!(status, StatusCode::SWITCHING_PROTOCOLS);
        if forbids {
            assert_eq!(decoded.expected_body_len, Some(0));
        }
    }

    // 3. Incoming response trailer decode.
    let trailer_qpack = encode_qpack_fields(resp_fields);
    let trailer_res = decode_response_trailers(&trailer_qpack, &method, status, cap);
    if forbids {
        assert!(matches!(
            trailer_res,
            Err(H3StreamRejection::Stream {
                code: H3ErrorCode::H3_MESSAGE_ERROR,
                ..
            })
        ));
    }
}

/// Fuzz RFC 9204 QPACK field section decoding + RFC 9114 response stream state
/// machine across arbitrary splits and `max_field_section_size` bounds.
pub fn fuzz_qpack_and_response_stream(
    method_idx: u8,
    max_field_section_size: u64,
    data: &[u8],
    split_sizes: &[u8],
) {
    let cap = max_field_section_size.min(64 * 1024);
    let method = match method_idx % 5 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        _ => Method::CONNECT,
    };

    let _ = decode_field_section(data, cap, |_n, _v, _s| Ok::<(), ()>(()));
    let _ = decode_response_headers(data, &method, cap);

    let mut stream = ResponseStream::new(method.clone(), cap);
    let mut saw_head = false;
    let mut saw_trailers = false;
    let mut offset = 0usize;
    let mut step = 0usize;
    let mut failed = false;

    while offset < data.len() && !failed {
        let n = usize::from(split_sizes.get(step).copied().unwrap_or(1)).max(1);
        step += 1;
        let end = offset.saturating_add(n).min(data.len());
        let mut chunk = Bytes::copy_from_slice(&data[offset..end]);
        loop {
            match stream.decode_next(&mut chunk) {
                Ok(Some(ResponseEvent::Interim(status))) => {
                    assert!(status.is_informational());
                    assert_ne!(status.as_u16(), 101);
                    assert!(!saw_head);
                    assert!(stream.saw_interim());
                    assert!(!stream.is_tunnel_active());
                }
                Ok(Some(ResponseEvent::Head(head))) => {
                    assert!(!saw_head);
                    assert!(!head.status().is_informational());
                    assert!(stream.has_final_headers());
                    assert_eq!(
                        stream.is_tunnel_active(),
                        method == Method::CONNECT && head.status().is_success()
                    );
                    saw_head = true;
                }
                Ok(Some(ResponseEvent::Data(bytes))) => {
                    assert!(saw_head);
                    assert!(!saw_trailers);
                    assert!(!bytes.is_empty());
                }
                Ok(Some(ResponseEvent::Trailers(trailers))) => {
                    assert!(saw_head);
                    assert!(!saw_trailers);
                    assert!(!stream.is_tunnel_active());
                    let _ = trailers.len();
                    saw_trailers = true;
                }
                Ok(None) => break,
                Err(H3StreamRejection::HeaderTooLarge {
                    actual_size,
                    max_size,
                }) => {
                    assert_eq!(max_size, cap);
                    assert!(actual_size > cap);
                    failed = true;
                    break;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        offset = end;
    }

    if !failed {
        let _ = stream.finish();
    }
}

/// Fuzz structured `ResponseStream` transitions (`1xx`, final head, `DATA`,
/// 0-length `DATA`, trailers, duplicate frames, frames after FIN,
/// `Content-Length` mismatches, bodyless `HEAD`/`204`/`304`, floods) and
/// `error.rs` conversions (`stream.rs`, `error.rs`).
pub fn fuzz_stream_and_error_invariants(
    method_idx: u8,
    max_field_section_size: u64,
    steps: &[FuzzStreamStep],
    split_sizes: &[u8],
    error_code_probe: u64,
    flood_mode: u8,
) {
    // 1. Serialize structured steps into a wire byte stream and run ResponseStream.
    let mut wire = Vec::new();
    for step in steps.iter().take(24) {
        match step {
            FuzzStreamStep::RawFrame(spec) => {
                let len = spec.payload.len().min(256);
                push_frame(&mut wire, spec.frame_type, &spec.payload[..len]);
            }
            FuzzStreamStep::Interim(code) => {
                let status = 100 + (code % 4); // 100, 101, 102, 103
                let mut qpack = Vec::new();
                encode_empty_prefix(&mut qpack);
                encode_field_line(
                    &mut qpack,
                    b":status",
                    status.to_string().as_bytes(),
                    Indexing::Default,
                );
                push_frame(&mut wire, FRAME_HEADERS, &qpack);
            }
            FuzzStreamStep::FinalHead { status, headers } => {
                let mut qpack = Vec::new();
                encode_empty_prefix(&mut qpack);
                let s = 200 + (status % 400);
                encode_field_line(
                    &mut qpack,
                    b":status",
                    s.to_string().as_bytes(),
                    Indexing::Default,
                );
                for (k, v, sens) in headers.iter().take(12) {
                    let idx = if *sens {
                        Indexing::NeverIndexed
                    } else {
                        Indexing::Default
                    };
                    encode_field_line(&mut qpack, k.as_bytes(), v.as_bytes(), idx);
                }
                push_frame(&mut wire, FRAME_HEADERS, &qpack);
            }
            FuzzStreamStep::Data(bytes) => {
                let len = bytes.len().min(256);
                push_frame(&mut wire, FRAME_DATA, &bytes[..len]);
            }
            FuzzStreamStep::EmptyData => push_frame(&mut wire, FRAME_DATA, &[]),
            FuzzStreamStep::Trailers(fields) => {
                let qpack = encode_qpack_fields(fields);
                push_frame(&mut wire, FRAME_HEADERS, &qpack);
            }
            FuzzStreamStep::Grease { slot, len } => {
                let ft = 0x1f * u64::from(*slot) + 0x21;
                let payload_len = usize::from(*len).min(128);
                push_frame(&mut wire, ft, &vec![0xaa; payload_len]);
            }
            FuzzStreamStep::ReservedH2(idx) => {
                let ft = match idx % 4 {
                    0 => 0x02,
                    1 => 0x06,
                    2 => 0x08,
                    _ => 0x09,
                };
                push_frame(&mut wire, ft, &[]);
            }
            FuzzStreamStep::PushPromise(payload) => {
                let len = payload.len().min(16);
                push_frame(&mut wire, FRAME_PUSH_PROMISE, &payload[..len]);
            }
            FuzzStreamStep::ControlFrame(idx) => {
                let ft = match idx % 4 {
                    0 => FRAME_SETTINGS,
                    1 => FRAME_GOAWAY,
                    2 => FRAME_CANCEL_PUSH,
                    _ => FRAME_MAX_PUSH_ID,
                };
                push_frame(&mut wire, ft, &[0x00]);
            }
        }
    }
    fuzz_qpack_and_response_stream(method_idx, max_field_section_size, &wire, split_sizes);

    // 2. Targeted stream flood & protocol error boundary probes.
    let mut head_200 = Vec::new();
    encode_empty_prefix(&mut head_200);
    encode_field_line(&mut head_200, b":status", b"200", Indexing::Default);

    match flood_mode % 5 {
        0 => {
            // Exceed MAX_INTERIM_RESPONSES -> H3_MESSAGE_ERROR.
            let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
            let mut buf = Vec::new();
            let mut qpack_103 = Vec::new();
            encode_empty_prefix(&mut qpack_103);
            encode_field_line(&mut qpack_103, b":status", b"103", Indexing::Default);
            for _ in 0..=(MAX_INTERIM_RESPONSES + 1) {
                push_frame(&mut buf, FRAME_HEADERS, &qpack_103);
            }
            let mut bytes = Bytes::from(buf);
            let mut hit_err = false;
            for _ in 0..=(MAX_INTERIM_RESPONSES + 2) {
                match stream.decode_next(&mut bytes) {
                    Ok(Some(ResponseEvent::Interim(_))) => {}
                    Err(H3StreamRejection::Stream {
                        code: H3ErrorCode::H3_MESSAGE_ERROR,
                        ..
                    }) => {
                        hit_err = true;
                        break;
                    }
                    other => {
                        unreachable!("unexpected interim flood result: {other:?}");
                    }
                }
            }
            assert!(hit_err);
        }
        1 => {
            // Exceed MAX_NON_PRODUCTIVE_STREAM_FRAMES with 0-length DATA -> H3_EXCESSIVE_LOAD.
            let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_HEADERS, &head_200);
            for _ in 0..=(MAX_NON_PRODUCTIVE_STREAM_FRAMES + 1) {
                push_frame(&mut buf, FRAME_DATA, &[]);
            }
            let mut bytes = Bytes::from(buf);
            assert!(matches!(
                stream.decode_next(&mut bytes),
                Ok(Some(ResponseEvent::Head(_)))
            ));
            assert!(matches!(
                stream.decode_next(&mut bytes),
                Err(H3StreamRejection::Connection(close))
                    if close.code == H3ErrorCode::H3_EXCESSIVE_LOAD
            ));
        }
        2 => {
            // Exceed MAX_NON_PRODUCTIVE_STREAM_BYTES with GREASE frame -> H3_EXCESSIVE_LOAD.
            let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
            let mut buf = Vec::new();
            let _ = varint::encode_vec(0x21, &mut buf);
            let _ = varint::encode_vec(MAX_NON_PRODUCTIVE_STREAM_BYTES + 1, &mut buf);
            let mut bytes = Bytes::from(buf);
            assert!(matches!(
                stream.decode_next(&mut bytes),
                Err(H3StreamRejection::Connection(close))
                    if close.code == H3ErrorCode::H3_EXCESSIVE_LOAD
            ));
        }
        3 => {
            // PUSH_PROMISE empty -> H3_FRAME_ERROR; non-empty -> H3_ID_ERROR.
            let mut s1 = ResponseStream::new(Method::GET, 16 * 1024);
            let mut b1 = Vec::new();
            push_frame(&mut b1, FRAME_PUSH_PROMISE, &[]);
            assert!(matches!(
                s1.decode_next(&mut Bytes::from(b1)),
                Err(H3StreamRejection::Connection(close))
                    if close.code == H3ErrorCode::H3_FRAME_ERROR
            ));
            let mut s2 = ResponseStream::new(Method::GET, 16 * 1024);
            let mut b2 = Vec::new();
            push_frame(&mut b2, FRAME_PUSH_PROMISE, &[0x00]);
            assert!(matches!(
                s2.decode_next(&mut Bytes::from(b2)),
                Err(H3StreamRejection::Connection(close))
                    if close.code == H3ErrorCode::H3_ID_ERROR
            ));
        }
        _ => {
            // Frames after finish() are ignored cleanly.
            let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
            let mut buf = Vec::new();
            push_frame(&mut buf, FRAME_HEADERS, &head_200);
            let mut bytes = Bytes::from(buf);
            assert!(matches!(
                stream.decode_next(&mut bytes),
                Ok(Some(ResponseEvent::Head(_)))
            ));
            assert!(stream.finish().is_ok());
            assert!(matches!(
                stream.decode_next(&mut Bytes::from_static(b"\x00\x01x")),
                Ok(None)
            ));
        }
    }

    // 3. error.rs mapping invariants.
    let code = H3ErrorCode(error_code_probe & MAX_VARINT);
    assert_eq!(code.value(), error_code_probe & MAX_VARINT);
    let _ = code.name();
    let close = H3ConnectionClose::new(code, "");
    let proto = close.clone().into_protocol_error();
    assert_eq!(proto.h3_error_code(), Some(code.value()));
    let rej_conn: H3StreamRejection = close.into();
    assert!(rej_conn.into_aioduct_error().http_protocol().is_some());
    let rej_body = H3StreamRejection::body_framing(crate::error::AioductError::InvalidHeader(
        "bad length".to_owned(),
    ));
    assert!(matches!(
        rej_body.into_aioduct_error(),
        crate::error::AioductError::InvalidHeader(_)
    ));
    let rej_large = H3StreamRejection::HeaderTooLarge {
        actual_size: 2048,
        max_size: 1024,
    };
    assert!(rej_large.into_aioduct_error().http_protocol().is_some());
}

/// Fuzz outgoing request QPACK encoding + static-table decode roundtrip.
pub fn fuzz_request_encode_roundtrip(headers: &[(String, String, bool)]) {
    let mut map = HeaderMap::new();
    for (k, v, sensitive) in headers.iter().take(32) {
        if let (Ok(name), Ok(mut val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            if *sensitive {
                val.set_sensitive(true);
            }
            map.append(name, val);
        }
    }
    let uri = Uri::from_static("https://example.test/path?q=1");
    if let Ok(mut raw) =
        encode_request_headers(&Method::POST, &uri, &map, None, Some(0), Some(16 * 1024))
    {
        let mut frame_dec = FrameDecoder::new();
        let decoded_frame = frame_dec.decode_next(&mut raw, |ft, len| -> Result<_, ()> {
            assert_eq!(ft, FRAME_HEADERS);
            Ok(FrameAction::Buffer(len as usize))
        });
        assert!(matches!(
            decoded_frame,
            Ok(Some(FrameItem::Buffered { .. }))
        ));
        if let Ok(Some(FrameItem::Buffered { payload, .. })) = decoded_frame {
            assert!(raw.is_empty());
            let mut decoded_fields = Vec::new();
            let res = decode_field_section(&payload, 16 * 1024, |n, v, idx| {
                decoded_fields.push((n.to_vec(), v.to_vec(), idx));
                Ok::<(), ()>(())
            });
            assert!(res.is_ok());
            assert!(!decoded_fields.is_empty());
            assert_eq!(decoded_fields[0].0, b":method");
            assert_eq!(decoded_fields[0].1, b"POST");
        }
    }

    let mut raw_qpack = Vec::new();
    encode_empty_prefix(&mut raw_qpack);
    for (k, v, sensitive) in headers.iter().take(16) {
        let idx = if *sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(&mut raw_qpack, k.as_bytes(), v.as_bytes(), idx);
    }
    let mut count = 0usize;
    let res = decode_field_section(&raw_qpack, u64::MAX, |n, v, idx| {
        let (ek, ev, es) = &headers[count];
        assert_eq!(n, ek.as_bytes());
        assert_eq!(v, ev.as_bytes());
        if *es {
            assert_eq!(idx, Indexing::NeverIndexed);
        }
        count += 1;
        Ok::<(), ()>(())
    });
    assert!(res.is_ok());
    assert_eq!(count, headers.len().min(16));
}

/// Fuzz helpers for the `parse_h3_uni_stream` target backed directly by
/// production [`super::varint::VarIntDecoder`] and [`super::control`].
pub mod uni_stream {
    use bytes::Bytes;

    use crate::h3_proto::control::{UniStreamHeaderDecoder, UniStreamKind};
    use crate::h3_proto::frame::{
        CONTROL_STREAM_TYPE, PUSH_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE,
    };

    /// RFC 9114 §6.2.1 control unidirectional stream type (`0x00`).
    pub const H3_CONTROL_STREAM_TYPE: u64 = CONTROL_STREAM_TYPE;
    /// RFC 9114 §6.2.2 push unidirectional stream type (`0x01`).
    pub const H3_PUSH_STREAM_TYPE: u64 = PUSH_STREAM_TYPE;
    /// RFC 9204 §4.2 QPACK encoder unidirectional stream type (`0x02`).
    pub const H3_QPACK_ENCODER_STREAM_TYPE: u64 = QPACK_ENCODER_STREAM_TYPE;
    /// RFC 9204 §4.2 QPACK decoder unidirectional stream type (`0x03`).
    pub const H3_QPACK_DECODER_STREAM_TYPE: u64 = QPACK_DECODER_STREAM_TYPE;

    /// Returns `true` when `stream_type` is the RFC 9114 §6.2.2 push stream type.
    #[inline]
    pub const fn is_push_stream_type(stream_type: u64) -> bool {
        matches!(UniStreamKind::from_wire(stream_type), UniStreamKind::Push)
    }

    fn uni_stream_kind_wire(kind: UniStreamKind) -> u64 {
        match kind {
            UniStreamKind::Control => CONTROL_STREAM_TYPE,
            UniStreamKind::Push => PUSH_STREAM_TYPE,
            UniStreamKind::QpackEncoder => QPACK_ENCODER_STREAM_TYPE,
            UniStreamKind::QpackDecoder => QPACK_DECODER_STREAM_TYPE,
            UniStreamKind::Unknown(raw) => raw,
        }
    }

    /// Fuzz wrapper around production [`UniStreamHeaderDecoder`].
    #[derive(Clone, Copy, Debug)]
    pub struct FuzzUniStreamSniffer {
        decoder: Option<UniStreamHeaderDecoder>,
        done: bool,
    }

    impl FuzzUniStreamSniffer {
        /// Create an active unidirectional stream header decoder.
        pub const fn reading() -> Self {
            Self {
                decoder: Some(UniStreamHeaderDecoder::new()),
                done: false,
            }
        }

        /// Create a disabled decoder that ignores all input.
        pub const fn off() -> Self {
            Self {
                decoder: None,
                done: false,
            }
        }

        /// Returns `true` once the leading stream type has been decoded.
        pub const fn is_done(&self) -> bool {
            self.done
        }

        /// Feed `chunk`, returning the decoded wire stream type once complete.
        pub fn observe(&mut self, chunk: &[u8]) -> Option<u64> {
            if self.done || chunk.is_empty() {
                return None;
            }
            let decoder = self.decoder.as_mut()?;
            let mut bytes = Bytes::copy_from_slice(chunk);
            let kind = decoder.decode(&mut bytes)?;
            self.done = true;
            Some(uni_stream_kind_wire(kind))
        }
    }

    /// Feed `data` as one whole chunk versus split by `chunk_sizes` and assert
    /// exact chunk-boundary invariance and single-emission semantics.
    pub fn check_chunk_independence(
        data: &[u8],
        chunk_sizes: &[usize],
    ) -> Result<Option<u64>, String> {
        let mut whole = FuzzUniStreamSniffer::reading();
        let whole_out = whole.observe(data);
        if whole_out.is_some() && whole.observe(data).is_some() {
            return Err("decoder emitted a second stream type after whole-buffer feed".to_owned());
        }

        let mut split = FuzzUniStreamSniffer::reading();
        let mut off = FuzzUniStreamSniffer::off();
        let mut split_out: Option<u64> = None;
        let mut offset = 0usize;
        let mut idx = 0usize;
        while offset < data.len() {
            let size = chunk_sizes.get(idx).copied().unwrap_or(1);
            idx += 1;
            let end = offset.saturating_add(size).min(data.len());
            let slice = &data[offset..end];
            if off.observe(slice).is_some() {
                return Err("disabled decoder unexpectedly emitted a stream type".to_owned());
            }
            if let Some(val) = split.observe(slice) {
                if split_out.is_some() {
                    return Err("split decoder emitted stream type more than once".to_owned());
                }
                split_out = Some(val);
            }
            offset = end;
        }
        if split.observe(&[]).is_some() || off.observe(&[]).is_some() {
            return Err("empty chunk emitted a stream type".to_owned());
        }
        if whole_out != split_out {
            return Err(format!(
                "chunk independence mismatch: whole={whole_out:?}, split={split_out:?}"
            ));
        }
        if whole.is_done() != split.is_done() {
            return Err(format!(
                "done state mismatch: whole={}, split={}",
                whole.is_done(),
                split.is_done()
            ));
        }
        if whole_out.is_some() != whole.is_done() {
            return Err("is_done() disagreed with decoded result".to_owned());
        }
        Ok(whole_out)
    }
}
