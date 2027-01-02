use std::collections::HashSet;

use aioduct::__fuzz::h3_proto::control::{
    ControlEvent, ControlStreamState, UniStreamHeaderDecoder, UniStreamKind,
};
use aioduct::__fuzz::h3_proto::error::H3ErrorCode;
use aioduct::__fuzz::h3_proto::frame::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem,
    decode_single_varint_payload, encode_data_header, encode_headers_frame, is_reserved_h2_frame,
};
use aioduct::__fuzz::h3_proto::settings::{
    LocalSettings, PRESENT_ENABLE_CONNECT_PROTOCOL, PRESENT_H3_DATAGRAM,
    PRESENT_MAX_FIELD_SECTION_SIZE, PRESENT_QPACK_BLOCKED_STREAMS,
    PRESENT_QPACK_MAX_TABLE_CAPACITY, PeerSettings, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM, SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY, is_reserved_h2_setting,
};
use aioduct::__fuzz::h3_proto::varint::{self, MAX_VARINT, VarIntDecoder};
use bytes::Bytes;

use crate::types::*;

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
