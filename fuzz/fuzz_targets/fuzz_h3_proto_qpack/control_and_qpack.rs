use aioduct::__fuzz::h3_proto::control::{
    ControlEvent, ControlStreamState, MAX_GOAWAY_FRAMES, MAX_IGNORED_UNI_STREAMS,
    MAX_NON_PRODUCTIVE_CONTROL_BYTES, MAX_NON_PRODUCTIVE_CONTROL_FRAMES, PeerUniStreams,
    UniStreamDecision, UniStreamHeaderDecoder, UniStreamKind,
};
use aioduct::__fuzz::h3_proto::error::H3ErrorCode;
use aioduct::__fuzz::h3_proto::frame::{FRAME_GOAWAY, FRAME_SETTINGS};
use aioduct::__fuzz::h3_proto::qpack::{
    DecodeSectionOutcome, DecoderStreamValidator, EncoderStreamValidator, Indexing,
    MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS, MAX_UNPROMPTED_DECODER_CANCELLATIONS,
    decode_field_section, encode_empty_prefix, encode_field_line, encode_prefixed_int,
};
use aioduct::__fuzz::h3_proto::qpack_static::{
    STATIC_TABLE, STATIC_TABLE_LEN, StaticMatch, lookup as static_lookup,
};
use aioduct::__fuzz::h3_proto::settings::{LocalSettings, MAX_SETTINGS_FRAME_LEN, PeerSettings};
use aioduct::__fuzz::h3_proto::varint;
use bytes::Bytes;

use crate::types::*;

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
