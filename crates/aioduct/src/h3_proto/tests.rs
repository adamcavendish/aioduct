use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri, Version};

use crate::h2_h3_field_policy::AsteriskPath;
use crate::{AioductError, HttpProtocolError, HttpProtocolVersion};

use super::control::{
    ControlEvent, ControlStreamState, PeerUniStreams, UniStreamDecision, UniStreamHeaderDecoder,
    UniStreamKind,
};
use super::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use super::frame::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem, encode_data_header,
    encode_goaway_frame, encode_headers_frame,
};
use super::headers::{decode_response_headers, decode_response_trailers, encode_request_headers};
use super::qpack::static_table::{STATIC_TABLE, STATIC_TABLE_LEN, StaticMatch, lookup};
use super::qpack::{
    DecoderStreamValidator, EncoderStreamValidator, Indexing, decode_field_section,
    encode_empty_prefix, encode_field_line, encode_prefixed_int,
};
use super::settings::{
    LocalSettings, MAX_SETTINGS_FRAME_LEN, PRESENT_ENABLE_CONNECT_PROTOCOL, PRESENT_H3_DATAGRAM,
    PRESENT_MAX_FIELD_SECTION_SIZE, PRESENT_QPACK_BLOCKED_STREAMS,
    PRESENT_QPACK_MAX_TABLE_CAPACITY, PeerSettings, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_H3_DATAGRAM, SETTINGS_MAX_FIELD_SECTION_SIZE, SETTINGS_QPACK_BLOCKED_STREAMS,
    SETTINGS_QPACK_MAX_TABLE_CAPACITY,
};
use super::stream::{
    MAX_INTERIM_RESPONSES, MAX_NON_PRODUCTIVE_STREAM_BYTES, ResponseEvent, ResponseStream,
};
use super::varint::{self, MAX_VARINT, VarIntDecoder};

fn make_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    assert!(varint::encode_vec(frame_type, &mut out));
    assert!(varint::encode_vec(payload.len() as u64, &mut out));
    out.extend_from_slice(payload);
    out
}

fn encode_response_qpack(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_empty_prefix(&mut out);
    for &(n, v) in fields {
        encode_field_line(&mut out, n, v, Indexing::Default);
    }
    out
}

#[test]
fn varint_roundtrips_all_width_boundaries_and_rejects_overflow() {
    let cases = [
        (0u64, 1usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (MAX_VARINT, 8),
    ];
    for (val, expected_len) in cases {
        assert_eq!(varint::encoded_len(val), Some(expected_len));
        let (arr, len) = varint::encode_to_array(val).unwrap();
        assert_eq!(len, expected_len);
        assert_eq!(varint::decode(&arr[..len]), Some((val, len)));

        // Byte-by-byte streaming decode matches whole-buffer decode.
        let mut dec = VarIntDecoder::new();
        let mut out = None;
        for &b in &arr[..len] {
            let (v, consumed) = dec.feed(&[b]);
            assert_eq!(consumed, 1);
            if let Some(v) = v {
                assert!(out.is_none());
                out = Some(v);
            }
        }
        assert_eq!(out, Some(val));
        assert!(!dec.has_partial_bytes());
    }
    assert_eq!(varint::encoded_len(MAX_VARINT + 1), None);
    assert!(varint::encode_to_array(MAX_VARINT + 1).is_none());
}

#[test]
fn qpack_static_table_lookup_matches_rfc9204_appendix_a_exhaustively() {
    assert_eq!(STATIC_TABLE.len(), STATIC_TABLE_LEN);
    assert_eq!(STATIC_TABLE_LEN, 99);
    for (idx, &(name, value)) in STATIC_TABLE.iter().enumerate() {
        assert_eq!(
            lookup(name, value),
            StaticMatch::Exact(idx as u8),
            "exact match mismatch at index {idx} ({:?}, {:?})",
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(value),
        );
        // Any distinct value must match by name only.
        let other_val = b"__non_matching_value_999__";
        match lookup(name, other_val) {
            StaticMatch::NameOnly(matched_idx) => {
                assert_eq!(STATIC_TABLE[usize::from(matched_idx)].0, name);
            }
            other => panic!("expected NameOnly for {name:?}, got {other:?}"),
        }
    }
    assert_eq!(lookup(b"x-custom-unknown", b"val"), StaticMatch::None);
}

#[test]
fn qpack_encodes_never_indexed_on_sensitive_headers_and_decodes_strictly() {
    //= references/rfc/rfc9204.txt#section-7.1.3
    //= type=test
    //# An encoder might also choose not to index values for fields that are
    //# considered to be highly valuable or sensitive to recovery, such as
    //# the Cookie or Authorization header fields.
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret-tok"));
    headers.insert(COOKIE, HeaderValue::from_static("sid=short"));
    headers.insert(
        HeaderName::from_static("x-public"),
        HeaderValue::from_static("public-value"),
    );
    let mut custom_secret = HeaderValue::from_static("super-secret");
    custom_secret.set_sensitive(true);
    headers.insert(HeaderName::from_static("x-api-key"), custom_secret);

    let uri: Uri = "https://example.test/api?v=1".parse().unwrap();
    let mut raw =
        encode_request_headers(&Method::GET, &uri, &headers, None, None, Some(16 * 1024)).unwrap();
    let mut frame_dec = FrameDecoder::new();
    let FrameItem::Buffered {
        frame_type: FRAME_HEADERS,
        payload,
    } = frame_dec
        .decode_next(&mut raw, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
        .unwrap()
    else {
        panic!("expected HEADERS frame");
    };
    assert!(raw.is_empty());

    let mut decoded = Vec::new();
    decode_field_section(&payload, 16 * 1024, |n, v, indexing| {
        decoded.push((
            String::from_utf8_lossy(n).into_owned(),
            String::from_utf8_lossy(v).into_owned(),
            indexing,
        ));
        Ok::<(), ()>(())
    })
    .unwrap();

    assert!(decoded.contains(&(
        "authorization".to_owned(),
        "Bearer secret-tok".to_owned(),
        Indexing::NeverIndexed
    )));
    assert!(decoded.contains(&(
        "cookie".to_owned(),
        "sid=short".to_owned(),
        Indexing::NeverIndexed
    )));
    assert!(decoded.contains(&(
        "x-api-key".to_owned(),
        "super-secret".to_owned(),
        Indexing::NeverIndexed
    )));
    assert!(decoded.contains(&(
        "x-public".to_owned(),
        "public-value".to_owned(),
        Indexing::Default
    )));
}

#[test]
fn qpack_rejects_nonzero_ric_negative_base_and_dynamic_references() {
    //= references/rfc/rfc9204.txt#section-4.5.1.1
    //= type=test
    //# If the decoder encounters a value
    //# of EncodedInsertCount that could not have been produced by a
    //# conformant encoder, it MUST treat this as a connection error of type
    //# QPACK_DECOMPRESSION_FAILED.
    let err = decode_field_section(&[0x01, 0x00, 0xd9], 16 * 1024, |_, _, _| Ok::<_, ()>(()))
        .unwrap_err();
    assert!(matches!(
        err,
        super::qpack::DecodeSectionOutcome::Connection(H3ConnectionClose {
            code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
            ..
        })
    ));

    //= references/rfc/rfc9204.txt#section-4.5.1.2
    //= type=test
    //# An endpoint MUST treat a field block
    //# with a Sign bit of 1 as invalid if the value of Required Insert Count
    //# is less than or equal to the value of Delta Base.
    let err = decode_field_section(&[0x00, 0x80, 0xd9], 16 * 1024, |_, _, _| Ok::<_, ()>(()))
        .unwrap_err();
    assert!(matches!(
        err,
        super::qpack::DecodeSectionOutcome::Connection(H3ConnectionClose {
            code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
            ..
        })
    ));

    // Sign=0 with positive DeltaBase is valid per RFC 9204 §4.5.1.2 when no
    // dynamic references are used.
    let mut fields = Vec::new();
    decode_field_section(&[0x00, 0x05, 0xd9], 16 * 1024, |n, v, _| {
        fields.push((n.to_vec(), v.to_vec()));
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(fields, vec![(b":status".to_vec(), b"200".to_vec())]);

    // Dynamic indexed (`0x80`), dynamic name ref (`0x40`), post-base indexed (`0x10`),
    // and post-base name ref (`0x00`) all fail with QPACK_DECOMPRESSION_FAILED.
    for bad_line in [
        &[0x80][..],
        &[0x40, 0x00][..],
        &[0x10][..],
        &[0x00, 0x00][..],
    ] {
        let mut wire = vec![0x00, 0x00];
        wire.extend_from_slice(bad_line);
        let err = decode_field_section(&wire, 16 * 1024, |_, _, _| Ok::<_, ()>(())).unwrap_err();
        assert!(matches!(
            err,
            super::qpack::DecodeSectionOutcome::Connection(H3ConnectionClose {
                code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ..
            })
        ));
    }
}

#[test]
fn qpack_uni_stream_validators_enforce_rfc9204_zero_capacity_rules() {
    //= references/rfc/rfc9204.txt#section-4.3.1
    //= type=test
    //# The decoder MUST treat a new dynamic table capacity
    //# value that exceeds this limit as a connection error of type
    //# QPACK_ENCODER_STREAM_ERROR.
    let mut enc = EncoderStreamValidator::default();
    enc.feed(&[0x20, 0x20]).unwrap();
    for bad in [0x21u8, 0x3f, 0x80, 0x40, 0x00] {
        let err = enc.feed(&[bad]).unwrap_err();
        assert_eq!(err.code, H3ErrorCode::QPACK_ENCODER_STREAM_ERROR);
    }
    assert_eq!(enc.on_eof().code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);

    // Flooding redundant Set Dynamic Table Capacity(0) instructions -> H3_EXCESSIVE_LOAD.
    let mut enc_flood = EncoderStreamValidator::default();
    let flood_bytes =
        vec![0x20u8; super::qpack::MAX_REDUNDANT_CAPACITY_ZERO_INSTRUCTIONS as usize + 1];
    assert_eq!(
        enc_flood.feed(&flood_bytes).unwrap_err().code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    //= references/rfc/rfc9204.txt#section-4.4.1
    //= type=test
    //# If an encoder receives a Section Acknowledgment instruction referring
    //# to a stream on which every encoded field section with a non-zero
    //# Required Insert Count has already been acknowledged, this MUST be
    //# treated as a connection error of type QPACK_DECODER_STREAM_ERROR.
    let mut dec = DecoderStreamValidator::default();
    // Stream Cancellation (01xxxxxx): single-byte and split multi-byte are valid.
    dec.feed(&[0x40, 0x7f]).unwrap();
    dec.feed(&[0x01]).unwrap();
    // Section Acknowledgment (1xxxxxxx) -> QPACK_DECODER_STREAM_ERROR.
    assert_eq!(
        dec.feed(&[0x80]).unwrap_err().code,
        H3ErrorCode::QPACK_DECODER_STREAM_ERROR
    );

    //= references/rfc/rfc9204.txt#section-4.4.3
    //= type=test
    //# An encoder that receives an Increment field equal to zero, or one
    //# that increases the Known Received Count beyond what the encoder has
    //# sent, MUST treat this as a connection error of type
    //# QPACK_DECODER_STREAM_ERROR.
    for bad_inc in [0x00u8, 0x01, 0x3f] {
        let mut d = DecoderStreamValidator::default();
        assert_eq!(
            d.feed(&[bad_inc]).unwrap_err().code,
            H3ErrorCode::QPACK_DECODER_STREAM_ERROR
        );
    }
    // Stream Cancellation integer > MAX_VARINT (2^62 - 1) -> QPACK_DECODER_STREAM_ERROR (RFC 9000 §2.1).
    let mut overflow_cancel = Vec::new();
    encode_prefixed_int(&mut overflow_cancel, 0x40, 6, MAX_VARINT + 1);
    let mut dec_overflow = DecoderStreamValidator::default();
    assert_eq!(
        dec_overflow.feed(&overflow_cancel).unwrap_err().code,
        H3ErrorCode::QPACK_DECODER_STREAM_ERROR
    );

    assert_eq!(dec.on_eof().code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn settings_decode_enforces_reserved_duplicate_and_boolean_rules() {
    // Roundtrip LocalSettings preface.
    let mut preface = LocalSettings {
        max_field_section_size: 8192,
    }
    .encode_control_stream_preface();
    let mut uni = UniStreamHeaderDecoder::new();
    assert_eq!(uni.decode(&mut preface), Some(UniStreamKind::Control));
    let mut ctrl = ControlStreamState::new();
    let mut events = Vec::new();
    ctrl.feed(preface, &mut events).unwrap();
    assert_eq!(
        events,
        vec![ControlEvent::Settings(PeerSettings {
            max_field_section_size: Some(8192),
            qpack_max_table_capacity: 0,
            qpack_blocked_streams: 0,
            enable_connect_protocol: false,
            enable_h3_datagram: false,
            present_mask: PRESENT_MAX_FIELD_SECTION_SIZE,
        })]
    );

    // Reserved HTTP/2 settings (0x00, 0x02..=0x05; RFC 9114 §11.2.2 Table 3) -> H3_SETTINGS_ERROR.
    for id in [0x00u64, 0x02, 0x03, 0x04, 0x05] {
        let mut p = Vec::new();
        varint::encode_vec(id, &mut p);
        varint::encode_vec(1, &mut p);
        assert_eq!(
            PeerSettings::decode(&p).unwrap_err().code,
            H3ErrorCode::H3_SETTINGS_ERROR
        );
    }

    // Duplicate setting ID -> H3_SETTINGS_ERROR.
    let mut dup = Vec::new();
    for _ in 0..2 {
        varint::encode_vec(SETTINGS_MAX_FIELD_SECTION_SIZE, &mut dup);
        varint::encode_vec(1024, &mut dup);
    }
    assert_eq!(
        PeerSettings::decode(&dup).unwrap_err().code,
        H3ErrorCode::H3_SETTINGS_ERROR
    );

    // Non-boolean values (> 1) for ENABLE_CONNECT_PROTOCOL / H3_DATAGRAM -> H3_SETTINGS_ERROR.
    for id in [SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_H3_DATAGRAM] {
        let mut bad = Vec::new();
        varint::encode_vec(id, &mut bad);
        varint::encode_vec(2, &mut bad);
        assert_eq!(
            PeerSettings::decode(&bad).unwrap_err().code,
            H3ErrorCode::H3_SETTINGS_ERROR
        );
    }

    // Unknown/GREASE settings alongside QPACK settings are accepted.
    let mut ok = Vec::new();
    varint::encode_vec(SETTINGS_QPACK_MAX_TABLE_CAPACITY, &mut ok);
    varint::encode_vec(4096, &mut ok);
    varint::encode_vec(SETTINGS_QPACK_BLOCKED_STREAMS, &mut ok);
    varint::encode_vec(100, &mut ok);
    varint::encode_vec(0x21, &mut ok);
    varint::encode_vec(999, &mut ok);
    let parsed = PeerSettings::decode(&ok).unwrap();
    assert_eq!(parsed.qpack_max_table_capacity, 4096);
    assert_eq!(parsed.qpack_blocked_streams, 100);
    assert!(parsed.is_present(PRESENT_QPACK_MAX_TABLE_CAPACITY));
    assert!(parsed.is_present(PRESENT_QPACK_BLOCKED_STREAMS));
    assert!(!parsed.is_present(PRESENT_MAX_FIELD_SECTION_SIZE));
    assert!(!parsed.is_present(PRESENT_ENABLE_CONNECT_PROTOCOL));
    assert!(!parsed.is_present(PRESENT_H3_DATAGRAM));
}

#[test]
fn zero_rtt_peer_settings_compatibility_enforces_rfc9114_and_rfc9204() {
    //= references/rfc/rfc9114.txt#section-7.2.4.2
    //= type=test
    //# If a server accepts 0-RTT but then sends settings that are not compatible
    //# with the previously specified settings, this MUST be treated as a
    //# connection error of type H3_SETTINGS_ERROR.  If a server accepts
    //# 0-RTT but then sends a SETTINGS frame that omits a setting value that
    //# the client understands (apart from reserved setting identifiers) that
    //# was previously specified to have a non-default value, this MUST be
    //# treated as a connection error of type H3_SETTINGS_ERROR.
    //
    //= references/rfc/rfc9204.txt#section-3.2.3
    //= type=test
    //# If the remembered value is non-zero, the server MUST send the same
    //# non-zero value in its SETTINGS frame.  If it specifies any other value,
    //# or omits SETTINGS_QPACK_MAX_TABLE_CAPACITY from SETTINGS, the encoder
    //# must treat this as a connection error of type QPACK_DECODER_STREAM_ERROR.
    let decode = |pairs: &[(u64, u64)]| -> PeerSettings {
        let mut p = Vec::new();
        for &(id, val) in pairs {
            varint::encode_vec(id, &mut p);
            varint::encode_vec(val, &mut p);
        }
        PeerSettings::decode(&p).unwrap()
    };

    // Default -> anything compatible (except introducing a finite max_field_section_size).
    let empty = decode(&[]);
    assert!(PeerSettings::validate_zero_rtt_compatibility(empty, empty).is_ok());
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            empty,
            decode(&[
                (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096),
                (SETTINGS_QPACK_BLOCKED_STREAMS, 16),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_H3_DATAGRAM, 1),
            ])
        )
        .is_ok()
    );
    // Unlimited -> finite max_field_section_size reduces limit -> H3_SETTINGS_ERROR.
    assert_eq!(
        PeerSettings::validate_zero_rtt_compatibility(
            empty,
            decode(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 65536)])
        )
        .unwrap_err()
        .code,
        H3ErrorCode::H3_SETTINGS_ERROR
    );

    // Finite max_field_section_size: equal or higher OK; lower or omitted -> H3_SETTINGS_ERROR.
    let rem_max = decode(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 16384)]);
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_max,
            decode(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 16384)])
        )
        .is_ok()
    );
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_max,
            decode(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 32768)])
        )
        .is_ok()
    );
    assert_eq!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_max,
            decode(&[(SETTINGS_MAX_FIELD_SECTION_SIZE, 8192)])
        )
        .unwrap_err()
        .code,
        H3ErrorCode::H3_SETTINGS_ERROR
    );
    assert_eq!(
        PeerSettings::validate_zero_rtt_compatibility(rem_max, empty)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_SETTINGS_ERROR
    );

    // QPACK max table capacity > 0: exact match required; larger, smaller, zero, or omitted
    // MUST fail with QPACK_DECODER_STREAM_ERROR (RFC 9204 §3.2.3).
    let rem_qpack = decode(&[(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096)]);
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_qpack,
            decode(&[(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 4096)])
        )
        .is_ok()
    );
    for bad in [
        empty,
        decode(&[(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0)]),
        decode(&[(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 2048)]),
        decode(&[(SETTINGS_QPACK_MAX_TABLE_CAPACITY, 8192)]),
    ] {
        assert_eq!(
            PeerSettings::validate_zero_rtt_compatibility(rem_qpack, bad)
                .unwrap_err()
                .code,
            H3ErrorCode::QPACK_DECODER_STREAM_ERROR
        );
    }

    // QPACK blocked streams > 0: equal or higher OK; lower or omitted -> H3_SETTINGS_ERROR.
    let rem_blocked = decode(&[(SETTINGS_QPACK_BLOCKED_STREAMS, 16)]);
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_blocked,
            decode(&[(SETTINGS_QPACK_BLOCKED_STREAMS, 16)])
        )
        .is_ok()
    );
    assert!(
        PeerSettings::validate_zero_rtt_compatibility(
            rem_blocked,
            decode(&[(SETTINGS_QPACK_BLOCKED_STREAMS, 32)])
        )
        .is_ok()
    );
    for bad in [empty, decode(&[(SETTINGS_QPACK_BLOCKED_STREAMS, 8)])] {
        assert_eq!(
            PeerSettings::validate_zero_rtt_compatibility(rem_blocked, bad)
                .unwrap_err()
                .code,
            H3ErrorCode::H3_SETTINGS_ERROR
        );
    }

    // Boolean capabilities: once enabled (1), disabling (0) or omitting -> H3_SETTINGS_ERROR.
    for setting_id in [SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_H3_DATAGRAM] {
        let rem = decode(&[(setting_id, 1)]);
        assert!(
            PeerSettings::validate_zero_rtt_compatibility(rem, decode(&[(setting_id, 1)])).is_ok()
        );
        for bad in [empty, decode(&[(setting_id, 0)])] {
            assert_eq!(
                PeerSettings::validate_zero_rtt_compatibility(rem, bad)
                    .unwrap_err()
                    .code,
                H3ErrorCode::H3_SETTINGS_ERROR
            );
        }
    }
}

#[test]
fn control_stream_enforces_settings_first_goaway_monotonic_and_no_trailing_bytes() {
    // Non-SETTINGS first frame (including GREASE!) -> H3_MISSING_SETTINGS.
    for first in [FRAME_GOAWAY, 0x21, 0x41] {
        let mut ctrl = ControlStreamState::new();
        let mut events = Vec::new();
        let err = ctrl
            .feed(Bytes::from(make_frame(first, &[0x00])), &mut events)
            .unwrap_err();
        assert_eq!(err.code, H3ErrorCode::H3_MISSING_SETTINGS);
    }

    // Oversized SETTINGS frame rejected BEFORE buffering -> H3_EXCESSIVE_LOAD.
    let mut oversized_hdr = Vec::new();
    varint::encode_vec(FRAME_SETTINGS, &mut oversized_hdr);
    varint::encode_vec(MAX_SETTINGS_FRAME_LEN + 1, &mut oversized_hdr);
    let mut ctrl = ControlStreamState::new();
    let mut events = Vec::new();
    assert_eq!(
        ctrl.feed(Bytes::from(oversized_hdr), &mut events)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // Valid SETTINGS -> valid GOAWAY(8) -> valid GOAWAY(4) -> unknown/0x41/0x54 skipped.
    let mut ctrl = ControlStreamState::new();
    let mut wire = make_frame(FRAME_SETTINGS, &[]);
    wire.extend_from_slice(&encode_goaway_frame(8).unwrap());
    wire.extend_from_slice(&make_frame(0x41, &[0xaa; 16]));
    wire.extend_from_slice(&make_frame(0x54, &[0xbb; 16]));
    wire.extend_from_slice(&encode_goaway_frame(4).unwrap());
    ctrl.feed(Bytes::from(wire), &mut events).unwrap();
    assert_eq!(
        events,
        vec![
            ControlEvent::Settings(PeerSettings::default()),
            ControlEvent::GoAway { last_stream_id: 8 },
            ControlEvent::GoAway { last_stream_id: 4 },
        ]
    );
    assert_eq!(ctrl.goaway_id(), Some(4));

    // Increasing GOAWAY(8) -> H3_ID_ERROR.
    assert_eq!(
        ctrl.feed(encode_goaway_frame(8).unwrap(), &mut events)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_ID_ERROR
    );

    // Non-client-bidirectional GOAWAY stream ID (not divisible by 4) -> H3_ID_ERROR.
    for bad_id in [1u64, 2, 3, 5] {
        let mut c = ControlStreamState::new();
        let mut ev = Vec::new();
        c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
            .unwrap();
        assert_eq!(
            c.feed(encode_goaway_frame(bad_id).unwrap(), &mut ev)
                .unwrap_err()
                .code,
            H3ErrorCode::H3_ID_ERROR
        );
    }

    // GOAWAY with trailing bytes -> H3_FRAME_ERROR (fixes h3 0.0.8 control desync!).
    let mut c = ControlStreamState::new();
    let mut ev = Vec::new();
    c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
        .unwrap();
    assert_eq!(
        c.feed(
            Bytes::from(make_frame(FRAME_GOAWAY, &[0x04, 0x99])),
            &mut ev
        )
        .unwrap_err()
        .code,
        H3ErrorCode::H3_FRAME_ERROR
    );

    // Duplicate SETTINGS -> H3_FRAME_UNEXPECTED.
    let mut c = ControlStreamState::new();
    c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
        .unwrap();
    assert_eq!(
        c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_FRAME_UNEXPECTED
    );

    // CANCEL_PUSH without MAX_PUSH_ID -> H3_ID_ERROR; MAX_PUSH_ID/DATA/HEADERS/PUSH_PROMISE/H2 -> H3_FRAME_UNEXPECTED.
    let mut c = ControlStreamState::new();
    c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
        .unwrap();
    assert_eq!(
        c.feed(Bytes::from(make_frame(FRAME_CANCEL_PUSH, &[0x00])), &mut ev)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_ID_ERROR
    );
    for forbidden in [
        FRAME_DATA,
        FRAME_HEADERS,
        FRAME_PUSH_PROMISE,
        FRAME_MAX_PUSH_ID,
        0x02,
        0x06,
        0x08,
        0x09,
    ] {
        let mut c = ControlStreamState::new();
        c.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut ev)
            .unwrap();
        assert_eq!(
            c.feed(Bytes::from(make_frame(forbidden, &[])), &mut ev)
                .unwrap_err()
                .code,
            H3ErrorCode::H3_FRAME_UNEXPECTED
        );
    }

    // Closing control stream -> H3_CLOSED_CRITICAL_STREAM.
    assert_eq!(ctrl.on_eof().code, H3ErrorCode::H3_CLOSED_CRITICAL_STREAM);
}

#[test]
fn peer_uni_streams_enforces_singletons_push_and_unknown_skip() {
    let mut tracker = PeerUniStreams::default();
    assert_eq!(
        tracker.accept(UniStreamKind::Control),
        Ok(UniStreamDecision::Control)
    );
    assert_eq!(
        tracker.accept(UniStreamKind::Control).unwrap_err().code,
        H3ErrorCode::H3_STREAM_CREATION_ERROR
    );
    assert_eq!(
        tracker.accept(UniStreamKind::QpackEncoder),
        Ok(UniStreamDecision::QpackEncoder)
    );
    assert_eq!(
        tracker
            .accept(UniStreamKind::QpackEncoder)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_STREAM_CREATION_ERROR
    );
    assert_eq!(
        tracker.accept(UniStreamKind::QpackDecoder),
        Ok(UniStreamDecision::QpackDecoder)
    );
    assert_eq!(
        tracker
            .accept(UniStreamKind::QpackDecoder)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_STREAM_CREATION_ERROR
    );
    assert_eq!(
        tracker.accept(UniStreamKind::Push).unwrap_err().code,
        H3ErrorCode::H3_ID_ERROR
    );
    assert_eq!(
        tracker.accept(UniStreamKind::Unknown(0x21)),
        Ok(UniStreamDecision::Ignore)
    );
}

#[test]
fn response_stream_handles_zero_length_data_grease_and_truncated_data_fin() {
    // 1. Valid 0-length DATA frames + unknown/0x41/0x54 frames interleaved with real DATA.
    let mut wire = Vec::new();
    let head = encode_response_qpack(&[(b":status", b"200"), (b"content-length", b"5")]);
    wire.extend_from_slice(&encode_headers_frame(&head).unwrap());
    let (empty_hdr, empty_len) = encode_data_header(0).unwrap();
    wire.extend_from_slice(&empty_hdr[..empty_len]);
    wire.extend_from_slice(&make_frame(0x41, b"unknown-extension-payload"));
    wire.extend_from_slice(&make_frame(FRAME_DATA, b"he"));
    wire.extend_from_slice(&empty_hdr[..empty_len]);
    wire.extend_from_slice(&make_frame(0x54, b"another-unknown"));
    wire.extend_from_slice(&make_frame(FRAME_DATA, b"llo"));
    wire.extend_from_slice(&empty_hdr[..empty_len]);

    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut buf = Bytes::from(wire);
    let ResponseEvent::Head(resp) = stream.decode_next(&mut buf).unwrap().unwrap() else {
        panic!("expected Head");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), Version::HTTP_3);
    let mut body = Vec::new();
    while let Some(ev) = stream.decode_next(&mut buf).unwrap() {
        match ev {
            ResponseEvent::Data(chunk) => body.extend_from_slice(&chunk),
            other => panic!("unexpected event {other:?}"),
        }
    }
    assert_eq!(body, b"hello");
    stream.finish().unwrap();

    // 2. Truncated DATA frame at clean FIN -> H3_FRAME_ERROR (NO panic!).
    let mut trunc = Vec::new();
    trunc.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")])).unwrap(),
    );
    let (hdr10, hdr10_len) = encode_data_header(10).unwrap();
    trunc.extend_from_slice(&hdr10[..hdr10_len]);
    trunc.extend_from_slice(b"short");
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut buf = Bytes::from(trunc);
    assert!(matches!(
        stream.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        stream.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Data(ref d)) if d.as_ref() == b"short"
    ));
    assert!(stream.decode_next(&mut buf).unwrap().is_none());
    let err = stream.finish().unwrap_err();
    assert!(matches!(
        err,
        H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_FRAME_ERROR,
            ..
        })
    ));
}

#[test]
fn response_stream_enforces_strict_pseudo_headers_1xx_cap_trailers_and_size_bounds() {
    // Duplicate :status, request pseudo-header, pseudo-after-regular, 101 -> H3_MESSAGE_ERROR.
    for bad_fields in [
        vec![(&b":status"[..], &b"200"[..]), (b":status", b"200")],
        vec![(b":status", b"200"), (b":method", b"GET")],
        vec![(b"x-a", b"1"), (b":status", b"200")],
        vec![(b":status", b"101")],
        vec![(b":status", b"200"), (b"connection", b"keep-alive")],
        vec![(b":status", b"200"), (b"te", b"trailers")],
        vec![(b":status", b"200"), (b"X-Upper", b"1")],
        vec![(b":status", b"200"), (b"x-ws", b" leading")],
    ] {
        let qpack = encode_response_qpack(&bad_fields);
        let err = decode_response_headers(&qpack, &Method::GET, 16 * 1024).unwrap_err();
        assert!(
            matches!(
                err,
                H3StreamRejection::Stream {
                    code: H3ErrorCode::H3_MESSAGE_ERROR,
                    ..
                }
            ),
            "expected H3_MESSAGE_ERROR for {bad_fields:?}, got {err:?}"
        );
    }

    // Oversized HEADERS frame rejected at frame header BEFORE buffering!
    let mut huge_hdr = Vec::new();
    varint::encode_vec(FRAME_HEADERS, &mut huge_hdr);
    varint::encode_vec(1_000_000_000, &mut huge_hdr);
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut buf = Bytes::from(huge_hdr);
    assert!(matches!(
        stream.decode_next(&mut buf),
        Err(H3StreamRejection::HeaderTooLarge {
            actual_size: 1_000_000_000,
            max_size: 16384,
        })
    ));

    // > MAX_INTERIM_RESPONSES 1xx loop -> H3_MESSAGE_ERROR.
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut wire = Vec::new();
    let h100 = encode_headers_frame(&encode_response_qpack(&[(b":status", b"100")])).unwrap();
    for _ in 0..=MAX_INTERIM_RESPONSES {
        wire.extend_from_slice(&h100);
    }
    let mut buf = Bytes::from(wire);
    for _ in 0..MAX_INTERIM_RESPONSES {
        assert!(matches!(
            stream.decode_next(&mut buf).unwrap(),
            Some(ResponseEvent::Interim(StatusCode::CONTINUE))
        ));
    }
    assert!(matches!(
        stream.decode_next(&mut buf),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));
    assert!(stream.saw_interim());
    assert!(!stream.has_final_headers());

    // Valid trailers decoded & inspected + clean FIN after final response.
    let mut tr_stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut tr_wire = Vec::new();
    tr_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")])).unwrap(),
    );
    tr_wire.extend_from_slice(&make_frame(FRAME_DATA, b"hi"));
    tr_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-digest", b"ok")])).unwrap(),
    );
    let mut tr_buf = Bytes::from(tr_wire);
    assert!(matches!(
        tr_stream.decode_next(&mut tr_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(tr_stream.has_final_headers());
    assert!(matches!(
        tr_stream.decode_next(&mut tr_buf).unwrap(),
        Some(ResponseEvent::Data(ref d)) if d.as_ref() == b"hi"
    ));
    let Some(ResponseEvent::Trailers(trailers)) = tr_stream.decode_next(&mut tr_buf).unwrap()
    else {
        panic!("expected decoded trailers");
    };
    assert_eq!(trailers.get("x-digest").unwrap(), "ok");
    tr_stream.finish().unwrap();

    // Clean FIN before final headers -> stream error H3_MESSAGE_ERROR (RFC 9114 §4.1.2).
    let mut empty_stream = ResponseStream::new(Method::GET, 16 * 1024);
    assert!(matches!(
        empty_stream.finish(),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // ControlStreamState::peer_settings() reflects decoded SETTINGS.
    let mut ctrl = ControlStreamState::new();
    let mut evs = Vec::new();
    ctrl.feed(
        Bytes::from(make_frame(FRAME_SETTINGS, &[0x06, 0x44, 0x00])),
        &mut evs,
    )
    .unwrap();
    assert_eq!(
        ctrl.peer_settings().unwrap().max_field_section_size,
        Some(1024)
    );

    // Trailers on 204 / HEAD or containing pseudo-headers -> H3_MESSAGE_ERROR.
    let valid_trailer_qpack = encode_response_qpack(&[(b"x-trailer", b"v")]);
    assert!(matches!(
        decode_response_trailers(
            &valid_trailer_qpack,
            &Method::GET,
            StatusCode::NO_CONTENT,
            4096
        ),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));
    let pseudo_trailer_qpack = encode_response_qpack(&[(b":status", b"200")]);
    assert!(matches!(
        decode_response_trailers(&pseudo_trailer_qpack, &Method::GET, StatusCode::OK, 4096),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // Empty PUSH_PROMISE payload -> H3_FRAME_ERROR (missing Push ID varint).
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut empty_push = Bytes::from(make_frame(FRAME_PUSH_PROMISE, &[]));
    assert!(matches!(
        stream.decode_next(&mut empty_push),
        Err(H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_FRAME_ERROR,
            ..
        }))
    ));

    // Non-empty PUSH_PROMISE on request stream -> H3_ID_ERROR.
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut buf = Bytes::from(make_frame(FRAME_PUSH_PROMISE, &[0x00]));
    assert!(matches!(
        stream.decode_next(&mut buf),
        Err(H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_ID_ERROR,
            ..
        }))
    ));
}

#[test]
fn request_encoder_enforces_peer_max_field_section_size_before_opening_stream() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-big"),
        HeaderValue::from_str(&"a".repeat(256)).unwrap(),
    );
    let uri: Uri = "https://example.test/".parse().unwrap();
    let err =
        encode_request_headers(&Method::GET, &uri, &headers, None, None, Some(128)).unwrap_err();
    assert!(matches!(
        err,
        AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            ..
        })
    ));
}

#[test]
fn huffman_expanded_response_headers_within_uncompressed_limit_are_accepted() {
    // Backslash `\` has a 19-bit RFC 7541 Huffman code (2.375× wire expansion).
    // A 200-byte backslash value expands to 475 wire bytes (> 300 + 64) while
    // its uncompressed RFC 9114 §4.2.2 size is only 32 + 7 + 3 + 32 + 6 + 200 = 280 <= 300.
    let val = vec![b'\\'; 200];
    let mut huff = Vec::new();
    crate::h2_proto::hpack::huffman::encode(&val, &mut huff);
    assert!(
        huff.len() > 364,
        "wire length {} must exceed old cap",
        huff.len()
    );

    let mut qpack = Vec::new();
    encode_empty_prefix(&mut qpack);
    encode_field_line(&mut qpack, b":status", b"200", Indexing::Default);
    // Literal Name + Huffman-encoded Value (0010_0 | len=6, "x-huff", H=1 | huff.len(), huff)
    encode_prefixed_int(&mut qpack, 0x20, 3, 6);
    qpack.extend_from_slice(b"x-huff");
    encode_prefixed_int(&mut qpack, 0x80, 7, huff.len() as u64);
    qpack.extend_from_slice(&huff);

    let frame = encode_headers_frame(&qpack).unwrap();
    let mut stream = ResponseStream::new(Method::GET, 300);
    let mut buf = frame.clone();
    let Some(ResponseEvent::Head(head)) = stream.decode_next(&mut buf).unwrap() else {
        panic!("valid Huffman-expanded response within 300B limit must decode cleanly");
    };
    assert_eq!(
        head.headers().get("x-huff").unwrap().as_bytes(),
        val.as_slice()
    );

    // When the limit is 250B (< 280B), bounded Huffman decoding rejects with HeaderTooLarge.
    let mut tight = ResponseStream::new(Method::GET, 250);
    let mut tight_buf = frame;
    assert!(matches!(
        tight.decode_next(&mut tight_buf),
        Err(H3StreamRejection::HeaderTooLarge { max_size: 250, .. })
    ));
}

#[test]
fn response_rejects_comma_separated_content_length_and_concatenates_cookies() {
    // RFC 9110 §8.6 / RFC 9114 §4.1.2: Content-Length is `1*DIGIT`, not an
    // HTTP/1.1 comma-separated list.
    let comma_cl = encode_response_qpack(&[(b":status", b"200"), (b"content-length", b"5, 5")]);
    assert!(matches!(
        decode_response_headers(&comma_cl, &Method::GET, 16 * 1024),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // Identical duplicate Content-Length fields normalize to a single field.
    let dup_cl = encode_response_qpack(&[
        (b":status", b"200"),
        (b"content-length", b"5"),
        (b"content-length", b"05"),
    ]);
    let decoded = decode_response_headers(&dup_cl, &Method::GET, 16 * 1024).unwrap();
    assert_eq!(decoded.expected_body_len, Some(5));
    assert_eq!(
        decoded
            .response
            .headers()
            .get_all("content-length")
            .iter()
            .count(),
        1
    );
    assert_eq!(
        decoded.response.headers().get("content-length").unwrap(),
        "5"
    );

    // RFC 9114 §4.2.1: multiple Cookie fields concatenate with `"; "`,
    // preserving sensitivity if any input field was NeverIndexed.
    let mut cookies_wire = Vec::new();
    encode_empty_prefix(&mut cookies_wire);
    encode_field_line(&mut cookies_wire, b":status", b"200", Indexing::Default);
    encode_field_line(&mut cookies_wire, b"cookie", b"a=1", Indexing::Default);
    encode_field_line(&mut cookies_wire, b"cookie", b"b=2", Indexing::NeverIndexed);
    let decoded_cookies = decode_response_headers(&cookies_wire, &Method::GET, 16 * 1024).unwrap();
    let cookie_values: Vec<_> = decoded_cookies
        .response
        .headers()
        .get_all(COOKIE)
        .iter()
        .collect();
    assert_eq!(cookie_values.len(), 1);
    assert_eq!(cookie_values[0].as_bytes(), b"a=1; b=2");
    assert!(cookie_values[0].is_sensitive());
}

#[test]
fn varint_decodes_non_minimal_encodings_and_rejects_overflow_without_mutating_vec() {
    //= references/rfc/rfc9000.txt#section-16
    //= type=test
    //# The QUIC variable-length integer encoding reserves the two most
    //# significant bits of the first byte to encode the base-2 logarithm of
    //# the integer encoding length in bytes.  The integer value is encoded
    //# on the remaining bits, in network byte order.
    //= references/rfc/rfc9000.txt#section-16
    //= type=test
    //# This means that integers are encoded on 1, 2, 4, or 8 bytes and can
    //# encode 6-, 14-, 30-, or 62-bit values, respectively.
    //= references/rfc/rfc9000.txt#section-16
    //= type=test
    //# Values do not need to be encoded on the minimum number of bytes
    //# necessary, with the sole exception of the Frame Type field; see
    //# Section 12.4.
    let non_minimal: &[(&[u8], u64)] = &[
        (&[0x40, 0x00], 0),
        (&[0x40, 0x01], 1),
        (&[0x80, 0x00, 0x00, 0x01], 1),
        (&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01], 1),
        (&[0x40, 0x40], 0x40),
    ];
    for &(wire, expected) in non_minimal {
        assert_eq!(varint::decode(wire), Some((expected, wire.len())));
        let mut dec = VarIntDecoder::new();
        assert_eq!(dec.feed(&[]), (None, 0));
        let mut got = None;
        for &b in wire {
            let (val, consumed) = dec.feed(&[b]);
            assert_eq!(consumed, 1);
            if val.is_some() {
                got = val;
            }
        }
        assert_eq!(got, Some(expected));
        assert!(!dec.has_partial_bytes());
    }

    let mut out = vec![0xaa];
    assert!(!varint::encode_vec(MAX_VARINT + 1, &mut out));
    assert_eq!(out, vec![0xaa]);
}

#[test]
#[cfg(not(miri))]
fn header_map_overflow_on_huge_qpack_field_count_returns_message_error_without_panicking() {
    // >32,768 distinct literal header names fit inside a 4 MiB
    // max_field_section_size (~1.25 MiB logical size) and previously panicked
    // `http::HeaderMap::append` (`MAX_SIZE = 1 << 15`).
    let mut payload = Vec::with_capacity(3 + 33_000 * 8);
    payload.extend_from_slice(&[0x00, 0x00, 0xd9]); // RIC=0, Base=0, :status 200
    for i in 0..33_000u32 {
        // Literal field line with literal name: 001 N=0 H=0 len=6 (0x26),
        // distinct lowercase name `xNNNNN`, empty value (0x00).
        let mut name = *b"x00000";
        let mut n = i;
        for slot in name[1..].iter_mut().rev() {
            *slot = b'0' + (n % 10) as u8;
            n /= 10;
        }
        payload.push(0x26);
        payload.extend_from_slice(&name);
        payload.push(0x00);
    }

    let err = decode_response_headers(&payload, &Method::GET, 4 * 1024 * 1024).unwrap_err();
    assert!(matches!(
        err,
        H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        }
    ));
}

#[test]
fn outgoing_request_path_normalization_enforces_rfc9114_options_and_relative_rules() {
    let empty = HeaderMap::new();
    // Authority-only URI (`path_and_query() == None`): OPTIONS defaults `:path`
    // to `*` (RFC 9114 §4.3.1), while GET defaults `:path` to `/`.
    let opts_no_path: Uri = "example.test:443".parse().unwrap();
    assert!(opts_no_path.path_and_query().is_none());
    let mut raw =
        encode_request_headers(&Method::OPTIONS, &opts_no_path, &empty, None, None, None).unwrap();
    let mut dec = FrameDecoder::new();
    let Some(FrameItem::Buffered { payload, .. }) = dec
        .decode_next(&mut raw, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected HEADERS frame");
    };
    let mut saw_path = None;
    decode_field_section(&payload, 4096, |n, v, _| {
        if n == b":path" {
            saw_path = Some(v.to_vec());
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(saw_path.as_deref(), Some(b"*".as_slice()));

    // GET without path component defaults `:path` to `/`.
    let mut raw_get =
        encode_request_headers(&Method::GET, &opts_no_path, &empty, None, None, None).unwrap();
    let Some(FrameItem::Buffered { payload, .. }) = dec
        .decode_next(&mut raw_get, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected HEADERS frame");
    };
    let mut saw_get_path = None;
    decode_field_section(&payload, 4096, |n, v, _| {
        if n == b":path" {
            saw_get_path = Some(v.to_vec());
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(saw_get_path.as_deref(), Some(b"/".as_slice()));

    // Explicit `*` is valid for OPTIONS and rejected for GET; query-only URI
    // normalizes to `/?query`; `*?query` and non-slash relative paths MUST be
    // rejected as InvalidUrl.
    let mut with_host = HeaderMap::new();
    with_host.insert(http::header::HOST, HeaderValue::from_static("example.test"));
    let star_only: Uri = "*".parse().unwrap();
    assert!(
        encode_request_headers(&Method::OPTIONS, &star_only, &with_host, None, None, None).is_ok()
    );
    assert!(matches!(
        encode_request_headers(&Method::GET, &star_only, &with_host, None, None, None),
        Err(AioductError::InvalidUrl(_))
    ));
    let query_only: Uri = "https://example.test?a=1".parse().unwrap();
    let mut raw_query =
        encode_request_headers(&Method::GET, &query_only, &empty, None, None, None).unwrap();
    let Some(FrameItem::Buffered { payload, .. }) = dec
        .decode_next(&mut raw_query, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected HEADERS frame");
    };
    let mut saw_query_path = None;
    decode_field_section(&payload, 4096, |n, v, _| {
        if n == b":path" {
            saw_query_path = Some(v.to_vec());
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(saw_query_path.as_deref(), Some(b"/?a=1".as_slice()));

    assert_eq!(
        super::headers::normalize_outgoing_path(Some(""), AsteriskPath::Allow).unwrap(),
        "*"
    );
    assert_eq!(
        super::headers::normalize_outgoing_path(Some(""), AsteriskPath::Forbid).unwrap(),
        "/"
    );
    assert!(matches!(
        super::headers::normalize_outgoing_path(Some("*?foo=1"), AsteriskPath::Allow),
        Err(AioductError::InvalidUrl(_))
    ));
    assert!(matches!(
        super::headers::normalize_outgoing_path(Some("foo/bar"), AsteriskPath::Forbid),
        Err(AioductError::InvalidUrl(_))
    ));

    // Uppercase scheme normalizes to lowercase and Host-only request omits `:authority`.
    let upper: Uri = "HTTPS://example.test/ok".parse().unwrap();
    assert!(encode_request_headers(&Method::GET, &upper, &empty, None, None, None).is_ok());
    let host_only_uri: Uri = "/host-only".parse().unwrap();
    assert!(
        encode_request_headers(&Method::GET, &host_only_uri, &with_host, None, None, None).is_ok()
    );
}

#[test]
fn non_productive_control_stream_and_uni_stream_floods_emit_h3_excessive_load() {
    // 1. Unknown unidirectional stream flood -> H3_EXCESSIVE_LOAD.
    let mut uni = PeerUniStreams::default();
    for i in 0..super::control::MAX_IGNORED_UNI_STREAMS {
        assert_eq!(
            uni.accept(UniStreamKind::Unknown(0x21 + 0x1f * u64::from(i)))
                .unwrap(),
            UniStreamDecision::Ignore
        );
    }
    assert_eq!(
        uni.accept(UniStreamKind::Unknown(0x21)).unwrap_err().code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // 2. Control-stream unknown/GREASE frame flood -> H3_EXCESSIVE_LOAD.
    let mut ctrl = ControlStreamState::new();
    let mut events = Vec::new();
    ctrl.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut events)
        .unwrap();
    let mut flood = Vec::new();
    for _ in 0..=super::control::MAX_NON_PRODUCTIVE_CONTROL_FRAMES {
        flood.extend_from_slice(&make_frame(0x21, &[]));
    }
    assert_eq!(
        ctrl.feed(Bytes::from(flood), &mut events).unwrap_err().code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // 3. Control-stream redundant identical GOAWAY flood -> H3_EXCESSIVE_LOAD.
    let mut ctrl_goaway = ControlStreamState::new();
    ctrl_goaway
        .feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut events)
        .unwrap();
    let mut goaway_flood = Vec::new();
    for _ in 0..=(super::control::MAX_NON_PRODUCTIVE_CONTROL_FRAMES + 1) {
        goaway_flood.extend_from_slice(&encode_goaway_frame(4).unwrap());
    }
    assert_eq!(
        ctrl_goaway
            .feed(Bytes::from(goaway_flood), &mut events)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // 4. Request-stream empty DATA flood -> H3_EXCESSIVE_LOAD.
    let mut stream = ResponseStream::new(Method::GET, 16 * 1024);
    let mut wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    for _ in 0..=super::stream::MAX_NON_PRODUCTIVE_STREAM_FRAMES {
        wire.extend_from_slice(&make_frame(FRAME_DATA, &[]));
    }
    let mut buf = Bytes::from(wire);
    assert!(matches!(
        stream.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        stream.decode_next(&mut buf),
        Err(H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_EXCESSIVE_LOAD,
            ..
        }))
    ));
}

#[test]
fn qpack_response_headers_stream_and_error_edge_branches_cover_protocol_boundaries() {
    // Out-of-range static table indices (indexed §4.5.2 and name-ref §4.5.4).
    let mut bad_idx = Vec::new();
    encode_empty_prefix(&mut bad_idx);
    encode_prefixed_int(&mut bad_idx, 0xc0, 6, STATIC_TABLE_LEN as u64);
    assert!(matches!(
        decode_field_section(&bad_idx, 4096, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(
            H3ConnectionClose {
                code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ..
            }
        ))
    ));
    let mut bad_name_idx = Vec::new();
    encode_empty_prefix(&mut bad_name_idx);
    encode_prefixed_int(&mut bad_name_idx, 0x50, 4, STATIC_TABLE_LEN as u64);
    bad_name_idx.push(0x00);
    assert!(matches!(
        decode_field_section(&bad_name_idx, 4096, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(
            H3ConnectionClose {
                code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ..
            }
        ))
    ));

    // Invalid Huffman padding (0x00 is non-EOS padding) & truncated string literal -> QPACK_DECOMPRESSION_FAILED.
    let bad_huff = [0x00, 0x00, 0x50, 0x81, 0x00]; // name idx 0 + H=1 len=1 byte 0x00
    assert!(matches!(
        decode_field_section(&bad_huff, 4096, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(
            H3ConnectionClose {
                code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ..
            }
        ))
    ));
    let trunc_str = [0x00, 0x00, 0x50, 0x05, b'a', b'b'];
    assert!(matches!(
        decode_field_section(&trunc_str, 4096, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(
            H3ConnectionClose {
                code: H3ErrorCode::QPACK_DECOMPRESSION_FAILED,
                ..
            }
        ))
    ));

    // Cookie sensitivity length boundary (<= 20 NeverIndexed vs 21 Default) & Proxy-Authorization.
    let mut req_headers = HeaderMap::new();
    req_headers.insert(COOKIE, HeaderValue::from_static("12345678901234567890")); // 20B -> NeverIndexed
    req_headers.append(COOKIE, HeaderValue::from_static("123456789012345678901")); // 21B -> Default
    req_headers.insert(
        http::header::PROXY_AUTHORIZATION,
        HeaderValue::from_static("Basic dGVzdA=="),
    );
    let uri: Uri = "https://example.test/auth".parse().unwrap();
    let mut wire =
        encode_request_headers(&Method::GET, &uri, &req_headers, None, None, None).unwrap();
    let mut fdec = FrameDecoder::new();
    let Some(FrameItem::Buffered { payload, .. }) = fdec
        .decode_next(&mut wire, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected HEADERS");
    };
    let mut cookies = Vec::new();
    let mut proxy_auth_idx = None;
    decode_field_section(&payload, 16 * 1024, |n, v, idx| {
        if n == b"cookie" {
            cookies.push((v.len(), idx));
        } else if n == b"proxy-authorization" {
            proxy_auth_idx = Some(idx);
        }
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(
        cookies,
        vec![(20, Indexing::NeverIndexed), (21, Indexing::Default)]
    );
    assert_eq!(proxy_auth_idx, Some(Indexing::NeverIndexed));

    // Invalid status codes, missing :status, conflicting/invalid Content-Length, forbidden trailers.
    for bad_status in [b"20".as_slice(), b"20a", b"099", b"600"] {
        let q = encode_response_qpack(&[(b":status", bad_status)]);
        assert!(matches!(
            decode_response_headers(&q, &Method::GET, 4096),
            Err(H3StreamRejection::Stream {
                code: H3ErrorCode::H3_MESSAGE_ERROR,
                ..
            })
        ));
    }
    let missing_status = encode_response_qpack(&[(b"x-a", b"1")]);
    assert!(decode_response_headers(&missing_status, &Method::GET, 4096).is_err());

    let conflict_cl = encode_response_qpack(&[
        (b":status", b"200"),
        (b"content-length", b"5"),
        (b"content-length", b"6"),
    ]);
    assert!(decode_response_headers(&conflict_cl, &Method::GET, 4096).is_err());

    let cl_on_204 = encode_response_qpack(&[(b":status", b"204"), (b"content-length", b"0")]);
    assert!(decode_response_headers(&cl_on_204, &Method::GET, 4096).is_err());

    let nonzero_205 = encode_response_qpack(&[(b":status", b"205"), (b"content-length", b"1")]);
    assert!(decode_response_headers(&nonzero_205, &Method::GET, 4096).is_err());

    let zero_205 = encode_response_qpack(&[(b":status", b"205"), (b"content-length", b"0")]);
    assert_eq!(
        decode_response_headers(&zero_205, &Method::GET, 4096)
            .unwrap()
            .expected_body_len,
        Some(0)
    );

    let forbidden_trailer = encode_response_qpack(&[(b"content-length", b"5")]);
    assert!(matches!(
        decode_response_trailers(&forbidden_trailer, &Method::GET, StatusCode::OK, 4096),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // DATA before HEADERS, control frame on request stream, and short body at FIN.
    let mut s_early = ResponseStream::new(Method::GET, 4096);
    let mut data_first = Bytes::from(make_frame(FRAME_DATA, b"nope"));
    assert!(matches!(
        s_early.decode_next(&mut data_first),
        Err(H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_FRAME_UNEXPECTED,
            ..
        }))
    ));
    let mut s_ctrl = ResponseStream::new(Method::GET, 4096);
    let mut settings_on_req = Bytes::from(make_frame(FRAME_SETTINGS, &[]));
    assert!(matches!(
        s_ctrl.decode_next(&mut settings_on_req),
        Err(H3StreamRejection::Connection(H3ConnectionClose {
            code: H3ErrorCode::H3_FRAME_UNEXPECTED,
            ..
        }))
    ));
    let mut s_short = ResponseStream::new(Method::GET, 4096);
    let mut short_wire = encode_headers_frame(&encode_response_qpack(&[
        (b":status", b"200"),
        (b"content-length", b"10"),
    ]))
    .unwrap()
    .to_vec();
    short_wire.extend_from_slice(&make_frame(FRAME_DATA, b"abc"));
    let mut short_buf = Bytes::from(short_wire);
    assert!(matches!(
        s_short.decode_next(&mut short_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_short.decode_next(&mut short_buf).unwrap(),
        Some(ResponseEvent::Data(_))
    ));
    assert!(matches!(
        s_short.finish(),
        Err(H3StreamRejection::BodyFraming(_))
    ));

    // Control frame length bounds & H3ErrorCode Display formatting.
    let mut ctrl = ControlStreamState::new();
    let mut evs = Vec::new();
    ctrl.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut evs)
        .unwrap();
    assert_eq!(
        ctrl.feed(Bytes::from(make_frame(FRAME_GOAWAY, &[])), &mut evs)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    assert_eq!(
        H3ErrorCode::H3_MESSAGE_ERROR.name(),
        Some("H3_MESSAGE_ERROR")
    );
    assert_eq!(
        H3ErrorCode::H3_REQUEST_INCOMPLETE.name(),
        Some("H3_REQUEST_INCOMPLETE")
    );
    assert_eq!(
        H3ErrorCode::H3_CONNECT_ERROR.name(),
        Some("H3_CONNECT_ERROR")
    );
    assert_eq!(H3ErrorCode(0xdead).name(), None);

    // Structured H3StreamRejection::into_aioduct_error preserves H3_MESSAGE_ERROR code.
    let msg_err = H3StreamRejection::message_error("bad header").into_aioduct_error();
    assert_eq!(
        msg_err
            .http_protocol()
            .and_then(HttpProtocolError::h3_error_code),
        Some(HttpProtocolError::H3_MESSAGE_ERROR)
    );
    let too_big = H3StreamRejection::HeaderTooLarge {
        actual_size: 2048,
        max_size: 1024,
    }
    .into_aioduct_error();
    assert!(matches!(
        too_big,
        AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: Some(HttpProtocolVersion::Http3),
            ..
        })
    ));
}

#[test]
fn flood_caps_strict_request_cl_qpack_and_stream_edge_branches() {
    // 1. ControlStreamState total GOAWAY cap (strictly decreasing flood -> H3_EXCESSIVE_LOAD).
    let mut ctrl = ControlStreamState::new();
    let mut evs = Vec::new();
    ctrl.feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut evs)
        .unwrap();
    for step in 0..super::control::MAX_GOAWAY_FRAMES {
        let id = u64::from(super::control::MAX_GOAWAY_FRAMES - step) * 4;
        let mut payload = Vec::new();
        assert!(varint::encode_vec(id, &mut payload));
        ctrl.feed(Bytes::from(make_frame(FRAME_GOAWAY, &payload)), &mut evs)
            .unwrap();
    }
    assert_eq!(
        ctrl.feed(Bytes::from(make_frame(FRAME_GOAWAY, &[0])), &mut evs)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // 2. PeerUniStreams aborted-before-type flood -> H3_EXCESSIVE_LOAD.
    let mut uni = PeerUniStreams::default();
    for _ in 0..super::control::MAX_IGNORED_UNI_STREAMS {
        uni.record_aborted_before_type().unwrap();
    }
    assert_eq!(
        uni.record_aborted_before_type().unwrap_err().code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );

    // 3. DecoderStreamValidator Stream Cancellation flood bounded by 64 + opened_request_streams.
    let mut dec = DecoderStreamValidator::default();
    let flood = vec![0x40u8; (super::qpack::MAX_UNPROMPTED_DECODER_CANCELLATIONS as usize) + 1];
    assert_eq!(
        dec.feed_with_opened_streams(&flood, 0).unwrap_err().code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );
    let mut dec_with_reqs = DecoderStreamValidator::default();
    dec_with_reqs.feed_with_opened_streams(&flood, 4).unwrap();
    // Exact MAX_VARINT Stream Cancellation accepted; >9 continuation bytes rejected.
    let mut max_cancel = vec![0x7fu8];
    let mut rem = MAX_VARINT - 63;
    while rem >= 0x80 {
        max_cancel.push((rem as u8 & 0x7f) | 0x80);
        rem >>= 7;
    }
    max_cancel.push(rem as u8);
    dec_with_reqs
        .feed_with_opened_streams(&max_cancel, 10)
        .unwrap();
    let mut overlong_cancel = vec![0x7fu8];
    overlong_cancel.extend_from_slice(&[0x80; 10]);
    assert_eq!(
        dec_with_reqs
            .feed_with_opened_streams(&overlong_cancel, 10)
            .unwrap_err()
            .code,
        H3ErrorCode::QPACK_DECODER_STREAM_ERROR
    );

    // 4. Outgoing strict RFC 9110 §8.6 Content-Length validation.
    let uri: Uri = "https://example.test/upload".parse().unwrap();
    for bad in ["5, 5", "", "abc", "9999999999999999999999999"] {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::CONTENT_LENGTH,
            HeaderValue::from_str(bad).unwrap(),
        );
        assert!(matches!(
            super::headers::validate_h3_request_head(&Method::POST, &uri, &h, None, None),
            Err(AioductError::InvalidHeader(_))
        ));
    }
    let mut dup_cl = HeaderMap::new();
    dup_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
    dup_cl.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
    assert!(matches!(
        super::headers::validate_h3_request_head(&Method::POST, &uri, &dup_cl, None, Some(5)),
        Err(AioductError::InvalidHeader(_))
    ));

    // 5. QPACK prefixed integer & field section edge branches.
    assert!(matches!(
        decode_field_section(&[], 1024, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(c))
            if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
    ));
    assert!(matches!(
        decode_field_section(&[0x00], 1024, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(c))
            if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
    ));
    // Truncated & >9-continuation & overflow prefixed integers in static index.
    assert!(matches!(
        decode_field_section(&[0x00, 0x00, 0xff], 1024, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(c))
            if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
    ));
    let mut overlong_int = vec![0x00, 0x00, 0xff];
    overlong_int.extend_from_slice(&[0x80; 10]);
    assert!(matches!(
        decode_field_section(&overlong_int, 1024, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(c))
            if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
    ));
    let overflow_int = [
        0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
    ];
    assert!(matches!(
        decode_field_section(&overflow_int, 1024, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::Connection(c))
            if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
    ));
    // Non-Huffman max_field_section_size rejections across all representation kinds.
    // Static indexed (`age: 0` -> 32 + 3 + 1 = 36 > 10).
    assert!(matches!(
        decode_field_section(&[0x00, 0x00, 0xc2], 10, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::TooLarge { .. })
    ));
    // Literal with static name ref (`:path` = 5 bytes, value len = 20 -> 57 > 40).
    let mut lit_ref_big = vec![0x00, 0x00, 0x51, 20];
    lit_ref_big.extend_from_slice(&[b'a'; 20]);
    assert!(matches!(
        decode_field_section(&lit_ref_big, 40, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::TooLarge { .. })
    ));
    // Literal with literal name (`x-k` = 3 bytes, value len = 20 -> 55 > 40).
    let mut lit_raw_big = vec![0x00, 0x00, 0x23, b'x', b'-', b'k', 20];
    lit_raw_big.extend_from_slice(&[b'v'; 20]);
    assert!(matches!(
        decode_field_section(&lit_raw_big, 40, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::TooLarge { .. })
    ));

    // 6. PeerSettings truncated varints, valid boolean 0/1, LocalSettings clamping.
    assert_eq!(
        PeerSettings::decode(&[0x40]).unwrap_err().code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    assert_eq!(
        PeerSettings::decode(&[0x06]).unwrap_err().code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    //= references/rfc/rfc9297.txt#section-2.1.1
    //= type=test
    //# The value of the SETTINGS_H3_DATAGRAM setting MUST be either 0 or 1.
    //# A value of 0 indicates that the implementation is not willing to
    //# receive HTTP Datagrams.  If the SETTINGS_H3_DATAGRAM setting is
    //# received with a value that is neither 0 nor 1, the receiver MUST
    //# terminate the connection with error H3_SETTINGS_ERROR.
    let bools = PeerSettings::decode(&[0x08, 0x01, 0x33, 0x00]).unwrap();
    assert!(bools.enable_connect_protocol);
    assert!(!bools.enable_h3_datagram);
    let bools2 = PeerSettings::decode(&[0x08, 0x00, 0x33, 0x01]).unwrap();
    assert!(!bools2.enable_connect_protocol);
    assert!(bools2.enable_h3_datagram);
    assert_eq!(
        PeerSettings::decode(&[0x33, 0x02]).unwrap_err().code,
        H3ErrorCode::H3_SETTINGS_ERROR
    );
    let mut clamped_wire = LocalSettings {
        max_field_section_size: u64::MAX,
    }
    .encode_control_stream_preface();
    assert_eq!(clamped_wire.split_to(1).as_ref(), &[0x00]);
    let mut fdec = FrameDecoder::new();
    let Some(FrameItem::Buffered { payload, .. }) = fdec
        .decode_next(&mut clamped_wire, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected SETTINGS frame");
    };
    let decoded_local = PeerSettings::decode(&payload).unwrap();
    assert_eq!(decoded_local.max_field_section_size, Some(MAX_VARINT));

    // 7. ResponseStream edge branches: DATA/HEADERS after trailers, reserved H2
    //    frames, unknown/GREASE flood, short Content-Length before trailers,
    //    truncated HEADERS/skipped frame at FIN, and trailers on 205/304/HEAD.
    let mut s_after_tr = ResponseStream::new(Method::GET, 4096);
    let mut wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-tr", b"ok")])).unwrap(),
    );
    wire.extend_from_slice(&make_frame(FRAME_DATA, b"late"));
    let mut buf = Bytes::from(wire);
    assert!(matches!(
        s_after_tr.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_after_tr.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Trailers(_))
    ));
    assert!(matches!(
        s_after_tr.decode_next(&mut buf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
    ));

    let mut s_res = ResponseStream::new(Method::GET, 4096);
    let mut res_buf = Bytes::from(make_frame(0x02, &[])); // HTTP/2 PRIORITY reserved
    assert!(matches!(
        s_res.decode_next(&mut res_buf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
    ));

    let mut s_flood = ResponseStream::new(Method::GET, 4096);
    let mut flood_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    for i in 0..=super::stream::MAX_NON_PRODUCTIVE_STREAM_FRAMES {
        flood_wire.extend_from_slice(&make_frame(0x21 + 0x1f * u64::from(i), &[]));
    }
    let mut fbuf = Bytes::from(flood_wire);
    assert!(matches!(
        s_flood.decode_next(&mut fbuf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_flood.decode_next(&mut fbuf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_EXCESSIVE_LOAD
    ));

    // Short Content-Length rejected immediately upon trailers arrival.
    let mut s_cl_tr = ResponseStream::new(Method::GET, 4096);
    let mut cl_tr_wire = encode_headers_frame(&encode_response_qpack(&[
        (b":status", b"200"),
        (b"content-length", b"10"),
    ]))
    .unwrap()
    .to_vec();
    cl_tr_wire.extend_from_slice(&make_frame(FRAME_DATA, b"hi"));
    cl_tr_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-tr", b"1")])).unwrap(),
    );
    let mut cl_tr_buf = Bytes::from(cl_tr_wire);
    assert!(matches!(
        s_cl_tr.decode_next(&mut cl_tr_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_cl_tr.decode_next(&mut cl_tr_buf).unwrap(),
        Some(ResponseEvent::Data(_))
    ));
    assert!(matches!(
        s_cl_tr.decode_next(&mut cl_tr_buf),
        Err(H3StreamRejection::BodyFraming(_))
    ));

    // Truncated HEADERS frame and truncated skipped unknown frame at FIN -> H3_FRAME_ERROR.
    let mut s_trunc_hdr = ResponseStream::new(Method::GET, 4096);
    let mut th_buf = Bytes::from_static(&[0x01, 0x10, 0x00, 0x00]);
    assert!(s_trunc_hdr.decode_next(&mut th_buf).unwrap().is_none());
    assert!(matches!(
        s_trunc_hdr.finish(),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_ERROR
    ));
    let mut s_trunc_skip = ResponseStream::new(Method::GET, 4096);
    let mut ts_buf = Bytes::from_static(&[0x21, 0x10, 0xaa, 0xbb]);
    assert!(s_trunc_skip.decode_next(&mut ts_buf).unwrap().is_none());
    assert!(matches!(
        s_trunc_skip.finish(),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_ERROR
    ));

    // Trailers on HEAD / 205 / 304 rejected as BodyFraming.
    for (method, status) in [
        (Method::HEAD, b"200".as_slice()),
        (Method::GET, b"205".as_slice()),
        (Method::GET, b"304".as_slice()),
    ] {
        let mut s = ResponseStream::new(method, 4096);
        let mut w = encode_headers_frame(&encode_response_qpack(&[(b":status", status)]))
            .unwrap()
            .to_vec();
        w.extend_from_slice(
            &encode_headers_frame(&encode_response_qpack(&[(b"x-tr", b"1")])).unwrap(),
        );
        let mut b = Bytes::from(w);
        assert!(matches!(
            s.decode_next(&mut b).unwrap(),
            Some(ResponseEvent::Head(_))
        ));
        assert!(matches!(
            s.decode_next(&mut b),
            Err(H3StreamRejection::Stream {
                code: H3ErrorCode::H3_MESSAGE_ERROR,
                ..
            })
        ));
    }

    // Response header field validation edge cases: CTL char, trailing OWS, bad Content-Length.
    for bad_pair in [
        (b"x-ctl".as_slice(), b"abc\x01def".as_slice()),
        (b"x-ows".as_slice(), b"trailing ".as_slice()),
        (b"content-length".as_slice(), b"".as_slice()),
        (b"content-length".as_slice(), b"\xff".as_slice()),
        (
            b"content-length".as_slice(),
            b"99999999999999999999999999".as_slice(),
        ),
    ] {
        let block = encode_response_qpack(&[(b":status", b"200"), bad_pair]);
        assert!(matches!(
            decode_response_headers(&block, &Method::GET, 4096),
            Err(H3StreamRejection::Stream {
                code: H3ErrorCode::H3_MESSAGE_ERROR,
                ..
            })
        ));
    }
    let cl_on_100 = encode_response_qpack(&[(b":status", b"100"), (b"content-length", b"0")]);
    assert!(matches!(
        decode_response_headers(&cl_on_100, &Method::GET, 4096),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // 8. ControlStreamState oversized single GREASE frame (>64 KiB) -> H3_EXCESSIVE_LOAD,
    //    Default constructors, and 9-byte GOAWAY -> H3_FRAME_ERROR.
    let mut ctrl_oversized = ControlStreamState::default();
    let _uni_dec_default = UniStreamHeaderDecoder::default();
    let mut evs = Vec::new();
    ctrl_oversized
        .feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut evs)
        .unwrap();
    let mut huge_grease = Vec::new();
    assert!(varint::encode_vec(0x21, &mut huge_grease));
    assert!(varint::encode_vec(
        super::control::MAX_NON_PRODUCTIVE_CONTROL_BYTES + 1,
        &mut huge_grease
    ));
    assert_eq!(
        ctrl_oversized
            .feed(Bytes::from(huge_grease), &mut evs)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_EXCESSIVE_LOAD
    );
    let mut ctrl_9b = ControlStreamState::new();
    ctrl_9b
        .feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut evs)
        .unwrap();
    assert_eq!(
        ctrl_9b
            .feed(Bytes::from(make_frame(FRAME_GOAWAY, &[0u8; 9])), &mut evs)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    // Truncated single-varint GOAWAY payload (2-byte varint header with 1 byte).
    let mut ctrl_trunc_goaway = ControlStreamState::new();
    ctrl_trunc_goaway
        .feed(Bytes::from(make_frame(FRAME_SETTINGS, &[])), &mut evs)
        .unwrap();
    assert_eq!(
        ctrl_trunc_goaway
            .feed(Bytes::from(make_frame(FRAME_GOAWAY, &[0x40])), &mut evs)
            .unwrap_err()
            .code,
        H3ErrorCode::H3_FRAME_ERROR
    );

    // 9. DecoderStreamValidator fail-fast on 9th continuation byte with 0x80 set
    //    and u64 shift/add overflow.
    let mut dec_fast = DecoderStreamValidator::default();
    let nine_cont = [0x7fu8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
    assert_eq!(
        dec_fast
            .feed_with_opened_streams(&nine_cont, 0)
            .unwrap_err()
            .code,
        H3ErrorCode::QPACK_DECODER_STREAM_ERROR
    );
    let mut dec_ovf = DecoderStreamValidator::default();
    let ovf_cancel = [0x7fu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
    assert_eq!(
        dec_ovf
            .feed_with_opened_streams(&ovf_cancel, 0)
            .unwrap_err()
            .code,
        H3ErrorCode::QPACK_DECODER_STREAM_ERROR
    );

    // 10. Strict Host / :authority syntax and non-ASCII outgoing Content-Length.
    let host_only_uri: Uri = "/resource".parse().unwrap();
    for bad_host in [
        "bad host",
        "example.com/evil",
        "example.com:99999",
        "example.com:",
        "[::1]:",
        "[]",
        "[not-an-ipv6]",
        "[::1]extra",
    ] {
        let mut h = HeaderMap::new();
        h.insert(http::header::HOST, HeaderValue::from_str(bad_host).unwrap());
        assert!(
            super::headers::validate_h3_request_head(&Method::GET, &host_only_uri, &h, None, None)
                .is_err(),
            "bad Host `{bad_host}` must be rejected"
        );
    }
    let mut ipv6_host = HeaderMap::new();
    ipv6_host.insert(http::header::HOST, HeaderValue::from_static("[::1]:8443"));
    assert!(
        super::headers::validate_h3_request_head(
            &Method::GET,
            &host_only_uri,
            &ipv6_host,
            None,
            None,
        )
        .is_ok()
    );
    let mut non_ascii_cl = HeaderMap::new();
    non_ascii_cl.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    assert!(matches!(
        super::headers::validate_h3_request_head(&Method::POST, &uri, &non_ascii_cl, None, None),
        Err(AioductError::InvalidHeader(_))
    ));

    // 11. h3_proto/error.rs empty-reason and body_framing fallback branches.
    let empty_close = H3ConnectionClose::new(H3ErrorCode::H3_FRAME_ERROR, "").into_protocol_error();
    assert_eq!(
        empty_close.h3_error_code(),
        Some(HttpProtocolError::H3_FRAME_ERROR)
    );
    assert!(
        empty_close
            .to_string()
            .contains("local HTTP/3 protocol error")
    );
    let empty_stream = H3StreamRejection::message_error("").into_aioduct_error();
    assert!(
        empty_stream
            .to_string()
            .contains("HTTP/3 stream protocol error")
    );
    let framing_fallback = H3StreamRejection::body_framing(AioductError::WriteTimeout);
    assert!(matches!(
        framing_fallback,
        H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        }
    ));
    let body_framing_err =
        H3StreamRejection::BodyFraming("mismatch".to_owned()).into_aioduct_error();
    assert!(matches!(body_framing_err, AioductError::InvalidHeader(_)));
    let conn_rej_err =
        H3StreamRejection::Connection(H3ConnectionClose::frame_error("bad")).into_aioduct_error();
    assert_eq!(
        conn_rej_err
            .http_protocol()
            .and_then(HttpProtocolError::h3_error_code),
        Some(HttpProtocolError::H3_FRAME_ERROR)
    );

    // 12. frame.rs Default, MAX_VARINT+1 encoders, and partial ReadingType/ReadingLen EOF.
    let mut fd_type = FrameDecoder::default();
    let mut one_byte = Bytes::from_static(&[0x40]);
    assert!(
        fd_type
            .decode_next(&mut one_byte, |_, _| Ok::<_, ()>(FrameAction::Skip))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fd_type.on_eof().unwrap_err().code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    let mut fd_len = FrameDecoder::new();
    let mut type_and_half_len = Bytes::from_static(&[0x00, 0x40]);
    assert!(
        fd_len
            .decode_next(&mut type_and_half_len, |_, _| Ok::<_, ()>(
                FrameAction::Skip
            ))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fd_len.on_eof().unwrap_err().code,
        H3ErrorCode::H3_FRAME_ERROR
    );
    assert!(super::frame::encode_data_header(MAX_VARINT + 1).is_none());
    assert!(super::frame::encode_goaway_frame(MAX_VARINT + 1).is_none());

    // 13. stream.rs Finished phase idempotence & HEADERS after trailers,
    //     plus QPACK truncated string literals & static name-ref budget,
    //     plus HEAD/304 responses with non-zero Content-Length.
    let mut s_fin = ResponseStream::new(Method::GET, 4096);
    let mut fin_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    fin_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-tr", b"1")])).unwrap(),
    );
    fin_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-tr2", b"2")])).unwrap(),
    );
    let mut fin_buf = Bytes::from(fin_wire);
    assert!(matches!(
        s_fin.decode_next(&mut fin_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_fin.decode_next(&mut fin_buf).unwrap(),
        Some(ResponseEvent::Trailers(_))
    ));
    assert!(matches!(
        s_fin.decode_next(&mut fin_buf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
    ));
    let mut s_done = ResponseStream::new(Method::GET, 4096);
    let mut done_buf =
        encode_headers_frame(&encode_response_qpack(&[(b":status", b"204")])).unwrap();
    assert!(matches!(
        s_done.decode_next(&mut done_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    s_done.finish().unwrap();
    s_done.finish().unwrap();
    let mut extra = Bytes::from_static(&[0x00, 0x00]);
    assert!(s_done.decode_next(&mut extra).unwrap().is_none());

    // QPACK truncated missing string literals & static name ref exceeding line_budget.
    for trunc in [&[0x00u8, 0x00, 0x50][..], &[0x00, 0x00, 0x21, b'a'][..]] {
        assert!(matches!(
            decode_field_section(trunc, 1024, |_, _, _| Ok::<(), ()>(())),
            Err(super::qpack::DecodeSectionOutcome::Connection(c))
                if c.code == H3ErrorCode::QPACK_DECOMPRESSION_FAILED
        ));
    }
    assert!(matches!(
        decode_field_section(&[0x00, 0x00, 0x50, 0x00], 35, |_, _, _| Ok::<(), ()>(())),
        Err(super::qpack::DecodeSectionOutcome::TooLarge { .. })
    ));

    // HEAD and 304 responses MAY carry non-zero Content-Length while expecting 0 body bytes.
    for (method, status) in [
        (Method::HEAD, b"200".as_slice()),
        (Method::GET, b"304".as_slice()),
    ] {
        let block = encode_response_qpack(&[(b":status", status), (b"content-length", b"100")]);
        let decoded = decode_response_headers(&block, &method, 4096).unwrap();
        assert_eq!(decoded.expected_body_len, Some(0));
        assert_eq!(
            decoded
                .response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .map(|v| v.as_bytes()),
            Some(b"100".as_slice())
        );
    }
}

#[test]
fn request_stream_unknown_frame_skipped_bytes_bounded_and_reset_by_data() {
    // 1. Single oversized unknown/GREASE frame on a request stream is rejected
    //    at the frame header immediately with H3_EXCESSIVE_LOAD without draining.
    let mut s_single = ResponseStream::new(Method::GET, 4096);
    let mut single_hdr = Vec::new();
    assert!(varint::encode_vec(0x21, &mut single_hdr));
    assert!(varint::encode_vec(
        MAX_NON_PRODUCTIVE_STREAM_BYTES + 1,
        &mut single_hdr
    ));
    let mut input = Bytes::from(single_hdr);
    assert!(matches!(
        s_single.decode_next(&mut input),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_EXCESSIVE_LOAD
    ));

    // 2. Cumulative unknown frames exceeding MAX_NON_PRODUCTIVE_STREAM_BYTES
    //    without productive frames fail with H3_EXCESSIVE_LOAD.
    let mut s_cum = ResponseStream::new(Method::GET, 4096);
    let mut cum_wire = Vec::new();
    cum_wire.extend_from_slice(&make_frame(0x21, &vec![0u8; 40_000]));
    cum_wire.extend_from_slice(&make_frame(0x40, &vec![0u8; 30_000]));
    let mut cum_input = Bytes::from(cum_wire);
    assert!(matches!(
        s_cum.decode_next(&mut cum_input),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_EXCESSIVE_LOAD
    ));

    // 3. Productive HEADERS and DATA reset the skipped-byte budget so legitimate
    //    extension frames interleaved with response data succeed.
    let mut s_ok = ResponseStream::new(Method::GET, 4096);
    let mut ok_wire = Vec::new();
    ok_wire.extend_from_slice(&make_frame(0x21, &vec![0u8; 40_000]));
    let head = encode_response_qpack(&[(b":status", b"200")]);
    ok_wire.extend_from_slice(&make_frame(FRAME_HEADERS, &head));
    ok_wire.extend_from_slice(&make_frame(0x40, &vec![0u8; 40_000]));
    ok_wire.extend_from_slice(&make_frame(FRAME_DATA, b"ok"));
    ok_wire.extend_from_slice(&make_frame(0x5f, &vec![0u8; 40_000]));
    let mut ok_input = Bytes::from(ok_wire);
    assert!(matches!(
        s_ok.decode_next(&mut ok_input).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        s_ok.decode_next(&mut ok_input).unwrap(),
        Some(ResponseEvent::Data(b)) if b == Bytes::from_static(b"ok")
    ));
    assert!(s_ok.decode_next(&mut ok_input).unwrap().is_none());
    s_ok.finish().unwrap();
}

//= references/rfc/rfc9114.txt#section-4.1
//= type=test
//# Receipt of an invalid sequence of frames MUST be treated as a
//# connection error of type H3_FRAME_UNEXPECTED.  In particular, a DATA
//# frame before any HEADERS frame, or a HEADERS or DATA frame after the
//# trailing HEADERS frame, is considered invalid.
//
//= references/rfc/rfc9114.txt#section-4.3
//= type=test
//# Pseudo-header fields MUST NOT appear in trailer
//# sections.  Endpoints MUST treat a request or response that contains
//# undefined or invalid pseudo-header fields as malformed.
#[test]
fn request_and_response_trailers_enforce_rfc9114_encoding_size_and_framing() {
    use super::headers::{encode_request_trailers, validate_h3_request_trailers};
    use crate::error::{AioductError, HttpProtocolError, HttpProtocolVersion};

    // 1. Valid request trailers (including multi-value and sensitive fields)
    //    encode to a single HEADERS frame and preserve NeverIndexed on decode.
    let mut trailers = HeaderMap::new();
    trailers.append("x-checksum", HeaderValue::from_static("sha256=abc"));
    trailers.append("x-checksum", HeaderValue::from_static("sha256=def"));
    let mut secret = HeaderValue::from_static("token-value");
    secret.set_sensitive(true);
    trailers.insert("x-secret-trailer", secret);

    let exact_size: u64 = trailers
        .iter()
        .map(|(n, v)| (n.as_str().len() + v.len() + 32) as u64)
        .sum();
    validate_h3_request_trailers(&trailers, Some(exact_size)).unwrap();
    let mut wire = encode_request_trailers(&trailers, Some(exact_size)).unwrap();
    let mut dec = FrameDecoder::new();
    let Some(FrameItem::Buffered {
        frame_type: FRAME_HEADERS,
        payload,
    }) = dec
        .decode_next(&mut wire, |_, len| {
            Ok::<_, ()>(FrameAction::Buffer(len as usize))
        })
        .unwrap()
    else {
        panic!("expected encoded trailer HEADERS frame");
    };
    assert!(wire.is_empty());
    let decoded = decode_response_trailers(&payload, &Method::POST, StatusCode::OK, exact_size)
        .expect("encoded request trailers must decode cleanly");
    let checksums: Vec<&[u8]> = decoded
        .get_all("x-checksum")
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    assert_eq!(checksums, vec![b"sha256=abc".as_slice(), b"sha256=def"]);
    let decoded_secret = decoded.get("x-secret-trailer").unwrap();
    assert_eq!(decoded_secret.as_bytes(), b"token-value");
    assert!(
        decoded_secret.is_sensitive(),
        "sensitive request trailer must encode with QPACK NeverIndexed"
    );

    // 2. Peer SETTINGS_MAX_FIELD_SECTION_SIZE boundary enforcement.
    let err = encode_request_trailers(&trailers, Some(exact_size - 1)).unwrap_err();
    assert!(
        matches!(
            err,
            AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                ..
            })
        ),
        "expected H3 HeaderTooLarge, got {err:?}"
    );

    // 3. Empty trailers encode to [0x01, 0x02, 0x00, 0x00].
    let empty_wire = encode_request_trailers(&HeaderMap::new(), Some(0)).unwrap();
    assert_eq!(empty_wire.as_ref(), &[0x01, 0x02, 0x00, 0x00]);

    // 4. Forbidden common, request-only, and connection-specific trailers fail.
    for forbidden in [
        "authorization",
        "cookie",
        "content-length",
        "host",
        "te",
        "etag",
        "accept-ranges",
        "connection",
        "http2-settings",
    ] {
        let mut bad = HeaderMap::new();
        bad.insert(
            http::header::HeaderName::from_static(forbidden),
            HeaderValue::from_static("value"),
        );
        let err = encode_request_trailers(&bad, None).unwrap_err();
        assert!(
            matches!(err, AioductError::InvalidHeader(_)),
            "forbidden request trailer `{forbidden}` should fail with InvalidHeader, got {err:?}"
        );
    }

    // 5. Leading/trailing ASCII whitespace in trailer values is rejected.
    let mut bad_ws = HeaderMap::new();
    bad_ws.insert("x-note", HeaderValue::from_bytes(b" leading").unwrap());
    assert!(matches!(
        encode_request_trailers(&bad_ws, None),
        Err(AioductError::InvalidHeader(_))
    ));

    // 6. Pseudo-header in response trailer section fails with H3_MESSAGE_ERROR.
    let pseudo_trailer = encode_response_qpack(&[(b":status", b"200")]);
    assert!(matches!(
        decode_response_trailers(&pseudo_trailer, &Method::GET, StatusCode::OK, 4096),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // 7. Second HEADERS frame after trailing HEADERS fails with H3_FRAME_UNEXPECTED.
    let mut stream = ResponseStream::new(Method::GET, 4096);
    let mut two_trailers = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    two_trailers.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-one", b"1")])).unwrap(),
    );
    two_trailers.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-two", b"2")])).unwrap(),
    );
    let mut buf = Bytes::from(two_trailers);
    assert!(matches!(
        stream.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        stream.decode_next(&mut buf).unwrap(),
        Some(ResponseEvent::Trailers(_))
    ));
    assert!(matches!(
        stream.decode_next(&mut buf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
    ));
}

//= references/rfc/rfc9114.txt#section-4.4
//= type=test
//# A CONNECT request MUST be constructed as follows:
//#
//# *  The :method pseudo-header field is set to "CONNECT"
//#
//# *  The :scheme and :path pseudo-header fields are omitted
//#
//# *  The :authority pseudo-header field contains the host and port to
//#    connect to (equivalent to the authority-form of the request-target
//#    of CONNECT requests; see Section 7.1 of [HTTP]).
//
//= references/rfc/rfc9220.txt#section-3
//= type=test
//# The semantics of the pseudo-header fields and setting are identical
//# to those in HTTP/2 as defined in [RFC8441].  Appendix A.3 of [HTTP/3]
//# requires that HTTP/3 settings be registered separately for HTTP/3.
//# The SETTINGS_ENABLE_CONNECT_PROTOCOL value is 0x08 (decimal 8), as in
//# HTTP/2.
#[test]
fn connect_and_extended_connect_request_headers_follow_rfc9114_and_rfc9220() {
    let decode_fields = |mut wire: Bytes| -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut dec = FrameDecoder::new();
        let Some(FrameItem::Buffered {
            frame_type: FRAME_HEADERS,
            payload,
        }) = dec
            .decode_next(&mut wire, |_, len| {
                Ok::<_, ()>(FrameAction::Buffer(len as usize))
            })
            .unwrap()
        else {
            panic!("expected HEADERS frame");
        };
        assert!(wire.is_empty());
        let mut fields = Vec::new();
        decode_field_section(&payload, 16 * 1024, |n, v, _| {
            fields.push((n.to_vec(), v.to_vec()));
            Ok::<(), ()>(())
        })
        .unwrap();
        fields
    };

    // 1. Plain HTTP/3 CONNECT omits :scheme and :path, includes :method + :authority,
    //    strips Content-Length: 0, and enforces explicit port + matching Host.
    let authority_uri: Uri = "tunnel.example:443".parse().unwrap();
    let mut cl_zero = HeaderMap::new();
    cl_zero.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    cl_zero.insert(
        http::header::HOST,
        HeaderValue::from_static("tunnel.example:443"),
    );
    let plain_wire = encode_request_headers(
        &Method::CONNECT,
        &authority_uri,
        &cl_zero,
        None,
        Some(0),
        Some(4096),
    )
    .unwrap();
    let plain_fields = decode_fields(plain_wire);
    assert_eq!(
        plain_fields,
        vec![
            (b":method".to_vec(), b"CONNECT".to_vec()),
            (b":authority".to_vec(), b"tunnel.example:443".to_vec()),
            (b"host".to_vec(), b"tunnel.example:443".to_vec()),
        ]
    );

    // Plain CONNECT rejects missing port, scheme/path, userinfo, non-zero Content-Length, body > 0.
    let empty = HeaderMap::new();
    for bad_uri in [
        "tunnel.example",
        "https://tunnel.example:443",
        "https://tunnel.example:443/",
        "user@tunnel.example:443",
    ] {
        let uri: Uri = bad_uri.parse().unwrap();
        assert!(
            encode_request_headers(&Method::CONNECT, &uri, &empty, None, None, None).is_err(),
            "plain CONNECT accepted invalid URI `{bad_uri}`"
        );
    }
    let mut cl_nonzero = HeaderMap::new();
    cl_nonzero.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
    assert!(matches!(
        encode_request_headers(
            &Method::CONNECT,
            &authority_uri,
            &cl_nonzero,
            None,
            None,
            None
        ),
        Err(AioductError::InvalidHeader(_))
    ));
    assert!(matches!(
        encode_request_headers(
            &Method::CONNECT,
            &authority_uri,
            &empty,
            None,
            Some(1),
            None
        ),
        Err(AioductError::InvalidHeader(_))
    ));

    // 2. Extended HTTP/3 CONNECT emits :method, :protocol, :scheme, :authority, :path.
    let ext_uri: Uri = "https://ws.example:8443/chat?room=1".parse().unwrap();
    let proto = crate::Protocol::from_static("websocket");
    let ext_wire = encode_request_headers(
        &Method::CONNECT,
        &ext_uri,
        &empty,
        Some(&proto),
        None,
        Some(4096),
    )
    .unwrap();
    let ext_fields = decode_fields(ext_wire);
    assert_eq!(
        ext_fields,
        vec![
            (b":method".to_vec(), b"CONNECT".to_vec()),
            (b":protocol".to_vec(), b"websocket".to_vec()),
            (b":scheme".to_vec(), b"https".to_vec()),
            (b":authority".to_vec(), b"ws.example:8443".to_vec()),
            (b":path".to_vec(), b"/chat?room=1".to_vec()),
        ]
    );

    // Extended CONNECT rejects invalid :protocol, non-CONNECT :protocol, non-https scheme,
    // missing :path, and peer SETTINGS_MAX_FIELD_SECTION_SIZE overflow.
    for bad_proto in ["", "bad proto", "a/b"] {
        let p = crate::Protocol::from(bad_proto);
        assert!(matches!(
            encode_request_headers(&Method::CONNECT, &ext_uri, &empty, Some(&p), None, None),
            Err(AioductError::InvalidHeader(_))
        ));
    }
    assert!(matches!(
        encode_request_headers(&Method::GET, &ext_uri, &empty, Some(&proto), None, None),
        Err(AioductError::Unsupported(_))
    ));
    let http_ext: Uri = "http://ws.example/chat".parse().unwrap();
    assert!(matches!(
        encode_request_headers(
            &Method::CONNECT,
            &http_ext,
            &empty,
            Some(&proto),
            None,
            None
        ),
        Err(AioductError::Unsupported(_))
    ));
    assert!(matches!(
        encode_request_headers(
            &Method::CONNECT,
            &authority_uri,
            &empty,
            Some(&proto),
            None,
            None
        ),
        Err(AioductError::InvalidUrl(_))
    ));
    assert!(matches!(
        encode_request_headers(
            &Method::CONNECT,
            &ext_uri,
            &empty,
            Some(&proto),
            None,
            Some(64)
        ),
        Err(AioductError::HttpProtocol(
            HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                ..
            }
        ))
    ));
}

//= references/rfc/rfc9114.txt#section-4.4
//= type=test
//# Once the CONNECT method has completed, only DATA frames are permitted
//# to be sent on the stream.  Extension frames MAY be used if
//# specifically permitted by the definition of the extension.  Receipt
//# of any other known frame type MUST be treated as a connection error
//# of type H3_FRAME_UNEXPECTED.
//
//= references/rfc/rfc9110.txt#section-9.3.6
//= type=test
//# A server MUST NOT send any Transfer-Encoding or Content-Length header
//# fields in a 2xx (Successful) response to CONNECT.  A client MUST
//# ignore any Content-Length or Transfer-Encoding header fields received
//# in a successful response to CONNECT.
#[test]
fn connect_response_stream_tunnel_phase_ignores_content_length_and_forbids_trailers() {
    // 1. 2xx CONNECT ignores/strips Content-Length, enters TunnelActive, streams
    //    unbounded DATA frames, skips GREASE frames, and finishes cleanly on FIN.
    let mut stream = ResponseStream::new(Method::CONNECT, 4096);
    let mut wire = encode_headers_frame(&encode_response_qpack(&[
        (b":status", b"200"),
        (b"content-length", b"999"),
    ]))
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&make_frame(FRAME_DATA, b"hello-"));
    wire.extend_from_slice(&make_frame(0x21, b"grease"));
    wire.extend_from_slice(&make_frame(FRAME_DATA, b"tunnel"));
    let mut buf = Bytes::from(wire);

    let Some(ResponseEvent::Head(resp)) = stream.decode_next(&mut buf).unwrap() else {
        panic!("expected 200 CONNECT Head");
    };
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(http::header::CONTENT_LENGTH).is_none());
    assert!(stream.is_tunnel_active());

    let Some(ResponseEvent::Data(d1)) = stream.decode_next(&mut buf).unwrap() else {
        panic!("expected first tunnel DATA");
    };
    assert_eq!(&d1[..], b"hello-");
    let Some(ResponseEvent::Data(d2)) = stream.decode_next(&mut buf).unwrap() else {
        panic!("expected second tunnel DATA after GREASE skip");
    };
    assert_eq!(&d2[..], b"tunnel");
    assert!(stream.decode_next(&mut buf).unwrap().is_none());
    assert!(stream.finish().is_ok());

    // 2. Receiving HEADERS (trailers) after 2xx CONNECT -> H3_FRAME_UNEXPECTED.
    let mut bad_tunnel = ResponseStream::new(Method::CONNECT, 4096);
    let mut bad_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
        .unwrap()
        .to_vec();
    bad_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b"x-tr", b"nope")])).unwrap(),
    );
    let mut bad_buf = Bytes::from(bad_wire);
    assert!(matches!(
        bad_tunnel.decode_next(&mut bad_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        bad_tunnel.decode_next(&mut bad_buf),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
    ));

    // 3. Truncated DATA frame on active CONNECT tunnel at FIN -> H3_FRAME_ERROR.
    let mut trunc_tunnel = ResponseStream::new(Method::CONNECT, 4096);
    let mut trunc_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"201")]))
        .unwrap()
        .to_vec();
    trunc_wire.extend_from_slice(&[0x00, 0x05, b'a', b'b']);
    let mut trunc_buf = Bytes::from(trunc_wire);
    assert!(matches!(
        trunc_tunnel.decode_next(&mut trunc_buf).unwrap(),
        Some(ResponseEvent::Head(_))
    ));
    assert!(matches!(
        trunc_tunnel.decode_next(&mut trunc_buf).unwrap(),
        Some(ResponseEvent::Data(d)) if &d[..] == b"ab"
    ));
    assert!(matches!(
        trunc_tunnel.finish(),
        Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_ERROR
    ));

    // 4. Non-2xx CONNECT does NOT enter TunnelActive and still validates Content-Length.
    let mut rejected = ResponseStream::new(Method::CONNECT, 4096);
    let mut rej_wire = encode_headers_frame(&encode_response_qpack(&[
        (b":status", b"403"),
        (b"content-length", b"6"),
    ]))
    .unwrap()
    .to_vec();
    rej_wire.extend_from_slice(&make_frame(FRAME_DATA, b"denied"));
    let mut rej_buf = Bytes::from(rej_wire);
    let Some(ResponseEvent::Head(rej_head)) = rejected.decode_next(&mut rej_buf).unwrap() else {
        panic!("expected 403 CONNECT Head");
    };
    assert_eq!(rej_head.status(), StatusCode::FORBIDDEN);
    assert!(!rejected.is_tunnel_active());
    assert!(matches!(
        rejected.decode_next(&mut rej_buf).unwrap(),
        Some(ResponseEvent::Data(d)) if &d[..] == b"denied"
    ));
    assert!(rejected.finish().is_ok());

    // 5. PUSH_PROMISE (empty or non-empty) on an active CONNECT tunnel -> H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
    for payload in [&b""[..], &b"\x00"[..]] {
        let mut push_tunnel = ResponseStream::new(Method::CONNECT, 4096);
        let mut push_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")]))
            .unwrap()
            .to_vec();
        push_wire.extend_from_slice(&make_frame(FRAME_PUSH_PROMISE, payload));
        let mut push_buf = Bytes::from(push_wire);
        assert!(matches!(
            push_tunnel.decode_next(&mut push_buf).unwrap(),
            Some(ResponseEvent::Head(_))
        ));
        assert!(matches!(
            push_tunnel.decode_next(&mut push_buf),
            Err(H3StreamRejection::Connection(c)) if c.code == H3ErrorCode::H3_FRAME_UNEXPECTED
        ));
    }

    // 6. 1xx interim responses (e.g. 103) precede 200 CONNECT cleanly; 101 is rejected with H3_MESSAGE_ERROR.
    let mut interim_tunnel = ResponseStream::new(Method::CONNECT, 4096);
    let mut interim_wire = encode_headers_frame(&encode_response_qpack(&[(b":status", b"103")]))
        .unwrap()
        .to_vec();
    interim_wire.extend_from_slice(
        &encode_headers_frame(&encode_response_qpack(&[(b":status", b"200")])).unwrap(),
    );
    interim_wire.extend_from_slice(&make_frame(FRAME_DATA, b"after-103"));
    let mut interim_buf = Bytes::from(interim_wire);
    assert!(matches!(
        interim_tunnel.decode_next(&mut interim_buf).unwrap(),
        Some(ResponseEvent::Interim(StatusCode::EARLY_HINTS))
    ));
    assert!(!interim_tunnel.is_tunnel_active());
    assert!(matches!(
        interim_tunnel.decode_next(&mut interim_buf).unwrap(),
        Some(ResponseEvent::Head(resp)) if resp.status() == StatusCode::OK
    ));
    assert!(interim_tunnel.is_tunnel_active());
    assert!(matches!(
        interim_tunnel.decode_next(&mut interim_buf).unwrap(),
        Some(ResponseEvent::Data(d)) if &d[..] == b"after-103"
    ));
    assert!(interim_tunnel.finish().is_ok());

    let mut bad_101 = ResponseStream::new(Method::CONNECT, 4096);
    let mut wire_101 =
        encode_headers_frame(&encode_response_qpack(&[(b":status", b"101")])).unwrap();
    assert!(matches!(
        bad_101.decode_next(&mut wire_101),
        Err(H3StreamRejection::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            ..
        })
    ));

    // 7. Plain CONNECT with port 0 is rejected (RFC 9110 §9.3.6).
    let zero_port: Uri = "example.com:0".parse().unwrap();
    assert!(matches!(
        super::headers::validate_h3_request_head(
            &Method::CONNECT,
            &zero_port,
            &HeaderMap::new(),
            None,
            Some(0),
        ),
        Err(AioductError::InvalidUrl(_))
    ));
}
