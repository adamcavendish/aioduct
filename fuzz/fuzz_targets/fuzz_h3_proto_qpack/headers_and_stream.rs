use aioduct::__fuzz::h2_transport::shim::websocket_protocol;
use aioduct::__fuzz::h3_proto::error::{H3ConnectionClose, H3ErrorCode, H3StreamRejection};
use aioduct::__fuzz::h3_proto::frame::{
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS, FrameAction, FrameDecoder, FrameItem,
};
use aioduct::__fuzz::h3_proto::headers::{
    decode_response_headers, decode_response_trailers, encode_request_headers,
    encode_request_trailers, response_forbids_content, validate_h3_request_head,
    validate_h3_request_trailers,
};
use aioduct::__fuzz::h3_proto::qpack::{
    Indexing, decode_field_section, encode_empty_prefix, encode_field_line,
};
use aioduct::__fuzz::h3_proto::stream::{
    MAX_INTERIM_RESPONSES, MAX_NON_PRODUCTIVE_STREAM_BYTES, MAX_NON_PRODUCTIVE_STREAM_FRAMES,
    ResponseEvent, ResponseStream,
};
use aioduct::__fuzz::h3_proto::varint::{self, MAX_VARINT};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};

use crate::types::*;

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
        let protocol =
            (method == Method::CONNECT && (method_idx & 0x80) != 0).then(websocket_protocol);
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
    let rej_body = H3StreamRejection::body_framing(aioduct::error::AioductError::InvalidHeader(
        "bad length".to_owned(),
    ));
    assert!(matches!(
        rej_body.into_aioduct_error(),
        aioduct::error::AioductError::InvalidHeader(_)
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
