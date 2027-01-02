use aioduct::__fuzz::h2_h3_field_policy::{FuzzFieldDirection, is_forbidden_trailer_field};
use aioduct::__fuzz::h2_proto::frame::{
    self, FRAME_HEADER_LEN, Frame, FrameHeader, FrameRejection, MAX_STREAM_ID, Reason,
    TYPE_CONTINUATION, TYPE_DATA, TYPE_GOAWAY, TYPE_HEADERS, TYPE_PING, TYPE_PRIORITY,
    TYPE_PUSH_PROMISE, TYPE_RST_STREAM, TYPE_SETTINGS,
};
use aioduct::__fuzz::h2_proto::headers::{
    HeaderBlockRejection, OutgoingBodyLength, build_response_head, decode_response_headers,
    decode_response_trailers, encode_request_headers, encode_request_trailers,
};
use aioduct::__fuzz::h2_proto::hpack::{Decoder, Encoder, Indexing};
use aioduct::__fuzz::h2_proto::settings::{
    PeerConnectProtocolState, PeerSettings, SETTINGS_ENABLE_PUSH, SETTINGS_MAX_CONCURRENT_STREAMS,
};
use aioduct::__fuzz::h2_proto::shim::{
    H2_DEFAULT_MAX_FRAME_SIZE, H2_MAX_FLOW_CONTROL_WINDOW, H2_MAX_MAX_FRAME_SIZE,
    H2_MIN_MAX_FRAME_SIZE, protocol_from_str,
};
use bytes::{Bytes, BytesMut};
use http::header::{CONNECTION, CONTENT_LENGTH, COOKIE, HeaderMap, HeaderName, HeaderValue, TE};
use http::{Request, StatusCode, Uri, Version};

use crate::client::{reason_from_byte, sanitize_nonzero_stream_id};
use crate::types::*;

// ── Track B implementation ──────────────────────────────────────────────────

/// Fuzz raw HTTP/2 frame wire parsing across arbitrary chunk boundaries.
pub(crate) fn check_frames_raw(raw: &[u8], chunk_sizes: &[u8]) {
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

            if header.length > H2_MIN_MAX_FRAME_SIZE {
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
pub(crate) fn check_frame_roundtrips(ops: &[FuzzFrameEncodeOp]) {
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
                    H2_MIN_MAX_FRAME_SIZE as usize,
                    H2_DEFAULT_MAX_FRAME_SIZE * 4,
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
                let capped = &data[..data.len().min(H2_DEFAULT_MAX_FRAME_SIZE)];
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
pub(crate) fn check_settings_invariants(initial: &[(u16, u32)], updates: &[Vec<(u16, u32)>]) {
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
                assert!(settings.initial_window_size <= H2_MAX_FLOW_CONTROL_WINDOW);
                assert!(
                    (H2_MIN_MAX_FRAME_SIZE..=H2_MAX_MAX_FRAME_SIZE)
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
pub(crate) fn check_headers_invariants(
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
                    !is_forbidden_trailer_field(FuzzFieldDirection::Response, name),
                    "forbidden response trailer `{name}` leaked past decode_response_trailers"
                );
            }
        }
        Err(HeaderBlockRejection::Malformed(_))
        | Err(HeaderBlockRejection::TooLarge)
        | Err(HeaderBlockRejection::Compression(_)) => {}
    }
}

pub(crate) fn build_fuzz_request(spec: &FuzzRequestHeaderSpec) -> Option<Request<()>> {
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
        req.extensions_mut()
            .insert(protocol_from_str(proto.as_str()));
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
