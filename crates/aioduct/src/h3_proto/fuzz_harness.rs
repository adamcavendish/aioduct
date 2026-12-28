//! Zero-TLS, deterministic Sans-IO fuzz harness for `h3_proto`.

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};

use super::control::{
    ControlEvent, ControlStreamState, MAX_IGNORED_UNI_STREAMS, PeerUniStreams, UniStreamDecision,
    UniStreamHeaderDecoder, UniStreamKind,
};
use super::error::{H3ErrorCode, H3StreamRejection};
use super::frame::{FrameAction, FrameDecoder, FrameItem, encode_data_header};
use super::headers::{decode_response_headers, encode_request_headers};
use super::qpack::{
    DecoderStreamValidator, EncoderStreamValidator, Indexing, decode_field_section,
    encode_empty_prefix, encode_field_line,
};
use super::settings::{LocalSettings, PeerSettings};
use super::stream::{ResponseEvent, ResponseStream};
use super::varint::{self, VarIntDecoder};

/// Fuzz RFC 9000 §16 QUIC varint roundtrip and arbitrary chunk-split invariance.
pub fn fuzz_varint_and_framing(data: &[u8], split_sizes: &[u8]) {
    if data.is_empty() {
        return;
    }
    // Check varint decode + minimal re-encode roundtrip and DATA header framing.
    if let Some((val, consumed)) = varint::decode(data) {
        let encoded = varint::encode_to_array(val);
        assert!(encoded.is_some());
        if let Some((encoded, len)) = encoded {
            assert!(len <= consumed);
            assert_eq!(varint::decode(&encoded[..len]), Some((val, len)));
            let data_hdr = encode_data_header(val);
            assert!(data_hdr.is_some());
            if let Some((hdr, hdr_len)) = data_hdr {
                assert_eq!(hdr[0], 0x00);
                assert_eq!(hdr_len, 1 + len);
            }
        }
    }

    // Check VarIntDecoder chunk-boundary invariance.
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

    // Drive streaming FrameDecoder across whole vs split input with bounded buffering.
    let run_frames = |chunks: &[Bytes]| -> (Vec<FrameItem>, bool) {
        let mut dec = FrameDecoder::new();
        let mut out = Vec::new();
        for chunk in chunks {
            let mut buf = chunk.clone();
            while let Ok(Some(item)) = dec.decode_next(&mut buf, |ft, len| -> Result<_, ()> {
                match ft {
                    0x00 => Ok(FrameAction::StreamData),
                    0x01 | 0x04 | 0x07 if len <= 4096 => Ok(FrameAction::Buffer(len as usize)),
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
    // Concatenate DATA slices and compare buffered frames & empty DATA markers identically.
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

/// Fuzz RFC 9114 control stream, peer uni-stream classification, and RFC 9204
/// QPACK encoder/decoder unidirectional stream validators.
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
    // types (Control, Push, QPACK encoder/decoder, duplicates, Unknown/GREASE
    // floods) and pre-header aborted stream tracking (RFC 9114 §§4.6, 6.2, 10.5).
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

/// Fuzz RFC 9204 QPACK field section decoding + RFC 9114 response stream state
/// machine across arbitrary splits and `max_field_section_size` bounds.
pub fn fuzz_qpack_and_response_stream(
    method_idx: u8,
    max_field_section_size: u64,
    data: &[u8],
    split_sizes: &[u8],
) {
    let cap = max_field_section_size.min(64 * 1024);
    let method = match method_idx % 4 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        _ => Method::OPTIONS,
    };

    // Direct QPACK decode + response header decode must never panic and must
    // enforce the byte cap strictly.
    let _ = decode_field_section(data, cap, |_n, _v, _s| Ok::<(), ()>(()));
    let _ = decode_response_headers(data, &method, cap);

    // Drive full ResponseStream chunk-by-chunk and verify phase invariants.
    let mut stream = ResponseStream::new(method, cap);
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
                }
                Ok(Some(ResponseEvent::Head(head))) => {
                    assert!(!saw_head);
                    assert!(!head.status().is_informational());
                    assert!(stream.has_final_headers());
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
    if let Ok(mut raw) = encode_request_headers(&Method::POST, &uri, &map, Some(0), Some(16 * 1024))
    {
        // Decode the emitted HEADERS frame payload and verify QPACK validity.
        let mut frame_dec = FrameDecoder::new();
        let decoded_frame = frame_dec.decode_next(&mut raw, |ft, len| -> Result<_, ()> {
            assert_eq!(ft, 0x01);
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

    // Exercise direct field-line encode/decode with NeverIndexed bit preservation.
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
