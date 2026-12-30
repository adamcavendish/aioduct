use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::StatusCode;
use http::header::CONTENT_ENCODING;

use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::mode::{BoxRuntimeBody, ExecutionMode};

use super::{Response, ResponseBody};

pin_project_lite::pin_project! {
    pub struct LimitedBody<B> {
        #[pin]
        inner: B,
        limit_bytes: u64,
        remaining: u64,
        failed: bool,
    }
}

impl<B> LimitedBody<B> {
    pub(super) fn new(inner: B, limit_bytes: u64) -> Self {
        Self {
            inner,
            limit_bytes,
            remaining: limit_bytes,
            failed: false,
        }
    }
}

impl<B: http_body::Body<Data = Bytes, Error = AioductError>> http_body::Body for LimitedBody<B> {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>> {
        let this = self.project();
        if *this.failed {
            return Poll::Ready(None);
        }
        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let Some(next) = this.remaining.checked_sub(data.len() as u64) else {
                        *this.failed = true;
                        *this.remaining = 0;
                        return Poll::Ready(Some(Err(AioductError::DownloadTooLarge {
                            limit_bytes: *this.limit_bytes,
                            actual_bytes: None,
                        })));
                    };
                    *this.remaining = next;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                *this.failed = true;
                *this.remaining = 0;
                Poll::Ready(Some(Err(error)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        if self.failed {
            return http_body::SizeHint::with_exact(0);
        }
        let mut hint = self.inner.size_hint();
        if hint.lower() >= self.remaining {
            hint.set_exact(self.remaining);
        } else {
            let upper = hint
                .upper()
                .map_or(self.remaining, |upper| upper.min(self.remaining));
            hint.set_upper(upper);
        }
        hint
    }
}

impl<M: ExecutionMode> Response<ResponseBody<M>> {
    pub(crate) fn decompress(
        self,
        accept: &AcceptEncoding,
        max_download_bytes: Option<u64>,
    ) -> Result<Self, AioductError> {
        // RFC 9110 §15.3.5, §15.3.7, §15.4.5: 204/304 responses have no body, and
        // 206 Partial Content carries a byte range of the coded representation that
        // is not independently decodable. Also skip boxing `Incoming` when no
        // `Content-Encoding` header is present.
        if matches!(
            self.inner.status(),
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        ) || !self.inner.headers().contains_key(CONTENT_ENCODING)
        {
            return Ok(self);
        }
        let (mut parts, body) = self.inner.into_parts();
        let (mut boxed, owner) = body.into_parts();
        // A decoder can remove Content-Length and emit fewer bytes than it
        // consumed. Check both the advertised and streamed encoded size first.
        if let Some(limit_bytes) = max_download_bytes
            && matches!(
                parts.status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            )
            && parts.headers.contains_key(CONTENT_ENCODING)
        {
            let length = match parse_content_length(&parts.headers, "download response") {
                Ok(length) => length,
                Err(err) => {
                    drop(boxed);
                    return Err(err.with_url(self.url));
                }
            };
            if length.is_some_and(|n| n > limit_bytes) {
                drop(boxed);
                return Err(AioductError::DownloadTooLarge {
                    limit_bytes,
                    actual_bytes: length,
                }
                .with_url(self.url));
            }

            boxed = M::box_limited_body(LimitedBody::new(boxed, limit_bytes));
        }
        let accept = accept.with_max_decoded_size(max_download_bytes);
        let boxed = crate::decompress::maybe_decompress::<M>(&mut parts.headers, boxed, &accept);
        Ok(Self {
            inner: http::Response::from_parts(parts, ResponseBody::with_owner(boxed, owner)),
            ..self
        })
    }

    pub(crate) fn apply_read_timeout<R: crate::runtime::RuntimeCompletion>(
        self,
        duration: std::time::Duration,
    ) -> Self
    where
        M: BoxRuntimeBody<R>,
    {
        let (parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_parts();
        let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(boxed, duration);
        let boxed = M::box_read_timeout(timeout_body);
        Self {
            inner: http::Response::from_parts(parts, ResponseBody::with_owner(boxed, owner)),
            ..self
        }
    }

    pub(crate) fn apply_bandwidth_limit<R: crate::runtime::RuntimeCompletion>(
        self,
        limiter: crate::bandwidth::BandwidthLimiter<crate::clock::AttachedClock>,
    ) -> Self
    where
        M: BoxRuntimeBody<R>,
    {
        let (parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_parts();
        let wrapped = crate::bandwidth::BandwidthBody::<_, R>::new(boxed, limiter);
        let boxed = M::box_bandwidth(wrapped);
        Self {
            inner: http::Response::from_parts(parts, ResponseBody::with_owner(boxed, owner)),
            ..self
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::collections::VecDeque;
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use bytes::Bytes;
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, HeaderValue};
    use http::{HeaderMap, StatusCode, Uri};
    use http_body::{Body, Frame, SizeHint};

    use super::{LimitedBody, Response};
    use crate::decompress::AcceptEncoding;
    use crate::error::AioductError;
    use crate::mode::{ExecutionMode, LocalMode, SendMode};

    /// Frame event for `LimitedBody` and `Response::decompress` fuzzing.
    #[derive(Clone, Debug)]
    pub enum FuzzTransformFrame {
        Data(Vec<u8>),
        Trailers(Vec<(String, String)>),
        PendingOnce,
        Error,
    }

    struct ScriptBody {
        frames: VecDeque<FuzzTransformFrame>,
        hint_lower: u64,
        hint_upper: Option<u64>,
        errored: bool,
    }

    impl ScriptBody {
        fn new(frames: Vec<FuzzTransformFrame>, hint_lower: u64, hint_upper: Option<u64>) -> Self {
            let safe_upper = hint_upper.map(|u| u.max(hint_lower));
            Self {
                frames: frames.into(),
                hint_lower,
                hint_upper: safe_upper,
                errored: false,
            }
        }
    }

    impl Body for ScriptBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
            if self.errored {
                return Poll::Ready(None);
            }
            let Some(frame) = self.frames.pop_front() else {
                return Poll::Ready(None);
            };
            match frame {
                FuzzTransformFrame::Data(bytes) => {
                    let len = bytes.len() as u64;
                    self.hint_lower = self.hint_lower.saturating_sub(len);
                    if let Some(upper) = self.hint_upper.as_mut() {
                        *upper = upper.saturating_sub(len);
                    }
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes)))))
                }
                FuzzTransformFrame::Trailers(pairs) => {
                    let mut map = HeaderMap::new();
                    for (k, v) in pairs {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(&v),
                        ) {
                            map.append(name, val);
                        }
                    }
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                FuzzTransformFrame::PendingOnce => Poll::Pending,
                FuzzTransformFrame::Error => {
                    self.errored = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "transform script error".to_owned(),
                    })))
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.errored || self.frames.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            let mut hint = SizeHint::new();
            hint.set_lower(self.hint_lower);
            if let Some(upper) = self.hint_upper {
                hint.set_upper(upper);
            }
            hint
        }
    }

    fn build_expected_trailers(frames: &[FuzzTransformFrame]) -> Option<HeaderMap> {
        let mut last = None;
        for f in frames {
            match f {
                FuzzTransformFrame::Trailers(pairs) => {
                    let mut map = HeaderMap::new();
                    for (k, v) in pairs {
                        if let (Ok(name), Ok(val)) = (
                            HeaderName::from_bytes(k.as_bytes()),
                            HeaderValue::from_str(v),
                        ) {
                            map.append(name, val);
                        }
                    }
                    last = Some(map);
                }
                FuzzTransformFrame::Error => break,
                _ => {}
            }
        }
        last
    }

    /// Drives `LimitedBody` across arbitrary frame mixes, limits, and size
    /// hints, verifying exact `size_hint` clamping, post-error `Poll::Ready(None)`,
    /// byte-for-byte preservation under limit, and failure at `limit_bytes + 1`.
    pub fn run_limited_body_sequence(
        limit_bytes: u64,
        hint_lower: u64,
        hint_upper: Option<u64>,
        frames: &[FuzzTransformFrame],
    ) {
        let expected_data: Vec<u8> = frames
            .iter()
            .take_while(|f| !matches!(f, FuzzTransformFrame::Error))
            .filter_map(|f| match f {
                FuzzTransformFrame::Data(d) => Some(d.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        let has_error = frames
            .iter()
            .any(|f| matches!(f, FuzzTransformFrame::Error));
        let expected_trailers = build_expected_trailers(frames);

        let inner = ScriptBody::new(frames.to_vec(), hint_lower, hint_upper);
        let mut body = pin!(LimitedBody::new(inner, limit_bytes));
        let mut cx = Context::from_waker(Waker::noop());

        let mut remaining = limit_bytes;
        let mut got_data = Vec::new();
        let mut got_trailers: Option<HeaderMap> = None;
        let mut failed = false;

        for _ in 0..256 {
            // Check exact size_hint clamping before every poll.
            let inner_hint = body.inner.size_hint();
            let clamped = body.size_hint();
            if failed {
                assert_eq!(clamped.exact(), Some(0));
                assert!(body.is_end_stream());
            } else if inner_hint.lower() >= remaining {
                assert_eq!(clamped.exact(), Some(remaining));
            } else {
                assert_eq!(clamped.lower(), inner_hint.lower());
                let expected_upper = inner_hint.upper().map_or(remaining, |u| u.min(remaining));
                assert_eq!(clamped.upper(), Some(expected_upper));
            }

            match body.as_mut().poll_frame(&mut cx) {
                Poll::Pending => continue,
                Poll::Ready(None) => break,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(chunk) => {
                        assert!(!failed, "LimitedBody must not yield frames after failure");
                        let len = chunk.len() as u64;
                        assert!(
                            len <= remaining,
                            "LimitedBody yielded frame exceeding limit"
                        );
                        remaining -= len;
                        got_data.extend_from_slice(&chunk);
                    }
                    Err(frame) => {
                        assert!(!failed);
                        if let Ok(t) = frame.into_trailers() {
                            got_trailers = Some(t);
                        }
                    }
                },
                Poll::Ready(Some(Err(err))) => {
                    assert!(!failed, "LimitedBody must fail at most once");
                    failed = true;
                    if let AioductError::DownloadTooLarge {
                        limit_bytes: reported_limit,
                        actual_bytes,
                    } = err
                    {
                        assert_eq!(reported_limit, limit_bytes);
                        assert_eq!(actual_bytes, None);
                    }
                    // Post-error contract: immediate end-of-stream and Ready(None).
                    assert!(body.is_end_stream());
                    assert_eq!(body.size_hint().exact(), Some(0));
                    assert!(matches!(
                        body.as_mut().poll_frame(&mut cx),
                        Poll::Ready(None)
                    ));
                    assert!(matches!(
                        body.as_mut().poll_frame(&mut cx),
                        Poll::Ready(None)
                    ));
                    break;
                }
            }
        }

        if !has_error && (expected_data.len() as u64) <= limit_bytes {
            assert!(!failed, "LimitedBody failed despite data <= limit");
            assert_eq!(got_data, expected_data);
            assert_eq!(got_trailers, expected_trailers);
        } else if (expected_data.len() as u64) > limit_bytes {
            assert!(failed, "LimitedBody must fail when total data > limit");
        }
    }

    /// Supported content codings exercised by `run_response_decompress_scenario`.
    #[derive(Clone, Copy, Debug)]
    pub enum FuzzCodec {
        None,
        Gzip,
        Deflate,
        Brotli,
        Zstd,
    }

    fn encode_for_codec(codec: FuzzCodec, raw: &[u8]) -> Option<(&'static str, Vec<u8>)> {
        match codec {
            FuzzCodec::None => None,
            FuzzCodec::Gzip => {
                #[cfg(feature = "gzip")]
                {
                    Some(("gzip", crate::decompress::fuzz_harness::encode_gzip(raw)))
                }
                #[cfg(not(feature = "gzip"))]
                {
                    let _ = raw;
                    None
                }
            }
            FuzzCodec::Deflate => {
                #[cfg(feature = "deflate")]
                {
                    Some((
                        "deflate",
                        crate::decompress::fuzz_harness::encode_zlib_deflate(raw),
                    ))
                }
                #[cfg(not(feature = "deflate"))]
                {
                    let _ = raw;
                    None
                }
            }
            FuzzCodec::Brotli => {
                #[cfg(feature = "brotli")]
                {
                    Some(("br", crate::decompress::fuzz_harness::encode_brotli(raw)))
                }
                #[cfg(not(feature = "brotli"))]
                {
                    let _ = raw;
                    None
                }
            }
            FuzzCodec::Zstd => {
                #[cfg(feature = "zstd")]
                {
                    Some(("zstd", crate::decompress::fuzz_harness::encode_zstd(raw)))
                }
                #[cfg(not(feature = "zstd"))]
                {
                    let _ = raw;
                    None
                }
            }
        }
    }

    fn split_into_frames(
        payload: &[u8],
        splits: &[usize],
        insert_pending: bool,
        trailers: Option<Vec<(String, String)>>,
    ) -> Vec<FuzzTransformFrame> {
        let mut frames = Vec::new();
        let mut offset = 0;
        for &step in splits {
            if offset >= payload.len() {
                break;
            }
            let step = step.max(1);
            let end = (offset + step).min(payload.len());
            frames.push(FuzzTransformFrame::Data(payload[offset..end].to_vec()));
            if insert_pending {
                frames.push(FuzzTransformFrame::PendingOnce);
            }
            offset = end;
        }
        if offset < payload.len() {
            frames.push(FuzzTransformFrame::Data(payload[offset..].to_vec()));
        }
        if let Some(pairs) = trailers {
            frames.push(FuzzTransformFrame::Trailers(pairs));
        }
        frames
    }

    fn poll_response_body<M: ExecutionMode>(
        body: super::ResponseBody<M>,
    ) -> Result<(Vec<u8>, Option<HeaderMap>), AioductError> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut out = Vec::new();
        let mut trailers = None;
        let mut pinned = pin!(body);
        for _ in 0..4096 {
            match pinned.as_mut().poll_frame(&mut cx) {
                Poll::Pending => continue,
                Poll::Ready(None) => return Ok((out, trailers)),
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(chunk) => out.extend_from_slice(&chunk),
                    Err(frame) => {
                        if let Ok(t) = frame.into_trailers() {
                            trailers = Some(t);
                        }
                    }
                },
                Poll::Ready(Some(Err(err))) => {
                    // Verify polling after error terminates cleanly without panicking.
                    let _ = pinned.as_mut().poll_frame(&mut cx);
                    return Err(err);
                }
            }
        }
        Ok((out, trailers))
    }

    /// Drives `Response::decompress` across bypass statuses (204/206/304),
    /// missing `Content-Encoding`, `Content-Length` pre-checks, valid &
    /// corrupted compressed chunked streams, and both `SendMode` and
    /// `LocalMode`.
    #[allow(clippy::too_many_arguments)]
    pub fn run_response_decompress_scenario(
        local_mode: bool,
        status_code: u16,
        codec: FuzzCodec,
        use_corrupted: bool,
        set_content_length: bool,
        max_download_bytes: Option<u64>,
        raw_data: &[u8],
        splits: &[usize],
        insert_pending: bool,
    ) {
        if local_mode {
            run_decompress_inner::<LocalMode>(
                status_code,
                codec,
                use_corrupted,
                set_content_length,
                max_download_bytes,
                raw_data,
                splits,
                insert_pending,
            );
        } else {
            run_decompress_inner::<SendMode>(
                status_code,
                codec,
                use_corrupted,
                set_content_length,
                max_download_bytes,
                raw_data,
                splits,
                insert_pending,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_decompress_inner<M: ExecutionMode>(
        status_code: u16,
        codec: FuzzCodec,
        use_corrupted: bool,
        set_content_length: bool,
        max_download_bytes: Option<u64>,
        raw_data: &[u8],
        splits: &[usize],
        insert_pending: bool,
    ) {
        let status = match status_code {
            204 => StatusCode::NO_CONTENT,
            206 => StatusCode::PARTIAL_CONTENT,
            304 => StatusCode::NOT_MODIFIED,
            203 => StatusCode::NON_AUTHORITATIVE_INFORMATION,
            201 => StatusCode::CREATED,
            404 => StatusCode::NOT_FOUND,
            _ => StatusCode::OK,
        };
        let uri: Uri = "https://example.com/resource"
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let accept = AcceptEncoding::default();

        let (encoding_name, wire_bytes) = if use_corrupted {
            let name = match codec {
                FuzzCodec::None => None,
                FuzzCodec::Gzip => Some("gzip"),
                FuzzCodec::Deflate => Some("deflate"),
                FuzzCodec::Brotli => Some("br"),
                FuzzCodec::Zstd => Some("zstd"),
            };
            (name, raw_data.to_vec())
        } else if let Some((name, encoded)) = encode_for_codec(codec, raw_data) {
            (Some(name), encoded)
        } else {
            (None, raw_data.to_vec())
        };

        let is_bypass = matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        ) || encoding_name.is_none();

        let mut headers = HeaderMap::new();
        if let Some(enc) = encoding_name
            && let Ok(val) = HeaderValue::from_str(enc)
        {
            headers.insert(CONTENT_ENCODING, val);
        }
        if set_content_length && let Ok(val) = HeaderValue::from_str(&wire_bytes.len().to_string())
        {
            headers.insert(CONTENT_LENGTH, val);
        }

        let trailers = Some(vec![("x-digest".to_owned(), "ok".to_owned())]);
        let frames = split_into_frames(&wire_bytes, splits, insert_pending, trailers);
        let body = M::box_send_body(ScriptBody::new(frames, 0, None));
        let mut req_resp = http::Response::new(body);
        *req_resp.status_mut() = status;
        *req_resp.headers_mut() = headers;
        let response = Response::<super::ResponseBody<M>>::from_boxed(req_resp, uri);

        let decompressed = response.decompress(&accept, max_download_bytes);
        if is_bypass {
            assert!(
                decompressed.is_ok(),
                "bypass status/header must not fail: {:?}",
                decompressed.as_ref().err()
            );
            let Ok(resp) = decompressed else {
                return;
            };
            assert_eq!(resp.status(), status);
            if let Some(enc) = encoding_name {
                assert_eq!(
                    resp.headers()
                        .get(CONTENT_ENCODING)
                        .and_then(|v| v.to_str().ok()),
                    Some(enc)
                );
            }
            if let Ok((out, _)) = poll_response_body(resp.into_body()) {
                assert_eq!(out, wire_bytes, "bypass response must preserve raw bytes");
            }
            return;
        }

        let enforced_encoded = matches!(
            status,
            StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
        );
        let encoded_len = wire_bytes.len() as u64;
        let decoded_len = raw_data.len() as u64;

        match decompressed {
            Err(err) => {
                // Only valid error from `decompress()` itself is Content-Length
                // exceeding `max_download_bytes` on 200/203 responses.
                assert!(enforced_encoded);
                assert!(
                    max_download_bytes.is_some(),
                    "unexpected decompress error without limit: {err}"
                );
                let Some(limit) = max_download_bytes else {
                    return;
                };
                assert!(set_content_length && encoded_len > limit);
                assert!(matches!(
                    err.inner(),
                    Some(AioductError::DownloadTooLarge {
                        limit_bytes,
                        actual_bytes: Some(actual),
                    }) if *limit_bytes == limit && *actual == encoded_len
                ));
            }
            Ok(resp) => {
                let codec_enabled = match codec {
                    FuzzCodec::None => false,
                    FuzzCodec::Gzip => cfg!(feature = "gzip"),
                    FuzzCodec::Deflate => cfg!(feature = "deflate"),
                    FuzzCodec::Brotli => cfg!(feature = "brotli"),
                    FuzzCodec::Zstd => cfg!(feature = "zstd"),
                };
                match poll_response_body(resp.into_body()) {
                    Ok((out, out_trailers)) => {
                        if let Some(limit) = max_download_bytes
                            && (enforced_encoded || codec_enabled)
                        {
                            assert!(
                                (out.len() as u64) <= limit,
                                "decompressed output {} exceeded max_download_bytes {limit}",
                                out.len()
                            );
                        }
                        if !use_corrupted && encoding_name.is_some() && codec_enabled {
                            assert_eq!(out, raw_data, "valid round-trip altered bytes");
                            assert_eq!(
                                out_trailers
                                    .as_ref()
                                    .and_then(|t| t.get("x-digest"))
                                    .and_then(|v| v.to_str().ok()),
                                Some("ok")
                            );
                        }
                    }
                    Err(err) => {
                        if !use_corrupted && let Some(limit) = max_download_bytes {
                            let encoded_over = enforced_encoded && encoded_len > limit;
                            let decoded_over = decoded_len > limit;
                            assert!(
                                encoded_over || decoded_over,
                                "valid compressed payload failed despite being within limit {limit} (enc={encoded_len}, dec={decoded_len}): {err}"
                            );
                            if !encoded_over && decoded_over {
                                assert!(
                                    matches!(err, AioductError::DecodedSizeExceeded { limit_bytes } if limit_bytes == limit),
                                    "expected DecodedSizeExceeded({limit}), got {err}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
