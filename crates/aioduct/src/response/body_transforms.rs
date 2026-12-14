use futures_util::StreamExt;
use http::StatusCode;
use http::header::CONTENT_ENCODING;
use http_body_util::{BodyExt, BodyStream, StreamBody};

use crate::body::RequestBodySend;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::message_framing::parse_content_length;

use super::{Response, ResponseBodySend};

impl Response {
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
            let length = parse_content_length(&parts.headers, "download response")
                .map_err(|err| err.with_url(self.url.clone()))?;
            if length.is_some_and(|n| n > limit_bytes) {
                return Err(AioductError::DownloadTooLarge {
                    limit_bytes,
                    actual_bytes: length,
                }
                .with_url(self.url));
            }

            let mut remaining = limit_bytes;
            let stream = BodyStream::new(boxed).map(move |frame| {
                let frame = frame?;
                if let Some(data) = frame.data_ref() {
                    remaining = remaining.checked_sub(data.len() as u64).ok_or(
                        AioductError::DownloadTooLarge {
                            limit_bytes,
                            actual_bytes: None,
                        },
                    )?;
                }
                Ok(frame)
            });
            boxed = StreamBody::new(stream).boxed_unsync();
        }
        let accept = accept.with_max_decoded_size(max_download_bytes);
        let boxed = crate::decompress::maybe_decompress(&mut parts.headers, boxed, &accept);
        Ok(Self {
            inner: http::Response::from_parts(parts, ResponseBodySend::with_owner(boxed, owner)),
            ..self
        })
    }

    pub(crate) fn apply_read_timeout<R: crate::runtime::RuntimePoll>(
        self,
        duration: std::time::Duration,
    ) -> Self {
        let (parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_parts();
        let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(boxed, duration);
        let boxed: RequestBodySend = timeout_body.map_err(|e| e).boxed_unsync();
        Self {
            inner: http::Response::from_parts(parts, ResponseBodySend::with_owner(boxed, owner)),
            ..self
        }
    }

    pub(crate) fn apply_bandwidth_limit<R: crate::runtime::RuntimePoll>(
        self,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> Self {
        let (parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_parts();
        let wrapped = crate::bandwidth::BandwidthBody::<_, R>::new(boxed, limiter);
        let boxed: RequestBodySend = wrapped.boxed_unsync();
        Self {
            inner: http::Response::from_parts(parts, ResponseBodySend::with_owner(boxed, owner)),
            ..self
        }
    }
}
