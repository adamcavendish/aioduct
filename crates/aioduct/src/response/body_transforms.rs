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
        let (mut boxed, owner) = body.into_box_parts();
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

            boxed = M::box_limited_body(LimitedBody::new(boxed, limit_bytes));
        }
        let accept = accept.with_max_decoded_size(max_download_bytes);
        let boxed = crate::decompress::maybe_decompress::<M>(&mut parts.headers, boxed, &accept);
        Ok(Self {
            inner: http::Response::from_parts(
                parts,
                ResponseBody::with_owner_storage(boxed, owner),
            ),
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
        let (boxed, owner) = body.into_box_parts();
        let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(boxed, duration);
        let boxed = M::box_read_timeout(timeout_body);
        Self {
            inner: http::Response::from_parts(
                parts,
                ResponseBody::with_owner_storage(boxed, owner),
            ),
            ..self
        }
    }

    pub(crate) fn apply_bandwidth_limit<R: crate::runtime::RuntimeCompletion>(
        self,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> Self
    where
        M: BoxRuntimeBody<R>,
    {
        let (parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_box_parts();
        let wrapped = crate::bandwidth::BandwidthBody::<_, R>::new(boxed, limiter);
        let boxed = M::box_bandwidth(wrapped);
        Self {
            inner: http::Response::from_parts(
                parts,
                ResponseBody::with_owner_storage(boxed, owner),
            ),
            ..self
        }
    }
}
