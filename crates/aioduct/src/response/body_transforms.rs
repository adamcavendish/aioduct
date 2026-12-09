use http_body_util::BodyExt;

use crate::body::RequestBodySend;

use super::{Response, ResponseBodySend};

impl Response {
    pub(crate) fn decompress(self, accept: &crate::decompress::AcceptEncoding) -> Self {
        // RFC 9110 §15.3.5, §15.3.7, §15.4.5: 204/304 responses have no body, and
        // 206 Partial Content carries a byte range of the coded representation that
        // is not independently decodable.
        if matches!(
            self.inner.status(),
            http::StatusCode::NO_CONTENT
                | http::StatusCode::PARTIAL_CONTENT
                | http::StatusCode::NOT_MODIFIED
        ) {
            return self;
        }
        let (mut parts, body) = self.inner.into_parts();
        let (boxed, owner) = body.into_parts();
        let boxed = crate::decompress::maybe_decompress(&mut parts.headers, boxed, accept);
        Self {
            inner: http::Response::from_parts(parts, ResponseBodySend::with_owner(boxed, owner)),
            ..self
        }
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
