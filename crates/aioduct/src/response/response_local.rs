use crate::error::AioductError;

use super::Response;

// ── Conversion: ResponseBodySend → ResponseBodyLocal ───────────────────

impl Response {
    /// Convert to a `Response<ResponseBodyLocal>` for the Local runtime path.
    pub(crate) fn into_local(self) -> Response<crate::body::ResponseBodyLocal> {
        self.map_body(|body| {
            let (body, owner) = body.into_parts();
            crate::body::ResponseBodyLocal::with_owner(
                Box::pin(body),
                owner.map(crate::body::LocalObservationHandle::from_send),
            )
        })
    }

    /// Convert to `Response<ResponseBodyLocal>`, wrapping the body with a read timeout.
    pub(crate) fn into_local_with_read_timeout<R: crate::runtime::RuntimeCompletion>(
        self,
        duration: std::time::Duration,
    ) -> Response<crate::body::ResponseBodyLocal> {
        self.map_body(|body| {
            let (body, owner) = body.into_parts();
            let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration);
            crate::body::ResponseBodyLocal::with_owner(
                Box::pin(timeout_body),
                owner.map(crate::body::LocalObservationHandle::from_send),
            )
        })
    }
}

// ── Body consumption for Response<ResponseBodyLocal> ──────────────────────

impl Response<crate::body::ResponseBodyLocal> {
    /// Wrap the local body with a bandwidth limiter.
    pub(crate) fn apply_bandwidth_limit_local<R: crate::runtime::RuntimeCompletion>(
        self,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> Self {
        let (parts, body) = self.inner.into_parts();
        let (body, owner) = body.into_parts();
        let wrapped = crate::bandwidth::BandwidthBody::<_, R>::new(body, limiter);
        let local_body = crate::body::ResponseBodyLocal::with_owner(Box::pin(wrapped), owner);
        Self {
            inner: http::Response::from_parts(parts, local_body),
            ..self
        }
    }

    /// Convert the response into an async byte stream.
    pub fn into_bytes_stream(self) -> crate::body::BodyStreamLocal {
        crate::body::BodyStreamLocal::from_response_body(self.inner.into_body())
    }

    /// Convert the response into a Server-Sent Events stream.
    pub fn into_sse_stream(self) -> crate::sse::SseStreamLocal {
        crate::sse::SseStreamLocal::new(self.inner.into_body())
    }

    /// Claim the bidirectional stream for a native HTTP upgrade or CONNECT tunnel.
    pub async fn upgrade(mut self) -> Result<crate::upgrade::UpgradedLocal, AioductError> {
        let handoff = self.pending_upgrade.take().map(|handoff| *handoff);
        crate::upgrade::on_upgrade_local(&mut self.inner, handoff).await
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests {
    use crate::body::ResponseBodyLocal;
    use crate::response::Response;
    use crate::runtime::compio_rt::CompioRuntime;
    use http_body_util::BodyExt;

    fn make_local_response(body_bytes: &[u8]) -> Response<ResponseBodyLocal> {
        let body = http_body_util::Full::new(bytes::Bytes::from(body_bytes.to_vec()))
            .map_err(|never| match never {});
        let local_body = ResponseBodyLocal::from_inner(Box::pin(body));
        let inner = http::Response::builder()
            .status(200)
            .body(local_body)
            .unwrap();
        Response {
            inner,
            url: "http://example.com/".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            fragment: None,
            pending_upgrade: None,
        }
    }

    #[test]
    fn bytes_local() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resp = make_local_response(b"hello local");
            let bytes = resp.bytes().await.unwrap();
            assert_eq!(bytes, "hello local");
        });
    }

    #[test]
    fn text_local() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resp = make_local_response(b"text body");
            let text = resp.text().await.unwrap();
            assert_eq!(text, "text body");
        });
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_local() {
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resp = make_local_response(b"{\"key\":\"value\"}");
            let val: serde_json::Value = resp.json().await.unwrap();
            assert_eq!(val["key"], "value");
        });
    }

    #[test]
    fn into_local_conversion() {
        use crate::response::ResponseBodySend;
        let body = http_body_util::Full::new(bytes::Bytes::from_static(b"convert"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBodySend::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let local_resp = resp.into_local();
        assert_eq!(local_resp.status(), http::StatusCode::OK);
    }

    #[test]
    fn into_local_with_read_timeout() {
        use crate::response::ResponseBodySend;
        use std::time::Duration;
        let body = http_body_util::Full::new(bytes::Bytes::from_static(b"timeout"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBodySend::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let local_resp = resp.into_local_with_read_timeout::<CompioRuntime>(Duration::from_secs(5));
        assert_eq!(local_resp.status(), http::StatusCode::OK);
    }

    #[test]
    fn apply_bandwidth_limit_local() {
        use crate::bandwidth::BandwidthLimiter;
        let resp = make_local_response(b"bandwidth");
        let limited =
            resp.apply_bandwidth_limit_local::<CompioRuntime>(BandwidthLimiter::new(1024));
        assert_eq!(limited.status(), http::StatusCode::OK);
    }

    #[test]
    fn local_owner_survives_body_transform_and_raw_handoff() {
        let body = crate::body::ResponseBodyLocal::with_owner(
            Box::pin(
                http_body_util::Full::new(bytes::Bytes::from_static(b"owned"))
                    .map_err(|never| match never {}),
            ),
            Some(crate::body::LocalObservationHandle::new_for_test()),
        );
        let inner = http::Response::builder().status(200).body(body).unwrap();
        let response = Response {
            inner,
            url: "http://example.com/".parse().unwrap(),
            remote_addr: None,
            tls_info: None,
            fragment: None,
            pending_upgrade: None,
        }
        .apply_bandwidth_limit_local::<CompioRuntime>(
            crate::bandwidth::BandwidthLimiter::new(1024),
        );

        let body = response.into_http_response().into_body();
        let (_inner, owner) = body.into_parts();
        assert!(owner.is_some());
    }
}
