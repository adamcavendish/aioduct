use crate::mode::LocalMode;

use super::{Response, ResponseBody};

// ── Conversion: ResponseBody<SendMode> → ResponseBody<LocalMode> ───────────

impl Response {
    /// Convert to a `Response<ResponseBody<LocalMode>>` for the Local runtime path.
    pub(crate) fn into_local(self) -> Response<ResponseBody<LocalMode>> {
        self.map_body(|body| {
            let (body, owner) = body.into_parts();
            ResponseBody::<LocalMode>::with_local_owner(
                Box::pin(body),
                owner.map(crate::body::LocalObservationHandle::from_send),
            )
        })
    }

    /// Convert to `Response<ResponseBody<LocalMode>>`, wrapping the body with a read timeout.
    pub(crate) fn into_local_with_read_timeout<R: crate::runtime::RuntimeCompletion>(
        self,
        duration: std::time::Duration,
    ) -> Response<ResponseBody<LocalMode>> {
        self.map_body(|body| {
            let (body, owner) = body.into_parts();
            let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration);
            ResponseBody::<LocalMode>::with_local_owner(
                Box::pin(timeout_body),
                owner.map(crate::body::LocalObservationHandle::from_send),
            )
        })
    }
}

// ── Body consumption for Response<ResponseBody<LocalMode>> ───────────────────

impl Response<ResponseBody<LocalMode>> {
    /// Wrap the local body with a read timeout.
    pub(crate) fn apply_read_timeout_local<R: crate::runtime::RuntimeCompletion>(
        self,
        duration: std::time::Duration,
    ) -> Self {
        self.map_body(|body| {
            let (body, owner) = body.into_parts();
            let timeout_body = crate::timeout::ReadTimeoutBody::<_, R>::new(body, duration);
            ResponseBody::<LocalMode>::with_local_owner(Box::pin(timeout_body), owner)
        })
    }

    /// Wrap the local body with a bandwidth limiter.
    pub(crate) fn apply_bandwidth_limit_local<R: crate::runtime::RuntimeCompletion>(
        self,
        limiter: crate::bandwidth::BandwidthLimiter,
    ) -> Self {
        let (parts, body) = self.inner.into_parts();
        let (body, owner) = body.into_parts();
        let wrapped = crate::bandwidth::BandwidthBody::<_, R>::new(body, limiter);
        let local_body = ResponseBody::<LocalMode>::with_local_owner(Box::pin(wrapped), owner);
        Self {
            inner: http::Response::from_parts(parts, local_body),
            ..self
        }
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests {
    use crate::mode::LocalMode;
    use crate::response::{Response, ResponseBody};
    use crate::runtime::compio_rt::CompioRuntime;
    use http_body_util::BodyExt;

    fn make_local_response(body_bytes: &[u8]) -> Response<ResponseBody<LocalMode>> {
        let body = http_body_util::Full::new(bytes::Bytes::from(body_bytes.to_vec()))
            .map_err(|never| match never {});
        let local_body = ResponseBody::<LocalMode>::from_inner(Box::pin(body));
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
        let body = http_body_util::Full::new(bytes::Bytes::from_static(b"convert"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let local_resp = resp.into_local();
        assert_eq!(local_resp.status(), http::StatusCode::OK);
    }

    #[test]
    fn into_local_with_read_timeout() {
        use std::time::Duration;
        let body = http_body_util::Full::new(bytes::Bytes::from_static(b"timeout"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let local_resp = resp.into_local_with_read_timeout::<CompioRuntime>(Duration::from_secs(5));
        assert_eq!(local_resp.status(), http::StatusCode::OK);
    }

    #[test]
    fn apply_read_timeout_local() {
        use std::time::Duration;
        compio_runtime::Runtime::new().unwrap().block_on(async {
            let resp = make_local_response(b"local-timeout")
                .apply_read_timeout_local::<CompioRuntime>(Duration::from_secs(5));
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(resp.text().await.unwrap(), "local-timeout");
        });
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
        let body = ResponseBody::<LocalMode>::with_local_owner(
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
