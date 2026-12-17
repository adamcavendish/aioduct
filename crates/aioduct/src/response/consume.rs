use http_body_util::BodyExt;

use crate::error::AioductError;
use crate::mode::ExecutionMode;

use super::{Response, ResponseBody};

impl<M: ExecutionMode> Response<ResponseBody<M>> {
    /// Consume the response and return its fixed response-body carrier.
    ///
    /// The carrier keeps aioduct's private request continuation attached while
    /// allowing callers to hold and poll the body without exposing an observer
    /// type parameter.
    pub fn into_body(self) -> ResponseBody<M> {
        self.inner.into_body()
    }

    /// Convert the response into an async byte stream.
    pub fn into_bytes_stream(self) -> crate::body::BodyStream<M> {
        crate::body::BodyStream::from_response_body(self.inner.into_body())
    }

    /// Convert the response into a Server-Sent Events stream.
    pub fn into_sse_stream(self) -> crate::sse::SseStream<M> {
        crate::sse::SseStream::from_response_body(self.inner.into_body())
    }

    /// Claim the bidirectional stream for a native HTTP upgrade or CONNECT tunnel.
    pub async fn upgrade(mut self) -> Result<crate::upgrade::Upgraded<M>, AioductError> {
        let handoff = self
            .pending_upgrade
            .take()
            .map(|handoff| crate::mode::sealed::PendingUpgradeToken(*handoff));
        M::upgrade_response(self.inner, handoff).await
    }

    /// Drain an intermediate response for connection reuse without retaining
    /// its payload. Observers only need the number of discarded bytes.
    pub(crate) async fn discard_body(&mut self) -> Result<u64, AioductError> {
        let body = self.inner.body_mut();
        let mut bytes = 0u64;
        while let Some(frame) = body.frame().await {
            if let Some(data) = frame?.data_ref() {
                bytes = bytes.saturating_add(data.len() as u64);
            }
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    use crate::response::{Response, ResponseBody};

    #[tokio::test]
    async fn discard_releases_each_frame_before_polling_the_next() {
        let payload = Bytes::from(vec![0; 8192]);
        let frames = (0..=3).map(move |i| {
            assert!(payload.is_unique(), "previous frame is still buffered");
            Ok(if i == 3 {
                Frame::trailers(http::HeaderMap::new())
            } else {
                Frame::data(payload.clone())
            })
        });
        let body = crate::body::box_send_body(StreamBody::new(futures_util::stream::iter(frames)));
        let mut response: Response = Response::from_boxed(
            http::Response::new(body),
            "http://example.com/".parse().unwrap(),
        );
        assert_eq!(response.discard_body().await.unwrap(), 3 * 8192);
    }

    #[tokio::test]
    async fn bytes_success_without_observer() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"no observer"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let bytes = resp.bytes().await.unwrap();
        assert_eq!(bytes, "no observer");
    }

    #[tokio::test]
    async fn text_returns_utf8_string() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"hello text"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text().await.unwrap();
        assert_eq!(text, "hello text");
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn json_deserializes() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"{\"key\":\"value\"}"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let val: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(val["key"], "value");
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn problem_details_wrong_content_type_returns_none() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"{}"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(400)
            .header("content-type", "application/json")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let result = resp.problem_details().await;
        assert!(result.is_none());
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn problem_details_correct_content_type() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(
                b"{\"type\":\"about:blank\",\"title\":\"Not Found\",\"status\":404}",
            ))
            .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(404)
            .header("content-type", "application/problem+json")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let result = resp.problem_details().await;
        assert!(result.is_some());
        let pd = result.unwrap().unwrap();
        assert_eq!(pd.title.as_deref(), Some("Not Found"));
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_respects_content_type_charset() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from(vec![0x63, 0x61, 0x66, 0xe9]))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .header("content-type", "text/plain; charset=iso-8859-1")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text_with_charset("utf-8").await.unwrap();
        assert_eq!(text, "caf\u{e9}");
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_uses_default_when_no_charset_param() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"plain text"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text_with_charset("utf-8").await.unwrap();
        assert_eq!(text, "plain text");
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_uses_default_when_no_content_type() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"no ct"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text_with_charset("utf-8").await.unwrap();
        assert_eq!(text, "no ct");
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_unknown_encoding_falls_back_to_utf8() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"fallback"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .header("content-type", "text/plain; charset=made-up-encoding")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text_with_charset("utf-8").await.unwrap();
        assert_eq!(text, "fallback");
    }

    #[tokio::test]
    async fn into_bytes_stream_yields_data() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"streamed"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let mut stream = resp.into_bytes_stream();

        let chunk = stream.next().await;
        assert!(chunk.is_some());
        assert_eq!(&chunk.unwrap().unwrap()[..], b"streamed");

        let end = stream.next().await;
        assert!(end.is_none());
    }

    #[tokio::test]
    async fn bytes_empty_body_returns_empty() {
        let body = crate::body::box_send_body(
            http_body_util::Empty::<Bytes>::new().map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let bytes = resp.bytes().await.unwrap();
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn bytes_single_frame_avoids_copy_even_with_empty_frames_and_trailers() {
        let payload = Bytes::from(vec![b'a'; 128]);
        let expected_ptr = payload.as_ptr();
        let frames: Vec<Result<Frame<Bytes>, crate::error::AioductError>> = vec![
            Ok(Frame::data(Bytes::new())),
            Ok(Frame::data(payload)),
            Ok(Frame::data(Bytes::new())),
            Ok(Frame::trailers(http::HeaderMap::new())),
        ];
        let body = crate::body::box_send_body(StreamBody::new(futures_util::stream::iter(frames)));
        let resp: Response = Response::from_boxed(
            http::Response::new(body),
            "http://example.com/".parse().unwrap(),
        );
        let collected = resp.bytes().await.unwrap();
        assert_eq!(collected.len(), 128);
        assert_eq!(
            collected.as_ptr(),
            expected_ptr,
            "single non-empty frame should be returned without copying"
        );
    }

    #[tokio::test]
    async fn bytes_multi_frame_clamps_untrusted_size_hint() {
        struct HugeHintBody {
            frames: std::collections::VecDeque<Frame<Bytes>>,
        }

        impl http_body::Body for HugeHintBody {
            type Data = Bytes;
            type Error = crate::error::AioductError;

            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                std::task::Poll::Ready(self.frames.pop_front().map(Ok))
            }

            fn size_hint(&self) -> http_body::SizeHint {
                let mut hint = http_body::SizeHint::new();
                hint.set_lower(u64::MAX / 2);
                hint
            }
        }

        let body = crate::body::box_send_body(HugeHintBody {
            frames: std::collections::VecDeque::from([
                Frame::data(Bytes::from_static(b"hello ")),
                Frame::data(Bytes::from_static(b"world")),
                Frame::data(Bytes::from_static(b"!")),
            ]),
        });
        let resp: Response = Response::from_boxed(
            http::Response::new(body),
            "http://example.com/".parse().unwrap(),
        );
        let collected = resp.bytes().await.unwrap();
        assert_eq!(collected, "hello world!");
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_utf8_fast_path_matches_encoding_rs_for_bom_and_invalid_utf8() {
        let cases: &[&[u8]] = &[
            b"",
            b"plain ascii",
            "héllo 世界".as_bytes(),
            b"\xEF\xBB\xBFhello with utf8 bom",
            b"\xEF\xBB\xBF",
            b"\xEF\xBB",
            b"\xFF\xFEh\x00i\x00",
            b"\xFE\xFF\x00h\x00i",
            b"bad \xFF\xFE middle",
            b"\xF0\x90\x80invalid",
        ];

        for raw in cases {
            let expected = encoding_rs::UTF_8.decode(raw).0.into_owned();
            for content_type in [
                None,
                Some("text/plain"),
                Some("text/plain; charset=utf-8"),
                Some("text/plain; charset=UTF8"),
                Some("text/plain; charset=made-up-encoding"),
            ] {
                let body = crate::body::box_send_body(
                    http_body_util::Full::new(Bytes::from(raw.to_vec()))
                        .map_err(|never| match never {}),
                );
                let mut builder = http::Response::builder().status(200);
                if let Some(ct) = content_type {
                    builder = builder.header("content-type", ct);
                }
                let inner = builder
                    .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
                    .unwrap();
                let resp = Response::new(inner, "http://example.com/".parse().unwrap());
                let default_enc = if content_type == Some("text/plain; charset=made-up-encoding") {
                    "also-made-up"
                } else {
                    "utf-8"
                };
                let actual = resp.text_with_charset(default_enc).await.unwrap();
                assert_eq!(
                    actual, expected,
                    "mismatch for bytes={raw:?} content_type={content_type:?}"
                );
            }
        }
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_unknown_charset_falls_back_to_default_encoding() {
        // Latin-1 byte 0xe9 decodes to 'é' under iso-8859-1 (windows-1252), not U+FFFD.
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from(vec![0x63, 0x61, 0x66, 0xe9]))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(200)
            .header("content-type", "text/plain; charset=made-up-encoding")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        let text = resp.text_with_charset("iso-8859-1").await.unwrap();
        assert_eq!(text, "caf\u{e9}");
    }

    #[cfg(feature = "charset")]
    #[tokio::test]
    async fn text_with_charset_handles_quoted_escaped_and_ows_parameters() {
        for content_type in [
            "text/plain; charset=\"iso-8859-1\"",
            "Text/Plain;\tCHARSET=\"ISO-8859-1\"",
            " \ttext/plain \t;\t charset=\"iso\\-8859\\-1\" \t ",
            "text/plain; ; a=\"x;charset=utf-8\"; charset=\"iso-8859-1\";",
        ] {
            let body = crate::body::box_send_body(
                http_body_util::Full::new(bytes::Bytes::from(vec![0x63, 0x61, 0x66, 0xe9]))
                    .map_err(|never| match never {}),
            );
            let inner = http::Response::builder()
                .status(200)
                .header("content-type", content_type)
                .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
                .unwrap();
            let resp = Response::new(inner, "http://example.com/".parse().unwrap());
            let text = resp.text_with_charset("utf-8").await.unwrap();
            assert_eq!(
                text, "caf\u{e9}",
                "failed to honor charset from `{content_type}`"
            );
        }
    }

    #[cfg(feature = "json")]
    #[tokio::test]
    async fn problem_details_rejects_duplicate_content_type_headers() {
        let body = crate::body::box_send_body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"{\"title\":\"Dup\"}"))
                .map_err(|never| match never {}),
        );
        let inner = http::Response::builder()
            .status(400)
            .header("content-type", "application/problem+json")
            .header("content-type", "text/plain")
            .body(ResponseBody::<crate::mode::SendMode>::from_boxed(body))
            .unwrap();
        let resp = Response::new(inner, "http://example.com/".parse().unwrap());
        assert!(resp.problem_details().await.is_none());
    }
}
