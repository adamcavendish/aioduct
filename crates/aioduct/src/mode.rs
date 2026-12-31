//! Execution mode markers distinguishing `Send` (poll-based) and `!Send`
//! (thread-local / completion-based) carriers under unified public types.

/// Execution mode for poll-based runtimes (`tokio`, `smol`) whose carriers are `Send`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SendMode;

/// Execution mode for completion-based runtimes (`compio`) whose carriers may be `!Send`.
///
/// `LocalMode` carriers are intentionally `!Send`:
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::body::StreamingBody<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::RequestBody<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::Multipart<aioduct::LocalMode>>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_send<T: Send>() {}
/// assert_send::<aioduct::Part<aioduct::LocalMode>>();
/// ```
///
/// `SendMode` builders reject `LocalMode` streaming parts at compile time:
///
/// ```compile_fail,E0277
/// fn check(body: aioduct::body::StreamingBody<aioduct::LocalMode>) {
///     let _ = aioduct::Multipart::new().part(aioduct::Part::stream("file", body));
/// }
/// ```
#[cfg_attr(
    not(target_arch = "wasm32"),
    doc = r#"
Note that [`Response`](crate::Response) is parameterized by its body type
rather than the mode directly, so a local response has type
`Response<ResponseBody<LocalMode>>`.

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ResponseBody<aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::BodyStream<aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::BodyNext<'static, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::SseStream<aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::SseNext<'static, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::Upgraded<aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::RawUpgraded<aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(resp: aioduct::Response<aioduct::ResponseBody<aioduct::LocalMode>>) {
    assert_send(resp.upgrade());
}
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::HttpEngine<(), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::RequestBuilder<'static, (), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::OwnedRequestBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ChunkDownload<(), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ChunkDownload<(), (), aioduct::NoopObserver, aioduct::LocalMode, ()>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ForwardBuilder<'static, (), (), (), aioduct::NoopObserver, aioduct::LocalMode>>();
```

`SendMode`-only capabilities on [`HttpEngineBuilder`](crate::HttpEngineBuilder)
and [`HttpEngine`](crate::HttpEngine) are rejected at compile time for `LocalMode`:

```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.connection_coalescing(true);
}
```
"#
)]
#[cfg_attr(
    all(unix, not(target_arch = "wasm32")),
    doc = r#"
```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.unix_socket("/tmp/test.sock");
}
```
"#
)]
#[cfg_attr(
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")),
    doc = r#"
```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.http3(true);
}
```

```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.alt_svc_h3(true);
}
```

```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.h3_zero_rtt(false);
}
```

```compile_fail,E0599
fn check(b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>) {
    let _ = b.http3_config(aioduct::Http3Config::default());
}
```

```compile_fail,E0599
fn check(
    b: aioduct::HttpEngineBuilder<(), (), aioduct::NoopObserver, aioduct::LocalMode>,
    factory: std::sync::Arc<dyn aioduct::H3UdpSocketFactory>,
) {
    let _ = b.h3_udp_socket_factory(factory);
}
```
"#
)]
#[cfg_attr(
    all(
        feature = "tokio",
        feature = "http3",
        feature = "rustls",
        not(target_arch = "wasm32")
    ),
    doc = r#"
```compile_fail,E0599
fn check() {
    let _ = aioduct::HttpEngine::<
        aioduct::runtime::tokio_rt::TokioRuntime,
        aioduct::runtime::tokio_rt::TcpConnector,
        aioduct::NoopObserver,
        aioduct::LocalMode,
    >::with_http3();
}
```

```compile_fail,E0599
fn check() {
    let _ = aioduct::HttpEngine::<
        aioduct::runtime::tokio_rt::TokioRuntime,
        aioduct::runtime::tokio_rt::TcpConnector,
        aioduct::NoopObserver,
        aioduct::LocalMode,
    >::with_alt_svc_h3();
}
```

```compile_fail,E0599
fn check() {
    let _ = aioduct::HttpEngine::<
        aioduct::runtime::tokio_rt::TokioRuntime,
        aioduct::runtime::tokio_rt::TcpConnector,
        aioduct::NoopObserver,
        aioduct::LocalMode,
    >::with_http3_connector(aioduct::runtime::tokio_rt::TcpConnector::default());
}
```

```compile_fail,E0599
fn check() {
    let _ = aioduct::HttpEngine::<
        aioduct::runtime::tokio_rt::TokioRuntime,
        aioduct::runtime::tokio_rt::TcpConnector,
        aioduct::NoopObserver,
        aioduct::LocalMode,
    >::with_alt_svc_h3_connector(aioduct::runtime::tokio_rt::TcpConnector::default());
}
```
"#
)]
#[cfg_attr(
    all(feature = "tower", not(target_arch = "wasm32")),
    doc = r#"
```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::connector::ConnectorService<(), (), aioduct::LocalMode>>();
```

```compile_fail,E0277
fn assert_sync<T: Sync>() {}
assert_sync::<aioduct::connector::ConnectorService<(), (), aioduct::LocalMode>>();
```
"#
)]
#[cfg_attr(
    all(feature = "tokio", not(target_arch = "wasm32")),
    doc = r#"
`SendMode` requests and forwarding reject `LocalMode` / `!Send` bodies at compile time:

```compile_fail,E0277
fn check(client: aioduct::TokioClient, body: aioduct::body::StreamingBody<aioduct::LocalMode>) {
    let _ = client.post("http://example.com").unwrap().body_stream(body);
}
```

```compile_fail,E0277
fn check(client: aioduct::TokioClient, mp: aioduct::Multipart<aioduct::LocalMode>) {
    let _ = client.post("http://example.com").unwrap().multipart(mp);
}
```

```compile_fail,E0277
struct LocalBody(std::rc::Rc<()>);
impl http_body::Body for LocalBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }
}
fn check(client: aioduct::TokioClient, req: http::Request<LocalBody>) {
    let _ = client.forward(req);
}
```

```compile_fail,E0277
struct LocalSink(std::rc::Rc<()>);
impl aioduct::ChunkSink for LocalSink {
    fn write_at(&self, _offset: u64, _data: bytes::Bytes) -> Result<(), aioduct::AioductError> {
        let _ = &self.0;
        Ok(())
    }
}
fn check(client: aioduct::TokioClient, sink: LocalSink) {
    let _ = client.chunk_download("http://example.com").download_to_sink(sink);
}
```
"#
)]
#[cfg_attr(
    all(feature = "compio", not(target_arch = "wasm32")),
    doc = r#"
```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient) {
    assert_send(client.get("http://example.com").unwrap().send());
}
```

```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient) {
    assert_send(client.chunk_download("http://example.com").download());
}
```

```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient, buf: &mut Vec<u8>) {
    assert_send(client.chunk_download("http://example.com").download_into(buf));
}
```

```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient) {
    assert_send(client.chunk_download("http://example.com").download_chunks());
}
```

```compile_fail,E0277
struct LocalSink;
impl aioduct::ChunkSink for LocalSink {
    fn write_at(&self, _offset: u64, _data: bytes::Bytes) -> Result<(), aioduct::AioductError> {
        Ok(())
    }
}
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient) {
    assert_send(client.chunk_download("http://example.com").download_to_sink(LocalSink));
}
```

```compile_fail,E0277
fn assert_send<T: Send>(_: T) {}
fn check(client: aioduct::CompioClient, req: http::Request<http_body_util::Empty<bytes::Bytes>>) {
    assert_send(client.forward(req).send());
}
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ResolvePlanFuture<aioduct::runtime::CompioRuntime>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::EndpointPlanStream<aioduct::runtime::CompioRuntime>>();
```

```compile_fail,E0277
fn assert_send<T: Send>() {}
assert_send::<aioduct::ServiceBindingPlanFuture<aioduct::runtime::CompioRuntime>>();
```
"#
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LocalMode;

pub(crate) mod sealed {
    #[cfg(not(target_arch = "wasm32"))]
    use std::pin::Pin;
    #[cfg(not(target_arch = "wasm32"))]
    use std::task::{Context, Poll};
    #[cfg(not(target_arch = "wasm32"))]
    use std::time::Duration;

    use bytes::Bytes;
    use http_body_util::BodyExt as _;

    use crate::error::AioductError;

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct SendUpgradeIo(pub(crate) crate::upgrade::SendIo);

    #[cfg(not(target_arch = "wasm32"))]
    impl hyper::rt::Read for SendUpgradeIo {
        #[inline]
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl hyper::rt::Write for SendUpgradeIo {
        #[inline]
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        #[inline]
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct LocalUpgradeIo(pub(crate) crate::upgrade::LocalIo);

    #[cfg(not(target_arch = "wasm32"))]
    impl hyper::rt::Read for LocalUpgradeIo {
        #[inline]
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl hyper::rt::Write for LocalUpgradeIo {
        #[inline]
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        #[inline]
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct PendingUpgradeToken(pub(crate) crate::upgrade::PendingUpgrade);

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct PreparedMessageSignatureToken(
        pub(crate) crate::message_signatures::PreparedAutomaticMessageSignature,
    );

    /// Zero-sized `!Send + !Sync` marker for [`LocalMode`](super::LocalMode)
    /// while remaining `Copy + Unpin + UnwindSafe + RefUnwindSafe + 'static`.
    #[cfg(not(target_arch = "wasm32"))]
    #[derive(Copy, Clone, Debug, Default)]
    pub struct LocalMarker(std::marker::PhantomData<*const ()>);

    #[allow(async_fn_in_trait)]
    pub trait Sealed: Copy + 'static {
        /// Zero-sized auto-trait marker (`Send + Sync` for [`SendMode`](super::SendMode),
        /// `!Send + !Sync` for [`LocalMode`](super::LocalMode)).
        #[cfg(not(target_arch = "wasm32"))]
        type ModeMarker: Copy + Unpin + 'static;
        type BoxBody: http_body::Body<Data = Bytes, Error = AioductError> + Unpin + 'static;
        #[cfg(not(target_arch = "wasm32"))]
        type ResolveFuture: std::future::Future<Output = Result<Vec<std::net::SocketAddr>, AioductError>>
            + Unpin
            + 'static;
        #[cfg(not(target_arch = "wasm32"))]
        type DiscoveryAnswers: futures_core::Stream<Item = Result<crate::runtime::EndpointAnswer, AioductError>>
            + Unpin
            + 'static;
        #[cfg(not(target_arch = "wasm32"))]
        type ServiceBindingFuture: std::future::Future<Output = Result<crate::runtime::ServiceBindingAnswer, AioductError>>
            + Unpin
            + 'static;
        #[cfg(not(target_arch = "wasm32"))]
        type H1Returns: Clone + Default;
        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        type H3Endpoints: Clone;
        #[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
        type TowerConnectorSlot: Clone;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardRequestHook;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardResponseHook;

        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo: hyper::rt::Read + hyper::rt::Write + Unpin + 'static;

        fn empty_body() -> Self::BoxBody;

        fn full_body(bytes: Bytes) -> Self::BoxBody;

        fn box_send_body<B>(body: B) -> Self::BoxBody
        where
            B: http_body::Body<Data = Bytes, Error = AioductError> + Send + 'static;

        fn box_multipart_body(body: crate::multipart::MultipartBody<Self>) -> Self::BoxBody
        where
            Self: super::ExecutionMode;

        #[cfg(not(target_arch = "wasm32"))]
        fn box_limited_body(body: crate::response::LimitedBody<Self::BoxBody>) -> Self::BoxBody;

        #[cfg(not(target_arch = "wasm32"))]
        fn box_original_data(
            body: crate::observer::OriginalDataBody<Self::BoxBody>,
        ) -> Self::BoxBody;

        #[cfg(all(
            not(target_arch = "wasm32"),
            any(
                feature = "gzip",
                feature = "deflate",
                feature = "brotli",
                feature = "zstd"
            )
        ))]
        fn box_decompress_body(
            body: crate::decompress::DecompressBody<Self::BoxBody>,
        ) -> Self::BoxBody;

        #[cfg(not(target_arch = "wasm32"))]
        fn box_h2_response(body: crate::pool::H2Response<Self>) -> Self::BoxBody
        where
            Self: super::ExecutionMode;

        #[cfg(not(target_arch = "wasm32"))]
        fn box_h1_body(body: crate::client::H1Body<Self>) -> Self::BoxBody
        where
            Self: super::ExecutionMode;

        #[cfg(not(target_arch = "wasm32"))]
        fn box_sanitized_forward(
            body: crate::forward::SanitizedForwardResponseBody<crate::response::ResponseBody<Self>>,
        ) -> Self::BoxBody
        where
            Self: super::ExecutionMode;

        #[cfg(not(target_arch = "wasm32"))]
        fn run_forward_request_hook(
            hook: Self::ForwardRequestHook,
            parts: &mut http::request::Parts,
        );

        #[cfg(not(target_arch = "wasm32"))]
        fn run_forward_response_hook(
            hook: Self::ForwardResponseHook,
            response: &mut crate::response::Response<crate::response::ResponseBody<Self>>,
        ) where
            Self: super::ExecutionMode;

        #[cfg(not(target_arch = "wasm32"))]
        async fn sign_message_signature(
            prepared: PreparedMessageSignatureToken,
        ) -> Result<crate::message_signatures::MessageSignatureHeaders, AioductError>;

        #[cfg(not(target_arch = "wasm32"))]
        fn lift_send_resolve(future: crate::runtime::SendResolveFuture) -> Self::ResolveFuture;

        #[cfg(not(target_arch = "wasm32"))]
        fn lift_send_answers(answers: crate::runtime::EndpointAnswers) -> Self::DiscoveryAnswers;

        #[cfg(not(target_arch = "wasm32"))]
        fn lift_send_service_binding(
            future: crate::runtime::SendServiceBindingFuture,
        ) -> Self::ServiceBindingFuture;

        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        fn h3_admission_family(
            endpoints: &Self::H3Endpoints,
            preference: crate::AddressFamily,
        ) -> crate::AddressFamily;

        #[cfg(not(target_arch = "wasm32"))]
        async fn upgrade_response(
            response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError>
        where
            Self: super::ExecutionMode;
    }

    impl Sealed for super::SendMode {
        #[cfg(not(target_arch = "wasm32"))]
        type ModeMarker = ();
        type BoxBody = crate::body::BoxBodySend;
        #[cfg(not(target_arch = "wasm32"))]
        type ResolveFuture = crate::runtime::SendResolveFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type DiscoveryAnswers = crate::runtime::EndpointAnswers;
        #[cfg(not(target_arch = "wasm32"))]
        type ServiceBindingFuture = crate::runtime::SendServiceBindingFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type H1Returns = crate::client::SendH1Returns;
        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        type H3Endpoints = crate::h3_transport::Endpoints;
        #[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
        type TowerConnectorSlot = crate::connector::TowerConnectorSendSlot;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardRequestHook = Box<dyn FnOnce(&mut http::request::Parts) + Send>;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardResponseHook = Box<dyn FnOnce(&mut crate::response::Response) + Send>;

        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo = SendUpgradeIo;

        #[inline]
        fn empty_body() -> Self::BoxBody {
            Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
        }

        #[inline]
        fn full_body(bytes: Bytes) -> Self::BoxBody {
            if bytes.is_empty() {
                Self::empty_body()
            } else {
                Box::pin(http_body_util::Full::new(bytes).map_err(AioductError::from))
            }
        }

        #[inline]
        fn box_send_body<B>(body: B) -> Self::BoxBody
        where
            B: http_body::Body<Data = Bytes, Error = AioductError> + Send + 'static,
        {
            Box::pin(body)
        }

        #[inline]
        fn box_multipart_body(body: crate::multipart::MultipartBody<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_limited_body(body: crate::response::LimitedBody<Self::BoxBody>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_original_data(
            body: crate::observer::OriginalDataBody<Self::BoxBody>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(all(
            not(target_arch = "wasm32"),
            any(
                feature = "gzip",
                feature = "deflate",
                feature = "brotli",
                feature = "zstd"
            )
        ))]
        #[inline]
        fn box_decompress_body(
            body: crate::decompress::DecompressBody<Self::BoxBody>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_h2_response(body: crate::pool::H2Response<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_h1_body(body: crate::client::H1Body<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_sanitized_forward(
            body: crate::forward::SanitizedForwardResponseBody<crate::response::ResponseBody<Self>>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn run_forward_request_hook(
            hook: Self::ForwardRequestHook,
            parts: &mut http::request::Parts,
        ) {
            hook(parts);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn run_forward_response_hook(
            hook: Self::ForwardResponseHook,
            response: &mut crate::response::Response<crate::response::ResponseBody<Self>>,
        ) {
            response.run_hook_preserving_upgrade(hook);
        }

        #[cfg(not(target_arch = "wasm32"))]
        async fn sign_message_signature(
            prepared: PreparedMessageSignatureToken,
        ) -> Result<crate::message_signatures::MessageSignatureHeaders, AioductError> {
            prepared.0.sign_send().await
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_resolve(future: crate::runtime::SendResolveFuture) -> Self::ResolveFuture {
            future
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_answers(answers: crate::runtime::EndpointAnswers) -> Self::DiscoveryAnswers {
            answers
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_service_binding(
            future: crate::runtime::SendServiceBindingFuture,
        ) -> Self::ServiceBindingFuture {
            future
        }

        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        #[inline]
        fn h3_admission_family(
            endpoints: &Self::H3Endpoints,
            preference: crate::AddressFamily,
        ) -> crate::AddressFamily {
            endpoints.admission_family(preference)
        }

        #[cfg(not(target_arch = "wasm32"))]
        async fn upgrade_response(
            mut response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError> {
            let pending = pending.map(|token| token.0);
            crate::upgrade::on_upgrade(&mut response, pending).await
        }
    }

    impl Sealed for super::LocalMode {
        #[cfg(not(target_arch = "wasm32"))]
        type ModeMarker = LocalMarker;
        type BoxBody = crate::body::BoxBodyLocal;
        #[cfg(not(target_arch = "wasm32"))]
        type ResolveFuture = crate::runtime::LocalResolveFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type DiscoveryAnswers = crate::runtime::LocalEndpointAnswers;
        #[cfg(not(target_arch = "wasm32"))]
        type ServiceBindingFuture = crate::runtime::LocalServiceBindingFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type H1Returns = crate::client::LocalH1Returns;
        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        type H3Endpoints = crate::h3_transport::LocalEndpoints;
        #[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
        type TowerConnectorSlot = crate::connector::TowerConnectorLocalSlot;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardRequestHook = Box<dyn FnOnce(&mut http::request::Parts)>;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardResponseHook = Box<
            dyn FnOnce(
                &mut crate::response::Response<crate::response::ResponseBody<super::LocalMode>>,
            ),
        >;

        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo = LocalUpgradeIo;

        #[inline]
        fn empty_body() -> Self::BoxBody {
            Box::pin(http_body_util::Empty::<Bytes>::new().map_err(AioductError::from))
        }

        #[inline]
        fn full_body(bytes: Bytes) -> Self::BoxBody {
            if bytes.is_empty() {
                Self::empty_body()
            } else {
                Box::pin(http_body_util::Full::new(bytes).map_err(AioductError::from))
            }
        }

        #[inline]
        fn box_send_body<B>(body: B) -> Self::BoxBody
        where
            B: http_body::Body<Data = Bytes, Error = AioductError> + Send + 'static,
        {
            Box::pin(body)
        }

        #[inline]
        fn box_multipart_body(body: crate::multipart::MultipartBody<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_limited_body(body: crate::response::LimitedBody<Self::BoxBody>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_original_data(
            body: crate::observer::OriginalDataBody<Self::BoxBody>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(all(
            not(target_arch = "wasm32"),
            any(
                feature = "gzip",
                feature = "deflate",
                feature = "brotli",
                feature = "zstd"
            )
        ))]
        #[inline]
        fn box_decompress_body(
            body: crate::decompress::DecompressBody<Self::BoxBody>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_h2_response(body: crate::pool::H2Response<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_h1_body(body: crate::client::H1Body<Self>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn box_sanitized_forward(
            body: crate::forward::SanitizedForwardResponseBody<crate::response::ResponseBody<Self>>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn run_forward_request_hook(
            hook: Self::ForwardRequestHook,
            parts: &mut http::request::Parts,
        ) {
            hook(parts);
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn run_forward_response_hook(
            hook: Self::ForwardResponseHook,
            response: &mut crate::response::Response<crate::response::ResponseBody<Self>>,
        ) {
            response.run_hook_preserving_upgrade(hook);
        }

        #[cfg(not(target_arch = "wasm32"))]
        async fn sign_message_signature(
            prepared: PreparedMessageSignatureToken,
        ) -> Result<crate::message_signatures::MessageSignatureHeaders, AioductError> {
            prepared.0.sign_local().await
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_resolve(future: crate::runtime::SendResolveFuture) -> Self::ResolveFuture {
            future
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_answers(answers: crate::runtime::EndpointAnswers) -> Self::DiscoveryAnswers {
            answers
        }

        #[cfg(not(target_arch = "wasm32"))]
        #[inline]
        fn lift_send_service_binding(
            future: crate::runtime::SendServiceBindingFuture,
        ) -> Self::ServiceBindingFuture {
            future
        }

        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        #[inline]
        fn h3_admission_family(
            endpoints: &Self::H3Endpoints,
            preference: crate::AddressFamily,
        ) -> crate::AddressFamily {
            endpoints.admission_family(preference)
        }

        #[cfg(not(target_arch = "wasm32"))]
        async fn upgrade_response(
            mut response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError> {
            let pending = pending.map(|token| token.0);
            crate::upgrade::on_upgrade_local(&mut response, pending).await
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait ChunkDownloadModeSealed<R, C, O, P>: super::ExecutionMode {
        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>>;

        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        >;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O, P> ChunkDownloadModeSealed<R, C, O, P> for super::SendMode
    where
        R: crate::runtime::RuntimePoll,
        C: crate::runtime::ConnectorSend,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::SendMode> + Send + Sync,
        P::Lease: Send + 'static,
    {
        #[inline]
        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_into_inner(out)
        }

        #[inline]
        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        > {
            download.download_inner()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O, P> ChunkDownloadModeSealed<R, C, O, P> for super::LocalMode
    where
        R: crate::runtime::RuntimeLocal,
        C: crate::runtime::ConnectorLocal + Clone,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::LocalMode>,
        P::Lease: 'static,
    {
        #[inline]
        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_into_inner(out)
        }

        #[inline]
        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        > {
            download.download_inner()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait ChunkParallelModeSealed<R, C, O, P>: super::ExecutionMode {
        fn chunk_download_chunks(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkedDownloadResult, AioductError>,
        >;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O, P> ChunkParallelModeSealed<R, C, O, P> for super::SendMode
    where
        R: crate::runtime::RuntimePoll,
        C: crate::runtime::ConnectorSend,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::SendMode>
            + Send
            + Sync
            + 'static,
        P::Lease: Send + 'static,
    {
        #[inline]
        fn chunk_download_chunks(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkedDownloadResult, AioductError>,
        > {
            download.download_chunks_send_inner()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O, P> ChunkParallelModeSealed<R, C, O, P> for super::LocalMode
    where
        R: crate::runtime::RuntimeLocal,
        C: crate::runtime::ConnectorLocal + Clone,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::LocalMode>,
        P::Lease: 'static,
    {
        #[inline]
        fn chunk_download_chunks(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkedDownloadResult, AioductError>,
        > {
            download.download_chunks_local_inner()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait ChunkSinkModeSealed<R, C, S, O, P>: super::ExecutionMode {
        fn chunk_download_to_sink(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            sink: S,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>>;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, S, O, P> ChunkSinkModeSealed<R, C, S, O, P> for super::SendMode
    where
        R: crate::runtime::RuntimePoll,
        C: crate::runtime::ConnectorSend,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::SendMode>
            + Send
            + Sync
            + 'static,
        P::Lease: Send + 'static,
        S: crate::chunk_download::ChunkSink + Send + Sync + 'static,
    {
        #[inline]
        fn chunk_download_to_sink(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            sink: S,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_to_sink_send_inner(sink)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, S, O, P> ChunkSinkModeSealed<R, C, S, O, P> for super::LocalMode
    where
        R: crate::runtime::RuntimeLocal,
        C: crate::runtime::ConnectorLocal + Clone,
        O: crate::observer::Observer,
        P: crate::chunk_download::ChunkEngineProvider<R, C, O, super::LocalMode>,
        P::Lease: 'static,
        S: crate::chunk_download::ChunkSink,
    {
        #[inline]
        fn chunk_download_to_sink(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self, P>,
            sink: S,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_to_sink_local_inner(sink)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait EngineModeSealed<R, C, O>: super::ExecutionMode {
        fn build_engine(
            builder: crate::client::HttpEngineBuilder<R, C, O, Self>,
        ) -> Result<crate::client::HttpEngine<R, C, O, Self>, AioductError>;

        fn send_request<'a>(
            request: crate::request::RequestBuilder<'a, R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<
                crate::response::Response<crate::response::ResponseBody<Self>>,
                AioductError,
            >,
        >
        where
            O: crate::observer::Observer;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O> EngineModeSealed<R, C, O> for super::SendMode
    where
        R: crate::runtime::RuntimePoll,
        C: crate::runtime::ConnectorSend,
        O: crate::observer::Observer,
    {
        #[inline]
        fn build_engine(
            builder: crate::client::HttpEngineBuilder<R, C, O, Self>,
        ) -> Result<crate::client::HttpEngine<R, C, O, Self>, AioductError> {
            builder.build_inner()
        }

        #[inline]
        fn send_request<'a>(
            request: crate::request::RequestBuilder<'a, R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<
                crate::response::Response<crate::response::ResponseBody<Self>>,
                AioductError,
            >,
        > {
            request.send_inner(None)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O> EngineModeSealed<R, C, O> for super::LocalMode
    where
        R: crate::runtime::RuntimeLocal,
        C: crate::runtime::ConnectorLocal + Clone,
        O: crate::observer::Observer,
    {
        #[inline]
        fn build_engine(
            builder: crate::client::HttpEngineBuilder<R, C, O, Self>,
        ) -> Result<crate::client::HttpEngine<R, C, O, Self>, AioductError> {
            builder.build_inner()
        }

        #[inline]
        fn send_request<'a>(
            request: crate::request::RequestBuilder<'a, R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<
                crate::response::Response<crate::response::ResponseBody<Self>>,
                AioductError,
            >,
        > {
            request.send_inner(None)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait RuntimeResolveDispatch<R: crate::runtime::RuntimeCompletion> {
        fn call_send(self) -> crate::runtime::SendResolveFuture
        where
            R::Sleep: Send;
        fn call_local(self) -> crate::runtime::LocalResolveFuture;
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait RuntimeDiscoveryDispatch<R: crate::runtime::RuntimeCompletion> {
        fn call_send(self) -> crate::runtime::EndpointAnswers
        where
            R::Sleep: Send;
        fn call_local(self) -> crate::runtime::LocalEndpointAnswers;
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait RuntimeServiceBindingDispatch<R: crate::runtime::RuntimeCompletion> {
        fn call_send(self) -> crate::runtime::SendServiceBindingFuture
        where
            R::Sleep: Send;
        fn call_local(self) -> crate::runtime::LocalServiceBindingFuture;
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait RuntimeSleepMode<S>: Sealed {
        fn dispatch_resolve<R, D>(dispatch: D) -> Self::ResolveFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeResolveDispatch<R>;

        fn dispatch_discovery<R, D>(dispatch: D) -> Self::DiscoveryAnswers
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeDiscoveryDispatch<R>;

        fn dispatch_service_binding<R, D>(dispatch: D) -> Self::ServiceBindingFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeServiceBindingDispatch<R>;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<S: Send> RuntimeSleepMode<S> for super::SendMode {
        fn dispatch_resolve<R, D>(dispatch: D) -> Self::ResolveFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeResolveDispatch<R>,
        {
            dispatch.call_send()
        }

        fn dispatch_discovery<R, D>(dispatch: D) -> Self::DiscoveryAnswers
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeDiscoveryDispatch<R>,
        {
            dispatch.call_send()
        }

        fn dispatch_service_binding<R, D>(dispatch: D) -> Self::ServiceBindingFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeServiceBindingDispatch<R>,
        {
            dispatch.call_send()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<S> RuntimeSleepMode<S> for super::LocalMode {
        fn dispatch_resolve<R, D>(dispatch: D) -> Self::ResolveFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeResolveDispatch<R>,
        {
            dispatch.call_local()
        }

        fn dispatch_discovery<R, D>(dispatch: D) -> Self::DiscoveryAnswers
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeDiscoveryDispatch<R>,
        {
            dispatch.call_local()
        }

        fn dispatch_service_binding<R, D>(dispatch: D) -> Self::ServiceBindingFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeServiceBindingDispatch<R>,
        {
            dispatch.call_local()
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) trait BoxRuntimeBody<R: crate::runtime::RuntimeCompletion>:
        super::ExecutionMode
    {
        fn box_read_timeout(
            body: crate::timeout::ReadTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody;

        fn box_bandwidth(body: crate::bandwidth::BandwidthBody<Self::BoxBody, R>) -> Self::BoxBody;

        fn box_write_timeout(
            body: crate::timeout::WriteTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody;

        fn box_buffered_write_timeout(bytes: Bytes, duration: Duration) -> Self::BoxBody;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R: crate::runtime::RuntimePoll> BoxRuntimeBody<R> for super::SendMode {
        #[inline]
        fn box_read_timeout(
            body: crate::timeout::ReadTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_bandwidth(body: crate::bandwidth::BandwidthBody<Self::BoxBody, R>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_write_timeout(
            body: crate::timeout::WriteTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_buffered_write_timeout(bytes: Bytes, duration: Duration) -> Self::BoxBody {
            Box::pin(crate::timeout::WriteTimeoutBody::<_, R>::new(
                http_body_util::Full::new(bytes).map_err(AioductError::from),
                duration,
            ))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R: crate::runtime::RuntimeCompletion> BoxRuntimeBody<R> for super::LocalMode {
        #[inline]
        fn box_read_timeout(
            body: crate::timeout::ReadTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_bandwidth(body: crate::bandwidth::BandwidthBody<Self::BoxBody, R>) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_write_timeout(
            body: crate::timeout::WriteTimeoutBody<Self::BoxBody, R>,
        ) -> Self::BoxBody {
            Box::pin(body)
        }

        #[inline]
        fn box_buffered_write_timeout(bytes: Bytes, duration: Duration) -> Self::BoxBody {
            Box::pin(crate::timeout::WriteTimeoutBody::<_, R>::new(
                http_body_util::Full::new(bytes).map_err(AioductError::from),
                duration,
            ))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use sealed::BoxRuntimeBody;

/// Sealed capability trait pairing an [`ExecutionMode`] with a compatible
/// runtime, connector, observer, and [`ChunkEngineProvider`](crate::ChunkEngineProvider)
/// for executing [`ChunkDownload`](crate::ChunkDownload) transfers.
///
/// Implemented only for:
/// - [`SendMode`] with `R: RuntimePoll`, `C: ConnectorSend`, `O: Observer`,
///   `P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync`, and `P::Lease: Send + 'static`
/// - [`LocalMode`] with `R: RuntimeLocal`, `C: ConnectorLocal + Clone`, `O: Observer`,
///   `P: ChunkEngineProvider<R, C, O, LocalMode>`, and `P::Lease: 'static`
#[cfg(not(target_arch = "wasm32"))]
pub trait ChunkDownloadMode<
    R,
    C,
    O = crate::observer::NoopObserver,
    P = crate::client::HttpEngine<R, C, O, Self>,
>: ExecutionMode + sealed::ChunkDownloadModeSealed<R, C, O, P>
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O, P> ChunkDownloadMode<R, C, O, P> for SendMode
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, SendMode> + Send + Sync,
    P::Lease: Send + 'static,
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O, P> ChunkDownloadMode<R, C, O, P> for LocalMode
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
{
}

/// Sealed capability trait pairing an [`ExecutionMode`] with a compatible
/// runtime, connector, observer, and [`ChunkEngineProvider`](crate::ChunkEngineProvider)
/// for executing multi-core [`ChunkDownload::download_chunks`](crate::ChunkDownload::download_chunks)
/// transfers.
///
/// Implemented only for:
/// - [`SendMode`] with `R: RuntimePoll`, `C: ConnectorSend`, `O: Observer`,
///   `P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync + 'static`, and
///   `P::Lease: Send + 'static`
/// - [`LocalMode`] with `R: RuntimeLocal`, `C: ConnectorLocal + Clone`, `O: Observer`,
///   `P: ChunkEngineProvider<R, C, O, LocalMode>`, and `P::Lease: 'static`
#[cfg(not(target_arch = "wasm32"))]
pub trait ChunkParallelMode<
    R,
    C,
    O = crate::observer::NoopObserver,
    P = crate::client::HttpEngine<R, C, O, Self>,
>: ExecutionMode + sealed::ChunkParallelModeSealed<R, C, O, P>
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O, P> ChunkParallelMode<R, C, O, P> for SendMode
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, SendMode> + Send + Sync + 'static,
    P::Lease: Send + 'static,
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O, P> ChunkParallelMode<R, C, O, P> for LocalMode
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
{
}

/// Sealed capability trait pairing an [`ExecutionMode`] with a compatible
/// runtime, connector, [`ChunkSink`](crate::ChunkSink), observer, and
/// [`ChunkEngineProvider`](crate::ChunkEngineProvider) for executing
/// [`ChunkDownload::download_to_sink`](crate::ChunkDownload::download_to_sink) transfers.
///
/// Implemented only for:
/// - [`SendMode`] with `P: Send + Sync + 'static`, `P::Lease: Send + 'static`,
///   and `S: ChunkSink + Send + Sync + 'static`
/// - [`LocalMode`] with `P::Lease: 'static` and `S: ChunkSink` (no `Send`/`Sync` required)
#[cfg(not(target_arch = "wasm32"))]
pub trait ChunkSinkMode<
    R,
    C,
    S,
    O = crate::observer::NoopObserver,
    P = crate::client::HttpEngine<R, C, O, Self>,
>: ExecutionMode + sealed::ChunkSinkModeSealed<R, C, S, O, P>
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, S, O, P> ChunkSinkMode<R, C, S, O, P> for SendMode
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, SendMode> + Send + Sync + 'static,
    P::Lease: Send + 'static,
    S: crate::chunk_download::ChunkSink + Send + Sync + 'static,
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, S, O, P> ChunkSinkMode<R, C, S, O, P> for LocalMode
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone,
    O: crate::observer::Observer,
    P: crate::chunk_download::ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
    S: crate::chunk_download::ChunkSink,
{
}

/// Sealed capability trait pairing an [`ExecutionMode`] with a compatible
/// runtime, connector, and observer for building [`HttpEngine`](crate::HttpEngine),
/// sending [`RequestBuilder`](crate::RequestBuilder) requests, and executing
/// [`ChunkDownload`](crate::ChunkDownload) transfers.
///
/// Implemented only for:
/// - [`SendMode`] with `R: RuntimePoll`, `C: ConnectorSend`, and `O: Observer`
/// - [`LocalMode`] with `R: RuntimeLocal`, `C: ConnectorLocal + Clone`, and `O: Observer`
///
/// Downstream crates cannot implement this trait:
///
/// ```compile_fail,E0277
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
/// struct CustomMode;
/// impl aioduct::EngineMode<(), (), aioduct::NoopObserver> for CustomMode {}
/// ```
#[cfg(not(target_arch = "wasm32"))]
pub trait EngineMode<R, C, O = crate::observer::NoopObserver>:
    ExecutionMode
    + ChunkDownloadMode<R, C, O, crate::client::HttpEngine<R, C, O, Self>>
    + ChunkParallelMode<R, C, O, crate::client::HttpEngine<R, C, O, Self>>
    + sealed::EngineModeSealed<R, C, O>
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O> EngineMode<R, C, O> for SendMode
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend,
    O: crate::observer::Observer,
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O> EngineMode<R, C, O> for LocalMode
where
    R: crate::runtime::RuntimeLocal,
    C: crate::runtime::ConnectorLocal + Clone,
    O: crate::observer::Observer,
{
}

/// Sealed execution mode implemented only for [`SendMode`] and [`LocalMode`].
///
/// Unified carrier types such as [`StreamingBody`](crate::body::StreamingBody),
/// [`RequestBody`](crate::RequestBody), [`Multipart`](crate::Multipart), and
/// [`Part`](crate::Part) default to [`SendMode`], preserving compile-time
/// `Send` guarantees for poll-based runtimes (`tokio`, `smol`) while sharing
/// the same public API with [`LocalMode`] (`compio`).
#[cfg_attr(
    not(target_arch = "wasm32"),
    doc = r#"
On native targets, response and transport carriers such as
[`ResponseBody`](crate::ResponseBody), [`BodyStream`](crate::BodyStream),
[`SseStream`](crate::SseStream), and [`Upgraded`](crate::Upgraded) follow the
same convention.

Downstream crates can write mode-generic helpers while keeping `Send` on
concrete [`SendMode`] instantiations:

```no_run
# use aioduct::{ExecutionMode, Response, ResponseBody, SendMode};
async fn drain_or_upgrade<M: ExecutionMode>(
    resp: Response<ResponseBody<M>>,
    upgrade: bool,
) -> Result<(), aioduct::AioductError> {
    if upgrade {
        let upgraded = resp.upgrade().await?;
        let _raw = upgraded.into_inner();
    } else {
        let mut stream = resp.into_bytes_stream();
        while let Some(_chunk) = stream.next().await.transpose()? {}
    }
    Ok(())
}

fn assert_send<T: Send>(_: T) {}
fn check(resp: Response) {
    assert_send(drain_or_upgrade::<SendMode>(resp, true));
}
```
"#
)]
/// Downstream crates cannot implement this trait:
///
/// ```compile_fail,E0277
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
/// struct CustomMode;
/// impl aioduct::ExecutionMode for CustomMode {}
/// ```
pub trait ExecutionMode:
    sealed::Sealed + Copy + std::fmt::Debug + Default + PartialEq + Eq + std::hash::Hash + 'static
{
}

impl ExecutionMode for SendMode {}
impl ExecutionMode for LocalMode {}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{LocalMode, SendMode};
    use crate::body::{BodyNext, BodyStream, RequestBody, StreamingBody};
    use crate::multipart::{Multipart, Part};
    use crate::response::{Response, ResponseBody};
    use crate::sse::{SseNext, SseStream};
    use crate::upgrade::{RawUpgraded, Upgraded};

    fn assert_send<T: Send>() {}
    #[cfg(any(feature = "tower", feature = "tokio"))]
    fn assert_sync<T: Sync>() {}
    fn assert_unpin<T: Unpin>() {}
    fn assert_debug<T: std::fmt::Debug>() {}
    fn assert_send_val<T: Send>(_: &T) {}

    #[test]
    fn send_mode_carriers_are_send_and_unpin() {
        assert_send::<StreamingBody>();
        assert_send::<StreamingBody<SendMode>>();
        assert_send::<RequestBody>();
        assert_send::<RequestBody<SendMode>>();
        assert_send::<Multipart>();
        assert_send::<Multipart<SendMode>>();
        assert_send::<Part>();
        assert_send::<Part<SendMode>>();
        assert_send::<ResponseBody>();
        assert_send::<ResponseBody<SendMode>>();
        assert_send::<Response>();
        assert_send::<BodyStream>();
        assert_send::<BodyNext<'static>>();
        assert_send::<SseStream>();
        assert_send::<SseNext<'static>>();
        assert_send::<Upgraded>();
        assert_send::<RawUpgraded>();

        assert_unpin::<StreamingBody>();
        assert_unpin::<RequestBody>();
        assert_unpin::<Multipart>();
        assert_unpin::<Part>();
        assert_unpin::<ResponseBody>();
        assert_unpin::<Response>();
        assert_unpin::<BodyStream>();
        assert_unpin::<BodyNext<'static>>();
        assert_unpin::<SseStream>();
        assert_unpin::<SseNext<'static>>();
        assert_unpin::<Upgraded>();
        assert_unpin::<RawUpgraded>();

        assert_debug::<StreamingBody>();
        assert_debug::<RequestBody>();
        assert_debug::<Multipart>();
        assert_debug::<Part>();
        assert_debug::<ResponseBody>();
        assert_debug::<Response>();
        assert_debug::<BodyStream>();
        assert_debug::<BodyNext<'static>>();
        assert_debug::<SseStream>();
        assert_debug::<SseNext<'static>>();
        assert_debug::<Upgraded>();
        assert_debug::<RawUpgraded>();

        let check_upgrade_future = |resp: Response| {
            let fut = resp.upgrade();
            assert_send_val(&fut);
        };
        let _ = check_upgrade_future;
    }

    #[test]
    fn local_mode_carriers_are_unpin() {
        assert_unpin::<StreamingBody<LocalMode>>();
        assert_unpin::<RequestBody<LocalMode>>();
        assert_unpin::<Multipart<LocalMode>>();
        assert_unpin::<Part<LocalMode>>();
        assert_debug::<StreamingBody<LocalMode>>();
        assert_debug::<RequestBody<LocalMode>>();
        assert_debug::<Multipart<LocalMode>>();
        assert_debug::<Part<LocalMode>>();
        assert_unpin::<ResponseBody<LocalMode>>();
        assert_unpin::<Response<ResponseBody<LocalMode>>>();
        assert_unpin::<BodyStream<LocalMode>>();
        assert_unpin::<BodyNext<'static, LocalMode>>();
        assert_unpin::<SseStream<LocalMode>>();
        assert_unpin::<SseNext<'static, LocalMode>>();
        assert_unpin::<Upgraded<LocalMode>>();
        assert_unpin::<RawUpgraded<LocalMode>>();
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn send_mode_engine_and_request_builder_are_send_and_infer_mode() {
        fn build_inferred() -> crate::TokioClient {
            crate::HttpEngine::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap()
        }

        fn new_inferred() -> crate::TokioClient {
            crate::HttpEngine::new()
        }

        assert_send::<crate::TokioClient>();
        assert_sync::<crate::TokioClient>();
        assert_debug::<crate::TokioClient>();
        assert_debug::<
            crate::RequestBuilder<
                'static,
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_debug::<
            crate::OwnedRequestBuilder<
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_debug::<
            crate::ChunkDownload<
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_debug::<
            crate::ForwardBuilder<
                'static,
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
                http_body_util::Empty<bytes::Bytes>,
            >,
        >();
        #[cfg(feature = "tower")]
        assert_debug::<
            crate::ConnectorService<
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        #[cfg(feature = "blocking")]
        {
            assert_debug::<crate::BlockingTokioClient>();
            assert_debug::<
                crate::blocking::BlockingRequestBuilder<
                    crate::TokioClient,
                    crate::runtime::tokio_rt::TokioRuntime,
                >,
            >();
        }
        assert_send::<
            crate::RequestBuilder<
                'static,
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_send::<
            crate::OwnedRequestBuilder<
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_send::<
            crate::ChunkDownload<
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
            >,
        >();
        assert_send::<
            crate::ForwardBuilder<
                'static,
                crate::runtime::tokio_rt::TokioRuntime,
                crate::runtime::tokio_rt::TcpConnector,
                http_body_util::Empty<bytes::Bytes>,
            >,
        >();
        #[cfg(feature = "tower")]
        {
            assert_send::<
                crate::connector::ConnectorService<
                    crate::runtime::tokio_rt::TokioRuntime,
                    crate::runtime::tokio_rt::TcpConnector,
                >,
            >();
            assert_sync::<
                crate::connector::ConnectorService<
                    crate::runtime::tokio_rt::TokioRuntime,
                    crate::runtime::tokio_rt::TcpConnector,
                >,
            >();
        }

        let client = build_inferred();
        let _ = new_inferred();
        let fut = client.get("http://example.com").unwrap().send();
        assert_send_val(&fut);
        let owned_req = crate::HttpClient::get(&client, "http://example.com").unwrap();
        assert!(format!("{owned_req:?}").contains("OwnedRequestBuilder"));
        let owned_fut = crate::RequestBuilderExt::send(owned_req);
        assert_send_val(&owned_fut);
        let resolve_fut = client.resolve_all("127.0.0.1", 80);
        assert_send_val(&resolve_fut);
        let dl_fut = client.chunk_download("http://example.com").download();
        assert_send_val(&dl_fut);
        let mut buf = Vec::new();
        let dl_into_fut = client
            .chunk_download("http://example.com")
            .download_into(&mut buf);
        assert_send_val(&dl_into_fut);
        let dl_chunks_fut = client
            .chunk_download("http://example.com")
            .download_chunks();
        assert_send_val(&dl_chunks_fut);
        struct SendSink;
        impl crate::ChunkSink for SendSink {
            fn write_at(
                &self,
                _offset: u64,
                _data: bytes::Bytes,
            ) -> Result<(), crate::AioductError> {
                Ok(())
            }
        }
        let dl_sink_fut = client
            .chunk_download("http://example.com")
            .download_to_sink(SendSink);
        assert_send_val(&dl_sink_fut);
        let fwd_req = http::Request::new(http_body_util::Empty::<bytes::Bytes>::new());
        let fwd_fut = client.forward(fwd_req).send();
        assert_send_val(&fwd_fut);
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_mode_engine_infers_mode_on_builder_and_new() {
        fn build_inferred() -> crate::CompioClient {
            crate::HttpEngine::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap()
        }

        fn new_inferred() -> crate::CompioClient {
            crate::HttpEngine::new()
        }

        let _client = build_inferred();
        let _ = new_inferred();

        assert_unpin::<crate::ResolvePlanFuture<crate::runtime::CompioRuntime>>();
        assert_unpin::<crate::EndpointPlanStream<crate::runtime::CompioRuntime>>();
        assert_unpin::<crate::ServiceBindingPlanFuture<crate::runtime::CompioRuntime>>();
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_mode_accepts_non_send_bodies_and_hooks_with_observer() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        struct CountingObserver(Arc<AtomicU32>);

        impl crate::Observer for CountingObserver {
            type Context = Arc<str>;
            type Observation = crate::NoopRequestObservation;
            type ConnectionObservation = crate::NoopConnectionObservation;

            fn begin(
                &self,
                _info: crate::RequestInfo<'_>,
                _context: Option<Self::Context>,
            ) -> (crate::Interest, Self::Observation) {
                self.0.fetch_add(1, Ordering::Relaxed);
                (crate::Interest::EMPTY, crate::NoopRequestObservation)
            }

            fn begin_connection(&self) -> (crate::Interest, Self::ConnectionObservation) {
                (crate::Interest::EMPTY, crate::NoopConnectionObservation)
            }
        }

        let obs_hits = Arc::new(AtomicU32::new(0));
        let client = crate::CompioClient::builder()
            .observer(CountingObserver(obs_hits))
            .build()
            .unwrap();
        let _req = client
            .get("http://example.com")
            .unwrap()
            .observation_context(Arc::from("ctx"));

        // Positive counterpart to the `TokioClient::forward(LocalBody)` `compile_fail` doctest,
        // proving `LocalMode` accepts `!Send` bodies and hooks alongside `Observer`.
        struct LocalRcBody(std::rc::Rc<()>);
        impl http_body::Body for LocalRcBody {
            type Data = bytes::Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>>
            {
                let _ = &self.0;
                std::task::Poll::Ready(None)
            }
        }

        let hook_hits = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let hook_rc1 = hook_hits.clone();
        let hook_rc2 = hook_hits;
        let _fwd_fut = client
            .forward(http::Request::new(LocalRcBody(std::rc::Rc::new(()))))
            .upstream("http://127.0.0.1:1")
            .observation_context(Arc::from("fwd-ctx"))
            .on_request(move |_parts| {
                hook_rc1.set(hook_rc1.get() + 1);
            })
            .on_response(
                move |_resp: &mut crate::Response<crate::ResponseBody<LocalMode>>| {
                    hook_rc2.set(hook_rc2.get() + 1);
                },
            )
            .send();

        let _dl_fut = client.chunk_download("http://example.com").download();
        let mut buf = Vec::new();
        let _dl_into_fut = client
            .chunk_download("http://example.com")
            .download_into(&mut buf);
        let _dl_chunks_fut = client
            .chunk_download("http://example.com")
            .download_chunks();

        // Positive counterpart to the `TokioClient::download_to_sink(LocalSink)` `compile_fail`
        // doctest, proving `LocalMode` accepts a `!Send + !Sync` `ChunkSink`.
        struct LocalVecSink(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);
        impl crate::ChunkSink for LocalVecSink {
            fn write_at(
                &self,
                _offset: u64,
                data: bytes::Bytes,
            ) -> Result<(), crate::AioductError> {
                self.0.borrow_mut().extend_from_slice(&data);
                Ok(())
            }
        }
        let local_sink = LocalVecSink(std::rc::Rc::new(std::cell::RefCell::new(Vec::new())));
        let _dl_sink_fut = client
            .chunk_download("http://example.com")
            .download_to_sink(local_sink);
    }

    #[cfg(all(feature = "compio", feature = "tower"))]
    #[test]
    fn local_mode_builder_accepts_non_send_tower_layer() {
        use std::cell::Cell;
        use std::rc::Rc;
        use std::task::{Context, Poll};

        use crate::connector::{ConnectInfo, ConnectorService};
        use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

        struct LocalCountLayer(Rc<Cell<usize>>);

        #[derive(Clone)]
        struct LocalCountService {
            inner: ConnectorService<CompioRuntime, TcpConnector, LocalMode>,
            calls: Rc<Cell<usize>>,
        }

        impl tower_layer::Layer<ConnectorService<CompioRuntime, TcpConnector, LocalMode>>
            for LocalCountLayer
        {
            type Service = LocalCountService;

            fn layer(
                &self,
                inner: ConnectorService<CompioRuntime, TcpConnector, LocalMode>,
            ) -> Self::Service {
                LocalCountService {
                    inner,
                    calls: self.0.clone(),
                }
            }
        }

        impl tower_service::Service<ConnectInfo> for LocalCountService {
            type Response = <TcpConnector as crate::ConnectorLocal>::Stream;
            type Error = std::io::Error;
            type Future = <ConnectorService<CompioRuntime, TcpConnector, LocalMode> as tower_service::Service<ConnectInfo>>::Future;

            fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                tower_service::Service::poll_ready(&mut self.inner, cx)
            }

            fn call(&mut self, req: ConnectInfo) -> Self::Future {
                self.calls.set(self.calls.get() + 1);
                tower_service::Service::call(&mut self.inner, req)
            }
        }

        let calls = Rc::new(Cell::new(0));
        let _client = crate::CompioClient::builder()
            .connector_layer(LocalCountLayer(calls))
            .build()
            .unwrap();
    }

    #[test]
    fn send_mode_builder_is_send_and_exposes_send_only_setters_without_runtime_bounds() {
        assert_send::<crate::HttpEngineBuilder<(), (), crate::NoopObserver, SendMode>>();
        assert_send::<crate::ChunkDownload<(), (), crate::NoopObserver, SendMode>>();
        assert_send::<crate::ForwardBuilder<'static, (), (), (), crate::NoopObserver, SendMode>>();
        #[cfg(feature = "tower")]
        {
            fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
            assert_send::<crate::connector::ConnectorService<(), (), SendMode>>();
            assert_sync::<crate::connector::ConnectorService<(), (), SendMode>>();
            assert_unwind_safe::<crate::connector::ConnectorService<(), (), SendMode>>();
            assert_unwind_safe::<crate::connector::ConnectorService<(), (), LocalMode>>();
        }

        // Generic `EngineMode<R, C, O>` callers can run chunk downloads (including
        // `download_chunks`) without repeating an explicit `O: Observer` bound, and
        // `ChunkSinkMode<R, C, S>` works without spelling defaulted `O`/`P` arguments.
        #[allow(dead_code)]
        async fn generic_download<R, C: Clone, O, M: crate::EngineMode<R, C, O>>(
            client: &crate::HttpEngine<R, C, O, M>,
            buf: &mut Vec<u8>,
        ) -> Result<u64, crate::AioductError> {
            let _ = client
                .chunk_download("http://example.com")
                .download()
                .await?;
            let _ = client
                .chunk_download("http://example.com")
                .download_chunks()
                .await?;
            client
                .chunk_download("http://example.com")
                .download_into(buf)
                .await
        }

        #[allow(dead_code)]
        async fn generic_sink_download<R, C: Clone, S, M: crate::ChunkSinkMode<R, C, S>>(
            client: &crate::HttpEngine<R, C, crate::NoopObserver, M>,
            sink: S,
        ) -> Result<u64, crate::AioductError> {
            client
                .chunk_download("http://example.com")
                .download_to_sink(sink)
                .await
        }

        // Positive counterpart to the `LocalMode` `compile_fail,E0599` doctests,
        // ensuring those tests prove mode rejection rather than missing `R`/`C` bounds.
        let check = |b: crate::HttpEngineBuilder<(), (), crate::NoopObserver, SendMode>| {
            let b = b.connection_coalescing(true);
            #[cfg(unix)]
            let b = b.unix_socket("/tmp/test.sock");
            #[cfg(all(feature = "http3", feature = "rustls"))]
            let b = {
                let b = b
                    .h3_zero_rtt(false)
                    .http3_config(crate::Http3Config::default());
                let _ = b.http3(true);
                let _ =
                    |b: crate::HttpEngineBuilder<(), (), crate::NoopObserver, SendMode>,
                     factory: std::sync::Arc<dyn crate::H3UdpSocketFactory>| {
                        b.h3_udp_socket_factory(factory)
                    };
                crate::HttpEngineBuilder::<(), (), crate::NoopObserver, SendMode>::new(())
                    .alt_svc_h3(true)
            };
            #[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
            let _ = || {
                let _ = crate::TokioClient::with_http3();
                let _ = crate::TokioClient::with_alt_svc_h3();
                let _ = crate::TokioClient::with_http3_connector(
                    crate::runtime::tokio_rt::TcpConnector,
                );
                let _ = crate::TokioClient::with_alt_svc_h3_connector(
                    crate::runtime::tokio_rt::TcpConnector,
                );
            };
            let _ = b;
        };
        let _ = check;
    }
}
