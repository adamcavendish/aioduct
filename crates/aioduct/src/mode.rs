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
    use crate::observer::{ChannelDetachReason, ChannelIoOperation, SseStatisticsSnapshot};

    #[cfg(not(target_arch = "wasm32"))]
    pub trait BodyOwner: Unpin + 'static {
        fn fail(&self, error: &AioductError);
        fn finish_complete(&self);
        fn finish_handoff(&self);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait SseSink: Unpin + 'static {
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            None
        }

        fn observes_body(&self) -> bool {
            false
        }

        fn body_complete(&mut self) {}
        fn body_error(&mut self, _error: &AioductError) {}
        fn error(&mut self, _error: &AioductError) {}
        fn end(&mut self) {}
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub trait ChannelSink: Unpin + 'static {
        fn is_active(&self) -> bool;
        fn read(&mut self, available: usize, delivered: usize);
        fn written(&mut self, accepted: usize);
        fn shutdown(&mut self);
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T>;
        fn detach(&mut self, reason: ChannelDetachReason);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct SendBodyOwner(pub(crate) crate::body::SendObservationHandle);

    #[cfg(not(target_arch = "wasm32"))]
    impl BodyOwner for SendBodyOwner {
        #[inline]
        fn fail(&self, error: &AioductError) {
            self.0.fail(error);
        }

        #[inline]
        fn finish_complete(&self) {
            self.0.finish(crate::body::BodyEnd::Complete);
        }

        #[inline]
        fn finish_handoff(&self) {
            self.0.handoff();
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    pub struct LocalBodyOwner(pub(crate) crate::body::LocalObservationHandle);

    #[cfg(not(target_arch = "wasm32"))]
    impl BodyOwner for LocalBodyOwner {
        #[inline]
        fn fail(&self, error: &AioductError) {
            self.0.fail(error);
        }

        #[inline]
        fn finish_complete(&self) {
            self.0.finish(crate::body::BodyEnd::Complete);
        }

        #[inline]
        fn finish_handoff(&self) {
            self.0.handoff();
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    #[derive(Default)]
    pub struct SendSseSlot(pub(crate) Option<Box<crate::sse::SendSseContinuation>>);

    #[cfg(not(target_arch = "wasm32"))]
    impl SseSink for SendSseSlot {
        #[inline]
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            SseSink::statistics(&mut self.0)
        }

        #[inline]
        fn observes_body(&self) -> bool {
            SseSink::observes_body(&self.0)
        }

        #[inline]
        fn body_complete(&mut self) {
            SseSink::body_complete(&mut self.0);
        }

        #[inline]
        fn body_error(&mut self, error: &AioductError) {
            SseSink::body_error(&mut self.0, error);
        }

        #[inline]
        fn error(&mut self, error: &AioductError) {
            SseSink::error(&mut self.0, error);
        }

        #[inline]
        fn end(&mut self) {
            SseSink::end(&mut self.0);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    #[derive(Default)]
    pub struct LocalSseSlot(pub(crate) Option<Box<crate::sse::LocalSseContinuation>>);

    #[cfg(not(target_arch = "wasm32"))]
    impl SseSink for LocalSseSlot {
        #[inline]
        fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
            SseSink::statistics(&mut self.0)
        }

        #[inline]
        fn observes_body(&self) -> bool {
            SseSink::observes_body(&self.0)
        }

        #[inline]
        fn body_complete(&mut self) {
            SseSink::body_complete(&mut self.0);
        }

        #[inline]
        fn body_error(&mut self, error: &AioductError) {
            SseSink::body_error(&mut self.0, error);
        }

        #[inline]
        fn error(&mut self, error: &AioductError) {
            SseSink::error(&mut self.0, error);
        }

        #[inline]
        fn end(&mut self) {
            SseSink::end(&mut self.0);
        }
    }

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
    #[derive(Default)]
    pub struct SendChannelSlot(pub(crate) Option<Box<crate::upgrade::SendChannel>>);

    #[cfg(not(target_arch = "wasm32"))]
    impl ChannelSink for SendChannelSlot {
        #[inline]
        fn is_active(&self) -> bool {
            self.0.is_some()
        }

        #[inline]
        fn read(&mut self, available: usize, delivered: usize) {
            if let Some(channel) = &mut self.0 {
                channel.read(available, delivered);
            }
        }

        #[inline]
        fn written(&mut self, accepted: usize) {
            if let Some(channel) = &mut self.0 {
                channel.written(accepted);
            }
        }

        #[inline]
        fn shutdown(&mut self) {
            if let Some(channel) = &mut self.0 {
                channel.shutdown();
            }
        }

        #[inline]
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T> {
            crate::upgrade::channel_io_error(&self.0, operation, error)
        }

        #[inline]
        fn detach(&mut self, reason: ChannelDetachReason) {
            if let Some(channel) = &mut self.0 {
                channel.detach(reason);
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[repr(transparent)]
    #[derive(Default)]
    pub struct LocalChannelSlot(pub(crate) Option<Box<crate::upgrade::LocalChannel>>);

    #[cfg(not(target_arch = "wasm32"))]
    impl ChannelSink for LocalChannelSlot {
        #[inline]
        fn is_active(&self) -> bool {
            self.0.is_some()
        }

        #[inline]
        fn read(&mut self, available: usize, delivered: usize) {
            if let Some(channel) = &mut self.0 {
                channel.read(available, delivered);
            }
        }

        #[inline]
        fn written(&mut self, accepted: usize) {
            if let Some(channel) = &mut self.0 {
                channel.written(accepted);
            }
        }

        #[inline]
        fn shutdown(&mut self) {
            if let Some(channel) = &mut self.0 {
                channel.shutdown();
            }
        }

        #[inline]
        fn io_error<T>(
            &self,
            operation: ChannelIoOperation,
            error: std::io::Error,
        ) -> std::io::Result<T> {
            crate::upgrade::channel_io_error(&self.0, operation, error)
        }

        #[inline]
        fn detach(&mut self, reason: ChannelDetachReason) {
            if let Some(channel) = &mut self.0 {
                channel.detach(reason);
            }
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

    #[allow(async_fn_in_trait)]
    pub trait Sealed: Copy + 'static {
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
        type H1Returns: Clone + Default;
        #[cfg(not(target_arch = "wasm32"))]
        type ObserverHandle<O>: Clone;
        #[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
        type TowerConnectorSlot: Clone;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardRequestHook;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardResponseHook;

        #[cfg(not(target_arch = "wasm32"))]
        type BodyOwner: BodyOwner;
        #[cfg(not(target_arch = "wasm32"))]
        type SseContinuation: SseSink + Default;
        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo: hyper::rt::Read + hyper::rt::Write + Unpin + 'static;
        #[cfg(not(target_arch = "wasm32"))]
        type Channel: ChannelSink + Default;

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
        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation;

        #[cfg(not(target_arch = "wasm32"))]
        async fn upgrade_response(
            response: http::Response<crate::response::ResponseBody<Self>>,
            pending: Option<PendingUpgradeToken>,
        ) -> Result<crate::upgrade::Upgraded<Self>, AioductError>
        where
            Self: super::ExecutionMode;
    }

    impl Sealed for super::SendMode {
        type BoxBody = crate::body::BoxBodySend;
        #[cfg(not(target_arch = "wasm32"))]
        type ResolveFuture = crate::runtime::SendResolveFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type DiscoveryAnswers = crate::runtime::EndpointAnswers;
        #[cfg(not(target_arch = "wasm32"))]
        type H1Returns = crate::client::SendH1Returns;
        #[cfg(not(target_arch = "wasm32"))]
        type ObserverHandle<O> = std::sync::Arc<O>;
        #[cfg(all(feature = "tower", not(target_arch = "wasm32")))]
        type TowerConnectorSlot = crate::connector::TowerConnectorSendSlot;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardRequestHook = Box<dyn FnOnce(&mut http::request::Parts) + Send>;
        #[cfg(not(target_arch = "wasm32"))]
        type ForwardResponseHook = Box<dyn FnOnce(&mut crate::response::Response) + Send>;

        #[cfg(not(target_arch = "wasm32"))]
        type BodyOwner = SendBodyOwner;
        #[cfg(not(target_arch = "wasm32"))]
        type SseContinuation = SendSseSlot;
        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo = SendUpgradeIo;
        #[cfg(not(target_arch = "wasm32"))]
        type Channel = SendChannelSlot;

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
        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation {
            SendSseSlot(crate::sse::SendSseContinuation::from_owner(owner.0))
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
        type BoxBody = crate::body::BoxBodyLocal;
        #[cfg(not(target_arch = "wasm32"))]
        type ResolveFuture = crate::runtime::LocalResolveFuture;
        #[cfg(not(target_arch = "wasm32"))]
        type DiscoveryAnswers = crate::runtime::LocalEndpointAnswers;
        #[cfg(not(target_arch = "wasm32"))]
        type H1Returns = crate::client::LocalH1Returns;
        #[cfg(not(target_arch = "wasm32"))]
        type ObserverHandle<O> = std::rc::Rc<O>;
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
        type BodyOwner = LocalBodyOwner;
        #[cfg(not(target_arch = "wasm32"))]
        type SseContinuation = LocalSseSlot;
        #[cfg(not(target_arch = "wasm32"))]
        type UpgradedIo = LocalUpgradeIo;
        #[cfg(not(target_arch = "wasm32"))]
        type Channel = LocalChannelSlot;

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
        fn sse_continuation_from_owner(owner: Self::BodyOwner) -> Self::SseContinuation {
            LocalSseSlot(crate::sse::LocalSseContinuation::from_owner(owner.0))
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

        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>>;

        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        >;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<R, C, O> EngineModeSealed<R, C, O> for super::SendMode
    where
        R: crate::runtime::RuntimePoll,
        C: crate::runtime::ConnectorSend,
        O: crate::observer::Observer + Send + Sync,
        O::Context: Send,
        O::Observation: Send + Sync,
        O::ConnectionObservation: Send + Sync,
    {
        #[inline]
        fn build_engine(
            builder: crate::client::HttpEngineBuilder<R, C, O, Self>,
        ) -> Result<crate::client::HttpEngine<R, C, O, Self>, AioductError> {
            builder.build_send_inner()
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
            request.send_send_inner()
        }

        #[inline]
        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_into_send_inner(out)
        }

        #[inline]
        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        > {
            download.download_send_inner()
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
            builder.build_local_inner()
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
            request.send_local_inner()
        }

        #[inline]
        fn chunk_download_into(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
            out: &mut Vec<u8>,
        ) -> impl std::future::Future<Output = Result<u64, AioductError>> {
            download.download_into_local_inner(out)
        }

        #[inline]
        fn chunk_download(
            download: crate::chunk_download::ChunkDownload<R, C, O, Self>,
        ) -> impl std::future::Future<
            Output = Result<crate::chunk_download::ChunkDownloadResult, AioductError>,
        > {
            download.download_local_inner()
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
    pub trait RuntimeSleepMode<S>: Sealed {
        fn dispatch_resolve<R, D>(dispatch: D) -> Self::ResolveFuture
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeResolveDispatch<R>;

        fn dispatch_discovery<R, D>(dispatch: D) -> Self::DiscoveryAnswers
        where
            R: crate::runtime::RuntimeCompletion<Mode = Self, Sleep = S>,
            D: RuntimeDiscoveryDispatch<R>;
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
/// runtime, connector, and observer for building [`HttpEngine`](crate::HttpEngine),
/// sending [`RequestBuilder`](crate::RequestBuilder) requests, and executing
/// [`ChunkDownload`](crate::ChunkDownload) transfers.
///
/// Implemented only for:
/// - [`SendMode`] with `R: RuntimePoll`, `C: ConnectorSend`, and `Send + Sync` observers
/// - [`LocalMode`] with `R: RuntimeLocal`, `C: ConnectorLocal + Clone`, and any `Observer`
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
    ExecutionMode + sealed::EngineModeSealed<R, C, O>
{
}

#[cfg(not(target_arch = "wasm32"))]
impl<R, C, O> EngineMode<R, C, O> for SendMode
where
    R: crate::runtime::RuntimePoll,
    C: crate::runtime::ConnectorSend,
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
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
    }

    #[cfg(feature = "compio")]
    #[test]
    fn local_mode_accepts_non_send_observer() {
        struct LocalRcObserver(std::rc::Rc<std::cell::Cell<u32>>);

        impl crate::Observer for LocalRcObserver {
            type Context = std::rc::Rc<str>;
            type Observation = crate::NoopRequestObservation;
            type ConnectionObservation = crate::NoopConnectionObservation;

            fn begin(
                &self,
                _info: crate::RequestInfo<'_>,
                _context: Option<Self::Context>,
            ) -> (crate::Interest, Self::Observation) {
                self.0.set(self.0.get() + 1);
                (crate::Interest::EMPTY, crate::NoopRequestObservation)
            }

            fn begin_connection(&self) -> (crate::Interest, Self::ConnectionObservation) {
                (crate::Interest::EMPTY, crate::NoopConnectionObservation)
            }
        }

        let hits = std::rc::Rc::new(std::cell::Cell::new(0));
        let client = crate::CompioClient::builder()
            .observer(LocalRcObserver(hits.clone()))
            .build()
            .unwrap();
        let _req = client
            .get("http://example.com")
            .unwrap()
            .observation_context(std::rc::Rc::from("ctx"));

        // Positive counterpart to the `TokioClient::forward(LocalBody)` `compile_fail` doctest,
        // proving `LocalMode` accepts `!Send` bodies, hooks, and observers together.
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

        let hook_rc1 = hits.clone();
        let hook_rc2 = hits;
        let _fwd_fut = client
            .forward(http::Request::new(LocalRcBody(std::rc::Rc::new(()))))
            .upstream("http://127.0.0.1:1")
            .observation_context(std::rc::Rc::from("fwd-ctx"))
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
            assert_send::<crate::connector::ConnectorService<(), (), SendMode>>();
            assert_sync::<crate::connector::ConnectorService<(), (), SendMode>>();
        }

        // Generic `EngineMode<R, C, O>` callers can run chunk downloads without
        // repeating an explicit `O: Observer` bound.
        #[allow(dead_code)]
        async fn generic_download<R, C: Clone, O, M: crate::EngineMode<R, C, O>>(
            client: &crate::HttpEngine<R, C, O, M>,
            buf: &mut Vec<u8>,
        ) -> Result<u64, crate::AioductError> {
            let _ = client
                .chunk_download("http://example.com")
                .download()
                .await?;
            client
                .chunk_download("http://example.com")
                .download_into(buf)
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
