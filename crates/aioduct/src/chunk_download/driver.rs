use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{IF_RANGE, RANGE};
use http_body::{Body, Frame, SizeHint};

use crate::client::HttpEngine;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::Observer;
use crate::request::RequestBuilder;
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::engine::{DownloadTransport, GetOptions, run_download_into};
use super::parallel::{
    run_download_chunks_local, run_download_chunks_send, run_download_to_sink_local,
    run_download_to_sink_send,
};
use super::{
    ChunkDownload, ChunkDownloadResult, ChunkEngineProvider, ChunkSink, ChunkedDownloadResult,
};

type EngineTypeMarker<R, C, O> = PhantomData<fn() -> (R, C, O)>;

struct ProviderPolicy {
    accept_encoding: AcceptEncoding,
    default_retry: Option<RetryConfig>,
}

#[derive(Default)]
struct PolicyCache(OnceLock<ProviderPolicy>);

impl PolicyCache {
    fn record_from_engine<R, C, O, M: ExecutionMode>(&self, engine: &HttpEngine<R, C, O, M>) {
        let _ = self.0.get_or_init(|| ProviderPolicy {
            accept_encoding: engine.core.accept_encoding.clone(),
            default_retry: engine.core.retry.clone(),
        });
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.0
            .get()
            .map_or_else(AcceptEncoding::default, |p| p.accept_encoding.clone())
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        self.0.get().and_then(|p| p.default_retry.as_ref())
    }
}

pin_project_lite::pin_project! {
    /// Response body wrapper that retains a checked-out [`ChunkEngineProvider::Lease`]
    /// until the body reaches end-of-stream, encounters an error, or is dropped.
    pub(super) struct LeasedBody<B, L> {
        #[pin]
        body: B,
        lease: Option<L>,
    }
}

impl<B, L> LeasedBody<B, L> {
    fn new(body: B, lease: L) -> Self {
        Self {
            body,
            lease: Some(lease),
        }
    }
}

impl<B, L> Body for LeasedBody<B, L>
where
    B: Body,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let poll = this.body.poll_frame(cx);
        if matches!(poll, Poll::Ready(None | Some(Err(_)))) {
            *this.lease = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

fn build_head_request<'a, R, C, O: Observer, M: ExecutionMode>(
    client: &'a HttpEngine<R, C, O, M>,
    url: &str,
    retry: Option<&RetryConfig>,
) -> Result<RequestBuilder<'a, R, C, O, M>, AioductError> {
    //= references/rfc/rfc9110.txt#section-14.1.2
    //# If the representation data has a content coding applied, each byte
    //# range is calculated with respect to the encoded sequence of bytes,
    //# not the sequence of underlying bytes that would be obtained after
    //# decoding.
    // Omit automatic Accept-Encoding on HEAD so it negotiates the same
    // representation as ranged GETs (RFC 9110 §14.1.2).
    let mut req = client.head(url)?.no_decompression().bypass_cache();
    if let Some(cfg) = retry {
        req = req.retry(cfg.clone());
    }
    Ok(req)
}

fn build_get_request<'a, R, C, O: Observer, M: ExecutionMode>(
    client: &'a HttpEngine<R, C, O, M>,
    url: &str,
    opts: GetOptions,
    retry: Option<&RetryConfig>,
) -> Result<RequestBuilder<'a, R, C, O, M>, AioductError> {
    let mut req = client.get(url)?.bypass_cache();
    if opts.no_decompression {
        req = req.no_decompression();
    }
    if let Some(limit) = opts.max_bytes {
        req = req.max_download_bytes(limit);
    }
    //= references/rfc/rfc9110.txt#section-13.1.5
    //# A client MUST NOT generate an If-Range header field in a request that
    //# does not contain a Range header field.
    if let Some(range_val) = opts.range {
        req = req.header(RANGE, range_val);
        if let Some(if_range_val) = opts.if_range {
            req = req.header(IF_RANGE, if_range_val);
        }
    }
    if let Some(cfg) = retry {
        req = req.retry(cfg.clone());
    }
    Ok(req)
}

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

type SendRequestFut<'a, L> = Pin<
    Box<
        dyn Future<Output = Result<Response<LeasedBody<ResponseBody, L>>, AioductError>>
            + Send
            + 'a,
    >,
>;

struct SendTransport<R: RuntimePoll, C: ConnectorSend, O, P> {
    provider: P,
    policy: PolicyCache,
    _marker: EngineTypeMarker<R, C, O>,
}

impl<R, C, O, P> SendTransport<R, C, O, P>
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync,
{
    fn new(provider: P) -> Self {
        Self {
            provider,
            policy: PolicyCache::default(),
            _marker: PhantomData,
        }
    }

    fn checkout(&self) -> Result<P::Lease, AioductError> {
        let lease = self.provider.checkout()?;
        self.policy.record_from_engine(&lease);
        Ok(lease)
    }
}

impl<R, C, O, P> DownloadTransport for SendTransport<R, C, O, P>
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync,
    P::Lease: Send + 'static,
{
    type Body = LeasedBody<ResponseBody, P::Lease>;
    type Sleep = crate::runtime::time::DeadlineSleep<R>;
    type RequestFut<'a>
        = SendRequestFut<'a, P::Lease>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            let lease = self.checkout()?;
            let resp = build_head_request(&*lease, url, retry)?.send().await?;
            Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
        })
    }

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            let lease = self.checkout()?;
            let resp = build_get_request(&*lease, url, opts, retry)?
                .send_inner(Some(attempt))
                .await?;
            Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
        })
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        crate::runtime::time::DeadlineSleep::after(duration)
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.policy.accept_encoding()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        self.policy.default_retry()
    }
}

impl<R, C, O, P> ChunkDownload<R, C, O, SendMode, P>
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync,
    P::Lease: Send + 'static,
{
    #[inline(never)]
    pub(crate) fn download_into_send_inner(
        self,
        out: &mut Vec<u8>,
    ) -> impl Future<Output = Result<u64, AioductError>> {
        Box::pin(async move {
            let transport = SendTransport::new(self.provider);
            run_download_into(&transport, &self.url, &self.config, out).await
        })
    }

    #[inline(never)]
    pub(crate) fn download_send_inner(
        self,
    ) -> impl Future<Output = Result<ChunkDownloadResult, AioductError>> {
        Box::pin(async move {
            let mut buf = Vec::new();
            let total_size = self.download_into_send_inner(&mut buf).await?;
            Ok(ChunkDownloadResult {
                total_size,
                data: Bytes::from(buf),
            })
        })
    }
}

impl<R, C, O, P> ChunkDownload<R, C, O, SendMode, P>
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync + 'static,
    P::Lease: Send + 'static,
{
    #[inline(never)]
    pub(crate) fn download_chunks_send_inner(
        self,
    ) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> + Send {
        Box::pin(async move {
            let transport = Arc::new(SendTransport::new(self.provider));
            run_download_chunks_send::<R, _>(transport, self.url, self.config).await
        })
    }

    #[inline(never)]
    pub(crate) fn download_to_sink_send_inner<S>(
        self,
        sink: S,
    ) -> impl Future<Output = Result<u64, AioductError>> + Send
    where
        S: ChunkSink + Send + Sync + 'static,
    {
        Box::pin(async move {
            let transport = Arc::new(SendTransport::new(self.provider));
            run_download_to_sink_send::<R, _, _>(transport, self.url, self.config, sink).await
        })
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

type LocalRequestFut<'a, L> = Pin<
    Box<
        dyn Future<Output = Result<Response<LeasedBody<ResponseBody<LocalMode>, L>>, AioductError>>
            + 'a,
    >,
>;

struct LocalTransport<R: RuntimeLocal, C: ConnectorLocal + Clone, O, P> {
    provider: P,
    policy: PolicyCache,
    _marker: EngineTypeMarker<R, C, O>,
}

impl<R, C, O, P> LocalTransport<R, C, O, P>
where
    R: RuntimeLocal,
    C: ConnectorLocal + Clone,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, LocalMode>,
{
    fn new(provider: P) -> Self {
        Self {
            provider,
            policy: PolicyCache::default(),
            _marker: PhantomData,
        }
    }

    fn checkout(&self) -> Result<P::Lease, AioductError> {
        let lease = self.provider.checkout()?;
        self.policy.record_from_engine(&lease);
        Ok(lease)
    }
}

impl<R, C, O, P> DownloadTransport for LocalTransport<R, C, O, P>
where
    R: RuntimeLocal,
    C: ConnectorLocal + Clone,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
{
    type Body = LeasedBody<ResponseBody<LocalMode>, P::Lease>;
    type Sleep = crate::runtime::time::DeadlineSleep<R>;
    type RequestFut<'a>
        = LocalRequestFut<'a, P::Lease>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            let lease = self.checkout()?;
            let resp = build_head_request(&*lease, url, retry)?.send().await?;
            Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
        })
    }

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            let lease = self.checkout()?;
            let resp = build_get_request(&*lease, url, opts, retry)?
                .send_inner(Some(attempt))
                .await?;
            Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
        })
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        crate::runtime::time::DeadlineSleep::after(duration)
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.policy.accept_encoding()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        self.policy.default_retry()
    }
}

impl<R, C, O, P> ChunkDownload<R, C, O, LocalMode, P>
where
    R: RuntimeLocal,
    C: ConnectorLocal + Clone,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
{
    #[inline(never)]
    pub(crate) fn download_into_local_inner(
        self,
        out: &mut Vec<u8>,
    ) -> impl Future<Output = Result<u64, AioductError>> {
        Box::pin(async move {
            let transport = LocalTransport::new(self.provider);
            run_download_into(&transport, &self.url, &self.config, out).await
        })
    }

    #[inline(never)]
    pub(crate) fn download_local_inner(
        self,
    ) -> impl Future<Output = Result<ChunkDownloadResult, AioductError>> {
        Box::pin(async move {
            let mut buf = Vec::new();
            let total_size = self.download_into_local_inner(&mut buf).await?;
            Ok(ChunkDownloadResult {
                total_size,
                data: Bytes::from(buf),
            })
        })
    }

    #[inline(never)]
    pub(crate) fn download_chunks_local_inner(
        self,
    ) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> {
        Box::pin(async move {
            let transport = LocalTransport::new(self.provider);
            run_download_chunks_local(&transport, &self.url, &self.config).await
        })
    }

    #[inline(never)]
    pub(crate) fn download_to_sink_local_inner<S>(
        self,
        sink: S,
    ) -> impl Future<Output = Result<u64, AioductError>>
    where
        S: ChunkSink,
    {
        Box::pin(async move {
            let transport = LocalTransport::new(self.provider);
            run_download_to_sink_local(&transport, &self.url, &self.config, sink).await
        })
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests_send {
    use std::mem::size_of_val;
    use std::ops::Deref;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use http_body_util::Full;

    use crate::client::HttpEngineSend;
    use crate::observer::NoopObserver;
    use crate::runtime::TokioRuntime;
    use crate::runtime::tokio_rt::TcpConnector;

    use super::super::{PartSizing, Probe, Validator};
    use super::*;

    #[test]
    fn builder_setters_update_config() {
        let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client
            .chunk_download("http://example.com/file")
            .probe(Probe::Get)
            .chunk_bytes(16 << 20)
            .concurrency(3)
            .max_bytes(300 << 20)
            .if_range(Validator::StrongEtag)
            .retry(RetryConfig::default().max_retries(2))
            .no_decompression();

        assert_eq!(dl.config.probe, Probe::Get);
        assert_eq!(dl.config.sizing, PartSizing::ChunkBytes(16 << 20));
        assert_eq!(dl.config.concurrency, Some(3));
        assert_eq!(dl.config.max_bytes, Some(300 << 20));
        assert_eq!(dl.config.validator, Validator::StrongEtag);
        assert_eq!(dl.config.retry.as_ref().map(|r| r.max_retries), Some(2));
        assert!(dl.config.no_decompression);

        let switched = dl.chunks(8);
        assert_eq!(switched.config.sizing, PartSizing::Chunks(8));
    }

    #[test]
    fn debug_format_includes_url_and_options() {
        let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client
            .chunk_download("http://example.com/large.bin")
            .probe(Probe::Get);
        let dbg = format!("{dl:?}");
        assert!(dbg.contains("ChunkDownload"));
        assert!(dbg.contains("large.bin"));
        assert!(dbg.contains("Get"));
    }

    #[test]
    fn chunk_download_result_debug() {
        let result = ChunkDownloadResult {
            total_size: 42,
            data: Bytes::from("hello"),
        };
        let dbg = format!("{result:?}");
        assert!(dbg.contains("42"));
    }

    #[test]
    fn download_and_download_into_futures_are_send_even_for_generic_runtime() {
        struct NoopSink;
        impl ChunkSink for NoopSink {
            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                Ok(())
            }
        }

        fn assert_send<T: Send>(_: T) {}
        fn assert_generic_send<R: RuntimePoll, C: ConnectorSend, O: Observer>(
            client: HttpEngineSend<R, C, O>,
            buf: &mut Vec<u8>,
        ) {
            let dl_fut = client.chunk_download("http://example.com/file").download();
            assert!(
                size_of_val(&dl_fut) <= 64,
                "download future must stay boxed and compact on caller stacks: {} bytes",
                size_of_val(&dl_fut)
            );
            assert_send(dl_fut);
            let dl_into_fut = client
                .chunk_download("http://example.com/file")
                .download_into(buf);
            assert!(
                size_of_val(&dl_into_fut) <= 64,
                "download_into future must stay boxed and compact on caller stacks: {} bytes",
                size_of_val(&dl_into_fut)
            );
            assert_send(dl_into_fut);
            let chunks_fut = client
                .chunk_download("http://example.com/file")
                .download_chunks();
            assert!(
                size_of_val(&chunks_fut) <= 64,
                "download_chunks future must stay boxed and compact on caller stacks: {} bytes",
                size_of_val(&chunks_fut)
            );
            assert_send(chunks_fut);
            let sink_fut = client
                .chunk_download("http://example.com/file")
                .download_to_sink(NoopSink);
            assert!(
                size_of_val(&sink_fut) <= 64,
                "download_to_sink future must stay boxed and compact on caller stacks: {} bytes",
                size_of_val(&sink_fut)
            );
            assert_send(sink_fut);
            let fwd_req = http::Request::new(http_body_util::Empty::<Bytes>::new());
            assert_send(client.forward(fwd_req).send());
        }

        let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let mut buf = Vec::new();
        assert_generic_send(client, &mut buf);
    }

    #[test]
    fn custom_provider_download_futures_are_send_and_leased_body_releases_on_end_and_drop() {
        struct LeaseGuard {
            engine: HttpEngineSend<TokioRuntime, TcpConnector>,
            active: Arc<AtomicUsize>,
        }

        impl Deref for LeaseGuard {
            type Target = HttpEngineSend<TokioRuntime, TcpConnector>;

            fn deref(&self) -> &Self::Target {
                &self.engine
            }
        }

        impl Drop for LeaseGuard {
            fn drop(&mut self) {
                self.active.fetch_sub(1, Ordering::Relaxed);
            }
        }

        struct CountingProvider {
            engine: HttpEngineSend<TokioRuntime, TcpConnector>,
            active: Arc<AtomicUsize>,
        }

        impl ChunkEngineProvider<TokioRuntime, TcpConnector, NoopObserver, SendMode> for CountingProvider {
            type Lease = LeaseGuard;

            fn checkout(&self) -> Result<Self::Lease, AioductError> {
                self.active.fetch_add(1, Ordering::Relaxed);
                Ok(LeaseGuard {
                    engine: self.engine.clone(),
                    active: Arc::clone(&self.active),
                })
            }
        }

        fn assert_send<T: Send>(_: T) {}

        let active = Arc::new(AtomicUsize::new(0));
        let provider = CountingProvider {
            engine: HttpEngineSend::<TokioRuntime, TcpConnector>::new(),
            active: Arc::clone(&active),
        };
        let mut buf = Vec::new();
        assert_send(ChunkDownload::from_provider(provider, "http://example.com/file").download());
        let provider2 = CountingProvider {
            engine: HttpEngineSend::<TokioRuntime, TcpConnector>::new(),
            active: Arc::clone(&active),
        };
        assert_send(
            ChunkDownload::from_provider(provider2, "http://example.com/file")
                .download_into(&mut buf),
        );

        // Verify LeasedBody retains its lease until EOF and also releases on early drop.
        let engine = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        active.fetch_add(1, Ordering::Relaxed);
        let lease = LeaseGuard {
            engine: engine.clone(),
            active: Arc::clone(&active),
        };
        let mut body = LeasedBody::new(Full::new(Bytes::from_static(b"hello")), lease);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
        assert_eq!(active.load(Ordering::Relaxed), 1);
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
        assert_eq!(active.load(Ordering::Relaxed), 0);

        active.fetch_add(1, Ordering::Relaxed);
        let lease2 = LeaseGuard {
            engine: engine.clone(),
            active: Arc::clone(&active),
        };
        let body2 = LeasedBody::new(Full::new(Bytes::from_static(b"early-drop")), lease2);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        drop(body2);
        assert_eq!(active.load(Ordering::Relaxed), 0);

        // Verify LeasedBody also releases its lease immediately on a body frame error.
        struct ErrorBody;
        impl Body for ErrorBody {
            type Data = Bytes;
            type Error = AioductError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(Some(Err(AioductError::Other("boom".into()))))
            }
        }

        active.fetch_add(1, Ordering::Relaxed);
        let lease3 = LeaseGuard {
            engine,
            active: Arc::clone(&active),
        };
        let mut body3 = LeasedBody::new(ErrorBody, lease3);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        assert!(matches!(
            Pin::new(&mut body3).poll_frame(&mut cx),
            Poll::Ready(Some(Err(_)))
        ));
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests_local {
    use std::mem::size_of_val;

    use crate::client::HttpEngineLocal;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    use super::super::{PartSizing, Probe, Validator};
    use super::*;

    fn test_client() -> HttpEngineLocal<CompioRuntime, TcpConnector> {
        HttpEngineLocal::new()
    }

    #[test]
    fn debug_format() {
        let client = test_client();
        let dl = client
            .chunk_download("http://example.com/file.bin")
            .probe(Probe::Get);
        let dbg = format!("{dl:?}");
        assert!(dbg.contains("ChunkDownload"));
        assert!(dbg.contains("http://example.com/file.bin"));
        assert!(dbg.contains("Get"));
    }

    #[test]
    fn builder_setters_update_config() {
        let client = test_client();
        let dl = client
            .chunk_download("http://example.com/file.bin")
            .probe(Probe::Get)
            .chunk_bytes(8 << 20)
            .concurrency(2)
            .max_bytes(64 << 20)
            .if_range(Validator::StrongEtag)
            .retry(RetryConfig::default().max_retries(3))
            .no_decompression();

        assert_eq!(dl.config.probe, Probe::Get);
        assert_eq!(dl.config.sizing, PartSizing::ChunkBytes(8 << 20));
        assert_eq!(dl.config.concurrency, Some(2));
        assert_eq!(dl.config.max_bytes, Some(64 << 20));
        assert_eq!(dl.config.validator, Validator::StrongEtag);
        assert_eq!(dl.config.retry.as_ref().map(|r| r.max_retries), Some(3));
        assert!(dl.config.no_decompression);

        let switched = dl.chunks(6);
        assert_eq!(switched.config.sizing, PartSizing::Chunks(6));
    }

    #[test]
    fn default_config_matches_send() {
        let client = test_client();
        let dl = client.chunk_download("http://example.com/file.bin");
        assert_eq!(dl.config.probe, Probe::Head);
        assert_eq!(dl.config.sizing, PartSizing::Chunks(4));
        assert_eq!(dl.config.concurrency, None);
        assert_eq!(dl.config.max_bytes, None);
        assert_eq!(dl.config.validator, Validator::Strong);
        assert!(!dl.config.no_decompression);

        struct NoopSink;
        impl ChunkSink for NoopSink {
            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                Ok(())
            }
        }
        let dl_fut = client
            .chunk_download("http://example.com/file.bin")
            .download();
        assert!(
            size_of_val(&dl_fut) <= 64,
            "local download future must stay compact: {} bytes",
            size_of_val(&dl_fut)
        );
        let mut buf = Vec::new();
        let dl_into_fut = client
            .chunk_download("http://example.com/file.bin")
            .download_into(&mut buf);
        assert!(
            size_of_val(&dl_into_fut) <= 64,
            "local download_into future must stay compact: {} bytes",
            size_of_val(&dl_into_fut)
        );
        let chunks_fut = client
            .chunk_download("http://example.com/file.bin")
            .download_chunks();
        assert!(
            size_of_val(&chunks_fut) <= 64,
            "local download_chunks future must stay compact: {} bytes",
            size_of_val(&chunks_fut)
        );
        let sink_fut = client
            .chunk_download("http://example.com/file.bin")
            .download_to_sink(NoopSink);
        assert!(
            size_of_val(&sink_fut) <= 64,
            "local download_to_sink future must stay compact: {} bytes",
            size_of_val(&sink_fut)
        );
    }
}
