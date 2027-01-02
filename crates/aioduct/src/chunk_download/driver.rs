#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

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
use crate::core::time::{MonoTime, Timeline, UnixTime};
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::Observer;
use crate::request::{RequestBuilder, RequestMode};
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll};

use super::engine::{DownloadTransport, GetOptions, run_download_into};
use super::parallel::{
    run_download_chunks_local, run_download_chunks_send, run_download_to_sink_local,
    run_download_to_sink_send,
};
use super::{
    ChunkDownload, ChunkDownloadResult, ChunkEngineProvider, ChunkSink, ChunkedDownloadResult,
};

type EngineTypeMarker<R, C, O, M> = PhantomData<fn() -> (R, C, O, M)>;

struct ProviderPolicy {
    accept_encoding: AcceptEncoding,
    default_retry: Option<RetryConfig>,
}

#[derive(Default)]
struct PolicyCache(OnceLock<ProviderPolicy>);

impl PolicyCache {
    fn record_from_engine<R, C, O, M: ExecutionMode>(&self, engine: &HttpEngine<R, C, O, M>) {
        let _ = self.0.get_or_init(|| ProviderPolicy {
            accept_encoding: engine.inner.core.accept_encoding.clone(),
            default_retry: engine.inner.core.retry.clone(),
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
    pub struct LeasedBody<B, L> {
        #[pin]
        body: B,
        lease: Option<L>,
    }
}

impl<B, L> LeasedBody<B, L> {
    #[cfg_attr(not(feature = "__fuzz"), allow(dead_code))]
    pub fn new(body: B, lease: L) -> Self {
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

// ── Unified EngineTransport + ChunkDriverMode ───────────────────────────────

type SendRequestFut<'a, L> = Pin<
    Box<
        dyn Future<Output = Result<Response<LeasedBody<ResponseBody, L>>, AioductError>>
            + Send
            + 'a,
    >,
>;

type LocalRequestFut<'a, L> = Pin<
    Box<
        dyn Future<Output = Result<Response<LeasedBody<ResponseBody<LocalMode>, L>>, AioductError>>
            + 'a,
    >,
>;

pub struct EngineTransport<R, C, O, M: ExecutionMode, P> {
    provider: P,
    policy: PolicyCache,
    timeline: OnceLock<Timeline>,
    _marker: EngineTypeMarker<R, C, O, M>,
}

impl<R, C, O, M, P> EngineTransport<R, C, O, M, P>
where
    M: ExecutionMode,
    P: ChunkEngineProvider<R, C, O, M>,
{
    #[cfg_attr(not(feature = "__fuzz"), allow(dead_code))]
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            policy: PolicyCache::default(),
            timeline: OnceLock::new(),
            _marker: PhantomData,
        }
    }

    pub fn checkout(&self) -> Result<P::Lease, AioductError> {
        let lease = self.provider.checkout()?;
        self.policy.record_from_engine(&lease);
        Ok(lease)
    }
}

impl<R, C, O, M, P> EngineTransport<R, C, O, M, P>
where
    R: RuntimeCompletion,
    M: ExecutionMode,
{
    fn timeline(&self) -> Timeline {
        *self.timeline.get_or_init(|| Timeline::new(R::now()))
    }
}

async fn execute_head<R, C, O, M, P>(
    transport: &EngineTransport<R, C, O, M, P>,
    url: &str,
    retry: Option<&RetryConfig>,
) -> Result<Response<LeasedBody<ResponseBody<M>, P::Lease>>, AioductError>
where
    R: RuntimeCompletion,
    C: Clone + 'static,
    O: Observer,
    M: RequestMode<R, C>,
    P: ChunkEngineProvider<R, C, O, M>,
{
    let lease = transport.checkout()?;
    let resp = build_head_request(&*lease, url, retry)?
        .send_inner(None)
        .await?;
    Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
}

async fn execute_get<R, C, O, M, P>(
    transport: &EngineTransport<R, C, O, M, P>,
    url: &str,
    opts: GetOptions,
    retry: Option<&RetryConfig>,
    attempt: &mut u32,
) -> Result<Response<LeasedBody<ResponseBody<M>, P::Lease>>, AioductError>
where
    R: RuntimeCompletion,
    C: Clone + 'static,
    O: Observer,
    M: RequestMode<R, C>,
    P: ChunkEngineProvider<R, C, O, M>,
{
    let lease = transport.checkout()?;
    let resp = build_get_request(&*lease, url, opts, retry)?
        .send_inner(Some(attempt))
        .await?;
    Ok(resp.map_body(move |body| LeasedBody::new(body, lease)))
}

/// Mode-specific boxing hooks for [`EngineTransport`]'s [`DownloadTransport`] impl.
pub trait ChunkDriverMode<R, C, O, P>: ExecutionMode
where
    R: RuntimeCompletion,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, Self>,
    P::Lease: 'static,
{
    type RequestFut<'a>: Future<Output = Result<Response<LeasedBody<ResponseBody<Self>, P::Lease>>, AioductError>>
        + 'a
    where
        Self: 'a,
        R: 'a,
        C: 'a,
        O: 'a,
        P: 'a;

    fn box_head<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a>;

    fn box_get<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a>;
}

impl<R, C, O, P> ChunkDriverMode<R, C, O, P> for SendMode
where
    R: RuntimePoll,
    C: ConnectorSend,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync,
    P::Lease: Send + 'static,
{
    type RequestFut<'a>
        = SendRequestFut<'a, P::Lease>
    where
        Self: 'a,
        R: 'a,
        C: 'a,
        O: 'a,
        P: 'a;

    fn box_head<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(execute_head(transport, url, retry))
    }

    fn box_get<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(execute_get(transport, url, opts, retry, attempt))
    }
}

impl<R, C, O, P> ChunkDriverMode<R, C, O, P> for LocalMode
where
    R: RuntimeLocal,
    C: ConnectorLocal + Clone,
    O: Observer,
    P: ChunkEngineProvider<R, C, O, LocalMode>,
    P::Lease: 'static,
{
    type RequestFut<'a>
        = LocalRequestFut<'a, P::Lease>
    where
        Self: 'a,
        R: 'a,
        C: 'a,
        O: 'a,
        P: 'a;

    fn box_head<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(execute_head(transport, url, retry))
    }

    fn box_get<'a>(
        transport: &'a EngineTransport<R, C, O, Self, P>,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(execute_get(transport, url, opts, retry, attempt))
    }
}

impl<R, C, O, M, P> DownloadTransport for EngineTransport<R, C, O, M, P>
where
    R: RuntimeCompletion,
    O: Observer,
    M: ChunkDriverMode<R, C, O, P>,
    P: ChunkEngineProvider<R, C, O, M>,
    P::Lease: 'static,
{
    type Body = LeasedBody<ResponseBody<M>, P::Lease>;
    type Sleep = crate::runtime::time::SleepUntilMono<R>;
    type RequestFut<'a>
        = M::RequestFut<'a>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        M::box_head(self, url, retry)
    }

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        M::box_get(self, url, opts, retry, attempt)
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        crate::runtime::time::SleepUntilMono::after(duration)
    }

    fn mono_now(&self) -> MonoTime {
        self.timeline().at(R::now())
    }

    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        crate::runtime::time::SleepUntilMono::new(self.timeline(), deadline)
    }

    fn wall_now(&self) -> UnixTime {
        UnixTime::from_system_time_saturating(R::system_time())
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.policy.accept_encoding()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        self.policy.default_retry()
    }
}

impl<R, C, O, M: ExecutionMode, P> ChunkDownload<R, C, O, M, P> {
    #[inline(never)]
    pub(crate) fn download_into_inner(
        self,
        out: &mut Vec<u8>,
    ) -> impl Future<Output = Result<u64, AioductError>>
    where
        R: RuntimeCompletion,
        O: Observer,
        M: ChunkDriverMode<R, C, O, P>,
        P: ChunkEngineProvider<R, C, O, M>,
        P::Lease: 'static,
    {
        Box::pin(async move {
            let transport = EngineTransport::new(self.provider);
            run_download_into(&transport, &self.url, &self.config, out).await
        })
    }

    #[inline(never)]
    pub(crate) fn download_inner(
        self,
    ) -> impl Future<Output = Result<ChunkDownloadResult, AioductError>>
    where
        R: RuntimeCompletion,
        O: Observer,
        M: ChunkDriverMode<R, C, O, P>,
        P: ChunkEngineProvider<R, C, O, M>,
        P::Lease: 'static,
    {
        Box::pin(async move {
            let mut buf = Vec::new();
            let transport = EngineTransport::new(self.provider);
            let total_size =
                run_download_into(&transport, &self.url, &self.config, &mut buf).await?;
            Ok(ChunkDownloadResult {
                total_size,
                data: Bytes::from(buf),
            })
        })
    }
}

// ── Mode-specific parallel & sink entry points ───────────────────────────────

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
            let transport = Arc::new(EngineTransport::new(self.provider));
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
            let transport = Arc::new(EngineTransport::new(self.provider));
            run_download_to_sink_send::<R, _, _>(transport, self.url, self.config, sink).await
        })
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
    pub(crate) fn download_chunks_local_inner(
        self,
    ) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> {
        Box::pin(async move {
            let transport = EngineTransport::new(self.provider);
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
            let transport = EngineTransport::new(self.provider);
            run_download_to_sink_local(&transport, &self.url, &self.config, sink).await
        })
    }
}

#[cfg(test)]
mod tests_send {
    use std::mem::size_of_val;
    use std::ops::Deref;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use http_body_util::Full;

    use crate::client::HttpEngineSend;
    use crate::observer::NoopObserver;
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    use super::super::{PartSizing, Probe, Validator};
    use super::*;

    #[test]
    fn builder_setters_update_config() {
        let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new();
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
        let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new();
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

        let client = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new();
        let mut buf = Vec::new();
        assert_generic_send(client, &mut buf);
    }

    #[test]
    fn custom_provider_download_futures_are_send_and_leased_body_releases_on_end_and_drop() {
        struct LeaseGuard {
            engine: HttpEngineSend<DevPollRuntime, DevTcpConnector>,
            active: Arc<AtomicUsize>,
        }

        impl Deref for LeaseGuard {
            type Target = HttpEngineSend<DevPollRuntime, DevTcpConnector>;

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
            engine: HttpEngineSend<DevPollRuntime, DevTcpConnector>,
            active: Arc<AtomicUsize>,
        }

        impl ChunkEngineProvider<DevPollRuntime, DevTcpConnector, NoopObserver, SendMode>
            for CountingProvider
        {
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
            engine: HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new(),
            active: Arc::clone(&active),
        };
        let mut buf = Vec::new();
        assert_send(ChunkDownload::from_provider(provider, "http://example.com/file").download());
        let provider2 = CountingProvider {
            engine: HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new(),
            active: Arc::clone(&active),
        };
        assert_send(
            ChunkDownload::from_provider(provider2, "http://example.com/file")
                .download_into(&mut buf),
        );

        // Verify LeasedBody retains its lease until EOF and also releases on early drop.
        let engine = HttpEngineSend::<DevPollRuntime, DevTcpConnector>::new();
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
                Poll::Ready(Some(Err(AioductError::BodyStream {
                    message: "boom".into(),
                })))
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

#[cfg(test)]
mod tests_dual_mode {
    use std::cell::{Cell, RefCell};
    use std::io;
    use std::mem::size_of_val;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::ops::Deref;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::Bytes;
    use hyper::rt::{Read, ReadBufCursor, Write};

    use crate::client::HttpEngineBuilder;
    use crate::mode::{ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, LocalMode, SendMode};
    use crate::observer::NoopObserver;
    use crate::retry::RetryConfig;
    use crate::runtime::fake::{FakeHandle, FakeLocalRuntime, FakeRuntime};
    use crate::runtime::tcp_transport::TcpTransport;
    use crate::runtime::{ConnectorLocal, ConnectorSend, SocketConfig, TransportLifetime};

    use super::super::{Probe, Validator};
    use super::*;

    const PAYLOAD: &[u8] = b"0123456789abcdef";

    fn build_http1_response(request_bytes: &[u8]) -> Vec<u8> {
        let req = String::from_utf8_lossy(request_bytes);
        let first_line = req.lines().next().unwrap_or("");
        let is_fallback_path = first_line.contains(" /fallback.bin ");
        if first_line.starts_with("HEAD ") {
            let accept_ranges = if is_fallback_path { "none" } else { "bytes" };
            return format!(
                "HTTP/1.1 200 OK\r\nAccept-Ranges: {accept_ranges}\r\nContent-Length: {}\r\nETag: \"dual-v1\"\r\nConnection: close\r\n\r\n",
                PAYLOAD.len()
            )
            .into_bytes();
        }
        let header_value = |target: &str| {
            req.lines().skip(1).find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case(target).then(|| val.trim())
            })
        };
        let range = header_value("range").and_then(|val| val.strip_prefix("bytes="));
        let if_range = header_value("if-range");
        if let Some(spec) = range {
            if first_line.contains(" /no-validator.bin ") {
                assert_eq!(if_range, None);
            } else {
                assert_eq!(if_range, Some("\"dual-v1\""));
            }
            let (start_s, end_s) = spec.split_once('-').expect("valid range spec");
            let start: usize = start_s.parse().expect("start");
            let end: usize = end_s.parse::<usize>().expect("end").min(PAYLOAD.len() - 1);
            let slice = &PAYLOAD[start..=end];
            let mut out = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nETag: \"dual-v1\"\r\nConnection: close\r\n\r\n",
                PAYLOAD.len(),
                slice.len()
            )
            .into_bytes();
            out.extend_from_slice(slice);
            return out;
        }
        assert_eq!(
            if_range, None,
            "RFC 9110 §13.1.5 forbids If-Range without Range"
        );
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"dual-v1\"\r\nConnection: close\r\n\r\n",
            PAYLOAD.len()
        )
        .into_bytes();
        out.extend_from_slice(PAYLOAD);
        out
    }

    struct RangeStubStream {
        req_buf: Vec<u8>,
        resp_buf: Vec<u8>,
        resp_offset: usize,
        read_waker: Option<Waker>,
    }

    impl RangeStubStream {
        fn new() -> Self {
            Self {
                req_buf: Vec::new(),
                resp_buf: Vec::new(),
                resp_offset: 0,
                read_waker: None,
            }
        }
    }

    impl Read for RangeStubStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            if self.resp_buf.is_empty() {
                self.read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let remaining = &self.resp_buf[self.resp_offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.resp_offset += n;
            Poll::Ready(Ok(()))
        }
    }

    impl Write for RangeStubStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.req_buf.extend_from_slice(buf);
            if self.resp_buf.is_empty() && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                self.resp_buf = build_http1_response(&self.req_buf);
                if let Some(waker) = self.read_waker.take() {
                    waker.wake();
                }
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SocketConfig for RangeStubStream {
        fn set_keepalive(
            &self,
            _: Duration,
            _: Option<Duration>,
            _: Option<u32>,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct RangeStubConnector;

    impl ConnectorSend for RangeStubConnector {
        type Stream = TcpTransport<RangeStubStream>;

        async fn connect(
            &self,
            _: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            TcpTransport::connected(Ok(RangeStubStream::new()), lifetime)
        }
    }

    #[derive(Clone)]
    struct LocalRangeStubConnector(Rc<()>);

    impl Default for LocalRangeStubConnector {
        fn default() -> Self {
            Self(Rc::new(()))
        }
    }

    impl ConnectorLocal for LocalRangeStubConnector {
        type Stream = TcpTransport<RangeStubStream>;

        async fn connect(
            &self,
            _: SocketAddr,
            lifetime: TransportLifetime,
        ) -> io::Result<Self::Stream> {
            let _ = &self.0;
            TcpTransport::connected(Ok(RangeStubStream::new()), lifetime)
        }
    }

    struct SendLease {
        engine: HttpEngine<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>,
        active: Arc<AtomicUsize>,
    }

    impl Deref for SendLease {
        type Target = HttpEngine<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>;

        fn deref(&self) -> &Self::Target {
            &self.engine
        }
    }

    impl Drop for SendLease {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct SendCountingProvider {
        engine: HttpEngine<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>,
        active: Arc<AtomicUsize>,
        fail_checkout: bool,
    }

    impl ChunkEngineProvider<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>
        for SendCountingProvider
    {
        type Lease = SendLease;

        fn checkout(&self) -> Result<Self::Lease, AioductError> {
            if self.fail_checkout {
                return Err(AioductError::Unsupported("send checkout failed".into()));
            }
            self.active.fetch_add(1, Ordering::AcqRel);
            Ok(SendLease {
                engine: self.engine.clone(),
                active: Arc::clone(&self.active),
            })
        }
    }

    struct LocalLease {
        engine: HttpEngine<FakeLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
        active: Rc<Cell<usize>>,
    }

    impl Deref for LocalLease {
        type Target =
            HttpEngine<FakeLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>;

        fn deref(&self) -> &Self::Target {
            &self.engine
        }
    }

    impl Drop for LocalLease {
        fn drop(&mut self) {
            self.active.set(self.active.get() - 1);
        }
    }

    struct LocalCountingProvider {
        engine: HttpEngine<FakeLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
        active: Rc<Cell<usize>>,
        fail_checkout: bool,
    }

    impl ChunkEngineProvider<FakeLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>
        for LocalCountingProvider
    {
        type Lease = LocalLease;

        fn checkout(&self) -> Result<Self::Lease, AioductError> {
            if self.fail_checkout {
                return Err(AioductError::Unsupported("local checkout failed".into()));
            }
            self.active.set(self.active.get() + 1);
            Ok(LocalLease {
                engine: self.engine.clone(),
                active: Rc::clone(&self.active),
            })
        }
    }

    struct SendBufSink(Arc<Mutex<Vec<u8>>>);

    impl ChunkSink for SendBufSink {
        fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
            let mut buf = self.0.lock().unwrap();
            let end = offset as usize + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(&data);
            Ok(())
        }
    }

    struct LocalBufSink(Rc<RefCell<Vec<u8>>>);

    impl ChunkSink for LocalBufSink {
        fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
            let mut buf = self.0.borrow_mut();
            let end = offset as usize + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(&data);
            Ok(())
        }
    }

    struct BorrowedLocalProvider<'a>(&'a LocalCountingProvider);

    impl ChunkEngineProvider<FakeLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>
        for BorrowedLocalProvider<'_>
    {
        type Lease = LocalLease;

        fn checkout(&self) -> Result<Self::Lease, AioductError> {
            self.0.checkout()
        }
    }

    #[test]
    fn generic_custom_provider_send_futures_are_send_and_compact() {
        fn assert_send<T: Send>(_: &T) {}
        fn check<R, C, O, P, S>(p1: P, p2: P, p3: P, p4: P, buf: &mut Vec<u8>, sink: S)
        where
            R: RuntimePoll,
            C: ConnectorSend,
            O: Observer,
            P: ChunkEngineProvider<R, C, O, SendMode> + Send + Sync + 'static,
            P::Lease: Send + 'static,
            S: ChunkSink + Send + Sync + 'static,
        {
            let f1 = ChunkDownload::from_provider(p1, "http://example.com/a").download();
            assert_send(&f1);
            assert!(size_of_val(&f1) <= 64);
            let f2 = ChunkDownload::from_provider(p2, "http://example.com/a").download_into(buf);
            assert_send(&f2);
            assert!(size_of_val(&f2) <= 64);
            let f3 = ChunkDownload::from_provider(p3, "http://example.com/a").download_chunks();
            assert_send(&f3);
            assert!(size_of_val(&f3) <= 64);
            let f4 =
                ChunkDownload::from_provider(p4, "http://example.com/a").download_to_sink(sink);
            assert_send(&f4);
            assert!(size_of_val(&f4) <= 64);
        }

        let engine =
            HttpEngineBuilder::<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>::new(
                RangeStubConnector,
            )
            .build()
            .unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let mk = || SendCountingProvider {
            engine: engine.clone(),
            active: Arc::clone(&active),
            fail_checkout: false,
        };
        let mut buf = Vec::new();
        check(
            mk(),
            mk(),
            mk(),
            mk(),
            &mut buf,
            SendBufSink(Arc::new(Mutex::new(Vec::new()))),
        );
    }

    #[test]
    fn dual_mode_chunk_download_end_to_end_and_policy_cache_parity() {
        const URL: &str = "http://chunk-dual.test/file.bin";
        const FALLBACK_URL: &str = "http://chunk-dual.test/fallback.bin";
        const NO_VALIDATOR_URL: &str = "http://chunk-dual.test/no-validator.bin";
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)), 80);

        fn verify_mode<R, C, M, P, S>(
            rt: &FakeHandle,
            make_provider: impl Fn(bool) -> P,
            active_leases: impl Fn() -> usize,
            sink: S,
            read_sink: impl Fn() -> Vec<u8>,
            expected_retry: u32,
            expected_err: &str,
        ) where
            R: RuntimeCompletion,
            M: ChunkDriverMode<R, C, NoopObserver, P>
                + ChunkDownloadMode<R, C, NoopObserver, P>
                + ChunkParallelMode<R, C, NoopObserver, P>
                + ChunkSinkMode<R, C, S, NoopObserver, P>,
            P: ChunkEngineProvider<R, C, NoopObserver, M>,
            P::Lease: 'static,
            S: ChunkSink,
        {
            let dl_fut = ChunkDownload::from_provider(make_provider(false), URL)
                .probe(Probe::Head)
                .chunks(2)
                .concurrency(2)
                .retry(RetryConfig::default().max_retries(1))
                .download();
            assert!(size_of_val(&dl_fut) <= 64);
            let res = rt.block_on(dl_fut).unwrap();
            assert_eq!(res.total_size, PAYLOAD.len() as u64);
            assert_eq!(res.data.as_ref(), PAYLOAD);
            assert_eq!(active_leases(), 0);

            // Probe::Get + no_decompression + max_bytes + Validator::None + retry override.
            let mut into_buf = Vec::new();
            let into_fut = ChunkDownload::from_provider(make_provider(false), NO_VALIDATOR_URL)
                .probe(Probe::Get)
                .chunk_bytes(8)
                .max_bytes(64)
                .if_range(Validator::None)
                .no_decompression()
                .retry(RetryConfig::default().max_retries(1))
                .download_into(&mut into_buf);
            assert!(size_of_val(&into_fut) <= 64);
            let n = rt.block_on(into_fut).unwrap();
            assert_eq!(n, PAYLOAD.len() as u64);
            assert_eq!(into_buf, PAYLOAD);
            assert_eq!(active_leases(), 0);

            // Fallback full GET when HEAD reports Accept-Ranges: none (exercises opts.range == None).
            let fallback_res = rt
                .block_on(
                    ChunkDownload::from_provider(make_provider(false), FALLBACK_URL)
                        .probe(Probe::Head)
                        .download(),
                )
                .unwrap();
            assert_eq!(fallback_res.data.as_ref(), PAYLOAD);
            assert_eq!(active_leases(), 0);

            let chunks_fut = ChunkDownload::from_provider(make_provider(false), URL)
                .probe(Probe::Head)
                .chunks(2)
                .concurrency(2)
                .download_chunks();
            assert!(size_of_val(&chunks_fut) <= 64);
            let chunks_res = rt.block_on(chunks_fut).unwrap();
            assert_eq!(chunks_res.total_size, PAYLOAD.len() as u64);
            assert_eq!(chunks_res.chunks.len(), 2);
            assert_eq!(chunks_res.chunks[0].data.as_ref(), &PAYLOAD[..8]);
            assert_eq!(chunks_res.chunks[1].data.as_ref(), &PAYLOAD[8..]);
            assert_eq!(active_leases(), 0);

            let sink_fut = ChunkDownload::from_provider(make_provider(false), URL)
                .probe(Probe::Head)
                .chunks(3)
                .concurrency(2)
                .download_to_sink(sink);
            assert!(size_of_val(&sink_fut) <= 64);
            let written = rt.block_on(sink_fut).unwrap();
            assert_eq!(written, PAYLOAD.len() as u64);
            assert_eq!(read_sink(), PAYLOAD);
            assert_eq!(active_leases(), 0);

            let transport = EngineTransport::new(make_provider(false));
            assert!(transport.default_retry().is_none());
            let _ = transport.accept_encoding();
            let lease = transport.checkout().unwrap();
            assert!(transport.accept_encoding().is_empty());
            assert_eq!(
                transport.default_retry().map(|r| r.max_retries),
                Some(expected_retry)
            );
            drop(lease);
            assert_eq!(active_leases(), 0);
            let before_sleep = transport.mono_now();
            rt.block_on(transport.sleep(Duration::from_millis(10)));
            assert!(rt.elapsed() >= Duration::from_millis(10));
            let after_sleep = transport.mono_now();
            assert!(
                after_sleep >= before_sleep.saturating_add(Duration::from_millis(10)),
                "mono_now must advance across sleep"
            );

            let target_deadline = after_sleep.saturating_add(Duration::from_millis(15));
            rt.block_on(transport.sleep_until(target_deadline));
            let after_sleep_until = transport.mono_now();
            assert!(
                after_sleep_until >= target_deadline,
                "sleep_until must advance clock to deadline"
            );

            let elapsed_before_past = rt.elapsed();
            rt.block_on(transport.sleep_until(before_sleep));
            assert_eq!(rt.elapsed(), elapsed_before_past);

            let err_head = rt
                .block_on(ChunkDownload::from_provider(make_provider(true), URL).download())
                .unwrap_err();
            assert!(matches!(
                err_head.inner().unwrap_or(&err_head),
                AioductError::Unsupported(msg) if msg == expected_err
            ));
            let err_get = rt
                .block_on(
                    ChunkDownload::from_provider(make_provider(true), URL)
                        .probe(Probe::Get)
                        .download(),
                )
                .unwrap_err();
            assert!(matches!(
                err_get.inner().unwrap_or(&err_get),
                AioductError::Unsupported(msg) if msg == expected_err
            ));
            assert_eq!(active_leases(), 0);
        }

        // 1. SendMode end-to-end across all four terminal methods, options, sleep, and checkout errors.
        FakeRuntime::enter(|rt| {
            let engine =
                HttpEngineBuilder::<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>::new(
                    RangeStubConnector,
                )
                .resolve("chunk-dual.test", addr)
                .tcp_keepalive(Duration::from_secs(30))
                .no_decompression()
                .retry(RetryConfig::default().max_retries(2))
                .build()
                .unwrap();
            let active = Arc::new(AtomicUsize::new(0));
            let sink_buf = Arc::new(Mutex::new(Vec::new()));
            verify_mode::<FakeRuntime, RangeStubConnector, SendMode, _, _>(
                rt,
                |fail_checkout| SendCountingProvider {
                    engine: engine.clone(),
                    active: Arc::clone(&active),
                    fail_checkout,
                },
                || active.load(Ordering::Acquire),
                SendBufSink(Arc::clone(&sink_buf)),
                || sink_buf.lock().unwrap().clone(),
                2,
                "send checkout failed",
            );
        });

        // 2. LocalMode end-to-end with `!Send` connector, `!Send` provider/lease, `!Send` sink,
        //    and non-`'static` borrowed provider & sink references.
        FakeLocalRuntime::enter(|rt| {
            let engine = HttpEngineBuilder::<
                FakeLocalRuntime,
                LocalRangeStubConnector,
                NoopObserver,
                LocalMode,
            >::new(LocalRangeStubConnector::default())
            .resolve("chunk-dual.test", addr)
            .tcp_keepalive(Duration::from_secs(30))
            .no_decompression()
            .retry(RetryConfig::default().max_retries(3))
            .build()
            .unwrap();
            let active = Rc::new(Cell::new(0usize));
            let sink_buf = Rc::new(RefCell::new(Vec::new()));
            verify_mode::<FakeLocalRuntime, LocalRangeStubConnector, LocalMode, _, _>(
                rt,
                |fail_checkout| LocalCountingProvider {
                    engine: engine.clone(),
                    active: Rc::clone(&active),
                    fail_checkout,
                },
                || active.get(),
                LocalBufSink(Rc::clone(&sink_buf)),
                || sink_buf.borrow().clone(),
                3,
                "local checkout failed",
            );

            // Pin non-`'static` borrowed provider (`download_into`) and borrowed sink (`download_to_sink`).
            let provider = LocalCountingProvider {
                engine: engine.clone(),
                active: Rc::clone(&active),
                fail_checkout: false,
            };
            let mut borrowed_buf = Vec::new();
            let n = rt
                .block_on(
                    ChunkDownload::from_provider(BorrowedLocalProvider(&provider), URL)
                        .chunks(2)
                        .download_into(&mut borrowed_buf),
                )
                .unwrap();
            assert_eq!(n, PAYLOAD.len() as u64);
            assert_eq!(borrowed_buf, PAYLOAD);

            let local_sink = LocalBufSink(Rc::new(RefCell::new(Vec::new())));
            let written = rt
                .block_on(
                    ChunkDownload::from_provider(BorrowedLocalProvider(&provider), URL)
                        .chunks(2)
                        .download_to_sink(&local_sink),
                )
                .unwrap();
            assert_eq!(written, PAYLOAD.len() as u64);
            assert_eq!(*local_sink.0.borrow(), PAYLOAD);
            assert_eq!(active.get(), 0);
        });
    }

    #[test]
    fn engine_transport_wall_now_reads_runtime_system_time_in_send_and_local_modes() {
        use std::time::SystemTime;

        FakeRuntime::enter(|rt| {
            let anchor = SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_947_200);
            rt.set_system_time(anchor);
            assert_eq!(rt.wall_reads(), 0);

            let send_engine =
                HttpEngineBuilder::<FakeRuntime, RangeStubConnector, NoopObserver, SendMode>::new(
                    RangeStubConnector,
                )
                .build()
                .unwrap();
            let send_transport = EngineTransport::new(send_engine);
            assert_eq!(
                send_transport.wall_now(),
                UnixTime::from_secs(1_796_947_200)
            );
            assert_eq!(rt.wall_reads(), 1);

            rt.advance_system_time(Duration::from_secs(42));
            let local_engine = HttpEngineBuilder::<
                FakeLocalRuntime,
                LocalRangeStubConnector,
                NoopObserver,
                LocalMode,
            >::new(LocalRangeStubConnector::default())
            .build()
            .unwrap();
            let local_transport = EngineTransport::new(local_engine);
            assert_eq!(
                local_transport.wall_now(),
                UnixTime::from_secs(1_796_947_242)
            );
            assert_eq!(rt.wall_reads(), 2);
        });
    }
}
