use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::header::{IF_RANGE, RANGE};

use crate::client::{HttpEngine, HttpEngineLocal, HttpEngineSend};
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::Observer;
use crate::request::RequestBuilder;
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::engine::{DownloadTransport, GetOptions, run_download_into};
use super::{ChunkDownload, ChunkDownloadResult};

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

type SendRequestFut<'a> = Pin<Box<dyn Future<Output = Result<Response, AioductError>> + Send + 'a>>;

struct SendTransport<R: RuntimePoll, C: ConnectorSend, O> {
    client: HttpEngineSend<R, C, O>,
}

impl<R: RuntimePoll, C: ConnectorSend, O> DownloadTransport for SendTransport<R, C, O>
where
    O: Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    type Body = ResponseBody;
    type Sleep = crate::runtime::time::DeadlineSleep<R>;
    type RequestFut<'a>
        = SendRequestFut<'a>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move { build_head_request(&self.client, url, retry)?.send().await })
    }

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            build_get_request(&self.client, url, opts, retry)?
                .send_inner(Some(attempt))
                .await
        })
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        crate::runtime::time::DeadlineSleep::after(duration)
    }

    fn accept_encoding(&self) -> &AcceptEncoding {
        &self.client.core.accept_encoding
    }

    fn default_retry(&self) -> Option<RetryConfig> {
        self.client.core.retry.clone()
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O> ChunkDownload<R, C, O, SendMode>
where
    O: Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    pub(crate) async fn download_into_send_inner(
        self,
        out: &mut Vec<u8>,
    ) -> Result<u64, AioductError> {
        let transport = SendTransport {
            client: self.client,
        };
        run_download_into(&transport, &self.url, &self.config, out).await
    }

    pub(crate) async fn download_send_inner(self) -> Result<ChunkDownloadResult, AioductError> {
        let mut buf = Vec::new();
        let total_size = self.download_into_send_inner(&mut buf).await?;
        Ok(ChunkDownloadResult {
            total_size,
            data: Bytes::from(buf),
        })
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

type LocalRequestFut<'a> =
    Pin<Box<dyn Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> + 'a>>;

struct LocalTransport<R: RuntimeLocal, C: ConnectorLocal + Clone, O> {
    client: HttpEngineLocal<R, C, O>,
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> DownloadTransport
    for LocalTransport<R, C, O>
{
    type Body = ResponseBody<LocalMode>;
    type Sleep = crate::runtime::time::DeadlineSleep<R>;
    type RequestFut<'a>
        = LocalRequestFut<'a>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move { build_head_request(&self.client, url, retry)?.send().await })
    }

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            build_get_request(&self.client, url, opts, retry)?
                .send_inner(Some(attempt))
                .await
        })
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        crate::runtime::time::DeadlineSleep::after(duration)
    }

    fn accept_encoding(&self) -> &AcceptEncoding {
        &self.client.core.accept_encoding
    }

    fn default_retry(&self) -> Option<RetryConfig> {
        self.client.core.retry.clone()
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> ChunkDownload<R, C, O, LocalMode> {
    pub(crate) async fn download_into_local_inner(
        self,
        out: &mut Vec<u8>,
    ) -> Result<u64, AioductError> {
        let transport = LocalTransport {
            client: self.client,
        };
        run_download_into(&transport, &self.url, &self.config, out).await
    }

    pub(crate) async fn download_local_inner(self) -> Result<ChunkDownloadResult, AioductError> {
        let mut buf = Vec::new();
        let total_size = self.download_into_local_inner(&mut buf).await?;
        Ok(ChunkDownloadResult {
            total_size,
            data: Bytes::from(buf),
        })
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests_send {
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
        fn assert_send<T: Send>(_: T) {}
        fn assert_generic_send<R: RuntimePoll, C: ConnectorSend, O>(
            client: HttpEngineSend<R, C, O>,
            buf: &mut Vec<u8>,
        ) where
            O: Observer + Send + Sync,
            O::Context: Send,
            O::Observation: Send + Sync,
            O::ConnectionObservation: Send + Sync,
        {
            assert_send(client.chunk_download("http://example.com/file").download());
            assert_send(
                client
                    .chunk_download("http://example.com/file")
                    .download_into(buf),
            );
            let fwd_req = http::Request::new(http_body_util::Empty::<Bytes>::new());
            assert_send(client.forward(fwd_req).send());
        }

        let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let mut buf = Vec::new();
        assert_generic_send(client, &mut buf);
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests_local {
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
    }
}
