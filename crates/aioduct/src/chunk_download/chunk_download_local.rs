use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use http::header::{IF_RANGE, RANGE};

use crate::client::HttpEngineLocal;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::observer::{NoopObserver, Observer};
use crate::response::{Response, ResponseBody};
use crate::retry::RetryConfig;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::engine::{DownloadTransport, GetOptions, run_download_into};
use super::{ChunkDownloadResult, DownloadConfig, PartSizing, Probe, Validator};

type LocalRequestFut<'a> =
    Pin<Box<dyn Future<Output = Result<Response<ResponseBody<LocalMode>>, AioductError>> + 'a>>;

struct LocalTransport<R: RuntimeLocal, C: ConnectorLocal + Clone, O> {
    client: HttpEngineLocal<R, C, O>,
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> DownloadTransport
    for LocalTransport<R, C, O>
{
    type Body = ResponseBody<LocalMode>;
    type Sleep = R::Sleep;
    type RequestFut<'a>
        = LocalRequestFut<'a>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        Box::pin(async move {
            // Omit automatic Accept-Encoding on HEAD so it negotiates the same
            // representation as ranged GETs (RFC 9110 §14.1.2).
            let mut req = self
                .client
                .request_local(Method::HEAD, url)?
                .no_decompression()
                .bypass_cache();
            if let Some(cfg) = retry {
                req = req.retry(cfg.clone());
            }
            req.send().await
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
            let mut req = self.client.get_local(url)?.bypass_cache();
            if opts.no_decompression {
                req = req.no_decompression();
            }
            if let Some(limit) = opts.max_bytes {
                req = req.max_download_bytes(limit);
            }
            if let Some(range_val) = opts.range {
                req = req.header(RANGE, range_val);
                // RFC 9110 §13.1.5: only attach If-Range when Range is present.
                if let Some(if_range_val) = opts.if_range {
                    req = req.header(IF_RANGE, if_range_val);
                }
            }
            if let Some(cfg) = retry {
                req = req.retry(cfg.clone());
            }
            req.send_inner(Some(attempt)).await
        })
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        R::sleep(duration)
    }

    fn accept_encoding(&self) -> &AcceptEncoding {
        &self.client.core.accept_encoding
    }

    fn default_retry(&self) -> Option<RetryConfig> {
        self.client.core.retry.clone()
    }
}

/// Parallel range-request downloader for `!Send` runtimes.
#[must_use = "a ChunkDownloadLocal does nothing unless you call `.download()` or `.download_into()`"]
pub struct ChunkDownloadLocal<R: RuntimeLocal, C: ConnectorLocal + Clone, O = NoopObserver> {
    client: HttpEngineLocal<R, C, O>,
    url: String,
    config: DownloadConfig,
    _runtime: PhantomData<(R, C)>,
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> Debug for ChunkDownloadLocal<R, C, O> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkDownloadLocal")
            .field("url", &self.url)
            .field("probe", &self.config.probe)
            .field("sizing", &self.config.sizing)
            .field("concurrency", &self.config.concurrency)
            .field("max_bytes", &self.config.max_bytes)
            .field("validator", &self.config.validator)
            .field("no_decompression", &self.config.no_decompression)
            .finish()
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> ChunkDownloadLocal<R, C, O> {
    pub(crate) fn new(client: HttpEngineLocal<R, C, O>, url: String) -> Self {
        Self {
            client,
            url,
            config: DownloadConfig::default(),
            _runtime: PhantomData,
        }
    }

    /// Select the initial probe method (default: [`Probe::Head`]).
    ///
    /// [`Probe::Get`] supports `GET`-only presigned URLs. It requests the
    /// first part in [`Self::chunk_bytes`] mode or its first byte in
    /// [`Self::chunks`] mode, which may require an extra request.
    pub fn probe(mut self, probe: Probe) -> Self {
        self.config.probe = probe;
        self
    }

    /// Split the download into at most `n` nonempty logical parts (default: 4).
    ///
    /// The last part includes any remainder. Both probe methods use the same
    /// boundaries. A short `206` can require multiple requests for one part.
    ///
    /// Replaces any prior [`Self::chunk_bytes`] setting. When
    /// [`Self::concurrency`] is not set explicitly, up to `n` parts run in
    /// parallel.
    /// Zero is rejected when the download starts.
    pub fn chunks(mut self, n: usize) -> Self {
        self.config.sizing = PartSizing::Chunks(n);
        self
    }

    /// Split the download into fixed-size parts of at most `size` bytes each.
    ///
    /// Replaces any prior [`Self::chunks`] setting. When [`Self::concurrency`]
    /// is not set explicitly, up to 4 parts run in parallel.
    /// Zero is rejected when the download starts.
    pub fn chunk_bytes(mut self, size: u64) -> Self {
        self.config.sizing = PartSizing::ChunkBytes(size);
        self
    }

    /// Cap the number of concurrent in-flight range requests.
    ///
    /// When omitted, defaults to the chunk count in [`Self::chunks`] mode or 4
    /// in [`Self::chunk_bytes`] mode.
    /// Zero is rejected when the download starts.
    pub fn concurrency(mut self, max: usize) -> Self {
        self.config.concurrency = Some(max);
        self
    }

    /// Limit both the encoded representation and the decoded output in bytes.
    ///
    /// Checked against probe metadata (`HEAD` `Content-Length`, `206`/`416`
    /// `Content-Range` complete length) before buffer allocation, during
    /// single-`GET` fallback streaming, and during post-reassembly
    /// decompression. Exceeding the cap returns
    /// [`AioductError::DownloadTooLarge`].
    pub fn max_bytes(mut self, limit: u64) -> Self {
        self.config.max_bytes = Some(limit);
        self
    }

    /// Configure the strong-validator and `If-Range` policy (default:
    /// [`Validator::Strong`], RFC 9110 §§8.8.1, 13.1.5, 15.3.7.3).
    pub fn if_range(mut self, validator: Validator) -> Self {
        self.config.validator = validator;
        self
    }

    /// Override the retry configuration for the probe, fallback and each part.
    ///
    /// Each logical part shares one retry limit across Digest replays, send
    /// errors, retryable statuses, prefix continuations and body failures.
    /// Cancelling during backoff refunds the reserved retry token.
    pub fn retry(mut self, config: RetryConfig) -> Self {
        self.config.retry = Some(config);
        self
    }

    /// Disable automatic decompression for this download.
    ///
    /// When enabled, the returned bytes are the raw transfer representation
    /// without post-reassembly decoding (and any single-`GET` fallback also
    /// suppresses `Accept-Encoding` and response decoding), overriding the
    /// client default.
    pub fn no_decompression(mut self) -> Self {
        self.config.no_decompression = true;
        self
    }

    /// Execute the download and append the complete representation into `out`,
    /// returning the number of bytes appended.
    ///
    /// Returns [`AioductError::ZeroLimit`] before sending a request if the
    /// selected part count, part size or concurrency is zero.
    ///
    /// Writes ranged parts directly into disjoint slices of one preallocated
    /// buffer. Scheduling state scales with concurrency. Decompression needs
    /// additional buffer space. Dropping the future cancels all in-flight
    /// parts synchronously. An error or cancellation restores the original
    /// length of `out`.
    ///
    /// Follows RFC 9110 §§8.8.1, 13.1.5, 14.2, 14.4, 15.3.7, and 15.5.17:
    /// - Requires a qualifying strong validator by default
    ///   ([`Validator::Strong`]) before combining multiple partial responses,
    ///   falling back to a single `GET` otherwise.
    /// - Rejects a `206` from a different final URI than the probe with
    ///   [`AioductError::Redirect`], even if the validators match.
    /// - Sends `If-Range` when a validator is selected and short-circuits to
    ///   consuming a complete `200 OK` / `203` replacement response if the
    ///   representation changed or the origin ignored `Range`.
    /// - Continues fetching remaining bytes when a server returns a valid
    ///   prefix subrange on `206 Partial Content`.
    /// - Returns [`AioductError::DownloadTooLarge`] if [`Self::max_bytes`] is
    ///   exceeded, [`AioductError::ValidatorMismatch`] if a `206` part
    ///   disagrees on or omits the expected strong validator, or
    ///   [`AioductError::Status`] on non-2xx terminal responses.
    pub async fn download_into(self, out: &mut Vec<u8>) -> Result<u64, AioductError> {
        let transport = LocalTransport {
            client: self.client,
        };
        run_download_into(&transport, &self.url, &self.config, out).await
    }

    /// Execute the download and return the reassembled data in a
    /// [`ChunkDownloadResult`].
    ///
    /// Equivalent to calling [`Self::download_into`] on a fresh buffer and
    /// transferring ownership into [`Bytes`] without an extra copy.
    pub async fn download(self) -> Result<ChunkDownloadResult, AioductError> {
        let mut buf = Vec::new();
        let total_size = self.download_into(&mut buf).await?;
        Ok(ChunkDownloadResult {
            total_size,
            data: Bytes::from(buf),
        })
    }
}

#[cfg(all(test, feature = "compio"))]
mod tests {
    use super::*;
    use crate::runtime::compio_rt::{CompioRuntime, TcpConnector};

    fn test_client() -> HttpEngineLocal<CompioRuntime, TcpConnector> {
        HttpEngineLocal::new()
    }

    #[test]
    fn debug_format() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        )
        .probe(Probe::Get);
        let dbg = format!("{dl:?}");
        assert!(dbg.contains("ChunkDownloadLocal"));
        assert!(dbg.contains("http://example.com/file.bin"));
        assert!(dbg.contains("Get"));
    }

    #[test]
    fn builder_setters_update_config() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        )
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
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        );
        assert_eq!(dl.config.probe, Probe::Head);
        assert_eq!(dl.config.sizing, PartSizing::Chunks(4));
        assert_eq!(dl.config.concurrency, None);
        assert_eq!(dl.config.max_bytes, None);
        assert_eq!(dl.config.validator, Validator::Strong);
        assert!(!dl.config.no_decompression);
    }
}
