mod driver;
mod engine;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
mod machine;
mod parallel;
mod validator;

use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::marker::PhantomData;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;

use bytes::Bytes;

use crate::client::HttpEngine;
use crate::error::AioductError;
use crate::mode::{ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, ExecutionMode, SendMode};
use crate::observer::NoopObserver;
use crate::retry::RetryConfig;

pub use crate::error::{
    ChunkDownloadError, ChunkWorkerFailureKind, ContentRangeErrorKind, ValidatorHeader,
    ValidatorMismatchKind,
};
pub use validator::Validator;

#[cfg(feature = "__fuzz")]
use engine::finish_head_probe;
use machine::{DownloadConfig, PartSizing};
#[cfg(feature = "__fuzz")]
use machine::{
    ExpectedChunkRange, HeadProbe, accept_ranges_supports_bytes, classify_head_probe, plan_ranges,
    validate_part_headers, validate_probe_get_headers,
};

/// Initial probe method used by a parallel chunk download to discover range
/// support, representation length, and validators.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Probe {
    /// Send a `HEAD` request first (default), falling back to a single `GET`
    /// when range requests cannot be safely used.
    #[default]
    Head,
    /// Start with a ranged `GET`, including for `GET`-only presigned URLs.
    ///
    /// With `chunk_bytes`, the probe requests up to the first part. With
    /// `chunks`, it requests byte zero to discover the length. That byte is
    /// reused in the first logical part, which may need another request.
    Get,
}

/// Result of a parallel chunk download.
#[derive(Debug)]
pub struct ChunkDownloadResult {
    /// Total size of the downloaded data in bytes.
    pub total_size: u64,
    /// The reassembled (and, unless disabled, decompressed) file data.
    pub data: Bytes,
}

/// One contiguous byte range produced by [`ChunkDownload::download_chunks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadedChunk {
    /// Zero-based byte offset of this chunk within the downloaded representation.
    pub offset: u64,
    /// Chunk payload bytes.
    pub data: Bytes,
}

/// Result of a multi-part chunk download returned without single-buffer reassembly.
///
/// Chunks are returned in ascending byte-offset order and cover `0..total_size`
/// contiguously without overlap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkedDownloadResult {
    /// Total byte length across all returned chunks.
    pub total_size: u64,
    /// Ordered, contiguous, non-overlapping chunks covering `0..total_size`.
    pub chunks: Vec<DownloadedChunk>,
}

/// Offset-addressed destination for zero-reassembly parallel chunk downloads via
/// [`ChunkDownload::download_to_sink`].
///
/// Implementations receive frames at their exact byte offsets from concurrent
/// runtime worker tasks on [`SendMode`] (`S: Send + Sync + 'static`) or
/// concurrent local futures on [`LocalMode`](crate::LocalMode) (no `Send` or
/// `Sync` bound required). Because individual range parts may retry after
/// transient mid-body transport failures, writes to the same byte range must be
/// idempotent.
///
/// Dropping a [`ChunkDownload::download_to_sink`] future cancels in-flight
/// requests synchronously on [`LocalMode`](crate::LocalMode) and asynchronously
/// via the worker task group on [`SendMode`]; on [`SendMode`], an `Arc`-shared
/// sink may briefly observe trailing [`Self::write_at`] calls while cancelled
/// workers unwind.
///
/// Implementors return [`AioductError`] directly (propagated verbatim without
/// retrying the HTTP request). Use [`AioductError::from`] for I/O failures, or
/// [`ChunkDownloadError::Sink`] (converted via
/// `From`) for custom non-I/O destination errors.
pub trait ChunkSink {
    /// Prepare or reset destination state before writing a ranged download
    /// (`Some(total_size)`) or a single-`GET` / `200`/`203` full replacement
    /// (`Some(len)` when `Content-Length` is known, or `None` when unknown).
    ///
    /// `prepare` may be invoked more than once for a single download:
    /// - when an `If-Range` mismatch triggers a `200`/`203` full replacement
    ///   after partial range writes,
    /// - when a `206` part reveals a decodable `Content-Encoding` and triggers
    ///   a decoded single-`GET` fallback, or
    /// - before retrying a single-`GET` fallback or replacement after a
    ///   transient mid-body failure.
    ///
    /// Before re-invoking `prepare` after a ranged phase, all in-flight ranged
    /// workers are stopped and drained so the sink can truncate or reset
    /// partial state cleanly without concurrent [`Self::write_at`] calls.
    fn prepare(&self, _total_size: Option<u64>) -> Result<(), AioductError> {
        Ok(())
    }

    /// Write `data` starting at byte `offset` in the target representation.
    ///
    /// Returning an error aborts the download immediately without retrying the
    /// HTTP request.
    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError>;
}

impl<S: ChunkSink + ?Sized> ChunkSink for &S {
    #[inline]
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        (**self).prepare(total_size)
    }

    #[inline]
    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        (**self).write_at(offset, data)
    }
}

impl<S: ChunkSink + ?Sized> ChunkSink for Box<S> {
    #[inline]
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        (**self).prepare(total_size)
    }

    #[inline]
    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        (**self).write_at(offset, data)
    }
}

impl<S: ChunkSink + ?Sized> ChunkSink for Rc<S> {
    #[inline]
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        (**self).prepare(total_size)
    }

    #[inline]
    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        (**self).write_at(offset, data)
    }
}

impl<S: ChunkSink + ?Sized> ChunkSink for Arc<S> {
    #[inline]
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        (**self).prepare(total_size)
    }

    #[inline]
    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        (**self).write_at(offset, data)
    }
}

/// Supplies an [`HttpEngine`] lease for each request issued by [`ChunkDownload`].
///
/// Single-engine downloads use [`HttpEngine`] itself as the provider. Sharded or
/// multi-worker clients can implement this trait to route each probe, byte-range
/// part, prefix continuation, and body-read retry onto the least-loaded healthy
/// engine while keeping the checked-out lease alive until the response body
/// finishes, fails, or is dropped.
///
/// All engines supplied by a provider should share uniform decompression
/// (`Accept-Encoding`) and default retry configuration; the downloader snapshots
/// those defaults from the first checked-out engine.
pub trait ChunkEngineProvider<R, C, O = NoopObserver, M: ExecutionMode = SendMode> {
    /// Lease guard dereferencing to the selected [`HttpEngine`].
    ///
    /// Dropped automatically when the response body reaches end-of-stream,
    /// encounters an error, or is dropped before completion.
    type Lease: Deref<Target = HttpEngine<R, C, O, M>>;

    /// Check out an [`HttpEngine`] lease for the next probe or range request.
    fn checkout(&self) -> Result<Self::Lease, AioductError>;
}

/// Trivial [`ChunkEngineProvider::Lease`] returned when a single [`HttpEngine`]
/// acts directly as a [`ChunkEngineProvider`].
#[repr(transparent)]
pub struct EngineLease<R, C, O = NoopObserver, M: ExecutionMode = SendMode>(HttpEngine<R, C, O, M>);

impl<R, C, O, M: ExecutionMode> Debug for EngineLease<R, C, O, M> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EngineLease").finish_non_exhaustive()
    }
}

impl<R, C, O, M: ExecutionMode> Deref for EngineLease<R, C, O, M> {
    type Target = HttpEngine<R, C, O, M>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<R, C, O, M: ExecutionMode> ChunkEngineProvider<R, C, O, M> for HttpEngine<R, C, O, M> {
    type Lease = EngineLease<R, C, O, M>;

    #[inline]
    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        Ok(EngineLease(self.clone()))
    }
}

type ChunkDownloadMarker<R, C, O, M> = PhantomData<(
    fn() -> (R, C, O),
    <M as crate::mode::sealed::Sealed>::ModeMarker,
)>;

/// Parallel range-request downloader parameterized by [`ExecutionMode`] and
/// [`ChunkEngineProvider`].
///
/// Created via [`HttpEngine::chunk_download`] for single-engine downloads or
/// [`ChunkDownload::from_provider`] for sharded/multi-engine providers. Uses
/// [`SendMode`] by default (`TokioClient`, `SmolClient`) and
/// [`LocalMode`](crate::LocalMode) on completion-based runtimes (`CompioClient`).
#[must_use = "a ChunkDownload does nothing unless you call a terminal download method"]
pub struct ChunkDownload<
    R,
    C,
    O = NoopObserver,
    M: ExecutionMode = SendMode,
    P = HttpEngine<R, C, O, M>,
> {
    provider: P,
    url: String,
    config: DownloadConfig,
    _marker: ChunkDownloadMarker<R, C, O, M>,
}

impl<R, C, O, M: ExecutionMode, P> Debug for ChunkDownload<R, C, O, M, P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkDownload")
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

impl<R, C, O, M: ExecutionMode> ChunkDownload<R, C, O, M> {
    pub(crate) fn new(client: HttpEngine<R, C, O, M>, url: String) -> Self {
        Self {
            provider: client,
            url,
            config: DownloadConfig::default(),
            _marker: PhantomData,
        }
    }
}

impl<R, C, O, M: ExecutionMode, P> ChunkDownload<R, C, O, M, P> {
    /// Create a parallel chunk downloader backed by a custom [`ChunkEngineProvider`].
    ///
    /// Each probe, range request, prefix continuation, and body-read retry checks
    /// out a lease from `provider` and retains it until the response body reaches
    /// end-of-stream, fails, or is dropped.
    pub fn from_provider(provider: P, url: impl Into<String>) -> Self
    where
        P: ChunkEngineProvider<R, C, O, M>,
    {
        Self {
            provider,
            url: url.into(),
            config: DownloadConfig::default(),
            _marker: PhantomData,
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
    ///   exceeded, [`ChunkDownloadError::ValidatorMismatch`] if a `206` part
    ///   disagrees on or omits the expected strong validator, or
    ///   [`AioductError::Status`] on non-2xx terminal responses.
    pub fn download_into(self, out: &mut Vec<u8>) -> impl Future<Output = Result<u64, AioductError>>
    where
        M: ChunkDownloadMode<R, C, O, P>,
    {
        M::chunk_download_into(self, out)
    }

    /// Execute the download and return the reassembled data in a
    /// [`ChunkDownloadResult`].
    ///
    /// Equivalent to calling [`Self::download_into`] on a fresh buffer and
    /// transferring ownership into [`Bytes`] without an extra copy.
    pub fn download(self) -> impl Future<Output = Result<ChunkDownloadResult, AioductError>>
    where
        M: ChunkDownloadMode<R, C, O, P>,
    {
        M::chunk_download(self)
    }

    /// Execute the download across parallel runtime workers and return ordered
    /// chunks without reassembling into a single contiguous buffer.
    ///
    /// On [`SendMode`] (`TokioRuntime`, `SmolRuntime`), each concurrent worker
    /// runs on a spawned runtime task so multi-shard or multi-connection
    /// downloads scale across CPU cores without single-core zero-fill or
    /// reassembly copies; dropping the future closes the worker task group and
    /// cancels in-flight parts asynchronously. On [`LocalMode`](crate::LocalMode)
    /// (`CompioRuntime`), parts run concurrently on the local executor without
    /// requiring `Send` and are cancelled synchronously on drop.
    ///
    /// Preserves full RFC 9110 range, `If-Range`, prefix-continuation, retry,
    /// `max_bytes`, and decompression semantics (if a representation carries a
    /// decodable `Content-Encoding` and decompression is enabled, parts are
    /// still fetched in parallel before decoding into a single chunk).
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::ZeroLimit`] before sending any request if the
    /// final `chunks`, `chunk_bytes`, or `concurrency` setting is zero,
    /// [`AioductError::DownloadTooLarge`] if [`Self::max_bytes`] is exceeded,
    /// [`AioductError::Redirect`] if a `206` targets a different final URI than
    /// the probe, [`ChunkDownloadError::ValidatorMismatch`] if a `206` disagrees on
    /// or omits the expected strong validator, or [`AioductError::Status`] on
    /// terminal non-2xx responses.
    pub fn download_chunks(
        self,
    ) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>>
    where
        M: ChunkParallelMode<R, C, O, P>,
    {
        M::chunk_download_chunks(self)
    }

    /// Execute the download across parallel runtime workers, delivering frames
    /// directly to `sink` at their exact byte offsets and returning the total
    /// number of bytes written.
    ///
    /// On [`SendMode`], up to `concurrency` spawned runtime workers pull range
    /// parts and invoke [`ChunkSink::write_at`] directly on worker threads with
    /// O(`concurrency`) memory overhead and no intermediate whole-object buffer;
    /// dropping the future closes the worker task group and cancels in-flight
    /// parts asynchronously. On [`LocalMode`](crate::LocalMode), parts run
    /// concurrently on the local executor without requiring `Send` or `Sync` on
    /// `sink` and are cancelled synchronously on drop.
    ///
    /// If decompression is enabled (both on this download and on the client)
    /// and the origin returns a decodable `Content-Encoding` (either on the
    /// probe or on a `206` part before writing frames), the downloader falls
    /// back cleanly to a single decoded `GET` streamed sequentially from offset
    /// `0`.
    ///
    /// # Errors
    ///
    /// Returns [`AioductError::ZeroLimit`] before sending any request or
    /// calling [`ChunkSink::prepare`] if the final `chunks`, `chunk_bytes`, or
    /// `concurrency` setting is zero, [`AioductError::DownloadTooLarge`] if
    /// [`Self::max_bytes`] is exceeded, [`AioductError::Redirect`] if a `206`
    /// targets a different final URI than the probe,
    /// [`ChunkDownloadError::ValidatorMismatch`] if a `206` disagrees on or omits the
    /// expected strong validator, [`AioductError::Status`] on terminal non-2xx
    /// responses, or any error returned by `sink` immediately without retrying
    /// the HTTP request.
    pub fn download_to_sink<S>(self, sink: S) -> impl Future<Output = Result<u64, AioductError>>
    where
        M: ChunkSinkMode<R, C, S, O, P>,
    {
        M::chunk_download_to_sink(self, sink)
    }
}
