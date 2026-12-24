mod driver;
mod engine;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
mod parallel;
mod validator;

use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::marker::PhantomData;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{ACCEPT_RANGES, CONTENT_RANGE};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body::Body;

use crate::client::HttpEngine;
use crate::content_range::{ContentRange, is_multipart_byteranges};
use crate::core::time::UnixTime;
use crate::decompress::parse_content_encodings;
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::mode::{ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, ExecutionMode, SendMode};
use crate::observer::NoopObserver;
use crate::response::Response;
use crate::retry::RetryConfig;

pub use crate::error::{
    ChunkDownloadError, ChunkWorkerFailureKind, ContentRangeErrorKind, ValidatorHeader,
    ValidatorMismatchKind,
};
pub use validator::Validator;

use validator::{SelectedValidator, extract_validator, trim_ows};

const DEFAULT_CHUNKS: usize = 4;
const DEFAULT_CONCURRENCY: usize = 4;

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

impl<R, C: Clone, O, M: ExecutionMode> ChunkEngineProvider<R, C, O, M> for HttpEngine<R, C, O, M> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PartSizing {
    Chunks(usize),
    ChunkBytes(u64),
}

#[derive(Clone, Debug)]
struct DownloadConfig {
    probe: Probe,
    sizing: PartSizing,
    concurrency: Option<usize>,
    max_bytes: Option<u64>,
    validator: Validator,
    retry: Option<RetryConfig>,
    no_decompression: bool,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(DEFAULT_CHUNKS),
            concurrency: None,
            max_bytes: None,
            validator: Validator::Strong,
            retry: None,
            no_decompression: false,
        }
    }
}

impl DownloadConfig {
    fn validate(&self) -> Result<(), AioductError> {
        let field = match self.sizing {
            PartSizing::Chunks(0) => "chunks",
            PartSizing::ChunkBytes(0) => "chunk_bytes",
            _ if self.concurrency == Some(0) => "concurrency",
            _ => return Ok(()),
        };
        Err(AioductError::ZeroLimit { field })
    }

    fn effective_concurrency(&self) -> usize {
        self.concurrency.unwrap_or(match self.sizing {
            PartSizing::Chunks(n) => n,
            PartSizing::ChunkBytes(_) => DEFAULT_CONCURRENCY,
        })
    }

    /// Inclusive end offset for the initial `Probe::Get` `Range: bytes=0-{end}`
    /// header.
    fn probe_get_end(&self) -> u64 {
        match self.sizing {
            PartSizing::Chunks(_) => 0,
            PartSizing::ChunkBytes(size) => {
                let desired_end = size - 1;
                match self.max_bytes {
                    Some(0) => 0,
                    Some(limit) => desired_end.min(limit - 1),
                    None => desired_end,
                }
            }
        }
    }
}

/// Outcome of probing a target URL with `HEAD` to choose between parallel
/// byte-range requests and a single-`GET` fallback.
#[derive(Debug, PartialEq, Eq)]
enum HeadProbe {
    /// Target advertised `Accept-Ranges: bytes` with a positive `Content-Length`
    /// and a qualifying validator.
    Ranged {
        total_size: u64,
        encodings: Vec<String>,
        validator: SelectedValidator,
    },
    /// Fall back to a single `GET` request (non-200/203 `HEAD`, missing
    /// `Accept-Ranges: bytes`, missing/zero `Content-Length`, or missing
    /// qualifying strong validator).
    FallbackGet,
}

/// Parse `Accept-Ranges` header fields per RFC 9110 §§5.6.1.2, 5.6.3, 14.1,
/// and 14.3.
///
/// Splits list elements at the byte level and trims only RFC 9110 OWS
/// (`SP`/`HTAB`) so non-UTF-8 `obs-text` in an extension range unit cannot
/// hide a `"none"` token on the same header line and non-OWS whitespace (such
/// as U+00A0) cannot masquerade as OWS.
//= references/rfc/rfc9110.txt#section-14.1
//# All range unit names are case-insensitive and ought to be registered
//# within the "HTTP Range Unit Registry", as defined in Section 16.5.1.
//
//= references/rfc/rfc9110.txt#section-14.3
//# A server that does not support any kind of range request for the
//# target resource MAY send
//#
//# Accept-Ranges: none
//#
//# to advise the client not to attempt a range request on the same
//# request path.  The range unit "none" is reserved for this purpose.
fn accept_ranges_supports_bytes(headers: &HeaderMap) -> bool {
    let mut has_bytes = false;
    for token in headers
        .get_all(ACCEPT_RANGES)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(trim_ows)
    {
        if token.eq_ignore_ascii_case(b"none") {
            return false;
        }
        if token.eq_ignore_ascii_case(b"bytes") {
            has_bytes = true;
        }
    }
    has_bytes
}

/// Classify a `HEAD` probe response for parallel chunk downloading.
///
/// Only `200 OK` and `203 Non-Authoritative Information` carry complete
/// representation metadata suitable for ranged splitting (RFC 9110 §§15.3.1,
/// 15.3.4; `206` carries a partial `Content-Length`, and `204`/`205` have no
/// representation body). If `max_bytes` is configured and a `200`/`203` `HEAD`
/// advertises a `Content-Length` exceeding `max_bytes`, fails immediately with
/// [`AioductError::DownloadTooLarge`]. Otherwise, any non-200/203 status,
/// missing `Accept-Ranges: bytes` or `none` (RFC 9110 §14.3), missing/zero/
/// conflicting `Content-Length` (RFC 9110 §8.6), or missing qualifying strong
/// validator (RFC 9110 §§8.8.1, 13.1.5, 15.3.7.3) falls back to a single `GET`.
fn classify_head_probe(
    status: StatusCode,
    headers: &HeaderMap,
    validator_policy: Validator,
    max_bytes: Option<u64>,
    now: UnixTime,
) -> Result<HeadProbe, AioductError> {
    if !matches!(
        status,
        StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
    ) {
        return Ok(HeadProbe::FallbackGet);
    }

    let content_length = parse_content_length(headers, "HEAD response")
        .ok()
        .flatten();

    if let (Some(len), Some(limit)) = (content_length, max_bytes)
        && len > limit
    {
        return Err(AioductError::DownloadTooLarge {
            limit_bytes: limit,
            actual_bytes: Some(len),
        });
    }

    if !accept_ranges_supports_bytes(headers) {
        return Ok(HeadProbe::FallbackGet);
    }

    let Some(total_size) = content_length.filter(|&len| len > 0) else {
        return Ok(HeadProbe::FallbackGet);
    };

    let Some(validator) = extract_validator(headers, validator_policy, now) else {
        return Ok(HeadProbe::FallbackGet);
    };

    Ok(HeadProbe::Ranged {
        total_size,
        encodings: parse_content_encodings(headers),
        validator,
    })
}

/// Classify a `HEAD` probe response and drain any empty trailing `END_STREAM`
/// frame (such as split-frame HTTP/2 `HEAD`) without buffering unexpected body
/// bytes.
async fn finish_head_probe<B>(
    head_resp: Response<B>,
    validator_policy: Validator,
    max_bytes: Option<u64>,
    now: UnixTime,
) -> Result<HeadProbe, AioductError>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    let url = head_resp.url().clone();
    let probe = classify_head_probe(
        head_resp.status(),
        head_resp.headers(),
        validator_policy,
        max_bytes,
        now,
    )
    .map_err(|err| err.with_url(url));
    let _ = head_resp
        .into_buffered_with_limit::<crate::mode::SendMode>(0, "HEAD probe")
        .await;
    probe
}

/// Inclusive byte range `[start, end]` requested for a single chunk within a
/// representation of known size `total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedChunkRange {
    start: u64,
    end: u64,
    total: u64,
}

impl ExpectedChunkRange {
    //= references/rfc/rfc9110.txt#section-14.1.1
    //# An int-range is invalid if the last-pos value is present and less
    //# than the first-pos.
    fn new(start: u64, end: u64, total: u64) -> Result<Self, AioductError> {
        if start > end || end >= total {
            return Err(AioductError::ChunkDownload(
                ChunkDownloadError::InvalidRange { start, end, total },
            ));
        }
        Ok(Self { start, end, total })
    }

    fn start(self) -> u64 {
        self.start
    }

    fn end(self) -> u64 {
        self.end
    }

    fn total(self) -> u64 {
        self.total
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //# In the byte-range syntax, first-pos, last-pos, and suffix-length are
    //# expressed as decimal number of octets.  Since there is no predefined
    //# limit to the length of content, recipients MUST anticipate
    //# potentially large decimal numerals and prevent parsing errors due to
    //# integer conversion overflows.
    fn len(self) -> u64 {
        // `new` guarantees `start <= end < total <= u64::MAX`, so `end - start + 1`
        // cannot overflow `u64` and is always at least 1.
        (self.end - self.start) + 1
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //# The first-pos value in a bytes int-range gives the offset of the
    //# first byte in a range.  The last-pos value gives the offset of the
    //# last byte in the range; that is, the byte positions specified are
    //# inclusive.  Byte offsets start at zero.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.2
    //# A
    //# client that cannot process a "multipart/byteranges" response MUST NOT
    //# generate a request that asks for multiple ranges.
    fn range_header_value(self) -> Result<HeaderValue, AioductError> {
        HeaderValue::from_str(&format!("bytes={}-{}", self.start, self.end))
            .map_err(|e| AioductError::InvalidHeader(format!("invalid Range header: {e}")))
    }
}

/// Lazy iterator yielding logical byte ranges for a download.
#[derive(Clone, Copy, Debug)]
struct RangePlanIter {
    total: u64,
    count: u64,
    step: u64,
    next: u64,
}

impl RangePlanIter {
    fn remaining(&self) -> u64 {
        self.count.saturating_sub(self.next)
    }
}

impl Iterator for RangePlanIter {
    type Item = ExpectedChunkRange;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.count {
            return None;
        }
        let i = self.next;
        self.next += 1;
        // Every non-final boundary is strictly below total, including
        // when total is u64::MAX. The final part absorbs the remainder.
        let start = i * self.step;
        let end = if i + 1 == self.count {
            self.total - 1
        } else {
            start + self.step - 1
        };
        Some(ExpectedChunkRange {
            start,
            end,
            total: self.total,
        })
    }
}

/// Yield logical parts on demand. A GET probe is a prefix of the first
/// part, so both probe methods use the same boundaries and retry units.
fn plan_ranges(total: u64, sizing: PartSizing) -> RangePlanIter {
    let (count, step) = match sizing {
        PartSizing::Chunks(n) => {
            let count = (n as u64).min(total);
            (count, total / count.max(1))
        }
        PartSizing::ChunkBytes(size) => (total.div_ceil(size), size),
    };
    RangePlanIter {
        total,
        count,
        step,
        next: 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedSinglePart206 {
    first: u64,
    last: u64,
    len: u64,
    complete_length: Option<u64>,
}

//= references/rfc/rfc9110.txt#section-15.3.7
//# A client MUST inspect a 206 response's Content-Type and Content-Range
//# field(s) to determine what parts are enclosed and whether additional
//# requests are needed.
fn parse_single_part_content_range(
    headers: &HeaderMap,
) -> Result<ParsedSinglePart206, AioductError> {
    if is_multipart_byteranges(headers) {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::UnexpectedMultipartByteRanges,
        ));
    }

    let mut content_ranges = headers.get_all(CONTENT_RANGE).iter();
    let header_value = content_ranges.next().ok_or_else(|| {
        AioductError::ChunkDownload(ChunkDownloadError::InvalidContentRange {
            kind: ContentRangeErrorKind::Missing,
            raw: None,
        })
    })?;
    if content_ranges.next().is_some() {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Multiple,
                raw: None,
            },
        ));
    }

    let raw_range = std::str::from_utf8(header_value.as_bytes()).map_err(|_| {
        AioductError::ChunkDownload(ChunkDownloadError::InvalidContentRange {
            kind: ContentRangeErrorKind::NonUtf8,
            raw: Some(header_value.as_bytes().escape_ascii().to_string()),
        })
    })?;
    let parsed = ContentRange::parse(raw_range).ok_or_else(|| {
        AioductError::ChunkDownload(ChunkDownloadError::InvalidContentRange {
            kind: ContentRangeErrorKind::Invalid,
            raw: Some(raw_range.to_owned()),
        })
    })?;
    let Some((first, last)) = parsed.byte_range() else {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Invalid,
                raw: Some(raw_range.to_owned()),
            },
        ));
    };
    let Some(len) = parsed.byte_len() else {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Overflow,
                raw: Some(raw_range.to_owned()),
            },
        ));
    };

    Ok(ParsedSinglePart206 {
        first,
        last,
        len,
        complete_length: parsed.complete_length(),
    })
}

//= references/rfc/rfc9110.txt#section-15.3.7
//# A Content-Length header field present in a 206 response indicates the
//# number of octets in the content of this message, which is usually not
//# the complete length of the selected representation.  Each
//# Content-Range header field includes information about the selected
//# representation's complete length.
fn validate_single_part_content_length(
    headers: &HeaderMap,
    expected_len: u64,
    context: &str,
) -> Result<(), AioductError> {
    let label = format!("{context} 206 response");
    if let Some(content_length) = parse_content_length(headers, &label)?
        && content_length != expected_len
    {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::ContentLengthMismatch {
                expected: expected_len,
                actual: content_length,
            },
        ));
    }
    Ok(())
}

/// Validate headers of an initial `Probe::Get` `206 Partial Content` response
/// against the requested inclusive prefix `[0, probe_end]`.
fn validate_probe_get_headers(
    headers: &HeaderMap,
    probe_end: u64,
) -> Result<ParsedSinglePart206, AioductError> {
    let parsed = parse_single_part_content_range(headers)?;
    if parsed.first != 0 || parsed.last > probe_end {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::ContentRangeSpanMismatch {
                expected_start: 0,
                expected_end: probe_end,
                actual_start: parsed.first,
                actual_end: parsed.last,
            },
        ));
    }
    validate_single_part_content_length(headers, parsed.len, "probe")?;
    Ok(parsed)
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedPartHeaders {
    last: u64,
    len: u64,
    encodings: Vec<String>,
}

/// Validate headers of a single-part `206 Partial Content` chunk response
/// against the requested inclusive byte span, known representation size, and
/// selected strong validator (RFC 9110 §§14.4, 14.6, 15.3.7, 15.3.7.3).
///
/// Accepts either the full requested range or a valid RFC 9110 §15.3.7 prefix
/// subrange (`first == expected.start && expected.start <= last <= expected.end`),
/// returning the validated end offset, exact byte length, and normalized
/// `Content-Encoding` list.
fn validate_part_headers(
    headers: &HeaderMap,
    expected: ExpectedChunkRange,
    validator: &SelectedValidator,
    now: UnixTime,
) -> Result<ValidatedPartHeaders, AioductError> {
    let parsed = parse_single_part_content_range(headers)?;

    // Check strong validator before comparing span/complete_length so a 206
    // from a replaced object that also changed size surfaces ValidatorMismatch
    // rather than a Content-Range span or total mismatch.
    validator.validate_part_headers(headers, now)?;

    if parsed.first != expected.start || parsed.last > expected.end {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::ContentRangeSpanMismatch {
                expected_start: expected.start,
                expected_end: expected.end,
                actual_start: parsed.first,
                actual_end: parsed.last,
            },
        ));
    }

    if let Some(total) = parsed.complete_length
        && total != expected.total
    {
        return Err(AioductError::ChunkDownload(
            ChunkDownloadError::ContentRangeTotalMismatch {
                expected: expected.total,
                actual: total,
            },
        ));
    }

    validate_single_part_content_length(headers, parsed.len, "chunk")?;

    Ok(ValidatedPartHeaders {
        last: parsed.last,
        len: parsed.len,
        encodings: parse_content_encodings(headers),
    })
}

#[cfg(test)]
mod tests {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, DATE, ETAG, LAST_MODIFIED};

    use super::*;

    const TEST_NOW: UnixTime = UnixTime::from_secs(1_796_947_200);

    fn classify_head_probe(
        status: StatusCode,
        headers: &HeaderMap,
        validator_policy: Validator,
        max_bytes: Option<u64>,
    ) -> Result<HeadProbe, AioductError> {
        super::classify_head_probe(status, headers, validator_policy, max_bytes, TEST_NOW)
    }

    fn validate_part_headers(
        headers: &HeaderMap,
        expected: ExpectedChunkRange,
        validator: &SelectedValidator,
    ) -> Result<ValidatedPartHeaders, AioductError> {
        super::validate_part_headers(headers, expected, validator, TEST_NOW)
    }

    #[test]
    fn classify_head_probe_ranged_for_200_and_203_with_strong_validator() {
        for status in [StatusCode::OK, StatusCode::NON_AUTHORITATIVE_INFORMATION] {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_RANGES, "Bytes".parse().unwrap());
            headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());
            headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
            headers.insert(ETAG, "\"v1\"".parse().unwrap());

            assert_eq!(
                classify_head_probe(status, &headers, Validator::Strong, None).unwrap(),
                HeadProbe::Ranged {
                    total_size: 1024,
                    encodings: vec!["gzip".to_owned()],
                    validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\"")),
                }
            );
        }
    }

    #[test]
    fn classify_head_probe_falls_back_without_strong_validator_unless_disabled() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());

        assert_eq!(
            classify_head_probe(StatusCode::OK, &headers, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );
        assert_eq!(
            classify_head_probe(StatusCode::OK, &headers, Validator::StrongEtag, None).unwrap(),
            HeadProbe::FallbackGet
        );
        assert_eq!(
            classify_head_probe(StatusCode::OK, &headers, Validator::None, None).unwrap(),
            HeadProbe::Ranged {
                total_size: 1024,
                encodings: Vec::new(),
                validator: SelectedValidator::Unvalidated,
            }
        );

        // Strong Last-Modified (Date >= Last-Modified + 60s) qualifies under Validator::Strong.
        headers.insert(
            LAST_MODIFIED,
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        headers.insert(DATE, "Wed, 21 Oct 2015 07:29:02 GMT".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &headers, Validator::Strong, None).unwrap(),
            HeadProbe::Ranged {
                total_size: 1024,
                encodings: Vec::new(),
                validator: SelectedValidator::StrongLastModified(HeaderValue::from_static(
                    "Wed, 21 Oct 2015 07:28:00 GMT",
                )),
            }
        );
        assert_eq!(
            classify_head_probe(StatusCode::OK, &headers, Validator::StrongEtag, None).unwrap(),
            HeadProbe::FallbackGet
        );
    }

    #[test]
    fn classify_head_probe_enforces_max_bytes_only_on_200_and_203() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, "2048".parse().unwrap());

        for status in [StatusCode::OK, StatusCode::NON_AUTHORITATIVE_INFORMATION] {
            let err =
                classify_head_probe(status, &headers, Validator::Strong, Some(1024)).unwrap_err();
            assert!(matches!(
                err,
                AioductError::DownloadTooLarge {
                    limit_bytes: 1024,
                    actual_bytes: Some(2048),
                }
            ));
        }

        // A 403 error body's Content-Length must NOT trigger DownloadTooLarge.
        assert_eq!(
            classify_head_probe(
                StatusCode::FORBIDDEN,
                &headers,
                Validator::Strong,
                Some(1024)
            )
            .unwrap(),
            HeadProbe::FallbackGet
        );
    }

    #[test]
    fn classify_head_probe_falls_back_on_non_ranged_and_rejected_statuses() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        headers.insert(ETAG, "\"v1\"".parse().unwrap());

        for status in [
            StatusCode::NO_CONTENT,
            StatusCode::RESET_CONTENT,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::FOUND,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::NOT_IMPLEMENTED,
        ] {
            assert_eq!(
                classify_head_probe(status, &headers, Validator::Strong, None).unwrap(),
                HeadProbe::FallbackGet,
                "status {status} should fall back to single GET"
            );
        }
    }

    //= references/rfc/rfc9110.txt#section-14.1
    //= type=test
    //# All range unit names are case-insensitive and ought to be registered
    //# within the "HTTP Range Unit Registry", as defined in Section 16.5.1.
    //
    //= references/rfc/rfc9110.txt#section-14.3
    //= type=test
    //# A server that does not support any kind of range request for the
    //# target resource MAY send
    //#
    //# Accept-Ranges: none
    //#
    //# to advise the client not to attempt a range request on the same
    //# request path.  The range unit "none" is reserved for this purpose.
    #[test]
    fn classify_head_probe_falls_back_when_accept_ranges_missing_or_contains_none() {
        let mut no_ranges = HeaderMap::new();
        no_ranges.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        no_ranges.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &no_ranges, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut none_ranges = HeaderMap::new();
        none_ranges.insert(ACCEPT_RANGES, "none".parse().unwrap());
        none_ranges.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        none_ranges.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &none_ranges, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut bytes_and_none = HeaderMap::new();
        bytes_and_none.insert(ACCEPT_RANGES, "bytes, none".parse().unwrap());
        bytes_and_none.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        bytes_and_none.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &bytes_and_none, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut multi_headers = HeaderMap::new();
        multi_headers.append(ACCEPT_RANGES, "bytes".parse().unwrap());
        multi_headers.append(ACCEPT_RANGES, "none".parse().unwrap());
        multi_headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        multi_headers.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &multi_headers, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut multi_bytes_second = HeaderMap::new();
        multi_bytes_second.append(ACCEPT_RANGES, "custom".parse().unwrap());
        multi_bytes_second.append(ACCEPT_RANGES, "bytes".parse().unwrap());
        multi_bytes_second.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        multi_bytes_second.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &multi_bytes_second, Validator::Strong, None)
                .unwrap(),
            HeadProbe::Ranged {
                total_size: 1024,
                encodings: Vec::new(),
                validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\"")),
            }
        );

        // RFC 9110 §5.6.1.2 + §5.6.3 + §14.1: OWS (SP/HTAB) and empty list elements
        // are allowed; case-insensitive BYTES/NONE are recognized.
        let mut ows_and_empty = HeaderMap::new();
        ows_and_empty.insert(ACCEPT_RANGES, " , \tBYTES\t , ".parse().unwrap());
        ows_and_empty.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        ows_and_empty.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &ows_and_empty, Validator::Strong, None).unwrap(),
            HeadProbe::Ranged {
                total_size: 1024,
                encodings: Vec::new(),
                validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\"")),
            }
        );

        // Non-OWS Unicode whitespace (U+00A0 NBSP = 0xC2 0xA0) must NOT be trimmed as OWS.
        let mut nbsp_bytes = HeaderMap::new();
        nbsp_bytes.insert(
            ACCEPT_RANGES,
            HeaderValue::from_bytes(b"\xC2\xA0bytes").unwrap(),
        );
        nbsp_bytes.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        nbsp_bytes.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &nbsp_bytes, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        // Non-UTF-8 obs-text in another element must NOT hide a `none` token on the same line.
        let mut obs_with_none = HeaderMap::new();
        obs_with_none.append(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        obs_with_none.append(
            ACCEPT_RANGES,
            HeaderValue::from_bytes(b"custom\xff, NONE").unwrap(),
        );
        obs_with_none.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        obs_with_none.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &obs_with_none, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );
    }

    #[test]
    fn classify_head_probe_falls_back_on_missing_zero_invalid_or_conflicting_content_length() {
        let mut missing_cl = HeaderMap::new();
        missing_cl.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        missing_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &missing_cl, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut zero_cl = HeaderMap::new();
        zero_cl.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        zero_cl.insert(CONTENT_LENGTH, "0".parse().unwrap());
        zero_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &zero_cl, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut signed_cl = HeaderMap::new();
        signed_cl.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        signed_cl.insert(CONTENT_LENGTH, "+1024".parse().unwrap());
        signed_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &signed_cl, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut conflicting_cl = HeaderMap::new();
        conflicting_cl.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        conflicting_cl.append(CONTENT_LENGTH, "1024".parse().unwrap());
        conflicting_cl.append(CONTENT_LENGTH, "2048".parse().unwrap());
        conflicting_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &conflicting_cl, Validator::Strong, None).unwrap(),
            HeadProbe::FallbackGet
        );

        let mut duplicate_equal_cl = HeaderMap::new();
        duplicate_equal_cl.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        duplicate_equal_cl.append(CONTENT_LENGTH, "1024".parse().unwrap());
        duplicate_equal_cl.append(CONTENT_LENGTH, "1024".parse().unwrap());
        duplicate_equal_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &duplicate_equal_cl, Validator::Strong, None)
                .unwrap(),
            HeadProbe::Ranged {
                total_size: 1024,
                encodings: Vec::new(),
                validator: SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\"")),
            }
        );
    }

    //= references/rfc/rfc9110.txt#section-14.1.1
    //= type=test
    //# An int-range is invalid if the last-pos value is present and less
    //# than the first-pos.
    //
    //= references/rfc/rfc9110.txt#section-14.1.2
    //= type=test
    //# The first-pos value in a bytes int-range gives the offset of the
    //# first byte in a range.  The last-pos value gives the offset of the
    //# last byte in the range; that is, the byte positions specified are
    //# inclusive.  Byte offsets start at zero.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.2
    //= type=test
    //# A
    //# client that cannot process a "multipart/byteranges" response MUST NOT
    //# generate a request that asks for multiple ranges.
    #[test]
    fn plan_ranges_supports_chunks_and_chunk_bytes_modes() {
        let ranges = |total, sizing| {
            plan_ranges(total, sizing)
                .map(|r| (r.start(), r.end()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ranges(100, PartSizing::Chunks(4)),
            [(0, 24), (25, 49), (50, 74), (75, 99)]
        );
        assert_eq!(ranges(10, PartSizing::Chunks(3)), [(0, 2), (3, 5), (6, 9)]);
        assert_eq!(ranges(3, PartSizing::Chunks(10)), [(0, 0), (1, 1), (2, 2)]);
        assert_eq!(
            ranges(10, PartSizing::ChunkBytes(4)),
            [(0, 3), (4, 7), (8, 9)]
        );
        assert!(ranges(0, PartSizing::Chunks(1)).is_empty());

        // Single-range header formatting and boundary validation (RFC 9110 §§14.1.1, 14.1.2).
        let first = ExpectedChunkRange::new(0, 499, 1000).unwrap();
        assert_eq!(first.len(), 500);
        assert_eq!(
            first.range_header_value().unwrap(),
            HeaderValue::from_static("bytes=0-499")
        );
        assert!(ExpectedChunkRange::new(5, 4, 10).is_err());
        assert!(ExpectedChunkRange::new(0, 10, 10).is_err());
        assert!(ExpectedChunkRange::new(0, 0, 0).is_err());
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //= type=test
    //# In the byte-range syntax, first-pos, last-pos, and suffix-length are
    //# expressed as decimal number of octets.  Since there is no predefined
    //# limit to the length of content, recipients MUST anticipate
    //# potentially large decimal numerals and prevent parsing errors due to
    //# integer conversion overflows.
    #[test]
    fn tiny_parts_are_planned_lazily_even_for_large_objects() {
        let mut ranges = plan_ranges(u64::MAX, PartSizing::ChunkBytes(1));
        assert_eq!(ranges.next().unwrap().start(), 0);
        assert_eq!(ranges.next().unwrap().end(), 1);
        let huge = plan_ranges(u64::MAX, PartSizing::ChunkBytes(u64::MAX - 1));
        assert_eq!(huge.last().unwrap().len(), 1);
    }

    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A client MUST inspect a 206 response's Content-Type and Content-Range
    //# field(s) to determine what parts are enclosed and whether additional
    //# requests are needed.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A Content-Length header field present in a 206 response indicates the
    //# number of octets in the content of this message, which is usually not
    //# the complete length of the selected representation.  Each
    //# Content-Range header field includes information about the selected
    //# representation's complete length.
    #[test]
    fn validate_part_headers_checks_prefix_subrange_total_multipart_validator_and_cl() {
        let range = ExpectedChunkRange::new(4, 7, 12).unwrap();
        let validator = SelectedValidator::StrongEtag(HeaderValue::from_static("\"v1\""));

        // Exact match with known total and matching Content-Length + ETag.
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        ok_headers.insert(CONTENT_LENGTH, "4".parse().unwrap());
        ok_headers.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            validate_part_headers(&ok_headers, range, &validator).unwrap(),
            ValidatedPartHeaders {
                last: 7,
                len: 4,
                encodings: Vec::new(),
            }
        );

        // RFC 9110 §15.3.7 prefix subrange (`bytes 4-5/12` for requested `4-7`).
        let mut prefix = HeaderMap::new();
        prefix.insert(CONTENT_RANGE, "bytes 4-5/12".parse().unwrap());
        prefix.insert(CONTENT_LENGTH, "2".parse().unwrap());
        prefix.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            validate_part_headers(&prefix, range, &validator).unwrap(),
            ValidatedPartHeaders {
                last: 5,
                len: 2,
                encodings: Vec::new(),
            }
        );

        // Unknown complete length (`*`) with matching span and omitted Content-Length.
        let mut wildcard_total = HeaderMap::new();
        wildcard_total.insert(CONTENT_RANGE, "Bytes 4-7/*".parse().unwrap());
        wildcard_total.insert(ETAG, "\"v1\"".parse().unwrap());
        assert_eq!(
            validate_part_headers(&wildcard_total, range, &validator).unwrap(),
            ValidatedPartHeaders {
                last: 7,
                len: 4,
                encodings: Vec::new(),
            }
        );

        // Missing Content-Range.
        assert!(
            validate_part_headers(&HeaderMap::new(), range, &validator)
                .unwrap_err()
                .to_string()
                .contains("missing required Content-Range")
        );

        // Duplicate Content-Range (RFC 9110 §5.3).
        let mut duplicate = HeaderMap::new();
        duplicate.append(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        duplicate.append(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        assert!(
            validate_part_headers(&duplicate, range, &validator)
                .unwrap_err()
                .to_string()
                .contains("multiple Content-Range")
        );

        // Non-UTF-8 Content-Range surfaces structured InvalidContentRange(NonUtf8).
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            CONTENT_RANGE,
            HeaderValue::from_bytes(b"bytes 4-7/\xff").unwrap(),
        );
        let non_utf8_err = validate_part_headers(&non_utf8, range, &validator).unwrap_err();
        assert!(
            matches!(
                non_utf8_err.chunk_download(),
                Some(ChunkDownloadError::InvalidContentRange {
                    kind: ContentRangeErrorKind::NonUtf8,
                    ..
                })
            ),
            "expected InvalidContentRange(NonUtf8), got: {non_utf8_err:?}"
        );

        // Wrong start (`0-3`), skipped start (`5-7`), and past-end (`4-8`) rejected.
        for bad_span in ["bytes 0-3/12", "bytes 5-7/12", "bytes 4-8/12"] {
            let mut bad = HeaderMap::new();
            bad.insert(CONTENT_RANGE, bad_span.parse().unwrap());
            bad.insert(ETAG, "\"v1\"".parse().unwrap());
            assert!(
                validate_part_headers(&bad, range, &validator)
                    .unwrap_err()
                    .to_string()
                    .contains("Content-Range mismatch"),
                "expected mismatch for `{bad_span}`"
            );
        }

        // Mismatched total length.
        let mut wrong_total = HeaderMap::new();
        wrong_total.insert(CONTENT_RANGE, "bytes 4-7/20".parse().unwrap());
        wrong_total.insert(ETAG, "\"v1\"".parse().unwrap());
        assert!(
            validate_part_headers(&wrong_total, range, &validator)
                .unwrap_err()
                .to_string()
                .contains("Content-Range total mismatch")
        );

        // Unsatisfied Content-Range (`bytes */12`) rejected on 206.
        let mut unsatisfied = HeaderMap::new();
        unsatisfied.insert(CONTENT_RANGE, "bytes */12".parse().unwrap());
        assert!(
            validate_part_headers(&unsatisfied, range, &validator)
                .unwrap_err()
                .to_string()
                .contains("invalid Content-Range")
        );

        // Mismatched ETag rejected with ValidatorMismatch.
        let mut wrong_etag = HeaderMap::new();
        wrong_etag.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        wrong_etag.insert(ETAG, "\"v2\"".parse().unwrap());
        assert!(
            validate_part_headers(&wrong_etag, range, &validator)
                .unwrap_err()
                .is_validator_mismatch()
        );

        // Multipart/byteranges rejected (RFC 9110 §15.3.7.2).
        for media_type in [
            "multipart/byteranges; boundary=SEP",
            "Multipart/Byteranges; boundary=SEP",
            "multipart/x-byteranges; boundary=SEP",
        ] {
            let mut multipart_only = HeaderMap::new();
            multipart_only.insert(CONTENT_TYPE, media_type.parse().unwrap());
            assert!(
                validate_part_headers(&multipart_only, range, &validator)
                    .unwrap_err()
                    .to_string()
                    .contains("multipart/byteranges")
            );
        }

        // Content-Length mismatch against subrange length.
        let mut wrong_cl = HeaderMap::new();
        wrong_cl.insert(CONTENT_RANGE, "bytes 4-5/12".parse().unwrap());
        wrong_cl.insert(CONTENT_LENGTH, "4".parse().unwrap());
        wrong_cl.insert(ETAG, "\"v1\"".parse().unwrap());
        assert!(
            validate_part_headers(&wrong_cl, range, &validator)
                .unwrap_err()
                .to_string()
                .contains("Content-Length mismatch")
        );

        // Changed validator AND changed size/span surfaces ValidatorMismatch.
        let mut replaced_resized = HeaderMap::new();
        replaced_resized.insert(CONTENT_RANGE, "bytes 4-9/99".parse().unwrap());
        replaced_resized.insert(ETAG, "\"v2\"".parse().unwrap());
        let err = validate_part_headers(&replaced_resized, range, &validator).unwrap_err();
        assert!(
            matches!(
                err,
                AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
                    header: ValidatorHeader::Etag,
                    kind: ValidatorMismatchKind::ValueMismatch,
                    ref expected,
                    actual: Some(ref actual),
                }) if expected == "\"v1\"" && actual == "\"v2\""
            ),
            "expected ValidatorMismatch when replaced object also changed size, got: {err:?}"
        );
    }

    #[test]
    fn validate_part_headers_distinguishes_utf8_non_ascii_from_non_utf8_content_range() {
        let range = ExpectedChunkRange::new(0, 99, 200).unwrap();

        let mut utf8_non_ascii = HeaderMap::new();
        utf8_non_ascii.insert(
            CONTENT_RANGE,
            HeaderValue::from_bytes("bytes 0-99/é".as_bytes()).unwrap(),
        );
        let err = validate_part_headers(&utf8_non_ascii, range, &SelectedValidator::Unvalidated)
            .unwrap_err();
        assert_eq!(
            err,
            AioductError::ChunkDownload(ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::Invalid,
                raw: Some("bytes 0-99/é".to_owned()),
            })
        );

        let mut bad_a = HeaderMap::new();
        bad_a.insert(
            CONTENT_RANGE,
            HeaderValue::from_bytes(b"bytes 0-99/\xfe").unwrap(),
        );
        let mut bad_b = HeaderMap::new();
        bad_b.insert(
            CONTENT_RANGE,
            HeaderValue::from_bytes(b"bytes 0-99/\xff").unwrap(),
        );
        let err_a =
            validate_part_headers(&bad_a, range, &SelectedValidator::Unvalidated).unwrap_err();
        let err_b =
            validate_part_headers(&bad_b, range, &SelectedValidator::Unvalidated).unwrap_err();
        assert_eq!(
            err_a,
            AioductError::ChunkDownload(ChunkDownloadError::InvalidContentRange {
                kind: ContentRangeErrorKind::NonUtf8,
                raw: Some(r"bytes 0-99/\xfe".to_owned()),
            })
        );
        assert_ne!(err_a, err_b);
    }

    #[test]
    fn download_config_defaults_and_probe_get_end() {
        let cfg = DownloadConfig::default();
        assert_eq!(cfg.probe, Probe::Head);
        assert_eq!(cfg.validator, Validator::Strong);
        assert_eq!(cfg.effective_concurrency(), 4);
        assert_eq!(cfg.probe_get_end(), 0);

        let fixed = DownloadConfig {
            sizing: PartSizing::ChunkBytes(16 << 20),
            ..DownloadConfig::default()
        };
        assert_eq!(fixed.effective_concurrency(), 4);
        assert_eq!(fixed.probe_get_end(), (16 << 20) - 1);

        let capped = DownloadConfig {
            sizing: PartSizing::ChunkBytes(16 << 20),
            max_bytes: Some(1024),
            ..DownloadConfig::default()
        };
        assert_eq!(capped.probe_get_end(), 1023);

        let zero_cap = DownloadConfig {
            sizing: PartSizing::ChunkBytes(16 << 20),
            max_bytes: Some(0),
            ..DownloadConfig::default()
        };
        assert_eq!(zero_cap.probe_get_end(), 0);
    }
}
