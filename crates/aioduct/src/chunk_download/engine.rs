use std::future::Future;
use std::mem;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::{HeaderValue, Method, StatusCode, Uri};
use http_body::Body;
use http_body_util::BodyExt;

use crate::core::time::UnixTime;
use crate::decompress::{AcceptEncoding, decompress_slice, parse_content_encodings};
use crate::error::{AioductError, ChunkDownloadError};
use crate::message_framing::parse_content_length;
use crate::response::Response;
use crate::retry::{RetryBudget, RetryConfig, RetryDecision, is_retryable_error};

use super::validator::{SelectedValidator, extract_validator};
use super::{
    DownloadConfig, ExpectedChunkRange, HeadProbe, Probe, finish_head_probe, plan_ranges,
    validate_part_headers, validate_probe_get_headers,
};

const MAX_INITIAL_FALLBACK_RESERVE: usize = 64 * 1024;

/// Distinguishes network/protocol body failures (eligible for per-part retry)
/// from destination sink failures (which must abort immediately without retry).
pub(super) enum StreamDisposition {
    Body(AioductError),
    Sink(AioductError),
}

/// Destination for a complete `200`/`203` response streamed frame by frame.
pub(super) trait FullResponseWriter {
    fn on_start(&mut self, content_length: Option<u64>, url: &Uri)
    -> Result<(), StreamDisposition>;
    fn on_frame(&mut self, offset: u64, data: Bytes, url: &Uri) -> Result<(), StreamDisposition>;
}

struct VecFullResponseWriter<'a>(&'a mut Vec<u8>);

impl FullResponseWriter for VecFullResponseWriter<'_> {
    fn on_start(
        &mut self,
        content_length: Option<u64>,
        url: &Uri,
    ) -> Result<(), StreamDisposition> {
        if let Some(len) = content_length {
            let reserve = usize::try_from(len)
                .unwrap_or(MAX_INITIAL_FALLBACK_RESERVE)
                .min(MAX_INITIAL_FALLBACK_RESERVE);
            self.0.try_reserve(reserve).map_err(|e| {
                StreamDisposition::Sink(
                    AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                        message: e.to_string(),
                    })
                    .with_url(url.clone()),
                )
            })?;
        }
        Ok(())
    }

    fn on_frame(&mut self, _offset: u64, data: Bytes, url: &Uri) -> Result<(), StreamDisposition> {
        self.0.try_reserve(data.len()).map_err(|e| {
            StreamDisposition::Sink(
                AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                    message: e.to_string(),
                })
                .with_url(url.clone()),
            )
        })?;
        self.0.extend_from_slice(&data);
        Ok(())
    }
}

/// Destination for a single logical range part's bytes.
pub(super) trait PartWriter {
    /// Called immediately before streaming a subrange starting at `part_written`
    /// bytes into the part, allowing buffered writers to discard partial bytes
    /// from an aborted prior attempt.
    fn on_subrange_start(&mut self, _part_written: u64) {}

    /// Accept one data frame at `part_offset` bytes from the start of this part
    /// and `object_offset` bytes from the start of the representation.
    fn write_frame(
        &mut self,
        part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError>;
}

struct SlicePartWriter<'a>(&'a mut [u8]);

impl PartWriter for SlicePartWriter<'_> {
    fn write_frame(
        &mut self,
        part_offset: u64,
        _object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        let start = part_offset as usize;
        let end = start + data.len();
        self.0[start..end].copy_from_slice(&data);
        Ok(())
    }
}

/// Request options passed to [`DownloadTransport::send_get`].
pub(crate) struct GetOptions {
    pub(super) range: Option<HeaderValue>,
    pub(super) if_range: Option<HeaderValue>,
    pub(super) no_decompression: bool,
    pub(super) max_bytes: Option<u64>,
}

/// Dispatch seam unifying `ChunkDownload` across `SendMode` and `LocalMode` on a
/// single RFC 9110 download engine.
pub(super) trait DownloadTransport {
    type Body: Body<Data = Bytes, Error = AioductError>;
    type Sleep: Future<Output = ()>;
    type RequestFut<'a>: Future<Output = Result<Response<Self::Body>, AioductError>> + 'a
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a>;

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a>;

    fn sleep(&self, duration: Duration) -> Self::Sleep;
    fn wall_now(&self) -> UnixTime;
    fn accept_encoding(&self) -> AcceptEncoding;
    fn default_retry(&self) -> Option<&RetryConfig>;
}

/// RAII guard over the caller-owned output buffer.
///
/// Any error or mid-flight future cancellation truncates `buf` back to
/// `orig_len`, leaving caller data untouched and hiding partial writes.
struct OutputGuard<'a> {
    buf: &'a mut Vec<u8>,
    orig_len: usize,
    committed: bool,
}

impl<'a> OutputGuard<'a> {
    fn new(buf: &'a mut Vec<u8>) -> Self {
        let orig_len = buf.len();
        Self {
            buf,
            orig_len,
            committed: false,
        }
    }

    fn commit(&mut self) -> u64 {
        self.committed = true;
        (self.buf.len() - self.orig_len) as u64
    }
}

impl Drop for OutputGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.buf.truncate(self.orig_len);
        }
    }
}

/// Policy for a `206` part that omits `Content-Encoding` (RFC 9110 §15.3.7).
//= references/rfc/rfc9110.txt#section-15.3.7
//# A sender that generates a 206 response to a request with an If-Range
//# header field SHOULD NOT generate other representation header fields
//# beyond those required because the client already has a prior response
//# containing those header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OmittedEncodingPolicy {
    /// Prior probe already established `Content-Encoding` and `If-Range` was
    /// sent, so an omitted `Content-Encoding` on a `206` inherits the probe's
    /// encoding list.
    InheritProbe,
    /// Every `206` part must explicitly match the agreed `Content-Encoding`.
    RequireExplicit,
}

impl OmittedEncodingPolicy {
    fn for_plan(validator: &SelectedValidator, probe_established: bool) -> Self {
        if validator.sends_if_range() && probe_established {
            Self::InheritProbe
        } else {
            Self::RequireExplicit
        }
    }
}

/// How `fetch_part_with` should react when a `206` part carries a decodable
/// `Content-Encoding` while no encoding was established by the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EncodedPartPolicy {
    /// Stream raw encoded bytes into the part writer (used when reassembling
    /// into memory for post-assembly decompression or when decompression is
    /// disabled).
    StreamRaw,
    /// Abort before writing raw compressed frames to the writer and signal a
    /// decoded single-`GET` fallback.
    FallbackDecodedGet,
}

pub(super) struct PartPolicy<'a> {
    pub(super) probe_url: &'a Uri,
    pub(super) validator: &'a SelectedValidator,
    pub(super) probe_encodings: Option<&'a [String]>,
    pub(super) omitted_encoding: OmittedEncodingPolicy,
    pub(super) encoded_part: EncodedPartPolicy,
}

pub(super) struct InitialPartResponse<B> {
    resp: Response<B>,
    sub_len: u64,
    encodings: Vec<String>,
    attempt: u32,
}

struct PartTask<'buf, B> {
    range: ExpectedChunkRange,
    slice: &'buf mut [u8],
    initial_response: Option<InitialPartResponse<B>>,
}

pub(super) struct RangedPlan<B> {
    pub(super) probe_url: Uri,
    pub(super) total_size: u64,
    pub(super) validator: SelectedValidator,
    pub(super) initial_encodings: Option<Vec<String>>,
    pub(super) omitted_encoding: OmittedEncodingPolicy,
    pub(super) initial_part0: Option<InitialPartResponse<B>>,
}

pub(super) enum ProbeDecision<B> {
    Empty,
    FallbackGet {
        initial: Option<Box<Response<B>>>,
        attempt: u32,
    },
    SinglePart206 {
        resp: Box<Response<B>>,
        probe_url: Uri,
        total_size: u64,
        encodings: Vec<String>,
        attempt: u32,
    },
    Ranged(Box<RangedPlan<B>>),
}

pub(super) enum PartOutcome<B> {
    Completed {
        encodings: Vec<String>,
    },
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed {
        encodings: Vec<String>,
    },
}

enum RangedOutcome<B> {
    Assembled {
        encodings: Vec<String>,
    },
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed,
}

pub(super) struct DownloadCtx<'a, T> {
    pub(super) transport: &'a T,
    pub(super) url: &'a str,
    pub(super) config: &'a DownloadConfig,
}

fn attach_url_if_valid(err: AioductError, url: &str) -> AioductError {
    match url.parse::<Uri>() {
        Ok(uri) => err.with_url(uri),
        Err(_) => err,
    }
}

/// Whether `status` represents a complete representation response to `GET`
/// (RFC 9110 §§15.3.1, 15.3.4; explicitly excludes `206 Partial Content`).
pub(super) fn is_complete_representation_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
    )
}

/// Reconcile a `206` part's `Content-Encoding` list against the expected
/// representation encodings (RFC 9110 §§8.4, 15.3.7).
pub(super) fn reconcile_part_encodings(
    agreed: &mut Option<Vec<String>>,
    observed: Vec<String>,
    policy: OmittedEncodingPolicy,
    url: &Uri,
) -> Result<(), AioductError> {
    if policy == OmittedEncodingPolicy::InheritProbe && observed.is_empty() && agreed.is_some() {
        return Ok(());
    }
    match agreed {
        Some(expected) if *expected != observed => Err(AioductError::ChunkDownload(
            ChunkDownloadError::ContentEncodingMismatch {
                expected: expected.clone(),
                actual: observed,
            },
        )
        .with_url(url.clone())),
        Some(_) => Ok(()),
        None => {
            *agreed = Some(observed);
            Ok(())
        }
    }
}

// Like FinalizedRequestState's dispatch reservation, a body retry is
// refundable until backoff completes and the next attempt starts.
struct BodyRetryReservation<'a>(Option<&'a RetryBudget>);

impl Drop for BodyRetryReservation<'_> {
    fn drop(&mut self) {
        if let Some(budget) = self.0 {
            budget.refund();
        }
    }
}

impl<T: DownloadTransport> DownloadCtx<'_, T> {
    fn effective_retry(&self) -> Option<&RetryConfig> {
        self.config
            .retry
            .as_ref()
            .or_else(|| self.transport.default_retry())
    }

    pub(super) async fn retry_body(
        &self,
        err: AioductError,
        attempt: &mut u32,
    ) -> Result<(), AioductError> {
        let Some(cfg) = self.effective_retry() else {
            return Err(err);
        };
        if err.is_download_too_large() || err.is_validator_mismatch() || *attempt >= cfg.max_retries
        {
            return Err(err);
        }
        let retry = match cfg.classify_error(&err, &Method::GET, *attempt) {
            RetryDecision::Retry => true,
            RetryDecision::DoNotRetry => false,
            RetryDecision::UseDefault => is_retryable_error(&err),
        };
        if !retry || cfg.budget.as_ref().is_some_and(|b| !b.try_withdraw()) {
            return Err(err);
        }
        let mut reservation = BodyRetryReservation(cfg.budget.as_ref());
        self.transport.sleep(cfg.delay_for_attempt(*attempt)).await;
        reservation.0 = None;
        *attempt += 1;
        Ok(())
    }

    pub(super) fn deposit_retry_budget(&self) {
        if let Some(cfg) = self.effective_retry()
            && let Some(ref budget) = cfg.budget
        {
            budget.deposit();
        }
    }

    pub(super) fn should_decode(&self, encodings: &[String]) -> bool {
        !self.config.no_decompression && self.transport.accept_encoding().will_decode(encodings)
    }

    pub(super) fn map_decoded_size_error(
        &self,
        err: AioductError,
        url: Option<&Uri>,
    ) -> AioductError {
        let client_max = self.transport.accept_encoding().max_decoded_size;
        if let Some(limit) = self.config.max_bytes
            && client_max.is_none_or(|cm| limit <= cm)
            && let Some(exceeded) = err.decoded_size_limit()
            && limit <= exceeded
        {
            let mapped = AioductError::DownloadTooLarge {
                limit_bytes: limit,
                actual_bytes: None,
            };
            let target_url = url.cloned().or_else(|| err.url().cloned());
            return match target_url {
                Some(uri) => mapped.with_url(uri),
                None => attach_url_if_valid(mapped, self.url),
            };
        }
        match url {
            Some(uri) => err.with_url(uri.clone()),
            None => err,
        }
    }

    pub(super) async fn send_get(
        &self,
        range: Option<HeaderValue>,
        if_range: Option<HeaderValue>,
        attempt: &mut u32,
    ) -> Result<Response<T::Body>, AioductError> {
        let opts = GetOptions {
            range,
            if_range,
            no_decompression: self.config.no_decompression,
            max_bytes: self.config.max_bytes,
        };
        self.transport
            .send_get(self.url, opts, self.config.retry.as_ref(), attempt)
            .await
            .map_err(|err| self.map_decoded_size_error(err, None))
    }

    /// Run the RFC 9110 initial probe (`Probe::Head` or `Probe::Get`) and
    /// classify how the download should proceed.
    #[inline(never)]
    pub(super) fn probe_download(
        &self,
    ) -> impl Future<Output = Result<ProbeDecision<T::Body>, AioductError>> {
        Box::pin(async move {
            match self.config.probe {
                Probe::Head => {
                    let head_resp = self
                        .transport
                        .send_head(self.url, self.config.retry.as_ref())
                        .await?;
                    let probe_url = head_resp.url().clone();
                    let probe = finish_head_probe(
                        head_resp,
                        self.config.validator,
                        self.config.max_bytes,
                        self.transport.wall_now(),
                    )
                    .await?;

                    match probe {
                        HeadProbe::Ranged {
                            total_size,
                            encodings,
                            validator,
                        } => {
                            let probe_established = !encodings.is_empty();
                            let initial_encodings = probe_established.then_some(encodings);
                            let omitted_encoding =
                                OmittedEncodingPolicy::for_plan(&validator, probe_established);
                            Ok(ProbeDecision::Ranged(Box::new(RangedPlan {
                                probe_url,
                                total_size,
                                validator,
                                initial_encodings,
                                omitted_encoding,
                                initial_part0: None,
                            })))
                        }
                        HeadProbe::FallbackGet => Ok(ProbeDecision::FallbackGet {
                            initial: None,
                            attempt: 0,
                        }),
                    }
                }
                //= references/rfc/rfc9110.txt#section-14.3
                //# A client MAY generate range requests regardless of having received an
                //# Accept-Ranges field.  The information only provides advice for the
                //# sake of improving performance and reducing unnecessary network
                //# transfers.
                Probe::Get => {
                    let probe_end = self.config.probe_get_end();
                    //= references/rfc/rfc9110.txt#section-15.3.7.2
                    //# A
                    //# client that cannot process a "multipart/byteranges" response MUST NOT
                    //# generate a request that asks for multiple ranges.
                    let probe_range = HeaderValue::from_str(&format!("bytes=0-{probe_end}"))
                        .map_err(|e| {
                            AioductError::InvalidHeader(format!("invalid Range header: {e}"))
                        })?;

                    let mut attempt: u32 = 0;
                    //= references/rfc/rfc9110.txt#section-13.1.5
                    //# A client MUST NOT generate an If-Range header field in a request that
                    //# does not contain a Range header field.
                    let resp = self.send_get(Some(probe_range), None, &mut attempt).await?;

                    let status = resp.status();
                    let probe_url = resp.url().clone();

                    match status {
                        StatusCode::PARTIAL_CONTENT => {
                            self.classify_probe_get_partial(resp, probe_end, attempt)
                        }
                        //= references/rfc/rfc9110.txt#section-14.4
                        //# The complete-length in a 416 response indicates the current length of
                        //# the selected representation.
                        //
                        //= references/rfc/rfc9110.txt#section-15.5.17
                        //# |  *Note:* Because servers are free to ignore Range, many
                        //# |  implementations will respond with the entire selected
                        //# |  representation in a 200 (OK) response.  That is partly because
                        //# |  most clients are prepared to receive a 200 (OK) to complete the
                        //# |  task (albeit less efficiently) and partly because clients might
                        //# |  not stop making an invalid range request until they have
                        //# |  received a complete representation.  Thus, clients cannot
                        //# |  depend on receiving a 416 (Range Not Satisfiable) response even
                        //# |  when it is most appropriate.
                        StatusCode::RANGE_NOT_SATISFIABLE => {
                            let range = resp.content_range();
                            drop(resp);
                            if let Some(cr) = range
                                && cr.is_unsatisfied()
                                && let Some(total) = cr.complete_length()
                            {
                                if total == 0 {
                                    self.deposit_retry_budget();
                                    return Ok(ProbeDecision::Empty);
                                }
                                if let Some(limit) = self.config.max_bytes
                                    && total > limit
                                {
                                    return Err(AioductError::DownloadTooLarge {
                                        limit_bytes: limit,
                                        actual_bytes: Some(total),
                                    }
                                    .with_url(probe_url));
                                }
                            }
                            self.deposit_retry_budget();
                            Ok(ProbeDecision::FallbackGet {
                                initial: None,
                                attempt: 0,
                            })
                        }
                        s if is_complete_representation_status(s) => {
                            Ok(ProbeDecision::FallbackGet {
                                initial: Some(Box::new(resp)),
                                attempt,
                            })
                        }
                        _ => Err(AioductError::Status(status).with_url(probe_url)),
                    }
                }
            }
        })
    }

    fn classify_probe_get_partial(
        &self,
        resp: Response<T::Body>,
        probe_end: u64,
        attempt: u32,
    ) -> Result<ProbeDecision<T::Body>, AioductError> {
        let probe_url = resp.url().clone();
        let headers = resp.headers();

        let parsed = validate_probe_get_headers(headers, probe_end)
            .map_err(|err| err.with_url(probe_url.clone()))?;

        let Some(total_size) = parsed.complete_length else {
            // Unknown complete length (`bytes 0-N/*`): cannot split remaining
            // ranges reliably; drop the partial probe and fall back to a
            // bounded single GET.
            drop(resp);
            self.deposit_retry_budget();
            return Ok(ProbeDecision::FallbackGet {
                initial: None,
                attempt: 0,
            });
        };

        if let Some(limit) = self.config.max_bytes
            && total_size > limit
        {
            drop(resp);
            return Err(AioductError::DownloadTooLarge {
                limit_bytes: limit,
                actual_bytes: Some(total_size),
            }
            .with_url(probe_url));
        }

        let probe_encodings = parse_content_encodings(headers);

        if let Some(validator) =
            extract_validator(headers, self.config.validator, self.transport.wall_now())
        {
            let omitted_encoding = OmittedEncodingPolicy::for_plan(&validator, true);
            return Ok(ProbeDecision::Ranged(Box::new(RangedPlan {
                probe_url,
                total_size,
                validator,
                initial_encodings: Some(probe_encodings.clone()),
                omitted_encoding,
                initial_part0: Some(InitialPartResponse {
                    resp,
                    sub_len: parsed.len,
                    encodings: probe_encodings,
                    attempt,
                }),
            })));
        }

        // Without a qualifying strong validator:
        // - If the entire representation arrived in this single 206, no
        //   multi-part combining occurs (RFC 9110 §15.3.7.3), so stream it
        //   directly and retry any transient mid-body failure with a bounded
        //   full GET.
        // - Otherwise fall back to a bounded single GET.
        if parsed.last + 1 == total_size {
            return Ok(ProbeDecision::SinglePart206 {
                resp: Box::new(resp),
                probe_url,
                total_size,
                encodings: probe_encodings,
                attempt,
            });
        }

        drop(resp);
        self.deposit_retry_budget();
        Ok(ProbeDecision::FallbackGet {
            initial: None,
            attempt: 0,
        })
    }

    async fn collect_full_response_with_retry(
        &self,
        mut initial: Option<Response<T::Body>>,
        mut attempt: u32,
        guard: &mut OutputGuard<'_>,
    ) -> Result<u64, AioductError> {
        loop {
            guard.buf.truncate(guard.orig_len);
            let resp = match initial.take() {
                Some(resp) => resp,
                None => self.send_get(None, None, &mut attempt).await?,
            };
            if !is_complete_representation_status(resp.status()) {
                return Err(AioductError::Status(resp.status()).with_url(resp.url().clone()));
            }
            match self.collect_full_response_into(resp, guard).await {
                Ok(()) => {
                    self.deposit_retry_budget();
                    return Ok(guard.commit());
                }
                Err(StreamDisposition::Body(err)) => self.retry_body(err, &mut attempt).await?,
                Err(StreamDisposition::Sink(err)) => return Err(err),
            }
        }
    }

    async fn finish_single_part_206_into(
        &self,
        resp: Response<T::Body>,
        probe_url: Uri,
        total_size: u64,
        probe_encodings: Vec<String>,
        mut attempt: u32,
        guard: &mut OutputGuard<'_>,
    ) -> Result<u64, AioductError> {
        let total_usize = usize::try_from(total_size).map_err(|_| {
            AioductError::ChunkDownload(ChunkDownloadError::SizeExceedsAddressableMemory {
                bytes: total_size,
            })
            .with_url(probe_url.clone())
        })?;
        guard.buf.try_reserve_exact(total_usize).map_err(|e| {
            AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: e.to_string(),
            })
            .with_url(probe_url.clone())
        })?;
        let orig_len = guard.orig_len;
        guard.buf.resize(orig_len + total_usize, 0);
        let mut writer = SlicePartWriter(&mut guard.buf[orig_len..orig_len + total_usize]);
        match stream_exact_frames(resp, total_size, 0, 0, &mut writer).await {
            Ok(()) => {
                self.deposit_retry_budget();
                if self.should_decode(&probe_encodings) {
                    self.decompress_in_place(guard, &probe_encodings, &probe_url)?;
                }
                Ok(guard.commit())
            }
            Err(StreamDisposition::Body(err)) => {
                self.retry_body(err, &mut attempt).await?;
                self.collect_full_response_with_retry(None, attempt, guard)
                    .await
            }
            Err(StreamDisposition::Sink(err)) => Err(err),
        }
    }

    async fn download_ranged_parts(
        &self,
        plan: RangedPlan<T::Body>,
        guard: &mut OutputGuard<'_>,
    ) -> Result<u64, AioductError> {
        let RangedPlan {
            probe_url,
            total_size,
            validator,
            initial_encodings,
            omitted_encoding,
            initial_part0,
        } = plan;

        if let Some(limit) = self.config.max_bytes
            && total_size > limit
        {
            return Err(AioductError::DownloadTooLarge {
                limit_bytes: limit,
                actual_bytes: Some(total_size),
            }
            .with_url(probe_url));
        }

        let total_usize = usize::try_from(total_size).map_err(|_| {
            AioductError::ChunkDownload(ChunkDownloadError::SizeExceedsAddressableMemory {
                bytes: total_size,
            })
            .with_url(probe_url.clone())
        })?;

        guard.buf.try_reserve_exact(total_usize).map_err(|e| {
            AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: e.to_string(),
            })
            .with_url(probe_url.clone())
        })?;
        let orig_len = guard.orig_len;
        guard.buf.resize(orig_len + total_usize, 0);

        let concurrency = self.config.effective_concurrency();
        let part_policy = PartPolicy {
            probe_url: &probe_url,
            validator: &validator,
            probe_encodings: initial_encodings.as_deref(),
            omitted_encoding,
            encoded_part: EncodedPartPolicy::StreamRaw,
        };

        let ranged_outcome = {
            let mut remaining_slice = &mut guard.buf[orig_len..orig_len + total_usize];
            let mut initial = initial_part0;
            // Only split off a slice when a concurrency slot is available.
            // A short probe remains part of the first logical range.
            let mut pending = plan_ranges(total_size, self.config.sizing).map(|range| {
                // The entire representation already fits in a usize.
                let (slice, rest) =
                    mem::take(&mut remaining_slice).split_at_mut(range.len() as usize);
                remaining_slice = rest;
                PartTask {
                    range,
                    slice,
                    initial_response: initial.take(),
                }
            });
            let mut in_flight = FuturesUnordered::new();
            for task in pending.by_ref().take(concurrency) {
                in_flight.push(self.fetch_part_into(task, &part_policy));
            }

            let mut agreed_encodings = initial_encodings.clone();
            let mut early_exit: Option<RangedOutcome<T::Body>> = None;

            while let Some(result) = in_flight.next().await {
                match result? {
                    PartOutcome::Completed { encodings } => {
                        reconcile_part_encodings(
                            &mut agreed_encodings,
                            encodings,
                            omitted_encoding,
                            &probe_url,
                        )?;
                        if let Some(next_task) = pending.next() {
                            in_flight.push(self.fetch_part_into(next_task, &part_policy));
                        }
                    }
                    PartOutcome::FullReplacement { resp, attempt } => {
                        //= references/rfc/rfc9110.txt#section-13.1.5
                        //# The "If-Range" header field allows a client to "short-circuit" the
                        //# second request.  Informally, its meaning is as follows: if the
                        //# representation is unchanged, send me the part(s) that I am requesting
                        //# in Range; otherwise, send me the entire representation.
                        //
                        //= references/rfc/rfc9110.txt#section-14.2
                        //# A server MAY ignore the Range header field.
                        //
                        //= references/rfc/rfc9110.txt#section-14.3
                        //# Conversely, a client MUST NOT assume that receiving an Accept-Ranges
                        //# field means that future range requests will return partial responses.
                        //# The content might change, the server might only support range
                        //# requests at certain times or under certain conditions, or a different
                        //# intermediary might process the next request.
                        //
                        // Cancel all remaining in-flight parts synchronously by
                        // dropping `in_flight` and `pending`, then consume this
                        // complete 200/203 representation.
                        early_exit = Some(RangedOutcome::FullReplacement { resp, attempt });
                        break;
                    }
                    PartOutcome::FallbackCompressed { .. } => {
                        early_exit = Some(RangedOutcome::FallbackCompressed);
                        break;
                    }
                }
            }

            early_exit.unwrap_or_else(|| RangedOutcome::Assembled {
                encodings: agreed_encodings.unwrap_or_default(),
            })
        };

        match ranged_outcome {
            RangedOutcome::FullReplacement { resp, attempt } => {
                guard.buf.truncate(orig_len);
                self.collect_full_response_with_retry(Some(*resp), attempt, guard)
                    .await
            }
            RangedOutcome::FallbackCompressed => {
                guard.buf.truncate(orig_len);
                self.deposit_retry_budget();
                self.collect_full_response_with_retry(None, 0, guard).await
            }
            RangedOutcome::Assembled { encodings } => {
                //= references/rfc/rfc9110.txt#section-14.1.2
                //# If the representation data has a content coding applied, each byte
                //# range is calculated with respect to the encoded sequence of bytes,
                //# not the sequence of underlying bytes that would be obtained after
                //# decoding.
                //
                //= references/rfc/rfc9110.txt#section-15.3.7.3
                //# The combined response content consists of the union of partial
                //# content ranges within the new response and all of the matching stored
                //# responses.  If the union consists of the entire range of the
                //# representation, then the client MUST process the combined response as
                //# if it were a complete 200 (OK) response, including a Content-Length
                //# header field that reflects the complete length.
                if self.should_decode(&encodings) {
                    self.decompress_in_place(guard, &encodings, &probe_url)?;
                }
                Ok(guard.commit())
            }
        }
    }

    async fn fetch_part_into(
        &self,
        task: PartTask<'_, T::Body>,
        policy: &PartPolicy<'_>,
    ) -> Result<PartOutcome<T::Body>, AioductError> {
        let mut writer = SlicePartWriter(task.slice);
        self.fetch_part_with(task.range, task.initial_response, policy, &mut writer)
            .await
    }

    /// Download a single planned part into `writer`.
    ///
    /// Supports:
    /// - streaming an already-opened `Probe::Get` part-0 response directly into
    ///   `writer`,
    /// - RFC 9110 §15.3.7 prefix subrange continuation when a server returns a
    ///   shorter prefix of the requested span,
    /// - RFC 9110 §§13.1.5 / 14.2 `200`/`203` full-representation short-circuit,
    /// - unified per-part retries across send errors, retryable HTTP statuses,
    ///   and transient mid-body transport failures without double-retrying,
    ///   while aborting immediately on destination sink errors.
    #[inline(never)]
    pub(super) fn fetch_part_with<W: PartWriter>(
        &self,
        range: ExpectedChunkRange,
        mut initial: Option<InitialPartResponse<T::Body>>,
        policy: &PartPolicy<'_>,
        writer: &mut W,
    ) -> impl Future<Output = Result<PartOutcome<T::Body>, AioductError>> {
        Box::pin(async move {
            let mut cursor = range.start();
            let end = range.end();
            let total = range.total();
            let mut written: u64 = 0;
            let mut part_encodings = policy.probe_encodings.map(<[String]>::to_vec);
            let mut attempt: u32 = initial.as_ref().map_or(0, |p| p.attempt);

            while cursor <= end {
                if let Some(part0) = initial.take() {
                    writer.on_subrange_start(0);
                    match stream_exact_frames(part0.resp, part0.sub_len, 0, cursor, writer).await {
                        Ok(()) => {
                            part_encodings = Some(part0.encodings);
                            written = part0.sub_len;
                            match cursor.checked_add(part0.sub_len) {
                                Some(next) => cursor = next,
                                None => break,
                            }
                            continue;
                        }
                        Err(StreamDisposition::Body(err)) => {
                            self.retry_body(err, &mut attempt).await?;
                            continue;
                        }
                        Err(StreamDisposition::Sink(err)) => return Err(err),
                    }
                }

                let sub_range = ExpectedChunkRange::new(cursor, end, total)?;
                let range_header = sub_range.range_header_value()?;
                let if_range_header = policy.validator.if_range_header();

                let resp = self
                    .send_get(Some(range_header), if_range_header, &mut attempt)
                    .await?;

                let resp_url = resp.url().clone();
                let status = resp.status();

                if is_complete_representation_status(status) {
                    return Ok(PartOutcome::FullReplacement {
                        resp: Box::new(resp),
                        attempt,
                    });
                }

                if status == StatusCode::PARTIAL_CONTENT {
                    //= references/rfc/rfc9110.txt#section-8.8.1
                    //# A
                    //# strong validator is unique across all versions of all representations
                    //# associated with a particular resource over time.  However, there is
                    //# no implication of uniqueness across representations of different
                    //# resources (i.e., the same strong validator might be in use for
                    //# representations of multiple resources at the same time and does not
                    //# imply that those representations are equivalent).
                    if &resp_url != policy.probe_url {
                        return Err(AioductError::Redirect(
                            "partial response targets a different resource than the download probe"
                                .into(),
                        )
                        .with_url(resp_url));
                    }
                    let validated = validate_part_headers(
                        resp.headers(),
                        sub_range,
                        policy.validator,
                        self.transport.wall_now(),
                    )
                    .map_err(|err| err.with_url(resp_url.clone()))?;

                    reconcile_part_encodings(
                        &mut part_encodings,
                        validated.encodings,
                        policy.omitted_encoding,
                        &resp_url,
                    )?;

                    if policy.encoded_part == EncodedPartPolicy::FallbackDecodedGet
                        && let Some(encodings) = part_encodings.as_ref()
                        && self.should_decode(encodings)
                    {
                        drop(resp);
                        return Ok(PartOutcome::FallbackCompressed {
                            encodings: encodings.clone(),
                        });
                    }

                    writer.on_subrange_start(written);
                    match stream_exact_frames(resp, validated.len, written, cursor, writer).await {
                        Ok(()) => {
                            written += validated.len;
                            //= references/rfc/rfc9110.txt#section-14.2
                            //# The above does not imply that a server will send all requested
                            //# ranges.  In some cases, it may only be possible (or efficient) to
                            //# send a portion of the requested ranges first, while expecting the
                            //# client to re-request the remaining portions later if they are still
                            //# desired (see Section 15.3.7).
                            match validated.last.checked_add(1) {
                                Some(next) => cursor = next,
                                None => break,
                            }
                        }
                        Err(StreamDisposition::Body(err)) => {
                            self.retry_body(err, &mut attempt).await?
                        }
                        Err(StreamDisposition::Sink(err)) => return Err(err),
                    }
                } else {
                    return Err(AioductError::Status(status).with_url(resp_url));
                }
            }

            debug_assert_eq!(written, range.len());
            // A probe byte or a short prefix must not replenish the budget
            // before this logical part has completed.
            self.deposit_retry_budget();
            Ok(PartOutcome::Completed {
                encodings: part_encodings.unwrap_or_default(),
            })
        })
    }

    /// Stream a complete `200`/`203` response body frame by frame into `writer`,
    /// enforcing `max_bytes` against both `Content-Length` headers and
    /// cumulative received bytes.
    #[inline(never)]
    pub(super) fn collect_full_response_with<W: FullResponseWriter>(
        &self,
        resp: Response<T::Body>,
        writer: &mut W,
    ) -> impl Future<Output = Result<u64, StreamDisposition>> {
        Box::pin(async move {
            let url = resp.url().clone();
            let max_bytes = self.config.max_bytes;
            let content_length = parse_content_length(resp.headers(), "download response")
                .map_err(|e| StreamDisposition::Body(e.with_url(url.clone())))?;
            if let Some(len) = content_length
                && let Some(limit) = max_bytes
                && len > limit
            {
                return Err(StreamDisposition::Body(
                    AioductError::DownloadTooLarge {
                        limit_bytes: limit,
                        actual_bytes: Some(len),
                    }
                    .with_url(url),
                ));
            }

            writer.on_start(content_length, &url)?;

            let mut body = pin!(resp.into_http_response().into_body());
            let mut written: u64 = 0;

            while let Some(frame) = body.as_mut().frame().await {
                let frame = frame.map_err(|err| {
                    StreamDisposition::Body(self.map_decoded_size_error(err, Some(&url)))
                })?;
                if let Ok(data) = frame.into_data() {
                    let new_written = written.checked_add(data.len() as u64).ok_or_else(|| {
                        StreamDisposition::Body(
                            AioductError::DownloadTooLarge {
                                limit_bytes: max_bytes.unwrap_or(u64::MAX),
                                actual_bytes: None,
                            }
                            .with_url(url.clone()),
                        )
                    })?;
                    if let Some(limit) = max_bytes
                        && new_written > limit
                    {
                        return Err(StreamDisposition::Body(
                            AioductError::DownloadTooLarge {
                                limit_bytes: limit,
                                actual_bytes: None,
                            }
                            .with_url(url),
                        ));
                    }
                    if !data.is_empty() {
                        writer.on_frame(written, data, &url)?;
                    }
                    written = new_written;
                }
            }

            Ok(written)
        })
    }

    /// Stream a complete `200`/`203` response body into `buf`, enforcing
    /// `max_bytes` before buffering and on every received frame.
    pub(super) async fn collect_full_response_into_buf(
        &self,
        resp: Response<T::Body>,
        buf: &mut Vec<u8>,
    ) -> Result<(), StreamDisposition> {
        let mut writer = VecFullResponseWriter(buf);
        self.collect_full_response_with(resp, &mut writer)
            .await
            .map(|_| ())
    }

    /// Stream a complete response (fallback `GET`,
    /// `Probe::Get` `200`/`203`, or `If-Range` `200`/`203` replacement) into
    /// `guard`, enforcing `max_bytes` before buffering and on every received
    /// frame.
    async fn collect_full_response_into(
        &self,
        resp: Response<T::Body>,
        guard: &mut OutputGuard<'_>,
    ) -> Result<(), StreamDisposition> {
        self.collect_full_response_into_buf(resp, guard.buf).await
    }

    fn decompress_in_place(
        &self,
        guard: &mut OutputGuard<'_>,
        encodings: &[String],
        url: &Uri,
    ) -> Result<(), AioductError> {
        let effective_accept = self
            .transport
            .accept_encoding()
            .with_max_decoded_size(self.config.max_bytes);
        let Some(decoded) =
            decompress_slice(&guard.buf[guard.orig_len..], encodings, &effective_accept)
                .map_err(|err| self.map_decoded_size_error(err, Some(url)))?
        else {
            return Ok(());
        };

        if guard.orig_len == 0 {
            *guard.buf = decoded;
        } else {
            guard.buf.truncate(guard.orig_len);
            guard.buf.extend_from_slice(&decoded);
        }

        Ok(())
    }
}

/// Execute a parallel or fallback download into `out`, returning the number of
/// bytes appended on success.
pub(super) async fn run_download_into<T: DownloadTransport>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
    out: &mut Vec<u8>,
) -> Result<u64, AioductError> {
    config.validate()?;
    let mut guard = OutputGuard::new(out);
    let ctx = DownloadCtx {
        transport,
        url,
        config,
    };

    match ctx.probe_download().await? {
        ProbeDecision::Empty => Ok(guard.commit()),
        ProbeDecision::FallbackGet { initial, attempt } => {
            ctx.collect_full_response_with_retry(initial.map(|r| *r), attempt, &mut guard)
                .await
        }
        ProbeDecision::SinglePart206 {
            resp,
            probe_url,
            total_size,
            encodings,
            attempt,
        } => {
            ctx.finish_single_part_206_into(
                *resp, probe_url, total_size, encodings, attempt, &mut guard,
            )
            .await
        }
        ProbeDecision::Ranged(plan) => ctx.download_ranged_parts(*plan, &mut guard).await,
    }
}

/// Stream a response body into `writer`, enforcing exact byte length
/// (rejecting both truncated and oversized bodies) and keeping sink failures
/// distinct from retryable transport/body failures.
pub(super) async fn stream_exact_frames<B, W>(
    resp: Response<B>,
    expected_len: u64,
    part_base: u64,
    object_base: u64,
    writer: &mut W,
) -> Result<(), StreamDisposition>
where
    B: Body<Data = Bytes, Error = AioductError>,
    W: PartWriter,
{
    let url = resp.url().clone();
    let mut body = pin!(resp.into_http_response().into_body());
    let mut pos: u64 = 0;

    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.map_err(|err| StreamDisposition::Body(err.with_url(url.clone())))?;
        if let Ok(data) = frame.into_data() {
            let len = data.len() as u64;
            let new_pos = pos.checked_add(len).ok_or_else(|| {
                StreamDisposition::Body(
                    AioductError::ChunkDownload(ChunkDownloadError::BodyLengthMismatch {
                        expected: expected_len,
                        actual: None,
                    })
                    .with_url(url.clone()),
                )
            })?;
            if new_pos > expected_len {
                return Err(StreamDisposition::Body(
                    AioductError::ChunkDownload(ChunkDownloadError::BodyLengthMismatch {
                        expected: expected_len,
                        actual: None,
                    })
                    .with_url(url),
                ));
            }
            if !data.is_empty() {
                writer
                    .write_frame(part_base + pos, object_base + pos, data)
                    .map_err(StreamDisposition::Sink)?;
            }
            pos = new_pos;
        }
    }

    if pos != expected_len {
        return Err(StreamDisposition::Body(
            AioductError::ChunkDownload(ChunkDownloadError::BodyLengthMismatch {
                expected: expected_len,
                actual: Some(pos),
            })
            .with_url(url),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::{self, Ready};
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use http::header::{
        ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED,
    };
    use http_body::Frame;

    use super::*;
    use crate::chunk_download::{PartSizing, Validator};

    /// Poll a ready-only future to completion without requiring an async runtime.
    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("MockTransport future unexpectedly returned Pending"),
        }
    }

    struct MockBody(Option<Bytes>);

    impl Body for MockBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedRequest {
        method: &'static str,
        range: Option<String>,
        if_range: Option<String>,
    }

    type Handler = Box<dyn Fn(&RecordedRequest) -> Response<MockBody>>;

    struct MockTransport {
        accept_encoding: AcceptEncoding,
        recorded: RefCell<Vec<RecordedRequest>>,
        handler: Handler,
    }

    impl MockTransport {
        fn new(handler: impl Fn(&RecordedRequest) -> Response<MockBody> + 'static) -> Self {
            Self {
                accept_encoding: AcceptEncoding::default(),
                recorded: RefCell::new(Vec::new()),
                handler: Box::new(handler),
            }
        }

        fn recorded(&self) -> Vec<RecordedRequest> {
            self.recorded.borrow().clone()
        }
    }

    impl DownloadTransport for MockTransport {
        type Body = MockBody;
        type Sleep = Ready<()>;
        type RequestFut<'a>
            = Ready<Result<Response<MockBody>, AioductError>>
        where
            Self: 'a;

        fn send_head<'a>(
            &'a self,
            _url: &'a str,
            _retry: Option<&'a RetryConfig>,
        ) -> Self::RequestFut<'a> {
            let rec = RecordedRequest {
                method: "HEAD",
                range: None,
                if_range: None,
            };
            let resp = (self.handler)(&rec);
            self.recorded.borrow_mut().push(rec);
            future::ready(Ok(resp))
        }

        fn send_get<'a>(
            &'a self,
            _url: &'a str,
            opts: GetOptions,
            _retry: Option<&'a RetryConfig>,
            _attempt: &'a mut u32,
        ) -> Self::RequestFut<'a> {
            let rec = RecordedRequest {
                method: "GET",
                range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
                if_range: opts
                    .if_range
                    .and_then(|v| v.to_str().ok().map(str::to_owned)),
            };
            // RFC 9110 §13.1.5 invariant: engine must never request If-Range without Range.
            assert!(
                rec.if_range.is_none() || rec.range.is_some(),
                "engine produced If-Range without Range: {rec:?}"
            );
            let resp = (self.handler)(&rec);
            self.recorded.borrow_mut().push(rec);
            future::ready(Ok(resp))
        }

        fn sleep(&self, _duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn wall_now(&self) -> UnixTime {
            UnixTime::from_secs(1_796_947_200)
        }

        fn accept_encoding(&self) -> AcceptEncoding {
            self.accept_encoding.clone()
        }

        fn default_retry(&self) -> Option<&RetryConfig> {
            None
        }
    }

    fn mock_resp(
        url: &str,
        status: StatusCode,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response<MockBody> {
        let mut builder = http::Response::builder().status(status);
        for &(k, v) in headers {
            builder = builder.header(k, v);
        }
        let body = if body.is_empty() {
            MockBody(None)
        } else {
            MockBody(Some(Bytes::copy_from_slice(body)))
        };
        Response::new(builder.body(body).unwrap(), url.parse().unwrap())
    }

    fn parse_mock_range(raw: &str) -> (usize, usize) {
        let spec = raw.strip_prefix("bytes=").unwrap();
        let (a, b) = spec.split_once('-').unwrap();
        (a.parse().unwrap(), b.parse().unwrap())
    }

    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# A client MUST NOT generate an If-Range header field in a request that
    //# does not contain a Range header field.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# The "If-Range" header field allows a client to "short-circuit" the
    //# second request.  Informally, its meaning is as follows: if the
    //# representation is unchanged, send me the part(s) that I am requesting
    //# in Range; otherwise, send me the entire representation.
    //
    //= references/rfc/rfc9110.txt#section-14.2
    //= type=test
    //# A server MAY ignore the Range header field.
    //
    //= references/rfc/rfc9110.txt#section-14.3
    //= type=test
    //# Conversely, a client MUST NOT assume that receiving an Accept-Ranges
    //# field means that future range requests will return partial responses.
    //# The content might change, the server might only support range
    //# requests at certain times or under certain conditions, or a different
    //# intermediary might process the next request.
    #[test]
    fn if_range_short_circuits_to_200_replacement_and_never_sends_if_range_without_range() {
        const URL: &str = "http://example.com/object";
        const V1: &[u8] = b"0123456789ab";
        const V2: &[u8] = b"REPLACED-FULL-BODY";

        // Server advertises Accept-Ranges: bytes on HEAD, returns 206 for part 0,
        // then returns 200 OK full replacement on part 1 (If-Range mismatch / Range ignored).
        let transport = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "12"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            assert_eq!(req.if_range.as_deref(), Some("\"v1\""));
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            if start == 0 {
                mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/12")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    &V1[start..=end],
                )
            } else {
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (CONTENT_LENGTH.as_str(), &V2.len().to_string()),
                        (ETAG.as_str(), "\"v2\""),
                    ],
                    V2,
                )
            }
        });

        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = b"keep:".to_vec();
        let written =
            block_on_ready(run_download_into(&transport, URL, &config, &mut out)).unwrap();
        assert_eq!(written, V2.len() as u64);
        assert_eq!(&out[..5], b"keep:");
        assert_eq!(&out[5..], V2);

        // Verify HEAD carried neither Range nor If-Range, and both ranged GETs carried both.
        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].method, "HEAD");
        assert!(recorded[0].range.is_none() && recorded[0].if_range.is_none());
        assert_eq!(recorded[1].range.as_deref(), Some("bytes=0-5"));
        assert_eq!(recorded[1].if_range.as_deref(), Some("\"v1\""));
        assert_eq!(recorded[2].range.as_deref(), Some("bytes=6-11"));
        assert_eq!(recorded[2].if_range.as_deref(), Some("\"v1\""));
    }

    //= references/rfc/rfc9110.txt#section-14.2
    //= type=test
    //# The above does not imply that a server will send all requested
    //# ranges.  In some cases, it may only be possible (or efficient) to
    //# send a portion of the requested ranges first, while expecting the
    //# client to re-request the remaining portions later if they are still
    //# desired (see Section 15.3.7).
    //
    //= references/rfc/rfc9110.txt#section-14.3
    //= type=test
    //# A client MAY generate range requests regardless of having received an
    //# Accept-Ranges field.  The information only provides advice for the
    //# sake of improving performance and reducing unnecessary network
    //# transfers.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# The combined response content consists of the union of partial
    //# content ranges within the new response and all of the matching stored
    //# responses.  If the union consists of the entire range of the
    //# representation, then the client MUST process the combined response as
    //# if it were a complete 200 (OK) response, including a Content-Length
    //# header field that reflects the complete length.
    #[test]
    fn probe_get_prefix_subrange_continuation_assembles_complete_union() {
        const URL: &str = "http://example.com/chunked";
        const BODY: &[u8] = b"ABCDEFGHIJKLMNOP";

        // No HEAD or Accept-Ranges; Probe::Get sends Range: bytes=0-7 without If-Range.
        // Server caps every 206 response to at most 4 bytes so both parts require continuation.
        let transport = MockTransport::new(|req| {
            assert_eq!(req.method, "GET");
            let (start, req_end) = parse_mock_range(req.range.as_deref().unwrap());
            let end = req_end.min(start + 3).min(BODY.len() - 1);
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{}", BODY.len()),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"u1\""),
                ],
                &BODY[start..=end],
            )
        });

        let config = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(8),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = Vec::new();
        let written =
            block_on_ready(run_download_into(&transport, URL, &config, &mut out)).unwrap();
        assert_eq!(written, BODY.len() as u64);
        assert_eq!(out, BODY);

        let recorded = transport.recorded();
        let ranges: Vec<_> = recorded
            .iter()
            .map(|r| (r.range.as_deref(), r.if_range.as_deref()))
            .collect();
        assert_eq!(
            ranges,
            [
                (Some("bytes=0-7"), None),
                (Some("bytes=4-7"), Some("\"u1\"")),
                (Some("bytes=8-15"), Some("\"u1\"")),
                (Some("bytes=12-15"), Some("\"u1\"")),
            ]
        );
    }

    //= references/rfc/rfc9110.txt#section-8.8.1
    //= type=test
    //# A
    //# strong validator is unique across all versions of all representations
    //# associated with a particular resource over time.  However, there is
    //# no implication of uniqueness across representations of different
    //# resources (i.e., the same strong validator might be in use for
    //# representations of multiple resources at the same time and does not
    //# imply that those representations are equivalent).
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# These
    //# ranges can only be safely combined if they all have in common the
    //# same strong validator (Section 8.8.1).
    //#
    //# A client that has received multiple partial responses to GET requests
    //# on a target resource MAY combine those responses into a larger
    //# continuous range if they share the same strong validator.
    #[test]
    fn combining_rejects_different_resource_uri_mismatched_total_and_validator_changes() {
        const URL_A: &str = "http://example.com/a";
        const URL_B: &str = "http://example.com/b";
        const BODY: &[u8] = b"AAAABBBB";

        // 1. Different final resource URI on part 1 rejected even with identical strong ETag.
        let redirect_transport = MockTransport::new(|req| {
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let target = if start == 0 { URL_A } else { URL_B };
            mock_resp(
                target,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/8")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"same\""),
                ],
                &BODY[start..=end],
            )
        });
        let cfg = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(4),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = b"pre".to_vec();
        let err = block_on_ready(run_download_into(
            &redirect_transport,
            URL_A,
            &cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(err.is_redirect(), "expected redirect error, got: {err:?}");
        assert_eq!(out, b"pre");

        // 2. Changed Content-Range complete-length mid-download rejected without combining.
        let total_change_transport = MockTransport::new(|req| {
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let total = if start == 0 { 8 } else { 16 };
            mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{total}"),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"same\""),
                ],
                &BODY[start..=end],
            )
        });
        let err = block_on_ready(run_download_into(
            &total_change_transport,
            URL_A,
            &cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("Content-Range total mismatch"));
        assert_eq!(out, b"pre");

        // 3. StrongLastModified download rejects a 206 part that unexpectedly introduces an ETag.
        let lm_with_unexpected_etag = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL_A,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "8"),
                        (LAST_MODIFIED.as_str(), "Wed, 21 Oct 2015 07:28:00 GMT"),
                        (DATE.as_str(), "Wed, 21 Oct 2015 07:29:05 GMT"),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let headers: Vec<(&str, &str)> = if start == 0 {
                vec![
                    (CONTENT_RANGE.as_str(), "bytes 0-3/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                ]
            } else {
                vec![
                    (CONTENT_RANGE.as_str(), "bytes 4-7/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                    (ETAG.as_str(), "\"v2\""),
                ]
            };
            mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &headers,
                &BODY[start..=end],
            )
        });
        let head_cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::ChunkBytes(4),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let err = block_on_ready(run_download_into(
            &lm_with_unexpected_etag,
            URL_A,
            &head_cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(
            err.is_validator_mismatch(),
            "expected ValidatorMismatch, got: {err:?}"
        );
        assert_eq!(out, b"pre");

        // 4. Probe::Get without strong validator falls back to single GET instead of combining.
        let weak_probe_transport = MockTransport::new(|req| match req.range.as_deref() {
            Some(_) => mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), "bytes 0-3/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                    (ETAG.as_str(), "W/\"weak\""),
                ],
                &BODY[0..4],
            ),
            None => mock_resp(
                URL_A,
                StatusCode::OK,
                &[(CONTENT_LENGTH.as_str(), "8")],
                BODY,
            ),
        });
        let mut weak_out = Vec::new();
        let written = block_on_ready(run_download_into(
            &weak_probe_transport,
            URL_A,
            &cfg,
            &mut weak_out,
        ))
        .unwrap();
        assert_eq!(written, 8);
        assert_eq!(weak_out, BODY);
        let rec = weak_probe_transport.recorded();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[0].range.as_deref(), Some("bytes=0-3"));
        assert!(rec[1].range.is_none() && rec[1].if_range.is_none());
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //= type=test
    //# If the representation data has a content coding applied, each byte
    //# range is calculated with respect to the encoded sequence of bytes,
    //# not the sequence of underlying bytes that would be obtained after
    //# decoding.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A sender that generates a 206 response to a request with an If-Range
    //# header field SHOULD NOT generate other representation header fields
    //# beyond those required because the client already has a prior response
    //# containing those header fields.
    #[test]
    fn encoded_byte_ranges_inherit_probe_content_encoding_under_if_range() {
        const URL: &str = "http://example.com/encoded";
        // Raw encoded octets; with `no_decompression: true`, we verify ranges operate over
        // the encoded byte sequence and omitted Content-Encoding on 206 under If-Range is accepted.
        const ENCODED: &[u8] = b"ENC-PART0-ENC-PART1-";

        let transport = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), &ENCODED.len().to_string()),
                        (CONTENT_ENCODING.as_str(), "gzip"),
                        (ETAG.as_str(), "\"enc-v1\""),
                    ],
                    b"",
                );
            }
            assert_eq!(req.if_range.as_deref(), Some("\"enc-v1\""));
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            // Omit Content-Encoding on 206 per RFC 9110 §15.3.7.
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{}", ENCODED.len()),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"enc-v1\""),
                ],
                &ENCODED[start..=end],
            )
        });

        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(1),
            validator: Validator::Strong,
            no_decompression: true,
            ..DownloadConfig::default()
        };
        let mut out = Vec::new();
        let written = block_on_ready(run_download_into(&transport, URL, &cfg, &mut out)).unwrap();
        assert_eq!(written, ENCODED.len() as u64);
        assert_eq!(out, ENCODED);
    }
}
