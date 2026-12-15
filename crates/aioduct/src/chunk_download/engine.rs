use std::future::Future;
use std::mem;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::{HeaderValue, Method, StatusCode, Uri};
use http_body::Body;
use http_body_util::BodyExt;

use crate::decompress::{
    AcceptEncoding, decoded_size_exceeded_limit, decompress_slice, parse_content_encodings,
};
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::response::Response;
use crate::retry::{RetryBudget, RetryConfig, RetryDecision, is_retryable_error};

use super::validator::{SelectedValidator, extract_validator};
use super::{
    DownloadConfig, ExpectedChunkRange, HeadProbe, Probe, finish_head_probe, plan_ranges,
    validate_part_headers, validate_probe_get_headers,
};

const MAX_INITIAL_FALLBACK_RESERVE: usize = 64 * 1024;

/// Request options passed to [`DownloadTransport::send_get`].
pub(super) struct GetOptions {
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
    fn accept_encoding(&self) -> &AcceptEncoding;
    fn default_retry(&self) -> Option<RetryConfig>;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OmittedEncodingPolicy {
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

struct PartPolicy<'a> {
    probe_url: &'a Uri,
    validator: &'a SelectedValidator,
    probe_encodings: Option<&'a [String]>,
    omitted_encoding: OmittedEncodingPolicy,
}

struct InitialPartResponse<B> {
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

struct RangedPlan<B> {
    probe_url: Uri,
    total_size: u64,
    validator: SelectedValidator,
    initial_encodings: Option<Vec<String>>,
    omitted_encoding: OmittedEncodingPolicy,
    initial_part0: Option<InitialPartResponse<B>>,
}

enum PartOutcome<B> {
    Completed {
        encodings: Vec<String>,
    },
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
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
}

struct DownloadCtx<'a, T> {
    transport: &'a T,
    url: &'a str,
    config: &'a DownloadConfig,
    effective_retry: Option<&'a RetryConfig>,
}

fn attach_url_if_valid(err: AioductError, url: &str) -> AioductError {
    match url.parse::<Uri>() {
        Ok(uri) => err.with_url(uri),
        Err(_) => err,
    }
}

/// Whether `status` represents a complete representation response to `GET`
/// (RFC 9110 §§15.3.1, 15.3.4; explicitly excludes `206 Partial Content`).
fn is_complete_representation_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
    )
}

/// Reconcile a `206` part's `Content-Encoding` list against the expected
/// representation encodings (RFC 9110 §§8.4, 15.3.7).
fn reconcile_part_encodings(
    agreed: &mut Option<Vec<String>>,
    observed: Vec<String>,
    policy: OmittedEncodingPolicy,
    url: &Uri,
) -> Result<(), AioductError> {
    if policy == OmittedEncodingPolicy::InheritProbe && observed.is_empty() && agreed.is_some() {
        return Ok(());
    }
    match agreed {
        Some(expected) if *expected != observed => Err(AioductError::Other(
            format!("chunk content-encoding mismatch: expected {expected:?}, got {observed:?}")
                .into(),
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
    async fn retry_body(&self, err: AioductError, attempt: &mut u32) -> Result<(), AioductError> {
        let Some(cfg) = self.effective_retry else {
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

    fn deposit_retry_budget(&self) {
        if let Some(cfg) = self.effective_retry
            && let Some(ref budget) = cfg.budget
        {
            budget.deposit();
        }
    }

    fn map_decoded_size_error(&self, err: AioductError, url: Option<&Uri>) -> AioductError {
        let client_max = self.transport.accept_encoding().max_decoded_size;
        if let Some(limit) = self.config.max_bytes
            && client_max.is_none_or(|cm| limit <= cm)
            && let Some(exceeded) = decoded_size_exceeded_limit(&err)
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

    async fn send_get(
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

    async fn fallback_full_get(&self, guard: &mut OutputGuard<'_>) -> Result<u64, AioductError> {
        self.collect_full_response_with_retry(None, 0, guard).await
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
                Err(err) => self.retry_body(err, &mut attempt).await?,
            }
        }
    }

    async fn handle_probe_get_partial(
        &self,
        resp: Response<T::Body>,
        probe_end: u64,
        mut attempt: u32,
        guard: &mut OutputGuard<'_>,
    ) -> Result<u64, AioductError> {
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
            return self.fallback_full_get(guard).await;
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

        if let Some(validator) = extract_validator(headers, self.config.validator) {
            let omitted_encoding = OmittedEncodingPolicy::for_plan(&validator, true);
            let plan = RangedPlan {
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
            };
            return self.download_ranged_parts(plan, guard).await;
        }

        // Without a qualifying strong validator:
        // - If the entire representation arrived in this single 206, no
        //   multi-part combining occurs (RFC 9110 §15.3.7.3), so stream it
        //   directly and retry any transient mid-body failure with a bounded
        //   full GET.
        // - Otherwise fall back to a bounded single GET.
        if parsed.last + 1 == total_size {
            let total_usize = usize::try_from(total_size).map_err(|_| {
                AioductError::Other(
                    format!("download size {total_size} exceeds addressable memory").into(),
                )
                .with_url(probe_url.clone())
            })?;
            guard
                .buf
                .try_reserve_exact(total_usize)
                .map_err(|e| AioductError::Other(Box::new(e)).with_url(probe_url.clone()))?;
            let orig_len = guard.orig_len;
            guard.buf.resize(orig_len + total_usize, 0);
            match stream_exact_into_slice(resp, &mut guard.buf[orig_len..orig_len + total_usize])
                .await
            {
                Ok(()) => {
                    self.deposit_retry_budget();
                    if !self.config.no_decompression && !probe_encodings.is_empty() {
                        self.decompress_in_place(guard, &probe_encodings, &probe_url)?;
                    }
                    return Ok(guard.commit());
                }
                Err(err) => {
                    self.retry_body(err, &mut attempt).await?;
                    return self
                        .collect_full_response_with_retry(None, attempt, guard)
                        .await;
                }
            }
        }

        drop(resp);
        self.deposit_retry_budget();
        self.fallback_full_get(guard).await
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
            AioductError::Other(
                format!("download size {total_size} exceeds addressable memory").into(),
            )
            .with_url(probe_url.clone())
        })?;

        guard
            .buf
            .try_reserve_exact(total_usize)
            .map_err(|e| AioductError::Other(Box::new(e)).with_url(probe_url.clone()))?;
        let orig_len = guard.orig_len;
        guard.buf.resize(orig_len + total_usize, 0);

        let concurrency = self.config.effective_concurrency();
        let part_policy = PartPolicy {
            probe_url: &probe_url,
            validator: &validator,
            probe_encodings: initial_encodings.as_deref(),
            omitted_encoding,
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
            let mut replacement: Option<(Box<Response<T::Body>>, u32)> = None;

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
                        // RFC 9110 §§13.1.5, 14.2: the server sent a complete
                        // 200/203 representation (If-Range mismatch or Range
                        // ignored). Cancel all remaining in-flight parts
                        // synchronously by dropping `in_flight` and `pending`,
                        // then consume this response.
                        replacement = Some((resp, attempt));
                        break;
                    }
                }
            }

            match replacement {
                Some((resp, attempt)) => RangedOutcome::FullReplacement { resp, attempt },
                None => RangedOutcome::Assembled {
                    encodings: agreed_encodings.unwrap_or_default(),
                },
            }
        };

        match ranged_outcome {
            RangedOutcome::FullReplacement { resp, attempt } => {
                guard.buf.truncate(orig_len);
                self.collect_full_response_with_retry(Some(*resp), attempt, guard)
                    .await
            }
            RangedOutcome::Assembled { encodings } => {
                if !self.config.no_decompression && !encodings.is_empty() {
                    self.decompress_in_place(guard, &encodings, &probe_url)?;
                }
                Ok(guard.commit())
            }
        }
    }

    /// Download a single planned part into its disjoint `&mut [u8]` slice.
    ///
    /// Supports:
    /// - streaming an already-opened `Probe::Get` part-0 response directly into
    ///   `slice`,
    /// - RFC 9110 §15.3.7 prefix subrange continuation when a server returns a
    ///   shorter prefix of the requested span,
    /// - RFC 9110 §§13.1.5 / 14.2 `200`/`203` full-representation short-circuit,
    /// - unified per-part retries across send errors, retryable HTTP statuses,
    ///   and transient mid-body transport failures without double-retrying.
    async fn fetch_part_into(
        &self,
        mut task: PartTask<'_, T::Body>,
        policy: &PartPolicy<'_>,
    ) -> Result<PartOutcome<T::Body>, AioductError> {
        let mut cursor = task.range.start();
        let end = task.range.end();
        let total = task.range.total();
        let mut written: usize = 0;
        let mut part_encodings = policy.probe_encodings.map(<[String]>::to_vec);
        let mut initial = task.initial_response.take();
        let mut attempt: u32 = initial.as_ref().map_or(0, |p| p.attempt);

        while cursor <= end {
            if let Some(part0) = initial.take() {
                let sub_len_usize = usize::try_from(part0.sub_len).map_err(|_| {
                    attach_url_if_valid(
                        AioductError::Other("chunk length exceeds addressable memory".into()),
                        self.url,
                    )
                })?;
                match stream_exact_into_slice(part0.resp, &mut task.slice[..sub_len_usize]).await {
                    Ok(()) => {
                        part_encodings = Some(part0.encodings);
                        written = sub_len_usize;
                        match cursor.checked_add(part0.sub_len) {
                            Some(next) => cursor = next,
                            None => break,
                        }
                        continue;
                    }
                    Err(err) => {
                        self.retry_body(err, &mut attempt).await?;
                        continue;
                    }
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
                // Validators are scoped to one target resource (RFC 9110
                // §§8.8.1, 15.3.7.3), even for same-origin redirects.
                if &resp_url != policy.probe_url {
                    return Err(AioductError::Redirect(
                        "partial response targets a different resource than the download probe"
                            .into(),
                    )
                    .with_url(resp_url));
                }
                let validated = validate_part_headers(resp.headers(), sub_range, policy.validator)
                    .map_err(|err| err.with_url(resp_url.clone()))?;

                reconcile_part_encodings(
                    &mut part_encodings,
                    validated.encodings,
                    policy.omitted_encoding,
                    &resp_url,
                )?;

                let sub_len_usize = usize::try_from(validated.len).map_err(|_| {
                    AioductError::Other(
                        format!("chunk length {} exceeds addressable memory", validated.len).into(),
                    )
                    .with_url(resp_url.clone())
                })?;

                match stream_exact_into_slice(
                    resp,
                    &mut task.slice[written..written + sub_len_usize],
                )
                .await
                {
                    Ok(()) => {
                        written += sub_len_usize;
                        match validated.last.checked_add(1) {
                            Some(next) => cursor = next,
                            None => break,
                        }
                    }
                    Err(err) => self.retry_body(err, &mut attempt).await?,
                }
            } else {
                return Err(AioductError::Status(status).with_url(resp_url));
            }
        }

        debug_assert_eq!(written, task.slice.len());
        // A probe byte or a short prefix must not replenish the budget
        // before this logical part has completed.
        self.deposit_retry_budget();
        Ok(PartOutcome::Completed {
            encodings: part_encodings.unwrap_or_default(),
        })
    }

    /// Stream a complete response (fallback `GET`,
    /// `Probe::Get` `200`/`203`, or `If-Range` `200`/`203` replacement) into
    /// `guard`, enforcing `max_bytes` before buffering and on every received
    /// frame.
    async fn collect_full_response_into(
        &self,
        resp: Response<T::Body>,
        guard: &mut OutputGuard<'_>,
    ) -> Result<(), AioductError> {
        let url = resp.url().clone();
        let max_bytes = self.config.max_bytes;
        if let Some(content_length) = parse_content_length(resp.headers(), "download response")
            .map_err(|e| e.with_url(url.clone()))?
        {
            if let Some(limit) = max_bytes
                && content_length > limit
            {
                return Err(AioductError::DownloadTooLarge {
                    limit_bytes: limit,
                    actual_bytes: Some(content_length),
                }
                .with_url(url));
            }
            let reserve = usize::try_from(content_length)
                .unwrap_or(MAX_INITIAL_FALLBACK_RESERVE)
                .min(MAX_INITIAL_FALLBACK_RESERVE);
            guard
                .buf
                .try_reserve(reserve)
                .map_err(|e| AioductError::Other(Box::new(e)).with_url(url.clone()))?;
        }

        let mut body = pin!(resp.into_http_response().into_body());
        let mut written: u64 = 0;

        while let Some(frame) = body.as_mut().frame().await {
            let frame = frame.map_err(|err| self.map_decoded_size_error(err, Some(&url)))?;
            if let Ok(data) = frame.into_data() {
                let new_written = written.checked_add(data.len() as u64).ok_or_else(|| {
                    AioductError::DownloadTooLarge {
                        limit_bytes: max_bytes.unwrap_or(u64::MAX),
                        actual_bytes: None,
                    }
                    .with_url(url.clone())
                })?;
                if let Some(limit) = max_bytes
                    && new_written > limit
                {
                    return Err(AioductError::DownloadTooLarge {
                        limit_bytes: limit,
                        actual_bytes: None,
                    }
                    .with_url(url));
                }
                guard
                    .buf
                    .try_reserve(data.len())
                    .map_err(|e| AioductError::Other(Box::new(e)).with_url(url.clone()))?;
                guard.buf.extend_from_slice(&data);
                written = new_written;
            }
        }

        Ok(())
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
    let effective_retry = config.retry.clone().or_else(|| transport.default_retry());
    let ctx = DownloadCtx {
        transport,
        url,
        config,
        effective_retry: effective_retry.as_ref(),
    };

    match config.probe {
        Probe::Head => {
            let head_resp = transport.send_head(url, config.retry.as_ref()).await?;
            let probe_url = head_resp.url().clone();
            let probe = finish_head_probe(head_resp, config.validator, config.max_bytes).await?;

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
                    let plan = RangedPlan {
                        probe_url,
                        total_size,
                        validator,
                        initial_encodings,
                        omitted_encoding,
                        initial_part0: None,
                    };
                    ctx.download_ranged_parts(plan, &mut guard).await
                }
                HeadProbe::FallbackGet => ctx.fallback_full_get(&mut guard).await,
            }
        }
        Probe::Get => {
            let probe_end = config.probe_get_end();
            //= references/rfc/rfc9110.txt#section-15.3.7.2
            //# A
            //# client that cannot process a "multipart/byteranges" response MUST NOT
            //# generate a request that asks for multiple ranges.
            let probe_range = HeaderValue::from_str(&format!("bytes=0-{probe_end}"))
                .map_err(|e| AioductError::Other(Box::new(e)))?;

            let mut attempt: u32 = 0;
            let resp = ctx.send_get(Some(probe_range), None, &mut attempt).await?;

            let status = resp.status();
            let probe_url = resp.url().clone();

            match status {
                StatusCode::PARTIAL_CONTENT => {
                    ctx.handle_probe_get_partial(resp, probe_end, attempt, &mut guard)
                        .await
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
                            ctx.deposit_retry_budget();
                            return Ok(guard.commit());
                        }
                        if let Some(limit) = config.max_bytes
                            && total > limit
                        {
                            return Err(AioductError::DownloadTooLarge {
                                limit_bytes: limit,
                                actual_bytes: Some(total),
                            }
                            .with_url(probe_url));
                        }
                    }
                    ctx.deposit_retry_budget();
                    ctx.fallback_full_get(&mut guard).await
                }
                s if is_complete_representation_status(s) => {
                    ctx.collect_full_response_with_retry(Some(resp), attempt, &mut guard)
                        .await
                }
                _ => Err(AioductError::Status(status).with_url(probe_url)),
            }
        }
    }
}

/// Stream a response body directly into `dest`, enforcing exact byte length
/// (rejecting both truncated and oversized bodies).
pub(super) async fn stream_exact_into_slice<B>(
    resp: Response<B>,
    dest: &mut [u8],
) -> Result<(), AioductError>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    let url = resp.url().clone();
    let expected_len = dest.len();
    let mut body = pin!(resp.into_http_response().into_body());
    let mut pos: usize = 0;

    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.map_err(|err| err.with_url(url.clone()))?;
        if let Ok(data) = frame.into_data() {
            let new_pos = pos.checked_add(data.len()).ok_or_else(|| {
                AioductError::Other(
                    format!("chunk body exceeded expected length of {expected_len} bytes").into(),
                )
                .with_url(url.clone())
            })?;
            if new_pos > expected_len {
                return Err(AioductError::Other(
                    format!(
                        "chunk body length mismatch: expected {expected_len} bytes, received more than {expected_len} bytes"
                    )
                    .into(),
                )
                .with_url(url));
            }
            dest[pos..new_pos].copy_from_slice(&data);
            pos = new_pos;
        }
    }

    if pos != expected_len {
        return Err(AioductError::Other(
            format!("chunk body length mismatch: expected {expected_len} bytes, got {pos}").into(),
        )
        .with_url(url));
    }

    Ok(())
}
