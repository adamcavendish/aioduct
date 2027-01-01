//! Pure RFC 9110 configuration validation, range partitioning, probe
//! classification, `206` header validation, content-encoding reconciliation,
//! and retry/decoded-size policy helpers for `chunk_download`.

#![forbid(unsafe_code)]

use std::time::Duration;

use http::header::{ACCEPT_RANGES, CONTENT_RANGE};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};

use crate::content_range::{ContentRange, is_multipart_byteranges};
use crate::core::time::UnixTime;
use crate::decompress::parse_content_encodings;
use crate::error::{AioductError, ChunkDownloadError, ContentRangeErrorKind};
use crate::message_framing::parse_content_length;
use crate::retry::{RetryConfig, RetryDecision, is_retryable_error};

use super::super::Probe;
use super::super::validator::{SelectedValidator, Validator, extract_validator, trim_ows};

const DEFAULT_CHUNKS: usize = 4;
const DEFAULT_CONCURRENCY: usize = 4;

/// Opaque identifier for a coordinator-issued HTTP request (probe or full-body `GET`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::chunk_download) struct RequestId(pub(super) u64);

/// Opaque identifier for a scheduled ranged logical part (`0, 1, 2, ...` in
/// ascending byte-offset order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(in crate::chunk_download) struct PartId(pub(super) u64);

impl PartId {
    #[inline]
    pub(in crate::chunk_download) const fn index(self) -> u64 {
        self.0
    }

    #[cfg(feature = "__fuzz")]
    #[inline]
    pub(in crate::chunk_download) const fn from_raw(idx: u64) -> Self {
        Self(idx)
    }
}

/// Opaque identifier for a scheduled monotonic backoff timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::chunk_download) struct TimerId(pub(super) u64);

/// Delivery mode selected by the caller's terminal download method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::chunk_download) enum DeliveryMode {
    /// `download` / `download_into`: single contiguous caller-owned buffer.
    SingleBuffer,
    /// `download_chunks`: ordered `Vec<DownloadedChunk>` without upfront reassembly.
    Chunks,
    /// `download_to_sink`: offset-addressed `ChunkSink` streaming.
    Sink,
}

/// Feature-independent content-coding decode capabilities snapshotted from the
/// client's `AcceptEncoding` at the driver boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::chunk_download) struct DecodeCapabilities {
    pub(in crate::chunk_download) gzip: bool,
    pub(in crate::chunk_download) deflate: bool,
    pub(in crate::chunk_download) brotli: bool,
    pub(in crate::chunk_download) zstd: bool,
    pub(in crate::chunk_download) max_decoded_size: Option<u64>,
}

impl DecodeCapabilities {
    #[inline]
    pub(super) const fn is_empty(self) -> bool {
        !(self.gzip || self.deflate || self.brotli || self.zstd)
    }

    pub(super) fn supports_encoding(self, encoding: &str) -> bool {
        if (encoding.eq_ignore_ascii_case("gzip") || encoding.eq_ignore_ascii_case("x-gzip"))
            && self.gzip
        {
            return true;
        }
        if encoding.eq_ignore_ascii_case("deflate") && self.deflate {
            return true;
        }
        if encoding.eq_ignore_ascii_case("br") && self.brotli {
            return true;
        }
        if encoding.eq_ignore_ascii_case("zstd") && self.zstd {
            return true;
        }
        false
    }

    /// Whether at least the outermost coding in `encodings` (in
    /// `Content-Encoding` application order) will be decoded.
    pub(super) fn will_decode(self, encodings: &[String]) -> bool {
        encodings
            .last()
            .is_some_and(|outermost| self.supports_encoding(outermost))
    }
}

/// Engine-level defaults snapshotted lazily after the first probe checkout so
/// providers observe exactly one checkout per request.
#[derive(Clone, Debug, Default)]
pub(in crate::chunk_download) struct PolicySnapshot {
    pub(in crate::chunk_download) decode: DecodeCapabilities,
    pub(in crate::chunk_download) default_retry: Option<RetryConfig>,
}

/// Explicit side effect on the effective `RetryBudget`.
///
/// Pure state machines never mutate a `RetryBudget` directly; drivers execute
/// these effects synchronously and feed `RetryBudgetWithdrawn` back for
/// [`Self::Withdraw`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum RetryBudgetEffect {
    /// Attempt to withdraw one retry token; driver must report `granted`.
    Withdraw,
    /// Refund one previously withdrawn, unconsumed retry token on cancellation.
    Refund,
    /// Deposit tokens after a completed transfer/part or probe fallback.
    Deposit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum PartSizing {
    Chunks(usize),
    ChunkBytes(u64),
}

#[derive(Clone, Debug)]
pub(in crate::chunk_download) struct DownloadConfig {
    pub(in crate::chunk_download) probe: Probe,
    pub(in crate::chunk_download) sizing: PartSizing,
    pub(in crate::chunk_download) concurrency: Option<usize>,
    pub(in crate::chunk_download) max_bytes: Option<u64>,
    pub(in crate::chunk_download) validator: Validator,
    pub(in crate::chunk_download) retry: Option<RetryConfig>,
    pub(in crate::chunk_download) no_decompression: bool,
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
    pub(in crate::chunk_download) fn validate(&self) -> Result<(), AioductError> {
        let field = match self.sizing {
            PartSizing::Chunks(0) => "chunks",
            PartSizing::ChunkBytes(0) => "chunk_bytes",
            _ if self.concurrency == Some(0) => "concurrency",
            _ => return Ok(()),
        };
        Err(AioductError::ZeroLimit { field })
    }

    pub(in crate::chunk_download) fn effective_concurrency(&self) -> usize {
        self.concurrency.unwrap_or(match self.sizing {
            PartSizing::Chunks(n) => n,
            PartSizing::ChunkBytes(_) => DEFAULT_CONCURRENCY,
        })
    }

    /// Inclusive end offset for the initial `Probe::Get` `Range: bytes=0-{end}`
    /// header.
    pub(in crate::chunk_download) fn probe_get_end(&self) -> u64 {
        match self.sizing {
            PartSizing::Chunks(_) => 0,
            PartSizing::ChunkBytes(size) => {
                let desired_end = size.saturating_sub(1);
                match self.max_bytes {
                    Some(0) => 0,
                    Some(limit) => desired_end.min(limit - 1),
                    None => desired_end,
                }
            }
        }
    }
}

/// Request options passed to `DownloadTransport::send_get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GetOptions {
    pub(in crate::chunk_download) range: Option<HeaderValue>,
    pub(in crate::chunk_download) if_range: Option<HeaderValue>,
    pub(in crate::chunk_download) no_decompression: bool,
    pub(in crate::chunk_download) max_bytes: Option<u64>,
}

/// Policy for a `206` part that omits `Content-Encoding` (RFC 9110 §15.3.7).
//= references/rfc/rfc9110.txt#section-15.3.7
//# A sender that generates a 206 response to a request with an If-Range
//# header field SHOULD NOT generate other representation header fields
//# beyond those required because the client already has a prior response
//# containing those header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum OmittedEncodingPolicy {
    /// Prior probe already established `Content-Encoding` and `If-Range` was
    /// sent, so an omitted `Content-Encoding` on a `206` inherits the probe's
    /// encoding list.
    InheritProbe,
    /// Every `206` part must explicitly match the agreed `Content-Encoding`.
    RequireExplicit,
}

impl OmittedEncodingPolicy {
    pub(super) fn for_plan(validator: &SelectedValidator, probe_established: bool) -> Self {
        if validator.sends_if_range() && probe_established {
            Self::InheritProbe
        } else {
            Self::RequireExplicit
        }
    }
}

/// How `PartStreamMachine` should react when a `206` part carries a decodable
/// `Content-Encoding` while no encoding was established by the probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum EncodedPartPolicy {
    /// Stream raw encoded bytes into the part writer (used when reassembling
    /// into memory for post-assembly decompression or when decompression is
    /// disabled).
    StreamRaw,
    /// Abort before writing raw compressed frames to the writer and signal a
    /// decoded single-`GET` fallback.
    FallbackDecodedGet,
}

/// Outcome of probing a target URL with `HEAD` to choose between parallel
/// byte-range requests and a single-`GET` fallback.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::chunk_download) enum HeadProbe {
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
pub(in crate::chunk_download) fn accept_ranges_supports_bytes(headers: &HeaderMap) -> bool {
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
pub(in crate::chunk_download) fn classify_head_probe(
    status: StatusCode,
    headers: &HeaderMap,
    validator_policy: Validator,
    max_bytes: Option<u64>,
    now: UnixTime,
) -> Result<HeadProbe, AioductError> {
    if !is_complete_representation_status(status) {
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

/// Inclusive byte range `[start, end]` requested for a single chunk within a
/// representation of known size `total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::chunk_download) struct ExpectedChunkRange {
    start: u64,
    end: u64,
    total: u64,
}

impl ExpectedChunkRange {
    //= references/rfc/rfc9110.txt#section-14.1.1
    //# An int-range is invalid if the last-pos value is present and less
    //# than the first-pos.
    pub(in crate::chunk_download) fn new(
        start: u64,
        end: u64,
        total: u64,
    ) -> Result<Self, AioductError> {
        if start > end || end >= total {
            return Err(AioductError::ChunkDownload(
                ChunkDownloadError::InvalidRange { start, end, total },
            ));
        }
        Ok(Self { start, end, total })
    }

    pub(in crate::chunk_download) fn start(self) -> u64 {
        self.start
    }

    pub(in crate::chunk_download) fn end(self) -> u64 {
        self.end
    }

    pub(in crate::chunk_download) fn total(self) -> u64 {
        self.total
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //# In the byte-range syntax, first-pos, last-pos, and suffix-length are
    //# expressed as decimal number of octets.  Since there is no predefined
    //# limit to the length of content, recipients MUST anticipate
    //# potentially large decimal numerals and prevent parsing errors due to
    //# integer conversion overflows.
    pub(in crate::chunk_download) fn len(self) -> u64 {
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
    pub(in crate::chunk_download) fn range_header_value(self) -> Result<HeaderValue, AioductError> {
        HeaderValue::from_str(&format!("bytes={}-{}", self.start, self.end))
            .map_err(|e| AioductError::InvalidHeader(format!("invalid Range header: {e}")))
    }
}

/// Lazy iterator yielding logical byte ranges for a download.
#[derive(Clone, Copy, Debug)]
pub(in crate::chunk_download) struct RangePlanIter {
    total: u64,
    count: u64,
    step: u64,
    next: u64,
}

impl RangePlanIter {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(in crate::chunk_download) fn remaining(&self) -> u64 {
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
pub(in crate::chunk_download) fn plan_ranges(total: u64, sizing: PartSizing) -> RangePlanIter {
    let (count, step) = match sizing {
        PartSizing::Chunks(n) => {
            let count = (n as u64).min(total);
            (count, total / count.max(1))
        }
        PartSizing::ChunkBytes(size) => {
            let step = size.max(1);
            (total.div_ceil(step), step)
        }
    };
    RangePlanIter {
        total,
        count,
        step,
        next: 0,
    }
}

/// Indexed queue of planned logical ranges paired with monotonic [`PartId`]s.
#[derive(Clone, Copy, Debug)]
pub(super) struct RangeQueue {
    iter: RangePlanIter,
    next_index: u64,
}

impl RangeQueue {
    pub(super) fn new(iter: RangePlanIter) -> Self {
        Self {
            iter,
            next_index: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn remaining(&self) -> u64 {
        self.iter.remaining()
    }

    pub(super) fn pop(&mut self) -> Option<(PartId, ExpectedChunkRange)> {
        let range = self.iter.next()?;
        let id = PartId(self.next_index);
        self.next_index = self.next_index.saturating_add(1);
        Some((id, range))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::chunk_download) struct ParsedSinglePart206 {
    pub(in crate::chunk_download) first: u64,
    pub(in crate::chunk_download) last: u64,
    pub(in crate::chunk_download) len: u64,
    pub(in crate::chunk_download) complete_length: Option<u64>,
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
pub(in crate::chunk_download) fn validate_probe_get_headers(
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
pub(in crate::chunk_download) struct ValidatedPartHeaders {
    pub(in crate::chunk_download) last: u64,
    pub(in crate::chunk_download) len: u64,
    pub(in crate::chunk_download) encodings: Vec<String>,
}

/// Validate headers of a single-part `206 Partial Content` chunk response
/// against the requested inclusive byte span, known representation size, and
/// selected strong validator (RFC 9110 §§14.4, 14.6, 15.3.7, 15.3.7.3).
///
/// Accepts either the full requested range or a valid RFC 9110 §15.3.7 prefix
/// subrange (`first == expected.start && expected.start <= last <= expected.end`),
/// returning the validated end offset, exact byte length, and normalized
/// `Content-Encoding` list.
pub(in crate::chunk_download) fn validate_part_headers(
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
pub(in crate::chunk_download) fn reconcile_part_encodings(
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

pub(in crate::chunk_download) fn check_ranged_max_bytes(
    total_size: u64,
    max_bytes: Option<u64>,
    probe_url: &Uri,
) -> Result<(), AioductError> {
    if let Some(limit) = max_bytes
        && total_size > limit
    {
        return Err(AioductError::DownloadTooLarge {
            limit_bytes: limit,
            actual_bytes: Some(total_size),
        }
        .with_url(probe_url.clone()));
    }
    Ok(())
}

pub(super) fn should_decode(
    no_decompression: bool,
    decode: DecodeCapabilities,
    encodings: &[String],
) -> bool {
    !no_decompression && decode.will_decode(encodings)
}

pub(super) fn attach_url_if_valid(err: AioductError, url: &str) -> AioductError {
    match url.parse::<Uri>() {
        Ok(uri) => err.with_url(uri),
        Err(_) => err,
    }
}

pub(super) fn map_decoded_size_error(
    err: AioductError,
    url: Option<&Uri>,
    fallback_url: &str,
    max_bytes: Option<u64>,
    client_max_decoded_size: Option<u64>,
) -> AioductError {
    if let Some(limit) = max_bytes
        && client_max_decoded_size.is_none_or(|cm| limit <= cm)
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
            None => attach_url_if_valid(mapped, fallback_url),
        };
    }
    match url {
        Some(uri) => err.with_url(uri.clone()),
        None => err,
    }
}

/// Pure retry decision returned by [`evaluate_body_retry`] when a transient
/// mid-body failure is eligible for retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BodyRetryPlan {
    pub(super) needs_budget: bool,
    pub(super) delay: Duration,
}

/// Pure eligibility and backoff calculation for mid-body transport/length
/// failures against the shared per-part or full-response `attempt` counter.
pub(super) fn evaluate_body_retry(
    retry_cfg: Option<&RetryConfig>,
    err: &AioductError,
    attempt: u32,
) -> Option<BodyRetryPlan> {
    let cfg = retry_cfg?;
    if err.is_download_too_large() || err.is_validator_mismatch() || attempt >= cfg.max_retries {
        return None;
    }
    let retry = match cfg.classify_error(err, &Method::GET, attempt) {
        RetryDecision::Retry => true,
        RetryDecision::DoNotRetry => false,
        RetryDecision::UseDefault => is_retryable_error(err),
    };
    if !retry {
        return None;
    }
    Some(BodyRetryPlan {
        needs_budget: cfg.budget.is_some(),
        delay: cfg.delay_for_attempt(attempt),
    })
}

#[cfg(test)]
mod tests {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, DATE, ETAG, LAST_MODIFIED};

    use crate::error::{ValidatorHeader, ValidatorMismatchKind};
    use crate::retry::RetryBudget;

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

    #[test]
    fn decode_capabilities_and_map_decoded_size_error() {
        let caps = DecodeCapabilities {
            gzip: true,
            deflate: false,
            brotli: true,
            zstd: false,
            max_decoded_size: Some(1000),
        };
        assert!(!caps.is_empty());
        assert!(caps.will_decode(&["gzip".to_owned()]));
        assert!(caps.will_decode(&["x-gzip".to_owned()]));
        assert!(caps.will_decode(&["deflate".to_owned(), "br".to_owned()]));
        assert!(!caps.will_decode(&["gzip".to_owned(), "custom".to_owned()]));
        assert!(!caps.will_decode(&[]));
        assert!(!should_decode(true, caps, &["gzip".to_owned()]));
        assert!(should_decode(false, caps, &["gzip".to_owned()]));
        assert!(DecodeCapabilities::default().is_empty());

        let url: Uri = "http://example.com/file".parse().unwrap();
        let err = AioductError::DecodedSizeExceeded { limit_bytes: 512 };
        let mapped = map_decoded_size_error(
            err,
            Some(&url),
            "http://example.com/file",
            Some(512),
            Some(1000),
        );
        assert!(mapped.is_download_too_large());
        assert_eq!(mapped.url(), Some(&url));

        // When client max_decoded_size is stricter than download max_bytes, preserve DecodedSizeExceeded.
        let err2 = AioductError::DecodedSizeExceeded { limit_bytes: 256 };
        let unmapped = map_decoded_size_error(
            err2,
            Some(&url),
            "http://example.com/file",
            Some(512),
            Some(256),
        );
        assert_eq!(unmapped.decoded_size_limit(), Some(256));
    }

    #[test]
    fn evaluate_body_retry_and_range_queue_invariants() {
        let cfg = RetryConfig::default()
            .max_retries(2)
            .initial_backoff(Duration::from_millis(50))
            .budget(RetryBudget::new(4, 1));
        let retryable = AioductError::Timeout;
        let plan = evaluate_body_retry(Some(&cfg), &retryable, 0).unwrap();
        assert!(plan.needs_budget);
        assert_eq!(plan.delay, Duration::from_millis(50));
        assert!(evaluate_body_retry(Some(&cfg), &retryable, 2).is_none());
        assert!(
            evaluate_body_retry(
                Some(&cfg),
                &AioductError::DownloadTooLarge {
                    limit_bytes: 10,
                    actual_bytes: Some(20),
                },
                0,
            )
            .is_none()
        );

        let mut q = RangeQueue::new(plan_ranges(10, PartSizing::Chunks(3)));
        assert_eq!(q.remaining(), 3);
        let (id0, r0) = q.pop().unwrap();
        assert_eq!(id0.index(), 0);
        assert_eq!((r0.start(), r0.end()), (0, 2));
        let (id1, r1) = q.pop().unwrap();
        assert_eq!(id1.index(), 1);
        assert_eq!((r1.start(), r1.end()), (3, 5));
        let (id2, r2) = q.pop().unwrap();
        assert_eq!(id2.index(), 2);
        assert_eq!((r2.start(), r2.end()), (6, 9));
        assert!(q.pop().is_none());
        assert_eq!(q.remaining(), 0);
    }
}
