mod chunk_download_local;
mod chunk_download_send;

use bytes::{BufMut, Bytes, BytesMut};
use http::header::{ACCEPT_RANGES, CONTENT_RANGE, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use http_body_util::BodyExt;

use crate::decompress::{AcceptEncoding, decompress_bytes, parse_content_encodings};
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::response::Response;

pub use chunk_download_local::ChunkDownloadLocal;
pub use chunk_download_send::ChunkDownloadSend;

const MAX_INITIAL_CHUNK_CAPACITY: usize = 64 * 1024;

/// Result of a parallel chunk download.
#[derive(Debug)]
pub struct ChunkDownloadResult {
    /// Total size of the downloaded data in bytes.
    pub total_size: u64,
    /// The reassembled (and, unless disabled, decompressed) file data.
    pub data: Bytes,
}

/// Outcome of probing a target URL with `HEAD` to choose between parallel
/// byte-range requests and a single-`GET` fallback.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeadProbe {
    /// Target advertised `Accept-Ranges: bytes` with a positive `Content-Length`.
    Ranged {
        total_size: u64,
        encodings: Vec<String>,
    },
    /// Fall back to a single `GET` request (non-2xx `HEAD`, missing
    /// `Accept-Ranges: bytes`, or missing/zero `Content-Length`).
    FallbackGet,
}

/// Classify a `HEAD` probe response for parallel chunk downloading.
///
/// Only `200 OK` and `203 Non-Authoritative Information` carry complete
/// representation metadata suitable for ranged splitting (RFC 9110 §§15.3.1,
/// 15.3.4; `206` carries a partial `Content-Length`, and `204`/`205` have no
/// representation body). Any other status (such as `403`, `405`, or `501` on
/// `GET`-only signed URLs), `Accept-Ranges: none` (RFC 9110 §14.3), or a
/// missing, zero, non-digit, or conflicting `Content-Length` (RFC 9110 §8.6)
/// falls back to a single `GET` so `chunk_download` is never less capable than
/// a plain `GET`.
pub(super) fn classify_head_probe(status: StatusCode, headers: &HeaderMap) -> HeadProbe {
    if !matches!(
        status,
        StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
    ) {
        return HeadProbe::FallbackGet;
    }

    let mut has_bytes = false;
    for token in headers
        .get_all(ACCEPT_RANGES)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
    {
        if token.eq_ignore_ascii_case("none") {
            return HeadProbe::FallbackGet;
        }
        if token.eq_ignore_ascii_case("bytes") {
            has_bytes = true;
        }
    }

    if !has_bytes {
        return HeadProbe::FallbackGet;
    }

    let content_length = parse_content_length(headers, "HEAD response")
        .ok()
        .flatten();

    match content_length {
        Some(len) if len > 0 => HeadProbe::Ranged {
            total_size: len,
            encodings: parse_content_encodings(headers),
        },
        _ => HeadProbe::FallbackGet,
    }
}

/// Classify a `HEAD` probe response and drain any empty trailing `END_STREAM`
/// frame (such as split-frame HTTP/2 `HEAD`) without buffering unexpected body
/// bytes.
pub(super) async fn finish_head_probe<B>(head_resp: Response<B>) -> HeadProbe
where
    B: http_body::Body<Data = Bytes, Error = AioductError>,
{
    let probe = classify_head_probe(head_resp.status(), head_resp.headers());
    let _ = head_resp.into_buffered_with_limit(0, "HEAD probe").await;
    probe
}

/// Validate and buffer the fallback single-`GET` response, returning
/// [`AioductError::Status`] wrapped with request URL context on non-2xx.
pub(super) async fn collect_fallback_response<B>(
    resp: Response<B>,
) -> Result<ChunkDownloadResult, AioductError>
where
    B: http_body::Body<Data = Bytes, Error = AioductError>,
{
    let status = resp.status();
    if !status.is_success() {
        let url = resp.url().clone();
        return Err(AioductError::Status(status).with_url(url));
    }
    let data = resp.bytes().await?;
    let len = data.len() as u64;
    Ok(ChunkDownloadResult {
        total_size: len,
        data,
    })
}

/// Inclusive byte range `[start, end]` requested for a single chunk within a
/// representation of known size `total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ExpectedChunkRange {
    start: u64,
    end: u64,
    total: u64,
}

impl ExpectedChunkRange {
    pub(super) fn new(start: u64, end: u64, total: u64) -> Result<Self, AioductError> {
        if start > end || end >= total {
            return Err(AioductError::Other(
                format!("invalid requested byte range {start}-{end} for total length {total}")
                    .into(),
            ));
        }
        Ok(Self { start, end, total })
    }

    pub(super) fn len(self) -> u64 {
        // `new` guarantees `start <= end < total <= u64::MAX`, so `end - start + 1`
        // cannot overflow `u64` and is always at least 1.
        (self.end - self.start) + 1
    }

    pub(super) fn range_header_value(self) -> Result<HeaderValue, AioductError> {
        HeaderValue::from_str(&format!("bytes={}-{}", self.start, self.end))
            .map_err(|e| AioductError::Other(Box::new(e)))
    }
}

/// Parsed single-part `bytes` `Content-Range` value (RFC 9110 §§14.1, 14.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteContentRange {
    first: u64,
    last: u64,
    complete_length: Option<u64>,
}

fn parse_rfc_digits(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

/// Parse a `bytes` single-part `Content-Range` field value per RFC 9110 §§14.1, 14.4.
///
/// Accepts `range-unit SP first-pos "-" last-pos "/" ( complete-length / "*" )`
/// with case-insensitive `bytes` range unit and outer OWS. Rejects
/// `unsatisfied-range` (`*/total`), unknown range units, `last-pos < first-pos`,
/// `complete-length <= last-pos`, non-digit numerals, and integer overflow.
fn parse_byte_content_range(value: &str) -> Option<ByteContentRange> {
    let trimmed = value.trim_matches([' ', '\t']);
    let (unit, rest) = trimmed.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range_part, total_part) = rest.split_once('/')?;
    let (first_str, last_str) = range_part.split_once('-')?;
    let first = parse_rfc_digits(first_str)?;
    let last = parse_rfc_digits(last_str)?;
    if last < first {
        return None;
    }
    let complete_length = if total_part == "*" {
        None
    } else {
        let total = parse_rfc_digits(total_part)?;
        if total <= last {
            return None;
        }
        Some(total)
    };
    Some(ByteContentRange {
        first,
        last,
        complete_length,
    })
}

fn is_multipart_byteranges(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_TYPE).iter().any(|value| {
        let media_type = value
            .as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        media_type.eq_ignore_ascii_case(b"multipart/byteranges")
            || media_type.eq_ignore_ascii_case(b"multipart/x-byteranges")
    })
}

/// Validate headers of a single-part `206 Partial Content` chunk response
/// against the requested inclusive byte span and known representation size
/// (RFC 9110 §§14.4, 14.6, 15.3.7).
///
/// Returns the expected chunk length in bytes (`expected.len()`).
fn validate_chunk_headers(
    headers: &HeaderMap,
    expected: ExpectedChunkRange,
) -> Result<u64, AioductError> {
    let expected_len = expected.len();

    if is_multipart_byteranges(headers) {
        return Err(AioductError::Other(
            "chunk 206 response returned unexpected multipart/byteranges for a single-range request"
                .into(),
        ));
    }

    let mut content_ranges = headers.get_all(CONTENT_RANGE).iter();
    let header_value = content_ranges.next().ok_or_else(|| {
        AioductError::Other("chunk 206 response is missing required Content-Range header".into())
    })?;
    if content_ranges.next().is_some() {
        return Err(AioductError::Other(
            "chunk 206 response contains multiple Content-Range headers".into(),
        ));
    }

    let raw_range = header_value
        .to_str()
        .map_err(|e| AioductError::Other(Box::new(e)))?;
    let parsed = parse_byte_content_range(raw_range).ok_or_else(|| {
        AioductError::Other(
            format!("chunk 206 response has invalid Content-Range `{raw_range}`").into(),
        )
    })?;

    if parsed.first != expected.start || parsed.last != expected.end {
        return Err(AioductError::Other(
            format!(
                "chunk Content-Range mismatch: expected bytes {}-{}, got {}-{}",
                expected.start, expected.end, parsed.first, parsed.last
            )
            .into(),
        ));
    }

    if let Some(total) = parsed.complete_length
        && total != expected.total
    {
        return Err(AioductError::Other(
            format!(
                "chunk Content-Range total mismatch: expected {}, got {total}",
                expected.total
            )
            .into(),
        ));
    }

    if let Some(content_length) = parse_content_length(headers, "chunk 206 response")?
        && content_length != expected_len
    {
        return Err(AioductError::Other(
            format!(
                "chunk Content-Length mismatch: expected {expected_len} bytes, got {content_length}"
            )
            .into(),
        ));
    }

    Ok(expected_len)
}

/// Validate and buffer a single-part `206 Partial Content` chunk response.
///
/// Enforces `206 Partial Content`, rejects `multipart/byteranges`, validates
/// `Content-Range` and optional `Content-Length` against the requested byte
/// span and known total size (RFC 9110 §§14.4, 14.6, 15.3.7), and reads the
/// body with a strict byte bound so truncated and oversized parts are rejected
/// before reassembly.
pub(super) async fn collect_chunk_response<B>(
    resp: Response<B>,
    expected: ExpectedChunkRange,
) -> Result<DownloadedChunk, AioductError>
where
    B: http_body::Body<Data = Bytes, Error = AioductError>,
{
    let url = resp.url().clone();
    let status = resp.status();
    if status != StatusCode::PARTIAL_CONTENT {
        return Err(AioductError::Other(
            format!("chunk request failed: expected 206 Partial Content, got {status}").into(),
        )
        .with_url(url));
    }

    let expected_len = validate_chunk_headers(resp.headers(), expected)
        .map_err(|err| err.with_url(url.clone()))?;

    let expected_len_usize = usize::try_from(expected_len).map_err(|_| {
        AioductError::Other(
            format!("chunk length {expected_len} exceeds addressable memory").into(),
        )
        .with_url(url.clone())
    })?;

    let encodings = parse_content_encodings(resp.headers());
    let mut body = std::pin::pin!(resp.into_http_response().into_body());
    let mut buf = BytesMut::with_capacity(expected_len_usize.min(MAX_INITIAL_CHUNK_CAPACITY));

    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.map_err(|err| err.with_url(url.clone()))?;
        if let Ok(data) = frame.into_data() {
            let new_len = buf.len().checked_add(data.len()).ok_or_else(|| {
                AioductError::Other(
                    format!("chunk body exceeded expected length of {expected_len} bytes").into(),
                )
                .with_url(url.clone())
            })?;
            if new_len > expected_len_usize {
                return Err(AioductError::Other(
                    format!(
                        "chunk body length mismatch: expected {expected_len} bytes, received more than {expected_len} bytes"
                    )
                    .into(),
                )
                .with_url(url));
            }
            buf.extend_from_slice(&data);
        }
    }

    if buf.len() != expected_len_usize {
        return Err(AioductError::Other(
            format!(
                "chunk body length mismatch: expected {expected_len} bytes, got {}",
                buf.len()
            )
            .into(),
        )
        .with_url(url));
    }

    Ok(DownloadedChunk {
        data: buf.freeze(),
        encodings,
    })
}

#[derive(Debug)]
pub(super) struct DownloadedChunk {
    pub(super) data: Bytes,
    pub(super) encodings: Vec<String>,
}

/// Controls whether [`reassemble_chunks`] decodes the complete reassembled stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReassemblyDecompression {
    Enabled,
    Disabled,
}

/// Reassemble downloaded chunks in order, verify `Content-Encoding` consistency,
/// and decode the complete representation when decompression is enabled
/// (RFC 9110 §8.4, §15.3.7.3).
pub(super) fn reassemble_chunks(
    total_encoded_size: u64,
    head_encodings: &[String],
    results: Vec<Option<Result<DownloadedChunk, AioductError>>>,
    accept_encoding: &AcceptEncoding,
    decompression: ReassemblyDecompression,
) -> Result<ChunkDownloadResult, AioductError> {
    let capacity = usize::try_from(total_encoded_size).unwrap_or(0);
    let mut buf = BytesMut::with_capacity(capacity);
    let mut agreed_encodings: Option<Vec<String>> = if head_encodings.is_empty() {
        None
    } else {
        Some(head_encodings.to_vec())
    };

    for (idx, result) in results.into_iter().enumerate() {
        let chunk = result.ok_or_else(|| AioductError::Other("missing chunk".into()))??;
        match &agreed_encodings {
            Some(expected) => {
                if chunk.encodings != *expected {
                    return Err(AioductError::Other(
                        format!(
                            "chunk {idx} content-encoding mismatch: expected {expected:?}, got {:?}",
                            chunk.encodings
                        )
                        .into(),
                    ));
                }
            }
            None => {
                agreed_encodings = Some(chunk.encodings);
            }
        }
        buf.put(chunk.data);
    }

    let raw = buf.freeze();
    if raw.len() as u64 != total_encoded_size {
        return Err(AioductError::Other(
            format!(
                "reassembled chunk length mismatch: expected {total_encoded_size} bytes, got {}",
                raw.len()
            )
            .into(),
        ));
    }
    let encodings = agreed_encodings.unwrap_or_default();
    let data = match decompression {
        ReassemblyDecompression::Disabled => raw,
        ReassemblyDecompression::Enabled => decompress_bytes(raw, &encodings, accept_encoding)?,
    };
    let total_size = data.len() as u64;
    Ok(ChunkDownloadResult { total_size, data })
}

#[cfg(test)]
mod tests {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};

    use super::*;

    #[test]
    fn classify_head_probe_ranged_for_200_and_203() {
        for status in [StatusCode::OK, StatusCode::NON_AUTHORITATIVE_INFORMATION] {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT_RANGES, "Bytes".parse().unwrap());
            headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());
            headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());

            assert_eq!(
                classify_head_probe(status, &headers),
                HeadProbe::Ranged {
                    total_size: 1024,
                    encodings: vec!["gzip".to_owned()],
                }
            );
        }
    }

    #[test]
    fn classify_head_probe_falls_back_on_non_ranged_and_rejected_statuses() {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        headers.insert(CONTENT_LENGTH, "1024".parse().unwrap());

        for status in [
            StatusCode::NO_CONTENT,
            StatusCode::RESET_CONTENT,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::FOUND,
            StatusCode::NOT_MODIFIED,
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::NOT_IMPLEMENTED,
        ] {
            assert_eq!(
                classify_head_probe(status, &headers),
                HeadProbe::FallbackGet,
                "status {status} should fall back to single GET"
            );
        }
    }

    #[test]
    fn classify_head_probe_falls_back_when_accept_ranges_missing_or_contains_none() {
        let mut no_ranges = HeaderMap::new();
        no_ranges.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &no_ranges),
            HeadProbe::FallbackGet
        );

        let mut none_ranges = HeaderMap::new();
        none_ranges.insert(ACCEPT_RANGES, "none".parse().unwrap());
        none_ranges.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &none_ranges),
            HeadProbe::FallbackGet
        );

        let mut bytes_and_none = HeaderMap::new();
        bytes_and_none.insert(ACCEPT_RANGES, "bytes, none".parse().unwrap());
        bytes_and_none.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &bytes_and_none),
            HeadProbe::FallbackGet
        );

        let mut proxy_appended_none = HeaderMap::new();
        proxy_appended_none.append(ACCEPT_RANGES, "bytes".parse().unwrap());
        proxy_appended_none.append(ACCEPT_RANGES, "None".parse().unwrap());
        proxy_appended_none.insert(CONTENT_LENGTH, "1024".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &proxy_appended_none),
            HeadProbe::FallbackGet
        );
    }

    #[test]
    fn classify_head_probe_falls_back_on_missing_zero_invalid_or_conflicting_content_length() {
        let mut zero_len = HeaderMap::new();
        zero_len.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        zero_len.insert(CONTENT_LENGTH, "0".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &zero_len),
            HeadProbe::FallbackGet
        );

        let mut missing_len = HeaderMap::new();
        missing_len.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &missing_len),
            HeadProbe::FallbackGet
        );

        let mut plus_signed = HeaderMap::new();
        plus_signed.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        plus_signed.insert(CONTENT_LENGTH, "+1024".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &plus_signed),
            HeadProbe::FallbackGet
        );

        let mut conflicting = HeaderMap::new();
        conflicting.insert(ACCEPT_RANGES, "bytes".parse().unwrap());
        conflicting.append(CONTENT_LENGTH, "100".parse().unwrap());
        conflicting.append(CONTENT_LENGTH, "200".parse().unwrap());
        assert_eq!(
            classify_head_probe(StatusCode::OK, &conflicting),
            HeadProbe::FallbackGet
        );
    }

    #[test]
    fn reassemble_chunks_rejects_mismatched_chunk_encodings() {
        let results = vec![
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"aaa"),
                encodings: vec!["gzip".to_owned()],
            })),
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"bbb"),
                encodings: Vec::new(),
            })),
        ];

        let err = reassemble_chunks(
            6,
            &[],
            results,
            &AcceptEncoding::none(),
            ReassemblyDecompression::Enabled,
        )
        .unwrap_err();
        assert!(err.to_string().contains("content-encoding mismatch"));
    }

    #[test]
    fn reassemble_chunks_rejects_head_vs_chunk_encoding_mismatch() {
        let results = vec![Some(Ok(DownloadedChunk {
            data: Bytes::from_static(b"aaa"),
            encodings: Vec::new(),
        }))];

        let err = reassemble_chunks(
            3,
            &["gzip".to_owned()],
            results,
            &AcceptEncoding::none(),
            ReassemblyDecompression::Enabled,
        )
        .unwrap_err();
        assert!(err.to_string().contains("content-encoding mismatch"));
    }

    #[test]
    fn reassemble_chunks_allows_head_without_encoding_when_chunks_agree() {
        let results = vec![
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"abc"),
                encodings: vec!["gzip".to_owned()],
            })),
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"def"),
                encodings: vec!["gzip".to_owned()],
            })),
        ];

        let res = reassemble_chunks(
            6,
            &[],
            results,
            &AcceptEncoding::default(),
            ReassemblyDecompression::Disabled,
        )
        .unwrap();
        assert_eq!(res.total_size, 6);
        assert_eq!(res.data.as_ref(), b"abcdef");
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn reassemble_chunks_decodes_complete_gzip_stream_after_reassembly() {
        use std::io::Write;

        use flate2::Compression;
        use flate2::write::GzEncoder;

        let plain = b"AIODUCT-CHUNK-REASSEMBLY-".repeat(20);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&plain).unwrap();
        let encoded = encoder.finish().unwrap();
        let mid = encoded.len() / 2;

        let results = vec![
            Some(Ok(DownloadedChunk {
                data: Bytes::copy_from_slice(&encoded[..mid]),
                encodings: vec!["gzip".to_owned()],
            })),
            Some(Ok(DownloadedChunk {
                data: Bytes::copy_from_slice(&encoded[mid..]),
                encodings: vec!["gzip".to_owned()],
            })),
        ];

        let res = reassemble_chunks(
            encoded.len() as u64,
            &[],
            results,
            &AcceptEncoding::default(),
            ReassemblyDecompression::Enabled,
        )
        .unwrap();
        assert_eq!(res.total_size, plain.len() as u64);
        assert_eq!(res.data.as_ref(), plain.as_slice());
    }

    #[test]
    fn reassemble_chunks_rejects_mismatched_total_length() {
        let results = vec![
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"aaa"),
                encodings: Vec::new(),
            })),
            Some(Ok(DownloadedChunk {
                data: Bytes::from_static(b"bb"),
                encodings: Vec::new(),
            })),
        ];

        let err = reassemble_chunks(
            6,
            &[],
            results,
            &AcceptEncoding::none(),
            ReassemblyDecompression::Enabled,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("reassembled chunk length mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_byte_content_range_accepts_valid_rfc9110_values() {
        assert_eq!(
            parse_byte_content_range("bytes 0-3/12"),
            Some(ByteContentRange {
                first: 0,
                last: 3,
                complete_length: Some(12),
            })
        );
        assert_eq!(
            parse_byte_content_range("Bytes 4-7/12"),
            Some(ByteContentRange {
                first: 4,
                last: 7,
                complete_length: Some(12),
            })
        );
        assert_eq!(
            parse_byte_content_range("BYTES 0-0/1"),
            Some(ByteContentRange {
                first: 0,
                last: 0,
                complete_length: Some(1),
            })
        );
        assert_eq!(
            parse_byte_content_range("bytes 0-3/*"),
            Some(ByteContentRange {
                first: 0,
                last: 3,
                complete_length: None,
            })
        );
        assert_eq!(
            parse_byte_content_range(" \tbytes 10-19/100\t "),
            Some(ByteContentRange {
                first: 10,
                last: 19,
                complete_length: Some(100),
            })
        );
        assert_eq!(
            parse_byte_content_range("bytes 0-18446744073709551614/18446744073709551615"),
            Some(ByteContentRange {
                first: 0,
                last: u64::MAX - 1,
                complete_length: Some(u64::MAX),
            })
        );
    }

    #[test]
    fn parse_byte_content_range_rejects_invalid_rfc9110_values() {
        for invalid in [
            "",
            "bytes",
            "bytes 0-3",
            "items 0-3/12",
            "bytes */12",
            "bytes */*",
            "bytes 3-0/12",
            "bytes 0-12/12",
            "bytes 0-3/3",
            "bytes 0-3/0",
            "bytes +0-3/12",
            "bytes 0-+3/12",
            "bytes 0-3/+12",
            "bytes -1-3/12",
            "bytes  0-3/12",
            "bytes 0 - 3/12",
            "bytes 0-3 / 12",
            "bytes 0-3/12/34",
            "bytes 0-3-4/12",
            "bytes 0-18446744073709551616/18446744073709551617",
        ] {
            assert_eq!(
                parse_byte_content_range(invalid),
                None,
                "expected invalid Content-Range `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn validate_chunk_headers_checks_range_total_multipart_and_content_length() {
        let range = ExpectedChunkRange::new(4, 7, 12).unwrap();

        // Invalid requested range bounds are rejected up front.
        assert!(ExpectedChunkRange::new(12, 12, 12).is_err());
        assert!(ExpectedChunkRange::new(8, 4, 12).is_err());

        // Matching range + matching Content-Length
        let mut ok = HeaderMap::new();
        ok.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        ok.insert(CONTENT_LENGTH, "4".parse().unwrap());
        assert_eq!(validate_chunk_headers(&ok, range).unwrap(), 4);

        // Matching range + omitted Content-Length
        let mut ok_no_cl = HeaderMap::new();
        ok_no_cl.insert(CONTENT_RANGE, "Bytes 4-7/12".parse().unwrap());
        assert_eq!(validate_chunk_headers(&ok_no_cl, range).unwrap(), 4);

        // Valid unknown complete-length `*` per RFC 9110 §14.4
        let mut ok_wildcard = HeaderMap::new();
        ok_wildcard.insert(CONTENT_RANGE, "bytes 4-7/*".parse().unwrap());
        assert_eq!(validate_chunk_headers(&ok_wildcard, range).unwrap(), 4);

        // Missing Content-Range
        let missing = HeaderMap::new();
        assert!(
            validate_chunk_headers(&missing, range)
                .unwrap_err()
                .to_string()
                .contains("missing required Content-Range")
        );

        // Multiple Content-Range headers
        let mut duplicate = HeaderMap::new();
        duplicate.append(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        duplicate.append(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        assert!(
            validate_chunk_headers(&duplicate, range)
                .unwrap_err()
                .to_string()
                .contains("multiple Content-Range")
        );

        // Non-UTF-8 Content-Range preserves `ToStrError` in the source chain.
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            CONTENT_RANGE,
            http::HeaderValue::from_bytes(b"bytes 4-7/\xff").unwrap(),
        );
        let non_utf8_err = validate_chunk_headers(&non_utf8, range).unwrap_err();
        assert!(
            non_utf8_err.root_cause().is::<http::header::ToStrError>(),
            "expected preserved ToStrError root cause, got: {non_utf8_err:?}"
        );

        // Mismatched span (proxy returns first slice for second chunk)
        let mut wrong_span = HeaderMap::new();
        wrong_span.insert(CONTENT_RANGE, "bytes 0-3/12".parse().unwrap());
        assert!(
            validate_chunk_headers(&wrong_span, range)
                .unwrap_err()
                .to_string()
                .contains("Content-Range mismatch")
        );

        // Subset of requested range
        let mut subset = HeaderMap::new();
        subset.insert(CONTENT_RANGE, "bytes 4-5/12".parse().unwrap());
        assert!(
            validate_chunk_headers(&subset, range)
                .unwrap_err()
                .to_string()
                .contains("Content-Range mismatch")
        );

        // Mismatched total length
        let mut wrong_total = HeaderMap::new();
        wrong_total.insert(CONTENT_RANGE, "bytes 4-7/20".parse().unwrap());
        assert!(
            validate_chunk_headers(&wrong_total, range)
                .unwrap_err()
                .to_string()
                .contains("Content-Range total mismatch")
        );

        // RFC 9110 §15.3.7.2 multipart/byteranges without top-level Content-Range
        // and malformed hybrid responses with Content-Range are both rejected as multipart.
        for media_type in [
            "multipart/byteranges; boundary=SEP",
            "Multipart/Byteranges; boundary=SEP",
            "multipart/x-byteranges; boundary=SEP",
        ] {
            let mut multipart_only = HeaderMap::new();
            multipart_only.insert(CONTENT_TYPE, media_type.parse().unwrap());
            assert!(
                validate_chunk_headers(&multipart_only, range)
                    .unwrap_err()
                    .to_string()
                    .contains("multipart/byteranges"),
                "expected {media_type} (without Content-Range) to be rejected as multipart"
            );

            let mut multipart_with_cr = HeaderMap::new();
            multipart_with_cr.insert(CONTENT_TYPE, media_type.parse().unwrap());
            multipart_with_cr.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
            assert!(
                validate_chunk_headers(&multipart_with_cr, range)
                    .unwrap_err()
                    .to_string()
                    .contains("multipart/byteranges"),
                "expected {media_type} (with Content-Range) to be rejected as multipart"
            );
        }

        // Content-Length disagrees with expected range length
        let mut wrong_cl = HeaderMap::new();
        wrong_cl.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        wrong_cl.insert(CONTENT_LENGTH, "8".parse().unwrap());
        assert!(
            validate_chunk_headers(&wrong_cl, range)
                .unwrap_err()
                .to_string()
                .contains("Content-Length mismatch")
        );

        // Conflicting Content-Length headers
        let mut conflicting_cl = HeaderMap::new();
        conflicting_cl.insert(CONTENT_RANGE, "bytes 4-7/12".parse().unwrap());
        conflicting_cl.append(CONTENT_LENGTH, "4".parse().unwrap());
        conflicting_cl.append(CONTENT_LENGTH, "5".parse().unwrap());
        assert!(validate_chunk_headers(&conflicting_cl, range).is_err());
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tokio_tests {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use http_body::{Body, Frame};

    use super::*;

    struct VecFramesBody {
        frames: VecDeque<Result<Frame<Bytes>, AioductError>>,
        polled: Arc<AtomicUsize>,
    }

    impl Body for VecFramesBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.polled.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(self.frames.pop_front())
        }
    }

    #[tokio::test]
    async fn collect_chunk_response_validates_status_frames_and_bounds() {
        let url: http::Uri = "http://example.com/file.bin".parse().unwrap();
        let range = ExpectedChunkRange::new(4, 7, 12).unwrap();

        // 1. Valid multi-frame body with trailing empty frame and trailers.
        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", "ok".parse().unwrap());
        let ok_body = VecFramesBody {
            frames: vec![
                Ok(Frame::data(Bytes::from_static(b"BB"))),
                Ok(Frame::data(Bytes::from_static(b"BB"))),
                Ok(Frame::data(Bytes::new())),
                Ok(Frame::trailers(trailers)),
            ]
            .into(),
            polled: Arc::new(AtomicUsize::new(0)),
        };
        let ok_resp = Response::from_boxed(
            http::Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_RANGE, "bytes 4-7/12")
                .body(ok_body.boxed_unsync())
                .unwrap(),
            url.clone(),
        );
        let chunk = collect_chunk_response(ok_resp, range).await.unwrap();
        assert_eq!(chunk.data.as_ref(), b"BBBB");

        // 2. Non-206 status is rejected with URL context.
        let status_body = VecFramesBody {
            frames: vec![Ok(Frame::data(Bytes::from_static(b"BBBB")))].into(),
            polled: Arc::new(AtomicUsize::new(0)),
        };
        let status_resp = Response::from_boxed(
            http::Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_RANGE, "bytes 4-7/12")
                .body(status_body.boxed_unsync())
                .unwrap(),
            url.clone(),
        );
        let err = collect_chunk_response(status_resp, range)
            .await
            .unwrap_err();
        assert_eq!(err.url(), Some(&url));
        assert!(err.to_string().contains("expected 206 Partial Content"));

        // 3. Short body without Content-Length is rejected with URL context.
        let short_body = VecFramesBody {
            frames: vec![Ok(Frame::data(Bytes::from_static(b"BB")))].into(),
            polled: Arc::new(AtomicUsize::new(0)),
        };
        let short_resp = Response::from_boxed(
            http::Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_RANGE, "bytes 4-7/12")
                .body(short_body.boxed_unsync())
                .unwrap(),
            url.clone(),
        );
        let err = collect_chunk_response(short_resp, range).await.unwrap_err();
        assert_eq!(err.url(), Some(&url));
        assert!(
            err.to_string()
                .contains("chunk body length mismatch: expected 4 bytes, got 2"),
            "unexpected error: {err}"
        );

        // 4. Oversized body fails immediately on the overflowing frame without
        //    polling remaining frames.
        let polled = Arc::new(AtomicUsize::new(0));
        let oversized_body = VecFramesBody {
            frames: vec![
                Ok(Frame::data(Bytes::from_static(b"BBB"))),
                Ok(Frame::data(Bytes::from_static(b"BB"))),
                Ok(Frame::data(Bytes::from_static(b"NEVER_POLLED"))),
            ]
            .into(),
            polled: polled.clone(),
        };
        let oversized_resp = Response::from_boxed(
            http::Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(CONTENT_RANGE, "bytes 4-7/12")
                .body(oversized_body.boxed_unsync())
                .unwrap(),
            url.clone(),
        );
        let err = collect_chunk_response(oversized_resp, range)
            .await
            .unwrap_err();
        assert_eq!(err.url(), Some(&url));
        assert!(err.to_string().contains("chunk body length mismatch"));
        assert_eq!(
            polled.load(Ordering::Relaxed),
            2,
            "oversized body must stop polling immediately upon exceeding expected length"
        );
    }
}
