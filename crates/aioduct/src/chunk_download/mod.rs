mod chunk_download_local;
mod chunk_download_send;

use bytes::{BufMut, Bytes, BytesMut};
use http::header::ACCEPT_RANGES;
use http::{HeaderMap, StatusCode};

use crate::decompress::{AcceptEncoding, decompress_bytes, parse_content_encodings};
use crate::error::AioductError;
use crate::message_framing::parse_content_length;
use crate::response::Response;

pub use chunk_download_local::ChunkDownloadLocal;
pub use chunk_download_send::ChunkDownloadSend;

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
}
