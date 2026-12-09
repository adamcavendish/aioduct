mod chunk_download_local;
mod chunk_download_send;

use bytes::{BufMut, Bytes, BytesMut};

use crate::decompress::{AcceptEncoding, decompress_bytes};
use crate::error::AioductError;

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
    use super::*;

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
