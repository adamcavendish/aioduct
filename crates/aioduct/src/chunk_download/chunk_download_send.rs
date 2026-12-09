use std::marker::PhantomData;

use futures_channel::mpsc;
use futures_core::Stream;
use http::HeaderValue;
use http::header::RANGE;

use crate::client::HttpEngineSend;
use crate::decompress::parse_content_encodings;
use crate::error::AioductError;
use crate::runtime::{ConnectorSend, RuntimePoll};

use super::{
    ChunkDownloadResult, DownloadedChunk, HeadProbe, ReassemblyDecompression,
    collect_fallback_response, finish_head_probe, reassemble_chunks,
};

/// Parallel range-request downloader for large files.
#[must_use = "a ChunkDownloadSend does nothing unless you call `.download()`"]
pub struct ChunkDownloadSend<R: RuntimePoll, C: ConnectorSend, O = crate::observer::NoopObserver> {
    client: HttpEngineSend<R, C, O>,
    url: String,
    chunks: usize,
    no_decompression: bool,
    _runtime: PhantomData<(R, C)>,
}

impl<R: RuntimePoll, C: ConnectorSend, O> std::fmt::Debug for ChunkDownloadSend<R, C, O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkDownloadSend")
            .field("url", &self.url)
            .finish()
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O> ChunkDownloadSend<R, C, O>
where
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    pub(crate) fn new(client: HttpEngineSend<R, C, O>, url: String) -> Self {
        Self {
            client,
            url,
            chunks: 4,
            no_decompression: false,
            _runtime: PhantomData,
        }
    }

    /// Set the number of parallel chunks (default: 4).
    pub fn chunks(mut self, n: usize) -> Self {
        self.chunks = n.max(1);
        self
    }

    /// Disable automatic decompression for this download.
    ///
    /// When enabled, the returned bytes are the raw transfer representation without
    /// post-reassembly decoding (and the fallback single `GET` also suppresses
    /// `Accept-Encoding` and response decoding), overriding the client default.
    pub fn no_decompression(mut self) -> Self {
        self.no_decompression = true;
        self
    }

    /// Execute the download and return the reassembled data.
    ///
    /// Probes the target with `HEAD` and fetches byte ranges without automatic
    /// `Accept-Encoding` so all requests negotiate the same representation
    /// (RFC 9110 §14.1.2). If the origin serves a content-coded representation,
    /// `206 Partial Content` fragments are kept raw during transfer, verified
    /// for consistent `Content-Encoding`, and decoded once after reassembly
    /// unless decompression is disabled on the client or via
    /// [`Self::no_decompression`] (RFC 9110 §8.4, §15.3.7.3).
    ///
    /// Falls back to a single `GET` when `HEAD` returns any status other than
    /// `200 OK` or `203 Non-Authoritative Information` (such as `403`, `405`,
    /// or `501` on `GET`-only signed URLs), when `Accept-Ranges: bytes` is
    /// absent or overridden by `none` (RFC 9110 §14.3), or when
    /// `Content-Length` is missing, zero, invalid, or conflicting
    /// (RFC 9110 §8.6).
    ///
    /// Returns [`AioductError`] if a request fails at the transport or URL
    /// layer, the fallback single `GET` returns a non-2xx status
    /// ([`AioductError::Status`] wrapped with request URL context), any ranged
    /// chunk does not return `206 Partial Content`, chunk `Content-Encoding`
    /// headers disagree with each other or with `HEAD`, or post-reassembly
    /// decoding fails or exceeds the client's `max_decoded_size`.
    pub async fn download(self) -> Result<ChunkDownloadResult, AioductError> {
        let client = self.client;
        let url = self.url;
        let no_decompression = self.no_decompression;

        // Omit automatic Accept-Encoding on HEAD and ranged GETs so both negotiate
        // the same representation (RFC 9110 §14.1.2). If the origin still serves a
        // content-encoded representation, fragments are fetched raw and decoded once
        // after reassembly.
        let head_resp = client.head(&url)?.no_decompression().send().await?;
        let probe = finish_head_probe(head_resp).await;

        let (total_size, head_encodings) = match probe {
            HeadProbe::Ranged {
                total_size,
                encodings,
            } => (total_size, encodings),
            HeadProbe::FallbackGet => {
                let mut req = client.get(&url)?;
                if no_decompression {
                    req = req.no_decompression();
                }
                let resp = req.send().await?;
                return collect_fallback_response(resp).await;
            }
        };

        let num_chunks = (self.chunks as u64).min(total_size) as usize;
        let chunk_size = total_size / num_chunks as u64;

        let (tx, mut rx) = mpsc::unbounded::<(usize, Result<DownloadedChunk, AioductError>)>();

        for i in 0..num_chunks {
            let start = i as u64 * chunk_size;
            let end = if i == num_chunks - 1 {
                total_size - 1
            } else {
                (i as u64 + 1) * chunk_size - 1
            };

            let url = url.clone();
            let range_value = format!("bytes={start}-{end}");
            let client = client.clone();
            let tx = tx.clone();

            R::spawn_send(async move {
                let result: Result<DownloadedChunk, AioductError> = async {
                    let range_header = HeaderValue::from_str(&range_value)
                        .map_err(|e| AioductError::Other(Box::new(e)))?;
                    let resp = client
                        .get(&url)?
                        .no_decompression()
                        .header(RANGE, range_header)
                        .send()
                        .await?;

                    if resp.status() != http::StatusCode::PARTIAL_CONTENT {
                        return Err(AioductError::Other(
                            format!(
                                "chunk request failed: expected 206 Partial Content, got {}",
                                resp.status()
                            )
                            .into(),
                        ));
                    }

                    let encodings = parse_content_encodings(resp.headers());
                    let data = resp.bytes().await?;
                    Ok(DownloadedChunk { data, encodings })
                }
                .await;

                let _ = tx.unbounded_send((i, result));
            });
        }

        drop(tx);

        let mut results: Vec<Option<Result<DownloadedChunk, AioductError>>> =
            (0..num_chunks).map(|_| None).collect();
        let mut received = 0;

        while received < num_chunks {
            let msg = std::future::poll_fn(|cx| std::pin::Pin::new(&mut rx).poll_next(cx)).await;
            match msg {
                Some((idx, result)) => {
                    results[idx] = Some(result);
                    received += 1;
                }
                None => {
                    return Err(AioductError::Other(
                        format!(
                            "chunk download tasks failed: received {received}/{num_chunks} results"
                        )
                        .into(),
                    ));
                }
            }
        }

        let decompression = if no_decompression {
            ReassemblyDecompression::Disabled
        } else {
            ReassemblyDecompression::Enabled
        };

        reassemble_chunks(
            total_size,
            &head_encodings,
            results,
            &client.core.accept_encoding,
            decompression,
        )
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use bytes::{BufMut, BytesMut};

    use super::*;
    use crate::runtime::TokioRuntime;
    use crate::runtime::tokio_rt::TcpConnector;

    #[test]
    fn chunks_clamps_to_one() {
        let client = crate::HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client.chunk_download("http://example.com/file");
        let dl = dl.chunks(0);
        assert_eq!(dl.chunks, 1);
    }

    #[test]
    fn chunks_accepts_large_value() {
        let client = crate::HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client.chunk_download("http://example.com/file").chunks(100);
        assert_eq!(dl.chunks, 100);
    }

    #[test]
    fn debug_format_includes_url() {
        let client = crate::HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client.chunk_download("http://example.com/large.bin");
        let dbg = format!("{dl:?}");
        assert!(dbg.contains("ChunkDownloadSend"));
        assert!(dbg.contains("large.bin"));
    }

    #[test]
    fn range_splitting_single_chunk() {
        let total_size: u64 = 100;
        let start = 0u64;
        let end = total_size - 1;
        assert_eq!(start, 0);
        assert_eq!(end, 99);
    }

    #[test]
    fn range_splitting_even() {
        let total_size: u64 = 100;
        let num_chunks: usize = 4;
        let chunk_size = total_size / num_chunks as u64;
        let mut ranges = Vec::new();
        for i in 0..num_chunks {
            let start = i as u64 * chunk_size;
            let end = if i == num_chunks - 1 {
                total_size - 1
            } else {
                (i as u64 + 1) * chunk_size - 1
            };
            ranges.push((start, end));
        }
        assert_eq!(ranges, vec![(0, 24), (25, 49), (50, 74), (75, 99)]);
    }

    #[test]
    fn range_splitting_uneven() {
        let total_size: u64 = 10;
        let num_chunks: usize = 3;
        let chunk_size = total_size / num_chunks as u64;
        let mut ranges = Vec::new();
        for i in 0..num_chunks {
            let start = i as u64 * chunk_size;
            let end = if i == num_chunks - 1 {
                total_size - 1
            } else {
                (i as u64 + 1) * chunk_size - 1
            };
            ranges.push((start, end));
        }
        assert_eq!(ranges[0], (0, 2));
        assert_eq!(ranges[1], (3, 5));
        assert_eq!(ranges[2], (6, 9));
    }

    #[test]
    fn num_chunks_capped_at_total_size() {
        let total_size: u64 = 3;
        let requested_chunks: u64 = 10;
        let num_chunks = requested_chunks.min(total_size) as usize;
        assert_eq!(num_chunks, 3);
    }

    #[test]
    fn chunk_download_result_debug() {
        let result = ChunkDownloadResult {
            total_size: 42,
            data: bytes::Bytes::from("hello"),
        };
        let dbg = format!("{result:?}");
        assert!(dbg.contains("42"));
    }

    #[test]
    fn no_decompression_sets_flag() {
        let client = crate::HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        let dl = client.chunk_download("http://example.com/file");
        assert!(!dl.no_decompression);
        let dl = dl.no_decompression();
        assert!(dl.no_decompression);
    }

    #[test]
    fn reassembly_order() {
        let mut buf = BytesMut::with_capacity(9);
        buf.put(&b"abc"[..]);
        buf.put(&b"def"[..]);
        buf.put(&b"ghi"[..]);
        assert_eq!(&buf[..], b"abcdefghi");
    }

    #[test]
    fn download_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let client = crate::HttpEngineSend::<TokioRuntime, TcpConnector>::new();
        assert_send(client.chunk_download("http://example.com/file").download());
    }
}
