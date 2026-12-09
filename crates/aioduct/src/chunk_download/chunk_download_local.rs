use std::marker::PhantomData;

use futures_channel::mpsc;
use futures_core::Stream;
use http::HeaderValue;
use http::header::{ACCEPT_RANGES, CONTENT_LENGTH, RANGE};

use crate::client::HttpEngineLocal;
use crate::decompress::parse_content_encodings;
use crate::error::AioductError;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::{ChunkDownloadResult, DownloadedChunk, ReassemblyDecompression, reassemble_chunks};

/// Parallel range-request downloader for `!Send` runtimes.
#[must_use = "a ChunkDownloadLocal does nothing unless you call `.download()`"]
pub struct ChunkDownloadLocal<
    R: RuntimeLocal,
    C: ConnectorLocal + Clone,
    O = crate::observer::NoopObserver,
> {
    client: HttpEngineLocal<R, C, O>,
    url: String,
    chunks: usize,
    no_decompression: bool,
    _runtime: PhantomData<(R, C)>,
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> std::fmt::Debug
    for ChunkDownloadLocal<R, C, O>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkDownloadLocal")
            .field("url", &self.url)
            .finish()
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: crate::observer::Observer>
    ChunkDownloadLocal<R, C, O>
{
    pub(crate) fn new(client: HttpEngineLocal<R, C, O>, url: String) -> Self {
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
    /// [`Self::no_decompression`] (RFC 9110 §8.4, §15.3.7.3). Falls back to a
    /// single `GET` when `Accept-Ranges: bytes` or a positive `Content-Length`
    /// is absent.
    ///
    /// Returns [`AioductError`] if `HEAD` fails, any ranged chunk does not
    /// return `206 Partial Content`, chunk `Content-Encoding` headers disagree
    /// with each other or with `HEAD`, or post-reassembly decoding fails or
    /// exceeds the client's `max_decoded_size`.
    pub async fn download(self) -> Result<ChunkDownloadResult, AioductError> {
        let client = self.client;
        let url = self.url;
        let no_decompression = self.no_decompression;

        // Omit automatic Accept-Encoding on HEAD and ranged GETs so both negotiate
        // the same representation (RFC 9110 §14.1.2). If the origin still serves a
        // content-encoded representation, fragments are fetched raw and decoded once
        // after reassembly.
        let head_resp = client
            .request_local(http::Method::HEAD, &url)?
            .no_decompression()
            .send()
            .await?;

        if !head_resp.status().is_success() {
            return Err(AioductError::Other(
                format!("HEAD request failed: {}", head_resp.status()).into(),
            ));
        }

        let head_encodings = parse_content_encodings(head_resp.headers());

        let accepts_ranges = head_resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("bytes"))
            .unwrap_or(false);

        let content_length = head_resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let total_size = match content_length {
            Some(len) if accepts_ranges && len > 0 => len,
            _ => {
                let mut req = client.get_local(&url)?;
                if no_decompression {
                    req = req.no_decompression();
                }
                let resp = req.send().await?;
                let data = resp.bytes().await?;
                let len = data.len() as u64;
                return Ok(ChunkDownloadResult {
                    total_size: len,
                    data,
                });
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

            R::spawn_local(async move {
                let result: Result<DownloadedChunk, AioductError> = async {
                    let range_header = HeaderValue::from_str(&range_value)
                        .map_err(|e| AioductError::Other(Box::new(e)))?;
                    let resp = client
                        .get_local(&url)?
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
        );
        let dbg = format!("{:?}", dl);
        assert!(dbg.contains("ChunkDownloadLocal"));
        assert!(dbg.contains("http://example.com/file.bin"));
    }

    #[test]
    fn chunks_sets_value() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        )
        .chunks(8);
        assert_eq!(dl.chunks, 8);
    }

    #[test]
    fn chunks_clamps_to_one() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        )
        .chunks(0);
        assert_eq!(dl.chunks, 1);
    }

    #[test]
    fn default_chunks_is_four() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        );
        assert_eq!(dl.chunks, 4);
    }

    #[test]
    fn no_decompression_sets_flag() {
        let client = test_client();
        let dl = ChunkDownloadLocal::<CompioRuntime, TcpConnector>::new(
            client,
            "http://example.com/file.bin".into(),
        );
        assert!(!dl.no_decompression);
        let dl = dl.no_decompression();
        assert!(dl.no_decompression);
    }
}
