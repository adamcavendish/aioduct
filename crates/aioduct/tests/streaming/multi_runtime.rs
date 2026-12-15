use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use aioduct::body::RequestBodySend;
use aioduct::{AioductError, RuntimeCompletion};
use aioduct_test_server::h1::H1Server;
use bytes::Bytes;
use futures_util::stream;
use http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderValue, IF_RANGE, RANGE,
    TRANSFER_ENCODING,
};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const STREAM_ETAG: &str = "\"stream-v1\"";

/// A raw loopback HTTP/1.1 peer whose Tokio context stays on a dedicated thread.
/// Dropping the handle cancels active tasks and joins the thread outside any
/// client runtime.
struct RawStreamingPeer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RawStreamingPeer {
    fn spawn<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, TcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = accepted.clone();
        let handler = Arc::new(handler);
        let (ready, started) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    ready.send(addr).unwrap();
                    tokio::spawn(async move {
                        while let Ok((stream, _)) = listener.accept().await {
                            let _ = stream.set_nodelay(true);
                            let conn_index = accepted_srv.fetch_add(1, Ordering::SeqCst);
                            let handler = handler.clone();
                            tokio::spawn(async move {
                                handler(conn_index, stream).await;
                            });
                        }
                    });
                    let _ = stopped.await;
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            accepted,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn spawn_chunked_with_trailers(chunk_gap: Duration) -> Self {
        Self::spawn(move |_conn_index, mut stream| async move {
            read_request_headers(&mut stream).await;
            let headers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\nConnection: close\r\n\r\n";
            if stream.write_all(headers).await.is_err() {
                return;
            }
            let _ = stream.flush().await;

            for (idx, chunk) in [
                b"6\r\nalpha-\r\n".as_slice(),
                b"5\r\nbeta-\r\n",
                b"5\r\ngamma\r\n",
            ]
            .into_iter()
            .enumerate()
            {
                if idx > 0 {
                    tokio::time::sleep(chunk_gap).await;
                }
                if stream.write_all(chunk).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
            }

            let _ = stream.write_all(b"0\r\nx-checksum: crc-42\r\n\r\n").await;
            let _ = stream.flush().await;
        })
    }

    fn spawn_stalled_first_then_ok() -> Self {
        Self::spawn(|conn_index, mut stream| async move {
            read_request_headers(&mut stream).await;
            if conn_index == 0 {
                // Send chunked headers and two chunks over a keep-alive connection,
                // then stall without ever sending the terminating 0-length chunk.
                let partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n4\r\nwiki\r\n5\r\npedia\r\n";
                if stream.write_all(partial).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                // Wait until the client closes the connection (or the peer shuts down).
                let mut sink = [0u8; 16];
                let _ = stream.read(&mut sink).await;
            } else {
                let response =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(response).await;
                let _ = stream.flush().await;
            }
        })
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn accepted_connections(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for RawStreamingPeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn read_request_headers(stream: &mut TcpStream) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedUpload {
    path: String,
    chunked_transfer: bool,
    body_len: usize,
}

struct UploadEchoOrigin {
    server: H1Server,
    completed: Arc<Mutex<Vec<RecordedUpload>>>,
}

impl UploadEchoOrigin {
    fn spawn() -> Self {
        let completed = Arc::new(Mutex::new(Vec::new()));
        let completed_srv = completed.clone();

        let server = H1Server::spawn(move |req| {
            let completed_srv = completed_srv.clone();
            async move {
                let (parts, body) = req.into_parts();
                let path = parts.uri.path().to_owned();
                if path == "/health" {
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"healthy")))
                        .unwrap());
                }

                let chunked_transfer = parts
                    .headers
                    .get(TRANSFER_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));

                match body.collect().await {
                    Ok(collected) => {
                        let bytes = collected.to_bytes();
                        completed_srv.lock().unwrap().push(RecordedUpload {
                            path,
                            chunked_transfer,
                            body_len: bytes.len(),
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(bytes))
                            .unwrap())
                    }
                    Err(_) => Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::from_static(b"upload aborted")))
                        .unwrap()),
                }
            }
        });

        Self { server, completed }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr)
    }

    fn completed_uploads(&self) -> Vec<RecordedUpload> {
        self.completed.lock().unwrap().clone()
    }
}

struct RangedDownloadOrigin {
    server: H1Server,
    head_requests: Arc<AtomicUsize>,
    range_requests: Arc<AtomicUsize>,
}

impl RangedDownloadOrigin {
    fn spawn(payload: Vec<u8>) -> Self {
        let payload = Arc::new(payload);
        let head_requests = Arc::new(AtomicUsize::new(0));
        let range_requests = Arc::new(AtomicUsize::new(0));

        let payload_srv = payload.clone();
        let head_srv = head_requests.clone();
        let range_srv = range_requests.clone();

        let server = H1Server::spawn(move |req| {
            let payload = payload_srv.clone();
            let head_srv = head_srv.clone();
            let range_srv = range_srv.clone();
            async move {
                if req.method() == Method::HEAD {
                    head_srv.fetch_add(1, Ordering::SeqCst);
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(ACCEPT_RANGES, "bytes")
                        .header(CONTENT_LENGTH, payload.len().to_string())
                        .header(ETAG, STREAM_ETAG)
                        .body(Full::new(Bytes::new()))
                        .unwrap());
                }

                if let Some((start, end)) = parse_range_header(req.headers()) {
                    range_srv.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(
                        req.headers().get(IF_RANGE),
                        Some(&HeaderValue::from_static(STREAM_ETAG)),
                        "ranged part request must carry strong If-Range validator"
                    );
                    let end = end.min(payload.len() - 1);
                    let slice = &payload[start..=end];
                    return Ok(Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", payload.len()),
                        )
                        .header(CONTENT_LENGTH, slice.len().to_string())
                        .header(ETAG, STREAM_ETAG)
                        .body(Full::new(Bytes::copy_from_slice(slice)))
                        .unwrap());
                }

                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_LENGTH, payload.len().to_string())
                    .header(ETAG, STREAM_ETAG)
                    .body(Full::new(Bytes::copy_from_slice(&payload)))
                    .unwrap())
            }
        });

        Self {
            server,
            head_requests,
            range_requests,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.addr)
    }

    fn head_requests(&self) -> usize {
        self.head_requests.load(Ordering::SeqCst)
    }

    fn range_requests(&self) -> usize {
        self.range_requests.load(Ordering::SeqCst)
    }
}

fn parse_range_header(headers: &http::HeaderMap) -> Option<(usize, usize)> {
    let raw = headers.get(RANGE)?.to_str().ok()?;
    let spec = raw.strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

fn multi_chunk_upload_body() -> (RequestBodySend, Vec<u8>) {
    let parts = vec![
        Bytes::from_static(b"first-"),
        Bytes::from_static(b"second-"),
        Bytes::from_static(b"third-"),
        Bytes::from(vec![b'z'; 32 * 1024]),
    ];
    let mut expected = Vec::with_capacity(parts.iter().map(Bytes::len).sum());
    for part in &parts {
        expected.extend_from_slice(part);
    }
    let frames: Vec<Result<Frame<Bytes>, AioductError>> = parts
        .into_iter()
        .map(|chunk| Ok(Frame::data(chunk)))
        .collect();
    let body = StreamBody::new(stream::iter(frames)).boxed_unsync();
    (body, expected)
}

fn empty_upload_body() -> RequestBodySend {
    StreamBody::new(stream::empty::<Result<Frame<Bytes>, AioductError>>()).boxed_unsync()
}

fn failing_upload_body() -> RequestBodySend {
    let frames: Vec<Result<Frame<Bytes>, AioductError>> = vec![
        Ok(Frame::data(Bytes::from_static(b"prefix-chunk-"))),
        Ok(Frame::data(Bytes::from(vec![b'a'; 16 * 1024]))),
        Err(AioductError::Other(
            "injected mid-stream upload failure".into(),
        )),
    ];
    StreamBody::new(stream::iter(frames)).boxed_unsync()
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! streaming_contract {
    ($name:ident, $runtime:ident, $client:ident, $chunk_download:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::$client as Client;
                use aioduct::runtime::$runtime;
                use http::StatusCode;
                use http::header::HeaderValue;

                use super::super::super::{
                    RangedDownloadOrigin, RawStreamingPeer, RuntimeCompletion, UploadEchoOrigin,
                    empty_upload_body, failing_upload_body, multi_chunk_upload_body,
                };

                #[test]
                fn chunked_response_streams_incrementally_with_trailers() {
                    let peer =
                        RawStreamingPeer::spawn_chunked_with_trailers(Duration::from_millis(20));
                    let url = peer.url("/chunked");

                    $runtime::block_on(async {
                        let client = Client::new();
                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut stream = response.into_bytes_stream();
                        let mut assembled = Vec::new();
                        let mut chunk_count = 0usize;
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk.unwrap();
                            assert!(!bytes.is_empty(), "stream must yield non-empty chunks");
                            assembled.extend_from_slice(&bytes);
                            chunk_count += 1;
                        }

                        assert_eq!(assembled, b"alpha-beta-gamma");
                        assert!(
                            chunk_count >= 2,
                            "expected incremental multi-chunk delivery, got {chunk_count} chunk(s)"
                        );
                        let trailers = stream
                            .trailers()
                            .expect("chunked response trailers must be exposed after drain");
                        assert_eq!(
                            trailers.get("x-checksum"),
                            Some(&HeaderValue::from_static("crc-42"))
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn streaming_request_body_upload_echoes_all_chunks() {
                    let origin = UploadEchoOrigin::spawn();
                    let url = origin.url("/upload");

                    $runtime::block_on(async {
                        let client = Client::new();
                        let (body, expected) = multi_chunk_upload_body();
                        let response = client
                            .post(&url)
                            .unwrap()
                            .body_stream(body)
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), StatusCode::OK);
                        let echoed = response.bytes().await.unwrap();
                        assert_eq!(echoed.as_ref(), expected.as_slice());

                        let uploads = origin.completed_uploads();
                        assert_eq!(uploads.len(), 1);
                        assert_eq!(uploads[0].path, "/upload");
                        assert!(
                            uploads[0].chunked_transfer,
                            "unknown-length streaming upload must use chunked transfer encoding"
                        );
                        assert_eq!(uploads[0].body_len, expected.len());
                    })
                    .unwrap();
                }

                #[test]
                fn empty_streaming_request_body_upload_succeeds() {
                    let origin = UploadEchoOrigin::spawn();
                    let url = origin.url("/empty-upload");

                    $runtime::block_on(async {
                        let client = Client::new();
                        let response = client
                            .post(&url)
                            .unwrap()
                            .body_stream(empty_upload_body())
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(response.status(), StatusCode::OK);
                        assert!(response.bytes().await.unwrap().is_empty());

                        let uploads = origin.completed_uploads();
                        assert_eq!(uploads.len(), 1);
                        assert_eq!(uploads[0].path, "/empty-upload");
                        assert_eq!(uploads[0].body_len, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn mid_stream_upload_error_propagates_without_poisoning_client() {
                    let origin = UploadEchoOrigin::spawn();
                    let upload_url = origin.url("/upload");
                    let health_url = origin.url("/health");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .post(&upload_url)
                            .unwrap()
                            .body_stream(failing_upload_body())
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            !err.is_timeout(),
                            "mid-stream upload error must propagate immediately without timing out, got: {err:?}"
                        );

                        // A subsequent request on the same client must still succeed cleanly.
                        let followup = client.get(&health_url).unwrap().send().await.unwrap();
                        assert_eq!(followup.status(), StatusCode::OK);
                        assert_eq!(followup.text().await.unwrap(), "healthy");
                    })
                    .unwrap();

                    assert!(
                        origin.completed_uploads().is_empty(),
                        "aborted streaming upload must never complete on the origin"
                    );
                }

                #[test]
                fn early_drop_of_response_stream_evicts_connection_cleanly() {
                    let peer = RawStreamingPeer::spawn_stalled_first_then_ok();
                    let url = peer.url("/stream");

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .pool_idle_timeout(Duration::from_secs(60))
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let response = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(response.status(), StatusCode::OK);

                        let mut stream = response.into_bytes_stream();
                        let first_chunk = stream
                            .next()
                            .await
                            .expect("expected first chunk before stall")
                            .unwrap();
                        assert!(!first_chunk.is_empty());
                        assert!(
                            b"wikipedia".starts_with(&first_chunk),
                            "unexpected first chunk: {:?}",
                            String::from_utf8_lossy(&first_chunk)
                        );

                        // Drop the unread body stream mid-response so the stalled connection
                        // must be evicted rather than blocking or poisoning the pool.
                        drop(stream);

                        let followup = client.get(&url).unwrap().send().await.unwrap();
                        assert_eq!(followup.status(), StatusCode::OK);
                        assert_eq!(followup.text().await.unwrap(), "ok");
                    })
                    .unwrap();

                    assert!(
                        peer.accepted_connections() >= 2,
                        "expected at least 2 connections (evicted stalled stream + fresh follow-up), got {}",
                        peer.accepted_connections()
                    );
                }

                #[test]
                fn ranged_chunk_download_reassembles_all_parts() {
                    let payload: Vec<u8> = (0u8..=251).cycle().take(16 * 1024).collect();
                    let origin = RangedDownloadOrigin::spawn(payload.clone());
                    let url = origin.url("/artifact.bin");

                    $runtime::block_on(async {
                        let client = Client::new();
                        let result = client
                            .$chunk_download(&url)
                            .chunks(4)
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(result.total_size, payload.len() as u64);
                        assert_eq!(result.data.as_ref(), payload.as_slice());
                    })
                    .unwrap();

                    assert_eq!(origin.head_requests(), 1);
                    assert_eq!(origin.range_requests(), 4);
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    streaming_contract!(tokio, TokioRuntime, TokioClient, chunk_download);

    #[cfg(feature = "smol")]
    streaming_contract!(smol, SmolRuntime, SmolClient, chunk_download);

    #[cfg(feature = "compio")]
    streaming_contract!(compio, CompioRuntime, CompioClient, chunk_download_local);
}
