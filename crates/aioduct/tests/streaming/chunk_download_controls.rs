use std::future::Future;
use std::io::ErrorKind;
#[cfg(feature = "gzip")]
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Mutex;

use aioduct::{AioductError, ChunkSink, IoError};
use aioduct_test_server::raw::{raw_server, raw_streaming_server};
use bytes::Bytes;
#[cfg(feature = "gzip")]
use flate2::{Compression, write::GzEncoder};

struct RecordingSink {
    prepares: Mutex<Vec<Option<u64>>>,
    buf: Mutex<Vec<u8>>,
}

impl RecordingSink {
    fn new() -> Self {
        Self {
            prepares: Mutex::new(Vec::new()),
            buf: Mutex::new(Vec::new()),
        }
    }

    fn prepares(&self) -> Vec<Option<u64>> {
        self.prepares.lock().unwrap().clone()
    }

    fn bytes(&self) -> Vec<u8> {
        self.buf.lock().unwrap().clone()
    }
}

impl ChunkSink for RecordingSink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        self.prepares.lock().unwrap().push(total_size);
        let mut buf = self.buf.lock().unwrap();
        buf.clear();
        if let Some(len) = total_size {
            buf.resize(len as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut buf = self.buf.lock().unwrap();
        let start = offset as usize;
        let end = start + data.len();
        if end > buf.len() {
            buf.resize(end, 0);
        }
        buf[start..end].copy_from_slice(&data);
        Ok(())
    }
}

struct FailingWriteSink;

impl ChunkSink for FailingWriteSink {
    fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
        Err(AioductError::Io(IoError::new(
            ErrorKind::BrokenPipe,
            "simulated disk write failure",
        )))
    }
}

struct FailingPrepareSink;

impl ChunkSink for FailingPrepareSink {
    fn prepare(&self, _total_size: Option<u64>) -> Result<(), AioductError> {
        Err(AioductError::Io(IoError::new(
            ErrorKind::PermissionDenied,
            "simulated sink prepare failure",
        )))
    }

    fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
        panic!("write_at must not be called when prepare fails");
    }
}

#[cfg(feature = "gzip")]
fn gzip_encode(data: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), level);
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn parse_range_header(headers: &hyper::HeaderMap) -> Option<(usize, usize)> {
    let raw = headers.get("range")?.to_str().ok()?;
    let spec = raw.strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

struct RawPeer {
    addr: SocketAddr,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RawPeer {
    fn spawn_response<F, Fut>(handler: F) -> Self
    where
        F: Fn(Vec<u8>) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = Vec<u8>> + Send + 'static,
    {
        Self::spawn_inner(async move { raw_server(handler).await })
    }

    fn spawn_streaming<F, Fut>(handler: F) -> Self
    where
        F: Fn(Vec<u8>, tokio::net::TcpStream) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::spawn_inner(async move { raw_streaming_server(handler).await })
    }

    fn spawn_inner<Fut>(factory: Fut) -> Self
    where
        Fut: Future<Output = SocketAddr> + Send + 'static,
    {
        let (ready, started) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let addr = factory.await;
                    ready.send(addr).unwrap();
                    let _ = stopped.await;
                });
        });
        let addr = started.recv().unwrap();
        Self {
            addr,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

macro_rules! chunk_download_contract {
    ($name:ident, $runtime:ty, $client:ident) => {
        pub mod $name {
            pub mod core {
                use std::convert::Infallible;
                use std::ops::Deref;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
                use std::time::{Duration, Instant};

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{
                    AioductError, ChunkDownload, ChunkDownloadError, ChunkEngineProvider,
                    ExecutionMode, HttpCache, HttpEngine, NoopObserver, Probe, RetryBudget,
                    RetryConfig, Validator, ValidatorHeader, ValidatorMismatchKind,
                };
                use aioduct_test_server::h1::{H1Server, hello};
                use bytes::Bytes;
                use http_body_util::Full;
                use hyper::Response;
                use tokio::io::{AsyncReadExt, AsyncWriteExt};

                use super::super::super::{
                    FailingPrepareSink, FailingWriteSink, RawPeer, RecordingSink,
                    parse_range_header,
                };

                #[test]
                fn zero_download_limits_fail_before_url_parsing_probe_or_buffer_changes() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        // Validation must reject zero limits even before parsing the URL.
                        let invalid_url_dl =
                            || client.chunk_download("invalid url").probe(Probe::Get);
                        for (builder, expected) in [
                            (invalid_url_dl().chunks(0), "chunks"),
                            (invalid_url_dl().chunk_bytes(0), "chunk_bytes"),
                            (invalid_url_dl().concurrency(0), "concurrency"),
                        ] {
                            let err = builder.download().await.unwrap_err();
                            assert!(
                                matches!(err, AioductError::ZeroLimit { field } if field == expected)
                            );
                        }

                        let url = format!("http://{addr}/file");
                        let mut out = b"keep".to_vec();
                        for probe in [Probe::Head, Probe::Get] {
                            let download = || client.chunk_download(&url).probe(probe);
                            for (builder, expected) in [
                                (download().chunks(0), "chunks"),
                                (download().chunk_bytes(0), "chunk_bytes"),
                                (download().concurrency(0), "concurrency"),
                            ] {
                                let err = builder.download_into(&mut out).await.unwrap_err();
                                assert!(
                                    matches!(err, AioductError::ZeroLimit { field } if field == expected)
                                );
                                assert_eq!(out, b"keep");
                            }
                            for (builder, expected) in [
                                (download().chunks(0), "chunks"),
                                (download().chunk_bytes(0), "chunk_bytes"),
                                (download().concurrency(0), "concurrency"),
                            ] {
                                let err = builder.download_chunks().await.unwrap_err();
                                assert!(
                                    matches!(err, AioductError::ZeroLimit { field } if field == expected)
                                );
                            }
                            for (builder, expected) in [
                                (download().chunks(0), "chunks"),
                                (download().chunk_bytes(0), "chunk_bytes"),
                                (download().concurrency(0), "concurrency"),
                            ] {
                                let sink = Arc::new(RecordingSink::new());
                                let err = builder
                                    .download_to_sink(Arc::clone(&sink))
                                    .await
                                    .unwrap_err();
                                assert!(
                                    matches!(err, AioductError::ZeroLimit { field } if field == expected)
                                );
                                assert!(
                                    sink.prepares().is_empty(),
                                    "sink.prepare must not run on ZeroLimit"
                                );
                            }
                        }
                    })
                    .unwrap();

                    assert_eq!(server.counter.connections(), 0);
                }

                #[test]
                fn download_checks_only_the_final_sizing_and_concurrency() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let url = format!("http://{addr}/file");
                        for builder in [
                            client.chunk_download(&url).chunks(0).chunk_bytes(8),
                            client.chunk_download(&url).chunk_bytes(0).chunks(2),
                        ] {
                            let result = builder
                                .concurrency(0)
                                .concurrency(1)
                                .download()
                                .await
                                .unwrap();
                            assert_eq!(result.data, "hello aioduct");
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn head_fallback_handles_no_ranges_403_and_error_statuses() {
                    let server = H1Server::spawn(|req| async move {
                        match (req.uri().path(), req.method().as_str()) {
                            ("/no-ranges", "HEAD") => Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-length", "11")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            ),
                            ("/no-ranges", _) => {
                                Ok(Response::new(Full::new(Bytes::from("hello world"))))
                            }
                            ("/head-403", "HEAD") => Ok(Response::builder()
                                .status(403)
                                .body(Full::new(Bytes::from("head not allowed")))
                                .unwrap()),
                            ("/head-403", _) => Ok(Response::builder()
                                .header("content-length", "5")
                                .body(Full::new(Bytes::from("video")))
                                .unwrap()),
                            ("/missing", _) => Ok(Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from("not found")))
                                .unwrap()),
                            ("/broken", "HEAD") => Ok(Response::builder()
                                .status(403)
                                .body(Full::new(Bytes::from("head not allowed")))
                                .unwrap()),
                            ("/broken", _) => Ok(Response::builder()
                                .status(500)
                                .body(Full::new(Bytes::from("internal error")))
                                .unwrap()),
                            other => panic!("unexpected request: {other:?}"),
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let no_ranges = client
                            .chunk_download(&format!("http://{addr}/no-ranges"))
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(no_ranges.total_size, 11);
                        assert_eq!(&no_ranges.data[..], b"hello world");

                        let head_403 = client
                            .chunk_download(&format!("http://{addr}/head-403"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(head_403.total_size, 5);
                        assert_eq!(head_403.data.as_ref(), b"video");

                        let missing_url = format!("http://{addr}/missing");
                        let err = client
                            .chunk_download(&missing_url)
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            err.status(),
                            Some(http::StatusCode::NOT_FOUND),
                            "404 on HEAD and fallback GET should return 404 status error"
                        );
                        assert_eq!(err.url().map(|u| u.to_string()), Some(missing_url));

                        let broken_url = format!("http://{addr}/broken");
                        let err = client
                            .chunk_download(&broken_url)
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
                        assert_eq!(err.url().map(|u| u.to_string()), Some(broken_url));
                    })
                    .unwrap();
                }

                #[test]
                fn probe_get_avoids_head_and_sends_if_range_on_remaining_parts() {
                    let payload: Arc<Vec<u8>> =
                        Arc::new((0u8..=255).cycle().take(40 * 1024).collect());
                    let payload_srv = payload.clone();
                    let head_requests = Arc::new(AtomicUsize::new(0));
                    let head_srv = head_requests.clone();
                    let range_requests = Arc::new(AtomicUsize::new(0));
                    let range_srv = range_requests.clone();

                    let server = H1Server::spawn(move |req| {
                        let payload = payload_srv.clone();
                        let head_srv = head_srv.clone();
                        let range_srv = range_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                head_srv.fetch_add(1, Ordering::SeqCst);
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(403)
                                        .body(Full::new(Bytes::from("HEAD forbidden")))
                                        .unwrap(),
                                );
                            }
                            let (first, req_last) =
                                parse_range_header(req.headers()).expect("expected Range");
                            let last = req_last.min(payload.len() - 1);
                            range_srv.fetch_add(1, Ordering::SeqCst);
                            if first == 0 {
                                assert!(
                                    req.headers().get("if-range").is_none(),
                                    "initial Probe::Get must not send If-Range"
                                );
                            } else {
                                assert_eq!(
                                    req.headers().get("if-range").and_then(|v| v.to_str().ok()),
                                    Some("\"probe-v1\"")
                                );
                            }
                            Ok(Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", payload.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .header("etag", "\"probe-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/signed"))
                            .probe(Probe::Get)
                            .chunk_bytes(8 * 1024)
                            .concurrency(3)
                            .if_range(Validator::StrongEtag)
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(head_requests.load(Ordering::SeqCst), 0);
                        assert_eq!(range_requests.load(Ordering::SeqCst), 5);
                        assert_eq!(result.total_size, payload.len() as u64);
                        assert_eq!(result.data.as_ref(), payload.as_slice());
                    })
                    .unwrap();
                }

                #[test]
                fn probe_get_retry_download_into_and_max_bytes() {
                    let payload =
                        Arc::new((0..200u8).cycle().take(24 * 1024).collect::<Vec<u8>>());
                    let payload_srv = payload.clone();
                    let head_count = Arc::new(AtomicUsize::new(0));
                    let head_srv = head_count.clone();
                    let part2_attempts = Arc::new(AtomicUsize::new(0));
                    let part2_srv = part2_attempts.clone();

                    let server = H1Server::spawn(move |req| {
                        let payload = payload_srv.clone();
                        let head_srv = head_srv.clone();
                        let part2_srv = part2_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                head_srv.fetch_add(1, Ordering::SeqCst);
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(403)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let (first, req_last) = parse_range_header(req.headers()).unwrap();
                            let last = req_last.min(payload.len() - 1);
                            if first > 0 {
                                assert_eq!(
                                    req.headers().get("if-range").and_then(|v| v.to_str().ok()),
                                    Some("\"rt-v1\"")
                                );
                            } else {
                                assert!(req.headers().get("if-range").is_none());
                            }
                            if first == 8192 && part2_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                                return Ok(Response::builder()
                                    .status(503)
                                    .body(Full::new(Bytes::from("retry me")))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", payload.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .header("etag", "\"rt-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let url = format!("http://{addr}/blob");

                        let mut buf = b"PREFIX:".to_vec();
                        let written = client
                            .chunk_download(&url)
                            .probe(Probe::Get)
                            .chunk_bytes(4096)
                            .concurrency(3)
                            .max_bytes(32 * 1024)
                            .if_range(Validator::StrongEtag)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(5)),
                            )
                            .download_into(&mut buf)
                            .await
                            .unwrap();

                        assert_eq!(head_count.load(Ordering::SeqCst), 0);
                        assert_eq!(part2_attempts.load(Ordering::SeqCst), 2);
                        assert_eq!(written, payload.len() as u64);
                        assert_eq!(&buf[..7], b"PREFIX:");
                        assert_eq!(&buf[7..], payload.as_slice());

                        let mut capped_buf = b"KEEP".to_vec();
                        let err = client
                            .chunk_download(&url)
                            .probe(Probe::Get)
                            .chunk_bytes(4096)
                            .max_bytes(1024)
                            .download_into(&mut capped_buf)
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "got: {err:?}");
                        assert_eq!(capped_buf, b"KEEP");
                    })
                    .unwrap();
                }

                #[test]
                fn probe_get_single_206_covers_whole_object_without_validator_or_second_request() {
                    let payload = b"small payload fit in one part";
                    let requests = Arc::new(AtomicUsize::new(0));
                    let req_srv = requests.clone();

                    let server = H1Server::spawn(move |req| {
                        let req_srv = req_srv.clone();
                        async move {
                            req_srv.fetch_add(1, Ordering::SeqCst);
                            let (first, req_last) = parse_range_header(req.headers()).unwrap();
                            let last = req_last.min(payload.len() - 1);
                            // Deliberately omit ETag and Last-Modified: a single complete 206
                            // requires no multi-part combining (RFC 9110 §15.3.7.3).
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(206)
                                    .header(
                                        "content-range",
                                        format!("bytes {first}-{last}/{}", payload.len()),
                                    )
                                    .header("content-length", (last - first + 1).to_string())
                                    .body(Full::new(Bytes::copy_from_slice(
                                        &payload[first..=last],
                                    )))
                                    .unwrap(),
                            )
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/small"))
                            .probe(Probe::Get)
                            .chunk_bytes(4096)
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(requests.load(Ordering::SeqCst), 1);
                        assert_eq!(result.total_size, payload.len() as u64);
                        assert_eq!(result.data.as_ref(), payload);
                    })
                    .unwrap();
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
                #[test]
                fn probe_get_handles_416_empty_200_ignore_range_wildcard_and_404() {
                    let wildcard_requests = Arc::new(AtomicUsize::new(0));
                    let wildcard_srv = wildcard_requests.clone();
                    let not_found_requests = Arc::new(AtomicUsize::new(0));
                    let nf_srv = not_found_requests.clone();

                    let server = H1Server::spawn(move |req| {
                        let wildcard_srv = wildcard_srv.clone();
                        let nf_srv = nf_srv.clone();
                        async move {
                            match req.uri().path() {
                                "/empty" => Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(416)
                                        .header("content-range", "bytes */0")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                ),
                                "/ignore-range" => Ok(Response::builder()
                                    .status(200)
                                    .header("content-length", "11")
                                    .body(Full::new(Bytes::from("full-object")))
                                    .unwrap()),
                                "/wildcard" => {
                                    wildcard_srv.fetch_add(1, Ordering::SeqCst);
                                    if req.headers().contains_key("range") {
                                        Ok(Response::builder()
                                            .status(206)
                                            .header("content-range", "bytes 0-3/*")
                                            .header("content-length", "4")
                                            .body(Full::new(Bytes::from("wild")))
                                            .unwrap())
                                    } else {
                                        Ok(Response::builder()
                                            .status(200)
                                            .header("content-length", "12")
                                            .body(Full::new(Bytes::from("wildcard-all")))
                                            .unwrap())
                                    }
                                }
                                "/missing" => {
                                    nf_srv.fetch_add(1, Ordering::SeqCst);
                                    Ok(Response::builder()
                                        .status(404)
                                        .body(Full::new(Bytes::from("not found")))
                                        .unwrap())
                                }
                                _ => unreachable!(),
                            }
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        // 416 bytes */0 succeeds with 0 bytes even when max_bytes(0).
                        let empty = client
                            .chunk_download(&format!("http://{addr}/empty"))
                            .probe(Probe::Get)
                            .max_bytes(0)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(empty.total_size, 0);
                        assert!(empty.data.is_empty());

                        // 200 OK ignoring Range succeeds in one request.
                        let full = client
                            .chunk_download(&format!("http://{addr}/ignore-range"))
                            .probe(Probe::Get)
                            .chunk_bytes(4)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(full.data.as_ref(), b"full-object");

                        // 206 with unknown complete length (`*`) falls back to plain GET.
                        let wildcard = client
                            .chunk_download(&format!("http://{addr}/wildcard"))
                            .probe(Probe::Get)
                            .chunk_bytes(4)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(wildcard.data.as_ref(), b"wildcard-all");
                        assert_eq!(wildcard_requests.load(Ordering::SeqCst), 2);

                        // 404 on Probe::Get fails directly without issuing a second GET.
                        let missing_url = format!("http://{addr}/missing");
                        let err = client
                            .chunk_download(&missing_url)
                            .probe(Probe::Get)
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
                        assert_eq!(err.url().map(|u| u.to_string()), Some(missing_url));
                        assert_eq!(not_found_requests.load(Ordering::SeqCst), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn chunk_bytes_and_concurrency_cap_in_flight_parts() {
                    let payload: Arc<Vec<u8>> =
                        Arc::new((0u8..=251).cycle().take(40 * 1024).collect());
                    let payload_srv = payload.clone();
                    let current = Arc::new(AtomicUsize::new(0));
                    let max_seen = Arc::new(AtomicUsize::new(0));
                    let total_parts = Arc::new(AtomicUsize::new(0));

                    let cur_srv = current.clone();
                    let max_srv = max_seen.clone();
                    let tot_srv = total_parts.clone();

                    let server = H1Server::spawn(move |req| {
                        let payload = payload_srv.clone();
                        let cur_srv = cur_srv.clone();
                        let max_srv = max_srv.clone();
                        let tot_srv = tot_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", payload.len().to_string())
                                        .header("etag", "\"conc-v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let (first, last) = parse_range_header(req.headers()).unwrap();
                            tot_srv.fetch_add(1, Ordering::SeqCst);
                            let now = cur_srv.fetch_add(1, Ordering::SeqCst) + 1;
                            max_srv.fetch_max(now, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            cur_srv.fetch_sub(1, Ordering::SeqCst);

                            Ok(Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", payload.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .header("etag", "\"conc-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .chunk_bytes(4096)
                            .concurrency(3)
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(result.total_size, payload.len() as u64);
                        assert_eq!(result.data.as_ref(), payload.as_slice());
                        assert_eq!(total_parts.load(Ordering::SeqCst), 10);
                        let peak = max_seen.load(Ordering::SeqCst);
                        assert!(peak <= 3, "expected peak concurrency <= 3, got {peak}");
                        assert!(peak >= 2, "expected concurrent execution, peak was {peak}");
                    })
                    .unwrap();
                }

                #[test]
                fn max_bytes_enforced_on_probe_head_probe_get_and_chunked_fallback() {
                    let head_get_calls = Arc::new(AtomicUsize::new(0));
                    let head_get_srv = head_get_calls.clone();

                    let server = H1Server::spawn(move |req| {
                        let head_get_srv = head_get_srv.clone();
                        async move {
                            match req.uri().path() {
                                "/head-big" => {
                                    if req.method() == http::Method::HEAD {
                                        Ok::<_, Infallible>(
                                            Response::builder()
                                                .header("accept-ranges", "bytes")
                                                .header("content-length", "1000")
                                                .header("etag", "\"big\"")
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        )
                                    } else {
                                        head_get_srv.fetch_add(1, Ordering::SeqCst);
                                        Ok(Response::new(Full::new(Bytes::from(vec![b'x'; 1000]))))
                                    }
                                }
                                "/probe-get-big" => Ok(Response::builder()
                                    .status(206)
                                    .header("content-range", "bytes 0-99/1000")
                                    .header("content-length", "100")
                                    .header("etag", "\"big\"")
                                    .body(Full::new(Bytes::from(vec![b'x'; 100])))
                                    .unwrap()),
                                "/exact" => {
                                    if req.method() == http::Method::HEAD {
                                        Ok(Response::builder()
                                            .header("accept-ranges", "bytes")
                                            .header("content-length", "100")
                                            .header("etag", "\"exact\"")
                                            .body(Full::new(Bytes::new()))
                                            .unwrap())
                                    } else {
                                        let (first, last) =
                                            parse_range_header(req.headers()).unwrap();
                                        Ok(Response::builder()
                                            .status(206)
                                            .header(
                                                "content-range",
                                                format!("bytes {first}-{last}/100"),
                                            )
                                            .header(
                                                "content-length",
                                                (last - first + 1).to_string(),
                                            )
                                            .header("etag", "\"exact\"")
                                            .body(Full::new(Bytes::from(vec![
                                                b'e';
                                                last - first + 1
                                            ])))
                                            .unwrap())
                                    }
                                }
                                _ => unreachable!(),
                            }
                        }
                    });
                    let addr = server.addr;

                    let chunked_peer = RawPeer::spawn_streaming(|req_bytes, mut stream| async move {
                        let req = String::from_utf8_lossy(&req_bytes);
                        if req.starts_with("HEAD ") {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        for _ in 0..20 {
                            if stream
                                .write_all(
                                    b"40\r\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
                                )
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    });
                    let chunked_addr = chunked_peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        // 1. HEAD probe rejects > max_bytes before issuing any GET.
                        let err = client
                            .chunk_download(&format!("http://{addr}/head-big"))
                            .max_bytes(500)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "got: {err:?}");
                        assert!(matches!(
                            err.inner().unwrap_or(&err),
                            AioductError::DownloadTooLarge {
                                limit_bytes: 500,
                                actual_bytes: Some(1000),
                            }
                        ));
                        assert_eq!(head_get_calls.load(Ordering::SeqCst), 0);

                        // 2. Probe::Get rejects complete_length > max_bytes from Content-Range.
                        let err = client
                            .chunk_download(&format!("http://{addr}/probe-get-big"))
                            .probe(Probe::Get)
                            .chunk_bytes(100)
                            .max_bytes(500)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(matches!(
                            err.inner().unwrap_or(&err),
                            AioductError::DownloadTooLarge {
                                limit_bytes: 500,
                                actual_bytes: Some(1000),
                            }
                        ));

                        // 3. Exact boundary (total == max_bytes) succeeds.
                        let ok = client
                            .chunk_download(&format!("http://{addr}/exact"))
                            .chunks(2)
                            .max_bytes(100)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(ok.total_size, 100);

                        // 4. Chunked fallback GET without Content-Length aborts streaming when exceeding max_bytes.
                        let mut buf = b"SAFE".to_vec();
                        let err = client
                            .chunk_download(&format!("http://{chunked_addr}/stream"))
                            .max_bytes(100)
                            .download_into(&mut buf)
                            .await
                            .unwrap_err();
                        assert!(matches!(
                            err.inner().unwrap_or(&err),
                            AioductError::DownloadTooLarge {
                                limit_bytes: 100,
                                actual_bytes: None,
                            }
                        ));
                        assert_eq!(
                            buf, b"SAFE",
                            "caller buffer must roll back on DownloadTooLarge"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn validator_if_range_200_replacement_and_mismatch_detection() {
                    let v1 = b"VERSION-ONE-PAYLOAD!";
                    let v2 = b"VERSION-TWO-REPLACED-PAYLOAD!";
                    let changed = Arc::new(AtomicBool::new(false));
                    let changed_srv = changed.clone();

                    let server = H1Server::spawn(move |req| {
                        let changed_srv = changed_srv.clone();
                        async move {
                            match req.uri().path() {
                                "/honors-if-range" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .header("accept-ranges", "bytes")
                                                .header("content-length", v1.len().to_string())
                                                .header("etag", "\"v1\"")
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                    let if_range =
                                        req.headers().get("if-range").and_then(|v| v.to_str().ok());
                                    assert_eq!(if_range, Some("\"v1\""));
                                    if changed_srv.swap(true, Ordering::SeqCst) {
                                        return Ok(Response::builder()
                                            .status(200)
                                            .header("content-length", v2.len().to_string())
                                            .header("etag", "\"v2\"")
                                            .body(Full::new(Bytes::from_static(v2)))
                                            .unwrap());
                                    }
                                    let (first, last) = parse_range_header(req.headers()).unwrap();
                                    Ok(Response::builder()
                                        .status(206)
                                        .header(
                                            "content-range",
                                            format!("bytes {first}-{last}/{}", v1.len()),
                                        )
                                        .header("content-length", (last - first + 1).to_string())
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::copy_from_slice(&v1[first..=last])))
                                        .unwrap())
                                }
                                "/ignores-if-range-changed-etag" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok(Response::builder()
                                            .header("accept-ranges", "bytes")
                                            .header("content-length", v1.len().to_string())
                                            .header("etag", "\"v1\"")
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    let (first, last) = parse_range_header(req.headers()).unwrap();
                                    let etag = if first == 0 { "\"v1\"" } else { "\"v2\"" };
                                    Ok(Response::builder()
                                        .status(206)
                                        .header(
                                            "content-range",
                                            format!("bytes {first}-{last}/{}", v1.len()),
                                        )
                                        .header("content-length", (last - first + 1).to_string())
                                        .header("etag", etag)
                                        .body(Full::new(Bytes::copy_from_slice(&v1[first..=last])))
                                        .unwrap())
                                }
                                "/omits-206-etag" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok(Response::builder()
                                            .header("accept-ranges", "bytes")
                                            .header("content-length", v1.len().to_string())
                                            .header("etag", "\"v1\"")
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    let (first, last) = parse_range_header(req.headers()).unwrap();
                                    Ok(Response::builder()
                                        .status(206)
                                        .header(
                                            "content-range",
                                            format!("bytes {first}-{last}/{}", v1.len()),
                                        )
                                        .header("content-length", (last - first + 1).to_string())
                                        .body(Full::new(Bytes::copy_from_slice(&v1[first..=last])))
                                        .unwrap())
                                }
                                _ => unreachable!(),
                            }
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let replaced = client
                            .chunk_download(&format!("http://{addr}/honors-if-range"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(replaced.total_size, v2.len() as u64);
                        assert_eq!(replaced.data.as_ref(), v2);

                        let url_changed = format!("http://{addr}/ignores-if-range-changed-etag");
                        let err = client
                            .chunk_download(&url_changed)
                            .chunks(2)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(5)),
                            )
                            .download()
                            .await
                            .unwrap_err();
                        assert!(err.is_validator_mismatch(), "got: {err:?}");
                        assert_eq!(err.url().map(|u| u.to_string()), Some(url_changed));

                        let err = client
                            .chunk_download(&format!("http://{addr}/omits-206-etag"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(matches!(
                            err.inner().unwrap_or(&err),
                            AioductError::ChunkDownload(
                                ChunkDownloadError::ValidatorMismatch {
                                    header: ValidatorHeader::Etag,
                                    kind: ValidatorMismatchKind::Missing,
                                    expected,
                                    actual: None,
                                }
                            ) if expected == "\"v1\""
                        ));
                    })
                    .unwrap();
                }

                #[test]
                fn validator_policies_weak_etag_strong_last_modified_and_none() {
                    const BODY: &[u8] = b"AAAABBBBCCCCDDDD";
                    let range_hits_weak = Arc::new(AtomicUsize::new(0));
                    let range_hits_lm = Arc::new(AtomicUsize::new(0));
                    let range_hits_none = Arc::new(AtomicUsize::new(0));

                    let weak_srv = range_hits_weak.clone();
                    let lm_srv = range_hits_lm.clone();
                    let none_srv = range_hits_none.clone();

                    let server = H1Server::spawn(move |req| {
                        let weak_srv = weak_srv.clone();
                        let lm_srv = lm_srv.clone();
                        let none_srv = none_srv.clone();
                        async move {
                            match req.uri().path() {
                                "/weak-etag-plus-lm" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .header("accept-ranges", "bytes")
                                                .header("content-length", BODY.len().to_string())
                                                .header("etag", "W/\"weak\"")
                                                .header(
                                                    "last-modified",
                                                    "Wed, 21 Oct 2015 07:28:00 GMT",
                                                )
                                                .header("date", "Wed, 21 Oct 2015 07:29:10 GMT")
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                    if req.headers().contains_key("range") {
                                        weak_srv.fetch_add(1, Ordering::SeqCst);
                                    }
                                    Ok(Response::new(Full::new(Bytes::from_static(BODY))))
                                }
                                "/strong-lm-only" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok(Response::builder()
                                            .header("accept-ranges", "bytes")
                                            .header("content-length", BODY.len().to_string())
                                            .header(
                                                "last-modified",
                                                "Wed, 21 Oct 2015 07:28:00 GMT",
                                            )
                                            .header("date", "Wed, 21 Oct 2015 07:29:05 GMT")
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    if let Some((first, last)) = parse_range_header(req.headers()) {
                                        lm_srv.fetch_add(1, Ordering::SeqCst);
                                        assert_eq!(
                                            req.headers()
                                                .get("if-range")
                                                .and_then(|v| v.to_str().ok()),
                                            Some("Wed, 21 Oct 2015 07:28:00 GMT")
                                        );
                                        return Ok(Response::builder()
                                            .status(206)
                                            .header(
                                                "content-range",
                                                format!("bytes {first}-{last}/{}", BODY.len()),
                                            )
                                            .header(
                                                "content-length",
                                                (last - first + 1).to_string(),
                                            )
                                            .body(Full::new(Bytes::copy_from_slice(
                                                &BODY[first..=last],
                                            )))
                                            .unwrap());
                                    }
                                    Ok(Response::new(Full::new(Bytes::from_static(BODY))))
                                }
                                "/no-validator" => {
                                    if req.method() == http::Method::HEAD {
                                        return Ok(Response::builder()
                                            .header("accept-ranges", "bytes")
                                            .header("content-length", BODY.len().to_string())
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    if let Some((first, last)) = parse_range_header(req.headers()) {
                                        none_srv.fetch_add(1, Ordering::SeqCst);
                                        assert!(
                                            req.headers().get("if-range").is_none(),
                                            "Validator::None must not send If-Range"
                                        );
                                        return Ok(Response::builder()
                                            .status(206)
                                            .header(
                                                "content-range",
                                                format!("bytes {first}-{last}/{}", BODY.len()),
                                            )
                                            .header(
                                                "content-length",
                                                (last - first + 1).to_string(),
                                            )
                                            .body(Full::new(Bytes::copy_from_slice(
                                                &BODY[first..=last],
                                            )))
                                            .unwrap());
                                    }
                                    Ok(Response::new(Full::new(Bytes::from_static(BODY))))
                                }
                                _ => unreachable!(),
                            }
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let res = client
                            .chunk_download(&format!("http://{addr}/weak-etag-plus-lm"))
                            .chunks(4)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), BODY);
                        assert_eq!(range_hits_weak.load(Ordering::SeqCst), 0);

                        let res = client
                            .chunk_download(&format!("http://{addr}/strong-lm-only"))
                            .chunks(4)
                            .if_range(Validator::Strong)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), BODY);
                        assert_eq!(range_hits_lm.load(Ordering::SeqCst), 4);

                        let res = client
                            .chunk_download(&format!("http://{addr}/strong-lm-only"))
                            .chunks(4)
                            .if_range(Validator::StrongEtag)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), BODY);
                        assert_eq!(
                            range_hits_lm.load(Ordering::SeqCst),
                            4,
                            "StrongEtag must not issue ranged GETs when only Last-Modified is present"
                        );

                        let res = client
                            .chunk_download(&format!("http://{addr}/no-validator"))
                            .chunks(4)
                            .if_range(Validator::None)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), BODY);
                        assert_eq!(range_hits_none.load(Ordering::SeqCst), 4);
                    })
                    .unwrap();
                }

                #[test]
                fn prefix_subrange_continuation_completes_parts_per_rfc9110() {
                    const BODY: &[u8] = b"0123456789abcdefghijklmn";
                    let range_calls = Arc::new(AtomicUsize::new(0));
                    let calls_srv = range_calls.clone();

                    let server = H1Server::spawn(move |req| {
                        let calls_srv = calls_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", BODY.len().to_string())
                                        .header("etag", "\"sub-v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            calls_srv.fetch_add(1, Ordering::SeqCst);
                            let (first, req_last) = parse_range_header(req.headers()).unwrap();
                            let last = req_last.min(first + 3).min(BODY.len() - 1);
                            Ok(Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", BODY.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .header("etag", "\"sub-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(&BODY[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/capped"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(result.total_size, BODY.len() as u64);
                        assert_eq!(result.data.as_ref(), BODY);
                        assert_eq!(
                            range_calls.load(Ordering::SeqCst),
                            6,
                            "2 parts of 12 bytes with 4-byte server cap should take 6 ranged GETs"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn per_part_retry_recovers_503_and_mid_body_reset_without_retrying_healthy_parts() {
                    let part0_hits = Arc::new(AtomicUsize::new(0));
                    let part1_hits = Arc::new(AtomicUsize::new(0));
                    let part2_hits = Arc::new(AtomicUsize::new(0));

                    let p0 = part0_hits.clone();
                    let p1 = part1_hits.clone();
                    let p2 = part2_hits.clone();

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let p0 = p0.clone();
                        let p1 = p1.clone();
                        let p2 = p2.clone();
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            if req.starts_with("HEAD ") {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nETag: \"r1\"\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            }
                            let span = req
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                .and_then(|l| l.split_once("bytes="))
                                .map(|(_, s)| s.trim().to_owned())
                                .unwrap();
                            match span.as_str() {
                                "0-3" => {
                                    p0.fetch_add(1, Ordering::SeqCst);
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/12\r\nContent-Length: 4\r\nETag: \"r1\"\r\nConnection: close\r\n\r\nAAAA")
                                        .await;
                                }
                                "4-7" => {
                                    let attempt = p1.fetch_add(1, Ordering::SeqCst);
                                    if attempt < 2 {
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                                            .await;
                                    } else {
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/12\r\nContent-Length: 4\r\nETag: \"r1\"\r\nConnection: close\r\n\r\nBBBB")
                                            .await;
                                    }
                                }
                                "8-11" => {
                                    let attempt = p2.fetch_add(1, Ordering::SeqCst);
                                    if attempt == 0 {
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 8-11/12\r\nContent-Length: 4\r\nETag: \"r1\"\r\nConnection: close\r\n\r\nCC")
                                            .await;
                                    } else {
                                        let _ = stream
                                            .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 8-11/12\r\nContent-Length: 4\r\nETag: \"r1\"\r\nConnection: close\r\n\r\nCCCC")
                                            .await;
                                    }
                                }
                                other => panic!("unexpected range span: {other}"),
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/retry"))
                            .chunks(3)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(5)),
                            )
                            .download()
                            .await
                            .unwrap();

                        assert_eq!(result.total_size, 12);
                        assert_eq!(result.data.as_ref(), b"AAAABBBBCCCC");
                        assert_eq!(part0_hits.load(Ordering::SeqCst), 1);
                        assert_eq!(part1_hits.load(Ordering::SeqCst), 3);
                        assert_eq!(part2_hits.load(Ordering::SeqCst), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn download_into_reuses_caller_buffer_without_reallocation_and_rolls_back_on_error()
                {
                    const BODY: &[u8] = b"0123456789ABCDEF";
                    let server = H1Server::spawn(|req| async move {
                        if req.uri().path() == "/fail" {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", BODY.len().to_string())
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            return Ok(Response::builder()
                                .status(500)
                                .body(Full::new(Bytes::from("boom")))
                                .unwrap());
                        }
                        if req.method() == http::Method::HEAD {
                            return Ok(Response::builder()
                                .header("accept-ranges", "bytes")
                                .header("content-length", BODY.len().to_string())
                                .header("etag", "\"v1\"")
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        let (first, last) = parse_range_header(req.headers()).unwrap();
                        Ok(Response::builder()
                            .status(206)
                            .header(
                                "content-range",
                                format!("bytes {first}-{last}/{}", BODY.len()),
                            )
                            .header("content-length", (last - first + 1).to_string())
                            .header("etag", "\"v1\"")
                            .body(Full::new(Bytes::copy_from_slice(&BODY[first..=last])))
                            .unwrap())
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let mut buf = Vec::with_capacity(64);
                        buf.extend_from_slice(b"HDR:");
                        let initial_ptr = buf.as_ptr();

                        let written = client
                            .chunk_download(&format!("http://{addr}/ok"))
                            .chunks(4)
                            .download_into(&mut buf)
                            .await
                            .unwrap();
                        assert_eq!(written, BODY.len() as u64);
                        assert_eq!(buf.as_ptr(), initial_ptr);
                        assert_eq!(buf, b"HDR:0123456789ABCDEF");

                        let mut err_buf = b"PRESERVE".to_vec();
                        let err = client
                            .chunk_download(&format!("http://{addr}/fail"))
                            .chunks(4)
                            .download_into(&mut err_buf)
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
                        assert_eq!(err_buf, b"PRESERVE");
                    })
                    .unwrap();
                }

                #[test]
                fn cancellation_drops_in_flight_parts_synchronously_and_rolls_back_buffer() {
                    let seen_parts = Arc::new(AtomicUsize::new(0));
                    let active_parts = Arc::new(AtomicUsize::new(0));
                    let seen_srv = seen_parts.clone();
                    let active_srv = active_parts.clone();

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let seen_srv = seen_srv.clone();
                        let active_srv = active_srv.clone();
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            if req.starts_with("HEAD ") {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nETag: \"c1\"\r\nConnection: close\r\n\r\n")
                                    .await;
                                return;
                            }
                            let span = req
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                .and_then(|l| l.split_once("bytes="))
                                .map(|(_, s)| s.trim().to_owned())
                                .unwrap();
                            seen_srv.fetch_add(1, Ordering::SeqCst);
                            active_srv.fetch_add(1, Ordering::SeqCst);
                            struct ActiveGuard(Arc<AtomicUsize>);
                            impl Drop for ActiveGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::SeqCst);
                                }
                            }
                            let _guard = ActiveGuard(active_srv);
                            let headers = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nContent-Length: 4\r\nETag: \"c1\"\r\nConnection: close\r\n\r\nA"
                            );
                            if stream.write_all(headers.as_bytes()).await.is_err() {
                                return;
                            }
                            let mut sink = [0u8; 16];
                            let _ = stream.read(&mut sink).await;
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let mut buf = b"KEEP:".to_vec();
                        {
                            let mut dl = std::pin::pin!(
                                client
                                    .chunk_download(&format!("http://{addr}/slow"))
                                    .chunks(3)
                                    .download_into(&mut buf)
                            );
                            let deadline = Instant::now() + Duration::from_secs(3);
                            while seen_parts.load(Ordering::SeqCst) < 3 {
                                assert!(
                                    Instant::now() < deadline,
                                    "timed out waiting for parts to start"
                                );
                                let sleep = std::pin::pin!(
                                    <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(10))
                                );
                                if let futures_util::future::Either::Left((result, _)) =
                                    futures_util::future::select(&mut dl, sleep).await
                                {
                                    panic!("hanging download unexpectedly finished: {result:?}");
                                }
                            }
                        }
                        assert_eq!(buf, b"KEEP:");

                        let deadline = Instant::now() + Duration::from_secs(3);
                        while active_parts.load(Ordering::SeqCst) > 0 {
                            assert!(
                                Instant::now() < deadline,
                                "in-flight parts leaked after future drop: {}",
                                active_parts.load(Ordering::SeqCst)
                            );
                            <$runtime as RuntimeCompletion>::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn probe_get_single_206_retries_mid_body_failure_with_and_without_validator() {
                    let validated_attempts = Arc::new(AtomicUsize::new(0));
                    let unvalidated_attempts = Arc::new(AtomicUsize::new(0));
                    let saw_if_range_on_retry = Arc::new(AtomicBool::new(false));
                    let payload: Arc<Vec<u8>> = Arc::new((0u8..128).collect());

                    let val_srv = validated_attempts.clone();
                    let unval_srv = unvalidated_attempts.clone();
                    let if_range_srv = saw_if_range_on_retry.clone();
                    let payload_srv = payload.clone();

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let val_srv = val_srv.clone();
                        let unval_srv = unval_srv.clone();
                        let if_range_srv = if_range_srv.clone();
                        let payload = payload_srv.clone();
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            let first_line = req.lines().next().unwrap_or("");
                            if first_line.starts_with("GET /validated ") {
                                let attempt = val_srv.fetch_add(1, Ordering::SeqCst);
                                if attempt == 0 {
                                    let headers = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-127/128\r\nContent-Length: 128\r\nETag: \"single-v1\"\r\nConnection: close\r\n\r\n";
                                    let _ = stream.write_all(headers).await;
                                    let _ = stream.write_all(&payload[..32]).await;
                                } else {
                                    if req
                                        .lines()
                                        .any(|l| l.eq_ignore_ascii_case("if-range: \"single-v1\""))
                                    {
                                        if_range_srv.store(true, Ordering::SeqCst);
                                    }
                                    let headers = b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-127/128\r\nContent-Length: 128\r\nETag: \"single-v1\"\r\nConnection: close\r\n\r\n";
                                    let _ = stream.write_all(headers).await;
                                    let _ = stream.write_all(&payload).await;
                                }
                            } else if first_line.starts_with("GET /no-validator ") {
                                let attempt = unval_srv.fetch_add(1, Ordering::SeqCst);
                                if attempt == 0 {
                                    let headers = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-127/128\r\nContent-Length: 128\r\nConnection: close\r\n\r\n";
                                    let _ = stream.write_all(headers.as_bytes()).await;
                                    let _ = stream.write_all(&payload[..32]).await;
                                } else {
                                    assert!(
                                        !req.lines()
                                            .any(|l| l.to_ascii_lowercase().starts_with("range:")),
                                        "unvalidated single-206 retry should fall back to full GET"
                                    );
                                    let headers =
                                        "HTTP/1.1 200 OK\r\nContent-Length: 128\r\nConnection: close\r\n\r\n";
                                    let _ = stream.write_all(headers.as_bytes()).await;
                                    let _ = stream.write_all(&payload).await;
                                }
                            } else {
                                panic!("unexpected request line: {first_line}");
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let retry = RetryConfig::default()
                            .max_retries(2)
                            .initial_backoff(Duration::from_millis(5));

                        let res = client
                            .chunk_download(&format!("http://{addr}/validated"))
                            .probe(Probe::Get)
                            .chunk_bytes(1024)
                            .retry(retry.clone())
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.total_size, 128);
                        assert_eq!(res.data.as_ref(), payload.as_slice());
                        assert_eq!(validated_attempts.load(Ordering::SeqCst), 2);
                        assert!(saw_if_range_on_retry.load(Ordering::SeqCst));

                        let res = client
                            .chunk_download(&format!("http://{addr}/no-validator"))
                            .probe(Probe::Get)
                            .chunk_bytes(1024)
                            .retry(retry)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.total_size, 128);
                        assert_eq!(res.data.as_ref(), payload.as_slice());
                        assert_eq!(unvalidated_attempts.load(Ordering::SeqCst), 2);
                    })
                    .unwrap();
                }

                #[test]
                fn cached_client_enforces_max_bytes_without_eager_buffering_and_isolates_206_parts()
                {
                    const RANGE_BODY: &[u8] = b"0123456789ABCDEF0123456789abcdef";
                    let eagerly_read_body = Arc::new(AtomicUsize::new(0));
                    let eager_srv = eagerly_read_body.clone();

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let eager_srv = eager_srv.clone();
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            let first_line = req.lines().next().unwrap_or("");
                            if first_line.starts_with("HEAD /big-cacheable ") {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n")
                                    .await;
                            } else if first_line.starts_with("GET /big-cacheable ") {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"big\"\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n")
                                    .await;
                                let mut sink = [0u8; 16];
                                if tokio::time::timeout(
                                    Duration::from_millis(200),
                                    stream.read(&mut sink),
                                )
                                .await
                                .is_err()
                                {
                                    eager_srv.fetch_add(1, Ordering::SeqCst);
                                }
                            } else if first_line.starts_with("HEAD /ranged-cacheable ") {
                                let headers = format!(
                                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nETag: \"r-cache\"\r\nConnection: close\r\n\r\n",
                                    RANGE_BODY.len()
                                );
                                let _ = stream.write_all(headers.as_bytes()).await;
                            } else if first_line.starts_with("GET /ranged-cacheable ") {
                                let span = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                    .and_then(|l| l.split_once("bytes="))
                                    .map(|(_, s)| s.trim().to_owned())
                                    .unwrap();
                                let (first, last) = span.split_once('-').unwrap();
                                let first: usize = first.parse().unwrap();
                                let last: usize = last.parse().unwrap();
                                let slice = &RANGE_BODY[first..=last];
                                let headers = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{last}/{}\r\nContent-Length: {}\r\nCache-Control: max-age=60\r\nETag: \"r-cache\"\r\nConnection: close\r\n\r\n",
                                    RANGE_BODY.len(),
                                    slice.len()
                                );
                                let _ = stream.write_all(headers.as_bytes()).await;
                                let _ = stream.write_all(slice).await;
                            } else {
                                panic!("unexpected request line: {first_line}");
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder().cache(HttpCache::new()).build().unwrap();

                        let mut buf = b"KEEP:".to_vec();
                        let err = client
                            .chunk_download(&format!("http://{addr}/big-cacheable"))
                            .max_bytes(4096)
                            .download_into(&mut buf)
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err.root_cause().downcast_ref::<AioductError>(),
                                Some(AioductError::DownloadTooLarge {
                                    limit_bytes: 4096,
                                    actual_bytes: Some(1_048_576),
                                })
                            ),
                            "expected immediate DownloadTooLarge from Content-Length, got: {err:?}"
                        );
                        assert_eq!(buf, b"KEEP:");
                        assert_eq!(
                            eagerly_read_body.load(Ordering::SeqCst),
                            0,
                            "cached client must not eagerly read oversized response body"
                        );

                        let res = client
                            .chunk_download(&format!("http://{addr}/ranged-cacheable"))
                            .chunks(4)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), RANGE_BODY);
                    })
                    .unwrap();
                }

                #[test]
                fn probe_get_enforces_single_retry_cap_and_200_replacement_budget_accounting() {
                    let probe_attempts = Arc::new(AtomicUsize::new(0));
                    let replacement_attempts = Arc::new(AtomicUsize::new(0));
                    let probe_srv = probe_attempts.clone();
                    let repl_srv = replacement_attempts.clone();

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let probe_srv = probe_srv.clone();
                        let repl_srv = repl_srv.clone();
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            let first_line = req.lines().next().unwrap_or("");
                            if first_line.starts_with("GET /probe-cap ") {
                                let attempt = probe_srv.fetch_add(1, Ordering::SeqCst);
                                if attempt == 0 {
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                                        .await;
                                } else {
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-31/32\r\nContent-Length: 32\r\nETag: \"p1\"\r\nConnection: close\r\n\r\nPARTIAL")
                                        .await;
                                }
                            } else if first_line.starts_with("HEAD /repl-budget ") {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 16\r\nETag: \"old\"\r\nConnection: close\r\n\r\n")
                                    .await;
                            } else if first_line.starts_with("GET /repl-budget ") {
                                let attempt = repl_srv.fetch_add(1, Ordering::SeqCst);
                                if attempt == 0 {
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                                        .await;
                                } else {
                                    let _ = stream
                                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nSHORT")
                                        .await;
                                }
                            } else {
                                panic!("unexpected request line: {first_line}");
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let err = client
                            .chunk_download(&format!("http://{addr}/probe-cap"))
                            .probe(Probe::Get)
                            .chunk_bytes(64)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(2)
                                    .initial_backoff(Duration::from_millis(5)),
                            )
                            .download()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err,
                                AioductError::Context { ref source, .. }
                                    if matches!(
                                        source.as_ref(),
                                        AioductError::Io(_) | AioductError::HttpProtocol(_)
                                    )
                            ),
                            "unexpected error: {err:?}"
                        );
                        assert_eq!(
                            probe_attempts.load(Ordering::SeqCst),
                            3,
                            "Probe::Get must spend at most max_retries(2) retries across headers and body combined"
                        );

                        let budget = RetryBudget::new(1, 1);
                        let _ = client
                            .chunk_download(&format!("http://{addr}/repl-budget"))
                            .chunks(1)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(3)
                                    .initial_backoff(Duration::from_millis(5))
                                    .budget(budget.clone()),
                            )
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(
                            replacement_attempts.load(Ordering::SeqCst),
                            2,
                            "failed 200 replacement must not credit RetryBudget on headers"
                        );
                        assert_eq!(budget.available(), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn fallback_get_rejects_unsolicited_206_partial_content() {
                    let server = H1Server::spawn(|req| async move {
                        if req.method() == http::Method::HEAD {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(403)
                                    .body(Full::new(Bytes::from("no head")))
                                    .unwrap(),
                            );
                        }
                        Ok(Response::builder()
                            .status(206)
                            .header("content-range", "bytes 0-3/16")
                            .header("content-length", "4")
                            .body(Full::new(Bytes::from_static(b"ABCD")))
                            .unwrap())
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let err = client
                            .chunk_download(&format!("http://{addr}/broken-206"))
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::PARTIAL_CONTENT));
                    })
                    .unwrap();
                }

                #[test]
                fn if_range_formats_obs_date_last_modified_as_imf_fixdate() {
                    const BODY: &[u8] = b"0123456789abcdef";
                    let saw_imf_fixdate = Arc::new(AtomicBool::new(false));
                    let saw_srv = saw_imf_fixdate.clone();

                    let server = H1Server::spawn(move |req| {
                        let saw_srv = saw_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", BODY.len().to_string())
                                        .header("last-modified", "Sun Nov  6 08:49:37 1994")
                                        .header("date", "Sun, 06 Nov 1994 08:50:40 GMT")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            if req.headers().get("if-range").and_then(|v| v.to_str().ok())
                                == Some("Sun, 06 Nov 1994 08:49:37 GMT")
                            {
                                saw_srv.store(true, Ordering::SeqCst);
                            }
                            let (first, last) = parse_range_header(req.headers()).unwrap();
                            Ok(Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", BODY.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .body(Full::new(Bytes::copy_from_slice(&BODY[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let res = client
                            .chunk_download(&format!("http://{addr}/obs-date"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data.as_ref(), BODY);
                        assert!(
                            saw_imf_fixdate.load(Ordering::SeqCst),
                            "outgoing If-Range must use RFC 9110 §5.6.7 IMF-fixdate format"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn redirects_cannot_combine_distinct_resources_with_the_same_etag() {
                    let server = H1Server::spawn(|req| async move {
                        let (start, end) = parse_range_header(req.headers()).unwrap();
                        let path = req.uri().path();
                        if path == "/rotate" || path == "/stable" {
                            let target = if path == "/stable" || start == 0 {
                                "/a"
                            } else {
                                "/b"
                            };
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(302)
                                    .header("location", target)
                                    .body(Full::new(Bytes::from_static(b"redirect body")))
                                    .unwrap(),
                            );
                        }
                        let payload = if path == "/a" { b"AAAA" } else { b"BBBB" };
                        Ok(Response::builder()
                            .status(206)
                            .header("etag", "\"v1\"")
                            .header("content-range", format!("bytes {start}-{end}/4"))
                            .body(Full::new(Bytes::copy_from_slice(&payload[start..=end])))
                            .unwrap())
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let download = |path| {
                            client
                                .chunk_download(&format!("http://{addr}/{path}"))
                                .probe(Probe::Get)
                                .max_bytes(4)
                                .chunk_bytes(2)
                        };
                        let mut out = b"prefix".to_vec();
                        let err = download("rotate")
                            .download_into(&mut out)
                            .await
                            .unwrap_err();
                        assert!(err.is_redirect(), "{err:?}");
                        assert_eq!(err.url().unwrap().path(), "/b");
                        assert_eq!(out, b"prefix");
                        assert_eq!(download("stable").download().await.unwrap().data, "AAAA");
                    })
                    .unwrap();
                }

                #[test]
                fn get_probe_uses_the_first_logical_chunk_and_preserves_equal_boundaries() {
                    let ranges = Arc::new(std::sync::Mutex::new(Vec::new()));
                    let seen = ranges.clone();
                    let server = H1Server::spawn(move |req| {
                        let (start, end) = parse_range_header(req.headers()).unwrap();
                        seen.lock().unwrap().push((start, end));
                        async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(206)
                                    .header("etag", "\"same\"")
                                    .header("content-range", format!("bytes {start}-{end}/8"))
                                    .body(Full::new(Bytes::copy_from_slice(
                                        &b"abcdefgh"[start..=end],
                                    )))
                                    .unwrap(),
                            )
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let res = Client::new()
                            .chunk_download(&format!("http://{addr}/"))
                            .probe(Probe::Get)
                            .chunks(3)
                            .concurrency(1)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data, "abcdefgh");
                        assert_eq!(*ranges.lock().unwrap(), [(0, 0), (1, 1), (2, 3), (4, 7)]);
                    })
                    .unwrap();
                }

                #[test]
                fn prefix_continuation_does_not_refresh_the_part_retry_limit() {
                    let count = Arc::new(AtomicUsize::new(0));
                    let seen = count.clone();
                    let server = H1Server::spawn(move |req| {
                        let idx = seen.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if idx == 1 || idx == 3 {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(503)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let (start, end) = parse_range_header(req.headers()).unwrap();
                            let end = if idx == 2 { start } else { end };
                            Ok(Response::builder()
                                .status(206)
                                .header("etag", "\"v1\"")
                                .header("content-range", format!("bytes {start}-{end}/8"))
                                .body(Full::new(Bytes::copy_from_slice(&b"abcdefgh"[start..=end])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let mut buf = b"safe".to_vec();
                        let err = Client::new()
                            .chunk_download(&format!("http://{addr}/"))
                            .probe(Probe::Get)
                            .chunk_bytes(4)
                            .retry(
                                RetryConfig::default()
                                    .max_retries(1)
                                    .initial_backoff(Duration::ZERO),
                            )
                            .download_into(&mut buf)
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::SERVICE_UNAVAILABLE));
                        assert_eq!(buf, b"safe");
                        assert_eq!(count.load(Ordering::SeqCst), 4);
                    })
                    .unwrap();
                }

                #[test]
                fn digest_challenge_obeys_the_download_retry_limit_and_budget() {
                    let count = Arc::new(AtomicUsize::new(0));
                    let seen = count.clone();
                    let server = H1Server::spawn(move |req| {
                        seen.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if req.headers().contains_key("authorization") {
                                return Ok::<_, Infallible>(Response::new(Full::new(
                                    Bytes::from_static(b"ok"),
                                )));
                            }
                            Ok(Response::builder()
                                .status(401)
                                .header(
                                    "www-authenticate",
                                    r#"Digest realm="download", nonce="nonce", qop="auth""#,
                                )
                                .body(Full::new(Bytes::from_static(b"challenge")))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::builder()
                            .digest_auth("user", aioduct_test_support::random_password())
                            .build()
                            .unwrap();
                        let url = format!("http://{addr}/");
                        let download = || client.chunk_download(&url).probe(Probe::Get).max_bytes(2);
                        for policy in [
                            RetryConfig::default().max_retries(0),
                            RetryConfig::default().budget(RetryBudget::new(0, 0)),
                        ] {
                            let error = download().retry(policy).download().await.unwrap_err();
                            assert_eq!(error.status(), Some(http::StatusCode::UNAUTHORIZED));
                        }
                        assert_eq!(count.load(Ordering::SeqCst), 2);
                        let budget = RetryBudget::new(1, 0);
                        let res = download()
                            .retry(RetryConfig::default().budget(budget.clone()))
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.data, "ok");
                        assert_eq!(budget.available(), 0);
                        assert_eq!(count.load(Ordering::SeqCst), 4);
                    })
                    .unwrap();
                }

                #[test]
                fn get_probe_digest_replay_counts_towards_the_first_part_retry_limit() {
                    let count = Arc::new(AtomicUsize::new(0));
                    let seen = count.clone();
                    let server = H1Server::spawn(move |req| {
                        let index = seen.fetch_add(1, Ordering::SeqCst);
                        async move {
                            let response = match index {
                                0 => Response::builder()
                                    .status(401)
                                    .header(
                                        "www-authenticate",
                                        r#"Digest realm="part", nonce="nonce", qop="auth""#,
                                    )
                                    .body(Full::new(Bytes::new())),
                                1 => {
                                    assert!(req.headers().contains_key("authorization"));
                                    assert_eq!(req.headers()["range"], "bytes=0-0");
                                    Response::builder()
                                        .status(206)
                                        .header("content-range", "bytes 0-0/4")
                                        .header("etag", r#""v1""#)
                                        .body(Full::new(Bytes::from_static(b"a")))
                                }
                                _ => {
                                    assert_eq!(req.headers()["range"], "bytes=1-3");
                                    Response::builder()
                                        .status(503)
                                        .body(Full::new(Bytes::new()))
                                }
                            };
                            Ok::<_, Infallible>(response.unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let budget = RetryBudget::new(2, 1);
                        let client = Client::builder()
                            .digest_auth("user", aioduct_test_support::random_password())
                            .retry(RetryConfig::default().max_retries(1).budget(budget.clone()))
                            .build()
                            .unwrap();
                        let mut buf = b"keep".to_vec();
                        let err = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .probe(Probe::Get)
                            .chunks(1)
                            .download_into(&mut buf)
                            .await
                            .unwrap_err();
                        assert_eq!(err.status(), Some(http::StatusCode::SERVICE_UNAVAILABLE));
                        assert_eq!(buf, b"keep");
                        assert_eq!(count.load(Ordering::SeqCst), 3);
                        assert_eq!(budget.available(), 1);
                    })
                    .unwrap();
                }

                #[test]
                fn cancelling_status_or_body_backoff_refunds_an_unsent_download_retry() {
                    let peer = RawPeer::spawn_streaming(|req, mut stream| async move {
                        let response: &[u8] = if req.starts_with(b"GET /status ") {
                            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\npart"
                        };
                        stream.write_all(response).await.unwrap();
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        for path in ["status", "body"] {
                            let budget = RetryBudget::new(1, 0);
                            let mut buf = b"safe".to_vec();
                            {
                                let mut download = std::pin::pin!(
                                    client
                                        .chunk_download(&format!("http://{addr}/{path}"))
                                        .probe(Probe::Get)
                                        .retry(
                                            RetryConfig::default()
                                                .budget(budget.clone())
                                                .initial_backoff(Duration::from_secs(30))
                                        )
                                        .download_into(&mut buf)
                                );
                                let deadline = Instant::now() + Duration::from_secs(5);
                                while budget.available() > 0 {
                                    assert!(
                                        Instant::now() < deadline,
                                        "timed out waiting for retry backoff on {path}"
                                    );
                                    let sleep = std::pin::pin!(
                                        <$runtime as RuntimeCompletion>::sleep(
                                            Duration::from_millis(1)
                                        )
                                    );
                                    if let futures_util::future::Either::Left((result, _)) =
                                        futures_util::future::select(&mut download, sleep).await
                                    {
                                        panic!("unexpected completion: {result:?}");
                                    }
                                }
                            }
                            assert_eq!(budget.available(), 1, "{path}");
                            assert_eq!(buf, b"safe");
                        }
                    })
                    .unwrap();
                }

                //= references/rfc/rfc9110.txt#section-15.3.7
                //# A client MUST inspect a 206 response's Content-Type and Content-Range
                //# field(s) to determine what parts are enclosed and whether additional
                //# requests are needed.
                #[test]
                fn rejects_mismatched_content_range() {
                    const DATA: &[u8] = b"AAAABBBBCCCC";
                    let server = H1Server::spawn(|req| async move {
                        if req.method() == http::Method::HEAD {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .header("accept-ranges", "bytes")
                                    .header("content-length", DATA.len().to_string())
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if req.headers().contains_key("range") {
                            return Ok(Response::builder()
                                .status(206)
                                .header("content-range", format!("bytes 0-3/{}", DATA.len()))
                                .header("content-length", "4")
                                .header("etag", "\"v1\"")
                                .body(Full::new(Bytes::from_static(&DATA[0..4])))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .header("content-length", DATA.len().to_string())
                            .body(Full::new(Bytes::from_static(DATA)))
                            .unwrap())
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let url = format!("http://{addr}/file");

                        let control = client
                            .get(&url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap()
                            .bytes()
                            .await
                            .unwrap();
                        assert_eq!(control.as_ref(), DATA);

                        let err = client
                            .chunk_download(&url)
                            .chunks(3)
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
                        assert!(
                            err.to_string().contains("Content-Range mismatch"),
                            "expected Content-Range mismatch error, got: {err}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn rejects_short_chunk_body_without_content_length() {
                    let peer = RawPeer::spawn_response(|req_bytes| async move {
                        let req = String::from_utf8_lossy(&req_bytes);
                        if req.starts_with("HEAD ") {
                            return b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                                .to_vec();
                        }
                        let span = req
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                            .and_then(|l| l.split_once("bytes="))
                            .map(|(_, s)| s.trim())
                            .unwrap();
                        format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nETag: \"v1\"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nAA\r\n0\r\n\r\n"
                        )
                        .into_bytes()
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let url = format!("http://{addr}/short");
                        let err = client
                            .chunk_download(&url)
                            .chunks(3)
                            .download()
                            .await
                            .unwrap_err();
                        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
                        assert!(
                            err.to_string().contains("chunk body length mismatch"),
                            "expected short body mismatch error, got: {err}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn custom_engine_provider_distributes_chunks_and_holds_leases_for_body_lifetime() {
                    struct TrackingLease<R, C, M: ExecutionMode> {
                        engine: HttpEngine<R, C, NoopObserver, M>,
                        active: Arc<AtomicUsize>,
                    }

                    impl<R, C, M: ExecutionMode> Deref for TrackingLease<R, C, M> {
                        type Target = HttpEngine<R, C, NoopObserver, M>;

                        fn deref(&self) -> &Self::Target {
                            &self.engine
                        }
                    }

                    impl<R, C, M: ExecutionMode> Drop for TrackingLease<R, C, M> {
                        fn drop(&mut self) {
                            self.active.fetch_sub(1, Ordering::SeqCst);
                        }
                    }

                    struct TwoEngineProvider<R, C, M: ExecutionMode> {
                        engines: [HttpEngine<R, C, NoopObserver, M>; 2],
                        active: [Arc<AtomicUsize>; 2],
                        checkouts: [Arc<AtomicUsize>; 2],
                        peak_total: Arc<AtomicUsize>,
                        cursor: AtomicUsize,
                    }

                    impl<R, C: Clone, M: ExecutionMode> ChunkEngineProvider<R, C, NoopObserver, M>
                        for TwoEngineProvider<R, C, M>
                    {
                        type Lease = TrackingLease<R, C, M>;

                        fn checkout(&self) -> Result<Self::Lease, AioductError> {
                            let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % 2;
                            self.checkouts[idx].fetch_add(1, Ordering::SeqCst);
                            let a0 = if idx == 0 {
                                self.active[0].fetch_add(1, Ordering::SeqCst) + 1
                            } else {
                                self.active[0].load(Ordering::SeqCst)
                            };
                            let a1 = if idx == 1 {
                                self.active[1].fetch_add(1, Ordering::SeqCst) + 1
                            } else {
                                self.active[1].load(Ordering::SeqCst)
                            };
                            self.peak_total.fetch_max(a0 + a1, Ordering::SeqCst);
                            Ok(TrackingLease {
                                engine: self.engines[idx].clone(),
                                active: Arc::clone(&self.active[idx]),
                            })
                        }
                    }

                    let payload: Vec<u8> = (0usize..(64 * 1024))
                        .map(|i| ((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8)
                        .collect();
                    let payload_srv = Arc::new(payload.clone());
                    let server = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let payload = Arc::clone(&payload_srv);
                        async move {
                            let req_str = String::from_utf8_lossy(&req_bytes);
                            if req_str.starts_with("HEAD ") {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nETag: \"prov-v1\"\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                                return;
                            }
                            let range_line = req_str
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                .and_then(|l| l.split_once(':'))
                                .map(|(_, v)| v.trim().to_owned());
                            if let Some(spec) =
                                range_line.as_deref().and_then(|v| v.strip_prefix("bytes="))
                                && let Some((s, e)) = spec.split_once('-')
                                && let (Ok(first), Ok(last)) =
                                    (s.parse::<usize>(), e.parse::<usize>())
                            {
                                let slice = &payload[first..=last];
                                let header = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{last}/{}\r\nContent-Length: {}\r\nETag: \"prov-v1\"\r\nConnection: close\r\n\r\n",
                                    payload.len(),
                                    slice.len()
                                );
                                let _ = stream.write_all(header.as_bytes()).await;
                                // Split body across two frames with a brief pause so concurrent
                                // chunks overlap while streaming and keep both engine leases held.
                                let mid = slice.len() / 2;
                                let _ = stream.write_all(&slice[..mid]).await;
                                tokio::time::sleep(Duration::from_millis(15)).await;
                                let _ = stream.write_all(&slice[mid..]).await;
                            }
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let active = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
                        let checkouts =
                            [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
                        let peak_total = Arc::new(AtomicUsize::new(0));
                        let provider = TwoEngineProvider {
                            engines: [Client::new(), Client::new()],
                            active: [Arc::clone(&active[0]), Arc::clone(&active[1])],
                            checkouts: [Arc::clone(&checkouts[0]), Arc::clone(&checkouts[1])],
                            peak_total: Arc::clone(&peak_total),
                            cursor: AtomicUsize::new(0),
                        };

                        let result =
                            ChunkDownload::from_provider(provider, format!("http://{addr}/blob"))
                                .chunks(4)
                                .concurrency(2)
                                .download()
                                .await
                                .unwrap();

                        assert_eq!(result.total_size, payload.len() as u64);
                        assert_eq!(result.data.as_ref(), payload.as_slice());
                        assert!(
                            checkouts[0].load(Ordering::SeqCst) >= 2
                                && checkouts[1].load(Ordering::SeqCst) >= 2,
                            "both engines must receive range checkouts: {:?}",
                            [
                                checkouts[0].load(Ordering::SeqCst),
                                checkouts[1].load(Ordering::SeqCst)
                            ]
                        );
                        assert!(
                            peak_total.load(Ordering::SeqCst) >= 2,
                            "leases must stay held across concurrent body streaming (peak={})",
                            peak_total.load(Ordering::SeqCst)
                        );
                        assert_eq!(active[0].load(Ordering::SeqCst), 0);
                        assert_eq!(active[1].load(Ordering::SeqCst), 0);
                    })
                    .unwrap();
                }

                #[test]
                fn parallel_download_chunks_and_sink_handle_retries_replacements_and_sink_errors() {
                    let payload: Arc<Vec<u8>> = Arc::new(
                        (0..(256 * 1024usize))
                            .map(|i| ((i * 31) ^ (i >> 8)) as u8)
                            .collect(),
                    );
                    let replacement: Arc<Vec<u8>> = Arc::new(b"REPLACED-V2-OBJECT".to_vec());
                    let fail_part1_once = Arc::new(AtomicBool::new(false));
                    let sink_err_reqs = Arc::new(AtomicUsize::new(0));
                    let prepare_err_reqs = Arc::new(AtomicUsize::new(0));

                    let payload_srv = Arc::clone(&payload);
                    let replacement_srv = Arc::clone(&replacement);
                    let fail_srv = Arc::clone(&fail_part1_once);
                    let sink_err_srv = Arc::clone(&sink_err_reqs);
                    let prepare_err_srv = Arc::clone(&prepare_err_reqs);

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let payload = Arc::clone(&payload_srv);
                        let replacement = Arc::clone(&replacement_srv);
                        let fail_once = Arc::clone(&fail_srv);
                        let sink_err_reqs = Arc::clone(&sink_err_srv);
                        let prepare_err_reqs = Arc::clone(&prepare_err_srv);
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            let first_line = req.lines().next().unwrap_or("");
                            if first_line.starts_with("HEAD /retry-obj ") {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            } else if first_line.starts_with("GET /retry-obj ") {
                                let span = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                    .and_then(|l| l.split_once("bytes="))
                                    .map(|(_, s)| s.trim().to_owned())
                                    .unwrap();
                                let (first, last) = span.split_once('-').unwrap();
                                let first: usize = first.parse().unwrap();
                                let last: usize = last.parse().unwrap();
                                // Deliver part 0 as a prefix subrange to exercise continuation.
                                let eff_last = if first == 0 && last > 8192 {
                                    4095
                                } else {
                                    last
                                };
                                let slice = &payload[first..=eff_last];
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{eff_last}/{}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                    payload.len(),
                                    slice.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                                // Truncate part 1 mid-body on its first attempt to verify clean retry truncation.
                                if first == 65_536 && !fail_once.swap(true, Ordering::SeqCst) {
                                    let _ = stream.write_all(&slice[..2048]).await;
                                } else {
                                    let _ = stream.write_all(slice).await;
                                }
                            } else if first_line.starts_with("HEAD /replace-obj ") {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                    payload.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            } else if first_line.starts_with("GET /replace-obj ") {
                                let span = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                    .and_then(|l| l.split_once("bytes="))
                                    .map(|(_, s)| s.trim().to_owned());
                                if let Some(span) = span
                                    && let Some((first, last)) = span.split_once('-')
                                    && let (Ok(0), Ok(last)) =
                                        (first.parse::<usize>(), last.parse::<usize>())
                                {
                                    // Return a genuine 206 for part 0 so the sink receives partial
                                    // writes before a later worker triggers 200 replacement.
                                    let slice = &payload[0..=last];
                                    let hdr = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{last}/{}\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                                        payload.len(),
                                        slice.len()
                                    );
                                    let _ = stream.write_all(hdr.as_bytes()).await;
                                    let _ = stream.write_all(slice).await;
                                } else {
                                    // Chunked 200 OK replacement with unknown Content-Length -> `sink.prepare(None)`.
                                    let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nETag: \"v2\"\r\nConnection: close\r\n\r\n";
                                    let _ = stream.write_all(hdr.as_bytes()).await;
                                    let body_chunk = format!("{:x}\r\n", replacement.len());
                                    let _ = stream.write_all(body_chunk.as_bytes()).await;
                                    let _ = stream.write_all(&replacement).await;
                                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                                }
                            } else if first_line.starts_with("HEAD /sink-err ") {
                                let hdr = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4096\r\nETag: \"se\"\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            } else if first_line.starts_with("GET /sink-err ") {
                                sink_err_reqs.fetch_add(1, Ordering::SeqCst);
                                let span = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                    .and_then(|l| l.split_once("bytes="))
                                    .map(|(_, s)| s.trim().to_owned())
                                    .unwrap();
                                let (first, last) = span.split_once('-').unwrap();
                                let first: usize = first.parse().unwrap();
                                let last: usize = last.parse().unwrap();
                                let slice = &payload[first..=last];
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{last}/4096\r\nContent-Length: {}\r\nETag: \"se\"\r\nConnection: close\r\n\r\n",
                                    slice.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                                let _ = stream.write_all(slice).await;
                            } else if first_line.starts_with("HEAD /prepare-err ") {
                                let hdr = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4096\r\nETag: \"pe\"\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            } else if first_line.starts_with("GET /prepare-err ") {
                                prepare_err_reqs.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let retry = RetryConfig::default()
                            .max_retries(2)
                            .initial_backoff(Duration::from_millis(5));

                        // 1. `download_chunks`: ordered chunks, prefix continuation, mid-body retry truncation.
                        let res = client
                            .chunk_download(&format!("http://{addr}/retry-obj"))
                            .chunk_bytes(65_536)
                            .concurrency(4)
                            .retry(retry.clone())
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(res.total_size, payload.len() as u64);
                        assert_eq!(res.chunks.len(), 4);
                        let mut offset = 0u64;
                        let mut reassembled = Vec::with_capacity(payload.len());
                        for ch in &res.chunks {
                            assert_eq!(ch.offset, offset);
                            offset += ch.data.len() as u64;
                            reassembled.extend_from_slice(&ch.data);
                        }
                        assert_eq!(reassembled, *payload);

                        // 2. `download_to_sink`: parallel ranged writes + mid-body retry.
                        fail_part1_once.store(false, Ordering::SeqCst);
                        let sink = Arc::new(RecordingSink::new());
                        let written = client
                            .chunk_download(&format!("http://{addr}/retry-obj"))
                            .chunk_bytes(65_536)
                            .concurrency(4)
                            .retry(retry.clone())
                            .download_to_sink(Arc::clone(&sink))
                            .await
                            .unwrap();
                        assert_eq!(written, payload.len() as u64);
                        assert_eq!(sink.prepares(), vec![Some(payload.len() as u64)]);
                        assert_eq!(sink.bytes(), *payload);

                        // 3. `If-Range` chunked 200 replacement after partial 206 writes invokes
                        //    `prepare(None)` after draining ranged workers.
                        let rep_sink = Arc::new(RecordingSink::new());
                        let rep_written = client
                            .chunk_download(&format!("http://{addr}/replace-obj"))
                            .chunks(4)
                            .concurrency(1)
                            .download_to_sink(Arc::clone(&rep_sink))
                            .await
                            .unwrap();
                        assert_eq!(rep_written, replacement.len() as u64);
                        assert_eq!(rep_sink.prepares(), vec![Some(payload.len() as u64), None]);
                        assert_eq!(rep_sink.bytes(), *replacement);

                        let rep_chunks = client
                            .chunk_download(&format!("http://{addr}/replace-obj"))
                            .chunks(4)
                            .concurrency(2)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(rep_chunks.total_size, replacement.len() as u64);
                        assert_eq!(rep_chunks.chunks.len(), 1);
                        assert_eq!(rep_chunks.chunks[0].offset, 0);
                        assert_eq!(rep_chunks.chunks[0].data.as_ref(), replacement.as_slice());

                        // 4. Sink write error aborts immediately without retrying HTTP GET even with BrokenPipe.
                        let err = client
                            .chunk_download(&format!("http://{addr}/sink-err"))
                            .chunks(1)
                            .concurrency(1)
                            .retry(retry.clone())
                            .download_to_sink(FailingWriteSink)
                            .await
                            .unwrap_err();
                        assert!(
                            err.to_string().contains("simulated disk write failure"),
                            "unexpected error: {err:?}"
                        );
                        assert_eq!(
                            sink_err_reqs.load(Ordering::SeqCst),
                            1,
                            "sink errors must not trigger HTTP range retries"
                        );

                        // 5. Multi-worker concurrent sink error cancels siblings cleanly without retrying.
                        sink_err_reqs.store(0, Ordering::SeqCst);
                        let err = client
                            .chunk_download(&format!("http://{addr}/sink-err"))
                            .chunks(4)
                            .concurrency(4)
                            .retry(retry.clone())
                            .download_to_sink(FailingWriteSink)
                            .await
                            .unwrap_err();
                        assert!(
                            err.to_string().contains("simulated disk write failure"),
                            "unexpected multi-worker sink error: {err:?}"
                        );
                        assert!(
                            sink_err_reqs.load(Ordering::SeqCst) <= 4,
                            "multi-worker sink error must not trigger retries"
                        );

                        // 6. `sink.prepare` failure aborts before issuing any ranged GETs.
                        let err = client
                            .chunk_download(&format!("http://{addr}/prepare-err"))
                            .chunks(2)
                            .concurrency(2)
                            .retry(retry)
                            .download_to_sink(FailingPrepareSink)
                            .await
                            .unwrap_err();
                        assert!(
                            err.to_string().contains("simulated sink prepare failure"),
                            "unexpected prepare error: {err:?}"
                        );
                        assert_eq!(
                            prepare_err_reqs.load(Ordering::SeqCst),
                            0,
                            "prepare error must abort before sending range GETs"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn parallel_download_chunks_and_sink_cover_probe_get_empty_single_206_max_bytes_and_retry_budget() {
                    let payload: Arc<Vec<u8>> = Arc::new(
                        (0..4096usize).map(|i| ((i * 17) ^ 0x5A) as u8).collect(),
                    );
                    let single_body: Arc<Vec<u8>> = Arc::new(b"SINGLE-PART-206-BODY".to_vec());
                    let chunked_body: Arc<Vec<u8>> = Arc::new(b"CHUNKED-200-FALLBACK".to_vec());
                    let fail_single_once = Arc::new(AtomicBool::new(false));
                    let fallback_err_reqs = Arc::new(AtomicUsize::new(0));

                    let payload_srv = Arc::clone(&payload);
                    let single_srv = Arc::clone(&single_body);
                    let chunked_srv = Arc::clone(&chunked_body);
                    let fail_single_srv = Arc::clone(&fail_single_once);
                    let fallback_err_srv = Arc::clone(&fallback_err_reqs);

                    let peer = RawPeer::spawn_streaming(move |req_bytes, mut stream| {
                        let payload = Arc::clone(&payload_srv);
                        let single = Arc::clone(&single_srv);
                        let chunked = Arc::clone(&chunked_srv);
                        let fail_single = Arc::clone(&fail_single_srv);
                        let fallback_err_reqs = Arc::clone(&fallback_err_srv);
                        async move {
                            let req = String::from_utf8_lossy(&req_bytes);
                            let first_line = req.lines().next().unwrap_or("");
                            if first_line.starts_with("GET /probe-ranged ") {
                                let span = req
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                                    .and_then(|l| l.split_once("bytes="))
                                    .map(|(_, s)| s.trim().to_owned())
                                    .unwrap();
                                let (first, last) = span.split_once('-').unwrap();
                                let first: usize = first.parse().unwrap();
                                let last: usize = last.parse().unwrap();
                                // Return a shorter prefix on part 0 to cover Probe::Get continuation.
                                let eff_last = if first == 0 && last > 512 {
                                    511
                                } else {
                                    last.min(payload.len() - 1)
                                };
                                let slice = &payload[first..=eff_last];
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {first}-{eff_last}/{}\r\nContent-Length: {}\r\nETag: \"pg1\"\r\nConnection: close\r\n\r\n",
                                    payload.len(),
                                    slice.len()
                                );
                                let _ = stream.write_all(hdr.as_bytes()).await;
                                let _ = stream.write_all(slice).await;
                            } else if first_line.starts_with("GET /empty-416 ") {
                                let hdr = "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            } else if first_line.starts_with("GET /single-206 ") {
                                let has_range = req
                                    .lines()
                                    .any(|l| l.to_ascii_lowercase().starts_with("range:"));
                                if has_range {
                                    let hdr = format!(
                                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        single.len() - 1,
                                        single.len(),
                                        single.len()
                                    );
                                    let _ = stream.write_all(hdr.as_bytes()).await;
                                    if fail_single.swap(false, Ordering::SeqCst) {
                                        let _ = stream.write_all(&single[..4]).await;
                                    } else {
                                        let _ = stream.write_all(&single).await;
                                    }
                                } else {
                                    let hdr = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        single.len()
                                    );
                                    let _ = stream.write_all(hdr.as_bytes()).await;
                                    let _ = stream.write_all(&single).await;
                                }
                            } else if first_line.starts_with("GET /chunked-200 ") {
                                fallback_err_reqs.fetch_add(1, Ordering::SeqCst);
                                let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(hdr.as_bytes()).await;
                                let len_line = format!("{:x}\r\n", chunked.len());
                                let _ = stream.write_all(len_line.as_bytes()).await;
                                let _ = stream.write_all(&chunked).await;
                                let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                            } else if first_line.starts_with("HEAD /big-head ") {
                                let hdr = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4096\r\nETag: \"big\"\r\nConnection: close\r\n\r\n";
                                let _ = stream.write_all(hdr.as_bytes()).await;
                            }
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let budget = RetryBudget::new(10, 1);
                        let retry = RetryConfig::default()
                            .max_retries(2)
                            .initial_backoff(Duration::from_millis(5))
                            .budget(budget.clone());

                        // 1. `Probe::Get` ranged + prefix continuation on `download_chunks` and `download_to_sink`.
                        let chunks = client
                            .chunk_download(&format!("http://{addr}/probe-ranged"))
                            .probe(Probe::Get)
                            .chunk_bytes(1024)
                            .concurrency(2)
                            .retry(retry.clone())
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(chunks.total_size, payload.len() as u64);
                        assert_eq!(chunks.chunks.len(), 4);
                        let joined: Vec<u8> = chunks
                            .chunks
                            .iter()
                            .flat_map(|c| c.data.iter().copied())
                            .collect();
                        assert_eq!(joined, *payload);

                        let pg_sink = Arc::new(RecordingSink::new());
                        let pg_len = client
                            .chunk_download(&format!("http://{addr}/probe-ranged"))
                            .probe(Probe::Get)
                            .chunk_bytes(1024)
                            .concurrency(2)
                            .retry(retry.clone())
                            .download_to_sink(Arc::clone(&pg_sink))
                            .await
                            .unwrap();
                        assert_eq!(pg_len, payload.len() as u64);
                        assert_eq!(pg_sink.prepares(), vec![Some(payload.len() as u64)]);
                        assert_eq!(pg_sink.bytes(), *payload);

                        // 2. `Probe::Get` `416 bytes */0` empty + `max_bytes(0)` accepted for empty.
                        let empty_chunks = client
                            .chunk_download(&format!("http://{addr}/empty-416"))
                            .probe(Probe::Get)
                            .max_bytes(0)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(empty_chunks.total_size, 0);
                        assert!(empty_chunks.chunks.is_empty());

                        let empty_sink = Arc::new(RecordingSink::new());
                        let empty_len = client
                            .chunk_download(&format!("http://{addr}/empty-416"))
                            .probe(Probe::Get)
                            .max_bytes(0)
                            .download_to_sink(Arc::clone(&empty_sink))
                            .await
                            .unwrap();
                        assert_eq!(empty_len, 0);
                        assert_eq!(empty_sink.prepares(), vec![Some(0)]);
                        assert!(empty_sink.bytes().is_empty());

                        // 3. `Probe::Get` `SinglePart206` (no validator): direct stream + mid-body retry fallback.
                        let single_chunks = client
                            .chunk_download(&format!("http://{addr}/single-206"))
                            .probe(Probe::Get)
                            .chunk_bytes(64)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(single_chunks.total_size, single_body.len() as u64);
                        assert_eq!(single_chunks.chunks.len(), 1);
                        assert_eq!(single_chunks.chunks[0].data.as_ref(), single_body.as_slice());

                        fail_single_once.store(true, Ordering::SeqCst);
                        let retry_sink = Arc::new(RecordingSink::new());
                        let retried_len = client
                            .chunk_download(&format!("http://{addr}/single-206"))
                            .probe(Probe::Get)
                            .chunk_bytes(64)
                            .retry(retry.clone())
                            .download_to_sink(Arc::clone(&retry_sink))
                            .await
                            .unwrap();
                        assert_eq!(retried_len, single_body.len() as u64);
                        assert_eq!(
                            retry_sink.prepares(),
                            vec![Some(single_body.len() as u64), Some(single_body.len() as u64)]
                        );
                        assert_eq!(retry_sink.bytes(), *single_body);

                        // `SinglePart206` sink error aborts immediately without retrying.
                        let err = client
                            .chunk_download(&format!("http://{addr}/single-206"))
                            .probe(Probe::Get)
                            .chunk_bytes(64)
                            .retry(retry.clone())
                            .download_to_sink(FailingWriteSink)
                            .await
                            .unwrap_err();
                        assert!(err.to_string().contains("simulated disk write failure"));

                        // 4. `Probe::Get` chunked `200 OK` -> `sink.prepare(None)` + sink error no retry.
                        let chunked_sink = Arc::new(RecordingSink::new());
                        let chunked_len = client
                            .chunk_download(&format!("http://{addr}/chunked-200"))
                            .probe(Probe::Get)
                            .download_to_sink(Arc::clone(&chunked_sink))
                            .await
                            .unwrap();
                        assert_eq!(chunked_len, chunked_body.len() as u64);
                        assert_eq!(chunked_sink.prepares(), vec![None]);
                        assert_eq!(chunked_sink.bytes(), *chunked_body);

                        fallback_err_reqs.store(0, Ordering::SeqCst);
                        let err = client
                            .chunk_download(&format!("http://{addr}/chunked-200"))
                            .probe(Probe::Get)
                            .retry(retry.clone())
                            .download_to_sink(FailingWriteSink)
                            .await
                            .unwrap_err();
                        assert!(err.to_string().contains("simulated disk write failure"));
                        assert_eq!(
                            fallback_err_reqs.load(Ordering::SeqCst),
                            1,
                            "fallback GET sink error must not retry"
                        );

                        // 5. `max_bytes` enforced on `download_chunks` and `download_to_sink` without calling `sink.prepare`.
                        let too_large_sink = Arc::new(RecordingSink::new());
                        let err = client
                            .chunk_download(&format!("http://{addr}/big-head"))
                            .max_bytes(512)
                            .download_to_sink(Arc::clone(&too_large_sink))
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "got: {err:?}");
                        assert!(too_large_sink.prepares().is_empty());

                        let err = client
                            .chunk_download(&format!("http://{addr}/big-head"))
                            .max_bytes(0)
                            .download_chunks()
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "got: {err:?}");

                        let err = client
                            .chunk_download(&format!("http://{addr}/chunked-200"))
                            .probe(Probe::Get)
                            .max_bytes(4)
                            .download_to_sink(Arc::new(RecordingSink::new()))
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "got: {err:?}");
                        assert_eq!(
                            budget.available(),
                            10,
                            "retry budget must replenish to cap after successful retries and downloads"
                        );
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "gzip")]
            pub mod gzip {
                use std::convert::Infallible;
                use std::sync::Arc;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct::{AioductError, Probe};
                use aioduct_test_server::h1::H1Server;
                use bytes::Bytes;
                use flate2::Compression;
                use http_body_util::Full;
                use hyper::Response;
                use tokio::io::AsyncWriteExt;

                use super::super::super::{
                    RawPeer, RecordingSink, gzip_encode, parse_range_header,
                };

                #[test]
                fn decodes_content_encoded_206_gzip() {
                    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
                    let encoded = Arc::new(gzip_encode(&plain, Compression::default()));
                    let encoded_server = encoded.clone();

                    let server = H1Server::spawn(move |req| {
                        let encoded = encoded_server.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", encoded.len().to_string())
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            if let Some((first, last)) = parse_range_header(req.headers()) {
                                return Ok(Response::builder()
                                    .status(206)
                                    .header(
                                        "content-range",
                                        format!("bytes {first}-{last}/{}", encoded.len()),
                                    )
                                    .header("content-length", (last - first + 1).to_string())
                                    .header("content-encoding", "gzip")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::copy_from_slice(
                                        &encoded[first..=last],
                                    )))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .header("content-length", encoded.len().to_string())
                                .header("content-encoding", "gzip")
                                .body(Full::new(Bytes::copy_from_slice(&encoded)))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let url = format!("http://{addr}/file");

                        let control = client
                            .get(&url)
                            .unwrap()
                            .send()
                            .await
                            .unwrap()
                            .bytes()
                            .await
                            .unwrap();
                        assert_eq!(control.as_ref(), plain.as_slice());

                        let result = client
                            .chunk_download(&url)
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(result.total_size, plain.len() as u64);
                        assert_eq!(result.data.as_ref(), plain.as_slice());

                        let raw = client
                            .chunk_download(&url)
                            .chunks(2)
                            .no_decompression()
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(raw.total_size, encoded.len() as u64);
                        assert_eq!(raw.data.as_ref(), encoded.as_slice());

                        // `HEAD` omitted `Content-Encoding`, `206` carries `Content-Encoding: gzip`:
                        // - `download_chunks()` decodes to `plain`,
                        // - `download_to_sink()` falls back cleanly to a decoded full `GET`,
                        // - client-level `.no_decompression()` streams raw gzip bytes in parallel.
                        let chunked = client
                            .chunk_download(&url)
                            .chunks(2)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(chunked.total_size, plain.len() as u64);
                        assert_eq!(chunked.chunks.len(), 1);
                        assert_eq!(chunked.chunks[0].data.as_ref(), plain.as_slice());

                        let decoded_sink = Arc::new(RecordingSink::new());
                        let decoded_len = client
                            .chunk_download(&url)
                            .chunks(2)
                            .download_to_sink(Arc::clone(&decoded_sink))
                            .await
                            .unwrap();
                        assert_eq!(decoded_len, plain.len() as u64);
                        assert_eq!(decoded_sink.bytes(), plain);

                        let no_decomp_client = Client::builder().no_decompression().build().unwrap();
                        let raw_sink = Arc::new(RecordingSink::new());
                        let raw_len = no_decomp_client
                            .chunk_download(&url)
                            .chunks(2)
                            .download_to_sink(Arc::clone(&raw_sink))
                            .await
                            .unwrap();
                        assert_eq!(raw_len, encoded.len() as u64);
                        assert_eq!(raw_sink.prepares(), vec![Some(encoded.len() as u64)]);
                        assert_eq!(raw_sink.bytes(), *encoded);

                        let raw_chunks = no_decomp_client
                            .chunk_download(&url)
                            .chunks(2)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(raw_chunks.total_size, encoded.len() as u64);
                        assert_eq!(raw_chunks.chunks.len(), 2);
                        let raw_joined: Vec<u8> = raw_chunks
                            .chunks
                            .iter()
                            .flat_map(|c| c.data.iter().copied())
                            .collect();
                        assert_eq!(raw_joined, *encoded);

                        let mid = encoded.len() / 2;
                        let partial = client
                            .get(&url)
                            .unwrap()
                            .header(
                                http::header::RANGE,
                                format!("bytes=0-{}", mid - 1).parse().unwrap(),
                            )
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(partial.status(), http::StatusCode::PARTIAL_CONTENT);
                        assert_eq!(
                            partial
                                .headers()
                                .get(http::header::CONTENT_ENCODING)
                                .and_then(|v| v.to_str().ok()),
                            Some("gzip")
                        );
                        assert_eq!(partial.bytes().await.unwrap().as_ref(), &encoded[..mid]);
                    })
                    .unwrap();
                }

                #[test]
                fn max_bytes_rejects_gzip_expansion_on_ranged_206() {
                    let plain = vec![b'Z'; 16 * 1024];
                    let encoded = Arc::new(gzip_encode(&plain, Compression::best()));
                    assert!(
                        encoded.len() < 512,
                        "expected highly compressible payload, got {} bytes",
                        encoded.len()
                    );
                    let encoded_srv = encoded.clone();

                    let server = H1Server::spawn(move |req| {
                        let encoded = encoded_srv.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", encoded.len().to_string())
                                        .header("content-encoding", "gzip")
                                        .header("etag", "\"gz-v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            if let Some((first, last)) = parse_range_header(req.headers()) {
                                return Ok(Response::builder()
                                    .status(206)
                                    .header(
                                        "content-range",
                                        format!("bytes {first}-{last}/{}", encoded.len()),
                                    )
                                    .header("content-length", (last - first + 1).to_string())
                                    .header("content-encoding", "gzip")
                                    .header("etag", "\"gz-v1\"")
                                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                                    .unwrap());
                            }
                            Ok(Response::builder()
                                .status(200)
                                .header("content-length", encoded.len().to_string())
                                .header("content-encoding", "gzip")
                                .header("etag", "\"gz-v1\"")
                                .body(Full::new(Bytes::copy_from_slice(&encoded)))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let err = client
                            .chunk_download(&format!("http://{addr}/bomb"))
                            .chunks(2)
                            .max_bytes(1024)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err.inner().unwrap_or(&err),
                                AioductError::DownloadTooLarge {
                                    limit_bytes: 1024,
                                    actual_bytes: None,
                                }
                            ),
                            "expected DownloadTooLarge(1024, None), got: {err:?}"
                        );

                        let err = client
                            .chunk_download(&format!("http://{addr}/bomb"))
                            .chunks(2)
                            .max_bytes(1024)
                            .download_chunks()
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "download_chunks bomb: {err:?}");

                        let err = client
                            .chunk_download(&format!("http://{addr}/bomb"))
                            .chunks(2)
                            .max_bytes(1024)
                            .download_to_sink(Arc::new(RecordingSink::new()))
                            .await
                            .unwrap_err();
                        assert!(err.is_download_too_large(), "download_to_sink bomb: {err:?}");
                    })
                    .unwrap();
                }

                #[test]
                fn if_range_206_allows_omitted_content_encoding_per_rfc9110_15_3_7() {
                    let plain: Vec<u8> =
                        b"RFC9110-SECTION-15-3-7-IF-RANGE-OMITS-CONTENT-ENCODING-".repeat(32);
                    let encoded = Arc::new(gzip_encode(&plain, Compression::default()));
                    assert!(encoded.len() >= 16);

                    let encoded_srv = encoded.clone();
                    let server = H1Server::spawn(move |req| {
                        let encoded = encoded_srv.clone();
                        async move {
                            let path = req.uri().path();
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", encoded.len().to_string())
                                        .header("content-encoding", "gzip")
                                        .header("etag", "\"gz-v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let (first, req_last) = parse_range_header(req.headers()).unwrap();
                            let has_if_range = req.headers().contains_key("if-range");
                            let last = if path == "/head-omit" {
                                req_last.min(first + 7).min(encoded.len() - 1)
                            } else {
                                req_last.min(encoded.len() - 1)
                            };
                            let mut builder = Response::builder()
                                .status(206)
                                .header(
                                    "content-range",
                                    format!("bytes {first}-{last}/{}", encoded.len()),
                                )
                                .header("content-length", (last - first + 1).to_string())
                                .header("etag", "\"gz-v1\"");
                            match path {
                                "/head-omit" | "/probe-get-omit" => {
                                    if !has_if_range {
                                        builder = builder.header("content-encoding", "gzip");
                                    }
                                }
                                "/explicit-mismatch" => {
                                    if first > 0 {
                                        builder = builder.header("content-encoding", "br");
                                    }
                                }
                                "/no-if-range-omit" => {}
                                other => panic!("unexpected path: {other}"),
                            }
                            Ok(builder
                                .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                                .unwrap())
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        let res = client
                            .chunk_download(&format!("http://{addr}/head-omit"))
                            .chunks(3)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.total_size, plain.len() as u64);
                        assert_eq!(res.data.as_ref(), plain.as_slice());

                        let res = client
                            .chunk_download(&format!("http://{addr}/probe-get-omit"))
                            .probe(Probe::Get)
                            .chunk_bytes((encoded.len() / 2).max(1) as u64)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(res.total_size, plain.len() as u64);
                        assert_eq!(res.data.as_ref(), plain.as_slice());

                        let err = client
                            .chunk_download(&format!("http://{addr}/explicit-mismatch"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(
                            err.to_string().contains("content-encoding mismatch"),
                            "expected content-encoding mismatch, got: {err:?}"
                        );

                        let err = client
                            .chunk_download(&format!("http://{addr}/no-if-range-omit"))
                            .chunks(2)
                            .if_range(aioduct::Validator::None)
                            .download()
                            .await
                            .unwrap_err();
                        assert!(
                            err.to_string().contains("content-encoding mismatch"),
                            "expected content-encoding mismatch without If-Range, got: {err:?}"
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn max_bytes_bounds_streaming_decompression_on_200_fallback_probe_and_replacement()
                {
                    let plain = vec![0u8; 512 * 1024];
                    let bomb = Arc::new(gzip_encode(&plain, Compression::best()));
                    assert!(
                        bomb.len() < 2048,
                        "expected compressed bomb < 2 KiB, got {} bytes",
                        bomb.len()
                    );

                    let bomb_srv = bomb.clone();
                    let server = H1Server::spawn(move |req| {
                        let bomb = bomb_srv.clone();
                        async move {
                            match (req.uri().path(), req.method().as_str()) {
                                ("/fallback", "HEAD") => Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                ),
                                ("/fallback", "GET") => Ok(Response::builder()
                                    .status(200)
                                    .header("content-encoding", "gzip")
                                    .header("content-length", bomb.len().to_string())
                                    .body(Full::new(Bytes::copy_from_slice(&bomb)))
                                    .unwrap()),
                                ("/probe-200", "GET") => Ok(Response::builder()
                                    .status(200)
                                    .header("content-encoding", "gzip")
                                    .header("content-length", bomb.len().to_string())
                                    .body(Full::new(Bytes::copy_from_slice(&bomb)))
                                    .unwrap()),
                                ("/replacement", "HEAD") => Ok(Response::builder()
                                    .status(200)
                                    .header("accept-ranges", "bytes")
                                    .header("content-length", "128")
                                    .header("etag", "\"old\"")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()),
                                ("/replacement", "GET") => Ok(Response::builder()
                                    .status(200)
                                    .header("content-encoding", "gzip")
                                    .header("content-length", bomb.len().to_string())
                                    .body(Full::new(Bytes::copy_from_slice(&bomb)))
                                    .unwrap()),
                                other => panic!("unexpected request: {other:?}"),
                            }
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();

                        for (path, probe) in [
                            ("/fallback", Probe::Head),
                            ("/probe-200", Probe::Get),
                            ("/replacement", Probe::Head),
                        ] {
                            let mut buf = b"PREFIX:".to_vec();
                            let err = client
                                .chunk_download(&format!("http://{addr}{path}"))
                                .probe(probe)
                                .chunks(2)
                                .max_bytes(4096)
                                .download_into(&mut buf)
                                .await
                                .unwrap_err();
                            assert!(
                                err.is_download_too_large(),
                                "path {path} must be DownloadTooLarge, got: {err:?}"
                            );
                            assert!(
                                matches!(
                                    err.root_cause().downcast_ref::<AioductError>(),
                                    Some(AioductError::DownloadTooLarge {
                                        limit_bytes: 4096,
                                        actual_bytes: None,
                                    })
                                ),
                                "path {path} must fail with DownloadTooLarge(4096), got: {err:?}"
                            );
                            assert!(err.url().is_some(), "path {path} must attach URL");
                            assert_eq!(buf, b"PREFIX:", "path {path} must roll back caller buffer");
                        }
                    })
                    .unwrap();
                }

                #[test]
                fn max_bytes_checks_encoded_size_before_streaming_decompression() {
                    let payload = gzip_encode(b"ok", Compression::default());
                    let encoded_size = payload.len() as u64;
                    let peer = RawPeer::spawn_streaming(move |req, mut stream| {
                        let payload = payload.clone();
                        async move {
                            let chunked = req.starts_with(b"GET /chunked ");
                            let (status, framing) = if chunked {
                                (
                                    "203 Non-Authoritative Information",
                                    "Transfer-Encoding: chunked".to_owned(),
                                )
                            } else {
                                ("200 OK", format!("Content-Length: {}", payload.len()))
                            };
                            let head = format!(
                                "HTTP/1.1 {status}\r\nContent-Encoding: gzip\r\n{framing}\r\nConnection: close\r\n\r\n"
                            );
                            let mut response = head.into_bytes();
                            if chunked {
                                for bytes in payload.chunks(3) {
                                    response.extend_from_slice(
                                        format!("{:x}\r\n", bytes.len()).as_bytes(),
                                    );
                                    response.extend_from_slice(bytes);
                                    response.extend_from_slice(b"\r\n");
                                }
                                response.extend_from_slice(b"0\r\n\r\n");
                            } else {
                                response.extend_from_slice(&payload);
                            }
                            let _ = stream.write_all(&response).await;
                        }
                    });
                    let addr = peer.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        for path in ["fixed", "chunked"] {
                            let url = format!("http://{addr}/{path}");
                            let mut out = b"safe".to_vec();
                            let err = client
                                .chunk_download(&url)
                                .probe(Probe::Get)
                                .max_bytes(4)
                                .download_into(&mut out)
                                .await
                                .unwrap_err();
                            assert!(err.is_download_too_large(), "{err:?}");
                            assert_eq!(err.url().unwrap().path(), format!("/{path}"));
                            assert_eq!(out, b"safe");
                            let data = client
                                .chunk_download(&url)
                                .probe(Probe::Get)
                                .max_bytes(encoded_size)
                                .download()
                                .await
                                .unwrap()
                                .data;
                            assert_eq!(data, "ok");
                        }
                    })
                    .unwrap();
                }
            }

            #[cfg(feature = "zstd")]
            pub mod zstd {
                use std::convert::Infallible;
                use std::sync::Arc;

                use aioduct::runtime::RuntimeCompletion;
                use aioduct::$client as Client;
                use aioduct_test_server::h1::H1Server;
                use bytes::Bytes;
                use http_body_util::Full;
                use hyper::Response;

                use super::super::super::{RecordingSink, parse_range_header};

                #[test]
                fn decodes_content_encoded_206_zstd() {
                    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
                    let encoded = Arc::new(zstd::encode_all(&plain[..], 1).unwrap());
                    let encoded_server = encoded.clone();

                    let server = H1Server::spawn(move |req| {
                        let encoded = encoded_server.clone();
                        async move {
                            if req.method() == http::Method::HEAD {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .header("accept-ranges", "bytes")
                                        .header("content-length", encoded.len().to_string())
                                        .header("content-encoding", "zstd")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            if let Some((first, last)) = parse_range_header(req.headers()) {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(206)
                                        .header(
                                            "content-range",
                                            format!("bytes {first}-{last}/{}", encoded.len()),
                                        )
                                        .header("content-length", (last - first + 1).to_string())
                                        .header("content-encoding", "zstd")
                                        .header("etag", "\"v1\"")
                                        .body(Full::new(Bytes::copy_from_slice(
                                            &encoded[first..=last],
                                        )))
                                        .unwrap(),
                                );
                            }
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-length", encoded.len().to_string())
                                    .header("content-encoding", "zstd")
                                    .header("etag", "\"v1\"")
                                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                                    .unwrap(),
                            )
                        }
                    });
                    let addr = server.addr;

                    <$runtime as RuntimeCompletion>::block_on(async {
                        let client = Client::new();
                        let result = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .chunks(2)
                            .download()
                            .await
                            .unwrap();
                        assert_eq!(result.total_size, plain.len() as u64);
                        assert_eq!(result.data.as_ref(), plain.as_slice());

                        // `download_chunks()` decompresses encoded ranged parts into one decoded chunk.
                        let chunked = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .chunks(2)
                            .download_chunks()
                            .await
                            .unwrap();
                        assert_eq!(chunked.total_size, plain.len() as u64);
                        assert_eq!(chunked.chunks.len(), 1);
                        assert_eq!(chunked.chunks[0].offset, 0);
                        assert_eq!(chunked.chunks[0].data.as_ref(), plain.as_slice());

                        // `download_to_sink()` with `no_decompression()` writes raw encoded ranges in parallel.
                        let raw_sink = Arc::new(RecordingSink::new());
                        let raw_len = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .chunks(2)
                            .no_decompression()
                            .download_to_sink(Arc::clone(&raw_sink))
                            .await
                            .unwrap();
                        assert_eq!(raw_len, encoded.len() as u64);
                        assert_eq!(raw_sink.bytes(), *encoded);

                        // `download_to_sink()` with decompression enabled falls back to decoded single GET.
                        let decoded_sink = Arc::new(RecordingSink::new());
                        let decoded_len = client
                            .chunk_download(&format!("http://{addr}/file"))
                            .chunks(2)
                            .download_to_sink(Arc::clone(&decoded_sink))
                            .await
                            .unwrap();
                        assert_eq!(decoded_len, plain.len() as u64);
                        assert_eq!(decoded_sink.bytes(), plain);
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    chunk_download_contract!(tokio, aioduct::runtime::TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    chunk_download_contract!(smol, aioduct::runtime::SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    chunk_download_contract!(compio, aioduct::runtime::CompioRuntime, CompioClient);
}

#[cfg(feature = "compio")]
mod compio_local {
    use std::cell::RefCell;
    use std::convert::Infallible;
    use std::rc::Rc;
    use std::sync::Arc;

    use aioduct::runtime::{CompioRuntime, RuntimeCompletion};
    use aioduct::{AioductError, ChunkSink, CompioClient};
    use aioduct_test_server::h1::H1Server;
    use bytes::Bytes;
    use http::Method;
    use http_body_util::Full;
    use hyper::Response;

    use super::parse_range_header;

    struct RcVecSink(Rc<RefCell<Vec<u8>>>);

    impl ChunkSink for RcVecSink {
        fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
            let mut buf = self.0.borrow_mut();
            buf.clear();
            if let Some(len) = total_size {
                buf.resize(len as usize, 0);
            }
            Ok(())
        }

        fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
            let mut buf = self.0.borrow_mut();
            let start = offset as usize;
            let end = start + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[start..end].copy_from_slice(&data);
            Ok(())
        }
    }

    #[test]
    fn compio_download_to_non_send_rc_sink() {
        let payload: Arc<Vec<u8>> = Arc::new((0..16_384usize).map(|i| (i % 251) as u8).collect());
        let payload_srv = Arc::clone(&payload);
        let server = H1Server::spawn(move |req| {
            let payload = Arc::clone(&payload_srv);
            async move {
                if req.method() == Method::HEAD {
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .header("accept-ranges", "bytes")
                            .header("content-length", payload.len().to_string())
                            .header("etag", "\"rc-sink\"")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    );
                }
                let (first, last) = parse_range_header(req.headers()).unwrap();
                Ok(Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", payload.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("etag", "\"rc-sink\"")
                    .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                    .unwrap())
            }
        });
        let addr = server.addr;

        CompioRuntime::block_on(async {
            let client = CompioClient::new();
            let buf = Rc::new(RefCell::new(Vec::new()));
            let sink = Rc::new(RcVecSink(Rc::clone(&buf)));
            let written = client
                .chunk_download(&format!("http://{addr}/local.bin"))
                .chunks(4)
                .concurrency(2)
                .download_to_sink(Rc::clone(&sink))
                .await
                .unwrap();
            assert_eq!(written, payload.len() as u64);
            assert_eq!(*buf.borrow(), *payload);
        })
        .unwrap();
    }
}
