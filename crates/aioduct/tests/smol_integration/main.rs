#![cfg(feature = "smol")]

mod connection_deadline;
mod forwarding_upgrades;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use smol::io::{AsyncReadExt, AsyncWriteExt};

use aioduct::runtime::smol_rt::{SmolIo, SmolRuntime, TcpConnector};
use aioduct::{HttpEngine, Probe, Validator};

#[derive(Clone)]
struct SmolExec;

impl<F> hyper::rt::Executor<F> for SmolExec
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        smol::spawn(fut).detach();
    }
}

async fn start_server_with<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<hyper::body::Incoming>) -> Fut + Send + Clone + 'static,
    Fut: std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send,
{
    let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    smol::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let io = SmolIo::new(stream);
            let handler = handler.clone();
            smol::spawn(async move {
                let _ = server_http1::Builder::new()
                    .serve_connection(io, service_fn(handler))
                    .await;
            })
            .detach();
        }
    })
    .detach();

    addr
}

#[test]
fn explicit_h3_without_a_smol_endpoint_returns_unsupported_before_dialing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    smol::block_on(async {
        let client = aioduct::SmolClient::new();
        let error = client
            .get(&format!("https://{}/", listener.local_addr().unwrap()))
            .unwrap()
            .version(http::Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Unsupported(_)
            ),
            "{error:?}"
        );
    });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(feature = "gzip")]
#[test]
fn smol_chunk_download_decodes_content_encoded_206_gzip() {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = Arc::new(encoder.finish().unwrap());
    let encoded_server = encoded.clone();

    smol::block_on(async {
        let addr = start_server_with(move |req| {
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
                if let Some(range) = req.headers().get("range") {
                    let spec = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
                    let (first, last) = spec.split_once('-').unwrap();
                    let first: usize = first.parse().unwrap();
                    let last: usize = last.parse().unwrap();
                    return Ok(Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {first}-{last}/{}", encoded.len()),
                        )
                        .header("content-length", (last - first + 1).to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                        .unwrap());
                }
                Ok(Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngine::<SmolRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/file");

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
    });
}

#[test]
fn smol_chunk_download_head_403_falls_back_to_get() {
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(403)
                        .body(Full::new(Bytes::from("head not allowed")))
                        .unwrap(),
                )
            } else {
                Ok(Response::builder()
                    .header("content-length", "5")
                    .body(Full::new(Bytes::from("video")))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngine::<SmolRuntime, TcpConnector>::new();
        let result = client
            .chunk_download(&format!("http://{addr}/file"))
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, 5);
        assert_eq!(result.data.as_ref(), b"video");
    });
}

#[test]
fn smol_chunk_download_rejects_mismatched_content_range() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    smol::block_on(async {
        let addr = start_server_with(|req| async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", DATA.len().to_string())
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            } else {
                Ok(Response::builder()
                    .status(206)
                    .header("content-range", format!("bytes 0-3/{}", DATA.len()))
                    .header("content-length", "4")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::from_static(&DATA[0..4])))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngine::<SmolRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/file");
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
    });
}

#[test]
fn smol_chunk_download_probe_get_download_into_and_cancellation() {
    let payload = Arc::new(b"SMOL-RANGE-DATA-".repeat(64));
    let payload_srv = payload.clone();
    let head_count = Arc::new(AtomicUsize::new(0));
    let head_srv = head_count.clone();

    smol::block_on(async {
        let addr = start_server_with(move |req| {
            let payload = payload_srv.clone();
            let head_srv = head_srv.clone();
            async move {
                if req.method() == http::Method::HEAD {
                    head_srv.fetch_add(1, Ordering::SeqCst);
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .status(405)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    );
                }
                let spec = req
                    .headers()
                    .get("range")
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .strip_prefix("bytes=")
                    .unwrap();
                let (first, last) = spec.split_once('-').unwrap();
                let first: usize = first.parse().unwrap();
                let last: usize = last.parse::<usize>().unwrap().min(payload.len() - 1);
                Ok(Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", payload.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("etag", "\"smol-v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                    .unwrap())
            }
        })
        .await;

        let client = HttpEngine::<SmolRuntime, TcpConnector>::new();
        let mut out = b"PRE:".to_vec();
        let written = client
            .chunk_download(&format!("http://{addr}/file"))
            .probe(Probe::Get)
            .chunk_bytes(256)
            .concurrency(2)
            .if_range(Validator::StrongEtag)
            .download_into(&mut out)
            .await
            .unwrap();
        assert_eq!(head_count.load(Ordering::SeqCst), 0);
        assert_eq!(written, payload.len() as u64);
        assert_eq!(&out[..4], b"PRE:");
        assert_eq!(&out[4..], payload.as_slice());

        // Structured cancellation on smol closes in-flight part connections promptly.
        let listener = smol::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cancel_addr = listener.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let seen_srv = seen.clone();
        let active_srv = active.clone();

        let _accept_task = smol::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen_srv = seen_srv.clone();
                let active_srv = active_srv.clone();
                smol::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    if req.starts_with("HEAD ") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nETag: \"s1\"\r\nConnection: close\r\n\r\n")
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
                    struct DropCounter(Arc<AtomicUsize>);
                    impl Drop for DropCounter {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let _guard = DropCounter(active_srv);
                    let headers = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nContent-Length: 4\r\nETag: \"s1\"\r\nConnection: close\r\n\r\nA"
                    );
                    if stream.write_all(headers.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut sink = [0u8; 16];
                    let _ = stream.read(&mut sink).await;
                })
                .detach();
            }
        });

        let mut cancel_buf = b"HOLD".to_vec();
        {
            let mut dl = std::pin::pin!(
                client
                    .chunk_download(&format!("http://{cancel_addr}/slow"))
                    .chunks(3)
                    .download_into(&mut cancel_buf)
            );
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while seen.load(Ordering::SeqCst) < 3 {
                assert!(std::time::Instant::now() < deadline);
                let _ = futures_util::future::select(
                    &mut dl,
                    smol::Timer::after(Duration::from_millis(10)),
                )
                .await;
            }
        }
        assert_eq!(cancel_buf, b"HOLD");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while active.load(Ordering::SeqCst) > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "smol in-flight parts leaked after future drop"
            );
            smol::Timer::after(Duration::from_millis(10)).await;
        }
    });
}
