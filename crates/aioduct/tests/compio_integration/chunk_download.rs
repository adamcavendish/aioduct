use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::{AioductError, HttpCache, Probe, RetryBudget, RetryConfig, Validator};
use aioduct_test_server::raw::{raw_server, raw_streaming_server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    Bytes, CompioRuntime, Full, HttpEngineLocal, Infallible, Response, TcpConnector,
    start_server_with_tokio,
};

#[test]
fn compio_zero_download_limits_fail_before_url_parsing() {
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let download = || client.chunk_download_local("invalid url").probe(Probe::Get);
        for (builder, expected) in [
            (download().chunks(0), "chunks"),
            (download().chunk_bytes(0), "chunk_bytes"),
            (download().concurrency(0), "concurrency"),
        ] {
            let err = builder.download().await.unwrap_err();
            assert!(matches!(err, AioductError::ZeroLimit { field } if field == expected));
        }
    });
}

#[test]
fn test_compio_chunk_download_with_ranges() {
    let addr = start_server_with_tokio(|req| async move {
        let data = b"abcdefghijklmnopqrstuvwxyz";
        match req.method() {
            &http::Method::HEAD => Ok::<_, Infallible>(
                Response::builder()
                    .header("accept-ranges", "bytes")
                    .header("content-length", data.len().to_string())
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            ),
            _ => {
                if let Some(range) = req.headers().get("range") {
                    let range_str = range.to_str().unwrap_or("");
                    let range_str = range_str.strip_prefix("bytes=").unwrap_or(range_str);
                    let parts: Vec<&str> = range_str.split('-').collect();
                    let start: usize = parts[0].parse().unwrap_or(0);
                    let end: usize = parts[1].parse().unwrap_or(data.len() - 1);
                    let slice = &data[start..=end];
                    Ok(Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {start}-{end}/{}", data.len()),
                        )
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::from(slice.to_vec())))
                        .unwrap())
                } else {
                    Ok(Response::new(Full::new(Bytes::from(data.to_vec()))))
                }
            }
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let result = client
            .chunk_download_local(&format!("http://{addr}/"))
            .chunks(2)
            .download()
            .await
            .unwrap();

        assert_eq!(result.total_size, 26);
        assert_eq!(&result.data[..], b"abcdefghijklmnopqrstuvwxyz");
    });
}

#[test]
fn test_compio_chunk_download_fallback_no_ranges() {
    let addr = start_server_with_tokio(|req| async move {
        match req.method() {
            &http::Method::HEAD => Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", "11")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            ),
            _ => Ok(Response::new(Full::new(Bytes::from("hello world")))),
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let result = client
            .chunk_download_local(&format!("http://{addr}/"))
            .download()
            .await
            .unwrap();

        assert_eq!(result.total_size, 11);
        assert_eq!(&result.data[..], b"hello world");
    });
}

#[test]
fn test_compio_chunk_download_local_fallback_no_ranges() {
    let addr = start_server_with_tokio(|req| async move {
        if req.method() == http::Method::HEAD {
            // No accept-ranges header
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", "13")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::new(Full::new(Bytes::from("hello aioduct"))))
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let result = client
            .chunk_download_local(&format!("http://{addr}/file"))
            .chunks(4)
            .download()
            .await
            .unwrap();

        assert_eq!(result.total_size, 13);
        assert_eq!(&result.data[..], b"hello aioduct");
    });
}

#[test]
fn test_compio_chunk_download_local_with_ranges() {
    use std::sync::Arc;

    let body_data: Vec<u8> = (0..200u8).cycle().take(1000).collect();
    let body_data_arc = Arc::new(body_data.clone());

    let addr = start_server_with_tokio(move |req| {
        let body_data = body_data_arc.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", body_data.len().to_string())
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            if let Some(range) = req.headers().get("range") {
                let range_str = range.to_str().unwrap();
                let range_str = range_str.strip_prefix("bytes=").unwrap();
                let parts: Vec<&str> = range_str.split('-').collect();
                let start: usize = parts[0].parse().unwrap();
                let end: usize = parts[1].parse().unwrap();
                let slice = &body_data[start..=end];
                return Ok(Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {start}-{end}/{}", body_data.len()),
                    )
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(slice)))
                    .unwrap());
            }
            Ok(Response::new(Full::new(Bytes::from(
                body_data.as_ref().to_vec(),
            ))))
        }
    });

    let body_data_check = body_data.clone();
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let result = client
            .chunk_download_local(&format!("http://{addr}/file"))
            .chunks(4)
            .download()
            .await
            .unwrap();

        assert_eq!(result.total_size, 1000);
        assert_eq!(result.data.len(), 1000);
        assert_eq!(&result.data[..], &body_data_check[..]);
    });
}

#[test]
fn test_compio_chunk_download_not_found_returns_status_error() {
    let addr = start_server_with_tokio(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(404)
                .body(Full::new(Bytes::from("not found")))
                .unwrap(),
        )
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/missing");
        let err = client
            .chunk_download_local(&url)
            .download()
            .await
            .unwrap_err();
        assert_eq!(
            err.status(),
            Some(http::StatusCode::NOT_FOUND),
            "404 on HEAD and fallback GET should return 404 status error"
        );
        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
    });
}

#[test]
fn compio_chunk_download_head_403_falls_back_to_get() {
    let addr = start_server_with_tokio(|req| async move {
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
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();

        let result = client
            .chunk_download_local(&format!("http://{addr}/file"))
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, 5);
        assert_eq!(result.data.as_ref(), b"video");
    });
}

#[test]
fn compio_chunk_download_fallback_get_500_returns_status_error() {
    let addr = start_server_with_tokio(|req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(403)
                    .body(Full::new(Bytes::from("head not allowed")))
                    .unwrap(),
            )
        } else {
            Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("internal error")))
                .unwrap())
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/broken");
        let err = client
            .chunk_download_local(&url)
            .download()
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
    });
}

#[cfg(feature = "gzip")]
#[test]
fn compio_chunk_download_decodes_content_encoded_206_gzip() {
    use std::io::Write;
    use std::sync::Arc;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).unwrap();
    let encoded = Arc::new(encoder.finish().unwrap());
    let encoded_server = encoded.clone();

    let addr = start_server_with_tokio(move |req| {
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
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/file");

        let control = client
            .get_local(&url)
            .unwrap()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(control.as_ref(), plain.as_slice());

        let result = client
            .chunk_download_local(&url)
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, plain.len() as u64);
        assert_eq!(result.data.as_ref(), plain.as_slice());

        let raw = client
            .chunk_download_local(&url)
            .chunks(2)
            .no_decompression()
            .download()
            .await
            .unwrap();
        assert_eq!(raw.total_size, encoded.len() as u64);
        assert_eq!(raw.data.as_ref(), encoded.as_slice());

        // Manual Range request on Local engine preserves 206 fragment and headers.
        let mid = encoded.len() / 2;
        let partial = client
            .get_local(&url)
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
    });
}

#[cfg(feature = "zstd")]
#[test]
fn compio_chunk_download_decodes_content_encoded_206_zstd() {
    use std::sync::Arc;

    let plain = b"AIODUCT-RANGE-REPRO-".repeat(40);
    let encoded = Arc::new(zstd::encode_all(&plain[..], 1).unwrap());
    let encoded_server = encoded.clone();

    let addr = start_server_with_tokio(move |req| {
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
            let last: usize = last.parse().unwrap();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "zstd")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let result = client
            .chunk_download_local(&format!("http://{addr}/file"))
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, plain.len() as u64);
        assert_eq!(result.data.as_ref(), plain.as_slice());
    });
}

#[test]
fn compio_chunk_download_rejects_mismatched_content_range() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    let addr = start_server_with_tokio(|req| async move {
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
        Ok(Response::builder()
            .status(206)
            .header("content-range", format!("bytes 0-3/{}", DATA.len()))
            .header("content-length", "4")
            .header("etag", "\"v1\"")
            .body(Full::new(Bytes::from_static(&DATA[0..4])))
            .unwrap())
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/file");
        let err = client
            .chunk_download_local(&url)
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
fn compio_chunk_download_rejects_short_chunk_body_without_content_length() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let addr = raw_server(|req_bytes| async move {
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
            })
            .await;
            tx.send(addr).unwrap();
            std::future::pending::<()>().await;
        });
    });

    let addr = rx.recv().unwrap();
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/short");
        let err = client
            .chunk_download_local(&url)
            .chunks(3)
            .download()
            .await
            .unwrap_err();
        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
        assert!(
            err.to_string().contains("chunk body length mismatch"),
            "expected short body mismatch error, got: {err}"
        );
    });
}

#[test]
fn compio_chunk_download_probe_get_retry_download_into_and_max_bytes() {
    let payload = Arc::new((0..200u8).cycle().take(24 * 1024).collect::<Vec<u8>>());
    let payload_srv = payload.clone();
    let head_count = Arc::new(AtomicUsize::new(0));
    let head_srv = head_count.clone();
    let part2_attempts = Arc::new(AtomicUsize::new(0));
    let part2_srv = part2_attempts.clone();

    let addr = start_server_with_tokio(move |req| {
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
            if first > 0 {
                assert_eq!(
                    req.headers().get("if-range").and_then(|v| v.to_str().ok()),
                    Some("\"compio-v1\"")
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
                .header("etag", "\"compio-v1\"")
                .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                .unwrap())
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let url = format!("http://{addr}/blob");

        let mut buf = b"PREFIX:".to_vec();
        let written = client
            .chunk_download_local(&url)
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

        // Exceeding max_bytes fails with DownloadTooLarge and preserves caller buffer.
        let mut capped_buf = b"KEEP".to_vec();
        let err = client
            .chunk_download_local(&url)
            .probe(Probe::Get)
            .chunk_bytes(4096)
            .max_bytes(1024)
            .download_into(&mut capped_buf)
            .await
            .unwrap_err();
        assert!(err.is_download_too_large(), "got: {err:?}");
        assert_eq!(capped_buf, b"KEEP");
    });
}

#[test]
fn compio_get_probe_digest_replay_counts_towards_the_first_part_retry_limit() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let addr = start_server_with_tokio(move |req| {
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
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let budget = RetryBudget::new(2, 1);
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::builder()
            .digest_auth("user", aioduct_test_support::random_password())
            .retry(RetryConfig::default().max_retries(1).budget(budget.clone()))
            .build_local()
            .unwrap();
        let mut buf = b"keep".to_vec();
        let err = client
            .chunk_download_local(&format!("http://{addr}/file"))
            .probe(Probe::Get)
            .chunks(1)
            .download_into(&mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.status(), Some(http::StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!(buf, b"keep");
        assert_eq!(count.load(Ordering::SeqCst), 3);
        assert_eq!(budget.available(), 1);
    });
}

#[test]
fn compio_chunk_download_local_cancellation_closes_in_flight_parts() {
    let active_parts = Arc::new(AtomicUsize::new(0));
    let active_srv = active_parts.clone();
    let seen_parts = Arc::new(AtomicUsize::new(0));
    let seen_srv = seen_parts.clone();

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let addr = raw_streaming_server(move |req_bytes, mut stream| {
                let active_srv = active_srv.clone();
                let seen_srv = seen_srv.clone();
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
                    // Wait until client disconnects upon cancellation.
                    let mut sink = [0u8; 16];
                    let _ = stream.read(&mut sink).await;
                }
            })
            .await;
            tx.send(addr).unwrap();
            std::future::pending::<()>().await;
        });
    });

    let addr = rx.recv().unwrap();
    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let mut buf = b"KEEP:".to_vec();
        {
            let mut dl = std::pin::pin!(
                client
                    .chunk_download_local(&format!("http://{addr}/slow"))
                    .chunks(3)
                    .download_into(&mut buf)
            );
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while seen_parts.load(Ordering::SeqCst) < 3 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for parts to start"
                );
                let _ = futures_util::future::select(
                    &mut dl,
                    compio_runtime::time::sleep(Duration::from_millis(10)),
                )
                .await;
            }
            // Dropping `dl` here cancels all in-flight parts synchronously.
        }
        assert_eq!(buf, b"KEEP:");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while active_parts.load(Ordering::SeqCst) > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "in-flight parts leaked after future drop: {}",
                active_parts.load(Ordering::SeqCst)
            );
            compio_runtime::time::sleep(Duration::from_millis(10)).await;
        }
    });
}

#[test]
fn compio_request_builder_local_per_request_retry() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = attempts.clone();

    let addr = start_server_with_tokio(move |_req| {
        let attempts_srv = attempts_srv.clone();
        async move {
            if attempts_srv.fetch_add(1, Ordering::SeqCst) < 2 {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(503)
                        .body(Full::new(Bytes::from("busy")))
                        .unwrap(),
                )
            } else {
                Ok(Response::new(Full::new(Bytes::from("recovered"))))
            }
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();
        let resp = client
            .get_local(&format!("http://{addr}/retry"))
            .unwrap()
            .retry(
                RetryConfig::default()
                    .max_retries(2)
                    .initial_backoff(Duration::from_millis(5)),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "recovered");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    });
}

#[cfg(feature = "gzip")]
#[test]
fn compio_chunk_download_local_streaming_max_bytes_and_if_range_omitted_encoding() {
    let plain = b"COMPIO-RFC9110-15-3-7-AND-STREAMING-CAP-".repeat(20);
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, &plain).unwrap();
    let encoded = Arc::new(enc.finish().unwrap());

    let bomb_plain = vec![0u8; 256 * 1024];
    let mut bomb_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut bomb_enc, &bomb_plain).unwrap();
    let bomb = Arc::new(bomb_enc.finish().unwrap());

    let encoded_srv = encoded.clone();
    let bomb_srv = bomb.clone();
    let addr = start_server_with_tokio(move |req| {
        let encoded = encoded_srv.clone();
        let bomb = bomb_srv.clone();
        async move {
            match (req.uri().path(), req.method().as_str()) {
                ("/omit-ce", "HEAD") => Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", encoded.len().to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"c-gz\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                ),
                ("/omit-ce", "GET") => {
                    let range = req.headers().get("range").unwrap().to_str().unwrap();
                    let (first, last) = range
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    let first: usize = first.parse().unwrap();
                    let last: usize = last.parse().unwrap();
                    // Omit Content-Encoding on If-Range 206 per RFC 9110 §15.3.7.
                    Ok(Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {first}-{last}/{}", encoded.len()),
                        )
                        .header("content-length", (last - first + 1).to_string())
                        .header("etag", "\"c-gz\"")
                        .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                        .unwrap())
                }
                ("/bomb", "HEAD") => Ok(Response::builder()
                    .status(200)
                    .body(Full::new(Bytes::new()))
                    .unwrap()),
                ("/bomb", "GET") => Ok(Response::builder()
                    .status(200)
                    .header("content-encoding", "gzip")
                    .header("content-length", bomb.len().to_string())
                    .body(Full::new(Bytes::copy_from_slice(&bomb)))
                    .unwrap()),
                other => panic!("unexpected request: {other:?}"),
            }
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::new();

        let res = client
            .chunk_download_local(&format!("http://{addr}/omit-ce"))
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(res.total_size, plain.len() as u64);
        assert_eq!(res.data.as_ref(), plain.as_slice());

        let mut buf = b"KEEP:".to_vec();
        let err = client
            .chunk_download_local(&format!("http://{addr}/bomb"))
            .max_bytes(4096)
            .download_into(&mut buf)
            .await
            .unwrap_err();
        assert!(err.is_download_too_large(), "got: {err:?}");
        assert_eq!(buf, b"KEEP:");
    });
}

#[test]
fn compio_chunk_download_local_with_http_cache_enforces_max_bytes() {
    let big = Arc::new(vec![b'X'; 32 * 1024]);
    let big_srv = big.clone();
    let addr = start_server_with_tokio(move |req| {
        let big = big_srv.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .status(200)
                        .header("cache-control", "max-age=60")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            Ok(Response::builder()
                .status(200)
                .header("cache-control", "max-age=60")
                .header("etag", "\"big-cacheable\"")
                .header("content-length", big.len().to_string())
                .body(Full::new(Bytes::copy_from_slice(&big)))
                .unwrap())
        }
    });

    compio_runtime::Runtime::new().unwrap().block_on(async {
        let client = HttpEngineLocal::<CompioRuntime, TcpConnector>::builder()
            .cache(HttpCache::new())
            .build_local()
            .unwrap();
        let mut buf = b"KEEP:".to_vec();
        let err = client
            .chunk_download_local(&format!("http://{addr}/big"))
            .max_bytes(4096)
            .download_into(&mut buf)
            .await
            .unwrap_err();
        assert!(err.is_download_too_large(), "got: {err:?}");
        assert_eq!(buf, b"KEEP:");
    });
}
