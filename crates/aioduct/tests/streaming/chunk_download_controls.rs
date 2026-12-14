#![cfg(feature = "tokio")]

use std::convert::Infallible;
#[cfg(feature = "gzip")]
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct::{
    AioductError, HttpCache, HttpEngineSend, Probe, RetryBudget, RetryConfig, Validator,
};
use aioduct_test_server::h1::{h1_server, h1_server_with};
use aioduct_test_server::raw::raw_streaming_server;
use bytes::Bytes;
#[cfg(feature = "gzip")]
use flate2::{Compression, write::GzEncoder};
use http_body_util::Full;
use hyper::Response;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

#[tokio::test]
async fn zero_download_limits_fail_before_either_probe_or_buffer_changes() {
    let (addr, counter) = h1_server().await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
            assert!(matches!(err, AioductError::ZeroLimit { field } if field == expected));
            assert_eq!(out, b"keep");
        }
    }
    assert_eq!(counter.connections(), 0);
}

#[tokio::test]
async fn download_checks_only_the_final_sizing_and_concurrency() {
    let (addr, _) = h1_server().await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn probe_get_avoids_head_and_sends_if_range_on_remaining_parts() {
    let payload: Arc<Vec<u8>> = Arc::new((0u8..=255).cycle().take(40 * 1024).collect());
    let payload_srv = payload.clone();
    let head_requests = Arc::new(AtomicUsize::new(0));
    let head_srv = head_requests.clone();
    let range_requests = Arc::new(AtomicUsize::new(0));
    let range_srv = range_requests.clone();

    let (addr, _) = h1_server_with(move |req| {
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
            let (first, req_last) = parse_range_header(req.headers()).expect("expected Range");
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn probe_get_single_206_covers_whole_object_without_validator_or_second_request() {
    let payload = b"small payload fit in one part";
    let requests = Arc::new(AtomicUsize::new(0));
    let req_srv = requests.clone();

    let (addr, _) = h1_server_with(move |req| {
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
                    .body(Full::new(Bytes::copy_from_slice(&payload[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
#[tokio::test]
async fn probe_get_handles_416_empty_200_ignore_range_wildcard_and_404() {
    let wildcard_requests = Arc::new(AtomicUsize::new(0));
    let wildcard_srv = wildcard_requests.clone();
    let not_found_requests = Arc::new(AtomicUsize::new(0));
    let nf_srv = not_found_requests.clone();

    let (addr, _) = h1_server_with(move |req| {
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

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
}

#[tokio::test]
async fn chunk_bytes_and_concurrency_cap_in_flight_parts() {
    let payload: Arc<Vec<u8>> = Arc::new((0u8..=251).cycle().take(40 * 1024).collect());
    let payload_srv = payload.clone();
    let current = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let total_parts = Arc::new(AtomicUsize::new(0));

    let cur_srv = current.clone();
    let max_srv = max_seen.clone();
    let tot_srv = total_parts.clone();

    let (addr, _) = h1_server_with(move |req| {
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn max_bytes_enforced_on_probe_head_probe_get_and_chunked_fallback() {
    let head_get_calls = Arc::new(AtomicUsize::new(0));
    let head_get_srv = head_get_calls.clone();

    let (addr, _) = h1_server_with(move |req| {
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
                        let (first, last) = parse_range_header(req.headers()).unwrap();
                        Ok(Response::builder()
                            .status(206)
                            .header("content-range", format!("bytes {first}-{last}/100"))
                            .header("content-length", (last - first + 1).to_string())
                            .header("etag", "\"exact\"")
                            .body(Full::new(Bytes::from(vec![b'e'; last - first + 1])))
                            .unwrap())
                    }
                }
                _ => unreachable!(),
            }
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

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
    let chunked_addr = raw_streaming_server(|req_bytes, mut stream| async move {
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
    })
    .await;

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
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn max_bytes_rejects_gzip_expansion_on_ranged_206() {
    let plain = vec![b'Z'; 16 * 1024];
    let encoded = Arc::new(gzip_encode(&plain, Compression::best()));
    assert!(
        encoded.len() < 512,
        "expected highly compressible payload, got {} bytes",
        encoded.len()
    );
    let encoded_srv = encoded.clone();

    let (addr, _) = h1_server_with(move |req| {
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
            let (first, last) = parse_range_header(req.headers()).unwrap();
            Ok(Response::builder()
                .status(206)
                .header(
                    "content-range",
                    format!("bytes {first}-{last}/{}", encoded.len()),
                )
                .header("content-length", (last - first + 1).to_string())
                .header("content-encoding", "gzip")
                .header("etag", "\"gz-v1\"")
                .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                .unwrap())
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn validator_if_range_200_replacement_and_mismatch_detection() {
    let v1 = b"VERSION-ONE-PAYLOAD!";
    let v2 = b"VERSION-TWO-REPLACED-PAYLOAD!";
    let changed = Arc::new(AtomicBool::new(false));
    let changed_srv = changed.clone();

    let (addr, _) = h1_server_with(move |req| {
        let changed_srv = changed_srv.clone();
        async move {
            match req.uri().path() {
                // Honors If-Range: flips from v1 to v2 after HEAD and returns 200 OK with v2.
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
                    let if_range = req.headers().get("if-range").and_then(|v| v.to_str().ok());
                    assert_eq!(if_range, Some("\"v1\""));
                    // Simulate object replaced between HEAD and part request.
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
                // Ignores If-Range and serves a 206 with a different ETag -> must fail ValidatorMismatch.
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
                // Omits ETag on 206 (violating RFC 9110 §15.3.7) -> must fail ValidatorMismatch.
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // 1. If-Range mismatch -> 200 OK replacement returns complete v2 cleanly.
    let replaced = client
        .chunk_download(&format!("http://{addr}/honors-if-range"))
        .chunks(2)
        .download()
        .await
        .unwrap();
    assert_eq!(replaced.total_size, v2.len() as u64);
    assert_eq!(replaced.data.as_ref(), v2);

    // 2. Origin ignores If-Range and mixes ETags -> ValidatorMismatch (and not retried).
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

    // 3. Origin omits ETag on 206 -> ValidatorMismatch with actual: None.
    let err = client
        .chunk_download(&format!("http://{addr}/omits-206-etag"))
        .chunks(2)
        .download()
        .await
        .unwrap_err();
    assert!(matches!(
        err.inner().unwrap_or(&err),
        AioductError::ValidatorMismatch {
            expected,
            actual: None,
        } if expected == "\"v1\""
    ));
}

#[tokio::test]
async fn validator_policies_weak_etag_strong_last_modified_and_none() {
    const BODY: &[u8] = b"AAAABBBBCCCCDDDD";
    let range_hits_weak = Arc::new(AtomicUsize::new(0));
    let range_hits_lm = Arc::new(AtomicUsize::new(0));
    let range_hits_none = Arc::new(AtomicUsize::new(0));

    let weak_srv = range_hits_weak.clone();
    let lm_srv = range_hits_lm.clone();
    let none_srv = range_hits_none.clone();

    let (addr, _) = h1_server_with(move |req| {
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
                                .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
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
                            .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                            .header("date", "Wed, 21 Oct 2015 07:29:05 GMT")
                            .body(Full::new(Bytes::new()))
                            .unwrap());
                    }
                    if let Some((first, last)) = parse_range_header(req.headers()) {
                        lm_srv.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            req.headers().get("if-range").and_then(|v| v.to_str().ok()),
                            Some("Wed, 21 Oct 2015 07:28:00 GMT")
                        );
                        // RFC 9110 §15.3.7: 206 in response to If-Range MAY omit Last-Modified.
                        return Ok(Response::builder()
                            .status(206)
                            .header(
                                "content-range",
                                format!("bytes {first}-{last}/{}", BODY.len()),
                            )
                            .header("content-length", (last - first + 1).to_string())
                            .body(Full::new(Bytes::copy_from_slice(&BODY[first..=last])))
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
                            .header("content-length", (last - first + 1).to_string())
                            .body(Full::new(Bytes::copy_from_slice(&BODY[first..=last])))
                            .unwrap());
                    }
                    Ok(Response::new(Full::new(Bytes::from_static(BODY))))
                }
                _ => unreachable!(),
            }
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // Weak ETag MUST NOT fall back to Last-Modified (RFC 9110 §13.1.5) -> single GET fallback.
    let res = client
        .chunk_download(&format!("http://{addr}/weak-etag-plus-lm"))
        .chunks(4)
        .download()
        .await
        .unwrap();
    assert_eq!(res.data.as_ref(), BODY);
    assert_eq!(range_hits_weak.load(Ordering::SeqCst), 0);

    // Strong Last-Modified works under Validator::Strong (4 ranged GETs)...
    let res = client
        .chunk_download(&format!("http://{addr}/strong-lm-only"))
        .chunks(4)
        .if_range(Validator::Strong)
        .download()
        .await
        .unwrap();
    assert_eq!(res.data.as_ref(), BODY);
    assert_eq!(range_hits_lm.load(Ordering::SeqCst), 4);

    // ...but Validator::StrongEtag refuses Last-Modified and falls back to plain GET.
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

    // Validator::None opts into unvalidated parallel range downloads without If-Range.
    let res = client
        .chunk_download(&format!("http://{addr}/no-validator"))
        .chunks(4)
        .if_range(Validator::None)
        .download()
        .await
        .unwrap();
    assert_eq!(res.data.as_ref(), BODY);
    assert_eq!(range_hits_none.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn prefix_subrange_continuation_completes_parts_per_rfc9110() {
    const BODY: &[u8] = b"0123456789abcdefghijklmn"; // 24 bytes
    let range_calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = range_calls.clone();

    let (addr, _) = h1_server_with(move |req| {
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
            // Server caps each 206 response to at most 4 bytes (RFC 9110 §15.3.7).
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn per_part_retry_recovers_503_and_mid_body_reset_without_retrying_healthy_parts() {
    let part0_hits = Arc::new(AtomicUsize::new(0));
    let part1_hits = Arc::new(AtomicUsize::new(0));
    let part2_hits = Arc::new(AtomicUsize::new(0));

    let p0 = part0_hits.clone();
    let p1 = part1_hits.clone();
    let p2 = part2_hits.clone();

    let addr = raw_streaming_server(move |req_bytes, mut stream| {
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
                        // Send partial body then abruptly close connection (mid-body Hyper IncompleteMessage).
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn download_into_reuses_caller_buffer_without_reallocation_and_rolls_back_on_error() {
    const BODY: &[u8] = b"0123456789ABCDEF";
    let (addr, _) = h1_server_with(|req| async move {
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // Preallocate enough capacity for prefix + body; verify direct writes keep same pointer.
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

    // Failed download rolls back to original length.
    let mut err_buf = b"PRESERVE".to_vec();
    let err = client
        .chunk_download(&format!("http://{addr}/fail"))
        .chunks(4)
        .download_into(&mut err_buf)
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
    assert_eq!(err_buf, b"PRESERVE");
}

#[tokio::test]
async fn cancellation_drops_in_flight_parts_synchronously_and_rolls_back_buffer() {
    let seen_parts = Arc::new(AtomicUsize::new(0));
    let active_parts = Arc::new(AtomicUsize::new(0));
    let seen_srv = seen_parts.clone();
    let active_srv = active_parts.clone();

    let addr = raw_streaming_server(move |req_bytes, mut stream| {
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let mut buf = b"KEEP:".to_vec();
    {
        let mut dl = std::pin::pin!(
            client
                .chunk_download(&format!("http://{addr}/slow"))
                .chunks(3)
                .download_into(&mut buf)
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while seen_parts.load(Ordering::SeqCst) < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for parts to start"
            );
            tokio::select! {
                _ = &mut dl => panic!("hanging download unexpectedly finished"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        // Dropping `dl` here cancels every in-flight part and triggers OutputGuard rollback.
    }
    assert_eq!(buf, b"KEEP:");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while active_parts.load(Ordering::SeqCst) > 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "in-flight parts leaked after future drop: {}",
            active_parts.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn if_range_206_allows_omitted_content_encoding_per_rfc9110_15_3_7() {
    let plain: Vec<u8> = b"RFC9110-SECTION-15-3-7-IF-RANGE-OMITS-CONTENT-ENCODING-".repeat(32);
    let encoded = Arc::new(gzip_encode(&plain, Compression::default()));
    assert!(encoded.len() >= 16);

    let encoded_srv = encoded.clone();
    let (addr, _) = h1_server_with(move |req| {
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
            // Cap each 206 subrange on /head-omit to also exercise prefix continuation.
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
                // RFC 9110 §15.3.7: omit Content-Encoding whenever If-Range is sent.
                "/head-omit" | "/probe-get-omit" => {
                    if !has_if_range {
                        builder = builder.header("content-encoding", "gzip");
                    }
                }
                // Explicit conflicting Content-Encoding on a later If-Range part must fail.
                "/explicit-mismatch" => {
                    if first > 0 {
                        builder = builder.header("content-encoding", "br");
                    }
                }
                // Without If-Range (Validator::None), omitting Content-Encoding must fail.
                "/no-if-range-omit" => {}
                other => panic!("unexpected path: {other}"),
            }
            Ok(builder
                .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                .unwrap())
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // Probe::Head establishes Content-Encoding: gzip; If-Range 206 parts + subranges omit it.
    let res = client
        .chunk_download(&format!("http://{addr}/head-omit"))
        .chunks(3)
        .download()
        .await
        .unwrap();
    assert_eq!(res.total_size, plain.len() as u64);
    assert_eq!(res.data.as_ref(), plain.as_slice());

    // Probe::Get part 0 (no If-Range) sends Content-Encoding: gzip; later If-Range parts omit it.
    let res = client
        .chunk_download(&format!("http://{addr}/probe-get-omit"))
        .probe(Probe::Get)
        .chunk_bytes((encoded.len() / 2).max(1) as u64)
        .download()
        .await
        .unwrap();
    assert_eq!(res.total_size, plain.len() as u64);
    assert_eq!(res.data.as_ref(), plain.as_slice());

    // Explicit conflicting Content-Encoding on an If-Range 206 part still errors.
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

    // Without If-Range (Validator::None), omitted Content-Encoding violates RFC 9110 §15.3.7.
    let err = client
        .chunk_download(&format!("http://{addr}/no-if-range-omit"))
        .chunks(2)
        .if_range(Validator::None)
        .download()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("content-encoding mismatch"),
        "expected content-encoding mismatch without If-Range, got: {err:?}"
    );
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn max_bytes_bounds_streaming_decompression_on_200_fallback_probe_and_replacement() {
    // 512 KiB of zeros compresses to < 1 KiB gzip: tests streaming bomb protection inside DecompressBody.
    let plain = vec![0u8; 512 * 1024];
    let bomb = Arc::new(gzip_encode(&plain, Compression::best()));
    assert!(
        bomb.len() < 2048,
        "expected compressed bomb < 2 KiB, got {} bytes",
        bomb.len()
    );

    let bomb_srv = bomb.clone();
    let (addr, _) = h1_server_with(move |req| {
        let bomb = bomb_srv.clone();
        async move {
            match (req.uri().path(), req.method().as_str()) {
                // Path 1: HEAD without Accept-Ranges -> fallback GET returns 200 gzip bomb.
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
                // Path 2: Probe::Get ignored Range -> 200 gzip bomb.
                ("/probe-200", "GET") => Ok(Response::builder()
                    .status(200)
                    .header("content-encoding", "gzip")
                    .header("content-length", bomb.len().to_string())
                    .body(Full::new(Bytes::copy_from_slice(&bomb)))
                    .unwrap()),
                // Path 3: HEAD advertises small ranged object, If-Range mismatches -> 200 gzip bomb.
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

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
}

#[tokio::test]
async fn probe_get_single_206_retries_mid_body_failure_with_and_without_validator() {
    let validated_attempts = Arc::new(AtomicUsize::new(0));
    let unvalidated_attempts = Arc::new(AtomicUsize::new(0));
    let saw_if_range_on_retry = Arc::new(AtomicBool::new(false));
    let payload: Arc<Vec<u8>> = Arc::new((0u8..128).collect());

    let val_srv = validated_attempts.clone();
    let unval_srv = unvalidated_attempts.clone();
    let if_range_srv = saw_if_range_on_retry.clone();
    let payload_srv = payload.clone();

    let addr = raw_streaming_server(move |req_bytes, mut stream| {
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
                    // Retry without validator falls back to plain full GET.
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn cached_client_enforces_max_bytes_without_eager_buffering_and_isolates_206_parts() {
    const RANGE_BODY: &[u8] = b"0123456789ABCDEF0123456789abcdef"; // 32 bytes
    let eagerly_read_body = Arc::new(AtomicUsize::new(0));
    let eager_srv = eagerly_read_body.clone();

    let addr = raw_streaming_server(move |req_bytes, mut stream| {
        let eager_srv = eager_srv.clone();
        async move {
            let req = String::from_utf8_lossy(&req_bytes);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("HEAD /big-cacheable ") {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n")
                    .await;
            } else if first_line.starts_with("GET /big-cacheable ") {
                // Advertise 1 MiB Content-Length with Cache-Control: max-age=60 and ETag,
                // then block without writing body; client must reject on headers before buffering.
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"big\"\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n")
                    .await;
                let mut sink = [0u8; 16];
                if tokio::time::timeout(Duration::from_millis(200), stream.read(&mut sink))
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .cache(HttpCache::new())
        .build()
        .unwrap();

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

    // Multi-part 206 download on a cached client must not serve part 0's cached slice to other parts.
    let res = client
        .chunk_download(&format!("http://{addr}/ranged-cacheable"))
        .chunks(4)
        .download()
        .await
        .unwrap();
    assert_eq!(res.data.as_ref(), RANGE_BODY);
}

#[tokio::test]
async fn probe_get_enforces_single_retry_cap_and_200_replacement_budget_accounting() {
    let probe_attempts = Arc::new(AtomicUsize::new(0));
    let replacement_attempts = Arc::new(AtomicUsize::new(0));
    let probe_srv = probe_attempts.clone();
    let repl_srv = replacement_attempts.clone();

    let addr = raw_streaming_server(move |req_bytes, mut stream| {
        let probe_srv = probe_srv.clone();
        let repl_srv = repl_srv.clone();
        async move {
            let req = String::from_utf8_lossy(&req_bytes);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("GET /probe-cap ") {
                let attempt = probe_srv.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    // Attempt 0: retryable 503.
                    let _ = stream
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                        .await;
                } else {
                    // Subsequent attempts: 206 whose body drops mid-stream.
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
                    // Spend the single retry token from the budget on a 503.
                    let _ = stream
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy")
                        .await;
                } else {
                    // Send a 200 replacement whose body truncates mid-stream.
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\nSHORT")
                        .await;
                }
            } else {
                panic!("unexpected request line: {first_line}");
            }
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // max_retries(2) => at most 1 initial + 2 retries = 3 total attempts across 503 + mid-body drops.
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
                    source.downcast_ref::<AioductError>(),
                    Some(AioductError::Io(_) | AioductError::Hyper(_))
                )
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        probe_attempts.load(Ordering::SeqCst),
        3,
        "Probe::Get must spend at most max_retries(2) retries across headers and body combined"
    );

    // Budget with 1 token: attempt 0 (503) spends it (0 left); attempt 1 receives a 200
    // replacement whose body fails mid-stream. Headers must NOT credit the budget, so no
    // attempt 2 is permitted.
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
}

#[tokio::test]
async fn fallback_get_rejects_unsolicited_206_partial_content() {
    let (addr, _) = h1_server_with(|req| async move {
        if req.method() == http::Method::HEAD {
            return Ok::<_, Infallible>(
                Response::builder()
                    .status(403)
                    .body(Full::new(Bytes::from("no head")))
                    .unwrap(),
            );
        }
        // Broken server returns 206 to a plain GET without Range.
        Ok(Response::builder()
            .status(206)
            .header("content-range", "bytes 0-3/16")
            .header("content-length", "4")
            .body(Full::new(Bytes::from_static(b"ABCD")))
            .unwrap())
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let err = client
        .chunk_download(&format!("http://{addr}/broken-206"))
        .download()
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(http::StatusCode::PARTIAL_CONTENT));
}

#[tokio::test]
async fn if_range_formats_obs_date_last_modified_as_imf_fixdate() {
    const BODY: &[u8] = b"0123456789abcdef";
    let saw_imf_fixdate = Arc::new(AtomicBool::new(false));
    let saw_srv = saw_imf_fixdate.clone();

    let (addr, _) = h1_server_with(move |req| {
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
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn redirects_cannot_combine_distinct_resources_with_the_same_etag() {
    let (addr, _) = h1_server_with(|req| async move {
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
    })
    .await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

#[tokio::test]
async fn get_probe_uses_the_first_logical_chunk_and_preserves_equal_boundaries() {
    let ranges = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = ranges.clone();
    let (addr, _) = h1_server_with(move |req| {
        let (start, end) = parse_range_header(req.headers()).unwrap();
        seen.lock().unwrap().push((start, end));
        async move {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header("etag", "\"same\"")
                    .header("content-range", format!("bytes {start}-{end}/8"))
                    .body(Full::new(Bytes::copy_from_slice(&b"abcdefgh"[start..=end])))
                    .unwrap(),
            )
        }
    })
    .await;
    let res = HttpEngineSend::<TokioRuntime, TcpConnector>::new()
        .chunk_download(&format!("http://{addr}/"))
        .probe(Probe::Get)
        .chunks(3)
        .concurrency(1)
        .download()
        .await
        .unwrap();
    assert_eq!(res.data, "abcdefgh");
    assert_eq!(*ranges.lock().unwrap(), [(0, 0), (1, 1), (2, 3), (4, 7)]);
}

#[tokio::test]
async fn prefix_continuation_does_not_refresh_the_part_retry_limit() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let (addr, _) = h1_server_with(move |req| {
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
    })
    .await;
    let mut buf = b"safe".to_vec();
    let err = HttpEngineSend::<TokioRuntime, TcpConnector>::new()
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
}

#[tokio::test]
async fn digest_challenge_obeys_the_download_retry_limit_and_budget() {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let (addr, _) = h1_server_with(move |req| {
        seen.fetch_add(1, Ordering::SeqCst);
        async move {
            if req.headers().contains_key("authorization") {
                return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))));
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
    })
    .await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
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
}

#[tokio::test]
async fn cancelling_status_or_body_backoff_refunds_an_unsent_download_retry() {
    let addr = raw_streaming_server(|req, mut stream| async move {
        let response: &[u8] = if req.starts_with(b"GET /status ") {
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\npart"
        };
        stream.write_all(response).await.unwrap();
    })
    .await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
            tokio::time::timeout(Duration::from_secs(5), async {
                while budget.available() > 0 {
                    tokio::select! {
                        result = &mut download => panic!("unexpected completion: {result:?}"),
                        _ = tokio::task::yield_now() => {}
                    }
                }
            })
            .await
            .unwrap();
        }
        assert_eq!(budget.available(), 1, "{path}");
        assert_eq!(buf, b"safe");
    }
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn max_bytes_checks_encoded_size_before_streaming_decompression() {
    let payload = gzip_encode(b"ok", Compression::default());
    let encoded_size = payload.len() as u64;
    let addr = raw_streaming_server(move |req, mut stream| {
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
                    response.extend_from_slice(format!("{:x}\r\n", bytes.len()).as_bytes());
                    response.extend_from_slice(bytes);
                    response.extend_from_slice(b"\r\n");
                }
                response.extend_from_slice(b"0\r\n\r\n");
            } else {
                response.extend_from_slice(&payload);
            }
            let _ = stream.write_all(&response).await;
        }
    })
    .await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}
