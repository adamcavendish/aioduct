use std::convert::Infallible;
use std::sync::Arc;
#[cfg(feature = "gzip")]
use std::sync::Mutex;
#[cfg(feature = "gzip")]
use std::sync::atomic::{AtomicU32, Ordering};

use aioduct::HttpEngineSend;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
use aioduct_test_server::h1::h1_server_with;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response};

fn sample_payload() -> Vec<u8> {
    b"AIODUCT-RANGE-PAYLOAD-".repeat(40)
}

fn parse_range(headers: &hyper::HeaderMap) -> Option<(usize, usize)> {
    let value = headers.get("range")?.to_str().ok()?;
    let spec = value.strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

#[cfg(feature = "gzip")]
fn gzip_encode(plain: &[u8]) -> Vec<u8> {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(plain).unwrap();
    encoder.finish().unwrap()
}

/// Origin serves a gzip-encoded representation and answers Range requests with
/// 206 slices of the encoded bytes while HEAD omits Content-Encoding.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_decodes_content_encoded_206_gzip() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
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
            let resp = match parse_range(req.headers()) {
                Some((first, last)) => Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
                None => Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap(),
            };
            Ok::<_, Infallible>(resp)
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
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
}

/// Origin returns Content-Encoding: gzip on both HEAD and 206 responses (S3/GCS pattern).
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_decodes_content_encoded_206_gzip_with_head_encoding() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));
    let range_requests = Arc::new(AtomicU32::new(0));
    let range_counter = range_requests.clone();

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
        let range_counter = range_counter.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", encoded.len().to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            let resp = match parse_range(req.headers()) {
                Some((first, last)) => {
                    range_counter.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {first}-{last}/{}", encoded.len()),
                        )
                        .header("content-length", (last - first + 1).to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                        .unwrap()
                }
                None => Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap(),
            };
            Ok::<_, Infallible>(resp)
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url = format!("http://{addr}/file");

    let result = client
        .chunk_download(&url)
        .chunks(3)
        .download()
        .await
        .unwrap();
    assert_eq!(range_requests.load(Ordering::SeqCst), 3);
    assert_eq!(result.total_size, plain.len() as u64);
    assert_eq!(result.data.as_ref(), plain.as_slice());
}

/// Origin serves a zstd-encoded representation and answers Range requests with
/// 206 slices of the encoded bytes.
#[cfg(feature = "zstd")]
#[tokio::test]
async fn chunk_download_decodes_content_encoded_206_zstd() {
    let plain = sample_payload();
    let encoded = Arc::new(zstd::encode_all(&plain[..], 1).unwrap());

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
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
            let resp = match parse_range(req.headers()) {
                Some((first, last)) => Response::builder()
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
                None => Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "zstd")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap(),
            };
            Ok::<_, Infallible>(resp)
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url = format!("http://{addr}/file");

    let result = client
        .chunk_download(&url)
        .chunks(2)
        .download()
        .await
        .unwrap();
    assert_eq!(result.total_size, plain.len() as u64);
    assert_eq!(result.data.as_ref(), plain.as_slice());
}

/// Dynamic content-negotiating origin (like nginx `gzip on`): omitting Accept-Encoding
/// on both HEAD and ranged GETs negotiates the identity representation consistently.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_negotiates_identity_on_dynamic_gzip_origin() {
    let plain = Arc::new(sample_payload());
    let encoded = Arc::new(gzip_encode(&plain));
    let observed_accept_encodings = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let observed = observed_accept_encodings.clone();

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let plain = plain.clone();
        let encoded = encoded.clone();
        let observed = observed.clone();
        async move {
            let ae = req
                .headers()
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            observed.lock().unwrap().push(ae.clone());

            let wants_gzip = ae.as_deref().is_some_and(|v| v.contains("gzip"));
            if req.method() == http::Method::HEAD {
                let mut builder = Response::builder()
                    .header("accept-ranges", "bytes")
                    .header("etag", "\"v1\"");
                if wants_gzip {
                    builder = builder
                        .header("content-encoding", "gzip")
                        .header("content-length", encoded.len().to_string());
                } else {
                    builder = builder.header("content-length", plain.len().to_string());
                }
                return Ok::<_, Infallible>(builder.body(Full::new(Bytes::new())).unwrap());
            }

            let (source, encoding): (&[u8], Option<&str>) = if wants_gzip {
                (&encoded, Some("gzip"))
            } else {
                (&plain, None)
            };

            let resp = match parse_range(req.headers()) {
                Some((first, last)) => {
                    let mut builder = Response::builder()
                        .status(206)
                        .header(
                            "content-range",
                            format!("bytes {first}-{last}/{}", source.len()),
                        )
                        .header("content-length", (last - first + 1).to_string())
                        .header("etag", "\"v1\"");
                    if let Some(enc) = encoding {
                        builder = builder.header("content-encoding", enc);
                    }
                    builder
                        .body(Full::new(Bytes::copy_from_slice(&source[first..=last])))
                        .unwrap()
                }
                None => {
                    let mut builder =
                        Response::builder().header("content-length", source.len().to_string());
                    if let Some(enc) = encoding {
                        builder = builder.header("content-encoding", enc);
                    }
                    builder
                        .body(Full::new(Bytes::copy_from_slice(source)))
                        .unwrap()
                }
            };
            Ok::<_, Infallible>(resp)
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url = format!("http://{addr}/file");

    let result = client
        .chunk_download(&url)
        .chunks(4)
        .download()
        .await
        .unwrap();
    assert_eq!(result.total_size, sample_payload().len() as u64);
    assert_eq!(result.data.as_ref(), sample_payload().as_slice());

    let seen = observed_accept_encodings.lock().unwrap();
    assert_eq!(seen.len(), 5, "expected 1 HEAD + 4 ranged GET requests");
    assert!(
        seen.iter().all(Option::is_none),
        "HEAD and ranged GETs must omit automatic Accept-Encoding, got: {seen:?}"
    );
}

/// Per-download `no_decompression()` returns raw encoded bytes on both ranged and
/// fallback-GET paths without affecting other requests on the same client.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_per_download_no_decompression_returns_raw_bytes() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
        async move {
            let ranged_endpoint = req.uri().path() == "/ranged";
            if req.method() == http::Method::HEAD {
                let mut builder = Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip");
                if ranged_endpoint {
                    builder = builder
                        .header("accept-ranges", "bytes")
                        .header("etag", "\"v1\"");
                }
                return Ok::<_, Infallible>(builder.body(Full::new(Bytes::new())).unwrap());
            }
            let resp = match parse_range(req.headers()) {
                Some((first, last)) if ranged_endpoint => Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
                _ => Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap(),
            };
            Ok::<_, Infallible>(resp)
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let expected_raw = gzip_encode(&plain);

    // Ranged path with per-download no_decompression: returns raw gzip bytes.
    let raw_ranged = client
        .chunk_download(&format!("http://{addr}/ranged"))
        .chunks(2)
        .no_decompression()
        .download()
        .await
        .unwrap();
    assert_eq!(raw_ranged.total_size, expected_raw.len() as u64);
    assert_eq!(raw_ranged.data.as_ref(), expected_raw.as_slice());

    // Fallback single-GET path with per-download no_decompression: returns raw gzip bytes.
    let raw_fallback = client
        .chunk_download(&format!("http://{addr}/fallback"))
        .no_decompression()
        .download()
        .await
        .unwrap();
    assert_eq!(raw_fallback.total_size, expected_raw.len() as u64);
    assert_eq!(raw_fallback.data.as_ref(), expected_raw.as_slice());

    // Same client without per-download opt-out still decodes plain GET and chunk_download.
    let decoded = client
        .chunk_download(&format!("http://{addr}/ranged"))
        .chunks(2)
        .download()
        .await
        .unwrap();
    assert_eq!(decoded.total_size, plain.len() as u64);
    assert_eq!(decoded.data.as_ref(), plain.as_slice());
}

/// Client-wide `no_decompression()` skips post-reassembly decoding in `chunk_download`.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_client_no_decompression_returns_raw_bytes() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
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
            let (first, last) = parse_range(req.headers()).unwrap();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .no_decompression()
        .build()
        .unwrap();

    let result = client
        .chunk_download(&format!("http://{addr}/file"))
        .chunks(2)
        .download()
        .await
        .unwrap();
    let expected_raw = gzip_encode(&plain);
    assert_eq!(result.total_size, expected_raw.len() as u64);
    assert_eq!(result.data.as_ref(), expected_raw.as_slice());
}

/// `max_decoded_size` applies to post-reassembly decompression in `chunk_download`.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_enforces_max_decoded_size() {
    let plain = sample_payload(); // 800 bytes
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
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
            let (first, last) = parse_range(req.headers()).unwrap();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .max_decoded_size(Some(100))
        .build()
        .unwrap();

    let err = client
        .chunk_download(&format!("http://{addr}/file"))
        .chunks(2)
        .download()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds max size"),
        "expected max decoded size error, got: {err}"
    );
}

/// Conflicting Content-Encoding across 206 chunks fails cleanly rather than corrupting data.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_rejects_mismatched_chunk_content_encoding() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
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
            let (first, last) = parse_range(req.headers()).unwrap();
            let mut builder = Response::builder()
                .status(206)
                .header(
                    "content-range",
                    format!("bytes {first}-{last}/{}", encoded.len()),
                )
                .header("content-length", (last - first + 1).to_string())
                .header("etag", "\"v1\"");
            if first == 0 {
                builder = builder.header("content-encoding", "gzip");
            }
            Ok::<_, Infallible>(
                builder
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let err = client
        .chunk_download(&format!("http://{addr}/file"))
        .chunks(2)
        .download()
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("content-encoding mismatch"),
        "expected mismatch error, got: {err}"
    );
}

/// Manual Range requests omit automatic Accept-Encoding, preserve raw 206 fragments
/// and headers when the origin still serves Content-Encoding, and still decode 200 OK
/// if the origin ignores Range.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn manual_range_request_omits_accept_encoding_and_preserves_206_fragment() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));
    let seen_accept_encoding = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen = seen_accept_encoding.clone();

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
        let seen = seen.clone();
        async move {
            seen.lock().unwrap().push(
                req.headers()
                    .get("accept-encoding")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
            );
            if req.uri().path() == "/ignore-range" {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .status(200)
                        .header("content-encoding", "gzip")
                        .header("content-length", encoded.len().to_string())
                        .body(Full::new(Bytes::copy_from_slice(&encoded)))
                        .unwrap(),
                );
            }
            let (first, last) = parse_range(req.headers()).unwrap();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let expected_encoded = gzip_encode(&plain);
    let mid = expected_encoded.len() / 2;

    // 1. 206 Partial Content: raw slice returned untouched and headers preserved.
    let resp = client
        .get(&format!("http://{addr}/partial"))
        .unwrap()
        .header(
            http::header::RANGE,
            format!("bytes=0-{}", mid - 1).parse().unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(mid.to_string().as_str())
    );
    let frag = resp.bytes().await.unwrap();
    assert_eq!(frag.as_ref(), &expected_encoded[..mid]);

    // 2. Origin ignores Range and answers 200 OK with full gzip body: decoded normally.
    let full_resp = client
        .get(&format!("http://{addr}/ignore-range"))
        .unwrap()
        .header(
            http::header::RANGE,
            http::HeaderValue::from_static("bytes=0-10"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(full_resp.status(), http::StatusCode::OK);
    let decoded = full_resp.bytes().await.unwrap();
    assert_eq!(decoded.as_ref(), plain.as_slice());

    let captured = seen_accept_encoding.lock().unwrap();
    assert!(
        captured.iter().all(Option::is_none),
        "manual Range requests must not auto-inject Accept-Encoding, got: {captured:?}"
    );
}

/// RFC 9110 §9.3.2: HEAD responses preserve Content-Encoding and Content-Length metadata.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn head_response_preserves_content_encoding_and_content_length() {
    let encoded_len = gzip_encode(&sample_payload()).len();

    let (addr, _counter) = h1_server_with(move |_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .header("content-encoding", "gzip")
                .header("content-length", encoded_len.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .head(&format!("http://{addr}/file"))
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(encoded_len.to_string().as_str())
    );
    assert!(resp.bytes().await.unwrap().is_empty());
}

/// RFC 9110 §8.4.1.3: `x-gzip` on HEAD and `gzip` on 206 chunks are equivalent.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_treats_x_gzip_and_gzip_as_equivalent() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", encoded.len().to_string())
                        .header("content-encoding", "x-gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            let (first, last) = parse_range(req.headers()).unwrap();
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {first}-{last}/{}", encoded.len()),
                    )
                    .header("content-length", (last - first + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[first..=last])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/file"))
        .chunks(2)
        .download()
        .await
        .unwrap();
    assert_eq!(result.total_size, plain.len() as u64);
    assert_eq!(result.data.as_ref(), plain.as_slice());
}

/// When HEAD is rejected (403), the fallback GET follows both default
/// decompression and per-download `no_decompression()`.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_head_403_fallback_respects_decompression_settings() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));
    let encoded_server = encoded.clone();

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded_server.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .status(403)
                        .body(Full::new(Bytes::from("head forbidden")))
                        .unwrap(),
                );
            }
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", encoded.len().to_string())
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::copy_from_slice(&encoded)))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url = format!("http://{addr}/file");

    let decoded = client.chunk_download(&url).download().await.unwrap();
    assert_eq!(decoded.total_size, plain.len() as u64);
    assert_eq!(decoded.data.as_ref(), plain.as_slice());

    let raw = client
        .chunk_download(&url)
        .no_decompression()
        .download()
        .await
        .unwrap();
    assert_eq!(raw.total_size, encoded.len() as u64);
    assert_eq!(raw.data.as_ref(), encoded.as_slice());
}

/// Content-encoded 206 chunks with mismatched Content-Range are rejected before
/// reassembly or decompression.
#[cfg(feature = "gzip")]
#[tokio::test]
async fn chunk_download_content_encoded_rejects_mismatched_content_range() {
    let plain = sample_payload();
    let encoded = Arc::new(gzip_encode(&plain));
    let encoded_server = encoded.clone();

    let (addr, _counter) = h1_server_with(move |req: Request<hyper::body::Incoming>| {
        let encoded = encoded_server.clone();
        async move {
            if req.method() == http::Method::HEAD {
                return Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", encoded.len().to_string())
                        .header("content-encoding", "gzip")
                        .header("etag", "\"v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            let mid = encoded.len() / 2 - 1;
            Ok::<_, Infallible>(
                Response::builder()
                    .status(206)
                    .header("content-range", format!("bytes 0-{mid}/{}", encoded.len()))
                    .header("content-length", (mid + 1).to_string())
                    .header("content-encoding", "gzip")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::copy_from_slice(&encoded[..=mid])))
                    .unwrap(),
            )
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url = format!("http://{addr}/file");
    let err = client
        .chunk_download(&url)
        .chunks(2)
        .download()
        .await
        .unwrap_err();
    assert_eq!(err.url().map(|u| u.to_string()), Some(url));
    assert!(
        err.to_string().contains("Content-Range mismatch"),
        "expected Content-Range mismatch error, got: {err}"
    );
}
