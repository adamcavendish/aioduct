use aioduct_test_server::raw::raw_server;

use super::*;

#[test]
fn test_compio_chunk_download_with_ranges() {
    let addr = start_server_with_tokio(|req| async move {
        let data = b"abcdefghijklmnopqrstuvwxyz";
        match req.method() {
            &http::Method::HEAD => Ok::<_, Infallible>(
                Response::builder()
                    .header("accept-ranges", "bytes")
                    .header("content-length", data.len().to_string())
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
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            );
        }
        Ok(Response::builder()
            .status(206)
            .header("content-range", format!("bytes 0-3/{}", DATA.len()))
            .header("content-length", "4")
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
                    return b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
                        .to_vec();
                }
                let span = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                    .and_then(|l| l.split_once("bytes="))
                    .map(|(_, s)| s.trim())
                    .unwrap();
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nAA\r\n0\r\n\r\n"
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
