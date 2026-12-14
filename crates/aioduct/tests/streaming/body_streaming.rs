#![cfg(feature = "tokio")]

use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;

use aioduct::HttpEngineSend;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

use aioduct_test_server::h1::h1_server_with;
use aioduct_test_server::raw::raw_server;

#[cfg(feature = "json")]
#[tokio::test]
async fn test_json_request_and_response() {
    use http_body_util::BodyExt;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Payload {
        name: String,
        value: u32,
    }

    let (addr, _counter) = h1_server_with(|req| async move {
        let content_type = req
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap_or("missing").to_owned())
            .unwrap_or_else(|| "missing".to_owned());

        let body = req.into_body().collect().await.unwrap().to_bytes();
        let payload: Payload = serde_json::from_slice(&body).unwrap();

        let resp_body = serde_json::to_string(&Payload {
            name: payload.name.to_uppercase(),
            value: payload.value + 1,
        })
        .unwrap();

        Ok::<_, Infallible>(
            Response::builder()
                .header("content-type", content_type)
                .body(Full::new(Bytes::from(resp_body)))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let input = Payload {
        name: "test".into(),
        value: 42,
    };

    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .json(&input)
        .unwrap()
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        resp.headers().get("content-type").unwrap(),
        "application/json"
    );
    let output: Payload = resp.json().await.unwrap();
    assert_eq!(
        output,
        Payload {
            name: "TEST".into(),
            value: 43
        }
    );
}
#[tokio::test]
async fn test_form_data() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h1_server_with(|req| async move {
        let ct = req
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .unwrap_or_default();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body).to_string();
        let resp_body = format!("ct={ct}\nbody={body_str}");
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(resp_body))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .form(&[("username", "admin"), ("password", "s3cr&t=val")])
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert!(
        body.contains("ct=application/x-www-form-urlencoded"),
        "expected form content-type, got: {body}"
    );
    assert!(
        body.contains("username=admin"),
        "expected username param, got: {body}"
    );
    assert!(
        body.contains("password=s3cr%26t%3Dval"),
        "expected encoded password, got: {body}"
    );
}
#[tokio::test]
async fn test_sse_stream() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        let sse_body =
            "event: greeting\ndata: hello\n\ndata: world\n\nevent: done\ndata: bye\nid: 3\n\n";
        Ok::<_, Infallible>(
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Full::new(Bytes::from(sse_body)))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut sse = resp.into_sse_stream();
    let mut events = Vec::new();
    while let Some(event) = sse.next().await {
        events.push(event.unwrap());
    }

    assert_eq!(events.len(), 3);
    match &events[0] {
        aioduct::SseEvent::Message(m) => {
            assert_eq!(m.event, "greeting");
            assert_eq!(m.data, "hello");
        }
        other => panic!("expected message, got {other:?}"),
    }
    match &events[1] {
        aioduct::SseEvent::Message(m) => {
            assert_eq!(m.event, "message");
            assert_eq!(m.data, "world");
        }
        other => panic!("expected message, got {other:?}"),
    }
    match &events[2] {
        aioduct::SseEvent::Message(m) => {
            assert_eq!(m.event, "done");
            assert_eq!(m.data, "bye");
            assert_eq!(&*m.last_event_id, "3");
        }
        other => panic!("expected message, got {other:?}"),
    }
}
#[tokio::test]
async fn test_sse_multiline_data() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        let sse_body = "data: line1\ndata: line2\ndata: line3\n\n";
        Ok::<_, Infallible>(
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Full::new(Bytes::from(sse_body)))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut sse = resp.into_sse_stream();
    let event = sse.next().await.unwrap().unwrap();
    match event {
        aioduct::SseEvent::Message(m) => {
            assert_eq!(m.data, "line1\nline2\nline3");
        }
        other => panic!("expected message, got {other:?}"),
    }
    assert!(sse.next().await.is_none());
}
#[tokio::test]
async fn test_sse_comments_and_retry() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        let sse_body = ": this is a comment\nretry: 5000\ndata: after comment\n\n";
        Ok::<_, Infallible>(
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Full::new(Bytes::from(sse_body)))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut sse = resp.into_sse_stream();
    let event = sse.next().await.unwrap().unwrap();
    match event {
        aioduct::SseEvent::Message(m) => {
            assert_eq!(m.data, "after comment");
        }
        other => panic!("expected message, got {other:?}"),
    }
    assert!(sse.next().await.is_none());
}
#[tokio::test]
async fn test_multipart_text_fields() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h1_server_with(|req| async move {
        let ct = req
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .unwrap_or_default();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body).to_string();
        let resp_body = format!("ct={ct}\nbody={body_str}");
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(resp_body))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let form = aioduct::Multipart::new()
        .text("field1", "value1")
        .text("field2", "value2");

    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .multipart(form)
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert!(
        body.contains("multipart/form-data; boundary="),
        "expected multipart content-type, got: {body}"
    );
    assert!(
        body.contains("name=\"field1\""),
        "expected field1, got: {body}"
    );
    assert!(body.contains("value1"), "expected value1, got: {body}");
    assert!(
        body.contains("name=\"field2\""),
        "expected field2, got: {body}"
    );
    assert!(body.contains("value2"), "expected value2, got: {body}");
}
#[tokio::test]
async fn test_multipart_file_upload() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h1_server_with(|req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body).to_string();
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body_str))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let form = aioduct::Multipart::new()
        .text("description", "test upload")
        .file("file", "hello.txt", "text/plain", "file contents here");

    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .multipart(form)
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert!(
        body.contains("filename=\"hello.txt\""),
        "expected filename, got: {body}"
    );
    assert!(
        body.contains("Content-Type: text/plain"),
        "expected file content-type, got: {body}"
    );
    assert!(
        body.contains("file contents here"),
        "expected file data, got: {body}"
    );
    assert!(
        body.contains("name=\"description\""),
        "expected description field, got: {body}"
    );
}
#[tokio::test]
async fn test_bytes_stream() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("chunk1chunk2chunk3"))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut stream = resp.into_bytes_stream();
    let mut collected = Vec::new();
    while let Some(chunk) = stream.next().await {
        collected.extend_from_slice(&chunk.unwrap());
    }

    assert_eq!(String::from_utf8(collected).unwrap(), "chunk1chunk2chunk3");
}
#[tokio::test]
async fn test_bytes_stream_empty() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut stream = resp.into_bytes_stream();
    assert!(stream.next().await.is_none());
}
#[tokio::test]
async fn test_streaming_body_upload() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h1_server_with(|req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok::<_, Infallible>(Response::new(Full::new(body)))
    })
    .await;

    let chunks: Vec<Result<hyper::body::Frame<Bytes>, aioduct::AioductError>> = vec![
        Ok(hyper::body::Frame::data(Bytes::from("hello "))),
        Ok(hyper::body::Frame::data(Bytes::from("streaming "))),
        Ok(hyper::body::Frame::data(Bytes::from("world"))),
    ];

    let stream = futures_util::stream::iter(chunks);
    let stream_body: aioduct::body::RequestBodySend =
        http_body_util::StreamBody::new(stream).boxed_unsync();

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body_stream(stream_body)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), http::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert_eq!(body, "hello streaming world");
}
#[tokio::test]
async fn test_streaming_body_from_request_body() {
    use http_body_util::BodyExt;

    let (addr, _counter) = h1_server_with(|req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Ok::<_, Infallible>(Response::new(Full::new(body)))
    })
    .await;

    let data = "buffered body content";
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body(data)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.text().await.unwrap(), "buffered body content");
}
#[tokio::test]
async fn test_chunk_download() {
    let data = "abcdefghijklmnopqrstuvwxyz0123456789";

    let (addr, _counter) = h1_server_with(move |req| async move {
        let total = data.len();
        if req.method() == http::Method::HEAD {
            return Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", total.to_string())
                    .header("accept-ranges", "bytes")
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            );
        }

        if let Some(range) = req.headers().get("range") {
            let range_str = range.to_str().unwrap();
            let range_str = range_str.trim_start_matches("bytes=");
            let parts: Vec<&str> = range_str.split('-').collect();
            let start: usize = parts[0].parse().unwrap();
            let end: usize = parts[1].parse().unwrap();
            let slice = &data[start..=end];
            return Ok(Response::builder()
                .status(206)
                .header("content-range", format!("bytes {start}-{end}/{total}"))
                .header("etag", "\"v1\"")
                .body(Full::new(Bytes::from(slice.to_owned())))
                .unwrap());
        }

        Ok(Response::new(Full::new(Bytes::from(data))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/"))
        .chunks(4)
        .download()
        .await
        .unwrap();

    assert_eq!(result.total_size, 36);
    assert_eq!(
        String::from_utf8(result.data.to_vec()).unwrap(),
        "abcdefghijklmnopqrstuvwxyz0123456789"
    );
}
#[tokio::test]
async fn test_chunk_download_fallback_no_range() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("no range support"))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/"))
        .chunks(4)
        .download()
        .await
        .unwrap();

    assert_eq!(
        String::from_utf8(result.data.to_vec()).unwrap(),
        "no range support"
    );
}
#[tokio::test]
async fn test_large_body() {
    let data = "x".repeat(100_000);
    let data_clone = data.clone();

    let (addr, _counter) = h1_server_with(move |_req| {
        let data = data_clone.clone();
        async move { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(data)))) }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert_eq!(body.len(), 100_000);
}
#[tokio::test]
async fn test_empty_body_response() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let body = resp.text().await.unwrap();
    assert_eq!(body, "");
}
#[tokio::test]
async fn test_chunk_download_head_rejected_falls_back_to_get() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .status(404)
                    .body(Full::new(Bytes::from("not found")))
                    .unwrap(),
            )
        } else {
            Ok(Response::new(Full::new(Bytes::from("full body data"))))
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/file"))
        .download()
        .await
        .unwrap();
    assert_eq!(result.total_size, 14);
    assert_eq!(result.data, Bytes::from("full body data"));
}
#[tokio::test]
async fn test_chunk_download_head_403_405_501_falls_back_to_get() {
    for head_status in [403u16, 405, 501] {
        let (addr, _counter) = h1_server_with(move |req| async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(head_status)
                        .body(Full::new(Bytes::from("head rejected")))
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
        assert_eq!(control.as_ref(), b"video");

        let result = client
            .chunk_download(&url)
            .chunks(2)
            .download()
            .await
            .unwrap();
        assert_eq!(result.total_size, 5, "HEAD {head_status} fallback size");
        assert_eq!(
            result.data.as_ref(),
            b"video",
            "HEAD {head_status} fallback body"
        );
    }
}
#[tokio::test]
async fn test_chunk_download_fallback_get_non_2xx_returns_status_error() {
    // 1. Both HEAD and GET return 404.
    let (addr_404, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(
            Response::builder()
                .status(404)
                .body(Full::new(Bytes::from("not found")))
                .unwrap(),
        )
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let url_404 = format!("http://{addr_404}/missing");
    let err = client
        .chunk_download(&url_404)
        .download()
        .await
        .unwrap_err();
    assert!(err.is_status(), "expected status error, got: {err:?}");
    assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
    assert_eq!(err.url().map(|u| u.to_string()), Some(url_404));

    // 2. HEAD succeeds without Accept-Ranges, then fallback GET returns 500.
    let (addr_500, _counter) = h1_server_with(|req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", "10")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("server error")))
                .unwrap())
        }
    })
    .await;

    let url_500 = format!("http://{addr_500}/broken");
    let err = client
        .chunk_download(&url_500)
        .download()
        .await
        .unwrap_err();
    assert!(err.is_status(), "expected status error, got: {err:?}");
    assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
    assert_eq!(err.url().map(|u| u.to_string()), Some(url_500));
}
#[tokio::test]
async fn test_chunk_download_head_transport_error_does_not_fall_back_to_get() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Invalid URL fails immediately.
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let err = client
        .chunk_download("not a valid url")
        .download()
        .await
        .unwrap_err();
    assert!(!err.is_status(), "invalid URL should not be a status error");

    // 2. Transport error on HEAD (peer closes connection without a response)
    //    must propagate directly without issuing a fallback GET.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_server = accepted.clone();

    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepted_server.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let err = client
        .chunk_download(&format!("http://{addr}/file"))
        .download()
        .await
        .unwrap_err();
    assert!(
        !err.is_status(),
        "HEAD transport error must propagate directly, got: {err:?}"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "HEAD transport failure must not trigger a fallback GET"
    );
    server.abort();
}
#[tokio::test]
async fn test_chunk_download_redirect_disabled_3xx_behavior() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.uri().path() == "/head-302-get-200" {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(302)
                        .header("location", "/target")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            } else {
                Ok(Response::new(Full::new(Bytes::from("direct body"))))
            }
        } else {
            Ok(Response::builder()
                .status(302)
                .header("location", "/target")
                .body(Full::new(Bytes::from("redirect body")))
                .unwrap())
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .redirect_policy(aioduct::RedirectPolicy::none())
        .build()
        .unwrap();

    // HEAD 302 falls back to GET; GET 200 succeeds.
    let ok = client
        .chunk_download(&format!("http://{addr}/head-302-get-200"))
        .download()
        .await
        .unwrap();
    assert_eq!(ok.total_size, 11);
    assert_eq!(ok.data.as_ref(), b"direct body");

    // HEAD 302 falls back to GET; GET 302 returns Status(302) with URL context.
    let url_302 = format!("http://{addr}/both-302");
    let err = client
        .chunk_download(&url_302)
        .download()
        .await
        .unwrap_err();
    assert!(err.is_status(), "expected status error, got: {err:?}");
    assert_eq!(err.status(), Some(http::StatusCode::FOUND));
    assert_eq!(err.url().map(|u| u.to_string()), Some(url_302));
}
#[tokio::test]
async fn test_chunk_download_fallback_to_get() {
    let (addr, _counter) = h1_server_with(|req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .header("content-length", "100")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::new(Full::new(Bytes::from("fallback data"))))
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/file"))
        .download()
        .await
        .unwrap();
    assert_eq!(result.data, Bytes::from("fallback data"));
}
#[tokio::test]
async fn test_chunk_download_debug() {
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let dl = client.chunk_download("http://example.com/file.bin");
    let dbg = format!("{dl:?}");
    assert!(dbg.contains("ChunkDownloadSend"));
    assert!(dbg.contains("example.com"));
}
#[tokio::test]
async fn test_chunk_download_with_custom_chunks() {
    let data = "x".repeat(10000);
    let data_clone = data.clone();

    let (addr, _counter) = h1_server_with(move |req| {
        let data = data_clone.clone();
        async move {
            if req.method() == http::Method::HEAD {
                Ok::<_, Infallible>(
                    Response::builder()
                        .header("accept-ranges", "bytes")
                        .header("content-length", data.len().to_string())
                        .header("etag", "\"custom-v1\"")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            } else if let Some(range) = req.headers().get("range") {
                let range_str = range.to_str().unwrap();
                let range_str = range_str.strip_prefix("bytes=").unwrap();
                let parts: Vec<&str> = range_str.split('-').collect();
                let start: usize = parts[0].parse().unwrap();
                let end: usize = parts[1].parse().unwrap();
                let chunk = &data.as_bytes()[start..=end];
                Ok(Response::builder()
                    .status(206)
                    .header(
                        "content-range",
                        format!("bytes {start}-{end}/{}", data.len()),
                    )
                    .header("etag", "\"custom-v1\"")
                    .body(Full::new(Bytes::copy_from_slice(chunk)))
                    .unwrap())
            } else {
                Ok(Response::new(Full::new(Bytes::from(data.clone()))))
            }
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

    assert_eq!(result.total_size, 10000);
    assert_eq!(result.data.len(), 10000);
    assert_eq!(result.data, Bytes::from(data));
}
#[tokio::test]
async fn test_chunk_download_range_request_fails() {
    let (addr, _counter) = h1_server_with(move |req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .header("accept-ranges", "bytes")
                    .header("content-length", "100")
                    .header("etag", "\"fail-v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            Ok(Response::builder()
                .status(500)
                .body(Full::new(Bytes::from("server error")))
                .unwrap())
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

    assert_eq!(err.status(), Some(http::StatusCode::INTERNAL_SERVER_ERROR));
}

// RFC 9110 §§13.1.5, 14.2: if a server returns 200 OK to a Range request
// (ignoring Range or after an If-Range mismatch), consume that single complete
// representation cleanly instead of duplicating or corrupting data.
#[tokio::test]
async fn test_chunk_download_consumes_200_to_range_request_once() {
    let data = "abcdefghijklmnop";
    let (addr, _counter) = h1_server_with(move |req| async move {
        if req.method() == http::Method::HEAD {
            Ok::<_, Infallible>(
                Response::builder()
                    .header("accept-ranges", "bytes")
                    .header("content-length", data.len().to_string())
                    .header("etag", "\"v1\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
        } else {
            // Return 200 with full body, ignoring the Range header
            Ok(Response::new(Full::new(Bytes::from(data))))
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

    assert_eq!(result.total_size, data.len() as u64);
    assert_eq!(result.data, Bytes::from(data));
}

//= references/rfc/rfc9110.txt#section-15.3.7
//# A client MUST inspect a 206 response's Content-Type and Content-Range
//# field(s) to determine what parts are enclosed and whether additional
//# requests are needed.
#[tokio::test]
async fn test_chunk_download_rejects_mismatched_content_range() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    let (addr, _counter) = h1_server_with(|req| async move {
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
}

//= references/rfc/rfc9110.txt#section-15.3.7
//# A client MUST inspect a 206 response's Content-Type and Content-Range
//# field(s) to determine what parts are enclosed and whether additional
//# requests are needed.
//
//= references/rfc/rfc9110.txt#section-15.3.7.2
//# A
//# client that cannot process a "multipart/byteranges" response MUST NOT
//# generate a request that asks for multiple ranges.
#[tokio::test]
async fn test_chunk_download_rejects_missing_wrong_total_and_multipart_206() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    let (addr, _counter) = h1_server_with(|req| async move {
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
        let range = req
            .headers()
            .get("range")
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("bytes=")
            .unwrap();
        let (start, end) = range.split_once('-').unwrap();
        let start: usize = start.parse().unwrap();
        let end: usize = end.parse().unwrap();
        let slice = &DATA[start..=end];

        match req.uri().path() {
            "/missing-cr" => Ok(Response::builder()
                .status(206)
                .header("etag", "\"v1\"")
                .body(Full::new(Bytes::copy_from_slice(slice)))
                .unwrap()),
            "/wrong-total" => Ok(Response::builder()
                .status(206)
                .header("content-range", format!("bytes {start}-{end}/99"))
                .header("etag", "\"v1\"")
                .body(Full::new(Bytes::copy_from_slice(slice)))
                .unwrap()),
            "/multipart" => Ok(Response::builder()
                .status(206)
                .header("content-type", "multipart/byteranges; boundary=SEP")
                .header("etag", "\"v1\"")
                .body(Full::new(Bytes::copy_from_slice(slice)))
                .unwrap()),
            "/multipart-with-cr" => Ok(Response::builder()
                .status(206)
                .header("content-type", "multipart/byteranges; boundary=SEP")
                .header(
                    "content-range",
                    format!("bytes {start}-{end}/{}", DATA.len()),
                )
                .header("etag", "\"v1\"")
                .body(Full::new(Bytes::copy_from_slice(slice)))
                .unwrap()),
            _ => unreachable!(),
        }
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    for (path, expected_msg) in [
        ("/missing-cr", "missing required Content-Range"),
        ("/wrong-total", "Content-Range total mismatch"),
        ("/multipart", "multipart/byteranges"),
        ("/multipart-with-cr", "multipart/byteranges"),
    ] {
        let url = format!("http://{addr}{path}");
        let err = client
            .chunk_download(&url)
            .chunks(3)
            .download()
            .await
            .unwrap_err();
        assert_eq!(err.url().map(|u| u.to_string()), Some(url));
        assert!(
            err.to_string().contains(expected_msg),
            "path {path}: expected `{expected_msg}`, got: {err}"
        );
    }
}

#[tokio::test]
async fn test_chunk_download_accepts_unknown_complete_length_content_range() {
    const DATA: &[u8] = b"AAAABBBBCCCC";
    let (addr, _counter) = h1_server_with(|req| async move {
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
        let range = req
            .headers()
            .get("range")
            .unwrap()
            .to_str()
            .unwrap()
            .strip_prefix("bytes=")
            .unwrap();
        let (start, end) = range.split_once('-').unwrap();
        let start: usize = start.parse().unwrap();
        let end: usize = end.parse().unwrap();
        Ok(Response::builder()
            .status(206)
            .header("content-range", format!("bytes {start}-{end}/*"))
            .header("etag", "\"v1\"")
            .body(Full::new(Bytes::copy_from_slice(&DATA[start..=end])))
            .unwrap())
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let result = client
        .chunk_download(&format!("http://{addr}/wildcard-total"))
        .chunks(3)
        .download()
        .await
        .unwrap();
    assert_eq!(result.total_size, DATA.len() as u64);
    assert_eq!(result.data.as_ref(), DATA);
}

#[tokio::test]
async fn test_chunk_download_rejects_chunk_body_length_mismatch_without_content_length() {
    async fn start_chunked_206_server(part_payload: &'static [u8]) -> std::net::SocketAddr {
        raw_server(move |req_bytes| async move {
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
            let mut resp = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {span}/12\r\nETag: \"v1\"\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                part_payload.len()
            )
            .into_bytes();
            resp.extend_from_slice(part_payload);
            resp.extend_from_slice(b"\r\n0\r\n\r\n");
            resp
        })
        .await
    }

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();

    // Short chunked body (2 bytes instead of 4, no Content-Length)
    let short_addr = start_chunked_206_server(b"AA").await;
    let short_url = format!("http://{short_addr}/short");
    let err = client
        .chunk_download(&short_url)
        .chunks(3)
        .download()
        .await
        .unwrap_err();
    assert_eq!(err.url().map(|u| u.to_string()), Some(short_url));
    assert!(
        err.to_string().contains("chunk body length mismatch"),
        "expected short body mismatch error, got: {err}"
    );

    // Oversized chunked body (6 bytes instead of 4, no Content-Length)
    let over_addr = start_chunked_206_server(b"AAAAAA").await;
    let over_url = format!("http://{over_addr}/oversized");
    let err = client
        .chunk_download(&over_url)
        .chunks(3)
        .download()
        .await
        .unwrap_err();
    assert_eq!(err.url().map(|u| u.to_string()), Some(over_url));
    assert!(
        err.to_string().contains("chunk body length mismatch"),
        "expected oversized body mismatch error, got: {err}"
    );
}

// Upload echo: small body (curl test_07_01).
#[tokio::test]
async fn upload_echo_small() {
    let (addr, _) = aioduct_test_server::h1::h1_echo_server().await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let data = "0123456789";
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body(data)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains(data),
        "echo server should return the uploaded data, got: {body}"
    );
}

// Upload echo: large body (100KB).
#[tokio::test]
async fn upload_echo_large() {
    let (addr, _) = aioduct_test_server::h1::h1_echo_server().await;
    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let data = "x".repeat(100 * 1024);
    let resp = client
        .post(&format!("http://{addr}/"))
        .unwrap()
        .body(data.clone())
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains(&data),
        "echo server should return the full 100KB upload"
    );
}

// ── Trailers via the byte stream ────────────────────────────────────────────

/// A chunked response with trailers exposes them through
/// `BodyStreamSend::trailers()` after the stream is drained.
#[tokio::test]
async fn bytes_stream_exposes_trailers() {
    use aioduct_test_server::raw::raw_streaming_server;
    use tokio::io::AsyncWriteExt;

    let addr = raw_streaming_server(move |_req, mut stream| async move {
        let headers =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-checksum\r\n\r\n";
        stream.write_all(headers.as_bytes()).await.unwrap();
        // One data chunk.
        stream.write_all(b"5\r\nhello\r\n").await.unwrap();
        // Last-chunk marker, then a trailer field, then the terminating CRLF.
        stream.write_all(b"0\r\n").await.unwrap();
        stream.write_all(b"x-checksum: abc123\r\n").await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();

    let mut stream = resp.into_bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(body, b"hello");

    let trailers = stream.trailers().expect("trailers should be captured");
    assert_eq!(trailers.get("x-checksum").unwrap(), "abc123");
}

/// A response without trailers leaves `trailers()` as `None`.
#[tokio::test]
async fn bytes_stream_without_trailers_is_none() {
    let (addr, _counter) = h1_server_with(|_req| async move {
        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("body"))))
    })
    .await;

    let client = HttpEngineSend::<TokioRuntime, TcpConnector>::new();
    let resp = client
        .get(&format!("http://{addr}/"))
        .unwrap()
        .send()
        .await
        .unwrap();
    let mut stream = resp.into_bytes_stream();
    while stream.next().await.is_some() {}
    assert!(stream.trailers().is_none());
}
