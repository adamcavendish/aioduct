use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http_body::Body as _;
use http_body_util::BodyExt as _;

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;
#[cfg(feature = "smol")]
use aioduct::runtime::{SmolRuntime, smol_rt};

fn h3_client<R, C>() -> HttpEngine<R, C>
where
    R: aioduct::runtime::RuntimePoll,
    C: aioduct::ConnectorSend + Default,
{
    HttpEngine::<R, C>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

async fn check_h3_request_and_response_trailers_roundtrip_and_reuse<R, C>(
    addr: std::net::SocketAddr,
    counter: &aioduct_test_server::ConnectionCounter,
) where
    R: aioduct::runtime::RuntimePoll,
    C: aioduct::ConnectorSend + Default,
{
    let client = h3_client::<R, C>();

    // 1. Streaming POST with DATA + multi-value request trailers -> response DATA + response trailers.
    let mut req_trailers = HeaderMap::new();
    req_trailers.insert("x-upload-checksum", "sha256:req-1".parse().unwrap());
    req_trailers.append("x-multi", "first".parse().unwrap());
    req_trailers.append("x-multi", "second".parse().unwrap());
    let frames = futures_util::stream::iter([
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::from_static(b"payload-"))),
        Ok(hyper::body::Frame::data(Bytes::from_static(b"part2"))),
        Ok(hyper::body::Frame::trailers(req_trailers)),
    ]);
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(frames));
    let response = client
        .post(&format!("https://127.0.0.1:{}/echo-trailers", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(response.status(), http::StatusCode::OK);

    let mut stream = response.into_bytes_stream();
    let mut received = Vec::new();
    while let Some(chunk) = stream.next().await {
        received.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(received, b"payload-part2");
    let resp_trailers = stream
        .trailers()
        .expect("HTTP/3 response trailers must be exposed after body drain");
    assert_eq!(resp_trailers["x-echo-checksum"], "sha256:req-1");
    let multi: Vec<&str> = resp_trailers
        .get_all("x-echo-multi")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(multi, vec!["first", "second"]);
    assert_eq!(resp_trailers["etag"], "\"h3-trailer-v1\"");

    // 2. Content-Length: 0 response with trailing HEADERS frame (exact size_hint == 0).
    let response = client
        .get(&format!(
            "https://127.0.0.1:{}/empty-with-trailers",
            addr.port()
        ))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let body = response.into_body();
    assert_eq!(body.size_hint().exact(), Some(0));
    let collected = body.collect().await.unwrap();
    let empty_resp_trailers = collected
        .trailers()
        .expect("Content-Length: 0 response trailers must be preserved")
        .clone();
    assert!(collected.to_bytes().is_empty());
    assert_eq!(empty_resp_trailers["x-empty-trailer"], "ok");

    // 3. Empty request trailer frame terminates upload without polling subsequent stray frames.
    let stray_frames = futures_util::stream::iter([
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::from_static(b"clean"))),
        Ok(hyper::body::Frame::trailers(HeaderMap::new())),
        Ok(hyper::body::Frame::data(Bytes::from_static(
            b"must-not-send",
        ))),
    ]);
    let stray_body =
        aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(stray_frames));
    let response = client
        .post(&format!(
            "https://127.0.0.1:{}/empty-req-trailer",
            addr.port()
        ))
        .unwrap()
        .body_stream(stray_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::NO_CONTENT);
    assert!(response.bytes().await.unwrap().is_empty());

    // All three exchanges reused the single pooled QUIC connection.
    assert_eq!(counter.connections(), 1);
    assert_eq!(counter.requests(), 3);
}

async fn spawn_trailer_echo_h3_server()
-> (std::net::SocketAddr, aioduct_test_server::ConnectionCounter) {
    let (addr, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(|request, mut stream| async move {
            match request.uri().path() {
                "/echo-trailers" => {
                    let mut body = Vec::new();
                    while let Some(chunk) = stream.recv_data().await.unwrap() {
                        body.extend_from_slice(&chunk);
                    }
                    let req_trailers = stream
                        .recv_trailers()
                        .await
                        .unwrap()
                        .expect("server must receive HTTP/3 request trailers");

                    stream
                        .send_response(http::Response::builder().status(200).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.send_data(Bytes::from(body)).await.unwrap();
                    let mut resp_trailers = HeaderMap::new();
                    resp_trailers
                        .insert("x-echo-checksum", req_trailers["x-upload-checksum"].clone());
                    for val in req_trailers.get_all("x-multi") {
                        resp_trailers.append("x-echo-multi", val.clone());
                    }
                    resp_trailers.insert(
                        http::header::ETAG,
                        http::HeaderValue::from_static("\"h3-trailer-v1\""),
                    );
                    stream.send_trailers(resp_trailers).await.unwrap();
                    stream.finish().await.unwrap();
                }
                "/empty-with-trailers" => {
                    while matches!(stream.recv_data().await, Ok(Some(_))) {}
                    stream
                        .send_response(
                            http::Response::builder()
                                .status(200)
                                .header(http::header::CONTENT_LENGTH, "0")
                                .body(())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert("x-empty-trailer", http::HeaderValue::from_static("ok"));
                    stream.send_trailers(trailers).await.unwrap();
                    stream.finish().await.unwrap();
                }
                "/empty-req-trailer" => {
                    let mut body = Vec::new();
                    while let Some(chunk) = stream.recv_data().await.unwrap() {
                        body.extend_from_slice(&chunk);
                    }
                    assert_eq!(body, b"clean");
                    assert!(stream.recv_trailers().await.unwrap().is_none());
                    stream
                        .send_response(http::Response::builder().status(204).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                }
                other => panic!("unexpected path: {other}"),
            }
        })
        .await;
    (addr, counter)
}

#[tokio::test]
async fn tokio_h3_request_and_response_trailers_roundtrip_and_reuse_connection() {
    let (addr, counter) = spawn_trailer_echo_h3_server().await;
    check_h3_request_and_response_trailers_roundtrip_and_reuse::<TokioRuntime, TcpConnector>(
        addr, &counter,
    )
    .await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_h3_request_and_response_trailers_roundtrip_and_reuse_connection() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (addr, counter) = rt.block_on(spawn_trailer_echo_h3_server());
    // Run SmolRuntime outside any Tokio ambient context to verify runtime isolation.
    smol::block_on(
        check_h3_request_and_response_trailers_roundtrip_and_reuse::<
            SmolRuntime,
            smol_rt::TcpConnector,
        >(addr, &counter),
    );
}

#[tokio::test]
async fn h3_invalid_and_mismatched_length_request_trailers_fail_closed() {
    let (addr, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(|request, mut stream| async move {
            if request.uri().path() == "/healthy" {
                while matches!(stream.recv_data().await, Ok(Some(_))) {}
                stream
                    .send_response(http::Response::builder().status(204).body(()).unwrap())
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                return;
            }
            loop {
                match stream.recv_data().await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        assert!(
                            stream.recv_trailers().await.ok().flatten().is_none(),
                            "invalid or truncated trailers must never reach the wire"
                        );
                        break;
                    }
                    Err(_) => break,
                }
            }
        })
        .await;
    let client = h3_client::<TokioRuntime, TcpConnector>();

    // 1. Forbidden request trailer (`authorization`) fails with InvalidHeader before wire send.
    let mut bad_trailers = HeaderMap::new();
    bad_trailers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer secret"),
    );
    let frames = futures_util::stream::iter([
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::from_static(b"payload"))),
        Ok(hyper::body::Frame::trailers(bad_trailers)),
    ]);
    let error = client
        .post(&format!("https://127.0.0.1:{}/forbidden", addr.port()))
        .unwrap()
        .body_stream(aioduct::body::StreamingBody::new(
            http_body_util::StreamBody::new(frames),
        ))
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::InvalidHeader(message) if message.contains("authorization")
        ),
        "{error:?}"
    );

    // 2. Declared Content-Length mismatch before trailers (preserved via forward)
    //    fails with InvalidHeader before sending the trailing HEADERS frame.
    let mut ok_trailers = HeaderMap::new();
    ok_trailers.insert("x-upload-checksum", "sha256:short".parse().unwrap());
    let short_frames = futures_util::stream::iter([
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(Bytes::from_static(b"short"))),
        Ok(hyper::body::Frame::trailers(ok_trailers)),
    ]);
    let short_req = http::Request::builder()
        .method(http::Method::POST)
        .uri("/short-cl")
        .version(http::Version::HTTP_3)
        .header(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("20"),
        )
        .body(http_body_util::StreamBody::new(short_frames))
        .unwrap();
    let error = client
        .forward(short_req)
        .upstream(
            format!("https://127.0.0.1:{}", addr.port())
                .parse::<http::Uri>()
                .unwrap(),
        )
        .on_request(|parts| parts.version = http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::InvalidHeader(message) if message.contains("Content-Length")
        ),
        "{error:?}"
    );

    // A subsequent valid request still succeeds cleanly.
    let ok = client
        .get(&format!("https://127.0.0.1:{}/healthy", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), http::StatusCode::NO_CONTENT);
    assert!(counter.requests() >= 1);
}

#[tokio::test(flavor = "current_thread")]
async fn h3_invalid_request_trailers_fail_closed_when_an_early_response_races_them() {
    let (release_trailer, trailer_released) = tokio::sync::oneshot::channel();
    let release_trailer = Arc::new(Mutex::new(Some(release_trailer)));
    let server_release = release_trailer.clone();
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let release_trailer = server_release.clone();
        async move {
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            if let Some(release) = release_trailer.lock().unwrap().take() {
                let _ = release.send(());
            }
            stream.finish().await.unwrap();
        }
    })
    .await;
    let mut trailers = HeaderMap::new();
    trailers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer invalid-in-trailer"),
    );
    let frames = futures_util::stream::once(async move {
        trailer_released.await.unwrap();
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::trailers(trailers))
    });
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(frames));

    let error = h3_client::<TokioRuntime, TcpConnector>()
        .post(&format!(
            "https://127.0.0.1:{}/early-response-invalid-trailers",
            addr.port()
        ))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::InvalidHeader(message) if message.contains("authorization")
        ),
        "{error:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn h3_valid_detached_request_trailer_after_response_handoff_completes_and_reuses_connection()
{
    let (received_tx, received_rx) = tokio::sync::oneshot::channel();
    let received_tx = Arc::new(Mutex::new(Some(received_tx)));
    let server_received = received_tx.clone();
    let (addr, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(move |request, mut stream| {
            let received_tx = server_received.clone();
            async move {
                if request.uri().path() == "/after-handoff-valid" {
                    stream
                        .send_response(http::Response::builder().status(200).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();

                    let trailers = stream.recv_trailers().await.unwrap();
                    if let Some(sender) = received_tx.lock().unwrap().take() {
                        let _ = sender.send(trailers);
                    }
                } else {
                    while matches!(stream.recv_data().await, Ok(Some(_))) {}
                    stream
                        .send_response(http::Response::builder().status(204).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                }
            }
        })
        .await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let mut trailers = HeaderMap::new();
    trailers.insert("x-upload-checksum", "detached-ok".parse().unwrap());
    let frames = futures_util::stream::once(async move {
        release_rx.await.unwrap();
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::trailers(trailers))
    });
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(frames));
    let client = h3_client::<TokioRuntime, TcpConnector>();

    let response = client
        .post(&format!(
            "https://127.0.0.1:{}/after-handoff-valid",
            addr.port()
        ))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .expect("early response should be handed off before detached trailer arrives");
    release_tx.send(()).unwrap();

    let observed = tokio::time::timeout(Duration::from_secs(1), received_rx)
        .await
        .expect("server did not receive detached valid trailer")
        .unwrap()
        .expect("expected detached request trailers");
    assert_eq!(observed["x-upload-checksum"], "detached-ok");
    assert!(response.bytes().await.unwrap().is_empty());

    let follow_up = client
        .get(&format!("https://127.0.0.1:{}/follow-up", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(follow_up.status(), http::StatusCode::NO_CONTENT);
    assert!(follow_up.bytes().await.unwrap().is_empty());
    // Both exchanges completed cleanly and shared one pooled QUIC connection.
    assert_eq!(counter.connections(), 1);
    assert_eq!(counter.requests(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn h3_invalid_detached_request_trailer_after_response_handoff_resets_upload_and_retires_connection()
 {
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel();
    let cancelled_tx = Arc::new(Mutex::new(Some(cancelled_tx)));
    let server_cancelled = cancelled_tx.clone();
    let (addr, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(move |request, mut stream| {
            let cancelled_tx = server_cancelled.clone();
            async move {
                if request.uri().path() == "/after-handoff-invalid" {
                    stream
                        .send_response(http::Response::builder().status(200).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();

                    let cancelled = loop {
                        match stream.recv_data().await {
                            Ok(Some(_)) => {}
                            Ok(None) => break false,
                            Err(aioduct_test_server::h3::StreamError::RemoteTerminate { code }) => {
                                break code == aioduct_test_server::h3::Code::H3_REQUEST_CANCELLED;
                            }
                            Err(_) => break false,
                        }
                    };
                    if let Some(sender) = cancelled_tx.lock().unwrap().take() {
                        let _ = sender.send(cancelled);
                    }
                } else {
                    while matches!(stream.recv_data().await, Ok(Some(_))) {}
                    stream
                        .send_response(http::Response::builder().status(204).body(()).unwrap())
                        .await
                        .unwrap();
                    stream.finish().await.unwrap();
                }
            }
        })
        .await;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let mut trailers = HeaderMap::new();
    trailers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer must-reject"),
    );
    let frames = futures_util::stream::once(async move {
        release_rx.await.unwrap();
        Ok::<_, aioduct::AioductError>(hyper::body::Frame::trailers(trailers))
    });
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(frames));
    let client = h3_client::<TokioRuntime, TcpConnector>();

    let response = client
        .post(&format!(
            "https://127.0.0.1:{}/after-handoff-invalid",
            addr.port()
        ))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .expect("the response should be handed off before the invalid trailer is produced");
    release_tx.send(()).unwrap();

    assert!(
        tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
            .await
            .expect("server did not observe detached upload cancellation")
            .unwrap(),
        "detached invalid trailer rejection did not cancel the request send direction"
    );
    assert!(response.bytes().await.unwrap().is_empty());

    let follow_up = client
        .get(&format!("https://127.0.0.1:{}/follow-up", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(follow_up.status(), http::StatusCode::NO_CONTENT);
    assert!(follow_up.bytes().await.unwrap().is_empty());
    // The invalid detached trailer abandoned the only live exchange.
    assert_eq!(counter.connections(), 2);
    assert_eq!(counter.requests(), 2);
}

#[tokio::test]
async fn h3_data_after_response_trailers_fails_with_frame_unexpected() {
    let (addr, _, _) =
        aioduct_test_server::h3::h3_server_streaming(|_request, mut stream| async move {
            while matches!(stream.recv_data().await, Ok(Some(_))) {}
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream.send_data(Bytes::from_static(b"ok")).await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("x-checksum", http::HeaderValue::from_static("complete"));
            stream.send_trailers(trailers).await.unwrap();
            // RFC 9114 §4.1: DATA frame after trailing HEADERS is H3_FRAME_UNEXPECTED.
            let _ = stream.send_data(Bytes::from_static(b"illegal-tail")).await;
            let _ = stream.finish().await;
        })
        .await;

    let client = h3_client::<TokioRuntime, TcpConnector>();
    let response = client
        .get(&format!("https://127.0.0.1:{}/illegal-tail", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    let error = response.into_body().collect().await.unwrap_err();
    assert!(
        matches!(
            error.http_protocol(),
            Some(aioduct::HttpProtocolError::Http3Connection {
                code: Some(aioduct::HttpProtocolError::H3_FRAME_UNEXPECTED),
                ..
            })
        ),
        "expected H3_FRAME_UNEXPECTED for DATA after trailers, got {error:?}"
    );
}

#[tokio::test]
async fn h3_default_max_field_section_size_rejects_oversized_response_headers_and_config_allows_them()
 {
    let oversized_value = "a".repeat(20 * 1024);
    let server_value = oversized_value.clone();
    let (addr, cert_der, _) =
        aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
            let value = server_value.clone();
            async move {
                while matches!(stream.recv_data().await, Ok(Some(_))) {}
                let _ = stream
                    .send_response(
                        http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header("x-large", value)
                            .body(())
                            .unwrap(),
                    )
                    .await;
                let _ = stream.finish().await;
            }
        })
        .await;

    let ca = aioduct::tls::Certificate::from_der(cert_der.to_vec());
    // Also verifies `.add_root_certificates(&[ca]).http3(aioduct::Http3Mode::Strict)` works without `.tls(...)`.
    let default_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(std::slice::from_ref(&ca))
        .http3(aioduct::Http3Mode::Strict)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let err = default_client
        .get(&format!("https://localhost:{}/oversized", addr.port()))
        .unwrap()
        .send()
        .await
        .expect_err("default 16 KiB max_field_section_size must reject 20 KiB response header");
    assert!(
        err.http_protocol().is_some(),
        "expected HTTP/3 protocol rejection for oversized headers, got {err:?}"
    );

    let larger_client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .add_root_certificates(&[ca])
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(aioduct::Http3Config::new().max_field_section_size(64 * 1024))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let resp = larger_client
        .get(&format!("https://localhost:{}/oversized", addr.port()))
        .unwrap()
        .send()
        .await
        .expect("64 KiB max_field_section_size must accept 20 KiB response header");
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_3);
    assert_eq!(
        resp.headers().get("x-large").unwrap().as_bytes(),
        oversized_value.as_bytes()
    );
}
