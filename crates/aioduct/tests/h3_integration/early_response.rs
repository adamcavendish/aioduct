use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

struct PendingBody {
    dropped: Arc<AtomicBool>,
}

impl http_body::Body for PendingBody {
    type Data = Bytes;
    type Error = aioduct::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        false
    }
}

impl Drop for PendingBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

fn client(write_timeout: Option<Duration>) -> HttpEngine<TokioRuntime, TcpConnector> {
    let mut builder = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .timeout(Duration::from_secs(5));
    if let Some(write_timeout) = write_timeout {
        builder = builder.write_timeout(write_timeout);
    }
    builder.build().unwrap()
}

fn no_reuse_client() -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .no_connection_reuse()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

async fn request_reset_code(
    stream: &mut aioduct_test_server::h3::H3RequestStream,
) -> aioduct_test_server::h3::Code {
    loop {
        match stream.recv_data().await {
            Ok(Some(mut chunk)) => chunk.advance(chunk.remaining()),
            Ok(None) => panic!("HTTP/3 request direction finished without a reset"),
            Err(aioduct_test_server::h3::StreamError::RemoteTerminate { code }) => return code,
            Err(error) => panic!("unexpected H3 request-stream error: {error}"),
        }
    }
}

#[tokio::test]
async fn h3_no_reuse_returns_early_response_and_continues_upload() {
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<Bytes>();
    let (received_tx, received_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let received_tx = Arc::new(std::sync::Mutex::new(Some(received_tx)));
    let (headers_tx, mut headers_rx) = tokio::sync::mpsc::unbounded_channel();
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let received_tx = received_tx.clone();
        let headers_tx = headers_tx.clone();
        async move {
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            headers_tx.send(tokio::time::Instant::now()).unwrap();
            stream
                .send_data(Bytes::from_static(b"accepted"))
                .await
                .unwrap();
            stream.finish().await.unwrap();

            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                received.extend_from_slice(chunk.chunk());
                chunk.advance(chunk.remaining());
            }
            if let Some(sender) = received_tx.lock().unwrap().take() {
                let _ = sender.send(received);
            }
        }
    })
    .await;
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
        futures_util::stream::once(async move {
            let data = release_rx.await.expect("upload release sender dropped");
            Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(data))
        }),
    ));

    let sending = tokio::spawn(async move {
        no_reuse_client()
            .post(&format!("https://127.0.0.1:{}/accepted", addr.port()))
            .unwrap()
            .body_stream(body)
            .send()
            .await
    });
    let headers_at = tokio::time::timeout(Duration::from_secs(5), headers_rx.recv())
        .await
        .expect("H3 handshake or request headers did not reach the server")
        .unwrap();
    let response = tokio::time::timeout_at(headers_at + Duration::from_secs(1), sending)
        .await
        .expect("early response waited for the unfinished upload")
        .unwrap()
        .unwrap();

    let upload = Bytes::from_static(b"body sent after final response");
    release_tx.send(upload.clone()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), received_rx)
            .await
            .expect("detached upload did not finish")
            .unwrap(),
        upload
    );
    assert_eq!(response.text().await.unwrap(), "accepted");
}

#[tokio::test]
async fn h3_completed_upload_keeps_pending_response_read_alive() {
    let (headers_tx, headers_rx) = tokio::sync::oneshot::channel();
    let headers_tx = Arc::new(std::sync::Mutex::new(Some(headers_tx)));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<Bytes>();
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let headers_tx = headers_tx.clone();
        async move {
            if let Some(sender) = headers_tx.lock().unwrap().take() {
                let _ = sender.send(());
            }
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                chunk.advance(chunk.remaining());
            }
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"complete"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
        }
    })
    .await;
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
        futures_util::stream::once(async move {
            let data = release_rx.await.expect("upload release sender dropped");
            Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(data))
        }),
    ));
    let request = tokio::spawn(async move {
        client(None)
            .post(&format!("https://127.0.0.1:{}/complete", addr.port()))
            .unwrap()
            .body_stream(body)
            .send()
            .await
            .unwrap()
    });

    headers_rx.await.unwrap();
    release_tx
        .send(Bytes::from_static(b"complete upload"))
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), request)
        .await
        .expect("response did not follow the completed upload")
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "complete");
}

#[tokio::test]
async fn h3_dropping_early_response_cancels_pending_upload() {
    let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
    let reset_tx = Arc::new(std::sync::Mutex::new(Some(reset_tx)));
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let reset_tx = reset_tx.clone();
        async move {
            stream
                .send_response(http::Response::builder().status(413).body(()).unwrap())
                .await
                .unwrap();
            let code = request_reset_code(&mut stream).await;
            if let Some(sender) = reset_tx.lock().unwrap().take() {
                let _ = sender.send(code);
            }
        }
    })
    .await;
    let dropped = Arc::new(AtomicBool::new(false));
    let body = aioduct::body::StreamingBody::new(PendingBody {
        dropped: dropped.clone(),
    });

    let response = client(None)
        .post(&format!("https://127.0.0.1:{}/cancel", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    drop(response);

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), reset_rx)
            .await
            .expect("dropping the response did not cancel the upload")
            .unwrap(),
        aioduct_test_server::h3::Code::H3_REQUEST_CANCELLED
    );
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn h3_request_timeout_cancels_pending_upload() {
    let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
    let reset_tx = Arc::new(std::sync::Mutex::new(Some(reset_tx)));
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let reset_tx = reset_tx.clone();
        async move {
            let code = request_reset_code(&mut stream).await;
            if let Some(sender) = reset_tx.lock().unwrap().take() {
                let _ = sender.send(code);
            }
        }
    })
    .await;
    let dropped = Arc::new(AtomicBool::new(false));
    let body = aioduct::body::StreamingBody::new(PendingBody {
        dropped: dropped.clone(),
    });
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();

    let error = client
        .post(&format!("https://127.0.0.1:{}/timeout", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap_err();

    assert!(
        error.is_timeout(),
        "expected request timeout, got {error:?}"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), reset_rx)
            .await
            .expect("request timeout did not cancel the upload")
            .unwrap(),
        aioduct_test_server::h3::Code::H3_REQUEST_CANCELLED
    );
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn h3_peer_stop_preserves_early_response() {
    for code in [
        aioduct_test_server::h3::Code::H3_NO_ERROR,
        0x21u64.into(),
        0xdeadu64.into(),
    ] {
        early_response_after_stop(code).await;
    }
}

async fn early_response_after_stop(code: aioduct_test_server::h3::Code) {
    let (mut release_tx, release_rx) = tokio::sync::oneshot::channel::<Bytes>();
    let (addr, _, counter) =
        aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| async move {
            stream
                .send_response(http::Response::builder().status(413).body(()).unwrap())
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"upload rejected"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            stream.stop_sending(code);
        })
        .await;
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
        futures_util::stream::once(async move {
            let data = release_rx.await.expect("upload release sender dropped");
            Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(data))
        }),
    ));

    let client = client(None);
    let response = client
        .post(&format!("https://127.0.0.1:{}/reject", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.text().await.unwrap(), "upload rejected");
    tokio::time::timeout(Duration::from_secs(1), release_tx.closed())
        .await
        .expect("peer stop did not release the upload producer");
    assert_eq!(counter.requests(), 1);
}

#[tokio::test]
async fn h3_detached_producer_timeout_resets_upload_without_replacing_response() {
    let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
    let reset_tx = Arc::new(std::sync::Mutex::new(Some(reset_tx)));
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming(move |_request, mut stream| {
        let reset_tx = reset_tx.clone();
        async move {
            stream
                .send_response(http::Response::builder().status(202).body(()).unwrap())
                .await
                .unwrap();
            stream
                .send_data(Bytes::from_static(b"queued"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let code = request_reset_code(&mut stream).await;
            if let Some(sender) = reset_tx.lock().unwrap().take() {
                let _ = sender.send(code);
            }
        }
    })
    .await;
    let dropped = Arc::new(AtomicBool::new(false));
    let body = aioduct::body::StreamingBody::new(PendingBody {
        dropped: dropped.clone(),
    });

    let response = client(Some(Duration::from_millis(100)))
        .post(&format!("https://127.0.0.1:{}/queued", addr.port()))
        .unwrap()
        .body_stream(body)
        .send()
        .await
        .unwrap();

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), reset_rx)
            .await
            .expect("detached producer ignored its write timeout")
            .unwrap(),
        aioduct_test_server::h3::Code::H3_REQUEST_CANCELLED
    );
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(response.text().await.unwrap(), "queued");
}

#[tokio::test]
async fn informational_heads_precede_the_final_h3_response() {
    let (addr, cert, count) =
        aioduct_test_server::h3::h3_server_streaming(|req, mut stream| async move {
            let path = req.uri().path();
            for status in [100, 103, 103] {
                stream
                    .send_response(
                        http::Response::builder()
                            .status(status)
                            .header("x-intermediate", "yes")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
            }
            if path == "/incomplete" {
                stream.finish().await.unwrap();
                return;
            }
            let status = if path == "/switch" { 101 } else { 200 };
            stream
                .send_response(http::Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
            if status == 200 {
                stream
                    .send_data(Bytes::from_static(b"final"))
                    .await
                    .unwrap();
            }
            stream.finish().await.unwrap();
        })
        .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .resolve("localhost", addr)
        .pool_max_connections_per_key(1)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .tls(aioduct::tls::RustlsConnector::with_extra_roots(&[
            aioduct::tls::Certificate::from_der(cert.to_vec()),
        ]))
        .http3(aioduct::Http3Mode::Strict)
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let get = |path| {
        client
            .get(&format!("https://localhost:{}/{path}", addr.port()))
            .unwrap()
            .send()
    };
    // Keep a live sibling so the accepted abandoned-stream retirement policy
    // cannot retire the physical connection between these requests.
    let sibling = get("complete").await.unwrap();
    let switch = get("switch").await.unwrap_err();
    assert_eq!(
        switch
            .http_protocol()
            .and_then(aioduct::HttpProtocolError::h3_error_code),
        Some(aioduct::HttpProtocolError::H3_MESSAGE_ERROR),
        "{switch:?}"
    );
    let incomplete = get("incomplete").await.unwrap_err();
    assert_eq!(
        incomplete
            .http_protocol()
            .and_then(aioduct::HttpProtocolError::h3_error_code),
        Some(aioduct::HttpProtocolError::H3_MESSAGE_ERROR),
        "{incomplete:?}"
    );
    let response = get("complete").await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(response.headers().get("x-intermediate").is_none());
    assert_eq!(response.text().await.unwrap(), "final");
    assert_eq!(sibling.text().await.unwrap(), "final");
    assert_eq!((count.connections(), count.requests()), (1, 4));
}

#[tokio::test]
async fn informational_h3_heads_leave_the_first_byte_deadline_armed() {
    let sent = Arc::new(AtomicBool::new(false));
    let interim = sent.clone();
    let release = Arc::new(tokio::sync::Notify::new());
    let done = release.clone();
    let (addr, cert, _) = aioduct_test_server::h3::h3_server_streaming(move |_, mut stream| {
        let sent = interim.clone();
        let done = done.clone();
        async move {
            // Each interim head arrives within the gap. Restarting the timer on
            // each one would keep this request alive until its total timeout.
            while stream
                .send_response(http::Response::builder().status(103).body(()).unwrap())
                .await
                .is_ok()
            {
                sent.store(true, Ordering::Release);
                tokio::select! {
                    _ = done.notified() => break,
                    _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                }
            }
        }
    })
    .await;
    let client = HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::with_extra_roots(&[
            aioduct::tls::Certificate::from_der(cert.to_vec()),
        ]))
        .resolve("localhost", addr)
        .http3(aioduct::Http3Mode::Strict)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let incoming = http::Request::get("/interim")
        .header(http::header::HOST, "downstream.example")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let forward = client
        .forward(incoming)
        .upstream(format!("https://localhost:{}", addr.port()))
        .first_byte_timeout(Duration::from_millis(250));
    let error = forward.send().await.unwrap_err();
    release.notify_one();
    assert!(sent.load(Ordering::Acquire));
    assert!(
        matches!(error, aioduct::AioductError::ReadTimeout),
        "{error:?}"
    );
}
