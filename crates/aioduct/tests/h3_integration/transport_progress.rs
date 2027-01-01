use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};

use aioduct::HttpEngine;
use aioduct::runtime::TokioRuntime;
use aioduct::runtime::tokio_rt::TcpConnector;

fn client(write_timeout: Duration) -> HttpEngine<TokioRuntime, TcpConnector> {
    HttpEngine::<TokioRuntime, TcpConnector>::builder()
        .tls(aioduct::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(aioduct::Http3Mode::Strict)
        .http3_config(super::loopback_quic_config())
        .write_timeout(write_timeout)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn constrained_transport(stream_window: u32) -> Arc<aioduct_test_server::h3::TransportConfig> {
    let mut transport = aioduct_test_server::h3::TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    transport.stream_receive_window(stream_window.into());
    transport.receive_window((8_u32 * 1024 * 1024).into());
    Arc::new(transport)
}

async fn respond_ok(stream: &mut aioduct_test_server::h3::H3RequestStream) {
    let response = http::Response::builder().status(200).body(()).unwrap();
    stream.send_response(response).await.unwrap();
    stream.finish().await.unwrap();
}

#[tokio::test]
async fn h3_transport_write_times_out_when_flow_control_stalls() {
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        constrained_transport(16 * 1024),
        |_request, stream, _connection| async move {
            let _stream = stream;
            tokio::time::sleep(Duration::from_secs(5)).await;
        },
    )
    .await;

    let error = client(Duration::from_millis(100))
        .post(&format!("https://127.0.0.1:{}/upload", addr.port()))
        .unwrap()
        .body(vec![0_u8; 4 * 1024 * 1024])
        .send()
        .await
        .unwrap_err();

    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            aioduct::AioductError::WriteTimeout
        ),
        "expected H3 transport write timeout, got {error:?}"
    );
}

#[tokio::test]
async fn h3_slow_transport_progress_refreshes_the_write_timeout() {
    const STREAM_WINDOW: u32 = 4 * 1024;
    const BODY_SIZE: usize = 28 * 1024;

    let received = Arc::new(AtomicUsize::new(0));
    let server_received = received.clone();
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        constrained_transport(STREAM_WINDOW),
        move |_request, mut stream, _connection| {
            let received = server_received.clone();
            async move {
                let mut total = 0;
                let mut next_pause = 4 * 1024;
                while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                    total += chunk.remaining();
                    chunk.advance(chunk.remaining());
                    received.store(total, Ordering::SeqCst);
                    if total >= next_pause {
                        next_pause += 4 * 1024;
                        tokio::time::sleep(Duration::from_millis(28)).await;
                    }
                }
                respond_ok(&mut stream).await;
            }
        },
    )
    .await;

    let started = Instant::now();
    let response = client(Duration::from_millis(80))
        .post(&format!("https://127.0.0.1:{}/upload", addr.port()))
        .unwrap()
        .body(vec![0_u8; BODY_SIZE])
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), http::StatusCode::OK);
    assert!(started.elapsed() > Duration::from_millis(160));
    assert_eq!(received.load(Ordering::SeqCst), BODY_SIZE);
}

#[tokio::test]
async fn h3_detached_upload_uses_transport_progress_timeout() {
    const STREAM_WINDOW: u32 = 8 * 1024;
    const BODY_SIZE: usize = 96 * 1024;

    let received = Arc::new(AtomicUsize::new(0));
    let server_received = received.clone();
    let (complete_tx, complete_rx) = tokio::sync::oneshot::channel();
    let complete_tx = Arc::new(std::sync::Mutex::new(Some(complete_tx)));
    let server_complete_tx = complete_tx.clone();
    let (addr, _, _) = aioduct_test_server::h3::h3_server_streaming_with_transport(
        constrained_transport(STREAM_WINDOW),
        move |_request, mut stream, _connection| {
            let received = server_received.clone();
            let complete_tx = server_complete_tx.clone();
            async move {
                respond_ok(&mut stream).await;
                let mut total = 0;
                let mut next_pause = 16 * 1024;
                let result = loop {
                    match stream.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            total += chunk.remaining();
                            chunk.advance(chunk.remaining());
                            received.store(total, Ordering::SeqCst);
                            if total >= next_pause {
                                next_pause += 16 * 1024;
                                tokio::time::sleep(Duration::from_millis(35)).await;
                            }
                        }
                        Ok(None) => break Ok(total),
                        Err(error) => break Err(error.to_string()),
                    }
                };
                if let Some(sender) = complete_tx.lock().unwrap().take() {
                    let _ = sender.send(result);
                }
            }
        },
    )
    .await;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let body = aioduct::body::StreamingBody::new(http_body_util::StreamBody::new(
        futures_util::stream::once(async move {
            let data = release_rx.await.expect("upload release sender dropped");
            Ok::<_, aioduct::AioductError>(hyper::body::Frame::data(data))
        }),
    ));
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        client(Duration::from_millis(120))
            .post(&format!("https://127.0.0.1:{}/upload", addr.port()))
            .unwrap()
            .body_stream(body)
            .send(),
    )
    .await
    .expect("HTTP/3 response waited for the gated upload")
    .unwrap();

    release_tx.send(Bytes::from(vec![0_u8; BODY_SIZE])).unwrap();
    assert!(response.bytes().await.unwrap().is_empty());
    let started = Instant::now();
    let drained = tokio::time::timeout(Duration::from_secs(3), complete_rx).await;
    assert!(
        drained.is_ok(),
        "server received only {} of {BODY_SIZE} detached upload bytes",
        received.load(Ordering::SeqCst)
    );
    assert_eq!(drained.unwrap().unwrap(), Ok(BODY_SIZE));

    assert!(started.elapsed() > Duration::from_millis(160));
    assert_eq!(received.load(Ordering::SeqCst), BODY_SIZE);
}
