use super::*;

#[tokio::test]
async fn native_forward_deadline_timeout_notifies_rejection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await;
    });

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .deadline(Instant::now() + Duration::from_millis(10))
        .on_rejection(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
    let host = test_host(policy);
    let err = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect_err("host deadline should time out native forward");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionReadTimeout
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn paused_tokio_forward_deadline_timeout_emits_deadline_rejection() {
    use crate::runtime::{RuntimeCompletion, TokioRuntime};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    let _server = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        std::future::pending::<()>().await;
    });

    // Advance virtual time well past wall clock so wall-clock `Instant::now()`
    // remains far behind the deadline even after virtual forwarding times out.
    tokio::time::advance(Duration::from_secs(30)).await;
    let deadline = TokioRuntime::now() + Duration::from_secs(5);
    assert!(
        Instant::now() < deadline,
        "wall clock must remain behind the paused virtual deadline"
    );

    let (policy, reasons) = record_rejections(
        ExactOriginPolicy::new(&format!("http://{addr}"))
            .expect("policy should build")
            .deadline(deadline),
    );
    let host = WasiHttpHost::builder()
        .transport(crate::TokioClient::builder().build().expect("tokio client"))
        .policy(policy.clone())
        .build()
        .expect("host should build");

    let err = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect_err("virtual host deadline should time out native forward");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionReadTimeout
    ));
    assert!(policy.deadline_expired(TokioRuntime::now()));
    assert!(
        Instant::now() < deadline,
        "wall clock must still be behind the virtual deadline after timeout"
    );
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[tokio::test]
async fn deadline_upload_timeout_notifies_rejection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .deadline(Instant::now() + Duration::from_millis(10))
        .on_rejection(move |reason| {
            observed.lock().expect("observer lock").push(reason);
        });
    let host = test_host(policy);
    let req = hyper::Request::builder()
        .method(http::Method::POST)
        .uri(format!("http://{addr}/"))
        .body(pending_body())
        .expect("request should build");
    let err = host
        .send_inner(req, config())
        .await
        .expect_err("host deadline should time out stalled upload");
    assert!(matches!(
        err,
        ErrorCode::HttpResponseTimeout | ErrorCode::ConnectionWriteTimeout
    ));
    let captured = reasons.lock().expect("observer lock");
    assert_eq!(captured.as_slice(), &[RejectionReason::Deadline]);
}

#[tokio::test]
async fn first_byte_timeout_maps_to_connection_read_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("listener should have address");
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0_u8; 1024];
        let _ = stream.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await;
    });

    let policy = ExactOriginPolicy::new(&format!("http://{addr}")).expect("policy should build");
    let host = test_host(policy);
    let mut cfg = config();
    cfg.first_byte_timeout = Some(Duration::from_millis(10));
    let err = host
        .send_inner(request(format!("http://{addr}/")), cfg)
        .await
        .expect_err("first byte should time out");
    assert!(matches!(err, ErrorCode::ConnectionReadTimeout));
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_transport_services_wasi_http_request() {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let (addr, seen) = raw_server(response).await;
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .inject_header(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer smol-secret"),
        );
    let transport = crate::SmolClient::builder()
        .build()
        .expect("smol transport should build");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect("smol transport should forward request");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
    let text = seen.await.expect("server should capture request");
    assert!(
        text.to_ascii_lowercase()
            .contains("authorization: bearer smol-secret")
    );
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_transport_services_wasi_http_request() {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    let (addr, seen) = raw_server(response).await;
    let policy = ExactOriginPolicy::new(&format!("http://{addr}"))
        .expect("policy should build")
        .inject_header(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer compio-secret"),
        );
    let transport = CompioHostTransport::new().expect("compio host transport should start");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(request(format!("http://{addr}/")), config())
        .await
        .expect("compio transport should forward request");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
    let body = incoming
        .resp
        .into_body()
        .collect()
        .await
        .expect("compio transport should forward response body");
    assert_eq!(body.to_bytes(), Bytes::from_static(b"ok"));
    let text = seen.await.expect("server should capture request");
    assert!(
        text.to_ascii_lowercase()
            .contains("authorization: bearer compio-secret")
    );
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn custom_ca_allows_self_signed_tls() {
    let (addr, cert_der, _counter) = aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let cert = crate::Certificate::from_der(cert_der.to_vec());
    let transport = crate::TokioClient::builder()
        .add_root_certificates(&[cert])
        .build()
        .expect("transport should build");
    let policy =
        ExactOriginPolicy::new(&format!("https://localhost:{}", addr.port())).expect("policy");
    let host = WasiHttpHost::builder()
        .transport(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(
            request(format!("https://localhost:{}/", addr.port())),
            config(),
        )
        .await
        .expect("custom CA should trust self-signed server");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
}

#[cfg(all(feature = "tokio", feature = "rustls"))]
#[tokio::test]
async fn insecure_transport_allows_self_signed_tls() {
    let (addr, _cert_der, _counter) = aioduct_test_server::tls::tls_h1_server(&[b"http/1.1"]).await;
    let transport = crate::TokioClient::builder().danger_accept_invalid_certs();
    let policy =
        ExactOriginPolicy::new(&format!("https://localhost:{}", addr.port())).expect("policy");
    let host = WasiHttpHost::builder()
        .transport_builder(transport)
        .policy(policy)
        .build()
        .expect("host should build");
    let incoming = host
        .send_inner(
            request(format!("https://localhost:{}/", addr.port())),
            config(),
        )
        .await
        .expect("insecure mode should accept self-signed server");
    assert_eq!(incoming.resp.status(), http::StatusCode::OK);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn tokio_host_transport_clock_and_response_deadline() {
    use crate::runtime::{RuntimeCompletion, TokioRuntime};

    let transport = crate::TokioClient::builder()
        .build()
        .expect("tokio transport should build");

    tokio::time::advance(Duration::from_secs(30)).await;
    let now = transport.clock_now();
    assert_eq!(now, TokioRuntime::now());

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });

    let ok_body: HyperIncomingBody = Full::new(Bytes::from_static(b"tokio-ok"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let collected = transport
        .apply_response_deadline(
            ok_body,
            now + Duration::from_secs(5),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect("non-expired tokio response body should pass through");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"tokio-ok"));
    assert!(reasons.lock().expect("observer lock").is_empty());

    let mut stalled = std::pin::pin!(transport.apply_response_deadline(
        pending_incoming_body(),
        now + Duration::from_secs(5),
        Some(observer),
    ));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(stalled.as_mut().poll_frame(&mut cx).is_pending());

    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(stalled.as_mut().poll_frame(&mut cx).is_pending());
    assert!(reasons.lock().expect("observer lock").is_empty());

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        stalled.as_mut().poll_frame(&mut cx),
        Poll::Ready(Some(Err(ErrorCode::HttpResponseTimeout)))
    ));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
}

#[cfg(feature = "compio")]
#[tokio::test]
async fn compio_host_transport_clock_and_response_deadline() {
    use crate::runtime::{CompioRuntime, RuntimeCompletion};

    let transport = CompioHostTransport::new().expect("compio host transport should start");
    let before = CompioRuntime::now();
    let now = transport.clock_now();
    assert!(now >= before);

    let reasons = Arc::new(Mutex::new(Vec::new()));
    let observed = reasons.clone();
    let observer: RejectionObserver = Arc::new(move |reason| {
        observed.lock().expect("observer lock").push(reason);
    });

    let ok_body: HyperIncomingBody = Full::new(Bytes::from_static(b"compio-ok"))
        .map_err(|never| match never {})
        .boxed_unsync();
    let collected = transport
        .apply_response_deadline(
            ok_body,
            now + Duration::from_secs(5),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect("non-expired compio response body should pass through");
    assert_eq!(collected.to_bytes(), Bytes::from_static(b"compio-ok"));
    assert!(reasons.lock().expect("observer lock").is_empty());

    let expired_body: HyperIncomingBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let err = transport
        .apply_response_deadline(
            expired_body,
            now - Duration::from_millis(1),
            Some(observer.clone()),
        )
        .collect()
        .await
        .expect_err("already-expired compio deadline should fail immediately");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );

    reasons.lock().expect("observer lock").clear();
    let err = transport
        .apply_response_deadline(
            pending_incoming_body(),
            transport.clock_now() + Duration::from_millis(10),
            Some(observer),
        )
        .collect()
        .await
        .expect_err("pending compio response body should time out at deadline");
    assert!(matches!(err, ErrorCode::HttpResponseTimeout));
    assert_eq!(
        reasons.lock().expect("observer lock").as_slice(),
        &[RejectionReason::Deadline]
    );
}
