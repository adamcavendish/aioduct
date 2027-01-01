//! End-to-end HTTP/3 0-RTT (early data) integration tests covering RFC 8470,
//! RFC 9001 §4.6, RFC 9114 §7.2.4.2, and RFC 9204 §3.2.3 across Tokio, smol,
//! and blocking clients.

use std::convert::Infallible;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aioduct::body::StreamingBody;
use aioduct::tls::RustlsConnector;
use aioduct::{
    AioductError, Certificate, HttpProtocolError, MessageSignatureComponent,
    MessageSignatureConfig, RetryConfig, TokioClient,
};
use aioduct_test_server::h3::{
    Code, Connection, Endpoint, H3RequestStream, ServerConnection, TransportConfig,
    bind_tcp_and_udp, encode_settings_pairs, server_config_with_cert,
    server_endpoint_with_zero_rtt,
};
use aioduct_test_server::tls::{install_crypto_provider, tls_server_on_listener};
use bytes::{Buf as _, Bytes};
use http::header::{ALT_SVC, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body::Frame;
use http_body_util::{Full, StreamBody};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::UdpSocket as TokioUdpSocket;

use super::loopback_quic_config;

fn loopback_server_transport() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.initial_rtt(Duration::from_millis(10));
    Arc::new(transport)
}

async fn accept_with_0rtt(endpoint: &Endpoint) -> Option<(Connection, bool)> {
    let incoming = endpoint.accept().await?;
    let connecting = incoming.accept().ok()?;
    match connecting.into_0rtt() {
        Ok((conn, accepted)) => {
            // Drive handshake completion in the background while the caller can
            // already accept 0-RTT streams on `conn`.
            tokio::spawn(async move {
                let _ = accepted.await;
            });
            Some((conn, true))
        }
        Err(connecting) => Some((connecting.await.ok()?, false)),
    }
}

async fn drain_request_body(stream: &mut H3RequestStream) -> Bytes {
    let mut out = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap_or(None) {
        out.extend_from_slice(chunk.chunk());
        chunk.advance(chunk.remaining());
    }
    Bytes::from(out)
}

fn build_trusted_client_builder(
    cert_der: &CertificateDer<'static>,
    addr: SocketAddr,
) -> aioduct::HttpEngineBuilder<
    aioduct::runtime::TokioRuntime,
    aioduct::runtime::tokio_rt::TcpConnector,
> {
    TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[Certificate::from_der(
            cert_der.to_vec(),
        )]))
        .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![addr]) })
        .http3_config(loopback_quic_config())
        .timeout(Duration::from_secs(5))
}

fn start_zero_rtt_endpoint(
    max_early_data_size: u32,
) -> (
    Endpoint,
    SocketAddr,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (endpoint, cert_der, key_der) =
        server_endpoint_with_zero_rtt(socket, loopback_server_transport(), max_early_data_size);
    let addr = endpoint.local_addr().unwrap();
    (endpoint, addr, cert_der, key_der)
}

/// Wait briefly so the server's post-handshake `NewSessionTicket` and `SETTINGS`
/// frame arrive at the client before the server closes the warm-up connection.
async fn settle_ticket_delivery() {
    tokio::time::sleep(Duration::from_millis(60)).await;
}

#[tokio::test]
async fn h3_zero_rtt_happy_path_shared_exclusive_and_alt_svc() {
    install_crypto_provider();

    // 1 & 2: Shared endpoint (`max_connections = None`) and exclusive endpoint (`max_connections = Some(1)`).
    for finite_cap in [false, true] {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let saw_early_data_header = Arc::new(AtomicBool::new(false));
        let conn_zero_rtt_flags = Arc::new(parking_lot::Mutex::new(Vec::<bool>::new()));
        let req_count = Arc::new(AtomicUsize::new(0));

        let saw_hdr_srv = Arc::clone(&saw_early_data_header);
        let flags_srv = Arc::clone(&conn_zero_rtt_flags);
        let req_srv = Arc::clone(&req_count);
        let server = tokio::spawn(async move {
            // Conn 1: 1-RTT warm-up, then close cleanly so Conn 2 must dial fresh.
            let (conn1, used_0rtt_1) = accept_with_0rtt(&endpoint).await.unwrap();
            flags_srv.lock().push(used_0rtt_1);
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (req1, mut stream1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut stream1).await;
            req_srv.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req1.uri().path(), "/warm");
            stream1
                .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                .await
                .unwrap();
            stream1
                .send_data(Bytes::from_static(b"warm-ok"))
                .await
                .unwrap();
            stream1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"force-reconnect");

            // Conn 2: expects 0-RTT on Req 2 and pooled 1-RTT reuse on Req 3.
            let (conn2, used_0rtt_2) = accept_with_0rtt(&endpoint).await.unwrap();
            flags_srv.lock().push(used_0rtt_2);
            let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
            for expected_path in ["/early", "/reused"] {
                let (req, mut stream) = h3_2
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let _ = drain_request_body(&mut stream).await;
                req_srv.fetch_add(1, Ordering::SeqCst);
                if req.headers().contains_key("early-data") {
                    saw_hdr_srv.store(true, Ordering::SeqCst);
                }
                assert_eq!(req.uri().path(), expected_path);
                stream
                    .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                    .await
                    .unwrap();
                stream
                    .send_data(Bytes::from(format!("ok:{expected_path}")))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_2);
        });

        let mut builder = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true);
        if finite_cap {
            builder = builder
                .pool_max_connections_per_key(1)
                .pool_connection_wait_timeout(Duration::from_secs(2));
        }
        let client = builder.build().unwrap();

        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());
        let r1 = client.get(&url("/warm")).unwrap().send().await.unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        assert_eq!(r1.text().await.unwrap(), "warm-ok");

        // Wait until Conn 1 closes so Conn 2 dials fresh.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let r2 = client.get(&url("/early")).unwrap().send().await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.version(), Version::HTTP_3);
        assert!(
            r2.tls_info().is_some(),
            "finite_cap={finite_cap}: confirmed 0-RTT response must populate tls_info"
        );
        assert_eq!(r2.text().await.unwrap(), "ok:/early");

        // Req 3 must reuse Conn 2 from the pool (published after 1-RTT confirmation).
        let r3 = client.get(&url("/reused")).unwrap().send().await.unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.version(), Version::HTTP_3);
        assert_eq!(r3.text().await.unwrap(), "ok:/reused");

        server.await.unwrap();
        assert_eq!(
            *conn_zero_rtt_flags.lock(),
            vec![false, true],
            "finite_cap={finite_cap}: Conn 1 must be 1-RTT and Conn 2 must use 0-RTT"
        );
        assert!(
            !saw_early_data_header.load(Ordering::SeqCst),
            "RFC 8470 §5.1: direct client MUST NOT emit Early-Data header"
        );
        assert_eq!(req_count.load(Ordering::SeqCst), 3);
    }

    // 3: Alt-Svc upgrade path with 0-RTT.
    {
        let (tcp_listener, tokio_udp) = bind_tcp_and_udp().await;
        let port = tcp_listener.local_addr().unwrap().port();
        let std_udp = tokio_udp.into_std().unwrap();
        std_udp.set_nonblocking(false).unwrap();
        let (h3_ep, h3_cert, _h3_key) =
            server_endpoint_with_zero_rtt(std_udp, loopback_server_transport(), u32::MAX);
        let h3_addr = h3_ep.local_addr().unwrap();

        let (tcp_addr, tcp_cert, _tcp_counter) = tls_server_on_listener(
            tcp_listener,
            &[b"h2", b"http/1.1"],
            move |_req| async move {
                let mut resp = Response::new(Full::new(Bytes::from_static(b"tcp-alt-svc")));
                resp.headers_mut().insert(
                    ALT_SVC,
                    HeaderValue::from_str(&format!(r#"h3=":{port}"; ma=600"#)).unwrap(),
                );
                Ok::<_, Infallible>(resp)
            },
        )
        .await;

        let flags = Arc::new(parking_lot::Mutex::new(Vec::<bool>::new()));
        let flags_srv = Arc::clone(&flags);
        let h3_server = tokio::spawn(async move {
            // H3 Conn 1: 1-RTT via Alt-Svc, then close.
            let (conn1, z1) = accept_with_0rtt(&h3_ep).await.unwrap();
            flags_srv.lock().push(z1);
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.send_data(Bytes::from_static(b"alt-1rtt")).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"reconnect-alt");

            // H3 Conn 2: 0-RTT via Alt-Svc.
            let (conn2, z2) = accept_with_0rtt(&h3_ep).await.unwrap();
            flags_srv.lock().push(z2);
            let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
            let (_, mut s2) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s2).await;
            s2.send_response(Response::new(())).await.unwrap();
            s2.send_data(Bytes::from_static(b"alt-0rtt")).await.unwrap();
            s2.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_2);
        });

        let client = TokioClient::builder()
            .tls(RustlsConnector::with_extra_roots(&[
                Certificate::from_der(tcp_cert.to_vec()),
                Certificate::from_der(h3_cert.to_vec()),
            ]))
            .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![tcp_addr]) })
            .http3(aioduct::Http3Mode::AltSvc)
            .h3_zero_rtt(true)
            .http3_config(loopback_quic_config())
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("https://localhost:{}/alt", h3_addr.port());

        let r0 = client.get(&url).unwrap().send().await.unwrap();
        assert_ne!(r0.version(), Version::HTTP_3);
        assert_eq!(r0.text().await.unwrap(), "tcp-alt-svc");

        let r1 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(r1.version(), Version::HTTP_3);
        assert_eq!(r1.text().await.unwrap(), "alt-1rtt");

        tokio::time::sleep(Duration::from_millis(120)).await;

        let r2 = client.get(&url).unwrap().send().await.unwrap();
        assert_eq!(r2.version(), Version::HTTP_3);
        assert_eq!(r2.text().await.unwrap(), "alt-0rtt");

        h3_server.await.unwrap();
        assert_eq!(*flags.lock(), vec![false, true]);
    }
}

#[tokio::test]
async fn h3_zero_rtt_rejection_recovers_transparently_on_same_1rtt_connection() {
    install_crypto_provider();
    let (endpoint, addr, cert_der, key_der) = start_zero_rtt_endpoint(u32::MAX);
    let cert_for_reject = cert_der.clone();

    let total_conns = Arc::new(AtomicUsize::new(0));
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let conns_srv = Arc::clone(&total_conns);
    let reqs_srv = Arc::clone(&total_reqs);

    let server = tokio::spawn(async move {
        // Conn 1: issue 0-RTT ticket, serve warm-up, then swap ServerConfig to reject 0-RTT.
        let (conn1, used_0rtt_1) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(!used_0rtt_1);
        conns_srv.fetch_add(1, Ordering::SeqCst);
        let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
        let (_, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s1).await;
        reqs_srv.fetch_add(1, Ordering::SeqCst);
        s1.send_response(Response::new(())).await.unwrap();
        s1.send_data(Bytes::from_static(b"warm")).await.unwrap();
        s1.finish().await.unwrap();
        settle_ticket_delivery().await;

        // Reject 0-RTT on Conn 2 (max_early_data_size = 0) while completing 1-RTT.
        let reject_cfg =
            server_config_with_cert(cert_for_reject, key_der, loopback_server_transport(), 0);
        endpoint.set_server_config(Some(Arc::new(reject_cfg)));
        conn1.close(Code::H3_NO_ERROR.into(), b"rotate-reject-0rtt");

        // Conn 2: client attempts 0-RTT, server rejects early data, client must
        // reopen control stream + retry GET transparently on THIS SAME connection.
        let (conn2, used_0rtt_2) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(!used_0rtt_2, "Conn 2 must reject 0-RTT");
        conns_srv.fetch_add(1, Ordering::SeqCst);
        let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
        let (req2, mut s2) = h3_2
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s2).await;
        reqs_srv.fetch_add(1, Ordering::SeqCst);
        assert_eq!(req2.method(), Method::GET);
        assert_eq!(req2.uri().path(), "/recover");
        s2.send_response(Response::new(())).await.unwrap();
        s2.send_data(Bytes::from_static(b"recovered-on-1rtt"))
            .await
            .unwrap();
        s2.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3_2);
    });

    // Deliberately NO RetryConfig and single in-flight stream cap (verifies H3Lease_1 refund).
    let client = build_trusted_client_builder(&cert_der, addr)
        .http3(aioduct::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .pool_max_in_flight_requests_per_connection(1)
        .build()
        .unwrap();

    let r1 = client
        .get(&format!("https://localhost:{}/warm", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r1.text().await.unwrap(), "warm");

    tokio::time::sleep(Duration::from_millis(120)).await;

    let r2 = client
        .get(&format!("https://localhost:{}/recover", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.version(), Version::HTTP_3);
    assert!(r2.tls_info().is_some());
    assert_eq!(r2.text().await.unwrap(), "recovered-on-1rtt");

    server.await.unwrap();
    assert_eq!(
        total_conns.load(Ordering::SeqCst),
        2,
        "0-RTT rejection must retry on the SAME 1-RTT connection"
    );
    assert_eq!(total_reqs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn h3_zero_rtt_425_too_early_retries_once_at_1rtt_and_preserves_retry_budget() {
    //= references/rfc/rfc8470.txt#section-5.2
    //# A 425 (Too Early) status code indicates that the server is unwilling
    //# to risk processing a request that might be replayed.
    //#
    //# User agents that send a request in early data are expected to retry
    //# the request when receiving a 425 (Too Early) response status code.  A
    //# user agent SHOULD retry automatically, but any retries MUST NOT be
    //# sent in early data.
    install_crypto_provider();

    // Case A & B: 0-RTT receives 425 Too Early -> automatic 1-RTT retry on SAME
    // connection (without burning RetryConfig::max_retries!) -> 503 on 1-RTT ->
    // RetryConfig executes its 1 configured retry -> 200.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let req_conn_ids = Arc::new(parking_lot::Mutex::new(Vec::<usize>::new()));
        let req_conn_srv = Arc::clone(&req_conn_ids);

        let server = tokio::spawn(async move {
            let (conn1, z1) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(!z1);
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            // Conn 2 accepts 0-RTT and handles:
            //   req 1 (0-RTT) -> 425 Too Early
            //   req 2 (auto 1-RTT retry on SAME Conn 2) -> 503 Service Unavailable
            //   req 3 (RetryConfig retry #1, either on Conn 2 or fresh Conn 3 since
            //          RetryConfig drops unread 503 bodies) -> 200 OK
            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2, "Conn 2 must accept 0-RTT");
            let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
            for (status, body) in [
                (StatusCode::TOO_EARLY, b"too-early".as_slice()),
                (StatusCode::SERVICE_UNAVAILABLE, b"busy".as_slice()),
            ] {
                let (_, mut s) = h3_2
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let _ = drain_request_body(&mut s).await;
                req_conn_srv.lock().push(2);
                s.send_response(Response::builder().status(status).body(()).unwrap())
                    .await
                    .unwrap();
                s.send_data(Bytes::copy_from_slice(body)).await.unwrap();
                s.finish().await.unwrap();
            }

            // Serve RetryConfig retry #1 on whichever connection it arrives on
            // (reused Conn 2 or newly dialed Conn 3).
            let mut final_h3 = None;
            tokio::select! {
                accepted = h3_2.accept() => {
                    if let Ok(Some(resolver)) = accepted {
                        let (_, mut s) = resolver.resolve_request().await.unwrap();
                        let _ = drain_request_body(&mut s).await;
                        req_conn_srv.lock().push(2);
                        s.send_response(Response::new(())).await.unwrap();
                        s.send_data(Bytes::from_static(b"finally-ok")).await.unwrap();
                        s.finish().await.unwrap();
                    } else {
                        let (conn3, _) = accept_with_0rtt(&endpoint).await.unwrap();
                        let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
                        let (_, mut s) = h3_3
                            .accept()
                            .await
                            .unwrap()
                            .unwrap()
                            .resolve_request()
                            .await
                            .unwrap();
                        let _ = drain_request_body(&mut s).await;
                        req_conn_srv.lock().push(3);
                        s.send_response(Response::new(())).await.unwrap();
                        s.send_data(Bytes::from_static(b"finally-ok")).await.unwrap();
                        s.finish().await.unwrap();
                        final_h3 = Some(h3_3);
                    }
                }
                conn3 = accept_with_0rtt(&endpoint) => {
                    let (conn3, _) = conn3.unwrap();
                    let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
                    let (_, mut s) = h3_3
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    let _ = drain_request_body(&mut s).await;
                    req_conn_srv.lock().push(3);
                    s.send_response(Response::new(())).await.unwrap();
                    s.send_data(Bytes::from_static(b"finally-ok")).await.unwrap();
                    s.finish().await.unwrap();
                    final_h3 = Some(h3_3);
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(final_h3);
            drop(h3_2);
        });

        let retry_cfg = RetryConfig::default()
            .max_retries(1)
            .initial_backoff(Duration::from_millis(5))
            .max_backoff(Duration::from_millis(5));
        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .retry(retry_cfg)
            .build()
            .unwrap();

        let _ = client
            .get(&format!("https://localhost:{}/warm", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let resp = client
            .get(&format!("https://localhost:{}/work", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "finally-ok");

        server.await.unwrap();
        let conn_ids = req_conn_ids.lock();
        assert_eq!(conn_ids.len(), 3, "expected 425 + 503 + 200 exchanges");
        assert_eq!(
            (conn_ids[0], conn_ids[1]),
            (2, 2),
            "automatic 425 1-RTT retry must reuse the confirmed 1-RTT connection Conn 2"
        );
    }

    // Case C & D:
    // - Double 425 (both 0-RTT and 1-RTT return 425) stops after 1 automatic retry and returns 425.
    // - Non-0-RTT 425 (when request was sent at 1-RTT) is NEVER auto-retried.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let double_425_count = Arc::new(AtomicUsize::new(0));
        let post_425_count = Arc::new(AtomicUsize::new(0));
        let d_srv = Arc::clone(&double_425_count);
        let p_srv = Arc::clone(&post_425_count);

        let server = tokio::spawn(async move {
            let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2);
            let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
            // 2 requests for /always-425 (0-RTT + 1 automatic 1-RTT retry) + 1 request for /1rtt-425
            for _ in 0..3 {
                let (req, mut s) = h3_2
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let _ = drain_request_body(&mut s).await;
                match req.uri().path() {
                    "/always-425" => {
                        d_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    "/1rtt-425" => {
                        p_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    other => panic!("unexpected path {other}"),
                }
                s.send_response(
                    Response::builder()
                        .status(StatusCode::TOO_EARLY)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s.finish().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_2);
        });

        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .build()
            .unwrap();

        let _ = client
            .get(&format!("https://localhost:{}/warm", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let r_double = client
            .get(&format!("https://localhost:{}/always-425", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r_double.status(), StatusCode::TOO_EARLY);
        let _ = r_double.bytes().await.unwrap();

        // Now Conn 2 is already confirmed 1-RTT; a GET receiving 425 at 1-RTT must NOT auto-retry.
        let r_1rtt = client
            .get(&format!("https://localhost:{}/1rtt-425", addr.port()))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(r_1rtt.status(), StatusCode::TOO_EARLY);
        let _ = r_1rtt.bytes().await.unwrap();

        server.await.unwrap();
        assert_eq!(
            double_425_count.load(Ordering::SeqCst),
            2,
            "0-RTT 425 must retry exactly once"
        );
        assert_eq!(
            post_425_count.load(Ordering::SeqCst),
            1,
            "non-0-RTT 425 must never auto-retry"
        );
    }
}

#[tokio::test]
async fn h3_zero_rtt_never_sends_unsafe_methods_oneshot_bodies_or_publishes_early() {
    install_crypto_provider();

    // Part A: Unsafe methods (POST, PUT, DELETE, PATCH) and streaming OneShot GET never use 0-RTT.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let observed = Arc::new(parking_lot::Mutex::new(Vec::<(String, bool)>::new()));
        let obs_srv = Arc::clone(&observed);

        let server = tokio::spawn(async move {
            // Warm-up + 5 separate fresh connections (one per gated request).
            for idx in 0..6 {
                let (conn, used_0rtt) = accept_with_0rtt(&endpoint).await.unwrap();
                let mut h3 = ServerConnection::new(conn.clone()).await.unwrap();
                let (req, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let _ = drain_request_body(&mut stream).await;
                obs_srv
                    .lock()
                    .push((format!("{} {}", req.method(), req.uri().path()), used_0rtt));
                stream.send_response(Response::new(())).await.unwrap();
                stream.finish().await.unwrap();
                if idx == 0 {
                    settle_ticket_delivery().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                conn.close(Code::H3_NO_ERROR.into(), b"next");
            }
        });

        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        for (method, path, body) in [
            (Method::POST, "/post", Some("payload")),
            (Method::PUT, "/put", Some("payload")),
            (Method::DELETE, "/delete", None),
            (Method::PATCH, "/patch", Some("patch")),
        ] {
            let mut rb = client.request(method, &url(path)).unwrap();
            if let Some(b) = body {
                rb = rb.body(b);
            }
            let r = rb.send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        // Streaming OneShot GET body must never enter 0-RTT.
        let one_shot = StreamingBody::new(StreamBody::new(futures_util::stream::iter(vec![Ok::<
            _,
            std::io::Error,
        >(
            Frame::data(Bytes::from_static(b"streamed")),
        )])));
        let r = client
            .get(&url("/oneshot-get"))
            .unwrap()
            .body_stream(one_shot)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        server.await.unwrap();
        let log = observed.lock();
        assert_eq!(log.len(), 6);
        for (desc, used_0rtt) in log.iter().skip(1) {
            assert!(
                !used_0rtt,
                "RFC 8470 §4 violation: `{desc}` must NEVER attempt 0-RTT"
            );
        }
    }

    // Part B: Concurrent POST cannot check out an unconfirmed 0-RTT connection before
    // 1-RTT completes (uses a delaying UDP proxy on the server's reply flight for Conn 2).
    {
        let (endpoint, real_addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let proxy_sock = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_sock.local_addr().unwrap();
        let delay_replies = Arc::new(AtomicBool::new(false));

        let proxy_delay = Arc::clone(&delay_replies);
        let proxy_in = Arc::clone(&proxy_sock);
        let proxy_task = tokio::spawn(async move {
            let mut client_peer: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = proxy_in.recv_from(&mut buf).await else {
                    break;
                };
                let pkt = buf[..n].to_vec();
                if from == real_addr {
                    if let Some(dst) = client_peer {
                        let sock = Arc::clone(&proxy_in);
                        let should_delay = proxy_delay.load(Ordering::Acquire);
                        tokio::spawn(async move {
                            if should_delay {
                                tokio::time::sleep(Duration::from_millis(160)).await;
                            }
                            let _ = sock.send_to(&pkt, dst).await;
                        });
                    }
                } else {
                    client_peer = Some(from);
                    let _ = proxy_in.send_to(&pkt, real_addr).await;
                }
            }
        });

        let post_saw_0rtt = Arc::new(AtomicBool::new(true));
        let post_flag = Arc::clone(&post_saw_0rtt);
        let delay_ctl = Arc::clone(&delay_replies);
        let server = tokio::spawn(async move {
            // Conn 1: warm-up
            let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            // Enable reply delay so Conn 2 stays unconfirmed in 0-RTT while POST starts.
            delay_ctl.store(true, Ordering::Release);

            // Accept Conn 2 (0-RTT GET) and Conn 3 (concurrent 1-RTT POST) in parallel.
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (conn, used_0rtt) = accept_with_0rtt(&endpoint).await.unwrap();
                let post_flag = Arc::clone(&post_flag);
                tasks.push(tokio::spawn(async move {
                    let mut h3 = ServerConnection::new(conn).await.unwrap();
                    let (req, mut s) = h3
                        .accept()
                        .await
                        .unwrap()
                        .unwrap()
                        .resolve_request()
                        .await
                        .unwrap();
                    let _ = drain_request_body(&mut s).await;
                    if req.method() == Method::POST {
                        post_flag.store(used_0rtt, Ordering::SeqCst);
                    }
                    s.send_response(Response::new(())).await.unwrap();
                    s.send_data(Bytes::from(req.method().as_str().to_owned()))
                        .await
                        .unwrap();
                    s.finish().await.unwrap();
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    drop(h3);
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        });

        let client = build_trusted_client_builder(&cert_der, proxy_addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", proxy_addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let get_fut = client.get(&url("/concurrent-get")).unwrap().send();
        let post_fut = async {
            // Give GET time to enter 0-RTT while server replies are delayed by 160ms.
            tokio::time::sleep(Duration::from_millis(30)).await;
            client
                .post(&url("/concurrent-post"))
                .unwrap()
                .body("unsafe")
                .send()
                .await
        };
        let (r_get, r_post) = tokio::join!(get_fut, post_fut);
        assert_eq!(r_get.unwrap().text().await.unwrap(), "GET");
        assert_eq!(r_post.unwrap().text().await.unwrap(), "POST");

        server.await.unwrap();
        proxy_task.abort();
        assert!(
            !post_saw_0rtt.load(Ordering::SeqCst),
            "concurrent POST must NOT share an unconfirmed 0-RTT connection"
        );
    }
}

#[tokio::test]
async fn h3_zero_rtt_post_handshake_settings_violation_enforces_rfc9114_and_rfc9204() {
    install_crypto_provider();

    type SettingsCase<'a> = (&'a str, &'a [(u64, u64)], &'a [(u64, u64)], u64);
    let cases: &[SettingsCase<'_>] = &[
        (
            "rfc9114-reduced-max-field-section-size",
            &[(0x06, 32_768)],
            &[(0x06, 4_096)],
            HttpProtocolError::H3_SETTINGS_ERROR,
        ),
        (
            "rfc9114-omitted-max-field-section-size",
            &[(0x06, 32_768)],
            &[],
            HttpProtocolError::H3_SETTINGS_ERROR,
        ),
        (
            "rfc9204-altered-qpack-max-table-capacity",
            &[(0x01, 4_096)],
            &[(0x01, 8_192)],
            HttpProtocolError::QPACK_DECODER_STREAM_ERROR,
        ),
        (
            "rfc9204-omitted-qpack-max-table-capacity",
            &[(0x01, 4_096)],
            &[],
            HttpProtocolError::QPACK_DECODER_STREAM_ERROR,
        ),
    ];

    for &(case_name, settings1, settings2, expected_code) in cases {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let payload1 = encode_settings_pairs(settings1);
        let payload2 = encode_settings_pairs(settings2);

        let server = tokio::spawn(async move {
            // Conn 1: 1-RTT with settings1 -> warms ZeroRttStore.
            let (conn1, z1) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(!z1);
            let mut h3_1 = ServerConnection::new_with_settings(conn1.clone(), &payload1)
                .await
                .unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            // Conn 2: accepts 0-RTT but sends incompatible settings2!
            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2, "{case_name}: Conn 2 must accept 0-RTT");
            let mut h3_2 = ServerConnection::new_with_settings(conn2.clone(), &payload2)
                .await
                .unwrap();
            if let Ok(Some(resolver)) = h3_2.accept().await
                && let Ok((_, mut s2)) = resolver.resolve_request().await
            {
                let _ = drain_request_body(&mut s2).await;
                let _ = s2.send_response(Response::new(())).await;
                let _ = s2.finish().await;
            }
            let _ = conn2.closed().await;

            // Conn 3: client invalidated ZeroRttStore -> MUST dial 1-RTT and succeed!
            let (conn3, z3) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(!z3, "{case_name}: Conn 3 after invalidation must be 1-RTT");
            let mut h3_3 = ServerConnection::new_with_settings(conn3, &payload2)
                .await
                .unwrap();
            let (_, mut s3) = h3_3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s3).await;
            s3.send_response(Response::new(())).await.unwrap();
            s3.send_data(Bytes::from_static(b"after-invalidation-ok"))
                .await
                .unwrap();
            s3.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_3);
        });

        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let r1 = client.get(&url("/warm")).unwrap().send().await.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let _ = r1.bytes().await.unwrap();

        tokio::time::sleep(Duration::from_millis(120)).await;

        let err = client
            .get(&url("/violate"))
            .unwrap()
            .send()
            .await
            .expect_err(&format!(
                "{case_name}: incompatible 0-RTT SETTINGS must fail"
            ));
        assert!(
            matches!(
                err.http_protocol(),
                Some(HttpProtocolError::Http3Connection { code: Some(code), .. })
                    if *code == expected_code
            ),
            "{case_name}: expected H3 error code {expected_code:#x}, got {err:?}"
        );

        let r3 = client.get(&url("/after")).unwrap().send().await.unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
        assert_eq!(r3.text().await.unwrap(), "after-invalidation-ok");

        server.await.unwrap();
    }
}

#[tokio::test]
async fn h3_zero_rtt_session_store_is_isolated_from_tcp_tls() {
    //= references/rfc/rfc9001.txt#section-4.6
    //# To ensure that the same information is available to both endpoints,
    //# all information used to establish 0-RTT comes from the same
    //# connection.  Endpoints cannot selectively disregard information that
    //# might alter the sending or processing of 0-RTT.
    install_crypto_provider();
    let (tcp_listener, tokio_udp) = bind_tcp_and_udp().await;
    let port = tcp_listener.local_addr().unwrap().port();
    let std_udp = tokio_udp.into_std().unwrap();
    std_udp.set_nonblocking(false).unwrap();

    let (h3_ep, h3_cert, _h3_key) =
        server_endpoint_with_zero_rtt(std_udp, loopback_server_transport(), u32::MAX);
    let (tcp_addr, tcp_cert, _tcp_counter) =
        tls_server_on_listener(tcp_listener, &[b"h2", b"http/1.1"], |_req| async {
            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                b"tcp-tls-warm",
            ))))
        })
        .await;

    let first_h3_was_0rtt = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&first_h3_was_0rtt);
    let h3_server = tokio::spawn(async move {
        let (conn1, z1) = accept_with_0rtt(&h3_ep).await.unwrap();
        flag.store(z1, Ordering::SeqCst);
        let mut h3 = ServerConnection::new(conn1).await.unwrap();
        let (_, mut s1) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s1).await;
        s1.send_response(Response::new(())).await.unwrap();
        s1.send_data(Bytes::from_static(b"h3-first")).await.unwrap();
        s1.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3);
    });

    let client = TokioClient::builder()
        .tls(RustlsConnector::with_extra_roots(&[
            Certificate::from_der(tcp_cert.to_vec()),
            Certificate::from_der(h3_cert.to_vec()),
        ]))
        .resolver(move |_: aioduct::ResolveRequest| async move { Ok(vec![tcp_addr]) })
        .http3(aioduct::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .http3_config(loopback_quic_config())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Warm TCP TLS 1.3 first via explicit HTTP/2 to the exact same host:port.
    let tcp_resp = client
        .get(&format!("https://localhost:{port}/tcp"))
        .unwrap()
        .version(Version::HTTP_2)
        .send()
        .await
        .unwrap();
    assert_eq!(tcp_resp.version(), Version::HTTP_2);
    assert_eq!(tcp_resp.text().await.unwrap(), "tcp-tls-warm");

    // First HTTP/3 request MUST NOT use any TCP TLS ticket (RFC 9001 §4.6).
    let h3_resp = client
        .get(&format!("https://localhost:{port}/h3"))
        .unwrap()
        .send()
        .await
        .unwrap();
    assert_eq!(h3_resp.version(), Version::HTTP_3);
    assert_eq!(h3_resp.text().await.unwrap(), "h3-first");

    h3_server.await.unwrap();
    assert!(
        !first_h3_was_0rtt.load(Ordering::SeqCst),
        "TCP TLS 1.3 ticket must never bleed into QUIC 0-RTT"
    );
}

#[tokio::test]
async fn h3_zero_rtt_resigns_rfc9421_signatures_on_rejection_and_425() {
    install_crypto_provider();
    let (endpoint, addr, cert_der, key_der) = start_zero_rtt_endpoint(u32::MAX);
    let cert_for_reject = cert_der.clone();

    let seen_sigs = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_sigs);

    let server = tokio::spawn(async move {
        // Conn 1: warm-up
        let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
        let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
        let (req1, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s1).await;
        seen_srv
            .lock()
            .push(req1.headers()["signature"].to_str().unwrap().to_owned());
        s1.send_response(Response::new(())).await.unwrap();
        s1.finish().await.unwrap();
        settle_ticket_delivery().await;
        conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

        // Conn 2: accepts 0-RTT, returns 425 Too Early to first request, 200 to retried 1-RTT request.
        let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(z2);
        let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
        for status in [StatusCode::TOO_EARLY, StatusCode::OK] {
            let (req, mut s) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s).await;
            seen_srv
                .lock()
                .push(req.headers()["signature"].to_str().unwrap().to_owned());
            s.send_response(Response::builder().status(status).body(()).unwrap())
                .await
                .unwrap();
            s.finish().await.unwrap();
        }
        settle_ticket_delivery().await;

        // Swap config to reject 0-RTT on Conn 3.
        let reject_cfg =
            server_config_with_cert(cert_for_reject, key_der, loopback_server_transport(), 0);
        endpoint.set_server_config(Some(Arc::new(reject_cfg)));
        conn2.close(Code::H3_NO_ERROR.into(), b"reject-next");

        // Conn 3: rejects 0-RTT -> receives re-signed 1-RTT request.
        let (conn3, z3) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(!z3);
        let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
        let (req3, mut s3) = h3_3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s3).await;
        seen_srv
            .lock()
            .push(req3.headers()["signature"].to_str().unwrap().to_owned());
        s3.send_response(Response::new(())).await.unwrap();
        s3.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3_3);
    });

    let sign_calls = Arc::new(AtomicUsize::new(0));
    let sign_counter = Arc::clone(&sign_calls);
    let sig_cfg = MessageSignatureConfig::new("sig1")
        .unwrap()
        .component(MessageSignatureComponent::method())
        .component(MessageSignatureComponent::request_target());
    let signer = move |_base: &[u8]| {
        let n = sign_counter.fetch_add(1, Ordering::SeqCst) + 1;
        Ok::<_, AioductError>(format!("sig-attempt-{n}").into_bytes())
    };

    let client = build_trusted_client_builder(&cert_der, addr)
        .http3(aioduct::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .message_signature(sig_cfg, signer)
        .build()
        .unwrap();
    let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

    let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let r425 = client.get(&url("/425")).unwrap().send().await.unwrap();
    assert_eq!(r425.status(), StatusCode::OK);
    let _ = r425.bytes().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let rrej = client.get(&url("/rej")).unwrap().send().await.unwrap();
    assert_eq!(rrej.status(), StatusCode::OK);
    let _ = rrej.bytes().await.unwrap();

    server.await.unwrap();
    let sigs = seen_sigs.lock();
    assert_eq!(sigs.len(), 4);
    // 425 retry re-signed (sig #2 != sig #3) and 0-RTT rejection re-signed (sign_calls >= 5).
    assert_ne!(sigs[1], sigs[2], "425 1-RTT retry must re-sign RFC 9421");
    assert!(
        sign_calls.load(Ordering::SeqCst) >= 5,
        "expected fresh RFC 9421 signature on both 425 and 0-RTT rejection retries, got {} calls",
        sign_calls.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn h3_zero_rtt_forward_builder_never_initiates_0rtt_and_preserves_early_data_and_425() {
    //= references/rfc/rfc8470.txt#section-5.1
    //# An intermediary MUST NOT remove this header field if it is present in
    //# a request.  Early-Data MUST NOT appear in a Connection header field.
    install_crypto_provider();
    let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);

    let fwd_used_0rtt = Arc::new(AtomicBool::new(true));
    let fwd_saw_early_hdr = Arc::new(AtomicBool::new(false));
    let fwd_req_count = Arc::new(AtomicUsize::new(0));
    let f0 = Arc::clone(&fwd_used_0rtt);
    let fh = Arc::clone(&fwd_saw_early_hdr);
    let fc = Arc::clone(&fwd_req_count);

    let server = tokio::spawn(async move {
        // Conn 1: warm ZeroRttStore via direct GET, then close.
        let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
        let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
        let (_, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s1).await;
        s1.send_response(Response::new(())).await.unwrap();
        s1.finish().await.unwrap();
        settle_ticket_delivery().await;
        conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

        // Conn 2: ForwardBuilder request -> MUST be 1-RTT, MUST preserve inbound `Early-Data: 1`,
        // and when upstream returns `425 Too Early`, MUST NOT auto-retry.
        let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
        f0.store(z2, Ordering::SeqCst);
        let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
        let (req2, mut s2) = h3_2
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s2).await;
        fc.fetch_add(1, Ordering::SeqCst);
        fh.store(
            req2.headers().get("early-data").is_some_and(|v| v == "1"),
            Ordering::SeqCst,
        );
        s2.send_response(
            Response::builder()
                .status(StatusCode::TOO_EARLY)
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
        s2.send_data(Bytes::from_static(b"upstream-425"))
            .await
            .unwrap();
        s2.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        drop(h3_2);
    });

    let client = build_trusted_client_builder(&cert_der, addr)
        .http3(aioduct::Http3Mode::Strict)
        .h3_zero_rtt(true)
        .build()
        .unwrap();

    let _ = client
        .get(&format!("https://localhost:{}/warm", addr.port()))
        .unwrap()
        .send()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let inbound = Request::builder()
        .method(Method::GET)
        .uri("/forwarded")
        .header("host", format!("localhost:{}", addr.port()))
        // RFC 8470 §5.1: even if a client erroneously nominates `early-data` in
        // `Connection`, an intermediary MUST NOT remove `Early-Data: 1`.
        .header("connection", "early-data")
        .header("early-data", "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let upstream = format!("https://localhost:{}", addr.port());
    let resp = client
        .forward(inbound)
        .upstream(&upstream)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_EARLY);
    // ForwardBuilder translates the upstream HTTP/3 response back to the
    // downstream inbound request's HTTP/1.1 version.
    assert_eq!(resp.version(), Version::HTTP_11);
    assert_eq!(resp.text().await.unwrap(), "upstream-425");

    server.await.unwrap();
    assert!(
        !fwd_used_0rtt.load(Ordering::SeqCst),
        "ForwardBuilder must NOT initiate 0-RTT by default"
    );
    assert!(
        fwd_saw_early_hdr.load(Ordering::SeqCst),
        "ForwardBuilder must preserve inbound Early-Data: 1 header"
    );
    assert_eq!(
        fwd_req_count.load(Ordering::SeqCst),
        1,
        "ForwardBuilder must pass 425 Too Early back without auto-retrying"
    );
}

#[tokio::test]
async fn h3_zero_rtt_connect_timeout_aborts_udp_blackhole_and_allows_slow_headers_after_1rtt() {
    install_crypto_provider();

    // Part A: UDP blackhole after warming 0-RTT aborts promptly with ConnectTimeout.
    {
        let (endpoint, real_addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let proxy_sock = Arc::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_sock.local_addr().unwrap();
        let blackhole = Arc::new(AtomicBool::new(false));

        let bh_flag = Arc::clone(&blackhole);
        let psock = Arc::clone(&proxy_sock);
        let proxy_task = tokio::spawn(async move {
            let mut client_peer: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = psock.recv_from(&mut buf).await else {
                    break;
                };
                if bh_flag.load(Ordering::Acquire) {
                    continue;
                }
                if from == real_addr {
                    if let Some(dst) = client_peer {
                        let _ = psock.send_to(&buf[..n], dst).await;
                    }
                } else {
                    client_peer = Some(from);
                    let _ = psock.send_to(&buf[..n], real_addr).await;
                }
            }
        });

        let server = tokio::spawn(async move {
            let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");
        });

        let client = build_trusted_client_builder(&cert_der, proxy_addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .connect_timeout(Duration::from_millis(180))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", proxy_addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        server.await.unwrap();

        // Enable UDP blackhole before Request 2 attempts 0-RTT.
        blackhole.store(true, Ordering::Release);
        let started = Instant::now();
        let err = client
            .get(&url("/blackholed"))
            .unwrap()
            .send()
            .await
            .expect_err("blackholed 0-RTT must fail with ConnectTimeout");
        let elapsed = started.elapsed();
        assert!(
            matches!(err.inner().unwrap_or(&err), AioductError::ConnectTimeout),
            "expected ConnectTimeout, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "blackholed 0-RTT must honor connect_timeout (elapsed {elapsed:?})"
        );
        proxy_task.abort();
    }

    // Part B: Fast 1-RTT completion disarms connect_timeout so slow response headers succeed.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let server = tokio::spawn(async move {
            let (conn1, _) = accept_with_0rtt(&endpoint).await.unwrap();
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2);
            let mut h3_2 = ServerConnection::new(conn2).await.unwrap();
            let (_, mut s2) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s2).await;
            // Sleep LONGER than connect_timeout (180ms) after 1-RTT handshake has completed.
            tokio::time::sleep(Duration::from_millis(320)).await;
            s2.send_response(Response::new(())).await.unwrap();
            s2.send_data(Bytes::from_static(b"slow-headers-ok"))
                .await
                .unwrap();
            s2.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_2);
        });

        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .connect_timeout(Duration::from_millis(180))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let resp = client.get(&url("/slow")).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "slow-headers-ok");

        server.await.unwrap();
    }
}

#[tokio::test]
async fn h3_zero_rtt_graceful_close_425_retry_config_and_active_slot_accounting() {
    install_crypto_provider();

    // Part A: Server gracefully closes (`H3_NO_ERROR`) immediately after sending
    // compatible `SETTINGS` + `200 OK` on 0-RTT; client MUST NOT discard the
    // valid `200 OK` response during `wait_1rtt_ready()`.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let server = tokio::spawn(async move {
            let (conn1, z1) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(!z1);
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2);
            let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
            let (_, mut s2) = h3_2
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s2).await;
            s2.send_response(Response::new(())).await.unwrap();
            s2.send_data(Bytes::from_static(b"graceful-close-0rtt-ok"))
                .await
                .unwrap();
            s2.finish().await.unwrap();
            // Immediately initiate a graceful H3_NO_ERROR close after flushing.
            tokio::time::sleep(Duration::from_millis(5)).await;
            conn2.close(Code::H3_NO_ERROR.into(), b"done");
            drop(h3_2);
        });

        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .no_connection_reuse()
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let resp = client.get(&url("/once")).unwrap().send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.version(), Version::HTTP_3);
        assert_eq!(resp.text().await.unwrap(), "graceful-close-0rtt-ok");

        server.await.unwrap();
        // Verify active-slot and exchange accounting under `no_connection_reuse`:
        // the closed connection is never pooled, and both `connections` and
        // `in_flight_requests` return cleanly to 0 once QUIC 3*PTO draining finishes.
        assert_eq!(client.pool_stats().reusable_connections, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let stats = client.pool_stats();
            if stats.connections == 0 && stats.in_flight_requests == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pool slots did not drain cleanly under no_connection_reuse: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // Part B: RFC 8470 §5.2 — when `RetryConfig` retries a `425 Too Early`
    // response on a fresh connection, the configured retry MUST NOT use 0-RTT.
    {
        let (endpoint, addr, cert_der, _key_der) = start_zero_rtt_endpoint(u32::MAX);
        let retry_used_0rtt = Arc::new(AtomicBool::new(true));
        let retry_flag = Arc::clone(&retry_used_0rtt);

        let server = tokio::spawn(async move {
            // Conn 1: warm 0-RTT ticket + SETTINGS.
            let (conn1, z1) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(!z1);
            let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
            let (_, mut s1) = h3_1
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s1).await;
            s1.send_response(Response::new(())).await.unwrap();
            s1.finish().await.unwrap();
            settle_ticket_delivery().await;
            conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

            // Conn 2: accepts 0-RTT, returns 425 to 0-RTT AND 425 to auto 1-RTT
            // retry, then closes so RetryConfig's retry must dial a fresh Conn 3.
            let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
            assert!(z2);
            let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
            for _ in 0..2 {
                let (_, mut s) = h3_2
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                let _ = drain_request_body(&mut s).await;
                s.send_response(
                    Response::builder()
                        .status(StatusCode::TOO_EARLY)
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                s.send_data(Bytes::from_static(b"still-early"))
                    .await
                    .unwrap();
                s.finish().await.unwrap();
            }
            settle_ticket_delivery().await;
            conn2.close(Code::H3_NO_ERROR.into(), b"force-fresh-for-retry");

            // Conn 3: RetryConfig's retry of 425 MUST NOT use 0-RTT!
            let (conn3, z3) = accept_with_0rtt(&endpoint).await.unwrap();
            retry_flag.store(z3, Ordering::SeqCst);
            let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
            let (_, mut s3) = h3_3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let _ = drain_request_body(&mut s3).await;
            s3.send_response(Response::new(())).await.unwrap();
            s3.send_data(Bytes::from_static(b"retry-at-1rtt-ok"))
                .await
                .unwrap();
            s3.finish().await.unwrap();
            tokio::time::sleep(Duration::from_millis(40)).await;
            drop(h3_3);
        });

        let retry_cfg = RetryConfig::default()
            .max_retries(1)
            .initial_backoff(Duration::from_millis(120))
            .max_backoff(Duration::from_millis(120));
        let client = build_trusted_client_builder(&cert_der, addr)
            .http3(aioduct::Http3Mode::Strict)
            .h3_zero_rtt(true)
            .retry(retry_cfg)
            .build()
            .unwrap();
        let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

        let _ = client.get(&url("/warm")).unwrap().send().await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        let resp = client
            .get(&url("/retry-425"))
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "retry-at-1rtt-ok");

        server.await.unwrap();
        assert!(
            !retry_used_0rtt.load(Ordering::SeqCst),
            "RFC 8470 §5.2: RetryConfig retry after 425 Too Early MUST NOT use 0-RTT"
        );
    }
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_tokio_h3_zero_rtt_accept_and_reject() {
    install_crypto_provider();
    let rt = aioduct_test_server::peer_runtime();
    let (endpoint, addr, cert_der, key_der) =
        rt.block_on(async { start_zero_rtt_endpoint(u32::MAX) });
    let cert_for_reject = cert_der.clone();

    let server_task = rt.spawn(async move {
        let (conn1, z1) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(!z1);
        let mut h3_1 = ServerConnection::new(conn1.clone()).await.unwrap();
        let (_, mut s1) = h3_1
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s1).await;
        s1.send_response(Response::new(())).await.unwrap();
        s1.finish().await.unwrap();
        settle_ticket_delivery().await;
        conn1.close(Code::H3_NO_ERROR.into(), b"warmed");

        let (conn2, z2) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(z2);
        let mut h3_2 = ServerConnection::new(conn2.clone()).await.unwrap();
        let (_, mut s2) = h3_2
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s2).await;
        s2.send_response(Response::new(())).await.unwrap();
        s2.send_data(Bytes::from_static(b"blocking-0rtt"))
            .await
            .unwrap();
        s2.finish().await.unwrap();
        settle_ticket_delivery().await;

        let reject_cfg =
            server_config_with_cert(cert_for_reject, key_der, loopback_server_transport(), 0);
        endpoint.set_server_config(Some(Arc::new(reject_cfg)));
        conn2.close(Code::H3_NO_ERROR.into(), b"reject");

        let (conn3, z3) = accept_with_0rtt(&endpoint).await.unwrap();
        assert!(!z3);
        let mut h3_3 = ServerConnection::new(conn3).await.unwrap();
        let (_, mut s3) = h3_3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let _ = drain_request_body(&mut s3).await;
        s3.send_response(Response::new(())).await.unwrap();
        s3.send_data(Bytes::from_static(b"blocking-rejected-recovered"))
            .await
            .unwrap();
        s3.finish().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(h3_3);
    });

    let inner = build_trusted_client_builder(&cert_der, addr)
        .http3(aioduct::Http3Mode::Strict)
        .h3_zero_rtt(true)
        // Evict idle connections between blocking calls so each step dials fresh
        // without requiring a background runtime poll while the caller thread sleeps.
        .pool_idle_timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let client = aioduct::BlockingTokioClient::new(inner).unwrap();
    let url = |p: &str| format!("https://localhost:{}{p}", addr.port());

    let r1 = client.get(&url("/warm")).unwrap().send().unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let _ = r1.bytes().unwrap();
    std::thread::sleep(Duration::from_millis(250));

    let r2 = client.get(&url("/early")).unwrap().send().unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.text().unwrap(), "blocking-0rtt");
    std::thread::sleep(Duration::from_millis(250));

    let r3 = client.get(&url("/rej")).unwrap().send().unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.text().unwrap(), "blocking-rejected-recovered");

    rt.block_on(server_task).unwrap();
}
