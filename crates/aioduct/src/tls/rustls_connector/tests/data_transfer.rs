use super::*;

#[tokio::test]
async fn write_and_flush_drain_ciphertext() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let payload = b"hello, world!";
    let n = std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_write(cx, payload))
        .await
        .expect("write should succeed");
    assert_eq!(n, payload.len());

    std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_flush(cx))
        .await
        .expect("flush should succeed");
    assert!(
        !client_tls.tls.wants_write(),
        "no pending ciphertext after flush"
    );
}

#[tokio::test]
async fn shutdown_sends_close_notify() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_shutdown(cx))
        .await
        .expect("shutdown should succeed");
    assert!(
        !client_tls.tls.wants_write(),
        "close_notify must be fully drained"
    );
}

#[tokio::test]
async fn read_pends_when_no_data() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let read_result = tokio::time::timeout(std::time::Duration::from_millis(100), async {
        let mut buf = [0u8; 64];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut buf);
        std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_read(cx, read_buf.unfilled()))
            .await
    })
    .await;
    assert!(
        read_result.is_err(),
        "read with no data should pend, not return immediately"
    );
}

#[tokio::test]
async fn client_write_server_read_roundtrip() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let message = b"ping from client";
    let n = std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_write(cx, message))
        .await
        .unwrap();
    assert_eq!(n, message.len());
    std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_flush(cx))
        .await
        .unwrap();

    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        server_read(&mut srv_conn, &mut server_stream, &mut buf),
    )
    .await
    .expect("server read should not timeout")
    .expect("server read should succeed");
    assert_eq!(&buf[..n], message);
}

#[tokio::test]
async fn server_write_client_read_roundtrip() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let message = b"pong from server";
    server_write(&mut srv_conn, &mut server_stream, message)
        .await
        .unwrap();

    let mut buf = [0u8; 256];
    let mut read_buf = hyper::rt::ReadBuf::new(&mut buf);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_read(cx, read_buf.unfilled()))
            .await
    })
    .await
    .expect("client read should not timeout")
    .expect("client read should succeed");

    let n = read_buf.filled().len();
    assert_eq!(&buf[..n], message);
}

#[tokio::test]
async fn bidirectional_echo() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    for i in 0..3u8 {
        let msg = format!("message {i}");

        let n = std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_write(cx, msg.as_bytes()))
            .await
            .unwrap();
        assert_eq!(n, msg.len());
        std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_flush(cx))
            .await
            .unwrap();

        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            server_read(&mut srv_conn, &mut server_stream, &mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[..n], msg.as_bytes());

        server_write(&mut srv_conn, &mut server_stream, &buf[..n])
            .await
            .unwrap();

        let mut rbuf = [0u8; 256];
        let mut read_buf = hyper::rt::ReadBuf::new(&mut rbuf);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            std::future::poll_fn(|cx| Pin::new(&mut client_tls).poll_read(cx, read_buf.unfilled()))
                .await
        })
        .await
        .unwrap()
        .unwrap();

        let rn = read_buf.filled().len();
        assert_eq!(&rbuf[..rn], msg.as_bytes());
    }
}

#[tokio::test]
async fn poll_read_fills_uninitialized_buffer_across_multiple_tls_records() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    // 64 KiB spans at least four 16 KiB TLS records.
    let payload: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
    server_write(&mut srv_conn, &mut server_stream, &payload)
        .await
        .unwrap();

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut storage = [std::mem::MaybeUninit::uninit(); 64 * 1024];
    let mut read_buf = rt::ReadBuf::uninit(&mut storage);
    match Pin::new(&mut client_tls).poll_read(&mut cx, read_buf.unfilled()) {
        Poll::Ready(Ok(())) => {}
        other => panic!("expected single poll to fill ready TLS records, got {other:?}"),
    }
    assert_eq!(read_buf.filled(), payload.as_slice());
}

#[tokio::test]
async fn poll_read_returns_available_plaintext_without_waiting_to_fill_buffer() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    server_write(&mut srv_conn, &mut server_stream, b"small-chunk")
        .await
        .unwrap();

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut storage = [0u8; 64 * 1024];
    let mut read_buf = rt::ReadBuf::new(&mut storage);
    match Pin::new(&mut client_tls).poll_read(&mut cx, read_buf.unfilled()) {
        Poll::Ready(Ok(())) => {}
        other => panic!("small ready plaintext must return immediately, got {other:?}"),
    }
    assert_eq!(read_buf.filled(), b"small-chunk");

    let mut next = [0u8; 64];
    let mut next_buf = rt::ReadBuf::new(&mut next);
    assert!(matches!(
        Pin::new(&mut client_tls).poll_read(&mut cx, next_buf.unfilled()),
        Poll::Pending
    ));
}

#[tokio::test]
async fn poll_read_returns_multi_record_plaintext_before_clean_close_notify_eof() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let payload: Vec<u8> = (0..(40 * 1024)).map(|i| (i % 241) as u8).collect();
    server_write(&mut srv_conn, &mut server_stream, &payload)
        .await
        .unwrap();
    srv_conn.send_close_notify();
    while srv_conn.wants_write() {
        std::future::poll_fn(|cx| srv_write_tls(&mut srv_conn, &mut server_stream, cx))
            .await
            .unwrap();
    }
    std::future::poll_fn(|cx| Pin::new(&mut server_stream).poll_flush(cx))
        .await
        .unwrap();
    drop(server_stream);

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut storage = [0u8; 64 * 1024];
    let mut read_buf = rt::ReadBuf::new(&mut storage);
    match Pin::new(&mut client_tls).poll_read(&mut cx, read_buf.unfilled()) {
        Poll::Ready(Ok(())) => {}
        other => panic!("expected buffered multi-record plaintext before EOF, got {other:?}"),
    }
    assert_eq!(read_buf.filled(), payload.as_slice());

    let mut eof = [0u8; 16];
    let mut eof_buf = rt::ReadBuf::new(&mut eof);
    match Pin::new(&mut client_tls).poll_read(&mut cx, eof_buf.unfilled()) {
        Poll::Ready(Ok(())) => assert!(eof_buf.filled().is_empty()),
        other => panic!("expected clean EOF after plaintext drain, got {other:?}"),
    }
}

#[tokio::test]
async fn poll_read_returns_multi_record_plaintext_before_abrupt_truncation() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(128 * 1024);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let payload: Vec<u8> = (0..(40 * 1024)).map(|i| (i % 239) as u8).collect();
    server_write(&mut srv_conn, &mut server_stream, &payload)
        .await
        .unwrap();
    drop(server_stream);
    drop(srv_conn);

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut storage = [0u8; 64 * 1024];
    let mut read_buf = rt::ReadBuf::new(&mut storage);
    match Pin::new(&mut client_tls).poll_read(&mut cx, read_buf.unfilled()) {
        Poll::Ready(Ok(())) => {}
        other => panic!("expected decrypted plaintext before truncation error, got {other:?}"),
    }
    assert_eq!(read_buf.filled(), payload.as_slice());

    let mut eof = [0u8; 16];
    let mut eof_buf = rt::ReadBuf::new(&mut eof);
    match Pin::new(&mut client_tls).poll_read(&mut cx, eof_buf.unfilled()) {
        Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        other => panic!("expected UnexpectedEof after plaintext drain, got {other:?}"),
    }
    assert!(eof_buf.filled().is_empty());
}

#[tokio::test]
async fn poll_read_zero_capacity_buffer_returns_ready_without_reading() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let mut client_tls = client_result.unwrap();

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut empty = [];
    let mut read_buf = rt::ReadBuf::new(&mut empty);
    assert!(matches!(
        Pin::new(&mut client_tls).poll_read(&mut cx, read_buf.unfilled()),
        Poll::Ready(Ok(()))
    ));
}

#[tokio::test]
async fn hyper_h1_coalesces_multi_record_tls_body_beyond_single_record() {
    use http_body_util::BodyExt as _;

    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, mut srv_conn) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    let client_tls = client_result.unwrap();

    let body_len = 512 * 1024;
    let expected: Vec<u8> = (0..body_len).map(|i| (i % 251) as u8).collect();
    let server_body = expected.clone();
    let server_task = tokio::spawn(async move {
        let mut req_buf = [0u8; 1024];
        let _ = server_read(&mut srv_conn, &mut server_stream, &mut req_buf)
            .await
            .unwrap();
        let headers =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n");
        server_write(&mut srv_conn, &mut server_stream, headers.as_bytes())
            .await
            .unwrap();
        for chunk in server_body.chunks(16 * 1024) {
            server_write(&mut srv_conn, &mut server_stream, chunk)
                .await
                .unwrap();
        }
        srv_conn.send_close_notify();
        while srv_conn.wants_write() {
            std::future::poll_fn(|cx| srv_write_tls(&mut srv_conn, &mut server_stream, cx))
                .await
                .unwrap();
        }
        std::future::poll_fn(|cx| Pin::new(&mut server_stream).poll_flush(cx))
            .await
            .unwrap();
        let mut eof = [0u8; 16];
        let _ = server_read(&mut srv_conn, &mut server_stream, &mut eof).await;
    });

    let (mut sender, conn) = hyper::client::conn::http1::handshake(client_tls)
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        conn.await.unwrap();
    });

    let req = http::Request::builder()
        .uri("https://localhost/large")
        .header(http::header::HOST, "localhost")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);

    let mut body = resp.into_body();
    let mut received = Vec::with_capacity(body_len);
    let mut max_frame_len = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap();
        if let Some(data) = frame.data_ref() {
            max_frame_len = max_frame_len.max(data.len());
            received.extend_from_slice(data);
        }
    }

    conn_task.await.unwrap();
    server_task.await.unwrap();

    assert_eq!(received, expected);
    assert!(
        max_frame_len > 16 * 1024,
        "Hyper HTTP/1 read strategy should grow beyond a single 16 KiB TLS record (max frame was {max_frame_len} B)"
    );
}
