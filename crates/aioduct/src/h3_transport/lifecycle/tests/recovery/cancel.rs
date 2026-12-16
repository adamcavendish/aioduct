use super::*;
use futures_util::future::join;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_after_driver_returns_the_unread_post() {
    within::<TokioRuntime, _>(Box::pin(cancel_returned::<
        TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
    >()))
    .await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_cancel_after_driver_returns_the_unread_post() {
    within::<TokioRuntime, _>(Box::pin(cancel_returned::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >()))
    .await;
}

async fn cancel_returned<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>() {
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 1);
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = crate::HttpEngine::<R, C>::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let (events, (old, _old_h3, _sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = events.unwrap().into_sse_stream();
    assert!(
        matches!(events.next().await, Some(Ok(crate::SseEvent::Message(m))) if m.data == "first")
    );

    let uri = format!("{origin}/upload").parse().unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let body = request(&uri, Arc::new(()), polls.clone()).into_body();
    let mut post = Box::pin(
        client
            .post(&uri.to_string())
            .unwrap()
            .body_stream(crate::body::StreamingBody::from_box_body(body))
            .send(),
    );
    assert!(futures_util::poll!(&mut post).is_pending());
    let mut next = Box::pin(client.get(&format!("{origin}/queued")).unwrap().send());
    assert!(futures_util::poll!(&mut next).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (1, 2, 1)
    );
    assert!(futures_util::poll!(Box::pin(old.accept_bi())).is_pending());
    old.close(0x100u32.into(), b"return the unopened POST");

    // Poll only the FIFO successor. At cap one its handshake proves the old
    // driver and opening have been disposed. The parked caller still owns the
    // returned body through its recovery channel.
    let incoming = tokio::select! {
        incoming = server.accept() => incoming.unwrap(),
        result = &mut next => panic!("waiter completed before replacement: {result:?}"),
    };
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&polls), 2);
    drop(post);
    assert_eq!(Arc::strong_count(&polls), 1);

    let serve = async {
        let new = incoming.await.unwrap();
        assert_ne!(old.stable_id(), new.stable_id());
        let mut h3 = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(new))
            .await
            .unwrap();
        let (head, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(head.method(), http::Method::GET);
        assert_eq!(head.uri().path(), "/queued");
        assert_eq!(stream.id().into_inner(), 0);
        assert!(stream.recv_data().await.unwrap().is_none());
        stream.send_response(http::Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        h3
    };
    let (response, mut h3) = join(next, serve).await;
    assert!(response.unwrap().bytes().await.unwrap().is_empty());
    assert!(futures_util::poll!(Box::pin(h3.accept())).is_pending());
    assert!(futures_util::poll!(Box::pin(server.accept())).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.waiters, stats.stale_reuse_retries),
        (1, 0, 0)
    );
    assert_eq!(server.stats().accepted_handshakes, 2);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}
