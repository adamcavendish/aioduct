use super::*;
use crate::{SseEvent, TokioClient};
use futures_util::future::join;

#[derive(Clone, Copy)]
enum Budget {
    Total,
    FirstByte,
    ConnectBeforeFirstByte,
}

impl Budget {
    async fn post<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>(
        self,
        client: &crate::HttpEngine<R, C>,
        origin: &str,
        polls: Arc<AtomicUsize>,
        duration: Duration,
    ) -> Result<crate::Response, crate::AioductError> {
        let large = "q".repeat(32768);
        match self {
            Self::Total => {
                let url = format!("{origin}/upload");
                let body = request(&url.parse().unwrap(), Arc::new(()), polls).into_body();
                client
                    .post(&url)
                    .unwrap()
                    .header_str("x-large", &large)
                    .unwrap()
                    .body_stream(crate::body::StreamingBody::from_box_body(body))
                    .timeout(duration)
                    .send()
                    .await
            }
            Self::FirstByte | Self::ConnectBeforeFirstByte => {
                let incoming = http::Request::post("/upload")
                    .header(http::header::HOST, "downstream.example")
                    .header("x-large", large)
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap();
                let post = client.forward(incoming).upstream(origin);
                let post = match self {
                    Self::ConnectBeforeFirstByte => post
                        .connect_timeout(duration)
                        .first_byte_timeout(duration * 3),
                    _ => post.first_byte_timeout(duration),
                };
                post.send().await
            }
        }
    }

    fn assert_expired(self, error: crate::AioductError) {
        let error = error.inner().unwrap_or(&error);
        assert!(
            matches!(
                (self, error),
                (Self::Total, crate::AioductError::Timeout)
                    | (Self::FirstByte, crate::AioductError::ReadTimeout)
                    | (
                        Self::ConnectBeforeFirstByte,
                        crate::AioductError::ConnectTimeout
                    )
            ),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn expired_request_does_not_open_another_h3_stream_after_refusal() {
    within::<TokioRuntime, _>(Box::pin(expired_refusal(false, Budget::Total, true))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_waiting_for_peer_credit_does_not_open_a_stream_after_deadline() {
    within::<TokioRuntime, _>(Box::pin(expired_refusal(true, Budget::Total, false))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_first_byte_budget_stops_refusal_recovery_before_and_during_open() {
    for during_open in [false, true] {
        within::<TokioRuntime, _>(Box::pin(expired_refusal(
            during_open,
            Budget::FirstByte,
            false,
        )))
        .await;
    }
}

async fn expired_refusal(during_open: bool, phase: Budget, can_pause: bool) {
    let server = endpoint(
        Arc::new(quinn::TokioRuntime),
        16,
        if during_open { 2 } else { 4 },
    );
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = TokioClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(4)
        .build()
        .unwrap();
    let (response, (peer, mut h3, mut sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = response.unwrap().into_sse_stream();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "first"));

    let polls = Arc::new(AtomicUsize::new(0));
    let budget = if can_pause {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(100)
    };
    let mut post = Box::pin(phase.post(&client, &origin, polls.clone(), budget));
    let (mut send, mut recv) = tokio::select! {
        result = &mut post => panic!("POST finished before its first HEADERS: {result:?}"),
        stream = peer.accept_bi() => stream.unwrap(),
    };
    assert_eq!(u64::from(recv.id()), 4);
    assert_eq!(
        &recv.read_chunk(1, true).await.unwrap().unwrap().bytes[..],
        &[1]
    );
    if during_open {
        // Quinn can replenish credit as soon as both RESET directions retire,
        // even while these application handles are alive. Leave only the SSE
        // in the target window until the retry is waiting for stream 8.
        peer.set_max_concurrent_bi_streams(1u32.into());
    }
    let rejected = quinn::VarInt::from_u32(0x10b); // H3_REQUEST_REJECTED
    recv.stop(rejected).unwrap();
    send.reset(rejected).unwrap();

    if during_open {
        std::future::poll_fn(|cx| {
            assert!(post.as_mut().poll(cx).is_pending());
            if client.pool_stats().checkout_hits == 2 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        peer.set_max_concurrent_bi_streams(4u32.into());
    }
    // Drive the independent SSE to deliver the refusal/credit while the POST
    // remains parked past its deadline.
    sse.send_data(Bytes::from_static(b"data: still live\n\n"))
        .await
        .unwrap();
    assert!(
        matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "still live")
    );
    if can_pause {
        tokio::time::pause();
    }
    tokio::time::sleep(budget).await;
    let error = post.await.unwrap_err();
    if can_pause {
        tokio::time::resume();
    }
    phase.assert_expired(error);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&polls), 1);

    // Follow up on the live connection. Even an immediately reset retry
    // consumes a stream ID. Inspect the ID of the GET the peer actually reads.
    let get = client.get(&format!("{origin}/next")).unwrap().send();
    let serve = async {
        let mut resets = 0;
        loop {
            let resolved = h3.accept().await.unwrap().unwrap().resolve_request().await;
            match resolved {
                Ok((head, mut stream)) => {
                    assert_eq!(head.uri().path(), "/next");
                    let id = stream.id().into_inner();
                    stream.send_response(http::Response::new(())).await.unwrap();
                    stream.finish().await.unwrap();
                    break (id, resets);
                }
                Err(h3::error::StreamError::RemoteTerminate { code, .. })
                    if code == h3::error::Code::H3_REQUEST_CANCELLED =>
                {
                    resets += 1
                }
                Err(error) => panic!("unexpected request-stream error: {error:?}"),
            }
        }
    };
    let (response, observed) = join(get, serve).await;
    assert!(response.unwrap().bytes().await.unwrap().is_empty());
    assert_eq!(
        observed,
        (8, 0),
        "expired POST consumed a second QUIC stream"
    );
    assert_eq!(
        client.pool_stats().stale_reuse_retries,
        u64::from(during_open)
    );
    sse.finish().await.unwrap();
    assert!(events.next().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_request_does_not_redial_after_h3_goaway() {
    within::<TokioRuntime, _>(Box::pin(goaway_deadline::<
        TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
    >(false, Budget::Total, false)))
    .await;
}

#[tokio::test]
async fn recovery_dns_ready_after_deadline_does_not_start_quic() {
    within::<TokioRuntime, _>(Box::pin(goaway_deadline::<
        TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
    >(true, Budget::Total, true)))
    .await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_recovery_dns_ready_after_deadline_does_not_start_quic() {
    within::<TokioRuntime, _>(Box::pin(goaway_deadline::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >(true, Budget::Total, false)))
    .await;
}

#[tokio::test]
async fn expired_first_byte_budget_stops_goaway_recovery_before_and_during_dns() {
    for during_dns in [false, true] {
        within::<TokioRuntime, _>(Box::pin(goaway_deadline::<
            TokioRuntime,
            crate::runtime::tokio_rt::TcpConnector,
        >(during_dns, Budget::FirstByte, true)))
        .await;
    }
}

#[tokio::test]
async fn parked_recovery_dns_reports_the_earlier_connect_timeout() {
    within::<TokioRuntime, _>(Box::pin(goaway_deadline::<
        TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
    >(true, Budget::ConnectBeforeFirstByte, true)))
    .await;
}

fn shared_endpoint<R, C>(
    client: &crate::HttpEngine<R, C>,
    addr: std::net::SocketAddr,
) -> &quinn::Endpoint {
    let Some(crate::h3_transport::Endpoints::Shared(endpoints)) = &client.core.h3_endpoint else {
        panic!("expected shared H3 endpoint")
    };
    endpoints.for_addr(addr).unwrap()
}

async fn goaway_deadline<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>(
    during_dns: bool,
    phase: Budget,
    can_pause: bool,
) {
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 1);
    let addr = server.local_addr().unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let calls = lookups.clone();
    let (release, gate) = oneshot::channel();
    let gate = std::sync::Mutex::new(Some(gate));
    let client = crate::HttpEngine::<R, C>::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .resolver(move |_: crate::ResolveRequest| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let wait = (call == 1 && during_dns).then(|| gate.lock().unwrap().take().unwrap());
            async move {
                if let Some(wait) = wait {
                    wait.await.unwrap();
                }
                Ok(vec![addr])
            }
        })
        .retry(crate::RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let endpoint = shared_endpoint(&client, addr);
    let origin = format!("https://localhost:{}", addr.port());
    let (response, (_peer, mut h3, mut sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = response.unwrap().into_sse_stream();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "first"));

    let polls = Arc::new(AtomicUsize::new(0));
    let budget = if can_pause {
        Duration::from_millis(200)
    } else {
        Duration::from_millis(100)
    };
    let mut post = Box::pin(phase.post(&client, &origin, polls.clone(), budget));
    assert!(futures_util::poll!(&mut post).is_pending());
    assert_eq!(client.pool_stats().checkout_hits, 1);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    h3.shutdown(1).await.unwrap();
    while client.pool_stats().reusable_connections != 0 {
        tokio::task::yield_now().await;
    }
    if during_dns {
        // Start recovery in budget, then park its caller in the second lookup.
        assert!(futures_util::poll!(&mut post).is_pending());
        assert_eq!(lookups.load(Ordering::SeqCst), 2);
    }
    assert_eq!(endpoint.stats().outgoing_handshakes, 1);
    let parked = match phase {
        Budget::ConnectBeforeFirstByte => budget * 3,
        _ => budget,
    };
    if can_pause {
        tokio::time::pause();
    }
    tokio::time::sleep(parked).await;
    release.send(()).unwrap();
    let error = post.await.unwrap_err();
    if can_pause {
        tokio::time::resume();
    }
    phase.assert_expired(error);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&polls), 1);
    assert_eq!(
        endpoint.stats().outgoing_handshakes,
        1,
        "expired recovery started QUIC"
    );
    let recoveries = u64::from(during_dns);
    assert_eq!(lookups.load(Ordering::SeqCst), 1 + usize::from(during_dns));
    let stats = client.pool_stats();
    assert_eq!(stats.checkout_misses, 1 + recoveries);
    assert_eq!(stats.stale_reuse_retries, recoveries);
    sse.finish().await.unwrap();
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn replacement_dial_does_not_start_a_second_address_after_deadline() {
    for connect_first in [false, true] {
        within::<TokioRuntime, _>(Box::pin(parked_replacement_dial(connect_first))).await;
    }
}

async fn parked_replacement_dial(connect_first: bool) {
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 1);
    let addr = server.local_addr().unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://localhost:{}", addr.port());
    let client = TokioClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .resolve_to_addrs("localhost", &[addr, second.local_addr().unwrap()])
        .retry(crate::RetryConfig::default().max_retries(0))
        .build()
        .unwrap();
    let endpoint = shared_endpoint(&client, addr);
    let (first, (_old, mut h3, mut sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = first.unwrap().into_sse_stream();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "first"));
    assert_eq!(endpoint.stats().outgoing_handshakes, 1);
    let uri: http::Uri = format!("{origin}/upload").parse().unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let body = request(&uri, Arc::new(()), polls.clone()).into_body();
    let budget = Duration::from_millis(350);
    let post = client
        .post(&uri.to_string())
        .unwrap()
        .body_stream(crate::body::StreamingBody::from_box_body(body));
    let post = if connect_first {
        post.connect_timeout(budget).timeout(Duration::from_secs(4))
    } else {
        post.timeout(budget)
    };
    let mut post = Box::pin(post.send());
    assert!(futures_util::poll!(&mut post).is_pending());
    h3.shutdown(1).await.unwrap();
    // Hold the first replacement handshake until both the 250 ms candidate
    // stagger and the original request deadline have elapsed.
    let incoming = tokio::select! {
        incoming = server.accept() => incoming.unwrap(),
        result = &mut post => panic!("POST finished before the first replacement dial: {result:?}"),
    };
    assert_eq!(endpoint.stats().outgoing_handshakes, 2);
    tokio::time::pause();
    tokio::time::sleep(budget).await;
    let error = post.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            (connect_first, error.inner().unwrap_or(&error)),
            (true, crate::AioductError::ConnectTimeout) | (false, crate::AioductError::Timeout)
        ),
        "{error:?}"
    );
    assert_eq!(
        endpoint.stats().outgoing_handshakes,
        2,
        "expired recovery raced another address"
    );
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&polls), 1);
    incoming.ignore();
    sse.finish().await.unwrap();
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn deadline_covers_reconstructed_requests_and_their_async_signer() {
    for (pooled, during_signing) in [(false, false), (true, false), (false, true), (true, true)] {
        within::<TokioRuntime, _>(Box::pin(refused_buffered_post(pooled, during_signing))).await;
    }
}

async fn refused_buffered_post(pooled: bool, during_signing: bool) {
    use crate::{MessageSignatureBase, MessageSignatureComponent, MessageSignatureConfig};
    let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 4);
    let addr = server.local_addr().unwrap();
    let origin = format!("https://{addr}");
    let calls = Arc::new(AtomicUsize::new(0));
    let signing = calls.clone();
    let (started, second_signature) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let gate = std::sync::Mutex::new(Some((started, gate)));
    let config = MessageSignatureConfig::new("sig")
        .unwrap()
        .component(MessageSignatureComponent::path());
    let client = TokioClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .message_signature_async(config, move |base: MessageSignatureBase| {
            let retry = base
                .as_str()
                .lines()
                .any(|line| line == r#""@path": /upload"#)
                && signing.fetch_add(1, Ordering::SeqCst) == 1;
            let gate = retry.then(|| gate.lock().unwrap().take().unwrap());
            async move {
                if let Some((started, gate)) = gate {
                    started.send(()).unwrap();
                    gate.await.unwrap();
                    return Err(crate::AioductError::from(
                        crate::MessageSignatureError::Signer("late signature".into()),
                    ));
                }
                Ok(b"signed".to_vec())
            }
        })
        .build()
        .unwrap();
    let endpoint = shared_endpoint(&client, addr);
    let mut warm = None;
    if pooled {
        let (response, peer) = join(
            client.get(&format!("{origin}/events")).unwrap().send(),
            accept_sse(&server),
        )
        .await;
        warm = Some((response.unwrap(), peer));
    }
    let budget = if pooled {
        Duration::from_millis(250)
    } else {
        // Cold QUIC + TLS 1.3 handshake + H3 setup runs inside the request
        // budget when `!pooled`; keep headroom for instrumented (`llvm-cov`)
        // CI runs while keeping all four sequential cases well under nextest's
        // slow-timeout budget.
        Duration::from_millis(600)
    };
    let mut post = Box::pin(
        client
            .post(&format!("{origin}/upload"))
            .unwrap()
            .body("already read")
            .timeout(budget)
            .send(),
    );
    assert!(futures_util::poll!(&mut post).is_pending());
    let armed_at = tokio::time::Instant::now();
    let receive = async {
        let (conn, h3, resolver) = match &mut warm {
            Some((_, (conn, h3, _))) => (conn.clone(), None, h3.accept().await.unwrap().unwrap()),
            None => {
                let (conn, h3, resolver) =
                    crate::h3_transport::test_peer::accept_request(&server).await;
                (conn, Some(h3), resolver)
            }
        };
        let (head, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(head.uri().path(), "/upload");
        let mut body = Vec::new();
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            use bytes::Buf as _;
            body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
        }
        assert_eq!(body, b"already read");
        assert_eq!(stream.id().into_inner(), if pooled { 4 } else { 0 });
        stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
        (conn, h3)
    };
    let (peer, _h3) = tokio::select! {
        peer = receive => peer,
        result = &mut post => panic!("POST finished before refusal: {result:?}"),
    };
    if during_signing {
        tokio::select! {
            started = second_signature => started.unwrap(),
            result = &mut post => panic!("recovery finished before signing: {result:?}"),
        }
    }
    tokio::time::pause();
    tokio::time::sleep(budget.saturating_sub(armed_at.elapsed()) + Duration::from_millis(25)).await;
    release.send(()).unwrap();
    let error = post.await.unwrap_err();
    tokio::time::resume();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            crate::AioductError::Timeout
        ),
        "{error:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1 + usize::from(during_signing)
    );
    assert_eq!(endpoint.stats().outgoing_handshakes, 1);
    assert_eq!(
        client.pool_stats().stale_reuse_retries,
        u64::from(pooled && during_signing)
    );
    if let Some((_, (_, mut h3, _sse))) = warm {
        let next = client.get(&format!("{origin}/next")).unwrap().send();
        let serve = async {
            let (head, mut stream) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(head.uri().path(), "/next");
            assert_eq!(stream.id().into_inner(), 8);
            stream.send_response(http::Response::new(())).await.unwrap();
            stream.finish().await.unwrap();
        };
        let (response, ()) = join(next, serve).await;
        assert!(response.unwrap().bytes().await.unwrap().is_empty());
    }
    drop(peer);
}

#[tokio::test]
async fn expired_request_still_receives_an_already_complete_h3_response() {
    let work = async {
        let server = endpoint(Arc::new(quinn::TokioRuntime), 16, 2);
        let client = TokioClient::builder()
            .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
            .http3(true)
            .unwrap()
            .build()
            .unwrap();
        let origin = format!("https://{}", server.local_addr().unwrap());
        // Warm the QUIC + HTTP/3 connection outside the request timeout so cold
        // endpoint creation and TLS 1.3 handshake latency (especially under
        // `llvm-cov` instrumentation) cannot exhaust `budget` before `/complete`
        // is even served.
        let (warm, (peer, _control)) = join(
            client.get(&format!("{origin}/warm")).unwrap().send(),
            async {
                let peer = server.accept().await.unwrap().await.unwrap();
                let mut control = peer.open_uni().await.unwrap();
                control.write_all(&[0, 4, 0]).await.unwrap();
                let (mut send, mut recv) = peer.accept_bi().await.unwrap();
                assert!(!recv.read_to_end(4096).await.unwrap().is_empty());
                send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap(); // :status 200
                send.finish().unwrap();
                (peer, control)
            },
        )
        .await;
        assert!(warm.unwrap().bytes().await.unwrap().is_empty());

        let budget = Duration::from_millis(300);
        let url = format!("{origin}/complete");
        let mut get = Box::pin(client.get(&url).unwrap().timeout(budget).send());
        assert!(futures_util::poll!(&mut get).is_pending());
        let armed_at = tokio::time::Instant::now();
        let serve_complete = async {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            assert!(!recv.read_to_end(4096).await.unwrap().is_empty());
            // :status 200, DATA(2), "ok"
            send.write_all(&[1, 3, 0, 0, 0xd9, 0, 2, b'o', b'k'])
                .await
                .unwrap();
            send.finish().unwrap();
            send
        };
        // Park the caller after its request has been opened, before its
        // response is delivered. Keep both peers live through the read.
        let send = tokio::select! { biased;
            send = serve_complete => send,
            result = &mut get => panic!("response observed before the peer finished: {result:?}"),
        };
        assert_eq!(send.stopped().await.unwrap(), None);
        tokio::time::pause();
        tokio::time::sleep(budget.saturating_sub(armed_at.elapsed()) + Duration::from_millis(25))
            .await;
        let response = get.await.unwrap();
        tokio::time::resume();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.bytes().await.unwrap(), "ok");
        assert_eq!(client.pool_stats().checkout_hits, 1);
    };
    within::<TokioRuntime, _>(Box::pin(work)).await;
}
