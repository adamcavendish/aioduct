use super::*;
use crate::h3_transport::test_peer::accept_request;
use crate::{
    ConnectionObservation, ConnectionObservationEvent, Interest, MessageSignatureComponent,
    MessageSignatureConfig, Observer, RequestBodyEvent, RequestFinish, RequestFinishReason,
    RequestInfo, RequestObservation,
};
use bytes::Buf as _;

#[derive(Default)]
struct RecoveredPostEvents {
    uploads: AtomicUsize,
    finishes: AtomicUsize,
    closes: std::sync::Mutex<Vec<Option<u64>>>,
}

impl Observer for Arc<RecoveredPostEvents> {
    type Context = ();
    type Observation = Self;
    type ConnectionObservation = Self;

    fn begin(&self, info: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        let interest = if info.initial_uri.path() == "/unsent" {
            Interest::REQUEST_BODY | Interest::REQUEST_FINISH
        } else {
            Interest::EMPTY
        };
        (interest, self.clone())
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_LIFECYCLE, self.clone())
    }
}

impl ConnectionObservation for Arc<RecoveredPostEvents> {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::Closed { error, .. } = event {
            let code = error.and_then(|error| match error.root_cause().downcast_ref() {
                Some(h3::error::ConnectionError::Remote(
                    h3::quic::ConnectionErrorIncoming::ApplicationClose { error_code },
                )) => Some(*error_code),
                _ => None,
            });
            self.closes.lock().unwrap().push(code);
        }
    }
}

impl RequestObservation for Arc<RecoveredPostEvents> {
    fn on_request_body(&self, event: &RequestBodyEvent<'_>) {
        assert!(
            matches!(
                event,
                RequestBodyEvent::Ended {
                    attempt: 1,
                    bytes: Some(9),
                    ..
                }
            ),
            "{event:?}"
        );
        self.uploads.fetch_add(1, Ordering::SeqCst);
    }

    fn on_request_finish(&self, event: &RequestFinish<'_>) {
        assert!(
            matches!(event.reason, RequestFinishReason::Ended),
            "{event:?}"
        );
        assert_eq!(event.attempt_count, 1);
        self.finishes.fetch_add(1, Ordering::SeqCst);
    }
}

async fn respond(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    path: &str,
    stream_id: u64,
    large_header: Option<&str>,
) {
    let (head, mut stream) = resolver.resolve_request().await.unwrap();
    assert_eq!(stream.id().into_inner(), stream_id);
    assert_eq!(head.method(), http::Method::POST);
    assert_eq!(head.uri().path(), path);
    if path == "/unsent" {
        assert_eq!(
            head.headers()["signature-input"],
            r#"post=("@method" "@path")"#
        );
        assert_eq!(head.headers()["signature"], "post=:b25jZQ==:");
    }
    assert_eq!(
        head.headers().get("x-large").map(|v| v.as_bytes()),
        large_header.map(str::as_bytes)
    );
    let mut data = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(data, b"only once");
    stream.send_response(http::Response::new(())).await.unwrap();
    stream.finish().await.unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shutdown {
    FinishAfterGoaway,
    CloseAfterGoaway,
    ImmediateClose,
    IdleTimeout,
}

async fn shutdown_during_partial_headers(shutdown: Shutdown) {
    let endpoint = crate::h3_transport::test_peer::endpoint_with_timeout(
        Arc::new(quinn::TokioRuntime),
        16,
        1,
        (shutdown == Shutdown::IdleTimeout).then_some(Duration::from_millis(200)),
    );
    let origin = format!("https://{}", endpoint.local_addr().unwrap());
    let events = Arc::new(RecoveredPostEvents::default());
    let signatures = Arc::new(AtomicUsize::new(0));
    let calls = signatures.clone();
    let config = MessageSignatureConfig::new("post")
        .unwrap()
        .component(MessageSignatureComponent::method())
        .component(MessageSignatureComponent::path());
    let client = crate::TokioClient::builder()
        .observer(events.clone())
        .message_signature(config, move |base: &[u8]| {
            let base = std::str::from_utf8(base).unwrap();
            if base.lines().any(|line| line == r#""@path": /unsent"#) {
                assert!(base.lines().any(|line| line == r#""@method": POST"#));
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(b"once".to_vec())
            } else {
                Ok(b"other".to_vec())
            }
        })
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(true)
        .unwrap()
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(3)
        .pool_connection_wait_timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let post = |path: &str, polls: Arc<AtomicUsize>| {
        let url = format!("{origin}{path}");
        let upload = request(&url.parse().unwrap(), Arc::new(()), polls).into_body();
        client
            .post(&url)
            .unwrap()
            .body_stream(crate::body::StreamingBody::from_box_body(upload))
    };
    let ((peer, mut h3), warm) = futures_util::future::join(
        async {
            let (peer, h3, resolver) = accept_request(&endpoint).await;
            respond(resolver, "/warm", 0, None).await;
            (peer, h3)
        },
        post("/warm", Arc::default()).send(),
    )
    .await;
    warm.unwrap().bytes().await.unwrap();

    let a_polls = Arc::new(AtomicUsize::new(0));
    let b_polls = Arc::new(AtomicUsize::new(0));
    let large = "q".repeat(32768);
    let mut a = Box::pin(
        post("/started", a_polls.clone())
            .header_str("x-large", &large)
            .unwrap()
            .send(),
    );
    // Quinn exposes the stream to the peer after a write. Leave the resolver
    // unpolled so the 4 KiB stream window keeps the large HEADERS incomplete.
    let started = tokio::select! {
        result = &mut a => panic!("POST completed before its headers were read: {result:?}"),
        resolver = h3.accept() => resolver.unwrap().unwrap(),
    };
    let mut b = Box::pin(post("/unsent", b_polls.clone()).send());
    assert!(futures_util::poll!(&mut b).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.checkout_hits, stats.in_flight_requests, stats.waiters),
        (2, 3, 0)
    );

    if matches!(
        shutdown,
        Shutdown::FinishAfterGoaway | Shutdown::CloseAfterGoaway
    ) {
        h3.shutdown(1).await.unwrap(); // GOAWAY(8) permits stream 4 to finish.
        std::future::poll_fn(|cx| {
            if let Poll::Ready(result) = b.as_mut().poll(cx) {
                panic!("unsent POST returned while the old connection was occupied: {result:?}");
            }
            if client.pool_stats().waiters == 1 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let stats = client.pool_stats();
        assert_eq!(
            (
                stats.connections,
                stats.draining_connections,
                stats.stale_reuse_retries
            ),
            (1, 1, 1)
        );
        peer.set_max_concurrent_bi_streams(2u32.into());
    }
    assert_eq!(a_polls.load(Ordering::SeqCst), 0);
    assert_eq!(b_polls.load(Ordering::SeqCst), 0);
    assert_eq!(signatures.load(Ordering::SeqCst), 1);
    assert_eq!(events.uploads.load(Ordering::SeqCst), 0);
    assert_eq!(events.finishes.load(Ordering::SeqCst), 0);
    assert!(futures_util::poll!(Box::pin(endpoint.accept())).is_pending());

    let finish_started = async {
        if shutdown != Shutdown::FinishAfterGoaway {
            let code = quinn::VarInt::from_u32(if shutdown == Shutdown::ImmediateClose {
                0x102 // H3_INTERNAL_ERROR
            } else {
                0x100 // H3_NO_ERROR
            });
            if shutdown == Shutdown::IdleTimeout {
                assert!(matches!(
                    peer.closed().await,
                    quinn::ConnectionError::TimedOut
                ));
            } else {
                peer.close(code, b"closing before response");
            }
            let error = a.await.unwrap_err();
            if shutdown == Shutdown::IdleTimeout {
                assert!(
                    matches!(
                        error.root_cause().downcast_ref(),
                        Some(h3::error::ConnectionError::Timeout)
                    ) || matches!(
                        // A late packet can elicit a stateless reset after the peer
                        // discarded its idle connection (RFC 9000 §§10.1, 10.3).
                        error.root_cause().downcast_ref(),
                        Some(quinn::ConnectionError::Reset)
                    ),
                    "{error:?}"
                );
            } else {
                peer_close::assert_application_close(
                    error.root_cause().downcast_ref().unwrap(),
                    code,
                );
            }
            assert_eq!(
                is_endpoint_failure(error.inner().unwrap_or(&error)),
                shutdown != Shutdown::CloseAfterGoaway
            );
            assert_eq!(
                replay_evidence(error.inner().unwrap_or(&error)),
                Some(H3ReplayEvidence::Ambiguous)
            );
            assert_eq!(a_polls.load(Ordering::SeqCst), 0);
            drop(started);
        } else {
            let ((), response) =
                futures_util::future::join(respond(started, "/started", 4, Some(&large)), a).await;
            let response = response.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            response.bytes().await.unwrap();
            assert_eq!(a_polls.load(Ordering::SeqCst), 1);
        }
    };
    tokio::select! {
        biased;
        result = &mut b => panic!("unsent POST completed before the replacement was served: {result:?}"),
        () = finish_started => {}
    }

    let ((replacement, _server), response) = futures_util::future::join(
        async {
            let (replacement, server, resolver) = accept_request(&endpoint).await;
            respond(resolver, "/unsent", 0, None).await;
            (replacement, server)
        },
        b,
    )
    .await;
    assert_ne!(peer.stable_id(), replacement.stable_id());
    // Quinn delivers queued streams before its terminal error. Late credit
    // must not have sent B to the draining peer, even if B also succeeded.
    assert!(peer.accept_bi().await.is_err());
    let response = response.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    response.bytes().await.unwrap();
    assert_eq!(b_polls.load(Ordering::SeqCst), 1);
    assert_eq!(signatures.load(Ordering::SeqCst), 1);
    assert_eq!(events.uploads.load(Ordering::SeqCst), 1);
    assert_eq!(events.finishes.load(Ordering::SeqCst), 1);
    if shutdown == Shutdown::ImmediateClose {
        assert_eq!(*events.closes.lock().unwrap(), [Some(0x102)]);
    } else if shutdown == Shutdown::IdleTimeout {
        assert_eq!(*events.closes.lock().unwrap(), [None]);
    }
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.waiters, stats.stale_reuse_retries),
        (1, 0, 1)
    );
}

async fn shutdown_cases() {
    for shutdown in [
        Shutdown::FinishAfterGoaway,
        Shutdown::CloseAfterGoaway,
        Shutdown::ImmediateClose,
        Shutdown::IdleTimeout,
    ] {
        within::<TokioRuntime, _>(Box::pin(shutdown_during_partial_headers(shutdown))).await;
    }
}

#[tokio::test]
async fn shutdown_during_partial_headers_preserves_each_post() {
    shutdown_cases().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multiworker_shutdown_during_partial_headers_preserves_each_post() {
    shutdown_cases().await;
}
