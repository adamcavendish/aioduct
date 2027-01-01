use super::*;
use crate::h3_transport::test_peer::accept_request;
#[cfg(any(feature = "tokio", feature = "smol"))]
use tokio::time::resume;
use tokio::time::{Instant, pause, sleep, timeout, timeout_at};

#[cfg(feature = "tokio")]
#[tokio::test]
async fn parked_forwarder_times_out_from_upload_eof() {
    within::<TokioRuntime, _>(Box::pin(parked_after_upload::<
        TokioRuntime,
        crate::runtime::tokio_rt::TcpConnector,
    >(false)))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_forwarder_receives_an_already_complete_response() {
    within::<DevPollRuntime, _>(Box::pin(parked_after_upload::<
        DevPollRuntime,
        DevTcpConnector,
    >(true)))
    .await;
}

#[cfg(feature = "smol")]
#[tokio::test]
async fn smol_parked_forwarder_times_out_from_upload_eof() {
    within::<DevPollRuntime, _>(Box::pin(parked_after_upload::<
        crate::runtime::SmolRuntime,
        crate::runtime::smol_rt::TcpConnector,
    >(false)))
    .await;
}

async fn parked_after_upload<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>(
    respond: bool,
) {
    let server = endpoint::<DevPollRuntime>(16, 1);
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = crate::HttpEngine::<R, C>::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .build()
        .unwrap();
    let (started, uploading) = oneshot::channel();
    let (release, gate) = oneshot::channel();
    let body = futures_util::stream::once(async move {
        started.send(()).unwrap();
        gate.await.unwrap();
        Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(b"upload")))
    });
    let incoming = http::Request::post("/upload")
        .header(http::header::HOST, "downstream.example")
        .body(http_body_util::StreamBody::new(body))
        .unwrap();
    let budget = Duration::from_millis(100);
    let mut post = Box::pin(
        client
            .forward(incoming)
            .upstream(origin)
            .first_byte_timeout(budget)
            .send(),
    );
    let accept = async {
        let peer = server.accept().await.unwrap().await.unwrap();
        let mut control = peer.open_uni().await.unwrap();
        control.write_all(&[0, 4, 0]).await.unwrap();
        let (send, mut recv) = peer.accept_bi().await.unwrap();
        assert_eq!(
            &recv.read_chunk(1, true).await.unwrap().unwrap().bytes[..],
            &[1]
        );
        uploading.await.unwrap();
        (peer, control, send, recv)
    };
    let (_peer, _control, mut send, mut recv) = tokio::select! {
        peer = accept => peer,
        result = &mut post => panic!("POST completed before upload: {result:?}"),
    };
    release.send(()).unwrap();
    let wire = recv.read_to_end(4096).await.unwrap();
    let data = b"\x00\x06upload"; // h3 may also write a GREASE frame before FIN.
    assert!(
        wire.windows(data.len()).any(|frame| frame == data),
        "{wire:?}"
    );
    if respond {
        send.write_all(&[1, 3, 0, 0, 0xd9, 0, 2]).await.unwrap(); // :status 200, DATA(2)
        send.write_all(b"ok").await.unwrap();
        send.finish().unwrap();
        assert_eq!(send.stopped().await.unwrap(), None);
    }
    sleep(budget).await;
    let Poll::Ready(result) = futures_util::poll!(&mut post) else {
        panic!("first poll after the upload EOF and the full header budget was still pending");
    };
    if respond {
        let response = result.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.bytes().await.unwrap(), "ok");
    } else {
        assert!(
            matches!(result, Err(crate::AioductError::ReadTimeout)),
            "{result:?}"
        );
    }
}

#[tokio::test]
async fn forwarded_post_keeps_first_byte_deadline_on_replacement() {
    timeout(Duration::from_secs(30), Box::pin(check_deadline()))
        .await
        .unwrap();
}

fn capped_client<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>(
    pool_wait: Duration,
) -> crate::HttpEngine<R, C> {
    crate::HttpEngine::<R, C>::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(25)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(2)
        .pool_connection_wait_timeout(pool_wait)
        .build()
        .unwrap()
}

fn empty_upload() -> http::Request<http_body_util::Empty<Bytes>> {
    http::Request::post("/upload")
        .header(http::header::HOST, "downstream.example")
        .body(http_body_util::Empty::new())
        .unwrap()
}

async fn check_deadline() {
    let server = endpoint::<DevPollRuntime>(16, 1);
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = capped_client::<DevPollRuntime, DevTcpConnector>(Duration::from_secs(20));
    let (response, (old, mut h3, mut sse)) = futures_util::future::join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = response.unwrap().into_sse_stream();
    assert!(
        matches!(events.next().await.unwrap().unwrap(), crate::SseEvent::Message(m) if m.data == "first")
    );

    let budget = Duration::from_secs(5);
    let mut post = Box::pin(
        client
            .forward(empty_upload())
            .upstream(origin)
            .first_byte_timeout(budget)
            .send(),
    );
    // The empty upload is complete on the first pooled send. Keep real time
    // through both QUIC handshakes so advancing a test clock cannot change PTO.
    let before_send = Instant::now();
    assert!(futures_util::poll!(&mut post).is_pending());
    assert_eq!(client.pool_stats().checkout_hits, 1);
    let after_send = Instant::now();
    sleep(Duration::from_millis(100)).await;

    h3.shutdown(1).await.unwrap();
    std::future::poll_fn(|cx| {
        assert!(post.as_mut().poll(cx).is_pending());
        if client.pool_stats().waiters == 1 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(client.pool_stats().stale_reuse_retries, 1);
    sse.finish().await.unwrap();
    assert!(events.next().await.is_none());

    let receive = async {
        let (new, h3, resolver) = accept_request(&server).await;
        assert_ne!(old.stable_id(), new.stable_id());
        let (head, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(head.method(), http::Method::POST);
        assert_eq!(head.uri().path(), "/upload");
        assert_eq!(stream.id().into_inner(), 0);
        assert!(stream.recv_data().await.unwrap().is_none());
        (h3, stream)
    };
    let (_replacement, _stream) = tokio::select! {
        result = &mut post => panic!("POST completed before reaching replacement: {result:?}"),
        received = receive => received,
    };
    // Withhold response headers. A timer restarted at GOAWAY or on the new
    // stream still has at least 100 ms left at the original limit.
    pause();
    assert!(Instant::now() < before_send + budget);
    let result = timeout_at(after_send + budget + Duration::from_millis(10), post)
        .await
        .expect("replacement reset the first-byte deadline");
    assert!(
        matches!(result, Err(crate::AioductError::ReadTimeout)),
        "{result:?}"
    );
    assert!(Instant::now() >= before_send + budget);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirstExpiry {
    FirstByte,
    Total,
    Connect,
    Pool,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl FirstExpiry {
    fn budget(self, phase: Self, early: Duration, late: Duration) -> Duration {
        if phase == self { early } else { late }
    }

    fn assert_error(self, error: crate::AioductError) {
        use crate::AioductError;
        assert!(
            matches!(
                (self, &error),
                (Self::FirstByte, AioductError::ReadTimeout)
                    | (Self::Total, AioductError::Timeout)
                    | (Self::Connect, AioductError::ConnectTimeout)
                    | (Self::Pool, AioductError::PoolWaitTimeout)
            ),
            "{self:?} expired first, got {error:?}"
        );
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
macro_rules! parked_deadline_cases {
    ($module:ident, $runtime:ty, $connector:ty, $assigned:expr, $can_pause:expr, #[$test:meta]) => {
        mod $module {
            use super::*;

            async fn check(first: FirstExpiry) {
                within::<DevPollRuntime, _>(Box::pin(parked_recovery::<$runtime, $connector>(
                    $assigned, $can_pause, first,
                )))
                .await;
            }

            #[$test]
            async fn first_byte_timeout() {
                check(FirstExpiry::FirstByte).await;
            }

            #[$test]
            async fn request_timeout() {
                check(FirstExpiry::Total).await;
            }

            #[$test]
            async fn connect_timeout() {
                check(FirstExpiry::Connect).await;
            }

            #[$test]
            async fn pool_wait_timeout() {
                check(FirstExpiry::Pool).await;
            }
        }
    };
}

#[cfg(feature = "tokio")]
parked_deadline_cases!(
    tokio_queued_recovery,
    TokioRuntime,
    crate::runtime::tokio_rt::TcpConnector,
    false,
    true,
    #[tokio::test]
);
#[cfg(feature = "tokio")]
parked_deadline_cases!(
    tokio_assigned_recovery,
    TokioRuntime,
    crate::runtime::tokio_rt::TcpConnector,
    true,
    false,
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
);
#[cfg(feature = "smol")]
parked_deadline_cases!(
    smol_queued_recovery,
    crate::runtime::SmolRuntime,
    crate::runtime::smol_rt::TcpConnector,
    false,
    false,
    #[tokio::test]
);
#[cfg(feature = "smol")]
parked_deadline_cases!(
    smol_assigned_recovery,
    crate::runtime::SmolRuntime,
    crate::runtime::smol_rt::TcpConnector,
    true,
    false,
    #[tokio::test]
);

#[cfg(any(feature = "tokio", feature = "smol"))]
async fn parked_recovery<R: RuntimePoll, C: crate::runtime::ConnectorSend + Default>(
    assigned: bool,
    can_pause: bool,
    first: FirstExpiry,
) {
    use futures_util::future::join;

    let (early, late) = if can_pause {
        (Duration::from_millis(350), Duration::from_millis(900))
    } else if first == FirstExpiry::Pool {
        // Staggering `next` splits `early` in half; each half must comfortably
        // outlast loopback QUIC draining (~3 * PTO with 25 ms max_ack_delay)
        // and the replacement handshake under parallel test load.
        (Duration::from_millis(440), Duration::from_millis(800))
    } else {
        (Duration::from_millis(250), Duration::from_millis(550))
    };

    let server = endpoint::<DevPollRuntime>(16, 1);
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = capped_client::<R, C>(first.budget(FirstExpiry::Pool, early, late));
    let (response, (old, mut h3, mut sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    let mut events = response.unwrap().into_sse_stream();
    assert!(
        matches!(events.next().await, Some(Ok(crate::SseEvent::Message(m))) if m.data == "first")
    );

    let mut post = Box::pin(
        client
            .forward(empty_upload())
            .upstream(origin.as_str())
            .timeout(first.budget(FirstExpiry::Total, early, late))
            .connect_timeout(first.budget(FirstExpiry::Connect, early, late))
            .first_byte_timeout(first.budget(FirstExpiry::FirstByte, early, late))
            .send(),
    );
    let started = Instant::now();
    assert!(futures_util::poll!(&mut post).is_pending());
    assert_eq!(client.pool_stats().checkout_hits, 1);
    h3.shutdown(1).await.unwrap();
    std::future::poll_fn(|cx| {
        assert!(post.as_mut().poll(cx).is_pending());
        if client.pool_stats().waiters == 1 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(client.pool_stats().stale_reuse_retries, 1);
    let queued = Instant::now();
    if can_pause {
        pause();
    }
    if first == FirstExpiry::Pool {
        // Both tickets use the same pool wait. Stagger their registration so
        // the successor still has time to claim and dial after the POST expires.
        sleep(early / 2).await;
    }
    let mut next = Box::pin(client.get(&format!("{origin}/next")).unwrap().send());
    assert!(futures_util::poll!(&mut next).is_pending());
    assert_eq!(client.pool_stats().waiters, 2);

    if !assigned {
        timeout(Duration::from_secs(3), async {
            while client.pool_stats().waiters != 1 {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("parked POST kept its expired ticket");
    }
    if can_pause {
        resume();
    }
    sse.finish().await.unwrap();
    assert!(events.next().await.is_none());
    if assigned {
        // Both callers stay parked through disposal. The non-draining slot
        // now belongs to the oldest ticket, and no replacement has dialed.
        loop {
            let stats = client.pool_stats();
            assert_eq!(stats.waiters, 2);
            if stats.connections == 1 && stats.draining_connections == 0 {
                break;
            }
            sleep(Duration::from_millis(2)).await;
        }
    }
    assert_eq!(server.stats().accepted_handshakes, 1);
    let serve = async {
        let (new, h3, resolver) = accept_request(&server).await;
        assert_ne!(old.stable_id(), new.stable_id());
        let (head, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(
            (head.method(), head.uri().path()),
            (&http::Method::GET, "/next")
        );
        assert_eq!(stream.id().into_inner(), 0);
        stream.send_response(http::Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        h3
    };
    let (response, _new_h3) = timeout(Duration::from_secs(3), join(next, serve))
        .await
        .expect("successor could not dial while the expired POST was parked");
    assert!(response.unwrap().bytes().await.unwrap().is_empty());
    assert_eq!(server.stats().accepted_handshakes, 2);
    assert_eq!(client.pool_stats().waiters, 0);
    assert!(
        Instant::now() >= started + early,
        "early handoff for {first:?}"
    );
    assert!(
        Instant::now() < started + late,
        "late handoff for {first:?}"
    );
    // Only the survivor was driven. Report the original cause even when all
    // four clocks have elapsed by the POST's next poll.
    if can_pause {
        pause();
    }
    tokio::time::sleep_until(queued + late).await;
    let error = post.await.unwrap_err();
    if can_pause {
        resume();
    }
    first.assert_error(error);
}
