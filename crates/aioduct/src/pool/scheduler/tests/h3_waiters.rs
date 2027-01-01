use super::*;
use crate::h3_transport::test_peer::{accept_sse, endpoint};
use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};
use crate::{AioductError, HttpEngine, Response, SseEvent};

type TestClient = HttpEngine<DevPollRuntime, DevTcpConnector>;
use bytes::{Buf, Bytes};
use futures_util::{FutureExt, future::join};
use std::sync::atomic::{AtomicUsize, Ordering};

type Peer = aioduct_test_server::h3::ServerConnection;

fn post<'a>(
    client: &'a TestClient,
    origin: &str,
    path: &'static str,
    timeout: Duration,
) -> (
    impl Future<Output = Result<Response, AioductError>> + use<'a>,
    Arc<AtomicUsize>,
) {
    let polls = Arc::new(AtomicUsize::new(0));
    let count = polls.clone();
    let body = futures_util::stream::once(async move {
        count.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(
            path.as_bytes(),
        )))
    });
    let request = client
        .post(&format!("{origin}{path}"))
        .unwrap()
        .body_stream(crate::body::StreamingBody::new(
            http_body_util::StreamBody::new(body),
        ))
        .timeout(timeout);
    (request.send(), polls)
}

async fn echo(peer: &mut Peer, path: &str, id: u64) {
    let (head, mut stream) = peer
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    assert_eq!(head.method(), http::Method::POST);
    assert_eq!(head.uri().path(), path);
    assert_eq!(stream.id().into_inner(), id);
    let mut received = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(received, path.as_bytes());
    stream.send_response(http::Response::new(())).await.unwrap();
    stream.send_data(Bytes::from(received)).await.unwrap();
    stream.finish().await.unwrap();
}

async fn check_echo(result: Result<Response, AioductError>, path: &str) {
    let response = result.unwrap();
    assert_eq!(
        (response.version(), response.status()),
        (http::Version::HTTP_3, http::StatusCode::OK)
    );
    assert_eq!(response.bytes().await.unwrap(), path);
}

async fn until(condition: impl Fn() -> bool) {
    while !condition() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BeforeClaim {
    Cancel,
    RequestTimeout,
    Goaway,
    Lifetime,
    GoawayThenTimeout,
    CancelReplacementDial,
    ExpireReplacementDial,
}

#[derive(Default)]
struct WaiterWake(tokio::sync::Notify);

impl Wake for WaiterWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

fn client(physical: usize, streams: usize, lifetime: Option<Duration>) -> TestClient {
    let mut builder = TestClient::builder()
        .tls(crate::tls::RustlsConnector::danger_accept_invalid_certs())
        .http3(crate::Http3Mode::Strict)
        .http3_config(crate::Http3Config::new().initial_rtt(Duration::from_millis(10)))
        .retry(crate::RetryConfig::default().max_retries(0))
        .pool_max_connections_per_key(physical)
        .pool_max_in_flight_requests_per_connection(streams)
        .pool_connection_wait_timeout(Duration::from_secs(4))
        .pool_max_waiters(2);
    if let Some(lifetime) = lifetime {
        builder = builder.pool_max_lifetime(lifetime);
    }
    builder.build().unwrap()
}

async fn exercise(action: BeforeClaim) {
    let server = endpoint::<DevPollRuntime>(16, 1);
    let origin = format!("https://{}", server.local_addr().unwrap());
    let client = client(
        1,
        2,
        (action == BeforeClaim::Lifetime).then_some(Duration::from_secs(60)),
    );
    let (a, (old, mut h3, mut sse)) = join(
        client.get(&format!("{origin}/events")).unwrap().send(),
        accept_sse(&server),
    )
    .await;
    assert_eq!(sse.id().into_inner(), 0);
    let mut events = a.unwrap().into_sse_stream();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "first"));

    let mut b = Box::pin(client.get(&format!("{origin}/opener")).unwrap().send());
    assert!(poll(&mut b).is_pending());
    assert_eq!(client.pool_stats().checkout_hits, 1);
    let timeout = Duration::from_secs(4);
    let c_timeout = match action {
        BeforeClaim::RequestTimeout | BeforeClaim::GoawayThenTimeout => Duration::from_millis(300),
        // Allow the old QUIC connection to drain before the caller's deadline.
        BeforeClaim::ExpireReplacementDial => Duration::from_millis(900),
        _ => timeout,
    };
    let (c, c_polls) = post(&client, &origin, "/oldest", c_timeout);
    let (d, d_polls) = post(&client, &origin, "/younger", timeout);
    let mut c = Box::pin(c);
    let mut d = Box::pin(d);
    assert!(poll(&mut c).is_pending());
    assert!(poll(&mut d).is_pending());

    let physical = client
        .inner
        .core
        .pool
        .inner
        .lock()
        .unwrap()
        .physical
        .clone();
    let (old_id, group) = {
        let state = physical.0.lock().unwrap();
        let (&id, record) = state.physical.iter().next().unwrap();
        (id, record.group.clone())
    };
    let tickets = || {
        physical
            .0
            .lock()
            .unwrap()
            .waiters
            .iter()
            .map(|(&id, w)| (id, w.deadline.unwrap()))
            .collect::<Vec<_>>()
    };
    let owns_old_slot = |ticket| {
        let state = physical.0.lock().unwrap();
        matches!(state.waiters[&ticket].assignment, Some(Assignment::Stream(id, _)) if id == old_id)
    };
    let [oldest, younger] = tickets().try_into().unwrap();
    assert!(!owns_old_slot(oldest.0) && !owns_old_slot(younger.0));
    assert_eq!(client.pool_stats().in_flight_requests, 2);
    drop(b);
    // Observe the scheduler's assignment without polling C or granting QUIC credit.
    until(|| owns_old_slot(oldest.0)).await;
    assert!(!owns_old_slot(younger.0));
    assert_eq!(tickets(), [oldest, younger]);
    assert_eq!(client.pool_stats().checkout_hits, 1);
    assert_eq!(c_polls.load(Ordering::SeqCst), 0);

    // Hold a real registration through peer close to separate close from disposal.
    let disposal = group.track(pending()).unwrap();
    let mut survivor = None;
    let same_connection = matches!(action, BeforeClaim::Cancel | BeforeClaim::RequestTimeout);
    if same_connection {
        if action == BeforeClaim::Cancel {
            drop(c);
            until(|| owns_old_slot(younger.0)).await;
            assert_eq!(tickets(), [younger]);
        } else {
            // Leave both callers unpolled across C's deadline. Observe handoff
            // without inducing a checkout or granting another QUIC stream.
            tokio::time::pause();
            tokio::time::timeout(Duration::from_secs(2), until(|| owns_old_slot(younger.0)))
                .await
                .expect("the parked upload missed the expired assignment");
            tokio::time::resume();
            assert_eq!(tickets(), [younger]);
            assert!(poll(&mut d).is_pending());
            assert!(
                tickets().is_empty(),
                "D must claim before the peer grants credit"
            );
            // The caller still owns C's future and its unpolled upload body.
            assert_eq!(c_polls.load(Ordering::SeqCst), 0);
            assert_eq!(Arc::strong_count(&c_polls), 2);
            let c_error = c.await.unwrap_err();
            assert!(matches!(
                c_error.inner().unwrap_or(&c_error),
                crate::AioductError::Timeout
            ));
        }
        assert_eq!(Arc::strong_count(&c_polls), 1);
        old.set_max_concurrent_bi_streams(2u32.into());
        let (result, ()) = join(d.as_mut(), echo(&mut h3, "/younger", 4)).await;
        check_echo(result, "/younger").await;
        let stats = client.pool_stats();
        assert_eq!(
            (stats.connections, stats.in_flight_requests, stats.waiters),
            (1, 2, 0)
        );
    } else {
        if action != BeforeClaim::Lifetime {
            h3.shutdown(1).await.unwrap(); // GOAWAY 4 permits the existing SSE on stream 0.
        } else {
            super::tcp::expire_lifetime_now(&client.inner.core.pool);
        }
        until(|| client.pool_stats().draining_connections == 1).await;
        // Poll D first. Revalidation must return C's old slot and preserve both tickets.
        assert!(poll(&mut d).is_pending());
        assert!(!owns_old_slot(oldest.0) && !owns_old_slot(younger.0));
        assert_eq!(tickets(), [oldest, younger]);
        old.set_max_concurrent_bi_streams(2u32.into());
        assert!(poll(&mut c).is_pending());
        let stats = client.pool_stats();
        assert_eq!(
            (stats.connections, stats.in_flight_requests, stats.waiters),
            (1, 1, 2)
        );
        assert_eq!((stats.checkout_hits, stats.stale_reuse_retries), (1, 0));
        if action == BeforeClaim::GoawayThenTimeout {
            tokio::time::pause();
            let error = c.await.unwrap_err();
            tokio::time::resume();
            assert!(
                matches!(
                    error.inner().unwrap_or(&error),
                    crate::AioductError::Timeout
                ),
                "{error:?}"
            );
            assert_eq!(tickets(), [younger]);
        } else {
            survivor = Some(c);
        }
    }

    assert!(server.accept().now_or_never().is_none());
    assert!(old.accept_bi().now_or_never().is_none());
    assert_eq!(c_polls.load(Ordering::SeqCst), 0);
    sse.send_data(Bytes::from_static(b"data: last\n\n"))
        .await
        .unwrap();
    sse.finish().await.unwrap();
    assert!(matches!(events.next().await, Some(Ok(SseEvent::Message(m))) if m.data == "last"));
    assert!(events.next().await.is_none());
    tokio::time::timeout(Duration::from_secs(2), old.closed())
        .await
        .expect("connection must retire after the last live SSE ends");
    let stats = client.pool_stats();
    assert_eq!((stats.connections, stats.draining_connections), (1, 1));
    assert!(server.accept().now_or_never().is_none());
    if same_connection {
        disposal.await;
        until(|| client.pool_stats().connections == 0).await;
        assert_eq!(d_polls.load(Ordering::SeqCst), 1);
        return;
    }
    assert_eq!(d_polls.load(Ordering::SeqCst), 0);
    let first = if survivor.is_some() { oldest } else { younger };
    assert_eq!(tickets()[0], first);
    disposal.await;
    let assigned_dial = |ticket| {
        let state = physical.0.lock().unwrap();
        match state.waiters.get(&ticket)?.assignment {
            Some(Assignment::Dial(id)) => {
                let record = &state.physical[&id];
                assert_eq!(record.phase, Phase::Reserved);
                assert_eq!(record.assignee, Some(ticket));
                Some(id)
            }
            _ => None,
        }
    };
    until(|| assigned_dial(first.0).is_some()).await;
    let first_dial = assigned_dial(first.0).unwrap();
    assert_ne!(first_dial, old_id);
    assert_eq!(charged(&physical), 1);
    let replacement_id = if matches!(
        action,
        BeforeClaim::CancelReplacementDial | BeforeClaim::ExpireReplacementDial
    ) {
        let wake = Arc::new(WaiterWake::default());
        let waker = Waker::from(wake.clone());
        assert!(
            d.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(tickets(), [oldest, younger]);
        assert_eq!(assigned_dial(oldest.0), Some(first_dial));
        assert!(assigned_dial(younger.0).is_none());

        if action == BeforeClaim::CancelReplacementDial {
            drop(survivor.take().unwrap());
        } else {
            tokio::time::pause();
        }
        // Neither caller is polled while the pool returns C's unused dial and wakes D.
        // D's own request timer can also wake it at the deadline.
        let next_dial = crate::timeout::race_deadline(
            async {
                loop {
                    wake.0.notified().await;
                    assert!(
                        client.inner.core.pool.now() < younger.1,
                        "the next upload first woke after its deadline"
                    );
                    if let Some(id) = assigned_dial(younger.0) {
                        return id;
                    }
                }
            },
            client
                .inner
                .core
                .pool
                .clock()
                .sleep_until::<DevPollRuntime>(younger.1),
        )
        .await
        .expect("the next upload must be woken for its dial before its own deadline");
        assert_ne!(next_dial, first_dial);
        assert_ne!(next_dial, old_id);
        assert_eq!(tickets(), [younger]);
        assert_eq!(charged(&physical), 1);
        assert_eq!(c_polls.load(Ordering::SeqCst), 0);
        if let Some(expired) = survivor.take() {
            assert!(client.inner.core.pool.now() >= oldest.1);
            assert_eq!(Arc::strong_count(&c_polls), 2);
            let expired_error = expired.await.unwrap_err();
            tokio::time::resume();
            assert!(matches!(
                expired_error.inner().unwrap_or(&expired_error),
                crate::AioductError::Timeout
            ));
        }
        assert_eq!(Arc::strong_count(&c_polls), 1);

        // Redeliver the original transport's receipts while D owns an unclaimed dial.
        finish(&Completion {
            pool: Arc::downgrade(&physical.0),
            id: old_id,
            group,
        });
        assert_eq!(assigned_dial(younger.0), Some(next_dial));
        assert_eq!(tickets(), [younger]);
        assert_eq!(charged(&physical), 1);
        assert_eq!(d_polls.load(Ordering::SeqCst), 0);
        assert!(server.accept().now_or_never().is_none());
        next_dial
    } else {
        if survivor.is_some() {
            assert!(poll(&mut d).is_pending());
            assert_eq!(tickets(), [oldest, younger]);
        }
        first_dial
    };

    let next_peer = async |path| {
        let conn = server.accept().await.unwrap().await.unwrap();
        assert_ne!(conn.stable_id(), old.stable_id());
        assert_eq!(charged(&physical), 1);
        assert!(
            physical
                .0
                .lock()
                .unwrap()
                .physical
                .contains_key(&replacement_id)
        );
        let mut peer = Peer::new(conn.clone()).await.unwrap();
        echo(&mut peer, path, 0).await;
        (conn, peer)
    };
    if let Some(c) = survivor {
        let (result, (conn, mut peer)) = join(c, next_peer("/oldest")).await;
        check_echo(result, "/oldest").await;
        assert_eq!(c_polls.load(Ordering::SeqCst), 1);
        let (result, ()) = join(d, echo(&mut peer, "/younger", 4)).await;
        check_echo(result, "/younger").await;
        conn.closed().await;
    } else {
        let (result, (conn, _peer)) = join(d, next_peer("/younger")).await;
        check_echo(result, "/younger").await;
        assert_eq!(c_polls.load(Ordering::SeqCst), 0);
        let stats = client.pool_stats();
        assert_eq!(
            (stats.connections, stats.in_flight_requests, stats.waiters),
            (1, 1, 0)
        );
        assert!(conn.accept_bi().now_or_never().is_none());
        assert!(server.accept().now_or_never().is_none());
        conn.close(0u32.into(), b"test complete");
    }
    assert_eq!(d_polls.load(Ordering::SeqCst), 1);
    until(|| client.pool_stats().connections == 0).await;
    let stats = client.pool_stats();
    assert_eq!(
        (
            stats.in_flight_requests,
            stats.waiters,
            stats.stale_reuse_retries
        ),
        (0, 0, 0)
    );
}

#[tokio::test]
async fn cancelled_assignment_hands_its_slot_to_the_next_upload() {
    tokio::time::timeout(Duration::from_secs(8), exercise(BeforeClaim::Cancel))
        .await
        .unwrap();
}

#[tokio::test]
async fn unpolled_request_deadline_returns_an_assigned_slot_to_the_next_upload() {
    tokio::time::timeout(
        Duration::from_secs(5),
        exercise(BeforeClaim::RequestTimeout),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn goaway_preserves_the_assigned_waiters_ticket_and_deadline() {
    tokio::time::timeout(Duration::from_secs(8), exercise(BeforeClaim::Goaway))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_replacement_dial_wakes_the_next_upload() {
    tokio::time::timeout(
        Duration::from_secs(8),
        exercise(BeforeClaim::CancelReplacementDial),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_replacement_dial_wakes_the_next_upload() {
    tokio::time::timeout(
        Duration::from_secs(8),
        exercise(BeforeClaim::ExpireReplacementDial),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn lifetime_preserves_the_assigned_waiters_ticket_and_deadline() {
    tokio::time::timeout(Duration::from_secs(8), exercise(BeforeClaim::Lifetime))
        .await
        .unwrap();
}

#[tokio::test]
async fn claimed_at_lifetime_opens_after_quic_credit_returns() {
    let work = async {
        let server = endpoint::<DevPollRuntime>(16, 1);
        let origin = format!("https://{}", server.local_addr().unwrap());
        let client = client(2, 3, Some(Duration::from_secs(10)));
        let url = format!("{origin}/events");
        let (a, (old, mut old_h3, mut stream_a)) = join(client.get(&url).unwrap().send(), async {
            // Separate the physical candidate's birthday from H3 sender publication
            // without sleeping: backdate the reserved physical record by 5s before
            // accepting the handshake, then tighten max_lifetime to 5s after publish.
            until(|| client.pool_stats().connections == 1).await;
            {
                let physical = client
                    .inner
                    .core
                    .pool
                    .inner
                    .lock()
                    .unwrap()
                    .physical
                    .clone();
                let mut state = physical.0.lock().unwrap();
                for record in state.physical.values_mut() {
                    record.created = record.created.minus(Duration::from_secs(5));
                }
            }
            accept_sse(&server).await
        })
        .await;
        let a = a.unwrap();
        let physical = client
            .inner
            .core
            .pool
            .inner
            .lock()
            .unwrap()
            .physical
            .clone();
        let (old_id, group) = {
            let state = physical.0.lock().unwrap();
            let (&id, record) = state.physical.iter().next().unwrap();
            (id, record.group.clone())
        };
        let disposal = group.track(pending()).unwrap();
        let (b, polls) = post(&client, &origin, "/claimed", Duration::from_secs(5));
        let mut b = Box::pin(b);
        assert!(poll(&mut b).is_pending());
        let stats = client.pool_stats();
        assert_eq!(
            (
                stats.in_flight_requests,
                stats.reusable_connections,
                stats.waiters
            ),
            (2, 1, 0)
        );
        // Only a sender whose created_at inherited the physical candidate's
        // 5-second-older birthday expires at a 5-second max_lifetime.
        {
            let mut effects = super::Effects::default();
            {
                let mut inner = client.inner.core.pool.inner.lock().unwrap();
                let now = inner.now();
                inner.max_lifetime = Some(Duration::from_secs(5));
                inner.next_expiry = Some(now);
                inner.physical.wake_reaper(&mut effects);
            }
            effects.run();
        }
        until(|| client.pool_stats().draining_connections == 1).await;
        let (c, (new, _new_h3, mut stream_c)) =
            join(client.get(&url).unwrap().send(), accept_sse(&server)).await;
        let c = c.unwrap();
        assert_ne!(new.stable_id(), old.stable_id());
        assert_eq!(
            (stream_a.id().into_inner(), stream_c.id().into_inner()),
            (0, 0)
        );
        let stats = client.pool_stats();
        assert_eq!(
            (stats.connections, stats.in_flight_requests, stats.waiters),
            (2, 3, 0)
        );
        assert_eq!(
            (
                stats.max_lifetime_evictions,
                stats.checkout_not_ready_evictions
            ),
            (1, 0),
            "the old sender expired at its physical lifetime"
        );
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert!(!group.is_closing());

        old.set_max_concurrent_bi_streams(2u32.into());
        let (response, ()) = join(b, echo(&mut old_h3, "/claimed", 4)).await;
        check_echo(response, "/claimed").await;
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        stream_a.finish().await.unwrap();
        assert_eq!(a.bytes().await.unwrap(), "data: first\n\n");
        old.closed().await;
        assert_eq!(charged(&physical), 2);
        disposal.await;
        until(|| charged(&physical) == 1).await;
        assert!(!physical.0.lock().unwrap().physical.contains_key(&old_id));
        stream_c
            .send_data(Bytes::from_static(b"end C"))
            .await
            .unwrap();
        stream_c.finish().await.unwrap();
        assert_eq!(c.bytes().await.unwrap(), "data: first\n\nend C");
        // Shorten the reaper sweep-batching cadence before expiring the replacement.
        client.inner.core.pool.inner.lock().unwrap().max_lifetime = Some(Duration::from_millis(1));
        super::tcp::expire_lifetime_now(&client.inner.core.pool);
        new.closed().await;
        until(|| charged(&physical) == 0).await;
    };
    tokio::time::timeout(Duration::from_secs(8), work)
        .await
        .unwrap();
}

#[tokio::test]
async fn invalidated_assignment_expires_while_the_sse_is_live() {
    tokio::time::timeout(
        Duration::from_secs(8),
        exercise(BeforeClaim::GoawayThenTimeout),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn goaway_after_response_eof_retires_an_idle_connection_with_spare_capacity() {
    let server = endpoint::<DevPollRuntime>(16, 1);
    let client = client(1, 2, None);
    let url = format!("https://{}/events", server.local_addr().unwrap());
    let (response, (old, mut h3, mut stream)) =
        join(client.get(&url).unwrap().send(), accept_sse(&server)).await;
    stream.finish().await.unwrap();
    assert_eq!(response.unwrap().bytes().await.unwrap(), "data: first\n\n");
    let stats = client.pool_stats();
    assert_eq!(
        (
            stats.reusable_connections,
            stats.in_flight_requests,
            stats.waiters
        ),
        (1, 1, 0)
    );
    h3.shutdown(1).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), old.closed())
        .await
        .expect("an idle connection must close on GOAWAY without another checkout");
    tokio::time::timeout(
        Duration::from_secs(2),
        until(|| client.pool_stats().connections == 0),
    )
    .await
    .unwrap();
}
