//! HTTP/2 dispatch, cancellation and retirement at the peer's stream limit.
use std::future::{Future, pending, poll_fn};
use std::pin::Pin;
use std::task::Poll;

use aioduct_test_server::ConnectionCounter;
use bytes::Bytes;
use futures_util::future::{Either, select};

use super::super::poll;
use super::*;

mod spare;

struct Peer {
    addr: SocketAddr,
    count: ConnectionCounter,
    events: tokio::sync::mpsc::Receiver<(h2::RecvStream, h2::SendStream<Bytes>)>,
    first_closed: oneshot::Receiver<()>,
    goaway_gate: tokio::sync::mpsc::Receiver<oneshot::Sender<()>>,
    close_first: Option<oneshot::Sender<()>>,
}

async fn peer(max_streams: u32) -> Peer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = ConnectionCounter::new();
    let accepted = count.clone();
    let (events, streams) = tokio::sync::mpsc::channel(1);
    let (closed, first_closed) = oneshot::channel();
    let (close_first_tx, close_first_rx) = oneshot::channel();
    let (gates, goaway_gate) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let mut first = Some((closed, close_first_rx));
        while let Ok((socket, _)) = listener.accept().await {
            let number = accepted.inc_connections() + 1;
            let count = accepted.clone();
            let events = events.clone();
            let gates = gates.clone();
            let first_ctrl = first.take();
            tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .max_concurrent_streams(max_streams)
                    .handshake::<_, Bytes>(socket)
                    .await
                    .unwrap();
                let (closed, mut close_first_rx) = match first_ctrl {
                    Some((closed, rx)) => (Some(closed), Some(rx)),
                    None => (None, None),
                };
                let mut held_late = Vec::new();
                loop {
                    let next = if let Some(rx) = close_first_rx.as_mut() {
                        match select(Box::pin(conn.accept()), rx).await {
                            Either::Left((next, _)) => next,
                            Either::Right(_) => break,
                        }
                    } else {
                        conn.accept().await
                    };
                    let Some(Ok((request, mut respond))) = next else {
                        break;
                    };
                    count.inc_requests();
                    let response = http::Response::builder().header("x-test-connection", number);
                    if request.uri().path() == "/events" {
                        let response = response.header("content-type", "text/event-stream");
                        let mut body = respond
                            .send_response(response.body(()).unwrap(), false)
                            .unwrap();
                        body.send_data(Bytes::from_static(b"data: ready\n\n"), false)
                            .unwrap();
                        events.try_send((request.into_body(), body)).unwrap();
                    } else if request.uri().path() == "/late" {
                        // Consume the one-shot request stream and hold it open until
                        // the connection closes so the client cannot recover it intact.
                        let mut body = request.into_body();
                        tokio::spawn(async move { while let Some(Ok(_)) = body.data().await {} });
                        held_late.push(respond);
                    } else if request.uri().path() == "/returned" {
                        assert_eq!(request.method(), http::Method::POST);
                        let response =
                            response.header("x-test-stream", respond.stream_id().as_u32());
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let mut payload = Vec::new();
                            while let Some(data) = body.data().await {
                                payload.extend_from_slice(&data.unwrap());
                            }
                            let mut stream = respond
                                .send_response(response.body(()).unwrap(), false)
                                .unwrap();
                            stream.send_data(payload.into(), true).unwrap();
                        });
                    } else if matches!(
                        request.uri().path(),
                        "/goaway" | "/gated-goaway" | "/held-goaway"
                    ) {
                        if request.uri().path() != "/goaway" {
                            let (resume, wait) = oneshot::channel();
                            gates.send(resume).await.unwrap();
                            wait.await.unwrap();
                        }
                        conn.graceful_shutdown();
                        let mut ping = conn.ping_pong().unwrap();
                        let events = events.clone();
                        tokio::spawn(async move {
                            // h2 flushes GOAWAY before the user PING. Reply only after its ACK.
                            ping.ping(h2::Ping::opaque()).await.unwrap();
                            let held = request.uri().path() == "/held-goaway";
                            let stream = respond
                                .send_response(response.body(()).unwrap(), !held)
                                .unwrap();
                            if held {
                                events.try_send((request.into_body(), stream)).unwrap();
                            }
                        });
                    } else {
                        // An abandoned request can race a reset once A returns peer credit.
                        let _ = respond.send_response(response.body(()).unwrap(), true);
                    }
                }
                drop(held_late);
                drop(conn);
                if let Some(closed) = closed {
                    let _ = closed.send(());
                }
            });
        }
    });
    Peer {
        addr,
        count,
        events: streams,
        first_closed,
        goaway_gate,
        close_first: Some(close_first_tx),
    }
}

fn start_peer(max_streams: u32) -> (tokio::runtime::Runtime, Peer) {
    let server = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let peer = server.block_on(peer(max_streams));
    (server, peer)
}

fn settings<R, C, M: crate::ExecutionMode>(
    builder: crate::HttpEngineBuilder<R, C, crate::NoopObserver, M>,
) -> crate::HttpEngineBuilder<R, C, ObserveAcquisition, M> {
    builder
        .observer(ObserveAcquisition)
        .pool_max_connections_per_key(1)
        .pool_max_in_flight_requests_per_connection(3)
        .pool_connection_wait_timeout(Duration::from_secs(6))
        .pool_max_waiters(2)
}

struct ObserveAcquisition;
struct StreamAcquired(Mutex<Option<oneshot::Sender<()>>>);

impl crate::Observer for ObserveAcquisition {
    type Context = oneshot::Sender<()>;
    type Observation = StreamAcquired;
    type ConnectionObservation = crate::NoopConnectionObservation;

    fn begin(
        &self,
        _: crate::RequestInfo<'_>,
        signal: Option<Self::Context>,
    ) -> (crate::Interest, StreamAcquired) {
        let interest = if signal.is_some() {
            crate::Interest::CONNECTION_ACQUISITION
        } else {
            crate::Interest::EMPTY
        };
        (interest, StreamAcquired(Mutex::new(signal)))
    }

    fn begin_connection(&self) -> (crate::Interest, Self::ConnectionObservation) {
        (crate::Interest::EMPTY, crate::NoopConnectionObservation)
    }
}

impl crate::RequestObservation for StreamAcquired {
    fn on_connection_acquisition(&self, event: &crate::ConnectionAcquisitionEvent<'_>) {
        if let crate::ConnectionAcquisitionEvent::ConnectionAcquired {
            resource: crate::ConnectionAcquisitionResource::Stream,
            version: http::Version::HTTP_2,
            ..
        } = event
            && let Some(signal) = self.0.lock().unwrap().take()
        {
            signal.send(()).unwrap();
        }
    }
}

async fn poll_through_submission<F: Future>(request: Pin<&mut F>, acquired: oneshot::Receiver<()>) {
    // On warm H2 the acquisition callback and Hyper's synchronous try_send_request
    // run in the same poll. Select polls the public request first, through to Pending.
    assert!(matches!(
        select(request, acquired).await,
        Either::Right((Ok(()), _))
    ));
}

fn upload() -> (crate::body::StreamingBody, std::sync::Weak<[u8]>) {
    let data: Arc<[u8]> = Arc::from(&b"one-shot upload"[..]);
    let owner = Arc::downgrade(&data);
    let body = crate::body::StreamingBody::new(http_body_util::Full::new(Bytes::from_owner(data)));
    (body, owner)
}

fn assert_request_timeout(error: impl Into<crate::AioductError>) {
    let error = error.into();
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            crate::AioductError::Timeout
        ),
        "{error:?}"
    );
}

async fn late_goaway<R, B, T, E>(
    mut peer: Peer,
    pool: &ConnectionPool<B>,
    get: impl AsyncFn(&str) -> crate::Response<T>,
    post: impl AsyncFn(&str, oneshot::Sender<()>) -> Result<crate::Response<T>, E>,
    expiring_post: impl AsyncFn(oneshot::Sender<()>) -> Result<crate::Response<T>, crate::AioductError>,
) where
    R: RuntimeCompletion,
    B: 'static,
    T: http_body::Body<Data = Bytes, Error = crate::AioductError>,
    E: Into<crate::AioductError>,
{
    let a = get("/events").await;
    let (_, mut first_sse) = peer.events.recv().await.unwrap();
    let physical = pool.inner.lock().unwrap().physical.clone();
    let key = {
        let state = physical.0.lock().unwrap();
        state.physical.values().next().unwrap().lookup.clone()
    };
    // Open `/late` (stream 3) and `/gated-goaway` (stream 5) so all 3 peer
    // stream slots are occupied. The upload and the forwarded empty POST stay
    // queued waiting for peer credit until GOAWAY returns them intact.
    let (signal, acquired) = oneshot::channel();
    let mut late = Box::pin(post("/late", signal));
    poll_through_submission(late.as_mut(), acquired).await;
    let mut closing = Box::pin(get("/gated-goaway"));
    let resume = match select(closing.as_mut(), Box::pin(peer.goaway_gate.recv())).await {
        Either::Right((Some(gate), _)) => gate,
        _ => panic!("expected the peer to wait before GOAWAY"),
    };
    let (signal, acquired) = oneshot::channel();
    let mut queued = Box::pin(post("/returned", signal));
    poll_through_submission(queued.as_mut(), acquired).await;
    let (signal, acquired) = oneshot::channel();
    let mut expiring = Box::pin(expiring_post(signal));
    poll_through_submission(expiring.as_mut(), acquired).await;
    resume.send(()).unwrap();
    assert!(closing.await.bytes().await.unwrap().is_empty());
    first_sse.send_data(Bytes::new(), true).unwrap();
    a.bytes().await.unwrap();
    if let Some(close_first) = peer.close_first.take() {
        let _ = close_first.send(());
    }
    peer.first_closed.await.unwrap();
    until::<R>(|| pool.snapshot().connections == 0).await;

    // A pending GET may not have reached admission yet, or it may already
    // have published the replacement. Hold the only dial slot until all five
    // requests have tickets, then drive only the oldest one to publication.
    let slot = pool.reserve_tcp(&key).unwrap();
    let mut requests = [
        "/events",
        "/assigned",
        "/parked-1",
        "/parked-2",
        "/parked-3",
    ]
    .map(|path| Box::pin(get(path)));
    for (ahead, request) in requests.iter_mut().enumerate() {
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            let waiters = pool.snapshot().waiters;
            if waiters == ahead {
                return Poll::Pending;
            }
            assert_eq!(waiters, ahead + 1);
            Poll::Ready(())
        })
        .await;
    }
    drop(slot);
    let [live, assigned, parked @ ..] = requests;
    let live = live.await;
    assert_eq!(live.headers()["x-test-connection"], "2");
    let (_, mut second_sse) = peer.events.recv().await.unwrap();
    let assignments = || {
        physical
            .0
            .lock()
            .unwrap()
            .waiters
            .iter()
            .filter_map(|(&ticket, waiter)| match &waiter.assignment {
                Some(crate::pool::scheduler::Assignment::Stream(id, _)) => {
                    Some((ticket, *id, waiter.deadline))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let before = assignments();
    assert_eq!(before.len(), 4);
    let error: crate::AioductError = late
        .await
        .expect_err("one-shot body was not returned")
        .into();
    assert!(error.is_closed(), "{error:?}");
    assert!(poll(&mut expiring).is_pending());
    assert!(poll(&mut queued).is_pending());
    assert_eq!(pool.snapshot().waiters, 6);
    assert_eq!(assignments(), before);
    // Keep the empty forwarded POST parked. The scheduler must release its
    // ticket at the first-byte deadline so the following upload can proceed.
    until::<R>(|| pool.snapshot().waiters == 5).await;
    assert_eq!(assignments(), before);
    let response = assigned.await;
    assert_eq!(response.headers()["x-test-connection"], "2");
    response.bytes().await.unwrap();
    let returned = queued
        .await
        .map_err(Into::<crate::AioductError>::into)
        .unwrap();
    assert_eq!(returned.headers()["x-test-connection"], "2");
    assert_eq!(returned.headers()["x-test-stream"], "5");
    assert_eq!(returned.bytes().await.unwrap(), "one-shot upload");
    let error = expiring.await.expect_err("first-byte deadline expired");
    assert!(
        matches!(
            error.inner().unwrap_or(&error),
            crate::AioductError::ReadTimeout
        ),
        "{error:?}"
    );
    drop(parked);
    let stats = pool.snapshot();
    assert_eq!(
        (stats.stale_reuse_retries, stats.reusable_connections),
        (2, 1)
    );
    let next = get("/next").await;
    assert_eq!(next.headers()["x-test-connection"], "2");
    next.bytes().await.unwrap();
    second_sse
        .send_data(Bytes::from_static(b"data: alive\n\n"), true)
        .unwrap();
    assert_eq!(
        live.bytes().await.unwrap(),
        "data: ready\n\ndata: alive\n\n"
    );
    assert_eq!((peer.count.connections(), peer.count.requests()), (2, 7));
}

macro_rules! peer_credit_case {
    ($test:ident, $spare:ident, $drain:ident, $lifetime:ident, $late:ident, $full:ident, $rt:ident, $module:ident, $client:ident, $build:ident, $get:ident, $post:ident, $forward:ident) => {
        #[test]
        fn $test() {
            use crate::runtime::{$rt, $module::TcpConnector};
            let (_server, mut peer) = start_peer(1);
            $rt::block_on(async {
                let work = async {
                    let client = settings(crate::client::$client::<$rt, TcpConnector>::builder())
                        .$build()
                        .unwrap();
                    let url = |path: &str| format!("http://{}{path}", peer.addr);
                    let get = |path: &str| client.$get(&url(path)).unwrap().h2c_prior_knowledge();
                    let post = |path: &str| client.$post(&url(path)).unwrap().h2c_prior_knowledge();
                    let occupancy = || {
                        let stats = client.pool_stats();
                        (stats.connections, stats.in_flight_requests, stats.waiters, stats.draining_connections)
                    };
                    let on_wire = || (peer.count.connections(), peer.count.requests());

                    let a = get("/events").send().await.unwrap();
                    assert_eq!(a.headers()["x-test-connection"], "1");
                    let mut events = a.into_sse_stream();
                    let (_, mut stream) = peer.events.recv().await.unwrap();
                    assert!(matches!(events.next().await,
                        Some(Ok(crate::SseEvent::Message(m))) if m.data == "ready"));
                    let physical = client.inner.core.pool.inner.lock().unwrap().physical.clone();
                    let group = {
                        let state = physical.0.lock().unwrap();
                        state.physical.values().next().unwrap().group.clone()
                    };
                    // Withhold one real task disposal receipt on this connection.
                    let disposal = group.track(pending()).unwrap();

                    let (body, timed_owner) = upload();
                    let (signal, acquired) = oneshot::channel();
                    let mut timed = Box::pin(
                        post("/timeout")
                            .body_stream(body)
                            .observation_context(signal)
                            .timeout(Duration::from_millis(80))
                            .send(),
                    );
                    poll_through_submission(timed.as_mut(), acquired).await;
                    let (body, dropped_owner) = upload();
                    let (signal, acquired) = oneshot::channel();
                    let mut cancelled = Box::pin(
                        post("/drop").body_stream(body).observation_context(signal).send(),
                    );
                    poll_through_submission(cancelled.as_mut(), acquired).await;
                    assert_eq!(on_wire(), (1, 1));
                    drop(cancelled);
                    // H2Driver wakes and prunes cancelled pending_open entries behind
                    // /timeout promptly so their upload payloads are not retained until
                    // connection close, while the submitted exchange's pool slot stays
                    // charged (`Abandoned`) until connection 1 drains.
                    until::<$rt>(|| dropped_owner.upgrade().is_none()).await;
                    assert_eq!(occupancy(), (1, 3, 0, 0));
                    assert_request_timeout(timed.await.unwrap_err());
                    until::<$rt>(|| timed_owner.upgrade().is_none()).await;
                    assert_eq!(occupancy(), (1, 3, 0, 0));

                    let cancel_queued_upload = async |waiters_ahead: usize, expire: bool| {
                        let (body, owner) = upload();
                        let (signal, mut acquired) = oneshot::channel();
                        let mut request = Box::pin(
                            post("/queued")
                                .body_stream(body)
                                .observation_context(signal)
                                .timeout(if expire {
                                    Duration::from_millis(25)
                                } else {
                                    Duration::from_secs(2)
                                })
                                .send(),
                        );
                        assert!(poll(&mut request).is_pending());
                        assert_eq!(acquired.try_recv(), Ok(None), "queued request acquired an H2 stream");
                        assert!(owner.upgrade().is_some(), "waiting request lost its upload");
                        assert_eq!(occupancy(), (1, 3, waiters_ahead + 1, 0));
                        if expire {
                            assert_request_timeout(request.await.unwrap_err());
                        } else {
                            drop(request);
                        }
                        assert!(
                            acquired.try_recv().is_err(),
                            "queued request acquired a stream or retained its observer"
                        );
                        assert!(owner.upgrade().is_none(), "queued request retained its upload");
                        assert_eq!(occupancy(), (1, 3, waiters_ahead, 0));
                        assert_eq!(on_wire(), (1, 1));
                    };
                    // One caller at a time. Run the repeated deadlines before C starts its clock.
                    for i in 0..16 {
                        cancel_queued_upload(0, false).await;
                        if i < 2 {
                            cancel_queued_upload(0, true).await;
                        }
                    }
                    stream.send_data(Bytes::from_static(b"data: still live\n\n"), false).unwrap();
                    assert!(matches!(events.next().await,
                        Some(Ok(crate::SseEvent::Message(m))) if m.data == "still live"));

                    let timeout = Duration::from_secs(4);
                    let queued_at = std::time::Instant::now();
                    let mut next = Box::pin(get("/next").timeout(timeout).send());
                    assert!(poll(&mut next).is_pending());
                    let ticket = || {
                        let state = physical.0.lock().unwrap();
                        let (&id, waiter) = state.waiters.first_key_value().unwrap();
                        assert!(waiter.assignment.is_none());
                        (id, waiter.deadline.unwrap())
                    };
                    let original = ticket();
                    assert_eq!(occupancy(), (1, 3, 1, 0));
                    for _ in 0..16 {
                        cancel_queued_upload(1, false).await;
                    }
                    cancel_queued_upload(1, true).await;
                    assert_eq!(ticket(), original);

                    stream.send_data(Bytes::new(), true).unwrap();
                    drop(stream);
                    assert!(events.next().await.is_none());
                    peer.first_closed.await.unwrap();
                    assert!(group.is_closing());
                    assert!(poll(&mut next).is_pending());
                    assert_eq!(ticket(), original);
                    assert_eq!(occupancy(), (1, 2, 1, 1));
                    assert_eq!(peer.count.connections(), 1);
                    disposal.await;

                    let c = next.await.unwrap();
                    assert!(queued_at.elapsed() < timeout, "C exceeded its original request deadline");
                    assert_eq!(c.status(), http::StatusCode::OK);
                    assert_eq!(c.version(), http::Version::HTTP_2);
                    assert_eq!(c.headers()["x-test-connection"], "2");
                    assert!(c.bytes().await.unwrap().is_empty());
                    assert_eq!(peer.count.connections(), 2);
                    let stats = client.pool_stats();
                    assert_eq!((stats.in_flight_requests, stats.waiters), (0, 0));
                    assert!(stats.connections <= 1);
                    assert!(timed_owner.upgrade().is_none() && dropped_owner.upgrade().is_none());
                };
                crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(10)))
                    .await
                    .expect("H2 exchange cancellation or automatic retirement stalled");
            })
            .unwrap();
        }

        #[test]
        fn $spare() {
            use crate::runtime::{$rt, $module::TcpConnector};
            for finish_upload in [true, false] {
                let (_server, peer) = start_peer(if finish_upload { 2 } else { 3 });
                $rt::block_on(async {
                    let client = settings(crate::client::$client::<$rt, TcpConnector>::builder()).$build().unwrap();
                    let addr = peer.addr;
                    let get = async |path: &str| client.$get(&format!("http://{addr}{path}")).unwrap()
                        .h2c_prior_knowledge().send().await.unwrap();
                    let post = async |body| client.$post(&format!("http://{addr}/events")).unwrap()
                        .h2c_prior_knowledge().body_stream(body).send().await.unwrap();
                    let work = spare::exercise::<$rt, _, _>(peer, finish_upload, &client.inner.core.pool, get, post);
                    crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(5)))
                        .await.expect("H2 spare-capacity handoff or retirement stalled");
                }).unwrap();
            }
        }

        #[test]
        fn $drain() {
            use crate::runtime::{$rt, $module::TcpConnector};
            for cause in [spare::Drain::GoAway, spare::Drain::Lifetime] {
                let (_server, peer) = start_peer(3);
                $rt::block_on(async {
                    let mut builder = settings(crate::client::$client::<$rt, TcpConnector>::builder());
                    if cause == spare::Drain::Lifetime {
                        builder = builder.pool_max_lifetime(Duration::from_secs(60));
                    }
                    let client = builder.$build().unwrap();
                    let addr = peer.addr;
                    let get = async |path: &str| client.$get(&format!("http://{addr}{path}")).unwrap()
                        .h2c_prior_knowledge().timeout(Duration::from_secs(4)).send().await.unwrap();
                    let post = async |body| client.$post(&format!("http://{addr}/events")).unwrap()
                        .h2c_prior_knowledge().body_stream(body).timeout(Duration::from_secs(4))
                        .send().await.unwrap();
                    let work = spare::drain::<$rt, _, _>(peer, cause, &client.inner.core.pool, get, post);
                    crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(6)))
                        .await.unwrap_or_else(|| panic!("H2 {cause:?} drain stalled"));
                }).unwrap();
            }
        }

        #[test]
        fn $full() {
            use crate::runtime::{$rt, $module::TcpConnector};
            for (queued, cap) in [(true, 0), (false, 0), (true, 1)] {
                let (_server, mut peer) = start_peer(8);
                $rt::block_on(async {
                    let client = crate::client::$client::<$rt, TcpConnector>::builder()
                        .pool_max_connections_per_key(cap)
                        .pool_max_in_flight_requests_per_connection(1)
                        .$build().unwrap();
                    let addr = peer.addr;
                    let get = async |path: &str| client.$get(&format!("http://{addr}{path}")).unwrap()
                        .h2c_prior_knowledge().send().await.unwrap();
                    let work = async {
                        let mut first = Box::pin(get("/held-goaway"));
                        let resume = match select(first.as_mut(), Box::pin(peer.goaway_gate.recv())).await {
                            Either::Right((Some(gate), _)) => gate,
                            _ => panic!("expected a paused first stream"),
                        };
                        let mut next = Box::pin(get("/next"));
                        if queued {
                            assert!(poll(&mut next).is_pending());
                            assert_eq!(client.pool_stats().waiters, 1);
                        }
                        resume.send(()).unwrap();
                        let held = first.await;
                        let (_, mut body) = peer.events.recv().await.unwrap();
                        // No local exchange is released, and no request is available
                        // to probe Hyper's dispatch channel for the shutdown.
                        until::<$rt>(|| client.pool_stats().draining_connections == 1).await;
                        if queued && cap == 0 {
                            // The notifier must assign a replacement before we poll the
                            // waiter again. A new checkout could otherwise mask a lost wake.
                            until::<$rt>(|| client.pool_stats().connections == 2).await;
                            assert_eq!(client.pool_stats().waiters, 1);
                            assert_eq!(peer.count.connections(), 1);
                        }
                        if cap == 1 {
                            assert!(poll(&mut next).is_pending());
                            assert_eq!(peer.count.connections(), 1);
                        } else {
                            let response = next.as_mut().await;
                            assert_eq!(response.headers()["x-test-connection"], "2");
                            assert_eq!(client.pool_stats().connections, 2);
                        }
                        body.send_data(Bytes::from_static(b"still live"), true).unwrap();
                        assert_eq!(held.bytes().await.unwrap(), "still live");
                        if cap == 1 {
                            assert_eq!(next.await.headers()["x-test-connection"], "2");
                        }
                        assert_eq!((peer.count.connections(), peer.count.requests()), (2, 2));
                        assert_eq!(client.pool_stats().waiters, 0);
                    };
                    crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(4)))
                        .await.expect("GOAWAY failed to retire a saturated H2 sender");
                }).unwrap();
            }
        }

        #[test]
        fn $late() {
            use crate::runtime::{$rt, $module::TcpConnector};
            let (_server, peer) = start_peer(3);
            $rt::block_on(async {
                let client = settings(crate::client::$client::<$rt, TcpConnector>::builder())
                    .pool_max_in_flight_requests_per_connection(5)
                    .pool_max_waiters(6)
                    .retry(crate::RetryConfig::default().max_retries(0))
                    .$build().unwrap();
                let addr = peer.addr;
                let get = async |path: &str| client.$get(&format!("http://{addr}{path}")).unwrap()
                    .h2c_prior_knowledge().send().await.unwrap();
                let post = async |path: &str, signal| client.$post(&format!("http://{addr}{path}")).unwrap()
                    .h2c_prior_knowledge().body_stream(upload().0).observation_context(signal).send().await;
                let expiring = async |signal| {
                    let request = http::Request::post("/expire").header(http::header::HOST, "downstream.test")
                        .body(http_body_util::Empty::<Bytes>::new()).unwrap();
                    client.$forward(request).upstream(format!("http://{addr}")).h2c()
                        .first_byte_timeout(Duration::from_millis(180)).observation_context(signal).send().await
                };
                let work = late_goaway::<$rt, _, _, _>(peer, &client.inner.core.pool, get, post, expiring);
                crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(6)))
                    .await.expect("late H2 failure did not complete");
            }).unwrap();
        }

        #[test]
        fn $lifetime() {
            use crate::runtime::{$rt, $module::TcpConnector};
            let (_server, peer) = start_peer(1);
            $rt::block_on(async {
                let client = settings(crate::client::$client::<$rt, TcpConnector>::builder())
                    .pool_max_connections_per_key(2)
                    .pool_max_lifetime(Duration::from_secs(60))
                    .$build().unwrap();
                let url = format!("http://{}/events", peer.addr);
                let get = async || client.$get(&url).unwrap().h2c_prior_knowledge().send().await.unwrap();
                let post = async |body, signal| client.$post(&url).unwrap().h2c_prior_knowledge()
                    .body_stream(body).observation_context(signal).send().await.unwrap();
                let work = spare::claimed_at_lifetime::<$rt, _, _>(peer, &client.inner.core.pool, get, post);
                crate::timeout::race_deadline(work, $rt::sleep(Duration::from_secs(6)))
                    .await.expect("H2 lifetime blocked a claimed upload or its replacement");
            }).unwrap();
        }
    };
}

#[cfg(feature = "tokio")]
peer_credit_case!(
    tokio_peer_credit,
    tokio_spare_after_cancel,
    tokio_draining_spare_capacity,
    tokio_claimed_at_lifetime,
    tokio_late_goaway_preserves_replacement,
    tokio_goaway_replaces_full_connection,
    TokioRuntime,
    tokio_rt,
    HttpEngineSend,
    build,
    get,
    post,
    forward
);
#[cfg(feature = "smol")]
peer_credit_case!(
    smol_peer_credit,
    smol_spare_after_cancel,
    smol_draining_spare_capacity,
    smol_claimed_at_lifetime,
    smol_late_goaway_preserves_replacement,
    smol_goaway_replaces_full_connection,
    SmolRuntime,
    smol_rt,
    HttpEngineSend,
    build,
    get,
    post,
    forward
);
#[cfg(feature = "compio")]
peer_credit_case!(
    compio_peer_credit,
    compio_spare_after_cancel,
    compio_draining_spare_capacity,
    compio_claimed_at_lifetime,
    compio_late_goaway_preserves_replacement,
    compio_goaway_replaces_full_connection,
    CompioRuntime,
    compio_rt,
    HttpEngineLocal,
    build,
    get,
    post,
    forward
);

#[tokio::test]
async fn waiting_for_peer_credit_alone_never_expands_the_pool() {
    use crate::runtime::test_runtime::{DevPollRuntime, DevTcpConnector};

    let mut peer = peer(1).await;
    let client = crate::HttpEngine::<DevPollRuntime, DevTcpConnector>::builder()
        .pool_http2_expand_to(4)
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let get = |path: &str| {
        client
            .get(&format!("http://{}{path}", peer.addr))
            .unwrap()
            .h2c_prior_knowledge()
            .send()
    };
    let first = get("/events").await.unwrap();
    let (_, mut stream) = peer.events.recv().await.unwrap();
    let mut second = Box::pin(get("/next"));
    assert!(poll(&mut second).is_pending());
    let stats = client.pool_stats();
    assert_eq!(
        (stats.connections, stats.in_flight_requests, stats.waiters),
        (1, 2, 0)
    );
    assert_eq!((peer.count.connections(), peer.count.requests()), (1, 1));
    stream.send_data(Bytes::new(), true).unwrap();
    first.bytes().await.unwrap();
    assert_eq!(second.await.unwrap().headers()["x-test-connection"], "1");
    assert_eq!((peer.count.connections(), peer.count.requests()), (1, 2));
}
