use std::convert::Infallible;
use std::fmt::Write;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aioduct::runtime::{ConnectorSend, RuntimePoll, TokioRuntime, tokio_rt};
#[cfg(feature = "smol")]
use aioduct::runtime::{SmolRuntime, smol_rt};
use aioduct::tls::{Certificate, RustlsConnector};
use aioduct::{HttpEngine, HttpEngineBuilder, RetryConfig};
use aioduct_test_server::ConnectionCounter;
use aioduct_test_server::h3::h3_server_streaming;
use aioduct_test_server::tls::tls_server_with;
use bytes::{Buf, Bytes};
use http::{Response, Version, header::ALT_SVC};
use http_body_util::Full;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Fresh,
    First,
    Replace,
    ReplaceWhileHeld,
    Clear,
    Evict,
    Expire,
}

#[derive(Default)]
struct Gates {
    arrived: Notify,
    send_headers: Notify,
    finish_body: Notify,
    finish_b: Notify,
}

struct Peers {
    origin: String,
    filler: String,
    roots: Vec<Certificate>,
    gates: Arc<Gates>,
    tcp: ConnectionCounter,
    a: ConnectionCounter,
    b: ConnectionCounter,
}

impl Peers {
    async fn start(change: Change) -> Self {
        let gates = Arc::new(Gates::default());
        let gate = gates.clone();
        let (b, b_cert, b_count) = h3_server_streaming(move |request, mut stream| {
            let gate = gate.clone();
            async move {
                let body = if request.method() == http::Method::POST {
                    let mut body = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    Bytes::from(body)
                } else {
                    Bytes::from_static(b"B")
                };
                stream.send_response(Response::new(())).await.unwrap();
                if matches!(request.uri().path(), "/hold-b" | "/ahead") {
                    gate.finish_b.notified().await;
                }
                stream.send_data(body).await.unwrap();
                stream.finish().await.unwrap();
            }
        })
        .await;
        let gate = gates.clone();
        let (a, a_cert, a_count) = h3_server_streaming(move |request, mut stream| {
            let gate = gate.clone();
            async move {
                let held = request.uri().path() == "/hold";
                let mut head = Response::builder();
                if held {
                    gate.arrived.notify_one();
                    gate.send_headers.notified().await;
                    head = match change {
                        Change::First | Change::Replace | Change::ReplaceWhileHeld => {
                            head.header(ALT_SVC, format!("h3=\":{}\"", b.port()))
                        }
                        Change::Clear => head.header(ALT_SVC, "clear"),
                        _ => head,
                    };
                }
                stream.send_response(head.body(()).unwrap()).await.unwrap();
                if held {
                    gate.finish_body.notified().await;
                }
                stream.send_data(Bytes::from_static(b"A")).await.unwrap();
                stream.finish().await.unwrap();
            }
        })
        .await;
        let (origin, tcp_cert, tcp) = tls_server_with(&[b"http/1.1"], move |req| async move {
            let mut head = Response::builder();
            if req.uri().path() == "/seed" {
                let age = if change == Change::Expire { 2 } else { 3600 };
                head = head.header(ALT_SVC, format!("h3=\":{}\"; ma={age}", a.port()));
            }
            Ok::<_, Infallible>(head.body(Full::new(Bytes::from_static(b"TCP"))).unwrap())
        })
        .await;
        let mut roots = vec![
            Certificate::from_der(tcp_cert.to_vec()),
            Certificate::from_der(a_cert.to_vec()),
            Certificate::from_der(b_cert.to_vec()),
        ];
        let filler = if change == Change::Evict {
            let (filler, filler_cert, _) = tls_server_with(&[b"http/1.1"], |_| async {
                let mut field = String::new();
                for port in 1..=5000 {
                    if port > 1 {
                        field.push(',');
                    }
                    write!(field, "h2=\":{port}\"").unwrap();
                }
                Ok::<_, Infallible>(
                    Response::builder()
                        .header(ALT_SVC, field)
                        .body(Full::new(Bytes::from_static(b"filler")))
                        .unwrap(),
                )
            })
            .await;
            roots.push(Certificate::from_der(filler_cert.to_vec()));
            format!("https://localhost:{}/fill", filler.port())
        } else {
            String::new()
        };
        Self {
            origin: format!(
                "https://localhost:{}",
                if change == Change::First {
                    a.port()
                } else {
                    origin.port()
                }
            ),
            filler,
            roots,
            gates,
            tcp,
            a: a_count,
            b: b_count,
        }
    }

    fn builder<R: RuntimePoll, C: ConnectorSend + Default>(&self) -> HttpEngineBuilder<R, C> {
        HttpEngine::<R, C>::builder()
            .tls(RustlsConnector::with_extra_roots(&self.roots))
            .resolver(|request: aioduct::ResolveRequest| async move {
                Ok(vec![([127, 0, 0, 1], request.port).into()])
            })
            .http3(aioduct::Http3Mode::AltSvc)
            .http3_config(super::loopback_quic_config())
            .pool_max_connections_per_key(1)
            .pool_max_in_flight_requests_per_connection(1)
            .pool_max_waiters(4)
            .pool_connection_wait_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(10))
            .retry(RetryConfig::default().max_retries(0))
    }

    fn counts(&self) -> [(usize, usize); 3] {
        [&self.tcp, &self.a, &self.b].map(|peer| (peer.connections(), peer.requests()))
    }
}

async fn check<R: RuntimePoll, C: ConnectorSend + Default>(
    p: Peers,
    change: Change,
    can_pause: bool,
) {
    let mut builder = p.builder::<R, C>();
    if change == Change::ReplaceWhileHeld {
        let wait_timeout = if can_pause {
            Duration::from_millis(400)
        } else {
            Duration::from_millis(220)
        };
        builder = builder.pool_connection_wait_timeout(wait_timeout);
    }
    let client = builder.build().unwrap();
    let get = |path| {
        let request = client.get(&format!("{}{path}", p.origin)).unwrap();
        if change == Change::First {
            request.version(Version::HTTP_3)
        } else {
            request
        }
        .send()
    };
    let start = R::now();
    let tcp_seed = usize::from(change != Change::First);
    if tcp_seed != 0 {
        assert_eq!(get("/seed").await.unwrap().text().await.unwrap(), "TCP");
    }
    let mut held = Box::pin(get("/hold"));
    tokio::select! {
        _ = p.gates.arrived.notified() => {}
        response = &mut held => panic!("A did not hold its response: {response:?}"),
    }
    let mut queued = Box::pin(get("/queued"));
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    assert_eq!(p.counts(), [(tcp_seed, tcp_seed), (1, 1), (0, 0)]);
    if change == Change::Expire {
        assert!(R::now().saturating_duration_since(start) < Duration::from_secs(2));
    }
    p.gates.send_headers.notify_one();
    let held = held.await.unwrap();
    assert_eq!(held.version(), Version::HTTP_3);
    if change == Change::ReplaceWhileHeld {
        // Keep polling both requests while A's only exchange stays occupied.
        let mut next = Box::pin(get("/new"));
        let next = tokio::select! {
            result = &mut next => result,
            result = &mut queued => panic!("queued finished before /new: {result:?}"),
        };
        if can_pause {
            tokio::time::pause();
        }
        let error = queued.await.unwrap_err();
        if can_pause {
            tokio::time::resume();
        }
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::PoolWaitTimeout
            ),
            "{error:?}"
        );
        assert_eq!(next.unwrap().text().await.unwrap(), "B");
        assert_eq!(p.counts(), [(1, 1), (1, 1), (1, 1)]);
        p.gates.finish_body.notify_one();
        assert_eq!(held.text().await.unwrap(), "A");
        return;
    }
    match change {
        Change::First => assert_eq!(get("/fresh").await.unwrap().text().await.unwrap(), "B"),
        Change::Expire if can_pause => {
            // Let QUIC finish exchanging ACKs for `/hold` before pausing so
            // advancing virtual time does not trigger PTO backoff on `A`.
            tokio::time::sleep(Duration::from_millis(60)).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(2100)).await;
            tokio::time::resume();
        }
        Change::Expire => R::sleep(Duration::from_millis(2100)).await,
        Change::Evict => {
            let fill = client.get(&p.filler).unwrap().send().await.unwrap();
            assert_eq!(fill.text().await.unwrap(), "filler");
        }
        _ => {}
    }
    assert_eq!(p.a.connections(), 1);
    p.gates.finish_body.notify_one();
    assert_eq!(held.text().await.unwrap(), "A");
    let queued = queued.await.unwrap();
    let version = queued.version();
    let peer = queued.text().await.unwrap();
    let (expected, expected_version, counts) = match change {
        Change::First => ("B", Version::HTTP_3, [(0, 0), (1, 1), (2, 2)]),
        Change::Fresh => ("A", Version::HTTP_3, [(1, 1), (2, 2), (0, 0)]),
        Change::Replace => ("B", Version::HTTP_3, [(1, 1), (1, 1), (1, 1)]),
        Change::Clear | Change::Evict | Change::Expire => {
            ("TCP", Version::HTTP_11, [(1, 2), (1, 1), (0, 0)])
        }
        Change::ReplaceWhileHeld => unreachable!(),
    };
    assert_eq!(
        (peer.as_str(), version, p.counts()),
        (expected, expected_version, counts),
        "{change:?}"
    );
}

fn server_runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn current_thread_runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

fn check_tokio_queued_change(server: &Runtime, change: Change) {
    let peers = server.block_on(Peers::start(change));
    current_thread_runtime().block_on(check::<TokioRuntime, tokio_rt::TcpConnector>(
        peers, change, true,
    ));
}

#[cfg(feature = "smol")]
fn check_smol_queued_change(server: &Runtime, change: Change) {
    let peers = server.block_on(Peers::start(change));
    smol::block_on(check::<SmolRuntime, smol_rt::TcpConnector>(
        peers, change, false,
    ));
}

fn check_queued_change(change: Change) {
    let server = server_runtime();
    check_tokio_queued_change(&server, change);
    #[cfg(feature = "smol")]
    check_smol_queued_change(&server, change);
}

#[test]
fn explicit_h3_queued_at_origin_uses_its_first_advertisement_for_a_new_dial() {
    check_queued_change(Change::First);
}

#[test]
fn queued_dial_uses_the_replacement() {
    check_queued_change(Change::Replace);
}

#[test]
fn queued_dial_after_clear_uses_tcp() {
    check_queued_change(Change::Clear);
}

#[test]
fn queued_dial_after_fifo_eviction_uses_tcp() {
    check_queued_change(Change::Evict);
}

#[test]
fn tokio_queued_dial_after_expiry_uses_tcp() {
    check_tokio_queued_change(&server_runtime(), Change::Expire);
}

#[cfg(feature = "smol")]
#[test]
fn smol_queued_dial_after_expiry_uses_tcp() {
    check_smol_queued_change(&server_runtime(), Change::Expire);
}

#[test]
fn queued_dial_keeps_a_fresh_service() {
    check_queued_change(Change::Fresh);
}

#[test]
fn occupied_service_keeps_its_waiter_through_timeout() {
    check_queued_change(Change::ReplaceWhileHeld);
}

#[derive(Debug, Copy, Clone, PartialEq)]
enum DestinationWait {
    Fifo,
    PoolTimeout,
    ConnectTimeout,
    RequestTimeout,
}

#[tokio::test]
async fn queued_stream_can_use_an_established_connection_after_replacement() {
    let p = Peers::start(Change::Replace).await;
    let origin_port = p.origin.parse::<http::Uri>().unwrap().port_u16().unwrap();
    let dns_started = Arc::new(Notify::new());
    let started = dns_started.clone();
    let (allow_dns, gate) = tokio::sync::watch::channel(false);
    let client = p
        .builder::<TokioRuntime, tokio_rt::TcpConnector>()
        .pool_max_in_flight_requests_per_connection(2)
        .resolver(move |request: aioduct::ResolveRequest| {
            let started = started.clone();
            let mut gate = gate.clone();
            async move {
                if request.port != origin_port {
                    started.notify_one();
                    gate.wait_for(|open| *open).await.unwrap();
                }
                Ok(vec![([127, 0, 0, 1], request.port).into()])
            }
        })
        .build()
        .unwrap();
    let get = |path| client.get(&format!("{}{path}", p.origin)).unwrap().send();
    assert_eq!(get("/seed").await.unwrap().text().await.unwrap(), "TCP");
    let mut held = Box::pin(get("/hold"));
    tokio::select! {
        _ = dns_started.notified() => {}
        result = &mut held => panic!("expected a pending dial, got {result:?}"),
    }
    let mut queued = Box::pin(get("/queued"));
    assert!(futures_util::poll!(&mut queued).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    allow_dns.send(true).unwrap();
    tokio::select! {
        _ = p.gates.arrived.notified() => {}
        result = &mut held => panic!("expected A to hold its response, got {result:?}"),
    }
    // The FIFO can now offer A's second stream. Publish B before claiming it.
    p.gates.send_headers.notify_one();
    let held = held.await.unwrap();
    assert_eq!(queued.await.unwrap().text().await.unwrap(), "A");
    assert_eq!(get("/new").await.unwrap().text().await.unwrap(), "B");
    p.gates.finish_body.notify_one();
    assert_eq!(held.text().await.unwrap(), "A");
    assert_eq!(p.counts(), [(1, 1), (1, 2), (1, 1)]);
}

#[tokio::test]
async fn rerouted_upload_joins_the_destination_fifo() {
    check_rerouted_upload(DestinationWait::Fifo).await;
}

#[tokio::test]
async fn rerouted_upload_keeps_its_pool_wait_deadline() {
    check_rerouted_upload(DestinationWait::PoolTimeout).await;
}

#[tokio::test]
async fn rerouted_upload_keeps_its_connect_deadline() {
    check_rerouted_upload(DestinationWait::ConnectTimeout).await;
}

#[tokio::test]
async fn rerouted_upload_keeps_its_request_deadline() {
    check_rerouted_upload(DestinationWait::RequestTimeout).await;
}

async fn check_rerouted_upload(wait: DestinationWait) {
    let p = Peers::start(Change::Replace).await;
    let short = Duration::from_millis(750);
    let builder = p
        .builder::<TokioRuntime, tokio_rt::TcpConnector>()
        .pool_max_waiters(2);
    let client = match wait {
        DestinationWait::Fifo => builder,
        DestinationWait::PoolTimeout => builder.pool_connection_wait_timeout(short),
        DestinationWait::ConnectTimeout => builder.connect_timeout(short),
        DestinationWait::RequestTimeout => builder.timeout(short),
    }
    .build()
    .unwrap();
    let get = |path| client.get(&format!("{}{path}", p.origin)).unwrap().send();
    assert_eq!(get("/seed").await.unwrap().text().await.unwrap(), "TCP");
    let mut held = Box::pin(get("/hold"));
    tokio::select! {
        _ = p.gates.arrived.notified() => {}
        result = &mut held => panic!("expected held request, got {result:?}"),
    }
    let body = aioduct::body::StreamingBody::new(Full::new(Bytes::from_static(b"one-shot upload")));
    let started = tokio::time::Instant::now();
    let mut upload = Box::pin(
        client
            .post(&format!("{}/upload", p.origin))
            .unwrap()
            .body_stream(body)
            .send(),
    );
    assert!(futures_util::poll!(&mut upload).is_pending());
    assert_eq!(client.pool_stats().waiters, 1);
    p.gates.send_headers.notify_one();
    let held = held.await.unwrap();
    let held_b = get("/hold-b").await.unwrap();
    let mut ahead = Box::pin(get("/ahead"));
    assert!(futures_util::poll!(&mut ahead).is_pending());
    assert_eq!(client.pool_stats().waiters, 2);
    if wait != DestinationWait::Fifo {
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(400)).await;
        tokio::time::resume();
    }
    p.gates.finish_body.notify_one();
    assert_eq!(held.text().await.unwrap(), "A");
    // Both waiters must now be counted on B. The older request at this
    // destination registered after the upload originally queued on A.
    tokio::time::timeout(short, async {
        loop {
            assert!(futures_util::poll!(&mut upload).is_pending(), "{wait:?}");
            if client.pool_stats().hosts.iter().any(|row| row.waiters == 2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    if wait != DestinationWait::Fifo {
        let expected_tcp_requests = match wait {
            DestinationWait::ConnectTimeout => {
                // Verify the original connect deadline was NOT restarted on
                // reroute: advance just past `started + short` (755ms, well
                // below a restarted `400ms + 750ms = 1150ms` deadline) and
                // poll `upload` while still paused so it must already have
                // left the H3 wait queue (waiters drops from 2 to 1) before
                // resuming real time for the loopback TCP fallback exchange.
                tokio::time::pause();
                tokio::time::sleep_until(started + short + Duration::from_millis(5)).await;
                let ready = futures_util::poll!(&mut upload);
                if ready.is_pending() {
                    assert_eq!(
                        client.pool_stats().waiters,
                        1,
                        "upload should have exited the H3 wait queue at the original connect deadline"
                    );
                }
                tokio::time::resume();
                let response = match ready {
                    std::task::Poll::Ready(res) => res,
                    std::task::Poll::Pending => {
                        tokio::time::timeout(Duration::from_secs(2), &mut upload)
                            .await
                            .expect(
                                "opportunistic Alt-Svc fallback should complete promptly over TCP",
                            )
                    }
                }
                .expect("opportunistic Alt-Svc ConnectTimeout should fall back to TCP");
                assert_eq!(response.version(), Version::HTTP_11);
                assert_eq!(response.text().await.unwrap(), "TCP");
                2
            }
            DestinationWait::PoolTimeout | DestinationWait::RequestTimeout => {
                tokio::time::pause();
                let error =
                    tokio::time::timeout_at(started + Duration::from_millis(1050), &mut upload)
                        .await
                        .expect("the original deadline was restarted")
                        .unwrap_err();
                tokio::time::resume();
                match wait {
                    DestinationWait::PoolTimeout => assert!(
                        matches!(
                            error.inner().unwrap_or(&error),
                            aioduct::AioductError::PoolWaitTimeout
                        ),
                        "{error:?}"
                    ),
                    DestinationWait::RequestTimeout => assert!(
                        matches!(
                            error.inner().unwrap_or(&error),
                            aioduct::AioductError::Timeout
                        ),
                        "{error:?}"
                    ),
                    _ => unreachable!(),
                }
                1
            }
            DestinationWait::Fifo => unreachable!(),
        };
        drop(ahead);
        p.gates.finish_b.notify_one();
        assert_eq!(held_b.text().await.unwrap(), "B");
        assert_eq!(client.pool_stats().waiters, 0);
        assert_eq!(p.counts(), [(1, expected_tcp_requests), (1, 1), (1, 1)]);
        return;
    }
    p.gates.finish_b.notify_one();
    assert_eq!(held_b.text().await.unwrap(), "B");
    let ahead = ahead.await.unwrap();
    assert!(futures_util::poll!(&mut upload).is_pending());
    assert_eq!(p.b.requests(), 2);
    p.gates.finish_b.notify_one();
    assert_eq!(ahead.text().await.unwrap(), "B");
    assert_eq!(
        upload.await.unwrap().text().await.unwrap(),
        "one-shot upload"
    );
    assert_eq!(p.counts(), [(1, 1), (1, 1), (3, 3)]);
}

#[derive(Clone, Copy, PartialEq)]
enum CandidateChange {
    WithdrawToTcp,
    WithdrawToOrigin,
    FirstAdvertisement,
}

async fn change_between_quic_candidates(limit: usize, change: CandidateChange) {
    use tokio::net::UdpSocket;

    let (origin_quic, quic_cert, origin_h3) = aioduct_test_server::h3::h3_server_with(|_, _| {
        (http::StatusCode::OK, Bytes::from_static(b"origin H3"))
    })
    .await;
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addrs = [first.local_addr().unwrap(), second.local_addr().unwrap()];
    let gates = Arc::new(Gates::default());
    let gate = gates.clone();
    let (tcp, tcp_cert, tcp_count) = tls_server_with(&[b"http/1.1"], move |req| {
        let gate = gate.clone();
        async move {
            let mut head = Response::builder();
            match req.uri().path() {
                "/seed" => {
                    head = head.header(ALT_SVC, format!("h3=\"old.test:{}\"", addrs[0].port()))
                }
                "/update" => {
                    gate.arrived.notify_one();
                    gate.send_headers.notified().await;
                    head = if change == CandidateChange::FirstAdvertisement {
                        head.header(ALT_SVC, format!(r#"h3="127.0.0.1:{}""#, origin_quic.port()))
                    } else {
                        head.header(ALT_SVC, "clear")
                    };
                }
                _ => {}
            }
            Ok::<_, Infallible>(
                head.body(Full::new(Bytes::from_static(b"origin TCP")))
                    .unwrap(),
            )
        }
    })
    .await;
    let origin_addr = if change == CandidateChange::WithdrawToOrigin {
        origin_quic
    } else {
        tcp
    };
    let direct: &[SocketAddr] = if change == CandidateChange::FirstAdvertisement {
        &addrs
    } else {
        std::slice::from_ref(&origin_addr)
    };
    let client = HttpEngine::<TokioRuntime, tokio_rt::TcpConnector>::builder()
        .local_address([127, 0, 0, 1].into())
        .http3_config(super::loopback_quic_config())
        .resolve_to_addrs("old.test", &addrs)
        .resolve_to_addrs("localhost", direct)
        .tls(RustlsConnector::with_extra_roots(&[
            Certificate::from_der(quic_cert.to_vec()),
            Certificate::from_der(tcp_cert.to_vec()),
        ]))
        .http3(aioduct::Http3Mode::AltSvc)
        .pool_max_connections_per_key(limit)
        .no_connection_reuse()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let origin = format!("localhost:{}", origin_addr.port());
    let get = |path| client.get(&format!("https://{origin}/{path}")).unwrap();
    let control = |path| get(path).force_addr(tcp).send();
    // Start over TCP before the origin advertises QUIC.
    let mut update = Box::pin(control("update"));
    tokio::select! {
        _ = gates.arrived.notified() => {}
        result = &mut update => panic!("expected a held TCP response, got {result:?}"),
    }
    if change != CandidateChange::FirstAdvertisement {
        assert_eq!(
            control("seed").await.unwrap().text().await.unwrap(),
            "origin TCP"
        );
    }
    let req = get("request");
    let req = if change != CandidateChange::WithdrawToTcp {
        req.version(Version::HTTP_3)
    } else {
        req
    };
    let mut pending = Box::pin(req.send());
    let mut packet = [0; 2048];
    tokio::select! {
        size = first.recv(&mut packet) => assert!(size.unwrap() >= 1200),
        result = &mut pending => panic!("expected QUIC Initial at first address, got {result:?}"),
    }
    // Hold the dial future while a different transfer updates Alt-Svc.
    // Candidate two must revalidate both withdrawals and first advertisements.
    gates.send_headers.notify_one();
    assert_eq!(update.await.unwrap().text().await.unwrap(), "origin TCP");
    assert!(futures_util::poll!(&mut pending).is_pending());
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(260)).await;
    tokio::time::resume();
    let response = tokio::select! {
        biased;
        packet = second.recv(&mut packet) => panic!("withdrawn candidate received {packet:?} bytes"),
        result = pending => result.unwrap(),
    };
    if change != CandidateChange::WithdrawToTcp {
        assert_eq!(response.version(), Version::HTTP_3);
        assert_eq!(response.text().await.unwrap(), "origin H3");
        assert_eq!(
            (tcp_count.requests(), origin_h3.requests()),
            (
                if change == CandidateChange::FirstAdvertisement {
                    1
                } else {
                    2
                },
                1
            )
        );
    } else {
        assert_eq!(response.version(), Version::HTTP_11);
        assert_eq!(response.text().await.unwrap(), "origin TCP");
        assert_eq!((tcp_count.requests(), origin_h3.requests()), (3, 0));
    }
    assert_eq!(
        second.try_recv(&mut packet).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.pool_stats().connections != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the withdrawn candidates must release their physical slots");
}

#[tokio::test]
async fn first_advertisement_redirects_the_next_shared_quic_candidate() {
    change_between_quic_candidates(0, CandidateChange::FirstAdvertisement).await;
}

#[tokio::test]
async fn first_advertisement_redirects_the_next_exclusive_quic_candidate() {
    change_between_quic_candidates(2, CandidateChange::FirstAdvertisement).await;
}

#[tokio::test]
async fn withdrawn_shared_candidate_uses_tcp() {
    change_between_quic_candidates(0, CandidateChange::WithdrawToTcp).await;
}

#[tokio::test]
async fn withdrawn_shared_candidate_preserves_required_h3() {
    change_between_quic_candidates(0, CandidateChange::WithdrawToOrigin).await;
}

#[tokio::test]
async fn withdrawn_exclusive_candidate_uses_tcp() {
    change_between_quic_candidates(2, CandidateChange::WithdrawToTcp).await;
}

#[tokio::test]
async fn withdrawn_exclusive_candidate_preserves_required_h3() {
    change_between_quic_candidates(2, CandidateChange::WithdrawToOrigin).await;
}

#[tokio::test]
async fn stale_dns_at_the_same_port_cannot_fail_an_explicit_h3_request() {
    let (b, _, peer) = aioduct_test_server::h3::h3_server_with(|_, _| {
        (http::StatusCode::OK, Bytes::from_static(b"B"))
    })
    .await;
    for old_answer in [
        Ok("[::1]:443".parse().unwrap()),
        Err(io::ErrorKind::NotFound),
    ] {
        let gates = Arc::new(Gates::default());
        let gate = gates.clone();
        let (tcp, _, tcp_count) = tls_server_with(&[b"http/1.1"], move |req| {
            let gate = gate.clone();
            async move {
                let host = match req.uri().path() {
                    "/seed" => "old.test",
                    "/rotate" => {
                        gate.arrived.notify_one();
                        gate.send_headers.notified().await;
                        "new.test"
                    }
                    other => panic!("unexpected TCP request at {other}"),
                };
                Ok::<_, Infallible>(
                    Response::builder()
                        .header(ALT_SVC, format!("h3=\"{host}:{}\"", b.port()))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            }
        })
        .await;
        let (release_dns, wait) = tokio::sync::watch::channel(false);
        let started = Arc::new(Notify::new());
        let dns_started = started.clone();
        let client = HttpEngine::<TokioRuntime, tokio_rt::TcpConnector>::builder()
            .local_address([127, 0, 0, 1].into())
            .tls(RustlsConnector::danger_accept_invalid_certs())
            .http3(aioduct::Http3Mode::AltSvc)
            .http3_config(super::loopback_quic_config())
            .resolver(move |request: aioduct::ResolveRequest| {
                assert_eq!(request.port, b.port());
                let is_new = request.host == "new.test";
                if !is_new {
                    assert_eq!(request.host, "old.test");
                }
                let mut wait = wait.clone();
                let started = started.clone();
                async move {
                    if is_new {
                        return Ok(vec![b]);
                    }
                    started.notify_one();
                    wait.wait_for(|ready| *ready).await.unwrap();
                    old_answer
                        .map(|addr| vec![addr])
                        .map_err(|e| std::io::Error::from(e).into())
                }
            })
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let get = |path| client.get(&format!("https://{tcp}/{path}")).unwrap();
        let mut rotate = Box::pin(get("rotate").send());
        tokio::select! {
            _ = gates.arrived.notified() => {}
            result = &mut rotate => panic!("unexpected rotation response {result:?}"),
        }
        get("seed").send().await.unwrap().bytes().await.unwrap();
        let mut pending = Box::pin(get("old").version(Version::HTTP_3).send());
        tokio::select! {
            _ = dns_started.notified() => {}
            result = &mut pending => panic!("old service did not wait for DNS: {result:?}"),
        }
        gates.send_headers.notify_one();
        rotate.await.unwrap().bytes().await.unwrap();
        let before = peer.requests();
        assert_eq!(
            get("confirm").send().await.unwrap().text().await.unwrap(),
            "B"
        );
        release_dns.send(true).unwrap();
        let response = pending.await.unwrap();
        assert_eq!(response.version(), Version::HTTP_3);
        assert_eq!(response.text().await.unwrap(), "B");
        assert_eq!((tcp_count.requests(), peer.requests() - before), (2, 2));
    }
}
