use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use aioduct::{
    ClientSideLoadBalancingConfig, EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointPlan,
    EndpointQuery, EndpointScope, Resolve, ResolvePlan, ResolveRequest, RuntimeCompletion,
};
use aioduct_test_server::{
    ConnectionCounter,
    h1::h1_server,
    h2::{h2_server, h2_server_with},
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http_body_util::StreamBody;
use hyper::body::Frame;
use smol::channel;

#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
mod h3;
#[cfg(feature = "tokio")]
mod recovery;

// Acknowledge the publication on the next poll of the answer stream. Tests can
// change the view at a specific point without sleeping through a refresh period.
struct Answers {
    next: channel::Receiver<Vec<SocketAddr>>,
    published: channel::Sender<()>,
}

struct Updates {
    next: channel::Sender<Vec<SocketAddr>>,
    published: channel::Receiver<()>,
}

impl Updates {
    async fn replace(&self, addrs: &[SocketAddr]) {
        self.next.send(addrs.to_vec()).await.unwrap();
        self.published.recv().await.unwrap();
    }
}

fn answers(initial: &[SocketAddr]) -> (Answers, Updates) {
    let (resolver, updates) = pending_answers();
    updates.next.try_send(initial.to_vec()).unwrap();
    (resolver, updates)
}

fn pending_answers() -> (Answers, Updates) {
    let (tx, rx) = channel::unbounded();
    let (ack, applied) = channel::unbounded();
    (
        Answers {
            next: rx,
            published: ack,
        },
        Updates {
            next: tx,
            published: applied,
        },
    )
}

fn policy() -> ClientSideLoadBalancingConfig {
    ClientSideLoadBalancingConfig::default()
        .min_refresh_interval(Duration::from_millis(5))
        .refresh_interval(Duration::from_millis(5))
}

impl Resolve for Answers {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("managed requests must not issue ordinary DNS queries")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let next = self.next.clone();
        let published = self.published.clone();
        let answer = stream::once(async move {
            let addresses = next
                .recv()
                .await
                .map_err(|_| aioduct::AioductError::Timeout)?;
            Ok(EndpointAnswer {
                scope: EndpointScope {
                    fqdn: None,
                    view: Default::default(),
                    families: EndpointFamilies::Both,
                },
                families: EndpointFamilies::Both,
                outcome: EndpointOutcome::Addresses(addresses),
                valid_until: None,
            })
        });
        EndpointPlan::from_stream(answer.chain(stream::poll_fn(move |_| {
            let _ = published.try_send(());
            std::task::Poll::Ready(None)
        })))
        .with_deadline(query.deadline)
    }
}

// A dual-stack resolver may stream one family while the other is still pending.
struct FirstFamily(SocketAddr);

impl Resolve for FirstFamily {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("managed requests must not issue ordinary DNS queries")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        assert_eq!(query.host, "jobs.test");
        assert_eq!(query.port, 80);
        let answer = EndpointAnswer {
            scope: EndpointScope {
                fqdn: Some("jobs.test.".to_owned()),
                view: Default::default(),
                families: EndpointFamilies::Both,
            },
            families: EndpointFamilies::Ipv4,
            outcome: EndpointOutcome::Addresses(vec![self.0]),
            valid_until: Some(std::time::Instant::now() + Duration::from_secs(30)),
        };
        EndpointPlan::from_stream(stream::iter([Ok(answer)]).chain(stream::pending()))
            .with_deadline(query.deadline)
    }
}

struct Peer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    finish: channel::Sender<()>,
}

async fn streaming_peer() -> Peer {
    let (finish, rx) = channel::unbounded();
    let (addr, counter) = h2_server_with(move |req| {
        let rx = rx.clone();
        async move {
            let path = req.uri().path().to_owned();
            let first = stream::iter([Ok::<_, Infallible>(Frame::data(Bytes::from(format!(
                "data: {path}\n\n"
            ))))]);
            let last = stream::once(async move {
                if path == "/hold" {
                    let _ = rx.recv().await;
                }
                Ok(Frame::data(Bytes::from_static(b"data: done\n\n")))
            });
            Ok(http::Response::builder()
                .header("content-type", "text/event-stream")
                .body(StreamBody::new(first.chain(last)))
                .unwrap())
        }
    })
    .await;
    Peer {
        addr,
        counter,
        finish,
    }
}

#[cfg(feature = "rustls")]
async fn tls_gate(
    target: SocketAddr,
) -> (
    SocketAddr,
    futures_channel::oneshot::Receiver<()>,
    futures_channel::oneshot::Sender<()>,
) {
    use futures_channel::oneshot;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, observed) = oneshot::channel();
    let (resume, wait) = oneshot::channel();
    tokio::spawn(async move {
        let (mut incoming, _) = listener.accept().await.unwrap();
        incoming.set_nodelay(true).unwrap();
        // Receiving the beginning of ClientHello proves TCP is established.
        assert_ne!(incoming.peek(&mut [0u8; 1]).await.unwrap(), 0);
        accepted.send(()).unwrap();
        if wait.await.is_ok() {
            let mut outgoing = TcpStream::connect(target).await.unwrap();
            outgoing.set_nodelay(true).unwrap();
            let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
        }
    });
    (addr, observed, resume)
}

// Keep the loopback peers alive independently of the client executor.
fn peers() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

macro_rules! dispatch_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use super::super::super::{
                    Duration, FirstFamily, RuntimeCompletion, answers, h1_server, h2_server, peers,
                    pending_answers, policy, streaming_peer,
                };
                use aioduct::runtime::$runtime;
                use aioduct::$client;

                #[test]
                fn first_dns_family_allows_dial_and_reuse_before_the_second_answer() {
                    let server = peers();
                    let (addr, counter) = server.block_on(h1_server());
                    let observer = aioduct_test_support::observation::TestObserver::default();
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(FirstFamily(addr))
                            .client_side_load_balancing(Default::default())
                            .observer(observer.clone())
                            .timeout(Duration::from_secs(2))
                            .build().unwrap();
                        for _ in 0..2 {
                            let response = client.get("http://jobs.test/").unwrap().send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(addr));
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                        assert_eq!((counter.connections(), counter.requests()), (1, 2));
                        let events = observer.phases();
                        let routing: Vec<_> = events.iter().map(String::as_str).filter(|event| {
                            event.starts_with("PoolLookup(")
                                || matches!(*event, "AcquisitionComplete(Dns)" | "Established")
                        }).collect();
                        assert_eq!(routing, [
                            "AcquisitionComplete(Dns)", "PoolLookup(Miss)", "Established",
                            "AcquisitionComplete(Dns)", "PoolLookup(Hit)",
                        ]);
                    }).unwrap();
                }

                #[test]
                fn cold_discovery_respects_the_connection_deadline() {
                    let (resolver, _updates) = pending_answers();
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(Default::default())
                            .connect_timeout(Duration::from_millis(100))
                            .timeout(Duration::from_secs(2))
                            .build().unwrap();
                        let error = client.get("http://jobs.test/").unwrap()
                            .send().await.unwrap_err();
                        assert!(matches!(error.inner().unwrap_or(&error),
                            aioduct::AioductError::ConnectTimeout), "{error:?}");
                        assert_eq!(client.pool_stats().connections, 0);
                        assert_eq!(client.pool_stats().waiters, 0);
                    }).unwrap();
                }

                #[test]
                fn adaptive_h2c_probes_the_winner_again_after_same_address_reentry() {
                    let server = peers();
                    let (h1, first) = server.block_on(h1_server());
                    let (h2, second) = server.block_on(h2_server());
                    let (resolver, updates) = answers(&[h1, h2]);
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let forward = async || {
                            let request = http::Request::builder()
                                .uri("/mixed")
                                .header("host", "downstream.test")
                                .body(http_body_util::Empty::<bytes::Bytes>::new()).unwrap();
                            let response = client.forward(request)
                                .upstream("http://jobs.test").adaptive_h2c()
                                .send().await.unwrap();
                            let addr = response.remote_addr().unwrap();
                            // Forwarding translates the response back to the downstream version.
                            assert!(addr == h1 || addr == h2);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                            addr
                        };
                        for _ in 0..6 { forward().await; }
                        updates.published.recv().await.unwrap();
                        assert_eq!(first.requests(), 3);
                        assert_eq!(first.connections(), 2, "one probe and one fallback");
                        assert_eq!(second.requests(), 3);
                        assert_eq!(second.connections(), 1);
                        updates.replace(&[h2]).await;
                        assert_eq!(forward().await, h2);
                        updates.replace(&[h1, h2]).await;
                        assert_eq!(forward().await, h1);
                        assert_eq!(first.connections(), 4, "the new generation must probe again");
                        assert_eq!(first.requests(), 4);
                    }).unwrap();
                }

                #[test]
                fn one_shot_forward_uses_a_new_connection_but_keeps_member_selection() {
                    let server = peers();
                    let (a, first) = server.block_on(h1_server());
                    let (b, second) = server.block_on(h1_server());
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolve_to_addrs("jobs.test", &[a, b])
                            .client_side_load_balancing(Default::default())
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        for _ in 0..4 {
                            let request = http::Request::builder().method("POST").uri("/upload")
                                .header("host", "downstream.test")
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"payload"))).unwrap();
                            let response = client.forward(request).upstream("http://jobs.test")
                                .preserve_host().send().await.unwrap();
                            response.text().await.unwrap();
                        }
                        for peer in [&first, &second] {
                            assert_eq!(peer.requests(), 2);
                            assert_eq!(peer.connections(), 2);
                        }
                    }).unwrap();
                }

                #[test]
                fn refused_cold_peer_reuses_the_warm_sender() {
                    let server = peers();
                    let (a, first) = server.block_on(h2_server());
                    // Reserve the port without listening so no other test can claim it.
                    let socket = ::tokio::net::TcpSocket::new_v4().unwrap();
                    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
                    let cold = socket.local_addr().unwrap();
                    let (resolver, updates) = answers(&[a]);
                    $runtime::block_on(async {
                        let client = $client::builder().resolver(resolver)
                            .client_side_load_balancing(policy())
                            .timeout(Duration::from_secs(3)).build().unwrap();
                        let get = async || {
                            let response = client.get("http://jobs.test/").unwrap()
                                .h2c_prior_knowledge().send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(a));
                            response.text().await.unwrap();
                        };
                        get().await;
                        updates.published.recv().await.unwrap();
                        updates.replace(&[a, cold]).await;
                        get().await;
                        assert_eq!(first.connections(), 1);
                        assert_eq!(first.requests(), 2);
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    }).unwrap();
                }

                #[test]
                fn dns_withdrawal_preserves_a_live_stream_and_routes_new_ids_to_the_new_view() {
                    let server = peers();
                    let one = server.block_on(streaming_peer());
                    let two = server.block_on(streaming_peer());
                    let c = server.block_on(streaming_peer());
                    let (resolver, updates) = answers(&[one.addr, two.addr]);
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .pool_max_connections_per_key(3)
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let get = async |path: &str| {
                            client.get(&format!("http://jobs.test/{path}")).unwrap()
                                .h2c_prior_knowledge().send().await.unwrap()
                        };
                        for _ in 0..6 { get("before").await.text().await.unwrap(); }
                        updates.published.recv().await.unwrap();
                        for peer in [&one, &two] {
                            assert_eq!(peer.counter.connections(), 1);
                            assert_eq!(peer.counter.requests(), 3);
                        }
                        let response = get("hold").await;
                        // A client's initial cursor is randomized. Name the actual SSE peer B.
                        let (a, b) = if response.remote_addr() == Some(one.addr) {
                            (&two, &one)
                        } else { (&one, &two) };
                        let mut sse = response.into_sse_stream();
                        assert!(matches!(sse.next().await.unwrap().unwrap(),
                            aioduct::sse::SseEvent::Message(message) if message.data == "/hold"));
                        for _ in 0..3 {
                            let response = get("busy").await;
                            assert_eq!(response.remote_addr(), Some(a.addr));
                            response.text().await.unwrap();
                        }
                        updates.replace(&[a.addr, c.addr]).await;
                        for id in 1..=6 {
                            let response = get(&format!("after-{id}")).await;
                            assert_ne!(response.remote_addr(), Some(b.addr));
                            assert!(response.text().await.unwrap().contains(&format!("/after-{id}")));
                        }
                        assert_eq!(b.counter.requests(), 4);
                        assert_eq!(c.counter.requests(), 3);
                        assert_eq!(a.counter.connections(), 1);
                        b.finish.try_send(()).unwrap();
                        assert!(matches!(sse.next().await.unwrap().unwrap(),
                            aioduct::sse::SseEvent::Message(message) if message.data == "done"));
                        assert!(sse.next().await.is_none());
                    }).unwrap();
                }

                #[test]
                fn h2_expansion_obeys_one_route_cap_and_wakes_the_waiter() {
                    let server = peers();
                    let a = server.block_on(streaming_peer());
                    let b = server.block_on(streaming_peer());
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolve_to_addrs("jobs.test", &[a.addr, b.addr])
                            .client_side_load_balancing(Default::default())
                            .pool_max_in_flight_requests_per_connection(1)
                            .pool_http2_expand_to(2)
                            .pool_max_connections_per_key(3)
                            .pool_connection_wait_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let get = async |path: &str| {
                            client.get(&format!("http://jobs.test/{path}")).unwrap()
                                .h2c_prior_knowledge().send().await.unwrap()
                        };
                        let mut held = Vec::new();
                        for _ in 0..3 {
                            held.push(get("hold").await);
                        }
                        assert_eq!(client.pool_stats().connections, 3);
                        assert_eq!(client.pool_stats().in_flight_requests, 3);
                        assert_eq!(a.counter.connections() + b.counter.connections(), 3);
                        let mut fourth = std::pin::pin!(get("next"));
                        assert!(futures_util::poll!(&mut fourth).is_pending());
                        assert_eq!(client.pool_stats().waiters, 1);
                        let released = if a.counter.connections() == 1 { &a } else { &b };
                        released.finish.try_send(()).unwrap();
                        let index = held.iter().position(|r| r.remote_addr() == Some(released.addr)).unwrap();
                        held.swap_remove(index).text().await.unwrap();
                        let response = fourth.await;
                        assert_eq!(response.remote_addr(), Some(released.addr));
                        response.text().await.unwrap();
                        assert_eq!(client.pool_stats().waiters, 0);
                        assert_eq!(a.counter.connections() + b.counter.connections(), 3);
                    }).unwrap();
                }

                #[test]
                fn idle_limit_retains_a_stable_subset_and_zero_rotates_all_members() {
                    let server = peers();
                    for idle in [2, 0] {
                        let peers: Vec<_> = (0..4).map(|_| server.block_on(streaming_peer())).collect();
                        let addrs: Vec<_> = peers.iter().map(|peer| peer.addr).collect();
                        $runtime::block_on(async {
                            let client = $client::builder()
                                .resolve_to_addrs("jobs.test", &addrs)
                                .client_side_load_balancing(Default::default())
                                .pool_max_idle_connections_per_key(idle)
                                .timeout(Duration::from_secs(3)).build().unwrap();
                            let get = async |path: &str| {
                                client.get(&format!("http://jobs.test/{path}")).unwrap()
                                    .h2c_prior_knowledge().send().await.unwrap()
                            };
                            for _ in 0..12 { get("short").await.text().await.unwrap(); }
                            if idle == 0 {
                                for peer in &peers {
                                    assert_eq!(peer.counter.requests(), 3);
                                    assert_eq!(peer.counter.connections(), 3);
                                }
                                return;
                            }
                            assert_eq!(client.pool_stats().checkout_hits, 10);
                            assert_eq!(client.pool_stats().capacity_evictions, 0);
                            let mut held = Vec::new();
                            for _ in 0..4 { held.push(get("hold").await); }
                            for peer in &peers {
                                assert_eq!(peer.counter.connections(), 1);
                                peer.finish.try_send(()).unwrap();
                            }
                            for response in held { response.text().await.unwrap(); }
                            // The exchange notifier reconciles the idle cache asynchronously.
                            let start = std::time::Instant::now();
                            while client.pool_stats().reusable_connections != 2 {
                                assert!(start.elapsed() < Duration::from_secs(1), "{:?}", client.pool_stats());
                                $runtime::sleep(Duration::from_millis(1)).await;
                            }
                        }).unwrap();
                    }
                }

                #[test]
                fn serial_requests_rotate_and_reuse_each_peer() {
                    let server = peers();
                    for h2 in [false, true] {
                        let start = async || {
                            if h2 {
                                h2_server().await
                            } else {
                                h1_server().await
                            }
                        };
                        let (a, first) = server.block_on(start());
                        let (b, second) = server.block_on(start());
                        for cap in [0, 2] {
                            first.reset();
                            second.reset();
                            $runtime::block_on(async {
                                let client = $client::builder()
                                    .resolve_to_addrs("jobs.test", &[a, b])
                                    .client_side_load_balancing(Default::default())
                                    .pool_max_connections_per_key(cap)
                                    .timeout(Duration::from_secs(3))
                                    .build()
                                    .unwrap();
                                for _ in 0..6 {
                                    let request = client.get("http://jobs.test/").unwrap();
                                    let request = if h2 {
                                        request.h2c_prior_knowledge()
                                    } else {
                                        request
                                    };
                                    let response = request.send().await.unwrap();
                                    assert_eq!(response.version() == http::Version::HTTP_2, h2);
                                    assert_eq!(response.text().await.unwrap(), "hello aioduct");
                                }
                                assert_eq!(client.pool_stats().checkout_hits, 4);
                            })
                            .unwrap();
                            for peer in [&first, &second] {
                                assert_eq!(peer.requests(), 3, "h2={h2}, cap={cap}");
                                assert_eq!(peer.connections(), 1);
                            }
                        }
                    }
                }
            }

            #[cfg(feature = "rustls")]
            mod tls {
                use aioduct::runtime::$runtime;
                use aioduct::{AioductError, NoEndpointsReason, $client};
                use aioduct_test_server::tls::tls_h2_server;
                use ::tokio::net::TcpListener;

                use super::super::super::{Duration, RuntimeCompletion, answers, peers, policy, tls_gate};

                #[test]
                fn untrusted_cold_peer_fails_without_sending_on_the_warm_connection() {
                    let server = peers();
                    let (a, cert, first) = server.block_on(tls_h2_server());
                    let (b, _, second) = server.block_on(tls_h2_server());
                    let (resolver, updates) = answers(&[a]);
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[aioduct::Certificate::from_der(cert.to_vec())])
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let get = || client.get("https://localhost/").unwrap().send();
                        get().await.unwrap().text().await.unwrap();
                        updates.published.recv().await.unwrap();
                        updates.replace(&[a, b]).await;
                        let error = get().await.unwrap_err();
                        assert_eq!(error.remote_addr(), Some(b), "{error:?}");
                        assert!(error.is_connect() && !error.is_timeout(), "{error:?}");
                        assert_eq!(first.requests(), 1);
                        assert_eq!(second.connections(), 1);
                        assert_eq!(second.requests(), 0);
                        // The triggering request failed closed. Keep the bad
                        // generation out of rotation on subsequent requests.
                        for _ in 0..3 {
                            let response = get().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(a));
                            response.bytes().await.unwrap();
                        }
                        assert_eq!(first.requests(), 4);
                        assert_eq!(second.connections(), 1);
                    }).unwrap();
                }

                #[test]
                fn only_connect_deadlines_isolate_a_stalled_tls_handshake() {
                    let server = peers();
                    // A listening socket that never processes ClientHello.
                    let listener = server.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
                    let addr = listener.local_addr().unwrap();
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolve("localhost", addr)
                            .client_side_load_balancing(Default::default())
                            .build().unwrap();
                        let get = || client.get("https://localhost/").unwrap();
                        let short = Duration::from_millis(80);
                        for _ in 0..2 {
                            let error = get().timeout(short).connect_timeout(Duration::from_secs(2))
                                .send().await.unwrap_err();
                            assert!(matches!(error.inner().unwrap_or(&error), AioductError::Timeout), "{error:?}");
                        }
                        for _ in 0..2 {
                            let error = get().timeout(Duration::from_secs(2)).connect_timeout(short)
                                .send().await.unwrap_err();
                            assert!(matches!(error.inner().unwrap_or(&error), AioductError::ConnectTimeout), "{error:?}");
                        }
                        let error = get().timeout(Duration::from_secs(1)).send().await.unwrap_err();
                        assert!(matches!(error.inner().unwrap_or(&error), AioductError::NoAvailableEndpoints {
                            reason: NoEndpointsReason::AllIsolated,
                        }), "{error:?}");
                    }).unwrap();
                }

                #[test]
                fn warm_alternative_does_not_cut_short_slow_tls() {
                    let server = peers();
                    let (a, cert, first) = server.block_on(tls_h2_server());
                    let (b, accepted, resume) = server.block_on(tls_gate(a));
                    let (resolver, updates) = answers(&[a]);
                    $runtime::block_on(async {
                        let client = $client::builder().resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[aioduct::Certificate::from_der(cert.to_vec())])
                            .connect_timeout(Duration::from_secs(2))
                            .timeout(Duration::from_secs(3)).build().unwrap();
                        let get = async || {
                            let response = client.get("https://localhost/").unwrap().send().await.unwrap();
                            assert_eq!(response.version(), http::Version::HTTP_2);
                            let addr = response.remote_addr().unwrap();
                            assert_eq!(response.text().await.unwrap(), "hello tls");
                            addr
                        };
                        assert_eq!(get().await, a);
                        updates.published.recv().await.unwrap();
                        updates.replace(&[a, b]).await;
                        let release = async {
                            accepted.await.unwrap();
                            $runtime::sleep(Duration::from_millis(320)).await;
                            resume.send(()).unwrap();
                        };
                        let (addr, ()) = futures_util::join!(get(), release);
                        assert_eq!(addr, b);
                        assert_eq!(first.requests(), 2);
                        assert_eq!(first.connections(), 2);
                    }).unwrap();
                }

                #[test]
                fn withdrawal_during_tls_reselects_before_a_one_shot_upload() {
                    let server = peers();
                    let (a, cert, first) = server.block_on(tls_h2_server());
                    let (b, accepted, _resume) = server.block_on(tls_gate(a));
                    let (resolver, updates) = answers(&[b]);
                    $runtime::block_on(async {
                        let client = $client::builder().resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[aioduct::Certificate::from_der(cert.to_vec())])
                            .pool_max_connections_per_key(1)
                            .pool_connection_wait_timeout(Duration::ZERO)
                            .timeout(Duration::from_secs(3)).build().unwrap();
                        let change = async {
                            accepted.await.unwrap();
                            updates.published.recv().await.unwrap();
                            updates.replace(&[a]).await;
                        };
                        let request = http::Request::builder().method("POST").uri("/upload")
                            .header("host", "downstream.test")
                            .body(http_body_util::Full::new(bytes::Bytes::from_static(b"payload"))).unwrap();
                        let post = client.forward(request).upstream("https://localhost")
                            .preserve_host().send();
                        let (response, ()) = futures_util::join!(post, change);
                        let response = response.unwrap();
                        assert_eq!(response.remote_addr(), Some(a));
                        assert_eq!(response.text().await.unwrap(), "hello tls");
                        assert_eq!(first.requests(), 1);
                    }).unwrap();
                }
            }

        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    dispatch_contract!(tokio, TokioRuntime, TokioClient);
    #[cfg(feature = "smol")]
    dispatch_contract!(smol, SmolRuntime, SmolClient);
    #[cfg(feature = "compio")]
    dispatch_contract!(compio, CompioRuntime, CompioClient);
}

#[cfg(all(feature = "rustls", feature = "http3", feature = "smol"))]
mod smol_quic {
    use aioduct::runtime::SmolRuntime;
    use aioduct::tls::RustlsConnector;
    use aioduct::{AioductError, NoEndpointsReason, SmolClient};
    use aioduct_test_server::h3::h3_server;
    use http::Version;

    use super::{Duration, RuntimeCompletion, peers};

    #[test]
    fn smol_untrusted_quic_server_is_isolated_after_one_handshake() {
        let server = peers();
        let (addr, _, peer) = server.block_on(h3_server());
        SmolRuntime::block_on(async {
            let client = SmolClient::builder()
                .tls(RustlsConnector::with_webpki_roots())
                .http3(true)
                .unwrap()
                .resolve("localhost", addr)
                .client_side_load_balancing(Default::default())
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap();
            let get = || {
                client
                    .get("https://localhost/")
                    .unwrap()
                    .version(Version::HTTP_3)
                    .send()
            };
            let error = get().await.unwrap_err();
            assert_eq!(error.remote_addr(), Some(addr), "{error:?}");
            let error = get().await.unwrap_err();
            assert!(
                matches!(
                    error.inner().unwrap_or(&error),
                    AioductError::NoAvailableEndpoints {
                        reason: NoEndpointsReason::AllIsolated,
                    }
                ),
                "{error:?}"
            );
            assert_eq!(peer.requests(), 0);
        })
        .unwrap();
    }
}
