use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use aioduct::{
    AioductError, ClientSideLoadBalancingConfig, EndpointAnswer, EndpointFamilies, EndpointOutcome,
    EndpointPlan, EndpointQuery, EndpointScope, Resolve, ResolvePlan, ResolveRequest,
    RuntimeCompletion,
};
use aioduct_test_server::{
    ConnectionCounter,
    h1::h1_server,
    h2::{h2_server, h2_server_with},
    peer_runtime as peers,
};
use bytes::Bytes;
use futures_util::{StreamExt, stream};
use http_body_util::StreamBody;
use hyper::body::Frame;
use smol::channel;

mod configured_retry;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3_config_diagnostics;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3_connect;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3_dispatch;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3_rejection;
#[cfg(all(
    feature = "http3",
    feature = "rustls",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod h3_zero_rtt;
mod observation;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod recovery;
mod rolling_concurrency;

// Acknowledge the publication on the next poll of the answer stream. Tests can
// change the view at a specific point without sleeping through a refresh period.
struct Answers {
    next: channel::Receiver<Result<EndpointAnswer, AioductError>>,
    published: channel::Sender<()>,
}

struct Updates {
    next: channel::Sender<Result<EndpointAnswer, AioductError>>,
    published: channel::Receiver<()>,
}

impl Updates {
    async fn replace(&self, addrs: &[SocketAddr]) {
        self.next.send(Ok(answer(addrs))).await.unwrap();
        self.published.recv().await.unwrap();
    }
}

fn answers(initial: &[SocketAddr]) -> (Answers, Updates) {
    let (resolver, updates) = pending_answers();
    updates.next.try_send(Ok(answer(initial))).unwrap();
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

fn answer(addresses: &[SocketAddr]) -> EndpointAnswer {
    EndpointAnswer {
        scope: EndpointScope {
            fqdn: None,
            view: Default::default(),
            families: EndpointFamilies::Both,
        },
        families: EndpointFamilies::Both,
        outcome: EndpointOutcome::Addresses(addresses.to_vec()),
        ttl: None,
    }
}

impl Resolve for Answers {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("managed requests must not issue ordinary DNS queries")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let next = self.next.clone();
        let published = self.published.clone();
        let answer =
            stream::once(async move { next.recv().await.map_err(|_| AioductError::Timeout)? });
        EndpointPlan::from_stream(answer.chain(stream::poll_fn(move |_| {
            let _ = published.try_send(());
            std::task::Poll::Ready(None)
        })))
        .with_timeout(query.timeout)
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
            ttl: Some(Duration::from_secs(30)),
        };
        EndpointPlan::from_stream(stream::iter([Ok(answer)]).chain(stream::pending()))
            .with_timeout(query.timeout)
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

macro_rules! dispatch_contract {
    ($name:ident, $runtime:ident, $client:ident, $module:ident, $mode:ident, $connector:ident) => {
        mod $name {
            use std::io;
            use std::net::SocketAddr;

            use aioduct::runtime::$module::TcpConnector;
            use aioduct::runtime::{TransportLifetime, $connector, $runtime};
            use aioduct::{HttpEngine, NoopObserver, $mode};
            use aioduct_test_support::tcp_race::DialScript;

            #[derive(Clone)]
            struct RacingConnector(DialScript);

            impl $connector for RacingConnector {
                type Stream = <TcpConnector as $connector>::Stream;

                async fn connect(
                    &self,
                    addr: SocketAddr,
                    lifetime: TransportLifetime,
                ) -> io::Result<Self::Stream> {
                    let (target, lifetime) = self.0.route(addr, lifetime).await?;
                    TcpConnector.connect(target, lifetime).await
                }
            }

            type RacingClient = HttpEngine<$runtime, RacingConnector, NoopObserver, $mode>;

            mod core {
                use aioduct::runtime::$runtime;
                use aioduct::{
                    AddressFamily, AioductError, EndpointDiscoveryErrorKind, EndpointEventKind,
                    EndpointFamilies, EndpointIdentity, TransportKind, $client,
                };
                use aioduct_test_server::h1::echo;
                use aioduct_test_server::h2::{h2_server_on_listener, h2_server_with};
                use aioduct_test_support::tcp_race::{DialScript, FirstDial};
                use bytes::Bytes;
                use h2::{Error as H2Error, Reason};
                use http::{Request, Response};
                use http_body_util::Full;
                use tokio::net::TcpListener;

                use super::{RacingClient, RacingConnector, SocketAddr};
                use super::super::super::observation::Trace;
                use super::super::super::{
                    Duration, FirstFamily, RuntimeCompletion, answer, answers, h1_server, h2_server, peers,
                    pending_answers, policy, streaming_peer,
                };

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
                fn disabling_request_observation_leaves_the_dial_independent() {
                    let (addr, counter) = peers().block_on(h1_server());
                    $runtime::block_on(async {
                        let trace = Trace::default();
                        let client = $client::builder()
                            .resolve("jobs.test", addr)
                            .client_side_load_balancing(Default::default())
                            .observer(trace.clone())
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        client.get("http://jobs.test/").unwrap().disable_observation()
                            .send().await.unwrap().bytes().await.unwrap();
                        client.get("http://jobs.test/").unwrap()
                            .send().await.unwrap().bytes().await.unwrap();
                        assert_eq!((counter.connections(), counter.requests()), (1, 2));
                        trace.check_independent_dial(addr);
                        assert!(matches!(&trace.endpoints("http://jobs.test:80")[..],
                            [EndpointEventKind::MemberAdded(endpoint)] if endpoint.address == addr));
                    }).unwrap();
                }

                #[test]
                fn unmanaged_route_reports_reuse_without_a_generation() {
                    let (addr, counter) = peers().block_on(h1_server());
                    $runtime::block_on(async {
                        let trace = Trace::default();
                        let client = $client::builder()
                            .client_side_load_balancing(Default::default())
                            .observer(trace.clone())
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        for _ in 0..2 {
                            client.get(&format!("http://{addr}/")).unwrap()
                                .send().await.unwrap().bytes().await.unwrap();
                        }
                        assert_eq!((counter.connections(), counter.requests()), (1, 2));
                        trace.check_unmanaged(addr);
                        assert!(trace.endpoints("").is_empty());
                    }).unwrap();
                }

                #[test]
                fn h2_refusal_prefers_another_member_on_fresh_and_reused_connections() {
                    let server = peers();
                    for warm in [false, true] {
                        // Force the original address to win on family preference alone.
                        let (a, first) = server.block_on(async {
                            let listener = TcpListener::bind("[::1]:0").await.unwrap();
                            h2_server_on_listener(listener, |req| async move {
                                if req.uri().path() == "/refuse" {
                                    Err(H2Error::from(Reason::REFUSED_STREAM))
                                } else {
                                    Ok(Response::new(Full::new(Bytes::new())))
                                }
                            }).await
                        });
                        let (b, second) = server.block_on(h2_server_with(echo));
                        $runtime::block_on(async {
                            let trace = Trace::default();
                            let client = $client::builder()
                                .observer(trace.clone())
                                .resolve_to_addrs("jobs.test", &[a, b])
                                .client_side_load_balancing(Default::default())
                                .address_family(AddressFamily::PreferIpv6)
                                .timeout(Duration::from_secs(5))
                                .build().unwrap();
                            if warm {
                                let response = client.get("http://jobs.test/warm").unwrap()
                                    .h2c_prior_knowledge().send().await.unwrap();
                                assert_eq!(response.remote_addr(), Some(a));
                                response.bytes().await.unwrap();
                            }
                            let response = client.post("http://jobs.test/refuse").unwrap()
                                .h2c_prior_knowledge().body("payload").send().await.unwrap();
                            assert_eq!(response.remote_addr(), Some(b));
                            assert!(response.text().await.unwrap().ends_with("body=payload"));
                            assert_eq!(first.requests(), usize::from(warm) + 1);
                            assert_eq!(second.requests(), 1);
                            assert_eq!(client.pool_stats().checkout_hits, usize::from(warm) as u64);
                            trace.check_retry(a, b, warm, None, TransportKind::Tcp);
                        }).unwrap();
                    }
                }

                #[test]
                fn cold_discovery_respects_the_connection_deadline() {
                    let (resolver, _updates) = pending_answers();
                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(Default::default())
                            .connect_timeout(Duration::from_millis(30))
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
                fn adaptive_h2c_retries_h1_on_the_same_peer_then_fails_over_on_refusal() {
                    let server = peers();
                    let (h1, first) = server.block_on(h1_server());
                    let (h2, second) = server.block_on(h2_server());
                    $runtime::block_on(async {
                        let script = DialScript::new(FirstDial::RejectH2c(h1), None, h2);
                        let client = RacingClient::builder_with_connector(RacingConnector(script.clone()))
                            .resolve_to_addrs("jobs.test", &[h1, h2])
                            .client_side_load_balancing(Default::default())
                            .pool_max_connections_per_key(1)
                            .pool_connection_wait_timeout(Duration::ZERO)
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let request = Request::builder().method("POST").uri("/upload")
                            .header("host", "downstream.test")
                            .body(Full::new(Bytes::from_static(b"payload"))).unwrap();
                        let response = client.forward(request).upstream("http://jobs.test")
                            .adaptive_h2c().send().await.unwrap();
                        let [probe, fallback, next]: [SocketAddr; 3] =
                            script.attempts().try_into().unwrap();
                        assert_eq!(probe, fallback);
                        assert_ne!(next, fallback);
                        assert_eq!(response.remote_addr(), Some(next));
                        assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        assert_eq!(first.connections(), 1);
                        assert_eq!(first.requests(), 0);
                        assert_eq!(second.requests(), 1);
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
                        let trace = Trace::default();
                        let client = $client::builder().resolver(resolver)
                            .observer(trace.clone())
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
                        trace.check_warm_handoff(a, cold);
                    }).unwrap();
                }

                #[test]
                fn background_failure_and_stale_use_are_shared_even_with_request_tracing_disabled() {
                    let (addr, counter) = peers().block_on(h2_server());
                    let (resolver, updates) = pending_answers();
                    $runtime::block_on(async {
                        let trace = Trace::default();
                        let client = $client::builder()
                            .observer(trace.clone())
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .timeout(Duration::from_secs(5))
                            .build().unwrap();
                        let get = async || {
                            let response = client.clone().get("http://JOBS.test/private?secret=redact").unwrap()
                                .disable_observation().h2c_prior_knowledge().send().await.unwrap();
                            assert_eq!(response.status(), 200);
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        };
                        let mut expired = answer(&[addr]);
                        expired.ttl = Some(Duration::ZERO);
                        updates.next.try_send(Ok(expired)).unwrap();
                        get().await;
                        updates.published.recv().await.unwrap();
                        let origin = "http://jobs.test:80";
                        let endpoint = EndpointIdentity { address: addr, generation: 1 };
                        let mut expected = vec![
                            EndpointEventKind::MemberAdded(endpoint),
                            EndpointEventKind::StaleStarted(endpoint),
                        ];
                        assert_eq!(trace.endpoints(origin), expected);

                        // The retained H2 sender drives a refresh without a waiter.
                        updates.next.try_send(Err(AioductError::EndpointDiscovery {
                            kind: EndpointDiscoveryErrorKind::ServFail,
                            message: "private resolver text".into(),
                        })).unwrap();
                        updates.published.recv().await.unwrap();
                        for family in [EndpointFamilies::Ipv4, EndpointFamilies::Ipv6] {
                            expected.push(EndpointEventKind::RefreshFailed {
                                family, error: EndpointDiscoveryErrorKind::ServFail,
                            });
                        }
                        // The stream is polled to completion just before the
                        // driver records the failures.
                        let deadline = $runtime::now().saturating_add(Duration::from_secs(3));
                        while trace.endpoints(origin).len() < expected.len() {
                            assert!($runtime::now() < deadline, "missing background refresh events");
                            $runtime::sleep(Duration::from_millis(1)).await;
                        }
                        assert_eq!(trace.endpoints(origin), expected);
                        get().await;
                        get().await;
                        assert_eq!(trace.endpoints(origin), expected);
                        let mut renewed = answer(&[addr]);
                        renewed.ttl = Some(Duration::from_secs(60));
                        updates.next.try_send(Ok(renewed)).unwrap();
                        updates.published.recv().await.unwrap();
                        for family in [EndpointFamilies::Ipv4, EndpointFamilies::Ipv6] {
                            expected.push(EndpointEventKind::RefreshRecovered { family });
                        }
                        expected.push(EndpointEventKind::FreshAgain(endpoint));
                        assert_eq!(trace.endpoints(origin), expected);
                        assert_eq!((counter.connections(), counter.requests()), (1, 3));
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
                        let trace = Trace::default();
                        let client = $client::builder()
                            .observer(trace.clone())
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
                        updates.replace(&[c.addr, a.addr]).await;
                        updates.replace(&[c.addr, a.addr, b.addr]).await;
                        updates.replace(&[c.addr]).await;
                        let deltas: Vec<_> = trace.endpoints("http://jobs.test:80").into_iter()
                            .filter(|event| matches!(event,
                                EndpointEventKind::MemberAdded(_) | EndpointEventKind::MemberRemoved(_)))
                            .collect();
                        let first = EndpointIdentity { address: one.addr, generation: 1 };
                        let second = EndpointIdentity { address: two.addr, generation: 2 };
                        let (retained, removed) = if a.addr == one.addr { (first, second) } else { (second, first) };
                        let readded = EndpointIdentity { address: b.addr, generation: 4 };
                        assert_eq!(deltas, [
                            EndpointEventKind::MemberAdded(first),
                            EndpointEventKind::MemberAdded(second),
                            EndpointEventKind::MemberRemoved(removed),
                            EndpointEventKind::MemberAdded(EndpointIdentity { address: c.addr, generation: 3 }),
                            EndpointEventKind::MemberAdded(readded),
                            EndpointEventKind::MemberRemoved(retained),
                            EndpointEventKind::MemberRemoved(readded),
                        ]);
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
                use std::future::ready;
                use std::io::ErrorKind;
                use std::net::SocketAddr;
                use std::pin::pin;

                use aioduct::body::StreamingBody;
                use aioduct::runtime::$runtime;
                use aioduct::{AioductError, Certificate, NoEndpointsReason, $client};
                use aioduct_test_server::tls::{tls_gate, tls_h2_post_echo, tls_h2_server, with_tls_eof};
                use aioduct_test_support::tcp_race::{DialScript, FirstDial};
                use bytes::Bytes;
                use futures_util::future::{Either, select};
                use http_body_util::Full;
                use ::tokio::net::TcpListener;

                use super::{RacingClient, RacingConnector};
                use super::super::super::observation::Trace;
                use super::super::super::{Duration, RuntimeCompletion, answer, answers, peers, policy};

                #[test]
                fn untrusted_cold_peer_fails_without_sending_on_the_warm_connection() {
                    let server = peers();
                    let (a, cert, first) = server.block_on(tls_h2_server());
                    let (b, _, second) = server.block_on(tls_h2_server());
                    let (resolver, updates) = answers(&[a]);
                    $runtime::block_on(async {
                        let trace = Trace::default();
                        let client = $client::builder()
                            .observer(trace.clone())
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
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
                        let changes = trace.endpoints("https://localhost:443");
                        assert!(changes.contains(&aioduct::EndpointEventKind::Isolated {
                            endpoint: aioduct::EndpointIdentity { address: b, generation: 2 },
                            transport: aioduct::TransportKind::Tcp,
                            reason: aioduct::EndpointIsolationReason::Identity,
                        }));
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
                        let short = Duration::from_millis(40);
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
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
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
                            $runtime::sleep(Duration::from_millis(280)).await;
                            resume.send(()).unwrap();
                        };
                        let (addr, ()) = futures_util::join!(get(), release);
                        assert_eq!(addr, b);
                        assert_eq!(first.requests(), 2);
                        assert_eq!(first.connections(), 2);
                    }).unwrap();
                }

                #[test]
                fn tls_eof_releases_the_only_slot_and_sends_a_one_shot_post_once() {
                    let server = peers();
                    for wait in [Duration::ZERO, Duration::from_secs(1)] {
                        let (b, cert, peer) = server.block_on(tls_h2_post_echo());
                        let (a, accepted, resume) = server.block_on(tls_gate(b));
                        let (resolver, updates) = answers(&[a]);
                        $runtime::block_on(async {
                            let trace = Trace::default();
                            let client = $client::builder().resolver(resolver)
                                .observer(trace.clone())
                                .client_side_load_balancing(policy())
                                .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
                                .pool_max_connections_per_key(1)
                                .pool_connection_wait_timeout(wait)
                                .timeout(Duration::from_secs(3)).build().unwrap();
                            // The original race did not see B. A remains a valid member.
                            let refresh = async {
                                updates.published.recv().await.unwrap();
                                updates.replace(&[a, b]).await;
                            };
                            let body = StreamingBody::new(Full::new(Bytes::from_static(b"once")));
                            let post = client.post("https://localhost/upload").unwrap()
                                .body_stream(body).send();
                            let response = with_tls_eof(post, accepted, resume, refresh).await.unwrap();
                            assert_eq!(response.remote_addr(), Some(b));
                            assert_eq!(response.text().await.unwrap(), "once");
                            assert_eq!(peer.connections(), 1);
                            assert_eq!(peer.requests(), 1);
                            trace.check_setup_failover(a, b);
                            assert_eq!(client.pool_stats().waiters, 0);
                        }).unwrap();
                    }
                }

                fn racing_client(
                    healthy: SocketAddr,
                    cert: Certificate,
                    gate: Option<SocketAddr>,
                    first: FirstDial,
                    wait: Duration,
                ) -> (RacingClient, DialScript) {
                    let script = DialScript::new(first, gate, healthy);
                    let client = RacingClient::builder_with_connector(RacingConnector(script.clone()))
                    .resolve_to_addrs("localhost", &[([127, 0, 0, 1], 443).into(), ([127, 0, 0, 2], 443).into()])
                    .client_side_load_balancing(Default::default())
                    .pool_max_connections_per_key(if gate.is_some() { 2 } else { 1 })
                    .pool_connection_wait_timeout(wait)
                    .add_root_certificates(&[cert])
                    .timeout(Duration::from_secs(3))
                    .build().unwrap();
                    (client, script)
                }

                #[test]
                fn refused_tcp_releases_the_only_slot_and_sends_a_one_shot_post_once() {
                    let server = peers();
                    for wait in [Duration::ZERO, Duration::from_secs(1)] {
                        let (healthy, cert, peer) = server.block_on(tls_h2_post_echo());
                        $runtime::block_on(async {
                            let (client, script) = racing_client(
                                healthy, Certificate::from_der(cert.to_vec()), None, FirstDial::Refused, wait,
                            );
                            let upload = StreamingBody::new(Full::new(Bytes::from_static(b"one shot")));
                            let response = client.post("https://localhost/").unwrap()
                                .body_stream(upload).send().await.unwrap();
                            let [first, second]: [SocketAddr; 2] = script.attempts().try_into().unwrap();
                            assert_ne!(first, second);
                            assert_eq!(response.remote_addr(), Some(second));
                            assert_eq!(response.text().await.unwrap(), "one shot");
                            assert_eq!(peer.requests(), 1);
                        }).unwrap();
                    }
                }

                #[test]
                fn tls_eof_retries_a_cancelled_loser_but_never_a_refused_peer() {
                    let server = peers();
                    for first in [FirstDial::Pending, FirstDial::Refused] {
                        let (healthy, cert, peer) = server.block_on(tls_h2_post_echo());
                        let (gate, accepted, resume) = server.block_on(tls_gate(healthy));
                        $runtime::block_on(async {
                            let (client, script) = racing_client(
                                healthy, Certificate::from_der(cert.to_vec()), Some(gate), first, Duration::ZERO,
                            );
                            let upload = StreamingBody::new(Full::new(Bytes::from_static(b"one shot")));
                            let post = client.post("https://localhost/").unwrap().body_stream(upload).send();
                            let result = with_tls_eof(post, accepted, resume, ready(())).await;
                            let attempts = script.attempts();
                            let [loser, winner, rest @ ..] = attempts.as_slice() else {
                                panic!("missing TCP attempts: {attempts:?}");
                            };
                            assert_ne!(winner, loser);
                            if matches!(first, FirstDial::Pending) {
                                let response = result.unwrap();
                                assert_eq!(rest, &[*loser]);
                                assert_eq!(response.remote_addr(), Some(*loser));
                                assert_eq!(response.text().await.unwrap(), "one shot");
                                assert_eq!(peer.requests(), 1);
                            } else {
                                assert!(rest.is_empty());
                                let error = result.unwrap_err();
                                assert_eq!(error.remote_addr(), Some(*winner));
                                assert!(
                                    matches!(error.inner().unwrap_or(&error), AioductError::Tls(_)),
                                    "{error:?}"
                                );
                                assert_eq!(peer.requests(), 0);
                            }
                        }).unwrap();
                    }
                }

                #[test]
                fn withdrawal_of_the_tcp_winner_preserves_an_earlier_refusal() {
                    let server = peers();
                    let (healthy, cert, peer) = server.block_on(tls_h2_server());
                    let (gate, accepted, _resume) = server.block_on(tls_gate(healthy));
                    let (resolver, updates) = answers(&[gate, healthy]);
                    $runtime::block_on(async {
                        let script = DialScript::new(FirstDial::Refused, Some(gate), healthy);
                        let client = RacingClient::builder_with_connector(RacingConnector(script.clone()))
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
                            .timeout(Duration::from_secs(3))
                            .build().unwrap();
                        let post = client.post("https://localhost/upload").unwrap()
                            .body_stream(StreamingBody::new(Full::new(Bytes::from_static(b"once")))).send();
                        let mut post = pin!(post);
                        match select(accepted, &mut post).await {
                            Either::Left((accepted, _)) => accepted.unwrap(),
                            Either::Right(_) => panic!("request finished before ClientHello"),
                        }
                        let [refused, _]: [SocketAddr; 2] = script.attempts().try_into().unwrap();
                        // The pending request can finish only after this withdrawal or its timeout.
                        updates.next.try_send(Ok(answer(&[refused]))).unwrap();
                        let error = post.await.unwrap_err();
                        assert_eq!(error.remote_addr(), Some(refused), "{error:?}");
                        assert!(matches!(error.inner().unwrap_or(&error), AioductError::Io(source)
                            if source.kind() == ErrorKind::ConnectionRefused));
                        assert_eq!(script.attempts().len(), 2);
                        assert_eq!(peer.requests(), 0);
                    }).unwrap();
                }

                #[test]
                fn tls_eof_can_fail_over_to_an_existing_h2_sender() {
                    let server = peers();
                    let (b, cert, peer) = server.block_on(tls_h2_server());
                    let (a, accepted, resume) = server.block_on(tls_gate(b));
                    let (resolver, updates) = answers(&[b]);
                    $runtime::block_on(async {
                        let client = $client::builder().resolver(resolver)
                            .client_side_load_balancing(policy())
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
                            .timeout(Duration::from_secs(3)).build().unwrap();
                        let get = || client.get("https://localhost/").unwrap().send();
                        get().await.unwrap().bytes().await.unwrap();
                        updates.published.recv().await.unwrap();
                        updates.replace(&[b, a]).await;
                        let response = with_tls_eof(get(), accepted, resume, ready(())).await.unwrap();
                        assert_eq!(response.remote_addr(), Some(b));
                        assert_eq!(response.text().await.unwrap(), "hello tls");
                        assert_eq!(peer.connections(), 1);
                        assert_eq!(peer.requests(), 2);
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
                            .add_root_certificates(&[Certificate::from_der(cert.to_vec())])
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
    dispatch_contract!(
        tokio,
        TokioRuntime,
        TokioClient,
        tokio_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "smol")]
    dispatch_contract!(
        smol,
        SmolRuntime,
        SmolClient,
        smol_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "compio")]
    dispatch_contract!(
        compio,
        CompioRuntime,
        CompioClient,
        compio_rt,
        LocalMode,
        ConnectorLocal
    );
}
