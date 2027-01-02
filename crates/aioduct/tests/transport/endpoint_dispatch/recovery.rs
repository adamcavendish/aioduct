//! Exercise recovery across real TCP, failed resolver refreshes and HTTP/2
//! across all three native runtimes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aioduct::{
    AioductError, EndpointAnswer, EndpointDiscoveryErrorKind, EndpointFamilies, EndpointOutcome,
    EndpointPlan, EndpointQuery, EndpointScope, Resolve, ResolvePlan, ResolveRequest,
};
use futures_util::stream;

struct Outage {
    initial: [SocketAddr; 2],
    lookups: Arc<AtomicUsize>,
}

impl Resolve for Outage {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("the client must retain its discovery view")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let answer = if self.lookups.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(EndpointAnswer {
                scope: EndpointScope {
                    fqdn: None,
                    view: Default::default(),
                    families: EndpointFamilies::Both,
                },
                families: EndpointFamilies::Both,
                outcome: EndpointOutcome::Addresses(self.initial.to_vec()),
                ttl: None,
            })
        } else {
            Err(AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::ServFail,
                message: "SERVFAIL".into(),
            })
        };
        EndpointPlan::from_stream(stream::iter([answer])).with_timeout(query.timeout)
    }
}

macro_rules! recovery_contract {
    ($name:ident, $runtime:ident, $module:ident, $mode:ident, $connector:ident) => {
        mod $name {
            mod core {
                use std::io;
                use std::net::SocketAddr;
                use std::pin::pin;
                use std::sync::atomic::{AtomicUsize, Ordering};
                use std::sync::{Arc, OnceLock};
                use std::time::Duration;

                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{TransportLifetime, $connector, $runtime};
                use aioduct::{
                    AioductError, EndpointEventKind, EndpointIsolationReason, HttpEngine,
                    NoEndpointsReason, NoopObserver, RuntimeCompletion, TransportKind, $mode,
                };
                use aioduct_test_server::h2::h2_server;
                use futures_util::FutureExt;
                use futures_util::future::join_all;
                use smol::channel;

                use super::super::super::super::observation::Trace;
                use super::super::super::super::{peers, policy};
                use super::super::super::Outage;

                #[derive(Clone)]
                struct RecoveringConnector {
                    available: Arc<OnceLock<SocketAddr>>,
                    attempts: channel::Sender<SocketAddr>,
                }

                impl $connector for RecoveringConnector {
                    type Stream = <TcpConnector as $connector>::Stream;

                    async fn connect(
                        &self,
                        addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        self.attempts.try_send(addr).unwrap();
                        if self.available.get() == Some(&addr) {
                            TcpConnector.connect(addr, lifetime).await
                        } else {
                            lifetime.finish(Ok(()));
                            Err(io::ErrorKind::ConnectionRefused.into())
                        }
                    }
                }

                type Client = HttpEngine<$runtime, RecoveringConnector, NoopObserver, $mode>;

                #[test]
                fn ten_requests_share_one_recovery_while_dns_keeps_returning_servfail() {
                    let server = peers();
                    let ((a, peer_a), (b, peer_b)) =
                        server.block_on(async { (h2_server().await, h2_server().await) });
                    let initial = [a, b];

                    $runtime::block_on(async {
                        let available = Arc::new(OnceLock::new());
                        let lookups = Arc::new(AtomicUsize::new(0));
                        let (tx, attempts) = channel::unbounded();
                        let trace = Trace::default();
                        let client = Client::builder_with_connector(RecoveringConnector {
                            available: available.clone(),
                            attempts: tx,
                        })
                        .observer(trace.clone())
                        .resolver(Outage {
                            initial,
                            lookups: lookups.clone(),
                        })
                        .client_side_load_balancing(policy())
                        .timeout(Duration::from_secs(4))
                        .build()
                        .unwrap();
                        let get = || {
                            client
                                .get("http://jobs.test/")
                                .unwrap()
                                .h2c_prior_knowledge()
                                .send()
                        };
                        let mut first = initial[0];
                        for _ in 0..2 {
                            let error = get().await.unwrap_err();
                            assert!(error.is_connect(), "{error:?}");
                            first = attempts.try_recv().unwrap();
                            assert_ne!(attempts.try_recv().unwrap(), first);
                        }
                        let error = get().await.unwrap_err();
                        assert!(
                            matches!(
                                error.inner().unwrap_or(&error),
                                AioductError::NoAvailableEndpoints {
                                    reason: NoEndpointsReason::AllIsolated
                                }
                            ),
                            "{error:?}"
                        );
                        assert!(attempts.try_recv().is_err());

                        // Both addresses refused two attempts. Only the one that entered
                        // cooldown first becomes available, now backed by a real H2 peer.
                        available.set(first).unwrap();
                        $runtime::sleep(Duration::from_millis(270)).await;
                        let responses = join_all((0..10).map(|_| get())).await;
                        for response in responses {
                            let response = response.unwrap();
                            assert_eq!(response.remote_addr(), Some(first));
                            assert_eq!(response.text().await.unwrap(), "hello aioduct");
                        }
                        assert!(lookups.load(Ordering::SeqCst) > 1);
                        assert_eq!(attempts.try_recv().unwrap(), first);
                        assert!(attempts.try_recv().is_err());
                        assert_eq!(client.pool_stats().waiters, 0);
                        assert_eq!(peer_a.connections() + peer_b.connections(), 1);
                        assert_eq!(peer_a.requests() + peer_b.requests(), 10);
                        let changes = trace.endpoints("http://jobs.test:80");
                        let isolated: Vec<_> = changes
                            .iter()
                            .filter_map(|event| match *event {
                                EndpointEventKind::Isolated {
                                    endpoint,
                                    transport: TransportKind::Tcp,
                                    reason: EndpointIsolationReason::Transport,
                                } => Some(endpoint),
                                _ => None,
                            })
                            .collect();
                        assert_eq!(isolated.len(), 2);
                        assert_eq!(isolated[0].address, first);
                        assert_ne!(isolated[1].address, first);
                        let recovered: Vec<_> = changes
                            .iter()
                            .filter(|event| matches!(event, EndpointEventKind::Recovered { .. }))
                            .copied()
                            .collect();
                        assert_eq!(
                            recovered,
                            [EndpointEventKind::Recovered {
                                endpoint: isolated[0],
                                transport: TransportKind::Tcp
                            }]
                        );
                    })
                    .unwrap();
                }

                #[test]
                fn balanced_tcp_counts_a_refusal_before_the_caller_polls_again() {
                    $runtime::block_on(async {
                        let (tx, attempts) = channel::unbounded();
                        let addr = SocketAddr::from(([127, 0, 0, 1], 80));
                        let client = Client::builder_with_connector(RecoveringConnector {
                            available: Arc::default(),
                            attempts: tx,
                        })
                        .resolve("jobs.test", addr)
                        .client_side_load_balancing(Default::default())
                        .connect_timeout(Duration::from_millis(50))
                        .build()
                        .unwrap();
                        let get = || client.get("http://jobs.test/").unwrap().send();
                        for _ in 0..2 {
                            let mut request = pin!(get().fuse());
                            let mut recv = pin!(attempts.recv().fuse());
                            // The connector synchronously returns a refusal after signalling.
                            // Keep the dispatch future parked until the deadline.
                            futures_util::select_biased! {
                                peer = recv => assert_eq!(peer.unwrap(), addr),
                                _ = request => panic!("request completed before the dial"),
                            }
                            $runtime::sleep(Duration::from_millis(75)).await;
                            let error = request.await.unwrap_err();
                            assert!(
                                matches!(
                                    error.inner().unwrap_or(&error),
                                    AioductError::ConnectTimeout
                                ),
                                "{error:?}"
                            );
                        }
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
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    recovery_contract!(tokio, TokioRuntime, tokio_rt, SendMode, ConnectorSend);
    #[cfg(feature = "smol")]
    recovery_contract!(smol, SmolRuntime, smol_rt, SendMode, ConnectorSend);
    #[cfg(feature = "compio")]
    recovery_contract!(compio, CompioRuntime, compio_rt, LocalMode, ConnectorLocal);
}
