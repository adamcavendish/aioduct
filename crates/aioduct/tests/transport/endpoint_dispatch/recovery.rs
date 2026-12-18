//! Exercise recovery across real TCP, failed resolver refreshes and HTTP/2.
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aioduct::runtime::{ConnectorSend, TokioRuntime, TransportLifetime, tokio_rt::TcpConnector};
use aioduct::{
    AioductError, EndpointAnswer, EndpointDiscoveryErrorKind, EndpointFamilies, EndpointOutcome,
    EndpointPlan, EndpointQuery, EndpointScope, HttpEngine, NoEndpointsReason, NoopObserver,
    Resolve, ResolvePlan, ResolveRequest, SendMode,
};
use aioduct_test_server::h2::h2_server;
use futures_util::{future::join_all, stream};
use tokio::select;
use tokio::sync::mpsc;
use tokio::time::advance;

use super::observation::Trace;
use super::policy;
use aioduct::{EndpointEventKind, EndpointIsolationReason, TransportKind};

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
                valid_until: None,
            })
        } else {
            Err(AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::ServFail,
                message: "SERVFAIL".into(),
            })
        };
        EndpointPlan::from_stream(stream::iter([answer])).with_deadline(query.deadline)
    }
}

#[derive(Clone)]
struct RecoveringConnector {
    available: Arc<OnceLock<SocketAddr>>,
    attempts: mpsc::UnboundedSender<SocketAddr>,
}

impl ConnectorSend for RecoveringConnector {
    type Stream = <TcpConnector as ConnectorSend>::Stream;

    async fn connect(
        &self,
        addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        self.attempts.send(addr).unwrap();
        if self.available.get() == Some(&addr) {
            TcpConnector.connect(addr, lifetime).await
        } else {
            lifetime.finish(Ok(()));
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }
}

#[tokio::test]
async fn tokio_ten_requests_share_one_recovery_while_dns_keeps_returning_servfail() {
    type Client = HttpEngine<TokioRuntime, RecoveringConnector, NoopObserver, SendMode>;
    let (a, peer_a) = h2_server().await;
    let (b, peer_b) = h2_server().await;
    let initial = [a, b];
    let available = Arc::new(OnceLock::new());
    let lookups = Arc::new(AtomicUsize::new(0));
    let (tx, mut attempts) = mpsc::unbounded_channel();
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
    tokio::time::pause();
    advance(Duration::from_millis(260)).await;
    tokio::time::resume();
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
}

#[tokio::test(start_paused = true)]
async fn tokio_balanced_tcp_counts_a_refusal_before_the_caller_polls_again() {
    type Client = HttpEngine<TokioRuntime, RecoveringConnector, NoopObserver, SendMode>;
    let (tx, mut attempts) = mpsc::unbounded_channel();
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
        let mut request = Box::pin(get());
        // The connector synchronously returns a refusal after signalling.
        // Keep the dispatch future parked until the deadline.
        select! {
            biased;
            peer = attempts.recv() => assert_eq!(peer, Some(addr)),
            _ = &mut request => panic!("request completed before the dial"),
        }
        advance(Duration::from_millis(60)).await;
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
}
