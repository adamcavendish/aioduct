//! Multi-backend concurrency distribution, rolling replacement, fault-injection
//! passive isolation/recovery, and manual high-concurrency soak entrypoints
//! across Tokio, smol, and Compio.
//!
//! Run the manual soak test on any runtime with `--ignored --nocapture`, e.g.:
//! `cargo test -p aioduct --test integration_transport --features tokio -- transport::endpoint_dispatch::rolling_concurrency::soak::tokio_soak --ignored --nocapture`
//!
//! Optional environment tuning for soak runs:
//! - `AIODUCT_SOAK_SECS` (default: 10)
//! - `AIODUCT_SOAK_CONCURRENCY` (default: 48)
//! - `AIODUCT_SOAK_BACKENDS` (default: 8)
//! - `AIODUCT_SOAK_ROLL_MS` (default: 500)
//! - `AIODUCT_SOAK_FAULT_MS` (default: 700)

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::env;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::{
    EndpointAnswer, EndpointEvent, EndpointEventKind, EndpointFamilies, EndpointOutcome,
    EndpointPlan, EndpointQuery, EndpointScope, Interest, NoopConnectionObservation,
    NoopRequestObservation, Observer, RequestInfo, Resolve, ResolvePlan, ResolveRequest,
    RetryConfig, TimingPrecision,
};
use aioduct_test_server::{ConnectionCounter, TokioExec, TokioIo, peer_runtime as peers};
use bytes::Bytes;
use futures_util::stream;
use http::Response;
use http_body_util::Full;
use hyper::service::service_fn;
use tokio::net::TcpListener;
use tokio::sync::watch;

struct BackendPeer {
    addr: SocketAddr,
    counter: ConnectionCounter,
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
    stop: watch::Sender<bool>,
}

impl BackendPeer {
    fn requests(&self) -> usize {
        self.counter.requests()
    }

    fn connections(&self) -> usize {
        self.counter.connections()
    }

    fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::Acquire)
    }

    fn shutdown(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for BackendPeer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

fn record_peak(peak: &AtomicUsize, current: usize) {
    let mut prev = peak.load(Ordering::Relaxed);
    while current > prev {
        match peak.compare_exchange_weak(prev, current, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => prev = observed,
        }
    }
}

struct InFlightGuard {
    in_flight: Arc<AtomicUsize>,
}

impl InFlightGuard {
    fn enter(in_flight: &Arc<AtomicUsize>, peak: &AtomicUsize) -> Self {
        let active = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        record_peak(peak, active);
        Self {
            in_flight: Arc::clone(in_flight),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn spawn_h2_backend(label: String, delay: Duration) -> BackendPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = ConnectionCounter::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let (stop, mut stop_rx) = watch::channel(false);

    let counter_accept = counter.clone();
    let in_flight_accept = Arc::clone(&in_flight);
    let peak_accept = Arc::clone(&peak_in_flight);
    let body = Bytes::from(label);

    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => continue,
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            counter_accept.inc_connections();

            let io = TokioIo::new(stream);
            let counter_conn = counter_accept.clone();
            let in_flight_conn = Arc::clone(&in_flight_accept);
            let peak_conn = Arc::clone(&peak_accept);
            let body_conn = body.clone();
            let mut conn_stop = stop_rx.clone();

            tokio::spawn(async move {
                let conn = hyper::server::conn::http2::Builder::new(TokioExec).serve_connection(
                    io,
                    service_fn(move |_req| {
                        let counter_req = counter_conn.clone();
                        let in_flight_req = Arc::clone(&in_flight_conn);
                        let peak_req = Arc::clone(&peak_conn);
                        let body_req = body_conn.clone();
                        async move {
                            counter_req.inc_requests();
                            let _guard = InFlightGuard::enter(&in_flight_req, &peak_req);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            Ok::<_, Infallible>(Response::new(Full::new(body_req)))
                        }
                    }),
                );
                let mut conn = pin!(conn);
                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = conn_stop.changed() => {
                        if *conn_stop.borrow() {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                }
            });
        }
    });

    BackendPeer {
        addr,
        counter,
        in_flight,
        peak_in_flight,
        stop,
    }
}

async fn spawn_h1_backend(label: String, delay: Duration) -> BackendPeer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = ConnectionCounter::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let (stop, mut stop_rx) = watch::channel(false);

    let counter_accept = counter.clone();
    let in_flight_accept = Arc::clone(&in_flight);
    let peak_accept = Arc::clone(&peak_in_flight);
    let body = Bytes::from(label);

    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => continue,
                    }
                }
            };
            let _ = stream.set_nodelay(true);
            counter_accept.inc_connections();

            let io = TokioIo::new(stream);
            let counter_conn = counter_accept.clone();
            let in_flight_conn = Arc::clone(&in_flight_accept);
            let peak_conn = Arc::clone(&peak_accept);
            let body_conn = body.clone();
            let mut conn_stop = stop_rx.clone();

            tokio::spawn(async move {
                let conn = hyper::server::conn::http1::Builder::new().serve_connection(
                    io,
                    service_fn(move |_req| {
                        let counter_req = counter_conn.clone();
                        let in_flight_req = Arc::clone(&in_flight_conn);
                        let peak_req = Arc::clone(&peak_conn);
                        let body_req = body_conn.clone();
                        async move {
                            counter_req.inc_requests();
                            let _guard = InFlightGuard::enter(&in_flight_req, &peak_req);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            Ok::<_, Infallible>(Response::new(Full::new(body_req)))
                        }
                    }),
                );
                let mut conn = pin!(conn);
                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = conn_stop.changed() => {
                        if *conn_stop.borrow() {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                }
            });
        }
    });

    BackendPeer {
        addr,
        counter,
        in_flight,
        peak_in_flight,
        stop,
    }
}

/// Encapsulated per-address transport fault injection state for real loopback
/// backends without racing ephemeral port rebinding.
#[derive(Clone, Default)]
struct FaultRegistry(Arc<Mutex<FaultState>>);

#[derive(Default)]
struct FaultState {
    faulted: HashSet<SocketAddr>,
    refusals: HashMap<SocketAddr, usize>,
    attempts: HashMap<SocketAddr, usize>,
}

impl FaultRegistry {
    fn set_faulted(&self, addr: SocketAddr, faulted: bool) {
        let mut state = self.0.lock().unwrap();
        if faulted {
            state.faulted.insert(addr);
        } else {
            state.faulted.remove(&addr);
        }
    }

    fn check_and_record(&self, addr: SocketAddr) -> bool {
        let mut state = self.0.lock().unwrap();
        *state.attempts.entry(addr).or_default() += 1;
        if state.faulted.contains(&addr) {
            *state.refusals.entry(addr).or_default() += 1;
            true
        } else {
            false
        }
    }

    fn attempts(&self, addr: SocketAddr) -> usize {
        self.0
            .lock()
            .unwrap()
            .attempts
            .get(&addr)
            .copied()
            .unwrap_or(0)
    }
}

/// Periodic snapshot resolver for sustained rolling soak tests. Every refresh
/// immediately publishes the latest active backend slice with a short TTL.
#[derive(Clone)]
struct SnapshotResolver {
    addrs: Arc<Mutex<Vec<SocketAddr>>>,
    ttl: Duration,
}

impl SnapshotResolver {
    fn new(initial: Vec<SocketAddr>, ttl: Duration) -> Self {
        Self {
            addrs: Arc::new(Mutex::new(initial)),
            ttl,
        }
    }

    fn replace(&self, next: Vec<SocketAddr>) {
        *self.addrs.lock().unwrap() = next;
    }
}

impl Resolve for SnapshotResolver {
    fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
        panic!("managed soak requests must use endpoint discovery")
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        let addrs = self.addrs.lock().unwrap().clone();
        let answer = EndpointAnswer {
            scope: EndpointScope {
                fqdn: None,
                view: Default::default(),
                families: EndpointFamilies::Both,
            },
            families: EndpointFamilies::Both,
            outcome: EndpointOutcome::Addresses(addrs),
            ttl: Some(self.ttl),
        };
        EndpointPlan::from_stream(stream::iter([Ok(answer)])).with_timeout(query.timeout)
    }
}

/// Constant-memory observer for sustained soak runs.
#[derive(Clone, Default)]
struct SoakObserver {
    counts: Arc<SoakEventCounts>,
}

#[derive(Default)]
struct SoakEventCounts {
    member_added: AtomicUsize,
    member_removed: AtomicUsize,
    isolated: AtomicUsize,
    recovered: AtomicUsize,
}

impl Observer for SoakObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, NoopRequestObservation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn timing_precision(&self) -> TimingPrecision {
        TimingPrecision::Coarse
    }

    fn endpoint_interest(&self) -> Interest {
        Interest::ENDPOINT_DISCOVERY
    }

    fn on_endpoint_event(&self, event: &EndpointEvent<'_>) {
        match event.kind {
            EndpointEventKind::MemberAdded(_) => {
                self.counts.member_added.fetch_add(1, Ordering::Relaxed);
            }
            EndpointEventKind::MemberRemoved(_) => {
                self.counts.member_removed.fetch_add(1, Ordering::Relaxed);
            }
            EndpointEventKind::Isolated { .. } => {
                self.counts.isolated.fetch_add(1, Ordering::Relaxed);
            }
            EndpointEventKind::Recovered { .. } => {
                self.counts.recovered.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    fn begin_connection(&self) -> (Interest, NoopConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }
}

struct SoakConfig {
    duration: Duration,
    concurrency: usize,
    active_backends: usize,
    roll_interval: Duration,
    fault_interval: Duration,
}

impl SoakConfig {
    fn from_env() -> Self {
        let parse_u64 = |name: &str, default: u64| -> u64 {
            env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        };
        let parse_usize = |name: &str, default: usize| -> usize {
            env::var(name)
                .ok()
                .and_then(|v| v.parse().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        };
        Self {
            duration: Duration::from_secs(parse_u64("AIODUCT_SOAK_SECS", 10)),
            concurrency: parse_usize("AIODUCT_SOAK_CONCURRENCY", 48),
            active_backends: parse_usize("AIODUCT_SOAK_BACKENDS", 8).max(4),
            roll_interval: Duration::from_millis(parse_u64("AIODUCT_SOAK_ROLL_MS", 500)),
            fault_interval: Duration::from_millis(parse_u64("AIODUCT_SOAK_FAULT_MS", 400)),
        }
    }
}

fn fast_retry() -> RetryConfig {
    RetryConfig::default()
        .max_retries(2)
        .initial_backoff(Duration::from_millis(1))
        .max_backoff(Duration::from_millis(5))
}

fn percentile_us(sorted_us: &[u64], pct: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = ((sorted_us.len() - 1) * pct) / 100;
    sorted_us[idx]
}

macro_rules! rolling_concurrency_contract {
    ($name:ident, $runtime:ident, $client:ident, $module:ident, $mode:ident, $connector:ident) => {
        mod $name {
            use std::io;
            use std::net::SocketAddr;

            use aioduct::runtime::$module::TcpConnector;
            use aioduct::runtime::{TransportLifetime, $connector, $runtime};
            use aioduct::{HttpEngine, NoopObserver, $mode};

            use super::super::FaultRegistry;

            #[derive(Clone)]
            struct FaultConnector(FaultRegistry);

            impl $connector for FaultConnector {
                type Stream = <TcpConnector as $connector>::Stream;

                async fn connect(
                    &self,
                    addr: SocketAddr,
                    lifetime: TransportLifetime,
                ) -> io::Result<Self::Stream> {
                    if self.0.check_and_record(addr) {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "injected backend fault",
                        ));
                    }
                    TcpConnector.connect(addr, lifetime).await
                }
            }

            type FaultClient = HttpEngine<$runtime, FaultConnector, NoopObserver, $mode>;

            mod core {
                use std::collections::{HashMap, HashSet};
                use std::net::SocketAddr;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
                use std::time::Duration;

                use aioduct::runtime::$runtime;
                use aioduct::{
                    EndpointEventKind, EndpointIsolationReason, RuntimeCompletion, TransportKind,
                    $client,
                };
                use futures_util::future::join_all;
                use http::StatusCode;

                use super::super::super::{
                    FaultRegistry, fast_retry, peers, spawn_h1_backend, spawn_h2_backend,
                };
                use super::super::super::super::observation::Trace;
                use super::super::super::super::{answers, policy};
                use super::{FaultClient, FaultConnector};

                #[test]
                fn multi_backend_h2_concurrent_load_distributes_evenly_across_eight_peers() {
                    let server = peers();
                    let backends: Vec<_> = server.block_on(async {
                        let mut peers = Vec::with_capacity(8);
                        for idx in 0..8 {
                            peers.push(
                                spawn_h2_backend(format!("peer-{idx}"), Duration::from_millis(15))
                                    .await,
                            );
                        }
                        peers
                    });
                    let addrs: Vec<SocketAddr> = backends.iter().map(|b| b.addr).collect();

                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolve_to_addrs("pool.test", &addrs)
                            .client_side_load_balancing(Default::default())
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        // Phase 1: Cold fan-out across 8 concurrent requests establishes one
                        // HTTP/2 connection per backend without hot-spotting.
                        let warmup = join_all((0..8).map(|idx| {
                            let client = &client;
                            async move {
                                let resp = client
                                    .get(&format!("http://pool.test/warm/{idx}"))
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                let remote = resp.remote_addr().unwrap();
                                let body = resp.text().await.unwrap();
                                (remote, body)
                            }
                        }))
                        .await;
                        assert_eq!(warmup.len(), 8);
                        for (idx, backend) in backends.iter().enumerate() {
                            assert_eq!(
                                backend.connections(),
                                1,
                                "backend {idx} should establish exactly one H2 connection"
                            );
                            assert!(
                                backend.requests() >= 1,
                                "backend {idx} was starved during cold fan-out"
                            );
                        }

                        // Phase 2: 64 overlapping concurrent requests across the 8 warm H2 peers
                        // should distribute tightly around the 8-per-backend mean.
                        let before: Vec<usize> = backends.iter().map(|b| b.requests()).collect();
                        let results = join_all((0..64).map(|idx| {
                            let client = &client;
                            async move {
                                let resp = client
                                    .get(&format!("http://pool.test/steady/{idx}"))
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                let remote = resp.remote_addr().unwrap();
                                let body = resp.text().await.unwrap();
                                (remote, body)
                            }
                        }))
                        .await;

                        let mut by_addr: HashMap<SocketAddr, usize> = HashMap::new();
                        for (remote, body) in results {
                            let idx = backends
                                .iter()
                                .position(|b| b.addr == remote)
                                .expect("response must come from one of the 8 backends");
                            assert_eq!(body, format!("peer-{idx}"));
                            *by_addr.entry(remote).or_default() += 1;
                        }

                        let mut counts = Vec::with_capacity(8);
                        for (idx, backend) in backends.iter().enumerate() {
                            let delta = backend.requests() - before[idx];
                            assert_eq!(by_addr.get(&backend.addr).copied().unwrap_or(0), delta);
                            assert_eq!(
                                backend.connections(),
                                1,
                                "backend {idx} must reuse its warm H2 connection"
                            );
                            assert!(
                                backend.peak_in_flight() >= 2,
                                "backend {idx} should observe concurrent in-flight streams"
                            );
                            assert_eq!(
                                backend.in_flight(),
                                0,
                                "backend {idx} should have zero leftover in-flight requests"
                            );
                            counts.push(delta);
                        }
                        let min = *counts.iter().min().unwrap();
                        let max = *counts.iter().max().unwrap();
                        assert!(
                            min >= 5 && max <= 11,
                            "expected tight distribution across 8 warm H2 peers (ideal 8), got {counts:?}"
                        );
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn heterogeneous_slow_and_fast_backends_shift_load_away_from_slow_peers() {
                    let server = peers();
                    let backends: Vec<_> = server.block_on(async {
                        vec![
                            spawn_h2_backend("fast-0".to_owned(), Duration::ZERO).await,
                            spawn_h2_backend("fast-1".to_owned(), Duration::ZERO).await,
                            spawn_h2_backend("fast-2".to_owned(), Duration::ZERO).await,
                            spawn_h2_backend("slow-3".to_owned(), Duration::from_millis(60)).await,
                        ]
                    });
                    let addrs: Vec<SocketAddr> = backends.iter().map(|b| b.addr).collect();

                    $runtime::block_on(async {
                        let trace = Trace::default();
                        let client = $client::builder()
                            .resolve_to_addrs("hetero.test", &addrs)
                            .client_side_load_balancing(Default::default())
                            .observer(trace.clone())
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        // Establish connections to all 4 peers first.
                        let _ = join_all((0..4).map(|idx| {
                            let client = &client;
                            async move {
                                let resp = client
                                    .get(&format!("http://hetero.test/warm/{idx}"))
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                resp.bytes().await.unwrap();
                            }
                        }))
                        .await;
                        let before: Vec<usize> = backends.iter().map(|b| b.requests()).collect();

                        // Run 12 concurrent workers issuing 10 sequential requests each (120 total).
                        // Least-outstanding-requests naturally routes around the 60ms slow peer.
                        let _ = join_all((0..12).map(|worker| {
                            let client = &client;
                            async move {
                                for step in 0..10 {
                                    let resp = client
                                        .get(&format!("http://hetero.test/w/{worker}/{step}"))
                                        .unwrap()
                                        .h2c_prior_knowledge()
                                        .send()
                                        .await
                                        .unwrap();
                                    assert_eq!(resp.status(), StatusCode::OK);
                                    resp.bytes().await.unwrap();
                                }
                            }
                        }))
                        .await;

                        let deltas: Vec<usize> = backends
                            .iter()
                            .enumerate()
                            .map(|(i, b)| b.requests() - before[i])
                            .collect();
                        let fast_min = *deltas[..3].iter().min().unwrap();
                        let slow = deltas[3];
                        assert_eq!(deltas.iter().sum::<usize>(), 120);
                        assert!(
                            fast_min >= 20 && slow * 2 < fast_min,
                            "fast peers should absorb the majority of load over the slow peer: {deltas:?}"
                        );
                        assert!(
                            !trace
                                .endpoints("http://hetero.test:80")
                                .iter()
                                .any(|e| matches!(e, EndpointEventKind::Isolated { .. })),
                            "a slow peer within timeout must not be passively isolated"
                        );
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn rolling_backend_replacement_under_concurrent_traffic_migrates_smoothly_and_drains_cleanly() {
                    let server = peers();
                    let (wave1, wave2) = server.block_on(async {
                        let mut w1 = Vec::with_capacity(4);
                        let mut w2 = Vec::with_capacity(4);
                        for idx in 0..4 {
                            w1.push(
                                spawn_h2_backend(format!("w1-{idx}"), Duration::from_millis(5))
                                    .await,
                            );
                            w2.push(
                                spawn_h2_backend(format!("w2-{idx}"), Duration::from_millis(5))
                                    .await,
                            );
                        }
                        (w1, w2)
                    });
                    let w1_addrs: Vec<SocketAddr> = wave1.iter().map(|b| b.addr).collect();
                    let w2_addrs: Vec<SocketAddr> = wave2.iter().map(|b| b.addr).collect();
                    let both_addrs: Vec<SocketAddr> = w1_addrs
                        .iter()
                        .chain(&w2_addrs)
                        .copied()
                        .collect();
                    let w2_set: HashSet<SocketAddr> = w2_addrs.iter().copied().collect();

                    let (resolver, updates) = answers(&w1_addrs);
                    let trace = Trace::default();

                    $runtime::block_on(async {
                        let client = $client::builder()
                            .resolver(resolver)
                            .client_side_load_balancing(policy())
                            .observer(trace.clone())
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let phase = Arc::new(AtomicUsize::new(1));
                        let stop = Arc::new(AtomicBool::new(false));
                        let post_drain_total = Arc::new(AtomicUsize::new(0));
                        let post_drain_w2 = Arc::new(AtomicUsize::new(0));
                        let phase1_hits = Arc::new(AtomicUsize::new(0));
                        let phase2_w2_hits = Arc::new(AtomicUsize::new(0));

                        // Coordinator drives a 3-step rolling replacement while 16 workers
                        // continuously issue concurrent requests.
                        let coordinator = async {
                            updates.published.recv().await.unwrap();
                            while phase1_hits.load(Ordering::Acquire) < 24 {
                                $runtime::sleep(Duration::from_millis(5)).await;
                            }

                            // Step 2: Expand to [wave1 + wave2].
                            phase.store(2, Ordering::Release);
                            updates.replace(&both_addrs).await;
                            while phase2_w2_hits.load(Ordering::Acquire) < 16 {
                                $runtime::sleep(Duration::from_millis(5)).await;
                            }

                            // Step 3: Withdraw wave1, gracefully drain wave1 servers, and
                            // verify all subsequent traffic lands strictly on wave2.
                            updates.replace(&w2_addrs).await;
                            for backend in &wave1 {
                                backend.shutdown();
                            }
                            // Allow any requests already dispatched right before step 3 to finish.
                            $runtime::sleep(Duration::from_millis(25)).await;
                            phase.store(3, Ordering::Release);
                            while post_drain_total.load(Ordering::Acquire) < 64 {
                                $runtime::sleep(Duration::from_millis(5)).await;
                            }
                            stop.store(true, Ordering::Release);
                        };

                        let workers = join_all((0..16).map(|worker| {
                            let client = &client;
                            let phase = Arc::clone(&phase);
                            let stop = Arc::clone(&stop);
                            let post_drain_total = Arc::clone(&post_drain_total);
                            let post_drain_w2 = Arc::clone(&post_drain_w2);
                            let phase1_hits = Arc::clone(&phase1_hits);
                            let phase2_w2_hits = Arc::clone(&phase2_w2_hits);
                            let w2_set = &w2_set;
                            async move {
                                let mut seq = 0usize;
                                while !stop.load(Ordering::Acquire) {
                                    let observed_phase = phase.load(Ordering::Acquire);
                                    let resp = client
                                        .get(&format!("http://roll.test/w/{worker}/{seq}"))
                                        .unwrap()
                                        .h2c_prior_knowledge()
                                        .send()
                                        .await
                                        .expect("rolling deployment must not fail requests");
                                    assert_eq!(resp.status(), StatusCode::OK);
                                    let remote = resp.remote_addr().unwrap();
                                    let _ = resp.bytes().await.unwrap();
                                    seq += 1;

                                    match observed_phase {
                                        1 => {
                                            phase1_hits.fetch_add(1, Ordering::Release);
                                        }
                                        2 => {
                                            if w2_set.contains(&remote) {
                                                phase2_w2_hits.fetch_add(1, Ordering::Release);
                                            }
                                        }
                                        3 => {
                                            post_drain_total.fetch_add(1, Ordering::Release);
                                            if w2_set.contains(&remote) {
                                                post_drain_w2.fetch_add(1, Ordering::Release);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }));

                        futures_util::join!(coordinator, workers);

                        assert_eq!(
                            post_drain_w2.load(Ordering::Acquire),
                            post_drain_total.load(Ordering::Acquire),
                            "post-drain traffic must route 100% to wave 2"
                        );
                        for (idx, backend) in wave1.iter().enumerate() {
                            assert!(
                                backend.requests() >= 1,
                                "wave1 backend {idx} should have served traffic before drain"
                            );
                        }
                        for (idx, backend) in wave2.iter().enumerate() {
                            assert!(
                                backend.requests() >= 2,
                                "wave2 backend {idx} should receive traffic after rollout"
                            );
                        }

                        let events = trace.endpoints("http://roll.test:80");
                        let added: HashSet<SocketAddr> = events
                            .iter()
                            .filter_map(|e| match e {
                                EndpointEventKind::MemberAdded(id) => Some(id.address),
                                _ => None,
                            })
                            .collect();
                        let removed: HashSet<SocketAddr> = events
                            .iter()
                            .filter_map(|e| match e {
                                EndpointEventKind::MemberRemoved(id) => Some(id.address),
                                _ => None,
                            })
                            .collect();
                        assert_eq!(added.len(), 8);
                        assert_eq!(removed, w1_addrs.into_iter().collect());
                        assert!(
                            !events
                                .iter()
                                .any(|e| matches!(e, EndpointEventKind::Isolated { .. })),
                            "graceful rolling drain must not trigger passive isolation: {events:?}"
                        );
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }

                #[test]
                fn concurrent_fault_injection_isolates_broken_backend_and_recovers_after_restart() {
                    let server = peers();
                    let backends: Vec<_> = server.block_on(async {
                        let mut peers = Vec::with_capacity(4);
                        for idx in 0..4 {
                            peers.push(
                                spawn_h1_backend(format!("h1-{idx}"), Duration::from_millis(5))
                                    .await,
                            );
                        }
                        peers
                    });
                    let addrs: Vec<SocketAddr> = backends.iter().map(|b| b.addr).collect();
                    let broken = addrs[3];
                    let faults = FaultRegistry::default();
                    let trace = Trace::default();

                    $runtime::block_on(async {
                        let client = FaultClient::builder_with_connector(FaultConnector(
                            faults.clone(),
                        ))
                        .resolve_to_addrs("fault.test", &addrs)
                        .client_side_load_balancing(Default::default())
                        .observer(trace.clone())
                        .retry(fast_retry())
                        .pool_max_idle_connections_per_key(0)
                        .timeout(Duration::from_secs(3))
                        .build()
                        .unwrap();

                        // Phase 1: Healthy traffic reaches all 4 backends.
                        let _ = join_all((0..16).map(|idx| {
                            let client = &client;
                            async move {
                                let resp = client
                                    .get(&format!("http://fault.test/healthy/{idx}"))
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                resp.bytes().await.unwrap();
                            }
                        }))
                        .await;
                        for (idx, backend) in backends.iter().enumerate() {
                            assert!(
                                backend.requests() >= 1,
                                "backend {idx} should serve healthy traffic before fault injection"
                            );
                        }

                        // Phase 2: Inject connection refusal on backend 3. Two failures isolate
                        // it while concurrent requests keep succeeding via the 3 healthy peers.
                        faults.set_faulted(broken, true);
                        for wave in 0..6 {
                            let _ = join_all((0..8).map(|idx| {
                                let client = &client;
                                async move {
                                    let resp = client
                                        .get(&format!("http://fault.test/fault/{wave}/{idx}"))
                                        .unwrap()
                                        .send()
                                        .await
                                        .expect("healthy peers must absorb traffic during fault");
                                    assert_eq!(resp.status(), StatusCode::OK);
                                    assert_ne!(resp.remote_addr(), Some(broken));
                                    resp.bytes().await.unwrap();
                                }
                            }))
                            .await;
                            let isolated = trace.endpoints("http://fault.test:80").iter().any(|e| {
                                matches!(
                                    e,
                                    EndpointEventKind::Isolated {
                                        endpoint,
                                        transport: TransportKind::Tcp,
                                        reason: EndpointIsolationReason::Transport,
                                    } if endpoint.address == broken
                                )
                            });
                            if isolated {
                                break;
                            }
                        }

                        let isolated_events = trace.endpoints("http://fault.test:80");
                        assert!(
                            isolated_events.iter().any(|e| matches!(
                                e,
                                EndpointEventKind::Isolated {
                                    endpoint,
                                    transport: TransportKind::Tcp,
                                    reason: EndpointIsolationReason::Transport,
                                } if endpoint.address == broken
                            )),
                            "broken backend must enter passive TCP isolation: {isolated_events:?}"
                        );

                        // While cooling down (250ms), a 16-request wave must make zero connect
                        // attempts to the isolated backend.
                        let attempts_while_isolated = faults.attempts(broken);
                        let _ = join_all((0..16).map(|idx| {
                            let client = &client;
                            async move {
                                let resp = client
                                    .get(&format!("http://fault.test/cooling/{idx}"))
                                    .unwrap()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                assert_ne!(resp.remote_addr(), Some(broken));
                                resp.bytes().await.unwrap();
                            }
                        }))
                        .await;
                        assert_eq!(
                            faults.attempts(broken),
                            attempts_while_isolated,
                            "isolated backend must not receive dial attempts during cooldown"
                        );

                        // Phase 3: Restore backend 3, wait past the 250ms cooldown, and verify
                        // automatic recovery probe + traffic return.
                        let broken_before_recovery = backends[3].requests();
                        faults.set_faulted(broken, false);
                        $runtime::sleep(Duration::from_millis(280)).await;
                        for wave in 0..4 {
                            let _ = join_all((0..12).map(|idx| {
                                let client = &client;
                                async move {
                                    let resp = client
                                        .get(&format!("http://fault.test/recover/{wave}/{idx}"))
                                        .unwrap()
                                        .send()
                                        .await
                                        .unwrap();
                                    assert_eq!(resp.status(), StatusCode::OK);
                                    resp.bytes().await.unwrap();
                                }
                            }))
                            .await;
                            if backends[3].requests() > broken_before_recovery {
                                break;
                            }
                        }

                        assert!(
                            backends[3].requests() > broken_before_recovery,
                            "restored backend must resume serving traffic after cooldown"
                        );
                        let final_events = trace.endpoints("http://fault.test:80");
                        assert!(
                            final_events.iter().any(|e| matches!(
                                e,
                                EndpointEventKind::Recovered {
                                    endpoint,
                                    transport: TransportKind::Tcp,
                                } if endpoint.address == broken
                            )),
                            "restored backend must report EndpointEventKind::Recovered: {final_events:?}"
                        );
                        assert_eq!(client.pool_stats().waiters, 0);
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    rolling_concurrency_contract!(
        tokio,
        TokioRuntime,
        TokioClient,
        tokio_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "smol")]
    rolling_concurrency_contract!(
        smol,
        SmolRuntime,
        SmolClient,
        smol_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "compio")]
    rolling_concurrency_contract!(
        compio,
        CompioRuntime,
        CompioClient,
        compio_rt,
        LocalMode,
        ConnectorLocal
    );
}

mod soak {
    macro_rules! rolling_soak_entrypoint {
        ($fn_name:ident, $label:literal, $runtime:ident, $module:ident, $mode:ident, $connector:ident) => {
            #[test]
            #[ignore = "manual high-concurrency soak test; run with --ignored --nocapture"]
            fn $fn_name() {
                use std::collections::HashMap;
                use std::io;
                use std::net::SocketAddr;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
                use std::time::{Duration, Instant};

                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{TransportLifetime, $connector, $runtime};
                use aioduct::{
                    ClientSideLoadBalancingConfig, HttpEngine, NoopObserver, RuntimeCompletion,
                    $mode,
                };
                use futures_util::future::join_all;
                use http::StatusCode;

                use super::{
                    FaultRegistry, SnapshotResolver, SoakConfig, SoakObserver, fast_retry, peers,
                    percentile_us, spawn_h2_backend,
                };

                #[derive(Clone)]
                struct SoakConnector(FaultRegistry);

                impl $connector for SoakConnector {
                    type Stream = <TcpConnector as $connector>::Stream;

                    async fn connect(
                        &self,
                        addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        if self.0.check_and_record(addr) {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "injected soak fault",
                            ));
                        }
                        TcpConnector.connect(addr, lifetime).await
                    }
                }

                type SoakClient = HttpEngine<$runtime, SoakConnector, NoopObserver, $mode>;

                let cfg = SoakConfig::from_env();
                let total_backends = cfg.active_backends * 2;
                let server = peers();
                let backends: Vec<_> = server.block_on(async {
                    let mut peers = Vec::with_capacity(total_backends);
                    for idx in 0..total_backends {
                        let delay = if idx % 4 == 3 {
                            Duration::from_millis(8)
                        } else {
                            Duration::from_millis(1)
                        };
                        peers.push(spawn_h2_backend(format!("soak-{idx}"), delay).await);
                    }
                    peers
                });
                let all_addrs: Vec<SocketAddr> = backends.iter().map(|b| b.addr).collect();
                let resolver = SnapshotResolver::new(
                    all_addrs[..cfg.active_backends].to_vec(),
                    Duration::from_millis(50),
                );
                let faults = FaultRegistry::default();
                let observer = SoakObserver::default();

                $runtime::block_on(async {
                    let client = SoakClient::builder_with_connector(SoakConnector(faults.clone()))
                        .resolver(resolver.clone())
                        .client_side_load_balancing(
                            ClientSideLoadBalancingConfig::default()
                                .min_refresh_interval(Duration::from_millis(50))
                                .refresh_interval(Duration::from_millis(50))
                                .max_stale(Duration::from_secs(5)),
                        )
                        .observer(observer.clone())
                        .retry(fast_retry())
                        .timeout(Duration::from_secs(3))
                        .build()
                        .unwrap();

                    let started = Instant::now();
                    let stop = Arc::new(AtomicBool::new(false));
                    let succeeded = Arc::new(AtomicUsize::new(0));
                    let failed = Arc::new(AtomicUsize::new(0));

                    let coordinator = async {
                        let mut window_start = 0usize;
                        let mut roll_step = 0usize;
                        let mut faulted: Option<(SocketAddr, Instant)> = None;
                        let mut next_roll = started + cfg.roll_interval;
                        let deadline = started + cfg.duration;

                        while Instant::now() < deadline {
                            $runtime::sleep(Duration::from_millis(25)).await;
                            let now = Instant::now();
                            if let Some((addr, clear_at)) = faulted
                                && now >= clear_at
                            {
                                faults.set_faulted(addr, false);
                                faulted = None;
                            }
                            if now >= next_roll {
                                window_start = (window_start + 1) % total_backends;
                                roll_step += 1;
                                let next_active: Vec<SocketAddr> = (0..cfg.active_backends)
                                    .map(|offset| {
                                        all_addrs[(window_start + offset) % total_backends]
                                    })
                                    .collect();
                                // Fault an incoming cold backend right before publishing it so
                                // fresh dials trigger real passive isolation, then clear the
                                // fault while it remains in the active window to test recovery.
                                if faulted.is_none()
                                    && roll_step % 2 == 1
                                    && now + cfg.fault_interval + Duration::from_millis(400)
                                        < deadline
                                    && let Some(&entering) = next_active.last()
                                {
                                    faults.set_faulted(entering, true);
                                    faulted = Some((entering, now + cfg.fault_interval));
                                }
                                resolver.replace(next_active);
                                next_roll = now + cfg.roll_interval;
                            }
                        }
                        if let Some((addr, _)) = faulted {
                            faults.set_faulted(addr, false);
                        }
                        stop.store(true, Ordering::Release);
                    };

                    let worker_stats = join_all((0..cfg.concurrency).map(|worker| {
                        let client = &client;
                        let stop = Arc::clone(&stop);
                        let succeeded = Arc::clone(&succeeded);
                        let failed = Arc::clone(&failed);
                        async move {
                            let mut latencies_us = Vec::new();
                            let mut per_addr: HashMap<SocketAddr, usize> = HashMap::new();
                            let mut seq = 0usize;
                            while !stop.load(Ordering::Acquire) {
                                let t0 = Instant::now();
                                let outcome = client
                                    .get(&format!("http://soak.test/w/{worker}/{seq}"))
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await;
                                seq += 1;
                                match outcome {
                                    Ok(resp) if resp.status() == StatusCode::OK => {
                                        if let Some(remote) = resp.remote_addr() {
                                            *per_addr.entry(remote).or_default() += 1;
                                        }
                                        if resp.bytes().await.is_ok() {
                                            succeeded.fetch_add(1, Ordering::Relaxed);
                                            latencies_us.push(t0.elapsed().as_micros() as u64);
                                        } else {
                                            failed.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    _ => {
                                        failed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            (latencies_us, per_addr)
                        }
                    }));

                    let ((), per_worker) = futures_util::join!(coordinator, worker_stats);
                    let elapsed = started.elapsed();

                    let mut all_latencies = Vec::new();
                    let mut totals_by_addr: HashMap<SocketAddr, usize> = HashMap::new();
                    for (lat, map) in per_worker {
                        all_latencies.extend(lat);
                        for (addr, count) in map {
                            *totals_by_addr.entry(addr).or_default() += count;
                        }
                    }
                    all_latencies.sort_unstable();

                    let ok_count = succeeded.load(Ordering::Relaxed);
                    let err_count = failed.load(Ordering::Relaxed);
                    let per_backend: Vec<usize> = all_addrs
                        .iter()
                        .map(|addr| totals_by_addr.get(addr).copied().unwrap_or(0))
                        .collect();
                    let min_hits = *per_backend.iter().min().unwrap_or(&0);
                    let max_hits = *per_backend.iter().max().unwrap_or(&0);
                    let rps = ok_count as f64 / elapsed.as_secs_f64().max(0.001);
                    let pool_stats = client.pool_stats();

                    println!(
                        "[soak:{runtime}] elapsed={elapsed:.2?} concurrency={conc} backends={active}/{total} \
                         ok={ok} err={err} rps={rps:.1} p50={p50}us p95={p95}us p99={p99}us \
                         min_hits={min_hits} max_hits={max_hits} \
                         events=(added={added} removed={removed} isolated={isolated} recovered={recovered}) \
                         pool_waiters={waiters}",
                        runtime = $label,
                        conc = cfg.concurrency,
                        active = cfg.active_backends,
                        total = total_backends,
                        ok = ok_count,
                        err = err_count,
                        p50 = percentile_us(&all_latencies, 50),
                        p95 = percentile_us(&all_latencies, 95),
                        p99 = percentile_us(&all_latencies, 99),
                        added = observer.counts.member_added.load(Ordering::Relaxed),
                        removed = observer.counts.member_removed.load(Ordering::Relaxed),
                        isolated = observer.counts.isolated.load(Ordering::Relaxed),
                        recovered = observer.counts.recovered.load(Ordering::Relaxed),
                        waiters = pool_stats.waiters,
                    );

                    assert!(ok_count > 0, "soak run must complete successful requests");
                    assert_eq!(err_count, 0, "soak run must not drop requests");
                    assert!(
                        observer.counts.member_added.load(Ordering::Relaxed) >= cfg.active_backends,
                        "observer must record initial and rolled members"
                    );
                    if cfg.duration >= cfg.roll_interval + cfg.fault_interval + Duration::from_millis(600) {
                        assert!(
                            observer.counts.isolated.load(Ordering::Relaxed) >= 1,
                            "soak run must trigger passive isolation on injected cold-backend faults"
                        );
                        assert!(
                            observer.counts.recovered.load(Ordering::Relaxed) >= 1,
                            "soak run must recover previously isolated backends once faults clear"
                        );
                    }
                    assert_eq!(
                        pool_stats.waiters, 0,
                        "no pool waiters may remain after soak completion"
                    );
                })
                .unwrap();
            }
        };
    }

    #[cfg(feature = "tokio")]
    rolling_soak_entrypoint!(
        tokio_soak_rolling_multi_backend_and_fault_recovery,
        "tokio",
        TokioRuntime,
        tokio_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "smol")]
    rolling_soak_entrypoint!(
        smol_soak_rolling_multi_backend_and_fault_recovery,
        "smol",
        SmolRuntime,
        smol_rt,
        SendMode,
        ConnectorSend
    );
    #[cfg(feature = "compio")]
    rolling_soak_entrypoint!(
        compio_soak_rolling_multi_backend_and_fault_recovery,
        "compio",
        CompioRuntime,
        compio_rt,
        LocalMode,
        ConnectorLocal
    );
}
