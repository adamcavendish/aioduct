//! Multi-worker shared-nothing DPDK HTTP client (`DpdkClient`) with LACP/ECMP port spreading,
//! least-in-flight scheduling, connection health tracking, and graceful ECMP re-hashing.

use std::fmt;
use std::future::Future;
use std::mem;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aioduct::mode::SendMode;
use aioduct::observer::{NoopObserver, Observer};
use aioduct::response::{Response, ResponseBody};
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct::{
    AioductError, ChunkDownload, ChunkEngineProvider, ClientSideLoadBalancingConfig, ConnectorSend,
    EndpointPlan, EndpointQuery, EngineMode, HttpClient, HttpEngine, HttpEngineBuilder,
    OwnedRequestBuilder, RequestBuilderExt, Resolve, ResolvePlan, ResolveRequest,
    RuntimeCompletion, RuntimePoll, ServiceBindingPlan, ServiceBindingQuery,
};
use aioduct_dpdk_net::TcpWorkerStats;
use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, Version};
use parking_lot::{Mutex, RwLock};

use crate::config::Ipv4Cidr;
use crate::discovery::DpdkEndpointDirectory;
use crate::error::AioductDpdkError;
use crate::hybrid::{HybridH3SocketFactory, RouteMatcher};
use crate::tcp::HybridTcpConnector;
use crate::work_stealing::DpdkWorkStealing;
use crate::worker::{DpdkWorker, WorkerHandle};

const DEFAULT_ESTIMATED_SEGMENT_BYTES: u64 = 1_448;
const RETRANSMIT_RATIO_BPS_SCALE: u64 = 10_000;
const MAX_SRTT_DEGRADATION_RATIO: f64 = 100.0;
const MIN_RTO_QUIET_WINDOW: Duration = Duration::from_secs(10);

struct SharedResolver(Arc<dyn Resolve>);

impl Resolve for SharedResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        self.0.resolve(request)
    }

    fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
        self.0.resolve_endpoints(query)
    }

    fn resolve_service_binding(&self, query: ServiceBindingQuery) -> ServiceBindingPlan {
        self.0.resolve_service_binding(query)
    }
}

/// Concrete per-shard [`HttpEngine`] type managed by [`DpdkClient`].
pub type DpdkShardEngine<R, K, O = NoopObserver> =
    HttpEngine<R, HybridTcpConnector<K>, O, SendMode>;

type EngineFactoryFn<R, K, O> = Box<
    dyn Fn(
            HybridTcpConnector<K>,
            Option<Arc<HybridH3SocketFactory>>,
        ) -> Result<DpdkShardEngine<R, K, O>, AioductError>
        + Send
        + Sync,
>;

type EngineCustomizerFn<R, K, O> = Box<
    dyn Fn(
            HttpEngineBuilder<R, HybridTcpConnector<K>, O, SendMode>,
        ) -> HttpEngineBuilder<R, HybridTcpConnector<K>, O, SendMode>
        + Send
        + Sync,
>;

enum EngineAssembly<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    Managed {
        make_observer: Box<dyn Fn() -> O + Send + Sync>,
        has_custom_observer: bool,
        customizer: Option<EngineCustomizerFn<R, K, O>>,
    },
    CustomFactory(EngineFactoryFn<R, K, O>),
}

/// Convenience alias for [`DpdkClient`] running on Tokio with OS kernel TCP fallback.
pub type TokioDpdkClient<O = NoopObserver> = DpdkClient<TokioRuntime, TokioTcpConnector, O>;

/// Convenience alias for a multi-shard work-stealing [`ChunkDownload`] backed by [`DpdkClient`].
pub type DpdkChunkDownload<R, K, O = NoopObserver> =
    ChunkDownload<R, HybridTcpConnector<K>, O, SendMode, DpdkClient<R, K, O>>;

/// Policy controlling automatic slow-path detection and graceful ECMP re-hashing across shards.
///
/// When a shard's active DPDK TCP connections exhibit sustained SRTT inflation relative to peer
/// shards' median, a sustained retransmission ratio exceeding [`Self::max_retransmit_ratio_bps`],
/// or an RTO burst reaching [`Self::rto_burst_threshold`], [`DpdkClient`] avoids steering new
/// requests to that shard and atomically rotates the shard's [`HttpEngine`] onto a fresh set of
/// parity-flipped source ports while in-flight requests drain gracefully on the previous
/// connections.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct EcmpRehashConfig {
    /// Enable automatic health evaluation and graceful ECMP re-hashing (default: `true`).
    pub enabled: bool,
    /// Flag a shard as SRTT-degraded when its mean SRTT exceeds `peer_median_srtt * ratio`
    /// across at least 2 RTT-sampled shards (default: `2.5`, valid range `(1.0, 100.0]`).
    pub srtt_degradation_ratio: f64,
    /// Minimum shard mean SRTT in nanoseconds before SRTT-ratio degradation can fire
    /// (default: `2_000_000` ns = 2 ms, must be `>= 1`).
    pub min_degraded_srtt_ns: u64,
    /// Maximum tolerated retransmission ratio in basis points (`100` bps = `1.0%`) relative to
    /// estimated transmitted MSS segments over the active sampling window (default: `300` = 3%,
    /// valid range `1..=10_000`).
    pub max_retransmit_ratio_bps: u32,
    /// Minimum transmitted payload bytes since the last rotation before retransmit-ratio
    /// degradation is evaluated (default: `256 KiB`, must be `>= 1_448`).
    pub min_sample_bytes: u64,
    /// Number of new RTO expirations since the last rotation that triggers degradation regardless
    /// of `min_sample_bytes`, catching blackholed paths and receive-heavy workloads (default: `2`,
    /// must be `>= 1`).
    pub rto_burst_threshold: u64,
    /// Number of consecutive degraded health evaluations required before rotating a shard's
    /// [`HttpEngine`] (default: `3`, must be `>= 1`).
    pub consecutive_degraded_checks: u32,
    /// Minimum interval between automatic health evaluations triggered by request dispatch
    /// (default: `250 ms`, must be non-zero).
    pub eval_interval: Duration,
    /// Minimum cooldown between consecutive ECMP re-hash rotations on the same shard
    /// (default: `5 s`).
    pub cooldown: Duration,
}

impl Default for EcmpRehashConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            srtt_degradation_ratio: 2.5,
            min_degraded_srtt_ns: 2_000_000,
            max_retransmit_ratio_bps: 300,
            min_sample_bytes: 256 * 1024,
            rto_burst_threshold: 2,
            consecutive_degraded_checks: 3,
            eval_interval: Duration::from_millis(250),
            cooldown: Duration::from_secs(5),
        }
    }
}

impl EcmpRehashConfig {
    /// Enable or disable automatic ECMP re-hashing.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Set the peer-median SRTT degradation ratio and absolute floor in nanoseconds.
    #[must_use]
    pub const fn with_srtt_threshold(mut self, ratio: f64, min_degraded_srtt_ns: u64) -> Self {
        self.srtt_degradation_ratio = ratio;
        self.min_degraded_srtt_ns = min_degraded_srtt_ns;
        self
    }

    /// Set the maximum tolerated retransmission ratio (basis points) and minimum byte sample.
    #[must_use]
    pub const fn with_retransmit_threshold(
        mut self,
        max_retransmit_ratio_bps: u32,
        min_sample_bytes: u64,
    ) -> Self {
        self.max_retransmit_ratio_bps = max_retransmit_ratio_bps;
        self.min_sample_bytes = min_sample_bytes;
        self
    }

    /// Set the RTO expiration burst threshold that triggers degradation independent of TX volume.
    #[must_use]
    pub const fn with_rto_burst_threshold(mut self, rto_burst_threshold: u64) -> Self {
        self.rto_burst_threshold = rto_burst_threshold;
        self
    }

    /// Set how many consecutive degraded health checks are required before re-hashing.
    #[must_use]
    pub const fn with_consecutive_degraded_checks(mut self, checks: u32) -> Self {
        self.consecutive_degraded_checks = checks;
        self
    }

    /// Set the minimum interval between automatic health evaluations.
    #[must_use]
    pub const fn with_eval_interval(mut self, interval: Duration) -> Self {
        self.eval_interval = interval;
        self
    }

    /// Set the minimum cooldown between re-hashes on the same shard.
    #[must_use]
    pub const fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    fn validate(&self) -> Result<(), AioductDpdkError> {
        if !self.srtt_degradation_ratio.is_finite()
            || self.srtt_degradation_ratio <= 1.0
            || self.srtt_degradation_ratio > MAX_SRTT_DEGRADATION_RATIO
        {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "EcmpRehashConfig::srtt_degradation_ratio must be finite in (1.0, {MAX_SRTT_DEGRADATION_RATIO}], got {}",
                self.srtt_degradation_ratio
            )));
        }
        if self.min_degraded_srtt_ns == 0 {
            return Err(AioductDpdkError::InvalidConfig(
                "EcmpRehashConfig::min_degraded_srtt_ns must be >= 1".to_owned(),
            ));
        }
        if self.max_retransmit_ratio_bps == 0
            || u64::from(self.max_retransmit_ratio_bps) > RETRANSMIT_RATIO_BPS_SCALE
        {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "EcmpRehashConfig::max_retransmit_ratio_bps must be in 1..={RETRANSMIT_RATIO_BPS_SCALE}, got {}",
                self.max_retransmit_ratio_bps
            )));
        }
        if self.min_sample_bytes < DEFAULT_ESTIMATED_SEGMENT_BYTES {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "EcmpRehashConfig::min_sample_bytes must be >= {DEFAULT_ESTIMATED_SEGMENT_BYTES}, got {}",
                self.min_sample_bytes
            )));
        }
        if self.rto_burst_threshold == 0 {
            return Err(AioductDpdkError::InvalidConfig(
                "EcmpRehashConfig::rto_burst_threshold must be >= 1".to_owned(),
            ));
        }
        if self.consecutive_degraded_checks == 0 {
            return Err(AioductDpdkError::InvalidConfig(
                "EcmpRehashConfig::consecutive_degraded_checks must be >= 1".to_owned(),
            ));
        }
        if self.eval_interval.is_zero() {
            return Err(AioductDpdkError::InvalidConfig(
                "EcmpRehashConfig::eval_interval must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Point-in-time load, health, and transport telemetry for a single [`DpdkClient`] shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardHealthSnapshot {
    /// Zero-based shard index inside the owning [`DpdkClient`].
    pub shard_index: usize,
    /// Local DPDK IPv4 address bound to this shard's worker.
    pub local_ip: Ipv4Addr,
    /// Active requests currently leased or in flight on this shard.
    pub in_flight: usize,
    /// Whether this shard is currently marked degraded by the health monitor.
    pub degraded: bool,
    /// Whether the underlying [`DpdkWorker`] has stopped or the client was shut down.
    pub stopped: bool,
    /// Current zero-based [`HttpEngine`] generation on this shard (incremented on every rotation).
    pub generation: u64,
    /// Total graceful ECMP re-hash rotations performed on this shard.
    pub rehash_count: u64,
    /// Most recently published aggregated DPDK TCP statistics for this shard's worker.
    pub tcp_stats: TcpWorkerStats,
    /// Cumulative TCP connections routed over the DPDK fast path on this shard.
    pub dpdk_connects: usize,
    /// Cumulative TCP connections routed through the OS kernel fallback connector on this shard.
    pub kernel_connects: usize,
}

/// Aggregated statistics across all shards owned or borrowed by a [`DpdkClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpdkClientStats {
    /// Per-shard telemetry snapshots in shard-index order.
    pub shards: Vec<ShardHealthSnapshot>,
    /// Sum of in-flight requests across all shards.
    pub total_in_flight: usize,
    /// Sum of graceful ECMP re-hash rotations across all shards.
    pub total_rehashes: u64,
    /// Sum of DPDK fast-path TCP connections across all shards.
    pub total_dpdk_connects: usize,
    /// Sum of kernel fallback TCP connections across all shards.
    pub total_kernel_connects: usize,
}

#[derive(Default)]
struct ShardHealthState {
    consecutive_degraded: u32,
    last_rehash_at: Option<Instant>,
    baseline_retransmits: u64,
    baseline_tx_bytes: u64,
    baseline_rto_timeouts: u64,
    last_seen_rto_timeouts: u64,
    last_rto_increase_at: Option<Instant>,
}

#[derive(Clone, Copy)]
enum CooldownPolicy {
    Enforce { expected_generation: u64 },
    Bypass,
}

#[derive(Clone, Copy)]
struct ShardSample {
    stopped: bool,
    generation: u64,
    stats: TcpWorkerStats,
}

#[derive(Clone, Copy)]
enum SrttStatus {
    Healthy,
    Degraded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShardEvalOutcome {
    degraded: bool,
    should_rotate: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ShardPriority {
    stopped: bool,
    degraded: bool,
    avoided: bool,
    in_flight: usize,
}

struct DpdkShard<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    index: usize,
    worker: WorkerHandle,
    connector: HybridTcpConnector<K>,
    h3_factory: Option<Arc<HybridH3SocketFactory>>,
    engine: RwLock<Option<Arc<DpdkShardEngine<R, K, O>>>>,
    // Serializes engine rotation and shutdown teardown; never acquired on the request fast path.
    rehash_lock: Mutex<()>,
    in_flight: Arc<AtomicUsize>,
    degraded: AtomicBool,
    rehash_count: AtomicU64,
    health: Mutex<ShardHealthState>,
}

impl<R, K, O> DpdkShard<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn engine_snapshot(&self) -> Option<Arc<DpdkShardEngine<R, K, O>>> {
        self.engine.read().as_ref().map(Arc::clone)
    }

    fn is_unavailable(&self) -> bool {
        self.worker.is_stopped() || self.engine.read().is_none()
    }

    fn snapshot(&self) -> ShardHealthSnapshot {
        let rehash_count = self.rehash_count.load(Ordering::Relaxed);
        ShardHealthSnapshot {
            shard_index: self.index,
            local_ip: self.worker.local_ip(),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            degraded: self.degraded.load(Ordering::Relaxed),
            stopped: self.is_unavailable(),
            generation: rehash_count,
            rehash_count,
            tcp_stats: self.worker.tcp_worker_stats(),
            dpdk_connects: self.connector.dpdk_connects(),
            kernel_connects: self.connector.kernel_connects(),
        }
    }
}

struct ShardInFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl ShardInFlightGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ShardInFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

struct DpdkClientInner<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    // Field drop order is significant: `shards` (and their pooled `HttpEngine`s / `DpdkTcpTransport`s)
    // MUST drop before `owned_workers` so worker threads remain alive to process `TransportLifetime`
    // teardown and `rte_flow` removal cleanly before joining.
    shards: Vec<DpdkShard<R, K, O>>,
    rr_cursor: AtomicUsize,
    ecmp_rehash: EcmpRehashConfig,
    // Serializes health evaluation passes and tracks the last evaluation timestamp;
    // `maybe_evaluate_health` uses `try_lock()` so request dispatch never blocks.
    eval_state: Mutex<Option<Instant>>,
    engine_factory: EngineFactoryFn<R, K, O>,
    shut_down: AtomicBool,
    owned_workers: Mutex<Vec<DpdkWorker>>,
}

/// Multi-worker shared-nothing DPDK HTTP client with transparent OS kernel fallback.
///
/// Manages an arbitrary number (`1..=N`) of DPDK worker shards, each owning an independent
/// [`HttpEngine`] and [`HybridTcpConnector`] (plus optional [`HybridH3SocketFactory`]).
/// Implements [`HttpClient`] for drop-in use with generic `aioduct` consumers, while also
/// exposing [`Self::checkout`] (RAII shard lease with full `HttpEngine` access for streaming
/// uploads, WebSocket upgrades, retries, and chunk downloads) and [`Self::shard`] for callers
/// running core-pinned worker loops.
pub struct DpdkClient<R, K, O = NoopObserver>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    inner: Arc<DpdkClientInner<R, K, O>>,
}

impl<R, K, O> Clone for DpdkClient<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<R, K, O> fmt::Debug for DpdkClient<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkClient")
            .field("shards", &self.inner.shards.len())
            .field("ecmp_rehash", &self.inner.ecmp_rehash)
            .finish()
    }
}

const ERR_DIRECTORY_ROUTE_CONFLICT: &str = "cannot combine DpdkClientBuilder::endpoint_directory with dpdk_cidrs or route_predicate; configure fallback CIDRs on DpdkEndpointDirectory itself";
const ERR_DIRECTORY_RESOLVER_CONFLICT: &str = "cannot combine DpdkClientBuilder::endpoint_directory with resolver; configure fallback resolution via DpdkEndpointDirectory::with_fallback";
const ERR_CUSTOM_FACTORY_DISCOVERY_CONFLICT: &str = "cannot combine DpdkClientBuilder::with_engine_factory with builder-level resolver, client_side_load_balancing, or endpoint_directory; use .observer(...).configure_engine(...) instead";

#[derive(Clone)]
enum ResolverSource {
    Directory(DpdkEndpointDirectory),
    Custom(Arc<dyn Resolve>),
}

struct BuilderConfig<K> {
    owned_workers: Vec<DpdkWorker>,
    handles: Vec<WorkerHandle>,
    kernel: K,
    route: RouteMatcher,
    has_explicit_route: bool,
    has_explicit_resolver: bool,
    has_endpoint_directory: bool,
    resolver: Option<ResolverSource>,
    client_side_load_balancing: Option<ClientSideLoadBalancingConfig>,
    enable_http3: bool,
    kernel_h3_local_v4: Option<Ipv4Addr>,
    ecmp_rehash: EcmpRehashConfig,
}

/// Builder for configuring and constructing a [`DpdkClient`].
#[must_use = "a DpdkClientBuilder does nothing unless you call `.build()`"]
pub struct DpdkClientBuilder<R, K, O = NoopObserver>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    config: BuilderConfig<K>,
    assembly: EngineAssembly<R, K, O>,
    config_error: Option<&'static str>,
}

impl<R, K, O> fmt::Debug for DpdkClientBuilder<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkClientBuilder")
            .field("workers", &self.config.handles.len())
            .field("owns_workers", &!self.config.owned_workers.is_empty())
            .field("route", &self.config.route)
            .field("has_resolver", &self.config.resolver.is_some())
            .field(
                "client_side_load_balancing",
                &self.config.client_side_load_balancing,
            )
            .field("enable_http3", &self.config.enable_http3)
            .field("ecmp_rehash", &self.config.ecmp_rehash)
            .finish()
    }
}

impl<R, K> DpdkClientBuilder<R, K, NoopObserver>
where
    R: RuntimeCompletion + RuntimePoll + 'static,
    K: ConnectorSend + Clone + Send + Sync + 'static,
    SendMode: EngineMode<R, HybridTcpConnector<K>, NoopObserver>,
{
    /// Start building a [`DpdkClient`] that takes ownership of `workers` and stops them cleanly
    /// on [`DpdkClient::shutdown`] or when the last client clone drops.
    pub fn from_workers(workers: Vec<DpdkWorker>, kernel: K) -> Self {
        let handles = workers.iter().map(DpdkWorker::handle).collect();
        Self::new_inner(workers, handles, kernel)
    }

    /// Start building a [`DpdkClient`] borrowing externally managed worker `handles`.
    pub fn from_handles(handles: Vec<WorkerHandle>, kernel: K) -> Self {
        Self::new_inner(Vec::new(), handles, kernel)
    }

    /// Spawn one [`DpdkWorker`] per queue on an opened Linux [`crate::DpdkPort`] with
    /// LACP/ECMP-balanced port spreading across `port_range`, wiring hardware `rte_flow` steering
    /// automatically, and return a [`DpdkClientBuilder`] owning those workers.
    #[cfg(all(target_os = "linux", feature = "dpdk"))]
    pub fn from_port(
        port: &Arc<crate::pmd::DpdkPort>,
        base_net_config: &aioduct_dpdk_net::NetConfig,
        port_range: std::ops::RangeInclusive<u16>,
        poll_mode: crate::worker::PollMode,
        pin_cores: &[usize],
        kernel: K,
    ) -> Result<Self, AioductDpdkError> {
        let num_queues = usize::from(port.num_queues());
        let slices = crate::config::split_port_range(port_range, num_queues)?;
        let mut workers = Vec::with_capacity(num_queues);
        for (idx, slice) in slices.into_iter().enumerate() {
            let queue_id = u16::try_from(idx).map_err(|_| {
                AioductDpdkError::InvalidConfig(format!("queue index {idx} exceeds u16::MAX"))
            })?;
            let (offset, stride) = crate::config::balanced_port_spread(slice.clone(), idx);
            let mut cfg = base_net_config.clone();
            cfg.ephemeral_ports = slice;
            cfg.tcp = cfg.tcp.with_ephemeral_port_spread(offset, stride);
            let dev = port.queue_device(queue_id)?;
            let hook = port.flow_hook(queue_id, cfg.local_ip);
            let worker = DpdkWorker::spawn(
                format!("dpdk-client-q{idx}"),
                dev,
                cfg,
                hook,
                poll_mode,
                pin_cores.get(idx).copied(),
            )?;
            workers.push(worker);
        }
        Ok(Self::from_workers(workers, kernel))
    }

    fn new_inner(owned_workers: Vec<DpdkWorker>, handles: Vec<WorkerHandle>, kernel: K) -> Self {
        Self {
            config: BuilderConfig {
                owned_workers,
                handles,
                kernel,
                route: RouteMatcher::Cidrs(Arc::from([])),
                has_explicit_route: false,
                has_explicit_resolver: false,
                has_endpoint_directory: false,
                resolver: None,
                client_side_load_balancing: None,
                enable_http3: false,
                kernel_h3_local_v4: None,
                ecmp_rehash: EcmpRehashConfig::default(),
            },
            assembly: EngineAssembly::Managed {
                make_observer: Box::new(|| NoopObserver),
                has_custom_observer: false,
                customizer: None,
            },
            config_error: None,
        }
    }
}

impl<R, K, O> DpdkClientBuilder<R, K, O>
where
    R: RuntimeCompletion + RuntimePoll + 'static,
    K: ConnectorSend + Clone + Send + Sync + 'static,
    O: Observer + 'static,
    SendMode: EngineMode<R, HybridTcpConnector<K>, O>,
{
    /// Route IPv4 destinations matching `cidrs` over DPDK and all other destinations over `kernel`.
    ///
    /// Replaces any previously configured [`Self::route_predicate`]. Cannot be combined with
    /// [`Self::endpoint_directory`]; configure fallback DPDK CIDRs on [`DpdkEndpointDirectory`]
    /// itself instead.
    pub fn dpdk_cidrs(mut self, cidrs: Vec<Ipv4Cidr>) -> Self {
        if self.config.has_endpoint_directory {
            self.config_error
                .get_or_insert(ERR_DIRECTORY_ROUTE_CONFLICT);
        } else {
            self.config.route = RouteMatcher::Cidrs(Arc::from(cidrs));
            self.config.has_explicit_route = true;
        }
        self
    }

    /// Route destinations selected by `predicate` (for IPv4 / IPv4-mapped targets) over DPDK and
    /// all others over `kernel`, consistently across both TCP and UDP/HTTP/3 transports.
    ///
    /// Replaces any previously configured [`Self::dpdk_cidrs`]. Cannot be combined with
    /// [`Self::endpoint_directory`].
    pub fn route_predicate<F>(mut self, predicate: F) -> Self
    where
        F: Fn(SocketAddr) -> bool + Send + Sync + 'static,
    {
        if self.config.has_endpoint_directory {
            self.config_error
                .get_or_insert(ERR_DIRECTORY_ROUTE_CONFLICT);
        } else {
            self.config.route = RouteMatcher::Predicate(Arc::new(predicate));
            self.config.has_explicit_route = true;
        }
        self
    }

    /// Configure a shared [`Resolve`] implementation for every shard [`HttpEngine`] (preserved
    /// automatically across ECMP re-hash and graceful drain rotations).
    ///
    /// Combine with [`Self::client_side_load_balancing`] when using dynamic DNS or custom
    /// endpoint discovery, or use [`Self::endpoint_directory`] for unified discovery and
    /// per-endpoint DPDK-vs-kernel routing. Cannot be combined with [`Self::endpoint_directory`]
    /// or [`Self::with_engine_factory`].
    ///
    /// Note: when attaching an encrypted `aioduct::DnsResolver` that relies on internal
    /// crate-sealed hooks (`__origin_resolves_directly` for search-list retries or nested
    /// `FallbackResolver` pre-query protection), configure it directly inside
    /// [`Self::configure_engine`] via `HttpEngineBuilder::dns` / `dns_resolver`.
    pub fn resolver(mut self, resolver: impl Resolve) -> Self {
        if self.config.has_endpoint_directory {
            self.config_error
                .get_or_insert(ERR_DIRECTORY_RESOLVER_CONFLICT);
        } else if matches!(self.assembly, EngineAssembly::CustomFactory(_)) {
            self.config_error
                .get_or_insert(ERR_CUSTOM_FACTORY_DISCOVERY_CONFLICT);
        } else {
            self.config.resolver = Some(ResolverSource::Custom(Arc::new(resolver)));
            self.config.has_explicit_resolver = true;
        }
        self
    }

    /// Enable [`ClientSideLoadBalancingConfig`] on every shard [`HttpEngine`] (preserved
    /// automatically across ECMP re-hash and graceful drain rotations).
    ///
    /// Cannot be combined with [`Self::with_engine_factory`].
    pub fn client_side_load_balancing(mut self, config: ClientSideLoadBalancingConfig) -> Self {
        if matches!(self.assembly, EngineAssembly::CustomFactory(_)) {
            self.config_error
                .get_or_insert(ERR_CUSTOM_FACTORY_DISCOVERY_CONFLICT);
        } else {
            self.config.client_side_load_balancing = Some(config);
        }
        self
    }

    /// Wire a shared [`DpdkEndpointDirectory`] across all shards in one step:
    ///
    /// 1. Installs `directory` as the shared [`Resolve`] implementation (including
    ///    [`Resolve::resolve_endpoints`] for rolling updates and graceful draining);
    /// 2. Routes both TCP ([`HybridTcpConnector`]) and UDP/HTTP/3 ([`HybridH3SocketFactory`],
    ///    when [`Self::enable_http3`] is enabled) against `directory`'s live per-endpoint
    ///    DPDK-vs-kernel policy; and
    /// 3. Defaults [`ClientSideLoadBalancingConfig`] to [`ClientSideLoadBalancingConfig::default`]
    ///    unless explicitly configured via [`Self::client_side_load_balancing`].
    ///
    /// Cannot be combined with [`Self::dpdk_cidrs`], [`Self::route_predicate`],
    /// [`Self::resolver`], or [`Self::with_engine_factory`] (in either call order). Configure
    /// fallback DPDK CIDRs or fallback DNS resolution directly on [`DpdkEndpointDirectory`].
    pub fn endpoint_directory(mut self, directory: DpdkEndpointDirectory) -> Self {
        if self.config.has_explicit_route {
            self.config_error
                .get_or_insert(ERR_DIRECTORY_ROUTE_CONFLICT);
        } else if self.config.has_explicit_resolver {
            self.config_error
                .get_or_insert(ERR_DIRECTORY_RESOLVER_CONFLICT);
        } else if matches!(self.assembly, EngineAssembly::CustomFactory(_)) {
            self.config_error
                .get_or_insert(ERR_CUSTOM_FACTORY_DISCOVERY_CONFLICT);
        } else {
            self.config.route = RouteMatcher::Directory(directory.clone());
            self.config.resolver = Some(ResolverSource::Directory(directory));
            self.config.has_endpoint_directory = true;
            if self.config.client_side_load_balancing.is_none() {
                self.config.client_side_load_balancing =
                    Some(ClientSideLoadBalancingConfig::default());
            }
        }
        self
    }

    /// Attach an [`Observer`] (cloned once per shard and across engine rotations) to receive
    /// request, connection, and [`aioduct::EndpointEvent`] notifications from every shard.
    ///
    /// Call `.observer(...)` before `.configure_engine(...)`. Combining `.observer(...)` after
    /// `.configure_engine(...)` or combining it with `.with_engine_factory(...)` in either order
    /// fails [`Self::build`] with [`AioductDpdkError::InvalidConfig`].
    pub fn observer<O2>(self, observer: O2) -> DpdkClientBuilder<R, K, O2>
    where
        O2: Observer + Clone + 'static,
        SendMode: EngineMode<R, HybridTcpConnector<K>, O2>,
    {
        let prior_custom_assembly = matches!(
            self.assembly,
            EngineAssembly::CustomFactory(_)
                | EngineAssembly::Managed {
                    customizer: Some(_),
                    ..
                }
        );
        let config_error = self.config_error.or(prior_custom_assembly.then_some(
            "call DpdkClientBuilder::observer before configure_engine (and do not combine it with with_engine_factory)",
        ));
        DpdkClientBuilder {
            config: self.config,
            assembly: EngineAssembly::Managed {
                make_observer: Box::new(move || observer.clone()),
                has_custom_observer: true,
                customizer: None,
            },
            config_error,
        }
    }

    /// Customize every per-shard [`HttpEngineBuilder`] (TLS roots/identities, HTTP/2, HTTP/3,
    /// timeouts, retries, etc.).
    ///
    /// Builder-level [`Self::resolver`], [`Self::client_side_load_balancing`],
    /// [`Self::endpoint_directory`], and [`Self::enable_http3`] settings are applied
    /// automatically before invoking `customizer`, regardless of setter call order. If using a
    /// custom observer via [`Self::observer`], call `.observer(...)` before `.configure_engine(...)`.
    ///
    /// Note that the closure is also invoked when ECMP re-hashing or
    /// [`DpdkClient::rotate_all_shards`] rotates a shard onto a fresh [`HttpEngine`], so any
    /// shared resources captured by the closure remain shared seamlessly across rotations.
    pub fn configure_engine<F>(mut self, customizer: F) -> Self
    where
        F: Fn(
                HttpEngineBuilder<R, HybridTcpConnector<K>, O, SendMode>,
            ) -> HttpEngineBuilder<R, HybridTcpConnector<K>, O, SendMode>
            + Send
            + Sync
            + 'static,
    {
        match &mut self.assembly {
            EngineAssembly::Managed {
                customizer: slot, ..
            } => {
                *slot = Some(Box::new(customizer));
            }
            EngineAssembly::CustomFactory(_) => {
                self.config_error.get_or_insert(
                    "cannot combine DpdkClientBuilder::configure_engine with with_engine_factory",
                );
            }
        }
        self
    }

    /// Attach a per-shard [`HybridH3SocketFactory`] to each shard's [`HttpEngineBuilder`] so
    /// HTTP/3 sockets route matching DPDK destinations over DPDK UDP with OS kernel UDP fallback
    /// bound natively for runtime `R`.
    ///
    /// This wires the underlying hybrid UDP socket factory; callers using HTTP/3 should also
    /// enable TLS/HTTP/3 on the [`HttpEngineBuilder`] inside [`Self::configure_engine`] (or
    /// [`Self::with_engine_factory`]).
    pub fn enable_http3(mut self, enable: bool) -> Self {
        self.config.enable_http3 = enable;
        self
    }

    /// Optional local IPv4 bind address for the kernel fallback UDP socket used by HTTP/3.
    pub fn kernel_h3_local_v4(mut self, ip: Ipv4Addr) -> Self {
        self.config.kernel_h3_local_v4 = Some(ip);
        self
    }

    /// Configure slow-path detection and graceful ECMP re-hashing behavior.
    pub fn ecmp_rehash(mut self, config: EcmpRehashConfig) -> Self {
        self.config.ecmp_rehash = config;
        self
    }

    /// Supply a custom per-shard [`HttpEngine`] factory (escape hatch for custom build-time
    /// validation or non-`Clone` observers).
    ///
    /// Cannot be combined with builder-level [`Self::resolver`],
    /// [`Self::client_side_load_balancing`], [`Self::endpoint_directory`], [`Self::observer`],
    /// or [`Self::configure_engine`]; use [`Self::observer`] + [`Self::configure_engine`] instead
    /// when combining custom observers with builder-level discovery settings.
    pub fn with_engine_factory<O2, F>(self, factory: F) -> DpdkClientBuilder<R, K, O2>
    where
        O2: Observer + 'static,
        SendMode: EngineMode<R, HybridTcpConnector<K>, O2>,
        F: Fn(
                HybridTcpConnector<K>,
                Option<Arc<HybridH3SocketFactory>>,
            )
                -> Result<HttpEngine<R, HybridTcpConnector<K>, O2, SendMode>, AioductError>
            + Send
            + Sync
            + 'static,
    {
        let prior_managed_conflict = match &self.assembly {
            EngineAssembly::Managed {
                has_custom_observer: true,
                ..
            } => Some("cannot combine DpdkClientBuilder::with_engine_factory with observer"),
            EngineAssembly::Managed {
                customizer: Some(_),
                ..
            } => {
                Some("cannot combine DpdkClientBuilder::with_engine_factory with configure_engine")
            }
            _ if self.config.resolver.is_some()
                || self.config.client_side_load_balancing.is_some()
                || self.config.has_endpoint_directory =>
            {
                Some(ERR_CUSTOM_FACTORY_DISCOVERY_CONFLICT)
            }
            _ => None,
        };
        let config_error = self.config_error.or(prior_managed_conflict);
        DpdkClientBuilder {
            config: self.config,
            assembly: EngineAssembly::CustomFactory(Box::new(factory)),
            config_error,
        }
    }

    /// Build the [`DpdkClient`], instantiating one [`HttpEngine`] per worker shard.
    pub fn build(self) -> Result<DpdkClient<R, K, O>, AioductDpdkError> {
        if let Some(msg) = self.config_error {
            return Err(AioductDpdkError::InvalidConfig(msg.to_owned()));
        }
        let cfg = self.config;
        if cfg.handles.is_empty() {
            return Err(AioductDpdkError::InvalidConfig(
                "DpdkClient requires at least one DPDK worker".to_owned(),
            ));
        }

        cfg.ecmp_rehash.validate()?;
        let resolver = cfg.resolver;
        let client_side_load_balancing = cfg.client_side_load_balancing;
        let engine_factory: EngineFactoryFn<R, K, O> = match self.assembly {
            EngineAssembly::Managed {
                make_observer,
                customizer,
                ..
            } => Box::new(move |connector, h3_factory| {
                let mut builder =
                    HttpEngine::<R, _, NoopObserver, SendMode>::builder_with_connector(connector)
                        .observer(make_observer());
                if let Some(factory) = h3_factory {
                    builder = builder.h3_udp_socket_factory(factory);
                }
                match &resolver {
                    Some(ResolverSource::Directory(dir)) => {
                        builder = builder.resolver(dir.clone());
                    }
                    Some(ResolverSource::Custom(custom)) => {
                        builder = builder.resolver(SharedResolver(Arc::clone(custom)));
                    }
                    None => {}
                }
                if let Some(cslb) = &client_side_load_balancing {
                    builder = builder.client_side_load_balancing(cslb.clone());
                }
                if let Some(customizer) = &customizer {
                    builder = customizer(builder);
                }
                builder.build()
            }),
            EngineAssembly::CustomFactory(factory) => factory,
        };

        let route = cfg.route;
        let ecmp_rehash = cfg.ecmp_rehash;
        let mut shards = Vec::with_capacity(cfg.handles.len());
        for (index, worker) in cfg.handles.into_iter().enumerate() {
            let connector = HybridTcpConnector::with_route_matcher(
                worker.clone(),
                cfg.kernel.clone(),
                route.clone(),
            );
            let h3_factory = if cfg.enable_http3 {
                let mut factory = HybridH3SocketFactory::with_route_matcher_for_runtime::<R>(
                    worker.clone(),
                    route.clone(),
                );
                if let Some(ip) = cfg.kernel_h3_local_v4 {
                    factory = factory.with_kernel_local_v4(ip);
                }
                Some(Arc::new(factory))
            } else {
                None
            };
            let engine = (engine_factory)(connector.clone(), h3_factory.clone())?;
            let init_stats = worker.tcp_worker_stats();
            shards.push(DpdkShard {
                index,
                worker,
                connector,
                h3_factory,
                engine: RwLock::new(Some(Arc::new(engine))),
                rehash_lock: Mutex::new(()),
                in_flight: Arc::new(AtomicUsize::new(0)),
                degraded: AtomicBool::new(false),
                rehash_count: AtomicU64::new(0),
                health: Mutex::new(ShardHealthState {
                    consecutive_degraded: 0,
                    last_rehash_at: None,
                    baseline_retransmits: init_stats.total_retransmits,
                    baseline_tx_bytes: init_stats.total_tx_bytes,
                    baseline_rto_timeouts: init_stats.total_rto_timeouts,
                    last_seen_rto_timeouts: init_stats.total_rto_timeouts,
                    last_rto_increase_at: None,
                }),
            });
        }

        Ok(DpdkClient {
            inner: Arc::new(DpdkClientInner {
                shards,
                rr_cursor: AtomicUsize::new(0),
                ecmp_rehash,
                eval_state: Mutex::new(None),
                engine_factory,
                shut_down: AtomicBool::new(false),
                owned_workers: Mutex::new(cfg.owned_workers),
            }),
        })
    }
}

impl<R, K, O> DpdkClient<R, K, O>
where
    R: 'static,
    K: Clone + 'static,
    O: Observer + 'static,
{
    /// Return the number of worker shards managed by this client.
    #[must_use]
    pub fn shard_count(&self) -> usize {
        self.inner.shards.len()
    }

    /// Borrow a handle to a specific shard `index` (useful for core-pinned worker loops).
    #[must_use]
    pub fn shard(&self, index: usize) -> Option<DpdkShardHandle<R, K, O>> {
        if index < self.inner.shards.len() {
            Some(DpdkShardHandle {
                inner: Arc::clone(&self.inner),
                index,
            })
        } else {
            None
        }
    }

    /// Return handles for all shards in index order.
    #[must_use]
    pub fn shards(&self) -> Vec<DpdkShardHandle<R, K, O>> {
        (0..self.inner.shards.len())
            .map(|index| DpdkShardHandle {
                inner: Arc::clone(&self.inner),
                index,
            })
            .collect()
    }

    /// Return aggregated load, health, and DPDK/kernel transport telemetry across all shards.
    #[must_use]
    pub fn stats(&self) -> DpdkClientStats {
        let mut shards = Vec::with_capacity(self.inner.shards.len());
        let mut total_in_flight = 0usize;
        let mut total_rehashes = 0u64;
        let mut total_dpdk_connects = 0usize;
        let mut total_kernel_connects = 0usize;
        for shard in &self.inner.shards {
            let snap = shard.snapshot();
            total_in_flight = total_in_flight.saturating_add(snap.in_flight);
            total_rehashes = total_rehashes.saturating_add(snap.rehash_count);
            total_dpdk_connects = total_dpdk_connects.saturating_add(snap.dpdk_connects);
            total_kernel_connects = total_kernel_connects.saturating_add(snap.kernel_connects);
            shards.push(snap);
        }
        DpdkClientStats {
            shards,
            total_in_flight,
            total_rehashes,
            total_dpdk_connects,
            total_kernel_connects,
        }
    }

    /// Lease the optimal shard using least-in-flight, health-aware scheduling.
    ///
    /// The returned [`DpdkShardLease`] dereferences to the shard's [`HttpEngine`] (exposing the
    /// full `aioduct` API including `body_stream`, `upgrade`, `chunk_download`, `retry`, and
    /// `force_addr`) and holds an RAII in-flight guard until dropped.
    ///
    /// Returns [`AioductDpdkError::WorkerStopped`] after [`Self::shutdown`] has cleared the
    /// shard engines.
    pub fn checkout(&self) -> Result<DpdkShardLease<R, K, O>, AioductDpdkError> {
        self.checkout_excluding(None)
    }

    /// Create a dynamic multi-shard work-stealing executor over `items`.
    ///
    /// Defaults concurrency to [`Self::shard_count`]. At most `concurrency` items execute
    /// concurrently; each item retains its [`DpdkShardLease`] for the entire lifetime of the
    /// task future so fast shards dynamically steal remaining items from slow or degraded
    /// shards.
    ///
    /// Intended for large-object parallel uploads (`PUT`/`POST` parts, S3 multipart uploads,
    /// cross-pod tensor or checkpoint transfers) and any multi-part workload. Pair with
    /// [`crate::split_bytes_chunks`] to zero-copy slice a large [`Bytes`] payload into chunks.
    pub fn work_stealing<I>(&self, items: I) -> DpdkWorkStealing<R, K, O, I::IntoIter>
    where
        I: IntoIterator,
    {
        DpdkWorkStealing::new(self.clone(), items.into_iter(), self.shard_count())
    }

    pub(crate) fn checkout_excluding(
        &self,
        avoid_shard: Option<usize>,
    ) -> Result<DpdkShardLease<R, K, O>, AioductDpdkError> {
        self.maybe_evaluate_health();
        for _ in 0..self.inner.shards.len() {
            let idx = self.pick_shard_index(avoid_shard);
            match self.lease_shard(idx) {
                Ok(lease) => return Ok(lease),
                Err(AioductDpdkError::WorkerStopped) => {
                    if self.inner.shut_down.load(Ordering::Acquire) {
                        return Err(AioductDpdkError::WorkerStopped);
                    }
                    // The chosen external worker stopped concurrently; retry picking a live peer.
                }
                Err(err) => return Err(err),
            }
        }
        Err(AioductDpdkError::WorkerStopped)
    }

    /// Lease a specific shard `index` directly while still accounting for its in-flight load.
    pub fn checkout_shard(
        &self,
        index: usize,
    ) -> Result<DpdkShardLease<R, K, O>, AioductDpdkError> {
        if index >= self.inner.shards.len() {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "shard index {index} out of range (shards={})",
                self.inner.shards.len()
            )));
        }
        self.lease_shard(index)
    }

    /// Run one health evaluation pass across all shards immediately, performing graceful ECMP
    /// re-hashing on any shard that crosses the configured degradation threshold.
    ///
    /// Returns the number of shards whose [`HttpEngine`] rotated during this pass.
    pub fn evaluate_health(&self) -> usize {
        if !self.inner.ecmp_rehash.enabled || self.inner.shut_down.load(Ordering::Acquire) {
            return 0;
        }
        let mut last_eval = self.inner.eval_state.lock();
        let now = Instant::now();
        *last_eval = Some(now);
        self.evaluate_health_locked(now)
    }

    /// Explicitly rotate shard `shard_index` onto a fresh [`HttpEngine`] (allocating fresh
    /// parity-flipped source ports on subsequent dials while in-flight requests drain cleanly).
    pub fn trigger_rehash(&self, shard_index: usize) -> Result<(), AioductDpdkError> {
        let Some(shard) = self.inner.shards.get(shard_index) else {
            return Err(AioductDpdkError::InvalidConfig(format!(
                "shard index {shard_index} out of range (shards={})",
                self.inner.shards.len()
            )));
        };
        let _ = self.rotate_shard_engine(shard, Instant::now(), CooldownPolicy::Bypass)?;
        Ok(())
    }

    /// Gracefully rotate every live shard onto a fresh [`HttpEngine`], draining existing
    /// pooled connections without aborting in-flight requests.
    ///
    /// Useful after toggling [`DpdkEndpointDirectory::set_dpdk_enabled`] or flipping an
    /// existing backend IP in-place between [`crate::EndpointTransport::Dpdk`] and
    /// [`crate::EndpointTransport::Kernel`] so new requests immediately dial over the updated
    /// transport while in-flight streams on prior connections complete and release their
    /// `rte_flow` rules cleanly.
    ///
    /// # Blocking
    ///
    /// This method acquires per-shard rotation locks synchronously and builds a replacement
    /// [`HttpEngine`] per shard (which blocks on a channel round-trip to each PMD worker when
    /// HTTP/3 binds a fresh DPDK UDP socket). Callers inside an async executor should invoke it
    /// from a blocking pool (for example `tokio::task::spawn_blocking`, which preserves the
    /// active Tokio runtime handle required by `TokioRuntime` HTTP/3 socket wrapping) rather than
    /// directly on an async worker thread. When HTTP/3 is enabled, keep `http3_local_port`
    /// ephemeral (`0`) so replacement engines bind cleanly alongside draining ones.
    ///
    /// Returns the number of live shards rotated.
    ///
    /// # Errors
    ///
    /// - Returns [`AioductDpdkError::WorkerStopped`] if the client has been shut down (including
    ///   if [`Self::shutdown`] races concurrently with rotation) or all underlying workers have
    ///   stopped.
    /// - Attempts to rotate every remaining shard even if an earlier shard returns an
    ///   [`AioductDpdkError::HttpEngine`] build error (so emergency kill-switch cutovers still
    ///   rotate healthy shards), and returns the first error encountered after visiting all
    ///   shards.
    pub fn rotate_all_shards(&self) -> Result<usize, AioductDpdkError> {
        if self.inner.shut_down.load(Ordering::Acquire) {
            return Err(AioductDpdkError::WorkerStopped);
        }
        let now = Instant::now();
        let mut rotated = 0usize;
        let mut first_err: Option<AioductDpdkError> = None;
        for shard in &self.inner.shards {
            if self.inner.shut_down.load(Ordering::Acquire) {
                return Err(AioductDpdkError::WorkerStopped);
            }
            match self.rotate_shard_engine(shard, now, CooldownPolicy::Bypass) {
                Ok(true) => rotated = rotated.saturating_add(1),
                Ok(false) => {}
                Err(AioductDpdkError::WorkerStopped) => {
                    if self.inner.shut_down.load(Ordering::Acquire) {
                        return Err(AioductDpdkError::WorkerStopped);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if self.inner.shut_down.load(Ordering::Acquire) {
            return Err(AioductDpdkError::WorkerStopped);
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        if rotated == 0 {
            Err(AioductDpdkError::WorkerStopped)
        } else {
            Ok(rotated)
        }
    }

    /// Tear down all shard [`HttpEngine`]s first so pooled transports flush teardown while workers
    /// are still running, then stop and join all [`DpdkWorker`] threads owned by this client
    /// (idempotent).
    ///
    /// # Blocking
    ///
    /// This method **blocks the calling thread** while joining owned worker threads. Callers
    /// running inside an async executor (such as Tokio or smol) should invoke `shutdown()` from
    /// a dedicated blocking thread (e.g., `spawn_blocking`) rather than directly on an executor
    /// worker thread.
    ///
    /// Subsequent [`Self::checkout`], [`Self::checkout_shard`], [`Self::trigger_rehash`],
    /// [`Self::rotate_all_shards`], and [`Self::request`] calls fail once shutdown begins. Externally managed workers supplied via
    /// [`DpdkClientBuilder::from_handles`] are not stopped, though their client-owned shard
    /// engines are released.
    pub fn shutdown(&self) {
        self.inner.shut_down.store(true, Ordering::Release);
        let mut dropped_engines = Vec::with_capacity(self.inner.shards.len());
        for shard in &self.inner.shards {
            let _rehash_guard = shard.rehash_lock.lock();
            shard.degraded.store(true, Ordering::Relaxed);
            if let Some(engine) = shard.engine.write().take() {
                dropped_engines.push(engine);
            }
        }
        // Drop all shard engines before joining owned workers so pooled `DpdkTcpTransport`s
        // submit `TransportLifetime` teardown while workers are still polling.
        drop(dropped_engines);

        let workers = mem::take(&mut *self.inner.owned_workers.lock());
        for worker in workers {
            worker.shutdown();
        }
    }

    fn maybe_evaluate_health(&self) {
        if !self.inner.ecmp_rehash.enabled || self.inner.shut_down.load(Ordering::Acquire) {
            return;
        }
        // Use `try_lock` so request dispatch never stalls behind an in-progress health check.
        let Some(mut last_eval) = self.inner.eval_state.try_lock() else {
            return;
        };
        let now = Instant::now();
        if last_eval.is_some_and(|prev| {
            now.saturating_duration_since(prev) < self.inner.ecmp_rehash.eval_interval
        }) {
            return;
        }
        *last_eval = Some(now);
        let _ = self.evaluate_health_locked(now);
    }

    fn evaluate_health_locked(&self, now: Instant) -> usize {
        if self.inner.shut_down.load(Ordering::Acquire) {
            return 0;
        }
        let cfg = self.inner.ecmp_rehash;
        let samples: Vec<ShardSample> = self
            .inner
            .shards
            .iter()
            .map(|s| ShardSample {
                stopped: s.is_unavailable(),
                generation: s.rehash_count.load(Ordering::Acquire),
                stats: s.worker.tcp_worker_stats(),
            })
            .collect();

        let mut peer_srtts = Vec::with_capacity(samples.len());
        let mut rehashed = 0usize;
        for (idx, (shard, sample)) in self.inner.shards.iter().zip(samples.iter()).enumerate() {
            if sample.stopped {
                shard.degraded.store(true, Ordering::Relaxed);
                continue;
            }
            let st = sample.stats;
            let peer_median_srtt = peer_lower_median_srtt(&samples, idx, &mut peer_srtts);
            let srtt_status = if peer_median_srtt.is_some_and(|median| {
                let threshold = ((median as f64) * cfg.srtt_degradation_ratio)
                    .clamp(0.0, u64::MAX as f64) as u64;
                st.rtt_sampled_connections > 0
                    && st.avg_srtt_ns >= cfg.min_degraded_srtt_ns
                    && st.avg_srtt_ns > threshold
            }) {
                SrttStatus::Degraded
            } else {
                SrttStatus::Healthy
            };

            let should_rotate = {
                let mut hs = shard.health.lock();
                if self.inner.shut_down.load(Ordering::Acquire) || shard.worker.is_stopped() {
                    shard.degraded.store(true, Ordering::Relaxed);
                    continue;
                }
                if shard.rehash_count.load(Ordering::Acquire) != sample.generation {
                    // A concurrent `trigger_rehash()` rotated this shard after we sampled; skip
                    // applying the stale pre-rotation stats snapshot.
                    continue;
                }
                let outcome = evaluate_shard_window(&mut hs, st, srtt_status, cfg, now);
                shard.degraded.store(outcome.degraded, Ordering::Relaxed);
                outcome.should_rotate
            };

            if should_rotate
                && let Ok(true) = self.rotate_shard_engine(
                    shard,
                    now,
                    CooldownPolicy::Enforce {
                        expected_generation: sample.generation,
                    },
                )
            {
                rehashed = rehashed.saturating_add(1);
            }
        }
        rehashed
    }

    fn rotate_shard_engine(
        &self,
        shard: &DpdkShard<R, K, O>,
        now: Instant,
        cooldown_policy: CooldownPolicy,
    ) -> Result<bool, AioductDpdkError> {
        let _rehash_guard = shard.rehash_lock.lock();
        if self.inner.shut_down.load(Ordering::Acquire) || shard.worker.is_stopped() {
            shard.degraded.store(true, Ordering::Relaxed);
            return Err(AioductDpdkError::WorkerStopped);
        }
        if let CooldownPolicy::Enforce {
            expected_generation,
        } = cooldown_policy
        {
            if shard.rehash_count.load(Ordering::Acquire) != expected_generation {
                return Ok(false);
            }
            let hs = shard.health.lock();
            if hs.last_rehash_at.is_some_and(|prev| {
                now.saturating_duration_since(prev) < self.inner.ecmp_rehash.cooldown
            }) {
                return Ok(false);
            }
        }

        // Build the replacement `HttpEngine` outside `shard.engine` and `shard.health` so the
        // request fast path never blocks on engine construction, and drop the previous engine
        // strictly after releasing the `RwLock` write guard.
        let replacement =
            (self.inner.engine_factory)(shard.connector.clone(), shard.h3_factory.clone())?;
        let old_engine = {
            let mut slot = shard.engine.write();
            if self.inner.shut_down.load(Ordering::Acquire) || shard.worker.is_stopped() {
                shard.degraded.store(true, Ordering::Relaxed);
                return Err(AioductDpdkError::WorkerStopped);
            }
            slot.replace(Arc::new(replacement))
        };
        drop(old_engine);

        shard.rehash_count.fetch_add(1, Ordering::Release);
        let st = shard.worker.tcp_worker_stats();
        let mut hs = shard.health.lock();
        let worker_stopped =
            self.inner.shut_down.load(Ordering::Acquire) || shard.worker.is_stopped();
        shard.degraded.store(worker_stopped, Ordering::Relaxed);
        hs.consecutive_degraded = 0;
        hs.last_rehash_at = Some(now);
        hs.baseline_retransmits = st.total_retransmits;
        hs.baseline_tx_bytes = st.total_tx_bytes;
        hs.baseline_rto_timeouts = st.total_rto_timeouts;
        hs.last_seen_rto_timeouts = st.total_rto_timeouts;
        hs.last_rto_increase_at = None;
        Ok(true)
    }

    fn pick_shard_index(&self, avoid_shard: Option<usize>) -> usize {
        let len = self.inner.shards.len();
        let start = self.inner.rr_cursor.fetch_add(1, Ordering::Relaxed) % len;
        let mut best_idx = start;
        let mut best_key = shard_priority(&self.inner.shards[start], avoid_shard);
        for offset in 1..len {
            let idx = (start + offset) % len;
            let key = shard_priority(&self.inner.shards[idx], avoid_shard);
            if key < best_key {
                best_key = key;
                best_idx = idx;
            }
        }
        best_idx
    }

    fn lease_shard(&self, index: usize) -> Result<DpdkShardLease<R, K, O>, AioductDpdkError> {
        let shard = &self.inner.shards[index];
        if shard.worker.is_stopped() {
            return Err(AioductDpdkError::WorkerStopped);
        }
        let Some(engine) = shard.engine_snapshot() else {
            return Err(AioductDpdkError::WorkerStopped);
        };
        let guard = ShardInFlightGuard::acquire(&shard.in_flight);
        Ok(DpdkShardLease {
            shard_index: index,
            worker: shard.worker.clone(),
            engine,
            _in_flight: guard,
        })
    }
}

/// Compute the lower median SRTT across all active RTT-sampled peers excluding `self_idx`.
///
/// Excluding self and selecting the lower median ensures both 2-shard pairs (`[1ms, 50ms]`) and
/// 50%-degraded LACP bonds (4 healthy, 4 slow) detect degraded shards without healthy peers
/// triggering false positives.
fn peer_lower_median_srtt(
    samples: &[ShardSample],
    self_idx: usize,
    scratch: &mut Vec<u64>,
) -> Option<u64> {
    scratch.clear();
    for (peer_idx, sample) in samples.iter().enumerate() {
        if peer_idx != self_idx
            && !sample.stopped
            && sample.stats.rtt_sampled_connections > 0
            && sample.stats.avg_srtt_ns > 0
        {
            scratch.push(sample.stats.avg_srtt_ns);
        }
    }
    if scratch.is_empty() {
        None
    } else {
        scratch.sort_unstable();
        Some(scratch[(scratch.len() - 1) / 2])
    }
}

/// Evaluate one rolling health window for a shard, advancing healthy TX baselines (so long-lived
/// healthy traffic never dilutes sudden loss bursts) and decaying RTO burst baselines only after
/// either a sustained quiet window (`>= max(cooldown, 10s)`, spanning exponential TCP RTO backoff)
/// or a healthy full-size TX window proving forward progress resumed.
fn evaluate_shard_window(
    hs: &mut ShardHealthState,
    st: TcpWorkerStats,
    srtt_status: SrttStatus,
    cfg: EcmpRehashConfig,
    now: Instant,
) -> ShardEvalOutcome {
    let rto_increased = st.total_rto_timeouts > hs.last_seen_rto_timeouts;
    if rto_increased {
        hs.last_seen_rto_timeouts = st.total_rto_timeouts;
        hs.last_rto_increase_at = Some(now);
    }

    let delta_tx = st.total_tx_bytes.saturating_sub(hs.baseline_tx_bytes);
    let delta_rtx = st.total_retransmits.saturating_sub(hs.baseline_retransmits);

    let mut healthy_tx_window = false;
    let rtx_bad = if delta_tx >= cfg.min_sample_bytes {
        let est_segs = (delta_tx / DEFAULT_ESTIMATED_SEGMENT_BYTES).max(1);
        let ratio_bps = delta_rtx.saturating_mul(RETRANSMIT_RATIO_BPS_SCALE) / est_segs;
        let exceeded = ratio_bps > u64::from(cfg.max_retransmit_ratio_bps);
        if !exceeded {
            // Completed a healthy full-size TX window; roll the baseline forward so future
            // sudden link loss is measured against fresh traffic rather than cumulative history.
            hs.baseline_tx_bytes = st.total_tx_bytes;
            hs.baseline_retransmits = st.total_retransmits;
            healthy_tx_window = true;
        }
        exceeded
    } else {
        false
    };

    if !rto_increased {
        let quiet_window = cfg.cooldown.max(MIN_RTO_QUIET_WINDOW);
        let quiet_elapsed = hs
            .last_rto_increase_at
            .is_some_and(|prev| now.saturating_duration_since(prev) >= quiet_window);
        if quiet_elapsed || healthy_tx_window {
            hs.baseline_rto_timeouts = st.total_rto_timeouts;
            hs.last_rto_increase_at = None;
        }
    }

    let delta_rto = st
        .total_rto_timeouts
        .saturating_sub(hs.baseline_rto_timeouts);
    let rto_bad = delta_rto >= cfg.rto_burst_threshold;
    let srtt_bad = matches!(srtt_status, SrttStatus::Degraded);

    if srtt_bad || rtx_bad || rto_bad {
        hs.consecutive_degraded = hs.consecutive_degraded.saturating_add(1);
        let sustained = hs.consecutive_degraded >= cfg.consecutive_degraded_checks;
        let cooldown_ok = hs
            .last_rehash_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= cfg.cooldown);
        ShardEvalOutcome {
            degraded: sustained,
            should_rotate: sustained && cooldown_ok,
        }
    } else {
        hs.consecutive_degraded = 0;
        ShardEvalOutcome {
            degraded: false,
            should_rotate: false,
        }
    }
}

fn shard_priority<R: 'static, K: 'static, O: Observer>(
    shard: &DpdkShard<R, K, O>,
    avoid_shard: Option<usize>,
) -> ShardPriority {
    ShardPriority {
        stopped: shard.is_unavailable(),
        degraded: shard.degraded.load(Ordering::Relaxed),
        avoided: avoid_shard == Some(shard.index),
        in_flight: shard.in_flight.load(Ordering::Relaxed),
    }
}

/// Cloneable handle referencing a specific shard inside a [`DpdkClient`].
pub struct DpdkShardHandle<R, K, O = NoopObserver>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    inner: Arc<DpdkClientInner<R, K, O>>,
    index: usize,
}

impl<R, K, O> Clone for DpdkShardHandle<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            index: self.index,
        }
    }
}

impl<R, K, O> fmt::Debug for DpdkShardHandle<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkShardHandle")
            .field("index", &self.index)
            .field("local_ip", &self.worker().local_ip())
            .finish()
    }
}

impl<R, K, O> DpdkShardHandle<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    /// Zero-based shard index.
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    /// Borrow this shard's [`WorkerHandle`].
    #[must_use]
    pub fn worker(&self) -> &WorkerHandle {
        &self.inner.shards[self.index].worker
    }

    /// Borrow this shard's [`HybridTcpConnector`].
    #[must_use]
    pub fn connector(&self) -> &HybridTcpConnector<K> {
        &self.inner.shards[self.index].connector
    }

    /// Snapshot the shard's current [`DpdkShardEngine`], or `None` after [`DpdkClient::shutdown`].
    #[must_use]
    pub fn engine(&self) -> Option<Arc<DpdkShardEngine<R, K, O>>> {
        self.inner.shards[self.index].engine_snapshot()
    }

    /// Return current in-flight request count on this shard.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.inner.shards[self.index]
            .in_flight
            .load(Ordering::Relaxed)
    }

    /// Snapshot this shard's current health and transport telemetry.
    #[must_use]
    pub fn stats(&self) -> ShardHealthSnapshot {
        self.inner.shards[self.index].snapshot()
    }
}

/// RAII lease granting direct access to a selected shard's [`HttpEngine`] while keeping that
/// shard's in-flight request counter charged until dropped.
pub struct DpdkShardLease<R, K, O = NoopObserver>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    shard_index: usize,
    worker: WorkerHandle,
    engine: Arc<HttpEngine<R, HybridTcpConnector<K>, O, SendMode>>,
    _in_flight: ShardInFlightGuard,
}

impl<R, K, O> fmt::Debug for DpdkShardLease<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkShardLease")
            .field("shard_index", &self.shard_index)
            .field("local_ip", &self.worker.local_ip())
            .finish()
    }
}

impl<R, K, O> DpdkShardLease<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    /// Return the zero-based index of the leased shard.
    #[must_use]
    pub fn shard_index(&self) -> usize {
        self.shard_index
    }

    /// Borrow the leased shard's [`WorkerHandle`].
    #[must_use]
    pub fn worker(&self) -> &WorkerHandle {
        &self.worker
    }

    /// Borrow the leased shard's [`HttpEngine`].
    #[must_use]
    pub fn engine(&self) -> &HttpEngine<R, HybridTcpConnector<K>, O, SendMode> {
        &self.engine
    }
}

impl<R, K, O> Deref for DpdkShardLease<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    type Target = HttpEngine<R, HybridTcpConnector<K>, O, SendMode>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

/// Owned request builder returned by [`HttpClient::request`] on [`DpdkClient`].
///
/// Tracks the selected shard's in-flight counter via an RAII guard from request construction
/// until `.send().await` resolves with response headers (or fails / is cancelled). Callers
/// streaming large response bodies or long-lived upgrades who want in-flight accounting across
/// the entire body or upgrade lifetime should hold a [`DpdkShardLease`] via
/// [`DpdkClient::checkout`] instead.
#[must_use = "call .send() to send the request"]
pub struct DpdkRequestBuilder<R, K, O = NoopObserver>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    shard_index: usize,
    inner: OwnedRequestBuilder<R, HybridTcpConnector<K>, O, SendMode>,
    in_flight: ShardInFlightGuard,
}

impl<R, K, O> fmt::Debug for DpdkRequestBuilder<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkRequestBuilder")
            .field("shard_index", &self.shard_index)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<R, K, O> DpdkRequestBuilder<R, K, O>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    /// Return the shard index selected for this request.
    #[must_use]
    pub fn shard_index(&self) -> usize {
        self.shard_index
    }

    /// Skip observation for this logical request before `Observer::begin`.
    pub fn disable_observation(mut self) -> Self {
        self.inner = self.inner.disable_observation();
        self
    }

    /// Supply request-scoped context to the configured observer.
    pub fn observation_context(mut self, context: O::Context) -> Self {
        self.inner = self.inner.observation_context(context);
        self
    }
}

impl<R, K, O> DpdkClient<R, K, O>
where
    R: RuntimeCompletion + RuntimePoll + 'static,
    K: ConnectorSend + Clone + 'static,
    O: Observer + 'static,
    SendMode: EngineMode<R, HybridTcpConnector<K>, O>,
{
    /// Start an HTTP request on the optimal shard with automatic least-in-flight selection.
    ///
    /// The selected shard's in-flight counter stays charged until `.send().await` returns response
    /// headers (or drops early). Use [`Self::checkout`] to keep a shard leased while streaming a
    /// response body or driving a WebSocket upgrade.
    pub fn request(
        &self,
        method: Method,
        uri: &str,
    ) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        let lease = self
            .checkout()
            .map_err(|err| AioductError::from(err.into_io_error()))?;
        let DpdkShardLease {
            shard_index,
            engine,
            _in_flight: in_flight,
            worker: _,
        } = lease;
        let inner = <HttpEngine<R, HybridTcpConnector<K>, O, SendMode> as HttpClient>::request(
            engine.as_ref(),
            method,
            uri,
        )?;
        Ok(DpdkRequestBuilder {
            shard_index,
            inner,
            in_flight,
        })
    }

    /// Start a `GET` request on the optimal shard.
    pub fn get(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::GET, uri)
    }

    /// Start a `HEAD` request on the optimal shard.
    pub fn head(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::HEAD, uri)
    }

    /// Start a `POST` request on the optimal shard.
    pub fn post(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::POST, uri)
    }

    /// Start a `PUT` request on the optimal shard.
    pub fn put(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::PUT, uri)
    }

    /// Start a `PATCH` request on the optimal shard.
    pub fn patch(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::PATCH, uri)
    }

    /// Start a `DELETE` request on the optimal shard.
    pub fn delete(&self, uri: &str) -> Result<DpdkRequestBuilder<R, K, O>, AioductError> {
        self.request(Method::DELETE, uri)
    }

    /// Start a multi-shard, dynamic work-stealing RFC 9110 byte-range download across all
    /// healthy shards of this [`DpdkClient`].
    ///
    /// Defaults both chunk count and concurrency to [`Self::shard_count`] so every worker
    /// shard can pull byte ranges in parallel immediately. Each probe, range request, prefix
    /// continuation, and body-read retry leases the least-loaded healthy shard via
    /// [`Self::checkout`] and retains that [`DpdkShardLease`] for the entire response body
    /// transfer, allowing fast shards to steal remaining chunks while slow or degraded shards
    /// remain charged.
    ///
    /// Callers may override sizing, concurrency, probe mode, validator policy, retries,
    /// `max_bytes`, or decompression using the standard [`ChunkDownload`] builder methods.
    pub fn chunk_download(&self, url: &str) -> DpdkChunkDownload<R, K, O> {
        let shards = self.shard_count();
        ChunkDownload::from_provider(self.clone(), url)
            .chunks(shards)
            .concurrency(shards)
    }
}

impl<R, K, O> ChunkEngineProvider<R, HybridTcpConnector<K>, O, SendMode> for DpdkClient<R, K, O>
where
    R: 'static,
    K: Clone + 'static,
    O: Observer + 'static,
{
    type Lease = DpdkShardLease<R, K, O>;

    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        DpdkClient::checkout(self).map_err(|err| AioductError::from(err.into_io_error()))
    }
}

impl<R, K, O> HttpClient for DpdkClient<R, K, O>
where
    R: RuntimeCompletion + RuntimePoll + 'static,
    K: ConnectorSend + Clone + 'static,
    O: Observer + 'static,
    SendMode: EngineMode<R, HybridTcpConnector<K>, O>,
{
    type RequestBuilder = DpdkRequestBuilder<R, K, O>;

    fn request(&self, method: Method, uri: &str) -> Result<Self::RequestBuilder, AioductError> {
        DpdkClient::request(self, method, uri)
    }
}

impl<R, K, O> RequestBuilderExt for DpdkRequestBuilder<R, K, O>
where
    R: RuntimeCompletion + RuntimePoll + 'static,
    K: ConnectorSend + Clone + 'static,
    O: Observer + 'static,
    SendMode: EngineMode<R, HybridTcpConnector<K>, O>,
{
    type Response = Response<ResponseBody<SendMode>>;

    fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.inner = self.inner.header(name, value);
        self
    }

    fn headers(mut self, headers: HeaderMap) -> Self {
        self.inner = self.inner.headers(headers);
        self
    }

    fn bearer_auth(mut self, token: &str) -> Self {
        self.inner = self.inner.bearer_auth(token);
        self
    }

    fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.inner = self.inner.body(body);
        self
    }

    fn timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.timeout(duration);
        self
    }

    fn connect_timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.connect_timeout(duration);
        self
    }

    fn read_timeout(mut self, duration: Duration) -> Self {
        self.inner = self.inner.read_timeout(duration);
        self
    }

    fn no_decompression(mut self) -> Self {
        self.inner = self.inner.no_decompression();
        self
    }

    fn basic_auth(mut self, username: &str, password: Option<&str>) -> Self {
        self.inner = self.inner.basic_auth(username, password);
        self
    }

    fn query(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.query(params);
        self
    }

    fn form(mut self, params: &[(&str, &str)]) -> Self {
        self.inner = self.inner.form(params);
        self
    }

    fn version(mut self, version: Version) -> Self {
        self.inner = self.inner.version(version);
        self
    }

    fn send(self) -> impl Future<Output = Result<Self::Response, AioductError>> {
        let Self {
            inner,
            in_flight,
            shard_index: _,
        } = self;
        async move {
            let _guard = in_flight;
            inner.send().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecmp_rehash_config_validate_rejects_invalid_boundaries() {
        assert!(EcmpRehashConfig::default().validate().is_ok());

        let bad_cases = [
            EcmpRehashConfig::default().with_srtt_threshold(f64::NAN, 1_000),
            EcmpRehashConfig::default().with_srtt_threshold(f64::INFINITY, 1_000),
            EcmpRehashConfig::default().with_srtt_threshold(1.0, 1_000),
            EcmpRehashConfig::default().with_srtt_threshold(101.0, 1_000),
            EcmpRehashConfig::default().with_srtt_threshold(2.0, 0),
            EcmpRehashConfig::default().with_retransmit_threshold(0, 64 * 1024),
            EcmpRehashConfig::default().with_retransmit_threshold(10_001, 64 * 1024),
            EcmpRehashConfig::default().with_retransmit_threshold(300, 1_000),
            EcmpRehashConfig::default().with_rto_burst_threshold(0),
            EcmpRehashConfig::default().with_consecutive_degraded_checks(0),
            EcmpRehashConfig::default().with_eval_interval(Duration::ZERO),
        ];
        for bad in bad_cases {
            assert!(
                matches!(bad.validate(), Err(AioductDpdkError::InvalidConfig(_))),
                "expected InvalidConfig for {bad:?}"
            );
        }
    }

    #[test]
    fn peer_lower_median_srtt_handles_two_shards_and_half_degraded_lacp_bond() {
        let mk = |srtt_ns: u64| ShardSample {
            stopped: false,
            generation: 0,
            stats: TcpWorkerStats {
                active_connections: 1,
                rtt_sampled_connections: 1,
                avg_srtt_ns: srtt_ns,
                ..TcpWorkerStats::default()
            },
        };
        let mut scratch = Vec::new();

        // 2-shard pair: slow shard sees healthy peer (1ms); healthy shard sees slow peer (50ms).
        let pair = [mk(1_000_000), mk(50_000_000)];
        assert_eq!(
            peer_lower_median_srtt(&pair, 1, &mut scratch),
            Some(1_000_000)
        );
        assert_eq!(
            peer_lower_median_srtt(&pair, 0, &mut scratch),
            Some(50_000_000)
        );

        // 8-worker 2-link LACP bond with 1 degraded link (4 fast @ 1ms, 4 slow @ 50ms):
        // every slow shard sees 4 fast + 3 slow peers => lower median is 1ms.
        let bond = [
            mk(1_000_000),
            mk(1_000_000),
            mk(1_000_000),
            mk(1_000_000),
            mk(50_000_000),
            mk(50_000_000),
            mk(50_000_000),
            mk(50_000_000),
        ];
        for slow_idx in 4..8 {
            assert_eq!(
                peer_lower_median_srtt(&bond, slow_idx, &mut scratch),
                Some(1_000_000)
            );
        }
    }

    #[test]
    fn rolling_window_detects_sudden_loss_and_rto_burst_without_dilution_or_latching() {
        let cfg = EcmpRehashConfig::default()
            .with_retransmit_threshold(300, 64 * 1024) // >3% over >=64 KiB
            .with_rto_burst_threshold(2)
            .with_consecutive_degraded_checks(2)
            .with_cooldown(Duration::from_secs(5));
        let mut hs = ShardHealthState::default();
        let t0 = Instant::now();

        // 1. Transfer 10 MiB cleanly across healthy windows: baseline rolls forward cleanly.
        let healthy = TcpWorkerStats {
            total_tx_bytes: 10 * 1024 * 1024,
            total_retransmits: 0,
            ..TcpWorkerStats::default()
        };
        let out = evaluate_shard_window(&mut hs, healthy, SrttStatus::Healthy, cfg, t0);
        assert_eq!(
            out,
            ShardEvalOutcome {
                degraded: false,
                should_rotate: false,
            }
        );
        assert_eq!(hs.baseline_tx_bytes, healthy.total_tx_bytes);

        // 2. Sudden 10% loss burst on the next 128 KiB is NOT diluted by the earlier 10 MiB.
        let sudden_loss = TcpWorkerStats {
            total_tx_bytes: healthy.total_tx_bytes + 128 * 1024,
            total_retransmits: 10,
            ..TcpWorkerStats::default()
        };
        let out1 = evaluate_shard_window(&mut hs, sudden_loss, SrttStatus::Healthy, cfg, t0);
        assert!(
            !out1.should_rotate,
            "first degraded check waits for hysteresis"
        );
        let out2 = evaluate_shard_window(&mut hs, sudden_loss, SrttStatus::Healthy, cfg, t0);
        assert_eq!(
            out2,
            ShardEvalOutcome {
                degraded: true,
                should_rotate: true,
            }
        );

        // Cooldown blocks immediate re-rotation until `cfg.cooldown` has elapsed.
        hs.last_rehash_at = Some(t0);
        hs.consecutive_degraded = 0;
        let _ = evaluate_shard_window(
            &mut hs,
            sudden_loss,
            SrttStatus::Healthy,
            cfg,
            t0 + Duration::from_secs(1),
        );
        let cooling = evaluate_shard_window(
            &mut hs,
            sudden_loss,
            SrttStatus::Healthy,
            cfg,
            t0 + Duration::from_secs(2),
        );
        assert!(cooling.degraded);
        assert!(!cooling.should_rotate, "cooldown must suppress re-rotation");
        let thawed = evaluate_shard_window(
            &mut hs,
            sudden_loss,
            SrttStatus::Healthy,
            cfg,
            t0 + Duration::from_secs(6),
        );
        assert!(thawed.should_rotate);

        // 3. Isolated single RTOs separated by a sustained quiet window (>= 10s) decay cleanly.
        let mut rto_hs = ShardHealthState::default();
        let mut st = TcpWorkerStats {
            total_rto_timeouts: 1,
            ..TcpWorkerStats::default()
        };
        assert!(!evaluate_shard_window(&mut rto_hs, st, SrttStatus::Healthy, cfg, t0).degraded);
        let t_quiet = t0 + Duration::from_secs(11);
        assert!(
            !evaluate_shard_window(&mut rto_hs, st, SrttStatus::Healthy, cfg, t_quiet).degraded
        );
        st.total_rto_timeouts = 2;
        assert!(
            !evaluate_shard_window(
                &mut rto_hs,
                st,
                SrttStatus::Healthy,
                cfg,
                t_quiet + Duration::from_millis(250),
            )
            .degraded,
            "second isolated RTO after quiet window must not trigger burst"
        );

        // 4. Blackholed flow under exponential TCP RTO backoff (200ms -> 400ms > 250ms eval tick)
        //    survives intermediate 250ms ticks with 0 new RTOs and rotates with 0 TX bytes.
        let mut bh_hs = ShardHealthState::default();
        let mut bh_st = TcpWorkerStats {
            total_rto_timeouts: 1,
            ..TcpWorkerStats::default()
        };
        let t_bh = t_quiet + Duration::from_secs(1);
        assert!(!evaluate_shard_window(&mut bh_hs, bh_st, SrttStatus::Healthy, cfg, t_bh).degraded);
        assert!(
            !evaluate_shard_window(
                &mut bh_hs,
                bh_st,
                SrttStatus::Healthy,
                cfg,
                t_bh + Duration::from_millis(250),
            )
            .degraded
        );
        bh_st.total_rto_timeouts = 2;
        let r1 = evaluate_shard_window(
            &mut bh_hs,
            bh_st,
            SrttStatus::Healthy,
            cfg,
            t_bh + Duration::from_millis(500),
        );
        assert!(!r1.should_rotate);
        let r2 = evaluate_shard_window(
            &mut bh_hs,
            bh_st,
            SrttStatus::Healthy,
            cfg,
            t_bh + Duration::from_millis(750),
        );
        assert_eq!(
            r2,
            ShardEvalOutcome {
                degraded: true,
                should_rotate: true,
            }
        );

        // 5. If healthy TX resumes after a brief RTO burst without further RTOs, baseline decays.
        bh_st.total_tx_bytes = 128 * 1024;
        let recovered = evaluate_shard_window(
            &mut bh_hs,
            bh_st,
            SrttStatus::Healthy,
            cfg,
            t_bh + Duration::from_secs(1),
        );
        assert_eq!(
            recovered,
            ShardEvalOutcome {
                degraded: false,
                should_rotate: false,
            }
        );
    }
}
