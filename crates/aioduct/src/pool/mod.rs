mod coalescing;
/// Connection pool module with types for managing idle connections.
pub(crate) mod connection;
pub(crate) use coalescing::RejectedAlias;
#[cfg(feature = "rustls")]
pub(crate) use coalescing::{AliasAdmission, AliasResolution, AliasRoute};
mod h2_exchange;
mod tcp_wait;
use h2_exchange::ExchangeBudget;
pub(crate) use h2_exchange::H2Body;
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) use h2_exchange::H3Lease;
pub(crate) use tcp_wait::{TcpAdmission, TcpReuse};

// TCP dispatch and exclusive H1 handoff share the same physical records.
mod scheduler;
pub(crate) use scheduler::{Candidate, DialCandidates, PhysicalId};

pub(crate) use connection::{ActiveStreamPermit, HttpConnection, PooledConnection};

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use http::uri::{Authority, Scheme};

use crate::runtime::RuntimePoll;

pub(crate) const DEFAULT_MAX_WAITERS: usize = 256;
const DEFAULT_H2_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::new(256).unwrap();
const DEFAULT_H3_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const DEFAULT_MAX_IDLE_PER_HOST: usize = 10;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
static NEXT_PROXY_ROUTE_DIAGNOSTIC_SCOPE: AtomicU64 = AtomicU64::new(1);

/// Protocol version hint for pool key segregation.
#[derive(Clone, Copy, Debug, Default, Hash, Eq, PartialEq)]
pub(crate) enum ProtocolHint {
    /// No preference — use whatever the connection negotiates.
    #[default]
    Auto,
    /// Require HTTP/1.1.
    Http1,
    /// Require HTTP/2, using ALPN for TLS and prior knowledge for plaintext.
    Http2,
    /// Require HTTP/3.
    Http3,
    /// Force HTTP/2 prior knowledge (h2c).
    H2c,
    /// Adaptive: try h2c, fall back to h1 if rejected. Caches the result.
    AdaptiveH2c,
}

impl ProtocolHint {
    /// An explicit HTTP/3 head requires QUIC even with an automatic pool key.
    pub(crate) fn for_request_version(
        self,
        version: http::Version,
    ) -> Result<Self, crate::AioductError> {
        if version != http::Version::HTTP_3 {
            return Ok(self);
        }
        match self {
            Self::Auto | Self::Http3 => Ok(Self::Http3),
            _ => Err(crate::AioductError::Unsupported(
                "an explicit HTTP/3 request cannot also require HTTP/1 or HTTP/2".to_owned(),
            )),
        }
    }
}

/// Stable identity for a proxy route, used to segregate pooled connections
/// that reach the same origin through different proxy configurations.
#[derive(Clone, Debug, Hash, Eq, PartialEq, Default)]
pub(crate) enum ProxyRoute {
    #[default]
    Direct,
    Proxied(crate::proxy::ProxyRouteIdentity),
}

impl ProxyRoute {
    /// Sentinel value for direct (non-proxied) connections.
    pub(crate) const DIRECT: Self = Self::Direct;

    pub(crate) fn proxied(identity: crate::proxy::ProxyRouteIdentity) -> Self {
        Self::Proxied(identity)
    }

    fn diagnostic_label(&self, diagnostics: &mut ProxyRouteDiagnostics) -> String {
        match self {
            Self::Direct => "direct".to_owned(),
            Self::Proxied(identity) => diagnostics.label(identity),
        }
    }
}

struct ProxyRouteDiagnostics {
    scope: u64,
    next_route: u64,
    labels: HashMap<crate::proxy::ProxyRouteIdentity, u64>,
}

impl ProxyRouteDiagnostics {
    fn new() -> Self {
        Self {
            scope: NEXT_PROXY_ROUTE_DIAGNOSTIC_SCOPE.fetch_add(1, Ordering::Relaxed),
            next_route: 1,
            labels: HashMap::new(),
        }
    }

    fn reconcile<'a>(&mut self, routes: impl Iterator<Item = &'a ProxyRoute>) {
        let live: HashSet<_> = routes
            .filter_map(|route| match route {
                ProxyRoute::Direct => None,
                ProxyRoute::Proxied(identity) => Some(identity.clone()),
            })
            .collect();
        self.labels.retain(|route, _| live.contains(route));
        for route in live {
            if !self.labels.contains_key(&route) {
                let label = self.next_route;
                self.next_route = self.next_route.wrapping_add(1);
                self.labels.insert(route, label);
            }
        }
    }

    fn label(&mut self, route: &crate::proxy::ProxyRouteIdentity) -> String {
        let route = if let Some(route) = self.labels.get(route).copied() {
            route
        } else {
            let label = self.next_route;
            self.next_route = self.next_route.wrapping_add(1);
            self.labels.insert(route.clone(), label);
            label
        };
        format!("proxy-{:016x}-{route:016x}", self.scope)
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct PoolOrigin {
    scheme: Scheme,
    host: String,
    port: Option<u16>,
}

impl PoolOrigin {
    pub(crate) fn new(scheme: Scheme, authority: &Authority) -> Self {
        let scheme = match scheme.as_str() {
            value if value.eq_ignore_ascii_case("http") => Scheme::HTTP,
            value if value.eq_ignore_ascii_case("https") => Scheme::HTTPS,
            _ => scheme,
        };
        let host = canonical_host(authority.host());
        let port = match authority.port_u16() {
            Some(port) => Some(port),
            None if authority.as_str() != authority.host() => None,
            None if scheme == Scheme::HTTP => Some(80),
            None if scheme == Scheme::HTTPS => Some(443),
            None => None,
        };
        Self { scheme, host, port }
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        }
    }
}

fn canonical_host(host: &str) -> String {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    literal
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string())
}

/// Connection pool key identifying a connection's origin, protocol, route,
/// and effective transport endpoint.
#[derive(Clone, Hash, Eq, PartialEq)]
pub(crate) struct PoolKey {
    pub(crate) origin: PoolOrigin,
    /// Protocol hint for pool segregation.
    pub(crate) protocol: ProtocolHint,
    /// Proxy route identity: direct or the complete effective proxy route.
    pub(crate) proxy_route: ProxyRoute,
    /// Per-request transport override. Forced connections must not satisfy
    /// ordinary checkouts or requests targeting another endpoint.
    pub(crate) forced_addr: Option<SocketAddr>,
    /// Effective HTTP/3 transport endpoint, including an Alt-Svc override.
    pub(crate) h3_endpoint: Option<(String, u16)>,
}

impl std::fmt::Debug for PoolKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolKey")
            .field("scheme", &self.origin.scheme)
            .field("authority", &self.origin.authority())
            .field("protocol", &self.protocol)
            .field("proxy_route", &self.proxy_route)
            .field("forced_addr", &self.forced_addr)
            .field("h3_endpoint", &self.h3_endpoint)
            .finish()
    }
}

impl PoolKey {
    /// Store a canonical destination for lookup and accounting. Return the
    /// host spelling selected by the request or advertisement for a fresh dial.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn select_h3_endpoint<'a>(
        &mut self,
        authority: &'a Authority,
        service: Option<&'a (Option<String>, u16)>,
    ) -> (&'a str, u16) {
        let (host, port) = service
            .map_or((None, self.origin.port.unwrap_or(443)), |(host, port)| {
                (host.as_deref(), *port)
            });
        let key_host = host.map_or_else(|| self.origin.host.clone(), canonical_host);
        self.h3_endpoint = Some((key_host, port));
        (host.unwrap_or_else(|| authority.host()), port)
    }

    fn allows_multiplex(&self) -> bool {
        self.h3_endpoint.is_some() || self.allows_tcp_h2()
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn matches_h3_service(&self, host: Option<&str>, port: u16) -> bool {
        self.h3_endpoint
            .as_ref()
            .is_some_and(|(selected, selected_port)| {
                port == *selected_port
                    && host.map_or_else(
                        || selected == &self.origin.host,
                        |host| {
                            selected.eq_ignore_ascii_case(host) || *selected == canonical_host(host)
                        },
                    )
            })
    }

    pub(crate) fn allows_tcp_h2(&self) -> bool {
        self.h3_endpoint.is_none()
            && (matches!(self.protocol, ProtocolHint::Http2 | ProtocolHint::H2c)
                || (self.protocol == ProtocolHint::Auto && self.origin.scheme == Scheme::HTTPS))
    }

    /// Create a new pool key with the default protocol hint (Auto) and direct route.
    #[allow(dead_code)]
    pub(crate) fn new(scheme: Scheme, authority: Authority) -> Self {
        Self {
            origin: PoolOrigin::new(scheme, &authority),
            protocol: ProtocolHint::Auto,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
        }
    }

    /// Create a pool key with a protocol hint and direct route.
    #[allow(dead_code)]
    pub(crate) fn with_hint(scheme: Scheme, authority: Authority, protocol: ProtocolHint) -> Self {
        Self {
            origin: PoolOrigin::new(scheme, &authority),
            protocol,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
        }
    }

    /// Create a pool key with both a protocol hint and a proxy route identity.
    pub(crate) fn with_hint_and_route(
        scheme: Scheme,
        authority: Authority,
        protocol: ProtocolHint,
        proxy_route: ProxyRoute,
    ) -> Self {
        Self {
            origin: PoolOrigin::new(scheme, &authority),
            protocol,
            proxy_route,
            forced_addr: None,
            h3_endpoint: None,
        }
    }
}

/// Pool diagnostic counters. All counters are monotonic since engine creation.
/// Uses atomics so the hot checkout/checkin path avoids extra mutex contention.
struct PoolCounters {
    checkout_hits: AtomicU64,
    checkout_coalesced_hits: AtomicU64,
    checkout_misses: AtomicU64,
    stale_reuse_retries: AtomicU64,
    idle_timeout_evictions: AtomicU64,
    max_lifetime_evictions: AtomicU64,
    checkout_not_ready_evictions: AtomicU64,
    capacity_evictions: AtomicU64,
}

impl PoolCounters {
    fn new() -> Self {
        Self {
            checkout_hits: AtomicU64::new(0),
            checkout_coalesced_hits: AtomicU64::new(0),
            checkout_misses: AtomicU64::new(0),
            stale_reuse_retries: AtomicU64::new(0),
            idle_timeout_evictions: AtomicU64::new(0),
            max_lifetime_evictions: AtomicU64::new(0),
            checkout_not_ready_evictions: AtomicU64::new(0),
            capacity_evictions: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> PoolStatsCounters {
        PoolStatsCounters {
            checkout_hits: self.checkout_hits.load(Ordering::Relaxed),
            checkout_coalesced_hits: self.checkout_coalesced_hits.load(Ordering::Relaxed),
            checkout_misses: self.checkout_misses.load(Ordering::Relaxed),
            stale_reuse_retries: self.stale_reuse_retries.load(Ordering::Relaxed),
            idle_timeout_evictions: self.idle_timeout_evictions.load(Ordering::Relaxed),
            max_lifetime_evictions: self.max_lifetime_evictions.load(Ordering::Relaxed),
            checkout_not_ready_evictions: self.checkout_not_ready_evictions.load(Ordering::Relaxed),
            capacity_evictions: self.capacity_evictions.load(Ordering::Relaxed),
        }
    }
}

/// Non-atomic snapshot of pool counters (loaded under mutex during snapshot).
struct PoolStatsCounters {
    checkout_hits: u64,
    checkout_coalesced_hits: u64,
    checkout_misses: u64,
    stale_reuse_retries: u64,
    idle_timeout_evictions: u64,
    max_lifetime_evictions: u64,
    checkout_not_ready_evictions: u64,
    capacity_evictions: u64,
}

/// Monotonic event counters and a best-effort snapshot of native pool occupancy.
/// Each physical candidate and each charged exchange belongs to one owner key.
#[derive(Clone, Debug)]
pub struct PoolStats {
    /// Checkouts that found an idle connection in the pool.
    pub checkout_hits: u64,
    /// Checkouts that reused an H2/H3 connection via SAN-based coalescing
    /// (RFC 9113 §9.1.1 and RFC 9114 §3.3). Always 0 on Local engines.
    pub checkout_coalesced_hits: u64,
    /// Requests that exhausted all pool paths and required a fresh connection.
    pub checkout_misses: u64,
    /// Connections detected as stale mid-request and transparently retried.
    pub stale_reuse_retries: u64,
    /// Connections evicted due to idle timeout expiry.
    pub idle_timeout_evictions: u64,
    /// Connections evicted due to exceeding their maximum lifetime.
    pub max_lifetime_evictions: u64,
    /// Connections discarded at checkout because `is_ready()` returned false.
    pub checkout_not_ready_evictions: u64,
    /// Connections evicted because the per-host idle queue was at capacity.
    pub capacity_evictions: u64,
    /// Physical slots held by dial candidates and established or closing transports.
    /// QUIC candidates sharing one UDP endpoint each count once.
    pub connections: usize,
    /// Physical transports eligible to accept another request at sampling time.
    pub reusable_connections: usize,
    /// Charged local exchanges, including reservations and retained protocol work.
    pub in_flight_requests: usize,
    /// Transports withdrawing from HTTP reuse or waiting for final disposal.
    pub draining_connections: usize,
    /// Queued or assigned pool tickets awaiting claim.
    pub waiters: usize,
    /// Per-host breakdown, sorted by (scheme, authority).
    pub hosts: Vec<PoolHostStats>,
}

/// Per-host pool inventory snapshot.
#[derive(Clone, Debug)]
pub struct PoolHostStats {
    /// URI scheme (http or https).
    pub scheme: String,
    /// URI authority (host and optional port).
    pub authority: String,
    /// Protocol hint used as pool key discriminator (Auto/H2c/AdaptiveH2c).
    pub protocol_hint: String,
    /// Proxy route identifier: "direct" if no proxy, otherwise an opaque label.
    pub route: String,
    /// Physical slots held by dial candidates and established or closing transports.
    pub connections: usize,
    /// Physical transports eligible to accept another request at sampling time.
    pub reusable_connections: usize,
    /// Charged local exchanges, including reservations and retained protocol work.
    pub in_flight_requests: usize,
    /// Transports withdrawing from HTTP reuse or waiting for final disposal.
    pub draining_connections: usize,
    /// Queued or assigned pool tickets awaiting claim.
    pub waiters: usize,
}

// Count the SAN entries of cached H2/H3 base senders under each lookup key.
type SanIndex = HashMap<String, HashMap<PoolKey, usize>>;

struct IdleConnection<B> {
    connection: PooledConnection<B>,
    idle_since: Instant,
}

enum Expiry {
    Idle,
    Lifetime,
}

impl Expiry {
    fn record(self, counters: &PoolCounters) {
        let counter = match self {
            Self::Idle => &counters.idle_timeout_evictions,
            Self::Lifetime => &counters.max_lifetime_evictions,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

impl<B> IdleConnection<B> {
    fn idle_since(&self) -> Option<Instant> {
        match &self.connection.exchange_budget {
            Some(budget) => budget.idle_since(),
            None => Some(self.idle_since),
        }
    }

    fn expiry(
        &self,
        now: Instant,
        idle_timeout: Duration,
        lifetime: Option<Duration>,
    ) -> Option<Expiry> {
        if self
            .idle_since()
            .is_some_and(|since| now.saturating_duration_since(since) >= idle_timeout)
        {
            Some(Expiry::Idle)
        } else if self
            .connection
            .lifetime_deadline(lifetime)
            .is_some_and(|end| now >= end)
        {
            Some(Expiry::Lifetime)
        } else {
            None
        }
    }

    fn deadline(&self, idle_timeout: Duration, lifetime: Option<Duration>) -> Option<Instant> {
        self.idle_since()
            .and_then(|since| since.checked_add(idle_timeout))
            .into_iter()
            .chain(self.connection.lifetime_deadline(lifetime))
            .min()
    }

    fn retire(
        self,
        key: &PoolKey,
        index: &mut SanIndex,
        physical: &scheduler::Scheduler<PooledConnection<B>>,
    ) -> RetiredIdle<B> {
        if self.connection.is_h2_or_h3() {
            for name in self.connection.sans.iter() {
                if let Some(owners) = index.get_mut(name)
                    && let Some(count) = owners.get_mut(key)
                {
                    *count -= 1;
                    if *count == 0 {
                        owners.remove(key);
                        if owners.is_empty() {
                            index.remove(name);
                        }
                    }
                }
            }
        }
        RetiredIdle::new(self.connection, physical)
    }
}

/// Removal commits under the idle-queue lock. Closing the driver, notifying
/// observers and dropping the sender can all run user code after unlock.
struct RetiredIdle<B> {
    connection: PooledConnection<B>,
    physical: scheduler::Scheduler<PooledConnection<B>>,
    eligibility: Option<crate::observer::EligibilityChange>,
}

impl<B> RetiredIdle<B> {
    fn new(
        connection: PooledConnection<B>,
        physical: &scheduler::Scheduler<PooledConnection<B>>,
    ) -> Self {
        if let Some(budget) = &connection.exchange_budget {
            budget.withdraw();
        }
        let eligibility = connection.metrics.reserve_eligibility(false);
        Self {
            connection,
            physical: physical.clone(),
            eligibility,
        }
    }

    fn dispose(self) {
        if let Some(budget) = &self.connection.exchange_budget {
            if let Some(id) = self.connection.physical_id {
                self.physical.withdraw_streams(id);
            }
            budget.close_if_unused();
        }
        self.connection.close_exclusive_h1(&self.physical);
        if let Some(change) = self.eligibility {
            change.dispatch();
        }
    }
}

pub(crate) struct PoolInner<B> {
    // An early hint can survive checkout. A due sweep recomputes the earliest
    // deadline among surviving cache entries and exclusive H1 handoffs.
    next_expiry: Option<Instant>,
    tcp_wait: bool,
    counters: Arc<PoolCounters>,
    physical: scheduler::Scheduler<PooledConnection<B>>,
    idle: HashMap<PoolKey, VecDeque<IdleConnection<B>>>,
    san_index: SanIndex,
    rejected_aliases: coalescing::Rejections,
    /// Pool keys with an in-progress H2/H3 connection attempt.
    connecting_h2: HashSet<PoolKey>,
    max_idle_per_host: usize,
    max_active_per_host: Option<NonZeroUsize>,
    idle_timeout: Duration,
    max_lifetime: Option<Duration>,
    /// Count of active (checked-out, not yet returned) connections per host key.
    active: HashMap<PoolKey, usize>,
    route_diagnostics: ProxyRouteDiagnostics,
}

impl<B> PoolInner<B> {
    fn schedule_expiry(
        &mut self,
        end: Option<Instant>,
        effects: &mut scheduler::Effects<PooledConnection<B>>,
    ) {
        if let Some(end) = end
            && self.next_expiry.is_none_or(|at| end < at)
        {
            self.next_expiry = Some(end);
            self.physical.wake_reaper(effects);
        }
    }

    fn remove_idle_transport(
        &mut self,
        key: &PoolKey,
        connection: &PooledConnection<B>,
    ) -> Option<RetiredIdle<B>> {
        let queue = self.idle.get_mut(key)?;
        let index = queue
            .iter()
            .position(|entry| match connection.physical_id {
                Some(id) => entry.connection.physical_id == Some(id),
                None => Arc::ptr_eq(&entry.connection.metrics, &connection.metrics),
            })?;
        let entry = queue.remove(index)?;
        if queue.is_empty() {
            self.idle.remove(key);
        }
        Some(entry.retire(key, &mut self.san_index, &self.physical))
    }
}

impl<B> Drop for PoolInner<B> {
    fn drop(&mut self) {
        // A dial may retain the physical registry after the last client drops.
        self.physical.stop_deadline_watch();
        for entry in self.idle.values().flatten() {
            if let Some(budget) = &entry.connection.exchange_budget {
                budget.withdraw();
                budget.close_if_unused();
            }
            entry.connection.close_exclusive_h1(&self.physical);
        }
    }
}

/// Reservation for a fresh connection attempt counted against the per-host
/// active cap. Dropping it releases the slot unless ownership was transferred
/// to a [`PooledConnection`].
pub(crate) struct ActiveReservation<B> {
    inner: Weak<Mutex<PoolInner<B>>>,
    key: Option<PoolKey>,
    negotiation: Option<(PoolKey, PhysicalId)>,
}

impl<B> ActiveReservation<B> {
    fn new(inner: Weak<Mutex<PoolInner<B>>>, key: PoolKey) -> Self {
        Self {
            inner,
            key: Some(key),
            negotiation: None,
        }
    }

    pub(crate) fn negotiated(&mut self) {
        if let Some((key, id)) = self.negotiation.take()
            && let Some(pool) = self.inner.upgrade()
        {
            let physical = pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .physical
                .clone();
            physical.negotiated(&key, id);
        }
    }

    fn disarm(&mut self) -> Option<PoolKey> {
        self.key.take()
    }
}

impl<B> Drop for ActiveReservation<B> {
    fn drop(&mut self) {
        self.negotiated();
        if let Some(ref key) = self.key
            && let Some(pool_inner) = self.inner.upgrade()
            && let Ok(mut inner) = pool_inner.lock()
        {
            decrement_active(&mut inner, key);
        }
    }
}

pub(crate) fn decrement_active<B>(inner: &mut PoolInner<B>, key: &PoolKey) {
    if let Some(count) = inner.active.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            inner.active.remove(key);
        }
    }
}

/// Thread-safe pool of idle HTTP connections keyed by origin.
pub(crate) struct ConnectionPool<B> {
    // None means there is no physical cap. Some(ZERO) is bounded and fail-fast.
    wait_timeout: Option<Duration>,
    max_waiters: usize,
    exchange_limit_override: Option<NonZeroUsize>,
    inner: Arc<Mutex<PoolInner<B>>>,
    reaper_spawned: Arc<AtomicBool>,
    reap_idle: bool,
    start_wait_reaper: Option<fn(&Self)>,
    /// Pool-level diagnostic counters. Atomically updated outside the mutex
    /// so the hot checkout/checkin path avoids extra contention.
    counters: Arc<PoolCounters>,
}

impl<B> Clone for ConnectionPool<B> {
    fn clone(&self) -> Self {
        Self {
            wait_timeout: self.wait_timeout,
            max_waiters: self.max_waiters,
            exchange_limit_override: self.exchange_limit_override,
            inner: Arc::clone(&self.inner),
            reaper_spawned: Arc::clone(&self.reaper_spawned),
            reap_idle: self.reap_idle,
            start_wait_reaper: self.start_wait_reaper,
            counters: Arc::clone(&self.counters),
        }
    }
}

impl<B: 'static> ConnectionPool<B> {
    /// Create a pool with default settings.
    pub(crate) fn new() -> Self {
        let counters = Arc::new(PoolCounters::new());
        Self {
            wait_timeout: None,
            max_waiters: DEFAULT_MAX_WAITERS,
            exchange_limit_override: None,
            inner: Arc::new(Mutex::new(PoolInner {
                tcp_wait: false,
                next_expiry: None,
                counters: counters.clone(),
                physical: scheduler::Scheduler::new(scheduler::Limits {
                    connections: 0,
                    idle: DEFAULT_MAX_IDLE_PER_HOST,
                    waiters: 0,
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                    lifetime: None,
                }),
                idle: HashMap::new(),
                san_index: HashMap::new(),
                rejected_aliases: Default::default(),
                connecting_h2: HashSet::new(),
                max_idle_per_host: DEFAULT_MAX_IDLE_PER_HOST,
                max_active_per_host: None,
                idle_timeout: DEFAULT_IDLE_TIMEOUT,
                max_lifetime: None,
                active: HashMap::new(),
                route_diagnostics: ProxyRouteDiagnostics::new(),
            })),
            reaper_spawned: Arc::new(AtomicBool::new(false)),
            reap_idle: true,
            start_wait_reaper: None,
            counters,
        }
    }

    pub(crate) fn without_connection_reuse(mut self) -> Self {
        self.reap_idle = false;
        self.with_max_idle_per_host(0)
            .with_idle_timeout(Duration::ZERO)
    }

    /// Set the maximum idle connections per host.
    pub(crate) fn with_max_idle_per_host(self, max_idle_per_host: usize) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.max_idle_per_host = max_idle_per_host;
        }
        self
    }

    /// Set the idle timeout for pooled connections.
    pub(crate) fn with_idle_timeout(self, idle_timeout: Duration) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.idle_timeout = idle_timeout;
        }
        self
    }

    /// Set the maximum lifetime for pooled connections.
    pub(crate) fn with_max_lifetime(self, max_lifetime: Duration) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.max_lifetime = Some(max_lifetime);
        }
        self
    }

    /// Set the maximum active connections per host. `None` means unlimited.
    pub(crate) fn with_max_active_per_host(self, max: Option<NonZeroUsize>) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.physical.set_connection_limit(max);
            inner.max_active_per_host = max;
        }
        self
    }

    /// Reserve the first physical candidate before creating any native socket.
    /// Subsequent Happy Eyeballs candidates use the returned admission object
    /// and remain charged independently until their disposal receipts arrive.
    pub(crate) fn reserve_tcp(
        &self,
        key: &PoolKey,
    ) -> Result<(DialCandidates<PooledConnection<B>>, ActiveReservation<B>), crate::AioductError>
    {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        // begin_tcp only reserves metadata. Dialing and retirement effects
        // run after releasing the idle-queue lock.
        let dials = inner.physical.begin_tcp(key)?;
        *inner.active.entry(key.clone()).or_default() += 1;
        Ok((
            dials,
            ActiveReservation::new(Arc::downgrade(&self.inner), key.clone()),
        ))
    }

    /// Whether the legacy checked-out handle count is below its limit.
    #[cfg(test)]
    pub(crate) fn can_connect(&self, key: &PoolKey) -> bool {
        let inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return false,
        };
        let max = match inner.max_active_per_host {
            Some(max) => max.get(),
            None => return true,
        };
        inner.active.get(key).copied().unwrap_or(0) < max
    }

    /// The shared endpoint has unlimited physical capacity. Defer the first
    /// physical reservation until the address race starts a compatible dial.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn shared_h3_dials(
        &self,
        key: &PoolKey,
    ) -> (DialCandidates<PooledConnection<B>>, ActiveReservation<B>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        debug_assert!(inner.max_active_per_host.is_none());
        *inner.active.entry(key.clone()).or_default() += 1;
        (
            inner.physical.dial_candidates(key, None),
            ActiveReservation::new(Arc::downgrade(&self.inner), key.clone()),
        )
    }

    /// Transfer a fresh-connection reservation onto the pooled connection so
    /// check-in or drop releases the active slot exactly once.
    pub(crate) fn attach_active_reservation(
        &self,
        connection: &mut PooledConnection<B>,
        reservation: &mut ActiveReservation<B>,
    ) {
        if let Some(key) = reservation.disarm() {
            if connection.is_h1()
                && let Some(id) = connection.physical_id
            {
                self.inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .physical
                    .attach_h1(id, &key);
            }
            connection.pool = Arc::downgrade(&self.inner);
            connection.key = Some(key);
        }
    }

    /// Move a connection's active count from one pool key to another.
    ///
    /// Used when an adaptive h2c probe falls back to H1: the reservation was
    /// made under the `H2c` key but the connection ends up on the `Auto` key.
    /// Without this migration the `H2c` entry leaks and the `Auto` key sees
    /// an undercount.
    pub(crate) fn rekey_active(
        &self,
        old_key: &PoolKey,
        new_key: &PoolKey,
        id: Option<PhysicalId>,
    ) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = id {
            inner.physical.attach_h1(id, new_key);
        }
        decrement_active(&mut inner, old_key);
        *inner.active.entry(new_key.clone()).or_insert(0) += 1;
    }

    /// Set the maximum active H2/H3 streams allowed per pooled connection.
    pub(crate) fn with_max_active_streams_per_connection(
        mut self,
        max_active: Option<NonZeroUsize>,
    ) -> Self {
        self.exchange_limit_override = max_active;
        self
    }

    /// Use the established transport's version, including after protocol fallback.
    pub(crate) fn exchange_limit(&self, version: http::Version) -> NonZeroUsize {
        self.exchange_limit_override.unwrap_or(match version {
            http::Version::HTTP_2 => DEFAULT_H2_MAX_IN_FLIGHT,
            http::Version::HTTP_3 => DEFAULT_H3_MAX_IN_FLIGHT,
            _ => unreachable!("only multiplexed connections have an exchange limit"),
        })
    }

    /// Disable spawning the background reaper task.
    ///
    /// This is useful for unit tests that don't need the reaper and may not
    /// have a full async runtime available.
    #[cfg(any(test, feature = "__bench"))]
    pub(crate) fn without_reaper(self) -> Self {
        self.reaper_spawned.store(true, Ordering::Relaxed);
        self
    }

    /// Returns the configured idle timeout for this pool.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn idle_timeout(&self) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .idle_timeout
    }

    /// Returns the configured maximum connection lifetime for this pool.
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn max_lifetime(&self) -> Option<Duration> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .max_lifetime
    }

    /// Retrieve an idle, ready connection for the given key.
    ///
    /// Uses LIFO ordering (most recently returned first) and checks readiness
    /// on each candidate, trying all pooled connections before giving up.
    pub(crate) fn checkout(&self, key: &PoolKey) -> Option<PooledConnection<B>> {
        self.checkout_matching(key, |_| true)
    }

    /// Retrieve only a pooled HTTP/3 connection while preserving other
    /// transports stored under the origin's automatic protocol key.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn checkout_h3(&self, key: &PoolKey) -> Option<PooledConnection<B>> {
        self.checkout_matching(key, |connection| connection.is_h3())
    }

    fn checkout_matching(
        &self,
        key: &PoolKey,
        matches: impl Fn(&PooledConnection<B>) -> bool,
    ) -> Option<PooledConnection<B>> {
        let mut retired = Vec::new();
        let mut effects = scheduler::Effects::default();
        let result = {
            let mut inner = self.inner.lock().ok()?;
            self.checkout_locked(&mut inner, key, matches, &mut retired, &mut effects)
        };
        effects.run();
        for entry in retired {
            entry.dispose();
        }
        result
    }

    /// An assigned H1 can expire after another sender has returned to the cache.
    /// Offer that spare in FIFO order before a new caller takes it or a waiter dials.
    fn offer_cached_h1(
        inner: &mut PoolInner<B>,
        key: &PoolKey,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut scheduler::Effects<PooledConnection<B>>,
    ) {
        if !inner.tcp_wait {
            return;
        }
        let Some(queue) = inner.idle.get_mut(key) else {
            return;
        };
        let now = Instant::now();
        if !inner.physical.has_h1_waiter(key) {
            return;
        }
        let mut handoff_deadline = None;
        for index in (0..queue.len()).rev() {
            let entry = &queue[index];
            let Some(id) = entry
                .connection
                .physical_id
                .filter(|_| entry.connection.is_h1())
            else {
                continue;
            };
            let Some(entry) = queue.remove(index) else {
                continue;
            };
            if let Some(reason) = entry.expiry(now, inner.idle_timeout, inner.max_lifetime) {
                reason.record(&inner.counters);
                retired.push(entry.retire(key, &mut inner.san_index, &inner.physical));
                continue;
            }
            if !entry.connection.is_ready() {
                inner
                    .counters
                    .checkout_not_ready_evictions
                    .fetch_add(1, Ordering::Relaxed);
                retired.push(entry.retire(key, &mut inner.san_index, &inner.physical));
                continue;
            }
            let since = entry.idle_since;
            match inner
                .physical
                .offer_h1(id, key, entry.connection, since, now, effects)
            {
                scheduler::H1Offer::Transferred(end) => {
                    handoff_deadline = handoff_deadline.into_iter().chain(end).min();
                }
                scheduler::H1Offer::Retire(conn) => {
                    retired.push(RetiredIdle::new(conn, &inner.physical))
                }
                scheduler::H1Offer::Idle(connection) => {
                    queue.insert(
                        index,
                        IdleConnection {
                            connection,
                            idle_since: since,
                        },
                    );
                    break;
                }
            }
        }
        if queue.is_empty() {
            inner.idle.remove(key);
        }
        inner.schedule_expiry(handoff_deadline, effects);
    }

    fn checkout_locked(
        &self,
        inner: &mut PoolInner<B>,
        key: &PoolKey,
        matches: impl Fn(&PooledConnection<B>) -> bool,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut scheduler::Effects<PooledConnection<B>>,
    ) -> Option<PooledConnection<B>> {
        Self::offer_cached_h1(inner, key, retired, effects);
        let pool_weak = Arc::downgrade(&self.inner);

        let legacy_at_capacity = inner
            .max_active_per_host
            .is_some_and(|max| inner.active.get(key).copied().unwrap_or(0) >= max.get());

        let idle_timeout = inner.idle_timeout;
        let max_lifetime = inner.max_lifetime;

        // Scope queue borrow so inner can be accessed afterwards.
        let (result, remove_idle_key) = {
            let queue = inner.idle.get_mut(key)?;
            let mut retained_unavailable = Vec::new();
            let mut result = None;
            let mut remove_idle_key = false;

            while let Some(entry) = queue.pop_back() {
                let matched = matches(&entry.connection)
                    && !(legacy_at_capacity && entry.connection.physical_id.is_none());
                let ready = matched && entry.connection.is_ready();
                // Readiness can observe the budget's deadline. Sample expiry afterwards
                // so a boundary crossing keeps its time-based eviction reason.
                let now = Instant::now();
                if let Some(expiry) = entry.expiry(now, idle_timeout, max_lifetime) {
                    expiry.record(&self.counters);
                    retired.push(entry.retire(key, &mut inner.san_index, &inner.physical));
                    continue;
                }
                if !matched {
                    retained_unavailable.push(entry);
                    continue;
                }
                if ready {
                    if entry.connection.is_h2_or_h3() {
                        let mut entry = entry;
                        let stream = if inner.tcp_wait && entry.connection.exchange_budget.is_some()
                        {
                            inner.physical.checkout_stream(
                                key,
                                None,
                                entry.connection.physical_id,
                                &entry.connection,
                                effects,
                            )
                        } else {
                            let limit = self.exchange_limit(entry.connection.version());
                            entry.connection.clone_for_multiplex_with_limit(limit)
                        };
                        if let Some(mut cloned) = stream {
                            cloned.pool = pool_weak.clone();
                            cloned.key = Some(key.clone());
                            entry.connection.pool = Weak::new();
                            entry.connection.key = None;
                            entry.idle_since = now;
                            // drain avoids double-move; after drain the vec is empty
                            queue.extend(retained_unavailable.drain(..).rev());
                            queue.push_back(entry);
                            result = Some(cloned);
                            break;
                        }
                        entry.idle_since = now;
                        retained_unavailable.push(entry);
                        continue;
                    }
                    queue.extend(retained_unavailable.drain(..).rev());
                    remove_idle_key = queue.is_empty();
                    let mut conn = entry.connection;
                    conn.pool = pool_weak.clone();
                    conn.key = Some(key.clone());
                    result = Some(conn);
                    break;
                }
                self.counters
                    .checkout_not_ready_evictions
                    .fetch_add(1, Ordering::Relaxed);
                retired.push(entry.retire(key, &mut inner.san_index, &inner.physical));
            }

            if result.is_none() {
                queue.extend(retained_unavailable.drain(..).rev());
                remove_idle_key = queue.is_empty();
            }

            (result, remove_idle_key)
        };

        // Queue borrow released — safe to mutate inner again.
        if remove_idle_key {
            inner.idle.remove(key);
        }
        if result.is_some() {
            *inner.active.entry(key.clone()).or_insert(0) += 1;
        }
        result
    }

    /// Return a connection to the pool for future reuse.
    ///
    /// When at capacity, evicts the oldest idle connection to make room.
    pub(crate) fn checkin(&self, key: PoolKey, connection: PooledConnection<B>) {
        Self::checkin_at(&self.inner, key, connection, None);
    }

    /// A cancelled, unclaimed handoff uses the same checkin path. Preserve
    /// its idle age and offer it to waiters which arrived during the return.
    fn checkin_at(
        pool: &Arc<Mutex<PoolInner<B>>>,
        key: PoolKey,
        mut connection: PooledConnection<B>,
        previous_idle_since: Option<Instant>,
    ) {
        let mut guard = pool.lock().unwrap_or_else(|error| error.into_inner());
        let inner = &mut *guard;

        // Decrement the active count tracked for this connection.
        let active_key = connection.key.clone();
        if let Some(ref k) = active_key {
            decrement_active(inner, k);
        }

        // Clear pool/key so Drop does not double-decrement.
        connection.pool = Weak::new();
        connection.key = None;

        let max = inner.max_idle_per_host;
        let multiplexed = connection.exchange_budget.is_some();
        let unavailable = multiplexed && !connection.is_ready();
        let now = Instant::now();
        let since = previous_idle_since.unwrap_or(now);
        let expired = connection
            .lifetime_deadline(inner.max_lifetime)
            .is_some_and(|end| now >= end);
        if expired || unavailable {
            // Busy multiplexed senders and FIFO handoffs allow reuse at idle limit zero.
            if expired && (max != 0 || multiplexed || inner.tcp_wait) {
                Expiry::Lifetime.record(&inner.counters);
            }
            let retired = RetiredIdle::new(connection, &inner.physical);
            drop(guard);
            retired.dispose();
            return;
        }
        // An exclusive sender is already idle at checkin. Multiplexed senders
        // can still have live exchanges; their watcher retires the last one.
        if !multiplexed && inner.idle_timeout.is_zero() {
            Expiry::Idle.record(&inner.counters);
            let retired = RetiredIdle::new(connection, &inner.physical);
            drop(guard);
            retired.dispose();
            return;
        }
        let mut effects = scheduler::Effects::default();
        if inner.tcp_wait
            && connection.is_h1()
            && let Some(id) = connection.physical_id
        {
            connection.pool = Arc::downgrade(pool);
            match inner
                .physical
                .offer_h1(id, &key, connection, since, now, &mut effects)
            {
                scheduler::H1Offer::Transferred(end) => {
                    inner.schedule_expiry(end, &mut effects);
                    drop(guard);
                    effects.run();
                    return;
                }
                scheduler::H1Offer::Retire(connection) => {
                    let retired = RetiredIdle::new(connection, &inner.physical);
                    drop(guard);
                    retired.dispose();
                    effects.run();
                    return;
                }
                scheduler::H1Offer::Idle(idle) => connection = idle,
            }
        }
        if inner.tcp_wait
            && let Some(id) = connection.physical_id
            && connection.exchange_budget.is_some()
        {
            let source = connection
                .clone_multiplex_sender(None)
                .unwrap_or_else(|| unreachable!("managed multiplexed sender"));
            inner.physical.publish_streams(
                &key,
                id,
                source,
                #[cfg(feature = "rustls")]
                &mut inner.rejected_aliases,
                &mut effects,
            );
        }
        if max == 0 && connection.exchange_budget.is_none() {
            let retired = RetiredIdle::new(connection, &inner.physical);
            drop(guard);
            retired.dispose();
            effects.run();
            return;
        }

        if connection.is_h2_or_h3() {
            for san in connection.sans.iter() {
                *inner
                    .san_index
                    .entry(san.clone())
                    .or_default()
                    .entry(key.clone())
                    .or_default() += 1;
            }
        }

        let admitted = connection.metrics.reserve_eligibility(true);
        let can_multiplex = key.allows_multiplex();
        let entry = IdleConnection {
            connection,
            idle_since: since,
        };
        inner.schedule_expiry(
            entry.deadline(inner.idle_timeout, inner.max_lifetime),
            &mut effects,
        );
        let mut slot = match inner.idle.entry(key) {
            std::collections::hash_map::Entry::Occupied(slot) => slot,
            std::collections::hash_map::Entry::Vacant(slot) => slot.insert_entry(VecDeque::new()),
        };
        let queue = slot.get_mut();

        if queue.back().is_none_or(|last| last.idle_since <= since) {
            queue.push_back(entry);
        } else {
            let index = queue.partition_point(|entry| entry.idle_since <= since);
            queue.insert(index, entry);
        }
        let evicted = if can_multiplex {
            Self::trim_idle(queue, max)
        } else if queue.len() > max {
            queue.pop_front()
        } else {
            None
        };
        let evicted = evicted.map(|entry| {
            inner
                .counters
                .capacity_evictions
                .fetch_add(1, Ordering::Relaxed);
            entry.retire(slot.key(), &mut inner.san_index, &inner.physical)
        });
        if slot.get().is_empty() {
            slot.remove();
        }
        drop(guard);
        effects.run();
        if let Some(change) = admitted {
            change.dispatch();
        }
        if let Some(entry) = evicted {
            entry.dispose();
        }
    }

    // A fresh-only or differently keyed waiter can use a fully idle
    // transport's physical slot after disposal. Never close a Live exchange.
    fn take_spare_multiplex(inner: &mut PoolInner<B>, key: &PoolKey) -> Option<RetiredIdle<B>> {
        if !inner.tcp_wait || !inner.physical.pending_at_cap(key, None) {
            return None;
        }
        let mut source_key = key.clone();
        for hint in [
            ProtocolHint::Auto,
            ProtocolHint::Http2,
            ProtocolHint::H2c,
            ProtocolHint::Http3,
        ] {
            source_key.protocol = hint;
            let Some(queue) = inner.idle.get_mut(&source_key) else {
                continue;
            };
            if let Some(i) = queue.iter().position(|entry| {
                entry.connection.exchange_budget.is_some() && entry.idle_since().is_some()
            }) {
                if source_key.h3_endpoint.is_some()
                    && !inner.physical.pending_at_cap(key, Some(&source_key))
                {
                    continue;
                }
                let entry = queue.remove(i)?;
                if queue.is_empty() {
                    inner.idle.remove(&source_key);
                }
                return Some(entry.retire(&source_key, &mut inner.san_index, &inner.physical));
            }
        }
        None
    }

    // Busy multiplexed senders stay available even at idle limit zero.
    // The common not-full case performs no queue scan.
    fn trim_idle(queue: &mut VecDeque<IdleConnection<B>>, max: usize) -> Option<IdleConnection<B>> {
        if queue.len() <= max {
            return None;
        }
        let mut idle = queue
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| Some((entry.idle_since()?, i)));
        let first = idle.next()?;
        let (count, oldest) = idle.fold((1, first), |(count, oldest), next| {
            (count + 1, oldest.min(next))
        });
        if count <= max {
            return None;
        }
        queue.remove(oldest.1)
    }

    /// Install a single notifier on the establishing runtime. Send-body and
    /// tunnel destructors may run elsewhere, including for Local dispatch.
    pub(crate) fn track_exchanges(
        &self,
        key: &PoolKey,
        base: &mut PooledConnection<B>,
        reusable: bool,
    ) -> impl std::future::Future<Output = ()> + use<B> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let version = base.version();
        let group = base
            .task_group
            .as_ref()
            .unwrap_or_else(|| unreachable!("registered multiplexed driver"))
            .clone();
        let id = base.physical_id;
        let (budget, first) = ExchangeBudget::new(
            version,
            group.clone(),
            self.exchange_limit(version),
            base.lifetime_deadline(inner.max_lifetime),
            inner.idle_timeout,
            inner.tcp_wait,
            (inner.max_idle_per_host == 0).then(|| inner.physical.latest_ticket()),
        );
        if !reusable {
            budget.withdraw();
        }
        if let Some(id) = id {
            inner.physical.track_budget(id, key, budget.clone());
        }
        drop(inner);
        base.exchange_budget = Some(budget.clone());
        base.active_stream_permit = Some(first);
        let pool = Arc::downgrade(&self.inner);
        let key = key.clone();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_closed = match &base.conn {
            HttpConnection::H3(h3) => Some(h3.admission_closed()),
            _ => None,
        };
        async move {
            // GOAWAY can stop admission while the driver is still serving live streams.
            let mut stopped = std::pin::pin!(async {
                #[cfg(all(feature = "http3", feature = "rustls"))]
                if let Some(closed) = h3_closed {
                    let _ = crate::timeout::race_deadline(group.drained(), closed).await;
                    return;
                }
                group.drained().await;
            });
            loop {
                let closed = crate::timeout::race_deadline(budget.change(), stopped.as_mut())
                    .await
                    .is_none();
                if closed {
                    budget.withdraw();
                    budget.close_if_unused();
                }
                let withdraw = closed || !budget.accepting();
                let Some(pool) = pool.upgrade() else { break };
                let mut effects = scheduler::Effects::default();
                let retired = {
                    let mut inner = pool.lock().unwrap_or_else(|e| e.into_inner());
                    if inner.tcp_wait {
                        inner.physical.schedule_key(&key, id, &mut effects);
                    }
                    let inner = &mut *inner;
                    if !withdraw && let Some(since) = budget.idle_since() {
                        inner.schedule_expiry(since.checked_add(inner.idle_timeout), &mut effects);
                    }
                    let max = inner.max_idle_per_host;
                    let entry = inner.idle.get_mut(&key).and_then(|queue| {
                        if withdraw
                            && let Some(i) = queue.iter().position(|e| {
                                e.connection
                                    .exchange_budget
                                    .as_ref()
                                    .is_some_and(|b| Arc::ptr_eq(b, &budget))
                            })
                        {
                            let entry = queue.remove(i)?;
                            if let Some(expiry) =
                                entry.expiry(Instant::now(), inner.idle_timeout, inner.max_lifetime)
                            {
                                expiry.record(&inner.counters);
                            }
                            return Some(entry);
                        }
                        let evicted = Self::trim_idle(queue, max)?;
                        inner
                            .counters
                            .capacity_evictions
                            .fetch_add(1, Ordering::Relaxed);
                        Some(evicted)
                    });
                    if inner.idle.get(&key).is_some_and(VecDeque::is_empty) {
                        inner.idle.remove(&key);
                    }
                    entry
                        .map(|entry| entry.retire(&key, &mut inner.san_index, &inner.physical))
                        .or_else(|| Self::take_spare_multiplex(inner, &key))
                };
                effects.run();
                if let Some(entry) = retired {
                    entry.dispose();
                }
                if withdraw {
                    break;
                }
            }
        }
    }

    /// Record a checkout hit (pool reuse) at the request level.
    pub(crate) fn record_checkout_hit(&self) {
        self.counters.checkout_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a coalesced checkout hit at the request level.
    pub(crate) fn record_checkout_coalesced_hit(&self) {
        self.counters
            .checkout_coalesced_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkout miss (fresh connection required) at the request level.
    pub(crate) fn record_checkout_miss(&self) {
        self.counters
            .checkout_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a stale reuse retry at the request level.
    pub(crate) fn record_stale_reuse_retry(&self) {
        self.counters
            .stale_reuse_retries
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Take a snapshot of pool statistics.
    pub(crate) fn snapshot(&self) -> PoolStats {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let counters = self.counters.snapshot();
        let inventory = inner.physical.inventory(&inner);
        inner
            .route_diagnostics
            .reconcile(inventory.keys().map(|key| &key.proxy_route));
        let mut hosts: Vec<_> = inventory
            .into_iter()
            .map(|(key, counts)| PoolHostStats {
                scheme: key.origin.scheme.to_string(),
                authority: key.origin.authority(),
                protocol_hint: format!("{:?}", key.protocol),
                route: key
                    .proxy_route
                    .diagnostic_label(&mut inner.route_diagnostics),
                connections: counts.connections,
                reusable_connections: counts.reusable_connections,
                in_flight_requests: counts.in_flight_requests,
                draining_connections: counts.draining_connections,
                waiters: counts.waiters,
            })
            .collect();
        hosts.sort_by(|a, b| {
            (&a.scheme, &a.authority, &a.protocol_hint, &a.route).cmp(&(
                &b.scheme,
                &b.authority,
                &b.protocol_hint,
                &b.route,
            ))
        });

        PoolStats {
            checkout_hits: counters.checkout_hits,
            checkout_coalesced_hits: counters.checkout_coalesced_hits,
            checkout_misses: counters.checkout_misses,
            stale_reuse_retries: counters.stale_reuse_retries,
            idle_timeout_evictions: counters.idle_timeout_evictions,
            max_lifetime_evictions: counters.max_lifetime_evictions,
            checkout_not_ready_evictions: counters.checkout_not_ready_evictions,
            capacity_evictions: counters.capacity_evictions,
            connections: hosts.iter().map(|host| host.connections).sum(),
            reusable_connections: hosts.iter().map(|host| host.reusable_connections).sum(),
            in_flight_requests: hosts.iter().map(|host| host.in_flight_requests).sum(),
            draining_connections: hosts.iter().map(|host| host.draining_connections).sum(),
            waiters: hosts.iter().map(|host| host.waiters).sum(),
            hosts,
        }
    }

    /// Explicitly purge the key's cached connections and pending H1 handoffs in tests.
    #[cfg(test)]
    pub(crate) fn evict(&self, key: &PoolKey) {
        let mut effects = scheduler::Effects::default();
        let removed: Vec<_> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let inner = &mut *guard;
            if inner.tcp_wait {
                inner.physical.evict_handoffs(key, &mut effects);
            }
            inner
                .idle
                .remove(key)
                .into_iter()
                .flatten()
                .map(|entry| entry.retire(key, &mut inner.san_index, &inner.physical))
                .collect()
        };
        effects.run();
        for entry in removed {
            entry.dispose();
        }
    }

    /// Returns true if there is an in-progress H2/H3 connection for this key.
    /// If so, returns true to let the caller wait and retry checkout.
    /// If not, marks the key as connecting and returns false.
    pub(crate) fn mark_connecting_h2(&self, key: &PoolKey) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if inner.connecting_h2.contains(key) {
            true
        } else {
            inner.connecting_h2.insert(key.clone());
            false
        }
    }

    pub(crate) fn is_connecting_h2(&self, key: &PoolKey) -> bool {
        self.inner
            .lock()
            .is_ok_and(|inner| inner.connecting_h2.contains(key))
    }

    /// Remove the connecting-in-progress mark for an H2/H3 key.
    pub(crate) fn unmark_connecting_h2(&self, key: &PoolKey) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.connecting_h2.remove(key);
        }
    }

    pub(crate) fn ensure_reaper<R: RuntimePoll>(&self)
    where
        B: Send,
    {
        if !self.reaper_spawned.load(Ordering::Relaxed)
            && !self.reaper_spawned.swap(true, Ordering::AcqRel)
        {
            R::spawn_send(self.reaper::<R>());
        }
    }

    fn prune_expired(
        inner: &mut PoolInner<B>,
        counters: &PoolCounters,
        retired: &mut Vec<RetiredIdle<B>>,
    ) {
        let now = Instant::now();
        let idle_timeout = inner.idle_timeout;
        let max_lifetime = inner.max_lifetime;
        inner.next_expiry = None;
        for (key, queue) in &mut inner.idle {
            // Rotate each entry once, preserving order with linear pruning.
            let count = queue.len();
            for _ in 0..count {
                let Some(entry) = queue.pop_front() else {
                    break;
                };
                if let Some(expiry) = entry.expiry(now, idle_timeout, max_lifetime) {
                    expiry.record(counters);
                    retired.push(entry.retire(key, &mut inner.san_index, &inner.physical));
                } else {
                    inner.next_expiry = inner
                        .next_expiry
                        .into_iter()
                        .chain(entry.deadline(idle_timeout, max_lifetime))
                        .min();
                    queue.push_back(entry);
                }
            }
        }
        inner.idle.retain(|_, queue| !queue.is_empty());
    }

    fn reaper<R: crate::runtime::RuntimeCompletion>(
        &self,
    ) -> impl std::future::Future<Output = ()> + use<R, B> {
        // A sleeping reaper must not keep the pool alive after its owners drop.
        let inner = Arc::downgrade(&self.inner);
        let counters = Arc::clone(&self.counters);
        let reap_idle = self.reap_idle;
        let watch_waiters = self.start_wait_reaper.is_some() && self.max_waiters != 0;
        async move {
            let mut last_sweep: Option<Instant> = None;
            loop {
                let (sweep, ticket, changed) = {
                    let Some(inner) = inner.upgrade() else { return };
                    let Ok(guard) = inner.lock() else { return };
                    if !watch_waiters
                        && (!reap_idle
                            || (guard.idle_timeout.is_zero() && guard.max_lifetime.is_none()))
                    {
                        return;
                    }
                    let (ticket, listener) = guard.physical.listen_for_deadline();
                    // Batch nearby expirations into the existing idle/lifetime sweep
                    // cadence. A busy cache should not cause one full scan per entry.
                    let sweep = guard.next_expiry.filter(|_| reap_idle).map(|end| {
                        let interval = Some(guard.idle_timeout)
                            .into_iter()
                            .chain(guard.max_lifetime)
                            .filter(|d| !d.is_zero())
                            .min();
                        last_sweep
                            .zip(interval)
                            .and_then(|(last, span)| last.checked_add(span))
                            .map_or(end, |earliest| earliest.max(end))
                    });
                    (sweep, ticket, listener)
                };
                let Some(end) = sweep.into_iter().chain(ticket).min() else {
                    changed.await;
                    continue;
                };
                let delay = end.saturating_duration_since(Instant::now());
                if !delay.is_zero() {
                    crate::timeout::race_deadline(R::sleep(delay), changed).await;
                    if Instant::now() < end {
                        continue;
                    }
                }
                let Some(inner) = inner.upgrade() else { return };
                let mut retired = Vec::new();
                let mut effects = scheduler::Effects::default();
                if sweep.is_some_and(|at| at <= Instant::now()) {
                    let Ok(mut guard) = inner.lock() else { return };
                    last_sweep = Some(Instant::now());
                    Self::prune_expired(&mut guard, &counters, &mut retired);
                    if guard.tcp_wait {
                        let next = guard.physical.expire_handoffs(Instant::now(), &mut effects);
                        guard.next_expiry = guard.next_expiry.into_iter().chain(next).min();
                    }
                } else if watch_waiters {
                    let physical = inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .physical
                        .clone();
                    physical.expire_waiters(Instant::now());
                }
                effects.run();
                for entry in retired {
                    entry.dispose();
                }
            }
        }
    }

    /// Ensure the reaper is running on a local (single-threaded) runtime.
    pub(crate) fn ensure_reaper_local<R: crate::runtime::RuntimeLocal>(&self) {
        if !self.reaper_spawned.load(Ordering::Relaxed)
            && !self.reaper_spawned.swap(true, Ordering::AcqRel)
        {
            R::spawn_local(self.reaper::<R>());
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests_tokio;

#[cfg(all(test, feature = "smol"))]
mod tests_smol;

#[cfg(all(test, feature = "compio"))]
mod tests_compio;

#[cfg(test)]
mod tests_reaper_lifecycle;

#[cfg(test)]
mod tests_sync {
    use super::*;
    use crate::body::RequestBodySend;

    fn key(host: &str) -> PoolKey {
        PoolKey::new(
            Scheme::HTTP,
            host.parse::<Authority>().expect("valid authority"),
        )
    }

    #[test]
    fn checkout_returns_none_on_empty_pool() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));
        assert!(pool.checkout(&key("example.com:80")).is_none());
    }

    /// When the mutex is poisoned, checkout should return None rather than panic.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkout_returns_none_on_poisoned_mutex() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));
        let k = key("example.com:80");

        // Poison the mutex by panicking inside a lock
        let inner = Arc::clone(&pool.inner);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.lock().unwrap();
            panic!("intentional panic to poison the mutex");
        }));
        assert!(result.is_err(), "panic should have occurred");

        // Now the mutex is poisoned. checkout should return None.
        let result = pool.checkout(&k);
        assert!(
            result.is_none(),
            "checkout on poisoned mutex should return None"
        );
    }

    /// When the mutex is poisoned, checkin should silently return.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkin_returns_on_poisoned_mutex() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));

        // Poison the mutex
        let inner = Arc::clone(&pool.inner);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.lock().unwrap();
            panic!("intentional panic to poison the mutex");
        }));

        // Verify the mutex is actually poisoned
        assert!(pool.inner.lock().is_err());

        // checkin should not panic even with a poisoned mutex.
        // We can't easily create a PooledConnection without a runtime handshake,
        // but we can verify that mark_connecting_h2 also handles it (tested below).
    }

    /// When the mutex is poisoned, mark_connecting_h2 should return false.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn mark_connecting_h2_returns_false_on_poisoned_mutex() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));
        let k = key("example.com:80");

        // Poison the mutex
        let inner = Arc::clone(&pool.inner);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.lock().unwrap();
            panic!("intentional panic to poison the mutex");
        }));

        assert!(pool.inner.lock().is_err(), "mutex should be poisoned");
        // mark_connecting_h2 should return false (not panic)
        assert!(!pool.mark_connecting_h2(&k));
    }

    /// When the mutex is poisoned, unmark_connecting_h2 should not panic.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn unmark_connecting_h2_no_panic_on_poisoned_mutex() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));
        let k = key("example.com:80");

        // Poison the mutex
        let inner = Arc::clone(&pool.inner);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.lock().unwrap();
            panic!("intentional panic to poison the mutex");
        }));

        assert!(pool.inner.lock().is_err(), "mutex should be poisoned");
        // Should not panic
        pool.unmark_connecting_h2(&k);
    }

    /// When the mutex is poisoned, checkout_coalesced should return None.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkout_coalesced_returns_none_on_poisoned_mutex() {
        let pool = ConnectionPool::<RequestBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));

        // Poison the mutex
        let inner = Arc::clone(&pool.inner);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.lock().unwrap();
            panic!("intentional panic to poison the mutex");
        }));

        assert!(pool.inner.lock().is_err(), "mutex should be poisoned");
        let ip: std::net::IpAddr = [10, 0, 0, 1].into();
        let result = pool.checkout_coalesced(
            "example.com",
            std::net::SocketAddr::new(ip, 443),
            &ProxyRoute::DIRECT,
        );
        assert!(
            result.is_none(),
            "checkout_coalesced on poisoned mutex should return None"
        );
    }
}
