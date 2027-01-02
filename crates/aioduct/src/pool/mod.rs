mod coalescing;
/// Connection pool module with types for managing idle connections.
pub(crate) mod connection;
pub(crate) use coalescing::RejectedAlias;
#[cfg(feature = "__fuzz")]
pub(crate) use coalescing::fuzz_harness as coalescing_fuzz_harness;
#[cfg(feature = "rustls")]
pub(crate) use coalescing::{AliasAdmission, AliasResolution, AliasRoute};
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod fuzz_shim;
mod h2_exchange;
mod tcp_wait;
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(crate) use h2_exchange::H3Lease;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) use h2_exchange::fuzz_h2_permit;
#[cfg(feature = "__fuzz")]
pub(crate) use h2_exchange::fuzz_harness as h2_exchange_fuzz_harness;
use h2_exchange::{ExchangeBudget, H2BudgetHandle};
pub(crate) use h2_exchange::{H2Body, H2Lease, H2Response, H2TrackedBody};
pub(crate) use tcp_wait::{TcpAdmission, TcpFailover, TcpReuse};

// TCP dispatch and exclusive H1 handoff share the same physical records.
#[cfg(feature = "__fuzz")]
pub(crate) mod scheduler;
#[cfg(not(feature = "__fuzz"))]
mod scheduler;
#[cfg(feature = "__fuzz")]
pub(crate) use scheduler::fuzz_harness as scheduler_fuzz_harness;
pub(crate) use scheduler::{
    BalancedDial, Candidate, DialCandidates, DialObservation, MemberPublisher, PhysicalId,
    RecoveryPeers, RetryPeers,
};
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) use scheduler::{
    supervisor_fuzz_shim, tcp_acquire_fuzz_shim, tcp_race_fuzz_shim, tcp_wait_fuzz_shim,
};

pub(crate) use connection::{ActiveStreamPermit, HttpConnection, PooledConnection};

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::iter::once;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, Weak};
use std::time::Duration;

use http::uri::{Authority, Scheme};

use self::scheduler::{
    CacheCheckout, CacheMetadata, CachePolicy, CheckinResult, Effects, PoolMember, Recovery,
    SpareDemand,
};
use crate::core::time::MonoTime;
use crate::runtime::time::MonoClock;
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::race_deadline;

pub(crate) const DEFAULT_MAX_WAITERS: usize = 256;
const DEFAULT_H2_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::new(256).unwrap();
const DEFAULT_H3_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const DEFAULT_MAX_IDLE_PER_HOST: usize = 10;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
static NEXT_PROXY_ROUTE_DIAGNOSTIC_SCOPE: AtomicU64 = AtomicU64::new(1);

/// Protocol version hint for pool key segregation.
#[derive(Clone, Copy, Debug, Default, Hash, Eq, PartialEq)]
pub enum ProtocolHint {
    /// No preference — use whatever the connection negotiates.
    #[default]
    Auto,
    /// Pin a request on the automatic route to HTTP/1.x. Reuse only
    /// negotiated H1 senders, and return new ones to the automatic route.
    AutoHttp1,
    /// Require the dedicated HTTP/1.1 pool.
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

const INLINE_HOST_MAX: usize = 22;

/// Canonical host representation that avoids heap allocation for IP literals
/// and short domain names, and uses O(1) `Arc<str>` cloning for longer names.
#[derive(Clone, Debug)]
enum PoolHost {
    Ip(IpAddr),
    Inline { len: u8, buf: [u8; INLINE_HOST_MAX] },
    Heap(Arc<str>),
}

impl PoolHost {
    fn from_host(host: &str) -> Self {
        let bytes = host.as_bytes();
        let maybe_ip = bytes
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'[')
            || bytes.contains(&b':');
        if maybe_ip {
            let literal = host
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(host);
            if let Ok(ip) = literal.parse::<IpAddr>() {
                return Self::Ip(ip);
            }
        }
        if bytes.len() <= INLINE_HOST_MAX {
            let mut buf = [0u8; INLINE_HOST_MAX];
            for (dst, &src) in buf.iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            Self::Inline {
                len: bytes.len() as u8,
                buf,
            }
        } else if !bytes.iter().any(u8::is_ascii_uppercase) {
            Self::Heap(Arc::from(host))
        } else {
            Self::Heap(Arc::from(host.to_ascii_lowercase()))
        }
    }

    fn as_cow(&self) -> Cow<'_, str> {
        match self {
            Self::Ip(ip) => Cow::Owned(ip.to_string()),
            Self::Inline { len, buf } => {
                Cow::Borrowed(std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or_default())
            }
            Self::Heap(host) => Cow::Borrowed(host),
        }
    }

    #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
    fn matches_canonical_str(&self, canonical: &str) -> bool {
        match self {
            Self::Ip(ip) => canonical.parse::<IpAddr>().ok() == Some(*ip),
            Self::Inline { len, buf } => {
                let host = std::str::from_utf8(&buf[..usize::from(*len)]).unwrap_or_default();
                canonical == host || canonical == strip_single_trailing_dot(host)
            }
            Self::Heap(host) => {
                canonical == &**host || canonical == strip_single_trailing_dot(host)
            }
        }
    }
}

impl PartialEq for PoolHost {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ip(a), Self::Ip(b)) => a == b,
            (Self::Inline { len: la, buf: ba }, Self::Inline { len: lb, buf: bb }) => {
                la == lb && ba[..usize::from(*la)] == bb[..usize::from(*lb)]
            }
            (Self::Heap(a), Self::Heap(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for PoolHost {}

impl Hash for PoolHost {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Ip(IpAddr::V4(v4)) => {
                state.write_u64((1u64 << 32) | u64::from(u32::from_ne_bytes(v4.octets())));
            }
            Self::Ip(IpAddr::V6(v6)) => {
                state.write_u8(2);
                state.write(&v6.octets());
            }
            Self::Inline { len, buf } => {
                state.write_u8(3);
                state.write(&buf[..usize::from(*len)]);
            }
            Self::Heap(host) => {
                state.write_u8(3);
                state.write(host.as_bytes());
            }
        }
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct PoolOrigin {
    scheme: Scheme,
    host: PoolHost,
    port: Option<u16>,
}

impl PoolOrigin {
    pub(crate) fn new(scheme: Scheme, authority: &Authority) -> Self {
        let scheme = match scheme.as_str() {
            value if value.eq_ignore_ascii_case("http") => Scheme::HTTP,
            value if value.eq_ignore_ascii_case("https") => Scheme::HTTPS,
            _ => scheme,
        };
        let host = PoolHost::from_host(authority.host());
        let port = match authority.port_u16() {
            Some(port) => Some(port),
            None if authority.as_str() != authority.host() => None,
            None if scheme == Scheme::HTTP => Some(80),
            None if scheme == Scheme::HTTPS => Some(443),
            None => None,
        };
        Self { scheme, host, port }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn matches_named_service(&self, host: Option<&str>, port: u16) -> bool {
        self.port == Some(port)
            && host.is_none_or(|name| name.eq_ignore_ascii_case(&self.host_str()))
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn from_parts(scheme: Scheme, host: &str, port: Option<u16>) -> Self {
        Self {
            scheme,
            host: PoolHost::from_host(host),
            port,
        }
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    pub(crate) fn host_str(&self) -> Cow<'_, str> {
        self.host.as_cow()
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    pub(super) fn is_ip(&self) -> bool {
        matches!(self.host, PoolHost::Ip(_))
    }

    fn authority(&self) -> String {
        match &self.host {
            PoolHost::Ip(IpAddr::V6(ip)) => match self.port {
                Some(port) => format!("[{ip}]:{port}"),
                None => format!("[{ip}]"),
            },
            PoolHost::Ip(IpAddr::V4(ip)) => match self.port {
                Some(port) => format!("{ip}:{port}"),
                None => ip.to_string(),
            },
            other => {
                let host = other.as_cow();
                let bracketed = host.contains(':') && !host.starts_with('[');
                match (bracketed, self.port) {
                    (true, Some(port)) => format!("[{host}]:{port}"),
                    (true, None) => format!("[{host}]"),
                    (false, Some(port)) => format!("{host}:{port}"),
                    (false, None) => host.into_owned(),
                }
            }
        }
    }
}

#[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
fn strip_single_trailing_dot(host: &str) -> &str {
    match host.strip_suffix('.') {
        Some(trimmed) if !trimmed.is_empty() && !trimmed.ends_with('.') => {
            let trailing_backslashes = trimmed.bytes().rev().take_while(|&b| b == b'\\').count();
            if trailing_backslashes.is_multiple_of(2) {
                trimmed
            } else {
                host
            }
        }
        _ => host,
    }
}

#[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
pub(crate) fn canonical_host(host: &str) -> String {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    literal.parse::<IpAddr>().map_or_else(
        |_| strip_single_trailing_dot(host).to_ascii_lowercase(),
        |ip| ip.to_string(),
    )
}

/// Connection pool key identifying a connection's origin, protocol, route,
/// and effective transport endpoint.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct PoolKey {
    pub(crate) origin: PoolOrigin,
    /// Protocol hint for pool segregation.
    pub(crate) protocol: ProtocolHint,
    /// Proxy route identity: direct or the complete effective proxy route.
    pub(crate) proxy_route: ProxyRoute,
    /// Per-request transport override. Forced connections must not satisfy
    /// ordinary checkouts or requests targeting another endpoint.
    pub(crate) forced_addr: Option<SocketAddr>,
    /// Effective HTTP/3 transport endpoint, including an Alt-Svc or HTTPS
    /// service-binding override.
    pub(crate) h3_endpoint: Option<(String, u16)>,
    /// Effective TCP/TLS target endpoint when an RFC 9460 `HTTPS` service
    /// binding redirects the transport host or port away from `origin`.
    ///
    /// `None` when dialing the origin host and port directly, preserving reuse
    /// and capacity identity with ordinary TCP/TLS connections.
    pub(crate) tcp_target: Option<(String, u16)>,
}

impl Hash for PoolKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let scheme_tag: u64 = if self.origin.scheme == Scheme::HTTP {
            1
        } else if self.origin.scheme == Scheme::HTTPS {
            2
        } else {
            0
        };
        let port_bits: u64 = match self.origin.port {
            Some(port) => (1u64 << 16) | u64::from(port),
            None => 0,
        };
        let proto_bits: u64 = self.protocol as u64;
        let flags: u64 = u64::from(!matches!(self.proxy_route, ProxyRoute::Direct))
            | (u64::from(self.forced_addr.is_some()) << 1)
            | (u64::from(self.h3_endpoint.is_some()) << 2)
            | (u64::from(self.tcp_target.is_some()) << 3);
        let header = (scheme_tag << 40) | (port_bits << 16) | (proto_bits << 8) | flags;
        state.write_u64(header);
        if scheme_tag == 0 {
            self.origin.scheme.hash(state);
        }
        self.origin.host.hash(state);
        if let ProxyRoute::Proxied(route) = &self.proxy_route {
            route.hash(state);
        }
        if let Some(addr) = &self.forced_addr {
            addr.hash(state);
        }
        if let Some(endpoint) = &self.h3_endpoint {
            endpoint.hash(state);
        }
        if let Some(target) = &self.tcp_target {
            target.hash(state);
        }
    }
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
            .field("tcp_target", &self.tcp_target)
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
        let key_host = host.map_or_else(
            || canonical_host(&self.origin.host.as_cow()),
            canonical_host,
        );
        self.h3_endpoint = Some((key_host, port));
        self.tcp_target = None;
        (host.unwrap_or_else(|| authority.host()), port)
    }

    /// Record an RFC 9460 TCP/TLS target override when `(host, port)` differs
    /// from the origin authority; clears `tcp_target` when it matches `origin`
    /// so pooling and capacity limits stay unified with ordinary connections.
    #[cfg(any(feature = "rustls", test, feature = "__fuzz"))]
    pub(crate) fn select_tcp_target(&mut self, host: &str, port: u16) {
        let key_host = canonical_host(host);
        let origin_port = self
            .origin
            .port
            .or_else(|| match self.origin.scheme.as_str() {
                "https" => Some(443),
                "http" => Some(80),
                _ => None,
            });
        let same_as_origin =
            origin_port == Some(port) && self.origin.host.matches_canonical_str(&key_host);
        self.h3_endpoint = None;
        self.tcp_target = if same_as_origin {
            None
        } else {
            Some((key_host, port))
        };
    }

    /// Derive the automatic-route sibling key for HTTP/1.1 fallback reuse.
    pub(crate) fn auto_h1_owner(&self) -> Self {
        let mut owner = self.clone();
        owner.protocol = ProtocolHint::Auto;
        owner
    }

    // Negotiated H2 is compatible across protocol hints, but an H1 sender
    // under Auto never satisfies a request requiring HTTP/2.
    fn stream_hints(&self) -> impl Iterator<Item = ProtocolHint> {
        let alternatives = [
            ProtocolHint::Http2,
            ProtocolHint::Auto,
            ProtocolHint::H2c,
            ProtocolHint::AdaptiveH2c,
        ];
        once(self.protocol).chain(alternatives.into_iter().filter(|&hint| {
            hint != self.protocol
                && self.allows_tcp_h2()
                && (hint != ProtocolHint::Auto || self.origin.scheme == Scheme::HTTPS)
        }))
    }

    // Callers already matched the physical capacity key.
    fn shares_streams_with(&self, other: &Self) -> bool {
        self.stream_hints().any(|hint| hint == other.protocol)
    }

    fn allows_multiplex(&self) -> bool {
        self.h3_endpoint.is_some() || self.allows_tcp_h2()
    }

    /// TCP keys that negotiate HTTP/2 but may legitimately fall back to HTTP/1.1.
    fn can_negotiate_h1(&self) -> bool {
        self.h3_endpoint.is_none()
            && (self.protocol == ProtocolHint::AdaptiveH2c
                || (self.protocol == ProtocolHint::Auto && self.origin.scheme == Scheme::HTTPS))
    }

    /// The protocol bucket that stores reusable HTTP/1.1 connections for this key.
    fn h1_reuse_protocol(&self) -> Option<ProtocolHint> {
        if self.h3_endpoint.is_some() {
            return None;
        }
        match self.protocol {
            ProtocolHint::Http1 => Some(ProtocolHint::Http1),
            ProtocolHint::Auto | ProtocolHint::AutoHttp1 | ProtocolHint::AdaptiveH2c => {
                Some(ProtocolHint::Auto)
            }
            ProtocolHint::Http2 | ProtocolHint::H2c | ProtocolHint::Http3 => None,
        }
    }

    fn h1_reuse_key(&self) -> Option<Cow<'_, Self>> {
        let protocol = self.h1_reuse_protocol()?;
        let mut key = Cow::Borrowed(self);
        if protocol != self.protocol {
            key.to_mut().protocol = protocol;
        }
        Some(key)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn matches_h3_service(&self, host: Option<&str>, port: u16) -> bool {
        self.h3_endpoint
            .as_ref()
            .is_some_and(|(selected, selected_port)| {
                port == *selected_port
                    && host.map_or_else(
                        || self.origin.host.matches_canonical_str(selected),
                        |host| {
                            selected.eq_ignore_ascii_case(host) || *selected == canonical_host(host)
                        },
                    )
            })
    }

    pub(crate) fn allows_tcp_h2(&self) -> bool {
        self.h3_endpoint.is_none()
            && (matches!(
                self.protocol,
                ProtocolHint::Http2 | ProtocolHint::H2c | ProtocolHint::AdaptiveH2c
            ) || (self.protocol == ProtocolHint::Auto && self.origin.scheme == Scheme::HTTPS))
    }

    /// Create a new pool key with the default protocol hint (Auto) and direct route.
    pub(crate) fn new(scheme: Scheme, authority: Authority) -> Self {
        Self {
            origin: PoolOrigin::new(scheme, &authority),
            protocol: ProtocolHint::Auto,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
            tcp_target: None,
        }
    }

    /// Create a pool key with a protocol hint and direct route.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_hint(scheme: Scheme, authority: Authority, protocol: ProtocolHint) -> Self {
        Self {
            origin: PoolOrigin::new(scheme, &authority),
            protocol,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
            tcp_target: None,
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
            tcp_target: None,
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
    /// Queued or assigned pool tickets and unexpired discovery followers.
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
    /// Queued or assigned pool tickets and unexpired discovery followers.
    pub waiters: usize,
}

// Count the SAN entries of cached H2/H3 base senders under each lookup key.
type SanIndex = HashMap<String, HashMap<PoolKey, usize>>;

struct IdleConnection<T> {
    connection: T,
    stream_id: Option<PhysicalId>,
    idle_since: MonoTime,
}

pub(super) enum Expiry {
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

impl<B> IdleConnection<PooledConnection<B>> {
    fn idle_since(&self) -> Option<MonoTime> {
        match &self.connection.exchange_budget {
            Some(budget) => budget.idle_since(),
            None => Some(self.idle_since),
        }
    }

    fn expiry(
        &self,
        now: MonoTime,
        idle_timeout: Duration,
        lifetime: Option<Duration>,
    ) -> Option<Expiry> {
        if self
            .idle_since()
            .and_then(|since| since.checked_add(idle_timeout))
            .is_some_and(|end| now >= end)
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

    fn deadline(&self, idle_timeout: Duration, lifetime: Option<Duration>) -> Option<MonoTime> {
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
        if self.connection.member.is_none() && self.connection.is_h2_or_h3() {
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

/// Removal commits under the scheduler lock. Closing the driver, notifying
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

pub(crate) struct PoolShared<B> {
    inner: Mutex<PoolInner<B>>,
    counters: PoolCounters,
    reaper_spawned: AtomicBool,
}

impl<B> PoolShared<B> {
    pub(crate) fn lock(&self) -> LockResult<MutexGuard<'_, PoolInner<B>>> {
        self.inner.lock()
    }

    #[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
    pub(crate) fn try_lock(&self) -> std::sync::TryLockResult<MutexGuard<'_, PoolInner<B>>> {
        self.inner.try_lock()
    }
}

pub(crate) struct PoolInner<B> {
    this: Weak<PoolShared<B>>,
    clock: MonoClock,
    // An early hint can survive checkout. A due sweep recomputes the earliest
    // deadline among surviving cache entries and exclusive H1 handoffs.
    next_expiry: Option<MonoTime>,
    physical: scheduler::Scheduler<PooledConnection<B>>,
    san_index: SanIndex,
    rejected_aliases: coalescing::Rejections,
    max_idle_per_host: usize,
    max_active_per_host: Option<NonZeroUsize>,
    idle_timeout: Duration,
    max_lifetime: Option<Duration>,
    /// Count of active (checked-out, not yet returned) connections per host key.
    active: HashMap<PoolKey, usize>,
    route_diagnostics: ProxyRouteDiagnostics,
}

impl<B> PoolInner<B> {
    pub(super) fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn cache_policy(&self) -> CachePolicy {
        CachePolicy {
            idle_timeout: self.idle_timeout,
            max_lifetime: self.max_lifetime,
            max_idle_per_host: self.max_idle_per_host,
            max_active_per_host: self.max_active_per_host,
        }
    }

    fn remove_idle_transport(
        &mut self,
        key: &PoolKey,
        connection: &PooledConnection<B>,
    ) -> Option<RetiredIdle<B>> {
        self.physical
            .remove_idle_transport(key, connection, &mut self.san_index)
    }
}

impl<B> Drop for PoolInner<B> {
    fn drop(&mut self) {
        // A dial may retain the physical registry after the last client drops.
        self.physical.stop_deadline_watch();
        let cached = self.physical.take_all_cached();
        for entry in cached.values().flatten() {
            if let Some(budget) = &entry.connection.exchange_budget {
                budget.force_close_if_unused();
            }
            entry.connection.close_exclusive_h1(&self.physical);
        }
    }
}

/// Reservation for a fresh connection attempt counted against the per-host
/// active cap. Dropping it releases the slot unless ownership was transferred
/// to a [`PooledConnection`].
pub(crate) struct ActiveReservation<B> {
    inner: Weak<PoolShared<B>>,
    key: Option<PoolKey>,
    negotiation: Option<(PoolKey, PhysicalId, Option<PoolMember>)>,
    recovery: Option<Box<Recovery>>,
}

impl<B> ActiveReservation<B> {
    fn new(inner: Weak<PoolShared<B>>, key: PoolKey) -> Self {
        Self {
            inner,
            key: Some(key),
            negotiation: None,
            recovery: None,
        }
    }

    /// Report the result only after a reusable H2 sender has been published.
    pub(crate) fn established(&mut self, conn: &PooledConnection<B>) {
        // A proxy socket address alone does not identify its tunnel targets.
        let h1_peer = conn.remote_addr.filter(|_| {
            conn.is_h1()
                && self.negotiation.as_ref().is_some_and(|(key, ..)| {
                    key.can_negotiate_h1() && key.proxy_route == ProxyRoute::Direct
                })
        });
        self.finish_negotiation(h1_peer);
        self.finish_recovery(conn.member);
    }

    fn finish_recovery(&mut self, winner: Option<PoolMember>) {
        if let Some(recovery) = self.recovery.take()
            && let Some(pool) = self.inner.upgrade()
        {
            let scheduler = pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .physical
                .clone();
            scheduler.finish_recovery(&recovery, winner);
        }
    }

    fn finish_negotiation(&mut self, h1_peer: Option<SocketAddr>) {
        if let Some((key, id, member)) = self.negotiation.take()
            && let Some(pool) = self.inner.upgrade()
        {
            let physical = pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .physical
                .clone();
            physical.finish_negotiation(&key, id, member, h1_peer);
        }
    }

    /// Transfer the logical active slot to the sender's protocol hint.
    ///
    /// # Panics
    ///
    /// A warm handoff must carry an exclusive sender or a stream reservation.
    fn adopt_sender(
        &mut self,
        acquired: scheduler::Acquired<PooledConnection<B>>,
    ) -> PooledConnection<B> {
        use scheduler::Acquired;

        let (mut conn, owner) = match acquired {
            Acquired::Reuse(lease) => lease.into_attached(),
            Acquired::Stream(conn, owner) => (conn, owner),
            Acquired::Dial(_) => unreachable!("a warm handoff cannot reserve a dial"),
        };
        if let Some(key) = self.disarm()
            && key != owner
            && let Some(pool) = self.inner.upgrade()
        {
            let mut inner = pool.lock().unwrap_or_else(|e| e.into_inner());
            decrement_active(&mut inner, &key);
            *inner.active.entry(owner.clone()).or_default() += 1;
        }
        conn.pool = self.inner.clone();
        conn.key = Some(owner);
        conn
    }

    fn disarm(&mut self) -> Option<PoolKey> {
        self.key.take()
    }
}

impl<B> Drop for ActiveReservation<B> {
    fn drop(&mut self) {
        self.finish_negotiation(None);
        self.finish_recovery(None);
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
            if inner.active.len() == 1 {
                inner.active.clear();
            } else {
                inner.active.remove(key);
            }
        }
    }
}

/// Thread-safe pool of idle HTTP connections keyed by origin.
pub(crate) struct ConnectionPool<B> {
    clock: MonoClock,
    has_physical_limit: bool,
    // Omitted waits indefinitely for H2. Explicit zero always fails fast.
    wait_timeout: Option<Duration>,
    max_waiters: usize,
    exchange_limit_override: Option<NonZeroUsize>,
    inner: Arc<PoolShared<B>>,
    reap_idle: bool,
    start_wait_reaper: Option<fn(&Self)>,
}

impl<B> Clone for ConnectionPool<B> {
    fn clone(&self) -> Self {
        Self {
            clock: self.clock,
            has_physical_limit: self.has_physical_limit,
            wait_timeout: self.wait_timeout,
            max_waiters: self.max_waiters,
            exchange_limit_override: self.exchange_limit_override,
            inner: Arc::clone(&self.inner),
            reap_idle: self.reap_idle,
            start_wait_reaper: self.start_wait_reaper,
        }
    }
}

impl<B: 'static> ConnectionPool<B> {
    /// Create a pool with default settings and the process-global OS monotonic
    /// clock (for synchronous unit tests without a driving runtime).
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::new_with_clock(MonoClock::system())
    }

    /// Create a pool bound to runtime `R`'s monotonic clock without reading
    /// `R::now()` at construction time.
    #[cfg(any(test, feature = "__fuzz", feature = "__bench"))]
    pub(crate) fn for_runtime<R: RuntimeCompletion>() -> Self {
        Self::new_with_clock(MonoClock::for_runtime::<R>())
    }

    /// Create a pool whose idle expiration, connection lifetimes, scheduler
    /// membership checks, and background reaper all read monotonic time from `clock`.
    pub(crate) fn new_with_clock(clock: MonoClock) -> Self {
        Self {
            clock,
            has_physical_limit: false,
            wait_timeout: None,
            max_waiters: DEFAULT_MAX_WAITERS,
            exchange_limit_override: None,
            inner: Arc::new_cyclic(|this| PoolShared {
                inner: Mutex::new(PoolInner {
                    this: this.clone(),
                    clock,
                    next_expiry: None,
                    physical: scheduler::Scheduler::new(
                        scheduler::Limits {
                            connections: 0,
                            idle: DEFAULT_MAX_IDLE_PER_HOST,
                            waiters: 0,
                            idle_timeout: DEFAULT_IDLE_TIMEOUT,
                            lifetime: None,
                        },
                        clock,
                    ),
                    san_index: HashMap::new(),
                    rejected_aliases: Default::default(),
                    max_idle_per_host: DEFAULT_MAX_IDLE_PER_HOST,
                    max_active_per_host: None,
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                    max_lifetime: None,
                    active: HashMap::new(),
                    route_diagnostics: ProxyRouteDiagnostics::new(),
                }),
                counters: PoolCounters::new(),
                reaper_spawned: AtomicBool::new(false),
            }),
            reap_idle: true,
            start_wait_reaper: None,
        }
    }

    /// Return the immutable [`MonoClock`] shared by this pool and its scheduler.
    #[cfg(any(test, feature = "__fuzz", feature = "__bench"))]
    #[inline]
    pub(crate) fn clock(&self) -> MonoClock {
        self.clock
    }

    /// Sample the current [`MonoTime`] on this pool's monotonic timeline.
    #[cfg(any(test, feature = "__fuzz"))]
    #[inline]
    pub(crate) fn now(&self) -> MonoTime {
        self.clock.now()
    }

    pub(crate) fn discovery_activity(&self) -> impl Fn(&PoolOrigin, MonoTime) -> bool + use<B> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .discovery_activity()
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
            inner.physical.set_idle_limit(max_idle_per_host);
        }
        self
    }

    /// Set the idle timeout for pooled connections.
    pub(crate) fn with_idle_timeout(self, idle_timeout: Duration) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.idle_timeout = idle_timeout;
            inner.physical.set_idle_timeout(idle_timeout);
        }
        self
    }

    /// Set the maximum lifetime for pooled connections.
    pub(crate) fn with_max_lifetime(self, max_lifetime: Duration) -> Self {
        if let Ok(mut inner) = self.inner.lock() {
            inner.max_lifetime = Some(max_lifetime);
            inner.physical.set_max_lifetime(Some(max_lifetime));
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
        let mut effects = Effects::default();
        let result = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            // begin_tcp only reserves metadata. Dialing, wakers and retirement
            // effects run after releasing the pool locks.
            let dials = inner.physical.begin_tcp(key, &mut effects)?;
            *inner.active.entry(key.clone()).or_default() += 1;
            Ok((
                dials,
                ActiveReservation::new(Arc::downgrade(&self.inner), key.clone()),
            ))
        };
        effects.run();
        result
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

    #[cfg(all(
        test,
        any(feature = "tokio", feature = "smol", feature = "compio"),
        feature = "http3",
        feature = "rustls"
    ))]
    pub(crate) fn retire_physical_for_test(&self, id: PhysicalId) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .retire(id);
    }

    /// Transfer a fresh-connection reservation onto the pooled connection so
    /// check-in or drop releases the active slot exactly once.
    pub(crate) fn attach_active_reservation(
        &self,
        connection: &mut PooledConnection<B>,
        reservation: &mut ActiveReservation<B>,
    ) {
        if let Some(mut key) = reservation.disarm() {
            if connection.is_h1()
                && let Some(id) = connection.physical_id
            {
                let mut effects = Effects::default();
                {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(owner) = key.h1_reuse_protocol()
                        && owner != key.protocol
                    {
                        decrement_active(&mut inner, &key);
                        key.protocol = owner;
                        *inner.active.entry(key.clone()).or_default() += 1;
                    }
                    inner.physical.attach_h1(id, &key, &mut effects);
                }
                effects.run();
            }
            connection.pool = Arc::downgrade(&self.inner);
            connection.key = Some(key);
        }
    }

    /// Keep the reservation and request key aligned with the H1 sender owner.
    pub(crate) fn attach_tcp(
        &self,
        key: &mut PoolKey,
        conn: &mut PooledConnection<B>,
        active: &mut ActiveReservation<B>,
    ) {
        self.attach_active_reservation(conn, active);
        if let Some(owner) = &conn.key {
            key.protocol = owner.protocol;
        }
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
    #[cfg(any(test, feature = "__bench", feature = "__fuzz"))]
    pub(crate) fn without_reaper(self) -> Self {
        self.inner.reaper_spawned.store(true, Ordering::Relaxed);
        self
    }

    /// Returns the configured idle timeout for this pool.
    #[cfg(test)]
    pub(crate) fn idle_timeout(&self) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .idle_timeout
    }

    /// Returns the configured maximum connection lifetime for this pool.
    #[cfg(test)]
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
    #[cfg(any(test, feature = "__fuzz", feature = "__bench"))]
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
        let mut effects = Effects::default();
        let result = {
            let mut inner = self.inner.lock().ok()?;
            self.checkout_locked(
                &mut inner,
                key,
                |conn| conn.member.is_none() && matches(conn),
                &mut retired,
                &mut effects,
            )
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
        counters: &PoolCounters,
        key: &PoolKey,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) {
        let mut meta = CacheMetadata::new(inner.cache_policy(), counters, &mut inner.san_index);
        inner.physical.offer_cached_h1(
            key,
            &inner.this,
            &mut meta,
            &mut inner.next_expiry,
            retired,
            effects,
        );
    }

    fn checkout_locked(
        &self,
        inner: &mut PoolInner<B>,
        key: &PoolKey,
        matches: impl Fn(&PooledConnection<B>) -> bool,
        retired: &mut Vec<RetiredIdle<B>>,
        effects: &mut Effects<PooledConnection<B>>,
    ) -> Option<PooledConnection<B>> {
        let mut ctx = CacheCheckout {
            pool_weak: &inner.this,
            meta: CacheMetadata::new(
                inner.cache_policy(),
                &self.inner.counters,
                &mut inner.san_index,
            ),
            active: &mut inner.active,
            next_expiry: &mut inner.next_expiry,
            matches,
            exchange_limit: |version| self.exchange_limit(version),
        };
        inner
            .physical
            .checkout_cached(key, &mut ctx, retired, effects)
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
        pool: &Arc<PoolShared<B>>,
        key: PoolKey,
        mut connection: PooledConnection<B>,
        previous_idle_since: Option<MonoTime>,
    ) {
        let mut guard = pool.lock().unwrap_or_else(|error| error.into_inner());
        let inner = &mut *guard;

        // Release the active slot and disarm Drop's accounting.
        if let Some(active_key) = connection.key.take() {
            decrement_active(inner, &active_key);
        }
        connection.pool = Weak::new();

        let max = inner.max_idle_per_host;
        let multiplexed = connection.exchange_budget.is_some();
        let now = inner.now();
        let since = previous_idle_since.unwrap_or(now);
        let expired = connection
            .lifetime_deadline(inner.max_lifetime)
            .is_some_and(|end| now >= end);
        if expired || (multiplexed && !connection.is_ready()) {
            // Busy multiplexed senders and FIFO handoffs allow reuse at idle limit zero.
            if expired && (max != 0 || multiplexed || connection.physical_id.is_some()) {
                Expiry::Lifetime.record(&pool.counters);
            }
            let retired = RetiredIdle::new(connection, &inner.physical);
            drop(guard);
            retired.dispose();
            return;
        }
        // Only an H1 handoff carries its idle age back into the pool.
        // An H2 sender can lack an exchange budget and still serve aliases.
        let expired_handoff = previous_idle_since.is_some()
            && connection.is_h1()
            && since
                .checked_add(inner.idle_timeout)
                .is_some_and(|end| now >= end);
        let zero_idle = inner.idle_timeout.is_zero() && now >= since;
        if !multiplexed && (zero_idle || expired_handoff) {
            Expiry::Idle.record(&pool.counters);
            let retired = RetiredIdle::new(connection, &inner.physical);
            drop(guard);
            retired.dispose();
            return;
        }
        let mut effects = Effects::default();
        let mut meta =
            CacheMetadata::new(inner.cache_policy(), &pool.counters, &mut inner.san_index);
        let outcome = inner.physical.checkin_cached(
            pool,
            key,
            connection,
            since,
            now,
            &mut meta,
            &mut inner.next_expiry,
            #[cfg(feature = "rustls")]
            &mut inner.rejected_aliases,
            &mut effects,
        );
        drop(guard);
        match outcome {
            CheckinResult::Transferred => {
                effects.run();
            }
            CheckinResult::Retire(retired) => {
                retired.dispose();
                effects.run();
            }
            CheckinResult::Cached {
                admitted,
                displaced,
                evicted,
            } => {
                effects.run();
                if let Some(change) = admitted {
                    change.dispatch();
                }
                for entry in displaced.into_iter().chain(evicted) {
                    entry.dispose();
                }
            }
        }
    }

    // A fresh-only or differently keyed waiter can use a fully idle
    // transport's physical slot after disposal. Never close a live exchange.
    fn take_spare(
        inner: &mut PoolInner<B>,
        key: &PoolKey,
        demand: SpareDemand,
    ) -> Option<RetiredIdle<B>> {
        inner.max_active_per_host?;
        inner.physical.take_spare(key, &mut inner.san_index, demand)
    }

    /// Attach exchange accounting and reserve the initial stream permit on
    /// `base` without spawning the pool reconciliation watcher yet.
    pub(crate) fn attach_exchange_budget(
        &self,
        key: &PoolKey,
        base: &mut PooledConnection<B>,
        reusable: bool,
    ) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let version = base.version();
        let group = base
            .task_group
            .as_ref()
            .unwrap_or_else(|| unreachable!("registered multiplexed driver"))
            .clone();
        let id = base.physical_id;
        let h2_transport = match &base.conn {
            HttpConnection::H2(h2) => Some(H2BudgetHandle {
                control: Arc::clone(h2.control()),
                keep_alive: Some(h2.keep_alive()),
            }),
            _ => None,
        };
        let (budget, first) = ExchangeBudget::new(
            version,
            inner.clock,
            group,
            h2_transport,
            self.exchange_limit(version),
            base.lifetime_deadline(inner.max_lifetime),
            inner.idle_timeout,
            (inner.max_idle_per_host == 0).then(|| inner.physical.latest_ticket()),
        );
        if !reusable {
            budget.withdraw();
        }
        if let Some(id) = id {
            inner.physical.track_budget(id, key, budget.clone());
        }
        drop(inner);
        base.exchange_budget = Some(budget);
        base.active_stream_permit = Some(first);
    }

    /// Build the pool reconciliation watcher for a multiplexed connection that
    /// already has an attached [`ExchangeBudget`] via [`Self::attach_exchange_budget`].
    pub(crate) fn watch_exchanges(
        &self,
        key: &PoolKey,
        base: &PooledConnection<B>,
    ) -> impl Future<Output = ()> + use<B> {
        let group = base
            .task_group
            .as_ref()
            .unwrap_or_else(|| unreachable!("registered multiplexed driver"))
            .clone();
        let budget = base
            .exchange_budget
            .as_ref()
            .unwrap_or_else(|| unreachable!("attached exchange budget"))
            .clone();
        let id = base.physical_id;
        let pool = Arc::downgrade(&self.inner);
        let key = key.clone();
        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_closed = match &base.conn {
            HttpConnection::H3(h3) => Some(h3.admission_closed()),
            _ => None,
        };
        async move {
            // GOAWAY or natural transport close can stop admission while the
            // single-task H2Driver is finishing its terminal close/observe_closed.
            let mut stopped = pin!(async {
                if let Some(control) = &budget.h2_control {
                    let _ = race_deadline(group.drained(), control.admission_closed()).await;
                    return;
                }
                #[cfg(all(feature = "http3", feature = "rustls"))]
                if let Some(closed) = h3_closed {
                    let _ = race_deadline(group.drained(), closed).await;
                    return;
                }
                group.drained().await;
            });
            loop {
                let closed = race_deadline(budget.change(), stopped.as_mut())
                    .await
                    .is_none();
                if closed {
                    if budget.h2_control.is_some() {
                        budget.withdraw_transport();
                    } else {
                        budget.withdraw();
                        budget.close_if_unused();
                    }
                }
                let withdraw = closed || !budget.accepting();
                let Some(pool) = pool.upgrade() else { break };
                let mut effects = Effects::default();
                let retired = {
                    let mut inner = pool.lock().unwrap_or_else(|e| e.into_inner());
                    let inner = &mut *inner;
                    let mut meta = CacheMetadata::new(
                        inner.cache_policy(),
                        &pool.counters,
                        &mut inner.san_index,
                    );
                    let retired = inner.physical.reconcile_multiplex_cache(
                        &key,
                        id,
                        &budget,
                        withdraw,
                        &mut meta,
                        &mut inner.next_expiry,
                        &mut effects,
                    );
                    retired.or_else(|| Self::take_spare(inner, &key, SpareDemand::Queued))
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

    /// Install a single notifier on the establishing runtime. Send-body and
    /// tunnel destructors may run elsewhere, including for Local dispatch.
    pub(crate) fn track_exchanges(
        &self,
        key: &PoolKey,
        base: &mut PooledConnection<B>,
        reusable: bool,
    ) -> impl Future<Output = ()> + use<B> {
        self.attach_exchange_budget(key, base, reusable);
        self.watch_exchanges(key, base)
    }

    /// Record a checkout hit (pool reuse) at the request level.
    pub(crate) fn record_checkout_hit(&self) {
        self.inner
            .counters
            .checkout_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a coalesced checkout hit at the request level.
    pub(crate) fn record_checkout_coalesced_hit(&self) {
        self.inner
            .counters
            .checkout_coalesced_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkout miss (fresh connection required) at the request level.
    pub(crate) fn record_checkout_miss(&self) {
        self.inner
            .counters
            .checkout_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a stale reuse retry at the request level.
    pub(crate) fn record_stale_reuse_retry(&self) {
        self.inner
            .counters
            .stale_reuse_retries
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Take a snapshot of pool statistics.
    pub(crate) fn snapshot(&self) -> PoolStats {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let counters = self.inner.counters.snapshot();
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
        let mut effects = Effects::default();
        let removed = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let inner = &mut *guard;
            inner
                .physical
                .evict_key(key, &mut inner.san_index, &mut effects)
        };
        effects.run();
        for entry in removed {
            entry.dispose();
        }
    }

    #[cfg(test)]
    pub(crate) fn is_reaper_spawned(&self) -> bool {
        self.inner.reaper_spawned.load(Ordering::Acquire)
    }

    pub(crate) fn ensure_reaper<R: RuntimePoll>(&self)
    where
        B: Send,
    {
        self.clock.assert_runtime::<R>();
        if !self.inner.reaper_spawned.load(Ordering::Relaxed)
            && !self.inner.reaper_spawned.swap(true, Ordering::AcqRel)
        {
            R::spawn_send(self.reaper::<R>());
        }
    }

    #[cfg(any(
        all(test, any(feature = "tokio", feature = "smol", feature = "compio")),
        feature = "__fuzz"
    ))]
    fn prune_expired(
        inner: &mut PoolInner<B>,
        counters: &PoolCounters,
        retired: &mut Vec<RetiredIdle<B>>,
    ) {
        let now = inner.now();
        let mut meta = CacheMetadata::new(inner.cache_policy(), counters, &mut inner.san_index);
        inner.next_expiry = None;
        inner
            .physical
            .prune_expired(now, &mut meta, &mut inner.next_expiry, retired);
    }

    #[must_use = "idle connections and waiting requests are not reaped unless this task runs"]
    fn reaper<R: RuntimeCompletion>(&self) -> impl Future<Output = ()> + use<R, B> {
        // A sleeping reaper must not keep the pool alive after its owners drop.
        let clock = self.clock;
        clock.assert_runtime::<R>();
        let inner = Arc::downgrade(&self.inner);
        let reap_idle = self.reap_idle;
        let watch_waiters = self.start_wait_reaper.is_some() && self.max_waiters != 0;
        async move {
            let mut last_sweep: Option<MonoTime> = None;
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
                            .map(|(last, span)| last.saturating_add(span))
                            .map_or(end, |earliest| earliest.max(end))
                    });
                    (sweep, ticket, listener)
                };
                let Some(end) = sweep.into_iter().chain(ticket).min() else {
                    changed.await;
                    continue;
                };
                let mut now = clock.now();
                if now < end {
                    race_deadline(clock.sleep_until::<R>(end), changed).await;
                    now = clock.now();
                    if now < end {
                        continue;
                    }
                }
                let Some(shared) = inner.upgrade() else {
                    return;
                };
                let mut retired = Vec::new();
                let mut effects = Effects::default();
                if sweep.is_some_and(|at| at <= now) {
                    let Ok(mut guard) = shared.lock() else { return };
                    last_sweep = Some(now);
                    let policy = guard.cache_policy();
                    let inner = &mut *guard;
                    let mut meta =
                        CacheMetadata::new(policy, &shared.counters, &mut inner.san_index);
                    inner.next_expiry = None;
                    inner.physical.reap_expired(
                        now,
                        &mut meta,
                        &mut inner.next_expiry,
                        &mut retired,
                        &mut effects,
                    );
                } else if watch_waiters {
                    let physical = shared
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .physical
                        .clone();
                    physical.expire_waiters(now);
                }
                effects.run();
                for entry in retired {
                    entry.dispose();
                }
            }
        }
    }

    /// Ensure the reaper is running on a local (single-threaded) runtime.
    pub(crate) fn ensure_reaper_local<R: RuntimeLocal>(&self) {
        self.clock.assert_runtime::<R>();
        if !self.inner.reaper_spawned.load(Ordering::Relaxed)
            && !self.inner.reaper_spawned.swap(true, Ordering::AcqRel)
        {
            R::spawn_local(self.reaper::<R>());
        }
    }
}

#[cfg(any(
    feature = "__fuzz",
    all(test, any(feature = "tokio", feature = "smol", feature = "compio"))
))]
pub(super) mod fuzz_mock {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    use super::{H2Body, PooledConnection};
    use crate::body::BoxBodySend;
    use crate::core::time::MonoTime;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::runtime::hyper_io::HyperIo;

    struct MockIo {
        read_buf: VecDeque<u8>,
        closed: Arc<AtomicBool>,
    }

    impl PollRead for MockIo {
        fn poll_read(
            &mut self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            if self.read_buf.is_empty() {
                return Poll::Pending;
            }
            let mut copied = 0usize;
            for slot in buf.iter_mut() {
                let Some(byte) = self.read_buf.pop_front() else {
                    break;
                };
                *slot = byte;
                copied += 1;
            }
            Poll::Ready(Ok(ReadStatus::Bytes(copied)))
        }
    }

    impl PollWrite for MockIo {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mock transport closed",
                )));
            }
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    pub(super) struct MockDriver {
        closed: Arc<AtomicBool>,
        conn: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    }

    impl MockDriver {
        pub(super) fn poll_step(&mut self) {
            if let Some(conn) = self.conn.as_mut() {
                let mut cx = Context::from_waker(Waker::noop());
                if conn.as_mut().poll(&mut cx).is_ready() {
                    self.conn = None;
                }
            }
        }

        pub(super) fn close(&mut self) {
            self.closed.store(true, Ordering::Release);
            self.poll_step();
            self.conn = None;
        }
    }

    pub(super) fn make_h1_conn(
        created_at: MonoTime,
    ) -> Option<(PooledConnection<BoxBodySend>, MockDriver)> {
        let closed = Arc::new(AtomicBool::new(false));
        let io = MockIo {
            read_buf: VecDeque::new(),
            closed: Arc::clone(&closed),
        };
        let mut handshake = pin!(hyper::client::conn::http1::handshake::<_, BoxBodySend>(
            HyperIo::new(io)
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Ok((sender, conn))) = handshake.as_mut().poll(&mut cx) else {
            return None;
        };
        let mut driver = MockDriver {
            closed,
            conn: Some(Box::pin(async move {
                let _ = conn.await;
            })),
        };
        driver.poll_step();
        let pooled = PooledConnection::new_h1_with_observation(sender, None, created_at);
        Some((pooled, driver))
    }

    pub(super) fn make_h2_conn(
        created_at: MonoTime,
    ) -> Option<(PooledConnection<BoxBodySend>, MockDriver)> {
        let closed = Arc::new(AtomicBool::new(false));
        // Empty server SETTINGS frame followed by SETTINGS ACK so our H2
        // driver confirms the server preface immediately on its first poll.
        let mut read_buf = VecDeque::with_capacity(18);
        read_buf.extend([
            0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // SETTINGS
            0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, // SETTINGS ACK
        ]);
        let io = MockIo {
            read_buf,
            closed: Arc::clone(&closed),
        };
        let (sender, conn) =
            crate::h2_transport::handshake_with_clock_instance::<_, _, H2Body<BoxBodySend>>(
                crate::h2_transport::FixedH2Clock(created_at),
                io,
                crate::h2_proto::settings::LocalSettings::default(),
            );
        let mut driver = MockDriver {
            closed,
            conn: Some(Box::pin(conn)),
        };
        driver.poll_step();
        driver.poll_step();
        let pooled = PooledConnection::new_h2_with_observation(sender, None, created_at);
        Some((pooled, driver))
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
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
    use crate::body::BoxBodySend;

    fn key(host: &str) -> PoolKey {
        PoolKey::new(
            Scheme::HTTP,
            host.parse::<Authority>().expect("valid authority"),
        )
    }

    #[test]
    fn checkout_returns_none_on_empty_pool() {
        let pool = ConnectionPool::<BoxBodySend>::new()
            .without_reaper()
            .with_max_idle_per_host(8)
            .with_idle_timeout(Duration::from_secs(30));
        assert!(pool.checkout(&key("example.com:80")).is_none());
    }

    /// When the mutex is poisoned, checkout should return None rather than panic.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkout_returns_none_on_poisoned_mutex() {
        let pool = ConnectionPool::<BoxBodySend>::new()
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

    /// When the mutex is poisoned, checkout_coalesced should return None.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn checkout_coalesced_returns_none_on_poisoned_mutex() {
        let pool = ConnectionPool::<BoxBodySend>::new()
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

    #[test]
    fn pool_host_layout_and_canonicalization_invariants() {
        use std::collections::hash_map::DefaultHasher;

        assert!(
            std::mem::size_of::<PoolHost>() <= std::mem::size_of::<String>(),
            "PoolHost should not exceed String size"
        );

        let hash_of = |origin: &PoolOrigin| {
            let mut hasher = DefaultHasher::new();
            origin.hash(&mut hasher);
            hasher.finish()
        };

        // IPv4 & IPv6 canonicalization without heap allocation.
        let v4 = PoolOrigin::new(Scheme::HTTP, &"127.0.0.1:8080".parse().unwrap());
        assert!(matches!(v4.host, PoolHost::Ip(IpAddr::V4(_))));
        assert_eq!(v4.authority(), "127.0.0.1:8080");

        let v6_short = PoolOrigin::new(Scheme::HTTPS, &"[::1]:443".parse().unwrap());
        let v6_long = PoolOrigin::new(Scheme::HTTPS, &"[0:0:0:0:0:0:0:1]".parse().unwrap());
        assert!(matches!(v6_short.host, PoolHost::Ip(IpAddr::V6(_))));
        assert_eq!(v6_short, v6_long);
        assert_eq!(hash_of(&v6_short), hash_of(&v6_long));
        assert_eq!(v6_short.authority(), "[::1]:443");

        // Inline short domains (<= 22 bytes), including digit-prefixed names.
        let short_upper = PoolOrigin::new(Scheme::HTTPS, &"Origin.Example.COM".parse().unwrap());
        let short_lower =
            PoolOrigin::new(Scheme::HTTPS, &"origin.example.com:443".parse().unwrap());
        assert!(matches!(short_upper.host, PoolHost::Inline { .. }));
        assert_eq!(short_upper, short_lower);
        assert_eq!(hash_of(&short_upper), hash_of(&short_lower));
        assert_eq!(short_upper.authority(), "origin.example.com:443");

        let digit_domain = PoolOrigin::new(Scheme::HTTP, &"123.example.com".parse().unwrap());
        assert!(matches!(digit_domain.host, PoolHost::Inline { .. }));
        assert_eq!(digit_domain.authority(), "123.example.com:80");

        // Longer domains (> 22 bytes) share Heap(Arc<str>) canonically.
        let long_upper = PoolOrigin::new(
            Scheme::HTTPS,
            &"Very-Long-Subdomain.Example.COM:8443".parse().unwrap(),
        );
        let long_lower = PoolOrigin::new(
            Scheme::HTTPS,
            &"very-long-subdomain.example.com:8443".parse().unwrap(),
        );
        assert!(matches!(long_upper.host, PoolHost::Heap(_)));
        assert_eq!(long_upper, long_lower);
        assert_eq!(hash_of(&long_upper), hash_of(&long_lower));
        assert_eq!(
            long_upper.authority(),
            "very-long-subdomain.example.com:8443"
        );

        // Custom PoolKey::Hash must agree with PartialEq across all key fields.
        let key_hash = |k: &PoolKey| {
            let mut hasher = DefaultHasher::new();
            k.hash(&mut hasher);
            hasher.finish()
        };
        let k_http_a = PoolKey::new(Scheme::HTTP, "127.0.0.1".parse().unwrap());
        let k_http_b = PoolKey::new(Scheme::HTTP, "127.0.0.1:80".parse().unwrap());
        assert_eq!(k_http_a, k_http_b);
        assert_eq!(key_hash(&k_http_a), key_hash(&k_http_b));

        let custom_scheme: Scheme = "ws".parse().unwrap();
        let k_custom_a = PoolKey::new(custom_scheme.clone(), "Example.COM:9000".parse().unwrap());
        let k_custom_b = PoolKey::new(custom_scheme, "example.com:9000".parse().unwrap());
        assert_eq!(k_custom_a, k_custom_b);
        assert_eq!(key_hash(&k_custom_a), key_hash(&k_custom_b));

        let mut k_forced = k_http_a.clone();
        k_forced.forced_addr = Some("127.0.0.1:8080".parse().unwrap());
        assert_ne!(k_http_a, k_forced);

        let mut k_h3 = k_http_a.clone();
        k_h3.h3_endpoint = Some(("alt.example".to_owned(), 443));
        assert_ne!(k_http_a, k_h3);

        let mut k_tcp_target = k_http_a.clone();
        k_tcp_target.tcp_target = Some(("edge.example".to_owned(), 8443));
        assert_ne!(k_http_a, k_tcp_target);
        let mut k_tcp_target_same = k_http_b.clone();
        k_tcp_target_same.tcp_target = Some(("edge.example".to_owned(), 8443));
        assert_eq!(k_tcp_target, k_tcp_target_same);
        assert_eq!(key_hash(&k_tcp_target), key_hash(&k_tcp_target_same));
        let mut k_tcp_target_other_port = k_tcp_target.clone();
        k_tcp_target_other_port.tcp_target = Some(("edge.example".to_owned(), 9443));
        assert_ne!(k_tcp_target, k_tcp_target_other_port);

        // Verify distinct `tcp_target` values also segregate physical capacity
        // slots in `CapacityKey` (a cap of 1 on origin does not block an
        // alternate service-binding TCP target, and vice versa).
        let cap_pool = ConnectionPool::<BoxBodySend>::new()
            .without_reaper()
            .with_max_active_per_host(NonZeroUsize::new(1));
        let _origin_slot = cap_pool
            .reserve_tcp(&k_http_a)
            .expect("origin slot available");
        let _edge_slot = cap_pool
            .reserve_tcp(&k_tcp_target)
            .expect("distinct tcp_target must have its own physical capacity domain");
        let _other_port_slot = cap_pool
            .reserve_tcp(&k_tcp_target_other_port)
            .expect("distinct tcp_target port must have its own physical capacity domain");
        assert!(
            cap_pool.reserve_tcp(&k_tcp_target_same).is_err(),
            "same tcp_target must share the physical capacity cap of 1"
        );

        for hint in [
            ProtocolHint::Auto,
            ProtocolHint::AutoHttp1,
            ProtocolHint::Http1,
            ProtocolHint::Http2,
            ProtocolHint::Http3,
            ProtocolHint::H2c,
            ProtocolHint::AdaptiveH2c,
        ] {
            let a = PoolKey::with_hint(Scheme::HTTPS, "Example.COM".parse().unwrap(), hint);
            let b = PoolKey::with_hint(Scheme::HTTPS, "example.com:443".parse().unwrap(), hint);
            assert_eq!(a, b);
            assert_eq!(key_hash(&a), key_hash(&b));
        }
    }
}
