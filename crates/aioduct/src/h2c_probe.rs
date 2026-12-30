use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use http::uri::{Authority, Scheme};

use crate::clock::LazyMonoClock;
#[cfg(test)]
use crate::clock::MonoClock;
use crate::core::time::MonoTime;
use crate::pool::ProxyRoute;

const DEFAULT_PROBE_TTL: Duration = Duration::from_secs(300);
const EXPIRED_EVICTION_THRESHOLD: usize = 64;
const MAX_CACHE_ENTRIES: usize = 1024;

#[derive(Clone, Copy)]
enum H2cCapability {
    SupportsH2c,
    H1Only,
}

impl H2cCapability {
    const fn rank(capability: Option<Self>) -> u8 {
        match capability {
            None => 0,
            Some(Self::H1Only) => 1,
            Some(Self::SupportsH2c) => 2,
        }
    }
}

fn normalize_scheme(scheme: Scheme) -> Scheme {
    match scheme.as_str() {
        value if value.eq_ignore_ascii_case("http") => Scheme::HTTP,
        value if value.eq_ignore_ascii_case("https") => Scheme::HTTPS,
        value if value.bytes().any(|byte| byte.is_ascii_uppercase()) => {
            value.to_ascii_lowercase().parse().unwrap_or(scheme)
        }
        _ => scheme,
    }
}

fn normalize_host(host: &str) -> String {
    let literal = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    match literal.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        Err(_) => host.to_ascii_lowercase(),
    }
}

struct H2cEndpointState {
    generation: u64,
    active_generation: u64,
    capability: Option<H2cCapability>,
    observed_at: MonoTime,
    active_probes: usize,
    active_fallbacks: usize,
}

struct H2cProbeCacheState {
    endpoints: HashMap<H2cEndpointKey, H2cEndpointState>,
    next_generation: u64,
}

/// Identity of the transport path whose h2c capability was probed.
///
/// Capability belongs to the effective route and endpoint, not merely to the
/// origin authority: a direct address, a forced address, and a proxy route can
/// reach different HTTP implementations for the same URI.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct H2cProbeKey {
    scheme: Scheme,
    host: String,
    port: Option<u16>,
    proxy_route: ProxyRoute,
    forced_addr: Option<SocketAddr>,
}

impl H2cProbeKey {
    //= references/rfc/rfc9113.txt#section-3
    //# HTTP/2 uses the "http" and "https" URI schemes defined in Section 4.2
    //# of [HTTP], with the same default port numbers as HTTP/1.1 [HTTP/1.1].
    //# These URIs do not include any indication about what HTTP versions an
    //# upstream server (the immediate peer to which the client wishes to
    //# establish a connection) supports.
    pub(crate) fn new(
        scheme: Scheme,
        authority: Authority,
        proxy_route: ProxyRoute,
        forced_addr: Option<SocketAddr>,
    ) -> Self {
        let scheme = normalize_scheme(scheme);
        let port = authority.port_u16().or_else(|| {
            if scheme == Scheme::HTTP {
                Some(80)
            } else if scheme == Scheme::HTTPS {
                Some(443)
            } else {
                None
            }
        });
        Self {
            scheme,
            host: normalize_host(authority.host()),
            port,
            proxy_route,
            forced_addr,
        }
    }

    fn is_cleartext_http(&self) -> bool {
        self.scheme == Scheme::HTTP
    }

    pub(crate) fn endpoint(&self, remote_addr: SocketAddr) -> H2cEndpointKey {
        H2cEndpointKey {
            route: self.clone(),
            member_generation: None,
            remote_addr,
            proxy_targets: None,
        }
    }

    pub(crate) fn proxy_endpoint(
        &self,
        remote_addr: SocketAddr,
        first_target_addr: Option<SocketAddr>,
        second_target_addr: Option<SocketAddr>,
    ) -> H2cEndpointKey {
        H2cEndpointKey {
            route: self.clone(),
            member_generation: None,
            remote_addr,
            proxy_targets: Some(H2cProxyTargets {
                first_target_addr,
                second_target_addr,
            }),
        }
    }
}

/// One concrete network endpoint reached for an adaptive h2c route.
///
/// DNS and proxy endpoints behind one authority can have different protocol
/// capabilities during deployments. Keeping every locally known address in the
/// path prevents observations from one tunneled endpoint overwriting another.
//= references/rfc/rfc9113.txt#section-3.3
//# Without additional information, prior support for HTTP/2 is not a
//# strong signal that a given server will support HTTP/2 for future
//# connections.  For example, it is possible for server configurations
//# to change, for configurations to differ between instances in
//# clustered servers, or for network conditions to change.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct H2cEndpointKey {
    route: H2cProbeKey,
    member_generation: Option<u64>,
    remote_addr: SocketAddr,
    proxy_targets: Option<H2cProxyTargets>,
}

impl H2cEndpointKey {
    pub(crate) fn for_generation(mut self, generation: Option<u64>) -> Self {
        self.member_generation = generation;
        self
    }
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct H2cProxyTargets {
    first_target_addr: Option<SocketAddr>,
    second_target_addr: Option<SocketAddr>,
}

enum ProbePhase {
    Probing,
    FallingBack,
    Finished,
}

/// Ownership token for one observation of a concrete adaptive-h2c endpoint.
///
/// Overlapping probes share a generation so current confirmed H2 evidence wins
/// over a concurrent H1 fallback regardless of start or completion order. An
/// expired observation or later non-overlapping generation can still observe a
/// genuine capability change.
pub(crate) struct H2cProbeToken {
    key: H2cEndpointKey,
    generation: u64,
    cache: Weak<Mutex<H2cProbeCacheState>>,
    phase: ProbePhase,
}

impl H2cProbeToken {
    fn detached(key: H2cEndpointKey) -> Self {
        Self {
            key,
            generation: 0,
            cache: Weak::new(),
            phase: ProbePhase::Finished,
        }
    }
}

impl Drop for H2cProbeToken {
    fn drop(&mut self) {
        if matches!(self.phase, ProbePhase::Finished) {
            return;
        }
        let Some(cache) = self.cache.upgrade() else {
            return;
        };
        let Ok(mut state) = cache.lock() else {
            return;
        };
        H2cProbeCache::finish_probe(&mut state, self);
    }
}

//= references/rfc/rfc9113.txt#section-3.1
//# *  The "h2c" string was previously used as a token for use in the
//#    HTTP Upgrade mechanism's Upgrade header field (Section 7.8 of
//#    [HTTP]).  This usage was never widely deployed and is deprecated
//#    by this document.  The same applies to the HTTP2-Settings header
//#    field, which was used with the upgrade to "h2c".
pub(crate) enum H2cProbeAction {
    UseH1,
    Probe(Box<H2cProbeToken>),
}

/// Caches per-route h2c capability probe results.
///
/// When using adaptive h2c, the first request to an unknown route endpoint
/// attempts an HTTP/2 prior-knowledge handshake. A successful probe caches h2c;
/// a confirmed HTTP/1 response caches h1-only. Subsequent requests to that same
/// route endpoint skip the probe.
#[derive(Clone)]
pub(crate) struct H2cProbeCache {
    inner: Arc<Mutex<H2cProbeCacheState>>,
    ttl: Duration,
    clock: LazyMonoClock,
}

impl H2cProbeCache {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::new_with_clock(MonoClock::system())
    }

    pub(crate) fn new_with_clock(clock: impl Into<LazyMonoClock>) -> Self {
        Self::with_ttl_and_clock(DEFAULT_PROBE_TTL, clock)
    }

    #[cfg(test)]
    pub(crate) fn with_ttl(ttl: Duration) -> Self {
        Self::with_ttl_and_clock(ttl, MonoClock::system())
    }

    pub(crate) fn with_ttl_and_clock(ttl: Duration, clock: impl Into<LazyMonoClock>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(H2cProbeCacheState {
                endpoints: HashMap::new(),
                next_generation: 1,
            })),
            ttl,
            clock: clock.into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: impl Into<LazyMonoClock>) -> Self {
        self.clock = clock.into();
        self
    }

    /// Returns `Some(true)` if h2c is known, `Some(false)` if h1-only, `None` if unknown/expired.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn lookup_endpoint(&self, key: &H2cEndpointKey) -> Option<bool> {
        if !key.route.is_cleartext_http() {
            return None;
        }
        let Ok(state) = self.inner.lock() else {
            return None;
        };
        let entry = state.endpoints.get(key)?;
        if self
            .clock
            .now()
            .saturating_duration_since(entry.observed_at)
            >= self.ttl
        {
            return None;
        }
        entry
            .capability
            .map(|capability| matches!(capability, H2cCapability::SupportsH2c))
    }

    /// A queued follower may share a rejection only while the fallback is
    /// in flight or confirmed. A failed redial, newer probe or H2 success
    /// invalidates the shortcut, even when DNS returns the same address.
    pub(crate) fn can_follow_h1(&self, endpoint: &H2cEndpointKey) -> bool {
        if !endpoint.route.is_cleartext_http() {
            return false;
        }
        let Ok(state) = self.inner.lock() else {
            return false;
        };
        let Some(entry) = state.endpoints.get(endpoint) else {
            return false;
        };
        self.clock
            .now()
            .saturating_duration_since(entry.observed_at)
            < self.ttl
            && entry.generation == entry.active_generation
            && match entry.capability {
                Some(H2cCapability::SupportsH2c) => false,
                Some(H2cCapability::H1Only) => true,
                None => entry.active_fallbacks > 0,
            }
    }

    //= references/rfc/rfc9113.txt#section-3
    //# The means by which support for HTTP/2 is determined is different for
    //# "http" and "https" URIs.  Discovery for "https" URIs is described in
    //# Section 3.2.  HTTP/2 support for "http" URIs can only be discovered
    //# by out-of-band means and requires prior knowledge of the support as
    //# described in Section 3.3.
    //
    //= references/rfc/rfc9113.txt#section-3.3
    //# A client that knows that a server supports HTTP/2 can establish a TCP
    //# connection and send the connection preface (Section 3.4) followed by
    //# HTTP/2 frames.  Servers can identify these connections by the
    //# presence of the connection preface.  This only affects the
    //# establishment of HTTP/2 connections over cleartext TCP; HTTP/2
    //# connections over TLS MUST use protocol negotiation in TLS [TLS-ALPN].
    pub(crate) fn begin_endpoint_probe(&self, key: H2cEndpointKey) -> H2cProbeAction {
        if !key.route.is_cleartext_http() {
            return H2cProbeAction::Probe(Box::new(H2cProbeToken::detached(key)));
        }
        let Ok(mut state) = self.inner.lock() else {
            return H2cProbeAction::Probe(Box::new(H2cProbeToken::detached(key)));
        };
        let now = self.clock.now();
        if state.endpoints.get(&key).is_some_and(|entry| {
            entry.active_probes == 0
                && now.saturating_duration_since(entry.observed_at) < self.ttl
                && matches!(entry.capability, Some(H2cCapability::H1Only))
        }) {
            return H2cProbeAction::UseH1;
        }

        Self::evict_for_insert(&mut state, &key, self.ttl, now);
        let active_generation = state
            .endpoints
            .get(&key)
            .and_then(|entry| (entry.active_probes > 0).then_some(entry.active_generation));
        let generation = active_generation.unwrap_or_else(|| {
            let generation = state.next_generation;
            state.next_generation = state.next_generation.wrapping_add(1).max(1);
            generation
        });
        let entry = state
            .endpoints
            .entry(key.clone())
            .or_insert_with(|| H2cEndpointState {
                generation: 0,
                active_generation: generation,
                capability: None,
                observed_at: now,
                active_probes: 0,
                active_fallbacks: 0,
            });
        if entry.active_probes == 0 {
            entry.active_generation = generation;
        }
        entry.active_probes += 1;
        drop(state);

        H2cProbeAction::Probe(Box::new(H2cProbeToken {
            key,
            generation,
            cache: Arc::downgrade(&self.inner),
            phase: ProbePhase::Probing,
        }))
    }

    pub(crate) fn confirm_h2c_endpoint(&self, token: H2cProbeToken) {
        self.complete_probe(token, Some(H2cCapability::SupportsH2c));
    }

    pub(crate) fn reject_h2c_endpoint(&self, token: &mut H2cProbeToken) {
        if matches!(token.phase, ProbePhase::Finished) {
            return;
        }
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if let Some(entry) = state.endpoints.get_mut(&token.key)
            && matches!(token.phase, ProbePhase::Probing)
        {
            token.phase = ProbePhase::FallingBack;
            entry.active_fallbacks += 1;
        }
        Self::publish_observation(&mut state, token, None, self.ttl, self.clock.now());
    }

    pub(crate) fn confirm_h1_endpoint(&self, token: H2cProbeToken) {
        self.complete_probe(token, Some(H2cCapability::H1Only));
    }

    fn complete_probe(&self, mut token: H2cProbeToken, capability: Option<H2cCapability>) {
        if matches!(token.phase, ProbePhase::Finished) {
            return;
        }
        if let Ok(mut state) = self.inner.lock() {
            Self::publish_observation(&mut state, &token, capability, self.ttl, self.clock.now());
            Self::finish_probe(&mut state, &token);
        }
        token.phase = ProbePhase::Finished;
    }

    fn publish_observation(
        state: &mut H2cProbeCacheState,
        token: &H2cProbeToken,
        capability: Option<H2cCapability>,
        ttl: Duration,
        now: MonoTime,
    ) {
        let Some(entry) = state.endpoints.get_mut(&token.key) else {
            return;
        };
        if token.generation < entry.generation {
            return;
        }
        if token.generation == entry.generation
            && now.saturating_duration_since(entry.observed_at) < ttl
            && H2cCapability::rank(capability) < H2cCapability::rank(entry.capability)
        {
            return;
        }
        entry.generation = token.generation;
        entry.capability = capability;
        entry.observed_at = now;
    }

    fn finish_probe(state: &mut H2cProbeCacheState, token: &H2cProbeToken) {
        let should_remove = {
            let Some(entry) = state.endpoints.get_mut(&token.key) else {
                return;
            };
            if matches!(token.phase, ProbePhase::FallingBack) {
                debug_assert!(entry.active_fallbacks > 0);
                entry.active_fallbacks = entry.active_fallbacks.saturating_sub(1);
            }
            debug_assert!(entry.active_probes > 0);
            entry.active_probes = entry.active_probes.saturating_sub(1);
            entry.active_probes == 0 && entry.capability.is_none()
        };
        if should_remove {
            state.endpoints.remove(&token.key);
        }
    }

    fn evict_for_insert(
        state: &mut H2cProbeCacheState,
        key: &H2cEndpointKey,
        ttl: Duration,
        now: MonoTime,
    ) {
        if state.endpoints.len() > EXPIRED_EVICTION_THRESHOLD {
            state.endpoints.retain(|_, entry| {
                entry.active_probes > 0 || now.saturating_duration_since(entry.observed_at) < ttl
            });
        }
        if state.endpoints.len() < MAX_CACHE_ENTRIES || state.endpoints.contains_key(key) {
            return;
        }
        let excess = state.endpoints.len() - MAX_CACHE_ENTRIES + 1;
        if excess == 1 {
            if let Some(oldest_key) = state
                .endpoints
                .iter()
                .filter(|(_, entry)| entry.active_probes == 0)
                .min_by_key(|(_, entry)| entry.observed_at)
                .map(|(entry_key, _)| entry_key.clone())
            {
                state.endpoints.remove(&oldest_key);
            }
            return;
        }
        let mut inactive: Vec<(MonoTime, H2cEndpointKey)> = state
            .endpoints
            .iter()
            .filter(|(_, entry)| entry.active_probes == 0)
            .map(|(entry_key, entry)| (entry.observed_at, entry_key.clone()))
            .collect();
        inactive.sort_unstable_by_key(|(observed_at, _)| *observed_at);
        for (_, entry_key) in inactive.into_iter().take(excess) {
            state.endpoints.remove(&entry_key);
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use http::uri::{Authority, Scheme};

    use super::{
        H2cEndpointKey, H2cProbeAction, H2cProbeCache, H2cProbeKey, H2cProbeToken,
        MAX_CACHE_ENTRIES,
    };
    use crate::clock::MonoClock;
    use crate::core::time::MonoTime;
    use crate::pool::ProxyRoute;

    thread_local! {
        static H2C_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn fuzz_now() -> MonoTime {
        H2C_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        H2C_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
    }

    fn advance_clock(delta: Duration) {
        H2C_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
        });
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzH2cOp {
        BeginProbe {
            endpoint_idx: u8,
            https: bool,
            use_proxy_targets: bool,
            member_gen: Option<u8>,
        },
        ConfirmH2c {
            token_idx: u8,
        },
        RejectH2c {
            token_idx: u8,
        },
        ConfirmH1 {
            token_idx: u8,
        },
        DropToken {
            token_idx: u8,
        },
        Query {
            endpoint_idx: u8,
            https: bool,
        },
        AdvanceClock {
            ms: u64,
        },
    }

    pub fn assert_cache_drained(cache: &H2cProbeCache) {
        let state = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
        for entry in state.endpoints.values() {
            assert_eq!(
                entry.active_probes, 0,
                "H2cProbeCache leaked {} active_probes after all tokens dropped",
                entry.active_probes
            );
            assert_eq!(
                entry.active_fallbacks, 0,
                "H2cProbeCache leaked {} active_fallbacks after all tokens dropped",
                entry.active_fallbacks
            );
            assert!(
                entry.capability.is_some(),
                "H2cProbeCache retained orphan None-capability entry after all probes finished"
            );
        }
    }

    fn build_endpoint(
        endpoint_idx: u8,
        https: bool,
        use_proxy_targets: bool,
        member_gen: Option<u8>,
    ) -> H2cEndpointKey {
        const AUTHORITIES: &[&str] = &[
            "example.com",
            "EXAMPLE.COM:80",
            "api.example:8080",
            "[::1]:8080",
            "127.0.0.1:80",
        ];
        let scheme = if https { Scheme::HTTPS } else { Scheme::HTTP };
        let auth_str = AUTHORITIES[usize::from(endpoint_idx) % AUTHORITIES.len()];
        let authority = Authority::from_static(auth_str);
        let addr = if endpoint_idx.is_multiple_of(2) {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1 + (endpoint_idx % 8))),
                8080,
            )
        } else {
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    1 + u16::from(endpoint_idx % 8),
                )),
                8080,
            )
        };
        let route = H2cProbeKey::new(scheme, authority, ProxyRoute::DIRECT, None);
        let base = if use_proxy_targets {
            route.proxy_endpoint(addr, Some(addr), None)
        } else {
            route.endpoint(addr)
        };
        base.for_generation(member_gen.map(u64::from))
    }

    pub fn run_h2c_probe_sequence(ttl_ms: u64, ops: &[FuzzH2cOp]) {
        reset_clock();
        let ttl = Duration::from_millis(ttl_ms.clamp(1, 60_000));
        let cache = H2cProbeCache::with_ttl_and_clock(ttl, MonoClock::from_mono_fn(fuzz_now));
        let mut tokens: Vec<H2cProbeToken> = Vec::new();

        for &op in ops.iter().take(64) {
            match op {
                FuzzH2cOp::BeginProbe {
                    endpoint_idx,
                    https,
                    use_proxy_targets,
                    member_gen,
                } => {
                    let key = build_endpoint(endpoint_idx, https, use_proxy_targets, member_gen);
                    match cache.begin_endpoint_probe(key) {
                        H2cProbeAction::UseH1 => {
                            assert!(!https, "HTTPS endpoint must never return UseH1");
                        }
                        H2cProbeAction::Probe(token) => {
                            if tokens.len() < 24 {
                                tokens.push(*token);
                            }
                        }
                    }
                }
                FuzzH2cOp::ConfirmH2c { token_idx } => {
                    if !tokens.is_empty() {
                        let i = usize::from(token_idx) % tokens.len();
                        let token = tokens.swap_remove(i);
                        cache.confirm_h2c_endpoint(token);
                    }
                }
                FuzzH2cOp::RejectH2c { token_idx } => {
                    if !tokens.is_empty() {
                        let i = usize::from(token_idx) % tokens.len();
                        cache.reject_h2c_endpoint(&mut tokens[i]);
                    }
                }
                FuzzH2cOp::ConfirmH1 { token_idx } => {
                    if !tokens.is_empty() {
                        let i = usize::from(token_idx) % tokens.len();
                        let token = tokens.swap_remove(i);
                        cache.confirm_h1_endpoint(token);
                    }
                }
                FuzzH2cOp::DropToken { token_idx } => {
                    if !tokens.is_empty() {
                        let i = usize::from(token_idx) % tokens.len();
                        drop(tokens.swap_remove(i));
                    }
                }
                FuzzH2cOp::Query {
                    endpoint_idx,
                    https,
                } => {
                    let key = build_endpoint(endpoint_idx, https, false, None);
                    let lookup = cache.lookup_endpoint(&key);
                    let follow = cache.can_follow_h1(&key);
                    if https {
                        assert_eq!(lookup, None, "HTTPS endpoint must never be cached");
                        assert!(!follow, "HTTPS endpoint must never allow can_follow_h1");
                    }
                }
                FuzzH2cOp::AdvanceClock { ms } => {
                    advance_clock(Duration::from_millis(ms.min(120_000)));
                }
            }

            let state = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                state.endpoints.len() <= MAX_CACHE_ENTRIES + tokens.len(),
                "H2cProbeCache exceeded bounded entry count"
            );
            for entry in state.endpoints.values() {
                assert!(
                    entry.active_fallbacks <= entry.active_probes,
                    "active_fallbacks ({}) exceeded active_probes ({})",
                    entry.active_fallbacks,
                    entry.active_probes
                );
            }
        }

        tokens.clear();
        assert_cache_drained(&cache);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::fake::FakeRuntime;

    fn authority(s: &str) -> Authority {
        s.parse().unwrap()
    }

    fn direct_key(s: &str) -> H2cProbeKey {
        H2cProbeKey::new(Scheme::HTTP, authority(s), ProxyRoute::DIRECT, None)
    }

    fn direct_endpoint(s: &str, remote_addr: &str) -> H2cEndpointKey {
        direct_key(s).endpoint(remote_addr.parse().unwrap())
    }

    fn begin_probe(cache: &H2cProbeCache, key: H2cEndpointKey) -> H2cProbeToken {
        match cache.begin_endpoint_probe(key) {
            H2cProbeAction::Probe(token) => *token,
            H2cProbeAction::UseH1 => panic!("expected endpoint to be probeable"),
        }
    }

    fn record_h2c(cache: &H2cProbeCache, key: H2cEndpointKey) {
        let token = begin_probe(cache, key);
        cache.confirm_h2c_endpoint(token);
    }

    fn record_h1(cache: &H2cProbeCache, key: H2cEndpointKey) {
        let mut token = begin_probe(cache, key);
        cache.reject_h2c_endpoint(&mut token);
        cache.confirm_h1_endpoint(token);
    }

    #[test]
    fn queued_h1_fallback_requires_a_live_rejection_without_concurrent_h2() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("origin.test", "127.0.0.1:80");
        let eligible = || cache.can_follow_h1(&key);
        let mut probe = begin_probe(&cache, key.clone());
        assert!(!eligible());
        cache.reject_h2c_endpoint(&mut probe);
        assert!(eligible());
        // An overlapping request that still awaits H2 settings does not own
        // the first request's fallback after cancellation.
        let overlapping = begin_probe(&cache, key.clone());
        drop(probe);
        assert!(!eligible());
        drop(overlapping);
        let mut retry = begin_probe(&cache, key.clone());
        assert!(!eligible());
        cache.reject_h2c_endpoint(&mut retry);
        record_h2c(&cache, key.clone());
        assert!(!eligible());
        cache.confirm_h1_endpoint(retry);
        assert!(!eligible());
        let expired = H2cProbeCache::with_ttl(Duration::ZERO);
        record_h1(&expired, key.clone());
        assert!(!expired.can_follow_h1(&key));
    }

    #[test]
    fn unknown_returns_none() {
        let cache = H2cProbeCache::new();
        assert_eq!(
            cache.lookup_endpoint(&direct_endpoint("example.com:80", "127.0.0.1:80")),
            None
        );
    }

    #[test]
    fn record_h2c_returns_true() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("grpc.example.com:50051", "127.0.0.1:50051");
        record_h2c(&cache, key.clone());
        assert_eq!(cache.lookup_endpoint(&key), Some(true));
    }

    #[test]
    fn record_h1_only_returns_false() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("legacy.example.com:80", "127.0.0.1:80");
        record_h1(&cache, key.clone());
        assert_eq!(cache.lookup_endpoint(&key), Some(false));
    }

    #[test]
    fn expired_entry_returns_none() {
        FakeRuntime::enter(|rt| {
            let cache = H2cProbeCache::with_ttl(Duration::from_millis(50))
                .with_clock(MonoClock::for_runtime::<FakeRuntime>());
            let key = direct_endpoint("expired.example.com:80", "127.0.0.1:80");
            record_h2c(&cache, key.clone());
            assert_eq!(cache.lookup_endpoint(&key), Some(true));
            rt.advance(Duration::from_millis(49));
            assert_eq!(cache.lookup_endpoint(&key), Some(true));
            rt.advance(Duration::from_millis(1));
            assert_eq!(cache.lookup_endpoint(&key), None);
        });
    }

    #[test]
    fn expired_h1_only_returns_none() {
        FakeRuntime::enter(|rt| {
            let cache = H2cProbeCache::with_ttl(Duration::from_millis(50))
                .with_clock(MonoClock::for_runtime::<FakeRuntime>());
            let key = direct_endpoint("expired.example.com:80", "127.0.0.1:80");
            record_h1(&cache, key.clone());
            assert!(cache.can_follow_h1(&key));
            assert!(matches!(
                cache.begin_endpoint_probe(key.clone()),
                H2cProbeAction::UseH1
            ));
            rt.advance(Duration::from_millis(50));
            assert_eq!(cache.lookup_endpoint(&key), None);
            assert!(!cache.can_follow_h1(&key));
            assert!(matches!(
                cache.begin_endpoint_probe(key),
                H2cProbeAction::Probe(_)
            ));
        });
    }

    #[test]
    fn expired_h1_can_be_reprobed_as_h2c() {
        FakeRuntime::enter(|rt| {
            let cache = H2cProbeCache::with_ttl(Duration::from_millis(50))
                .with_clock(MonoClock::for_runtime::<FakeRuntime>());
            let key = direct_endpoint("host.com:80", "127.0.0.1:80");
            record_h1(&cache, key.clone());
            assert_eq!(cache.lookup_endpoint(&key), Some(false));
            rt.advance(Duration::from_millis(60));
            record_h2c(&cache, key.clone());
            assert_eq!(cache.lookup_endpoint(&key), Some(true));
        });
    }

    #[test]
    fn multiple_authorities_independent() {
        let cache = H2cProbeCache::new();
        let a = direct_endpoint("a.com:80", "127.0.0.1:80");
        let b = direct_endpoint("b.com:80", "127.0.0.2:80");
        let c = direct_endpoint("c.com:80", "127.0.0.3:80");
        record_h2c(&cache, a.clone());
        record_h1(&cache, b.clone());
        assert_eq!(cache.lookup_endpoint(&a), Some(true));
        assert_eq!(cache.lookup_endpoint(&b), Some(false));
        assert_eq!(cache.lookup_endpoint(&c), None);
    }

    #[test]
    fn clone_shares_state() {
        let cache = H2cProbeCache::new();
        let cloned = cache.clone();
        let key = direct_endpoint("shared.com:80", "127.0.0.1:80");
        record_h2c(&cache, key.clone());
        assert_eq!(cloned.lookup_endpoint(&key), Some(true));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_mutex_lookup_returns_none() {
        let cache = H2cProbeCache::new();
        // Poison the mutex by panicking inside a lock scope
        let cache_clone = cache.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache_clone.inner.lock().unwrap();
            panic!("intentional poison");
        }));
        assert!(result.is_err());

        // The mutex is now poisoned; lookup should return None (graceful degradation)
        assert_eq!(
            cache.lookup_endpoint(&direct_endpoint("example.com:80", "127.0.0.1:80")),
            None
        );
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_mutex_record_h2c_does_not_panic() {
        let cache = H2cProbeCache::new();
        let cache_clone = cache.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache_clone.inner.lock().unwrap();
            panic!("intentional poison");
        }));
        assert!(result.is_err());

        // record_h2c on a poisoned mutex should silently do nothing
        let key = direct_endpoint("poisoned.com:80", "127.0.0.1:80");
        let token = begin_probe(&cache, key.clone());
        cache.confirm_h2c_endpoint(token);
        // Verify it didn't panic — reaching here means success
        assert_eq!(cache.lookup_endpoint(&key), None);
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_mutex_record_h1_only_does_not_panic() {
        let cache = H2cProbeCache::new();
        let cache_clone = cache.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache_clone.inner.lock().unwrap();
            panic!("intentional poison");
        }));
        assert!(result.is_err());

        // record_h1_only on a poisoned mutex should silently do nothing
        let key = direct_endpoint("poisoned.com:80", "127.0.0.1:80");
        let mut token = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut token);
        cache.confirm_h1_endpoint(token);
        // Verify it didn't panic — reaching here means success
        assert_eq!(cache.lookup_endpoint(&key), None);
    }

    #[test]
    fn evicts_expired_when_over_capacity() {
        let cache = H2cProbeCache::with_ttl(Duration::from_millis(1));
        let past = cache.clock.now().minus(Duration::from_millis(10));
        {
            let mut state = cache.inner.lock().unwrap();
            for i in 0..66 {
                state.endpoints.insert(
                    direct_endpoint(&format!("host{i}.com:80"), "127.0.0.1:80"),
                    H2cEndpointState {
                        generation: i + 1,
                        active_generation: 0,
                        capability: Some(H2cCapability::SupportsH2c),
                        observed_at: past,
                        active_probes: 0,
                        active_fallbacks: 0,
                    },
                );
            }
            state.next_generation = 67;
        }

        // All entries are now expired. Next insert triggers eviction.
        record_h2c(&cache, direct_endpoint("new.com:80", "127.0.0.1:80"));
        let state = cache.inner.lock().unwrap();
        // Only the new entry should remain (all expired ones evicted)
        assert_eq!(state.endpoints.len(), 1);
    }

    #[test]
    fn route_identity_segregates_capabilities() {
        let cache = H2cProbeCache::new();
        let authority = authority("shared.example:80");
        let direct = H2cProbeKey::new(Scheme::HTTP, authority.clone(), ProxyRoute::DIRECT, None);
        let proxy = crate::proxy::ProxyConfig::http("http://proxy.example:8080").unwrap();
        let proxied = H2cProbeKey::new(
            Scheme::HTTP,
            authority,
            ProxyRoute::proxied(proxy.route_identity()),
            None,
        );

        let remote_addr = "127.0.0.1:8080".parse().unwrap();
        let direct = direct.endpoint(remote_addr);
        let proxied = proxied.endpoint(remote_addr);
        record_h2c(&cache, direct.clone());
        record_h1(&cache, proxied.clone());

        assert_eq!(cache.lookup_endpoint(&direct), Some(true));
        assert_eq!(cache.lookup_endpoint(&proxied), Some(false));
    }

    #[test]
    fn proxy_target_path_segregates_capabilities() {
        let cache = H2cProbeCache::new();
        let proxy = crate::proxy::ProxyConfig::socks5("socks5://127.0.0.1:1080").unwrap();
        let route = H2cProbeKey::new(
            Scheme::HTTP,
            authority("shared.example:80"),
            ProxyRoute::proxied(proxy.route_identity()),
            None,
        );
        let first_proxy = "127.0.0.1:1080".parse().unwrap();
        let first_path = route.proxy_endpoint(
            first_proxy,
            Some("192.0.2.10:8080".parse().unwrap()),
            Some("198.51.100.10:80".parse().unwrap()),
        );
        let different_first_target = route.proxy_endpoint(
            first_proxy,
            Some("192.0.2.11:8080".parse().unwrap()),
            Some("198.51.100.10:80".parse().unwrap()),
        );
        let different_second_target = route.proxy_endpoint(
            first_proxy,
            Some("192.0.2.10:8080".parse().unwrap()),
            Some("198.51.100.11:80".parse().unwrap()),
        );

        record_h1(&cache, first_path.clone());
        record_h2c(&cache, different_first_target.clone());
        record_h2c(&cache, different_second_target.clone());

        assert_eq!(cache.lookup_endpoint(&first_path), Some(false));
        assert_eq!(cache.lookup_endpoint(&different_first_target), Some(true));
        assert_eq!(cache.lookup_endpoint(&different_second_target), Some(true));
    }

    #[test]
    fn forced_endpoint_segregates_capabilities() {
        let cache = H2cProbeCache::new();
        let authority = authority("shared.example:80");
        let h2 = H2cProbeKey::new(
            Scheme::HTTP,
            authority.clone(),
            ProxyRoute::DIRECT,
            Some("127.0.0.1:8001".parse().unwrap()),
        );
        let h1 = H2cProbeKey::new(
            Scheme::HTTP,
            authority,
            ProxyRoute::DIRECT,
            Some("127.0.0.1:8002".parse().unwrap()),
        );

        let h2 = h2.endpoint("127.0.0.1:8001".parse().unwrap());
        let h1 = h1.endpoint("127.0.0.1:8002".parse().unwrap());
        record_h2c(&cache, h2.clone());
        record_h1(&cache, h1.clone());

        assert_eq!(cache.lookup_endpoint(&h2), Some(true));
        assert_eq!(cache.lookup_endpoint(&h1), Some(false));
    }

    //= references/rfc/rfc9113.txt#section-3
    //= type=test
    //# HTTP/2 uses the "http" and "https" URI schemes defined in Section 4.2
    //# of [HTTP], with the same default port numbers as HTTP/1.1 [HTTP/1.1].
    //# These URIs do not include any indication about what HTTP versions an
    //# upstream server (the immediate peer to which the client wishes to
    //# establish a connection) supports.
    #[test]
    fn scheme_and_default_port_are_part_of_probe_identity() {
        let cache = H2cProbeCache::new();
        let implicit_http = H2cProbeKey::new(
            Scheme::HTTP,
            authority("shared.example"),
            ProxyRoute::DIRECT,
            None,
        );
        let explicit_http = H2cProbeKey::new(
            Scheme::HTTP,
            authority("shared.example:80"),
            ProxyRoute::DIRECT,
            None,
        );
        let https = H2cProbeKey::new(
            Scheme::HTTPS,
            authority("shared.example:80"),
            ProxyRoute::DIRECT,
            None,
        );

        let remote_addr = "127.0.0.1:80".parse().unwrap();
        record_h2c(&cache, implicit_http.endpoint(remote_addr));
        assert_eq!(
            cache.lookup_endpoint(&explicit_http.endpoint(remote_addr)),
            Some(true)
        );
        assert_eq!(cache.lookup_endpoint(&https.endpoint(remote_addr)), None);
    }

    //= references/rfc/rfc9113.txt#section-3.3
    //= type=test
    //# Without additional information, prior support for HTTP/2 is not a
    //# strong signal that a given server will support HTTP/2 for future
    //# connections.  For example, it is possible for server configurations
    //# to change, for configurations to differ between instances in
    //# clustered servers, or for network conditions to change.
    #[test]
    fn selected_endpoints_do_not_overwrite_each_other() {
        let cache = H2cProbeCache::new();
        let route = direct_key("mixed.example:80");
        let h2 = route.endpoint("192.0.2.10:80".parse().unwrap());
        let h1 = route.endpoint("192.0.2.11:80".parse().unwrap());

        let first = {
            let cache = cache.clone();
            let h2 = h2.clone();
            std::thread::spawn(move || record_h2c(&cache, h2))
        };
        let second = {
            let cache = cache.clone();
            let h1 = h1.clone();
            std::thread::spawn(move || record_h1(&cache, h1))
        };
        first.join().unwrap();
        second.join().unwrap();

        assert_eq!(cache.lookup_endpoint(&h2), Some(true));
        assert_eq!(cache.lookup_endpoint(&h1), Some(false));
    }

    #[test]
    fn invalidating_one_endpoint_preserves_the_other() {
        let cache = H2cProbeCache::new();
        let route = direct_key("mixed.example:80");
        let h2 = route.endpoint("192.0.2.10:80".parse().unwrap());
        let h1 = route.endpoint("192.0.2.11:80".parse().unwrap());
        record_h2c(&cache, h2.clone());
        record_h1(&cache, h1.clone());

        let mut token = begin_probe(&cache, h2.clone());
        cache.reject_h2c_endpoint(&mut token);
        drop(token);

        assert_eq!(cache.lookup_endpoint(&h2), None);
        assert_eq!(cache.lookup_endpoint(&h1), Some(false));
    }

    #[test]
    fn stale_h1_fallback_cannot_replace_newer_h2_confirmation() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("racing.example:80", "127.0.0.1:80");

        let mut stale = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut stale);
        let newer = begin_probe(&cache, key.clone());
        cache.confirm_h2c_endpoint(newer);
        cache.confirm_h1_endpoint(stale);

        assert_eq!(cache.lookup_endpoint(&key), Some(true));
    }

    #[test]
    fn newer_overlapping_h1_fallback_cannot_replace_older_h2_confirmation() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("reverse-racing.example:80", "127.0.0.1:80");

        let h2 = begin_probe(&cache, key.clone());
        let mut h1 = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut h1);
        cache.confirm_h2c_endpoint(h2);
        cache.confirm_h1_endpoint(h1);

        assert_eq!(cache.lookup_endpoint(&key), Some(true));
    }

    #[test]
    fn overlapping_h1_can_replace_expired_h2_confirmation() {
        FakeRuntime::enter(|rt| {
            let cache = H2cProbeCache::with_ttl(Duration::from_millis(50))
                .with_clock(MonoClock::for_runtime::<FakeRuntime>());
            let key = direct_endpoint("expired-race.example:80", "127.0.0.1:80");

            let h2 = begin_probe(&cache, key.clone());
            let mut h1 = begin_probe(&cache, key.clone());
            cache.confirm_h2c_endpoint(h2);
            rt.advance(Duration::from_millis(60));
            cache.reject_h2c_endpoint(&mut h1);
            cache.confirm_h1_endpoint(h1);

            assert_eq!(cache.lookup_endpoint(&key), Some(false));
        });
    }

    #[test]
    fn newer_h1_observation_can_replace_older_h2_confirmation() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("changed.example:80", "127.0.0.1:80");
        record_h2c(&cache, key.clone());

        let mut newer = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut newer);
        cache.confirm_h1_endpoint(newer);

        assert_eq!(cache.lookup_endpoint(&key), Some(false));
    }

    #[test]
    fn scheme_host_ipv6_and_port_normalize_canonically() {
        let cache = H2cProbeCache::new();
        let remote_v4: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let remote_v6: SocketAddr = "[::1]:80".parse().unwrap();

        let upper_scheme: Scheme = "HTTP".parse().unwrap();
        let upper_key = H2cProbeKey::new(
            upper_scheme,
            authority("EXAMPLE.COM:"),
            ProxyRoute::DIRECT,
            None,
        );
        let canonical_key = direct_key("example.com:80");
        let trailing_dot_key = direct_key("example.com.:80");
        assert_eq!(upper_key, canonical_key);
        assert_ne!(canonical_key, trailing_dot_key);

        record_h2c(&cache, upper_key.endpoint(remote_v4));
        assert_eq!(
            cache.lookup_endpoint(&canonical_key.endpoint(remote_v4)),
            Some(true)
        );
        assert_eq!(
            cache.lookup_endpoint(&trailing_dot_key.endpoint(remote_v4)),
            None
        );

        let compressed_v6 = direct_key("[::1]");
        let expanded_v6 = direct_key("[0:0:0:0:0:0:0:1]:80");
        let padded_v6 = direct_key("[0000::0001]");
        assert_eq!(compressed_v6, expanded_v6);
        assert_eq!(compressed_v6, padded_v6);
        record_h1(&cache, expanded_v6.endpoint(remote_v6));
        assert_eq!(
            cache.lookup_endpoint(&compressed_v6.endpoint(remote_v6)),
            Some(false)
        );

        let upper_hex_v6 = direct_key("[2001:DB8::1]:8080");
        let expanded_hex_v6 = direct_key("[2001:0db8:0:0:0:0:0:1]:8080");
        assert_eq!(upper_hex_v6, expanded_hex_v6);

        let custom_scheme: Scheme = "WS".parse().unwrap();
        let custom_no_port = H2cProbeKey::new(
            custom_scheme.clone(),
            authority("example.com"),
            ProxyRoute::DIRECT,
            None,
        );
        let custom_443 = H2cProbeKey::new(
            custom_scheme,
            authority("example.com:443"),
            ProxyRoute::DIRECT,
            None,
        );
        assert_ne!(custom_no_port, custom_443);

        let gen1 = canonical_key.endpoint(remote_v4).for_generation(Some(1));
        let gen2 = canonical_key.endpoint(remote_v4).for_generation(Some(2));
        record_h1(&cache, gen1.clone());
        assert_eq!(cache.lookup_endpoint(&gen1), Some(false));
        assert_eq!(cache.lookup_endpoint(&gen2), None);
    }

    //= references/rfc/rfc9113.txt#section-3
    //= type=test
    //# The means by which support for HTTP/2 is determined is different for
    //# "http" and "https" URIs.  Discovery for "https" URIs is described in
    //# Section 3.2.  HTTP/2 support for "http" URIs can only be discovered
    //# by out-of-band means and requires prior knowledge of the support as
    //# described in Section 3.3.
    //
    //= references/rfc/rfc9113.txt#section-3.3
    //= type=test
    //# A client that knows that a server supports HTTP/2 can establish a TCP
    //# connection and send the connection preface (Section 3.4) followed by
    //# HTTP/2 frames.  Servers can identify these connections by the
    //# presence of the connection preface.  This only affects the
    //# establishment of HTTP/2 connections over cleartext TCP; HTTP/2
    //# connections over TLS MUST use protocol negotiation in TLS [TLS-ALPN].
    #[test]
    fn https_endpoints_never_record_cleartext_h2c_probe_state() {
        let cache = H2cProbeCache::new();
        let remote_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        for scheme in [Scheme::HTTPS, "HTTPS".parse().unwrap()] {
            let endpoint = H2cProbeKey::new(
                scheme,
                authority("secure.example:443"),
                ProxyRoute::DIRECT,
                None,
            )
            .endpoint(remote_addr);

            let mut h1_token = begin_probe(&cache, endpoint.clone());
            cache.reject_h2c_endpoint(&mut h1_token);
            assert!(!cache.can_follow_h1(&endpoint));
            cache.confirm_h1_endpoint(h1_token);
            assert_eq!(cache.lookup_endpoint(&endpoint), None);
            assert!(!cache.can_follow_h1(&endpoint));

            let h2_token = begin_probe(&cache, endpoint.clone());
            cache.confirm_h2c_endpoint(h2_token);
            assert_eq!(cache.lookup_endpoint(&endpoint), None);
        }
        assert!(cache.inner.lock().unwrap().endpoints.is_empty());
    }

    //= references/rfc/rfc9113.txt#section-3.1
    //= type=test
    //# *  The "h2c" string was previously used as a token for use in the
    //#    HTTP Upgrade mechanism's Upgrade header field (Section 7.8 of
    //#    [HTTP]).  This usage was never widely deployed and is deprecated
    //#    by this document.  The same applies to the HTTP2-Settings header
    //#    field, which was used with the upgrade to "h2c".
    #[test]
    fn probe_actions_only_select_prior_knowledge_probe_or_h1_fallback() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("prior-knowledge.example:80", "127.0.0.1:80");

        let token = match cache.begin_endpoint_probe(key.clone()) {
            H2cProbeAction::Probe(token) => *token,
            H2cProbeAction::UseH1 => panic!("unknown http endpoint must probe via prior knowledge"),
        };
        cache.confirm_h2c_endpoint(token);

        // Even after prior H2c confirmation, a new connection probes directly
        // via HTTP/2 prior knowledge (never HTTP/1.1 Upgrade: h2c) so config
        // changes to H1-only are still observed.
        let mut reprobe = match cache.begin_endpoint_probe(key.clone()) {
            H2cProbeAction::Probe(token) => *token,
            H2cProbeAction::UseH1 => panic!("confirmed h2c endpoint must not skip to UseH1"),
        };
        cache.reject_h2c_endpoint(&mut reprobe);
        cache.confirm_h1_endpoint(reprobe);

        assert!(matches!(
            cache.begin_endpoint_probe(key),
            H2cProbeAction::UseH1
        ));
    }

    #[test]
    fn concurrent_same_generation_rejection_preserves_confirmed_h1_only() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("concurrent-h1.example:80", "127.0.0.1:80");

        let mut first = begin_probe(&cache, key.clone());
        let mut second = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut first);
        cache.confirm_h1_endpoint(first);
        assert_eq!(cache.lookup_endpoint(&key), Some(false));
        assert!(cache.can_follow_h1(&key));

        // A second concurrent probe rejecting H2c and cancelling before H1
        // completes must not erase the first probe's confirmed H1Only result.
        cache.reject_h2c_endpoint(&mut second);
        drop(second);
        assert_eq!(cache.lookup_endpoint(&key), Some(false));
        assert!(cache.can_follow_h1(&key));
        assert!(matches!(
            cache.begin_endpoint_probe(key.clone()),
            H2cProbeAction::UseH1
        ));

        // Conversely, within one overlapping generation, a confirmed H2c result
        // still wins over an earlier confirmed H1Only result.
        let key2 = direct_endpoint("concurrent-h2-wins.example:80", "127.0.0.2:80");
        let mut h1_probe = begin_probe(&cache, key2.clone());
        let h2_probe = begin_probe(&cache, key2.clone());
        cache.reject_h2c_endpoint(&mut h1_probe);
        cache.confirm_h1_endpoint(h1_probe);
        assert_eq!(cache.lookup_endpoint(&key2), Some(false));
        cache.confirm_h2c_endpoint(h2_probe);
        assert_eq!(cache.lookup_endpoint(&key2), Some(true));
        assert!(!cache.can_follow_h1(&key2));
    }

    #[test]
    fn dropped_unconfirmed_probe_does_not_leak_empty_cache_entry() {
        let cache = H2cProbeCache::new();
        let key = direct_endpoint("cancelled.example:80", "127.0.0.1:80");

        let token = begin_probe(&cache, key.clone());
        drop(token);
        assert!(cache.inner.lock().unwrap().endpoints.is_empty());

        let mut rejected = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut rejected);
        drop(rejected);
        assert!(cache.inner.lock().unwrap().endpoints.is_empty());

        record_h2c(&cache, key.clone());
        let mut invalidated = begin_probe(&cache, key.clone());
        cache.reject_h2c_endpoint(&mut invalidated);
        drop(invalidated);
        assert_eq!(cache.lookup_endpoint(&key), None);
        assert!(cache.inner.lock().unwrap().endpoints.is_empty());
    }

    #[test]
    fn unexpired_cache_evicts_oldest_inactive_entries_without_evicting_active_probes() {
        let cache = H2cProbeCache::with_ttl(Duration::from_secs(300));
        let active_key = direct_endpoint("active.example:80", "127.0.0.1:80");
        let active_token = begin_probe(&cache, active_key.clone());

        let now = cache.clock.now();
        let oldest_inactive = direct_endpoint("inactive-0.example:80", "127.0.0.2:80");
        let newest_inactive = direct_endpoint(
            &format!("inactive-{}.example:80", MAX_CACHE_ENTRIES - 2),
            "127.0.0.2:80",
        );
        {
            let mut state = cache.inner.lock().unwrap();
            // Backdate the active entry so it has the oldest timestamp of all;
            // capacity eviction must still keep it alive while active_probes > 0.
            state.endpoints.get_mut(&active_key).unwrap().observed_at =
                now.minus(Duration::from_secs(100));
            for i in 0..(MAX_CACHE_ENTRIES - 1) {
                let key = direct_endpoint(&format!("inactive-{i}.example:80"), "127.0.0.2:80");
                state.endpoints.insert(
                    key,
                    H2cEndpointState {
                        generation: (i + 2) as u64,
                        active_generation: (i + 2) as u64,
                        capability: Some(H2cCapability::SupportsH2c),
                        observed_at: now
                            .minus(Duration::from_millis((MAX_CACHE_ENTRIES - i) as u64)),
                        active_probes: 0,
                        active_fallbacks: 0,
                    },
                );
            }
            state.next_generation = (MAX_CACHE_ENTRIES + 2) as u64;
            assert_eq!(state.endpoints.len(), MAX_CACHE_ENTRIES);
        }

        let extra_key = direct_endpoint("extra.example:80", "127.0.0.3:80");
        record_h2c(&cache, extra_key.clone());

        {
            let state = cache.inner.lock().unwrap();
            assert_eq!(state.endpoints.len(), MAX_CACHE_ENTRIES);
            assert!(state.endpoints.contains_key(&active_key));
            assert!(!state.endpoints.contains_key(&oldest_inactive));
            assert!(state.endpoints.contains_key(&newest_inactive));
            assert!(state.endpoints.contains_key(&extra_key));
        }

        cache.confirm_h2c_endpoint(active_token);
        assert_eq!(cache.lookup_endpoint(&active_key), Some(true));
    }

    #[test]
    fn can_follow_h1_miss_performs_zero_clock_reads() {
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            let clock = crate::clock::LazyMonoClock::for_runtime::<FakeRuntime>();
            let cache = H2cProbeCache::new_with_clock(clock);
            let missing = direct_endpoint("miss.example:80", "127.0.0.1:80");
            let reads_before = rt.mono_reads();
            assert!(!cache.can_follow_h1(&missing));
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "can_follow_h1 miss must not read or anchor the monotonic clock"
            );
        });
    }
}
