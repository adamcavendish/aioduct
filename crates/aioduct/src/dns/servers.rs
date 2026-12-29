//! Pure synchronous upstream DNS server health, EWMA RTT, backoff, and
//! EDNS0-compatibility tracker.
//!
//! Strictly internal (`pub(crate)`), `#![forbid(unsafe_code)]`, zero-I/O, and
//! portable across all targets including `wasm32` and `__internal-no-runtime`.
//! Every time-dependent operation takes an explicit `now: MonoTime` with zero
//! hidden clock reads.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;

use super::config::{NameServer, NameServerProtocol};
use crate::core::time::MonoTime;

/// Initial backoff duration applied after a server's first consecutive failure.
pub(crate) const INITIAL_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum backoff duration cap after repeated consecutive failures.
pub(crate) const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Default duration for which EDNS0 OPT records are suppressed after an
/// upstream server rejects EDNS0 (`FORMERR`, `BADVERS`, or `NOTIMP`), allowing
/// upgraded servers to recover automatically once the window expires.
pub(crate) const DEFAULT_EDNS0_DISABLE_DURATION: Duration = Duration::from_secs(10 * 60);

/// Neutral initial SRTT estimate used for unmeasured healthy servers when
/// ranking by latency (`rotate == false`).
///
/// Using a moderate neutral estimate prevents an unmeasured backup server from
/// being starved behind a slow measured primary, while keeping a fast measured
/// primary ahead of unmeasured backups.
pub(crate) const DEFAULT_UNMEASURED_SRTT: Duration = Duration::from_millis(50);

/// Stable identity key for per-server health tracking.
///
/// Keyed by `(addr, protocol)` so UDP, TCP, DoT, DoH, and DoQ endpoints on the
/// same address maintain independent RTT, backoff, and EDNS0 state, while
/// ignoring policy flags such as [`NameServer::trust_negative_responses`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ServerKey {
    pub(crate) addr: SocketAddr,
    pub(crate) protocol: NameServerProtocol,
}

impl ServerKey {
    /// Derive a [`ServerKey`] from an upstream [`NameServer`] configuration.
    pub(crate) fn from_server(server: &NameServer) -> Self {
        Self {
            addr: server.addr,
            protocol: server.protocol.clone(),
        }
    }
}

/// Per-server latency, failure backoff, and EDNS0 downgrade state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServerHealth {
    /// Exponentially weighted moving average round-trip time (`7/8 old + 1/8 sample`).
    pub(crate) srtt: Option<Duration>,
    /// Number of consecutive failed attempts against this server.
    pub(crate) consecutive_failures: u32,
    /// Monotonic time until which this server is considered backed off (`now < until`).
    pub(crate) backoff_until: Option<MonoTime>,
    /// Monotonic time until which EDNS0 OPT records should be omitted for this server
    /// (`now < until`).
    pub(crate) edns0_disabled_until: Option<MonoTime>,
}

impl ServerHealth {
    /// Returns `true` if this server is currently within its failure backoff
    /// window at `now`.
    pub(crate) fn is_backed_off(&self, now: MonoTime) -> bool {
        self.backoff_until.is_some_and(|until| now < until)
    }

    /// Returns `true` if EDNS0 OPT records should be suppressed for this server
    /// at `now`.
    pub(crate) fn is_edns0_disabled(&self, now: MonoTime) -> bool {
        self.edns0_disabled_until.is_some_and(|until| now < until)
    }
}

/// Pure synchronous tracker for upstream DNS server health, latency ranking,
/// round-robin rotation, and EDNS0 fallback cooldowns.
#[derive(Clone, Debug)]
pub(crate) struct ServerTracker {
    servers: HashMap<ServerKey, ServerHealth>,
    rotate_offset: usize,
    generation: u64,
    edns0_disable_duration: Duration,
}

impl Default for ServerTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerTracker {
    /// Create a fresh tracker at topology generation `0` with the default
    /// EDNS0 downgrade window ([`DEFAULT_EDNS0_DISABLE_DURATION`]).
    pub(crate) fn new() -> Self {
        Self {
            servers: HashMap::new(),
            rotate_offset: 0,
            generation: 0,
            edns0_disable_duration: DEFAULT_EDNS0_DISABLE_DURATION,
        }
    }

    /// Override the EDNS0 downgrade window duration applied after an EDNS0
    /// failure.
    pub(crate) fn with_edns0_disable_duration(mut self, duration: Duration) -> Self {
        self.edns0_disable_duration = duration;
        self
    }

    /// Return the current topology generation tracked by this instance.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Synchronize the tracker with upstream configuration topology
    /// `generation`.
    ///
    /// When `generation` differs from the tracked generation, all stale server
    /// health records and the round-robin rotation cursor are reset so state
    /// from a previous network or VPN topology never leaks into the new one.
    pub(crate) fn sync_generation(&mut self, generation: u64) {
        if self.generation != generation {
            self.generation = generation;
            self.servers.clear();
            self.rotate_offset = 0;
        }
    }

    /// Clear all recorded server health state and reset the rotation cursor
    /// without altering the topology generation.
    pub(crate) fn clear(&mut self) {
        self.servers.clear();
        self.rotate_offset = 0;
    }

    /// Return the number of tracked upstream servers.
    pub(crate) fn len(&self) -> usize {
        self.servers.len()
    }

    /// Return `true` if no upstream server health entries are recorded.
    pub(crate) fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// Inspect recorded health state for `server`, if any.
    pub(crate) fn health(&self, server: &NameServer) -> Option<&ServerHealth> {
        self.servers.get(&ServerKey::from_server(server))
    }

    /// Returns `true` if `server` is currently within its exponential backoff
    /// window at `now`.
    pub(crate) fn is_backed_off(&self, server: &NameServer, now: MonoTime) -> bool {
        self.health(server)
            .is_some_and(|health| health.is_backed_off(now))
    }

    /// Returns `true` if EDNS0 OPT records may be advertised to `server` at
    /// `now` (i.e. not within an active EDNS0 downgrade window).
    pub(crate) fn edns0_allowed(&self, server: &NameServer, now: MonoTime) -> bool {
        !self
            .health(server)
            .is_some_and(|health| health.is_edns0_disabled(now))
    }

    /// Record a successful DNS exchange with `server` taking `rtt` at `now`.
    ///
    /// Seeds or updates the server's EWMA SRTT (`7/8 old + 1/8 sample`), clears
    /// consecutive failures and failure backoff, and clears an expired EDNS0
    /// downgrade timestamp while preserving an active downgrade window.
    pub(crate) fn record_success(&mut self, server: &NameServer, rtt: Duration, now: MonoTime) {
        let entry = self
            .servers
            .entry(ServerKey::from_server(server))
            .or_default();
        entry.srtt = Some(match entry.srtt {
            None => rtt,
            Some(old) => ewma_srtt(old, rtt),
        });
        entry.consecutive_failures = 0;
        entry.backoff_until = None;
        if entry.edns0_disabled_until.is_some_and(|until| now >= until) {
            entry.edns0_disabled_until = None;
        }
    }

    /// Record a failed attempt against `server` at `now`, incrementing
    /// consecutive failures and applying capped exponential backoff
    /// (`1s, 2s, 4s, ..., 60s`).
    pub(crate) fn record_failure(&mut self, server: &NameServer, now: MonoTime) {
        let entry = self
            .servers
            .entry(ServerKey::from_server(server))
            .or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let backoff = backoff_duration(entry.consecutive_failures);
        entry.backoff_until = Some(now.saturating_add(backoff));
    }

    /// Record that `server` rejected EDNS0 (`FORMERR`, `BADVERS`, or `NOTIMP`)
    /// at `now`, suppressing EDNS0 OPT records for the configured downgrade
    /// window without applying failure backoff.
    pub(crate) fn record_edns0_failure(&mut self, server: &NameServer, now: MonoTime) {
        //= references/rfc/rfc6891.txt#section-6.2.2
        //# If a requestor detects that the remote end does not support EDNS(0),
        //# it MAY issue queries without an OPT record.  It MAY cache this
        //# knowledge for a brief time in order to avoid fallback delays in the
        //# future.
        let entry = self
            .servers
            .entry(ServerKey::from_server(server))
            .or_default();
        entry.edns0_disabled_until = Some(now.saturating_add(self.edns0_disable_duration));
    }

    /// Select the ordered list of indices into `servers` for a single DNS
    /// exchange at `now`.
    ///
    /// - Healthy servers (`!is_backed_off(now)`) are placed first:
    ///   - When `rotate` is `true`, healthy servers are rotated left by the
    ///     tracker's round-robin cursor and the cursor advances by one.
    ///   - When `rotate` is `false`, healthy servers are ordered by measured
    ///     EWMA SRTT ascending (with [`DEFAULT_UNMEASURED_SRTT`] for unmeasured
    ///     servers so they are not starved behind slow primaries), breaking
    ///     ties by original configuration index.
    /// - Backed-off servers are appended at the tail ordered by earliest
    ///   `backoff_until` first (ties broken by configuration index) so a
    ///   transient outage across all servers still attempts the least-backed-off
    ///   server rather than dead-ending.
    pub(crate) fn select_order(
        &mut self,
        servers: &[NameServer],
        rotate: bool,
        now: MonoTime,
    ) -> Vec<usize> {
        if servers.is_empty() {
            return Vec::new();
        }

        let mut healthy = Vec::with_capacity(servers.len());
        let mut backed_off = Vec::new();

        for (idx, server) in servers.iter().enumerate() {
            match self.health(server) {
                Some(health) if health.is_backed_off(now) => {
                    if let Some(until) = health.backoff_until {
                        backed_off.push((idx, until));
                    } else {
                        healthy.push((idx, health.srtt));
                    }
                }
                Some(health) => healthy.push((idx, health.srtt)),
                None => healthy.push((idx, None)),
            }
        }

        if rotate {
            if !healthy.is_empty() {
                let shift = self.rotate_offset % healthy.len();
                healthy.rotate_left(shift);
                self.rotate_offset = self.rotate_offset.wrapping_add(1);
            }
        } else {
            healthy.sort_by_key(|&(idx, srtt)| (srtt.unwrap_or(DEFAULT_UNMEASURED_SRTT), idx));
        }

        backed_off.sort_by_key(|&(idx, until)| (until, idx));

        let mut order = Vec::with_capacity(servers.len());
        order.extend(healthy.into_iter().map(|(idx, _)| idx));
        order.extend(backed_off.into_iter().map(|(idx, _)| idx));
        order
    }
}

/// Synchronized shared wrapper around [`ServerTracker`] for native concurrent
/// DNS lookups.
///
/// Keeps the internal lock private so guards never cross module boundaries or
/// `.await` points.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub(crate) struct SharedServerTracker {
    inner: Mutex<ServerTracker>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SharedServerTracker {
    /// Create a fresh shared server tracker.
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(ServerTracker::new()),
        }
    }

    /// Execute a short synchronous closure against the underlying
    /// [`ServerTracker`].
    pub(crate) fn with_tracker<R>(&self, f: impl FnOnce(&mut ServerTracker) -> R) -> R {
        let mut guard = self.inner.lock();
        f(&mut guard)
    }

    /// Synchronize topology generation under the lock.
    pub(crate) fn sync_generation(&self, generation: u64) {
        self.with_tracker(|tracker| tracker.sync_generation(generation));
    }

    /// Compute the ordered upstream server indices for a query at `now`.
    pub(crate) fn select_order(
        &self,
        servers: &[NameServer],
        rotate: bool,
        now: MonoTime,
    ) -> Vec<usize> {
        self.with_tracker(|tracker| tracker.select_order(servers, rotate, now))
    }

    /// Record a successful exchange under the lock.
    pub(crate) fn record_success(&self, server: &NameServer, rtt: Duration, now: MonoTime) {
        self.with_tracker(|tracker| tracker.record_success(server, rtt, now));
    }

    /// Record a failed attempt under the lock.
    pub(crate) fn record_failure(&self, server: &NameServer, now: MonoTime) {
        self.with_tracker(|tracker| tracker.record_failure(server, now));
    }

    /// Record an EDNS0 rejection under the lock.
    pub(crate) fn record_edns0_failure(&self, server: &NameServer, now: MonoTime) {
        self.with_tracker(|tracker| tracker.record_edns0_failure(server, now));
    }

    /// Check whether EDNS0 is currently permitted for `server` at `now`.
    pub(crate) fn edns0_allowed(&self, server: &NameServer, now: MonoTime) -> bool {
        let guard = self.inner.lock();
        guard.edns0_allowed(server, now)
    }
}

/// Compute EWMA SRTT as `(7 * old + sample) / 8` using exact nanosecond `u128`
/// arithmetic without floating-point rounding or overflow.
fn ewma_srtt(old: Duration, sample: Duration) -> Duration {
    let old_ns = old.as_nanos();
    let sample_ns = sample.as_nanos();
    let weighted_ns = (old_ns * 7 + sample_ns) / 8;
    let secs = (weighted_ns / 1_000_000_000).min(u128::from(u64::MAX)) as u64;
    let nanos = (weighted_ns % 1_000_000_000) as u32;
    Duration::new(secs, nanos)
}

/// Compute capped exponential backoff (`1s, 2s, 4s, ..., 60s`) for
/// `consecutive_failures >= 1`.
fn backoff_duration(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(30);
    let multiplier = 1u32 << shift;
    INITIAL_BACKOFF.saturating_mul(multiplier).min(MAX_BACKOFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_server(addr: &str) -> NameServer {
        NameServer::udp(addr.parse().unwrap()).unwrap()
    }

    #[test]
    fn ewma_srtt_seeds_on_first_success_and_converges_seven_eighths() {
        let now = MonoTime::ZERO;
        let s1 = udp_server("1.1.1.1:53");
        let mut tracker = ServerTracker::new();

        tracker.record_success(&s1, Duration::from_millis(80), now);
        assert_eq!(
            tracker.health(&s1).unwrap().srtt,
            Some(Duration::from_millis(80))
        );

        // (7 * 80 + 160) / 8 = 90ms
        tracker.record_success(&s1, Duration::from_millis(160), now);
        assert_eq!(
            tracker.health(&s1).unwrap().srtt,
            Some(Duration::from_millis(90))
        );

        // Repeated 10ms samples steadily converge toward 10ms.
        for _ in 0..40 {
            tracker.record_success(&s1, Duration::from_millis(10), now);
        }
        let converged = tracker.health(&s1).unwrap().srtt.unwrap();
        assert!(
            converged >= Duration::from_millis(10) && converged <= Duration::from_millis(12),
            "expected convergence near 10ms, got {converged:?}"
        );
    }

    #[test]
    fn exponential_backoff_doubles_caps_at_60s_and_resets_on_success() {
        let t0 = MonoTime::ZERO;
        let s1 = udp_server("1.1.1.1:53");
        let mut tracker = ServerTracker::new();

        let expected_secs = [1, 2, 4, 8, 16, 32, 60, 60, 60];
        for (idx, &secs) in expected_secs.iter().enumerate() {
            tracker.record_failure(&s1, t0);
            let health = tracker.health(&s1).unwrap();
            assert_eq!(health.consecutive_failures, (idx + 1) as u32);
            let expected_until = t0.plus(Duration::from_secs(secs));
            assert_eq!(health.backoff_until, Some(expected_until));
            assert!(tracker.is_backed_off(&s1, expected_until.minus(Duration::from_nanos(1))));
            assert!(!tracker.is_backed_off(&s1, expected_until));
        }

        // Success clears failure streak and backoff immediately.
        tracker.record_success(
            &s1,
            Duration::from_millis(12),
            t0.plus(Duration::from_secs(5)),
        );
        let health = tracker.health(&s1).unwrap();
        assert_eq!(health.consecutive_failures, 0);
        assert_eq!(health.backoff_until, None);
        assert!(!tracker.is_backed_off(&s1, t0.plus(Duration::from_secs(5))));
    }

    #[test]
    fn server_key_distinguishes_protocols_and_ignores_trust_negative_flag() {
        let t0 = MonoTime::ZERO;
        let addr: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let udp_trusted = NameServer::udp(addr)
            .unwrap()
            .with_trust_negative_responses(true);
        let udp_untrusted = NameServer::udp(addr)
            .unwrap()
            .with_trust_negative_responses(false);
        let tcp = NameServer::tcp(addr).unwrap();
        let dot = NameServer::new(
            addr,
            NameServerProtocol::DoT {
                tls_server_name: std::sync::Arc::new(
                    crate::dns::config::parse_tls_server_name("one.one.one.one").unwrap(),
                ),
            },
        );

        let mut tracker = ServerTracker::new();
        tracker.record_failure(&udp_trusted, t0);

        // Same (addr, protocol) shares health even when trust_negative_responses differs.
        assert!(tracker.is_backed_off(&udp_untrusted, t0));
        // Distinct protocols on the same socket address remain independent.
        assert!(!tracker.is_backed_off(&tcp, t0));
        assert!(!tracker.is_backed_off(&dot, t0));
    }

    #[test]
    fn edns0_downgrade_persists_until_window_expires_and_survives_non_edns_success() {
        //= references/rfc/rfc6891.txt#section-6.2.2
        //= type=test
        //# If a requestor detects that the remote end does not support EDNS(0),
        //# it MAY issue queries without an OPT record.  It MAY cache this
        //# knowledge for a brief time in order to avoid fallback delays in the
        //# future.
        let t0 = MonoTime::ZERO;
        let s1 = udp_server("9.9.9.9:53");
        let mut tracker = ServerTracker::new();

        assert!(tracker.edns0_allowed(&s1, t0));
        tracker.record_edns0_failure(&s1, t0);
        assert!(!tracker.edns0_allowed(&s1, t0));
        assert!(!tracker.is_backed_off(&s1, t0));

        // Succeeding without EDNS0 during the downgrade window must not clear it early.
        tracker.record_success(
            &s1,
            Duration::from_millis(15),
            t0.plus(Duration::from_secs(30)),
        );
        assert!(
            !tracker.edns0_allowed(
                &s1,
                t0.plus(DEFAULT_EDNS0_DISABLE_DURATION)
                    .minus(Duration::from_secs(1))
            )
        );

        // Once the window expires, EDNS0 is probed again and cleared on subsequent success.
        let after_window = t0.plus(DEFAULT_EDNS0_DISABLE_DURATION);
        assert!(tracker.edns0_allowed(&s1, after_window));
        tracker.record_success(&s1, Duration::from_millis(14), after_window);
        assert_eq!(tracker.health(&s1).unwrap().edns0_disabled_until, None);
    }

    #[test]
    fn select_order_ranks_by_srtt_without_starving_unmeasured_and_orders_backed_off_at_tail() {
        let t0 = MonoTime::ZERO;
        let servers = vec![
            udp_server("1.1.1.1:53"),
            udp_server("8.8.8.8:53"),
            udp_server("9.9.9.9:53"),
            udp_server("4.2.2.1:53"),
        ];
        let mut tracker = ServerTracker::new();

        // Unmeasured servers preserve original config order.
        assert_eq!(tracker.select_order(&servers, false, t0), vec![0, 1, 2, 3]);

        // Server 0 measured slow (150ms > 50ms neutral seed), Server 2 fast (10ms),
        // Server 1 unmeasured (50ms neutral seed), Server 3 backed off.
        tracker.record_success(&servers[0], Duration::from_millis(150), t0);
        tracker.record_success(&servers[2], Duration::from_millis(10), t0);
        tracker.record_failure(&servers[3], t0);

        // Expected order: fast measured (2: 10ms), unmeasured (1: 50ms),
        // slow measured (0: 150ms), backed off (3).
        assert_eq!(tracker.select_order(&servers, false, t0), vec![2, 1, 0, 3]);

        // If Server 0 is fast (5ms) and Server 1 is unmeasured (50ms), Server 0 stays ahead.
        let mut fast_primary = ServerTracker::new();
        fast_primary.record_success(&servers[0], Duration::from_millis(5), t0);
        assert_eq!(
            fast_primary.select_order(&servers[..2], false, t0),
            vec![0, 1]
        );
    }

    #[test]
    fn select_order_all_backed_off_prefers_earliest_backoff_expiry() {
        let t0 = MonoTime::ZERO;
        let servers = vec![
            udp_server("1.1.1.1:53"),
            udp_server("8.8.8.8:53"),
            udp_server("9.9.9.9:53"),
        ];
        let mut tracker = ServerTracker::new();

        // Server 0: 3 failures -> 4s backoff.
        tracker.record_failure(&servers[0], t0);
        tracker.record_failure(&servers[0], t0);
        tracker.record_failure(&servers[0], t0);

        // Server 1: 1 failure -> 1s backoff.
        tracker.record_failure(&servers[1], t0);

        // Server 2: 2 failures -> 2s backoff.
        tracker.record_failure(&servers[2], t0);
        tracker.record_failure(&servers[2], t0);

        assert_eq!(tracker.select_order(&servers, false, t0), vec![1, 2, 0]);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![1, 2, 0]);
    }

    #[test]
    fn select_order_rotate_round_robins_healthy_servers_and_keeps_backed_off_at_tail() {
        let t0 = MonoTime::ZERO;
        let servers = vec![
            udp_server("1.1.1.1:53"),
            udp_server("8.8.8.8:53"),
            udp_server("9.9.9.9:53"),
        ];
        let mut tracker = ServerTracker::new();

        assert_eq!(tracker.select_order(&servers, true, t0), vec![0, 1, 2]);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![1, 2, 0]);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![2, 0, 1]);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![0, 1, 2]);

        // Back off Server 1; rotation cycles only across healthy [0, 2] with 1 at tail.
        tracker.record_failure(&servers[1], t0);
        // cursor was 4 -> 4 % 2 = 0 => [0, 2, 1], then cursor = 5 -> 5 % 2 = 1 => [2, 0, 1].
        assert_eq!(tracker.select_order(&servers, true, t0), vec![0, 2, 1]);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![2, 0, 1]);
    }

    #[test]
    fn sync_generation_resets_health_and_rotation_only_on_change() {
        let t0 = MonoTime::ZERO;
        let servers = vec![udp_server("1.1.1.1:53"), udp_server("8.8.8.8:53")];
        let mut tracker = ServerTracker::new();

        tracker.record_failure(&servers[0], t0);
        tracker.record_edns0_failure(&servers[1], t0);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![1, 0]);
        assert_eq!(tracker.len(), 2);

        // Same generation is a no-op.
        tracker.sync_generation(0);
        assert_eq!(tracker.len(), 2);
        assert!(tracker.is_backed_off(&servers[0], t0));
        assert!(!tracker.edns0_allowed(&servers[1], t0));

        // New generation resets all stale health and rotation cursor.
        tracker.sync_generation(1);
        assert_eq!(tracker.generation(), 1);
        assert!(tracker.is_empty());
        assert!(!tracker.is_backed_off(&servers[0], t0));
        assert!(tracker.edns0_allowed(&servers[1], t0));
        assert_eq!(tracker.select_order(&servers, true, t0), vec![0, 1]);

        // `clear` resets health and rotation cursor while keeping the generation.
        tracker.record_failure(&servers[0], t0);
        assert_eq!(tracker.select_order(&servers, true, t0), vec![1, 0]);
        tracker.clear();
        assert_eq!(tracker.generation(), 1);
        assert!(tracker.is_empty());
        assert_eq!(tracker.select_order(&servers, true, t0), vec![0, 1]);
    }

    #[test]
    fn custom_edns0_disable_duration_overrides_default_window() {
        let t0 = MonoTime::ZERO;
        let s1 = udp_server("1.1.1.1:53");
        let mut tracker = ServerTracker::new().with_edns0_disable_duration(Duration::from_secs(30));

        tracker.record_edns0_failure(&s1, t0);
        assert!(!tracker.edns0_allowed(&s1, t0.plus(Duration::from_secs(29))));
        assert!(tracker.edns0_allowed(&s1, t0.plus(Duration::from_secs(30))));
    }

    #[test]
    fn select_order_empty_servers_returns_empty() {
        let t0 = MonoTime::ZERO;
        let mut tracker = ServerTracker::new();
        assert!(tracker.select_order(&[], false, t0).is_empty());
        assert!(tracker.select_order(&[], true, t0).is_empty());
    }

    #[test]
    fn backoff_and_edns0_saturate_at_monotime_max_and_cross_zero() {
        let s1 = udp_server("1.1.1.1:53");
        let mut tracker = ServerTracker::new();
        // Pre-`ZERO` backoff crosses `MonoTime::ZERO` cleanly.
        let pre_zero = MonoTime::ZERO.minus(Duration::from_millis(500));
        tracker.record_failure(&s1, pre_zero);
        assert!(tracker.is_backed_off(&s1, MonoTime::ZERO));
        assert!(!tracker.is_backed_off(&s1, MonoTime::ZERO.plus(Duration::from_millis(500))));

        // Failure and EDNS0 disable near `MonoTime::MAX` saturate without panicking.
        let s2 = udp_server("8.8.8.8:53");
        tracker.record_failure(&s2, MonoTime::MAX);
        tracker.record_edns0_failure(&s2, MonoTime::MAX);
        assert_eq!(
            tracker.health(&s2).unwrap().backoff_until,
            Some(MonoTime::MAX)
        );
        assert_eq!(
            tracker.health(&s2).unwrap().edns0_disabled_until,
            Some(MonoTime::MAX)
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn shared_server_tracker_forwards_operations_cleanly() {
        let t0 = MonoTime::ZERO;
        let servers = vec![udp_server("1.1.1.1:53"), udp_server("8.8.8.8:53")];
        let shared = SharedServerTracker::new();

        shared.record_failure(&servers[0], t0);
        shared.record_edns0_failure(&servers[1], t0);
        assert!(!shared.edns0_allowed(&servers[1], t0));
        assert_eq!(shared.select_order(&servers, false, t0), vec![1, 0]);

        shared.record_success(&servers[0], Duration::from_millis(5), t0);
        assert_eq!(shared.select_order(&servers, false, t0), vec![0, 1]);

        shared.sync_generation(42);
        assert!(shared.edns0_allowed(&servers[1], t0));
    }
}
