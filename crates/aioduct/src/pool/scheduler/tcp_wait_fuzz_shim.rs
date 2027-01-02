//! Thin internal fuzz facade for `pool::tcp_wait`.
//!
//! Keeps [`ConnectionPool`], [`Scheduler`], and pool accounting crate-private
//! behind opaque wrappers so the virtual-clock driver lives cleanly in `fuzz/`.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use http::uri::{Authority, Scheme};

use super::tcp_acquire_fuzz_shim::{FuzzDiscoveryGuard, FuzzPooledConn, FuzzRecovery};
use super::{Failure, FailureSource, PoolMember, Scheduler};
use crate::AddressFamily;
use crate::body::BoxBodySend;
use crate::endpoint_discovery::evidence::FamilyCoverage;
use crate::endpoint_discovery::membership::Member;
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::pool::{
    ConnectionPool, PoolKey, PoolOrigin, PooledConnection, ProtocolHint, TcpFailover, TcpReuse,
};
use crate::runtime::RuntimeCompletion;

/// Opaque `ConnectionPool` + `Scheduler` facade for `tcp_wait` / `tcp::race` fuzzing.
pub struct FuzzTcpWaitPool {
    pub(super) pool: ConnectionPool<BoxBodySend>,
    pub(super) scheduler: Scheduler<PooledConnection<BoxBodySend>>,
    pool_origin: PoolOrigin,
}

impl FuzzTcpWaitPool {
    /// Construct a configured pool and verify `h1_wait_enabled` / `TcpReuse` conversions.
    #[allow(clippy::too_many_arguments)]
    pub fn new<R: RuntimeCompletion<Mode = SendMode>>(
        max_connections: Option<NonZeroUsize>,
        max_idle: usize,
        max_waiters: usize,
        expand_to: usize,
        stream_limit: Option<NonZeroUsize>,
        idle_timeout: Duration,
        lifetime: Option<Duration>,
        wait_timeout: Option<Duration>,
    ) -> Result<Self, AioductError> {
        let mut base = ConnectionPool::<BoxBodySend>::for_runtime::<R>()
            .without_reaper()
            .with_max_idle_per_host(max_idle)
            .with_idle_timeout(idle_timeout)
            .with_max_active_per_host(max_connections)
            .with_max_active_streams_per_connection(stream_limit);
        if let Some(life) = lifetime {
            base = base.with_max_lifetime(life);
        }
        let pool = base.with_tcp_wait(wait_timeout, expand_to, max_waiters, |_| {})?;
        let scheduler = pool
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .clone();
        for hint_idx in 0..6u8 {
            let _ = pool.h1_wait_enabled(&key_for(hint_idx));
        }
        let _ = TcpReuse::from(true);
        let _ = TcpReuse::from(false);
        Ok(Self {
            pool,
            scheduler,
            pool_origin: origin(),
        })
    }

    /// Publish active endpoint members for the fuzz origin.
    pub fn publish_members(&self, members: &[(SocketAddr, u64)], until_ms: Option<u64>) {
        let until = until_ms.map(|ms| {
            self.pool
                .now()
                .saturating_add(Duration::from_millis(ms.min(10_000)))
        });
        let built: Vec<Member> = members.iter().copied().map(member_from).collect();
        self.pool
            .member_publisher(&self.pool_origin)
            .publish(built.iter().map(|m| (m, until)))
            .run();
    }

    /// Execute one synchronous `checkout_tcp` probe across all reuse modes.
    pub fn checkout_tcp(
        &self,
        hint_idx: u8,
        reuse_mode: u8,
        selected: Option<(SocketAddr, u64)>,
    ) -> Option<FuzzPooledConn> {
        let key = key_for(hint_idx);
        let auto = key_for(0);
        let mut failover = TcpFailover::default();
        let member = selected.map(member_from);
        let got = match reuse_mode % 6 {
            0 => self.pool.checkout_tcp(&key, TcpReuse::Fresh),
            1 => self.pool.checkout_tcp(&key, TcpReuse::Exact),
            2 => self.pool.checkout_tcp(&key, TcpReuse::Http1Fallback(&auto)),
            3 => self.pool.checkout_tcp(
                &key,
                TcpReuse::Balanced {
                    failover: Some(&mut failover),
                    recovery_peers: Default::default(),
                    family: AddressFamily::Any,
                    reuse: true,
                    auto_h1: Some(&auto),
                },
            ),
            _ => member.as_ref().and_then(|selected| {
                let reuse = reuse_mode % 6 == 4;
                self.pool
                    .checkout_tcp(&key, TcpReuse::Member { selected, reuse })
            }),
        };
        got.map(|conn| {
            let owner = conn.key.clone().unwrap_or(key);
            FuzzPooledConn { conn, key: owner }
        })
    }

    /// Register one discovery waiter guard.
    pub fn wait_for_discovery(
        &self,
        deadline_ms: Option<u64>,
    ) -> Result<FuzzDiscoveryGuard, AioductError> {
        let deadline = deadline_ms.map(|ms| {
            self.pool
                .now()
                .saturating_add(Duration::from_millis(ms.min(5_000)))
        });
        self.pool
            .wait_for_discovery(key_for(0), deadline)
            .map(|guard| FuzzDiscoveryGuard::new(Box::new(guard)))
    }

    /// Check in an HTTP/1 connection or drop the connection handle.
    pub fn checkin_or_drop(&self, entry: FuzzPooledConn, checkin_if_h1: bool) {
        if checkin_if_h1 && entry.conn.is_h1() {
            self.pool.checkin(entry.key, entry.conn);
        } else {
            drop(entry);
        }
    }

    /// Report a member-scoped failure to the scheduler.
    pub fn report_failure(&self, selected: (SocketAddr, u64), identity: bool) {
        let member = member_from(selected);
        let cause = if identity {
            Failure::Identity
        } else {
            Failure::Transport
        };
        self.scheduler.failed(
            &key_for(0),
            FailureSource::Member(PoolMember::from(&member)),
            None,
            cause,
        );
    }

    /// Finish a pending recovery attempt.
    pub fn finish_recovery(&self, rec: FuzzRecovery, won: bool) {
        self.scheduler
            .finish_recovery(&rec.0, won.then_some(rec.0.member));
    }

    /// Prune expired pool entries and scheduler records/waiters.
    pub fn prune_and_expire(&self) {
        let now = self.pool.now();
        let mut retired = Vec::new();
        {
            let mut guard = self.pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            ConnectionPool::prune_expired(&mut guard, &self.pool.inner.counters, &mut retired);
        }
        for entry in retired {
            entry.dispose();
        }
        self.scheduler.expire(now);
        self.scheduler.expire_waiters(now);
    }

    /// Close the scheduler.
    pub fn close(&self) {
        self.scheduler.close();
    }

    /// Assert zero leaked slots, physical records, waiters, cache, and counters.
    pub fn assert_drained_clean(&self) {
        let state = self.scheduler.0.lock().unwrap_or_else(|e| e.into_inner());
        let total_charged: usize = state.counts.values().map(|u| u.total).sum();
        assert_eq!(total_charged, 0, "tcp_wait harness leaked charged slots");
        assert!(state.physical.is_empty(), "leaked physical records");
        assert!(state.waiters.is_empty(), "leaked waiters");
        assert!(state.discovery.is_empty(), "leaked discovery waits");
        assert!(state.cached.is_empty(), "leaked cached entries");
        drop(state);

        let inner = self.pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(inner.active.is_empty(), "leaked active counts");
        assert!(inner.san_index.is_empty(), "leaked san_index");
        drop(inner);

        let stats = self.pool.snapshot();
        assert_eq!(stats.connections, 0);
        assert_eq!(stats.reusable_connections, 0);
        assert_eq!(stats.in_flight_requests, 0);
        assert_eq!(stats.waiters, 0);
    }
}

pub(super) fn member_from((address, generation): (SocketAddr, u64)) -> Member {
    Member {
        address,
        generation,
        sources: FamilyCoverage::default(),
    }
}

pub(super) fn origin() -> PoolOrigin {
    let scheme = Scheme::HTTPS;
    let authority = Authority::from_static("race.pool.test:443");
    PoolOrigin::new(scheme, &authority)
}

pub(super) fn key_for(hint_idx: u8) -> PoolKey {
    let scheme = Scheme::HTTPS;
    let authority = Authority::from_static("race.pool.test:443");
    let hint = match hint_idx % 6 {
        0 => ProtocolHint::Auto,
        1 => ProtocolHint::AutoHttp1,
        2 => ProtocolHint::Http1,
        3 => ProtocolHint::Http2,
        4 => ProtocolHint::H2c,
        _ => ProtocolHint::AdaptiveH2c,
    };
    PoolKey::with_hint(scheme, authority, hint)
}
