//! Native acquisition for physical dials, exclusive H1 senders and multiplexed
//! exchanges. Lock pool metadata before scheduler state. Dispatch callbacks,
//! disposals and wakers after releasing both locks.

use std::future::{Future, poll_fn};
use std::io;
use std::mem;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use http::uri::Scheme;

use super::h2_exchange::ExchangeUnavailable;
use super::scheduler::{
    AcquireRejection, Acquired, Balance, Effects, NativeAdmission, PoolMember, Recovery,
    RecoveryPeers, SpareDemand, TriedMembers,
};
use super::{
    ActiveReservation, ActiveStreamPermit, ConnectionPool, DialCandidates, PoolKey,
    PooledConnection, ProtocolHint,
};
#[cfg(feature = "rustls")]
use super::{AliasResolution, AliasRoute};
use crate::client::ConnectionDeadline;
use crate::core::time::MonoTime;
use crate::endpoint_discovery::membership::Member;
use crate::error::{AioductError, PoolLimitKind};
use crate::observer::{AttemptObserver, ConnectionAcquisitionPhase};
use crate::runtime::RuntimeCompletion;
use crate::runtime::time::SleepUntilMono;
use crate::{AddressFamily, NoEndpointsReason};

pub(crate) enum TcpAdmission<B> {
    Reuse(PooledConnection<B>),
    Dial(
        DialCandidates<PooledConnection<B>>,
        Box<ActiveReservation<B>>,
    ),
}

/// The scheduler needs only the generation history. Keep the original
/// setup error with its caller until no untried candidate remains.
#[derive(Default)]
pub(crate) struct TcpFailover {
    pub(crate) tried: TriedMembers,
    pub(crate) error: Option<Box<AioductError>>,
}

/// Only the initial acquisition of an H3 version retry can borrow an idle H1
/// from the automatic route. A FIFO ticket or a new dial still uses its exact key.
pub(crate) enum TcpReuse<'a> {
    Fresh,
    Exact,
    Http1Fallback(&'a PoolKey),
    Balanced {
        failover: Option<&'a mut TcpFailover>,
        recovery_peers: RecoveryPeers,
        family: AddressFamily,
        reuse: bool,
        auto_h1: Option<&'a PoolKey>,
    },
    #[allow(dead_code, reason = "selected by endpoint-aware TCP dispatch")]
    Member {
        selected: &'a Member,
        reuse: bool,
    },
}

impl From<bool> for TcpReuse<'_> {
    fn from(allowed: bool) -> Self {
        if allowed { Self::Exact } else { Self::Fresh }
    }
}

impl TcpReuse<'_> {
    fn checkout<T>(
        &self,
        key: &PoolKey,
        mut lookup: impl FnMut(&PoolKey, bool) -> Option<T>,
    ) -> Option<T> {
        match self {
            // Balanced admission compares compatible senders and dial capacity together.
            Self::Balanced { .. } | Self::Fresh | Self::Member { reuse: false, .. } => None,
            // Stream offers must respect the selected member's negotiation and FIFO.
            Self::Member { reuse: true, .. } => lookup(key, true),
            Self::Exact => lookup(key, false),
            Self::Http1Fallback(auto) => lookup(key, true).or_else(|| lookup(auto, true)),
        }
    }
}

impl<B: 'static> ConnectionPool<B> {
    pub(crate) fn checkout_tcp(
        &self,
        key: &PoolKey,
        reuse: TcpReuse<'_>,
    ) -> Option<PooledConnection<B>> {
        if matches!(reuse, TcpReuse::Member { .. }) {
            return None;
        }
        reuse.checkout(key, |owner, h1_only| {
            self.checkout_matching(owner, |conn| !h1_only || conn.is_h1())
        })
    }

    pub(crate) fn wait_for_discovery(
        &self,
        key: PoolKey,
        deadline: Option<Instant>,
    ) -> Result<impl Drop + use<B>, AioductError> {
        let deadline = deadline.map(|end| self.clock.at(end));
        self.wait_for_discovery_mono(key, deadline)
    }

    pub(super) fn wait_for_discovery_mono(
        &self,
        key: PoolKey,
        deadline: Option<MonoTime>,
    ) -> Result<impl Drop + use<B>, AioductError> {
        let scheduler = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .physical
            .clone();
        scheduler
            .wait_for_discovery(key, deadline)
            .ok_or(AioductError::PoolLimit {
                kind: PoolLimitKind::MaxWaiters,
                limit: Some(self.max_waiters),
            })
    }

    pub(crate) fn with_tcp_wait(
        mut self,
        timeout: Option<Duration>,
        expand_to: usize,
        waiters: usize,
        start_reaper: fn(&Self),
    ) -> Result<Self, AioductError> {
        let expand_to = NonZeroUsize::new(expand_to).ok_or(AioductError::ZeroLimit {
            field: "pool_http2_expand_to",
        })?;
        self.max_waiters = waiters;
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.wait_timeout = timeout;
        self.has_physical_limit = inner.max_active_per_host.is_some();
        self.start_wait_reaper = Some(start_reaper);
        inner.physical.configure_tcp(
            waiters,
            expand_to,
            inner.idle_timeout,
            inner.max_lifetime,
            NativeAdmission {
                queue_h1: self.has_physical_limit && timeout.is_some_and(|wait| !wait.is_zero()),
                ready: PooledConnection::is_ready,
                h1_id: |conn| conn.physical_id.filter(|_| conn.is_h1()),
                put: |conn, key, since| {
                    if let Some(pool) = conn.pool.upgrade() {
                        Self::checkin_at(&pool, key, conn, Some(since));
                    } else if let Some(group) = &conn.task_group {
                        group.close();
                    }
                },
                stream: |source, ticket| {
                    if source.is_multiplex_retired() {
                        return Err(ExchangeUnavailable::Ineligible);
                    }
                    let budget = source
                        .exchange_budget
                        .as_ref()
                        .ok_or(ExchangeUnavailable::Ineligible)?;
                    source
                        .clone_multiplex_sender(Some(budget.reserve(ticket)?))
                        .ok_or(ExchangeUnavailable::Ineligible)
                },
                refund_offer: |conn| {
                    if conn.member.is_none() {
                        return;
                    }
                    match &mut conn.active_stream_permit {
                        Some(ActiveStreamPermit::H2(lease)) => lease.refund_offer(),
                        #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
                        Some(ActiveStreamPermit::H3(lease)) => lease.refund_offer(),
                        _ => {}
                    }
                },
            },
        );
        drop(inner);
        Ok(self)
    }

    pub(crate) fn h1_wait_enabled(&self, key: &PoolKey) -> bool {
        self.has_physical_limit
            && self.wait_timeout.is_some_and(|wait| !wait.is_zero())
            && (matches!(key.protocol, ProtocolHint::AutoHttp1 | ProtocolHint::Http1)
                || (key.protocol == ProtocolHint::Auto && key.origin.scheme == Scheme::HTTP))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn has_physical_limit(&self) -> bool {
        self.has_physical_limit
    }

    /// A recovered request must dial fresh, even if another H1 is returned
    /// while waiting for the stale transport to finish closing.
    pub(crate) async fn acquire_fresh_dial<R: RuntimeCompletion>(
        &self,
        key: &PoolKey,
        connection: &mut ConnectionDeadline,
        observer: Option<&AttemptObserver>,
    ) -> Result<(DialCandidates<PooledConnection<B>>, ActiveReservation<B>), AioductError> {
        match self
            .acquire_tcp::<R>(key, false, connection, observer)
            .await?
        {
            TcpAdmission::Dial(dials, active) => Ok((dials, *active)),
            TcpAdmission::Reuse(_) => unreachable!("fresh-only acquisition only reserves dials"),
        }
    }

    pub(crate) async fn acquire_tcp<'a, R: RuntimeCompletion>(
        &self,
        key: &PoolKey,
        reuse: impl Into<TcpReuse<'a>>,
        connection: &mut ConnectionDeadline,
        observer: Option<&AttemptObserver>,
    ) -> Result<TcpAdmission<B>, AioductError> {
        Ok(self
            .acquire_routed::<R>(
                key,
                reuse,
                connection,
                observer,
                #[cfg(feature = "rustls")]
                None,
                #[cfg(feature = "rustls")]
                std::future::ready(AliasResolution::Unavailable),
            )
            .await?
            .unwrap_or_else(|| unreachable!("exact acquisition always selects a resource")))
    }

    pub(crate) async fn acquire_routed<'a, R: RuntimeCompletion>(
        &self,
        key: &PoolKey,
        reuse: impl Into<TcpReuse<'a>>,
        connection: &mut ConnectionDeadline,
        observer: Option<&AttemptObserver>,
        #[cfg(feature = "rustls")] mut discovery: Option<AliasRoute<'_>>,
        #[cfg(feature = "rustls")] alias_dns: impl Future<Output = AliasResolution>,
    ) -> Result<Option<TcpAdmission<B>>, AioductError> {
        self.clock.assert_runtime::<R>();
        let (physical, limit) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (
                inner.physical.clone(),
                inner.max_active_per_host.map(NonZeroUsize::get),
            )
        };
        let wait = self.wait_timeout.unwrap_or_default();
        let mut lookup = reuse.into();
        let mut failover = None;
        let (member, balance, reuse, auto_h1) = match &mut lookup {
            TcpReuse::Balanced {
                failover: previous,
                recovery_peers,
                family,
                reuse,
                auto_h1,
            } => {
                failover = previous.take();
                let tried = failover
                    .as_deref_mut()
                    .map(|state| mem::take(&mut state.tried))
                    .unwrap_or_default();
                (
                    None,
                    Some(Balance {
                        recovery_peers: mem::take(recovery_peers),
                        family: *family,
                        tried,
                    }),
                    *reuse,
                    *auto_h1,
                )
            }
            TcpReuse::Member { selected, reuse } => {
                (Some(PoolMember::from(*selected)), None, *reuse, None)
            }
            _ => (None, None, !matches!(lookup, TcpReuse::Fresh), None),
        };
        let queue = if reuse && key.allows_tcp_h2() {
            self.wait_timeout != Some(Duration::ZERO)
        } else {
            self.has_physical_limit && !wait.is_zero()
        };
        // The FIFO must be able to expire a ticket while its caller is unpolled.
        // Use the attempt's absolute deadline for queued and unclaimed assignments.
        let pool_end = connection.pool_wait_deadline(wait);
        let admission = connection.admission_deadline(pool_end);
        let deadline = admission.end.map(|end| self.clock.at(end));
        let mut acquisition = physical.acquire_tcp(key.clone(), reuse, deadline, queue);
        acquisition.join_recovery = self.wait_timeout != Some(Duration::ZERO);
        acquisition.member = member;
        let balanced = balance.is_some();
        acquisition.balance = balance;
        let mut wake_at = None;
        let mut timer = pin!(None::<SleepUntilMono<R>>);
        #[cfg(feature = "rustls")]
        let mut alias_dns = Some(pin!(alias_dns));
        #[cfg(feature = "rustls")]
        let allow_alias = !matches!(lookup, TcpReuse::Balanced { .. } | TcpReuse::Member { .. });

        // A return between the dispatcher's initial lookup and this poll
        // must either be found here or see the registered waiter.
        let mut first_poll = true;
        let mut acquire = pin!(poll_fn(|cx| {
            let mut waker = Some(cx.waker().clone());
            let mut effects = Effects::default();
            let mut retired = Vec::new();
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let initial = mem::take(&mut first_poll);
            let result = loop {
                if initial
                    && deadline.is_none_or(|end| self.clock.now() < end)
                    && let Some(conn) = lookup.checkout(key, |owner, h1_only| {
                        self.checkout_locked(
                            &mut inner,
                            owner,
                            |conn| {
                                conn.member == acquisition.member
                                    && (!(queue || h1_only) || conn.is_h1())
                            },
                            &mut retired,
                            &mut effects,
                        )
                    })
                {
                    break Poll::Ready(Ok(TcpAdmission::Reuse(conn)));
                }
                if !initial
                    && !balanced
                    && reuse
                    && let Some(h1_key) = key.h1_reuse_key().as_deref()
                {
                    Self::offer_cached_h1(&mut inner, h1_key, &mut retired, &mut effects);
                }
                let ControlFlow::Break(result) =
                    acquisition.poll_deferred(&mut waker, &mut effects, auto_h1)
                else {
                    continue;
                };
                #[cfg(all(feature = "rustls", feature = "http3"))]
                if initial && result.is_pending() && key.h3_endpoint.is_some() {
                    // Keep the original wait deadline even if concurrent alias
                    // DNS completes before this ticket is granted a dial.
                    connection.pool_wait_end = pool_end;
                }
                // A displaced ticket can switch from waiting for a stream
                // to needing a physical slot without leaving the FIFO.
                let managed_h3 = key.h3_endpoint.is_some() && acquisition.member.is_some();
                match &result {
                    Poll::Pending if initial || managed_h3 || key.h3_endpoint.is_none() => {
                        retired.extend(Self::take_spare(&mut inner, key, SpareDemand::Queued));
                    }
                    Poll::Ready(Err(AcquireRejection::Capacity | AcquireRejection::QueueFull))
                        if managed_h3 =>
                    {
                        retired.extend(Self::take_spare(&mut inner, key, SpareDemand::StaleH3));
                    }
                    _ => {}
                }
                break result.map_ok(|resource| {
                    let (mut conn, owner) = match resource {
                        Acquired::Dial(reservation) => {
                            *inner.active.entry(key.clone()).or_default() += 1;
                            let mut active =
                                ActiveReservation::new(Arc::downgrade(&self.inner), key.clone());
                            if let (Some(id), Some(member)) =
                                (reservation.recovery, reservation.member)
                            {
                                active.recovery = Some(Box::new(Recovery {
                                    key: key.clone(),
                                    member,
                                    id,
                                }));
                            }
                            if reuse && key.allows_tcp_h2() {
                                active.negotiation =
                                    Some((key.clone(), reservation.id, reservation.member));
                            }
                            let mut dials = physical.dial_candidates(key, Some(reservation));
                            dials.set_balance(acquisition.balance.take(), reuse);
                            if initial && reuse {
                                dials.auto_h1 = auto_h1.map(|owner| Box::new(owner.clone()));
                            }
                            return TcpAdmission::Dial(dials, Box::new(active));
                        }
                        Acquired::Stream(conn, owner) => (conn, owner),
                        Acquired::Reuse(lease) => lease.into_attached(),
                    };
                    *inner.active.entry(owner.clone()).or_default() += 1;
                    conn.pool = Arc::downgrade(&self.inner);
                    conn.key = Some(owner);
                    TcpAdmission::Reuse(conn)
                });
            };
            // Check and subscribe under the same metadata lock used to publish a
            // sender. Until a candidate appears this ticket only waits by name.
            #[cfg(feature = "rustls")]
            if allow_alias
                && result.is_pending()
                && let Some(route) = discovery
            {
                if inner.has_alias_candidate(route) {
                    if !initial {
                        physical.watch_alias(&acquisition, None);
                    }
                    discovery = None;
                } else if initial {
                    physical.watch_alias(&acquisition, Some(route.alternate));
                }
            }
            drop(inner);
            for entry in retired {
                entry.dispose();
            }
            effects.run();
            // Register the ticket before polling DNS. An exact handoff can win
            // while resolution is pending and both paths share the same timer.
            #[cfg(feature = "rustls")]
            if allow_alias
                && reuse
                && result.is_pending()
                && discovery.is_none()
                && let Some(dns) = &mut alias_dns
                && let Poll::Ready(admission) = dns.as_mut().poll(cx)
            {
                alias_dns = None;
                if matches!(admission, AliasResolution::RouteFailed) {
                    return Poll::Ready(Ok(None));
                }
                if let AliasResolution::Resolved(admission) = admission {
                    let mut effects = Effects::default();
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    physical.register_alias(&acquisition, *admission, &mut inner, &mut effects);
                    drop(inner);
                    effects.run();
                }
            }
            // One timer covers the caller's deadline and any earlier DNS
            // cutoff. Expiry of a member only triggers a new claim check.
            if !initial && result.is_pending() {
                let end = deadline.into_iter().chain(acquisition.member_until).min();
                if end != wake_at {
                    wake_at = end;
                    timer
                        .as_mut()
                        .set(end.map(|at| self.clock.sleep_until::<R>(at)));
                }
                if let Some(sleep) = timer.as_mut().as_pin_mut()
                    && sleep.poll(cx).is_ready()
                {
                    if end == deadline {
                        return Poll::Ready(Err(AcquireRejection::Timeout));
                    }
                    wake_at = None;
                    timer.as_mut().set(None);
                    cx.waker().wake_by_ref();
                }
            }
            result.map_ok(Some)
        }));
        let first = poll_fn(|cx| Poll::Ready(acquire.as_mut().poll(cx))).await;
        let mut phase = None;
        let result = match first {
            Poll::Ready(result) => result,
            Poll::Pending => {
                phase = observer
                    .and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::PoolWait));
                // A dial can be contended before the first response starts idle
                // maintenance, including when connection reuse is disabled.
                if deadline.is_some()
                    && let Some(start) = self.start_wait_reaper
                {
                    start(self);
                }
                acquire.await
            }
        }
        .map_err(|error| match error {
            AcquireRejection::Capacity => AioductError::PoolLimit {
                kind: PoolLimitKind::MaxConnectionsPerKey,
                limit,
            },
            AcquireRejection::Http2Busy => AioductError::PoolLimit {
                kind: PoolLimitKind::Http2Busy,
                limit: None,
            },
            AcquireRejection::QueueFull => AioductError::PoolLimit {
                kind: PoolLimitKind::MaxWaiters,
                limit: Some(self.max_waiters),
            },
            AcquireRejection::Timeout => admission.timeout_error(),
            AcquireRejection::IncompatibleFamily => AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::AddressFamilyMismatch,
            },
            // Withdrawals can consume the last permitted redial without
            // a transport failure. No address remains for this acquisition.
            AcquireRejection::Exhausted => {
                failover.and_then(|state| state.error.take()).map_or_else(
                    || io::Error::from(io::ErrorKind::AddrNotAvailable).into(),
                    |failure| *failure,
                )
            }
            AcquireRejection::Isolated => AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::AllIsolated,
            },
            AcquireRejection::Stale => AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::MaxStaleExceeded,
            },
            AcquireRejection::Withdrawn if balanced => AioductError::NoAvailableEndpoints {
                reason: NoEndpointsReason::ConfirmedEmpty,
            },
            AcquireRejection::Withdrawn => io::Error::from(io::ErrorKind::AddrNotAvailable).into(),
            AcquireRejection::Closed => io::Error::other("connection pool is closed").into(),
        });
        if let Some(phase) = &mut phase {
            phase.result(&result);
        }
        result
    }
}
