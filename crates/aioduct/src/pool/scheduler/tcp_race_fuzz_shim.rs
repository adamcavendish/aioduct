//! Thin internal fuzz facade for `pool::scheduler::tcp::race`.
//!
//! Keeps [`DialCandidates`], [`ActiveReservation`], [`Effects`], and
//! `fuzz_mock::{make_h1_conn, make_h2_conn}` crate-private behind opaque wrappers.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use super::tcp_acquire_fuzz_shim::{
    FuzzMockDriver, FuzzPooledConn, FuzzRaceFuture, FuzzTcpCompletion, deadline_from,
};
use super::tcp_wait_fuzz_shim::FuzzTcpWaitPool;
use super::{BalancedDial, DialCandidates, Effects, PhysicalId};
use crate::body::BoxBodySend;
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::observer::ConnectAttemptObserver;
use crate::pool::fuzz_mock::{make_h1_conn, make_h2_conn};
use crate::pool::{ActiveReservation, PoolKey, PooledConnection};
use crate::runtime::RuntimeCompletion;
use crate::runtime::transport::DialTicket;

/// Opaque pending dial reservation and candidate list.
pub struct FuzzPendingDial {
    dials: DialCandidates<PooledConnection<BoxBodySend>>,
    active: ActiveReservation<BoxBodySend>,
    key: PoolKey,
}

/// Outcome returned by [`FuzzPendingDial::attach_dial`].
#[derive(Default)]
pub struct FuzzAttachOutcome {
    /// Background observation task produced when dialing started.
    pub observation: Option<Pin<Box<dyn Future<Output = ()>>>>,
    /// Multiplexed exchange tracker task when an HTTP/2 connection attached.
    pub tracker: Option<Pin<Box<dyn Future<Output = ()>>>>,
    /// Completion receipt for the attached physical record.
    pub completion: Option<FuzzTcpCompletion>,
    /// Mock transport driver to close during teardown.
    pub driver: Option<FuzzMockDriver>,
    /// Checked-out HTTP/1 connection handle when attached as H1.
    pub checked_out: Option<FuzzPooledConn>,
}

impl FuzzPendingDial {
    pub(super) fn new(
        dials: DialCandidates<PooledConnection<BoxBodySend>>,
        active: ActiveReservation<BoxBodySend>,
        key: PoolKey,
    ) -> Self {
        Self { dials, active, key }
    }

    /// Force direct HTTP/1 redial mode on the candidate list.
    pub fn prepare_direct_h1_redial(&mut self) {
        self.dials.prepare_direct_h1_redial();
    }

    /// Drive `DialCandidates::race_for_fuzz` and return the winning completion
    /// plus surviving pending dial state when connected.
    pub fn race<R, F, Fut>(
        mut self,
        pool: &FuzzTcpWaitPool,
        connect_ms: Option<u64>,
        total_ms: Option<u64>,
        observer: Option<Arc<dyn ConnectAttemptObserver>>,
        on_obs: impl Fn(Pin<Box<dyn Future<Output = ()>>>) + 'static,
        connect: F,
    ) -> FuzzRaceFuture
    where
        R: RuntimeCompletion<Mode = SendMode>,
        F: Fn(SocketAddr, DialTicket) -> Fut + 'static,
        Fut: Future<Output = io::Result<()>> + 'static,
    {
        let dl = deadline_from(pool.pool.clock(), connect_ms, total_ms);
        Box::pin(async move {
            let res = self
                .dials
                .race_for_fuzz::<R, _, _>(
                    &mut self.active,
                    dl,
                    observer.as_deref(),
                    move |observe| on_obs(Box::pin(observe.run())),
                    connect,
                )
                .await;
            match res {
                Ok(BalancedDial::Connected((), candidate, _addr)) => {
                    Some((FuzzTcpCompletion(candidate.completion()), self))
                }
                Ok(BalancedDial::Reuse(_)) => None,
                Ok(BalancedDial::Reroute) | Err(_) => {
                    let _ = self.dials.take_prior_failure();
                    let _ = self.dials.take_tried();
                    None
                }
            }
        })
    }

    /// Drive `DialCandidates::while_current` with a scripted inner future.
    pub fn while_current<R, Fut>(
        self,
        pool: &FuzzTcpWaitPool,
        comp: Option<&FuzzTcpCompletion>,
        deadline_ms: Option<u64>,
        delay: Fut,
    ) -> Option<Pin<Box<dyn Future<Output = ()>>>>
    where
        R: RuntimeCompletion<Mode = SendMode>,
        Fut: Future<Output = ()> + 'static,
    {
        let comp_id = comp?.0.id;
        let dl = deadline_from(pool.pool.clock(), deadline_ms, deadline_ms).acquisition_deadline();
        Some(Box::pin(async move {
            let _ = self
                .dials
                .while_current::<R, _>(comp_id, dl, async move {
                    delay.await;
                    Ok::<(), ()>(())
                })
                .await;
        }))
    }

    /// Exercise `tcp_setup_failed` and member accessors.
    pub fn tcp_setup_failed(
        &mut self,
        pool: &FuzzTcpWaitPool,
        comp: Option<&FuzzTcpCompletion>,
        err: &AioductError,
    ) {
        let id = comp.map_or(PhysicalId(0), |c| c.0.id);
        self.dials.tcp_setup_failed(id, err, pool.pool.now());
        let _ = self.dials.member_generation();
        let _ = self.dials.member_withdrawn();
        let _ = self.dials.member_address();
    }

    /// Drive `DialCandidates::wait_for_failover`.
    pub fn wait_for_failover<R: RuntimeCompletion<Mode = SendMode>>(
        self,
        pool: &FuzzTcpWaitPool,
        deadline_ms: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = ()>>> {
        let dl = deadline_from(pool.pool.clock(), deadline_ms, deadline_ms);
        Box::pin(async move {
            let _ = self.dials.wait_for_failover::<R>(dl).await;
            drop(self.active);
        })
    }

    /// Start, simulate handshake, and attach an H1 or H2 mock connection.
    pub fn attach_dial<R: RuntimeCompletion<Mode = SendMode>>(
        self,
        pool: &FuzzTcpWaitPool,
        is_h2: bool,
        reusable: bool,
        wrong_addr: bool,
        default_addr: SocketAddr,
        wrong_ip_addr: SocketAddr,
    ) -> FuzzAttachOutcome {
        let mut outcome = FuzzAttachOutcome::default();
        let mut start_fut = std::pin::pin!(self.dials.start::<R>());
        let Poll::Ready(Ok((cand, ticket, observe))) = start_fut
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            return outcome;
        };
        outcome.observation = Some(Box::pin(observe.run()));
        if let Ok((lifetime, returned)) = ticket.start() {
            let _ = returned.send(());
            lifetime.finish(Ok(()));
        }
        let comp = cand.completion();
        let phys_id = cand.physical_id();
        let group = cand.group();
        let member = comp.pool.upgrade().and_then(|p| {
            p.lock()
                .ok()
                .and_then(|s| s.physical.get(&phys_id).and_then(|r| r.member))
        });
        outcome.completion = Some(FuzzTcpCompletion(comp));
        let use_h2 = if self.key.can_negotiate_h1() {
            is_h2
        } else {
            self.key.allows_tcp_h2()
        };
        let created = pool.pool.now();
        let built = if use_h2 {
            make_h2_conn(created)
        } else {
            make_h1_conn(created)
        };
        let Some((mut conn, mut driver)) = built else {
            return outcome;
        };
        conn.remote_addr = Some(if wrong_addr {
            wrong_ip_addr
        } else {
            member.map_or(default_addr, |m| m.address)
        });
        conn.task_group = Some(group);
        if !cand.attach(&mut conn) {
            drop(conn);
            driver.close();
            return outcome;
        }
        outcome.driver = Some(FuzzMockDriver(driver));
        if conn.is_h2_or_h3() {
            let tracker = pool.pool.track_exchanges(&self.key, &mut conn, reusable);
            outcome.tracker = Some(Box::pin(tracker));
            pool.pool.checkin(self.key.clone(), conn);
            pool.scheduler
                .finish_negotiation(&self.key, phys_id, member, None);
        } else {
            let mut effects = Effects::default();
            let h1_key = self
                .key
                .h1_reuse_key()
                .map_or(self.key.clone(), |k| k.into_owned());
            pool.scheduler.attach_h1(phys_id, &h1_key, &mut effects);
            effects.run();
            pool.scheduler
                .finish_negotiation(&self.key, phys_id, member, conn.remote_addr);
            let mut inner = pool.pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            *inner.active.entry(h1_key.clone()).or_default() += 1;
            conn.pool = inner.this.clone();
            conn.key = Some(h1_key.clone());
            drop(inner);
            outcome.checked_out = Some(FuzzPooledConn { conn, key: h1_key });
        }
        outcome
    }

    /// Exercise `direct_protocol` and `h1_redial` probes.
    pub fn direct_protocol_probe(&mut self, addrs: &[SocketAddr]) {
        let _ = self
            .dials
            .direct_protocol(addrs, &mut self.active, |_| true);
        let _ = self.dials.h1_redial();
    }
}
