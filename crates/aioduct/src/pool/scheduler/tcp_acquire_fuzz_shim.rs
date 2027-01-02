//! Thin internal fuzz facade for `pool::tcp_wait` admission and handles.
//!
//! Splits handle wrappers and `acquire_tcp` dispatch out of
//! `tcp_wait_fuzz_shim.rs` so each shim stays strictly within the 250-line ceiling.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use super::tcp_race_fuzz_shim::FuzzPendingDial;
use super::tcp_wait_fuzz_shim::{FuzzTcpWaitPool, key_for, member_from};
use super::{Completion, Recovery};
use crate::AddressFamily;
use crate::body::BoxBodySend;
use crate::client::{AttemptTimeouts, ConnectionDeadline};
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::pool::fuzz_mock::MockDriver;
use crate::pool::{PooledConnection, TcpAdmission, TcpFailover, TcpReuse};
use crate::runtime::RuntimeCompletion;

/// Opaque discovery-wait guard returned by [`FuzzTcpWaitPool::wait_for_discovery`].
pub struct FuzzDiscoveryGuard {
    _guard: Box<dyn Send>,
}

impl FuzzDiscoveryGuard {
    pub(super) fn new(guard: Box<dyn Send>) -> Self {
        Self { _guard: guard }
    }
}

/// Opaque pooled connection paired with its owning pool key.
pub struct FuzzPooledConn {
    pub(super) conn: PooledConnection<BoxBodySend>,
    pub(super) key: crate::pool::PoolKey,
}

impl FuzzPooledConn {
    /// Retire the underlying multiplex transport if applicable.
    pub fn retire_multiplex(&mut self) {
        self.conn.retire_multiplex_transport();
    }
}

/// Opaque admission outcome from [`FuzzTcpWaitPool::acquire_tcp`].
pub enum FuzzTcpAdmission {
    /// Fresh dial reservation paired with candidate list.
    Dial(Box<FuzzPendingDial>),
    /// Reused pooled connection.
    Reuse(Box<FuzzPooledConn>),
}

/// Boxed future returned by [`FuzzTcpWaitPool::acquire_tcp`].
pub type FuzzAcquireFuture = Pin<Box<dyn Future<Output = Result<FuzzTcpAdmission, AioductError>>>>;

/// Boxed future returned by [`FuzzPendingDial::race`].
pub type FuzzRaceFuture =
    Pin<Box<dyn Future<Output = Option<(FuzzTcpCompletion, FuzzPendingDial)>>>>;

/// Opaque completion receipt for a raced/attached TCP physical record.
pub struct FuzzTcpCompletion(pub(super) Completion<PooledConnection<BoxBodySend>>);

impl FuzzTcpCompletion {
    /// Mark I/O disposed and poll `tasks_disposed()` once with a no-op waker.
    pub fn finish_disposal(&self) {
        self.0.io_disposed();
        let mut fut = std::pin::pin!(self.0.tasks_disposed());
        let _ = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }
}

/// Opaque mock transport driver handle.
pub struct FuzzMockDriver(pub(super) MockDriver);

impl FuzzMockDriver {
    /// Close the mock transport driver.
    pub fn close(&mut self) {
        self.0.close();
    }
}

/// Opaque recovery handle for [`FuzzTcpWaitPool::finish_recovery`].
pub struct FuzzRecovery(pub(super) Recovery);

/// Wrap `AioductError::with_remote_addr` without widening its crate visibility.
pub fn with_remote_addr(err: AioductError, addr: SocketAddr) -> AioductError {
    err.with_remote_addr(addr)
}

pub(super) fn deadline_from(
    clock: crate::clock::MonoClock,
    connect_ms: Option<u64>,
    total_ms: Option<u64>,
) -> ConnectionDeadline {
    AttemptTimeouts::with_clock(
        clock,
        connect_ms.map(|ms| Duration::from_millis(ms.min(10_000))),
        total_ms.map(|ms| Duration::from_millis(ms.min(10_000))),
    )
    .start_connection()
}

impl FuzzTcpWaitPool {
    /// Start one `acquire_tcp` / `acquire_fresh_dial` future.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_tcp<R: RuntimeCompletion<Mode = SendMode>>(
        &self,
        hint_idx: u8,
        reuse_mode: u8,
        family: AddressFamily,
        selected: Option<(SocketAddr, u64)>,
        connect_ms: Option<u64>,
        total_ms: Option<u64>,
        prior_error: Option<AioductError>,
    ) -> Option<FuzzAcquireFuture> {
        let pool_ref = self.pool.clone();
        let key = key_for(hint_idx);
        let key_save = key.clone();
        let auto = key_for(0);
        let member = selected.map(member_from);
        let mode = reuse_mode % 6;
        let fut: FuzzAcquireFuture = if matches!(mode, 4 | 5) {
            let m = member?;
            Box::pin(async move {
                let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                let reuse = TcpReuse::Member {
                    selected: &m,
                    reuse: mode == 4,
                };
                let adm = pool_ref
                    .acquire_tcp::<R>(&key, reuse, &mut dl, None)
                    .await?;
                Ok(wrap_admission(adm, key_save))
            })
        } else {
            Box::pin(async move {
                let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                let adm = match mode {
                    0 => {
                        let (d, a) = pool_ref
                            .acquire_fresh_dial::<R>(&key, &mut dl, None)
                            .await?;
                        TcpAdmission::Dial(d, Box::new(a))
                    }
                    1 => {
                        pool_ref
                            .acquire_tcp::<R>(&key, TcpReuse::Exact, &mut dl, None)
                            .await?
                    }
                    2 => {
                        pool_ref
                            .acquire_tcp::<R>(&key, TcpReuse::Http1Fallback(&auto), &mut dl, None)
                            .await?
                    }
                    _ => {
                        let mut failover = TcpFailover {
                            tried: Default::default(),
                            error: prior_error.map(Box::new),
                        };
                        let reuse = TcpReuse::Balanced {
                            failover: Some(&mut failover),
                            recovery_peers: Default::default(),
                            family,
                            reuse: true,
                            auto_h1: Some(&auto),
                        };
                        pool_ref
                            .acquire_tcp::<R>(&key, reuse, &mut dl, None)
                            .await?
                    }
                };
                Ok(wrap_admission(adm, key_save))
            })
        };
        Some(fut)
    }
}

fn wrap_admission(
    adm: TcpAdmission<BoxBodySend>,
    fallback_key: crate::pool::PoolKey,
) -> FuzzTcpAdmission {
    match adm {
        TcpAdmission::Dial(d, a) => {
            FuzzTcpAdmission::Dial(Box::new(FuzzPendingDial::new(d, *a, fallback_key)))
        }
        TcpAdmission::Reuse(conn) => {
            let key = conn.key.clone().unwrap_or(fallback_key);
            FuzzTcpAdmission::Reuse(Box::new(FuzzPooledConn { conn, key }))
        }
    }
}
