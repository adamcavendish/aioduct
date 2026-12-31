//! Deterministic single-threaded virtual-clock fuzz harness for
//! `pool::tcp_wait` and `pool::scheduler::tcp::race`.
//!
//! Uses a self-contained virtual timer wheel implementing `RuntimeCompletion`
//! without exposing `runtime/fake.rs` or enabling `rustls`.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime};

use http::uri::{Authority, Scheme};

use super::{
    BalancedDial, Completion, DialCandidates, DialObservation, Effects, Failure, FailureSource,
    PoolMember, Recovery,
};
use crate::AddressFamily;
use crate::body::BoxBodySend;
use crate::client::{AttemptTimeouts, ConnectionDeadline};
use crate::endpoint_discovery::membership::Member;
use crate::error::{AioductError, HttpProtocolError, IoError, PoolLimitKind};
use crate::mode::SendMode;
use crate::observer::{ConnectAttempt, ConnectAttemptObserver};
use crate::pool::fuzz_mock::{MockDriver, make_h1_conn, make_h2_conn};
use crate::pool::{
    ActiveReservation, ConnectionPool, PoolKey, PoolOrigin, PooledConnection, ProtocolHint,
    TcpAdmission, TcpFailover, TcpReuse,
};
use crate::runtime::RuntimeCompletion;
use crate::runtime::endpoint_resolution::evidence::FamilyCoverage;
use crate::runtime::transport::DialTicket;
use crate::tls::TlsError;

// ---------------------------------------------------------------------------
// Self-contained virtual-clock RuntimeCompletion (zero threads, zero fake.rs)
// ---------------------------------------------------------------------------

struct TimerEntry {
    waker: Waker,
    fired: bool,
}

struct VirtualClockState {
    now: Instant,
    next_id: u64,
    timers: BTreeMap<(Instant, u64), TimerEntry>,
}

impl VirtualClockState {
    fn new() -> Self {
        Self {
            now: Instant::now(),
            next_id: 1,
            timers: BTreeMap::new(),
        }
    }

    fn advance(&mut self, delta: Duration) {
        if let Some(next) = self.now.checked_add(delta) {
            self.now = next;
        }
        self.fire_due();
    }

    fn fire_due(&mut self) {
        let now = self.now;
        let due_keys: Vec<_> = self
            .timers
            .range(..=(now, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for key in due_keys {
            if let Some(entry) = self.timers.get_mut(&key)
                && !entry.fired
            {
                entry.fired = true;
                entry.waker.wake_by_ref();
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timers
            .iter()
            .find(|(_, e)| !e.fired)
            .map(|((at, _), _)| *at)
    }

    fn active_timers(&self) -> usize {
        self.timers.len()
    }
}

thread_local! {
    static TCP_WAIT_CLOCK: RefCell<Option<Rc<RefCell<VirtualClockState>>>> =
        const { RefCell::new(None) };
}

fn current_clock() -> Rc<RefCell<VirtualClockState>> {
    TCP_WAIT_CLOCK.with(|slot| {
        if let Some(clock) = slot.borrow().as_ref() {
            Rc::clone(clock)
        } else {
            let clock = Rc::new(RefCell::new(VirtualClockState::new()));
            *slot.borrow_mut() = Some(Rc::clone(&clock));
            clock
        }
    })
}

fn reset_virtual_clock() -> Rc<RefCell<VirtualClockState>> {
    let clock = Rc::new(RefCell::new(VirtualClockState::new()));
    TCP_WAIT_CLOCK.with(|slot| {
        *slot.borrow_mut() = Some(Rc::clone(&clock));
    });
    clock
}

struct FuzzSleep {
    clock: Rc<RefCell<VirtualClockState>>,
    deadline: Instant,
    id: Option<u64>,
}

// SAFETY: `FuzzRuntime` is strictly single-threaded and only driven inside
// `run_tcp_wait_and_race_sequence`; `FuzzSleep` is never sent across threads.
unsafe impl Send for FuzzSleep {}

impl Future for FuzzSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.deadline;
        let current_id = self.id;
        let mut state = self.clock.borrow_mut();
        if state.now >= deadline {
            if let Some(id) = current_id {
                state.timers.remove(&(deadline, id));
                drop(state);
                self.id = None;
            }
            return Poll::Ready(());
        }
        let id = match current_id {
            Some(id) => id,
            None => {
                let id = state.next_id;
                state.next_id = state.next_id.saturating_add(1);
                id
            }
        };
        state.timers.insert(
            (deadline, id),
            TimerEntry {
                waker: cx.waker().clone(),
                fired: false,
            },
        );
        drop(state);
        self.id = Some(id);
        Poll::Pending
    }
}

impl Drop for FuzzSleep {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.clock.borrow_mut().timers.remove(&(self.deadline, id));
        }
    }
}

struct FuzzRuntime;

impl RuntimeCompletion for FuzzRuntime {
    type Mode = SendMode;
    type Sleep = FuzzSleep;

    fn now() -> Instant {
        current_clock().borrow().now
    }

    fn system_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        let clock = current_clock();
        let deadline = clock
            .borrow()
            .now
            .checked_add(duration)
            .unwrap_or_else(|| clock.borrow().now);
        FuzzSleep {
            clock,
            deadline,
            id: None,
        }
    }

    fn sleep_until(deadline: Instant) -> Self::Sleep {
        FuzzSleep {
            clock: current_clock(),
            deadline,
            id: None,
        }
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        let clock = current_clock();
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..256 {
            if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
                return Ok(output);
            }
            let next = clock.borrow().next_deadline();
            if let Some(at) = next {
                let mut state = clock.borrow_mut();
                if at > state.now {
                    state.now = at;
                }
                state.fire_due();
            } else {
                break;
            }
        }
        Err(AioductError::Timeout)
    }
}

// ---------------------------------------------------------------------------
// Recording observer for ConnectAttemptObserver
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingConnectObserver {
    starts: AtomicUsize,
    failures: AtomicUsize,
    cancels: AtomicUsize,
    selected: AtomicUsize,
}

impl ConnectAttemptObserver for RecordingConnectObserver {
    fn connect_attempt_started(&self, _attempt: ConnectAttempt) {
        self.starts.fetch_add(1, Ordering::Relaxed);
    }

    fn connect_attempt_succeeded(&self, _attempt: ConnectAttempt) {}

    fn connect_attempt_selected(&self, _attempt: ConnectAttempt) {
        self.selected.fetch_add(1, Ordering::Relaxed);
    }

    fn connect_attempt_failed(&self, _attempt: ConnectAttempt, _error: &AioductError) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    fn connect_attempt_cancelled(&self, _attempt: ConnectAttempt) {
        self.cancels.fetch_add(1, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------------------
// Public fuzz types
// ---------------------------------------------------------------------------

/// Limits for `run_tcp_wait_and_race_sequence`.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct FuzzTcpWaitLimits {
    pub max_connections: Option<u8>,
    pub max_idle: u8,
    pub max_waiters: u8,
    pub expand_to: u8,
    pub stream_limit: u8,
    pub idle_timeout_ms: u64,
    pub lifetime_ms: Option<u64>,
    pub wait_timeout_ms: Option<u64>,
}

/// Scripted action for `tcp_wait` + `tcp/race` fuzzing.
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub enum FuzzTcpWaitOp {
    PublishMembers {
        addr_mask: u8,
        bump_gen_mask: u8,
        until_ms: Option<u64>,
    },
    CheckoutTcp {
        hint_idx: u8,
        reuse_mode: u8,
        member_slot: u8,
    },
    WaitForDiscovery {
        deadline_ms: Option<u64>,
    },
    DropDiscovery {
        idx: u8,
    },
    StartAcquire {
        hint_idx: u8,
        reuse_mode: u8,
        family_idx: u8,
        member_slot: u8,
        connect_ms: Option<u64>,
        total_ms: Option<u64>,
        with_prior_error: bool,
    },
    PollAcquire {
        idx: u8,
    },
    DropAcquire {
        idx: u8,
    },
    StartRace {
        dial_idx: u8,
        outcome_seed: u64,
        h1_only: bool,
        with_observer: bool,
        connect_ms: Option<u64>,
        total_ms: Option<u64>,
    },
    PollRace {
        idx: u8,
    },
    DropRace {
        idx: u8,
    },
    StartWhileCurrent {
        dial_idx: u8,
        delay_ms: Option<u64>,
        deadline_ms: Option<u64>,
        drop_early: bool,
    },
    PollWhileCurrent {
        idx: u8,
    },
    DropWhileCurrent {
        idx: u8,
    },
    TestSetupFailure {
        dial_idx: u8,
        error_kind: u8,
        wrap_context: bool,
    },
    StartFailoverWait {
        dial_idx: u8,
        deadline_ms: Option<u64>,
    },
    PollFailoverWait {
        idx: u8,
    },
    AttachDial {
        dial_idx: u8,
        is_h2: bool,
        reusable: bool,
        wrong_addr: bool,
    },
    CheckinOrDropConn {
        idx: u8,
        action: u8,
    },
    ReportFailure {
        target_idx: u8,
        identity: bool,
    },
    FinishRecovery {
        idx: u8,
        won: bool,
    },
    DirectProtocolProbe {
        dial_idx: u8,
        match_peer: bool,
    },
    AdvanceClock {
        advance_ms: u64,
    },
    ClosePool,
}

trait HeldGuard {}
impl<T: ?Sized> HeldGuard for T {}

fn poll_noop<F: Future + ?Sized>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

fn origin() -> (Scheme, Authority, PoolOrigin) {
    let scheme = Scheme::HTTPS;
    let authority = Authority::from_static("race.pool.test:443");
    let pool_origin = PoolOrigin::new(scheme.clone(), &authority);
    (scheme, authority, pool_origin)
}

fn key_for(hint_idx: u8) -> PoolKey {
    let (scheme, authority, _) = origin();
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

fn family_for(idx: u8) -> AddressFamily {
    match idx % 5 {
        0 => AddressFamily::Any,
        1 => AddressFamily::PreferIpv4,
        2 => AddressFamily::PreferIpv6,
        3 => AddressFamily::Ipv4Only,
        _ => AddressFamily::Ipv6Only,
    }
}

fn member_addrs() -> [SocketAddr; 4] {
    [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2)), 443),
    ]
}

fn deadline_from(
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

fn error_for(kind: u8, wrap_context: bool) -> AioductError {
    let base = match kind % 14 {
        0 => AioductError::Io(IoError::from(io::ErrorKind::ConnectionRefused)),
        1 => AioductError::Io(IoError::from(io::ErrorKind::TimedOut)),
        2 => AioductError::Io(IoError::from(io::ErrorKind::PermissionDenied)),
        3 => AioductError::Tls(TlsError::Certificate {
            message: "bad cert".into(),
        }),
        4 => AioductError::Tls(TlsError::UnexpectedEof),
        5 => AioductError::Tls(TlsError::Io {
            kind: io::ErrorKind::ConnectionReset,
            os_code: None,
            message: "reset".into(),
        }),
        6 => AioductError::Tls(TlsError::Io {
            kind: io::ErrorKind::InvalidInput,
            os_code: None,
            message: "invalid".into(),
        }),
        7 => AioductError::Tls(TlsError::AlpnMismatch {
            message: "mismatch".into(),
        }),
        8 => AioductError::Tls(TlsError::Handshake {
            message: "handshake".into(),
        }),
        9 => AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: io::ErrorKind::ConnectionRefused,
            os_code: None,
            message: "refused".into(),
        }),
        10 => AioductError::HttpProtocol(HttpProtocolError::Io {
            kind: io::ErrorKind::InvalidData,
            os_code: None,
            message: "invalid".into(),
        }),
        11 => AioductError::HttpProtocol(HttpProtocolError::ConnectionClosed {
            message: "closed".into(),
        }),
        12 => AioductError::Timeout,
        _ => AioductError::Unsupported("not supported".into()),
    };
    if wrap_context {
        base.with_remote_addr(member_addrs()[0])
    } else {
        base
    }
}

type AcquireFut = Pin<Box<dyn Future<Output = Result<TcpAdmission<BoxBodySend>, AioductError>>>>;

struct PendingDial {
    dials: DialCandidates<PooledConnection<BoxBodySend>>,
    active: ActiveReservation<BoxBodySend>,
    key: PoolKey,
}

/// Drive arbitrary `tcp_wait` and `scheduler/tcp/race` sequences under a
/// deterministic single-threaded virtual-clock `RuntimeCompletion`.
pub fn run_tcp_wait_and_race_sequence(limits: FuzzTcpWaitLimits, ops: &[FuzzTcpWaitOp]) {
    let clock = reset_virtual_clock();
    let (_, _, pool_origin) = origin();
    let addrs = member_addrs();

    let max_connections = limits
        .max_connections
        .and_then(|c| NonZeroUsize::new(usize::from(c).clamp(1, 4)));
    let max_idle = usize::from(limits.max_idle).min(4);
    let max_waiters = usize::from(limits.max_waiters).clamp(1, 6);
    let stream_limit = NonZeroUsize::new(usize::from(limits.stream_limit).clamp(1, 3));
    let idle_timeout = Duration::from_millis(limits.idle_timeout_ms.clamp(25, 20_000));
    let wait_timeout = limits
        .wait_timeout_ms
        .map(|ms| Duration::from_millis(ms.min(10_000)));
    let reaper_started = Arc::new(AtomicBool::new(false));

    let mut base_pool = ConnectionPool::<BoxBodySend>::for_runtime::<FuzzRuntime>()
        .without_reaper()
        .with_max_idle_per_host(max_idle)
        .with_idle_timeout(idle_timeout)
        .with_max_active_per_host(max_connections)
        .with_max_active_streams_per_connection(stream_limit);
    if let Some(life) = limits.lifetime_ms {
        base_pool = base_pool.with_max_lifetime(Duration::from_millis(life.clamp(25, 20_000)));
    }

    // Explicitly exercise `expand_to == 0` ZeroLimit rejection when requested.
    if limits.expand_to == 0 {
        let err = base_pool
            .with_tcp_wait(wait_timeout, 0, max_waiters, |_| {})
            .err();
        assert!(matches!(
            err,
            Some(AioductError::ZeroLimit {
                field: "pool_http2_expand_to"
            })
        ));
        return;
    }

    let expand_to = usize::from(limits.expand_to).clamp(1, 3);
    let Ok(pool) = base_pool.with_tcp_wait(wait_timeout, expand_to, max_waiters, |_| {}) else {
        return;
    };
    let scheduler = {
        let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.physical.clone()
    };

    // Exercise `h1_wait_enabled` and `From<bool> for TcpReuse`.
    for hint_idx in 0..6u8 {
        let _ = pool.h1_wait_enabled(&key_for(hint_idx));
    }
    let _ = TcpReuse::from(true);
    let _ = TcpReuse::from(false);

    let mut generations = [1u64; 4];
    let mut active_members: Vec<Member> = Vec::new();
    let mut discovery_guards: Vec<Box<dyn HeldGuard>> = Vec::new();
    let mut acquires: Vec<AcquireFut> = Vec::new();
    let mut dials: Vec<PendingDial> = Vec::new();
    let mut races: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut while_currents: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut failover_waits: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut checked_out: Vec<(PooledConnection<BoxBodySend>, PoolKey)> = Vec::new();
    let mut drivers: Vec<MockDriver> = Vec::new();
    let mut completions: Vec<Completion<PooledConnection<BoxBodySend>>> = Vec::new();
    let mut recoveries: Vec<Recovery> = Vec::new();
    let mut observations: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut exchange_trackers: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let active_lifetimes = Rc::new(RefCell::new(VecDeque::new()));
    let observer = Arc::new(RecordingConnectObserver::default());
    let _ = &reaper_started;

    // Keep track of polled futures via Rc<RefCell<...>> side channels.
    let race_outcomes = Rc::new(RefCell::new(Vec::new()));
    let acquired_dials = Rc::new(RefCell::new(Vec::new()));
    let obs_sink: Rc<RefCell<Vec<DialObservation<PooledConnection<BoxBodySend>>>>> =
        Rc::new(RefCell::new(Vec::new()));

    let drain_obs_and_trackers =
        |obs_sink: &Rc<RefCell<Vec<DialObservation<PooledConnection<BoxBodySend>>>>>,
         observations: &mut Vec<Pin<Box<dyn Future<Output = ()>>>>,
         exchange_trackers: &mut Vec<Pin<Box<dyn Future<Output = ()>>>>| {
            for obs in obs_sink.borrow_mut().drain(..) {
                observations.push(Box::pin(obs.run()));
            }
            observations.retain_mut(|fut| poll_noop(fut.as_mut()).is_pending());
            exchange_trackers.retain_mut(|fut| poll_noop(fut.as_mut()).is_pending());
        };

    for &op in ops.iter().take(48) {
        match op {
            FuzzTcpWaitOp::PublishMembers {
                addr_mask,
                bump_gen_mask,
                until_ms,
            } => {
                let until = until_ms.map(|ms| {
                    pool.now()
                        .saturating_add(Duration::from_millis(ms.min(10_000)))
                });
                let mut members = Vec::new();
                for slot in 0..4usize {
                    if (bump_gen_mask & (1u8 << slot)) != 0 {
                        generations[slot] = generations[slot].saturating_add(1);
                    }
                    if (addr_mask & (1u8 << slot)) != 0 {
                        members.push(Member {
                            address: addrs[slot],
                            generation: generations[slot],
                            sources: FamilyCoverage::default(),
                        });
                    }
                }
                pool.member_publisher(&pool_origin)
                    .publish(members.iter().map(|m| (m, until)))
                    .run();
                active_members = members;
            }
            FuzzTcpWaitOp::CheckoutTcp {
                hint_idx,
                reuse_mode,
                member_slot,
            } => {
                let key = key_for(hint_idx);
                let auto = key_for(0);
                let mut failover = TcpFailover::default();
                let selected = (!active_members.is_empty())
                    .then(|| active_members[usize::from(member_slot) % active_members.len()]);
                let got = match reuse_mode % 6 {
                    0 => pool.checkout_tcp(&key, TcpReuse::Fresh),
                    1 => pool.checkout_tcp(&key, TcpReuse::Exact),
                    2 => pool.checkout_tcp(&key, TcpReuse::Http1Fallback(&auto)),
                    3 => pool.checkout_tcp(
                        &key,
                        TcpReuse::Balanced {
                            failover: Some(&mut failover),
                            recovery_peers: Default::default(),
                            family: AddressFamily::Any,
                            reuse: true,
                            auto_h1: Some(&auto),
                        },
                    ),
                    4 => selected.and_then(|m| {
                        pool.checkout_tcp(
                            &key,
                            TcpReuse::Member {
                                selected: &m,
                                reuse: true,
                            },
                        )
                    }),
                    _ => selected.and_then(|m| {
                        pool.checkout_tcp(
                            &key,
                            TcpReuse::Member {
                                selected: &m,
                                reuse: false,
                            },
                        )
                    }),
                };
                if let Some(conn) = got {
                    let owner = conn.key.clone().unwrap_or(key);
                    checked_out.push((conn, owner));
                }
            }
            FuzzTcpWaitOp::WaitForDiscovery { deadline_ms } => {
                let key = key_for(0);
                let deadline = deadline_ms.map(|ms| {
                    pool.now()
                        .saturating_add(Duration::from_millis(ms.min(5_000)))
                });
                match pool.wait_for_discovery(key, deadline) {
                    Ok(guard) if discovery_guards.len() < 8 => {
                        discovery_guards.push(Box::new(guard));
                    }
                    Ok(_) => {}
                    Err(err) => {
                        assert!(matches!(
                            err,
                            AioductError::PoolLimit {
                                kind: PoolLimitKind::MaxWaiters,
                                ..
                            }
                        ));
                    }
                }
            }
            FuzzTcpWaitOp::DropDiscovery { idx } => {
                if !discovery_guards.is_empty() {
                    let i = usize::from(idx) % discovery_guards.len();
                    drop(discovery_guards.swap_remove(i));
                }
            }
            FuzzTcpWaitOp::StartAcquire {
                hint_idx,
                reuse_mode,
                family_idx,
                member_slot,
                connect_ms,
                total_ms,
                with_prior_error,
            } => {
                if acquires.len() >= 8 {
                    continue;
                }
                let pool_ref = pool.clone();
                let key = key_for(hint_idx);
                let auto = key_for(0);
                let selected = (!active_members.is_empty())
                    .then(|| active_members[usize::from(member_slot) % active_members.len()]);
                let family = family_for(family_idx);
                let fut: AcquireFut = match reuse_mode % 6 {
                    0 => Box::pin(async move {
                        let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                        let (d, a) = pool_ref
                            .acquire_fresh_dial::<FuzzRuntime>(&key, &mut dl, None)
                            .await?;
                        Ok(TcpAdmission::Dial(d, Box::new(a)))
                    }),
                    1 => Box::pin(async move {
                        let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                        pool_ref
                            .acquire_tcp::<FuzzRuntime>(&key, TcpReuse::Exact, &mut dl, None)
                            .await
                    }),
                    2 => Box::pin(async move {
                        let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                        pool_ref
                            .acquire_tcp::<FuzzRuntime>(
                                &key,
                                TcpReuse::Http1Fallback(&auto),
                                &mut dl,
                                None,
                            )
                            .await
                    }),
                    3 => Box::pin(async move {
                        let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                        let mut failover = TcpFailover {
                            tried: Default::default(),
                            error: with_prior_error.then(|| Box::new(error_for(0, true))),
                        };
                        pool_ref
                            .acquire_tcp::<FuzzRuntime>(
                                &key,
                                TcpReuse::Balanced {
                                    failover: Some(&mut failover),
                                    recovery_peers: Default::default(),
                                    family,
                                    reuse: true,
                                    auto_h1: Some(&auto),
                                },
                                &mut dl,
                                None,
                            )
                            .await
                    }),
                    4 => {
                        let Some(m) = selected else {
                            continue;
                        };
                        Box::pin(async move {
                            let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                            pool_ref
                                .acquire_tcp::<FuzzRuntime>(
                                    &key,
                                    TcpReuse::Member {
                                        selected: &m,
                                        reuse: true,
                                    },
                                    &mut dl,
                                    None,
                                )
                                .await
                        })
                    }
                    _ => {
                        let Some(m) = selected else {
                            continue;
                        };
                        Box::pin(async move {
                            let mut dl = deadline_from(pool_ref.clock(), connect_ms, total_ms);
                            pool_ref
                                .acquire_tcp::<FuzzRuntime>(
                                    &key,
                                    TcpReuse::Member {
                                        selected: &m,
                                        reuse: false,
                                    },
                                    &mut dl,
                                    None,
                                )
                                .await
                        })
                    }
                };
                let key_save = key_for(hint_idx);
                let mut fut = fut;
                match poll_noop(fut.as_mut()) {
                    Poll::Pending => acquires.push(fut),
                    Poll::Ready(Ok(TcpAdmission::Dial(d, a))) => {
                        dials.push(PendingDial {
                            dials: d,
                            active: *a,
                            key: key_save,
                        });
                    }
                    Poll::Ready(Ok(TcpAdmission::Reuse(conn))) => {
                        let owner = conn.key.clone().unwrap_or(key_save);
                        checked_out.push((conn, owner));
                    }
                    Poll::Ready(Err(_)) => {}
                }
            }
            FuzzTcpWaitOp::PollAcquire { idx } => {
                if !acquires.is_empty() {
                    let i = usize::from(idx) % acquires.len();
                    match poll_noop(acquires[i].as_mut()) {
                        Poll::Pending => {}
                        Poll::Ready(res) => {
                            drop(acquires.swap_remove(i));
                            match res {
                                Ok(TcpAdmission::Dial(d, a)) => {
                                    dials.push(PendingDial {
                                        dials: d,
                                        active: *a,
                                        key: key_for(0),
                                    });
                                }
                                Ok(TcpAdmission::Reuse(conn)) => {
                                    let owner = conn.key.clone().unwrap_or_else(|| key_for(0));
                                    checked_out.push((conn, owner));
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
            }
            FuzzTcpWaitOp::DropAcquire { idx } => {
                if !acquires.is_empty() {
                    let i = usize::from(idx) % acquires.len();
                    drop(acquires.swap_remove(i));
                }
            }
            FuzzTcpWaitOp::StartRace {
                dial_idx,
                outcome_seed,
                h1_only,
                with_observer,
                connect_ms,
                total_ms,
            } => {
                if dials.is_empty() || races.len() >= 6 {
                    continue;
                }
                let i = usize::from(dial_idx) % dials.len();
                let mut pending = dials.swap_remove(i);
                if h1_only {
                    pending.dials.prepare_direct_h1_redial();
                }
                let dl = deadline_from(pool.clock(), connect_ms, total_ms);
                let obs = with_observer.then(|| Arc::clone(&observer));
                let sink = Rc::clone(&obs_sink);
                let out_sink = Rc::clone(&race_outcomes);
                let dialed_sink = Rc::clone(&acquired_dials);
                let lifetimes = Rc::clone(&active_lifetimes);
                let key = pending.key.clone();
                let mut fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
                    let res = pending
                        .dials
                        .race::<FuzzRuntime, _, _>(
                            &mut pending.active,
                            dl,
                            obs.as_deref().map(|o| o as &dyn ConnectAttemptObserver),
                            move |observe| {
                                sink.borrow_mut().push(observe);
                            },
                            move |addr, ticket: DialTicket| {
                                let lifetimes = Rc::clone(&lifetimes);
                                async move {
                                    let slot = (addr.port() as u64).wrapping_add(match addr.ip() {
                                        IpAddr::V4(v4) => u64::from(v4.octets()[3]),
                                        IpAddr::V6(v6) => u64::from(v6.octets()[15]),
                                    });
                                    let selector =
                                        (outcome_seed.rotate_left((slot as u32) % 63)) % 6;
                                    let Ok((lifetime, returned)) = ticket.start() else {
                                        return Err(io::Error::new(
                                            io::ErrorKind::Interrupted,
                                            "cancelled",
                                        ));
                                    };
                                    let _ = returned.send(());
                                    struct FinishOnDrop(Option<crate::runtime::TransportLifetime>);
                                    impl Drop for FinishOnDrop {
                                        fn drop(&mut self) {
                                            if let Some(lt) = self.0.take() {
                                                lt.finish(Ok(()));
                                            }
                                        }
                                    }
                                    match selector {
                                        0 => {
                                            lifetime.finish(Ok(()));
                                            Ok(())
                                        }
                                        1 => {
                                            let _guard = FinishOnDrop(Some(lifetime));
                                            FuzzRuntime::sleep(Duration::from_millis(40)).await;
                                            Ok(())
                                        }
                                        2 => {
                                            lifetime.finish(Ok(()));
                                            Err(io::Error::new(
                                                io::ErrorKind::ConnectionRefused,
                                                "refused",
                                            ))
                                        }
                                        3 => {
                                            let _guard = FinishOnDrop(Some(lifetime));
                                            FuzzRuntime::sleep(Duration::from_millis(15)).await;
                                            Err(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                "timed out",
                                            ))
                                        }
                                        4 => {
                                            lifetime.finish(Ok(()));
                                            Err(io::Error::new(
                                                io::ErrorKind::PermissionDenied,
                                                "fatal",
                                            ))
                                        }
                                        _ => {
                                            lifetimes.borrow_mut().push_back(lifetime);
                                            FuzzRuntime::sleep(Duration::from_millis(400)).await;
                                            Ok(())
                                        }
                                    }
                                }
                            },
                            #[cfg(test)]
                            |_, _, _| {},
                        )
                        .await;
                    match res {
                        Ok(BalancedDial::Connected((), candidate, addr)) => {
                            let comp = candidate.completion();
                            out_sink.borrow_mut().push((comp, addr));
                            dialed_sink
                                .borrow_mut()
                                .push((pending.dials, pending.active, key));
                        }
                        Ok(BalancedDial::Reuse(_conn)) => {}
                        Ok(BalancedDial::Reroute) => {
                            let _ = pending.dials.take_prior_failure();
                            let _ = pending.dials.take_tried();
                        }
                        Err(_) => {
                            let _ = pending.dials.take_prior_failure();
                            let _ = pending.dials.take_tried();
                        }
                    }
                });
                if poll_noop(fut.as_mut()).is_pending() {
                    races.push(fut);
                }
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
                for (comp, _) in race_outcomes.borrow_mut().drain(..) {
                    completions.push(comp);
                }
                for (d, a, k) in acquired_dials.borrow_mut().drain(..) {
                    dials.push(PendingDial {
                        dials: d,
                        active: a,
                        key: k,
                    });
                }
            }
            FuzzTcpWaitOp::PollRace { idx } => {
                if !races.is_empty() {
                    let i = usize::from(idx) % races.len();
                    if poll_noop(races[i].as_mut()).is_ready() {
                        drop(races.swap_remove(i));
                    }
                    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
                    for (comp, _) in race_outcomes.borrow_mut().drain(..) {
                        completions.push(comp);
                    }
                    for (d, a, k) in acquired_dials.borrow_mut().drain(..) {
                        dials.push(PendingDial {
                            dials: d,
                            active: a,
                            key: k,
                        });
                    }
                }
            }
            FuzzTcpWaitOp::DropRace { idx } => {
                if !races.is_empty() {
                    let i = usize::from(idx) % races.len();
                    drop(races.swap_remove(i));
                    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
                }
            }
            FuzzTcpWaitOp::StartWhileCurrent {
                dial_idx,
                delay_ms,
                deadline_ms,
                drop_early,
            } => {
                if dials.is_empty() || while_currents.len() >= 6 {
                    continue;
                }
                let i = usize::from(dial_idx) % dials.len();
                let pending = dials.swap_remove(i);
                let Some(comp_id) = completions.last().map(|c| c.id) else {
                    dials.push(pending);
                    continue;
                };
                let dl =
                    deadline_from(pool.clock(), deadline_ms, deadline_ms).acquisition_deadline();
                let mut fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
                    let _ = pending
                        .dials
                        .while_current::<FuzzRuntime, _>(comp_id, dl, async {
                            if let Some(ms) = delay_ms {
                                FuzzRuntime::sleep(Duration::from_millis(ms.min(2_000))).await;
                            }
                            Ok::<(), ()>(())
                        })
                        .await;
                });
                if poll_noop(fut.as_mut()).is_pending() {
                    if drop_early {
                        drop(fut);
                    } else {
                        while_currents.push(fut);
                    }
                }
            }
            FuzzTcpWaitOp::PollWhileCurrent { idx } => {
                if !while_currents.is_empty() {
                    let i = usize::from(idx) % while_currents.len();
                    if poll_noop(while_currents[i].as_mut()).is_ready() {
                        drop(while_currents.swap_remove(i));
                    }
                }
            }
            FuzzTcpWaitOp::DropWhileCurrent { idx } => {
                if !while_currents.is_empty() {
                    let i = usize::from(idx) % while_currents.len();
                    drop(while_currents.swap_remove(i));
                }
            }
            FuzzTcpWaitOp::TestSetupFailure {
                dial_idx,
                error_kind,
                wrap_context,
            } => {
                if !dials.is_empty() {
                    let i = usize::from(dial_idx) % dials.len();
                    let err = error_for(error_kind, wrap_context);
                    let id = completions
                        .last()
                        .map(|c| c.id)
                        .unwrap_or(super::PhysicalId(0));
                    dials[i].dials.tcp_setup_failed(id, &err, pool.now());
                    let _ = dials[i].dials.member_generation();
                    let _ = dials[i].dials.member_withdrawn();
                    let _ = dials[i].dials.member_address();
                }
            }
            FuzzTcpWaitOp::StartFailoverWait {
                dial_idx,
                deadline_ms,
            } => {
                if !dials.is_empty() && failover_waits.len() < 4 {
                    let i = usize::from(dial_idx) % dials.len();
                    let pending = dials.swap_remove(i);
                    let dl = deadline_from(pool.clock(), deadline_ms, deadline_ms);
                    let mut fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
                        let _ = pending.dials.wait_for_failover::<FuzzRuntime>(dl).await;
                        drop(pending.active);
                    });
                    if poll_noop(fut.as_mut()).is_pending() {
                        failover_waits.push(fut);
                    }
                }
            }
            FuzzTcpWaitOp::PollFailoverWait { idx } => {
                if !failover_waits.is_empty() {
                    let i = usize::from(idx) % failover_waits.len();
                    if poll_noop(failover_waits[i].as_mut()).is_ready() {
                        drop(failover_waits.swap_remove(i));
                    }
                }
            }
            FuzzTcpWaitOp::AttachDial {
                dial_idx,
                is_h2,
                reusable,
                wrong_addr,
            } => {
                if dials.is_empty() {
                    continue;
                }
                let i = usize::from(dial_idx) % dials.len();
                let pending = dials.swap_remove(i);
                let mut start_fut = Box::pin(pending.dials.start::<FuzzRuntime>());
                let Poll::Ready(Ok((cand, ticket, observe))) = poll_noop(start_fut.as_mut()) else {
                    continue;
                };
                observations.push(Box::pin(observe.run()));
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
                completions.push(comp);
                let use_h2 = if pending.key.can_negotiate_h1() {
                    is_h2
                } else {
                    pending.key.allows_tcp_h2()
                };
                let created = pool.now();
                let built = if use_h2 {
                    make_h2_conn(created)
                } else {
                    make_h1_conn(created)
                };
                let Some((mut conn, mut driver)) = built else {
                    continue;
                };
                conn.remote_addr = Some(if wrong_addr {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 443)
                } else {
                    member.map_or(addrs[0], |m| m.address)
                });
                conn.task_group = Some(group);
                if !cand.attach(&mut conn) {
                    drop(conn);
                    driver.close();
                    continue;
                }
                drivers.push(driver);
                if conn.is_h2_or_h3() {
                    let tracker = pool.track_exchanges(&pending.key, &mut conn, reusable);
                    exchange_trackers.push(Box::pin(tracker));
                    pool.checkin(pending.key.clone(), conn);
                    scheduler.finish_negotiation(&pending.key, phys_id, member, None);
                } else {
                    let mut effects = Effects::default();
                    let h1_key = pending
                        .key
                        .h1_reuse_key()
                        .map_or(pending.key.clone(), |k| k.into_owned());
                    scheduler.attach_h1(phys_id, &h1_key, &mut effects);
                    effects.run();
                    scheduler.finish_negotiation(&pending.key, phys_id, member, conn.remote_addr);
                    let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                    *inner.active.entry(h1_key.clone()).or_default() += 1;
                    conn.pool = inner.this.clone();
                    conn.key = Some(h1_key.clone());
                    drop(inner);
                    checked_out.push((conn, h1_key));
                }
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
            }
            FuzzTcpWaitOp::CheckinOrDropConn { idx, action } => {
                if !checked_out.is_empty() {
                    let i = usize::from(idx) % checked_out.len();
                    match action % 3 {
                        0 => {
                            let (conn, key) = checked_out.swap_remove(i);
                            if conn.is_h1() {
                                pool.checkin(key, conn);
                            } else {
                                drop(conn);
                            }
                        }
                        1 => {
                            checked_out[i].0.retire_multiplex_transport();
                        }
                        _ => {
                            drop(checked_out.swap_remove(i));
                        }
                    }
                    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
                }
            }
            FuzzTcpWaitOp::ReportFailure {
                target_idx,
                identity,
            } => {
                let key = key_for(0);
                let cause = if identity {
                    Failure::Identity
                } else {
                    Failure::Transport
                };
                if !active_members.is_empty() {
                    let m = PoolMember::from(
                        &active_members[usize::from(target_idx) % active_members.len()],
                    );
                    scheduler.failed(&key, FailureSource::Member(m), None, cause);
                }
            }
            FuzzTcpWaitOp::FinishRecovery { idx, won } => {
                if !recoveries.is_empty() {
                    let i = usize::from(idx) % recoveries.len();
                    let rec = recoveries.swap_remove(i);
                    scheduler.finish_recovery(&rec, won.then_some(rec.member));
                }
            }
            FuzzTcpWaitOp::DirectProtocolProbe {
                dial_idx,
                match_peer,
            } => {
                if !dials.is_empty() {
                    let i = usize::from(dial_idx) % dials.len();
                    let peer = addrs[0];
                    let addrs_slice = if match_peer {
                        &[peer][..]
                    } else {
                        &[peer, addrs[1]][..]
                    };
                    let pending = &mut dials[i];
                    let _ = pending
                        .dials
                        .direct_protocol(addrs_slice, &mut pending.active, |_| true);
                    let _ = pending.dials.h1_redial();
                }
            }
            FuzzTcpWaitOp::AdvanceClock { advance_ms } => {
                clock
                    .borrow_mut()
                    .advance(Duration::from_millis(advance_ms.min(20_000)));
                let now = pool.now();
                let mut retired = Vec::new();
                {
                    let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                    ConnectionPool::prune_expired(&mut guard, &pool.counters, &mut retired);
                }
                for entry in retired {
                    entry.dispose();
                }
                scheduler.expire(now);
                scheduler.expire_waiters(now);
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
            }
            FuzzTcpWaitOp::ClosePool => {
                scheduler.close();
            }
        }
    }

    // Teardown: drop all parked futures, finish any held lifetimes, close drivers
    // and scheduler, drain disposals, and assert zero leaked slots or timers.
    acquires.clear();
    races.clear();
    while_currents.clear();
    failover_waits.clear();
    discovery_guards.clear();
    dials.clear();
    checked_out.clear();
    recoveries.clear();
    for lifetime in active_lifetimes.borrow_mut().drain(..) {
        lifetime.finish(Ok(()));
    }
    for driver in &mut drivers {
        driver.close();
    }
    clock.borrow_mut().advance(Duration::from_secs(120));
    let mut retired = Vec::new();
    {
        let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        ConnectionPool::prune_expired(&mut guard, &pool.counters, &mut retired);
    }
    for entry in retired {
        entry.dispose();
    }
    scheduler.close();
    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
    observations.clear();
    exchange_trackers.clear();
    for comp in &completions {
        comp.io_disposed();
        let mut fut = Box::pin(comp.tasks_disposed());
        let _ = poll_noop(fut.as_mut());
    }

    let state = scheduler.0.lock().unwrap_or_else(|e| e.into_inner());
    let total_charged: usize = state.counts.values().map(|u| u.total).sum();
    assert_eq!(total_charged, 0, "tcp_wait harness leaked charged slots");
    assert!(
        state.physical.is_empty(),
        "tcp_wait harness leaked physical records"
    );
    assert!(state.waiters.is_empty(), "tcp_wait harness leaked waiters");
    assert!(
        state.discovery.is_empty(),
        "tcp_wait harness leaked discovery waits"
    );
    assert!(
        state.cached.is_empty(),
        "tcp_wait harness leaked cached entries"
    );
    drop(state);

    let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
    assert!(
        inner.active.is_empty(),
        "tcp_wait harness leaked active counts"
    );
    assert!(
        inner.san_index.is_empty(),
        "tcp_wait harness leaked san_index"
    );
    drop(inner);

    let stats = pool.snapshot();
    assert_eq!(stats.connections, 0);
    assert_eq!(stats.reusable_connections, 0);
    assert_eq!(stats.in_flight_requests, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(
        clock.borrow().active_timers(),
        0,
        "tcp_wait harness leaked virtual timers"
    );
}
