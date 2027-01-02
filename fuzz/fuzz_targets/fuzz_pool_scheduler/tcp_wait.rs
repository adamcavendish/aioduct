use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use aioduct::__fuzz::observer::ConnectAttemptObserver;
use aioduct::__fuzz::pool_scheduler::{
    FuzzDiscoveryGuard, FuzzMockDriver, FuzzPendingDial, FuzzPooledConn, FuzzRecovery,
    FuzzTcpAdmission, FuzzTcpCompletion, FuzzTcpWaitPool, with_remote_addr,
};
use aioduct::__fuzz::runtime::{DialTicket, dial_ticket_start};
use aioduct::runtime::{RuntimeCompletion, TransportLifetime};
use aioduct::{
    AddressFamily, AioductError, ConnectAttempt, HttpProtocolError, IoError, PoolLimitKind,
    TlsError,
};
use arbitrary::Unstructured;

use crate::next_opt_ms;
use crate::virtual_clock::{FuzzRuntime, poll_noop, reset_virtual_clock};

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

#[derive(Clone, Copy, Debug)]
struct FuzzTcpWaitLimits {
    max_connections: Option<u8>,
    max_idle: u8,
    max_waiters: u8,
    expand_to: u8,
    stream_limit: u8,
    idle_timeout_ms: u64,
    lifetime_ms: Option<u64>,
    wait_timeout_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum FuzzTcpWaitOp {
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

fn next_tcp_wait_op(u: &mut Unstructured<'_>) -> FuzzTcpWaitOp {
    match u.int_in_range(0..=22).unwrap_or(0) {
        0 => FuzzTcpWaitOp::PublishMembers {
            addr_mask: u.arbitrary().unwrap_or(0x0F),
            bump_gen_mask: u.arbitrary().unwrap_or(0),
            until_ms: next_opt_ms(u, 5_000),
        },
        1 => FuzzTcpWaitOp::CheckoutTcp {
            hint_idx: u.arbitrary().unwrap_or(0),
            reuse_mode: u.arbitrary().unwrap_or(0),
            member_slot: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzTcpWaitOp::WaitForDiscovery {
            deadline_ms: next_opt_ms(u, 5_000),
        },
        3 => FuzzTcpWaitOp::DropDiscovery {
            idx: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzTcpWaitOp::StartAcquire {
            hint_idx: u.arbitrary().unwrap_or(0),
            reuse_mode: u.arbitrary().unwrap_or(0),
            family_idx: u.arbitrary().unwrap_or(0),
            member_slot: u.arbitrary().unwrap_or(0),
            connect_ms: next_opt_ms(u, 2_000),
            total_ms: next_opt_ms(u, 4_000),
            with_prior_error: u.arbitrary().unwrap_or(false),
        },
        5 => FuzzTcpWaitOp::PollAcquire {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzTcpWaitOp::DropAcquire {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzTcpWaitOp::StartRace {
            dial_idx: u.arbitrary().unwrap_or(0),
            outcome_seed: u.arbitrary().unwrap_or(0),
            h1_only: u.arbitrary().unwrap_or(false),
            with_observer: u.arbitrary().unwrap_or(true),
            connect_ms: next_opt_ms(u, 2_000),
            total_ms: next_opt_ms(u, 4_000),
        },
        8 => FuzzTcpWaitOp::PollRace {
            idx: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzTcpWaitOp::DropRace {
            idx: u.arbitrary().unwrap_or(0),
        },
        10 => FuzzTcpWaitOp::StartWhileCurrent {
            dial_idx: u.arbitrary().unwrap_or(0),
            delay_ms: next_opt_ms(u, 1_000),
            deadline_ms: next_opt_ms(u, 500),
            drop_early: u.arbitrary().unwrap_or(false),
        },
        11 => FuzzTcpWaitOp::PollWhileCurrent {
            idx: u.arbitrary().unwrap_or(0),
        },
        12 => FuzzTcpWaitOp::DropWhileCurrent {
            idx: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzTcpWaitOp::TestSetupFailure {
            dial_idx: u.arbitrary().unwrap_or(0),
            error_kind: u.arbitrary().unwrap_or(0),
            wrap_context: u.arbitrary().unwrap_or(false),
        },
        14 => FuzzTcpWaitOp::StartFailoverWait {
            dial_idx: u.arbitrary().unwrap_or(0),
            deadline_ms: next_opt_ms(u, 1_000),
        },
        15 => FuzzTcpWaitOp::PollFailoverWait {
            idx: u.arbitrary().unwrap_or(0),
        },
        16 => FuzzTcpWaitOp::AttachDial {
            dial_idx: u.arbitrary().unwrap_or(0),
            is_h2: u.arbitrary().unwrap_or(false),
            reusable: u.arbitrary().unwrap_or(true),
            wrong_addr: u.arbitrary().unwrap_or(false),
        },
        17 => FuzzTcpWaitOp::CheckinOrDropConn {
            idx: u.arbitrary().unwrap_or(0),
            action: u.arbitrary().unwrap_or(0),
        },
        18 => FuzzTcpWaitOp::ReportFailure {
            target_idx: u.arbitrary().unwrap_or(0),
            identity: u.arbitrary().unwrap_or(false),
        },
        19 => FuzzTcpWaitOp::FinishRecovery {
            idx: u.arbitrary().unwrap_or(0),
            won: u.arbitrary().unwrap_or(true),
        },
        20 => FuzzTcpWaitOp::DirectProtocolProbe {
            dial_idx: u.arbitrary().unwrap_or(0),
            match_peer: u.arbitrary().unwrap_or(false),
        },
        21 => FuzzTcpWaitOp::AdvanceClock {
            advance_ms: u.int_in_range(0..=5_000).unwrap_or(100),
        },
        _ => FuzzTcpWaitOp::ClosePool,
    }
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
        with_remote_addr(base, member_addrs()[0])
    } else {
        base
    }
}

pub(crate) fn run_track(u: &mut Unstructured<'_>) {
    let limits = FuzzTcpWaitLimits {
        max_connections: u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| u.int_in_range(1..=4).unwrap_or(2)),
        max_idle: u.int_in_range(0..=4).unwrap_or(2),
        max_waiters: u.int_in_range(1..=6).unwrap_or(4),
        expand_to: u.int_in_range(0..=3).unwrap_or(1),
        stream_limit: u.int_in_range(1..=3).unwrap_or(2),
        idle_timeout_ms: u.int_in_range(25..=10_000).unwrap_or(1_000),
        lifetime_ms: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(25..=10_000).unwrap_or(2_000)),
        wait_timeout_ms: next_opt_ms(u, 5_000),
    };

    let op_count = u.int_in_range(1..=40).unwrap_or(12);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        ops.push(next_tcp_wait_op(u));
    }

    run_tcp_wait_and_race_sequence(limits, &ops);
}

fn run_tcp_wait_and_race_sequence(limits: FuzzTcpWaitLimits, ops: &[FuzzTcpWaitOp]) {
    let clock = reset_virtual_clock();
    let addrs = member_addrs();
    let wrong_ip_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 443);

    let max_connections = limits
        .max_connections
        .and_then(|c| NonZeroUsize::new(usize::from(c).clamp(1, 4)));
    let max_idle = usize::from(limits.max_idle).min(4);
    let max_waiters = usize::from(limits.max_waiters).clamp(1, 6);
    let stream_limit = NonZeroUsize::new(usize::from(limits.stream_limit).clamp(1, 3));
    let idle_timeout = Duration::from_millis(limits.idle_timeout_ms.clamp(25, 20_000));
    let lifetime = limits
        .lifetime_ms
        .map(|life| Duration::from_millis(life.clamp(25, 20_000)));
    let wait_timeout = limits
        .wait_timeout_ms
        .map(|ms| Duration::from_millis(ms.min(10_000)));

    if limits.expand_to == 0 {
        let err = FuzzTcpWaitPool::new::<FuzzRuntime>(
            max_connections,
            max_idle,
            max_waiters,
            0,
            stream_limit,
            idle_timeout,
            lifetime,
            wait_timeout,
        )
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
    let Ok(pool) = FuzzTcpWaitPool::new::<FuzzRuntime>(
        max_connections,
        max_idle,
        max_waiters,
        expand_to,
        stream_limit,
        idle_timeout,
        lifetime,
        wait_timeout,
    ) else {
        return;
    };

    let mut generations = [1u64; 4];
    let mut active_members: Vec<(SocketAddr, u64)> = Vec::new();
    let mut discovery_guards: Vec<FuzzDiscoveryGuard> = Vec::new();
    let mut acquires: Vec<Pin<Box<dyn Future<Output = Result<FuzzTcpAdmission, AioductError>>>>> =
        Vec::new();
    let mut dials: Vec<FuzzPendingDial> = Vec::new();
    let mut races: Vec<Pin<Box<dyn Future<Output = Option<(FuzzTcpCompletion, FuzzPendingDial)>>>>> =
        Vec::new();
    let mut while_currents: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut failover_waits: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut checked_out: Vec<FuzzPooledConn> = Vec::new();
    let mut drivers: Vec<FuzzMockDriver> = Vec::new();
    let mut completions: Vec<FuzzTcpCompletion> = Vec::new();
    let mut recoveries: Vec<FuzzRecovery> = Vec::new();
    let mut observations: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let mut exchange_trackers: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
    let active_lifetimes: Rc<RefCell<VecDeque<TransportLifetime>>> =
        Rc::new(RefCell::new(VecDeque::new()));
    let observer: Arc<dyn ConnectAttemptObserver> = Arc::new(RecordingConnectObserver::default());
    let obs_sink: Rc<RefCell<Vec<Pin<Box<dyn Future<Output = ()>>>>>> =
        Rc::new(RefCell::new(Vec::new()));

    let drain_obs_and_trackers =
        |obs_sink: &Rc<RefCell<Vec<Pin<Box<dyn Future<Output = ()>>>>>>,
         observations: &mut Vec<Pin<Box<dyn Future<Output = ()>>>>,
         exchange_trackers: &mut Vec<Pin<Box<dyn Future<Output = ()>>>>| {
            observations.extend(obs_sink.borrow_mut().drain(..));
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
                let mut members = Vec::new();
                for slot in 0..4usize {
                    if (bump_gen_mask & (1u8 << slot)) != 0 {
                        generations[slot] = generations[slot].saturating_add(1);
                    }
                    if (addr_mask & (1u8 << slot)) != 0 {
                        members.push((addrs[slot], generations[slot]));
                    }
                }
                pool.publish_members(&members, until_ms);
                active_members = members;
            }
            FuzzTcpWaitOp::CheckoutTcp {
                hint_idx,
                reuse_mode,
                member_slot,
            } => {
                let selected = (!active_members.is_empty())
                    .then(|| active_members[usize::from(member_slot) % active_members.len()]);
                if let Some(conn) = pool.checkout_tcp(hint_idx, reuse_mode, selected) {
                    checked_out.push(conn);
                }
            }
            FuzzTcpWaitOp::WaitForDiscovery { deadline_ms } => {
                match pool.wait_for_discovery(deadline_ms) {
                    Ok(guard) if discovery_guards.len() < 8 => discovery_guards.push(guard),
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
                let selected = (!active_members.is_empty())
                    .then(|| active_members[usize::from(member_slot) % active_members.len()]);
                let prior = with_prior_error.then(|| error_for(0, true));
                let Some(mut fut) = pool.acquire_tcp::<FuzzRuntime>(
                    hint_idx,
                    reuse_mode,
                    family_for(family_idx),
                    selected,
                    connect_ms,
                    total_ms,
                    prior,
                ) else {
                    continue;
                };
                match poll_noop(fut.as_mut()) {
                    Poll::Pending => acquires.push(fut),
                    Poll::Ready(Ok(FuzzTcpAdmission::Dial(d))) => dials.push(*d),
                    Poll::Ready(Ok(FuzzTcpAdmission::Reuse(c))) => checked_out.push(*c),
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
                                Ok(FuzzTcpAdmission::Dial(d)) => dials.push(*d),
                                Ok(FuzzTcpAdmission::Reuse(c)) => checked_out.push(*c),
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
                    pending.prepare_direct_h1_redial();
                }
                let obs = with_observer.then(|| Arc::clone(&observer));
                let sink = Rc::clone(&obs_sink);
                let lifetimes = Rc::clone(&active_lifetimes);
                let mut fut = pending.race::<FuzzRuntime, _, _>(
                    &pool,
                    connect_ms,
                    total_ms,
                    obs,
                    move |obs_fut| sink.borrow_mut().push(obs_fut),
                    move |addr, ticket: DialTicket| {
                        let lifetimes = Rc::clone(&lifetimes);
                        async move {
                            let slot = (addr.port() as u64).wrapping_add(match addr.ip() {
                                IpAddr::V4(v4) => u64::from(v4.octets()[3]),
                                IpAddr::V6(v6) => u64::from(v6.octets()[15]),
                            });
                            let selector = (outcome_seed.rotate_left((slot as u32) % 63)) % 6;
                            let Some(lifetime) = dial_ticket_start(ticket) else {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "cancelled",
                                ));
                            };
                            struct FinishOnDrop(Option<TransportLifetime>);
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
                                    Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"))
                                }
                                4 => {
                                    lifetime.finish(Ok(()));
                                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "fatal"))
                                }
                                _ => {
                                    lifetimes.borrow_mut().push_back(lifetime);
                                    FuzzRuntime::sleep(Duration::from_millis(400)).await;
                                    Ok(())
                                }
                            }
                        }
                    },
                );
                match poll_noop(fut.as_mut()) {
                    Poll::Pending => races.push(fut),
                    Poll::Ready(Some((comp, d))) => {
                        completions.push(comp);
                        dials.push(d);
                    }
                    Poll::Ready(None) => {}
                }
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
            }
            FuzzTcpWaitOp::PollRace { idx } => {
                if !races.is_empty() {
                    let i = usize::from(idx) % races.len();
                    match poll_noop(races[i].as_mut()) {
                        Poll::Pending => {}
                        Poll::Ready(res) => {
                            drop(races.swap_remove(i));
                            if let Some((comp, d)) = res {
                                completions.push(comp);
                                dials.push(d);
                            }
                        }
                    }
                    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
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
                let Some(mut fut) = pending.while_current::<FuzzRuntime, _>(
                    &pool,
                    completions.last(),
                    deadline_ms,
                    async move {
                        if let Some(ms) = delay_ms {
                            FuzzRuntime::sleep(Duration::from_millis(ms.min(2_000))).await;
                        }
                    },
                ) else {
                    continue;
                };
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
                    dials[i].tcp_setup_failed(&pool, completions.last(), &err);
                }
            }
            FuzzTcpWaitOp::StartFailoverWait {
                dial_idx,
                deadline_ms,
            } => {
                if !dials.is_empty() && failover_waits.len() < 4 {
                    let i = usize::from(dial_idx) % dials.len();
                    let pending = dials.swap_remove(i);
                    let mut fut = pending.wait_for_failover::<FuzzRuntime>(&pool, deadline_ms);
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
                let out = pending.attach_dial::<FuzzRuntime>(
                    &pool,
                    is_h2,
                    reusable,
                    wrong_addr,
                    addrs[0],
                    wrong_ip_addr,
                );
                if let Some(obs) = out.observation {
                    observations.push(obs);
                }
                if let Some(comp) = out.completion {
                    completions.push(comp);
                }
                if let Some(driver) = out.driver {
                    drivers.push(driver);
                }
                if let Some(tracker) = out.tracker {
                    exchange_trackers.push(tracker);
                }
                if let Some(conn) = out.checked_out {
                    checked_out.push(conn);
                }
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
            }
            FuzzTcpWaitOp::CheckinOrDropConn { idx, action } => {
                if !checked_out.is_empty() {
                    let i = usize::from(idx) % checked_out.len();
                    match action % 3 {
                        0 => pool.checkin_or_drop(checked_out.swap_remove(i), true),
                        1 => checked_out[i].retire_multiplex(),
                        _ => drop(checked_out.swap_remove(i)),
                    }
                    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
                }
            }
            FuzzTcpWaitOp::ReportFailure {
                target_idx,
                identity,
            } => {
                if !active_members.is_empty() {
                    let m = active_members[usize::from(target_idx) % active_members.len()];
                    pool.report_failure(m, identity);
                }
            }
            FuzzTcpWaitOp::FinishRecovery { idx, won } => {
                if !recoveries.is_empty() {
                    let i = usize::from(idx) % recoveries.len();
                    pool.finish_recovery(recoveries.swap_remove(i), won);
                }
            }
            FuzzTcpWaitOp::DirectProtocolProbe {
                dial_idx,
                match_peer,
            } => {
                if !dials.is_empty() {
                    let i = usize::from(dial_idx) % dials.len();
                    let addrs_slice = if match_peer {
                        &addrs[..1]
                    } else {
                        &addrs[..2]
                    };
                    dials[i].direct_protocol_probe(addrs_slice);
                }
            }
            FuzzTcpWaitOp::AdvanceClock { advance_ms } => {
                clock
                    .borrow_mut()
                    .advance(Duration::from_millis(advance_ms.min(20_000)));
                pool.prune_and_expire();
                drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
            }
            FuzzTcpWaitOp::ClosePool => pool.close(),
        }
    }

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
    pool.prune_and_expire();
    pool.close();
    drain_obs_and_trackers(&obs_sink, &mut observations, &mut exchange_trackers);
    observations.clear();
    exchange_trackers.clear();
    for comp in &completions {
        comp.finish_disposal();
    }

    pool.assert_drained_clean();
    assert_eq!(
        clock.borrow().active_timers(),
        0,
        "tcp_wait harness leaked virtual timers"
    );
}
