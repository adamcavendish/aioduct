use std::time::Duration;

use aioduct::__fuzz::endpoint_machines::{
    AcquireRejection, DiscoveryOriginMachine, DriverStep, Eligibility, Failure, MembershipMachine,
    MonoTime, PhysicalId, PoolMember, PublishedMember, SelectionContext, SelectionFilter,
    SelectionMode, WaiterRecheck,
};
use aioduct::{EndpointView, TransportKind};
use arbitrary::Unstructured;
use http::Uri;

use crate::discovery::{
    check_outcome_into_result, pick_address_family, pick_answer, pick_config, pick_error,
    pick_local_ip,
};

fn sync_discovery_to_pool(
    discovery: &DiscoveryOriginMachine<u8>,
    pool: &mut MembershipMachine<usize>,
    observed: bool,
    now: MonoTime,
) {
    let config = discovery.config();
    let incoming: Vec<PublishedMember> = discovery
        .table()
        .admissions(config)
        .zip(discovery.table().freshness(config))
        .map(|((member, until), (_, due))| PublishedMember {
            member: PoolMember::for_test(member.address, member.generation),
            until,
            fresh_until: Some(due),
        })
        .collect();

    let outcome = pool.publish(incoming, observed, now);

    if discovery.table().confirmed_empty() {
        assert!(outcome.empty);
        assert!(pool.is_empty());
    }
    for member in discovery.table().eligible(now, config) {
        let pm = PoolMember::for_test(member.address, member.generation);
        assert!(pool.contains(pm));
        let claim = pool.claim_window(TransportKind::Tcp, pm, now);
        assert!(
            !matches!(
                claim,
                Err(AcquireRejection::Withdrawn | AcquireRejection::Stale)
            ),
            "eligible discovery member must never be Withdrawn or Stale immediately after publish: {claim:?}"
        );
    }
}

pub(crate) fn run(u: &mut Unstructured<'_>) {
    let config = pick_config(u);
    let family = pick_address_family(u);
    let local = pick_local_ip(u);
    let seed = u.arbitrary::<u64>().unwrap_or(7);
    let observed = u.arbitrary::<bool>().unwrap_or(true);

    let Ok(mut discovery) =
        DiscoveryOriginMachine::<u8>::new(config, family, local, seed, observed)
    else {
        return;
    };
    let mut pool = MembershipMachine::<usize>::new(seed.wrapping_add(1));

    let views = [
        EndpointView::new(),
        EndpointView::new(),
        EndpointView::new(),
    ];
    let uri = Uri::from_static("https://svc.example/work");
    let mut now = MonoTime::ZERO;
    let mut active_waiter: Option<PoolMember> = None;

    let _ = discovery.enter(1);

    let steps = u.int_in_range(1..=64).unwrap_or(16);
    for _ in 0..steps {
        match u.int_in_range(0..=6).unwrap_or(0) {
            0 => {
                // Request admission and driver step
                let _ = discovery.admit(&uri, now);
                if let DriverStep::Start(_) = discovery.next(1, now, true) {
                    assert!(discovery.table().active_round().is_some());
                }
            }
            1 | 2 => {
                // Deliver DNS answer and bridge published snapshot into MembershipMachine
                if let Some(id) = discovery.table().active_round() {
                    let item = pick_answer(u, &views);
                    if let Some(update) = discovery.observe(id, now, item) {
                        sync_discovery_to_pool(&discovery, &mut pool, observed, now);
                        if let Some(outcome) = update.completion {
                            check_outcome_into_result(outcome);
                        }
                    }
                }
            }
            3 => {
                // Finish active discovery round
                if let Some(id) = discovery.table().active_round() {
                    let err = u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| pick_error(u));
                    if let Some(update) = discovery.finish(id, now, err)
                        && let Some(outcome) = update.completion
                    {
                        check_outcome_into_result(outcome);
                    }
                }
            }
            4 => {
                // Select endpoint & exercise passive isolation / recovery on live members
                let transport = if u.arbitrary::<bool>().unwrap_or(false) {
                    TransportKind::Tcp
                } else {
                    TransportKind::Quic
                };
                pool.reset_availability();
                let members: Vec<PoolMember> = pool.members().collect();
                for &m in &members {
                    if let Some(av) = pool.availability_mut(m) {
                        av.warm = u.arbitrary::<bool>().unwrap_or(false);
                        av.full = u.int_in_range(0..=2).unwrap_or(0);
                    }
                }
                let ctx = SelectionContext {
                    transport,
                    mode: SelectionMode::Reuse,
                    has_physical_capacity: u.arbitrary::<bool>().unwrap_or(true),
                    allow_tcp_h2: true,
                    h2_limit: 2,
                    idle_limit: 0,
                    queued: false,
                    now,
                };
                let filter = SelectionFilter {
                    family,
                    tried: None,
                    recovery_peers: &[],
                };
                match pool.select_member(ctx, filter, |_| true, |&load| load, |_| false) {
                    Ok(chosen) => {
                        active_waiter = Some(chosen);
                        let _ = pool.claimed(chosen, now);
                        let id = PhysicalId::from_raw(1);
                        match u.int_in_range(0..=3).unwrap_or(0) {
                            0 => {
                                let cause = if u.arbitrary::<bool>().unwrap_or(false) {
                                    Failure::Transport
                                } else {
                                    Failure::Identity
                                };
                                let _ = pool.failed(transport, chosen, cause, None, now);
                            }
                            1 => {
                                if pool.start_recovery(transport, chosen, id, now) {
                                    let won = u.arbitrary::<bool>().unwrap_or(true);
                                    let _ = pool.finish_recovery(
                                        transport,
                                        chosen,
                                        id,
                                        won.then_some(chosen),
                                    );
                                }
                            }
                            2 => {
                                pool.connected(transport, chosen);
                            }
                            _ => {
                                if let Some(slot) = pool.load_mut(chosen) {
                                    *slot = Some(slot.unwrap_or(0).wrapping_add(1) % 8);
                                }
                            }
                        }
                        pool.advance(chosen);
                    }
                    Err(rej) => {
                        assert_eq!(rej, pool.unavailable(transport, family, None, now));
                    }
                }
            }
            5 => {
                // Recheck any parked waiter against current pool state
                if let Some(target) = active_waiter {
                    let transport = TransportKind::Tcp;
                    let filter = SelectionFilter {
                        family,
                        tried: None,
                        recovery_peers: &[],
                    };
                    match pool.recheck_waiter(transport, target, None, Some(filter), now) {
                        WaiterRecheck::Keep => {
                            assert!(pool.admission_window(transport, target, now).is_ok());
                        }
                        WaiterRecheck::Retarget(next) => {
                            assert_ne!(
                                pool.eligibility(transport, next, now),
                                Eligibility::Cooling
                            );
                            active_waiter = Some(next);
                        }
                        WaiterRecheck::Drop => {
                            active_waiter = None;
                        }
                    }
                }
            }
            _ => {
                // Advance time across TTLs, cooldowns, and max_stale cutoffs
                let delta_ms = u.int_in_range(0..=5_000).unwrap_or(300);
                now = now.saturating_add(Duration::from_millis(delta_ms));
            }
        }
    }
}
