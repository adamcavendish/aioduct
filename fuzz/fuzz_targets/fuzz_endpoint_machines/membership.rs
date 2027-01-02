use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use aioduct::__fuzz::endpoint_machines::{
    AcquireRejection, DialHistory, DialOrderContext, DialOutcome, Eligibility, Failure,
    FailureOutcome, MemberAvailability, MembershipMachine, MonoTime, PhysicalId, PoolMember,
    ProtocolHint, PublishedMember, RecoveryOutcome, SelectionContext, SelectionFilter,
    SelectionMode, WaiterRecheck,
};
use aioduct::{EndpointEventKind, TransportKind};
use arbitrary::Unstructured;

use crate::discovery::pick_address_family;

fn pool_member_palette() -> [PoolMember; 8] {
    let v4_1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 1), 443));
    let v4_2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 2), 443));
    let v4_3 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 3), 443));
    let v6_1 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        443,
        0,
        0,
    ));
    let v6_2 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        443,
        0,
        0,
    ));
    [
        PoolMember::for_test(v4_1, 1),
        PoolMember::for_test(v4_2, 1),
        PoolMember::for_test(v4_3, 1),
        PoolMember::for_test(v6_1, 1),
        PoolMember::for_test(v6_2, 1),
        PoolMember::for_test(v4_1, 2),
        PoolMember::for_test(v6_1, 2),
        PoolMember::for_test(v4_2, 3),
    ]
}

fn pick_transport(u: &mut Unstructured<'_>) -> TransportKind {
    if u.arbitrary::<bool>().unwrap_or(false) {
        TransportKind::Tcp
    } else {
        TransportKind::Quic
    }
}

fn pick_protocol(u: &mut Unstructured<'_>) -> ProtocolHint {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => ProtocolHint::Auto,
        1 => ProtocolHint::AutoHttp1,
        2 => ProtocolHint::Http1,
        _ => ProtocolHint::Http2,
    }
}

fn pick_failure(u: &mut Unstructured<'_>) -> Failure {
    if u.arbitrary::<bool>().unwrap_or(false) {
        Failure::Transport
    } else {
        Failure::Identity
    }
}

fn permit_valid(until: Option<MonoTime>, now: MonoTime) -> bool {
    until.is_none_or(|end| now < end)
}

#[derive(Clone, Copy)]
struct ShadowMember {
    until: Option<MonoTime>,
    fresh_until: Option<MonoTime>,
    stale_reported: bool,
}

pub(crate) fn run(u: &mut Unstructured<'_>) {
    let palette = pool_member_palette();
    let seed = u.arbitrary::<u64>().unwrap_or(42);
    let mut machine = MembershipMachine::<usize>::new(seed);
    let mut now = MonoTime::ZERO;

    let mut shadow: BTreeMap<PoolMember, ShadowMember> = BTreeMap::new();
    let mut history = DialHistory::default();
    let mut history_shadow: BTreeMap<PoolMember, DialOutcome> = BTreeMap::new();
    let mut recovery_peers: Vec<(PoolMember, TransportKind)> = Vec::new();
    let mut avail_map: BTreeMap<PoolMember, MemberAvailability> = BTreeMap::new();

    let steps = u.int_in_range(1..=96).unwrap_or(24);
    for _ in 0..steps {
        match u.int_in_range(0..=11).unwrap_or(0) {
            0 | 1 => {
                // publish(incoming, observed, now)
                let count = u.int_in_range(0..=6).unwrap_or(2);
                let observed = u.arbitrary::<bool>().unwrap_or(true);
                let mut incoming = Vec::with_capacity(count);
                let mut dedup: BTreeMap<PoolMember, PublishedMember> = BTreeMap::new();
                for _ in 0..count {
                    let member = palette[u.int_in_range(0..=7).unwrap_or(0)];
                    let fresh_until = u.arbitrary::<bool>().unwrap_or(true).then(|| {
                        now.saturating_add(Duration::from_millis(
                            u.int_in_range(0..=3_000).unwrap_or(500),
                        ))
                    });
                    let until = u.arbitrary::<bool>().unwrap_or(true).then(|| {
                        let extra = Duration::from_millis(u.int_in_range(0..=4_000).unwrap_or(500));
                        fresh_until.unwrap_or(now).saturating_add(extra)
                    });
                    let pm = PublishedMember {
                        member,
                        until,
                        fresh_until,
                    };
                    dedup.insert(member, pm);
                    incoming.push(pm);
                }

                // Snapshot pre-publish health & loads for surviving generations.
                let pre_tcp: BTreeMap<PoolMember, Eligibility> = shadow
                    .keys()
                    .map(|&m| (m, machine.eligibility(TransportKind::Tcp, m, now)))
                    .collect();
                let pre_loads: BTreeMap<PoolMember, Option<usize>> = shadow
                    .keys()
                    .map(|&m| (m, machine.load_mut(m).and_then(|l| *l)))
                    .collect();

                let outcome = machine.publish(incoming, observed, now);
                if outcome.changed {
                    avail_map.clear();
                }

                if dedup.is_empty() {
                    assert!(outcome.empty);
                    assert!(machine.is_empty());
                    if !shadow.is_empty() {
                        assert!(outcome.changed);
                        assert!(outcome.withdrawn);
                    }
                    shadow.clear();
                } else {
                    assert!(!outcome.empty);
                    assert_eq!(machine.len(), dedup.len());
                    for (&m, &pm) in &dedup {
                        assert!(machine.contains(m));
                        if let Some(old) = shadow.get(&m) {
                            // Surviving generations keep health & load across publish.
                            assert_eq!(
                                machine.eligibility(TransportKind::Tcp, m, now),
                                pre_tcp[&m]
                            );
                            assert_eq!(machine.load_mut(m).and_then(|l| *l), pre_loads[&m]);
                            if outcome.changed {
                                let shortened =
                                    pm.until.is_some_and(|e| old.until.is_none_or(|o| e < o));
                                if shortened {
                                    assert!(outcome.shortened);
                                    assert!(outcome.should_wake_waiter(m, false, false));
                                }
                            }
                        }
                    }
                    for &old_m in shadow.keys() {
                        if !dedup.contains_key(&old_m) {
                            assert!(outcome.withdrawn);
                            assert!(outcome.should_wake_waiter(old_m, false, true));
                        }
                    }
                    if outcome.added {
                        for &m in dedup.keys() {
                            assert!(outcome.should_wake_waiter(m, true, false));
                        }
                    }

                    // Update shadow view.
                    let mut next_shadow = BTreeMap::new();
                    for (m, pm) in dedup {
                        let prev_stale = shadow.get(&m).is_some_and(|s| s.stale_reported);
                        let stale_reported = if observed {
                            if prev_stale && pm.fresh_until.is_some_and(|due| now >= due) {
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        next_shadow.insert(
                            m,
                            ShadowMember {
                                until: pm.until,
                                fresh_until: observed.then_some(pm.fresh_until).flatten(),
                                stale_reported,
                            },
                        );
                    }
                    shadow = next_shadow;
                }
                for event in &outcome.events {
                    if let EndpointEventKind::MemberAdded(id) = event {
                        assert!(machine.contains(PoolMember::for_test(id.address, id.generation)));
                    }
                }
            }
            2 => {
                // Set/update per-member load counter
                let m = palette[u.int_in_range(0..=7).unwrap_or(0)];
                let load_val = u.int_in_range(0..=16).unwrap_or(0);
                if let Some(slot) = machine.load_mut(m) {
                    *slot = Some(load_val);
                } else {
                    assert!(!shadow.contains_key(&m));
                }
            }
            3 => {
                // Passive failure / connected / recovery transitions
                let m = palette[u.int_in_range(0..=7).unwrap_or(0)];
                let t = pick_transport(u);
                let id = PhysicalId::from_raw(u.int_in_range(1..=3).unwrap_or(1));
                let present_valid = shadow.get(&m).is_some_and(|s| permit_valid(s.until, now));
                match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => {
                        let owner = u.arbitrary::<bool>().unwrap_or(true).then_some(id);
                        let res = machine.failed(t, m, pick_failure(u), owner, now);
                        if !present_valid {
                            assert_eq!(res, FailureOutcome::NoAction);
                        }
                    }
                    1 => {
                        let started = machine.start_recovery(t, m, id, now);
                        if !shadow.contains_key(&m) {
                            assert!(!started);
                        } else if started {
                            assert_eq!(machine.eligibility(t, m, now), Eligibility::Recovering(id));
                        }
                    }
                    2 => {
                        let won = u.arbitrary::<bool>().unwrap_or(false);
                        let winner = won.then_some(m);
                        let res = machine.finish_recovery(t, m, id, winner);
                        if !shadow.contains_key(&m) {
                            assert_eq!(res, RecoveryOutcome::Ignored);
                        } else if res == RecoveryOutcome::Recovered {
                            assert_eq!(machine.eligibility(t, m, now), Eligibility::Ready);
                        }
                    }
                    _ => {
                        machine.connected(t, m);
                    }
                }
            }
            4 => {
                // claimed(member, now) freshness observer invariant
                let m = palette[u.int_in_range(0..=7).unwrap_or(0)];
                if let Some(event) = machine.claimed(m, now) {
                    assert!(matches!(event, EndpointEventKind::StaleStarted(_)));
                    let entry = shadow.get_mut(&m).expect("claimed event requires member");
                    assert!(entry.fresh_until.is_some_and(|due| now >= due));
                    assert!(
                        !entry.stale_reported,
                        "StaleStarted must fire once per period"
                    );
                    entry.stale_reported = true;
                }
            }
            5 => {
                // record_h1 + h1_peer invariants
                let m = palette[u.int_in_range(0..=7).unwrap_or(0)];
                let proto = pick_protocol(u);
                let end = u.int_in_range(1..=20).unwrap_or(5);
                machine.record_h1(m, proto, end);
                assert!(machine.h1_peer(TransportKind::Quic, m, proto, 0).is_none());
                if shadow.contains_key(&m) {
                    assert_eq!(
                        machine.h1_peer(TransportKind::Tcp, m, proto, end - 1),
                        Some(m.address)
                    );
                    assert!(machine.h1_peer(TransportKind::Tcp, m, proto, end).is_none());
                } else {
                    assert!(machine.h1_peer(TransportKind::Tcp, m, proto, 0).is_none());
                }
            }
            6 => {
                // DialHistory differential invariant checks
                let m = palette[u.int_in_range(0..=7).unwrap_or(0)];
                match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => {
                        let outcome = if u.arbitrary::<bool>().unwrap_or(false) {
                            DialOutcome::Cancelled
                        } else {
                            DialOutcome::Failed
                        };
                        history.record(m, outcome);
                        history_shadow
                            .entry(m)
                            .and_modify(|prev| *prev = DialOutcome::Failed)
                            .or_insert(outcome);
                    }
                    1 => {
                        history.consume_redial(m);
                        if history_shadow.get(&m) == Some(&DialOutcome::Cancelled) {
                            history_shadow.insert(m, DialOutcome::Failed);
                        }
                    }
                    2 => {
                        history.setup_failed(m, now);
                        history_shadow.insert(m, DialOutcome::Failed);
                        assert_eq!(history.last_handoff(), Some(now));
                    }
                    _ => {
                        history = DialHistory::default();
                        history_shadow.clear();
                    }
                }
                for cand in palette {
                    let expected = history_shadow.get(&cand) != Some(&DialOutcome::Failed);
                    assert_eq!(history.allows(cand), expected);
                }
            }
            7 | 8 => {
                // Populate availability & run select_member + optimality/admissibility oracle
                machine.reset_availability();
                avail_map.clear();
                for &m in shadow.keys() {
                    let av = MemberAvailability {
                        warm: u.arbitrary::<bool>().unwrap_or(false),
                        full: u.int_in_range(0..=3).unwrap_or(0),
                    };
                    if let Some(slot) = machine.availability_mut(m) {
                        *slot = av;
                        avail_map.insert(m, av);
                    }
                }

                let transport = pick_transport(u);
                let family = pick_address_family(u);
                let use_history = u.arbitrary::<bool>().unwrap_or(false);
                let mode = match u.int_in_range(0..=2).unwrap_or(0) {
                    0 => SelectionMode::Fresh,
                    1 => SelectionMode::Reuse,
                    _ => SelectionMode::Warm {
                        exclude: u
                            .arbitrary::<bool>()
                            .unwrap_or(false)
                            .then(|| palette[u.int_in_range(0..=7).unwrap_or(0)]),
                    },
                };
                let scope_mask = u.arbitrary::<u8>().unwrap_or(0xff);
                let in_scope_set: BTreeSet<PoolMember> = palette
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| (scope_mask & (1 << idx)) != 0)
                    .map(|(_, &m)| m)
                    .collect();

                let ctx = SelectionContext {
                    transport,
                    mode,
                    has_physical_capacity: u.arbitrary::<bool>().unwrap_or(true),
                    allow_tcp_h2: u.arbitrary::<bool>().unwrap_or(true),
                    h2_limit: u.int_in_range(1..=3).unwrap_or(1),
                    idle_limit: u.int_in_range(0..=3).unwrap_or(0),
                    queued: u.arbitrary::<bool>().unwrap_or(false),
                    now,
                };
                let filter = SelectionFilter {
                    family,
                    tried: use_history.then_some(&history),
                    recovery_peers: &recovery_peers,
                };

                let neg_mask = u.arbitrary::<u8>().unwrap_or(0);
                let is_neg = |m: PoolMember| {
                    palette
                        .iter()
                        .position(|&p| p == m)
                        .is_some_and(|idx| (neg_mask & (1 << idx)) != 0)
                };

                let result = machine.select_member(
                    ctx,
                    filter,
                    |m| in_scope_set.contains(&m),
                    |&load| load,
                    is_neg,
                );

                let any_recovering = shadow.iter().any(|(&m, s)| {
                    filter.allows(m)
                        && permit_valid(s.until, now)
                        && matches!(
                            machine.eligibility(transport, m, now),
                            Eligibility::Recovering(_)
                        )
                });
                let any_ready = shadow.iter().any(|(&m, s)| {
                    filter.allows(m)
                        && permit_valid(s.until, now)
                        && machine.eligibility(transport, m, now) == Eligibility::Ready
                });

                match result {
                    Ok(chosen) => {
                        assert!(machine.contains(chosen));
                        assert!(filter.allows(chosen));
                        assert!(permit_valid(shadow[&chosen].until, now));
                        let elig = machine.eligibility(transport, chosen, now);
                        assert_ne!(elig, Eligibility::Cooling);
                        if any_recovering {
                            assert!(
                                !matches!(elig, Eligibility::Due(_)),
                                "must never probe a Due member while another is Recovering"
                            );
                        }
                        if let SelectionMode::Warm { exclude } = mode {
                            assert_eq!(elig, Eligibility::Ready);
                            assert!(avail_map[&chosen].warm);
                            assert_ne!(exclude, Some(chosen));
                            assert!(in_scope_set.contains(&chosen));
                        }
                        // Least-outstanding-requests monotonicity among equally-admitted warm Ready peers
                        if elig == Eligibility::Ready
                            && avail_map[&chosen].warm
                            && !filter.is_recovery_peer(transport, chosen)
                        {
                            let chosen_load =
                                machine.load_mut(chosen).and_then(|l| *l).unwrap_or(0);
                            let chosen_fb = chosen.is_fallback(family);
                            for (&other, s) in &shadow {
                                if other == chosen
                                    || !filter.allows(other)
                                    || !permit_valid(s.until, now)
                                    || machine.eligibility(transport, other, now)
                                        != Eligibility::Ready
                                    || !avail_map.get(&other).is_some_and(|a| a.warm)
                                    || filter.is_recovery_peer(transport, other)
                                    || other.is_fallback(family) != chosen_fb
                                {
                                    continue;
                                }
                                if let SelectionMode::Warm { exclude } = mode
                                    && (exclude == Some(other) || !in_scope_set.contains(&other))
                                {
                                    continue;
                                }
                                let other_load =
                                    machine.load_mut(other).and_then(|l| *l).unwrap_or(0);
                                assert!(
                                    chosen_load <= other_load,
                                    "LOR violation: picked load {chosen_load} over peer with load {other_load}"
                                );
                            }
                        }
                        machine.advance(chosen);
                    }
                    Err(rej) => {
                        if let SelectionMode::Warm { .. } = mode {
                            let warm_ready_count = shadow
                                .iter()
                                .filter(|&(&m, s)| {
                                    filter.allows(m)
                                        && permit_valid(s.until, now)
                                        && machine.eligibility(transport, m, now)
                                            == Eligibility::Ready
                                        && avail_map.get(&m).is_some_and(|a| a.warm)
                                })
                                .count();
                            if warm_ready_count == 0 {
                                assert_eq!(rej, AcquireRejection::Http2Busy);
                            }
                        } else {
                            assert!(
                                !any_ready,
                                "rejected despite a Ready allowed member: {rej:?}"
                            );
                            assert!(
                                !any_recovering,
                                "rejected despite a Recovering allowed member: {rej:?}"
                            );
                            assert_eq!(
                                rej,
                                machine.unavailable(transport, family, filter.tried, now)
                            );
                        }
                    }
                }
            }
            9 => {
                // dial_order invariants (refresh availability snapshot just as production does)
                machine.reset_availability();
                avail_map.clear();
                for &m in shadow.keys() {
                    let av = MemberAvailability {
                        warm: u.arbitrary::<bool>().unwrap_or(false),
                        full: u.int_in_range(0..=3).unwrap_or(0),
                    };
                    if let Some(slot) = machine.availability_mut(m) {
                        *slot = av;
                        avail_map.insert(m, av);
                    }
                }
                let transport = pick_transport(u);
                let first = palette[u.int_in_range(0..=7).unwrap_or(0)];
                let family = pick_address_family(u);
                let use_filter = u.arbitrary::<bool>().unwrap_or(true);
                let filter = use_filter.then_some(SelectionFilter {
                    family,
                    tried: Some(&history),
                    recovery_peers: &recovery_peers,
                });
                let ctx = DialOrderContext {
                    transport,
                    first,
                    allow_tcp_h2: u.arbitrary::<bool>().unwrap_or(true),
                    h2_limit: u.int_in_range(1..=3).unwrap_or(1),
                    now,
                };
                let (order, _saw_warm) = machine.dial_order(ctx, filter, |_| true, |_| false);
                assert_eq!(order[0], first);
                for &backup in &order[1..] {
                    assert_ne!(backup.address, first.address);
                    assert!(machine.contains(backup));
                    assert!(permit_valid(shadow[&backup].until, now));
                    assert_eq!(
                        machine.eligibility(transport, backup, now),
                        Eligibility::Ready
                    );
                    if let Some(f) = filter {
                        assert!(f.allows(backup));
                    }
                    if transport == TransportKind::Tcp {
                        assert!(!avail_map.get(&backup).is_some_and(|a| a.warm));
                    }
                }
            }
            10 => {
                // recheck_waiter + can_redial + first_eligible + is_fallback_dial
                let transport = pick_transport(u);
                let target = palette[u.int_in_range(0..=7).unwrap_or(0)];
                let assigned = u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| PhysicalId::from_raw(u.int_in_range(1..=3).unwrap_or(1)));
                let family = pick_address_family(u);
                let filter = SelectionFilter {
                    family,
                    tried: Some(&history),
                    recovery_peers: &recovery_peers,
                };

                let expected_ok = match assigned {
                    Some(id) => machine
                        .setup_window(transport, target, now, Some(id))
                        .is_ok(),
                    None => machine.admission_window(transport, target, now).is_ok(),
                };
                match machine.recheck_waiter(transport, target, assigned, Some(filter), now) {
                    WaiterRecheck::Keep => assert!(expected_ok),
                    WaiterRecheck::Retarget(alt) => {
                        assert!(!expected_ok);
                        assert!(filter.allows(alt));
                        assert!(permit_valid(shadow[&alt].until, now));
                        assert_ne!(
                            machine.eligibility(transport, alt, now),
                            Eligibility::Cooling
                        );
                    }
                    WaiterRecheck::Drop => {
                        assert!(!expected_ok);
                        for (&m, s) in &shadow {
                            if filter.allows(m) && permit_valid(s.until, now) {
                                assert_eq!(
                                    machine.eligibility(transport, m, now),
                                    Eligibility::Cooling
                                );
                            }
                        }
                    }
                }

                let first_elig = machine.first_eligible(transport, now);
                if let Some(m) = first_elig {
                    assert!(machine.can_redial(transport, now));
                    assert_eq!(machine.eligibility(transport, m, now), Eligibility::Ready);
                }
                let _ = machine.is_fallback_dial(transport, target, filter, now);
            }
            _ => {
                // Advance clock & mutate recovery_peers list
                let delta_ms = u.int_in_range(0..=4_000).unwrap_or(250);
                now = now.saturating_add(Duration::from_millis(delta_ms));
                if u.arbitrary::<bool>().unwrap_or(false) {
                    if recovery_peers.len() >= 3 {
                        recovery_peers.clear();
                    } else {
                        recovery_peers.push((
                            palette[u.int_in_range(0..=7).unwrap_or(0)],
                            pick_transport(u),
                        ));
                    }
                }
            }
        }
    }
}
