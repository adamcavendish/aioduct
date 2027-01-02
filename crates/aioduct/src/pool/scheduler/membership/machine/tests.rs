use std::time::Duration;

use super::*;
use crate::observer::TransportKind::{Quic, Tcp};

fn v4(last_octet: u8, generation: u64) -> PoolMember {
    PoolMember {
        address: ([192, 0, 2, last_octet], 443).into(),
        generation,
    }
}

fn v6(last_segment: u16, generation: u64) -> PoolMember {
    PoolMember {
        address: ([0x2001, 0x0db8, 0, 0, 0, 0, 0, last_segment], 443).into(),
        generation,
    }
}

fn published(
    member: PoolMember,
    until: Option<MonoTime>,
    fresh_until: Option<MonoTime>,
) -> PublishedMember {
    PublishedMember {
        member,
        until,
        fresh_until,
    }
}

fn ctx(transport: TransportKind, now: MonoTime) -> SelectionContext {
    SelectionContext {
        transport,
        mode: SelectionMode::Reuse,
        has_physical_capacity: true,
        allow_tcp_h2: false,
        h2_limit: 1,
        idle_limit: 0,
        queued: false,
        now,
    }
}

fn any_filter() -> SelectionFilter<'static> {
    SelectionFilter {
        family: AddressFamily::Any,
        tried: None,
        recovery_peers: &[],
    }
}

#[test]
fn publication_tracks_events_cutoffs_and_preserves_surviving_state() {
    let mut machine = MembershipMachine::<usize>::new(0x5eed_cafe);
    let t0 = MonoTime::ZERO;
    let a = v4(1, 1);
    let b = v4(2, 2);
    let c = v4(3, 3);

    // Empty to empty is a no-op.
    let noop = machine.publish([], /* observed */ true, t0);
    assert!(!noop.changed);
    assert!(noop.empty);
    assert!(noop.events.is_empty());

    // Initial publication emits additions in order.
    let initial = machine.publish(
        [
            published(
                a,
                Some(t0.plus(Duration::from_secs(10))),
                Some(t0.plus(Duration::from_secs(5))),
            ),
            published(
                b,
                Some(t0.plus(Duration::from_secs(10))),
                Some(t0.plus(Duration::from_secs(5))),
            ),
        ],
        /* observed */ true,
        t0,
    );
    assert!(initial.changed);
    assert!(!initial.empty);
    assert!(!initial.withdrawn);
    assert!(!initial.shortened);
    assert!(initial.added);
    assert_eq!(
        initial.events,
        vec![
            EndpointEventKind::MemberAdded(a.into()),
            EndpointEventKind::MemberAdded(b.into()),
        ]
    );

    // Attach load, isolate A, record H1 follower on B, and enter stale use on A.
    *machine.load_mut(a).unwrap() = Some(7);
    machine.record_h1(b, ProtocolHint::Auto, 10);
    assert_eq!(
        machine.failed(Tcp, a, Failure::Identity, None, t0),
        FailureOutcome::Isolated(Failure::Identity)
    );
    assert_eq!(machine.claimed(a, t0.plus(Duration::from_secs(4))), None);
    assert_eq!(
        machine.claimed(a, t0.plus(Duration::from_secs(5))),
        Some(EndpointEventKind::StaleStarted(a.into()))
    );
    assert_eq!(machine.claimed(a, t0.plus(Duration::from_secs(6))), None);

    // Unchanged publication still refreshes freshness and emits FreshAgain.
    let t6 = t0.plus(Duration::from_secs(6));
    let unchanged = machine.publish(
        [
            published(
                a,
                Some(t0.plus(Duration::from_secs(10))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
            published(
                b,
                Some(t0.plus(Duration::from_secs(10))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
        ],
        /* observed */ true,
        t6,
    );
    assert!(!unchanged.changed);
    assert_eq!(
        unchanged.events,
        vec![EndpointEventKind::FreshAgain(a.into())]
    );
    assert_eq!(machine.claimed(a, t0.plus(Duration::from_secs(19))), None);

    // Reordering and extending B while shortening A keeps load/health/h1_followers.
    let reordered = machine.publish(
        [
            published(
                b,
                Some(t0.plus(Duration::from_secs(30))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
            published(
                a,
                Some(t0.plus(Duration::from_secs(8))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
        ],
        /* observed */ true,
        t6,
    );
    assert!(reordered.changed);
    assert!(!reordered.withdrawn);
    assert!(reordered.shortened);
    assert!(!reordered.added);
    assert!(reordered.events.is_empty());
    assert!(reordered.should_wake_waiter(a, /* balanced */ false, /* assigned */ false));
    assert!(!reordered.should_wake_waiter(b, /* balanced */ true, /* assigned */ false));
    assert_eq!(*machine.load_mut(a).unwrap(), Some(7));
    assert_eq!(
        machine.h1_peer(Tcp, b, ProtocolHint::Auto, 9),
        Some(b.address)
    );
    assert_eq!(
        machine.eligibility(Tcp, a, t6),
        Eligibility::Due(t0.plus(Duration::from_millis(250)))
    );

    // Removing B and adding C emits removals in previous order, then additions in new order.
    let replaced = machine.publish(
        [
            published(
                a,
                Some(t0.plus(Duration::from_secs(8))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
            published(
                c,
                Some(t0.plus(Duration::from_secs(30))),
                Some(t0.plus(Duration::from_secs(20))),
            ),
        ],
        /* observed */ true,
        t6,
    );
    assert!(replaced.changed);
    assert!(replaced.withdrawn);
    assert!(replaced.added);
    assert_eq!(
        replaced.events,
        vec![
            EndpointEventKind::MemberRemoved(b.into()),
            EndpointEventKind::MemberAdded(c.into()),
        ]
    );
    // Newly valid C wakes unassigned balanced waiters, but not assigned ones on valid A.
    assert!(replaced.should_wake_waiter(a, /* balanced */ true, /* assigned */ false));
    assert!(!replaced.should_wake_waiter(a, /* balanced */ true, /* assigned */ true));
    assert!(!replaced.should_wake_waiter(a, /* balanced */ false, /* assigned */ false));
    assert!(replaced.should_wake_waiter(b, /* balanced */ false, /* assigned */ true));

    // Publishing empty emits remaining removals in publication order and resets health.
    let emptied = machine.publish([], /* observed */ true, t6);
    assert!(emptied.changed);
    assert!(emptied.empty);
    assert!(emptied.withdrawn);
    assert_eq!(
        emptied.events,
        vec![
            EndpointEventKind::MemberRemoved(a.into()),
            EndpointEventKind::MemberRemoved(c.into()),
        ]
    );
    assert!(!machine.contains(a));
    machine.publish([published(a, None, None)], /* observed */ false, t6);
    assert_eq!(machine.eligibility(Tcp, a, t6), Eligibility::Ready);
    assert_eq!(*machine.load_mut(a).unwrap(), None);
}

#[test]
fn selection_rotates_deterministically_and_preserves_order_across_reorders() {
    let t0 = MonoTime::ZERO;
    let members = [v4(1, 1), v4(2, 2), v4(3, 3)];
    let mut a = MembershipMachine::<usize>::new(12345);
    let mut b = MembershipMachine::<usize>::new(12345);
    let mut different_seed = MembershipMachine::<usize>::new(67890);

    for machine in [&mut a, &mut b, &mut different_seed] {
        machine.publish(
            members.map(|member| published(member, None, None)),
            /* observed */ false,
            t0,
        );
    }

    let select_once = |machine: &mut MembershipMachine<usize>| {
        let picked = machine
            .select_member(
                ctx(Tcp, t0),
                any_filter(),
                |_| true,
                |load| *load,
                |_| false,
            )
            .unwrap();
        machine.advance(picked);
        picked
    };

    // Identical seeds yield identical rotation; cycle covers all three members.
    let seq_a: Vec<_> = (0..6).map(|_| select_once(&mut a)).collect();
    let seq_b: Vec<_> = (0..6).map(|_| select_once(&mut b)).collect();
    assert_eq!(seq_a, seq_b);
    assert_eq!(&seq_a[..3], &seq_a[3..]);
    assert_ne!(seq_a[0], seq_a[1]);
    assert_ne!(seq_a[1], seq_a[2]);
    assert_ne!(seq_a[0], seq_a[2]);

    // Reordering DNS answers preserves tie-break rank and cursor progression.
    a.publish(
        [members[2], members[0], members[1]].map(|member| published(member, None, None)),
        /* observed */ false,
        t0,
    );
    let after_reorder: Vec<_> = (0..3).map(|_| select_once(&mut a)).collect();
    assert_eq!(after_reorder, seq_a[..3]);

    // Distinct seeds produce distinct deterministic ranks (staggering clients).
    let seq_other: Vec<_> = (0..3).map(|_| select_once(&mut different_seed)).collect();
    assert_eq!(seq_other.len(), 3);
    assert_ne!(
        members.map(|m| member_rank(12345, m)),
        members.map(|m| member_rank(67890, m))
    );
}

#[test]
fn selection_priority_orders_admission_recovery_family_load_and_warmth() {
    let t0 = MonoTime::ZERO;
    let preferred_a = v4(1, 1);
    let preferred_b = v4(2, 2);
    let fallback_v6 = v6(1, 3);

    let mut machine = MembershipMachine::<usize>::new(7);
    machine.publish(
        [preferred_a, preferred_b, fallback_v6].map(|m| published(m, None, None)),
        /* observed */ false,
        t0,
    );

    // 1. Least load beats higher load among equal priority peers.
    *machine.load_mut(preferred_a).unwrap() = Some(3);
    *machine.load_mut(preferred_b).unwrap() = Some(1);
    *machine.load_mut(fallback_v6).unwrap() = Some(0);
    let prefer_v4 = SelectionFilter {
        family: AddressFamily::PreferIpv4,
        tried: None,
        recovery_peers: &[],
    };
    assert_eq!(
        machine
            .select_member(ctx(Tcp, t0), prefer_v4, |_| true, |l| *l, |_| false)
            .unwrap(),
        preferred_b
    );

    // 2. Warm fallback yields to preferred warm, but warm preferred beats cold fallback.
    machine.reset_availability();
    machine.availability_mut(fallback_v6).unwrap().warm = true;
    // Cold preferred_b with load 1 still beats warm fallback? No: fallback is checked AFTER dial_after_reuse.
    // Here preferred_b is cold with full=0 and !fallback, so dial_after_reuse=false and fallback=false -> preferred_b wins!
    assert_eq!(
        machine
            .select_member(ctx(Tcp, t0), prefer_v4, |_| true, |l| *l, |_| false)
            .unwrap(),
        preferred_b
    );

    // 3. When capacity is exhausted, warm peer (Admission::Ready) beats cold peer (AtCapacity).
    let mut no_cap = ctx(Tcp, t0);
    no_cap.has_physical_capacity = false;
    assert_eq!(
        machine
            .select_member(no_cap, prefer_v4, |_| true, |l| *l, |_| false)
            .unwrap(),
        fallback_v6
    );

    // 4. H2 negotiating or at h2_limit marks cold member Blocked, behind AtCapacity/Ready.
    machine.reset_availability();
    machine.availability_mut(preferred_a).unwrap().full = 1;
    let mut h2_ctx = ctx(Tcp, t0);
    h2_ctx.allow_tcp_h2 = true;
    h2_ctx.h2_limit = 1;
    // preferred_a is full>=h2_limit (Blocked), preferred_b is negotiating (Blocked), fallback_v6 is Ready.
    assert_eq!(
        machine
            .select_member(
                h2_ctx,
                prefer_v4,
                |_| true,
                |l| *l,
                |member| member == preferred_b,
            )
            .unwrap(),
        fallback_v6
    );

    // 5. Recovery peer penalty is transport-scoped: TCP recovery avoids preferred_b on TCP, not QUIC.
    machine.reset_availability();
    *machine.load_mut(preferred_a).unwrap() = Some(2);
    *machine.load_mut(preferred_b).unwrap() = Some(0);
    let rec_peers = [(preferred_b, Tcp)];
    let tcp_recovery = SelectionFilter {
        family: AddressFamily::PreferIpv4,
        tried: None,
        recovery_peers: &rec_peers,
    };
    assert_eq!(
        machine
            .select_member(ctx(Tcp, t0), tcp_recovery, |_| true, |l| *l, |_| false)
            .unwrap(),
        preferred_a
    );
    assert_eq!(
        machine
            .select_member(ctx(Quic, t0), tcp_recovery, |_| true, |l| *l, |_| false)
            .unwrap(),
        preferred_b
    );

    // 6. prefer_warm breaks zero-load ties when warm_count >= idle_limit.
    machine.reset_availability();
    *machine.load_mut(preferred_a).unwrap() = Some(0);
    *machine.load_mut(preferred_b).unwrap() = Some(0);
    machine.availability_mut(preferred_a).unwrap().warm = true;
    let mut warm_pref = ctx(Tcp, t0);
    warm_pref.idle_limit = 1;
    assert_eq!(
        machine
            .select_member(warm_pref, prefer_v4, |_| true, |l| *l, |_| false)
            .unwrap(),
        preferred_a
    );

    // 7. SelectionMode::Warm respects exclude, in_scope, and returns Http2Busy when warm_count == 0.
    let mut warm_mode = ctx(Tcp, t0);
    warm_mode.mode = SelectionMode::Warm {
        exclude: Some(preferred_a),
    };
    assert_eq!(
        machine.select_member(warm_mode, prefer_v4, |_| true, |l| *l, |_| false),
        Err(AcquireRejection::Isolated)
    );
    warm_mode.mode = SelectionMode::Warm { exclude: None };
    assert_eq!(
        machine.select_member(
            warm_mode,
            prefer_v4,
            |member| member == preferred_a,
            |l| *l,
            |_| false,
        ),
        Ok(preferred_a)
    );
    machine.reset_availability();
    assert_eq!(
        machine.select_member(warm_mode, prefer_v4, |_| true, |l| *l, |_| false),
        Err(AcquireRejection::Http2Busy)
    );
}

#[test]
fn recovery_probe_selection_and_unavailable_precedence() {
    let t0 = MonoTime::ZERO;
    let a = v4(1, 1);
    let b = v4(2, 2);
    let c = v6(1, 3);
    let mut machine = MembershipMachine::<usize>::new(11);
    machine.publish(
        [
            published(a, Some(t0.plus(Duration::from_secs(10))), None),
            published(b, Some(t0.plus(Duration::from_secs(10))), None),
            published(c, Some(t0.plus(Duration::from_secs(10))), None),
        ],
        /* observed */ false,
        t0,
    );

    // Isolate A at t0 (due at 250ms) and B at t0+50ms (due at 300ms); keep C IPv6.
    assert_eq!(
        machine.failed(Tcp, a, Failure::Identity, None, t0),
        FailureOutcome::Isolated(Failure::Identity)
    );
    assert_eq!(
        machine.failed(
            Tcp,
            b,
            Failure::Identity,
            None,
            t0.plus(Duration::from_millis(50))
        ),
        FailureOutcome::Isolated(Failure::Identity)
    );

    let v4_only = SelectionFilter {
        family: AddressFamily::Ipv4Only,
        tried: None,
        recovery_peers: &[],
    };

    // Before 250ms, all v4 endpoints are cooling -> Isolated.
    let t200 = t0.plus(Duration::from_millis(200));
    assert_eq!(
        machine.select_member(ctx(Tcp, t200), v4_only, |_| true, |l| *l, |_| false),
        Err(AcquireRejection::Isolated)
    );
    assert!(machine.can_redial(Tcp, t200)); // C is Ready on Tcp

    // At 300ms both A (due 250ms) and B (due 300ms) are due; earliest due (A) becomes the single probe.
    let t300 = t0.plus(Duration::from_millis(300));
    assert_eq!(
        machine
            .select_member(ctx(Tcp, t300), v4_only, |_| true, |l| *l, |_| false)
            .unwrap(),
        a
    );

    // Once A is Recovering, B does NOT start a second probe; callers fall back to Recovering A.
    assert!(machine.start_recovery(Tcp, a, PhysicalId(1), t300));
    assert_eq!(
        machine
            .select_member(ctx(Tcp, t300), v4_only, |_| true, |l| *l, |_| false)
            .unwrap(),
        a
    );

    // If a queued ticket sees a warm ready member (C on Any), it skips probing B.
    assert_eq!(
        machine.finish_recovery(Tcp, a, PhysicalId(1), None),
        RecoveryOutcome::Released
    );
    machine.availability_mut(c).unwrap().warm = true;
    let mut queued_ctx = ctx(Tcp, t300);
    queued_ctx.queued = true;
    assert_eq!(
        machine
            .select_member(queued_ctx, any_filter(), |_| true, |l| *l, |_| false)
            .unwrap(),
        c
    );

    // Unavailable precedence: Exhausted > Isolated > IncompatibleFamily > Stale.
    let mut tried = DialHistory::default();
    tried.setup_failed(a, t300);
    assert_eq!(
        machine.unavailable(Tcp, AddressFamily::Ipv4Only, Some(&tried), t300),
        AcquireRejection::Exhausted
    );
    // Once A is cooling again, Exhausted yields to Isolated when B is also cooling.
    let t300_fail = t300;
    assert!(machine.start_recovery(Tcp, a, PhysicalId(2), t300_fail));
    assert_eq!(
        machine.failed(Tcp, a, Failure::Transport, Some(PhysicalId(2)), t300_fail),
        FailureOutcome::Extended
    );
    assert!(machine.start_recovery(Tcp, b, PhysicalId(3), t300_fail));
    assert_eq!(
        machine.failed(Tcp, b, Failure::Transport, Some(PhysicalId(3)), t300_fail),
        FailureOutcome::Extended
    );
    assert_eq!(
        machine.unavailable(Tcp, AddressFamily::Ipv4Only, Some(&tried), t300_fail),
        AcquireRejection::Isolated
    );

    // Only IPv6 exists when requesting Ipv4Only -> IncompatibleFamily.
    machine.publish(
        [published(c, Some(t0.plus(Duration::from_secs(10))), None)],
        /* observed */ false,
        t300_fail,
    );
    assert_eq!(
        machine.unavailable(Tcp, AddressFamily::Ipv4Only, None, t300_fail),
        AcquireRejection::IncompatibleFamily
    );

    // Past cutoff -> Stale, and late failures are ignored.
    let t10 = t0.plus(Duration::from_secs(10));
    assert_eq!(
        machine.unavailable(Tcp, AddressFamily::Any, None, t10),
        AcquireRejection::Stale
    );
    assert_eq!(
        machine.failed(Tcp, c, Failure::Identity, None, t10),
        FailureOutcome::NoAction
    );
    assert_eq!(machine.eligibility(Tcp, c, t10), Eligibility::Ready);
}

#[test]
fn dial_order_fallback_recheck_h1_peer_and_dial_history() {
    let t0 = MonoTime::ZERO;
    let a = v4(1, 1);
    let b = v4(2, 2);
    let c = v4(3, 3);
    let d_v6 = v6(1, 4);

    let mut machine = MembershipMachine::<usize>::new(99);
    machine.publish(
        [a, b, c, d_v6].map(|m| published(m, None, None)),
        /* observed */ false,
        t0,
    );

    // Mark B warm and C as a previous TCP recovery peer.
    machine.availability_mut(b).unwrap().warm = true;
    let rec_peers = [(c, Tcp), (c, Quic)];
    let filter = SelectionFilter {
        family: AddressFamily::PreferIpv4,
        tried: None,
        recovery_peers: &rec_peers,
    };

    // TCP skips warm backup B while reporting warm=true; untried d_v6 precedes recovery peer C.
    let (tcp_order, tcp_warm) = machine.dial_order(
        DialOrderContext {
            transport: Tcp,
            first: a,
            allow_tcp_h2: false,
            h2_limit: 1,
            now: t0,
        },
        Some(filter),
        |_| true,
        |_| false,
    );
    assert!(tcp_warm);
    assert_eq!(tcp_order, vec![a, d_v6, c]);

    // QUIC retains warm backup B after cold d_v6, before recovery peer C.
    let (quic_order, quic_warm) = machine.dial_order(
        DialOrderContext {
            transport: Quic,
            first: a,
            allow_tcp_h2: false,
            h2_limit: 1,
            now: t0,
        },
        Some(filter),
        |_| true,
        |_| false,
    );
    assert!(quic_warm);
    assert_eq!(quic_order, vec![a, d_v6, b, c]);

    // TCP H2 skips backups at h2_limit or actively negotiating.
    machine.availability_mut(d_v6).unwrap().full = 1;
    let (h2_order, _) = machine.dial_order(
        DialOrderContext {
            transport: Tcp,
            first: a,
            allow_tcp_h2: true,
            h2_limit: 1,
            now: t0,
        },
        Some(filter),
        |_| true,
        |member| member == c,
    );
    assert_eq!(h2_order, vec![a]);

    // Fallback dial detection requires a ready preferred-family peer.
    assert!(machine.is_fallback_dial(Tcp, d_v6, filter, t0));
    assert!(!machine.is_fallback_dial(Tcp, a, filter, t0));

    // Waiter recheck retargets cooling members, keeps the recovery owner,
    // revokes non-owner assignments while staying on the recovering member,
    // and drops when every eligible peer is cooling.
    assert_eq!(
        machine.failed(Tcp, a, Failure::Identity, None, t0),
        FailureOutcome::Isolated(Failure::Identity)
    );
    assert_eq!(
        machine.recheck_waiter(Tcp, a, None, Some(filter), t0),
        WaiterRecheck::Retarget(b)
    );
    let t250 = t0.plus(Duration::from_millis(250));
    assert!(machine.start_recovery(Tcp, a, PhysicalId(5), t250));
    assert_eq!(
        machine.recheck_waiter(Tcp, a, Some(PhysicalId(5)), Some(filter), t250),
        WaiterRecheck::Keep
    );
    assert_eq!(
        machine.recheck_waiter(Tcp, a, Some(PhysicalId(6)), Some(filter), t250),
        WaiterRecheck::Retarget(a)
    );
    // Isolate all remaining peers at t250 -> Drop.
    for m in [b, c, d_v6] {
        machine.failed(Tcp, m, Failure::Identity, None, t250);
    }
    assert_eq!(
        machine.recheck_waiter(Tcp, b, None, Some(filter), t250),
        WaiterRecheck::Retarget(a)
    );
    machine.failed(Tcp, a, Failure::Transport, Some(PhysicalId(5)), t250);
    assert_eq!(
        machine.recheck_waiter(Tcp, b, None, Some(filter), t250),
        WaiterRecheck::Drop
    );

    // H1 peer scope enforces TCP transport, matching protocol hint, and ticket < end.
    machine.record_h1(b, ProtocolHint::Auto, 42);
    assert_eq!(
        machine.h1_peer(Tcp, b, ProtocolHint::Auto, 41),
        Some(b.address)
    );
    assert_eq!(machine.h1_peer(Tcp, b, ProtocolHint::Auto, 42), None);
    assert_eq!(machine.h1_peer(Tcp, b, ProtocolHint::Http1, 10), None);
    assert_eq!(machine.h1_peer(Quic, b, ProtocolHint::Auto, 10), None);

    // DialHistory allows one redial after cancellation, then exhausts.
    let mut history = DialHistory::default();
    assert!(history.allows(a));
    assert_eq!(history.last_handoff(), None);
    history.record(a, DialOutcome::Cancelled);
    assert!(history.allows(a));
    history.consume_redial(a);
    assert!(!history.allows(a));

    history.record(b, DialOutcome::Cancelled);
    assert!(history.allows(b));
    history.record(b, DialOutcome::Cancelled);
    assert!(!history.allows(b));

    history.setup_failed(c, t250);
    assert!(!history.allows(c));
    assert_eq!(history.last_handoff(), Some(t250));
}

#[test]
fn duplicate_members_in_publication_keep_unique_index() {
    let t0 = MonoTime::ZERO;
    let a = v4(1, 1);
    let mut machine = MembershipMachine::<usize>::new(1);
    let outcome = machine.publish(
        [
            published(a, Some(t0.plus(Duration::from_secs(5))), None),
            published(a, Some(t0.plus(Duration::from_secs(10))), None),
        ],
        /* observed */ false,
        t0,
    );
    assert!(outcome.changed);
    assert_eq!(
        machine.claim_window(Tcp, a, t0),
        Ok(Some(t0.plus(Duration::from_secs(10))))
    );
    assert_eq!(machine.first_eligible(Tcp, t0), Some(a));
}
