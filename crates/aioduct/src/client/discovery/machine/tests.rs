use super::*;
use crate::EndpointFamilies::{Both, Ipv4, Ipv6};
use crate::EndpointOutcome::{Addresses, NoData};
use crate::{EndpointOutcome, EndpointScope};

type Machine = DiscoveryOriginMachine<u8>;

fn machine() -> Machine {
    Machine::new(
        ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO),
        AddressFamily::PreferIpv6,
        None,
        31,
        true,
    )
    .unwrap()
}

fn at(seconds: u64) -> MonoTime {
    MonoTime::ZERO.plus(Duration::from_secs(seconds))
}

fn route() -> Uri {
    Uri::from_static("https://infer.test/direct")
}

fn answer(families: EndpointFamilies, outcome: EndpointOutcome) -> EndpointAnswer {
    EndpointAnswer {
        scope: EndpointScope {
            fqdn: None,
            view: Default::default(),
            families: Both,
        },
        families,
        outcome,
        ttl: Some(Duration::from_secs(1)),
    }
}

fn positive(families: EndpointFamilies) -> EndpointAnswer {
    answer(families, Addresses(vec![([192, 0, 2, 1], 443).into()]))
}

fn start(machine: &mut Machine, session: u8, now: MonoTime) -> LookupPlan {
    let DriverStep::Start(plan) = machine.next(session, now, false) else {
        panic!("expected a new lookup");
    };
    plan
}

fn cold(machine: &mut Machine) -> LookupPlan {
    assert!(machine.enter(1));
    assert_eq!(machine.admit(&route(), at(0)), Admission::Lead);
    start(machine, 1, at(0))
}

#[test]
fn sessions_share_one_round_and_the_batch_keeps_its_original_route() {
    let mut m = machine();
    let plan = cold(&mut m);
    assert_eq!(plan.end, Some(at(5)));
    assert_eq!(plan.selection, EndpointSelection::Initial);
    assert_eq!(plan.family, AddressFamily::PreferIpv6);
    let other = Uri::from_static("https://infer.test/other");
    assert!(!m.enter(1));
    assert_eq!(m.admit(&other, at(0)), Admission::Follow);
    assert!(m.enter(2));
    assert_eq!(m.admit(&other, at(0)), Admission::Follow);
    assert_eq!(m.lookup_uri(plan.id), Some(&route()));
    assert!(!m.unregister(1));
    assert!(!m.leave());
    assert!(!m.leave());
    assert_eq!(m.next(2, at(1), false), DriverStep::Join);
    let update = m.observe(plan.id, at(1), Ok(positive(Ipv4))).unwrap();
    assert_eq!(update.completion, Some(Outcome::Updated));
    assert_eq!(m.admit(&other, at(1)), Admission::Ready(Outcome::Updated));
    assert_eq!(m.lookup_uri(plan.id), Some(&other));
    assert!(m.leave());
    assert_eq!(m.next(2, at(1), false), DriverStep::Join);
    assert!(m.finish(plan.id, at(1), None).unwrap().completion.is_none());
    assert_eq!(m.next(2, at(1), false), DriverStep::Stop);
}

#[test]
fn last_leave_releases_the_batch_but_only_last_driver_cancels_the_round() {
    let mut m = machine();
    let old = cold(&mut m);
    assert!(m.leave());
    assert!(m.enter(2));
    assert_eq!(m.admit(&route(), at(0)), Admission::Lead);
    assert_eq!(m.next(2, at(0), false), DriverStep::Join);
    assert!(!m.unregister(1));
    assert!(m.unregister(2));
    assert!(m.leave());
    assert!(m.lookup_uri(old.id).is_none());

    assert!(m.enter(3));
    assert_eq!(m.admit(&route(), at(0)), Admission::Lead);
    assert_eq!(m.next(3, at(0), false), DriverStep::Sleep(Some(at(1))));
    let new = start(&mut m, 3, at(1));
    assert_ne!(old.id, new.id);
    assert!(m.observe(old.id, at(1), Ok(positive(Both))).is_none());
    assert!(
        m.finish(old.id, at(1), Some(AioductError::Timeout))
            .is_none()
    );
    assert_eq!(m.next(3, at(1), false), DriverStep::Join);
    let update = m.observe(new.id, at(1), Ok(positive(Ipv4))).unwrap();
    assert_eq!(update.completion, Some(Outcome::Updated));
    assert_eq!(update.changes, [None, None]);
    m.close();
    assert!(m.lookup_uri(new.id).is_none());
    assert!(m.observe(new.id, at(1), Ok(answer(Ipv6, NoData))).is_none());
    assert!(m.finish(new.id, at(1), None).is_none());
    assert_eq!(m.next(3, at(2), true), DriverStep::Stop);
    assert_eq!(m.table.members().len(), 1);
}

#[test]
fn a_pinned_empty_view_waits_only_for_a_due_recheck() {
    let mut m = machine();
    let plan = cold(&mut m);
    let empty = Outcome::Unavailable(NoEndpointsReason::ConfirmedEmpty);
    let update = m.observe(plan.id, at(0), Ok(answer(Both, NoData))).unwrap();
    assert_eq!(update.completion, Some(empty));
    assert!(matches!(
        m.admit(&route(), at(0)),
        Admission::Ready(Outcome::Unavailable(_))
    ));
    m.finish(plan.id, at(0), None).unwrap();
    assert_eq!(m.next(1, at(0), false), DriverStep::Sleep(Some(at(1))));
    assert_eq!(m.admit(&route(), at(1)), Admission::Lead);
    let pinned = start(&mut m, 1, at(1));
    assert!(matches!(pinned.selection, EndpointSelection::Pinned(_)));
    assert!(m.enter(2));
    assert_eq!(m.admit(&route(), at(1)), Admission::Follow);
    let error = AioductError::Unsupported("proxy required".into());
    let update = m.finish(pinned.id, at(1), Some(error.clone())).unwrap();
    assert_eq!(update.completion.unwrap().into_result(), Err(error));
    assert!(m.table.confirmed_empty());
}

#[test]
fn late_waiter_survives_the_other_family_and_retries_only_expired_members() {
    let mut m = machine();
    let plan = cold(&mut m);
    m.observe(plan.id, at(0), Ok(positive(Ipv4))).unwrap();
    assert_eq!(m.admit(&route(), at(1)), Admission::Lead);
    let update = m.observe(plan.id, at(1), Ok(answer(Ipv6, NoData))).unwrap();
    assert!(update.completion.is_none());
    assert!(m.finish(plan.id, at(1), None).unwrap().completion.is_none());
    let refresh = start(&mut m, 1, at(1));
    assert_eq!(refresh.family, AddressFamily::Ipv4Only);
    assert!(matches!(refresh.selection, EndpointSelection::Refresh(_)));
    let update = m
        .finish(refresh.id, at(1), Some(AioductError::Timeout))
        .unwrap();
    assert_eq!(
        update.completion,
        Some(Outcome::Unavailable(NoEndpointsReason::MaxStaleExceeded))
    );
}

#[test]
fn an_idle_session_gets_one_due_refresh_and_a_cached_connection_keeps_it_alive() {
    let mut m = machine();
    let plan = cold(&mut m);
    m.observe(plan.id, at(0), Ok(positive(Both))).unwrap();
    m.finish(plan.id, at(0), None).unwrap();
    assert!(m.leave());
    assert!(m.unregister(1));
    assert!(m.enter(2));
    assert_eq!(m.admit(&route(), at(0)), Admission::Ready(Outcome::Updated));
    assert!(m.leave());
    let refresh = start(&mut m, 2, at(1));
    m.observe(refresh.id, at(1), Ok(positive(Both))).unwrap();
    m.finish(refresh.id, at(1), None).unwrap();
    assert_eq!(m.next(2, at(1), true), DriverStep::Sleep(Some(at(2))));
    assert_eq!(m.next(2, at(2), false), DriverStep::Stop);
}

#[test]
fn deadline_discards_late_answers_and_replays_retry_jitter_from_the_seed() {
    fn retry() -> MonoTime {
        let mut m = machine();
        let plan = cold(&mut m);
        let end = plan.end.expect("normal cold lookup deadline");
        assert!(m.observe(plan.id, end, Ok(positive(Both))).is_none());
        let update = m.finish(plan.id, end, Some(AioductError::Timeout)).unwrap();
        assert!(matches!(
            update.completion.unwrap().into_result(),
            Err(AioductError::EndpointDiscovery {
                kind: EndpointDiscoveryErrorKind::Timeout,
                ..
            })
        ));
        assert_eq!(
            update.changes,
            [Ipv4, Ipv6].map(|family| Some(EndpointEventKind::RefreshFailed {
                family,
                error: EndpointDiscoveryErrorKind::Timeout,
            }))
        );
        let DriverStep::Sleep(Some(due)) = m.next(1, end, false) else {
            panic!("expected retry backoff");
        };
        assert!((at(6)..at(7)).contains(&due));
        let plan = start(&mut m, 1, due);
        let update = m.observe(plan.id, due, Ok(positive(Ipv4))).unwrap();
        assert_eq!(
            update.changes,
            [
                Some(EndpointEventKind::RefreshRecovered { family: Ipv4 }),
                None
            ]
        );
        due
    }
    assert_eq!(retry(), retry());
}
