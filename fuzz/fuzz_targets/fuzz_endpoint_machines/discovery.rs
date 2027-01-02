use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use aioduct::__fuzz::endpoint_machines::{
    Admission, DiscoveryOriginMachine, DriverStep, LOOKUP_TIMEOUT, MonoTime, NextRefresh, Outcome,
    RoundId,
};
use aioduct::{
    AddressFamily, AioductError, ClientSideLoadBalancingConfig, EndpointAnswer,
    EndpointDiscoveryErrorKind, EndpointFamilies, EndpointOutcome, EndpointScope, EndpointView,
    NoEndpointsReason,
};
use arbitrary::Unstructured;
use http::Uri;

pub(crate) fn pick_address_family(u: &mut Unstructured<'_>) -> AddressFamily {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => AddressFamily::Any,
        1 => AddressFamily::Ipv4Only,
        2 => AddressFamily::Ipv6Only,
        3 => AddressFamily::PreferIpv4,
        _ => AddressFamily::PreferIpv6,
    }
}

pub(crate) fn pick_endpoint_families(u: &mut Unstructured<'_>) -> EndpointFamilies {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => EndpointFamilies::Ipv4,
        1 => EndpointFamilies::Ipv6,
        _ => EndpointFamilies::Both,
    }
}

pub(crate) fn pick_config(u: &mut Unstructured<'_>) -> ClientSideLoadBalancingConfig {
    let refresh_ms = u.int_in_range(1..=5_000).unwrap_or(1_000);
    let min_refresh_ms = u.int_in_range(1..=2_000).unwrap_or(200);
    let mut cfg = ClientSideLoadBalancingConfig::default()
        .refresh_interval(Duration::from_millis(refresh_ms))
        .min_refresh_interval(Duration::from_millis(min_refresh_ms));
    if u.arbitrary::<bool>().unwrap_or(false) {
        let max_stale_ms = u.int_in_range(0..=8_000).unwrap_or(1_000);
        cfg = cfg.max_stale(Duration::from_millis(max_stale_ms));
    }
    cfg
}

pub(crate) fn pick_local_ip(u: &mut Unstructured<'_>) -> Option<IpAddr> {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 | 1 => None,
        2 => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        _ => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    }
}

pub(crate) fn pick_error(u: &mut Unstructured<'_>) -> AioductError {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => AioductError::Timeout,
        1 => AioductError::Unsupported("unsupported resolver".into()),
        2 => AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::ServFail,
            message: "servfail".into(),
        },
        3 => AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::Transient,
            message: "transient".into(),
        },
        4 => AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::AddressFamilyMismatch,
        },
        _ => AioductError::from(std::io::Error::new(ErrorKind::ConnectionRefused, "refused")),
    }
}

pub(crate) fn pick_answer(
    u: &mut Unstructured<'_>,
    views: &[EndpointView; 3],
) -> Result<EndpointAnswer, AioductError> {
    if u.int_in_range(0..=5).unwrap_or(0) == 0 {
        return Err(pick_error(u));
    }

    let scope_idx = u.int_in_range(0..=2).unwrap_or(0);
    let fqdn = match scope_idx {
        0 => Some("svc.example.".to_owned()),
        1 => Some("alt.example.".to_owned()),
        _ => None,
    };
    let scope_families = pick_endpoint_families(u);
    let answer_families = pick_endpoint_families(u);
    let ttl = u
        .arbitrary::<bool>()
        .unwrap_or(true)
        .then(|| Duration::from_millis(u.int_in_range(0..=4_000).unwrap_or(500)));

    let outcome = match u.int_in_range(0..=5).unwrap_or(0) {
        0..=2 => {
            let count = u.int_in_range(0..=4).unwrap_or(1);
            let mut addrs = Vec::with_capacity(count);
            for _ in 0..count {
                let host = u.int_in_range(1..=4).unwrap_or(1);
                let addr = match u.int_in_range(0..=2).unwrap_or(0) {
                    0 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, host), 443)),
                    1 => SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(host)),
                        443,
                        u.int_in_range(0..=3).unwrap_or(0),
                        0,
                    )),
                    _ => SocketAddr::V6(SocketAddrV6::new(
                        Ipv4Addr::new(10, 0, 0, host).to_ipv6_mapped(),
                        443,
                        0,
                        0,
                    )),
                };
                addrs.push(addr);
            }
            EndpointOutcome::Addresses(addrs)
        }
        3 => EndpointOutcome::NoData,
        4 => EndpointOutcome::NxDomain,
        _ => EndpointOutcome::Failed(pick_error(u)),
    };

    Ok(EndpointAnswer {
        scope: EndpointScope {
            fqdn,
            view: views[scope_idx].clone(),
            families: scope_families,
        },
        families: answer_families,
        outcome,
        ttl,
    })
}

pub(crate) fn check_outcome_into_result(outcome: Outcome) {
    match outcome {
        Outcome::Updated => {
            assert!(outcome.into_result().is_ok());
        }
        Outcome::Unavailable(reason) => {
            let err = outcome.into_result().unwrap_err();
            assert!(
                matches!(err, AioductError::NoAvailableEndpoints { reason: got } if got == reason)
            );
        }
        Outcome::Failed(Some(ref cause)) => {
            let root = cause.inner().unwrap_or(cause);
            let expect_unsupported = matches!(root, AioductError::Unsupported(_));
            let expect_no_ep = matches!(root, AioductError::NoAvailableEndpoints { .. });
            let err = outcome.into_result().unwrap_err();
            if expect_unsupported {
                assert!(matches!(err, AioductError::Unsupported(_)));
            } else if expect_no_ep {
                assert!(matches!(err, AioductError::NoAvailableEndpoints { .. }));
            } else {
                assert!(matches!(err, AioductError::EndpointDiscovery { .. }));
            }
        }
        Outcome::Failed(None) => {
            let err = outcome.into_result().unwrap_err();
            assert!(matches!(
                err,
                AioductError::EndpointDiscovery {
                    kind: EndpointDiscoveryErrorKind::Transient,
                    ..
                }
            ));
        }
    }
}

pub(crate) fn run(u: &mut Unstructured<'_>) {
    let config = pick_config(u);
    let family = pick_address_family(u);
    let local = pick_local_ip(u);
    let seed = u.arbitrary::<u64>().unwrap_or(1);
    let observed = u.arbitrary::<bool>().unwrap_or(true);

    let Ok(mut machine) = DiscoveryOriginMachine::<u8>::new(config, family, local, seed, observed)
    else {
        // Incompatible (family, local) pair is rejected deterministically.
        assert!(local.is_some());
        return;
    };

    let views = [
        EndpointView::new(),
        EndpointView::new(),
        EndpointView::new(),
    ];
    let uris = [
        Uri::from_static("https://svc.example/a"),
        Uri::from_static("https://svc.example/b?q=1"),
    ];

    let mut now = MonoTime::ZERO;
    let mut active_count = 0usize;
    let mut drivers: BTreeSet<u8> = BTreeSet::new();
    let mut seen_rounds: Vec<RoundId> = Vec::new();
    let mut uri_ever_set = false;

    let steps = u.int_in_range(1..=64).unwrap_or(12);
    for _ in 0..steps {
        match u.int_in_range(0..=9).unwrap_or(0) {
            0 => {
                // enter(session)
                let session = u.int_in_range(0..=3).unwrap_or(0);
                let is_new = drivers.insert(session);
                active_count += 1;
                assert_eq!(machine.enter(session), is_new);
            }
            1 => {
                // admit(uri, now)
                let uri = &uris[u.int_in_range(0..=1).unwrap_or(0)];
                let was_waiting = machine.is_waiting();
                uri_ever_set = true;
                match machine.admit(uri, now) {
                    Admission::Ready(outcome) => {
                        assert_eq!(machine.is_waiting(), was_waiting);
                        check_outcome_into_result(outcome);
                    }
                    Admission::Lead => {
                        assert!(!was_waiting, "Lead must only install a new batch");
                        assert!(machine.is_waiting());
                    }
                    Admission::Follow => {
                        assert!(was_waiting, "Follow requires an already waiting batch");
                        assert!(machine.is_waiting());
                    }
                }
            }
            2 => {
                // leave()
                if active_count > 0 {
                    active_count -= 1;
                    let empty = machine.leave();
                    assert_eq!(empty, active_count == 0);
                    if empty {
                        assert!(!machine.is_waiting());
                    }
                }
            }
            3 => {
                // next(session, now, cached)
                let session = u.int_in_range(0..=4).unwrap_or(0);
                let cached = u.arbitrary::<bool>().unwrap_or(false);
                let registered = drivers.contains(&session);
                let had_round = machine.table().active_round().is_some();
                match machine.next(session, now, cached) {
                    DriverStep::Stop => {
                        assert!(
                            !registered || (!had_round && active_count == 0 && !cached),
                            "Stop must only occur when unregistered or idle without cached demand"
                        );
                    }
                    DriverStep::Join => {
                        assert!(registered);
                        assert!(had_round, "Join requires an active round");
                    }
                    DriverStep::Sleep(until) => {
                        assert!(registered);
                        assert!(!had_round);
                        assert!(until.is_some());
                        assert!(machine.table().active_round().is_none());
                    }
                    DriverStep::Start(plan) => {
                        assert!(registered);
                        assert!(!had_round);
                        assert_eq!(machine.table().active_round(), Some(plan.id));
                        assert_eq!(plan.end, now.checked_add(LOOKUP_TIMEOUT));
                        if uri_ever_set && !drivers.is_empty() {
                            assert!(machine.lookup_uri(plan.id).is_some());
                        }
                        seen_rounds.push(plan.id);
                    }
                }
            }
            4 | 5 => {
                // observe(round, now, item)
                let use_stale = u.int_in_range(0..=4).unwrap_or(1) == 0;
                let id = if use_stale {
                    let stale_raw = u.int_in_range(0..=5).unwrap_or(0);
                    RoundId::from_raw(stale_raw)
                } else if let Some(active) = machine.table().active_round() {
                    active
                } else if let Some(&old) = seen_rounds.last() {
                    old
                } else {
                    RoundId::from_raw(99)
                };
                let is_active = machine.table().active_round() == Some(id);
                let item = pick_answer(u, &views);
                let update = machine.observe(id, now, item);
                if !is_active {
                    assert!(
                        update.is_none(),
                        "stale round observation must never publish"
                    );
                } else if let Some(update) = update {
                    if let Some(outcome) = update.completion {
                        assert!(!machine.is_waiting());
                        check_outcome_into_result(outcome);
                    }
                }
            }
            6 => {
                // finish(round, now, error)
                let use_stale = u.int_in_range(0..=4).unwrap_or(1) == 0;
                let id = if use_stale {
                    RoundId::from_raw(u.int_in_range(0..=5).unwrap_or(0))
                } else {
                    machine
                        .table()
                        .active_round()
                        .unwrap_or_else(|| RoundId::from_raw(0))
                };
                let is_active = machine.table().active_round() == Some(id);
                let err = u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| pick_error(u));
                let update = machine.finish(id, now, err);
                if !is_active {
                    assert!(update.is_none(), "finishing non-active round must be None");
                } else {
                    assert!(update.is_some());
                    assert!(machine.table().active_round().is_none());
                    assert!(machine.lookup_uri(id).is_none());
                    if let Some(outcome) = update.unwrap().completion {
                        assert!(!machine.is_waiting());
                        check_outcome_into_result(outcome);
                    }
                }
            }
            7 => {
                // unregister(session)
                let session = u.int_in_range(0..=4).unwrap_or(0);
                drivers.remove(&session);
                let emptied = machine.unregister(session);
                assert_eq!(emptied, drivers.is_empty());
                if emptied {
                    assert!(machine.table().active_round().is_none());
                    assert!(!machine.is_waiting());
                    uri_ever_set = false;
                }
            }
            8 => {
                // advance clock and query schedule/lookup_uri
                let delta_ms = u.int_in_range(0..=10_000).unwrap_or(250);
                now = now.saturating_add(Duration::from_millis(delta_ms));
                let _ = match machine.next_refresh(now) {
                    NextRefresh::Start(f) => f,
                    NextRefresh::Sleep(_) => EndpointFamilies::Both,
                };
                if let Some(active) = machine.table().active_round() {
                    let stale = RoundId::from_raw(active.raw().wrapping_add(100));
                    assert!(machine.lookup_uri(stale).is_none());
                }
            }
            _ => {
                // close()
                drivers.clear();
                machine.close();
                uri_ever_set = false;
                assert!(machine.table().active_round().is_none());
                assert!(!machine.is_waiting());
            }
        }

        assert_eq!(machine.active(), active_count);
        assert_eq!(machine.driver_count(), drivers.len());
    }
}
