#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::endpoint_membership::{
    FuzzAddrSpec, FuzzMembershipOp, FuzzOutcomeSpec, run_membership_sequence,
};
use aioduct::{AddressFamily, EndpointFamilies};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn pick_address_family(u: &mut Unstructured<'_>) -> AddressFamily {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => AddressFamily::Any,
        1 => AddressFamily::Ipv4Only,
        2 => AddressFamily::Ipv6Only,
        3 => AddressFamily::PreferIpv4,
        _ => AddressFamily::PreferIpv6,
    }
}

fn pick_endpoint_families(u: &mut Unstructured<'_>) -> EndpointFamilies {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => EndpointFamilies::Ipv4,
        1 => EndpointFamilies::Ipv6,
        _ => EndpointFamilies::Both,
    }
}

fn pick_outcome(u: &mut Unstructured<'_>) -> FuzzOutcomeSpec {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 | 1 => {
            let count = u.int_in_range(0..=5).unwrap_or(1);
            let mut addrs = Vec::with_capacity(count);
            for _ in 0..count {
                let spec = match u.int_in_range(0..=2).unwrap_or(0) {
                    0 => FuzzAddrSpec::V4(u.arbitrary().unwrap_or(0)),
                    1 => FuzzAddrSpec::V6 {
                        host: u.arbitrary().unwrap_or(0),
                        flowinfo: u.int_in_range(0..=7).unwrap_or(0),
                    },
                    _ => FuzzAddrSpec::V4MappedV6(u.arbitrary().unwrap_or(0)),
                };
                addrs.push(spec);
            }
            FuzzOutcomeSpec::Addresses(addrs)
        }
        2 => FuzzOutcomeSpec::NoData,
        3 => FuzzOutcomeSpec::NxDomain,
        4 => FuzzOutcomeSpec::FailedTimeout,
        _ => FuzzOutcomeSpec::StreamErrorTimeout,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let family = pick_address_family(&mut u);
    let local_ip = match u.int_in_range(0..=3).unwrap_or(0) {
        0 | 1 => None,
        2 => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        _ => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    };
    let refresh_ms = u.int_in_range(1..=10_000).unwrap_or(5_000);
    let min_refresh_ms = u.int_in_range(1..=3_000).unwrap_or(1_000);
    let max_stale_ms = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0..=15_000).unwrap_or(2_000));

    let op_count = u.int_in_range(1..=40).unwrap_or(6);
    let mut ops = Vec::with_capacity(op_count);
    for idx in 0..op_count {
        let op = if idx == 0 {
            FuzzMembershipOp::BeginRound {
                requested: pick_endpoint_families(&mut u),
                deadline_ms: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.int_in_range(0..=5_000).unwrap_or(500)),
            }
        } else {
            match u.int_in_range(0..=7).unwrap_or(0) {
                0 => FuzzMembershipOp::BeginRound {
                    requested: pick_endpoint_families(&mut u),
                    deadline_ms: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=5_000).unwrap_or(500)),
                },
                1..=4 => FuzzMembershipOp::Observe {
                    use_stale_round: u.int_in_range(0..=5).unwrap_or(1) == 0,
                    scope_idx: u.int_in_range(0..=2).unwrap_or(0),
                    scope_families: pick_endpoint_families(&mut u),
                    answer_families: pick_endpoint_families(&mut u),
                    valid_until_ms: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=10_000).unwrap_or(1_000)),
                    outcome: pick_outcome(&mut u),
                },
                5 => FuzzMembershipOp::FinishRound {
                    use_stale_round: u.int_in_range(0..=5).unwrap_or(1) == 0,
                },
                6 => FuzzMembershipOp::AdvanceClock {
                    ms: u.int_in_range(0..=20_000).unwrap_or(500),
                },
                _ => FuzzMembershipOp::QueryState,
            }
        };
        ops.push(op);
    }

    run_membership_sequence(
        family,
        local_ip,
        refresh_ms,
        min_refresh_ms,
        max_stale_ms,
        &ops,
    );
});
