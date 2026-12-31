#![no_main]

use aioduct::__fuzz::dnssec_lookup::{
    check_dnssec_boundary_prefix_and_referrals, check_dnssec_doh_age_and_raw_wire,
    check_dnssec_resolve_and_failover, check_dnssec_service_binding,
    check_zone_trust_cache_and_config,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let track = data[0] % 5;
    let payload = &data[1..];
    let res = match track {
        0 => check_zone_trust_cache_and_config(payload),
        1 => check_dnssec_resolve_and_failover(payload),
        2 => check_dnssec_boundary_prefix_and_referrals(payload),
        3 => check_dnssec_service_binding(payload),
        _ => check_dnssec_doh_age_and_raw_wire(payload),
    };
    assert!(res.is_ok(), "dnssec lookup track {track} failed: {res:?}");
});
