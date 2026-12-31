#![no_main]

use aioduct::__fuzz::dnssec::{
    check_dnssec_helpers, check_dnssec_nsec_direct, check_dnssec_nsec3_direct,
    check_dnssec_rrsig_and_dnskey_auth, check_dnssec_validator_structured,
    check_dnssec_validator_wire,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&track, rest)) = data.split_first() else {
        return;
    };
    match track % 6 {
        0 => check_dnssec_helpers(rest).expect("DNSSEC helper invariants violated"),
        1 => check_dnssec_validator_wire(rest).expect("DNSSEC wire validator invariants violated"),
        2 => check_dnssec_nsec_direct(rest).expect("DNSSEC NSEC invariants violated"),
        3 => check_dnssec_nsec3_direct(rest).expect("DNSSEC NSEC3 invariants violated"),
        4 => check_dnssec_rrsig_and_dnskey_auth(rest)
            .expect("DNSSEC RRSIG/DNSKEY invariants violated"),
        _ => check_dnssec_validator_structured(rest)
            .expect("DNSSEC structured validator invariants violated"),
    }
});
