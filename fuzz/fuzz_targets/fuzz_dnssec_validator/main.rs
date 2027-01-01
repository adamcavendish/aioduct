#![no_main]
#![forbid(unsafe_code)]

mod common;
mod primitives;
mod structured;
mod subquery;

use libfuzzer_sys::fuzz_target;

use crate::primitives::{
    check_dnssec_helpers, check_dnssec_nsec_direct, check_dnssec_nsec3_direct,
    check_dnssec_rrsig_and_dnskey_auth, check_dnssec_validator_wire,
};
use crate::structured::check_dnssec_validator_structured;

fuzz_target!(|data: &[u8]| {
    if data.starts_with(b"@subquery-regressions") {
        for scenario in 12u8..=21 {
            for flags in [0u8, 1, 2, 3] {
                for extra in 0u8..=3 {
                    check_dnssec_validator_structured(&[scenario, flags, extra]).unwrap_or_else(
                        |err| {
                            panic!(
                                "subquery scenario={scenario} flags={flags:#x} extra={extra} failed: {err}"
                            )
                        },
                    );
                }
            }
        }
        return;
    }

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
