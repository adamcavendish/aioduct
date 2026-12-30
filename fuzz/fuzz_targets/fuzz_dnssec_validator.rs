#![no_main]

use aioduct::__fuzz::dnssec::{check_dnssec_helpers, check_dnssec_validator_wire};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    check_dnssec_helpers(data).expect("DNSSEC helper invariants violated");
    check_dnssec_validator_wire(data).expect("DNSSEC validator invariants violated");
});
