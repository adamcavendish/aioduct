#![no_main]

use aioduct::__fuzz::quic_driver::fuzz_quic_driver;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_quic_driver(data).expect("QUIC driver invariants violated");
});
