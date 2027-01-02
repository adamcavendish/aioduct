#![no_main]

mod mock_crypto;
mod scenarios;
mod virtual_net;

use libfuzzer_sys::fuzz_target;
use scenarios::fuzz_quic_driver;

fuzz_target!(|data: &[u8]| {
    fuzz_quic_driver(data).expect("QUIC driver invariants violated");
});
