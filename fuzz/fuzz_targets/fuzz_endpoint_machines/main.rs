#![no_main]

mod coupled;
mod discovery;
mod isolation;
mod membership;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=3).unwrap_or(0);
    match mode {
        0 => discovery::run(&mut u),
        1 => isolation::run(&mut u),
        2 => membership::run(&mut u),
        _ => coupled::run(&mut u),
    }
});
