#![no_main]

use aioduct::__fuzz::h3_proto::{
    fuzz_control_and_uni_streams, fuzz_qpack_and_response_stream, fuzz_request_encode_roundtrip,
    fuzz_varint_and_framing,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=4).unwrap_or(0);
    let split_len = u.int_in_range(0..=16).unwrap_or(0);
    let splits: Vec<u8> = u
        .bytes(split_len)
        .map(|b| b.iter().map(|&x| (x % 16).max(1)).collect())
        .unwrap_or_default();

    if mode == 0 || mode == 4 {
        let len = u.int_in_range(0..=1024).unwrap_or(0);
        let payload = u.bytes(len).unwrap_or(data);
        fuzz_varint_and_framing(payload, &splits);
    }
    if mode == 1 || mode == 4 {
        let len = u.int_in_range(0..=1024).unwrap_or(0);
        let payload = u.bytes(len).unwrap_or(data);
        fuzz_control_and_uni_streams(payload, &splits);
    }
    if mode == 2 || mode == 4 {
        let method_idx: u8 = u.arbitrary().unwrap_or(0);
        let max_hdr: u64 = u.int_in_range(0..=32768).unwrap_or(16384);
        let len = u.int_in_range(0..=1024).unwrap_or(0);
        let payload = u.bytes(len).unwrap_or(data);
        fuzz_qpack_and_response_stream(method_idx, max_hdr, payload, &splits);
    }
    if mode == 3 || mode == 4 {
        let count = u.int_in_range(0..=12).unwrap_or(2);
        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let k: String = u
                .arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(24)
                .collect();
            let v: String = u
                .arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(48)
                .collect();
            let sensitive: bool = u.arbitrary().unwrap_or(false);
            headers.push((k, v, sensitive));
        }
        fuzz_request_encode_roundtrip(&headers);
    }
});
