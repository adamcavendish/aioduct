#![no_main]

use aioduct::__fuzz::bandwidth::{
    FuzzBandwidthLimiterOp, FuzzBodyFrameSpec, FuzzBodyPollOp, run_bandwidth_body_sequence,
    run_bandwidth_limiter_sequence,
};
use aioduct::__fuzz::h3_admission::{
    FuzzH3AdmissionOp, check_h3_error_code_and_request_validation, run_h3_admission_sequence,
};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{CONTENT_LENGTH, HOST, HeaderName, HeaderValue, TRANSFER_ENCODING};
use libfuzzer_sys::fuzz_target;

const EDGE_RATES: &[u64] = &[
    0,
    1,
    3,
    10,
    100,
    101,
    1024,
    1_000_000_000,
    1_500_000_000,
    2_000_000_000,
    u64::MAX / 2,
    u64::MAX,
];

const H3_URIS: &[&str] = &[
    "https://example.com/",
    "https://example.com/v1/upload?part=1",
    "HTTPS://Example.COM:8443/path",
    "http://example.com/",
    "ftp://example.com/resource",
    "https://alice:secret@example.com/path",
    "*",
    "/relative/path",
    "https://[::1]:443/ipv6",
];

const H3_CODES: &[u64] = &[
    0x00, 0x21, 0x33, 0x40, 0x100, 0x101, 0x108, 0x10b, 0x10e, 0x110, 0x111, 0x200, 0x201, 0x202,
    0x203, 0xdead,
];

fn pick_rate(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 | 1 => EDGE_RATES[u.int_in_range(0..=(EDGE_RATES.len() - 1)).unwrap_or(1)],
        2 => u.int_in_range(1..=65_536).unwrap_or(1024),
        _ => u.arbitrary().unwrap_or(1),
    }
}

fn pick_body_rate(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => u.int_in_range(2..=64).unwrap_or(8),
        3 => u.int_in_range(65..=4096).unwrap_or(256),
        _ => EDGE_RATES[u.int_in_range(0..=(EDGE_RATES.len() - 1)).unwrap_or(1)],
    }
}

fn next_limiter_op(u: &mut Unstructured<'_>) -> FuzzBandwidthLimiterOp {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzBandwidthLimiterOp::TryConsume(pick_amount(u)),
        1 => FuzzBandwidthLimiterOp::TryConsumeViaClone(pick_amount(u)),
        2 => FuzzBandwidthLimiterOp::WaitDuration(pick_amount(u)),
        3 => FuzzBandwidthLimiterOp::WaitAndVerifyProgress(pick_amount(u)),
        4 => FuzzBandwidthLimiterOp::BodyRefillDelay(pick_amount(u)),
        _ => FuzzBandwidthLimiterOp::AdvanceNanos(pick_delta_ns(u)),
    }
}

fn pick_amount(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => u.int_in_range(1..=4096).unwrap_or(64),
        3 => u64::MAX,
        _ => u.arbitrary().unwrap_or(1),
    }
}

fn pick_delta_ns(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => u.int_in_range(1..=1_000_000).unwrap_or(1000),
        3 => u
            .int_in_range(1_000_000..=2_000_000_000)
            .unwrap_or(10_000_000),
        4 => 10_000_000_000,
        _ => u.arbitrary().unwrap_or(1),
    }
}

fn next_body_frame(u: &mut Unstructured<'_>) -> FuzzBodyFrameSpec {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzBodyFrameSpec::Data(Vec::new()),
        1..=4 => {
            let len = u.int_in_range(1..=96).unwrap_or(16);
            let mut bytes = vec![0u8; len];
            for b in &mut bytes {
                *b = u.arbitrary().unwrap_or(0x41);
            }
            FuzzBodyFrameSpec::Data(bytes)
        }
        5 => {
            let count = u.int_in_range(1..=3).unwrap_or(1);
            let mut pairs = Vec::with_capacity(count);
            for i in 0..count {
                let key = match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => "x-checksum".to_owned(),
                    1 => "x-trailer-seq".to_owned(),
                    2 => format!("x-t-{i}"),
                    _ => "x-digest".to_owned(),
                };
                let val = format!("v{}", u.arbitrary::<u16>().unwrap_or(0));
                pairs.push((key, val));
            }
            FuzzBodyFrameSpec::Trailers(pairs)
        }
        6 => FuzzBodyFrameSpec::PendingOnce,
        _ => FuzzBodyFrameSpec::Error,
    }
}

fn next_body_op(u: &mut Unstructured<'_>) -> FuzzBodyPollOp {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0..=2 => FuzzBodyPollOp::Poll,
        3 => FuzzBodyPollOp::AdvanceNanos(u.int_in_range(0..=50_000_000).unwrap_or(1_000_000)),
        4..=5 => FuzzBodyPollOp::AdvanceToNextTimer,
        6 => FuzzBodyPollOp::CompetingConsume(u.int_in_range(0..=128).unwrap_or(1)),
        _ => FuzzBodyPollOp::DropEarly,
    }
}

fn next_h3_op(u: &mut Unstructured<'_>) -> FuzzH3AdmissionOp {
    match u.int_in_range(0..=9).unwrap_or(0) {
        0 => FuzzH3AdmissionOp::StartWatcher,
        1 => FuzzH3AdmissionOp::PollWatcher(u.arbitrary().unwrap_or(0)),
        2 => FuzzH3AdmissionOp::DropWatcher(u.arbitrary().unwrap_or(0)),
        3 => FuzzH3AdmissionOp::OpenStream,
        4 => FuzzH3AdmissionOp::PollOpeningPending(u.arbitrary().unwrap_or(0)),
        5 => FuzzH3AdmissionOp::PollOpeningReady(u.arbitrary().unwrap_or(0)),
        6 => FuzzH3AdmissionOp::WriteSubmittedStream(u.arbitrary().unwrap_or(0)),
        7 => FuzzH3AdmissionOp::DropOpening(u.arbitrary().unwrap_or(0)),
        8 => FuzzH3AdmissionOp::DrivePending {
            goaway: u.arbitrary().unwrap_or(false),
        },
        _ => FuzzH3AdmissionOp::DriveTerminal {
            cause: u.arbitrary().unwrap_or(1),
            goaway: u.arbitrary().unwrap_or(false),
        },
    }
}

fn build_h3_headers(u: &mut Unstructured<'_>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let count = u.int_in_range(0..=5).unwrap_or(1);
    for _ in 0..count {
        match u.int_in_range(0..=7).unwrap_or(0) {
            0 => {
                headers.append(HOST, HeaderValue::from_static("example.com"));
            }
            1 => {
                headers.append(HOST, HeaderValue::from_static("other.example"));
            }
            2 => {
                headers.append(HOST, HeaderValue::from_static(""));
            }
            3 => {
                headers.append(HOST, HeaderValue::from_static("alice@example.com"));
            }
            4 => {
                let len: u64 = u.int_in_range(0..=1024).unwrap_or(0);
                if let Ok(val) = HeaderValue::from_str(&len.to_string()) {
                    headers.append(CONTENT_LENGTH, val);
                }
            }
            5 => {
                headers.append(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            }
            6 => {
                headers.append("te", HeaderValue::from_static("trailers"));
            }
            _ => {
                let raw_name: Vec<u8> = u.arbitrary().unwrap_or_default();
                let raw_val: Vec<u8> = u.arbitrary().unwrap_or_default();
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(&raw_name[..raw_name.len().min(24)]),
                    HeaderValue::from_bytes(&raw_val[..raw_val.len().min(48)]),
                ) {
                    headers.append(name, val);
                }
            }
        }
    }
    headers
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=3).unwrap_or(0);

    if mode == 0 || mode == 3 {
        let rate = pick_rate(&mut u);
        let op_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            ops.push(next_limiter_op(&mut u));
        }
        run_bandwidth_limiter_sequence(rate, &ops);
    }

    if mode == 1 || mode == 3 {
        let rate = pick_body_rate(&mut u);
        let exact_hint = u.arbitrary().unwrap_or(true);
        let initial_drain = if u.arbitrary().unwrap_or(false) {
            pick_amount(&mut u)
        } else {
            0
        };
        let frame_count = u.int_in_range(0..=12).unwrap_or(3);
        let mut frames = Vec::with_capacity(frame_count);
        for _ in 0..frame_count {
            frames.push(next_body_frame(&mut u));
        }
        let op_count = u.int_in_range(0..=32).unwrap_or(6);
        let mut ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            ops.push(next_body_op(&mut u));
        }
        run_bandwidth_body_sequence(rate, exact_hint, initial_drain, &frames, &ops);
    }

    if mode == 2 || mode == 3 {
        let op_count = u.int_in_range(1..=64).unwrap_or(12);
        let mut ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            ops.push(next_h3_op(&mut u));
        }
        run_h3_admission_sequence(&ops);

        let code = if u.arbitrary().unwrap_or(true) {
            H3_CODES[u.int_in_range(0..=(H3_CODES.len() - 1)).unwrap_or(0)]
        } else {
            u.arbitrary().unwrap_or(0x100)
        };
        let method_idx: u8 = u.arbitrary().unwrap_or(0);
        let uri = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
            u.arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(96)
                .collect()
        } else {
            H3_URIS[u.int_in_range(0..=(H3_URIS.len() - 1)).unwrap_or(0)].to_owned()
        };
        let headers = build_h3_headers(&mut u);
        let exact_body_len = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=1024).unwrap_or(0));
        check_h3_error_code_and_request_validation(
            code,
            method_idx,
            &uri,
            &headers,
            exact_body_len,
        );
    }

    // Raw UTF-8 URI validation probe for H3 request-head rules.
    if let Ok(raw) = std::str::from_utf8(data) {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("example.com"));
        check_h3_error_code_and_request_validation(0x100, 0, raw.trim(), &headers, Some(0));
    }
});
