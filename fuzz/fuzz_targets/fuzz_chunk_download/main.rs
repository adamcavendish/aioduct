#![no_main]
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

mod driver;
mod invariants;
mod machine_oracle;
mod machine_state;
mod oracle;
mod runtime;
mod types;

use crate::driver::run_driver_download_scenario;
use crate::invariants::{check_planning_and_header_invariants, check_validator_invariants};
use crate::machine_state::run_machine_state_fuzz;
use crate::oracle::{run_adversarial_download_scenario, run_oracle_download_scenario};
use crate::types::{
    FuzzAdversarialScenario, FuzzBodyFault, FuzzDeliveryMode, FuzzDriverMode, FuzzDriverScenario,
    FuzzDriverServerMode, FuzzMachineScenario, FuzzOracleScenario, FuzzOracleServerMode,
    FuzzPartSizing, FuzzProbe, FuzzScriptedResponse, FuzzServerValidator, FuzzValidator,
};
use arbitrary::Unstructured;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, DATE, ETAG,
    HeaderMap, HeaderValue, LAST_MODIFIED,
};
use libfuzzer_sys::fuzz_target;

const ETAG_POOL: &[&[u8]] = &[
    b"\"fuzz-v1\"",
    b"\"fuzz-v2\"",
    b" \t\"fuzz-v1\"\t ",
    b"\"\"",
    b"W/\"fuzz-v1\"",
    b"w/\"lower\"",
    b"unquoted",
    b"\"has space\"",
    b"\"bad\"quote\"",
    b"\"a\\b\"",
    b"\"\x80\xfe\xff\"",
    b"\"a\tb\"",
];

const DATE_POOL: &[&str] = &[
    "Wed, 21 Oct 2015 07:28:00 GMT",
    "Wed, 21 Oct 2015 07:28:59 GMT",
    "Wed, 21 Oct 2015 07:29:00 GMT",
    "Wed, 21 Oct 2015 07:29:05 GMT",
    "Wed, 21 Oct 2015 07:27:59 GMT",
    "Sunday, 06-Nov-94 08:49:37 GMT",
    "Sun Nov  6 08:49:37 1994",
    "not-a-date",
];

const ACCEPT_RANGES_POOL: &[&[u8]] = &[
    b"bytes",
    b"BYTES",
    b" , \tBytes\t , ",
    b"none",
    b"bytes, none",
    b"custom, bytes",
    b"custom\xff, NONE",
    b"\xC2\xA0bytes",
];

const CONTENT_RANGE_POOL: &[&str] = &[
    "bytes 0-3/12",
    "bytes 0-11/12",
    "bytes 0-0/1",
    "bytes 4-7/12",
    "bytes 4-5/12",
    "Bytes 4-7/*",
    "bytes */0",
    "bytes */12",
    "bytes */999999999999999999",
    "bytes 0-18446744073709551615/*",
    "bytes 5-4/12",
    "items 0-3/12",
    "invalid",
];

const CONTENT_ENCODING_POOL: &[&str] = &["gzip", "deflate", "br", "zstd", "identity", "x-custom"];

const CONTENT_TYPE_POOL: &[&str] = &[
    "application/octet-stream",
    "multipart/byteranges; boundary=SEP",
    "Multipart/Byteranges; boundary=SEP",
    "multipart/x-byteranges; boundary=SEP",
];

const STATUS_POOL: &[u16] = &[
    200, 203, 204, 206, 301, 304, 400, 403, 404, 405, 416, 429, 500, 502, 503,
];

fn pick_header_value(u: &mut Unstructured<'_>, pool: &[&[u8]]) -> Option<HeaderValue> {
    if u.int_in_range(0..=3).unwrap_or(1) == 0 {
        let raw_len = u.int_in_range(0..=32).unwrap_or(0);
        let raw = u.bytes(raw_len).unwrap_or_default();
        HeaderValue::from_bytes(raw).ok()
    } else {
        let idx = u.int_in_range(0..=(pool.len() - 1)).unwrap_or(0);
        HeaderValue::from_bytes(pool[idx]).ok()
    }
}

fn pick_str_header_value(u: &mut Unstructured<'_>, pool: &[&str]) -> Option<HeaderValue> {
    if u.int_in_range(0..=3).unwrap_or(1) == 0 {
        let raw_len = u.int_in_range(0..=32).unwrap_or(0);
        let raw = u.bytes(raw_len).unwrap_or_default();
        HeaderValue::from_bytes(raw).ok()
    } else {
        let idx = u.int_in_range(0..=(pool.len() - 1)).unwrap_or(0);
        HeaderValue::from_str(pool[idx]).ok()
    }
}

fn build_fuzzed_headers(
    u: &mut Unstructured<'_>,
    cap_content_length_for_engine: bool,
    has_max_bytes: bool,
) -> HeaderMap {
    let mut headers = HeaderMap::new();

    // ETag (0, 1, or 2 values to exercise duplicate rejection)
    let etag_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..etag_count {
        if let Some(hv) = pick_header_value(u, ETAG_POOL) {
            headers.append(ETAG, hv);
        }
    }

    // Last-Modified (0, 1, or 2 values)
    let lm_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..lm_count {
        if let Some(hv) = pick_str_header_value(u, DATE_POOL) {
            headers.append(LAST_MODIFIED, hv);
        }
    }

    // Date (0, 1, or 2 values)
    let date_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..date_count {
        if let Some(hv) = pick_str_header_value(u, DATE_POOL) {
            headers.append(DATE, hv);
        }
    }

    // Accept-Ranges (0, 1, or 2 values)
    let ar_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..ar_count {
        if let Some(hv) = pick_header_value(u, ACCEPT_RANGES_POOL) {
            headers.append(ACCEPT_RANGES, hv);
        }
    }

    // Content-Length (0, 1, or 2 values)
    let cl_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..cl_count {
        let cl_hv = match u.int_in_range(0..=5).unwrap_or(0) {
            0 => HeaderValue::from_str(&u.int_in_range(0u64..=64).unwrap_or(0).to_string()).ok(),
            1 => HeaderValue::from_str(&u.int_in_range(0u64..=512).unwrap_or(12).to_string()).ok(),
            2 if !cap_content_length_for_engine || has_max_bytes => {
                let huge = if u.arbitrary().unwrap_or(false) {
                    u64::MAX
                } else {
                    1_000_000_000_000
                };
                HeaderValue::from_str(&huge.to_string()).ok()
            }
            3 => Some(HeaderValue::from_static("+12")),
            4 => Some(HeaderValue::from_static("abc")),
            _ => Some(HeaderValue::from_static("12")),
        };
        if let Some(hv) = cl_hv {
            headers.append(CONTENT_LENGTH, hv);
        }
    }

    // Content-Range (0, 1, or 2 values)
    let cr_count = u.int_in_range(0..=2).unwrap_or(0);
    for _ in 0..cr_count {
        let cr_hv = if u.int_in_range(0..=2).unwrap_or(0) == 0 {
            let total = if cap_content_length_for_engine && !has_max_bytes {
                u.int_in_range(1u64..=128).unwrap_or(12)
            } else {
                match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => u.int_in_range(1u64..=128).unwrap_or(12),
                    1 => u64::MAX,
                    2 => 0,
                    _ => u.arbitrary::<u64>().unwrap_or(12),
                }
            };
            let first = u.int_in_range(0u64..=total.min(64)).unwrap_or(0);
            let last = first.saturating_add(u.int_in_range(0u64..=32).unwrap_or(0));
            let s = if u.arbitrary().unwrap_or(false) {
                format!("bytes {first}-{last}/*")
            } else {
                format!("bytes {first}-{last}/{total}")
            };
            HeaderValue::from_str(&s).ok()
        } else if cap_content_length_for_engine && !has_max_bytes {
            // Avoid selecting the huge complete_length entry when max_bytes is None.
            let idx = u.int_in_range(0..=7).unwrap_or(0);
            HeaderValue::from_str(CONTENT_RANGE_POOL[idx]).ok()
        } else {
            pick_str_header_value(u, CONTENT_RANGE_POOL)
        };
        if let Some(hv) = cr_hv {
            headers.append(CONTENT_RANGE, hv);
        }
    }

    // Content-Encoding
    if u.int_in_range(0..=2).unwrap_or(0) == 0
        && let Some(hv) = pick_str_header_value(u, CONTENT_ENCODING_POOL)
    {
        headers.append(CONTENT_ENCODING, hv);
    }

    // Content-Type
    if u.int_in_range(0..=3).unwrap_or(0) == 0
        && let Some(hv) = pick_str_header_value(u, CONTENT_TYPE_POOL)
    {
        headers.append(CONTENT_TYPE, hv);
    }

    headers
}

fn pick_probe(u: &mut Unstructured<'_>) -> FuzzProbe {
    if u.arbitrary().unwrap_or(false) {
        FuzzProbe::Get
    } else {
        FuzzProbe::Head
    }
}

fn pick_validator(u: &mut Unstructured<'_>) -> FuzzValidator {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzValidator::Strong,
        1 => FuzzValidator::StrongEtag,
        _ => FuzzValidator::None,
    }
}

fn pick_server_validator(u: &mut Unstructured<'_>) -> FuzzServerValidator {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => FuzzServerValidator::StrongEtag,
        1 => FuzzServerValidator::StrongLastModified,
        2 => FuzzServerValidator::WeakEtag,
        _ => FuzzServerValidator::Absent,
    }
}

fn pick_sizing(u: &mut Unstructured<'_>, allow_zero: bool) -> FuzzPartSizing {
    let min_val = usize::from(!allow_zero);
    if u.arbitrary().unwrap_or(false) {
        FuzzPartSizing::Chunks(u.int_in_range(min_val..=8).unwrap_or(4))
    } else {
        FuzzPartSizing::ChunkBytes(u.int_in_range((min_val as u64)..=64).unwrap_or(16))
    }
}

fn pick_fault(u: &mut Unstructured<'_>) -> FuzzBodyFault {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0..=4 => FuzzBodyFault::None,
        5 => FuzzBodyFault::RetryableIo,
        _ => FuzzBodyFault::FatalOther,
    }
}

fn build_scripted_response(u: &mut Unstructured<'_>, has_max_bytes: bool) -> FuzzScriptedResponse {
    let send_fault = if u.int_in_range(0..=7).unwrap_or(0) == 0 {
        pick_fault(u)
    } else {
        FuzzBodyFault::None
    };
    let status = STATUS_POOL[u.int_in_range(0..=(STATUS_POOL.len() - 1)).unwrap_or(0)];
    let use_alt_url = u.int_in_range(0..=5).unwrap_or(0) == 0;
    let headers = build_fuzzed_headers(u, true, has_max_bytes);
    let frame_count = u.int_in_range(0..=3).unwrap_or(1);
    let mut body_frames = Vec::with_capacity(frame_count);
    for _ in 0..frame_count {
        let len = u.int_in_range(0..=24).unwrap_or(0);
        let bytes = u.bytes(len).unwrap_or_default().to_vec();
        body_frames.push(bytes);
    }
    let trailing_body_fault = pick_fault(u);
    let yield_pending_once = u.arbitrary().unwrap_or(false);
    FuzzScriptedResponse {
        send_fault,
        status,
        use_alt_url,
        headers,
        body_frames,
        trailing_body_fault,
        yield_pending_once,
    }
}

fn run_track_0_validator_and_planning(u: &mut Unstructured<'_>) {
    let probe_headers = build_fuzzed_headers(u, false, false);
    let part_headers = build_fuzzed_headers(u, false, false);
    let lm_unix_secs = u.arbitrary::<u64>().unwrap_or(1_445_412_480);
    let date_delta_secs = u.arbitrary::<i16>().unwrap_or(60);
    check_validator_invariants(&probe_headers, &part_headers, lm_unix_secs, date_delta_secs);

    let small_total = u.arbitrary::<u64>().unwrap_or(64);
    let huge_total = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => u64::MAX,
        1 => u64::MAX - 1,
        2 => 1u64 << 60,
        _ => u.arbitrary::<u64>().unwrap_or(u64::MAX),
    };
    let plan_sizing = pick_sizing(u, true);
    let plan_conc = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0..=8).unwrap_or(2));
    let head_status = STATUS_POOL[u.int_in_range(0..=(STATUS_POOL.len() - 1)).unwrap_or(0)];
    let head_body_len = u.int_in_range(0..=16).unwrap_or(0);
    let head_trailing_body = u.bytes(head_body_len).unwrap_or_default().to_vec();
    let plan_val = pick_validator(u);
    let plan_max_bytes = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0u64..=1024).unwrap_or(256));
    let probe_end = u.int_in_range(0u64..=128).unwrap_or(15);
    let range_start = u.int_in_range(0u64..=64).unwrap_or(0);
    let range_end = u.int_in_range(0u64..=64).unwrap_or(7);
    let range_total = u.int_in_range(0u64..=128).unwrap_or(12);

    check_planning_and_header_invariants(
        small_total,
        huge_total,
        plan_sizing,
        plan_conc,
        head_status,
        &probe_headers,
        &head_trailing_body,
        plan_val,
        plan_max_bytes,
        &part_headers,
        probe_end,
        &part_headers,
        range_start,
        range_end,
        range_total,
    );
}

fn run_track_1_oracle(u: &mut Unstructured<'_>) {
    let payload_len = u.int_in_range(0..=256).unwrap_or(32);
    let payload = u.bytes(payload_len).unwrap_or_default().to_vec();
    let repl_len = u.int_in_range(0..=128).unwrap_or(16);
    let replacement_payload = u.bytes(repl_len).unwrap_or_default().to_vec();
    let server_validator = pick_server_validator(u);
    let server_mode = match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzOracleServerMode::CleanRanged,
        1 => FuzzOracleServerMode::PrefixSubrange {
            max_part_len: u.int_in_range(1u64..=16).unwrap_or(4),
        },
        2 => FuzzOracleServerMode::FullReplacementOnPart {
            trigger_get_idx: u.int_in_range(0..=3).unwrap_or(1),
            status_203: u.arbitrary().unwrap_or(false),
        },
        3 => FuzzOracleServerMode::HeadFallbackGet {
            head_status: STATUS_POOL[u.int_in_range(0..=(STATUS_POOL.len() - 1)).unwrap_or(0)],
        },
        4 => FuzzOracleServerMode::ProbeGet416 {
            unsatisfied_total: u.arbitrary::<bool>().unwrap_or(true).then(|| {
                if u.arbitrary().unwrap_or(true) {
                    0
                } else {
                    u.int_in_range(1u64..=512).unwrap_or(64)
                }
            }),
        },
        5 => FuzzOracleServerMode::TransientRetryThenSucceed {
            fail_get_idx: u.int_in_range(0..=3).unwrap_or(0),
            mid_body_fail: u.arbitrary().unwrap_or(true),
        },
        _ => FuzzOracleServerMode::EncodedOmittedOn206 {
            use_gzip: u.arbitrary().unwrap_or(true),
        },
    };

    let oracle = FuzzOracleScenario {
        payload,
        replacement_payload,
        probe: pick_probe(u),
        sizing: pick_sizing(u, false),
        concurrency: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(1..=4).unwrap_or(2)),
        validator_policy: pick_validator(u),
        server_validator,
        server_mode,
        no_decompression: u.arbitrary().unwrap_or(false),
        max_bytes: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0u64..=320).unwrap_or(128)),
        max_retries: u.int_in_range(0..=2).unwrap_or(1),
        frame_split: u.int_in_range(1..=3).unwrap_or(2),
        yield_pending_once: u.arbitrary().unwrap_or(false),
        cancel_after_polls: u.int_in_range(0..=3).unwrap_or(1),
    };
    run_oracle_download_scenario(oracle);
}

fn run_track_2_adversarial(u: &mut Unstructured<'_>) {
    let adv_max_bytes = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0u64..=256).unwrap_or(64));
    let head_response = build_scripted_response(u, adv_max_bytes.is_some());
    let get_count = u.int_in_range(1..=6).unwrap_or(2);
    let mut get_responses = Vec::with_capacity(get_count);
    for _ in 0..get_count {
        get_responses.push(build_scripted_response(u, adv_max_bytes.is_some()));
    }
    let adversarial = FuzzAdversarialScenario {
        probe: pick_probe(u),
        sizing: pick_sizing(u, true),
        concurrency: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=4).unwrap_or(2)),
        validator_policy: pick_validator(u),
        no_decompression: u.arbitrary().unwrap_or(false),
        max_bytes: adv_max_bytes,
        max_retries: u.int_in_range(0..=2).unwrap_or(1),
        fail_sink_on_prepare: u.int_in_range(0..=7).unwrap_or(1) == 0,
        fail_sink_on_write_idx: u
            .int_in_range(0..=5)
            .unwrap_or(1)
            .eq(&0)
            .then(|| u.int_in_range(0..=3).unwrap_or(0)),
        head_response,
        get_responses,
    };
    run_adversarial_download_scenario(adversarial);
}

fn run_track_driver(u: &mut Unstructured<'_>, mode: FuzzDriverMode) {
    let payload_len = u.int_in_range(0..=192).unwrap_or(24);
    let payload = u.bytes(payload_len).unwrap_or_default().to_vec();
    let repl_len = u.int_in_range(0..=96).unwrap_or(16);
    let replacement_payload = u.bytes(repl_len).unwrap_or_default().to_vec();
    let server_mode = match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzDriverServerMode::CleanRanged,
        1 => FuzzDriverServerMode::FallbackNoRanges,
        2 => FuzzDriverServerMode::PrefixSubrange {
            max_part_len: u.int_in_range(1u64..=12).unwrap_or(4),
        },
        3 => FuzzDriverServerMode::FullReplacement {
            trigger_get_idx: u.int_in_range(0..=3).unwrap_or(1),
            status_203: u.arbitrary().unwrap_or(false),
        },
        4 => FuzzDriverServerMode::ProbeGet416Empty,
        5 => FuzzDriverServerMode::TransientTruncatedBody {
            fail_get_idx: u.int_in_range(0..=2).unwrap_or(0),
        },
        _ => FuzzDriverServerMode::ValidatorMismatchOnPart {
            trigger_get_idx: u.int_in_range(0..=2).unwrap_or(1),
        },
    };
    let scenario = FuzzDriverScenario {
        payload,
        replacement_payload,
        probe: pick_probe(u),
        sizing: pick_sizing(u, false),
        concurrency: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(1..=4).unwrap_or(2)),
        validator_policy: pick_validator(u),
        server_validator: pick_server_validator(u),
        server_mode,
        no_decompression: u.arbitrary().unwrap_or(false),
        engine_no_decompression: u.arbitrary().unwrap_or(false),
        use_default_engine_retry: u.arbitrary().unwrap_or(false),
        use_custom_provider: u.arbitrary().unwrap_or(true),
        fail_checkout: u.int_in_range(0..=7).unwrap_or(1) == 0,
        max_bytes: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0u64..=256).unwrap_or(128)),
        max_retries: u.int_in_range(0..=2).unwrap_or(1),
        read_chunk_cap: u.int_in_range(1..=64).unwrap_or(16),
        yield_pending_once: u.arbitrary().unwrap_or(false),
        entry_mask: u.arbitrary::<u8>().unwrap_or(0),
        cancel_after_polls: if u.int_in_range(0..=5).unwrap_or(1) == 0 {
            u.int_in_range(1..=3).unwrap_or(1)
        } else {
            0
        },
    };
    run_driver_download_scenario(mode, scenario);
}

fn run_track_machine(u: &mut Unstructured<'_>) {
    let delivery = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzDeliveryMode::SingleBuffer,
        1 => FuzzDeliveryMode::Chunks,
        _ => FuzzDeliveryMode::Sink,
    };
    let probe = pick_probe(u);
    let sizing = pick_sizing(u, true);
    let concurrency = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0..=4).unwrap_or(2));
    let validator_policy = pick_validator(u);
    let no_decompression = u.arbitrary().unwrap_or(false);
    let max_bytes = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0u64..=256).unwrap_or(64));
    let max_retries = u.int_in_range(0..=2).unwrap_or(1);
    let budget_tokens = u
        .arbitrary::<bool>()
        .unwrap_or(true)
        .then(|| u.int_in_range(0u32..=4).unwrap_or(2));
    let gzip_supported = u.arbitrary().unwrap_or(true);
    let client_max_decoded_size = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| u.int_in_range(0u64..=256).unwrap_or(128));
    let order_seed = u.arbitrary::<u64>().unwrap_or(1);
    let early_timer_wake = u.arbitrary().unwrap_or(true);
    let cancel_at_step = u
        .int_in_range(0..=5)
        .unwrap_or(1)
        .eq(&0)
        .then(|| u.int_in_range(0..=16).unwrap_or(4));
    let inject_prepare_error = u.int_in_range(0..=7).unwrap_or(1) == 0;
    let inject_sink_error_frame_idx = u
        .int_in_range(0..=5)
        .unwrap_or(1)
        .eq(&0)
        .then(|| u.int_in_range(0..=3).unwrap_or(0));
    let inject_decompress_error = u.int_in_range(0..=5).unwrap_or(1) == 0;
    let payload_len = u.int_in_range(0..=64).unwrap_or(16);
    let chunk_invariance_payload = u.bytes(payload_len).unwrap_or_default().to_vec();
    let split_len = u.int_in_range(0..=16).unwrap_or(4);
    let chunk_invariance_splits = u.bytes(split_len).unwrap_or_default().to_vec();
    let head_response = build_scripted_response(u, max_bytes.is_some());
    let get_count = u.int_in_range(1..=6).unwrap_or(2);
    let mut get_responses = Vec::with_capacity(get_count);
    for _ in 0..get_count {
        get_responses.push(build_scripted_response(u, max_bytes.is_some()));
    }

    let scenario = FuzzMachineScenario {
        delivery,
        probe,
        sizing,
        concurrency,
        validator_policy,
        no_decompression,
        max_bytes,
        max_retries,
        budget_tokens,
        gzip_supported,
        client_max_decoded_size,
        head_response,
        get_responses,
        order_seed,
        early_timer_wake,
        cancel_at_step,
        inject_prepare_error,
        inject_sink_error_frame_idx,
        inject_decompress_error,
        chunk_invariance_payload,
        chunk_invariance_splits,
    };
    run_machine_state_fuzz(scenario);
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 4096 {
        return;
    }

    let track = data[0] % 6;
    let mut u = Unstructured::new(&data[1..]);

    match track {
        0 => run_track_0_validator_and_planning(&mut u),
        1 => run_track_1_oracle(&mut u),
        2 => run_track_2_adversarial(&mut u),
        3 => run_track_driver(&mut u, FuzzDriverMode::Send),
        4 => run_track_driver(&mut u, FuzzDriverMode::Local),
        _ => run_track_machine(&mut u),
    }
});
