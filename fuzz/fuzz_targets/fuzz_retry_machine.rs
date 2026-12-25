#![no_main]

use aioduct::__fuzz::retry_machine::{
    FuzzBodyKind, FuzzClassifierMode, FuzzErrorKind, FuzzRetryStep, FuzzStepOutcome,
    run_retry_machine_sequence,
};
use arbitrary::Unstructured;
use http::{Method, StatusCode};
use libfuzzer_sys::fuzz_target;

const METHODS: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::PUT,
    Method::DELETE,
    Method::OPTIONS,
    Method::TRACE,
    Method::POST,
    Method::PATCH,
];

const STATUSES: &[u16] = &[
    200, 204, 304, 400, 404, 408, 421, 425, 429, 500, 502, 503, 504,
];

const MULTIPLIERS: &[f64] = &[0.0, 0.5, 1.0, 1.5, 2.0, 4.0, f64::NAN, f64::INFINITY];

const RETRY_AFTER_SAMPLES: &[&str] = &[
    "0",
    "1",
    "3",
    "60",
    "18446744073709551615",
    "99999999999999999999",
    "invalid",
    "",
    "Wed, 21 Oct 2015 07:28:00 GMT",
    "Tue, 14 Nov 2023 22:13:21 GMT",
    "Tue, 14 Nov 2023 22:13:25 GMT",
    "Fri, 31 Dec 2099 23:59:59 GMT",
];

fn pick_body_kind(u: &mut Unstructured<'_>) -> FuzzBodyKind {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzBodyKind::Empty,
        1 => FuzzBodyKind::Buffered,
        _ => FuzzBodyKind::StreamingOneShot,
    }
}

fn pick_classifier(u: &mut Unstructured<'_>) -> FuzzClassifierMode {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzClassifierMode::UseDefault,
        1 => FuzzClassifierMode::AlwaysRetry,
        _ => FuzzClassifierMode::NeverRetry,
    }
}

fn pick_error_kind(u: &mut Unstructured<'_>) -> FuzzErrorKind {
    match u.int_in_range(0..=8).unwrap_or(0) {
        0 => FuzzErrorKind::Timeout,
        1 => FuzzErrorKind::ConnectTimeout,
        2 => FuzzErrorKind::ReadTimeout,
        3 => FuzzErrorKind::WriteTimeout,
        4 => FuzzErrorKind::IoConnectionReset,
        5 => FuzzErrorKind::Tls,
        6 => FuzzErrorKind::InvalidUrl,
        7 => FuzzErrorKind::InvalidHeader,
        _ => FuzzErrorKind::Unsupported,
    }
}

fn pick_timeout(u: &mut Unstructured<'_>) -> Option<u64> {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => None,
        1 => Some(0),
        2 => Some(15),
        3 => Some(250),
        _ => Some(u.int_in_range(0..=10_000).unwrap_or(1000)),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);

    let method_idx = u.int_in_range(0..=(METHODS.len() - 1)).unwrap_or(0);
    let method = METHODS[method_idx].clone();
    let body_kind = pick_body_kind(&mut u);
    let max_retries = u.int_in_range(0..=6).unwrap_or(2);
    let initial_backoff_ms = u.int_in_range(0..=5_000).unwrap_or(10);
    let max_backoff_ms = u.int_in_range(0..=20_000).unwrap_or(1_000);
    let mult_idx = u.int_in_range(0..=(MULTIPLIERS.len() - 1)).unwrap_or(4);
    let backoff_multiplier = MULTIPLIERS[mult_idx];
    let retry_on_status = u.arbitrary().unwrap_or(true);
    let use_budget = u.arbitrary().unwrap_or(false);
    let budget_max_tokens = u.int_in_range(0..=6).unwrap_or(2);
    let budget_deposit = u.int_in_range(0..=3).unwrap_or(1);
    let classifier_mode = pick_classifier(&mut u);
    let connect_timeout_ms = pick_timeout(&mut u);
    let timeout_ms = pick_timeout(&mut u);
    let first_attempt = u.int_in_range(0..=3).unwrap_or(0);
    let track_part_attempt = u.arbitrary().unwrap_or(false);

    let step_count = u.int_in_range(1..=12).unwrap_or(1);
    let mut steps = Vec::with_capacity(step_count);
    for idx in 0..step_count {
        let advance_ms = u.int_in_range(0..=2_000).unwrap_or(0);
        let pre_decision_advance_ms = u.int_in_range(0..=1_000).unwrap_or(0);
        let cleanup_advance_ms = u.int_in_range(0..=2_000).unwrap_or(0);
        let stamp_received_at = u.arbitrary().unwrap_or(true);
        // Bias toward recording a finalized snapshot on the first step so retry
        // transitions are explored thoroughly alongside missing-snapshot cases.
        let record_snapshot = if idx == 0 {
            u.int_in_range(0..=3).unwrap_or(0) != 0
        } else {
            u.arbitrary().unwrap_or(false)
        };
        let outcome = if u.arbitrary().unwrap_or(true) {
            let status_code = if u.int_in_range(0..=4).unwrap_or(0) == 0 {
                let raw = u.int_in_range(100..=599).unwrap_or(503);
                StatusCode::from_u16(raw).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
            } else {
                let s_idx = u.int_in_range(0..=(STATUSES.len() - 1)).unwrap_or(0);
                StatusCode::from_u16(STATUSES[s_idx]).unwrap_or(StatusCode::OK)
            };
            let retry_after = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => None,
                1 => {
                    let r_idx = u
                        .int_in_range(0..=(RETRY_AFTER_SAMPLES.len() - 1))
                        .unwrap_or(0);
                    Some(RETRY_AFTER_SAMPLES[r_idx].to_owned())
                }
                2 => {
                    let raw: String = u.arbitrary().unwrap_or_default();
                    Some(raw.chars().take(48).collect())
                }
                _ => None,
            };
            let coalesced_421 =
                status_code == StatusCode::MISDIRECTED_REQUEST && u.arbitrary().unwrap_or(true);
            FuzzStepOutcome::Response {
                status: status_code,
                retry_after,
                coalesced_421,
            }
        } else {
            FuzzStepOutcome::Error(pick_error_kind(&mut u))
        };

        steps.push(FuzzRetryStep {
            advance_ms,
            pre_decision_advance_ms,
            cleanup_advance_ms,
            stamp_received_at,
            record_snapshot,
            outcome,
        });
    }

    run_retry_machine_sequence(
        method,
        body_kind,
        max_retries,
        initial_backoff_ms,
        max_backoff_ms,
        backoff_multiplier,
        retry_on_status,
        use_budget,
        budget_max_tokens,
        budget_deposit,
        classifier_mode,
        connect_timeout_ms,
        timeout_ms,
        first_attempt,
        track_part_attempt,
        &steps,
    );
});
