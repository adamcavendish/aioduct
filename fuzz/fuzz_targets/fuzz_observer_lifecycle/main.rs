#![no_main]

mod connection_and_host;
mod continuation;
mod types_and_recorders;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use connection_and_host::{
    FuzzValueHelperInput, check_observer_value_helpers, run_connection_owner_sequence,
    run_host_observation_sequence,
};
use continuation::run_continuation_sequence;
use types_and_recorders::{FuzzConnectionOp, FuzzContinuationOp, FuzzHostOp};

const MAX_INPUT_LEN: usize = 8192;

fn gen_interest_bits(u: &mut Unstructured<'_>) -> u32 {
    let mut bits = match u.int_in_range(0..=5).unwrap_or(0) {
        0 => 0,
        1 => (1 << 15) - 1,
        2 => (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4),
        3 => (1 << 7) | (1 << 11) | (1 << 12),
        4 => (1 << 13) | (1 << 14),
        _ => u.arbitrary::<u32>().unwrap_or(0) & ((1 << 15) - 1),
    };
    if u.arbitrary().unwrap_or(false) {
        bits |= 1 << 31;
    }
    bits
}

fn gen_short_string(u: &mut Unstructured<'_>, max_len: usize) -> String {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    let bytes = u.bytes(len).unwrap_or(&[]);
    String::from_utf8_lossy(bytes).into_owned()
}

fn gen_continuation_op(u: &mut Unstructured<'_>) -> FuzzContinuationOp {
    match u.int_in_range(0..=21).unwrap_or(0) {
        0 => FuzzContinuationOp::StartAttempt,
        1 => FuzzContinuationOp::RateLimit {
            admit: u.arbitrary().unwrap_or(false),
        },
        2 => FuzzContinuationOp::Backoff {
            delay_ms: u.arbitrary().unwrap_or(0),
            complete: u.arbitrary().unwrap_or(false),
        },
        3 => FuzzContinuationOp::Cleanup {
            outcome: u.arbitrary().unwrap_or(0),
            bytes: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzContinuationOp::ResponseDisposition {
            disposition: u.arbitrary().unwrap_or(0),
            status: u.int_in_range(100..=599).unwrap_or(200),
            version: u.arbitrary().unwrap_or(0),
            source: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzContinuationOp::AttemptFailed {
            error_kind: u.arbitrary().unwrap_or(0),
            attempt_override: match u.int_in_range(0..=3).unwrap_or(0) {
                0 => Some(0),
                1 => Some(u.int_in_range(1..=8).unwrap_or(1)),
                2 => Some(u64::MAX),
                _ => None,
            },
        },
        6 => FuzzContinuationOp::TransportRetry {
            error_kind: u.arbitrary().unwrap_or(0),
            reason_kind: u.arbitrary().unwrap_or(0),
            status: u.int_in_range(100..=599).unwrap_or(503),
        },
        7 => FuzzContinuationOp::RetryScheduled {
            reason_kind: u.arbitrary().unwrap_or(0),
            status: u.int_in_range(100..=599).unwrap_or(503),
            error_kind: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzContinuationOp::AcqPhaseScope {
            phase: u.arbitrary().unwrap_or(0),
            outcome: u.arbitrary().unwrap_or(0),
            double_finish: u.arbitrary().unwrap_or(false),
        },
        9 => {
            let n = u.int_in_range(0..=5).unwrap_or(2);
            let mut phases = Vec::with_capacity(n);
            for _ in 0..n {
                phases.push((u.arbitrary().unwrap_or(0), u.arbitrary().unwrap_or(0)));
            }
            FuzzContinuationOp::AcqPhasesRun {
                phases,
                drop_active: u.arbitrary().unwrap_or(false),
            }
        }
        10 => FuzzContinuationOp::AcqLateScopeComplete {
            phase: u.arbitrary().unwrap_or(0),
            complete: u.arbitrary().unwrap_or(false),
        },
        11 => FuzzContinuationOp::AcqSkip {
            phase: u.arbitrary().unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        12 => FuzzContinuationOp::AcqPoolLookup {
            result: u.arbitrary().unwrap_or(0),
        },
        13 => {
            let endpoint = if u.arbitrary().unwrap_or(false) {
                Some((
                    u.arbitrary().unwrap_or(false),
                    u.arbitrary()
                        .unwrap_or([127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    u.arbitrary().unwrap_or(443),
                    u.arbitrary().unwrap_or(1),
                ))
            } else {
                None
            };
            FuzzContinuationOp::AcqAcquired {
                stream: u.arbitrary().unwrap_or(false),
                reused: u.arbitrary().unwrap_or(false),
                version: u.arbitrary().unwrap_or(0),
                endpoint,
            }
        }
        14 => FuzzContinuationOp::LinkDial {
            conn_interest_bits: gen_interest_bits(u),
        },
        15 => FuzzContinuationOp::RequestBodyEnded {
            bytes: u.arbitrary().unwrap_or(0),
        },
        16 => FuzzContinuationOp::RequestBodyFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        17 => FuzzContinuationOp::ObserveHeaders {
            status: u.int_in_range(100..=599).unwrap_or(200),
            version: u.arbitrary().unwrap_or(0),
            has_version: u.arbitrary().unwrap_or(true),
            source: u.arbitrary().unwrap_or(0),
        },
        18 => {
            let count = u.int_in_range(0..=5).unwrap_or(1);
            let mut chunk_sizes = Vec::with_capacity(count);
            for _ in 0..count {
                chunk_sizes.push(u.int_in_range(0..=64).unwrap_or(8));
            }
            FuzzContinuationOp::AttachResponseBody {
                awaiting_handoff: u.arbitrary().unwrap_or(false),
                chunk_sizes,
                error_at_end: u.arbitrary().unwrap_or(false),
                poll_count: u.int_in_range(0..=10).unwrap_or(4),
                call_handoff: u.arbitrary().unwrap_or(false),
            }
        }
        19 => FuzzContinuationOp::FinishEnded,
        20 => FuzzContinuationOp::FinishFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzContinuationOp::DropHandle,
    }
}

fn gen_connection_op(u: &mut Unstructured<'_>) -> FuzzConnectionOp {
    match u.int_in_range(0..=14).unwrap_or(0) {
        0 => FuzzConnectionOp::NewEstablishmentScope,
        1 => FuzzConnectionOp::ScopeFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzConnectionOp::ScopeResult {
            is_err: u.arbitrary().unwrap_or(true),
            error_kind: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzConnectionOp::DropEstablishmentScope,
        4 => FuzzConnectionOp::OwnerEstablishmentFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzConnectionOp::EmitEstablished {
            version_kind: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzConnectionOp::EmitPhaseStarted {
            phase: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzConnectionOp::EmitPhaseCompleted {
            phase: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzConnectionOp::ConnectAttemptScopeRun {
            seq: u.arbitrary().unwrap_or(0),
            quic: u.arbitrary().unwrap_or(false),
            ipv6: u.arbitrary().unwrap_or(false),
            octets: u
                .arbitrary()
                .unwrap_or([127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            port: u.arbitrary().unwrap_or(443),
            generation: if u.arbitrary().unwrap_or(false) {
                Some(u.arbitrary().unwrap_or(1))
            } else {
                None
            },
            outcome: u.arbitrary().unwrap_or(0),
            select: u.arbitrary().unwrap_or(false),
        },
        9 => FuzzConnectionOp::ReserveEligibility {
            reusable: u.arbitrary().unwrap_or(false),
        },
        10 => FuzzConnectionOp::DispatchEligibility {
            index: u.arbitrary().unwrap_or(0),
        },
        11 => FuzzConnectionOp::DropEligibility {
            index: u.arbitrary().unwrap_or(0),
        },
        12 => FuzzConnectionOp::Closed {
            with_error: u.arbitrary().unwrap_or(false),
            error_kind: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzConnectionOp::Detached,
        _ => FuzzConnectionOp::TransportLifecycle {
            established: u.arbitrary().unwrap_or(true),
            driver_error: if u.arbitrary().unwrap_or(false) {
                Some(u.arbitrary().unwrap_or(0))
            } else {
                None
            },
            drop_io_first: u.arbitrary().unwrap_or(false),
            extra_driver_ended: u.arbitrary().unwrap_or(false),
        },
    }
}

fn gen_host_op(u: &mut Unstructured<'_>) -> FuzzHostOp {
    match u.int_in_range(0..=14).unwrap_or(0) {
        0 => FuzzHostOp::AttemptStarted,
        1 => FuzzHostOp::ObserveHeaders {
            status: u.int_in_range(100..=599).unwrap_or(200),
        },
        2 => FuzzHostOp::ExecutionFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzHostOp::BodyEnded,
        4 => FuzzHostOp::BodyFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzHostOp::BodyAbandoned,
        6 => FuzzHostOp::SseStarted,
        7 => FuzzHostOp::SseError {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzHostOp::SseFailed {
            error_kind: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzHostOp::SseEventDelivered {
            is_message: u.arbitrary().unwrap_or(true),
            event_name: gen_short_string(u, 16),
            data: gen_short_string(u, 32),
        },
        10 => FuzzHostOp::SseBuffered {
            bytes: match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => u.int_in_range(1..=4096).unwrap_or(128),
                2 => usize::MAX / 2,
                _ => usize::MAX,
            },
        },
        11 => FuzzHostOp::SseEnded,
        12 => FuzzHostOp::SseAbandoned,
        13 => FuzzHostOp::CloneHandle,
        _ => FuzzHostOp::DropClone {
            index: u.arbitrary().unwrap_or(0),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }
    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=3).unwrap_or(0);
    match mode {
        0 => {
            // Track A: observer/continuation.rs lifecycle and invariants.
            let raw_interest = gen_interest_bits(&mut u);
            let method_kind = u.arbitrary().unwrap_or(0);
            let uri_raw = gen_short_string(&mut u, 64);
            let context = if u.arbitrary().unwrap_or(false) {
                Some(u.arbitrary().unwrap_or(0))
            } else {
                None
            };
            let local_mode = u.arbitrary().unwrap_or(false);
            let op_count = u.int_in_range(0..=32).unwrap_or(8);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_continuation_op(&mut u));
            }
            run_continuation_sequence(
                raw_interest,
                method_kind,
                &uri_raw,
                context,
                local_mode,
                &ops,
            );
        }
        1 => {
            // Track B: observer/connection_owner.rs and observer/transport.rs.
            let raw_interest = gen_interest_bits(&mut u);
            let op_count = u.int_in_range(0..=32).unwrap_or(8);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_connection_op(&mut u));
            }
            run_connection_owner_sequence(raw_interest, &ops);
        }
        2 => {
            // Track C: observer/host.rs HostRequestObservation lifecycle.
            let raw_interest = gen_interest_bits(&mut u);
            let method_kind = u.arbitrary().unwrap_or(0);
            let uri_raw = gen_short_string(&mut u, 64);
            let context = if u.arbitrary().unwrap_or(false) {
                Some(u.arbitrary().unwrap_or(0))
            } else {
                None
            };
            let op_count = u.int_in_range(0..=32).unwrap_or(8);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_host_op(&mut u));
            }
            run_host_observation_sequence(raw_interest, method_kind, &uri_raw, context, &ops);
        }
        _ => {
            // Track C: observer value/formatting/canonicalization helpers.
            let raw_uri = gen_short_string(&mut u, 128);
            let raw_authority = gen_short_string(&mut u, 96);
            let ipv6 = u.arbitrary().unwrap_or(false);
            let octets = u
                .arbitrary()
                .unwrap_or([127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            let port = u.arbitrary().unwrap_or(443);
            let raw_interest_a = gen_interest_bits(&mut u);
            let raw_interest_b = gen_interest_bits(&mut u);
            let method_kind = u.arbitrary().unwrap_or(0);
            let status_code = u.arbitrary().unwrap_or(200);
            let generation = u.arbitrary().unwrap_or(1);
            check_observer_value_helpers(&FuzzValueHelperInput {
                raw_uri,
                raw_authority,
                ipv6,
                octets,
                port,
                raw_interest_a,
                raw_interest_b,
                method_kind,
                status_code,
                generation,
            });
        }
    }
});
