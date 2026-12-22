#![no_main]

use aioduct::__fuzz::client_connection_lifecycle::{
    FuzzDeadlineOp, FuzzDurationSpec, FuzzH1ConnMode, FuzzH1Frame, FuzzH1PollOp,
    FuzzLifecycleErrorKind, FuzzLifecycleOp, FuzzReplayReason, run_connection_deadline_sequence,
    run_h1_body_lifecycle_sequence, run_h1_wire_lifecycle_scenario, run_lifecycle_helpers_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const EDGE_DURATIONS_NS: &[u64] = &[
    0,
    1,
    10,
    1_000,
    1_000_000,
    10_000_000,
    50_000_000,
    1_000_000_000,
    5_000_000_000,
];

fn pick_duration_spec(u: &mut Unstructured<'_>) -> FuzzDurationSpec {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzDurationSpec::None,
        1 => FuzzDurationSpec::Zero,
        2 => FuzzDurationSpec::Max,
        3 | 4 => {
            let idx = u
                .int_in_range(0..=(EDGE_DURATIONS_NS.len() - 1))
                .unwrap_or(0);
            FuzzDurationSpec::Nanos(EDGE_DURATIONS_NS[idx])
        }
        _ => FuzzDurationSpec::Nanos(u.int_in_range(0..=10_000_000_000).unwrap_or(1_000)),
    }
}

fn next_delta_ns(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => u.int_in_range(1..=1_000_000).unwrap_or(1_000),
        3 => u.int_in_range(1..=2_000_000_000).unwrap_or(50_000_000),
        _ => {
            let idx = u
                .int_in_range(0..=(EDGE_DURATIONS_NS.len() - 1))
                .unwrap_or(4);
            EDGE_DURATIONS_NS[idx]
        }
    }
}

fn pick_error_kind(u: &mut Unstructured<'_>) -> FuzzLifecycleErrorKind {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzLifecycleErrorKind::ConnectionReset,
        1 => FuzzLifecycleErrorKind::BrokenPipe,
        2 => FuzzLifecycleErrorKind::ConnectionAborted,
        3 => FuzzLifecycleErrorKind::IoTimedOut,
        4 => FuzzLifecycleErrorKind::Timeout,
        5 => FuzzLifecycleErrorKind::H2Goaway,
        6 => FuzzLifecycleErrorKind::H2Refused,
        _ => FuzzLifecycleErrorKind::Status404,
    }
}

fn pick_replay_reason(u: &mut Unstructured<'_>) -> FuzzReplayReason {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzReplayReason::AmbiguousTransportFailure,
        1 => FuzzReplayReason::ProvenUnprocessed,
        _ => FuzzReplayReason::VersionFallback,
    }
}

fn gen_trailers(u: &mut Unstructured<'_>) -> Vec<(String, String)> {
    let count = u.int_in_range(1..=3).unwrap_or(1);
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        let key = match u.int_in_range(0..=2).unwrap_or(0) {
            0 => "x-checksum",
            1 => "x-trailer-seq",
            _ => "x-digest",
        };
        let val = format!("v{}", u.arbitrary::<u16>().unwrap_or(0));
        pairs.push((key.to_owned(), val));
    }
    pairs
}

fn gen_h1_frames(u: &mut Unstructured<'_>) -> Vec<FuzzH1Frame> {
    let count = u.int_in_range(0..=10).unwrap_or(3);
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = match u.int_in_range(0..=6).unwrap_or(0) {
            0 => FuzzH1Frame::Data(Vec::new()),
            1..=3 => {
                let len = u.int_in_range(1..=64).unwrap_or(8);
                let byte = u.arbitrary::<u8>().unwrap_or(b'a');
                FuzzH1Frame::Data(vec![byte; len])
            }
            4 => FuzzH1Frame::Trailers(gen_trailers(u)),
            5 => FuzzH1Frame::PendingOnce,
            _ => FuzzH1Frame::Error,
        };
        frames.push(frame);
    }
    frames
}

fn gen_h1_ops(u: &mut Unstructured<'_>) -> Vec<FuzzH1PollOp> {
    let count = u.int_in_range(1..=32).unwrap_or(8);
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        let op = match u.int_in_range(0..=6).unwrap_or(0) {
            0 | 1 => FuzzH1PollOp::PollBody,
            2 => FuzzH1PollOp::ReleaseUpload,
            3 => FuzzH1PollOp::StepDriver,
            4 => FuzzH1PollOp::DrainWorkers,
            5 => {
                if u.arbitrary().unwrap_or(false) {
                    FuzzH1PollOp::CloseTransport
                } else {
                    FuzzH1PollOp::CloseTaskGroup
                }
            }
            _ => FuzzH1PollOp::DropBody,
        };
        ops.push(op);
    }
    ops
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }

    let mode = data[0] % 4;
    let mut u = Unstructured::new(&data[1..]);

    match mode {
        0 => {
            // Track A: connection_deadline.rs state machine & overflow/expiry invariants.
            let connect = pick_duration_spec(&mut u);
            let total = pick_duration_spec(&mut u);
            let initial_fb = pick_duration_spec(&mut u);
            let op_count = u.int_in_range(1..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=8).unwrap_or(0) {
                    0 => FuzzDeadlineOp::AdvanceNanos(next_delta_ns(&mut u)),
                    1 | 2 => FuzzDeadlineOp::CheckInvariants,
                    3 => FuzzDeadlineOp::PollBeforeDispatch {
                        target: u.arbitrary().unwrap_or(0),
                        pool_wait_ns: if u.arbitrary().unwrap_or(false) {
                            Some(match u.int_in_range(0..=3).unwrap_or(0) {
                                0 => 0,
                                1 => u64::MAX,
                                _ => next_delta_ns(&mut u),
                            })
                        } else {
                            None
                        },
                    },
                    4 => FuzzDeadlineOp::RunConnection {
                        inner_delay_ns: if u.arbitrary().unwrap_or(false) {
                            Some(next_delta_ns(&mut u))
                        } else {
                            None
                        },
                        inner_outcome: u.arbitrary().unwrap_or(0),
                    },
                    5 => FuzzDeadlineOp::RunProxyStep {
                        inner_delay_ns: if u.arbitrary().unwrap_or(false) {
                            Some(next_delta_ns(&mut u))
                        } else {
                            None
                        },
                        inner_outcome: u.arbitrary().unwrap_or(0),
                    },
                    6 => FuzzDeadlineOp::StartFirstByte {
                        local_mode: u.arbitrary().unwrap_or(false),
                        duration: pick_duration_spec(&mut u),
                    },
                    7 => FuzzDeadlineOp::ClearFirstByte,
                    _ => {
                        if u.arbitrary().unwrap_or(false) {
                            FuzzDeadlineOp::EndPoolWait
                        } else {
                            FuzzDeadlineOp::RestartConnection
                        }
                    }
                };
                ops.push(op);
            }
            run_connection_deadline_sequence(connect, total, initial_fb, &ops);
        }
        1 => {
            // Track B: H1Body / H1Terminal / SendH1Returns / LocalH1Returns scripted frames.
            let local_mode = u.arbitrary().unwrap_or(false);
            let conn_mode = match u.int_in_range(0..=5).unwrap_or(0) {
                0 => FuzzH1ConnMode::Ready,
                1 => FuzzH1ConnMode::GatedUpload,
                2 => FuzzH1ConnMode::RequestClose,
                3 => FuzzH1ConnMode::ResponseClose,
                4 => FuzzH1ConnMode::NoConnectionReuse,
                _ => FuzzH1ConnMode::UpgradeHandoff,
            };
            let wait_for_ready_on_eof = u.arbitrary().unwrap_or(false);
            let report_end_after_last = u.arbitrary().unwrap_or(false);
            let frames = gen_h1_frames(&mut u);
            let total_bytes: u64 = frames
                .iter()
                .filter_map(|f| match f {
                    FuzzH1Frame::Data(d) => Some(d.len() as u64),
                    _ => None,
                })
                .sum();
            let hint_lower = if u.arbitrary().unwrap_or(false) {
                total_bytes
            } else {
                u.int_in_range(0..=total_bytes.saturating_add(64))
                    .unwrap_or(0)
            };
            let hint_upper = if u.arbitrary().unwrap_or(false) {
                Some(
                    u.int_in_range(hint_lower..=hint_lower.saturating_add(128))
                        .unwrap_or(hint_lower),
                )
            } else {
                None
            };
            let ops = gen_h1_ops(&mut u);
            run_h1_body_lifecycle_sequence(
                local_mode,
                conn_mode,
                wait_for_ready_on_eof,
                report_end_after_last,
                hint_lower,
                hint_upper,
                &frames,
                &ops,
            );
        }
        2 => {
            // Track B: H1Body wrapping real Hyper HTTP/1.1 wire responses.
            let response_kind = u.arbitrary().unwrap_or(0);
            let wait_for_ready_on_eof = u.arbitrary().unwrap_or(false);
            let drop_after_first_frame = u.arbitrary().unwrap_or(false);
            let release_upload_before_eof = u.arbitrary().unwrap_or(false);
            let payload = u.take_rest();
            run_h1_wire_lifecycle_scenario(
                response_kind,
                wait_for_ready_on_eof,
                drop_after_first_frame,
                release_upload_before_eof,
                payload,
            );
        }
        _ => {
            // Track C: observation, H2Recovery, error classifiers, target prep, and mux sharing.
            let interest_bits = u.arbitrary().unwrap_or(3);
            let op_count = u.int_in_range(1..=24).unwrap_or(8);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=8).unwrap_or(0) {
                    0 => FuzzLifecycleOp::ObservePoolLookup {
                        can_use_pool: u.arbitrary().unwrap_or(true),
                        hit: u.arbitrary().unwrap_or(false),
                    },
                    1 => FuzzLifecycleOp::ObserveAcquired {
                        is_h2: u.arbitrary().unwrap_or(false),
                        reused: u.arbitrary().unwrap_or(false),
                    },
                    2 => FuzzLifecycleOp::ObserveTransportRetry {
                        error: pick_error_kind(&mut u),
                        reason: if u.arbitrary().unwrap_or(true) {
                            Some(pick_replay_reason(&mut u))
                        } else {
                            None
                        },
                    },
                    3 => FuzzLifecycleOp::StartObservedAttemptTwice,
                    4 => FuzzLifecycleOp::ClaimH2Recovery {
                        has_head: u.arbitrary().unwrap_or(true),
                        is_post: u.arbitrary().unwrap_or(false),
                        body_kind: u.arbitrary().unwrap_or(0),
                        reason: pick_replay_reason(&mut u),
                        request_expired: u.arbitrary().unwrap_or(false),
                        error: pick_error_kind(&mut u),
                        exhaust_budget: u.arbitrary().unwrap_or(false),
                    },
                    5 => FuzzLifecycleOp::ClassifyError {
                        is_h2: u.arbitrary().unwrap_or(false),
                        error: pick_error_kind(&mut u),
                    },
                    6 => FuzzLifecycleOp::PrepareTarget {
                        is_h2: u.arbitrary().unwrap_or(false),
                        method_kind: u.arbitrary().unwrap_or(0),
                        explicit_host: u.arbitrary().unwrap_or(false),
                    },
                    7 => FuzzLifecycleOp::ShareMultiplexH2 {
                        reuse: u.arbitrary().unwrap_or(true),
                        no_reuse: u.arbitrary().unwrap_or(false),
                    },
                    _ => FuzzLifecycleOp::RecoverClosedSender {
                        is_h2: u.arbitrary().unwrap_or(false),
                        already_submitted: u.arbitrary().unwrap_or(false),
                        explicit_host: u.arbitrary().unwrap_or(false),
                    },
                };
                ops.push(op);
            }
            run_lifecycle_helpers_sequence(interest_bits, &ops);
        }
    }
});
