#![no_main]

use aioduct::__fuzz::body::{
    FuzzBodyFrame, run_observation_handle_sequence, run_request_body_sequence,
};
use aioduct::__fuzz::response_body_transforms::{
    FuzzCodec, FuzzTransformFrame, run_limited_body_sequence, run_response_decompress_scenario,
};
use aioduct::__fuzz::sse_stream::{
    FuzzSseFrame, run_sse_core_observed_stepwise, run_sse_stream_sequence,
};
use aioduct::__fuzz::timeout::{
    FuzzBodyEvent, FuzzFirstByteOp, FuzzStallBodyOp, FuzzTimeoutFutureOp, FuzzTimeoutKind,
    FuzzUploadOp, run_first_byte_sequence, run_stall_timeout_body_sequence,
    run_timeout_future_sequence, run_upload_progress_sequence,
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

fn pick_duration_ns(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 | 1 => {
            EDGE_DURATIONS_NS[u
                .int_in_range(0..=(EDGE_DURATIONS_NS.len() - 1))
                .unwrap_or(0)]
        }
        _ => u.int_in_range(0..=10_000_000_000).unwrap_or(1_000),
    }
}

fn next_delta_ns(u: &mut Unstructured<'_>) -> u64 {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => u.int_in_range(1..=1_000_000).unwrap_or(1_000),
        3 => u.int_in_range(1..=2_000_000_000).unwrap_or(50_000_000),
        _ => {
            EDGE_DURATIONS_NS[u
                .int_in_range(0..=(EDGE_DURATIONS_NS.len() - 1))
                .unwrap_or(4)]
        }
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

fn gen_timeout_body_events(u: &mut Unstructured<'_>, allow_large: bool) -> Vec<FuzzBodyEvent> {
    let count = u.int_in_range(0..=10).unwrap_or(3);
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        let ev = match u.int_in_range(0..=7).unwrap_or(0) {
            0 => FuzzBodyEvent::Data(Vec::new()),
            1..=3 => {
                let len = u.int_in_range(1..=128).unwrap_or(16);
                let byte = u.arbitrary::<u8>().unwrap_or(b'a');
                FuzzBodyEvent::Data(vec![byte; len])
            }
            4 if allow_large => {
                // Exercise `TrackedUpload`'s 16 KiB frame-slicing path.
                let len = u.int_in_range(16_384..=36_000).unwrap_or(20_000);
                let byte = u.arbitrary::<u8>().unwrap_or(b'z');
                FuzzBodyEvent::Data(vec![byte; len])
            }
            5 => FuzzBodyEvent::Trailers(gen_trailers(u)),
            6 => FuzzBodyEvent::Pending,
            _ => {
                if u.arbitrary().unwrap_or(false) {
                    FuzzBodyEvent::WriteTimeoutErr
                } else {
                    FuzzBodyEvent::StreamErr
                }
            }
        };
        events.push(ev);
    }
    events
}

fn gen_transform_frames(u: &mut Unstructured<'_>) -> Vec<FuzzTransformFrame> {
    let count = u.int_in_range(0..=12).unwrap_or(3);
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = match u.int_in_range(0..=6).unwrap_or(0) {
            0 => FuzzTransformFrame::Data(Vec::new()),
            1..=3 => {
                let len = u.int_in_range(1..=96).unwrap_or(16);
                let mut bytes = vec![0u8; len];
                for b in &mut bytes {
                    *b = u.arbitrary().unwrap_or(0x61);
                }
                FuzzTransformFrame::Data(bytes)
            }
            4 => FuzzTransformFrame::Trailers(gen_trailers(u)),
            5 => FuzzTransformFrame::PendingOnce,
            _ => FuzzTransformFrame::Error,
        };
        frames.push(frame);
    }
    frames
}

fn gen_body_frames(u: &mut Unstructured<'_>) -> Vec<FuzzBodyFrame> {
    let count = u.int_in_range(0..=12).unwrap_or(3);
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = match u.int_in_range(0..=6).unwrap_or(0) {
            0 => FuzzBodyFrame::Data(Vec::new()),
            1..=3 => {
                let len = u.int_in_range(1..=96).unwrap_or(16);
                let mut bytes = vec![0u8; len];
                for b in &mut bytes {
                    *b = u.arbitrary().unwrap_or(0x62);
                }
                FuzzBodyFrame::Data(bytes)
            }
            4 => FuzzBodyFrame::Trailers(gen_trailers(u)),
            5 => FuzzBodyFrame::PendingOnce,
            _ => FuzzBodyFrame::Error,
        };
        frames.push(frame);
    }
    frames
}

fn gen_splits(u: &mut Unstructured<'_>, len: usize) -> Vec<usize> {
    let mut splits = Vec::new();
    let mut remaining = len;
    while remaining > 0 && splits.len() < 128 {
        let step = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => 1,
            1 => u.int_in_range(1..=4).unwrap_or(2),
            2 => u.int_in_range(1..=32).unwrap_or(8),
            _ => remaining,
        };
        let actual = step.min(remaining);
        splits.push(actual);
        remaining -= actual;
    }
    splits
}

fn build_sse_frames(
    raw: &[u8],
    splits: &[usize],
    insert_pending: bool,
    insert_empty: bool,
    add_trailers: bool,
    add_error: bool,
) -> Vec<FuzzSseFrame> {
    let mut frames = Vec::new();
    let mut offset = 0;
    for &step in splits {
        if offset >= raw.len() {
            break;
        }
        let end = (offset + step.max(1)).min(raw.len());
        if insert_empty && frames.len() % 3 == 0 {
            frames.push(FuzzSseFrame::Data(Vec::new()));
        }
        frames.push(FuzzSseFrame::Data(raw[offset..end].to_vec()));
        if insert_pending && frames.len() % 2 == 1 {
            frames.push(FuzzSseFrame::PendingOnce);
        }
        offset = end;
    }
    if offset < raw.len() {
        frames.push(FuzzSseFrame::Data(raw[offset..].to_vec()));
    }
    if add_trailers {
        frames.push(FuzzSseFrame::Trailers);
    }
    if add_error {
        frames.push(FuzzSseFrame::Error);
    }
    frames
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }

    let mode = data[0] % 8;
    let mut u = Unstructured::new(&data[1..]);

    match mode {
        0 => {
            // Track A: Timeout<F, S>, connect_timeout, and race_deadline.
            let kind = match u.int_in_range(0..=3).unwrap_or(1) {
                0 => FuzzTimeoutKind::NoTimeout,
                1 => FuzzTimeoutKind::WithTimeout,
                2 => FuzzTimeoutKind::ConnectTimeout,
                _ => FuzzTimeoutKind::RaceDeadline,
            };
            let duration_ns = pick_duration_ns(&mut u);
            let local_mode = u.arbitrary().unwrap_or(false);
            let op_count = u.int_in_range(1..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=5).unwrap_or(0) {
                    0 | 1 => FuzzTimeoutFutureOp::Poll,
                    2 => FuzzTimeoutFutureOp::AdvanceNanos(next_delta_ns(&mut u)),
                    3 => FuzzTimeoutFutureOp::ResolveOk(u.arbitrary().unwrap_or(42)),
                    4 => FuzzTimeoutFutureOp::ResolveErr(u.arbitrary().unwrap_or(false)),
                    _ => FuzzTimeoutFutureOp::DropEarly,
                };
                ops.push(op);
            }
            run_timeout_future_sequence(kind, duration_ns, local_mode, &ops);
        }
        1 => {
            // Track A: ReadTimeoutBody and WriteTimeoutBody.
            let is_write = u.arbitrary().unwrap_or(false);
            let local_mode = u.arbitrary().unwrap_or(false);
            let duration_ns = pick_duration_ns(&mut u);
            let exact_hint = u.arbitrary().unwrap_or(false);
            let events = gen_timeout_body_events(&mut u, false);
            let op_count = u.int_in_range(1..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=4).unwrap_or(0) {
                    0..=2 => FuzzStallBodyOp::Poll,
                    3 => FuzzStallBodyOp::AdvanceNanos(next_delta_ns(&mut u)),
                    _ => FuzzStallBodyOp::DropEarly,
                };
                ops.push(op);
            }
            run_stall_timeout_body_sequence(
                is_write,
                local_mode,
                duration_ns,
                exact_hint,
                &events,
                &ops,
            );
        }
        2 => {
            // Track A: FirstByte + BodyCompletion (including late observation).
            let local_mode = u.arbitrary().unwrap_or(false);
            let duration_ns = pick_duration_ns(&mut u);
            let initially_empty = u.arbitrary().unwrap_or(false);
            let events = gen_timeout_body_events(&mut u, false);
            let op_count = u.int_in_range(1..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=7).unwrap_or(0) {
                    0 | 1 => FuzzFirstByteOp::PollBody,
                    2 | 3 => FuzzFirstByteOp::PollExpired,
                    4 => FuzzFirstByteOp::AdvanceNanos(next_delta_ns(&mut u)),
                    5 => FuzzFirstByteOp::ReprepareSame,
                    6 => FuzzFirstByteOp::Clear,
                    _ => {
                        if u.arbitrary().unwrap_or(false) {
                            FuzzFirstByteOp::DropBody
                        } else {
                            FuzzFirstByteOp::DropExpired
                        }
                    }
                };
                ops.push(op);
            }
            run_first_byte_sequence(local_mode, duration_ns, initially_empty, &events, &ops);
        }
        3 => {
            // Track A: UploadProgress + TrackedUpload (including >16 KiB frame slicing).
            let local_mode = u.arbitrary().unwrap_or(false);
            let version_idx = u.arbitrary().unwrap_or(0);
            let timeout_opt = if u.int_in_range(0..=4).unwrap_or(1) == 0 {
                None
            } else {
                Some(pick_duration_ns(&mut u))
            };
            let exact_hint = u.arbitrary().unwrap_or(false);
            let events = gen_timeout_body_events(&mut u, true);
            let op_count = u.int_in_range(1..=56).unwrap_or(16);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=8).unwrap_or(0) {
                    0 | 1 => FuzzUploadOp::PollBody,
                    2 | 3 => FuzzUploadOp::PollWatch,
                    4 => FuzzUploadOp::AdvanceNanos(next_delta_ns(&mut u)),
                    5 => FuzzUploadOp::ReprepareSame,
                    6 => FuzzUploadOp::SendOk(u.arbitrary().unwrap_or(200)),
                    7 => FuzzUploadOp::SendErr(u.arbitrary().unwrap_or(false)),
                    _ => {
                        if u.arbitrary().unwrap_or(false) {
                            FuzzUploadOp::DropBody
                        } else {
                            FuzzUploadOp::DropWatch
                        }
                    }
                };
                ops.push(op);
            }
            run_upload_progress_sequence(
                local_mode,
                version_idx,
                timeout_opt,
                exact_hint,
                &events,
                &ops,
            );
        }
        4 => {
            // Track B: LimitedBody exact boundary & size_hint clamping.
            let frames = gen_transform_frames(&mut u);
            let total_bytes: u64 = frames
                .iter()
                .filter_map(|f| match f {
                    FuzzTransformFrame::Data(d) => Some(d.len() as u64),
                    _ => None,
                })
                .sum();
            let limit_bytes = match u.int_in_range(0..=5).unwrap_or(0) {
                0 => 0,
                1 => total_bytes.saturating_sub(1),
                2 => total_bytes,
                3 => total_bytes.saturating_add(1),
                4 => u.int_in_range(0..=1024).unwrap_or(16),
                _ => u64::MAX,
            };
            let hint_lower: u64 = u.int_in_range(0..=2048).unwrap_or(0);
            let hint_upper = if u.arbitrary().unwrap_or(false) {
                Some(
                    u.int_in_range(hint_lower..=hint_lower.saturating_add(2048))
                        .unwrap_or(hint_lower),
                )
            } else {
                None
            };
            run_limited_body_sequence(limit_bytes, hint_lower, hint_upper, &frames);
        }
        5 => {
            // Track B: Response::decompress bypass, encoded & decoded size limits.
            let local_mode = u.arbitrary().unwrap_or(false);
            let statuses = [200u16, 201, 203, 204, 206, 304, 404];
            let status_code = statuses[u.int_in_range(0..=(statuses.len() - 1)).unwrap_or(0)];
            let codec = match u.int_in_range(0..=4).unwrap_or(1) {
                0 => FuzzCodec::None,
                1 => FuzzCodec::Gzip,
                2 => FuzzCodec::Deflate,
                3 => FuzzCodec::Brotli,
                _ => FuzzCodec::Zstd,
            };
            let use_corrupted = u.int_in_range(0..=3).unwrap_or(0) == 0;
            let set_content_length = u.arbitrary().unwrap_or(false);
            let insert_pending = u.arbitrary().unwrap_or(false);
            let limit_choice = u.int_in_range(0..=4).unwrap_or(0);
            let raw_rest = u.take_rest();
            let raw_len = raw_rest.len().min(512);
            let raw_data = &raw_rest[..raw_len];
            let max_download_bytes = match limit_choice {
                0 => None,
                1 => Some(0),
                2 => Some((raw_len as u64).saturating_sub(1)),
                3 => Some(raw_len as u64),
                _ => Some((raw_len as u64).saturating_add(64)),
            };
            let splits = if raw_len == 0 {
                Vec::new()
            } else {
                let mut su = Unstructured::new(raw_data);
                gen_splits(&mut su, raw_len.saturating_add(64))
            };
            run_response_decompress_scenario(
                local_mode,
                status_code,
                codec,
                use_corrupted,
                set_content_length,
                max_download_bytes,
                raw_data,
                &splits,
                insert_pending,
            );
        }
        6 => {
            // Track B: RequestBody, StreamingBody, ObservedRequestBody, ObservationHandle.
            let local_mode = u.arbitrary().unwrap_or(false);
            let widen_send_to_local = u.arbitrary().unwrap_or(false);
            let exact_hint = u.arbitrary().unwrap_or(false);
            let drop_after_frames = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
                Some(u.int_in_range(0..=6).unwrap_or(0))
            } else {
                None
            };
            let frames = gen_body_frames(&mut u);
            run_request_body_sequence(
                local_mode,
                widen_send_to_local,
                exact_hint,
                drop_after_frames,
                &frames,
            );
            let obs_ops = u.take_rest();
            run_observation_handle_sequence(&obs_ops[..obs_ops.len().min(32)]);
        }
        _ => {
            // Track C: SseStream / SseCore unobserved & observed with SseContinuation.
            let local_mode = u.arbitrary().unwrap_or(false);
            let observed_mode = u.arbitrary().unwrap_or(0);
            let max_payload_size = match u.int_in_range(0..=4).unwrap_or(0) {
                0 => 0,
                1 => 1,
                2 => u.int_in_range(2..=32).unwrap_or(16),
                3 => 64,
                _ => 512 * 1024,
            };
            let drop_after_events = if u.int_in_range(0..=4).unwrap_or(0) == 0 {
                Some(u.int_in_range(0..=4).unwrap_or(0))
            } else {
                None
            };
            let insert_pending = u.arbitrary().unwrap_or(false);
            let insert_empty = u.arbitrary().unwrap_or(false);
            let add_trailers = u.arbitrary().unwrap_or(false);
            let add_error = u.int_in_range(0..=4).unwrap_or(0) == 0;
            let split_mode = u.int_in_range(0..=3).unwrap_or(0);
            let raw = u.take_rest();
            let raw = &raw[..raw.len().min(1024)];
            let splits = match split_mode {
                0 => vec![1; raw.len()],
                1 => vec![2; raw.len().div_ceil(2)],
                2 => {
                    let mut su = Unstructured::new(raw);
                    gen_splits(&mut su, raw.len())
                }
                _ => vec![raw.len().max(1)],
            };
            let frames = build_sse_frames(
                raw,
                &splits,
                insert_pending,
                insert_empty,
                add_trailers,
                add_error,
            );
            run_sse_stream_sequence(
                local_mode,
                observed_mode,
                max_payload_size,
                drop_after_events,
                &frames,
            );
            run_sse_core_observed_stepwise(max_payload_size, &frames);
        }
    }
});
