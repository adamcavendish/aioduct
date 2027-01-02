#![no_main]
#![forbid(unsafe_code)]

mod control_and_errors;
mod driver;
mod invariants_and_tunnel;
mod io_and_clock;
mod wire_and_bodies;

use crate::control_and_errors::{
    FuzzControlOp, FuzzErrorSpec, run_control_lifecycle_sequence, run_error_and_debug_invariants,
};
use crate::driver::{FuzzDriverOp, FuzzDriverScenario, FuzzMethod, run_driver_lifecycle_sequence};
use crate::invariants_and_tunnel::{
    FuzzInvariantSpec, FuzzTunnelOp, FuzzTunnelScenario, run_dekker_and_lease_checks,
    run_tunnel_io_sequence,
};
use crate::wire_and_bodies::FuzzBodySpec;
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_BYTES_SLICE: usize = 128;

fn gen_bytes(u: &mut Unstructured<'_>, max_len: usize) -> Vec<u8> {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    u.bytes(len).unwrap_or(&[]).to_vec()
}

fn gen_body_spec(u: &mut Unstructured<'_>) -> FuzzBodySpec {
    let initially_empty = u.arbitrary().unwrap_or(false);
    let exact_hint = if u.arbitrary().unwrap_or(false) {
        Some(u.int_in_range(0..=256).unwrap_or(0))
    } else {
        None
    };
    let steps = gen_bytes(u, 8);
    let payload = gen_bytes(u, MAX_BYTES_SLICE);
    let track_lease = u.arbitrary().unwrap_or(true);
    FuzzBodySpec {
        initially_empty,
        exact_hint,
        steps,
        payload,
        track_lease,
    }
}

fn gen_method(u: &mut Unstructured<'_>) -> FuzzMethod {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzMethod::Get,
        1 => FuzzMethod::Head,
        2 => FuzzMethod::Post,
        3 => FuzzMethod::Connect,
        _ => FuzzMethod::ExtendedConnect,
    }
}

fn gen_control_op(u: &mut Unstructured<'_>) -> FuzzControlOp {
    match u.int_in_range(0..=13).unwrap_or(0) {
        0 => FuzzControlOp::SetPreface {
            kind: u.arbitrary().unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        1 => FuzzControlOp::SetConnectProtocol {
            kind: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzControlOp::MarkGoAway {
            last_stream_id: u.int_in_range(0..=15).unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzControlOp::MarkTransportClosing {
            with_error: u.arbitrary().unwrap_or(false),
            kind: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzControlOp::TerminateAdmission {
            with_error: u.arbitrary().unwrap_or(false),
            invalid_preface: u.arbitrary().unwrap_or(false),
            invalid_connect_protocol: u.arbitrary().unwrap_or(false),
        },
        5 => FuzzControlOp::RequestGracefulShutdown,
        6 => FuzzControlOp::AttachMetrics,
        7 => FuzzControlOp::FinishDriver {
            natural: u.arbitrary().unwrap_or(false),
            with_error: u.arbitrary().unwrap_or(false),
        },
        8 => FuzzControlOp::PollWaitPreface {
            timeout_ms: u.int_in_range(0..=250).unwrap_or(50),
        },
        9 => FuzzControlOp::DropWaitPreface,
        10 => FuzzControlOp::PollWaitReuse,
        11 => FuzzControlOp::PollWaitConnectProtocol,
        12 => FuzzControlOp::PollAdmissionClosed,
        _ => FuzzControlOp::AdvanceClock {
            delta_ms: u.int_in_range(0..=300).unwrap_or(10),
        },
    }
}

fn gen_driver_op(u: &mut Unstructured<'_>) -> FuzzDriverOp {
    match u.int_in_range(0..=35).unwrap_or(0) {
        0 => FuzzDriverOp::FlushInitialPreface,
        1..=3 => FuzzDriverOp::OpenRequest {
            method: gen_method(u),
            try_send: u.arbitrary().unwrap_or(false),
            body: gen_body_spec(u),
        },
        4 | 5 => FuzzDriverOp::PollPending {
            index: u.int_in_range(0..=15).unwrap_or(0),
            count: u.int_in_range(1..=4).unwrap_or(1),
        },
        6 => FuzzDriverOp::DropPending {
            index: u.int_in_range(0..=15).unwrap_or(0),
        },
        7 | 8 => FuzzDriverOp::PollBody {
            index: u.int_in_range(0..=15).unwrap_or(0),
            count: u.int_in_range(1..=4).unwrap_or(1),
        },
        9 => FuzzDriverOp::DropBody {
            index: u.int_in_range(0..=15).unwrap_or(0),
        },
        10 => FuzzDriverOp::TunnelRead {
            index: u.int_in_range(0..=15).unwrap_or(0),
            cap: u.int_in_range(0..=128).unwrap_or(16),
        },
        11 => FuzzDriverOp::TunnelWrite {
            index: u.int_in_range(0..=15).unwrap_or(0),
            data: gen_bytes(u, MAX_BYTES_SLICE),
        },
        12 => FuzzDriverOp::TunnelFlush {
            index: u.int_in_range(0..=15).unwrap_or(0),
        },
        13 => FuzzDriverOp::TunnelShutdown {
            index: u.int_in_range(0..=15).unwrap_or(0),
        },
        14 => FuzzDriverOp::DropTunnel {
            index: u.int_in_range(0..=15).unwrap_or(0),
        },
        15 => FuzzDriverOp::PeerSendSettings {
            max_concurrent_streams: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=8).unwrap_or(1)),
            enable_connect_protocol: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=2).unwrap_or(1)),
            initial_window_size: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=65_535).unwrap_or(16_384)),
            max_frame_size: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(16_384..=32_768).unwrap_or(16_384)),
        },
        16 | 17 => FuzzDriverOp::PeerSendHeaders {
            stream_id: u.int_in_range(0..=8).unwrap_or(0),
            status: u.int_in_range(0..=599).unwrap_or(0),
            content_length: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=256).unwrap_or(0)),
            end_stream: u.arbitrary().unwrap_or(false),
        },
        18 | 19 => FuzzDriverOp::PeerSendData {
            stream_id: u.int_in_range(0..=8).unwrap_or(0),
            payload: gen_bytes(u, MAX_BYTES_SLICE),
            fill_len: u.arbitrary::<bool>().unwrap_or(false).then(|| {
                match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => 512,
                    1 => 1_024,
                    2 => 4_096,
                    _ => u.int_in_range(0..=4_096).unwrap_or(2_048),
                }
            }),
            end_stream: u.arbitrary().unwrap_or(false),
        },
        20 => FuzzDriverOp::PeerSendTrailers {
            stream_id: u.int_in_range(0..=8).unwrap_or(0),
            forbidden: u.arbitrary().unwrap_or(false),
        },
        21 => FuzzDriverOp::PeerSendRstStream {
            stream_id: u.int_in_range(0..=8).unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        22 => FuzzDriverOp::PeerSendGoAway {
            last_stream_id: u.int_in_range(0..=16).unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        23 => FuzzDriverOp::PeerSendPing {
            ack: u.arbitrary().unwrap_or(false),
            payload: u.arbitrary().unwrap_or([0; 8]),
            ack_last_client_ping: u.arbitrary().unwrap_or(true),
        },
        24 => FuzzDriverOp::PeerSendWindowUpdate {
            stream_id: u.int_in_range(0..=8).unwrap_or(0),
            increment: match u.int_in_range(0..=4).unwrap_or(1) {
                0 => 0,
                1 => 0x7fff_ffff,
                2 => 1,
                _ => u.int_in_range(1..=65_535).unwrap_or(1_024),
            },
        },
        25 => FuzzDriverOp::PeerSendRaw {
            bytes: gen_bytes(u, 64),
        },
        26 => FuzzDriverOp::PeerCloseEof,
        27 => FuzzDriverOp::PeerReadError {
            kind: u.arbitrary().unwrap_or(0),
        },
        28 => FuzzDriverOp::PeerWriteError {
            kind: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.arbitrary().unwrap_or(0)),
        },
        29 => FuzzDriverOp::PeerWriteZeroOnce,
        30 => FuzzDriverOp::PeerFlushError {
            kind: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.arbitrary().unwrap_or(0)),
        },
        31 => match u.int_in_range(0..=4).unwrap_or(0) {
            0 => FuzzDriverOp::PeerPauseReads(u.arbitrary().unwrap_or(false)),
            1 => FuzzDriverOp::PeerPauseWrites(u.arbitrary().unwrap_or(false)),
            2 => FuzzDriverOp::PeerPauseFlush(u.arbitrary().unwrap_or(false)),
            3 => FuzzDriverOp::PeerSetReadChunkCap(u.int_in_range(0..=64).unwrap_or(0)),
            _ => FuzzDriverOp::PeerSetWriteChunkCap(u.int_in_range(0..=64).unwrap_or(0)),
        },
        32 => FuzzDriverOp::AdvanceClock {
            delta_ms: u.int_in_range(0..=500).unwrap_or(10),
        },
        33 | 34 => FuzzDriverOp::StepDriver {
            max_polls: u.int_in_range(1..=6).unwrap_or(2),
        },
        _ => match u.int_in_range(0..=4).unwrap_or(0) {
            0 => FuzzDriverOp::ToggleExtraConnHandle {
                clone: u.arbitrary().unwrap_or(false),
            },
            1 => FuzzDriverOp::DropAllConnHandles,
            2 => FuzzDriverOp::DropDriver,
            3 => FuzzDriverOp::PollWaitConnectProtocol,
            _ => FuzzDriverOp::InspectControl,
        },
    }
}

fn gen_tunnel_op(u: &mut Unstructured<'_>) -> FuzzTunnelOp {
    match u.int_in_range(0..=19).unwrap_or(0) {
        0..=2 => FuzzTunnelOp::Read {
            cap: match u.int_in_range(0..=4).unwrap_or(1) {
                0 => 0,
                1 => 1,
                2 => u.int_in_range(2..=16).unwrap_or(5),
                3 => u.int_in_range(17..=128).unwrap_or(64),
                _ => u.int_in_range(129..=512).unwrap_or(256),
            },
        },
        3..=5 => FuzzTunnelOp::Write {
            data: if u.int_in_range(0..=5).unwrap_or(1) == 0 {
                Vec::new()
            } else {
                gen_bytes(u, MAX_BYTES_SLICE)
            },
        },
        6 => FuzzTunnelOp::Flush,
        7 => FuzzTunnelOp::Shutdown,
        8..=10 => FuzzTunnelOp::PeerSendData {
            payload: gen_bytes(u, MAX_BYTES_SLICE),
            fill_len: u.arbitrary::<bool>().unwrap_or(false).then(|| {
                match u.int_in_range(0..=3).unwrap_or(0) {
                    0 => 0,
                    1 => 16,
                    2 => 512,
                    _ => u.int_in_range(1..=4_096).unwrap_or(256),
                }
            }),
            end_stream: u.arbitrary().unwrap_or(false),
        },
        11 => FuzzTunnelOp::PeerSendWindowUpdate {
            stream_zero: u.arbitrary().unwrap_or(false),
            increment: match u.int_in_range(0..=3).unwrap_or(1) {
                0 => 0,
                1 => 16,
                2 => 0x7fff_ffff,
                _ => u.int_in_range(1..=65_535).unwrap_or(1_024),
            },
        },
        12 => FuzzTunnelOp::PeerSendRstStream {
            reason: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzTunnelOp::PeerSendGoAway {
            last_stream_id: u.int_in_range(0..=4).unwrap_or(0),
            reason: u.arbitrary().unwrap_or(0),
        },
        14 => match u.int_in_range(0..=3).unwrap_or(0) {
            0 => FuzzTunnelOp::PeerCloseEof,
            1 => FuzzTunnelOp::PeerReadError {
                kind: u.arbitrary().unwrap_or(0),
            },
            2 => FuzzTunnelOp::PeerWriteError {
                kind: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.arbitrary().unwrap_or(0)),
            },
            _ => FuzzTunnelOp::PeerFlushError {
                kind: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.arbitrary().unwrap_or(0)),
            },
        },
        15 => match u.int_in_range(0..=1).unwrap_or(0) {
            0 => FuzzTunnelOp::PeerPauseWrites(u.arbitrary().unwrap_or(false)),
            _ => FuzzTunnelOp::PeerPauseFlush(u.arbitrary().unwrap_or(false)),
        },
        16..=18 => FuzzTunnelOp::StepDriver {
            max_polls: u.int_in_range(1..=6).unwrap_or(2),
        },
        _ => FuzzTunnelOp::DropTunnel,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let track = u.int_in_range(0..=4).unwrap_or(2);
    match track {
        0 => {
            let spec = FuzzErrorSpec {
                io_kind: u.arbitrary().unwrap_or(0),
                reason: u.arbitrary().unwrap_or(0),
                last_stream_id: u.arbitrary().unwrap_or(0),
                awaiting_body: u.arbitrary().unwrap_or(false),
                debug_data: gen_bytes(&mut u, 64),
            };
            run_error_and_debug_invariants(spec);
        }
        1 => {
            let count = u.int_in_range(0..=48).unwrap_or(8);
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_control_op(&mut u));
            }
            run_control_lifecycle_sequence(ops);
        }
        2 => {
            let local_mode = u.arbitrary().unwrap_or(false);
            let read_chunk_cap = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 1,
                2 => 7,
                _ => u.int_in_range(1..=64).unwrap_or(16),
            };
            let write_chunk_cap = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 1,
                2 => 9,
                _ => u.int_in_range(1..=64).unwrap_or(16),
            };
            let keep_alive_interval_ms = u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(1..=200).unwrap_or(50));
            let keep_alive_timeout_ms = u.int_in_range(1..=200).unwrap_or(50);
            let keep_alive_while_idle = u.arbitrary().unwrap_or(false);
            let max_send_buf_size = match u.int_in_range(0..=2).unwrap_or(0) {
                0 => 0,
                1 => 16_384,
                _ => u.int_in_range(1..=32_768).unwrap_or(16_384),
            };
            let initial_stream_window_size = match u.int_in_range(0..=5).unwrap_or(0) {
                0 => 0,
                1 => 1_024,
                2 => 4_096,
                3 => 16_384,
                4 => 65_535,
                _ => u.int_in_range(1_024..=131_072).unwrap_or(8_192),
            };
            let initial_connection_window_size = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 65_535,
                2 => 131_072,
                _ => u.int_in_range(65_535..=262_144).unwrap_or(65_535),
            };
            let adaptive_window = u.arbitrary().unwrap_or(true);
            let seed_server_settings = u.arbitrary().unwrap_or(true);
            let attach_metrics = u.arbitrary().unwrap_or(true);
            let count = u.int_in_range(0..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_driver_op(&mut u));
            }
            run_driver_lifecycle_sequence(FuzzDriverScenario {
                local_mode,
                read_chunk_cap,
                write_chunk_cap,
                keep_alive_interval_ms,
                keep_alive_timeout_ms,
                keep_alive_while_idle,
                max_send_buf_size,
                initial_stream_window_size,
                initial_connection_window_size,
                adaptive_window,
                seed_server_settings,
                attach_metrics,
                ops,
            });
        }
        3 => {
            let spec = FuzzInvariantSpec {
                local_mode: u.arbitrary().unwrap_or(false),
                dekker_point: u.arbitrary().unwrap_or(0),
                write_chunk_cap: u.int_in_range(1..=16).unwrap_or(4),
                inject_write_error_mid_flush: u.arbitrary().unwrap_or(false),
                check_goaway_split: u.arbitrary().unwrap_or(true),
                check_upload_aborted: u.arbitrary().unwrap_or(true),
                payload: gen_bytes(&mut u, 64),
            };
            run_dekker_and_lease_checks(spec);
        }
        _ => {
            let local_mode = u.arbitrary().unwrap_or(false);
            let extended_connect = u.arbitrary().unwrap_or(false);
            let attach_permit = u.arbitrary().unwrap_or(true);
            let permit_submitted = u.arbitrary().unwrap_or(true);
            let read_chunk_cap = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 1,
                2 => 7,
                _ => u.int_in_range(1..=64).unwrap_or(16),
            };
            let write_chunk_cap = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 1,
                2 => 9,
                _ => u.int_in_range(1..=64).unwrap_or(16),
            };
            let max_send_buf_size = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 8,
                2 => 64,
                _ => u.int_in_range(1..=32_768).unwrap_or(16_384),
            };
            let initial_stream_window_size = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 1_024,
                2 => 8_192,
                _ => u.int_in_range(1_024..=131_072).unwrap_or(16_384),
            };
            let initial_connection_window_size = match u.int_in_range(0..=2).unwrap_or(0) {
                0 => 0,
                1 => 65_535,
                _ => u.int_in_range(65_535..=262_144).unwrap_or(65_535),
            };
            let peer_initial_window_size = u.arbitrary::<bool>().unwrap_or(false).then(|| match u
                .int_in_range(0..=4)
                .unwrap_or(1)
            {
                0 => 0,
                1 => 1,
                2 => 16,
                3 => 256,
                _ => u.int_in_range(0..=65_535).unwrap_or(4_096),
            });
            let count = u.int_in_range(0..=48).unwrap_or(12);
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                if u.is_empty() {
                    break;
                }
                ops.push(gen_tunnel_op(&mut u));
            }
            run_tunnel_io_sequence(FuzzTunnelScenario {
                local_mode,
                extended_connect,
                attach_permit,
                permit_submitted,
                read_chunk_cap,
                write_chunk_cap,
                max_send_buf_size,
                initial_stream_window_size,
                initial_connection_window_size,
                peer_initial_window_size,
                ops,
            });
        }
    }
});
