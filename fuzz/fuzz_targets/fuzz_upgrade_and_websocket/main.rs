#![no_main]

mod h2_and_observation;
mod handoff_and_driver;
mod types_and_mocks;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use h2_and_observation::{run_h2_extended_connect_sequence, run_observation_sequence};
use handoff_and_driver::{run_driver_and_drop_order_sequence, run_local_handoff_sequence};
use types_and_mocks::{
    FuzzChannelOp, FuzzDriverOp, FuzzDriverScenario, FuzzH2ConnectScenario, FuzzHandoffOp,
    FuzzHandoffSpec, FuzzLocalHandoffScenario, FuzzMockIoConfig, FuzzObservationScenario,
    FuzzStreamOp,
};

const MAX_INPUT_LEN: usize = 8192;

fn gen_interest_bits(u: &mut Unstructured<'_>) -> u32 {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => 0,
        1 => 1 << 9,                           // RESPONSE_CHANNEL_HANDOFF
        2 => 1 << 10,                          // CHANNEL_LIFECYCLE
        3 => 1 << 12,                          // CHANNEL_BYTES (implies CHANNEL_LIFECYCLE)
        4 => (1 << 9) | (1 << 10),             // HANDOFF + LIFECYCLE
        5 => (1 << 9) | (1 << 10) | (1 << 12), // HANDOFF + LIFECYCLE + BYTES
        6 => (1 << 15) - 1,                    // all bits
        _ => u.arbitrary::<u32>().unwrap_or(0) & ((1 << 15) - 1),
    }
}

fn gen_bytes(u: &mut Unstructured<'_>, max_len: usize) -> Vec<u8> {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    u.bytes(len).unwrap_or(&[]).to_vec()
}

fn gen_mock_io_config(u: &mut Unstructured<'_>) -> FuzzMockIoConfig {
    let read_error_at = if u.arbitrary().unwrap_or(false) {
        Some((
            u.int_in_range(0..=8).unwrap_or(0),
            u.arbitrary().unwrap_or(0),
        ))
    } else {
        None
    };
    let write_error_at = if u.arbitrary().unwrap_or(false) {
        Some((
            u.int_in_range(0..=8).unwrap_or(0),
            u.arbitrary().unwrap_or(0),
        ))
    } else {
        None
    };
    let flush_error = u
        .arbitrary()
        .unwrap_or(false)
        .then(|| u.arbitrary().unwrap_or(0));
    let shutdown_error = u
        .arbitrary()
        .unwrap_or(false)
        .then(|| u.arbitrary().unwrap_or(0));
    FuzzMockIoConfig {
        read_data: gen_bytes(u, 96),
        read_chunk_cap: match u.int_in_range(0..=4).unwrap_or(0) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 7,
            _ => u.int_in_range(1..=64).unwrap_or(16),
        },
        write_chunk_cap: match u.int_in_range(0..=4).unwrap_or(0) {
            0 => 0,
            1 => 1,
            2 => 3,
            3 => 5,
            _ => u.int_in_range(1..=64).unwrap_or(16),
        },
        read_pending_mask: if u.arbitrary().unwrap_or(false) {
            u.arbitrary().unwrap_or(0)
        } else {
            0
        },
        write_pending_mask: if u.arbitrary().unwrap_or(false) {
            u.arbitrary().unwrap_or(0)
        } else {
            0
        },
        read_error_at,
        write_error_at,
        flush_error,
        shutdown_error,
        flush_pending_once: u.arbitrary().unwrap_or(false),
        shutdown_pending_once: u.arbitrary().unwrap_or(false),
    }
}

fn gen_stream_ops(u: &mut Unstructured<'_>, max_ops: usize) -> Vec<FuzzStreamOp> {
    let count = u.int_in_range(0..=max_ops).unwrap_or(6);
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        if u.is_empty() {
            break;
        }
        let op = match u.int_in_range(0..=9).unwrap_or(0) {
            0..=2 => FuzzStreamOp::Read {
                cap: match u.int_in_range(0..=4).unwrap_or(0) {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    3 => 16,
                    _ => u.int_in_range(0..=128).unwrap_or(32),
                },
            },
            3 | 4 => FuzzStreamOp::Write {
                data: gen_bytes(u, 32),
            },
            5 => FuzzStreamOp::Flush,
            6 => FuzzStreamOp::Shutdown,
            7 => FuzzStreamOp::StepDriver,
            8 => match u.int_in_range(0..=2).unwrap_or(0) {
                0 => FuzzStreamOp::CloseGroup,
                1 => FuzzStreamOp::DropDriver,
                _ => FuzzStreamOp::IntoInner,
            },
            _ => FuzzStreamOp::DropHandle,
        };
        ops.push(op);
    }
    ops
}

fn gen_local_handoff(u: &mut Unstructured<'_>) -> FuzzLocalHandoffScenario {
    let spec = match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzHandoffSpec::HeadersBeforeDriver,
        1 => FuzzHandoffSpec::DriverBeforeHeaders,
        2 => FuzzHandoffSpec::OrdinaryAfterDriver,
        3 => FuzzHandoffSpec::DropHandoffEarly,
        4 => FuzzHandoffSpec::DropUpgradeUnclaimed,
        5 => FuzzHandoffSpec::DropClaimWhileWaiting,
        6 => FuzzHandoffSpec::CloseGroupBeforeClaim,
        _ => FuzzHandoffSpec::DirectManagedIo,
    };
    FuzzLocalHandoffScenario {
        spec,
        buffered_prefix: gen_bytes(u, 64),
        empty_slice_backing: u.arbitrary().unwrap_or(false),
        io: gen_mock_io_config(u),
        ops: gen_stream_ops(u, 24),
        use_hyper_h1: u.arbitrary().unwrap_or(true),
        response_chunk_size: u.arbitrary().unwrap_or(0),
    }
}

fn gen_driver_scenario(u: &mut Unstructured<'_>) -> FuzzDriverScenario {
    let count = u.int_in_range(1..=6).unwrap_or(2);
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        if u.is_empty() {
            break;
        }
        let op = match u.int_in_range(0..=5).unwrap_or(0) {
            0 => FuzzDriverOp::CheckLocalDropOrder {
                interest_bits: gen_interest_bits(u),
                into_inner: u.arbitrary().unwrap_or(false),
                end_both_directions: u.arbitrary().unwrap_or(false),
                buffered_prefix: gen_bytes(u, 48),
            },
            1 => FuzzDriverOp::RunH1Upgrade {
                local_mode: u.arbitrary().unwrap_or(false),
                interest_bits: gen_interest_bits(u),
                upgrade_header: gen_bytes(u, 24),
                buffered_prefix: gen_bytes(u, 48),
                io: gen_mock_io_config(u),
                ops: gen_stream_ops(u, 20),
                drop_future_after_first_poll: u.arbitrary().unwrap_or(false),
                skip_handoff_metadata: u.arbitrary().unwrap_or(false),
            },
            2 => FuzzDriverOp::MismatchH1LocalOnSend {
                interest_bits: gen_interest_bits(u),
            },
            3 => FuzzDriverOp::CrossModeH1SendOnLocal {
                interest_bits: gen_interest_bits(u),
                drop_sender_early: u.arbitrary().unwrap_or(false),
                close_group_early: u.arbitrary().unwrap_or(false),
            },
            4 => FuzzDriverOp::MissingUpgradeHandle {
                local_mode: u.arbitrary().unwrap_or(false),
                interest_bits: gen_interest_bits(u),
            },
            _ => FuzzDriverOp::DebugAndDetach {
                interest_bits: gen_interest_bits(u),
                call_into_inner: u.arbitrary().unwrap_or(false),
            },
        };
        ops.push(op);
    }
    FuzzDriverScenario { ops }
}

fn gen_h2_connect(u: &mut Unstructured<'_>) -> FuzzH2ConnectScenario {
    let protocol = match u.int_in_range(0..=2).unwrap_or(0) {
        0 => None,
        1 => Some("websocket".to_owned()),
        _ => Some("connect-ip".to_owned()),
    };
    let response_status = match u.int_in_range(0..=6).unwrap_or(0) {
        0 => 200,
        1 => 201,
        2 => 204,
        3 => 403,
        4 => 404,
        5 => 500,
        _ => u.int_in_range(100..=599).unwrap_or(200),
    };
    let chunk_count = u.int_in_range(0..=4).unwrap_or(1);
    let mut server_data_chunks = Vec::with_capacity(chunk_count);
    for _ in 0..chunk_count {
        server_data_chunks.push(gen_bytes(u, 32));
    }
    FuzzH2ConnectScenario {
        local_mode: u.arbitrary().unwrap_or(false),
        protocol,
        server_connect_setting: u.int_in_range(0..=2).unwrap_or(2),
        response_status,
        headers_end_stream: u.arbitrary().unwrap_or(false),
        server_data_chunks,
        data_end_stream: u.arbitrary().unwrap_or(false),
        rst_stream_code: u
            .arbitrary()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=13).unwrap_or(8)),
        goaway_code: u
            .arbitrary()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=13).unwrap_or(0)),
        drop_unclaimed: u.arbitrary().unwrap_or(false),
        cancel_after_first_poll: u.arbitrary().unwrap_or(false),
        interest_bits: gen_interest_bits(u),
        read_chunk_cap: match u.int_in_range(0..=3).unwrap_or(0) {
            0 => 0,
            1 => 1,
            2 => 5,
            _ => 17,
        },
        ops: gen_stream_ops(u, 16),
    }
}

fn gen_observation(u: &mut Unstructured<'_>) -> FuzzObservationScenario {
    let conn_count = u.int_in_range(0..=3).unwrap_or(1);
    let mut connection_headers = Vec::with_capacity(conn_count);
    for _ in 0..conn_count {
        let bytes = match u.int_in_range(0..=4).unwrap_or(0) {
            0 => b"upgrade".to_vec(),
            1 => b"keep-alive, Upgrade".to_vec(),
            2 => b"close".to_vec(),
            3 => b"UPGRADE, http2-settings".to_vec(),
            _ => gen_bytes(u, 24),
        };
        connection_headers.push(bytes);
    }
    let request_upgrade_header = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some(b"websocket".to_vec()),
        2 => Some(b"h2c".to_vec()),
        _ => Some(gen_bytes(u, 24)),
    };
    let response_upgrade_header = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some(b"websocket".to_vec()),
        2 => Some(b"raw".to_vec()),
        _ => Some(gen_bytes(u, 24)),
    };
    let request_protocol = u
        .arbitrary()
        .unwrap_or(false)
        .then(|| "websocket".to_owned());

    let h_count = u.int_in_range(0..=6).unwrap_or(2);
    let mut handoff_ops = Vec::with_capacity(h_count);
    for _ in 0..h_count {
        let op = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => FuzzHandoffOp::Resolved,
            1 => FuzzHandoffOp::Failed {
                error_kind: u.arbitrary().unwrap_or(0),
            },
            2 => FuzzHandoffOp::Succeeded,
            _ => FuzzHandoffOp::Drop,
        };
        handoff_ops.push(op);
    }

    let c_count = u.int_in_range(0..=32).unwrap_or(10);
    let mut channel_ops = Vec::with_capacity(c_count);
    for _ in 0..c_count {
        if u.is_empty() {
            break;
        }
        let op = match u.int_in_range(0..=5).unwrap_or(0) {
            0 => FuzzChannelOp::Read {
                available: u.int_in_range(0..=64).unwrap_or(8),
                delivered: u.int_in_range(0..=64).unwrap_or(0),
            },
            1 => FuzzChannelOp::Written {
                accepted: u.int_in_range(0..=64).unwrap_or(4),
            },
            2 => FuzzChannelOp::Shutdown,
            3 => FuzzChannelOp::IoError {
                op_kind: u.arbitrary().unwrap_or(0),
                error_kind: u.arbitrary().unwrap_or(0),
            },
            4 => FuzzChannelOp::Detach {
                into_inner: u.arbitrary().unwrap_or(false),
            },
            _ => FuzzChannelOp::Drop,
        };
        channel_ops.push(op);
    }

    FuzzObservationScenario {
        interest_bits: gen_interest_bits(u),
        method_kind: u.arbitrary().unwrap_or(0),
        version_kind: u.arbitrary().unwrap_or(0),
        status: match u.int_in_range(0..=5).unwrap_or(0) {
            0 => 101,
            1 => 200,
            2 => 204,
            3 => 403,
            4 => 500,
            _ => u.int_in_range(100..=599).unwrap_or(200),
        },
        connection_headers,
        request_upgrade_header,
        response_upgrade_header,
        request_protocol,
        near_max_counters: u.arbitrary().unwrap_or(false),
        handoff_ops,
        channel_ops,
        check_response_integration: u.arbitrary().unwrap_or(true),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }
    let mode = data[0] % 4;
    let mut u = Unstructured::new(&data[1..]);
    match mode {
        0 => run_local_handoff_sequence(&gen_local_handoff(&mut u)),
        1 => run_driver_and_drop_order_sequence(&gen_driver_scenario(&mut u)),
        2 => run_h2_extended_connect_sequence(&gen_h2_connect(&mut u)),
        _ => run_observation_sequence(&gen_observation(&mut u)),
    }
});
