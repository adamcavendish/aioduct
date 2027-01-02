#![no_main]

mod driver_and_lifecycle;
mod ownership_and_response;
mod registry_and_conn;
mod types_and_mocks;

use arbitrary::Unstructured;
use driver_and_lifecycle::{
    check_lifecycle_error_handshake_and_request, run_driver_sequence, run_lifecycle_sequence,
};
use http::HeaderMap;
use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, HeaderValue, TE, TRANSFER_ENCODING};
use libfuzzer_sys::fuzz_target;
use ownership_and_response::{
    check_response_head_validation, run_ownership_sequence, run_response_sequence,
};
use registry_and_conn::{
    run_in_memory_h3_connection_sequence, run_opening_body_sequence, run_stream_registry_sequence,
};
use types_and_mocks::{
    FuzzConnError, FuzzDriverExit, FuzzDriverOp, FuzzInMemConnOp, FuzzLifecycleOp,
    FuzzOpeningBodyOp, FuzzOwnershipOp, FuzzProtocolCause, FuzzRegistryOp, FuzzResponseFrame,
    FuzzResponseOp,
};

const H3_CODES: &[u64] = &[
    0x00, 0x01, 0x02, 0x21, 0x33, 0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107, 0x108,
    0x109, 0x10a, 0x10b, 0x10c, 0x10d, 0x10e, 0x10f, 0x110, 0x111, 0x12a, 0x12b, 0x12c, 0x12d,
    0x12e, 0x130, 0x131, 0x133, 0x171, 0x200, 0x201, 0x202, 0x203, 0xdead,
];

const REASONS: &[&str] = &[
    "",
    "endpoint driver future was dropped",
    "peer reset",
    "H3 driver ended",
    "HTTP/3 send request data failed: closed",
];

fn pick_code(u: &mut Unstructured<'_>) -> u64 {
    if u.arbitrary().unwrap_or(true) {
        H3_CODES[u.int_in_range(0..=(H3_CODES.len() - 1)).unwrap_or(0)]
    } else {
        u.arbitrary().unwrap_or(0x100)
    }
}

fn pick_reason(u: &mut Unstructured<'_>) -> String {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0..=3 => REASONS[u.int_in_range(0..=(REASONS.len() - 1)).unwrap_or(0)].to_owned(),
        _ => u
            .arbitrary::<String>()
            .unwrap_or_default()
            .chars()
            .take(64)
            .collect(),
    }
}

fn pick_frame_type(u: &mut Unstructured<'_>) -> Option<String> {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => None,
        1 => Some("CRYPTO".to_owned()),
        2 => Some("STREAM".to_owned()),
        _ => Some("PADDING".to_owned()),
    }
}

fn next_protocol_cause(u: &mut Unstructured<'_>) -> FuzzProtocolCause {
    match u.int_in_range(0..=14).unwrap_or(0) {
        0 => FuzzProtocolCause::Http3GoAway,
        1 => FuzzProtocolCause::Http3StreamReset { code: pick_code(u) },
        2 => FuzzProtocolCause::Http3Connection {
            remote: u.arbitrary().unwrap_or(false),
            code: u.arbitrary::<bool>().unwrap_or(true).then(|| pick_code(u)),
            message: pick_reason(u),
        },
        3 => FuzzProtocolCause::Http3Stream {
            message: pick_reason(u),
        },
        4 => FuzzProtocolCause::HeaderTooLargeHttp3,
        5 => FuzzProtocolCause::TimeoutHttp3,
        6 => FuzzProtocolCause::ProtocolHttp3,
        7 => FuzzProtocolCause::QuicConnect(u.arbitrary().unwrap_or(0)),
        8 => FuzzProtocolCause::QuicTransport {
            remote: u.arbitrary().unwrap_or(false),
            error_code: pick_code(u),
            frame_type: pick_frame_type(u),
            reason: pick_reason(u),
        },
        9 => FuzzProtocolCause::QuicClosed(u.arbitrary().unwrap_or(0)),
        10 => FuzzProtocolCause::QuicDriverIo {
            kind: u.arbitrary().unwrap_or(0),
            os_code: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.arbitrary().unwrap_or(13)),
            endpoint_lost: u.arbitrary().unwrap_or(false),
        },
        11 => FuzzProtocolCause::QuicDriverProtocol {
            endpoint_lost: u.arbitrary().unwrap_or(false),
        },
        12 => FuzzProtocolCause::QuicDriverStopped {
            endpoint_lost: u.arbitrary().unwrap_or(false),
        },
        13 => FuzzProtocolCause::NonH3ConnectionClosed,
        _ => FuzzProtocolCause::NonH3Io(u.arbitrary().unwrap_or(0)),
    }
}

fn next_conn_error(u: &mut Unstructured<'_>) -> FuzzConnError {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzConnError::TimedOut,
        1 => FuzzConnError::ApplicationClosed {
            code: pick_code(u),
            reason: pick_reason_bytes(u),
        },
        2 => FuzzConnError::TransportError {
            code: pick_code(u),
            frame_type: pick_frame_type(u),
            reason: pick_reason(u),
        },
        3 => FuzzConnError::ConnectionClosed {
            code: pick_code(u),
            frame_type: pick_frame_type(u),
            reason: pick_reason_bytes(u),
        },
        4 => FuzzConnError::Reset,
        5 => FuzzConnError::VersionMismatch,
        6 => FuzzConnError::LocallyClosed,
        _ => FuzzConnError::CidsExhausted,
    }
}

fn pick_reason_bytes(u: &mut Unstructured<'_>) -> Vec<u8> {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => Vec::new(),
        1 => b"endpoint driver future was dropped".to_vec(),
        2 => b"\xff\xfeinvalid-utf8".to_vec(),
        _ => {
            let len = u.int_in_range(0..=32).unwrap_or(0);
            u.bytes(len).map(|b| b.to_vec()).unwrap_or_default()
        }
    }
}

fn next_driver_exit(u: &mut Unstructured<'_>, depth: usize) -> FuzzDriverExit {
    if depth >= 3 {
        return FuzzDriverExit::Stopped;
    }
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => FuzzDriverExit::Finished(
            u.arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| next_conn_error(u)),
        ),
        1 => FuzzDriverExit::Io {
            kind: u.arbitrary().unwrap_or(0),
            os_code: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(1..=120).unwrap_or(13)),
        },
        2 => FuzzDriverExit::EndpointLost(Box::new(next_driver_exit(u, depth + 1))),
        _ => FuzzDriverExit::Stopped,
    }
}

fn next_ownership_op(u: &mut Unstructured<'_>) -> FuzzOwnershipOp {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzOwnershipOp::SpawnOpening {
            ready_after_polls: u.int_in_range(0..=3).unwrap_or(1),
            value: u.arbitrary().unwrap_or(0),
            reentrant_close_on_drop: u.int_in_range(0..=5).unwrap_or(0) == 0,
        },
        1 => FuzzOwnershipOp::PollOpening {
            index: u.arbitrary().unwrap_or(0),
            reentrant_wake: u.int_in_range(0..=5).unwrap_or(0) == 0,
        },
        2 => FuzzOwnershipOp::DropOpening {
            index: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzOwnershipOp::DropOpened {
            index: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzOwnershipOp::RegisterSender {
            closing: u.arbitrary().unwrap_or(false),
            conn_error: u.arbitrary().unwrap_or(false),
        },
        5 => FuzzOwnershipOp::CheckSender {
            index: u.arbitrary().unwrap_or(0),
            toggle_closing: u.arbitrary().unwrap_or(false),
            toggle_conn_error: u.arbitrary().unwrap_or(false),
        },
        6 => FuzzOwnershipOp::DropSender {
            index: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzOwnershipOp::Close(next_protocol_cause(u)),
    }
}

fn next_response_frame(u: &mut Unstructured<'_>) -> FuzzResponseFrame {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => {
            let len = u.int_in_range(0..=32).unwrap_or(4);
            FuzzResponseFrame::Data(u.bytes(len).map(|b| b.to_vec()).unwrap_or_default())
        }
        1 => FuzzResponseFrame::Trailers(vec![("x-trailer".to_owned(), "1".to_owned())]),
        2 => FuzzResponseFrame::Pending,
        3 => FuzzResponseFrame::UnusableError(next_protocol_cause(u)),
        4 => FuzzResponseFrame::AppError,
        _ => FuzzResponseFrame::Eof,
    }
}

fn next_response_op(u: &mut Unstructured<'_>) -> FuzzResponseOp {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => {
            let count = u.int_in_range(0..=5).unwrap_or(2);
            let mut frames = Vec::with_capacity(count);
            for _ in 0..count {
                frames.push(next_response_frame(u));
            }
            FuzzResponseOp::Register {
                frames,
                reentrant_close_on_drop: u.int_in_range(0..=5).unwrap_or(0) == 0,
            }
        }
        1 => FuzzResponseOp::Poll {
            index: u.arbitrary().unwrap_or(0),
            reentrant_wake: u.int_in_range(0..=5).unwrap_or(0) == 0,
        },
        2 => FuzzResponseOp::DropBody {
            index: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzResponseOp::Close(next_protocol_cause(u)),
    }
}

fn next_driver_op(u: &mut Unstructured<'_>) -> FuzzDriverOp {
    match u.int_in_range(0..=9).unwrap_or(0) {
        0 => FuzzDriverOp::RecordEndpoint(next_driver_exit(u, 0)),
        1 => FuzzDriverOp::RecordConn {
            index: u.arbitrary().unwrap_or(0),
            exit: next_driver_exit(u, 0),
        },
        2 => FuzzDriverOp::RememberClose {
            index: u.arbitrary().unwrap_or(0),
            reason: u
                .arbitrary::<bool>()
                .unwrap_or(true)
                .then(|| next_conn_error(u)),
        },
        3 => FuzzDriverOp::SetConnClose {
            index: u.arbitrary().unwrap_or(0),
            reason: u
                .arbitrary::<bool>()
                .unwrap_or(true)
                .then(|| next_conn_error(u)),
        },
        4 => FuzzDriverOp::DropConnRef {
            index: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzDriverOp::FinishConn {
            index: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzDriverOp::FinishEndpoint,
        7 => FuzzDriverOp::MarkDisposed {
            endpoint: u.arbitrary().unwrap_or(false),
            index: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzDriverOp::DropHandleOwner {
            index: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzDriverOp::CheckSocketOp {
            is_endpoint: u.arbitrary().unwrap_or(false),
            op: u.arbitrary().unwrap_or(0),
            kind: u.arbitrary().unwrap_or(0),
        },
    }
}

fn next_lifecycle_op(u: &mut Unstructured<'_>) -> FuzzLifecycleOp {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzLifecycleOp::RegisterOpening,
        1 => FuzzLifecycleOp::RegisterResponse,
        2 => FuzzLifecycleOp::RecordDriver(next_driver_exit(u, 0)),
        3 => FuzzLifecycleOp::RetireByPool,
        4 => FuzzLifecycleOp::SetConnectionClose(
            u.arbitrary::<bool>()
                .unwrap_or(true)
                .then(|| next_conn_error(u)),
        ),
        5 => FuzzLifecycleOp::Terminate(next_protocol_cause(u)),
        6 => FuzzLifecycleOp::PollOpening,
        _ => FuzzLifecycleOp::PollResponse,
    }
}

fn next_registry_op(u: &mut Unstructured<'_>) -> FuzzRegistryOp {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzRegistryOp::RecordWrite {
            amount: u.int_in_range(0..=4096).unwrap_or(16),
            advance_ns: u.int_in_range(0..=1_000_000).unwrap_or(100),
        },
        1 => FuzzRegistryOp::RecordFirstHeaders {
            advance_ns: u.int_in_range(0..=1_000_000).unwrap_or(100),
        },
        2 => FuzzRegistryOp::RecordGoaway {
            id: u.arbitrary().unwrap_or(4),
        },
        3 => FuzzRegistryOp::DriveAdmission {
            goaway: u.arbitrary().unwrap_or(false),
            terminal: u.arbitrary().unwrap_or(false),
        },
        _ => FuzzRegistryOp::PollGate,
    }
}

fn next_opening_body_op(u: &mut Unstructured<'_>) -> FuzzOpeningBodyOp {
    match u.int_in_range(0..=4).unwrap_or(0) {
        0 => FuzzOpeningBodyOp::Prepare {
            method_idx: u.arbitrary().unwrap_or(0),
            header_name: "x-test".to_owned(),
            header_value: pick_reason(u),
            with_return_channel: u.arbitrary().unwrap_or(true),
        },
        1 => FuzzOpeningBodyOp::InspectHead,
        2 => FuzzOpeningBodyOp::Discard,
        3 => FuzzOpeningBodyOp::IntoBody,
        _ => FuzzOpeningBodyOp::Drop,
    }
}

fn next_small_bytes(u: &mut Unstructured<'_>, max_len: usize) -> Vec<u8> {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    u.bytes(len).map(|b| b.to_vec()).unwrap_or_default()
}

fn next_in_mem_conn_op(u: &mut Unstructured<'_>) -> FuzzInMemConnOp {
    match u.int_in_range(0..=11).unwrap_or(0) {
        0 => FuzzInMemConnOp::AcceptUni {
            bytes: next_small_bytes(u, 32),
        },
        1 => FuzzInMemConnOp::FeedPendingUni {
            index: u.arbitrary().unwrap_or(0),
            chunk: next_small_bytes(u, 24),
        },
        2 => FuzzInMemConnOp::AbortPendingUni {
            index: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzInMemConnOp::FeedControl {
            chunk: next_small_bytes(u, 64),
        },
        4 => FuzzInMemConnOp::FeedQpackEncoder {
            chunk: next_small_bytes(u, 24),
        },
        5 => FuzzInMemConnOp::FeedQpackDecoder {
            chunk: next_small_bytes(u, 24),
        },
        6 => FuzzInMemConnOp::OpenRequest {
            method_idx: u.arbitrary().unwrap_or(0),
            peer_max_hdr: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=4096).unwrap_or(1024)),
            first_byte_written: u.arbitrary().unwrap_or(false),
        },
        7 => FuzzInMemConnOp::FeedResponse {
            index: u.arbitrary().unwrap_or(0),
            chunk: next_small_bytes(u, 64),
        },
        8 => FuzzInMemConnOp::FinishResponse {
            index: u.arbitrary().unwrap_or(0),
        },
        9 => FuzzInMemConnOp::FailStream {
            index: u.arbitrary().unwrap_or(0),
            cause: next_protocol_cause(u),
        },
        10 => FuzzInMemConnOp::CloseConnection {
            local: u.arbitrary().unwrap_or(false),
            cause: next_protocol_cause(u),
        },
        _ => FuzzInMemConnOp::DrivePoll,
    }
}

fn build_headers(u: &mut Unstructured<'_>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let count = u.int_in_range(0..=5).unwrap_or(1);
    for _ in 0..count {
        match u.int_in_range(0..=6).unwrap_or(0) {
            0 => {
                let len = u.int_in_range(0..=1024).unwrap_or(0);
                if let Ok(v) = HeaderValue::from_str(&len.to_string()) {
                    headers.append(CONTENT_LENGTH, v);
                }
            }
            1 => {
                headers.append(CONNECTION, HeaderValue::from_static("close"));
            }
            2 => {
                headers.append(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            }
            3 => {
                headers.append(TE, HeaderValue::from_static("trailers"));
            }
            4 => {
                headers.append("keep-alive", HeaderValue::from_static("timeout=5"));
            }
            5 => {
                headers.append(CONTENT_LENGTH, HeaderValue::from_static("bad"));
            }
            _ => {
                let k: Vec<u8> = u.arbitrary().unwrap_or_default();
                let v: Vec<u8> = u.arbitrary().unwrap_or_default();
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(&k[..k.len().min(20)]),
                    HeaderValue::from_bytes(&v[..v.len().min(32)]),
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

    let mode = data[0] % 8;
    let mut u = Unstructured::new(&data[1..]);

    if mode == 0 || mode == 7 {
        let count = u.int_in_range(1..=48).unwrap_or(8);
        let ops: Vec<_> = (0..count).map(|_| next_ownership_op(&mut u)).collect();
        run_ownership_sequence(&ops);
    }
    if mode == 1 || mode == 7 {
        let count = u.int_in_range(1..=40).unwrap_or(8);
        let ops: Vec<_> = (0..count).map(|_| next_response_op(&mut u)).collect();
        run_response_sequence(&ops);
        let statuses = [100u16, 102, 103, 200, 201, 204, 205, 206, 304, 400, 500];
        let status = statuses[u.int_in_range(0..=(statuses.len() - 1)).unwrap_or(3)];
        let method_idx = u.arbitrary().unwrap_or(0);
        let headers = build_headers(&mut u);
        check_response_head_validation(method_idx, status, &headers);
    }
    if mode == 2 || mode == 7 {
        let count = u.int_in_range(1..=48).unwrap_or(8);
        let ops: Vec<_> = (0..count).map(|_| next_driver_op(&mut u)).collect();
        run_driver_sequence(&ops);
    }
    if mode == 3 || mode == 7 {
        let count = u.int_in_range(1..=36).unwrap_or(8);
        let ops: Vec<_> = (0..count).map(|_| next_lifecycle_op(&mut u)).collect();
        run_lifecycle_sequence(&ops);
    }
    if mode == 4 || mode == 7 {
        let cause = next_protocol_cause(&mut u);
        let conn_err = next_conn_error(&mut u);
        let exit = next_driver_exit(&mut u, 0);
        let op = u.arbitrary().unwrap_or(0);
        let retired = u.arbitrary().unwrap_or(false);
        let actual_hdr = u.int_in_range(0..=65536).unwrap_or(0);
        let max_hdr = u.int_in_range(0..=65536).unwrap_or(0);
        let reason = pick_reason(&mut u);
        check_lifecycle_error_handshake_and_request(
            &cause, &conn_err, &exit, op, retired, actual_hdr, max_hdr, &reason,
        );
    }
    if mode == 5 || mode == 7 {
        let count = u.int_in_range(1..=48).unwrap_or(8);
        let ops: Vec<_> = (0..count).map(|_| next_registry_op(&mut u)).collect();
        run_stream_registry_sequence(&ops);
        let body_count = u.int_in_range(1..=24).unwrap_or(6);
        let body_ops: Vec<_> = (0..body_count)
            .map(|_| next_opening_body_op(&mut u))
            .collect();
        run_opening_body_sequence(&body_ops);
    }
    if mode == 6 || mode == 7 {
        let count = u.int_in_range(1..=40).unwrap_or(10);
        let ops: Vec<_> = (0..count).map(|_| next_in_mem_conn_op(&mut u)).collect();
        run_in_memory_h3_connection_sequence(&ops);
    }
});
