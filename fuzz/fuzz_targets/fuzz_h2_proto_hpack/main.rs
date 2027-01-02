#![no_main]
#![forbid(unsafe_code)]

mod client;
mod frames_headers;
mod hpack;
mod types;

use crate::client::{check_flow_control_invariants, run_h2_client_sequence};
use crate::frames_headers::{
    check_frame_roundtrips, check_frames_raw, check_headers_invariants, check_settings_invariants,
};
use crate::hpack::{check_hpack_raw, check_hpack_roundtrip, check_hpack_static_and_dynamic_table};
use crate::types::{
    FuzzClientConfig, FuzzClientOp, FuzzDynTableOp, FuzzFlowControlOp, FuzzFrameEncodeOp,
    FuzzH2Method, FuzzHeaderField, FuzzHpackField, FuzzHpackIndexing, FuzzHpackOp,
    FuzzRequestHeaderSpec,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const HEADER_NAMES: &[&[u8]] = &[
    b":status",
    b":method",
    b":scheme",
    b":authority",
    b":path",
    b":protocol",
    b"content-length",
    b"content-type",
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
    b"http2-settings",
    b"te",
    b"authorization",
    b"cookie",
    b"set-cookie",
    b"host",
    b"etag",
    b"trailer",
    b"x-checksum",
    b"x-bad:colon",
    b"accept-encoding",
    b"x-custom",
    b"X-Upper",
];

const HEADER_VALUES: &[&[u8]] = &[
    b"",
    b"200",
    b"204",
    b"205",
    b"304",
    b"100",
    b"101",
    b"404",
    b"999",
    b"0",
    b"5",
    b"10",
    b"5, 5",
    b"5, 6",
    b"0, 0",
    b"999999999999999999999999",
    b"trailers",
    b"trailers, trailers",
    b"a=1",
    b"b=2",
    b"example.com",
    b"other.example:8443",
    b"gzip, deflate",
    b"text/plain",
    b"websocket",
    b" close, x-custom",
    b" leading",
    b"trailing ",
    b"bad\r\nval",
];

const SCHEMES: &[&str] = &["http", "https", "ws"];
const AUTHORITIES: &[&str] = &[
    "example.com",
    "example.com:8443",
    "example.com:80",
    "example.com:443",
    "[::1]:8080",
    "user@example.com",
    "example.com:",
    "",
];
const PATHS: &[&str] = &["/", "/index.html", "/api?a=1", "*", ""];
const PROTOCOLS: &[&str] = &["websocket", "connect-udp", "h3"];

const SETTING_IDS: &[u16] = &[
    0x0001, // HEADER_TABLE_SIZE
    0x0002, // ENABLE_PUSH
    0x0003, // MAX_CONCURRENT_STREAMS
    0x0004, // INITIAL_WINDOW_SIZE
    0x0005, // MAX_FRAME_SIZE
    0x0006, // MAX_HEADER_LIST_SIZE
    0x0008, // ENABLE_CONNECT_PROTOCOL
    0x0009, // unknown
    0x00ff, // unknown
];

fn pick<'a, T>(u: &mut Unstructured<'_>, items: &'a [T]) -> &'a T {
    let idx = u.int_in_range(0..=(items.len() - 1)).unwrap_or(0);
    &items[idx]
}

fn pick_bytes(u: &mut Unstructured<'_>, max_len: usize) -> Vec<u8> {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    u.bytes(len).unwrap_or(&[]).to_vec()
}

fn pick_method(u: &mut Unstructured<'_>) -> FuzzH2Method {
    match u.int_in_range(0..=7).unwrap_or(0) {
        0 => FuzzH2Method::Get,
        1 => FuzzH2Method::Head,
        2 => FuzzH2Method::Post,
        3 => FuzzH2Method::Put,
        4 => FuzzH2Method::Patch,
        5 => FuzzH2Method::Delete,
        6 => FuzzH2Method::Options,
        _ => FuzzH2Method::Connect,
    }
}

fn pick_indexing(u: &mut Unstructured<'_>) -> FuzzHpackIndexing {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzHpackIndexing::Incremental,
        1 => FuzzHpackIndexing::Without,
        _ => FuzzHpackIndexing::NeverIndexed,
    }
}

fn pick_header_field(u: &mut Unstructured<'_>) -> FuzzHeaderField {
    let name = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        pick_bytes(u, 32)
    } else {
        (*pick(u, HEADER_NAMES)).to_vec()
    };
    let value = if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        pick_bytes(u, 64)
    } else {
        (*pick(u, HEADER_VALUES)).to_vec()
    };
    FuzzHeaderField {
        name,
        value,
        sensitive: u.arbitrary().unwrap_or(false),
    }
}

fn pick_table_size(u: &mut Unstructured<'_>) -> u32 {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => 0,
        1 => 32,
        2 => 64,
        3 => 256,
        4 => 4_096,
        5 => 65_536,
        _ => u.arbitrary().unwrap_or(4_096),
    }
}

fn pick_setting_entry(u: &mut Unstructured<'_>) -> (u16, u32) {
    let id = *pick(u, SETTING_IDS);
    let value = match u.int_in_range(0..=7).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 16_383,
        4 => 16_384,
        5 => 65_535,
        6 => 0x7fff_ffff,
        _ => u.arbitrary().unwrap_or(0),
    };
    (id, value)
}

fn pick_window_value(u: &mut Unstructured<'_>) -> u32 {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 16_384,
        3 => 65_535,
        4 => 1_048_576,
        5 => 0x7fff_ffff,
        _ => u.arbitrary().unwrap_or(65_535),
    }
}

fn pick_burst_repeat(u: &mut Unstructured<'_>, min: u16, max: u16, fallback: u16) -> u16 {
    if u.int_in_range(0..=7).unwrap_or(1) == 0 {
        u.int_in_range(min..=max).unwrap_or(fallback)
    } else {
        1
    }
}

fn run_track_a(u: &mut Unstructured<'_>) {
    let raw = pick_bytes(u, 256);
    let max_table = pick_table_size(u) as usize;
    let max_list = match u.int_in_range(0..=4).unwrap_or(3) {
        0 => 0,
        1 => 32,
        2 => 128,
        3 => 4_096,
        _ => usize::MAX,
    };
    let next_max = u
        .arbitrary::<bool>()
        .unwrap_or(false)
        .then(|| pick_table_size(u) as usize);
    check_hpack_raw(&raw, max_table, max_list, next_max);

    let op_count = u.int_in_range(1..=12).unwrap_or(4);
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        let op = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => FuzzHpackOp::Resize {
                new_max: pick_table_size(u),
            },
            _ => {
                let field_count = u.int_in_range(0..=8).unwrap_or(2);
                let mut fields = Vec::with_capacity(field_count);
                for _ in 0..field_count {
                    let hf = pick_header_field(u);
                    fields.push(FuzzHpackField {
                        name: hf.name,
                        value: hf.value,
                        indexing: pick_indexing(u),
                    });
                }
                FuzzHpackOp::Block {
                    fields,
                    use_huffman: u.arbitrary().unwrap_or(true),
                }
            }
        };
        ops.push(op);
    }
    check_hpack_roundtrip(max_table, &ops);

    let dyn_count = u.int_in_range(0..=64).unwrap_or(8);
    let mut dyn_ops = Vec::with_capacity(dyn_count);
    for _ in 0..dyn_count {
        if u.is_empty() {
            break;
        }
        let op = match u.int_in_range(0..=4).unwrap_or(0) {
            0 => {
                let hf = pick_header_field(u);
                FuzzDynTableOp::Insert {
                    name: hf.name,
                    value: hf.value,
                }
            }
            1 => FuzzDynTableOp::SetMaxSize {
                max_size: pick_table_size(u) as usize,
            },
            2 => {
                let hf = pick_header_field(u);
                FuzzDynTableOp::Find {
                    name: hf.name,
                    value: hf.value,
                }
            }
            3 => {
                let hf = pick_header_field(u);
                FuzzDynTableOp::FindName { name: hf.name }
            }
            _ => FuzzDynTableOp::Get {
                index: u.int_in_range(0..=32).unwrap_or(0),
            },
        };
        dyn_ops.push(op);
    }
    check_hpack_static_and_dynamic_table(max_table, &dyn_ops);
}

fn run_track_b(u: &mut Unstructured<'_>) {
    let raw = pick_bytes(u, 512);
    let chunk_sizes = pick_bytes(u, 16);
    check_frames_raw(&raw, &chunk_sizes);

    let enc_count = u.int_in_range(0..=10).unwrap_or(4);
    let mut enc_ops = Vec::with_capacity(enc_count);
    for _ in 0..enc_count {
        let op = match u.int_in_range(0..=7).unwrap_or(0) {
            0 => {
                let n = u.int_in_range(0..=8).unwrap_or(2);
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    entries.push(pick_setting_entry(u));
                }
                FuzzFrameEncodeOp::Settings(entries)
            }
            1 => FuzzFrameEncodeOp::SettingsAck,
            2 => FuzzFrameEncodeOp::HeadersBlock {
                stream_id: u.arbitrary().unwrap_or(1),
                block: pick_bytes(u, 256),
                end_stream: u.arbitrary().unwrap_or(false),
                max_frame_size: u.int_in_range(16_384..=32_768).unwrap_or(16_384),
            },
            3 => FuzzFrameEncodeOp::Data {
                stream_id: u.arbitrary().unwrap_or(1),
                data: pick_bytes(u, 256),
                end_stream: u.arbitrary().unwrap_or(false),
            },
            4 => FuzzFrameEncodeOp::RstStream {
                stream_id: u.arbitrary().unwrap_or(1),
                reason_code: u.arbitrary().unwrap_or(0),
            },
            5 => FuzzFrameEncodeOp::Ping {
                ack: u.arbitrary().unwrap_or(false),
                payload: u.arbitrary().unwrap_or([0; 8]),
            },
            6 => FuzzFrameEncodeOp::WindowUpdate {
                stream_id: u.arbitrary().unwrap_or(0),
                increment: pick_window_value(u),
            },
            _ => FuzzFrameEncodeOp::GoAway {
                last_stream_id: u.arbitrary().unwrap_or(0),
                reason_code: u.arbitrary().unwrap_or(0),
            },
        };
        enc_ops.push(op);
    }
    check_frame_roundtrips(&enc_ops);

    let init_n = u.int_in_range(0..=8).unwrap_or(2);
    let mut initial = Vec::with_capacity(init_n);
    for _ in 0..init_n {
        initial.push(pick_setting_entry(u));
    }
    let upd_n = u.int_in_range(0..=5).unwrap_or(2);
    let mut updates = Vec::with_capacity(upd_n);
    for _ in 0..upd_n {
        let m = u.int_in_range(0..=6).unwrap_or(2);
        let mut entries = Vec::with_capacity(m);
        for _ in 0..m {
            entries.push(pick_setting_entry(u));
        }
        updates.push(entries);
    }
    check_settings_invariants(&initial, &updates);

    let req_hdr_n = u.int_in_range(0..=6).unwrap_or(2);
    let mut req_headers = Vec::with_capacity(req_hdr_n);
    for _ in 0..req_hdr_n {
        req_headers.push(pick_header_field(u));
    }
    let req_spec = FuzzRequestHeaderSpec {
        method: pick_method(u),
        scheme: u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| (*pick(u, SCHEMES)).to_owned()),
        authority: u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| (*pick(u, AUTHORITIES)).to_owned()),
        path: u
            .arbitrary::<bool>()
            .unwrap_or(true)
            .then(|| (*pick(u, PATHS)).to_owned()),
        protocol: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| (*pick(u, PROTOCOLS)).to_owned()),
        http1_version: u.arbitrary().unwrap_or(false),
        exact_body_len: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.arbitrary().unwrap_or(0)),
        empty_headers_only: u.arbitrary().unwrap_or(false),
        headers: req_headers,
    };
    let resp_n = u.int_in_range(0..=8).unwrap_or(3);
    let mut resp_fields = Vec::with_capacity(resp_n);
    for _ in 0..resp_n {
        resp_fields.push(pick_header_field(u));
    }
    let tr_n = u.int_in_range(0..=6).unwrap_or(2);
    let mut tr_fields = Vec::with_capacity(tr_n);
    for _ in 0..tr_n {
        tr_fields.push(pick_header_field(u));
    }
    let max_list = match u.int_in_range(0..=3).unwrap_or(2) {
        0 => 0,
        1 => 64,
        2 => 16 * 1024,
        _ => usize::MAX,
    };
    check_headers_invariants(
        &req_spec,
        &resp_fields,
        &tr_fields,
        u.arbitrary().unwrap_or(false),
        u.arbitrary().unwrap_or(false),
        max_list,
    );
}

fn run_track_c(u: &mut Unstructured<'_>) {
    let init_win = pick_window_value(u);
    let fc_n = u.int_in_range(0..=20).unwrap_or(6);
    let mut fc_ops = Vec::with_capacity(fc_n);
    for _ in 0..fc_n {
        let op = match u.int_in_range(0..=9).unwrap_or(0) {
            0 => FuzzFlowControlOp::SendConsume(pick_window_value(u)),
            1 => FuzzFlowControlOp::SendIncrease(pick_window_value(u)),
            2 => {
                let delta = match u.int_in_range(0..=4).unwrap_or(0) {
                    0 => -65_535,
                    1 => 0,
                    2 => 65_535,
                    3 => i64::from(0x7fff_ffff),
                    _ => u.arbitrary().unwrap_or(0),
                };
                FuzzFlowControlOp::SendInitialDelta(delta)
            }
            3 => FuzzFlowControlOp::RecvRecord(pick_window_value(u)),
            4 => FuzzFlowControlOp::RecvRelease(pick_window_value(u)),
            5 => FuzzFlowControlOp::RecvSetTarget(pick_window_value(u)),
            6 => FuzzFlowControlOp::RecvGrowLocalSettings(pick_window_value(u)),
            7 => FuzzFlowControlOp::AdvanceMs(u.int_in_range(0..=500).unwrap_or(100)),
            8 => FuzzFlowControlOp::BdpRecordData(match u.int_in_range(0..=3).unwrap_or(0) {
                0 => 0,
                1 => 16_384,
                2 => 1_048_576,
                _ => u.arbitrary().unwrap_or(32_768),
            }),
            _ => FuzzFlowControlOp::BdpPingAck {
                match_last: u.arbitrary().unwrap_or(true),
                payload: u.arbitrary().unwrap_or([0; 8]),
            },
        };
        fc_ops.push(op);
    }
    check_flow_control_invariants(init_win, &fc_ops);

    let cfg = FuzzClientConfig {
        initial_stream_window_size: pick_window_value(u),
        initial_connection_window_size: pick_window_value(u),
        max_frame_size: u.int_in_range(16_384..=65_536).unwrap_or(16_384),
        max_header_list_size: match u.int_in_range(0..=3).unwrap_or(2) {
            0 => 64,
            1 => 256,
            2 => 16_384,
            _ => 65_536,
        },
        max_send_buf_size: match u.int_in_range(0..=3).unwrap_or(2) {
            0 => 1,
            1 => 64,
            2 => 16_384,
            _ => 65_536,
        },
        max_concurrent_reset_streams: u.int_in_range(0..=8).unwrap_or(4),
        adaptive_window: u.arbitrary().unwrap_or(true),
        keep_alive_interval_ms: u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(1..=200).unwrap_or(50)),
        keep_alive_timeout_ms: u.int_in_range(1..=500).unwrap_or(100),
        keep_alive_while_idle: u.arbitrary().unwrap_or(false),
        start_near_stream_id_limit: u.int_in_range(0..=7).unwrap_or(1) == 0,
    };

    let op_n = u.int_in_range(1..=96).unwrap_or(16);
    let mut ops = Vec::with_capacity(op_n);
    for _ in 0..op_n {
        if u.is_empty() {
            break;
        }
        let op = match u.int_in_range(0..=20).unwrap_or(0) {
            0 | 1 => {
                let h_n = u.int_in_range(0..=4).unwrap_or(1);
                let mut headers = Vec::with_capacity(h_n);
                for _ in 0..h_n {
                    headers.push(pick_header_field(u));
                }
                FuzzClientOp::OpenRequest {
                    method: pick_method(u),
                    scheme: (*pick(u, SCHEMES)).to_owned(),
                    authority: (*pick(u, AUTHORITIES)).to_owned(),
                    path: (*pick(u, PATHS)).to_owned(),
                    extended_connect_protocol: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| (*pick(u, PROTOCOLS)).to_owned()),
                    end_stream: u.arbitrary().unwrap_or(true),
                    exact_body_len: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=1024).unwrap_or(0)),
                    headers,
                }
            }
            2 => FuzzClientOp::SendData {
                stream_idx: u.arbitrary().unwrap_or(0),
                data: pick_bytes(u, 256),
                end_stream: u.arbitrary().unwrap_or(false),
            },
            3 => {
                let t_n = u.int_in_range(0..=3).unwrap_or(1);
                let mut trailers = Vec::with_capacity(t_n);
                for _ in 0..t_n {
                    trailers.push(pick_header_field(u));
                }
                FuzzClientOp::SendTrailers {
                    stream_idx: u.arbitrary().unwrap_or(0),
                    trailers,
                }
            }
            4 => FuzzClientOp::ResetStream {
                stream_idx: u.arbitrary().unwrap_or(0),
                upload_error: u.arbitrary().unwrap_or(false),
            },
            5 => FuzzClientOp::ReleaseRecv {
                stream_idx: u.arbitrary().unwrap_or(0),
                bytes: pick_window_value(u),
            },
            6 => FuzzClientOp::AdvanceOutgoing {
                drain_all: u.arbitrary().unwrap_or(true),
                max_bytes: u.int_in_range(0..=1024).unwrap_or(64),
            },
            7 => FuzzClientOp::Tick {
                advance_ms: u.int_in_range(0..=35_000).unwrap_or(100),
            },
            8 => FuzzClientOp::BeginGracefulShutdown,
            9 => FuzzClientOp::FeedEof,
            10 => FuzzClientOp::ServerRawBytes {
                bytes: pick_bytes(u, 64),
                chunk_size: u.int_in_range(0..=16).unwrap_or(0),
            },
            11 => {
                let n = match u.int_in_range(0..=5).unwrap_or(1) {
                    0 => u.int_in_range(64..=80).unwrap_or(65),
                    _ => u.int_in_range(0..=12).unwrap_or(1),
                };
                let mut entries = Vec::with_capacity(n);
                let fill_entry = pick_setting_entry(u);
                for _ in 0..n {
                    if u.is_empty() {
                        entries.push(fill_entry);
                    } else {
                        entries.push(pick_setting_entry(u));
                    }
                }
                FuzzClientOp::ServerSettings {
                    ack: u.arbitrary().unwrap_or(false),
                    entries,
                    chunk_size: u.int_in_range(0..=16).unwrap_or(0),
                }
            }
            12 | 13 => {
                let structured = u.arbitrary().unwrap_or(true);
                let fields = if structured {
                    let n = u.int_in_range(1..=5).unwrap_or(2);
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(pick_header_field(u));
                    }
                    v
                } else {
                    Vec::new()
                };
                FuzzClientOp::ServerHeaders {
                    stream_id: u.int_in_range(0..=19).unwrap_or(0),
                    end_stream: u.arbitrary().unwrap_or(false),
                    end_headers: u.arbitrary().unwrap_or(true),
                    pad_len: u
                        .arbitrary::<bool>()
                        .unwrap_or(false)
                        .then(|| u.int_in_range(0..=16).unwrap_or(0)),
                    with_priority: u.arbitrary().unwrap_or(false),
                    fields,
                    raw_fragment: pick_bytes(u, 32),
                    chunk_size: u.int_in_range(0..=16).unwrap_or(0),
                }
            }
            14 => FuzzClientOp::ServerContinuation {
                stream_id: u.int_in_range(0..=19).unwrap_or(0),
                end_headers: u.arbitrary().unwrap_or(true),
                fragment: pick_bytes(u, 64),
                chunk_size: u.int_in_range(0..=16).unwrap_or(0),
                repeat: pick_burst_repeat(u, 32, 40, 34) as u8,
            },
            15 => FuzzClientOp::ServerData {
                stream_id: u.int_in_range(0..=19).unwrap_or(0),
                end_stream: u.arbitrary().unwrap_or(false),
                pad_len: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.int_in_range(0..=16).unwrap_or(0)),
                data: pick_bytes(u, 256),
                chunk_size: u.int_in_range(0..=16).unwrap_or(0),
                repeat: pick_burst_repeat(u, 64, 270, 260),
            },
            16 => FuzzClientOp::ServerWindowUpdate {
                stream_id: u.int_in_range(0..=19).unwrap_or(0),
                increment: pick_window_value(u),
                repeat: pick_burst_repeat(u, 64, 80, 68) as u8,
            },
            17 => FuzzClientOp::ServerPing {
                ack: u.arbitrary().unwrap_or(false),
                payload: u.arbitrary().unwrap_or([0; 8]),
                ack_last_client_ping: u.arbitrary().unwrap_or(true),
                repeat: pick_burst_repeat(u, 64, 270, 260),
            },
            18 => FuzzClientOp::ServerRstStream {
                stream_id: u.int_in_range(0..=19).unwrap_or(0),
                error_code: u.arbitrary().unwrap_or(0),
                repeat: pick_burst_repeat(u, 64, 80, 68) as u8,
            },
            19 => FuzzClientOp::ServerGoAway {
                last_stream_id: u.int_in_range(0..=19).unwrap_or(0),
                error_code: u.arbitrary().unwrap_or(0),
                debug_data: pick_bytes(u, 320),
            },
            20 => match u.int_in_range(0..=2).unwrap_or(0) {
                0 => FuzzClientOp::ServerPushPromise {
                    stream_id: u.int_in_range(0..=19).unwrap_or(1),
                    payload: pick_bytes(u, 16),
                },
                1 => FuzzClientOp::ServerPriority {
                    stream_id: u.int_in_range(0..=19).unwrap_or(1),
                    payload: pick_bytes(u, 8),
                },
                _ => FuzzClientOp::ServerUnknown {
                    frame_type: u.int_in_range(0x0a..=0xff).unwrap_or(0x0a),
                    stream_id: u.int_in_range(0..=19).unwrap_or(0),
                    payload: pick_bytes(u, 16),
                },
            },
            _ => FuzzClientOp::BeginGracefulShutdown,
        };
        ops.push(op);
    }
    run_h2_client_sequence(cfg, &ops);
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }
    let mut u = Unstructured::new(data);
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => run_track_a(&mut u),
        1 => run_track_b(&mut u),
        2 => run_track_c(&mut u),
        _ => {
            run_track_a(&mut u);
            run_track_b(&mut u);
            run_track_c(&mut u);
        }
    }
});
