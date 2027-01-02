#![no_main]

mod control_and_qpack;
mod headers_and_stream;
mod types;
mod varint_frame_settings;

use arbitrary::Unstructured;
use control_and_qpack::{
    fuzz_control_and_uni_streams, fuzz_control_structured_sequence, fuzz_qpack_invariants,
};
use headers_and_stream::{
    fuzz_headers_invariants, fuzz_qpack_and_response_stream, fuzz_request_encode_roundtrip,
    fuzz_stream_and_error_invariants,
};
use libfuzzer_sys::fuzz_target;
use types::{FuzzFrameSpec, FuzzSettingSpec, FuzzStreamStep};
use varint_frame_settings::{
    fuzz_frame_invariants, fuzz_settings_invariants, fuzz_varint_invariants,
};

const FRAME_TYPES: &[u64] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d, 0x21, 0x40, 0x41, 0x54, 0x5f,
];

const SETTING_IDS: &[u64] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x21, 0x33, 0x40, 0x5f,
];

const HEADER_NAMES: &[&str] = &[
    ":method",
    ":scheme",
    ":authority",
    ":path",
    ":status",
    "host",
    "content-length",
    "cookie",
    "authorization",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
    "te",
    "set-cookie",
    "content-type",
    "x-custom",
    "X-Upper",
];

const HEADER_VALUES: &[&str] = &[
    "",
    "0",
    "5",
    "0, 0",
    "1, 2",
    "+5",
    "trailers",
    "chunked",
    "close",
    "example.test",
    "other.test",
    "a=1",
    "Bearer tok",
    "text/plain",
    " lead",
    "trail ",
    "bad\r\nval",
];

const URIS: &[&str] = &[
    "https://example.test/path?q=1",
    "https://example.test:443/",
    "https://[::1]:8443/v6",
    "https://alice:pw@example.test/",
    "http://example.test/",
    "ftp://example.test/",
    "*",
    "/relative",
    "https://[unclosed/path",
    "https://example.test:99999/",
    "https://example.test:/",
];

const STATUSES: &[u16] = &[
    100, 101, 102, 103, 200, 204, 205, 206, 304, 400, 404, 500, 600,
];

const ERROR_CODES: &[u64] = &[
    0x21, 0x33, 0x40, 0x100, 0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x107, 0x108, 0x109, 0x10a,
    0x10b, 0x10c, 0x10d, 0x10e, 0x10f, 0x110, 0x200, 0x201, 0x202, 0xdead,
];

fn next_splits(u: &mut Unstructured<'_>) -> Vec<u8> {
    let split_len = u.int_in_range(0..=16).unwrap_or(0);
    u.bytes(split_len)
        .map(|b| b.iter().map(|&x| (x % 16).max(1)).collect())
        .unwrap_or_default()
}

fn next_bytes(u: &mut Unstructured<'_>, max_len: usize, fallback: &[u8]) -> Vec<u8> {
    let len = u.int_in_range(0..=max_len).unwrap_or(0);
    u.bytes(len).unwrap_or(fallback).to_vec()
}

fn next_frame_spec(u: &mut Unstructured<'_>) -> FuzzFrameSpec {
    let frame_type = if u.arbitrary().unwrap_or(true) {
        FRAME_TYPES[u.int_in_range(0..=(FRAME_TYPES.len() - 1)).unwrap_or(0)]
    } else {
        u.arbitrary().unwrap_or(0)
    };
    let len = u.int_in_range(0..=96).unwrap_or(0);
    let payload = u.bytes(len).unwrap_or(&[]).to_vec();
    FuzzFrameSpec {
        frame_type,
        payload,
    }
}

fn next_setting_spec(u: &mut Unstructured<'_>) -> FuzzSettingSpec {
    let id = if u.arbitrary().unwrap_or(true) {
        SETTING_IDS[u.int_in_range(0..=(SETTING_IDS.len() - 1)).unwrap_or(0)]
    } else {
        u.arbitrary().unwrap_or(0)
    };
    let value = match u.int_in_range(0..=4).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => u.int_in_range(0..=65536).unwrap_or(16384),
        _ => u.arbitrary().unwrap_or(0),
    };
    FuzzSettingSpec { id, value }
}

fn next_fields(u: &mut Unstructured<'_>, max_count: usize) -> Vec<(String, String, bool)> {
    let count = u.int_in_range(0..=max_count).unwrap_or(1);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name = if u.arbitrary().unwrap_or(true) {
            HEADER_NAMES[u.int_in_range(0..=(HEADER_NAMES.len() - 1)).unwrap_or(0)].to_owned()
        } else {
            u.arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(24)
                .collect()
        };
        let value = if u.arbitrary().unwrap_or(true) {
            HEADER_VALUES[u.int_in_range(0..=(HEADER_VALUES.len() - 1)).unwrap_or(0)].to_owned()
        } else {
            u.arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(48)
                .collect()
        };
        let sensitive = u.arbitrary().unwrap_or(false);
        out.push((name, value, sensitive));
    }
    out
}

fn next_stream_step(u: &mut Unstructured<'_>) -> FuzzStreamStep {
    match u.int_in_range(0..=9).unwrap_or(0) {
        0 => FuzzStreamStep::RawFrame(next_frame_spec(u)),
        1 => FuzzStreamStep::Interim(u.arbitrary().unwrap_or(0)),
        2 => FuzzStreamStep::FinalHead {
            status: u.arbitrary().unwrap_or(0),
            headers: next_fields(u, 4),
        },
        3 => {
            let len = u.int_in_range(0..=64).unwrap_or(4);
            FuzzStreamStep::Data(u.bytes(len).unwrap_or(&[]).to_vec())
        }
        4 => FuzzStreamStep::EmptyData,
        5 => FuzzStreamStep::Trailers(next_fields(u, 4)),
        6 => FuzzStreamStep::Grease {
            slot: u.arbitrary().unwrap_or(0),
            len: u.int_in_range(0..=64).unwrap_or(0),
        },
        7 => FuzzStreamStep::ReservedH2(u.arbitrary().unwrap_or(0)),
        8 => {
            let len = u.int_in_range(0..=8).unwrap_or(0);
            FuzzStreamStep::PushPromise(u.bytes(len).unwrap_or(&[]).to_vec())
        }
        _ => FuzzStreamStep::ControlFrame(u.arbitrary().unwrap_or(0)),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let track = data[0] % 8;
    let rest = &data[1..];
    let mut u = Unstructured::new(rest);
    let splits = next_splits(&mut u);

    if track == 0 || track == 7 {
        let count = u.int_in_range(0..=16).unwrap_or(4);
        let vals: Vec<u64> = (0..count).map(|_| u.arbitrary().unwrap_or(0)).collect();
        let widths: Vec<u8> = (0..count).map(|_| u.arbitrary().unwrap_or(0)).collect();
        let payload = next_bytes(&mut u, 512, rest);
        fuzz_varint_invariants(&vals, &widths, &payload, &splits);
    }
    if track == 1 || track == 7 {
        let count = u.int_in_range(0..=12).unwrap_or(3);
        let frames: Vec<_> = (0..count).map(|_| next_frame_spec(&mut u)).collect();
        let payload = next_bytes(&mut u, 512, rest);
        fuzz_frame_invariants(&frames, &payload, &splits);
    }
    if track == 2 || track == 7 {
        let count = u.int_in_range(0..=12).unwrap_or(3);
        let entries: Vec<_> = (0..count).map(|_| next_setting_spec(&mut u)).collect();
        let payload = next_bytes(&mut u, 256, rest);
        let local_max: u64 = u.arbitrary().unwrap_or(16384);
        fuzz_settings_invariants(&entries, &payload, local_max);
    }
    if track == 3 || track == 7 {
        let count = u.int_in_range(0..=12).unwrap_or(3);
        let frames: Vec<_> = (0..count).map(|_| next_frame_spec(&mut u)).collect();
        let flood_mode: u8 = u.arbitrary().unwrap_or(0);
        let raw = next_bytes(&mut u, 512, rest);
        fuzz_control_structured_sequence(&frames, &splits, flood_mode);
        fuzz_control_and_uni_streams(&raw, &splits);
    }
    if track == 4 || track == 7 {
        let fields = next_fields(&mut u, 10);
        let raw_section = next_bytes(&mut u, 512, rest);
        let raw_enc = next_bytes(&mut u, 128, &[]);
        let raw_dec = next_bytes(&mut u, 128, &[]);
        let max_hdr: u64 = u.int_in_range(0..=32768).unwrap_or(16384);
        let opened: u64 = u.int_in_range(0..=16).unwrap_or(0);
        let table_idx: u8 = u.arbitrary().unwrap_or(0);
        fuzz_qpack_invariants(
            &fields,
            &raw_section,
            &raw_enc,
            &raw_dec,
            max_hdr,
            opened,
            table_idx,
        );
    }
    if track == 5 || track == 7 {
        let method_idx: u8 = u.arbitrary().unwrap_or(0);
        let uri = if u.arbitrary().unwrap_or(true) {
            URIS[u.int_in_range(0..=(URIS.len() - 1)).unwrap_or(0)].to_owned()
        } else {
            u.arbitrary::<String>()
                .unwrap_or_default()
                .chars()
                .take(64)
                .collect()
        };
        let status = if u.arbitrary().unwrap_or(true) {
            STATUSES[u.int_in_range(0..=(STATUSES.len() - 1)).unwrap_or(4)]
        } else {
            u.int_in_range(100..=999).unwrap_or(200)
        };
        let req_headers = next_fields(&mut u, 8);
        let resp_fields = next_fields(&mut u, 8);
        let exact_len = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| u.int_in_range(0..=1024).unwrap_or(0));
        let max_hdr: u64 = u.int_in_range(0..=32768).unwrap_or(16384);
        fuzz_headers_invariants(
            method_idx,
            &uri,
            status,
            &req_headers,
            &resp_fields,
            exact_len,
            max_hdr,
        );
        fuzz_request_encode_roundtrip(&req_headers);
    }
    if track == 6 || track == 7 {
        let method_idx: u8 = u.arbitrary().unwrap_or(0);
        let max_hdr: u64 = u.int_in_range(0..=32768).unwrap_or(16384);
        let count = u.int_in_range(0..=12).unwrap_or(3);
        let steps: Vec<_> = (0..count).map(|_| next_stream_step(&mut u)).collect();
        let err_code = if u.arbitrary().unwrap_or(true) {
            ERROR_CODES[u.int_in_range(0..=(ERROR_CODES.len() - 1)).unwrap_or(0)]
        } else {
            u.arbitrary().unwrap_or(0x100)
        };
        let flood_mode: u8 = u.arbitrary().unwrap_or(0);
        let raw = next_bytes(&mut u, 512, rest);
        fuzz_stream_and_error_invariants(
            method_idx, max_hdr, &steps, &splits, err_code, flood_mode,
        );
        fuzz_qpack_and_response_stream(method_idx, max_hdr, &raw, &splits);
    }
});
