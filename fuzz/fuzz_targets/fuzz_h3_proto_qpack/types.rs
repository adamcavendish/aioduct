use aioduct::__fuzz::h3_proto::qpack::{Indexing, encode_empty_prefix, encode_field_line};
use aioduct::__fuzz::h3_proto::varint::{self, MAX_VARINT};
use http::Method;

/// Structured HTTP/3 frame spec for `frame.rs` and `control.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct FuzzFrameSpec {
    pub frame_type: u64,
    pub payload: Vec<u8>,
}

/// Structured HTTP/3 `SETTINGS` entry spec for `settings.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub struct FuzzSettingSpec {
    pub id: u64,
    pub value: u64,
}

/// Structured response stream event for `stream.rs` fuzzing.
#[derive(Clone, Debug)]
#[allow(missing_docs)]
pub enum FuzzStreamStep {
    RawFrame(FuzzFrameSpec),
    Interim(u16),
    FinalHead {
        status: u16,
        headers: Vec<(String, String, bool)>,
    },
    Data(Vec<u8>),
    EmptyData,
    Trailers(Vec<(String, String, bool)>),
    Grease {
        slot: u8,
        len: u16,
    },
    ReservedH2(u8),
    PushPromise(Vec<u8>),
    ControlFrame(u8),
}

pub(crate) fn push_frame(out: &mut Vec<u8>, frame_type: u64, payload: &[u8]) {
    let clamped_type = frame_type.min(MAX_VARINT);
    let _ = varint::encode_vec(clamped_type, out);
    let _ = varint::encode_vec(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

pub(crate) fn encode_varint_bytes(value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    let _ = varint::encode_vec(value.min(MAX_VARINT), &mut out);
    out
}

pub(crate) fn encode_non_minimal_varint(value: u64, width_idx: u8) -> Vec<u8> {
    let val = value.min(MAX_VARINT);
    let width = match width_idx % 4 {
        0 => 1usize,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if width == 1 && val < (1u64 << 6) {
        return vec![val as u8];
    }
    if width <= 2 && val < (1u64 << 14) {
        return ((val as u16) | 0x4000).to_be_bytes().to_vec();
    }
    if width <= 4 && val < (1u64 << 30) {
        return ((val as u32) | 0x8000_0000).to_be_bytes().to_vec();
    }
    (val | 0xc000_0000_0000_0000).to_be_bytes().to_vec()
}

pub(crate) fn encode_qpack_fields(fields: &[(String, String, bool)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_empty_prefix(&mut out);
    for (name, value, sensitive) in fields.iter().take(24) {
        let indexing = if *sensitive {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(&mut out, name.as_bytes(), value.as_bytes(), indexing);
    }
    out
}

pub(crate) fn method_from_idx(idx: u8) -> Method {
    match idx % 6 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        4 => Method::DELETE,
        _ => Method::CONNECT,
    }
}
