#![no_main]

use aioduct::__fuzz::h3_proto::control::{UniStreamHeaderDecoder, UniStreamKind};
use aioduct::__fuzz::h3_proto::frame::{
    CONTROL_STREAM_TYPE, PUSH_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE,
};
use arbitrary::Unstructured;
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;

/// RFC 9114 §6.2.1 control unidirectional stream type (`0x00`).
const H3_CONTROL_STREAM_TYPE: u64 = CONTROL_STREAM_TYPE;
/// RFC 9114 §6.2.2 push unidirectional stream type (`0x01`).
const H3_PUSH_STREAM_TYPE: u64 = PUSH_STREAM_TYPE;
/// RFC 9204 §4.2 QPACK encoder unidirectional stream type (`0x02`).
const H3_QPACK_ENCODER_STREAM_TYPE: u64 = QPACK_ENCODER_STREAM_TYPE;
/// RFC 9204 §4.2 QPACK decoder unidirectional stream type (`0x03`).
const H3_QPACK_DECODER_STREAM_TYPE: u64 = QPACK_DECODER_STREAM_TYPE;

#[inline]
const fn is_push_stream_type(stream_type: u64) -> bool {
    matches!(UniStreamKind::from_wire(stream_type), UniStreamKind::Push)
}

fn uni_stream_kind_wire(kind: UniStreamKind) -> u64 {
    match kind {
        UniStreamKind::Control => CONTROL_STREAM_TYPE,
        UniStreamKind::Push => PUSH_STREAM_TYPE,
        UniStreamKind::QpackEncoder => QPACK_ENCODER_STREAM_TYPE,
        UniStreamKind::QpackDecoder => QPACK_DECODER_STREAM_TYPE,
        UniStreamKind::Unknown(raw) => raw,
    }
}

#[derive(Clone, Copy, Debug)]
struct FuzzUniStreamSniffer {
    decoder: Option<UniStreamHeaderDecoder>,
    done: bool,
}

impl FuzzUniStreamSniffer {
    const fn reading() -> Self {
        Self {
            decoder: Some(UniStreamHeaderDecoder::new()),
            done: false,
        }
    }

    const fn off() -> Self {
        Self {
            decoder: None,
            done: false,
        }
    }

    const fn is_done(&self) -> bool {
        self.done
    }

    fn observe(&mut self, chunk: &[u8]) -> Option<u64> {
        if self.done || chunk.is_empty() {
            return None;
        }
        let decoder = self.decoder.as_mut()?;
        let mut bytes = Bytes::copy_from_slice(chunk);
        let kind = decoder.decode(&mut bytes)?;
        self.done = true;
        Some(uni_stream_kind_wire(kind))
    }
}

fn check_chunk_independence(data: &[u8], chunk_sizes: &[usize]) -> Result<Option<u64>, String> {
    let mut whole = FuzzUniStreamSniffer::reading();
    let whole_out = whole.observe(data);
    if whole_out.is_some() && whole.observe(data).is_some() {
        return Err("decoder emitted a second stream type after whole-buffer feed".to_owned());
    }

    let mut split = FuzzUniStreamSniffer::reading();
    let mut off = FuzzUniStreamSniffer::off();
    let mut split_out: Option<u64> = None;
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < data.len() {
        let size = chunk_sizes.get(idx).copied().unwrap_or(1);
        idx += 1;
        let end = offset.saturating_add(size).min(data.len());
        let slice = &data[offset..end];
        if off.observe(slice).is_some() {
            return Err("disabled decoder unexpectedly emitted a stream type".to_owned());
        }
        if let Some(val) = split.observe(slice) {
            if split_out.is_some() {
                return Err("split decoder emitted stream type more than once".to_owned());
            }
            split_out = Some(val);
        }
        offset = end;
    }
    if split.observe(&[]).is_some() || off.observe(&[]).is_some() {
        return Err("empty chunk emitted a stream type".to_owned());
    }
    if whole_out != split_out {
        return Err(format!(
            "chunk independence mismatch: whole={whole_out:?}, split={split_out:?}"
        ));
    }
    if whole.is_done() != split.is_done() {
        return Err(format!(
            "done state mismatch: whole={}, split={}",
            whole.is_done(),
            split.is_done()
        ));
    }
    if whole_out.is_some() != whole.is_done() {
        return Err("is_done() disagreed with decoded result".to_owned());
    }
    Ok(whole_out)
}

const MAX_INPUT_LEN: usize = 1024;
const MAX_QUIC_VARINT: u64 = (1u64 << 62) - 1;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_uni_stream(data);
    fuzz_structured_uni_stream(data);
});

/// Independent RFC 9000 §16 QUIC variable-length integer reference oracle.
fn reference_decode_quic_varint(data: &[u8]) -> Option<(u64, usize)> {
    let &first = data.first()?;
    let width = 1usize << (first >> 6);
    if data.len() < width {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &data[1..width] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, width))
}

/// Encode `value` into a QUIC variable-length integer of the requested `width`
/// (1, 2, 4, or 8 bytes), including non-minimal encodings when `width` exceeds
/// the minimum width required for `value`.
fn encode_quic_varint(value: u64, width: usize) -> Vec<u8> {
    match width {
        1 => {
            assert!(value < (1u64 << 6));
            vec![value as u8]
        }
        2 => {
            assert!(value < (1u64 << 14));
            let mut bytes = (value as u16).to_be_bytes();
            bytes[0] |= 0x40;
            bytes.to_vec()
        }
        4 => {
            assert!(value < (1u64 << 30));
            let mut bytes = (value as u32).to_be_bytes();
            bytes[0] |= 0x80;
            bytes.to_vec()
        }
        8 => {
            assert!(value <= MAX_QUIC_VARINT);
            let mut bytes = value.to_be_bytes();
            bytes[0] |= 0xc0;
            bytes.to_vec()
        }
        other => panic!("invalid QUIC varint width {other}"),
    }
}

fn gen_chunk_sizes(u: &mut Unstructured<'_>, total_len: usize) -> Vec<usize> {
    let count = u.int_in_range(0usize..=16).unwrap_or(0);
    let mut sizes = Vec::with_capacity(count);
    for _ in 0..count {
        let size = u.int_in_range(0usize..=total_len.min(12)).unwrap_or(1);
        sizes.push(size);
    }
    sizes
}

fn fuzz_raw_uni_stream(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let splits = gen_chunk_sizes(&mut u, data.len());

    // 1. Chunking-independence oracle across arbitrary splits and 1-byte splits.
    let actual = check_chunk_independence(data, &splits)
        .expect("UniStreamHeaderDecoder chunk independence failed");
    let byte_by_byte = check_chunk_independence(data, &[1; 16])
        .expect("UniStreamHeaderDecoder 1-byte chunk independence failed");
    assert_eq!(actual, byte_by_byte);

    // 2. Match against RFC 9000 §16 reference decoder.
    let expected = reference_decode_quic_varint(data).map(|(val, _)| val);
    assert_eq!(
        actual, expected,
        "decoded varint mismatch for raw bytes {data:x?}"
    );

    if let Some(stream_type) = actual {
        assert!(stream_type <= MAX_QUIC_VARINT);
        assert_eq!(
            is_push_stream_type(stream_type),
            stream_type == H3_PUSH_STREAM_TYPE
        );
    }
}

fn fuzz_structured_uni_stream(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // Pick a structured stream-type value covering Control, Push, QPACK, GREASE,
    // boundaries, and arbitrary 62-bit unknown types.
    let Ok(kind) = u.int_in_range(0u8..=8) else {
        return;
    };
    let value: u64 = match kind {
        0 => H3_CONTROL_STREAM_TYPE,
        1 => H3_PUSH_STREAM_TYPE,
        2 => H3_QPACK_ENCODER_STREAM_TYPE,
        3 => H3_QPACK_DECODER_STREAM_TYPE,
        4 => {
            // RFC 9114 §6.2 GREASE stream type: 0x1f * N + 0x21.
            let n = u.int_in_range(0u64..=100_000).unwrap_or(0);
            0x1f * n + 0x21
        }
        5 => u.int_in_range(0u64..=63).unwrap_or(63),
        6 => u.int_in_range(64u64..=16_383).unwrap_or(16_383),
        7 => u
            .int_in_range(16_384u64..=1_073_741_823)
            .unwrap_or(1_073_741_823),
        _ => u
            .int_in_range(0u64..=MAX_QUIC_VARINT)
            .unwrap_or(MAX_QUIC_VARINT),
    };

    // Choose any valid encoding width (minimal or non-minimal per RFC 9000 §16).
    let min_width = if value < (1u64 << 6) {
        1
    } else if value < (1u64 << 14) {
        2
    } else if value < (1u64 << 30) {
        4
    } else {
        8
    };
    let candidate_widths: &[usize] = match min_width {
        1 => &[1, 2, 4, 8],
        2 => &[2, 4, 8],
        4 => &[4, 8],
        _ => &[8],
    };
    let width = candidate_widths[u.int_in_range(0..=candidate_widths.len() - 1).unwrap_or(0)];

    let mut wire = encode_quic_varint(value, width);
    let trail_len = u.int_in_range(0usize..=24).unwrap_or(0);
    for _ in 0..trail_len {
        wire.push(u.arbitrary::<u8>().unwrap_or(0xaa));
    }

    let splits = gen_chunk_sizes(&mut u, wire.len());
    let decoded = check_chunk_independence(&wire, &splits)
        .expect("structured varint chunk independence failed");
    assert_eq!(
        decoded,
        Some(value),
        "expected {value:#x} (width={width}) from wire {wire:x?}"
    );
    assert_eq!(is_push_stream_type(value), value == H3_PUSH_STREAM_TYPE);

    // Early EOF: any strict prefix of the encoded varint must remain undecided (`None`)
    // and `!is_done()`.
    for prefix_len in 0..width {
        let mut sniffer = FuzzUniStreamSniffer::reading();
        assert_eq!(sniffer.observe(&wire[..prefix_len]), None);
        assert!(
            !sniffer.is_done(),
            "sniffer marked done on truncated prefix len={prefix_len} < width={width}"
        );
        // Completing the remaining bytes emits the exact value once.
        assert_eq!(sniffer.observe(&wire[prefix_len..]), Some(value));
        assert!(sniffer.is_done());
        assert_eq!(sniffer.observe(&[0x01, 0x02]), None);
    }

    // Off state never emits regardless of input.
    let mut off = FuzzUniStreamSniffer::off();
    assert_eq!(off.observe(&wire), None);
    assert!(!off.is_done());
}
