use std::collections::VecDeque;

use aioduct::__fuzz::h2_proto::hpack::{Decoder, Encoder, HpackRejection};
use aioduct::__fuzz::h2_proto::hpack_fuzz::{
    FUZZ_ENTRY_OVERHEAD, FUZZ_STATIC_TABLE_LEN, FuzzDynamicTable, fuzz_decode_integer,
    fuzz_decode_string, fuzz_encode_integer, fuzz_entry_size, fuzz_huffman_decode,
    fuzz_huffman_encode, fuzz_huffman_encoded_len, fuzz_static_find_exact, fuzz_static_get,
};
use bytes::Bytes;

use crate::types::*;

// ── Track A implementation ──────────────────────────────────────────────────

/// Fuzz raw HPACK decoding, Huffman codec, integer prefix codec, and string decoding.
pub(crate) fn check_hpack_raw(
    raw: &[u8],
    max_table_size: usize,
    max_header_list_size: usize,
    new_max_allowed: Option<usize>,
) {
    let bounded_table = max_table_size.min(MAX_ENCODER_TABLE_CAP);
    let mut decoder = Decoder::new(bounded_table);
    let mut emitted_size: usize = 0;

    let res = decoder.decode(raw, max_header_list_size, |field| {
        emitted_size =
            emitted_size.saturating_add(fuzz_entry_size(field.name.len(), field.value.len()));
    });
    assert!(decoder.table_size() <= decoder.table_max_size());
    assert!(decoder.table_max_size() <= decoder.max_allowed_table_size());
    match res {
        Ok(()) => assert!(emitted_size <= max_header_list_size),
        Err(HpackRejection::HeaderListTooLarge) => assert!(emitted_size <= max_header_list_size),
        Err(_) => {}
    }

    if let Some(next_max) = new_max_allowed {
        let bounded_next = next_max.min(MAX_ENCODER_TABLE_CAP);
        decoder.set_max_allowed_table_size(bounded_next);
        assert!(decoder.table_max_size() <= bounded_next);
        assert!(decoder.table_size() <= decoder.table_max_size());
        let _ = decoder.decode(raw, max_header_list_size, |_| {});
        assert!(decoder.table_size() <= decoder.table_max_size());
    }

    // Huffman decode/encode parity & invalid EOS/padding rejection.
    if let Ok(decoded) = fuzz_huffman_decode(raw) {
        let mut reencoded = Vec::with_capacity(decoded.len());
        fuzz_huffman_encode(&decoded, &mut reencoded);
        assert_eq!(reencoded.len(), fuzz_huffman_encoded_len(&decoded));
        assert_eq!(fuzz_huffman_decode(&reencoded), Ok(decoded));
    }

    let mut encoded = Vec::with_capacity(raw.len() * 2);
    fuzz_huffman_encode(raw, &mut encoded);
    assert_eq!(encoded.len(), fuzz_huffman_encoded_len(raw));
    assert_eq!(fuzz_huffman_decode(&encoded), Ok(raw.to_vec()));

    // Appending the 30-bit EOS symbol (0x3fffffff << 2 = 0xff, 0xff, 0xff, 0xfc)
    // to any valid Huffman string MUST fail decoding (RFC 7541 §5.2).
    let mut with_eos = encoded.clone();
    with_eos.extend_from_slice(&[0xff, 0xff, 0xff, 0xfc]);
    assert_eq!(
        fuzz_huffman_decode(&with_eos),
        Err(HpackRejection::InvalidHuffman)
    );

    // Appending 0xff (8+ bits of padding) to any valid Huffman string MUST fail.
    let mut with_overlong_pad = encoded;
    with_overlong_pad.push(0xff);
    assert_eq!(
        fuzz_huffman_decode(&with_overlong_pad),
        Err(HpackRejection::InvalidHuffman)
    );

    // Integer prefix codec across all widths 1..=8.
    for prefix in 1..=8 {
        let mut slice = raw;
        if let Ok(value) = fuzz_decode_integer(&mut slice, prefix) {
            let mut buf = Vec::new();
            fuzz_encode_integer(value, prefix, 0x00, &mut buf);
            let mut round = buf.as_slice();
            assert_eq!(fuzz_decode_integer(&mut round, prefix), Ok(value));
            assert!(round.is_empty());
        }
    }

    // String literal decoder on raw input.
    let mut str_slice = raw;
    let _ = fuzz_decode_string(&mut str_slice);
}

/// Fuzz paired HPACK encoder/decoder round-trips, table resizes, and indexing modes.
pub(crate) fn check_hpack_roundtrip(initial_max_table: usize, ops: &[FuzzHpackOp]) {
    let init = initial_max_table.min(MAX_ENCODER_TABLE_CAP);
    let mut encoder = Encoder::new(init);
    let mut decoder = Decoder::new(init);
    let mut protocol_max = init;
    let mut pending_max_increase: Option<usize> = None;

    for op in ops {
        match op {
            FuzzHpackOp::Resize { new_max } => {
                let target = (*new_max as usize).min(MAX_ENCODER_TABLE_CAP);
                encoder.update_max_table_size(*new_max as usize);
                assert!(encoder.table_max_size() <= MAX_ENCODER_TABLE_CAP);
                if target <= protocol_max {
                    decoder.set_max_allowed_table_size(target);
                    protocol_max = target;
                    pending_max_increase = None;
                } else {
                    // When the peer raises SETTINGS_HEADER_TABLE_SIZE, the decoder
                    // allows the new size before decoding the next header block.
                    pending_max_increase = Some(target);
                }
                assert!(encoder.table_size() <= encoder.table_max_size());
                assert!(decoder.table_size() <= decoder.table_max_size());
            }
            FuzzHpackOp::Block {
                fields,
                use_huffman,
            } => {
                encoder = encoder.with_huffman(*use_huffman);
                if let Some(raised) = pending_max_increase.take() {
                    decoder.set_max_allowed_table_size(raised);
                    protocol_max = raised;
                }
                let mut wire = Vec::new();
                encoder.begin_block(&mut wire);
                for f in fields {
                    encoder.encode_field(&f.name, &f.value, f.indexing.into_internal(), &mut wire);
                }

                let mut decoded = Vec::with_capacity(fields.len());
                let res = decoder.decode(&wire, usize::MAX, |field| decoded.push(field));
                assert_eq!(res, Ok(()), "HPACK round-trip failed for encoded block");
                assert_eq!(decoded.len(), fields.len());
                for (expected, actual) in fields.iter().zip(decoded.iter()) {
                    assert_eq!(actual.name.as_ref(), expected.name.as_slice());
                    assert_eq!(actual.value.as_ref(), expected.value.as_slice());
                    if expected.indexing == FuzzHpackIndexing::NeverIndexed {
                        assert!(actual.sensitive, "NeverIndexed lost sensitive flag");
                    }
                }
                assert!(encoder.table_size() <= encoder.table_max_size());
                assert!(decoder.table_size() <= decoder.table_max_size());
                assert!(encoder.table_max_size() <= protocol_max.min(MAX_ENCODER_TABLE_CAP));
            }
        }
    }
}

/// Fuzz HPACK static table consistency and dynamic table FIFO/eviction invariants.
pub(crate) fn check_hpack_static_and_dynamic_table(
    initial_max_size: usize,
    ops: &[FuzzDynTableOp],
) {
    // Verify static table bounds and exact lookup bijection.
    assert_eq!(fuzz_static_get(0), None);
    assert_eq!(fuzz_static_get(FUZZ_STATIC_TABLE_LEN + 1), None);
    for idx in 1..=FUZZ_STATIC_TABLE_LEN {
        let Some((name, value)) = fuzz_static_get(idx) else {
            #[allow(clippy::panic)]
            {
                panic!("missing static table entry at index {idx}");
            }
        };
        assert_eq!(fuzz_static_find_exact(name, value), Some((idx, true)));
    }

    let mut table = FuzzDynamicTable::new(initial_max_size.min(MAX_ENCODER_TABLE_CAP));
    let mut model: VecDeque<(Vec<u8>, Vec<u8>)> = VecDeque::new();

    for op in ops {
        match op {
            FuzzDynTableOp::Insert { name, value } => {
                let added = fuzz_entry_size(name.len(), value.len());
                table.insert(Bytes::copy_from_slice(name), Bytes::copy_from_slice(value));
                if added > table.max_size() {
                    model.clear();
                    assert_eq!(table.len(), 0);
                    assert_eq!(table.size(), 0);
                } else {
                    while model_size(&model).saturating_add(added) > table.max_size() {
                        model.pop_back();
                    }
                    model.push_front((name.clone(), value.clone()));
                }
            }
            FuzzDynTableOp::SetMaxSize { max_size } => {
                let bounded = (*max_size).min(MAX_ENCODER_TABLE_CAP);
                table.set_max_size(bounded);
                while model_size(&model) > bounded {
                    model.pop_back();
                }
            }
            FuzzDynTableOp::Find { name, value } => {
                let expected = linear_find(&model, name, value);
                let got = table.find(name, value);
                assert_eq!(
                    got, expected,
                    "DynamicTable::find diverged from FIFO linear scan"
                );
            }
            FuzzDynTableOp::FindName { name } => {
                let expected = model
                    .iter()
                    .position(|(entry_name, _)| entry_name.as_slice() == name.as_slice());
                let got = table.find_name(name);
                assert_eq!(
                    got, expected,
                    "DynamicTable::find_name diverged from FIFO linear scan"
                );
            }
            FuzzDynTableOp::Get { index } => {
                let got = table.get(*index);
                match model.get(*index) {
                    Some((exp_n, exp_v)) => {
                        assert_eq!(
                            got.map(|(n, v)| (n.as_ref(), v.as_ref())),
                            Some((exp_n.as_slice(), exp_v.as_slice()))
                        );
                    }
                    None => assert!(got.is_none()),
                }
            }
        }

        // Strict FIFO and octet-size invariants after every operation.
        assert!(table.size() <= table.max_size());
        assert_eq!(table.len(), model.len());
        let expected_size = model_size(&model);
        assert_eq!(table.size(), expected_size);
        let mut recomputed: usize = 0;
        for i in 0..table.len() {
            let Some((n, v)) = table.get(i) else {
                #[allow(clippy::panic)]
                {
                    panic!("DynamicTable::get({i}) missing while len={}", table.len());
                }
            };
            recomputed = recomputed.saturating_add(n.len() + v.len() + FUZZ_ENTRY_OVERHEAD);
        }
        assert_eq!(recomputed, table.size());
    }
}

fn model_size(model: &VecDeque<(Vec<u8>, Vec<u8>)>) -> usize {
    model.iter().fold(0usize, |acc, (n, v)| {
        acc.saturating_add(fuzz_entry_size(n.len(), v.len()))
    })
}

fn linear_find(
    model: &VecDeque<(Vec<u8>, Vec<u8>)>,
    name: &[u8],
    value: &[u8],
) -> Option<(usize, bool)> {
    let mut name_match = None;
    for (idx, (entry_name, entry_value)) in model.iter().enumerate() {
        if entry_name.as_slice() == name {
            if entry_value.as_slice() == value {
                return Some((idx, true));
            }
            if name_match.is_none() {
                name_match = Some(idx);
            }
        }
    }
    name_match.map(|idx| (idx, false))
}
