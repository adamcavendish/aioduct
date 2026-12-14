#![no_main]

use aioduct::AioductError;
use aioduct::sse::{SseDecoder, SseEvent, SseMessage};
use arbitrary::Unstructured;
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_GENERATED_BLOCKS: usize = 8;
const MAX_FIELDS_PER_BLOCK: usize = 8;
const MAX_VALUE_LEN: usize = 32;

const TEXT_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.:/\t";
const EVENT_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_.: ";
const ID_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_.: ";
const LINE_ENDINGS: &[&[u8]] = &[b"\n", b"\r\n", b"\r"];
const INVALID_RETRIES: &[&str] = &[
    "",
    "abc",
    "-100",
    "+100",
    "3.14",
    " 100",
    "\t100",
    "100 ",
    "18446744073709551616",
    "99999999999999999999999999",
];

#[derive(Debug, PartialEq, Eq)]
enum DecodedItem {
    Event(SseEvent),
    TooLarge(usize),
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_sse(data);
    fuzz_structured_sse(data);
});

fn fuzz_raw_sse(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let random_splits = gen_chunk_sizes(&mut u, data.len());

    // Default limit (512 KiB > MAX_INPUT_LEN): verify panic-freedom, field
    // invariants, and exact chunk-boundary invariance across split patterns.
    assert_chunk_invariance(data, 512 * 1024, &random_splits);

    // Unlimited payload mode (`0`).
    let (unlimited_events, unlimited_id, unlimited_rem) = decode_one_shot(data, 0);
    let (default_events, default_id, default_rem) = decode_one_shot(data, 512 * 1024);
    assert_eq!(unlimited_events, default_events);
    assert_eq!(unlimited_id, default_id);
    assert_eq!(unlimited_rem, default_rem);

    // Small payload limits exercise `SseEventTooLarge`, `DrainingOversized`,
    // partial BOM holding, and split-CRLF recovery.
    let small_limit = u.int_in_range(1..=64).unwrap_or(16);
    assert_chunk_invariance(data, small_limit, &random_splits);
    assert_chunk_invariance(data, 1, &random_splits);
}

fn assert_chunk_invariance(data: &[u8], max_payload_size: usize, random_splits: &[usize]) {
    let (one_shot, one_shot_id, one_shot_rem) = decode_one_shot(data, max_payload_size);
    assert_event_invariants(&one_shot, &one_shot_id);

    for chunk_size in [1usize, 2] {
        let (chunked, chunked_id, chunked_rem) =
            decode_fixed_chunks(data, chunk_size, max_payload_size);
        assert_eq!(
            chunked, one_shot,
            "event mismatch for chunk_size={chunk_size}, limit={max_payload_size}"
        );
        assert_eq!(
            chunked_id, one_shot_id,
            "last_event_id mismatch for chunk_size={chunk_size}, limit={max_payload_size}"
        );
        assert_eq!(
            chunked_rem, one_shot_rem,
            "trailing buffer mismatch for chunk_size={chunk_size}, limit={max_payload_size}"
        );
    }

    let (split_events, split_id, split_rem) =
        decode_variable_chunks(data, random_splits, max_payload_size);
    assert_eq!(
        split_events, one_shot,
        "event mismatch for random splits {random_splits:?}, limit={max_payload_size}"
    );
    assert_eq!(
        split_id, one_shot_id,
        "last_event_id mismatch for random splits {random_splits:?}, limit={max_payload_size}"
    );
    assert_eq!(
        split_rem, one_shot_rem,
        "trailing buffer mismatch for random splits {random_splits:?}, limit={max_payload_size}"
    );
}

fn assert_event_invariants(events: &[DecodedItem], final_last_event_id: &str) {
    assert!(
        !final_last_event_id.contains('\0'),
        "decoder last_event_id must never contain NUL"
    );
    for item in events {
        if let DecodedItem::Event(SseEvent::Message(msg)) = item {
            assert!(
                !msg.event.is_empty(),
                "dispatched SSE message event type must never be empty (WHATWG §9.2.6)"
            );
            assert!(
                !msg.last_event_id.contains('\0'),
                "dispatched SSE message last_event_id must never contain NUL"
            );
        }
    }
}

fn fuzz_structured_sse(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(block_count) = u.int_in_range(1..=MAX_GENERATED_BLOCKS) else {
        return;
    };

    let mut wire = Vec::new();
    if u.arbitrary::<bool>().unwrap_or(false) {
        wire.extend_from_slice(b"\xef\xbb\xbf");
    }

    let leading_blanks = u.int_in_range(0..=3).unwrap_or(0);
    for _ in 0..leading_blanks {
        append_blank_line(&mut wire, &mut u);
    }

    let mut expected_events: Vec<DecodedItem> = Vec::new();
    let mut expected_last_event_id = String::new();

    for _ in 0..block_count {
        let Ok(field_count) = u.int_in_range(0..=MAX_FIELDS_PER_BLOCK) else {
            return;
        };

        let mut event_type = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        let mut has_data = false;
        let mut block_id: Option<String> = None;
        let mut block_retry: Option<u64> = None;

        for _ in 0..field_count {
            let Ok(kind) = u.int_in_range(0u8..=7) else {
                return;
            };
            match kind {
                0 => {
                    // Comment line.
                    let Ok(text) = gen_string(&mut u, TEXT_ALPHABET, 0..=MAX_VALUE_LEN) else {
                        return;
                    };
                    wire.push(b':');
                    wire.extend_from_slice(text.as_bytes());
                }
                1 => {
                    // `data` field (including empty, colon-less, tabs, leading spaces, NUL).
                    let Ok(mut val) = gen_string(&mut u, TEXT_ALPHABET, 0..=MAX_VALUE_LEN) else {
                        return;
                    };
                    if u.arbitrary::<bool>().unwrap_or(false) {
                        val.push('\0');
                    }
                    has_data = true;
                    data_lines.push(val.clone());
                    write_field(&mut wire, "data", &val, &mut u);
                }
                2 => {
                    // `event` field (non-empty or empty; empty must reset to default `"message"`).
                    let val = if u.arbitrary::<bool>().unwrap_or(false) {
                        String::new()
                    } else {
                        let Ok(s) = gen_string(&mut u, EVENT_ALPHABET, 1..=16) else {
                            return;
                        };
                        s
                    };
                    event_type.clone_from(&val);
                    write_field(&mut wire, "event", &val, &mut u);
                }
                3 => {
                    // Valid `id` field (no NUL; empty resets `last_event_id`).
                    let val = if u.arbitrary::<bool>().unwrap_or(false) {
                        String::new()
                    } else {
                        let Ok(s) = gen_string(&mut u, ID_ALPHABET, 1..=16) else {
                            return;
                        };
                        s
                    };
                    block_id = Some(val.clone());
                    write_field(&mut wire, "id", &val, &mut u);
                }
                4 => {
                    // Invalid `id` field containing NUL (must be ignored).
                    let Ok(prefix) = gen_string(&mut u, ID_ALPHABET, 0..=8) else {
                        return;
                    };
                    let Ok(suffix) = gen_string(&mut u, ID_ALPHABET, 0..=8) else {
                        return;
                    };
                    let val = format!("{prefix}\0{suffix}");
                    write_field(&mut wire, "id", &val, &mut u);
                }
                5 => {
                    // Valid `retry` field.
                    let Ok(ms) = u.arbitrary::<u64>() else {
                        return;
                    };
                    block_retry = Some(ms);
                    let val = if u.arbitrary::<bool>().unwrap_or(false) {
                        format!("00{ms}")
                    } else {
                        ms.to_string()
                    };
                    write_field(&mut wire, "retry", &val, &mut u);
                }
                6 => {
                    // Invalid or overflowing `retry` field (must be ignored without clobbering).
                    let idx = u.int_in_range(0..=INVALID_RETRIES.len() - 1).unwrap_or(0);
                    let val = INVALID_RETRIES[idx];
                    write_field(&mut wire, "retry", val, &mut u);
                }
                _ => {
                    // Unknown field (must be ignored).
                    let Ok(val) = gen_string(&mut u, TEXT_ALPHABET, 0..=16) else {
                        return;
                    };
                    write_field(&mut wire, "x-unknown", &val, &mut u);
                }
            }
            wire.extend_from_slice(pick_line_ending(&mut u));
        }

        // Blank line terminates the block and dispatches.
        append_blank_line(&mut wire, &mut u);

        if let Some(id_val) = block_id {
            expected_last_event_id = id_val;
        }
        if has_data {
            let dispatched_event = if event_type.is_empty() {
                "message".to_owned()
            } else {
                event_type
            };
            expected_events.push(DecodedItem::Event(SseEvent::Message(SseMessage {
                event: dispatched_event,
                data: data_lines.join("\n"),
                last_event_id: expected_last_event_id.clone().into(),
            })));
        } else if let Some(ms) = block_retry {
            expected_events.push(DecodedItem::Event(SseEvent::Retry(ms)));
        }
    }

    // Optional incomplete trailing event before EOF (must neither dispatch nor
    // update `last_event_id`).
    let has_incomplete_tail = u.arbitrary::<bool>().unwrap_or(false);
    if has_incomplete_tail {
        wire.extend_from_slice(b"id: uncommitted");
        wire.extend_from_slice(pick_line_ending(&mut u));
        wire.extend_from_slice(b"data: trailing-without-blank-line");
        if u.arbitrary::<bool>().unwrap_or(false) {
            wire.extend_from_slice(pick_line_ending(&mut u));
        }
    }

    let (one_shot, one_shot_id, one_shot_rem) = decode_one_shot(&wire, 0);
    assert_eq!(one_shot, expected_events, "structured one-shot mismatch");
    assert_eq!(
        one_shot_id, expected_last_event_id,
        "structured one-shot last_event_id mismatch"
    );
    if !has_incomplete_tail {
        assert!(
            one_shot_rem.is_empty(),
            "complete structured stream left buffered bytes: {one_shot_rem:?}"
        );
    }

    let splits = gen_chunk_sizes(&mut u, wire.len());
    assert_chunk_invariance(&wire, 0, &splits);
}

fn write_field(wire: &mut Vec<u8>, name: &str, value: &str, u: &mut Unstructured<'_>) {
    wire.extend_from_slice(name.as_bytes());
    if value.is_empty() {
        match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => {}
            1 => wire.push(b':'),
            _ => wire.extend_from_slice(b": "),
        }
        return;
    }

    wire.push(b':');
    // Always insert the optional single U+0020 space when `value` itself starts
    // with a space so the parser strips our separator and preserves `value`.
    if value.starts_with(' ') || u.arbitrary::<bool>().unwrap_or(true) {
        wire.push(b' ');
    }
    wire.extend_from_slice(value.as_bytes());
}

fn pick_line_ending(u: &mut Unstructured<'_>) -> &'static [u8] {
    let idx = u.int_in_range(0..=LINE_ENDINGS.len() - 1).unwrap_or(0);
    LINE_ENDINGS[idx]
}

fn append_blank_line(wire: &mut Vec<u8>, u: &mut Unstructured<'_>) {
    // A bare CR followed immediately by LF merges into a single CRLF per WHATWG §9.2.5.
    if wire.ends_with(b"\r") {
        let eol: &[u8] = if u.arbitrary::<bool>().unwrap_or(false) {
            b"\r\n"
        } else {
            b"\r"
        };
        wire.extend_from_slice(eol);
    } else {
        wire.extend_from_slice(pick_line_ending(u));
    }
}

fn gen_string(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=alphabet.len() - 1)?;
        out.push(char::from(alphabet[idx]));
    }
    Ok(out)
}

fn gen_chunk_sizes(u: &mut Unstructured<'_>, total_len: usize) -> Vec<usize> {
    let mut splits = Vec::new();
    let mut remaining = total_len;
    while remaining > 0 {
        let max_step = remaining.min(17);
        let step = u.int_in_range(1..=max_step).unwrap_or(remaining);
        splits.push(step);
        remaining -= step;
    }
    splits
}

fn classify(result: Result<SseEvent, AioductError>) -> DecodedItem {
    match result {
        Ok(event) => DecodedItem::Event(event),
        Err(AioductError::SseEventTooLarge { limit_bytes }) => DecodedItem::TooLarge(limit_bytes),
        Err(other) => panic!("unexpected SseDecoder error variant: {other}"),
    }
}

fn decode_one_shot(data: &[u8], max_payload_size: usize) -> (Vec<DecodedItem>, String, Vec<u8>) {
    let mut decoder = SseDecoder::with_max_payload_size(max_payload_size);
    let mut buf = BytesMut::from(data);
    let mut events = Vec::new();
    while let Some(item) = decoder.decode(&mut buf) {
        events.push(classify(item));
    }
    (events, decoder.last_event_id().to_string(), buf.to_vec())
}

fn decode_fixed_chunks(
    data: &[u8],
    chunk_size: usize,
    max_payload_size: usize,
) -> (Vec<DecodedItem>, String, Vec<u8>) {
    let mut decoder = SseDecoder::with_max_payload_size(max_payload_size);
    let mut buf = BytesMut::new();
    let mut events = Vec::new();
    for chunk in data.chunks(chunk_size) {
        buf.extend_from_slice(chunk);
        while let Some(item) = decoder.decode(&mut buf) {
            events.push(classify(item));
        }
    }
    (events, decoder.last_event_id().to_string(), buf.to_vec())
}

fn decode_variable_chunks(
    data: &[u8],
    splits: &[usize],
    max_payload_size: usize,
) -> (Vec<DecodedItem>, String, Vec<u8>) {
    let mut decoder = SseDecoder::with_max_payload_size(max_payload_size);
    let mut buf = BytesMut::new();
    let mut events = Vec::new();
    let mut offset = 0;
    for &step in splits {
        let end = (offset + step).min(data.len());
        buf.extend_from_slice(&data[offset..end]);
        offset = end;
        while let Some(item) = decoder.decode(&mut buf) {
            events.push(classify(item));
        }
    }
    if offset < data.len() {
        buf.extend_from_slice(&data[offset..]);
        while let Some(item) = decoder.decode(&mut buf) {
            events.push(classify(item));
        }
    }
    (events, decoder.last_event_id().to_string(), buf.to_vec())
}
