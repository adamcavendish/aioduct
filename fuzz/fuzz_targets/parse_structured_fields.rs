#![no_main]

use aioduct::__fuzz::structured_fields::{
    check_dictionary_roundtrip, check_item_roundtrip, check_list_roundtrip,
    parse_dictionary_serialized, parse_item_serialized, parse_list_serialized,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_MEMBERS: usize = 6;
const MAX_INNER_ITEMS: usize = 5;
const MAX_PARAMS: usize = 4;

const KEY_START: &[u8] = b"abcdefghijklmnopqrstuvwxyz*";
const KEY_TAIL: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-.*";
const TOKEN_START: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz*";
const TOKEN_TAIL: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~:/";
const STRING_CHARS: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !#$%&'()*+,-./:;<=>?@[]^_`{|}~\"\\";
const B64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const OWS_CHOICES: &[&str] = &["", " ", "\t", " \t "];
const SP_CHOICES: &[&str] = &["", " ", "   "];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_structured_fields(data);
    fuzz_generated_structured_fields(data);
});

fn fuzz_raw_structured_fields(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        assert_all_roundtrips(text);
    }

    let lossy = String::from_utf8_lossy(data);
    assert_all_roundtrips(&lossy);
}

fn assert_all_roundtrips(input: &str) {
    if let Err(err) = check_dictionary_roundtrip(input) {
        panic!("dictionary round-trip invariant failed: {err}");
    }
    if let Err(err) = check_list_roundtrip(input) {
        panic!("list round-trip invariant failed: {err}");
    }
    if let Err(err) = check_item_roundtrip(input) {
        panic!("item round-trip invariant failed: {err}");
    }
}

fn fuzz_generated_structured_fields(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. Valid Item with arbitrary leading/trailing SP and parameters.
    let Ok(item) = gen_item(&mut u) else {
        return;
    };
    let Ok(lead_sp) = choose(&mut u, SP_CHOICES) else {
        return;
    };
    let Ok(trail_sp) = choose(&mut u, SP_CHOICES) else {
        return;
    };
    let padded_item = format!("{lead_sp}{item}{trail_sp}");
    let serialized_item = parse_item_serialized(&padded_item)
        .unwrap_or_else(|| panic!("valid generated item rejected: {padded_item:?}"));
    let base_item = parse_item_serialized(&item)
        .unwrap_or_else(|| panic!("valid generated item rejected: {item:?}"));
    assert_eq!(serialized_item, base_item, "SP trimming changed item AST");
    assert_all_roundtrips(&padded_item);

    // 2. Valid List (Items and Inner Lists) with OWS around commas.
    let Ok(list_len) = u.int_in_range(0..=MAX_MEMBERS) else {
        return;
    };
    let mut list_wire = String::new();
    list_wire.push_str(lead_sp);
    for idx in 0..list_len {
        if idx > 0 {
            let Ok(ows_l) = choose(&mut u, OWS_CHOICES) else {
                return;
            };
            let Ok(ows_r) = choose(&mut u, OWS_CHOICES) else {
                return;
            };
            list_wire.push_str(ows_l);
            list_wire.push(',');
            list_wire.push_str(ows_r);
        }
        let Ok(member) = gen_item_or_inner_list(&mut u) else {
            return;
        };
        list_wire.push_str(&member);
    }
    list_wire.push_str(trail_sp);
    let _ = parse_list_serialized(&list_wire)
        .unwrap_or_else(|| panic!("valid generated list rejected: {list_wire:?}"));
    assert_all_roundtrips(&list_wire);

    // 3. Valid Dictionary with duplicate-key overwrites and omitted boolean-true values.
    let Ok(dict_len) = u.int_in_range(0..=MAX_MEMBERS) else {
        return;
    };
    let mut dict_wire = String::new();
    dict_wire.push_str(lead_sp);
    let mut keys: Vec<String> = Vec::with_capacity(dict_len);
    for idx in 0..dict_len {
        if idx > 0 {
            let Ok(ows_l) = choose(&mut u, OWS_CHOICES) else {
                return;
            };
            let Ok(ows_r) = choose(&mut u, OWS_CHOICES) else {
                return;
            };
            dict_wire.push_str(ows_l);
            dict_wire.push(',');
            dict_wire.push_str(ows_r);
        }
        // Occasionally reuse an earlier key to exercise last-wins overwrite semantics.
        let key = if !keys.is_empty() && u.arbitrary::<bool>().unwrap_or(false) {
            let Ok(prev_idx) = u.int_in_range(0..=keys.len() - 1) else {
                return;
            };
            keys[prev_idx].clone()
        } else {
            let Ok(k) = gen_key(&mut u) else {
                return;
            };
            keys.push(k.clone());
            k
        };
        dict_wire.push_str(&key);
        if u.arbitrary::<bool>().unwrap_or(false) {
            let Ok(params) = gen_parameters(&mut u) else {
                return;
            };
            dict_wire.push_str(&params);
        } else {
            dict_wire.push('=');
            let Ok(member) = gen_item_or_inner_list(&mut u) else {
                return;
            };
            dict_wire.push_str(&member);
        }
    }
    dict_wire.push_str(trail_sp);
    let _ = parse_dictionary_serialized(&dict_wire)
        .unwrap_or_else(|| panic!("valid generated dictionary rejected: {dict_wire:?}"));
    assert_all_roundtrips(&dict_wire);

    // 4. Negative invariants: invalid constructs MUST be rejected.
    if let Ok(ctl) = u.int_in_range(0u8..=0x1f) {
        let ctl_char = char::from(ctl);
        let bad_str = format!("\"abc{ctl_char}def\"");
        assert!(
            parse_item_serialized(&bad_str).is_none(),
            "CTL byte 0x{ctl:02x} in String must fail"
        );
        let bad_disp = format!("%\"abc{ctl_char}def\"");
        assert!(
            parse_item_serialized(&bad_disp).is_none(),
            "CTL byte 0x{ctl:02x} in Display String must fail"
        );
    }

    assert!(parse_item_serialized(&format!("\t{item}")).is_none());
    assert!(parse_item_serialized(&format!("{item}\t")).is_none());
    assert!(parse_list_serialized("(a\tb)").is_none());
    assert!(parse_item_serialized("1000000000000000").is_none());
    assert!(parse_item_serialized("1000000000000.0").is_none());
    assert!(parse_item_serialized("1.0000").is_none());
    assert!(parse_item_serialized(":AQI\n:").is_none());
}

fn gen_item_or_inner_list(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    if u.arbitrary::<bool>()? {
        gen_inner_list(u)
    } else {
        gen_item(u)
    }
}

fn gen_inner_list(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let count = u.int_in_range(0..=MAX_INNER_ITEMS)?;
    let mut out = String::from("(");
    out.push_str(choose(u, SP_CHOICES)?);
    for idx in 0..count {
        if idx > 0 {
            let spaces = u.int_in_range(1..=3)?;
            for _ in 0..spaces {
                out.push(' ');
            }
        }
        out.push_str(&gen_item(u)?);
    }
    out.push_str(choose(u, SP_CHOICES)?);
    out.push(')');
    out.push_str(&gen_parameters(u)?);
    Ok(out)
}

fn gen_item(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let mut out = gen_bare_item(u)?;
    out.push_str(&gen_parameters(u)?);
    Ok(out)
}

fn gen_parameters(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let count = u.int_in_range(0..=MAX_PARAMS)?;
    let mut out = String::new();
    let mut keys: Vec<String> = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(';');
        out.push_str(choose(u, SP_CHOICES)?);
        let key = if !keys.is_empty() && u.arbitrary::<bool>()? {
            let idx = u.int_in_range(0..=keys.len() - 1)?;
            keys[idx].clone()
        } else {
            let k = gen_key(u)?;
            keys.push(k.clone());
            k
        };
        out.push_str(&key);
        if u.arbitrary::<bool>()? {
            out.push('=');
            out.push_str(&gen_bare_item(u)?);
        }
    }
    Ok(out)
}

fn gen_bare_item(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    match u.int_in_range(0u8..=7)? {
        // Integer (up to 15 digits, optional leading sign & leading zeros).
        0 => {
            let neg = u.arbitrary::<bool>()?;
            let digits = u.int_in_range(1..=15)?;
            let mut out = String::with_capacity(digits + usize::from(neg));
            if neg {
                out.push('-');
            }
            for _ in 0..digits {
                out.push(char::from(b'0' + u.int_in_range(0u8..=9)?));
            }
            Ok(out)
        }
        // Decimal (<=12 integer digits, 1..=3 fractional digits).
        1 => {
            let neg = u.arbitrary::<bool>()?;
            let int_digits = u.int_in_range(1..=12)?;
            let frac_digits = u.int_in_range(1..=3)?;
            let mut out = String::with_capacity(int_digits + frac_digits + 2);
            if neg {
                out.push('-');
            }
            for _ in 0..int_digits {
                out.push(char::from(b'0' + u.int_in_range(0u8..=9)?));
            }
            out.push('.');
            for _ in 0..frac_digits {
                out.push(char::from(b'0' + u.int_in_range(0u8..=9)?));
            }
            Ok(out)
        }
        // String with proper \" and \\ escaping.
        2 => {
            let len = u.int_in_range(0..=16)?;
            let mut out = String::with_capacity(len + 2);
            out.push('"');
            for _ in 0..len {
                let ch = char::from(STRING_CHARS[u.int_in_range(0..=STRING_CHARS.len() - 1)?]);
                if ch == '"' || ch == '\\' {
                    out.push('\\');
                }
                out.push(ch);
            }
            out.push('"');
            Ok(out)
        }
        // Token.
        3 => {
            let first = TOKEN_START[u.int_in_range(0..=TOKEN_START.len() - 1)?];
            let tail_len = u.int_in_range(0..=12)?;
            let mut out = String::with_capacity(1 + tail_len);
            out.push(char::from(first));
            for _ in 0..tail_len {
                out.push(char::from(
                    TOKEN_TAIL[u.int_in_range(0..=TOKEN_TAIL.len() - 1)?],
                ));
            }
            Ok(out)
        }
        // Byte Sequence (padded, unpadded, or non-zero pad bits).
        4 => {
            let raw_len = u.int_in_range(0..=16)?;
            let raw = u.bytes(raw_len)?;
            let mut encoded = encode_base64_for_fuzz(raw, u.arbitrary::<bool>()?);
            if u.arbitrary::<bool>()? {
                encoded = encoded.trim_end_matches('=').to_owned();
            }
            Ok(format!(":{encoded}:"))
        }
        // Boolean.
        5 => Ok(if u.arbitrary::<bool>()? { "?1" } else { "?0" }.to_owned()),
        // Date.
        6 => {
            let neg = u.arbitrary::<bool>()?;
            let digits = u.int_in_range(1..=15)?;
            let mut out = String::with_capacity(digits + 2);
            out.push('@');
            if neg {
                out.push('-');
            }
            for _ in 0..digits {
                out.push(char::from(b'0' + u.int_in_range(0u8..=9)?));
            }
            Ok(out)
        }
        // Display String (arbitrary valid UTF-8 with RFC 9651 lowercase %xx encoding).
        _ => {
            const SAMPLES: &[&str] = &["a", " ", "\"", "%", "\\", "\0", "\x1f", "\x7f", "ü", "🦀"];
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let count = u.int_in_range(0..=8)?;
            let mut out = String::from("%\"");
            for _ in 0..count {
                let sample = SAMPLES[u.int_in_range(0..=SAMPLES.len() - 1)?];
                for byte in sample.bytes() {
                    if matches!(byte, b'%' | b'"' | 0x00..=0x1f | 0x7f..=0xff)
                        || u.arbitrary::<bool>()?
                    {
                        out.push('%');
                        out.push(char::from(HEX[(byte >> 4) as usize]));
                        out.push(char::from(HEX[(byte & 0x0f) as usize]));
                    } else {
                        out.push(char::from(byte));
                    }
                }
            }
            out.push('"');
            Ok(out)
        }
    }
}

fn encode_base64_for_fuzz(bytes: &[u8], set_nonzero_pad_bit: bool) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(B64_ALPHABET[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(B64_ALPHABET[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            let mut idx2 = ((triple >> 6) & 0x3f) as usize;
            if chunk.len() == 2 && set_nonzero_pad_bit {
                idx2 |= 0x01;
            }
            out.push(char::from(B64_ALPHABET[idx2]));
        } else {
            if set_nonzero_pad_bit {
                let mut idx1 = ((triple >> 12) & 0x3f) as usize;
                idx1 |= 0x01;
                out.pop();
                out.push(char::from(B64_ALPHABET[idx1]));
            }
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_ALPHABET[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn gen_key(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let first = KEY_START[u.int_in_range(0..=KEY_START.len() - 1)?];
    let tail_len = u.int_in_range(0..=8)?;
    let mut out = String::with_capacity(1 + tail_len);
    out.push(char::from(first));
    for _ in 0..tail_len {
        out.push(char::from(
            KEY_TAIL[u.int_in_range(0..=KEY_TAIL.len() - 1)?],
        ));
    }
    Ok(out)
}

fn choose<'a>(u: &mut Unstructured<'_>, choices: &[&'a str]) -> arbitrary::Result<&'a str> {
    let idx = u.int_in_range(0..=choices.len() - 1)?;
    Ok(choices[idx])
}
