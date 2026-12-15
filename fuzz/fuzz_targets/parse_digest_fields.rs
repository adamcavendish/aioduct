#![no_main]

use aioduct::__fuzz::digest_fields::{
    check_byte_sequence_member, check_dictionary_roundtrip, compute_sha256, encode_base64,
    has_content_digest, verify_sha256_content_digest,
};
use aioduct::message_signatures::MessageSignatureError;
use aioduct::{
    CONTENT_DIGEST, insert_sha256_content_digest, sha256_content_digest_value,
    sha256_content_digest_value_from_digest,
};
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_RAW_LINES: usize = 8;
const MAX_BODY_LEN: usize = 256;
const MAX_EXTRA_MEMBERS: usize = 4;

const KEY_START_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz*";
const KEY_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_.-*";
const SF_STRING_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 -._~/:;=\"\\";

const OTHER_ALGORITHMS: &[&str] = &[
    "sha-512",
    "md5",
    "sha",
    "unixsum",
    "unixcksum",
    "adler",
    "crc32c",
    "blake2b-256",
    "x-custom",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_digest_fields(data);
    fuzz_structured_digest_fields(data);
});

fn fuzz_raw_digest_fields(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let dict_res = check_dictionary_roundtrip(text);
        assert!(
            dict_res.is_ok(),
            "structured dictionary round-trip invariant failed: {dict_res:?}"
        );

        let bs_res = check_byte_sequence_member(text);
        assert!(
            bs_res.is_ok(),
            "byte sequence member invariant failed: {bs_res:?}"
        );
    }

    let mut sections = data.splitn(2, |byte| *byte == 0);
    let header_block = sections.next().unwrap_or_default();
    let body = sections.next().unwrap_or(b"hello");
    let content_digest_name = HeaderName::from_static(CONTENT_DIGEST);

    // Single-line header check.
    if let Ok(hv) = HeaderValue::from_bytes(header_block) {
        let mut single = HeaderMap::new();
        single.append(content_digest_name.clone(), hv);
        assert!(has_content_digest(&single));
        let _ = verify_sha256_content_digest(&single, body);
    }

    // Multi-line header check.
    let mut multi = HeaderMap::new();
    let mut inserted = 0usize;
    for line in header_block
        .split(|byte| *byte == b'\n')
        .take(MAX_RAW_LINES)
    {
        if let Ok(hv) = HeaderValue::from_bytes(line) {
            multi.append(content_digest_name.clone(), hv);
            inserted += 1;
        }
    }
    assert_eq!(has_content_digest(&multi), inserted > 0);
    let res = verify_sha256_content_digest(&multi, body);
    if inserted == 0 {
        assert!(
            matches!(res, Err(MessageSignatureError::MissingHeader(_))),
            "empty HeaderMap must return MissingHeader, got {res:?}"
        );
    }
}

fn fuzz_structured_digest_fields(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(body_len) = u.int_in_range(0..=MAX_BODY_LEN) else {
        return;
    };
    let Ok(body_slice) = u.bytes(body_len) else {
        return;
    };
    let body = body_slice.to_vec();

    // 1. Verify sha256_content_digest_value and insert_sha256_content_digest round-trip.
    let digest = compute_sha256(&body);
    let hv_from_body =
        sha256_content_digest_value(&body).expect("SHA-256 digest HeaderValue must succeed");
    let hv_from_digest = sha256_content_digest_value_from_digest(digest)
        .expect("precomputed SHA-256 digest HeaderValue must succeed");
    assert_eq!(hv_from_body, hv_from_digest);

    let mut direct_headers = HeaderMap::new();
    insert_sha256_content_digest(&mut direct_headers, &body)
        .expect("insert_sha256_content_digest must succeed");
    assert!(has_content_digest(&direct_headers));
    assert!(
        verify_sha256_content_digest(&direct_headers, &body).is_ok(),
        "inserted Content-Digest must verify against original body"
    );

    // Flipping a single bit (or appending 1 byte for empty body) must trigger ContentDigestMismatch.
    let mut mutated_body = body.clone();
    if let Some(first) = mutated_body.first_mut() {
        *first ^= 0x01;
    } else {
        mutated_body.push(0x00);
    }
    assert!(
        matches!(
            verify_sha256_content_digest(&direct_headers, &mutated_body),
            Err(MessageSignatureError::ContentDigestMismatch)
        ),
        "mutated body must fail with ContentDigestMismatch"
    );

    // 2. Build multi-algorithm RFC 9530 Content-Digest dictionaries with extra SF parameters.
    let Ok(extra_count) = u.int_in_range(0..=MAX_EXTRA_MEMBERS) else {
        return;
    };
    let mut extra_members = Vec::with_capacity(extra_count);
    for _ in 0..extra_count {
        let Ok(alg_idx) = u.int_in_range(0..=OTHER_ALGORITHMS.len() - 1) else {
            return;
        };
        let Ok(raw_len) = u.int_in_range(0..=48) else {
            return;
        };
        let Ok(raw_bytes) = u.bytes(raw_len) else {
            return;
        };
        let Ok(params) = gen_sf_parameters(&mut u) else {
            return;
        };
        let b64 = encode_base64(raw_bytes);
        extra_members.push(format!("{}=:{b64}:{params}", OTHER_ALGORITHMS[alg_idx]));
    }

    let valid_b64 = encode_base64(&digest);
    let maybe_unpadded_b64 = if u.arbitrary::<bool>().unwrap_or(false) {
        valid_b64.trim_end_matches('=').to_owned()
    } else {
        valid_b64.clone()
    };
    let Ok(sha_params) = gen_sf_parameters(&mut u) else {
        return;
    };
    let valid_sha_member = format!("sha-256=:{maybe_unpadded_b64}:{sha_params}");

    let mut wrong_digest = digest;
    wrong_digest[0] ^= 0x80;
    let wrong_sha_member = format!("sha-256=:{}:", encode_base64(&wrong_digest));

    let non_bs_sha_member = match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => format!("sha-256=\"{valid_b64}\""),
        1 => "sha-256=42".to_owned(),
        2 => "sha-256".to_owned(),
        _ => format!("sha-256=(:{valid_b64}:)"),
    };

    // Scenario A: valid sha-256 among other algorithms -> single & multi header both succeed.
    let mut members_valid = extra_members.clone();
    let insert_pos = u.int_in_range(0..=members_valid.len()).unwrap_or(0);
    members_valid.insert(insert_pos, valid_sha_member.clone());
    assert_single_and_multi_parity(&members_valid, &body, ExpectedOutcome::Ok);

    // Scenario B: duplicate sha-256, earlier invalid/wrong, later valid -> last-member-wins Ok.
    let mut members_dup_recover = extra_members.clone();
    if u.arbitrary::<bool>().unwrap_or(false) {
        members_dup_recover.push(wrong_sha_member.clone());
    } else {
        members_dup_recover.push(non_bs_sha_member.clone());
    }
    members_dup_recover.push(valid_sha_member.clone());
    assert_single_and_multi_parity(&members_dup_recover, &body, ExpectedOutcome::Ok);

    // Scenario C: duplicate sha-256, earlier valid, later wrong -> ContentDigestMismatch.
    let mut members_dup_mismatch = extra_members.clone();
    members_dup_mismatch.push(valid_sha_member.clone());
    members_dup_mismatch.push(wrong_sha_member);
    assert_single_and_multi_parity(&members_dup_mismatch, &body, ExpectedOutcome::Mismatch);

    // Scenario D: duplicate sha-256, earlier valid, later non-byte-sequence -> MalformedContentDigest.
    let mut members_dup_malformed = extra_members.clone();
    members_dup_malformed.push(valid_sha_member);
    members_dup_malformed.push(non_bs_sha_member);
    assert_single_and_multi_parity(&members_dup_malformed, &body, ExpectedOutcome::Malformed);

    // Scenario E: only deprecated/unknown algorithms (no sha-256) -> UnsupportedContentDigestAlgorithm.
    if !extra_members.is_empty() {
        assert_single_and_multi_parity(&extra_members, &body, ExpectedOutcome::Unsupported);
    }

    // Scenario F: invalid base64 or malformed byte sequence -> MalformedContentDigest.
    for bad in [
        "sha-256=:!!!not-base64!!!:",
        "sha-256=:a=:",
        "sha-256=:AAAA",
        "sha-256=:AAAA:trailing",
    ] {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static(CONTENT_DIGEST),
            HeaderValue::from_static(bad),
        );
        assert!(
            matches!(
                verify_sha256_content_digest(&h, &body),
                Err(MessageSignatureError::MalformedContentDigest)
            ),
            "expected MalformedContentDigest for {bad:?}"
        );
    }

    // 3. Exercise RFC 9530 Repr-Digest / Want-Content-Digest / Want-Repr-Digest dictionaries.
    let repr_combined = members_valid.join(", ");
    assert!(
        check_dictionary_roundtrip(&repr_combined).is_ok(),
        "Repr-Digest dictionary round-trip failed for {repr_combined:?}"
    );

    if let Ok(want_count) = u.int_in_range(1..=4) {
        let mut want_members = Vec::with_capacity(want_count);
        for _ in 0..want_count {
            let Ok(alg) = gen_sf_key(&mut u) else {
                return;
            };
            let Ok(pref) = u.int_in_range(0u8..=10) else {
                return;
            };
            let Ok(params) = gen_sf_parameters(&mut u) else {
                return;
            };
            want_members.push(format!("{alg}={pref}{params}"));
        }
        let want_combined = want_members.join(", ");
        assert!(
            check_dictionary_roundtrip(&want_combined).is_ok(),
            "Want-Content-Digest / Want-Repr-Digest round-trip failed for {want_combined:?}"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum ExpectedOutcome {
    Ok,
    Mismatch,
    Malformed,
    Unsupported,
}

fn assert_single_and_multi_parity(members: &[String], body: &[u8], expected: ExpectedOutcome) {
    let header_name = HeaderName::from_static(CONTENT_DIGEST);

    let combined = members.join(", ");
    assert!(
        check_dictionary_roundtrip(&combined).is_ok(),
        "valid structured dictionary failed round-trip: {combined:?}"
    );
    let Ok(single_hv) = HeaderValue::from_str(&combined) else {
        return;
    };
    let mut single = HeaderMap::new();
    single.append(header_name.clone(), single_hv);

    let mut multi = HeaderMap::new();
    for member in members {
        let Ok(hv) = HeaderValue::from_str(member) else {
            return;
        };
        multi.append(header_name.clone(), hv);
    }

    for (label, headers) in [("single", &single), ("multi", &multi)] {
        let res = verify_sha256_content_digest(headers, body);
        let matched = match expected {
            ExpectedOutcome::Ok => res.is_ok(),
            ExpectedOutcome::Mismatch => {
                matches!(res, Err(MessageSignatureError::ContentDigestMismatch))
            }
            ExpectedOutcome::Malformed => {
                matches!(res, Err(MessageSignatureError::MalformedContentDigest))
            }
            ExpectedOutcome::Unsupported => {
                matches!(
                    res,
                    Err(MessageSignatureError::UnsupportedContentDigestAlgorithm)
                )
            }
        };
        assert!(
            matched,
            "{label}-header Content-Digest outcome mismatch: expected {expected:?}, got {res:?} for {combined:?}"
        );
    }
}

fn gen_sf_parameters(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let count = u.int_in_range(0..=2)?;
    let mut out = String::new();
    for _ in 0..count {
        let key = gen_sf_key(u)?;
        out.push(';');
        out.push_str(&key);
        match u.int_in_range(0u8..=3)? {
            0 => {}
            1 => {
                let n: i32 = u.int_in_range(-1000..=1000)?;
                out.push('=');
                out.push_str(&n.to_string());
            }
            2 => {
                let s = gen_string(u, SF_STRING_ALPHABET, 0..=10)?;
                out.push_str("=\"");
                for ch in s.chars() {
                    if ch == '"' || ch == '\\' {
                        out.push('\\');
                    }
                    out.push(ch);
                }
                out.push('"');
            }
            _ => {
                out.push_str(if u.arbitrary::<bool>()? { "=?1" } else { "=?0" });
            }
        }
    }
    Ok(out)
}

fn gen_sf_key(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let first_idx = u.int_in_range(0..=KEY_START_ALPHABET.len() - 1)?;
    let tail = gen_string(u, KEY_ALPHABET, 0..=8)?;
    let mut out = String::with_capacity(1 + tail.len());
    out.push(char::from(KEY_START_ALPHABET[first_idx]));
    out.push_str(&tail);
    Ok(out)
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
