#![no_main]

use aioduct_cli::__fuzz::{
    bitfield::BitfieldMan,
    checksum_spec::{self, ChecksumAlgorithm, ChecksumReport},
    control_file_format::{CONTROL_FILE_VERSION, ControlFile},
    filename,
    webdav_xml,
};
use arbitrary::Unstructured;
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 8192;
const MAX_SMALL_BITFIELD_BYTES: usize = 1024;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }

    let mode = data[0] % 6;
    let body = &data[1..];

    match mode {
        0 => fuzz_filename(body),
        1 => fuzz_bitfield(body),
        2 => fuzz_webdav_xml(body),
        3 => fuzz_control_file(body),
        4 => fuzz_checksum(body),
        _ => {
            fuzz_filename(body);
            fuzz_bitfield(body);
            fuzz_webdav_xml(body);
            fuzz_control_file(body);
            fuzz_checksum(body);
        }
    }
});

fn assert_safe_file_name(name: &str) {
    assert!(!name.is_empty(), "sanitized filename must not be empty");
    assert_ne!(name, ".", "sanitized filename must not be '.'");
    assert_ne!(name, "..", "sanitized filename must not be '..'");
    for c in name.chars() {
        assert!(
            !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\') && !c.is_control(),
            "sanitized filename {name:?} contains forbidden char {c:?}"
        );
    }
    assert_eq!(
        filename::sanitize_file_name(name),
        name,
        "sanitize_file_name must be idempotent for {name:?}"
    );
}

fn fuzz_filename(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let sanitized = filename::sanitize_file_name(&text);
    assert_safe_file_name(&sanitized);

    let from_url = filename::from_url(&text);
    assert_safe_file_name(&from_url);

    let rel = filename::sanitize_relative_path(&text);
    assert!(
        !rel.is_absolute(),
        "relative path must not be absolute: {rel:?}"
    );
    let mut component_count = 0usize;
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                component_count += 1;
                let s = seg.to_string_lossy();
                assert_safe_file_name(&s);
            }
            other => panic!("unexpected non-normal component {other:?} in {rel:?}"),
        }
    }
    assert!(
        component_count >= 1,
        "relative path must have at least one component"
    );

    let mut headers = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_bytes(data) {
        headers.insert("content-disposition", hv);
        let chosen = filename::from_url_and_headers("https://example.com/fallback.bin", &headers);
        assert_safe_file_name(&chosen);
    }

    let mut u = Unstructured::new(data);
    if let (Ok(raw_cd), Ok(url)) = (u.arbitrary::<String>(), u.arbitrary::<String>()) {
        let mut hdrs = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&raw_cd) {
            hdrs.insert("content-disposition", hv);
        }
        assert_safe_file_name(&filename::from_url_and_headers(&url, &hdrs));
    }

    // Exercise RFC 5987 + quoted Content-Disposition forms with arbitrary payload.
    let cd_quoted = format!("attachment; filename=\"{text}\"");
    if let Ok(hv) = HeaderValue::from_str(&cd_quoted) {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("content-disposition", hv);
        assert_safe_file_name(&filename::from_url_and_headers(
            "https://example.com/fallback",
            &hdrs,
        ));
    }

    let cd_ext = format!("attachment; filename*=UTF-8'en'{text}");
    if let Ok(hv) = HeaderValue::from_str(&cd_ext) {
        let mut hdrs = HeaderMap::new();
        hdrs.insert("content-disposition", hv);
        assert_safe_file_name(&filename::from_url_and_headers(
            "https://example.com/fallback",
            &hdrs,
        ));
    }
}

fn fuzz_bitfield(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(total_length) = u.arbitrary::<u64>() else {
        return;
    };
    let Ok(piece_length) = u.arbitrary::<u32>() else {
        return;
    };
    let rest = u.take_rest();

    // Always verify arbitrary dimensions never panic or OOM.
    if let Some(bf) = BitfieldMan::try_from_bytes(rest, total_length, piece_length) {
        assert_bitfield_invariants(&bf);
    }
    if let Ok(s) = std::str::from_utf8(rest)
        && let Some(bf) = BitfieldMan::from_hex(s, total_length, piece_length)
    {
        assert_bitfield_invariants(&bf);
    }

    // Bound dimensions so mutation/round-trip invariants run fast on small bitfields.
    let bounded_piece = piece_length.max(1);
    let max_total = (bounded_piece as u64).saturating_mul((MAX_SMALL_BITFIELD_BYTES * 8) as u64);
    let bounded_total = total_length % max_total.saturating_add(1);

    if let Some(mut bf) = BitfieldMan::try_from_bytes(rest, bounded_total, bounded_piece) {
        assert_bitfield_invariants(&bf);
        let total = bf.total_pieces();
        if total > 0 {
            let idx = (rest.first().copied().unwrap_or(0) as u32) % total;
            let was_set = bf.is_set(idx);
            let before = bf.completed_count();
            bf.set_bit(idx);
            assert!(bf.is_set(idx));
            assert_eq!(bf.completed_count(), before + u32::from(!was_set));
            bf.clear_bit(idx);
            assert!(!bf.is_set(idx));
            assert_eq!(bf.completed_count(), before - u32::from(was_set));
            assert_bitfield_invariants(&bf);
        }
        assert_eq!(bf.piece_range(total), (0, 0));
    }
}

fn assert_bitfield_invariants(bf: &BitfieldMan) {
    let total = bf.total_pieces();
    let completed = bf.completed_count();
    assert!(completed <= total);
    assert_eq!(completed + bf.remaining_count(), total);
    assert_eq!(bf.is_all_set(), completed == total);
    assert_eq!(bf.to_bytes().len(), (total as usize).div_ceil(8));
    assert_eq!(bf.to_hex().len(), bf.to_bytes().len() * 2);

    if total > 0 {
        let (off0, len0) = bf.piece_range(0);
        assert_eq!(off0, 0);
        assert!(len0 > 0 && len0 <= bf.piece_length() as u64);
        let (last_off, last_len) = bf.piece_range(total - 1);
        assert_eq!(last_off.checked_add(last_len), Some(bf.total_length()));
        assert!(last_len > 0 && last_len <= bf.piece_length() as u64);
    } else {
        assert_eq!(bf.piece_range(0), (0, 0));
    }

    let roundtrip_bytes =
        BitfieldMan::try_from_bytes(bf.to_bytes(), bf.total_length(), bf.piece_length())
            .expect("valid bitfield bytes must round-trip");
    assert_eq!(roundtrip_bytes.total_pieces(), total);
    assert_eq!(roundtrip_bytes.completed_count(), completed);
    assert_eq!(roundtrip_bytes.to_bytes(), bf.to_bytes());

    let hex = bf.to_hex();
    let roundtrip_hex = BitfieldMan::from_hex(&hex, bf.total_length(), bf.piece_length())
        .expect("valid bitfield hex must round-trip");
    assert_eq!(roundtrip_hex.total_pieces(), total);
    assert_eq!(roundtrip_hex.completed_count(), completed);
    assert_eq!(roundtrip_hex.to_bytes(), bf.to_bytes());
}

fn fuzz_webdav_xml(data: &[u8]) {
    let xml = String::from_utf8_lossy(data);
    let base_urls = [
        "http://example.com/files/",
        "https://example.com/dav",
        "http://example.com",
    ];
    for base in base_urls {
        let (entries, _err) = webdav_xml::parse_multistatus(&xml, base);
        for entry in entries {
            assert!(
                !entry.href.is_empty(),
                "parsed DAV entry href must not be empty"
            );
        }
        assert!(webdav_xml::is_self_reference(base, base));
    }

    // Exercise relative href resolution directly.
    let _ = webdav_xml::resolve_href("http://example.com/dav/", &xml);
    let _ = webdav_xml::resolve_href("http://example.com", &xml);
    let _ = webdav_xml::is_self_reference("http://example.com/dav/", &xml);
}

fn fuzz_control_file(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(cf) = ControlFile::from_json_str(text)
    {
        let valid = cf.validate().is_ok();
        let decoded = cf.decode_bitfield();
        assert_eq!(
            valid,
            decoded.is_some(),
            "validate() and decode_bitfield() must agree"
        );
        if let Some(bf) = decoded {
            assert_bitfield_invariants(&bf);
            let encoded = cf
                .to_json_string()
                .expect("valid ControlFile must serialize");
            let reparsed =
                ControlFile::from_json_str(&encoded).expect("serialized ControlFile must parse");
            assert_eq!(reparsed, cf);
            assert_eq!(reparsed.version, CONTROL_FILE_VERSION);
        }
    }

    // Structure-aware ControlFile mutation.
    let mut u = Unstructured::new(data);
    if let (Ok(version), Ok(total_length), Ok(piece_length), Ok(bitfield)) = (
        u.arbitrary::<u32>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<u32>(),
        u.arbitrary::<String>(),
    ) {
        let cf = ControlFile {
            version,
            url: "https://example.com/file.bin".to_string(),
            total_length,
            piece_length,
            bitfield,
            etag: None,
            last_modified: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };
        assert_eq!(cf.validate().is_ok(), cf.decode_bitfield().is_some());
    }
}

fn fuzz_checksum(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(spec) = checksum_spec::parse(&text) {
        assert_eq!(spec.algorithm(), ChecksumAlgorithm::Sha256);
        assert_eq!(spec.algorithm_label(), "sha-256");
        assert_eq!(spec.expected_hex().len(), 64);
        assert!(
            spec.expected_hex()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let canonical = format!("{}={}", spec.algorithm_label(), spec.expected_hex());
        let reparsed = checksum_spec::parse(&canonical).expect("canonical spec must re-parse");
        assert_eq!(reparsed, spec);

        let report = ChecksumReport {
            algorithm: spec.algorithm(),
            expected_hex: spec.expected_hex().to_string(),
            actual_hex: text.into_owned(),
            verified: false,
        };
        let _ = report.summary();
    }
}
