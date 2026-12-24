#![no_main]

use aioduct::__fuzz::http_field::{is_token, parse_quoted_string_strict};
use aioduct::__fuzz::multipart::{
    buffered_encoded_len, check_boundary, check_header_value, check_part_content_type, check_token,
    escape_disposition_param, into_bytes, into_streaming_bytes, new_deterministic,
    stream_part_from_chunks, validate,
};
use aioduct::{Multipart, Part};
use arbitrary::Unstructured;
use bytes::Bytes;
use http::HeaderValue;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_PARTS: usize = 6;
const MAX_HEADERS_PER_PART: usize = 4;
const MAX_CHUNKS: usize = 4;

const BCHARSNOSPACE: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'()+_,-./:=?";
const SUBTYPES: &[&str] = &["form-data", "mixed", "related", "alternative"];
const MIME_SAMPLES: &[&str] = &[
    "text/plain",
    "text/plain; charset=utf-8",
    "application/octet-stream",
    "application/json",
    "image/png",
    "",
    "   \t ",
    "text/plain\r\nX-Injected: 1",
    "text/plain\nX-Injected: 1",
    "text/plain\0bad",
];
const HEADER_NAME_SAMPLES: &[&str] = &[
    "X-Custom",
    "Content-ID",
    "X-Meta-1",
    "",
    "X Bad",
    "X-Bad:Colon",
    "X-Bad\r\nEvil",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_validators(data);
    fuzz_structured_multipart(data);
});

fn is_rfc2046_bcharnospace(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

fn is_forbidden_header_ctl(byte: u8) -> bool {
    (byte < 0x20 && byte != b'\t') || byte == 0x7F
}

fn fuzz_raw_validators(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    // 1. Boundary validation matches RFC 2046 §5.1.1 (1..=70 bcharsnospace).
    let expected_boundary_ok =
        !text.is_empty() && text.len() <= 70 && text.bytes().all(is_rfc2046_bcharnospace);
    assert_eq!(
        check_boundary(&text),
        expected_boundary_ok,
        "boundary validation mismatch for {text:?}"
    );
    assert_eq!(
        new_deterministic([0x11; 16])
            .with_boundary(text.as_ref())
            .is_ok(),
        expected_boundary_ok
    );

    // 2. Token validation matches http_field::is_token (RFC 9110 §5.6.2).
    let expected_token_ok = is_token(&text);
    assert_eq!(check_token(&text), expected_token_ok);
    assert_eq!(
        new_deterministic([0x22; 16]).subtype(text.as_ref()).is_ok(),
        expected_token_ok
    );

    // 3. Header value and part Content-Type validation reject all forbidden CTLs.
    let has_forbidden_ctl = text.bytes().any(is_forbidden_header_ctl);
    assert_eq!(check_header_value(&text), !has_forbidden_ctl);
    let expected_ct_ok = !has_forbidden_ctl && !text.trim_matches([' ', '\t']).is_empty();
    assert_eq!(check_part_content_type(&text), expected_ct_ok);

    // 4. Content-Disposition parameter escaping eliminates CR/LF/NUL/CTL and produces
    //    a strictly valid RFC 9110 §5.6.4 quoted-string.
    let escaped = escape_disposition_param(&text);
    assert!(
        !escaped.bytes().any(is_forbidden_header_ctl),
        "escaped disposition param leaked CTL byte: raw={text:?}, escaped={escaped:?}"
    );
    let quoted = format!("\"{escaped}\"");
    let (_, remainder) = parse_quoted_string_strict(&quoted).unwrap_or_else(|| {
        panic!("escaped disposition param is not a valid quoted-string: {quoted:?}");
    });
    assert!(
        remainder.is_empty(),
        "unescaped quote split disposition param: {quoted:?} -> rem={remainder:?}"
    );
}

struct PartSpec {
    name: String,
    filename: Option<String>,
    mime: Option<String>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    stream_split_points: Vec<usize>,
}

fn fuzz_structured_multipart(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(use_custom_boundary) = u.arbitrary::<bool>() else {
        return;
    };
    let custom_boundary = if use_custom_boundary {
        let Ok(len) = u.int_in_range(1..=70) else {
            return;
        };
        let mut b = String::with_capacity(len);
        for _ in 0..len {
            let Ok(idx) = u.int_in_range(0..=BCHARSNOSPACE.len() - 1) else {
                return;
            };
            b.push(char::from(BCHARSNOSPACE[idx]));
        }
        Some(b)
    } else {
        None
    };

    let Ok(subtype_idx) = u.int_in_range(0..=SUBTYPES.len() - 1) else {
        return;
    };
    let subtype = SUBTYPES[subtype_idx];

    let Ok(part_count) = u.int_in_range(0..=MAX_PARTS) else {
        return;
    };
    let mut specs = Vec::with_capacity(part_count);
    for _ in 0..part_count {
        let Ok(spec) = gen_part_spec(&mut u) else {
            return;
        };
        specs.push(spec);
    }

    let Ok(boundary_entropy) = u.arbitrary::<[u8; 16]>() else {
        return;
    };

    // Build buffered Multipart and two streaming Multiparts (one with buffered parts
    // via AsyncStream, one with real chunked Part::stream parts).
    let mp_buf = build_multipart(
        custom_boundary.as_deref(),
        boundary_entropy,
        subtype,
        &specs,
        false,
    );
    let boundary = mp_buf.boundary().to_owned();
    let content_type = mp_buf.content_type();

    // Content-Type header must always be a valid HeaderValue with quoted boundary.
    let expected_ct = format!("multipart/{subtype}; boundary=\"{boundary}\"");
    assert_eq!(content_type, expected_ct);
    assert!(
        HeaderValue::from_str(&content_type).is_ok(),
        "Content-Type must be a valid HeaderValue: {content_type:?}"
    );
    assert!(check_boundary(&boundary));

    // Validate outcome must agree with individual part header/mime checks.
    let expected_valid = specs.iter().all(|s| {
        s.mime.as_deref().is_none_or(check_part_content_type)
            && s.headers
                .iter()
                .all(|(k, v)| check_token(k) && check_header_value(v))
    });
    assert_eq!(validate(&mp_buf).is_ok(), expected_valid);

    let expected_len = buffered_encoded_len(&mp_buf)
        .expect("buffered_encoded_len must succeed for bounded fuzz input");
    let encoded_buf = into_bytes(mp_buf);
    assert_eq!(
        encoded_buf.len(),
        expected_len,
        "buffered_encoded_len mismatch"
    );

    // Streaming vs. buffered parity (both buffered-parts-through-AsyncStream and real
    // multi-chunk Part::stream bodies).
    let mp_stream_buf = build_multipart(Some(&boundary), boundary_entropy, subtype, &specs, false);
    let encoded_stream_buf =
        into_streaming_bytes(mp_stream_buf).expect("buffered streaming must succeed");
    assert_eq!(
        encoded_stream_buf, encoded_buf,
        "streaming vs buffered mismatch (buffered parts)"
    );

    let mp_stream_chunked =
        build_multipart(Some(&boundary), boundary_entropy, subtype, &specs, true);
    assert_eq!(mp_stream_chunked.has_streaming_parts(), !specs.is_empty());
    let encoded_stream_chunked =
        into_streaming_bytes(mp_stream_chunked).expect("chunked streaming must succeed");
    assert_eq!(
        encoded_stream_chunked, encoded_buf,
        "streaming vs buffered mismatch (chunked Part::stream)"
    );

    // Verify exact CRLF framing, zero transport padding, zero header injection,
    // exact Content-Disposition / optional Content-Type / custom headers, and exact payloads.
    verify_wire_framing(&encoded_buf, &boundary, &specs);
}

fn build_multipart(
    custom_boundary: Option<&str>,
    boundary_entropy: [u8; 16],
    subtype: &str,
    specs: &[PartSpec],
    use_streaming_parts: bool,
) -> Multipart {
    let mut mp = new_deterministic(boundary_entropy)
        .subtype(subtype)
        .expect("valid subtype");
    if let Some(b) = custom_boundary {
        mp = mp.with_boundary(b).expect("valid custom boundary");
    }

    for spec in specs {
        let mut part = if use_streaming_parts {
            let chunks = split_into_chunks(&spec.body, &spec.stream_split_points);
            stream_part_from_chunks(spec.name.clone(), chunks)
        } else {
            Part::bytes(spec.name.clone(), spec.body.clone())
        };
        if let Some(ref fname) = spec.filename {
            part = part.file_name(fname.clone());
        }
        if let Some(ref mime) = spec.mime {
            part = part.mime_str(mime.clone());
        }
        for (k, v) in &spec.headers {
            part = part.header(k.clone(), v.clone());
        }
        mp = mp.part(part);
    }

    mp
}

fn split_into_chunks(body: &[u8], split_points: &[usize]) -> Vec<Bytes> {
    let mut chunks = Vec::with_capacity(split_points.len() + 2);
    // Include an empty chunk to exercise empty-frame skipping in AsyncStream.
    chunks.push(Bytes::new());
    let mut pos = 0;
    for &raw_point in split_points {
        let end = if body.is_empty() {
            0
        } else {
            (raw_point % (body.len() + 1)).max(pos)
        };
        chunks.push(Bytes::copy_from_slice(&body[pos..end]));
        pos = end;
    }
    if pos < body.len() {
        chunks.push(Bytes::copy_from_slice(&body[pos..]));
    }
    chunks
}

fn verify_wire_framing(wire: &[u8], boundary: &str, specs: &[PartSpec]) {
    let opening = format!("--{boundary}\r\n");
    let closing = format!("--{boundary}--\r\n");

    let mut cursor = wire;
    for spec in specs {
        assert!(
            cursor.starts_with(opening.as_bytes()),
            "missing opening boundary delimiter without transport padding"
        );
        cursor = &cursor[opening.len()..];

        let header_end = find_subslice(cursor, b"\r\n\r\n")
            .expect("every part header block must end with CRLF CRLF");
        let header_block = &cursor[..header_end];
        cursor = &cursor[header_end + 4..];

        // Parse header lines strictly by CRLF and assert zero bare CR/LF or CTL injection.
        let header_str =
            std::str::from_utf8(header_block).expect("part header block must be valid UTF-8");
        let lines: Vec<&str> = header_str.split("\r\n").collect();
        assert!(
            !lines.is_empty(),
            "part must have at least Content-Disposition header"
        );

        let expected_cd = match &spec.filename {
            Some(fname) => format!(
                "Content-Disposition: form-data; name=\"{}\"; filename=\"{}\"",
                escape_disposition_param(&spec.name),
                escape_disposition_param(fname),
            ),
            None => format!(
                "Content-Disposition: form-data; name=\"{}\"",
                escape_disposition_param(&spec.name),
            ),
        };
        assert_eq!(lines[0], expected_cd);
        assert!(
            !lines[0].contains("filename*="),
            "RFC 5987 filename* must never be generated"
        );

        let mut expected_lines = vec![expected_cd];
        if let Some(ref mime) = spec.mime
            && check_part_content_type(mime)
        {
            expected_lines.push(format!("Content-Type: {mime}"));
        }
        for (k, v) in &spec.headers {
            if check_token(k) && check_header_value(v) {
                expected_lines.push(format!("{k}: {v}"));
            }
        }
        assert_eq!(
            lines.len(),
            expected_lines.len(),
            "unexpected injected or missing part header lines: actual={lines:?}, expected={expected_lines:?}"
        );
        for (actual, expected) in lines.iter().zip(&expected_lines) {
            assert_eq!(actual, expected);
            assert!(
                !actual.bytes().any(is_forbidden_header_ctl),
                "part header line contains forbidden control byte: {actual:?}"
            );
        }

        // Exact binary body payload followed by CRLF.
        assert!(
            cursor.len() >= spec.body.len() + 2,
            "truncated part body or trailing CRLF"
        );
        assert_eq!(&cursor[..spec.body.len()], spec.body.as_slice());
        assert_eq!(&cursor[spec.body.len()..spec.body.len() + 2], b"\r\n");
        cursor = &cursor[spec.body.len() + 2..];
    }

    assert_eq!(
        cursor,
        closing.as_bytes(),
        "closing delimiter must match --<boundary>--CRLF exactly with no trailing bytes"
    );
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn gen_part_spec(u: &mut Unstructured<'_>) -> arbitrary::Result<PartSpec> {
    let name = gen_tricky_string(u, 32)?;
    let filename = if u.arbitrary::<bool>()? {
        Some(gen_tricky_string(u, 32)?)
    } else {
        None
    };
    let mime = match u.int_in_range(0u8..=2)? {
        0 => None,
        1 => {
            let idx = u.int_in_range(0..=MIME_SAMPLES.len() - 1)?;
            Some(MIME_SAMPLES[idx].to_owned())
        }
        _ => Some(gen_tricky_string(u, 24)?),
    };

    let header_count = u.int_in_range(0..=MAX_HEADERS_PER_PART)?;
    let mut headers = Vec::with_capacity(header_count);
    for _ in 0..header_count {
        let name = if u.arbitrary::<bool>()? {
            let idx = u.int_in_range(0..=HEADER_NAME_SAMPLES.len() - 1)?;
            HEADER_NAME_SAMPLES[idx].to_owned()
        } else {
            gen_tricky_string(u, 16)?
        };
        let value = gen_tricky_string(u, 32)?;
        headers.push((name, value));
    }

    let body_len = u.int_in_range(0..=128)?;
    let body = u.bytes(body_len)?.to_vec();

    let split_count = u.int_in_range(0..=MAX_CHUNKS)?;
    let mut stream_split_points = Vec::with_capacity(split_count);
    for _ in 0..split_count {
        stream_split_points.push(usize::from(u.arbitrary::<u8>()?));
    }
    stream_split_points.sort_unstable();

    Ok(PartSpec {
        name,
        filename,
        mime,
        headers,
        body,
        stream_split_points,
    })
}

fn gen_tricky_string(u: &mut Unstructured<'_>, max_len: usize) -> arbitrary::Result<String> {
    const TOKENS: &[&str] = &[
        "a",
        "field",
        "\"",
        "\\",
        "\r\n",
        "\r",
        "\n",
        "\0",
        "\t",
        "\x1f",
        "\x7f",
        " ",
        ";",
        "=",
        "café",
        "X-Injected: 1",
    ];
    let count = u.int_in_range(0..=max_len.min(10))?;
    let mut out = String::new();
    for _ in 0..count {
        if u.arbitrary::<bool>()? {
            let idx = u.int_in_range(0..=TOKENS.len() - 1)?;
            out.push_str(TOKENS[idx]);
        } else {
            let b: u8 = u.arbitrary()?;
            out.push(char::from(b));
        }
    }
    Ok(out)
}
