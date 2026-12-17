#![no_main]

use aioduct::__fuzz::connect_handshake::{
    MAX_CONNECT_RESPONSE_HEAD, MAX_CONNECT_RESPONSE_HEADERS, parse_connect_response,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = MAX_CONNECT_RESPONSE_HEAD + 128;
const TOKEN_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~";
const REASON_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_./:;()[]!\t";
const VALUE_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_./:;()=,+\t\"";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_connect_response(data);
    fuzz_structured_connect_response(data);
});

fn fuzz_raw_connect_response(data: &[u8]) {
    let result = parse_connect_response(data);

    if let Ok(status_code) = result {
        assert!(
            data.ends_with(b"\r\n\r\n"),
            "accepted CONNECT response not terminated by CRLFCRLF"
        );
        assert!(
            !has_bare_cr_or_lf(data),
            "accepted CONNECT response with bare CR or LF"
        );
        assert!(
            data.starts_with(b"HTTP/1.0 ") || data.starts_with(b"HTTP/1.1 "),
            "accepted CONNECT response with unexpected HTTP version prefix"
        );
        assert!(
            data.len() >= 12,
            "accepted CONNECT response shorter than version + status code"
        );
        let code_bytes = &data[9..12];
        assert!(
            code_bytes.iter().all(u8::is_ascii_digit),
            "accepted non-3-digit status code bytes: {code_bytes:?}"
        );
        let expected = u16::from(code_bytes[0] - b'0') * 100
            + u16::from(code_bytes[1] - b'0') * 10
            + u16::from(code_bytes[2] - b'0');
        assert_eq!(status_code, expected, "parsed status code mismatch");
        assert!(
            !has_forbidden_ctl(data),
            "accepted CONNECT response containing NUL or forbidden CTL bytes: {data:?}"
        );

        // No second header section or trailing bytes may be accepted.
        let mut with_trailing = data.to_vec();
        with_trailing.extend_from_slice(b"X");
        assert!(
            parse_connect_response(&with_trailing).is_err(),
            "accepted CONNECT response with trailing byte"
        );
        let mut doubled = data.to_vec();
        doubled.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(
            parse_connect_response(&doubled).is_err(),
            "accepted smuggled second CONNECT response"
        );

        // Truncating any byte must fail.
        assert!(
            parse_connect_response(&data[..data.len() - 1]).is_err(),
            "accepted truncated CONNECT response"
        );
    }
}

fn fuzz_structured_connect_response(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(is_http11) = u.arbitrary::<bool>() else {
        return;
    };
    let version = if is_http11 { "HTTP/1.1" } else { "HTTP/1.0" };

    // Focus heavily on realistic status codes plus full 100..=599 range.
    let status: u16 = match u.int_in_range(0u8..=9).unwrap_or(0) {
        0 => 100,
        1 => 101,
        2 => 200,
        3 => 204,
        4 => 299,
        5 => 302,
        6 => 400,
        7 => 407,
        8 => 502,
        _ => u.int_in_range(100u16..=599).unwrap_or(200),
    };

    let Ok(reason) = gen_bytes(&mut u, REASON_ALPHABET, 0..=32) else {
        return;
    };
    let Ok(header_count) = u.int_in_range(0usize..=MAX_CONNECT_RESPONSE_HEADERS.min(16)) else {
        return;
    };

    let mut head = Vec::with_capacity(256);
    head.extend_from_slice(version.as_bytes());
    head.push(b' ');
    head.extend_from_slice(format!("{status:03}").as_bytes());
    head.push(b' ');
    head.extend_from_slice(&reason);
    head.extend_from_slice(b"\r\n");

    for _ in 0..header_count {
        let Ok(name) = gen_bytes(&mut u, TOKEN_ALPHABET, 1..=16) else {
            return;
        };
        let Ok(value) = gen_bytes(&mut u, VALUE_ALPHABET, 0..=32) else {
            return;
        };
        head.extend_from_slice(&name);
        head.extend_from_slice(b": ");
        head.extend_from_slice(&value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");

    let parsed = parse_connect_response(&head);
    assert_eq!(
        parsed.ok(),
        Some(status),
        "valid CONNECT response failed to parse: {:?}",
        String::from_utf8_lossy(&head)
    );

    // Bare LF framing must always be rejected.
    let bare_lf: Vec<u8> = head.iter().copied().filter(|&b| b != b'\r').collect();
    assert!(
        parse_connect_response(&bare_lf).is_err(),
        "bare LF CONNECT response was accepted"
    );

    // Leading CRLF or leading whitespace before status-line must be rejected
    // (RFC 9112 §2.2 leading-CRLF tolerance applies only to server request-lines).
    for prefix in [&b"\r\n"[..], &b"\r\n\r\n"[..], &b" "[..], &b"\t"[..]] {
        let mut prefixed = Vec::with_capacity(prefix.len() + head.len());
        prefixed.extend_from_slice(prefix);
        prefixed.extend_from_slice(&head);
        assert!(
            parse_connect_response(&prefixed).is_err(),
            "CONNECT response with leading prefix {prefix:?} was accepted"
        );
    }

    // Multiple spaces or HTAB between version and status code must be rejected.
    for bad_sep in [
        format!("{version}  {status:03} OK\r\n\r\n"),
        format!("{version}\t{status:03} OK\r\n\r\n"),
        format!("{version} {status:03}\tOK\r\n\r\n"),
    ] {
        assert!(
            parse_connect_response(bad_sep.as_bytes()).is_err(),
            "malformed status-line delimiter was accepted: {bad_sep:?}"
        );
    }

    // Bare CR injected into reason phrase must be rejected.
    let mut bare_cr = format!("{version} {status:03} OK\rBAD\r\n\r\n").into_bytes();
    assert!(
        parse_connect_response(&bare_cr).is_err(),
        "bare CR in reason phrase was accepted"
    );
    bare_cr.clear();

    // Forbidden CTL/NUL bytes in reason phrase or header value must be rejected.
    let ctl = *u
        .choose(&[0x00u8, 0x01, 0x07, 0x0b, 0x0c, 0x1f, 0x7f])
        .unwrap_or(&0x00);
    let mut ctl_reason = format!("{version} {status:03} OK").into_bytes();
    ctl_reason.push(ctl);
    ctl_reason.extend_from_slice(b"\r\n\r\n");
    assert!(
        parse_connect_response(&ctl_reason).is_err(),
        "CTL byte 0x{ctl:02x} in reason phrase was accepted"
    );

    let mut ctl_header = format!("{version} {status:03} OK\r\nX-Proxy: a").into_bytes();
    ctl_header.push(ctl);
    ctl_header.extend_from_slice(b"b\r\n\r\n");
    assert!(
        parse_connect_response(&ctl_header).is_err(),
        "CTL byte 0x{ctl:02x} in header value was accepted"
    );

    // Unsupported HTTP versions must be rejected.
    for bad_ver in ["HTTP/0.9", "HTTP/1.2", "HTTP/2.0", "http/1.1", "ICY/1.1"] {
        let bad = format!("{bad_ver} {status:03} OK\r\n\r\n");
        assert!(
            parse_connect_response(bad.as_bytes()).is_err(),
            "unsupported version {bad_ver} was accepted"
        );
    }

    // Obs-fold and invalid header names must be rejected.
    for bad_hdr in [
        format!("{version} {status:03} OK\r\n folded: value\r\n\r\n"),
        format!("{version} {status:03} OK\r\nBad Name: value\r\n\r\n"),
        format!("{version} {status:03} OK\r\n: missing-name\r\n\r\n"),
        format!("{version} {status:03} OK\r\nNoColonLine\r\n\r\n"),
    ] {
        assert!(
            parse_connect_response(bad_hdr.as_bytes()).is_err(),
            "malformed header line was accepted: {bad_hdr:?}"
        );
    }

    // Exceeding MAX_CONNECT_RESPONSE_HEADERS must be rejected.
    if u.arbitrary::<bool>().unwrap_or(false) {
        let mut too_many = format!("{version} {status:03} OK\r\n").into_bytes();
        for idx in 0..=MAX_CONNECT_RESPONSE_HEADERS {
            too_many.extend_from_slice(format!("X-H{idx}: v\r\n").as_bytes());
        }
        too_many.extend_from_slice(b"\r\n");
        assert!(
            parse_connect_response(&too_many).is_err(),
            "CONNECT response exceeding MAX_CONNECT_RESPONSE_HEADERS was accepted"
        );
    }
}

fn has_bare_cr_or_lf(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(idx, &b)| {
        (b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r'))
            || (b == b'\r' && bytes.get(idx + 1).copied() != Some(b'\n'))
    })
}

fn has_forbidden_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f)
}

fn gen_bytes(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<Vec<u8>> {
    let len = u.int_in_range(len_range)?;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=alphabet.len() - 1)?;
        out.push(alphabet[idx]);
    }
    Ok(out)
}
