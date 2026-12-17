#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::dns_endpoint::{parse_doh_endpoint_url, parse_tls_server_name};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const LABEL_START: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
const LABEL_BODY: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
const PATH_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_~";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_endpoint(data);
    fuzz_structured_endpoint(data);
});

fn fuzz_raw_endpoint(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    if let Ok(canon) = parse_tls_server_name(&text) {
        assert!(!canon.is_empty(), "empty canonical TLS server name");
        assert!(
            !canon.ends_with('.'),
            "canonical TLS server name retained trailing dot: {canon:?}"
        );
        assert!(
            !canon
                .bytes()
                .any(|b| b.is_ascii_uppercase() || b.is_ascii_control() || b.is_ascii_whitespace()),
            "canonical TLS server name not normalized: {canon:?}"
        );
        assert_eq!(
            parse_tls_server_name(&canon),
            Ok(canon),
            "parse_tls_server_name must be idempotent"
        );
    }

    if let Ok(ep) = parse_doh_endpoint_url(&text) {
        assert!(
            ep.normalized_url.starts_with("https://"),
            "DoH endpoint must use https scheme: {:?}",
            ep.normalized_url
        );
        assert!(
            !ep.normalized_url
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()),
            "DoH normalized_url contains CTL/whitespace: {:?}",
            ep.normalized_url
        );
        assert_eq!(
            parse_tls_server_name(&ep.tls_server_name),
            Ok(ep.tls_server_name.clone()),
            "DoH tls_server_name must be canonical"
        );
        assert!(!ep.authority.is_empty());
        assert!(
            ep.http1_uri.starts_with('/'),
            "DoH HTTP/1.1 URI must be origin-form: {:?}",
            ep.http1_uri
        );
        assert!(
            ep.http2_uri.starts_with("https://"),
            "DoH HTTP/2 URI must use https scheme: {:?}",
            ep.http2_uri
        );
        assert_eq!(
            parse_doh_endpoint_url(&ep.normalized_url),
            Ok(ep),
            "parse_doh_endpoint_url must be idempotent"
        );
    }
}

fn fuzz_structured_endpoint(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. Valid mixed-case DNS hostnames (with optional single trailing dot).
    let Ok(domain) = gen_dns_name(&mut u) else {
        return;
    };
    let lower = domain.to_ascii_lowercase();
    if lower.split('.').any(|label| label.starts_with("xn--")) {
        return;
    }
    assert_eq!(parse_tls_server_name(&domain), Ok(lower.clone()));
    assert_eq!(
        parse_tls_server_name(&format!("{domain}.")),
        Ok(lower.clone())
    );
    assert!(parse_tls_server_name(&format!("{domain}..")).is_err());

    // 2. Valid IPv4 and IPv6 literals (plain and bracketed IPv6).
    let Ok(v4_octets) = u.arbitrary::<[u8; 4]>() else {
        return;
    };
    let v4 = Ipv4Addr::from(v4_octets);
    let v4_str = v4.to_string();
    assert_eq!(parse_tls_server_name(&v4_str), Ok(v4_str.clone()));
    assert!(parse_tls_server_name(&format!("{v4_str}.")).is_err());
    assert!(parse_tls_server_name(&format!("[{v4_str}]")).is_err());

    let Ok(v6_segs) = u.arbitrary::<[u16; 8]>() else {
        return;
    };
    let v6 = Ipv6Addr::from(v6_segs);
    let v6_canon = IpAddr::V6(v6).to_string();
    let v6_expanded = format!(
        "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
        v6_segs[0],
        v6_segs[1],
        v6_segs[2],
        v6_segs[3],
        v6_segs[4],
        v6_segs[5],
        v6_segs[6],
        v6_segs[7]
    );
    assert_eq!(parse_tls_server_name(&v6_canon), Ok(v6_canon.clone()));
    assert_eq!(parse_tls_server_name(&v6_expanded), Ok(v6_canon.clone()));
    assert_eq!(
        parse_tls_server_name(&format!("[{v6_expanded}]")),
        Ok(v6_canon.clone())
    );
    assert!(parse_tls_server_name(&format!("{v6_canon}.")).is_err());

    // 3. Structured DoH URLs across domain / IPv4 / bracketed IPv6 hosts.
    let (host_in_url, expected_sni) = match u.int_in_range(0u8..=2).unwrap_or(0) {
        0 => (domain.clone(), lower.clone()),
        1 => (v4_str.clone(), v4_str.clone()),
        _ => (format!("[{v6_canon}]"), v6_canon.clone()),
    };
    let port_opt = match u.int_in_range(0u8..=2).unwrap_or(0) {
        0 => None,
        1 => Some(443u16),
        _ => Some(u.int_in_range(1u16..=65535).unwrap_or(8443)),
    };
    let Ok(path_seg) = gen_token(&mut u, PATH_ALPHABET, 1..=16) else {
        return;
    };
    let query_opt = if u.arbitrary::<bool>().unwrap_or(false) {
        gen_token(&mut u, PATH_ALPHABET, 1..=12).ok()
    } else {
        None
    };

    let authority_in = match port_opt {
        Some(port) => format!("{host_in_url}:{port}"),
        None => host_in_url.clone(),
    };
    let path_and_query = match query_opt {
        Some(ref q) => format!("/{path_seg}?{q}"),
        None => format!("/{path_seg}"),
    };
    let url = format!("https://{authority_in}{path_and_query}");

    let ep = parse_doh_endpoint_url(&url).expect("valid structured DoH URL must parse");
    assert_eq!(ep.tls_server_name, expected_sni);
    assert_eq!(ep.http1_uri, path_and_query);
    if port_opt == Some(443) {
        assert!(!ep.authority.ends_with(":443"));
    }
    assert_eq!(parse_doh_endpoint_url(&ep.normalized_url), Ok(ep));

    // 4. Reject invalid DoH URL shapes.
    for bad in [
        format!("http://{authority_in}{path_and_query}"),
        format!("https://user@{authority_in}{path_and_query}"),
        format!("https://{authority_in}{path_and_query}#frag"),
        format!("https://{host_in_url}:0{path_and_query}"),
        format!(" https://{authority_in}{path_and_query}"),
        format!("https://{authority_in}/{path_seg}\r\n"),
    ] {
        assert!(
            parse_doh_endpoint_url(&bad).is_err(),
            "malformed DoH URL must be rejected: {bad:?}"
        );
    }
}

fn gen_dns_name(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let label_count = u.int_in_range(1usize..=4)?;
    let mut labels = Vec::with_capacity(label_count);
    for idx in 0..label_count {
        let len = u.int_in_range(1usize..=12)?;
        let mut label = String::with_capacity(len);
        // Ensure final label is not all-numeric and no label starts/ends with '-'.
        let first = LABEL_START[u.int_in_range(0..=LABEL_START.len() - 1)?];
        label.push(char::from(first));
        for pos in 1..len {
            let alphabet = if pos + 1 == len || idx + 1 == label_count {
                LABEL_START
            } else {
                LABEL_BODY
            };
            let b = alphabet[u.int_in_range(0..=alphabet.len() - 1)?];
            label.push(char::from(b));
        }
        labels.push(label);
    }
    Ok(labels.join("."))
}

fn gen_token(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let b = alphabet[u.int_in_range(0..=alphabet.len() - 1)?];
        out.push(char::from(b));
    }
    Ok(out)
}
