#![no_main]

use std::net::{Ipv4Addr, Ipv6Addr};

use aioduct::NoProxy;
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

const VALID_PROBES: &[&str] = &[
    "example.com",
    "EXAMPLE.COM",
    "sub.example.com",
    "example.com.",
    "example.com:443",
    "localhost:8080",
    "127.0.0.1",
    "127.0.0.1:8080",
    "10.1.2.3:443",
    "2001:db8::1",
    "[2001:db8::1]",
    "[2001:db8::1]:8443",
    "::1",
];

const INVALID_PROBES: &[&str] = &[
    "",
    ".",
    "..",
    ".example.com",
    "example.com..",
    "sub..example.com",
    "127.0.0.1.",
    "[2001:db8::1]:99999",
    "[2001:db8::1]junk",
    "[2001:db8::/32]:8443",
    "10.0.0.0/8",
    "2001:db8::/32",
    "example.com:+443",
    "[example.com]:443",
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_no_proxy(data);
    fuzz_structured_no_proxy(data);
});

fn fuzz_raw_no_proxy(data: &[u8]) {
    if let Ok(rules) = std::str::from_utf8(data) {
        exercise_raw_rules(rules);
    }

    let lossy = String::from_utf8_lossy(data);
    exercise_raw_rules(&lossy);
}

fn exercise_raw_rules(rules: &str) {
    let no_proxy = NoProxy::new(rules);

    for host in VALID_PROBES {
        let _ = no_proxy.matches(host);
    }
    for invalid in INVALID_PROBES {
        assert!(
            !no_proxy.matches(invalid),
            "malformed probe must never match any NoProxy rule: {invalid:?} (rules={rules:?})"
        );
    }

    // Exercise `matches` directly on raw fuzz input for panic-freedom.
    let _ = no_proxy.matches(rules);
}

fn fuzz_structured_no_proxy(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(kind) = u.int_in_range(0u8..=5) else {
        return;
    };

    match kind {
        0 => fuzz_domain_rule(&mut u, false),
        1 => fuzz_domain_rule(&mut u, true),
        2 => fuzz_wildcard_rule(&mut u),
        3 => fuzz_ipv4_cidr_rule(&mut u),
        4 => fuzz_ipv6_cidr_rule(&mut u),
        _ => fuzz_ip_suffix_isolation(&mut u),
    }
}

fn fuzz_domain_rule(u: &mut Unstructured<'_>, leading_dot: bool) {
    let Ok(domain) = gen_domain(u) else {
        return;
    };
    let Ok(port) = gen_optional_port(u) else {
        return;
    };
    let Ok(trailing_dot) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(uppercase_rule) = u.arbitrary::<bool>() else {
        return;
    };

    let mut rule = String::new();
    if leading_dot {
        rule.push('.');
    }
    if uppercase_rule {
        rule.push_str(&domain.to_ascii_uppercase());
    } else {
        rule.push_str(&domain);
    }
    if trailing_dot {
        rule.push('.');
    }
    if let Some(p) = port {
        rule.push(':');
        rule.push_str(&p.to_string());
    }

    let no_proxy = NoProxy::new(&rule);
    let sub = format!("sub.{domain}");
    let sibling = format!("not{domain}");

    match port {
        None => {
            assert_eq!(no_proxy.matches(&domain), !leading_dot, "rule={rule}");
            assert_eq!(
                no_proxy.matches(&domain.to_ascii_uppercase()),
                !leading_dot,
                "rule={rule}"
            );
            assert_eq!(
                no_proxy.matches(&format!("{domain}.")),
                !leading_dot,
                "rule={rule}"
            );
            assert!(no_proxy.matches(&sub), "rule={rule}");
            assert!(no_proxy.matches(&sub.to_ascii_uppercase()), "rule={rule}");
            assert!(no_proxy.matches(&format!("{sub}.")), "rule={rule}");
            assert!(!no_proxy.matches(&sibling), "rule={rule}");
            assert!(!no_proxy.matches(&format!(".{domain}")), "rule={rule}");
            assert!(!no_proxy.matches(&format!("{domain}..")), "rule={rule}");
            assert!(!no_proxy.matches("127.0.0.1"), "rule={rule}");
        }
        Some(p) => {
            let other = p.wrapping_add(1);
            assert_eq!(
                no_proxy.matches(&format!("{domain}:{p}")),
                !leading_dot,
                "rule={rule}"
            );
            assert!(
                !no_proxy.matches(&format!("{domain}:{other}")),
                "rule={rule}"
            );
            assert!(!no_proxy.matches(&domain), "rule={rule}");
            assert!(no_proxy.matches(&format!("{sub}:{p}")), "rule={rule}");
            assert!(
                no_proxy.matches(&format!("{}.:{p}", sub.to_ascii_uppercase())),
                "rule={rule}"
            );
            assert!(!no_proxy.matches(&format!("{sub}:{other}")), "rule={rule}");
            assert!(!no_proxy.matches(&format!("{sibling}:{p}")), "rule={rule}");
            assert!(!no_proxy.matches(&format!("{domain}:+{p}")), "rule={rule}");
        }
    }

    // ASCII case-insensitivity only: Unicode Kelvin sign (\u{212a}) must not fold to 'k'.
    let k_rule = NoProxy::new("example.kom");
    assert!(!k_rule.matches("example.\u{212a}om"));
}

fn fuzz_wildcard_rule(u: &mut Unstructured<'_>) {
    let Ok(domain) = gen_domain(u) else {
        return;
    };
    let no_proxy = NoProxy::new(" , * , ");
    assert!(no_proxy.matches(&domain));
    assert!(no_proxy.matches("127.0.0.1"));
    assert!(no_proxy.matches("[2001:db8::1]:443"));
    assert!(!no_proxy.matches(""));
    assert!(!no_proxy.matches("[2001:db8::1]:99999"));
    assert!(!no_proxy.matches("[2001:db8::/32]:8443"));
}

fn fuzz_ipv4_cidr_rule(u: &mut Unstructured<'_>) {
    let Ok(base) = u.arbitrary::<u32>() else {
        return;
    };
    let Ok(prefix) = u.int_in_range(0u8..=32) else {
        return;
    };
    let Ok(host_bits) = u.arbitrary::<u32>() else {
        return;
    };
    let Ok(port) = gen_optional_port(u) else {
        return;
    };

    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let net_addr = Ipv4Addr::from(base);
    let in_addr = Ipv4Addr::from((base & mask) | (host_bits & !mask));

    let rule = match port {
        Some(p) => format!("{net_addr}/{prefix}:{p}"),
        None => format!("{net_addr}/{prefix}"),
    };
    let no_proxy = NoProxy::new(&rule);

    match port {
        None => {
            assert!(no_proxy.matches(&in_addr.to_string()), "rule={rule}");
            assert!(no_proxy.matches(&format!("{in_addr}:443")), "rule={rule}");
        }
        Some(p) => {
            let other = p.wrapping_add(1);
            assert!(no_proxy.matches(&format!("{in_addr}:{p}")), "rule={rule}");
            assert!(
                !no_proxy.matches(&format!("{in_addr}:{other}")),
                "rule={rule}"
            );
            assert!(!no_proxy.matches(&in_addr.to_string()), "rule={rule}");
        }
    }

    if prefix > 0 {
        let out_addr = Ipv4Addr::from(base ^ (1u32 << (32 - prefix)));
        let probe = match port {
            Some(p) => format!("{out_addr}:{p}"),
            None => out_addr.to_string(),
        };
        assert!(!no_proxy.matches(&probe), "rule={rule} probe={probe}");
    }

    assert!(!no_proxy.matches("2001:db8::1"), "rule={rule}");
    assert!(!no_proxy.matches(&format!("{in_addr}.")), "rule={rule}");

    // Invalid prefixes and signed prefixes must never match.
    let bad = NoProxy::new(&format!(
        "{net_addr}/33, {net_addr}/+{prefix}, [{net_addr}/{prefix}]:443"
    ));
    assert!(!bad.matches(&in_addr.to_string()));
    assert!(!bad.matches(&format!("{in_addr}:443")));
}

fn fuzz_ipv6_cidr_rule(u: &mut Unstructured<'_>) {
    let Ok(base) = u.arbitrary::<u128>() else {
        return;
    };
    let Ok(prefix) = u.int_in_range(0u8..=128) else {
        return;
    };
    let Ok(host_bits) = u.arbitrary::<u128>() else {
        return;
    };
    let Ok(port) = gen_optional_port(u) else {
        return;
    };

    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    let net_addr = Ipv6Addr::from(base);
    let in_addr = Ipv6Addr::from((base & mask) | (host_bits & !mask));

    let rule = match port {
        Some(p) => format!("[{net_addr}/{prefix}]:{p}"),
        None => {
            if u.arbitrary::<bool>().unwrap_or(false) {
                format!("[{net_addr}/{prefix}]")
            } else {
                format!("{net_addr}/{prefix}")
            }
        }
    };
    let no_proxy = NoProxy::new(&rule);

    match port {
        None => {
            assert!(no_proxy.matches(&in_addr.to_string()), "rule={rule}");
            assert!(no_proxy.matches(&format!("[{in_addr}]")), "rule={rule}");
            assert!(no_proxy.matches(&format!("[{in_addr}]:443")), "rule={rule}");
        }
        Some(p) => {
            let other = p.wrapping_add(1);
            assert!(no_proxy.matches(&format!("[{in_addr}]:{p}")), "rule={rule}");
            assert!(
                !no_proxy.matches(&format!("[{in_addr}]:{other}")),
                "rule={rule}"
            );
            assert!(!no_proxy.matches(&in_addr.to_string()), "rule={rule}");
        }
    }

    if prefix > 0 {
        let out_addr = Ipv6Addr::from(base ^ (1u128 << (128 - prefix)));
        let probe = match port {
            Some(p) => format!("[{out_addr}]:{p}"),
            None => out_addr.to_string(),
        };
        assert!(!no_proxy.matches(&probe), "rule={rule} probe={probe}");
    }

    assert!(!no_proxy.matches("127.0.0.1"), "rule={rule}");
    assert!(
        !no_proxy.matches(&rule),
        "CIDR rule must not match itself as host"
    );

    // Out-of-range prefix, signed prefix, and malformed suffix must never match.
    let bad = NoProxy::new(&format!(
        "{net_addr}/129, [{net_addr}/129]:443, [{net_addr}/+{prefix}]:443, [{net_addr}]/{prefix}"
    ));
    assert!(!bad.matches(&in_addr.to_string()));
    assert!(!bad.matches(&format!("[{in_addr}]:443")));
}

fn fuzz_ip_suffix_isolation(u: &mut Unstructured<'_>) {
    let Ok(a) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(b) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(c) = u.arbitrary::<u8>() else {
        return;
    };
    let Ok(d) = u.arbitrary::<u8>() else {
        return;
    };
    let ip = format!("{a}.{b}.{c}.{d}");
    let suffix = format!("{b}.{c}.{d}");
    let no_proxy = NoProxy::new(&format!("{suffix}, .{suffix}"));
    assert!(
        !no_proxy.matches(&ip),
        "IPv4 literal {ip} must never match domain suffix rule {suffix}"
    );
}

fn gen_optional_port(u: &mut Unstructured<'_>) -> arbitrary::Result<Option<u16>> {
    if u.arbitrary::<bool>()? {
        Ok(Some(u.arbitrary::<u16>()?))
    } else {
        Ok(None)
    }
}

fn gen_domain(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let labels = u.int_in_range(2usize..=3)?;
    let mut parts = Vec::with_capacity(labels);
    for _ in 0..labels {
        let mut label = gen_string(u, LABEL_ALPHABET, 1..=8)?;
        if label.bytes().all(|b| b.is_ascii_digit()) {
            label.push('a');
        }
        parts.push(label);
    }
    Ok(parts.join("."))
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
