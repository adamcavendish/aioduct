#![no_main]

use aioduct::Netrc;
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;

const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const WORD_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-@#";
const QUOTED_CRED_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !@#$%^&*()-_=+[]{}|;:'\",.<>?/\\\t\r\n";

const IPV6_HOSTS: &[(&str, &str)] = &[
    ("::1", "::1"),
    ("[::1]", "::1"),
    ("2001:DB8::1", "2001:db8::1"),
    ("[2001:DB8::1]", "2001:db8::1"),
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_netrc(data);
    fuzz_structured_netrc(data);
});

fn fuzz_raw_netrc(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let parsed = Netrc::parse(text);
        let _ = format!("{:?}", parsed.clone());
    }

    let lossy = String::from_utf8_lossy(data);
    let parsed_lossy = Netrc::parse(&lossy);
    let _ = format!("{parsed_lossy:?}");
}

fn fuzz_structured_netrc(data: &[u8]) {
    let mut u = Unstructured::new(data);

    let Ok(use_ipv6) = u.arbitrary::<bool>() else {
        return;
    };
    let (host_first, host_duplicate, canonical_host) = if use_ipv6 {
        let Ok(idx) = u.int_in_range(0usize..=IPV6_HOSTS.len() - 1) else {
            return;
        };
        let (first, canonical) = IPV6_HOSTS[idx];
        let dup = if first.starts_with('[') {
            canonical.to_string()
        } else {
            format!("[{}]", canonical.to_ascii_uppercase())
        };
        (first.to_string(), dup, canonical.to_string())
    } else {
        let Ok(domain) = gen_mixed_domain(&mut u) else {
            return;
        };
        let canonical = domain.to_ascii_lowercase();
        let dup = canonical.to_ascii_uppercase();
        (domain, dup, canonical)
    };

    let Ok(login) = gen_credential(&mut u) else {
        return;
    };
    let Ok(password) = gen_credential(&mut u) else {
        return;
    };
    let Ok(has_default) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(default_login) = gen_credential(&mut u) else {
        return;
    };
    let Ok(default_password) = gen_credential(&mut u) else {
        return;
    };
    let Ok(use_passwd_alias) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(use_crlf) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(default_before_machine) = u.arbitrary::<bool>() else {
        return;
    };
    let Ok(include_macdef) = u.arbitrary::<bool>() else {
        return;
    };

    let nl = if use_crlf { "\r\n" } else { "\n" };
    let pass_kw = if use_passwd_alias {
        "passwd"
    } else {
        "password"
    };

    let mut noisy = String::new();
    noisy.push_str("# machine comment.invalid login c_user password c_pass");
    noisy.push_str(nl);
    noisy.push_str("\t# default login comment_def password comment_def");
    noisy.push_str(nl);

    // Empty machine names must be ignored.
    noisy.push_str("machine \"\" login empty_user password empty_pass");
    noisy.push_str(nl);

    let default_block = format!(
        "default login {} {} {} # trailing default comment{nl}",
        format_token(&default_login, true),
        pass_kw,
        format_token(&default_password, true),
    );
    let machine_block = format!(
        "machine {host_first}{nl}  login {}{nl}  account ignored_acct{nl}  {pass_kw} {} # inline{nl}",
        format_token(&login, u.arbitrary::<bool>().unwrap_or(true)),
        format_token(&password, u.arbitrary::<bool>().unwrap_or(true)),
    );

    if has_default && default_before_machine {
        noisy.push_str(&default_block);
    }
    noisy.push_str(&machine_block);

    if include_macdef {
        noisy.push_str("  macdef init");
        noisy.push_str(nl);
        noisy.push_str("    machine macdef.invalid login m_user password m_pass");
        noisy.push_str(nl);
        noisy.push_str("    default login m_def password m_def");
        noisy.push_str(nl);
        noisy.push_str("    password overwritten_inside_macdef");
        noisy.push_str(nl);
        noisy.push_str("   \t");
        noisy.push_str(nl);
    }

    // Duplicate machine with alternate casing / IPv6 brackets must lose to the first entry.
    noisy.push_str(&format!(
        "machine {host_duplicate} login dup_user password dup_pass{nl}"
    ));

    if has_default && !default_before_machine {
        noisy.push_str(&default_block);
    }
    if has_default {
        // Duplicate default must lose to the first default entry.
        noisy.push_str(&format!(
            "default login dup_default_user password dup_default_pass{nl}"
        ));
    }

    let mut canonical = format!(
        "machine {canonical_host} login {} password {}\n",
        format_token(&login, true),
        format_token(&password, true),
    );
    if has_default {
        canonical.push_str(&format!(
            "default login {} password {}\n",
            format_token(&default_login, true),
            format_token(&default_password, true),
        ));
    }

    // With exactly one entry in `entries`, `Debug` formatting is deterministic and
    // checks exact semantic equivalence (comments, escapes, macdef, precedence,
    // empty-machine rejection, case-insensitivity, and IPv6 bracket normalization).
    let parsed_noisy = Netrc::parse(&noisy);
    let parsed_canonical = Netrc::parse(&canonical);
    assert_eq!(
        format!("{parsed_noisy:?}"),
        format!("{parsed_canonical:?}"),
        "netrc semantic mismatch\nnoisy:\n{noisy}\ncanonical:\n{canonical}"
    );
}

fn gen_mixed_domain(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    let labels = u.int_in_range(2usize..=3)?;
    let mut parts = Vec::with_capacity(labels);
    for _ in 0..labels {
        parts.push(gen_string(u, LABEL_ALPHABET, 1..=8)?);
    }
    Ok(parts.join("."))
}

fn gen_credential(u: &mut Unstructured<'_>) -> arbitrary::Result<String> {
    match u.int_in_range(0u8..=3)? {
        0 => Ok(String::new()),
        1 => Ok("machine".to_string()),
        2 => Ok("default".to_string()),
        _ => {
            if u.arbitrary::<bool>()? {
                gen_string(u, QUOTED_CRED_ALPHABET, 0..=24)
            } else {
                gen_string(u, WORD_ALPHABET, 1..=16)
            }
        }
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

fn format_token(value: &str, force_quote: bool) -> String {
    let can_unquote = !force_quote
        && !value.is_empty()
        && !value.starts_with('#')
        && !value.starts_with('"')
        && !value.bytes().any(|b| b.is_ascii_whitespace());
    if can_unquote {
        return value.to_string();
    }

    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
