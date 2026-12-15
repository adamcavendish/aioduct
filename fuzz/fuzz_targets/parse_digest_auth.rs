#![no_main]

use aioduct::__fuzz::digest_auth::{
    StructuredChallengeSpec, StructuredDigestInput, check_raw_digest_auth,
    check_structured_digest_auth,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_CHALLENGES: usize = 6;

const TOKEN_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
const QUOTED_TEXT_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -._~/:;,=\"\\";
const TOKEN68_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/";
const PATH_SEG_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~";

const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "HEAD"];
const ALGORITHMS: &[Option<&str>] = &[
    None,
    Some("MD5"),
    Some("md5"),
    Some("MD5-sess"),
    Some("SHA-256"),
    Some("sha-256"),
    Some("SHA-256-sess"),
    Some("SHA-512-256"),
    Some("AKAv2-MD5"),
    Some("UNKNOWN"),
];
const QOPS: &[Option<&str>] = &[
    None,
    Some("auth"),
    Some("AUTH"),
    Some("auth, auth-int"),
    Some("auth-int, auth"),
    Some(" , auth-int , , AUTH , custom "),
    Some("auth-int"),
    Some(""),
    Some("auth-conf, custom"),
];
const CHARSETS: &[Option<&str>] = &[
    None,
    Some("UTF-8"),
    Some("utf-8"),
    Some("ISO-8859-1"),
    Some("latin1"),
];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let raw_res = check_raw_digest_auth(data);
    assert!(
        raw_res.is_ok(),
        "raw digest auth invariant failed: {raw_res:?}"
    );

    fuzz_structured_digest_auth(data);
});

fn fuzz_structured_digest_auth(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(input) = build_structured_input(&mut u) else {
        return;
    };
    let res = check_structured_digest_auth(input);
    assert!(
        res.is_ok(),
        "structured digest auth invariant failed: {res:?}"
    );
}

fn build_structured_input(u: &mut Unstructured<'_>) -> arbitrary::Result<StructuredDigestInput> {
    let username = match u.int_in_range(0u8..=4)? {
        0 => gen_string(u, QUOTED_TEXT_ALPHABET, 1..=20)?,
        1 => "Jäsøn Doe".to_owned(),
        2 => format!("用户-{}", gen_string(u, TOKEN_ALPHABET, 1..=8)?),
        3 => format!("bad\r\n{}", gen_string(u, TOKEN_ALPHABET, 1..=6)?),
        _ => format!("u\"s\\r-{}", gen_string(u, TOKEN_ALPHABET, 1..=8)?),
    };
    let password = gen_string(u, QUOTED_TEXT_ALPHABET, 0..=20)?;
    let method = METHODS[u.int_in_range(0..=METHODS.len() - 1)?].to_owned();
    let seg = gen_string(u, PATH_SEG_ALPHABET, 1..=10)?;
    let query = gen_string(u, PATH_SEG_ALPHABET, 0..=8)?;
    let path_and_query = if query.is_empty() {
        format!("/{seg}")
    } else {
        format!("/{seg}?k={query}")
    };

    let count = u.int_in_range(1..=MAX_CHALLENGES)?;
    let mut challenges = Vec::with_capacity(count);
    for _ in 0..count {
        challenges.push(gen_challenge_spec(u)?);
    }

    Ok(StructuredDigestInput {
        username,
        password,
        method,
        path_and_query,
        challenges,
    })
}

fn gen_challenge_spec(u: &mut Unstructured<'_>) -> arbitrary::Result<StructuredChallengeSpec> {
    match u.int_in_range(0u8..=5)? {
        0 => {
            let realm = if u.arbitrary::<bool>()? {
                "simple, Digest realm=\"spoof\", nonce=\"spoof\", algorithm=SHA-256, qop=\"auth\""
                    .to_owned()
            } else {
                gen_string(u, QUOTED_TEXT_ALPHABET, 0..=20)?
            };
            Ok(StructuredChallengeSpec::DecoyBasic { realm })
        }
        1 => {
            let scheme = match u.int_in_range(0u8..=2)? {
                0 => "Bearer",
                1 => "Negotiate",
                _ => "HOBA",
            };
            Ok(StructuredChallengeSpec::DecoyBare {
                scheme: scheme.to_owned(),
            })
        }
        2 => {
            let mut token = gen_string(u, TOKEN68_ALPHABET, 1..=16)?;
            for _ in 0..u.int_in_range(0u8..=2)? {
                token.push('=');
            }
            Ok(StructuredChallengeSpec::DecoyToken68 {
                scheme: "Negotiate".to_owned(),
                token,
            })
        }
        _ => {
            let realm = if u.int_in_range(0u8..=7)? == 0 {
                None
            } else if u.int_in_range(0u8..=7)? == 0 {
                Some("café \"realm\"\\1".to_owned())
            } else {
                Some(gen_string(u, QUOTED_TEXT_ALPHABET, 0..=20)?)
            };
            let nonce = if u.int_in_range(0u8..=7)? == 0 {
                None
            } else {
                Some(gen_string(u, QUOTED_TEXT_ALPHABET, 1..=24)?)
            };
            let opaque = if u.arbitrary::<bool>()? {
                Some(gen_string(u, QUOTED_TEXT_ALPHABET, 0..=20)?)
            } else {
                None
            };
            let algorithm =
                ALGORITHMS[u.int_in_range(0..=ALGORITHMS.len() - 1)?].map(str::to_owned);
            let qop = QOPS[u.int_in_range(0..=QOPS.len() - 1)?].map(str::to_owned);
            let charset = CHARSETS[u.int_in_range(0..=CHARSETS.len() - 1)?].map(str::to_owned);
            let userhash = match u.int_in_range(0u8..=2)? {
                0 => None,
                1 => Some(true),
                _ => Some(false),
            };
            let stale = match u.int_in_range(0u8..=2)? {
                0 => None,
                1 => Some(true),
                _ => Some(false),
            };
            let duplicate_realm = u.int_in_range(0u8..=5)? == 0;
            let quote_params = u.arbitrary()?;
            let upper_keys = u.arbitrary()?;

            Ok(StructuredChallengeSpec::Digest {
                realm,
                nonce,
                opaque,
                algorithm,
                qop,
                charset,
                userhash,
                stale,
                duplicate_realm,
                quote_params,
                upper_keys,
            })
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
