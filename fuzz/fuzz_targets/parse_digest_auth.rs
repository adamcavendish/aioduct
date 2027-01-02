#![no_main]

use aioduct::__fuzz::digest_auth::{
    DigestAlgorithm, DigestAuth, DigestQop, PreparedDigestChallenge, has_qop_auth, is_tchar,
    is_valid_header_text, parse_challenges, push_escaped_quoted_string, push_rfc5987_value,
};
use http::header::{HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, Uri};

#[derive(Clone, Copy, Debug)]
struct SplitMix64(u64);
impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_array(&mut self) -> [u8; 8] {
        self.next_u64().to_le_bytes()
    }
}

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

const MAX_RAW_LINES: usize = 16;

/// One structured challenge entry used to test multi-challenge RFC 7616 parsing.
#[derive(Clone, Debug)]
enum StructuredChallengeSpec {
    /// A decoy `Basic` challenge, optionally embedding spoofed `Digest` text in its realm.
    DecoyBasic { realm: String },
    /// A bare scheme without parameters (for example `Bearer` or `Negotiate`).
    DecoyBare { scheme: String },
    /// A scheme with a `token68` payload.
    DecoyToken68 { scheme: String, token: String },
    /// A `Digest` challenge with configurable RFC 7616 parameters.
    Digest {
        realm: Option<String>,
        nonce: Option<String>,
        opaque: Option<String>,
        algorithm: Option<String>,
        qop: Option<String>,
        charset: Option<String>,
        userhash: Option<bool>,
        stale: Option<bool>,
        duplicate_realm: bool,
        quote_params: bool,
        upper_keys: bool,
    },
}

/// Structured input for end-to-end RFC 7616 challenge selection and response verification.
#[derive(Clone, Debug)]
struct StructuredDigestInput {
    username: String,
    password: String,
    method: String,
    path_and_query: String,
    challenges: Vec<StructuredChallengeSpec>,
}

/// Fuzz raw `WWW-Authenticate` / `Authentication-Info`-shaped inputs for panic-freedom
/// and RFC 7616 / RFC 9110 invariants.
fn check_raw_digest_auth(data: &[u8]) -> Result<(), String> {
    if let Ok(text) = std::str::from_utf8(data) {
        check_raw_challenge_text(text)?;

        // Also exercise auth-param parsing on `Authentication-Info`-style bare
        // parameter lists by prefixing with a valid scheme token.
        let prefixed = format!("Digest {text}");
        check_raw_challenge_text(&prefixed)?;
    }

    if let Ok(value) = HeaderValue::from_bytes(data) {
        let mut single = HeaderMap::new();
        single.append(WWW_AUTHENTICATE, value);
        exercise_www_authenticate_headers(&single)?;
    }

    let mut multi = HeaderMap::new();
    for line in data.split(|byte| *byte == b'\n').take(MAX_RAW_LINES) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(WWW_AUTHENTICATE, value);
        }
    }
    exercise_www_authenticate_headers(&multi)?;

    Ok(())
}

/// Fuzz structured multi-challenge headers and verify selection order, single- vs
/// multi-header parity, quoting rules, `userhash`, `username*`, and response hashes.
fn check_structured_digest_auth(input: StructuredDigestInput) -> Result<(), String> {
    let Ok(method) = Method::from_bytes(input.method.as_bytes()) else {
        return Ok(());
    };
    let Ok(uri) = format!("http://example.org{}", input.path_and_query).parse::<Uri>() else {
        return Ok(());
    };

    let mut formatted_lines = Vec::with_capacity(input.challenges.len());
    for spec in &input.challenges {
        formatted_lines.push(format_challenge_spec(spec));
    }
    let combined_line = formatted_lines.join(", ");

    let Ok(combined_hv) = HeaderValue::from_bytes(combined_line.as_bytes()) else {
        return Ok(());
    };
    let mut single_headers = HeaderMap::new();
    single_headers.append(WWW_AUTHENTICATE, combined_hv);

    let mut multi_headers = HeaderMap::new();
    for line in &formatted_lines {
        let Ok(hv) = HeaderValue::from_bytes(line.as_bytes()) else {
            return Ok(());
        };
        multi_headers.append(WWW_AUTHENTICATE, hv);
    }

    let auth = DigestAuth::new(input.username.clone(), input.password.clone());
    let single_prepared = auth.prepare(&single_headers);
    let multi_prepared = auth.prepare(&multi_headers);

    let expected = expected_best_challenge(&input.challenges);
    match (&single_prepared, &multi_prepared, &expected) {
        (None, None, None) => return Ok(()),
        (Some(s), Some(m), Some(e)) => {
            assert_prepared_matches(s, e, "single-header")?;
            assert_prepared_matches(m, e, "multi-header")?;
        }
        _ => {
            return Err(format!(
                "challenge selection mismatch: single={single_prepared:?}, multi={multi_prepared:?}, expected={expected:?}, combined={combined_line:?}"
            ));
        }
    }

    let Some(prepared) = single_prepared else {
        return Ok(());
    };
    let path = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    if !is_valid_header_text(&input.username) || !is_valid_header_text(path) {
        if auth.can_authorize_prepared(&method, &uri, &prepared) {
            return Err("CTL username or path must fail can_authorize_prepared".to_owned());
        }
        if auth
            .authorize_prepared_with_cnonce(&method, &uri, &prepared, [0x11; 8])
            .is_some()
        {
            return Err("CTL username or path must fail authorize_prepared_with_cnonce".to_owned());
        }
        return Ok(());
    }

    if !auth.can_authorize_prepared(&method, &uri, &prepared) {
        return Err(format!(
            "valid prepared challenge failed can_authorize_prepared for combined={combined_line:?}"
        ));
    }

    let cnonce = "0123456789abcdef";
    let nc = "00000001";
    let single_auth = auth
        .authorization_value(&method, &uri, &prepared, nc, cnonce)
        .ok_or_else(|| "single authorization_value returned None".to_owned())?;
    let multi_prepared = multi_prepared.ok_or_else(|| "missing multi_prepared".to_owned())?;
    let multi_auth = auth
        .authorization_value(&method, &uri, &multi_prepared, nc, cnonce)
        .ok_or_else(|| "multi authorization_value returned None".to_owned())?;

    if single_auth != multi_auth {
        return Err(format!(
            "single-header vs multi-header Authorization diverged: {single_auth:?} vs {multi_auth:?}"
        ));
    }

    verify_authorization_header(
        &single_auth,
        &input.username,
        &input.password,
        &method,
        path,
        &prepared,
        Some(nc),
        Some(cnonce),
    )?;

    Ok(())
}

fn check_raw_challenge_text(text: &str) -> Result<(), String> {
    let Some(challenges) = parse_challenges(text) else {
        return Ok(());
    };
    for challenge in challenges {
        if challenge.scheme.is_empty()
            || !challenge.scheme.bytes().all(is_tchar)
            || challenge.scheme != challenge.scheme.to_ascii_lowercase()
        {
            return Err(format!("invalid parsed scheme: {:?}", challenge.scheme));
        }
        for key in challenge.params.keys() {
            if key.is_empty() || !key.bytes().all(is_tchar) || *key != key.to_ascii_lowercase() {
                return Err(format!("invalid parsed param key: {key:?}"));
            }
        }
    }
    Ok(())
}

fn exercise_www_authenticate_headers(headers: &HeaderMap) -> Result<(), String> {
    let probe = DigestAuth::new("alice".to_owned(), "secret".to_owned());
    let Some(prepared) = probe.prepare(headers) else {
        return Ok(());
    };

    if !is_valid_header_text(&prepared.realm)
        || !is_valid_header_text(&prepared.nonce)
        || prepared
            .opaque
            .as_deref()
            .is_some_and(|o| !is_valid_header_text(o))
    {
        return Err(format!("prepared challenge leaked CTLs: {prepared:?}"));
    }
    if prepared.algorithm.is_sess() && prepared.qop != DigestQop::Auth {
        return Err(format!(
            "-sess algorithm accepted without qop=auth: {prepared:?}"
        ));
    }

    let uri = Uri::from_static("http://example.org/dir/index.html?a=1");
    let path = "/dir/index.html?a=1";

    // CTL username must always be rejected, even when userhash=true.
    let ctl_auth = DigestAuth::new("alice\r\nX-Injected: 1".to_owned(), "secret".to_owned());
    if ctl_auth.can_authorize_prepared(&Method::GET, &uri, &prepared)
        || ctl_auth
            .authorize_prepared_with_cnonce(&Method::GET, &uri, &prepared, [0x22; 8])
            .is_some()
    {
        return Err("CTL username was not rejected".to_owned());
    }

    let mut fuzz_rng = SplitMix64::new(0xD16E_57F0_2200_0001);
    for (username, password) in [
        ("alice\"\\user", "p:a:s:s"),
        ("Jäsøn Doe", "Secret, or not?"),
    ] {
        let auth = DigestAuth::new(username.to_owned(), password.to_owned());
        if !auth.can_authorize_prepared(&Method::GET, &uri, &prepared) {
            return Err(format!(
                "valid credentials rejected by can_authorize_prepared for {prepared:?}"
            ));
        }

        let first = auth
            .authorize_prepared_with_cnonce(&Method::GET, &uri, &prepared, fuzz_rng.next_array())
            .ok_or_else(|| "first authorize_prepared_with_cnonce returned None".to_owned())?;
        let second = auth
            .authorize_prepared_with_cnonce(&Method::GET, &uri, &prepared, fuzz_rng.next_array())
            .ok_or_else(|| "second authorize_prepared_with_cnonce returned None".to_owned())?;

        let expected_nc1 = (prepared.qop == DigestQop::Auth).then_some("00000001");
        let expected_nc2 = (prepared.qop == DigestQop::Auth).then_some("00000002");

        verify_authorization_header(
            &first,
            username,
            password,
            &Method::GET,
            path,
            &prepared,
            expected_nc1,
            None,
        )?;
        verify_authorization_header(
            &second,
            username,
            password,
            &Method::GET,
            path,
            &prepared,
            expected_nc2,
            None,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_authorization_header(
    header: &HeaderValue,
    username: &str,
    password: &str,
    method: &Method,
    path: &str,
    prepared: &PreparedDigestChallenge,
    expected_nc: Option<&str>,
    expected_cnonce: Option<&str>,
) -> Result<(), String> {
    let text = std::str::from_utf8(header.as_bytes())
        .map_err(|err| format!("emitted Authorization is not UTF-8: {err}"))?;
    if !is_valid_header_text(text) {
        return Err(format!("emitted Authorization contains CTLs: {text:?}"));
    }
    if !text.starts_with("Digest ") {
        return Err(format!(
            "emitted Authorization missing Digest prefix: {text:?}"
        ));
    }

    // RFC 7616 §3.4: algorithm, qop, nc MUST NOT be quoted; stale MUST NOT be echoed.
    // Inspect top-level auth-param entries rather than raw substrings so quoted
    // values (for example `opaque="..., stale=true"`) do not false-positive.
    for (name, raw_value) in parse_top_level_auth_params(&text["Digest ".len()..])? {
        if name.eq_ignore_ascii_case("stale") {
            return Err(format!(
                "emitted Authorization must not echo `stale` parameter: {text:?}"
            ));
        }
        if (name.eq_ignore_ascii_case("qop")
            || name.eq_ignore_ascii_case("nc")
            || name.eq_ignore_ascii_case("algorithm"))
            && raw_value.starts_with('"')
        {
            return Err(format!(
                "emitted Authorization quoted non-quoted parameter `{name}`: {text:?}"
            ));
        }
    }

    let parsed = parse_challenges(text)
        .ok_or_else(|| format!("emitted Authorization failed to re-parse: {text:?}"))?;
    if parsed.len() != 1 {
        return Err(format!(
            "emitted Authorization parsed into {} challenges instead of 1: {text:?}",
            parsed.len()
        ));
    }
    let cred = &parsed[0];
    if cred.scheme != "digest" || cred.has_duplicate_param {
        return Err(format!(
            "emitted Authorization has wrong scheme or duplicate params: {text:?}"
        ));
    }

    if cred.params.get("realm").map(String::as_str) != Some(prepared.realm.as_str()) {
        return Err(format!("realm round-trip mismatch in {text:?}"));
    }
    if cred.params.get("nonce").map(String::as_str) != Some(prepared.nonce.as_str()) {
        return Err(format!("nonce round-trip mismatch in {text:?}"));
    }
    if cred.params.get("opaque").map(String::as_str) != prepared.opaque.as_deref() {
        return Err(format!("opaque round-trip mismatch in {text:?}"));
    }
    if cred.params.get("uri").map(String::as_str) != Some(path) {
        return Err(format!("uri mismatch in {text:?}"));
    }

    let alg = prepared.algorithm;
    if prepared.userhash {
        if cred.params.contains_key("username*") {
            return Err(format!("userhash must not emit username*: {text:?}"));
        }
        if cred.params.get("userhash").map(String::as_str) != Some("true") {
            return Err(format!("userhash=true missing in {text:?}"));
        }
        let expected_userhash = alg.hash_hex(&format!("{username}:{}", prepared.realm));
        if cred.params.get("username").map(String::as_str) != Some(expected_userhash.as_str()) {
            return Err(format!("hashed username mismatch in {text:?}"));
        }
    } else if username.is_ascii() {
        if cred.params.contains_key("username*") || cred.params.contains_key("userhash") {
            return Err(format!(
                "ASCII username without userhash emitted username* or userhash: {text:?}"
            ));
        }
        if cred.params.get("username").map(String::as_str) != Some(username) {
            return Err(format!("ASCII username round-trip mismatch in {text:?}"));
        }
    } else {
        if cred.params.contains_key("username") || cred.params.contains_key("userhash") {
            return Err(format!(
                "non-ASCII username without userhash must emit only username*: {text:?}"
            ));
        }
        let mut expected_star = String::from("UTF-8''");
        push_rfc5987_value(&mut expected_star, username);
        if cred.params.get("username*").map(String::as_str) != Some(expected_star.as_str()) {
            return Err(format!("username* RFC 5987 mismatch in {text:?}"));
        }
    }

    let expected_alg = if prepared.algorithm_specified || alg != DigestAlgorithm::Md5 {
        Some(alg.as_str())
    } else {
        None
    };
    if cred.params.get("algorithm").map(String::as_str) != expected_alg {
        return Err(format!(
            "algorithm parameter mismatch: expected {expected_alg:?} in {text:?}"
        ));
    }

    let response = cred
        .params
        .get("response")
        .ok_or_else(|| format!("missing response parameter in {text:?}"))?;
    let expected_hex_len = match alg {
        DigestAlgorithm::Md5 | DigestAlgorithm::Md5Sess => 32,
        DigestAlgorithm::Sha256 | DigestAlgorithm::Sha256Sess => 64,
    };
    if response.len() != expected_hex_len
        || !response
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!("invalid response hex format: {response:?}"));
    }

    let mut ha1 = alg.hash_hex(&format!("{username}:{}:{password}", prepared.realm));
    let ha2 = alg.hash_hex(&format!("{}:{path}", method.as_str()));

    let expected_response = match prepared.qop {
        DigestQop::Auth => {
            if cred.params.get("qop").map(String::as_str) != Some("auth") {
                return Err(format!("expected qop=auth in {text:?}"));
            }
            let nc = cred
                .params
                .get("nc")
                .ok_or_else(|| format!("missing nc in {text:?}"))?;
            if let Some(exp_nc) = expected_nc
                && nc != exp_nc
            {
                return Err(format!("nc mismatch: got {nc:?}, expected {exp_nc:?}"));
            }
            let cnonce = cred
                .params
                .get("cnonce")
                .ok_or_else(|| format!("missing cnonce in {text:?}"))?;
            if let Some(exp_cnonce) = expected_cnonce
                && cnonce != exp_cnonce
            {
                return Err(format!(
                    "cnonce mismatch: got {cnonce:?}, expected {exp_cnonce:?}"
                ));
            }
            if alg.is_sess() {
                ha1 = alg.hash_hex(&format!("{ha1}:{}:{cnonce}", prepared.nonce));
            }
            alg.hash_hex(&format!(
                "{ha1}:{}:{nc}:{cnonce}:auth:{ha2}",
                prepared.nonce
            ))
        }
        DigestQop::None => {
            if cred.params.contains_key("qop")
                || cred.params.contains_key("nc")
                || cred.params.contains_key("cnonce")
            {
                return Err(format!(
                    "legacy no-qop Authorization emitted qop/nc/cnonce: {text:?}"
                ));
            }
            alg.hash_hex(&format!("{ha1}:{}:{ha2}", prepared.nonce))
        }
    };

    if response != &expected_response {
        return Err(format!(
            "response digest mismatch: got {response}, expected {expected_response}"
        ));
    }

    Ok(())
}

fn format_challenge_spec(spec: &StructuredChallengeSpec) -> String {
    match spec {
        StructuredChallengeSpec::DecoyBasic { realm } => {
            let mut out = String::from("Basic realm=\"");
            push_escaped_quoted_string(&mut out, realm);
            out.push('"');
            out
        }
        StructuredChallengeSpec::DecoyBare { scheme } => scheme.clone(),
        StructuredChallengeSpec::DecoyToken68 { scheme, token } => format!("{scheme} {token}"),
        StructuredChallengeSpec::Digest {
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
        } => {
            let mut params = Vec::new();
            let push_param = |params: &mut Vec<String>, key: &str, val: &str, force_quote: bool| {
                let k = if *upper_keys {
                    key.to_ascii_uppercase()
                } else {
                    key.to_owned()
                };
                if force_quote || *quote_params || val.is_empty() || !val.bytes().all(is_tchar) {
                    let mut quoted = String::with_capacity(val.len() + 2);
                    quoted.push('"');
                    push_escaped_quoted_string(&mut quoted, val);
                    quoted.push('"');
                    params.push(format!("{k}={quoted}"));
                } else {
                    params.push(format!("{k}={val}"));
                }
            };

            if let Some(realm) = realm {
                push_param(&mut params, "realm", realm, true);
                if *duplicate_realm {
                    let dup_key = if *upper_keys { "realm" } else { "REALM" };
                    params.push(format!("{dup_key}=\"dup\""));
                }
            }
            if let Some(nonce) = nonce {
                push_param(&mut params, "nonce", nonce, true);
            }
            if let Some(opaque) = opaque {
                push_param(&mut params, "opaque", opaque, true);
            }
            if let Some(algorithm) = algorithm {
                push_param(&mut params, "algorithm", algorithm, false);
            }
            if let Some(qop) = qop {
                push_param(&mut params, "qop", qop, false);
            }
            if let Some(charset) = charset {
                push_param(&mut params, "charset", charset, false);
            }
            if let Some(userhash) = userhash {
                let v = if *userhash { "true" } else { "false" };
                push_param(&mut params, "userhash", v, false);
            }
            if let Some(stale) = stale {
                let v = if *stale { "true" } else { "false" };
                push_param(&mut params, "stale", v, false);
            }

            let scheme = if *upper_keys { "DiGeSt" } else { "Digest" };
            if params.is_empty() {
                scheme.to_owned()
            } else {
                format!("{scheme} {}", params.join(", "))
            }
        }
    }
}

fn expected_best_challenge(specs: &[StructuredChallengeSpec]) -> Option<PreparedDigestChallenge> {
    let mut best: Option<PreparedDigestChallenge> = None;

    for spec in specs {
        let StructuredChallengeSpec::Digest {
            realm,
            nonce,
            opaque,
            algorithm,
            qop,
            charset,
            userhash,
            stale,
            duplicate_realm,
            ..
        } = spec
        else {
            continue;
        };

        if *duplicate_realm {
            continue;
        }
        let (Some(realm), Some(nonce)) = (realm, nonce) else {
            continue;
        };
        if !is_valid_header_text(realm)
            || !is_valid_header_text(nonce)
            || opaque.as_deref().is_some_and(|o| !is_valid_header_text(o))
        {
            continue;
        }
        if let Some(cs) = charset
            && !cs.eq_ignore_ascii_case("UTF-8")
        {
            continue;
        }
        let (alg, alg_specified) = match algorithm {
            Some(raw_alg) => match DigestAlgorithm::parse(raw_alg) {
                Some(parsed) => (parsed, true),
                None => continue,
            },
            None => (DigestAlgorithm::Md5, false),
        };
        let parsed_qop = match qop {
            Some(q) => {
                if has_qop_auth(q) {
                    DigestQop::Auth
                } else {
                    continue;
                }
            }
            None => {
                if alg.is_sess() {
                    continue;
                }
                DigestQop::None
            }
        };

        let candidate = PreparedDigestChallenge {
            realm: realm.clone(),
            nonce: nonce.clone(),
            opaque: opaque.clone(),
            algorithm: alg,
            algorithm_specified: alg_specified,
            qop: parsed_qop,
            userhash: userhash.unwrap_or(false),
            stale: stale.unwrap_or(false),
        };
        let is_better = best
            .as_ref()
            .is_none_or(|current| candidate.preference_rank() > current.preference_rank());
        if is_better {
            best = Some(candidate);
        }
    }

    best
}

fn assert_prepared_matches(
    actual: &PreparedDigestChallenge,
    expected: &PreparedDigestChallenge,
    label: &str,
) -> Result<(), String> {
    if actual.realm != expected.realm
        || actual.nonce != expected.nonce
        || actual.opaque != expected.opaque
        || actual.algorithm != expected.algorithm
        || actual.algorithm_specified != expected.algorithm_specified
        || actual.qop != expected.qop
        || actual.userhash != expected.userhash
        || actual.stale != expected.stale
    {
        return Err(format!(
            "{label} prepared challenge mismatch: actual={actual:?}, expected={expected:?}"
        ));
    }
    Ok(())
}

/// Splits the parameter list following `"Digest "` into `(name, raw_value)`
/// pairs while skipping quoted-string contents (including `\"` / `\\` escapes).
fn parse_top_level_auth_params(input: &str) -> Result<Vec<(&str, &str)>, String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut params = Vec::new();

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let name_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b'\t' | b',') {
            i += 1;
        }
        let name = &input[name_start..i];
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(format!(
                "emitted Authorization has malformed auth-param near `{name}` in {input:?}"
            ));
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let val_start = i;
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i = (i + 2).min(bytes.len()),
                    b'"' => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    _ => i += 1,
                }
            }
            if !closed {
                return Err(format!(
                    "emitted Authorization has unterminated quoted-string for `{name}` in {input:?}"
                ));
            }
        } else {
            while i < bytes.len() && !matches!(bytes[i], b',' | b' ' | b'\t') {
                i += 1;
            }
        }
        let raw_value = &input[val_start..i];
        params.push((name, raw_value));
    }

    Ok(params)
}
