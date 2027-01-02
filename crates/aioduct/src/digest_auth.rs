#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Mutex;

use http::header::{HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::redirect::Origin;

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_shim;

#[cfg(test)]
mod tests;

const MAX_TRACKED_NONCES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct NonceCountKey {
    origin: Origin,
    realm: String,
    nonce: String,
}

pub struct DigestAuth {
    username: String,
    password: String,
    nonce_counts: Mutex<HashMap<NonceCountKey, u32>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl DigestAlgorithm {
    pub fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("MD5") {
            Some(Self::Md5)
        } else if value.eq_ignore_ascii_case("MD5-sess") {
            Some(Self::Md5Sess)
        } else if value.eq_ignore_ascii_case("SHA-256") {
            Some(Self::Sha256)
        } else if value.eq_ignore_ascii_case("SHA-256-sess") {
            Some(Self::Sha256Sess)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    pub fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }

    pub fn strength_rank(self) -> u8 {
        match self {
            Self::Sha256 | Self::Sha256Sess => 2,
            Self::Md5 | Self::Md5Sess => 1,
        }
    }

    pub fn hash_hex(self, input: &str) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => md5_hex(input),
            Self::Sha256 | Self::Sha256Sess => sha256_hex(input),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestQop {
    None,
    Auth,
}

#[derive(Clone, Debug)]
pub struct PreparedDigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgorithm,
    pub algorithm_specified: bool,
    pub qop: DigestQop,
    pub userhash: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub stale: bool,
}

impl PreparedDigestChallenge {
    fn from_raw(mut raw: RawChallenge) -> Option<Self> {
        if !raw.scheme.eq_ignore_ascii_case("digest") || raw.has_duplicate_param {
            return None;
        }

        let realm = raw.params.remove("realm")?;
        let nonce = raw.params.remove("nonce")?;
        let opaque = raw.params.remove("opaque");

        if !is_valid_header_text(&realm)
            || !is_valid_header_text(&nonce)
            || opaque.as_deref().is_some_and(|o| !is_valid_header_text(o))
        {
            return None;
        }

        //= references/rfc/rfc7616.txt#section-4
        //# The only allowed value is "UTF-8", to be matched case-insensitively
        //# (see Section 2.3 in [RFC2978]).
        if let Some(charset) = raw.params.get("charset")
            && !charset.eq_ignore_ascii_case("UTF-8")
        {
            return None;
        }

        //= references/rfc/rfc7616.txt#section-3.3
        //# If this is not present, it is assumed to be
        //# "MD5".  If the algorithm is not understood, the challenge SHOULD
        //# be ignored (and a different one used, if there is more than one).
        let (algorithm, algorithm_specified) = match raw.params.get("algorithm") {
            Some(raw_alg) => (DigestAlgorithm::parse(raw_alg)?, true),
            None => (DigestAlgorithm::Md5, false),
        };

        //= references/rfc/rfc7616.txt#section-3.4
        //# Indicates what "quality of protection" the client has applied to
        //# the message.  Its value MUST be one of the alternatives the server
        //# indicated it supports in the WWW-Authenticate header field.  These
        //# values affect the computation of the response.  Note that this is
        //# a single token, not a quoted list of alternatives as in WWW-
        //# Authenticate.
        let qop = match raw.params.get("qop") {
            Some(qop_list) => {
                if has_qop_auth(qop_list) {
                    DigestQop::Auth
                } else {
                    return None;
                }
            }
            None => {
                // RFC 7616 §3.4.2 / RFC 2617 §3.2.2: -sess algorithms depend on cnonce,
                // which cannot be sent without qop.
                if algorithm.is_sess() {
                    return None;
                }
                DigestQop::None
            }
        };

        let userhash = raw
            .params
            .get("userhash")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let stale = raw
            .params
            .get("stale")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));

        Some(Self {
            realm,
            nonce,
            opaque,
            algorithm,
            algorithm_specified,
            qop,
            userhash,
            stale,
        })
    }

    pub fn preference_rank(&self) -> (u8, bool) {
        (self.algorithm.strength_rank(), self.qop == DigestQop::Auth)
    }
}

impl DigestAuth {
    pub fn new(username: String, password: String) -> Self {
        Self {
            username,
            password,
            nonce_counts: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn needs_retry(&self, status: StatusCode, headers: &HeaderMap) -> bool {
        status == StatusCode::UNAUTHORIZED && headers.contains_key(WWW_AUTHENTICATE)
    }

    #[cfg(test)]
    pub(crate) fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<HeaderValue> {
        let challenge = self.prepare(headers)?;
        self.authorize_prepared(method, uri, &challenge)
    }

    #[cfg(test)]
    fn authorize_prepared(
        &self,
        method: &Method,
        uri: &Uri,
        challenge: &PreparedDigestChallenge,
    ) -> Option<HeaderValue> {
        static TEST_CNONCE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = TEST_CNONCE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let cnonce_bytes = crate::core::entropy::SplitMix64::new(seq ^ 0xD16E_5700_0000_0001)
            .next_u64()
            .to_le_bytes();
        self.authorize_prepared_with_cnonce(method, uri, challenge, cnonce_bytes)
    }

    pub fn prepare(&self, headers: &HeaderMap) -> Option<PreparedDigestChallenge> {
        let mut best: Option<PreparedDigestChallenge> = None;

        for header in headers.get_all(WWW_AUTHENTICATE) {
            let Ok(raw_header) = std::str::from_utf8(header.as_bytes()) else {
                continue;
            };
            let Some(challenges) = parse_challenges(raw_header) else {
                continue;
            };
            for raw in challenges {
                let Some(candidate) = PreparedDigestChallenge::from_raw(raw) else {
                    continue;
                };
                //= references/rfc/rfc7616.txt#section-3.7
                //# When the client receives the first challenge, it SHOULD use the first
                //# challenge it supports, unless a local policy dictates otherwise.
                let is_better = best
                    .as_ref()
                    .is_none_or(|current| candidate.preference_rank() > current.preference_rank());
                if is_better {
                    best = Some(candidate);
                }
            }
        }

        best
    }

    /// Authorize a prepared challenge using an explicit fallible entropy
    /// source for RFC 7616 `cnonce` generation.
    ///
    /// Samples entropy outside the internal `nonce_counts` mutex and only when
    /// `challenge.qop == DigestQop::Auth`, failing closed with
    /// [`crate::error::AioductError::Entropy`] without mutating `nc` if the
    /// entropy source fails.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn authorize_prepared_with_entropy(
        &self,
        method: &Method,
        uri: &Uri,
        challenge: &PreparedDigestChallenge,
        fill_random: fn(&mut [u8]) -> Result<(), crate::error::AioductError>,
    ) -> Result<Option<HeaderValue>, crate::error::AioductError> {
        let Some(origin) = Origin::from_uri(uri) else {
            return Ok(None);
        };
        if challenge.qop == DigestQop::None {
            return Ok(self.authorization_value(method, uri, challenge, "00000001", ""));
        }
        let cnonce_bytes = crate::entropy::fill_array_with::<8>(fill_random)?;
        Ok(self.authorize_prepared_for_origin(method, uri, origin, challenge, cnonce_bytes))
    }

    /// Pure deterministic Digest authorization using explicit 64-bit `cnonce`
    /// bytes.
    #[cfg(any(test, feature = "__fuzz"))]
    pub fn authorize_prepared_with_cnonce(
        &self,
        method: &Method,
        uri: &Uri,
        challenge: &PreparedDigestChallenge,
        cnonce_bytes: [u8; 8],
    ) -> Option<HeaderValue> {
        let origin = Origin::from_uri(uri)?;
        self.authorize_prepared_for_origin(method, uri, origin, challenge, cnonce_bytes)
    }

    fn authorize_prepared_for_origin(
        &self,
        method: &Method,
        uri: &Uri,
        origin: Origin,
        challenge: &PreparedDigestChallenge,
        cnonce_bytes: [u8; 8],
    ) -> Option<HeaderValue> {
        if challenge.qop == DigestQop::None {
            return self.authorization_value(method, uri, challenge, "00000001", "");
        }

        let key = NonceCountKey {
            origin,
            realm: challenge.realm.clone(),
            nonce: challenge.nonce.clone(),
        };

        let mut counts = self
            .nonce_counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let existing_nc = counts.get(&key).copied();
        //= references/rfc/rfc7616.txt#section-3.4
        //# The nc value is the
        //# hexadecimal count of the number of requests (including the current
        //# request) that the client has sent with the nonce value in this
        //# request.  For example, in the first request sent in response to a
        //# given nonce value, the client sends "nc=00000001".
        let nc = existing_nc.unwrap_or(0).checked_add(1)?;
        let nc_str = format!("{nc:08x}");
        let cnonce = format!("{:016x}", u64::from_le_bytes(cnonce_bytes));

        let value = self.authorization_value(method, uri, challenge, &nc_str, &cnonce)?;
        if existing_nc.is_none() {
            while counts.len() >= MAX_TRACKED_NONCES {
                if let Some(evict) = counts
                    .iter()
                    .min_by_key(|(_, value)| **value)
                    .map(|(k, _)| k.clone())
                {
                    counts.remove(&evict);
                } else {
                    break;
                }
            }
        }
        counts.insert(key, nc);
        Some(value)
    }

    pub fn can_authorize_prepared(
        &self,
        method: &Method,
        uri: &Uri,
        challenge: &PreparedDigestChallenge,
    ) -> bool {
        Origin::from_uri(uri).is_some()
            && self
                .authorization_value(method, uri, challenge, "00000001", "0000000000000000")
                .is_some()
    }

    pub fn authorization_value(
        &self,
        method: &Method,
        uri: &Uri,
        challenge: &PreparedDigestChallenge,
        nc_str: &str,
        cnonce: &str,
    ) -> Option<HeaderValue> {
        let path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);

        if !is_valid_header_text(&self.username)
            || !is_valid_header_text(&challenge.realm)
            || !is_valid_header_text(&challenge.nonce)
            || !is_valid_header_text(path)
            || challenge
                .opaque
                .as_deref()
                .is_some_and(|o| !is_valid_header_text(o))
        {
            return None;
        }

        let alg = challenge.algorithm;
        let mut ha1 = alg.hash_hex(&format!(
            "{}:{}:{}",
            self.username, challenge.realm, self.password
        ));
        if alg.is_sess() {
            ha1 = alg.hash_hex(&format!("{ha1}:{}:{cnonce}", challenge.nonce));
        }

        let ha2 = alg.hash_hex(&format!("{}:{path}", method.as_str()));

        let response = match challenge.qop {
            DigestQop::Auth => alg.hash_hex(&format!(
                "{ha1}:{}:{nc_str}:{cnonce}:auth:{ha2}",
                challenge.nonce
            )),
            DigestQop::None => alg.hash_hex(&format!("{ha1}:{}:{ha2}", challenge.nonce)),
        };

        let mut value = String::with_capacity(256);
        value.push_str("Digest ");

        //= references/rfc/rfc7616.txt#section-3.4
        //# If the username contains characters not allowed inside
        //# the ABNF quoted-string production, the username* parameter can be
        //# used.  Sending both username and username* in the same header
        //# option MUST be treated as an error.
        if challenge.userhash {
            //= references/rfc/rfc7616.txt#section-3.4.4
            //# If the client supports the userhash parameter, and the userhash
            //# parameter value in the WWW-Authentication header field is set to
            //# "true", then the client MUST calculate a hash of the username after
            //# any other hash calculation and include the userhash parameter with
            //# the value of "true" in the Authorization header field.
            let hashed_username = alg.hash_hex(&format!("{}:{}", self.username, challenge.realm));
            let _ = write!(value, "username=\"{hashed_username}\"");
        } else if self.username.is_ascii() {
            value.push_str("username=\"");
            push_escaped_quoted_string(&mut value, &self.username);
            value.push('"');
        } else {
            // RFC 7616 §3.4 / §4: non-ASCII unhashed username uses RFC 5987 username*.
            value.push_str("username*=UTF-8''");
            push_rfc5987_value(&mut value, &self.username);
        }

        //= references/rfc/rfc7616.txt#section-3.4
        //# For historical reasons, a sender MUST only generate the quoted string
        //# syntax for the following parameters: username, realm, nonce, uri,
        //# response, cnonce, and opaque.
        value.push_str(", realm=\"");
        push_escaped_quoted_string(&mut value, &challenge.realm);
        value.push_str("\", nonce=\"");
        push_escaped_quoted_string(&mut value, &challenge.nonce);
        value.push_str("\", uri=\"");
        push_escaped_quoted_string(&mut value, path);
        let _ = write!(value, "\", response=\"{response}\"");

        if challenge.qop == DigestQop::Auth {
            //= references/rfc/rfc7616.txt#section-3.4
            //# For historical reasons, a sender MUST NOT generate the quoted string
            //# syntax for the following parameters: algorithm, qop, and nc.
            let _ = write!(value, ", qop=auth, nc={nc_str}, cnonce=\"{cnonce}\"");
        }

        //= references/rfc/rfc7616.txt#section-3.3
        //# A string of data, specified by the server, that SHOULD be returned
        //# by the client unchanged in the Authorization header field of
        //# subsequent requests with URIs in the same protection space.
        if let Some(opaque) = &challenge.opaque {
            value.push_str(", opaque=\"");
            push_escaped_quoted_string(&mut value, opaque);
            value.push('"');
        }

        if challenge.algorithm_specified || alg != DigestAlgorithm::Md5 {
            //= references/rfc/rfc7616.txt#section-3.4
            //# For historical reasons, a sender MUST NOT generate the quoted string
            //# syntax for the following parameters: algorithm, qop, and nc.
            let _ = write!(value, ", algorithm={}", alg.as_str());
        }

        if challenge.userhash {
            value.push_str(", userhash=true");
        }

        HeaderValue::from_bytes(value.as_bytes()).ok()
    }
}

#[derive(Debug)]
pub struct RawChallenge {
    pub scheme: String,
    pub params: HashMap<String, String>,
    pub has_duplicate_param: bool,
}

#[derive(Clone, Copy)]
struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_ows(&mut self) -> usize {
        let start = self.pos;
        while let Some(b' ' | b'\t') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn skip_empty_list_elements(&mut self) {
        while let Some(b' ' | b'\t' | b',') = self.peek() {
            self.pos += 1;
        }
    }

    fn read_token(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while self.peek().is_some_and(is_tchar) {
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else {
            Some(&self.input[start..self.pos])
        }
    }

    fn read_token68(&mut self) -> Option<&'a str> {
        let start = self.pos;
        while self.peek().is_some_and(is_token68_char) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        while self.peek() == Some(b'=') {
            self.pos += 1;
        }
        let end = self.pos;
        self.skip_ows();
        if self.is_eof() || self.peek() == Some(b',') {
            Some(&self.input[start..end])
        } else {
            None
        }
    }

    /// Parses an RFC 9110 §5.6.4 `quoted-string` with strict `quoted-pair` unescaping
    /// and CTL rejection, safe for arbitrary UTF-8 input.
    fn read_quoted_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let after_open = self.rest();
        let mut out = String::new();
        let mut chars = after_open.char_indices();

        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => {
                    self.pos += idx + 1;
                    return Some(out);
                }
                '\\' => {
                    let (_, escaped) = chars.next()?;
                    if !is_valid_quoted_pair_char(escaped) {
                        return None;
                    }
                    out.push(escaped);
                }
                other => {
                    if !is_valid_qdtext_char(other) {
                        return None;
                    }
                    out.push(other);
                }
            }
        }

        None
    }

    fn read_param_value(&mut self) -> Option<String> {
        let value = if self.peek() == Some(b'"') {
            self.read_quoted_string()?
        } else {
            self.read_token()?.to_owned()
        };
        self.skip_ows();
        if self.is_eof() || self.peek() == Some(b',') {
            Some(value)
        } else {
            None
        }
    }

    /// Lookahead without advancing `self.pos` to determine whether the next element is
    /// an `auth-param` (`token BWS "=" BWS (token / quoted-string)`).
    ///
    /// In RFC 9110 §11.2, `token68` only permits `=` as trailing padding before OWS/`,`/EOF,
    /// and `auth-scheme` is never followed by `=`, so `auth-param` is unambiguous.
    fn next_is_auth_param(&self) -> bool {
        let mut probe = *self;
        if probe.read_token().is_none() {
            return false;
        }
        probe.skip_ows();
        if probe.peek() != Some(b'=') {
            return false;
        }
        probe.pos += 1;
        probe.skip_ows();
        matches!(probe.peek(), Some(b'"')) || probe.peek().is_some_and(is_tchar)
    }

    fn read_auth_param(&mut self) -> Option<(String, String)> {
        let name = self.read_token()?.to_ascii_lowercase();
        self.skip_ows();
        if self.peek() != Some(b'=') {
            return None;
        }
        self.pos += 1;
        self.skip_ows();
        let value = self.read_param_value()?;
        Some((name, value))
    }
}

/// Parses an RFC 9110 §11.6.1 `WWW-Authenticate = #challenge` field value into
/// individual challenges. Returns `None` if the header value is syntactically malformed.
pub fn parse_challenges(input: &str) -> Option<Vec<RawChallenge>> {
    let mut parser = Parser::new(input);
    let mut challenges = Vec::new();

    loop {
        parser.skip_empty_list_elements();
        if parser.is_eof() {
            break;
        }

        let scheme = parser.read_token()?.to_ascii_lowercase();
        let ws = parser.skip_ows();

        if parser.is_eof() {
            challenges.push(RawChallenge {
                scheme,
                params: HashMap::new(),
                has_duplicate_param: false,
            });
            break;
        }

        if ws == 0 {
            if parser.peek() == Some(b',') {
                challenges.push(RawChallenge {
                    scheme,
                    params: HashMap::new(),
                    has_duplicate_param: false,
                });
                continue;
            }
            return None;
        }

        if parser.peek() == Some(b',') {
            parser.skip_empty_list_elements();
            if parser.is_eof() || !parser.next_is_auth_param() {
                challenges.push(RawChallenge {
                    scheme,
                    params: HashMap::new(),
                    has_duplicate_param: false,
                });
                continue;
            }
        } else if !parser.next_is_auth_param() {
            parser.read_token68()?;
            challenges.push(RawChallenge {
                scheme,
                params: HashMap::new(),
                has_duplicate_param: false,
            });
            continue;
        }

        let mut params = HashMap::new();
        let mut has_duplicate_param = false;

        loop {
            let (name, value) = parser.read_auth_param()?;
            if params.insert(name, value).is_some() {
                has_duplicate_param = true;
            }

            parser.skip_empty_list_elements();
            if parser.is_eof() || !parser.next_is_auth_param() {
                break;
            }
        }

        challenges.push(RawChallenge {
            scheme,
            params,
            has_duplicate_param,
        });
    }

    Some(challenges)
}

pub fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_token68_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

fn is_rfc5987_attr_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn is_valid_header_byte(byte: u8) -> bool {
    byte == b'\t' || (byte >= 0x20 && byte != 0x7f)
}

pub fn is_valid_header_text(s: &str) -> bool {
    s.bytes().all(is_valid_header_byte)
}

fn is_valid_qdtext_char(ch: char) -> bool {
    if ch.is_ascii() {
        let b = ch as u8;
        b != b'"' && b != b'\\' && is_valid_header_byte(b)
    } else {
        // Non-ASCII UTF-8 bytes are all in 0x80..=0xFF (obs-text).
        true
    }
}

fn is_valid_quoted_pair_char(ch: char) -> bool {
    if ch.is_ascii() {
        is_valid_header_byte(ch as u8)
    } else {
        true
    }
}

pub fn push_escaped_quoted_string(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
}

pub fn push_rfc5987_value(out: &mut String, s: &str) {
    for &byte in s.as_bytes() {
        if is_rfc5987_attr_char(byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

//= references/rfc/rfc7616.txt#section-3.3
//# It is a
//# quoted string of one or more tokens indicating the "quality of
//# protection" values supported by the server.  The value "auth"
//# indicates authentication; the value "auth-int" indicates
//# authentication with integrity protection.  See the descriptions
//# below for calculating the response parameter value for the
//# application of this choice.  Unrecognized options MUST be ignored.
pub fn has_qop_auth(qop: &str) -> bool {
    qop.split(',')
        .map(|item| item.trim_matches([' ', '\t']))
        .any(|token| token.eq_ignore_ascii_case("auth"))
}

fn md5_hex(input: &str) -> String {
    let digest = md5_compute(input.as_bytes());
    let mut hex = String::with_capacity(32);
    for byte in &digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn md5_compute(data: &[u8]) -> [u8; 16] {
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes(*word);
        }
        md5_round(&mut state, &m);
    }

    let mut result = [0u8; 16];
    for (i, &word) in state.iter().enumerate() {
        result[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    result
}

fn md5_round(state: &mut [u32; 4], m: &[u32; 16]) {
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    const S: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];

    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    for i in 0..64 {
        let (f, g) = match i {
            0..16 => ((b & c) | ((!b) & d), i),
            16..32 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
            32..48 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | (!d)), (7 * i) % 16),
        };
        let temp = d;
        d = c;
        c = b;
        let round = i / 16;
        let shift = S[round][i % 4];
        b = b.wrapping_add(
            (a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g])).rotate_left(shift),
        );
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

fn sha256_hex(input: &str) -> String {
    let digest = crate::sha256::compute(input.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in &digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

impl std::fmt::Debug for DigestAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DigestAuth")
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish()
    }
}
