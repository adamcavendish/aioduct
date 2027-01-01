#![forbid(unsafe_code)]

use std::borrow::Cow;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{IpAddr, Ipv6Addr};

/// RFC 7838 §5 `Alt-Used` request header name.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const ALT_USED: http::header::HeaderName =
    http::header::HeaderName::from_static("alt-used");

/// Parse a literal IPv4 or IPv6 host per RFC 3986 §3.2.2 (accepting bare
/// `IpAddr` or bracketed `[IPv6]`, and rejecting bracketed IPv4 such as
/// `"[127.0.0.1]"`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
    })
}

/// Return `true` when `host` is a literal IPv4 or (optionally bracketed) IPv6
/// address per RFC 3986 §3.2.2.
#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "rustls", test, feature = "__fuzz")
))]
#[inline]
pub(crate) fn is_ip_literal(host: &str) -> bool {
    parse_ip_literal(host).is_some()
}

pub(crate) fn is_tchar(byte: u8) -> bool {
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

pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

/// Split only outside quoted strings, accounting for escaped quotes.
pub(crate) fn split_unquoted(s: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut in_quotes = false;
    let mut escaped = false;
    s.split(move |c| {
        if escaped {
            escaped = false;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes && c == '\\' {
            escaped = true;
        } else {
            return c == separator && !in_quotes;
        }
        false
    })
}

/// Returns `true` if `ch` is permitted in RFC 9110 §5.6.4 `quoted-pair` or
/// `qdtext` (HTAB, SP, VCHAR, or UTF-8 `obs-text`, rejecting all other ASCII
/// control characters including CR, LF, NUL, and DEL).
fn is_quoted_char(ch: char) -> bool {
    ch == '\t' || !ch.is_ascii_control()
}

/// Parses a strictly terminated RFC 9110 §5.6.4 quoted-string and returns
/// `(unescaped, remainder)`.
pub(crate) fn parse_quoted_string_strict(input: &str) -> Option<(String, &str)> {
    let after_open = input.strip_prefix('"')?;
    let mut output = String::new();
    let mut chars = after_open.char_indices();

    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => {
                let (_, escaped) = chars.next()?;
                if !is_quoted_char(escaped) {
                    return None;
                }
                output.push(escaped);
            }
            '"' => return Some((output, &after_open[idx + ch.len_utf8()..])),
            other => {
                if !is_quoted_char(other) {
                    return None;
                }
                output.push(other);
            }
        }
    }

    None
}

/// Parse one token directive with an optional token or quoted-string value.
pub(crate) fn directive(input: &str) -> Option<(&str, Option<Cow<'_, str>>)> {
    let Some((name, value)) = input.split_once('=') else {
        return is_token(input).then_some((input, None));
    };
    let name = name.trim_end_matches([' ', '\t']);
    if !is_token(name) {
        return None;
    }
    let value = value.trim_start_matches([' ', '\t']);
    let value = if is_token(value) {
        Cow::Borrowed(value)
    } else {
        let (decoded, remainder) = parse_quoted_string_strict(value)?;
        if !remainder.is_empty() {
            return None;
        }
        Cow::Owned(decoded)
    };
    Some((name, Some(value)))
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::borrow::Cow;

    pub fn is_token(s: &str) -> bool {
        super::is_token(s)
    }

    pub fn split_unquoted(s: &str, separator: char) -> Vec<&str> {
        super::split_unquoted(s, separator).collect()
    }

    pub fn parse_quoted_string_strict(input: &str) -> Option<(String, &str)> {
        super::parse_quoted_string_strict(input)
    }

    pub fn directive(input: &str) -> Option<(&str, Option<Cow<'_, str>>)> {
        super::directive(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn parse_ip_literal_accepts_ipv4_and_ipv6_and_rejects_bracketed_ipv4() {
        assert!(is_ip_literal("127.0.0.1"));
        assert!(is_ip_literal("::1"));
        assert!(is_ip_literal("[::1]"));
        assert!(is_ip_literal("[2001:db8::1]"));
        assert!(!is_ip_literal("[127.0.0.1]"));
        assert!(!is_ip_literal("[::1"));
        assert!(!is_ip_literal("example.com"));
    }

    #[test]
    fn is_token_enforces_rfc9110_tchar() {
        assert!(is_token("!#$%&'*+-.^_`|~09AZaz"));
        for invalid in [
            "", " ", "a b", "a\tb", "a\r\nb", "a\"b", "a(b)", "a,b", "a/b", "a:b", "a;b", "a=b",
            "a?b", "a@b", "a\\b", "a[b]", "a{b}", "a\0b", "a\x7fb", "café",
        ] {
            assert!(!is_token(invalid), "expected {invalid:?} to fail is_token");
        }
    }

    #[test]
    fn parse_quoted_string_strict_rejects_ctl_and_crlf() {
        // RFC 9110 §5.6.4: quoted-pair replaces `\X` with literal `X`.
        assert_eq!(
            parse_quoted_string_strict(r#""a\"b\\c\td"rest"#),
            Some(("a\"b\\ctd".to_owned(), "rest"))
        );
        // Literal HTAB is allowed in qdtext and quoted-pair.
        assert_eq!(
            parse_quoted_string_strict("\"a\tb\\\tc\""),
            Some(("a\tb\tc".to_owned(), ""))
        );
        // Unterminated or trailing backslash.
        assert_eq!(parse_quoted_string_strict("\"unterminated"), None);
        assert_eq!(parse_quoted_string_strict("\"dangling\\"), None);
        assert_eq!(parse_quoted_string_strict("no-open-quote\""), None);

        // Forbidden ASCII control bytes (RFC 9110 §5.6.4): CR, LF, NUL, DEL, C0.
        for bad in [
            "\"a\r\nb\"",
            "\"a\nb\"",
            "\"a\rb\"",
            "\"a\0b\"",
            "\"a\x1fb\"",
            "\"a\x7fb\"",
            "\"a\\\rb\"",
            "\"a\\\nb\"",
            "\"a\\\0b\"",
            "\"a\\\x7fb\"",
        ] {
            assert_eq!(
                parse_quoted_string_strict(bad),
                None,
                "quoted-string {bad:?} with CTL must be rejected"
            );
        }
    }

    #[test]
    fn directive_trims_http_ows_only_and_rejects_ctl() {
        assert_eq!(
            directive("max-age=3600"),
            Some(("max-age", Some(Cow::Borrowed("3600"))))
        );
        assert_eq!(
            directive("max-age \t=\t \"3600\""),
            Some(("max-age", Some(Cow::Owned("3600".to_owned()))))
        );
        assert_eq!(directive("no-store"), Some(("no-store", None)));

        for bad in [
            "",
            "max-age\r\n=60",
            "max-age=\r\n60",
            "max-age=\"60\r\nEvil: 1\"",
            "max-age=\u{00A0}60",
            "max-age\u{00A0}=60",
            "max-age=\"60\"trailing",
        ] {
            assert_eq!(
                directive(bad),
                None,
                "malformed directive {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn split_unquoted_respects_quotes_and_escaped_quotes() {
        let parts: Vec<_> = split_unquoted(r#"a="1,2", b="3\",4\\", c=5"#, ',').collect();
        assert_eq!(parts, vec![r#"a="1,2""#, r#" b="3\",4\\""#, " c=5"]);
    }
}
