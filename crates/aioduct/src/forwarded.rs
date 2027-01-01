#![forbid(unsafe_code)]

use std::fmt;
use std::net::IpAddr;

use crate::http_field::{is_token, parse_quoted_string_strict, split_unquoted};

/// A single element of the `Forwarded` header (RFC 7239).
///
/// Each element represents one proxy hop. Use the builder methods to set
/// the `by`, `for`, `host`, and `proto` parameters, then call
/// [`to_header_value`](ForwardedElement::to_header_value) or use `Display`
/// to produce the header-ready string.
#[derive(Debug, Clone, Default)]
pub struct ForwardedElement {
    by: Option<String>,
    forwarded_for: Option<String>,
    host: Option<String>,
    proto: Option<String>,
}

impl ForwardedElement {
    /// Create an empty forwarded element.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the `by` parameter (the proxy that received the request).
    pub fn by(mut self, value: impl Into<String>) -> Self {
        self.by = Some(value.into());
        self
    }

    /// Set the `by` parameter from an IP address. IPv6 is automatically bracketed.
    pub fn by_ip(self, ip: IpAddr) -> Self {
        self.by(format_ip(ip))
    }

    /// Set the `for` parameter (the client that made the request).
    pub fn forwarded_for(mut self, value: impl Into<String>) -> Self {
        self.forwarded_for = Some(value.into());
        self
    }

    /// Set the `for` parameter from an IP address. IPv6 is automatically bracketed.
    pub fn forwarded_for_ip(self, ip: IpAddr) -> Self {
        self.forwarded_for(format_ip(ip))
    }

    /// Set the `host` parameter (the original `Host` header value).
    pub fn host(mut self, value: impl Into<String>) -> Self {
        self.host = Some(value.into());
        self
    }

    /// Set the `proto` parameter (`http` or `https`).
    pub fn proto(mut self, value: impl Into<String>) -> Self {
        self.proto = Some(value.into());
        self
    }

    /// Produce the header value string.
    pub fn to_header_value(&self) -> String {
        self.to_string()
    }
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        //= references/rfc/rfc7239.txt#section-6.1
        //# The "IPv6address" SHOULD comply with textual
        //# representation recommendations [RFC5952] (for example, lowercase,
        //# compression of zeros).
        //= references/rfc/rfc7239.txt#section-6.1
        //# Also, note that an IPv6 address
        //# is always enclosed in square brackets.
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn is_ows(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(is_ows)
}

fn needs_quoting(s: &str) -> bool {
    !is_token(s)
}

fn write_param(
    f: &mut fmt::Formatter<'_>,
    key: &str,
    value: &str,
    first: &mut bool,
) -> fmt::Result {
    //= references/rfc/rfc7239.txt#section-4
    //# Each field-value is a semicolon-separated
    //# list; this sublist consists of parameter-identifier pairs.
    //# Parameter-identifier pairs are grouped together by an equals sign.
    if !*first {
        f.write_str(";")?;
    }
    *first = false;
    write!(f, "{key}=")?;
    //= references/rfc/rfc7239.txt#section-6
    //# It is important to note that an IPv6 address and any nodename with
    //# node-port specified MUST be quoted, since ":" is not an allowed
    //# character in "token".
    if !needs_quoting(value) {
        f.write_str(value)
    } else {
        f.write_str("\"")?;
        for ch in value.chars() {
            match ch {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c => write!(f, "{c}")?,
            }
        }
        f.write_str("\"")
    }
}

impl fmt::Display for ForwardedElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        if let Some(ref v) = self.by {
            write_param(f, "by", v, &mut first)?;
        }
        if let Some(ref v) = self.forwarded_for {
            write_param(f, "for", v, &mut first)?;
        }
        if let Some(ref v) = self.host {
            write_param(f, "host", v, &mut first)?;
        }
        if let Some(ref v) = self.proto {
            write_param(f, "proto", v, &mut first)?;
        }
        Ok(())
    }
}

/// Build a `Forwarded` header value from multiple elements.
///
/// Elements are joined with `, ` per RFC 7239 §4.
pub fn format_forwarded(elements: &[ForwardedElement]) -> String {
    //= references/rfc/rfc7239.txt#section-4
    //# The first
    //# element in this list holds information added by the first proxy that
    //# implements and uses this header field, and each subsequent element
    //# holds information added by each subsequent proxy.
    elements
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse a `Forwarded` header value into elements (RFC 7239 §4).
///
/// Handles both single and multi-element header values, quoted strings with
/// escaped `quoted-pair` characters, and empty semicolon-separated pairs.
/// Malformed elements (including elements with duplicate parameter names) are
/// silently skipped.
pub fn parse_forwarded(value: &str) -> Vec<ForwardedElement> {
    //= references/rfc/rfc7239.txt#section-4
    //# The first
    //# element in this list holds information added by the first proxy that
    //# implements and uses this header field, and each subsequent element
    //# holds information added by each subsequent proxy.
    //= references/rfc/rfc7239.txt#section-7.1
    //# Note that an HTTP list allows white spaces to occur between the
    //# identifiers, and the list may be split over multiple header fields.
    split_unquoted(value, ',')
        .filter_map(parse_forwarded_element)
        .collect()
}

fn parse_forwarded_element(segment: &str) -> Option<ForwardedElement> {
    let mut rest = trim_ows(segment);
    if rest.is_empty() {
        return None;
    }

    let mut elem = ForwardedElement::new();
    let mut seen_keys: Vec<String> = Vec::new();
    let mut has_any = false;

    while !rest.is_empty() {
        rest = rest.trim_start_matches(is_ows);
        if rest.is_empty() {
            break;
        }
        if let Some(after_semi) = rest.strip_prefix(';') {
            rest = after_semi;
            continue;
        }

        let eq_idx = rest.find('=')?;
        let raw_key = &rest[..eq_idx];
        if !is_token(raw_key) {
            return None;
        }
        //= references/rfc/rfc7239.txt#section-4
        //# Each parameter MUST NOT occur more than once per field-value.  The
        //# parameter names are case-insensitive.
        let key_lower = raw_key.to_ascii_lowercase();
        if seen_keys.contains(&key_lower) {
            return None;
        }
        seen_keys.push(key_lower.clone());

        let after_eq = &rest[eq_idx + 1..];
        let (val, remainder) = if after_eq.starts_with('"') {
            let (unescaped, after_quote) = parse_quoted_string_strict(after_eq)?;
            let after_quote = after_quote.trim_start_matches(is_ows);
            let next = if after_quote.is_empty() {
                ""
            } else {
                after_quote.strip_prefix(';')?
            };
            (unescaped, next)
        } else {
            let (raw_val, next) = match after_eq.find(';') {
                Some(semi_idx) => (&after_eq[..semi_idx], &after_eq[semi_idx + 1..]),
                None => (after_eq, ""),
            };
            let raw_val = raw_val.trim_end_matches(is_ows);
            if !is_token(raw_val) {
                return None;
            }
            (raw_val.to_owned(), next)
        };

        has_any = true;
        match key_lower.as_str() {
            "by" => elem.by = Some(val),
            "for" => elem.forwarded_for = Some(val),
            "host" => elem.host = Some(val),
            "proto" => elem.proto = Some(val),
            _ => {}
        }

        rest = remainder;
    }

    has_any.then_some(elem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn single_for() {
        let elem = ForwardedElement::new().forwarded_for("192.0.2.60");
        assert_eq!(elem.to_header_value(), "for=192.0.2.60");
    }

    //= references/rfc/rfc7239.txt#section-4
    //= type=test
    //# Each field-value is a semicolon-separated
    //# list; this sublist consists of parameter-identifier pairs.
    //# Parameter-identifier pairs are grouped together by an equals sign.
    #[test]
    fn full_element() {
        let elem = ForwardedElement::new()
            .by("203.0.113.43")
            .forwarded_for("198.51.100.17")
            .host("example.com")
            .proto("https");
        assert_eq!(
            elem.to_header_value(),
            "by=203.0.113.43;for=198.51.100.17;host=example.com;proto=https"
        );
    }

    //= references/rfc/rfc7239.txt#section-6
    //= type=test
    //# It is important to note that an IPv6 address and any nodename with
    //# node-port specified MUST be quoted, since ":" is not an allowed
    //# character in "token".
    //= references/rfc/rfc7239.txt#section-6.1
    //= type=test
    //# The "IPv6address" SHOULD comply with textual
    //# representation recommendations [RFC5952] (for example, lowercase,
    //# compression of zeros).
    //= references/rfc/rfc7239.txt#section-6.1
    //= type=test
    //# Also, note that an IPv6 address
    //# is always enclosed in square brackets.
    #[test]
    fn ipv6_bracketed_and_quoted() {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let elem = ForwardedElement::new().forwarded_for_ip(ip);
        assert_eq!(elem.to_header_value(), "for=\"[2001:db8::1]\"");

        let upper_uncompressed =
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0xCAFE, 0, 0, 0, 0, 0x17));
        let elem2 = ForwardedElement::new().by_ip(upper_uncompressed);
        assert_eq!(elem2.to_header_value(), "by=\"[2001:db8:cafe::17]\"");
    }

    #[test]
    fn ipv4_not_quoted() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 60));
        let elem = ForwardedElement::new().by_ip(ip);
        assert_eq!(elem.to_header_value(), "by=192.0.2.60");
    }

    //= references/rfc/rfc7239.txt#section-4
    //= type=test
    //# The first
    //# element in this list holds information added by the first proxy that
    //# implements and uses this header field, and each subsequent element
    //# holds information added by each subsequent proxy.
    #[test]
    fn multiple_elements() {
        let elems = vec![
            ForwardedElement::new().forwarded_for("192.0.2.43"),
            ForwardedElement::new().forwarded_for("198.51.100.17"),
        ];
        assert_eq!(
            format_forwarded(&elems),
            "for=192.0.2.43, for=198.51.100.17"
        );
    }

    #[test]
    fn parse_single() {
        let elems = parse_forwarded("for=192.0.2.60;proto=https");
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(elems[0].proto.as_deref(), Some("https"));
    }

    //= references/rfc/rfc7239.txt#section-4
    //= type=test
    //# The first
    //# element in this list holds information added by the first proxy that
    //# implements and uses this header field, and each subsequent element
    //# holds information added by each subsequent proxy.
    #[test]
    fn parse_multiple() {
        let elems = parse_forwarded("for=192.0.2.43, for=198.51.100.17");
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("192.0.2.43"));
        assert_eq!(elems[1].forwarded_for.as_deref(), Some("198.51.100.17"));
    }

    #[test]
    fn parse_quoted_ipv6() {
        let elems = parse_forwarded("for=\"[2001:db8::1]\"");
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("[2001:db8::1]"));
    }

    #[test]
    fn parse_empty_string() {
        let elems = parse_forwarded("");
        assert!(elems.is_empty());
    }

    #[test]
    fn roundtrip() {
        let original = ForwardedElement::new()
            .by("proxy.example.com")
            .forwarded_for("192.0.2.60")
            .host("example.com")
            .proto("https");
        let s = original.to_header_value();
        let parsed = parse_forwarded(&s);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].by.as_deref(), Some("proxy.example.com"));
        assert_eq!(parsed[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(parsed[0].host.as_deref(), Some("example.com"));
        assert_eq!(parsed[0].proto.as_deref(), Some("https"));
    }

    #[test]
    fn quotes_escaped_in_value() {
        let elem = ForwardedElement::new().host("exam\"ple.com");
        assert_eq!(elem.to_header_value(), r#"host="exam\"ple.com""#);
    }

    #[test]
    fn backslash_escaped_in_value() {
        let elem = ForwardedElement::new().host(r"ex\ample.com");
        assert_eq!(elem.to_header_value(), r#"host="ex\\ample.com""#);
    }

    //= references/rfc/rfc7239.txt#section-6
    //= type=test
    //# It is important to note that an IPv6 address and any nodename with
    //# node-port specified MUST be quoted, since ":" is not an allowed
    //# character in "token".
    #[test]
    fn colon_in_node_port_or_host_is_quoted() {
        let ipv4_port = ForwardedElement::new().forwarded_for("192.0.2.60:4711");
        assert_eq!(ipv4_port.to_header_value(), r#"for="192.0.2.60:4711""#);

        let host_port = ForwardedElement::new().host("example.com:8080");
        assert_eq!(host_port.to_header_value(), r#"host="example.com:8080""#);
    }

    #[test]
    fn parse_quoted_comma_and_semicolon() {
        let elems = parse_forwarded(r#"host="a,b";for=192.0.2.60, host="c;d";for=198.51.100.17"#);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].host.as_deref(), Some("a,b"));
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(elems[1].host.as_deref(), Some("c;d"));
        assert_eq!(elems[1].forwarded_for.as_deref(), Some("198.51.100.17"));
    }

    #[test]
    fn parse_unescapes_quoted_pairs_and_roundtrips_without_double_escaping() {
        let original = ForwardedElement::new()
            .host(r#"exam"p\le.com"#)
            .forwarded_for("192.0.2.60");
        let formatted = original.to_header_value();
        assert_eq!(formatted, r#"for=192.0.2.60;host="exam\"p\\le.com""#);

        let parsed = parse_forwarded(&formatted);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host.as_deref(), Some(r#"exam"p\le.com"#));
        assert_eq!(parsed[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(parsed[0].to_header_value(), formatted);
    }

    #[test]
    fn parse_allows_empty_semicolon_separated_pairs() {
        let elems = parse_forwarded("for=192.0.2.60;;proto=https;");
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(elems[0].proto.as_deref(), Some("https"));
    }

    #[test]
    fn parse_rfc7239_section4_examples() {
        let ex1 = parse_forwarded(r#"for="_gazonk""#);
        assert_eq!(ex1.len(), 1);
        assert_eq!(ex1[0].forwarded_for.as_deref(), Some("_gazonk"));

        let ex2 = parse_forwarded(r#"For="[2001:db8:cafe::17]:4711""#);
        assert_eq!(ex2.len(), 1);
        assert_eq!(
            ex2[0].forwarded_for.as_deref(),
            Some("[2001:db8:cafe::17]:4711")
        );
        assert_eq!(
            ex2[0].to_header_value(),
            r#"for="[2001:db8:cafe::17]:4711""#
        );

        let ex3 = parse_forwarded("for=192.0.2.60;proto=http;by=203.0.113.43");
        assert_eq!(ex3.len(), 1);
        assert_eq!(ex3[0].forwarded_for.as_deref(), Some("192.0.2.60"));
        assert_eq!(ex3[0].proto.as_deref(), Some("http"));
        assert_eq!(ex3[0].by.as_deref(), Some("203.0.113.43"));

        let ex4 = parse_forwarded("for=192.0.2.43, for=198.51.100.17");
        assert_eq!(ex4.len(), 2);
        assert_eq!(ex4[0].forwarded_for.as_deref(), Some("192.0.2.43"));
        assert_eq!(ex4[1].forwarded_for.as_deref(), Some("198.51.100.17"));
    }

    //= references/rfc/rfc7239.txt#section-4
    //= type=test
    //# Each parameter MUST NOT occur more than once per field-value.  The
    //# parameter names are case-insensitive.
    #[test]
    fn parse_rejects_duplicate_parameter_in_same_element() {
        let elems = parse_forwarded("for=192.0.2.43;FOR=198.51.100.17, for=203.0.113.43");
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("203.0.113.43"));
    }

    //= references/rfc/rfc7239.txt#section-4
    //= type=test
    //# Each parameter MUST NOT occur more than once per field-value.  The
    //# parameter names are case-insensitive.
    #[test]
    fn parse_rejects_duplicate_extension_parameter() {
        let elems = parse_forwarded("ext=1;EXT=2;for=192.0.2.43, for=203.0.113.43");
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("203.0.113.43"));
    }

    #[test]
    fn empty_value_is_quoted_and_roundtrips() {
        let elem = ForwardedElement::new().host("");
        assert_eq!(elem.to_header_value(), r#"host="""#);
        let parsed = parse_forwarded(&elem.to_header_value());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].host.as_deref(), Some(""));
    }

    #[test]
    fn parse_skips_malformed_unterminated_and_non_token_elements() {
        assert!(parse_forwarded(r#"for="unterminated"#).is_empty());
        assert!(parse_forwarded(r#"for="trailing\"#).is_empty());
        assert!(parse_forwarded(";;;").is_empty());

        let elems = parse_forwarded(
            r#"for=bad value, for="ok"junk, for=192.0.2.60:4711, for=198.51.100.17"#,
        );
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].forwarded_for.as_deref(), Some("198.51.100.17"));
    }

    //= references/rfc/rfc7239.txt#section-7.1
    //= type=test
    //# Note that an HTTP list allows white spaces to occur between the
    //# identifiers, and the list may be split over multiple header fields.
    #[test]
    fn parse_http_list_whitespace_equivalence() {
        let compact = parse_forwarded(r#"for=192.0.2.43,for="[2001:db8:cafe::17]",for=unknown"#);
        let spaced = parse_forwarded(r#"for=192.0.2.43, for="[2001:db8:cafe::17]", for=unknown"#);
        assert_eq!(compact.len(), 3);
        assert_eq!(spaced.len(), 3);
        for (a, b) in compact.iter().zip(spaced.iter()) {
            assert_eq!(a.forwarded_for, b.forwarded_for);
            assert_eq!(a.to_header_value(), b.to_header_value());
        }
        assert_eq!(compact[0].forwarded_for.as_deref(), Some("192.0.2.43"));
        assert_eq!(
            compact[1].forwarded_for.as_deref(),
            Some("[2001:db8:cafe::17]")
        );
        assert_eq!(compact[2].forwarded_for.as_deref(), Some("unknown"));
    }
}
