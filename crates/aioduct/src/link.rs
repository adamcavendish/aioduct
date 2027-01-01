#![forbid(unsafe_code)]

use http::HeaderMap;

/// A parsed HTTP `Link` header entry (RFC 8288).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    uri: String,
    rel: Option<String>,
    title: Option<String>,
    media_type: Option<String>,
    anchor: Option<String>,
}

impl Link {
    /// The target URI of this link.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The link relation type (e.g., "next", "prev", "stylesheet").
    pub fn rel(&self) -> Option<&str> {
        self.rel.as_deref()
    }

    /// The human-readable title of the link.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// The media type hint (e.g., "text/html").
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// The anchor (context IRI) for the link.
    pub fn anchor(&self) -> Option<&str> {
        self.anchor.as_deref()
    }
}

/// Parse all `Link` headers from a response header map.
pub fn parse_link_headers(headers: &HeaderMap) -> Vec<Link> {
    //= references/rfc/rfc8288.txt#section-3.5
    //# Finally, this header field:
    //#
    //# Link: <https://example.org/>; rel="start",
    //#       <https://example.org/index>; rel="index"
    //#
    //# is equivalent to these:
    //#
    //# Link: <https://example.org/>; rel="start"
    //# Link: <https://example.org/index>; rel="index"
    let mut links = Vec::new();
    for value in headers.get_all(http::header::LINK) {
        if let Ok(s) = value.to_str() {
            parse_link_value(s, &mut links);
        }
    }
    links
}

fn is_ows(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

fn trim_ows_start(s: &str) -> &str {
    s.trim_start_matches(is_ows)
}

fn trim_ows_end(s: &str) -> &str {
    s.trim_end_matches(is_ows)
}

fn parse_link_value(mut rest: &str, links: &mut Vec<Link>) {
    while !rest.is_empty() {
        rest = trim_ows_start(rest);
        if rest.is_empty() {
            break;
        }
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma;
            continue;
        }
        let Some(after_lt) = rest.strip_prefix('<') else {
            rest = skip_to_next_entry(rest);
            continue;
        };
        let Some(gt_idx) = after_lt.find('>') else {
            break;
        };
        let uri = after_lt[..gt_idx].trim();
        rest = &after_lt[gt_idx + 1..];

        let mut link = Link {
            uri: uri.to_owned(),
            rel: None,
            title: None,
            media_type: None,
            anchor: None,
        };
        let mut title_star_state = TitleStarState::default();

        rest = parse_link_params(rest, &mut link, &mut title_star_state);

        //= references/rfc/rfc8288.txt#section-3.4.1
        //# If both the title and title* link-params appear in a link,
        //# applications SHOULD use the title* link-param's value for the title
        //# attribute.
        if let Some(decoded_title) = title_star_state.decoded {
            link.title = Some(decoded_title);
        }

        if !link.uri.is_empty() {
            links.push(link);
        }
    }
}

#[derive(Default)]
struct TitleStarState {
    seen: bool,
    decoded: Option<String>,
}

/// Parses RFC 8288 Appendix B.3 parameters for one link-value and returns the
/// remaining input after its terminating `,` (or empty slice at end of input).
fn parse_link_params<'a>(
    mut rest: &'a str,
    link: &mut Link,
    title_star: &mut TitleStarState,
) -> &'a str {
    loop {
        rest = trim_ows_start(rest);
        if rest.is_empty() {
            return rest;
        }
        if let Some(after_comma) = rest.strip_prefix(',') {
            return after_comma;
        }
        let Some(after_semi) = rest.strip_prefix(';') else {
            return skip_to_next_entry(rest);
        };
        rest = trim_ows_start(after_semi);

        let name_end = rest
            .find(|ch: char| ch == '=' || ch == ';' || ch == ',' || is_ows(ch))
            .unwrap_or(rest.len());
        let name = &rest[..name_end];
        rest = trim_ows_start(&rest[name_end..]);

        //= references/rfc/rfc8288.txt#section-3
        //# Note that any link-param can be generated with values using either
        //# the token or the quoted-string syntax; therefore, recipients MUST be
        //# able to parse both forms.
        let value = if let Some(after_eq) = rest.strip_prefix('=') {
            rest = trim_ows_start(after_eq);
            if rest.starts_with('"') {
                let (unescaped, remainder) = parse_quoted_string(rest);
                rest = trim_ows_start(remainder);
                if !rest.is_empty() && !rest.starts_with(';') && !rest.starts_with(',') {
                    rest = skip_to_next_entry(rest);
                    record_param(link, title_star, name, unescaped);
                    return rest;
                }
                unescaped
            } else {
                let val_end = rest.find([';', ',']).unwrap_or(rest.len());
                let raw = trim_ows_end(&rest[..val_end]);
                rest = &rest[val_end..];
                raw.to_owned()
            }
        } else {
            String::new()
        };

        record_param(link, title_star, name, value);
    }
}

/// Records the first occurrence of each single-valued RFC 8288 parameter
/// (`rel`, `title`, `title*`, `type`, `anchor`), ignoring subsequent duplicates.
fn record_param(link: &mut Link, title_star: &mut TitleStarState, name: &str, value: String) {
    //= references/rfc/rfc8288.txt#section-2.2
    //# The names of target attributes SHOULD conform to the token rule, but
    //# SHOULD NOT include any of the characters "%", "'", or "*", for
    //# portability across serialisations and MUST be compared in a case-
    //# insensitive fashion.
    if name.eq_ignore_ascii_case("rel") {
        //= references/rfc/rfc8288.txt#section-3.3
        //# The rel parameter MUST be
        //# present but MUST NOT appear more than once in a given link-value;
        //# occurrences after the first MUST be ignored by parsers.
        if link.rel.is_none() {
            link.rel = Some(value);
        }
    } else if name.eq_ignore_ascii_case("title") {
        //= references/rfc/rfc8288.txt#section-3.4.1
        //# The title attribute MUST NOT
        //# appear more than once in a given link; occurrences after the first
        //# MUST be ignored by parsers.
        if link.title.is_none() {
            link.title = Some(value);
        }
    } else if name.eq_ignore_ascii_case("title*") {
        //= references/rfc/rfc8288.txt#section-3.4.1
        //# The title* link-param MUST NOT appear more than once in a
        //# given link-value; occurrences after the first MUST be ignored by
        //# parsers.
        if !title_star.seen {
            title_star.seen = true;
            title_star.decoded = decode_rfc8187_ext_value(&value);
        }
    } else if name.eq_ignore_ascii_case("type") {
        //= references/rfc/rfc8288.txt#section-3.4.1
        //# The type attribute MUST NOT appear more than
        //# once in a given link-value; occurrences after the first MUST be
        //# ignored by parsers.
        if link.media_type.is_none() {
            link.media_type = Some(value);
        }
    } else if name.eq_ignore_ascii_case("anchor") && link.anchor.is_none() {
        link.anchor = Some(value);
    }
}

/// Decodes an RFC 8187 `ext-value` (`charset "'" [ language ] "'" value-chars`)
/// for UTF-8 encoded `title*` parameters.
fn decode_rfc8187_ext_value(raw: &str) -> Option<String> {
    let (charset, rest) = raw.split_once('\'')?;
    let (_language, encoded) = rest.split_once('\'')?;
    if !charset.eq_ignore_ascii_case("utf-8") {
        return None;
    }

    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = hex_nibble(*bytes.get(idx + 1)?)?;
            let lo = hex_nibble(*bytes.get(idx + 2)?)?;
            decoded.push((hi << 4) | lo);
            idx += 3;
        } else {
            decoded.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(decoded).ok()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parses an RFC 8288 Appendix B.4 quoted-string and returns `(unescaped, rest)`.
fn parse_quoted_string(input: &str) -> (String, &str) {
    //= references/rfc/rfc8288.txt#section-3
    //# Individual link-params specify their syntax in terms of the value
    //# after any necessary unquoting (as per [RFC7230], Section 3.2.6).
    let mut output = String::new();
    let Some(after_open) = input.strip_prefix('"') else {
        return (output, input);
    };
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some((_, escaped)) => output.push(escaped),
                None => return (output, ""),
            },
            '"' => return (output, &after_open[idx + ch.len_utf8()..]),
            other => output.push(other),
        }
    }
    (output, "")
}

/// Advances past the next top-level `,` outside quoted strings and `<...>`.
fn skip_to_next_entry(input: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut in_angles = false;
    for (idx, ch) in input.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if in_angles {
            if ch == '>' {
                in_angles = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '<' => in_angles = true,
            ',' => return &input[idx + 1..],
            _ => {}
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::HeaderValue;

    fn link_headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append(http::header::LINK, HeaderValue::from_str(v).unwrap());
        }
        headers
    }

    #[test]
    fn single_link() {
        let headers = link_headers(&["<https://example.com/next>; rel=\"next\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].uri(), "https://example.com/next");
        assert_eq!(links[0].rel(), Some("next"));
    }

    #[test]
    fn multiple_links_single_header() {
        let headers = link_headers(&[
            "<https://example.com/1>; rel=\"next\", <https://example.com/0>; rel=\"prev\"",
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].rel(), Some("next"));
        assert_eq!(links[1].rel(), Some("prev"));
    }

    //= references/rfc/rfc8288.txt#section-3.5
    //= type=test
    //# Finally, this header field:
    //#
    //# Link: <https://example.org/>; rel="start",
    //#       <https://example.org/index>; rel="index"
    //#
    //# is equivalent to these:
    //#
    //# Link: <https://example.org/>; rel="start"
    //# Link: <https://example.org/index>; rel="index"
    #[test]
    fn multiple_link_headers() {
        let single_header = link_headers(&[
            "<https://example.org/>; rel=\"start\", <https://example.org/index>; rel=\"index\"",
        ]);
        let multi_header = link_headers(&[
            "<https://example.org/>; rel=\"start\"",
            "<https://example.org/index>; rel=\"index\"",
        ]);
        let links = parse_link_headers(&multi_header);
        assert_eq!(links.len(), 2);
        assert_eq!(parse_link_headers(&single_header), links);
    }

    #[test]
    fn link_with_type_and_title() {
        let headers = link_headers(&[
            "<https://example.com/style.css>; rel=\"stylesheet\"; type=\"text/css\"; title=\"Main\"",
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), Some("stylesheet"));
        assert_eq!(links[0].media_type(), Some("text/css"));
        assert_eq!(links[0].title(), Some("Main"));
    }

    #[test]
    fn link_with_anchor() {
        let headers =
            link_headers(&["<https://example.com/license>; rel=\"license\"; anchor=\"#section1\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links[0].anchor(), Some("#section1"));
    }

    #[test]
    fn empty_link_header() {
        let headers = HeaderMap::new();
        let links = parse_link_headers(&headers);
        assert!(links.is_empty());
    }

    #[test]
    fn malformed_link_skipped() {
        let headers = link_headers(&["not a link, <https://example.com>; rel=\"valid\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].uri(), "https://example.com");
    }

    #[test]
    fn relative_uri() {
        let headers = link_headers(&["</page/2>; rel=\"next\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links[0].uri(), "/page/2");
        assert_eq!(links[0].rel(), Some("next"));
    }

    #[test]
    fn link_without_rel() {
        let headers = link_headers(&["<https://example.com/style.css>; type=\"text/css\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), None);
        assert_eq!(links[0].media_type(), Some("text/css"));
    }

    #[test]
    fn link_with_unknown_params() {
        let headers = link_headers(&[
            "<https://example.com/feed>; rel=\"alternate\"; hreflang=\"en\"; custom=\"value\"",
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), Some("alternate"));
        assert_eq!(links[0].title(), None);
    }

    #[test]
    fn link_uri_with_comma_inside_brackets() {
        let headers = link_headers(&[
            "<https://example.com/a,b>; rel=\"first\", <https://example.com/c>; rel=\"second\"",
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].uri(), "https://example.com/a,b");
        assert_eq!(links[1].uri(), "https://example.com/c");
    }

    #[test]
    fn empty_uri_skipped() {
        let headers = link_headers(&["<>; rel=\"empty\""]);
        let links = parse_link_headers(&headers);
        assert!(links.is_empty());
    }

    #[test]
    fn link_clone_and_eq() {
        let headers = link_headers(&["<https://example.com>; rel=\"self\""]);
        let links = parse_link_headers(&headers);
        let cloned = links[0].clone();
        assert_eq!(links[0], cloned);
    }

    #[test]
    fn link_debug() {
        let headers = link_headers(&["<https://example.com>; rel=\"self\""]);
        let links = parse_link_headers(&headers);
        let dbg = format!("{:?}", links[0]);
        assert!(dbg.contains("Link"));
        assert!(dbg.contains("https://example.com"));
    }

    #[test]
    fn whitespace_only_entry() {
        let headers = link_headers(&["  , <https://example.com>; rel=\"valid\""]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].uri(), "https://example.com");
    }

    #[test]
    fn quoted_comma_in_param_does_not_split_links() {
        let headers = link_headers(&[
            r#"<https://example.com/1>; title="a, b", <https://example.com/2>; rel="next""#,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].uri(), "https://example.com/1");
        assert_eq!(links[0].title(), Some("a, b"));
        assert_eq!(links[1].uri(), "https://example.com/2");
        assert_eq!(links[1].rel(), Some("next"));
    }

    #[test]
    fn quoted_semicolon_in_param_does_not_split_params() {
        let headers = link_headers(&[r#"<https://example.com/1>; title="a; b"; rel="next""#]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].title(), Some("a; b"));
        assert_eq!(links[0].rel(), Some("next"));
    }

    //= references/rfc/rfc8288.txt#section-3
    //= type=test
    //# Individual link-params specify their syntax in terms of the value
    //# after any necessary unquoting (as per [RFC7230], Section 3.2.6).
    #[test]
    fn quoted_pair_escapes_are_unescaped() {
        let headers = link_headers(&[r#"<https://example.com/1>; title="a\"b\\c"; rel="next""#]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].title(), Some(r#"a"b\c"#));
        assert_eq!(links[0].rel(), Some("next"));
    }

    #[test]
    fn quoted_angle_brackets_in_param_do_not_corrupt_following_links() {
        let headers = link_headers(&[
            r#"<https://example.com/1>; title="a>b<c"; rel="first", <https://example.com/2>; rel="second""#,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].title(), Some("a>b<c"));
        assert_eq!(links[0].rel(), Some("first"));
        assert_eq!(links[1].uri(), "https://example.com/2");
        assert_eq!(links[1].rel(), Some("second"));
    }

    //= references/rfc/rfc8288.txt#section-3
    //= type=test
    //# Note that any link-param can be generated with values using either
    //# the token or the quoted-string syntax; therefore, recipients MUST be
    //# able to parse both forms.
    #[test]
    fn token_and_quoted_param_values_are_equivalent() {
        let token_form = link_headers(&["<https://example.com/next>; rel=next; title=Next"]);
        let quoted_form =
            link_headers(&[r#"<https://example.com/next>; rel="next"; title="Next""#]);
        assert_eq!(
            parse_link_headers(&token_form),
            parse_link_headers(&quoted_form)
        );
    }

    //= references/rfc/rfc8288.txt#section-3.3
    //= type=test
    //# The rel parameter MUST be
    //# present but MUST NOT appear more than once in a given link-value;
    //# occurrences after the first MUST be ignored by parsers.
    #[test]
    fn duplicate_rel_keeps_first_occurrence() {
        let headers = link_headers(&[r#"<https://example.com/1>; rel="first"; rel="second""#]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), Some("first"));
    }

    //= references/rfc/rfc8288.txt#section-3.4.1
    //= type=test
    //# The title attribute MUST NOT
    //# appear more than once in a given link; occurrences after the first
    //# MUST be ignored by parsers.
    //= references/rfc/rfc8288.txt#section-3.4.1
    //= type=test
    //# The type attribute MUST NOT appear more than
    //# once in a given link-value; occurrences after the first MUST be
    //# ignored by parsers.
    #[test]
    fn duplicate_title_type_and_anchor_keep_first_occurrence() {
        let headers = link_headers(&[
            r##"<https://example.com/1>; title="First"; title="Second"; type="text/plain"; type="text/html"; anchor="#a"; anchor="#b""##,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].title(), Some("First"));
        assert_eq!(links[0].media_type(), Some("text/plain"));
        assert_eq!(links[0].anchor(), Some("#a"));
    }

    #[test]
    fn unbalanced_angle_bracket_inside_quotes_does_not_swallow_next_link() {
        let headers = link_headers(&[
            r#"<https://example.com/1>; title="a<b, c", <https://example.com/2>; rel="next""#,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].title(), Some("a<b, c"));
        assert_eq!(links[1].uri(), "https://example.com/2");
        assert_eq!(links[1].rel(), Some("next"));
    }

    #[test]
    fn unterminated_quote_and_trailing_backslash_do_not_panic() {
        let headers = link_headers(&[
            r#"<https://example.com/1>; title="unterminated\"#,
            r#"<https://example.com/2>; title="also-unterminated"#,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].title(), Some("unterminated"));
        assert_eq!(links[1].title(), Some("also-unterminated"));
    }

    //= references/rfc/rfc8288.txt#section-2.2
    //= type=test
    //# The names of target attributes SHOULD conform to the token rule, but
    //# SHOULD NOT include any of the characters "%", "'", or "*", for
    //# portability across serialisations and MUST be compared in a case-
    //# insensitive fashion.
    #[test]
    fn parameter_names_are_case_insensitive() {
        let headers = link_headers(&[
            r##"<https://example.com/doc>; REL="next"; TITLE="Chapter"; TYPE="text/html"; ANCHOR="#top""##,
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), Some("next"));
        assert_eq!(links[0].title(), Some("Chapter"));
        assert_eq!(links[0].media_type(), Some("text/html"));
        assert_eq!(links[0].anchor(), Some("#top"));

        let star = link_headers(&[
            r#"<https://example.com/doc>; rel="next"; TITLE*=utf-8'en'Hello%20World"#,
        ]);
        let star_links = parse_link_headers(&star);
        assert_eq!(star_links.len(), 1);
        assert_eq!(star_links[0].title(), Some("Hello World"));
    }

    //= references/rfc/rfc8288.txt#section-3.4.1
    //= type=test
    //# The title* link-param MUST NOT appear more than once in a
    //# given link-value; occurrences after the first MUST be ignored by
    //# parsers.
    #[test]
    fn title_star_decodes_rfc8187_and_ignores_duplicates() {
        let rfc_example = link_headers(&[
            "</TheBook/chapter2>; rel=\"previous\"; title*=UTF-8'de'letztes%20Kapitel, \
             </TheBook/chapter4>; rel=\"next\"; title*=UTF-8'de'n%c3%a4chstes%20Kapitel",
        ]);
        let links = parse_link_headers(&rfc_example);
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].uri(), "/TheBook/chapter2");
        assert_eq!(links[0].title(), Some("letztes Kapitel"));
        assert_eq!(links[1].uri(), "/TheBook/chapter4");
        assert_eq!(links[1].title(), Some("nächstes Kapitel"));

        let dup_valid = link_headers(&[
            "<https://example.com/1>; rel=\"next\"; title*=UTF-8'en'First%20Title; title*=UTF-8'en'Second%20Title",
        ]);
        let dup_links = parse_link_headers(&dup_valid);
        assert_eq!(dup_links[0].title(), Some("First Title"));

        // Even if the first title* fails to decode, subsequent title* occurrences are ignored.
        let dup_invalid_first = link_headers(&[
            r#"<https://example.com/1>; rel="next"; title*=INVALID; title*=UTF-8'en'Second; title="Fallback""#,
        ]);
        let fallback_links = parse_link_headers(&dup_invalid_first);
        assert_eq!(fallback_links[0].title(), Some("Fallback"));
    }

    //= references/rfc/rfc8288.txt#section-3.4.1
    //= type=test
    //# If both the title and title* link-params appear in a link,
    //# applications SHOULD use the title* link-param's value for the title
    //# attribute.
    #[test]
    fn title_star_takes_precedence_over_title_with_fallback() {
        let title_first = link_headers(&[
            r#"<https://example.com/1>; rel="next"; title="ASCII fallback"; title*=UTF-8''Caf%C3%A9"#,
        ]);
        assert_eq!(parse_link_headers(&title_first)[0].title(), Some("Café"));

        let star_first = link_headers(&[
            r#"<https://example.com/1>; rel="next"; title*=UTF-8''Caf%C3%A9; title="ASCII fallback""#,
        ]);
        assert_eq!(parse_link_headers(&star_first)[0].title(), Some("Café"));

        // Unsupported charset, bad percent-escape, or invalid UTF-8 fall back to title.
        for bad_star in [
            r#"<https://example.com/1>; title="Fallback"; title*=ISO-8859-1'en'abc"#,
            r#"<https://example.com/1>; title="Fallback"; title*=UTF-8'en'bad%2"#,
            r#"<https://example.com/1>; title="Fallback"; title*=UTF-8'en'bad%GG"#,
            r#"<https://example.com/1>; title="Fallback"; title*=UTF-8'en'%FF"#,
        ] {
            let headers = link_headers(&[bad_star]);
            assert_eq!(
                parse_link_headers(&headers)[0].title(),
                Some("Fallback"),
                "failed fallback for {bad_star}"
            );
        }
    }
}
