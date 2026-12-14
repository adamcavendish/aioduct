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

        rest = parse_link_params(rest, &mut link);

        if !link.uri.is_empty() {
            links.push(link);
        }
    }
}

/// Parses RFC 8288 Appendix B.3 parameters for one link-value and returns the
/// remaining input after its terminating `,` (or empty slice at end of input).
fn parse_link_params<'a>(mut rest: &'a str, link: &mut Link) -> &'a str {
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

        let value = if let Some(after_eq) = rest.strip_prefix('=') {
            rest = trim_ows_start(after_eq);
            if rest.starts_with('"') {
                let (unescaped, remainder) = parse_quoted_string(rest);
                rest = trim_ows_start(remainder);
                if !rest.is_empty() && !rest.starts_with(';') && !rest.starts_with(',') {
                    rest = skip_to_next_entry(rest);
                    record_param(link, name, unescaped);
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

        record_param(link, name, value);
    }
}

/// Records the first occurrence of each single-valued RFC 8288 parameter
/// (`rel`, `title`, `type`, `anchor`), ignoring subsequent duplicates.
fn record_param(link: &mut Link, name: &str, value: String) {
    if name.eq_ignore_ascii_case("rel") {
        if link.rel.is_none() {
            link.rel = Some(value);
        }
    } else if name.eq_ignore_ascii_case("title") {
        if link.title.is_none() {
            link.title = Some(value);
        }
    } else if name.eq_ignore_ascii_case("type") {
        if link.media_type.is_none() {
            link.media_type = Some(value);
        }
    } else if name.eq_ignore_ascii_case("anchor") && link.anchor.is_none() {
        link.anchor = Some(value);
    }
}

/// Parses an RFC 8288 Appendix B.4 quoted-string and returns `(unescaped, rest)`.
fn parse_quoted_string(input: &str) -> (String, &str) {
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

    #[test]
    fn multiple_link_headers() {
        let headers = link_headers(&[
            "<https://example.com/1>; rel=\"next\"",
            "<https://example.com/0>; rel=\"prev\"",
        ]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 2);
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

    #[test]
    fn duplicate_rel_keeps_first_occurrence() {
        let headers = link_headers(&[r#"<https://example.com/1>; rel="first"; rel="second""#]);
        let links = parse_link_headers(&headers);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].rel(), Some("first"));
    }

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
}
