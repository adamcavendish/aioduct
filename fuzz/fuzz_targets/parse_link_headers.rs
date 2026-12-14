#![no_main]

use aioduct::link::parse_link_headers;
use arbitrary::Unstructured;
use http::HeaderMap;
use http::header::{HeaderValue, LINK};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const MAX_GENERATED_LINKS: usize = 6;
const MAX_FIELD_LEN: usize = 32;

const URI_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~/:?=#@!$&'()*+,;";
const TOKEN_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~";
const QUOTED_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 ,;<>\"\\/:=#-_";

#[derive(Debug)]
struct ExpectedLink {
    uri: String,
    rel: Option<String>,
    title: Option<String>,
    media_type: Option<String>,
    anchor: Option<String>,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_headers(data);
    fuzz_structured_links(data);
});

fn fuzz_raw_headers(data: &[u8]) {
    let mut single = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(data) {
        single.append(LINK, value);
    }
    for link in parse_link_headers(&single) {
        assert!(
            !link.uri().is_empty(),
            "parsed link must have non-empty URI"
        );
    }

    let mut multi = HeaderMap::new();
    for line in data.split(|byte| *byte == b'\n').take(8) {
        if let Ok(value) = HeaderValue::from_bytes(line) {
            multi.append(LINK, value);
        }
    }
    for link in parse_link_headers(&multi) {
        assert!(
            !link.uri().is_empty(),
            "parsed link must have non-empty URI"
        );
    }
}

fn fuzz_structured_links(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(count) = u.int_in_range(1..=MAX_GENERATED_LINKS) else {
        return;
    };

    let mut expected = Vec::with_capacity(count);
    for _ in 0..count {
        let Ok(uri) = gen_string(&mut u, URI_ALPHABET, 1..=MAX_FIELD_LEN) else {
            return;
        };
        let Ok(rel) = gen_optional(&mut u, TOKEN_ALPHABET, 1..=16) else {
            return;
        };
        let Ok(title) = gen_optional(&mut u, QUOTED_ALPHABET, 0..=MAX_FIELD_LEN) else {
            return;
        };
        let Ok(media_type) = gen_optional(&mut u, TOKEN_ALPHABET, 1..=16) else {
            return;
        };
        let Ok(anchor) = gen_optional(&mut u, QUOTED_ALPHABET, 0..=MAX_FIELD_LEN) else {
            return;
        };
        expected.push(ExpectedLink {
            uri,
            rel,
            title,
            media_type,
            anchor,
        });
    }

    let formatted_entries: Vec<String> = expected
        .iter()
        .map(|link| format_link(link, true))
        .collect();
    let combined = formatted_entries.join(", ");

    let Ok(combined_val) = HeaderValue::from_str(&combined) else {
        return;
    };
    let mut single_headers = HeaderMap::new();
    single_headers.append(LINK, combined_val);
    let parsed_single = parse_link_headers(&single_headers);
    assert_matches_expected(&parsed_single, &expected, &combined);

    let mut multi_headers = HeaderMap::new();
    for entry in &formatted_entries {
        let Ok(val) = HeaderValue::from_str(entry) else {
            return;
        };
        multi_headers.append(LINK, val);
    }
    let parsed_multi = parse_link_headers(&multi_headers);
    assert_eq!(parsed_multi, parsed_single);

    let token_entries: Vec<String> = expected
        .iter()
        .map(|link| format_link(link, false))
        .collect();
    let token_combined = token_entries.join(", ");
    if let Ok(token_val) = HeaderValue::from_str(&token_combined) {
        let mut token_headers = HeaderMap::new();
        token_headers.append(LINK, token_val);
        let parsed_tokens = parse_link_headers(&token_headers);
        assert_eq!(parsed_tokens, parsed_single);
    }
}

fn gen_optional(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<Option<String>> {
    if u.arbitrary::<bool>()? {
        Ok(Some(gen_string(u, alphabet, len_range)?))
    } else {
        Ok(None)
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

fn format_link(link: &ExpectedLink, always_quote_tokens: bool) -> String {
    let mut out = format!("<{}>", link.uri);
    if let Some(ref rel) = link.rel {
        append_param(&mut out, "rel", rel, always_quote_tokens);
    }
    if let Some(ref title) = link.title {
        append_param(&mut out, "title", title, true);
    }
    if let Some(ref media_type) = link.media_type {
        append_param(&mut out, "type", media_type, always_quote_tokens);
    }
    if let Some(ref anchor) = link.anchor {
        append_param(&mut out, "anchor", anchor, true);
    }
    out
}

fn append_param(out: &mut String, name: &str, value: &str, force_quote: bool) {
    out.push_str("; ");
    out.push_str(name);
    out.push('=');
    if !force_quote && !value.is_empty() && value.bytes().all(|b| TOKEN_ALPHABET.contains(&b)) {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            other => out.push(other),
        }
    }
    out.push('"');
}

fn assert_matches_expected(parsed: &[aioduct::Link], expected: &[ExpectedLink], input: &str) {
    assert_eq!(
        parsed.len(),
        expected.len(),
        "link count mismatch for {input}"
    );
    for (actual, exp) in parsed.iter().zip(expected) {
        assert_eq!(actual.uri(), exp.uri, "uri mismatch for {input}");
        assert_eq!(actual.rel(), exp.rel.as_deref(), "rel mismatch for {input}");
        assert_eq!(
            actual.title(),
            exp.title.as_deref(),
            "title mismatch for {input}"
        );
        assert_eq!(
            actual.media_type(),
            exp.media_type.as_deref(),
            "media_type mismatch for {input}"
        );
        assert_eq!(
            actual.anchor(),
            exp.anchor.as_deref(),
            "anchor mismatch for {input}"
        );
    }
}
