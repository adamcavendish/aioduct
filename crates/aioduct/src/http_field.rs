use std::borrow::Cow;

fn is_tchar(byte: u8) -> bool {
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
                output.push(escaped);
            }
            '"' => return Some((output, &after_open[idx + ch.len_utf8()..])),
            other => output.push(other),
        }
    }

    None
}

/// Parse one token directive with an optional token or quoted-string value.
pub(crate) fn directive(input: &str) -> Option<(&str, Option<Cow<'_, str>>)> {
    let Some((name, value)) = input.split_once('=') else {
        return is_token(input).then_some((input, None));
    };
    let name = name.trim_end();
    if !is_token(name) {
        return None;
    }
    let value = value.trim_start();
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
