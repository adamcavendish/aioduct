#[cfg(feature = "cli")]
use std::path::Path;
use std::path::PathBuf;

pub fn from_url_and_headers(url: &str, headers: &http::HeaderMap) -> String {
    if let Some(cd) = headers.get("content-disposition")
        && let Ok(cd_str) = cd.to_str()
        && let Some(name) = parse_content_disposition(cd_str)
    {
        return sanitize_file_name(&name);
    }

    from_url(url)
}

fn parse_content_disposition(cd: &str) -> Option<String> {
    let mut fallback = None;
    for part in split_params_quote_aware(cd) {
        let Some((raw_name, raw_value)) = part.split_once('=') else {
            continue;
        };
        let param_name = raw_name.trim();
        let value = raw_value.trim();

        if param_name.eq_ignore_ascii_case("filename*") {
            if let Some(decoded) = parse_rfc5987_value(value) {
                let name = unquote_or_trim(decoded.as_str());
                if !name.is_empty() {
                    // RFC 6266 §4.3: filename* takes precedence over filename.
                    return Some(name);
                }
            }
        } else if param_name.eq_ignore_ascii_case("filename") && fallback.is_none() {
            let name = unquote_or_trim(value);
            if !name.is_empty() {
                fallback = Some(name);
            }
        }
    }
    fallback
}

fn split_params_quote_aware(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            continue;
        }
        if b == b';' && !in_quotes {
            parts.push(input[start..i].trim());
            start = i + 1;
        }
    }
    parts.push(input[start..].trim());
    parts
}

fn parse_rfc5987_value(value: &str) -> Option<String> {
    // ext-value = charset "'" [ language ] "'" value-chars
    let (charset, rest) = value.split_once('\'')?;
    if !charset.eq_ignore_ascii_case("utf-8") {
        return None;
    }
    let (_language, encoded) = rest.split_once('\'')?;
    percent_decode(encoded).ok()
}

fn unquote_or_trim(value: &str) -> String {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed.trim_matches('"').to_string()
    }
}

fn percent_decode(s: &str) -> Result<String, ()> {
    let mut result = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
            && let Ok(hex_pair) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex_pair, 16)
        {
            result.push(byte);
            i += 3;
            continue;
        }
        result.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(result).map_err(|_| ())
}

fn is_valid_uri_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn url_filename_segment(url: &str) -> Option<&str> {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let without_query = without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment);
    let path = if let Some(after_slashes) = without_query.strip_prefix("//") {
        let (_, path_part) = after_slashes.split_once('/')?;
        path_part
    } else if let Some((scheme, after_scheme)) = without_query.split_once("://")
        && is_valid_uri_scheme(scheme)
    {
        let (_, path_part) = after_scheme.split_once('/')?;
        path_part
    } else {
        without_query
    };
    path.rsplit('/')
        .next()
        .filter(|segment| !segment.is_empty())
}

pub(crate) fn from_url_with_fallback(url: &str, fallback: &str) -> String {
    match url_filename_segment(url) {
        Some(segment) => sanitize_file_name_with_fallback(segment, fallback),
        None => fallback.to_string(),
    }
}

pub fn from_url(url: &str) -> String {
    from_url_with_fallback(url, "download")
}

pub fn sanitize_file_name(name: &str) -> String {
    sanitize_file_name_with_fallback(name, "download")
}

fn sanitize_file_name_with_fallback(name: &str, fallback: &str) -> String {
    let normalized = name.replace('\\', "/");
    let name = normalized
        .rsplit('/')
        .next()
        .unwrap_or(fallback)
        .trim_matches(|c: char| c.is_whitespace() || c == '\0');

    if name.is_empty() || name == "." || name == ".." {
        return fallback.to_string();
    }

    let sanitized: String = name
        .chars()
        .map(|c| if is_windows_invalid_char(c) { '_' } else { c })
        .collect();
    let sanitized = sanitized
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();

    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        fallback.to_string()
    } else if is_windows_reserved_name(&sanitized) {
        format!("_{sanitized}")
    } else {
        sanitized
    }
}

fn is_windows_invalid_char(c: char) -> bool {
    matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\') || c.is_control()
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_relative_path(path: &str) -> PathBuf {
    let normalized = path.replace('\\', "/");
    let mut out = PathBuf::new();

    for raw in normalized.split('/') {
        let segment = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        if segment.is_empty() || segment == "." || segment == ".." {
            continue;
        }
        out.push(sanitize_file_name(segment));
    }

    if out.as_os_str().is_empty() {
        PathBuf::from("download")
    } else {
        out
    }
}

#[cfg(feature = "cli")]
pub fn auto_rename(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let ext = path.extension().and_then(|s| s.to_str());
    let parent = path.parent().unwrap_or(Path::new("."));

    for i in 1..1000 {
        let name = match ext {
            Some(e) => format!("{stem}.{i}.{e}"),
            None => format!("{stem}.{i}"),
        };
        let candidate = parent.join(&name);
        if !candidate.exists() {
            return candidate;
        }
    }

    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_simple() {
        assert_eq!(from_url("https://example.com/file.iso"), "file.iso");
    }

    #[test]
    fn url_with_query() {
        assert_eq!(
            from_url("https://example.com/file.tar.gz?token=abc"),
            "file.tar.gz"
        );
    }

    #[test]
    fn url_trailing_slash() {
        assert_eq!(from_url("https://example.com/"), "download");
    }

    #[test]
    fn content_disposition_simple() {
        assert_eq!(
            parse_content_disposition("attachment; filename=\"report.pdf\""),
            Some("report.pdf".to_string()),
        );
    }

    #[test]
    fn content_disposition_utf8() {
        assert_eq!(
            parse_content_disposition("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"),
            Some("résumé.pdf".to_string()),
        );
    }

    #[test]
    fn content_disposition_rfc5987_precedence_language_and_quotes() {
        assert_eq!(
            parse_content_disposition(
                "attachment; FILENAME=\"fallback.txt\"; Filename*=Utf-8'en'hello%20world.txt"
            ),
            Some("hello world.txt".to_string()),
        );
        assert_eq!(
            parse_content_disposition("attachment; filename=\"a;b\\\"c.txt\""),
            Some("a;b\"c.txt".to_string()),
        );
    }

    #[test]
    fn content_disposition_sanitized_to_basename() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "content-disposition",
            http::HeaderValue::from_static("attachment; filename=\"../../secret.txt\""),
        );

        assert_eq!(
            from_url_and_headers("https://example.com/fallback", &headers),
            "secret.txt"
        );
    }

    #[test]
    fn relative_path_drops_traversal_segments() {
        assert_eq!(
            sanitize_relative_path("../safe/../../file.bin"),
            PathBuf::from("safe/file.bin")
        );
        assert_eq!(
            sanitize_relative_path("/absolute/path/file.bin"),
            PathBuf::from("absolute/path/file.bin")
        );
        assert_eq!(
            sanitize_relative_path("safe/\0..\0/file.bin"),
            PathBuf::from("safe/file.bin")
        );
    }

    #[test]
    fn windows_special_names_are_sanitized() {
        assert_eq!(sanitize_file_name("C:"), "C_");
        assert_eq!(sanitize_file_name("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_file_name("nul"), "_nul");
        assert_eq!(sanitize_file_name("report. "), "report");
        assert_eq!(sanitize_file_name("bad<name>|?.txt"), "bad_name___.txt");
        assert_eq!(sanitize_file_name("\0 .. \0"), "download");
        assert_eq!(
            sanitize_relative_path("dir/COM1/file:name?.txt"),
            PathBuf::from("dir/_COM1/file_name_.txt")
        );
    }

    #[test]
    fn percent_decode_basic_and_rejects_sign_prefix() {
        assert_eq!(
            percent_decode("hello%20world"),
            Ok("hello world".to_string())
        );
        assert_eq!(percent_decode("%+1"), Ok("%+1".to_string()));
    }

    #[test]
    fn authority_only_urls_use_fallback() {
        assert_eq!(from_url("https://example.com"), "download");
        assert_eq!(from_url("https://example.com:8080"), "download");
        assert_eq!(from_url("https://example.com:8080?v=1#frag"), "download");
        assert_eq!(from_url("https://example.com/dir/"), "download");
        assert_eq!(from_url("//example.com:8080"), "download");
        assert_eq!(from_url("//example.com:8080/report.pdf"), "report.pdf");
        assert_eq!(from_url("dir/foo://bar"), "bar");
    }

    #[test]
    fn unicode_whitespace_and_dot_trimming_is_idempotent() {
        for (raw, expected) in [
            ("foo\u{00a0}.", "foo"),
            ("CON\u{00a0}.", "_CON"),
            ("CON\u{00a0}.txt", "_CON\u{00a0}.txt"),
            ("..\u{00a0}.", "download"),
        ] {
            let once = sanitize_file_name(raw);
            assert_eq!(once, expected, "{raw:?}");
            assert_eq!(
                sanitize_file_name(&once),
                once,
                "sanitize_file_name must be idempotent for {raw:?}"
            );
        }
    }

    #[test]
    fn content_disposition_rfc5987_percent_encoded_traversal_colons_and_reserved_names_sanitized() {
        for (cd, expected) in [
            (
                "attachment; filename*=UTF-8''..%2F..%2Fevil.txt",
                "evil.txt",
            ),
            (
                "attachment; filename*=UTF-8''..%5C..%5Cevil.txt",
                "evil.txt",
            ),
            ("attachment; filename*=UTF-8''C%3Aevil.txt", "C_evil.txt"),
            (
                "attachment; filename*=UTF-8''C%3A%5CWindows%5Cevil.exe",
                "evil.exe",
            ),
            ("attachment; filename*=UTF-8''%2e%2e", "download"),
            ("attachment; filename*=UTF-8''CON%2Etxt", "_CON.txt"),
            (
                "attachment; filename*=UTF-8''bad%00name%0D%0A.txt",
                "bad_name__.txt",
            ),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                "content-disposition",
                http::HeaderValue::from_str(cd).unwrap(),
            );
            assert_eq!(
                from_url_and_headers("https://example.com/fallback", &headers),
                expected,
                "{cd}"
            );
        }
    }
}
