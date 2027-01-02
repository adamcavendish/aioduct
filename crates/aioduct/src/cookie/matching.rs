#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Strip any `?query` or `#fragment` suffix from a request target per RFC 6265 §5.1.4.
fn strip_query_and_fragment(request_path: &str) -> &str {
    request_path.split(['?', '#']).next().unwrap_or("")
}

//= references/rfc/rfc6265.txt#section-5.1.4
//# A request-path path-matches a given cookie-path if at least one of
//# the following conditions holds:
//#
//# o  The cookie-path and the request-path are identical.
//#
//# o  The cookie-path is a prefix of the request-path, and the last
//#    character of the cookie-path is %x2F ("/").
//#
//# o  The cookie-path is a prefix of the request-path, and the first
//#    character of the request-path that is not included in the cookie-
//#    path is a %x2F ("/") character.
pub(super) fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let request_path = strip_query_and_fragment(request_path);
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/') || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// Compute the default cookie path per RFC 6265 Section 5.1.4.
//= references/rfc/rfc6265.txt#section-5.1.4
//# 2.  If the uri-path is empty or if the first character of the uri-
//#     path is not a %x2F ("/") character, output %x2F ("/") and skip
//#     the remaining steps.
//#
//# 3.  If the uri-path contains no more than one %x2F ("/") character,
//#     output %x2F ("/") and skip the remaining step.
//#
//# 4.  Output the characters of the uri-path from the first character up
//#     to, but not including, the right-most %x2F ("/").
pub(super) fn default_cookie_path(request_path: &str) -> String {
    let uri_path = strip_query_and_fragment(request_path);
    if uri_path.is_empty() || !uri_path.starts_with('/') {
        return "/".to_owned();
    }
    match uri_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(pos) => uri_path[..pos].to_owned(),
    }
}

/// Return whether `host` represents an IPv4 or IPv6 literal (with or without
/// RFC 3986 brackets, an IPv6 zone identifier, percent-encoding, or WHATWG
/// shorthand/IDNA forms).
pub(super) fn is_ip_address(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    let no_dot = host.strip_suffix('.').unwrap_or(host);
    let stripped = no_dot
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(no_dot);
    let stripped = stripped.strip_suffix('.').unwrap_or(stripped);
    if stripped.parse::<IpAddr>().is_ok() {
        return true;
    }
    // RFC 6874 zone identifiers apply to IPv6 literals only.
    if let Some((addr, zone)) = stripped.split_once('%')
        && !zone.is_empty()
        && addr.parse::<Ipv6Addr>().is_ok()
    {
        return true;
    }
    // Pure-ASCII hosts without `%` or `:` whose final non-empty label does not
    // begin with an ASCII digit cannot parse as a WHATWG IPv4 or IPv6 literal.
    if host.is_ascii()
        && !host.as_bytes().contains(&b'%')
        && !host.as_bytes().contains(&b':')
        && stripped
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .is_none_or(|label| !label.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        return false;
    }
    matches!(
        url::Host::parse(host),
        Ok(url::Host::Ipv4(_) | url::Host::Ipv6(_))
    )
}

/// Canonicalize a host string per RFC 6265 §5.1.2 and RFC 5952.
///
/// - Lowercase ASCII domain names without `%` or `:` whose final label does not
///   start with an ASCII digit borrow without allocating.
/// - Canonical dotted-quad IPv4 literals borrow without allocating; shorthand,
///   hex, integer, and percent-encoded IPv4 literals normalize to dotted-quad.
/// - Bracketed and unbracketed IPv6 literals normalize via RFC 5952 while
///   preserving whether RFC 3986 brackets were present.
/// - Non-ASCII and percent-encoded domain names normalize via UTS #46 / IDNA
///   `ToASCII` (`url::Host::parse`), falling back to Unicode lowercasing with
///   IDNA dot normalization (`\u{3002}`, `\u{FF0E}`, `\u{FF61}`) on parse error.
pub(super) fn canonicalize_host(host: &str) -> Cow<'_, str> {
    if host.is_empty() {
        return Cow::Borrowed(host);
    }

    // Bracketed IPv6 literal (`[::1]`, `[2001:0db8::1]`, `[fe80::1%25en0]`).
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<Ipv6Addr>() {
            let formatted = ip.to_string();
            return if inner == formatted {
                Cow::Borrowed(host)
            } else {
                Cow::Owned(format!("[{formatted}]"))
            };
        }
        if let Some((addr, zone)) = inner.split_once('%')
            && !zone.is_empty()
            && let Ok(ip) = addr.parse::<Ipv6Addr>()
        {
            return Cow::Owned(format!("[{ip}%{}]", zone.to_ascii_lowercase()));
        }
    }

    // Unbracketed IPv6 literal (`::1`, `2001:0db8::1`).
    if host.as_bytes().contains(&b':') {
        if let Ok(ip) = host.parse::<Ipv6Addr>() {
            let formatted = ip.to_string();
            return if host == formatted {
                Cow::Borrowed(host)
            } else {
                Cow::Owned(formatted)
            };
        }
        if let Some((addr, zone)) = host.split_once('%')
            && !zone.is_empty()
            && let Ok(ip) = addr.parse::<Ipv6Addr>()
        {
            return Cow::Owned(format!("{ip}%{}", zone.to_ascii_lowercase()));
        }
    }

    // Canonical dotted-quad IPv4 (`127.0.0.1`).
    if host.parse::<Ipv4Addr>().is_ok() {
        return Cow::Borrowed(host);
    }

    // Fast path for pure-ASCII hostnames without `%` or `:` whose final
    // non-empty label does not start with an ASCII digit (cannot be a WHATWG
    // shorthand IPv4 literal or percent-encoded host).
    if host.is_ascii()
        && !host.as_bytes().contains(&b'%')
        && !host.as_bytes().contains(&b':')
        && host
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .is_none_or(|label| !label.as_bytes().first().is_some_and(u8::is_ascii_digit))
    {
        return if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
    }

    match url::Host::parse(host) {
        Ok(url::Host::Domain(d)) => Cow::Owned(d),
        Ok(url::Host::Ipv4(v4)) => Cow::Owned(v4.to_string()),
        Ok(url::Host::Ipv6(v6)) => Cow::Owned(format!("[{v6}]")),
        Err(_) => Cow::Owned(
            host.replace(['\u{3002}', '\u{FF0E}', '\u{FF61}'], ".")
                .to_lowercase(),
        ),
    }
}

/// Return whether `domain` is a public suffix according to the Mozilla Public
/// Suffix List (both ICANN and private sections) or an unlisted single-label
/// domain (RFC 6265 §5.3 Step 5).
///
/// IP literals and malformed inputs with empty labels return `false` and are
/// isolated separately by [`domain_matches`] and host-only IP handling.
pub(super) fn is_public_suffix(domain: &str) -> bool {
    if domain.is_empty() || is_ip_address(domain) {
        return false;
    }
    let canonical = canonicalize_host(domain);
    if is_ip_address(&canonical) {
        return false;
    }
    let trimmed = canonical.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.split('.').any(str::is_empty) {
        return false;
    }
    if trimmed.is_ascii() {
        psl2::lookup(trimmed).is_some_and(|d| d.is_public_suffix())
    } else {
        // Fallback for labels that could not be Punycode-encoded (e.g., IDNA
        // BiDi errors): replace non-ASCII labels with a placeholder so wildcard
        // PSL rules such as `*.kawasaki.jp` still match accurately.
        let sanitized = trimmed
            .split('.')
            .map(|label| if label.is_ascii() { label } else { "xn--" })
            .collect::<Vec<_>>()
            .join(".");
        psl2::lookup(&sanitized).is_some_and(|d| d.is_public_suffix())
    }
}

/// RFC 6265 §5.1.3 domain-matching.
//= references/rfc/rfc6265.txt#section-5.1.3
//# A string domain-matches a given domain string if at least one of the
//# following conditions hold:
//#
//# o  The domain string and the string are identical.  (Note that both
//#    the domain string and the string will have been canonicalized to
//#    lower case at this point.)
//#
//# o  All of the following conditions hold:
//#
//#    *  The domain string is a suffix of the string.
//#
//#    *  The last character of the string that is not included in the
//#       domain string is a %x2E (".") character.
//#
//#    *  The string is a host name (i.e., not an IP address).
pub(super) fn domain_matches(request_domain: &str, cookie_domain: &str) -> bool {
    if request_domain.is_empty() || cookie_domain.is_empty() || cookie_domain.starts_with('.') {
        return false;
    }
    let req = canonicalize_host(request_domain);
    let cookie = canonicalize_host(cookie_domain);
    if req.is_empty() || cookie.is_empty() || cookie.starts_with('.') {
        return false;
    }
    if req.as_ref() == cookie.as_ref() {
        return true;
    }
    if is_ip_address(&req) || is_ip_address(&cookie) {
        return false;
    }
    let rd = req.as_bytes();
    let cd = cookie.as_bytes();
    if rd.len() <= cd.len() {
        return false;
    }
    let suffix_start = rd.len() - cd.len();
    rd[suffix_start - 1] == b'.' && rd[suffix_start..] == *cd
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SiteKey<'a> {
    registrable_domain: &'a str,
    has_trailing_dot: bool,
}

/// Extract the PSL-derived [`SiteKey`] from an already-canonicalized non-IP host.
///
/// Hosts that are themselves public suffixes or single-label names (such as
/// `localhost`, `co.uk`, or `github.io`) have no registrable domain and use
/// their own canonicalized host as their site key.
fn site_key(canonical: &str) -> Option<SiteKey<'_>> {
    let (trimmed, has_trailing_dot) = match canonical.strip_suffix('.') {
        Some(rest) => (rest, true),
        None => (canonical, false),
    };
    if trimmed.is_empty() || trimmed.split('.').any(str::is_empty) {
        return None;
    }
    let domain = psl2::lookup(trimmed)?;
    let registrable_domain = domain.registrable_domain().unwrap_or(trimmed);
    Some(SiteKey {
        registrable_domain,
        has_trailing_dot,
    })
}

/// Determine if two domains are "same-site" by comparing their registrable
/// domain (eTLD+1) using the Mozilla Public Suffix List (both ICANN and private
/// sections).
///
/// IP literals never share a registrable domain suffix and are only same-site
/// when identical after canonicalization. Hosts that are themselves public
/// suffixes (e.g. `localhost`, `co.uk`, `github.io`) are only same-site with
/// themselves.
pub(super) fn is_same_site(domain_a: &str, domain_b: &str) -> bool {
    if domain_a.is_empty() || domain_b.is_empty() {
        return false;
    }
    let a = canonicalize_host(domain_a);
    let b = canonicalize_host(domain_b);
    if is_ip_address(&a) || is_ip_address(&b) {
        return a.as_ref() == b.as_ref();
    }
    match (site_key(&a), site_key(&b)) {
        (Some(key_a), Some(key_b)) => key_a == key_b,
        _ => a.as_ref() == b.as_ref(),
    }
}
