#![forbid(unsafe_code)]

use std::net::IpAddr;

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
/// RFC 3986 brackets or a zone identifier).
fn is_ip_address(host: &str) -> bool {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let stripped = stripped.strip_suffix('.').unwrap_or(stripped);
    let addr = stripped.split('%').next().unwrap_or(stripped);
    addr.parse::<IpAddr>().is_ok()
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
    if request_domain.eq_ignore_ascii_case(cookie_domain) {
        return true;
    }
    if is_ip_address(request_domain) {
        return false;
    }
    let rd = request_domain.as_bytes();
    let cd = cookie_domain.as_bytes();
    if rd.len() <= cd.len() {
        return false;
    }
    let suffix_start = rd.len() - cd.len();
    rd[suffix_start - 1] == b'.' && rd[suffix_start..].eq_ignore_ascii_case(cd)
}

/// Determine if two domains are "same-site" by comparing their registrable
/// domain (approximated as the last two domain labels). This is a simplified
/// heuristic that works for common single-part TLDs (.com, .org, .net) but
/// does NOT consult the public suffix list — country-code second-level domains
/// like .co.uk or .com.au are not handled correctly and will be treated as
/// registrable domains themselves.
///
/// IP literals never share a registrable domain suffix and are only same-site
/// when identical.
pub(super) fn is_same_site(domain_a: &str, domain_b: &str) -> bool {
    if is_ip_address(domain_a) || is_ip_address(domain_b) {
        return domain_a.eq_ignore_ascii_case(domain_b);
    }
    registrable_domain(domain_a).eq_ignore_ascii_case(registrable_domain(domain_b))
}

fn registrable_domain(domain: &str) -> &str {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let mut labels = domain.rsplit('.');
    let tld = labels.next().unwrap_or(domain);
    match labels.next() {
        Some(sld) => {
            let start = domain.len() - tld.len() - 1 - sld.len();
            &domain[start..]
        }
        None => domain,
    }
}
