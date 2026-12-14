use std::time::{Duration, SystemTime};

use super::date::parse_cookie_date;
use super::matching::{default_cookie_path, domain_matches};
use super::{Cookie, SameSite};

/// Trim RFC 5234 / RFC 6265 `WSP` (`SP` / `HTAB`) from both ends.
fn trim_wsp(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

/// Reject ASCII CTL octets forbidden in `Set-Cookie` per RFC 6265bis §5.6
/// (`%x00-08 / %x0A-1F / %x7F`, i.e. all ASCII controls except HTAB).
fn has_forbidden_ctl(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F))
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(crate) fn parse_set_cookie(
    header: &str,
    request_domain: &str,
    request_path: &str,
) -> Option<Cookie> {
    if has_forbidden_ctl(header) {
        return None;
    }

    let mut parts = header.split(';');
    let name_value = parts.next()?;
    let (raw_name, raw_value) = name_value.split_once('=')?;

    let name = trim_wsp(raw_name).to_owned();
    let value = trim_wsp(raw_value).to_owned();

    if name.is_empty() {
        return None;
    }

    let mut domain_attr: Option<String> = None;
    let mut path: Option<String> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;
    let mut max_age = None;
    let mut expires_at = None;

    for attr in parts {
        let (raw_attr_name, raw_attr_value) = match attr.split_once('=') {
            Some((n, v)) => (n, v),
            None => (attr, ""),
        };
        let attr_name = trim_wsp(raw_attr_name);
        let attr_value = trim_wsp(raw_attr_value);

        if attr_name.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr_name.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if attr_name.eq_ignore_ascii_case("domain") {
            // RFC 6265 §5.2.3: ignore empty Domain attribute; strip at most one leading '.'.
            if !attr_value.is_empty() {
                let d = attr_value
                    .strip_prefix('.')
                    .unwrap_or(attr_value)
                    .to_ascii_lowercase();
                domain_attr = Some(d);
            }
        } else if attr_name.eq_ignore_ascii_case("path") {
            // RFC 6265 §5.2.4: empty or non-'/' Path falls back to default-path.
            path = attr_value.starts_with('/').then(|| attr_value.to_owned());
        } else if attr_name.eq_ignore_ascii_case("samesite") {
            same_site = if attr_value.eq_ignore_ascii_case("strict") {
                Some(SameSite::Strict)
            } else if attr_value.eq_ignore_ascii_case("lax") {
                Some(SameSite::Lax)
            } else if attr_value.eq_ignore_ascii_case("none") {
                Some(SameSite::None)
            } else {
                None
            };
        } else if attr_name.eq_ignore_ascii_case("max-age") {
            // RFC 6265 §5.2.2: optional '-' followed by one or more ASCII digits.
            let digits = attr_value.strip_prefix('-').unwrap_or(attr_value);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                max_age = Some(if attr_value.starts_with('-') {
                    0
                } else {
                    digits.parse::<u64>().unwrap_or(u64::MAX)
                });
            }
        } else if attr_name.eq_ignore_ascii_case("expires")
            && let Some(date) = parse_cookie_date(attr_value)
        {
            expires_at = Some(date);
        }
    }

    // RFC 6265 §5.3 Step 3: the last valid Max-Age wins regardless of Expires order.
    let now = SystemTime::now();
    if let Some(seconds) = max_age {
        // Bound the lifetime to the latest four-digit cookie date on overflow.
        expires_at = now
            .checked_add(Duration::from_secs(seconds))
            .or_else(|| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(253_402_300_799)));
    }
    let expired = expires_at.is_some_and(|date| date <= now);
    if expired {
        expires_at = None;
    }

    // RFC 6265 §5.3 Steps 4 & 6: validate only the last Domain attribute.
    let canonical_request_domain = request_domain.to_ascii_lowercase();
    let (domain, host_only) = match domain_attr {
        Some(d) if !d.is_empty() => {
            if !domain_matches(&canonical_request_domain, &d) {
                return None;
            }
            (Some(d), false)
        }
        _ => (Some(canonical_request_domain), true),
    };

    // RFC 6265bis §5.7: SameSite=None cookies require Secure.
    if same_site == Some(SameSite::None) && !secure {
        return None;
    }

    // Cookie prefix validation (RFC 6265bis §4.1.3 / §5.7, ASCII case-insensitive).
    if starts_with_ignore_ascii_case(&name, "__Host-") {
        if !secure || !host_only || path.as_deref() != Some("/") {
            return None;
        }
    } else if starts_with_ignore_ascii_case(&name, "__Secure-") && !secure {
        return None;
    }

    Some(Cookie {
        name,
        value,
        domain,
        path: path.unwrap_or_else(|| default_cookie_path(request_path)),
        secure,
        http_only,
        same_site,
        expired,
        expires_at,
        host_only,
        creation_order: 0,
    })
}
