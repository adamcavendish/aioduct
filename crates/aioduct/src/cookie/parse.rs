use std::time::{Duration, SystemTime};

use super::date::parse_http_date;
use super::matching::{default_cookie_path, domain_matches};
use super::{Cookie, SameSite};

pub(crate) fn parse_set_cookie(
    header: &str,
    request_domain: &str,
    request_path: &str,
) -> Option<Cookie> {
    let mut parts = header.split(';');
    let name_value = parts.next()?.trim();
    let (name, value) = name_value.split_once('=')?;

    let name = name.trim().to_owned();
    let value = value.trim().to_owned();

    if name.is_empty() {
        return None;
    }

    let mut domain = None;
    let mut path = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;
    let mut max_age = None;
    let mut expires_at = None;

    for attr in parts {
        let attr = attr.trim();
        let lower = attr.to_lowercase();

        if lower == "secure" {
            secure = true;
        } else if lower == "httponly" {
            http_only = true;
        } else if let Some(val) = lower.strip_prefix("domain=") {
            let d = val.trim_start_matches('.').to_owned();
            if !domain_matches(request_domain, &d) {
                return None;
            }
            domain = Some(d);
        } else if lower.starts_with("path=") {
            let value = attr[5..].trim();
            path = value.starts_with('/').then(|| value.to_owned());
        } else if let Some(val) = lower.strip_prefix("samesite=") {
            same_site = match val.trim() {
                "strict" => Some(SameSite::Strict),
                "lax" => Some(SameSite::Lax),
                "none" => Some(SameSite::None),
                _ => None,
            };
        } else if let Some(val) = lower.strip_prefix("max-age=") {
            let val = val.trim();
            let digits = val.strip_prefix('-').unwrap_or(val);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                max_age = Some(if val.starts_with('-') {
                    0
                } else {
                    digits.parse::<u64>().unwrap_or(u64::MAX)
                });
            }
        } else if lower.starts_with("expires=")
            && let Some(date) = parse_http_date(attr[8..].trim())
        {
            expires_at = Some(date);
        }
    }

    // RFC 6265 §5.3: the last valid Max-Age wins regardless of Expires order.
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

    let host_only = domain.is_none();

    if domain.is_none() {
        domain = Some(request_domain.to_owned());
    }

    // Cookie prefix validation (RFC 6265bis §4.1.3)
    if name.starts_with("__Host-") {
        if !secure || !host_only || path.as_deref() != Some("/") {
            return None;
        }
    } else if name.starts_with("__Secure-") && !secure {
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
    })
}
