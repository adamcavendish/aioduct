#![forbid(unsafe_code)]

use std::time::Duration;

use super::date::parse_cookie_date;
use super::matching::{
    canonicalize_host, default_cookie_path, domain_matches, is_ip_address, is_public_suffix,
};
use super::{Cookie, SameSite};
use crate::core::time::UnixTime;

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

#[cfg(test)]
pub(super) fn parse_set_cookie(
    header: &str,
    request_domain: &str,
    request_path: &str,
) -> Option<Cookie> {
    parse_set_cookie_at(
        header,
        request_domain,
        request_path,
        UnixTime::from_system_time_saturating(std::time::SystemTime::now()),
    )
}

pub(crate) fn parse_set_cookie_at(
    header: &str,
    request_domain: &str,
    request_path: &str,
    now: UnixTime,
) -> Option<Cookie> {
    if has_forbidden_ctl(header) {
        return None;
    }

    //= references/rfc/rfc6265.txt#section-5.2
    //# 2.  If the name-value-pair string lacks a %x3D ("=") character,
    //#     ignore the set-cookie-string entirely.
    //#
    //# 3.  The (possibly empty) name string consists of the characters up
    //#     to, but not including, the first %x3D ("=") character, and the
    //#     (possibly empty) value string consists of the characters after
    //#     the first %x3D ("=") character.
    //#
    //# 4.  Remove any leading or trailing WSP characters from the name
    //#     string and the value string.
    //#
    //# 5.  If the name string is empty, ignore the set-cookie-string
    //#     entirely.
    let mut parts = header.split(';');
    let name_value = parts.next()?;
    let (raw_name, raw_value) = name_value.split_once('=')?;

    let name = trim_wsp(raw_name).to_owned();
    let value = trim_wsp(raw_value).to_owned();

    if name.is_empty() {
        return None;
    }

    let mut domain_attr: Option<String> = None;
    let mut had_domain_attr = false;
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
            //= references/rfc/rfc6265.txt#section-5.2.5
            //# If the attribute-name case-insensitively matches the string "Secure",
            //# the user agent MUST append an attribute to the cookie-attribute-list
            //# with an attribute-name of Secure and an empty attribute-value.
            secure = true;
        } else if attr_name.eq_ignore_ascii_case("httponly") {
            //= references/rfc/rfc6265.txt#section-5.2.6
            //# If the attribute-name case-insensitively matches the string
            //# "HttpOnly", the user agent MUST append an attribute to the cookie-
            //# attribute-list with an attribute-name of HttpOnly and an empty
            //# attribute-value.
            http_only = true;
        } else if attr_name.eq_ignore_ascii_case("domain") {
            //= references/rfc/rfc6265.txt#section-5.2.3
            //# If the attribute-value is empty, the behavior is undefined.  However,
            //# the user agent SHOULD ignore the cookie-av entirely.
            //#
            //# If the first character of the attribute-value string is %x2E ("."):
            //#
            //#    Let cookie-domain be the attribute-value without the leading %x2E
            //#    (".") character.
            //#
            //# Otherwise:
            //#
            //#    Let cookie-domain be the entire attribute-value.
            //#
            //# Convert the cookie-domain to lower case.
            had_domain_attr = true;
            if !attr_value.is_empty() {
                let raw = attr_value.strip_prefix('.').unwrap_or(attr_value);
                let d = canonicalize_host(raw).into_owned();
                domain_attr = Some(d);
            }
        } else if attr_name.eq_ignore_ascii_case("path") {
            //= references/rfc/rfc6265.txt#section-5.2.4
            //# If the attribute-value is empty or if the first character of the
            //# attribute-value is not %x2F ("/"):
            //#
            //#    Let cookie-path be the default-path.
            //#
            //# Otherwise:
            //#
            //#    Let cookie-path be the attribute-value.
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
            //= references/rfc/rfc6265.txt#section-5.2.2
            //# If the first character of the attribute-value is not a DIGIT or a "-"
            //# character, ignore the cookie-av.
            //#
            //# If the remainder of attribute-value contains a non-DIGIT character,
            //# ignore the cookie-av.
            //#
            //# Let delta-seconds be the attribute-value converted to an integer.
            //#
            //# If delta-seconds is less than or equal to zero (0), let expiry-time
            //# be the earliest representable date and time.  Otherwise, let the
            //# expiry-time be the current date and time plus delta-seconds seconds.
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

    //= references/rfc/rfc6265.txt#section-5.3
    //# 3.   If the cookie-attribute-list contains an attribute with an
    //#      attribute-name of "Max-Age":
    //#
    //#         Set the cookie's persistent-flag to true.
    //#
    //#         Set the cookie's expiry-time to attribute-value of the last
    //#         attribute in the cookie-attribute-list with an attribute-name
    //#         of "Max-Age".
    //#
    //#      Otherwise, if the cookie-attribute-list contains an attribute
    //#      with an attribute-name of "Expires" (and does not contain an
    //#      attribute with an attribute-name of "Max-Age"):
    //#
    //#         Set the cookie's persistent-flag to true.
    //#
    //#         Set the cookie's expiry-time to attribute-value of the last
    //#         attribute in the cookie-attribute-list with an attribute-name
    //#         of "Expires".
    if let Some(seconds) = max_age {
        // RFC 6265 §5.2.2: `delta-seconds <= 0` maps to the earliest
        // representable date; positive values advance monotonically and
        // saturate at `UnixTime::MAX` on overflow.
        expires_at = Some(if seconds == 0 {
            UnixTime::MIN
        } else {
            now.checked_add(Duration::from_secs(seconds))
                .unwrap_or(UnixTime::MAX)
        });
    }
    let expired = expires_at.is_some_and(|date| date <= now);
    if expired {
        expires_at = None;
    }

    let canonical_request_domain = canonicalize_host(request_domain).into_owned();

    //= references/rfc/rfc6265.txt#section-5.3
    //# 5.   If the user agent is configured to reject "public suffixes" and
    //#      the domain-attribute is a public suffix:
    //#
    //#         If the domain-attribute is identical to the canonicalized
    //#         request-host:
    //#
    //#            Let the domain-attribute be the empty string.
    //#
    //#         Otherwise:
    //#
    //#            Ignore the cookie entirely and abort these steps.
    if let Some(ref d) = domain_attr
        && !d.is_empty()
        && is_public_suffix(d)
    {
        if *d == canonical_request_domain {
            domain_attr = None;
        } else {
            return None;
        }
    }

    //= references/rfc/rfc6265.txt#section-5.3
    //# 6.   If the domain-attribute is non-empty:
    //#
    //#         If the canonicalized request-host does not domain-match the
    //#         domain-attribute:
    //#
    //#            Ignore the cookie entirely and abort these steps.
    //#
    //#         Otherwise:
    //#
    //#            Set the cookie's host-only-flag to false.
    //#
    //#            Set the cookie's domain to the domain-attribute.
    //#
    //#      Otherwise:
    //#
    //#         Set the cookie's host-only-flag to true.
    //#
    //#         Set the cookie's domain to the canonicalized request-host.
    let (domain, host_only) = match domain_attr {
        Some(d) if !d.is_empty() => {
            if !domain_matches(&canonical_request_domain, &d) {
                return None;
            }
            // An IP literal has no subdomains; even an exact matching `Domain`
            // attribute must remain host-only so hostnames such as
            // `evil.127.0.0.1` can never match the stored cookie.
            if is_ip_address(&canonical_request_domain) {
                (Some(canonical_request_domain), true)
            } else {
                (Some(d), false)
            }
        }
        _ => (Some(canonical_request_domain), true),
    };

    // RFC 6265bis §5.7: SameSite=None cookies require Secure.
    if same_site == Some(SameSite::None) && !secure {
        return None;
    }

    // Cookie prefix validation (RFC 6265bis §4.1.3 / §5.7, ASCII case-insensitive).
    if starts_with_ignore_ascii_case(&name, "__Host-") {
        if !secure || !host_only || had_domain_attr || path.as_deref() != Some("/") {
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
