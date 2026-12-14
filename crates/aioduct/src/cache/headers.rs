use std::time::{Duration, SystemTime};

use http::HeaderMap;
use http::header::{CACHE_CONTROL, EXPIRES};

use crate::http_date::parse_http_date;
use crate::http_field::{directive, split_unquoted};

#[derive(Default)]
pub(super) struct CacheDirectives {
    pub max_age: Option<Duration>,
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub must_revalidate: bool,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
}

//= references/rfc/rfc9111.txt#section-1.2.2
//# If a cache receives a delta-seconds value
//# greater than the greatest integer it can represent, or if any of its
//# subsequent calculations overflows, the cache MUST consider the value
//# to be 2147483648 (2^31) or the greatest positive integer it can
//# conveniently represent.
fn delta_seconds(value: &str) -> Option<Duration> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)))
}

pub(super) fn parse_cache_control(headers: &HeaderMap) -> CacheDirectives {
    let mut directives = CacheDirectives::default();
    let mut shared_age = None;
    for value in headers.get_all(CACHE_CONTROL) {
        let Ok(line) = value.to_str() else {
            directives.no_store = true;
            continue;
        };
        for part in split_unquoted(line, ',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some((name, value)) = directive(part) else {
                // A malformed quote can hide a subsequent restriction.
                directives.no_store = true;
                continue;
            };
            let seconds = || value.as_deref().and_then(delta_seconds);
            if name.eq_ignore_ascii_case("no-store") {
                //= references/rfc/rfc9111.txt#section-5.2.2.5
                //# The no-store response directive indicates that a cache MUST NOT store
                //# any part of either the immediate request or the response and MUST NOT
                //# use the response to satisfy any other request.
                directives.no_store = true;
            } else if name.eq_ignore_ascii_case("private") {
                //= references/rfc/rfc9111.txt#section-5.2.2.7
                //# The unqualified private response directive indicates that a shared
                //# cache MUST NOT store the response (i.e., the response is intended for
                //# a single user).
                directives.private = true;
            } else if name.eq_ignore_ascii_case("no-cache") {
                //= references/rfc/rfc9111.txt#section-5.2.2.4
                //# The no-cache response directive, in its unqualified form (without an
                //# argument), indicates that the response MUST NOT be used to satisfy
                //# any other request without forwarding it for validation and receiving
                //# a successful response; see Section 4.3.
                directives.no_cache = true;
            } else if name.eq_ignore_ascii_case("must-revalidate")
                || name.eq_ignore_ascii_case("proxy-revalidate")
            {
                directives.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("max-age") {
                directives
                    .max_age
                    .get_or_insert_with(|| seconds().unwrap_or_default());
            } else if name.eq_ignore_ascii_case("s-maxage") {
                shared_age.get_or_insert_with(|| seconds().unwrap_or_default());
                directives.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
                directives.stale_while_revalidate = seconds();
            } else if name.eq_ignore_ascii_case("stale-if-error") {
                directives.stale_if_error = seconds();
            }
            //= references/rfc/rfc9111.txt#section-5.2.3
            //# A cache MUST ignore unrecognized
            //# cache directives.
        }
    }
    //= references/rfc/rfc9111.txt#section-5.2.2.10
    //# The s-maxage response directive indicates that, for a shared cache,
    //# the maximum age specified by this directive overrides the maximum age
    //# specified by either the max-age directive or the Expires header
    //# field.
    directives.max_age = shared_age.or(directives.max_age);
    //= references/rfc/rfc9111.txt#section-4.2.4
    //# A cache MUST NOT generate a stale response if it is prohibited by an
    //# explicit in-protocol directive (e.g., by a no-cache response
    //# directive, a must-revalidate response directive, or an applicable
    //# s-maxage or proxy-revalidate response directive; see Section 5.2.2).
    if directives.must_revalidate || directives.no_cache {
        directives.stale_while_revalidate = None;
        directives.stale_if_error = None;
    }
    directives
}

/// Compute both values at receipt so later lookups use only the monotonic clock.
pub(super) fn cache_timing(
    headers: &HeaderMap,
    max_age: Option<Duration>,
    now: SystemTime,
) -> (Duration, Option<Duration>) {
    let age = headers
        .get(http::header::AGE)
        .and_then(|v| v.to_str().ok()?.split(',').next())
        .and_then(|s| delta_seconds(s.trim()))
        .unwrap_or_default();
    let date = headers
        .get(http::header::DATE)
        .and_then(|v| parse_http_date(v.to_str().ok()?))
        .unwrap_or(now);
    let apparent = now.duration_since(date).unwrap_or_default();
    //= references/rfc/rfc9111.txt#section-5.3
    //# If a response includes a Cache-Control header field with the max-age
    //# directive (Section 5.2.2.1), a recipient MUST ignore the Expires
    //# header field.  Likewise, if a response includes the s-maxage
    //# directive (Section 5.2.2.10), a shared cache recipient MUST ignore
    //# the Expires header field.
    //
    //= references/rfc/rfc9111.txt#section-5.3
    //# A cache recipient MUST interpret invalid date formats, especially the
    //# value "0", as representing a time in the past (i.e., "already
    //# expired").
    let lifetime = max_age.or_else(|| {
        let expires = parse_http_date(headers.get(EXPIRES)?.to_str().ok()?)?;
        Some(expires.duration_since(date).unwrap_or_default())
    });
    (age.max(apparent), lifetime)
}
