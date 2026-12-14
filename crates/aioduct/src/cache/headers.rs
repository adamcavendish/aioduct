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
                directives.no_store = true;
            } else if name.eq_ignore_ascii_case("private") {
                directives.private = true;
            } else if name.eq_ignore_ascii_case("no-cache") {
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
        }
    }
    directives.max_age = shared_age.or(directives.max_age);
    // RFC 9111 §4.2.4 forbids stale reuse even with a permissive extension.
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
    let lifetime = max_age.or_else(|| {
        let expires = parse_http_date(headers.get(EXPIRES)?.to_str().ok()?)?;
        Some(expires.duration_since(date).unwrap_or_default())
    });
    (age.max(apparent), lifetime)
}
