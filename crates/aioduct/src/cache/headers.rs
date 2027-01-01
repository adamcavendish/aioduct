#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::time::Duration;

use http::HeaderMap;
use http::header::{
    AGE, CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG,
    EXPIRES, HeaderName, LAST_MODIFIED, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};

use crate::core::time::UnixTime;
use crate::http_date::parse_http_date_unix_at;
use crate::http_field::{directive, split_unquoted};

const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const PROXY_AUTHENTICATION_INFO: HeaderName = HeaderName::from_static("proxy-authentication-info");

#[derive(Default)]
pub(super) struct CacheDirectives {
    pub max_age: Option<Duration>,
    pub no_store: bool,
    pub no_cache: bool,
    pub private: bool,
    pub public: bool,
    pub must_revalidate: bool,
    pub proxy_revalidate: bool,
    pub s_maxage: bool,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
}

impl CacheDirectives {
    pub(super) fn prohibits_stale(&self) -> bool {
        self.must_revalidate || self.proxy_revalidate || self.s_maxage || self.no_cache
    }

    /// RFC 9111 §3.5: directives that permit a shared cache to store and reuse
    /// a response to a request containing an `Authorization` header field.
    pub(super) fn allows_shared_authenticated_storage(&self) -> bool {
        self.public || self.must_revalidate || self.s_maxage
    }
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
            } else if name.eq_ignore_ascii_case("public") {
                directives.public = true;
            } else if name.eq_ignore_ascii_case("must-revalidate") {
                directives.must_revalidate = true;
            } else if name.eq_ignore_ascii_case("proxy-revalidate") {
                directives.proxy_revalidate = true;
            } else if name.eq_ignore_ascii_case("max-age") {
                directives
                    .max_age
                    .get_or_insert_with(|| seconds().unwrap_or_default());
            } else if name.eq_ignore_ascii_case("s-maxage") {
                let parsed = seconds();
                shared_age.get_or_insert_with(|| parsed.unwrap_or_default());
                if parsed.is_some() {
                    directives.s_maxage = true;
                } else {
                    directives.proxy_revalidate = true;
                }
            } else if name.eq_ignore_ascii_case("stale-while-revalidate") {
                directives.stale_while_revalidate = seconds();
            } else if name.eq_ignore_ascii_case("stale-if-error") {
                directives.stale_if_error = seconds();
            }
            //= references/rfc/rfc8246.txt#section-2
            //# The immutable extension takes no arguments.  If any arguments are
            //# present, they have no meaning and MUST be ignored.  Multiple
            //# instances of the immutable extension are equivalent to one instance.
            //# The presence of an immutable Cache-Control extension in a request has
            //# no effect.
            //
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
    if directives.prohibits_stale() {
        directives.stale_while_revalidate = None;
        directives.stale_if_error = None;
    }
    directives
}

pub(crate) fn parse_age_header(headers: &HeaderMap) -> Option<Duration> {
    //= references/rfc/rfc9111.txt#section-5.1
    //# Although it is defined as a singleton header field, a cache
    //# encountering a message with a list-based Age field value SHOULD use
    //# the first member of the field value, discarding subsequent ones.
    let first_line = headers.get(AGE)?.to_str().ok()?;
    let first_member = first_line.split(',').next()?;
    //= references/rfc/rfc9111.txt#section-5.1
    //# If the field value (after discarding additional members, as per
    //# above) is invalid (e.g., it contains something other than a non-
    //# negative integer), a cache SHOULD ignore the field.
    delta_seconds(first_member.trim_matches([' ', '\t']))
}

pub(super) fn response_date_or(headers: &HeaderMap, fallback: UnixTime) -> UnixTime {
    //= references/rfc/rfc9111.txt#section-4.2
    //# A cache recipient MUST NOT allow local time zones to influence the
    //# calculation or comparison of an age or expiration time.
    headers
        .get(DATE)
        .and_then(|v| parse_http_date_unix_at(v.to_str().ok()?, fallback))
        .unwrap_or(fallback)
}

/// Compute both values at receipt so later lookups use only the monotonic clock.
#[cfg(test)]
pub(super) fn cache_timing(
    headers: &HeaderMap,
    max_age: Option<Duration>,
    now: UnixTime,
) -> (Duration, Option<Duration>) {
    cache_timing_with_receipt(headers, headers, max_age, now, Duration::ZERO)
}

/// Compute initial age from the newly received response's `Age`/`Date` and
/// request-to-response delay while resolving `Expires` against the effective
/// stored/merged headers.
pub(super) fn cache_timing_with_receipt(
    effective_headers: &HeaderMap,
    receipt_headers: &HeaderMap,
    max_age: Option<Duration>,
    now: UnixTime,
    response_delay: Duration,
) -> (Duration, Option<Duration>) {
    let age_value = parse_age_header(receipt_headers).unwrap_or_default();
    let date = response_date_or(receipt_headers, now);
    //= references/rfc/rfc9111.txt#section-4.2.3
    //# apparent_age = max(0, response_time - date_value);
    let apparent_age = now.saturating_duration_since(date);
    //= references/rfc/rfc9111.txt#section-4.2.3
    //# A cache MUST
    //# interpret this value relative to the time the request was
    //# initiated, not the time that the response was received.
    let corrected_age_value = age_value.saturating_add(response_delay);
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
    //
    //= references/rfc/rfc9111.txt#section-4.2.1
    //# *  If the Expires response header field (Section 5.3) is present, use
    //#    its value minus the value of the Date response header field (using
    //#    the time the message was received if it is not present, as per
    //#    Section 6.6.1 of [HTTP]), or
    //
    //= references/rfc/rfc9111.txt#section-4.2.2
    //# A cache MUST NOT use heuristics to determine freshness when an
    //# explicit expiration time is present in the stored response.
    let lifetime = max_age.or_else(|| {
        let expires = parse_http_date_unix_at(effective_headers.get(EXPIRES)?.to_str().ok()?, now)?;
        Some(expires.saturating_duration_since(date))
    });
    (apparent_age.max(corrected_age_value), lifetime)
}

fn connection_nominated_headers(headers: &HeaderMap) -> Vec<String> {
    let mut names = Vec::new();
    for value in headers.get_all(CONNECTION) {
        let Ok(line) = value.to_str() else {
            continue;
        };
        for token in line.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            names.push(token.to_ascii_lowercase());
        }
    }
    names
}

fn is_excluded_from_storage(name: &HeaderName, connection_tokens: &[String]) -> bool {
    //= references/rfc/rfc9111.txt#section-3.1
    //# Header fields that are specific to the proxy that a cache uses
    //# when forwarding a request MUST NOT be stored, unless the cache
    //# incorporates the identity of the proxy into the cache key.
    //# Effectively, this is limited to Proxy-Authenticate (Section 11.7.1
    //# of [HTTP]), Proxy-Authentication-Info (Section 11.7.3 of [HTTP]),
    //# and Proxy-Authorization (Section 11.7.2 of [HTTP]).
    *name == CONNECTION
        || *name == KEEP_ALIVE
        || *name == PROXY_CONNECTION
        || *name == TRANSFER_ENCODING
        || *name == UPGRADE
        || *name == TE
        || *name == TRAILER
        || *name == PROXY_AUTHENTICATE
        || *name == PROXY_AUTHENTICATION_INFO
        || *name == PROXY_AUTHORIZATION
        || connection_tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case(name.as_str()))
}

/// Remove RFC 9111 §3.1 hop-by-hop and proxy-specific header fields before storage.
pub(super) fn sanitize_stored_headers(headers: &HeaderMap) -> HeaderMap {
    let connection_tokens = connection_nominated_headers(headers);
    let mut sanitized = HeaderMap::with_capacity(headers.len());
    //= references/rfc/rfc9111.txt#section-3.1
    //# Caches MUST include all received response header fields -- including
    //# unrecognized ones -- when storing a response; this assures that new
    //# HTTP header fields can be successfully deployed.
    for (name, value) in headers {
        if !is_excluded_from_storage(name, &connection_tokens) {
            sanitized.append(name.clone(), value.clone());
        }
    }
    sanitized
}

fn is_excluded_from_revalidation_update(name: &HeaderName, connection_tokens: &[String]) -> bool {
    // RFC 9111 §3.2: exclude §3.1 storage exceptions, Content-Length,
    // Content-Range (automatically processed), and Content-Encoding (stored
    // responses hold decoded bodies). Other Content-* fields MUST update.
    is_excluded_from_storage(name, connection_tokens)
        || *name == CONTENT_LENGTH
        || *name == CONTENT_ENCODING
        || *name == CONTENT_RANGE
}

/// Merge 304 (Not Modified) response headers into stored headers per RFC 9111 §3.2.
pub(super) fn merge_revalidation_headers(stored: &HeaderMap, update: &HeaderMap) -> HeaderMap {
    let mut merged = sanitize_stored_headers(stored);
    // Clear any stale Age from the prior response so a 304 without Age does
    // not inherit an outdated Age header.
    merged.remove(AGE);

    let connection_tokens = connection_nominated_headers(update);
    let mut updated_names = HashSet::new();
    //= references/rfc/rfc9111.txt#section-3.2
    //# When doing so, the cache MUST add each header field in the provided
    //# response to the stored response, replacing field values that are
    //# already present, with the following exceptions:
    for name in update.keys() {
        if is_excluded_from_revalidation_update(name, &connection_tokens)
            || !updated_names.insert(name.clone())
        {
            continue;
        }
        merged.remove(name);
        for value in update.get_all(name) {
            merged.append(name.clone(), value.clone());
        }
    }
    merged
}

/// Parse an RFC 9110 §8.8.3 entity-tag into `(is_weak, opaque_tag)`.
fn parse_etag(raw: &str) -> Option<(bool, &str)> {
    let trimmed = raw.trim_matches([' ', '\t']);
    let (weak, rest) = match trimmed.strip_prefix("W/") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
        Some((weak, &rest[1..rest.len() - 1]))
    } else {
        None
    }
}

pub(super) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes[start..]
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |idx| start + idx + 1);
    &bytes[start..end]
}

/// Check RFC 9111 §4.3.4 validator correspondence before freshening a stored response.
pub(super) fn validators_match_for_freshen(stored: &HeaderMap, update: &HeaderMap) -> bool {
    if update.contains_key(ETAG) {
        let Some((update_weak, update_tag)) = update
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_etag)
        else {
            return false;
        };
        let Some((stored_weak, stored_tag)) = stored
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_etag)
        else {
            return false;
        };
        if !update_weak {
            //= references/rfc/rfc9111.txt#section-4.3.4
            //# If the new response contains one or more "strong validators" (see
            //# Section 8.8.1 of [HTTP]), then each of those strong validators
            //# identifies a selected representation for update.  All the stored
            //# responses in the initial set with one of those same strong
            //# validators are identified for update.  If none of the initial set
            //# contains at least one of the same strong validators, then the
            //# cache MUST NOT use the new response to update any stored
            //# responses.
            return !stored_weak && stored_tag == update_tag;
        }
        if stored_tag != update_tag {
            return false;
        }
        if let Some(update_lm) = update.get(LAST_MODIFIED) {
            return stored.get(LAST_MODIFIED).is_some_and(|stored_lm| {
                trim_ows(stored_lm.as_bytes()) == trim_ows(update_lm.as_bytes())
            });
        }
        return true;
    }

    if let Some(update_lm) = update.get(LAST_MODIFIED) {
        return stored.get(LAST_MODIFIED).is_some_and(|stored_lm| {
            trim_ows(stored_lm.as_bytes()) == trim_ows(update_lm.as_bytes())
        });
    }

    // RFC 9111 §4.3.4 item 3: a validator-less 304 only updates a stored
    // response that also lacks validators.
    !stored.contains_key(ETAG) && !stored.contains_key(LAST_MODIFIED)
}
