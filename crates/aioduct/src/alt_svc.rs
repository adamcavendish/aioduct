#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::VecDeque;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use event_listener::Event;
use http::Version;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use lru::LruCache;

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use crate::clock::{LazyMonoClock, MonoClock};
use crate::core::time::MonoTime;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use crate::core::time::UnixTime;
use crate::http_field::{
    directive, is_tchar, is_token, parse_quoted_string_strict, split_unquoted,
};
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use crate::pool::{PoolKey, PoolOrigin};
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use crate::runtime::RuntimeCompletion;
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
use crate::timeout::race_deadline;

const MAX_ALTERNATIVES: usize = 5000;

/// Transport dispatch time of the request that produced an advertisement.
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
#[derive(Clone, Copy)]
pub(crate) struct RequestTime {
    started: MonoTime,
    clock: MonoClock,
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
impl RequestTime {
    pub(crate) async fn measure<B, E>(
        enabled: bool,
        clock: MonoClock,
        send: impl Future<Output = Result<crate::Response<B>, E>>,
    ) -> Result<crate::Response<B>, E> {
        let started = enabled.then(|| clock.now());
        let mut response = send.await?;
        Self::record(started, clock, &mut response);
        Ok(response)
    }

    pub(crate) fn record<B>(
        started: Option<MonoTime>,
        clock: MonoClock,
        response: &mut crate::Response<B>,
    ) {
        if let Some(started) = started
            && response.headers().contains_key(http::header::ALT_SVC)
        {
            response.extensions_mut().insert(Self { started, clock });
        }
    }

    #[cfg(test)]
    pub(crate) fn delay<B>(response: &crate::Response<B>) -> Duration {
        response
            .extensions()
            .get::<Self>()
            .map_or(Duration::ZERO, |time| {
                time.clock.now().saturating_duration_since(time.started)
            })
    }

    pub(crate) fn take_delay<B>(response: &mut crate::Response<B>) -> Duration {
        response
            .extensions_mut()
            .remove::<Self>()
            .map_or(Duration::ZERO, |time| {
                time.clock.now().saturating_duration_since(time.started)
            })
    }
}

// RFC 9111 §4.2.3: account for both the origin's Date and the cache's Age.
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn response_age(headers: &http::HeaderMap, delay: Duration, now: UnixTime) -> Duration {
    let apparent = headers
        .get(http::header::DATE)
        .and_then(|v| crate::http_date::parse_http_date_unix_at(v.to_str().ok()?, now))
        .map(|date| now.saturating_duration_since(date))
        .unwrap_or_default();
    let age = headers
        .get(http::header::AGE)
        .and_then(|v| v.to_str().ok()?.split(',').next())
        .and_then(|s| delta_seconds(s.trim()))
        .unwrap_or_default();
    apparent.max(age.saturating_add(delay))
}

fn delta_seconds(value: &str) -> Option<Duration> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // A decimal larger than the native representation is effectively unbounded.
    Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)))
}

#[derive(Debug, Clone)]
pub(crate) struct AltSvcEntry {
    pub protocol: Version,
    pub host: Option<String>,
    pub port: u16,
    pub max_age: Duration,
    pub recorded_at: MonoTime,
}

/// Format an RFC 7838 §5 `Alt-Used` header value (`uri-host ":" port`) for the
/// active alternative service authority.
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn format_alt_used_value(host: &str, port: u16) -> Option<http::HeaderValue> {
    //= references/rfc/rfc7838.txt#section-5
    //#   Alt-Used     = uri-host [ ":" port ]
    //
    //= references/rfc/rfc7838.txt#section-5
    //# When using an alternative service, clients SHOULD include an Alt-Used
    //# header field in all requests.
    let value = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    http::HeaderValue::from_str(&value).ok()
}

impl AltSvcEntry {
    fn is_expired(&self, now: MonoTime) -> bool {
        now.saturating_duration_since(self.recorded_at) >= self.max_age
    }

    pub fn supports_h3(&self) -> bool {
        self.protocol == Version::HTTP_3
    }
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) struct AltSvcCache {
    inner: OnceLock<Mutex<Advertisements>>,
    clock: LazyMonoClock,
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
impl AltSvcCache {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::new_with_clock(MonoClock::system())
    }

    pub(crate) fn new_with_clock(clock: impl Into<LazyMonoClock>) -> Self {
        Self {
            inner: OnceLock::new(),
            clock: clock.into(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: impl Into<LazyMonoClock>) -> Self {
        self.clock = clock.into();
        self
    }

    pub(crate) fn now(&self) -> MonoTime {
        self.clock.now()
    }

    pub fn insert(&self, origin: PoolOrigin, entries: VecDeque<AltSvcEntry>) {
        let mut changed = Vec::new();
        if let Ok(mut cache) = self.inner.get_or_init(Mutex::default).lock() {
            cache.replace(origin, entries, &mut changed);
        }
        // Wake pending dials only after releasing the cache lock.
        for event in changed {
            event.notify(usize::MAX);
        }
    }

    pub fn lookup_h3(&self, origin: &PoolOrigin) -> Option<(Option<String>, u16)> {
        let mut cache = self.inner.get()?.lock().ok()?;
        let now = self.clock.now();
        cache.lookup_h3(origin, now, |e| Some((e.host.clone(), e.port)))
    }

    /// Snapshot live HTTP/3 alternatives under the cache lock, then evaluate
    /// `accept` outside the lock so caller-provided policy callbacks (such as
    /// `ProxySettings::custom`) never execute while holding the cache mutex.
    pub(crate) fn lookup_h3_if(
        &self,
        origin: &PoolOrigin,
        mut accept: impl FnMut(Option<&str>, u16) -> bool,
    ) -> Option<(Option<String>, u16)> {
        let candidates: Vec<(Option<String>, u16)> = {
            let mut cache = self.inner.get()?.lock().ok()?;
            let now = self.clock.now();
            cache.live_h3_candidates(origin, now)
        };
        candidates
            .into_iter()
            .find(|(host, port)| accept(host.as_deref(), *port))
    }

    // The selected route belongs to this request. A reused connection
    // might have been opened directly or for another origin.
    //= references/rfc/rfc7838.txt#section-6
    //# Clients receiving 421 (Misdirected Request) from an alternative
    //# service MUST remove the corresponding entry from its alternative
    //# service cache (see Section 2.2) for that origin.
    pub(crate) fn observe_h3_response(
        &self,
        key: &PoolKey,
        advertised: bool,
        status: http::StatusCode,
    ) {
        if status != http::StatusCode::MISDIRECTED_REQUEST
            || !advertised
            || key.h3_endpoint.is_none()
        {
            return;
        }
        let changed = self
            .inner
            .get()
            .and_then(|cache| cache.lock().ok()?.reject_h3(key));
        if let Some(changed) = changed {
            changed.notify(usize::MAX);
        }
    }

    /// Skip foreign services even when they precede a usable advertisement.
    pub(crate) fn origin_h3_port(&self, origin: &PoolOrigin) -> Option<u16> {
        let mut cache = self.inner.get()?.lock().ok()?;
        let now = self.clock.now();
        cache.lookup_h3(origin, now, |e| {
            origin
                .matches_named_service(e.host.as_deref(), e.port)
                .then_some(e.port)
        })
    }

    fn current_origin_h3<T>(
        &self,
        origin: &PoolOrigin,
        found: impl FnOnce(&AltSvcEntry, &Event) -> T,
    ) -> Option<T> {
        let cache = self.inner.get()?.lock().ok()?;
        let services = cache.origins.peek(origin)?;
        let now = self.clock.now();
        let entry = services.entries.iter().find(|e| {
            e.supports_h3()
                && !e.is_expired(now)
                && origin.matches_named_service(e.host.as_deref(), e.port)
        })?;
        Some(found(entry, &services.changed))
    }

    pub(crate) fn still_advertises_origin_h3(&self, origin: &PoolOrigin) -> bool {
        self.current_origin_h3(origin, |_, _| ()).is_some()
    }

    /// Listen under the same lock as lookup. A refresh can extend the
    /// lifetime or leave a second matching service after the first expires.
    pub(crate) async fn origin_h3_withdrawn<R: RuntimeCompletion>(&self, origin: &PoolOrigin) {
        self.clock.assert_runtime::<R>();
        while let Some((changed, until)) = self.current_origin_h3(origin, |entry, event| {
            (event.listen(), entry.recorded_at.checked_add(entry.max_age))
        }) {
            if let Some(until) = until {
                let timer = self.clock.sleep_until::<R>(until);
                let _ = race_deadline(changed, timer).await;
            } else {
                changed.await;
            }
        }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// A direct dial survives an absent advertisement or one naming its current
    /// endpoint. An advertised dial also needs a fresh matching service.
    pub(crate) fn still_selects(&self, key: &PoolKey, advertised: bool) -> bool {
        let Some(cache) = self.inner.get().and_then(|cache| cache.lock().ok()) else {
            return !advertised;
        };
        let now = self.clock.now();
        cache
            .origins
            .peek(&key.origin)
            .and_then(|services| {
                services
                    .entries
                    .iter()
                    .find(|e| e.supports_h3() && !e.is_expired(now))
            })
            .map_or(!advertised, |e| {
                key.matches_h3_service(e.host.as_deref(), e.port)
            })
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Snapshot live HTTP/3 alternatives under the cache lock, then evaluate
    /// `accept` outside the lock so caller-provided policy callbacks never run
    /// while holding the cache mutex.
    pub(crate) fn still_selects_if(
        &self,
        key: &PoolKey,
        advertised: bool,
        mut accept: impl FnMut(Option<&str>, u16) -> bool,
    ) -> bool {
        let candidates: Vec<(Option<String>, u16)> = {
            let Some(cache) = self.inner.get().and_then(|cache| cache.lock().ok()) else {
                return !advertised;
            };
            let now = self.clock.now();
            cache
                .origins
                .peek(&key.origin)
                .map(|services| {
                    services
                        .entries
                        .iter()
                        .filter(|e| e.supports_h3() && !e.is_expired(now))
                        .map(|e| (e.host.clone(), e.port))
                        .collect()
                })
                .unwrap_or_default()
        };
        candidates
            .into_iter()
            .find(|(host, port)| accept(host.as_deref(), *port))
            .map_or(!advertised, |(host, port)| {
                key.matches_h3_service(host.as_deref(), port)
            })
    }
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
struct Services {
    entries: VecDeque<AltSvcEntry>,
    changed: Event,
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
struct Advertisements {
    // A response publishes its origin's whole list together. put records the
    // write order, and peek_mut preserves that order during reads and expiry.
    origins: LruCache<PoolOrigin, Services>,
    count: usize,
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
impl Default for Advertisements {
    fn default() -> Self {
        Self {
            // The limit is on individual alternatives across all lists.
            origins: LruCache::unbounded(),
            count: 0,
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
impl Advertisements {
    //= references/rfc/rfc7838.txt#section-3.1
    //# When an Alt-Svc response header field is received from an origin, its
    //# value invalidates and replaces all cached alternative services for
    //# that origin.
    fn replace(
        &mut self,
        origin: PoolOrigin,
        entries: VecDeque<AltSvcEntry>,
        changed: &mut Vec<Event>,
    ) {
        let added = entries.len();
        let previous = if entries.is_empty() {
            self.origins.pop(&origin)
        } else {
            self.origins.put(
                origin,
                Services {
                    entries,
                    changed: Event::new(),
                },
            )
        };
        self.count += added;
        if let Some(old) = previous {
            self.count -= old.entries.len();
            if old.changed.total_listeners() > 0 {
                changed.push(old.changed);
            }
        }

        while self.count > MAX_ALTERNATIVES
            && let Some((_, oldest)) = self.origins.iter_mut().next_back()
        {
            if oldest.changed.total_listeners() > 0 {
                changed.push(std::mem::take(&mut oldest.changed));
            }
            let oldest = &mut oldest.entries;
            let remove = (self.count - MAX_ALTERNATIVES).min(oldest.len());
            if remove == oldest.len() {
                self.origins.pop_lru();
            } else {
                // RFC 7838 §3: earlier elements reflect higher server preference;
                // drop lower-preference entries from the tail first.
                oldest.truncate(oldest.len() - remove);
                shrink_sparse(oldest);
            }
            self.count -= remove;
        }
    }

    fn reject_h3(&mut self, key: &PoolKey) -> Option<Event> {
        let services = self.origins.peek_mut(&key.origin)?;
        let before = services.entries.len();
        services.entries.retain(|entry| {
            !entry.supports_h3() || !key.matches_h3_service(entry.host.as_deref(), entry.port)
        });
        let removed = before - services.entries.len();
        if removed == 0 {
            return None;
        }
        self.count -= removed;
        let changed = std::mem::take(&mut services.changed);
        if services.entries.is_empty() {
            self.origins.pop(&key.origin);
        } else {
            shrink_sparse(&mut services.entries);
        }
        Some(changed)
    }

    fn with_live_entries<T>(
        &mut self,
        origin: &PoolOrigin,
        now: MonoTime,
        f: impl FnOnce(&VecDeque<AltSvcEntry>) -> T,
    ) -> Option<T> {
        let entries = &mut self.origins.peek_mut(origin)?.entries;
        let before = entries.len();
        entries.retain(|e| !e.is_expired(now));
        if entries.len() < before {
            self.count -= before - entries.len();
            if entries.is_empty() {
                self.origins.pop(origin);
                return None;
            }
            shrink_sparse(entries);
        }
        Some(f(entries))
    }

    fn lookup_h3<T>(
        &mut self,
        origin: &PoolOrigin,
        now: MonoTime,
        select: impl FnMut(&AltSvcEntry) -> Option<T>,
    ) -> Option<T> {
        self.with_live_entries(origin, now, |entries| {
            entries.iter().filter(|e| e.supports_h3()).find_map(select)
        })?
    }

    fn live_h3_candidates(
        &mut self,
        origin: &PoolOrigin,
        now: MonoTime,
    ) -> Vec<(Option<String>, u16)> {
        self.with_live_entries(origin, now, |entries| {
            entries
                .iter()
                .filter(|e| e.supports_h3())
                .map(|e| (e.host.clone(), e.port))
                .collect()
        })
        .unwrap_or_default()
    }
}

// Expiry or partial FIFO eviction can leave just one live item in a large list.
#[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
fn shrink_sparse(entries: &mut VecDeque<AltSvcEntry>) {
    if entries.len() < entries.capacity() / 4 {
        entries.shrink_to_fit();
    }
}

/// A recognized list replaces the origin's advertisement even when every
/// lifetime is zero. A field with no recognized alternatives has no effect.
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn parse_alt_svc(header_value: &str, age: Duration) -> Option<VecDeque<AltSvcEntry>> {
    parse_alt_svc_headers([header_value], age)
}

/// Combine one or more `Alt-Svc` header field lines from the same response
/// according to RFC 7838 §3 and RFC 9110 §5.3.
///
/// Any `clear` element invalidates all alternatives for the origin, including
/// alternatives advertised elsewhere in the same response.
#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn parse_alt_svc_headers<'a>(
    header_values: impl IntoIterator<Item = &'a str>,
    age: Duration,
) -> Option<VecDeque<AltSvcEntry>> {
    parse_alt_svc_headers_at(header_values, age, MonoTime::ZERO)
}

/// Combine one or more `Alt-Svc` header field lines using an explicit monotonic
/// timestamp from the active runtime clock.
#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
pub(crate) fn parse_alt_svc_headers_at<'a>(
    header_values: impl IntoIterator<Item = &'a str>,
    age: Duration,
    recorded_at: MonoTime,
) -> Option<VecDeque<AltSvcEntry>> {
    let mut entries = VecDeque::new();
    let mut recognized = false;
    for header_value in header_values {
        for raw_item in split_unquoted(header_value, ',') {
            let trimmed = raw_item.trim();
            //= references/rfc/rfc7838.txt#section-3
            //# A field value containing the special value "clear" indicates that the
            //# origin requests all alternatives for that origin to be invalidated
            //# (including those specified in the same response, in case of an
            //# invalid reply containing both "clear" and alternative services).
            if trimmed == "clear" {
                return Some(VecDeque::new());
            }
            match parse_single_entry(trimmed, recorded_at) {
                ParsedAltValue::Supported(mut entry) => {
                    recognized = true;
                    //= references/rfc/rfc7838.txt#section-3.1
                    //# When an alternative service is advertised using Alt-Svc, it is
                    //# considered fresh for 24 hours from generation of the message.  This
                    //# can be modified with the "ma" (max-age) parameter.
                    entry.max_age = entry.max_age.saturating_sub(age);
                    if !entry.max_age.is_zero() && entries.len() < MAX_ALTERNATIVES {
                        //= references/rfc/rfc7838.txt#section-3
                        //# When multiple values are present, the order of the values reflects
                        //# the server's preference (with the first value being the most
                        //# preferred alternative).
                        entries.push_back(entry);
                    }
                }
                ParsedAltValue::UnsupportedValid => {
                    // RFC 7838 §3.1: a syntactically valid Alt-Svc field value
                    // replaces previously cached alternatives even when none of
                    // the advertised ALPN tokens are supported by this client.
                    recognized = true;
                }
                ParsedAltValue::Invalid => {}
            }
        }
    }
    recognized.then_some(entries)
}

#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
enum ParsedAltValue {
    Supported(AltSvcEntry),
    UnsupportedValid,
    Invalid,
}

#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
fn decode_hex_upper(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode an RFC 7838 §3 `protocol-id`, enforcing canonical percent-encoding:
/// - `protocol-id` must be a non-empty HTTP token.
/// - Valid token characters other than `%` MUST NOT be percent-encoded.
/// - Percent-encoded sequences MUST use uppercase hex digits.
#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
fn decode_canonical_alpn_id(proto_raw: &str) -> Option<Cow<'_, [u8]>> {
    if !is_token(proto_raw) {
        return None;
    }
    //= references/rfc/rfc7838.txt#section-3
    //# 1.  Octets in the ALPN protocol name MUST NOT be percent-encoded if
    //#     they are valid token characters except "%", and
    //#
    //# 2.  When using percent-encoding, uppercase hex digits MUST be used.
    let bytes = proto_raw.as_bytes();
    if !bytes.contains(&b'%') {
        return Some(Cow::Borrowed(bytes));
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = decode_hex_upper(*bytes.get(idx + 1)?)?;
            let lo = decode_hex_upper(*bytes.get(idx + 2)?)?;
            let octet = (hi << 4) | lo;
            if octet != b'%' && is_tchar(octet) {
                return None;
            }
            decoded.push(octet);
            idx += 3;
        } else {
            decoded.push(bytes[idx]);
            idx += 1;
        }
    }
    Some(Cow::Owned(decoded))
}

#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
fn has_unterminated_quoted_string(s: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
        } else if ch == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes && ch == '\\' {
            escaped = true;
        }
    }
    in_quotes
}

#[cfg(any(
    test,
    feature = "__fuzz",
    all(feature = "http3", feature = "rustls", not(target_arch = "wasm32"))
))]
fn parse_single_entry(s: &str, recorded_at: MonoTime) -> ParsedAltValue {
    if has_unterminated_quoted_string(s) {
        return ParsedAltValue::Invalid;
    }
    let mut parts = split_unquoted(s, ';');
    let Some(proto_authority) = parts.next().map(str::trim) else {
        return ParsedAltValue::Invalid;
    };
    let Some((proto_raw, authority_raw)) = proto_authority.split_once('=') else {
        return ParsedAltValue::Invalid;
    };
    let Some(alpn) = decode_canonical_alpn_id(proto_raw) else {
        return ParsedAltValue::Invalid;
    };
    //= references/rfc/rfc7838.txt#section-3
    //# Note that all field elements that allow "quoted-string" syntax MUST
    //# be processed as per Section 3.2.6 of [RFC7230].
    let Some((authority_str, remainder)) = parse_quoted_string_strict(authority_raw) else {
        return ParsedAltValue::Invalid;
    };
    if !remainder.is_empty() {
        return ParsedAltValue::Invalid;
    }

    let Some((host, port)) = parse_authority(&authority_str) else {
        return ParsedAltValue::Invalid;
    };

    let protocol = match alpn.as_ref() {
        b"h3" => Version::HTTP_3,
        b"h2" => Version::HTTP_2,
        b"http/1.1" => Version::HTTP_11,
        _ => {
            // RFC 7838 §3: validate `*( OWS ";" OWS parameter )` before
            // allowing an unsupported ALPN element to invalidate cached
            // alternatives (§3.1). Every `;` must introduce a syntactically
            // valid `token "=" ( token / quoted-string )` parameter.
            for param in parts {
                let trimmed = param.trim();
                if trimmed.is_empty()
                    || !directive(trimmed).is_some_and(|(_, value)| value.is_some())
                {
                    return ParsedAltValue::Invalid;
                }
            }
            return ParsedAltValue::UnsupportedValid;
        }
    };

    //= references/rfc/rfc7838.txt#section-3.1
    //# When an alternative service is advertised using Alt-Svc, it is
    //# considered fresh for 24 hours from generation of the message.  This
    //# can be modified with the "ma" (max-age) parameter.
    let mut max_age = Duration::from_secs(86400);
    for param in parts {
        //= references/rfc/rfc7838.txt#section-3
        //# Unknown parameters MUST be ignored.  That
        //# is, the values (alt-value) they appear in MUST be processed as if the
        //# unknown parameter was not present.
        let Some((name, Some(value))) = directive(param.trim()) else {
            continue;
        };
        if name.eq_ignore_ascii_case("ma") {
            if let Some(lifetime) = delta_seconds(&value) {
                max_age = lifetime;
            }
        } else if name.eq_ignore_ascii_case("persist") {
            //= references/rfc/rfc7838.txt#section-3.1
            //# This specification only defines a single value for "persist".
            //# Clients MUST ignore "persist" parameters with values other than "1".
            // aioduct does not perform OS network-change cache eviction, so
            // `persist=1` is a no-op and all other `persist` values are ignored.
        }
    }

    ParsedAltValue::Supported(AltSvcEntry {
        protocol,
        host: (!host.is_empty()).then_some(host),
        port,
        max_age,
        recorded_at,
    })
}

fn parse_authority(s: &str) -> Option<(String, u16)> {
    // RFC 7838 §3: alt-authority contains `[ uri-host ] ":" port`.
    let (host, port_str) = s.rsplit_once(':')?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    if !host.is_empty() {
        if let Some(inner) = host.strip_prefix('[') {
            let inner = inner.strip_suffix(']')?;
            inner.parse::<std::net::Ipv6Addr>().ok()?;
        } else {
            if host.contains([':', '[', ']', '@']) {
                return None;
            }
            host.parse::<http::uri::Authority>()
                .ok()
                .filter(|authority| authority.port().is_none() && authority.as_str() == host)?;
        }
    }
    Some((host.to_owned(), port))
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::time::Duration;

    use http::Version;

    pub const MAX_ALTERNATIVES: usize = super::MAX_ALTERNATIVES;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ParsedAltSvcEntry {
        pub protocol: Version,
        pub host: Option<String>,
        pub port: u16,
        pub max_age: Duration,
        pub supports_h3: bool,
    }

    pub fn parse_alt_svc(header_value: &str, age: Duration) -> Option<Vec<ParsedAltSvcEntry>> {
        super::parse_alt_svc(header_value, age).map(convert_entries)
    }

    pub fn parse_alt_svc_headers<'a>(
        header_values: impl IntoIterator<Item = &'a str>,
        age: Duration,
    ) -> Option<Vec<ParsedAltSvcEntry>> {
        super::parse_alt_svc_headers(header_values, age).map(convert_entries)
    }

    pub fn parse_authority(input: &str) -> Option<(String, u16)> {
        super::parse_authority(input)
    }

    fn convert_entries(
        entries: std::collections::VecDeque<super::AltSvcEntry>,
    ) -> Vec<ParsedAltSvcEntry> {
        entries
            .into_iter()
            .map(|entry| {
                let _ = entry.is_expired(entry.recorded_at);
                ParsedAltSvcEntry {
                    protocol: entry.protocol,
                    host: entry.host.clone(),
                    port: entry.port,
                    max_age: entry.max_age,
                    supports_h3: entry.supports_h3(),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    use std::sync::Arc;

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    use http::uri::Scheme;

    use super::*;

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    mod capacity;

    fn parse_fresh(field: &str) -> Option<VecDeque<AltSvcEntry>> {
        parse_alt_svc(field, Duration::ZERO)
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    fn https_origin(authority: &str) -> PoolOrigin {
        PoolOrigin::new(Scheme::HTTPS, &authority.parse().unwrap())
    }

    #[test]
    fn test_parse_h3_basic() {
        let entries = parse_fresh("h3=\":443\"; ma=86400").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].protocol, Version::HTTP_3);
        assert!(entries[0].host.is_none());
        assert_eq!(entries[0].port, 443);
        assert_eq!(entries[0].max_age, Duration::from_secs(86400));
        assert!(entries[0].supports_h3());
    }

    #[test]
    fn test_parse_h3_with_host() {
        let entries = parse_fresh("h3=\"alt.example.com:8443\"").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].protocol, Version::HTTP_3);
        assert_eq!(entries[0].host.as_deref(), Some("alt.example.com"));
        assert_eq!(entries[0].port, 8443);
        assert_eq!(entries[0].max_age, Duration::from_secs(86400));
    }

    #[test]
    fn test_parse_multiple_entries() {
        let entries = parse_fresh(r#"h3=":443", h3-29=":443", http%2F1.1=":8443""#).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].protocol, Version::HTTP_3);
        assert_eq!(entries[1].protocol, Version::HTTP_11);
    }

    #[test]
    fn test_parse_clear() {
        let entries = parse_fresh("clear").unwrap();
        assert!(entries.is_empty());
    }

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# A field value containing the special value "clear" indicates that the
    //# origin requests all alternatives for that origin to be invalidated
    //# (including those specified in the same response, in case of an
    //# invalid reply containing both "clear" and alternative services).
    #[test]
    fn test_parse_clear_is_case_sensitive() {
        // RFC 7838 §3 ABNF: `clear = %s"clear"; "clear", case-sensitive`.
        for non_clear in ["Clear", "CLEAR", "cLeAr"] {
            assert!(
                parse_fresh(non_clear).is_none(),
                "expected `{non_clear}` not to be recognized as clear"
            );

            let same_line = format!(r#"h3=":443", {non_clear}, h2=":8443""#);
            let entries = parse_fresh(&same_line).expect("valid alternatives should survive");
            assert_eq!(entries.len(), 2, "{same_line}");
            assert_eq!(entries[0].protocol, Version::HTTP_3);
            assert_eq!(entries[0].port, 443);
            assert_eq!(entries[1].protocol, Version::HTTP_2);
            assert_eq!(entries[1].port, 8443);

            let separate_lines = parse_alt_svc_headers([r#"h3=":443""#, non_clear], Duration::ZERO)
                .expect("valid alternative on separate line should survive");
            assert_eq!(separate_lines.len(), 1, "{non_clear}");
            assert_eq!(separate_lines[0].protocol, Version::HTTP_3);
            assert_eq!(separate_lines[0].port, 443);
        }

        // Unrecognized non-lowercase "Clear"/"CLEAR" headers must leave cached entries intact.
        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        {
            let cache = AltSvcCache::new();
            let origin = https_origin("example.com");
            let entries =
                parse_alt_svc_headers_at([r#"h3=":443""#], Duration::ZERO, cache.now()).unwrap();
            cache.insert(origin.clone(), entries);
            if let Some(entries) = parse_alt_svc_headers_at(["CLEAR"], Duration::ZERO, cache.now())
            {
                cache.insert(origin.clone(), entries);
            }
            assert_eq!(cache.lookup_h3(&origin), Some((None, 443)));
        }
    }

    //= references/rfc/rfc7838.txt#section-3.1
    //= type=test
    //# When an alternative service is advertised using Alt-Svc, it is
    //# considered fresh for 24 hours from generation of the message.  This
    //# can be modified with the "ma" (max-age) parameter.
    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn response_age_reduces_each_advertised_lifetime() {
        let now = UnixTime::from_secs(1_700_000_000);
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::AGE, "29".parse().unwrap());
        let age = response_age(&headers, Duration::from_secs(1), now);
        let field = r#"h3=":443"; ma=30, h3=":8443"; ma=60"#;
        let entries = parse_alt_svc(field, age).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].port, entries[0].max_age),
            (8443, Duration::from_secs(30))
        );

        headers.insert(
            http::header::DATE,
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        assert!(
            parse_alt_svc(field, response_age(&headers, Duration::ZERO, now))
                .unwrap()
                .is_empty()
        );
        headers.remove(http::header::DATE);
        headers.insert(http::header::AGE, "18446744073709551616".parse().unwrap());
        assert!(
            parse_alt_svc(field, response_age(&headers, Duration::from_secs(1), now))
                .unwrap()
                .is_empty()
        );
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn response_age_tracks_explicit_wall_time_including_backward_jump_and_rfc850() {
        // 1994-11-06T08:50:00Z (23s after 08:49:37 GMT)
        let now = UnixTime::from_secs(784_111_800);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::DATE,
            "Sunday, 06-Nov-94 08:49:37 GMT".parse().unwrap(),
        );
        headers.insert(http::header::AGE, "5".parse().unwrap());
        // Apparent age (23s) exceeds Age + delay (5s + 2s = 7s).
        assert_eq!(
            response_age(&headers, Duration::from_secs(2), now),
            Duration::from_secs(23)
        );

        // Simulated backward wall-clock jump before Date clamps apparent_age to 0,
        // falling back to Age + delay.
        let before_date = UnixTime::from_secs(784_111_700);
        assert_eq!(
            response_age(&headers, Duration::from_secs(2), before_date),
            Duration::from_secs(7)
        );
    }

    //= references/rfc/rfc7838.txt#section-3.1
    //= type=test
    //# When an alternative service is advertised using Alt-Svc, it is
    //# considered fresh for 24 hours from generation of the message.  This
    //# can be modified with the "ma" (max-age) parameter.
    #[test]
    fn test_parse_default_max_age() {
        let entries = parse_fresh("h3=\":443\"").unwrap();
        assert_eq!(entries[0].max_age, Duration::from_secs(86400));
    }

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# Unknown parameters MUST be ignored.  That
    //# is, the values (alt-value) they appear in MUST be processed as if the
    //# unknown parameter was not present.

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# Note that all field elements that allow "quoted-string" syntax MUST
    //# be processed as per Section 3.2.6 of [RFC7230].
    #[test]
    fn max_age_uses_the_parameter_name_and_quoted_value() {
        for (params, seconds) in [
            (r#"ma="17""#, 17),
            ("Ma=23", 23),
            (r#"MA = "31""#, 31),
            (r#"note="a\";ma=0;b,c"; ma=41"#, 41),
            (r#"ma=43; note="a;ma=0;b,c""#, 43),
            (r#"ma="17"x"#, 86400),
            (r#"ma="\ 0""#, 86400),
            (r#"ma="0\ ""#, 86400),
            (r#"ma=" 0""#, 86400),
        ] {
            let header = format!(r#"h3=":443"; {params}, h3=":8443"; ma=53"#);
            let entries = parse_fresh(&header).unwrap();
            assert_eq!(entries.len(), 2, "{params}");
            assert_eq!(entries[0].max_age, Duration::from_secs(seconds), "{params}");
            assert_eq!(entries[1].max_age, Duration::from_secs(53), "{params}");
        }
    }

    //= references/rfc/rfc7838.txt#section-3.1
    //= type=test
    //# When an Alt-Svc response header field is received from an origin, its
    //# value invalidates and replaces all cached alternative services for
    //# that origin.
    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn zero_lifetime_replaces_the_list_and_keeps_only_fresh_alternatives() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com");
        let mixed = parse_alt_svc_headers_at(
            [r#"h3=":443"; ma=0, h3=":8443"; ma=60"#],
            Duration::ZERO,
            cache.now(),
        )
        .unwrap();
        cache.insert(origin.clone(), mixed);
        assert_eq!(cache.lookup_h3(&origin), Some((None, 8443)));

        let expired =
            parse_alt_svc_headers_at([r#"h3=":8443"; ma=0"#], Duration::ZERO, cache.now()).unwrap();
        cache.insert(origin.clone(), expired);
        // No further request to this origin is needed to discard the mapping.
        assert!(
            !cache
                .inner
                .get()
                .unwrap()
                .lock()
                .unwrap()
                .origins
                .contains(&origin)
        );
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_insert_and_lookup() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: cache.now(),
        }];
        cache.insert(origin.clone(), entries.into());

        let result = cache.lookup_h3(&origin);
        assert!(result.is_some());
        let (host, port) = result.unwrap();
        assert!(host.is_none());
        assert_eq!(port, 443);
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_clear_removes_entries() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: cache.now(),
        }];
        cache.insert(origin.clone(), entries.into());
        cache.insert(origin.clone(), VecDeque::new());

        assert!(cache.lookup_h3(&origin).is_none());
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_expired_entries() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: cache.now().minus(Duration::from_secs(1)),
        }];
        cache.insert(origin.clone(), entries.into());

        assert!(cache.lookup_h3(&origin).is_none());
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_no_h3_entry() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_2,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: cache.now(),
        }];
        cache.insert(origin.clone(), entries.into());

        assert!(cache.lookup_h3(&origin).is_none());
    }

    #[test]
    fn test_parse_port_only_authority() {
        let entries = parse_fresh("h3=\":8443\"").unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].host.is_none());
        assert_eq!(entries[0].port, 8443);
    }

    #[test]
    fn test_is_expired_fresh() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: MonoTime::ZERO,
        };
        assert!(!entry.is_expired(MonoTime::ZERO));
    }

    #[test]
    fn test_is_expired_stale() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: MonoTime::ZERO.minus(Duration::from_secs(1)),
        };
        assert!(entry.is_expired(MonoTime::ZERO));
    }

    #[test]
    fn test_supports_h3_false_for_other_protocol() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_2,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: MonoTime::ZERO,
        };
        assert!(!entry.supports_h3());
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_engine_clone_shares_state() {
        use crate::runtime::fake::{FakeRuntime, NoopSendConnector};

        FakeRuntime::enter(|_| {
            let client = crate::HttpEngine::<FakeRuntime, NoopSendConnector>::builder()
                .http3(crate::Http3Mode::Strict)
                .build()
                .unwrap();
            let cloned = client.clone();
            let origin = https_origin("shared.com:443");
            let entries = vec![AltSvcEntry {
                protocol: Version::HTTP_3,
                host: None,
                port: 443,
                max_age: Duration::from_secs(3600),
                recorded_at: client.inner.core.alt_svc_cache.now(),
            }];
            client
                .inner
                .core
                .alt_svc_cache
                .insert(origin.clone(), entries.into());
            assert!(cloned.inner.core.alt_svc_cache.lookup_h3(&origin).is_some());
        });
    }

    #[test]
    fn test_parse_malformed_ma_value() {
        let entries = parse_fresh("h3=\":443\"; ma=notanumber").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].max_age, Duration::from_secs(86400));
    }

    #[test]
    fn test_parse_no_equals_in_entry() {
        assert!(parse_fresh("garbage").is_none());
    }

    #[test]
    fn test_parse_invalid_port() {
        assert!(parse_fresh("h3=\":notaport\"").is_none());
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_mixed_h3_and_non_h3() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let now = cache.now();
        let entries = vec![
            AltSvcEntry {
                protocol: Version::HTTP_2,
                host: None,
                port: 443,
                max_age: Duration::from_secs(3600),
                recorded_at: now,
            },
            AltSvcEntry {
                protocol: Version::HTTP_3,
                host: Some("alt.com".to_owned()),
                port: 8443,
                max_age: Duration::from_secs(3600),
                recorded_at: now,
            },
        ];
        cache.insert(origin.clone(), entries.into());
        let result = cache.lookup_h3(&origin).unwrap();
        assert_eq!(result.0.as_deref(), Some("alt.com"));
        assert_eq!(result.1, 8443);
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn test_cache_lookup_evicts_all_expired() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: cache.now().minus(Duration::from_secs(1)),
        }];
        cache.insert(origin.clone(), entries.into());
        assert!(cache.lookup_h3(&origin).is_none());
        // After eviction, the origin should be removed entirely
        let state = cache.inner.get().unwrap().lock().unwrap();
        assert!(!state.origins.contains(&origin));
    }

    #[test]
    fn test_parse_authority_requires_colon_and_valid_host_and_port() {
        assert_eq!(parse_authority(":443"), Some((String::new(), 443)));
        assert_eq!(
            parse_authority("alt.example.com:8443"),
            Some(("alt.example.com".to_owned(), 8443))
        );
        assert_eq!(
            parse_authority("[::1]:8443"),
            Some(("[::1]".to_owned(), 8443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:443"),
            Some(("[2001:db8::1]".to_owned(), 443))
        );

        for invalid in [
            "443",
            ":",
            ":0",
            ":+443",
            ": 443",
            ":443 ",
            "::1",
            "[::1]",
            "[not-ipv6]:443",
            "user@example.com:443",
            "bad host:443",
            "example.com:443/path",
        ] {
            assert!(
                parse_authority(invalid).is_none(),
                "expected invalid alt-authority `{invalid}` to be rejected"
            );
        }
    }

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# Note that all field elements that allow "quoted-string" syntax MUST
    //# be processed as per Section 3.2.6 of [RFC7230].
    #[test]
    fn test_parse_alt_svc_requires_quoted_authority_and_unescapes_quoted_pairs() {
        // RFC 7838 §3: alt-authority is a quoted-string and quoted-pair MUST be processed.
        let escaped = parse_fresh(r#"h3="alt.example.com\:8443"; ma=120"#).unwrap();
        assert_eq!(escaped.len(), 1);
        assert_eq!(escaped[0].host.as_deref(), Some("alt.example.com"));
        assert_eq!(escaped[0].port, 8443);
        assert_eq!(escaped[0].max_age, Duration::from_secs(120));

        let ipv6 = parse_fresh(r#"h3="[::1]:8443"; ma=60"#).unwrap();
        assert_eq!(ipv6.len(), 1);
        assert_eq!(ipv6[0].host.as_deref(), Some("[::1]"));
        assert_eq!(ipv6[0].port, 8443);

        for invalid in [
            "h3=:443",
            r#"h3=""":443""#,
            r#"h3=":443"#,
            r#"h3=":443"trailing"#,
            r#"h3 = ":443""#,
            r#"h3="443""#,
            r#"h3=":+443""#,
            r#"h3="::1""#,
            r#"h3=":0""#,
        ] {
            assert!(
                parse_fresh(invalid).is_none(),
                "expected malformed Alt-Svc `{invalid}` to be rejected"
            );
        }
    }

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# A field value containing the special value "clear" indicates that the
    //# origin requests all alternatives for that origin to be invalidated
    //# (including those specified in the same response, in case of an
    //# invalid reply containing both "clear" and alternative services).
    #[test]
    fn test_parse_alt_svc_clear_invalidates_coexisting_alternatives() {
        // RFC 7838 §3: exact lowercase "clear" invalidates all alternatives
        // including those specified in the same or separate header lines.
        for field in [
            r#"clear, h3=":443""#,
            r#"h3=":443", clear"#,
            r#"h3=":443", clear, h2=":8443""#,
        ] {
            let entries = parse_fresh(field).expect("clear should be recognized");
            assert!(
                entries.is_empty(),
                "expected `{field}` to clear all entries"
            );
        }

        for headers in [[r#"h3=":443""#, "clear"], ["clear", r#"h3=":443""#]] {
            let entries = parse_alt_svc_headers(headers, Duration::ZERO)
                .expect("clear across separate lines should be recognized");
            assert!(
                entries.is_empty(),
                "expected `{headers:?}` to clear all entries"
            );
        }
    }

    #[test]
    fn test_entry_debug_and_clone() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: MonoTime::ZERO,
        };
        let cloned = entry.clone();
        assert_eq!(entry.protocol, cloned.protocol);
        let dbg = format!("{:?}", entry);
        assert!(dbg.contains("HTTP/3.0"));
    }

    #[test]
    fn test_split_entries_escaped_quotes() {
        let entries: Vec<_> = split_unquoted(r#"h3="host:443", h2="other:80""#, ',').collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].trim(), r#"h3="host:443""#);
        assert_eq!(entries[1].trim(), r#"h2="other:80""#);
    }

    #[test]
    fn test_split_entries_comma_in_quotes() {
        let entries: Vec<_> = split_unquoted(r#"h3="host,with,commas:443"; ma=60"#, ',').collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn test_split_entries_escaped_quote_in_value() {
        let entries: Vec<_> = split_unquoted(r#"h3="val\"ue:443", h2=":80""#, ',').collect();
        assert_eq!(entries.len(), 2);
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn virtual_clock_controls_alt_svc_cache_expiration_and_request_time() {
        use crate::pool::PoolKey;
        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            let clock = LazyMonoClock::for_runtime::<FakeRuntime>();
            let cache = AltSvcCache::new().with_clock(clock.clone());
            let origin = PoolOrigin::new(http::uri::Scheme::HTTPS, &"example.com".parse().unwrap());
            let entries =
                parse_alt_svc_headers_at([r#"h3=":8443"; ma=30"#], Duration::ZERO, cache.now())
                    .unwrap();
            cache.insert(origin.clone(), entries);

            let mut key = PoolKey::with_hint(
                http::uri::Scheme::HTTPS,
                "example.com".parse().unwrap(),
                crate::pool::ProtocolHint::Http3,
            );
            key.h3_endpoint = Some(("example.com".to_owned(), 8443));
            assert_eq!(cache.lookup_h3(&origin), Some((None, 8443)));
            assert!(cache.still_selects(&key, true));

            rt.advance(Duration::from_secs(29));
            assert_eq!(cache.lookup_h3(&origin), Some((None, 8443)));
            assert!(cache.still_selects(&key, true));

            rt.advance(Duration::from_secs(1));
            assert!(!cache.still_selects(&key, true));
            assert_eq!(cache.lookup_h3(&origin), None);

            // `lookup_h3_if` and `still_selects_if` skip rejected alternatives
            // (for example, targets that require a proxy) without causing a
            // direct origin route to look stale.
            let multi = parse_alt_svc_headers_at(
                [r#"h3="proxied.example:443"; ma=60, h3="direct.example:8443"; ma=60"#],
                Duration::ZERO,
                cache.now(),
            )
            .unwrap();
            cache.insert(origin.clone(), multi);
            assert_eq!(
                cache.lookup_h3_if(&origin, |host, _| host != Some("proxied.example")),
                Some((Some("direct.example".to_owned()), 8443))
            );
            assert_eq!(
                cache.lookup_h3_if(&origin, |_, _| false),
                None,
                "all-rejected alternatives must return None"
            );
            let mut direct_origin_key = key.clone();
            direct_origin_key.h3_endpoint = Some(("example.com".to_owned(), 443));
            assert!(
                cache.still_selects_if(&direct_origin_key, false, |_, _| false),
                "a direct origin dial must remain current when every cached Alt-Svc is rejected"
            );
            assert!(
                !cache.still_selects_if(&direct_origin_key, true, |_, _| false),
                "an advertised dial must become stale when its Alt-Svc is rejected"
            );

            // RequestTime::measure and RequestTime::delay follow the runtime clock.
            let request_clock = clock.clock_for_runtime::<FakeRuntime>();
            let response = rt
                .block_on(RequestTime::measure::<
                    crate::ResponseBody,
                    crate::AioductError,
                >(true, request_clock, async {
                    use http_body_util::BodyExt as _;
                    FakeRuntime::sleep(Duration::from_secs(4)).await;
                    let body = crate::body::box_send_body(
                        http_body_util::Empty::new().map_err(|never| match never {}),
                    );
                    let mut raw = http::Response::new(body);
                    raw.headers_mut().insert(
                        http::header::ALT_SVC,
                        http::HeaderValue::from_static(r#"h3=":443"; ma=60"#),
                    );
                    Ok(crate::Response::from_boxed(
                        raw,
                        "https://example.com/".parse().unwrap(),
                    ))
                }))
                .unwrap();
            assert_eq!(RequestTime::delay(&response), Duration::from_secs(4));
            rt.advance(Duration::from_secs(2));
            assert_eq!(RequestTime::delay(&response), Duration::from_secs(6));
        });

        // RequestTime::measure also works cleanly on LocalMode / FakeLocalRuntime.
        crate::runtime::fake::FakeLocalRuntime::enter(|rt| {
            let clock = MonoClock::for_runtime::<crate::runtime::fake::FakeLocalRuntime>();
            let response = rt
                .block_on(RequestTime::measure::<
                    crate::ResponseBody<crate::mode::LocalMode>,
                    crate::AioductError,
                >(true, clock, async {
                    use http_body_util::BodyExt as _;
                    crate::runtime::fake::FakeLocalRuntime::sleep(Duration::from_secs(3)).await;
                    let body: crate::body::BoxBodyLocal =
                        Box::pin(http_body_util::Empty::new().map_err(|never| match never {}));
                    let mut raw = http::Response::new(body);
                    raw.headers_mut().insert(
                        http::header::ALT_SVC,
                        http::HeaderValue::from_static(r#"h3=":443"; ma=60"#),
                    );
                    Ok(crate::Response::from_boxed(
                        raw,
                        "https://example.com/".parse().unwrap(),
                    ))
                }))
                .unwrap();
            assert_eq!(RequestTime::delay(&response), Duration::from_secs(3));
            rt.advance(Duration::from_secs(5));
            assert_eq!(RequestTime::delay(&response), Duration::from_secs(8));
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn origin_h3_withdrawn_tracks_virtual_clock_and_invalidation() {
        use std::future::Future;
        use std::pin::pin;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Wake, Waker};

        use crate::runtime::RuntimeCompletion;
        use crate::runtime::fake::FakeRuntime;

        #[derive(Default)]
        struct CountingWaker(AtomicUsize);

        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        FakeRuntime::enter(|rt| {
            // Offset virtual clock well ahead of wall clock so any accidental
            // `Instant::now()` read diverges visibly.
            rt.advance(Duration::from_secs(60));

            let cache = AltSvcCache::new_with_clock(LazyMonoClock::for_runtime::<FakeRuntime>());
            let authority: http::uri::Authority = "example.com".parse().unwrap();
            let origin = PoolOrigin::new(http::uri::Scheme::HTTPS, &authority);
            let wakes = Arc::new(CountingWaker::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut cx = Context::from_waker(&waker);

            // 1. Single advertisement waits on FakeRuntime until expiry without spinning.
            let entries =
                parse_alt_svc_headers_at([r#"h3=":443"; ma=30"#], Duration::ZERO, cache.now())
                    .unwrap();
            cache.insert(origin.clone(), entries);
            assert_eq!(cache.origin_h3_port(&origin), Some(443));
            assert!(cache.still_advertises_origin_h3(&origin));

            let start = FakeRuntime::now();
            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

            rt.advance(Duration::from_secs(29));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            assert_eq!(cache.origin_h3_port(&origin), Some(443));
            assert!(cache.still_advertises_origin_h3(&origin));

            rt.advance(Duration::from_secs(1));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            assert_eq!(FakeRuntime::now(), start + Duration::from_secs(30));
            assert_eq!(rt.pending_timers(), 0);
            assert!(!cache.still_advertises_origin_h3(&origin));
            assert_eq!(cache.origin_h3_port(&origin), None);

            // 2. Staggered same-origin advertisements keep waiting until the later
            //    matching service also expires.
            let staggered = parse_alt_svc_headers_at(
                [r#"h3=":443"; ma=10, h3="EXAMPLE.COM:443"; ma=25"#],
                Duration::ZERO,
                cache.now(),
            )
            .unwrap();
            cache.insert(origin.clone(), staggered);
            wakes.0.store(0, Ordering::SeqCst);

            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(10));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            assert!(cache.still_advertises_origin_h3(&origin));

            rt.advance(Duration::from_secs(14));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(Duration::from_secs(1));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);
            assert!(!cache.still_advertises_origin_h3(&origin));

            // 3. Live 421 invalidation wakes the watcher immediately and drops its timer.
            let entries =
                parse_alt_svc_headers_at([r#"h3=":443"; ma=60"#], Duration::ZERO, cache.now())
                    .unwrap();
            cache.insert(origin.clone(), entries);
            wakes.0.store(0, Ordering::SeqCst);

            let mut key = PoolKey::new(http::uri::Scheme::HTTPS, authority.clone());
            key.select_h3_endpoint(&authority, None);
            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            cache.observe_h3_response(&key, true, http::StatusCode::MISDIRECTED_REQUEST);
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);
            assert_eq!(cache.origin_h3_port(&origin), None);

            // 4. Dropping the watcher cleanly cancels its pending timer.
            let entries =
                parse_alt_svc_headers_at([r#"h3=":443"; ma=60"#], Duration::ZERO, cache.now())
                    .unwrap();
            cache.insert(origin.clone(), entries);
            {
                let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
                assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
                assert_eq!(rt.pending_timers(), 1);
            }
            assert_eq!(rt.pending_timers(), 0);

            // 5. Lifetimes exceeding `MAX_SLEEP_SEGMENT` (24 days) segment cleanly
            //    without firing early, then expire at the exact target.
            let seg = crate::runtime::time::MAX_SLEEP_SEGMENT;
            let long_ma = seg.as_secs() + 5;
            let long_header = format!(r#"h3=":443"; ma={long_ma}"#);
            let entries =
                parse_alt_svc_headers_at([long_header.as_str()], Duration::ZERO, cache.now())
                    .unwrap();
            cache.insert(origin.clone(), entries);
            wakes.0.store(0, Ordering::SeqCst);

            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            rt.advance(seg);
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);
            assert!(cache.still_advertises_origin_h3(&origin));

            rt.advance(Duration::from_secs(5));
            assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);
            assert!(!cache.still_advertises_origin_h3(&origin));

            // 6. Unbounded `ma` (parsed as `Duration::from_secs(u64::MAX)`) arms
            //    bounded segments and wakes immediately on `clear` without overflow.
            let huge = parse_alt_svc_headers_at(
                [r#"h3=":443"; ma=99999999999999999999999999"#],
                Duration::ZERO,
                cache.now(),
            )
            .unwrap();
            assert_eq!(huge[0].max_age, Duration::from_secs(u64::MAX));
            cache.insert(origin.clone(), huge);
            wakes.0.store(0, Ordering::SeqCst);

            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 1);

            cache.insert(origin.clone(), VecDeque::new());
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
            assert_eq!(rt.pending_timers(), 0);

            // 7. Entry whose expiry overflows `MonoTime::MAX` parks on `changed`
            //    without arming a timer or busy-spinning, and wakes on invalidation.
            cache.insert(
                origin.clone(),
                VecDeque::from([AltSvcEntry {
                    protocol: Version::HTTP_3,
                    host: None,
                    port: 443,
                    max_age: Duration::from_secs(60),
                    recorded_at: MonoTime::MAX,
                }]),
            );
            wakes.0.store(0, Ordering::SeqCst);
            let mut withdrawn = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
            assert!(withdrawn.as_mut().poll(&mut cx).is_pending());
            assert_eq!(rt.pending_timers(), 0);
            cache.insert(origin.clone(), VecDeque::new());
            assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
            assert!(withdrawn.as_mut().poll(&mut cx).is_ready());
        });
    }

    #[cfg(all(
        debug_assertions,
        feature = "http3",
        feature = "rustls",
        not(target_arch = "wasm32")
    ))]
    #[test]
    #[should_panic(expected = "MonoClock must match the driving RuntimeCompletion")]
    fn origin_h3_withdrawn_panics_in_debug_on_runtime_mismatch() {
        use std::future::Future;
        use std::pin::pin;
        use std::task::{Context, Waker};

        use crate::runtime::fake::FakeRuntime;

        // `AltSvcCache::new()` uses `MonoClock::system()`; driving
        // `origin_h3_withdrawn` with `FakeRuntime` must fail fast in debug builds.
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com");
        let mut fut = pin!(cache.origin_h3_withdrawn::<FakeRuntime>(&origin));
        let mut cx = Context::from_waker(Waker::noop());
        let _ = fut.as_mut().poll(&mut cx);
    }

    //= references/rfc/rfc7838.txt#section-3
    //= type=test
    //# 1.  Octets in the ALPN protocol name MUST NOT be percent-encoded if
    //#     they are valid token characters except "%", and
    //#
    //# 2.  When using percent-encoding, uppercase hex digits MUST be used.
    #[test]
    fn canonical_alpn_percent_encoding_and_unsupported_alpn_replacement() {
        let http11 = parse_fresh(r#"http%2F1.1=":8443""#).unwrap();
        assert_eq!(http11.len(), 1);
        assert_eq!(http11[0].protocol, Version::HTTP_11);
        assert_eq!(http11[0].port, 8443);

        // Non-canonical percent-encoding and malformed escapes are rejected.
        for invalid in [
            r#"http%2f1.1=":443""#, // lowercase hex
            r#"%683=":443""#,       // percent-encoded token char 'h'
            r#"h3%2=":443""#,       // truncated percent-escape
            r#"h3%=":443""#,        // bare percent
            r#"h3%ZZ=":443""#,      // invalid hex
        ] {
            assert!(
                parse_fresh(invalid).is_none(),
                "expected non-canonical `{invalid}` to be rejected"
            );
        }

        // Syntactically valid unsupported ALPNs (including non-IANA "h1" and
        // escaped '%' token "x%25y") are recognized as empty lists so they
        // replace/clear stale cached alternatives per RFC 7838 §3.1.
        for unsupported in [
            r#"h3-29=":443""#,
            r#"h4=":443""#,
            r#"h1=":443""#,
            r#"x%25y=":443""#,
        ] {
            let parsed = parse_fresh(unsupported).unwrap_or_else(|| {
                panic!("valid unsupported Alt-Svc `{unsupported}` must replace cache")
            });
            assert!(
                parsed.is_empty(),
                "unsupported ALPN `{unsupported}` must not retain an entry"
            );
        }

        #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
        {
            let cache = AltSvcCache::new();
            let origin = https_origin("example.com");
            let entries =
                parse_alt_svc_headers_at([r#"h3=":8443""#], Duration::ZERO, cache.now()).unwrap();
            cache.insert(origin.clone(), entries);
            assert_eq!(cache.lookup_h3(&origin), Some((None, 8443)));

            let replacement =
                parse_alt_svc_headers_at([r#"h3-29=":443""#], Duration::ZERO, cache.now()).unwrap();
            cache.insert(origin.clone(), replacement);
            assert_eq!(cache.lookup_h3(&origin), None);
        }

        // Malformed parameter syntax (including trailing empty `;` and
        // unterminated quoted-strings on supported or unsupported ALPNs) must
        // NOT be accepted or allowed to swallow a trailing `clear`.
        for malformed in [
            r#"h3-29=":443"; ???===bad"#,
            r#"h3-29=":443"; ma="unterminated"#,
            r#"h3-29=":443"; bareflag"#,
            r#"h3-29=":443";"#,
            r#"h3-29=":443";;;"#,
            r#"h3=":443"; note="unterminated, clear"#,
            r#"h3=":443"; ma="unterminated"#,
        ] {
            assert!(
                parse_fresh(malformed).is_none(),
                "malformed Alt-Svc `{malformed}` must be rejected"
            );
        }
    }

    //= references/rfc/rfc7838.txt#section-3.1
    //= type=test
    //# This specification only defines a single value for "persist".
    //# Clients MUST ignore "persist" parameters with values other than "1".
    #[test]
    fn persist_parameter_accepts_one_and_ignores_other_values() {
        let parsed = parse_fresh(
            r#"h3=":443"; persist=1; ma=120, h3=":8443"; persist=0; ma=240, h3=":8444"; persist=2, h3=":8445"; PERSIST="1""#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].port, 443);
        assert_eq!(parsed[0].max_age, Duration::from_secs(120));
        assert_eq!(parsed[1].port, 8443);
        assert_eq!(parsed[1].max_age, Duration::from_secs(240));
        assert_eq!(parsed[2].port, 8444);
        assert_eq!(parsed[3].port, 8445);
    }

    //= references/rfc/rfc7838.txt#section-5
    //= type=test
    //#   Alt-Used     = uri-host [ ":" port ]
    #[cfg(all(feature = "http3", feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn format_alt_used_value_formats_hostname_ipv4_and_ipv6() {
        assert_eq!(
            format_alt_used_value("alt.example.com", 8443)
                .unwrap()
                .to_str()
                .unwrap(),
            "alt.example.com:8443"
        );
        assert_eq!(
            format_alt_used_value("127.0.0.1", 443)
                .unwrap()
                .to_str()
                .unwrap(),
            "127.0.0.1:443"
        );
        assert_eq!(
            format_alt_used_value("::1", 8443)
                .unwrap()
                .to_str()
                .unwrap(),
            "[::1]:8443"
        );
        assert_eq!(
            format_alt_used_value("[::1]", 8443)
                .unwrap()
                .to_str()
                .unwrap(),
            "[::1]:8443"
        );
    }
}
