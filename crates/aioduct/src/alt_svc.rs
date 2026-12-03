use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use http::Version;
use lru::LruCache;

use crate::pool::PoolOrigin;

const MAX_ALTERNATIVES: usize = 5000;

/// Transport dispatch time of the request that produced an advertisement.
#[derive(Clone, Copy)]
pub(crate) struct RequestTime(Instant);

impl RequestTime {
    pub(crate) async fn measure<E>(
        enabled: bool,
        send: impl Future<Output = Result<crate::Response, E>>,
    ) -> Result<crate::Response, E> {
        let started = enabled.then(Instant::now);
        let mut response = send.await?;
        Self::record(started, &mut response);
        Ok(response)
    }

    pub(crate) fn record(started: Option<Instant>, response: &mut crate::Response) {
        if let Some(started) = started
            && response.headers().contains_key(http::header::ALT_SVC)
        {
            response.extensions_mut().insert(Self(started));
        }
    }

    pub(crate) fn delay(response: &crate::Response) -> Duration {
        response
            .extensions()
            .get::<Self>()
            .map_or(Duration::ZERO, |time| time.0.elapsed())
    }
}

// RFC 9111 §4.2.3: account for both the origin's Date and the cache's Age.
pub(crate) fn response_age(headers: &http::HeaderMap, delay: Duration) -> Duration {
    let apparent = headers
        .get(http::header::DATE)
        .and_then(|v| httpdate::parse_http_date(v.to_str().ok()?).ok())
        .and_then(|date| std::time::SystemTime::now().duration_since(date).ok())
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
    pub recorded_at: Instant,
}

impl AltSvcEntry {
    fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(self.recorded_at) >= self.max_age
    }

    pub fn supports_h3(&self) -> bool {
        self.protocol == Version::HTTP_3
    }
}

#[derive(Clone)]
pub(crate) struct AltSvcCache {
    inner: Arc<OnceLock<Mutex<Advertisements>>>,
}

impl AltSvcCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::default(),
        }
    }

    pub fn insert(&self, origin: PoolOrigin, entries: VecDeque<AltSvcEntry>) {
        if let Ok(mut cache) = self.inner.get_or_init(Mutex::default).lock() {
            cache.replace(origin, entries);
        }
    }

    pub fn lookup_h3(&self, origin: &PoolOrigin) -> Option<(Option<String>, u16)> {
        self.inner.get()?.lock().ok()?.lookup_h3(origin)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// A direct dial survives an absent advertisement or one naming its current
    /// endpoint. An advertised dial also needs a fresh matching service.
    pub(crate) fn still_selects(&self, key: &crate::pool::PoolKey, advertised: bool) -> bool {
        let Some(cache) = self.inner.get().and_then(|cache| cache.lock().ok()) else {
            return !advertised;
        };
        let now = Instant::now();
        cache
            .origins
            .peek(&key.origin)
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|e| e.supports_h3() && !e.is_expired(now))
            })
            .map_or(!advertised, |e| {
                key.matches_h3_service(e.host.as_deref(), e.port)
            })
    }
}

struct Advertisements {
    // A response publishes its origin's whole list together. put records the
    // write order, and peek_mut preserves that order during reads and expiry.
    origins: LruCache<PoolOrigin, VecDeque<AltSvcEntry>>,
    count: usize,
}

impl Default for Advertisements {
    fn default() -> Self {
        Self {
            // The limit is on individual alternatives across all lists.
            origins: LruCache::unbounded(),
            count: 0,
        }
    }
}

impl Advertisements {
    fn replace(&mut self, origin: PoolOrigin, entries: VecDeque<AltSvcEntry>) {
        let added = entries.len();
        let previous = if entries.is_empty() {
            self.origins.pop(&origin)
        } else {
            self.origins.put(origin, entries)
        };
        self.count = self.count - previous.map_or(0, |list| list.len()) + added;

        while self.count > MAX_ALTERNATIVES
            && let Some((_, oldest)) = self.origins.iter_mut().next_back()
        {
            let remove = (self.count - MAX_ALTERNATIVES).min(oldest.len());
            if remove == oldest.len() {
                self.origins.pop_lru();
            } else {
                oldest.drain(..remove);
                shrink_sparse(oldest);
            }
            self.count -= remove;
        }
    }

    fn lookup_h3(&mut self, origin: &PoolOrigin) -> Option<(Option<String>, u16)> {
        let entries = self.origins.peek_mut(origin)?;
        let before = entries.len();
        let now = Instant::now();
        entries.retain(|e| !e.is_expired(now));
        if entries.len() < before {
            self.count -= before - entries.len();
            if entries.is_empty() {
                self.origins.pop(origin);
                return None;
            }
            shrink_sparse(entries);
        }
        entries
            .iter()
            .find(|e| e.supports_h3())
            .map(|e| (e.host.clone(), e.port))
    }
}

// Expiry or partial FIFO eviction can leave just one live item in a large list.
fn shrink_sparse(entries: &mut VecDeque<AltSvcEntry>) {
    if entries.len() < entries.capacity() / 4 {
        entries.shrink_to_fit();
    }
}

/// A recognized list replaces the origin's advertisement even when every
/// lifetime is zero. A field with no recognized alternatives has no effect.
pub(crate) fn parse_alt_svc(header_value: &str, age: Duration) -> Option<VecDeque<AltSvcEntry>> {
    let trimmed = header_value.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return Some(VecDeque::new());
    }

    let mut entries = VecDeque::new();
    let mut recognized = false;
    for mut entry in split_unquoted(trimmed, ',').filter_map(parse_single_entry) {
        recognized = true;
        entry.max_age = entry.max_age.saturating_sub(age);
        if !entry.max_age.is_zero() {
            if entries.len() == MAX_ALTERNATIVES {
                entries.pop_front();
            }
            entries.push_back(entry);
        }
    }
    recognized.then_some(entries)
}

fn split_unquoted(s: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut in_quotes = false;
    let mut escaped = false;
    s.split(move |c| {
        if escaped {
            escaped = false;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if in_quotes && c == '\\' {
            escaped = true;
        } else {
            return c == separator && !in_quotes;
        }
        false
    })
}

fn parse_single_entry(s: &str) -> Option<AltSvcEntry> {
    let mut parts = split_unquoted(s, ';');
    let proto_authority = parts.next()?.trim();
    let eq_pos = proto_authority.find('=')?;
    let alpn: Cow<'_, [u8]> =
        percent_encoding::percent_decode_str(proto_authority[..eq_pos].trim()).into();
    let protocol = match alpn.as_ref() {
        b"h3" => Version::HTTP_3,
        b"h2" => Version::HTTP_2,
        b"h1" | b"http/1.1" => Version::HTTP_11,
        _ => return None,
    };
    let authority_str = proto_authority[eq_pos + 1..].trim().trim_matches('"');

    let (host, port) = parse_authority(authority_str)?;

    let mut max_age = Duration::from_secs(86400);
    for lifetime in parts.filter_map(parse_max_age) {
        max_age = lifetime;
    }

    Some(AltSvcEntry {
        protocol,
        host: if host.is_empty() { None } else { Some(host) },
        port,
        max_age,
        recorded_at: Instant::now(),
    })
}

fn parse_max_age(param: &str) -> Option<Duration> {
    let (name, value) = param.split_once('=')?;
    if !name.trim().eq_ignore_ascii_case("ma") {
        return None;
    }
    let value = value.trim();
    let Some(quoted) = value.strip_prefix('"') else {
        return delta_seconds(value);
    };
    let quoted = quoted.strip_suffix('"')?;
    if !quoted.contains('\\') {
        return delta_seconds(quoted);
    }
    // RFC 7230 §3.2.6: each quoted-pair represents the following octet.
    let mut digits = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(ch) = chars.next() {
        digits.push(if ch == '\\' { chars.next()? } else { ch });
    }
    delta_seconds(&digits)
}

fn parse_authority(s: &str) -> Option<(String, u16)> {
    if let Some(colon) = s.rfind(':') {
        let host = s[..colon].to_owned();
        let port = s[colon + 1..].parse().ok()?;
        Some((host, port))
    } else {
        let port = s.parse().ok()?;
        Some((String::new(), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::uri::Scheme;

    mod capacity;

    fn parse_fresh(field: &str) -> Option<VecDeque<AltSvcEntry>> {
        parse_alt_svc(field, Duration::ZERO)
    }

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

    #[test]
    fn test_parse_clear_case_insensitive() {
        let entries = parse_fresh("Clear").unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn response_age_reduces_each_advertised_lifetime() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::AGE, "29".parse().unwrap());
        let age = response_age(&headers, Duration::from_secs(1));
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
            parse_alt_svc(field, response_age(&headers, Duration::ZERO))
                .unwrap()
                .is_empty()
        );
        headers.remove(http::header::DATE);
        headers.insert(http::header::AGE, "18446744073709551616".parse().unwrap());
        assert!(
            parse_alt_svc(field, response_age(&headers, Duration::from_secs(1)))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_parse_default_max_age() {
        let entries = parse_fresh("h3=\":443\"").unwrap();
        assert_eq!(entries[0].max_age, Duration::from_secs(86400));
    }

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

    #[test]
    fn zero_lifetime_replaces_the_list_and_keeps_only_fresh_alternatives() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com");
        let mixed = parse_fresh(r#"h3=":443"; ma=0, h3=":8443"; ma=60"#).unwrap();
        cache.insert(origin.clone(), mixed);
        assert_eq!(cache.lookup_h3(&origin), Some((None, 8443)));

        let expired = parse_fresh(r#"h3=":8443"; ma=0"#).unwrap();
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

    #[test]
    fn test_cache_insert_and_lookup() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
        }];
        cache.insert(origin.clone(), entries.into());

        let result = cache.lookup_h3(&origin);
        assert!(result.is_some());
        let (host, port) = result.unwrap();
        assert!(host.is_none());
        assert_eq!(port, 443);
    }

    #[test]
    fn test_cache_clear_removes_entries() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
        }];
        cache.insert(origin.clone(), entries.into());
        cache.insert(origin.clone(), VecDeque::new());

        assert!(cache.lookup_h3(&origin).is_none());
    }

    #[test]
    fn test_cache_expired_entries() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: Instant::now() - Duration::from_secs(1),
        }];
        cache.insert(origin.clone(), entries.into());

        assert!(cache.lookup_h3(&origin).is_none());
    }

    #[test]
    fn test_cache_no_h3_entry() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_2,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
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
            recorded_at: Instant::now(),
        };
        assert!(!entry.is_expired(Instant::now()));
    }

    #[test]
    fn test_is_expired_stale() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: Instant::now() - Duration::from_secs(1),
        };
        assert!(entry.is_expired(Instant::now()));
    }

    #[test]
    fn test_supports_h3_false_for_other_protocol() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_2,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
        };
        assert!(!entry.supports_h3());
    }

    #[test]
    fn test_cache_clone_shares_state() {
        let cache = AltSvcCache::new();
        let cloned = cache.clone();
        let origin = https_origin("shared.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
        }];
        cache.insert(origin.clone(), entries.into());
        assert!(cloned.lookup_h3(&origin).is_some());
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

    #[test]
    fn test_cache_mixed_h3_and_non_h3() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![
            AltSvcEntry {
                protocol: Version::HTTP_2,
                host: None,
                port: 443,
                max_age: Duration::from_secs(3600),
                recorded_at: Instant::now(),
            },
            AltSvcEntry {
                protocol: Version::HTTP_3,
                host: Some("alt.com".to_owned()),
                port: 8443,
                max_age: Duration::from_secs(3600),
                recorded_at: Instant::now(),
            },
        ];
        cache.insert(origin.clone(), entries.into());
        let result = cache.lookup_h3(&origin).unwrap();
        assert_eq!(result.0.as_deref(), Some("alt.com"));
        assert_eq!(result.1, 8443);
    }

    #[test]
    fn test_cache_lookup_evicts_all_expired() {
        let cache = AltSvcCache::new();
        let origin = https_origin("example.com:443");
        let entries = vec![AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(0),
            recorded_at: Instant::now() - Duration::from_secs(1),
        }];
        cache.insert(origin.clone(), entries.into());
        assert!(cache.lookup_h3(&origin).is_none());
        // After eviction, the origin should be removed entirely
        let state = cache.inner.get().unwrap().lock().unwrap();
        assert!(!state.origins.contains(&origin));
    }

    #[test]
    fn test_parse_authority_without_colon() {
        let result = parse_authority("443");
        assert!(result.is_some());
        let (host, port) = result.unwrap();
        assert!(host.is_empty());
        assert_eq!(port, 443);
    }

    #[test]
    fn test_entry_debug_and_clone() {
        let entry = AltSvcEntry {
            protocol: Version::HTTP_3,
            host: None,
            port: 443,
            max_age: Duration::from_secs(3600),
            recorded_at: Instant::now(),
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
}
