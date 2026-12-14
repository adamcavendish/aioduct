use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::HeaderMap;
use http::header::HeaderValue;

use crate::http_field::{directive, split_unquoted};

#[derive(Clone, Debug)]
struct HstsEntry {
    include_subdomains: bool,
    received: Instant,
    max_age: Duration,
}

impl HstsEntry {
    fn remaining(&self, now: Instant) -> Duration {
        self.max_age
            .saturating_sub(now.saturating_duration_since(self.received))
    }
}

/// Thread-safe HTTP Strict Transport Security store.
///
/// Parses `Strict-Transport-Security` response headers and remembers which
/// hosts require HTTPS. Call [`should_upgrade`](Self::should_upgrade) before
/// connecting to check whether an `http://` URL should be upgraded to
/// `https://`.
#[derive(Clone, Default)]
pub struct HstsStore {
    inner: Arc<Mutex<HashMap<String, HstsEntry>>>,
}

impl std::fmt::Debug for HstsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HstsStore").finish()
    }
}

impl HstsStore {
    /// Create an empty HSTS store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Process a `Strict-Transport-Security` header from a response.
    ///
    /// Per RFC 6797, HSTS headers must only be processed when received over
    /// a secure (HTTPS) connection. The caller must enforce this.
    pub fn store_from_response(&self, host: &str, headers: &HeaderMap) {
        let Some(host) = canonical_host(host) else {
            return;
        };
        if let Some(value) = headers.get("strict-transport-security")
            && let Some((max_age, include_subdomains)) = parse_hsts(value)
        {
            let Ok(mut store) = self.inner.lock() else {
                return;
            };
            if max_age.is_zero() {
                store.remove(&host);
            } else {
                let now = Instant::now();
                if store.len() >= 1024 && !store.contains_key(&host) {
                    store.retain(|_, e| !e.remaining(now).is_zero());
                    if store.len() >= 1024
                        && let Some(oldest_key) = store
                            .iter()
                            .min_by_key(|(_, e)| e.remaining(now))
                            .map(|(k, _)| k.clone())
                    {
                        store.remove(&oldest_key);
                    }
                }
                store.insert(
                    host,
                    HstsEntry {
                        include_subdomains,
                        received: now,
                        max_age,
                    },
                );
            }
        }
    }

    /// Check whether a host should be upgraded from HTTP to HTTPS.
    pub fn should_upgrade(&self, host: &str) -> bool {
        let Some(host) = canonical_host(host) else {
            return false;
        };
        let Ok(store) = self.inner.lock() else {
            return false;
        };

        let now = Instant::now();
        if let Some(entry) = store.get(&host)
            && !entry.remaining(now).is_zero()
        {
            return true;
        }

        // Check parent domains for includeSubDomains
        let mut domain = host.as_str();
        while let Some(dot_pos) = domain.find('.') {
            domain = &domain[dot_pos + 1..];
            if let Some(entry) = store.get(domain)
                && entry.include_subdomains
                && !entry.remaining(now).is_zero()
            {
                return true;
            }
        }

        false
    }

    /// Remove all stored HSTS entries.
    pub fn clear(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.clear();
    }
}

fn canonical_host(host: &str) -> Option<String> {
    let mut host = host.trim();
    if host.is_empty() {
        return None;
    }

    // RFC 6797 §§8.1.1 and 8.3 exclude IP literals from storage and matching.
    if host.starts_with('[') {
        return None;
    }
    if host.matches(':').count() == 1
        && let Some((name, port)) = host.rsplit_once(':')
        && !name.is_empty()
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
    {
        host = name;
    }

    if host.contains(':') {
        return None;
    }

    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.split('.').any(str::is_empty) {
        return None;
    }

    let host = host.to_ascii_lowercase();
    host.parse::<IpAddr>().is_err().then_some(host)
}

fn parse_hsts(value: &HeaderValue) -> Option<(Duration, bool)> {
    let s = value.to_str().ok()?;
    let mut max_age = None;
    let mut include_subdomains = false;

    // RFC 6797 §6.1 rejects the whole field for malformed or repeated directives.
    let mut seen = HashSet::new();
    for part in split_unquoted(s, ';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (name, value) = directive(part)?;
        if !seen.insert(name.to_ascii_lowercase()) {
            return None;
        }
        if name.eq_ignore_ascii_case("max-age") {
            let digits = value?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            max_age = Some(Duration::from_secs(digits.parse().unwrap_or(u64::MAX)));
        } else if name.eq_ignore_ascii_case("includesubdomains") {
            if value.is_some() {
                return None;
            }
            include_subdomains = true;
        }
    }

    max_age.map(|ma| (ma, include_subdomains))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hsts_headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("strict-transport-security", value.parse().unwrap());
        headers
    }

    #[test]
    fn basic_hsts_store_and_upgrade() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000");
        store.store_from_response("example.com", &headers);
        assert!(store.should_upgrade("example.com"));
        assert!(!store.should_upgrade("other.com"));
    }

    #[test]
    fn include_subdomains() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000; includeSubDomains");
        store.store_from_response("example.com", &headers);
        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("sub.example.com"));
        assert!(store.should_upgrade("deep.sub.example.com"));
        assert!(!store.should_upgrade("notexample.com"));
    }

    #[test]
    fn subdomain_not_upgraded_without_flag() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000");
        store.store_from_response("example.com", &headers);
        assert!(!store.should_upgrade("sub.example.com"));
    }

    #[test]
    fn host_matching_is_case_insensitive() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000");
        store.store_from_response("EXAMPLE.COM", &headers);

        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("Example.Com"));
    }

    #[test]
    fn host_matching_ignores_single_port_suffix() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000");
        store.store_from_response("example.com:443", &headers);

        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("example.com:80"));
    }

    #[test]
    fn include_subdomains_matches_canonicalized_hosts() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000; includeSubDomains");
        store.store_from_response("Example.Com:443", &headers);

        assert!(store.should_upgrade("api.EXAMPLE.com:80"));
        assert!(store.should_upgrade("deep.api.example.com."));
    }

    #[test]
    fn ip_literals_never_store_or_inherit_hsts() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000; includeSubDomains");
        store.store_from_response("0.0.1", &headers);
        for host in [
            "127.0.0.1",
            "127.0.0.1:443",
            "::1",
            "[::1]",
            "[::1]:443",
            "[v1.example]",
        ] {
            store.store_from_response(host, &headers);
            assert!(!store.should_upgrade(host), "{host}");
        }
        assert_eq!(store.inner.lock().unwrap().len(), 1);
    }

    #[test]
    fn max_age_zero_removes_entry() {
        let store = HstsStore::new();
        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
        assert!(store.should_upgrade("example.com"));
        store.store_from_response("example.com", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    fn missing_header_no_op() {
        let store = HstsStore::new();
        let headers = HeaderMap::new();
        store.store_from_response("example.com", &headers);
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    fn invalid_header_no_op() {
        let store = HstsStore::new();
        let headers = hsts_headers("invalid");
        store.store_from_response("example.com", &headers);
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    fn clear_removes_all() {
        let store = HstsStore::new();
        store.store_from_response("a.com", &hsts_headers("max-age=3600"));
        store.store_from_response("b.com", &hsts_headers("max-age=3600"));
        store.clear();
        assert!(!store.should_upgrade("a.com"));
        assert!(!store.should_upgrade("b.com"));
    }

    #[test]
    fn clone_shares_state() {
        let store = HstsStore::new();
        let store2 = store.clone();
        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
        assert!(store2.should_upgrade("example.com"));
    }

    #[test]
    fn debug_format() {
        let store = HstsStore::new();
        let dbg = format!("{:?}", store);
        assert!(dbg.contains("HstsStore"));
    }

    #[test]
    fn debug_format_after_insert() {
        let store = HstsStore::new();
        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
        // Debug should still work and show "HstsStore" even with entries
        let dbg = format!("{:?}", store);
        assert!(dbg.contains("HstsStore"));
        // Verify the store still functions after formatting
        assert!(store.should_upgrade("example.com"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_store_from_response_does_not_panic() {
        let store = HstsStore::new();

        // Poison the mutex by panicking in a thread while holding the lock
        let inner_clone = store.inner.clone();
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err(), "thread should have panicked");

        // Now the mutex is poisoned. store_from_response should gracefully return
        // without panicking.
        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
        // The entry should NOT have been stored since the lock is poisoned
        // (should_upgrade will also hit the poisoned lock and return false)
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_should_upgrade_returns_false() {
        let store = HstsStore::new();

        // Poison the mutex
        let inner_clone = store.inner.clone();
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err());

        // should_upgrade should return false when lock is poisoned
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_clear_does_not_panic() {
        let store = HstsStore::new();

        // Poison the mutex
        let inner_clone = store.inner.clone();
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err());

        // clear should not panic, just return
        store.clear();
    }

    #[test]
    fn default_creates_empty_store() {
        let store = HstsStore::default();
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    fn quoted_max_age_parsed() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=\"31536000\"");
        store.store_from_response("example.com", &headers);
        assert!(store.should_upgrade("example.com"));
    }

    #[test]
    fn hsts_max_age_negative_ignored() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=-1");
        store.store_from_response("example.com", &headers);
        // max-age=-1 should NOT create an entry — should_upgrade returns false
        assert!(
            !store.should_upgrade("example.com"),
            "max-age=-1 should be ignored, no entry should be stored"
        );
    }

    #[test]
    fn hsts_ignores_invalid_directives_and_quoted_separators() {
        let store = HstsStore::new();
        for value in [
            "max-age=10; MAX-AGE=20",
            "max-age=10; includeSubDomains=true",
            "max-age=10; x; X",
            r#"max-age="10"#,
            r#"ext="a; max-age=60; b""#,
        ] {
            store.store_from_response("example.com", &hsts_headers(value));
            assert!(!store.should_upgrade("example.com"), "{value}");
        }
        store.store_from_response(
            "example.com",
            &hsts_headers(r#"ext="a; includeSubDomains; b"; max-age=60"#),
        );
        assert!(store.should_upgrade("example.com"));
        assert!(!store.should_upgrade("sub.example.com"));
    }

    #[test]
    fn hsts_large_max_age_does_not_poison_store() {
        let store = HstsStore::new();
        store.store_from_response("example.com", &hsts_headers("max-age=18446744073709551615"));
        assert!(store.should_upgrade("example.com"));
        store.store_from_response("example.com", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    fn host_canonicalization_rejects_signed_ports_and_empty_labels() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=3600; includeSubDomains");
        store.store_from_response("example.com", &headers);

        for invalid in [
            "example.com:+443",
            "example.com..",
            ".example.com",
            "sub..example.com",
            "example.com..:443",
            "127.0.0.1.",
        ] {
            assert!(
                !store.should_upgrade(invalid),
                "invalid host should not match: {invalid}"
            );
        }

        let fresh = HstsStore::new();
        for invalid in [
            "example.com:+443",
            "example.com..",
            ".example.com",
            "sub..example.com",
            "127.0.0.1.",
        ] {
            fresh.store_from_response(invalid, &headers);
        }
        assert!(fresh.inner.lock().unwrap().is_empty());
    }

    #[test]
    fn multiple_sts_headers_process_only_first() {
        let store = HstsStore::new();
        let mut headers = HeaderMap::new();
        headers.append("strict-transport-security", "max-age=3600".parse().unwrap());
        headers.append(
            "strict-transport-security",
            "max-age=0; includeSubDomains".parse().unwrap(),
        );
        store.store_from_response("example.com", &headers);
        assert!(store.should_upgrade("example.com"));
        assert!(!store.should_upgrade("sub.example.com"));

        // RFC 6797 §8.1: only the first STS header field is processed; an invalid
        // first header must not fall through to a later valid header.
        let store2 = HstsStore::new();
        let mut invalid_first = HeaderMap::new();
        invalid_first.append("strict-transport-security", "invalid".parse().unwrap());
        invalid_first.append("strict-transport-security", "max-age=3600".parse().unwrap());
        store2.store_from_response("example.com", &invalid_first);
        assert!(!store2.should_upgrade("example.com"));
    }

    #[test]
    fn hsts_rfc6797_directive_edge_cases() {
        let store = HstsStore::new();

        // Escaped digits inside quoted max-age and escaped quotes/backslashes in extensions.
        store.store_from_response(
            "quoted.example",
            &hsts_headers(r#"ext="a\"; includeSubDomains; b\\"; max-age="\36\30""#),
        );
        assert!(store.should_upgrade("quoted.example"));
        assert!(!store.should_upgrade("sub.quoted.example"));

        // Overflowing delta-seconds clamps cleanly without panicking.
        store.store_from_response(
            "overflow.example",
            &hsts_headers("max-age=99999999999999999999999999999999"),
        );
        assert!(store.should_upgrade("overflow.example"));

        // Quoted zero removes entry even with includeSubDomains.
        store.store_from_response(
            "overflow.example",
            &hsts_headers(r#"max-age="0"; includeSubDomains"#),
        );
        assert!(!store.should_upgrade("overflow.example"));

        // Reject invalid syntax variants.
        for bad in [
            "max-age=",
            "max-age=\"\"",
            "max-age=+60",
            "max-age=\" 60 \"",
            "max-age=60; includeSubDomains=",
            "max-age=60; includeSubDomains=\"\"",
            "max-age=60; includeSubDomains; INCLUDESUBDOMAINS",
            "max-age=60; ext=\"unclosed",
            "max-age=60, includeSubDomains",
        ] {
            let s = HstsStore::new();
            s.store_from_response("bad.example", &hsts_headers(bad));
            assert!(!s.should_upgrade("bad.example"), "should reject: {bad}");
        }
    }
}
