#[cfg(not(target_arch = "wasm32"))]
use std::any::TypeId;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::HeaderMap;
use http::header::HeaderValue;

use crate::http_field::{directive, split_unquoted};

#[cfg(not(target_arch = "wasm32"))]
struct WallClock;

struct HstsState {
    entries: HashMap<String, HstsEntry>,
    #[cfg(not(target_arch = "wasm32"))]
    clock_id: TypeId,
    now: fn() -> Instant,
}

impl Default for HstsState {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            clock_id: TypeId::of::<WallClock>(),
            now: Instant::now,
        }
    }
}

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
    inner: Arc<Mutex<HstsState>>,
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

    /// Bind this shared store and all its clones to runtime `R`'s monotonic
    /// clock, re-anchoring any pre-existing entries to preserve their remaining
    /// lifetimes across clock domains.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn bind_clock<R: crate::runtime::RuntimeCompletion>(&self) {
        let clock_id = TypeId::of::<R>();
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        if state.clock_id == clock_id {
            return;
        }
        if !state.entries.is_empty() {
            let old_now = (state.now)();
            let new_instant = R::now();
            state.entries.retain(|_, entry| {
                let remaining = entry.remaining(old_now);
                if remaining.is_zero() {
                    return false;
                }
                entry.received = new_instant;
                entry.max_age = remaining;
                true
            });
        }
        state.clock_id = clock_id;
        state.now = R::now;
    }

    /// Process a `Strict-Transport-Security` header from a response.
    ///
    /// Per RFC 6797, HSTS headers must only be processed when received over
    /// a secure (HTTPS) connection. The caller must enforce this.
    pub fn store_from_response(&self, host: &str, headers: &HeaderMap) {
        let Some(host) = canonical_host(host) else {
            return;
        };
        //= references/rfc/rfc6797.txt#section-8.1
        //# If a UA receives more than one STS header field in an HTTP
        //# response message over secure transport, then the UA MUST process
        //# only the first such header field.
        //= references/rfc/rfc6797.txt#section-8.6
        //# If a UA receives HTTP responses from a Known HSTS Host over a secure
        //# channel but the responses are missing the STS header field, the UA
        //# MUST continue to treat the host as a Known HSTS Host until the
        //# max-age value for the knowledge of that Known HSTS Host is reached.
        if let Some(value) = headers.get("strict-transport-security")
            && let Some((max_age, include_subdomains)) = parse_hsts(value)
        {
            let Ok(mut state) = self.inner.lock() else {
                return;
            };
            //= references/rfc/rfc6797.txt#section-8.1
            //# If the max-age header field value token has a value of zero, the
            //# UA MUST remove its cached HSTS Policy information (including the
            //# includeSubDomains directive, if asserted) if the HSTS Host is
            //# known, or the UA MUST NOT note this HSTS Host if it is not yet
            //# known.
            if max_age.is_zero() {
                state.entries.remove(&host);
            } else {
                let now = (state.now)();
                if state.entries.len() >= 1024 && !state.entries.contains_key(&host) {
                    state.entries.retain(|_, e| !e.remaining(now).is_zero());
                    if state.entries.len() >= 1024
                        && let Some(oldest_key) = state
                            .entries
                            .iter()
                            .min_by_key(|(_, e)| e.remaining(now))
                            .map(|(k, _)| k.clone())
                    {
                        state.entries.remove(&oldest_key);
                    }
                }
                //= references/rfc/rfc6797.txt#section-8.1.1
                //# The UA MUST NOT modify the expiry time or the includeSubDomains
                //# directive of any superdomain matched Known HSTS Host.
                state.entries.insert(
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
        let Ok(state) = self.inner.lock() else {
            return false;
        };

        let now = (state.now)();
        //= references/rfc/rfc6797.txt#section-8.2
        //# Compare the given domain name with the domain name of each of the
        //# UA's unexpired Known HSTS Hosts.  For each Known HSTS Host's
        //# domain name, the comparison is done with the given domain name
        //# label-by-label (comparing only labels) using an ASCII case-
        //# insensitive comparison beginning with the rightmost label, and
        //# continuing right-to-left.
        if let Some(entry) = state.entries.get(&host)
            && !entry.remaining(now).is_zero()
        {
            return true;
        }

        // Check parent domains for includeSubDomains
        //= references/rfc/rfc6797.txt#section-6.1.2
        //# The OPTIONAL "includeSubDomains" directive is a valueless directive
        //# which, if present (i.e., it is "asserted"), signals the UA that the
        //# HSTS Policy applies to this HSTS Host as well as any subdomains of
        //# the host's domain name.
        let mut domain = host.as_str();
        while let Some(dot_pos) = domain.find('.') {
            domain = &domain[dot_pos + 1..];
            if let Some(entry) = state.entries.get(domain)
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
        let Ok(mut state) = self.inner.lock() else {
            return;
        };
        state.entries.clear();
    }
}

fn canonical_host(host: &str) -> Option<String> {
    let mut host = host.trim();
    if host.is_empty() {
        return None;
    }

    //= references/rfc/rfc6797.txt#section-8.1.1
    //# If the substring matching the host production from the Request-URI
    //# (of the message to which the host responded) syntactically matches
    //# the IP-literal or IPv4address productions from Section 3.2.2 of
    //# [RFC3986], then the UA MUST NOT note this host as a Known HSTS Host.
    //= references/rfc/rfc6797.txt#section-8.3
    //# 3.  Else, if the substring is non-null and syntactically matches the
    //#     IP-literal or IPv4address productions from Section 3.2.2 of
    //#     [RFC3986], then there is no match with any Known HSTS Host.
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

    let mut seen = HashSet::new();
    for part in split_unquoted(s, ';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        //= references/rfc/rfc6797.txt#section-6.1
        //# 4.  UAs MUST ignore any STS header field containing directives, or
        //#     other header field value data, that does not conform to the
        //#     syntax defined in this specification.
        let (name, value) = directive(part)?;
        //= references/rfc/rfc6797.txt#section-6.1
        //# 2.  All directives MUST appear only once in an STS header field.
        //#     Directives are either optional or required, as stipulated in
        //#     their definitions.
        if !seen.insert(name.to_ascii_lowercase()) {
            return None;
        }
        if name.eq_ignore_ascii_case("max-age") {
            //= references/rfc/rfc6797.txt#section-6.1.1
            //# The syntax of the max-age directive's REQUIRED value (after
            //# quoted-string unescaping, if necessary) is defined as:
            //#
            //#  max-age-value = delta-seconds
            //#
            //#  delta-seconds = <1*DIGIT, defined in [RFC2616], Section 3.3.2>
            let digits = value?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            max_age = Some(Duration::from_secs(digits.parse().unwrap_or(u64::MAX)));
        } else if name.eq_ignore_ascii_case("includesubdomains") {
            //= references/rfc/rfc6797.txt#section-6.1.2
            //# The OPTIONAL "includeSubDomains" directive is a valueless directive
            //# which, if present (i.e., it is "asserted"), signals the UA that the
            //# HSTS Policy applies to this HSTS Host as well as any subdomains of
            //# the host's domain name.
            if value.is_some() {
                return None;
            }
            include_subdomains = true;
        }
        //= references/rfc/rfc6797.txt#section-6.1
        //# 5.  If an STS header field contains directive(s) not recognized by
        //#     the UA, the UA MUST ignore the unrecognized directives, and if
        //#     the STS header field otherwise satisfies the above requirements
        //#     (1 through 4), the UA MUST process the recognized directives.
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

    //= references/rfc/rfc6797.txt#section-6.1.2
    //= type=test
    //# The OPTIONAL "includeSubDomains" directive is a valueless directive
    //# which, if present (i.e., it is "asserted"), signals the UA that the
    //# HSTS Policy applies to this HSTS Host as well as any subdomains of
    //# the host's domain name.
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

    //= references/rfc/rfc6797.txt#section-8.2
    //= type=test
    //# Compare the given domain name with the domain name of each of the
    //# UA's unexpired Known HSTS Hosts.  For each Known HSTS Host's
    //# domain name, the comparison is done with the given domain name
    //# label-by-label (comparing only labels) using an ASCII case-
    //# insensitive comparison beginning with the rightmost label, and
    //# continuing right-to-left.
    #[test]
    fn include_subdomains_matches_canonicalized_hosts() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=31536000; includeSubDomains");
        store.store_from_response("Example.Com:443", &headers);

        assert!(store.should_upgrade("api.EXAMPLE.com:80"));
        assert!(store.should_upgrade("deep.api.example.com."));
    }

    //= references/rfc/rfc6797.txt#section-8.1.1
    //= type=test
    //# If the substring matching the host production from the Request-URI
    //# (of the message to which the host responded) syntactically matches
    //# the IP-literal or IPv4address productions from Section 3.2.2 of
    //# [RFC3986], then the UA MUST NOT note this host as a Known HSTS Host.
    //= references/rfc/rfc6797.txt#section-8.3
    //= type=test
    //# 3.  Else, if the substring is non-null and syntactically matches the
    //#     IP-literal or IPv4address productions from Section 3.2.2 of
    //#     [RFC3986], then there is no match with any Known HSTS Host.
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
        assert_eq!(store.inner.lock().unwrap().entries.len(), 1);
    }

    //= references/rfc/rfc6797.txt#section-8.1
    //= type=test
    //# If the max-age header field value token has a value of zero, the
    //# UA MUST remove its cached HSTS Policy information (including the
    //# includeSubDomains directive, if asserted) if the HSTS Host is
    //# known, or the UA MUST NOT note this HSTS Host if it is not yet
    //# known.
    #[test]
    fn max_age_zero_removes_entry() {
        let store = HstsStore::new();
        store.store_from_response("unknown.example", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("unknown.example"));
        store.store_from_response(
            "example.com",
            &hsts_headers("max-age=3600; includeSubDomains"),
        );
        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("sub.example.com"));
        store.store_from_response("example.com", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("example.com"));
        assert!(!store.should_upgrade("sub.example.com"));
    }

    //= references/rfc/rfc6797.txt#section-8.6
    //= type=test
    //# If a UA receives HTTP responses from a Known HSTS Host over a secure
    //# channel but the responses are missing the STS header field, the UA
    //# MUST continue to treat the host as a Known HSTS Host until the
    //# max-age value for the knowledge of that Known HSTS Host is reached.
    #[test]
    fn missing_header_preserves_existing_known_hsts_host() {
        let store = HstsStore::new();
        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
        assert!(store.should_upgrade("example.com"));
        store.store_from_response("example.com", &HeaderMap::new());
        assert!(store.should_upgrade("example.com"));
    }

    //= references/rfc/rfc6797.txt#section-8.1.1
    //= type=test
    //# The UA MUST NOT modify the expiry time or the includeSubDomains
    //# directive of any superdomain matched Known HSTS Host.
    #[test]
    fn subdomain_policy_does_not_modify_superdomain_hsts_entry() {
        let store = HstsStore::new();
        store.store_from_response(
            "example.com",
            &hsts_headers("max-age=3600; includeSubDomains"),
        );
        store.store_from_response("sub.example.com", &hsts_headers("max-age=0"));
        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("sub.example.com"));
        assert!(store.should_upgrade("other.example.com"));

        store.store_from_response("sub.example.com", &hsts_headers("max-age=60"));
        assert!(store.should_upgrade("example.com"));
        assert!(store.should_upgrade("deep.sub.example.com"));
        assert!(store.should_upgrade("other.example.com"));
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

    //= references/rfc/rfc6797.txt#section-6.1
    //= type=test
    //# 2.  All directives MUST appear only once in an STS header field.
    //#     Directives are either optional or required, as stipulated in
    //#     their definitions.
    //= references/rfc/rfc6797.txt#section-6.1
    //= type=test
    //# 4.  UAs MUST ignore any STS header field containing directives, or
    //#     other header field value data, that does not conform to the
    //#     syntax defined in this specification.
    //= references/rfc/rfc6797.txt#section-6.1
    //= type=test
    //# 5.  If an STS header field contains directive(s) not recognized by
    //#     the UA, the UA MUST ignore the unrecognized directives, and if
    //#     the STS header field otherwise satisfies the above requirements
    //#     (1 through 4), the UA MUST process the recognized directives.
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
        assert!(fresh.inner.lock().unwrap().entries.is_empty());
    }

    //= references/rfc/rfc6797.txt#section-8.1
    //= type=test
    //# If a UA receives more than one STS header field in an HTTP
    //# response message over secure transport, then the UA MUST process
    //# only the first such header field.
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

    //= references/rfc/rfc6797.txt#section-6.1.1
    //= type=test
    //# The syntax of the max-age directive's REQUIRED value (after
    //# quoted-string unescaping, if necessary) is defined as:
    //#
    //#  max-age-value = delta-seconds
    //#
    //#  delta-seconds = <1*DIGIT, defined in [RFC2616], Section 3.3.2>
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

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn virtual_clock_controls_hsts_expiration_and_shared_handle_reanchoring() {
        use crate::runtime::fake::FakeRuntime;

        FakeRuntime::enter(|rt| {
            // 1. Pre-populated entries inserted on wall clock before `bind_clock`
            //    survive a large virtual-time offset with preserved remaining TTL,
            //    while already-expired entries are pruned during re-anchoring.
            let store = HstsStore::new();
            store.store_from_response("prepopulated.example", &hsts_headers("max-age=60"));
            // Insert an already-expired wall-clock entry to verify pruning on re-anchor.
            {
                let mut state = store.inner.lock().unwrap();
                let now = (state.now)();
                state.entries.insert(
                    "already-expired.example".to_owned(),
                    HstsEntry {
                        include_subdomains: false,
                        received: now,
                        max_age: Duration::ZERO,
                    },
                );
            }

            // Diverge virtual clock far ahead of wall clock before binding.
            rt.advance(Duration::from_secs(600));

            let client_clone = store.clone();
            client_clone.bind_clock::<FakeRuntime>();
            // Binding the same runtime a second time is an idempotent no-op.
            client_clone.bind_clock::<FakeRuntime>();

            assert!(!store.should_upgrade("already-expired.example"));
            assert!(
                !store
                    .inner
                    .lock()
                    .unwrap()
                    .entries
                    .contains_key("already-expired.example")
            );
            assert!(store.should_upgrade("prepopulated.example"));
            assert!(client_clone.should_upgrade("prepopulated.example"));

            // 2. Entries stored via either cloned handle share the bound virtual clock.
            client_clone.store_from_response(
                "example.com",
                &hsts_headers("max-age=60; includeSubDomains"),
            );
            assert!(store.should_upgrade("example.com"));
            assert!(store.should_upgrade("sub.example.com"));
            assert!(client_clone.should_upgrade("example.com"));

            rt.advance(Duration::from_secs(58));
            assert!(store.should_upgrade("prepopulated.example"));
            assert!(store.should_upgrade("example.com"));
            assert!(store.should_upgrade("sub.example.com"));

            rt.advance(Duration::from_secs(2));
            assert!(!store.should_upgrade("prepopulated.example"));
            assert!(!client_clone.should_upgrade("prepopulated.example"));
            assert!(!store.should_upgrade("example.com"));
            assert!(!store.should_upgrade("sub.example.com"));
            assert!(!client_clone.should_upgrade("example.com"));
        });
    }
}
