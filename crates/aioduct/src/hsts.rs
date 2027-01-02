#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::HeaderMap;
use http::header::HeaderValue;

#[cfg(not(target_arch = "wasm32"))]
use crate::clock::AttachedClock;
#[cfg(any(test, feature = "__fuzz"))]
use crate::clock::MonoClock;
use crate::clock::{OnceMonoClock, SystemClock};
use crate::core::time::MonoTime;
use crate::http_field::{directive, split_unquoted};
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime::RuntimeCompletion;

#[derive(Default)]
struct HstsState {
    entries: HashMap<String, HstsEntry>,
}

#[derive(Clone, Copy)]
struct HstsEntry {
    include_subdomains: bool,
    expires_at: MonoTime,
}

impl HstsEntry {
    #[inline]
    fn is_active_at(&self, now: MonoTime) -> bool {
        now < self.expires_at
    }
}

struct HstsInner {
    clock: OnceMonoClock,
    state: Mutex<HstsState>,
}

/// Thread-safe HTTP Strict Transport Security store.
///
/// Parses `Strict-Transport-Security` response headers and remembers which
/// hosts require HTTPS. Call [`should_upgrade`](Self::should_upgrade) before
/// connecting to check whether an `http://` URL should be upgraded to
/// `https://`.
///
/// # Clock Domain
///
/// The type parameter `D` marks which monotonic clock domain owns this store's
/// timeline:
///
/// - `HstsStore` (default `D = SystemClock`), created with
///   [`HstsStore::new`], uses the process-global OS monotonic clock. It can be
///   shared across any combination of clients and runtimes and attached via
///   `HttpEngineBuilder::system_hsts`.
/// - `HstsStore<R>`, created with `HstsStore::for_runtime`, lazily anchors to
///   runtime `R`'s monotonic clock so HSTS expiration advances under
///   paused/virtual runtime clocks (such as `tokio::time::pause()` or
///   `FakeRuntime`). Attach it to a matching client with
///   `HttpEngineBuilder::hsts` or use `HttpEngineBuilder::with_hsts` for a
///   client-owned runtime-bound store.
/// - `HstsStore<AttachedClock>` is returned by `HttpEngine::hsts` for
///   inspecting, clearing, or recording HSTS entries on an engine's attached
///   store without allowing it (or clones of it) to be re-attached to another
///   builder.
///
/// Do **not** use `tokio::time::pause()` when sharing a runtime-bound
/// `HstsStore` across multiple Tokio runtimes; paused Tokio clocks are only
/// supported for single-runtime tests.
pub struct HstsStore<D = SystemClock> {
    inner: Arc<HstsInner>,
    _clock: PhantomData<fn(D) -> D>,
}

impl<D> Clone for HstsStore<D> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _clock: PhantomData,
        }
    }
}

impl Default for HstsStore<SystemClock> {
    fn default() -> Self {
        Self::new()
    }
}

impl<D> std::fmt::Debug for HstsStore<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HstsStore").finish()
    }
}

impl HstsStore<SystemClock> {
    /// Create an empty HSTS store backed by the process-global OS monotonic
    /// clock.
    pub fn new() -> Self {
        Self::from_clock(OnceMonoClock::system())
    }

    /// Create an empty HSTS store bound to runtime `R`'s monotonic clock.
    ///
    /// Clock anchoring is lazy: `R::now()` is not called until the store first
    /// records or checks a timestamp, so construction succeeds outside an
    /// entered runtime context.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn for_runtime<R: RuntimeCompletion>() -> HstsStore<R> {
        HstsStore::from_clock(OnceMonoClock::for_runtime::<R>())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn with_clock(clock: MonoClock) -> Self {
        Self::from_clock(OnceMonoClock::fixed(clock))
    }
}

impl<D> HstsStore<D> {
    fn from_clock(clock: OnceMonoClock) -> Self {
        Self {
            inner: Arc::new(HstsInner {
                clock,
                state: Mutex::new(HstsState::default()),
            }),
            _clock: PhantomData,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_attached(self) -> HstsStore<AttachedClock> {
        HstsStore {
            inner: self.inner,
            _clock: PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_system_clock(&self) -> bool {
        self.inner.clock.is_system()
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
        let Some(value) = headers.get("strict-transport-security") else {
            return;
        };
        let Some((max_age, include_subdomains)) = parse_hsts(value) else {
            return;
        };
        if max_age.is_zero() {
            let Ok(mut state) = self.inner.state.lock() else {
                return;
            };
            state.entries.remove(&host);
            return;
        }
        let now = self.inner.clock.now();
        self.store_parsed_at(host, max_age, include_subdomains, now);
    }

    #[cfg(test)]
    pub(crate) fn store_from_response_at(&self, host: &str, headers: &HeaderMap, now: MonoTime) {
        let Some(host) = canonical_host(host) else {
            return;
        };
        let Some(value) = headers.get("strict-transport-security") else {
            return;
        };
        let Some((max_age, include_subdomains)) = parse_hsts(value) else {
            return;
        };
        self.store_parsed_at(host, max_age, include_subdomains, now);
    }

    fn store_parsed_at(
        &self,
        host: String,
        max_age: Duration,
        include_subdomains: bool,
        now: MonoTime,
    ) {
        let Ok(mut state) = self.inner.state.lock() else {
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
            return;
        }

        if state.entries.len() >= 1024 && !state.entries.contains_key(&host) {
            state.entries.retain(|_, e| e.is_active_at(now));
            if state.entries.len() >= 1024
                && let Some(evict_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.expires_at)
                    .map(|(k, _)| k.clone())
            {
                state.entries.remove(&evict_key);
            }
        }
        //= references/rfc/rfc6797.txt#section-8.1.1
        //# The UA MUST NOT modify the expiry time or the includeSubDomains
        //# directive of any superdomain matched Known HSTS Host.
        state.entries.insert(
            host,
            HstsEntry {
                include_subdomains,
                expires_at: now.saturating_add(max_age),
            },
        );
    }

    /// Check whether a host should be upgraded from HTTP to HTTPS.
    pub fn should_upgrade(&self, host: &str) -> bool {
        let Some(host) = canonical_host(host) else {
            return false;
        };
        let Some(max_expires_at) = self.max_matching_expiry(&host) else {
            return false;
        };
        let now = self.inner.clock.now();
        if now < max_expires_at {
            return true;
        }
        // Re-check under the lock with `now` sampled before the second lock
        // acquisition so a concurrent renewal between the first read and
        // `clock.now()` cannot cause a non-linearizable HSTS downgrade.
        self.max_matching_expiry(&host)
            .is_some_and(|refreshed| now < refreshed)
    }

    #[cfg(test)]
    pub(crate) fn should_upgrade_at(&self, host: &str, now: MonoTime) -> bool {
        let Some(host) = canonical_host(host) else {
            return false;
        };
        self.max_matching_expiry(&host)
            .is_some_and(|max_expires_at| now < max_expires_at)
    }

    fn max_matching_expiry(&self, host: &str) -> Option<MonoTime> {
        let Ok(state) = self.inner.state.lock() else {
            return None;
        };
        if state.entries.is_empty() {
            return None;
        }

        let mut max_expires_at: Option<MonoTime> = None;

        //= references/rfc/rfc6797.txt#section-8.2
        //# Compare the given domain name with the domain name of each of the
        //# UA's unexpired Known HSTS Hosts.  For each Known HSTS Host's
        //# domain name, the comparison is done with the given domain name
        //# label-by-label (comparing only labels) using an ASCII case-
        //# insensitive comparison beginning with the rightmost label, and
        //# continuing right-to-left.
        if let Some(entry) = state.entries.get(host) {
            max_expires_at = Some(entry.expires_at);
        }

        // Check parent domains for includeSubDomains
        //= references/rfc/rfc6797.txt#section-6.1.2
        //# The OPTIONAL "includeSubDomains" directive is a valueless directive
        //# which, if present (i.e., it is "asserted"), signals the UA that the
        //# HSTS Policy applies to this HSTS Host as well as any subdomains of
        //# the host's domain name.
        let mut domain = host;
        while let Some(dot_pos) = domain.find('.') {
            domain = &domain[dot_pos + 1..];
            if let Some(entry) = state.entries.get(domain)
                && entry.include_subdomains
            {
                max_expires_at = Some(match max_expires_at {
                    Some(current) => current.max(entry.expires_at),
                    None => entry.expires_at,
                });
            }
        }

        max_expires_at
    }

    /// Remove all stored HSTS entries.
    pub fn clear(&self) {
        let Ok(mut state) = self.inner.state.lock() else {
            return;
        };
        state.entries.clear();
    }
}

fn canonical_host(host: &str) -> Option<String> {
    let mut host = host;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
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

    // Apply UTS #46 / IDNA normalization identically to `url::Url` and TLS SNI
    // parsing so Unicode, Punycode, and non-ASCII dot separators (U+3002,
    // U+FF0E, U+FF61) resolve to the same ASCII domain and fullwidth/shorthand
    // IPv4 literals are rejected per RFC 6797 §8.1.1.
    let mut domain = match url::Host::parse(host) {
        Ok(url::Host::Domain(domain)) => domain,
        _ => return None,
    };

    if domain.ends_with('.') {
        domain.pop();
    }
    if domain.is_empty() || domain.split('.').any(str::is_empty) {
        return None;
    }

    domain.parse::<IpAddr>().is_err().then_some(domain)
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

    fn with_virtual_clock(f: impl FnOnce(MonoClock, &dyn Fn(Duration))) {
        use std::cell::Cell;

        thread_local! {
            static NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
        }

        NOW.with(|cell| cell.set(MonoTime::ZERO));
        let clock = MonoClock::from_mono_fn(|| NOW.with(Cell::get));
        let advance = |delta: Duration| {
            NOW.with(|cell| cell.set(cell.get().saturating_add(delta)));
        };
        f(clock, &advance);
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
        for host in [
            "127.0.0.1",
            "127.0.0.1:443",
            "127.0.0.1.",
            "0.0.1",
            "127.1",
            "2130706433",
            "0x7f000001",
            "127.0.0.%31",
            "１２７.０.０.１",
            "１２７。０。０。１",
            "::1",
            "[::1]",
            "[::1]:443",
            "[v1.example]",
        ] {
            store.store_from_response(host, &headers);
            assert!(!store.should_upgrade(host), "{host}");
        }
        assert!(store.inner.state.lock().unwrap().entries.is_empty());

        // Even if a suffix matching the tail of an IPv4 address were inserted
        // directly, IP-literal lookups must never inherit includeSubDomains.
        store.inner.state.lock().unwrap().entries.insert(
            "0.0.1".to_owned(),
            HstsEntry {
                include_subdomains: true,
                expires_at: store
                    .inner
                    .clock
                    .now()
                    .saturating_add(Duration::from_secs(3600)),
            },
        );
        assert!(!store.should_upgrade("127.0.0.1"));
        assert!(!store.should_upgrade("１２７.０.０.１"));
    }

    #[test]
    fn idn_and_ideographic_dot_canonicalization_matches_uts46() {
        let store = HstsStore::new();
        let headers = hsts_headers("max-age=3600; includeSubDomains");

        // Store Unicode IDN and match across Punycode, non-ASCII uppercase,
        // non-ASCII dot equivalents (U+3002, U+FF0E, U+FF61), ports, and subdomains.
        store.store_from_response("bücher.example", &headers);
        for equivalent in [
            "bücher.example",
            "BÜCHER.EXAMPLE",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.EXAMPLE:80",
            "bücher。example",
            "bücher．example",
            "bücher｡example",
            "bücher.example.",
            "bücher。example。",
            "sub.bücher.example",
            "sub。xn--bcher-kva．example｡",
        ] {
            assert!(
                store.should_upgrade(equivalent),
                "expected HSTS match for {equivalent}"
            );
        }

        // Reverse direction: store Punycode, match Unicode & uppercase, then evict via Unicode.
        let store2 = HstsStore::new();
        store2.store_from_response("xn--mnchen-3ya.de", &hsts_headers("max-age=3600"));
        assert!(store2.should_upgrade("münchen.de"));
        assert!(store2.should_upgrade("MÜNCHEN.DE"));
        assert!(store2.should_upgrade("MÜNCHEN。DE。"));
        store2.store_from_response("MÜNCHEN。DE", &hsts_headers("max-age=0"));
        assert!(!store2.should_upgrade("xn--mnchen-3ya.de"));
        assert!(!store2.should_upgrade("münchen.de"));

        // Invalid IDN / double or leading ideographic dots / control chars are rejected.
        let fresh = HstsStore::new();
        for invalid in [
            "。example.com",
            "example.com。。",
            "sub。。example.com",
            "example.com.。",
            "xn--invalid---.example",
            "ex\r\nample.com",
            "ex ample.com",
            "example.com\r\n",
            "\r\nexample.com",
            "\texample.com\n",
            " example.com ",
            "１２７.０.０.１:443",
        ] {
            fresh.store_from_response(invalid, &headers);
            assert!(!fresh.should_upgrade(invalid), "should reject {invalid:?}");
        }
        assert!(fresh.inner.state.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn exact_host_trailing_dot_symmetry_and_max_age_zero_eviction() {
        let store = HstsStore::new();

        // Store without trailing dot (no includeSubDomains) -> matches trailing dot.
        store.store_from_response("exact-a.example", &hsts_headers("max-age=3600"));
        assert!(store.should_upgrade("exact-a.example"));
        assert!(store.should_upgrade("exact-a.example."));
        assert!(store.should_upgrade("exact-a.example.:80"));
        assert!(store.should_upgrade("exact-a.example。"));
        assert!(!store.should_upgrade("sub.exact-a.example"));
        assert!(!store.should_upgrade("sub.exact-a.example."));

        // Evict via max-age=0 using the opposite (trailing-dot) spelling.
        store.store_from_response("exact-a.example.", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("exact-a.example"));
        assert!(!store.should_upgrade("exact-a.example."));

        // Store WITH trailing dot -> matches without trailing dot, evicted without trailing dot.
        store.store_from_response("exact-b.example.", &hsts_headers("max-age=3600"));
        assert!(store.should_upgrade("exact-b.example"));
        assert!(store.should_upgrade("exact-b.example."));
        assert!(store.should_upgrade("EXACT-B.EXAMPLE:80"));
        store.store_from_response("exact-b.example", &hsts_headers("max-age=0"));
        assert!(!store.should_upgrade("exact-b.example."));
        assert!(!store.should_upgrade("exact-b.example"));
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
        let dbg = format!("{:?}", store);
        assert!(dbg.contains("HstsStore"));
        assert!(store.should_upgrade("example.com"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_store_from_response_does_not_panic() {
        let store = HstsStore::new();

        let inner_clone = Arc::clone(&store.inner);
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.state.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err(), "thread should have panicked");

        store.store_from_response("example.com", &hsts_headers("max-age=3600"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_should_upgrade_returns_false() {
        let store = HstsStore::new();

        let inner_clone = Arc::clone(&store.inner);
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.state.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err());

        assert!(!store.should_upgrade("example.com"));
    }

    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn poisoned_lock_clear_does_not_panic() {
        let store = HstsStore::new();

        let inner_clone = Arc::clone(&store.inner);
        let result = std::thread::spawn(move || {
            let _guard = inner_clone.state.lock().unwrap();
            panic!("intentional panic to poison mutex");
        })
        .join();
        assert!(result.is_err());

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
        assert!(fresh.inner.state.lock().unwrap().entries.is_empty());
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

        store.store_from_response(
            "quoted.example",
            &hsts_headers(r#"ext="a\"; includeSubDomains; b\\"; max-age="\36\30""#),
        );
        assert!(store.should_upgrade("quoted.example"));
        assert!(!store.should_upgrade("sub.quoted.example"));

        store.store_from_response(
            "overflow.example",
            &hsts_headers("max-age=99999999999999999999999999999999"),
        );
        assert!(store.should_upgrade("overflow.example"));

        store.store_from_response(
            "overflow.example",
            &hsts_headers(r#"max-age="0"; includeSubDomains"#),
        );
        assert!(!store.should_upgrade("overflow.example"));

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

    #[test]
    fn mono_clock_controls_expiration_and_eviction() {
        with_virtual_clock(|clock, advance| {
            let store = HstsStore::<SystemClock>::with_clock(clock);
            let clone = store.clone();

            store.store_from_response(
                "example.com",
                &hsts_headers("max-age=60; includeSubDomains"),
            );
            store.store_from_response("long.example", &hsts_headers("max-age=300"));
            assert!(clone.should_upgrade("example.com"));
            assert!(clone.should_upgrade("sub.example.com"));
            assert!(clone.should_upgrade("long.example"));

            advance(Duration::from_secs(59));
            assert!(store.should_upgrade("example.com"));
            assert!(store.should_upgrade("sub.example.com"));

            // Strict boundary: active iff now < expires_at.
            advance(Duration::from_secs(1));
            assert!(!store.should_upgrade("example.com"));
            assert!(!store.should_upgrade("sub.example.com"));
            assert!(store.should_upgrade("long.example"));
        });
    }

    #[test]
    fn capacity_eviction_prunes_expired_before_evicting_soonest_expiry() {
        with_virtual_clock(|clock, advance| {
            let store = HstsStore::<SystemClock>::with_clock(clock);
            store.store_from_response("expired.example", &hsts_headers("max-age=5"));
            store.store_from_response("shortest.example", &hsts_headers("max-age=60"));
            for i in 0..1022 {
                store.store_from_response(
                    &format!("long-{i}.example"),
                    &hsts_headers("max-age=3600"),
                );
            }
            assert_eq!(store.inner.state.lock().unwrap().entries.len(), 1024);

            // Advance 10s: `expired.example` is expired, `shortest.example` still active.
            advance(Duration::from_secs(10));
            store.store_from_response("newest-1.example", &hsts_headers("max-age=3600"));
            assert_eq!(store.inner.state.lock().unwrap().entries.len(), 1024);
            assert!(!store.should_upgrade("expired.example"));
            assert!(store.should_upgrade("shortest.example"));
            assert!(store.should_upgrade("newest-1.example"));

            // All 1024 entries are now active: inserting one more evicts `shortest.example`.
            store.store_from_response("newest-2.example", &hsts_headers("max-age=3600"));
            assert_eq!(store.inner.state.lock().unwrap().entries.len(), 1024);
            assert!(!store.should_upgrade("shortest.example"));
            assert!(store.should_upgrade("newest-2.example"));
            assert!(store.should_upgrade("long-0.example"));
        });
    }

    #[test]
    fn pure_at_api_handles_duration_max_without_overflow() {
        let store = HstsStore::new();
        let t0 = MonoTime::ZERO;
        store.store_from_response_at(
            "max.example",
            &hsts_headers("max-age=18446744073709551615"),
            t0,
        );
        assert!(store.should_upgrade_at("max.example", t0));
        assert!(store.should_upgrade_at(
            "max.example",
            t0.saturating_add(Duration::from_secs(1_000_000))
        ));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn for_runtime_lazily_anchors_to_fake_runtime_outside_enter() {
        use crate::runtime::fake::FakeRuntime;

        // Constructing, querying misses, and recording non-storing responses
        // outside `FakeRuntime::enter` must not call `FakeRuntime::now()` or
        // anchor the lazy clock early.
        let runtime_store = HstsStore::for_runtime::<FakeRuntime>();
        let system_store = HstsStore::new();
        assert!(!runtime_store.is_system_clock());
        assert!(system_store.is_system_clock());
        assert!(!runtime_store.should_upgrade("example.com"));
        runtime_store.store_from_response("example.com", &HeaderMap::new());
        runtime_store.store_from_response("example.com", &hsts_headers("not-a-valid-sts"));
        runtime_store.store_from_response("127.0.0.1", &hsts_headers("max-age=60"));
        runtime_store.store_from_response("example.com", &hsts_headers("max-age=0"));

        system_store.store_from_response("sys.example", &hsts_headers("max-age=60"));

        FakeRuntime::enter(|rt| {
            let reads_before = rt.mono_reads();
            assert!(!runtime_store.should_upgrade("empty.example"));
            runtime_store.store_from_response("empty.example", &HeaderMap::new());
            runtime_store.store_from_response("empty.example", &hsts_headers("max-age=abc"));
            runtime_store.store_from_response("127.0.0.1", &hsts_headers("max-age=60"));
            runtime_store.store_from_response("empty.example", &hsts_headers("max-age=0"));
            assert_eq!(
                rt.mono_reads(),
                reads_before,
                "empty misses and missing/invalid/IP/max-age=0 stores must not read the clock"
            );

            runtime_store
                .store_from_response("rt.example", &hsts_headers("max-age=60; includeSubDomains"));

            let reads_after_store = rt.mono_reads();
            assert!(!runtime_store.should_upgrade("unrelated.example"));
            assert_eq!(
                rt.mono_reads(),
                reads_after_store,
                "non-matching HstsStore::should_upgrade must not read the clock"
            );

            rt.advance(Duration::from_secs(59));
            assert!(runtime_store.should_upgrade("rt.example"));
            assert!(runtime_store.should_upgrade("api.rt.example"));

            rt.advance(Duration::from_secs(1));
            assert!(!runtime_store.should_upgrade("rt.example"));
            assert!(!runtime_store.should_upgrade("api.rt.example"));

            // System-clock store is completely unaffected by virtual runtime jumps.
            rt.advance(Duration::from_secs(600));
            assert!(system_store.should_upgrade("sys.example"));
        });
    }

    #[test]
    fn max_matching_expiry_handles_asymmetric_expiry_and_multi_level_subdomains() {
        let store = HstsStore::new();
        let t0 = MonoTime::ZERO;

        // 1. Exact host expired (10s) while includeSubDomains parent is active (60s).
        store.store_from_response_at(
            "parent-active.example",
            &hsts_headers("max-age=60; includeSubDomains"),
            t0,
        );
        store.store_from_response_at("sub.parent-active.example", &hsts_headers("max-age=10"), t0);
        assert!(store.should_upgrade_at(
            "sub.parent-active.example",
            t0.plus(Duration::from_secs(20))
        ));
        assert!(!store.should_upgrade_at(
            "sub.parent-active.example",
            t0.plus(Duration::from_secs(60))
        ));

        // 2. Exact host active (60s) while includeSubDomains parent expired (10s).
        store.store_from_response_at(
            "parent-expired.example",
            &hsts_headers("max-age=10; includeSubDomains"),
            t0,
        );
        store.store_from_response_at(
            "sub.parent-expired.example",
            &hsts_headers("max-age=60"),
            t0,
        );
        assert!(store.should_upgrade_at(
            "sub.parent-expired.example",
            t0.plus(Duration::from_secs(20))
        ));
        assert!(!store.should_upgrade_at(
            "other.parent-expired.example",
            t0.plus(Duration::from_secs(20))
        ));

        // 3. Multi-level `a.b.c.example`: intermediate `b.c.example` omits
        //    includeSubDomains while grandparent `c.example` asserts it.
        store.store_from_response_at(
            "c.example",
            &hsts_headers("max-age=60; includeSubDomains"),
            t0,
        );
        store.store_from_response_at("b.c.example", &hsts_headers("max-age=10"), t0);
        assert!(store.should_upgrade_at("a.b.c.example", t0.plus(Duration::from_secs(20))));
        assert!(!store.should_upgrade_at("a.b.c.example", t0.plus(Duration::from_secs(60))));
    }

    #[test]
    fn should_upgrade_is_linearizable_across_concurrent_renewal() {
        use std::cell::{Cell, RefCell};

        thread_local! {
            static NOW: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
            static ON_READ: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
        }
        fn read_clock() -> MonoTime {
            let hook = ON_READ.with(|slot| slot.borrow_mut().take());
            if let Some(f) = hook {
                f();
            }
            NOW.with(Cell::get)
        }

        NOW.with(|c| c.set(MonoTime::ZERO));
        ON_READ.with(|slot| *slot.borrow_mut() = None);
        let store = HstsStore::with_clock(MonoClock::from_mono_fn(read_clock));
        store.store_from_response("renew.example", &hsts_headers("max-age=10"));

        // Simulate a concurrent renewal between the initial `max_matching_expiry`
        // read (seeing `T0 + 10s`) and `clock.now()` returning `T0 + 11s`:
        // Thread B renews `renew.example` at `T0 + 9s` to `T0 + 69s`, so at no
        // instant was the host expired. `should_upgrade` must NOT downgrade.
        let writer = store.clone();
        ON_READ.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(9))));
                writer.store_from_response("renew.example", &hsts_headers("max-age=60"));
                NOW.with(|c| c.set(MonoTime::ZERO.plus(Duration::from_secs(11))));
            }));
        });
        assert!(
            store.should_upgrade("renew.example"),
            "concurrent renewal before expiry must never cause an HSTS downgrade"
        );
    }

    #[cfg(all(not(target_arch = "wasm32"), not(miri), feature = "tokio"))]
    #[test]
    fn for_runtime_tokio_advances_under_paused_clock() {
        use crate::runtime::TokioRuntime;

        let store = HstsStore::for_runtime::<TokioRuntime>();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();

        rt.block_on(async {
            store.store_from_response(
                "paused.example",
                &hsts_headers("max-age=30; includeSubDomains"),
            );
            assert!(store.should_upgrade("paused.example"));
            assert!(store.should_upgrade("api.paused.example"));

            tokio::time::advance(Duration::from_secs(29)).await;
            assert!(store.should_upgrade("paused.example"));

            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(!store.should_upgrade("paused.example"));
            assert!(!store.should_upgrade("api.paused.example"));
        });
    }
}
