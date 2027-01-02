#![forbid(unsafe_code)]

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
use http::{HeaderMap, Method, StatusCode, Uri};

use crate::error::AioductError;

type RedirectFn = dyn Fn(&Uri, &Uri, StatusCode, &Method) -> RedirectAction + Send + Sync;

/// Controls how the client handles HTTP redirects.
///
/// Construct a policy with [`RedirectPolicy::none`],
/// [`RedirectPolicy::limited`], [`RedirectPolicy::custom`], or
/// [`RedirectPolicy::custom_with_max`]. [`Default`] follows up to 10 redirects
/// (`RedirectPolicy::limited(10)`).
#[derive(Clone)]
#[must_use = "a RedirectPolicy does nothing unless passed to HttpEngineBuilder::redirect_policy"]
pub struct RedirectPolicy {
    inner: RedirectPolicyInner,
}

#[derive(Clone)]
enum RedirectPolicyInner {
    None,
    Limited(usize),
    Custom(usize, Arc<RedirectFn>),
}

/// Decision returned by a redirect policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
pub enum RedirectAction {
    /// Follow the redirect.
    Follow,
    /// Stop and return the redirect response.
    Stop,
}

impl fmt::Debug for RedirectPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            RedirectPolicyInner::None => write!(f, "RedirectPolicy::None"),
            RedirectPolicyInner::Limited(n) => write!(f, "RedirectPolicy::Limited({n})"),
            RedirectPolicyInner::Custom(max, _) => write!(f, "RedirectPolicy::Custom(max={max})"),
        }
    }
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self::limited(10)
    }
}

impl RedirectPolicy {
    /// Create a policy that never follows redirects.
    pub fn none() -> Self {
        Self {
            inner: RedirectPolicyInner::None,
        }
    }

    /// Create a policy that follows up to `max` redirects.
    pub fn limited(max: usize) -> Self {
        Self {
            inner: RedirectPolicyInner::Limited(max),
        }
    }

    /// Create a policy using a custom decision function.
    ///
    /// The custom function is invoked for each redirect. The maximum number of
    /// redirects defaults to 10 (same as [`limited`](Self::limited)). Use
    /// [`custom_with_max`](Self::custom_with_max) to override.
    pub fn custom<F>(f: F) -> Self
    where
        F: Fn(&Uri, &Uri, StatusCode, &Method) -> RedirectAction + Send + Sync + 'static,
    {
        Self {
            inner: RedirectPolicyInner::Custom(10, Arc::new(f)),
        }
    }

    /// Create a custom policy with an explicit redirect limit.
    pub fn custom_with_max<F>(max: usize, f: F) -> Self
    where
        F: Fn(&Uri, &Uri, StatusCode, &Method) -> RedirectAction + Send + Sync + 'static,
    {
        Self {
            inner: RedirectPolicyInner::Custom(max, Arc::new(f)),
        }
    }

    pub(crate) fn is_none(&self) -> bool {
        matches!(self.inner, RedirectPolicyInner::None)
    }

    pub(crate) fn max_redirects(&self) -> usize {
        match &self.inner {
            RedirectPolicyInner::None => 0,
            RedirectPolicyInner::Limited(n) => *n,
            RedirectPolicyInner::Custom(max, _) => *max,
        }
    }

    pub(crate) fn check(
        &self,
        current: &Uri,
        next: &Uri,
        status: StatusCode,
        method: &Method,
    ) -> RedirectAction {
        match &self.inner {
            RedirectPolicyInner::None => RedirectAction::Stop,
            RedirectPolicyInner::Limited(_) => RedirectAction::Follow,
            RedirectPolicyInner::Custom(_, f) => f(current, next, status, method),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OriginScheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    scheme: OriginScheme,
    host: String,
    port: u16,
}

impl Origin {
    pub(crate) fn from_uri(uri: &Uri) -> Option<Self> {
        //= references/rfc/rfc6454.txt#section-4
        //# 1.  If the URI does not use a hierarchical element as a naming
        //#     authority (see [RFC3986], Section 3.2) or if the URI is not an
        //#     absolute URI, then generate a fresh globally unique identifier
        //#     and return that value.
        let raw_scheme = uri.scheme_str()?;
        let authority = uri.authority()?;
        let raw_host = authority.host();
        if raw_host.is_empty() {
            return None;
        }

        //= references/rfc/rfc6454.txt#section-4
        //# 2.  Let uri-scheme be the scheme component of the URI, converted to
        //#     lowercase.
        //#
        //# 3.  If the implementation doesn't support the protocol given by uri-
        //#     scheme, then generate a fresh globally unique identifier and
        //#     return that value.
        //
        //= references/rfc/rfc3986.txt#section-6.2.2.1
        //# When a URI uses components of the generic syntax, the component
        //# syntax equivalence rules always apply; namely, that the scheme and
        //# host are case-insensitive and therefore should be normalized to
        //# lowercase.
        let (scheme, default_port) = if raw_scheme.eq_ignore_ascii_case("http") {
            (OriginScheme::Http, 80)
        } else if raw_scheme.eq_ignore_ascii_case("https") {
            (OriginScheme::Https, 443)
        } else {
            return None;
        };

        //= references/rfc/rfc6454.txt#section-4
        //# 5.  Let uri-host be the host component of the URI, converted to lower
        //#     case (using the i;ascii-casemap collation defined in [RFC4790]).
        let unbracketed = raw_host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(raw_host);
        let host = unbracketed
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| raw_host.to_ascii_lowercase());

        //= references/rfc/rfc6454.txt#section-4
        //# 6.  If there is no port component of the URI:
        //#
        //#     1.  Let uri-port be the default port for the protocol given by
        //#         uri-scheme.
        //#
        //#     Otherwise:
        //#
        //#     2.  Let uri-port be the port component of the URI.
        //#
        //# 7.  Return the triple (uri-scheme, uri-host, uri-port).
        //
        //= references/rfc/rfc3986.txt#section-6.2.3
        //# Likewise, an
        //# explicit ":port", for which the port is empty or the default for the
        //# scheme, is equivalent to one where the port and its ":" delimiter are
        //# elided and thus should be removed by scheme-based normalization.
        //
        //= references/rfc/rfc9110.txt#section-4.3.1
        //# The "origin" for a given URI is the triple of scheme, host, and port
        //# after normalizing the scheme and host to lowercase and normalizing
        //# the port to remove any leading zeros.  If port is elided from the
        //# URI, the default port for that scheme is used.
        let endpoint = authority
            .as_str()
            .rsplit_once('@')
            .map_or_else(|| authority.as_str(), |(_, host_port)| host_port);
        let port = match authority.port_u16() {
            Some(port) => port,
            None if endpoint == raw_host => default_port,
            None => return None,
        };

        Some(Self { scheme, host, port })
    }
}

/// Compare two HTTP(S) URIs for same-origin equality per RFC 6454 Sections 4–5
/// and RFC 9110 Section 4.3.1.
///
/// Missing schemes, missing authorities, unsupported schemes, or malformed
/// ports produce opaque origins that never compare equal, even to themselves.
/// Trailing dots on DNS hostnames are preserved (never stripped) so distinct
/// web origins remain isolated.
//= references/rfc/rfc6454.txt#section-5
//# Two origins are "the same" if, and only if, they are identical.  In
//# particular:
//#
//# o  If the two origins are scheme/host/port triples, the two origins
//#    are the same if, and only if, they have identical schemes, hosts,
//#    and ports.
//#
//# o  An origin that is a globally unique identifier cannot be the same
//#    as an origin that is a scheme/host/port triple.
pub(crate) fn same_origin(a: &Uri, b: &Uri) -> bool {
    matches!(
        (Origin::from_uri(a), Origin::from_uri(b)),
        (Some(origin_a), Some(origin_b)) if origin_a == origin_b
    )
}

/// Returns `true` when `host` is a loopback hostname (`localhost`) or loopback
/// IP literal (`127.0.0.0/8`, `::1`, with or without IPv6 brackets).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Sticky redirect boundary state governing automatic credential behavior.
///
/// Carried across redirect chains and persisted into finalized request
/// snapshots so configured retries and 421 recoveries on a redirected hop
/// never regain credential privileges revoked when crossing an origin,
/// loopback, or scheme boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RedirectAuthContext {
    crossed_origin: bool,
    downgraded_from_https: bool,
    left_loopback: bool,
}

impl RedirectAuthContext {
    pub(crate) fn record_hop(&mut self, from_uri: &Uri, to_uri: &Uri) {
        if !same_origin(from_uri, to_uri) {
            self.crossed_origin = true;
        }
        let from_https = from_uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
        let to_https = to_uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));
        if from_https && !to_https {
            self.downgraded_from_https = true;
        }
        let from_loopback = from_uri.host().is_some_and(is_loopback_host);
        let to_loopback = to_uri.host().is_some_and(is_loopback_host);
        if !from_loopback || !to_loopback {
            self.left_loopback = true;
        }
    }

    pub(crate) const fn crossed_origin(self) -> bool {
        self.crossed_origin
    }

    pub(crate) const fn downgraded_from_https(self) -> bool {
        self.downgraded_from_https
    }

    pub(crate) const fn left_loopback(self) -> bool {
        self.left_loopback
    }
}

/// Strip credential and sensitive headers when following a cross-origin redirect.
pub(crate) fn strip_cross_origin_headers<'a>(
    headers: &mut HeaderMap,
    extra_sensitive: impl IntoIterator<Item = &'a HeaderName>,
) {
    headers.remove(AUTHORIZATION);
    headers.remove(COOKIE);
    headers.remove(PROXY_AUTHORIZATION);
    let sensitive_value_headers: Vec<_> = headers
        .iter()
        .filter(|(_, value)| value.is_sensitive())
        .map(|(name, _)| name.clone())
        .collect();
    for name in sensitive_value_headers {
        headers.remove(name);
    }
    for name in extra_sensitive {
        headers.remove(name);
    }
}

/// Format a `Referer` header value from `current_uri`, omitting any userinfo
/// component per RFC 9110 Section 4.2.4 and stripping the path cross-origin.
///
/// Returns `None` when `current_uri` lacks an absolute scheme or non-empty
/// host/port authority.
pub(crate) fn referer_header_value(current_uri: &Uri, is_same_origin: bool) -> Option<HeaderValue> {
    let scheme = current_uri.scheme_str()?;
    let authority = current_uri.authority()?;
    let endpoint = authority
        .as_str()
        .rsplit_once('@')
        .map_or_else(|| authority.as_str(), |(_, host_port)| host_port);
    if endpoint.is_empty() {
        return None;
    }
    let value = if is_same_origin {
        format!("{scheme}://{endpoint}{}", current_uri.path())
    } else {
        format!("{scheme}://{endpoint}")
    };
    HeaderValue::from_str(&value).ok()
}

fn location_authority_contains_userinfo(location: &str) -> bool {
    let trimmed = location.trim_matches([' ', '\t']);
    let after_slashes = if let Some(rest) = trimmed.strip_prefix("//") {
        Some(rest)
    } else if let Some((scheme, rest)) = trimmed.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        valid_scheme.then_some(rest)
    } else {
        None
    };
    after_slashes
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@'))
}

/// Resolve a `Location` header URI reference against `base` per RFC 3986
/// Section 5.2 and RFC 9110 Sections 4.2.4 and 10.2.2.
pub(crate) fn resolve_redirect(
    base: &Uri,
    location: &str,
    original_fragment: Option<&str>,
) -> Result<(Uri, Option<String>), AioductError> {
    base.scheme_str()
        .ok_or_else(|| AioductError::InvalidUrl("missing scheme in base".into()))?;
    base.authority()
        .ok_or_else(|| AioductError::InvalidUrl("missing authority in base".into()))?;

    // Strip RFC 9112 §5.1 optional whitespace symmetrically around the Location
    // field value, then reject any remaining ASCII control characters (including
    // CR, LF, embedded HTAB, NUL, DEL) before invoking `url::Url::join`, which
    // otherwise silently strips `\r`, `\n`, and `\t` per WHATWG URL parsing.
    let location = location.trim_matches([' ', '\t']);
    if location.bytes().any(|b| b.is_ascii_control()) {
        return Err(AioductError::InvalidUrl(
            "invalid redirect URL: must not contain ASCII control characters".into(),
        ));
    }

    //= references/rfc/rfc9110.txt#section-4.2.4
    //# Before making use of an "http" or "https" URI reference received from
    //# an untrusted source, a recipient SHOULD parse for userinfo and treat
    //# its presence as an error; it is likely being used to obscure the
    //# authority for the sake of phishing attacks.
    if location_authority_contains_userinfo(location) {
        return Err(AioductError::Redirect(
            "redirect target must not contain userinfo".into(),
        ));
    }

    //= references/rfc/rfc3986.txt#section-5.2.2
    //#       if defined(R.authority) then
    //#          T.authority = R.authority;
    //#          T.path      = remove_dot_segments(R.path);
    //#          T.query     = R.query;
    //#       else
    //#          if (R.path == "") then
    //#             T.path = Base.path;
    //#             if defined(R.query) then
    //#                T.query = R.query;
    //#             else
    //#                T.query = Base.query;
    //#             endif;
    //
    //= references/rfc/rfc3986.txt#section-5.2.3
    //# o  If the base URI has a defined authority component and an empty
    //#    path, then return a string consisting of "/" concatenated with the
    //#    reference's path; otherwise,
    //#
    //# o  return a string consisting of the reference's path component
    //#    appended to all but the last segment of the base URI's path (i.e.,
    //#    excluding any characters after the right-most "/" in the base URI
    //#    path, or excluding the entire base URI path if it does not contain
    //#    any "/" characters).
    //
    //= references/rfc/rfc3986.txt#section-5.2.4
    //# The pseudocode also refers to a "remove_dot_segments" routine for
    //# interpreting and removing the special "." and ".." complete path
    //# segments from a referenced path.  This is done after the path is
    //# extracted from a reference, whether or not the path was relative, in
    //# order to remove any invalid or extraneous dot-segments prior to
    //# forming the target URI.
    // Use url::Url for fragment-aware resolution. http::Uri strips fragments
    // per RFC 9110, so we pass the original fragment explicitly.
    let base_url =
        url::Url::parse(&base.to_string()).map_err(|e| AioductError::InvalidUrl(e.to_string()))?;
    let mut next = base_url
        .join(location)
        .map_err(|e| AioductError::InvalidUrl(format!("invalid redirect URL: {e}")))?;

    // Restrict the resolved target to http/https with a host. Without this, a
    // redirect to a non-http(s) absolute target (e.g. `ftp://host/path`) parses
    // into a valid `http::Uri` with an authority that dispatch then treats as
    // non-HTTPS and sends as cleartext HTTP to port 80.
    if !matches!(next.scheme(), "http" | "https") {
        return Err(AioductError::Redirect(format!(
            "redirect target scheme must be http or https, got `{}`",
            next.scheme()
        )));
    }
    if next.host_str().is_none_or(|h| h.is_empty()) {
        return Err(AioductError::Redirect(
            "redirect target must include a host".into(),
        ));
    }
    if !next.username().is_empty() || next.password().is_some() {
        return Err(AioductError::Redirect(
            "redirect target must not contain userinfo".into(),
        ));
    }

    //= references/rfc/rfc9110.txt#section-10.2.2
    //# If the Location value provided in a 3xx (Redirection) response does
    //# not have a fragment component, a user agent MUST process the
    //# redirection as if the value inherits the fragment component of the
    //# URI reference used to generate the target URI (i.e., the redirection
    //# inherits the original reference's fragment, if any).
    if next.fragment().is_none()
        && let Some(frag) = original_fragment
    {
        next.set_fragment(Some(frag));
    }

    let effective_fragment = next.fragment().map(|f| f.to_owned());
    next.set_fragment(None);
    let uri: Uri = next
        .as_str()
        .parse()
        .map_err(|e| AioductError::InvalidUrl(format!("invalid redirect URL: {e}")))?;
    Ok((uri, effective_fragment))
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use http::header::{HeaderName, HeaderValue};
    use http::{HeaderMap, Uri};

    use crate::error::AioductError;

    pub fn same_origin(a: &Uri, b: &Uri) -> bool {
        super::same_origin(a, b)
    }

    pub fn strip_cross_origin_headers<'a>(
        headers: &mut HeaderMap,
        extra_sensitive: impl IntoIterator<Item = &'a HeaderName>,
    ) {
        super::strip_cross_origin_headers(headers, extra_sensitive);
    }

    pub fn referer_header_value(current_uri: &Uri, is_same_origin: bool) -> Option<HeaderValue> {
        super::referer_header_value(current_uri, is_same_origin)
    }

    pub fn resolve_redirect(
        base: &Uri,
        location: &str,
        original_fragment: Option<&str>,
    ) -> Result<(Uri, Option<String>), AioductError> {
        super::resolve_redirect(base, location, original_fragment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_limited_10() {
        match RedirectPolicy::default().inner {
            RedirectPolicyInner::Limited(n) => assert_eq!(n, 10),
            _ => panic!("expected Limited"),
        }
    }

    #[test]
    fn none_max_redirects_zero() {
        assert_eq!(RedirectPolicy::none().max_redirects(), 0);
    }

    #[test]
    fn limited_max_redirects() {
        assert_eq!(RedirectPolicy::limited(5).max_redirects(), 5);
    }

    #[test]
    fn custom_max_redirects_is_default_10() {
        let policy = RedirectPolicy::custom(|_, _, _, _| RedirectAction::Follow);
        assert_eq!(policy.max_redirects(), 10);
    }

    #[test]
    fn custom_with_max_redirects() {
        let policy = RedirectPolicy::custom_with_max(50, |_, _, _, _| RedirectAction::Follow);
        assert_eq!(policy.max_redirects(), 50);
    }

    #[test]
    fn none_check_always_stops() {
        let from: Uri = "http://a.com".parse().unwrap();
        let to: Uri = "http://b.com".parse().unwrap();
        let action =
            RedirectPolicy::none().check(&from, &to, StatusCode::MOVED_PERMANENTLY, &Method::GET);
        assert_eq!(action, RedirectAction::Stop);
    }

    #[test]
    fn limited_check_always_follows() {
        let from: Uri = "http://a.com".parse().unwrap();
        let to: Uri = "http://b.com".parse().unwrap();
        let action = RedirectPolicy::limited(5).check(&from, &to, StatusCode::FOUND, &Method::GET);
        assert_eq!(action, RedirectAction::Follow);
    }

    #[test]
    fn custom_check_delegates() {
        let policy = RedirectPolicy::custom(|_, _, status, _| {
            if status == StatusCode::MOVED_PERMANENTLY {
                RedirectAction::Follow
            } else {
                RedirectAction::Stop
            }
        });
        let from: Uri = "http://a.com".parse().unwrap();
        let to: Uri = "http://b.com".parse().unwrap();
        assert_eq!(
            policy.check(&from, &to, StatusCode::MOVED_PERMANENTLY, &Method::GET),
            RedirectAction::Follow
        );
        assert_eq!(
            policy.check(&from, &to, StatusCode::FOUND, &Method::GET),
            RedirectAction::Stop
        );
    }

    #[test]
    fn debug_formatting() {
        assert_eq!(
            format!("{:?}", RedirectPolicy::none()),
            "RedirectPolicy::None"
        );
        assert_eq!(
            format!("{:?}", RedirectPolicy::limited(3)),
            "RedirectPolicy::Limited(3)"
        );
        let custom = RedirectPolicy::custom(|_, _, _, _| RedirectAction::Follow);
        assert_eq!(format!("{custom:?}"), "RedirectPolicy::Custom(max=10)");
    }

    //= references/rfc/rfc6454.txt#section-4
    //= type=test
    //# 1.  If the URI does not use a hierarchical element as a naming
    //#     authority (see [RFC3986], Section 3.2) or if the URI is not an
    //#     absolute URI, then generate a fresh globally unique identifier
    //#     and return that value.
    //
    //= references/rfc/rfc6454.txt#section-4
    //= type=test
    //# 2.  Let uri-scheme be the scheme component of the URI, converted to
    //#     lowercase.
    //#
    //# 3.  If the implementation doesn't support the protocol given by uri-
    //#     scheme, then generate a fresh globally unique identifier and
    //#     return that value.
    //
    //= references/rfc/rfc6454.txt#section-4
    //= type=test
    //# 5.  Let uri-host be the host component of the URI, converted to lower
    //#     case (using the i;ascii-casemap collation defined in [RFC4790]).
    //
    //= references/rfc/rfc6454.txt#section-4
    //= type=test
    //# 6.  If there is no port component of the URI:
    //#
    //#     1.  Let uri-port be the default port for the protocol given by
    //#         uri-scheme.
    //#
    //#     Otherwise:
    //#
    //#     2.  Let uri-port be the port component of the URI.
    //#
    //# 7.  Return the triple (uri-scheme, uri-host, uri-port).
    //
    //= references/rfc/rfc6454.txt#section-5
    //= type=test
    //# Two origins are "the same" if, and only if, they are identical.  In
    //# particular:
    //#
    //# o  If the two origins are scheme/host/port triples, the two origins
    //#    are the same if, and only if, they have identical schemes, hosts,
    //#    and ports.
    //#
    //# o  An origin that is a globally unique identifier cannot be the same
    //#    as an origin that is a scheme/host/port triple.
    //
    //= references/rfc/rfc3986.txt#section-6.2.2.1
    //= type=test
    //# When a URI uses components of the generic syntax, the component
    //# syntax equivalence rules always apply; namely, that the scheme and
    //# host are case-insensitive and therefore should be normalized to
    //# lowercase.
    //
    //= references/rfc/rfc3986.txt#section-6.2.3
    //= type=test
    //# Likewise, an
    //# explicit ":port", for which the port is empty or the default for the
    //# scheme, is equivalent to one where the port and its ":" delimiter are
    //# elided and thus should be removed by scheme-based normalization.
    //
    //= references/rfc/rfc9110.txt#section-4.3.1
    //= type=test
    //# The "origin" for a given URI is the triple of scheme, host, and port
    //# after normalizing the scheme and host to lowercase and normalizing
    //# the port to remove any leading zeros.  If port is elided from the
    //# URI, the default port for that scheme is used.
    #[test]
    fn same_origin_matches_rfc6454_normalization_and_isolation_rules() {
        // Equivalent origins: case-insensitive scheme & host, default port,
        // leading-zero port normalization, and canonical IPv6 compression.
        for (a, b) in [
            ("http://example.com/a", "http://example.com:80/b"),
            ("http://example.com:0080/a", "http://example.com/b"),
            ("HTTP://EXAMPLE.COM/a", "http://example.com:80/b"),
            ("HtTpS://Example.Com/a", "https://example.com:443/b"),
            ("http://[0:0:0:0:0:0:0:1]/a", "http://[::1]:80/b"),
            ("https://[2001:0DB8::1]:443/a", "https://[2001:db8::1]/b"),
        ] {
            let ua: Uri = a.parse().unwrap();
            let ub: Uri = b.parse().unwrap();
            assert!(same_origin(&ua, &ub), "expected same origin: {a} vs {b}");
        }

        // Distinct origins: scheme, host, trailing dot, port, malformed port,
        // relative URI, or unsupported scheme (opaque origins never match).
        for (a, b) in [
            ("http://example.com/", "https://example.com/"),
            ("http://example.com/", "http://example.com:8080/"),
            ("https://example.com:80/", "http://example.com:80/"),
            ("https://example.com/", "https://www.example.com/"),
            ("https://example.com/", "https://example.com./"),
            ("http://example.com:99999/", "http://example.com/"),
            ("http://example.com:/", "http://example.com/"),
            ("/relative/a", "/relative/a"),
            ("ftp://example.com/a", "ftp://example.com/a"),
        ] {
            let ua: Uri = a.parse().unwrap();
            let ub: Uri = b.parse().unwrap();
            assert!(
                !same_origin(&ua, &ub),
                "expected different origins: {a} vs {b}"
            );
        }
    }

    #[test]
    fn strip_cross_origin_headers_removes_credentials_and_keeps_non_sensitive_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
        headers.insert(COOKIE, HeaderValue::from_static("sid=1"));
        headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic dTpz"));
        headers.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("https://app.example"),
        );
        let mut marked = HeaderValue::from_static("hidden");
        marked.set_sensitive(true);
        headers.insert(HeaderName::from_static("x-marked-secret"), marked);
        headers.insert(
            HeaderName::from_static("x-configured-secret"),
            HeaderValue::from_static("cfg"),
        );
        headers.insert(
            HeaderName::from_static("x-public"),
            HeaderValue::from_static("keep"),
        );

        strip_cross_origin_headers(
            &mut headers,
            &[HeaderName::from_static("x-configured-secret")],
        );

        assert!(!headers.contains_key(AUTHORIZATION));
        assert!(!headers.contains_key(COOKIE));
        assert!(!headers.contains_key(PROXY_AUTHORIZATION));
        assert!(!headers.contains_key("x-marked-secret"));
        assert!(!headers.contains_key("x-configured-secret"));
        assert_eq!(
            headers.get(http::header::ORIGIN).unwrap(),
            "https://app.example"
        );
        assert_eq!(headers.get("x-public").unwrap(), "keep");
    }

    //= references/rfc/rfc9110.txt#section-4.2.4
    //= type=test
    //# Before making use of an "http" or "https" URI reference received from
    //# an untrusted source, a recipient SHOULD parse for userinfo and treat
    //# its presence as an error; it is likely being used to obscure the
    //# authority for the sake of phishing attacks.
    #[test]
    fn resolve_redirect_rejects_userinfo_and_referer_strips_it() {
        let base: Uri = "https://origin.example/dir/page".parse().unwrap();
        let secret = String::from_utf8(vec![b's', b'3', b'c']).unwrap();
        for location in [
            format!("https://trusted.example:{secret}@evil.example/path"),
            "https://user@evil.example/path".to_owned(),
            format!("https://:{secret}@evil.example/path"),
            "https://@evil.example/path".to_owned(),
            format!("//user:{secret}@evil.example/path"),
        ] {
            let err = resolve_redirect(&base, &location, None).unwrap_err();
            assert!(
                matches!(err, AioductError::Redirect(ref msg) if msg.contains("userinfo")),
                "expected userinfo rejection for {location}, got {err:?}"
            );
            assert!(!err.to_string().contains(&secret));
        }

        // Base URI carrying userinfo must not propagate userinfo across relative redirects.
        let base_with_userinfo: Uri = format!("https://user:{secret}@origin.example/old")
            .parse()
            .unwrap();
        assert!(resolve_redirect(&base_with_userinfo, "/next", None).is_err());

        // '@' in path or query is NOT userinfo and remains valid.
        let (path_at, _) = resolve_redirect(&base, "/@handle/profile", None).unwrap();
        assert_eq!(
            path_at.to_string(),
            "https://origin.example/@handle/profile"
        );
        let (query_at, _) = resolve_redirect(&base, "/search?email=a@b.example", None).unwrap();
        assert_eq!(
            query_at.to_string(),
            "https://origin.example/search?email=a@b.example"
        );

        // Referer formatting never emits userinfo and returns None for
        // scheme-less or authority-less URIs.
        let same = referer_header_value(&base_with_userinfo, true).unwrap();
        assert_eq!(same.to_str().unwrap(), "https://origin.example/old");
        let cross = referer_header_value(&base_with_userinfo, false).unwrap();
        assert_eq!(cross.to_str().unwrap(), "https://origin.example");
        for relative in ["/relative/path", "//admin@evil.example/takeover"] {
            let uri: Uri = relative.parse().unwrap();
            assert!(referer_header_value(&uri, true).is_none(), "{relative}");
            assert!(referer_header_value(&uri, false).is_none(), "{relative}");
        }
    }

    //= references/rfc/rfc3986.txt#section-5.2.2
    //= type=test
    //#       if defined(R.authority) then
    //#          T.authority = R.authority;
    //#          T.path      = remove_dot_segments(R.path);
    //#          T.query     = R.query;
    //#       else
    //#          if (R.path == "") then
    //#             T.path = Base.path;
    //#             if defined(R.query) then
    //#                T.query = R.query;
    //#             else
    //#                T.query = Base.query;
    //#             endif;
    //
    //= references/rfc/rfc3986.txt#section-5.2.3
    //= type=test
    //# o  If the base URI has a defined authority component and an empty
    //#    path, then return a string consisting of "/" concatenated with the
    //#    reference's path; otherwise,
    //#
    //# o  return a string consisting of the reference's path component
    //#    appended to all but the last segment of the base URI's path (i.e.,
    //#    excluding any characters after the right-most "/" in the base URI
    //#    path, or excluding the entire base URI path if it does not contain
    //#    any "/" characters).
    //
    //= references/rfc/rfc3986.txt#section-5.2.4
    //= type=test
    //# The pseudocode also refers to a "remove_dot_segments" routine for
    //# interpreting and removing the special "." and ".." complete path
    //# segments from a referenced path.  This is done after the path is
    //# extracted from a reference, whether or not the path was relative, in
    //# order to remove any invalid or extraneous dot-segments prior to
    //# forming the target URI.
    #[test]
    fn resolve_redirect_follows_rfc3986_relative_resolution_and_dot_segments() {
        let base: Uri = "http://a.example/b/c/d;p?q".parse().unwrap();
        for (location, expected) in [
            ("g", "http://a.example/b/c/g"),
            ("./g", "http://a.example/b/c/g"),
            ("g/", "http://a.example/b/c/g/"),
            ("/g", "http://a.example/g"),
            ("//g.example/x/../y", "http://g.example/y"),
            ("?y", "http://a.example/b/c/d;p?y"),
            ("", "http://a.example/b/c/d;p?q"),
            ("../g", "http://a.example/b/g"),
            ("../../g", "http://a.example/g"),
            ("../../../g", "http://a.example/g"),
            ("/a/b/c/./../../g", "http://a.example/a/g"),
            ("http://a.example/a/b/c/./../../g", "http://a.example/a/g"),
            ("g?y/../x", "http://a.example/b/c/g?y/../x"),
        ] {
            let (resolved, _) = resolve_redirect(&base, location, None).unwrap();
            assert_eq!(resolved.to_string(), expected, "location={location}");
        }

        // RFC 3986 Section 5.2.3: defined authority with empty path merges with leading "/".
        let empty_path_base: Uri = "https://a.example".parse().unwrap();
        let (merged, _) = resolve_redirect(&empty_path_base, "rel/path", None).unwrap();
        assert_eq!(merged.to_string(), "https://a.example/rel/path");

        // Uncompressed IPv6 relative redirect stays same-origin after url::Url canonicalization.
        let ipv6_base: Uri = "http://[0:0:0:0:0:0:0:1]:8080/start".parse().unwrap();
        let (ipv6_next, _) = resolve_redirect(&ipv6_base, "/next", None).unwrap();
        assert!(same_origin(&ipv6_base, &ipv6_next));
    }

    #[test]
    fn resolve_redirect_rejects_ascii_control_characters() {
        let base: Uri = "https://origin.example/dir/page".parse().unwrap();
        for location in [
            "/a\r\nX-Injected: 1",
            "/a\nb",
            "/a\rb",
            "/a\tb",
            "/a\0b",
            "/a\x1fb",
            "/a\x7fb",
            "https://ex\r\nample.com/next",
            "https://ex\tample.com/next",
            "\r\nhttps://origin.example/next",
            "https://origin.example/next\r\n",
        ] {
            let err = resolve_redirect(&base, location, None).unwrap_err();
            assert!(
                matches!(err, AioductError::InvalidUrl(_)),
                "expected InvalidUrl for {location:?}, got {err:?}"
            );
        }

        // RFC 9112 §5.1 surrounding OWS (SP / HTAB) is accepted symmetrically.
        for ows_location in [
            " https://origin.example/next ",
            "\thttps://origin.example/next\t",
            " \t/relative/next\t ",
        ] {
            let (resolved, _) = resolve_redirect(&base, ows_location, None).unwrap();
            assert!(
                resolved.path().ends_with("/next"),
                "expected OWS-trimmed Location to resolve: {ows_location:?} -> {resolved}"
            );
        }
    }

    #[test]
    fn redirect_auth_context_is_sticky_across_cross_origin_and_downgrade_hops() {
        let mut ctx = RedirectAuthContext::default();
        assert!(!ctx.crossed_origin());
        assert!(!ctx.downgraded_from_https());

        // Same-origin (including RFC 6454 host case and default port normalization) leaves both false.
        ctx.record_hop(
            &"https://EXAMPLE.COM:443/a".parse().unwrap(),
            &"https://example.com/b".parse().unwrap(),
        );
        assert!(!ctx.crossed_origin());
        assert!(!ctx.downgraded_from_https());

        // Cross-origin HTTPS->HTTPS sets crossed_origin and remains sticky across
        // subsequent same-origin and bounce-back hops.
        ctx.record_hop(
            &"https://example.com/b".parse().unwrap(),
            &"https://other.example/c".parse().unwrap(),
        );
        assert!(ctx.crossed_origin());
        assert!(!ctx.downgraded_from_https());

        ctx.record_hop(
            &"https://other.example/c".parse().unwrap(),
            &"https://other.example/d".parse().unwrap(),
        );
        ctx.record_hop(
            &"https://other.example/d".parse().unwrap(),
            &"https://example.com/e".parse().unwrap(),
        );
        assert!(ctx.crossed_origin());
        assert!(!ctx.downgraded_from_https());

        // HTTPS->HTTP sets both flags and remains sticky even after redirecting back to HTTPS.
        let mut downgrade = RedirectAuthContext::default();
        downgrade.record_hop(
            &"https://example.com/start".parse().unwrap(),
            &"http://127.0.0.1:8080/downgraded".parse().unwrap(),
        );
        assert!(downgrade.crossed_origin());
        assert!(downgrade.downgraded_from_https());

        downgrade.record_hop(
            &"http://127.0.0.1:8080/downgraded".parse().unwrap(),
            &"https://example.com/back".parse().unwrap(),
        );
        assert!(downgrade.crossed_origin());
        assert!(downgrade.downgraded_from_https());

        // HTTP->HTTPS upgrade crosses origin without setting downgraded_from_https.
        let mut upgrade = RedirectAuthContext::default();
        upgrade.record_hop(
            &"http://example.com/start".parse().unwrap(),
            &"https://example.com/upgraded".parse().unwrap(),
        );
        assert!(upgrade.crossed_origin());
        assert!(!upgrade.downgraded_from_https());
        assert!(upgrade.left_loopback());

        // Loopback-to-loopback HTTP keeps left_loopback false while marking crossed_origin.
        let mut loopback_only = RedirectAuthContext::default();
        loopback_only.record_hop(
            &"http://127.0.0.1:8080/a".parse().unwrap(),
            &"http://localhost:8081/b".parse().unwrap(),
        );
        assert!(loopback_only.crossed_origin());
        assert!(!loopback_only.downgraded_from_https());
        assert!(!loopback_only.left_loopback());

        // Traversing any non-loopback host permanently marks left_loopback, even if
        // a later hop returns to loopback.
        loopback_only.record_hop(
            &"http://localhost:8081/b".parse().unwrap(),
            &"http://evil.example/mid".parse().unwrap(),
        );
        loopback_only.record_hop(
            &"http://evil.example/mid".parse().unwrap(),
            &"http://127.0.0.1:8080/admin".parse().unwrap(),
        );
        assert!(loopback_only.left_loopback());
        assert!(!loopback_only.downgraded_from_https());
    }
}
