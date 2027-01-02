use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use http::header::{COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderValue};

use crate::core::time::UnixTime;

mod date;
mod matching;
mod parse;

use matching::{canonicalize_host, domain_matches, is_same_site, path_matches};
#[cfg(test)]
use parse::parse_set_cookie;
pub(crate) use parse::parse_set_cookie_at;

#[cfg(test)]
use date::{compute_unix_time, parse_cookie_date};
#[cfg(test)]
use matching::{default_cookie_path, is_ip_address, is_public_suffix};

/// The `SameSite` attribute for cookies (RFC 6265bis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SameSite {
    /// Cookie is only sent in first-party context.
    Strict,
    /// Cookie is sent with top-level navigations and third-party GET requests.
    Lax,
    /// Cookie is always sent (requires Secure).
    None,
}

/// A parsed HTTP cookie.
#[derive(Clone, Debug)]
pub struct Cookie {
    name: String,
    value: String,
    domain: Option<String>,
    path: String,
    secure: bool,
    http_only: bool,
    same_site: Option<SameSite>,
    expired: bool,
    expires_at: Option<UnixTime>,
    host_only: bool,
    creation_order: u64,
}

impl Cookie {
    /// Returns the cookie name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the cookie value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Returns the cookie domain, if set.
    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    /// Returns the cookie path.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns whether this cookie requires a secure (HTTPS) connection.
    pub fn secure(&self) -> bool {
        self.secure
    }

    /// Returns whether this cookie is HTTP-only (not accessible to scripts).
    pub fn http_only(&self) -> bool {
        self.http_only
    }

    /// Returns the SameSite attribute, if set.
    pub fn same_site(&self) -> Option<&SameSite> {
        self.same_site.as_ref()
    }
}

#[derive(Default)]
struct CookieJarInner {
    by_domain: HashMap<String, Vec<Cookie>>,
    next_creation_order: u64,
}

impl CookieJarInner {
    /// Evict all expired cookies per RFC 6265 §5.3.
    //= references/rfc/rfc6265.txt#section-5.3
    //# The user agent MUST evict all expired cookies from the cookie store
    //# if, at any time, an expired cookie exists in the cookie store.
    fn evict_expired(&mut self, now: UnixTime) {
        self.by_domain.retain(|_, cookies| {
            cookies.retain(|c| !c.expires_at.is_some_and(|exp| exp <= now));
            !cookies.is_empty()
        });
    }
}

/// Thread-safe cookie storage for automatic cookie handling.
#[derive(Clone, Default)]
pub struct CookieJar {
    inner: Arc<Mutex<CookieJarInner>>,
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieJar").finish()
    }
}

impl CookieJar {
    /// Create an empty cookie jar.
    pub fn new() -> Self {
        Self::default()
    }

    /// Extract and store cookies from response `Set-Cookie` headers.
    ///
    /// Enforces RFC 6265 §5.3 Step 5 public-suffix rejection using the Mozilla
    /// Public Suffix List (both ICANN and private sections, plus unlisted
    /// single-label domains) and keeps IP-literal cookies strictly host-only.
    ///
    /// Standalone calls sample `std::time::SystemTime::now()` to evaluate
    /// cookie expiration; client-managed requests use the runtime wall clock.
    pub fn store_from_response(&self, domain: &str, request_path: &str, headers: &HeaderMap) {
        self.store_from_response_at(
            domain,
            request_path,
            headers,
            UnixTime::from_system_time_saturating(SystemTime::now()),
        );
    }

    pub(crate) fn store_from_response_at(
        &self,
        domain: &str,
        request_path: &str,
        headers: &HeaderMap,
        now: UnixTime,
    ) {
        let Ok(mut jar_guard) = self.inner.lock() else {
            return;
        };
        let jar = &mut *jar_guard;

        jar.evict_expired(now);

        let canonical_domain = canonicalize_host(domain);
        for value in headers.get_all(SET_COOKIE) {
            if let Ok(s) = value.to_str()
                && let Some(mut cookie) =
                    parse_set_cookie_at(s, &canonical_domain, request_path, now)
            {
                let effective_domain = cookie
                    .domain
                    .clone()
                    .unwrap_or_else(|| canonical_domain.as_ref().to_owned());

                if cookie.expired {
                    if let Some(cookies) = jar.by_domain.get_mut(&effective_domain) {
                        cookies.retain(|c| {
                            !(c.name == cookie.name
                                && c.domain == cookie.domain
                                && c.path == cookie.path)
                        });
                        if cookies.is_empty() {
                            jar.by_domain.remove(&effective_domain);
                        }
                    }
                } else {
                    let cookies = jar.by_domain.entry(effective_domain).or_default();
                    if let Some(existing) = cookies.iter_mut().find(|c| {
                        c.name == cookie.name && c.domain == cookie.domain && c.path == cookie.path
                    }) {
                        //= references/rfc/rfc6265.txt#section-5.3
                        //# 3.  Update the creation-time of the newly created cookie to
                        //#     match the creation-time of the old-cookie.
                        //#
                        //# 4.  Remove the old-cookie from the cookie store.
                        cookie.creation_order = existing.creation_order;
                        *existing = cookie;
                    } else {
                        jar.next_creation_order = jar.next_creation_order.wrapping_add(1);
                        cookie.creation_order = jar.next_creation_order;
                        cookies.push(cookie);
                    }
                }
            }
        }
    }

    /// Add stored cookies to outgoing request headers.
    ///
    /// `site_for_cookies` is the host of the site that initiated the request
    /// (e.g. the original URL before redirects). When `Some`, SameSite enforcement
    /// is applied: `Strict`, `Lax`, and cookies without a SameSite attribute
    /// (defaulting to Lax per RFC 6265bis) are excluded on cross-site requests.
    /// Only `SameSite=None` cookies pass through. When `None`, SameSite is not
    /// enforced (useful for first-party same-site requests or backward compat).
    ///
    /// Note: this implementation treats ALL cross-site requests as "unsafe" — there
    /// is no concept of top-level navigation, so `SameSite=Lax` cookies are never
    /// sent cross-site. Same-site detection compares registrable domains (eTLD+1)
    /// using the Mozilla Public Suffix List (both ICANN and private sections),
    /// while IP literals and bare public suffixes are only same-site with
    /// themselves.
    ///
    /// Standalone calls sample `std::time::SystemTime::now()` to evict expired
    /// cookies; client-managed requests use the runtime wall clock.
    pub fn apply_to_request(
        &self,
        domain: &str,
        is_secure: bool,
        request_path: &str,
        site_for_cookies: Option<&str>,
        headers: &mut HeaderMap,
    ) {
        let _ = self.apply_to_request_tracking_at(
            domain,
            is_secure,
            request_path,
            site_for_cookies,
            headers,
            UnixTime::from_system_time_saturating(SystemTime::now()),
        );
    }

    pub(crate) fn apply_to_request_tracking_at(
        &self,
        domain: &str,
        is_secure: bool,
        request_path: &str,
        site_for_cookies: Option<&str>,
        headers: &mut HeaderMap,
        now: UnixTime,
    ) -> Option<HeaderValue> {
        let Ok(mut jar) = self.inner.lock() else {
            return None;
        };

        jar.evict_expired(now);

        let canonical_domain = canonicalize_host(domain);
        let is_cross_site =
            site_for_cookies.is_some_and(|site| !is_same_site(&canonical_domain, site));

        let mut matching_cookies = Vec::new();

        //= references/rfc/rfc6265.txt#section-5.4
        //# 1.  Let cookie-list be the set of cookies from the cookie store that
        //#     meets all of the following requirements:
        //#
        //#     *  Either:
        //#
        //#           The cookie's host-only-flag is true and the canonicalized
        //#           request-host is identical to the cookie's domain.
        //#
        //#        Or:
        //#
        //#           The cookie's host-only-flag is false and the canonicalized
        //#           request-host domain-matches the cookie's domain.
        //#
        //#     *  The request-uri's path path-matches the cookie's path.
        //#
        //#     *  If the cookie's secure-only-flag is true, then the request-
        //#        uri's scheme must denote a "secure" protocol (as defined by
        //#        the user agent).
        for (stored_domain, cookies) in &jar.by_domain {
            for c in cookies {
                let cookie_domain = c.domain.as_deref().unwrap_or(stored_domain);
                if c.host_only {
                    if !canonical_domain.eq_ignore_ascii_case(cookie_domain) {
                        continue;
                    }
                } else if !domain_matches(&canonical_domain, cookie_domain) {
                    continue;
                }
                if c.secure && !is_secure {
                    continue;
                }
                if !path_matches(request_path, &c.path) {
                    continue;
                }
                if is_cross_site && c.same_site != Some(SameSite::None) {
                    continue;
                }
                matching_cookies.push(c);
            }
        }

        if matching_cookies.is_empty() {
            return None;
        }

        //= references/rfc/rfc6265.txt#section-5.4
        //# 2.  The user agent SHOULD sort the cookie-list in the following
        //#     order:
        //#
        //#     *  Cookies with longer paths are listed before cookies with
        //#        shorter paths.
        //#
        //#     *  Among cookies that have equal-length path fields, cookies with
        //#        earlier creation-times are listed before cookies with later
        //#        creation-times.
        matching_cookies.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.creation_order.cmp(&b.creation_order))
        });

        //= references/rfc/rfc6265.txt#section-5.4
        //# 4.  Serialize the cookie-list into a cookie-string by processing each
        //#     cookie in the cookie-list in order:
        //#
        //#     1.  Output the cookie's name, the %x3D ("=") character, and the
        //#         cookie's value.
        //#
        //#     2.  If there is an unprocessed cookie in the cookie-list, output
        //#         the characters %x3B and %x20 ("; ").
        let cookie_header: String = matching_cookies
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");

        //= references/rfc/rfc6265.txt#section-5.4
        //# When the user agent generates an HTTP request, the user agent MUST
        //# NOT attach more than one Cookie header field.
        let value = cookie_header.parse::<HeaderValue>().ok()?;
        let existing_parts: Vec<&str> = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.trim_matches([' ', '\t']))
            .filter(|s| !s.is_empty())
            .collect();
        if existing_parts.is_empty() {
            headers.insert(COOKIE, value.clone());
        } else {
            let merged = format!("{}; {}", existing_parts.join("; "), cookie_header);
            if let Ok(merged_value) = merged.parse() {
                headers.insert(COOKIE, merged_value);
            }
        }
        Some(value)
    }

    /// Remove all stored cookies.
    pub fn clear(&self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        inner.by_domain.clear();
        inner.next_creation_order = 0;
    }

    /// Return all stored non-expired cookies.
    ///
    /// Samples `std::time::SystemTime::now()` to evict expired cookies before
    /// returning the remaining entries.
    pub fn cookies(&self) -> Vec<Cookie> {
        self.cookies_at(UnixTime::from_system_time_saturating(SystemTime::now()))
    }

    fn cookies_at(&self, now: UnixTime) -> Vec<Cookie> {
        let Ok(mut jar) = self.inner.lock() else {
            return Vec::new();
        };
        jar.evict_expired(now);
        jar.by_domain.values().flatten().cloned().collect()
    }
}

#[cfg(test)]
mod tests;
