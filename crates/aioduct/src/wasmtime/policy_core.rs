#![forbid(unsafe_code)]

use http::header::{AUTHORIZATION, CONTENT_LENGTH, COOKIE, HeaderName, PROXY_AUTHORIZATION};
use http::{HeaderMap, Uri};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OriginRejection {
    InvalidOrigin(String),
    UnsupportedScheme(String),
    MissingAuthority,
    OriginMustNotContainPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    pub(crate) fn parse_policy_origin(origin: &str) -> Result<(Self, Uri), OriginRejection> {
        let uri: Uri = origin
            .parse()
            .map_err(|error| OriginRejection::InvalidOrigin(format!("{error}")))?;
        if let Some(path_and_query) = uri.path_and_query()
            && path_and_query.as_str() != "/"
        {
            return Err(OriginRejection::OriginMustNotContainPath);
        }
        let parsed = Self::from_uri(&uri)?;
        let canonical = origin_uri(&uri, &parsed.scheme)?;
        Ok((parsed, canonical))
    }

    pub(crate) fn from_uri(uri: &Uri) -> Result<Self, OriginRejection> {
        let raw_scheme = uri
            .scheme_str()
            .ok_or_else(|| OriginRejection::InvalidOrigin("missing scheme".into()))?;
        let (scheme, default_port) = match raw_scheme {
            value if value.eq_ignore_ascii_case("http") => ("http", 80),
            value if value.eq_ignore_ascii_case("https") => ("https", 443),
            other => return Err(OriginRejection::UnsupportedScheme(other.into())),
        };
        let authority = uri.authority().ok_or(OriginRejection::MissingAuthority)?;
        //= references/rfc/rfc9110.txt#section-4.2.4
        //# A sender MUST NOT generate the userinfo subcomponent (and its "@"
        //# delimiter) when an "http" or "https" URI reference is generated
        //# within a message as a target URI or field value.
        if authority.as_str().contains('@') {
            return Err(OriginRejection::InvalidOrigin(
                "origin authority must not contain userinfo".into(),
            ));
        }
        if authority.host().is_empty() {
            return Err(OriginRejection::InvalidOrigin(
                "origin authority must have a host".into(),
            ));
        }
        let port = match authority.port_u16() {
            Some(port) => port,
            None if authority.as_str() != authority.host() => {
                return Err(OriginRejection::InvalidOrigin(format!(
                    "invalid port in authority `{authority}`"
                )));
            }
            None => default_port,
        };
        Ok(Self {
            scheme: scheme.into(),
            host: authority.host().to_ascii_lowercase(),
            port,
        })
    }
}

pub(crate) fn origin_uri(uri: &Uri, canonical_scheme: &str) -> Result<Uri, OriginRejection> {
    let mut parts = http::uri::Parts::default();
    parts.scheme = Some(if canonical_scheme == "https" {
        http::uri::Scheme::HTTPS
    } else {
        http::uri::Scheme::HTTP
    });
    parts.authority = uri.authority().cloned();
    parts.path_and_query = Some(http::uri::PathAndQuery::from_static("/"));
    Uri::from_parts(parts).map_err(|error| OriginRejection::InvalidOrigin(format!("{error}")))
}

#[derive(Clone, Default)]
pub(crate) struct DeniedHeaderPolicy {
    names: Vec<HeaderName>,
    prefixes: Vec<&'static str>,
}

impl DeniedHeaderPolicy {
    pub(crate) fn deny_name(&mut self, name: HeaderName) {
        self.names.push(name);
    }

    pub(crate) fn deny_prefix(&mut self, prefix: &'static str) {
        self.prefixes.push(prefix);
    }

    pub(crate) fn first_invalid_prefix(&self) -> Option<&'static str> {
        self.prefixes
            .iter()
            .copied()
            .find(|prefix| !is_valid_denied_header_prefix(prefix))
    }

    pub(crate) fn contains(&self, name: &HeaderName) -> bool {
        self.names.iter().any(|denied| denied == name)
            || self
                .prefixes
                .iter()
                .any(|prefix| header_name_starts_with_ignore_ascii_case(name, prefix))
    }
}

pub(crate) fn is_valid_denied_header_prefix(prefix: &str) -> bool {
    !prefix.is_empty() && HeaderName::from_bytes(prefix.as_bytes()).is_ok()
}

pub(crate) fn is_sensitive_header_name(name: &HeaderName) -> bool {
    name == AUTHORIZATION || name == COOKIE || name == PROXY_AUTHORIZATION
}

pub(crate) fn header_name_starts_with_ignore_ascii_case(name: &HeaderName, prefix: &str) -> bool {
    let name = name.as_str().as_bytes();
    let prefix = prefix.as_bytes();
    name.len() >= prefix.len() && name[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub(crate) fn header_section_size(headers: &HeaderMap) -> usize {
    headers.iter().fold(0usize, |acc, (name, value)| {
        acc.saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
    })
}

pub(crate) fn limit_to_u32(limit: usize) -> u32 {
    u32::try_from(limit).unwrap_or(u32::MAX)
}

pub(crate) fn known_body_exceeds_limit(
    headers: &HeaderMap,
    hint_lower: u64,
    hint_upper: Option<u64>,
    limit: u64,
) -> bool {
    if let Some(content_length) = headers.get(CONTENT_LENGTH)
        && let Ok(value) = content_length.to_str()
        && let Ok(length) = value.parse::<u64>()
        && length > limit
    {
        return true;
    }

    hint_lower > limit || hint_upper.is_some_and(|upper| upper == hint_lower && upper > limit)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use http::header::{AUTHORIZATION, COOKIE, HeaderName, HeaderValue, PROXY_AUTHORIZATION};
    use http::{HeaderMap, Uri};

    use super::{
        DeniedHeaderPolicy, Origin, header_name_starts_with_ignore_ascii_case, header_section_size,
        is_sensitive_header_name, is_valid_denied_header_prefix, known_body_exceeds_limit,
        limit_to_u32,
    };

    pub fn check_origin_policy_invariants(raw_origin: &str, raw_request_uri: &str) {
        let parsed_origin = Origin::parse_policy_origin(raw_origin);
        if let Ok((ref origin, ref canonical)) = parsed_origin {
            assert!(
                matches!(origin.scheme.as_str(), "http" | "https"),
                "accepted non-http(s) origin scheme: {}",
                origin.scheme
            );
            assert!(
                !origin.host.is_empty(),
                "accepted empty host in origin: {raw_origin:?}"
            );
            assert!(
                !canonical
                    .authority()
                    .is_some_and(|a| a.as_str().contains('@')),
                "canonical origin_uri leaked userinfo: {canonical}"
            );
            assert_eq!(
                canonical.path_and_query().map(|pq| pq.as_str()),
                Some("/"),
                "canonical origin_uri must have `/` path"
            );

            // Re-parsing the canonical origin URI must be idempotent.
            let reparsed = Origin::from_uri(canonical);
            assert_eq!(
                reparsed.as_ref().ok(),
                Some(origin),
                "Origin::from_uri(origin_uri) must round-trip identically"
            );
        }

        if let Ok(req_uri) = raw_request_uri.parse::<Uri>() {
            let req_origin = Origin::from_uri(&req_uri);
            if req_uri
                .authority()
                .is_some_and(|a| a.as_str().contains('@'))
            {
                assert!(
                    req_origin.is_err(),
                    "Origin::from_uri accepted userinfo in {req_uri}"
                );
            }
            if let Some(auth) = req_uri.authority()
                && auth.port_u16().is_none()
                && auth.as_str() != auth.host()
            {
                assert!(
                    req_origin.is_err(),
                    "Origin::from_uri accepted invalid port in {req_uri}"
                );
            }
            if let (Ok((policy_origin, _)), Ok(req_o)) = (&parsed_origin, &req_origin) {
                let matches = policy_origin == req_o;
                let same_tuple = policy_origin.scheme == req_o.scheme
                    && policy_origin.host == req_o.host
                    && policy_origin.port == req_o.port;
                assert_eq!(matches, same_tuple);
            }
        }
    }

    pub fn check_header_and_limit_invariants(
        denied_exact: &[HeaderName],
        denied_prefixes: &[&'static str],
        headers: &HeaderMap,
        header_limit: usize,
        body_limit: u64,
        hint_lower: u64,
        hint_upper: Option<u64>,
    ) {
        let mut policy = DeniedHeaderPolicy::default();
        for name in denied_exact {
            policy.deny_name(name.clone());
        }
        for &prefix in denied_prefixes {
            let valid = is_valid_denied_header_prefix(prefix);
            policy.deny_prefix(prefix);
            if !valid {
                assert!(
                    policy.first_invalid_prefix().is_some(),
                    "invalid denied header prefix {prefix:?} must be caught"
                );
            }
        }

        for (name, _) in headers {
            let denied = policy.contains(name);
            let expected = denied_exact.iter().any(|n| n == name)
                || denied_prefixes
                    .iter()
                    .any(|p| header_name_starts_with_ignore_ascii_case(name, p));
            assert_eq!(denied, expected, "DeniedHeaderPolicy::contains mismatch");
        }

        assert!(is_sensitive_header_name(&AUTHORIZATION));
        assert!(is_sensitive_header_name(&COOKIE));
        assert!(is_sensitive_header_name(&PROXY_AUTHORIZATION));
        assert!(!is_sensitive_header_name(&HeaderName::from_static(
            "x-non-sensitive"
        )));

        let size = header_section_size(headers);
        let manual_size: usize = headers.iter().fold(0usize, |acc, (n, v)| {
            acc.saturating_add(n.as_str().len())
                .saturating_add(v.as_bytes().len())
        });
        assert_eq!(size, manual_size);
        let u32_limit = limit_to_u32(header_limit);
        if header_limit <= u32::MAX as usize {
            assert_eq!(u32_limit as usize, header_limit);
        } else {
            assert_eq!(u32_limit, u32::MAX);
        }

        let exceeded = known_body_exceeds_limit(headers, hint_lower, hint_upper, body_limit);
        if hint_lower > body_limit {
            assert!(
                exceeded,
                "known_body_exceeds_limit must reject hint_lower ({hint_lower}) > limit ({body_limit})"
            );
        }

        // Verify empty value edge case never panics.
        let mut single = HeaderMap::new();
        single.insert(
            HeaderName::from_static("x-empty"),
            HeaderValue::from_static(""),
        );
        assert_eq!(header_section_size(&single), "x-empty".len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_rejects_userinfo_and_invalid_ports_and_normalizes_scheme() {
        assert!(matches!(
            Origin::parse_policy_origin("https://user:pass@example.com"),
            Err(OriginRejection::InvalidOrigin(_))
        ));
        assert!(matches!(
            Origin::from_uri(&"http://attacker@example.com/path".parse().unwrap()),
            Err(OriginRejection::InvalidOrigin(_))
        ));
        assert!(matches!(
            Origin::from_uri(&"http://example.com:99999/path".parse().unwrap()),
            Err(OriginRejection::InvalidOrigin(_))
        ));
        assert!(matches!(
            Origin::from_uri(&"http://example.com:/path".parse().unwrap()),
            Err(OriginRejection::InvalidOrigin(_))
        ));

        let (origin, canonical) = Origin::parse_policy_origin("HTTPS://Example.COM:443").unwrap();
        assert_eq!(origin.scheme, "https");
        assert_eq!(origin.host, "example.com");
        assert_eq!(origin.port, 443);
        assert_eq!(canonical.scheme_str(), Some("https"));

        let (v6, _) = Origin::parse_policy_origin("http://[::1]").unwrap();
        assert_eq!(v6.host, "[::1]");
        assert_eq!(v6.port, 80);
    }

    #[test]
    fn denied_header_policy_and_size_limit_helpers_work() {
        let mut policy = DeniedHeaderPolicy::default();
        policy.deny_name(HeaderName::from_static("x-denied"));
        policy.deny_prefix("X-FoRwArDeD-");
        assert_eq!(policy.first_invalid_prefix(), None);
        assert!(policy.contains(&HeaderName::from_static("x-denied")));
        assert!(policy.contains(&HeaderName::from_static("x-forwarded-for")));
        assert!(!policy.contains(&HeaderName::from_static("x-forwardedness")));

        let mut invalid = DeniedHeaderPolicy::default();
        invalid.deny_prefix("bad header");
        assert_eq!(invalid.first_invalid_prefix(), Some("bad header"));

        assert!(is_sensitive_header_name(&AUTHORIZATION));
        assert!(is_sensitive_header_name(&COOKIE));
        assert!(is_sensitive_header_name(&PROXY_AUTHORIZATION));
        assert!(!is_sensitive_header_name(&HeaderName::from_static("x-ok")));

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, http::HeaderValue::from_static("256"));
        assert_eq!(header_section_size(&headers), "content-length".len() + 3);
        assert_eq!(limit_to_u32(64), 64);
        assert_eq!(limit_to_u32(usize::MAX), u32::MAX);

        assert!(known_body_exceeds_limit(&headers, 0, Some(0), 100));
        assert!(!known_body_exceeds_limit(&headers, 0, Some(0), 256));
        assert!(known_body_exceeds_limit(&HeaderMap::new(), 512, None, 256));
        assert!(known_body_exceeds_limit(
            &HeaderMap::new(),
            300,
            Some(300),
            256
        ));
        assert!(!known_body_exceeds_limit(
            &HeaderMap::new(),
            128,
            Some(512),
            256
        ));
    }
}
