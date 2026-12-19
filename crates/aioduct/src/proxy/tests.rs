use super::*;

use super::settings::env_proxy;
use crate::error::AioductError;
use http::Uri;
use std::sync::{Arc, Mutex};

pub(super) fn proxy_env<'a>(
    values: &'a [(&str, &str)],
) -> impl Fn(&str) -> Result<String, std::env::VarError> + 'a {
    move |name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
            .ok_or(std::env::VarError::NotPresent)
    }
}

#[test]
fn no_proxy_wildcard_matches_everything() {
    let np = NoProxy::new("*");
    assert!(np.matches("anything.example.com"));
    assert!(np.matches("127.0.0.1"));
    assert!(np.matches("2001:db8::1"));
}

#[test]
fn no_proxy_exact_match() {
    let np = NoProxy::new("example.com");
    assert!(np.matches("example.com"));
    assert!(!np.matches("other.com"));
}

#[test]
fn no_proxy_suffix_with_leading_dot() {
    let np = NoProxy::new(".example.com");
    assert!(np.matches("sub.example.com"));
    assert!(np.matches("deep.sub.example.com"));
    assert!(!np.matches("example.com"));
}

#[test]
fn no_proxy_suffix_without_leading_dot() {
    let np = NoProxy::new("example.com");
    assert!(np.matches("sub.example.com"));
    assert!(np.matches("example.com"));
}

#[test]
fn no_proxy_case_insensitive() {
    let np = NoProxy::new("Example.COM");
    assert!(np.matches("EXAMPLE.com"));
    assert!(np.matches("example.com"));
}

#[test]
fn no_proxy_multiple_rules() {
    let np = NoProxy::new("a.com, b.com, .c.com");
    assert!(np.matches("a.com"));
    assert!(np.matches("b.com"));
    assert!(np.matches("sub.c.com"));
    assert!(!np.matches("d.com"));
}

#[test]
fn no_proxy_ip_address() {
    let np = NoProxy::new("127.0.0.1");
    assert!(np.matches("127.0.0.1"));
    assert!(!np.matches("127.0.0.2"));
}

#[test]
fn no_proxy_ipv6_exact_address() {
    let np = NoProxy::new("2001:db8::1");
    assert!(np.matches("2001:db8::1"));
    assert!(np.matches("[2001:db8::1]"));
    assert!(!np.matches("2001:db8::2"));
}

#[test]
fn no_proxy_ipv4_cidr() {
    let np = NoProxy::new("10.0.0.0/8");
    assert!(np.matches("10.1.2.3"));
    assert!(np.matches("10.255.255.255"));
    assert!(!np.matches("11.0.0.1"));
    assert!(!np.matches("example.com"));
}

#[test]
fn no_proxy_ipv6_cidr() {
    let np = NoProxy::new("2001:db8::/32");
    assert!(np.matches("2001:db8::1"));
    assert!(np.matches("[2001:db8:abcd::1]"));
    assert!(!np.matches("2001:db9::1"));
    assert!(!np.matches("example.com"));
}

#[test]
fn no_proxy_empty_matches_nothing() {
    let np = NoProxy::new("");
    assert!(!np.matches("anything"));
}

#[test]
fn no_proxy_with_port_matches_specific_port() {
    let np = NoProxy::new("example.com:8080");
    assert!(np.matches_with_port("example.com", Some(8080)));
    assert!(np.matches("example.com:8080"));
    assert!(!np.matches_with_port("example.com", Some(9090)));
    assert!(!np.matches_with_port("example.com", None));
}

#[test]
fn no_proxy_host_port_matches_subdomain_on_same_port() {
    let np = NoProxy::new("example.com:8080");
    assert!(np.matches_with_port("sub.example.com", Some(8080)));
    assert!(!np.matches_with_port("sub.example.com", Some(8081)));
    assert!(!np.matches_with_port("other.com", Some(8080)));
}

#[test]
fn no_proxy_without_port_matches_any_port() {
    let np = NoProxy::new("example.com");
    assert!(np.matches_with_port("example.com", Some(8080)));
    assert!(np.matches_with_port("example.com", Some(443)));
    assert!(np.matches_with_port("example.com", None));
}

#[test]
fn no_proxy_port_with_subdomain() {
    let np = NoProxy::new(".example.com:8080");
    assert!(np.matches_with_port("sub.example.com", Some(8080)));
    assert!(!np.matches_with_port("sub.example.com", Some(9090)));
}

#[test]
fn no_proxy_bracketed_ipv6_with_port() {
    let np = NoProxy::new("[2001:db8::1]:443");
    assert!(np.matches_with_port("2001:db8::1", Some(443)));
    assert!(np.matches_with_port("[2001:db8::1]", Some(443)));
    assert!(np.matches("[2001:db8::1]:443"));
    assert!(!np.matches_with_port("2001:db8::1", Some(8443)));
    assert!(!np.matches_with_port("2001:db8::2", Some(443)));
}

#[test]
fn no_proxy_cidr_with_port_matches_specific_port() {
    let np = NoProxy::new("10.0.0.0/8:443,[2001:db8::/32]:8443");
    assert!(np.matches_with_port("10.1.2.3", Some(443)));
    assert!(!np.matches_with_port("10.1.2.3", Some(80)));
    assert!(np.matches_with_port("2001:db8::1", Some(8443)));
    assert!(!np.matches_with_port("2001:db8::1", Some(443)));
}

#[test]
fn proxy_settings_no_proxy_matches_implicit_default_ports() {
    let proxy = ProxyConfig::http("http://proxy.test:8080").unwrap();
    let settings = ProxySettings::all(proxy).no_proxy(NoProxy::new(
        "http.test:80,https.test:443,[2001:db8::1]:443",
    ));

    for uri in [
        "http://http.test/path",
        "https://https.test/path",
        "https://[2001:db8::1]/path",
    ] {
        assert!(settings.proxy_for(&uri.parse().unwrap()).is_none(), "{uri}");
    }
    for uri in [
        "http://http.test:8080/path",
        "https://https.test:8443/path",
        "https://[2001:db8::1]:8443/path",
    ] {
        assert!(settings.proxy_for(&uri.parse().unwrap()).is_some(), "{uri}");
    }
}

#[test]
fn proxy_settings_match_mixed_case_schemes_and_default_ports() {
    let settings = ProxySettings::default()
        .http(ProxyConfig::http("http://http-proxy.test").unwrap())
        .https(ProxyConfig::http("http://https-proxy.test").unwrap())
        .no_proxy(NoProxy::new("bypass-http.test:80,bypass-https.test:443"));

    for (uri, bypassed) in [
        ("HTTP://bypass-http.test/path", true),
        ("HtTpS://bypass-https.test/path", true),
        ("HTTP://other.test/path", false),
        ("HtTpS://other.test/path", false),
    ] {
        let uri = uri.parse::<Uri>().unwrap();
        assert_eq!(settings.proxy_for(&uri).is_none(), bypassed, "{uri}");
    }

    let https = "HtTpS://other.test/path".parse::<Uri>().unwrap();
    let selected = settings.proxy_for(&https).unwrap();
    assert_eq!(selected.authority().unwrap().host(), "https-proxy.test");
}

#[test]
fn no_proxy_invalid_cidr_prefix_does_not_match_ip() {
    let np = NoProxy::new("10.0.0.0/33,2001:db8::/129");
    assert!(!np.matches("10.1.2.3"));
    assert!(!np.matches("2001:db8::1"));
}

#[test]
fn proxy_config_http_valid() {
    let cfg = ProxyConfig::http("http://proxy:8080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
    assert_eq!(cfg.default_port(), 80);
}

#[test]
fn proxy_constructors_canonicalize_mixed_case_schemes() {
    type Constructor = fn(&str) -> Result<ProxyConfig, AioductError>;
    let cases: [(&str, &str, ProxyScheme, Constructor); 6] = [
        ("HTTP", "http", ProxyScheme::Http, ProxyConfig::http),
        ("HtTpS", "https", ProxyScheme::Https, ProxyConfig::https),
        ("SoCkS4", "socks4", ProxyScheme::Socks4, ProxyConfig::socks4),
        (
            "SoCkS4A",
            "socks4a",
            ProxyScheme::Socks4a,
            ProxyConfig::socks4,
        ),
        ("SoCkS5", "socks5", ProxyScheme::Socks5, ProxyConfig::socks5),
        (
            "SoCkS5H",
            "socks5h",
            ProxyScheme::Socks5h,
            ProxyConfig::socks5h,
        ),
    ];

    for (raw_scheme, canonical_scheme, expected, constructor) in cases {
        let value = format!("{raw_scheme}://proxy.test:1080");
        let config = constructor(&value).unwrap();
        assert_eq!(config.scheme, expected, "{value}");
        assert_eq!(config.uri.scheme_str(), Some(canonical_scheme), "{value}");

        let detected = ProxyConfig::detect_from_url(&value).unwrap();
        assert_eq!(detected.scheme, expected, "detect {value}");
        assert_eq!(detected.uri.scheme_str(), Some(canonical_scheme));
    }
}

#[test]
fn every_proxy_constructor_rejects_invalid_explicit_ports() {
    type Constructor = fn(&str) -> Result<ProxyConfig, AioductError>;
    let constructors: [(&str, Constructor); 6] = [
        ("http", ProxyConfig::http),
        ("https", ProxyConfig::https),
        ("socks4", ProxyConfig::socks4),
        ("socks4a", ProxyConfig::socks4),
        ("socks5", ProxyConfig::socks5),
        ("socks5h", ProxyConfig::socks5h),
    ];

    for (scheme, constructor) in constructors {
        for authority in [
            "proxy.test:99999",
            "proxy.test:",
            "proxy.test:not-a-port",
            "user:secret@proxy.test:99999",
            "user:secret@proxy.test:",
            "user:secret@proxy.test:not-a-port",
            "[2001:db8::1]:99999",
            "[2001:db8::1]:",
            "[2001:db8::1]:not-a-port",
        ] {
            let value = format!("{scheme}://{authority}");
            let error = constructor(&value).unwrap_err();
            assert!(
                matches!(
                    error.proxy(),
                    Some(ProxyError::InvalidUrl { message })
                        if message.contains("invalid proxy endpoint port")
                ),
                "unexpected error for {value}: {error}"
            );
            assert!(
                ProxyConfig::detect_from_url(&value).is_none(),
                "detected malformed endpoint {value}"
            );
        }
    }
}

#[test]
fn malformed_proxy_endpoint_cannot_alias_default_port_route_identity() {
    let valid = ProxyConfig::http("http://proxy.test").unwrap();
    let malformed = ProxyConfig {
        uri: "http://proxy.test:99999".parse().unwrap(),
        scheme: ProxyScheme::Http,
        auth: None,
        connect_headers: Vec::new(),
    };

    assert!(matches!(
        malformed.validate_for_use(),
        Err(AioductError::Proxy(ProxyError::InvalidUrl { .. }))
    ));
    assert_ne!(malformed.route_identity(), valid.route_identity());
}

#[test]
fn proxy_route_identity_uses_the_effective_endpoint_and_auth() {
    let first = ProxyConfig::http("http://old:credentials@PROXY.TEST/ignored?route=one")
        .unwrap()
        .basic_auth("effective", "credential");
    let second = ProxyConfig::http("http://proxy.test:80/other?route=two")
        .unwrap()
        .basic_auth("effective", "credential");

    assert_eq!(first.route_identity(), second.route_identity());
}

#[test]
fn proxy_route_identity_canonicalizes_ip_addresses_but_not_ports() {
    let expanded = ProxyConfig::http("http://[0:0:0:0:0:0:0:1]/path").unwrap();
    let compressed = ProxyConfig::http("http://[::1]:80/other").unwrap();
    let non_default = ProxyConfig::http("http://[::1]:8080/other").unwrap();

    assert_eq!(expanded.route_identity(), compressed.route_identity());
    assert_ne!(expanded.route_identity(), non_default.route_identity());
}

#[test]
fn proxy_config_http_wrong_scheme() {
    assert!(ProxyConfig::http("https://proxy:8080").is_err());
}

#[test]
fn proxy_config_socks5_valid() {
    let cfg = ProxyConfig::socks5("socks5://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks5);
    assert_eq!(cfg.default_port(), 1080);
}

#[test]
fn proxy_config_socks5_wrong_scheme() {
    assert!(ProxyConfig::socks5("http://proxy:1080").is_err());
}

#[test]
fn proxy_config_socks4_valid() {
    let cfg = ProxyConfig::socks4("socks4://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks4);
    assert_eq!(cfg.default_port(), 1080);
}

#[test]
fn proxy_config_socks4a_valid() {
    let cfg = ProxyConfig::socks4("socks4a://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks4a);
}

#[test]
fn proxy_config_socks4_wrong_scheme() {
    assert!(ProxyConfig::socks4("http://proxy").is_err());
}

#[test]
fn proxy_config_socks5h_valid() {
    let cfg = ProxyConfig::socks5h("socks5h://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks5h);
    assert_eq!(cfg.default_port(), 1080);
}

#[test]
fn proxy_config_socks5h_wrong_scheme() {
    assert!(ProxyConfig::socks5h("socks5://proxy:1080").is_err());
    assert!(ProxyConfig::socks5h("http://proxy:1080").is_err());
}

#[test]
fn proxy_config_https_valid() {
    let cfg = ProxyConfig::https("https://proxy:443").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Https);
    assert_eq!(cfg.default_port(), 443);
}

#[test]
fn proxy_config_https_wrong_scheme() {
    assert!(ProxyConfig::https("http://proxy:443").is_err());
    assert!(ProxyConfig::https("socks5://proxy:443").is_err());
}

#[test]
fn env_proxy_https_parsed_correctly() {
    // Verify https:// proxy URLs map to ProxyScheme::Https (not Http)
    let cfg = ProxyConfig::https("https://secure-proxy.example.com:443").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Https);
}

#[test]
fn env_proxy_socks5h_parsed_correctly() {
    let cfg = ProxyConfig::socks5h("socks5h://dns-proxy.example.com:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks5h);
}

//= references/rfc/rfc7617.txt#section-2.2
//= type=test
//# Similarly, when a client sends a
//# request to a proxy, it MAY reuse a user-id and password in the Proxy-
//# Authorization header field without receiving another challenge from
//# the proxy server.
#[test]
fn proxy_config_basic_auth() {
    let secret = String::from_utf8(vec![b'p', b'a', b's', b's']).unwrap();
    let cfg = ProxyConfig::http("http://proxy:8080")
        .unwrap()
        .basic_auth("user", &secret);
    let header = cfg.connect_header("target:443");
    assert_eq!(header.as_deref(), Some("Basic dXNlcjpwYXNz"));
}

#[test]
fn proxy_config_no_auth_connect_header() {
    let cfg = ProxyConfig::http("http://proxy:8080").unwrap();
    assert!(cfg.connect_header("target:443").is_none());
}

#[test]
fn proxy_config_authority() {
    let cfg = ProxyConfig::http("http://proxy:8080").unwrap();
    let auth = cfg.authority().unwrap();
    assert_eq!(auth.to_string(), "proxy:8080");
}

#[test]
fn proxy_settings_all() {
    let proxy = ProxyConfig::http("http://proxy:8080").unwrap();
    let settings = ProxySettings::all(proxy);
    assert!(settings.http_proxy.is_some());
    assert!(settings.https_proxy.is_some());
}

#[test]
fn proxy_settings_builder() {
    let settings = ProxySettings::default()
        .http(ProxyConfig::http("http://h:80").unwrap())
        .https(ProxyConfig::http("http://s:80").unwrap())
        .no_proxy(NoProxy::new("localhost"));
    assert!(settings.http_proxy.is_some());
    assert!(settings.https_proxy.is_some());
    assert!(settings.no_proxy.matches("localhost"));
}

#[test]
fn proxy_for_no_proxy_bypass() {
    let settings = ProxySettings::all(ProxyConfig::http("http://p:80").unwrap())
        .no_proxy(NoProxy::new("localhost"));
    let uri: Uri = "http://localhost/path".parse().unwrap();
    assert!(settings.proxy_for(&uri).is_none());

    let uri: Uri = "http://other.com/path".parse().unwrap();
    assert!(settings.proxy_for(&uri).is_some());
}

#[test]
fn proxy_for_scheme_dispatch() {
    let settings = ProxySettings::default()
        .http(ProxyConfig::http("http://http-proxy:80").unwrap())
        .https(ProxyConfig::http("http://https-proxy:80").unwrap());

    let http_uri: Uri = "http://example.com/".parse().unwrap();
    let https_uri: Uri = "https://example.com/".parse().unwrap();

    let http_proxy = settings.proxy_for(&http_uri).unwrap();
    assert!(http_proxy.uri.to_string().contains("http-proxy"));

    let https_proxy = settings.proxy_for(&https_uri).unwrap();
    assert!(https_proxy.uri.to_string().contains("https-proxy"));
}

#[test]
fn proxy_for_custom_takes_priority() {
    let settings =
        ProxySettings::all(ProxyConfig::http("http://p:80").unwrap()).custom(|_uri: &Uri| None);
    let uri: Uri = "http://example.com/".parse().unwrap();
    assert!(settings.proxy_for(&uri).is_none());
}

#[test]
fn proxy_config_http_invalid_uri() {
    assert!(ProxyConfig::http("://bad").is_err());
}

#[test]
fn proxy_config_socks5_invalid_uri() {
    assert!(ProxyConfig::socks5("://bad").is_err());
}

#[test]
fn proxy_config_socks4_invalid_uri() {
    assert!(ProxyConfig::socks4("://bad").is_err());
}

#[test]
fn proxy_settings_debug() {
    let settings = ProxySettings::all(ProxyConfig::http("http://p:80").unwrap());
    let dbg = format!("{settings:?}");
    assert!(dbg.contains("ProxySettings"));
    assert!(dbg.contains("http_proxy"));
    assert!(dbg.contains("https_proxy"));
    assert!(dbg.contains("no_proxy"));
}

#[test]
fn proxy_settings_debug_with_custom() {
    let settings =
        ProxySettings::all(ProxyConfig::http("http://p:80").unwrap()).custom(|_: &Uri| None);
    let dbg = format!("{settings:?}");
    assert!(dbg.contains("custom"));
}

#[test]
fn proxy_for_unknown_scheme_uses_http_proxy() {
    let settings = ProxySettings::default()
        .http(ProxyConfig::http("http://http-proxy:80").unwrap())
        .https(ProxyConfig::http("http://https-proxy:80").unwrap());
    let uri: Uri = "ftp://example.com/".parse().unwrap();
    let proxy = settings.proxy_for(&uri).unwrap();
    assert!(proxy.uri.to_string().contains("http-proxy"));
}

#[test]
fn proxy_for_no_host_still_checks_scheme() {
    let settings = ProxySettings::default().http(ProxyConfig::http("http://hp:80").unwrap());
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let proxy = settings.proxy_for(&uri);
    assert!(proxy.is_some());
}

#[test]
fn env_proxy_socks5() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "socks5://proxy:1080")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap().scheme, ProxyScheme::Socks5);
}

#[test]
fn env_proxy_socks4() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "socks4://proxy:1080")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap().scheme, ProxyScheme::Socks4);
}

#[test]
fn env_proxy_socks4a() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "socks4a://proxy:1080")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap().scheme, ProxyScheme::Socks4a);
}

#[test]
fn env_proxy_http() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "http://proxy:8080")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap().scheme, ProxyScheme::Http);
}

#[test]
fn env_proxy_https_scheme() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "https://secure-proxy:443")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    let cfg = result.unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Https);
    assert!(cfg.uri.to_string().contains("secure-proxy"));
}

#[test]
fn env_proxy_bare_hostname() {
    let result = env_proxy(
        proxy_env(&[("HTTP_PROXY", "proxy-host:3128")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
    let cfg = result.unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
    assert!(cfg.uri.to_string().contains("proxy-host:3128"));
}

#[test]
fn env_proxy_empty_value() {
    let result = env_proxy(proxy_env(&[("HTTP_PROXY", "")]), "HTTP_PROXY", "http_proxy").unwrap();
    assert!(result.is_none());
}

#[test]
fn env_proxy_missing() {
    let result = env_proxy(proxy_env(&[]), "HTTP_PROXY", "http_proxy").unwrap();
    assert!(result.is_none());
}

#[test]
fn env_proxy_lowercase_fallback() {
    let result = env_proxy(
        proxy_env(&[("http_proxy", "http://proxy:80")]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap();
    assert!(result.is_some());
}

#[test]
fn malformed_uppercase_env_proxy_takes_precedence_over_valid_lowercase() {
    let error = env_proxy(
        proxy_env(&[
            ("HTTP_PROXY", "http://proxy.test:99999"),
            ("http_proxy", "http://proxy.test:8080"),
        ]),
        "HTTP_PROXY",
        "http_proxy",
    )
    .unwrap_err();
    assert!(error.to_string().contains("HTTP_PROXY"));
}

#[test]
fn proxy_config_authority_missing() {
    let cfg = ProxyConfig {
        uri: "/just-a-path".parse().unwrap(),
        scheme: ProxyScheme::Http,
        auth: None,
        connect_headers: Vec::new(),
    };
    assert!(cfg.authority().is_err());
}

#[test]
fn proxy_settings_default_is_empty() {
    let settings = ProxySettings::default();
    assert!(settings.http_proxy.is_none());
    assert!(settings.https_proxy.is_none());
    let uri: Uri = "http://example.com/".parse().unwrap();
    assert!(settings.proxy_for(&uri).is_none());
}

#[test]
fn custom_proxy_trait_with_closure() {
    let f = |uri: &Uri| -> Option<ProxyConfig> {
        if uri.host() == Some("proxied.com") {
            Some(ProxyConfig::http("http://p:80").unwrap())
        } else {
            None
        }
    };
    assert!(
        f.proxy_for(&"http://proxied.com/".parse().unwrap())
            .is_some()
    );
    assert!(f.proxy_for(&"http://other.com/".parse().unwrap()).is_none());
}

#[test]
fn no_proxy_takes_precedence_over_custom() {
    let settings = ProxySettings::all(ProxyConfig::http("http://p:80").unwrap())
        .no_proxy(NoProxy::new("localhost"))
        .custom(|_uri: &Uri| Some(ProxyConfig::http("http://custom:80").unwrap()));
    let uri: Uri = "http://localhost/path".parse().unwrap();
    assert!(
        settings.proxy_for(&uri).is_none(),
        "no_proxy should bypass even custom proxy"
    );
    let uri: Uri = "http://example.com/path".parse().unwrap();
    assert!(
        settings.proxy_for(&uri).is_some(),
        "non-bypassed host should use custom proxy"
    );
}

// --- URI userinfo extraction tests ---

#[test]
fn extract_uri_auth_with_password() {
    let cfg = ProxyConfig::http("http://user:pass@proxy:8080").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "user");
    assert_eq!(auth.password, "pass");
}

#[test]
fn extract_uri_auth_username_only() {
    let cfg = ProxyConfig::http("http://user@proxy:8080").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "user");
    assert_eq!(auth.password, "");
}

#[test]
fn extract_uri_auth_no_userinfo() {
    let cfg = ProxyConfig::http("http://proxy:8080").unwrap();
    assert!(cfg.auth.is_none());
}

//= references/rfc/rfc3986.txt#section-3.2.1
//= type=test
//# The userinfo subcomponent may consist of a user name and, optionally,
//# scheme-specific information about how to gain authorization to access
//# the resource.  The user information, if present, is followed by a
//# commercial at-sign ("@") that delimits it from the host.
#[test]
fn extract_uri_auth_percent_encoded() {
    let cfg = ProxyConfig::http("http://user%40dom:pass%3Aword@proxy:8080").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "user@dom");
    assert_eq!(auth.password, "pass:word");
}

#[test]
fn extract_uri_auth_socks5() {
    let cfg = ProxyConfig::socks5("socks5://admin:secret@proxy:1080").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "admin");
    assert_eq!(auth.password, "secret");
}

#[test]
fn extract_uri_auth_https_proxy() {
    let cfg = ProxyConfig::https("https://u:p@secure-proxy:443").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "u");
    assert_eq!(auth.password, "p");
}

#[test]
fn extract_uri_auth_socks5h() {
    let cfg = ProxyConfig::socks5h("socks5h://a:b@proxy:1080").unwrap();
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "a");
    assert_eq!(auth.password, "b");
}

#[test]
fn basic_auth_overrides_uri_auth() {
    let cfg = ProxyConfig::http("http://uri-user:uri-pass@proxy:8080")
        .unwrap()
        .basic_auth("override-user", "override-pass");
    let auth = cfg.auth.as_ref().unwrap();
    assert_eq!(auth.username, "override-user");
    assert_eq!(auth.password, "override-pass");
}

// --- ProxyChain tests ---

#[test]
fn proxy_chain_new_and_len() {
    let p1 = ProxyConfig::http("http://p1:8080").unwrap();
    let p2 = ProxyConfig::socks5("socks5://p2:1080").unwrap();
    let chain = ProxyChain::new(vec![p1, p2]);
    assert_eq!(chain.len(), 2);
    assert!(!chain.is_empty());
}

#[test]
fn proxy_chain_empty() {
    let chain = ProxyChain::new(vec![]);
    assert!(chain.is_empty());
    assert_eq!(chain.len(), 0);
    assert!(chain.first().is_none());
}

#[test]
fn proxy_chain_single() {
    let p = ProxyConfig::http("http://proxy:8080").unwrap();
    let chain = ProxyChain::single(p.clone());
    assert_eq!(chain.len(), 1);
    assert_eq!(chain.first().unwrap().default_port(), p.default_port());
}

#[test]
fn proxy_chain_first() {
    let p1 = ProxyConfig::http("http://first:8080").unwrap();
    let p2 = ProxyConfig::socks5("socks5://second:1080").unwrap();
    let chain = ProxyChain::new(vec![p1, p2]);
    let first = chain.first().unwrap();
    assert_eq!(first.default_port(), 80);
}

#[test]
fn proxy_chain_iter() {
    let p1 = ProxyConfig::http("http://p1:8080").unwrap();
    let p2 = ProxyConfig::socks5("socks5://p2:1080").unwrap();
    let chain = ProxyChain::new(vec![p1, p2]);
    let mut iter = chain.iter();
    assert_eq!(iter.next().unwrap().default_port(), 80);
    assert_eq!(iter.next().unwrap().default_port(), 1080);
    assert!(iter.next().is_none());
}

#[test]
fn proxy_chain_clone() {
    let chain = ProxyChain::new(vec![ProxyConfig::http("http://proxy:8080").unwrap()]);
    let cloned = chain.clone();
    assert_eq!(cloned.len(), chain.len());
}

// --- ProxySettings credential resolver tests ---

#[derive(Clone)]
struct RecordingCredentialResolver {
    calls: Arc<Mutex<Vec<String>>>,
}

impl crate::proxy_credential::CredentialResolver for RecordingCredentialResolver {
    fn resolve(&self, key: &str) -> Option<(String, String)> {
        self.calls.lock().unwrap().push(key.to_owned());
        Some(("resolved".to_owned(), "credential".to_owned()))
    }
}

fn recording_credential_resolver() -> (RecordingCredentialResolver, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let resolver = RecordingCredentialResolver {
        calls: calls.clone(),
    };
    (resolver, calls)
}

fn recording_credential_settings() -> (ProxySettings, Arc<Mutex<Vec<String>>>) {
    let (resolver, calls) = recording_credential_resolver();
    let settings = ProxySettings::default().proxy_credential_resolver(resolver);
    (settings, calls)
}

#[test]
fn credential_resolver_keys_use_canonical_effective_authorities() {
    let (settings, calls) = recording_credential_settings();
    let proxies = [
        ProxyConfig::http("http://PROXY.TEST").unwrap(),
        ProxyConfig::http("http://[0:0:0:0:0:0:0:1]").unwrap(),
        ProxyConfig::https("https://PROXY.TEST").unwrap(),
        ProxyConfig::https("https://[2001:db8::1]").unwrap(),
        ProxyConfig::socks4("socks4://PROXY.TEST").unwrap(),
        ProxyConfig::socks4("socks4://[2001:db8::2]").unwrap(),
        ProxyConfig::socks4("socks4a://PROXY.TEST").unwrap(),
        ProxyConfig::socks4("socks4a://[2001:db8::3]").unwrap(),
        ProxyConfig::socks5("socks5://PROXY.TEST").unwrap(),
        ProxyConfig::socks5("socks5://[2001:db8::4]").unwrap(),
        ProxyConfig::socks5h("socks5h://PROXY.TEST").unwrap(),
        ProxyConfig::socks5h("socks5h://[2001:db8::5]").unwrap(),
        ProxyConfig::socks5("socks5://[2001:db8::6]:1443").unwrap(),
    ];

    for mut proxy in proxies {
        settings.resolve_credentials(&mut proxy);
        assert!(proxy.auth.is_some());
    }

    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [
            "proxy.test:80",
            "[::1]:80",
            "proxy.test:443",
            "[2001:db8::1]:443",
            "proxy.test:1080",
            "[2001:db8::2]:1080",
            "proxy.test:1080",
            "[2001:db8::3]:1080",
            "proxy.test:1080",
            "[2001:db8::4]:1080",
            "proxy.test:1080",
            "[2001:db8::5]:1080",
            "[2001:db8::6]:1443",
        ]
    );
}

#[test]
fn single_proxy_authorization_header_prevents_credential_resolution() {
    let (resolver, calls) = recording_credential_resolver();
    let settings = ProxySettings::all(ProxyConfig::http("http://proxy.test").unwrap().header(
        http::header::PROXY_AUTHORIZATION,
        http::HeaderValue::from_static("Bearer single-token"),
    ))
    .proxy_credential_resolver(resolver);

    let proxy = settings
        .proxy_for(&"https://origin.test/path".parse().unwrap())
        .unwrap();

    assert!(proxy.auth.is_none());
    assert!(proxy.validate_for_use().is_ok());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn custom_proxy_authorization_header_prevents_credential_resolution() {
    let (resolver, calls) = recording_credential_resolver();
    let custom_proxy = ProxyConfig::https("https://proxy.test").unwrap().header(
        http::header::PROXY_AUTHORIZATION,
        http::HeaderValue::from_static("Bearer custom-token"),
    );
    let settings = ProxySettings::default()
        .custom(move |_| Some(custom_proxy.clone()))
        .proxy_credential_resolver(resolver);

    let proxy = settings
        .proxy_for(&"https://origin.test/path".parse().unwrap())
        .unwrap();

    assert!(proxy.auth.is_none());
    assert!(proxy.validate_for_use().is_ok());
    assert!(calls.lock().unwrap().is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn proxy_chain_resolves_only_hops_without_proxy_authorization_headers() {
    let (settings, calls) = recording_credential_settings();
    let chain = ProxyChain::new(vec![
        ProxyConfig::http("http://first.test").unwrap().header(
            http::header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_static("Bearer chain-token"),
        ),
        ProxyConfig::socks5("socks5://second.test").unwrap(),
    ]);

    let route = ProxyDispatchRoute::resolve(
        &"https://origin.test/path".parse().unwrap(),
        Some(&chain),
        Some(&settings),
        crate::pool::ProtocolHint::Auto,
        None,
    )
    .unwrap();
    let plan = route.establishment_plan().unwrap().unwrap();

    assert_eq!(calls.lock().unwrap().as_slice(), ["second.test:1080"]);
    assert!(plan.first().proxy().auth.is_none());
    assert_eq!(
        plan.first().proxy().connect_headers[0].0,
        http::header::PROXY_AUTHORIZATION
    );
    let second_auth = plan.second().unwrap().proxy().auth.as_ref().unwrap();
    assert_eq!(second_auth.username, "resolved");
    assert_eq!(second_auth.password, "credential");
}

#[test]
fn proxy_for_resolves_credentials_when_missing() {
    let (resolver, calls) = recording_credential_resolver();
    let settings = ProxySettings::all(ProxyConfig::http("http://proxy:8080").unwrap())
        .proxy_credential_resolver(resolver);
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let proxy = settings.proxy_for(&uri).unwrap();
    let auth = proxy.auth.as_ref().unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);
    assert_eq!(auth.username, "resolved");
    assert_eq!(auth.password, "credential");
}

#[test]
fn proxy_for_does_not_override_existing_auth() {
    let (resolver, calls) = recording_credential_resolver();
    let settings = ProxySettings::all(
        ProxyConfig::http("http://proxy:8080")
            .unwrap()
            .basic_auth("explicit", "auth"),
    )
    .proxy_credential_resolver(resolver);
    let uri: Uri = "http://example.com/path".parse().unwrap();
    let proxy = settings.proxy_for(&uri).unwrap();
    let auth = proxy.auth.as_ref().unwrap();
    assert!(calls.lock().unwrap().is_empty());
    assert_eq!(auth.username, "explicit");
    assert_eq!(auth.password, "auth");
}

#[test]
fn proxy_for_env_credential_resolver() {
    struct StaticResolver(&'static str, &'static str);
    impl crate::proxy_credential::CredentialResolver for StaticResolver {
        fn resolve(&self, _key: &str) -> Option<(String, String)> {
            Some((self.0.to_string(), self.1.to_string()))
        }
    }

    let settings = ProxySettings::all(ProxyConfig::http("http://proxy:9090").unwrap())
        .proxy_credential_resolver(StaticResolver("resolved", "creds"));
    let uri: Uri = "http://example.com".parse().unwrap();
    let proxy = settings.proxy_for(&uri).unwrap();
    let auth = proxy.auth.unwrap();
    assert_eq!(auth.username, "resolved");
    assert_eq!(auth.password, "creds");
}

// --- detect_from_url tests ---

#[test]
fn detect_from_url_empty_returns_none() {
    assert!(ProxyConfig::detect_from_url("").is_none());
}

#[test]
fn detect_from_url_http() {
    let cfg = ProxyConfig::detect_from_url("http://proxy:8080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
}

#[test]
fn detect_from_url_https() {
    let cfg = ProxyConfig::detect_from_url("https://secure-proxy:443").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Https);
}

#[test]
fn detect_from_url_socks5() {
    let cfg = ProxyConfig::detect_from_url("socks5://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks5);
}

#[test]
fn detect_from_url_socks5h() {
    let cfg = ProxyConfig::detect_from_url("socks5h://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks5h);
}

#[test]
fn detect_from_url_socks4() {
    let cfg = ProxyConfig::detect_from_url("socks4://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks4);
}

#[test]
fn detect_from_url_socks4a() {
    let cfg = ProxyConfig::detect_from_url("socks4a://proxy:1080").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Socks4a);
}

#[test]
fn detect_from_url_bare_hostname() {
    let cfg = ProxyConfig::detect_from_url("proxy-host:3128").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
    assert!(cfg.uri.to_string().contains("proxy-host:3128"));
}

#[test]
fn detect_from_url_bare_ip() {
    let cfg = ProxyConfig::detect_from_url("127.0.0.1:8888").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
}

#[test]
fn detect_from_url_bare_hostname_no_port() {
    let cfg = ProxyConfig::detect_from_url("proxy").unwrap();
    assert_eq!(cfg.scheme, ProxyScheme::Http);
}

#[test]
fn detect_from_url_extracts_auth() {
    let cfg = ProxyConfig::detect_from_url("http://user:pass@proxy:8080").unwrap();
    let auth = cfg.auth.unwrap();
    assert_eq!(auth.username, "user");
    assert_eq!(auth.password, "pass");
}

#[test]
fn detect_from_url_extracts_auth_socks5() {
    let cfg = ProxyConfig::detect_from_url("socks5://admin:secret@proxy:1080").unwrap();
    let auth = cfg.auth.unwrap();
    assert_eq!(auth.username, "admin");
    assert_eq!(auth.password, "secret");
}

#[test]
fn detect_from_url_extracts_auth_https() {
    let cfg = ProxyConfig::detect_from_url("https://u:p@secure-proxy:443").unwrap();
    let auth = cfg.auth.unwrap();
    assert_eq!(auth.username, "u");
    assert_eq!(auth.password, "p");
}

#[test]
fn detect_from_url_extracts_auth_socks5h() {
    let cfg = ProxyConfig::detect_from_url("socks5h://a:b@proxy:1080").unwrap();
    let auth = cfg.auth.unwrap();
    assert_eq!(auth.username, "a");
    assert_eq!(auth.password, "b");
}

#[test]
fn header_appends_connect_headers() {
    let cfg = ProxyConfig::http("http://proxy:8080")
        .unwrap()
        .header(
            http::header::HeaderName::from_static("x-a"),
            http::HeaderValue::from_static("1"),
        )
        .header(
            http::header::HeaderName::from_static("x-b"),
            http::HeaderValue::from_static("2"),
        );
    assert_eq!(cfg.connect_headers.len(), 2);
    assert_eq!(cfg.connect_headers[0].0.as_str(), "x-a");
    assert_eq!(cfg.connect_headers[1].0.as_str(), "x-b");
}

//= references/rfc/rfc9110.txt#section-11.6.2
//= type=test
//# The "Authorization" header field allows a user agent to authenticate
//# itself with an origin server -- usually, but not necessarily, after
//# receiving a 401 (Unauthorized) response.  Its value consists of
//# credentials containing the authentication information of the user
//# agent for the realm of the resource being requested.
#[test]
fn http_connect_rejects_reserved_custom_headers() {
    for name in [
        "authorization",
        "connection",
        "content-length",
        "expect",
        "host",
        "http2-settings",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        let config = ProxyConfig::http("http://proxy:8080").unwrap().header(
            http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_static("injected"),
        );
        assert!(
            matches!(
                config.validate_for_use(),
                Err(AioductError::Proxy(
                    ProxyError::ReservedConnectHeader { .. }
                ))
            ),
            "accepted reserved CONNECT header {name}"
        );
    }
}

//= references/rfc/rfc9110.txt#section-11.7.2
//= type=test
//# Unlike Authorization, the Proxy-Authorization header field applies
//# only to the next inbound proxy that demanded authentication using the
//# Proxy-Authenticate header field.  When multiple proxies are used in a
//# chain, the Proxy-Authorization header field is consumed by the first
//# inbound proxy that was expecting to receive credentials.
#[test]
fn http_connect_accepts_one_custom_proxy_authorization_source() {
    let token = || {
        (
            http::header::PROXY_AUTHORIZATION,
            http::HeaderValue::from_static("Bearer proxy-token"),
        )
    };
    let (name, value) = token();
    let custom = ProxyConfig::http("http://proxy:8080")
        .unwrap()
        .header(name, value);
    assert!(custom.validate_for_use().is_ok());

    let (name, value) = token();
    let conflicting = custom.clone().header(name, value);
    assert!(matches!(
        conflicting.validate_for_use(),
        Err(AioductError::Proxy(
            ProxyError::ConflictingProxyAuthorization
        ))
    ));

    let generated_and_custom = custom.basic_auth("user", "password");
    assert!(matches!(
        generated_and_custom.validate_for_use(),
        Err(AioductError::Proxy(
            ProxyError::ConflictingProxyAuthorization
        ))
    ));
}

#[test]
fn route_identity_differs_by_connect_headers() {
    let base = ProxyConfig::http("http://proxy:8080").unwrap();
    let with_header = ProxyConfig::http("http://proxy:8080").unwrap().header(
        http::header::HeaderName::from_static("x-token"),
        http::HeaderValue::from_static("abc"),
    );
    // Different CONNECT headers must segregate pooled routes.
    assert_ne!(base.route_identity(), with_header.route_identity());

    // Same headers hash equally.
    let with_header2 = ProxyConfig::http("http://proxy:8080").unwrap().header(
        http::header::HeaderName::from_static("x-token"),
        http::HeaderValue::from_static("abc"),
    );
    assert_eq!(with_header.route_identity(), with_header2.route_identity());
}

#[test]
fn route_identity_ignores_headers_for_socks() {
    // SOCKS proxies don't send CONNECT headers, so header() calls should not
    // fragment pool keys for otherwise-identical SOCKS configs. The config is
    // rejected explicitly when used.
    let s1 = ProxyConfig::socks5("socks5://proxy:1080").unwrap();
    let s2 = ProxyConfig::socks5("socks5://proxy:1080").unwrap().header(
        http::header::HeaderName::from_static("x-irrelevant"),
        http::HeaderValue::from_static("v"),
    );
    assert_eq!(s1.route_identity(), s2.route_identity());
    assert!(matches!(
        s2.validate_for_use(),
        Err(AioductError::Proxy(
            ProxyError::ConnectHeadersUnsupported { .. }
        ))
    ));
}

#[test]
fn route_identity_includes_headers_for_https_proxy() {
    let h1 = ProxyConfig::https("https://proxy:443").unwrap();
    let h2 = ProxyConfig::https("https://proxy:443").unwrap().header(
        http::header::HeaderName::from_static("x-token"),
        http::HeaderValue::from_static("secret"),
    );
    assert_ne!(h1.route_identity(), h2.route_identity());
}

#[test]
fn debug_redacts_connect_header_values() {
    let cfg = ProxyConfig::http("http://proxy:8080").unwrap().header(
        http::header::HeaderName::from_static("x-token"),
        http::HeaderValue::from_static("supersecret"),
    );
    let dbg = format!("{cfg:?}");
    assert!(
        dbg.contains("x-token"),
        "header name should be shown: {dbg}"
    );
    assert!(
        !dbg.contains("supersecret"),
        "header value must not leak in Debug: {dbg}"
    );
}

//= references/rfc/rfc3986.txt#section-3.2.1
//= type=test
//# Applications should not render as clear text any data
//# after the first colon (":") character found within a userinfo
//# subcomponent unless the data after the colon is the empty string
//# (indicating no password).
#[test]
fn debug_redacts_proxy_auth_and_connect_credentials_at_every_config_level() {
    let config = ProxyConfig::http(
        "http://debug-username-secret:debug-password-secret@proxy.test:8080/\
         debug-path-secret?token=debug-query-secret",
    )
    .unwrap()
    .header(
        http::header::PROXY_AUTHORIZATION,
        http::HeaderValue::from_static("Bearer debug-connect-header-secret"),
    );
    let auth_debug = format!("{:?}", config.auth.as_ref().unwrap());
    let config_debug = format!("{config:?}");
    let settings_debug = format!("{:?}", ProxySettings::all(config.clone()));
    let chain_debug = format!("{:?}", ProxyChain::single(config));

    for debug in [&auth_debug, &config_debug, &settings_debug, &chain_debug] {
        for secret in [
            "debug-username-secret",
            "debug-password-secret",
            "debug-connect-header-secret",
            "debug-path-secret",
            "debug-query-secret",
        ] {
            assert!(!debug.contains(secret), "credential leaked in {debug}");
        }
    }

    assert!(auth_debug.contains("[redacted]"));
    assert!(config_debug.contains("proxy-authorization"));
    assert!(settings_debug.contains("ProxySettings"));
    assert!(chain_debug.contains("ProxyChain"));
}

#[test]
fn http_proxy_validates_rfc7617_credentials_and_socks5_allows_colon_user() {
    let valid_secret = String::from_utf8(vec![b's', b':', b'e', b'c']).unwrap();
    let crlf_secret = String::from_utf8(vec![b'b', b'a', b'd', b'\r', b'\n']).unwrap();

    // HTTP & HTTPS proxies reject colon in user-id (explicit or percent-decoded URI)
    // and reject CTL bytes in user-id or password.
    for scheme in ["http", "https"] {
        let base_uri = format!("{scheme}://proxy.test:8080");
        let colon_user = ProxyConfig::detect_from_url(&base_uri)
            .unwrap()
            .basic_auth("bad:user", &valid_secret);
        assert!(matches!(
            colon_user.validate_for_use(),
            Err(AioductError::Proxy(
                ProxyError::InvalidBasicCredentials { .. }
            ))
        ));
        assert!(colon_user.connect_header("origin.test:443").is_none());

        let pct_colon_uri = format!("{scheme}://bad%3Auser:sec@proxy.test:8080");
        let pct_colon = ProxyConfig::detect_from_url(&pct_colon_uri).unwrap();
        assert!(matches!(
            pct_colon.validate_for_use(),
            Err(AioductError::Proxy(
                ProxyError::InvalidBasicCredentials { .. }
            ))
        ));

        let ctl_uri = format!("{scheme}://user:sec%0D%0A@proxy.test:8080");
        let ctl_from_uri = ProxyConfig::detect_from_url(&ctl_uri).unwrap();
        assert!(matches!(
            ctl_from_uri.validate_for_use(),
            Err(AioductError::Proxy(
                ProxyError::InvalidBasicCredentials { .. }
            ))
        ));

        let ctl_explicit = ProxyConfig::detect_from_url(&base_uri)
            .unwrap()
            .basic_auth("user", &crlf_secret);
        assert!(matches!(
            ctl_explicit.validate_for_use(),
            Err(AioductError::Proxy(
                ProxyError::InvalidBasicCredentials { .. }
            ))
        ));
        assert!(ctl_explicit.connect_header("origin.test:443").is_none());

        // Colon in password is valid per RFC 7617 Section 2.
        let colon_secret = ProxyConfig::detect_from_url(&base_uri)
            .unwrap()
            .basic_auth("alice", &valid_secret);
        assert!(colon_secret.validate_for_use().is_ok());
        assert_eq!(
            colon_secret.connect_header("origin.test:443").as_deref(),
            Some("Basic YWxpY2U6czplYw==")
        );
    }

    // SOCKS5 (RFC 1929) is not constrained by RFC 7617's colon-in-username rule.
    let socks5_colon_user =
        ProxyConfig::socks5("socks5://user%3Aname:sec@proxy.test:1080").unwrap();
    assert!(socks5_colon_user.validate_for_use().is_ok());
}

#[test]
fn proxy_authorization_connect_header_is_marked_sensitive() {
    let cfg = ProxyConfig::http("http://proxy.test:8080").unwrap().header(
        http::header::PROXY_AUTHORIZATION,
        http::HeaderValue::from_static("Bearer proxy-tok"),
    );
    assert!(cfg.connect_headers[0].1.is_sensitive());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn two_hop_proxy_chain_keeps_credentials_isolated_per_hop() {
    let hop1_secret = String::from_utf8(vec![b'h', b'1', b's', b'e', b'c']).unwrap();
    let hop2_secret = String::from_utf8(vec![b'h', b'2', b's', b'e', b'c']).unwrap();
    let chain = ProxyChain::new(vec![
        ProxyConfig::http("http://hop1.test:8080")
            .unwrap()
            .basic_auth("hop1-user", &hop1_secret),
        ProxyConfig::https("https://hop2.test:8443")
            .unwrap()
            .basic_auth("hop2-user", &hop2_secret),
    ]);
    let route = ProxyDispatchRoute::resolve(
        &"https://origin.test/resource".parse().unwrap(),
        Some(&chain),
        None,
        crate::pool::ProtocolHint::Auto,
        None,
    )
    .unwrap();
    let plan = route.establishment_plan().unwrap().unwrap();
    let h1 = plan
        .first()
        .proxy()
        .connect_header("hop2.test:8443")
        .unwrap();
    let h2 = plan
        .second()
        .unwrap()
        .proxy()
        .connect_header("origin.test:443")
        .unwrap();
    assert_ne!(h1, h2);
    assert_eq!(h1, "Basic aG9wMS11c2VyOmgxc2Vj");
    assert_eq!(h2, "Basic aG9wMi11c2VyOmgyc2Vj");
}

#[test]
fn no_proxy_port_rule_does_not_match_uri_with_invalid_explicit_port() {
    let settings = ProxySettings::all(ProxyConfig::http("http://proxy.test:8080").unwrap())
        .no_proxy(NoProxy::new("origin.test:80"));
    let valid_default: Uri = "http://origin.test/path".parse().unwrap();
    let invalid_port: Uri = "http://origin.test:99999/path".parse().unwrap();

    assert!(settings.proxy_for(&valid_default).is_none());
    assert!(settings.proxy_for(&invalid_port).is_some());
}

#[test]
fn proxy_url_detection_and_env_errors_never_leak_plaintext_passwords() {
    // Schemeless URL with `://` in query must treat the leading credentials as
    // HTTP proxy userinfo rather than capturing them in UnsupportedScheme.
    let parsed = ProxyConfig::try_detect_from_url(
        "alice:supersecretpass@proxy.example:8080/cb?next=http://target",
    )
    .expect("schemeless URL with query scheme should parse as HTTP proxy");
    assert_eq!(parsed.scheme, ProxyScheme::Http);
    assert!(!format!("{parsed:?}").contains("supersecretpass"));

    for (raw, secret) in [
        ("alice:p://secretpass@proxy:8080", "secretpass"),
        ("user:supersecretpass@ftp://proxy:8080", "supersecretpass"),
        ("http://alice:supersecretpassword", "supersecretpassword"),
        ("https://alice:supersecretpassword", "supersecretpassword"),
        ("socks5://alice:supersecretpassword", "supersecretpassword"),
    ] {
        let detect_err = ProxyConfig::try_detect_from_url(raw).unwrap_err();
        let detect_display = detect_err.to_string();
        let detect_debug = format!("{detect_err:?}");
        assert!(
            !detect_display.contains(secret) && !detect_debug.contains(secret),
            "try_detect_from_url({raw:?}) leaked password: display={detect_display:?} debug={detect_debug:?}"
        );

        let env_err = super::settings::env_proxy(
            |name| {
                if name == "HTTP_PROXY" {
                    Ok(raw.to_owned())
                } else {
                    Err(std::env::VarError::NotPresent)
                }
            },
            "HTTP_PROXY",
            "http_proxy",
        )
        .unwrap_err();
        let env_display = env_err.to_string();
        let env_debug = format!("{env_err:?}");
        assert!(
            !env_display.contains(secret) && !env_debug.contains(secret),
            "env_proxy({raw:?}) leaked password: display={env_display:?} debug={env_debug:?}"
        );
    }

    // Valid RFC 3986 unsupported scheme still produces UnsupportedScheme.
    let ftp_err = ProxyConfig::try_detect_from_url("ftp://alice:secret@proxy:21").unwrap_err();
    assert_eq!(
        ftp_err.proxy(),
        Some(&ProxyError::UnsupportedScheme {
            scheme: "ftp".to_owned(),
        })
    );
    assert!(!ftp_err.to_string().contains("secret"));
    assert!(!format!("{ftp_err:?}").contains("secret"));

    // All five public constructors return ProxyError::EmptyUrl on empty input.
    for constructor in [
        ProxyConfig::http,
        ProxyConfig::https,
        ProxyConfig::socks4,
        ProxyConfig::socks5,
        ProxyConfig::socks5h,
    ] {
        assert_eq!(
            constructor("").unwrap_err().proxy(),
            Some(&ProxyError::EmptyUrl)
        );
    }
}
