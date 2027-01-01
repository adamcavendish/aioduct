mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crate::client::HttpEngineSend;
    use crate::runtime::fake::{FakeRuntime, NoopSendConnector};

    /// Build an engine with NO resolver configured.
    /// We achieve this by building normally then clearing the resolver field.
    fn engine_no_resolver() -> HttpEngineSend<FakeRuntime, NoopSendConnector> {
        let mut engine = HttpEngineSend::<FakeRuntime, NoopSendConnector>::builder()
            .build()
            .unwrap();
        engine.inner_mut().core.resolver = None;
        engine
    }

    /// Build an engine WITH a resolver.
    fn engine_with_resolver() -> HttpEngineSend<FakeRuntime, NoopSendConnector> {
        let resolver = move |_request: crate::ResolveRequest| async {
            Ok(vec!["10.0.0.1:80".parse().unwrap()])
        };
        HttpEngineSend::<FakeRuntime, NoopSendConnector>::builder()
            .resolver(resolver)
            .build()
            .unwrap()
    }

    #[test]
    fn resolve_authority_with_ip_literal_skips_dns() {
        FakeRuntime::enter(|rt| {
            // When the host is already an IP address, no resolver is needed
            let engine = engine_no_resolver();
            let authority: http::uri::Authority = "127.0.0.1:8080".parse().unwrap();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_authority::<FakeRuntime>(&authority, 80),
            );
            assert!(result.is_ok());
            let addr = result.unwrap();
            assert_eq!(
                addr,
                "127.0.0.1:8080".parse::<std::net::SocketAddr>().unwrap()
            );
        });
    }

    #[test]
    fn resolve_authority_uses_default_port_when_none_specified() {
        FakeRuntime::enter(|rt| {
            // Authority without explicit port should use the provided default_port
            let engine = engine_no_resolver();
            let authority: http::uri::Authority = "192.168.1.1".parse().unwrap();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_authority::<FakeRuntime>(&authority, 443),
            );
            assert!(result.is_ok());
            let addr = result.unwrap();
            assert_eq!(
                addr,
                "192.168.1.1:443".parse::<std::net::SocketAddr>().unwrap()
            );
        });
    }

    #[test]
    fn resolve_authority_no_resolver_returns_error_for_hostname() {
        FakeRuntime::enter(|rt| {
            // When no resolver is configured and host is not an IP literal, should error
            let engine = engine_no_resolver();
            let authority: http::uri::Authority = "example.com:80".parse().unwrap();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_authority::<FakeRuntime>(&authority, 80),
            );
            assert!(result.is_err());
            let err = result.unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("no DNS resolver configured"),
                "error message should mention missing resolver, got: {msg}"
            );
            assert!(
                msg.contains("example.com"),
                "error message should contain the host, got: {msg}"
            );
        });
    }

    #[test]
    fn resolve_all_authority_raw_no_resolver_returns_error() {
        FakeRuntime::enter(|rt| {
            let engine = engine_no_resolver();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_all_authority_raw::<FakeRuntime>("hostname.test", 443),
            );
            assert!(result.is_err());
            let err = result.unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("hostname.test"));
        });
    }

    #[test]
    fn resolve_authority_with_resolver_resolves_hostname() {
        FakeRuntime::enter(|rt| {
            let engine = engine_with_resolver();
            let authority: http::uri::Authority = "example.com:80".parse().unwrap();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_authority::<FakeRuntime>(&authority, 80),
            );
            assert!(result.is_ok());
            let addr = result.unwrap();
            assert_eq!(addr, "10.0.0.1:80".parse::<std::net::SocketAddr>().unwrap());
        });
    }

    #[test]
    fn resolve_all_authority_raw_with_ip_literal() {
        FakeRuntime::enter(|rt| {
            let engine = engine_no_resolver();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_all_authority_raw::<FakeRuntime>("10.20.30.40", 9090),
            );
            assert!(result.is_ok());
            let addrs = result.unwrap();
            assert_eq!(addrs.len(), 1);
            assert_eq!(
                addrs[0],
                "10.20.30.40:9090".parse::<std::net::SocketAddr>().unwrap()
            );
        });
    }

    #[test]
    fn resolve_all_authority_raw_with_bare_ipv6_literal() {
        FakeRuntime::enter(|rt| {
            let engine = engine_no_resolver();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_all_authority_raw::<FakeRuntime>("::1", 9090),
            );
            assert!(result.is_ok());
            let addrs = result.unwrap();
            assert_eq!(addrs.len(), 1);
            assert_eq!(
                addrs[0],
                "[::1]:9090".parse::<std::net::SocketAddr>().unwrap()
            );
        });
    }

    #[test]
    fn resolve_all_authority_raw_rejects_bracketed_ipv4_literal() {
        FakeRuntime::enter(|rt| {
            let engine = engine_no_resolver();
            let err = rt
                .block_on(
                    engine
                        .inner
                        .core
                        .resolve_all_authority_raw::<FakeRuntime>("[127.0.0.1]", 9090),
                )
                .unwrap_err();
            assert!(
                err.to_string().contains("no DNS resolver configured"),
                "bracketed IPv4 must not bypass DNS as an IPv6 literal, got: {err}"
            );
        });
    }

    #[test]
    fn resolve_authority_ipv6_literal() {
        FakeRuntime::enter(|rt| {
            let engine = engine_no_resolver();
            // IPv6 literal in authority uses brackets
            let authority: http::uri::Authority = "[::1]:8080".parse().unwrap();
            let result = rt.block_on(
                engine
                    .inner
                    .core
                    .resolve_authority::<FakeRuntime>(&authority, 80),
            );
            assert!(result.is_ok());
            let addr = result.unwrap();
            assert_eq!(addr, "[::1]:8080".parse::<std::net::SocketAddr>().unwrap());
        });
    }

    #[test]
    fn resolve_preserves_connect_timeout_and_io_timeout_errors() {
        FakeRuntime::enter(|rt| {
            for make_error in [
                || crate::AioductError::ConnectTimeout,
                || {
                    crate::AioductError::Io(crate::IoError::new(
                        std::io::ErrorKind::TimedOut,
                        "DNS resolution failed: query timed out",
                    ))
                },
                || crate::AioductError::Timeout.with_url("https://timeout.test/".parse().unwrap()),
            ] {
                let engine = HttpEngineSend::<FakeRuntime, NoopSendConnector>::builder()
                    .resolver(move |_request: crate::ResolveRequest| {
                        let err = make_error();
                        async move { Err(err) }
                    })
                    .build()
                    .unwrap();
                let err = rt
                    .block_on(
                        engine
                            .inner
                            .core
                            .resolve_all_authority_raw::<FakeRuntime>("timeout.test", 443),
                    )
                    .unwrap_err();
                assert!(
                    err.is_timeout(),
                    "expected timeout classification, got: {err:?}"
                );
            }
        });
    }

    #[test]
    fn resolve_preserves_bare_and_context_wrapped_dns_errors() {
        FakeRuntime::enter(|rt| {
            let server: std::net::SocketAddr = "127.0.0.1:53".parse().unwrap();
            let url: http::Uri = "https://dns-err.test/".parse().unwrap();
            for make_error in [
                Box::new(move || {
                    crate::AioductError::Dns(crate::dns::DnsError::AllServersFailed {
                        last_server: server,
                        last_failure: Box::new(crate::dns::DnsError::ServerRcode { rcode: 2 }),
                    })
                }) as Box<dyn Fn() -> crate::AioductError + Send + Sync>,
                Box::new(move || {
                    crate::AioductError::Dns(crate::dns::DnsError::ServerRcode { rcode: 5 })
                        .with_url(url.clone())
                }),
            ] {
                let engine = HttpEngineSend::<FakeRuntime, NoopSendConnector>::builder()
                    .resolver(move |_request: crate::ResolveRequest| {
                        let err = make_error();
                        async move { Err(err) }
                    })
                    .build()
                    .unwrap();
                let err = rt
                    .block_on(
                        engine
                            .inner
                            .core
                            .resolve_all_authority_raw::<FakeRuntime>("dns-err.test", 443),
                    )
                    .unwrap_err();
                assert!(err.is_dns(), "expected is_dns(), got {err:?}");
                assert!(
                    err.dns().is_some(),
                    "expected err.dns() preserved, got {err:?}"
                );
            }
        });
    }

    #[test]
    fn resolve_all_authority_on_propagates_timeout_to_request() {
        FakeRuntime::enter(|rt| {
            let seen = Arc::new(Mutex::new(None));
            let captured = seen.clone();
            let engine = HttpEngineSend::<FakeRuntime, NoopSendConnector>::builder()
                .resolver(move |request: crate::ResolveRequest| {
                    *captured.lock().unwrap() = request.timeout;
                    async { Ok(vec!["127.0.0.1:443".parse().unwrap()]) }
                })
                .build()
                .unwrap();
            let clock = engine.inner.core.clock.clock_for_runtime::<FakeRuntime>();
            let deadline = crate::client::AttemptTimeouts::with_clock(
                clock,
                None,
                Some(Duration::from_secs(5)),
            )
            .request_deadline();
            rt.advance(Duration::from_secs(2));
            rt.block_on(engine.inner.core.resolve_all_authority_on::<FakeRuntime>(
                "deadline.test",
                443,
                deadline,
            ))
            .unwrap();
            assert_eq!(*seen.lock().unwrap(), Some(Duration::from_secs(3)));
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn cache_alt_svc_stores_entries() {
        FakeRuntime::enter(|_| {
            let engine = engine_with_resolver();
            let uri: http::Uri = "https://example.com/path".parse().unwrap();
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::ALT_SVC,
                http::HeaderValue::from_static("h3=\":443\"; ma=3600"),
            );
            engine
                .inner
                .core
                .cache_alt_svc(&uri, &headers, std::time::Duration::ZERO);
            // Verify the entry was cached via lookup
            let origin =
                crate::pool::PoolOrigin::new(http::uri::Scheme::HTTPS, uri.authority().unwrap());
            let cached = engine.inner.core.alt_svc_cache.lookup_h3(&origin);
            assert!(cached.is_some(), "alt-svc entry should be cached");
            let (host, port) = cached.unwrap();
            assert!(host.is_none(), "h3=\":443\" has no explicit host");
            assert_eq!(port, 443);
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn alt_svc_clear_and_readvertisement_follow_the_https_origin() {
        use http::uri::Scheme;
        FakeRuntime::enter(|_| {
            let engine = engine_with_resolver();
            let expanded: http::Uri = "https://[0:0:0:0:0:0:0:1]:443/".parse().unwrap();
            let short: http::Uri = "https://[::1]/".parse().unwrap();
            let cleartext: http::Uri = "http://[::1]:443/".parse().unwrap();
            let https = crate::pool::PoolOrigin::new(Scheme::HTTPS, expanded.authority().unwrap());
            let equivalent =
                crate::pool::PoolOrigin::new(Scheme::HTTPS, short.authority().unwrap());
            let http = crate::pool::PoolOrigin::new(Scheme::HTTP, cleartext.authority().unwrap());
            let other_port =
                crate::pool::PoolOrigin::new(Scheme::HTTPS, &"[::1]:8443".parse().unwrap());
            let cache = &engine.inner.core.alt_svc_cache;

            let mut advertisement = http::HeaderMap::new();
            advertisement.insert(
                http::header::ALT_SVC,
                http::HeaderValue::from_static("h3=\":8443\""),
            );
            let mut clear = http::HeaderMap::new();
            clear.insert(
                http::header::ALT_SVC,
                http::HeaderValue::from_static("clear"),
            );
            engine
                .inner
                .core
                .cache_alt_svc(&expanded, &advertisement, std::time::Duration::ZERO);
            engine
                .inner
                .core
                .cache_alt_svc(&cleartext, &advertisement, std::time::Duration::ZERO);
            assert!(cache.lookup_h3(&http).is_none());
            engine
                .inner
                .core
                .cache_alt_svc(&cleartext, &clear, std::time::Duration::ZERO);
            assert!(cache.lookup_h3(&other_port).is_none());
            assert_eq!(cache.lookup_h3(&equivalent), Some((None, 8443)));
            engine
                .inner
                .core
                .cache_alt_svc(&short, &clear, std::time::Duration::ZERO);
            assert!(cache.lookup_h3(&https).is_none());
            engine
                .inner
                .core
                .cache_alt_svc(&short, &advertisement, std::time::Duration::ZERO);
            assert_eq!(cache.lookup_h3(&https), Some((None, 8443)));
            engine
                .inner
                .core
                .cache_alt_svc(&expanded, &clear, std::time::Duration::ZERO);
            assert!(cache.lookup_h3(&equivalent).is_none());
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn alt_svc_combines_field_lines_and_honors_clear_precedence() {
        use http::header::{ALT_SVC, HeaderValue};
        FakeRuntime::enter(|_| {
            let engine = engine_with_resolver();
            let uri: http::Uri = "https://example.com/".parse().unwrap();
            let origin =
                crate::pool::PoolOrigin::new(http::uri::Scheme::HTTPS, uri.authority().unwrap());
            let ad = r#"h3=":8443""#;
            let second_ad = r#"h3=":9443""#;
            let invalid = r#"h3=":bad-port""#;
            let expired = r#"h3=":443"; Ma="0""#;

            // RFC 7838 §3: any "clear" in the response invalidates all alternatives,
            // including alternatives advertised on other Alt-Svc lines in the same
            // response; otherwise valid lines combine in preference order.
            for (lines, expected) in [
                (&[ad, second_ad][..], Some((None, 8443))),
                (&["clear", ad, invalid][..], None),
                (&[ad, "clear", invalid][..], None),
                (&[ad, expired, invalid][..], Some((None, 8443))),
                (&[expired, ad, invalid][..], Some((None, 8443))),
                (&[expired, invalid][..], None),
            ] {
                let mut headers = http::HeaderMap::new();
                for line in lines {
                    headers.append(ALT_SVC, HeaderValue::from_static(line));
                }
                engine
                    .inner
                    .core
                    .cache_alt_svc(&uri, &headers, std::time::Duration::ZERO);
                assert_eq!(
                    engine.inner.core.alt_svc_cache.lookup_h3(&origin),
                    expected,
                    "lines={lines:?}"
                );
            }
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn cache_alt_svc_no_header_does_nothing() {
        FakeRuntime::enter(|_| {
            let engine = engine_with_resolver();
            let uri: http::Uri = "https://example.com/path".parse().unwrap();
            let headers = http::HeaderMap::new(); // no ALT_SVC header
            engine
                .inner
                .core
                .cache_alt_svc(&uri, &headers, std::time::Duration::ZERO);
            let origin =
                crate::pool::PoolOrigin::new(http::uri::Scheme::HTTPS, uri.authority().unwrap());
            let cached = engine.inner.core.alt_svc_cache.lookup_h3(&origin);
            assert!(cached.is_none(), "no entry should be cached without header");
        });
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[test]
    fn cache_alt_svc_no_authority_in_uri_does_nothing() {
        FakeRuntime::enter(|_| {
            let engine = engine_with_resolver();
            // A URI without authority (relative path)
            let uri: http::Uri = "/relative/path".parse().unwrap();
            let mut headers = http::HeaderMap::new();
            headers.insert(
                http::header::ALT_SVC,
                http::HeaderValue::from_static("h3=\":443\""),
            );
            engine
                .inner
                .core
                .cache_alt_svc(&uri, &headers, std::time::Duration::ZERO);
            // Nothing to assert on the cache since there's no authority key,
            // but we verify it doesn't panic
        });
    }
}
