use super::super::*;
use super::with_url;

#[test]
fn is_connect_for_io() {
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionRefused,
        "refused",
    ));
    assert!(err.is_connect());
    assert_eq!(
        err.io(),
        Some(&IoError::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused"
        ))
    );
    assert!(!err.is_status());
    assert!(!err.is_timeout());
    assert!(!err.is_redirect());
}

#[test]
fn blocking_runtime_failures_are_strongly_typed() {
    let cases = [
        (
            AioductError::BlockingInAsyncRuntime,
            "blocking client cannot be used from within an async runtime",
        ),
        (
            AioductError::BlockingSessionPoisoned,
            "blocking runtime session is poisoned",
        ),
        (
            AioductError::BlockingNestedSession,
            "nested blocking runtime session",
        ),
    ];

    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn is_connect_for_tls() {
    let cert_err = AioductError::Tls(crate::tls::TlsError::Certificate {
        message: "bad cert".to_owned(),
    });
    assert!(cert_err.is_connect());
    assert!(cert_err.is_tls());
    assert_eq!(
        cert_err.tls(),
        Some(&crate::tls::TlsError::Certificate {
            message: "bad cert".to_owned(),
        })
    );

    let pem_err = AioductError::Tls(crate::tls::TlsError::PemEmpty);
    assert!(pem_err.is_tls());
    assert!(!pem_err.is_connect());

    let tls_timeout = AioductError::Tls(crate::tls::TlsError::Io {
        kind: std::io::ErrorKind::TimedOut,
        os_code: None,
        message: "handshake timed out".to_owned(),
    });
    assert!(tls_timeout.is_connect());
    assert!(tls_timeout.is_timeout());
}

#[test]
fn is_connect_for_connect_timeout() {
    let err = AioductError::ConnectTimeout;
    assert!(err.is_connect());
    assert!(err.is_timeout());
}

#[test]
fn read_timeout_not_connect() {
    let err = AioductError::ReadTimeout;
    assert!(!err.is_connect());
    assert!(err.is_timeout());
}

#[test]
fn generic_timeout_not_connect() {
    let err = AioductError::Timeout;
    assert!(!err.is_connect());
    assert!(err.is_timeout());
}

#[test]
fn is_status_and_status_accessor() {
    let err = AioductError::Status(http::StatusCode::NOT_FOUND);
    assert!(err.is_status());
    assert_eq!(err.status(), Some(http::StatusCode::NOT_FOUND));
}

#[test]
fn status_returns_none_for_non_status() {
    let err = AioductError::Timeout;
    assert_eq!(err.status(), None);
}

#[test]
fn is_redirect_for_redirect() {
    let err = AioductError::Redirect("missing Location".into());
    assert!(err.is_redirect());
}

#[test]
fn is_redirect_for_too_many() {
    let err = AioductError::TooManyRedirects(10);
    assert!(err.is_redirect());
}

#[test]
fn pool_limit_error_classification_and_details() {
    let err = AioductError::PoolLimit {
        kind: PoolLimitKind::MaxConnectionsPerKey,
        limit: Some(1),
    };

    assert!(err.is_pool());
    assert!(err.is_pool_limit());
    assert!(!err.is_connect());
    assert!(!err.is_timeout());
    assert_eq!(
        err.pool_limit_kind(),
        Some(PoolLimitKind::MaxConnectionsPerKey)
    );
    assert_eq!(err.pool_limit_value(), Some(1));
    assert!(
        err.to_string()
            .contains("max physical connections per key reached")
    );
    assert!(err.to_string().contains("limit: 1"));
}

#[test]
fn url_context_preserves_pool_limit_details() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(
        AioductError::PoolLimit {
            kind: PoolLimitKind::MaxConnectionsPerKey,
            limit: Some(2),
        },
        uri,
    );

    assert!(err.is_pool());
    assert!(err.is_pool_limit());
    assert_eq!(
        err.pool_limit_kind(),
        Some(PoolLimitKind::MaxConnectionsPerKey)
    );
    assert_eq!(err.pool_limit_value(), Some(2));
    assert_eq!(
        err.url().map(|url| url.to_string()),
        Some("http://example.com/".to_owned())
    );
}

#[test]
fn non_connect_errors() {
    assert!(!AioductError::Timeout.is_connect());
    assert!(!AioductError::ReadTimeout.is_connect());
    assert!(!AioductError::Status(http::StatusCode::OK).is_connect());
    assert!(!AioductError::InvalidUrl("bad".into()).is_connect());
    assert!(!AioductError::Redirect("nope".into()).is_connect());
    assert!(!AioductError::TooManyRedirects(5).is_connect());
    assert!(!AioductError::HttpsOnly("http".into()).is_connect());
    assert!(!AioductError::InvalidHeader("bad".into()).is_connect());
    assert!(!AioductError::InvalidMethod("BAD".into()).is_connect());
    assert!(
        !AioductError::BodyEncode {
            kind: BodyEncodeKind::Json,
            message: "encode".into(),
        }
        .is_connect()
    );
    assert!(
        !AioductError::BodyDecode {
            kind: BodyDecodeKind::Utf8 {
                valid_up_to: 0,
                error_len: Some(1),
            },
            message: "utf8".into(),
        }
        .is_connect()
    );
    assert!(
        !AioductError::BodyStream {
            message: "stream".into(),
        }
        .is_connect()
    );
    assert!(
        !AioductError::Entropy {
            os_code: Some(38),
            message: "enosys".into(),
        }
        .is_connect()
    );
    assert!(!AioductError::Internal { message: "bug" }.is_connect());
}

#[test]
fn is_closed_for_io_connection_reset() {
    let err = AioductError::Io(IoError::new(std::io::ErrorKind::ConnectionReset, "reset"));
    assert!(err.is_closed());
}

#[test]
fn is_closed_for_io_broken_pipe() {
    let err = AioductError::Io(IoError::new(std::io::ErrorKind::BrokenPipe, "broken"));
    assert!(err.is_closed());
}

#[test]
fn is_closed_for_io_connection_aborted() {
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionAborted,
        "aborted",
    ));
    assert!(err.is_closed());
}

#[test]
fn is_closed_false_for_other_io() {
    let err = AioductError::Io(IoError::new(std::io::ErrorKind::TimedOut, "timed out"));
    assert!(!err.is_closed());
}

#[test]
fn is_closed_false_for_non_io_errors() {
    assert!(!AioductError::Timeout.is_closed());
    assert!(!AioductError::ConnectTimeout.is_closed());
    assert!(!AioductError::ReadTimeout.is_closed());
    assert!(!AioductError::Status(http::StatusCode::OK).is_closed());
    assert!(!AioductError::InvalidUrl("bad".into()).is_closed());
    assert!(!AioductError::InvalidMethod("BAD".into()).is_closed());
    assert!(!AioductError::Redirect("nope".into()).is_closed());
    assert!(!AioductError::TooManyRedirects(5).is_closed());
    assert!(!AioductError::HttpsOnly("http".into()).is_closed());
    assert!(!AioductError::InvalidHeader("bad".into()).is_closed());
    assert!(
        !AioductError::BodyStream {
            message: "misc".into(),
        }
        .is_closed()
    );
    assert!(
        !AioductError::Entropy {
            os_code: None,
            message: "unsupported".into(),
        }
        .is_closed()
    );
    assert!(
        !AioductError::Entropy {
            os_code: None,
            message: "unsupported".into(),
        }
        .is_timeout()
    );
    assert!(!AioductError::Internal { message: "misc" }.is_closed());
    assert!(
        !AioductError::Tls(crate::tls::TlsError::Certificate {
            message: "bad cert".to_owned(),
        })
        .is_closed()
    );
}

#[test]
fn is_dns_false_for_addr_not_available() {
    // AddrNotAvailable is a local address binding error (EADDRNOTAVAIL),
    // not a DNS resolution failure.
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::AddrNotAvailable,
        "address not available",
    ));
    assert!(!err.is_dns());
}

#[test]
fn is_dns_for_message_containing_dns() {
    let err = AioductError::Io(IoError::new(std::io::ErrorKind::Other, "dns error"));
    assert!(err.is_dns());
}

#[test]
fn is_dns_for_message_containing_resolve() {
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::Other,
        "failed to resolve host",
    ));
    assert!(err.is_dns());
}

#[test]
fn is_dns_for_no_dns_resolver() {
    let err = AioductError::InvalidUrl("no DNS resolver configured".into());
    assert!(err.is_dns());
}

#[test]
fn is_dns_false_for_non_io_errors() {
    assert!(!AioductError::Timeout.is_dns());
    assert!(!AioductError::ConnectTimeout.is_dns());
    assert!(!AioductError::ReadTimeout.is_dns());
    assert!(!AioductError::Status(http::StatusCode::OK).is_dns());
    assert!(
        !AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "bad".to_owned(),
        })
        .is_dns()
    );
    assert!(!AioductError::Redirect("nope".into()).is_dns());
    assert!(!AioductError::TooManyRedirects(5).is_dns());
    let entropy = AioductError::Entropy {
        os_code: Some(38),
        message: "enosys".into(),
    };
    assert!(!entropy.is_dns());
    let wrapped = entropy.with_url("https://example.com/".parse().unwrap());
    assert!(!wrapped.is_dns());
    assert!(!wrapped.is_connect());
    assert!(!wrapped.is_closed());
    assert!(!wrapped.is_timeout());
}

#[test]
fn send_error_is_dns_for_os_error() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    // Linux glibc getaddrinfo failure message
    let err = with_url(
        AioductError::Io(IoError::new(
            std::io::ErrorKind::Other,
            "failed to lookup address information: Name or service not known",
        )),
        uri,
    );
    assert!(err.is_dns());
}

#[test]
fn send_error_is_dns_false() {
    let uri: Uri = "http://example.com/".parse().unwrap();
    let err = with_url(AioductError::Timeout, uri);
    assert!(!err.is_dns());
}

#[test]
fn is_dns_false_for_connection_refused() {
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionRefused,
        "connection refused",
    ));
    assert!(!err.is_dns());
}

#[test]
fn is_closed_for_connection_refused() {
    let err = AioductError::Io(IoError::new(
        std::io::ErrorKind::ConnectionRefused,
        "connection refused",
    ));
    // Connection refused means the connection was never established,
    // so is_closed should return false (it's not a "closed" reused connection).
    assert!(!err.is_closed());
}

#[test]
fn is_dns_for_invalid_url_cannot_resolve() {
    let err = AioductError::InvalidUrl("cannot resolve host.invalid:80: dns error".into());
    assert!(
        err.is_dns(),
        "AioductError::InvalidUrl with 'cannot resolve' should match is_dns()"
    );
}

#[test]
fn is_dns_for_invalid_url_no_dns_resolver() {
    let err = AioductError::InvalidUrl("no DNS resolver configured for host:80".into());
    assert!(
        err.is_dns(),
        "AioductError::InvalidUrl with 'no DNS resolver' should match is_dns()"
    );
}

#[test]
fn is_dns_for_invalid_url_unrelated() {
    let err = AioductError::InvalidUrl("bad url format".into());
    assert!(
        !err.is_dns(),
        "AioductError::InvalidUrl without DNS keywords should not match is_dns()"
    );
}

#[test]
fn is_dns_matches_uppercase_dns_and_io_timed_out_is_timeout() {
    let dns_err = AioductError::Io(IoError::new(
        std::io::ErrorKind::Other,
        "DNS resolution failed: servfail",
    ));
    assert!(dns_err.is_dns());

    let timeout_io = AioductError::Io(IoError::new(
        std::io::ErrorKind::TimedOut,
        "DNS resolution failed: timed out",
    ));
    assert!(timeout_io.is_timeout());
    assert!(timeout_io.is_dns());
}

#[test]
fn is_dns_matches_direct_dns_resolver_errors_and_rejects_unrelated_other() {
    #[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
    {
        use crate::dns::{DnsError, DnsWireKind, DnssecValidationKind};

        let url: Uri = "https://service.example/".parse().unwrap();

        let dnssec_err = AioductError::Dns(DnsError::DnssecValidation(
            DnssecValidationKind::SignatureVerificationFailed,
        ));
        assert!(dnssec_err.is_dns());
        assert!(!dnssec_err.is_timeout());
        assert!(!dnssec_err.is_connect());
        assert!(!dnssec_err.is_closed());
        assert_eq!(
            dnssec_err.dns().and_then(DnsError::dnssec_validation_kind),
            Some(DnssecValidationKind::SignatureVerificationFailed)
        );
        let wrapped_dnssec = with_url(dnssec_err, url.clone());
        assert!(wrapped_dnssec.is_dns());
        assert!(!wrapped_dnssec.is_timeout());
        assert!(!wrapped_dnssec.is_connect());
        assert!(!wrapped_dnssec.is_closed());
        assert_eq!(wrapped_dnssec.url(), Some(&url));
        assert_eq!(
            wrapped_dnssec
                .dns()
                .and_then(DnsError::dnssec_validation_kind),
            Some(DnssecValidationKind::SignatureVerificationFailed)
        );

        let all_servers_failed = AioductError::Dns(DnsError::AllServersFailed {
            last_server: "127.0.0.1:53".parse().unwrap(),
            last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
        });
        assert!(all_servers_failed.is_dns());
        assert!(!all_servers_failed.is_timeout());
        assert_eq!(all_servers_failed.dns().and_then(DnsError::rcode), Some(2));
        let wrapped_failed = with_url(all_servers_failed, url.clone());
        assert!(wrapped_failed.is_dns());
        assert_eq!(wrapped_failed.dns().and_then(DnsError::rcode), Some(2));

        let dns_timeout = AioductError::Dns(DnsError::TimedOut);
        assert!(dns_timeout.is_dns());
        assert!(dns_timeout.is_timeout());
        assert!(with_url(dns_timeout, url.clone()).is_timeout());

        let no_servers = AioductError::Dns(DnsError::NoNameServers);
        assert!(no_servers.is_dns());
        assert_eq!(no_servers.dns(), Some(&DnsError::NoNameServers));

        let wire_err = AioductError::Dns(DnsError::Wire(DnsWireKind::EmptyName));
        assert!(wire_err.is_dns());
        assert_eq!(
            wire_err.dns(),
            Some(&DnsError::Wire(DnsWireKind::EmptyName))
        );
        assert!(with_url(wire_err, url.clone()).is_dns());

        let direct_entropy = AioductError::Dns(DnsError::Entropy {
            os_code: Some(12),
            message: "csprng unavailable".to_owned(),
        });
        assert!(direct_entropy.is_dns());
        assert!(!direct_entropy.is_timeout());
        assert!(!direct_entropy.is_connect());
        assert!(!direct_entropy.is_closed());
        assert!(
            direct_entropy
                .to_string()
                .contains("DNS cryptographic RNG failed: csprng unavailable")
        );
        assert!(direct_entropy.dns().is_some_and(DnsError::is_entropy));

        let wrapped_entropy = with_url(direct_entropy, url);
        assert!(wrapped_entropy.is_dns());
        assert!(matches!(
            wrapped_entropy.inner(),
            Some(AioductError::Dns(DnsError::Entropy {
                os_code: Some(12),
                ..
            }))
        ));
        assert!(wrapped_entropy.dns().is_some_and(DnsError::is_entropy));
        assert_eq!(
            wrapped_entropy.to_string(),
            "DNS cryptographic RNG failed: csprng unavailable for url (https://service.example/)"
        );
    }

    for msg in [
        "DNS lookup: hostname not found in static hosts table",
        "DNS lookup found no addresses for hostname",
    ] {
        let err = AioductError::Io(IoError::new(std::io::ErrorKind::AddrNotAvailable, msg));
        assert!(err.is_dns(), "expected is_dns() for `{msg}`");
    }

    let unrelated_body_stream = AioductError::BodyStream {
        message: "custom body stream error".to_owned(),
    };
    assert!(!unrelated_body_stream.is_dns());
}

#[test]
fn download_too_large_display_and_classifier() {
    let known = AioductError::DownloadTooLarge {
        limit_bytes: 1024,
        actual_bytes: Some(4096),
    };
    assert!(known.is_download_too_large());
    assert!(!known.is_validator_mismatch());
    assert!(known.to_string().contains("1024"));
    assert!(known.to_string().contains("4096"));

    let wrapped = known.with_url("http://example.com/big".parse().unwrap());
    assert!(wrapped.is_download_too_large());
    assert_eq!(
        wrapped.url().map(ToString::to_string).as_deref(),
        Some("http://example.com/big")
    );

    let unknown = AioductError::DownloadTooLarge {
        limit_bytes: 512,
        actual_bytes: None,
    };
    assert!(unknown.is_download_too_large());
    assert!(unknown.to_string().contains("512"));
}

#[test]
fn validator_mismatch_display_and_classifier() {
    let changed = AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
        header: ValidatorHeader::Etag,
        kind: ValidatorMismatchKind::ValueMismatch,
        expected: "\"v1\"".to_owned(),
        actual: Some("\"v2\"".to_owned()),
    });
    assert!(changed.is_validator_mismatch());
    assert!(changed.is_chunk_download());
    assert!(!changed.is_download_too_large());
    assert!(changed.to_string().contains("\"v1\""));
    assert!(changed.to_string().contains("\"v2\""));

    let missing = AioductError::ChunkDownload(ChunkDownloadError::ValidatorMismatch {
        header: ValidatorHeader::Etag,
        kind: ValidatorMismatchKind::Missing,
        expected: "\"v1\"".to_owned(),
        actual: None,
    })
    .with_url("http://example.com/file".parse().unwrap());
    assert!(missing.is_validator_mismatch());
    assert!(missing.is_chunk_download());
    assert!(missing.to_string().contains("omitted"));
    assert_eq!(
        missing.url().map(ToString::to_string).as_deref(),
        Some("http://example.com/file")
    );
}

#[test]
fn proxy_and_http_protocol_accessors_and_classifiers_unwrap_context() {
    let url: Uri = "https://example.com/api".parse().unwrap();

    let proxy_timeout = AioductError::Proxy(crate::proxy::ProxyError::Io {
        protocol: crate::proxy::ProxyProtocol::Http,
        kind: std::io::ErrorKind::TimedOut,
        os_code: None,
        message: "connect timed out".to_owned(),
    });
    let wrapped_proxy = with_url(proxy_timeout, url.clone());
    assert!(wrapped_proxy.is_proxy());
    assert!(wrapped_proxy.proxy().is_some());
    assert!(wrapped_proxy.is_connect());
    assert!(wrapped_proxy.is_timeout());

    let proxy_config = AioductError::Proxy(crate::proxy::ProxyError::EmptyChain);
    assert!(proxy_config.is_proxy());
    assert!(!proxy_config.is_connect());
    assert!(!proxy_config.is_timeout());

    let h3_timeout = AioductError::HttpProtocol(HttpProtocolError::Timeout {
        version: Some(HttpProtocolVersion::Http3),
        message: "idle timeout".to_owned(),
    });
    let wrapped_proto = with_url(h3_timeout, url.clone());
    assert!(wrapped_proto.is_http_protocol());
    assert!(wrapped_proto.http_protocol().is_some());
    assert!(wrapped_proto.is_timeout());
    assert!(!wrapped_proto.is_connect());

    let h2_goaway = AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
        origin: PeerOrigin::Remote,
        reason_code: HttpProtocolError::H2_NO_ERROR,
        last_stream_id: 3,
        message: "draining".to_owned(),
    });
    assert_eq!(
        h2_goaway
            .http_protocol()
            .and_then(HttpProtocolError::h2_last_stream_id),
        Some(3)
    );
    assert_eq!(
        h2_goaway
            .http_protocol()
            .and_then(HttpProtocolError::h2_reason_code),
        Some(HttpProtocolError::H2_NO_ERROR)
    );
    assert!(
        h2_goaway
            .http_protocol()
            .is_some_and(HttpProtocolError::is_remote_h2_goaway)
    );
    assert!(with_url(h2_goaway, url.clone()).is_closed());

    let dispatch_gone = AioductError::HttpProtocol(HttpProtocolError::DispatchGone {
        message: "dispatch task is gone".to_owned(),
    });
    assert!(!dispatch_gone.is_closed());
    assert!(
        dispatch_gone
            .http_protocol()
            .is_some_and(|p| p.is_h2_disconnect(true))
    );
    assert!(
        !dispatch_gone
            .http_protocol()
            .is_some_and(|p| p.is_h2_disconnect(false))
    );

    let dns_proto = AioductError::HttpProtocol(HttpProtocolError::Io {
        kind: std::io::ErrorKind::Other,
        os_code: None,
        message: "failed to resolve host".to_owned(),
    });
    assert!(with_url(dns_proto, url).is_dns());
}

#[test]
fn quic_crypto_error_satisfies_is_tls_and_is_connect() {
    let url: Uri = "https://example.com/".parse().unwrap();
    for origin in [PeerOrigin::Local, PeerOrigin::Remote] {
        for alert in [0u64, 42, 48, 255] {
            let proto = HttpProtocolError::QuicTransport {
                origin,
                error_code: 0x0100 + alert,
                frame_type: Some("CRYPTO".to_owned()),
                reason: "tls alert".to_owned(),
            };
            assert!(proto.is_tls(), "origin={origin:?} alert={alert}");
            assert!(proto.is_connect(), "origin={origin:?} alert={alert}");
            let err = AioductError::HttpProtocol(proto);
            assert!(err.is_tls());
            assert!(err.is_connect());
            let wrapped = with_url(err, url.clone());
            assert!(wrapped.is_tls());
            assert!(wrapped.is_connect());
        }
    }

    for non_crypto_code in [0x00u64, 0x01, 0x02, 0xff, 0x0200] {
        let proto = HttpProtocolError::QuicTransport {
            origin: PeerOrigin::Remote,
            error_code: non_crypto_code,
            frame_type: None,
            reason: "non-crypto transport error".to_owned(),
        };
        assert!(!proto.is_tls(), "code={non_crypto_code:#x}");
        assert!(!AioductError::HttpProtocol(proto).is_tls());
    }
}

#[test]
fn is_connect_includes_host_and_network_unreachable() {
    use crate::error::QuicDriverErrorKind;

    for kind in [
        std::io::ErrorKind::HostUnreachable,
        std::io::ErrorKind::NetworkUnreachable,
    ] {
        let io_err = AioductError::Io(IoError::new(kind, "unreachable"));
        assert!(io_err.is_connect(), "{kind:?}");

        let proto_io = AioductError::HttpProtocol(HttpProtocolError::Io {
            kind,
            os_code: None,
            message: "unreachable".to_owned(),
        });
        assert!(proto_io.is_connect(), "{kind:?}");

        let quic_io = AioductError::HttpProtocol(HttpProtocolError::QuicDriver {
            kind: QuicDriverErrorKind::Io {
                kind,
                os_code: None,
            },
            endpoint_lost: false,
            message: "udp send failed".to_owned(),
        });
        assert!(quic_io.is_connect(), "{kind:?}");
    }
}
