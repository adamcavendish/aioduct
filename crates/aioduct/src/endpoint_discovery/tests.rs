use super::*;
use crate::{NoEndpointsReason, retry::is_retryable_error};

fn discovery(source: AioductError) -> AioductError {
    AioductError::EndpointDiscovery {
        kind: EndpointDiscoveryErrorKind::classify(&source),
        message: source.to_string(),
    }
    .with_url("https://infer.test/".parse().unwrap())
}

#[test]
fn discovery_preserves_io_kinds_and_only_retries_transient_failures() {
    for (kind, retry) in [
        (ErrorKind::TimedOut, true),
        (ErrorKind::ConnectionReset, true),
        (ErrorKind::InvalidData, false),
        (ErrorKind::PermissionDenied, false),
        (ErrorKind::AddrNotAvailable, false),
    ] {
        let error = discovery(AioductError::Io(kind.into()));
        assert!(error.is_dns());
        assert_eq!(error.is_timeout(), kind == ErrorKind::TimedOut);
        assert!(
            matches!(error.inner(), Some(AioductError::EndpointDiscovery {
            kind: EndpointDiscoveryErrorKind::Io(io), message
        }) if *io == kind && !message.is_empty())
        );
        assert!(error.root_cause().is::<AioductError>());
        assert_eq!(is_retryable_error(&error), retry);
    }
    assert!(is_retryable_error(&discovery(AioductError::Timeout)));
    assert!(!is_retryable_error(&discovery(AioductError::Unsupported(
        "resolver".into()
    ))));
}

#[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
#[test]
fn dns_exchange_errors_are_classified_without_parsing_messages() {
    use crate::EndpointDiscoveryErrorKind::{Io, Permanent, ServFail, Timeout, Transient};
    use crate::dns::{DnsEncryptedProtocol, DnsError, DnsHttpKind, DnsQuicKind, DnsWireKind};

    let server = "127.0.0.1:53".parse().unwrap();
    let url: http::Uri = "https://infer.test/".parse().unwrap();

    for (source, expected, retry, timeout) in [
        (AioductError::Dns(DnsError::TimedOut), Timeout, true, true),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::TimedOut),
            }),
            Timeout,
            true,
            true,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::ServerRcode {
                    rcode: Rcode::ServFail.raw_u16(),
                }),
            }),
            ServFail,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::ServerRcode {
                    rcode: Rcode::Refused.raw_u16(),
                }),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Connect {
                    kind: ErrorKind::ConnectionRefused,
                    os_code: None,
                    message: "connection refused".to_owned(),
                }),
            }),
            Io(ErrorKind::ConnectionRefused),
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Io {
                    kind: ErrorKind::BrokenPipe,
                    os_code: None,
                    message: "broken pipe".to_owned(),
                }),
            }),
            Io(ErrorKind::BrokenPipe),
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Io {
                    kind: ErrorKind::WriteZero,
                    os_code: None,
                    message: "short write".to_owned(),
                }),
            }),
            Io(ErrorKind::WriteZero),
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Connect {
                    kind: ErrorKind::TimedOut,
                    os_code: None,
                    message: "connect timed out".to_owned(),
                }),
            }),
            Io(ErrorKind::TimedOut),
            true,
            true,
        ),
        (
            AioductError::Dns(DnsError::Io {
                kind: ErrorKind::TimedOut,
                os_code: None,
                message: "read timed out".to_owned(),
            }),
            Io(ErrorKind::TimedOut),
            true,
            true,
        ),
        (
            AioductError::Dns(DnsError::Io {
                kind: ErrorKind::Other,
                os_code: None,
                message: "transient custom transport error".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Connect {
                kind: ErrorKind::NetworkDown,
                os_code: None,
                message: "network down".to_owned(),
            }),
            Io(ErrorKind::NetworkDown),
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Connect {
                kind: ErrorKind::AddrNotAvailable,
                os_code: None,
                message: "ephemeral port unavailable".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Io {
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "permission denied".to_owned(),
            }),
            Io(ErrorKind::PermissionDenied),
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Connect {
                kind: ErrorKind::InvalidInput,
                os_code: None,
                message: "invalid input".to_owned(),
            }),
            Io(ErrorKind::InvalidInput),
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::InvalidServerTarget {
                server: "0.0.0.0:53".parse().unwrap(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoT,
                port: 53,
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoQ,
                port: 53,
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::TimedOut,
                message: "quic idle timeout".to_owned(),
            }),
            Timeout,
            true,
            true,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::StatelessReset,
                message: "stateless reset".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose {
                    code: DnsQuicKind::DOQ_PROTOCOL_ERROR,
                },
                message: "DOQ_PROTOCOL_ERROR".to_owned(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::StreamReset {
                    code: DnsQuicKind::DOQ_INTERNAL_ERROR,
                },
                message: "DOQ_INTERNAL_ERROR".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::StreamReset {
                    code: DnsQuicKind::DOQ_PROTOCOL_ERROR,
                },
                message: "RFC 9250 §4.3.4 unexpected RESET_STREAM code".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::Transport { code: 0 },
                message: "QUIC transport NO_ERROR".to_owned(),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::Transport { code: 0x0a },
                message: "QUIC transport PROTOCOL_VIOLATION".to_owned(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::StreamStopped { code: None },
                message: "unexpected STOP_SENDING".to_owned(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Quic {
                kind: DnsQuicKind::Protocol,
                message: "unexpected server stream".to_owned(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::UnexpectedEof),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Http {
                    kind: DnsHttpKind::UnexpectedStatus { status: 503 },
                    message: "service unavailable".to_owned(),
                }),
            }),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::Http {
                    kind: DnsHttpKind::UnexpectedStatus { status: 400 },
                    message: "bad request".to_owned(),
                }),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::NoNameServers),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Wire(DnsWireKind::EmptyName)),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Entropy {
                os_code: None,
                message: "csprng interrupted".to_owned(),
            }),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::Entropy {
                os_code: None,
                message: "csprng timed out".to_owned(),
            })
            .with_url(url.clone()),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Io(crate::error::IoError::new(
                ErrorKind::TimedOut,
                "DNS socket timed out",
            )),
            Io(ErrorKind::TimedOut),
            true,
            true,
        ),
        (
            AioductError::Io(crate::error::IoError::new(
                ErrorKind::PermissionDenied,
                "DNS query denied",
            )),
            Io(ErrorKind::PermissionDenied),
            false,
            false,
        ),
        (
            AioductError::Dns(DnsError::AllServersFailed {
                last_server: server,
                last_failure: Box::new(DnsError::ServerRcode {
                    rcode: Rcode::ServFail.raw_u16(),
                }),
            })
            .with_url(url.clone()),
            ServFail,
            true,
            false,
        ),
        (
            AioductError::Context {
                url: Some(Box::new(url.clone())),
                remote_addr: None,
                source: Box::new(AioductError::Io(crate::error::IoError::new(
                    ErrorKind::ConnectionReset,
                    "DNS connection reset",
                ))),
            },
            Io(ErrorKind::ConnectionReset),
            true,
            false,
        ),
        (
            AioductError::Dns(DnsError::TimedOut)
                .with_url(url.clone())
                .with_url(url.clone()),
            Timeout,
            true,
            true,
        ),
    ] {
        assert!(source.is_dns(), "source should match is_dns(): {source:?}");
        let error = discovery(source);
        assert!(
            matches!(error.inner(), Some(AioductError::EndpointDiscovery { kind, .. }) if *kind == expected),
            "unexpected classification for {error:?}, expected {expected:?}"
        );
        assert_eq!(is_retryable_error(&error), retry, "{error:?}");
        assert_eq!(error.is_timeout(), timeout, "{error:?}");
        assert!(error.is_dns(), "{error:?}");
    }

    for source in [
        AioductError::Unsupported("custom resolver failure".to_owned()),
        AioductError::Context {
            url: Some(Box::new(url)),
            remote_addr: None,
            source: Box::new(AioductError::Unsupported(
                "custom resolver failure".to_owned(),
            )),
        },
    ] {
        assert!(!source.is_dns(), "{source:?}");
        let error = discovery(source);
        assert!(matches!(
            error.inner(),
            Some(AioductError::EndpointDiscovery {
                kind: Permanent,
                ..
            })
        ));
        assert!(!is_retryable_error(&error));
        assert!(!error.is_timeout());
    }

    let existing = discovery(AioductError::EndpointDiscovery {
        kind: ServFail,
        message: "already classified".to_owned(),
    });
    assert_eq!(EndpointDiscoveryErrorKind::classify(&existing), ServFail);
}

#[test]
fn no_eligible_endpoints_is_not_a_retryable_discovery_failure() {
    for reason in [
        NoEndpointsReason::ConfirmedEmpty,
        NoEndpointsReason::MaxStaleExceeded,
        NoEndpointsReason::AllUnready,
        NoEndpointsReason::AllIsolated,
        NoEndpointsReason::AddressFamilyMismatch,
    ] {
        let error = AioductError::NoAvailableEndpoints { reason }
            .with_url("https://infer.test/".parse().unwrap());
        assert!(
            matches!(error.inner(), Some(AioductError::NoAvailableEndpoints { reason: cause }) if *cause == reason)
        );
        assert!(!error.is_dns());
        assert!(!is_retryable_error(&error));
    }
}

#[cfg(any(not(target_arch = "wasm32"), feature = "__fuzz"))]
#[test]
fn encrypted_dns_transport_errors_classify_tls_permanent_and_http_by_kind() {
    use crate::dns::{DnsError, DnsHttpKind, DnsTlsKind};

    let server = "127.0.0.1:853".parse().unwrap();
    for (transport_err, expected, retry) in [
        (
            DnsError::Tls {
                kind: DnsTlsKind::Certificate,
                message: "certificate verify failed".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                message: "unexpected ALPN".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 503 },
                message: "service unavailable".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 408 },
                message: "request timeout".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 425 },
                message: "too early".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 429 },
                message: "too many requests".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::GoAway { reason: Some(0) },
                message: "server sent GOAWAY".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::StreamReset { reason: Some(8) },
                message: "stream canceled".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::StreamReset {
                    reason: Some(crate::error::HttpProtocolError::H3_REQUEST_REJECTED),
                },
                message: "HTTP/3 request rejected".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::StreamReset {
                    reason: Some(crate::error::HttpProtocolError::H3_VERSION_FALLBACK),
                },
                message: "HTTP/3 version fallback".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::Canceled,
                message: "request canceled".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::TimedOut,
                message: "http keep-alive ping timed out".to_owned(),
            },
            EndpointDiscoveryErrorKind::Timeout,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::Transport,
                message: "http transport error".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 400 },
                message: "bad request".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::InvalidContentType,
                message: "wrong content-type".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            DnsError::Http {
                kind: DnsHttpKind::Protocol,
                message: "malformed HTTP response".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
    ] {
        let source = AioductError::Dns(DnsError::AllServersFailed {
            last_server: server,
            last_failure: Box::new(transport_err),
        });
        let error = discovery(source);
        assert!(
            matches!(error.inner(), Some(AioductError::EndpointDiscovery { kind, .. }) if *kind == expected),
            "unexpected classification for {error:?}"
        );
        assert_eq!(is_retryable_error(&error), retry);
    }
}

#[test]
fn classify_maps_http_protocol_and_proxy_errors() {
    use crate::proxy::{ProxyError, ProxyProtocol, Socks5ReplyCode};
    use crate::{HttpProtocolError, HttpProtocolVersion, PeerOrigin};

    let url: http::Uri = "https://resolver.example/dns-query".parse().unwrap();

    for (source, expected, retry) in [
        (
            AioductError::HttpProtocol(HttpProtocolError::Io {
                kind: ErrorKind::ConnectionReset,
                os_code: None,
                message: "reset".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Io(ErrorKind::ConnectionReset),
            true,
        ),
        (
            AioductError::HttpProtocol(HttpProtocolError::Timeout {
                version: Some(HttpProtocolVersion::Http2),
                message: "ping timeout".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Timeout,
            true,
        ),
        (
            AioductError::HttpProtocol(HttpProtocolError::Http2GoAway {
                origin: PeerOrigin::Remote,
                reason_code: HttpProtocolError::H2_NO_ERROR,
                last_stream_id: 0,
                message: "goaway".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            AioductError::HttpProtocol(HttpProtocolError::Parse {
                message: "malformed".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            AioductError::Proxy(ProxyError::Io {
                protocol: ProxyProtocol::Http,
                kind: ErrorKind::ConnectionRefused,
                os_code: None,
                message: "refused".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Io(ErrorKind::ConnectionRefused),
            true,
        ),
        (
            AioductError::Proxy(ProxyError::Io {
                protocol: ProxyProtocol::Https,
                kind: ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            }),
            EndpointDiscoveryErrorKind::Io(ErrorKind::PermissionDenied),
            false,
        ),
        (
            AioductError::Proxy(ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::HostUnreachable,
            }),
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            AioductError::Proxy(ProxyError::ConnectRejected {
                status: http::StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: Vec::new(),
            }),
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            AioductError::Entropy {
                os_code: Some(38),
                message: "entropy unavailable".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
    ] {
        assert_eq!(EndpointDiscoveryErrorKind::classify(&source), expected);
        assert_eq!(expected.is_retryable(), retry);
        let wrapped = source.with_url(url.clone());
        assert_eq!(EndpointDiscoveryErrorKind::classify(&wrapped), expected);
    }
}
