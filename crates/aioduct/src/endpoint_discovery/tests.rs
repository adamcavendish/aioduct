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
    use crate::dns::wire::WireError;

    let server = "127.0.0.1:53".parse().unwrap();
    let url: http::Uri = "https://infer.test/".parse().unwrap();

    for (source, expected, retry, timeout) in [
        (
            AioductError::Other(Box::new(ExchangeError::TimedOut)),
            Timeout,
            true,
            true,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::TimedOut,
            })),
            Timeout,
            true,
            true,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::ServerRcode(Rcode::ServFail),
            })),
            ServFail,
            true,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::ServerRcode(Rcode::Refused),
            })),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::Transport(ExchangeTransportError::Connect {
                    message: "connection refused".to_owned(),
                }),
            })),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::Transport(ExchangeTransportError::Io {
                    message: "broken pipe".to_owned(),
                }),
            })),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::AllServersFailed {
                last_server: server,
                last_failure: ServerFailureKind::Transport(ExchangeTransportError::UnexpectedEof),
            })),
            Transient,
            true,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::NoNameServers)),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::Encode(WireError::EmptyName))),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::DnsEntropy(Box::new(std::io::Error::new(
                ErrorKind::Interrupted,
                "csprng interrupted",
            ))),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::DnsEntropy(Box::new(std::io::Error::new(
                ErrorKind::TimedOut,
                "csprng timed out",
            )))
            .with_url(url.clone()),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Other(Box::new(ExchangeError::Entropy(AioductError::DnsEntropy(
                Box::new(std::io::Error::other("unsupported")),
            )))),
            Permanent,
            false,
            false,
        ),
        (
            AioductError::Other(Box::new(std::io::Error::new(
                ErrorKind::TimedOut,
                "DNS socket timed out",
            ))),
            Io(ErrorKind::TimedOut),
            true,
            true,
        ),
        (
            AioductError::Other(Box::new(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "DNS query denied",
            ))),
            Io(ErrorKind::PermissionDenied),
            false,
            false,
        ),
        (
            AioductError::Context {
                url: Some(Box::new(url.clone())),
                remote_addr: None,
                source: Box::new(ExchangeError::AllServersFailed {
                    last_server: server,
                    last_failure: ServerFailureKind::ServerRcode(Rcode::ServFail),
                }),
            },
            ServFail,
            true,
            false,
        ),
        (
            AioductError::Context {
                url: Some(Box::new(url.clone())),
                remote_addr: None,
                source: Box::new(std::io::Error::new(
                    ErrorKind::ConnectionReset,
                    "DNS connection reset",
                )),
            },
            Io(ErrorKind::ConnectionReset),
            true,
            false,
        ),
        (
            AioductError::Context {
                url: Some(Box::new(url.clone())),
                remote_addr: None,
                source: Box::new(
                    AioductError::Other(Box::new(ExchangeError::TimedOut)).with_url(url.clone()),
                ),
            },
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

    #[derive(Debug, thiserror::Error)]
    #[error("custom resolver failure")]
    struct CustomResolverError;

    for source in [
        AioductError::Other(Box::new(CustomResolverError)),
        AioductError::Context {
            url: Some(Box::new(url)),
            remote_addr: None,
            source: Box::new(CustomResolverError),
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
fn encrypted_dns_transport_errors_classify_tls_permanent_and_http_by_status() {
    let server = "127.0.0.1:853".parse().unwrap();
    for (transport_err, expected, retry) in [
        (
            ExchangeTransportError::Tls {
                message: "certificate verify failed".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            ExchangeTransportError::Http {
                status: Some(503),
                message: "service unavailable".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            ExchangeTransportError::Http {
                status: Some(429),
                message: "too many requests".to_owned(),
            },
            EndpointDiscoveryErrorKind::Transient,
            true,
        ),
        (
            ExchangeTransportError::Http {
                status: Some(400),
                message: "bad request".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
        (
            ExchangeTransportError::Http {
                status: None,
                message: "wrong content-type".to_owned(),
            },
            EndpointDiscoveryErrorKind::Permanent,
            false,
        ),
    ] {
        let source = AioductError::Other(Box::new(ExchangeError::AllServersFailed {
            last_server: server,
            last_failure: ServerFailureKind::Transport(transport_err),
        }));
        let error = discovery(source);
        assert!(
            matches!(error.inner(), Some(AioductError::EndpointDiscovery { kind, .. }) if *kind == expected),
            "unexpected classification for {error:?}"
        );
        assert_eq!(is_retryable_error(&error), retry);
    }
}
