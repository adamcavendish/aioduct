use super::*;
#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
use crate::EndpointDiscoveryErrorKind::{Permanent, ServFail, Timeout, Transient};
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

#[cfg(all(feature = "hickory-dns", not(target_arch = "wasm32")))]
#[test]
fn hickory_transient_errors_are_classified_without_parsing_messages() {
    for (source, expected, retry, timeout) in [
        (NetError::Timeout, Timeout, true, true),
        (NetError::Busy, Transient, true, false),
        (
            NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
            ServFail,
            true,
            false,
        ),
        (
            NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
            Permanent,
            false,
            false,
        ),
    ] {
        let error = discovery(AioductError::Other(Box::new(source)));
        assert!(
            matches!(error.inner(), Some(AioductError::EndpointDiscovery {kind, ..}) if *kind == expected)
        );
        assert_eq!(is_retryable_error(&error), retry, "{error:?}");
        assert_eq!(error.is_timeout(), timeout);
    }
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
