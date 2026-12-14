use super::*;
use crate::{NoEndpointsReason, retry::is_retryable_error};

#[test]
fn a_string_uses_unbounded_staleness_and_separate_refresh_intervals() {
    let config = EndpointDiscovery::from("https://infer.example.com");
    assert_eq!(config.origin, "https://infer.example.com");
    assert_eq!(config.refresh_interval, Duration::from_secs(5));
    assert_eq!(config.min_refresh_interval, Duration::from_secs(1));
    assert_eq!(config.max_stale, None);
}

fn discovery(source: AioductError) -> AioductError {
    AioductError::EndpointDiscovery {
        source: Box::new(source),
    }
    .with_url("https://infer.test/".parse().unwrap())
}

#[test]
fn discovery_preserves_the_resolver_error_and_only_retries_transient_failures() {
    for (kind, retry) in [
        (ErrorKind::TimedOut, true),
        (ErrorKind::ConnectionReset, true),
        (ErrorKind::InvalidData, false),
        (ErrorKind::PermissionDenied, false),
    ] {
        let error = discovery(AioductError::Io(kind.into()));
        assert!(error.is_dns());
        assert_eq!(error.is_timeout(), kind == ErrorKind::TimedOut);
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            kind
        );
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
    for (source, retry, timeout) in [
        (NetError::Timeout, true, true),
        (
            NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)),
            true,
            false,
        ),
        (
            NetError::Dns(DnsError::ResponseCode(ResponseCode::Refused)),
            false,
            false,
        ),
    ] {
        let error = discovery(AioductError::Other(Box::new(source)));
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

#[cfg(feature = "wasm")]
#[test]
fn fetch_rejects_registrations_even_after_observer_change() {
    let result = crate::WasmClient::builder()
        .endpoint_discovery("https://infer.test")
        .observer(crate::NoopObserver)
        .build();
    assert!(matches!(result, Err(AioductError::Unsupported(_))));
}

#[cfg(feature = "wasi-p2")]
#[test]
fn wasi_http_rejects_registrations_even_after_observer_change() {
    let result = crate::WasiClient::builder()
        .endpoint_discovery(EndpointDiscovery::new("https://infer.test"))
        .observer(crate::NoopObserver)
        .build();
    assert!(matches!(result, Err(AioductError::Unsupported(_))));
}
