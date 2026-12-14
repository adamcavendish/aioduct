use super::*;

#[test]
fn load_balancing_defaults_to_unbounded_staleness_and_separate_refresh_intervals() {
    let config = ClientSideLoadBalancingConfig::default();
    assert_eq!(config.refresh_interval, Duration::from_secs(5));
    assert_eq!(config.min_refresh_interval, Duration::from_secs(1));
    assert_eq!(config.max_stale, None);
}

#[cfg(feature = "wasm")]
#[test]
fn wasm_fetch_rejects_client_side_load_balancing_even_after_observer_change() {
    let result = crate::WasmClient::builder()
        .client_side_load_balancing(Default::default())
        .observer(crate::NoopObserver)
        .build();
    assert!(matches!(result, Err(crate::AioductError::Unsupported(_))));
}

#[cfg(feature = "wasi-p2")]
#[test]
fn wasi_http_rejects_client_side_load_balancing_even_after_observer_change() {
    let result = crate::WasiClient::builder()
        .client_side_load_balancing(ClientSideLoadBalancingConfig::default())
        .observer(crate::NoopObserver)
        .build();
    assert!(matches!(result, Err(crate::AioductError::Unsupported(_))));
}
