#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dnssec"
))]
mod dnssec;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3")
))]
mod encrypted;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns",
    feature = "rustls"
))]
mod https_service_binding;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns",
    feature = "http3",
    feature = "rustls"
))]
mod https_service_binding_h3;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns"
))]
pub(crate) mod mock_server;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3")
))]
mod mock_tls_server;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns"
))]
mod multi_runtime;
