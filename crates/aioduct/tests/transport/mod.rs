#[cfg(feature = "tokio")]
mod address_family;
#[cfg(all(feature = "tokio", feature = "tower"))]
mod connector_layers;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod dns_tests;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod endpoint_dispatch;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod http2_config;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod http2_keep_alive;
#[cfg(all(
    feature = "tokio",
    feature = "doh",
    feature = "dot",
    feature = "rustls"
))]
mod manual_doh_dot;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod tcp_options;
#[cfg(feature = "tokio")]
mod tokio_cases;
#[cfg(all(
    feature = "tower",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod tower_candidates;
#[cfg(all(
    feature = "wasmtime",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod wasmtime_host;
