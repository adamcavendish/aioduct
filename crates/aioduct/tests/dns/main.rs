#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns"
))]
mod mock_server;
#[cfg(all(
    any(feature = "tokio", feature = "smol", feature = "compio"),
    feature = "dns"
))]
mod multi_runtime;
