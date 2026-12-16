mod conn_lifecycle;
mod dns;
#[cfg(all(feature = "tokio", feature = "http3", feature = "rustls"))]
mod h3_integration;
mod proxy;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod timeouts;
mod tls;
mod transport;
