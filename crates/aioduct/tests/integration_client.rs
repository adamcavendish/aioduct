mod basic_requests;
mod decompression;
mod observability;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod redirects;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod retry;
mod streaming;
