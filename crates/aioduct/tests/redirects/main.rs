#![cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]

#[cfg(feature = "tokio")]
mod auth_headers;
mod content_headers;
#[cfg(feature = "tokio")]
mod cookie_jar;
#[cfg(feature = "tokio")]
mod edge_safety;
#[cfg(feature = "tokio")]
mod fragments;
mod header_safety;
#[cfg(feature = "tokio")]
mod method_replay;
mod multi_runtime;
#[cfg(feature = "tokio")]
mod origin_referer;
#[cfg(feature = "tokio")]
mod policy_limits;
#[cfg(feature = "tokio")]
mod redirect_drain;
mod scheme_safety;
#[cfg(feature = "tokio")]
mod streaming_body;
#[cfg(feature = "tokio")]
mod tokio_cases;
