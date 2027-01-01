//! Thin internal re-export facade for the `fuzz_chunk_download` target.
//!
//! Keeps already-public types such as [`Response`](crate::response::Response)
//! encapsulated by wrapping their `pub(crate)` constructors instead of widening
//! public API items.

#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use http::Uri;

pub use super::driver::{ChunkDriverMode, EngineTransport, LeasedBody};
pub use super::engine::{
    DownloadTransport, GetOptions, OmittedEncodingPolicy, finish_head_probe,
    reconcile_part_encodings, run_download_into,
};
pub use super::machine::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DecodeCapabilities, DeliveryMode, DownloadCompletion, DownloadConfig, EncodedPartPolicy,
    ExpectedChunkRange, FrameDisposition, HeadProbe, PartAction, PartFinish, PartId, PartSizing,
    PartStreamMachine, PolicySnapshot, RangedPartSpec, RangedPhaseConfig, RequestId,
    RetryBudgetEffect, accept_ranges_supports_bytes, classify_head_probe, plan_ranges,
    validate_part_headers, validate_probe_get_headers,
};
pub use super::parallel::{
    run_download_chunks_local, run_download_chunks_send, run_download_to_sink_local,
    run_download_to_sink_send,
};
pub use super::validator::{SelectedValidator, extract_validator, trim_ows};
pub use crate::core::time::{MonoTime, UnixTime};
pub use crate::decompress::AcceptEncoding;

/// Wrap `pub(crate) Response::new` for out-of-crate fuzz transports.
pub fn response_new<B>(inner: http::Response<B>, url: Uri) -> crate::response::Response<B> {
    crate::response::Response::new(inner, url)
}

/// Build an [`AcceptEncoding`] configured with gzip enabled when the `gzip`
/// feature is active.
pub fn make_gzip_accept_encoding() -> AcceptEncoding {
    #[allow(unused_mut)]
    let mut accept = AcceptEncoding::none();
    #[cfg(feature = "gzip")]
    {
        accept.gzip = true;
    }
    accept
}
