//! Pure Sans-IO state machines and protocol planning for parallel range
//! downloads (RFC 9110 §§8.8.1, 13.1.5, 14.1–14.4, 15.3.7, 15.5.17).
//!
//! This module tree contains zero `unsafe` code, zero ambient clocks, zero
//! ambient entropy, zero async runtimes, zero OS I/O, and zero compression
//! feature gates:
//! - [`plan`]: pure configuration validation, range partitioning, `HEAD`/`GET`
//!   probe classification, `206` header validation, encoding reconciliation,
//!   and retry/decoded-size policy helpers.
//! - [`part_stream`]: Tier 2 lock-free per-worker data-plane state machine
//!   ([`PartStreamMachine`]) owning per-part header validation, exact/bounded
//!   frame accounting, prefix continuation, and body-retry backoff/budget
//!   effects.
//! - [`coordinator`]: Tier 1 control-plane state machine
//!   ([`ChunkDownloadCoordinator`]) orchestrating probes, `SingleBuffer` /
//!   `Chunks` / `Sink` delivery modes, worker concurrency, encoding agreement,
//!   `CancelWorkers -> WorkersDrained` barriers, full-body fallback/replacement
//!   retries, and final decompression dispatch.

#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

mod coordinator;
mod part_stream;
mod plan;

pub use coordinator::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DownloadCompletion,
};
#[cfg(feature = "__fuzz")]
pub use part_stream::RangedPhaseConfig;
pub use part_stream::{
    FrameDisposition, PartAction, PartFinish, PartStreamMachine, RangedPartSpec,
};
pub use plan::GetOptions;
pub use plan::{
    DecodeCapabilities, DeliveryMode, DownloadConfig, ExpectedChunkRange, PartId, PartSizing,
    PolicySnapshot, RequestId, RetryBudgetEffect,
};
#[cfg(feature = "__fuzz")]
pub use plan::{
    EncodedPartPolicy, HeadProbe, OmittedEncodingPolicy, accept_ranges_supports_bytes,
    classify_head_probe, plan_ranges, reconcile_part_encodings, validate_part_headers,
    validate_probe_get_headers,
};
