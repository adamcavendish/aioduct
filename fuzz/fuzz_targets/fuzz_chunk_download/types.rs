use aioduct::__fuzz::chunk_download::{DeliveryMode, PartSizing, UnixTime};
use aioduct::chunk_download::{Probe, Validator};
use http::HeaderMap;

pub(crate) const CALLER_PREFIX: &[u8] = b"CALLER-PREFIX:";
pub(crate) const PRIMARY_URL: &str = "http://example.com/object";
pub(crate) const ALT_URL: &str = "http://example.com/other";
pub(crate) const MAX_POLL_ROUNDS: usize = 4096;
pub(crate) const MAX_FUZZ_REQUESTS: usize = 32;
pub(crate) const MAX_FUZZ_SINK_BYTES: u64 = 64 * 1024;
pub(crate) const STRONG_ETAG_V1: &str = "\"fuzz-v1\"";
pub(crate) const STRONG_LM_DATE: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
pub(crate) const STRONG_DATE_HEADER: &str = "Wed, 21 Oct 2015 07:29:05 GMT";
pub(crate) const FUZZ_WALL_SECS: u64 = 1_796_947_200;
pub(crate) const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(FUZZ_WALL_SECS as i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzProbe {
    Head,
    Get,
}

impl From<FuzzProbe> for Probe {
    fn from(value: FuzzProbe) -> Self {
        match value {
            FuzzProbe::Head => Self::Head,
            FuzzProbe::Get => Self::Get,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzPartSizing {
    Chunks(usize),
    ChunkBytes(u64),
}

impl From<FuzzPartSizing> for PartSizing {
    fn from(value: FuzzPartSizing) -> Self {
        match value {
            FuzzPartSizing::Chunks(n) => Self::Chunks(n),
            FuzzPartSizing::ChunkBytes(sz) => Self::ChunkBytes(sz),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzValidator {
    Strong,
    StrongEtag,
    None,
}

impl From<FuzzValidator> for Validator {
    fn from(value: FuzzValidator) -> Self {
        match value {
            FuzzValidator::Strong => Self::Strong,
            FuzzValidator::StrongEtag => Self::StrongEtag,
            FuzzValidator::None => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzServerValidator {
    StrongEtag,
    StrongLastModified,
    WeakEtag,
    Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzOracleServerMode {
    CleanRanged,
    PrefixSubrange {
        max_part_len: u64,
    },
    FullReplacementOnPart {
        trigger_get_idx: usize,
        status_203: bool,
    },
    HeadFallbackGet {
        head_status: u16,
    },
    ProbeGet416 {
        unsatisfied_total: Option<u64>,
    },
    TransientRetryThenSucceed {
        fail_get_idx: usize,
        mid_body_fail: bool,
    },
    EncodedOmittedOn206 {
        use_gzip: bool,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzOracleScenario {
    pub payload: Vec<u8>,
    pub replacement_payload: Vec<u8>,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub server_validator: FuzzServerValidator,
    pub server_mode: FuzzOracleServerMode,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub frame_split: usize,
    pub yield_pending_once: bool,
    pub cancel_after_polls: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzBodyFault {
    None,
    RetryableIo,
    FatalOther,
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzScriptedResponse {
    pub send_fault: FuzzBodyFault,
    pub status: u16,
    pub use_alt_url: bool,
    pub headers: HeaderMap,
    pub body_frames: Vec<Vec<u8>>,
    pub trailing_body_fault: FuzzBodyFault,
    pub yield_pending_once: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzAdversarialScenario {
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub fail_sink_on_prepare: bool,
    pub fail_sink_on_write_idx: Option<usize>,
    pub head_response: FuzzScriptedResponse,
    pub get_responses: Vec<FuzzScriptedResponse>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzDriverMode {
    Send,
    Local,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzDriverServerMode {
    CleanRanged,
    FallbackNoRanges,
    PrefixSubrange {
        max_part_len: u64,
    },
    FullReplacement {
        trigger_get_idx: usize,
        status_203: bool,
    },
    ProbeGet416Empty,
    TransientTruncatedBody {
        fail_get_idx: usize,
    },
    ValidatorMismatchOnPart {
        trigger_get_idx: usize,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzDriverScenario {
    pub payload: Vec<u8>,
    pub replacement_payload: Vec<u8>,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub server_validator: FuzzServerValidator,
    pub server_mode: FuzzDriverServerMode,
    pub no_decompression: bool,
    pub engine_no_decompression: bool,
    pub use_default_engine_retry: bool,
    pub use_custom_provider: bool,
    pub fail_checkout: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub read_chunk_cap: usize,
    pub yield_pending_once: bool,
    pub entry_mask: u8,
    pub cancel_after_polls: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzDeliveryMode {
    SingleBuffer,
    Chunks,
    Sink,
}

impl From<FuzzDeliveryMode> for DeliveryMode {
    fn from(value: FuzzDeliveryMode) -> Self {
        match value {
            FuzzDeliveryMode::SingleBuffer => Self::SingleBuffer,
            FuzzDeliveryMode::Chunks => Self::Chunks,
            FuzzDeliveryMode::Sink => Self::Sink,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzMachineScenario {
    pub delivery: FuzzDeliveryMode,
    pub probe: FuzzProbe,
    pub sizing: FuzzPartSizing,
    pub concurrency: Option<usize>,
    pub validator_policy: FuzzValidator,
    pub no_decompression: bool,
    pub max_bytes: Option<u64>,
    pub max_retries: u32,
    pub budget_tokens: Option<u32>,
    pub gzip_supported: bool,
    pub client_max_decoded_size: Option<u64>,
    pub head_response: FuzzScriptedResponse,
    pub get_responses: Vec<FuzzScriptedResponse>,
    pub order_seed: u64,
    pub early_timer_wake: bool,
    pub cancel_at_step: Option<usize>,
    pub inject_prepare_error: bool,
    pub inject_sink_error_frame_idx: Option<usize>,
    pub inject_decompress_error: bool,
    pub chunk_invariance_payload: Vec<u8>,
    pub chunk_invariance_splits: Vec<u8>,
}
