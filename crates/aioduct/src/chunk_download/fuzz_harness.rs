use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{self, Future, Ready};
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED,
};
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use http_body::{Body, Frame};

use crate::content_range::is_multipart_byteranges;
use crate::core::time::UnixTime;
use crate::decompress::{AcceptEncoding, parse_content_encodings};
use crate::error::{AioductError, ChunkDownloadError, IoError};
use crate::http_date::fuzz_harness::{assemble_http_date, format_imf_fixdate};
use crate::message_framing::parse_content_length;
use crate::mode::SendMode;
use crate::response::Response;
use crate::retry::{RetryBudget, RetryConfig};
use crate::runtime::{RuntimeCompletion, RuntimePoll};

use super::engine::{
    DownloadTransport, GetOptions, OmittedEncodingPolicy, reconcile_part_encodings,
    run_download_into,
};
use super::parallel::{
    run_download_chunks_local, run_download_chunks_send, run_download_to_sink_local,
    run_download_to_sink_send,
};
use super::validator::{SelectedValidator, extract_validator, trim_ows};
use super::{
    ChunkSink, ChunkedDownloadResult, DownloadConfig, ExpectedChunkRange, HeadProbe, PartSizing,
    Probe, Validator, accept_ranges_supports_bytes, classify_head_probe, finish_head_probe,
    plan_ranges, validate_part_headers, validate_probe_get_headers,
};

const CALLER_PREFIX: &[u8] = b"CALLER-PREFIX:";
const PRIMARY_URL: &str = "http://example.com/object";
const ALT_URL: &str = "http://example.com/other";
const MAX_POLL_ROUNDS: usize = 4096;
const MAX_FUZZ_REQUESTS: usize = 32;
const MAX_FUZZ_SINK_BYTES: u64 = 64 * 1024;
const STRONG_ETAG_V1: &str = "\"fuzz-v1\"";
const STRONG_LM_DATE: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
const STRONG_DATE_HEADER: &str = "Wed, 21 Oct 2015 07:29:05 GMT";
const FUZZ_WALL_SECS: u64 = 1_796_947_200;
const FUZZ_WALL_TIME: UnixTime = UnixTime::from_secs(FUZZ_WALL_SECS as i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzProbe {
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
pub enum FuzzPartSizing {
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
pub enum FuzzValidator {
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
pub enum FuzzServerValidator {
    StrongEtag,
    StrongLastModified,
    WeakEtag,
    Absent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FuzzOracleServerMode {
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
pub struct FuzzOracleScenario {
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
pub enum FuzzBodyFault {
    None,
    RetryableIo,
    FatalOther,
}

#[derive(Clone, Debug)]
pub struct FuzzScriptedResponse {
    pub send_fault: FuzzBodyFault,
    pub status: u16,
    pub use_alt_url: bool,
    pub headers: HeaderMap,
    pub body_frames: Vec<Vec<u8>>,
    pub trailing_body_fault: FuzzBodyFault,
    pub yield_pending_once: bool,
}

#[derive(Clone, Debug)]
pub struct FuzzAdversarialScenario {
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

// ── Deterministic single-threaded SendMode runtime & cooperative poller ──────

type BoxSendTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

thread_local! {
    static FUZZ_SPAWNED_TASKS: RefCell<VecDeque<BoxSendTask>> = const { RefCell::new(VecDeque::new()) };
}

struct QueueResetGuard;

impl Drop for QueueResetGuard {
    fn drop(&mut self) {
        FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
    }
}

struct FuzzSendRuntime;

impl RuntimeCompletion for FuzzSendRuntime {
    type Mode = SendMode;
    type Sleep = Ready<()>;

    fn now() -> Instant {
        Instant::now()
    }

    fn system_time() -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(FUZZ_WALL_SECS)
    }

    fn sleep(_duration: Duration) -> Self::Sleep {
        future::ready(())
    }

    fn sleep_until(_deadline: Instant) -> Self::Sleep {
        future::ready(())
    }

    fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
        block_on_cooperative(future).ok_or(AioductError::Internal {
            message: "fuzz runtime exceeded poll budget",
        })
    }
}

impl RuntimePoll for FuzzSendRuntime {
    fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
        FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().push_back(Box::pin(future)));
    }
}

fn block_on_cooperative<F: Future>(fut: F) -> Option<F::Output> {
    let _reset = QueueResetGuard;
    FUZZ_SPAWNED_TASKS.with(|q| q.borrow_mut().clear());
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut main_fut = pin!(fut);
    let mut main_out = None;

    for _ in 0..MAX_POLL_ROUNDS {
        if main_out.is_none()
            && let Poll::Ready(val) = main_fut.as_mut().poll(&mut cx)
        {
            main_out = Some(val);
        }

        let batch = FUZZ_SPAWNED_TASKS.with(|q| std::mem::take(&mut *q.borrow_mut()));
        if main_out.is_some() {
            assert!(
                batch.is_empty(),
                "parallel chunk download returned before draining all spawned worker tasks"
            );
            return main_out;
        }

        let mut remaining = VecDeque::new();
        for mut task in batch {
            if task.as_mut().poll(&mut cx).is_pending() {
                remaining.push_back(task);
            }
        }
        FUZZ_SPAWNED_TASKS.with(|q| {
            let mut newly_spawned = q.borrow_mut();
            remaining.append(&mut *newly_spawned);
            *newly_spawned = remaining;
        });
    }

    main_out
}

// ── In-memory deterministic Body, Sleep, Sink, and DownloadTransport ─────────

struct YieldOnceSleep {
    pending_left: u8,
}

impl Future for YieldOnceSleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.pending_left > 0 {
            self.pending_left -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

struct FuzzBody {
    frames: VecDeque<Bytes>,
    trailing_fault: FuzzBodyFault,
    yield_per_frame: bool,
    pending_next: bool,
}

impl FuzzBody {
    fn from_frames(frames: Vec<Bytes>, trailing_fault: FuzzBodyFault, yield_once: bool) -> Self {
        Self {
            frames: frames.into(),
            trailing_fault,
            yield_per_frame: yield_once,
            pending_next: yield_once,
        }
    }

    fn from_slice(data: &[u8], split: usize, yield_once: bool) -> Self {
        let split = split.clamp(1, 4);
        let mut frames = VecDeque::new();
        if !data.is_empty() {
            let chunk_size = data.len().div_ceil(split).max(1);
            for chunk in data.chunks(chunk_size) {
                frames.push_back(Bytes::copy_from_slice(chunk));
            }
        }
        Self {
            frames,
            trailing_fault: FuzzBodyFault::None,
            yield_per_frame: yield_once,
            pending_next: yield_once,
        }
    }
}

fn fault_to_error(fault: FuzzBodyFault) -> Option<AioductError> {
    match fault {
        FuzzBodyFault::None => None,
        FuzzBodyFault::RetryableIo => Some(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionReset,
            "fuzz retryable reset",
        ))),
        FuzzBodyFault::FatalOther => Some(AioductError::BodyStream {
            message: "fuzz fatal error".into(),
        }),
    }
}

impl Body for FuzzBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.pending_next {
            self.pending_next = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(bytes) = self.frames.pop_front() {
            if self.yield_per_frame {
                self.pending_next = true;
            }
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        if let Some(err) = fault_to_error(self.trailing_fault) {
            self.trailing_fault = FuzzBodyFault::None;
            return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None)
    }
}

#[derive(Clone, Debug)]
struct RecordedReq {
    method: &'static str,
    range: Option<String>,
    if_range: Option<String>,
    no_decompression: bool,
}

#[derive(Default)]
struct InMemorySinkState {
    buf: Vec<u8>,
    prepare_calls: usize,
    write_calls: usize,
    failed_since_prepare: bool,
}

struct FuzzInMemorySink {
    state: Arc<Mutex<InMemorySinkState>>,
    fail_on_prepare: bool,
    fail_on_write_idx: Option<usize>,
}

impl FuzzInMemorySink {
    fn new(fail_on_prepare: bool, fail_on_write_idx: Option<usize>) -> Self {
        Self {
            state: Arc::new(Mutex::new(InMemorySinkState::default())),
            fail_on_prepare,
            fail_on_write_idx,
        }
    }
}

impl ChunkSink for FuzzInMemorySink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.prepare_calls += 1;
        guard.failed_since_prepare = false;
        if self.fail_on_prepare {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink prepare error".into(),
            )));
        }
        if let Some(sz) = total_size
            && sz > MAX_FUZZ_SINK_BYTES
        {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink size cap exceeded".into(),
            )));
        }
        guard.buf.clear();
        if let Some(sz) = total_size {
            guard.buf.resize(sz as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let idx = guard.write_calls;
        guard.write_calls += 1;
        if self.fail_on_write_idx == Some(idx) {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink write error".into(),
            )));
        }
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink offset overflow".into(),
            ))
        })?;
        if end > MAX_FUZZ_SINK_BYTES {
            guard.failed_since_prepare = true;
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "fuzz sink write cap exceeded".into(),
            )));
        }
        let start_usize = offset as usize;
        let end_usize = end as usize;
        if guard.buf.len() < end_usize {
            guard.buf.resize(end_usize, 0);
        }
        guard.buf[start_usize..end_usize].copy_from_slice(&data);
        Ok(())
    }
}

fn build_response(
    url_str: &str,
    status: StatusCode,
    headers: HeaderMap,
    body: FuzzBody,
) -> Result<Response<FuzzBody>, AioductError> {
    let mut http_resp = http::Response::new(body);
    *http_resp.status_mut() = status;
    *http_resp.headers_mut() = headers;
    let uri: Uri = url_str
        .parse()
        .unwrap_or_else(|_| Uri::from_static(PRIMARY_URL));
    Ok(Response::new(http_resp, uri))
}

fn verify_request_invariants(req: &RecordedReq) {
    if req.method == "HEAD" {
        assert!(
            req.range.is_none() && req.if_range.is_none() && req.no_decompression,
            "HEAD probe must not send Range/If-Range and must disable auto-decompression: {req:?}"
        );
    }
    // RFC 9110 §13.1.5: A client MUST NOT generate an If-Range header field in
    // a request that does not contain a Range header field.
    assert!(
        req.if_range.is_none() || req.range.is_some(),
        "chunk_download emitted If-Range without Range: {req:?}"
    );
    // RFC 9110 §13.1.5: A client MUST NOT generate an If-Range header field
    // containing an entity tag that is marked as weak.
    if let Some(if_range) = req.if_range.as_deref() {
        assert!(
            !if_range.starts_with("W/") && !if_range.starts_with("w/"),
            "chunk_download emitted weak entity tag in If-Range: {if_range}"
        );
    }
}

fn verify_chunks_contiguous(res: &ChunkedDownloadResult) -> Vec<u8> {
    let mut cursor: u64 = 0;
    let mut flat = Vec::new();
    for chunk in &res.chunks {
        assert!(
            !chunk.data.is_empty(),
            "ChunkedDownloadResult must not contain empty chunks: {res:?}"
        );
        assert_eq!(
            chunk.offset, cursor,
            "ChunkedDownloadResult chunks must be contiguous and ascending: {res:?}"
        );
        cursor = cursor.saturating_add(chunk.data.len() as u64);
        flat.extend_from_slice(&chunk.data);
    }
    assert_eq!(
        cursor, res.total_size,
        "ChunkedDownloadResult total_size must equal sum of chunk lengths: {res:?}"
    );
    flat
}

fn unix_secs_to_imf_fixdate(secs: u64) -> Option<HeaderValue> {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u8;
    let min = ((rem % 3600) / 60) as u8;
    let sec = (rem % 60) as u8;
    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    if month <= 2 {
        year += 1;
    }
    let parsed = assemble_http_date(year, month, day, hour, min, sec)?;
    format_imf_fixdate(parsed)
}

fn is_valid_etagc_oracle(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80
}

// ── 1. Validator invariants (chunk_download/validator.rs) ────────────────────

pub fn check_validator_invariants(
    probe_headers: &HeaderMap,
    part_headers: &HeaderMap,
    lm_unix_secs: u64,
    date_delta_secs: i16,
) {
    let strong = extract_validator(probe_headers, Validator::Strong, FUZZ_WALL_TIME);
    let strong_etag = extract_validator(probe_headers, Validator::StrongEtag, FUZZ_WALL_TIME);
    let unvalidated = extract_validator(probe_headers, Validator::None, FUZZ_WALL_TIME);

    // Validator::None always yields Unvalidated, sends no If-Range, and accepts any part headers.
    assert_eq!(unvalidated, Some(SelectedValidator::Unvalidated));
    if let Some(ref val) = unvalidated {
        assert!(!val.sends_if_range());
        assert!(val.if_range_header().is_none());
        assert!(
            val.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                .is_ok()
        );
    }

    // Validator::StrongEtag never returns StrongLastModified or Unvalidated.
    assert!(
        !matches!(
            strong_etag,
            Some(SelectedValidator::StrongLastModified(_) | SelectedValidator::Unvalidated)
        ),
        "Validator::StrongEtag returned non-etag validator: {strong_etag:?}"
    );

    let etag_count = probe_headers.get_all(ETAG).iter().count();

    match &strong {
        Some(SelectedValidator::StrongEtag(val)) => {
            assert_eq!(etag_count, 1);
            assert_eq!(strong_etag, strong);
            let bytes = val.as_bytes();
            assert!(bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"');
            assert!(
                bytes[1..bytes.len() - 1]
                    .iter()
                    .all(|&b| is_valid_etagc_oracle(b))
            );
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Exact match (including OWS) must succeed.
            let mut exact = HeaderMap::new();
            exact.insert(ETAG, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&exact, FUZZ_WALL_TIME).is_ok())
            );

            // Missing ETag must fail with ValidatorMismatch.
            let empty_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME));
            assert!(matches!(empty_res, Some(Err(ref e)) if e.is_validator_mismatch()));

            // Weak version of the same opaque-tag must fail with ValidatorMismatch.
            let mut weak_bytes = Vec::with_capacity(bytes.len() + 2);
            weak_bytes.extend_from_slice(b"W/");
            weak_bytes.extend_from_slice(bytes);
            if let Ok(weak_hv) = HeaderValue::from_bytes(&weak_bytes) {
                let mut weak_map = HeaderMap::new();
                weak_map.insert(ETAG, weak_hv);
                let weak_res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&weak_map, FUZZ_WALL_TIME));
                assert!(matches!(weak_res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate ETag must fail with ValidatorMismatch.
            let mut dup = HeaderMap::new();
            dup.append(ETAG, val.clone());
            dup.append(ETAG, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::StrongLastModified(val)) => {
            // RFC 9110 §13.1.5: Last-Modified must NEVER be chosen when any ETag header exists.
            assert_eq!(
                etag_count, 0,
                "StrongLastModified selected despite ETag presence: {probe_headers:?}"
            );
            assert!(strong_etag.is_none());
            assert!(!val.as_bytes().starts_with(b"\"") && !val.as_bytes().starts_with(b"W/"));
            assert!(
                strong
                    .as_ref()
                    .is_some_and(SelectedValidator::sends_if_range)
            );
            assert_eq!(
                strong.as_ref().and_then(SelectedValidator::if_range_header),
                Some(val.clone())
            );

            // Omitted Last-Modified on 206 is allowed (RFC 9110 §15.3.7).
            assert!(strong.as_ref().is_some_and(|v| {
                v.validate_part_headers(&HeaderMap::new(), FUZZ_WALL_TIME)
                    .is_ok()
            }));

            // Matching Last-Modified is allowed.
            let mut same = HeaderMap::new();
            same.insert(LAST_MODIFIED, val.clone());
            assert!(
                strong
                    .as_ref()
                    .is_some_and(|v| v.validate_part_headers(&same, FUZZ_WALL_TIME).is_ok())
            );

            // Unexpected ETag (strong, weak, or malformed) must fail.
            for bad_etag in ["\"v1\"", "W/\"v1\"", "not-an-etag"] {
                let mut with_etag = same.clone();
                with_etag.insert(ETAG, HeaderValue::from_static(bad_etag));
                let res = strong
                    .as_ref()
                    .map(|v| v.validate_part_headers(&with_etag, FUZZ_WALL_TIME));
                assert!(matches!(res, Some(Err(ref e)) if e.is_validator_mismatch()));
            }

            // Duplicate Last-Modified must fail.
            let mut dup = same;
            dup.append(LAST_MODIFIED, val.clone());
            let dup_res = strong
                .as_ref()
                .map(|v| v.validate_part_headers(&dup, FUZZ_WALL_TIME));
            assert!(matches!(dup_res, Some(Err(ref e)) if e.is_validator_mismatch()));
        }
        Some(SelectedValidator::Unvalidated) => {
            assert!(
                !matches!(strong, Some(SelectedValidator::Unvalidated)),
                "Validator::Strong must never return Unvalidated"
            );
        }
        None => {
            assert!(strong_etag.is_none());
        }
    }

    // Exercise validate_part_headers on fuzzed part_headers and verify postconditions.
    if let Some(ref sel) = strong {
        let res = sel.validate_part_headers(part_headers, FUZZ_WALL_TIME);
        if res.is_ok() {
            match sel {
                SelectedValidator::StrongEtag(exp) => {
                    let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
                    assert_eq!(etags.len(), 1);
                    assert_eq!(trim_ows(etags[0].as_bytes()), exp.as_bytes());
                }
                SelectedValidator::StrongLastModified(_) => {
                    assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
                    assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
                }
                SelectedValidator::Unvalidated => {}
            }
        } else if let Err(ref err) = res {
            assert!(err.is_validator_mismatch());
        }
    }

    // Also exercise fixed StrongEtag and StrongLastModified validators against fuzzed part_headers.
    let fixed_etag = SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1));
    if fixed_etag
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        let etags: Vec<_> = part_headers.get_all(ETAG).iter().collect();
        assert_eq!(etags.len(), 1);
        assert_eq!(trim_ows(etags[0].as_bytes()), STRONG_ETAG_V1.as_bytes());
    }
    let fixed_lm = SelectedValidator::StrongLastModified(HeaderValue::from_static(STRONG_LM_DATE));
    if fixed_lm
        .validate_part_headers(part_headers, FUZZ_WALL_TIME)
        .is_ok()
    {
        assert_eq!(part_headers.get_all(ETAG).iter().count(), 0);
        assert!(part_headers.get_all(LAST_MODIFIED).iter().count() <= 1);
    }

    // Structured 60-second clock-skew margin oracle (RFC 9110 §8.8.2.2 + Appendix B.4).
    let clamped_lm = lm_unix_secs % 4_102_444_800; // 1970..2100
    let delta = i64::from(date_delta_secs).clamp(-120, 300);
    if let Some(date_secs) = clamped_lm.checked_add_signed(delta)
        && date_secs < 4_102_444_800
        && let (Some(lm_hv), Some(date_hv)) = (
            unix_secs_to_imf_fixdate(clamped_lm),
            unix_secs_to_imf_fixdate(date_secs),
        )
    {
        let mut h = HeaderMap::new();
        h.insert(LAST_MODIFIED, lm_hv.clone());
        h.insert(DATE, date_hv);

        assert!(extract_validator(&h, Validator::StrongEtag, FUZZ_WALL_TIME).is_none());
        let got = extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME);
        if delta >= 60 {
            assert_eq!(got, Some(SelectedValidator::StrongLastModified(lm_hv)));
        } else {
            assert_eq!(got, None);
        }

        // Weak ETag alongside qualifying Date/Last-Modified must still block fallback.
        h.insert(ETAG, HeaderValue::from_static("W/\"weak\""));
        assert_eq!(
            extract_validator(&h, Validator::Strong, FUZZ_WALL_TIME),
            None
        );
    }
}

// ── 2. Planning, HEAD probe, and 206 header validation (chunk_download/mod.rs)

#[allow(clippy::too_many_arguments)]
pub fn check_planning_and_header_invariants(
    small_total: u64,
    huge_total: u64,
    sizing: FuzzPartSizing,
    concurrency: Option<usize>,
    head_status: u16,
    head_headers: &HeaderMap,
    head_trailing_body: &[u8],
    validator_policy: FuzzValidator,
    max_bytes: Option<u64>,
    probe_get_headers: &HeaderMap,
    probe_end: u64,
    part_headers: &HeaderMap,
    range_start: u64,
    range_end: u64,
    range_total: u64,
) {
    // 2a. DownloadConfig validation and probe_get_end invariants.
    let cfg = DownloadConfig {
        probe: Probe::Get,
        sizing: sizing.into(),
        concurrency,
        max_bytes,
        validator: validator_policy.into(),
        retry: None,
        no_decompression: false,
    };
    let expect_zero = matches!(
        cfg.sizing,
        PartSizing::Chunks(0) | PartSizing::ChunkBytes(0)
    ) || cfg.concurrency == Some(0);
    match cfg.validate() {
        Ok(()) => {
            assert!(!expect_zero);
            let p_end = cfg.probe_get_end();
            match cfg.sizing {
                PartSizing::Chunks(_) => assert_eq!(p_end, 0),
                PartSizing::ChunkBytes(sz) => match max_bytes {
                    Some(0) => assert_eq!(p_end, 0),
                    Some(limit) => assert_eq!(p_end, (sz - 1).min(limit - 1)),
                    None => assert_eq!(p_end, sz - 1),
                },
            }
        }
        Err(err) => {
            assert!(expect_zero);
            assert!(matches!(err, AioductError::ZeroLimit { .. }));
        }
    }

    // 2b. ExpectedChunkRange::new invariants.
    match ExpectedChunkRange::new(range_start, range_end, range_total) {
        Ok(r) => {
            assert!(range_start <= range_end && range_end < range_total);
            assert_eq!(r.start(), range_start);
            assert_eq!(r.end(), range_end);
            assert_eq!(r.total(), range_total);
            assert_eq!(r.len(), (range_end - range_start) + 1);
            let hv = r.range_header_value();
            assert!(hv.is_ok());
            if let Ok(hv) = hv {
                assert!(hv.as_bytes().starts_with(b"bytes="));
            }
        }
        Err(_) => {
            assert!(range_start > range_end || range_end >= range_total);
        }
    }

    // 2c. plan_ranges exact partition coverage on bounded totals.
    let safe_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 32)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 512)),
    };
    let bounded_total = small_total % 2049;
    let mut iter = plan_ranges(bounded_total, safe_sizing);
    let initial_rem = iter.remaining();
    let mut ranges = Vec::new();
    while let Some(r) = iter.next() {
        ranges.push(r);
        assert_eq!(
            iter.remaining(),
            initial_rem.saturating_sub(ranges.len() as u64)
        );
    }
    assert_eq!(iter.remaining(), 0);
    if bounded_total == 0 {
        assert!(ranges.is_empty());
    } else {
        assert!(!ranges.is_empty());
        assert_eq!(ranges[0].start(), 0);
        assert_eq!(ranges[ranges.len() - 1].end(), bounded_total - 1);
        let mut sum: u64 = 0;
        for (idx, r) in ranges.iter().enumerate() {
            assert!(r.start() <= r.end() && r.end() < bounded_total);
            assert_eq!(r.total(), bounded_total);
            assert_eq!(r.len(), (r.end() - r.start()) + 1);
            if idx > 0 {
                assert_eq!(
                    ranges[idx - 1].end() + 1,
                    r.start(),
                    "plan_ranges gap or overlap"
                );
            }
            sum += r.len();
        }
        assert_eq!(sum, bounded_total);
        match safe_sizing {
            PartSizing::Chunks(n) => {
                assert_eq!(ranges.len() as u64, (n as u64).min(bounded_total));
            }
            PartSizing::ChunkBytes(sz) => {
                assert_eq!(ranges.len() as u64, bounded_total.div_ceil(sz));
                for r in &ranges {
                    assert!(r.len() <= sz);
                }
            }
        }
    }

    // 2d. Lazy non-overflowing prefix check on huge totals (including u64::MAX).
    let huge_sizing = match sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 64)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.max(1)),
    };
    let mut prev_end: Option<u64> = None;
    for r in plan_ranges(huge_total, huge_sizing).take(8) {
        assert!(r.start() <= r.end() && r.end() < huge_total);
        assert_eq!(r.total(), huge_total);
        assert!(r.len() >= 1);
        if let Some(pe) = prev_end {
            assert_eq!(pe + 1, r.start());
        } else {
            assert_eq!(r.start(), 0);
        }
        prev_end = Some(r.end());
    }

    // 2e. classify_head_probe and finish_head_probe invariants.
    let status = StatusCode::from_u16(head_status).unwrap_or(StatusCode::OK);
    let policy: Validator = validator_policy.into();
    let classified = classify_head_probe(status, head_headers, policy, max_bytes, FUZZ_WALL_TIME);

    match &classified {
        Ok(HeadProbe::Ranged {
            total_size,
            validator,
            ..
        }) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(*total_size > 0);
            assert!(max_bytes.is_none_or(|limit| *total_size <= limit));
            assert!(accept_ranges_supports_bytes(head_headers));
            assert_eq!(
                extract_validator(head_headers, policy, FUZZ_WALL_TIME).as_ref(),
                Some(validator)
            );
        }
        Ok(HeadProbe::FallbackGet) => {}
        Err(err) => {
            assert!(matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ));
            assert!(err.is_download_too_large());
            if let AioductError::DownloadTooLarge {
                limit_bytes,
                actual_bytes: Some(actual),
            } = err
            {
                assert!(actual > limit_bytes);
            }
        }
    }

    if let Ok(head_resp) = build_response(
        PRIMARY_URL,
        status,
        head_headers.clone(),
        FuzzBody::from_slice(head_trailing_body, 2, false),
    ) {
        let finished = block_on_cooperative(finish_head_probe(
            head_resp,
            policy,
            max_bytes,
            FUZZ_WALL_TIME,
        ));
        assert!(finished.is_some());
        if let Some(fin_res) = finished {
            match (&classified, &fin_res) {
                (Ok(a), Ok(b)) => assert_eq!(a, b),
                (Err(a), Err(b)) => {
                    assert_eq!(a.is_download_too_large(), b.is_download_too_large())
                }
                _ => {
                    assert!(
                        classified.is_ok() == fin_res.is_ok(),
                        "finish_head_probe disagreed with classify_head_probe"
                    );
                }
            }
        }
    }

    // 2f. validate_probe_get_headers invariants.
    if let Ok(parsed) = validate_probe_get_headers(probe_get_headers, probe_end) {
        assert!(!is_multipart_byteranges(probe_get_headers));
        assert_eq!(probe_get_headers.get_all(CONTENT_RANGE).iter().count(), 1);
        assert_eq!(parsed.first, 0);
        assert!(parsed.last <= probe_end);
        assert_eq!(parsed.len, (parsed.last - parsed.first) + 1);
        assert!(parsed.complete_length.is_none_or(|t| parsed.last < t));
        if let Ok(Some(cl)) = parse_content_length(probe_get_headers, "probe") {
            assert_eq!(cl, parsed.len);
        }
    }

    // 2g. validate_part_headers invariants.
    let safe_total = range_total.max(1);
    let safe_start = range_start % safe_total;
    let safe_end = (safe_start + (range_end % (safe_total - safe_start))).min(safe_total - 1);
    if let Ok(expected) = ExpectedChunkRange::new(safe_start, safe_end, safe_total) {
        let sel = extract_validator(head_headers, policy, FUZZ_WALL_TIME).unwrap_or_else(|| {
            SelectedValidator::StrongEtag(HeaderValue::from_static(STRONG_ETAG_V1))
        });
        if let Ok(validated) = validate_part_headers(part_headers, expected, &sel, FUZZ_WALL_TIME) {
            assert!(!is_multipart_byteranges(part_headers));
            assert_eq!(part_headers.get_all(CONTENT_RANGE).iter().count(), 1);
            assert!(
                sel.validate_part_headers(part_headers, FUZZ_WALL_TIME)
                    .is_ok()
            );
            assert!(expected.start() <= validated.last && validated.last <= expected.end());
            assert_eq!(validated.len, (validated.last - expected.start()) + 1);
            if let Ok(Some(cl)) = parse_content_length(part_headers, "chunk") {
                assert_eq!(cl, validated.len);
            }
        }
    }

    // 2h. reconcile_part_encodings invariants under both policies.
    let probe_enc = parse_content_encodings(head_headers);
    let part_enc = parse_content_encodings(part_headers);
    let uri = Uri::from_static(PRIMARY_URL);
    let mut agreed_inherit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let inherit_res = reconcile_part_encodings(
        &mut agreed_inherit,
        part_enc.clone(),
        OmittedEncodingPolicy::InheritProbe,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(inherit_res.is_ok());
        assert_eq!(agreed_inherit.as_deref(), Some(probe_enc.as_slice()));
    }
    let mut agreed_explicit = (!probe_enc.is_empty()).then(|| probe_enc.clone());
    let explicit_res = reconcile_part_encodings(
        &mut agreed_explicit,
        part_enc.clone(),
        OmittedEncodingPolicy::RequireExplicit,
        &uri,
    );
    if !probe_enc.is_empty() && part_enc.is_empty() {
        assert!(explicit_res.is_err());
    }
}

// ── 3. Structured end-to-end download oracle across all 5 engine entry points ─

struct OracleTransport {
    scenario: FuzzOracleScenario,
    wire_payload: Vec<u8>,
    wire_encoding: Option<&'static str>,
    accept_encoding: AcceptEncoding,
    state: Mutex<OracleTransportState>,
}

#[derive(Default)]
struct OracleTransportState {
    get_count: usize,
    failed_once: bool,
    recorded: Vec<RecordedReq>,
}

fn maybe_encode_payload(payload: &[u8], use_gzip: bool) -> (Vec<u8>, Option<&'static str>) {
    if use_gzip {
        #[cfg(feature = "gzip")]
        {
            return (
                crate::decompress::fuzz_harness::encode_gzip(payload),
                Some("gzip"),
            );
        }
        #[cfg(not(feature = "gzip"))]
        {
            return (payload.to_vec(), Some("x-fuzz-custom"));
        }
    }
    (payload.to_vec(), Some("x-fuzz-custom"))
}

fn make_accept_encoding() -> AcceptEncoding {
    #[allow(unused_mut)]
    let mut accept = AcceptEncoding::none();
    #[cfg(feature = "gzip")]
    {
        accept.gzip = true;
    }
    accept
}

fn insert_server_validator(headers: &mut HeaderMap, kind: FuzzServerValidator, is_206_part: bool) {
    match kind {
        FuzzServerValidator::StrongEtag => {
            headers.insert(ETAG, HeaderValue::from_static(STRONG_ETAG_V1));
        }
        FuzzServerValidator::StrongLastModified => {
            if !is_206_part {
                headers.insert(LAST_MODIFIED, HeaderValue::from_static(STRONG_LM_DATE));
                headers.insert(DATE, HeaderValue::from_static(STRONG_DATE_HEADER));
            }
        }
        FuzzServerValidator::WeakEtag => {
            headers.insert(ETAG, HeaderValue::from_static("W/\"weak-v1\""));
        }
        FuzzServerValidator::Absent => {}
    }
}

fn parse_range_header(raw: &str) -> Option<(usize, usize)> {
    let spec = raw.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

impl OracleTransport {
    fn new(scenario: FuzzOracleScenario) -> Self {
        let (wire_payload, wire_encoding) = match scenario.server_mode {
            FuzzOracleServerMode::EncodedOmittedOn206 { use_gzip } => {
                maybe_encode_payload(&scenario.payload, use_gzip)
            }
            _ => (scenario.payload.clone(), None),
        };
        Self {
            scenario,
            wire_payload,
            wire_encoding,
            accept_encoding: make_accept_encoding(),
            state: Mutex::new(OracleTransportState::default()),
        }
    }

    fn check_all_recorded(&self) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
    }

    fn full_get_bytes(&self, no_decompression: bool) -> &[u8] {
        // Real HttpEngine decompresses full 200/203 responses automatically when
        // `!opts.no_decompression` and `accept_encoding.will_decode(encoding)`.
        if let Some(enc) = self.wire_encoding
            && !no_decompression
            && self.accept_encoding.will_decode(&[enc.to_owned()])
        {
            &self.scenario.payload
        } else {
            &self.wire_payload
        }
    }
}

impl DownloadTransport for OracleTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);

        let mut headers = HeaderMap::new();
        if let FuzzOracleServerMode::HeadFallbackGet { head_status } = self.scenario.server_mode {
            let status =
                StatusCode::from_u16(head_status).unwrap_or(StatusCode::METHOD_NOT_ALLOWED);
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                headers.insert(ACCEPT_RANGES, HeaderValue::from_static("none"));
                if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
                    headers.insert(CONTENT_LENGTH, hv);
                }
            }
            return future::ready(build_response(
                PRIMARY_URL,
                status,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        if let Ok(hv) = HeaderValue::from_str(&self.wire_payload.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        if let Some(enc) = self.wire_encoding {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(&mut headers, self.scenario.server_validator, false);

        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::OK,
            headers,
            FuzzBody::from_slice(&[], 1, false),
        ))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let range_str = opts
            .range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let if_range_str = opts
            .if_range
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let rec = RecordedReq {
            method: "GET",
            range: range_str.clone(),
            if_range: if_range_str,
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);

        let (get_idx, should_fail_now) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_count;
            guard.get_count += 1;
            guard.recorded.push(rec);
            if idx >= MAX_FUZZ_REQUESTS {
                return future::ready(Err(AioductError::Internal {
                    message: "fuzz request cap",
                }));
            }
            let fail = matches!(
                self.scenario.server_mode,
                FuzzOracleServerMode::TransientRetryThenSucceed { fail_get_idx, .. }
                if idx == fail_get_idx && !guard.failed_once
            );
            if fail {
                guard.failed_once = true;
            }
            (idx, fail)
        };

        // Full GET (no Range header).
        let Some(ref raw_range) = range_str else {
            let data = self.full_get_bytes(opts.no_decompression);
            let mut headers = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&data.len().to_string()) {
                headers.insert(CONTENT_LENGTH, hv);
            }
            if should_fail_now {
                let mid = matches!(
                    self.scenario.server_mode,
                    FuzzOracleServerMode::TransientRetryThenSucceed {
                        mid_body_fail: true,
                        ..
                    }
                );
                if mid {
                    let partial = &data[..data.len() / 2];
                    let body = FuzzBody::from_frames(
                        vec![Bytes::copy_from_slice(partial)],
                        FuzzBodyFault::RetryableIo,
                        self.scenario.yield_pending_once,
                    );
                    return future::ready(build_response(
                        PRIMARY_URL,
                        StatusCode::OK,
                        headers,
                        body,
                    ));
                }
            }
            let body = FuzzBody::from_slice(
                data,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, StatusCode::OK, headers, body));
        };

        // Probe::Get 416 scenario on the first GET.
        if let FuzzOracleServerMode::ProbeGet416 { unsatisfied_total } = self.scenario.server_mode
            && get_idx == 0
        {
            let mut headers = HeaderMap::new();
            if let Some(tot) = unsatisfied_total
                && let Ok(hv) = HeaderValue::from_str(&format!("bytes */{tot}"))
            {
                headers.insert(CONTENT_RANGE, hv);
            }
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        // Full 200/203 replacement triggered on a chosen GET index.
        if let FuzzOracleServerMode::FullReplacementOnPart {
            trigger_get_idx,
            status_203,
        } = self.scenario.server_mode
            && get_idx == trigger_get_idx
        {
            let status = if status_203 {
                StatusCode::NON_AUTHORITATIVE_INFORMATION
            } else {
                StatusCode::OK
            };
            let mut headers = HeaderMap::new();
            if let Ok(hv) =
                HeaderValue::from_str(&self.scenario.replacement_payload.len().to_string())
            {
                headers.insert(CONTENT_LENGTH, hv);
            }
            headers.insert(ETAG, HeaderValue::from_static("\"fuzz-v2\""));
            let body = FuzzBody::from_slice(
                &self.scenario.replacement_payload,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            );
            return future::ready(build_response(PRIMARY_URL, status, headers, body));
        }

        // Empty payload cannot satisfy bytes=0-*; return 416 bytes */0.
        if self.wire_payload.is_empty() {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_RANGE, HeaderValue::from_static("bytes */0"));
            return future::ready(build_response(
                PRIMARY_URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                headers,
                FuzzBody::from_slice(&[], 1, false),
            ));
        }

        let Some((start, req_end)) = parse_range_header(raw_range) else {
            return future::ready(Err(AioductError::InvalidHeader("invalid range".into())));
        };
        let mut end = req_end.min(self.wire_payload.len() - 1);
        if let FuzzOracleServerMode::PrefixSubrange { max_part_len } = self.scenario.server_mode {
            let cap = (max_part_len.max(1) as usize).saturating_sub(1);
            end = end.min(start.saturating_add(cap));
        }
        let slice = &self.wire_payload[start..=end];

        let mut headers = HeaderMap::new();
        if let Ok(hv) =
            HeaderValue::from_str(&format!("bytes {start}-{end}/{}", self.wire_payload.len()))
        {
            headers.insert(CONTENT_RANGE, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&slice.len().to_string()) {
            headers.insert(CONTENT_LENGTH, hv);
        }
        let is_probe_get_first = self.scenario.probe == FuzzProbe::Get && get_idx == 0;
        // Under EncodedOmittedOn206, omit Content-Encoding on non-probe 206 parts when
        // If-Range was sent (to test OmittedEncodingPolicy::InheritProbe); otherwise echo it.
        if let Some(enc) = self.wire_encoding
            && (is_probe_get_first || opts.if_range.is_none())
        {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static(enc));
        }
        insert_server_validator(
            &mut headers,
            self.scenario.server_validator,
            !is_probe_get_first,
        );

        let body = if should_fail_now {
            let partial = &slice[..slice.len() / 2];
            FuzzBody::from_frames(
                vec![Bytes::copy_from_slice(partial)],
                FuzzBodyFault::RetryableIo,
                self.scenario.yield_pending_once,
            )
        } else {
            FuzzBody::from_slice(
                slice,
                self.scenario.frame_split,
                self.scenario.yield_pending_once,
            )
        };
        future::ready(build_response(
            PRIMARY_URL,
            StatusCode::PARTIAL_CONTENT,
            headers,
            body,
        ))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep {
            pending_left: u8::from(self.scenario.yield_pending_once),
        }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub fn run_oracle_download_scenario(scenario: FuzzOracleScenario) {
    let safe_sizing = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => PartSizing::Chunks(n.clamp(1, 8)),
        FuzzPartSizing::ChunkBytes(sz) => PartSizing::ChunkBytes(sz.clamp(1, 128)),
    };
    let retry_cfg = if scenario.max_retries > 0 {
        Some(RetryConfig {
            max_retries: scenario.max_retries.min(3),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            backoff_multiplier: 1.0,
            retry_on_status: true,
            budget: Some(RetryBudget::new(8, 1)),
            classifier: None,
        })
    } else {
        None
    };

    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: safe_sizing,
        concurrency: scenario.concurrency.map(|c| c.clamp(1, 6)),
        max_bytes: scenario.max_bytes,
        validator: scenario.validator_policy.into(),
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into (with caller prefix to verify OutputGuard rollback/preservation)
    let t_into = OracleTransport::new(scenario.clone());
    let mut out = CALLER_PREFIX.to_vec();
    let res_into = block_on_cooperative(run_download_into(&t_into, PRIMARY_URL, &config, &mut out));
    t_into.check_all_recorded();
    assert!(res_into.is_some());
    let Some(res_into) = res_into else {
        return;
    };

    let is_expected_bytes = |actual: &[u8]| -> bool {
        actual == scenario.payload.as_slice()
            || actual == t_into.wire_payload.as_slice()
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
            ) && actual == scenario.replacement_payload.as_slice())
            || (matches!(
                scenario.server_mode,
                FuzzOracleServerMode::ProbeGet416 {
                    unsatisfied_total: Some(0)
                }
            ) && actual.is_empty())
    };

    let expected_bytes = match &res_into {
        Ok(written) => {
            assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
            let appended = &out[CALLER_PREFIX.len()..];
            assert_eq!(*written, appended.len() as u64);
            assert!(
                config.max_bytes.is_none_or(|limit| *written <= limit),
                "run_download_into exceeded max_bytes"
            );
            assert!(
                is_expected_bytes(appended),
                "reassembled bytes did not match expected representation (len={})",
                appended.len()
            );
            Some(appended.to_vec())
        }
        Err(_) => {
            assert_eq!(
                out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on error"
            );
            None
        }
    };

    // 2. run_download_chunks_local
    let t_chunks_local = OracleTransport::new(scenario.clone());
    let res_chunks_local = block_on_cooperative(run_download_chunks_local(
        &t_chunks_local,
        PRIMARY_URL,
        &config,
    ));
    t_chunks_local.check_all_recorded();
    assert!(res_chunks_local.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_local {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_local disagreed with download_into"
            );
        }
    }

    // 3. run_download_to_sink_local
    let t_sink_local = OracleTransport::new(scenario.clone());
    let sink_local = FuzzInMemorySink::new(false, None);
    let sink_local_state = Arc::clone(&sink_local.state);
    let res_sink_local = block_on_cooperative(run_download_to_sink_local(
        &t_sink_local,
        PRIMARY_URL,
        &config,
        sink_local,
    ));
    t_sink_local.check_all_recorded();
    assert!(res_sink_local.is_some());
    if let Some(Ok(written)) = res_sink_local {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_local_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_local disagreed with download_into"
            );
        }
    }

    // 4. run_download_chunks_send (exercises TaskGroup, WorkerDropGuard, SharedParallelJob)
    let t_chunks_send = Arc::new(OracleTransport::new(scenario.clone()));
    let res_chunks_send = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t_chunks_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    t_chunks_send.check_all_recorded();
    assert!(res_chunks_send.is_some());
    if let Some(Ok(chunks_res)) = res_chunks_send {
        let flat = verify_chunks_contiguous(&chunks_res);
        assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        assert!(is_expected_bytes(&flat));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &flat, exp,
                "download_chunks_send disagreed with download_into"
            );
        }
    }

    // 5. run_download_to_sink_send
    let t_sink_send = Arc::new(OracleTransport::new(scenario.clone()));
    let sink_send = FuzzInMemorySink::new(false, None);
    let sink_send_state = Arc::clone(&sink_send.state);
    let res_sink_send = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t_sink_send),
        PRIMARY_URL.to_owned(),
        config.clone(),
        sink_send,
    ));
    t_sink_send.check_all_recorded();
    assert!(res_sink_send.is_some());
    if let Some(Ok(written)) = res_sink_send {
        assert!(config.max_bytes.is_none_or(|l| written <= l));
        let buf = sink_send_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buf
            .clone();
        assert_eq!(buf.len() as u64, written);
        assert!(is_expected_bytes(&buf));
        if let Some(ref exp) = expected_bytes
            && !matches!(
                scenario.server_mode,
                FuzzOracleServerMode::FullReplacementOnPart { .. }
                    | FuzzOracleServerMode::TransientRetryThenSucceed { .. }
            )
        {
            assert_eq!(
                &buf, exp,
                "download_to_sink_send disagreed with download_into"
            );
        }
    }

    // 6. Mid-flight cancellation rollback check on run_download_into (OutputGuard)
    if scenario.cancel_after_polls > 0 && !scenario.payload.is_empty() {
        let mut cancel_scenario = scenario;
        cancel_scenario.yield_pending_once = true;
        cancel_scenario.frame_split = cancel_scenario.frame_split.max(2);
        let t_cancel = OracleTransport::new(cancel_scenario);
        let mut cancel_out = CALLER_PREFIX.to_vec();
        let completed = {
            let mut fut = pin!(run_download_into(
                &t_cancel,
                PRIMARY_URL,
                &config,
                &mut cancel_out
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let mut done = false;
            for _ in 0..cancel_scenario_polls(config.effective_concurrency()) {
                if fut.as_mut().poll(&mut cx).is_ready() {
                    done = true;
                    break;
                }
            }
            done
            // `fut` drops here; if not completed, OutputGuard must truncate `cancel_out`.
        };
        if !completed {
            assert_eq!(
                cancel_out.as_slice(),
                CALLER_PREFIX,
                "OutputGuard must restore caller buffer on mid-flight future cancellation"
            );
        }
        t_cancel.check_all_recorded();
    }
}

fn cancel_scenario_polls(concurrency: usize) -> usize {
    concurrency.clamp(1, 3)
}

// ── 4. Adversarial scripted download fuzzing ─────────────────────────────────

struct ScriptedTransport {
    head: FuzzScriptedResponse,
    gets: Vec<FuzzScriptedResponse>,
    accept_encoding: AcceptEncoding,
    state: Mutex<ScriptedTransportState>,
}

#[derive(Default)]
struct ScriptedTransportState {
    get_idx: usize,
    recorded: Vec<RecordedReq>,
    part_206_count: usize,
    saw_200_or_203: bool,
    saw_416_empty: bool,
    all_206_lacked_strong_validator: bool,
}

impl ScriptedTransport {
    fn new(head: FuzzScriptedResponse, gets: Vec<FuzzScriptedResponse>) -> Self {
        Self {
            head,
            gets,
            accept_encoding: make_accept_encoding(),
            state: Mutex::new(ScriptedTransportState {
                all_206_lacked_strong_validator: true,
                ..ScriptedTransportState::default()
            }),
        }
    }

    fn materialize(
        &self,
        spec: &FuzzScriptedResponse,
        is_get: bool,
    ) -> Result<Response<FuzzBody>, AioductError> {
        if let Some(err) = fault_to_error(spec.send_fault) {
            return Err(err);
        }
        let status = StatusCode::from_u16(spec.status).unwrap_or(StatusCode::OK);
        if is_get {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                status,
                StatusCode::OK | StatusCode::NON_AUTHORITATIVE_INFORMATION
            ) {
                guard.saw_200_or_203 = true;
            } else if status == StatusCode::RANGE_NOT_SATISFIABLE {
                guard.saw_416_empty = true;
            } else if status == StatusCode::PARTIAL_CONTENT {
                guard.part_206_count += 1;
                if extract_validator(&spec.headers, Validator::Strong, FUZZ_WALL_TIME).is_some() {
                    guard.all_206_lacked_strong_validator = false;
                }
            }
        }
        let url = if spec.use_alt_url {
            ALT_URL
        } else {
            PRIMARY_URL
        };
        let frames = spec
            .body_frames
            .iter()
            .map(|f| Bytes::copy_from_slice(f))
            .collect();
        let body = FuzzBody::from_frames(frames, spec.trailing_body_fault, spec.yield_pending_once);
        build_response(url, status, spec.headers.clone(), body)
    }

    fn check_invariants(&self, policy: Validator, succeeded: bool) {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for req in &guard.recorded {
            verify_request_invariants(req);
        }
        // Under Validator::StrongEtag, if the server never returned a 200/203 or 416
        // and no 206 had a strong validator, combining >= 2 partial responses must never succeed.
        if succeeded
            && policy == Validator::StrongEtag
            && !guard.saw_200_or_203
            && !guard.saw_416_empty
            && guard.part_206_count >= 2
        {
            assert!(
                !guard.all_206_lacked_strong_validator,
                "multi-part 206 assembly succeeded under Validator::StrongEtag with zero strong validators"
            );
        }
    }
}

impl DownloadTransport for ScriptedTransport {
    type Body = FuzzBody;
    type Sleep = YieldOnceSleep;
    type RequestFut<'a>
        = Ready<Result<Response<FuzzBody>, AioductError>>
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        _url: &'a str,
        _retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "HEAD",
            range: None,
            if_range: None,
            no_decompression: true,
        };
        verify_request_invariants(&rec);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .recorded
            .push(rec);
        future::ready(self.materialize(&self.head, false))
    }

    fn send_get<'a>(
        &'a self,
        _url: &'a str,
        opts: GetOptions,
        _retry: Option<&'a RetryConfig>,
        _attempt: &'a mut u32,
    ) -> Self::RequestFut<'a> {
        let rec = RecordedReq {
            method: "GET",
            range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
            if_range: opts
                .if_range
                .and_then(|v| v.to_str().ok().map(str::to_owned)),
            no_decompression: opts.no_decompression,
        };
        verify_request_invariants(&rec);
        let idx = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let idx = guard.get_idx;
            guard.get_idx += 1;
            guard.recorded.push(rec);
            idx
        };
        if idx >= MAX_FUZZ_REQUESTS || self.gets.is_empty() {
            return future::ready(Err(AioductError::Internal {
                message: "fuzz scripted GET budget exhausted",
            }));
        }
        let spec = &self.gets[idx % self.gets.len()];
        future::ready(self.materialize(spec, true))
    }

    fn sleep(&self, _duration: Duration) -> Self::Sleep {
        YieldOnceSleep { pending_left: 0 }
    }

    fn wall_now(&self) -> UnixTime {
        FUZZ_WALL_TIME
    }

    fn accept_encoding(&self) -> AcceptEncoding {
        self.accept_encoding.clone()
    }

    fn default_retry(&self) -> Option<&RetryConfig> {
        None
    }
}

pub fn run_adversarial_download_scenario(scenario: FuzzAdversarialScenario) {
    let retry_cfg = if scenario.max_retries > 0 {
        Some(RetryConfig {
            max_retries: scenario.max_retries.min(2),
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            backoff_multiplier: 1.0,
            retry_on_status: true,
            budget: Some(RetryBudget::new(4, 1)),
            classifier: None,
        })
    } else {
        None
    };

    let policy: Validator = scenario.validator_policy.into();
    let config = DownloadConfig {
        probe: scenario.probe.into(),
        sizing: scenario.sizing.into(),
        concurrency: scenario.concurrency.map(|c| c.min(6)),
        max_bytes: scenario.max_bytes,
        validator: policy,
        retry: retry_cfg,
        no_decompression: scenario.no_decompression,
    };

    // 1. run_download_into
    let t1 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let mut out = CALLER_PREFIX.to_vec();
    let r1 = block_on_cooperative(run_download_into(&t1, PRIMARY_URL, &config, &mut out));
    assert!(r1.is_some());
    if let Some(res) = r1 {
        t1.check_invariants(policy, res.is_ok());
        match res {
            Ok(written) => {
                assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
                assert_eq!(out.len() - CALLER_PREFIX.len(), written as usize);
                assert!(config.max_bytes.is_none_or(|l| written <= l));
            }
            Err(_) => {
                assert_eq!(
                    out.as_slice(),
                    CALLER_PREFIX,
                    "OutputGuard must restore caller buffer on adversarial error"
                );
            }
        }
    }

    // 2. run_download_chunks_local
    let t2 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let r2 = block_on_cooperative(run_download_chunks_local(&t2, PRIMARY_URL, &config));
    assert!(r2.is_some());
    if let Some(res) = r2 {
        t2.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 3. run_download_to_sink_local (including injected sink errors)
    let t3 = ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    );
    let sink3 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink3_state = Arc::clone(&sink3.state);
    let r3 = block_on_cooperative(run_download_to_sink_local(&t3, PRIMARY_URL, &config, sink3));
    assert!(r3.is_some());
    if let Some(res) = r3 {
        t3.check_invariants(policy, res.is_ok());
        let sink_failed = sink3_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_local must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(config.max_bytes.is_none_or(|l| written <= l));
        }
    }

    // 4. run_download_chunks_send
    let t4 = Arc::new(ScriptedTransport::new(
        scenario.head_response.clone(),
        scenario.get_responses.clone(),
    ));
    let r4 = block_on_cooperative(run_download_chunks_send::<FuzzSendRuntime, _>(
        Arc::clone(&t4),
        PRIMARY_URL.to_owned(),
        config.clone(),
    ));
    assert!(r4.is_some());
    if let Some(res) = r4 {
        t4.check_invariants(policy, res.is_ok());
        if let Ok(chunks_res) = res {
            let _ = verify_chunks_contiguous(&chunks_res);
            assert!(config.max_bytes.is_none_or(|l| chunks_res.total_size <= l));
        }
    }

    // 5. run_download_to_sink_send
    let t5 = Arc::new(ScriptedTransport::new(
        scenario.head_response,
        scenario.get_responses,
    ));
    let sink5 = FuzzInMemorySink::new(
        scenario.fail_sink_on_prepare,
        scenario.fail_sink_on_write_idx,
    );
    let sink5_state = Arc::clone(&sink5.state);
    let r5 = block_on_cooperative(run_download_to_sink_send::<FuzzSendRuntime, _, _>(
        Arc::clone(&t5),
        PRIMARY_URL.to_owned(),
        config,
        sink5,
    ));
    assert!(r5.is_some());
    if let Some(res) = r5 {
        t5.check_invariants(policy, res.is_ok());
        let sink_failed = sink5_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .failed_since_prepare;
        if sink_failed {
            assert!(
                res.is_err(),
                "download_to_sink_send must abort with Err when sink returns an error"
            );
        }
        if let Ok(written) = res {
            assert!(scenario.max_bytes.is_none_or(|l| written <= l));
        }
    }
}
