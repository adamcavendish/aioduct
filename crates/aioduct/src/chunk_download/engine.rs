#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::future::Future;
use std::mem;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::Uri;
use http_body::Body;
use http_body_util::BodyExt;

use crate::core::time::{MonoTime, UnixTime};
use crate::decompress::{AcceptEncoding, decompress_slice};
use crate::error::{AioductError, ChunkDownloadError};
use crate::response::Response;
use crate::retry::{RetryBudget, RetryConfig};

pub use super::machine::GetOptions;
use super::machine::{
    BodyStreamOutcome, ChunkDownloadCoordinator, CoordinatorAction, CoordinatorEvent,
    DecodeCapabilities, DeliveryMode, DownloadCompletion, DownloadConfig, FrameDisposition,
    PartAction, PartFinish, PartId, PartStreamMachine, PolicySnapshot, RangedPartSpec, RequestId,
    RetryBudgetEffect,
};
#[cfg(feature = "__fuzz")]
pub use super::machine::{OmittedEncodingPolicy, reconcile_part_encodings};

const MAX_INITIAL_FALLBACK_RESERVE: usize = 64 * 1024;

/// Convert a runtime's feature-gated [`AcceptEncoding`] into the feature-agnostic
/// [`DecodeCapabilities`] consumed by the pure Sans-IO state machines.
pub(super) fn decode_capabilities_from_accept(accept: &AcceptEncoding) -> DecodeCapabilities {
    DecodeCapabilities {
        gzip: accept.supports_encoding("gzip"),
        deflate: accept.supports_encoding("deflate"),
        brotli: accept.supports_encoding("br"),
        zstd: accept.supports_encoding("zstd"),
        max_decoded_size: accept.max_decoded_size,
    }
}

/// Snapshot engine defaults from `transport` after the first probe checkout.
pub(super) fn policy_snapshot_from_transport<T: DownloadTransport>(
    transport: &T,
) -> PolicySnapshot {
    PolicySnapshot {
        decode: decode_capabilities_from_accept(&transport.accept_encoding()),
        default_retry: transport.default_retry().cloned(),
    }
}

/// Destination for a single logical range part's bytes.
pub(super) trait PartWriter {
    /// Called immediately before streaming a subrange starting at `part_written`
    /// bytes into the part, allowing buffered writers to discard partial bytes
    /// from an aborted prior attempt.
    fn on_subrange_start(&mut self, _part_written: u64) {}

    /// Accept one data frame at `part_offset` bytes from the start of this part
    /// and `object_offset` bytes from the start of the representation.
    fn write_frame(
        &mut self,
        part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError>;
}

struct SlicePartWriter<'a>(&'a mut [u8]);

impl PartWriter for SlicePartWriter<'_> {
    fn write_frame(
        &mut self,
        part_offset: u64,
        _object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        let start = usize::try_from(part_offset).map_err(|_| AioductError::Internal {
            message: "part offset exceeds addressable slice",
        })?;
        let end = start
            .checked_add(data.len())
            .ok_or(AioductError::Internal {
                message: "part slice write overflowed",
            })?;
        let dst = self.0.get_mut(start..end).ok_or(AioductError::Internal {
            message: "part write out of bounds",
        })?;
        dst.copy_from_slice(&data);
        Ok(())
    }
}

/// Dispatch seam unifying `ChunkDownload` across `SendMode` and `LocalMode` on a
/// single RFC 9110 download engine.
pub trait DownloadTransport {
    type Body: Body<Data = Bytes, Error = AioductError>;
    type Sleep: Future<Output = ()>;
    type RequestFut<'a>: Future<Output = Result<Response<Self::Body>, AioductError>> + 'a
    where
        Self: 'a;

    fn send_head<'a>(
        &'a self,
        url: &'a str,
        retry: Option<&'a RetryConfig>,
    ) -> Self::RequestFut<'a>;

    fn send_get<'a>(
        &'a self,
        url: &'a str,
        opts: GetOptions,
        retry: Option<&'a RetryConfig>,
        attempt: &'a mut u32,
    ) -> Self::RequestFut<'a>;

    fn sleep(&self, duration: Duration) -> Self::Sleep;

    fn mono_now(&self) -> MonoTime {
        MonoTime::ZERO
    }

    fn sleep_until(&self, deadline: MonoTime) -> Self::Sleep {
        let delay = deadline.saturating_duration_since(self.mono_now());
        self.sleep(delay)
    }

    fn wall_now(&self) -> UnixTime;
    fn accept_encoding(&self) -> AcceptEncoding;
    fn default_retry(&self) -> Option<&RetryConfig>;
}

/// RAII guard over the caller-owned output buffer.
///
/// Any error or mid-flight future cancellation truncates `buf` back to
/// `orig_len`, leaving caller data untouched and hiding partial writes.
struct OutputGuard<'a> {
    buf: &'a mut Vec<u8>,
    orig_len: usize,
    committed: bool,
}

impl<'a> OutputGuard<'a> {
    fn new(buf: &'a mut Vec<u8>) -> Self {
        let orig_len = buf.len();
        Self {
            buf,
            orig_len,
            committed: false,
        }
    }

    fn commit(&mut self) -> u64 {
        self.committed = true;
        (self.buf.len() - self.orig_len) as u64
    }
}

impl Drop for OutputGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.buf.truncate(self.orig_len);
        }
    }
}

/// Drop-safe wrapper around [`ChunkDownloadCoordinator`] that deterministically
/// cancels the coordinator and refunds any unconsumed retry-budget token if the
/// download future is dropped mid-backoff.
pub(super) struct CoordinatorDriver {
    pub(super) machine: ChunkDownloadCoordinator,
}

impl CoordinatorDriver {
    pub(super) fn new(config: DownloadConfig, url: String, delivery: DeliveryMode) -> Self {
        Self {
            machine: ChunkDownloadCoordinator::new(config, url, delivery),
        }
    }

    pub(super) fn execute_budget_effect(&mut self, effect: RetryBudgetEffect, now_mono: MonoTime) {
        let budget = self
            .machine
            .effective_retry()
            .and_then(|cfg| cfg.budget.as_ref());
        match effect {
            RetryBudgetEffect::Withdraw => {
                let granted = budget.is_none_or(RetryBudget::try_withdraw);
                self.machine
                    .handle_event(CoordinatorEvent::RetryBudgetWithdrawn { granted, now_mono });
            }
            RetryBudgetEffect::Deposit => {
                if let Some(budget) = budget {
                    budget.deposit();
                }
            }
            RetryBudgetEffect::Refund => {
                if let Some(budget) = budget {
                    budget.refund();
                }
            }
        }
    }
}

impl Drop for CoordinatorDriver {
    fn drop(&mut self) {
        self.machine.handle_event(CoordinatorEvent::Cancel);
        let mut refunds = 0usize;
        while let Some(action) = self.machine.poll_action() {
            if matches!(
                action,
                CoordinatorAction::RetryBudget(RetryBudgetEffect::Refund)
            ) {
                refunds += 1;
            }
        }
        if refunds > 0
            && let Some(budget) = self
                .machine
                .effective_retry()
                .and_then(|cfg| cfg.budget.as_ref())
        {
            for _ in 0..refunds {
                budget.refund();
            }
        }
    }
}

/// Drop-safe wrapper around a worker-local [`PartStreamMachine`] that
/// deterministically cancels the machine and refunds any unconsumed
/// retry-budget token if the worker future is dropped mid-backoff.
struct PartStreamDriver {
    machine: PartStreamMachine,
}

impl Drop for PartStreamDriver {
    fn drop(&mut self) {
        self.machine.cancel();
        let mut refunds = 0usize;
        while let Some(action) = self.machine.poll_action() {
            if matches!(action, PartAction::RetryBudget(RetryBudgetEffect::Refund)) {
                refunds += 1;
            }
        }
        if refunds > 0
            && let Some(budget) = self
                .machine
                .effective_retry()
                .and_then(|cfg| cfg.budget.as_ref())
        {
            for _ in 0..refunds {
                budget.refund();
            }
        }
    }
}

/// Result returned by a single lock-free ranged worker driving [`PartStreamMachine`].
pub(super) enum WorkerPartOutcome<B> {
    Completed {
        encodings: Vec<String>,
    },
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed {
        encodings: Vec<String>,
    },
}

/// Drain a `HEAD` response body frame (such as split-frame HTTP/2 `HEAD`)
/// without buffering unexpected bytes.
pub(super) async fn drain_head_response<B>(head_resp: Response<B>)
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    let _ = head_resp
        .into_buffered_with_limit::<crate::mode::SendMode>(0, "HEAD probe")
        .await;
}

/// Classify a `HEAD` probe response and drain any empty trailing `END_STREAM`
/// frame without buffering unexpected body bytes (exposed for fuzz oracle tests).
#[cfg(feature = "__fuzz")]
pub async fn finish_head_probe<B>(
    head_resp: Response<B>,
    validator_policy: super::Validator,
    max_bytes: Option<u64>,
    now: UnixTime,
) -> Result<super::machine::HeadProbe, AioductError>
where
    B: Body<Data = Bytes, Error = AioductError>,
{
    let url = head_resp.url().clone();
    let probe = super::machine::classify_head_probe(
        head_resp.status(),
        head_resp.headers(),
        validator_policy,
        max_bytes,
        now,
    )
    .map_err(|err| err.with_url(url));
    drain_head_response(head_resp).await;
    probe
}

pub(super) fn reserve_fallback_vec(
    buf: &mut Vec<u8>,
    content_length: Option<u64>,
    url: &Uri,
) -> Result<(), AioductError> {
    if let Some(len) = content_length {
        let reserve = usize::try_from(len)
            .unwrap_or(MAX_INITIAL_FALLBACK_RESERVE)
            .min(MAX_INITIAL_FALLBACK_RESERVE);
        buf.try_reserve(reserve).map_err(|e| {
            AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: e.to_string(),
            })
            .with_url(url.clone())
        })?;
    }
    Ok(())
}

pub(super) fn extend_fallback_vec(
    buf: &mut Vec<u8>,
    data: &[u8],
    url: &Uri,
) -> Result<(), AioductError> {
    buf.try_reserve(data.len()).map_err(|e| {
        AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
            message: e.to_string(),
        })
        .with_url(url.clone())
    })?;
    buf.extend_from_slice(data);
    Ok(())
}

async fn pump_ranged_body<B, W>(
    resp: Response<B>,
    machine: &mut PartStreamMachine,
    writer: &mut W,
    mut mono_now: impl FnMut() -> MonoTime,
) where
    B: Body<Data = Bytes, Error = AioductError>,
    W: PartWriter,
{
    enum PumpStop {
        Eof,
        Aborted,
        BodyError(AioductError),
        SinkError(AioductError),
    }

    let stop = {
        let mut body = pin!(resp.into_http_response().into_body());
        let mut outcome = PumpStop::Eof;
        while let Some(frame) = body.as_mut().frame().await {
            match frame {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data() {
                        match machine.on_frame(data.len()) {
                            FrameDisposition::Write {
                                part_offset,
                                object_offset,
                            } => {
                                if let Err(sink_err) =
                                    writer.write_frame(part_offset, object_offset, data)
                                {
                                    outcome = PumpStop::SinkError(sink_err);
                                    break;
                                }
                            }
                            FrameDisposition::IgnoreEmpty => {}
                            FrameDisposition::AbortBody => {
                                outcome = PumpStop::Aborted;
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    outcome = PumpStop::BodyError(err);
                    break;
                }
            }
        }
        outcome
    };

    // Response body (and any checked-out provider lease) has been dropped here.
    match stop {
        PumpStop::Eof => machine.on_body_eof(mono_now()),
        PumpStop::Aborted => machine.on_frame_aborted(mono_now()),
        PumpStop::BodyError(err) => machine.on_body_error(err, mono_now()),
        PumpStop::SinkError(err) => machine.on_sink_error(err),
    }
}

/// Drive one lock-free [`PartStreamMachine`] for a ranged logical part to completion.
#[inline(never)]
pub(super) fn run_part_stream<'a, T, W>(
    transport: &'a T,
    spec: RangedPartSpec,
    mut initial_resp: Option<Response<T::Body>>,
    writer: &'a mut W,
) -> impl Future<Output = Result<WorkerPartOutcome<T::Body>, AioductError>> + 'a
where
    T: DownloadTransport,
    W: PartWriter,
{
    Box::pin(async move {
        let mut driver = PartStreamDriver {
            machine: PartStreamMachine::ranged(spec),
        };
        let mut active_resp: Option<Response<T::Body>> = None;

        while let Some(action) = driver.machine.poll_action() {
            match action {
                PartAction::ResetSubrange { part_written } => {
                    writer.on_subrange_start(part_written);
                }
                PartAction::ReadInitialBody => {
                    let Some(resp) = initial_resp.take() else {
                        return Err(AioductError::Internal {
                            message: "missing initial part-0 response body",
                        });
                    };
                    pump_ranged_body(resp, &mut driver.machine, writer, || transport.mono_now())
                        .await;
                }
                PartAction::SendGet {
                    opts,
                    initial_attempt,
                } => {
                    let mut attempt = initial_attempt;
                    let url = driver.machine.url().unwrap_or_default();
                    let retry_override = driver.machine.retry_override();
                    let res = transport
                        .send_get(url, opts, retry_override, &mut attempt)
                        .await;
                    match res {
                        Ok(resp) => {
                            let status = resp.status();
                            let resp_url = resp.url().clone();
                            driver.machine.on_response_headers(
                                status,
                                resp.headers(),
                                resp_url,
                                attempt,
                                transport.wall_now(),
                            );
                            active_resp = Some(resp);
                        }
                        Err(err) => {
                            driver.machine.on_send_error(err);
                        }
                    }
                }
                PartAction::ReadBody => {
                    let Some(resp) = active_resp.take() else {
                        return Err(AioductError::Internal {
                            message: "missing active 206 response body",
                        });
                    };
                    pump_ranged_body(resp, &mut driver.machine, writer, || transport.mono_now())
                        .await;
                }
                PartAction::DropBody => {
                    active_resp = None;
                }
                PartAction::RetryBudget(effect) => {
                    let budget = driver
                        .machine
                        .effective_retry()
                        .and_then(|cfg| cfg.budget.as_ref());
                    match effect {
                        RetryBudgetEffect::Withdraw => {
                            let granted = budget.is_none_or(RetryBudget::try_withdraw);
                            driver
                                .machine
                                .on_retry_budget_withdrawn(granted, transport.mono_now());
                        }
                        RetryBudgetEffect::Deposit => {
                            if let Some(budget) = budget {
                                budget.deposit();
                            }
                        }
                        RetryBudgetEffect::Refund => {
                            if let Some(budget) = budget {
                                budget.refund();
                            }
                        }
                    }
                }
                PartAction::ScheduleTimer { id, deadline } => {
                    transport.sleep_until(deadline).await;
                    let now = transport.mono_now().max(deadline);
                    driver.machine.on_timer_fired(id, now);
                }
                PartAction::Finish(finish) => {
                    return match finish {
                        PartFinish::Completed { encodings } => {
                            Ok(WorkerPartOutcome::Completed { encodings })
                        }
                        PartFinish::FullReplacement { attempt } => {
                            let Some(resp) = active_resp.take() else {
                                return Err(AioductError::Internal {
                                    message: "missing full-replacement response body",
                                });
                            };
                            Ok(WorkerPartOutcome::FullReplacement {
                                resp: Box::new(resp),
                                attempt,
                            })
                        }
                        PartFinish::FallbackCompressed { encodings } => {
                            Ok(WorkerPartOutcome::FallbackCompressed { encodings })
                        }
                        PartFinish::Error(err) => Err(err),
                        PartFinish::SingleBodyCompleted { .. } | PartFinish::BodyError(_) => {
                            Err(AioductError::Internal {
                                message: "unexpected single-body finish on ranged part machine",
                            })
                        }
                    };
                }
            }
        }

        Err(AioductError::Internal {
            message: "ranged part stream machine exited without terminal finish action",
        })
    })
}

/// Stream a single `200`/`203` full response or single-part `206` body using a
/// [`PartStreamMachine`] (`full_body` or `exact_body`) with zero coordinator
/// interaction per frame.
#[inline(never)]
pub(super) fn stream_body_with_machine<'a, B, F>(
    resp: Response<B>,
    mut machine: PartStreamMachine,
    mut write_frame: F,
) -> impl Future<Output = BodyStreamOutcome> + 'a
where
    B: Body<Data = Bytes, Error = AioductError> + 'a,
    F: FnMut(u64, u64, Bytes) -> Result<(), AioductError> + 'a,
{
    Box::pin(async move {
        let mut terminated_early = false;
        {
            let mut body = pin!(resp.into_http_response().into_body());
            while let Some(frame) = body.as_mut().frame().await {
                match frame {
                    Ok(frame) => {
                        if let Ok(data) = frame.into_data() {
                            match machine.on_frame(data.len()) {
                                FrameDisposition::Write {
                                    part_offset,
                                    object_offset,
                                } => {
                                    if let Err(sink_err) =
                                        write_frame(part_offset, object_offset, data)
                                    {
                                        machine.on_sink_error(sink_err);
                                        terminated_early = true;
                                        break;
                                    }
                                }
                                FrameDisposition::IgnoreEmpty => {}
                                FrameDisposition::AbortBody => {
                                    terminated_early = true;
                                    break;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        machine.on_body_error(err, MonoTime::ZERO);
                        terminated_early = true;
                        break;
                    }
                }
            }
        }
        if !terminated_early {
            machine.on_body_eof(MonoTime::ZERO);
        }

        while let Some(action) = machine.poll_action() {
            if let PartAction::Finish(finish) = action {
                return match finish {
                    PartFinish::SingleBodyCompleted { written } => {
                        BodyStreamOutcome::Completed { written }
                    }
                    PartFinish::BodyError(err) => BodyStreamOutcome::BodyError(err),
                    PartFinish::Error(err) => BodyStreamOutcome::SinkError(err),
                    _ => BodyStreamOutcome::SinkError(AioductError::Internal {
                        message: "unexpected ranged finish on single-body machine",
                    }),
                };
            }
        }

        BodyStreamOutcome::SinkError(AioductError::Internal {
            message: "single-body machine exited without terminal finish action",
        })
    })
}

fn prepare_single_buffer_allocation(
    guard: &mut OutputGuard<'_>,
    total_size: u64,
    probe_url: &Uri,
) -> Result<(), AioductError> {
    let total_usize = usize::try_from(total_size).map_err(|_| {
        AioductError::ChunkDownload(ChunkDownloadError::SizeExceedsAddressableMemory {
            bytes: total_size,
        })
        .with_url(probe_url.clone())
    })?;
    guard.buf.try_reserve_exact(total_usize).map_err(|e| {
        AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
            message: e.to_string(),
        })
        .with_url(probe_url.clone())
    })?;
    let orig_len = guard.orig_len;
    guard.buf.resize(orig_len + total_usize, 0);
    Ok(())
}

fn decompress_single_buffer<T: DownloadTransport>(
    transport: &T,
    guard: &mut OutputGuard<'_>,
    encodings: &[String],
    max_bytes: Option<u64>,
    probe_url: &Uri,
) -> Result<u64, AioductError> {
    let effective_accept = transport.accept_encoding().with_max_decoded_size(max_bytes);
    let Some(decoded) =
        decompress_slice(&guard.buf[guard.orig_len..], encodings, &effective_accept)?
    else {
        return Ok((guard.buf.len() - guard.orig_len) as u64);
    };

    let decoded_len = decoded.len() as u64;
    if guard.orig_len == 0 {
        *guard.buf = decoded;
    } else {
        guard.buf.truncate(guard.orig_len);
        guard.buf.try_reserve(decoded.len()).map_err(|e| {
            AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: e.to_string(),
            })
            .with_url(probe_url.clone())
        })?;
        guard.buf.extend_from_slice(&decoded);
    }
    Ok(decoded_len)
}

#[inline(never)]
fn run_slice_part<'a, T: DownloadTransport>(
    transport: &'a T,
    part_id: PartId,
    spec: RangedPartSpec,
    initial_resp: Option<Response<T::Body>>,
    slice: &'a mut [u8],
) -> impl Future<Output = (PartId, Result<WorkerPartOutcome<T::Body>, AioductError>)> + 'a {
    Box::pin(async move {
        let mut writer = SlicePartWriter(slice);
        let res = run_part_stream(transport, spec, initial_resp, &mut writer).await;
        (part_id, res)
    })
}

/// Execute a parallel or fallback download into `out`, returning the number of
/// bytes appended on success.
pub async fn run_download_into<T: DownloadTransport>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
    out: &mut Vec<u8>,
) -> Result<u64, AioductError> {
    let mut guard = OutputGuard::new(out);
    let mut driver =
        CoordinatorDriver::new(config.clone(), url.to_owned(), DeliveryMode::SingleBuffer);
    driver.machine.handle_event(CoordinatorEvent::Start);

    let mut held_resp: Option<(RequestId, Response<T::Body>)> = None;
    let mut held_replacement: Option<Response<T::Body>> = None;
    let mut pending_action: Option<CoordinatorAction> = None;

    while let Some(action) = pending_action
        .take()
        .or_else(|| driver.machine.poll_action())
    {
        match action {
            CoordinatorAction::SendHead { req_id } => {
                let res = transport.send_head(url, config.retry.as_ref()).await;
                let policy = policy_snapshot_from_transport(transport);
                match res {
                    Ok(head_resp) => {
                        let status = head_resp.status();
                        let resp_url = head_resp.url().clone();
                        driver.machine.handle_event(CoordinatorEvent::HeadResponse {
                            req_id,
                            status,
                            headers: head_resp.headers(),
                            url: resp_url,
                            now_wall: transport.wall_now(),
                            policy,
                        });
                        drain_head_response(head_resp).await;
                    }
                    Err(error) => {
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::RequestFailed {
                                req_id,
                                error,
                                policy: Some(policy),
                            });
                    }
                }
            }
            CoordinatorAction::SendGet {
                req_id,
                opts,
                initial_attempt,
            } => {
                let mut attempt = initial_attempt;
                let res = transport
                    .send_get(url, opts, config.retry.as_ref(), &mut attempt)
                    .await;
                let policy = policy_snapshot_from_transport(transport);
                match res {
                    Ok(resp) => {
                        let status = resp.status();
                        let resp_url = resp.url().clone();
                        driver.machine.handle_event(CoordinatorEvent::GetResponse {
                            req_id,
                            status,
                            headers: resp.headers(),
                            url: resp_url,
                            attempt_after_send: attempt,
                            now_wall: transport.wall_now(),
                            now_mono: transport.mono_now(),
                            policy: Some(policy),
                        });
                        held_resp = Some((req_id, resp));
                    }
                    Err(error) => {
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::RequestFailed {
                                req_id,
                                error,
                                policy: Some(policy),
                            });
                    }
                }
            }
            CoordinatorAction::DropResponse { req_id } => {
                if held_resp.as_ref().is_some_and(|(id, _)| *id == req_id) {
                    held_resp = None;
                }
            }
            CoordinatorAction::ResetFullOutput => {
                guard.buf.truncate(guard.orig_len);
            }
            CoordinatorAction::PrepareEmptySink => {
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result: Ok(()) });
            }
            CoordinatorAction::PrepareSinglePart206 {
                total_size,
                probe_url,
            } => {
                let result = prepare_single_buffer_allocation(&mut guard, total_size, &probe_url);
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
            }
            CoordinatorAction::PrepareFullOutput {
                content_length,
                url: resp_url,
            } => {
                let result = reserve_fallback_vec(guard.buf, content_length, &resp_url);
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
            }
            CoordinatorAction::StreamSinglePart206 {
                req_id,
                total_size,
                probe_url,
            } => {
                let Some((_, resp)) = held_resp.take().filter(|(id, _)| *id == req_id) else {
                    return Err(AioductError::Internal {
                        message: "missing held SinglePart206 response",
                    });
                };
                let orig_len = guard.orig_len;
                let total_usize = total_size as usize;
                let mut writer = SlicePartWriter(&mut guard.buf[orig_len..orig_len + total_usize]);
                let machine = PartStreamMachine::exact_body(total_size, probe_url);
                let outcome = stream_body_with_machine(resp, machine, |p_off, o_off, data| {
                    writer.write_frame(p_off, o_off, data)
                })
                .await;
                driver
                    .machine
                    .handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono: transport.mono_now(),
                    });
            }
            CoordinatorAction::StreamFullBody {
                req_id,
                url: resp_url,
                max_bytes,
                client_max_decoded_size,
            } => {
                let Some((_, resp)) = held_resp.take().filter(|(id, _)| *id == req_id) else {
                    return Err(AioductError::Internal {
                        message: "missing held full-body response",
                    });
                };
                let machine = PartStreamMachine::full_body(
                    max_bytes,
                    client_max_decoded_size,
                    url.to_owned(),
                    resp_url.clone(),
                );
                let outcome = stream_body_with_machine(resp, machine, |_, _, data| {
                    extend_fallback_vec(guard.buf, &data, &resp_url)
                })
                .await;
                driver
                    .machine
                    .handle_event(CoordinatorEvent::BodyStreamFinished {
                        req_id,
                        outcome,
                        now_mono: transport.mono_now(),
                    });
            }
            CoordinatorAction::PrepareRanged {
                total_size,
                probe_url,
            } => {
                let result = prepare_single_buffer_allocation(&mut guard, total_size, &probe_url);
                let prep_ok = result.is_ok();
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
                if !prep_ok {
                    continue;
                }

                let orig_len = guard.orig_len;
                let total_usize = total_size as usize;
                let exit_action = {
                    let mut remaining_slice = &mut guard.buf[orig_len..orig_len + total_usize];
                    let mut in_flight = FuturesUnordered::new();
                    let mut deferred: Option<CoordinatorAction> = None;

                    'ranged: loop {
                        while let Some(act) = driver.machine.poll_action() {
                            match act {
                                CoordinatorAction::SpawnPart { part_id, spec } => {
                                    let init_resp = if spec.initial_part0.is_some() {
                                        held_resp.take().map(|(_, r)| r)
                                    } else {
                                        None
                                    };
                                    let part_len = spec.range.len() as usize;
                                    let Some((slice, rest)) = mem::take(&mut remaining_slice)
                                        .split_at_mut_checked(part_len)
                                    else {
                                        drop(init_resp);
                                        driver.machine.handle_event(
                                            CoordinatorEvent::PartFailed {
                                                part_id,
                                                error: AioductError::Internal {
                                                    message: "ranged part slice exceeded allocated output buffer",
                                                },
                                            },
                                        );
                                        continue;
                                    };
                                    remaining_slice = rest;
                                    in_flight.push(run_slice_part(
                                        transport, part_id, *spec, init_resp, slice,
                                    ));
                                }
                                CoordinatorAction::CancelWorkers => {
                                    held_resp = None;
                                    deferred = Some(CoordinatorAction::CancelWorkers);
                                    break 'ranged;
                                }
                                other => {
                                    deferred = Some(other);
                                    break 'ranged;
                                }
                            }
                        }

                        match in_flight.next().await {
                            Some((part_id, Ok(WorkerPartOutcome::Completed { encodings }))) => {
                                driver
                                    .machine
                                    .handle_event(CoordinatorEvent::PartCompleted {
                                        part_id,
                                        encodings,
                                    });
                            }
                            Some((
                                part_id,
                                Ok(WorkerPartOutcome::FullReplacement { resp, attempt }),
                            )) => {
                                held_replacement = Some(*resp);
                                driver.machine.handle_event(
                                    CoordinatorEvent::PartFullReplacement { part_id, attempt },
                                );
                            }
                            Some((
                                part_id,
                                Ok(WorkerPartOutcome::FallbackCompressed { encodings }),
                            )) => {
                                driver.machine.handle_event(
                                    CoordinatorEvent::PartFallbackCompressed { part_id, encodings },
                                );
                            }
                            Some((part_id, Err(error))) => {
                                driver
                                    .machine
                                    .handle_event(CoordinatorEvent::PartFailed { part_id, error });
                            }
                            None => break 'ranged,
                        }
                    }

                    // Drops `in_flight` synchronously, cancelling remaining parts
                    // and releasing the disjoint mutable slices of `guard.buf`.
                    deferred
                };

                match exit_action {
                    Some(CoordinatorAction::CancelWorkers) => {
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::WorkersDrained);
                    }
                    Some(other) => {
                        pending_action = Some(other);
                    }
                    None => {}
                }
            }
            CoordinatorAction::SpawnPart { .. } => {
                return Err(AioductError::Internal {
                    message: "unexpected SpawnPart outside ranged phase",
                });
            }
            CoordinatorAction::CancelWorkers => {
                held_resp = None;
                driver
                    .machine
                    .handle_event(CoordinatorEvent::WorkersDrained);
            }
            CoordinatorAction::InspectHeldReplacement { req_id, attempt } => {
                let Some(resp) = held_replacement.take() else {
                    return Err(AioductError::Internal {
                        message: "missing held full-replacement response",
                    });
                };
                let status = resp.status();
                let resp_url = resp.url().clone();
                driver.machine.handle_event(CoordinatorEvent::GetResponse {
                    req_id,
                    status,
                    headers: resp.headers(),
                    url: resp_url,
                    attempt_after_send: attempt,
                    now_wall: transport.wall_now(),
                    now_mono: transport.mono_now(),
                    policy: None,
                });
                held_resp = Some((req_id, resp));
            }
            CoordinatorAction::RetryBudget(effect) => {
                driver.execute_budget_effect(effect, transport.mono_now());
            }
            CoordinatorAction::ScheduleTimer { timer_id, deadline } => {
                transport.sleep_until(deadline).await;
                let now = transport.mono_now().max(deadline);
                driver.machine.handle_event(CoordinatorEvent::TimerFired {
                    timer_id,
                    now_mono: now,
                });
            }
            CoordinatorAction::Decompress {
                encodings,
                max_bytes,
                probe_url,
            } => {
                let result = decompress_single_buffer(
                    transport, &mut guard, &encodings, max_bytes, &probe_url,
                );
                driver
                    .machine
                    .handle_event(CoordinatorEvent::DecompressFinished { result });
            }
            CoordinatorAction::Finish(result) => {
                return match result {
                    Ok(DownloadCompletion::Empty)
                    | Ok(DownloadCompletion::Full { .. })
                    | Ok(DownloadCompletion::Assembled { .. }) => Ok(guard.commit()),
                    Err(err) => Err(err),
                };
            }
        }
    }

    Err(AioductError::Internal {
        message: "chunk download coordinator exited without Finish action",
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::{self, Ready};
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use http::StatusCode;
    use http::header::{
        ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, DATE, ETAG, LAST_MODIFIED,
    };
    use http_body::Frame;

    use crate::chunk_download::{PartSizing, Probe, Validator};

    use super::*;

    /// Poll a ready-only future to completion without requiring an async runtime.
    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("MockTransport future unexpectedly returned Pending"),
        }
    }

    struct MockBody(Option<Bytes>);

    impl Body for MockBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedRequest {
        method: &'static str,
        range: Option<String>,
        if_range: Option<String>,
    }

    type Handler = Box<dyn Fn(&RecordedRequest) -> Response<MockBody>>;

    struct MockTransport {
        accept_encoding: AcceptEncoding,
        recorded: RefCell<Vec<RecordedRequest>>,
        handler: Handler,
    }

    impl MockTransport {
        fn new(handler: impl Fn(&RecordedRequest) -> Response<MockBody> + 'static) -> Self {
            Self {
                accept_encoding: AcceptEncoding::default(),
                recorded: RefCell::new(Vec::new()),
                handler: Box::new(handler),
            }
        }

        fn recorded(&self) -> Vec<RecordedRequest> {
            self.recorded.borrow().clone()
        }
    }

    impl DownloadTransport for MockTransport {
        type Body = MockBody;
        type Sleep = Ready<()>;
        type RequestFut<'a>
            = Ready<Result<Response<MockBody>, AioductError>>
        where
            Self: 'a;

        fn send_head<'a>(
            &'a self,
            _url: &'a str,
            _retry: Option<&'a RetryConfig>,
        ) -> Self::RequestFut<'a> {
            let rec = RecordedRequest {
                method: "HEAD",
                range: None,
                if_range: None,
            };
            let resp = (self.handler)(&rec);
            self.recorded.borrow_mut().push(rec);
            future::ready(Ok(resp))
        }

        fn send_get<'a>(
            &'a self,
            _url: &'a str,
            opts: GetOptions,
            _retry: Option<&'a RetryConfig>,
            _attempt: &'a mut u32,
        ) -> Self::RequestFut<'a> {
            let rec = RecordedRequest {
                method: "GET",
                range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
                if_range: opts
                    .if_range
                    .and_then(|v| v.to_str().ok().map(str::to_owned)),
            };
            // RFC 9110 §13.1.5 invariant: engine must never request If-Range without Range.
            assert!(
                rec.if_range.is_none() || rec.range.is_some(),
                "engine produced If-Range without Range: {rec:?}"
            );
            let resp = (self.handler)(&rec);
            self.recorded.borrow_mut().push(rec);
            future::ready(Ok(resp))
        }

        fn sleep(&self, _duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn wall_now(&self) -> UnixTime {
            UnixTime::from_secs(1_796_947_200)
        }

        fn accept_encoding(&self) -> AcceptEncoding {
            self.accept_encoding.clone()
        }

        fn default_retry(&self) -> Option<&RetryConfig> {
            None
        }
    }

    fn mock_resp(
        url: &str,
        status: StatusCode,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response<MockBody> {
        let mut builder = http::Response::builder().status(status);
        for &(k, v) in headers {
            builder = builder.header(k, v);
        }
        let body = if body.is_empty() {
            MockBody(None)
        } else {
            MockBody(Some(Bytes::copy_from_slice(body)))
        };
        Response::new(builder.body(body).unwrap(), url.parse().unwrap())
    }

    fn parse_mock_range(raw: &str) -> (usize, usize) {
        let spec = raw.strip_prefix("bytes=").unwrap();
        let (a, b) = spec.split_once('-').unwrap();
        (a.parse().unwrap(), b.parse().unwrap())
    }

    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# A client MUST NOT generate an If-Range header field in a request that
    //# does not contain a Range header field.
    //
    //= references/rfc/rfc9110.txt#section-13.1.5
    //= type=test
    //# The "If-Range" header field allows a client to "short-circuit" the
    //# second request.  Informally, its meaning is as follows: if the
    //# representation is unchanged, send me the part(s) that I am requesting
    //# in Range; otherwise, send me the entire representation.
    //
    //= references/rfc/rfc9110.txt#section-14.2
    //= type=test
    //# A server MAY ignore the Range header field.
    //
    //= references/rfc/rfc9110.txt#section-14.3
    //= type=test
    //# Conversely, a client MUST NOT assume that receiving an Accept-Ranges
    //# field means that future range requests will return partial responses.
    //# The content might change, the server might only support range
    //# requests at certain times or under certain conditions, or a different
    //# intermediary might process the next request.
    #[test]
    fn if_range_short_circuits_to_200_replacement_and_never_sends_if_range_without_range() {
        const URL: &str = "http://example.com/object";
        const V1: &[u8] = b"0123456789ab";
        const V2: &[u8] = b"REPLACED-FULL-BODY";

        // Server advertises Accept-Ranges: bytes on HEAD, returns 206 for part 0,
        // then returns 200 OK full replacement on part 1 (If-Range mismatch / Range ignored).
        let transport = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "12"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            assert_eq!(req.if_range.as_deref(), Some("\"v1\""));
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            if start == 0 {
                mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/12")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    &V1[start..=end],
                )
            } else {
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (CONTENT_LENGTH.as_str(), &V2.len().to_string()),
                        (ETAG.as_str(), "\"v2\""),
                    ],
                    V2,
                )
            }
        });

        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = b"keep:".to_vec();
        let written =
            block_on_ready(run_download_into(&transport, URL, &config, &mut out)).unwrap();
        assert_eq!(written, V2.len() as u64);
        assert_eq!(&out[..5], b"keep:");
        assert_eq!(&out[5..], V2);

        // Verify HEAD carried neither Range nor If-Range, and both ranged GETs carried both.
        let recorded = transport.recorded();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].method, "HEAD");
        assert!(recorded[0].range.is_none() && recorded[0].if_range.is_none());
        assert_eq!(recorded[1].range.as_deref(), Some("bytes=0-5"));
        assert_eq!(recorded[1].if_range.as_deref(), Some("\"v1\""));
        assert_eq!(recorded[2].range.as_deref(), Some("bytes=6-11"));
        assert_eq!(recorded[2].if_range.as_deref(), Some("\"v1\""));
    }

    //= references/rfc/rfc9110.txt#section-14.2
    //= type=test
    //# The above does not imply that a server will send all requested
    //# ranges.  In some cases, it may only be possible (or efficient) to
    //# send a portion of the requested ranges first, while expecting the
    //# client to re-request the remaining portions later if they are still
    //# desired (see Section 15.3.7).
    //
    //= references/rfc/rfc9110.txt#section-14.3
    //= type=test
    //# A client MAY generate range requests regardless of having received an
    //# Accept-Ranges field.  The information only provides advice for the
    //# sake of improving performance and reducing unnecessary network
    //# transfers.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# The combined response content consists of the union of partial
    //# content ranges within the new response and all of the matching stored
    //# responses.  If the union consists of the entire range of the
    //# representation, then the client MUST process the combined response as
    //# if it were a complete 200 (OK) response, including a Content-Length
    //# header field that reflects the complete length.
    #[test]
    fn probe_get_prefix_subrange_continuation_assembles_complete_union() {
        const URL: &str = "http://example.com/chunked";
        const BODY: &[u8] = b"ABCDEFGHIJKLMNOP";

        // No HEAD or Accept-Ranges; Probe::Get sends Range: bytes=0-7 without If-Range.
        // Server caps every 206 response to at most 4 bytes so both parts require continuation.
        let transport = MockTransport::new(|req| {
            assert_eq!(req.method, "GET");
            let (start, req_end) = parse_mock_range(req.range.as_deref().unwrap());
            let end = req_end.min(start + 3).min(BODY.len() - 1);
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{}", BODY.len()),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"u1\""),
                ],
                &BODY[start..=end],
            )
        });

        let config = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(8),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = Vec::new();
        let written =
            block_on_ready(run_download_into(&transport, URL, &config, &mut out)).unwrap();
        assert_eq!(written, BODY.len() as u64);
        assert_eq!(out, BODY);

        let recorded = transport.recorded();
        let ranges: Vec<_> = recorded
            .iter()
            .map(|r| (r.range.as_deref(), r.if_range.as_deref()))
            .collect();
        assert_eq!(
            ranges,
            [
                (Some("bytes=0-7"), None),
                (Some("bytes=4-7"), Some("\"u1\"")),
                (Some("bytes=8-15"), Some("\"u1\"")),
                (Some("bytes=12-15"), Some("\"u1\"")),
            ]
        );
    }

    //= references/rfc/rfc9110.txt#section-8.8.1
    //= type=test
    //# A
    //# strong validator is unique across all versions of all representations
    //# associated with a particular resource over time.  However, there is
    //# no implication of uniqueness across representations of different
    //# resources (i.e., the same strong validator might be in use for
    //# representations of multiple resources at the same time and does not
    //# imply that those representations are equivalent).
    //
    //= references/rfc/rfc9110.txt#section-15.3.7.3
    //= type=test
    //# These
    //# ranges can only be safely combined if they all have in common the
    //# same strong validator (Section 8.8.1).
    //#
    //# A client that has received multiple partial responses to GET requests
    //# on a target resource MAY combine those responses into a larger
    //# continuous range if they share the same strong validator.
    #[test]
    fn combining_rejects_different_resource_uri_mismatched_total_and_validator_changes() {
        const URL_A: &str = "http://example.com/a";
        const URL_B: &str = "http://example.com/b";
        const BODY: &[u8] = b"AAAABBBB";

        // 1. Different final resource URI on part 1 rejected even with identical strong ETag.
        let redirect_transport = MockTransport::new(|req| {
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let target = if start == 0 { URL_A } else { URL_B };
            mock_resp(
                target,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/8")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"same\""),
                ],
                &BODY[start..=end],
            )
        });
        let cfg = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(4),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let mut out = b"pre".to_vec();
        let err = block_on_ready(run_download_into(
            &redirect_transport,
            URL_A,
            &cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(err.is_redirect(), "expected redirect error, got: {err:?}");
        assert_eq!(out, b"pre");

        // 2. Changed Content-Range complete-length mid-download rejected without combining.
        let total_change_transport = MockTransport::new(|req| {
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let total = if start == 0 { 8 } else { 16 };
            mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{total}"),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"same\""),
                ],
                &BODY[start..=end],
            )
        });
        let err = block_on_ready(run_download_into(
            &total_change_transport,
            URL_A,
            &cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("Content-Range total mismatch"));
        assert_eq!(out, b"pre");

        // 3. StrongLastModified download rejects a 206 part that unexpectedly introduces an ETag.
        let lm_with_unexpected_etag = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL_A,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "8"),
                        (LAST_MODIFIED.as_str(), "Wed, 21 Oct 2015 07:28:00 GMT"),
                        (DATE.as_str(), "Wed, 21 Oct 2015 07:29:05 GMT"),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            let headers: Vec<(&str, &str)> = if start == 0 {
                vec![
                    (CONTENT_RANGE.as_str(), "bytes 0-3/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                ]
            } else {
                vec![
                    (CONTENT_RANGE.as_str(), "bytes 4-7/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                    (ETAG.as_str(), "\"v2\""),
                ]
            };
            mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &headers,
                &BODY[start..=end],
            )
        });
        let head_cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::ChunkBytes(4),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let err = block_on_ready(run_download_into(
            &lm_with_unexpected_etag,
            URL_A,
            &head_cfg,
            &mut out,
        ))
        .unwrap_err();
        assert!(
            err.is_validator_mismatch(),
            "expected ValidatorMismatch, got: {err:?}"
        );
        assert_eq!(out, b"pre");

        // 4. Probe::Get without strong validator falls back to single GET instead of combining.
        let weak_probe_transport = MockTransport::new(|req| match req.range.as_deref() {
            Some(_) => mock_resp(
                URL_A,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), "bytes 0-3/8"),
                    (CONTENT_LENGTH.as_str(), "4"),
                    (ETAG.as_str(), "W/\"weak\""),
                ],
                &BODY[0..4],
            ),
            None => mock_resp(
                URL_A,
                StatusCode::OK,
                &[(CONTENT_LENGTH.as_str(), "8")],
                BODY,
            ),
        });
        let mut weak_out = Vec::new();
        let written = block_on_ready(run_download_into(
            &weak_probe_transport,
            URL_A,
            &cfg,
            &mut weak_out,
        ))
        .unwrap();
        assert_eq!(written, 8);
        assert_eq!(weak_out, BODY);
        let rec = weak_probe_transport.recorded();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec[0].range.as_deref(), Some("bytes=0-3"));
        assert!(rec[1].range.is_none() && rec[1].if_range.is_none());
    }

    //= references/rfc/rfc9110.txt#section-14.1.2
    //= type=test
    //# If the representation data has a content coding applied, each byte
    //# range is calculated with respect to the encoded sequence of bytes,
    //# not the sequence of underlying bytes that would be obtained after
    //# decoding.
    //
    //= references/rfc/rfc9110.txt#section-15.3.7
    //= type=test
    //# A sender that generates a 206 response to a request with an If-Range
    //# header field SHOULD NOT generate other representation header fields
    //# beyond those required because the client already has a prior response
    //# containing those header fields.
    #[test]
    fn encoded_byte_ranges_inherit_probe_content_encoding_under_if_range() {
        const URL: &str = "http://example.com/encoded";
        // Raw encoded octets; with `no_decompression: true`, we verify ranges operate over
        // the encoded byte sequence and omitted Content-Encoding on 206 under If-Range is accepted.
        const ENCODED: &[u8] = b"ENC-PART0-ENC-PART1-";

        let transport = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), &ENCODED.len().to_string()),
                        (CONTENT_ENCODING.as_str(), "gzip"),
                        (ETAG.as_str(), "\"enc-v1\""),
                    ],
                    b"",
                );
            }
            assert_eq!(req.if_range.as_deref(), Some("\"enc-v1\""));
            let (start, end) = parse_mock_range(req.range.as_deref().unwrap());
            // Omit Content-Encoding on 206 per RFC 9110 §15.3.7.
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (
                        CONTENT_RANGE.as_str(),
                        &format!("bytes {start}-{end}/{}", ENCODED.len()),
                    ),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"enc-v1\""),
                ],
                &ENCODED[start..=end],
            )
        });

        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(1),
            validator: Validator::Strong,
            no_decompression: true,
            ..DownloadConfig::default()
        };
        let mut out = Vec::new();
        let written = block_on_ready(run_download_into(&transport, URL, &cfg, &mut out)).unwrap();
        assert_eq!(written, ENCODED.len() as u64);
        assert_eq!(out, ENCODED);
    }
}
