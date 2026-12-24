#![forbid(unsafe_code)]

use std::future::Future;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use bytes::Bytes;
use futures_channel::oneshot;
use futures_util::FutureExt;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::Uri;

use crate::decompress::decompress_slice;
use crate::error::{AioductError, ChunkDownloadError, ChunkWorkerFailureKind};
use crate::response::Response;
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::TaskGroup;

use super::engine::{
    DownloadCtx, DownloadTransport, EncodedPartPolicy, FullResponseWriter, InitialPartResponse,
    OmittedEncodingPolicy, PartOutcome, PartPolicy, PartWriter, ProbeDecision, RangedPlan,
    StreamDisposition, is_complete_representation_status, reconcile_part_encodings,
    stream_exact_frames,
};
use super::validator::SelectedValidator;
use super::{
    ChunkSink, ChunkedDownloadResult, DownloadConfig, DownloadedChunk, ExpectedChunkRange,
    RangePlanIter, plan_ranges,
};

const MAX_INITIAL_ASSIGNMENT_PREALLOC: usize = 64;

/// Buffered [`PartWriter`] for one logical chunk in `download_chunks`.
///
/// Reserves the exact part capacity without zero-filling (`resize(0)`) and
/// truncates back to `part_written` before retrying a subrange so aborted
/// mid-body bytes are never duplicated.
struct VecChunkWriter {
    buf: Vec<u8>,
}

impl VecChunkWriter {
    fn try_new(part_len: u64, url: &Uri) -> Result<Self, AioductError> {
        let len_usize = usize::try_from(part_len).map_err(|_| {
            AioductError::ChunkDownload(ChunkDownloadError::SizeExceedsAddressableMemory {
                bytes: part_len,
            })
            .with_url(url.clone())
        })?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len_usize).map_err(|e| {
            AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                message: e.to_string(),
            })
            .with_url(url.clone())
        })?;
        Ok(Self { buf })
    }

    fn into_chunk(self, offset: u64) -> DownloadedChunk {
        DownloadedChunk {
            offset,
            data: Bytes::from(self.buf),
        }
    }
}

impl PartWriter for VecChunkWriter {
    fn on_subrange_start(&mut self, part_written: u64) {
        debug_assert!(part_written <= self.buf.len() as u64);
        self.buf.truncate(part_written as usize);
    }

    fn write_frame(
        &mut self,
        part_offset: u64,
        _object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        debug_assert_eq!(self.buf.len() as u64, part_offset);
        self.buf.extend_from_slice(&data);
        Ok(())
    }
}

/// Zero-buffering [`PartWriter`] forwarding frames straight to a [`ChunkSink`].
struct SinkPartWriter<'a, S>(&'a S);

impl<S: ChunkSink> PartWriter for SinkPartWriter<'_, S> {
    fn write_frame(
        &mut self,
        _part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        self.0.write_at(object_offset, data)
    }
}

/// Output collector shared by multi-core (`SendMode`) and local (`LocalMode`)
/// ranged part runners.
trait ParallelTarget {
    type PartWriter<'a>: PartWriter
    where
        Self: 'a;

    fn make_writer(
        &self,
        range: ExpectedChunkRange,
        url: &Uri,
    ) -> Result<Self::PartWriter<'_>, AioductError>;

    fn on_part_complete(&self, part_index: u64, offset: u64, writer: Self::PartWriter<'_>);
}

struct ChunksTarget {
    parts: Mutex<Vec<(u64, DownloadedChunk)>>,
}

impl ChunksTarget {
    fn new() -> Self {
        Self {
            parts: Mutex::new(Vec::new()),
        }
    }

    fn into_ordered_chunks(self) -> Vec<DownloadedChunk> {
        let mut parts = self.parts.into_inner().unwrap_or_else(|e| e.into_inner());
        parts.sort_unstable_by_key(|(idx, _)| *idx);
        parts.into_iter().map(|(_, chunk)| chunk).collect()
    }
}

impl ParallelTarget for ChunksTarget {
    type PartWriter<'a> = VecChunkWriter;

    fn make_writer(
        &self,
        range: ExpectedChunkRange,
        url: &Uri,
    ) -> Result<Self::PartWriter<'_>, AioductError> {
        VecChunkWriter::try_new(range.len(), url)
    }

    fn on_part_complete(&self, part_index: u64, offset: u64, writer: Self::PartWriter<'_>) {
        let chunk = writer.into_chunk(offset);
        let mut guard = self.parts.lock().unwrap_or_else(|e| e.into_inner());
        guard.push((part_index, chunk));
    }
}

struct SinkTarget<S>(S);

impl<S: ChunkSink> ParallelTarget for SinkTarget<S> {
    type PartWriter<'a>
        = SinkPartWriter<'a, S>
    where
        Self: 'a;

    fn make_writer(
        &self,
        _range: ExpectedChunkRange,
        _url: &Uri,
    ) -> Result<Self::PartWriter<'_>, AioductError> {
        Ok(SinkPartWriter(&self.0))
    }

    fn on_part_complete(&self, _part_index: u64, _offset: u64, _writer: Self::PartWriter<'_>) {}
}

struct RangeQueue {
    iter: RangePlanIter,
    next_index: u64,
}

impl RangeQueue {
    fn new(iter: RangePlanIter) -> Self {
        Self {
            iter,
            next_index: 0,
        }
    }

    fn remaining(&self) -> u64 {
        self.iter.remaining()
    }

    fn pop(&mut self) -> Option<(u64, ExpectedChunkRange)> {
        let range = self.iter.next()?;
        let idx = self.next_index;
        self.next_index += 1;
        Some((idx, range))
    }
}

enum WorkerSignal<B> {
    AllDone,
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed,
    Error(AioductError),
}

enum RangedRunOutcome<B> {
    Completed {
        encodings: Vec<String>,
    },
    FullReplacement {
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerExit {
    Clean,
    Panicked,
    Aborted,
}

struct SharedParallelJob<T: DownloadTransport, Target> {
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
    probe_url: Uri,
    validator: SelectedValidator,
    probe_encodings: Option<Vec<String>>,
    omitted_encoding: OmittedEncodingPolicy,
    encoded_part: EncodedPartPolicy,
    target: Target,
    queue: Mutex<RangeQueue>,
    agreed_encodings: Mutex<Option<Vec<String>>>,
    group: TaskGroup,
    result_tx: Mutex<Option<oneshot::Sender<WorkerSignal<T::Body>>>>,
    active_workers: AtomicUsize,
}

impl<T: DownloadTransport, Target> SharedParallelJob<T, Target> {
    fn signal_early(&self, signal: WorkerSignal<T::Body>) {
        // Release the mutex before calling `send` so arbitrary wakers and
        // dropped responses (which may release provider leases) never execute
        // under the lock.
        let tx = self
            .result_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(tx) = tx {
            let _ = tx.send(signal);
        }
        self.group.close();
    }

    fn worker_exited(&self, exit: WorkerExit) {
        match exit {
            WorkerExit::Clean => {}
            WorkerExit::Panicked => {
                self.signal_early(WorkerSignal::Error(AioductError::ChunkDownload(
                    ChunkDownloadError::WorkerFailure {
                        kind: ChunkWorkerFailureKind::Panicked,
                    },
                )));
            }
            WorkerExit::Aborted => {
                self.signal_early(WorkerSignal::Error(AioductError::ChunkDownload(
                    ChunkDownloadError::WorkerFailure {
                        kind: ChunkWorkerFailureKind::Cancelled,
                    },
                )));
            }
        }
        if self.active_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            let tx = self
                .result_tx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(tx) = tx {
                let _ = tx.send(WorkerSignal::AllDone);
            }
        }
    }
}

struct WorkerDropGuard<T: DownloadTransport, Target> {
    job: Arc<SharedParallelJob<T, Target>>,
    finished_cleanly: bool,
}

impl<T: DownloadTransport, Target> WorkerDropGuard<T, Target> {
    fn finish(mut self) {
        self.finished_cleanly = true;
    }
}

impl<T: DownloadTransport, Target> Drop for WorkerDropGuard<T, Target> {
    fn drop(&mut self) {
        let exit = if self.finished_cleanly {
            WorkerExit::Clean
        } else if thread::panicking() {
            WorkerExit::Panicked
        } else {
            WorkerExit::Aborted
        };
        self.job.worker_exited(exit);
    }
}

fn check_ranged_max_bytes(
    total_size: u64,
    max_bytes: Option<u64>,
    probe_url: &Uri,
) -> Result<(), AioductError> {
    if let Some(limit) = max_bytes
        && total_size > limit
    {
        return Err(AioductError::DownloadTooLarge {
            limit_bytes: limit,
            actual_bytes: Some(total_size),
        }
        .with_url(probe_url.clone()));
    }
    Ok(())
}

fn finish_chunks_from_single_buf(buf: Vec<u8>) -> ChunkedDownloadResult {
    let total_size = buf.len() as u64;
    let chunks = if buf.is_empty() {
        Vec::new()
    } else {
        vec![DownloadedChunk {
            offset: 0,
            data: Bytes::from(buf),
        }]
    };
    ChunkedDownloadResult { total_size, chunks }
}

fn decompress_chunks_if_needed<T: DownloadTransport>(
    ctx: &DownloadCtx<'_, T>,
    chunks: Vec<DownloadedChunk>,
    total_size: u64,
    encodings: &[String],
    probe_url: &Uri,
) -> Result<ChunkedDownloadResult, AioductError> {
    if total_size == 0 || !ctx.should_decode(encodings) {
        return Ok(ChunkedDownloadResult { total_size, chunks });
    }
    let effective_accept = ctx
        .transport
        .accept_encoding()
        .with_max_decoded_size(ctx.config.max_bytes);
    if chunks.len() == 1 {
        let Some(decoded) = decompress_slice(&chunks[0].data, encodings, &effective_accept)
            .map_err(|err| ctx.map_decoded_size_error(err, Some(probe_url)))?
        else {
            return Ok(ChunkedDownloadResult { total_size, chunks });
        };
        return Ok(finish_chunks_from_single_buf(decoded));
    }
    let total_usize = usize::try_from(total_size).map_err(|_| {
        AioductError::ChunkDownload(ChunkDownloadError::SizeExceedsAddressableMemory {
            bytes: total_size,
        })
        .with_url(probe_url.clone())
    })?;
    let mut joined = Vec::new();
    joined.try_reserve_exact(total_usize).map_err(|e| {
        AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
            message: e.to_string(),
        })
        .with_url(probe_url.clone())
    })?;
    for chunk in chunks {
        joined.extend_from_slice(&chunk.data);
    }
    // `chunks` has been consumed and dropped so peak memory does not retain
    // `chunks`, `joined`, and `decoded` simultaneously during decompression.
    let decoded = decompress_slice(&joined, encodings, &effective_accept)
        .map_err(|err| ctx.map_decoded_size_error(err, Some(probe_url)))?
        .unwrap_or(joined);
    Ok(finish_chunks_from_single_buf(decoded))
}

#[inline(never)]
fn collect_full_response_chunks_with_retry<T: DownloadTransport>(
    ctx: &DownloadCtx<'_, T>,
    mut initial: Option<Box<Response<T::Body>>>,
    mut attempt: u32,
) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> {
    Box::pin(async move {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let resp = match initial.take() {
                Some(resp) => *resp,
                None => ctx.send_get(None, None, &mut attempt).await?,
            };
            if !is_complete_representation_status(resp.status()) {
                return Err(AioductError::Status(resp.status()).with_url(resp.url().clone()));
            }
            match ctx.collect_full_response_into_buf(resp, &mut buf).await {
                Ok(()) => {
                    ctx.deposit_retry_budget();
                    return Ok(finish_chunks_from_single_buf(buf));
                }
                Err(StreamDisposition::Body(err)) => ctx.retry_body(err, &mut attempt).await?,
                Err(StreamDisposition::Sink(err)) => return Err(err),
            }
        }
    })
}

struct SinkFullResponseWriter<'a, S>(&'a S);

impl<S: ChunkSink> FullResponseWriter for SinkFullResponseWriter<'_, S> {
    fn on_start(
        &mut self,
        content_length: Option<u64>,
        _url: &Uri,
    ) -> Result<(), StreamDisposition> {
        self.0
            .prepare(content_length)
            .map_err(StreamDisposition::Sink)
    }

    fn on_frame(&mut self, offset: u64, data: Bytes, _url: &Uri) -> Result<(), StreamDisposition> {
        self.0
            .write_at(offset, data)
            .map_err(StreamDisposition::Sink)
    }
}

async fn collect_full_response_into_sink<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    resp: Response<T::Body>,
    sink: &S,
) -> Result<u64, StreamDisposition> {
    let mut writer = SinkFullResponseWriter(sink);
    ctx.collect_full_response_with(resp, &mut writer).await
}

#[inline(never)]
fn collect_full_response_sink_with_retry<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    mut initial: Option<Box<Response<T::Body>>>,
    mut attempt: u32,
    sink: &S,
) -> impl Future<Output = Result<u64, AioductError>> {
    Box::pin(async move {
        loop {
            let resp = match initial.take() {
                Some(resp) => *resp,
                None => ctx.send_get(None, None, &mut attempt).await?,
            };
            if !is_complete_representation_status(resp.status()) {
                return Err(AioductError::Status(resp.status()).with_url(resp.url().clone()));
            }
            match collect_full_response_into_sink(ctx, resp, sink).await {
                Ok(written) => {
                    ctx.deposit_retry_budget();
                    return Ok(written);
                }
                Err(StreamDisposition::Body(err)) => ctx.retry_body(err, &mut attempt).await?,
                Err(StreamDisposition::Sink(err)) => return Err(err),
            }
        }
    })
}

#[inline(never)]
fn run_send_worker<T, Target>(
    job: &SharedParallelJob<T, Target>,
    first: (
        u64,
        ExpectedChunkRange,
        Option<InitialPartResponse<T::Body>>,
    ),
) -> impl Future<Output = ()>
where
    T: DownloadTransport,
    Target: ParallelTarget,
{
    Box::pin(async move {
        let ctx = DownloadCtx {
            transport: &*job.transport,
            url: &job.url,
            config: &job.config,
        };
        let policy = PartPolicy {
            probe_url: &job.probe_url,
            validator: &job.validator,
            probe_encodings: job.probe_encodings.as_deref(),
            omitted_encoding: job.omitted_encoding,
            encoded_part: job.encoded_part,
        };

        let mut current = Some(first);
        while let Some((part_idx, range, init_resp)) = current {
            let mut writer = match job.target.make_writer(range, &job.probe_url) {
                Ok(w) => w,
                Err(err) => {
                    job.signal_early(WorkerSignal::Error(err));
                    break;
                }
            };
            match ctx
                .fetch_part_with(range, init_resp, &policy, &mut writer)
                .await
            {
                Ok(PartOutcome::Completed { encodings }) => {
                    let reconcile_res = {
                        let mut agreed = job
                            .agreed_encodings
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        reconcile_part_encodings(
                            &mut agreed,
                            encodings,
                            job.omitted_encoding,
                            &job.probe_url,
                        )
                    };
                    if let Err(err) = reconcile_res {
                        job.signal_early(WorkerSignal::Error(err));
                        break;
                    }
                    job.target.on_part_complete(part_idx, range.start(), writer);
                    current = job
                        .queue
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop()
                        .map(|(i, r)| (i, r, None));
                }
                Ok(PartOutcome::FullReplacement { resp, attempt }) => {
                    job.signal_early(WorkerSignal::FullReplacement { resp, attempt });
                    break;
                }
                Ok(PartOutcome::FallbackCompressed { encodings }) => {
                    let reconcile_res = {
                        let mut agreed = job
                            .agreed_encodings
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        reconcile_part_encodings(
                            &mut agreed,
                            encodings,
                            job.omitted_encoding,
                            &job.probe_url,
                        )
                    };
                    match reconcile_res {
                        Ok(()) => job.signal_early(WorkerSignal::FallbackCompressed),
                        Err(err) => job.signal_early(WorkerSignal::Error(err)),
                    }
                    break;
                }
                Err(err) => {
                    job.signal_early(WorkerSignal::Error(err));
                    break;
                }
            }
        }
    })
}

#[inline(never)]
fn run_send_ranged_workers<R, T, Target>(
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
    plan: RangedPlan<T::Body>,
    target: Target,
    encoded_part: EncodedPartPolicy,
) -> impl Future<Output = Result<(RangedRunOutcome<T::Body>, Target), AioductError>>
where
    R: RuntimePoll,
    T: DownloadTransport + Send + Sync + 'static,
    T::Body: Send + 'static,
    T::Sleep: Send,
    for<'a> T::RequestFut<'a>: Send,
    Target: ParallelTarget + Send + Sync + 'static,
    for<'a> Target::PartWriter<'a>: Send,
{
    Box::pin(async move {
        let RangedPlan {
            probe_url,
            total_size,
            validator,
            initial_encodings,
            omitted_encoding,
            mut initial_part0,
        } = plan;

        check_ranged_max_bytes(total_size, config.max_bytes, &probe_url)?;

        let concurrency = config.effective_concurrency();
        let mut queue = RangeQueue::new(plan_ranges(total_size, config.sizing));
        let prealloc = usize::try_from(queue.remaining())
            .unwrap_or(usize::MAX)
            .min(concurrency)
            .min(MAX_INITIAL_ASSIGNMENT_PREALLOC);
        let mut initial_assignments = Vec::with_capacity(prealloc);
        for _ in 0..concurrency {
            let Some(next) = queue.pop() else {
                break;
            };
            initial_assignments.try_reserve(1).map_err(|e| {
                AioductError::ChunkDownload(ChunkDownloadError::AllocationFailed {
                    message: e.to_string(),
                })
                .with_url(probe_url.clone())
            })?;
            let init_resp = if initial_assignments.is_empty() {
                initial_part0.take()
            } else {
                None
            };
            initial_assignments.push((next.0, next.1, init_resp));
        }

        if initial_assignments.is_empty() {
            return Ok((
                RangedRunOutcome::Completed {
                    encodings: initial_encodings.unwrap_or_default(),
                },
                target,
            ));
        }

        let worker_count = initial_assignments.len();
        let group = TaskGroup::default();
        let close_guard = group.close_on_drop();
        let (result_tx, result_rx) = oneshot::channel();

        let job = Arc::new(SharedParallelJob {
            transport,
            url,
            config,
            probe_url,
            validator,
            probe_encodings: initial_encodings.clone(),
            omitted_encoding,
            encoded_part,
            target,
            queue: Mutex::new(queue),
            agreed_encodings: Mutex::new(initial_encodings),
            group: group.clone(),
            result_tx: Mutex::new(Some(result_tx)),
            active_workers: AtomicUsize::new(worker_count),
        });

        for first in initial_assignments {
            // Construct `WorkerDropGuard` *before* `group.track(async move { ... })`
            // so it lives in the future's initial captured state and is guaranteed
            // to run `Drop` even if `group.track` rejects it or the runtime drops
            // the task before its first poll.
            //
            // Catch panics inside the worker body before returning to `GroupTask`
            // or the runtime executor so the panic signal wins `result_tx` before
            // `group.close()` wakes siblings and remains classified accurately on
            // executors (`smol` / `async-task`) that drop futures after unwinding.
            let guard = WorkerDropGuard {
                job: Arc::clone(&job),
                finished_cleanly: false,
            };
            let tracked = group.track(async move {
                let panicked = AssertUnwindSafe(run_send_worker(&guard.job, first))
                    .catch_unwind()
                    .await
                    .is_err();
                if panicked {
                    guard
                        .job
                        .signal_early(WorkerSignal::Error(AioductError::ChunkDownload(
                            ChunkDownloadError::WorkerFailure {
                                kind: ChunkWorkerFailureKind::Panicked,
                            },
                        )));
                }
                guard.finish();
            });
            if let Some(task) = tracked {
                R::spawn_send(task);
            }
        }

        let signal = match result_rx.await {
            Ok(sig) => sig,
            Err(_) => WorkerSignal::Error(AioductError::ChunkDownload(
                ChunkDownloadError::WorkerFailure {
                    kind: ChunkWorkerFailureKind::Aborted,
                },
            )),
        };

        group.close();
        group.drained().await;
        close_guard.disarm();

        if let WorkerSignal::Error(err) = signal {
            return Err(err);
        }
        let job = Arc::into_inner(job).ok_or_else(|| {
            AioductError::ChunkDownload(ChunkDownloadError::WorkerFailure {
                kind: ChunkWorkerFailureKind::StillActive,
            })
        })?;
        match signal {
            WorkerSignal::AllDone => {
                let encodings = job
                    .agreed_encodings
                    .into_inner()
                    .unwrap_or_else(|e| e.into_inner())
                    .unwrap_or_default();
                Ok((RangedRunOutcome::Completed { encodings }, job.target))
            }
            WorkerSignal::FullReplacement { resp, attempt } => Ok((
                RangedRunOutcome::FullReplacement { resp, attempt },
                job.target,
            )),
            WorkerSignal::FallbackCompressed => {
                Ok((RangedRunOutcome::FallbackCompressed, job.target))
            }
            WorkerSignal::Error(err) => Err(err),
        }
    })
}

struct LocalPartCompletion<W, B> {
    part_idx: u64,
    offset: u64,
    writer: W,
    outcome: PartOutcome<B>,
}

#[inline(never)]
fn fetch_local_part<'a, T, Target>(
    ctx: &'a DownloadCtx<'a, T>,
    policy: &'a PartPolicy<'a>,
    part_idx: u64,
    range: ExpectedChunkRange,
    init_resp: Option<InitialPartResponse<T::Body>>,
    mut writer: Target::PartWriter<'a>,
) -> impl Future<Output = Result<LocalPartCompletion<Target::PartWriter<'a>, T::Body>, AioductError>>
where
    T: DownloadTransport,
    Target: ParallelTarget + 'a,
{
    Box::pin(async move {
        let outcome = ctx
            .fetch_part_with(range, init_resp, policy, &mut writer)
            .await?;
        Ok(LocalPartCompletion {
            part_idx,
            offset: range.start(),
            writer,
            outcome,
        })
    })
}

#[inline(never)]
fn run_local_ranged_workers<'a, T, Target>(
    ctx: DownloadCtx<'a, T>,
    plan: RangedPlan<T::Body>,
    target: Target,
    encoded_part: EncodedPartPolicy,
) -> impl Future<Output = Result<(RangedRunOutcome<T::Body>, Target), AioductError>> + 'a
where
    T: DownloadTransport,
    Target: ParallelTarget + 'a,
{
    Box::pin(async move {
        let RangedPlan {
            probe_url,
            total_size,
            validator,
            initial_encodings,
            omitted_encoding,
            mut initial_part0,
        } = plan;

        check_ranged_max_bytes(total_size, ctx.config.max_bytes, &probe_url)?;

        let policy = PartPolicy {
            probe_url: &probe_url,
            validator: &validator,
            probe_encodings: initial_encodings.as_deref(),
            omitted_encoding,
            encoded_part,
        };

        let outcome = {
            let concurrency = ctx.config.effective_concurrency();
            let mut queue = RangeQueue::new(plan_ranges(total_size, ctx.config.sizing));
            let mut in_flight = FuturesUnordered::new();

            for _ in 0..concurrency {
                let Some((part_idx, range)) = queue.pop() else {
                    break;
                };
                let init_resp = if in_flight.is_empty() {
                    initial_part0.take()
                } else {
                    None
                };
                let writer = target.make_writer(range, &probe_url)?;
                in_flight.push(fetch_local_part::<T, Target>(
                    &ctx, &policy, part_idx, range, init_resp, writer,
                ));
            }

            let mut agreed_encodings = initial_encodings.clone();
            let mut early_outcome = None;

            while let Some(res) = in_flight.next().await {
                let LocalPartCompletion {
                    part_idx,
                    offset,
                    writer,
                    outcome,
                } = res?;
                match outcome {
                    PartOutcome::Completed { encodings } => {
                        reconcile_part_encodings(
                            &mut agreed_encodings,
                            encodings,
                            omitted_encoding,
                            &probe_url,
                        )?;
                        target.on_part_complete(part_idx, offset, writer);
                        if let Some((next_idx, next_range)) = queue.pop() {
                            let next_writer = target.make_writer(next_range, &probe_url)?;
                            in_flight.push(fetch_local_part::<T, Target>(
                                &ctx,
                                &policy,
                                next_idx,
                                next_range,
                                None,
                                next_writer,
                            ));
                        }
                    }
                    PartOutcome::FullReplacement { resp, attempt } => {
                        early_outcome = Some(RangedRunOutcome::FullReplacement { resp, attempt });
                        break;
                    }
                    PartOutcome::FallbackCompressed { encodings } => {
                        reconcile_part_encodings(
                            &mut agreed_encodings,
                            encodings,
                            omitted_encoding,
                            &probe_url,
                        )?;
                        early_outcome = Some(RangedRunOutcome::FallbackCompressed);
                        break;
                    }
                }
            }

            early_outcome.unwrap_or_else(|| RangedRunOutcome::Completed {
                encodings: agreed_encodings.unwrap_or_default(),
            })
        };

        Ok((outcome, target))
    })
}

#[inline(never)]
fn finish_single_part_206_chunks<T: DownloadTransport>(
    ctx: &DownloadCtx<'_, T>,
    resp: Box<Response<T::Body>>,
    probe_url: Uri,
    total_size: u64,
    encodings: Vec<String>,
    mut attempt: u32,
) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> {
    Box::pin(async move {
        let mut writer = VecChunkWriter::try_new(total_size, &probe_url)?;
        match stream_exact_frames(*resp, total_size, 0, 0, &mut writer).await {
            Ok(()) => {
                ctx.deposit_retry_budget();
                let chunks = if total_size == 0 {
                    Vec::new()
                } else {
                    vec![writer.into_chunk(0)]
                };
                decompress_chunks_if_needed(ctx, chunks, total_size, &encodings, &probe_url)
            }
            Err(StreamDisposition::Body(err)) => {
                ctx.retry_body(err, &mut attempt).await?;
                collect_full_response_chunks_with_retry(ctx, None, attempt).await
            }
            Err(StreamDisposition::Sink(err)) => Err(err),
        }
    })
}

#[inline(never)]
fn finish_single_part_206_sink<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    resp: Box<Response<T::Body>>,
    total_size: u64,
    encodings: Vec<String>,
    mut attempt: u32,
    sink: &S,
) -> impl Future<Output = Result<u64, AioductError>> {
    Box::pin(async move {
        if ctx.should_decode(&encodings) {
            drop(resp);
            ctx.deposit_retry_budget();
            return collect_full_response_sink_with_retry(ctx, None, 0, sink).await;
        }
        sink.prepare(Some(total_size))?;
        let mut writer = SinkPartWriter(sink);
        match stream_exact_frames(*resp, total_size, 0, 0, &mut writer).await {
            Ok(()) => {
                ctx.deposit_retry_budget();
                Ok(total_size)
            }
            Err(StreamDisposition::Body(err)) => {
                ctx.retry_body(err, &mut attempt).await?;
                collect_full_response_sink_with_retry(ctx, None, attempt, sink).await
            }
            Err(StreamDisposition::Sink(err)) => Err(err),
        }
    })
}

#[inline(never)]
fn finish_ranged_chunks<T: DownloadTransport>(
    ctx: &DownloadCtx<'_, T>,
    total_size: u64,
    probe_url: &Uri,
    outcome: RangedRunOutcome<T::Body>,
    target: ChunksTarget,
) -> impl Future<Output = Result<ChunkedDownloadResult, AioductError>> {
    Box::pin(async move {
        match outcome {
            RangedRunOutcome::Completed { encodings } => {
                let chunks = target.into_ordered_chunks();
                decompress_chunks_if_needed(ctx, chunks, total_size, &encodings, probe_url)
            }
            RangedRunOutcome::FullReplacement { resp, attempt } => {
                drop(target);
                collect_full_response_chunks_with_retry(ctx, Some(resp), attempt).await
            }
            RangedRunOutcome::FallbackCompressed => {
                drop(target);
                ctx.deposit_retry_budget();
                collect_full_response_chunks_with_retry(ctx, None, 0).await
            }
        }
    })
}

fn prepare_ranged_sink_plan<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    plan: &RangedPlan<T::Body>,
    sink: &S,
) -> Result<Option<EncodedPartPolicy>, AioductError> {
    let probe_decodable = plan
        .initial_encodings
        .as_deref()
        .is_some_and(|encodings| ctx.should_decode(encodings));
    if probe_decodable {
        return Ok(None);
    }
    check_ranged_max_bytes(plan.total_size, ctx.config.max_bytes, &plan.probe_url)?;
    sink.prepare(Some(plan.total_size))?;
    let encoded_part = if plan.initial_encodings.is_none()
        && !ctx.config.no_decompression
        && !ctx.transport.accept_encoding().is_empty()
    {
        EncodedPartPolicy::FallbackDecodedGet
    } else {
        EncodedPartPolicy::StreamRaw
    };
    Ok(Some(encoded_part))
}

#[inline(never)]
fn fallback_decoded_sink_from_plan<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    plan: RangedPlan<T::Body>,
    sink: &S,
) -> impl Future<Output = Result<u64, AioductError>> {
    Box::pin(async move {
        let from_probe_get = plan.initial_part0.is_some();
        drop(plan);
        if from_probe_get {
            ctx.deposit_retry_budget();
        }
        collect_full_response_sink_with_retry(ctx, None, 0, sink).await
    })
}

#[inline(never)]
fn finish_ranged_sink<T: DownloadTransport, S: ChunkSink>(
    ctx: &DownloadCtx<'_, T>,
    total_size: u64,
    outcome: RangedRunOutcome<T::Body>,
    sink: &S,
) -> impl Future<Output = Result<u64, AioductError>> {
    Box::pin(async move {
        match outcome {
            RangedRunOutcome::Completed { .. } => Ok(total_size),
            RangedRunOutcome::FullReplacement { resp, attempt } => {
                collect_full_response_sink_with_retry(ctx, Some(resp), attempt, sink).await
            }
            RangedRunOutcome::FallbackCompressed => {
                ctx.deposit_retry_budget();
                collect_full_response_sink_with_retry(ctx, None, 0, sink).await
            }
        }
    })
}

/// Mode-specific ranged worker execution strategy shared by `download_chunks`
/// and `download_to_sink` across `SendMode` (multi-core spawned workers) and
/// `LocalMode` (`FuturesUnordered` without `Send` / `Sync` bounds).
trait RangedStrategy<T: DownloadTransport, Target: ParallelTarget> {
    fn transport(&self) -> &T;
    fn url(&self) -> &str;
    fn config(&self) -> &DownloadConfig;
    fn run_ranged(
        &self,
        plan: RangedPlan<T::Body>,
        target: Target,
        encoded_part: EncodedPartPolicy,
    ) -> impl Future<Output = Result<(RangedRunOutcome<T::Body>, Target), AioductError>>;
}

struct SendRangedStrategy<R, T> {
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, T, Target> RangedStrategy<T, Target> for SendRangedStrategy<R, T>
where
    R: RuntimePoll,
    T: DownloadTransport + Send + Sync + 'static,
    T::Body: Send + 'static,
    T::Sleep: Send,
    for<'a> T::RequestFut<'a>: Send,
    Target: ParallelTarget + Send + Sync + 'static,
    for<'a> Target::PartWriter<'a>: Send,
{
    #[inline]
    fn transport(&self) -> &T {
        &self.transport
    }

    #[inline]
    fn url(&self) -> &str {
        &self.url
    }

    #[inline]
    fn config(&self) -> &DownloadConfig {
        &self.config
    }

    fn run_ranged(
        &self,
        plan: RangedPlan<T::Body>,
        target: Target,
        encoded_part: EncodedPartPolicy,
    ) -> impl Future<Output = Result<(RangedRunOutcome<T::Body>, Target), AioductError>> {
        run_send_ranged_workers::<R, _, _>(
            Arc::clone(&self.transport),
            self.url.clone(),
            self.config.clone(),
            plan,
            target,
            encoded_part,
        )
    }
}

struct LocalRangedStrategy<'a, T> {
    transport: &'a T,
    url: &'a str,
    config: &'a DownloadConfig,
}

impl<'a, T, Target> RangedStrategy<T, Target> for LocalRangedStrategy<'a, T>
where
    T: DownloadTransport,
    Target: ParallelTarget + 'a,
{
    #[inline]
    fn transport(&self) -> &T {
        self.transport
    }

    #[inline]
    fn url(&self) -> &str {
        self.url
    }

    #[inline]
    fn config(&self) -> &DownloadConfig {
        self.config
    }

    fn run_ranged(
        &self,
        plan: RangedPlan<T::Body>,
        target: Target,
        encoded_part: EncodedPartPolicy,
    ) -> impl Future<Output = Result<(RangedRunOutcome<T::Body>, Target), AioductError>> {
        let ctx = DownloadCtx {
            transport: self.transport,
            url: self.url,
            config: self.config,
        };
        run_local_ranged_workers(ctx, plan, target, encoded_part)
    }
}

async fn run_download_chunks_with<T, Strategy>(
    strategy: Strategy,
) -> Result<ChunkedDownloadResult, AioductError>
where
    T: DownloadTransport,
    Strategy: RangedStrategy<T, ChunksTarget>,
{
    strategy.config().validate()?;
    let ctx = DownloadCtx {
        transport: strategy.transport(),
        url: strategy.url(),
        config: strategy.config(),
    };

    match ctx.probe_download().await? {
        ProbeDecision::Empty => Ok(ChunkedDownloadResult {
            total_size: 0,
            chunks: Vec::new(),
        }),
        ProbeDecision::FallbackGet { initial, attempt } => {
            collect_full_response_chunks_with_retry(&ctx, initial, attempt).await
        }
        ProbeDecision::SinglePart206 {
            resp,
            probe_url,
            total_size,
            encodings,
            attempt,
        } => {
            finish_single_part_206_chunks(&ctx, resp, probe_url, total_size, encodings, attempt)
                .await
        }
        ProbeDecision::Ranged(plan) => {
            let probe_url = plan.probe_url.clone();
            let total_size = plan.total_size;
            let (outcome, target) = strategy
                .run_ranged(*plan, ChunksTarget::new(), EncodedPartPolicy::StreamRaw)
                .await?;
            finish_ranged_chunks(&ctx, total_size, &probe_url, outcome, target).await
        }
    }
}

async fn run_download_to_sink_with<T, S, Strategy>(
    strategy: Strategy,
    sink: S,
) -> Result<u64, AioductError>
where
    T: DownloadTransport,
    S: ChunkSink,
    Strategy: RangedStrategy<T, SinkTarget<S>>,
{
    strategy.config().validate()?;
    let ctx = DownloadCtx {
        transport: strategy.transport(),
        url: strategy.url(),
        config: strategy.config(),
    };

    match ctx.probe_download().await? {
        ProbeDecision::Empty => {
            sink.prepare(Some(0))?;
            Ok(0)
        }
        ProbeDecision::FallbackGet { initial, attempt } => {
            collect_full_response_sink_with_retry(&ctx, initial, attempt, &sink).await
        }
        ProbeDecision::SinglePart206 {
            resp,
            total_size,
            encodings,
            attempt,
            ..
        } => finish_single_part_206_sink(&ctx, resp, total_size, encodings, attempt, &sink).await,
        ProbeDecision::Ranged(plan) => {
            let Some(encoded_part) = prepare_ranged_sink_plan(&ctx, &plan, &sink)? else {
                return fallback_decoded_sink_from_plan(&ctx, *plan, &sink).await;
            };
            let total_size = plan.total_size;
            let (outcome, target) = strategy
                .run_ranged(*plan, SinkTarget(sink), encoded_part)
                .await?;
            finish_ranged_sink(&ctx, total_size, outcome, &target.0).await
        }
    }
}

pub(super) async fn run_download_chunks_send<R, T>(
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
) -> Result<ChunkedDownloadResult, AioductError>
where
    R: RuntimePoll,
    T: DownloadTransport + Send + Sync + 'static,
    T::Body: Send + 'static,
    T::Sleep: Send,
    for<'a> T::RequestFut<'a>: Send,
{
    run_download_chunks_with(SendRangedStrategy::<R, T> {
        transport,
        url,
        config,
        _runtime: PhantomData,
    })
    .await
}

pub(super) async fn run_download_chunks_local<T>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
) -> Result<ChunkedDownloadResult, AioductError>
where
    T: DownloadTransport,
{
    run_download_chunks_with(LocalRangedStrategy {
        transport,
        url,
        config,
    })
    .await
}

pub(super) async fn run_download_to_sink_send<R, T, S>(
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
    sink: S,
) -> Result<u64, AioductError>
where
    R: RuntimePoll,
    T: DownloadTransport + Send + Sync + 'static,
    T::Body: Send + 'static,
    T::Sleep: Send,
    for<'a> T::RequestFut<'a>: Send,
    S: ChunkSink + Send + Sync + 'static,
{
    run_download_to_sink_with(
        SendRangedStrategy::<R, T> {
            transport,
            url,
            config,
            _runtime: PhantomData,
        },
        sink,
    )
    .await
}

pub(super) async fn run_download_to_sink_local<T, S>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
    sink: S,
) -> Result<u64, AioductError>
where
    T: DownloadTransport,
    S: ChunkSink,
{
    run_download_to_sink_with(
        LocalRangedStrategy {
            transport,
            url,
            config,
        },
        sink,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::{self, Future, Ready};
    use std::pin::{Pin, pin};
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use http::StatusCode;
    use http::header::{ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG};
    use http_body::{Body, Frame};

    use crate::chunk_download::engine::GetOptions;
    use crate::chunk_download::{PartSizing, Probe};
    use crate::decompress::AcceptEncoding;
    use crate::mode::SendMode;
    use crate::retry::RetryConfig;
    use crate::runtime::RuntimeCompletion;

    use super::*;

    struct ThreadWaker(thread::Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on_std<F: Future>(future: F) -> F::Output {
        let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut fut = pin!(future);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::park(),
            }
        }
    }

    struct ThreadSpawnRuntime;

    impl RuntimeCompletion for ThreadSpawnRuntime {
        type Mode = SendMode;
        type Sleep = Ready<()>;

        fn now() -> Instant {
            Instant::now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn sleep_until(_deadline: Instant) -> Self::Sleep {
            future::ready(())
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(block_on_std(future))
        }
    }

    impl RuntimePoll for ThreadSpawnRuntime {
        fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
            thread::spawn(move || block_on_std(future));
        }
    }

    /// Test runtime that drops every spawned worker task without polling it.
    struct DropSpawnRuntime;

    impl RuntimeCompletion for DropSpawnRuntime {
        type Mode = SendMode;
        type Sleep = Ready<()>;

        fn now() -> Instant {
            Instant::now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn sleep_until(_deadline: Instant) -> Self::Sleep {
            future::ready(())
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(block_on_std(future))
        }
    }

    impl RuntimePoll for DropSpawnRuntime {
        fn spawn_send<F: Future<Output = ()> + Send + 'static>(future: F) {
            drop(future);
        }
    }

    struct MockBody {
        data: Option<Bytes>,
        pending_forever: bool,
        active_leases: Option<Arc<AtomicUsize>>,
    }

    impl Drop for MockBody {
        fn drop(&mut self) {
            if let Some(leases) = self.active_leases.take() {
                leases.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    impl Body for MockBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.pending_forever {
                return Poll::Pending;
            }
            Poll::Ready(self.data.take().map(|b| Ok(Frame::data(b))))
        }
    }

    #[derive(Clone, Debug)]
    struct MockReq {
        method: &'static str,
        range: Option<String>,
        #[cfg(feature = "gzip")]
        no_decompression: bool,
    }

    type SendHandler = Box<dyn Fn(&MockReq) -> Response<MockBody> + Send + Sync>;

    struct MockTransport {
        accept_encoding: AcceptEncoding,
        handler: SendHandler,
    }

    impl MockTransport {
        fn new(handler: impl Fn(&MockReq) -> Response<MockBody> + Send + Sync + 'static) -> Self {
            Self {
                accept_encoding: AcceptEncoding::default(),
                handler: Box::new(handler),
            }
        }

        fn with_accept_encoding(mut self, accept: AcceptEncoding) -> Self {
            self.accept_encoding = accept;
            self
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
            let req = MockReq {
                method: "HEAD",
                range: None,
                #[cfg(feature = "gzip")]
                no_decompression: true,
            };
            future::ready(Ok((self.handler)(&req)))
        }

        fn send_get<'a>(
            &'a self,
            _url: &'a str,
            opts: GetOptions,
            _retry: Option<&'a RetryConfig>,
            _attempt: &'a mut u32,
        ) -> Self::RequestFut<'a> {
            let req = MockReq {
                method: "GET",
                range: opts.range.and_then(|v| v.to_str().ok().map(str::to_owned)),
                #[cfg(feature = "gzip")]
                no_decompression: opts.no_decompression,
            };
            future::ready(Ok((self.handler)(&req)))
        }

        fn sleep(&self, _duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn wall_now(&self) -> crate::core::time::UnixTime {
            crate::core::time::UnixTime::from_secs(1_796_947_200)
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
        let body = MockBody {
            data: (!body.is_empty()).then(|| Bytes::copy_from_slice(body)),
            pending_forever: false,
            active_leases: None,
        };
        Response::new(builder.body(body).unwrap(), url.parse().unwrap())
    }

    fn mock_pending_resp(
        url: &str,
        status: StatusCode,
        headers: &[(&str, &str)],
        active_leases: Arc<AtomicUsize>,
    ) -> Response<MockBody> {
        active_leases.fetch_add(1, Ordering::AcqRel);
        let mut builder = http::Response::builder().status(status);
        for &(k, v) in headers {
            builder = builder.header(k, v);
        }
        let body = MockBody {
            data: None,
            pending_forever: true,
            active_leases: Some(active_leases),
        };
        Response::new(builder.body(body).unwrap(), url.parse().unwrap())
    }

    fn parse_range(raw: &str) -> (usize, usize) {
        let spec = raw.strip_prefix("bytes=").unwrap();
        let (a, b) = spec.split_once('-').unwrap();
        (a.parse().unwrap(), b.parse().unwrap())
    }

    #[test]
    fn unpolled_dropped_worker_surfaces_error_instead_of_deadlocking() {
        const URL: &str = "http://example.com/unpolled";
        let transport = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            unreachable!("worker must never be polled by DropSpawnRuntime");
        }));
        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let err = block_on_std(run_download_chunks_send::<DropSpawnRuntime, _>(
            transport,
            URL.to_owned(),
            config,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("cancelled unexpectedly"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn worker_panic_propagates_error_and_drains_sibling_leases() {
        const URL: &str = "http://example.com/panic";
        const BODY: &[u8] = b"AAAABBBBCCCCDDDD";
        let active_leases = Arc::new(AtomicUsize::new(0));
        let leases_srv = Arc::clone(&active_leases);
        let sibling_started = Arc::new(AtomicBool::new(false));
        let sibling_started_srv = Arc::clone(&sibling_started);
        let transport = Arc::new(MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            if start == 0 {
                // Sibling worker holds a lease on a stalled body until cancelled by TaskGroup.
                let resp = mock_pending_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    Arc::clone(&leases_srv),
                );
                sibling_started_srv.store(true, Ordering::Release);
                resp
            } else {
                while !sibling_started_srv.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    &BODY[start..=end],
                )
            }
        }));

        struct PanickingSink;
        impl ChunkSink for PanickingSink {
            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                panic!("intentional sink panic");
            }
        }

        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let err = block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
            transport,
            URL.to_owned(),
            config,
            PanickingSink,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("worker panicked"),
            "expected panic error, got: {err:?}"
        );
        assert_eq!(
            active_leases.load(Ordering::Acquire),
            0,
            "stalled sibling lease must be dropped before returning"
        );
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_worker_panic_reports_panicked_instead_of_cancelled() {
        const URL: &str = "http://example.com/smol-panic";
        const BODY: &[u8] = b"AAAABBBBCCCCDDDD";
        let transport = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"sp1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"sp1\""),
                ],
                &BODY[start..=end],
            )
        }));

        struct PanickingSink;
        impl ChunkSink for PanickingSink {
            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                panic!("intentional smol sink panic");
            }
        }

        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let err = crate::runtime::SmolRuntime::block_on(run_download_to_sink_send::<
            crate::runtime::SmolRuntime,
            _,
            _,
        >(
            transport,
            URL.to_owned(),
            config,
            PanickingSink,
        ))
        .unwrap()
        .unwrap_err();
        assert!(
            err.to_string().contains("worker panicked"),
            "smol worker panic must report panic rather than cancellation, got: {err:?}"
        );
    }

    #[test]
    fn send_mode_drains_sibling_leases_on_full_replacement() {
        const URL: &str = "http://example.com/replace";
        const REPLACEMENT: &[u8] = b"NEW-REPRESENTATION";
        let active_leases = Arc::new(AtomicUsize::new(0));
        let leases_srv = Arc::clone(&active_leases);
        let sibling_started = Arc::new(AtomicBool::new(false));
        let sibling_started_srv = Arc::clone(&sibling_started);
        let transport = Arc::new(MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            if start == 0 {
                let resp = mock_pending_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    Arc::clone(&leases_srv),
                );
                sibling_started_srv.store(true, Ordering::Release);
                resp
            } else {
                while !sibling_started_srv.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (CONTENT_LENGTH.as_str(), &REPLACEMENT.len().to_string()),
                        (ETAG.as_str(), "\"v2\""),
                    ],
                    REPLACEMENT,
                )
            }
        }));

        struct DrainCheckSink {
            leases: Arc<AtomicUsize>,
            prepares: Mutex<Vec<Option<u64>>>,
            buf: Mutex<Vec<u8>>,
        }
        impl ChunkSink for DrainCheckSink {
            fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
                let mut prepares = self.prepares.lock().unwrap();
                if !prepares.is_empty() {
                    // On replacement prepare, all sibling ranged workers must already be drained.
                    assert_eq!(self.leases.load(Ordering::Acquire), 0);
                }
                prepares.push(total_size);
                self.buf.lock().unwrap().clear();
                Ok(())
            }

            fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
                let mut buf = self.buf.lock().unwrap();
                let end = offset as usize + data.len();
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[offset as usize..end].copy_from_slice(&data);
                Ok(())
            }
        }

        let sink = Arc::new(DrainCheckSink {
            leases: Arc::clone(&active_leases),
            prepares: Mutex::new(Vec::new()),
            buf: Mutex::new(Vec::new()),
        });
        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let written = block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
            transport,
            URL.to_owned(),
            config,
            Arc::clone(&sink),
        ))
        .unwrap();
        assert_eq!(written, REPLACEMENT.len() as u64);
        assert_eq!(*sink.prepares.lock().unwrap(), vec![Some(16), Some(18)]);
        assert_eq!(*sink.buf.lock().unwrap(), REPLACEMENT);
        assert_eq!(active_leases.load(Ordering::Acquire), 0);
    }

    #[test]
    fn huge_concurrency_does_not_oom_on_small_object() {
        const URL: &str = "http://example.com/tiny";
        const BODY: &[u8] = b"01234567";
        let transport = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "8"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/8")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (ETAG.as_str(), "\"v1\""),
                ],
                &BODY[start..=end],
            )
        }));
        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(usize::MAX),
            ..DownloadConfig::default()
        };
        let local_res = block_on_std(run_download_chunks_local(&*transport, URL, &config)).unwrap();
        assert_eq!(local_res.total_size, 8);
        assert_eq!(local_res.chunks.len(), 2);
        assert_eq!(local_res.chunks[0].data.as_ref(), b"0123");
        assert_eq!(local_res.chunks[1].data.as_ref(), b"4567");

        let res = block_on_std(run_download_chunks_send::<ThreadSpawnRuntime, _>(
            transport,
            URL.to_owned(),
            config,
        ))
        .unwrap();
        assert_eq!(res.total_size, 8);
        assert_eq!(res.chunks.len(), 2);
        assert_eq!(res.chunks[0].data.as_ref(), b"0123");
        assert_eq!(res.chunks[1].data.as_ref(), b"4567");
    }

    #[test]
    fn probe_get_empty_416_single_part_206_and_max_bytes_before_sink_prepare() {
        const URL: &str = "http://example.com/probe";

        // 1. 416 bytes */0 -> Empty (chunks = [], sink.prepare(Some(0))).
        let empty_transport = MockTransport::new(|_req| {
            mock_resp(
                URL,
                StatusCode::RANGE_NOT_SATISFIABLE,
                &[(CONTENT_RANGE.as_str(), "bytes */0")],
                b"",
            )
        });
        let cfg = DownloadConfig {
            probe: Probe::Get,
            ..DownloadConfig::default()
        };
        let empty_chunks =
            block_on_std(run_download_chunks_local(&empty_transport, URL, &cfg)).unwrap();
        assert_eq!(empty_chunks.total_size, 0);
        assert!(empty_chunks.chunks.is_empty());

        let prepared = Rc::new(RefCell::new(Vec::new()));
        struct LocalSink {
            prepared: Rc<RefCell<Vec<Option<u64>>>>,
            buf: Rc<RefCell<Vec<u8>>>,
        }
        impl ChunkSink for LocalSink {
            fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
                self.prepared.borrow_mut().push(total_size);
                self.buf.borrow_mut().clear();
                Ok(())
            }

            fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
                let mut buf = self.buf.borrow_mut();
                let end = offset as usize + data.len();
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[offset as usize..end].copy_from_slice(&data);
                Ok(())
            }
        }
        let sink_buf = Rc::new(RefCell::new(Vec::new()));
        let empty_written = block_on_std(run_download_to_sink_local(
            &empty_transport,
            URL,
            &cfg,
            LocalSink {
                prepared: Rc::clone(&prepared),
                buf: Rc::clone(&sink_buf),
            },
        ))
        .unwrap();
        assert_eq!(empty_written, 0);
        assert_eq!(*prepared.borrow(), vec![Some(0)]);
        assert!(sink_buf.borrow().is_empty());

        // 2. SinglePart206 without validator -> streams directly into chunks & sink.
        let single_transport = MockTransport::new(|_req| {
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), "bytes 0-4/5"),
                    (CONTENT_LENGTH.as_str(), "5"),
                ],
                b"hello",
            )
        });
        let single_cfg = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(16),
            ..DownloadConfig::default()
        };
        let single_chunks = block_on_std(run_download_chunks_local(
            &single_transport,
            URL,
            &single_cfg,
        ))
        .unwrap();
        assert_eq!(single_chunks.total_size, 5);
        assert_eq!(single_chunks.chunks.len(), 1);
        assert_eq!(single_chunks.chunks[0].data.as_ref(), b"hello");

        prepared.borrow_mut().clear();
        let single_written = block_on_std(run_download_to_sink_local(
            &single_transport,
            URL,
            &single_cfg,
            LocalSink {
                prepared: Rc::clone(&prepared),
                buf: Rc::clone(&sink_buf),
            },
        ))
        .unwrap();
        assert_eq!(single_written, 5);
        assert_eq!(*prepared.borrow(), vec![Some(5)]);
        assert_eq!(*sink_buf.borrow(), b"hello");

        // SendMode parity for Empty, SinglePart206, and FallbackGet across chunks & sink.
        struct SendVecSink {
            prepared: Mutex<Vec<Option<u64>>>,
            buf: Mutex<Vec<u8>>,
        }
        impl ChunkSink for SendVecSink {
            fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
                self.prepared.lock().unwrap().push(total_size);
                self.buf.lock().unwrap().clear();
                Ok(())
            }

            fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
                let mut buf = self.buf.lock().unwrap();
                let end = offset as usize + data.len();
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[offset as usize..end].copy_from_slice(&data);
                Ok(())
            }
        }

        let empty_transport = Arc::new(empty_transport);
        let send_empty_chunks = block_on_std(run_download_chunks_send::<ThreadSpawnRuntime, _>(
            Arc::clone(&empty_transport),
            URL.to_owned(),
            cfg.clone(),
        ))
        .unwrap();
        assert_eq!(send_empty_chunks.total_size, 0);
        assert!(send_empty_chunks.chunks.is_empty());

        let send_sink = Arc::new(SendVecSink {
            prepared: Mutex::new(Vec::new()),
            buf: Mutex::new(Vec::new()),
        });
        let send_empty_written =
            block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
                empty_transport,
                URL.to_owned(),
                cfg,
                Arc::clone(&send_sink),
            ))
            .unwrap();
        assert_eq!(send_empty_written, 0);
        assert_eq!(*send_sink.prepared.lock().unwrap(), vec![Some(0)]);
        assert!(send_sink.buf.lock().unwrap().is_empty());

        let single_transport = Arc::new(single_transport);
        let send_single_chunks = block_on_std(run_download_chunks_send::<ThreadSpawnRuntime, _>(
            Arc::clone(&single_transport),
            URL.to_owned(),
            single_cfg.clone(),
        ))
        .unwrap();
        assert_eq!(send_single_chunks.total_size, 5);
        assert_eq!(send_single_chunks.chunks[0].data.as_ref(), b"hello");

        send_sink.prepared.lock().unwrap().clear();
        let send_single_written =
            block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
                single_transport,
                URL.to_owned(),
                single_cfg,
                Arc::clone(&send_sink),
            ))
            .unwrap();
        assert_eq!(send_single_written, 5);
        assert_eq!(*send_sink.prepared.lock().unwrap(), vec![Some(5)]);
        assert_eq!(*send_sink.buf.lock().unwrap(), b"hello");

        // FallbackGet (HEAD reports Accept-Ranges: none) parity across both modes & targets.
        let fallback_transport = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "none"),
                        (CONTENT_LENGTH.as_str(), "8"),
                    ],
                    b"",
                )
            } else {
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[(CONTENT_LENGTH.as_str(), "8")],
                    b"fallback",
                )
            }
        }));
        let fb_cfg = DownloadConfig {
            probe: Probe::Head,
            ..DownloadConfig::default()
        };
        let fb_local_chunks = block_on_std(run_download_chunks_local(
            &*fallback_transport,
            URL,
            &fb_cfg,
        ))
        .unwrap();
        assert_eq!(fb_local_chunks.total_size, 8);
        assert_eq!(fb_local_chunks.chunks[0].data.as_ref(), b"fallback");
        prepared.borrow_mut().clear();
        let fb_local_written = block_on_std(run_download_to_sink_local(
            &*fallback_transport,
            URL,
            &fb_cfg,
            LocalSink {
                prepared: Rc::clone(&prepared),
                buf: Rc::clone(&sink_buf),
            },
        ))
        .unwrap();
        assert_eq!(fb_local_written, 8);
        assert_eq!(*sink_buf.borrow(), b"fallback");

        let fb_send_chunks = block_on_std(run_download_chunks_send::<ThreadSpawnRuntime, _>(
            Arc::clone(&fallback_transport),
            URL.to_owned(),
            fb_cfg.clone(),
        ))
        .unwrap();
        assert_eq!(fb_send_chunks.total_size, 8);
        assert_eq!(fb_send_chunks.chunks[0].data.as_ref(), b"fallback");
        send_sink.prepared.lock().unwrap().clear();
        let fb_send_written = block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
            fallback_transport,
            URL.to_owned(),
            fb_cfg,
            Arc::clone(&send_sink),
        ))
        .unwrap();
        assert_eq!(fb_send_written, 8);
        assert_eq!(*send_sink.buf.lock().unwrap(), b"fallback");

        // 3. max_bytes exceeded must fail BEFORE calling sink.prepare.
        let too_large_transport = MockTransport::new(|_req| {
            mock_resp(
                URL,
                StatusCode::OK,
                &[
                    (ACCEPT_RANGES.as_str(), "bytes"),
                    (CONTENT_LENGTH.as_str(), "1024"),
                    (ETAG.as_str(), "\"big\""),
                ],
                b"",
            )
        });
        let prepare_called = Arc::new(AtomicBool::new(false));
        struct RecordPrepareSink(Arc<AtomicBool>);
        impl ChunkSink for RecordPrepareSink {
            fn prepare(&self, _total_size: Option<u64>) -> Result<(), AioductError> {
                self.0.store(true, Ordering::Release);
                Ok(())
            }

            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                Ok(())
            }
        }
        let max_cfg = DownloadConfig {
            probe: Probe::Head,
            max_bytes: Some(100),
            ..DownloadConfig::default()
        };
        let err = block_on_std(run_download_to_sink_local(
            &too_large_transport,
            URL,
            &max_cfg,
            RecordPrepareSink(Arc::clone(&prepare_called)),
        ))
        .unwrap_err();
        assert!(err.is_download_too_large(), "got: {err:?}");
        assert!(
            !prepare_called.load(Ordering::Acquire),
            "sink.prepare must not be invoked when max_bytes rejects the download"
        );
    }

    #[test]
    fn head_omits_encoding_and_206_has_unknown_or_disabled_encoding_writes_raw_to_sink() {
        const URL: &str = "http://example.com/raw-enc";
        const RAW: &[u8] = b"0123456789abcdef";

        // Unknown encoding ("custom") or AcceptEncoding::none() must NOT trigger fallback GET;
        // parallel 206 parts stream straight into sink while reconciling encoding consistency.
        let fallback_get_seen = Arc::new(AtomicBool::new(false));
        let fb_srv = Arc::clone(&fallback_get_seen);
        let transport = MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"e1\""),
                    ],
                    b"",
                );
            }
            let Some(range) = req.range.as_deref() else {
                fb_srv.store(true, Ordering::Release);
                return mock_resp(URL, StatusCode::OK, &[], RAW);
            };
            let (start, end) = parse_range(range);
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (CONTENT_ENCODING.as_str(), "gzip"),
                    (ETAG.as_str(), "\"e1\""),
                ],
                &RAW[start..=end],
            )
        })
        .with_accept_encoding(AcceptEncoding::none());

        let buf = Rc::new(RefCell::new(Vec::new()));
        struct BufSink(Rc<RefCell<Vec<u8>>>);
        impl ChunkSink for BufSink {
            fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
                let mut b = self.0.borrow_mut();
                let end = offset as usize + data.len();
                if end > b.len() {
                    b.resize(end, 0);
                }
                b[offset as usize..end].copy_from_slice(&data);
                Ok(())
            }
        }
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            ..DownloadConfig::default()
        };
        let written = block_on_std(run_download_to_sink_local(
            &transport,
            URL,
            &cfg,
            BufSink(Rc::clone(&buf)),
        ))
        .unwrap();
        assert_eq!(written, 16);
        assert_eq!(*buf.borrow(), RAW);
        assert!(
            !fallback_get_seen.load(Ordering::Acquire),
            "client-level AcceptEncoding::none() must keep parallel ranged sink download"
        );

        // With default AcceptEncoding, unknown outermost encodings (`custom` or stacked
        // `gzip, custom`) are not decodable and also remain on parallel ranged delivery.
        for header_val in ["custom", "gzip, custom"] {
            let fb_seen = Arc::new(AtomicBool::new(false));
            let fb_srv = Arc::clone(&fb_seen);
            let unknown_transport = MockTransport::new(move |req| {
                if req.method == "HEAD" {
                    return mock_resp(
                        URL,
                        StatusCode::OK,
                        &[
                            (ACCEPT_RANGES.as_str(), "bytes"),
                            (CONTENT_LENGTH.as_str(), "16"),
                            (ETAG.as_str(), "\"u1\""),
                        ],
                        b"",
                    );
                }
                let Some(range) = req.range.as_deref() else {
                    fb_srv.store(true, Ordering::Release);
                    return mock_resp(URL, StatusCode::OK, &[], RAW);
                };
                let (start, end) = parse_range(range);
                mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (CONTENT_ENCODING.as_str(), header_val),
                        (ETAG.as_str(), "\"u1\""),
                    ],
                    &RAW[start..=end],
                )
            });
            buf.borrow_mut().clear();
            let written = block_on_std(run_download_to_sink_local(
                &unknown_transport,
                URL,
                &cfg,
                BufSink(Rc::clone(&buf)),
            ))
            .unwrap();
            assert_eq!(written, 16);
            assert_eq!(*buf.borrow(), RAW);
            assert!(
                !fb_seen.load(Ordering::Acquire),
                "undecodable Content-Encoding `{header_val}` must stay on parallel ranged sink"
            );
        }
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn sink_rejects_inconsistent_cross_part_content_encoding_instead_of_falling_back() {
        const URL: &str = "http://example.com/mismatch";
        const RAW: &[u8] = b"0123456789abcdef";

        struct NoopSink;
        impl ChunkSink for NoopSink {
            fn write_at(&self, _offset: u64, _data: Bytes) -> Result<(), AioductError> {
                Ok(())
            }
        }

        // 1. HEAD establishes `custom`, then 206 returns `gzip` -> mismatch error.
        let head_custom_part_gzip = MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (CONTENT_ENCODING.as_str(), "custom"),
                        (ETAG.as_str(), "\"m1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &[
                    (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                    (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                    (CONTENT_ENCODING.as_str(), "gzip"),
                    (ETAG.as_str(), "\"m1\""),
                ],
                &RAW[start..=end],
            )
        });
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let err = block_on_std(run_download_to_sink_local(
            &head_custom_part_gzip,
            URL,
            &cfg,
            NoopSink,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("content-encoding mismatch"),
            "expected mismatch error, got: {err:?}"
        );

        // 2. Probe::Get 206 establishes identity (`[]`), then Part 1 returns `gzip` -> mismatch error.
        let probe_get_mismatch = MockTransport::new(|req| {
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            let mut headers = vec![
                (CONTENT_RANGE.as_str(), format!("bytes {start}-{end}/16")),
                (CONTENT_LENGTH.as_str(), (end - start + 1).to_string()),
                (ETAG.as_str(), "\"m2\"".to_owned()),
            ];
            if start > 0 {
                headers.push((CONTENT_ENCODING.as_str(), "gzip".to_owned()));
            }
            let hdr_refs: Vec<(&str, &str)> =
                headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &hdr_refs,
                &RAW[start..=end],
            )
        });
        let probe_cfg = DownloadConfig {
            probe: Probe::Get,
            sizing: PartSizing::ChunkBytes(8),
            concurrency: Some(1),
            ..DownloadConfig::default()
        };
        let err = block_on_std(run_download_to_sink_local(
            &probe_get_mismatch,
            URL,
            &probe_cfg,
            NoopSink,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("content-encoding mismatch"),
            "expected Probe::Get mismatch error, got: {err:?}"
        );

        // 3. HEAD omits encoding, Part 0 completes with identity (`[]`), Part 1 returns `gzip` -> mismatch error.
        let late_mismatch = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"m3\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            let mut headers = vec![
                (CONTENT_RANGE.as_str(), format!("bytes {start}-{end}/16")),
                (CONTENT_LENGTH.as_str(), (end - start + 1).to_string()),
                (ETAG.as_str(), "\"m3\"".to_owned()),
            ];
            if start > 0 {
                headers.push((CONTENT_ENCODING.as_str(), "gzip".to_owned()));
            }
            let hdr_refs: Vec<(&str, &str)> =
                headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            mock_resp(
                URL,
                StatusCode::PARTIAL_CONTENT,
                &hdr_refs,
                &RAW[start..=end],
            )
        }));
        let err_local = block_on_std(run_download_to_sink_local(
            &*late_mismatch,
            URL,
            &cfg,
            NoopSink,
        ))
        .unwrap_err();
        assert!(
            err_local.to_string().contains("content-encoding mismatch"),
            "expected local late mismatch error, got: {err_local:?}"
        );
        let err_send = block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
            late_mismatch,
            URL.to_owned(),
            cfg,
            NoopSink,
        ))
        .unwrap_err();
        assert!(
            err_send.to_string().contains("content-encoding mismatch"),
            "expected send late mismatch error, got: {err_send:?}"
        );
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn head_omits_encoding_and_206_returns_gzip_falls_back_before_writing_raw_bytes() {
        const URL: &str = "http://example.com/late-gzip";
        const PLAIN: &[u8] = b"DECODED-FALLBACK-PAYLOAD";
        let encoded_written = Arc::new(AtomicBool::new(false));
        let raw_writes_during_ranged = Arc::clone(&encoded_written);

        let transport = Arc::new(MockTransport::new(|req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"late-gz\""),
                    ],
                    b"",
                );
            }
            if let Some(range) = req.range.as_deref() {
                let (start, end) = parse_range(range);
                return mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (CONTENT_ENCODING.as_str(), "gzip"),
                        (ETAG.as_str(), "\"late-gz\""),
                    ],
                    &vec![0x1f; end - start + 1],
                );
            }
            // Full GET fallback: client transport handles streaming decompression so body is PLAIN.
            assert!(!req.no_decompression);
            mock_resp(
                URL,
                StatusCode::OK,
                &[(CONTENT_LENGTH.as_str(), &PLAIN.len().to_string())],
                PLAIN,
            )
        }));

        struct StrictSink {
            prepares: Mutex<Vec<Option<u64>>>,
            buf: Mutex<Vec<u8>>,
            raw_seen: Arc<AtomicBool>,
        }
        impl ChunkSink for StrictSink {
            fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
                self.prepares.lock().unwrap().push(total_size);
                self.buf.lock().unwrap().clear();
                Ok(())
            }

            fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
                if data.contains(&0x1f) {
                    self.raw_seen.store(true, Ordering::Release);
                }
                let mut b = self.buf.lock().unwrap();
                let end = offset as usize + data.len();
                if end > b.len() {
                    b.resize(end, 0);
                }
                b[offset as usize..end].copy_from_slice(&data);
                Ok(())
            }
        }

        let sink = Arc::new(StrictSink {
            prepares: Mutex::new(Vec::new()),
            buf: Mutex::new(Vec::new()),
            raw_seen: raw_writes_during_ranged,
        });
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let written = block_on_std(run_download_to_sink_send::<ThreadSpawnRuntime, _, _>(
            transport,
            URL.to_owned(),
            cfg,
            Arc::clone(&sink),
        ))
        .unwrap();
        assert_eq!(written, PLAIN.len() as u64);
        assert!(
            !encoded_written.load(Ordering::Acquire),
            "sink must never receive raw compressed 206 bytes before falling back"
        );
        assert_eq!(
            *sink.prepares.lock().unwrap(),
            vec![Some(16), Some(PLAIN.len() as u64)]
        );
        assert_eq!(*sink.buf.lock().unwrap(), PLAIN);
    }

    struct LocalDrainCheckSink {
        leases: Arc<AtomicUsize>,
        sibling_starts: Arc<AtomicUsize>,
        prepares: Rc<RefCell<Vec<Option<u64>>>>,
        buf: Rc<RefCell<Vec<u8>>>,
    }

    impl ChunkSink for LocalDrainCheckSink {
        fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
            let mut prepares = self.prepares.borrow_mut();
            if !prepares.is_empty() {
                // On replacement/fallback prepare, the pending sibling must have started
                // and then been dropped synchronously with `in_flight`.
                assert!(
                    self.sibling_starts.load(Ordering::Acquire) >= 1,
                    "pending sibling must have acquired a lease before drain verification"
                );
                assert_eq!(self.leases.load(Ordering::Acquire), 0);
            }
            prepares.push(total_size);
            self.buf.borrow_mut().clear();
            Ok(())
        }

        fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
            let mut buf = self.buf.borrow_mut();
            let end = offset as usize + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[offset as usize..end].copy_from_slice(&data);
            Ok(())
        }
    }

    #[test]
    fn local_mode_drains_sibling_leases_on_full_replacement_and_part_error() {
        const URL: &str = "http://example.com/local-replace";
        const REPLACEMENT: &[u8] = b"LOCAL-REPLACEMENT-OK";
        let active_leases = Arc::new(AtomicUsize::new(0));
        let sibling_starts = Arc::new(AtomicUsize::new(0));
        let leases_srv = Arc::clone(&active_leases);
        let starts_srv = Arc::clone(&sibling_starts);
        let transport = MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            if start == 0 {
                starts_srv.fetch_add(1, Ordering::AcqRel);
                // Pending sibling holds a lease that must be dropped when `in_flight` drops on break.
                mock_pending_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"v1\""),
                    ],
                    Arc::clone(&leases_srv),
                )
            } else {
                mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (CONTENT_LENGTH.as_str(), &REPLACEMENT.len().to_string()),
                        (ETAG.as_str(), "\"v2\""),
                    ],
                    REPLACEMENT,
                )
            }
        });

        let config = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };

        let chunked = block_on_std(run_download_chunks_local(&transport, URL, &config)).unwrap();
        assert_eq!(chunked.total_size, REPLACEMENT.len() as u64);
        assert_eq!(chunked.chunks.len(), 1);
        assert_eq!(chunked.chunks[0].data.as_ref(), REPLACEMENT);
        assert_eq!(sibling_starts.load(Ordering::Acquire), 1);
        assert_eq!(active_leases.load(Ordering::Acquire), 0);

        sibling_starts.store(0, Ordering::Release);
        let prepares = Rc::new(RefCell::new(Vec::new()));
        let buf = Rc::new(RefCell::new(Vec::new()));
        let written = block_on_std(run_download_to_sink_local(
            &transport,
            URL,
            &config,
            LocalDrainCheckSink {
                leases: Arc::clone(&active_leases),
                sibling_starts: Arc::clone(&sibling_starts),
                prepares: Rc::clone(&prepares),
                buf: Rc::clone(&buf),
            },
        ))
        .unwrap();
        assert_eq!(written, REPLACEMENT.len() as u64);
        assert_eq!(sibling_starts.load(Ordering::Acquire), 1);
        assert_eq!(
            *prepares.borrow(),
            vec![Some(16), Some(REPLACEMENT.len() as u64)]
        );
        assert_eq!(*buf.borrow(), REPLACEMENT);
        assert_eq!(active_leases.load(Ordering::Acquire), 0);

        // Also verify `Err` early exit (`res?`) in `run_local_ranged_workers` drains pending sibling leases.
        let err_leases = Arc::new(AtomicUsize::new(0));
        let err_starts = Arc::new(AtomicUsize::new(0));
        let err_leases_srv = Arc::clone(&err_leases);
        let err_starts_srv = Arc::clone(&err_starts);
        let err_transport = MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"e1\""),
                    ],
                    b"",
                );
            }
            let (start, end) = parse_range(req.range.as_deref().unwrap());
            if start == 0 {
                err_starts_srv.fetch_add(1, Ordering::AcqRel);
                mock_pending_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (ETAG.as_str(), "\"e1\""),
                    ],
                    Arc::clone(&err_leases_srv),
                )
            } else {
                mock_resp(URL, StatusCode::INTERNAL_SERVER_ERROR, &[], b"")
            }
        });
        let err =
            block_on_std(run_download_chunks_local(&err_transport, URL, &config)).unwrap_err();
        assert_eq!(err.status(), Some(StatusCode::INTERNAL_SERVER_ERROR));
        assert_eq!(err_starts.load(Ordering::Acquire), 1);
        assert_eq!(err_leases.load(Ordering::Acquire), 0);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn local_mode_drains_sibling_leases_on_compressed_fallback() {
        const URL: &str = "http://example.com/local-late-gzip";
        const PLAIN: &[u8] = b"LOCAL-DECODED-FALLBACK";
        let active_leases = Arc::new(AtomicUsize::new(0));
        let sibling_starts = Arc::new(AtomicUsize::new(0));
        let leases_srv = Arc::clone(&active_leases);
        let starts_srv = Arc::clone(&sibling_starts);

        let transport = MockTransport::new(move |req| {
            if req.method == "HEAD" {
                return mock_resp(
                    URL,
                    StatusCode::OK,
                    &[
                        (ACCEPT_RANGES.as_str(), "bytes"),
                        (CONTENT_LENGTH.as_str(), "16"),
                        (ETAG.as_str(), "\"lgz\""),
                    ],
                    b"",
                );
            }
            if let Some(range) = req.range.as_deref() {
                let (start, end) = parse_range(range);
                if start == 0 {
                    starts_srv.fetch_add(1, Ordering::AcqRel);
                    return mock_pending_resp(
                        URL,
                        StatusCode::PARTIAL_CONTENT,
                        &[
                            (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                            (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                            (ETAG.as_str(), "\"lgz\""),
                        ],
                        Arc::clone(&leases_srv),
                    );
                }
                return mock_resp(
                    URL,
                    StatusCode::PARTIAL_CONTENT,
                    &[
                        (CONTENT_RANGE.as_str(), &format!("bytes {start}-{end}/16")),
                        (CONTENT_LENGTH.as_str(), &(end - start + 1).to_string()),
                        (CONTENT_ENCODING.as_str(), "gzip"),
                        (ETAG.as_str(), "\"lgz\""),
                    ],
                    &vec![0x1f; end - start + 1],
                );
            }
            assert!(!req.no_decompression);
            mock_resp(
                URL,
                StatusCode::OK,
                &[(CONTENT_LENGTH.as_str(), &PLAIN.len().to_string())],
                PLAIN,
            )
        });

        let prepares = Rc::new(RefCell::new(Vec::new()));
        let buf = Rc::new(RefCell::new(Vec::new()));
        let cfg = DownloadConfig {
            probe: Probe::Head,
            sizing: PartSizing::Chunks(2),
            concurrency: Some(2),
            ..DownloadConfig::default()
        };
        let written = block_on_std(run_download_to_sink_local(
            &transport,
            URL,
            &cfg,
            LocalDrainCheckSink {
                leases: Arc::clone(&active_leases),
                sibling_starts: Arc::clone(&sibling_starts),
                prepares: Rc::clone(&prepares),
                buf: Rc::clone(&buf),
            },
        ))
        .unwrap();
        assert_eq!(written, PLAIN.len() as u64);
        assert_eq!(sibling_starts.load(Ordering::Acquire), 1);
        assert_eq!(*prepares.borrow(), vec![Some(16), Some(PLAIN.len() as u64)]);
        assert_eq!(*buf.borrow(), PLAIN);
        assert_eq!(active_leases.load(Ordering::Acquire), 0);
    }
}
