#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use std::future::Future;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::thread;

use bytes::Bytes;
use futures_channel::mpsc;
use futures_util::FutureExt;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::Uri;

use crate::decompress::decompress_slice;
use crate::error::{AioductError, ChunkDownloadError, ChunkWorkerFailureKind};
use crate::response::Response;
use crate::runtime::RuntimePoll;
use crate::runtime::task_group::TaskGroup;

use super::engine::{
    CoordinatorDriver, DownloadTransport, PartWriter, WorkerPartOutcome, drain_head_response,
    extend_fallback_vec, policy_snapshot_from_transport, reserve_fallback_vec, run_part_stream,
    stream_body_with_machine,
};
use super::machine::{
    CoordinatorAction, CoordinatorEvent, DeliveryMode, DownloadCompletion, DownloadConfig,
    ExpectedChunkRange, PartId, PartStreamMachine, RangedPartSpec, RequestId,
};
use super::{ChunkSink, ChunkedDownloadResult, DownloadedChunk};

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

/// Immutable per-worker target shared lock-free across `SendMode` or `LocalMode`
/// ranged workers.
trait WorkerPartTarget {
    type PartOutput;
    type PartWriter<'a>: PartWriter
    where
        Self: 'a;

    fn make_writer(
        &self,
        range: ExpectedChunkRange,
        url: &Uri,
    ) -> Result<Self::PartWriter<'_>, AioductError>;

    fn finish_writer(writer: Self::PartWriter<'_>, offset: u64) -> Self::PartOutput;
}

/// Zero-sized target for `download_chunks`: each worker allocates and fills its
/// own `VecChunkWriter` completely lock-free and returns the finished
/// [`DownloadedChunk`] once the part completes.
struct ChunksWorkerTarget;

impl WorkerPartTarget for ChunksWorkerTarget {
    type PartOutput = DownloadedChunk;
    type PartWriter<'a> = VecChunkWriter;

    fn make_writer(
        &self,
        range: ExpectedChunkRange,
        url: &Uri,
    ) -> Result<Self::PartWriter<'_>, AioductError> {
        VecChunkWriter::try_new(range.len(), url)
    }

    fn finish_writer(writer: Self::PartWriter<'_>, offset: u64) -> Self::PartOutput {
        writer.into_chunk(offset)
    }
}

struct SinkWorkerTarget<S>(S);

impl<S: ChunkSink> WorkerPartTarget for SinkWorkerTarget<S> {
    type PartOutput = ();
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

    fn finish_writer(_writer: Self::PartWriter<'_>, _offset: u64) -> Self::PartOutput {}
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

/// Delivery-specific output hooks shared by the unified coordinator driver for
/// both `download_chunks` and `download_to_sink` across `SendMode` and `LocalMode`.
trait ParallelOutput<T: DownloadTransport> {
    const DELIVERY: DeliveryMode;
    type Result;
    type WorkerTarget: WorkerPartTarget;

    fn prepare_empty(&mut self) -> Result<(), AioductError>;
    fn prepare_single_part_206(
        &mut self,
        total_size: u64,
        probe_url: &Uri,
    ) -> Result<(), AioductError>;
    fn reset_full_output(&mut self);
    fn prepare_full_output(
        &mut self,
        content_length: Option<u64>,
        url: &Uri,
    ) -> Result<(), AioductError>;
    fn write_single_part_frame(
        &mut self,
        part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError>;
    fn write_full_frame(&mut self, offset: u64, data: Bytes, url: &Uri)
    -> Result<(), AioductError>;
    fn prepare_ranged(&mut self, total_size: u64, probe_url: &Uri) -> Result<(), AioductError>;
    fn take_worker_target(&mut self) -> Result<Self::WorkerTarget, AioductError>;
    fn restore_worker_target(&mut self, target: Self::WorkerTarget);
    fn worker_target_ref(&self) -> Result<&Self::WorkerTarget, AioductError>;
    fn on_part_output(
        &mut self,
        part_id: PartId,
        output: <Self::WorkerTarget as WorkerPartTarget>::PartOutput,
    );
    fn decompress(
        &mut self,
        transport: &T,
        encodings: &[String],
        max_bytes: Option<u64>,
        probe_url: &Uri,
    ) -> Result<u64, AioductError>;
    fn into_result(self, completion: DownloadCompletion) -> Self::Result;
}

struct ChunksOutput {
    worker_target: ChunksWorkerTarget,
    full_buf: Vec<u8>,
    single_part_writer: Option<VecChunkWriter>,
    ranged_parts: Vec<(u64, DownloadedChunk)>,
    decoded_result: Option<ChunkedDownloadResult>,
}

impl ChunksOutput {
    fn new() -> Self {
        Self {
            worker_target: ChunksWorkerTarget,
            full_buf: Vec::new(),
            single_part_writer: None,
            ranged_parts: Vec::new(),
            decoded_result: None,
        }
    }

    fn take_ordered_chunks(&mut self) -> Vec<DownloadedChunk> {
        if let Some(writer) = self.single_part_writer.take() {
            let chunk = writer.into_chunk(0);
            return if chunk.data.is_empty() {
                Vec::new()
            } else {
                vec![chunk]
            };
        }
        let mut parts = std::mem::take(&mut self.ranged_parts);
        parts.sort_unstable_by_key(|(idx, _)| *idx);
        parts.into_iter().map(|(_, chunk)| chunk).collect()
    }
}

impl<T: DownloadTransport> ParallelOutput<T> for ChunksOutput {
    const DELIVERY: DeliveryMode = DeliveryMode::Chunks;
    type Result = ChunkedDownloadResult;
    type WorkerTarget = ChunksWorkerTarget;

    fn prepare_empty(&mut self) -> Result<(), AioductError> {
        Ok(())
    }

    fn prepare_single_part_206(
        &mut self,
        total_size: u64,
        probe_url: &Uri,
    ) -> Result<(), AioductError> {
        self.single_part_writer = Some(VecChunkWriter::try_new(total_size, probe_url)?);
        Ok(())
    }

    fn reset_full_output(&mut self) {
        self.full_buf.clear();
        self.single_part_writer = None;
        self.ranged_parts.clear();
        self.decoded_result = None;
    }

    fn prepare_full_output(
        &mut self,
        content_length: Option<u64>,
        url: &Uri,
    ) -> Result<(), AioductError> {
        reserve_fallback_vec(&mut self.full_buf, content_length, url)
    }

    fn write_single_part_frame(
        &mut self,
        part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        let Some(writer) = self.single_part_writer.as_mut() else {
            return Err(AioductError::Internal {
                message: "missing SinglePart206 chunk writer",
            });
        };
        writer.write_frame(part_offset, object_offset, data)
    }

    fn write_full_frame(
        &mut self,
        _offset: u64,
        data: Bytes,
        url: &Uri,
    ) -> Result<(), AioductError> {
        extend_fallback_vec(&mut self.full_buf, &data, url)
    }

    fn prepare_ranged(&mut self, _total_size: u64, _probe_url: &Uri) -> Result<(), AioductError> {
        Ok(())
    }

    fn take_worker_target(&mut self) -> Result<Self::WorkerTarget, AioductError> {
        Ok(ChunksWorkerTarget)
    }

    fn restore_worker_target(&mut self, _target: Self::WorkerTarget) {}

    fn worker_target_ref(&self) -> Result<&Self::WorkerTarget, AioductError> {
        Ok(&self.worker_target)
    }

    fn on_part_output(&mut self, part_id: PartId, output: DownloadedChunk) {
        self.ranged_parts.push((part_id.index(), output));
    }

    fn decompress(
        &mut self,
        transport: &T,
        encodings: &[String],
        max_bytes: Option<u64>,
        probe_url: &Uri,
    ) -> Result<u64, AioductError> {
        let chunks = self.take_ordered_chunks();
        let total_size: u64 = chunks.iter().map(|c| c.data.len() as u64).sum();
        if total_size == 0 {
            self.decoded_result = Some(ChunkedDownloadResult { total_size, chunks });
            return Ok(0);
        }
        let effective_accept = transport.accept_encoding().with_max_decoded_size(max_bytes);
        if chunks.len() == 1 {
            let Some(decoded) = decompress_slice(&chunks[0].data, encodings, &effective_accept)?
            else {
                self.decoded_result = Some(ChunkedDownloadResult { total_size, chunks });
                return Ok(total_size);
            };
            let res = finish_chunks_from_single_buf(decoded);
            let len = res.total_size;
            self.decoded_result = Some(res);
            return Ok(len);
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
        let decoded = decompress_slice(&joined, encodings, &effective_accept)?.unwrap_or(joined);
        let res = finish_chunks_from_single_buf(decoded);
        let len = res.total_size;
        self.decoded_result = Some(res);
        Ok(len)
    }

    fn into_result(mut self, completion: DownloadCompletion) -> Self::Result {
        if let Some(decoded) = self.decoded_result.take() {
            return decoded;
        }
        match completion {
            DownloadCompletion::Empty => ChunkedDownloadResult {
                total_size: 0,
                chunks: Vec::new(),
            },
            DownloadCompletion::Full { .. } => finish_chunks_from_single_buf(self.full_buf),
            DownloadCompletion::Assembled { total_size } => {
                let chunks = self.take_ordered_chunks();
                ChunkedDownloadResult { total_size, chunks }
            }
        }
    }
}

struct SinkOutput<S> {
    target: Option<SinkWorkerTarget<S>>,
}

impl<S: ChunkSink> SinkOutput<S> {
    fn new(sink: S) -> Self {
        Self {
            target: Some(SinkWorkerTarget(sink)),
        }
    }

    fn sink_ref(&self) -> Result<&S, AioductError> {
        self.target
            .as_ref()
            .map(|t| &t.0)
            .ok_or(AioductError::Internal {
                message: "sink unavailable while ranged workers are active",
            })
    }
}

impl<T: DownloadTransport, S: ChunkSink> ParallelOutput<T> for SinkOutput<S> {
    const DELIVERY: DeliveryMode = DeliveryMode::Sink;
    type Result = u64;
    type WorkerTarget = SinkWorkerTarget<S>;

    fn prepare_empty(&mut self) -> Result<(), AioductError> {
        self.sink_ref()?.prepare(Some(0))
    }

    fn prepare_single_part_206(
        &mut self,
        total_size: u64,
        _probe_url: &Uri,
    ) -> Result<(), AioductError> {
        self.sink_ref()?.prepare(Some(total_size))
    }

    fn reset_full_output(&mut self) {}

    fn prepare_full_output(
        &mut self,
        content_length: Option<u64>,
        _url: &Uri,
    ) -> Result<(), AioductError> {
        self.sink_ref()?.prepare(content_length)
    }

    fn write_single_part_frame(
        &mut self,
        _part_offset: u64,
        object_offset: u64,
        data: Bytes,
    ) -> Result<(), AioductError> {
        self.sink_ref()?.write_at(object_offset, data)
    }

    fn write_full_frame(
        &mut self,
        offset: u64,
        data: Bytes,
        _url: &Uri,
    ) -> Result<(), AioductError> {
        self.sink_ref()?.write_at(offset, data)
    }

    fn prepare_ranged(&mut self, total_size: u64, _probe_url: &Uri) -> Result<(), AioductError> {
        self.sink_ref()?.prepare(Some(total_size))
    }

    fn take_worker_target(&mut self) -> Result<Self::WorkerTarget, AioductError> {
        self.target.take().ok_or(AioductError::Internal {
            message: "sink target already checked out by ranged workers",
        })
    }

    fn restore_worker_target(&mut self, target: Self::WorkerTarget) {
        self.target = Some(target);
    }

    fn worker_target_ref(&self) -> Result<&Self::WorkerTarget, AioductError> {
        self.target.as_ref().ok_or(AioductError::Internal {
            message: "sink target missing",
        })
    }

    fn on_part_output(&mut self, _part_id: PartId, _output: ()) {}

    fn decompress(
        &mut self,
        _transport: &T,
        _encodings: &[String],
        _max_bytes: Option<u64>,
        _probe_url: &Uri,
    ) -> Result<u64, AioductError> {
        Err(AioductError::Internal {
            message: "unexpected post-assembly Decompress action in Sink mode",
        })
    }

    fn into_result(self, completion: DownloadCompletion) -> Self::Result {
        match completion {
            DownloadCompletion::Empty => 0,
            DownloadCompletion::Full { total_size }
            | DownloadCompletion::Assembled { total_size } => total_size,
        }
    }
}

// ── SendMode lock-free worker channel & drop guard ───────────────────────────

enum WorkerPartEvent<B, P> {
    Completed {
        part_id: PartId,
        encodings: Vec<String>,
        part_output: P,
    },
    FullReplacement {
        part_id: PartId,
        resp: Box<Response<B>>,
        attempt: u32,
    },
    FallbackCompressed {
        part_id: PartId,
        encodings: Vec<String>,
    },
    Failed {
        part_id: PartId,
        error: AioductError,
    },
}

/// Immutable per-ranged-phase state shared across `SendMode` worker tasks.
///
/// Contains zero mutexes or atomics: each worker owns its local
/// [`PartStreamMachine`] and reports only one completion/early-exit event back
/// to the coordinator task.
struct SendWorkerShared<T, Target> {
    transport: Arc<T>,
    target: Target,
}

struct WorkerDropGuard<B, P> {
    part_id: PartId,
    event_tx: mpsc::UnboundedSender<WorkerPartEvent<B, P>>,
    finished_cleanly: bool,
}

impl<B, P> WorkerDropGuard<B, P> {
    fn finish(mut self) {
        self.finished_cleanly = true;
    }
}

impl<B, P> Drop for WorkerDropGuard<B, P> {
    fn drop(&mut self) {
        if self.finished_cleanly {
            return;
        }
        let kind = if thread::panicking() {
            ChunkWorkerFailureKind::Panicked
        } else {
            ChunkWorkerFailureKind::Cancelled
        };
        let _ = self.event_tx.unbounded_send(WorkerPartEvent::Failed {
            part_id: self.part_id,
            error: AioductError::ChunkDownload(ChunkDownloadError::WorkerFailure { kind }),
        });
    }
}

#[inline(never)]
fn run_one_send_part<T, Target>(
    shared: Arc<SendWorkerShared<T, Target>>,
    part_id: PartId,
    spec: RangedPartSpec,
    initial_resp: Option<Response<T::Body>>,
) -> impl Future<Output = WorkerPartEvent<T::Body, Target::PartOutput>>
where
    T: DownloadTransport,
    Target: WorkerPartTarget,
{
    Box::pin(async move {
        let range = spec.range;
        let mut writer = match shared.target.make_writer(range, &spec.shared.probe_url) {
            Ok(w) => w,
            Err(error) => {
                drop(initial_resp);
                return WorkerPartEvent::Failed { part_id, error };
            }
        };
        match run_part_stream(&*shared.transport, spec, initial_resp, &mut writer).await {
            Ok(WorkerPartOutcome::Completed { encodings }) => WorkerPartEvent::Completed {
                part_id,
                encodings,
                part_output: Target::finish_writer(writer, range.start()),
            },
            Ok(WorkerPartOutcome::FullReplacement { resp, attempt }) => {
                WorkerPartEvent::FullReplacement {
                    part_id,
                    resp,
                    attempt,
                }
            }
            Ok(WorkerPartOutcome::FallbackCompressed { encodings }) => {
                WorkerPartEvent::FallbackCompressed { part_id, encodings }
            }
            Err(error) => WorkerPartEvent::Failed { part_id, error },
        }
    })
}

/// Mode-specific ranged worker runner shared by `download_chunks` and
/// `download_to_sink` across `SendMode` and `LocalMode`.
trait RangedRunner<T: DownloadTransport, Out: ParallelOutput<T>> {
    fn transport(&self) -> &T;
    fn url(&self) -> &str;
    fn config(&self) -> &DownloadConfig;

    fn run_ranged_phase<'a>(
        &'a self,
        driver: &'a mut CoordinatorDriver,
        held_resp: &'a mut Option<(RequestId, Response<T::Body>)>,
        held_replacement: &'a mut Option<Response<T::Body>>,
        output: &'a mut Out,
    ) -> impl Future<Output = Result<Option<CoordinatorAction>, AioductError>> + 'a;
}

struct SendRangedRunner<R, T> {
    transport: Arc<T>,
    url: String,
    config: DownloadConfig,
    _runtime: PhantomData<fn() -> R>,
}

impl<R, T, Out> RangedRunner<T, Out> for SendRangedRunner<R, T>
where
    R: RuntimePoll,
    T: DownloadTransport + Send + Sync + 'static,
    T::Body: Send + 'static,
    T::Sleep: Send,
    for<'a> T::RequestFut<'a>: Send,
    Out: ParallelOutput<T>,
    Out::WorkerTarget: Send + Sync + 'static,
    <Out::WorkerTarget as WorkerPartTarget>::PartOutput: Send + 'static,
    for<'a> <Out::WorkerTarget as WorkerPartTarget>::PartWriter<'a>: Send,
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

    #[inline(never)]
    fn run_ranged_phase<'a>(
        &'a self,
        driver: &'a mut CoordinatorDriver,
        held_resp: &'a mut Option<(RequestId, Response<T::Body>)>,
        held_replacement: &'a mut Option<Response<T::Body>>,
        output: &'a mut Out,
    ) -> impl Future<Output = Result<Option<CoordinatorAction>, AioductError>> + 'a {
        Box::pin(async move {
            let worker_target = output.take_worker_target()?;
            let group = TaskGroup::default();
            let close_guard = group.close_on_drop();
            let (event_tx, mut event_rx) = mpsc::unbounded::<
                WorkerPartEvent<T::Body, <Out::WorkerTarget as WorkerPartTarget>::PartOutput>,
            >();
            let shared = Arc::new(SendWorkerShared {
                transport: Arc::clone(&self.transport),
                target: worker_target,
            });

            let mut channel_closed = false;
            let deferred: Option<CoordinatorAction> = 'ranged: loop {
                while let Some(action) = driver.machine.poll_action() {
                    match action {
                        CoordinatorAction::SpawnPart { part_id, spec } => {
                            let init_resp = if spec.initial_part0.is_some() {
                                held_resp.take().map(|(_, r)| r)
                            } else {
                                None
                            };
                            let worker_shared = Arc::clone(&shared);
                            let tx = event_tx.clone();
                            // Construct `WorkerDropGuard` *before* `group.track` so it
                            // lives in the future's initial captured state and notifies
                            // even if `group.track` rejects it or the runtime drops the
                            // task before its first poll.
                            //
                            // Catch panics inside the worker body before returning to
                            // `GroupTask` or the executor so the panic classification
                            // wins cleanly on executors (`smol` / `async-task`) that
                            // drop futures after unwinding.
                            let guard = WorkerDropGuard {
                                part_id,
                                event_tx: tx.clone(),
                                finished_cleanly: false,
                            };
                            let tracked = group.track(async move {
                                let event = match AssertUnwindSafe(run_one_send_part(
                                    worker_shared,
                                    part_id,
                                    *spec,
                                    init_resp,
                                ))
                                .catch_unwind()
                                .await
                                {
                                    Ok(ev) => ev,
                                    Err(_) => WorkerPartEvent::Failed {
                                        part_id,
                                        error: AioductError::ChunkDownload(
                                            ChunkDownloadError::WorkerFailure {
                                                kind: ChunkWorkerFailureKind::Panicked,
                                            },
                                        ),
                                    },
                                };
                                // Disarm before sending so a cross-core receiver closing
                                // the group immediately cannot race with our drop guard.
                                guard.finish();
                                let _ = tx.unbounded_send(event);
                            });
                            if let Some(task) = tracked {
                                R::spawn_send(task);
                            }
                        }
                        CoordinatorAction::CancelWorkers => {
                            *held_resp = None;
                            break 'ranged Some(CoordinatorAction::CancelWorkers);
                        }
                        other => {
                            break 'ranged Some(other);
                        }
                    }
                }

                match event_rx.next().await {
                    Some(WorkerPartEvent::Completed {
                        part_id,
                        encodings,
                        part_output,
                    }) => {
                        output.on_part_output(part_id, part_output);
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::PartCompleted { part_id, encodings });
                    }
                    Some(WorkerPartEvent::FullReplacement {
                        part_id,
                        resp,
                        attempt,
                    }) => {
                        if held_replacement.is_none() {
                            *held_replacement = Some(*resp);
                        }
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::PartFullReplacement {
                                part_id,
                                attempt,
                            });
                    }
                    Some(WorkerPartEvent::FallbackCompressed { part_id, encodings }) => {
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::PartFallbackCompressed {
                                part_id,
                                encodings,
                            });
                    }
                    Some(WorkerPartEvent::Failed { part_id, error }) => {
                        driver
                            .machine
                            .handle_event(CoordinatorEvent::PartFailed { part_id, error });
                    }
                    None => {
                        *held_resp = None;
                        channel_closed = true;
                        break 'ranged None;
                    }
                }
            };

            // Always close & drain the worker group before leaving the ranged phase
            // so every spawned task, provider lease, and buffered channel response is
            // destroyed before `WorkersDrained` / `ChunkSink::prepare` / `Decompress` / return.
            group.close();
            drop(event_tx);
            group.drained().await;
            close_guard.disarm();
            drop(event_rx);

            if channel_closed {
                return Err(AioductError::ChunkDownload(
                    ChunkDownloadError::WorkerFailure {
                        kind: ChunkWorkerFailureKind::Aborted,
                    },
                ));
            }

            let recovered = Arc::into_inner(shared).ok_or_else(|| {
                AioductError::ChunkDownload(ChunkDownloadError::WorkerFailure {
                    kind: ChunkWorkerFailureKind::StillActive,
                })
            })?;
            output.restore_worker_target(recovered.target);

            match deferred {
                Some(CoordinatorAction::CancelWorkers) => {
                    driver
                        .machine
                        .handle_event(CoordinatorEvent::WorkersDrained);
                    Ok(None)
                }
                other => Ok(other),
            }
        })
    }
}

struct LocalRangedRunner<'a, T> {
    transport: &'a T,
    url: &'a str,
    config: &'a DownloadConfig,
}

#[inline(never)]
fn run_one_local_part<'a, T, Target>(
    transport: &'a T,
    part_id: PartId,
    spec: RangedPartSpec,
    initial_resp: Option<Response<T::Body>>,
    mut writer: Target::PartWriter<'a>,
) -> impl Future<Output = WorkerPartEvent<T::Body, Target::PartOutput>> + 'a
where
    T: DownloadTransport,
    Target: WorkerPartTarget + 'a,
{
    Box::pin(async move {
        let offset = spec.range.start();
        match run_part_stream(transport, spec, initial_resp, &mut writer).await {
            Ok(WorkerPartOutcome::Completed { encodings }) => WorkerPartEvent::Completed {
                part_id,
                encodings,
                part_output: Target::finish_writer(writer, offset),
            },
            Ok(WorkerPartOutcome::FullReplacement { resp, attempt }) => {
                WorkerPartEvent::FullReplacement {
                    part_id,
                    resp,
                    attempt,
                }
            }
            Ok(WorkerPartOutcome::FallbackCompressed { encodings }) => {
                WorkerPartEvent::FallbackCompressed { part_id, encodings }
            }
            Err(error) => WorkerPartEvent::Failed { part_id, error },
        }
    })
}

impl<'r, T, Out> RangedRunner<T, Out> for LocalRangedRunner<'r, T>
where
    T: DownloadTransport,
    Out: ParallelOutput<T>,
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

    #[inline(never)]
    fn run_ranged_phase<'a>(
        &'a self,
        driver: &'a mut CoordinatorDriver,
        held_resp: &'a mut Option<(RequestId, Response<T::Body>)>,
        held_replacement: &'a mut Option<Response<T::Body>>,
        output: &'a mut Out,
    ) -> impl Future<Output = Result<Option<CoordinatorAction>, AioductError>> + 'a {
        Box::pin(async move {
            let mut completed_outputs: Vec<(
                PartId,
                <Out::WorkerTarget as WorkerPartTarget>::PartOutput,
            )> = Vec::new();

            let deferred =
                {
                    let target = output.worker_target_ref()?;
                    let mut in_flight = FuturesUnordered::new();
                    let mut exit: Option<CoordinatorAction> = None;

                    'ranged: loop {
                        while let Some(action) = driver.machine.poll_action() {
                            match action {
                                CoordinatorAction::SpawnPart { part_id, spec } => {
                                    let init_resp = if spec.initial_part0.is_some() {
                                        held_resp.take().map(|(_, r)| r)
                                    } else {
                                        None
                                    };
                                    let writer = match target
                                        .make_writer(spec.range, &spec.shared.probe_url)
                                    {
                                        Ok(w) => w,
                                        Err(error) => {
                                            drop(init_resp);
                                            driver.machine.handle_event(
                                                CoordinatorEvent::PartFailed { part_id, error },
                                            );
                                            continue;
                                        }
                                    };
                                    in_flight.push(run_one_local_part::<T, Out::WorkerTarget>(
                                        self.transport,
                                        part_id,
                                        *spec,
                                        init_resp,
                                        writer,
                                    ));
                                }
                                CoordinatorAction::CancelWorkers => {
                                    *held_resp = None;
                                    exit = Some(CoordinatorAction::CancelWorkers);
                                    break 'ranged;
                                }
                                other => {
                                    exit = Some(other);
                                    break 'ranged;
                                }
                            }
                        }

                        match in_flight.next().await {
                            Some(WorkerPartEvent::Completed {
                                part_id,
                                encodings,
                                part_output,
                            }) => {
                                completed_outputs.push((part_id, part_output));
                                driver
                                    .machine
                                    .handle_event(CoordinatorEvent::PartCompleted {
                                        part_id,
                                        encodings,
                                    });
                            }
                            Some(WorkerPartEvent::FullReplacement {
                                part_id,
                                resp,
                                attempt,
                            }) => {
                                if held_replacement.is_none() {
                                    *held_replacement = Some(*resp);
                                }
                                driver.machine.handle_event(
                                    CoordinatorEvent::PartFullReplacement { part_id, attempt },
                                );
                            }
                            Some(WorkerPartEvent::FallbackCompressed { part_id, encodings }) => {
                                driver.machine.handle_event(
                                    CoordinatorEvent::PartFallbackCompressed { part_id, encodings },
                                );
                            }
                            Some(WorkerPartEvent::Failed { part_id, error }) => {
                                driver
                                    .machine
                                    .handle_event(CoordinatorEvent::PartFailed { part_id, error });
                            }
                            None => break 'ranged,
                        }
                    }

                    // Exiting this lexical block drops `in_flight` synchronously,
                    // cancelling every sibling future and releasing all leases and
                    // the shared borrow on `output`.
                    exit
                };

            if !matches!(deferred, Some(CoordinatorAction::CancelWorkers)) {
                for (part_id, part_output) in completed_outputs {
                    output.on_part_output(part_id, part_output);
                }
            }

            match deferred {
                Some(CoordinatorAction::CancelWorkers) => {
                    driver
                        .machine
                        .handle_event(CoordinatorEvent::WorkersDrained);
                    Ok(None)
                }
                other => Ok(other),
            }
        })
    }
}

/// Unified control-plane driver shared across `download_chunks` and
/// `download_to_sink` in both `SendMode` and `LocalMode`.
async fn run_parallel_download<T, Out, Runner>(
    runner: Runner,
    mut output: Out,
) -> Result<Out::Result, AioductError>
where
    T: DownloadTransport,
    Out: ParallelOutput<T>,
    Runner: RangedRunner<T, Out>,
{
    let transport = runner.transport();
    let url = runner.url();
    let config = runner.config();

    let mut driver = CoordinatorDriver::new(config.clone(), url.to_owned(), Out::DELIVERY);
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
                output.reset_full_output();
            }
            CoordinatorAction::PrepareEmptySink => {
                let result = output.prepare_empty();
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
            }
            CoordinatorAction::PrepareSinglePart206 {
                total_size,
                probe_url,
            } => {
                let result = output.prepare_single_part_206(total_size, &probe_url);
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
            }
            CoordinatorAction::PrepareFullOutput {
                content_length,
                url: resp_url,
            } => {
                let result = output.prepare_full_output(content_length, &resp_url);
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
                let machine = PartStreamMachine::exact_body(total_size, probe_url);
                let outcome = stream_body_with_machine(resp, machine, |p_off, o_off, data| {
                    output.write_single_part_frame(p_off, o_off, data)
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
                let outcome = stream_body_with_machine(resp, machine, |_, o_off, data| {
                    output.write_full_frame(o_off, data, &resp_url)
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
                let result = output.prepare_ranged(total_size, &probe_url);
                let prep_ok = result.is_ok();
                driver
                    .machine
                    .handle_event(CoordinatorEvent::Prepared { result });
                if !prep_ok {
                    continue;
                }
                pending_action = runner
                    .run_ranged_phase(
                        &mut driver,
                        &mut held_resp,
                        &mut held_replacement,
                        &mut output,
                    )
                    .await?;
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
                let result = output.decompress(transport, &encodings, max_bytes, &probe_url);
                driver
                    .machine
                    .handle_event(CoordinatorEvent::DecompressFinished { result });
            }
            CoordinatorAction::Finish(result) => {
                return result.map(|completion| output.into_result(completion));
            }
        }
    }

    Err(AioductError::Internal {
        message: "parallel chunk download coordinator exited without Finish action",
    })
}

pub async fn run_download_chunks_send<R, T>(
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
    run_parallel_download(
        SendRangedRunner::<R, T> {
            transport,
            url,
            config,
            _runtime: PhantomData,
        },
        ChunksOutput::new(),
    )
    .await
}

pub async fn run_download_chunks_local<T>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
) -> Result<ChunkedDownloadResult, AioductError>
where
    T: DownloadTransport,
{
    run_parallel_download(
        LocalRangedRunner {
            transport,
            url,
            config,
        },
        ChunksOutput::new(),
    )
    .await
}

pub async fn run_download_to_sink_send<R, T, S>(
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
    run_parallel_download(
        SendRangedRunner::<R, T> {
            transport,
            url,
            config,
            _runtime: PhantomData,
        },
        SinkOutput::new(sink),
    )
    .await
}

pub async fn run_download_to_sink_local<T, S>(
    transport: &T,
    url: &str,
    config: &DownloadConfig,
    sink: S,
) -> Result<u64, AioductError>
where
    T: DownloadTransport,
    S: ChunkSink,
{
    run_parallel_download(
        LocalRangedRunner {
            transport,
            url,
            config,
        },
        SinkOutput::new(sink),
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
    use std::time::Duration;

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

        fn now() -> crate::core::time::MonoTime {
            crate::clock::MonoClock::system().now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn sleep_until(_deadline: crate::core::time::MonoTime) -> Self::Sleep {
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

        fn now() -> crate::core::time::MonoTime {
            crate::clock::MonoClock::system().now()
        }

        fn system_time() -> std::time::SystemTime {
            std::time::SystemTime::now()
        }

        fn sleep(_duration: Duration) -> Self::Sleep {
            future::ready(())
        }

        fn sleep_until(_deadline: crate::core::time::MonoTime) -> Self::Sleep {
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
