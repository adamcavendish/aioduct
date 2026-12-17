//! Multi-shard dynamic work-stealing execution and zero-copy byte chunking on [`DpdkClient`].
//!
//! Large-object downloads use RFC 9110 byte ranges through [`DpdkClient::chunk_download`],
//! backed directly by `aioduct`'s [`ChunkDownload`](aioduct::ChunkDownload) engine via
//! [`ChunkEngineProvider`](aioduct::ChunkEngineProvider). Large-object parallel uploads and
//! arbitrary multi-part workloads (such as S3 multipart uploads, `Content-Range` `PUT`s, or
//! cross-pod tensor chunk `POST`s) use [`DpdkClient::work_stealing`], optionally paired with
//! [`split_bytes_chunks`].

#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::iter::FusedIterator;
use std::time::Duration;

use aioduct::RuntimeCompletion;
use aioduct::observer::Observer;
use bytes::Bytes;
use futures_util::future::Either;
use futures_util::stream::{FuturesUnordered, StreamExt as _};

use crate::client::{DpdkClient, DpdkShardLease};
use crate::error::AioductDpdkError;

const MAX_INITIAL_RESULT_RESERVE: usize = 65_536;

/// Zero-copy slice of a larger [`Bytes`] payload produced by [`split_bytes_chunks`].
///
/// Cloning a `ByteChunk` is `O(1)` (atomic reference-count increment on the underlying
/// [`Bytes`] buffer), making it cheap to retry failed uploads on a fresh healthy shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteChunk {
    /// Zero-based sequential chunk index.
    pub index: usize,
    /// Byte offset of this chunk within the original payload.
    pub offset: usize,
    /// Total byte length of the original payload before splitting.
    pub total_len: usize,
    /// Zero-copy payload slice for this chunk.
    pub data: Bytes,
}

/// Lazy iterator yielding contiguous zero-copy [`ByteChunk`] slices from a [`Bytes`] buffer.
#[derive(Clone, Debug)]
pub struct ByteChunkIter {
    data: Bytes,
    chunk_size: usize,
    offset: usize,
    next_index: usize,
}

impl Iterator for ByteChunkIter {
    type Item = ByteChunk;

    fn next(&mut self) -> Option<Self::Item> {
        let total_len = self.data.len();
        if self.offset >= total_len {
            return None;
        }
        let end = self.offset.saturating_add(self.chunk_size).min(total_len);
        let chunk = ByteChunk {
            index: self.next_index,
            offset: self.offset,
            total_len,
            data: self.data.slice(self.offset..end),
        };
        self.offset = end;
        self.next_index += 1;
        Some(chunk)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.len();
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for ByteChunkIter {
    fn len(&self) -> usize {
        self.data
            .len()
            .saturating_sub(self.offset)
            .div_ceil(self.chunk_size)
    }
}

impl FusedIterator for ByteChunkIter {}

/// Split `data` into contiguous zero-copy [`ByteChunk`]s of at most `chunk_size` bytes.
///
/// Returns an empty iterator when `data` is empty.
///
/// Returns [`AioductDpdkError::InvalidConfig`] when `chunk_size == 0`.
pub fn split_bytes_chunks(
    data: Bytes,
    chunk_size: usize,
) -> Result<ByteChunkIter, AioductDpdkError> {
    if chunk_size == 0 {
        return Err(AioductDpdkError::InvalidConfig(
            "split_bytes_chunks chunk_size must be >= 1".to_owned(),
        ));
    }
    Ok(ByteChunkIter {
        data,
        chunk_size,
        offset: 0,
        next_index: 0,
    })
}

/// Per-item retry policy for [`DpdkWorkStealing::run_with_retry`].
///
/// When an item fails with a retryable error, the executor releases the failed shard's
/// [`DpdkShardLease`], waits for bounded exponential backoff (without stalling other in-flight
/// items), and checks out a fresh healthy shard preferring a different shard index than the
/// one that just failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WorkStealingRetry {
    /// Maximum retry attempts after the initial attempt (`0` disables retries; default: `2`).
    pub max_retries: usize,
    /// Initial delay before the first retry (`Duration::ZERO` retries immediately; default: `10 ms`).
    pub initial_backoff: Duration,
    /// Upper bound on exponential backoff (default: `500 ms`).
    pub max_backoff: Duration,
}

impl Default for WorkStealingRetry {
    fn default() -> Self {
        Self {
            max_retries: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(500),
        }
    }
}

impl WorkStealingRetry {
    /// Create a policy with retries disabled (`max_retries = 0`).
    #[must_use]
    pub const fn no_retry() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
        }
    }

    /// Set the maximum retry attempts after the initial attempt.
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Set the initial retry delay (`Duration::ZERO` retries immediately).
    #[must_use]
    pub const fn with_initial_backoff(mut self, initial_backoff: Duration) -> Self {
        self.initial_backoff = initial_backoff;
        self
    }

    /// Set the maximum exponential backoff delay.
    #[must_use]
    pub const fn with_max_backoff(mut self, max_backoff: Duration) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    fn backoff_for_retry(&self, retry_index: usize) -> Duration {
        if self.initial_backoff.is_zero() || self.max_backoff.is_zero() {
            return Duration::ZERO;
        }
        let shift = retry_index.min(30) as u32;
        let scaled = self.initial_backoff.saturating_mul(1u32 << shift);
        scaled.min(self.max_backoff)
    }
}

/// Error returned by [`DpdkWorkStealing::run`] or [`DpdkWorkStealing::run_with_retry`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WorkStealingError<E> {
    /// A positive configuration limit was set to zero (such as `concurrency(0)`).
    #[error("work-stealing `{field}` must be greater than zero")]
    ZeroLimit {
        /// Name of the configuration field that was set to zero.
        field: &'static str,
    },
    /// Checking out a healthy DPDK shard failed (for example, all workers stopped).
    #[error("DPDK shard checkout failed: {0}")]
    Checkout(#[from] AioductDpdkError),
    /// An item failed permanently inside the caller-supplied task closure.
    #[error("work-stealing item {index} failed after {attempts} attempt(s): {source}")]
    Item {
        /// Zero-based index of the failing item in the input iterator.
        index: usize,
        /// Total attempts made for this item (`1` when no retry occurred).
        attempts: usize,
        /// Underlying error returned by the task closure.
        #[source]
        source: E,
    },
}

impl<E> WorkStealingError<E> {
    /// Extract the underlying task error when this error came from [`Self::Item`].
    #[must_use]
    pub fn into_item_error(self) -> Option<E> {
        match self {
            Self::Item { source, .. } => Some(source),
            Self::ZeroLimit { .. } | Self::Checkout(_) => None,
        }
    }

    /// Return the failing item's zero-based input index when this error is [`Self::Item`].
    #[must_use]
    pub const fn item_index(&self) -> Option<usize> {
        match self {
            Self::Item { index, .. } => Some(*index),
            Self::ZeroLimit { .. } | Self::Checkout(_) => None,
        }
    }

    /// Return `true` when this error is [`Self::Checkout`].
    #[must_use]
    pub const fn is_checkout_error(&self) -> bool {
        matches!(self, Self::Checkout(_))
    }
}

/// Dynamic multi-shard work-stealing executor backed by [`DpdkClient`].
///
/// Created via [`DpdkClient::work_stealing`]. Maintains up to `concurrency` items in flight;
/// each item holds a [`DpdkShardLease`] for the entire lifetime of its task future. Whenever
/// any fast shard finishes an item, its lease drops immediately and the executor pulls the
/// next item from the shared iterator onto the least-loaded healthy shard.
#[must_use = "a DpdkWorkStealing executor does nothing unless you call `.run(...)` or `.run_with_retry(...)`"]
pub struct DpdkWorkStealing<R, K, O, I>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    client: DpdkClient<R, K, O>,
    items: I,
    concurrency: usize,
}

impl<R, K, O, I> fmt::Debug for DpdkWorkStealing<R, K, O, I>
where
    R: 'static,
    K: 'static,
    O: Observer,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpdkWorkStealing")
            .field("concurrency", &self.concurrency)
            .finish_non_exhaustive()
    }
}

impl<R, K, O, I> DpdkWorkStealing<R, K, O, I>
where
    R: 'static,
    K: Clone + 'static,
    O: Observer + 'static,
    I: Iterator,
{
    pub(crate) fn new(client: DpdkClient<R, K, O>, items: I, concurrency: usize) -> Self {
        Self {
            client,
            items,
            concurrency,
        }
    }

    /// Cap the number of items executed concurrently across shards.
    ///
    /// Defaults to [`DpdkClient::shard_count`]. Zero is rejected with
    /// [`WorkStealingError::ZeroLimit`] when execution starts.
    pub fn concurrency(mut self, max: usize) -> Self {
        self.concurrency = max;
        self
    }

    /// Execute all items dynamically across healthy shards, preserving input order in the
    /// returned [`Vec`].
    ///
    /// Each invocation of `op` receives a freshly checked-out [`DpdkShardLease`] that stays
    /// charged on its shard until the returned future completes, fails, or is cancelled.
    /// Returning an error from `op` or dropping the returned future synchronously cancels all
    /// remaining in-flight tasks and releases their leases.
    pub async fn run<F, Fut, T, E>(self, mut op: F) -> Result<Vec<T>, WorkStealingError<E>>
    where
        F: FnMut(DpdkShardLease<R, K, O>, I::Item) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        if self.concurrency == 0 {
            return Err(WorkStealingError::ZeroLimit {
                field: "concurrency",
            });
        }

        let mut items = self.items;
        let mut results: Vec<Option<T>> = Vec::with_capacity(initial_result_capacity(&items));
        let mut in_flight = FuturesUnordered::new();

        while in_flight.len() < self.concurrency {
            let Some(item) = items.next() else {
                break;
            };
            let lease = self.client.checkout()?;
            let index = results.len();
            results.push(None);
            in_flight.push(run_indexed(index, op(lease, item)));
        }

        while let Some((index, outcome)) = in_flight.next().await {
            let value = match outcome {
                Ok(v) => v,
                Err(source) => {
                    return Err(WorkStealingError::Item {
                        index,
                        attempts: 1,
                        source,
                    });
                }
            };
            if let Some(slot) = results.get_mut(index) {
                *slot = Some(value);
            }

            if let Some(item) = items.next() {
                let lease = self.client.checkout()?;
                let next_index = results.len();
                results.push(None);
                in_flight.push(run_indexed(next_index, op(lease, item)));
            }
        }

        Ok(collect_ordered_results(results))
    }

    /// Execute all items dynamically across healthy shards with per-item retries on fresh
    /// shards, preserving input order in the returned [`Vec`].
    ///
    /// When `op` returns an error for which `is_retryable(&err)` is `true` and attempts remain,
    /// the failed shard's [`DpdkShardLease`] is released immediately, backoff (via
    /// [`RuntimeCompletion::sleep`]) runs concurrently without blocking other shards, and the
    /// next attempt checks out a fresh healthy shard preferring a different shard than the one
    /// that failed.
    ///
    /// A permanent error or dropping the returned future synchronously cancels all remaining
    /// in-flight tasks and backoff timers and releases all leases.
    pub async fn run_with_retry<F, Fut, T, E, P>(
        self,
        retry: WorkStealingRetry,
        mut is_retryable: P,
        mut op: F,
    ) -> Result<Vec<T>, WorkStealingError<E>>
    where
        R: RuntimeCompletion,
        I::Item: Clone,
        P: FnMut(&E) -> bool,
        F: FnMut(DpdkShardLease<R, K, O>, I::Item) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        if self.concurrency == 0 {
            return Err(WorkStealingError::ZeroLimit {
                field: "concurrency",
            });
        }

        let mut items = self.items;
        let mut results: Vec<Option<T>> = Vec::with_capacity(initial_result_capacity(&items));
        let mut in_flight = FuturesUnordered::new();

        while in_flight.len() < self.concurrency {
            let Some(item) = items.next() else {
                break;
            };
            let task = new_retry_task(&mut results, item);
            in_flight.push(Either::Left(launch_retry_attempt(
                &self.client,
                None,
                task,
                &mut op,
            )?));
        }

        while let Some(step) = in_flight.next().await {
            match step {
                RetryStep::Finished { task, result } => match result {
                    Ok(value) => {
                        if let Some(slot) = results.get_mut(task.index) {
                            *slot = Some(value);
                        }
                        if let Some(next_item) = items.next() {
                            let next_task = new_retry_task(&mut results, next_item);
                            in_flight.push(Either::Left(launch_retry_attempt(
                                &self.client,
                                None,
                                next_task,
                                &mut op,
                            )?));
                        }
                    }
                    Err(source) => {
                        let retries_used = task.attempts.saturating_sub(1);
                        if retries_used < retry.max_retries
                            && let Some(next_attempts) = task.attempts.checked_add(1)
                            && is_retryable(&source)
                        {
                            let delay = retry.backoff_for_retry(retries_used);
                            let failed_shard = task.shard_index;
                            let next_task = RetryTask {
                                attempts: next_attempts,
                                ..task
                            };
                            if delay.is_zero() {
                                in_flight.push(Either::Left(launch_retry_attempt(
                                    &self.client,
                                    Some(failed_shard),
                                    next_task,
                                    &mut op,
                                )?));
                            } else {
                                in_flight.push(Either::Right(run_retry_backoff::<R, _, _, _>(
                                    delay, next_task,
                                )));
                            }
                        } else {
                            return Err(WorkStealingError::Item {
                                index: task.index,
                                attempts: task.attempts,
                                source,
                            });
                        }
                    }
                },
                RetryStep::ReadyToRetry(task) => {
                    let avoid_shard = task.shard_index;
                    in_flight.push(Either::Left(launch_retry_attempt(
                        &self.client,
                        Some(avoid_shard),
                        task,
                        &mut op,
                    )?));
                }
            }
        }

        Ok(collect_ordered_results(results))
    }
}

struct RetryTask<Item> {
    index: usize,
    item: Item,
    attempts: usize,
    shard_index: usize,
}

enum RetryStep<Item, T, E> {
    Finished {
        task: RetryTask<Item>,
        result: Result<T, E>,
    },
    ReadyToRetry(RetryTask<Item>),
}

fn new_retry_task<Item, T>(results: &mut Vec<Option<T>>, item: Item) -> RetryTask<Item> {
    let index = results.len();
    results.push(None);
    RetryTask {
        index,
        item,
        attempts: 1,
        shard_index: 0,
    }
}

fn launch_retry_attempt<R, K, O, Item, F, Fut, T, E>(
    client: &DpdkClient<R, K, O>,
    avoid_shard: Option<usize>,
    mut task: RetryTask<Item>,
    op: &mut F,
) -> Result<
    impl Future<Output = RetryStep<Item, T, E>> + use<R, K, O, Item, F, Fut, T, E>,
    AioductDpdkError,
>
where
    R: 'static,
    K: Clone + 'static,
    O: Observer + 'static,
    Item: Clone,
    F: FnMut(DpdkShardLease<R, K, O>, Item) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let lease = client.checkout_excluding(avoid_shard)?;
    task.shard_index = lease.shard_index();
    let fut = op(lease, task.item.clone());
    Ok(run_retry_attempt(task, fut))
}

async fn run_indexed<Fut, T, E>(index: usize, fut: Fut) -> (usize, Result<T, E>)
where
    Fut: Future<Output = Result<T, E>>,
{
    (index, fut.await)
}

async fn run_retry_attempt<Item, Fut, T, E>(
    task: RetryTask<Item>,
    fut: Fut,
) -> RetryStep<Item, T, E>
where
    Fut: Future<Output = Result<T, E>>,
{
    let result = fut.await;
    RetryStep::Finished { task, result }
}

async fn run_retry_backoff<R, Item, T, E>(
    delay: Duration,
    task: RetryTask<Item>,
) -> RetryStep<Item, T, E>
where
    R: RuntimeCompletion,
{
    R::sleep(delay).await;
    RetryStep::ReadyToRetry(task)
}

fn initial_result_capacity<I: Iterator>(items: &I) -> usize {
    let (lower, upper) = items.size_hint();
    upper
        .map_or(lower, |u| lower.min(u))
        .min(MAX_INITIAL_RESULT_RESERVE)
}

fn collect_ordered_results<T>(results: Vec<Option<T>>) -> Vec<T> {
    let expected = results.len();
    let ordered: Vec<T> = results.into_iter().flatten().collect();
    debug_assert_eq!(ordered.len(), expected);
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::TokioDpdkClient;

    #[test]
    fn split_bytes_chunks_slices_zero_copy_and_handles_edge_cases() {
        assert!(matches!(
            split_bytes_chunks(Bytes::from_static(b"abc"), 0),
            Err(AioductDpdkError::InvalidConfig(_))
        ));

        let empty = split_bytes_chunks(Bytes::new(), 16).unwrap();
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.count(), 0);

        let payload = Bytes::from(vec![0x5Au8; 10]);
        let base_ptr = payload.as_ptr();
        let mut iter = split_bytes_chunks(payload, 4).unwrap();
        assert_eq!(iter.len(), 3);

        let c0 = iter.next().unwrap();
        assert_eq!(c0.index, 0);
        assert_eq!(c0.offset, 0);
        assert_eq!(c0.total_len, 10);
        assert_eq!(c0.data.len(), 4);
        assert_eq!(c0.data.as_ptr(), base_ptr);
        assert_eq!(iter.len(), 2);

        let c1 = iter.next().unwrap();
        assert_eq!(c1.index, 1);
        assert_eq!(c1.offset, 4);
        assert_eq!(c1.data.len(), 4);
        assert_eq!(c1.data.as_ptr(), base_ptr.wrapping_add(4));
        assert_eq!(iter.len(), 1);

        let c2 = iter.next().unwrap();
        assert_eq!(c2.index, 2);
        assert_eq!(c2.offset, 8);
        assert_eq!(c2.data.len(), 2);
        assert_eq!(c2.data.as_ptr(), base_ptr.wrapping_add(8));
        assert_eq!(iter.len(), 0);
        assert!(iter.next().is_none());
        assert!(iter.next().is_none());
    }

    #[test]
    fn work_stealing_retry_backoff_scales_and_caps() {
        let retry = WorkStealingRetry::default()
            .with_max_retries(4)
            .with_initial_backoff(Duration::from_millis(10))
            .with_max_backoff(Duration::from_millis(35));
        assert_eq!(retry.backoff_for_retry(0), Duration::from_millis(10));
        assert_eq!(retry.backoff_for_retry(1), Duration::from_millis(20));
        assert_eq!(retry.backoff_for_retry(2), Duration::from_millis(35));
        assert_eq!(retry.backoff_for_retry(100), Duration::from_millis(35));

        let none = WorkStealingRetry::no_retry();
        assert_eq!(none.max_retries, 0);
        assert_eq!(none.backoff_for_retry(0), Duration::ZERO);
    }

    #[test]
    fn work_stealing_error_accessors() {
        let item_err: WorkStealingError<&'static str> = WorkStealingError::Item {
            index: 7,
            attempts: 3,
            source: "boom",
        };
        assert_eq!(item_err.item_index(), Some(7));
        assert!(!item_err.is_checkout_error());
        assert_eq!(item_err.into_item_error(), Some("boom"));

        let checkout_err: WorkStealingError<&'static str> =
            WorkStealingError::Checkout(AioductDpdkError::WorkerStopped);
        assert_eq!(checkout_err.item_index(), None);
        assert!(checkout_err.is_checkout_error());
        assert_eq!(checkout_err.into_item_error(), None);
    }

    #[test]
    fn dpdk_chunk_download_and_work_stealing_futures_are_send() {
        fn assert_send<T: Send>(_: T) {}

        fn check(client: TokioDpdkClient, buf: &mut Vec<u8>) {
            assert_send(client.chunk_download("http://10.0.0.2/blob").download());
            assert_send(
                client
                    .chunk_download("http://10.0.0.2/blob")
                    .download_into(buf),
            );
            assert_send(
                client
                    .work_stealing(0..4usize)
                    .run(|_shard, idx| async move { Ok::<usize, &'static str>(idx) }),
            );
            assert_send(client.work_stealing(0..4usize).run_with_retry(
                WorkStealingRetry::default(),
                |_: &&'static str| true,
                |_shard, idx| async move { Ok::<usize, &'static str>(idx) },
            ));
        }

        let _ = check as fn(TokioDpdkClient, &mut Vec<u8>);
    }
}
