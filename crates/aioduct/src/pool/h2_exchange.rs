//! Local exchange admission for native H2 and capped H3 connections.
//! H2 tracks the upload body and buffered DATA held by Hyper and h2.
//! H3 also distinguishes cancellation before and after QUIC stream allocation.

use std::future::poll_fn;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use parking_lot::Mutex;

use super::connection::ActiveStreamPermit;
use super::scheduler::MemberLoad;
use crate::response::ResponseBody;
use crate::runtime::task_group::{H2DriverState, TaskGroup};

pub(crate) struct ExchangeBudget {
    protocol: http::Version,
    group: TaskGroup,
    pub(super) h2_driver: Option<Arc<H2DriverState>>,
    limit: NonZeroUsize,
    expires: Option<Instant>,
    idle_timeout: Duration,
    // With idle retention disabled, only tickets registered before the last
    // live owner finished may receive a handoff from an otherwise idle sender.
    handoff_only: Option<Arc<AtomicU64>>,
    state: Mutex<Counts>,
    changed: AtomicBool,
    waker: atomic_waker::AtomicWaker,
}

struct Counts {
    // Idle eviction follows local owners. Admission also counts streams whose
    // local owners ended but whose transport state is still charged.
    live: usize,
    // Shared with other transports of this member generation. A response
    // can outlive both its sender and the scheduler's physical record.
    member_load: Option<MemberLoad>,
    charged: usize,
    accepting: bool,
    abandoned: bool,
    idle_since: Instant,
    last_handoff: u64,
    reconcile_on_idle: bool,
}

/// Only a full, accepting sender counts toward the HTTP/2 expansion limit.
pub(super) enum ExchangeUnavailable {
    Full,
    Ineligible,
}

enum Release {
    Reusable,
    Abandoned,
    #[cfg(all(feature = "http3", feature = "rustls"))]
    AwaitingRetirement,
}

struct ReleaseEffects {
    close: bool,
    notify: bool,
}

impl ExchangeBudget {
    pub(super) fn new(
        protocol: http::Version,
        group: TaskGroup,
        limit: NonZeroUsize,
        expires: Option<Instant>,
        idle_timeout: Duration,
        handoff_only: Option<Arc<AtomicU64>>,
    ) -> (Arc<Self>, ActiveStreamPermit) {
        let budget = Arc::new(Self {
            protocol,
            h2_driver: group.h2_driver(),
            group,
            limit,
            expires,
            idle_timeout,
            handoff_only,
            state: Mutex::new(Counts {
                live: 1,
                member_load: None,
                charged: 1,
                accepting: true,
                abandoned: false,
                idle_since: Instant::now(),
                last_handoff: 0,
                reconcile_on_idle: true,
            }),
            changed: AtomicBool::new(false),
            waker: Default::default(),
        });
        let permit = budget.lease();
        (budget, permit)
    }

    // Installed before publication, under the scheduler lock. The initial
    // stream takes over the pending dial's contribution to the same counter.
    pub(super) fn track_member(&self, load: MemberLoad) {
        let mut state = self.state.lock();
        load.add(state.live);
        state.member_load = Some(load);
    }

    pub(super) fn availability(&self, ticket: Option<u64>) -> Result<(), ExchangeUnavailable> {
        self.check(&self.state.lock(), ticket)
    }

    fn check(&self, state: &Counts, ticket: Option<u64>) -> Result<(), ExchangeUnavailable> {
        if !self.eligible(state)
            || (state.live == 0
                && self.handoff_only.is_some()
                && ticket.is_none_or(|id| id > state.last_handoff))
        {
            return Err(ExchangeUnavailable::Ineligible);
        }
        if state.charged >= self.limit.get() {
            return Err(ExchangeUnavailable::Full);
        }
        Ok(())
    }

    pub(super) fn reserve(
        self: &Arc<Self>,
        ticket: Option<u64>,
    ) -> Result<ActiveStreamPermit, ExchangeUnavailable> {
        let mut state = self.state.lock();
        self.check(&state, ticket)?;
        if let Some(load) = &state.member_load {
            load.add(1);
        }
        state.charged += 1;
        state.live += 1;
        Ok(self.lease())
    }

    fn lease(self: &Arc<Self>) -> ActiveStreamPermit {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.protocol == http::Version::HTTP_3 {
            return ActiveStreamPermit::H3(Arc::new(H3Lease {
                budget: self.clone(),
                state: Default::default(),
                refund: None,
            }));
        }
        debug_assert_eq!(self.protocol, http::Version::HTTP_2);
        ActiveStreamPermit::H2(H2Lease {
            exchange: Arc::new(Exchange {
                budget: self.clone(),
                abandoned: AtomicBool::new(false),
                refund: None,
            }),
            submitted: false,
        })
    }

    pub(super) fn reserve_checked(
        self: &Arc<Self>,
        now: Instant,
        idle_timeout: Duration,
        lifetime_deadline: Option<Instant>,
    ) -> Option<ActiveStreamPermit> {
        let mut state = self.state.lock();
        if (state.live == 0
            && state.accepting
            && now.saturating_duration_since(state.idle_since) >= idle_timeout)
            || lifetime_deadline.is_some_and(|end| now >= end)
            || !self.eligible_at(&state, Some(now))
            || (state.live == 0 && self.handoff_only.is_some())
            || state.charged >= self.limit.get()
        {
            return None;
        }
        state.charged += 1;
        state.live += 1;
        Some(self.lease())
    }

    pub(super) fn idle_since(&self) -> Option<Instant> {
        let state = self.state.lock();
        (state.live == 0 && state.accepting).then_some(state.idle_since)
    }

    /// Sample `idle_since` during a reaper sweep, arming idle reconciliation
    /// whenever the connection is currently busy so the next idle transition
    /// re-registers an expiry deadline.
    pub(super) fn idle_since_and_mark_reconcile(&self) -> Option<Instant> {
        let mut state = self.state.lock();
        if state.live == 0 && state.accepting {
            Some(state.idle_since)
        } else {
            state.reconcile_on_idle = true;
            None
        }
    }

    pub(super) fn mark_reconcile_on_idle(&self) {
        self.state.lock().reconcile_on_idle = true;
    }

    pub(super) fn clear_reconcile_on_idle(&self) {
        if self.handoff_only.is_none() && self.expires.is_none() && !self.idle_timeout.is_zero() {
            self.state.lock().reconcile_on_idle = false;
        }
    }

    // Sample the charge, admission state and spare capacity under one lock.
    pub(super) fn inventory(&self) -> (usize, bool, bool) {
        let state = self.state.lock();
        let accepting = self.eligible(&state);
        let spare = accepting
            && state.charged < self.limit.get()
            && (state.live != 0 || self.handoff_only.is_none());
        (state.charged, accepting, spare)
    }

    pub(super) fn accepting(&self) -> bool {
        self.eligible(&self.state.lock())
    }

    fn eligible(&self, state: &Counts) -> bool {
        self.eligible_at(state, None)
    }

    fn eligible_at(&self, state: &Counts, now: Option<Instant>) -> bool {
        if !state.accepting
            || self
                .h2_driver
                .as_ref()
                .is_some_and(|driver| driver.is_draining())
        {
            return false;
        }
        if self.expires.is_none() && state.live != 0 {
            return true;
        }
        let now = now.unwrap_or_else(Instant::now);
        self.expires.is_none_or(|end| now < end)
            && (state.live != 0
                || now.saturating_duration_since(state.idle_since) < self.idle_timeout)
    }

    // Called under the native pool lock when lookup eligibility is removed.
    pub(super) fn withdraw(&self) {
        self.state.lock().accepting = false;
    }

    pub(super) fn close_if_unused(&self) {
        let state = self.state.lock();
        let close = !state.accepting && state.live == 0;
        drop(state);
        if close {
            self.group.retire();
        }
    }

    fn finish(&self, release: Release) {
        self.dispatch(self.release(release));
    }

    // Accounting can run under the scheduler lock. Retirement and waking
    // the watcher must wait until both the scheduler and pool have unlocked.
    fn release(&self, release: Release) -> ReleaseEffects {
        let mut state = self.state.lock();
        let was_full = state.charged == self.limit.get();
        state.live -= 1;
        if let Some(load) = &state.member_load {
            load.release();
        }
        match release {
            Release::Reusable => state.charged -= 1,
            Release::Abandoned => state.abandoned = true,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Release::AwaitingRetirement => {}
        }
        if state.live == 0 {
            state.idle_since = Instant::now();
            if let Some(sequence) = &self.handoff_only {
                state.last_handoff = sequence.load(Ordering::Acquire);
            }
        }
        // An opened H3 stream keeps its charge for this connection's lifetime.
        // After the last live owner leaves, waiting cannot recover a full budget.
        let exhausted = self.protocol == http::Version::HTTP_3 && state.charged == self.limit.get();
        let close = state.live == 0 && (!state.accepting || state.abandoned || exhausted);
        // Only a full budget can have requests waiting for local credit.
        // A wake covers all slots released before the scheduler runs.
        let notify = close
            || (was_full && state.charged < self.limit.get())
            || (state.live == 0 && state.reconcile_on_idle);
        if close {
            state.accepting = false;
        }
        ReleaseEffects { close, notify }
    }

    fn dispatch(&self, effects: ReleaseEffects) {
        if effects.close {
            self.group.retire();
        }
        if effects.notify && !self.changed.swap(true, Ordering::Release) {
            self.waker.wake();
        }
    }

    pub(super) async fn change(&self) {
        poll_fn(|cx| {
            self.waker.register(cx.waker());
            if self.changed.swap(false, Ordering::AcqRel) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

/// The reservation is reversible until Quinn allocates a request stream.
/// The header wait, upload and receive owners hold the charge through handoff.
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(crate) struct H3Lease {
    budget: Arc<ExchangeBudget>,
    state: std::sync::atomic::AtomicU8,
    refund: Option<ReleaseEffects>,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl H3Lease {
    const OPENED: u8 = 1;
    const UPLOAD_FINISHED: u8 = 2;
    const RESPONSE_FINISHED: u8 = 4;

    /// The FIFO owns the only reference until claim. Return the unopened
    /// credit under the scheduler lock and defer notifications until drop.
    ///
    /// # Panics
    ///
    /// Panics if the scheduler has shared the offer with another owner.
    pub(super) fn refund_offer(self: &mut Arc<Self>) {
        let lease = Arc::get_mut(self)
            .unwrap_or_else(|| unreachable!("only the scheduler owns an unclaimed stream"));
        debug_assert!(lease.refund.is_none() && *lease.state.get_mut() == 0);
        lease.refund = Some(lease.budget.release(Release::Reusable));
    }

    pub(crate) fn opened(&self) {
        self.state.fetch_or(Self::OPENED, Ordering::Release);
    }

    pub(crate) fn upload_finished(&self) {
        self.state
            .fetch_or(Self::UPLOAD_FINISHED, Ordering::Release);
    }

    pub(crate) fn response_finished(&self) {
        self.state
            .fetch_or(Self::RESPONSE_FINISHED, Ordering::Release);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl Drop for H3Lease {
    fn drop(&mut self) {
        if let Some(effects) = self.refund.take() {
            self.budget.dispatch(effects);
            return;
        }
        // The pinned transport supplies no per-stream protocol retirement
        // receipt. Preserve the scalar charge on this connection generation.
        let state = self.state.load(Ordering::Acquire);
        let release = if state & Self::OPENED == 0 {
            Release::Reusable
        } else if state == (Self::OPENED | Self::UPLOAD_FINISHED | Self::RESPONSE_FINISHED) {
            Release::AwaitingRetirement
        } else {
            Release::Abandoned
        };
        self.budget.finish(release);
    }
}

struct Exchange {
    budget: Arc<ExchangeBudget>,
    abandoned: AtomicBool,
    refund: Option<ReleaseEffects>,
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(effects) = self.refund.take() {
            self.budget.dispatch(effects);
        } else if !self.abandoned.load(Ordering::Acquire) {
            self.budget.finish(Release::Reusable);
        }
    }
}

/// An unsubmitted reservation returns directly. Once submitted, losing the
/// caller cannot certify reset or destruction of Hyper's response helper.
pub(crate) struct H2Lease {
    exchange: Arc<Exchange>,
    submitted: bool,
}

impl H2Lease {
    /// Return an unclaimed offer's load and credit before the next selection.
    /// The discarded sender carries the remaining effects out of the scheduler lock.
    ///
    /// # Panics
    ///
    /// Panics if an upload or response shares the exchange. The scheduler
    /// must exclusively own an unsubmitted offer and refund it only once.
    pub(super) fn refund_offer(&mut self) {
        let exchange = Arc::get_mut(&mut self.exchange)
            .unwrap_or_else(|| unreachable!("only the scheduler owns an unclaimed stream"));
        debug_assert!(!self.submitted && exchange.refund.is_none());
        exchange.refund = Some(exchange.budget.release(Release::Reusable));
    }

    pub(crate) fn submit<B>(&mut self, inner: B) -> H2Body<B> {
        self.submitted = true;
        H2Body {
            inner,
            owner: Some(self.exchange.clone()),
        }
    }

    pub(crate) fn complete(&mut self) {
        self.submitted = false;
    }
}

impl Drop for H2Lease {
    fn drop(&mut self) {
        if self.submitted {
            self.exchange.abandoned.store(true, Ordering::Release);
            self.exchange.budget.finish(Release::Abandoned);
        }
    }
}

pin_project_lite::pin_project! {
    /// Hyper receives this envelope and returns the original B on exact recovery.
    pub(crate) struct H2Body<B> {
        #[pin]
        inner: B,
        owner: Option<Arc<Exchange>>,
    }
}

impl<B> H2Body<B> {
    pub(crate) fn untracked(inner: B) -> Self {
        Self { inner, owner: None }
    }

    pub(crate) fn into_inner(self) -> B {
        self.inner
    }
}

// A final DATA chunk can be larger than the available stream window.
// h2 can still own its tail after Hyper has destroyed its upload task.
pub(crate) struct UploadData {
    bytes: Bytes,
    _exchange: Option<Arc<Exchange>>,
}

impl Buf for UploadData {
    fn remaining(&self) -> usize {
        self.bytes.len()
    }
    fn chunk(&self) -> &[u8] {
        &self.bytes
    }
    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
    }
}

impl<B: Body<Data = Bytes>> Body for H2Body<B> {
    type Data = UploadData;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<UploadData>, B::Error>>> {
        let this = self.project();
        this.inner.poll_frame(cx).map(|frame| {
            frame.map(|result| {
                result.map(|frame| {
                    frame.map_data(|bytes| UploadData {
                        bytes,
                        _exchange: this.owner.clone(),
                    })
                })
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct H2Response {
    inner: Option<(ResponseBody, H2Lease)>,
}

impl H2Response {
    fn finish(&mut self, complete: bool) {
        if let Some((body, mut lease)) = self.inner.take() {
            drop(body);
            if complete {
                lease.complete();
            }
        }
    }
}

impl Drop for H2Response {
    fn drop(&mut self) {
        // END_STREAM with no remaining DATA or trailers may have arrived
        // since the last body poll.
        if let Some((body, _)) = &self.inner {
            self.finish(body.is_end_stream());
        }
    }
}

impl http_body::Body for H2Response {
    type Data = Bytes;
    type Error = crate::AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, crate::AioductError>>> {
        let this = self.get_mut();
        let Some((body, _)) = &mut this.inner else {
            return Poll::Ready(None);
        };
        let frame = std::task::ready!(Pin::new(&mut *body).poll_frame(cx));
        let complete = match &frame {
            None => true,
            Some(Ok(frame)) => frame.is_trailers() || body.is_end_stream(),
            Some(Err(_)) => false,
        };
        if complete || matches!(frame, Some(Err(_))) {
            this.finish(complete);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|(body, _)| http_body::Body::is_end_stream(body))
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.as_ref().map_or_else(
            || http_body::SizeHint::with_exact(0),
            |(body, _)| http_body::Body::size_hint(body),
        )
    }
}

impl H2Lease {
    pub(crate) fn receive(mut self, body: ResponseBody) -> ResponseBody {
        if body.is_end_stream() {
            drop(body);
            self.complete();
            ResponseBody::from_boxed(
                http_body_util::Empty::new()
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
        } else {
            ResponseBody::from_boxed(
                H2Response {
                    inner: Some((body, self)),
                }
                .boxed_unsync(),
            )
        }
    }
}
