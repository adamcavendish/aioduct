//! Local exchange admission for native H2 and capped H3 connections.
//! H2 tracks the upload body, response body, and buffered DATA held by `h2_transport`.
//! H3 also distinguishes cancellation before and after QUIC stream allocation.

use std::future::poll_fn;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use parking_lot::Mutex;

use super::connection::ActiveStreamPermit;
use super::scheduler::MemberLoad;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_transport::state::AdmissionPhase;
use crate::h2_transport::{H2Control, H2KeepAlive};
use crate::mode::ExecutionMode;
use crate::response::ResponseBody;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::time::MonoClock;

/// Native HTTP/2 transport handles bound to a pooled [`ExchangeBudget`].
///
/// Holding `keep_alive` while `live > 0` prevents cache eviction (which drops
/// the cached `H2Connection` handle) from triggering `AllSendersDropped`
/// graceful shutdown and releasing the pool's physical slot while an unread
/// response body or active upgrade still holds a live lease on the connection.
pub(super) struct H2BudgetHandle {
    pub(super) control: Arc<H2Control>,
    pub(super) keep_alive: Option<H2KeepAlive>,
}

pub(super) struct ExchangeBudget {
    protocol: http::Version,
    clock: MonoClock,
    group: TaskGroup,
    pub(super) h2_control: Option<Arc<H2Control>>,
    limit: NonZeroUsize,
    expires: Option<MonoTime>,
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
    h2_keep_alive: Option<H2KeepAlive>,
    charged: usize,
    accepting: bool,
    retire_on_idle: bool,
    force_retire_on_idle: bool,
    abandoned: bool,
    idle_since: MonoTime,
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
    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
    AwaitingRetirement,
}

struct ReleaseEffects {
    close: bool,
    notify: bool,
    keep_alive: Option<H2KeepAlive>,
}

impl ExchangeBudget {
    #[allow(
        clippy::too_many_arguments,
        reason = "internal pool exchange budget constructor"
    )]
    pub(super) fn new(
        protocol: http::Version,
        clock: MonoClock,
        group: TaskGroup,
        h2_transport: Option<H2BudgetHandle>,
        limit: NonZeroUsize,
        expires: Option<MonoTime>,
        idle_timeout: Duration,
        handoff_only: Option<Arc<AtomicU64>>,
    ) -> (Arc<Self>, ActiveStreamPermit) {
        let (h2_control, h2_keep_alive) = match h2_transport {
            Some(handle) => (Some(handle.control), handle.keep_alive),
            None => (None, None),
        };
        let budget = Arc::new(Self {
            protocol,
            clock,
            h2_control,
            group,
            limit,
            expires,
            idle_timeout,
            handoff_only,
            state: Mutex::new(Counts {
                live: 1,
                member_load: None,
                h2_keep_alive,
                charged: 1,
                accepting: true,
                retire_on_idle: false,
                force_retire_on_idle: false,
                abandoned: false,
                idle_since: clock.now(),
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

    /// Reserve a replacement stream permit on an unpublished private 0-RTT
    /// connection after QUIC rejects early data and recycles stream IDs.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn reserve_zero_rtt_retry(
        self: &Arc<Self>,
    ) -> Result<ActiveStreamPermit, ExchangeUnavailable> {
        let mut state = self.state.lock();
        if !state.accepting {
            return Err(ExchangeUnavailable::Ineligible);
        }
        if state.charged >= self.limit.get() {
            return Err(ExchangeUnavailable::Full);
        }
        if let Some(load) = &state.member_load {
            load.add(1);
        }
        state.charged += 1;
        state.live += 1;
        Ok(self.lease())
    }

    fn lease(self: &Arc<Self>) -> ActiveStreamPermit {
        #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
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
        now: MonoTime,
        idle_timeout: Duration,
        lifetime_deadline: Option<MonoTime>,
    ) -> Option<ActiveStreamPermit> {
        let mut state = self.state.lock();
        if (state.live == 0
            && state.accepting
            && state
                .idle_since
                .checked_add(idle_timeout)
                .is_some_and(|end| now >= end))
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

    pub(super) fn idle_since(&self) -> Option<MonoTime> {
        let state = self.state.lock();
        (state.live == 0 && state.accepting).then_some(state.idle_since)
    }

    /// Sample `idle_since` during a reaper sweep, arming idle reconciliation
    /// whenever the connection is currently busy so the next idle transition
    /// re-registers an expiry deadline.
    pub(super) fn idle_since_and_mark_reconcile(&self) -> Option<MonoTime> {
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

    #[cfg(test)]
    pub(super) fn reconcile_on_idle(&self) -> bool {
        self.state.lock().reconcile_on_idle
    }

    // Sample the charge, admission state and spare capacity under one lock.
    #[cfg(any(
        all(test, any(feature = "tokio", feature = "smol", feature = "compio")),
        feature = "__fuzz"
    ))]
    pub(super) fn inventory(&self) -> (usize, bool, bool) {
        self.inventory_at(self.clock.now())
    }

    pub(super) fn inventory_at(&self, now: MonoTime) -> (usize, bool, bool) {
        let state = self.state.lock();
        let accepting = self.eligible_at(&state, Some(now));
        let spare = accepting
            && state.charged < self.limit.get()
            && (state.live != 0 || self.handoff_only.is_none());
        (state.charged, accepting, spare)
    }

    pub(super) fn accepting(&self) -> bool {
        self.eligible(&self.state.lock())
    }

    pub(super) fn accepting_at(&self, now: MonoTime) -> bool {
        self.eligible_at(&self.state.lock(), Some(now))
    }

    fn eligible(&self, state: &Counts) -> bool {
        self.eligible_at(state, None)
    }

    fn eligible_at(&self, state: &Counts, now: Option<MonoTime>) -> bool {
        if !state.accepting
            || self
                .h2_control
                .as_ref()
                .is_some_and(|control| !control.is_accepting())
        {
            return false;
        }
        if self.expires.is_none() && state.live != 0 {
            return true;
        }
        let now = now.unwrap_or_else(|| self.clock.now());
        self.expires.is_none_or(|end| now < end)
            && (state.live != 0
                || state
                    .idle_since
                    .checked_add(self.idle_timeout)
                    .is_none_or(|end| now < end))
    }

    fn h2_transport_self_closing(&self) -> bool {
        self.h2_control.as_ref().is_some_and(|control| {
            matches!(
                control.admission_phase(),
                AdmissionPhase::GoAway | AdmissionPhase::TransportClosing
            )
        })
    }

    // Called under the native pool lock when lookup eligibility is removed by
    // pool policy (idle timeout, max lifetime, overflow, or explicit retire).
    // Preserves natural `Closed` observation when the H2 transport is already
    // self-closing (GOAWAY / peer close / transport I/O error).
    pub(super) fn withdraw(&self) {
        let mut state = self.state.lock();
        state.accepting = false;
        if !self.h2_transport_self_closing() {
            state.retire_on_idle = true;
        }
    }

    // Called when the transport itself stopped admitting new streams. Removes
    // pool eligibility without cancelling the running H2 driver task.
    pub(super) fn withdraw_transport(&self) {
        let keep_alive = {
            let mut state = self.state.lock();
            state.accepting = false;
            (state.live == 0)
                .then(|| state.h2_keep_alive.take())
                .flatten()
        };
        drop(keep_alive);
    }

    pub(super) fn close_if_unused(&self) {
        let self_closing = self.h2_transport_self_closing();
        let (close, keep_alive) = {
            let mut state = self.state.lock();
            let close = (!self_closing || state.force_retire_on_idle)
                && state.live == 0
                && !state.accepting
                && state.retire_on_idle;
            let keep_alive = (state.live == 0 && !state.accepting)
                .then(|| state.h2_keep_alive.take())
                .flatten();
            (close, keep_alive)
        };
        if close {
            self.group.retire();
        }
        drop(keep_alive);
    }

    /// Force-retire an unused transport during explicit pool teardown even if
    /// the H2 driver is still flushing after `GOAWAY`. If exchanges are still
    /// live when the pool drops, retire once the final exchange releases.
    pub(super) fn force_close_if_unused(&self) {
        let (close, keep_alive) = {
            let mut state = self.state.lock();
            state.accepting = false;
            state.retire_on_idle = true;
            state.force_retire_on_idle = true;
            let close = state.live == 0;
            let keep_alive = close.then(|| state.h2_keep_alive.take()).flatten();
            (close, keep_alive)
        };
        if close {
            self.group.retire();
        }
        drop(keep_alive);
    }

    fn finish(&self, release: Release) {
        self.dispatch(self.release(release));
    }

    // Accounting can run under the scheduler lock. Retirement and waking
    // the watcher must wait until both the scheduler and pool have unlocked.
    fn release(&self, release: Release) -> ReleaseEffects {
        let self_closing = self.h2_transport_self_closing();
        let mut state = self.state.lock();
        let was_full = state.charged == self.limit.get();
        state.live -= 1;
        if let Some(load) = &state.member_load {
            load.release();
        }
        match release {
            Release::Reusable => state.charged -= 1,
            Release::Abandoned => state.abandoned = true,
            #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
            Release::AwaitingRetirement => {}
        }
        if state.live == 0 {
            state.idle_since = self.clock.now();
            if let Some(sequence) = &self.handoff_only {
                state.last_handoff = sequence.load(Ordering::Acquire);
            }
        }
        // An opened H3 stream keeps its charge for this connection's lifetime.
        // After the last live owner leaves, waiting cannot recover a full budget.
        let exhausted = self.protocol == http::Version::HTTP_3 && state.charged == self.limit.get();
        let retire = state.live == 0
            && ((state.retire_on_idle && !state.accepting) || state.abandoned || exhausted);
        let close = retire && (!self_closing || state.force_retire_on_idle);
        // Only a full budget can have requests waiting for local credit.
        // A wake covers all slots released before the scheduler runs.
        let notify = retire
            || (was_full && state.charged < self.limit.get())
            || (state.live == 0 && state.reconcile_on_idle);
        if retire {
            state.accepting = false;
        }
        let keep_alive = (state.live == 0 && !state.accepting)
            .then(|| state.h2_keep_alive.take())
            .flatten();
        ReleaseEffects {
            close,
            notify,
            keep_alive,
        }
    }

    fn dispatch(&self, effects: ReleaseEffects) {
        if effects.close {
            self.group.retire();
        }
        drop(effects.keep_alive);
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

/// The reservation is reversible until QUIC allocates a request stream.
/// The header wait, upload and receive owners hold the charge through handoff.
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
pub(crate) struct H3Lease {
    budget: Arc<ExchangeBudget>,
    state: std::sync::atomic::AtomicU8,
    refund: Option<ReleaseEffects>,
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
impl H3Lease {
    const OPENED: u8 = 1;
    const UPLOAD_FINISHED: u8 = 2;
    const RESPONSE_FINISHED: u8 = 4;
    const ZERO_RTT_REFUNDED: u8 = 8;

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

    /// Synchronously refund this lease's exchange slot as [`Release::Reusable`]
    /// once QUIC rejects 0-RTT early data and recycles stream IDs.
    ///
    /// Performing the refund immediately (idempotently via [`Self::ZERO_RTT_REFUNDED`])
    /// guarantees that a same-connection 1-RTT retry under `max_in_flight == 1`
    /// never races against a still-cancelling upload task dropping its `Arc<H3Lease>`.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn zero_rtt_rejected(&self) {
        let prev = self
            .state
            .fetch_or(Self::ZERO_RTT_REFUNDED, Ordering::AcqRel);
        if prev & Self::ZERO_RTT_REFUNDED == 0 {
            self.budget.finish(Release::Reusable);
        }
    }
}

#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz"))]
impl Drop for H3Lease {
    fn drop(&mut self) {
        if let Some(effects) = self.refund.take() {
            self.budget.dispatch(effects);
            return;
        }
        // The pinned transport supplies no per-stream protocol retirement
        // receipt. Preserve the scalar charge on this connection generation,
        // unless the stream never opened or QUIC rejected 0-RTT and already
        // refunded the slot synchronously.
        let state = self.state.load(Ordering::Acquire);
        if state & Self::ZERO_RTT_REFUNDED != 0 {
            return;
        }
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

/// Tracks a pooled HTTP/2 exchange reservation through `h2_transport`.
///
/// An unsubmitted reservation returns credit directly (`Release::Reusable`).
/// Once submitted, dropping `H2Lease` without [`Self::complete`] records
/// `Release::Abandoned` (keeping the slot charged until the connection retires
/// on idle — used both for mid-flight cancellation and for the pool's peer
/// `RST_STREAM` retirement policy).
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
    /// Request body envelope passed into `h2_transport` that retains `Exchange`
    /// ownership through socket flush and returns the original `B` on exact
    /// pre-submit recovery.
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
    fn copy_to_bytes(&mut self, len: usize) -> Bytes {
        self.bytes.split_to(len)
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

/// Shared HTTP/2 response-body lease tracker used both inline inside
/// `ResponseBody` (`BodyInner::H2`) and by the boxed [`H2Response`] fallback.
///
/// Guarantees the inner body always drops before `H2Lease::complete()` runs on
/// clean EOF or trailers, and abandons the lease on error or early drop.
pub(crate) struct H2TrackedBody<B: Body<Data = Bytes, Error = AioductError> + Unpin> {
    body: Option<B>,
    lease: Option<H2Lease>,
}

impl<B: Body<Data = Bytes, Error = AioductError> + Unpin> H2TrackedBody<B> {
    pub(crate) fn untracked(body: B) -> Self {
        Self {
            body: Some(body),
            lease: None,
        }
    }

    fn tracked(body: B, lease: H2Lease) -> Self {
        Self {
            body: Some(body),
            lease: Some(lease),
        }
    }

    pub(crate) fn try_attach_lease(&mut self, lease: H2Lease) -> Result<(), H2Lease> {
        if self.body.is_some() && self.lease.is_none() {
            self.lease = Some(lease);
            Ok(())
        } else {
            Err(lease)
        }
    }

    fn finish(&mut self, complete: bool) {
        let body = self.body.take();
        let lease = self.lease.take();
        drop(body);
        if let Some(mut lease) = lease
            && complete
        {
            lease.complete();
        }
    }
}

impl<B: Body<Data = Bytes, Error = AioductError> + Unpin> Drop for H2TrackedBody<B> {
    fn drop(&mut self) {
        // END_STREAM with no remaining DATA or trailers may have arrived
        // since the last body poll.
        if self.lease.is_some()
            && let Some(body) = &self.body
        {
            self.finish(body.is_end_stream());
        }
    }
}

impl<B: Body<Data = Bytes, Error = AioductError> + Unpin> Body for H2TrackedBody<B> {
    type Data = Bytes;
    type Error = AioductError;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let this = self.get_mut();
        let Some(body) = &mut this.body else {
            return Poll::Ready(None);
        };
        let frame = ready!(Pin::new(&mut *body).poll_frame(cx));
        if this.lease.is_some() {
            let complete = match &frame {
                None => true,
                Some(Ok(frame)) => frame.is_trailers() || body.is_end_stream(),
                Some(Err(_)) => false,
            };
            if complete || matches!(frame, Some(Err(_))) {
                this.finish(complete);
            }
        }
        Poll::Ready(frame)
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint)
    }
}

pub struct H2Response<M: ExecutionMode>(H2TrackedBody<ResponseBody<M>>);

impl<M: ExecutionMode> Body for H2Response<M> {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        Pin::new(&mut self.get_mut().0).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

impl H2Lease {
    pub(crate) fn receive<M: ExecutionMode>(mut self, body: ResponseBody<M>) -> ResponseBody<M> {
        if body.is_end_stream() {
            drop(body);
            self.complete();
            ResponseBody::from_boxed(M::empty_body())
        } else {
            match body.try_attach_h2_lease(self) {
                Ok(tracked) => tracked,
                Err((body, lease)) => ResponseBody::from_boxed(M::box_h2_response(H2Response(
                    H2TrackedBody::tracked(body, lease),
                ))),
            }
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::num::NonZeroUsize;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::{Buf, Bytes};
    use http::{HeaderMap, HeaderValue, Version};
    use http_body::{Body, Frame, SizeHint};

    use super::{
        ExchangeBudget, ExchangeUnavailable, H2Body, H2BudgetHandle, H2Lease, H3Lease, UploadData,
    };
    use crate::AioductError;
    use crate::core::time::MonoTime;
    use crate::mode::SendMode;
    use crate::pool::connection::ActiveStreamPermit;
    use crate::pool::scheduler::MemberLoad;
    use crate::response::ResponseBody;
    use crate::runtime::task_group::TaskGroup;
    use crate::runtime::time::MonoClock;

    thread_local! {
        static EXCHANGE_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn fuzz_now() -> MonoTime {
        EXCHANGE_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        EXCHANGE_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
    }

    fn advance_clock(delta: Duration) {
        EXCHANGE_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
        });
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FuzzExchangeConfig {
        pub is_h3: bool,
        pub limit: u8,
        pub idle_timeout_ms: u32,
        pub lifetime_ms: Option<u32>,
        pub handoff_only: bool,
        pub track_member_load: bool,
        pub register_h2_driver: bool,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzExchangeOp {
        Reserve {
            ticket: Option<u16>,
        },
        ReserveChecked,
        AdvanceHandoffSeq {
            bump: u8,
        },
        H2Submit {
            idx: u8,
            chunks: u8,
            fail_at_end: bool,
            untracked_probe: bool,
        },
        H2PollBody {
            idx: u8,
            advance_bytes: u8,
        },
        H2IntoInner {
            idx: u8,
        },
        DropUploadData {
            idx: u8,
        },
        H2Complete {
            idx: u8,
        },
        H2Receive {
            idx: u8,
            frames: u8,
            end_with_trailers: bool,
            end_with_error: bool,
            initially_empty: bool,
        },
        PollH2Response {
            idx: u8,
        },
        DropH2Response {
            idx: u8,
        },
        DropH2Body {
            idx: u8,
        },
        DropH2Lease {
            idx: u8,
        },
        RefundOffer {
            idx: u8,
        },
        H3Opened {
            idx: u8,
        },
        H3UploadFinished {
            idx: u8,
        },
        H3ResponseFinished {
            idx: u8,
        },
        DropH3Lease {
            idx: u8,
        },
        Withdraw,
        CloseIfUnused,
        StopH2DriverAdmission,
        ReconcileQueries,
        PollChangeFuture,
        AdvanceClock {
            delta_ms: u32,
        },
    }

    enum ScriptItem {
        Pending,
        Data(Bytes),
        Trailers,
        Error,
    }

    struct ScriptBody {
        items: VecDeque<ScriptItem>,
        end_on_empty: bool,
    }

    impl ScriptBody {
        fn for_upload(chunks: u8, fail_at_end: bool) -> Self {
            let mut items = VecDeque::new();
            let count = usize::from(chunks % 5);
            for i in 0..count {
                if i % 2 == 1 {
                    items.push_back(ScriptItem::Pending);
                }
                items.push_back(ScriptItem::Data(Bytes::from(vec![b'a' + (i as u8); i + 2])));
            }
            if fail_at_end {
                items.push_back(ScriptItem::Error);
            }
            Self {
                items,
                end_on_empty: true,
            }
        }

        fn for_response(
            frames: u8,
            end_with_trailers: bool,
            end_with_error: bool,
            initially_empty: bool,
        ) -> Self {
            if initially_empty {
                return Self {
                    items: VecDeque::new(),
                    end_on_empty: true,
                };
            }
            let mut items = VecDeque::new();
            let count = usize::from(frames % 4);
            for i in 0..count {
                if i % 2 == 1 {
                    items.push_back(ScriptItem::Pending);
                }
                items.push_back(ScriptItem::Data(Bytes::from(vec![b'r' + (i as u8); i + 1])));
            }
            if end_with_error {
                items.push_back(ScriptItem::Error);
            } else if end_with_trailers {
                items.push_back(ScriptItem::Trailers);
            }
            Self {
                items,
                end_on_empty: count == 0 && !end_with_trailers && !end_with_error,
            }
        }
    }

    impl Body for ScriptBody {
        type Data = Bytes;
        type Error = AioductError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let Some(item) = self.items.pop_front() else {
                self.end_on_empty = true;
                return Poll::Ready(None);
            };
            match item {
                ScriptItem::Pending => Poll::Pending,
                ScriptItem::Data(bytes) => {
                    if self.items.is_empty() {
                        self.end_on_empty = true;
                    }
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                }
                ScriptItem::Trailers => {
                    let mut map = HeaderMap::new();
                    map.insert("x-trailer", HeaderValue::from_static("done"));
                    self.end_on_empty = true;
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                ScriptItem::Error => {
                    self.end_on_empty = false;
                    Poll::Ready(Some(Err(AioductError::Unsupported(
                        "scripted stream error".to_owned(),
                    ))))
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.items.is_empty() && self.end_on_empty
        }

        fn size_hint(&self) -> SizeHint {
            let mut lower = 0u64;
            for item in &self.items {
                if let ScriptItem::Data(bytes) = item {
                    lower = lower.saturating_add(bytes.len() as u64);
                }
            }
            let mut hint = SizeHint::new();
            hint.set_lower(lower);
            hint
        }
    }

    struct TrackedH2Lease {
        lease: H2Lease,
        ever_submitted: bool,
        refunded: bool,
    }

    struct TrackedH3Lease {
        lease: Arc<H3Lease>,
        opened: bool,
        upload_finished: bool,
        response_finished: bool,
        refunded: bool,
    }

    struct TrackedResponse {
        body: ResponseBody<SendMode>,
        had_submitted_lease: bool,
        completed_cleanly: bool,
    }

    fn assert_budget_invariants(
        budget: &Arc<ExchangeBudget>,
        limit: usize,
        member_load: Option<&MemberLoad>,
    ) {
        let (charged_inv, accepting_inv, spare_inv) = budget.inventory();
        let state = budget.state.lock();
        assert!(
            state.live <= state.charged,
            "live {} exceeded charged {}",
            state.live,
            state.charged
        );
        assert!(
            state.charged <= limit,
            "charged {} exceeded limit {}",
            state.charged,
            limit
        );
        assert_eq!(charged_inv, state.charged);
        let eligible = budget.eligible(&state);
        assert_eq!(accepting_inv, eligible);
        let expected_spare =
            eligible && state.charged < limit && (state.live != 0 || budget.handoff_only.is_none());
        assert_eq!(spare_inv, expected_spare);

        if let Some(load) = member_load {
            assert_eq!(
                load.outstanding(),
                state.live,
                "MemberLoad outstanding must match ExchangeBudget live count"
            );
        }

        let is_full = state.charged == limit;
        let idle_expected = state.live == 0 && state.accepting;
        drop(state);

        assert_eq!(budget.accepting(), eligible);
        assert_eq!(budget.idle_since().is_some(), idle_expected);
        if is_full {
            assert!(
                budget.availability(Some(0)).is_err(),
                "full budget must reject availability checks"
            );
        }
    }

    pub fn run_exchange_sequence(config: FuzzExchangeConfig, ops: &[FuzzExchangeOp]) {
        reset_clock();
        let limit_val = usize::from(config.limit).clamp(1, 8);
        let Some(limit) = NonZeroUsize::new(limit_val) else {
            return;
        };
        let protocol = if config.is_h3 {
            Version::HTTP_3
        } else {
            Version::HTTP_2
        };
        let idle_timeout =
            Duration::from_millis(u64::from(config.idle_timeout_ms).clamp(1, 30_000));
        let expires = config.lifetime_ms.map(|ms| {
            fuzz_now().saturating_add(Duration::from_millis(u64::from(ms).clamp(1, 30_000)))
        });
        let handoff_seq = config.handoff_only.then(|| Arc::new(AtomicU64::new(1)));
        let group = TaskGroup::default();
        let h2_control = (!config.is_h3 && config.register_h2_driver)
            .then(|| Arc::new(crate::h2_transport::H2Control::new(1024 * 1024, 256 * 1024)));

        let (budget, initial_permit) = ExchangeBudget::new(
            protocol,
            MonoClock::from_mono_fn(fuzz_now),
            group.clone(),
            h2_control.clone().map(|control| H2BudgetHandle {
                control,
                keep_alive: None,
            }),
            limit,
            expires,
            idle_timeout,
            handoff_seq.clone(),
        );

        let member_load = if config.track_member_load {
            let load = MemberLoad::default();
            budget.track_member(load.clone());
            Some(load)
        } else {
            None
        };

        let mut h2_leases: Vec<TrackedH2Lease> = Vec::new();
        let mut h3_leases: Vec<TrackedH3Lease> = Vec::new();
        let mut h2_bodies: Vec<H2Body<ScriptBody>> = Vec::new();
        let mut upload_chunks: Vec<UploadData> = Vec::new();
        let mut responses: Vec<TrackedResponse> = Vec::new();
        let mut change_fut: Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(budget.change());

        // Track permanently retained charges (H2 abandoned, H3 opened).
        let mut expected_permanent_charges: usize = 0;
        let mut any_abandoned = false;
        let mut stopped_h2_driver = false;

        match initial_permit {
            ActiveStreamPermit::H2(lease) => h2_leases.push(TrackedH2Lease {
                lease,
                ever_submitted: false,
                refunded: false,
            }),
            ActiveStreamPermit::H3(lease) => h3_leases.push(TrackedH3Lease {
                lease,
                opened: false,
                upload_finished: false,
                response_finished: false,
                refunded: false,
            }),
            ActiveStreamPermit::Legacy { .. } => {}
        }

        assert_budget_invariants(&budget, limit_val, member_load.as_ref());

        for &op in ops.iter().take(64) {
            match op {
                FuzzExchangeOp::Reserve { ticket } => {
                    let ticket = ticket.map(u64::from);
                    let avail = budget.availability(ticket);
                    let res = budget.reserve(ticket);
                    match (&avail, &res) {
                        (Ok(()), Ok(_)) => {}
                        (Err(ExchangeUnavailable::Full), Err(ExchangeUnavailable::Full)) => {}
                        (
                            Err(ExchangeUnavailable::Ineligible),
                            Err(ExchangeUnavailable::Ineligible),
                        ) => {}
                        _ => {
                            assert!(
                                avail.is_ok() == res.is_ok(),
                                "availability() and reserve() disagreed under single-threaded clock"
                            );
                        }
                    }
                    if let Ok(permit) = res {
                        match permit {
                            ActiveStreamPermit::H2(lease) => h2_leases.push(TrackedH2Lease {
                                lease,
                                ever_submitted: false,
                                refunded: false,
                            }),
                            ActiveStreamPermit::H3(lease) => h3_leases.push(TrackedH3Lease {
                                lease,
                                opened: false,
                                upload_finished: false,
                                response_finished: false,
                                refunded: false,
                            }),
                            ActiveStreamPermit::Legacy { .. } => {}
                        }
                    }
                }
                FuzzExchangeOp::ReserveChecked => {
                    // `reserve_checked` is only valid on non-member budgets (`cache.rs`).
                    if member_load.is_none()
                        && let Some(permit) =
                            budget.reserve_checked(fuzz_now(), idle_timeout, expires)
                    {
                        match permit {
                            ActiveStreamPermit::H2(lease) => h2_leases.push(TrackedH2Lease {
                                lease,
                                ever_submitted: false,
                                refunded: false,
                            }),
                            ActiveStreamPermit::H3(lease) => h3_leases.push(TrackedH3Lease {
                                lease,
                                opened: false,
                                upload_finished: false,
                                response_finished: false,
                                refunded: false,
                            }),
                            ActiveStreamPermit::Legacy { .. } => {}
                        }
                    }
                }
                FuzzExchangeOp::AdvanceHandoffSeq { bump } => {
                    if let Some(seq) = &handoff_seq {
                        seq.fetch_add(u64::from(bump % 5 + 1), Ordering::Release);
                    }
                }
                FuzzExchangeOp::H2Submit {
                    idx,
                    chunks,
                    fail_at_end,
                    untracked_probe,
                } => {
                    if untracked_probe {
                        let mut untracked =
                            H2Body::untracked(ScriptBody::for_upload(chunks, fail_at_end));
                        let _ = untracked.is_end_stream();
                        let _ = untracked.size_hint();
                        let mut cx = Context::from_waker(Waker::noop());
                        if let Poll::Ready(Some(Ok(frame))) =
                            Pin::new(&mut untracked).poll_frame(&mut cx)
                            && let Ok(mut data) = frame.into_data()
                        {
                            let rem = data.remaining();
                            let chunk_len = data.chunk().len();
                            assert_eq!(rem, chunk_len);
                            data.advance(rem.min(1));
                        }
                        let _inner = untracked.into_inner();
                    }
                    if !h2_leases.is_empty() {
                        let i = usize::from(idx) % h2_leases.len();
                        if !h2_leases[i].refunded {
                            let body = h2_leases[i]
                                .lease
                                .submit(ScriptBody::for_upload(chunks, fail_at_end));
                            h2_leases[i].ever_submitted = true;
                            h2_bodies.push(body);
                        }
                    }
                }
                FuzzExchangeOp::H2PollBody { idx, advance_bytes } => {
                    if !h2_bodies.is_empty() {
                        let i = usize::from(idx) % h2_bodies.len();
                        let _ = h2_bodies[i].is_end_stream();
                        let _ = h2_bodies[i].size_hint();
                        let mut cx = Context::from_waker(Waker::noop());
                        match Pin::new(&mut h2_bodies[i]).poll_frame(&mut cx) {
                            Poll::Ready(Some(Ok(frame))) => {
                                if let Ok(mut data) = frame.into_data() {
                                    let step = usize::from(advance_bytes).min(data.remaining());
                                    if step > 0 {
                                        let before = data.remaining();
                                        let _ = data.chunk();
                                        data.advance(step);
                                        assert_eq!(data.remaining(), before - step);
                                    }
                                    upload_chunks.push(data);
                                }
                            }
                            Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                                drop(h2_bodies.swap_remove(i));
                            }
                            Poll::Pending => {}
                        }
                    }
                }
                FuzzExchangeOp::H2IntoInner { idx } => {
                    if !h2_bodies.is_empty() {
                        let i = usize::from(idx) % h2_bodies.len();
                        let body = h2_bodies.swap_remove(i);
                        let _inner = body.into_inner();
                    }
                }
                FuzzExchangeOp::DropUploadData { idx } => {
                    if !upload_chunks.is_empty() {
                        let i = usize::from(idx) % upload_chunks.len();
                        drop(upload_chunks.swap_remove(i));
                    }
                }
                FuzzExchangeOp::H2Complete { idx } => {
                    if !h2_leases.is_empty() {
                        let i = usize::from(idx) % h2_leases.len();
                        if !h2_leases[i].refunded {
                            h2_leases[i].lease.complete();
                        }
                    }
                }
                FuzzExchangeOp::H2Receive {
                    idx,
                    frames,
                    end_with_trailers,
                    end_with_error,
                    initially_empty,
                } => {
                    if !h2_leases.is_empty() {
                        let i = usize::from(idx) % h2_leases.len();
                        if !h2_leases[i].refunded {
                            let tracked = h2_leases.swap_remove(i);
                            let was_submitted = tracked.lease.submitted;
                            let script = ScriptBody::for_response(
                                frames,
                                end_with_trailers,
                                end_with_error,
                                initially_empty,
                            );
                            let is_empty_now = script.is_end_stream();
                            let resp_body = ResponseBody::<SendMode>::from_boxed(Box::pin(script));
                            let wrapped = tracked.lease.receive(resp_body);
                            let _ = wrapped.is_end_stream();
                            let _ = wrapped.size_hint();
                            responses.push(TrackedResponse {
                                body: wrapped,
                                had_submitted_lease: was_submitted,
                                completed_cleanly: is_empty_now,
                            });
                        }
                    }
                }
                FuzzExchangeOp::PollH2Response { idx } => {
                    if !responses.is_empty() {
                        let i = usize::from(idx) % responses.len();
                        let mut cx = Context::from_waker(Waker::noop());
                        match Pin::new(&mut responses[i].body).poll_frame(&mut cx) {
                            Poll::Ready(None) => {
                                responses[i].completed_cleanly = true;
                                drop(responses.swap_remove(i));
                            }
                            Poll::Ready(Some(Ok(frame))) => {
                                if frame.is_trailers() || responses[i].body.is_end_stream() {
                                    responses[i].completed_cleanly = true;
                                }
                            }
                            Poll::Ready(Some(Err(_))) => {
                                if responses[i].had_submitted_lease
                                    && !responses[i].completed_cleanly
                                {
                                    expected_permanent_charges += 1;
                                    any_abandoned = true;
                                }
                                drop(responses.swap_remove(i));
                            }
                            Poll::Pending => {}
                        }
                    }
                }
                FuzzExchangeOp::DropH2Response { idx } => {
                    if !responses.is_empty() {
                        let i = usize::from(idx) % responses.len();
                        let resp = responses.swap_remove(i);
                        let end_now = resp.body.is_end_stream();
                        if resp.had_submitted_lease && !resp.completed_cleanly && !end_now {
                            expected_permanent_charges += 1;
                            any_abandoned = true;
                        }
                        drop(resp);
                    }
                }
                FuzzExchangeOp::DropH2Body { idx } => {
                    if !h2_bodies.is_empty() {
                        let i = usize::from(idx) % h2_bodies.len();
                        drop(h2_bodies.swap_remove(i));
                    }
                }
                FuzzExchangeOp::DropH2Lease { idx } => {
                    if !h2_leases.is_empty() {
                        let i = usize::from(idx) % h2_leases.len();
                        let tracked = h2_leases.swap_remove(i);
                        if tracked.lease.submitted {
                            expected_permanent_charges += 1;
                            any_abandoned = true;
                        }
                        drop(tracked);
                    }
                }
                FuzzExchangeOp::RefundOffer { idx } => {
                    if !config.is_h3 && !h2_leases.is_empty() {
                        let i = usize::from(idx) % h2_leases.len();
                        if !h2_leases[i].ever_submitted && !h2_leases[i].refunded {
                            h2_leases[i].lease.refund_offer();
                            h2_leases[i].refunded = true;
                            drop(h2_leases.swap_remove(i));
                        }
                    } else if config.is_h3 && !h3_leases.is_empty() {
                        let i = usize::from(idx) % h3_leases.len();
                        if !h3_leases[i].opened
                            && !h3_leases[i].upload_finished
                            && !h3_leases[i].response_finished
                            && !h3_leases[i].refunded
                        {
                            h3_leases[i].lease.refund_offer();
                            h3_leases[i].refunded = true;
                            drop(h3_leases.swap_remove(i));
                        }
                    }
                }
                FuzzExchangeOp::H3Opened { idx } => {
                    if !h3_leases.is_empty() {
                        let i = usize::from(idx) % h3_leases.len();
                        if !h3_leases[i].refunded {
                            h3_leases[i].lease.opened();
                            h3_leases[i].opened = true;
                        }
                    }
                }
                FuzzExchangeOp::H3UploadFinished { idx } => {
                    if !h3_leases.is_empty() {
                        let i = usize::from(idx) % h3_leases.len();
                        if !h3_leases[i].refunded {
                            h3_leases[i].lease.upload_finished();
                            h3_leases[i].upload_finished = true;
                        }
                    }
                }
                FuzzExchangeOp::H3ResponseFinished { idx } => {
                    if !h3_leases.is_empty() {
                        let i = usize::from(idx) % h3_leases.len();
                        if !h3_leases[i].refunded {
                            h3_leases[i].lease.response_finished();
                            h3_leases[i].response_finished = true;
                        }
                    }
                }
                FuzzExchangeOp::DropH3Lease { idx } => {
                    if !h3_leases.is_empty() {
                        let i = usize::from(idx) % h3_leases.len();
                        let tracked = h3_leases.swap_remove(i);
                        if !tracked.refunded && tracked.opened {
                            expected_permanent_charges += 1;
                            if !(tracked.upload_finished && tracked.response_finished) {
                                any_abandoned = true;
                            }
                        }
                        drop(tracked);
                    }
                }
                FuzzExchangeOp::Withdraw => {
                    budget.withdraw();
                    assert!(
                        !budget.accepting(),
                        "withdrawn ExchangeBudget must immediately stop accepting"
                    );
                }
                FuzzExchangeOp::CloseIfUnused => {
                    budget.close_if_unused();
                }
                FuzzExchangeOp::StopH2DriverAdmission => {
                    if let Some(control) = &budget.h2_control {
                        control.mark_transport_closing(None, fuzz_now());
                        stopped_h2_driver = true;
                        assert!(
                            !budget.accepting(),
                            "draining H2Control must immediately stop admission"
                        );
                    }
                }
                FuzzExchangeOp::ReconcileQueries => {
                    let _ = budget.idle_since_and_mark_reconcile();
                    budget.mark_reconcile_on_idle();
                    budget.clear_reconcile_on_idle();
                }
                FuzzExchangeOp::PollChangeFuture => {
                    let mut cx = Context::from_waker(Waker::noop());
                    if change_fut.as_mut().poll(&mut cx).is_ready() {
                        change_fut = Box::pin(budget.change());
                    }
                }
                FuzzExchangeOp::AdvanceClock { delta_ms } => {
                    advance_clock(Duration::from_millis(u64::from(delta_ms.min(60_000))));
                }
            }

            assert_budget_invariants(&budget, limit_val, member_load.as_ref());
        }

        // Teardown: drop every remaining response, lease, body, and buffered chunk.
        for resp in responses.drain(..) {
            let end_now = resp.body.is_end_stream();
            if resp.had_submitted_lease && !resp.completed_cleanly && !end_now {
                expected_permanent_charges += 1;
                any_abandoned = true;
            }
            drop(resp);
        }
        for tracked in h2_leases.drain(..) {
            if tracked.lease.submitted {
                expected_permanent_charges += 1;
                any_abandoned = true;
            }
            drop(tracked);
        }
        for tracked in h3_leases.drain(..) {
            if !tracked.refunded && tracked.opened {
                expected_permanent_charges += 1;
                if !(tracked.upload_finished && tracked.response_finished) {
                    any_abandoned = true;
                }
            }
            drop(tracked);
        }
        h2_bodies.clear();
        upload_chunks.clear();
        drop(change_fut);
        if let Some(control) = &h2_control {
            control.finish_driver(
                None,
                fuzz_now(),
                crate::h2_transport::state::DriverExit::Natural,
            );
        }

        let state = budget.state.lock();
        assert_eq!(
            state.live, 0,
            "ExchangeBudget leaked {} live exchanges after teardown",
            state.live
        );
        assert_eq!(
            state.charged, expected_permanent_charges,
            "ExchangeBudget charged {} did not match expected permanent charges {}",
            state.charged, expected_permanent_charges
        );
        if let Some(load) = &member_load {
            assert_eq!(
                load.outstanding(),
                0,
                "MemberLoad leaked outstanding count after teardown"
            );
        }
        if any_abandoned || (config.is_h3 && expected_permanent_charges == limit_val) {
            assert!(
                !state.accepting,
                "abandoned or exhausted budget must stop accepting once live == 0"
            );
            if !stopped_h2_driver {
                assert!(
                    group.is_closing(),
                    "abandoned or exhausted budget must retire TaskGroup once live == 0"
                );
            }
        }
        drop(state);
        budget.withdraw();
        budget.close_if_unused();
        assert!(group.is_closing());
    }
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
/// Live counter view for a synthetic HTTP/2 active-stream permit.
pub struct FuzzH2PermitProbe {
    budget: Arc<ExchangeBudget>,
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
impl FuzzH2PermitProbe {
    /// Number of currently live active-stream permits.
    pub fn live(&self) -> usize {
        self.budget.state.lock().live
    }

    /// Number of permits charged against the budget.
    pub fn charged(&self) -> usize {
        self.budget.state.lock().charged
    }

    /// Whether the budget is still accepting new streams.
    pub fn accepting(&self) -> bool {
        self.budget.state.lock().accepting
    }
}

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) fn fuzz_h2_permit(
    control: Arc<H2Control>,
    submitted: bool,
) -> (ActiveStreamPermit, FuzzH2PermitProbe) {
    let group = TaskGroup::default();
    let (budget, mut permit) = ExchangeBudget::new(
        http::Version::HTTP_2,
        MonoClock::from_mono_fn(|| MonoTime::ZERO),
        group,
        Some(H2BudgetHandle {
            control,
            keep_alive: None,
        }),
        NonZeroUsize::MIN,
        None,
        Duration::from_secs(60),
        None,
    );
    if submitted && let ActiveStreamPermit::H2(lease) = &mut permit {
        lease.submitted = true;
    }
    (permit, FuzzH2PermitProbe { budget })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::num::NonZeroUsize;
    use std::pin::pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use bytes::{Bytes, BytesMut};
    use http::{Method, Request, Version};
    use http_body::Body;
    use http_body_util::Empty;
    use parking_lot::Mutex as FastMutex;

    use super::{ExchangeBudget, H2Body};
    use crate::error::{AioductError, HttpProtocolError};
    use crate::h2_proto::frame::{self, Reason};
    use crate::h2_proto::hpack::{Encoder, Indexing};
    use crate::h2_transport::handshake;
    use crate::io::{PollRead, PollWrite, ReadStatus, empty_read_buf_error};
    use crate::mode::SendMode;
    use crate::observer::{
        ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner, Interest,
        NoopRequestObservation, Observer, RequestInfo,
    };
    use crate::pool::connection::{ActiveStreamPermit, ConnectionMetrics};
    use crate::response::ResponseBody;
    use crate::runtime::RuntimePoll;
    use crate::runtime::fake::FakeRuntime;
    use crate::runtime::task_group::TaskGroup;
    use crate::runtime::time::MonoClock;

    struct DuplexState {
        peer_to_client: VecDeque<u8>,
        peer_eof: bool,
        read_error: Option<io::ErrorKind>,
        pause_flush: bool,
        client_read_waker: Option<Waker>,
        client_write_waker: Option<Waker>,
    }

    #[derive(Clone)]
    struct MockPeer {
        state: Arc<FastMutex<DuplexState>>,
    }

    struct MockClientIo {
        state: Arc<FastMutex<DuplexState>>,
    }

    fn mock_duplex() -> (MockClientIo, MockPeer) {
        let state = Arc::new(FastMutex::new(DuplexState {
            peer_to_client: VecDeque::new(),
            peer_eof: false,
            read_error: None,
            pause_flush: false,
            client_read_waker: None,
            client_write_waker: None,
        }));
        (
            MockClientIo {
                state: Arc::clone(&state),
            },
            MockPeer { state },
        )
    }

    impl MockPeer {
        fn push_bytes(&self, bytes: &[u8]) {
            let waker = {
                let mut st = self.state.lock();
                st.peer_to_client.extend(bytes);
                st.client_read_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn close_eof(&self) {
            let waker = {
                let mut st = self.state.lock();
                st.peer_eof = true;
                st.client_read_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn inject_read_error(&self, kind: io::ErrorKind) {
            let waker = {
                let mut st = self.state.lock();
                st.read_error = Some(kind);
                st.client_read_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn set_pause_flush(&self, paused: bool) {
            let waker = {
                let mut st = self.state.lock();
                st.pause_flush = paused;
                (!paused).then(|| st.client_write_waker.take()).flatten()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    impl PollRead for MockClientIo {
        fn poll_read(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<ReadStatus>> {
            if buf.is_empty() {
                return Poll::Ready(Err(empty_read_buf_error()));
            }
            let mut st = self.state.lock();
            if let Some(kind) = st.read_error.take() {
                return Poll::Ready(Err(io::Error::new(kind, "injected peer read error")));
            }
            if !st.peer_to_client.is_empty() {
                let mut copied = 0usize;
                for slot in buf.iter_mut() {
                    let Some(byte) = st.peer_to_client.pop_front() else {
                        break;
                    };
                    *slot = byte;
                    copied += 1;
                }
                return Poll::Ready(Ok(ReadStatus::Bytes(copied)));
            }
            if st.peer_eof {
                return Poll::Ready(Ok(ReadStatus::Eof));
            }
            st.client_read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl PollWrite for MockClientIo {
        fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut st = self.state.lock();
            if st.pause_flush {
                st.client_write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Clone, Default)]
    struct ClosedRecorder {
        closed: Arc<Mutex<Vec<Option<AioductError>>>>,
    }

    impl ClosedRecorder {
        fn snapshot(&self) -> Vec<Option<AioductError>> {
            self.closed.lock().unwrap().clone()
        }
    }

    impl Observer for ClosedRecorder {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = Self;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::CONNECTION_LIFECYCLE, self.clone())
        }
    }

    impl ConnectionObservation for ClosedRecorder {
        fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
            if let ConnectionObservationEvent::Closed { error, .. } = event {
                self.closed.lock().unwrap().push(error.cloned());
            }
        }
    }

    fn make_metrics(obs: &ClosedRecorder) -> Arc<ConnectionMetrics> {
        let owner = ConnectionObservationOwner::new(obs);
        Arc::new(ConnectionMetrics::new(owner))
    }

    fn settings_empty() -> Vec<u8> {
        let mut buf = BytesMut::new();
        frame::encode_settings(&[], &mut buf);
        buf.to_vec()
    }

    fn goaway_wire(last_stream_id: u32, reason: Reason) -> Vec<u8> {
        let mut buf = BytesMut::new();
        frame::encode_goaway(last_stream_id, reason, &mut buf);
        buf.to_vec()
    }

    #[test]
    fn idle_h2_natural_close_orderings_emit_single_closed_and_explicit_retire_does_not() {
        let setup = |obs: &ClosedRecorder| {
            let (io, peer) = mock_duplex();
            let (conn, mut driver) = handshake::<FakeRuntime, _, Empty<Bytes>>(io, None);
            driver.set_metrics(make_metrics(obs));
            let group = TaskGroup::default();
            let (budget, first_permit) = ExchangeBudget::new(
                Version::HTTP_2,
                MonoClock::for_runtime::<FakeRuntime>(),
                group.clone(),
                Some(super::H2BudgetHandle {
                    control: Arc::clone(conn.control()),
                    keep_alive: Some(conn.keep_alive()),
                }),
                NonZeroUsize::new(8).unwrap(),
                None,
                Duration::from_secs(60),
                None,
            );
            (conn, driver, peer, group, budget, first_permit)
        };

        // Order 1: watcher runs `withdraw_transport()` BEFORE driver finishes its
        // final flush/exit (e.g. peer sends invalid frame while flush is pending).
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, peer, group, budget, first_permit) = setup(&obs);
            drop(first_permit);
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            peer.set_pause_flush(true);
            peer.push_bytes(&[0, 0, 7, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]);
            rt.run_until_stalled();

            assert!(!conn.control().is_accepting());
            assert!(obs.snapshot().is_empty());

            budget.withdraw_transport();
            budget.withdraw();
            budget.close_if_unused();
            assert!(
                !group.is_closing(),
                "self-closing H2 transport must not be retired before emitting Closed"
            );

            peer.set_pause_flush(false);
            rt.run_until_stalled();
            let closed = obs.snapshot();
            assert_eq!(closed.len(), 1);
            assert!(closed[0].is_some());
            assert_eq!(rt.pending_tasks(), 0);
            group.close();
            rt.block_on(group.drained());
            drop(conn);
        });

        // Order 2: driver finishes natural close (peer FIN and RST) BEFORE watcher runs.
        for is_rst in [false, true] {
            FakeRuntime::enter(|rt| {
                let obs = ClosedRecorder::default();
                let (conn, driver, peer, group, budget, first_permit) = setup(&obs);
                drop(first_permit);
                FakeRuntime::spawn_send(group.track(driver).unwrap());

                peer.push_bytes(&settings_empty());
                rt.run_until_stalled();

                if is_rst {
                    peer.inject_read_error(io::ErrorKind::ConnectionReset);
                } else {
                    peer.close_eof();
                }
                rt.run_until_stalled();
                let closed = obs.snapshot();
                assert_eq!(closed.len(), 1);
                if is_rst {
                    assert!(matches!(
                        closed[0].as_ref().and_then(AioductError::http_protocol),
                        Some(HttpProtocolError::Io {
                            kind: io::ErrorKind::ConnectionReset,
                            ..
                        })
                    ));
                } else {
                    assert!(closed[0].is_none());
                }

                budget.withdraw_transport();
                budget.withdraw();
                budget.close_if_unused();
                assert_eq!(rt.pending_tasks(), 0);
                group.close();
                rt.block_on(group.drained());
                assert_eq!(obs.snapshot().len(), 1);
                drop(conn);
            });
        }

        // Order 3: last lease is released BEFORE driver exits after peer GOAWAY.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, peer, group, budget, first_permit) = setup(&obs);
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            let req = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/in-flight")
                .version(Version::HTTP_2)
                .body(Empty::new())
                .unwrap();
            let mut resp_fut = Box::pin(conn.send_request(req));
            assert!(rt.poll_until_stalled(resp_fut.as_mut()).is_pending());

            peer.push_bytes(&goaway_wire(1, Reason::NoError));
            rt.run_until_stalled();
            assert!(!conn.control().is_accepting());
            assert!(obs.snapshot().is_empty());

            budget.withdraw();
            drop(resp_fut);
            drop(first_permit);
            assert!(
                !group.is_closing(),
                "last lease release must let self-closing GOAWAY driver exit naturally"
            );

            rt.run_until_stalled();
            let closed = obs.snapshot();
            assert_eq!(closed.len(), 1);
            assert!(closed[0].is_none());
            assert_eq!(rt.pending_tasks(), 0);
            group.close();
            rt.block_on(group.drained());
            drop(conn);
        });

        // Order 4: idle peer GOAWAY(NO_ERROR) while TCP remains open exits immediately
        // with 1 real Closed(None) instead of hanging forever.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, peer, group, _budget, first_permit) = setup(&obs);
            drop(first_permit);
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            peer.push_bytes(&goaway_wire(0, Reason::NoError));
            rt.run_until_stalled();
            let closed = obs.snapshot();
            assert_eq!(closed.len(), 1);
            assert!(closed[0].is_none());
            assert_eq!(rt.pending_tasks(), 0);
            group.close();
            rt.block_on(group.drained());
            drop(peer);
            drop(conn);
        });

        // Order 5: explicit retirement / cancellation on a healthy open idle H2
        // connection interrupts the driver and MUST NOT synthesize fake Closed or GOAWAY.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, _peer, group, budget, first_permit) = setup(&obs);
            drop(first_permit);
            FakeRuntime::spawn_send(group.track(driver).unwrap());
            rt.run_until_stalled();

            budget.withdraw();
            budget.close_if_unused();
            assert!(group.is_closing());
            rt.run_until_stalled();
            rt.block_on(group.drained());
            assert!(obs.snapshot().is_empty());
            assert!(conn.control().remote_goaway().is_none());
        });

        // Order 6: pool teardown (`force_close_if_unused`) cancels a stalled
        // self-closing driver (e.g. blocked flushing GOAWAY) without hanging or
        // synthesizing a fake Closed event.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, peer, group, budget, first_permit) = setup(&obs);
            drop(first_permit);
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            peer.set_pause_flush(true);
            peer.push_bytes(&[0, 0, 7, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]);
            rt.run_until_stalled();

            budget.withdraw();
            budget.close_if_unused();
            assert!(!group.is_closing(), "normal retire lets self-closing flush");

            budget.force_close_if_unused();
            assert!(
                group.is_closing(),
                "PoolInner::drop teardown must force-cancel stalled self-closing driver"
            );
            rt.run_until_stalled();
            rt.block_on(group.drained());
            assert!(obs.snapshot().is_empty());
            drop(conn);
        });

        // Order 7: pool teardown (`force_close_if_unused`) while an exchange is
        // still live on a stalled self-closing H2 driver keeps the driver alive
        // until the final lease releases, then immediately force-closes `group`.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (conn, driver, peer, group, budget, first_permit) = setup(&obs);
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            peer.set_pause_flush(true);
            peer.push_bytes(&[0, 0, 7, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]);
            rt.run_until_stalled();

            // Pool drops while `first_permit` is still held (`live == 1`).
            budget.force_close_if_unused();
            assert!(
                !group.is_closing(),
                "live exchange must not be cancelled before release"
            );

            // Releasing the final exchange must force-close even though the H2
            // transport is self-closing (stalled flushing local GOAWAY).
            drop(first_permit);
            assert!(
                group.is_closing(),
                "final lease release after force_close_if_unused must retire stalled driver"
            );
            rt.run_until_stalled();
            rt.block_on(group.drained());
            assert!(obs.snapshot().is_empty());
            drop(conn);
        });
    }

    #[test]
    fn abandoned_final_lease_on_self_closing_h2_stops_accepting_and_notifies_without_cancelling_driver()
     {
        use crate::pool::connection::ActiveStreamPermit;

        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (io, peer) = mock_duplex();
            let (conn, mut driver) =
                handshake::<FakeRuntime, _, super::H2Body<Empty<Bytes>>>(io, None);
            driver.set_metrics(make_metrics(&obs));
            let group = TaskGroup::default();
            let (budget, first_permit) = ExchangeBudget::new(
                Version::HTTP_2,
                MonoClock::for_runtime::<FakeRuntime>(),
                group.clone(),
                Some(super::H2BudgetHandle {
                    control: Arc::clone(conn.control()),
                    keep_alive: Some(conn.keep_alive()),
                }),
                NonZeroUsize::new(8).unwrap(),
                None,
                Duration::from_secs(60),
                None,
            );
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            let ActiveStreamPermit::H2(mut lease) = first_permit else {
                panic!("expected H2 permit");
            };
            let req = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/in-flight")
                .version(Version::HTTP_2)
                .body(lease.submit(Empty::new()))
                .unwrap();
            let mut resp_fut = Box::pin(conn.send_request(req));
            assert!(rt.poll_until_stalled(resp_fut.as_mut()).is_pending());

            peer.push_bytes(&goaway_wire(1, Reason::NoError));
            rt.run_until_stalled();
            assert!(!conn.control().is_accepting());
            assert!(obs.snapshot().is_empty());

            let mut change = std::pin::pin!(budget.change());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(change.as_mut().poll(&mut cx).is_pending());

            // Abandon the final live exchange while the H2 transport is already
            // self-closing (no prior `budget.withdraw()`).
            drop(resp_fut);
            drop(lease);

            assert!(
                !budget.accepting(),
                "abandoned budget must stop accepting once live == 0"
            );
            assert!(
                !budget.state.lock().accepting,
                "abandoned budget must clear state.accepting even while self-closing"
            );
            assert!(
                budget.idle_since().is_none(),
                "abandoned budget must not appear idle-accepting"
            );
            assert!(
                change.as_mut().poll(&mut cx).is_ready(),
                "abandoned final lease release must notify the pool watcher"
            );
            assert!(
                !group.is_closing(),
                "self-closing H2 driver must not be cancelled before emitting Closed"
            );

            rt.run_until_stalled();
            let closed = obs.snapshot();
            assert_eq!(closed.len(), 1);
            assert!(closed[0].is_none());
            assert_eq!(rt.pending_tasks(), 0);

            budget.withdraw();
            budget.close_if_unused();
            assert!(group.is_closing());
            group.close();
            rt.block_on(group.drained());
            drop(conn);
        });
    }

    #[test]
    fn unboxed_tracked_h2_body_tracks_complete_streaming_trailers_and_early_drop() {
        fn resp_headers_wire(stream_id: u32, end_stream: bool) -> Vec<u8> {
            let mut enc = Encoder::default();
            let mut block = Vec::new();
            enc.begin_block(&mut block);
            enc.encode_field(b":status", b"200", Indexing::Without, &mut block);
            let mut out = BytesMut::new();
            frame::encode_headers_block(stream_id, &block, end_stream, 16_384, &mut out);
            out.to_vec()
        }

        fn resp_trailers_wire(stream_id: u32) -> Vec<u8> {
            let mut enc = Encoder::default();
            let mut block = Vec::new();
            enc.begin_block(&mut block);
            enc.encode_field(b"x-digest", b"sha256=ok", Indexing::Without, &mut block);
            let mut out = BytesMut::new();
            frame::encode_headers_block(stream_id, &block, true, 16_384, &mut out);
            out.to_vec()
        }

        fn resp_data_wire(stream_id: u32, payload: &[u8], end_stream: bool) -> Vec<u8> {
            let mut out = BytesMut::new();
            frame::encode_data(stream_id, payload, end_stream, &mut out);
            out.to_vec()
        }

        FakeRuntime::enter(|rt| {
            let (io, peer) = mock_duplex();
            let (conn, driver) = handshake::<FakeRuntime, _, H2Body<Empty<Bytes>>>(io, None);
            let group = TaskGroup::default();
            let (budget, permit1) = ExchangeBudget::new(
                Version::HTTP_2,
                MonoClock::for_runtime::<FakeRuntime>(),
                group.clone(),
                Some(super::H2BudgetHandle {
                    control: Arc::clone(conn.control()),
                    keep_alive: Some(conn.keep_alive()),
                }),
                NonZeroUsize::new(8).unwrap(),
                None,
                Duration::from_secs(60),
                None,
            );
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            let expect_h2_lease = |permit: ActiveStreamPermit| match permit {
                ActiveStreamPermit::H2(lease) => lease,
                _ => unreachable!("test uses HTTP/2 budget"),
            };
            let poll_ready_ok = |poll: Poll<Result<crate::h2_transport::H2OpenedResponse, _>>| {
                let Poll::Ready(res) = poll else {
                    unreachable!("response future must be ready");
                };
                res.unwrap()
            };
            let poll_ready_frame =
                |poll: Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>>| {
                    let Poll::Ready(Some(res)) = poll else {
                        unreachable!("body frame must be ready");
                    };
                    res.unwrap()
                };

            // 1. Complete single-read response wrapped inline in `ResponseBody::H2`
            //    releases its H2 lease cleanly on drain without abandoning.
            let mut lease1 = expect_h2_lease(permit1);
            let req1 = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/complete")
                .version(Version::HTTP_2)
                .body(lease1.submit(Empty::new()))
                .unwrap();
            let mut fut1 = pin!(conn.send_request(req1));
            assert!(rt.poll_until_stalled(fut1.as_mut()).is_pending());
            let mut w1 = resp_headers_wire(1, false);
            w1.extend_from_slice(&resp_data_wire(1, b"hello", true));
            peer.push_bytes(&w1);
            let opened1 = poll_ready_ok(rt.poll_until_stalled(fut1.as_mut()));
            let body1 = lease1.receive::<SendMode>(ResponseBody::from_h2(opened1.body));
            // Attempting to attach a second H2 lease to an already-tracked inline
            // H2 body returns `Err((body, lease))` and falls back to boxed `H2Response`.
            let extra_lease = expect_h2_lease(budget.reserve(None).ok().unwrap());
            let Err((body1, extra_lease)) = body1.try_attach_h2_lease(extra_lease) else {
                unreachable!("second lease attachment must fall back");
            };
            let mut boxed_fallback = Box::pin(extra_lease.receive::<SendMode>(body1));
            assert!(!boxed_fallback.is_end_stream());
            assert_eq!(boxed_fallback.size_hint().exact(), Some(5));
            let mut cx = Context::from_waker(Waker::noop());
            let f1 = poll_ready_frame(boxed_fallback.as_mut().poll_frame(&mut cx));
            assert_eq!(f1.into_data().unwrap().as_ref(), b"hello");
            assert!(boxed_fallback.is_end_stream());
            assert_eq!(boxed_fallback.size_hint().exact(), Some(0));
            assert!(matches!(
                boxed_fallback.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            drop(boxed_fallback);
            assert!(budget.accepting());
            assert_eq!(budget.state.lock().live, 0);

            // 2. Streaming response with trailers completes cleanly after
            //    consuming both DATA and trailers.
            let mut lease2 = expect_h2_lease(budget.reserve(None).ok().unwrap());
            let req2 = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/trailers")
                .version(Version::HTTP_2)
                .body(lease2.submit(Empty::new()))
                .unwrap();
            let mut fut2 = pin!(conn.send_request(req2));
            assert!(rt.poll_until_stalled(fut2.as_mut()).is_pending());
            peer.push_bytes(&resp_headers_wire(3, false));
            let opened2 = poll_ready_ok(rt.poll_until_stalled(fut2.as_mut()));
            let mut body2 =
                Box::pin(lease2.receive::<SendMode>(ResponseBody::from_h2(opened2.body)));
            peer.push_bytes(&resp_data_wire(3, b"chunk", false));
            rt.run_until_stalled();
            let f2 = poll_ready_frame(body2.as_mut().poll_frame(&mut cx));
            assert_eq!(f2.into_data().unwrap().as_ref(), b"chunk");
            peer.push_bytes(&resp_trailers_wire(3));
            rt.run_until_stalled();
            let t2 = poll_ready_frame(body2.as_mut().poll_frame(&mut cx));
            assert_eq!(t2.into_trailers().unwrap()["x-digest"], "sha256=ok");
            assert!(matches!(
                body2.as_mut().poll_frame(&mut cx),
                Poll::Ready(None)
            ));
            drop(body2);
            assert!(budget.accepting());
            assert_eq!(budget.state.lock().live, 0);

            // 3. Dropping an incomplete inline-tracked H2 body marks the
            //    exchange abandoned.
            let mut lease3 = expect_h2_lease(budget.reserve(None).ok().unwrap());
            let req3 = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/drop-early")
                .version(Version::HTTP_2)
                .body(lease3.submit(Empty::new()))
                .unwrap();
            let mut fut3 = pin!(conn.send_request(req3));
            assert!(rt.poll_until_stalled(fut3.as_mut()).is_pending());
            peer.push_bytes(&resp_headers_wire(5, false));
            let opened3 = poll_ready_ok(rt.poll_until_stalled(fut3.as_mut()));
            let body3 = lease3.receive::<SendMode>(ResponseBody::from_h2(opened3.body));
            drop(body3); // dropped before EOF!
            assert!(
                !budget.accepting(),
                "dropping incomplete tracked H2 body must abandon the exchange"
            );

            group.close();
            rt.block_on(group.drained());
            drop(conn);
        });
    }

    #[test]
    fn evicted_h2_budget_keeps_driver_alive_until_unread_complete_body_finishes() {
        fn complete_resp_wire(stream_id: u32, payload: &[u8]) -> Vec<u8> {
            let mut enc = Encoder::default();
            let mut block = Vec::new();
            enc.begin_block(&mut block);
            enc.encode_field(b":status", b"200", Indexing::Without, &mut block);
            let mut out = BytesMut::new();
            frame::encode_headers_block(stream_id, &block, false, 16_384, &mut out);
            frame::encode_data(stream_id, payload, true, &mut out);
            out.to_vec()
        }

        // 1. Cache eviction (`withdraw` + `close_if_unused` + dropping the last
        //    `H2Connection`) must NOT shut down the H2 driver while an unread
        //    single-read complete response body still holds its pool lease.
        FakeRuntime::enter(|rt| {
            let obs = ClosedRecorder::default();
            let (io, peer) = mock_duplex();
            let (conn, mut driver) = handshake::<FakeRuntime, _, H2Body<Empty<Bytes>>>(io, None);
            driver.set_metrics(make_metrics(&obs));
            let group = TaskGroup::default();
            let (budget, permit) = ExchangeBudget::new(
                Version::HTTP_2,
                MonoClock::for_runtime::<FakeRuntime>(),
                group.clone(),
                Some(super::H2BudgetHandle {
                    control: Arc::clone(conn.control()),
                    keep_alive: Some(conn.keep_alive()),
                }),
                NonZeroUsize::new(2).unwrap(),
                None,
                Duration::from_secs(60),
                None,
            );
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            let ActiveStreamPermit::H2(mut lease) = permit else {
                unreachable!("expected H2 permit");
            };
            let req = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/evict-race")
                .version(Version::HTTP_2)
                .body(lease.submit(Empty::new()))
                .unwrap();
            let mut fut = pin!(conn.send_request(req));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());

            peer.push_bytes(&complete_resp_wire(1, b"hello tls"));
            let Poll::Ready(Ok(opened)) = rt.poll_until_stalled(fut.as_mut()) else {
                unreachable!("expected complete response");
            };
            let mut body = Box::pin(lease.receive::<SendMode>(ResponseBody::from_h2(opened.body)));

            // Simulate `pool.evict(&key)`: withdraw eligibility, dispose cache
            // entry, and drop the last `H2Connection` handle.
            budget.withdraw();
            budget.close_if_unused();
            drop(conn);
            rt.run_until_stalled();

            assert!(
                !group.is_closing(),
                "evicted H2 connection must stay open while unread response holds its lease"
            );
            assert_eq!(
                rt.pending_tasks(),
                1,
                "H2Driver must remain alive until the unread response body finishes"
            );

            // Draining the response body releases the final lease, retires the
            // group cleanly, and drops the keep-alive without synthetic `Closed`.
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Some(Ok(frame))) = body.as_mut().poll_frame(&mut cx) else {
                unreachable!("expected data frame");
            };
            assert_eq!(frame.into_data().unwrap().as_ref(), b"hello tls");
            drop(body);
            assert!(group.is_closing());
            rt.run_until_stalled();
            rt.block_on(group.drained());
            assert!(obs.snapshot().is_empty());
        });

        // 2. Transport-side withdrawal (`withdraw_transport`, e.g. stream-ID
        //    exhaustion) while a live exchange exists keeps the driver open
        //    until that exchange finishes, then drops `H2KeepAlive` to exit.
        FakeRuntime::enter(|rt| {
            let (io, peer) = mock_duplex();
            let (conn, driver) = handshake::<FakeRuntime, _, H2Body<Empty<Bytes>>>(io, None);
            let group = TaskGroup::default();
            let (budget, permit) = ExchangeBudget::new(
                Version::HTTP_2,
                MonoClock::for_runtime::<FakeRuntime>(),
                group.clone(),
                Some(super::H2BudgetHandle {
                    control: Arc::clone(conn.control()),
                    keep_alive: Some(conn.keep_alive()),
                }),
                NonZeroUsize::new(2).unwrap(),
                None,
                Duration::from_secs(60),
                None,
            );
            FakeRuntime::spawn_send(group.track(driver).unwrap());

            peer.push_bytes(&settings_empty());
            rt.run_until_stalled();

            let ActiveStreamPermit::H2(mut lease) = permit else {
                unreachable!("expected H2 permit");
            };
            let req = Request::builder()
                .method(Method::GET)
                .uri("https://example.com/exhausted")
                .version(Version::HTTP_2)
                .body(lease.submit(Empty::new()))
                .unwrap();
            let mut fut = pin!(conn.send_request(req));
            assert!(rt.poll_until_stalled(fut.as_mut()).is_pending());
            peer.push_bytes(&complete_resp_wire(1, b"done"));
            let Poll::Ready(Ok(opened)) = rt.poll_until_stalled(fut.as_mut()) else {
                unreachable!("expected complete response");
            };
            let mut body = Box::pin(lease.receive::<SendMode>(ResponseBody::from_h2(opened.body)));

            budget.withdraw_transport();
            drop(conn);
            rt.run_until_stalled();
            assert_eq!(rt.pending_tasks(), 1);

            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(Some(Ok(frame))) = body.as_mut().poll_frame(&mut cx) else {
                unreachable!("expected data frame");
            };
            assert_eq!(frame.into_data().unwrap().as_ref(), b"done");
            drop(body);
            rt.run_until_stalled();
            assert_eq!(
                rt.pending_tasks(),
                0,
                "dropping final lease after withdraw_transport must release H2KeepAlive so driver exits"
            );
            group.close();
            rt.block_on(group.drained());
        });
    }
}
