pub(crate) mod evidence;

use std::any::TypeId;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use futures_core::Stream;
use futures_util::stream;
use pin_project_lite::pin_project;

use super::{EndpointPlan, RuntimeCompletion};
use crate::AioductError;

pub(super) use crate::endpoint_discovery::types::ResolutionBranch;
pub use crate::endpoint_discovery::types::{
    EndpointAnswer, EndpointFamilies, EndpointOutcome, EndpointQuery, EndpointScope,
    EndpointSelection, EndpointView,
};

/// Results from a single endpoint discovery query.
///
/// A resolver may report complete address sets by family as they arrive.
/// Each family has at most one outcome per scope in a round. A replacement
/// must cover its entire scope before the caller adopts any of its addresses.
/// Use the outer error for a lookup that failed without a scope. A failure
/// with known family and scope is reported as [`EndpointOutcome::Failed`].
/// Finishing the stream or dropping it conveys no evidence about missing
/// answers. Dropping the stream can leave an OS lookup running. Its caller
/// must track the actual completion separately when limiting outstanding work.
pub type EndpointAnswers =
    Pin<Box<dyn Stream<Item = Result<EndpointAnswer, AioductError>> + Send + 'static>>;

pin_project! {
    pub(super) struct LimitedStream<Cl: Clock, S> {
        clock: Cl,
        end: Instant,
        delivered: bool,
        #[pin]
        answers: Option<S>,
        #[pin]
        timer: Option<Cl::Sleep>,
    }
}

impl<Cl: Clock, S> LimitedStream<Cl, S> {
    pub(super) fn new(clock: Cl, end: Instant, answers: S) -> Self {
        Self {
            clock,
            end,
            delivered: false,
            answers: Some(answers),
            timer: None,
        }
    }
}

impl<Cl, S> Stream for LimitedStream<Cl, S>
where
    Cl: Clock,
    S: Stream<Item = Result<EndpointAnswer, AioductError>>,
{
    type Item = Result<EndpointAnswer, AioductError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        let Some(answers) = this.answers.as_mut().as_pin_mut() else {
            return Poll::Ready(None);
        };
        // Also check after polling: a ready result can cross the deadline
        // without the timer ever having registered a waker.
        let mut expired = true;
        if this.clock.now() < *this.end {
            match answers.poll_next(cx) {
                Poll::Ready(Some(item)) if this.clock.now() < *this.end => {
                    *this.delivered = true;
                    return Poll::Ready(Some(item));
                }
                Poll::Ready(None) => expired = false,
                Poll::Pending
                    if poll_until(*this.clock, *this.end, this.timer.as_mut(), cx).is_pending() =>
                {
                    return Poll::Pending;
                }
                _ => {}
            }
        }
        this.answers.set(None);
        this.timer.set(None);
        // An optional replacement timing out cannot invalidate an answer
        // already delivered. Omitted families remain unknown.
        Poll::Ready((expired && !*this.delivered).then_some(Err(AioductError::Timeout)))
    }
}

// The deadline and the primary's head start use the same monotonic clock.
pub(super) trait Clock: Copy + Unpin + 'static {
    type Mode: crate::mode::ExecutionMode;
    type Sleep: Future + 'static;

    fn now(self) -> Instant;

    #[must_use = "the deadline cannot wake the caller unless the timer is polled"]
    fn until(self, end: Instant) -> Self::Sleep;

    #[cfg_attr(not(feature = "dns"), allow(dead_code))]
    fn runtime_type_id(self) -> TypeId {
        TypeId::of::<Self>()
    }
}

pub(super) fn poll_until<Cl: Clock>(
    clock: Cl,
    end: Instant,
    mut timer: Pin<&mut Option<Cl::Sleep>>,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let mut rearmed = false;
    loop {
        if clock.now() >= end {
            timer.set(None);
            return Poll::Ready(());
        }
        if timer.is_none() {
            timer.set(Some(clock.until(end)));
        }
        if let Some(sleep) = timer.as_mut().as_pin_mut() {
            if sleep.poll(cx).is_pending() {
                return Poll::Pending;
            }
            timer.set(None);
            if clock.now() >= end {
                return Poll::Ready(());
            }
            if rearmed {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            rearmed = true;
        }
    }
}

pin_project! {
    /// Sleep until an absolute monotonic instant on runtime `R`, re-arming if
    /// `R::sleep` wakes early before `end`.
    pub(super) struct SleepUntil<R: RuntimeCompletion> {
        end: Instant,
        #[pin]
        sleep: Option<R::Sleep>,
    }
}

impl<R: RuntimeCompletion> SleepUntil<R> {
    pub(super) fn new(end: Instant) -> Self {
        Self { end, sleep: None }
    }
}

impl<R: RuntimeCompletion> Future for SleepUntil<R> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        poll_until(RuntimeClock::<R>::new(), *this.end, this.sleep, cx)
    }
}

pub(super) struct RuntimeClock<R>(PhantomData<fn() -> R>);

impl<R> Copy for RuntimeClock<R> {}

impl<R> Clone for RuntimeClock<R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: RuntimeCompletion> RuntimeClock<R> {
    pub(super) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<R: RuntimeCompletion> Clock for RuntimeClock<R> {
    type Mode = R::Mode;
    type Sleep = R::Sleep;

    fn now(self) -> Instant {
        Instant::now()
    }

    fn until(self, end: Instant) -> Self::Sleep {
        R::sleep(end.saturating_duration_since(Instant::now()))
    }

    fn runtime_type_id(self) -> TypeId {
        TypeId::of::<R>()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmptyListPolicy {
    /// Static overrides may deliberately declare an empty address set.
    AuthoritativeEmpty,
    /// OS lookups cannot prove a negative answer; an empty post-filter address
    /// list is an opaque failure.
    OpaqueError,
}

pub(super) fn static_list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
) -> EndpointPlan {
    list_answers(lookup, query, EmptyListPolicy::AuthoritativeEmpty)
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
pub(super) fn system_list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
) -> EndpointPlan {
    list_answers(lookup, query, EmptyListPolicy::OpaqueError)
}

fn list_answers(
    lookup: impl Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'static,
    query: EndpointQuery,
    empty_policy: EmptyListPolicy,
) -> EndpointPlan {
    let deadline = query.deadline;
    let answer = async move {
        let requested = EndpointFamilies::from_policy(query.address_family);
        let mut scope = EndpointScope {
            fqdn: None,
            view: EndpointView::default(),
            families: requested,
        };
        if let Some(current) = query.selection.scope() {
            if current.view == scope.view && current.fqdn.is_none() {
                scope.families = current.families;
            } else if query.selection.is_pinned() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "unavailable pinned scope",
                )
                .into());
            }
        }
        let families = if requested == EndpointFamilies::Both {
            scope.families
        } else {
            requested
        };
        if !scope.families.contains(families) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "incompatible address families",
            )
            .into());
        }
        let mut addresses = lookup.await?;
        families.filter_addresses(&mut addresses, scope.families, EndpointFamilies::Both);
        if addresses.is_empty() && empty_policy == EmptyListPolicy::OpaqueError {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no addresses matched the requested address family",
            )
            .into());
        }
        Ok(EndpointAnswer {
            scope,
            families,
            outcome: EndpointOutcome::Addresses(addresses),
            valid_until: None,
        })
    };
    EndpointPlan::from_stream(stream::once(answer)).with_deadline(deadline)
}

#[cfg(test)]
mod tests;
