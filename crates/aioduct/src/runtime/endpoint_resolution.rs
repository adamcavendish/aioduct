pub(crate) mod evidence;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use futures_util::stream;
use pin_project_lite::pin_project;

use super::time::SleepUntilMono;
use super::{EndpointPlan, RuntimeCompletion};
use crate::AioductError;
use crate::clock::MonoClock;
use crate::core::time::MonoTime;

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
    pub(super) struct LimitedStream<R: RuntimeCompletion, S> {
        clock: MonoClock,
        end: MonoTime,
        delivered: bool,
        #[pin]
        answers: Option<S>,
        #[pin]
        timer: Option<SleepUntilMono<R>>,
    }
}

impl<R: RuntimeCompletion, S> LimitedStream<R, S> {
    pub(super) fn new(clock: MonoClock, end: MonoTime, answers: S) -> Self {
        clock.assert_runtime::<R>();
        Self {
            clock,
            end,
            delivered: false,
            answers: Some(answers),
            timer: None,
        }
    }
}

impl<R, S> Stream for LimitedStream<R, S>
where
    R: RuntimeCompletion,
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
                Poll::Pending => {
                    if this.timer.is_none() {
                        this.timer.set(Some(this.clock.sleep_until::<R>(*this.end)));
                    }
                    if this
                        .timer
                        .as_mut()
                        .as_pin_mut()
                        .is_none_or(|timer| timer.poll(cx).is_pending())
                    {
                        return Poll::Pending;
                    }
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
    let timeout = query.timeout;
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
            ttl: None,
        })
    };
    EndpointPlan::from_stream(stream::once(answer)).with_timeout(timeout)
}

#[cfg(test)]
mod tests;
