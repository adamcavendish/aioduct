//! Client-wide facts, independent of a request or a physical connection.

use super::{EndpointIdentity, Instant, TransportKind};
use crate::{EndpointDiscoveryErrorKind, EndpointFamilies};

/// A change in a native client's managed endpoint set or its health.
///
/// The origin and sequence are local to the client and its clones. Use
/// detailed addresses and generations in traces, outside metric labels.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct EndpointEvent<'a> {
    /// Canonical scheme, host and effective port without a request path or query.
    pub origin: &'a str,
    /// Monotonically increasing number within this origin, starting at one.
    pub sequence: u64,
    /// Monotonic time when the state change was recorded.
    pub at: Instant,
    /// The transition that triggered the notification.
    pub kind: EndpointEventKind,
}

/// Changes reported to [`super::Observer::on_endpoint_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointEventKind {
    /// A lookup failed to confirm this family, including an initial lookup.
    /// Repeating the same failure is silent until the classification changes
    /// or the family recovers.
    RefreshFailed {
        /// The affected family, reported separately for A and AAAA.
        family: EndpointFamilies,
        /// The resolver failure class, without request or resolver text.
        error: EndpointDiscoveryErrorKind,
    },
    /// A failed family received a confirmed answer, including an empty answer.
    RefreshRecovered {
        /// The newly confirmed family.
        family: EndpointFamilies,
    },
    /// A new address generation entered the published view.
    MemberAdded(EndpointIdentity),
    /// This generation left the view. Existing work can continue draining.
    /// This ends any stale use or isolation for the removed generation.
    MemberRemoved(EndpointIdentity),
    /// The first claim after all sources for this member became stale.
    /// A claim can still fail before sending the HTTP request.
    StaleStarted(EndpointIdentity),
    /// At least one source for a member used while stale is fresh again.
    FreshAgain(EndpointIdentity),
    /// A transport entered passive isolation for this generation.
    Isolated {
        /// The affected generation.
        endpoint: EndpointIdentity,
        /// TCP covers HTTP/1 and HTTP/2. QUIC covers HTTP/3.
        transport: TransportKind,
        /// Why the client stopped admitting new claims.
        reason: EndpointIsolationReason,
    },
    /// A successful recovery restored this transport for the generation.
    Recovered {
        /// The affected generation.
        endpoint: EndpointIdentity,
        /// The transport that recovered.
        transport: TransportKind,
    },
}

/// Why a client passively isolated a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointIsolationReason {
    /// Consecutive transport setup failures.
    Transport,
    /// Server identity verification failed.
    Identity,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::{EndpointEvents, EndpointNotification, EndpointSubscription};

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Weak};
    use std::thread;

    use super::{EndpointEvent, EndpointEventKind, Instant};
    use crate::observer::{Interest, Observer, TimingPrecision};

    // Erase only the callback. A parked driver or a draining connection must
    // not keep the observer or the engine alive.
    trait EndpointSink: Send + Sync {
        fn emit(&self, event: &EndpointEvent<'_>);
    }

    impl<O: Observer> EndpointSink for O {
        fn emit(&self, event: &EndpointEvent<'_>) {
            self.on_endpoint_event(event);
        }
    }

    #[derive(Clone)]
    pub(crate) struct EndpointSubscription {
        sink: Weak<dyn EndpointSink>,
        precision: TimingPrecision,
    }

    impl EndpointSubscription {
        pub(crate) fn new<O: Observer>(
            observer: &Arc<O>,
            precision: TimingPrecision,
        ) -> Option<Self> {
            if observer
                .endpoint_interest()
                .contains(Interest::ENDPOINT_DISCOVERY)
            {
                let sink = Arc::downgrade(observer);
                Some(Self { sink, precision })
            } else {
                None
            }
        }
    }

    /// Shared by the discovery and pool owners of one observed origin.
    pub(crate) struct EndpointEvents {
        subscription: EndpointSubscription,
        origin: String,
        sequence: AtomicU64,
    }

    impl EndpointEvents {
        pub(crate) fn new(subscription: EndpointSubscription, origin: String) -> Self {
            Self {
                subscription,
                origin,
                sequence: AtomicU64::new(1),
            }
        }

        // Capture ordering under the owning lock. Only invoke user code after
        // the caller has released every internal lock.
        pub(crate) fn record(self: &Arc<Self>, kind: EndpointEventKind) -> EndpointNotification {
            EndpointNotification {
                events: self.clone(),
                sequence: self.sequence.fetch_add(1, Ordering::Relaxed),
                at: self.subscription.precision.now(),
                kind,
            }
        }
    }

    pub(crate) struct EndpointNotification {
        events: Arc<EndpointEvents>,
        sequence: u64,
        at: Instant,
        kind: EndpointEventKind,
    }

    impl EndpointNotification {
        pub(crate) fn deliver(self) {
            if let Some(sink) = self.events.subscription.sink.upgrade() {
                let event = EndpointEvent {
                    origin: &self.events.origin,
                    sequence: self.sequence,
                    at: self.at,
                    kind: self.kind,
                };
                // A timed-out setup can report isolation from its destructor.
                // Preserve an existing unwind if user code also panics.
                if thread::panicking() {
                    let _ = catch_unwind(AssertUnwindSafe(|| sink.emit(&event)));
                } else {
                    sink.emit(&event);
                }
            }
        }
    }
}

#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
pub(crate) use tests::EndpointRecorder;

#[cfg(all(
    test,
    not(target_arch = "wasm32"),
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
mod tests {
    use std::sync::Arc;

    use parking_lot::Mutex;

    use super::{EndpointEvent, EndpointEventKind};
    use crate::observer::{
        Interest, NoopConnectionObservation, NoopRequestObservation, Observer, RequestInfo,
    };

    #[derive(Clone, Default)]
    pub(crate) struct EndpointRecorder {
        events: Arc<Mutex<Vec<EndpointEventKind>>>,
        check: Option<Arc<dyn Fn() + Send + Sync>>,
    }

    impl EndpointRecorder {
        pub(crate) fn checking(check: impl Fn() + Send + Sync + 'static) -> Self {
            Self {
                check: Some(Arc::new(check)),
                ..Self::default()
            }
        }

        pub(crate) fn take(&self) -> Vec<EndpointEventKind> {
            std::mem::take(&mut *self.events.lock())
        }
    }

    impl Observer for EndpointRecorder {
        type Context = ();
        type Observation = NoopRequestObservation;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
            (Interest::EMPTY, NoopRequestObservation)
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn endpoint_interest(&self) -> Interest {
            Interest::ENDPOINT_DISCOVERY
        }

        fn on_endpoint_event(&self, event: &EndpointEvent<'_>) {
            if let Some(check) = &self.check {
                check();
            }
            self.events.lock().push(event.kind);
        }
    }
}
