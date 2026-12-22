use std::sync::Arc;

use crate::body::{BodyEnd, BodyObserver, ObservationHandle};
use crate::error::AioductError;
use crate::observer::{Interest, ResponseSseEvent, SseStatisticsSnapshot};

struct SseObservation {
    receiver: Arc<dyn BodyObserver>,
    // Allocated only for the statistics interest, never stored inline on all streams.
    statistics: Option<Box<SseStatisticsSnapshot>>,
    active: bool,
}

impl SseObservation {
    fn new(receiver: Arc<dyn BodyObserver>) -> Self {
        let statistics = receiver
            .sse_interest()
            .contains(Interest::SSE_STATISTICS)
            .then(|| Box::new(SseStatisticsSnapshot::default()));
        Self {
            receiver,
            statistics,
            active: true,
        }
    }

    fn end(&mut self) {
        if std::mem::replace(&mut self.active, false) {
            self.receiver.on_response_sse(ResponseSseEvent::Ended {
                statistics: self.statistics.as_deref(),
            });
        }
    }
}

impl Drop for SseObservation {
    fn drop(&mut self) {
        if std::mem::replace(&mut self.active, false) {
            self.receiver.on_response_sse(ResponseSseEvent::Abandoned {
                statistics: self.statistics.as_deref(),
            });
        }
    }
}

/// Linear HTTP responsibility and independent SSE state share only the receiver.
/// This lives in the SSE wrapper, not in its inner response body carrier.
pub(super) struct SseContinuation {
    http: Option<ObservationHandle>,
    sse: Option<SseObservation>,
}

impl SseContinuation {
    pub(super) fn from_owner(owner: ObservationHandle) -> Option<Box<Self>> {
        let receiver = owner.sse_receiver();
        let http = (!owner.is_terminal()).then_some(owner);
        if http.is_none() && receiver.is_none() {
            return None;
        }
        if let Some(receiver) = &receiver {
            receiver.on_response_sse(ResponseSseEvent::Started);
        }
        let sse = receiver.map(SseObservation::new);
        Some(Box::new(Self { http, sse }))
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn with_statistics_for_test(statistics: SseStatisticsSnapshot) -> Box<Self> {
        struct NoopObserver;
        impl BodyObserver for NoopObserver {
            fn on_body_end(&self, _: BodyEnd) {}
        }
        Box::new(Self {
            http: None,
            sse: Some(SseObservation {
                receiver: Arc::new(NoopObserver),
                statistics: Some(Box::new(statistics)),
                active: true,
            }),
        })
    }

    pub(super) fn statistics(&mut self) -> Option<&mut SseStatisticsSnapshot> {
        self.sse.as_mut()?.statistics.as_deref_mut()
    }

    pub(super) fn observes_body(&self) -> bool {
        self.http.is_some()
    }

    pub(super) fn body_complete(&mut self) {
        if let Some(http) = self.http.take() {
            http.finish(BodyEnd::Complete);
        }
    }

    pub(super) fn body_error(&mut self, error: &AioductError) {
        if let Some(http) = self.http.take() {
            http.fail(error);
        }
    }

    pub(super) fn error(&self, error: &AioductError) {
        if let Some(sse) = self.sse.as_ref() {
            sse.receiver.on_response_sse(ResponseSseEvent::Error {
                error,
                statistics: sse.statistics.as_deref(),
            });
        }
    }

    pub(super) fn end(slot: &mut Option<Box<Self>>) {
        if let Some(sse) = slot
            .as_mut()
            .and_then(|continuation| continuation.sse.as_mut())
        {
            sse.end();
        }
        // Both actual lifecycles have ended. No subsequent next()/drop needs
        // the receiver or the selected statistics allocation.
        slot.take();
    }
}

#[cfg(test)]
mod tests;
