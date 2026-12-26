use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Uri, Version};

use super::{
    AttemptEvent, ConnectionAcquisitionEvent, ConnectionAssociation, ConnectionObservationEvent,
    ConnectionObservationOwner, DialAssociation, Instant, Interest, Observer, RequestFinish,
    RequestFinishReason, RequestInfo, RequestObservation, RequestStart, ResponseDisposition,
    ResponseHeaders, ResponseInfo, RetryReason, TimingPrecision, original_data,
};
use crate::body::{BodyEnd, BodyObserver, ObservationHandle};
use crate::error::AioductError;
use crate::mode::ExecutionMode;
use crate::response::{Response, ResponseBody};

/// The request continuation kept by the execution pipeline.
///
/// This is deliberately erased before it reaches a response body. The
/// public response type therefore remains independent of the configured
/// observer and of its associated observation type.
pub(crate) struct RequestObservationHandle {
    inner: Arc<ObservationInner>,
    owner: Option<ObservationHandle>,
}

#[derive(Clone, Default)]
pub(crate) struct RequestAttemptCounter {
    total: Arc<AtomicU64>,
    interest: Interest,
}

impl RequestAttemptCounter {
    fn new(interest: Interest) -> Self {
        Self {
            total: Arc::new(AtomicU64::new(0)),
            interest,
        }
    }

    pub(crate) fn interest(&self) -> Interest {
        self.interest
    }

    pub(crate) fn started(&self) -> u64 {
        let mut current = self.total.load(Ordering::Relaxed);
        loop {
            if current == u64::MAX {
                return current;
            }
            match self.total.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return current + 1,
                Err(observed) => current = observed,
            }
        }
    }

    fn value(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub(crate) fn current(&self) -> u64 {
        self.value()
    }
}

struct ObservationInner {
    observation: Box<dyn RequestObservation>,
    interest: Interest,
    precision: TimingPrecision,
    response: Mutex<Option<ResponseInfo>>,
    attempt_count: Option<RequestAttemptCounter>,
    original_data: Mutex<Option<Arc<AtomicU64>>>,
    finished: AtomicBool,
    failed_attempt: AtomicU64,
}

#[derive(Clone)]
pub(crate) struct AttemptObserver(Arc<ObservationInner>);

/// Sequential establishment phases owned outside a timed child future.
/// Dropping that child on timeout must not turn a real error into cancellation.
pub(crate) struct AcquisitionPhases<'a> {
    observer: Option<&'a AttemptObserver>,
    active: Option<AcquisitionPhaseScope<'a>>,
}

impl<'a> AcquisitionPhases<'a> {
    pub(crate) fn new(observer: Option<&'a AttemptObserver>) -> Self {
        Self {
            observer,
            active: None,
        }
    }

    pub(crate) fn start(&mut self, phase: super::ConnectionAcquisitionPhase) {
        debug_assert!(
            self.active.is_none(),
            "previous acquisition phase is still active"
        );
        self.active = self
            .observer
            .and_then(|observer| observer.acquisition_scope(phase));
    }

    pub(crate) fn complete(&mut self) {
        if let Some(mut scope) = self.active.take() {
            scope.complete();
        }
    }

    pub(crate) fn finish(&mut self, error: Option<&AioductError>) {
        if let Some(mut scope) = self.active.take() {
            if let Some(error) = error {
                scope.failed(error);
            } else {
                scope.complete();
            }
        }
    }
}

pub(crate) struct AcquisitionPhaseScope<'a> {
    observer: &'a AttemptObserver,
    phase: super::ConnectionAcquisitionPhase,
    attempt: u64,
    completed: bool,
}

impl AcquisitionPhaseScope<'_> {
    pub(crate) fn complete(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer
                .emit_acquisition(&ConnectionAcquisitionEvent::PhaseCompleted {
                    attempt: self.attempt,
                    phase: self.phase,
                    at: self.observer.now(),
                });
        }
    }

    pub(crate) fn result<U>(&mut self, result: &Result<U, AioductError>) {
        match result {
            Ok(_) => self.complete(),
            Err(error) => self.failed(error),
        }
    }

    pub(crate) fn failed(&mut self, error: &AioductError) {
        if !self.completed {
            self.completed = true;
            self.observer
                .emit_acquisition(&ConnectionAcquisitionEvent::Failed {
                    attempt: self.attempt,
                    phase: self.phase,
                    error,
                    at: self.observer.now(),
                });
        }
    }
}

impl Drop for AcquisitionPhaseScope<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer
                .emit_acquisition(&ConnectionAcquisitionEvent::Cancelled {
                    attempt: self.attempt,
                    phase: self.phase,
                    at: self.observer.now(),
                });
        }
    }
}

pub(crate) struct AttemptBackoff<'a> {
    observer: &'a AttemptObserver,
    attempt: u64,
    delay: Duration,
    completed: bool,
}

pub(crate) struct RateLimitAdmission<'a> {
    observer: &'a AttemptObserver,
    attempt: u64,
    admitted: bool,
}

impl RateLimitAdmission<'_> {
    pub(crate) fn admitted(mut self) {
        self.admitted = true;
        self.observer.emit_attempt(&AttemptEvent::RateLimit {
            attempt: self.attempt,
            state: super::RateLimitState::Admitted,
            at: self.observer.now(),
        });
    }
}

impl Drop for RateLimitAdmission<'_> {
    fn drop(&mut self) {
        if !self.admitted {
            self.admitted = true;
            self.observer.emit_attempt(&AttemptEvent::RateLimit {
                attempt: self.attempt,
                state: super::RateLimitState::Cancelled,
                at: self.observer.now(),
            });
        }
    }
}

impl AttemptBackoff<'_> {
    pub(crate) fn complete(mut self) {
        self.completed = true;
        self.observer.emit_attempt(&AttemptEvent::Backoff {
            attempt: self.attempt,
            delay: self.delay,
            state: super::BackoffState::Completed,
            at: self.observer.now(),
        });
    }
}

impl Drop for AttemptBackoff<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer.emit_attempt(&AttemptEvent::Backoff {
                attempt: self.attempt,
                delay: self.delay,
                state: super::BackoffState::Cancelled,
                at: self.observer.now(),
            });
        }
    }
}

pub(crate) struct AttemptCleanup<'a> {
    observer: &'a AttemptObserver,
    attempt: u64,
    completed: bool,
}

impl AttemptCleanup<'_> {
    pub(crate) fn finish(mut self, state: super::CleanupState<'_>, bytes: Option<u64>) {
        self.completed = true;
        self.observer.emit_attempt(&AttemptEvent::Cleanup {
            attempt: self.attempt,
            state,
            bytes,
            at: self.observer.now(),
        });
    }

    pub(crate) fn drained(self, result: &Result<u64, AioductError>) {
        match result {
            Ok(bytes) => self.finish(super::CleanupState::Drained, Some(*bytes)),
            Err(error) => self.finish(super::CleanupState::Failed { error }, None),
        }
    }
}

impl Drop for AttemptCleanup<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer.emit_attempt(&AttemptEvent::Cleanup {
                attempt: self.attempt,
                state: super::CleanupState::Stopped,
                bytes: None,
                at: self.observer.now(),
            });
        }
    }
}

impl AttemptObserver {
    #[inline]
    fn now(&self) -> Instant {
        self.0.now()
    }

    fn emit_attempt(&self, event: &AttemptEvent<'_>) {
        self.0.on_attempt(event);
    }

    fn emit_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
        self.0.observation.on_connection_acquisition(event);
    }

    /// Join the two independent observations before opening any candidates.
    /// Neither owner retains the other, even if a connection outlives its request.
    pub(crate) fn link_dial(&self, owner: &ConnectionObservationOwner) {
        if self.acquisition_enabled()
            && owner
                .interest()
                .contains(Interest::CONNECTION_ESTABLISHMENT)
        {
            static NEXT_DIAL: AtomicU64 = AtomicU64::new(1);
            let dial = DialAssociation(NEXT_DIAL.fetch_add(1, Ordering::Relaxed));
            let at = self.now();
            self.emit_acquisition(&ConnectionAcquisitionEvent::DialLinked {
                attempt: self.current_attempt(),
                dial,
                at,
            });
            let owner_at = if self.0.precision == owner.precision() {
                at
            } else {
                owner.now()
            };
            owner.emit(&ConnectionObservationEvent::DialLinked { dial, at: owner_at });
        }
    }

    pub(crate) fn transport_retry(&self, error: &AioductError, reason: RetryReason<'_>) {
        if self.0.interest.contains(Interest::ATTEMPT) {
            let attempt = self.current_attempt();
            self.failed(attempt, error);
            self.retry_scheduled(attempt, attempt.saturating_add(1), reason);
        }
    }

    pub(crate) fn rate_limit(&self) -> Option<RateLimitAdmission<'_>> {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return None;
        }
        let attempt = self.current_attempt();
        self.emit_attempt(&AttemptEvent::RateLimit {
            attempt,
            state: super::RateLimitState::Started,
            at: self.now(),
        });
        Some(RateLimitAdmission {
            observer: self,
            attempt,
            admitted: false,
        })
    }

    pub(crate) fn acquisition_scope(
        &self,
        phase: super::ConnectionAcquisitionPhase,
    ) -> Option<AcquisitionPhaseScope<'_>> {
        if !self.acquisition_enabled() {
            return None;
        }
        self.acquisition_started(phase);
        Some(AcquisitionPhaseScope {
            observer: self,
            phase,
            attempt: self.current_attempt(),
            completed: false,
        })
    }

    pub(crate) fn backoff(&self, delay: Duration) -> Option<AttemptBackoff<'_>> {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return None;
        }
        let attempt = self.current_attempt();
        self.emit_attempt(&AttemptEvent::Backoff {
            attempt,
            delay,
            state: super::BackoffState::Started,
            at: self.now(),
        });
        Some(AttemptBackoff {
            observer: self,
            attempt,
            delay,
            completed: false,
        })
    }

    pub(crate) fn cleanup(&self, attempt: u64) -> Option<AttemptCleanup<'_>> {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return None;
        }
        self.emit_attempt(&AttemptEvent::CleanupStarted {
            attempt,
            at: self.now(),
        });
        Some(AttemptCleanup {
            observer: self,
            attempt,
            completed: false,
        })
    }

    pub(crate) fn request_body_enabled(&self) -> bool {
        self.0.interest.contains(Interest::REQUEST_BODY)
    }

    pub(crate) fn acquisition_enabled(&self) -> bool {
        self.0.interest.contains(Interest::CONNECTION_ACQUISITION)
    }

    pub(crate) fn started(&self, attempt: u64, method: &Method, uri: &Uri) {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return;
        }
        self.0.on_attempt(&AttemptEvent::Started {
            attempt,
            method,
            uri,
            at: self.now(),
        });
    }

    pub(crate) fn response_disposition(
        &self,
        attempt: u64,
        response: ResponseInfo,
        disposition: ResponseDisposition,
    ) {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return;
        }
        self.0.on_attempt(&AttemptEvent::ResponseDisposition {
            attempt,
            disposition,
            response,
            at: self.now(),
        });
    }

    pub(crate) fn retry_scheduled(&self, attempt: u64, next_attempt: u64, reason: RetryReason<'_>) {
        if !self.0.interest.contains(Interest::ATTEMPT) {
            return;
        }
        self.0.on_attempt(&AttemptEvent::RetryScheduled {
            attempt,
            next_attempt,
            reason,
            at: self.now(),
        });
    }

    pub(crate) fn failed(&self, attempt: u64, error: &AioductError) {
        if !self.0.interest.contains(Interest::ATTEMPT)
            || attempt == 0
            || self.0.failed_attempt.fetch_max(attempt, Ordering::Relaxed) >= attempt
        {
            return;
        }
        self.0.on_attempt(&AttemptEvent::Failed {
            attempt,
            error,
            at: self.now(),
        });
    }

    pub(crate) fn request_body_ended(&self, attempt: u64, bytes: u64) {
        if self.0.interest.contains(Interest::REQUEST_BODY) {
            self.0
                .observation
                .on_request_body(&super::RequestBodyEvent::Ended {
                    attempt,
                    bytes: Some(bytes),
                    at: self.now(),
                });
        }
    }

    pub(crate) fn request_body_failed(&self, attempt: u64, error: &AioductError) {
        if self.0.interest.contains(Interest::REQUEST_BODY) {
            self.0
                .observation
                .on_request_body(&super::RequestBodyEvent::Failed {
                    attempt,
                    error,
                    at: self.now(),
                });
        }
    }

    pub(crate) fn current_attempt(&self) -> u64 {
        self.0
            .attempt_count
            .as_ref()
            .map_or(0, RequestAttemptCounter::current)
    }

    pub(crate) fn observe_headers(&self, response: ResponseInfo) {
        self.0.observe_headers(response);
    }

    pub(crate) fn acquisition_started(&self, phase: super::ConnectionAcquisitionPhase) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &ConnectionAcquisitionEvent::PhaseStarted {
                    attempt: self.current_attempt(),
                    phase,
                    at: self.now(),
                },
            );
        }
    }

    pub(crate) fn pool_lookup(&self, result: super::PoolLookupResult) {
        if self.acquisition_enabled() {
            self.0
                .observation
                .on_connection_acquisition(&ConnectionAcquisitionEvent::PoolLookup {
                    attempt: self.current_attempt(),
                    result,
                    at: self.now(),
                });
        }
    }

    pub(crate) fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &ConnectionAcquisitionEvent::PhaseCompleted {
                    attempt: self.current_attempt(),
                    phase,
                    at: self.now(),
                },
            );
        }
    }

    pub(crate) fn acquisition_skipped(
        &self,
        phase: super::ConnectionAcquisitionPhase,
        reason: super::PhaseSkipReason,
    ) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &ConnectionAcquisitionEvent::PhaseSkipped {
                    attempt: self.current_attempt(),
                    phase,
                    reason,
                },
            );
        }
    }

    pub(crate) fn acquisition_acquired(
        &self,
        resource: super::ConnectionAcquisitionResource,
        connection: ConnectionAssociation,
        version: Version,
        endpoint: Option<super::EndpointIdentity>,
        reused: bool,
    ) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &ConnectionAcquisitionEvent::ConnectionAcquired {
                    attempt: self.current_attempt(),
                    resource,
                    connection,
                    version,
                    endpoint,
                    reused,
                    at: self.now(),
                },
            );
        }
    }
}

impl ObservationInner {
    #[inline]
    fn now(&self) -> Instant {
        self.precision.now()
    }

    fn on_attempt(&self, event: &AttemptEvent<'_>) {
        if self.interest.contains(Interest::ATTEMPT) {
            self.observation.on_attempt(event);
        }
    }

    fn has_response(&self) -> bool {
        self.response
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }

    fn claim_finish(&self) -> bool {
        !self.finished.swap(true, Ordering::AcqRel)
    }

    fn emit_finish(&self, reason: RequestFinishReason<'_>) {
        if !self.interest.contains(Interest::REQUEST_FINISH) {
            return;
        }
        let response = *self
            .response
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let original_data_bytes = self
            .original_data
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|bytes| bytes.load(Ordering::Relaxed));
        self.observation.on_request_finish(&RequestFinish {
            reason,
            response,
            attempt_count: self
                .attempt_count
                .as_ref()
                .map_or(0, RequestAttemptCounter::value),
            original_data_bytes,
            at: self.now(),
        });
    }

    fn finish(&self, reason: RequestFinishReason<'_>) {
        if !self.claim_finish() {
            return;
        }
        self.emit_finish(reason);
    }

    fn observe_headers(&self, response: ResponseInfo) {
        *self
            .response
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(response);
        if self.interest.contains(Interest::RESPONSE_HEADERS) {
            self.observation.on_response_headers(&ResponseHeaders {
                response,
                at: self.now(),
            });
        }
    }
}

impl BodyObserver for ObservationInner {
    fn on_response_body(&self, event: &super::ResponseBodyEvent<'_>) {
        if self.interest.contains(Interest::RESPONSE_BODY) {
            self.observation.on_response_body(event);
        }
    }

    fn on_response_channel_handoff(&self, event: &super::ResponseChannelHandoffEvent<'_>) {
        self.observation.on_response_channel_handoff(event);
    }

    fn on_channel_io(&self, event: &super::ChannelIoEvent<'_>) {
        self.observation.on_channel_io(event);
    }

    fn sse_interest(&self) -> Interest {
        self.interest
    }

    fn timing_precision(&self) -> TimingPrecision {
        self.precision
    }

    fn on_response_sse(&self, event: super::ResponseSseEvent<'_>) {
        self.observation.on_response_sse(event);
    }

    fn on_body_end(&self, end: crate::body::BodyEnd) {
        // The execution-side owner also exists before response selection. Its
        // drop is not a caller abandoning a returned response body.
        if !self.has_response() || !self.claim_finish() {
            return;
        }
        let emit_body = self.interest.contains(Interest::RESPONSE_BODY);
        let finish_reason = match end {
            crate::body::BodyEnd::Complete => {
                if emit_body {
                    self.on_response_body(&super::ResponseBodyEvent::Ended { at: self.now() });
                }
                RequestFinishReason::Ended
            }
            crate::body::BodyEnd::Abandoned => {
                if emit_body {
                    self.on_response_body(&super::ResponseBodyEvent::Abandoned { at: self.now() });
                }
                RequestFinishReason::ConsumerAbandoned
            }
            crate::body::BodyEnd::HandedOff => {
                if emit_body {
                    self.on_response_body(&super::ResponseBodyEvent::HandedOff { at: self.now() });
                }
                RequestFinishReason::HandedOff
            }
            crate::body::BodyEnd::Error => return,
        };
        self.emit_finish(finish_reason);
    }

    fn on_body_error(&self, error: &AioductError) {
        if !self.has_response() || !self.claim_finish() {
            return;
        }
        if self.interest.contains(Interest::RESPONSE_BODY) {
            let event = super::ResponseBodyEvent::Failed {
                error,
                at: self.now(),
            };
            self.on_response_body(&event);
        }
        self.emit_finish(RequestFinishReason::Failed { error });
    }
}

impl RequestObservationHandle {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn new<O: Observer>(
        observer: &O,
        request: RequestInfo<'_>,
        context: Option<O::Context>,
    ) -> Option<Self> {
        Self::new_with_precision(observer, observer.timing_precision(), request, context)
    }

    pub(crate) fn new_with_precision<O: Observer>(
        observer: &O,
        precision: TimingPrecision,
        request: RequestInfo<'_>,
        context: Option<O::Context>,
    ) -> Option<Self> {
        let (interest, observation) = observer.begin(request, context);
        let interest = interest.with_dependencies();
        if interest.is_empty() {
            return None;
        }
        let inner = Arc::new(ObservationInner {
            observation: Box::new(observation),
            interest,
            precision,
            response: Mutex::new(None),
            attempt_count: interest
                .intersects(
                    Interest::REQUEST_FINISH
                        | Interest::ATTEMPT
                        | Interest::CONNECTION_ACQUISITION
                        | Interest::REQUEST_BODY
                        | Interest::RESPONSE_CHANNEL_HANDOFF
                        | Interest::CHANNEL_LIFECYCLE,
                )
                .then(|| RequestAttemptCounter::new(interest)),
            original_data: Mutex::new(None),
            finished: AtomicBool::new(false),
            failed_attempt: AtomicU64::new(0),
        });
        if interest.contains(Interest::REQUEST_START) {
            inner.observation.on_request_start(&RequestStart {
                method: request.method,
                initial_uri: request.initial_uri,
                at: inner.now(),
            });
        }
        let owner = interest
            .intersects(
                Interest::RESPONSE_BODY
                    .union(Interest::REQUEST_FINISH)
                    .union(Interest::SSE_LIFECYCLE)
                    .union(Interest::RESPONSE_CHANNEL_HANDOFF)
                    .union(Interest::CHANNEL_LIFECYCLE),
            )
            .then(|| ObservationHandle::new(inner.clone()));
        Some(Self { inner, owner })
    }

    pub(crate) fn attempt_counter(&self) -> Option<RequestAttemptCounter> {
        self.inner.attempt_count.clone()
    }

    pub(crate) fn attempt_observer(&self) -> Option<AttemptObserver> {
        self.inner
            .interest
            .intersects(
                Interest::ATTEMPT | Interest::CONNECTION_ACQUISITION | Interest::REQUEST_BODY,
            )
            .then(|| AttemptObserver(self.inner.clone()))
    }

    pub(crate) fn response_observer(&self) -> AttemptObserver {
        AttemptObserver(self.inner.clone())
    }

    pub(crate) fn observe_headers(&self, response: ResponseInfo) {
        self.inner.observe_headers(response);
    }

    pub(crate) fn count_original_data<M: ExecutionMode>(
        &self,
        response: Response<ResponseBody<M>>,
    ) -> Response<ResponseBody<M>> {
        if !self.inner.interest.contains(Interest::RESPONSE_BODY_BYTES) {
            return response;
        }
        let snapshot = Arc::new(AtomicU64::new(0));
        *self
            .inner
            .original_data
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(snapshot.clone());
        response.map_body(|body| {
            let (body, owner) = body.into_parts();
            ResponseBody::<M>::with_owner(
                M::box_original_data(original_data::OriginalDataBody::new(body, snapshot)),
                owner,
            )
        })
    }

    pub(crate) fn finish_failed(&mut self, error: &AioductError) {
        if self.inner.has_response() {
            if let Some(owner) = self.owner.take() {
                owner.fail(error);
            } else {
                self.inner.finish(RequestFinishReason::Failed { error });
            }
        } else {
            if let Some(owner) = self.owner.take() {
                owner.discard();
            }
            self.inner.finish(RequestFinishReason::Failed { error });
        }
    }

    pub(crate) fn finish_ended(&mut self) {
        if let Some(owner) = &self.owner {
            owner.finish(BodyEnd::Complete);
        } else {
            self.inner.finish(RequestFinishReason::Ended);
        }
        if !self.inner.interest.contains(Interest::SSE_LIFECYCLE) {
            self.owner.take();
        }
    }

    pub(crate) fn attach_to_response<M: ExecutionMode>(
        &mut self,
        response: &mut Response<ResponseBody<M>>,
        awaiting_handoff: bool,
    ) {
        if let Some(mut owner) = self.owner.take() {
            if awaiting_handoff {
                owner.await_handoff();
            } else if http_body::Body::is_end_stream(response.body_mut()) {
                owner.finish(BodyEnd::Complete);
            }
            response.body_mut().set_owner(owner);
        }
    }
}

impl Drop for RequestObservationHandle {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.discard();
            self.inner.finish(RequestFinishReason::ExecutionAbandoned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AioductError;
    use crate::observer::NoopConnectionObservation;
    use bytes::Bytes;

    #[derive(Clone, Default)]
    struct Phases(Arc<Mutex<Vec<(u64, super::super::ConnectionAcquisitionPhase)>>>);

    impl Observer for Phases {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;
        fn begin_connection(&self) -> (Interest, NoopConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (Interest::CONNECTION_ACQUISITION, self.clone())
        }
    }

    impl RequestObservation for Phases {
        fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
            if let ConnectionAcquisitionEvent::PhaseCompleted { attempt, phase, .. } = event {
                self.0.lock().unwrap().push((*attempt, *phase));
            }
        }
    }

    #[test]
    fn late_acquisition_retains_owning_attempt() {
        let observer = Phases::default();
        let method = Method::GET;
        let uri = "http://localhost/".parse().unwrap();
        let handle = RequestObservationHandle::new(
            &observer,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        let counter = handle.attempt_counter().unwrap();
        assert_eq!(counter.started(), 1);
        let attempt = handle.attempt_observer().unwrap();
        let phase = super::super::ConnectionAcquisitionPhase::TlsHandshake;
        let mut scope = attempt.acquisition_scope(phase).unwrap();
        assert_eq!(counter.started(), 2);
        scope.complete();
        drop(scope);
        assert_eq!(*observer.0.lock().unwrap(), vec![(1, phase)]);
    }

    struct Recorder {
        source_ptr: usize,
        errors: Arc<AtomicU64>,
    }

    impl Observer for Recorder {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;
        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (
                Interest::REQUEST_FINISH,
                Self {
                    source_ptr: self.source_ptr,
                    errors: self.errors.clone(),
                },
            )
        }
    }

    impl RequestObservation for Recorder {
        fn on_request_finish(&self, event: &RequestFinish<'_>) {
            let RequestFinishReason::Failed { error } = event.reason else {
                panic!("expected original error, got {:?}", event.reason);
            };
            assert_original(error, self.source_ptr);
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn assert_original(error: &AioductError, source_ptr: usize) {
        let AioductError::BodyStream { message } = error else {
            panic!("original Error variant was lost");
        };
        assert_eq!(message.as_ptr() as usize, source_ptr);
    }

    struct ErrorBody(Option<AioductError>);
    impl http_body::Body for ErrorBody {
        type Data = Bytes;
        type Error = AioductError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, AioductError>>> {
            std::task::Poll::Ready(self.0.take().map(Err))
        }
    }

    fn setup<M: crate::mode::ExecutionMode>() -> (
        Recorder,
        crate::response::Response<crate::response::ResponseBody<M>>,
    ) {
        let message = String::from("original source");
        let source_ptr = message.as_ptr() as usize;
        let body = M::box_send_body(ErrorBody(Some(AioductError::BodyStream { message })));
        let response = crate::response::Response::from_boxed(
            http::Response::new(body),
            "http://localhost/".parse().unwrap(),
        );
        (
            Recorder {
                source_ptr,
                errors: Arc::new(AtomicU64::new(0)),
            },
            response,
        )
    }

    fn poll_error<B: http_body::Body<Data = Bytes, Error = AioductError> + Unpin>(
        body: &mut B,
    ) -> AioductError {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::Pin::new(body).poll_frame(&mut cx) {
            std::task::Poll::Ready(Some(Err(error))) => error,
            _ => panic!("expected the body error"),
        }
    }

    fn assert_body_error_borrows_original_source_and_finishes_once<M: ExecutionMode>() {
        let (recorder, mut response) = setup::<M>();
        let method = http::Method::GET;
        let uri = "http://localhost/".parse().unwrap();
        let mut handle = RequestObservationHandle::new(
            &recorder,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        handle.observe_headers(ResponseInfo {
            status: response.status(),
            version: Some(response.version()),
            source: super::super::ResponseSource::Transport,
        });
        handle.attach_to_response(&mut response, false);
        drop(handle);
        let error = poll_error(response.body_mut());
        assert_original(&error, recorder.source_ptr);
        drop(response);
        assert_eq!(recorder.errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn send_body_error_borrows_original_source_and_finishes_once() {
        assert_body_error_borrows_original_source_and_finishes_once::<crate::mode::SendMode>();
    }

    #[test]
    fn local_body_error_borrows_original_source_and_finishes_once() {
        assert_body_error_borrows_original_source_and_finishes_once::<crate::mode::LocalMode>();
    }

    #[test]
    fn precise_timing_precision_propagates_across_request_connection_and_link_dial() {
        use super::super::{
            ConnectionObservation, ConnectionObservationEvent, ConnectionObservationOwner,
            TimingPrecision,
        };
        use crate::body::BodyObserver;

        #[derive(Clone, Default)]
        struct PrecisionRecorder {
            req_precisions: Arc<std::sync::Mutex<Vec<TimingPrecision>>>,
            conn_precisions: Arc<std::sync::Mutex<Vec<TimingPrecision>>>,
        }

        impl Observer for PrecisionRecorder {
            type Context = ();
            type Observation = Self;
            type ConnectionObservation = Self;

            fn timing_precision(&self) -> TimingPrecision {
                TimingPrecision::Precise
            }

            fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
                (
                    Interest::REQUEST_START
                        | Interest::RESPONSE_HEADERS
                        | Interest::ATTEMPT
                        | Interest::CONNECTION_ACQUISITION
                        | Interest::REQUEST_FINISH
                        | Interest::RESPONSE_CHANNEL_HANDOFF,
                    self.clone(),
                )
            }

            fn begin_connection(&self) -> (Interest, Self) {
                (
                    Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
                    self.clone(),
                )
            }
        }

        impl RequestObservation for PrecisionRecorder {
            fn on_request_start(&self, event: &RequestStart<'_>) {
                self.req_precisions
                    .lock()
                    .unwrap()
                    .push(event.at.precision());
            }
            fn on_response_headers(&self, event: &ResponseHeaders) {
                self.req_precisions
                    .lock()
                    .unwrap()
                    .push(event.at.precision());
            }
            fn on_attempt(&self, event: &AttemptEvent<'_>) {
                let at = match *event {
                    AttemptEvent::Started { at, .. }
                    | AttemptEvent::RateLimit { at, .. }
                    | AttemptEvent::ResponseDisposition { at, .. }
                    | AttemptEvent::Failed { at, .. }
                    | AttemptEvent::RetryScheduled { at, .. }
                    | AttemptEvent::Backoff { at, .. }
                    | AttemptEvent::CleanupStarted { at, .. }
                    | AttemptEvent::Cleanup { at, .. } => at,
                };
                self.req_precisions.lock().unwrap().push(at.precision());
            }
            fn on_connection_acquisition(&self, event: &ConnectionAcquisitionEvent<'_>) {
                let at = match *event {
                    ConnectionAcquisitionEvent::PoolLookup { at, .. }
                    | ConnectionAcquisitionEvent::PhaseStarted { at, .. }
                    | ConnectionAcquisitionEvent::PhaseCompleted { at, .. }
                    | ConnectionAcquisitionEvent::Failed { at, .. }
                    | ConnectionAcquisitionEvent::Cancelled { at, .. }
                    | ConnectionAcquisitionEvent::DialLinked { at, .. }
                    | ConnectionAcquisitionEvent::ConnectionAcquired { at, .. } => at,
                    ConnectionAcquisitionEvent::PhaseSkipped { .. } => return,
                };
                self.req_precisions.lock().unwrap().push(at.precision());
            }
            fn on_request_finish(&self, event: &RequestFinish<'_>) {
                self.req_precisions
                    .lock()
                    .unwrap()
                    .push(event.at.precision());
            }
        }

        impl ConnectionObservation for PrecisionRecorder {
            fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
                let at = match *event {
                    ConnectionObservationEvent::DialLinked { at, .. }
                    | ConnectionObservationEvent::PhaseStarted { at, .. }
                    | ConnectionObservationEvent::PhaseCompleted { at, .. }
                    | ConnectionObservationEvent::ConnectAttemptStarted { at, .. }
                    | ConnectionObservationEvent::ConnectAttemptSucceeded { at, .. }
                    | ConnectionObservationEvent::ConnectAttemptFailed { at, .. }
                    | ConnectionObservationEvent::ConnectAttemptCancelled { at, .. }
                    | ConnectionObservationEvent::ConnectAttemptSelected { at, .. }
                    | ConnectionObservationEvent::Established { at, .. }
                    | ConnectionObservationEvent::EstablishmentFailed { at, .. }
                    | ConnectionObservationEvent::EstablishmentCancelled { at }
                    | ConnectionObservationEvent::PoolEligibilityChanged { at, .. }
                    | ConnectionObservationEvent::Closed { at, .. }
                    | ConnectionObservationEvent::Detached { at } => at,
                };
                self.conn_precisions.lock().unwrap().push(at.precision());
            }
        }

        let recorder = PrecisionRecorder::default();
        let method = http::Method::GET;
        let uri = "http://localhost/".parse().unwrap();
        let handle = RequestObservationHandle::new_with_precision(
            &recorder,
            TimingPrecision::Precise,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        let response_observer = handle.response_observer();
        let body_observer: &dyn BodyObserver = response_observer.0.as_ref();
        assert_eq!(body_observer.timing_precision(), TimingPrecision::Precise);

        let attempt = handle.attempt_observer().unwrap();
        let conn_precise =
            ConnectionObservationOwner::new_with_precision(&recorder, TimingPrecision::Precise)
                .unwrap();
        attempt.link_dial(&conn_precise);
        conn_precise.emit_established(
            super::super::ConnectionAssociation::allocate(),
            http::Version::HTTP_11,
        );
        conn_precise.closed(None);

        // Even if a connection owner was created with a different precision,
        // `link_dial` emits each side's event using that side's own precision.
        let conn_coarse_recorder = PrecisionRecorder::default();
        let conn_coarse = ConnectionObservationOwner::new_with_precision(
            &conn_coarse_recorder,
            TimingPrecision::Coarse,
        )
        .unwrap();
        attempt.link_dial(&conn_coarse);
        conn_coarse.detached();

        handle.observe_headers(ResponseInfo {
            status: http::StatusCode::OK,
            version: Some(http::Version::HTTP_11),
            source: super::super::ResponseSource::Transport,
        });
        drop(handle);

        let req_p = recorder.req_precisions.lock().unwrap();
        assert!(
            req_p.len() >= 5,
            "expected multiple request events, got {}",
            req_p.len()
        );
        assert!(req_p.iter().all(|&p| p == TimingPrecision::Precise));

        let conn_p = recorder.conn_precisions.lock().unwrap();
        assert_eq!(*conn_p, vec![TimingPrecision::Precise; 3]);

        let coarse_p = conn_coarse_recorder.conn_precisions.lock().unwrap();
        assert_eq!(*coarse_p, vec![TimingPrecision::Coarse; 2]);
    }
}
