use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{Method, Uri, Version};

use super::{
    AttemptEvent, CleanupState, Instant, Interest, Observer, RequestFinish, RequestFinishReason,
    RequestInfo, RequestObservation, RequestStart, ResponseDisposition, ResponseHeaders,
    ResponseInfo, RetryReason, original_data,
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

pub(crate) trait AttemptExecutionObserver {
    fn response_disposition(
        &self,
        attempt: u64,
        response: ResponseInfo,
        disposition: ResponseDisposition,
    );

    fn failed(&self, attempt: u64, error: &AioductError);

    fn stop_cleanup(&self, attempt: u64);
}

pub(crate) trait AttemptDispatchObserver {
    fn transport_retry(&self, error: &AioductError, reason: RetryReason<'_>);

    fn acquisition_enabled(&self) -> bool;

    fn acquisition_started(&self, phase: super::ConnectionAcquisitionPhase);

    fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase);

    fn acquisition_skipped(
        &self,
        phase: super::ConnectionAcquisitionPhase,
        reason: super::PhaseSkipReason,
    );

    fn pool_lookup(&self, result: super::PoolLookupResult);

    fn acquisition_acquired(
        &self,
        resource: super::ConnectionAcquisitionResource,
        connection: super::ConnectionAssociation,
        version: Version,
    );
}

impl<T: AttemptDispatchObserver + ?Sized> AttemptDispatchObserver for &T {
    #[inline]
    fn transport_retry(&self, error: &AioductError, reason: RetryReason<'_>) {
        (**self).transport_retry(error, reason);
    }

    #[inline]
    fn acquisition_enabled(&self) -> bool {
        (**self).acquisition_enabled()
    }

    #[inline]
    fn acquisition_started(&self, phase: super::ConnectionAcquisitionPhase) {
        (**self).acquisition_started(phase);
    }

    #[inline]
    fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase) {
        (**self).acquisition_completed(phase);
    }

    #[inline]
    fn acquisition_skipped(
        &self,
        phase: super::ConnectionAcquisitionPhase,
        reason: super::PhaseSkipReason,
    ) {
        (**self).acquisition_skipped(phase, reason);
    }

    #[inline]
    fn pool_lookup(&self, result: super::PoolLookupResult) {
        (**self).pool_lookup(result);
    }

    #[inline]
    fn acquisition_acquired(
        &self,
        resource: super::ConnectionAcquisitionResource,
        connection: super::ConnectionAssociation,
        version: Version,
    ) {
        (**self).acquisition_acquired(resource, connection, version);
    }
}

impl<T: AttemptDispatchObserver> AttemptDispatchObserver for Option<T> {
    #[inline]
    fn transport_retry(&self, error: &AioductError, reason: RetryReason<'_>) {
        if let Some(observer) = self {
            observer.transport_retry(error, reason);
        }
    }

    #[inline]
    fn acquisition_enabled(&self) -> bool {
        self.as_ref()
            .is_some_and(AttemptDispatchObserver::acquisition_enabled)
    }

    #[inline]
    fn acquisition_started(&self, phase: super::ConnectionAcquisitionPhase) {
        if let Some(observer) = self {
            observer.acquisition_started(phase);
        }
    }

    #[inline]
    fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase) {
        if let Some(observer) = self {
            observer.acquisition_completed(phase);
        }
    }

    #[inline]
    fn acquisition_skipped(
        &self,
        phase: super::ConnectionAcquisitionPhase,
        reason: super::PhaseSkipReason,
    ) {
        if let Some(observer) = self {
            observer.acquisition_skipped(phase, reason);
        }
    }

    #[inline]
    fn pool_lookup(&self, result: super::PoolLookupResult) {
        if let Some(observer) = self {
            observer.pool_lookup(result);
        }
    }

    #[inline]
    fn acquisition_acquired(
        &self,
        resource: super::ConnectionAcquisitionResource,
        connection: super::ConnectionAssociation,
        version: Version,
    ) {
        if let Some(observer) = self {
            observer.acquisition_acquired(resource, connection, version);
        }
    }
}

impl<T: AttemptExecutionObserver> AttemptExecutionObserver for Option<&T> {
    fn response_disposition(
        &self,
        attempt: u64,
        response: ResponseInfo,
        disposition: ResponseDisposition,
    ) {
        if let Some(observer) = self {
            observer.response_disposition(attempt, response, disposition);
        }
    }

    fn failed(&self, attempt: u64, error: &AioductError) {
        if let Some(observer) = self {
            observer.failed(attempt, error);
        }
    }

    fn stop_cleanup(&self, attempt: u64) {
        if let Some(observer) = self {
            observer.stop_cleanup(attempt);
        }
    }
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
                .emit_acquisition(&super::ConnectionAcquisitionEvent::PhaseCompleted {
                    attempt: self.attempt,
                    phase: self.phase,
                    at: Instant::now(),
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
                .emit_acquisition(&super::ConnectionAcquisitionEvent::Failed {
                    attempt: self.attempt,
                    phase: self.phase,
                    error,
                    at: Instant::now(),
                });
        }
    }
}

impl Drop for AcquisitionPhaseScope<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.observer
                .emit_acquisition(&super::ConnectionAcquisitionEvent::Cancelled {
                    attempt: self.attempt,
                    phase: self.phase,
                    at: Instant::now(),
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
            at: Instant::now(),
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
                at: Instant::now(),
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
            at: Instant::now(),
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
                at: Instant::now(),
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
            at: Instant::now(),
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
                at: Instant::now(),
            });
        }
    }
}

impl AttemptObserver {
    fn emit_attempt(&self, event: &AttemptEvent<'_>) {
        self.0.on_attempt(event);
    }

    fn emit_acquisition(&self, event: &super::ConnectionAcquisitionEvent<'_>) {
        self.0.observation.on_connection_acquisition(event);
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
            at: Instant::now(),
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
            at: Instant::now(),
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
            at: Instant::now(),
        });
        Some(AttemptCleanup {
            observer: self,
            attempt,
            completed: false,
        })
    }

    fn stop_cleanup(&self, attempt: u64) {
        if let Some(cleanup) = self.cleanup(attempt) {
            cleanup.finish(CleanupState::Stopped, None);
        }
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
            at: Instant::now(),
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
            at: Instant::now(),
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
            at: Instant::now(),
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
            at: Instant::now(),
        });
    }

    pub(crate) fn request_body_ended(&self, attempt: u64, bytes: u64) {
        if self.0.interest.contains(Interest::REQUEST_BODY) {
            self.0
                .observation
                .on_request_body(&super::RequestBodyEvent::Ended {
                    attempt,
                    bytes: Some(bytes),
                    at: Instant::now(),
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
                    at: Instant::now(),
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
                &super::ConnectionAcquisitionEvent::PhaseStarted {
                    attempt: self.current_attempt(),
                    phase,
                    at: Instant::now(),
                },
            );
        }
    }

    pub(crate) fn pool_lookup(&self, result: super::PoolLookupResult) {
        if self.acquisition_enabled() {
            self.0.observation.on_connection_acquisition(
                &super::ConnectionAcquisitionEvent::PoolLookup {
                    attempt: self.current_attempt(),
                    result,
                    at: Instant::now(),
                },
            );
        }
    }

    pub(crate) fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &super::ConnectionAcquisitionEvent::PhaseCompleted {
                    attempt: self.current_attempt(),
                    phase,
                    at: Instant::now(),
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
                &super::ConnectionAcquisitionEvent::PhaseSkipped {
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
        connection: super::ConnectionAssociation,
        version: Version,
    ) {
        if self.0.interest.contains(Interest::CONNECTION_ACQUISITION) {
            self.0.observation.on_connection_acquisition(
                &super::ConnectionAcquisitionEvent::ConnectionAcquired {
                    attempt: self.current_attempt(),
                    resource,
                    connection,
                    version,
                    at: Instant::now(),
                },
            );
        }
    }
}

impl AttemptExecutionObserver for AttemptObserver {
    fn response_disposition(
        &self,
        attempt: u64,
        response: ResponseInfo,
        disposition: ResponseDisposition,
    ) {
        Self::response_disposition(self, attempt, response, disposition);
    }

    fn failed(&self, attempt: u64, error: &AioductError) {
        Self::failed(self, attempt, error);
    }

    fn stop_cleanup(&self, attempt: u64) {
        Self::stop_cleanup(self, attempt);
    }
}

impl AttemptDispatchObserver for AttemptObserver {
    #[inline]
    fn transport_retry(&self, error: &AioductError, reason: RetryReason<'_>) {
        Self::transport_retry(self, error, reason);
    }

    #[inline]
    fn acquisition_enabled(&self) -> bool {
        Self::acquisition_enabled(self)
    }

    #[inline]
    fn acquisition_started(&self, phase: super::ConnectionAcquisitionPhase) {
        Self::acquisition_started(self, phase);
    }

    #[inline]
    fn acquisition_completed(&self, phase: super::ConnectionAcquisitionPhase) {
        Self::acquisition_completed(self, phase);
    }

    #[inline]
    fn acquisition_skipped(
        &self,
        phase: super::ConnectionAcquisitionPhase,
        reason: super::PhaseSkipReason,
    ) {
        Self::acquisition_skipped(self, phase, reason);
    }

    #[inline]
    fn pool_lookup(&self, result: super::PoolLookupResult) {
        Self::pool_lookup(self, result);
    }

    #[inline]
    fn acquisition_acquired(
        &self,
        resource: super::ConnectionAcquisitionResource,
        connection: super::ConnectionAssociation,
        version: Version,
    ) {
        Self::acquisition_acquired(self, resource, connection, version);
    }
}

impl ObservationInner {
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
            at: Instant::now(),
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
                at: Instant::now(),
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

    fn on_response_sse(&self, event: super::ResponseSseEvent<'_>) {
        self.observation.on_response_sse(event);
    }

    fn on_body_end(&self, end: crate::body::BodyEnd) {
        // The execution-side owner also exists before response selection. Its
        // drop is not a caller abandoning a returned response body.
        if !self.has_response() || !self.claim_finish() {
            return;
        }
        let event = match end {
            crate::body::BodyEnd::Complete => {
                super::ResponseBodyEvent::Ended { at: Instant::now() }
            }
            crate::body::BodyEnd::Abandoned => {
                super::ResponseBodyEvent::Abandoned { at: Instant::now() }
            }
            crate::body::BodyEnd::HandedOff => {
                super::ResponseBodyEvent::HandedOff { at: Instant::now() }
            }
            crate::body::BodyEnd::Error => return,
        };
        self.on_response_body(&event);
        match end {
            crate::body::BodyEnd::Complete => self.emit_finish(RequestFinishReason::Ended),
            crate::body::BodyEnd::Abandoned => {
                self.emit_finish(RequestFinishReason::ConsumerAbandoned)
            }
            crate::body::BodyEnd::HandedOff => self.emit_finish(RequestFinishReason::HandedOff),
            crate::body::BodyEnd::Error => {
                unreachable!("body errors must be delivered with their original Error")
            }
        }
    }

    fn on_body_error(&self, error: &AioductError) {
        if !self.has_response() || !self.claim_finish() {
            return;
        }
        let event = super::ResponseBodyEvent::Failed {
            error,
            at: Instant::now(),
        };
        self.on_response_body(&event);
        self.emit_finish(RequestFinishReason::Failed { error });
    }
}

impl RequestObservationHandle {
    pub(crate) fn new<O: Observer>(
        observer: &O,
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
                at: Instant::now(),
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
        fn on_connection_acquisition(&self, event: &super::super::ConnectionAcquisitionEvent<'_>) {
            if let super::super::ConnectionAcquisitionEvent::PhaseCompleted {
                attempt, phase, ..
            } = event
            {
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

    #[derive(Debug)]
    struct Marker(Arc<()>);

    impl std::fmt::Display for Marker {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("original source")
        }
    }

    impl std::error::Error for Marker {}

    struct Recorder {
        source: Arc<()>,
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
                    source: self.source.clone(),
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
            assert_original(error, &self.source);
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn assert_original(error: &AioductError, source: &Arc<()>) {
        let AioductError::Other(error) = error else {
            panic!("original Error variant was lost");
        };
        assert!(Arc::ptr_eq(
            &error.downcast_ref::<Marker>().unwrap().0,
            source
        ));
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
        let source = Arc::new(());
        let body = M::box_send_body(ErrorBody(Some(AioductError::Other(Box::new(Marker(
            source.clone(),
        ))))));
        let response = crate::response::Response::from_boxed(
            http::Response::new(body),
            "http://localhost/".parse().unwrap(),
        );
        (
            Recorder {
                source,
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
        assert_original(&error, &recorder.source);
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
}
