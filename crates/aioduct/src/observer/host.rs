//! Observation state for host-managed WASI clients.
//!
//! These clients can observe the request, selected response headers, and the
//! lifecycle of the body/SSE carrier. They cannot observe the host's DNS,
//! connection, negotiated protocol, or wire DATA boundaries, so those facts
//! are deliberately not synthesized here.

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::thread;

use http::{Method, StatusCode, Uri};

use super::{
    Instant, Interest, Observer, RequestFinish, RequestFinishReason, RequestInfo,
    RequestObservation, RequestStart, ResponseBodyEvent, ResponseHeaders, ResponseInfo,
    ResponseSource, ResponseSseEvent, SseStatisticsSnapshot, TimingPrecision,
};
use crate::error::AioductError;

pub(crate) struct HostRequestObservation {
    inner: Rc<HostObservationInner>,
}

struct HostObservationInner {
    observation: Box<dyn RequestObservation>,
    interest: Interest,
    precision: TimingPrecision,
    response: Cell<Option<ResponseInfo>>,
    attempt_count: Cell<u64>,
    body_finished: Cell<bool>,
    finished: Cell<bool>,
    sse_started: Cell<bool>,
    sse_finished: Cell<bool>,
    statistics: RefCell<Option<SseStatisticsSnapshot>>,
}

impl HostObservationInner {
    #[inline]
    fn now(&self) -> Instant {
        self.precision.now()
    }
}

impl HostRequestObservation {
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn begin<O>(
        observer: &O,
        method: &Method,
        uri: &Uri,
        context: Option<O::Context>,
    ) -> Option<Self>
    where
        O: Observer,
    {
        Self::begin_with_precision(observer, observer.timing_precision(), method, uri, context)
    }

    pub(crate) fn begin_with_precision<O>(
        observer: &O,
        precision: TimingPrecision,
        method: &Method,
        uri: &Uri,
        context: Option<O::Context>,
    ) -> Option<Self>
    where
        O: Observer,
    {
        let (interest, observation) = observer.begin(
            RequestInfo {
                method,
                initial_uri: uri,
            },
            context,
        );
        let interest = interest.with_dependencies();
        if interest.is_empty() {
            return None;
        }

        let inner = Rc::new(HostObservationInner {
            observation: Box::new(observation),
            interest,
            precision,
            response: Cell::new(None),
            attempt_count: Cell::new(0),
            body_finished: Cell::new(false),
            finished: Cell::new(false),
            sse_started: Cell::new(false),
            sse_finished: Cell::new(false),
            statistics: RefCell::new(
                interest
                    .contains(Interest::SSE_STATISTICS)
                    .then(SseStatisticsSnapshot::default),
            ),
        });
        if interest.contains(Interest::REQUEST_START) {
            inner.observation.on_request_start(&RequestStart {
                method,
                initial_uri: uri,
                at: inner.now(),
            });
        }
        Some(Self { inner })
    }

    /// Mark the one host-managed HTTP attempt immediately before invoking the
    /// host request API.  A request-builder failure before that point is not
    /// an attempted HTTP exchange.
    pub(crate) fn attempt_started(&self) {
        self.inner
            .attempt_count
            .set(self.inner.attempt_count.get().saturating_add(1));
    }

    pub(crate) fn observe_headers(&self, status: StatusCode) {
        if self.inner.response.get().is_some() {
            return;
        }
        let response = ResponseInfo {
            status,
            version: None,
            source: ResponseSource::Transport,
        };
        self.inner.response.set(Some(response));
        if self.inner.interest.contains(Interest::RESPONSE_HEADERS) {
            self.inner
                .observation
                .on_response_headers(&ResponseHeaders {
                    response,
                    at: self.inner.now(),
                });
        }
    }

    pub(crate) fn execution_failed(&self, error: &AioductError) {
        if self.inner.response.get().is_some() {
            self.body_failed(error);
        } else {
            self.finish(RequestFinishReason::Failed { error });
        }
    }

    pub(crate) fn body_ended(&self) {
        if self.inner.body_finished.replace(true) {
            return;
        }
        let emit_finish = !self.inner.finished.replace(true);
        if self.inner.interest.contains(Interest::RESPONSE_BODY) {
            self.inner
                .observation
                .on_response_body(&ResponseBodyEvent::Ended {
                    at: self.inner.now(),
                });
        }
        if emit_finish {
            self.emit_finish(RequestFinishReason::Ended);
        }
    }

    pub(crate) fn body_failed(&self, error: &AioductError) {
        if self.inner.body_finished.replace(true) {
            return;
        }
        let emit_finish = !self.inner.finished.replace(true);
        if self.inner.interest.contains(Interest::RESPONSE_BODY) {
            self.inner
                .observation
                .on_response_body(&ResponseBodyEvent::Failed {
                    error,
                    at: self.inner.now(),
                });
        }
        if emit_finish {
            self.emit_finish(RequestFinishReason::Failed { error });
        }
    }

    pub(crate) fn body_abandoned(&self) {
        if self.inner.body_finished.replace(true) {
            return;
        }
        let emit_finish = !self.inner.finished.replace(true);
        let run = || {
            if self.inner.interest.contains(Interest::RESPONSE_BODY) {
                self.inner
                    .observation
                    .on_response_body(&ResponseBodyEvent::Abandoned {
                        at: self.inner.now(),
                    });
            }
            if emit_finish {
                self.emit_finish(RequestFinishReason::ConsumerAbandoned);
            }
        };
        if thread::panicking() {
            let _ = catch_unwind(AssertUnwindSafe(run));
        } else {
            run();
        }
    }

    pub(crate) fn sse_started(&self) {
        if self.inner.sse_started.replace(true)
            || !self.inner.interest.contains(Interest::SSE_LIFECYCLE)
        {
            return;
        }
        self.inner
            .observation
            .on_response_sse(ResponseSseEvent::Started);
    }

    pub(crate) fn sse_error(&self, error: &AioductError) {
        if !self.inner.sse_started.get() || self.inner.sse_finished.get() {
            return;
        }
        let statistics = self.statistics_snapshot();
        if self.inner.interest.contains(Interest::SSE_LIFECYCLE) {
            self.inner
                .observation
                .on_response_sse(ResponseSseEvent::Error {
                    error,
                    statistics: statistics.as_ref(),
                });
        }
    }

    pub(crate) fn sse_failed(&self, error: &AioductError) {
        let emit_sse = self.inner.sse_started.get() && !self.inner.sse_finished.replace(true);
        self.body_failed(error);
        if emit_sse && self.inner.interest.contains(Interest::SSE_LIFECYCLE) {
            let statistics = self.statistics_snapshot();
            self.inner
                .observation
                .on_response_sse(ResponseSseEvent::Error {
                    error,
                    statistics: statistics.as_ref(),
                });
        }
    }

    pub(crate) fn sse_event_delivered(&self, event: &crate::sse::SseEvent) {
        if !matches!(event, crate::sse::SseEvent::Message(_)) {
            return;
        }
        if let Some(statistics) = self.inner.statistics.borrow_mut().as_mut() {
            statistics.messages_delivered = statistics.messages_delivered.saturating_add(1);
        }
    }

    pub(crate) fn sse_buffered(&self, bytes: usize) {
        if let Some(statistics) = self.inner.statistics.borrow_mut().as_mut() {
            statistics.buffered_input_bytes = bytes;
            statistics.peak_buffered_input_bytes = statistics.peak_buffered_input_bytes.max(bytes);
        }
    }

    pub(crate) fn sse_ended(&self) {
        if !self.inner.sse_started.get() || self.inner.sse_finished.replace(true) {
            return;
        }
        self.body_ended();
        let statistics = self.statistics_snapshot();
        if self.inner.interest.contains(Interest::SSE_LIFECYCLE) {
            self.inner
                .observation
                .on_response_sse(ResponseSseEvent::Ended {
                    statistics: statistics.as_ref(),
                });
        }
    }

    pub(crate) fn sse_abandoned(&self) {
        if !self.inner.sse_started.get() || self.inner.sse_finished.replace(true) {
            return;
        }
        self.body_abandoned();
        let statistics = self.statistics_snapshot();
        if self.inner.interest.contains(Interest::SSE_LIFECYCLE) {
            let emit = || {
                self.inner
                    .observation
                    .on_response_sse(ResponseSseEvent::Abandoned {
                        statistics: statistics.as_ref(),
                    });
            };
            if thread::panicking() {
                let _ = catch_unwind(AssertUnwindSafe(emit));
            } else {
                emit();
            }
        }
    }

    fn statistics_snapshot(&self) -> Option<SseStatisticsSnapshot> {
        self.inner.statistics.borrow().as_ref().copied()
    }

    fn finish(&self, reason: RequestFinishReason<'_>) {
        if self.inner.finished.replace(true) {
            return;
        }
        self.emit_finish(reason);
    }

    fn emit_finish(&self, reason: RequestFinishReason<'_>) {
        if self.inner.interest.contains(Interest::REQUEST_FINISH) {
            let response = self.inner.response.get();
            self.inner.observation.on_request_finish(&RequestFinish {
                reason,
                response,
                attempt_count: self.inner.attempt_count.get(),
                original_data_bytes: None,
                at: self.inner.now(),
            });
        }
    }
}

impl Clone for HostRequestObservation {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Drop for HostRequestObservation {
    fn drop(&mut self) {
        if Rc::strong_count(&self.inner) == 1 && !self.inner.finished.get() {
            let abandon = || {
                if self.inner.response.get().is_some() {
                    self.body_abandoned();
                } else {
                    self.finish(RequestFinishReason::ExecutionAbandoned);
                }
            };
            if thread::panicking() {
                let _ = catch_unwind(AssertUnwindSafe(abandon));
            } else {
                abandon();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    use super::super::NoopConnectionObservation;
    use super::*;

    #[derive(Default)]
    struct Records {
        headers: AtomicU32,
        ended: AtomicU32,
        body_failed: AtomicU32,
        abandoned: AtomicU32,
        execution_abandoned: AtomicU32,
        attempt_count: AtomicU64,
        unknown_version: AtomicBool,
    }

    struct TestObservation(Arc<Records>);
    struct TestObserver(Arc<Records>);

    impl RequestObservation for TestObservation {
        fn on_response_headers(&self, event: &ResponseHeaders) {
            self.0.headers.fetch_add(1, Ordering::Relaxed);
            self.0
                .unknown_version
                .store(event.response.version.is_none(), Ordering::Relaxed);
        }

        fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
            if matches!(event, ResponseBodyEvent::Failed { .. }) {
                self.0.body_failed.fetch_add(1, Ordering::Relaxed);
            }
        }

        fn on_request_finish(&self, event: &RequestFinish<'_>) {
            match event.reason {
                RequestFinishReason::Ended => {
                    self.0.ended.fetch_add(1, Ordering::Relaxed);
                }
                RequestFinishReason::ConsumerAbandoned => {
                    self.0.abandoned.fetch_add(1, Ordering::Relaxed);
                }
                RequestFinishReason::ExecutionAbandoned => {
                    self.0.execution_abandoned.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            self.0
                .attempt_count
                .store(event.attempt_count, Ordering::Relaxed);
        }
    }

    impl Observer for TestObserver {
        type Context = ();
        type Observation = TestObservation;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin(
            &self,
            _: RequestInfo<'_>,
            _: Option<Self::Context>,
        ) -> (Interest, Self::Observation) {
            (
                Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH | Interest::RESPONSE_BODY,
                TestObservation(self.0.clone()),
            )
        }

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }
    }

    #[test]
    fn host_summary_reports_headers_and_unknown_version() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, Some(()))
            .expect("interest is non-empty");
        observation.observe_headers(StatusCode::OK);
        observation.body_ended();
        assert_eq!(records.headers.load(Ordering::Relaxed), 1);
        assert_eq!(records.ended.load(Ordering::Relaxed), 1);
        assert!(records.unknown_version.load(Ordering::Relaxed));
    }

    #[test]
    fn host_summary_reports_abandonment_without_extra_body_read() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, None).unwrap();
        observation.observe_headers(StatusCode::OK);
        drop(observation);
        assert_eq!(records.abandoned.load(Ordering::Relaxed), 1);
        assert_eq!(records.ended.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn host_drop_before_response_is_execution_abandoned() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, None).unwrap();
        drop(observation);
        assert_eq!(records.execution_abandoned.load(Ordering::Relaxed), 1);
        assert_eq!(records.abandoned.load(Ordering::Relaxed), 0);
        assert_eq!(records.attempt_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn host_finish_reports_only_started_attempts() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, None).unwrap();
        observation.attempt_started();
        observation.observe_headers(StatusCode::OK);
        observation.body_ended();
        assert_eq!(records.attempt_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn host_failure_after_headers_closes_body_lifecycle() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, None).unwrap();
        observation.observe_headers(StatusCode::OK);
        let error = AioductError::Timeout;
        observation.execution_failed(&error);
        assert_eq!(records.body_failed.load(Ordering::Relaxed), 1);
        assert_eq!(records.abandoned.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn host_body_terminal_is_reported_once() {
        let records = Arc::new(Records::default());
        let provider = TestObserver(records.clone());
        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();
        let observation = HostRequestObservation::begin(&provider, &method, &uri, None).unwrap();
        observation.body_ended();
        observation.body_ended();
        observation.body_abandoned();
        assert_eq!(records.ended.load(Ordering::Relaxed), 1);
        assert_eq!(records.abandoned.load(Ordering::Relaxed), 0);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn host_callback_panic_preserves_finish_and_start_panic_skips_execution_abandoned() {
        struct PanicObservation {
            panic_on_start: bool,
            panic_on_headers: bool,
            records: Arc<Records>,
        }

        impl RequestObservation for PanicObservation {
            fn on_request_start(&self, _: &RequestStart<'_>) {
                if self.panic_on_start {
                    panic!("start panicked");
                }
            }

            fn on_response_headers(&self, _: &ResponseHeaders) {
                if self.panic_on_headers {
                    panic!("headers panicked");
                }
            }

            fn on_request_finish(&self, event: &RequestFinish<'_>) {
                match event.reason {
                    RequestFinishReason::ConsumerAbandoned => {
                        self.records.abandoned.fetch_add(1, Ordering::Relaxed);
                    }
                    RequestFinishReason::ExecutionAbandoned => {
                        self.records
                            .execution_abandoned
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }

        struct PanicObserver {
            panic_on_start: bool,
            panic_on_headers: bool,
            records: Arc<Records>,
        }

        impl Observer for PanicObserver {
            type Context = ();
            type Observation = PanicObservation;
            type ConnectionObservation = NoopConnectionObservation;

            fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
                (
                    Interest::REQUEST_START | Interest::RESPONSE_HEADERS | Interest::REQUEST_FINISH,
                    PanicObservation {
                        panic_on_start: self.panic_on_start,
                        panic_on_headers: self.panic_on_headers,
                        records: self.records.clone(),
                    },
                )
            }

            fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                (Interest::EMPTY, NoopConnectionObservation)
            }
        }

        let method = Method::GET;
        let uri: Uri = "https://example.com/".parse().unwrap();

        let start_records = Arc::new(Records::default());
        let start_observer = PanicObserver {
            panic_on_start: true,
            panic_on_headers: false,
            records: start_records.clone(),
        };
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                let _ = HostRequestObservation::begin(&start_observer, &method, &uri, None);
            }))
            .is_err()
        );
        assert_eq!(start_records.execution_abandoned.load(Ordering::Relaxed), 0);

        let headers_records = Arc::new(Records::default());
        let headers_observer = PanicObserver {
            panic_on_start: false,
            panic_on_headers: true,
            records: headers_records.clone(),
        };
        let observation =
            HostRequestObservation::begin(&headers_observer, &method, &uri, None).unwrap();
        assert!(
            catch_unwind(AssertUnwindSafe(|| {
                observation.observe_headers(StatusCode::OK);
            }))
            .is_err()
        );
        drop(observation);
        assert_eq!(headers_records.abandoned.load(Ordering::Relaxed), 1);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn host_sse_panic_does_not_emit_spurious_abandonment_and_guards_double_panic() {
        struct SsePanicObservation {
            panic_on_headers: bool,
            panic_on_sse: bool,
            panic_on_finish: bool,
            records: Arc<Records>,
        }

        impl RequestObservation for SsePanicObservation {
            fn on_response_headers(&self, _: &ResponseHeaders) {
                if self.panic_on_headers {
                    panic!("headers panicked");
                }
            }

            fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
                if matches!(event, ResponseBodyEvent::Failed { .. }) {
                    self.records.body_failed.fetch_add(1, Ordering::Relaxed);
                }
            }

            fn on_response_sse(&self, event: ResponseSseEvent<'_>) {
                if self.panic_on_sse && !matches!(event, ResponseSseEvent::Started) {
                    panic!("sse callback panicked");
                }
            }

            fn on_request_finish(&self, event: &RequestFinish<'_>) {
                match event.reason {
                    RequestFinishReason::Ended => {
                        self.records.ended.fetch_add(1, Ordering::Relaxed);
                    }
                    RequestFinishReason::ConsumerAbandoned => {
                        self.records.abandoned.fetch_add(1, Ordering::Relaxed);
                    }
                    RequestFinishReason::ExecutionAbandoned => {
                        self.records
                            .execution_abandoned
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                if self.panic_on_finish {
                    panic!("finish also panicked");
                }
            }
        }

        struct SsePanicObserver {
            panic_on_headers: bool,
            panic_on_sse: bool,
            panic_on_finish: bool,
            records: Arc<Records>,
        }

        impl Observer for SsePanicObserver {
            type Context = ();
            type Observation = SsePanicObservation;
            type ConnectionObservation = NoopConnectionObservation;

            fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
                (
                    Interest::RESPONSE_HEADERS
                        | Interest::RESPONSE_BODY
                        | Interest::REQUEST_FINISH
                        | Interest::SSE_LIFECYCLE,
                    SsePanicObservation {
                        panic_on_headers: self.panic_on_headers,
                        panic_on_sse: self.panic_on_sse,
                        panic_on_finish: self.panic_on_finish,
                        records: self.records.clone(),
                    },
                )
            }

            fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                (Interest::EMPTY, NoopConnectionObservation)
            }
        }

        let method = Method::GET;
        let uri: Uri = "https://example.com/events".parse().unwrap();

        // 1. Panic in on_response_sse(Ended) must not emit ConsumerAbandoned on drop.
        let ended_records = Arc::new(Records::default());
        let ended_observer = SsePanicObserver {
            panic_on_headers: false,
            panic_on_sse: true,
            panic_on_finish: false,
            records: ended_records.clone(),
        };
        let payload = catch_unwind(AssertUnwindSafe(|| {
            let obs = HostRequestObservation::begin(&ended_observer, &method, &uri, None).unwrap();
            obs.observe_headers(StatusCode::OK);
            obs.sse_started();
            obs.sse_ended();
        }))
        .unwrap_err();
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("sse callback panicked")
        );
        assert_eq!(ended_records.ended.load(Ordering::Relaxed), 1);
        assert_eq!(ended_records.abandoned.load(Ordering::Relaxed), 0);

        // 2. Panic in on_response_sse(Error) inside sse_failed must not emit ConsumerAbandoned.
        let failed_records = Arc::new(Records::default());
        let failed_observer = SsePanicObserver {
            panic_on_headers: false,
            panic_on_sse: true,
            panic_on_finish: false,
            records: failed_records.clone(),
        };
        let payload = catch_unwind(AssertUnwindSafe(|| {
            let obs = HostRequestObservation::begin(&failed_observer, &method, &uri, None).unwrap();
            obs.observe_headers(StatusCode::OK);
            obs.sse_started();
            obs.sse_failed(&AioductError::Timeout);
        }))
        .unwrap_err();
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("sse callback panicked")
        );
        assert_eq!(failed_records.body_failed.load(Ordering::Relaxed), 1);
        assert_eq!(failed_records.abandoned.load(Ordering::Relaxed), 0);

        // 3. Double panic during Drop unwind (observe_headers panics -> Drop finish panics)
        // must be guarded and preserve the original panic payload instead of aborting.
        let double_records = Arc::new(Records::default());
        let double_observer = SsePanicObserver {
            panic_on_headers: true,
            panic_on_sse: false,
            panic_on_finish: true,
            records: double_records.clone(),
        };
        let payload = catch_unwind(AssertUnwindSafe(|| {
            let obs = HostRequestObservation::begin(&double_observer, &method, &uri, None).unwrap();
            obs.observe_headers(StatusCode::OK);
        }))
        .unwrap_err();
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("headers panicked")
        );
        assert_eq!(double_records.abandoned.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn host_observation_propagates_configured_timing_precision() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct HostPrecisionRecorder {
            precision: TimingPrecision,
            seen: Arc<Mutex<Vec<TimingPrecision>>>,
        }

        impl Observer for HostPrecisionRecorder {
            type Context = ();
            type Observation = Self;
            type ConnectionObservation = NoopConnectionObservation;

            fn timing_precision(&self) -> TimingPrecision {
                self.precision
            }

            fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
                (
                    Interest::REQUEST_START
                        | Interest::RESPONSE_HEADERS
                        | Interest::RESPONSE_BODY
                        | Interest::REQUEST_FINISH,
                    self.clone(),
                )
            }

            fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
                (Interest::EMPTY, NoopConnectionObservation)
            }
        }

        impl RequestObservation for HostPrecisionRecorder {
            fn on_request_start(&self, event: &RequestStart<'_>) {
                self.seen.lock().unwrap().push(event.at.precision());
            }
            fn on_response_headers(&self, event: &ResponseHeaders) {
                self.seen.lock().unwrap().push(event.at.precision());
            }
            fn on_response_body(&self, event: &ResponseBodyEvent<'_>) {
                let at = match *event {
                    ResponseBodyEvent::Ended { at }
                    | ResponseBodyEvent::Failed { at, .. }
                    | ResponseBodyEvent::Abandoned { at }
                    | ResponseBodyEvent::HandedOff { at } => at,
                };
                self.seen.lock().unwrap().push(at.precision());
            }
            fn on_request_finish(&self, event: &RequestFinish<'_>) {
                self.seen.lock().unwrap().push(event.at.precision());
            }
        }

        let method = Method::GET;
        let uri: Uri = "https://example.com/data".parse().unwrap();

        for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
            // Exercise `begin` (which delegates to `observer.timing_precision()`),
            // as well as `body_ended`, `body_failed`, and `body_abandoned`.
            let recorder = HostPrecisionRecorder {
                precision,
                seen: Arc::new(Mutex::new(Vec::new())),
            };
            let obs = HostRequestObservation::begin(&recorder, &method, &uri, None).unwrap();
            obs.attempt_started();
            obs.observe_headers(StatusCode::OK);
            obs.body_ended();
            assert_eq!(*recorder.seen.lock().unwrap(), vec![precision; 4]);

            recorder.seen.lock().unwrap().clear();
            let obs = HostRequestObservation::begin_with_precision(
                &recorder, precision, &method, &uri, None,
            )
            .unwrap();
            obs.observe_headers(StatusCode::OK);
            obs.body_failed(&AioductError::Timeout);
            assert_eq!(*recorder.seen.lock().unwrap(), vec![precision; 4]);

            recorder.seen.lock().unwrap().clear();
            let obs = HostRequestObservation::begin_with_precision(
                &recorder, precision, &method, &uri, None,
            )
            .unwrap();
            obs.observe_headers(StatusCode::OK);
            obs.body_abandoned();
            assert_eq!(*recorder.seen.lock().unwrap(), vec![precision; 4]);
        }
    }
}
