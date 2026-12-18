//! Zero-dependency HTTP/3 admission state machine and request-head / error-code
//! classification helpers shared by `h3_transport` and standalone fuzz harnesses.

use std::future::Future as _;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use event_listener::{Event, EventListener};
use http::{HeaderMap, Method, Uri};
use parking_lot::Mutex;

use crate::error::AioductError;

/// Control-flow rejection returned when HTTP/3 stream admission has closed
/// before a stream opened or submitted its first byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionRejection<E> {
    Goaway,
    Terminal(E),
}

struct AdmissionState<E> {
    closed: Mutex<Option<AdmissionRejection<E>>>,
    changed: Event,
}

impl<E> Default for AdmissionState<E> {
    fn default() -> Self {
        Self {
            closed: Mutex::new(None),
            changed: Event::new(),
        }
    }
}

/// Orders the first request byte against the driver's observation of `GOAWAY`
/// or a terminal connection close. Submitted streams can continue writing while
/// the connection drains.
pub(crate) struct AdmissionCore<E>(Arc<AdmissionState<E>>);

impl<E> Clone for AdmissionCore<E> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<E> Default for AdmissionCore<E> {
    fn default() -> Self {
        Self(Arc::new(AdmissionState::default()))
    }
}

impl<E: Clone> AdmissionCore<E> {
    pub(crate) async fn closed(self) {
        // The driver can see GOAWAY before the pool starts its watcher.
        let listener = self.0.changed.listen();
        if self.0.closed.lock().is_some() {
            return;
        }
        listener.await;
    }

    pub(crate) fn opening(&self) -> OpeningCore<E> {
        OpeningCore {
            admission: self.clone(),
            listener: None,
        }
    }

    pub(crate) fn drive(&self, poll: impl FnOnce() -> (Poll<E>, bool)) -> Poll<E> {
        //= references/rfc/rfc9114.txt#section-5.2
        //# Receiving a GOAWAY containing a larger identifier than previously
        //# received MUST be treated as a connection error of type H3_ID_ERROR.
        //
        //= references/rfc/rfc9114.txt#section-7.2.4
        //# If an endpoint receives a second SETTINGS
        //# frame on the control stream, the endpoint MUST respond with a
        //# connection error of type H3_FRAME_UNEXPECTED.
        //
        //= references/rfc/rfc9114.txt#section-7.2.4.1
        //# Setting identifiers that were defined in [HTTP/2] where there is no
        //# corresponding HTTP/3 setting have also been reserved
        //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
        //# their receipt MUST be treated as a connection error of type
        //# H3_SETTINGS_ERROR.
        //
        //= references/rfc/rfc9114.txt#section-7.2.5
        //# If a PUSH_PROMISE frame is received on the control stream, the client
        //# MUST respond with a connection error of type H3_FRAME_UNEXPECTED.
        //
        //= references/rfc/rfc9114.txt#section-7.2.6
        //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
        //# of any other type as a connection error of type H3_ID_ERROR.
        let mut closed = self.0.closed.lock();
        let (result, goaway) = poll();
        if closed.is_none() {
            *closed = match &result {
                Poll::Ready(cause) => Some(AdmissionRejection::Terminal(cause.clone())),
                Poll::Pending if goaway => Some(AdmissionRejection::Goaway),
                Poll::Pending => return result,
            };
            drop(closed);
            self.0.changed.notify(usize::MAX);
        }
        result
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn total_listeners(&self) -> usize {
        self.0.changed.total_listeners()
    }
}

/// Per-stream gate guarding a byte-free stream open or first write against
/// concurrent `GOAWAY` or terminal connection closure.
pub(crate) struct OpeningCore<E> {
    admission: AdmissionCore<E>,
    listener: Option<EventListener>,
}

impl<E: Clone> OpeningCore<E> {
    /// The action is one byte-free open or the first QUIC write poll. A waiter
    /// parked for peer credit must also wake when the control stream closes admission.
    pub(crate) fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        action: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Result<Poll<T>, AdmissionRejection<E>> {
        let state = &self.admission.0;
        let closed = state.closed.lock();
        //= references/rfc/rfc9114.txt#section-5.2
        //# Endpoints MUST NOT initiate new requests or promise new pushes on the
        //# connection after receipt of a GOAWAY frame from the peer.  Clients
        //# MAY establish a new connection to send additional requests.
        if let Some(rejection) = &*closed {
            self.listener = None;
            return Err(rejection.clone());
        }
        let result = action(cx);
        if result.is_pending() {
            let listener = self.listener.get_or_insert_with(|| state.changed.listen());
            let _ = Pin::new(listener).poll(cx);
        } else {
            self.listener = None;
        }
        Ok(result)
    }
}

/// RFC 9114 §8 / RFC 9204 / RFC 9297 HTTP/3 application error code constants.
pub(crate) const H3_GENERAL_PROTOCOL_ERROR_CODE: u64 = 0x0101;
pub(crate) const H3_VERSION_FALLBACK_CODE: u64 = 0x0110;
pub(crate) const QPACK_DECOMPRESSION_FAILED_CODE: u64 = 0x0200;
pub(crate) const QPACK_DECODER_STREAM_ERROR_CODE: u64 = 0x0202;
pub(crate) const H3_DATAGRAM_ERROR_CODE: u64 = 0x0033;

/// Returns `true` when `code` is a recognized HTTP/3, QPACK, or HTTP Datagram
/// failure error code. Unknown and reserved (GREASE) codes return `false` and
/// are treated as equivalent to `H3_NO_ERROR` per RFC 9114 §8.
pub(crate) fn is_recognized_h3_failure_code(code: u64) -> bool {
    //= references/rfc/rfc9114.txt#section-8
    //# Because new error codes can be defined without negotiation (see
    //# Section 9), use of an error code in an unexpected context or receipt
    //# of an unknown error code MUST be treated as equivalent to
    //# H3_NO_ERROR.  However, closing a stream can have other effects
    //# regardless of the error code; for example, see Section 4.1.
    // These are the HTTP/3, QPACK and datagram error codes recognized by h3.
    (H3_GENERAL_PROTOCOL_ERROR_CODE..=H3_VERSION_FALLBACK_CODE).contains(&code)
        || (QPACK_DECOMPRESSION_FAILED_CODE..=QPACK_DECODER_STREAM_ERROR_CODE).contains(&code)
        || code == H3_DATAGRAM_ERROR_CODE
}

/// Validates an HTTP/3 request head (method, URI, headers, and optional exact
/// body length) against RFC 9114 §§3.1.2, 4.2, and 4.3.1 before opening a QUIC
/// request stream.
pub(crate) fn validate_h3_request_head(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    exact_body_len: Option<u64>,
) -> Result<Option<u64>, AioductError> {
    if method == Method::CONNECT {
        return Err(AioductError::Unsupported(
            "HTTP/3 CONNECT is not supported".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-3.1.2
    //# Prior to making requests for an origin whose scheme is not "https",
    //# the client MUST ensure the server is willing to serve that scheme.
    if let Some(scheme) = uri.scheme()
        && !scheme.as_str().eq_ignore_ascii_case("https")
    {
        return Err(AioductError::Unsupported(
            "HTTP/3 requires an HTTPS origin".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# This pseudo-header field MUST NOT be empty for "http" or "https"
    //# URIs; "http" or "https" URIs that do not contain a path component
    //# MUST include a value of / (ASCII 0x2f).  An OPTIONS request that
    //# does not include a path component includes the value * (ASCII
    //# 0x2a) for the :path pseudo-header field; see Section 7.1 of
    //# [HTTP].
    if uri.path() == "*" && method != Method::OPTIONS {
        return Err(AioductError::InvalidUrl(
            "HTTP/3 asterisk-form :path is valid only for OPTIONS".to_owned(),
        ));
    }

    //= references/rfc/rfc9114.txt#section-4.3.1
    //# The authority MUST NOT include the
    //# deprecated userinfo subcomponent for URIs of scheme "http" or
    //# "https".
    //
    //= references/rfc/rfc9114.txt#section-4.3.1
    //# If the :scheme pseudo-header field identifies a scheme that has a
    //# mandatory authority component (including "http" and "https"), the
    //# request MUST contain either an :authority pseudo-header field or a
    //# Host header field.  If these fields are present, they MUST NOT be
    //# empty.  If both fields are present, they MUST contain the same value.
    let mut hosts = headers.get_all(http::header::HOST).iter();
    match (uri.authority(), hosts.next()) {
        (None, None) => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 request requires an authority or Host field".to_owned(),
            ));
        }
        (Some(authority), _) if authority.as_str().contains('@') => {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority must not contain userinfo".to_owned(),
            ));
        }
        (_, Some(host)) if host.is_empty() || hosts.next().is_some() => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 Host must be a single nonempty field".to_owned(),
            ));
        }
        (None, Some(host)) if host.as_bytes().contains(&b'@') => {
            return Err(AioductError::InvalidUrl(
                "HTTP/3 :authority must not contain userinfo".to_owned(),
            ));
        }
        (Some(authority), Some(host)) if authority.as_str().as_bytes() != host.as_bytes() => {
            return Err(AioductError::InvalidHeader(
                "HTTP/3 authority and Host field disagree".to_owned(),
            ));
        }
        _ => {}
    }

    crate::h2_h3_field_policy::H2H3FieldPolicy::new(
        crate::h2_h3_field_policy::FieldProtocol::Http3,
        crate::h2_h3_field_policy::FieldDirection::Request,
    )
    .validate_headers(headers)?;

    let expected_length = crate::message_framing::parse_content_length(headers, "HTTP/3 request")?;
    if let Some(expected) = expected_length
        && let Some(exact) = exact_body_len
        && exact != expected
    {
        return Err(AioductError::InvalidHeader(format!(
            "HTTP/3 request body length {exact} does not match Content-Length {expected}"
        )));
    }
    Ok(expected_length)
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use http::{HeaderMap, Method, Uri};

    use crate::error::AioductError;

    use super::{
        AdmissionCore, AdmissionRejection, H3_DATAGRAM_ERROR_CODE, H3_GENERAL_PROTOCOL_ERROR_CODE,
        H3_VERSION_FALLBACK_CODE, OpeningCore, QPACK_DECODER_STREAM_ERROR_CODE,
        QPACK_DECOMPRESSION_FAILED_CODE, is_recognized_h3_failure_code, validate_h3_request_head,
    };

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzH3AdmissionOp {
        StartWatcher,
        PollWatcher(u8),
        DropWatcher(u8),
        OpenStream,
        PollOpeningPending(u8),
        PollOpeningReady(u8),
        WriteSubmittedStream(u8),
        DropOpening(u8),
        DrivePending { goaway: bool },
        DriveTerminal { cause: u32, goaway: bool },
    }

    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl CountingWaker {
        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct WatcherSlot {
        fut: Pin<Box<dyn Future<Output = ()>>>,
        waker_counter: Arc<CountingWaker>,
        has_listener: bool,
        waiting_for_wake: bool,
        done: bool,
    }

    struct OpeningSlot {
        gate: OpeningCore<u32>,
        waker_counter: Arc<CountingWaker>,
        has_listener: bool,
        waiting_for_wake: bool,
    }

    struct SubmittedStream {
        bytes_written: u64,
    }

    /// Drives `AdmissionCore` and `OpeningCore` through arbitrary interleavings
    /// of watchers, stream opens, first-byte submissions, `GOAWAY` observations,
    /// terminal closures, and cancellations, verifying RFC 9114 §5.2 admission
    /// ordering, wakeup delivery, and exact listener cleanup invariants.
    pub fn run_h3_admission_sequence(ops: &[FuzzH3AdmissionOp]) {
        const MAX_SLOTS: usize = 16;

        let admission = AdmissionCore::<u32>::default();
        let mut expected_closed: Option<AdmissionRejection<u32>> = None;
        let mut watchers: Vec<WatcherSlot> = Vec::new();
        let mut openings: Vec<OpeningSlot> = Vec::new();
        let mut submitted: Vec<SubmittedStream> = Vec::new();

        for &op in ops.iter().take(128) {
            match op {
                FuzzH3AdmissionOp::StartWatcher => {
                    if watchers.len() >= MAX_SLOTS {
                        continue;
                    }
                    let counter = Arc::new(CountingWaker::default());
                    let waker = Waker::from(Arc::clone(&counter));
                    let mut cx = Context::from_waker(&waker);
                    let mut fut: Pin<Box<dyn Future<Output = ()>>> =
                        Box::pin(admission.clone().closed());
                    let poll = fut.as_mut().poll(&mut cx);
                    if expected_closed.is_some() {
                        assert_eq!(
                            poll,
                            Poll::Ready(()),
                            "watcher started after close must resolve immediately"
                        );
                        watchers.push(WatcherSlot {
                            fut,
                            waker_counter: counter,
                            has_listener: false,
                            waiting_for_wake: false,
                            done: true,
                        });
                    } else {
                        assert_eq!(
                            poll,
                            Poll::Pending,
                            "watcher started while open must remain pending"
                        );
                        watchers.push(WatcherSlot {
                            fut,
                            waker_counter: counter,
                            has_listener: true,
                            waiting_for_wake: true,
                            done: false,
                        });
                    }
                }
                FuzzH3AdmissionOp::PollWatcher(idx) => {
                    if watchers.is_empty() {
                        continue;
                    }
                    let i = usize::from(idx) % watchers.len();
                    let slot = &mut watchers[i];
                    if slot.done {
                        continue;
                    }
                    let waker = Waker::from(Arc::clone(&slot.waker_counter));
                    let mut cx = Context::from_waker(&waker);
                    let poll = slot.fut.as_mut().poll(&mut cx);
                    if expected_closed.is_some() {
                        assert_eq!(
                            poll,
                            Poll::Ready(()),
                            "watcher polled after close must resolve"
                        );
                        slot.has_listener = false;
                        slot.waiting_for_wake = false;
                        slot.done = true;
                    } else {
                        assert_eq!(
                            poll,
                            Poll::Pending,
                            "watcher polled while open must remain pending"
                        );
                        slot.has_listener = true;
                        slot.waiting_for_wake = true;
                    }
                }
                FuzzH3AdmissionOp::DropWatcher(idx) => {
                    if !watchers.is_empty() {
                        let i = usize::from(idx) % watchers.len();
                        watchers.swap_remove(i);
                    }
                }
                FuzzH3AdmissionOp::OpenStream => {
                    if openings.len() < MAX_SLOTS {
                        openings.push(OpeningSlot {
                            gate: admission.opening(),
                            waker_counter: Arc::new(CountingWaker::default()),
                            has_listener: false,
                            waiting_for_wake: false,
                        });
                    }
                }
                FuzzH3AdmissionOp::PollOpeningPending(idx) => {
                    if openings.is_empty() {
                        continue;
                    }
                    let i = usize::from(idx) % openings.len();
                    let slot = &mut openings[i];
                    let waker = Waker::from(Arc::clone(&slot.waker_counter));
                    let mut cx = Context::from_waker(&waker);
                    let mut action_ran = false;
                    let result = slot.gate.poll(&mut cx, |_| {
                        action_ran = true;
                        Poll::<()>::Pending
                    });
                    match &expected_closed {
                        None => {
                            assert!(action_ran, "open admission must invoke opening action");
                            assert_eq!(result, Ok(Poll::Pending));
                            slot.has_listener = true;
                            slot.waiting_for_wake = true;
                        }
                        Some(expected_err) => {
                            assert!(
                                !action_ran,
                                "RFC 9114 §5.2 violation: opening action ran after {expected_err:?}"
                            );
                            assert_eq!(result, Err(expected_err.clone()));
                            slot.has_listener = false;
                            slot.waiting_for_wake = false;
                        }
                    }
                }
                FuzzH3AdmissionOp::PollOpeningReady(idx) => {
                    if openings.is_empty() {
                        continue;
                    }
                    let i = usize::from(idx) % openings.len();
                    let slot = &mut openings[i];
                    let waker = Waker::from(Arc::clone(&slot.waker_counter));
                    let mut cx = Context::from_waker(&waker);
                    let mut action_ran = false;
                    let result = slot.gate.poll(&mut cx, |_| {
                        action_ran = true;
                        Poll::Ready(1u64)
                    });
                    match &expected_closed {
                        None => {
                            assert!(action_ran, "open admission must invoke first-byte action");
                            assert_eq!(result, Ok(Poll::Ready(1u64)));
                            // Once the first byte is submitted, the opening gate is
                            // released and the stream may keep writing past GOAWAY.
                            openings.swap_remove(i);
                            if submitted.len() < MAX_SLOTS {
                                submitted.push(SubmittedStream { bytes_written: 1 });
                            }
                        }
                        Some(expected_err) => {
                            assert!(
                                !action_ran,
                                "RFC 9114 §5.2 violation: first byte submitted after {expected_err:?}"
                            );
                            assert_eq!(result, Err(expected_err.clone()));
                            slot.has_listener = false;
                            slot.waiting_for_wake = false;
                        }
                    }
                }
                FuzzH3AdmissionOp::WriteSubmittedStream(idx) => {
                    if !submitted.is_empty() {
                        let i = usize::from(idx) % submitted.len();
                        submitted[i].bytes_written = submitted[i].bytes_written.saturating_add(64);
                        assert!(submitted[i].bytes_written >= 1);
                    }
                }
                FuzzH3AdmissionOp::DropOpening(idx) => {
                    if !openings.is_empty() {
                        let i = usize::from(idx) % openings.len();
                        openings.swap_remove(i);
                    }
                }
                FuzzH3AdmissionOp::DrivePending { goaway } => {
                    let was_open = expected_closed.is_none();
                    let watcher_wakes_before: Vec<(bool, usize)> = watchers
                        .iter()
                        .map(|w| (w.waiting_for_wake, w.waker_counter.count()))
                        .collect();
                    let opening_wakes_before: Vec<(bool, usize)> = openings
                        .iter()
                        .map(|o| (o.waiting_for_wake, o.waker_counter.count()))
                        .collect();

                    let out = admission.drive(|| (Poll::Pending, goaway));
                    assert_eq!(out, Poll::Pending);

                    if was_open && goaway {
                        expected_closed = Some(AdmissionRejection::Goaway);
                        for (slot, (was_waiting, before)) in
                            watchers.iter_mut().zip(watcher_wakes_before)
                        {
                            if was_waiting {
                                assert!(
                                    slot.waker_counter.count() > before,
                                    "parked closed() watcher was not woken on GOAWAY"
                                );
                                slot.waiting_for_wake = false;
                            }
                        }
                        for (slot, (was_waiting, before)) in
                            openings.iter_mut().zip(opening_wakes_before)
                        {
                            if was_waiting {
                                assert!(
                                    slot.waker_counter.count() > before,
                                    "parked Opening was not woken on GOAWAY"
                                );
                                slot.waiting_for_wake = false;
                            }
                        }
                    }
                }
                FuzzH3AdmissionOp::DriveTerminal { cause, goaway } => {
                    let was_open = expected_closed.is_none();
                    let watcher_wakes_before: Vec<(bool, usize)> = watchers
                        .iter()
                        .map(|w| (w.waiting_for_wake, w.waker_counter.count()))
                        .collect();
                    let opening_wakes_before: Vec<(bool, usize)> = openings
                        .iter()
                        .map(|o| (o.waiting_for_wake, o.waker_counter.count()))
                        .collect();

                    let out = admission.drive(|| (Poll::Ready(cause), goaway));
                    assert_eq!(out, Poll::Ready(cause));

                    if was_open {
                        expected_closed = Some(AdmissionRejection::Terminal(cause));
                        for (slot, (was_waiting, before)) in
                            watchers.iter_mut().zip(watcher_wakes_before)
                        {
                            if was_waiting {
                                assert!(
                                    slot.waker_counter.count() > before,
                                    "parked closed() watcher was not woken on terminal close"
                                );
                                slot.waiting_for_wake = false;
                            }
                        }
                        for (slot, (was_waiting, before)) in
                            openings.iter_mut().zip(opening_wakes_before)
                        {
                            if was_waiting {
                                assert!(
                                    slot.waker_counter.count() > before,
                                    "parked Opening was not woken on terminal close"
                                );
                                slot.waiting_for_wake = false;
                            }
                        }
                    }
                }
            }

            let expected_listeners = watchers.iter().filter(|w| w.has_listener).count()
                + openings.iter().filter(|o| o.has_listener).count();
            assert_eq!(
                admission.total_listeners(),
                expected_listeners,
                "listener count drifted after {op:?}"
            );
        }

        // Verify a late watcher resolves immediately when already closed and
        // never leaks listeners after all handles drop.
        if expected_closed.is_some() {
            let mut late = std::pin::pin!(admission.clone().closed());
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(late.as_mut().poll(&mut cx), Poll::Ready(()));
        }

        // Verify a newly opened stream after closure never runs its action.
        if let Some(ref expected_err) = expected_closed {
            let mut late_opening = admission.opening();
            let mut cx = Context::from_waker(Waker::noop());
            let mut action_ran = false;
            let res = late_opening.poll(&mut cx, |_| {
                action_ran = true;
                Poll::Ready(())
            });
            assert!(!action_ran, "late Opening action ran after closure");
            assert_eq!(res, Err(expected_err.clone()));
        }

        drop(watchers);
        drop(openings);
        assert_eq!(
            admission.total_listeners(),
            0,
            "leaked listeners remained after dropping all watchers and openings"
        );
    }

    /// Exercises RFC 9114 §8 H3 error-code classification and RFC 9114 §§3.1.2,
    /// 4.2, and 4.3.1 request-head validation invariants.
    pub fn check_h3_error_code_and_request_validation(
        code: u64,
        method_idx: u8,
        raw_uri: &str,
        headers: &HeaderMap,
        exact_body_len: Option<u64>,
    ) {
        let recognized = is_recognized_h3_failure_code(code);
        // RFC 9114 §8.1: H3_NO_ERROR (0x100) and GREASE codes (0x1f * N + 0x21)
        // must never be classified as endpoint failures.
        if code == 0x100 || (code >= 0x21 && (code - 0x21).is_multiple_of(0x1f)) {
            assert!(
                !recognized,
                "H3_NO_ERROR or GREASE code {code:#x} must not be classified as failure"
            );
        }
        let expected_recognized = (H3_GENERAL_PROTOCOL_ERROR_CODE..=H3_VERSION_FALLBACK_CODE)
            .contains(&code)
            || (QPACK_DECOMPRESSION_FAILED_CODE..=QPACK_DECODER_STREAM_ERROR_CODE).contains(&code)
            || code == H3_DATAGRAM_ERROR_CODE;
        assert_eq!(recognized, expected_recognized);

        let method = match method_idx % 6 {
            0 => Method::GET,
            1 => Method::POST,
            2 => Method::PUT,
            3 => Method::HEAD,
            4 => Method::OPTIONS,
            _ => Method::CONNECT,
        };
        let Ok(uri) = raw_uri.parse::<Uri>() else {
            return;
        };

        let result = validate_h3_request_head(&method, &uri, headers, exact_body_len);
        if method == Method::CONNECT {
            assert!(
                matches!(result, Err(AioductError::Unsupported(_))),
                "CONNECT must be rejected as Unsupported, got {result:?}"
            );
            return;
        }
        if let Some(scheme) = uri.scheme()
            && !scheme.as_str().eq_ignore_ascii_case("https")
        {
            assert!(
                matches!(result, Err(AioductError::Unsupported(_))),
                "non-https scheme `{scheme}` must be rejected as Unsupported, got {result:?}"
            );
            return;
        }
        if uri.path() == "*" && method != Method::OPTIONS {
            assert!(
                matches!(result, Err(AioductError::InvalidUrl(_))),
                "asterisk-form path for {method} must be rejected as InvalidUrl, got {result:?}"
            );
            return;
        }
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            assert!(
                matches!(result, Err(AioductError::InvalidUrl(_))),
                "authority userinfo must be rejected as InvalidUrl, got {result:?}"
            );
            return;
        }
        if let Ok(Some(expected_cl)) = result
            && let Some(exact) = exact_body_len
        {
            assert_eq!(
                expected_cl, exact,
                "accepted Content-Length must match exact body length"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use http::{HeaderMap, HeaderValue, Method, Uri};

    use super::*;

    #[derive(Default)]
    struct WakeCounter(AtomicUsize);

    impl Wake for WakeCounter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn admission_core_orders_openings_watchers_and_goaway_cleanly() {
        let admission = AdmissionCore::<u32>::default();
        let watcher_wakes = Arc::new(WakeCounter::default());
        let watcher_waker = Waker::from(Arc::clone(&watcher_wakes));
        let mut watcher_cx = Context::from_waker(&watcher_waker);
        let mut watcher = pin!(admission.clone().closed());
        assert!(watcher.as_mut().poll(&mut watcher_cx).is_pending());
        assert_eq!(admission.total_listeners(), 1);

        let opening_wakes = Arc::new(WakeCounter::default());
        let opening_waker = Waker::from(Arc::clone(&opening_wakes));
        let mut opening_cx = Context::from_waker(&opening_waker);
        let mut opening = admission.opening();
        assert_eq!(
            opening.poll(&mut opening_cx, |_| Poll::<u8>::Pending),
            Ok(Poll::Pending)
        );
        // Repeated pending polls on the same opening reuse its single listener.
        assert_eq!(
            opening.poll(&mut opening_cx, |_| Poll::<u8>::Pending),
            Ok(Poll::Pending)
        );
        assert_eq!(admission.total_listeners(), 2);

        // A ready opening clears its listener immediately.
        let mut ready_opening = admission.opening();
        assert_eq!(
            ready_opening.poll(&mut opening_cx, |_| Poll::<u8>::Pending),
            Ok(Poll::Pending)
        );
        assert_eq!(admission.total_listeners(), 3);
        assert_eq!(
            ready_opening.poll(&mut opening_cx, |_| Poll::Ready(42u8)),
            Ok(Poll::Ready(42u8))
        );
        assert_eq!(admission.total_listeners(), 2);

        // Pending drive without GOAWAY keeps admission open.
        assert_eq!(admission.drive(|| (Poll::Pending, false)), Poll::Pending);
        assert_eq!(watcher_wakes.0.load(Ordering::SeqCst), 0);
        assert_eq!(opening_wakes.0.load(Ordering::SeqCst), 0);

        // GOAWAY closes admission and wakes both parked watcher and opening.
        assert_eq!(admission.drive(|| (Poll::Pending, true)), Poll::Pending);
        assert_eq!(watcher_wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(opening_wakes.0.load(Ordering::SeqCst), 1);
        assert_eq!(watcher.as_mut().poll(&mut watcher_cx), Poll::Ready(()));
        assert_eq!(
            opening.poll(&mut opening_cx, |_| -> Poll<u8> {
                panic!("action must not run after GOAWAY")
            }),
            Err(AdmissionRejection::Goaway)
        );

        // Late watcher resolves immediately with zero leaked listeners.
        let mut late = pin!(admission.clone().closed());
        assert_eq!(late.as_mut().poll(&mut watcher_cx), Poll::Ready(()));
        drop(opening);
        assert_eq!(admission.total_listeners(), 0);
    }

    #[test]
    fn admission_core_preserves_terminal_cause() {
        let admission = AdmissionCore::<u32>::default();
        assert_eq!(
            admission.drive(|| (Poll::Ready(77), false)),
            Poll::Ready(77)
        );
        let mut opening = admission.opening();
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            opening.poll(&mut cx, |_| -> Poll<()> {
                panic!("action must not run after terminal close")
            }),
            Err(AdmissionRejection::Terminal(77))
        );
        assert_eq!(admission.total_listeners(), 0);
    }

    #[test]
    fn recognized_h3_failure_code_matches_rfc_9114_boundaries() {
        assert!(!is_recognized_h3_failure_code(0x100));
        assert!(!is_recognized_h3_failure_code(0x21));
        assert!(!is_recognized_h3_failure_code(0x40));
        assert!(!is_recognized_h3_failure_code(0x111));
        assert!(!is_recognized_h3_failure_code(0x203));
        assert!(is_recognized_h3_failure_code(H3_DATAGRAM_ERROR_CODE));
        assert!(is_recognized_h3_failure_code(
            H3_GENERAL_PROTOCOL_ERROR_CODE
        ));
        assert!(is_recognized_h3_failure_code(H3_VERSION_FALLBACK_CODE));
        assert!(is_recognized_h3_failure_code(
            QPACK_DECOMPRESSION_FAILED_CODE
        ));
        assert!(is_recognized_h3_failure_code(
            QPACK_DECODER_STREAM_ERROR_CODE
        ));
    }

    #[test]
    fn validate_h3_request_head_enforces_rfc_9114_rules() {
        let https_uri: Uri = "https://example.com/resource".parse().unwrap();
        let http_uri: Uri = "http://example.com/resource".parse().unwrap();
        let userinfo_uri: Uri = "https://alice@example.com/resource".parse().unwrap();
        let star_uri: Uri = "*".parse().unwrap();
        let empty = HeaderMap::new();

        assert_eq!(
            validate_h3_request_head(&Method::GET, &https_uri, &empty, Some(0)).unwrap(),
            None
        );
        assert!(matches!(
            validate_h3_request_head(&Method::CONNECT, &https_uri, &empty, None),
            Err(AioductError::Unsupported(_))
        ));
        assert!(matches!(
            validate_h3_request_head(&Method::GET, &http_uri, &empty, None),
            Err(AioductError::Unsupported(_))
        ));
        assert!(matches!(
            validate_h3_request_head(&Method::GET, &userinfo_uri, &empty, None),
            Err(AioductError::InvalidUrl(_))
        ));

        let mut host_headers = HeaderMap::new();
        host_headers.insert(http::header::HOST, HeaderValue::from_static("example.com"));
        assert!(matches!(
            validate_h3_request_head(&Method::GET, &star_uri, &host_headers, None),
            Err(AioductError::InvalidUrl(_))
        ));
        assert!(validate_h3_request_head(&Method::OPTIONS, &star_uri, &host_headers, None).is_ok());

        host_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert!(matches!(
            validate_h3_request_head(&Method::POST, &https_uri, &host_headers, Some(5)),
            Err(AioductError::InvalidHeader(_))
        ));
        assert_eq!(
            validate_h3_request_head(&Method::POST, &https_uri, &host_headers, Some(10)).unwrap(),
            Some(10)
        );
    }
}
