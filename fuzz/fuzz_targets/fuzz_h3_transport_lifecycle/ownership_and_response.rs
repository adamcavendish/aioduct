use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use aioduct::__fuzz::h3_proto::headers::{decode_response_headers, response_forbids_content};
use aioduct::__fuzz::h3_proto::qpack::{Indexing, encode_empty_prefix, encode_field_line};
use aioduct::__fuzz::h3_transport::lifecycle::driver_lost;
use aioduct::__fuzz::h3_transport::ownership::{Opened, Opening, OwnerSender, RequestOwners};
use aioduct::__fuzz::h3_transport::response::{ResponseBody, ResponseOwners, closed_error};
use aioduct::error::AioductError;
use aioduct::{HttpProtocolError, QuicCloseKind};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body::{Body, Frame};

use crate::types_and_mocks::*;

type OnDropClose = (
    RequestOwners,
    HttpProtocolError,
    Arc<Mutex<Option<HttpProtocolError>>>,
);

pub(crate) struct ScriptFuture {
    pub(crate) remaining_pending: u8,
    pub(crate) value: u32,
    pub(crate) polled: Arc<AtomicUsize>,
    pub(crate) dropped: Arc<AtomicUsize>,
    pub(crate) on_drop_close: Option<OnDropClose>,
}

impl Future for ScriptFuture {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        self.polled.fetch_add(1, Ordering::SeqCst);
        if self.remaining_pending > 0 {
            self.remaining_pending -= 1;
            Poll::Pending
        } else {
            Poll::Ready(self.value)
        }
    }
}

impl Drop for ScriptFuture {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
        if let Some((owners, cause, expected)) = self.on_drop_close.take() {
            assert!(owners.active() >= 1);
            expected
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(|| cause.clone());
            owners.close(cause);
        }
    }
}

struct FakeSender {
    closing: AtomicBool,
    conn_error: AtomicBool,
    dropped: Arc<AtomicUsize>,
}

impl Drop for FakeSender {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

struct OpeningSlot {
    opening: Opening<ScriptFuture>,
    expected_value: u32,
    polled: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
    wakes: Arc<WakeCount>,
    closed_before_register: bool,
    terminal: bool,
}

struct SenderSlot {
    sender: OwnerSender<FakeSender>,
    dropped: Arc<AtomicUsize>,
    closing: Arc<AtomicBool>,
    conn_error: Arc<AtomicBool>,
    closed_before_register: bool,
}

/// Fuzz `ownership.rs` (`RequestOwners`, `Opening`, `Opened`, `OwnerSender`).
pub fn run_ownership_sequence(ops: &[FuzzOwnershipOp]) {
    let owners = RequestOwners::default();
    let mut openings: Vec<OpeningSlot> = Vec::new();
    let mut handoffs: Vec<Opened<u32>> = Vec::new();
    let mut senders: Vec<SenderSlot> = Vec::new();
    let expected_cause: Arc<Mutex<Option<HttpProtocolError>>> = Arc::default();

    for op in ops {
        match op {
            FuzzOwnershipOp::SpawnOpening {
                ready_after_polls,
                value,
                reentrant_close_on_drop,
            } => {
                let polled = Arc::new(AtomicUsize::new(0));
                let dropped = Arc::new(AtomicUsize::new(0));
                let was_closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let on_drop_close = (*reentrant_close_on_drop).then(|| {
                    (
                        owners.clone(),
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "reentrant close".to_owned(),
                        },
                        expected_cause.clone(),
                    )
                });
                let fut = ScriptFuture {
                    remaining_pending: *ready_after_polls,
                    value: *value,
                    polled: polled.clone(),
                    dropped: dropped.clone(),
                    on_drop_close,
                };
                let opening = owners.opening(fut);
                if was_closed {
                    assert_eq!(dropped.load(Ordering::SeqCst), 1);
                    assert_eq!(polled.load(Ordering::SeqCst), 0);
                }
                openings.push(OpeningSlot {
                    opening,
                    expected_value: *value,
                    polled,
                    dropped,
                    wakes: Arc::new(WakeCount::default()),
                    closed_before_register: was_closed,
                    terminal: false,
                });
            }
            FuzzOwnershipOp::PollOpening {
                index,
                reentrant_wake,
            } => {
                if openings.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % openings.len();
                let slot = &mut openings[idx];
                let waker = if *reentrant_wake {
                    let cause = HttpProtocolError::QuicClosed {
                        kind: QuicCloseKind::LocallyClosed,
                        message: "wake close".to_owned(),
                    };
                    Waker::from(Arc::new(ReentrantWake {
                        owners: owners.clone(),
                        cause,
                        count: slot.wakes.clone(),
                        closed: expected_cause.clone(),
                        fired: AtomicBool::new(false),
                    }))
                } else {
                    Waker::from(slot.wakes.clone())
                };
                let mut cx = Context::from_waker(&waker);
                if slot.terminal {
                    continue;
                }
                match Pin::new(&mut slot.opening).poll(&mut cx) {
                    Poll::Pending => {
                        assert!(slot.polled.load(Ordering::SeqCst) > 0);
                        assert!(
                            expected_cause
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_none()
                        );
                    }
                    Poll::Ready(Ok(opened)) => {
                        assert!(!slot.closed_before_register);
                        assert_eq!(opened.value, slot.expected_value);
                        assert!(opened.registration.is_some());
                        assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                        slot.terminal = true;
                        handoffs.push(opened);
                    }
                    Poll::Ready(Err(err)) => {
                        assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                        if let Some(expected) = expected_cause
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .as_ref()
                        {
                            assert_eq!(err.http_protocol(), Some(expected));
                        }
                        slot.terminal = true;
                    }
                }
            }
            FuzzOwnershipOp::DropOpening { index } => {
                if openings.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % openings.len();
                let slot = openings.remove(idx);
                let had_reentrant = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
                    && slot.dropped.load(Ordering::SeqCst) == 0;
                drop(slot.opening);
                assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                if had_reentrant && owners.active() == 0 && !handoffs.is_empty() {
                    unreachable!("dropped handoff registration unexpectedly");
                }
            }
            FuzzOwnershipOp::DropOpened { index } => {
                if handoffs.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % handoffs.len();
                drop(handoffs.remove(idx));
            }
            FuzzOwnershipOp::RegisterSender {
                closing,
                conn_error,
            } => {
                let dropped = Arc::new(AtomicUsize::new(0));
                let closing_flag = Arc::new(AtomicBool::new(*closing));
                let err_flag = Arc::new(AtomicBool::new(*conn_error));
                let was_closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some();
                let sender = owners.sender_handle(FakeSender {
                    closing: AtomicBool::new(*closing),
                    conn_error: AtomicBool::new(*conn_error),
                    dropped: dropped.clone(),
                });
                if was_closed {
                    assert_eq!(dropped.load(Ordering::SeqCst), 1);
                }
                senders.push(SenderSlot {
                    sender,
                    dropped,
                    closing: closing_flag,
                    conn_error: err_flag,
                    closed_before_register: was_closed,
                });
            }
            FuzzOwnershipOp::CheckSender {
                index,
                toggle_closing,
                toggle_conn_error,
            } => {
                if senders.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % senders.len();
                let slot = &senders[idx];
                let closed = expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some()
                    || slot.dropped.load(Ordering::SeqCst) > 0;
                let ready = slot.sender.is_ready_with(|s| {
                    if *toggle_closing {
                        let next = !s.closing.load(Ordering::SeqCst);
                        s.closing.store(next, Ordering::SeqCst);
                        slot.closing.store(next, Ordering::SeqCst);
                    }
                    if *toggle_conn_error {
                        let next = !s.conn_error.load(Ordering::SeqCst);
                        s.conn_error.store(next, Ordering::SeqCst);
                        slot.conn_error.store(next, Ordering::SeqCst);
                    }
                    !s.closing.load(Ordering::SeqCst) && !s.conn_error.load(Ordering::SeqCst)
                });
                if closed {
                    assert!(!ready);
                    let Err(err) = slot.sender.clone_with(|_| 1u8) else {
                        unreachable!("closed sender must return error");
                    };
                    if let Some(expected) = expected_cause
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                    {
                        assert_eq!(err.http_protocol(), Some(expected));
                    }
                } else {
                    let expected_ready = !slot.closing.load(Ordering::SeqCst)
                        && !slot.conn_error.load(Ordering::SeqCst);
                    assert_eq!(ready, expected_ready);
                    assert_eq!(slot.sender.clone_with(|_| 42u8), Ok(42u8));
                    assert!(!slot.closed_before_register);
                }
            }
            FuzzOwnershipOp::DropSender { index } => {
                if senders.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % senders.len();
                drop(senders.remove(idx));
            }
            FuzzOwnershipOp::Close(cause_spec) => {
                let cause = build_protocol(cause_spec);
                expected_cause
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(|| cause.clone());
                owners.close(cause);
                for slot in &openings {
                    assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                }
                for slot in &senders {
                    assert_eq!(slot.dropped.load(Ordering::SeqCst), 1);
                }
                assert_eq!(owners.active(), handoffs.len());
            }
        }
    }

    drop(openings);
    drop(handoffs);
    drop(senders);
    assert_eq!(owners.active(), 0);
}

pub(crate) struct ScriptBody {
    pub(crate) frames: VecDeque<FuzzResponseFrame>,
    pub(crate) dropped: Arc<AtomicBool>,
    pub(crate) on_drop_close: Option<(ResponseOwners, HttpProtocolError, Arc<AtomicBool>)>,
}

impl Body for ScriptBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AioductError>>> {
        let Some(next) = self.frames.pop_front() else {
            return Poll::Ready(None);
        };
        match next {
            FuzzResponseFrame::Data(bytes) => {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes)))))
            }
            FuzzResponseFrame::Trailers(pairs) => {
                let mut map = HeaderMap::new();
                for (k, v) in pairs {
                    if let (Ok(name), Ok(val)) = (
                        HeaderName::from_bytes(k.as_bytes()),
                        HeaderValue::from_bytes(v.as_bytes()),
                    ) {
                        map.append(name, val);
                    }
                }
                Poll::Ready(Some(Ok(Frame::trailers(map))))
            }
            FuzzResponseFrame::Pending => Poll::Pending,
            FuzzResponseFrame::UnusableError(spec) => {
                Poll::Ready(Some(Err(AioductError::HttpProtocol(build_protocol(&spec)))))
            }
            FuzzResponseFrame::AppError => {
                Poll::Ready(Some(Err(AioductError::Unsupported("app error".to_owned()))))
            }
            FuzzResponseFrame::Eof => Poll::Ready(None),
        }
    }
}

impl Drop for ScriptBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        if let Some((owners, cause, closed)) = self.on_drop_close.take() {
            assert!(owners.active() >= 1);
            closed.store(true, Ordering::SeqCst);
            owners.close(cause);
        }
    }
}

struct ResponseWake {
    owners: ResponseOwners,
    cause: HttpProtocolError,
    fired: AtomicBool,
    closed: Arc<AtomicBool>,
    count: Arc<WakeCount>,
}

impl Wake for ResponseWake {
    fn wake(self: Arc<Self>) {
        self.count.0.fetch_add(1, Ordering::SeqCst);
        if !self.fired.swap(true, Ordering::SeqCst) {
            self.closed.store(true, Ordering::SeqCst);
            self.owners.close(self.cause.clone());
        }
    }
}

struct ResponseSlot {
    body: ResponseBody<ScriptBody>,
    dropped: Arc<AtomicBool>,
    wakes: Arc<WakeCount>,
    finished: bool,
}

/// Fuzz `response.rs` (`ResponseOwners` and `ResponseBody` snapshot/revocation).
pub fn run_response_sequence(ops: &[FuzzResponseOp]) {
    let owners = ResponseOwners::default();
    let mut bodies: Vec<ResponseSlot> = Vec::new();
    let closed = Arc::new(AtomicBool::new(false));

    for op in ops {
        match op {
            FuzzResponseOp::Register {
                frames,
                reentrant_close_on_drop,
            } => {
                let dropped = Arc::new(AtomicBool::new(false));
                let on_drop_close = (*reentrant_close_on_drop).then(|| {
                    (
                        owners.clone(),
                        HttpProtocolError::Http3Stream {
                            code: None,
                            message: "reentrant response close".to_owned(),
                        },
                        closed.clone(),
                    )
                });
                let body = owners.register(ScriptBody {
                    frames: frames.iter().cloned().collect(),
                    dropped: dropped.clone(),
                    on_drop_close,
                });
                if closed.load(Ordering::SeqCst) {
                    assert!(dropped.load(Ordering::SeqCst));
                }
                bodies.push(ResponseSlot {
                    body,
                    dropped,
                    wakes: Arc::new(WakeCount::default()),
                    finished: false,
                });
            }
            FuzzResponseOp::Poll {
                index,
                reentrant_wake,
            } => {
                if bodies.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % bodies.len();
                let slot = &mut bodies[idx];
                let waker = if *reentrant_wake {
                    Waker::from(Arc::new(ResponseWake {
                        owners: owners.clone(),
                        cause: driver_lost(),
                        fired: AtomicBool::new(false),
                        closed: closed.clone(),
                        count: slot.wakes.clone(),
                    }))
                } else {
                    Waker::from(slot.wakes.clone())
                };
                let mut cx = Context::from_waker(&waker);
                match Pin::new(&mut slot.body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(_))) => {
                        assert!(!slot.finished);
                        slot.finished = true;
                        // Subsequent poll after error must yield None.
                        assert!(matches!(
                            Pin::new(&mut slot.body).poll_frame(&mut cx),
                            Poll::Ready(None)
                        ));
                    }
                    Poll::Ready(None) => {
                        slot.finished = true;
                    }
                    Poll::Pending => {}
                }
            }
            FuzzResponseOp::DropBody { index } => {
                if bodies.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % bodies.len();
                let slot = bodies.remove(idx);
                drop(slot.body);
                assert!(slot.dropped.load(Ordering::SeqCst));
            }
            FuzzResponseOp::Close(spec) => {
                closed.store(true, Ordering::SeqCst);
                owners.close(build_protocol(spec));
                for slot in &bodies {
                    assert!(slot.dropped.load(Ordering::SeqCst));
                }
                assert_eq!(owners.active(), 0);
            }
        }
    }

    drop(bodies);
    assert_eq!(owners.active(), 0);

    // Verify closed_error always prefixes ReceiveData.
    let err = closed_error(driver_lost());
    assert!(err.to_string().contains("receive response data"));
}

/// Fuzz production `h3_proto::headers` response head validation
/// (`response_forbids_content`, `decode_response_headers`).
pub fn check_response_head_validation(method_idx: u8, status_code: u16, headers: &HeaderMap) {
    let method = match method_idx % 5 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::OPTIONS,
        _ => Method::DELETE,
    };
    let Ok(status) = StatusCode::from_u16(status_code) else {
        return;
    };
    let forbids = response_forbids_content(&method, status);
    assert_eq!(
        forbids,
        method == Method::HEAD
            || status.is_informational()
            || matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
            )
    );
    let mut payload = Vec::new();
    encode_empty_prefix(&mut payload);
    encode_field_line(
        &mut payload,
        b":status",
        status.as_str().as_bytes(),
        Indexing::Default,
    );
    for (name, value) in headers {
        let indexing = if value.is_sensitive() {
            Indexing::NeverIndexed
        } else {
            Indexing::Default
        };
        encode_field_line(
            &mut payload,
            name.as_str().as_bytes(),
            value.as_bytes(),
            indexing,
        );
    }
    if let Ok(decoded) = decode_response_headers(&payload, &method, 64 * 1024)
        && forbids
    {
        assert_eq!(decoded.expected_body_len, Some(0));
    }
}
