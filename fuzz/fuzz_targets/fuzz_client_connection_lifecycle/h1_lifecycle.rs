use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::client_connection_lifecycle::{
    FuzzFinishHead, FuzzLocalEngine, FuzzSendEngine, FuzzTaskGroupHandle, FuzzUploadControl,
    gate_h1_local, gate_h1_send, make_h1_local, make_h1_send,
};
use aioduct::error::AioductError;
use aioduct::mode::ExecutionMode;
use aioduct::response::ResponseBody;
use bytes::Bytes;
use http::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use http::{Method, StatusCode};
use http_body::{Body, Frame, SizeHint};

use crate::virtual_clock::{ClockGuard, FuzzLocalRuntime, FuzzSendRuntime, poll_ready_fut};

const MAX_OPS: usize = 64;

#[derive(Clone, Debug)]
pub(crate) enum FuzzH1Frame {
    Data(Vec<u8>),
    Trailers(Vec<(String, String)>),
    PendingOnce,
    Error,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzH1ConnMode {
    Ready,
    GatedUpload,
    RequestClose,
    ResponseClose,
    NoConnectionReuse,
    UpgradeHandoff,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzH1PollOp {
    PollBody,
    ReleaseUpload,
    StepDriver,
    CloseTransport,
    CloseTaskGroup,
    DrainWorkers,
    DropBody,
}

struct MockResponseBody {
    frames: VecDeque<FuzzH1Frame>,
    pending_returned: bool,
    emitted_error: bool,
    report_end_after_last: bool,
    hint_lower: u64,
    hint_upper: Option<u64>,
    sent_bytes: u64,
    completed: Arc<AtomicBool>,
}

impl MockResponseBody {
    fn new(
        frames: &[FuzzH1Frame],
        report_end_after_last: bool,
        hint_lower: u64,
        hint_upper: Option<u64>,
        completed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            frames: frames.iter().cloned().collect(),
            pending_returned: false,
            emitted_error: false,
            report_end_after_last,
            hint_lower,
            hint_upper,
            sent_bytes: 0,
            completed,
        }
    }
}

impl Body for MockResponseBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.emitted_error {
            return Poll::Ready(None);
        }
        loop {
            let Some(front) = self.frames.front() else {
                self.completed.store(true, Ordering::Release);
                return Poll::Ready(None);
            };
            if matches!(front, FuzzH1Frame::PendingOnce) {
                if !self.pending_returned {
                    self.pending_returned = true;
                    return Poll::Pending;
                }
                self.pending_returned = false;
                let _ = self.frames.pop_front();
                continue;
            }
            self.pending_returned = false;
            return match self.frames.pop_front() {
                Some(FuzzH1Frame::Data(data)) => {
                    self.sent_bytes = self.sent_bytes.saturating_add(data.len() as u64);
                    if self.report_end_after_last && self.frames.is_empty() {
                        self.completed.store(true, Ordering::Release);
                    }
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from(data)))))
                }
                Some(FuzzH1Frame::Trailers(pairs)) => {
                    let mut map = HeaderMap::new();
                    for (name, value) in pairs {
                        if let (Ok(k), Ok(v)) = (
                            HeaderName::from_bytes(name.as_bytes()),
                            HeaderValue::from_str(&value),
                        ) {
                            map.append(k, v);
                        }
                    }
                    self.completed.store(true, Ordering::Release);
                    Poll::Ready(Some(Ok(Frame::trailers(map))))
                }
                Some(FuzzH1Frame::PendingOnce) => continue,
                Some(FuzzH1Frame::Error) => {
                    self.emitted_error = true;
                    Poll::Ready(Some(Err(AioductError::BodyStream {
                        message: "fuzz body error".to_owned(),
                    })))
                }
                None => {
                    self.completed.store(true, Ordering::Release);
                    Poll::Ready(None)
                }
            };
        }
    }

    fn is_end_stream(&self) -> bool {
        self.report_end_after_last && self.frames.is_empty() && !self.emitted_error
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.hint_lower.saturating_sub(self.sent_bytes));
        if let Some(upper) = self.hint_upper {
            hint.set_upper(upper.saturating_sub(self.sent_bytes));
        }
        hint
    }
}

fn expected_headers_from_frames(frames: &[FuzzH1Frame]) -> (Vec<u8>, Vec<HeaderMap>, bool) {
    let mut data = Vec::new();
    let mut trailers = Vec::new();
    let mut saw_trailer_boundary = false;
    for frame in frames {
        match frame {
            FuzzH1Frame::Data(bytes) => {
                if !saw_trailer_boundary {
                    data.extend_from_slice(bytes);
                }
            }
            FuzzH1Frame::Trailers(pairs) => {
                let mut map = HeaderMap::new();
                for (name, value) in pairs {
                    if let (Ok(k), Ok(v)) = (
                        HeaderName::from_bytes(name.as_bytes()),
                        HeaderValue::from_str(value),
                    ) {
                        map.append(k, v);
                    }
                }
                trailers.push(map);
                saw_trailer_boundary = true;
            }
            FuzzH1Frame::PendingOnce => {}
            FuzzH1Frame::Error => break,
        }
    }
    (data, trailers, saw_trailer_boundary)
}

fn build_response_head(conn_mode: FuzzH1ConnMode) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    let status = match conn_mode {
        FuzzH1ConnMode::ResponseClose => {
            headers.insert(CONNECTION, HeaderValue::from_static("close"));
            StatusCode::OK
        }
        FuzzH1ConnMode::UpgradeHandoff => {
            headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
            StatusCode::SWITCHING_PROTOCOLS
        }
        _ => {
            headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
            StatusCode::OK
        }
    };
    (status, headers)
}

#[allow(clippy::too_many_arguments)]
fn poll_h1_body_sequence_inner<M: ExecutionMode>(
    body: ResponseBody<M>,
    expected_data: &[u8],
    expected_trailers: &[HeaderMap],
    has_trailer_boundary: bool,
    expected_initial_hint: (u64, Option<u64>),
    ops: &[FuzzH1PollOp],
    upload: Option<FuzzUploadControl>,
    mut driver_op: impl FnMut(bool),
    group: Option<&FuzzTaskGroupHandle>,
    clock: &ClockGuard,
) -> (bool, bool, bool, bool) {
    let mut saw_error = false;
    let mut saw_error_before_complete = false;
    let mut saw_eof = false;
    let mut saw_trailer = false;
    let mut saw_end_stream_after_frame = false;
    let mut dropped_early = false;
    let mut got_data = Vec::new();
    let mut got_trailers = Vec::new();

    if !body.is_end_stream() {
        let initial_hint = body.size_hint();
        assert_eq!(initial_hint.lower(), expected_initial_hint.0);
        assert_eq!(initial_hint.upper(), expected_initial_hint.1);
    }

    let mut body_slot = Some(body);
    let mut cx = Context::from_waker(Waker::noop());

    for op in ops.iter().take(MAX_OPS) {
        match *op {
            FuzzH1PollOp::PollBody => {
                if let Some(body) = body_slot.as_mut()
                    && !saw_eof
                {
                    match Pin::new(&mut *body).poll_frame(&mut cx) {
                        Poll::Ready(Some(Ok(frame))) => {
                            match frame.into_data() {
                                Ok(bytes) => got_data.extend_from_slice(&bytes),
                                Err(frame) => {
                                    if let Ok(tr) = frame.into_trailers() {
                                        saw_trailer = true;
                                        got_trailers.push(tr);
                                    }
                                }
                            }
                            if body.is_end_stream() {
                                saw_end_stream_after_frame = true;
                            }
                        }
                        Poll::Ready(Some(Err(_))) => {
                            saw_error = true;
                            if !saw_trailer && !saw_end_stream_after_frame {
                                saw_error_before_complete = true;
                            }
                        }
                        Poll::Ready(None) => saw_eof = true,
                        Poll::Pending => {}
                    }
                }
            }
            FuzzH1PollOp::ReleaseUpload => {
                if let Some(ctrl) = upload.as_ref() {
                    ctrl.finish();
                }
                driver_op(false);
            }
            FuzzH1PollOp::StepDriver => driver_op(false),
            FuzzH1PollOp::CloseTransport => driver_op(true),
            FuzzH1PollOp::CloseTaskGroup => {
                if let Some(g) = group {
                    g.close();
                }
            }
            FuzzH1PollOp::DrainWorkers => clock.drain_tasks(),
            FuzzH1PollOp::DropBody => {
                if body_slot.take().is_some() && !saw_eof && !saw_error {
                    dropped_early = true;
                }
            }
        }
    }

    if body_slot.is_some() {
        let mut guard = 0usize;
        while !saw_eof && !saw_error && guard < 32 {
            guard += 1;
            let Some(body) = body_slot.as_mut() else {
                break;
            };
            match Pin::new(&mut *body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    match frame.into_data() {
                        Ok(bytes) => got_data.extend_from_slice(&bytes),
                        Err(frame) => {
                            if let Ok(tr) = frame.into_trailers() {
                                saw_trailer = true;
                                got_trailers.push(tr);
                            }
                        }
                    }
                    if body.is_end_stream() {
                        saw_end_stream_after_frame = true;
                    }
                }
                Poll::Ready(Some(Err(_))) => {
                    saw_error = true;
                    if !saw_trailer && !saw_end_stream_after_frame {
                        saw_error_before_complete = true;
                    }
                }
                Poll::Ready(None) => saw_eof = true,
                Poll::Pending => {
                    if let Some(ctrl) = upload.as_ref() {
                        ctrl.finish();
                    }
                    driver_op(false);
                    clock.poll_tasks_once();
                }
            }
        }
        if !saw_eof && !saw_error {
            dropped_early = true;
        }
        body_slot.take();
    }

    if !has_trailer_boundary {
        assert!(
            got_data.len() <= expected_data.len() && expected_data.starts_with(&got_data),
            "H1Body corrupted response DATA bytes"
        );
        assert!(
            got_trailers.len() <= expected_trailers.len()
                && expected_trailers.starts_with(&got_trailers),
            "H1Body corrupted response trailers"
        );
        if saw_eof && !saw_error {
            assert_eq!(got_data.as_slice(), expected_data);
            assert_eq!(got_trailers.as_slice(), expected_trailers);
        }
    } else if saw_eof && !saw_error {
        assert!(got_data.starts_with(expected_data));
        assert!(!got_trailers.is_empty() && got_trailers[0] == expected_trailers[0]);
    }

    let body_completed_cleanly = saw_eof || saw_trailer || saw_end_stream_after_frame;
    (
        saw_eof,
        saw_error_before_complete,
        dropped_early,
        body_completed_cleanly,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_h1_body_lifecycle_sequence(
    local_mode: bool,
    conn_mode: FuzzH1ConnMode,
    wait_for_ready_on_eof: bool,
    report_end_after_last: bool,
    hint_lower: u64,
    hint_upper: Option<u64>,
    frames: &[FuzzH1Frame],
    ops: &[FuzzH1PollOp],
) {
    let clock = ClockGuard::enter();
    let host = "example.com:80";
    let no_reuse = matches!(conn_mode, FuzzH1ConnMode::NoConnectionReuse);
    let (status, headers) = build_response_head(conn_mode);
    let (expected_data, expected_trailers, has_trailer_boundary) =
        expected_headers_from_frames(frames);
    let expected_hint = (hint_lower, hint_upper);
    let response_head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
    let method = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
        Method::POST
    } else {
        Method::GET
    };
    let head = FuzzFinishHead {
        host,
        status,
        headers: &headers,
        method: &method,
        wait_for_ready_on_eof,
    };
    let must_not_reuse = matches!(
        conn_mode,
        FuzzH1ConnMode::RequestClose
            | FuzzH1ConnMode::ResponseClose
            | FuzzH1ConnMode::NoConnectionReuse
            | FuzzH1ConnMode::UpgradeHandoff
    );
    let initially_empty = report_end_after_last && frames.is_empty();

    if local_mode {
        let engine = FuzzLocalEngine::<FuzzLocalRuntime>::new(no_reuse);
        let Some((mut conn, mut driver, group, io)) = make_h1_local(engine.pool_now(), true, &[])
        else {
            return;
        };
        if matches!(conn_mode, FuzzH1ConnMode::RequestClose) {
            conn.set_h1_request_close(true);
        }
        let upload = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
            let Some((_, ctrl)) = gate_h1_local(&mut conn, &mut driver, &io, response_head) else {
                driver.close();
                return;
            };
            Some(ctrl)
        } else {
            None
        };
        let inner_completed = Arc::new(AtomicBool::new(false));
        let mock_body = MockResponseBody::new(
            frames,
            report_end_after_last,
            hint_lower,
            hint_upper,
            Arc::clone(&inner_completed),
        );
        let Some(Some(body)) = poll_ready_fut(engine.finish_custom_response(conn, head, mock_body))
        else {
            driver.close();
            return;
        };
        let (saw_eof, saw_error, dropped_early, completed) = poll_h1_body_sequence_inner(
            body,
            &expected_data,
            &expected_trailers,
            has_trailer_boundary,
            expected_hint,
            ops,
            upload.clone(),
            |close| {
                if close {
                    driver.close();
                } else {
                    driver.poll_step();
                }
            },
            group.as_ref(),
            &clock,
        );
        if let Some(ctrl) = upload {
            ctrl.finish();
        }
        driver.poll_step();
        clock.drain_tasks();

        let completed = completed || inner_completed.load(Ordering::Acquire);
        if must_not_reuse || saw_error || (dropped_early && !completed && !initially_empty) {
            assert!(
                !engine.checkout_and_drop(host),
                "non-reusable, errored, or abandoned local H1 connection must never return to pool (mode={conn_mode:?})"
            );
        }
        if dropped_early
            && !saw_eof
            && !completed
            && !initially_empty
            && !matches!(conn_mode, FuzzH1ConnMode::UpgradeHandoff)
            && let Some(g) = &group
        {
            assert!(
                g.is_closing(),
                "abandoned local H1 body must arm CloseOnDrop"
            );
        }
        let _ = engine.checkout_and_drop(host);
        engine.assert_pool_empty("local H1 teardown");
        assert!(clock.local_spawns() <= 2);
        drop(engine);
        driver.close();
        clock.drain_tasks();
        assert_eq!(clock.pending_tasks(), 0, "local H1 tasks leaked");
        assert_eq!(clock.pending_timers(), 0, "local H1 timers leaked");
    } else {
        let engine = FuzzSendEngine::<FuzzSendRuntime>::new(no_reuse);
        let Some((mut conn, mut driver, group, io)) = make_h1_send(engine.pool_now(), true, &[])
        else {
            return;
        };
        if matches!(conn_mode, FuzzH1ConnMode::RequestClose) {
            conn.set_h1_request_close(true);
        }
        let upload = if matches!(conn_mode, FuzzH1ConnMode::GatedUpload) {
            let Some((_, ctrl)) = gate_h1_send(&mut conn, &mut driver, &io, response_head) else {
                driver.close();
                return;
            };
            Some(ctrl)
        } else {
            None
        };
        let inner_completed = Arc::new(AtomicBool::new(false));
        let mock_body = MockResponseBody::new(
            frames,
            report_end_after_last,
            hint_lower,
            hint_upper,
            Arc::clone(&inner_completed),
        );
        let Some(Some(body)) = poll_ready_fut(engine.finish_custom_response(conn, head, mock_body))
        else {
            driver.close();
            return;
        };
        let (saw_eof, saw_error, dropped_early, completed) = poll_h1_body_sequence_inner(
            body,
            &expected_data,
            &expected_trailers,
            has_trailer_boundary,
            expected_hint,
            ops,
            upload.clone(),
            |close| {
                if close {
                    driver.close();
                } else {
                    driver.poll_step();
                }
            },
            group.as_ref(),
            &clock,
        );
        if let Some(ctrl) = upload {
            ctrl.finish();
        }
        driver.poll_step();
        clock.drain_tasks();

        let completed = completed || inner_completed.load(Ordering::Acquire);
        if must_not_reuse || saw_error || (dropped_early && !completed && !initially_empty) {
            assert!(
                !engine.checkout_and_drop(host),
                "non-reusable, errored, or abandoned send H1 connection must never return to pool (mode={conn_mode:?})"
            );
        }
        if dropped_early
            && !saw_eof
            && !completed
            && !initially_empty
            && !matches!(conn_mode, FuzzH1ConnMode::UpgradeHandoff)
            && let Some(g) = &group
        {
            assert!(
                g.is_closing(),
                "abandoned send H1 body must arm CloseOnDrop"
            );
        }
        let _ = engine.checkout_and_drop(host);
        engine.assert_pool_empty("send H1 teardown");
        assert!(clock.send_spawns() <= 2);
        drop(engine);
        driver.close();
        clock.drain_tasks();
        assert_eq!(clock.pending_tasks(), 0, "send H1 tasks leaked");
        assert_eq!(clock.pending_timers(), 0, "send H1 timers leaked");
    }
}

pub(crate) fn run_h1_wire_lifecycle_scenario(
    response_kind: u8,
    wait_for_ready_on_eof: bool,
    drop_after_first_frame: bool,
    release_upload_before_eof: bool,
    payload: &[u8],
) {
    let clock = ClockGuard::enter();
    let host = "example.com:80";
    let bounded = &payload[..payload.len().min(64)];
    let (wire, expect_reusable, expect_truncated) = match response_kind % 4 {
        0 => {
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                bounded.len()
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, true, false)
        }
        1 => {
            let mut buf =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                    .to_vec();
            if !bounded.is_empty() {
                buf.extend_from_slice(format!("{:x}\r\n", bounded.len()).as_bytes());
                buf.extend_from_slice(bounded);
                buf.extend_from_slice(b"\r\n");
            }
            buf.extend_from_slice(b"0\r\nx-fuzz: ok\r\n\r\n");
            (buf, true, false)
        }
        2 => {
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                bounded.len()
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, false, false)
        }
        _ => {
            let mut buf = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                bounded.len().saturating_add(16)
            )
            .into_bytes();
            buf.extend_from_slice(bounded);
            (buf, false, true)
        }
    };

    let engine = FuzzSendEngine::<FuzzSendRuntime>::new(false);
    let Some((mut conn, mut driver, group, io)) = make_h1_send(engine.pool_now(), true, &[]) else {
        return;
    };
    let Some((resp, upload)) = gate_h1_send(&mut conn, &mut driver, &io, &wire) else {
        driver.close();
        return;
    };
    if expect_truncated {
        io.finish_read();
    }
    let Some(Some(mut body)) = poll_ready_fut(engine.finish_wire_response(
        conn,
        host,
        resp,
        &Method::POST,
        wait_for_ready_on_eof,
    )) else {
        driver.close();
        return;
    };

    let mut cx = Context::from_waker(Waker::noop());
    let mut collected = Vec::new();
    let mut saw_error = false;
    let mut saw_eof = false;
    let mut saw_first = false;

    for _ in 0..32 {
        driver.poll_step();
        match Pin::new(&mut body).poll_frame(&mut cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    collected.extend_from_slice(&data);
                }
                saw_first = true;
                if drop_after_first_frame {
                    break;
                }
            }
            Poll::Ready(Some(Err(_))) => {
                saw_error = true;
                break;
            }
            Poll::Ready(None) => {
                saw_eof = true;
                break;
            }
            Poll::Pending => {
                if release_upload_before_eof {
                    upload.finish();
                    driver.poll_step();
                } else {
                    break;
                }
            }
        }
    }

    if saw_first && drop_after_first_frame && !saw_eof && !saw_error {
        drop(body);
        if let Some(g) = &group {
            let _ = g.is_closing();
        }
    } else {
        drop(body);
    }

    upload.finish();
    driver.poll_step();
    clock.drain_tasks();

    if saw_eof && !saw_error && !expect_truncated {
        assert_eq!(collected.as_slice(), bounded);
    }
    if expect_truncated || saw_error {
        assert!(
            !engine.checkout_and_drop(host),
            "truncated/errored wire H1 connection must never return to pool"
        );
    } else if !expect_reusable {
        assert!(
            !engine.checkout_and_drop(host),
            "Connection: close wire H1 connection must never return to pool"
        );
    }
    let _ = engine.checkout_and_drop(host);
    engine.assert_pool_empty("wire H1 teardown");
    drop(engine);
    driver.close();
    clock.drain_tasks();
    assert_eq!(clock.pending_tasks(), 0, "wire H1 tasks leaked");
    assert_eq!(clock.pending_timers(), 0, "wire H1 timers leaked");
}
