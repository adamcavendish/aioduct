use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::h2_proto::settings::LocalSettings;
use aioduct::__fuzz::observer::{RequestObservationHandle, allocate_connection_association};
use aioduct::__fuzz::pool::FuzzActiveStreamPermit;
use aioduct::__fuzz::runtime::FuzzTaskGroup;
use aioduct::__fuzz::upgrade::{
    Channel, FuzzPendingUpgrade, HandoffMetadata, HandoffRequest, LocalH1Handoff,
    channel_new_for_test, error_from_io_ref, h2_handshake_with_fn_now, handoff_start, io_error,
    protocol_from_static,
};
use aioduct::mode::{LocalMode, SendMode};
use aioduct::observer::{
    ChannelDetachReason, ChannelHandoffMode, ChannelIoOperation, Interest, RequestInfo,
};
use aioduct::runtime::RuntimeCompletion;
use aioduct::upgrade::{RawUpgraded, Upgraded};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use hyper::rt::{Read, Write};

use crate::types_and_mocks::*;

// ── Track 2: HTTP/2 Extended CONNECT & plain CONNECT upgrades ────────────────

fn push_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn encode_h2_status_headers(status: u16) -> Vec<u8> {
    match status {
        200 => vec![0x88],
        204 => vec![0x89],
        206 => vec![0x8a],
        304 => vec![0x8b],
        400 => vec![0x8c],
        404 => vec![0x8d],
        500 => vec![0x8e],
        _ => {
            let s = format!("{:03}", status.clamp(100, 599));
            let mut out = Vec::with_capacity(5);
            out.push(0x08); // literal without indexing, name index 8 (:status)
            out.push(3);
            out.extend_from_slice(s.as_bytes());
            out
        }
    }
}

/// Execute Track 2: in-memory Hyper HTTP/2 Extended CONNECT / plain CONNECT upgrades.
pub(crate) fn run_h2_extended_connect_sequence(scenario: &FuzzH2ConnectScenario) {
    let obs = RecordingObserver::new(scenario.interest_bits);
    let mut wire = Vec::new();
    match scenario.server_connect_setting {
        0 => push_h2_frame(&mut wire, 0x04, 0x00, 0, &[]),
        1 => push_h2_frame(
            &mut wire,
            0x04,
            0x00,
            0,
            &[0x00, 0x08, 0x00, 0x00, 0x00, 0x00],
        ),
        _ => push_h2_frame(
            &mut wire,
            0x04,
            0x00,
            0,
            &[0x00, 0x08, 0x00, 0x00, 0x00, 0x01],
        ),
    }
    push_h2_frame(&mut wire, 0x04, 0x01, 0, &[]); // SETTINGS ACK

    let mock = MockIo::from_bytes(&wire, scenario.read_chunk_cap);
    let mut cx = Context::from_waker(Waker::noop());
    let (sender, conn_fut) = h2_handshake_with_fn_now::<_, EmptyBody>(
        FuzzPollRuntime::now,
        mock.handle(),
        LocalSettings::default(),
    );
    let mut conn_fut: Pin<Box<dyn Future<Output = ()>>> = conn_fut;
    let mut conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    if !conn_done {
        conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    }

    let mut req_builder = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/ws");
    if scenario.protocol.is_none() {
        req_builder = req_builder.uri("example.com:443");
    }
    let Ok(mut req) = req_builder.body(EmptyBody::new()) else {
        clear_send_tasks();
        return;
    };
    let selected_protocol = scenario.protocol.as_deref().map(|p| {
        if p == "websocket" {
            "websocket"
        } else {
            "connect-ip"
        }
    });
    if let Some(proto) = selected_protocol {
        req.extensions_mut().insert(protocol_from_static(proto));
    }

    let mut send_fut = pin!(sender.send_request(req));
    let mut send_done = false;
    let mut opened_resp = None;
    if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
        send_done = true;
        opened_resp = res.ok();
    }
    if !conn_done {
        conn_done = conn_fut.as_mut().poll(&mut cx).is_ready();
    }
    drain_send_tasks();

    // Push server response HEADERS + optional DATA / RST_STREAM / GOAWAY.
    let mut server_reply = Vec::new();
    let h_flags = if scenario.headers_end_stream {
        0x05 // END_HEADERS | END_STREAM
    } else {
        0x04 // END_HEADERS
    };
    let hpack = encode_h2_status_headers(scenario.response_status);
    push_h2_frame(&mut server_reply, 0x01, h_flags, 1, &hpack);

    let mut expected = Vec::new();
    if !scenario.headers_end_stream {
        for (idx, chunk) in scenario.server_data_chunks.iter().take(6).enumerate() {
            let clamped = &chunk[..chunk.len().min(64)];
            let is_last = idx + 1 == scenario.server_data_chunks.len().min(6);
            let d_flags = if is_last && scenario.data_end_stream {
                0x01
            } else {
                0x00
            };
            push_h2_frame(&mut server_reply, 0x00, d_flags, 1, clamped);
            expected.extend_from_slice(clamped);
        }
    }
    if let Some(code) = scenario.rst_stream_code {
        push_h2_frame(&mut server_reply, 0x03, 0x00, 1, &code.to_be_bytes());
    }
    if let Some(code) = scenario.goaway_code {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&code.to_be_bytes());
        push_h2_frame(&mut server_reply, 0x07, 0x00, 0, &payload);
    }
    mock.push_read(&server_reply);

    for _ in 0..8 {
        drain_send_tasks();
        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
            conn_done = true;
        }
        if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            opened_resp = res.ok();
            break;
        }
        if conn_done && send_done {
            break;
        }
    }
    let Some(opened_resp) = opened_resp else {
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    };
    let Some(upgrade_io) = opened_resp.upgrade else {
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    };

    let active = Arc::new(AtomicUsize::new(0));
    let permit = FuzzActiveStreamPermit::legacy_for_fuzz(active.clone());
    assert_eq!(active.load(Ordering::Acquire), 1);

    let pending = FuzzPendingUpgrade::h2(upgrade_io, Some(permit));
    if scenario.drop_unclaimed {
        drop(pending);
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "dropping unclaimed PendingUpgrade::H2 must release permit"
        );
        clear_send_tasks();
        obs.check_interest_gating();
        return;
    }

    let mode = if selected_protocol.is_some() {
        ChannelHandoffMode::Http2ExtendedConnect
    } else {
        ChannelHandoffMode::Http2Connect
    };
    let status =
        StatusCode::from_u16(scenario.response_status.clamp(100, 599)).unwrap_or(StatusCode::OK);
    let meta = if status.is_success() {
        make_handoff_meta(
            mode,
            status,
            selected_protocol,
            interest_from_bits(scenario.interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
        )
    } else {
        None
    };

    if scenario.local_mode {
        let resp =
            make_observed_local_response(&obs, status, Version::HTTP_2, meta, Some(pending), None);
        if scenario.cancel_after_first_poll {
            {
                let mut fut = pin!(resp.upgrade());
                let _ = fut.as_mut().poll(&mut cx);
            }
            assert_eq!(active.load(Ordering::Acquire), 0);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut fut = pin!(resp.upgrade());
        let mut upgraded = None;
        for _ in 0..8 {
            drain_send_tasks();
            if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                conn_done = true;
            }
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
        }
        if let Some(u) = upgraded {
            assert_eq!(active.load(Ordering::Acquire), 1);
            let check_expected =
                if scenario.rst_stream_code.is_some() || scenario.goaway_code.is_some() {
                    &[][..]
                } else {
                    &expected[..]
                };
            let mut raw_opt: Option<RawUpgraded<LocalMode>> = None;
            let mut u_opt: Option<Upgraded<LocalMode>> = Some(u);
            for op in scenario.ops.iter().take(16) {
                match op {
                    FuzzStreamOp::Read { cap } => {
                        let size = (*cap as usize).min(MAX_BUFFER_CAP);
                        let mut buf = vec![0u8; size];
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut buf);
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_read(&mut cx, hbuf.unfilled());
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_read(&mut cx, hbuf.unfilled());
                        }
                    }
                    FuzzStreamOp::Write { data } => {
                        let slice = &data[..data.len().min(64)];
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_write(&mut cx, slice);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_write(&mut cx, slice);
                        }
                    }
                    FuzzStreamOp::Flush => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_flush(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_flush(&mut cx);
                        }
                    }
                    FuzzStreamOp::Shutdown => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_shutdown(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_shutdown(&mut cx);
                        }
                    }
                    FuzzStreamOp::StepDriver => {
                        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                            conn_done = true;
                        }
                        drain_send_tasks();
                    }
                    FuzzStreamOp::IntoInner => {
                        if let Some(u) = u_opt.take() {
                            raw_opt = Some(u.into_inner());
                            assert_eq!(active.load(Ordering::Acquire), 1);
                        }
                    }
                    FuzzStreamOp::DropHandle => {
                        u_opt.take();
                        raw_opt.take();
                        assert_eq!(active.load(Ordering::Acquire), 0);
                    }
                    FuzzStreamOp::CloseGroup | FuzzStreamOp::DropDriver => {}
                }
            }
            let _ = check_expected;
            drop(u_opt);
            drop(raw_opt);
        }
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "H2 ActiveStreamPermit leaked after upgrade teardown"
        );
    } else {
        let resp =
            make_observed_send_response(&obs, status, Version::HTTP_2, meta, Some(pending), None);
        if scenario.cancel_after_first_poll {
            {
                let mut fut = pin!(resp.upgrade());
                let _ = fut.as_mut().poll(&mut cx);
            }
            assert_eq!(active.load(Ordering::Acquire), 0);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut fut = pin!(resp.upgrade());
        let mut upgraded = None;
        for _ in 0..8 {
            drain_send_tasks();
            if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                conn_done = true;
            }
            if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
        }
        if let Some(u) = upgraded {
            assert_eq!(active.load(Ordering::Acquire), 1);
            let mut raw_opt: Option<RawUpgraded<SendMode>> = None;
            let mut u_opt: Option<Upgraded<SendMode>> = Some(u);
            for op in scenario.ops.iter().take(16) {
                match op {
                    FuzzStreamOp::Read { cap } => {
                        let size = (*cap as usize).min(MAX_BUFFER_CAP);
                        let mut buf = vec![0u8; size];
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut buf);
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_read(&mut cx, hbuf.unfilled());
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_read(&mut cx, hbuf.unfilled());
                        }
                    }
                    FuzzStreamOp::Write { data } => {
                        let slice = &data[..data.len().min(64)];
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_write(&mut cx, slice);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_write(&mut cx, slice);
                        }
                    }
                    FuzzStreamOp::Flush => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_flush(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_flush(&mut cx);
                        }
                    }
                    FuzzStreamOp::Shutdown => {
                        if let Some(u) = u_opt.as_mut() {
                            let _ = Pin::new(u).poll_shutdown(&mut cx);
                        } else if let Some(r) = raw_opt.as_mut() {
                            let _ = Pin::new(r).poll_shutdown(&mut cx);
                        }
                    }
                    FuzzStreamOp::StepDriver => {
                        if !conn_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                            conn_done = true;
                        }
                        drain_send_tasks();
                    }
                    FuzzStreamOp::IntoInner => {
                        if let Some(u) = u_opt.take() {
                            raw_opt = Some(u.into_inner());
                            assert_eq!(active.load(Ordering::Acquire), 1);
                        }
                    }
                    FuzzStreamOp::DropHandle => {
                        u_opt.take();
                        raw_opt.take();
                        assert_eq!(active.load(Ordering::Acquire), 0);
                    }
                    FuzzStreamOp::CloseGroup | FuzzStreamOp::DropDriver => {}
                }
            }
            drop(u_opt);
            drop(raw_opt);
        }
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "H2 ActiveStreamPermit leaked after upgrade teardown"
        );
    }

    let _ = mock.written();
    clear_send_tasks();
    obs.check_interest_gating();
}

// ── Track 3: observation.rs state machine & reference oracle ─────────────────

#[derive(Debug)]
struct MarkerError(u64);

impl std::fmt::Display for MarkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "marker-{}", self.0)
    }
}

impl std::error::Error for MarkerError {}

/// Execute Track 3: `HandoffRequest`, `HandoffMetadata`, `Handoff`, `Channel`, and `io_error`.
pub(crate) fn run_observation_sequence(scenario: &FuzzObservationScenario) {
    let eff = interest_from_bits(scenario.interest_bits);
    let obs = RecordingObserver::new(scenario.interest_bits);

    let method = match scenario.method_kind % 5 {
        0 => Method::GET,
        1 => Method::CONNECT,
        2 => Method::POST,
        3 => Method::HEAD,
        _ => Method::OPTIONS,
    };
    let version = match scenario.version_kind % 4 {
        0 => Version::HTTP_10,
        1 => Version::HTTP_11,
        2 => Version::HTTP_2,
        _ => Version::HTTP_3,
    };
    let status = StatusCode::from_u16(scenario.status.clamp(100, 599)).unwrap_or(StatusCode::OK);

    // 1. Capture HandoffRequest and compare against independent RFC 9110 §7.8 oracle.
    let mut req_builder = Request::builder().method(method.clone()).uri("/ws");
    let mut oracle_has_conn_upgrade = false;
    for raw in scenario.connection_headers.iter().take(4) {
        if let Ok(val) = HeaderValue::from_bytes(raw) {
            if let Ok(s) = val.to_str()
                && s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                oracle_has_conn_upgrade = true;
            }
            req_builder = req_builder.header(http::header::CONNECTION, val);
        }
    }
    let mut oracle_has_upgrade_hdr = false;
    if let Some(raw_upg) = &scenario.request_upgrade_header
        && let Ok(val) = HeaderValue::from_bytes(raw_upg)
    {
        oracle_has_upgrade_hdr = true;
        req_builder = req_builder.header(http::header::UPGRADE, val);
    }

    if let Ok(mut req) = req_builder.body(()) {
        if scenario.request_protocol.is_some() {
            req.extensions_mut()
                .insert(protocol_from_static("websocket"));
        }
        let handle = RequestObservationHandle::new(
            &obs,
            RequestInfo {
                method: req.method(),
                initial_uri: req.uri(),
            },
            None,
        );
        if let Some(handle) = handle {
            if let Some(counter) = handle.attempt_counter() {
                req.extensions_mut().insert(counter);
            }
            let captured = HandoffRequest::capture(&req);
            let wants_any =
                eff.intersects(Interest::RESPONSE_CHANNEL_HANDOFF | Interest::CHANNEL_LIFECYCLE);
            assert_eq!(captured.is_some(), wants_any);
            if let Some(captured) = captured {
                let mut resp_headers = HeaderMap::new();
                if let Some(raw_resp_upg) = &scenario.response_upgrade_header
                    && let Ok(val) = HeaderValue::from_bytes(raw_resp_upg)
                {
                    resp_headers.insert(HeaderName::from_static("upgrade"), val);
                }
                let assoc_calls = AtomicUsize::new(0);
                let metadata =
                    HandoffMetadata::selected(&captured, version, status, &resp_headers, || {
                        assoc_calls.fetch_add(1, Ordering::AcqRel);
                        allocate_connection_association()
                    });
                let oracle_selected = match version {
                    Version::HTTP_11
                        if oracle_has_upgrade_hdr
                            && oracle_has_conn_upgrade
                            && status == StatusCode::SWITCHING_PROTOCOLS =>
                    {
                        true
                    }
                    Version::HTTP_10 | Version::HTTP_11
                        if method == Method::CONNECT && status.is_success() =>
                    {
                        true
                    }
                    Version::HTTP_2 if method == Method::CONNECT && status.is_success() => true,
                    _ => false,
                };
                assert_eq!(
                    metadata.is_some(),
                    oracle_selected,
                    "HandoffMetadata::selected diverged from protocol oracle"
                );
                if metadata.is_some() {
                    let expected_alloc =
                        usize::from(eff.contains(Interest::RESPONSE_CHANNEL_HANDOFF));
                    assert_eq!(assoc_calls.load(Ordering::Acquire), expected_alloc);
                }

                // 2. Drive Handoff state machine.
                if let Some(meta) = metadata {
                    let mut handoff = Some(handoff_start(obs.clone(), meta));
                    let mut failed_once = false;
                    let mut succeeded_called = false;
                    let mut produced_channel: Option<Box<Channel>> = None;
                    for op in scenario.handoff_ops.iter().take(8) {
                        match op {
                            FuzzHandoffOp::Resolved => {
                                if let Some(h) = handoff.as_mut() {
                                    h.resolved();
                                }
                            }
                            FuzzHandoffOp::Failed { error_kind } => {
                                if !failed_once && let Some(h) = handoff.as_mut() {
                                    failed_once = true;
                                    let err = error_from_io_ref(&io_error_from_byte(*error_kind));
                                    h.failed(&err);
                                }
                            }
                            FuzzHandoffOp::Succeeded => {
                                if !failed_once && let Some(h) = handoff.take() {
                                    succeeded_called = true;
                                    produced_channel = h.succeeded();
                                }
                            }
                            FuzzHandoffOp::Drop => {
                                handoff.take();
                            }
                        }
                    }
                    assert_eq!(
                        produced_channel.is_some(),
                        succeeded_called && eff.contains(Interest::CHANNEL_LIFECYCLE),
                        "Channel creation must strictly match CHANNEL_LIFECYCLE interest"
                    );
                    drop(handoff);
                    drop(produced_channel);
                }
            }
        }
    }

    // 3. Direct Channel state machine fuzzing against reference model.
    // Production only constructs `Channel` when `CHANNEL_LIFECYCLE` is enabled
    // (verified in step 2 above).
    let chan_bits = scenario.interest_bits | (1u32 << 10);
    let chan_obs = RecordingObserver::new(chan_bits);
    let mut channel = Some(Box::new(channel_new_for_test(chan_obs.clone())));
    let has_bytes = eff.contains(Interest::CHANNEL_BYTES);
    let mut ref_read: u64 = if scenario.near_max_counters {
        u64::MAX - 2
    } else {
        0
    };
    let mut ref_write: u64 = if scenario.near_max_counters {
        u64::MAX - 2
    } else {
        0
    };
    if scenario.near_max_counters
        && let Some(ch) = channel.as_mut()
    {
        ch.set_bytes_for_fuzz(ref_read, ref_write);
    }
    let mut ref_eof = false;
    let mut ref_shutdown = false;
    let mut ref_detached = false;
    let mut expected_events = Vec::new();

    for (idx, op) in scenario.channel_ops.iter().take(MAX_OPS).enumerate() {
        match op {
            FuzzChannelOp::Read {
                available,
                delivered,
            } => {
                let avail = *available as usize;
                let deliv = (*delivered as usize).min(avail);
                if let Some(ch) = channel.as_mut() {
                    ch.read(avail, deliv);
                    if !ref_detached && !ref_eof {
                        ref_read = ref_read.saturating_add(deliv as u64);
                        if avail != 0 && deliv == 0 {
                            ref_eof = true;
                            expected_events.push(RecordedEvent::ChannelReadEof {
                                read_bytes: has_bytes.then_some(ref_read),
                            });
                        }
                    }
                }
            }
            FuzzChannelOp::Written { accepted } => {
                if let Some(ch) = channel.as_mut() {
                    ch.written(*accepted as usize);
                    if !ref_detached && !ref_shutdown {
                        ref_write = ref_write.saturating_add(*accepted as u64);
                    }
                }
            }
            FuzzChannelOp::Shutdown => {
                if let Some(ch) = channel.as_mut() {
                    ch.shutdown();
                    if !ref_detached && !ref_shutdown {
                        ref_shutdown = true;
                        expected_events.push(RecordedEvent::ChannelWriteShutdown {
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                }
            }
            FuzzChannelOp::IoError {
                op_kind,
                error_kind,
            } => {
                let chan_op = match op_kind % 4 {
                    0 => ChannelIoOperation::Read,
                    1 => ChannelIoOperation::Write,
                    2 => ChannelIoOperation::Flush,
                    _ => ChannelIoOperation::Shutdown,
                };
                let orig = io::Error::new(
                    io_error_from_byte(*error_kind).kind(),
                    MarkerError(idx as u64),
                );
                let orig_ptr = orig
                    .get_ref()
                    .map(|r| std::ptr::from_ref(r) as *const () as usize);
                if let Some(Err(returned)) = Some(io_error::<()>(&channel, chan_op, orig)) {
                    let ret_ptr = returned
                        .get_ref()
                        .map(|r| std::ptr::from_ref(r) as *const () as usize);
                    assert_eq!(
                        orig_ptr, ret_ptr,
                        "io_error must preserve original io::Error allocation"
                    );
                }
                if channel.is_some() && !ref_detached {
                    let dir_ended = match chan_op {
                        ChannelIoOperation::Read => ref_eof,
                        ChannelIoOperation::Write
                        | ChannelIoOperation::Flush
                        | ChannelIoOperation::Shutdown => ref_shutdown,
                        _ => ref_shutdown,
                    };
                    if !dir_ended {
                        expected_events.push(RecordedEvent::ChannelIoError {
                            op: chan_op,
                            read_bytes: has_bytes.then_some(ref_read),
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                }
            }
            FuzzChannelOp::Detach { into_inner } => {
                let reason = if *into_inner {
                    ChannelDetachReason::IntoInner
                } else {
                    ChannelDetachReason::Dropped
                };
                if let Some(ch) = channel.as_mut() {
                    ch.detach(reason);
                    if !ref_detached && !(ref_eof && ref_shutdown) {
                        expected_events.push(RecordedEvent::ChannelDetached {
                            reason,
                            read_eof: ref_eof,
                            write_shutdown: ref_shutdown,
                            read_bytes: has_bytes.then_some(ref_read),
                            write_bytes: has_bytes.then_some(ref_write),
                        });
                    }
                    ref_detached = true;
                }
            }
            FuzzChannelOp::Drop => {
                if channel.take().is_some() && !ref_detached && !(ref_eof && ref_shutdown) {
                    expected_events.push(RecordedEvent::ChannelDetached {
                        reason: ChannelDetachReason::Dropped,
                        read_eof: ref_eof,
                        write_shutdown: ref_shutdown,
                        read_bytes: has_bytes.then_some(ref_read),
                        write_bytes: has_bytes.then_some(ref_write),
                    });
                    ref_detached = true;
                }
            }
        }
    }
    if channel.take().is_some() && !ref_detached && !(ref_eof && ref_shutdown) {
        expected_events.push(RecordedEvent::ChannelDetached {
            reason: ChannelDetachReason::Dropped,
            read_eof: ref_eof,
            write_shutdown: ref_shutdown,
            read_bytes: has_bytes.then_some(ref_read),
            write_bytes: has_bytes.then_some(ref_write),
        });
    }
    assert_eq!(
        chan_obs.events(),
        expected_events,
        "Channel event sequence diverged from reference model"
    );
    chan_obs.check_interest_gating();

    // 4. Response::upgrade() future cancellation / failure ordering via RequestObservationHandle.
    if scenario.check_response_integration {
        let int_obs = RecordingObserver::new(scenario.interest_bits);
        let group = FuzzTaskGroup::default();
        let handoff = LocalH1Handoff::default();
        handoff.request_started();
        if let Some(local_upg) = handoff.finish_headers(true) {
            let pending = FuzzPendingUpgrade::h1_local(local_upg, group.close_on_drop());
            let meta = make_handoff_meta(
                ChannelHandoffMode::Http1Upgrade,
                StatusCode::SWITCHING_PROTOCOLS,
                Some("websocket"),
                eff.contains(Interest::RESPONSE_CHANNEL_HANDOFF),
            );
            let resp = make_observed_local_response(
                &int_obs,
                StatusCode::SWITCHING_PROTOCOLS,
                Version::HTTP_11,
                meta,
                Some(pending),
                None,
            );
            let mut cx = Context::from_waker(Waker::noop());
            {
                let mut fut = pin!(resp.upgrade());
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            int_obs.check_interest_gating();
        }
    }

    obs.check_interest_gating();
}
