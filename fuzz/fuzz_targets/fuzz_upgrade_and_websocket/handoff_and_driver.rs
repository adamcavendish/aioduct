use std::future::Future;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::pool::FuzzActiveStreamPermit;
use aioduct::__fuzz::runtime::{FuzzCloseOnDrop, FuzzTaskGroup};
use aioduct::__fuzz::upgrade::{
    FuzzPendingUpgrade, LocalH1Handoff, ManagedIo, active_claims_for_fuzz,
    attach_pending_upgrade_send, channel_new_for_test, local_buffered_io_new, local_upgrade_claim,
    raw_upgraded_from_managed, raw_upgraded_local_new, upgraded_from_parts,
};
use aioduct::error::AioductError;
use aioduct::mode::{ExecutionMode, SendMode};
use aioduct::observer::{ChannelHandoffMode, Interest};
use aioduct::upgrade::{RawUpgraded, Upgraded};
use bytes::Bytes;
use http::{Request, StatusCode, Version};

use crate::types_and_mocks::*;

// ── Track 0: local_handoff.rs & managed.rs ───────────────────────────────────

/// Execute Track 0: `LocalH1Handoff`, `LocalUpgrade`, and `ManagedIo<LocalBufferedIo>`.
pub(crate) fn run_local_handoff_sequence(scenario: &FuzzLocalHandoffScenario) {
    let claims_before = active_claims_for_fuzz();
    let mock = MockIo::new(&scenario.io);
    let prefix = &scenario.buffered_prefix[..scenario.buffered_prefix.len().min(MAX_PAYLOAD)];
    let live_data = &scenario.io.read_data[..scenario.io.read_data.len().min(MAX_PAYLOAD)];

    let mut expected = Vec::with_capacity(prefix.len() + live_data.len());
    if !scenario.empty_slice_backing {
        expected.extend_from_slice(prefix);
    }
    expected.extend_from_slice(live_data);

    let (buf_bytes, backing) = make_buffered_bytes(prefix, scenario.empty_slice_backing);
    if scenario.empty_slice_backing
        && let Some(backing) = &backing
    {
        // Calling LocalBufferedIo::new must immediately release zero-length slice backing.
        let (io, owner) = ManagedIo::new(local_buffered_io_new(mock.handle(), buf_bytes));
        assert!(
            backing.is_unique(),
            "empty Bytes slice must drop backing buffer immediately"
        );
        let raw = raw_upgraded_from_managed(io);
        let mut expected_live = live_data.to_vec();
        if scenario.io.read_error_at.is_some() {
            expected_live.clear();
        }
        drive_stream_ops(
            Some(raw),
            Some(Box::pin(owner)),
            None,
            &expected_live,
            &scenario.ops,
            Some,
        );
        assert_eq!(active_claims_for_fuzz(), claims_before);
        assert_eq!(mock.drop_count(), 1);
        return;
    }
    drop(backing);

    match scenario.spec {
        FuzzHandoffSpec::DirectManagedIo => {
            let (io, owner) = ManagedIo::new(local_buffered_io_new(mock.handle(), buf_bytes));
            let raw = raw_upgraded_from_managed(io);
            let check_expected = if scenario.io.read_error_at.is_some() {
                &[][..]
            } else {
                &expected[..]
            };
            drive_stream_ops(
                Some(raw),
                Some(Box::pin(owner)),
                None,
                check_expected,
                &scenario.ops,
                Some,
            );
            assert_eq!(mock.drop_count(), 1);
        }
        FuzzHandoffSpec::OrdinaryAfterDriver => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let mut deliver_fut = make_h1_local_deliver_fut(
                handoff.clone(),
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            if let Some(mut fut) = deliver_fut.take() {
                let mut cx = Context::from_waker(Waker::noop());
                let _ = fut.as_mut().poll(&mut cx);
                assert!(handoff.finish_headers(false).is_none());
                assert!(fut.as_mut().poll(&mut cx).is_ready());
            } else {
                assert!(handoff.finish_headers(false).is_none());
            }
        }
        FuzzHandoffSpec::DropHandoffEarly => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let deliver_fut = make_h1_local_deliver_fut(
                handoff.clone(),
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            drop(handoff);
            if let Some(mut fut) = deliver_fut {
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..4 {
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                }
            }
        }
        FuzzHandoffSpec::DropUpgradeUnclaimed => {
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let local_upgrade = handoff.finish_headers(true);
            let deliver_fut = make_h1_local_deliver_fut(
                handoff,
                &mock,
                prefix,
                scenario.response_chunk_size,
                scenario.use_hyper_h1,
            );
            drop(local_upgrade);
            if let Some(mut fut) = deliver_fut {
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..4 {
                    if fut.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                }
            }
        }
        FuzzHandoffSpec::DropClaimWhileWaiting => {
            let group = FuzzTaskGroup::default();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            if let Some(local_upgrade) = handoff.finish_headers(true) {
                let mut claim_fut = pin!(local_upgrade_claim(local_upgrade, group.close_on_drop()));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(claim_fut.as_mut().poll(&mut cx).is_pending());
                assert_eq!(active_claims_for_fuzz(), claims_before + 1);
            }
            assert_eq!(active_claims_for_fuzz(), claims_before);
            drop(handoff);
        }
        FuzzHandoffSpec::CloseGroupBeforeClaim => {
            let group = FuzzTaskGroup::default();
            let close = group.close_on_drop();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            if let Some(local_upgrade) = handoff.finish_headers(true) {
                let mut deliver_fut = make_h1_local_deliver_fut(
                    handoff,
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                group.close();
                let mut claim_fut = pin!(local_upgrade_claim(local_upgrade, close));
                let mut cx = Context::from_waker(Waker::noop());
                let mut result = claim_fut.as_mut().poll(&mut cx);
                if let Some(mut drv) = deliver_fut.take() {
                    for _ in 0..4 {
                        if drv.as_mut().poll(&mut cx).is_ready() {
                            break;
                        }
                    }
                }
                if result.is_pending() {
                    result = claim_fut.as_mut().poll(&mut cx);
                }
                assert!(
                    matches!(result, Poll::Ready(Err(_)) | Poll::Pending),
                    "closed TaskGroup must never hand back a live upgrade"
                );
            }
        }
        FuzzHandoffSpec::HeadersBeforeDriver | FuzzHandoffSpec::DriverBeforeHeaders => {
            let group = FuzzTaskGroup::default();
            let close = group.close_on_drop();
            let handoff = LocalH1Handoff::default();
            handoff.request_started();
            let headers_first = matches!(scenario.spec, FuzzHandoffSpec::HeadersBeforeDriver);
            let (local_upgrade, mut deliver_fut) = if headers_first {
                let upg = handoff.finish_headers(true);
                let drv = make_h1_local_deliver_fut(
                    handoff,
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                (upg, drv)
            } else {
                let mut drv = make_h1_local_deliver_fut(
                    handoff.clone(),
                    &mock,
                    prefix,
                    scenario.response_chunk_size,
                    scenario.use_hyper_h1,
                );
                if let Some(drv_fut) = drv.as_mut() {
                    let mut cx = Context::from_waker(Waker::noop());
                    let _ = drv_fut.as_mut().poll(&mut cx);
                }
                (handoff.finish_headers(true), drv)
            };

            if let Some(upg) = local_upgrade {
                let mut claim_fut = pin!(local_upgrade_claim(upg, close));
                let mut cx = Context::from_waker(Waker::noop());
                let mut claimed = None;
                for _ in 0..8 {
                    if let Poll::Ready(res) = claim_fut.as_mut().poll(&mut cx) {
                        claimed = res.ok();
                        break;
                    }
                    if let Some(drv) = deliver_fut.as_mut()
                        && drv.as_mut().poll(&mut cx).is_ready()
                    {
                        deliver_fut.take();
                    }
                }
                if let Some(raw) = claimed {
                    let check_expected = if scenario.io.read_error_at.is_some() {
                        &[][..]
                    } else {
                        &expected[..]
                    };
                    drive_stream_ops(
                        Some(raw),
                        deliver_fut.take(),
                        Some(&group),
                        check_expected,
                        &scenario.ops,
                        Some,
                    );
                } else {
                    drop(deliver_fut);
                }
            } else {
                drop(deliver_fut);
            }
        }
    }

    assert_eq!(
        active_claims_for_fuzz(),
        claims_before,
        "LocalUpgrade CLAIMS thread-local leaked entries"
    );
    clear_send_tasks();
}

fn make_h1_local_deliver_fut(
    handoff: LocalH1Handoff,
    mock: &MockIo,
    prefix: &[u8],
    _chunk_size: u8,
    use_hyper_h1: bool,
) -> Option<Pin<Box<dyn Future<Output = ()>>>> {
    let upgrade = if use_hyper_h1 {
        &b"websocket"[..]
    } else {
        &b"ws"[..]
    };
    let mut response_bytes = build_h1_response_head(upgrade, prefix);
    if let Ok(s) = mock.0.lock() {
        let live: Vec<u8> = s.read_data.iter().copied().collect();
        response_bytes.extend_from_slice(&live);
    }
    let h1_mock = MockIo::from_bytes(&[], 0);
    let parts = run_h1_without_shutdown(&h1_mock, &response_bytes)?;
    Some(Box::pin(handoff.deliver(parts)))
}

fn run_h1_without_shutdown(
    h1_mock: &MockIo,
    response_bytes: &[u8],
) -> Option<hyper::client::conn::http1::Parts<MockIoHandle>> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut hs = pin!(hyper::client::conn::http1::handshake::<_, EmptyBody>(
        h1_mock.handle()
    ));
    let Poll::Ready(Ok((mut sender, conn))) = hs.as_mut().poll(&mut cx) else {
        return None;
    };
    let req = Request::builder()
        .uri("http://localhost/ws")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(EmptyBody::new())
        .ok()?;
    let mut send_fut = pin!(sender.send_request(req));
    let mut conn_fut = pin!(conn.without_shutdown());
    let mut send_done = false;
    let mut got_101 = false;
    if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
        send_done = true;
        got_101 = res
            .ok()
            .is_some_and(|r| r.status() == StatusCode::SWITCHING_PROTOCOLS);
    }
    // Let Hyper write the request before pushing the 101 response so it is not
    // treated as unsolicited idle-connection bytes.
    let mut parts = None;
    let mut conn_done = false;
    if let Poll::Ready(p) = conn_fut.as_mut().poll(&mut cx) {
        conn_done = true;
        parts = p.ok();
    }
    h1_mock.push_read(response_bytes);
    for _ in 0..8 {
        if !conn_done && let Poll::Ready(p) = conn_fut.as_mut().poll(&mut cx) {
            conn_done = true;
            parts = p.ok();
        }
        if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            got_101 = res
                .ok()
                .is_some_and(|r| r.status() == StatusCode::SWITCHING_PROTOCOLS);
        }
        if conn_done && send_done {
            break;
        }
    }
    got_101.then_some(parts).flatten()
}

// ── Track 1: driver.rs, mod.rs, and drop-order guarantees ────────────────────

struct DropProbeIo {
    events: Arc<Mutex<Vec<&'static str>>>,
    close: FuzzCloseOnDrop,
    active: Arc<AtomicUsize>,
    _permit: Option<FuzzActiveStreamPermit>,
    obs: RecordingObserver,
    detached_via_into_inner: Arc<AtomicBool>,
    read_done: bool,
    write_done: bool,
    prefix_pending: bool,
}

impl Drop for DropProbeIo {
    fn drop(&mut self) {
        assert!(
            !self.close.is_closing(),
            "io must drop BEFORE CloseOnDrop closes TaskGroup"
        );
        assert_eq!(
            self.active.load(Ordering::Acquire),
            1,
            "io must drop BEFORE FuzzActiveStreamPermit releases"
        );
        if !self.detached_via_into_inner.load(Ordering::Acquire) {
            assert_eq!(
                self.obs.detach_count(),
                0,
                "io must drop BEFORE Channel emits Detached"
            );
        }
        if let Ok(mut v) = self.events.lock() {
            v.push("io_drop");
        }
    }
}

impl hyper::rt::Read for DropProbeIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pending && buf.remaining() > 0 {
            self.prefix_pending = false;
            buf.put_slice(b"!");
            return Poll::Ready(Ok(()));
        }
        self.read_done = true;
        Poll::Ready(Ok(()))
    }
}

impl hyper::rt::Write for DropProbeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_done = true;
        Poll::Ready(Ok(()))
    }
}

/// Execute Track 1: `driver.rs`, `mod.rs`, `Upgraded`, `RawUpgraded`, and drop order.
pub(crate) fn run_driver_and_drop_order_sequence(scenario: &FuzzDriverScenario) {
    let claims_before = active_claims_for_fuzz();
    for op in scenario.ops.iter().take(16) {
        match op {
            FuzzDriverOp::CheckLocalDropOrder {
                interest_bits,
                into_inner,
                end_both_directions,
                buffered_prefix,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let continuation = interest_from_bits(*interest_bits)
                    .contains(Interest::CHANNEL_LIFECYCLE)
                    .then(|| Box::new(channel_new_for_test(obs.clone())));
                let group = FuzzTaskGroup::default();
                let close = group.close_on_drop();
                let active = Arc::new(AtomicUsize::new(0));
                let permit = FuzzActiveStreamPermit::legacy_for_fuzz(active.clone());
                let events = Arc::new(Mutex::new(Vec::new()));
                let detached_via_into_inner = Arc::new(AtomicBool::new(false));

                let probe = DropProbeIo {
                    events: events.clone(),
                    close: group.close_on_drop(),
                    active: active.clone(),
                    _permit: Some(permit),
                    obs: obs.clone(),
                    detached_via_into_inner: detached_via_into_inner.clone(),
                    read_done: false,
                    write_done: false,
                    prefix_pending: false,
                };
                let clamped = &buffered_prefix[..buffered_prefix.len().min(MAX_PAYLOAD)];
                let raw =
                    raw_upgraded_local_new(probe, Bytes::copy_from_slice(clamped), Some(close));
                let mut upgraded = upgraded_from_parts(raw, continuation);
                let _ = format!("{upgraded:?}");
                let mut cx = Context::from_waker(Waker::noop());
                if *end_both_directions {
                    let mut out = [0u8; 64];
                    for _ in 0..16 {
                        let mut hbuf = hyper::rt::ReadBuf::new(&mut out);
                        let _ = hyper::rt::Read::poll_read(
                            Pin::new(&mut upgraded),
                            &mut cx,
                            hbuf.unfilled(),
                        );
                        if hbuf.filled().is_empty() {
                            break;
                        }
                    }
                    let _ = hyper::rt::Write::poll_shutdown(Pin::new(&mut upgraded), &mut cx);
                }
                if *into_inner {
                    let raw = upgraded.into_inner();
                    detached_via_into_inner.store(true, Ordering::Release);
                    let _ = format!("{raw:?}");
                    assert!(
                        events.lock().map(|v| v.is_empty()).unwrap_or(true),
                        "into_inner must NOT drop io before RawUpgraded drops"
                    );
                    assert_eq!(active.load(Ordering::Acquire), 1);
                    drop(raw);
                } else {
                    drop(upgraded);
                }
                assert_eq!(
                    events.lock().map(|v| v.len()).unwrap_or(0),
                    1,
                    "DropProbeIo must drop exactly once"
                );
                assert!(group.is_closing(), "CloseOnDrop must close TaskGroup");
                assert_eq!(
                    active.load(Ordering::Acquire),
                    0,
                    "FuzzActiveStreamPermit must release on drop"
                );
                obs.check_interest_gating();
            }
            FuzzDriverOp::RunH1Upgrade {
                local_mode,
                interest_bits,
                upgrade_header,
                buffered_prefix,
                io,
                ops,
                drop_future_after_first_poll,
                skip_handoff_metadata,
            } => {
                run_h1_upgrade_case(
                    *local_mode,
                    *interest_bits,
                    upgrade_header,
                    buffered_prefix,
                    io,
                    ops,
                    *drop_future_after_first_poll,
                    *skip_handoff_metadata,
                );
            }
            FuzzDriverOp::MismatchH1LocalOnSend { interest_bits } => {
                let obs = RecordingObserver::new(*interest_bits);
                let group = FuzzTaskGroup::default();
                let handoff = LocalH1Handoff::default();
                handoff.request_started();
                let Some(local_upgrade) = handoff.finish_headers(true) else {
                    continue;
                };
                let pending = FuzzPendingUpgrade::h1_local(local_upgrade, group.close_on_drop());
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("websocket"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let resp = make_observed_send_response(
                    &obs,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Version::HTTP_11,
                    meta,
                    Some(pending),
                    None,
                );
                let mut cx = Context::from_waker(Waker::noop());
                let mut fut = pin!(resp.upgrade());
                let res = fut.as_mut().poll(&mut cx);
                assert!(
                    matches!(res, Poll::Ready(Err(AioductError::Unsupported(_)))),
                    "H1Local on SendMode must return Unsupported"
                );
                obs.check_interest_gating();
            }
            FuzzDriverOp::CrossModeH1SendOnLocal {
                interest_bits,
                drop_sender_early,
                close_group_early,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let group = FuzzTaskGroup::default();
                let (pending, tx) = FuzzPendingUpgrade::h1_send_from_parts(group.close_on_drop());
                if *close_group_early {
                    group.close();
                }
                if *drop_sender_early {
                    drop(tx);
                }
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("raw"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let resp = make_observed_local_response(
                    &obs,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Version::HTTP_11,
                    meta,
                    Some(pending),
                    None,
                );
                let mut cx = Context::from_waker(Waker::noop());
                {
                    let mut fut = pin!(resp.upgrade());
                    let first = fut.as_mut().poll(&mut cx);
                    if *drop_sender_early {
                        assert!(matches!(first, Poll::Ready(Err(_))));
                    }
                }
                obs.check_interest_gating();
            }
            FuzzDriverOp::MissingUpgradeHandle {
                local_mode,
                interest_bits,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let meta = make_handoff_meta(
                    ChannelHandoffMode::Http1Upgrade,
                    StatusCode::SWITCHING_PROTOCOLS,
                    Some("raw"),
                    interest_from_bits(*interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
                );
                let mut cx = Context::from_waker(Waker::noop());
                if *local_mode {
                    let resp = make_observed_local_response(
                        &obs,
                        StatusCode::SWITCHING_PROTOCOLS,
                        Version::HTTP_11,
                        meta,
                        None,
                        None,
                    );
                    let mut fut = pin!(resp.upgrade());
                    let res = fut.as_mut().poll(&mut cx);
                    assert!(matches!(
                        res,
                        Poll::Ready(Err(AioductError::HttpProtocol(_)))
                    ));
                } else {
                    let resp = make_observed_send_response(
                        &obs,
                        StatusCode::SWITCHING_PROTOCOLS,
                        Version::HTTP_11,
                        meta,
                        None,
                        None,
                    );
                    let mut fut = pin!(resp.upgrade());
                    assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
                }
                obs.check_interest_gating();
            }
            FuzzDriverOp::DebugAndDetach {
                interest_bits,
                call_into_inner,
            } => {
                let obs = RecordingObserver::new(*interest_bits);
                let continuation = interest_from_bits(*interest_bits)
                    .contains(Interest::CHANNEL_LIFECYCLE)
                    .then(|| Box::new(channel_new_for_test(obs.clone())));
                let upgraded = upgraded_from_parts(
                    raw_upgraded_local_new(
                        MockIo::from_bytes(b"hi", 0).handle(),
                        Bytes::new(),
                        None,
                    ),
                    continuation,
                );
                assert!(format!("{upgraded:?}").contains("Upgraded"));
                if *call_into_inner {
                    let raw = upgraded.into_inner();
                    assert!(format!("{raw:?}").contains("RawUpgraded"));
                } else {
                    drop(upgraded);
                }
                obs.check_interest_gating();
            }
        }
    }
    assert_eq!(active_claims_for_fuzz(), claims_before);
    clear_send_tasks();
}

#[allow(clippy::too_many_arguments)]
fn run_h1_upgrade_case(
    local_mode: bool,
    interest_bits: u32,
    upgrade_header: &[u8],
    buffered_prefix: &[u8],
    io_cfg: &FuzzMockIoConfig,
    ops: &[FuzzStreamOp],
    drop_future_after_first_poll: bool,
    skip_handoff_metadata: bool,
) {
    let obs = RecordingObserver::new(interest_bits);
    let prefix = &buffered_prefix[..buffered_prefix.len().min(MAX_PAYLOAD)];
    let live = &io_cfg.read_data[..io_cfg.read_data.len().min(MAX_PAYLOAD)];
    let mut head = build_h1_response_head(upgrade_header, prefix);
    head.extend_from_slice(live);

    let mut cfg = io_cfg.clone();
    cfg.read_data = Vec::new();
    let mock = MockIo::new(&cfg);

    let mut expected = Vec::with_capacity(prefix.len() + live.len());
    expected.extend_from_slice(prefix);
    expected.extend_from_slice(live);

    let group = FuzzTaskGroup::default();
    let mut cx = Context::from_waker(Waker::noop());
    let mut hs = pin!(hyper::client::conn::http1::handshake::<_, EmptyBody>(
        mock.handle()
    ));
    let Poll::Ready(Ok((mut sender, conn))) = hs.as_mut().poll(&mut cx) else {
        return;
    };

    let req = match Request::builder()
        .uri("http://localhost/ws")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONNECTION, "upgrade")
        .header(http::header::UPGRADE, "websocket")
        .body(EmptyBody::new())
    {
        Ok(r) => r,
        Err(_) => return,
    };

    let meta = if skip_handoff_metadata {
        None
    } else {
        make_handoff_meta(
            ChannelHandoffMode::Http1Upgrade,
            StatusCode::SWITCHING_PROTOCOLS,
            Some("websocket"),
            interest_from_bits(interest_bits).contains(Interest::RESPONSE_CHANNEL_HANDOFF),
        )
    };

    if local_mode {
        let handoff = LocalH1Handoff::default();
        handoff.request_started();
        let mut send_fut = pin!(sender.send_request(req));
        let h_clone = handoff.clone();
        let mut driver_fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
            if let Ok(parts) = conn.without_shutdown().await {
                h_clone.deliver(parts).await;
            }
        });
        let mut send_done = false;
        let mut resp_opt = None;
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            resp_opt = res.ok();
        }
        let mut drv_done = driver_fut.as_mut().poll(&mut cx).is_ready();
        mock.push_read(&head);
        for _ in 0..8 {
            if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                send_done = true;
                resp_opt = res.ok();
            }
            if !drv_done && driver_fut.as_mut().poll(&mut cx).is_ready() {
                drv_done = true;
                break;
            }
            if send_done {
                break;
            }
        }
        let Some(hyper_resp) = resp_opt else {
            return;
        };
        let Some(local_upg) = handoff.finish_headers(true) else {
            return;
        };
        let pending = FuzzPendingUpgrade::h1_local(local_upg, group.close_on_drop());
        let resp = make_observed_local_response(
            &obs,
            hyper_resp.status(),
            hyper_resp.version(),
            meta,
            Some(pending),
            None,
        );
        if drop_future_after_first_poll {
            {
                let mut upg_fut = pin!(resp.upgrade());
                let _ = upg_fut.as_mut().poll(&mut cx);
            }
            drop(driver_fut);
            obs.check_interest_gating();
            return;
        }
        let mut upg_fut = pin!(resp.upgrade());
        let mut upgraded = None;
        let mut drv_opt = (!drv_done).then_some(driver_fut);
        for _ in 0..16 {
            if let Poll::Ready(res) = upg_fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
            if let Some(drv) = drv_opt.as_mut()
                && drv.as_mut().poll(&mut cx).is_ready()
            {
                drv_opt.take();
            }
        }
        let check_expected = if io_cfg.read_error_at.is_some() {
            &[][..]
        } else {
            &expected[..]
        };
        if let Some(u) = upgraded {
            enum Handle<M: ExecutionMode> {
                Upgraded(Upgraded<M>),
                Raw(RawUpgraded<M>),
            }
            impl<M: ExecutionMode> hyper::rt::Read for Handle<M> {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: hyper::rt::ReadBufCursor<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_read(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_read(cx, buf),
                    }
                }
            }
            impl<M: ExecutionMode> hyper::rt::Write for Handle<M> {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_write(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_write(cx, buf),
                    }
                }
                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_flush(cx),
                        Self::Raw(r) => Pin::new(r).poll_flush(cx),
                    }
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_shutdown(cx),
                        Self::Raw(r) => Pin::new(r).poll_shutdown(cx),
                    }
                }
            }
            drive_stream_ops(
                Some(Handle::Upgraded(u)),
                drv_opt,
                Some(&group),
                check_expected,
                ops,
                |h| match h {
                    Handle::Upgraded(u) => Some(Handle::Raw(u.into_inner())),
                    Handle::Raw(r) => Some(Handle::Raw(r)),
                },
            );
        } else {
            drop(drv_opt);
        }
    } else {
        let mut send_fut = pin!(sender.send_request(req));
        let mut conn_fut: Pin<Box<dyn Future<Output = ()>>> = Box::pin(async move {
            let _ = conn.with_upgrades().await;
        });
        let mut send_done = false;
        let mut resp_opt = None;
        if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
            send_done = true;
            resp_opt = res.ok();
        }
        let mut drv_done = conn_fut.as_mut().poll(&mut cx).is_ready();
        mock.push_read(&head);
        for _ in 0..8 {
            if !send_done && let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                send_done = true;
                resp_opt = res.ok();
            }
            if !drv_done && conn_fut.as_mut().poll(&mut cx).is_ready() {
                drv_done = true;
                break;
            }
            if send_done {
                break;
            }
        }
        let Some(hyper_resp) = resp_opt else {
            return;
        };
        let on_upg = hyper_resp
            .extensions()
            .get::<hyper::upgrade::OnUpgrade>()
            .cloned();
        let mut resp = make_observed_send_response(
            &obs,
            hyper_resp.status(),
            hyper_resp.version(),
            meta,
            None,
            on_upg,
        );
        attach_pending_upgrade_send::<FuzzPollRuntime>(&mut resp, &group);
        if drop_future_after_first_poll {
            {
                let mut upg_fut = pin!(resp.upgrade());
                let _ = upg_fut.as_mut().poll(&mut cx);
            }
            drop(conn_fut);
            clear_send_tasks();
            obs.check_interest_gating();
            return;
        }
        let mut upg_fut = pin!(resp.upgrade());
        let mut upgraded = None;
        let mut drv_opt = (!drv_done).then_some(conn_fut);
        for _ in 0..16 {
            drain_send_tasks();
            if let Poll::Ready(res) = upg_fut.as_mut().poll(&mut cx) {
                upgraded = res.ok();
                break;
            }
            if let Some(drv) = drv_opt.as_mut()
                && drv.as_mut().poll(&mut cx).is_ready()
            {
                drv_opt.take();
            }
        }
        let check_expected = if io_cfg.read_error_at.is_some() {
            &[][..]
        } else {
            &expected[..]
        };
        if let Some(u) = upgraded {
            enum Handle {
                Upgraded(Upgraded<SendMode>),
                Raw(RawUpgraded<SendMode>),
            }
            impl hyper::rt::Read for Handle {
                fn poll_read(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: hyper::rt::ReadBufCursor<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_read(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_read(cx, buf),
                    }
                }
            }
            impl hyper::rt::Write for Handle {
                fn poll_write(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_write(cx, buf),
                        Self::Raw(r) => Pin::new(r).poll_write(cx, buf),
                    }
                }
                fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_flush(cx),
                        Self::Raw(r) => Pin::new(r).poll_flush(cx),
                    }
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    match self.get_mut() {
                        Self::Upgraded(u) => Pin::new(u).poll_shutdown(cx),
                        Self::Raw(r) => Pin::new(r).poll_shutdown(cx),
                    }
                }
            }
            drive_stream_ops(
                Some(Handle::Upgraded(u)),
                drv_opt,
                Some(&group),
                check_expected,
                ops,
                |h| match h {
                    Handle::Upgraded(u) => Some(Handle::Raw(u.into_inner())),
                    Handle::Raw(r) => Some(Handle::Raw(r)),
                },
            );
        } else {
            drop(drv_opt);
        }
    }

    clear_send_tasks();
    obs.check_interest_gating();
}
