use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use aioduct::__fuzz::clock::MonoTime;
use aioduct::__fuzz::h2_proto::client::{
    ClientConnection, ClientEvent, FuzzPeerWireEvent, FuzzPeerWireEventKind,
    MAX_CONTINUATION_FRAMES, MAX_NON_PRODUCTIVE_FRAMES, MAX_PENDING_CONTROL_RESPONSES,
    OpenStreamRejection, PrefaceState, StreamFault,
};
use aioduct::__fuzz::h2_proto::flow_control::{
    BDP_MIN_WINDOW, BdpEstimator, BdpPingAck, MAX_ADAPTIVE_WINDOW, MAX_WINDOW_SIZE, RecvWindow,
    SendWindow,
};
use aioduct::__fuzz::h2_proto::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY,
    FRAME_HEADER_LEN, FrameHeader, MAX_STREAM_ID, Reason, TYPE_CONTINUATION, TYPE_DATA,
    TYPE_GOAWAY, TYPE_HEADERS, TYPE_PING, TYPE_PRIORITY, TYPE_PUSH_PROMISE, TYPE_RST_STREAM,
    TYPE_SETTINGS, TYPE_WINDOW_UPDATE,
};
use aioduct::__fuzz::h2_proto::hpack::{Decoder, Encoder, Indexing};
use aioduct::__fuzz::h2_proto::settings::{DEFAULT_INITIAL_WINDOW_SIZE, LocalSettings};
use aioduct::__fuzz::h2_proto::shim::{
    H2_MAX_FLOW_CONTROL_WINDOW, H2_MAX_MAX_FRAME_SIZE, H2_MIN_MAX_FRAME_SIZE,
};
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::frames_headers::build_fuzz_request;
use crate::types::*;

// ── Track C implementation ──────────────────────────────────────────────────

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExactRecvScope {
    Stream,
    Connection,
}

struct ExactRecvTracker {
    scope: ExactRecvScope,
    window: RecvWindow,
    initial_gap: i128,
    in_flight: i128,
}

impl ExactRecvTracker {
    fn new_stream(wire_initial: u32, target: u32) -> Self {
        Self::new(
            ExactRecvScope::Stream,
            RecvWindow::new_stream(wire_initial, target),
        )
    }

    fn new_connection(wire_initial: u32, target: u32) -> Self {
        Self::new(
            ExactRecvScope::Connection,
            RecvWindow::new_connection(wire_initial, target),
        )
    }

    fn new(scope: ExactRecvScope, window: RecvWindow) -> Self {
        let initial_gap = i128::from(window.target()) + i128::from(window.shrink_credit())
            - i128::from(window.remaining());
        Self {
            scope,
            window,
            initial_gap,
            in_flight: 0,
        }
    }

    fn record(&mut self, len: u32) {
        if self.window.record_received(len).is_ok() {
            self.in_flight += i128::from(len);
            if self.scope == ExactRecvScope::Connection {
                let _ = self.window.flush_if_low();
            }
        }
    }

    fn release(&mut self, bytes: u32) {
        let bounded = u32::try_from(i128::from(bytes).min(self.in_flight)).unwrap_or(0);
        if bounded > 0 {
            self.in_flight -= i128::from(bounded);
            if let Some(inc) = self.window.release(bounded) {
                assert!(inc > 0 && inc <= H2_MAX_FLOW_CONTROL_WINDOW);
            }
        }
    }

    fn set_target(&mut self, new_target: u32) {
        let _ = self.window.set_target(new_target);
        if self.scope == ExactRecvScope::Connection {
            let _ = self.window.flush_if_low();
        }
    }

    fn grow_from_local_settings(&mut self, delta: u32) {
        if self.scope == ExactRecvScope::Stream {
            self.window.grow_from_local_settings(delta);
        }
    }

    fn assert_invariants(&self) {
        let label = match self.scope {
            ExactRecvScope::Stream => "stream",
            ExactRecvScope::Connection => "connection",
        };
        assert_eq!(
            i128::from(self.window.remaining())
                + self.in_flight
                + i128::from(self.window.unreleased())
                + self.initial_gap,
            i128::from(self.window.target()) + i128::from(self.window.shrink_credit()),
            "{label} RecvWindow conservation law violated"
        );
        if self.scope == ExactRecvScope::Connection
            && self.window.remaining() < H2_MAX_FLOW_CONTROL_WINDOW
        {
            assert!(
                self.window.unreleased() == 0
                    || self.window.unreleased() < u64::from(self.window.remaining()),
                "connection RecvWindow stalled with unreleased >= remaining"
            );
        }
    }
}

/// Fuzz `SendWindow`, `RecvWindow`, and `BdpEstimator` invariants directly.
pub(crate) fn check_flow_control_invariants(initial_window: u32, ops: &[FuzzFlowControlOp]) {
    let init = initial_window.min(H2_MAX_FLOW_CONTROL_WINDOW);
    let mut send = SendWindow::new(init);
    let mut recv = RecvWindow::new_stream(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    // Parallel stream and connection RecvWindows tracking exact in-flight bytes
    // so every valid sequence verifies algebraic window conservation:
    //   remaining + in_flight + unreleased + initial_gap == target + shrink_credit
    // and the shared connection window never stalls with `unreleased >= remaining`.
    let mut exact_stream = ExactRecvTracker::new_stream(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    let mut exact_conn = ExactRecvTracker::new_connection(DEFAULT_INITIAL_WINDOW_SIZE, init.max(1));
    let mut now = MonoTime::ZERO;
    let mut bdp = BdpEstimator::new(true, init, now);
    let mut last_bdp_ping: Option<[u8; 8]> = None;
    let mut last_bdp_window = init.max(BDP_MIN_WINDOW);

    for op in ops {
        match op {
            FuzzFlowControlOp::SendConsume(bytes) => {
                let take = (*bytes).min(send.available() as u32);
                let before = send.available_raw();
                send.consume(take);
                assert_eq!(send.available_raw(), before - i64::from(take));
            }
            FuzzFlowControlOp::SendIncrease(inc) => {
                let before = send.available_raw();
                match send.increase(*inc) {
                    Ok(()) => {
                        assert!(send.available_raw() <= MAX_WINDOW_SIZE);
                        assert_eq!(send.available_raw(), before + i64::from(*inc));
                    }
                    Err(Reason::FlowControlError) => {
                        assert_eq!(send.available_raw(), before);
                        assert!(before.saturating_add(i64::from(*inc)) > MAX_WINDOW_SIZE);
                    }
                    Err(_) => {}
                }
            }
            FuzzFlowControlOp::SendInitialDelta(delta) => {
                let can = send.can_apply_initial_window_delta(*delta);
                let before = send.available_raw();
                let res = send.apply_initial_window_delta(*delta);
                assert_eq!(res.is_ok(), can);
                if res.is_ok() {
                    assert!(send.available_raw() <= MAX_WINDOW_SIZE);
                } else {
                    assert_eq!(send.available_raw(), before);
                }
            }
            FuzzFlowControlOp::RecvRecord(len) => {
                let before = recv.remaining();
                match recv.record_received(*len) {
                    Ok(()) => assert_eq!(recv.remaining(), before - *len),
                    Err(Reason::FlowControlError) => {
                        assert_eq!(recv.remaining(), before);
                        assert!(*len > before);
                    }
                    Err(_) => {}
                }
                exact_stream.record(*len);
                exact_conn.record(*len);
            }
            FuzzFlowControlOp::RecvRelease(bytes) => {
                if let Some(inc) = recv.release(*bytes) {
                    assert!(inc > 0 && inc <= H2_MAX_FLOW_CONTROL_WINDOW);
                }
                assert!(recv.remaining() <= H2_MAX_FLOW_CONTROL_WINDOW);
                exact_stream.release(*bytes);
                exact_conn.release(*bytes);
            }
            FuzzFlowControlOp::RecvSetTarget(new_target) => {
                if let Some(inc) = recv.set_target(*new_target) {
                    assert!(inc > 0 && inc <= H2_MAX_FLOW_CONTROL_WINDOW);
                }
                assert!(recv.target() <= H2_MAX_FLOW_CONTROL_WINDOW);
                assert!(recv.remaining() <= H2_MAX_FLOW_CONTROL_WINDOW);
                exact_stream.set_target(*new_target);
                exact_conn.set_target(*new_target);
            }
            FuzzFlowControlOp::RecvGrowLocalSettings(delta) => {
                recv.grow_from_local_settings(*delta);
                assert!(recv.remaining() <= H2_MAX_FLOW_CONTROL_WINDOW);
                assert!(recv.target() <= H2_MAX_FLOW_CONTROL_WINDOW);
                exact_stream.grow_from_local_settings(*delta);
            }
            FuzzFlowControlOp::AdvanceMs(ms) => {
                now = now
                    .checked_add(Duration::from_millis(u64::from((*ms).min(60_000))))
                    .unwrap_or(MonoTime::MAX);
            }
            FuzzFlowControlOp::BdpRecordData(bytes) => {
                if let Some(payload) = bdp.record_data(*bytes, now) {
                    assert_eq!(payload[0], 0xBD);
                    last_bdp_ping = Some(payload);
                }
            }
            FuzzFlowControlOp::BdpPingAck {
                match_last,
                payload,
            } => {
                let target_payload = if *match_last {
                    last_bdp_ping.unwrap_or(*payload)
                } else {
                    *payload
                };
                match bdp.on_ping_ack(target_payload, now) {
                    BdpPingAck::WindowIncreased(next_window) => {
                        assert!(next_window > last_bdp_window);
                        assert!(next_window <= MAX_ADAPTIVE_WINDOW);
                        last_bdp_window = next_window;
                        last_bdp_ping = None;
                    }
                    BdpPingAck::MatchedNoChange => {
                        last_bdp_ping = None;
                    }
                    BdpPingAck::NotMatched => {}
                }
            }
        }
        assert!(send.available() <= H2_MAX_FLOW_CONTROL_WINDOW as usize);
        let _ = recv.unreleased();
        exact_stream.assert_invariants();
        exact_conn.assert_invariants();
    }
}

/// Fuzz the Sans-IO `ClientConnection` state machine across arbitrary interleaved
/// client operations and raw/structured server frames under a virtual clock.
pub(crate) fn run_h2_client_sequence(config: FuzzClientConfig, ops: &[FuzzClientOp]) {
    let initial_stream_window_size = config
        .initial_stream_window_size
        .clamp(1, H2_MAX_FLOW_CONTROL_WINDOW);
    let initial_connection_window_size = config
        .initial_connection_window_size
        .clamp(DEFAULT_INITIAL_WINDOW_SIZE, H2_MAX_FLOW_CONTROL_WINDOW);
    let max_frame_size = config
        .max_frame_size
        .clamp(H2_MIN_MAX_FRAME_SIZE, H2_MIN_MAX_FRAME_SIZE * 4);
    let max_header_list_size = config.max_header_list_size.clamp(64, 64 * 1024);

    let local = LocalSettings {
        header_table_size: 4_096,
        initial_stream_window_size,
        initial_connection_window_size,
        max_frame_size,
        max_header_list_size,
        max_send_buf_size: config.max_send_buf_size.clamp(1, 256 * 1024),
        max_concurrent_reset_streams: config.max_concurrent_reset_streams.min(128),
        adaptive_window: config.adaptive_window,
        keep_alive_interval: config
            .keep_alive_interval_ms
            .map(|ms| Duration::from_millis(u64::from(ms.clamp(1, 10_000)))),
        keep_alive_timeout: Duration::from_millis(u64::from(
            config.keep_alive_timeout_ms.clamp(1, 20_000),
        )),
        keep_alive_while_idle: config.keep_alive_while_idle,
    };

    let mut now = MonoTime::ZERO;
    let mut conn = ClientConnection::new(local.clone(), now);
    if config.start_near_stream_id_limit {
        conn.set_next_stream_id_for_test(MAX_STREAM_ID - 4);
    }

    assert_eq!(conn.preface_state(), PrefaceState::Pending);
    assert!(conn.outgoing_bytes().starts_with(CLIENT_PREFACE));

    let mut out_scanner = OutgoingFrameScanner::new();
    let mut server_hpack = Encoder::default();
    let mut server_hpack_max: usize = 4_096;
    let mut seen_stream_ids: Vec<u32> = Vec::new();
    let mut stream_id_max_seen: u32 = 0;
    let mut terminal_count: usize = 0;
    let mut goaway_last_seen: Option<u32> = None;
    let mut last_client_ping: Option<[u8; 8]> = None;

    for op in ops {
        match op {
            FuzzClientOp::OpenRequest {
                method,
                scheme,
                authority,
                path,
                extended_connect_protocol,
                end_stream,
                exact_body_len,
                headers,
            } => {
                let spec = FuzzRequestHeaderSpec {
                    method: *method,
                    scheme: Some(scheme.clone()),
                    authority: Some(authority.clone()),
                    path: Some(path.clone()),
                    protocol: extended_connect_protocol.clone(),
                    http1_version: false,
                    exact_body_len: *exact_body_len,
                    empty_headers_only: false,
                    headers: headers.clone(),
                };
                if let Some(req) = build_fuzz_request(&spec) {
                    let res = conn.open_stream(&req, *end_stream, *exact_body_len, now);
                    match res {
                        Ok(stream_id) => {
                            assert!(stream_id > 0 && stream_id <= MAX_STREAM_ID);
                            assert_eq!(stream_id % 2, 1, "client stream IDs must be odd");
                            assert!(stream_id > stream_id_max_seen);
                            assert!(
                                goaway_last_seen.is_none(),
                                "opened stream after remote GOAWAY"
                            );
                            stream_id_max_seen = stream_id;
                            seen_stream_ids.push(stream_id);
                        }
                        Err(OpenStreamRejection::AdmissionClosed) => {}
                        Err(OpenStreamRejection::ConcurrencyLimit) => {
                            assert!(goaway_last_seen.is_none());
                        }
                        Err(OpenStreamRejection::InvalidRequest(_)) => {}
                    }
                }
            }
            FuzzClientOp::SendData {
                stream_idx,
                data,
                end_stream,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    let capped = if data.len() > 64 * 1024 {
                        &data[..64 * 1024]
                    } else {
                        data.as_slice()
                    };
                    conn.send_data(sid, Bytes::copy_from_slice(capped), *end_stream);
                }
            }
            FuzzClientOp::SendTrailers {
                stream_idx,
                trailers,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    let mut map = HeaderMap::new();
                    for f in trailers {
                        if let (Ok(n), Ok(mut v)) = (
                            HeaderName::from_bytes(&f.name),
                            HeaderValue::from_bytes(&f.value),
                        ) {
                            if f.sensitive {
                                v.set_sensitive(true);
                            }
                            map.append(n, v);
                        }
                    }
                    let _ = conn.send_trailers(sid, map);
                }
            }
            FuzzClientOp::ResetStream {
                stream_idx,
                upload_error,
            } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    if *upload_error {
                        conn.reset_stream_for_upload_error(sid, now);
                    } else {
                        conn.reset_stream(sid, Reason::Cancel, now);
                    }
                }
            }
            FuzzClientOp::ReleaseRecv { stream_idx, bytes } => {
                if let Some(sid) = pick_stream_id(&seen_stream_ids, &conn, *stream_idx) {
                    conn.release_recv_capacity(sid, *bytes, now);
                }
            }
            FuzzClientOp::AdvanceOutgoing {
                drain_all,
                max_bytes,
            } => {
                let avail = conn.outgoing_bytes().len();
                let take = if *drain_all {
                    avail
                } else {
                    (*max_bytes).min(avail)
                };
                if take > 0 {
                    out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());
                    let chunk = conn.outgoing_bytes()[..take].to_vec();
                    if let Some(ping) = out_scanner.feed(&chunk) {
                        last_client_ping = Some(ping);
                    }
                    conn.advance_outgoing(take);
                }
            }
            FuzzClientOp::Tick { advance_ms } => {
                now = now
                    .checked_add(Duration::from_millis(u64::from((*advance_ms).min(35_000))))
                    .unwrap_or(MonoTime::MAX);
                let _ = conn.next_deadline();
                conn.handle_timeout(now);
            }
            FuzzClientOp::BeginGracefulShutdown => {
                conn.begin_graceful_shutdown();
            }
            FuzzClientOp::FeedEof => {
                conn.feed_eof(now);
            }
            FuzzClientOp::ServerRawBytes { bytes, chunk_size } => {
                feed_chunked(&mut conn, bytes, *chunk_size, now);
            }
            FuzzClientOp::ServerSettings {
                ack,
                entries,
                chunk_size,
            } => {
                let mut frame_buf = BytesMut::new();
                if *ack {
                    frame::encode_settings_ack(&mut frame_buf);
                } else {
                    let capped: Vec<(u16, u32)> = entries.iter().copied().take(80).collect();
                    frame::encode_settings(&capped, &mut frame_buf);
                }
                feed_chunked(&mut conn, &frame_buf, *chunk_size, now);
            }
            FuzzClientOp::ServerHeaders {
                stream_id,
                end_stream,
                end_headers,
                pad_len,
                with_priority,
                fields,
                raw_fragment,
                chunk_size,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let fragment = if !fields.is_empty() {
                    if server_hpack_max != local.header_table_size as usize {
                        server_hpack_max = local.header_table_size as usize;
                        server_hpack.update_max_table_size(server_hpack_max);
                    }
                    let mut wire = Vec::new();
                    server_hpack.begin_block(&mut wire);
                    for f in fields {
                        let idx = if f.sensitive {
                            Indexing::NeverIndexed
                        } else {
                            Indexing::Incremental
                        };
                        server_hpack.encode_field(&f.name, &f.value, idx, &mut wire);
                    }
                    wire
                } else {
                    raw_fragment.clone()
                };

                let mut payload = BytesMut::new();
                let mut flags = 0u8;
                if *end_stream {
                    flags |= FLAG_END_STREAM;
                }
                if *end_headers {
                    flags |= FLAG_END_HEADERS;
                }
                if let Some(pad) = pad_len {
                    flags |= FLAG_PADDED;
                    payload.put_u8(*pad);
                }
                if *with_priority {
                    flags |= FLAG_PRIORITY;
                    payload.put_slice(&[0, 0, 0, 0, 16]);
                }
                payload.put_slice(&fragment);
                if let Some(pad) = pad_len {
                    payload.put_bytes(0, usize::from(*pad));
                }

                let mut frame_buf = BytesMut::new();
                if payload.len() <= H2_MAX_MAX_FRAME_SIZE as usize {
                    FrameHeader {
                        length: payload.len() as u32,
                        frame_type: TYPE_HEADERS,
                        flags,
                        stream_id: sid & MAX_STREAM_ID,
                    }
                    .encode(&mut frame_buf);
                    frame_buf.extend_from_slice(&payload);
                    feed_chunked(&mut conn, &frame_buf, *chunk_size, now);
                }
            }
            FuzzClientOp::ServerContinuation {
                stream_id,
                end_headers,
                fragment,
                chunk_size,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let capped = &fragment[..fragment.len().min(local.max_frame_size as usize)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_CONTINUATION,
                    flags: if *end_headers { FLAG_END_HEADERS } else { 0 },
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.extend_from_slice(capped);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    *chunk_size,
                    usize::from((*repeat).clamp(1, 40)),
                    now,
                );
            }
            FuzzClientOp::ServerData {
                stream_id,
                end_stream,
                pad_len,
                data,
                chunk_size,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let max_data = (local.max_frame_size as usize).saturating_sub(256);
                let capped = &data[..data.len().min(max_data)];
                let mut payload = BytesMut::new();
                let mut flags = 0u8;
                if *end_stream {
                    flags |= FLAG_END_STREAM;
                }
                if let Some(pad) = pad_len {
                    flags |= FLAG_PADDED;
                    payload.put_u8(*pad);
                }
                payload.put_slice(capped);
                if let Some(pad) = pad_len {
                    payload.put_bytes(0, usize::from(*pad));
                }
                let mut frame_buf = BytesMut::new();
                if payload.len() <= H2_MAX_MAX_FRAME_SIZE as usize {
                    FrameHeader {
                        length: payload.len() as u32,
                        frame_type: TYPE_DATA,
                        flags,
                        stream_id: sid & MAX_STREAM_ID,
                    }
                    .encode(&mut frame_buf);
                    frame_buf.extend_from_slice(&payload);
                    feed_repeated(
                        &mut conn,
                        &frame_buf,
                        *chunk_size,
                        usize::from((*repeat).clamp(1, 270)),
                        now,
                    );
                }
            }
            FuzzClientOp::ServerWindowUpdate {
                stream_id,
                increment,
                repeat,
            } => {
                let sid = if *stream_id == 0 {
                    0
                } else {
                    resolve_server_stream_id(*stream_id, &seen_stream_ids)
                };
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: 4,
                    frame_type: TYPE_WINDOW_UPDATE,
                    flags: 0,
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*increment);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 80)),
                    now,
                );
            }
            FuzzClientOp::ServerPing {
                ack,
                payload,
                ack_last_client_ping,
                repeat,
            } => {
                let opaque = if *ack && *ack_last_client_ping {
                    last_client_ping.unwrap_or(*payload)
                } else {
                    *payload
                };
                let mut frame_buf = BytesMut::new();
                frame::encode_ping(*ack, opaque, &mut frame_buf);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 270)),
                    now,
                );
            }
            FuzzClientOp::ServerRstStream {
                stream_id,
                error_code,
                repeat,
            } => {
                let sid = resolve_server_stream_id(*stream_id, &seen_stream_ids);
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: 4,
                    frame_type: TYPE_RST_STREAM,
                    flags: 0,
                    stream_id: sid & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*error_code);
                feed_repeated(
                    &mut conn,
                    &frame_buf,
                    0,
                    usize::from((*repeat).clamp(1, 80)),
                    now,
                );
            }
            FuzzClientOp::ServerGoAway {
                last_stream_id,
                error_code,
                debug_data,
            } => {
                let capped = &debug_data[..debug_data.len().min(512)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: (8 + capped.len()) as u32,
                    frame_type: TYPE_GOAWAY,
                    flags: 0,
                    stream_id: 0,
                }
                .encode(&mut frame_buf);
                frame_buf.put_u32(*last_stream_id);
                frame_buf.put_u32(*error_code);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerPushPromise { stream_id, payload } => {
                let capped = &payload[..payload.len().min(128)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_PUSH_PROMISE,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerPriority { stream_id, payload } => {
                let capped = &payload[..payload.len().min(16)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: TYPE_PRIORITY,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
            FuzzClientOp::ServerUnknown {
                frame_type,
                stream_id,
                payload,
            } => {
                let ftype = (*frame_type).max(0x0a);
                let capped = &payload[..payload.len().min(64)];
                let mut frame_buf = BytesMut::new();
                FrameHeader {
                    length: capped.len() as u32,
                    frame_type: ftype,
                    flags: 0,
                    stream_id: stream_id & MAX_STREAM_ID,
                }
                .encode(&mut frame_buf);
                frame_buf.put_slice(capped);
                conn.feed_bytes(&frame_buf, now);
            }
        }

        out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());

        // Drain events and check all protocol/DoS/GOAWAY invariants.
        let _ = drain_and_verify_events(&mut conn, &mut terminal_count, &mut goaway_last_seen);
        verify_connection_invariants(&conn, &local, goaway_last_seen);
    }

    // Verify clean teardown.
    conn.begin_graceful_shutdown();
    if !conn.is_terminated() {
        conn.feed_eof(now);
    }
    let _ = drain_and_verify_events(&mut conn, &mut terminal_count, &mut goaway_last_seen);
    assert!(conn.is_terminated());
    assert_eq!(conn.active_stream_count(), 0);
    assert_eq!(terminal_count, 1);

    // Flush any remaining outgoing frames through our wire scanner.
    out_scanner.extend_wire_events(conn.drain_fuzz_wire_events());
    let remaining = conn.outgoing_bytes().to_vec();
    if !remaining.is_empty() {
        let _ = out_scanner.feed(&remaining);
        conn.advance_outgoing(remaining.len());
    }
    assert!(!conn.has_outgoing_bytes());
    out_scanner.assert_complete();
}

fn drain_and_verify_events(
    conn: &mut ClientConnection,
    terminal_count: &mut usize,
    goaway_last_seen: &mut Option<u32>,
) -> usize {
    let mut count = 0usize;
    while let Some(event) = conn.poll_event() {
        count += 1;
        match event {
            ClientEvent::RemoteGoAway { last_stream_id, .. } => {
                if let Some(prev) = *goaway_last_seen {
                    assert!(
                        last_stream_id <= prev,
                        "accepted increasing GOAWAY last_stream_id"
                    );
                }
                *goaway_last_seen = Some(last_stream_id);
            }
            ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::UnprocessedGoAway { last_stream_id, .. },
            } => {
                assert!(
                    stream_id > last_stream_id,
                    "marked stream {stream_id} <= last_stream_id {last_stream_id} as unprocessed"
                );
            }
            ClientEvent::ConnectionTerminated { .. } => {
                *terminal_count += 1;
                assert!(
                    *terminal_count <= 1,
                    "emitted duplicate ConnectionTerminated"
                );
            }
            _ => {}
        }
    }
    count
}

fn verify_connection_invariants(
    conn: &ClientConnection,
    local: &LocalSettings,
    goaway_last_seen: Option<u32>,
) {
    assert!(
        conn.conn_send_window_raw() >= 0 && conn.conn_send_window_raw() <= MAX_WINDOW_SIZE,
        "connection send window out of bounds: {}",
        conn.conn_send_window_raw()
    );
    assert!(conn.conn_recv_window_remaining() <= H2_MAX_FLOW_CONTROL_WINDOW);
    if !conn.is_terminated() && conn.conn_recv_window_remaining() < H2_MAX_FLOW_CONTROL_WINDOW {
        assert!(
            conn.conn_recv_window_unreleased() == 0
                || conn.conn_recv_window_unreleased()
                    < u64::from(conn.conn_recv_window_remaining()),
            "connection RecvWindow stalled with unreleased >= remaining"
        );
    }
    assert!(conn.pending_continuation_count() <= MAX_CONTINUATION_FRAMES);
    assert!(conn.pending_control_responses() <= MAX_PENDING_CONTROL_RESPONSES);
    assert!(conn.non_productive_frames() <= MAX_NON_PRODUCTIVE_FRAMES);
    assert!(conn.recently_reset_len() <= local.max_concurrent_reset_streams);

    if let Some(last_id) = conn.remote_goaway_last_stream_id() {
        assert!(!conn.is_accepting_streams());
        assert_eq!(goaway_last_seen, Some(last_id));
        for sid in conn.active_stream_ids() {
            assert!(
                sid <= last_id,
                "active stream {sid} survived GOAWAY last_stream_id={last_id}"
            );
        }
    }

    for sid in conn.active_stream_ids() {
        assert!(sid > 0 && sid <= MAX_STREAM_ID && sid % 2 == 1);
        if let Some(sw) = conn.stream_send_window_raw(sid) {
            assert!(sw <= MAX_WINDOW_SIZE);
        }
        if let Some(rw) = conn.stream_recv_window_remaining(sid) {
            assert!(rw <= H2_MAX_FLOW_CONTROL_WINDOW);
        }
    }

    let _ = conn.peer_max_frame_size();
    let _ = conn.next_stream_id();
}

fn feed_chunked(conn: &mut ClientConnection, bytes: &[u8], chunk_size: u8, now: MonoTime) {
    if chunk_size == 0 || bytes.len() <= usize::from(chunk_size) {
        conn.feed_bytes(bytes, now);
        return;
    }
    let step = usize::from(chunk_size);
    for chunk in bytes.chunks(step) {
        conn.feed_bytes(chunk, now);
    }
}

fn feed_repeated(
    conn: &mut ClientConnection,
    bytes: &[u8],
    chunk_size: u8,
    repeat: usize,
    now: MonoTime,
) {
    for _ in 0..repeat {
        feed_chunked(conn, bytes, chunk_size, now);
        if conn.is_terminated() {
            break;
        }
    }
}

fn pick_stream_id(seen: &[u32], conn: &ClientConnection, idx: u8) -> Option<u32> {
    let active = conn.active_stream_ids();
    if !active.is_empty() && (idx & 1) == 0 {
        return Some(active[usize::from(idx / 2) % active.len()]);
    }
    if seen.is_empty() {
        return None;
    }
    Some(seen[usize::from(idx) % seen.len()])
}

fn resolve_server_stream_id(raw: u32, seen: &[u32]) -> u32 {
    if raw < 16 && !seen.is_empty() {
        return seen[raw as usize % seen.len()];
    }
    raw
}

pub(crate) fn sanitize_nonzero_stream_id(raw: u32) -> u32 {
    let masked = raw & MAX_STREAM_ID;
    if masked == 0 { 1 } else { masked }
}

pub(crate) fn reason_from_byte(code: u8) -> Reason {
    match code % 14 {
        0 => Reason::NoError,
        1 => Reason::ProtocolError,
        2 => Reason::InternalError,
        3 => Reason::FlowControlError,
        4 => Reason::SettingsTimeout,
        5 => Reason::StreamClosed,
        6 => Reason::FrameSizeError,
        7 => Reason::RefusedStream,
        8 => Reason::Cancel,
        9 => Reason::CompressionError,
        10 => Reason::ConnectError,
        11 => Reason::EnhanceYourCalm,
        12 => Reason::InadequateSecurity,
        _ => Reason::Http11Required,
    }
}

/// Validate RFC 9113 structural and `CONTINUATION`-continuity invariants for
/// one client-emitted HTTP/2 frame header and payload.
pub(crate) fn validate_outgoing_client_frame(
    header: FrameHeader,
    payload: &[u8],
    open_header_stream: &mut Option<u32>,
) {
    if let Some(expected_sid) = *open_header_stream {
        assert_eq!(
            header.frame_type, TYPE_CONTINUATION,
            "expected CONTINUATION while header block is open on stream {expected_sid}"
        );
        assert_eq!(
            header.stream_id, expected_sid,
            "CONTINUATION stream_id {} did not match open header block stream {expected_sid}",
            header.stream_id
        );
        if (header.flags & FLAG_END_HEADERS) != 0 {
            *open_header_stream = None;
        }
        return;
    }

    assert_ne!(
        header.frame_type, TYPE_CONTINUATION,
        "client emitted CONTINUATION without preceding HEADERS"
    );

    match header.frame_type {
        TYPE_HEADERS => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client HEADERS used non-odd stream_id {}",
                header.stream_id
            );
            if (header.flags & FLAG_END_HEADERS) == 0 {
                *open_header_stream = Some(header.stream_id);
            }
        }
        TYPE_DATA => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client DATA used non-odd stream_id {}",
                header.stream_id
            );
        }
        TYPE_RST_STREAM => {
            assert!(
                header.stream_id > 0 && header.stream_id % 2 == 1,
                "client RST_STREAM used non-odd stream_id {}",
                header.stream_id
            );
            assert_eq!(header.length, 4, "client RST_STREAM length must be 4");
        }
        TYPE_SETTINGS => {
            assert_eq!(header.stream_id, 0, "client SETTINGS must use stream 0");
            if (header.flags & FLAG_ACK) != 0 {
                assert_eq!(header.length, 0, "client SETTINGS ACK must be empty");
            } else {
                assert_eq!(
                    header.length % 6,
                    0,
                    "client SETTINGS length must be a multiple of 6"
                );
            }
        }
        TYPE_PING => {
            assert_eq!(header.stream_id, 0, "client PING must use stream 0");
            assert_eq!(header.length, 8, "client PING length must be 8");
        }
        TYPE_GOAWAY => {
            assert_eq!(header.stream_id, 0, "client GOAWAY must use stream 0");
            assert!(header.length >= 8, "client GOAWAY length must be >= 8");
        }
        TYPE_WINDOW_UPDATE => {
            assert_eq!(header.length, 4, "client WINDOW_UPDATE length must be 4");
            assert!(
                header.stream_id == 0 || header.stream_id % 2 == 1,
                "client WINDOW_UPDATE used non-odd stream_id {}",
                header.stream_id
            );
            let raw_inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let inc = raw_inc & 0x7fff_ffff;
            assert!(
                inc > 0 && (raw_inc & 0x8000_0000) == 0,
                "client emitted invalid WINDOW_UPDATE increment {raw_inc:#x}"
            );
        }
        _ => {}
    }
}

struct OutgoingFrameScanner {
    preface_remaining: usize,
    bytes_consumed: usize,
    buf: BytesMut,
    peer_max_frame_size: u32,
    peer_conn_send_window: i64,
    peer_initial_stream_window: u32,
    peer_stream_send_windows: BTreeMap<u32, i64>,
    wire_events: VecDeque<FuzzPeerWireEvent>,
    peer_hpack: Decoder,
    open_header_stream: Option<u32>,
    header_block_buf: Vec<u8>,
    local_ended_streams: BTreeSet<u32>,
}

impl OutgoingFrameScanner {
    fn new() -> Self {
        Self {
            preface_remaining: CLIENT_PREFACE.len(),
            bytes_consumed: 0,
            buf: BytesMut::new(),
            peer_max_frame_size: H2_MIN_MAX_FRAME_SIZE,
            peer_conn_send_window: i64::from(DEFAULT_INITIAL_WINDOW_SIZE),
            peer_initial_stream_window: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_stream_send_windows: BTreeMap::new(),
            wire_events: VecDeque::new(),
            peer_hpack: Decoder::default(),
            open_header_stream: None,
            header_block_buf: Vec::new(),
            local_ended_streams: BTreeSet::new(),
        }
    }

    fn extend_wire_events(&mut self, events: Vec<FuzzPeerWireEvent>) {
        self.wire_events.extend(events);
    }

    fn apply_wire_events(&mut self, frame_offset: usize) {
        while let Some(&event) = self.wire_events.front() {
            if event.wire_offset > frame_offset {
                break;
            }
            self.wire_events.pop_front();
            match event.kind {
                FuzzPeerWireEventKind::MaxFrameSize(limit) => {
                    self.peer_max_frame_size = limit;
                }
                FuzzPeerWireEventKind::HeaderTableSize(limit) => {
                    self.peer_hpack.set_max_allowed_table_size(limit);
                }
                FuzzPeerWireEventKind::InitialWindowSize(limit) => {
                    let delta = i64::from(limit) - i64::from(self.peer_initial_stream_window);
                    self.peer_initial_stream_window = limit;
                    for window in self.peer_stream_send_windows.values_mut() {
                        *window += delta;
                    }
                }
                FuzzPeerWireEventKind::ConnWindowUpdate(increment) => {
                    self.peer_conn_send_window += i64::from(increment);
                }
                FuzzPeerWireEventKind::StreamWindowUpdate {
                    stream_id,
                    increment,
                } => {
                    if let Some(window) = self.peer_stream_send_windows.get_mut(&stream_id) {
                        *window += i64::from(increment);
                    }
                }
            }
        }
    }

    fn finish_header_block(&mut self) {
        assert_eq!(
            self.peer_hpack
                .decode(&self.header_block_buf, usize::MAX, |_| {}),
            Ok(()),
            "peer HPACK decoder rejected client-encoded header block"
        );
        self.header_block_buf.clear();
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Option<[u8; 8]> {
        if self.preface_remaining > 0 {
            let take = bytes.len().min(self.preface_remaining);
            let start = CLIENT_PREFACE.len() - self.preface_remaining;
            assert_eq!(
                &bytes[..take],
                &CLIENT_PREFACE[start..start + take],
                "client emitted invalid preface bytes"
            );
            self.preface_remaining -= take;
            self.bytes_consumed = self.bytes_consumed.saturating_add(take);
            bytes = &bytes[take..];
        }
        self.buf.extend_from_slice(bytes);

        let mut last_ping = None;
        while self.buf.len() >= FRAME_HEADER_LEN {
            let mut raw_header = [0u8; FRAME_HEADER_LEN];
            raw_header.copy_from_slice(&self.buf[..FRAME_HEADER_LEN]);
            // Client MUST keep reserved stream ID bit unset (RFC 9113 §4.1).
            assert_eq!(
                raw_header[5] & 0x80,
                0,
                "client set reserved stream ID bit in outgoing frame"
            );
            let header = FrameHeader::parse(&raw_header);
            let total = FRAME_HEADER_LEN + (header.length as usize);
            if self.buf.len() < total {
                break;
            }
            let frame_start_offset = self.bytes_consumed;
            self.apply_wire_events(frame_start_offset);
            assert!(
                header.length <= self.peer_max_frame_size,
                "client frame length {} exceeded peer_max_frame_size {}",
                header.length,
                self.peer_max_frame_size
            );

            let _ = self.buf.split_to(FRAME_HEADER_LEN);
            let payload = self.buf.split_to(header.length as usize);
            self.bytes_consumed = self.bytes_consumed.saturating_add(total);

            let was_in_header_block = self.open_header_stream.is_some();
            validate_outgoing_client_frame(header, &payload, &mut self.open_header_stream);

            if was_in_header_block {
                self.header_block_buf.extend_from_slice(&payload);
                if self.open_header_stream.is_none() {
                    self.finish_header_block();
                }
                continue;
            }

            match header.frame_type {
                TYPE_HEADERS => {
                    assert!(
                        !self.local_ended_streams.contains(&header.stream_id),
                        "client emitted HEADERS after END_STREAM on stream {}",
                        header.stream_id
                    );
                    if (header.flags & FLAG_END_STREAM) != 0 {
                        self.peer_stream_send_windows.remove(&header.stream_id);
                        self.local_ended_streams.insert(header.stream_id);
                    } else {
                        self.peer_stream_send_windows
                            .entry(header.stream_id)
                            .or_insert_with(|| i64::from(self.peer_initial_stream_window));
                    }
                    self.header_block_buf.clear();
                    self.header_block_buf.extend_from_slice(&payload);
                    if self.open_header_stream.is_none() {
                        self.finish_header_block();
                    }
                }
                TYPE_DATA => {
                    assert!(
                        !self.local_ended_streams.contains(&header.stream_id),
                        "client emitted DATA after END_STREAM on stream {}",
                        header.stream_id
                    );
                    if header.length > 0 {
                        let len = i64::from(header.length);
                        assert!(
                            self.peer_conn_send_window >= len,
                            "client DATA length {len} exceeded peer connection send window {}",
                            self.peer_conn_send_window
                        );
                        self.peer_conn_send_window -= len;
                        let Some(stream_win) =
                            self.peer_stream_send_windows.get_mut(&header.stream_id)
                        else {
                            #[allow(clippy::panic)]
                            {
                                panic!(
                                    "client emitted DATA for stream {} without an open send window",
                                    header.stream_id
                                );
                            }
                        };
                        assert!(
                            *stream_win >= len,
                            "client DATA length {len} on stream {} exceeded peer stream send window {}",
                            header.stream_id,
                            *stream_win
                        );
                        *stream_win -= len;
                    }
                    if (header.flags & FLAG_END_STREAM) != 0 {
                        self.peer_stream_send_windows.remove(&header.stream_id);
                        self.local_ended_streams.insert(header.stream_id);
                    }
                }
                TYPE_RST_STREAM => {
                    self.peer_stream_send_windows.remove(&header.stream_id);
                    self.local_ended_streams.insert(header.stream_id);
                }
                TYPE_PING if (header.flags & FLAG_ACK) == 0 => {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&payload);
                    last_ping = Some(opaque);
                }
                _ => {}
            }
        }
        last_ping
    }

    fn assert_complete(&self) {
        assert_eq!(
            self.preface_remaining, 0,
            "client failed to emit full connection preface"
        );
        assert!(
            self.open_header_stream.is_none(),
            "client left an unterminated HEADERS/CONTINUATION block on the wire"
        );
        assert!(
            self.buf.is_empty(),
            "client left {} trailing partial frame bytes on the wire",
            self.buf.len()
        );
    }
}
