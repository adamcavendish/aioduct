use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use aioduct::__fuzz::clock::{FuzzMonoClock, MonoTime};
use aioduct::__fuzz::h3_proto::control::{
    ControlEvent, ControlStreamState, PeerUniStreams, UniStreamDecision, UniStreamHeaderDecoder,
    UniStreamKind,
};
use aioduct::__fuzz::h3_proto::error::H3StreamRejection;
use aioduct::__fuzz::h3_proto::headers::encode_request_headers;
use aioduct::__fuzz::h3_proto::qpack::{DecoderStreamValidator, EncoderStreamValidator};
use aioduct::__fuzz::h3_proto::settings::LocalSettings;
use aioduct::__fuzz::h3_proto::stream::{ResponseEvent, ResponseStream};
use aioduct::__fuzz::h3_transport::admission::Admission;
use aioduct::__fuzz::h3_transport::connection::{
    NO_GOAWAY_ID, WriteProgress, prefer_local_close_cause, record_goaway_min,
};
use aioduct::__fuzz::h3_transport::lifecycle::{Lifecycle, driver_lost};
use aioduct::__fuzz::h3_transport::request::{
    H3Operation, H3ReplayEvidence, can_promote_to_goaway, can_recover_opening_request,
    downgrade_error_after_interim, h3_protocol_error, prefer_driver_error, replay_evidence,
};
use aioduct::__fuzz::h3_transport::request_open::OpeningBody;
use aioduct::__fuzz::h3_transport::shim::{
    FuzzReturnReceiver, box_send_body, is_h3_eligible_opening_error, lifecycle_new,
    opening_body_prepare, write_progress_with_clock,
};
use aioduct::__fuzz::quic::driver_state::Driver;
use aioduct::__fuzz::runtime::FuzzTaskGroup;
use aioduct::HttpProtocolError;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};

use crate::ownership_and_response::ScriptBody;
use crate::types_and_mocks::*;

/// Fuzz `connection.rs` (`WriteProgress`, `record_goaway_min`) and `admission.rs` (`Admission`).
pub fn run_stream_registry_sequence(ops: &[FuzzRegistryOp]) {
    reset_virtual_clock();
    let admission = Admission::default();
    let progress = write_progress_with_clock(FuzzMonoClock::from_mono_fn(virtual_mono_now));
    let goaway_slot = AtomicU64::new(NO_GOAWAY_ID);
    let mut expected_goaway = NO_GOAWAY_ID;
    let mut expected_bytes: u64 = 0;
    let mut expected_first_headers: Option<MonoTime> = None;
    let mut gate = admission.opening();
    let mut admission_closed = false;
    let mut next_goaway: u64 = 1024;

    for op in ops {
        match op {
            FuzzRegistryOp::RecordWrite { amount, advance_ns } => {
                advance_virtual_clock(*advance_ns);
                progress.record(*amount);
                expected_bytes = expected_bytes.wrapping_add(*amount as u64);
                assert_eq!(progress.load(), expected_bytes);
            }
            FuzzRegistryOp::RecordFirstHeaders { advance_ns } => {
                advance_virtual_clock(*advance_ns);
                let ts = progress.record_first_headers();
                let expected = *expected_first_headers.get_or_insert(ts);
                assert_eq!(ts, expected);
                assert_eq!(progress.first_headers(), Some(expected));
            }
            FuzzRegistryOp::RecordGoaway { id } => {
                record_goaway_min(&goaway_slot, *id);
                expected_goaway = expected_goaway.min(*id);
                assert_eq!(goaway_slot.load(Ordering::Acquire), expected_goaway);
            }
            FuzzRegistryOp::DriveAdmission { goaway, terminal } => {
                let goaway_id = goaway.then(|| {
                    next_goaway = next_goaway.saturating_sub(4);
                    next_goaway
                });
                let _ = admission.drive(|| {
                    if *terminal {
                        (Poll::Ready(driver_lost()), goaway_id)
                    } else {
                        (Poll::Pending, goaway_id)
                    }
                });
                if *goaway || *terminal {
                    admission_closed = true;
                }
            }
            FuzzRegistryOp::PollGate => {
                let mut cx = Context::from_waker(Waker::noop());
                let res = gate.poll(&mut cx, |_| Poll::<()>::Pending);
                if admission_closed {
                    assert!(res.is_err());
                } else {
                    assert!(res.is_ok());
                }
            }
        }
    }

    drop(gate);
    assert_eq!(admission.total_listeners(), 0);
}

/// Fuzz `request_open.rs` (`OpeningBody`) ownership and return-receipt invariants.
pub fn run_opening_body_sequence(ops: &[FuzzOpeningBodyOp]) {
    type ReturnRx = FuzzReturnReceiver;
    struct Entry {
        opening: OpeningBody,
        return_rx: Option<ReturnRx>,
        expected_method: Method,
        expected_hdr: Option<HeaderName>,
    }
    let mut current: Option<Entry> = None;

    for op in ops {
        match op {
            FuzzOpeningBodyOp::Prepare {
                method_idx,
                header_name,
                header_value,
                with_return_channel,
            } => {
                let method = match method_idx % 4 {
                    0 => Method::GET,
                    1 => Method::POST,
                    2 => Method::PUT,
                    _ => Method::HEAD,
                };
                let mut builder = http::Request::builder()
                    .method(method.clone())
                    .uri("https://example.test/item");
                let expected_hdr = if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(header_name.as_bytes()),
                    HeaderValue::from_bytes(header_value.as_bytes()),
                ) {
                    builder = builder.header(name.clone(), val);
                    Some(name)
                } else {
                    None
                };
                let body = box_send_body(ScriptBody {
                    frames: VecDeque::from([FuzzResponseFrame::Data(b"body".to_vec())]),
                    dropped: Arc::new(AtomicBool::new(false)),
                    on_drop_close: None,
                });
                let Ok(req) = builder.body(body) else {
                    continue;
                };
                let (opening, return_rx) = opening_body_prepare(req, *with_return_channel);
                current = Some(Entry {
                    opening,
                    return_rx,
                    expected_method: method,
                    expected_hdr,
                });
            }
            FuzzOpeningBodyOp::InspectHead => {
                if let Some(entry) = current.as_ref() {
                    let head = entry.opening.head();
                    assert!(head.is_some());
                    if let Some(parts) = head {
                        assert_eq!(parts.method, entry.expected_method);
                        if let Some(hdr) = &entry.expected_hdr {
                            assert!(parts.headers.contains_key(hdr));
                        }
                    }
                }
            }
            FuzzOpeningBodyOp::Discard => {
                if let Some(mut entry) = current.take() {
                    entry.opening.discard();
                    assert!(entry.opening.head().is_none());
                    drop(entry.opening);
                    if let Some(rx) = entry.return_rx.as_mut() {
                        assert!(rx.try_recv().is_none());
                    }
                }
            }
            FuzzOpeningBodyOp::IntoBody => {
                if let Some(mut entry) = current.take() {
                    assert!(entry.opening.into_body().is_some());
                    if let Some(rx) = entry.return_rx.as_mut() {
                        assert!(rx.try_recv().is_none());
                    }
                }
            }
            FuzzOpeningBodyOp::Drop => {
                if let Some(mut entry) = current.take() {
                    drop(entry.opening);
                    if let Some(rx) = entry.return_rx.as_mut() {
                        let Some(returned) = rx.try_recv() else {
                            unreachable!(
                                "dropped unprepared OpeningBody with return channel must return request"
                            );
                        };
                        assert_eq!(returned.method(), entry.expected_method);
                        if let Some(hdr) = &entry.expected_hdr {
                            assert!(returned.headers().contains_key(hdr));
                        }
                    }
                }
            }
        }
    }
    drop(current);
}

struct InMemStream {
    stream_id: u64,
    first_byte_written: bool,
    saw_interim: bool,
    recv: ResponseStream,
    write_progress: WriteProgress,
    opening_body: Option<OpeningBody>,
    return_rx: Option<FuzzReturnReceiver>,
    done: bool,
}

/// Deterministic, zero-TLS in-memory HTTP/3 connection and stream double
/// exercising `connection.rs`, `request.rs`, `request_open.rs`, `admission.rs`,
/// `lifecycle.rs`, and `h3_proto` with bounded poll rounds and clean teardown.
pub fn run_in_memory_h3_connection_sequence(ops: &[FuzzInMemConnOp]) {
    reset_virtual_clock();
    let endpoint = Driver::endpoint();
    let quinn = endpoint.connection();
    let tasks = FuzzTaskGroup::default();
    let lifecycle = lifecycle_new(quinn.clone(), tasks);
    let admission = Admission::default();
    let goaway_slot = AtomicU64::new(NO_GOAWAY_ID);
    let mut local_close: Option<HttpProtocolError> = None;
    let mut conn_closed: Option<HttpProtocolError> = None;
    let mut peer_uni = PeerUniStreams::default();
    let mut pending_uni: Vec<(UniStreamHeaderDecoder, Bytes)> = Vec::new();
    let mut peer_control: Option<ControlStreamState> = None;
    let mut peer_enc: Option<EncoderStreamValidator> = None;
    let mut peer_dec: Option<DecoderStreamValidator> = None;
    let mut opened_streams: u64 = 0;
    let mut next_stream_id: u64 = 0;
    let mut streams: Vec<InMemStream> = Vec::new();
    let mut peer_max_hdr: Option<u64> = None;

    // Emit local settings preface once and verify it parses as Control stream.
    let mut local_preface = LocalSettings::default().encode_control_stream_preface();
    let mut hdr_dec = UniStreamHeaderDecoder::new();
    assert_eq!(
        hdr_dec.decode(&mut local_preface),
        Some(UniStreamKind::Control)
    );

    let record_close = |local: bool,
                        cause: HttpProtocolError,
                        local_close: &mut Option<HttpProtocolError>,
                        conn_closed: &mut Option<HttpProtocolError>,
                        lifecycle: &Lifecycle| {
        if local {
            local_close.get_or_insert_with(|| cause.clone());
        }
        let resolved = prefer_local_close_cause(local_close.as_ref(), cause);
        conn_closed.get_or_insert_with(|| resolved.clone());
        let _ = lifecycle.terminate_with(resolved, || None, |_| {});
    };

    for op in ops.iter().take(48) {
        match op {
            FuzzInMemConnOp::AcceptUni { bytes } => {
                if pending_uni.len() >= 16 {
                    continue;
                }
                let mut dec = UniStreamHeaderDecoder::new();
                let mut buf = Bytes::copy_from_slice(&bytes[..bytes.len().min(64)]);
                if let Some(kind) = dec.decode(&mut buf) {
                    match peer_uni.accept(kind) {
                        Err(close) => {
                            record_close(
                                true,
                                close.into_protocol_error(),
                                &mut local_close,
                                &mut conn_closed,
                                &lifecycle,
                            );
                        }
                        Ok(UniStreamDecision::Ignore) => {}
                        Ok(UniStreamDecision::Control) => {
                            let mut ctrl = ControlStreamState::new();
                            let mut events = Vec::new();
                            if !buf.is_empty() {
                                if let Err(close) = ctrl.feed(buf, &mut events) {
                                    record_close(
                                        true,
                                        close.into_protocol_error(),
                                        &mut local_close,
                                        &mut conn_closed,
                                        &lifecycle,
                                    );
                                }
                                for ev in events {
                                    match ev {
                                        ControlEvent::Settings(s) => {
                                            peer_max_hdr = s.max_field_section_size;
                                        }
                                        ControlEvent::GoAway { last_stream_id } => {
                                            record_goaway_min(&goaway_slot, last_stream_id);
                                        }
                                    }
                                }
                            }
                            peer_control = Some(ctrl);
                        }
                        Ok(UniStreamDecision::QpackEncoder) => {
                            let mut enc = EncoderStreamValidator::default();
                            if !buf.is_empty()
                                && let Err(close) = enc.feed(&buf)
                            {
                                record_close(
                                    true,
                                    close.into_protocol_error(),
                                    &mut local_close,
                                    &mut conn_closed,
                                    &lifecycle,
                                );
                            }
                            peer_enc = Some(enc);
                        }
                        Ok(UniStreamDecision::QpackDecoder) => {
                            let mut dec_val = DecoderStreamValidator::default();
                            if !buf.is_empty()
                                && let Err(close) =
                                    dec_val.feed_with_opened_streams(&buf, opened_streams)
                            {
                                record_close(
                                    true,
                                    close.into_protocol_error(),
                                    &mut local_close,
                                    &mut conn_closed,
                                    &lifecycle,
                                );
                            }
                            peer_dec = Some(dec_val);
                        }
                    }
                } else {
                    pending_uni.push((dec, buf));
                }
            }
            FuzzInMemConnOp::FeedPendingUni { index, chunk } => {
                if pending_uni.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % pending_uni.len();
                let mut buf = Bytes::copy_from_slice(&chunk[..chunk.len().min(64)]);
                if let Some(kind) = pending_uni[idx].0.decode(&mut buf) {
                    pending_uni.swap_remove(idx);
                    if let Err(close) = peer_uni.accept(kind) {
                        record_close(
                            true,
                            close.into_protocol_error(),
                            &mut local_close,
                            &mut conn_closed,
                            &lifecycle,
                        );
                    }
                }
            }
            FuzzInMemConnOp::AbortPendingUni { index } => {
                if pending_uni.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % pending_uni.len();
                pending_uni.swap_remove(idx);
                if let Err(close) = peer_uni.record_aborted_before_type() {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FeedControl { chunk } => {
                if let Some(ctrl) = peer_control.as_mut() {
                    let mut events = Vec::new();
                    match ctrl.feed(
                        Bytes::copy_from_slice(&chunk[..chunk.len().min(128)]),
                        &mut events,
                    ) {
                        Ok(()) => {
                            for ev in events {
                                match ev {
                                    ControlEvent::Settings(s) => {
                                        peer_max_hdr = s.max_field_section_size;
                                    }
                                    ControlEvent::GoAway { last_stream_id } => {
                                        record_goaway_min(&goaway_slot, last_stream_id);
                                    }
                                }
                            }
                        }
                        Err(close) => record_close(
                            true,
                            close.into_protocol_error(),
                            &mut local_close,
                            &mut conn_closed,
                            &lifecycle,
                        ),
                    }
                }
            }
            FuzzInMemConnOp::FeedQpackEncoder { chunk } => {
                if let Some(enc) = peer_enc.as_mut()
                    && let Err(close) = enc.feed(&chunk[..chunk.len().min(64)])
                {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FeedQpackDecoder { chunk } => {
                if let Some(dec_val) = peer_dec.as_mut()
                    && let Err(close) = dec_val
                        .feed_with_opened_streams(&chunk[..chunk.len().min(64)], opened_streams)
                {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::OpenRequest {
                method_idx,
                peer_max_hdr: override_cap,
                first_byte_written,
            } => {
                if streams.len() >= 8 {
                    continue;
                }
                let method = match method_idx % 4 {
                    0 => Method::GET,
                    1 => Method::HEAD,
                    2 => Method::POST,
                    _ => Method::OPTIONS,
                };
                let uri = http::Uri::from_static("https://example.test/api");
                let cap = override_cap.or(peer_max_hdr);
                let headers = HeaderMap::new();
                let Ok(req) = http::Request::builder()
                    .method(method.clone())
                    .uri(uri.clone())
                    .body(box_send_body(ScriptBody {
                        frames: VecDeque::new(),
                        dropped: Arc::new(AtomicBool::new(false)),
                        on_drop_close: None,
                    }))
                else {
                    continue;
                };
                let (opening_body, rx) = opening_body_prepare(req, true);
                let mut opening_body = opening_body;
                let encoded = encode_request_headers(&method, &uri, &headers, None, Some(0), cap);
                if encoded.is_err() {
                    opening_body.discard();
                    continue;
                }
                let mut gate = admission.opening();
                let mut cx = Context::from_waker(Waker::noop());
                let gated = gate.poll(&mut cx, |_| Poll::Ready(()));
                drop(gate);
                if let Err(cause) = gated {
                    assert!(
                        can_recover_opening_request(None, &cause)
                            || !is_h3_eligible_opening_error(&cause)
                    );
                    drop(opening_body);
                    continue;
                }
                let stream_id = next_stream_id;
                next_stream_id = next_stream_id.saturating_add(4);
                opened_streams = opened_streams.saturating_add(1);
                let progress =
                    write_progress_with_clock(FuzzMonoClock::from_mono_fn(virtual_mono_now));
                let mut stored_opening = Some(opening_body);
                if *first_byte_written {
                    let _ = progress.record_first_headers();
                    progress.record(1);
                    if let Some(ob) = stored_opening.take() {
                        let _ = ob.into_body();
                    }
                }
                streams.push(InMemStream {
                    stream_id,
                    first_byte_written: *first_byte_written,
                    saw_interim: false,
                    recv: ResponseStream::new(method, 16 * 1024),
                    write_progress: progress,
                    opening_body: stored_opening,
                    return_rx: rx,
                    done: false,
                });
            }
            FuzzInMemConnOp::FeedResponse { index, chunk } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                if st.done {
                    continue;
                }
                let mut bytes = Bytes::copy_from_slice(&chunk[..chunk.len().min(128)]);
                for _ in 0..16 {
                    match st.recv.decode_next(&mut bytes) {
                        Ok(Some(ResponseEvent::Interim(_))) => st.saw_interim = true,
                        Ok(Some(ResponseEvent::Head(_)))
                        | Ok(Some(ResponseEvent::Data(_)))
                        | Ok(Some(ResponseEvent::Trailers(_))) => {}
                        Ok(None) => break,
                        Err(H3StreamRejection::Connection(close)) => {
                            st.done = true;
                            record_close(
                                true,
                                close.into_protocol_error(),
                                &mut local_close,
                                &mut conn_closed,
                                &lifecycle,
                            );
                            break;
                        }
                        Err(_) => {
                            st.done = true;
                            break;
                        }
                    }
                }
            }
            FuzzInMemConnOp::FinishResponse { index } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                if st.done {
                    continue;
                }
                st.done = true;
                if let Err(H3StreamRejection::Connection(close)) = st.recv.finish() {
                    record_close(
                        true,
                        close.into_protocol_error(),
                        &mut local_close,
                        &mut conn_closed,
                        &lifecycle,
                    );
                }
            }
            FuzzInMemConnOp::FailStream { index, cause } => {
                if streams.is_empty() {
                    continue;
                }
                let idx = (*index as usize) % streams.len();
                let st = &mut streams[idx];
                st.done = true;
                let proto = build_protocol(cause);
                let sid = st.first_byte_written.then_some(st.stream_id);
                let _ = can_recover_opening_request(sid, &proto);
                let _ = can_promote_to_goaway(&proto);
                let ai_err = h3_protocol_error(H3Operation::ReceiveResponse, proto);
                if st.saw_interim {
                    let downgraded = downgrade_error_after_interim(ai_err);
                    assert!(
                        replay_evidence(&downgraded) != Some(H3ReplayEvidence::ProvenUnprocessed)
                    );
                } else {
                    let _ = prefer_driver_error(H3Operation::ReceiveResponse, ai_err, &lifecycle);
                }
                let _ = st.write_progress.load();
                drop(st.opening_body.take());
                let _ = st.return_rx.take();
            }
            FuzzInMemConnOp::CloseConnection { local, cause } => {
                record_close(
                    *local,
                    build_protocol(cause),
                    &mut local_close,
                    &mut conn_closed,
                    &lifecycle,
                );
            }
            FuzzInMemConnOp::DrivePoll => {
                let raw_goaway = goaway_slot.load(Ordering::Acquire);
                let goaway_opt = (raw_goaway != NO_GOAWAY_ID).then_some(raw_goaway);
                let closed = conn_closed.clone();
                let _ = admission.drive(|| match closed {
                    Some(err) => (Poll::Ready(err), goaway_opt),
                    None => (Poll::Pending, goaway_opt),
                });
            }
        }
    }

    drop(streams);
    drop(pending_uni);
    assert_eq!(admission.total_listeners(), 0);
    assert_eq!(lifecycle.requests.active(), 0);
    assert_eq!(lifecycle.responses.active(), 0);
}
