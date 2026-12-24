use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};

use crate::http2::{Http2Config, Protocol};

use super::client::{
    ClientConnection, ClientEvent, ConnectionFault, OpenStreamRejection, PrefaceState, StreamFault,
};
use super::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FrameHeader,
    Reason, TYPE_CONTINUATION, TYPE_DATA, TYPE_HEADERS, TYPE_PING, TYPE_PRIORITY,
    TYPE_PUSH_PROMISE, TYPE_SETTINGS, TYPE_WINDOW_UPDATE,
};
use super::hpack::{Encoder, Indexing};
use super::settings::{
    LocalSettings, PeerConnectProtocolState, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_ENABLE_PUSH, SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS,
    SETTINGS_MAX_FRAME_SIZE,
};

fn take_outgoing(conn: &mut ClientConnection) -> Vec<u8> {
    let out = conn.outgoing_bytes().to_vec();
    conn.advance_outgoing(out.len());
    out
}

fn drain_events(conn: &mut ClientConnection) -> Vec<ClientEvent> {
    let mut out = Vec::new();
    while let Some(ev) = conn.poll_event() {
        out.push(ev);
    }
    out
}

fn server_settings_frame(entries: &[(u16, u32)]) -> Bytes {
    let mut buf = BytesMut::new();
    frame::encode_settings(entries, &mut buf);
    buf.freeze()
}

fn encode_response_block(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = Encoder::default();
    let mut out = Vec::new();
    enc.begin_block(&mut out);
    for &(name, value) in fields {
        enc.encode_field(name, value, Indexing::Incremental, &mut out);
    }
    out
}

#[test]
fn initial_handshake_writes_client_preface_settings_and_conn_window_update() {
    let now = Instant::now();
    let conn = ClientConnection::new(LocalSettings::default(), now);
    assert_eq!(conn.preface_state(), PrefaceState::Pending);
    assert_eq!(
        conn.connect_protocol_state(),
        PeerConnectProtocolState::Pending
    );

    let wire = conn.outgoing_bytes();
    assert!(wire.starts_with(CLIENT_PREFACE));
    let mut rest = &wire[CLIENT_PREFACE.len()..];

    // Next frame: SETTINGS
    let h1 = FrameHeader::parse(rest[..9].try_into().unwrap());
    assert_eq!(h1.frame_type, TYPE_SETTINGS);
    assert_eq!(h1.stream_id, 0);
    assert_eq!(h1.flags, 0);
    rest = &rest[9 + h1.length as usize..];

    // Next frame: connection WINDOW_UPDATE raising 65535 -> 5 MiB.
    let h2 = FrameHeader::parse(rest[..9].try_into().unwrap());
    assert_eq!(h2.frame_type, TYPE_WINDOW_UPDATE);
    assert_eq!(h2.stream_id, 0);
    assert_eq!(h2.length, 4);
}

#[test]
fn preface_accepts_valid_settings_and_records_observation_timestamp() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(42);
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.advance_outgoing(conn.outgoing_bytes().len());

    let settings = server_settings_frame(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]);
    conn.feed_bytes(&settings, t1);

    assert_eq!(
        conn.preface_state(),
        PrefaceState::Valid { observed_at: t1 }
    );
    assert_eq!(
        conn.connect_protocol_state(),
        PeerConnectProtocolState::Enabled
    );
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::PrefaceConfirmed { observed_at } if *observed_at == t1
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectProtocolChanged(PeerConnectProtocolState::Enabled)
    )));

    // Client queued SETTINGS ACK.
    //= references/rfc/rfc9113.txt#section-6.5.3
    //= type=test
    //# Once all values have been processed, the
    //# recipient MUST immediately emit a SETTINGS frame with the ACK flag
    //# set.
    let ack = conn.outgoing_bytes();
    assert_eq!(ack.len(), 9);
    let hdr = FrameHeader::parse(ack.try_into().unwrap());
    assert_eq!(hdr.frame_type, TYPE_SETTINGS);
    assert_eq!(hdr.flags, FLAG_ACK);
    assert_eq!(hdr.length, 0);
}

#[test]
fn preface_rejections_and_consistent_connect_protocol_downgrade_across_one_or_two_frames() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(10);

    // Non-SETTINGS first frame (HTTP/1.1 bytes) -> PROTOCOL_ERROR.
    //= references/rfc/rfc9113.txt#section-3.4
    //= type=test
    //# The server connection preface consists of a potentially empty
    //# SETTINGS frame (Section 6.5) that MUST be the first frame the server
    //# sends in the HTTP/2 connection.
    //
    //= references/rfc/rfc9113.txt#section-3.4
    //= type=test
    //# Clients and servers MUST treat an invalid connection preface as a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(b"HTTP/1.1 400 Bad Request\r\n\r\n", t1);
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            observed_at,
            ..
        } if observed_at == t1
    ));
    assert!(conn.is_terminated());

    // SETTINGS ACK as first frame -> PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let mut ack = BytesMut::new();
    frame::encode_settings_ack(&mut ack);
    conn.feed_bytes(&ack, t1);
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            ..
        }
    ));

    // EOF mid-SETTINGS -> PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&[0, 0, 6, TYPE_SETTINGS, 0, 0, 0, 0, 0, 0, 1], t1);
    conn.feed_eof(t1);
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            ..
        }
    ));

    // ENABLE_PUSH = 1 -> PROTOCOL_ERROR.
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# A server MUST NOT explicitly set this value to 1.  A server MAY
    //# choose to omit this setting when it sends a SETTINGS frame, but if
    //# a server does include a value, it MUST be 0.  A client MUST treat
    //# receipt of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to 1 as
    //# a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[(SETTINGS_ENABLE_PUSH, 1)]), t1);
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            ..
        }
    ));

    // INITIAL_WINDOW_SIZE > 2^31-1 -> FLOW_CONTROL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0x8000_0000)]),
        t1,
    );
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::FlowControlError,
            ..
        }
    ));

    // MAX_FRAME_SIZE < 16384 -> PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_MAX_FRAME_SIZE, 16_383)]),
        t1,
    );
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::ProtocolError,
            ..
        }
    ));

    // SETTINGS_ENABLE_CONNECT_PROTOCOL 1 -> 0 in ONE frame vs TWO frames MUST
    // both produce identical LocalProtocol { reason: ProtocolError }.
    let mut single_frame = ClientConnection::new(LocalSettings::default(), t0);
    single_frame.feed_bytes(
        &server_settings_frame(&[
            (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
            (SETTINGS_ENABLE_CONNECT_PROTOCOL, 0),
        ]),
        t1,
    );
    let single_fault = drain_events(&mut single_frame)
        .into_iter()
        .find_map(|e| match e {
            ClientEvent::ConnectionTerminated { fault } => fault,
            _ => None,
        });

    let mut two_frames = ClientConnection::new(LocalSettings::default(), t0);
    let mut combined = BytesMut::new();
    frame::encode_settings(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)], &mut combined);
    frame::encode_settings(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 0)], &mut combined);
    two_frames.feed_bytes(&combined, t1);
    let two_fault = drain_events(&mut two_frames)
        .into_iter()
        .find_map(|e| match e {
            ClientEvent::ConnectionTerminated { fault } => fault,
            _ => None,
        });

    assert!(matches!(
        single_fault,
        Some(ConnectionFault::LocalProtocol {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert_eq!(single_fault, two_fault);
}

#[test]
fn goaway_last_stream_id_distinguishes_processed_and_unprocessed_streams() {
    //= references/rfc/rfc9113.txt#section-5.1.1
    //= type=test
    //# Streams are identified by an unsigned 31-bit integer.  Streams
    //# initiated by a client MUST use odd-numbered stream identifiers; those
    //# initiated by the server MUST use even-numbered stream identifiers.  A
    //# stream identifier of zero (0x00) is used for connection control
    //# messages; the stream identifier of zero cannot be used to establish a
    //# new stream.
    //
    //= references/rfc/rfc9113.txt#section-6.8
    //= type=test
    //# Endpoints MUST NOT increase the
    //# value they send in the last stream identifier, since the peers might
    //# already have retried unprocessed requests on another connection.
    //
    //= references/rfc/rfc9113.txt#section-6.8
    //= type=test
    //# Receivers of a GOAWAY frame MUST NOT open additional streams on the
    //# connection, although a new connection can be established for new
    //# streams.
    //#
    //# If the receiver of the GOAWAY has sent data on streams with a higher
    //# stream identifier than what is indicated in the GOAWAY frame, those
    //# streams are not or will not be processed.  The receiver of the GOAWAY
    //# frame can treat the streams as though they had never been created at
    //# all, thereby allowing those streams to be retried later on a new
    //# connection.
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/submit")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    let s1 = conn.open_stream(&req, true, Some(0)).unwrap();
    let s3 = conn.open_stream(&req, true, Some(0)).unwrap();
    let s5 = conn.open_stream(&req, true, Some(0)).unwrap();
    assert_eq!((s1, s3, s5), (1, 3, 5));

    // Peer sends GOAWAY with last_stream_id = 1 (NO_ERROR).
    let mut goaway = BytesMut::new();
    frame::encode_goaway(1, Reason::NoError, &mut goaway);
    conn.feed_bytes(&goaway, t0);

    // Admission immediately closed.
    assert!(!conn.is_accepting_streams());
    assert_eq!(
        conn.open_stream(&req, true, Some(0)),
        Err(OpenStreamRejection::AdmissionClosed)
    );

    // Streams 3 and 5 are provably unprocessed; stream 1 stays open!
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 3,
            fault: StreamFault::UnprocessedGoAway {
                last_stream_id: 1,
                error_code: 0,
            }
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 5,
            fault: StreamFault::UnprocessedGoAway {
                last_stream_id: 1,
                error_code: 0,
            }
        }
    )));
    assert!(!conn.is_terminated());
    assert_eq!(conn.active_stream_count(), 1);

    // Increasing GOAWAY last_stream_id (1 -> 3) is a PROTOCOL_ERROR (RFC 9113 §6.8).
    let mut bad_goaway = BytesMut::new();
    frame::encode_goaway(3, Reason::NoError, &mut bad_goaway);
    conn.feed_bytes(&bad_goaway, t0);
    assert!(conn.is_terminated());
}

#[test]
fn full_request_response_with_1xx_continuation_padded_data_and_trailers() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, Some(5)).unwrap();
    conn.send_data(sid, Bytes::from_static(b"hello"), true);

    // 1. Interim 103 Early Hints (must be skipped transparently).
    let mut wire = BytesMut::new();
    let h103 = encode_response_block(&[(b":status", b"103"), (b"link", b"</a.css>; rel=preload")]);
    frame::encode_headers_block(sid, &h103, false, 16_384, &mut wire);

    // 2. Final 200 OK split across HEADERS + CONTINUATION.
    let h200 = encode_response_block(&[
        (b":status", b"200"),
        (b"content-length", b"5"),
        (b"x-test", b"value"),
    ]);
    let split = h200.len() / 2;
    FrameHeader {
        length: split as u32,
        frame_type: TYPE_HEADERS,
        flags: 0, // no END_HEADERS yet
        stream_id: sid,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&h200[..split]);
    FrameHeader {
        length: (h200.len() - split) as u32,
        frame_type: TYPE_CONTINUATION,
        flags: FLAG_END_HEADERS,
        stream_id: sid,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&h200[split..]);

    // 3. Padded DATA frame carrying "world" + 3 padding bytes.
    FrameHeader {
        length: 1 + 5 + 3,
        frame_type: TYPE_DATA,
        flags: FLAG_PADDED,
        stream_id: sid,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[3u8]);
    wire.extend_from_slice(b"world");
    wire.extend_from_slice(&[0u8; 3]);

    // 4. Trailing HEADERS frame with END_STREAM.
    let trailers = encode_response_block(&[(b"x-checksum", b"deadbeef")]);
    frame::encode_headers_block(sid, &trailers, true, 16_384, &mut wire);

    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);

    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            content_length: _,
            end_stream: false,
            is_tunnel: false,
        } if *stream_id == sid && response.status() == StatusCode::OK
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseData {
            stream_id,
            data,
            end_stream: false,
        } if *stream_id == sid && data.as_ref() == b"world"
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseTrailers { stream_id, trailers }
            if *stream_id == sid && trailers.get("x-checksum") == Some(&HeaderValue::from_static("deadbeef"))
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamEnded { stream_id } if *stream_id == sid
    )));
    assert_eq!(conn.active_stream_count(), 0);
}

#[test]
fn connect_and_extended_connect_accept_any_2xx_tunnel() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]),
        t0,
    );
    let _ = drain_events(&mut conn);

    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/ws")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(Protocol::from_static("websocket"));

    let sid = conn.open_stream(&req, true, None).unwrap();

    // Server answers 201 Created (a non-200 2xx) without END_STREAM.
    let mut wire = BytesMut::new();
    let h201 = encode_response_block(&[(b":status", b"201")]);
    frame::encode_headers_block(sid, &h201, false, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            content_length: None,
            end_stream: false,
            is_tunnel: true,
        } if *stream_id == sid && response.status() == StatusCode::CREATED
    )));

    // Tunnel DATA flows bidirectionally.
    conn.advance_outgoing(conn.outgoing_bytes().len());
    conn.send_data(sid, Bytes::from_static(b"ping-tunnel"), false);
    assert!(!conn.outgoing_bytes().is_empty());
    assert_eq!(conn.active_stream_count(), 1);
}

#[test]
fn flow_control_negative_stream_window_and_window_update_overflow() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/data")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None).unwrap();
    conn.advance_outgoing(conn.outgoing_bytes().len());

    // Send 100 bytes (stream send window 65535 -> 65435).
    conn.send_data(sid, Bytes::from(vec![b'a'; 100]), false);
    assert_eq!(conn.outgoing_bytes().len(), 9 + 100);
    conn.advance_outgoing(conn.outgoing_bytes().len());

    // Peer lowers SETTINGS_INITIAL_WINDOW_SIZE to 50 -> stream send window becomes -50!
    //= references/rfc/rfc9113.txt#section-6.9.2
    //= type=test
    //# In addition to changing the flow-control window for streams that are
    //# not yet active, a SETTINGS frame can alter the initial flow-control
    //# window size for streams with active flow-control windows (that is,
    //# streams in the "open" or "half-closed (remote)" state).  When the
    //# value of SETTINGS_INITIAL_WINDOW_SIZE changes, a receiver MUST adjust
    //# the size of all stream flow-control windows that it maintains by the
    //# difference between the new value and the old value.
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 50)]),
        t0,
    );
    conn.advance_outgoing(conn.outgoing_bytes().len());

    // Queued data must pause while stream window is negative.
    conn.send_data(sid, Bytes::from_static(b"blocked"), true);
    assert!(conn.outgoing_bytes().is_empty());

    // Peer grants WINDOW_UPDATE(+60) -> window becomes +10 -> "blocked" (7 bytes) flushes!
    let mut wu = BytesMut::new();
    frame::encode_window_update(sid, 60, &mut wu);
    conn.feed_bytes(&wu, t0);
    assert_eq!(conn.outgoing_bytes().len(), 9 + 7);
    let hdr = FrameHeader::parse(conn.outgoing_bytes()[..9].try_into().unwrap());
    assert_eq!(hdr.frame_type, TYPE_DATA);
    assert_eq!(hdr.flags, FLAG_END_STREAM);
    assert_eq!(hdr.length, 7);

    // Connection WINDOW_UPDATE overflow -> FLOW_CONTROL_ERROR connection fault.
    //= references/rfc/rfc9113.txt#section-6.9.1
    //= type=test
    //# If a sender receives a WINDOW_UPDATE that causes a flow-
    //# control window to exceed this maximum, it MUST terminate either the
    //# stream or the connection, as appropriate.  For streams, the sender
    //# sends a RST_STREAM with an error code of FLOW_CONTROL_ERROR; for the
    //# connection, a GOAWAY frame with an error code of FLOW_CONTROL_ERROR
    //# is sent.
    //
    //= references/rfc/rfc9113.txt#section-5.4.1
    //= type=test
    //# An endpoint that encounters a connection error SHOULD first send a
    //# GOAWAY frame (Section 6.8) with the stream identifier of the last
    //# stream that it successfully received from its peer.  The GOAWAY frame
    //# includes an error code (Section 7) that indicates why the connection
    //# is terminating.  After sending the GOAWAY frame for an error
    //# condition, the endpoint MUST close the TCP connection.
    let mut overflow = BytesMut::new();
    frame::encode_window_update(0, 0x7fff_ffff, &mut overflow);
    conn.feed_bytes(&overflow, t0);
    assert!(conn.is_terminated());
}

#[test]
fn keep_alive_ping_interval_and_timeout_semantics() {
    let t0 = Instant::now();
    let cfg = Http2Config::new()
        .keep_alive_interval(Duration::from_secs(10))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    conn.advance_outgoing(conn.outgoing_bytes().len());
    let _ = drain_events(&mut conn);

    assert_eq!(conn.next_deadline(), Some(t0 + Duration::from_secs(10)));

    // Trigger keep-alive PING at t0 + 10s.
    let t1 = t0 + Duration::from_secs(10);
    conn.handle_timeout(t1);
    assert_eq!(conn.outgoing_bytes().len(), 17);
    let hdr = FrameHeader::parse(conn.outgoing_bytes()[..9].try_into().unwrap());
    assert_eq!(hdr.frame_type, TYPE_PING);
    assert_eq!(hdr.flags, 0);
    let payload: [u8; 8] = conn.outgoing_bytes()[9..17].try_into().unwrap();
    conn.advance_outgoing(17);

    // Acknowledge PING at t1 + 1s -> clears timeout and re-arms next interval.
    //= references/rfc/rfc9113.txt#section-6.7
    //= type=test
    //# An endpoint MUST NOT respond to PING frames containing
    //# this flag.
    let t2 = t1 + Duration::from_secs(1);
    let mut ack = BytesMut::new();
    frame::encode_ping(true, payload, &mut ack);
    conn.feed_bytes(&ack, t2);
    assert!(!conn.is_terminated());
    assert_eq!(conn.next_deadline(), Some(t2 + Duration::from_secs(10)));

    // Next PING goes unacknowledged for 5s -> KeepAliveTimeout.
    let t3 = t2 + Duration::from_secs(10);
    conn.handle_timeout(t3);
    conn.advance_outgoing(conn.outgoing_bytes().len());
    let t4 = t3 + Duration::from_secs(5);
    conn.handle_timeout(t4);
    assert!(conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::KeepAliveTimeout)
        }
    )));
}

#[test]
fn protocol_violations_enforce_rfc9113_rules() {
    let t0 = Instant::now();

    // 1. PUSH_PROMISE rejected with PROTOCOL_ERROR.
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# A client that has both set this parameter to 0 and
    //# had it acknowledged MUST treat the receipt of a PUSH_PROMISE frame
    //# as a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let mut push = BytesMut::new();
    FrameHeader {
        length: 4,
        frame_type: TYPE_PUSH_PROMISE,
        flags: FLAG_END_HEADERS,
        stream_id: 1,
    }
    .encode(&mut push);
    push.extend_from_slice(&[0, 0, 0, 2]);
    conn.feed_bytes(&push, t0);
    assert!(conn.is_terminated());

    // 2. RST_STREAM on idle stream -> PROTOCOL_ERROR.
    //= references/rfc/rfc9113.txt#section-6.4
    //= type=test
    //# RST_STREAM frames MUST NOT be sent for a stream in the "idle" state.
    //# If a RST_STREAM frame identifying an idle stream is received, the
    //# recipient MUST treat this as a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let mut rst = BytesMut::new();
    frame::encode_rst_stream(99, Reason::Cancel, &mut rst);
    conn.feed_bytes(&rst, t0);
    assert!(conn.is_terminated());

    // 3. Interleaved PING during CONTINUATION -> PROTOCOL_ERROR.
    //= references/rfc/rfc9113.txt#section-6.10
    //= type=test
    //# If the END_HEADERS flag is not set, this frame MUST be followed by
    //# another CONTINUATION frame.  A receiver MUST treat the receipt of
    //# any other type of frame or a frame on a different stream as a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None).unwrap();
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 1,
        frame_type: TYPE_HEADERS,
        flags: 0,
        stream_id: sid,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[0x88]);
    frame::encode_ping(false, [0; 8], &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());

    // 4. PRIORITY with invalid length on active stream -> stream error FRAME_SIZE_ERROR (conn survives).
    //= references/rfc/rfc9113.txt#section-6.3
    //= type=test
    //# A PRIORITY frame with a length other than 5 octets MUST be treated as
    //# a stream error (Section 5.4.2) of type FRAME_SIZE_ERROR.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&req, true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut bad_prio = BytesMut::new();
    FrameHeader {
        length: 4,
        frame_type: TYPE_PRIORITY,
        flags: 0,
        stream_id: sid,
    }
    .encode(&mut bad_prio);
    bad_prio.extend_from_slice(&[0; 4]);
    conn.feed_bytes(&bad_prio, t0);
    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::FrameSizeError,
                ..
            }
        } if *stream_id == sid
    )));

    // 5. MAX_CONCURRENT_STREAMS respected.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 1)]),
        t0,
    );
    let s1 = conn.open_stream(&req, true, None).unwrap();
    assert_eq!(s1, 1);
    assert_eq!(
        conn.open_stream(&req, true, None),
        Err(OpenStreamRejection::ConcurrencyLimit)
    );
    conn.reset_stream(s1, Reason::Cancel, t0);
    let s3 = conn.open_stream(&req, true, None).unwrap();
    assert_eq!(s3, 3);
}

#[test]
fn header_list_too_large_resets_only_offending_stream_and_keeps_hpack_synced() {
    let t0 = Instant::now();
    // b1 = (:status 200: 42) + (x-big: 57) + (x-tag: 39) = 138 > 90;
    // b3 = (:status 200: 42) + (x-tag: 39) = 81 <= 90.
    let cfg = Http2Config::new().max_header_list_size(90);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&req, true, None).unwrap();
    let s3 = conn.open_stream(&req, true, None).unwrap();

    let mut enc = Encoder::default();
    let mut b1 = Vec::new();
    enc.begin_block(&mut b1);
    enc.encode_field(b":status", b"200", Indexing::Incremental, &mut b1);
    enc.encode_field(
        b"x-big",
        b"12345678901234567890",
        Indexing::Incremental,
        &mut b1,
    );
    enc.encode_field(b"x-tag", b"ok", Indexing::Incremental, &mut b1);

    let mut b3 = Vec::new();
    enc.begin_block(&mut b3);
    enc.encode_field(b":status", b"200", Indexing::Incremental, &mut b3);
    // References `x-tag: ok` from dynamic table inserted by b1!
    enc.encode_field(b"x-tag", b"ok", Indexing::Incremental, &mut b3);

    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &b1, true, 16_384, &mut wire);
    frame::encode_headers_block(s3, &b3, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 1,
            fault: StreamFault::HeaderTooLarge,
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id: 3,
            response,
            end_stream: true,
            ..
        } if response.status() == StatusCode::OK
            && response.headers().get("x-tag") == Some(&HeaderValue::from_static("ok"))
    )));
}

#[test]
fn request_trailers_and_sensitive_headers_encode_cleanly() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);

    let mut req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/tr")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let mut auth = HeaderValue::from_static("Bearer secret-token");
    auth.set_sensitive(true);
    req.headers_mut().insert(http::header::AUTHORIZATION, auth);

    let sid = conn.open_stream(&req, false, None).unwrap();
    conn.send_data(sid, Bytes::from_static(b"body"), false);
    let mut trailers = HeaderMap::new();
    trailers.insert("x-digest", HeaderValue::from_static("abc123"));
    conn.send_trailers(sid, trailers).unwrap();

    // Outgoing wire bytes contain preface + settings + window_update + HEADERS + DATA + trailing HEADERS.
    assert!(conn.outgoing_bytes().len() > CLIENT_PREFACE.len());
}

#[test]
fn connection_window_update_resumes_blocked_streams() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    // Raise stream window above connection window (65,535) so connection window is the bottleneck.
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 200_000)]),
        t0,
    );
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/big")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None).unwrap();
    let _ = take_outgoing(&mut conn);

    // Queue 70,000 bytes: first 65,535 bytes flush immediately; remaining 4,465 bytes block on conn window.
    conn.send_data(sid, Bytes::from(vec![b'x'; 70_000]), true);
    let first_wire = take_outgoing(&mut conn);
    assert!(!first_wire.is_empty());
    assert_eq!(conn.stream_send_buffered(sid), 70_000 - 65_535);
    assert!(!conn.is_local_closed(sid));

    // Connection-level WINDOW_UPDATE(0, 10_000) MUST reschedule and flush the remainder + END_STREAM!
    let mut wu = BytesMut::new();
    frame::encode_window_update(0, 10_000, &mut wu);
    conn.feed_bytes(&wu, t0);
    let second_wire = take_outgoing(&mut conn);
    assert!(!second_wire.is_empty());
    assert_eq!(conn.stream_send_buffered(sid), 0);
    assert!(conn.is_local_closed(sid));
}

//= references/rfc/rfc9113.txt#section-8.1
//= type=test
//# When this is true, a server MAY
//# request that the client abort transmission of a request without error
//# by sending a RST_STREAM with an error code of NO_ERROR after sending
//# a complete response (i.e., a frame with the END_STREAM flag set).
//# Clients MUST NOT discard responses as a result of receiving such a
//# RST_STREAM, though clients can always discard responses at their
//# discretion for other reasons.
#[test]
fn rst_stream_no_error_after_complete_response_aborts_upload_without_failing_response() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/early-413")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None).unwrap();

    // Server sends complete 413 response with END_STREAM while client upload is still open,
    // followed by RST_STREAM(NO_ERROR).
    let mut wire = BytesMut::new();
    let block = encode_response_block(&[(b":status", b"413")]);
    frame::encode_headers_block(sid, &block, true, 16_384, &mut wire);
    frame::encode_rst_stream(sid, Reason::NoError, &mut wire);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            end_stream: true,
            ..
        } if *stream_id == sid && response.status() == StatusCode::PAYLOAD_TOO_LARGE
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::UploadAborted { stream_id } if *stream_id == sid
    )));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::StreamFailed { .. })),
        "RST_STREAM(NO_ERROR) after complete response must not fail the response: {events:?}"
    );
    assert_eq!(conn.active_stream_count(), 0);
}

#[test]
fn clean_idle_peer_eof_terminates_cleanly() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    conn.feed_eof(t0);
    assert!(conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::ConnectionTerminated { fault: None }))
    );
}

#[test]
fn duplicate_settings_header_table_size_preserves_minimum_and_failed_open_preserves_update() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    // Peer shrinks to 64 and raises to 256 within a single SETTINGS frame.
    conn.feed_bytes(
        &server_settings_frame(&[
            (super::settings::SETTINGS_HEADER_TABLE_SIZE, 64),
            (super::settings::SETTINGS_HEADER_TABLE_SIZE, 256),
        ]),
        t0,
    );
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    // A rejected request (missing :scheme) MUST NOT consume the pending HPACK
    // dynamic table size updates!
    let bad_req = Request::builder()
        .method(Method::GET)
        .uri("/missing-scheme")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    assert!(matches!(
        conn.open_stream(&bad_req, true, None),
        Err(OpenStreamRejection::InvalidRequest(_))
    ));
    assert!(conn.outgoing_bytes().is_empty());

    // Subsequent valid request MUST still emit both dynamic table size updates
    // (64 then 256) at the start of its header block.
    let good_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/ok")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let _sid = conn.open_stream(&good_req, true, None).unwrap();
    let wire = take_outgoing(&mut conn);
    // Parse the emitted HEADERS frame payload and check the two leading table size updates.
    assert!(wire.len() > 9);
    let payload_len = ((wire[0] as usize) << 16) | ((wire[1] as usize) << 8) | (wire[2] as usize);
    let block = &wire[9..9 + payload_len];
    // 64 encoded with 5-bit prefix 0x20 => [0x3f, 0x21]; 256 => [0x3f, 0xe1, 0x01].
    assert_eq!(&block[..5], &[0x3f, 0x21, 0x3f, 0xe1, 0x01]);
}

#[test]
fn duplicate_settings_initial_window_size_intermediate_overflow_fails_connection() {
    //= references/rfc/rfc9113.txt#section-6.9.2
    //= type=test
    //# An endpoint MUST treat a change to SETTINGS_INITIAL_WINDOW_SIZE that
    //# causes any flow-control window to exceed the maximum size as a
    //# connection error (Section 5.4.1) of type FLOW_CONTROL_ERROR.
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/win")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None).unwrap();

    // Raise stream window by 1 above the default 65,535.
    let mut wu = BytesMut::new();
    frame::encode_window_update(sid, 1, &mut wu);
    conn.feed_bytes(&wu, t0);
    assert!(!conn.is_terminated());

    // Single SETTINGS frame raises INITIAL_WINDOW_SIZE to 2^31-1 (overflowing
    // stream 1 to 2^31) and then drops it back to 65,535. Per RFC 9113 §6.5 &
    // §6.9.2 ordered processing, this MUST fail with FLOW_CONTROL_ERROR.
    conn.feed_bytes(
        &server_settings_frame(&[
            (
                SETTINGS_INITIAL_WINDOW_SIZE,
                crate::http2::Http2Config::MAX_FLOW_CONTROL_WINDOW,
            ),
            (SETTINGS_INITIAL_WINDOW_SIZE, 65_535),
        ]),
        t0,
    );
    assert!(conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::FlowControlError,
                ..
            })
        }
    )));
}

#[test]
fn bdp_adaptive_window_grows_existing_open_streams_recv_window() {
    let t0 = Instant::now();
    let local = LocalSettings {
        initial_stream_window_size: 65_535,
        initial_connection_window_size: 1024 * 1024,
        adaptive_window: true,
        ..LocalSettings::default()
    };
    let mut conn = ClientConnection::new(local, t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/stream")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None).unwrap();
    let _ = take_outgoing(&mut conn);

    // Response headers on stream 1.
    let mut wire = BytesMut::new();
    let block = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(sid, &block, false, 16_384, &mut wire);
    // Feed 32 KiB after BDP_MIN_INTERVAL to trigger a BDP PING.
    let t1 = t0 + Duration::from_millis(150);
    for _ in 0..2 {
        frame::encode_data(sid, &vec![b'a'; 16_384], false, &mut wire);
    }
    conn.feed_bytes(&wire, t1);
    conn.release_recv_capacity(sid, 32_768);
    let out = take_outgoing(&mut conn);

    // Extract the BDP PING payload from outgoing frames.
    let mut ping_payload = None;
    let mut pos = 0;
    while pos + 9 <= out.len() {
        let len =
            ((out[pos] as usize) << 16) | ((out[pos + 1] as usize) << 8) | (out[pos + 2] as usize);
        let ftype = out[pos + 3];
        let flags = out[pos + 4];
        if ftype == 0x06 && flags == 0 && len == 8 {
            let mut p = [0u8; 8];
            p.copy_from_slice(&out[pos + 9..pos + 17]);
            ping_payload = Some(p);
            break;
        }
        pos += 9 + len;
    }
    let ping_payload = ping_payload.expect("expected BDP PING frame");

    // Feed 65,535 bytes during the RTT (remaining goes down to 0, then release it).
    let mut wire2 = BytesMut::new();
    for _ in 0..3 {
        frame::encode_data(sid, &vec![b'b'; 16_384], false, &mut wire2);
    }
    frame::encode_data(sid, &vec![b'b'; 16_383], false, &mut wire2);
    conn.feed_bytes(&wire2, t1 + Duration::from_millis(5));
    conn.release_recv_capacity(sid, 65_535);
    let _ = take_outgoing(&mut conn);

    // Now acknowledge the BDP PING -> client raises SETTINGS_INITIAL_WINDOW_SIZE
    // above 65,535 (to 131,070) and MUST grow open stream 1's recv_window too!
    let mut ping_ack = BytesMut::new();
    frame::encode_ping(true, ping_payload, &mut ping_ack);
    conn.feed_bytes(&ping_ack, t1 + Duration::from_millis(20));
    let settings_out = take_outgoing(&mut conn);
    assert!(!settings_out.is_empty());

    // Peer now sends 100 KiB WITHOUT waiting for any further WINDOW_UPDATE
    // (valid because SETTINGS_INITIAL_WINDOW_SIZE raised stream 1's window to 131,070).
    let mut big = BytesMut::new();
    for _ in 0..6 {
        frame::encode_data(sid, &vec![b'c'; 16_384], false, &mut big);
    }
    frame::encode_data(sid, &vec![b'c'; 4_096], true, &mut big);
    conn.feed_bytes(&big, t1 + Duration::from_millis(25));
    assert!(
        !conn.is_terminated(),
        "open stream recv_window must reflect local BDP SETTINGS_INITIAL_WINDOW_SIZE increase"
    );
}

#[test]
fn out_buf_high_water_exerts_backpressure_until_socket_drains() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 2 * 1024 * 1024)]),
        t0,
    );
    let mut wu = BytesMut::new();
    frame::encode_window_update(0, 2 * 1024 * 1024 - 65_535, &mut wu);
    conn.feed_bytes(&wu, t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None).unwrap();
    let _ = take_outgoing(&mut conn);

    // Queue 16 KiB chunks without draining out_buf (simulating a stalled TCP socket).
    let mut chunks = 0usize;
    while conn.can_queue_data(sid) {
        conn.send_data(sid, Bytes::from(vec![b'u'; 16 * 1024]), false);
        chunks += 1;
        assert!(
            chunks < 32,
            "backpressure must engage before draining huge window"
        );
    }
    assert!(conn.outgoing_bytes().len() <= 96 * 1024);
    assert!(conn.stream_send_buffered(sid) > 0);

    // Once the socket drains out_buf, buffered DATA flushes and can_queue_data resumes.
    let drained = conn.outgoing_bytes().len();
    conn.advance_outgoing(drained);
    assert!(conn.can_queue_data(sid));
}

//= references/rfc/rfc9113.txt#section-8.5
//= type=test
//# Frame types other than DATA or stream management frames (RST_STREAM,
//# WINDOW_UPDATE, and PRIORITY) MUST NOT be sent on a connected stream
//# and MUST be treated as a stream error (Section 5.4.2) if received.
#[test]
fn connect_tunnel_rejects_trailing_headers_and_keeps_hpack_synced() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&connect_req, false, None).unwrap();
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/after")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s3 = conn.open_stream(&get_req, true, None).unwrap();

    let mut enc = Encoder::default();
    let mut h1 = Vec::new();
    enc.begin_block(&mut h1);
    enc.encode_field(b":status", b"200", Indexing::Incremental, &mut h1);

    let mut bad_trailer = Vec::new();
    enc.begin_block(&mut bad_trailer);
    enc.encode_field(
        b"x-tunnel-trailer",
        b"v1",
        Indexing::Incremental,
        &mut bad_trailer,
    );

    let mut h3 = Vec::new();
    enc.begin_block(&mut h3);
    enc.encode_field(b":status", b"200", Indexing::Incremental, &mut h3);
    // References `x-tunnel-trailer: v1` inserted by the rejected tunnel trailer!
    enc.encode_field(b"x-tunnel-trailer", b"v1", Indexing::Incremental, &mut h3);

    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h1, false, 16_384, &mut wire);
    frame::encode_headers_block(s1, &bad_trailer, true, 16_384, &mut wire);
    frame::encode_headers_block(s3, &h3, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 1,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id: 3,
            response,
            ..
        } if response.headers().get("x-tunnel-trailer") == Some(&HeaderValue::from_static("v1"))
    )));
}

#[test]
fn excessive_interim_1xx_and_ignored_frame_floods_are_rejected() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/1xx")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None).unwrap();

    // 17 consecutive 103 Early Hints frames exceed MAX_INTERIM_RESPONSES (16).
    let block = encode_response_block(&[(b":status", b"103")]);
    let mut wire = BytesMut::new();
    for _ in 0..17 {
        frame::encode_headers_block(sid, &block, false, 16_384, &mut wire);
    }
    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 1,
            fault: StreamFault::Protocol {
                reason: Reason::EnhanceYourCalm,
                ..
            }
        }
    )));

    // 65 consecutive PRIORITY frames trigger connection ENHANCE_YOUR_CALM.
    let mut flood = BytesMut::new();
    for _ in 0..65 {
        // PRIORITY frame: length=5, type=0x02, flags=0, stream=1, payload=[0,0,0,0,16]
        flood.extend_from_slice(&[0, 0, 5, 0x02, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 16]);
    }
    conn.feed_bytes(&flood, t0);
    assert!(conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));
}

#[test]
fn head_response_validates_content_length_and_connect_validates_all_content_lengths() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    // CONNECT with duplicate Content-Length (0 then 5) must be rejected.
    let mut connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    connect_req
        .headers_mut()
        .append(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    connect_req
        .headers_mut()
        .append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
    assert!(matches!(
        conn.open_stream(&connect_req, false, None),
        Err(OpenStreamRejection::InvalidRequest(
            crate::error::AioductError::InvalidHeader(_)
        ))
    ));

    // HEAD with valid Content-Length: 999 succeeds with 0 body bytes.
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("https://example.com/resource")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&head_req, true, None).unwrap();
    let s3 = conn.open_stream(&head_req, true, None).unwrap();

    let mut wire = BytesMut::new();
    let ok_block = encode_response_block(&[(b":status", b"200"), (b"content-length", b"999")]);
    let bad_block = encode_response_block(&[
        (b":status", b"200"),
        (b"content-length", b"5"),
        (b"content-length", b"10"),
    ]);
    frame::encode_headers_block(s1, &ok_block, true, 16_384, &mut wire);
    frame::encode_headers_block(s3, &bad_block, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id: 1,
            end_stream: true,
            ..
        }
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id: 3,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        }
    )));

    // 2xx response to CONNECT ignores Content-Length (RFC 9110 §9.3.6).
    //= references/rfc/rfc9110.txt#section-9.3.6
    //= type=test
    //# A server MUST NOT send any Transfer-Encoding or Content-Length header
    //# fields in a 2xx (Successful) response to CONNECT.  A client MUST
    //# ignore any Content-Length or Transfer-Encoding header fields received
    //# in a successful response to CONNECT.
    let connect_ok_req = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s5 = conn.open_stream(&connect_ok_req, false, None).unwrap();
    let mut wire = BytesMut::new();
    let connect_cl_block = encode_response_block(&[
        (b":status", b"200"),
        (b"content-length", b"invalid"),
        (b"content-length", b"42"),
    ]);
    frame::encode_headers_block(s5, &connect_cl_block, false, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            content_length: None,
            is_tunnel: true,
            ..
        } if *stream_id == s5
    )));
}

#[test]
fn stream_id_exhaustion_stops_admission_and_terminates_cleanly_after_last_stream() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    conn.set_next_stream_id_for_test(frame::MAX_STREAM_ID);
    assert!(conn.is_accepting_streams());

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/last")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None).unwrap();
    assert_eq!(sid, frame::MAX_STREAM_ID);
    assert!(!conn.is_accepting_streams());
    assert_eq!(
        conn.open_stream(&req, true, None),
        Err(OpenStreamRejection::AdmissionClosed)
    );

    // Complete the final stream -> connection terminates cleanly with GOAWAY(NO_ERROR).
    let mut wire = BytesMut::new();
    let block = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(sid, &block, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    assert!(conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::ConnectionTerminated { fault: None }))
    );
}

#[test]
fn goaway_debug_data_is_capped_against_per_stream_amplification() {
    let t0 = Instant::now();
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    // Send GOAWAY with 4 KiB debug_data -> retained debug_data must be capped to 256 bytes.
    let mut wire = BytesMut::new();
    let payload_len = 8 + 4096;
    wire.extend_from_slice(&[
        ((payload_len >> 16) & 0xff) as u8,
        ((payload_len >> 8) & 0xff) as u8,
        (payload_len & 0xff) as u8,
        0x07, // TYPE_GOAWAY
        0x00,
        0,
        0,
        0,
        0,
    ]);
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&Reason::InternalError.code().to_be_bytes());
    wire.extend_from_slice(&vec![b'D'; 4096]);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::RemoteGoAway { debug_data, .. })
        } if debug_data.len() == 256
    )));
}

#[test]
fn frame_codec_rejections_unknown_and_continuation_splitting() {
    use super::frame::{
        FLAG_PRIORITY, Frame, FrameRejection, TYPE_GOAWAY, TYPE_RST_STREAM, decode_frame,
        encode_headers_block,
    };

    let hdr = |frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]| FrameHeader {
        length: payload.len() as u32,
        frame_type,
        flags,
        stream_id,
    };

    // Reserved R bit in frame header MUST be ignored on receive and unset on send.
    //= references/rfc/rfc9113.txt#section-4.1
    //= type=test
    //# R: A reserved 1-bit field.  The semantics of this bit are undefined,
    //#    and the bit MUST remain unset (0x00) when sending and MUST be
    //#    ignored when receiving.
    let parsed_r = FrameHeader::parse(&[0, 0, 0, TYPE_PING, 0, 0x80, 0, 0, 3]);
    assert_eq!(parsed_r.stream_id, 3);
    let mut r_out = BytesMut::new();
    parsed_r.encode(&mut r_out);
    assert_eq!(r_out[5] & 0x80, 0);

    // Unknown extension frame type (RFC 9113 §4.1).
    assert_eq!(
        decode_frame(hdr(0xfe, 0, 1, &[1, 2, 3]), Bytes::from_static(&[1, 2, 3])),
        Ok(Frame::Unknown {
            frame_type: 0xfe,
            stream_id: 1
        })
    );

    // DATA rejections.
    //= references/rfc/rfc9113.txt#section-6.1
    //= type=test
    //# If a DATA frame is received whose Stream Identifier field is 0x00,
    //# the recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_DATA, 0, 0, b"x"), Bytes::from_static(b"x")),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(hdr(TYPE_DATA, FLAG_PADDED, 1, b""), Bytes::new()),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.1
    //= type=test
    //# If the length of the padding is the length of the frame payload or
    //# greater, the recipient MUST treat this as a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_DATA, FLAG_PADDED, 1, &[5, 1, 2]),
            Bytes::from_static(&[5, 1, 2])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));

    // HEADERS rejections + padded/priority decoding.
    //= references/rfc/rfc9113.txt#section-6.2
    //= type=test
    //# If a HEADERS frame is received whose Stream Identifier field is 0x00,
    //# the recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_HEADERS, 0, 0, b""), Bytes::new()),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(hdr(TYPE_HEADERS, FLAG_PADDED, 1, b""), Bytes::new()),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(
            hdr(TYPE_HEADERS, FLAG_PRIORITY, 1, &[0, 0, 0, 1]),
            Bytes::from_static(&[0, 0, 0, 1])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.2
    //= type=test
    //# The total number of padding octets is determined by the value of the
    //# Pad Length field.  If the length of the padding is the length of the
    //# frame payload or greater, the recipient MUST treat this as a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(
                TYPE_HEADERS,
                FLAG_PADDED | FLAG_PRIORITY,
                1,
                &[4, 0, 0, 0, 0, 16, 1, 2]
            ),
            Bytes::from_static(&[4, 0, 0, 0, 0, 16, 1, 2])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    let padded_prio = decode_frame(
        hdr(
            TYPE_HEADERS,
            FLAG_PADDED | FLAG_PRIORITY | FLAG_END_HEADERS,
            1,
            &[2, 0, 0, 0, 0, 16, 0x88, 0, 0],
        ),
        Bytes::from_static(&[2, 0, 0, 0, 0, 16, 0x88, 0, 0]),
    )
    .unwrap();
    assert_eq!(
        padded_prio,
        Frame::Headers {
            stream_id: 1,
            end_stream: false,
            end_headers: true,
            fragment: Bytes::from_static(&[0x88]),
        }
    );

    // PRIORITY rejections.
    //= references/rfc/rfc9113.txt#section-6.3
    //= type=test
    //# If a PRIORITY frame is received with a stream identifier of 0x00, the
    //# recipient MUST respond with a connection error (Section 5.4.1) of
    //# type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_PRIORITY, 0, 0, &[0; 5]),
            Bytes::from_static(&[0; 5])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(
            hdr(TYPE_PRIORITY, 0, 1, &[0; 4]),
            Bytes::from_static(&[0; 4])
        ),
        Err(FrameRejection::Stream {
            stream_id: 1,
            reason: Reason::FrameSizeError,
            ..
        })
    ));

    // RST_STREAM rejections.
    //= references/rfc/rfc9113.txt#section-6.4
    //= type=test
    //# If a RST_STREAM frame is received with a stream identifier of 0x00,
    //# the recipient MUST treat this as a connection error (Section 5.4.1)
    //# of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_RST_STREAM, 0, 0, &[0; 4]),
            Bytes::from_static(&[0; 4])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.4
    //= type=test
    //# A RST_STREAM frame with a length other than 4 octets MUST be treated
    //# as a connection error (Section 5.4.1) of type FRAME_SIZE_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_RST_STREAM, 0, 1, &[0; 3]),
            Bytes::from_static(&[0; 3])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));

    // SETTINGS rejections.
    //= references/rfc/rfc9113.txt#section-6.5
    //= type=test
    //# If an endpoint receives a SETTINGS frame whose Stream Identifier
    //# field is anything other than 0x00, the endpoint MUST respond with a
    //# connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_SETTINGS, 0, 1, b""), Bytes::new()),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.5
    //= type=test
    //# Receipt of a SETTINGS frame with the ACK flag set and a length field
    //# value other than 0 MUST be treated as a connection error
    //# (Section 5.4.1) of type FRAME_SIZE_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_SETTINGS, FLAG_ACK, 0, &[0]),
            Bytes::from_static(&[0])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.5
    //= type=test
    //# A SETTINGS frame with a length other than a multiple of 6 octets MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_SETTINGS, 0, 0, &[0; 5]),
            Bytes::from_static(&[0; 5])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));

    // PUSH_PROMISE rejection.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_PUSH_PROMISE, 0, 1, &[0; 4]),
            Bytes::from_static(&[0; 4])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));

    // PING rejections.
    //= references/rfc/rfc9113.txt#section-6.7
    //= type=test
    //# If a PING frame is received with a Stream Identifier field value
    //# other than 0x00, the recipient MUST respond with a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_PING, 0, 1, &[0; 8]), Bytes::from_static(&[0; 8])),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    //= references/rfc/rfc9113.txt#section-6.7
    //= type=test
    //# Receipt of a PING frame with a length field value other than 8 MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_PING, 0, 0, &[0; 7]), Bytes::from_static(&[0; 7])),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));

    // GOAWAY rejections.
    //= references/rfc/rfc9113.txt#section-6.8
    //= type=test
    //# An endpoint MUST treat a GOAWAY frame with a stream identifier other
    //# than 0x00 as a connection error (Section 5.4.1) of type
    //# PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(hdr(TYPE_GOAWAY, 0, 1, &[0; 8]), Bytes::from_static(&[0; 8])),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(hdr(TYPE_GOAWAY, 0, 0, &[0; 7]), Bytes::from_static(&[0; 7])),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));

    // WINDOW_UPDATE rejections.
    //= references/rfc/rfc9113.txt#section-6.9
    //= type=test
    //# A WINDOW_UPDATE frame with a length other than 4 octets MUST be
    //# treated as a connection error (Section 5.4.1) of type
    //# FRAME_SIZE_ERROR.
    //
    //= references/rfc/rfc9113.txt#section-6.9
    //= type=test
    //# A receiver MUST treat the receipt of a WINDOW_UPDATE frame with a
    //# flow-control window increment of 0 as a stream error (Section 5.4.2)
    //# of type PROTOCOL_ERROR; errors on the connection flow-control window
    //# MUST be treated as a connection error (Section 5.4.1).
    assert!(matches!(
        decode_frame(
            hdr(TYPE_WINDOW_UPDATE, 0, 0, &[0; 3]),
            Bytes::from_static(&[0; 3])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::FrameSizeError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(
            hdr(TYPE_WINDOW_UPDATE, 0, 0, &[0; 4]),
            Bytes::from_static(&[0; 4])
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));
    assert!(matches!(
        decode_frame(
            hdr(TYPE_WINDOW_UPDATE, 0, 1, &[0; 4]),
            Bytes::from_static(&[0; 4])
        ),
        Err(FrameRejection::Stream {
            stream_id: 1,
            reason: Reason::ProtocolError,
            ..
        })
    ));

    // CONTINUATION rejection on stream 0.
    //= references/rfc/rfc9113.txt#section-6.10
    //= type=test
    //# CONTINUATION frames MUST be associated with a stream.  If a
    //# CONTINUATION frame is received with a Stream Identifier field of
    //# 0x00, the recipient MUST respond with a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    assert!(matches!(
        decode_frame(
            hdr(TYPE_CONTINUATION, FLAG_END_HEADERS, 0, b""),
            Bytes::new()
        ),
        Err(FrameRejection::Connection {
            reason: Reason::ProtocolError,
            ..
        })
    ));

    // encode_headers_block splits > max_frame_size into HEADERS + multiple CONTINUATIONs.
    let big_block = vec![0x88u8; 16_384 * 2 + 17];
    for end_stream in [false, true] {
        let mut wire = BytesMut::new();
        encode_headers_block(3, &big_block, end_stream, 16_384, &mut wire);
        let mut slice = wire.as_ref();
        let mut frame_types = Vec::new();
        let mut reassembled = Vec::new();
        while !slice.is_empty() {
            let h = FrameHeader::parse(slice[..9].try_into().unwrap());
            frame_types.push((h.frame_type, h.flags, h.length));
            reassembled.extend_from_slice(&slice[9..9 + h.length as usize]);
            slice = &slice[9 + h.length as usize..];
        }
        assert_eq!(frame_types.len(), 3);
        assert_eq!(frame_types[0].0, TYPE_HEADERS);
        assert_eq!(
            frame_types[0].1,
            if end_stream { FLAG_END_STREAM } else { 0 }
        );
        assert_eq!(frame_types[1], (TYPE_CONTINUATION, 0, 16_384));
        assert_eq!(frame_types[2], (TYPE_CONTINUATION, FLAG_END_HEADERS, 17));
        assert_eq!(reassembled, big_block);
    }
}

#[test]
fn headers_encode_decode_validation_and_hpack_rejection_mapping() {
    use super::headers::{
        HeaderBlockRejection, decode_response_headers, decode_response_trailers,
        encode_request_headers, encode_request_trailers,
    };
    use super::hpack::Decoder;

    let mut enc = Encoder::default();
    let mut out = Vec::new();

    // CONNECT without :authority -> InvalidUrl.
    let bad_connect = Request::builder()
        .method(Method::CONNECT)
        .uri("/no-authority")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_connect, None, &mut out),
        Err(crate::error::AioductError::InvalidUrl(_))
    ));

    // Extended CONNECT without :scheme -> InvalidUrl.
    let mut bad_ext_no_scheme = Request::builder()
        .method(Method::CONNECT)
        .uri("example.com:443")
        .body(())
        .unwrap();
    bad_ext_no_scheme
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_ext_no_scheme, None, &mut out),
        Err(crate::error::AioductError::InvalidUrl(_))
    ));

    // Standard OPTIONS & GET with authority-omitted default URI (HTTP/1.1 translation mode)
    // plus nominated Connection headers and non-trailers TE stripping.
    let empty_uri = http::Uri::default();
    let mut req_opts = Request::builder()
        .method(Method::OPTIONS)
        .uri(empty_uri.clone())
        .version(Version::HTTP_11)
        .header("connection", "x-hop, , x-hop-2")
        .header("x-hop", "drop-me")
        .header("x-hop-2", "drop-me-too")
        .header("te", "chunked")
        .header("x-keep", "ok")
        .body(())
        .unwrap();
    let mut secret_val = HeaderValue::from_static("s3cr3t");
    secret_val.set_sensitive(true);
    req_opts
        .headers_mut()
        .insert("x-secret", secret_val.clone());
    out.clear();
    encode_request_headers(&mut enc, &req_opts, Some(0), &mut out).unwrap();

    let req_get = Request::builder()
        .method(Method::GET)
        .uri(empty_uri)
        .version(Version::HTTP_11)
        .body(())
        .unwrap();
    out.clear();
    encode_request_headers(&mut enc, &req_get, Some(0), &mut out).unwrap();

    // Sensitive request trailer encodes cleanly.
    let mut req_trailers = HeaderMap::new();
    req_trailers.insert("x-sig", secret_val);
    out.clear();
    encode_request_trailers(&mut enc, &req_trailers, &mut out).unwrap();

    // Response header validation error paths.
    let encode_raw = |fields: &[(&[u8], &[u8], Indexing)]| {
        let mut e = Encoder::default();
        let mut buf = Vec::new();
        e.begin_block(&mut buf);
        for &(k, v, idx) in fields {
            e.encode_field(k, v, idx, &mut buf);
        }
        buf
    };

    // 1. Pseudo-header after regular header.
    let b = encode_raw(&[
        (b"x-a", b"1", Indexing::Without),
        (b":status", b"200", Indexing::Without),
    ]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // 2. Unexpected pseudo-header `:method`.
    let b = encode_raw(&[(b":method", b"GET", Indexing::Without)]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // 3. Duplicate `:status`.
    let b = encode_raw(&[
        (b":status", b"200", Indexing::Without),
        (b":status", b"200", Indexing::Without),
    ]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // 4. Invalid `:status` length/digits/range (`20`, `000`).
    //= references/rfc/rfc9113.txt#section-8.3
    //= type=test
    //# All pseudo-header fields MUST appear in a field block before all
    //# regular field lines.  Any request or response that contains a pseudo-
    //# header field that appears in a field block after a regular field line
    //# MUST be treated as malformed (Section 8.1.1).
    //
    //= references/rfc/rfc9113.txt#section-8.1.1
    //= type=test
    //# Malformed requests or responses that are
    //# detected MUST be treated as a stream error (Section 5.4.2) of type
    //# PROTOCOL_ERROR.
    for bad_status in [&b"20"[..], b"000", b"20a"] {
        let b = encode_raw(&[(b":status", bad_status, Indexing::Without)]);
        assert!(matches!(
            decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
            Err(HeaderBlockRejection::Malformed(_))
        ));
    }

    // 5. Missing `:status` & `101 Switching Protocols`.
    //= references/rfc/rfc9113.txt#section-8.3.2
    //= type=test
    //# For HTTP/2 responses, a single ":status" pseudo-header field is
    //# defined that carries the HTTP status code field (see Section 15 of
    //# [HTTP]).  This pseudo-header field MUST be included in all responses,
    //# including interim responses; otherwise, the response is malformed
    //# (Section 8.1.1).
    let b = encode_raw(&[(b"x-only", b"1", Indexing::Without)]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));
    //= references/rfc/rfc9113.txt#section-8.6
    //= type=test
    //# HTTP/2 does not support the 101 (Switching Protocols) informational
    //# status code (Section 15.2.2 of [HTTP]).
    let b = encode_raw(&[(b":status", b"101", Indexing::Without)]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // 6. Sensitive header preserved on decode; prohibited name/value/whitespace/connection-specific rejected.
    let b = encode_raw(&[
        (b":status", b"200", Indexing::Without),
        (b"set-cookie", b"a=b", Indexing::NeverIndexed),
    ]);
    let decoded =
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false).unwrap();
    assert!(decoded.headers.get("set-cookie").unwrap().is_sensitive());

    for (name, val) in [
        (&b"X-Upper"[..], &b"ok"[..]),
        (b"x-ctl", b"bad\rval"),
        (b"x-lead-ws", b" ok"),
        (b"x-trail-ws", b"ok\t"),
        (b"connection", b"keep-alive"),
        (b"te", b"trailers"),
        (b"content-length", b"\xff"),
        (b"content-length", b"999999999999999999999999"),
    ] {
        let b = encode_raw(&[
            (b":status", b"200", Indexing::Without),
            (name, val, Indexing::Without),
        ]);
        assert!(
            matches!(
                decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
                Err(HeaderBlockRejection::Malformed(_))
            ),
            "expected Malformed for {:?}: {:?}",
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(val)
        );
    }

    // 7. Response trailers: HPACK error, pseudo-header, sensitive trailer, connection-specific, te.
    //= references/rfc/rfc9113.txt#section-4.3
    //= type=test
    //# A decoding error in a field block MUST be treated as a connection
    //# error (Section 5.4.1) of type COMPRESSION_ERROR.
    assert!(matches!(
        decode_response_trailers(&mut Decoder::default(), &[0x80], 16_384),
        Err(HeaderBlockRejection::Compression(_))
    ));
    //= references/rfc/rfc9113.txt#section-8.1
    //= type=test
    //# Trailers MUST NOT
    //# include pseudo-header fields (Section 8.3).  An endpoint that
    //# receives pseudo-header fields in trailers MUST treat the request or
    //# response as malformed (Section 8.1.1).
    let b = encode_raw(&[(b":status", b"200", Indexing::Without)]);
    assert!(matches!(
        decode_response_trailers(&mut Decoder::default(), &b, 16_384),
        Err(HeaderBlockRejection::Malformed(_))
    ));
    let b = encode_raw(&[(b"x-secret-trailer", b"tok", Indexing::NeverIndexed)]);
    let tr = decode_response_trailers(&mut Decoder::default(), &b, 16_384).unwrap();
    assert!(tr.get("x-secret-trailer").unwrap().is_sensitive());
    for (name, val) in [(&b"connection"[..], &b"close"[..]), (b"te", b"trailers")] {
        let b = encode_raw(&[(name, val, Indexing::Without)]);
        assert!(matches!(
            decode_response_trailers(&mut Decoder::default(), &b, 16_384),
            Err(HeaderBlockRejection::Malformed(_))
        ));
    }

    // 8. Exercise every map_hpack_rejection variant through decode_response_headers.
    let hpack_bad_blocks: &[&[u8]] = &[
        &[0x00, 0x05, b'a'],                   // UnexpectedEof
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0x10], // IntegerOverflow
        &[0x80],                               // InvalidIndex
        &[0x00, 0x81, 0xff],                   // InvalidHuffman
        &[0x88, 0x20],                         // TableSizeUpdateAfterHeader
        &[0x3f, 0xe1, 0xff, 0x03],             // TableSizeUpdateExceedsLimit
        &[0x20; 33],                           // TooManyTableSizeUpdates
    ];
    for block in hpack_bad_blocks {
        assert!(matches!(
            decode_response_headers(&mut Decoder::default(), block, 16_384, false, false),
            Err(HeaderBlockRejection::Compression(_))
        ));
    }
}

#[test]
fn flow_control_windows_and_bdp_estimator_edges() {
    use super::flow_control::{BdpEstimator, RecvWindow, SendWindow};

    let mut sw = SendWindow::new(65_535);
    assert_eq!(sw.increase(0x7fff_ffff), Err(Reason::FlowControlError));

    let mut rw = RecvWindow::new(65_535, 65_535);
    assert_eq!(rw.initial_connection_increment(), None);
    assert_eq!(rw.release(0), None);
    assert_eq!(rw.record_received(65_536), Err(Reason::FlowControlError));
    assert_eq!(rw.set_target(131_070), Some(65_535));
    // Re-calling initial_connection_increment once already at target returns None.
    assert_eq!(rw.initial_connection_increment(), None);

    let t0 = Instant::now();
    let mut disabled = BdpEstimator::new(false, 65_535, t0);
    assert_eq!(disabled.on_ping_ack([0xBD, 0, 0, 0, 0, 0, 0, 1], t0), None);

    let mut bdp = BdpEstimator::new(true, 65_535, t0);
    let t1 = t0 + Duration::from_millis(150);
    let ping1 = bdp.record_data(30_000, t1).expect("first BDP ping");
    // Mismatched PING payload ignored.
    assert_eq!(
        bdp.on_ping_ack([0; 8], t1 + Duration::from_millis(10)),
        None
    );
    // Zero bytes_since_ping -> None even with non-zero RTT.
    assert_eq!(bdp.on_ping_ack(ping1, t1 + Duration::from_millis(10)), None);

    // Second RTT sample exercises EWMA smoothing (7*prev + sample)/8 and grows window.
    let t2 = t1 + Duration::from_millis(200);
    let ping2 = bdp.record_data(30_000, t2).expect("second BDP ping");
    assert_eq!(
        bdp.record_data(100_000, t2 + Duration::from_millis(5)),
        None
    );
    let grown = bdp.on_ping_ack(ping2, t2 + Duration::from_millis(20));
    assert_eq!(grown, Some(200_000));

    // Third sample with small bytes_since_ping does not grow window -> None.
    let t3 = t2 + Duration::from_millis(200);
    let ping3 = bdp.record_data(80_000, t3).expect("third BDP ping");
    assert_eq!(bdp.record_data(1_000, t3 + Duration::from_millis(5)), None);
    assert_eq!(bdp.on_ping_ack(ping3, t3 + Duration::from_millis(20)), None);
}

#[test]
fn settings_initial_wire_and_peer_settings_edges() {
    use super::settings::{PeerSettings, SETTINGS_HEADER_TABLE_SIZE};

    let local = LocalSettings {
        header_table_size: 8_192,
        ..Default::default()
    };
    let entries = local.initial_wire_entries();
    assert!(entries.contains(&(SETTINGS_HEADER_TABLE_SIZE, 8_192)));

    let mut peer = PeerSettings::default();
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# An endpoint that receives a SETTINGS frame with any unknown or
    //# unsupported identifier MUST ignore that setting.
    let diff = peer
        .apply_remote_settings(&[
            (SETTINGS_ENABLE_PUSH, 0),
            (SETTINGS_MAX_CONCURRENT_STREAMS, 50),
            (SETTINGS_ENABLE_CONNECT_PROTOCOL, 0),
            (0x9999, 42),
        ])
        .unwrap();
    assert!(diff.max_streams_changed);
    assert_eq!(peer.max_concurrent_streams, 50);
    assert_eq!(peer.connect_protocol, PeerConnectProtocolState::Disabled);

    let err = peer
        .apply_remote_settings(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 2)])
        .unwrap_err();
    assert_eq!(err.0, Reason::ProtocolError);
    assert_eq!(peer.connect_protocol, PeerConnectProtocolState::Invalid);
}

#[test]
fn client_connection_protocol_violations_and_flow_control_paths() {
    let t0 = Instant::now();
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/res")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };
    let mk_post = || {
        Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };

    // 1. Incoming frame > local max_frame_size -> FrameSizeError.
    //= references/rfc/rfc9113.txt#section-4.2
    //= type=test
    //# An endpoint MUST send an error code of FRAME_SIZE_ERROR if a frame
    //# exceeds the size defined in SETTINGS_MAX_FRAME_SIZE, exceeds any
    //# limit defined for the frame type, or is too small to contain
    //# mandatory frame data.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let mut big_hdr = BytesMut::new();
    FrameHeader {
        length: 16_385,
        frame_type: TYPE_PING,
        flags: 0,
        stream_id: 0,
    }
    .encode(&mut big_hdr);
    conn.feed_bytes(&big_hdr, t0);
    assert!(conn.is_terminated());

    // Calling post-termination methods must be safe no-ops.
    assert!(!conn.can_queue_data(1));
    conn.send_data(1, Bytes::from_static(b"x"), false);
    assert!(conn.send_trailers(1, HeaderMap::new()).is_ok());
    conn.reset_stream(1, Reason::Cancel, t0);
    conn.release_recv_capacity(1, 100);
    conn.feed_bytes(b"ignored", t0);
    conn.feed_eof(t0);
    conn.handle_timeout(t0);
    conn.begin_graceful_shutdown();

    // 2. Preface decode_frame failure & EOF mid-CONTINUATION.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let mut bad_preface = BytesMut::new();
    FrameHeader {
        length: 0,
        frame_type: TYPE_SETTINGS,
        flags: 0,
        stream_id: 1,
    }
    .encode(&mut bad_preface);
    conn.feed_bytes(&bad_preface, t0);
    assert!(matches!(conn.preface_state(), PrefaceState::Invalid { .. }));

    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut partial_hdrs = BytesMut::new();
    FrameHeader {
        length: 1,
        frame_type: TYPE_HEADERS,
        flags: 0, // no END_HEADERS
        stream_id: s1,
    }
    .encode(&mut partial_hdrs);
    partial_hdrs.extend_from_slice(&[0x88]);
    conn.feed_bytes(&partial_hdrs, t0);
    conn.feed_eof(t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                ..
            })
        }
    )));

    // 3. EOF after NO_ERROR GOAWAY (clean) vs non-NO_ERROR GOAWAY (fault).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut goaway = BytesMut::new();
    frame::encode_goaway(s1, Reason::NoError, &mut goaway);
    conn.feed_bytes(&goaway, t0);
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut resp = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut resp);
    conn.feed_bytes(&resp, t0);
    assert!(conn.is_terminated());

    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut goaway_err = BytesMut::new();
    frame::encode_goaway(s1, Reason::InternalError, &mut goaway_err);
    conn.feed_bytes(&goaway_err, t0);
    assert!(conn.is_terminated());

    // 4. Connection receive window overflow & empty DATA flood & DATA on idle/closed stream.
    let cfg = Http2Config::new()
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    for _ in 0..5 {
        frame::encode_data(s1, &[b'a'; 16_384], false, &mut wire);
    }
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::FlowControlError,
                ..
            })
        }
    )));

    // Empty DATA flood (> 64 consecutive empty DATA frames without END_STREAM).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    for _ in 0..66 {
        frame::encode_data(s1, &[], false, &mut wire);
    }
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // DATA on idle stream -> ProtocolError; DATA on closed (non-reset) stream -> StreamClosed.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_data(1, b"idle", false, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());

    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
    frame::encode_data(s1, b"late", false, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));

    // 5. Stream-level DATA violations: stream recv window exceeded, DATA before HEADERS,
    //    DATA after remote END_STREAM, non-empty DATA on 204, Content-Length overflow & underflow.
    let small_stream_cfg = Http2Config::new()
        .initial_connection_window_size(256 * 1024)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_stream_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s_win = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_pre = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_after = conn.open_stream(&mk_post(), false, None).unwrap();
    let s_204 = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_over = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_under = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);

    let mut wire = BytesMut::new();
    // Stream window exceeded.
    frame::encode_headers_block(s_win, &h200, false, 16_384, &mut wire);
    for _ in 0..5 {
        frame::encode_data(s_win, &[b'b'; 16_384], false, &mut wire);
    }
    // DATA before HEADERS.
    frame::encode_data(s_pre, b"early", false, &mut wire);
    // DATA after remote END_STREAM (local side still open so stream remains in map).
    frame::encode_headers_block(s_after, &h200, true, 16_384, &mut wire);
    frame::encode_data(s_after, b"after-end", false, &mut wire);
    // Non-empty DATA on 204 No Content.
    let h204 = encode_response_block(&[(b":status", b"204")]);
    frame::encode_headers_block(s_204, &h204, false, 16_384, &mut wire);
    frame::encode_data(s_204, b"x", true, &mut wire);
    // Content-Length overflow & underflow.
    //= references/rfc/rfc9113.txt#section-8.1.1
    //= type=test
    //# A request or response is also malformed
    //# if the value of a content-length header field does not equal the sum
    //# of the DATA frame payload lengths that form the content, unless the
    //# message is defined as having no content.
    let h_cl5 = encode_response_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    frame::encode_headers_block(s_over, &h_cl5, false, 16_384, &mut wire);
    frame::encode_data(s_over, b"123456", true, &mut wire);
    frame::encode_headers_block(s_under, &h_cl5, false, 16_384, &mut wire);
    frame::encode_data(s_under, b"123", true, &mut wire);

    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    for (sid, expected_reason) in [
        (s_win, Reason::FlowControlError),
        (s_pre, Reason::ProtocolError),
        (s_after, Reason::StreamClosed),
        (s_204, Reason::ProtocolError),
        (s_over, Reason::ProtocolError),
        (s_under, Reason::ProtocolError),
    ] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                ClientEvent::StreamFailed {
                    stream_id,
                    fault: StreamFault::Protocol { reason, .. }
                } if *stream_id == sid && *reason == expected_reason
            )),
            "expected stream {sid} to fail with {expected_reason:?}"
        );
    }

    // 6. WINDOW_UPDATE: idle stream, closed stream (ignored), stream overflow, connection unblock.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_post(), false, None).unwrap();
    let s3 = conn.open_stream(&mk_post(), false, None).unwrap();
    let _ = drain_events(&mut conn);
    // Send body filling connection window, then open window with connection WINDOW_UPDATE.
    conn.send_data(s1, Bytes::from(vec![b'x'; 40_000]), false);
    conn.send_data(s3, Bytes::from(vec![b'y'; 40_000]), true);
    // Empty END_STREAM after prior data on s1.
    conn.send_data(s1, Bytes::new(), true);
    assert!(!conn.can_queue_data(s1));
    // Sending on closed/unknown stream is a no-op.
    conn.send_data(s1, Bytes::from_static(b"ignored"), false);
    conn.send_data(999, Bytes::from_static(b"ignored"), false);
    assert!(conn.send_trailers(s1, HeaderMap::new()).is_ok());
    assert!(conn.send_trailers(999, HeaderMap::new()).is_ok());

    let mut wire = BytesMut::new();
    frame::encode_window_update(0, 65_535, &mut wire);
    // Stream WINDOW_UPDATE overflow on s1 -> stream FlowControlError.
    frame::encode_window_update(s1, 0x7fff_ffff, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::FlowControlError,
                ..
            }
        } if *stream_id == s1
    )));
    // WINDOW_UPDATE on closed s1 is ignored.
    let mut wire = BytesMut::new();
    frame::encode_window_update(s1, 1024, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    // WINDOW_UPDATE on idle stream 99 -> connection ProtocolError.
    let mut wire = BytesMut::new();
    frame::encode_window_update(99, 1024, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());
}

#[test]
fn client_connection_headers_trailers_continuation_and_flood_guards() {
    let t0 = Instant::now();
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/h")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };
    let mk_post = || {
        Request::builder()
            .method(Method::POST)
            .uri("https://example.com/h")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };
    let h200 = encode_response_block(&[(b":status", b"200")]);

    // 1. HEADERS on idle stream -> ProtocolError.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(1, &h200, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());

    // 2. Unexpected CONTINUATION without open header block -> ProtocolError.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 0,
        frame_type: TYPE_CONTINUATION,
        flags: FLAG_END_HEADERS,
        stream_id: 1,
    }
    .encode(&mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());

    // 3. Multi-CONTINUATION + excessive CONTINUATION flood (> 64).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 0,
        frame_type: TYPE_HEADERS,
        flags: 0,
        stream_id: s1,
    }
    .encode(&mut wire);
    for _ in 0..66 {
        FrameHeader {
            length: 0,
            frame_type: TYPE_CONTINUATION,
            flags: 0,
            stream_id: s1,
        }
        .encode(&mut wire);
    }
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 4. CONTINUATION exceeding safety size ceiling & single HEADERS exceeding ceiling.
    let small_list_cfg = Http2Config::new().max_header_list_size(128);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_list_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 2048,
        frame_type: TYPE_HEADERS,
        flags: 0,
        stream_id: s1,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[0u8; 2048]);
    for _ in 0..33 {
        FrameHeader {
            length: 2048,
            frame_type: TYPE_CONTINUATION,
            flags: 0,
            stream_id: s1,
        }
        .encode(&mut wire);
        wire.extend_from_slice(&[0u8; 2048]);
    }
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 5. HEADERS on closed stream (StreamClosed vs HPACK CompressionError) and half-closed stream.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));

    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
    frame::encode_headers_block(s1, &[0x80], true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::CompressionError,
                ..
            })
        }
    )));

    // HEADERS after remote END_STREAM on still-local-open stream (half-closed remote):
    // valid HPACK -> stream error STREAM_CLOSED (connection stays alive);
    // invalid HPACK -> connection error COMPRESSION_ERROR.
    //= references/rfc/rfc9113.txt#section-5.1
    //= type=test
    //# half-closed (remote):  A stream that is "half-closed (remote)" is no
    //#       longer being used by the peer to send frames.  In this state, an
    //#       endpoint is no longer obligated to maintain a receiver flow-
    //#       control window.
    //#
    //#       If an endpoint receives additional frames, other than
    //#       WINDOW_UPDATE, PRIORITY, or RST_STREAM, for a stream that is in
    //#       this state, it MUST respond with a stream error (Section 5.4.2) of
    //#       type STREAM_CLOSED.
    {
        let mut conn = ClientConnection::new(LocalSettings::default(), t0);
        conn.feed_bytes(&server_settings_frame(&[]), t0);
        let s1 = conn.open_stream(&mk_post(), false, None).unwrap();
        let s3 = conn.open_stream(&mk_get(), true, None).unwrap();
        let mut wire = BytesMut::new();
        frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
        frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
        frame::encode_headers_block(s3, &h200, true, 16_384, &mut wire);
        conn.feed_bytes(&wire, t0);
        assert!(!conn.is_terminated());
        let events = drain_events(&mut conn);
        assert!(events.iter().any(|e| matches!(
            e,
            ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::Protocol {
                    reason: Reason::StreamClosed,
                    ..
                }
            } if *stream_id == s1
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ClientEvent::ResponseHeaders { stream_id, .. } if *stream_id == s3
        )));
    }
    {
        let mut conn = ClientConnection::new(LocalSettings::default(), t0);
        conn.feed_bytes(&server_settings_frame(&[]), t0);
        let s1 = conn.open_stream(&mk_post(), false, None).unwrap();
        let mut wire = BytesMut::new();
        frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
        frame::encode_headers_block(s1, &[0x80], true, 16_384, &mut wire);
        conn.feed_bytes(&wire, t0);
        assert!(drain_events(&mut conn).iter().any(|e| matches!(
            e,
            ClientEvent::ConnectionTerminated {
                fault: Some(ConnectionFault::LocalProtocol {
                    reason: Reason::CompressionError,
                    ..
                })
            }
        )));
    }

    // 6. 1xx with END_STREAM, trailers without END_STREAM, trailers underflowing Content-Length,
    //    trailers TooLarge, trailers CompressionError, response headers CompressionError.
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_list_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s_1xx = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_tr_no_es = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_tr_under = conn.open_stream(&mk_get(), true, None).unwrap();
    let s_tr_big = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);

    let mut wire = BytesMut::new();
    //= references/rfc/rfc9113.txt#section-8.1
    //= type=test
    //# A HEADERS frame with the END_STREAM flag set that carries
    //# an informational status code is malformed (Section 8.1.1).
    let h103 = encode_response_block(&[(b":status", b"103")]);
    frame::encode_headers_block(s_1xx, &h103, true, 16_384, &mut wire);

    let tr = encode_response_block(&[(b"x-tr", b"1")]);
    frame::encode_headers_block(s_tr_no_es, &h200, false, 16_384, &mut wire);
    //= references/rfc/rfc9113.txt#section-8.1
    //= type=test
    //# An endpoint that receives a HEADERS frame without the END_STREAM flag
    //# set after receiving the HEADERS frame that opens a request or after
    //# receiving a final (non-informational) status code MUST treat the
    //# corresponding request or response as malformed (Section 8.1.1).
    frame::encode_headers_block(s_tr_no_es, &tr, false, 16_384, &mut wire);

    let h_cl10 = encode_response_block(&[(b":status", b"200"), (b"content-length", b"10")]);
    frame::encode_headers_block(s_tr_under, &h_cl10, false, 16_384, &mut wire);
    frame::encode_data(s_tr_under, b"123", false, &mut wire);
    frame::encode_headers_block(s_tr_under, &tr, true, 16_384, &mut wire);

    let big_val = vec![b'z'; 200];
    let big_tr = encode_response_block(&[(b"x-big-trailer", &big_val)]);
    frame::encode_headers_block(s_tr_big, &h200, false, 16_384, &mut wire);
    frame::encode_headers_block(s_tr_big, &big_tr, true, 16_384, &mut wire);

    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        } if *stream_id == s_1xx
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        } if *stream_id == s_tr_no_es
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        } if *stream_id == s_tr_under
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::HeaderTooLarge,
        } if *stream_id == s_tr_big
    )));

    // HPACK CompressionError in response headers & in trailers.
    for is_trailer in [false, true] {
        let mut conn = ClientConnection::new(LocalSettings::default(), t0);
        conn.feed_bytes(&server_settings_frame(&[]), t0);
        let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
        let mut wire = BytesMut::new();
        if is_trailer {
            frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
        }
        frame::encode_headers_block(s1, &[0x80], true, 16_384, &mut wire);
        conn.feed_bytes(&wire, t0);
        assert!(drain_events(&mut conn).iter().any(|e| matches!(
            e,
            ClientEvent::ConnectionTerminated {
                fault: Some(ConnectionFault::LocalProtocol {
                    reason: Reason::CompressionError,
                    ..
                })
            }
        )));
    }

    // 7. Control-frame response flood (PINGs without draining out_buf -> EnhanceYourCalm).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let mut flood = BytesMut::new();
    for i in 0..1030u64 {
        frame::encode_ping(false, i.to_be_bytes(), &mut flood);
    }
    conn.feed_bytes(&flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));
}

#[test]
fn client_connection_adaptive_bdp_keepalive_and_reset_ttl_paths() {
    let t0 = Instant::now();
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/bdp")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };

    // 1. Keep-alive when idle with while_idle=false & early handle_timeout no-ops.
    let ka_cfg = Http2Config::new()
        .keep_alive_interval(Duration::from_secs(10))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(false);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&ka_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    assert_eq!(conn.next_deadline(), None);
    conn.handle_timeout(t0 + Duration::from_secs(20)); // idle + while_idle=false -> no-op

    let _s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    // Before interval elapses -> no ping yet.
    conn.handle_timeout(t0 + Duration::from_secs(5));
    let _ = take_outgoing(&mut conn);
    // At interval -> sends PING; before timeout -> still alive.
    conn.handle_timeout(t0 + Duration::from_secs(10));
    assert!(!conn.outgoing_bytes().is_empty());
    conn.handle_timeout(t0 + Duration::from_secs(12));
    assert!(!conn.is_terminated());

    // 2. Adaptive BDP PING ACK grows both connection window and active stream receive window.
    let bdp_cfg = Http2Config::new()
        .adaptive_window(true)
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&bdp_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    // Receive enough DATA after BDP_MIN_INTERVAL to trigger a BDP PING.
    let t1 = t0 + Duration::from_millis(150);
    let mut data_wire = BytesMut::new();
    frame::encode_data(s1, &[b'a'; 16_384], false, &mut data_wire);
    frame::encode_data(s1, &[b'b'; 16_384], false, &mut data_wire);
    conn.feed_bytes(&data_wire, t1);
    conn.release_recv_capacity(s1, 32_768);
    let out = take_outgoing(&mut conn);

    // Find the 0xBD-prefixed BDP PING payload in outgoing frames.
    let mut bdp_ping = None;
    let mut slice = out.as_slice();
    while slice.len() >= 9 {
        let h = FrameHeader::parse(slice[..9].try_into().unwrap());
        let body = &slice[9..9 + h.length as usize];
        if h.frame_type == TYPE_PING && h.flags == 0 && body.len() == 8 && body[0] == 0xBD {
            let mut p = [0u8; 8];
            p.copy_from_slice(body);
            bdp_ping = Some(p);
        }
        slice = &slice[9 + h.length as usize..];
    }
    let bdp_ping = bdp_ping.expect("expected BDP PING frame");

    // Feed large bytes during the RTT then deliver the PING ACK -> triggers window growth!
    let mut more_data = BytesMut::new();
    for _ in 0..3 {
        frame::encode_data(s1, &[b'c'; 16_384], false, &mut more_data);
    }
    conn.feed_bytes(&more_data, t1 + Duration::from_millis(10));
    conn.release_recv_capacity(s1, 3 * 16_384);
    let _ = take_outgoing(&mut conn);

    let mut ping_ack = BytesMut::new();
    frame::encode_ping(true, bdp_ping, &mut ping_ack);
    conn.feed_bytes(&ping_ack, t1 + Duration::from_millis(25));
    let growth_out = take_outgoing(&mut conn);
    assert!(
        !growth_out.is_empty(),
        "BDP PING ACK should emit WINDOW_UPDATE and SETTINGS_INITIAL_WINDOW_SIZE"
    );

    // 3. recently_reset capacity eviction, max_concurrent_reset_streams == 0, and TTL expiry.
    let zero_reset_cfg = Http2Config::new().max_concurrent_reset_streams(0);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&zero_reset_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);

    let cap1_reset_cfg = Http2Config::new().max_concurrent_reset_streams(1);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cap1_reset_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None).unwrap();
    let s3 = conn.open_stream(&mk_get(), true, None).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    conn.reset_stream(s3, Reason::Cancel, t0 + Duration::from_secs(1));
    // After 35s TTL expires, DATA on s3 is no longer tolerated -> StreamClosed.
    let mut late = BytesMut::new();
    frame::encode_data(s3, b"expired", false, &mut late);
    conn.feed_bytes(&late, t0 + Duration::from_secs(35));
    assert!(conn.is_terminated());
}

#[test]
fn ping_echo_and_conn_window_accounting_for_erroneous_stream_data() {
    let t0 = Instant::now();
    let cfg = Http2Config::new()
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    conn.advance_outgoing(conn.outgoing_bytes().len());

    // Non-ACK PING MUST be answered with PING ACK carrying the identical 8-byte payload.
    //= references/rfc/rfc9113.txt#section-6.7
    //= type=test
    //# Receivers of a PING frame that does not include an ACK flag MUST send
    //# a PING frame with the ACK flag set in response, with an identical
    //# frame payload.
    let ping_payload = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut ping_wire = BytesMut::new();
    frame::encode_ping(false, ping_payload, &mut ping_wire);
    conn.feed_bytes(&ping_wire, t0);
    let out = take_outgoing(&mut conn);
    assert_eq!(out.len(), 17);
    let hdr = FrameHeader::parse(out[..9].try_into().unwrap());
    assert_eq!(hdr.frame_type, TYPE_PING);
    assert_eq!(hdr.flags, FLAG_ACK);
    assert_eq!(hdr.stream_id, 0);
    assert_eq!(&out[9..17], &ping_payload);

    // DATA on a recently-reset stream is still accounted against the connection
    // receive flow-control window (overflow triggers connection FLOW_CONTROL_ERROR).
    //= references/rfc/rfc9113.txt#section-6.9
    //= type=test
    //# A receiver that receives a flow-controlled frame MUST always account
    //# for its contribution against the connection flow-control window,
    //# unless the receiver treats this as a connection error
    //# (Section 5.4.1).  This is necessary even if the frame is in error.
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&req, true, None).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    let mut overflow = BytesMut::new();
    // Live stream s3 consumes 3 * 16_384 = 49_152 of the 65_535 connection window
    // (16_383 remaining), then DATA of 16_384 on the recently-reset stream s1
    // overflows it -> connection FLOW_CONTROL_ERROR.
    let s3 = conn.open_stream(&req, true, None).unwrap();
    let h200 = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(s3, &h200, false, 16_384, &mut overflow);
    for _ in 0..3 {
        frame::encode_data(s3, &[b'a'; 16_384], false, &mut overflow);
    }
    frame::encode_data(s1, &[b'b'; 16_384], false, &mut overflow);
    conn.feed_bytes(&overflow, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::FlowControlError,
                ..
            })
        }
    )));
}
