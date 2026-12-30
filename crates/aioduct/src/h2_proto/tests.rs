use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{CONTENT_LENGTH, COOKIE, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version};

use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::http2::{Http2Config, Protocol};

use super::client::{
    ClientConnection, ClientEvent, ConnectionFault, OpenStreamRejection, PrefaceState, StreamFault,
};
use super::flow_control::{BdpEstimator, BdpPingAck, RecvWindow, SendWindow};
use super::frame::{
    self, CLIENT_PREFACE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FrameHeader,
    Reason, TYPE_CONTINUATION, TYPE_DATA, TYPE_HEADERS, TYPE_PING, TYPE_PRIORITY,
    TYPE_PUSH_PROMISE, TYPE_SETTINGS, TYPE_WINDOW_UPDATE,
};
use super::headers::{
    HeaderBlockRejection, OutgoingBodyLength, decode_response_headers, decode_response_trailers,
    encode_request_headers as encode_request_headers_with_framing, encode_request_trailers,
};
use super::hpack::{Decoder, Encoder, Indexing};
use super::settings::{
    LocalSettings, PeerConnectProtocolState, SETTINGS_ENABLE_CONNECT_PROTOCOL,
    SETTINGS_ENABLE_PUSH, SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS,
    SETTINGS_MAX_FRAME_SIZE, SETTINGS_MAX_HEADER_LIST_SIZE,
};

fn after(t: MonoTime, d: Duration) -> MonoTime {
    t.checked_add(d).expect("test MonoTime offset")
}

fn encode_request_headers(
    encoder: &mut Encoder,
    request: &Request<()>,
    exact_body_len: Option<u64>,
    peer_max_header_list_size: Option<u32>,
    out: &mut Vec<u8>,
) -> Result<(), AioductError> {
    encode_request_headers_with_framing(
        encoder,
        request,
        OutgoingBodyLength::from_exact(exact_body_len),
        peer_max_header_list_size,
        out,
    )
    .map(|_| ())
}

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
    let now = MonoTime::ZERO;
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
    let t0 = MonoTime::ZERO;
    let t1 = after(t0, Duration::from_millis(42));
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
    let t0 = MonoTime::ZERO;
    let t1 = after(t0, Duration::from_millis(10));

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
    //= references/rfc/rfc8441.txt#section-3
    //= type=test
    //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
    //# with the value of 0 after previously sending a value of 1.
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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/submit")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    let s1 = conn.open_stream(&req, true, Some(0), t0).unwrap();
    let s3 = conn.open_stream(&req, true, Some(0), t0).unwrap();
    let s5 = conn.open_stream(&req, true, Some(0), t0).unwrap();
    assert_eq!((s1, s3, s5), (1, 3, 5));

    // Peer sends GOAWAY with last_stream_id = 1 (NO_ERROR).
    let mut goaway = BytesMut::new();
    frame::encode_goaway(1, Reason::NoError, &mut goaway);
    conn.feed_bytes(&goaway, t0);

    // Admission immediately closed.
    assert!(!conn.is_accepting_streams());
    assert_eq!(
        conn.open_stream(&req, true, Some(0), t0),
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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, Some(5), t0).unwrap();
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
    let t0 = MonoTime::ZERO;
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

    let sid = conn.open_stream(&req, true, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/data")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None, t0).unwrap();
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
    //= references/rfc/rfc9113.txt#section-6.9.2
    //= type=test
    //# A change to SETTINGS_INITIAL_WINDOW_SIZE can cause the available
    //# space in a flow-control window to become negative.  A sender MUST
    //# track the negative flow-control window and MUST NOT send new flow-
    //# controlled frames until it receives WINDOW_UPDATE frames that cause
    //# the flow-control window to become positive.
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
    let t0 = MonoTime::ZERO;
    let cfg = Http2Config::new()
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    conn.advance_outgoing(conn.outgoing_bytes().len());
    let _ = drain_events(&mut conn);

    assert_eq!(
        conn.next_deadline(),
        Some(after(t0, Duration::from_secs(10)))
    );

    // Trigger keep-alive PING at t0 + 10s.
    let t1 = after(t0, Duration::from_secs(10));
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
    let t2 = after(t1, Duration::from_secs(1));
    let mut ack = BytesMut::new();
    frame::encode_ping(true, payload, &mut ack);
    conn.feed_bytes(&ack, t2);
    assert!(!conn.is_terminated());
    assert_eq!(
        conn.next_deadline(),
        Some(after(t2, Duration::from_secs(10)))
    );

    // Next PING goes unacknowledged for 5s -> KeepAliveTimeout.
    let t3 = after(t2, Duration::from_secs(10));
    conn.handle_timeout(t3);
    conn.advance_outgoing(conn.outgoing_bytes().len());
    let t4 = after(t3, Duration::from_secs(5));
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
    let t0 = MonoTime::ZERO;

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
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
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
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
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
    //= references/rfc/rfc9113.txt#section-5.1.2
    //= type=test
    //# Endpoints MUST NOT exceed the limit set by their peer.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 1)]),
        t0,
    );
    let s1 = conn.open_stream(&req, true, None, t0).unwrap();
    assert_eq!(s1, 1);
    assert_eq!(
        conn.open_stream(&req, true, None, t0),
        Err(OpenStreamRejection::ConcurrencyLimit)
    );
    conn.reset_stream(s1, Reason::Cancel, t0);
    let s3 = conn.open_stream(&req, true, None, t0).unwrap();
    assert_eq!(s3, 3);
}

#[test]
fn header_list_too_large_resets_only_offending_stream_and_keeps_hpack_synced() {
    let t0 = MonoTime::ZERO;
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
    let s1 = conn.open_stream(&req, true, None, t0).unwrap();
    let s3 = conn.open_stream(&req, true, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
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

    let sid = conn.open_stream(&req, false, None, t0).unwrap();
    conn.send_data(sid, Bytes::from_static(b"body"), false);
    let mut trailers = HeaderMap::new();
    trailers.insert("x-digest", HeaderValue::from_static("abc123"));
    conn.send_trailers(sid, trailers).unwrap();

    // Outgoing wire bytes contain preface + settings + window_update + HEADERS + DATA + trailing HEADERS.
    assert!(conn.outgoing_bytes().len() > CLIENT_PREFACE.len());
}

#[test]
fn connection_window_update_resumes_blocked_streams() {
    let t0 = MonoTime::ZERO;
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
    let sid = conn.open_stream(&req, false, None, t0).unwrap();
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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/early-413")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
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
    let t0 = MonoTime::ZERO;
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
        conn.open_stream(&bad_req, true, None, t0),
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
    let _sid = conn.open_stream(&good_req, true, None, t0).unwrap();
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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/win")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, false, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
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
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    // Response headers on stream 1.
    let mut wire = BytesMut::new();
    let block = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(sid, &block, false, 16_384, &mut wire);
    // Feed 32 KiB after BDP_MIN_INTERVAL to trigger a BDP PING.
    let t1 = after(t0, Duration::from_millis(150));
    for _ in 0..2 {
        frame::encode_data(sid, &vec![b'a'; 16_384], false, &mut wire);
    }
    conn.feed_bytes(&wire, t1);
    conn.release_recv_capacity(sid, 32_768, t1);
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
    conn.feed_bytes(&wire2, after(t1, Duration::from_millis(5)));
    conn.release_recv_capacity(sid, 65_535, after(t1, Duration::from_millis(5)));
    let _ = take_outgoing(&mut conn);

    // Now acknowledge the BDP PING -> client raises SETTINGS_INITIAL_WINDOW_SIZE
    // above 65,535 (to 131,070) and MUST grow open stream 1's recv_window too!
    let mut ping_ack = BytesMut::new();
    frame::encode_ping(true, ping_payload, &mut ping_ack);
    conn.feed_bytes(&ping_ack, after(t1, Duration::from_millis(20)));
    let settings_out = take_outgoing(&mut conn);
    assert!(!settings_out.is_empty());

    // Peer now sends 100 KiB WITHOUT waiting for any further WINDOW_UPDATE
    // (valid because SETTINGS_INITIAL_WINDOW_SIZE raised stream 1's window to 131,070).
    let mut big = BytesMut::new();
    for _ in 0..6 {
        frame::encode_data(sid, &vec![b'c'; 16_384], false, &mut big);
    }
    frame::encode_data(sid, &vec![b'c'; 4_096], true, &mut big);
    conn.feed_bytes(&big, after(t1, Duration::from_millis(25)));
    assert!(
        !conn.is_terminated(),
        "open stream recv_window must reflect local BDP SETTINGS_INITIAL_WINDOW_SIZE increase"
    );
}

#[test]
fn out_buf_high_water_exerts_backpressure_until_socket_drains() {
    let t0 = MonoTime::ZERO;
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
    let sid = conn.open_stream(&req, false, None, t0).unwrap();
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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&connect_req, false, None, t0).unwrap();
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/after")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s3 = conn.open_stream(&get_req, true, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/1xx")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None, t0).unwrap();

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
    let t0 = MonoTime::ZERO;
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
        conn.open_stream(&connect_req, false, None, t0),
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
    let s1 = conn.open_stream(&head_req, true, None, t0).unwrap();
    let s3 = conn.open_stream(&head_req, true, None, t0).unwrap();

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
    let s5 = conn.open_stream(&connect_ok_req, false, None, t0).unwrap();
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
    let t0 = MonoTime::ZERO;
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
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
    assert_eq!(sid, frame::MAX_STREAM_ID);
    assert!(!conn.is_accepting_streams());
    assert_eq!(
        conn.open_stream(&req, true, None, t0),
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
    let t0 = MonoTime::ZERO;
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
    //# Reserved:  A reserved 1-bit field.  The semantics of this bit are
    //#    undefined, and the bit MUST remain unset (0x00) when sending and
    //#    MUST be ignored when receiving.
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
    let mut enc = Encoder::default();
    let mut out = Vec::new();

    // CONNECT without :authority -> InvalidUrl.
    let bad_connect = Request::builder()
        .method(Method::CONNECT)
        .uri("/no-authority")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_connect, None, None, &mut out),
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
        encode_request_headers(&mut enc, &bad_ext_no_scheme, None, None, &mut out),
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
    encode_request_headers(&mut enc, &req_opts, Some(0), None, &mut out).unwrap();

    let req_get = Request::builder()
        .method(Method::GET)
        .uri(empty_uri)
        .version(Version::HTTP_11)
        .body(())
        .unwrap();
    out.clear();
    encode_request_headers(&mut enc, &req_get, Some(0), None, &mut out).unwrap();

    // Sensitive request trailer encodes cleanly.
    let mut req_trailers = HeaderMap::new();
    req_trailers.insert("x-sig", secret_val);
    out.clear();
    encode_request_trailers(&mut enc, &req_trailers, None, &mut out).unwrap();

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
    //= references/rfc/rfc9113.txt#section-8.3
    //= type=test
    //# Pseudo-header fields are only valid in the context in which they are
    //# defined.  Pseudo-header fields defined for requests MUST NOT appear
    //# in responses; pseudo-header fields defined for responses MUST NOT
    //# appear in requests.  Pseudo-header fields MUST NOT appear in a
    //# trailer section.  Endpoints MUST treat a request or response that
    //# contains undefined or invalid pseudo-header fields as malformed
    //# (Section 8.1.1).
    let b = encode_raw(&[(b":method", b"GET", Indexing::Without)]);
    assert!(matches!(
        decode_response_headers(&mut Decoder::default(), &b, 16_384, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // 3. Duplicate `:status`.
    //= references/rfc/rfc9113.txt#section-8.3
    //= type=test
    //# The same pseudo-header field name MUST NOT appear more than once in a
    //# field block.  A field block for an HTTP request or response that
    //# contains a repeated pseudo-header field name MUST be treated as
    //# malformed (Section 8.1.1).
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
    let mut sw = SendWindow::new(65_535);
    assert_eq!(sw.increase(0x7fff_ffff), Err(Reason::FlowControlError));

    let mut rw = RecvWindow::new_connection(65_535, 65_535);
    assert_eq!(rw.initial_connection_increment(), None);
    assert_eq!(rw.release(0), None);
    assert_eq!(rw.record_received(65_536), Err(Reason::FlowControlError));
    assert_eq!(rw.set_target(131_070), Some(65_535));
    // Re-calling initial_connection_increment once already at target returns None.
    assert_eq!(rw.initial_connection_increment(), None);

    let t0 = MonoTime::ZERO;
    let mut disabled = BdpEstimator::new(false, 65_535, t0);
    assert_eq!(
        disabled.on_ping_ack([0xBD, 0, 0, 0, 0, 0, 0, 1], t0),
        BdpPingAck::NotMatched
    );

    let mut bdp = BdpEstimator::new(true, 65_535, t0);
    let t1 = after(t0, Duration::from_millis(150));
    let ping1 = bdp.record_data(30_000, t1).expect("first BDP ping");
    // Mismatched PING payload ignored.
    assert_eq!(
        bdp.on_ping_ack([0; 8], after(t1, Duration::from_millis(10))),
        BdpPingAck::NotMatched
    );
    // Zero bytes_since_ping -> MatchedNoChange even with non-zero RTT.
    assert_eq!(
        bdp.on_ping_ack(ping1, after(t1, Duration::from_millis(10))),
        BdpPingAck::MatchedNoChange
    );

    // Second RTT sample exercises EWMA smoothing (7*10ms + 20ms)/8 = 11.25ms
    // and scales throughput (100_000 / 20ms) by smoothed_rtt -> 56_250 * 2 = 112_500.
    let t2 = after(t1, Duration::from_millis(200));
    let ping2 = bdp.record_data(30_000, t2).expect("second BDP ping");
    assert_eq!(
        bdp.record_data(100_000, after(t2, Duration::from_millis(5))),
        None
    );
    let grown = bdp.on_ping_ack(ping2, after(t2, Duration::from_millis(20)));
    assert_eq!(grown, BdpPingAck::WindowIncreased(112_500));

    // Third sample with small bytes_since_ping does not grow window -> MatchedNoChange.
    let t3 = after(t2, Duration::from_millis(200));
    let ping3 = bdp.record_data(80_000, t3).expect("third BDP ping");
    assert_eq!(
        bdp.record_data(1_000, after(t3, Duration::from_millis(5))),
        None
    );
    assert_eq!(
        bdp.on_ping_ack(ping3, after(t3, Duration::from_millis(20))),
        BdpPingAck::MatchedNoChange
    );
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

    //= references/rfc/rfc8441.txt#section-3
    //= type=test
    //# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
    //# value of the parameter MUST be 0 or 1.
    let err = peer
        .apply_remote_settings(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 2)])
        .unwrap_err();
    assert_eq!(err.0, Reason::ProtocolError);
    assert_eq!(peer.connect_protocol, PeerConnectProtocolState::Invalid);
}

#[test]
fn client_connection_protocol_violations_and_flow_control_paths() {
    let t0 = MonoTime::ZERO;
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
    conn.release_recv_capacity(1, 100, t0);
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s_win = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_pre = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_after = conn.open_stream(&mk_post(), false, None, t0).unwrap();
    let s_204 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_over = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_under = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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

    // 6. WINDOW_UPDATE: half-closed (local) ignored, open stream overflow, closed stream ignored,
    //    idle stream ProtocolError, connection unblock.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_post(), false, None, t0).unwrap();
    let s3 = conn.open_stream(&mk_post(), false, None, t0).unwrap();
    let s5 = conn.open_stream(&mk_post(), false, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    // Send body filling connection window, then open window with connection WINDOW_UPDATE.
    conn.send_data(s1, Bytes::from(vec![b'x'; 40_000]), false);
    conn.send_data(s3, Bytes::from(vec![b'y'; 40_000]), true);
    // Empty END_STREAM after prior data on s1 transitions s1 to half-closed (local).
    conn.send_data(s1, Bytes::new(), true);
    assert!(!conn.can_queue_data(s1));
    // Sending on closed/unknown stream is a no-op.
    conn.send_data(s1, Bytes::from_static(b"ignored"), false);
    conn.send_data(999, Bytes::from_static(b"ignored"), false);
    assert!(conn.send_trailers(s1, HeaderMap::new()).is_ok());
    assert!(conn.send_trailers(999, HeaderMap::new()).is_ok());

    let mut wire = BytesMut::new();
    frame::encode_window_update(0, 65_535, &mut wire);
    // WINDOW_UPDATE on half-closed (local) s1 is ignored per RFC 9113 §5.1.
    frame::encode_window_update(s1, 0x7fff_ffff, &mut wire);
    // Stream WINDOW_UPDATE overflow on open s5 -> stream FlowControlError.
    frame::encode_window_update(s5, 0x7fff_ffff, &mut wire);
    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::StreamFailed { stream_id, .. } if *stream_id == s1)),
        "half-closed (local) stream s1 must ignore WINDOW_UPDATE"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::FlowControlError,
                ..
            }
        } if *stream_id == s5
    )));
    // WINDOW_UPDATE on closed s5 is ignored.
    //= references/rfc/rfc9113.txt#section-6.9
    //= type=test
    //# WINDOW_UPDATE can be sent by a peer that has sent a frame with the
    //# END_STREAM flag set.  This means that a receiver could receive a
    //# WINDOW_UPDATE frame on a stream in a "half-closed (remote)" or
    //# "closed" state.  A receiver MUST NOT treat this as an error (see
    //# Section 5.1).
    let mut wire = BytesMut::new();
    frame::encode_window_update(s5, 1024, &mut wire);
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
    let t0 = MonoTime::ZERO;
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
    //= references/rfc/rfc9113.txt#section-5.1
    //= type=test
    //# Receiving any frame other than HEADERS or PRIORITY on a stream in
    //# this state MUST be treated as a connection error (Section 5.4.1)
    //# of type PROTOCOL_ERROR.  If this stream is initiated by the
    //# server, as described in Section 5.1.1, then receiving a HEADERS
    //# frame MUST also be treated as a connection error (Section 5.4.1)
    //# of type PROTOCOL_ERROR.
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
        let s1 = conn.open_stream(&mk_post(), false, None, t0).unwrap();
        let s3 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
        let s1 = conn.open_stream(&mk_post(), false, None, t0).unwrap();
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
    let s_1xx = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_tr_no_es = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_tr_under = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_tr_big = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
        let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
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
    let t0 = MonoTime::ZERO;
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
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(false);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&ka_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    assert_eq!(conn.next_deadline(), None);
    let t_open = after(t0, Duration::from_secs(20));
    conn.handle_timeout(t_open); // idle + while_idle=false -> no-op

    let _s1 = conn.open_stream(&mk_get(), true, None, t_open).unwrap();
    let _ = take_outgoing(&mut conn);
    // Opening a stream after a long idle period re-anchors keep-alive at `t_open`
    // so no immediate 0 ms PING is sent.
    conn.handle_timeout(t_open);
    assert!(conn.outgoing_bytes().is_empty());
    // Before interval elapses -> no ping yet.
    conn.handle_timeout(after(t_open, Duration::from_secs(5)));
    assert!(conn.outgoing_bytes().is_empty());
    // At interval -> sends PING; before timeout -> still alive.
    conn.handle_timeout(after(t_open, Duration::from_secs(10)));
    assert!(!conn.outgoing_bytes().is_empty());
    conn.handle_timeout(after(t_open, Duration::from_secs(12)));
    assert!(!conn.is_terminated());

    // 2. Adaptive BDP PING ACK grows both connection window and active stream receive window.
    let bdp_cfg = Http2Config::new()
        .adaptive_window(true)
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&bdp_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    // Receive enough DATA after BDP_MIN_INTERVAL to trigger a BDP PING.
    let t1 = after(t0, Duration::from_millis(150));
    let mut data_wire = BytesMut::new();
    frame::encode_data(s1, &[b'a'; 16_384], false, &mut data_wire);
    frame::encode_data(s1, &[b'b'; 16_384], false, &mut data_wire);
    conn.feed_bytes(&data_wire, t1);
    conn.release_recv_capacity(s1, 32_768, t1);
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
    conn.feed_bytes(&more_data, after(t1, Duration::from_millis(10)));
    conn.release_recv_capacity(s1, 3 * 16_384, after(t1, Duration::from_millis(10)));
    let _ = take_outgoing(&mut conn);

    let mut ping_ack = BytesMut::new();
    frame::encode_ping(true, bdp_ping, &mut ping_ack);
    conn.feed_bytes(&ping_ack, after(t1, Duration::from_millis(25)));
    let growth_out = take_outgoing(&mut conn);
    assert!(
        !growth_out.is_empty(),
        "BDP PING ACK should emit WINDOW_UPDATE and SETTINGS_INITIAL_WINDOW_SIZE"
    );

    // 3. recently_reset capacity eviction, max_concurrent_reset_streams == 0, and TTL expiry.
    let zero_reset_cfg = Http2Config::new().max_concurrent_reset_streams(0);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&zero_reset_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);

    let cap1_reset_cfg = Http2Config::new().max_concurrent_reset_streams(1);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cap1_reset_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s3 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    conn.reset_stream(s3, Reason::Cancel, after(t0, Duration::from_secs(1)));
    // After 35s TTL expires, DATA on s3 is no longer tolerated -> StreamClosed.
    let mut late = BytesMut::new();
    frame::encode_data(s3, b"expired", false, &mut late);
    conn.feed_bytes(&late, after(t0, Duration::from_secs(35)));
    assert!(conn.is_terminated());
}

#[test]
fn ping_echo_and_conn_window_accounting_for_erroneous_stream_data() {
    let t0 = MonoTime::ZERO;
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
    let s1 = conn.open_stream(&req, true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    let mut overflow = BytesMut::new();
    // Live stream s3 consumes 3 * 16_384 = 49_152 of the 65_535 connection window
    // (16_383 remaining), then DATA of 16_384 on the recently-reset stream s1
    // overflows it -> connection FLOW_CONTROL_ERROR.
    let s3 = conn.open_stream(&req, true, None, t0).unwrap();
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

fn parse_wire_headers(mut raw: &[u8]) -> Vec<FrameHeader> {
    let mut headers = Vec::new();
    while raw.len() >= 9 {
        let h = FrameHeader::parse(raw[..9].try_into().unwrap());
        let end = 9 + (h.length as usize);
        assert!(end <= raw.len(), "truncated wire frame");
        headers.push(h);
        raw = &raw[end..];
    }
    assert!(raw.is_empty(), "trailing bytes after frames");
    headers
}

#[test]
fn malformed_priority_and_window_update_on_idle_or_closed_streams_never_amplify_out_buf() {
    let t0 = MonoTime::ZERO;
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/p")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };

    // 1. Idle stream PRIORITY(len != 5) escalates to connection FRAME_SIZE_ERROR without RST_STREAM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 4,
        frame_type: TYPE_PRIORITY,
        flags: 0,
        stream_id: 99,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[0; 4]);
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());
    let out_frames = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        out_frames
            .iter()
            .all(|h| h.frame_type != frame::TYPE_RST_STREAM),
        "must never send RST_STREAM for idle stream"
    );
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::FrameSizeError,
                ..
            })
        }
    )));

    // 2. Idle stream WINDOW_UPDATE(inc=0) escalates to connection PROTOCOL_ERROR without RST_STREAM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    FrameHeader {
        length: 4,
        frame_type: TYPE_WINDOW_UPDATE,
        flags: 0,
        stream_id: 99,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&0u32.to_be_bytes());
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());
    let out_frames = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        out_frames
            .iter()
            .all(|h| h.frame_type != frame::TYPE_RST_STREAM),
        "must never send RST_STREAM for idle stream"
    );
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                ..
            })
        }
    )));

    // 3. Closed stream malformed PRIORITY / WINDOW_UPDATE(0) emits zero RST_STREAM bytes
    //    and triggers ENHANCE_YOUR_CALM when flooded (> 64 frames).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut resp = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut resp);
    conn.feed_bytes(&resp, t0);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);

    let mut bad = BytesMut::new();
    for _ in 0..32 {
        FrameHeader {
            length: 0,
            frame_type: TYPE_PRIORITY,
            flags: 0,
            stream_id: s1,
        }
        .encode(&mut bad);
        FrameHeader {
            length: 4,
            frame_type: TYPE_WINDOW_UPDATE,
            flags: 0,
            stream_id: s1,
        }
        .encode(&mut bad);
        bad.extend_from_slice(&0u32.to_be_bytes());
    }
    conn.feed_bytes(&bad, t0);
    assert!(!conn.is_terminated());
    assert!(
        conn.outgoing_bytes().is_empty(),
        "closed-stream malformed frames must not write RST_STREAM to out_buf"
    );
    // 65th malformed closed-stream frame triggers ENHANCE_YOUR_CALM.
    let mut one_more = BytesMut::new();
    FrameHeader {
        length: 0,
        frame_type: TYPE_PRIORITY,
        flags: 0,
        stream_id: s1,
    }
    .encode(&mut one_more);
    conn.feed_bytes(&one_more, t0);
    assert!(conn.is_terminated());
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
fn non_2xx_connect_and_extended_connect_close_local_half_without_leaking_stream() {
    let t0 = MonoTime::ZERO;
    let h407 = encode_response_block(&[(b":status", b"407")]);

    for (extended, end_stream_on_headers) in
        [(false, true), (false, false), (true, true), (true, false)]
    {
        let mut conn = ClientConnection::new(LocalSettings::default(), t0);
        conn.feed_bytes(
            &server_settings_frame(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]),
            t0,
        );
        let req = if extended {
            let mut r = Request::builder()
                .method(Method::CONNECT)
                .uri("https://proxy.example/ws")
                .version(Version::HTTP_2)
                .body(())
                .unwrap();
            r.extensions_mut()
                .insert(Protocol::from_static("websocket"));
            r
        } else {
            Request::builder()
                .method(Method::CONNECT)
                .uri("target.example:443")
                .version(Version::HTTP_2)
                .body(())
                .unwrap()
        };
        let sid = conn.open_stream(&req, false, None, t0).unwrap();
        assert!(!conn.is_local_closed(sid));
        let _ = take_outgoing(&mut conn);
        let _ = drain_events(&mut conn);

        let mut wire = BytesMut::new();
        frame::encode_headers_block(sid, &h407, end_stream_on_headers, 16_384, &mut wire);
        conn.feed_bytes(&wire, t0);

        // Client immediately emitted empty DATA(END_STREAM) to close local half.
        let out_frames = parse_wire_headers(&take_outgoing(&mut conn));
        assert!(out_frames.iter().any(|h| {
            h.frame_type == TYPE_DATA
                && h.stream_id == sid
                && h.length == 0
                && (h.flags & FLAG_END_STREAM) != 0
        }));
        assert!(conn.is_local_closed(sid));

        if end_stream_on_headers {
            assert_eq!(conn.active_stream_count(), 0);
        } else {
            assert_eq!(conn.active_stream_count(), 1);
            let mut body = BytesMut::new();
            frame::encode_data(sid, b"auth required", true, &mut body);
            conn.feed_bytes(&body, t0);
            assert_eq!(conn.active_stream_count(), 0);
        }

        // Connection drains cleanly on GOAWAY(NO_ERROR) without hanging.
        let mut goaway = BytesMut::new();
        frame::encode_goaway(sid, Reason::NoError, &mut goaway);
        conn.feed_bytes(&goaway, t0);
        assert!(conn.is_terminated());
        assert!(
            drain_events(&mut conn)
                .iter()
                .any(|e| matches!(e, ClientEvent::ConnectionTerminated { fault: None }))
        );
    }
}

#[test]
fn recv_window_small_target_bdp_growth_and_stale_ping_recovery() {
    // 1. target < wire_initial: absorbs excess cleanly without 1:1 WINDOW_UPDATE spam.
    let mut rw = RecvWindow::new_stream(65_535, 16_384);
    rw.record_received(10_000).unwrap();
    assert_eq!(rw.release(10_000), None);
    rw.record_received(40_000).unwrap();
    // 39_151 absorbed into shrink_credit, 849 queued in unreleased (< 8_192 threshold).
    assert_eq!(rw.release(40_000), None);
    rw.record_received(8_000).unwrap();
    // 849 + 8_000 = 8_849 >= 8_192 -> emits 8_849 so remaining returns to target (16_384).
    assert_eq!(rw.release(8_000), Some(8_849));
    assert_eq!(rw.remaining(), 16_384);

    // 2. BDP growth between 25% and 99% emits WINDOW_UPDATE immediately via set_target.
    let mut rw = RecvWindow::new_stream(65_535, 65_535);
    assert_eq!(rw.set_target(98_304), Some(98_304 - 65_535));
    assert_eq!(rw.remaining(), 98_304);

    // 3. Shrinking target cancels unreleased first, then records shrink_credit;
    //    growing target back within shrink_credit absorbs credit without emitting WINDOW_UPDATE.
    let mut rw = RecvWindow::new_stream(65_535, 65_535);
    rw.record_received(10_000).unwrap();
    assert_eq!(rw.release(10_000), None);
    assert_eq!(rw.set_target(45_535), None);
    assert_eq!(rw.set_target(50_535), None);
    rw.record_received(5_000).unwrap();
    assert_eq!(rw.release(5_000), None);
    assert_eq!(rw.remaining(), 50_535);

    // 4. BdpEstimator: respects initial window below 65_535 and expires stale unacked ping.
    let t0 = MonoTime::ZERO;
    let mut bdp = BdpEstimator::new(true, 32_768, t0);
    let t1 = after(t0, Duration::from_millis(150));
    let ping1 = bdp.record_data(20_000, t1).expect("initial BDP ping");
    // Unacked ping expires after >= 5s and allows a fresh probe.
    let t_stale = after(t1, Duration::from_secs(6));
    let ping2 = bdp
        .record_data(20_000, t_stale)
        .expect("fresh BDP ping after stale timeout");
    assert_ne!(ping1, ping2);
    assert_eq!(
        bdp.on_ping_ack(ping1, after(t_stale, Duration::from_millis(10))),
        BdpPingAck::NotMatched
    );
    let _ = bdp.record_data(40_000, after(t_stale, Duration::from_millis(5)));
    assert_eq!(
        bdp.on_ping_ack(ping2, after(t_stale, Duration::from_millis(15))),
        BdpPingAck::WindowIncreased(80_000)
    );

    // 5. End-to-end BDP growth of +50% emits BOTH connection WINDOW_UPDATE(0) and SETTINGS.
    let bdp_cfg = Http2Config::new()
        .adaptive_window(true)
        .initial_stream_window_size(65_535)
        .initial_connection_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&bdp_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/bdp-sync")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    let mut d1 = BytesMut::new();
    frame::encode_data(sid, &[b'a'; 16_384], false, &mut d1);
    frame::encode_data(sid, &[b'b'; 16_384], false, &mut d1);
    conn.feed_bytes(&d1, t1);
    conn.release_recv_capacity(sid, 32_768, t1);
    let out = take_outgoing(&mut conn);
    let mut bdp_ping = None;
    let mut slice = out.as_slice();
    while slice.len() >= 9 {
        let h = FrameHeader::parse(slice[..9].try_into().unwrap());
        if h.frame_type == TYPE_PING && h.flags == 0 && slice[9] == 0xBD {
            let mut p = [0u8; 8];
            p.copy_from_slice(&slice[9..17]);
            bdp_ping = Some(p);
        }
        slice = &slice[9 + h.length as usize..];
    }
    let bdp_ping = bdp_ping.expect("BDP ping");
    let mut d2 = BytesMut::new();
    for _ in 0..3 {
        frame::encode_data(sid, &[b'c'; 16_384], false, &mut d2);
    }
    conn.feed_bytes(&d2, after(t1, Duration::from_millis(10)));
    conn.release_recv_capacity(sid, 3 * 16_384, after(t1, Duration::from_millis(10)));
    let _ = take_outgoing(&mut conn);
    let mut ack = BytesMut::new();
    frame::encode_ping(true, bdp_ping, &mut ack);
    conn.feed_bytes(&ack, after(t1, Duration::from_millis(25)));
    let growth_frames = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        growth_frames
            .iter()
            .any(|h| h.frame_type == TYPE_WINDOW_UPDATE && h.stream_id == 0),
        "BDP 50% growth MUST emit connection WINDOW_UPDATE(0)"
    );
    assert!(
        growth_frames
            .iter()
            .any(|h| h.frame_type == TYPE_SETTINGS && h.flags == 0),
        "BDP 50% growth MUST emit SETTINGS_INITIAL_WINDOW_SIZE"
    );

    // 6. LocalSettings connection window respects explicit size >= 65_535, clamps < 65_535,
    //    and scales default connection window up when only stream window is raised.
    let explicit = LocalSettings::from_config(Some(
        &Http2Config::new().initial_connection_window_size(128 * 1024),
    ));
    assert_eq!(explicit.initial_connection_window_size, 128 * 1024);
    let clamped = LocalSettings::from_config(Some(
        &Http2Config::new().initial_connection_window_size(16_384),
    ));
    assert_eq!(clamped.initial_connection_window_size, 65_535);
    let scaled = LocalSettings::from_config(Some(
        &Http2Config::new().initial_stream_window_size(8 * 1024 * 1024),
    ));
    assert_eq!(scaled.initial_connection_window_size, 8 * 1024 * 1024);
}

#[test]
fn connect_tunnel_rst_stream_no_error_after_remote_end_emits_stream_failed() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);

    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("tunnel.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&connect_req, false, None, t0).unwrap();
    let _ = drain_events(&mut conn);

    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    frame::encode_data(sid, b"bye", true, &mut wire);
    frame::encode_rst_stream(sid, Reason::NoError, &mut wire);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::UploadAborted { .. })),
        "CONNECT tunnel RST_STREAM(NO_ERROR) must not be misclassified as UploadAborted"
    );
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::RemoteReset { error_code: 0 }
        } if *stream_id == sid
    )));
}

#[test]
fn continuous_upload_with_interleaved_pings_retires_control_watermarks() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 8 * 1024 * 1024)]),
        t0,
    );
    let mut wu = BytesMut::new();
    frame::encode_window_update(0, 8 * 1024 * 1024, &mut wu);
    conn.feed_bytes(&wu, t0);

    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/big-upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&post_req, false, None, t0).unwrap();
    // Queue 4 MiB so out_buf stays non-empty across partial writes.
    conn.send_data(sid, Bytes::from(vec![b'u'; 4 * 1024 * 1024]), false);
    assert!(!conn.outgoing_bytes().is_empty());

    // Interleave 300 time-spaced PING frames (> 256) while draining partial
    // chunks so out_buf is NEVER empty, yet every PING ACK watermark is retired
    // cleanly without tripping the slow-read watermark limit.
    for i in 0u64..300 {
        let now = after(t0, Duration::from_millis(i * 50));
        let mut ping = BytesMut::new();
        frame::encode_ping(false, i.to_be_bytes(), &mut ping);
        conn.feed_bytes(&ping, now);
        let half = (conn.outgoing_bytes().len() / 2).max(1);
        conn.advance_outgoing(half);
        // Drain enough to pass each ping watermark while keeping upload data queued.
        let more = conn.outgoing_bytes().len().saturating_sub(1024);
        conn.advance_outgoing(more);
        assert!(
            !conn.outgoing_bytes().is_empty(),
            "out_buf stayed continuously populated during upload"
        );
        assert!(
            !conn.is_terminated(),
            "continuous upload must not trip ENHANCE_YOUR_CALM on ping {i}"
        );
    }
}

#[test]
fn flood_guards_block_interleaved_bypasses_duplicate_goaway_and_reset_stream_hpack_bomb() {
    let t0 = MonoTime::ZERO;
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/flood")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };
    let h200 = encode_response_block(&[(b":status", b"200")]);

    // 1. Interleaving PRIORITY with unsolicited SETTINGS ACK & PING ACK cannot reset flood counter.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    // Consume the 1 expected initial SETTINGS ACK first.
    let mut initial_ack = BytesMut::new();
    frame::encode_settings_ack(&mut initial_ack);
    conn.feed_bytes(&initial_ack, t0);
    let _ = drain_events(&mut conn);

    let mut wire = BytesMut::new();
    for i in 0u64..33 {
        // 1 PRIORITY + 1 unsolicited SETTINGS ACK = 2 non-productive frames per round -> 66 > 64.
        wire.extend_from_slice(&[0, 0, 5, TYPE_PRIORITY, 0, 0, 0, 0, 1, 0, 0, 0, 0, 16]);
        if i % 2 == 0 {
            frame::encode_settings_ack(&mut wire);
        } else {
            frame::encode_ping(true, i.to_be_bytes(), &mut wire);
        }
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

    // 2. Empty non-END_STREAM DATA emits no ResponseData event and shares flood budget with PRIORITY.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    frame::encode_data(sid, &[], false, &mut wire);
    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, ClientEvent::ResponseData { .. })),
        "empty non-END_STREAM DATA must not emit empty ResponseData event"
    );

    // 3. Duplicate identical GOAWAY deduplicates ClientEvent::RemoteGoAway and is flood-bounded.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    for _ in 0..10 {
        frame::encode_goaway(sid, Reason::NoError, &mut wire);
    }
    conn.feed_bytes(&wire, t0);
    let goaway_events = drain_events(&mut conn)
        .into_iter()
        .filter(|e| matches!(e, ClientEvent::RemoteGoAway { .. }))
        .count();
    assert_eq!(goaway_events, 1, "duplicate GOAWAY must be deduplicated");
    let mut more_goaway = BytesMut::new();
    for _ in 0..60 {
        frame::encode_goaway(sid, Reason::NoError, &mut more_goaway);
    }
    conn.feed_bytes(&more_goaway, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Strictly-decreasing redundant GOAWAY(NO_ERROR) flood also hits ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _sid = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut dec_goaway = BytesMut::new();
    for i in 0u32..66 {
        frame::encode_goaway(frame::MAX_STREAM_ID - i, Reason::NoError, &mut dec_goaway);
    }
    conn.feed_bytes(&dec_goaway, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Local send_data racing with a closed/reset stream never charges the peer flood guard.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let closed_sid = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let mut done = BytesMut::new();
    frame::encode_headers_block(closed_sid, &h200, true, 16_384, &mut done);
    conn.feed_bytes(&done, t0);
    let _ = drain_events(&mut conn);
    for _ in 0..100 {
        conn.send_data(closed_sid, Bytes::from_static(b"late"), false);
    }
    assert!(
        !conn.is_terminated(),
        "local send_data on closed stream must never trip ENHANCE_YOUR_CALM"
    );

    // 4. recently_reset evicts on HEADERS(END_STREAM=1), evicts on RST_STREAM,
    //    blocks > 8 HEADERS HPACK bombs, and enforces remaining stream recv window on late DATA.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    // First HEADERS(END_STREAM=1) is tolerated and evicts s1 immediately.
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    // Second HEADERS on evicted s1 fails with STREAM_CLOSED immediately.
    let mut wire2 = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut wire2);
    conn.feed_bytes(&wire2, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));

    // > 8 HEADERS without END_STREAM on one recently_reset stream -> ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    let _ = drain_events(&mut conn);
    let mut h103_flood = BytesMut::new();
    let h103 = encode_response_block(&[(b":status", b"103")]);
    for _ in 0..9 {
        frame::encode_headers_block(s1, &h103, false, 16_384, &mut h103_flood);
    }
    conn.feed_bytes(&h103_flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Late DATA flood on reset stream beyond remaining window + grace budget -> ENHANCE_YOUR_CALM.
    let small_cfg = Http2Config::new()
        .initial_stream_window_size(16_384)
        .initial_connection_window_size(256 * 1024);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s1, Reason::Cancel, t0);
    let _ = drain_events(&mut conn);
    let mut late_data = BytesMut::new();
    for _ in 0..5 {
        frame::encode_data(s1, &[b'a'; 16_384], false, &mut late_data);
    }
    conn.feed_bytes(&late_data, t0);
    assert!(
        !conn.is_terminated(),
        "late DATA within window + grace budget is tolerated"
    );
    let mut overflow_data = BytesMut::new();
    frame::encode_data(s1, b"x", false, &mut overflow_data);
    conn.feed_bytes(&overflow_data, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Tiny-frame DATA flood and DATA(END_STREAM=1) / RST_STREAM eviction on recently_reset.
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s_rst = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_es = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let s_tiny = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    conn.reset_stream(s_rst, Reason::Cancel, t0);
    conn.reset_stream(s_es, Reason::Cancel, t0);
    conn.reset_stream(s_tiny, Reason::Cancel, t0);
    let _ = drain_events(&mut conn);

    // RST_STREAM on recently_reset evicts cleanly; DATA(END_STREAM=1) evicts cleanly.
    //= references/rfc/rfc9113.txt#section-5.4.2
    //= type=test
    //# To avoid looping, an endpoint MUST NOT send a RST_STREAM in response
    //# to a RST_STREAM frame.
    let _ = take_outgoing(&mut conn);
    let mut evict_wire = BytesMut::new();
    frame::encode_rst_stream(s_rst, Reason::Cancel, &mut evict_wire);
    frame::encode_data(s_es, b"ok", true, &mut evict_wire);
    conn.feed_bytes(&evict_wire, t0);
    assert!(!conn.is_terminated());
    assert!(
        !parse_wire_frames(&take_outgoing(&mut conn))
            .iter()
            .any(|(hdr, _)| hdr.frame_type == frame::TYPE_RST_STREAM),
        "must never emit RST_STREAM in response to peer RST_STREAM"
    );

    // > 33 tiny 1-byte DATA frames on s_tiny trigger ENHANCE_YOUR_CALM via frame-count cap.
    let mut tiny_wire = BytesMut::new();
    for _ in 0..34 {
        frame::encode_data(s_tiny, b"x", false, &mut tiny_wire);
    }
    conn.feed_bytes(&tiny_wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Peer RST_STREAM flood on already-closed stream -> ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let mut done = BytesMut::new();
    frame::encode_headers_block(s1, &h200, true, 16_384, &mut done);
    conn.feed_bytes(&done, t0);
    let _ = drain_events(&mut conn);
    let mut rst_flood = BytesMut::new();
    for _ in 0..65 {
        frame::encode_rst_stream(s1, Reason::Cancel, &mut rst_flood);
    }
    conn.feed_bytes(&rst_flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // Peer-triggered stream RST_STREAM also respects MAX_PENDING_CONTROL_RESPONSES without OOM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    // Saturate pending_control_watermarks with 256 time-spaced PINGs (passing
    // the rate limiter, without draining out_buf) so the slow-read watermark
    // limit specifically fires on the 257th peer-triggered RST_STREAM.
    for i in 0u64..255 {
        // 1 already charged by initial server SETTINGS ACK -> 256 total pending.
        let mut ping = BytesMut::new();
        frame::encode_ping(false, i.to_be_bytes(), &mut ping);
        conn.feed_bytes(&ping, after(t0, Duration::from_millis((i + 1) * 50)));
    }
    assert!(!conn.is_terminated());
    // 257th peer-triggered control response via malformed stream frame fails connection cleanly.
    let mut bad_frame = BytesMut::new();
    FrameHeader {
        length: 4,
        frame_type: TYPE_PRIORITY,
        flags: 0,
        stream_id: s1,
    }
    .encode(&mut bad_frame);
    bad_frame.extend_from_slice(&[0; 4]);
    conn.feed_bytes(&bad_frame, after(t0, Duration::from_millis(256 * 50)));
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::ConnectionClosed(Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            }))
        } if *stream_id == s1
    )));
}

#[test]
fn outgoing_request_validation_sensitive_headers_host_consistency_and_peer_header_limit() {
    // 1. Authorization, Proxy-Authorization, and short Cookie default to NeverIndexed,
    //    while long Cookie uses incremental indexing, and OPTIONS omits Content-Length: 0.
    let mut enc = Encoder::default();
    let mut out = Vec::new();
    let req = Request::builder()
        .method(Method::OPTIONS)
        .uri("https://example.com:443/check")
        .version(Version::HTTP_2)
        .header("host", "EXAMPLE.COM")
        .header("authorization", "Bearer top-secret")
        .header("proxy-authorization", "Basic dXNlcjpwYXNz")
        .header("cookie", "a=123456789012345678") // exact 20 bytes -> NeverIndexed
        .header("cookie", "a=1234567890123456789") // 21 bytes -> Incremental
        .body(())
        .unwrap();
    encode_request_headers(&mut enc, &req, Some(0), None, &mut out).unwrap();

    let mut dec = Decoder::default();
    let mut fields = Vec::new();
    dec.decode(&out, 64 * 1024, |f| fields.push(f)).unwrap();
    assert!(
        fields
            .iter()
            .find(|f| f.name.as_ref() == b"authorization")
            .unwrap()
            .sensitive
    );
    assert!(
        fields
            .iter()
            .find(|f| f.name.as_ref() == b"proxy-authorization")
            .unwrap()
            .sensitive
    );
    let cookies: Vec<_> = fields
        .iter()
        .filter(|f| f.name.as_ref() == b"cookie")
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(
        cookies[0].sensitive,
        "short cookie (<= 20 bytes) must be NeverIndexed"
    );
    assert!(
        !cookies[1].sensitive,
        "long cookie (> 20 bytes) may be indexed"
    );
    assert!(
        !fields.iter().any(|f| f.name.as_ref() == b"content-length"),
        "OPTIONS with exact_body_len=Some(0) must not synthesize content-length: 0"
    );

    // 2. Reject userinfo in :authority, bad :protocol, OWS-padded headers (incl. `te: " trailers "`),
    //    conflicting/multiple/empty Host headers.
    let bad_userinfo = Request::builder()
        .method(Method::GET)
        .uri("https://user:pass@example.com/secret")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_userinfo, None, None, &mut out),
        Err(AioductError::InvalidUrl(_))
    ));

    let bad_connect_userinfo = Request::builder()
        .method(Method::CONNECT)
        .uri("user@proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_connect_userinfo, None, None, &mut out),
        Err(AioductError::InvalidUrl(_))
    ));

    // Plain CONNECT requires an explicit valid non-empty port (RFC 9110 §9.3.6 / RFC 9113 §8.5).
    for bad_connect_authority in [
        "proxy.example",
        "proxy.example:",
        "proxy.example:99999",
        "proxy.example:abc",
        "[::1]",
        "[::1]:",
    ] {
        let bad_connect = Request::builder()
            .method(Method::CONNECT)
            .uri(bad_connect_authority)
            .version(Version::HTTP_2)
            .body(())
            .unwrap();
        assert!(
            matches!(
                encode_request_headers(&mut enc, &bad_connect, None, None, &mut out),
                Err(AioductError::InvalidUrl(_))
            ),
            "plain CONNECT accepted invalid authority {bad_connect_authority}"
        );
    }

    // Malformed explicit ports on :authority or Host must be rejected (RFC 9110 §7.2).
    for bad_port_host in [
        "example.com:99999",
        "example.com:abc",
        "[::1]:99999",
        "[::1]:bad",
        ":443",
    ] {
        let bad_host_port = Request::builder()
            .method(Method::GET)
            .uri("https://example.com/")
            .header("host", bad_port_host)
            .body(())
            .unwrap();
        assert!(
            matches!(
                encode_request_headers(&mut enc, &bad_host_port, None, None, &mut out),
                Err(AioductError::InvalidHeader(_))
            ),
            "accepted malformed Host port {bad_port_host}"
        );
        let bad_uri_port = Request::builder()
            .method(Method::GET)
            .uri(format!("https://{bad_port_host}/"))
            .body(())
            .unwrap();
        assert!(
            matches!(
                encode_request_headers(&mut enc, &bad_uri_port, None, None, &mut out),
                Err(AioductError::InvalidUrl(_))
            ),
            "accepted malformed URI :authority port {bad_port_host}"
        );
    }

    // Non-http/https URIs with userinfo succeed without Host, but reject mismatched Host.
    let ftp_userinfo = Request::builder()
        .method(Method::GET)
        .uri("ftp://user:pass@files.example:21/archive.tar")
        .body(())
        .unwrap();
    out.clear();
    encode_request_headers(&mut enc, &ftp_userinfo, None, None, &mut out).unwrap();

    let ftp_userinfo_with_host = Request::builder()
        .method(Method::GET)
        .uri("ftp://user:pass@files.example:21/archive.tar")
        .header("host", "files.example:21")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &ftp_userinfo_with_host, None, None, &mut out),
        Err(AioductError::InvalidHeader(_))
    ));

    // HTTP/1.1 `Connection: TE` + `TE: trailers` preserves `te: trailers`; split `TE: trailers` + `TE: gzip` strips all `TE`.
    let conn_te_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/te")
        .header("connection", "te, close")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let mut enc_te = Encoder::default();
    let mut out_te = Vec::new();
    encode_request_headers(&mut enc_te, &conn_te_req, None, None, &mut out_te).unwrap();
    let mut dec_te = Decoder::default();
    let mut te_fields = Vec::new();
    dec_te
        .decode(&out_te, 64 * 1024, |f| te_fields.push(f))
        .unwrap();
    assert!(
        te_fields
            .iter()
            .any(|f| f.name.as_ref() == b"te" && f.value.as_ref() == b"trailers")
    );

    let split_te_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/te")
        .header("te", "trailers")
        .header("te", "gzip")
        .body(())
        .unwrap();
    let mut enc_te2 = Encoder::default();
    let mut out_te2 = Vec::new();
    encode_request_headers(&mut enc_te2, &split_te_req, None, None, &mut out_te2).unwrap();
    let mut dec_te2 = Decoder::default();
    let mut te_fields2 = Vec::new();
    dec_te2
        .decode(&out_te2, 64 * 1024, |f| te_fields2.push(f))
        .unwrap();
    assert!(!te_fields2.iter().any(|f| f.name.as_ref() == b"te"));

    let query_no_slash = Request::builder()
        .method(Method::GET)
        .uri("https://example.com?q=1")
        .body(())
        .unwrap();
    let mut enc_q = Encoder::default();
    let mut out_q = Vec::new();
    encode_request_headers(&mut enc_q, &query_no_slash, None, None, &mut out_q).unwrap();
    let mut dec_q = Decoder::default();
    let mut q_fields = Vec::new();
    dec_q
        .decode(&out_q, 64 * 1024, |f| q_fields.push(f))
        .unwrap();
    assert_eq!(
        q_fields
            .iter()
            .find(|f| f.name.as_ref() == b":path")
            .unwrap()
            .value
            .as_ref(),
        b"/?q=1"
    );

    let bad_get_asterisk = Request::builder()
        .method(Method::GET)
        .uri("*")
        .version(Version::HTTP_11)
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_get_asterisk, None, None, &mut out),
        Err(AioductError::InvalidUrl(_))
    ));

    let mut bad_ext_asterisk = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com")
        .body(())
        .unwrap();
    *bad_ext_asterisk.uri_mut() = Uri::builder()
        .scheme("https")
        .authority("example.com")
        .path_and_query("*")
        .build()
        .unwrap();
    bad_ext_asterisk
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_ext_asterisk, None, None, &mut out),
        Err(AioductError::InvalidUrl(_))
    ));

    // Connection: content-length strips explicit header, so exact_body_len must still synthesize it.
    let conn_cl_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .header("connection", "content-length")
        .header("content-length", "999")
        .body(())
        .unwrap();
    let mut enc_cl = Encoder::default();
    let mut out_cl = Vec::new();
    encode_request_headers(&mut enc_cl, &conn_cl_req, Some(5), None, &mut out_cl).unwrap();
    let mut dec_cl = Decoder::default();
    let mut cl_fields = Vec::new();
    dec_cl
        .decode(&out_cl, 64 * 1024, |f| cl_fields.push(f))
        .unwrap();
    assert_eq!(
        cl_fields
            .iter()
            .find(|f| f.name.as_ref() == b"content-length")
            .unwrap()
            .value
            .as_ref(),
        b"5"
    );

    // Rejected encode_request_headers must NOT consume pending HPACK dynamic table size updates.
    let mut resize_enc = Encoder::default();
    resize_enc.update_max_table_size(128);
    let mut resize_out = Vec::new();
    assert!(matches!(
        encode_request_headers(&mut resize_enc, &req, None, Some(32), &mut resize_out),
        Err(AioductError::InvalidHeader(_))
    ));
    assert!(resize_out.is_empty());
    let valid_get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/ok")
        .body(())
        .unwrap();
    encode_request_headers(&mut resize_enc, &valid_get, None, None, &mut resize_out).unwrap();
    // First octet must carry the RFC 7541 §6.3 dynamic table size update prefix `001xxxxx`.
    assert_eq!(
        resize_out[0] & 0b1110_0000,
        0b0010_0000,
        "pending HPACK table size update must survive rejected request encoding"
    );

    // Authority-omitted OPTIONS * still validates Host multiplicity/userinfo/port, while allowing empty Host.
    let ok_empty_host_asterisk = Request::builder()
        .method(Method::OPTIONS)
        .uri("*")
        .version(Version::HTTP_11)
        .header("host", "")
        .body(())
        .unwrap();
    out.clear();
    encode_request_headers(&mut enc, &ok_empty_host_asterisk, None, None, &mut out).unwrap();

    for bad_asterisk_host in [
        vec!["a.example", "b.example"],
        vec!["user@a.example"],
        vec!["a.example:99999"],
    ] {
        let mut builder = Request::builder()
            .method(Method::OPTIONS)
            .uri("*")
            .version(Version::HTTP_11);
        for h in bad_asterisk_host {
            builder = builder.header("host", h);
        }
        let req = builder.body(()).unwrap();
        assert!(encode_request_headers(&mut enc, &req, None, None, &mut out).is_err());
    }

    let mut bad_protocol = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/ws")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    bad_protocol
        .extensions_mut()
        .insert(Protocol::from_static("bad proto"));
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_protocol, None, None, &mut out),
        Err(AioductError::InvalidHeader(_))
    ));

    let bad_te_ows = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .header("te", " trailers ")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_te_ows, None, None, &mut out),
        Err(AioductError::InvalidHeader(_))
    ));

    let bad_header_ows = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .header("x-padded", " leading")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_header_ows, None, None, &mut out),
        Err(AioductError::InvalidHeader(_))
    ));

    let bad_host = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/")
        .version(Version::HTTP_2)
        .header("host", "evil.example")
        .body(())
        .unwrap();
    assert!(matches!(
        encode_request_headers(&mut enc, &bad_host, None, None, &mut out),
        Err(AioductError::InvalidHeader(_))
    ));

    // Additional Host edge cases: multiple Host, empty Host, non-ASCII Host,
    // invalid authority Host, userinfo in Host, plus valid HTTP default port 80,
    // IPv6 canonicalization, and custom scheme matching.
    let multi_host = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .header("host", "example.com")
        .header("host", "example.com")
        .body(())
        .unwrap();
    assert!(encode_request_headers(&mut enc, &multi_host, None, None, &mut out).is_err());

    let empty_host = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .header("host", "")
        .body(())
        .unwrap();
    assert!(encode_request_headers(&mut enc, &empty_host, None, None, &mut out).is_err());

    let mut non_ascii_host = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .body(())
        .unwrap();
    non_ascii_host
        .headers_mut()
        .insert("host", HeaderValue::from_bytes(b"ex\xff.com").unwrap());
    assert!(encode_request_headers(&mut enc, &non_ascii_host, None, None, &mut out).is_err());

    let invalid_auth_host = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .header("host", "bad host")
        .body(())
        .unwrap();
    assert!(encode_request_headers(&mut enc, &invalid_auth_host, None, None, &mut out).is_err());

    let userinfo_host = Request::builder()
        .method(Method::GET)
        .uri("http://example.com/")
        .header("host", "user@example.com")
        .body(())
        .unwrap();
    assert!(encode_request_headers(&mut enc, &userinfo_host, None, None, &mut out).is_err());

    for valid_req in [
        Request::builder()
            .method(Method::GET)
            .uri("http://example.com:80/a")
            .header("host", "example.com")
            .body(())
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri("http://[::1]:8080/b")
            .header("host", "[0:0:0:0:0:0:0:1]:8080")
            .body(())
            .unwrap(),
        Request::builder()
            .method(Method::GET)
            .uri("ws://example.com:9000/c")
            .header("host", "EXAMPLE.COM:9000")
            .body(())
            .unwrap(),
    ] {
        out.clear();
        encode_request_headers(&mut enc, &valid_req, None, None, &mut out).unwrap();
    }

    // 3. Peer SETTINGS_MAX_HEADER_LIST_SIZE enforced on open_stream and send_trailers.
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_MAX_HEADER_LIST_SIZE, 256)]),
        t0,
    );
    let oversized_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .header("x-huge", "v".repeat(300))
        .body(())
        .unwrap();
    assert!(matches!(
        conn.open_stream(&oversized_req, false, None, t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::InvalidHeader(_)
        ))
    ));

    let small_post = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&small_post, false, None, t0).unwrap();
    let mut big_trailers = HeaderMap::new();
    big_trailers.insert("x-big", HeaderValue::from_str(&"t".repeat(300)).unwrap());
    assert!(matches!(
        conn.send_trailers(sid, big_trailers.clone()),
        Err(AioductError::InvalidHeader(_))
    ));
    assert!(matches!(
        encode_request_trailers(&mut enc, &big_trailers, Some(256), &mut out),
        Err(AioductError::InvalidHeader(_))
    ));
}

#[test]
fn padded_final_data_head_204_304_trailers_and_half_closed_state_ordering() {
    let t0 = MonoTime::ZERO;

    // 1. Padded final DATA(END_STREAM=1) never emits stream-level WINDOW_UPDATE.
    let cfg = Http2Config::new()
        .initial_stream_window_size(64)
        .initial_connection_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/padded")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    // Padded DATA(END_STREAM=1): pad_len=40, data="hi" (flow_controlled_len=43 >= 64/2=32).
    FrameHeader {
        length: 43,
        frame_type: TYPE_DATA,
        flags: FLAG_END_STREAM | FLAG_PADDED,
        stream_id: sid,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[40]);
    wire.extend_from_slice(b"hi");
    wire.extend_from_slice(&[0u8; 40]);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(&wire, t0);
    let out_frames = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        !out_frames
            .iter()
            .any(|h| h.frame_type == TYPE_WINDOW_UPDATE && h.stream_id == sid),
        "must not emit stream WINDOW_UPDATE for padded DATA with END_STREAM"
    );

    // 2. HEAD trailers (both non-empty and empty) and 204/304 empty trailers are rejected.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("https://example.com/h")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/g")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s_head_tr = conn.open_stream(&head_req, true, None, t0).unwrap();
    let s_head_empty = conn.open_stream(&head_req, true, None, t0).unwrap();
    let s_204_empty = conn.open_stream(&get_req, true, None, t0).unwrap();
    let s_304_empty = conn.open_stream(&get_req, true, None, t0).unwrap();
    let _ = drain_events(&mut conn);

    let h204 = encode_response_block(&[(b":status", b"204")]);
    let h304 = encode_response_block(&[(b":status", b"304")]);
    let tr = encode_response_block(&[(b"x-tr", b"1")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s_head_tr, &h200, false, 16_384, &mut wire);
    frame::encode_headers_block(s_head_tr, &tr, true, 16_384, &mut wire);
    frame::encode_headers_block(s_head_empty, &h200, false, 16_384, &mut wire);
    frame::encode_headers_block(s_head_empty, &[], true, 16_384, &mut wire);
    frame::encode_headers_block(s_204_empty, &h204, false, 16_384, &mut wire);
    frame::encode_headers_block(s_204_empty, &[], true, 16_384, &mut wire);
    frame::encode_headers_block(s_304_empty, &h304, false, 16_384, &mut wire);
    frame::encode_headers_block(s_304_empty, &[], true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    for sid in [s_head_tr, s_head_empty, s_204_empty, s_304_empty] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                ClientEvent::StreamFailed {
                    stream_id,
                    fault: StreamFault::Protocol {
                        reason: Reason::ProtocolError,
                        ..
                    }
                } if *stream_id == sid
            )),
            "expected stream {sid} to reject forbidden trailers with PROTOCOL_ERROR"
        );
    }

    // 3. Post-END_STREAM DATA on a stream with 0 remaining recv window reports STREAM_CLOSED
    //    rather than FLOW_CONTROL_ERROR.
    let zero_win_cfg = Http2Config::new()
        .initial_stream_window_size(5)
        .initial_connection_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&zero_win_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/p")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&post_req, false, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    frame::encode_data(sid, b"12345", true, &mut wire); // exhausts 5-byte stream window + closes remote
    frame::encode_data(sid, b"extra", false, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::StreamClosed,
                ..
            }
        } if *stream_id == sid
    )));
}

#[test]
fn connect_stream_rejects_send_trailers() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("tunnel.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let c_sid = conn.open_stream(&connect_req, false, None, t0).unwrap();
    let mut tr = HeaderMap::new();
    tr.insert("x-tr", HeaderValue::from_static("nope"));
    assert!(matches!(
        conn.send_trailers(c_sid, tr),
        Err(AioductError::InvalidHeader(_))
    ));
}

#[test]
fn window_update_guard_blocks_floods_and_allows_conformant_uploads() {
    let t0 = MonoTime::ZERO;
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/get")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/post")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("tunnel.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. WINDOW_UPDATE(0, 1) flood on idle connection trips ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let mut wu0_flood = BytesMut::new();
    for _ in 0..70 {
        frame::encode_window_update(0, 1, &mut wu0_flood);
    }
    conn.feed_bytes(&wu0_flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 2. WINDOW_UPDATE(sid, 1) flood on half-closed local stream trips ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&get_req, true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut wus_flood = BytesMut::new();
    for _ in 0..68 {
        frame::encode_window_update(s1, 1, &mut wus_flood);
    }
    conn.feed_bytes(&wus_flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 3. Stream WINDOW_UPDATE(sid, 1) flood while blocked on conn_send_window == 0 trips ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sp = conn.open_stream(&post_req, false, None, t0).unwrap();
    conn.send_data(sp, Bytes::from(vec![b'p'; 70_000]), false);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let mut blocked_wu_flood = BytesMut::new();
    for _ in 0..75 {
        frame::encode_window_update(sp, 1, &mut blocked_wu_flood);
    }
    conn.feed_bytes(&blocked_wu_flood, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 4. Connection 1-byte trickle attack while data is queued past the initial
    //    65,535-byte window trips ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sp = conn.open_stream(&post_req, false, None, t0).unwrap();
    let trickle_len = if cfg!(miri) { 70_000 } else { 1_048_576 };
    conn.send_data(sp, Bytes::from(vec![b't'; trickle_len]), false);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    for _ in 0..75 {
        let mut wu = BytesMut::new();
        frame::encode_window_update(0, 1, &mut wu);
        conn.feed_bytes(&wu, t0);
        let _ = take_outgoing(&mut conn);
        if conn.is_terminated() {
            break;
        }
    }
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 5. Honest server echoing sub-frame 8 KiB WINDOW_UPDATEs (2 per 16 KiB frame)
    //    for 100 frames stays healthy without false positives.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sp = conn.open_stream(&post_req, false, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let sub_frame_chunk = Bytes::from_static(&[b's'; 16_384]);
    for _ in 0..100 {
        conn.send_data(sp, sub_frame_chunk.clone(), false);
        let _ = take_outgoing(&mut conn);
        let mut wu = BytesMut::new();
        frame::encode_window_update(0, 8_192, &mut wu);
        frame::encode_window_update(sp, 8_192, &mut wu);
        frame::encode_window_update(0, 8_192, &mut wu);
        frame::encode_window_update(sp, 8_192, &mut wu);
        conn.feed_bytes(&wu, t0);
        assert!(
            !conn.is_terminated(),
            "sub-frame 8 KiB replenishment must not false-positive"
        );
    }

    // 6. Large burst (> 256 frames: 350 * 16 KiB = 5.6 MiB) into an 8 MiB window
    //    followed by 350 1:1 WINDOW_UPDATE(16_384) frames stays healthy.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let mut setup = BytesMut::new();
    frame::encode_settings(
        &[(SETTINGS_INITIAL_WINDOW_SIZE, 8 * 1024 * 1024)],
        &mut setup,
    );
    frame::encode_window_update(0, 8 * 1024 * 1024, &mut setup);
    conn.feed_bytes(&setup, t0);
    let sp = conn.open_stream(&post_req, false, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let burst_chunk = Bytes::from_static(&[b'b'; 16_384]);
    for _ in 0..350 {
        conn.send_data(sp, burst_chunk.clone(), false);
        let _ = take_outgoing(&mut conn);
    }
    let mut ack_burst = BytesMut::new();
    for _ in 0..350 {
        frame::encode_window_update(0, 16_384, &mut ack_burst);
        frame::encode_window_update(sp, 16_384, &mut ack_burst);
    }
    conn.feed_bytes(&ack_burst, t0);
    assert!(
        !conn.is_terminated(),
        "large >256-frame burst replenishment must not false-positive"
    );

    // 7. Honest server echoing small 100-byte / 512-byte WINDOW_UPDATEs for 200
    //    interactive CONNECT tunnel chunks (including split 50+50 replenishment) stays healthy.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let tun_sid = conn.open_stream(&connect_req, false, None, t0).unwrap();
    let mut ok_wire = BytesMut::new();
    frame::encode_headers_block(tun_sid, &h200, false, 16_384, &mut ok_wire);
    conn.feed_bytes(&ok_wire, t0);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    for idx in 0..200 {
        let len = if idx % 2 == 0 { 100 } else { 512 };
        conn.send_data(tun_sid, Bytes::from(vec![b'm'; len]), false);
        let _ = take_outgoing(&mut conn);
        let mut wu = BytesMut::new();
        if len == 100 {
            frame::encode_window_update(0, 50, &mut wu);
            frame::encode_window_update(0, 50, &mut wu);
            frame::encode_window_update(tun_sid, 50, &mut wu);
            frame::encode_window_update(tun_sid, 50, &mut wu);
        } else {
            frame::encode_window_update(0, 512, &mut wu);
            frame::encode_window_update(tun_sid, 512, &mut wu);
        }
        conn.feed_bytes(&wu, t0);
        assert!(
            !conn.is_terminated(),
            "interactive small-chunk tunnel replenishment must not false-positive"
        );
    }
}

#[test]
fn goaway_processed_stream_and_truncated_eof_report_faults() {
    let t0 = MonoTime::ZERO;
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let h103 = encode_response_block(&[(b":status", b"103")]);
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/get")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. GOAWAY with last_stream_id < sid on a stream that already received 1xx or final HEADERS
    //    must NOT report UnprocessedGoAway AND must terminate with RemoteGoAway (not fault: None).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s_interim = conn.open_stream(&get_req, true, None, t0).unwrap();
    let s_headers = conn.open_stream(&get_req, true, None, t0).unwrap();
    let s_unseen = conn.open_stream(&get_req, true, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s_interim, &h103, false, 16_384, &mut wire);
    frame::encode_headers_block(s_headers, &h200, false, 16_384, &mut wire);
    frame::encode_goaway(0, Reason::NoError, &mut wire);
    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    for processed_sid in [s_interim, s_headers] {
        assert!(events.iter().any(|e| matches!(
            e,
            ClientEvent::StreamFailed {
                stream_id,
                fault: StreamFault::ConnectionClosed(Some(ConnectionFault::RemoteGoAway { .. }))
            } if *stream_id == processed_sid
        )));
    }
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::UnprocessedGoAway {
                last_stream_id: 0,
                error_code: 0
            }
        } if *stream_id == s_unseen
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::RemoteGoAway { .. })
        }
    )));

    // 2. Truncated frame bytes in in_buf on feed_eof after valid preface -> PeerEof (not clean).
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    conn.feed_bytes(&[0, 0, 8, 0x07], t0); // partial 4-byte frame header
    conn.feed_eof(t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::PeerEof)
        }
    )));
}

#[test]
fn idle_stream_data_priority_and_bdp_recv_window_edges() {
    let t0 = MonoTime::ZERO;
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let get_req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/get")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. DATA on idle stream emits GOAWAY without a spurious preceding WINDOW_UPDATE(0).
    let small_cfg = Http2Config::new()
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&small_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    let mut idle_data = BytesMut::new();
    frame::encode_data(99, &[b'z'; 40_000], false, &mut idle_data);
    conn.feed_bytes(&idle_data, t0);
    let frames = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        frames.iter().all(|h| h.frame_type != TYPE_WINDOW_UPDATE),
        "idle-stream DATA error must not emit spurious WINDOW_UPDATE(0) before GOAWAY"
    );

    // 2. Empty DATA on an idle stream after 63 non-productive frames still fails with
    //    RFC 9113 §5.1 PROTOCOL_ERROR rather than ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let mut near_limit = BytesMut::new();
    for _ in 0..63 {
        frame::encode_ping(true, [9; 8], &mut near_limit);
    }
    frame::encode_data(99, &[], false, &mut near_limit);
    conn.feed_bytes(&near_limit, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                ..
            })
        }
    )));

    // 3. Adaptive BDP with conn_window (65_535) < stream_window (2 MiB) seeds from min
    //    and grows conn_recv_window instead of deadlocking at 65 KiB.
    let asym_cfg = Http2Config::new()
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(2 * 1024 * 1024)
        .adaptive_window(true);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&asym_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&get_req, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let mut resp = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut resp);
    frame::encode_data(sid, &[b'a'; 16_384], false, &mut resp);
    frame::encode_data(sid, &[b'b'; 16_384], false, &mut resp);
    let t1 = after(t0, Duration::from_millis(200));
    conn.feed_bytes(&resp, t1);
    conn.release_recv_capacity(sid, 32_768, t1);
    let sent = take_outgoing(&mut conn);
    // Extract the BDP probe PING payload emitted by the connection.
    let mut ping_payload = None;
    let mut pos = 0;
    while pos + 9 <= sent.len() {
        let mut raw = [0u8; 9];
        raw.copy_from_slice(&sent[pos..pos + 9]);
        let hdr = FrameHeader::parse(&raw);
        let body = &sent[pos + 9..pos + 9 + hdr.length as usize];
        if hdr.frame_type == TYPE_PING && (hdr.flags & FLAG_ACK) == 0 && body.len() == 8 {
            let mut p = [0u8; 8];
            p.copy_from_slice(body);
            ping_payload = Some(p);
        }
        pos += 9 + hdr.length as usize;
    }
    let ping_payload =
        ping_payload.expect("BDP probe PING must fire even when conn_window < stream_window");
    // Deliver and consume 48 KiB during the probe RTT (> 65_535 / 2), then acknowledge the PING.
    let mut burst = BytesMut::new();
    for _ in 0..3 {
        frame::encode_data(sid, &[b'c'; 16_384], false, &mut burst);
    }
    conn.feed_bytes(&burst, after(t1, Duration::from_millis(25)));
    conn.release_recv_capacity(sid, 3 * 16_384, after(t1, Duration::from_millis(25)));
    let _ = take_outgoing(&mut conn);
    let mut ack = BytesMut::new();
    frame::encode_ping(true, ping_payload, &mut ack);
    conn.feed_bytes(&ack, after(t1, Duration::from_millis(50)));
    let out_after = parse_wire_headers(&take_outgoing(&mut conn));
    assert!(
        out_after
            .iter()
            .any(|h| h.frame_type == TYPE_WINDOW_UPDATE && h.stream_id == 0),
        "BDP must grow conn_recv_window when conn_window < stream_window"
    );

    // 4. BdpEstimator clamps tiny 1ns sample_rtt bursts and stops probing at MAX_ADAPTIVE_WINDOW.
    let mut bdp = BdpEstimator::new(true, 65_535, t0);
    let t1 = after(t0, Duration::from_millis(150));
    let p1 = bdp.record_data(30_000, t1).unwrap();
    let _ = bdp.record_data(10_000, after(t1, Duration::from_millis(50)));
    assert_eq!(
        bdp.on_ping_ack(p1, after(t1, Duration::from_millis(100))),
        BdpPingAck::MatchedNoChange
    );
    let t2 = after(t1, Duration::from_millis(300));
    let p2 = bdp.record_data(30_000, t2).unwrap();
    let _ = bdp.record_data(1_000, t2);
    // 1ns sample_rtt with 100ms smoothed_rtt is clamped to 4x -> 1_000 * 4 * 2 = 8_000 < 65_535.
    assert_eq!(
        bdp.on_ping_ack(p2, after(t2, Duration::from_nanos(1))),
        BdpPingAck::MatchedNoChange
    );
    let mut maxed = BdpEstimator::new(true, 16 * 1024 * 1024, t0);
    assert_eq!(
        maxed.record_data(10 * 1024 * 1024, after(t0, Duration::from_secs(1))),
        None
    );

    // 5. RecvWindow::grow_from_local_settings preserves shrink_credit symmetrically near MAX.
    let max_win = Http2Config::MAX_FLOW_CONTROL_WINDOW;
    let mut rw = RecvWindow::new_stream(max_win - 10, max_win - 100);
    assert!(!rw.can_grow_from_local_settings(50));
    assert!(rw.can_grow_from_local_settings(10));
    rw.grow_from_local_settings(50);
    assert_eq!(rw.remaining(), max_win);
    assert_eq!(rw.target(), max_win - 50);
    rw.record_received(50).unwrap();
    assert_eq!(rw.release(50), None);

    // Symmetric case: rem_gain > target_gain when target clamps at MAX while in_flight > 0.
    let mut rw2 = RecvWindow::new_stream(max_win - 10, max_win - 10);
    rw2.record_received(100).unwrap();
    rw2.grow_from_local_settings(50);
    assert_eq!(rw2.remaining(), max_win - 60);
    assert_eq!(rw2.target(), max_win);
    assert_eq!(rw2.release(100), None);
    assert_eq!(rw2.remaining(), max_win - 60);
}

#[test]
fn recv_window_preserves_conservation_past_u32_shrink_credit_and_target_gain_excess() {
    let max_win = Http2Config::MAX_FLOW_CONTROL_WINDOW;

    // 1. Repeated record_received + grow_from_local_settings can accumulate
    //    shrink_credit beyond u32::MAX without saturating or dropping debt.
    let mut rw = RecvWindow::new_stream(max_win, max_win);
    let mut in_flight: u64 = 0;
    for _ in 0..3 {
        rw.record_received(max_win).unwrap();
        in_flight += u64::from(max_win);
        rw.grow_from_local_settings(max_win);
        assert_eq!(rw.remaining(), max_win);
        assert_eq!(rw.target(), max_win);
    }
    let expected_credit = 3 * u64::from(max_win);
    assert!(expected_credit > u64::from(u32::MAX));
    // Releasing all but one chunk absorbs shrink_credit with zero WINDOW_UPDATE.
    for _ in 0..3 {
        assert_eq!(rw.release(max_win), None);
        in_flight -= u64::from(max_win);
    }
    assert_eq!(in_flight, 0);
    assert_eq!(rw.remaining(), max_win);
    // Next receive/release cycle operates cleanly with no leftover shrink_credit.
    rw.record_received(100_000).unwrap();
    assert_eq!(rw.release(100_000), None);

    // 2. When target_gain > rem_gain and shrink_credit < excess, the remainder
    //    is carried into unreleased instead of being dropped.
    let mut rw2 = RecvWindow::new_stream(max_win - 10, max_win - 100);
    assert_eq!(rw2.release(90), None);
    rw2.grow_from_local_settings(50);
    // old_remaining = max_win - 10 -> max_win (rem_gain = 10)
    // old_target = max_win - 100 -> max_win - 50 (target_gain = 50)
    // excess = 40 absorbed into initial shrink_credit (90 - 90 = 0), so 40
    // must be preserved in unreleased.
    assert_eq!(rw2.remaining(), max_win);
    assert_eq!(rw2.target(), max_win - 50);
    // Keep 100 bytes in flight so `max_add` covers the carried 40 bytes.
    rw2.record_received(max_win).unwrap();
    let inc = rw2.release(max_win - 100).expect("must emit WINDOW_UPDATE");
    assert_eq!(inc, max_win - 60);
    assert_eq!(rw2.remaining(), max_win - 60);
}

#[test]
fn query_path_is_not_indexed_and_preserves_dynamic_table() {
    let mut enc = Encoder::new(512);
    let mut dec = Decoder::new(512);

    // First encode a queryless path + reusable custom headers to warm the table.
    let base_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.example.com/v1/items")
        .version(Version::HTTP_2)
        .header("x-tenant", "tenant-steady-01")
        .header("user-agent", "aioduct-test/0.2.6")
        .body(())
        .unwrap();
    let mut block = Vec::new();
    encode_request_headers(&mut enc, &base_req, None, None, &mut block).unwrap();
    let mut decoded_base = Vec::new();
    dec.decode(&block, 16_384, |f| decoded_base.push(f))
        .unwrap();
    assert!(
        decoded_base
            .iter()
            .any(|f| f.name.as_ref() == b":path" && f.value.as_ref() == b"/v1/items")
    );

    // Encode a steady-state queryless request: `:path` is now indexed (compact).
    let mut block_steady = Vec::new();
    encode_request_headers(&mut enc, &base_req, None, None, &mut block_steady).unwrap();
    let mut check = Vec::new();
    dec.decode(&block_steady, 16_384, |f| check.push(f))
        .unwrap();
    assert!(
        block_steady.len() < block.len(),
        "queryless :path should be indexed in dynamic table"
    );

    // Now send 32 requests with distinct query strings; they must NOT evict
    // `:authority`, `x-tenant`, or `user-agent` from the 512-byte dynamic table.
    for i in 0..32usize {
        let query_req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "https://api.example.com/v1/search?cursor=opaque-token-{i:04}&limit=50"
            ))
            .version(Version::HTTP_2)
            .header("x-tenant", "tenant-steady-01")
            .header("user-agent", "aioduct-test/0.2.6")
            .body(())
            .unwrap();
        let mut qblock = Vec::new();
        encode_request_headers(&mut enc, &query_req, None, None, &mut qblock).unwrap();
        let mut fields = Vec::new();
        dec.decode(&qblock, 16_384, |f| fields.push(f)).unwrap();
        assert!(
            fields
                .iter()
                .any(|f| f.name.as_ref() == b"x-tenant" && f.value.as_ref() == b"tenant-steady-01")
        );
    }

    // Re-encoding `base_req` must still match the exact same compact size as
    // before the 32 query-string requests because none of its entries were evicted.
    let mut block_after = Vec::new();
    encode_request_headers(&mut enc, &base_req, None, None, &mut block_after).unwrap();
    assert_eq!(
        block_after.len(),
        block_steady.len(),
        "query-string :path requests must not evict reusable dynamic table entries"
    );
}

#[test]
fn decode_response_headers_keeps_hpack_sync_after_malformed_field() {
    let mut enc = Encoder::new(4_096);
    let mut dec = Decoder::new(4_096);

    // First block has a malformed uppercase header name followed by an
    // incrementally-indexed valid header; direct-to-HeaderMap decoding must
    // still finish HPACK decoding so the dynamic table stays in sync.
    let mut bad_block = Vec::new();
    enc.begin_block(&mut bad_block);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut bad_block);
    enc.encode_field(b"X-Bad-Upper", b"oops", Indexing::Without, &mut bad_block);
    enc.encode_field(
        b"x-sync-marker",
        b"synced-value",
        Indexing::Incremental,
        &mut bad_block,
    );

    let err = decode_response_headers(&mut dec, &bad_block, 16_384, false, false).unwrap_err();
    assert!(matches!(err, HeaderBlockRejection::Malformed(_)));

    // Second block references `x-sync-marker: synced-value` via the dynamic table.
    let mut next_block = Vec::new();
    enc.begin_block(&mut next_block);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut next_block);
    enc.encode_field(
        b"x-sync-marker",
        b"synced-value",
        Indexing::Incremental,
        &mut next_block,
    );
    let head = decode_response_headers(&mut dec, &next_block, 16_384, false, false).unwrap();
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(
        head.headers
            .get("x-sync-marker")
            .and_then(|v| v.to_str().ok()),
        Some("synced-value")
    );
}

fn parse_wire_frames(mut raw: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    let mut out = Vec::new();
    while raw.len() >= frame::FRAME_HEADER_LEN {
        let mut h = [0u8; frame::FRAME_HEADER_LEN];
        h.copy_from_slice(&raw[..frame::FRAME_HEADER_LEN]);
        let hdr = FrameHeader::parse(&h);
        let len = hdr.length as usize;
        let payload = raw[frame::FRAME_HEADER_LEN..frame::FRAME_HEADER_LEN + len].to_vec();
        out.push((hdr, payload));
        raw = &raw[frame::FRAME_HEADER_LEN + len..];
    }
    assert!(raw.is_empty(), "trailing unparsed wire bytes");
    out
}

#[test]
fn queue_data_coalesces_adjacent_small_chunks_into_single_data_frame() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);

    // 1. Multiple small chunks fitting inside max_frame_size coalesce into 1 DATA frame.
    let post = Request::builder()
        .method(Method::POST)
        .uri("https://coalesce.example/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&post, false, Some(256 * 8), t0).unwrap();
    let _ = take_outgoing(&mut conn);

    for i in 0..8usize {
        conn.queue_data(s1, Bytes::from(vec![b'a' + (i as u8); 256]), i == 7)
            .unwrap();
    }
    conn.flush_queued_data();

    let raw = take_outgoing(&mut conn);
    let frames = parse_wire_frames(&raw);
    assert_eq!(
        frames.len(),
        1,
        "8x256B queued chunks should coalesce into 1 DATA frame: {frames:?}"
    );
    assert_eq!(frames[0].0.frame_type, TYPE_DATA);
    assert_eq!(frames[0].0.stream_id, s1);
    assert_eq!(frames[0].0.flags & FLAG_END_STREAM, FLAG_END_STREAM);
    assert_eq!(frames[0].1.len(), 2048);
    assert_eq!(&frames[0].1[..256], &[b'a'; 256]);
    assert_eq!(&frames[0].1[1792..], &[b'h'; 256]);

    // 2. Chunks exceeding default 16,384 max_frame_size split cleanly across frame boundary.
    let s3 = conn.open_stream(&post, false, Some(20_000), t0).unwrap();
    let _ = take_outgoing(&mut conn);
    for _ in 0..20 {
        conn.queue_data(s3, Bytes::from(vec![b'z'; 1000]), false)
            .unwrap();
    }
    conn.queue_data(s3, Bytes::new(), true).unwrap();
    conn.flush_queued_data();

    let raw2 = take_outgoing(&mut conn);
    let frames2 = parse_wire_frames(&raw2);
    assert_eq!(
        frames2.len(),
        2,
        "20x1000B queued chunks should coalesce into 16,384 + 3,616 DATA frames"
    );
    assert_eq!(frames2[0].0.length, 16_384);
    assert_eq!(frames2[0].0.flags & FLAG_END_STREAM, 0);
    assert_eq!(frames2[1].0.length, 3_616);
    assert_eq!(frames2[1].0.flags & FLAG_END_STREAM, FLAG_END_STREAM);
    assert_eq!(frames2[0].1.len() + frames2[1].1.len(), 20_000);
}

#[test]
fn idle_wire_buffers_shrink_after_large_burst() {
    let t0 = MonoTime::ZERO;
    let cfg = Http2Config::new()
        .initial_stream_window_size(1024 * 1024)
        .initial_connection_window_size(1024 * 1024)
        .max_send_buf_size(1024 * 1024);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 1024 * 1024)]),
        t0,
    );
    let _ = take_outgoing(&mut conn);

    // Feed a > 300 KiB burst into `in_buf` across multiple DATA frames.
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://shrink.example/burst")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    let mut huge_in = BytesMut::with_capacity(320 * 1024);
    let h200 = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut huge_in);
    for i in 0..20 {
        frame::encode_data(s1, &[b'b'; 16_384], i == 19, &mut huge_in);
    }
    // 1. Complete single-shot burst stays on the direct-slice fast path without
    //    growing `in_buf` at all.
    conn.feed_bytes(&huge_in, t0);
    let _ = drain_events(&mut conn);
    let (in_cap, _) = conn.wire_buffer_capacities();
    assert!(
        in_cap <= 64 * 1024,
        "direct-slice fast path should not grow in_buf, got capacity {in_cap}"
    );

    // 2. Fragmented burst starting with a partial header forces `in_buf` to grow
    //    above 256 KiB, then shrinks back once fully drained.
    let s3 = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let mut split_in = BytesMut::with_capacity(320 * 1024);
    frame::encode_headers_block(s3, &h200, false, 16_384, &mut split_in);
    for i in 0..20 {
        frame::encode_data(s3, &[b'c'; 16_384], i == 19, &mut split_in);
    }
    conn.feed_bytes(&split_in[..4], t0);
    conn.feed_bytes(&split_in[4..], t0);
    let _ = drain_events(&mut conn);
    let (in_cap_after_split, _) = conn.wire_buffer_capacities();
    assert!(
        in_cap_after_split <= 64 * 1024,
        "empty in_buf should shrink after >256 KiB fragmented burst, got capacity {in_cap_after_split}"
    );

    // 3. Large >256 KiB outgoing frame burst (a single large header block split
    //    into CONTINUATION frames) grows `out_buf` past 256 KiB and shrinks it
    //    back once drained. Even with `'~'` (13-bit Huffman code bypassing
    //    Huffman encoding), validating and scanning 270 KiB of header bytes
    //    byte-by-byte takes ~140 s under Miri, so cap the Miri header size
    //    while verifying the full >256 KiB `out_buf` shrink natively.
    let pad_len = if cfg!(miri) { 2 * 1024 } else { 270 * 1024 };
    let mut big_req = Request::builder()
        .method(Method::GET)
        .uri("https://shrink.example/headers")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    big_req.headers_mut().insert(
        HeaderName::from_static("x-pad"),
        HeaderValue::from_str(&"~".repeat(pad_len)).unwrap(),
    );
    let _ = conn.open_stream(&big_req, true, None, t0).unwrap();
    let (_, out_cap_before_drain) = conn.wire_buffer_capacities();
    if !cfg!(miri) {
        assert!(
            out_cap_before_drain > 256 * 1024,
            "expected out_buf capacity > 256 KiB before drain, got {out_cap_before_drain}"
        );
    }
    let _ = take_outgoing(&mut conn);
    let (_, out_cap) = conn.wire_buffer_capacities();
    assert!(
        out_cap <= 64 * 1024,
        "empty out_buf should shrink after >256 KiB burst, got capacity {out_cap}"
    );
}

#[test]
fn direct_slice_fast_path_handles_padded_and_invalid_data_frames() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);

    let get = Request::builder()
        .method(Method::GET)
        .uri("https://fastpath.example/padded")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    let mut wire = BytesMut::new();
    let h200 = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    // Valid padded DATA: pad_len=3, payload="hello", 3 pad bytes => length=9.
    FrameHeader {
        length: 9,
        frame_type: TYPE_DATA,
        flags: frame::FLAG_PADDED | FLAG_END_STREAM,
        stream_id: s1,
    }
    .encode(&mut wire);
    wire.extend_from_slice(&[3, b'h', b'e', b'l', b'l', b'o', 0, 0, 0]);

    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|ev| matches!(
        ev,
        ClientEvent::ResponseData {
            stream_id,
            data,
            end_stream: true,
        } if *stream_id == s1 && data.as_ref() == b"hello"
    )));

    // Invalid padded DATA (pad_len >= remaining payload) on direct-slice fast path
    // triggers connection PROTOCOL_ERROR.
    let s3 = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let mut bad = BytesMut::new();
    frame::encode_headers_block(s3, &h200, false, 16_384, &mut bad);
    FrameHeader {
        length: 2,
        frame_type: TYPE_DATA,
        flags: frame::FLAG_PADDED,
        stream_id: s3,
    }
    .encode(&mut bad);
    bad.extend_from_slice(&[2, 0]);
    conn.feed_bytes(&bad, t0);
    assert!(conn.is_terminated());
    assert!(drain_events(&mut conn).iter().any(|ev| matches!(
        ev,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::ProtocolError,
                ..
            })
        }
    )));
}

#[test]
fn shared_connection_recv_window_avoids_deadlock_with_paused_streams() {
    let t0 = MonoTime::ZERO;
    let mk_get = |path: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://conn-window.example{path}"))
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };
    let h200 = encode_response_block(&[(b":status", b"200")]);

    // 1. Steady-state with no paused streams preserves exact 50% batching.
    let mut conn_win = RecvWindow::new_connection(65_535, 65_535);
    conn_win.record_received(32_766).unwrap();
    assert_eq!(conn_win.release(32_766), None);
    conn_win.record_received(1).unwrap();
    assert_eq!(conn_win.release(1), Some(32_767));
    assert_eq!(conn_win.remaining(), 65_535);

    // 2. Paused streams pinning >50% of the shared connection window must not
    //    stall active sibling streams (both default-ratio and 1:1 windows).
    for (conn_cap, stream_cap, pin_bytes, chunk_bytes, rounds) in [
        (
            256 * 1024u32,
            100 * 1024u32,
            196 * 1024usize,
            16_384usize,
            16usize,
        ),
        (65_535, 65_535, 50_000, 10_000, 12),
    ] {
        let cfg = Http2Config::new()
            .initial_connection_window_size(conn_cap)
            .initial_stream_window_size(stream_cap);
        let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
        let _ = take_outgoing(&mut conn);
        conn.feed_bytes(&server_settings_frame(&[]), t0);
        let _ = drain_events(&mut conn);
        let _ = take_outgoing(&mut conn);

        let paused_a = conn
            .open_stream(&mk_get("/paused-a"), true, None, t0)
            .unwrap();
        let paused_b = conn
            .open_stream(&mk_get("/paused-b"), true, None, t0)
            .unwrap();
        let active = conn
            .open_stream(&mk_get("/active"), true, None, t0)
            .unwrap();
        let _ = take_outgoing(&mut conn);

        // Pin >50% of conn_cap across paused streams (never calling release_recv_capacity).
        let mut pin_wire = BytesMut::new();
        frame::encode_headers_block(paused_a, &h200, false, 16_384, &mut pin_wire);
        frame::encode_headers_block(paused_b, &h200, false, 16_384, &mut pin_wire);
        frame::encode_headers_block(active, &h200, false, 16_384, &mut pin_wire);
        let pin_a = (stream_cap as usize).min(pin_bytes);
        let pin_b = pin_bytes.saturating_sub(pin_a);
        for (sid, mut rem) in [(paused_a, pin_a), (paused_b, pin_b)] {
            while rem > 0 {
                let n = rem.min(16_384);
                frame::encode_data(sid, &vec![b'p'; n], false, &mut pin_wire);
                rem -= n;
            }
        }
        conn.feed_bytes(&pin_wire, t0);
        let _ = drain_events(&mut conn);
        let _ = take_outgoing(&mut conn);
        assert!(conn.is_conn_recv_window_low());

        // Track peer's view of connection send window; it must stay > 0 across all rounds.
        let mut peer_conn_window = conn_cap - pin_bytes as u32;
        let mut total_active_received = 0usize;
        for _ in 0..rounds {
            assert!(
                peer_conn_window >= chunk_bytes as u32,
                "shared connection window deadlocked: peer_conn_window={peer_conn_window} < {chunk_bytes}"
            );
            let mut data_wire = BytesMut::new();
            frame::encode_data(active, &vec![b'a'; chunk_bytes], false, &mut data_wire);
            peer_conn_window -= chunk_bytes as u32;
            conn.feed_bytes(&data_wire, t0);
            for ev in drain_events(&mut conn) {
                if let ClientEvent::ResponseData {
                    stream_id, data, ..
                } = ev
                    && stream_id == active
                {
                    total_active_received += data.len();
                }
            }
            conn.release_recv_capacity(active, chunk_bytes as u32, t0);
            let out = take_outgoing(&mut conn);
            let mut pos = 0usize;
            while pos + 9 <= out.len() {
                let hdr = FrameHeader::parse(out[pos..pos + 9].try_into().unwrap());
                if hdr.frame_type == TYPE_WINDOW_UPDATE && hdr.stream_id == 0 {
                    let inc = u32::from_be_bytes(out[pos + 9..pos + 13].try_into().unwrap())
                        & 0x7fff_ffff;
                    peer_conn_window += inc;
                }
                pos += 9 + hdr.length as usize;
            }
        }
        assert!(!conn.is_terminated());
        assert_eq!(total_active_received, chunk_bytes * rounds);
    }

    // 3. Proactive flush_if_low when a sibling stream consumes the rest of the
    //    connection window after another stream already released unreleased credit.
    let cfg = Http2Config::new()
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let s1 = conn.open_stream(&mk_get("/s1"), true, None, t0).unwrap();
    let s3 = conn.open_stream(&mk_get("/s3"), true, None, t0).unwrap();
    let s5 = conn.open_stream(&mk_get("/s5"), true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    let mut wire = BytesMut::new();
    for sid in [s1, s3, s5] {
        frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    }
    // s1 pins 50,000 bytes (remaining = 15,535).
    for n in [16_384, 16_384, 16_384, 848] {
        frame::encode_data(s1, &vec![b'1'; n], false, &mut wire);
    }
    // s3 receives and releases 7,000 bytes (remaining = 8,535, unreleased = 7,000 -> held).
    frame::encode_data(s3, &vec![b'3'; 7_000], false, &mut wire);
    conn.feed_bytes(&wire, t0);
    conn.release_recv_capacity(s3, 7_000, t0);
    assert!(
        parse_wire_headers(&take_outgoing(&mut conn)).is_empty(),
        "7,000 < remaining 8,535 should still batch before s5 arrives"
    );

    // s5 receives 8,535 bytes (remaining drops to 0) and pauses without releasing.
    // handle_data MUST immediately flush the 7,000 bytes already released by s3!
    let mut wire_s5 = BytesMut::new();
    frame::encode_data(s5, &vec![b'5'; 8_535], false, &mut wire_s5);
    conn.feed_bytes(&wire_s5, t0);
    let out = take_outgoing(&mut conn);
    let mut flushed_conn_wu = 0u32;
    let mut pos = 0usize;
    while pos + 9 <= out.len() {
        let hdr = FrameHeader::parse(out[pos..pos + 9].try_into().unwrap());
        if hdr.frame_type == TYPE_WINDOW_UPDATE && hdr.stream_id == 0 {
            flushed_conn_wu +=
                u32::from_be_bytes(out[pos + 9..pos + 13].try_into().unwrap()) & 0x7fff_ffff;
        }
        pos += 9 + hdr.length as usize;
    }
    assert_eq!(flushed_conn_wu, 7_000);
}

#[test]
fn bdp_estimator_resets_bytes_ignores_zero_rtt_and_tracks_consumption_with_headroom() {
    let t0 = MonoTime::ZERO;

    // 1. bytes_since_ping resets on matched ACK and on stale ping abandonment.
    let mut bdp = BdpEstimator::new(true, 65_535, t0);
    let t1 = after(t0, Duration::from_millis(150));
    let p1 = bdp.record_data(30_000, t1).expect("first BDP ping");
    assert_eq!(
        bdp.record_data(100_000, after(t1, Duration::from_millis(5))),
        None
    );
    assert_eq!(
        bdp.on_ping_ack(p1, after(t1, Duration::from_millis(20))),
        BdpPingAck::WindowIncreased(200_000)
    );
    // Tiny post-ACK consumption must NOT inherit pre-ACK bytes_since_ping.
    let t2 = after(t1, Duration::from_millis(200));
    assert_eq!(bdp.record_data(1_000, t2), None);

    // Trigger second ping, accumulate bytes, expire stale after 6s, then feed tiny chunk.
    let p2 = bdp.record_data(80_000, t2).expect("second BDP ping");
    assert_eq!(
        bdp.record_data(150_000, after(t2, Duration::from_millis(10))),
        None
    );
    let t_stale = after(t2, Duration::from_secs(6));
    assert_eq!(
        bdp.record_data(1_000, t_stale),
        None,
        "stale ping abandonment must reset bytes_since_ping"
    );
    assert_eq!(bdp.on_ping_ack(p2, t_stale), BdpPingAck::NotMatched);

    // 2. Zero sample_rtt must not poison smoothed_rtt (neither initial None nor existing Some).
    let mut bdp_zero = BdpEstimator::new(true, 65_535, t0);
    let t1 = after(t0, Duration::from_millis(150));
    let pz1 = bdp_zero
        .record_data(30_000, t1)
        .expect("ping before 0ns ack");
    let _ = bdp_zero.record_data(100_000, t1);
    assert_eq!(bdp_zero.on_ping_ack(pz1, t1), BdpPingAck::MatchedNoChange);

    // Next non-zero RTT sample MUST still grow the window cleanly.
    let t2 = after(t1, Duration::from_millis(150));
    let pz2 = bdp_zero
        .record_data(30_000, t2)
        .expect("ping after 0ns ack");
    let _ = bdp_zero.record_data(100_000, after(t2, Duration::from_millis(5)));
    assert_eq!(
        bdp_zero.on_ping_ack(pz2, after(t2, Duration::from_millis(20))),
        BdpPingAck::WindowIncreased(200_000)
    );

    // Existing non-zero smoothed_rtt (20ms) is preserved across a 0ns sample.
    let t3 = after(t2, Duration::from_millis(150));
    let pz3 = bdp_zero
        .record_data(80_000, t3)
        .expect("ping for 0ns preservation check");
    let _ = bdp_zero.record_data(200_000, t3);
    assert_eq!(bdp_zero.on_ping_ack(pz3, t3), BdpPingAck::MatchedNoChange);
    let t4 = after(t3, Duration::from_millis(150));
    let pz4 = bdp_zero
        .record_data(80_000, t4)
        .expect("ping after 0ns preservation");
    let _ = bdp_zero.record_data(200_000, after(t4, Duration::from_millis(10)));
    // With smoothed_rtt intact at 20ms and sample_rtt = 20ms, BDP*2 = 400_000.
    assert_eq!(
        bdp_zero.on_ping_ack(pz4, after(t4, Duration::from_millis(20))),
        BdpPingAck::WindowIncreased(400_000)
    );

    // 3. Consumption-driven BDP & 2:1 connection/stream window headroom.
    let cfg = Http2Config::new()
        .adaptive_window(true)
        .initial_connection_window_size(65_535)
        .initial_stream_window_size(65_535);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    let _ = take_outgoing(&mut conn);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://bdp-consume.example/data")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&req, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    for _ in 0..3 {
        frame::encode_data(sid, &[b'x'; 16_384], false, &mut wire);
    }
    let t1 = after(t0, Duration::from_millis(200));
    conn.feed_bytes(&wire, t1);
    assert!(
        parse_wire_headers(&take_outgoing(&mut conn))
            .iter()
            .all(|h| h.frame_type != TYPE_PING),
        "wire arrival without consumption must not emit a BDP probe PING"
    );

    // Discarded bytes (e.g. padding or dropped unread body) must also not drive BDP.
    conn.release_discarded_recv_capacity(sid, 16_384);
    assert!(
        parse_wire_headers(&take_outgoing(&mut conn))
            .iter()
            .all(|h| h.frame_type != TYPE_PING),
        "discarded receive capacity must not emit a BDP probe PING"
    );

    // Application consumption DOES emit the BDP probe PING.
    conn.release_recv_capacity(sid, 32_768, t1);
    let out = take_outgoing(&mut conn);
    let mut ping_payload = None;
    let mut pos = 0usize;
    while pos + 9 <= out.len() {
        let hdr = FrameHeader::parse(out[pos..pos + 9].try_into().unwrap());
        if hdr.frame_type == TYPE_PING && hdr.flags == 0 && hdr.length == 8 {
            let mut p = [0u8; 8];
            p.copy_from_slice(&out[pos + 9..pos + 17]);
            ping_payload = Some(p);
        }
        pos += 9 + hdr.length as usize;
    }
    let ping_payload = ping_payload.expect("application consumption must emit BDP PING");

    // Consume 49,152 bytes during RTT -> new_window = 98,304, conn_target = 196,608 (2:1 headroom).
    let mut wire2 = BytesMut::new();
    for _ in 0..3 {
        frame::encode_data(sid, &[b'y'; 16_384], false, &mut wire2);
    }
    conn.feed_bytes(&wire2, after(t1, Duration::from_millis(10)));
    conn.release_recv_capacity(sid, 49_152, after(t1, Duration::from_millis(10)));
    let _ = take_outgoing(&mut conn);

    let mut ack = BytesMut::new();
    frame::encode_ping(true, ping_payload, &mut ack);
    conn.feed_bytes(&ack, after(t1, Duration::from_millis(25)));
    let out_growth = take_outgoing(&mut conn);

    let mut conn_wu = 0u32;
    let mut new_stream_win = None;
    let mut pos = 0usize;
    while pos + 9 <= out_growth.len() {
        let hdr = FrameHeader::parse(out_growth[pos..pos + 9].try_into().unwrap());
        let body = &out_growth[pos + 9..pos + 9 + hdr.length as usize];
        if hdr.frame_type == TYPE_WINDOW_UPDATE && hdr.stream_id == 0 {
            conn_wu += u32::from_be_bytes(body[..4].try_into().unwrap()) & 0x7fff_ffff;
        } else if hdr.frame_type == TYPE_SETTINGS && hdr.flags == 0 {
            for entry in body.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([entry[0], entry[1]]);
                let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                if id == SETTINGS_INITIAL_WINDOW_SIZE {
                    new_stream_win = Some(val);
                }
            }
        }
        pos += 9 + hdr.length as usize;
    }
    assert_eq!(new_stream_win, Some(98_304));
    // Connection target jumped from 65,535 to 2 * 98,304 = 196,608 (2:1 headroom).
    assert_eq!(conn_wu, 196_608 - 65_535);
}

#[test]
fn outgoing_data_caps_frame_size_to_high_water_under_large_peer_max_frame_size() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let _ = take_outgoing(&mut conn);

    // Peer advertises a 1 MiB max frame size and large send windows.
    let mut peer_init = BytesMut::new();
    frame::encode_settings(
        &[
            (SETTINGS_MAX_FRAME_SIZE, 1024 * 1024),
            (SETTINGS_INITIAL_WINDOW_SIZE, 1024 * 1024),
        ],
        &mut peer_init,
    );
    frame::encode_window_update(0, 1024 * 1024, &mut peer_init);
    conn.feed_bytes(&peer_init, t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let post = Request::builder()
        .method(Method::POST)
        .uri("https://large-frame.example/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&post, false, None, t0).unwrap();
    let s3 = conn.open_stream(&post, false, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    // Queue 256 KiB on s1 and 8 KiB on s3, then flush once.
    conn.queue_data(s1, Bytes::from(vec![b'1'; 256 * 1024]), true)
        .unwrap();
    conn.queue_data(s3, Bytes::from(vec![b'3'; 8 * 1024]), true)
        .unwrap();
    conn.flush_queued_data();

    let first_batch = take_outgoing(&mut conn);
    let first_headers = parse_wire_headers(&first_batch);
    assert!(
        first_headers
            .iter()
            .filter(|h| h.frame_type == TYPE_DATA)
            .all(|h| h.length <= 64 * 1024),
        "outgoing DATA frame exceeded 64 KiB high-water cap: {first_headers:?}"
    );
    assert_eq!(
        first_headers
            .iter()
            .find(|h| h.frame_type == TYPE_DATA && h.stream_id == s1)
            .map(|h| h.length),
        Some(64 * 1024)
    );

    // After draining the first batch, s3's 8 KiB frame is sent right away
    // instead of waiting behind all 256 KiB of s1.
    let second_batch = take_outgoing(&mut conn);
    let second_headers = parse_wire_headers(&second_batch);
    assert_eq!(
        second_headers
            .first()
            .map(|h| (h.frame_type, h.stream_id, h.length)),
        Some((TYPE_DATA, s3, 8 * 1024)),
        "sibling stream s3 should interleave immediately after s1's 64 KiB slice: {second_headers:?}"
    );
}

#[test]
fn small_peer_initial_window_and_recently_reset_window_updates_avoid_false_calm() {
    let t0 = MonoTime::ZERO;
    let post = Request::builder()
        .method(Method::POST)
        .uri("https://small-window.example/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. Conformant peer with SETTINGS_INITIAL_WINDOW_SIZE = 1000 replenishing
    //    both stream and connection windows in paired 500-byte increments must
    //    complete > 64 updates without ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let _ = take_outgoing(&mut conn);
    let mut peer_init = BytesMut::new();
    frame::encode_settings(&[(SETTINGS_INITIAL_WINDOW_SIZE, 1_000)], &mut peer_init);
    conn.feed_bytes(&peer_init, t0);
    let _ = take_outgoing(&mut conn);

    let s1 = conn.open_stream(&post, false, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    let total_upload = 45_000usize;
    conn.send_data(s1, Bytes::from(vec![b'w'; total_upload]), true);
    let mut sent_payload = 0usize;
    let count_data = |wire: &[u8]| -> usize {
        parse_wire_headers(wire)
            .into_iter()
            .filter(|h| h.frame_type == TYPE_DATA && h.stream_id == s1)
            .map(|h| h.length as usize)
            .sum()
    };
    sent_payload += count_data(&take_outgoing(&mut conn));
    for _ in 0..90 {
        if sent_payload >= total_upload {
            break;
        }
        let mut wu = BytesMut::new();
        frame::encode_window_update(0, 500, &mut wu);
        frame::encode_window_update(s1, 500, &mut wu);
        conn.feed_bytes(&wu, t0);
        sent_payload += count_data(&take_outgoing(&mut conn));
    }
    assert!(!conn.is_terminated());
    assert_eq!(sent_payload, total_upload);

    // 1b. 65 concurrent 1,000-byte END_STREAM POSTs against a small-window peer
    //     (SETTINGS_INITIAL_WINDOW_SIZE = 1000) where the peer sends only
    //     connection WINDOW_UPDATE(0, 500) frames must also succeed without
    //     tripping ENHANCE_YOUR_CALM.
    let mut conn_multi = ClientConnection::new(LocalSettings::default(), t0);
    let _ = take_outgoing(&mut conn_multi);
    conn_multi.feed_bytes(
        &server_settings_frame(&[
            (SETTINGS_INITIAL_WINDOW_SIZE, 1_000),
            (SETTINGS_MAX_CONCURRENT_STREAMS, 128),
        ]),
        t0,
    );
    let _ = take_outgoing(&mut conn_multi);
    for _ in 0..65 {
        let sid = conn_multi.open_stream(&post, false, None, t0).unwrap();
        conn_multi.send_data(sid, Bytes::from(vec![b'm'; 1_000]), true);
    }
    let _ = take_outgoing(&mut conn_multi);
    let mut conn_wus = BytesMut::new();
    for _ in 0..130 {
        frame::encode_window_update(0, 500, &mut conn_wus);
    }
    conn_multi.feed_bytes(&conn_wus, t0);
    assert!(
        !conn_multi.is_terminated(),
        "concurrent small-window POSTs replenished by WINDOW_UPDATE(0, 500) must succeed"
    );

    // 2. Peer shrinking SETTINGS_INITIAL_WINDOW_SIZE to 2 after a 65,535-byte
    //    or 1,000-byte burst cannot abuse the send-time floor for 1-byte floods.
    for (initial_win, burst_len) in [(65_535u32, 65_535usize), (1_000u32, 1_000usize)] {
        let mut conn2 = ClientConnection::new(LocalSettings::default(), t0);
        let _ = take_outgoing(&mut conn2);
        conn2.feed_bytes(
            &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, initial_win)]),
            t0,
        );
        let _ = take_outgoing(&mut conn2);
        let sid = conn2.open_stream(&post, false, None, t0).unwrap();
        conn2.send_data(sid, Bytes::from(vec![b'a'; burst_len]), false);
        let _ = take_outgoing(&mut conn2);

        conn2.feed_bytes(
            &server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 2)]),
            t0,
        );
        let _ = take_outgoing(&mut conn2);
        let mut flood = BytesMut::new();
        for _ in 0..70 {
            frame::encode_window_update(sid, 1, &mut flood);
        }
        conn2.feed_bytes(&flood, t0);
        assert!(conn2.is_terminated());
        assert!(drain_events(&mut conn2).iter().any(|ev| matches!(
            ev,
            ClientEvent::ConnectionTerminated {
                fault: Some(ConnectionFault::LocalProtocol {
                    reason: Reason::EnhanceYourCalm,
                    ..
                })
            }
        )));
    }

    // 3. Cancelling 70 concurrent uploading streams tolerates in-flight stream
    //    WINDOW_UPDATEs without tripping ENHANCE_YOUR_CALM, while >4 late
    //    WINDOW_UPDATEs on a single reset stream still terminate the connection.
    let cfg = Http2Config::new().max_concurrent_reset_streams(128);
    let mut conn3 = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    let _ = take_outgoing(&mut conn3);
    conn3.feed_bytes(
        &server_settings_frame(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 128)]),
        t0,
    );
    let _ = take_outgoing(&mut conn3);

    let mut reset_ids = Vec::with_capacity(70);
    for _ in 0..70 {
        let id = conn3.open_stream(&post, false, None, t0).unwrap();
        conn3.reset_stream(id, Reason::Cancel, t0);
        reset_ids.push(id);
    }
    let _ = take_outgoing(&mut conn3);

    let mut late_wus = BytesMut::new();
    for &id in &reset_ids {
        frame::encode_window_update(id, 16_384, &mut late_wus);
    }
    conn3.feed_bytes(&late_wus, t0);
    assert!(
        !conn3.is_terminated(),
        "one late WINDOW_UPDATE per locally reset stream must be tolerated"
    );

    // 4 more on the first reset stream (total 5 > MAX_WINDOW_UPDATES_PER_RESET_STREAM = 4)
    // must fail with ENHANCE_YOUR_CALM.
    let mut excess = BytesMut::new();
    for _ in 0..4 {
        frame::encode_window_update(reset_ids[0], 16_384, &mut excess);
    }
    conn3.feed_bytes(&excess, t0);
    assert!(conn3.is_terminated());
    assert!(drain_events(&mut conn3).iter().any(|ev| matches!(
        ev,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));
}

#[test]
fn rst_stream_refused_stream_is_unprocessed_only_before_any_response_headers() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    let post = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/submit")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s_unprocessed = conn.open_stream(&post, true, None, t0).unwrap();
    let s_after_1xx = conn.open_stream(&post, true, None, t0).unwrap();
    let s_after_200 = conn.open_stream(&post, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    let h100 = encode_response_block(&[(b":status", b"100")]);
    let h200 = encode_response_block(&[(b":status", b"200")]);
    let mut wire = BytesMut::new();
    frame::encode_rst_stream(s_unprocessed, Reason::RefusedStream, &mut wire);
    frame::encode_headers_block(s_after_1xx, &h100, false, 16_384, &mut wire);
    frame::encode_rst_stream(s_after_1xx, Reason::RefusedStream, &mut wire);
    frame::encode_headers_block(s_after_200, &h200, false, 16_384, &mut wire);
    frame::encode_rst_stream(s_after_200, Reason::RefusedStream, &mut wire);
    conn.feed_bytes(&wire, t0);

    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::UnprocessedRefusedStream,
        } if *stream_id == s_unprocessed
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::RemoteReset { error_code },
        } if *stream_id == s_after_1xx && *error_code == Reason::RefusedStream.code()
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::RemoteReset { error_code },
        } if *stream_id == s_after_200 && *error_code == Reason::RefusedStream.code()
    )));
}

//= references/rfc/rfc9113.txt#section-5.1
//= type=test
//# In this
//# state, a receiver can ignore WINDOW_UPDATE frames, which might
//# arrive for a short period after a frame with the END_STREAM flag
//# set is sent.
#[test]
fn half_closed_local_window_update_avoids_settings_desync_and_blocks_floods() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    // Pipeline GET (half-closed local immediately) BEFORE server's initial SETTINGS.
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/pipelined")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    // Server advertises INITIAL_WINDOW_SIZE=0 (skipped on half-closed local stream)
    // and sends a valid in-flight WINDOW_UPDATE(sid, 2^31-1) + 200 OK.
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&server_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0)]));
    frame::encode_window_update(sid, 0x7fff_ffff, &mut wire);
    let h200 = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(sid, &h200, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            end_stream: true,
            ..
        } if *stream_id == sid && response.status() == StatusCode::OK
    )));

    // Flooding WINDOW_UPDATE frames on a half-closed (local) stream still trips ENHANCE_YOUR_CALM.
    let s2 = conn.open_stream(&get, true, None, t0).unwrap();
    let mut flood = BytesMut::new();
    for _ in 0..70 {
        frame::encode_window_update(s2, 1024, &mut flood);
    }
    conn.feed_bytes(&flood, t0);
    assert!(conn.is_terminated());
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
fn leaky_bucket_non_productive_and_tiny_data_flood_guards_resist_bypass_without_false_positives() {
    let t0 = MonoTime::ZERO;
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/stream")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let h200 = encode_response_block(&[(b":status", b"200")]);

    // 1. Interleaving 63 PRIORITY frames with a 1-byte DATA frame must NOT reset
    //    `non_productive_frames` to 0: the next pair fails with ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&get, true, None, t0).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, false, 16_384, &mut wire);
    for _ in 0..63 {
        wire.extend_from_slice(&[0, 0, 5, TYPE_PRIORITY, 0, 0, 0, 0, 1, 0, 0, 0, 0, 16]);
    }
    frame::encode_data(sid, b"x", false, &mut wire);
    for _ in 0..2 {
        wire.extend_from_slice(&[0, 0, 5, TYPE_PRIORITY, 0, 0, 0, 0, 1, 0, 0, 0, 0, 16]);
    }
    conn.feed_bytes(&wire, t0);
    assert!(conn.is_terminated());
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 2. Pure sustained 1-byte non-END_STREAM DATA flood in 0 ms on an unconstrained
    //    HTTP response fails with ENHANCE_YOUR_CALM once burst (256) + budget (64) exhaust.
    let mut conn2 = ClientConnection::new(LocalSettings::default(), t0);
    conn2.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn2.open_stream(&get, true, None, t0).unwrap();
    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    for _ in 0..325 {
        frame::encode_data(s1, b"a", false, &mut wire);
    }
    conn2.feed_bytes(&wire, t0);
    assert!(conn2.is_terminated());
    assert!(drain_events(&mut conn2).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 3. Legitimate time-paced SSE stream (400 x 16-byte events at 10 ms intervals = 100/s)
    //    must succeed without false positives.
    let mut conn3 = ClientConnection::new(LocalSettings::default(), t0);
    conn3.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn3.open_stream(&get, true, None, t0).unwrap();
    let mut hdr = BytesMut::new();
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut hdr);
    conn3.feed_bytes(&hdr, t0);
    for i in 0u64..400 {
        let mut chunk = BytesMut::new();
        frame::encode_data(s1, b"data: hello\n\n   ", false, &mut chunk);
        conn3.feed_bytes(&chunk, after(t0, Duration::from_millis((i + 1) * 10)));
        assert!(!conn3.is_terminated(), "SSE event {i} must not fail");
    }

    // 4. Interactive CONNECT tunnel sending 400 x 1-byte DATA frames in 0 ms must succeed.
    let mut conn4 = ClientConnection::new(LocalSettings::default(), t0);
    conn4.feed_bytes(&server_settings_frame(&[]), t0);
    let connect = Request::builder()
        .method(Method::CONNECT)
        .uri("tunnel.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sc = conn4.open_stream(&connect, false, None, t0).unwrap();
    let mut tunnel_wire = BytesMut::new();
    frame::encode_headers_block(sc, &h200, false, 16_384, &mut tunnel_wire);
    for _ in 0..400 {
        frame::encode_data(sc, b"k", false, &mut tunnel_wire);
    }
    conn4.feed_bytes(&tunnel_wire, t0);
    assert!(
        !conn4.is_terminated(),
        "CONNECT tunnel must allow many small DATA frames"
    );

    // 5. Window-constrained stream (initial_stream_window_size = 64 < 128) sending
    //    400 x 32-byte chunks as capacity is released must succeed.
    let tight_cfg = Http2Config::new().initial_stream_window_size(64);
    let mut conn5 = ClientConnection::new(LocalSettings::from_config(Some(&tight_cfg)), t0);
    conn5.feed_bytes(&server_settings_frame(&[]), t0);
    let st = conn5.open_stream(&get, true, None, t0).unwrap();
    let mut hdr = BytesMut::new();
    frame::encode_headers_block(st, &h200, false, 16_384, &mut hdr);
    conn5.feed_bytes(&hdr, t0);
    for i in 0..400 {
        let mut chunk = BytesMut::new();
        frame::encode_data(st, &[b'w'; 32], false, &mut chunk);
        conn5.feed_bytes(&chunk, t0);
        conn5.release_recv_capacity(st, 32, t0);
        assert!(
            !conn5.is_terminated(),
            "window-constrained chunk {i} must not trip tiny DATA guard"
        );
    }
}

#[test]
fn ping_and_settings_flood_guards_block_writable_socket_floods_and_oversized_settings() {
    let t0 = MonoTime::ZERO;

    // 1. Initial server SETTINGS frame with 65 entries (> 64) fails with ENHANCE_YOUR_CALM.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    let oversized: Vec<(u16, u32)> = (0..65u16).map(|i| (0x1000 + i, u32::from(i))).collect();
    conn.feed_bytes(&server_settings_frame(&oversized), t0);
    assert!(conn.is_terminated());
    assert!(matches!(
        conn.preface_state(),
        PrefaceState::Invalid {
            reason: Reason::EnhanceYourCalm,
            ..
        }
    ));

    // 2. PING(ack=false) flood on a fully writable socket (draining out_buf after
    //    every single frame so pending_control_watermarks stays 0) fails after burst (64).
    let mut conn2 = ClientConnection::new(LocalSettings::default(), t0);
    conn2.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn2);
    let _ = drain_events(&mut conn2);
    for i in 0u64..65 {
        let mut ping = BytesMut::new();
        frame::encode_ping(false, i.to_be_bytes(), &mut ping);
        conn2.feed_bytes(&ping, t0);
        let _ = take_outgoing(&mut conn2);
    }
    assert!(conn2.is_terminated());
    assert!(drain_events(&mut conn2).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 3. Post-preface SETTINGS(ack=false) flood on a fully writable socket fails after burst (64).
    let mut conn3 = ClientConnection::new(LocalSettings::default(), t0);
    conn3.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn3);
    let _ = drain_events(&mut conn3);
    for i in 0u32..65 {
        let settings = server_settings_frame(&[(SETTINGS_MAX_CONCURRENT_STREAMS, 100 + i)]);
        conn3.feed_bytes(&settings, t0);
        let _ = take_outgoing(&mut conn3);
    }
    assert!(conn3.is_terminated());
    assert!(drain_events(&mut conn3).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));

    // 4. Time-spaced post-preface empty SETTINGS frames (50 ms apart, passing
    //    rate budget) still exhaust non_productive_frames and fail with ENHANCE_YOUR_CALM.
    let mut conn4 = ClientConnection::new(LocalSettings::default(), t0);
    conn4.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn4);
    let _ = drain_events(&mut conn4);
    for i in 0u64..65 {
        let empty = server_settings_frame(&[]);
        conn4.feed_bytes(&empty, after(t0, Duration::from_millis((i + 1) * 50)));
        let _ = take_outgoing(&mut conn4);
    }
    assert!(conn4.is_terminated());
    assert!(drain_events(&mut conn4).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::EnhanceYourCalm,
                ..
            })
        }
    )));
}

//= references/rfc/rfc8441.txt#section-3
//= type=test
//# Upon receipt of SETTINGS_ENABLE_CONNECT_PROTOCOL with a value of 1, a
//# client MAY use the Extended CONNECT as defined in this document when
//# creating new streams.
#[test]
fn extended_connect_open_stream_requires_peer_enable_connect_protocol_setting() {
    let t0 = MonoTime::ZERO;
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri("https://example.com/ws")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(Protocol::from_static("websocket"));

    // Pending (before initial server SETTINGS) -> rejected with Unsupported.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    assert!(matches!(
        conn.open_stream(&req, false, None, t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::Unsupported(_)
        ))
    ));

    // Disabled (initial server SETTINGS omitted ENABLE_CONNECT_PROTOCOL) -> rejected.
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    assert!(matches!(
        conn.open_stream(&req, false, None, t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::Unsupported(_)
        ))
    ));

    // Enabled (SETTINGS_ENABLE_CONNECT_PROTOCOL = 1) -> accepted.
    conn.feed_bytes(
        &server_settings_frame(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)]),
        t0,
    );
    assert_eq!(conn.open_stream(&req, false, None, t0), Ok(1));
}

#[test]
fn incoming_response_trailers_reject_forbidden_fields_while_preserving_hpack_sync() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/trailers")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let s1 = conn.open_stream(&get, true, None, t0).unwrap();
    let s3 = conn.open_stream(&get, true, None, t0).unwrap();
    let s5 = conn.open_stream(&get, true, None, t0).unwrap();
    let _ = drain_events(&mut conn);

    // Direct decoder check across forbidden vs response-allowed trailer names.
    for forbidden in [
        &b"content-length"[..],
        b"set-cookie",
        b"cache-control",
        b"location",
        b"trailer",
        b"authorization",
        b"cookie",
        b"host",
        b"www-authenticate",
    ] {
        let block = encode_response_block(&[(forbidden, b"1")]);
        assert!(
            matches!(
                decode_response_trailers(&mut Decoder::default(), &block, 16_384),
                Err(HeaderBlockRejection::Malformed(_))
            ),
            "forbidden response trailer `{}` must be rejected",
            String::from_utf8_lossy(forbidden)
        );
    }
    let allowed_block = encode_response_block(&[
        (b"etag", b"\"v1\""),
        (b"accept-ranges", b"bytes"),
        (b"grpc-status", b"0"),
    ]);
    let allowed = decode_response_trailers(&mut Decoder::default(), &allowed_block, 16_384)
        .expect("response-permitted trailers must decode");
    assert_eq!(allowed.get("etag").unwrap(), "\"v1\"");
    assert_eq!(allowed.get("grpc-status").unwrap(), "0");

    // On a live connection, a forbidden trailer rejects only stream s1 with
    // PROTOCOL_ERROR while keeping HPACK dynamic table synchronized for s3.
    let mut server_enc = Encoder::default();
    let mut h_s1 = Vec::new();
    server_enc.begin_block(&mut h_s1);
    server_enc.encode_field(b":status", b"200", Indexing::Incremental, &mut h_s1);

    let mut bad_tr = Vec::new();
    server_enc.begin_block(&mut bad_tr);
    server_enc.encode_field(b"set-cookie", b"a=b", Indexing::Incremental, &mut bad_tr);
    server_enc.encode_field(
        b"x-synced-after-bad-trailer",
        b"synced-val",
        Indexing::Incremental,
        &mut bad_tr,
    );

    let mut h_s3 = Vec::new();
    server_enc.begin_block(&mut h_s3);
    server_enc.encode_field(b":status", b"200", Indexing::Incremental, &mut h_s3);
    server_enc.encode_field(
        b"x-synced-after-bad-trailer",
        b"synced-val",
        Indexing::Incremental,
        &mut h_s3,
    );

    let mut h_s5 = Vec::new();
    server_enc.begin_block(&mut h_s5);
    server_enc.encode_field(b":status", b"200", Indexing::Incremental, &mut h_s5);
    let mut ok_tr = Vec::new();
    server_enc.begin_block(&mut ok_tr);
    server_enc.encode_field(b"etag", b"\"ok\"", Indexing::Incremental, &mut ok_tr);

    let mut wire = BytesMut::new();
    frame::encode_headers_block(s1, &h_s1, false, 16_384, &mut wire);
    frame::encode_headers_block(s1, &bad_tr, true, 16_384, &mut wire);
    frame::encode_headers_block(s3, &h_s3, true, 16_384, &mut wire);
    frame::encode_headers_block(s5, &h_s5, false, 16_384, &mut wire);
    frame::encode_headers_block(s5, &ok_tr, true, 16_384, &mut wire);
    conn.feed_bytes(&wire, t0);

    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        } if *stream_id == s1
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            ..
        } if *stream_id == s3
            && response.headers().get("x-synced-after-bad-trailer")
                == Some(&HeaderValue::from_static("synced-val"))
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseTrailers {
            stream_id,
            trailers,
        } if *stream_id == s5 && trailers.get("etag") == Some(&HeaderValue::from_static("\"ok\""))
    )));
}

#[test]
fn outgoing_request_content_length_validation_and_streaming_body_enforcement() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn);

    // 1. Invalid, comma-separated, overflow, duplicate, or conflicting Content-Length rejected.
    for bad_values in [
        vec!["abc"],
        vec!["-5"],
        vec!["+5"],
        vec!["5, 5"],
        vec!["9999999999999999999999999"],
        vec!["5", "5"],
        vec!["05", "5"],
        vec!["5", "10"],
    ] {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("https://example.com/upload")
            .version(Version::HTTP_2);
        for val in bad_values {
            builder = builder.header("content-length", val);
        }
        let req = builder.body(()).unwrap();
        assert!(matches!(
            conn.open_stream(&req, false, None, t0),
            Err(OpenStreamRejection::InvalidRequest(
                AioductError::InvalidHeader(_)
            ))
        ));
    }

    // 2. CONNECT also rejects duplicate Content-Length: 0 headers (RFC 9110 §5.3 / §8.6).
    let mut dup_connect_cl = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    dup_connect_cl
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("0"));
    dup_connect_cl
        .headers_mut()
        .append(CONTENT_LENGTH, HeaderValue::from_static("0"));
    assert!(matches!(
        conn.open_stream(&dup_connect_cl, false, None, t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::InvalidHeader(_)
        ))
    ));

    // 3. Mismatch against exact_body_len or non-zero CL on end_stream=true rejected.
    let mismatch_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .header("content-length", "10")
        .body(())
        .unwrap();
    assert!(matches!(
        conn.open_stream(&mismatch_req, false, Some(5), t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::InvalidHeader(_)
        ))
    ));
    assert!(matches!(
        conn.open_stream(&mismatch_req, true, None, t0),
        Err(OpenStreamRejection::InvalidRequest(
            AioductError::InvalidHeader(_)
        ))
    ));

    // 4. Connection: content-length strips invalid explicit Content-Length before synthesis.
    let stripped_invalid_cl = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .header("connection", "content-length")
        .header("content-length", "not-a-number")
        .body(())
        .unwrap();
    let mut enc_stripped = Encoder::default();
    let mut out_stripped = Vec::new();
    encode_request_headers(
        &mut enc_stripped,
        &stripped_invalid_cl,
        Some(5),
        None,
        &mut out_stripped,
    )
    .unwrap();
    let mut dec_stripped = Decoder::default();
    let mut stripped_fields = Vec::new();
    dec_stripped
        .decode(&out_stripped, 16_384, |f| stripped_fields.push(f))
        .unwrap();
    let stripped_cls: Vec<&[u8]> = stripped_fields
        .iter()
        .filter(|f| f.name.as_ref() == b"content-length")
        .map(|f| f.value.as_ref())
        .collect();
    assert_eq!(stripped_cls, vec![&b"5"[..]]);

    // 5. Single valid Content-Length matching exact_body_len succeeds and emits one line.
    let single_ok = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .header("content-length", "5")
        .body(())
        .unwrap();
    let s_single = conn.open_stream(&single_ok, false, Some(5), t0).unwrap();
    assert!(
        conn.queue_data(s_single, Bytes::from_static(b"hello"), true)
            .is_ok()
    );

    // 6. Streaming body with explicit Content-Length: 5 enforces overflow and early end.
    let stream_req = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/stream-cl")
        .version(Version::HTTP_2)
        .header("content-length", "5")
        .body(())
        .unwrap();
    let s_stream = conn.open_stream(&stream_req, false, None, t0).unwrap();
    assert!(
        conn.queue_data(s_stream, Bytes::from_static(b"hel"), false)
            .is_ok()
    );
    // Exceeding Content-Length (3 + 3 > 5) is rejected without mutating byte count.
    assert!(matches!(
        conn.queue_data(s_stream, Bytes::from_static(b"loo"), false),
        Err(AioductError::InvalidHeader(_))
    ));
    // Early END_STREAM (3 + 0 < 5) and early trailers (3 < 5) are rejected.
    assert!(matches!(
        conn.queue_data(s_stream, Bytes::new(), true),
        Err(AioductError::InvalidHeader(_))
    ));
    assert!(matches!(
        conn.queue_trailers(s_stream, HeaderMap::new()),
        Err(AioductError::InvalidHeader(_))
    ));
    // Exact remaining 2 bytes + trailers succeed.
    assert!(
        conn.queue_data(s_stream, Bytes::from_static(b"lo"), false)
            .is_ok()
    );
    assert!(conn.queue_trailers(s_stream, HeaderMap::new()).is_ok());
}

//= references/rfc/rfc9110.txt#section-8.6
//= type=test
//# A server MUST NOT send a Content-Length header field in any response
//# with a status code of 1xx (Informational) or 204 (No Content).
//
//= references/rfc/rfc9110.txt#section-15.3.6
//= type=test
//# Since the 205 status code implies that no additional content will be
//# provided, a server MUST NOT generate content in a 205 response.
#[test]
fn response_content_length_rules_align_with_rfc_for_1xx_204_205_and_2xx_connect() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/rfc-cl")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let connect = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    let s_1xx_cl = conn.open_stream(&get, true, None, t0).unwrap();
    let s_204_cl = conn.open_stream(&get, true, None, t0).unwrap();
    let s_205_cl_nz = conn.open_stream(&get, true, None, t0).unwrap();
    let s_205_data = conn.open_stream(&get, true, None, t0).unwrap();
    let s_205_ok = conn.open_stream(&get, true, None, t0).unwrap();
    let s_205_empty_data = conn.open_stream(&get, true, None, t0).unwrap();
    let s_205_empty_trailers = conn.open_stream(&get, true, None, t0).unwrap();
    let s_304_ok = conn.open_stream(&get, true, None, t0).unwrap();
    let s_304_bad_cl = conn.open_stream(&get, true, None, t0).unwrap();
    let s_connect_200 = conn.open_stream(&connect, false, None, t0).unwrap();
    let s_connect_204 = conn.open_stream(&connect, false, None, t0).unwrap();
    let _ = drain_events(&mut conn);

    let mut wire = BytesMut::new();
    // 103 with Content-Length: 0 -> stream PROTOCOL_ERROR.
    frame::encode_headers_block(
        s_1xx_cl,
        &encode_response_block(&[(b":status", b"103"), (b"content-length", b"0")]),
        false,
        16_384,
        &mut wire,
    );
    // 204 with Content-Length: 0 -> stream PROTOCOL_ERROR.
    frame::encode_headers_block(
        s_204_cl,
        &encode_response_block(&[(b":status", b"204"), (b"content-length", b"0")]),
        true,
        16_384,
        &mut wire,
    );
    // 205 with Content-Length: 1 -> stream PROTOCOL_ERROR.
    frame::encode_headers_block(
        s_205_cl_nz,
        &encode_response_block(&[(b":status", b"205"), (b"content-length", b"1")]),
        true,
        16_384,
        &mut wire,
    );
    // 205 with no Content-Length + non-empty DATA -> stream PROTOCOL_ERROR.
    frame::encode_headers_block(
        s_205_data,
        &encode_response_block(&[(b":status", b"205")]),
        false,
        16_384,
        &mut wire,
    );
    frame::encode_data(s_205_data, b"x", true, &mut wire);
    // 205 with Content-Length: 0 + END_STREAM -> succeeds.
    frame::encode_headers_block(
        s_205_ok,
        &encode_response_block(&[(b":status", b"205"), (b"content-length", b"0")]),
        true,
        16_384,
        &mut wire,
    );
    // 205 with empty DATA(END_STREAM) -> succeeds.
    frame::encode_headers_block(
        s_205_empty_data,
        &encode_response_block(&[(b":status", b"205")]),
        false,
        16_384,
        &mut wire,
    );
    frame::encode_data(s_205_empty_data, b"", true, &mut wire);
    // 205 with trailing empty HEADERS(END_STREAM) -> succeeds.
    frame::encode_headers_block(
        s_205_empty_trailers,
        &encode_response_block(&[(b":status", b"205")]),
        false,
        16_384,
        &mut wire,
    );
    frame::encode_headers_block(s_205_empty_trailers, &[], true, 16_384, &mut wire);
    // 304 Not Modified with valid non-zero Content-Length -> allowed with content_length: None.
    frame::encode_headers_block(
        s_304_ok,
        &encode_response_block(&[(b":status", b"304"), (b"content-length", b"999")]),
        true,
        16_384,
        &mut wire,
    );
    // 304 Not Modified with conflicting Content-Length -> stream PROTOCOL_ERROR.
    frame::encode_headers_block(
        s_304_bad_cl,
        &encode_response_block(&[
            (b":status", b"304"),
            (b"content-length", b"5"),
            (b"content-length", b"9"),
        ]),
        true,
        16_384,
        &mut wire,
    );
    // 200 & 204 to CONNECT with malformed Content-Length -> tunnel succeeds & strips CL.
    frame::encode_headers_block(
        s_connect_200,
        &encode_response_block(&[(b":status", b"200"), (b"content-length", b"invalid")]),
        false,
        16_384,
        &mut wire,
    );
    frame::encode_headers_block(
        s_connect_204,
        &encode_response_block(&[(b":status", b"204"), (b"content-length", b"42")]),
        false,
        16_384,
        &mut wire,
    );
    frame::encode_data(s_connect_204, b"tunnel-bytes", false, &mut wire);

    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    let events = drain_events(&mut conn);
    for bad_sid in [s_1xx_cl, s_204_cl, s_205_cl_nz, s_205_data, s_304_bad_cl] {
        assert!(
            events.iter().any(|e| matches!(
                e,
                ClientEvent::StreamFailed {
                    stream_id,
                    fault: StreamFault::Protocol {
                        reason: Reason::ProtocolError,
                        ..
                    }
                } if *stream_id == bad_sid
            )),
            "expected PROTOCOL_ERROR on stream {bad_sid}"
        );
    }
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            content_length: Some(0),
            end_stream: true,
            ..
        } if *stream_id == s_205_ok && response.status() == StatusCode::RESET_CONTENT
    )));
    for ok_205_sid in [s_205_empty_data, s_205_empty_trailers] {
        assert!(events.iter().any(|e| matches!(
            e,
            ClientEvent::StreamEnded { stream_id } if *stream_id == ok_205_sid
        )));
    }
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseHeaders {
            stream_id,
            response,
            content_length: None,
            end_stream: true,
            ..
        } if *stream_id == s_304_ok
            && response.status() == StatusCode::NOT_MODIFIED
            && response.headers().get(CONTENT_LENGTH) == Some(&HeaderValue::from_static("999"))
    )));
    for tunnel_sid in [s_connect_200, s_connect_204] {
        assert!(events.iter().any(|e| matches!(
            e,
            ClientEvent::ResponseHeaders {
                stream_id,
                response,
                content_length: None,
                is_tunnel: true,
                ..
            } if *stream_id == tunnel_sid
                && !response.headers().contains_key(CONTENT_LENGTH)
        )));
    }
    assert!(events.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseData {
            stream_id,
            data,
            ..
        } if *stream_id == s_connect_204 && data.as_ref() == b"tunnel-bytes"
    )));
}

#[test]
fn http1_origin_form_translation_derives_authority_from_host_header() {
    let req = Request::builder()
        .method(Method::GET)
        .uri("/items?page=2")
        .version(Version::HTTP_11)
        .header("host", "api.example.com:8443")
        .body(())
        .unwrap();
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    encode_request_headers(&mut enc, &req, None, None, &mut block).unwrap();

    let mut dec = Decoder::default();
    let mut fields = Vec::new();
    dec.decode(&block, 16_384, |f| fields.push(f)).unwrap();
    assert_eq!(
        fields
            .iter()
            .find(|f| f.name.as_ref() == b":authority")
            .map(|f| f.value.as_ref()),
        Some(&b"api.example.com:8443"[..])
    );
    assert_eq!(
        fields
            .iter()
            .find(|f| f.name.as_ref() == b":scheme")
            .map(|f| f.value.as_ref()),
        Some(&b"http"[..])
    );
    assert_eq!(
        fields
            .iter()
            .find(|f| f.name.as_ref() == b":path")
            .map(|f| f.value.as_ref()),
        Some(&b"/items?page=2"[..])
    );

    // Asterisk-form `OPTIONS *` omits `:authority` per RFC 9113 §8.3.1 even
    // when a non-empty `Host` header is present (as well as when `Host` is empty).
    for host in ["", "api.example.com:8443"] {
        let opts = Request::builder()
            .method(Method::OPTIONS)
            .uri("*")
            .version(Version::HTTP_11)
            .header("host", host)
            .body(())
            .unwrap();
        let mut opts_block = Vec::new();
        encode_request_headers(&mut enc, &opts, None, None, &mut opts_block).unwrap();
        let mut opts_fields = Vec::new();
        dec.decode(&opts_block, 16_384, |f| opts_fields.push(f))
            .unwrap();
        assert!(
            !opts_fields.iter().any(|f| f.name.as_ref() == b":authority"),
            "OPTIONS * with Host `{host}` must omit :authority"
        );
    }
}

//= references/rfc/rfc9113.txt#section-6.8
//= type=test
//# A GOAWAY frame might not immediately precede closing of the
//# connection; a receiver of a GOAWAY that has no more use for the
//# connection SHOULD still send a GOAWAY frame before terminating the
//# connection.
#[test]
fn clean_remote_goaway_emits_reciprocal_local_goaway() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    let _ = drain_events(&mut conn);
    let mut goaway = BytesMut::new();
    frame::encode_goaway(0, Reason::NoError, &mut goaway);
    conn.feed_bytes(&goaway, t0);
    assert!(conn.is_terminated());
    let out_frames = parse_wire_frames(&take_outgoing(&mut conn));
    assert!(
        out_frames
            .iter()
            .any(|(hdr, payload)| hdr.frame_type == frame::TYPE_GOAWAY
                && hdr.stream_id == 0
                && payload.len() >= 8
                && u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) == 0
                && u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])
                    == Reason::NoError.code()),
        "clean remote GOAWAY close should emit local GOAWAY(0, NO_ERROR): {out_frames:?}"
    );
}

#[test]
fn half_closed_remote_reset_rejects_late_data_with_stream_closed() {
    let t0 = MonoTime::ZERO;
    let post = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let h200 = encode_response_block(&[(b":status", b"200")]);

    // 1. Post-END_STREAM violation on half-closed (remote) stream sends stream
    //    RST_STREAM(STREAM_CLOSED) WITHOUT entering `recently_reset`, so a
    //    second illegal DATA immediately triggers connection STREAM_CLOSED.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&post, false, None, t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut wire = BytesMut::new();
    frame::encode_headers_block(sid, &h200, true, 16_384, &mut wire);
    frame::encode_data(sid, b"illegal-1", false, &mut wire);
    conn.feed_bytes(&wire, t0);
    assert!(!conn.is_terminated());
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::StreamClosed,
                ..
            }
        } if *stream_id == sid
    )));
    let mut wire2 = BytesMut::new();
    frame::encode_data(sid, b"illegal-2", false, &mut wire2);
    conn.feed_bytes(&wire2, t0);
    assert!(conn.is_terminated());
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));

    // 2. Locally resetting a half-closed (remote) stream (uploading after early
    //    complete response) tolerates in-flight WINDOW_UPDATE, but illegal late
    //    DATA (even 0-byte) fails immediately with connection STREAM_CLOSED.
    let mut conn2 = ClientConnection::new(LocalSettings::default(), t0);
    conn2.feed_bytes(&server_settings_frame(&[]), t0);
    let sid2 = conn2.open_stream(&post, false, None, t0).unwrap();
    let _ = drain_events(&mut conn2);
    let mut early_resp = BytesMut::new();
    frame::encode_headers_block(sid2, &h200, true, 16_384, &mut early_resp);
    conn2.feed_bytes(&early_resp, t0);
    conn2.reset_stream(sid2, Reason::Cancel, t0);
    let _ = drain_events(&mut conn2);
    let mut wu_wire = BytesMut::new();
    frame::encode_window_update(sid2, 1024, &mut wu_wire);
    conn2.feed_bytes(&wu_wire, t0);
    assert!(
        !conn2.is_terminated(),
        "in-flight WINDOW_UPDATE after local reset of half-closed (remote) upload must be tolerated"
    );
    let mut illegal_data = BytesMut::new();
    frame::encode_data(sid2, b"", false, &mut illegal_data);
    conn2.feed_bytes(&illegal_data, t0);
    assert!(conn2.is_terminated());
    assert!(drain_events(&mut conn2).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));
}

//= references/rfc/rfc9113.txt#section-8.2.3
//= type=test
//# If there are multiple Cookie header fields after
//# decompression, these MUST be concatenated into a single octet string
//# using the two-octet delimiter of 0x3b, 0x20 (the ASCII string "; ")
//# before being passed into a non-HTTP/2 context, such as an HTTP/1.1
//# connection, or a generic HTTP server application.
#[test]
fn decoded_response_cookie_headers_concatenate_with_semicolon_space() {
    let mut enc = Encoder::default();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut block);
    enc.encode_field(b"cookie", b"a=1", Indexing::Without, &mut block);
    enc.encode_field(b"cookie", b"b=2", Indexing::NeverIndexed, &mut block);
    enc.encode_field(b"cookie", b"c=3", Indexing::Without, &mut block);
    enc.encode_field(b"set-cookie", b"s1=x", Indexing::Without, &mut block);
    enc.encode_field(b"set-cookie", b"s2=y", Indexing::Without, &mut block);
    let decoded = decode_response_headers(&mut Decoder::default(), &block, 16_384, false, false)
        .expect("concatenated cookie headers must decode");
    let cookies: Vec<&HeaderValue> = decoded.headers.get_all(COOKIE).iter().collect();
    assert_eq!(cookies.len(), 1);
    assert_eq!(cookies[0], "a=1; b=2; c=3");
    assert!(cookies[0].is_sensitive());
    assert_eq!(decoded.headers.get_all(SET_COOKIE).iter().count(), 2);
}

#[test]
fn outgoing_connect_strips_zero_content_length_from_wire() {
    // Both standard CONNECT and RFC 8441 Extended CONNECT accept a single
    // explicit `Content-Length: 0` without emitting `content-length` on the
    // wire (RFC 9110 §9.3.6 / §8.6), while still allowing tunnel DATA frames.
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[(0x08, 1)]), t0);
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    let connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("proxy.example:443")
        .version(Version::HTTP_2)
        .header(CONTENT_LENGTH, "0")
        .body(())
        .unwrap();
    let sid1 = conn
        .open_stream(&connect_req, false, None, t0)
        .expect("single Content-Length: 0 on CONNECT must succeed");

    let mut ext_connect_req = Request::builder()
        .method(Method::CONNECT)
        .uri("https://ws.example/chat")
        .version(Version::HTTP_2)
        .header(CONTENT_LENGTH, "0")
        .body(())
        .unwrap();
    ext_connect_req
        .extensions_mut()
        .insert(Protocol::from_static("websocket"));
    let sid3 = conn
        .open_stream(&ext_connect_req, false, None, t0)
        .expect("single Content-Length: 0 on Extended CONNECT must succeed");

    let wire = take_outgoing(&mut conn);
    let frames = parse_wire_frames(&wire);
    let mut decoder = Decoder::default();
    let mut saw_streams = Vec::new();
    for (hdr, payload) in frames {
        if hdr.frame_type == frame::TYPE_HEADERS {
            saw_streams.push(hdr.stream_id);
            let mut decoded_names = Vec::new();
            decoder
                .decode(&payload, 16_384, |field| {
                    decoded_names.push(field.name.to_vec());
                })
                .expect("client CONNECT HEADERS block must decode cleanly");
            assert!(
                !decoded_names.iter().any(|n| n == b"content-length"),
                "CONNECT HEADERS for stream {} must not emit content-length on the wire: {:?}",
                hdr.stream_id,
                decoded_names
            );
        }
    }
    assert_eq!(saw_streams, vec![sid1, sid3]);

    // Tunnel DATA frames still queue cleanly with no Content-Length mismatch.
    let mut h200 = Vec::new();
    let mut enc = Encoder::default();
    enc.begin_block(&mut h200);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut h200);
    let mut resp = BytesMut::new();
    frame::encode_headers_block(sid1, &h200, false, 16_384, &mut resp);
    conn.feed_bytes(&resp, t0);
    let _ = drain_events(&mut conn);
    conn.queue_data(sid1, Bytes::from_static(b"tunnel-bytes"), false)
        .expect("CONNECT tunnel DATA must not conflict with stripped Content-Length: 0");
}

#[test]
fn recently_reset_skips_end_stream_violations_and_keeps_closed_state_after_late_end_stream() {
    let t0 = MonoTime::ZERO;
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://reset-end-stream.example/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. Stream reset caused by a malformed frame carrying `END_STREAM=true`
    //    (e.g. `100 Continue` with `END_STREAM`) must NOT enter `recently_reset`,
    //    so any subsequent DATA fails immediately with connection STREAM_CLOSED.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let sid = conn.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn);

    let mut enc = Encoder::default();
    let mut h100 = Vec::new();
    enc.begin_block(&mut h100);
    enc.encode_field(b":status", b"100", Indexing::Without, &mut h100);
    let mut bad_100 = BytesMut::new();
    frame::encode_headers_block(sid, &h100, true, 16_384, &mut bad_100);
    conn.feed_bytes(&bad_100, t0);
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::StreamFailed {
            stream_id,
            fault: StreamFault::Protocol {
                reason: Reason::ProtocolError,
                ..
            }
        } if *stream_id == sid
    )));

    let mut illegal_data = BytesMut::new();
    frame::encode_data(sid, b"x", false, &mut illegal_data);
    conn.feed_bytes(&illegal_data, t0);
    assert!(conn.is_terminated());
    assert!(drain_events(&mut conn).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));

    // 2. Locally reset stream receiving an in-flight `HEADERS(END_STREAM=true)`
    //    transitions its `recently_reset` record to `RemoteStreamState::Closed`
    //    instead of evicting it: a subsequent in-flight `WINDOW_UPDATE` is still
    //    tolerated, while a subsequent `DATA` frame fails with `STREAM_CLOSED`.
    let mut conn2 = ClientConnection::new(LocalSettings::default(), t0);
    conn2.feed_bytes(&server_settings_frame(&[]), t0);
    let sid2 = conn2.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn2);
    conn2.reset_stream(sid2, Reason::Cancel, t0);
    let _ = drain_events(&mut conn2);

    let mut enc2 = Encoder::default();
    let mut h200 = Vec::new();
    enc2.begin_block(&mut h200);
    enc2.encode_field(b":status", b"200", Indexing::Without, &mut h200);
    let mut late_end_headers = BytesMut::new();
    frame::encode_headers_block(sid2, &h200, true, 16_384, &mut late_end_headers);
    conn2.feed_bytes(&late_end_headers, t0);
    assert!(!conn2.is_terminated());

    let mut late_wu = BytesMut::new();
    frame::encode_window_update(sid2, 512, &mut late_wu);
    conn2.feed_bytes(&late_wu, t0);
    assert!(
        !conn2.is_terminated(),
        "in-flight WINDOW_UPDATE immediately after late END_STREAM on locally reset stream must be tolerated"
    );

    let mut late_data_after_end = BytesMut::new();
    frame::encode_data(sid2, b"x", false, &mut late_data_after_end);
    conn2.feed_bytes(&late_data_after_end, t0);
    assert!(conn2.is_terminated());
    assert!(drain_events(&mut conn2).iter().any(|e| matches!(
        e,
        ClientEvent::ConnectionTerminated {
            fault: Some(ConnectionFault::LocalProtocol {
                reason: Reason::StreamClosed,
                ..
            })
        }
    )));
}

#[test]
fn contiguous_data_coalescing_empty_and_split_in_buf_preserves_events_and_errors() {
    let t0 = MonoTime::ZERO;
    let get = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/coalesce")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();

    // 1. Empty `in_buf` coalescing: unpadded + padded + empty non-end + final
    //    `END_STREAM` DATA frames coalesce into a single `ResponseData` event
    //    while still releasing padding bytes on the receive window.
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn);

    let mut wire = BytesMut::new();
    let h200 = encode_response_block(&[(b":status", b"200"), (b"content-length", b"10")]);
    frame::encode_headers_block(s1, &h200, false, 16_384, &mut wire);
    frame::encode_data(s1, b"abcd", false, &mut wire);
    // Padded DATA frame: pad_len=3, payload="efg", 3 zero pad bytes -> 7 flow-controlled bytes.
    wire.extend_from_slice(&[0, 0, 7, 0x00, 0x08, 0, 0, 0, s1 as u8, 3]);
    wire.extend_from_slice(b"efg");
    wire.extend_from_slice(&[0, 0, 0]);
    frame::encode_data(s1, b"", false, &mut wire);
    frame::encode_data(s1, b"hij", true, &mut wire);

    conn.feed_bytes(&wire, t0);
    let events = drain_events(&mut conn);
    let data_events: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::ResponseData {
                stream_id,
                data,
                end_stream,
            } => Some((*stream_id, data.clone(), *end_stream)),
            _ => None,
        })
        .collect();
    assert_eq!(
        data_events,
        vec![(s1, Bytes::from_static(b"abcdefghij"), true)]
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ClientEvent::StreamEnded { stream_id } if *stream_id == s1))
    );

    // 2. Non-empty `in_buf` split-frame coalescing: split both the frame header
    //    and payload across reads, followed by adjacent same-stream DATA and a
    //    trailing empty `DATA(END_STREAM)` frame in the second read.
    let s2 = conn.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut head_wire = BytesMut::new();
    frame::encode_headers_block(s2, &h200, false, 16_384, &mut head_wire);
    conn.feed_bytes(&head_wire, t0);
    let _ = drain_events(&mut conn);

    let mut burst = BytesMut::new();
    frame::encode_data(s2, b"1234", false, &mut burst);
    frame::encode_data(s2, b"5678", false, &mut burst);
    frame::encode_data(s2, b"90", false, &mut burst);
    frame::encode_data(s2, b"", true, &mut burst);

    // Split mid-header (5 bytes), then mid-payload (6 more bytes -> 2 bytes of "1234"),
    // then deliver the rest of the burst in one read.
    conn.feed_bytes(&burst[..5], t0);
    conn.feed_bytes(&burst[5..11], t0);
    assert!(drain_events(&mut conn).is_empty());
    conn.feed_bytes(&burst[11..], t0);
    let split_events = drain_events(&mut conn);
    let split_data: Vec<_> = split_events
        .iter()
        .filter_map(|e| match e {
            ClientEvent::ResponseData {
                stream_id,
                data,
                end_stream,
            } => Some((*stream_id, data.clone(), *end_stream)),
            _ => None,
        })
        .collect();
    assert_eq!(
        split_data,
        vec![(s2, Bytes::from_static(b"1234567890"), true)]
    );

    // 3. Mid-burst `Content-Length` overflow must emit the preceding valid
    //    coalesced bytes BEFORE `StreamFailed(ProtocolError)`.
    let s3 = conn.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut bad_burst = BytesMut::new();
    let h_cl5 = encode_response_block(&[(b":status", b"200"), (b"content-length", b"5")]);
    frame::encode_headers_block(s3, &h_cl5, false, 16_384, &mut bad_burst);
    frame::encode_data(s3, b"123", false, &mut bad_burst);
    frame::encode_data(s3, b"456", false, &mut bad_burst); // exceeds Content-Length 5
    conn.feed_bytes(&bad_burst, t0);

    let err_events = drain_events(&mut conn);
    let data_pos = err_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ClientEvent::ResponseData {
                    stream_id,
                    data,
                    end_stream: false
                } if *stream_id == s3 && data.as_ref() == b"123"
            )
        })
        .expect("preceding valid DATA bytes must be delivered before error");
    let fail_pos = err_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ClientEvent::StreamFailed {
                    stream_id,
                    fault: StreamFault::Protocol {
                        reason: Reason::ProtocolError,
                        ..
                    }
                } if *stream_id == s3
            )
        })
        .expect("Content-Length overflow must emit StreamFailed");
    assert!(
        data_pos < fail_pos,
        "valid coalesced DATA must precede mid-burst StreamFailed"
    );
    assert!(!conn.is_terminated());

    // 4. Mid-burst invalid padding inside a coalesced run must emit preceding
    //    valid bytes before connection `PROTOCOL_ERROR`.
    let s4 = conn.open_stream(&get, true, Some(0), t0).unwrap();
    let _ = drain_events(&mut conn);
    let mut bad_pad = BytesMut::new();
    let h_open = encode_response_block(&[(b":status", b"200")]);
    frame::encode_headers_block(s4, &h_open, false, 16_384, &mut bad_pad);
    frame::encode_data(s4, b"ok", false, &mut bad_pad);
    // Padded DATA frame with pad_len=5 >= payload_len=2 -> PROTOCOL_ERROR.
    bad_pad.extend_from_slice(&[0, 0, 2, 0x00, 0x08, 0, 0, 0, s4 as u8, 5, 0]);
    conn.feed_bytes(&bad_pad, t0);

    let pad_events = drain_events(&mut conn);
    let pad_data_pos = pad_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ClientEvent::ResponseData {
                    stream_id,
                    data,
                    end_stream: false
                } if *stream_id == s4 && data.as_ref() == b"ok"
            )
        })
        .expect("preceding valid DATA must be emitted before padding error");
    let pad_term_pos = pad_events
        .iter()
        .position(|e| {
            matches!(
                e,
                ClientEvent::ConnectionTerminated {
                    fault: Some(ConnectionFault::LocalProtocol {
                        reason: Reason::ProtocolError,
                        ..
                    })
                }
            )
        })
        .expect("invalid padding must terminate connection with PROTOCOL_ERROR");
    assert!(pad_data_pos < pad_term_pos);

    // 5. Split frame header across multiple tiny reads (< 9 bytes), split single
    //    unpadded DATA (non-empty and empty END_STREAM), `take_complete_response_data`
    //    returning `None` before trailers, large (> 16 KiB) split frame shrinking
    //    `in_buf`, and split oversized header failing `validate_incoming_header`.
    let ls = LocalSettings {
        max_frame_size: 32 * 1024,
        ..Default::default()
    };
    let mut conn2 = ClientConnection::new(ls, t0);
    conn2.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = drain_events(&mut conn2);

    let s_tr = conn2.open_stream(&get, true, Some(0), t0).unwrap();
    let mut tr_wire = BytesMut::new();
    let h_ok = encode_response_block(&[(b":status", b"200")]);
    let t_ok = encode_response_block(&[(b"x-t", b"1")]);
    frame::encode_headers_block(s_tr, &h_ok, false, 32 * 1024, &mut tr_wire);
    frame::encode_headers_block(s_tr, &t_ok, true, 32 * 1024, &mut tr_wire);
    conn2.feed_bytes(&tr_wire, t0);
    assert!(matches!(
        conn2.poll_event(),
        Some(ClientEvent::ResponseHeaders {
            stream_id,
            end_stream: false,
            ..
        }) if stream_id == s_tr
    ));
    assert!(
        conn2.take_complete_response_data(s_tr).is_none(),
        "HEADERS followed by trailers must not match take_complete_response_data"
    );
    let _ = drain_events(&mut conn2);

    // Single split unpadded DATA (non-empty), followed by single split empty
    // DATA(END_STREAM) with a 2-part header split (< 9 bytes across two feeds).
    let s_split = conn2.open_stream(&get, true, Some(0), t0).unwrap();
    let mut h_split = BytesMut::new();
    frame::encode_headers_block(s_split, &h_ok, false, 32 * 1024, &mut h_split);
    conn2.feed_bytes(&h_split, t0);
    let _ = drain_events(&mut conn2);

    let mut single_data = BytesMut::new();
    frame::encode_data(s_split, b"solo-split", false, &mut single_data);
    conn2.feed_bytes(&single_data[..3], t0);
    conn2.feed_bytes(&single_data[3..6], t0); // still < 9 bytes in `in_buf`
    conn2.feed_bytes(&single_data[6..12], t0); // partial payload
    conn2.feed_bytes(&single_data[12..], t0); // completes single split DATA
    let ev_solo = drain_events(&mut conn2);
    assert!(ev_solo.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseData {
            stream_id,
            data,
            end_stream: false
        } if *stream_id == s_split && data.as_ref() == b"solo-split"
    )));

    // Large (> 16 KiB) split HEADERS/DATA frame exercises `in_buf` shrink path,
    // followed by a split empty DATA(END_STREAM) frame.
    let mut big_frame = BytesMut::new();
    let big_payload = vec![b'z'; 20 * 1024];
    frame::encode_data(s_split, &big_payload, false, &mut big_frame);
    // Feed in 3 chunks so `in_buf` grows past `IDLE_BUF_SHRINK_THRESHOLD` (16 KiB).
    conn2.feed_bytes(&big_frame[..17 * 1024], t0);
    conn2.feed_bytes(&big_frame[17 * 1024..], t0);
    let _ = drain_events(&mut conn2);

    let mut empty_end = BytesMut::new();
    frame::encode_data(s_split, b"", true, &mut empty_end);
    conn2.feed_bytes(&empty_end[..4], t0);
    conn2.feed_bytes(&empty_end[4..], t0);
    let ev_end = drain_events(&mut conn2);
    assert!(ev_end.iter().any(|e| matches!(
        e,
        ClientEvent::ResponseData {
            stream_id,
            data,
            end_stream: true
        } if *stream_id == s_split && data.is_empty()
    )));

    // Split oversized frame header (length 40_000 > max_frame_size 32_768)
    // fails `validate_incoming_header` on the second header chunk.
    let mut bad_hdr = BytesMut::new();
    FrameHeader {
        length: 40_000,
        frame_type: TYPE_DATA,
        flags: 0,
        stream_id: 1,
    }
    .encode(&mut bad_hdr);
    conn2.feed_bytes(&bad_hdr[..4], t0);
    conn2.feed_bytes(&bad_hdr[4..], t0);
    assert!(conn2.is_terminated());
}

#[test]
fn send_queue_headroom_matches_can_queue_data_contract() {
    let t0 = MonoTime::ZERO;
    let mut conn = ClientConnection::new(LocalSettings::default(), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let post = Request::builder()
        .method(Method::POST)
        .uri("https://example.com/upload")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn.open_stream(&post, false, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);

    // Unknown stream -> 0 headroom, false can_queue_data.
    assert_eq!(conn.send_queue_headroom(999), 0);
    assert!(!conn.can_queue_data(999));

    // Fresh open stream has full buffer headroom.
    let initial = conn.send_queue_headroom(sid);
    assert!(initial > 0);
    assert!(conn.can_queue_data(sid));

    // Queue half the available headroom without flushing -> remaining headroom
    // drops by exact queued size while `can_queue_data` stays true.
    let half = initial / 2;
    conn.queue_data(sid, Bytes::from(vec![b'b'; half]), false)
        .unwrap();
    assert_eq!(conn.send_queue_headroom(sid), initial - half);
    assert!(conn.can_queue_data(sid));

    // Queue up to cap -> headroom reaches 0 and `can_queue_data` becomes false.
    conn.queue_data(sid, Bytes::from(vec![b'c'; initial - half]), false)
        .unwrap();
    assert_eq!(conn.send_queue_headroom(sid), 0);
    assert!(!conn.can_queue_data(sid));

    // Flush the full initial 65,535-byte send window -> window is now 0, so
    // `send_queue_headroom` allows at most 1 chunk when `send_buffered == 0`
    // (matching `can_queue_data == true`) and drops to 0 once 1 chunk is queued.
    conn.flush_queued_data();
    let _ = take_outgoing(&mut conn);
    assert_eq!(conn.send_queue_headroom(sid), 1);
    assert!(conn.can_queue_data(sid));
    conn.queue_data(sid, Bytes::from_static(b"x"), false)
        .unwrap();
    assert_eq!(conn.send_queue_headroom(sid), 0);
    assert!(!conn.can_queue_data(sid));

    // Local END_STREAM drops headroom to 0 even after send window reopens.
    let s2 = conn.open_stream(&post, true, Some(0), t0).unwrap();
    assert_eq!(conn.send_queue_headroom(s2), 0);
    assert!(!conn.can_queue_data(s2));
}

#[test]
fn monotime_pre_zero_wide_spans_and_deadline_overflow() {
    // 1. Pre-`ZERO` timeline crossing `MonoTime::ZERO`: preface timestamps,
    //    keep-alive deadlines, recently-reset TTL expiry, and BDP RTT samples.
    let pre_zero = MonoTime::ZERO
        .checked_sub(Duration::from_secs(10))
        .expect("pre-ZERO MonoTime");
    let cfg = Http2Config::new()
        .keep_alive_interval(Some(Duration::from_secs(15)))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true)
        .adaptive_window(true);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), pre_zero);
    let _ = take_outgoing(&mut conn);

    let t_preface = after(pre_zero, Duration::from_secs(2));
    assert!(t_preface < MonoTime::ZERO);
    conn.feed_bytes(&server_settings_frame(&[]), t_preface);
    assert_eq!(
        conn.preface_state(),
        PrefaceState::Valid {
            observed_at: t_preface
        }
    );
    let _ = drain_events(&mut conn);
    let _ = take_outgoing(&mut conn);

    // Keep-alive deadline crosses `MonoTime::ZERO` cleanly (+7s past ZERO).
    let expected_ka = after(t_preface, Duration::from_secs(15));
    assert!(expected_ka > MonoTime::ZERO);
    assert_eq!(conn.next_deadline(), Some(expected_ka));
    conn.handle_timeout(expected_ka);
    let out = take_outgoing(&mut conn);
    let ping_hdr = FrameHeader::parse(out[..9].try_into().unwrap());
    assert_eq!(ping_hdr.frame_type, TYPE_PING);
    let mut ping_payload = [0u8; 8];
    ping_payload.copy_from_slice(&out[9..17]);
    assert_eq!(
        conn.next_deadline(),
        Some(after(expected_ka, Duration::from_secs(5)))
    );

    // ACK the PING to clear in-flight keep-alive.
    let mut ack = BytesMut::new();
    frame::encode_ping(true, ping_payload, &mut ack);
    let t_ack = after(expected_ka, Duration::from_secs(1));
    conn.feed_bytes(&ack, t_ack);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t_ack, Duration::from_secs(15)))
    );

    // Reset stream before ZERO, tolerate late DATA before +30s, expire after +30s.
    let mut conn_rst = ClientConnection::new(LocalSettings::default(), pre_zero);
    conn_rst.feed_bytes(&server_settings_frame(&[]), pre_zero);
    let _ = drain_events(&mut conn_rst);
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://example.com/pre-zero-reset")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let sid = conn_rst.open_stream(&req, true, Some(0), pre_zero).unwrap();
    let _ = take_outgoing(&mut conn_rst);
    conn_rst.reset_stream(sid, Reason::Cancel, pre_zero);
    let _ = drain_events(&mut conn_rst);
    let mut late = BytesMut::new();
    frame::encode_data(sid, b"ok", false, &mut late);
    conn_rst.feed_bytes(&late, after(pre_zero, Duration::from_secs(15)));
    assert!(!conn_rst.is_terminated());
    conn_rst.feed_bytes(&late, after(pre_zero, Duration::from_secs(31)));
    assert!(conn_rst.is_terminated());

    // BDP estimator started before `MonoTime::ZERO` crosses `ZERO` cleanly.
    let mut bdp = BdpEstimator::new(true, 65_535, pre_zero);
    let t_probe = after(pre_zero, Duration::from_secs(10));
    assert_eq!(t_probe, MonoTime::ZERO);
    let bdp_ping = bdp
        .record_data(40_000, t_probe)
        .expect("BDP probe across ZERO");
    let _ = bdp.record_data(200_000, after(t_probe, Duration::from_millis(5)));
    assert!(matches!(
        bdp.on_ping_ack(bdp_ping, after(t_probe, Duration::from_millis(20))),
        BdpPingAck::WindowIncreased(_)
    ));

    // 2. Wide span (`MonoTime::MIN` -> `MonoTime::MAX`, exceeding `Duration::MAX`):
    //    RateBudget, RecentlyResetStreams, and BdpEstimator saturate cleanly.
    let mut wide_conn = ClientConnection::new(LocalSettings::default(), MonoTime::MIN);
    wide_conn.feed_bytes(&server_settings_frame(&[]), MonoTime::MIN);
    let _ = drain_events(&mut wide_conn);
    let wide_sid = wide_conn
        .open_stream(&req, true, Some(0), MonoTime::MIN)
        .unwrap();
    wide_conn.reset_stream(wide_sid, Reason::Cancel, MonoTime::MIN);
    let _ = drain_events(&mut wide_conn);
    let mut ping_req = BytesMut::new();
    frame::encode_ping(false, *b"widetime", &mut ping_req);
    wide_conn.feed_bytes(&ping_req, MonoTime::MAX);
    assert!(!wide_conn.is_terminated());
    let mut wide_late = BytesMut::new();
    frame::encode_data(wide_sid, b"expired", false, &mut wide_late);
    wide_conn.feed_bytes(&wide_late, MonoTime::MAX);
    assert!(wide_conn.is_terminated());

    let mut wide_bdp = BdpEstimator::new(true, 65_535, MonoTime::MIN);
    let t_wide_probe = after(MonoTime::MIN, Duration::from_secs(1));
    let wide_ping = wide_bdp
        .record_data(40_000, t_wide_probe)
        .expect("BDP probe near MIN");
    // Record bytes within the staleness window, then ACK at `MonoTime::MAX`
    // (`saturating_duration_since` saturates cleanly to `Duration::MAX`).
    assert_eq!(
        wide_bdp.record_data(200_000, after(t_wide_probe, Duration::from_millis(5))),
        None
    );
    assert!(matches!(
        wide_bdp.on_ping_ack(wide_ping, MonoTime::MAX),
        BdpPingAck::WindowIncreased(_)
    ));

    // Stale BDP probe across `MonoTime::MIN -> MonoTime::MAX` is abandoned cleanly.
    let mut stale_wide_bdp = BdpEstimator::new(true, 65_535, MonoTime::MIN);
    let stale_ping = stale_wide_bdp
        .record_data(40_000, t_wide_probe)
        .expect("initial BDP probe");
    let replacement_ping = stale_wide_bdp
        .record_data(40_000, MonoTime::MAX)
        .expect("stale probe abandoned across MIN->MAX span");
    assert_ne!(replacement_ping, stale_ping);
    assert_eq!(
        stale_wide_bdp.on_ping_ack(stale_ping, MonoTime::MAX),
        BdpPingAck::NotMatched
    );

    // 3. `MonoTime::MAX` keep-alive deadline overflow (`checked_add == None`):
    //    never wraps, never panics, and returns `None` because no representable
    //    future `MonoTime` can ever satisfy `now - base >= duration`.
    let mut max_conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), MonoTime::MAX);
    assert_eq!(max_conn.next_deadline(), None);
    max_conn.handle_timeout(MonoTime::MAX);
    assert!(!max_conn.is_terminated());

    // In-flight keep-alive PING whose `sent_at + timeout` overflows `MonoTime::MAX`.
    let near_max = MonoTime::MAX
        .checked_sub(Duration::from_secs(2))
        .expect("near MAX");
    let start_before_max = near_max
        .checked_sub(Duration::from_secs(20))
        .expect("20s before near MAX");
    let mut near_max_conn =
        ClientConnection::new(LocalSettings::from_config(Some(&cfg)), start_before_max);
    let _ = take_outgoing(&mut near_max_conn);
    near_max_conn.handle_timeout(near_max);
    assert!(!take_outgoing(&mut near_max_conn).is_empty());
    // `near_max + 5s` exceeds `MonoTime::MAX` -> unreachable, returns `None`.
    assert_eq!(near_max_conn.next_deadline(), None);
    near_max_conn.handle_timeout(MonoTime::MAX);
    assert!(!near_max_conn.is_terminated());
}

#[test]
fn keep_alive_idle_reuse_reanchors_without_zero_ms_ping() {
    let t0 = MonoTime::ZERO;
    let mk_get = || {
        Request::builder()
            .method(Method::GET)
            .uri("https://example.com/ka")
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
    };

    // 1. `while_idle == false`: idle past `keep_alive_interval`, then open
    //    stream -> re-anchors at `t_open` (no immediate 0 ms PING), sends PING
    //    at `t_open + interval`, times out at `t_open + interval + timeout`.
    let cfg = Http2Config::new()
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(false);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    assert_eq!(conn.next_deadline(), None);

    let t_open = after(t0, Duration::from_secs(25));
    let s1 = conn.open_stream(&mk_get(), true, None, t_open).unwrap();
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t_open, Duration::from_secs(10)))
    );
    conn.handle_timeout(t_open);
    assert!(
        conn.outgoing_bytes().is_empty(),
        "opening stream after long idle must not fire an immediate 0 ms PING"
    );

    // 2. Opening a second stream while already active (`1 -> 2`) must NOT
    //    postpone the active keep-alive deadline.
    let t_second = after(t_open, Duration::from_secs(4));
    let _s2 = conn.open_stream(&mk_get(), true, None, t_second).unwrap();
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t_open, Duration::from_secs(10))),
        "opening a second concurrent stream must not reset keep-alive deadline"
    );

    // At `t_open + 10s`: sends PING and arms timeout deadline `t_open + 15s`.
    conn.handle_timeout(after(t_open, Duration::from_secs(10)));
    let ping_wire = take_outgoing(&mut conn);
    assert!(!ping_wire.is_empty(), "expected keep-alive PING at +10s");
    assert_eq!(
        conn.next_deadline(),
        Some(after(t_open, Duration::from_secs(15)))
    );

    // At `t_open + 15s`: no PING ACK -> connection terminates with keep-alive timeout.
    conn.handle_timeout(after(t_open, Duration::from_secs(15)));
    assert!(conn.is_terminated());
    let _ = s1;

    // 3. `while_idle == true`: opening a stream while idle must NOT postpone
    //    an already-scheduled keep-alive deadline.
    let idle_cfg = Http2Config::new()
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .keep_alive_timeout(Duration::from_secs(5))
        .keep_alive_while_idle(true);
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&idle_cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t0, Duration::from_secs(10)))
    );
    let _s = conn
        .open_stream(&mk_get(), true, None, after(t0, Duration::from_secs(4)))
        .unwrap();
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t0, Duration::from_secs(10))),
        "while_idle=true must not postpone scheduled keep-alive deadline on open_stream"
    );

    // 4. In-flight keep-alive PING survives idle-to-active transition without
    //    being cancelled or postponed.
    let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), t0);
    conn.feed_bytes(&server_settings_frame(&[]), t0);
    let s1 = conn.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn);
    conn.handle_timeout(after(t0, Duration::from_secs(10))); // fires PING, awaiting_ack until t0 + 15s
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t0, Duration::from_secs(15)))
    );
    // Reset s1 so active_streams returns to 0 while PING is still in flight.
    conn.reset_stream(s1, Reason::Cancel, after(t0, Duration::from_secs(11)));
    assert_eq!(conn.active_stream_count(), 0);
    let _ = take_outgoing(&mut conn);
    // Re-opening a stream while PING is in flight keeps the t0 + 15s ACK deadline.
    let _s3 = conn
        .open_stream(&mk_get(), true, None, after(t0, Duration::from_secs(12)))
        .unwrap();
    let _ = take_outgoing(&mut conn);
    assert_eq!(
        conn.next_deadline(),
        Some(after(t0, Duration::from_secs(15)))
    );
    conn.handle_timeout(after(t0, Duration::from_secs(15)));
    assert!(conn.is_terminated());

    // 5. Direct `LocalSettings` with `Duration::ZERO` interval or timeout is
    //    defensively sanitized so `next_deadline` never spins at 0 ms.
    let zero_interval = LocalSettings {
        keep_alive_interval: Some(Duration::ZERO),
        ..Default::default()
    };
    let mut conn_zi = ClientConnection::new(zero_interval, t0);
    conn_zi.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = conn_zi.open_stream(&mk_get(), true, None, t0).unwrap();
    assert_eq!(conn_zi.next_deadline(), None);

    let zero_timeout = LocalSettings {
        keep_alive_interval: Some(Duration::from_secs(10)),
        keep_alive_timeout: Duration::ZERO,
        ..Default::default()
    };
    let mut conn_zt = ClientConnection::new(zero_timeout, t0);
    conn_zt.feed_bytes(&server_settings_frame(&[]), t0);
    let _ = conn_zt.open_stream(&mk_get(), true, None, t0).unwrap();
    let _ = take_outgoing(&mut conn_zt);
    conn_zt.handle_timeout(after(t0, Duration::from_secs(10)));
    assert!(!conn_zt.is_terminated());
    assert_eq!(
        conn_zt.next_deadline(),
        Some(after(
            after(t0, Duration::from_secs(10)),
            LocalSettings::default().keep_alive_timeout,
        ))
    );
}
