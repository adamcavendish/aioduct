use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io::{Read, Write};
use std::iter::repeat_n;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::pin::Pin;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aioduct::HttpProtocolError;
use futures_channel::oneshot;
use hyper::rt::Write as HyperWrite;

const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

const SETTINGS_ENABLE_PUSH: u16 = 0x02;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x06;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

struct WireFrame {
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BdpAckMode {
    Immediate,
    DeferBdp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamEnd {
    Open,
    EndStream,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LateDataExpectation {
    TolerateAndReuse,
    TerminateStreamClosed,
}

fn accept_h2_preface(listener: &TcpListener) -> TcpStream {
    let (mut socket, _) = listener.accept().unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    socket.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut preface = [0u8; 24];
    socket.read_exact(&mut preface).unwrap();
    assert_eq!(&preface, CLIENT_PREFACE);
    // Send empty server SETTINGS frame to complete preface confirmation.
    write_frame(&mut socket, FRAME_SETTINGS, 0, 0, &[]);
    socket
}

/// Gracefully half-close the server write side and drain remaining client bytes
/// until EOF so unread `SETTINGS ACK` / `WINDOW_UPDATE` bytes in the kernel
/// receive buffer never trigger a TCP `RST` on socket drop (RFC 1122 §4.2.2.13).
fn finish_peer_socket(mut socket: TcpStream) {
    let _ = socket.flush();
    let _ = socket.shutdown(Shutdown::Write);
    let mut drain = [0u8; 256];
    while socket.read(&mut drain).unwrap_or(0) > 0 {}
}

fn try_read_frame(socket: &mut TcpStream) -> Option<WireFrame> {
    let mut header = [0u8; 9];
    socket.read_exact(&mut header).ok()?;
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    let frame_type = header[3];
    let flags = header[4];
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    if len > 0 {
        socket.read_exact(&mut payload).ok()?;
    }
    Some(WireFrame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
}

fn read_frame(socket: &mut TcpStream) -> WireFrame {
    try_read_frame(socket).expect("expected HTTP/2 frame from client")
}

fn write_frame(socket: &mut TcpStream, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let id = (stream_id & 0x7fff_ffff).to_be_bytes();
    let header = [
        len[1], len[2], len[3], frame_type, flags, id[0], id[1], id[2], id[3],
    ];
    socket.write_all(&header).unwrap();
    if !payload.is_empty() {
        socket.write_all(payload).unwrap();
    }
}

fn write_settings_ack(socket: &mut TcpStream) {
    write_frame(socket, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
}

fn write_status_200(socket: &mut TcpStream, stream_id: u32) {
    write_frame(socket, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &[0x88]);
}

fn read_next_headers_stream(socket: &mut TcpStream) -> u32 {
    loop {
        let frame = read_frame(socket);
        match frame.frame_type {
            FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => write_settings_ack(socket),
            FRAME_HEADERS => return frame.stream_id,
            _ => {}
        }
    }
}

fn parse_settings_entries(payload: &[u8]) -> BTreeMap<u16, u32> {
    let (chunks, rem) = payload.as_chunks::<6>();
    assert!(rem.is_empty(), "SETTINGS payload must be 6-byte pairs");
    let mut map = BTreeMap::new();
    for chunk in chunks {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        map.insert(id, val);
    }
    map
}

fn spawn_peer<T: Send + 'static>(
    serve: impl FnOnce(TcpListener) -> T + Send + 'static,
) -> (String, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let handle = thread::spawn(move || serve(listener));
    (url, handle)
}

async fn hyper_write_once<T: HyperWrite + Unpin>(io: &mut T, buf: &[u8]) -> usize {
    poll_fn(|cx| HyperWrite::poll_write(Pin::new(&mut *io), cx, buf))
        .await
        .expect("tunnel write should succeed")
}

async fn hyper_shutdown<T: HyperWrite + Unpin>(io: &mut T) {
    poll_fn(|cx| HyperWrite::poll_shutdown(Pin::new(&mut *io), cx))
        .await
        .expect("tunnel shutdown should succeed");
}

struct PeerFlowState {
    client_initial_stream_window: i64,
    peer_conn_window: i64,
    peer_stream_window: i64,
    pending_bdp_ping: Option<[u8; 8]>,
    saw_bdp_ping: bool,
    max_advertised_stream_window: u32,
}

impl PeerFlowState {
    fn new(initial_window: u32) -> Self {
        Self {
            client_initial_stream_window: i64::from(initial_window),
            peer_conn_window: i64::from(initial_window),
            peer_stream_window: i64::from(initial_window),
            pending_bdp_ping: None,
            saw_bdp_ping: false,
            max_advertised_stream_window: initial_window,
        }
    }

    fn handle_control(&mut self, socket: &mut TcpStream, frame: &WireFrame, ack_mode: BdpAckMode) {
        match frame.frame_type {
            FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                let entries = parse_settings_entries(&frame.payload);
                if let Some(&new_win) = entries.get(&SETTINGS_INITIAL_WINDOW_SIZE) {
                    let new_win_i64 = i64::from(new_win);
                    self.peer_stream_window += new_win_i64 - self.client_initial_stream_window;
                    self.client_initial_stream_window = new_win_i64;
                    self.max_advertised_stream_window =
                        self.max_advertised_stream_window.max(new_win);
                }
                write_settings_ack(socket);
            }
            FRAME_WINDOW_UPDATE => {
                let inc = i64::from(
                    u32::from_be_bytes(frame.payload.as_slice().try_into().unwrap()) & 0x7fff_ffff,
                );
                if frame.stream_id == 0 {
                    self.peer_conn_window += inc;
                } else {
                    self.peer_stream_window += inc;
                }
            }
            FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                let payload: [u8; 8] = frame.payload.as_slice().try_into().unwrap();
                if payload[0] == 0xBD {
                    self.saw_bdp_ping = true;
                    if ack_mode == BdpAckMode::DeferBdp && self.pending_bdp_ping.is_none() {
                        self.pending_bdp_ping = Some(payload);
                        return;
                    }
                }
                write_frame(socket, FRAME_PING, FLAG_ACK, 0, &payload);
            }
            _ => {}
        }
    }

    fn send_data_chunk(
        &mut self,
        socket: &mut TcpStream,
        stream_id: u32,
        mut data: &[u8],
        end: StreamEnd,
        ack_mode: BdpAckMode,
    ) {
        while !data.is_empty() {
            while self.peer_conn_window <= 0 || self.peer_stream_window <= 0 {
                let frame = read_frame(socket);
                self.handle_control(socket, &frame, ack_mode);
            }
            let allowed = self.peer_conn_window.min(self.peer_stream_window) as usize;
            let chunk_len = data.len().min(16_384).min(allowed);
            let is_last = chunk_len == data.len();
            let flags = if end == StreamEnd::EndStream && is_last {
                FLAG_END_STREAM
            } else {
                0
            };
            write_frame(socket, FRAME_DATA, flags, stream_id, &data[..chunk_len]);
            data = &data[chunk_len..];
            self.peer_conn_window -= chunk_len as i64;
            self.peer_stream_window -= chunk_len as i64;
        }
        if end == StreamEnd::EndStream && data.is_empty() {
            socket.flush().unwrap();
        }
    }
}

fn wire_settings_and_large_frame_peer(expected_body: Vec<u8>) -> (String, JoinHandle<()>) {
    spawn_peer(move |listener| {
        let mut socket = accept_h2_preface(&listener);
        let mut client_settings = None;
        let mut conn_window_inc = None;
        let req_stream;

        loop {
            let frame = read_frame(&mut socket);
            match frame.frame_type {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                    client_settings = Some(parse_settings_entries(&frame.payload));
                    write_settings_ack(&mut socket);
                }
                FRAME_WINDOW_UPDATE if frame.stream_id == 0 => {
                    let inc = u32::from_be_bytes(frame.payload.as_slice().try_into().unwrap())
                        & 0x7fff_ffff;
                    conn_window_inc = Some(inc);
                }
                FRAME_HEADERS => {
                    req_stream = frame.stream_id;
                    break;
                }
                _ => {}
            }
        }

        let settings = client_settings.expect("client must send initial SETTINGS");
        assert_eq!(settings.get(&SETTINGS_ENABLE_PUSH), Some(&0));
        assert_eq!(settings.get(&SETTINGS_INITIAL_WINDOW_SIZE), Some(&98_304));
        assert_eq!(settings.get(&SETTINGS_MAX_FRAME_SIZE), Some(&32_768));
        assert_eq!(settings.get(&SETTINGS_MAX_HEADER_LIST_SIZE), Some(&12_288));
        assert_eq!(
            conn_window_inc,
            Some(196_608 - 65_535),
            "client must emit initial connection WINDOW_UPDATE matching initial_connection_window_size"
        );

        // Send :status 200 followed by one 24 KiB DATA frame (exceeds default 16 KiB frame cap,
        // valid only because client advertised SETTINGS_MAX_FRAME_SIZE = 32_768).
        write_status_200(&mut socket, req_stream);
        write_frame(
            &mut socket,
            FRAME_DATA,
            FLAG_END_STREAM,
            req_stream,
            &expected_body,
        );
        finish_peer_socket(socket);
    })
}

fn oversized_header_list_peer() -> (String, JoinHandle<()>) {
    spawn_peer(|listener| {
        let mut socket = accept_h2_preface(&listener);

        let stream1 = read_next_headers_stream(&mut socket);
        // :status 200 + literal `x-oversized: <300 'a's>` (> 256-byte cap).
        let mut block = Vec::with_capacity(320);
        block.push(0x88); // indexed :status 200
        block.push(0x00); // literal without indexing, new name
        let name = b"x-oversized";
        block.push(name.len() as u8);
        block.extend_from_slice(name);
        // 7-bit prefix integer for 300: 127 + 45 + (1 << 7).
        block.extend_from_slice(&[0x7f, 0xad, 0x01]);
        block.extend(repeat_n(b'a', 300));
        write_frame(
            &mut socket,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            stream1,
            &block,
        );

        let stream3 = read_next_headers_stream(&mut socket);
        write_status_200(&mut socket, stream3);
        write_frame(&mut socket, FRAME_DATA, FLAG_END_STREAM, stream3, b"ok");
        finish_peer_socket(socket);
    })
}

fn adaptive_window_bdp_peer(response_body: Vec<u8>) -> (String, JoinHandle<()>) {
    spawn_peer(move |listener| {
        let mut socket = accept_h2_preface(&listener);
        let mut flow = PeerFlowState::new(65_535);
        let stream_id = loop {
            let frame = read_frame(&mut socket);
            if frame.frame_type == FRAME_HEADERS {
                break frame.stream_id;
            }
            flow.handle_control(&mut socket, &frame, BdpAckMode::Immediate);
        };

        // Wait past BDP_MIN_INTERVAL (100 ms) so receiving the initial 65,535 bytes
        // triggers a genuine BDP PING probe (`payload[0] == 0xBD`).
        thread::sleep(Duration::from_millis(115));

        write_status_200(&mut socket, stream_id);
        // Deliver the initial 65,535-byte window to trigger a BDP PING.
        let initial_chunk_end = 65_535usize;
        flow.send_data_chunk(
            &mut socket,
            stream_id,
            &response_body[..initial_chunk_end],
            StreamEnd::Open,
            BdpAckMode::DeferBdp,
        );
        socket.flush().unwrap();

        // Read client WINDOW_UPDATE and the BDP PING (deferring PING ACK until
        // we deliver the in-flight sample bytes).
        while flow.pending_bdp_ping.is_none()
            || flow.peer_conn_window < 49_152
            || flow.peer_stream_window < 49_152
        {
            let frame = read_frame(&mut socket);
            flow.handle_control(&mut socket, &frame, BdpAckMode::DeferBdp);
        }
        let bdp_ping = flow
            .pending_bdp_ping
            .take()
            .expect("adaptive_window(true) must emit a BDP PING");

        // Send 48 KiB before acknowledging the BDP PING so estimated BDP
        // (2 * 48 KiB = 96 KiB) exceeds the 25% growth threshold above 65,535.
        let sample_chunk_end = initial_chunk_end + 49_152;
        flow.send_data_chunk(
            &mut socket,
            stream_id,
            &response_body[initial_chunk_end..sample_chunk_end],
            StreamEnd::Open,
            BdpAckMode::Immediate,
        );
        socket.flush().unwrap();
        thread::sleep(Duration::from_millis(2));
        write_frame(&mut socket, FRAME_PING, FLAG_ACK, 0, &bdp_ping);
        socket.flush().unwrap();

        // Wait for the expanded SETTINGS_INITIAL_WINDOW_SIZE > 65,535 before finishing.
        while flow.max_advertised_stream_window <= 65_535 {
            let frame = read_frame(&mut socket);
            flow.handle_control(&mut socket, &frame, BdpAckMode::Immediate);
        }

        // Finish remaining response bytes and close gracefully.
        flow.send_data_chunk(
            &mut socket,
            stream_id,
            &response_body[sample_chunk_end..],
            StreamEnd::EndStream,
            BdpAckMode::Immediate,
        );
        finish_peer_socket(socket);
        assert!(
            flow.saw_bdp_ping,
            "adaptive_window(true) must emit BDP PING"
        );
        assert!(
            flow.max_advertised_stream_window > 65_535,
            "adaptive_window(true) must grow SETTINGS_INITIAL_WINDOW_SIZE above 65,535, got {}",
            flow.max_advertised_stream_window
        );
    })
}

fn connect_tunnel_send_buf_peer(expected_bytes: usize) -> (String, JoinHandle<Vec<u8>>) {
    spawn_peer(move |listener| {
        let mut socket = accept_h2_preface(&listener);
        let stream_id = read_next_headers_stream(&mut socket);
        write_status_200(&mut socket, stream_id);
        socket.flush().unwrap();

        let mut received = Vec::with_capacity(expected_bytes);
        while let Some(frame) = try_read_frame(&mut socket) {
            match frame.frame_type {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => write_settings_ack(&mut socket),
                FRAME_DATA if frame.stream_id == stream_id => {
                    received.extend_from_slice(&frame.payload);
                    if frame.flags & FLAG_END_STREAM != 0 {
                        write_frame(&mut socket, FRAME_DATA, FLAG_END_STREAM, stream_id, &[]);
                        break;
                    }
                }
                _ => {}
            }
        }
        finish_peer_socket(socket);
        received
    })
}

fn blackhole_keep_alive_peer() -> (String, JoinHandle<usize>) {
    spawn_peer(|listener| {
        let mut socket = accept_h2_preface(&listener);
        let mut pings_seen = 0usize;
        while let Some(frame) = try_read_frame(&mut socket) {
            match frame.frame_type {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                    write_settings_ack(&mut socket);
                }
                FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                    // Deliberately drop PING without ACK to trigger keep_alive_timeout.
                    pings_seen += 1;
                }
                _ => {}
            }
        }
        pings_seen
    })
}

/// Counts `PING` frames received specifically during the idle window between
/// request 1 and request 2 so scheduling jitter while a stream is active cannot
/// cause false failures.
fn no_ping_idle_peer() -> (String, JoinHandle<usize>) {
    spawn_peer(|listener| {
        let mut socket = accept_h2_preface(&listener);
        let mut idle_pings_seen = 0usize;
        let mut requests = 0usize;
        while requests < 2 {
            let frame = read_frame(&mut socket);
            match frame.frame_type {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                    write_settings_ack(&mut socket);
                }
                FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                    if requests == 1 {
                        idle_pings_seen += 1;
                    }
                    write_frame(&mut socket, FRAME_PING, FLAG_ACK, 0, &frame.payload);
                }
                FRAME_HEADERS => {
                    requests += 1;
                    write_status_200(&mut socket, frame.stream_id);
                    write_frame(
                        &mut socket,
                        FRAME_DATA,
                        FLAG_END_STREAM,
                        frame.stream_id,
                        b"pong",
                    );
                }
                _ => {}
            }
        }
        finish_peer_socket(socket);
        idle_pings_seen
    })
}

fn late_data_after_reset_peer(
    expectation: LateDataExpectation,
) -> (String, oneshot::Receiver<()>, JoinHandle<()>) {
    let (sent_tx, sent_rx) = oneshot::channel();
    let (url, handle) = spawn_peer(move |listener| {
        let mut socket = accept_h2_preface(&listener);

        // Stream 1: anchor stream kept open while stream 3 is reset.
        let stream1 = read_next_headers_stream(&mut socket);
        write_status_200(&mut socket, stream1);
        write_frame(&mut socket, FRAME_DATA, 0, stream1, b"anchor-");

        // Stream 3: partial response body that the client will drop early.
        let stream3 = read_next_headers_stream(&mut socket);
        assert_ne!(stream3, stream1);
        write_status_200(&mut socket, stream3);
        write_frame(&mut socket, FRAME_DATA, 0, stream3, b"partial-payload!");

        // Wait for client's RST_STREAM(CANCEL) after dropping stream 3's Response.
        loop {
            let frame = read_frame(&mut socket);
            match frame.frame_type {
                FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => {
                    write_settings_ack(&mut socket);
                }
                FRAME_RST_STREAM => {
                    assert_eq!(frame.stream_id, stream3);
                    let code = u32::from_be_bytes(frame.payload.as_slice().try_into().unwrap());
                    assert_eq!(code, HttpProtocolError::H2_CANCEL);
                    break;
                }
                _ => {}
            }
        }

        // Send a late DATA(END_STREAM) frame on the reset stream and flush.
        write_frame(
            &mut socket,
            FRAME_DATA,
            FLAG_END_STREAM,
            stream3,
            b"late-after-reset",
        );
        socket.flush().unwrap();
        let _ = sent_tx.send(());

        if expectation == LateDataExpectation::TerminateStreamClosed {
            // With max_concurrent_reset_streams(0), late DATA on a reset stream
            // must trigger a connection-level GOAWAY(STREAM_CLOSED).
            let mut saw_stream_closed_goaway = false;
            while let Some(frame) = try_read_frame(&mut socket) {
                if frame.frame_type == FRAME_GOAWAY && frame.payload.len() >= 8 {
                    let code = u32::from_be_bytes(frame.payload[4..8].try_into().unwrap());
                    assert_eq!(code, HttpProtocolError::H2_STREAM_CLOSED);
                    saw_stream_closed_goaway = true;
                    break;
                }
            }
            assert!(
                saw_stream_closed_goaway,
                "max_concurrent_reset_streams(0) must emit GOAWAY(STREAM_CLOSED) on late DATA"
            );
            return;
        }

        // Serve stream 5 on the same connection, then finish stream 1 cleanly.
        let stream5 = read_next_headers_stream(&mut socket);
        assert_ne!(stream5, stream1);
        assert_ne!(stream5, stream3);
        write_status_200(&mut socket, stream5);
        write_frame(
            &mut socket,
            FRAME_DATA,
            FLAG_END_STREAM,
            stream5,
            b"reused-after-reset",
        );
        write_frame(
            &mut socket,
            FRAME_DATA,
            FLAG_END_STREAM,
            stream1,
            b"finished",
        );
        finish_peer_socket(socket);
    });
    (url, sent_rx, handle)
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
macro_rules! http2_config_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        mod $name {
            mod core {
                use std::time::Duration;

                use aioduct::runtime::$runtime;
                use aioduct::{
                    $client as Client, AioductError, Http2Config, Http2ErrorScope,
                    HttpProtocolError, HttpProtocolVersion, RuntimeCompletion,
                };
                use http::{Method, StatusCode, Version};

                use super::super::super::{
                    LateDataExpectation, adaptive_window_bdp_peer, blackhole_keep_alive_peer,
                    connect_tunnel_send_buf_peer, hyper_shutdown, hyper_write_once,
                    late_data_after_reset_peer, no_ping_idle_peer, oversized_header_list_peer,
                    wire_settings_and_large_frame_peer,
                };

                #[test]
                fn wire_settings_initial_window_and_max_frame_size() {
                    let expected_body = vec![b'F'; 24_576];
                    let (url, server) = wire_settings_and_large_frame_peer(expected_body.clone());
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2(
                                Http2Config::new()
                                    .initial_stream_window_size(98_304)
                                    .initial_connection_window_size(196_608)
                                    .max_frame_size(32_768)
                                    .max_header_list_size(12_288)
                                    .adaptive_window(false)
                                    .max_send_buf_size(24_576)
                                    .max_concurrent_reset_streams(4),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.version(), Version::HTTP_2);
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(
                            resp.bytes().await.unwrap().as_ref(),
                            expected_body.as_slice()
                        );
                    })
                    .unwrap();
                    server.join().unwrap();
                }

                #[test]
                fn max_header_list_size_rejects_oversized_response_and_preserves_connection() {
                    let (url, server) = oversized_header_list_peer();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2_max_header_list_size(256)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err.http_protocol(),
                                Some(HttpProtocolError::HeaderTooLarge {
                                    version: Some(HttpProtocolVersion::Http2),
                                    ..
                                })
                            ),
                            "expected HTTP/2 HeaderTooLarge, got {err:?}"
                        );

                        let resp = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.version(), Version::HTTP_2);
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "ok");
                        assert_eq!(client.pool_stats().checkout_hits, 1);
                    })
                    .unwrap();
                    server.join().unwrap();
                }

                #[test]
                fn adaptive_window_grows_via_bdp_and_max_send_buf_caps_tunnel_writes() {
                    // 1. adaptive_window(true) triggers a real BDP PING and expands
                    //    SETTINGS_INITIAL_WINDOW_SIZE above 65,535 on the wire.
                    let expected_resp = vec![b'D'; 128 * 1024];
                    let (bdp_url, bdp_server) = adaptive_window_bdp_peer(expected_resp.clone());
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2(
                                Http2Config::new()
                                    .initial_stream_window_size(65_535)
                                    .initial_connection_window_size(65_535)
                                    .adaptive_window(true),
                            )
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .get(&bdp_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.version(), Version::HTTP_2);
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(
                            resp.bytes().await.unwrap().as_ref(),
                            expected_resp.as_slice()
                        );
                    })
                    .unwrap();
                    bdp_server.join().unwrap();

                    // 2. max_send_buf_size(4_096) caps a single 16 KiB CONNECT tunnel
                    //    write to exactly 4,096 bytes (unified below 16 KiB).
                    let payload = vec![b'T'; 16_384];
                    let (tunnel_url, tunnel_server) = connect_tunnel_send_buf_peer(payload.len());
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2_max_send_buf_size(4_096)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let resp = client
                            .request(Method::CONNECT, &tunnel_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.version(), Version::HTTP_2);
                        assert_eq!(resp.status(), StatusCode::OK);
                        let mut upgraded = resp.upgrade().await.unwrap();

                        let first_write = hyper_write_once(&mut upgraded, &payload).await;
                        assert_eq!(
                            first_write, 4_096,
                            "max_send_buf_size(4_096) must cap individual tunnel writes at 4,096 bytes"
                        );
                        let mut offset = first_write;
                        while offset < payload.len() {
                            let n = hyper_write_once(&mut upgraded, &payload[offset..]).await;
                            assert!(
                                n > 0 && n <= 4_096,
                                "tunnel write {n} exceeded 4,096-byte cap"
                            );
                            offset += n;
                        }
                        hyper_shutdown(&mut upgraded).await;
                    })
                    .unwrap();
                    let received = tunnel_server.join().unwrap();
                    assert_eq!(received, payload);
                }

                #[test]
                fn keep_alive_timeout_while_idle_false_and_none_disablement() {
                    // 1. Active-stream PING timeout terminates blackholed connections cleanly.
                    let (bh_url, bh_server) = blackhole_keep_alive_peer();
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2_keep_alive_interval(Some(Duration::from_millis(30)))
                            .http2_keep_alive_timeout(Duration::from_millis(80))
                            .http2_keep_alive_while_idle(false)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap();

                        let err = client
                            .get(&bh_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap_err();
                        assert!(
                            matches!(
                                err.http_protocol(),
                                Some(HttpProtocolError::Timeout {
                                    version: Some(HttpProtocolVersion::Http2),
                                    ..
                                })
                            ),
                            "expected HTTP/2 keep-alive Timeout, got {err:?}"
                        );
                    })
                    .unwrap();
                    let pings_seen = bh_server.join().unwrap();
                    assert!(pings_seen >= 1, "peer must have observed at least one PING");

                    let assert_zero_idle_pings =
                        |client: Client, idle_wait: Duration, context: &str| {
                            let (url, server) = no_ping_idle_peer();
                            $runtime::block_on(async {
                                let r1 = client
                                    .get(&url)
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(r1.text().await.unwrap(), "pong");
                                assert_eq!(client.pool_stats().in_flight_requests, 0);

                                $runtime::sleep(idle_wait).await;

                                let r2 = client
                                    .get(&url)
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(r2.text().await.unwrap(), "pong");
                                assert_eq!(client.pool_stats().checkout_hits, 1);
                            })
                            .unwrap();
                            assert_eq!(server.join().unwrap(), 0, "{context}");
                        };

                    // 2. keep_alive_while_idle(false) suppresses PINGs while idle even with
                    //    a 30 ms keep_alive_interval across a 120 ms idle gap.
                    assert_zero_idle_pings(
                        Client::builder()
                            .http2_keep_alive_interval(Some(Duration::from_millis(30)))
                            .http2_keep_alive_timeout(Duration::from_millis(80))
                            .http2_keep_alive_while_idle(false)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap(),
                        Duration::from_millis(120),
                        "keep_alive_while_idle(false) must not emit PINGs while idle",
                    );

                    // 3. keep_alive_interval(None) overrides an earlier Some(...) even when
                    //    keep_alive_while_idle(true) is set.
                    assert_zero_idle_pings(
                        Client::builder()
                            .http2_keep_alive_interval(Some(Duration::from_millis(20)))
                            .http2_keep_alive_interval(None)
                            .http2_keep_alive_while_idle(true)
                            .timeout(Duration::from_secs(3))
                            .build()
                            .unwrap(),
                        Duration::from_millis(80),
                        "keep_alive_interval(None) must disable periodic PINGs",
                    );
                }

                #[test]
                fn max_concurrent_reset_streams_controls_late_data_tolerance() {
                    // 1. max_concurrent_reset_streams(1) tolerates late DATA on a reset stream
                    //    and preserves both the live anchor stream and connection reuse.
                    let (ok_url, ok_late_sent, ok_server) =
                        late_data_after_reset_peer(LateDataExpectation::TolerateAndReuse);
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2_max_concurrent_reset_streams(1)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let anchor = client
                            .get(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(anchor.version(), Version::HTTP_2);
                        assert_eq!(anchor.status(), StatusCode::OK);

                        let cancelled = client
                            .get(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(cancelled.version(), Version::HTTP_2);
                        assert_eq!(cancelled.status(), StatusCode::OK);
                        drop(cancelled);

                        ok_late_sent
                            .await
                            .expect("peer must send late DATA after RST_STREAM");

                        let reused = client
                            .get(&ok_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(reused.version(), Version::HTTP_2);
                        assert_eq!(reused.status(), StatusCode::OK);
                        assert_eq!(reused.text().await.unwrap(), "reused-after-reset");
                        assert_eq!(anchor.text().await.unwrap(), "anchor-finished");
                        assert_eq!(client.pool_stats().checkout_hits, 2);
                    })
                    .unwrap();
                    ok_server.join().unwrap();

                    // 2. max_concurrent_reset_streams(0) disables late-frame tracking so late DATA
                    //    on the reset stream terminates the connection with STREAM_CLOSED.
                    let (zero_url, zero_late_sent, zero_server) =
                        late_data_after_reset_peer(LateDataExpectation::TerminateStreamClosed);
                    $runtime::block_on(async {
                        let client = Client::builder()
                            .http2_max_concurrent_reset_streams(0)
                            .timeout(Duration::from_secs(5))
                            .build()
                            .unwrap();

                        let anchor = client
                            .get(&zero_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        let cancelled = client
                            .get(&zero_url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        drop(cancelled);

                        zero_late_sent
                            .await
                            .expect("peer must send late DATA after RST_STREAM");

                        let err = anchor.text().await.unwrap_err();
                        assert!(
                            matches!(
                                err.http_protocol(),
                                Some(HttpProtocolError::Http2Protocol {
                                    scope: Http2ErrorScope::Connection,
                                    reason_code: HttpProtocolError::H2_STREAM_CLOSED,
                                    ..
                                })
                            ),
                            "expected connection STREAM_CLOSED when max_concurrent_reset_streams(0), got {err:?}"
                        );
                    })
                    .unwrap();
                    zero_server.join().unwrap();
                }

                #[test]
                fn config_validation_rejects_invalid_values_and_final_setter_wins() {
                    assert!(matches!(
                        Client::builder()
                            .http2_initial_stream_window_size(0)
                            .build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.initial_stream_window_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder()
                            .http2_initial_stream_window_size(0x8000_0000)
                            .build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.initial_stream_window_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder()
                            .http2_initial_connection_window_size(65_534)
                            .build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.initial_connection_window_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder()
                            .http2_initial_connection_window_size(0x8000_0000)
                            .build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.initial_connection_window_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder().http2_max_frame_size(16_383).build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.max_frame_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder().http2_max_frame_size(16_777_216).build(),
                        Err(AioductError::InvalidConfig {
                            field: "http2.max_frame_size",
                            ..
                        })
                    ));
                    assert!(matches!(
                        Client::builder()
                            .http2_keep_alive_interval(Some(Duration::ZERO))
                            .build(),
                        Err(AioductError::ZeroLimit {
                            field: "http2.keep_alive_interval"
                        })
                    ));
                    assert!(matches!(
                        Client::builder()
                            .http2_keep_alive_timeout(Duration::ZERO)
                            .build(),
                        Err(AioductError::ZeroLimit {
                            field: "http2.keep_alive_timeout"
                        })
                    ));
                    assert!(matches!(
                        Client::builder().http2_max_header_list_size(0).build(),
                        Err(AioductError::ZeroLimit {
                            field: "http2.max_header_list_size"
                        })
                    ));
                    assert!(matches!(
                        Client::builder().http2_max_send_buf_size(0).build(),
                        Err(AioductError::ZeroLimit {
                            field: "http2.max_send_buf_size"
                        })
                    ));

                    // Overriding invalid settings with valid final values succeeds.
                    assert!(
                        Client::builder()
                            .http2(
                                Http2Config::new()
                                    .max_frame_size(1)
                                    .keep_alive_timeout(Duration::ZERO)
                            )
                            .http2_max_frame_size(16_384)
                            .http2_keep_alive_timeout(Duration::from_secs(5))
                            .build()
                            .is_ok()
                    );
                }

                #[test]
                fn h2_concurrent_requests() {
                    use std::convert::Infallible;
                    use std::sync::Arc;
                    use std::sync::atomic::{AtomicU32, Ordering};

                    use aioduct_test_server::h2::h2_server_with;
                    use aioduct_test_support::LoopbackThread;
                    use bytes::Bytes;
                    use futures_util::future::join_all;
                    use http_body_util::Full;
                    use hyper::Response;

                    let request_count = Arc::new(AtomicU32::new(0));
                    let count_clone = Arc::clone(&request_count);
                    let (_server, (addr, _counter)) = LoopbackThread::spawn(h2_server_with(
                        move |_req| {
                            let count = Arc::clone(&count_clone);
                            async move {
                                count.fetch_add(1, Ordering::SeqCst);
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("h2 ok"))))
                            }
                        },
                    ));

                    $runtime::block_on(async {
                        let client = Client::builder().build().unwrap();
                        let url = format!("http://{addr}/");
                        let bodies = join_all((0..20).map(|_| {
                            let client = client.clone();
                            let url = url.clone();
                            async move {
                                let resp = client
                                    .get(&url)
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(resp.status(), StatusCode::OK);
                                resp.text().await.unwrap()
                            }
                        }))
                        .await;
                        for body in bodies {
                            assert_eq!(body, "h2 ok");
                        }
                    })
                    .unwrap();

                    assert_eq!(request_count.load(Ordering::SeqCst), 20);
                }

                #[test]
                fn h2_post_with_body() {
                    use std::convert::Infallible;

                    use aioduct_test_server::h2::h2_server_with;
                    use aioduct_test_support::LoopbackThread;
                    use bytes::Bytes;
                    use http_body_util::{BodyExt, Full};
                    use hyper::Response;

                    let (_server, (addr, _counter)) = LoopbackThread::spawn(h2_server_with(
                        |req| async move {
                            assert_eq!(req.method(), "POST");
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                body.to_vec(),
                            ))))
                        },
                    ));

                    $runtime::block_on(async {
                        let client = Client::builder().build().unwrap();
                        let resp = client
                            .post(&format!("http://{addr}/"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .body("h2 body data")
                            .send()
                            .await
                            .unwrap();

                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "h2 body data");
                    })
                    .unwrap();
                }

                // H2ConnectGuard should clean up connecting_h2 state when connection fails,
                // allowing subsequent requests to succeed instead of deadlocking.
                #[test]
                fn h2_connect_guard_cleans_up_on_failure() {
                    use std::convert::Infallible;

                    use aioduct_test_server::h2::h2_server_with;
                    use aioduct_test_support::LoopbackThread;
                    use bytes::Bytes;
                    use http_body_util::Full;
                    use hyper::Response;

                    let (_server, (addr, _counter)) = LoopbackThread::spawn(h2_server_with(
                        |_req| async {
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok"))))
                        },
                    ));

                    $runtime::block_on(async {
                        let client = Client::builder()
                            .timeout(Duration::from_secs(2))
                            .build()
                            .unwrap();

                        let bad_result = client.get("http://127.0.0.1:1/").unwrap().send().await;
                        assert!(bad_result.is_err(), "connection to port 1 should fail");

                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "ok");
                    })
                    .unwrap();
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    http2_config_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    http2_config_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    http2_config_contract!(compio, CompioRuntime, CompioClient);
}
