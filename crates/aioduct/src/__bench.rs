use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::Request;
use http::header::HeaderName;
use http::uri::{Authority, Scheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::body::{BoxBodySend, StreamingBody};
use crate::core::time::MonoTime;
use crate::h2_h3_field_policy::{FieldDirection, is_forbidden_trailer_field};
use crate::h2_proto::client::{ClientConnection, ClientEvent};
use crate::h2_proto::frame::{
    self, FLAG_END_HEADERS, FLAG_END_STREAM, FrameHeader, TYPE_DATA, TYPE_HEADERS,
};
use crate::h2_proto::headers::{
    OutgoingBodyLength, decode_response_headers, encode_request_headers,
};
use crate::h2_proto::hpack::{Decoder, Encoder, Indexing};
use crate::h2_proto::settings::LocalSettings;
use crate::http2::Http2Config;
use crate::pool::{ConnectionPool, PoolKey, PooledConnection};
use crate::runtime::TokioRuntime;
use crate::runtime::tokio_rt::TokioIo;

pub struct BenchPool(ConnectionPool<BoxBodySend>);
pub struct BenchConn(PooledConnection<BoxBodySend>);
pub struct BenchKey(PoolKey);

pub fn new_pool(max_idle: usize, timeout: Duration) -> BenchPool {
    BenchPool(
        ConnectionPool::for_runtime::<TokioRuntime>()
            .without_reaper()
            .with_max_idle_per_host(max_idle)
            .with_idle_timeout(timeout),
    )
}

pub async fn make_h2_conn() -> BenchConn {
    let (client_io, mut server_io) = tokio::io::duplex(65536);

    tokio::spawn(async move {
        let mut preface = [0u8; 24];
        if server_io.read_exact(&mut preface).await.is_err() {
            return;
        }
        // Empty server SETTINGS frame to complete the client HTTP/2 preface.
        if server_io
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }
        let mut header = [0u8; 9];
        while server_io.read_exact(&mut header).await.is_ok() {
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            let mut payload = vec![0u8; len];
            if server_io.read_exact(&mut payload).await.is_err() {
                break;
            }
            if header[3] == 0x04 && (header[4] & 0x01) == 0 {
                let _ = server_io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
            }
        }
    });

    let conn = crate::TokioClient::new()
        .inner
        .connect_h2_prior_knowledge_with_observation(
            TokioIo::new(client_io),
            None,
            Default::default(),
        )
        .await
        .expect("h2 handshake");
    BenchConn(conn)
}

pub fn pool_key(host: &str) -> BenchKey {
    BenchKey(PoolKey::new(
        Scheme::HTTPS,
        host.parse::<Authority>().unwrap(),
    ))
}

pub fn set_sans(conn: &mut BenchConn, sans: Vec<String>) {
    conn.0.sans = std::sync::Arc::from(sans);
}

pub fn set_remote_addr(conn: &mut BenchConn, addr: SocketAddr) {
    conn.0.remote_addr = Some(addr);
}

pub fn checkin(pool: &BenchPool, key: BenchKey, conn: BenchConn) {
    let mut conn = conn.0.with_created_at(pool.0.clock().now());
    tokio::spawn(pool.0.track_exchanges(&key.0, &mut conn, true));
    let first = conn
        .take_active_stream_permit()
        .expect("registered H2 exchange");
    pool.0.checkin(key.0, conn);
    drop(first);
}

pub fn checkout_coalesced(pool: &BenchPool, target_host: &str, resolved_addr: SocketAddr) -> bool {
    pool.0
        .checkout_coalesced(target_host, resolved_addr, &crate::pool::ProxyRoute::DIRECT)
        .is_some()
}

pub fn checkout(pool: &BenchPool, key: &BenchKey) -> Option<BenchConn> {
    pool.0.checkout(&key.0).map(BenchConn)
}

pub fn wrap_read_timeout_body(
    body: crate::body::StreamingBody,
    duration: Duration,
) -> crate::body::StreamingBody {
    StreamingBody::new(crate::timeout::ReadTimeoutBody::<_, TokioRuntime>::new(
        body, duration,
    ))
}

pub fn wrap_bandwidth_body(
    body: crate::body::StreamingBody,
    limiter: crate::bandwidth::BandwidthLimiter,
) -> crate::body::StreamingBody {
    StreamingBody::new(crate::bandwidth::BandwidthBody::<_, TokioRuntime>::new(
        body,
        limiter.into_attached(),
    ))
}

pub fn make_full_body(total_size: usize) -> crate::body::StreamingBody {
    StreamingBody::new(http_body_util::Full::new(bytes::Bytes::from(vec![
        b'X';
        total_size
    ])))
}

pub struct BenchHpackEncoder {
    encoder: Encoder,
    out: Vec<u8>,
}

impl BenchHpackEncoder {
    pub fn new() -> Self {
        Self {
            encoder: Encoder::default(),
            out: Vec::with_capacity(512),
        }
    }

    pub fn encode_request(&mut self, request: &Request<()>) -> usize {
        self.out.clear();
        encode_request_headers(
            &mut self.encoder,
            request,
            OutgoingBodyLength::Streaming,
            None,
            &mut self.out,
        )
        .expect("valid bench request headers");
        self.out.len()
    }

    pub fn encode_raw_fields(&mut self, fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.encoder.begin_block(&mut out);
        for &(name, value) in fields {
            self.encoder
                .encode_field(name, value, Indexing::Incremental, &mut out);
        }
        out
    }
}

impl Default for BenchHpackEncoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct BenchHpackDecoder {
    decoder: Decoder,
}

impl BenchHpackDecoder {
    pub fn new() -> Self {
        Self {
            decoder: Decoder::default(),
        }
    }

    pub fn decode_response(&mut self, block: &[u8]) -> usize {
        let head = decode_response_headers(&mut self.decoder, block, 64 * 1024, false, false)
            .expect("valid bench response headers");
        head.headers.len()
    }
}

impl Default for BenchHpackDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BenchFieldDirection {
    Request,
    Response,
}

pub fn count_forbidden_trailers(names: &[&HeaderName], direction: BenchFieldDirection) -> usize {
    let dir = match direction {
        BenchFieldDirection::Request => FieldDirection::Request,
        BenchFieldDirection::Response => FieldDirection::Response,
    };
    names
        .iter()
        .filter(|name| is_forbidden_trailer_field(dir, name))
        .count()
}

pub struct BenchH2Proto {
    conn: ClientConnection,
    now: MonoTime,
    wire_in: BytesMut,
    resp_block: Vec<u8>,
    ok_block: Vec<u8>,
}

impl BenchH2Proto {
    pub fn new() -> Self {
        let now = MonoTime::ZERO;
        let cfg = Http2Config::new()
            .initial_stream_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024);
        let mut conn = ClientConnection::new(LocalSettings::from_config(Some(&cfg)), now);
        // Drain client preface + SETTINGS and feed peer SETTINGS + SETTINGS ACK.
        let out_len = conn.outgoing_bytes().len();
        conn.advance_outgoing(out_len);
        let mut peer_init = BytesMut::with_capacity(64);
        frame::encode_settings(&[], &mut peer_init);
        frame::encode_settings_ack(&mut peer_init);
        conn.feed_bytes(&peer_init, now);
        let out_len = conn.outgoing_bytes().len();
        conn.advance_outgoing(out_len);
        while conn.poll_event().is_some() {}

        // Pre-build a steady-state response header block (using Without indexing
        // so the server block can be replayed identically across iterations).
        let mut resp_encoder = Encoder::default();
        let mut resp_block = Vec::with_capacity(256);
        resp_encoder.begin_block(&mut resp_block);
        for &(name, value) in &[
            (b":status".as_slice(), b"200".as_slice()),
            (b"content-type", b"application/json; charset=utf-8"),
            (
                b"cache-control",
                b"public, max-age=60, stale-while-revalidate=30",
            ),
            (b"etag", b"\"bench-v1-abcdef0123456789\""),
            (b"vary", b"accept-encoding, origin"),
            (b"server", b"aioduct-bench/1.0"),
            (b"x-request-id", b"req-0192837465abcdef"),
            (b"x-ratelimit-remaining", b"998"),
        ] {
            resp_encoder.encode_field(name, value, Indexing::Without, &mut resp_block);
        }

        let mut ok_block = Vec::with_capacity(8);
        resp_encoder.begin_block(&mut ok_block);
        resp_encoder.encode_field(b":status", b"200", Indexing::Without, &mut ok_block);

        Self {
            conn,
            now,
            wire_in: BytesMut::with_capacity(8192),
            resp_block,
            ok_block,
        }
    }

    fn maybe_reset_conn(&mut self) {
        if self.conn.is_stream_id_exhausted() {
            *self = Self::new();
        }
    }

    pub fn roundtrip_control_and_data(&mut self, request: &Request<()>, body: &[u8]) -> usize {
        self.maybe_reset_conn();
        let req_payload = Bytes::from_static(&[b'r'; 1024]);
        let stream_id = self
            .conn
            .open_stream(request, false, Some(req_payload.len() as u64), self.now)
            .expect("open_stream");
        self.conn.send_data(stream_id, req_payload.clone(), true);
        let sent_req = self.conn.outgoing_bytes().len();
        self.conn.advance_outgoing(sent_req);

        self.wire_in.clear();
        frame::encode_window_update(0, req_payload.len() as u32, &mut self.wire_in);
        frame::encode_ping(false, *b"benchpng", &mut self.wire_in);
        FrameHeader {
            length: self.resp_block.len() as u32,
            frame_type: TYPE_HEADERS,
            flags: FLAG_END_HEADERS,
            stream_id,
        }
        .encode(&mut self.wire_in);
        self.wire_in.extend_from_slice(&self.resp_block);
        FrameHeader {
            length: body.len() as u32,
            frame_type: TYPE_DATA,
            flags: FLAG_END_STREAM,
            stream_id,
        }
        .encode(&mut self.wire_in);
        self.wire_in.extend_from_slice(body);

        if let Some(next) = self.now.checked_add(Duration::from_millis(50)) {
            self.now = next;
        } else {
            *self = Self::new();
        }
        self.conn.feed_bytes(&self.wire_in, self.now);
        let mut received = 0usize;
        while let Some(ev) = self.conn.poll_event() {
            if let ClientEvent::ResponseData { data, .. } = ev {
                let len = data.len();
                received += len;
                if len > 0 {
                    self.conn
                        .release_recv_capacity(stream_id, len as u32, self.now);
                }
            }
        }
        let sent_ctrl = self.conn.outgoing_bytes().len();
        self.conn.advance_outgoing(sent_ctrl);
        received + sent_req + sent_ctrl
    }

    pub fn upload_small_chunks(&mut self, request: &Request<()>, chunks: &[Bytes]) -> usize {
        self.upload_small_chunks_with_mode(request, chunks, UploadBatchMode::PerChunk)
    }

    pub fn upload_small_chunks_coalesced(
        &mut self,
        request: &Request<()>,
        chunks: &[Bytes],
    ) -> usize {
        self.upload_small_chunks_with_mode(request, chunks, UploadBatchMode::Coalesced)
    }

    fn upload_small_chunks_with_mode(
        &mut self,
        request: &Request<()>,
        chunks: &[Bytes],
        mode: UploadBatchMode,
    ) -> usize {
        self.maybe_reset_conn();
        let total: u64 = chunks.iter().map(|c| c.len() as u64).sum();
        let stream_id = self
            .conn
            .open_stream(request, false, Some(total), self.now)
            .expect("open_stream");
        let last_idx = chunks.len().saturating_sub(1);
        match mode {
            UploadBatchMode::PerChunk => {
                for (i, chunk) in chunks.iter().enumerate() {
                    self.conn.send_data(stream_id, chunk.clone(), i == last_idx);
                }
            }
            UploadBatchMode::Coalesced => {
                for (i, chunk) in chunks.iter().enumerate() {
                    let _ = self
                        .conn
                        .queue_data(stream_id, chunk.clone(), i == last_idx);
                }
                self.conn.flush_queued_data();
            }
        }
        let mut wire_bytes = 0usize;
        while !self.conn.outgoing_bytes().is_empty() {
            let n = self.conn.outgoing_bytes().len();
            wire_bytes += n;
            self.conn.advance_outgoing(n);
        }

        // Complete response and replenish peer send window so steady-state iterations never stall.
        self.wire_in.clear();
        frame::encode_window_update(0, total as u32, &mut self.wire_in);
        FrameHeader {
            length: self.ok_block.len() as u32,
            frame_type: TYPE_HEADERS,
            flags: FLAG_END_HEADERS | FLAG_END_STREAM,
            stream_id,
        }
        .encode(&mut self.wire_in);
        self.wire_in.extend_from_slice(&self.ok_block);
        self.conn.feed_bytes(&self.wire_in, self.now);
        while self.conn.poll_event().is_some() {}
        let ctrl = self.conn.outgoing_bytes().len();
        self.conn.advance_outgoing(ctrl);
        wire_bytes
    }
}

impl Default for BenchH2Proto {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum UploadBatchMode {
    PerChunk,
    Coalesced,
}
