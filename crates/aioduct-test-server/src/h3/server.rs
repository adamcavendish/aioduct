//! Minimal RFC 9114 HTTP/3 server connection and request stream built on
//! `quinn-proto` QUIC streams.

use std::fmt;

use bytes::Bytes;
use http::{HeaderMap, Request, Response};

use super::proto::frame::{
    CONTROL_STREAM_TYPE, FRAME_DATA, FRAME_HEADERS, FRAME_SETTINGS, FrameAction, FrameDecoder,
    FrameItem, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE, encode_data_header,
    encode_goaway_frame, encode_headers_frame,
};
use super::proto::qpack::{
    decode_request_headers, decode_trailers, encode_response_headers, encode_trailers,
};
use super::proto::varint::{VarIntDecoder, encode_to_array};
use super::quic::{
    Connection, ConnectionError, ReadError, RecvStream, SendStream, VarInt, WriteError,
};

/// Maximum `HEADERS` frame size accepted by the test server (4 MiB).
const MAX_HEADERS_BYTES: u64 = 4 * 1024 * 1024;

/// RFC 9220 §3 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`0x08`).
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

/// RFC 9114 §8.1 HTTP/3 application error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Code(u64);

impl Code {
    pub const H3_NO_ERROR: Self = Self(0x100);
    pub const H3_GENERAL_PROTOCOL_ERROR: Self = Self(0x101);
    pub const H3_INTERNAL_ERROR: Self = Self(0x102);
    pub const H3_STREAM_CREATION_ERROR: Self = Self(0x103);
    pub const H3_CLOSED_CRITICAL_STREAM: Self = Self(0x104);
    pub const H3_FRAME_UNEXPECTED: Self = Self(0x105);
    pub const H3_FRAME_ERROR: Self = Self(0x106);
    pub const H3_EXCESSIVE_LOAD: Self = Self(0x107);
    pub const H3_ID_ERROR: Self = Self(0x108);
    pub const H3_SETTINGS_ERROR: Self = Self(0x109);
    pub const H3_MISSING_SETTINGS: Self = Self(0x10a);
    pub const H3_REQUEST_REJECTED: Self = Self(0x10b);
    pub const H3_REQUEST_CANCELLED: Self = Self(0x10c);
    pub const H3_REQUEST_INCOMPLETE: Self = Self(0x10d);
    pub const H3_MESSAGE_ERROR: Self = Self(0x10e);
    pub const H3_CONNECT_ERROR: Self = Self(0x10f);
    pub const H3_VERSION_FALLBACK: Self = Self(0x110);

    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

impl From<Code> for u64 {
    fn from(code: Code) -> Self {
        code.0
    }
}

impl From<u64> for Code {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<VarInt> for Code {
    fn from(value: VarInt) -> Self {
        Self(value.into_inner())
    }
}

impl From<Code> for VarInt {
    fn from(code: Code) -> Self {
        VarInt::from_u64(code.0).unwrap_or(VarInt::MAX)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H3({:#x})", self.0)
    }
}

/// Error returned by [`ServerConnection`], [`RequestResolver`], or [`H3RequestStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// The peer abruptly terminated the stream (`RESET_STREAM` or `STOP_SENDING`).
    RemoteTerminate { code: Code },
    /// The underlying QUIC connection closed or failed.
    Connection(ConnectionError),
    /// The stream was already closed locally.
    Closed,
    /// The peer violated HTTP/3 framing or QPACK encoding.
    Protocol(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RemoteTerminate { code } => write!(f, "remote terminated stream: {code}"),
            Self::Connection(err) => write!(f, "QUIC connection error: {err}"),
            Self::Closed => f.write_str("HTTP/3 stream closed"),
            Self::Protocol(msg) => write!(f, "HTTP/3 protocol error: {msg}"),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<ReadError> for StreamError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::Reset(code) => Self::RemoteTerminate {
                code: Code::from(code),
            },
            ReadError::ConnectionLost(err) => Self::Connection(err),
            ReadError::ClosedStream | ReadError::IllegalOrderedRead => Self::Closed,
        }
    }
}

impl From<WriteError> for StreamError {
    fn from(err: WriteError) -> Self {
        match err {
            WriteError::Stopped(code) => Self::RemoteTerminate {
                code: Code::from(code),
            },
            WriteError::ConnectionLost(err) => Self::Connection(err),
            WriteError::ClosedStream => Self::Closed,
        }
    }
}

/// Minimal HTTP/3 server connection over a [`quic::Connection`](Connection).
pub struct ServerConnection {
    conn: Connection,
    control_send: SendStream,
    last_accepted_stream_id: Option<u64>,
    last_goaway_id: Option<u64>,
}

/// Encode `(id, value)` pairs into an HTTP/3 `SETTINGS` frame payload.
pub fn encode_settings_pairs(pairs: &[(u64, u64)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for &(id, value) in pairs {
        let (id_buf, id_len) = encode_to_array(id).expect("setting id fits in QUIC varint");
        let (val_buf, val_len) = encode_to_array(value).expect("setting value fits in QUIC varint");
        payload.extend_from_slice(&id_buf[..id_len]);
        payload.extend_from_slice(&val_buf[..val_len]);
    }
    payload
}

impl ServerConnection {
    /// Initialize HTTP/3 on an established QUIC connection: opens the server
    /// control stream with empty `SETTINGS` and starts accepting peer
    /// unidirectional streams in the background.
    pub async fn new(conn: Connection) -> Result<Self, StreamError> {
        Self::new_with_settings(conn, &[]).await
    }

    /// Initialize HTTP/3 with a custom encoded `SETTINGS` frame payload.
    pub async fn new_with_settings(
        conn: Connection,
        settings_payload: &[u8],
    ) -> Result<Self, StreamError> {
        let mut control_send = conn.open_uni().await.map_err(StreamError::Connection)?;
        let (len_buf, len_bytes) = encode_to_array(settings_payload.len() as u64)
            .ok_or_else(|| StreamError::Protocol("SETTINGS payload exceeds QUIC varint".into()))?;
        let mut preface = Vec::with_capacity(2 + len_bytes + settings_payload.len());
        preface.push(CONTROL_STREAM_TYPE as u8);
        preface.push(FRAME_SETTINGS as u8);
        preface.extend_from_slice(&len_buf[..len_bytes]);
        preface.extend_from_slice(settings_payload);
        control_send.write_all(&preface).await?;

        let uni_conn = conn.clone();
        conn.runtime().spawn(Box::pin(async move {
            drive_peer_uni_streams(uni_conn).await;
        }));

        Ok(Self {
            conn,
            control_send,
            last_accepted_stream_id: None,
            last_goaway_id: None,
        })
    }

    /// Borrow the underlying QUIC server connection.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Accept the next client-initiated bidirectional stream as a
    /// [`RequestResolver`] without reading from the stream yet.
    pub async fn accept(&mut self) -> Result<Option<RequestResolver>, StreamError> {
        match self.conn.accept_bi().await {
            Ok((send, recv)) => {
                let id = u64::from(send.id());
                self.last_accepted_stream_id =
                    Some(self.last_accepted_stream_id.map_or(id, |prev| prev.max(id)));
                Ok(Some(RequestResolver { send, recv }))
            }
            Err(ConnectionError::ApplicationClosed(_) | ConnectionError::LocallyClosed) => Ok(None),
            Err(err) => Err(StreamError::Connection(err)),
        }
    }

    /// Send a `GOAWAY` frame permitting already-accepted streams plus
    /// `max_requests` additional request stream slots (matching RFC 9114 §5.2).
    pub async fn shutdown(&mut self, max_requests: usize) -> Result<(), StreamError> {
        let raw_id = self
            .last_accepted_stream_id
            .map(|id| id.saturating_add(4u64.saturating_mul(max_requests as u64)))
            .unwrap_or(0);
        let goaway_id = self.last_goaway_id.map_or(raw_id, |prev| prev.min(raw_id));
        self.last_goaway_id = Some(goaway_id);

        let frame = encode_goaway_frame(goaway_id)
            .ok_or_else(|| StreamError::Protocol("GOAWAY stream id exceeds QUIC varint".into()))?;
        self.control_send.write_all(&frame).await?;
        Ok(())
    }

    /// Abruptly finish (`FIN`) the server control stream to exercise client
    /// `H3_CLOSED_CRITICAL_STREAM` enforcement (RFC 9114 §6.2.1).
    pub fn finish_control_stream(&mut self) -> Result<(), StreamError> {
        self.control_send.finish().map_err(|_| StreamError::Closed)
    }

    /// Open a server-initiated Push unidirectional stream (`0x01`) to exercise
    /// client `H3_ID_ERROR` enforcement when no `MAX_PUSH_ID` was sent
    /// (RFC 9114 §§6.2.2, 7.2.7).
    pub async fn open_push_stream(&self) -> Result<(), StreamError> {
        let mut send = self
            .conn
            .open_uni()
            .await
            .map_err(StreamError::Connection)?;
        send.write_all(&[0x01, 0x00]).await?;
        Ok(())
    }

    /// Open a server-initiated GREASE unidirectional stream (`0x21`) so clients
    /// can prove RFC 9114 §6.2.3 unknown unidirectional stream tolerance.
    pub async fn open_grease_uni_stream(&self) -> Result<(), StreamError> {
        let mut send = self
            .conn
            .open_uni()
            .await
            .map_err(StreamError::Connection)?;
        send.write_all(&[0x21, b'g', b'r', b'e', b'a', b's', b'e'])
            .await?;
        send.finish().map_err(|_| StreamError::Closed)?;
        Ok(())
    }
}

async fn drive_peer_uni_streams(conn: Connection) {
    let mut held_critical_streams: Vec<RecvStream> = Vec::new();
    while let Ok(mut recv) = conn.accept_uni().await {
        let Some(stream_type) = read_varint(&mut recv).await else {
            continue;
        };
        match stream_type {
            CONTROL_STREAM_TYPE => {
                let drain_conn = conn.clone();
                conn.runtime().spawn(Box::pin(async move {
                    let mut recv = recv;
                    while let Ok(Some(_)) = recv.read_chunk(4096, true).await {}
                    let _ = drain_conn.closed().await;
                }));
            }
            QPACK_ENCODER_STREAM_TYPE | QPACK_DECODER_STREAM_TYPE => {
                // Keep critical QPACK streams open until connection teardown so
                // we never send STOP_SENDING on a critical stream (RFC 9114 §6.2.1).
                held_critical_streams.push(recv);
            }
            _ => {
                let _ = recv.stop(Code::H3_NO_ERROR.into());
            }
        }
    }
    drop(held_critical_streams);
}

async fn read_varint(recv: &mut RecvStream) -> Option<u64> {
    let mut decoder = VarIntDecoder::new();
    loop {
        let chunk = recv.read_chunk(1, true).await.ok()??;
        let (decoded, _) = decoder.feed(&chunk.bytes);
        if let Some(value) = decoded {
            return Some(value);
        }
    }
}

/// Newly accepted HTTP/3 request stream whose `HEADERS` frame has not been read yet.
pub struct RequestResolver {
    send: SendStream,
    recv: RecvStream,
}

impl RequestResolver {
    /// Read and decode the initial `HEADERS` frame and return `(Request, H3RequestStream)`.
    pub async fn resolve_request(mut self) -> Result<(Request<()>, H3RequestStream), StreamError> {
        let mut decoder = FrameDecoder::new();
        let mut unread = Bytes::new();

        let headers_payload = loop {
            if let Some(item) = decoder.decode_next(&mut unread, |ft, len| match ft {
                FRAME_HEADERS => {
                    if len > MAX_HEADERS_BYTES {
                        return Err(StreamError::Protocol("HEADERS frame too large".into()));
                    }
                    Ok(FrameAction::Buffer(len as usize))
                }
                FRAME_DATA => Err(StreamError::Protocol(
                    "received DATA frame before request HEADERS".into(),
                )),
                _ => Ok(FrameAction::Skip),
            })? {
                match item {
                    FrameItem::Buffered {
                        frame_type: FRAME_HEADERS,
                        payload,
                    } => break payload,
                    _ => {
                        return Err(StreamError::Protocol(
                            "unexpected frame before request HEADERS".into(),
                        ));
                    }
                }
            }

            match self.recv.read_chunk(64 * 1024, true).await? {
                Some(chunk) => unread = chunk.bytes,
                None => {
                    return Err(StreamError::Protocol(
                        "request stream ended before HEADERS frame".into(),
                    ));
                }
            }
        };

        let request = decode_request_headers(&headers_payload).map_err(StreamError::Protocol)?;
        Ok((
            request,
            H3RequestStream {
                send: self.send,
                recv: self.recv,
                decoder,
                unread,
                trailers: None,
                recv_done: false,
            },
        ))
    }
}

/// Bidirectional HTTP/3 request/response stream for server handlers.
pub struct H3RequestStream {
    send: SendStream,
    recv: RecvStream,
    decoder: FrameDecoder,
    unread: Bytes,
    trailers: Option<HeaderMap>,
    recv_done: bool,
}

impl H3RequestStream {
    /// Return the underlying QUIC bidirectional stream identifier.
    #[must_use]
    pub fn id(&self) -> VarInt {
        VarInt::from_u64(u64::from(self.send.id())).unwrap_or(VarInt::MAX)
    }

    /// Receive the next chunk of request body bytes (preserving `DATA` frame boundaries).
    pub async fn recv_data(&mut self) -> Result<Option<Bytes>, StreamError> {
        if self.recv_done {
            return Ok(None);
        }
        loop {
            if let Some(item) = self
                .decoder
                .decode_next(&mut self.unread, |ft, len| match ft {
                    FRAME_DATA => Ok(FrameAction::StreamData),
                    FRAME_HEADERS => {
                        if len > MAX_HEADERS_BYTES {
                            return Err(StreamError::Protocol("trailers frame too large".into()));
                        }
                        Ok(FrameAction::Buffer(len as usize))
                    }
                    _ => Ok(FrameAction::Skip),
                })?
            {
                match item {
                    FrameItem::Data(chunk) => return Ok(Some(chunk)),
                    FrameItem::EmptyData => continue,
                    FrameItem::Buffered {
                        frame_type: FRAME_HEADERS,
                        payload,
                    } => {
                        let trailers = decode_trailers(&payload).map_err(StreamError::Protocol)?;
                        self.trailers = Some(trailers);
                        self.recv_done = true;
                        return Ok(None);
                    }
                    FrameItem::Buffered { .. } => continue,
                }
            }

            match self.recv.read_chunk(64 * 1024, true).await? {
                Some(chunk) => self.unread = chunk.bytes,
                None => {
                    self.recv_done = true;
                    return Ok(None);
                }
            }
        }
    }

    /// Receive optional request trailers once the request body has ended.
    pub async fn recv_trailers(&mut self) -> Result<Option<HeaderMap>, StreamError> {
        if let Some(trailers) = self.trailers.take() {
            return Ok(Some(trailers));
        }
        while self.recv_data().await?.is_some() {}
        Ok(self.trailers.take())
    }

    /// Send an HTTP/3 response `HEADERS` frame (supports multiple `1xx` interim
    /// responses followed by a final response).
    pub async fn send_response(&mut self, response: Response<()>) -> Result<(), StreamError> {
        let qpack = encode_response_headers(&response);
        let frame = encode_headers_frame(&qpack)
            .ok_or_else(|| StreamError::Protocol("HEADERS frame too large".into()))?;
        self.send.write_all(&frame).await?;
        Ok(())
    }

    /// Send an HTTP/3 `DATA` frame containing `data`.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), StreamError> {
        if data.is_empty() {
            return Ok(());
        }
        let (header, header_len) = encode_data_header(data.len() as u64)
            .ok_or_else(|| StreamError::Protocol("DATA frame too large".into()))?;
        self.send.write_all(&header[..header_len]).await?;
        self.send.write_all(&data).await?;
        Ok(())
    }

    /// Send a trailing `HEADERS` frame.
    pub async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), StreamError> {
        let qpack = encode_trailers(&trailers);
        let frame = encode_headers_frame(&qpack)
            .ok_or_else(|| StreamError::Protocol("trailers frame too large".into()))?;
        self.send.write_all(&frame).await?;
        Ok(())
    }

    /// Finish the server response send stream cleanly (`FIN`).
    pub async fn finish(&mut self) -> Result<(), StreamError> {
        self.send.finish().map_err(|_| StreamError::Closed)
    }

    /// Send QUIC `STOP_SENDING(code)` to abort reading the client request stream.
    pub fn stop_sending(&mut self, code: Code) {
        let _ = self.recv.stop(code.into());
    }

    /// Send QUIC `RESET_STREAM(code)` to abort sending the server response stream.
    pub fn stop_stream(&mut self, code: Code) {
        let _ = self.send.reset(code.into());
    }

    /// Wait for the peer to send `STOP_SENDING` on the server's response stream.
    pub async fn stopped(&mut self) -> Result<Option<Code>, StreamError> {
        match self.send.stopped().await {
            Ok(Some(code)) => Ok(Some(Code::from(code))),
            Ok(None) => Ok(None),
            Err(err) => Err(StreamError::Connection(err)),
        }
    }
}
