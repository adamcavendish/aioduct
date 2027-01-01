//! RFC 9114 §8.1, RFC 9204 §6, and RFC 9297 §5.2 HTTP/3 application error codes
//! and Sans-IO protocol rejection outcomes.

use std::borrow::Cow;

use crate::HttpProtocolError;
#[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
use crate::{HttpProtocolVersion, PeerOrigin};

/// HTTP/3, QPACK, or HTTP Datagram 62-bit application error code.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) struct H3ErrorCode(pub(crate) u64);

#[allow(
    dead_code,
    reason = "full RFC 9114 §8.1 / RFC 9204 §6 / RFC 9297 §5.2 HTTP/3 error code registry"
)]
impl H3ErrorCode {
    /// RFC 9297 §5.2 `H3_DATAGRAM_ERROR` (`0x0033`).
    pub(crate) const H3_DATAGRAM_ERROR: Self = Self(HttpProtocolError::H3_DATAGRAM_ERROR);
    /// RFC 9114 §8.1 `H3_NO_ERROR` (`0x0100`).
    pub(crate) const H3_NO_ERROR: Self = Self(HttpProtocolError::H3_NO_ERROR);
    /// RFC 9114 §8.1 `H3_GENERAL_PROTOCOL_ERROR` (`0x0101`).
    pub(crate) const H3_GENERAL_PROTOCOL_ERROR: Self =
        Self(HttpProtocolError::H3_GENERAL_PROTOCOL_ERROR);
    /// RFC 9114 §8.1 `H3_INTERNAL_ERROR` (`0x0102`).
    pub(crate) const H3_INTERNAL_ERROR: Self = Self(HttpProtocolError::H3_INTERNAL_ERROR);
    /// RFC 9114 §8.1 `H3_STREAM_CREATION_ERROR` (`0x0103`).
    pub(crate) const H3_STREAM_CREATION_ERROR: Self =
        Self(HttpProtocolError::H3_STREAM_CREATION_ERROR);
    /// RFC 9114 §8.1 `H3_CLOSED_CRITICAL_STREAM` (`0x0104`).
    pub(crate) const H3_CLOSED_CRITICAL_STREAM: Self =
        Self(HttpProtocolError::H3_CLOSED_CRITICAL_STREAM);
    /// RFC 9114 §8.1 `H3_FRAME_UNEXPECTED` (`0x0105`).
    pub(crate) const H3_FRAME_UNEXPECTED: Self = Self(HttpProtocolError::H3_FRAME_UNEXPECTED);
    /// RFC 9114 §8.1 `H3_FRAME_ERROR` (`0x0106`).
    pub(crate) const H3_FRAME_ERROR: Self = Self(HttpProtocolError::H3_FRAME_ERROR);
    /// RFC 9114 §8.1 `H3_EXCESSIVE_LOAD` (`0x0107`).
    pub(crate) const H3_EXCESSIVE_LOAD: Self = Self(HttpProtocolError::H3_EXCESSIVE_LOAD);
    /// RFC 9114 §8.1 `H3_ID_ERROR` (`0x0108`).
    pub(crate) const H3_ID_ERROR: Self = Self(HttpProtocolError::H3_ID_ERROR);
    /// RFC 9114 §8.1 `H3_SETTINGS_ERROR` (`0x0109`).
    pub(crate) const H3_SETTINGS_ERROR: Self = Self(HttpProtocolError::H3_SETTINGS_ERROR);
    /// RFC 9114 §8.1 `H3_MISSING_SETTINGS` (`0x010a`).
    pub(crate) const H3_MISSING_SETTINGS: Self = Self(HttpProtocolError::H3_MISSING_SETTINGS);
    /// RFC 9114 §8.1 `H3_REQUEST_REJECTED` (`0x010b`).
    pub(crate) const H3_REQUEST_REJECTED: Self = Self(HttpProtocolError::H3_REQUEST_REJECTED);
    /// RFC 9114 §8.1 `H3_REQUEST_CANCELLED` (`0x010c`).
    pub(crate) const H3_REQUEST_CANCELLED: Self = Self(HttpProtocolError::H3_REQUEST_CANCELLED);
    /// RFC 9114 §8.1 `H3_REQUEST_INCOMPLETE` (`0x010d`).
    pub(crate) const H3_REQUEST_INCOMPLETE: Self = Self(HttpProtocolError::H3_REQUEST_INCOMPLETE);
    /// RFC 9114 §8.1 `H3_MESSAGE_ERROR` (`0x010e`).
    pub(crate) const H3_MESSAGE_ERROR: Self = Self(HttpProtocolError::H3_MESSAGE_ERROR);
    /// RFC 9114 §8.1 `H3_CONNECT_ERROR` (`0x010f`).
    pub(crate) const H3_CONNECT_ERROR: Self = Self(HttpProtocolError::H3_CONNECT_ERROR);
    /// RFC 9114 §8.1 `H3_VERSION_FALLBACK` (`0x0110`).
    pub(crate) const H3_VERSION_FALLBACK: Self = Self(HttpProtocolError::H3_VERSION_FALLBACK);
    /// RFC 9204 §6 `QPACK_DECOMPRESSION_FAILED` (`0x0200`).
    pub(crate) const QPACK_DECOMPRESSION_FAILED: Self =
        Self(HttpProtocolError::QPACK_DECOMPRESSION_FAILED);
    /// RFC 9204 §6 `QPACK_ENCODER_STREAM_ERROR` (`0x0201`).
    pub(crate) const QPACK_ENCODER_STREAM_ERROR: Self =
        Self(HttpProtocolError::QPACK_ENCODER_STREAM_ERROR);
    /// RFC 9204 §6 `QPACK_DECODER_STREAM_ERROR` (`0x0202`).
    pub(crate) const QPACK_DECODER_STREAM_ERROR: Self =
        Self(HttpProtocolError::QPACK_DECODER_STREAM_ERROR);

    /// Return the raw 62-bit numeric code.
    #[inline]
    pub(crate) const fn value(self) -> u64 {
        self.0
    }

    /// Return the canonical RFC identifier name for known HTTP/3, QPACK, and
    /// HTTP Datagram error codes.
    pub(crate) const fn name(self) -> Option<&'static str> {
        crate::error::http_protocol::h3_error_code_name(self.0)
    }
}

/// Connection-fatal HTTP/3 protocol violation that requires closing the QUIC
/// connection with `code` and `reason` (RFC 9114 §8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct H3ConnectionClose {
    pub(crate) code: H3ErrorCode,
    pub(crate) reason: Cow<'static, str>,
}

impl H3ConnectionClose {
    #[inline]
    pub(crate) fn new(code: H3ErrorCode, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }

    #[inline]
    pub(crate) fn frame_error(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_FRAME_ERROR, reason)
    }

    #[inline]
    pub(crate) fn frame_unexpected(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_FRAME_UNEXPECTED, reason)
    }

    #[inline]
    pub(crate) fn excessive_load(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_EXCESSIVE_LOAD, reason)
    }

    #[inline]
    pub(crate) fn id_error(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_ID_ERROR, reason)
    }

    #[inline]
    pub(crate) fn settings_error(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_SETTINGS_ERROR, reason)
    }

    #[inline]
    pub(crate) fn missing_settings(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_MISSING_SETTINGS, reason)
    }

    #[inline]
    pub(crate) fn stream_creation(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_STREAM_CREATION_ERROR, reason)
    }

    #[inline]
    pub(crate) fn closed_critical_stream(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::H3_CLOSED_CRITICAL_STREAM, reason)
    }

    #[inline]
    pub(crate) fn qpack_decompression(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::QPACK_DECOMPRESSION_FAILED, reason)
    }

    #[inline]
    pub(crate) fn qpack_encoder_stream(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::QPACK_ENCODER_STREAM_ERROR, reason)
    }

    #[inline]
    pub(crate) fn qpack_decoder_stream(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new(H3ErrorCode::QPACK_DECODER_STREAM_ERROR, reason)
    }

    /// Convert into `aioduct`'s public value-typed [`HttpProtocolError`].
    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    pub(crate) fn into_protocol_error(self) -> HttpProtocolError {
        HttpProtocolError::Http3Connection {
            origin: PeerOrigin::Local,
            code: Some(self.code.value()),
            message: if self.reason.is_empty() {
                "local HTTP/3 protocol error".to_owned()
            } else {
                self.reason.into_owned()
            },
        }
    }
}

/// Stream-level or connection-level rejection emitted by the HTTP/3 response
/// stream state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum H3StreamRejection {
    /// Connection-fatal protocol error; the transport MUST close the QUIC
    /// connection with `code` and fail all exchanges.
    Connection(H3ConnectionClose),
    /// Stream-local protocol error (for example `H3_MESSAGE_ERROR`); the
    /// transport MUST stop reading with `code` without closing the connection.
    Stream {
        code: H3ErrorCode,
        reason: Cow<'static, str>,
    },
    /// Stream-local `Content-Length` or contentless-response framing violation
    /// (RFC 9114 §4.1.2); the transport MUST stop reading with
    /// `H3_MESSAGE_ERROR` and surface [`crate::error::AioductError::InvalidHeader`].
    BodyFraming(String),
    /// Received field section exceeded `SETTINGS_MAX_FIELD_SECTION_SIZE`
    /// (RFC 9114 §4.2.2); the transport MUST stop reading with
    /// `H3_REQUEST_CANCELLED` without closing the connection.
    HeaderTooLarge { actual_size: u64, max_size: u64 },
}

impl H3StreamRejection {
    #[inline]
    pub(crate) fn message_error(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::Stream {
            code: H3ErrorCode::H3_MESSAGE_ERROR,
            reason: reason.into(),
        }
    }

    #[inline]
    pub(crate) fn body_framing(error: crate::error::AioductError) -> Self {
        match error {
            crate::error::AioductError::InvalidHeader(msg) => Self::BodyFraming(msg),
            other => Self::message_error(other.to_string()),
        }
    }

    /// Convert into `aioduct`'s public [`crate::error::AioductError`].
    #[cfg(any(all(feature = "http3", feature = "rustls"), feature = "__fuzz", test))]
    pub(crate) fn into_aioduct_error(self) -> crate::error::AioductError {
        match self {
            Self::BodyFraming(message) => crate::error::AioductError::InvalidHeader(message),
            Self::Connection(close) => {
                crate::error::AioductError::HttpProtocol(close.into_protocol_error())
            }
            Self::Stream { code, reason } => {
                crate::error::AioductError::HttpProtocol(HttpProtocolError::Http3Stream {
                    code: Some(code.value()),
                    message: if reason.is_empty() {
                        "HTTP/3 stream protocol error".to_owned()
                    } else {
                        reason.into_owned()
                    },
                })
            }
            Self::HeaderTooLarge {
                actual_size,
                max_size,
            } => crate::error::AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
                version: Some(HttpProtocolVersion::Http3),
                message: format!("header block size {actual_size} exceeds maximum {max_size}"),
            }),
        }
    }
}

impl From<H3ConnectionClose> for H3StreamRejection {
    fn from(close: H3ConnectionClose) -> Self {
        Self::Connection(close)
    }
}
