use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use crate::error::AioductError;

/// Value for the HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) Extended CONNECT
/// `:protocol` pseudo-header.
///
/// Pass to `RequestBuilder::protocol` (or insert into a forwarded `CONNECT`
/// request's [`http::Extensions`]) to initiate an Extended CONNECT stream (for
/// example, `Protocol::from_static("websocket")`).
///
/// When forwarding requests from a `hyper` HTTP/2 server, bridge
/// `hyper::ext::Protocol` by converting via `Protocol::from(proto.as_str())`.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Protocol(Cow<'static, str>);

impl Protocol {
    /// Create a [`Protocol`] from a static string slice without allocating.
    pub const fn from_static(value: &'static str) -> Self {
        Self(Cow::Borrowed(value))
    }

    /// Return the protocol token as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Protocol {
    fn from(value: &str) -> Self {
        Self(Cow::Owned(value.to_owned()))
    }
}

impl From<String> for Protocol {
    fn from(value: String) -> Self {
        Self(Cow::Owned(value))
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<str> for Protocol {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.0, f)
    }
}

/// Configuration for HTTP/2 connections.
///
/// These settings are applied during the HTTP/2 handshake when the client
/// negotiates an HTTP/2 connection (via ALPN over TLS, prior-knowledge h2c,
/// or adaptive h2c).
///
/// Invalid values are validated lazily by [`Http2Config::validate`] and by
/// `HttpEngineBuilder::build` rather than panicking in setters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
pub struct Http2Config {
    pub(crate) initial_stream_window_size: Option<u32>,
    pub(crate) initial_connection_window_size: Option<u32>,
    pub(crate) max_frame_size: Option<u32>,
    pub(crate) adaptive_window: Option<bool>,
    pub(crate) keep_alive_interval: Option<Duration>,
    pub(crate) keep_alive_timeout: Option<Duration>,
    pub(crate) keep_alive_while_idle: Option<bool>,
    pub(crate) max_header_list_size: Option<u32>,
    pub(crate) max_send_buf_size: Option<usize>,
    pub(crate) max_concurrent_reset_streams: Option<usize>,
}

impl Http2Config {
    /// Minimum allowed `SETTINGS_MAX_FRAME_SIZE` in octets (RFC 9113 §§4.2, 6.5.2).
    pub(crate) const MIN_MAX_FRAME_SIZE: u32 = 16_384;
    /// Maximum allowed `SETTINGS_MAX_FRAME_SIZE` in octets (RFC 9113 §§4.2, 6.5.2).
    pub(crate) const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;
    /// Default HTTP/2 maximum frame payload size in octets.
    pub(crate) const DEFAULT_MAX_FRAME_SIZE: usize = Self::MIN_MAX_FRAME_SIZE as usize;
    /// Minimum initial connection-level flow-control window size in octets (RFC 9113 §6.9.2).
    pub(crate) const MIN_CONNECTION_WINDOW_SIZE: u32 = 65_535;
    /// Maximum HTTP/2 flow-control window size in octets (`2^31 - 1`, RFC 9113 §§6.5.2, 6.9.1).
    pub(crate) const MAX_FLOW_CONTROL_WINDOW: u32 = 0x7fff_ffff;

    /// Create a new HTTP/2 config with all fields unset (use protocol defaults).
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the initial stream-level flow control window size (bytes).
    ///
    /// Valid range: `1..=2_147_483_647` (must be at least 1 so responses can
    /// make progress, and at most `2^31 - 1` per RFC 9113 §§6.5.2 and 6.9.1).
    /// Out-of-range values fail [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::InvalidConfig`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn initial_stream_window_size(mut self, size: u32) -> Self {
        self.initial_stream_window_size = Some(size);
        self
    }

    /// Set the initial connection-level flow control window size (bytes).
    ///
    /// Valid range: `65_535..=2_147_483_647` (`2^16 - 1..=2^31 - 1`, RFC 9113 §§6.9.1 and 6.9.2).
    /// The HTTP/2 connection flow-control window starts at 65,535 octets and can
    /// only be grown with `WINDOW_UPDATE`, never shrunk below 65,535.
    ///
    /// When set explicitly, this value is applied independently of
    /// [`initial_stream_window_size`](Self::initial_stream_window_size) (effective
    /// receive flow control is bounded by `min(stream_window, connection_window)`).
    /// When left unset, the default 5 MiB connection window is automatically raised
    /// to at least `initial_stream_window_size`.
    ///
    /// Out-of-range values fail [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::InvalidConfig`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn initial_connection_window_size(mut self, size: u32) -> Self {
        self.initial_connection_window_size = Some(size);
        self
    }

    /// Set the max HTTP/2 frame size (bytes).
    ///
    /// Valid range: `16_384..=16_777_215` (`2^14..=2^24 - 1`, RFC 9113 §§4.2 and 6.5.2).
    /// Out-of-range values fail [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::InvalidConfig`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn max_frame_size(mut self, size: u32) -> Self {
        self.max_frame_size = Some(size);
        self
    }

    /// Enable or disable adaptive BDP flow-control window sizing.
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn adaptive_window(mut self, enabled: bool) -> Self {
        self.adaptive_window = Some(enabled);
        self
    }

    /// Set the interval for HTTP/2 `PING` frames to keep the connection alive.
    ///
    /// Pass `None` to disable periodic keep-alive frames (the default).
    /// `Some(Duration::ZERO)` fails [`validate`](Self::validate) and client
    /// `build()` with [`AioductError::ZeroLimit`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive_interval = interval;
        self
    }

    /// Set the timeout for HTTP/2 `PING` acknowledgements (default: 20s).
    ///
    /// `Duration::ZERO` fails [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::ZeroLimit`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn keep_alive_timeout(mut self, timeout: Duration) -> Self {
        self.keep_alive_timeout = Some(timeout);
        self
    }

    /// Send keep-alive `PING`s even when there are no open streams.
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn keep_alive_while_idle(mut self, enabled: bool) -> Self {
        self.keep_alive_while_idle = Some(enabled);
        self
    }

    /// Set the max size of a received header list (bytes, RFC 9113 §6.5.2).
    ///
    /// Zero fails [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn max_header_list_size(mut self, size: u32) -> Self {
        self.max_header_list_size = Some(size);
        self
    }

    /// Set the max write buffer size per stream (bytes).
    ///
    /// Applies uniformly to regular request uploads and `CONNECT` / Extended
    /// `CONNECT` tunnels. Zero fails [`validate`](Self::validate) and client
    /// `build()` with [`AioductError::ZeroLimit`].
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn max_send_buf_size(mut self, size: usize) -> Self {
        self.max_send_buf_size = Some(size);
        self
    }

    /// Set the max number of concurrent locally-reset streams retained for
    /// late-frame tolerance.
    ///
    /// Zero disables late-frame tracking for locally reset streams.
    #[must_use = "an Http2Config does nothing unless passed to HttpEngineBuilder::http2"]
    pub fn max_concurrent_reset_streams(mut self, max: usize) -> Self {
        self.max_concurrent_reset_streams = Some(max);
        self
    }

    /// Validate all configured HTTP/2 parameters against RFC 9113 and safety bounds.
    ///
    /// Returns [`AioductError::InvalidConfig`] for out-of-range RFC protocol
    /// settings and [`AioductError::ZeroLimit`] for positive-only settings set
    /// to zero.
    pub fn validate(&self) -> Result<(), AioductError> {
        if let Some(size) = self.initial_stream_window_size {
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# Values above the maximum flow-control window size of 2^31-1 MUST
            //# be treated as a connection error (Section 5.4.1) of type
            //# FLOW_CONTROL_ERROR.
            //
            //= references/rfc/rfc9113.txt#section-6.9.1
            //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
            //# octets.
            if !(1..=Self::MAX_FLOW_CONTROL_WINDOW).contains(&size) {
                return Err(AioductError::InvalidConfig {
                    field: "http2.initial_stream_window_size",
                    message: format!(
                        "must be between 1 and {} (max per RFC 9113 §§6.5.2, 6.9.1), got {size}",
                        Self::MAX_FLOW_CONTROL_WINDOW
                    ),
                });
            }
        }
        if let Some(size) = self.initial_connection_window_size {
            //= references/rfc/rfc9113.txt#section-6.9.1
            //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
            //# octets.
            if !(Self::MIN_CONNECTION_WINDOW_SIZE..=Self::MAX_FLOW_CONTROL_WINDOW).contains(&size) {
                return Err(AioductError::InvalidConfig {
                    field: "http2.initial_connection_window_size",
                    message: format!(
                        "must be between {} and {} (RFC 9113 §§6.9.1, 6.9.2), got {size}",
                        Self::MIN_CONNECTION_WINDOW_SIZE,
                        Self::MAX_FLOW_CONTROL_WINDOW
                    ),
                });
            }
        }
        if let Some(size) = self.max_frame_size {
            //= references/rfc/rfc9113.txt#section-4.2
            //# The size of a frame payload is limited by the maximum size that a
            //# receiver advertises in the SETTINGS_MAX_FRAME_SIZE setting.  This
            //# setting can have any value between 2^14 (16,384) and 2^24-1
            //# (16,777,215) octets, inclusive.
            //
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# The initial value is 2^14 (16,384) octets.  The value advertised
            //# by an endpoint MUST be between this initial value and the maximum
            //# allowed frame size (2^24-1 or 16,777,215 octets), inclusive.
            //# Values outside this range MUST be treated as a connection error
            //# (Section 5.4.1) of type PROTOCOL_ERROR.
            if !(Self::MIN_MAX_FRAME_SIZE..=Self::MAX_MAX_FRAME_SIZE).contains(&size) {
                return Err(AioductError::InvalidConfig {
                    field: "http2.max_frame_size",
                    message: format!(
                        "must be between {} and {} (RFC 9113 §§4.2, 6.5.2), got {size}",
                        Self::MIN_MAX_FRAME_SIZE,
                        Self::MAX_MAX_FRAME_SIZE
                    ),
                });
            }
        }
        if let Some(interval) = self.keep_alive_interval
            && interval.is_zero()
        {
            return Err(AioductError::ZeroLimit {
                field: "http2.keep_alive_interval",
            });
        }
        if let Some(timeout) = self.keep_alive_timeout
            && timeout.is_zero()
        {
            return Err(AioductError::ZeroLimit {
                field: "http2.keep_alive_timeout",
            });
        }
        if self.max_header_list_size == Some(0) {
            return Err(AioductError::ZeroLimit {
                field: "http2.max_header_list_size",
            });
        }
        if self.max_send_buf_size == Some(0) {
            return Err(AioductError::ZeroLimit {
                field: "http2.max_send_buf_size",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn protocol_constructors_traits_and_equality() {
        let static_proto = Protocol::from_static("websocket");
        let borrowed_proto = Protocol::from("websocket");
        let owned_proto = Protocol::from("websocket".to_owned());

        assert_eq!(static_proto, borrowed_proto);
        assert_eq!(static_proto, owned_proto);
        assert_eq!(static_proto.as_str(), "websocket");
        assert_eq!(<Protocol as AsRef<str>>::as_ref(&static_proto), "websocket");
        assert_eq!(
            <Protocol as AsRef<[u8]>>::as_ref(&static_proto),
            b"websocket"
        );
        assert_eq!(format!("{static_proto}"), "websocket");
        assert_eq!(format!("{static_proto:?}"), "\"websocket\"");

        let mut set = HashSet::new();
        set.insert(static_proto.clone());
        assert!(set.contains(&owned_proto));
        assert!(!set.contains(&Protocol::from_static("webtransport")));
    }

    #[test]
    fn default_all_none_and_valid() {
        let config = Http2Config::default();
        assert_eq!(config, Http2Config::new());
        assert!(config.initial_stream_window_size.is_none());
        assert!(config.initial_connection_window_size.is_none());
        assert!(config.max_frame_size.is_none());
        assert!(config.adaptive_window.is_none());
        assert!(config.keep_alive_interval.is_none());
        assert!(config.keep_alive_timeout.is_none());
        assert!(config.keep_alive_while_idle.is_none());
        assert!(config.max_header_list_size.is_none());
        assert!(config.max_send_buf_size.is_none());
        assert!(config.max_concurrent_reset_streams.is_none());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn builder_chain_equality_and_clear_keep_alive() {
        let config = Http2Config::new()
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(1_048_576)
            .max_frame_size(32_768)
            .adaptive_window(true)
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true)
            .max_header_list_size(8_192)
            .max_send_buf_size(131_072)
            .max_concurrent_reset_streams(100);

        assert_eq!(config.initial_stream_window_size, Some(65_535));
        assert_eq!(config.initial_connection_window_size, Some(1_048_576));
        assert_eq!(config.max_frame_size, Some(32_768));
        assert_eq!(config.adaptive_window, Some(true));
        assert_eq!(config.keep_alive_interval, Some(Duration::from_secs(30)));
        assert_eq!(config.keep_alive_timeout, Some(Duration::from_secs(20)));
        assert_eq!(config.keep_alive_while_idle, Some(true));
        assert_eq!(config.max_header_list_size, Some(8_192));
        assert_eq!(config.max_send_buf_size, Some(131_072));
        assert_eq!(config.max_concurrent_reset_streams, Some(100));
        assert!(config.validate().is_ok());
        assert_eq!(config.clone(), config);

        let disabled = config.clone().keep_alive_interval(None);
        assert_ne!(disabled, config);
        assert_eq!(disabled.keep_alive_interval, None);
        assert!(disabled.validate().is_ok());
    }

    #[test]
    fn debug_format() {
        let config = Http2Config::new().max_frame_size(16_384);
        let dbg = format!("{config:?}");
        assert!(dbg.contains("Http2Config"));
        assert!(dbg.contains("16384"));
    }

    //= references/rfc/rfc9113.txt#section-4.2
    //= type=test
    //# The size of a frame payload is limited by the maximum size that a
    //# receiver advertises in the SETTINGS_MAX_FRAME_SIZE setting.  This
    //# setting can have any value between 2^14 (16,384) and 2^24-1
    //# (16,777,215) octets, inclusive.
    //
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# The initial value is 2^14 (16,384) octets.  The value advertised
    //# by an endpoint MUST be between this initial value and the maximum
    //# allowed frame size (2^24-1 or 16,777,215 octets), inclusive.
    //# Values outside this range MUST be treated as a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    #[test]
    fn max_frame_size_validation_enforces_rfc9113_bounds() {
        assert!(Http2Config::new().max_frame_size(16_384).validate().is_ok());
        assert!(
            Http2Config::new()
                .max_frame_size(16_777_215)
                .validate()
                .is_ok()
        );
        assert!(matches!(
            Http2Config::new().max_frame_size(16_383).validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.max_frame_size",
                ..
            })
        ));
        assert!(matches!(
            Http2Config::new().max_frame_size(16_777_216).validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.max_frame_size",
                ..
            })
        ));
    }

    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# Values above the maximum flow-control window size of 2^31-1 MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FLOW_CONTROL_ERROR.
    //
    //= references/rfc/rfc9113.txt#section-6.9.1
    //= type=test
    //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
    //# octets.
    #[test]
    fn window_size_validation_enforces_rfc9113_bounds() {
        assert!(
            Http2Config::new()
                .initial_stream_window_size(1)
                .initial_connection_window_size(65_535)
                .validate()
                .is_ok()
        );
        assert!(
            Http2Config::new()
                .initial_stream_window_size(0x7fff_ffff)
                .initial_connection_window_size(0x7fff_ffff)
                .validate()
                .is_ok()
        );

        assert!(matches!(
            Http2Config::new().initial_stream_window_size(0).validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.initial_stream_window_size",
                ..
            })
        ));
        assert!(matches!(
            Http2Config::new()
                .initial_stream_window_size(0x8000_0000)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.initial_stream_window_size",
                ..
            })
        ));
        assert!(matches!(
            Http2Config::new()
                .initial_connection_window_size(0)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.initial_connection_window_size",
                ..
            })
        ));
        assert!(matches!(
            Http2Config::new()
                .initial_connection_window_size(65_534)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.initial_connection_window_size",
                ..
            })
        ));
        assert!(matches!(
            Http2Config::new()
                .initial_connection_window_size(0x8000_0000)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http2.initial_connection_window_size",
                ..
            })
        ));
    }

    #[test]
    fn keep_alive_and_limit_validation_rejects_zero() {
        assert!(matches!(
            Http2Config::new()
                .keep_alive_interval(Some(Duration::ZERO))
                .validate(),
            Err(AioductError::ZeroLimit {
                field: "http2.keep_alive_interval"
            })
        ));
        assert!(
            Http2Config::new()
                .keep_alive_interval(None)
                .validate()
                .is_ok()
        );
        assert!(matches!(
            Http2Config::new()
                .keep_alive_timeout(Duration::ZERO)
                .validate(),
            Err(AioductError::ZeroLimit {
                field: "http2.keep_alive_timeout"
            })
        ));
        assert!(matches!(
            Http2Config::new().max_header_list_size(0).validate(),
            Err(AioductError::ZeroLimit {
                field: "http2.max_header_list_size"
            })
        ));
        assert!(matches!(
            Http2Config::new().max_send_buf_size(0).validate(),
            Err(AioductError::ZeroLimit {
                field: "http2.max_send_buf_size"
            })
        ));
        // Zero max_concurrent_reset_streams disables late-frame tracking and is valid.
        assert!(
            Http2Config::new()
                .max_concurrent_reset_streams(0)
                .validate()
                .is_ok()
        );
    }
}
