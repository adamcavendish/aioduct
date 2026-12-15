use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
mod timer;

/// Configuration for HTTP/2 connections.
///
/// These settings are applied during the HTTP/2 handshake when the client
/// negotiates an h2 connection (e.g., via ALPN over TLS).
#[derive(Clone, Debug)]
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

impl Default for Http2Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Http2Config {
    pub(crate) const MIN_MAX_FRAME_SIZE: u32 = 16_384;
    pub(crate) const MAX_MAX_FRAME_SIZE: u32 = 16_777_215;
    pub(crate) const DEFAULT_MAX_FRAME_SIZE: usize = Self::MIN_MAX_FRAME_SIZE as usize;
    pub(crate) const MAX_FLOW_CONTROL_WINDOW: u32 = 0x7fff_ffff;

    /// Create a new HTTP/2 config with all fields set to `None` (use hyper defaults).
    pub fn new() -> Self {
        Self {
            initial_stream_window_size: None,
            initial_connection_window_size: None,
            max_frame_size: None,
            adaptive_window: None,
            keep_alive_interval: None,
            keep_alive_timeout: None,
            keep_alive_while_idle: None,
            max_header_list_size: None,
            max_send_buf_size: None,
            max_concurrent_reset_streams: None,
        }
    }

    /// Set the initial stream-level flow control window size (bytes).
    ///
    /// Must be between 1 and 2,147,483,647 (`2^31 - 1`), inclusive (RFC 9113 Sections 6.5.2 and 6.9.1).
    ///
    /// # Panics
    /// Panics if `size` is 0 or exceeds `2^31 - 1` (2,147,483,647).
    pub fn initial_stream_window_size(mut self, size: u32) -> Self {
        assert!(size > 0, "initial_stream_window_size must be > 0");
        //= references/rfc/rfc9113.txt#section-6.5.2
        //# Values above the maximum flow-control window size of 2^31-1 MUST
        //# be treated as a connection error (Section 5.4.1) of type
        //# FLOW_CONTROL_ERROR.
        //
        //= references/rfc/rfc9113.txt#section-6.9.1
        //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
        //# octets.
        assert!(
            size <= Self::MAX_FLOW_CONTROL_WINDOW,
            "initial_stream_window_size must be <= {}, got {size}",
            Self::MAX_FLOW_CONTROL_WINDOW
        );
        self.initial_stream_window_size = Some(size);
        self
    }

    /// Set the initial connection-level flow control window size (bytes).
    ///
    /// Must be between 1 and 2,147,483,647 (`2^31 - 1`), inclusive (RFC 9113 Section 6.9.1).
    ///
    /// # Panics
    /// Panics if `size` is 0 or exceeds `2^31 - 1` (2,147,483,647).
    pub fn initial_connection_window_size(mut self, size: u32) -> Self {
        assert!(size > 0, "initial_connection_window_size must be > 0");
        //= references/rfc/rfc9113.txt#section-6.9.1
        //# A sender MUST NOT allow a flow-control window to exceed 2^31-1
        //# octets.
        assert!(
            size <= Self::MAX_FLOW_CONTROL_WINDOW,
            "initial_connection_window_size must be <= {}, got {size}",
            Self::MAX_FLOW_CONTROL_WINDOW
        );
        self.initial_connection_window_size = Some(size);
        self
    }

    /// Set the max HTTP/2 frame size (bytes). Must be between 16,384 and 16,777,215.
    ///
    /// # Panics
    /// Panics if `size` is outside the range 16,384..=16,777,215 (RFC 9113 Section 4.2).
    pub fn max_frame_size(mut self, size: u32) -> Self {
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
        assert!(
            (Self::MIN_MAX_FRAME_SIZE..=Self::MAX_MAX_FRAME_SIZE).contains(&size),
            "max_frame_size must be between 16,384 and 16,777,215, got {size}"
        );
        self.max_frame_size = Some(size);
        self
    }

    /// Enable adaptive flow-control window sizing.
    pub fn adaptive_window(mut self, enabled: bool) -> Self {
        self.adaptive_window = Some(enabled);
        self
    }

    /// Set the interval for HTTP/2 PING frames to keep the connection alive.
    pub fn keep_alive_interval(mut self, interval: Duration) -> Self {
        self.keep_alive_interval = Some(interval);
        self
    }

    /// Set the timeout for HTTP/2 PING acknowledgements (default: 20s in hyper).
    pub fn keep_alive_timeout(mut self, timeout: Duration) -> Self {
        self.keep_alive_timeout = Some(timeout);
        self
    }

    /// Send keep-alive PINGs even when there are no open streams.
    pub fn keep_alive_while_idle(mut self, enabled: bool) -> Self {
        self.keep_alive_while_idle = Some(enabled);
        self
    }

    /// Set the max size of received header list (bytes).
    pub fn max_header_list_size(mut self, size: u32) -> Self {
        self.max_header_list_size = Some(size);
        self
    }

    /// Set the max write buffer size per stream (bytes).
    pub fn max_send_buf_size(mut self, size: usize) -> Self {
        self.max_send_buf_size = Some(size);
        self
    }

    /// Set the max number of concurrent locally-reset streams.
    pub fn max_concurrent_reset_streams(mut self, max: usize) -> Self {
        self.max_concurrent_reset_streams = Some(max);
        self
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn apply<E: Clone>(&self, builder: &mut hyper::client::conn::http2::Builder<E>) {
        if let Some(v) = self.initial_stream_window_size {
            builder.initial_stream_window_size(v);
        }
        if let Some(v) = self.initial_connection_window_size {
            builder.initial_connection_window_size(v);
        }
        if let Some(v) = self.max_frame_size {
            builder.max_frame_size(v);
        }
        if let Some(v) = self.adaptive_window {
            builder.adaptive_window(v);
        }
        if let Some(v) = self.keep_alive_interval {
            builder.timer(timer::KeepAliveTimer).keep_alive_interval(v);
        }
        if let Some(v) = self.keep_alive_timeout {
            builder.keep_alive_timeout(v);
        }
        if let Some(v) = self.keep_alive_while_idle {
            builder.keep_alive_while_idle(v);
        }
        if let Some(v) = self.max_header_list_size {
            builder.max_header_list_size(v);
        }
        if let Some(v) = self.max_send_buf_size {
            builder.max_send_buf_size(v);
        }
        if let Some(v) = self.max_concurrent_reset_streams {
            builder.max_concurrent_reset_streams(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_all_none() {
        let config = Http2Config::default();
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
    }

    #[test]
    fn builder_chain() {
        let config = Http2Config::new()
            .initial_stream_window_size(65535)
            .initial_connection_window_size(1048576)
            .max_frame_size(32768)
            .adaptive_window(true)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true)
            .max_header_list_size(8192)
            .max_send_buf_size(131072)
            .max_concurrent_reset_streams(100);

        assert_eq!(config.initial_stream_window_size, Some(65535));
        assert_eq!(config.initial_connection_window_size, Some(1048576));
        assert_eq!(config.max_frame_size, Some(32768));
        assert_eq!(config.adaptive_window, Some(true));
        assert_eq!(config.keep_alive_interval, Some(Duration::from_secs(30)));
        assert_eq!(config.keep_alive_timeout, Some(Duration::from_secs(20)));
        assert_eq!(config.keep_alive_while_idle, Some(true));
        assert_eq!(config.max_header_list_size, Some(8192));
        assert_eq!(config.max_send_buf_size, Some(131072));
        assert_eq!(config.max_concurrent_reset_streams, Some(100));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn apply_sets_hyper_max_concurrent_reset_streams() {
        #[derive(Clone, Debug)]
        struct TestExec;

        let config = Http2Config::new().max_concurrent_reset_streams(7);
        let mut builder = hyper::client::conn::http2::Builder::new(TestExec);
        config.apply(&mut builder);

        let dbg = format!("{builder:?}");
        assert!(dbg.contains("max_concurrent_reset_streams: Some(7)"));
    }

    #[test]
    fn debug_format() {
        let config = Http2Config::new().max_frame_size(16384);
        let dbg = format!("{config:?}");
        assert!(dbg.contains("Http2Config"));
        assert!(dbg.contains("16384"));
    }

    #[test]
    fn clone() {
        let config = Http2Config::new().adaptive_window(false);
        let cloned = config.clone();
        assert_eq!(cloned.adaptive_window, Some(false));
    }

    #[test]
    fn default_equals_new() {
        let d = Http2Config::default();
        let n = Http2Config::new();
        assert_eq!(format!("{d:?}"), format!("{n:?}"));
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
    fn max_frame_size_boundaries_accepted() {
        let min = Http2Config::new().max_frame_size(16_384);
        assert_eq!(min.max_frame_size, Some(16_384));
        let max = Http2Config::new().max_frame_size(16_777_215);
        assert_eq!(max.max_frame_size, Some(16_777_215));
    }

    #[test]
    #[should_panic(expected = "max_frame_size must be between")]
    fn max_frame_size_too_small() {
        Http2Config::new().max_frame_size(16_383);
    }

    #[test]
    #[should_panic(expected = "max_frame_size must be between")]
    fn max_frame_size_too_large() {
        Http2Config::new().max_frame_size(16_777_216);
    }

    #[test]
    #[should_panic(expected = "initial_stream_window_size must be > 0")]
    fn stream_window_size_zero() {
        Http2Config::new().initial_stream_window_size(0);
    }

    #[test]
    #[should_panic(expected = "initial_connection_window_size must be > 0")]
    fn connection_window_size_zero() {
        Http2Config::new().initial_connection_window_size(0);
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
    fn window_size_max_accepted() {
        let config = Http2Config::new()
            .initial_stream_window_size(0x7fff_ffff)
            .initial_connection_window_size(0x7fff_ffff);
        assert_eq!(config.initial_stream_window_size, Some(0x7fff_ffff));
        assert_eq!(config.initial_connection_window_size, Some(0x7fff_ffff));
    }

    #[test]
    #[should_panic(expected = "initial_stream_window_size must be <=")]
    fn stream_window_size_exceeds_max() {
        Http2Config::new().initial_stream_window_size(0x8000_0000);
    }

    #[test]
    #[should_panic(expected = "initial_connection_window_size must be <=")]
    fn connection_window_size_exceeds_max() {
        Http2Config::new().initial_connection_window_size(0x8000_0000);
    }

    #[cfg(all(not(target_arch = "wasm32"), feature = "tokio"))]
    #[test]
    fn engine_builder_http2_setters_enforce_rfc9113_bounds() {
        assert!(
            std::panic::catch_unwind(|| crate::TokioClient::builder().http2_max_frame_size(16_383))
                .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| {
                crate::TokioClient::builder().http2_max_frame_size(16_777_216)
            })
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| {
                crate::TokioClient::builder().http2_initial_stream_window_size(0x8000_0000)
            })
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| {
                crate::TokioClient::builder().http2_initial_connection_window_size(0x8000_0000)
            })
            .is_err()
        );
        let builder = crate::TokioClient::builder()
            .http2_max_frame_size(16_384)
            .http2_initial_stream_window_size(0x7fff_ffff)
            .http2_initial_connection_window_size(0x7fff_ffff);
        assert!(builder.build().is_ok());
    }
}
