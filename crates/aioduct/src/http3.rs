use std::time::Duration;

use crate::error::AioductError;

/// Maximum value representable by a QUIC variable-length integer (RFC 9000 Section 16).
pub(crate) const MAX_QUIC_VARINT: u64 = (1u64 << 62) - 1;

/// Minimum initial QUIC UDP payload size in bytes (RFC 9000 Section 14.1).
pub(crate) const MIN_INITIAL_MTU: u16 = 1200;

/// Minimum peer-initiated concurrent unidirectional QUIC streams required by
/// HTTP/3 for the control stream and the QPACK encoder/decoder streams
/// (RFC 9114 Section 6.2).
pub(crate) const MIN_CONCURRENT_UNI_STREAMS: u32 = 3;

/// Default QUIC keep-alive interval applied when [`Http3Config::keep_alive_interval`] is unset.
pub(crate) const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Configuration for HTTP/3 (QUIC) transport connections.
///
/// These settings tune the underlying QUIC transport parameters applied when
/// establishing HTTP/3 connections. Unset fields preserve aioduct's default
/// QUIC settings (including a 15-second keep-alive interval).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Http3Config {
    pub(crate) stream_receive_window: Option<u64>,
    pub(crate) receive_window: Option<u64>,
    pub(crate) send_window: Option<u64>,
    pub(crate) keep_alive_interval: Option<Option<Duration>>,
    pub(crate) max_idle_timeout: Option<Option<Duration>>,
    pub(crate) max_concurrent_bidi_streams: Option<u32>,
    pub(crate) max_concurrent_uni_streams: Option<u32>,
    pub(crate) initial_rtt: Option<Duration>,
    pub(crate) initial_mtu: Option<u16>,
    pub(crate) enable_mtu_discovery: Option<bool>,
    pub(crate) datagram_receive_buffer_size: Option<Option<usize>>,
    pub(crate) datagram_send_buffer_size: Option<usize>,
}

impl Http3Config {
    /// Create a new HTTP/3 config with all fields unset (use defaults).
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the per-stream QUIC receive flow-control window in bytes (RFC 9000 Section 4.1).
    ///
    /// # Panics
    /// Panics if `bytes` is 0 or exceeds `2^62 - 1`.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn stream_receive_window(mut self, bytes: u64) -> Self {
        assert!(
            bytes > 0 && bytes <= MAX_QUIC_VARINT,
            "stream_receive_window must be in 1..={MAX_QUIC_VARINT}, got {bytes}"
        );
        self.stream_receive_window = Some(bytes);
        self
    }

    /// Set the connection-wide QUIC receive flow-control window in bytes (RFC 9000 Section 4.1).
    ///
    /// # Panics
    /// Panics if `bytes` is 0 or exceeds `2^62 - 1`.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn receive_window(mut self, bytes: u64) -> Self {
        assert!(
            bytes > 0 && bytes <= MAX_QUIC_VARINT,
            "receive_window must be in 1..={MAX_QUIC_VARINT}, got {bytes}"
        );
        self.receive_window = Some(bytes);
        self
    }

    /// Set the connection-wide QUIC send buffer window in bytes.
    ///
    /// # Panics
    /// Panics if `bytes` is 0.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn send_window(mut self, bytes: u64) -> Self {
        assert!(bytes > 0, "send_window must be > 0");
        self.send_window = Some(bytes);
        self
    }

    /// Set the QUIC keep-alive PING interval.
    ///
    /// Pass `None` to disable periodic keep-alive frames. When this setter is
    /// not called, aioduct defaults to 15 seconds.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive_interval = Some(interval);
        self
    }

    /// Set the QUIC maximum idle timeout (RFC 9000 Section 10.1).
    ///
    /// Pass `None` to disable the local idle timeout.
    ///
    /// # Panics
    /// Panics if `Some(timeout)` exceeds `2^62 - 1` milliseconds.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        if let Some(duration) = timeout {
            assert!(
                duration.as_millis() <= u128::from(MAX_QUIC_VARINT),
                "max_idle_timeout exceeds QUIC VarInt milliseconds"
            );
        }
        self.max_idle_timeout = Some(timeout);
        self
    }

    /// Set the maximum number of peer-initiated concurrent bidirectional QUIC streams.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_concurrent_bidi_streams(mut self, count: u32) -> Self {
        self.max_concurrent_bidi_streams = Some(count);
        self
    }

    /// Set the maximum number of peer-initiated concurrent unidirectional QUIC streams.
    ///
    /// RFC 9114 Section 6.2 requires allowing at least three unidirectional streams
    /// for the HTTP/3 control stream and the QPACK encoder/decoder streams.
    ///
    /// # Panics
    /// Panics if `count` is less than 3.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_concurrent_uni_streams(mut self, count: u32) -> Self {
        //= references/rfc/rfc9114.txt#section-6.2
        //# Therefore, the transport parameters sent by both clients
        //# and servers MUST allow the peer to create at least three
        //# unidirectional streams.
        assert!(
            count >= MIN_CONCURRENT_UNI_STREAMS,
            "max_concurrent_uni_streams must be >= {MIN_CONCURRENT_UNI_STREAMS} per RFC 9114 Section 6.2, got {count}"
        );
        self.max_concurrent_uni_streams = Some(count);
        self
    }

    /// Set the initial RTT estimate used before the first RTT sample arrives.
    ///
    /// # Panics
    /// Panics if `rtt` is zero.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn initial_rtt(mut self, rtt: Duration) -> Self {
        assert!(!rtt.is_zero(), "initial_rtt must be non-zero");
        self.initial_rtt = Some(rtt);
        self
    }

    /// Set the initial maximum UDP payload size in bytes (RFC 9000 Section 14.1).
    ///
    /// # Panics
    /// Panics if `mtu` is less than 1200 bytes.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn initial_mtu(mut self, mtu: u16) -> Self {
        //= references/rfc/rfc9000.txt#section-14.1
        //# Datagrams containing Initial packets MAY exceed 1200 bytes if the
        //# sender believes that the network path and peer both support the size
        //# that it chooses.
        assert!(
            mtu >= MIN_INITIAL_MTU,
            "initial_mtu must be >= {MIN_INITIAL_MTU}, got {mtu}"
        );
        self.initial_mtu = Some(mtu);
        self
    }

    /// Enable or disable QUIC Path MTU Discovery (DPLPMTUD).
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn enable_mtu_discovery(mut self, enabled: bool) -> Self {
        self.enable_mtu_discovery = Some(enabled);
        self
    }

    /// Set the receive buffer size for QUIC unreliable datagrams, or `None` to disable.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn datagram_receive_buffer_size(mut self, size: Option<usize>) -> Self {
        self.datagram_receive_buffer_size = Some(size);
        self
    }

    /// Set the send buffer size for QUIC unreliable datagrams.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn datagram_send_buffer_size(mut self, size: usize) -> Self {
        self.datagram_send_buffer_size = Some(size);
        self
    }

    pub(crate) fn apply(&self, transport: &mut quinn::TransportConfig) -> Result<(), AioductError> {
        if let Some(bytes) = self.stream_receive_window {
            let value = quinn::VarInt::try_from(bytes).map_err(|error| {
                AioductError::Unsupported(format!(
                    "HTTP/3 stream_receive_window exceeds QUIC VarInt range: {error}"
                ))
            })?;
            transport.stream_receive_window(value);
        }
        if let Some(bytes) = self.receive_window {
            let value = quinn::VarInt::try_from(bytes).map_err(|error| {
                AioductError::Unsupported(format!(
                    "HTTP/3 receive_window exceeds QUIC VarInt range: {error}"
                ))
            })?;
            transport.receive_window(value);
        }
        if let Some(bytes) = self.send_window {
            transport.send_window(bytes);
        }
        match self.keep_alive_interval {
            Some(interval) => {
                transport.keep_alive_interval(interval);
            }
            None => {
                transport.keep_alive_interval(Some(DEFAULT_KEEP_ALIVE_INTERVAL));
            }
        }
        if let Some(timeout) = self.max_idle_timeout {
            let idle = timeout
                .map(|duration| {
                    quinn::IdleTimeout::try_from(duration).map_err(|error| {
                        AioductError::Unsupported(format!(
                            "HTTP/3 max_idle_timeout exceeds QUIC VarInt range: {error}"
                        ))
                    })
                })
                .transpose()?;
            transport.max_idle_timeout(idle);
        }
        if let Some(count) = self.max_concurrent_bidi_streams {
            transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(count));
        }
        if let Some(count) = self.max_concurrent_uni_streams {
            transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(count));
        }
        if let Some(rtt) = self.initial_rtt {
            transport.initial_rtt(rtt);
        }
        if let Some(mtu) = self.initial_mtu {
            transport.initial_mtu(mtu);
        }
        if let Some(enabled) = self.enable_mtu_discovery {
            transport.mtu_discovery_config(enabled.then(quinn::MtuDiscoveryConfig::default));
        }
        if let Some(size) = self.datagram_receive_buffer_size {
            transport.datagram_receive_buffer_size(size);
        }
        if let Some(size) = self.datagram_send_buffer_size {
            transport.datagram_send_buffer_size(size);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_applies_without_error() {
        let config = Http3Config::new();
        let mut transport = quinn::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    fn configured_high_bdp_settings_apply_without_error() {
        //= references/rfc/rfc9000.txt#section-14.1
        //= type=test
        //# Datagrams containing Initial packets MAY exceed 1200 bytes if the
        //# sender believes that the network path and peer both support the size
        //# that it chooses.
        let config = Http3Config::new()
            .stream_receive_window(32 * 1024 * 1024)
            .receive_window(64 * 1024 * 1024)
            .send_window(64 * 1024 * 1024)
            .keep_alive_interval(Some(Duration::from_secs(5)))
            .max_idle_timeout(Some(Duration::from_secs(30)))
            .max_concurrent_bidi_streams(256)
            .max_concurrent_uni_streams(16)
            .initial_rtt(Duration::from_millis(1))
            .initial_mtu(1452)
            .enable_mtu_discovery(true)
            .datagram_receive_buffer_size(Some(65536))
            .datagram_send_buffer_size(65536);
        let mut transport = quinn::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    fn disabling_keep_alive_and_idle_timeout_applies_without_error() {
        let config = Http3Config::new()
            .keep_alive_interval(None)
            .max_idle_timeout(None)
            .enable_mtu_discovery(false)
            .datagram_receive_buffer_size(None);
        let mut transport = quinn::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    #[should_panic(expected = "stream_receive_window must be in")]
    fn zero_stream_receive_window_panics() {
        let _ = Http3Config::new().stream_receive_window(0);
    }

    #[test]
    #[should_panic(expected = "receive_window must be in")]
    fn oversized_receive_window_panics() {
        let _ = Http3Config::new().receive_window(MAX_QUIC_VARINT + 1);
    }

    #[test]
    #[should_panic(expected = "send_window must be > 0")]
    fn zero_send_window_panics() {
        let _ = Http3Config::new().send_window(0);
    }

    #[test]
    #[should_panic(expected = "initial_mtu must be >=")]
    fn initial_mtu_below_rfc_minimum_panics() {
        let _ = Http3Config::new().initial_mtu(1199);
    }

    #[test]
    #[should_panic(expected = "initial_rtt must be non-zero")]
    fn zero_initial_rtt_panics() {
        let _ = Http3Config::new().initial_rtt(Duration::ZERO);
    }

    //= references/rfc/rfc9114.txt#section-6.2
    //= type=test
    //# Therefore, the transport parameters sent by both clients
    //# and servers MUST allow the peer to create at least three
    //# unidirectional streams.
    #[test]
    fn min_concurrent_uni_streams_accepts_three() {
        let config = Http3Config::new().max_concurrent_uni_streams(3);
        let mut transport = quinn::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    #[should_panic(expected = "max_concurrent_uni_streams must be >= 3")]
    fn concurrent_uni_streams_below_rfc_minimum_panics() {
        let _ = Http3Config::new().max_concurrent_uni_streams(2);
    }
}
