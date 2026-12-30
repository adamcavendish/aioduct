use std::time::Duration;

use crate::error::AioductError;

/// Maximum value representable by a QUIC variable-length integer (RFC 9000 Section 16).
pub(crate) use crate::h3_proto::varint::MAX_VARINT as MAX_QUIC_VARINT;

/// Minimum initial QUIC UDP payload size in bytes (RFC 9000 Section 14.1).
pub(crate) const MIN_INITIAL_MTU: u16 = 1200;

/// Minimum peer-initiated concurrent unidirectional QUIC streams required by
/// HTTP/3 for the control stream and the QPACK encoder/decoder streams
/// (RFC 9114 Section 6.2).
pub(crate) const MIN_CONCURRENT_UNI_STREAMS: u32 = 3;

/// Default QUIC keep-alive interval applied when [`Http3Config::keep_alive_interval`] is unset.
pub(crate) const DEFAULT_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Default local `SETTINGS_MAX_FIELD_SECTION_SIZE` advertised to HTTP/3 peers (16 KiB),
/// matching HTTP/2's default header list size limit (RFC 9114 Section 4.2.2).
pub(crate) use crate::h3_proto::settings::DEFAULT_MAX_FIELD_SECTION_SIZE;

/// Configuration for HTTP/3 (QUIC) transport connections.
///
/// These settings tune the underlying QUIC transport parameters applied when
/// establishing HTTP/3 connections. Unset fields preserve aioduct's default
/// QUIC settings (including a 15-second keep-alive interval and a 16 KiB
/// maximum field section size).
///
/// Invalid values are validated lazily by [`Http3Config::validate`] and by
/// `HttpEngineBuilder::build` rather than panicking in setters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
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
    pub(crate) max_field_section_size: Option<u64>,
}

impl Http3Config {
    /// Create a new HTTP/3 config with all fields unset (use defaults).
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the per-stream QUIC receive flow-control window in bytes (RFC 9000 Section 4.1).
    ///
    /// Valid range: `1..=2^62 - 1`. Out-of-range values fail
    /// [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::InvalidConfig`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn stream_receive_window(mut self, bytes: u64) -> Self {
        self.stream_receive_window = Some(bytes);
        self
    }

    /// Set the connection-wide QUIC receive flow-control window in bytes (RFC 9000 Section 4.1).
    ///
    /// Valid range: `1..=2^62 - 1`. Out-of-range values fail
    /// [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::InvalidConfig`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn receive_window(mut self, bytes: u64) -> Self {
        self.receive_window = Some(bytes);
        self
    }

    /// Set the connection-wide QUIC send buffer window in bytes.
    ///
    /// Zero fails [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn send_window(mut self, bytes: u64) -> Self {
        self.send_window = Some(bytes);
        self
    }

    /// Set the QUIC keep-alive PING interval.
    ///
    /// Pass `None` to disable periodic keep-alive frames. When this setter is
    /// not called, aioduct defaults to 15 seconds. `Some(Duration::ZERO)` fails
    /// [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive_interval = Some(interval);
        self
    }

    /// Set the QUIC maximum idle timeout (RFC 9000 Section 10.1 and Section 18.2).
    ///
    /// Pass `None` to disable the local idle timeout. `Some(Duration::ZERO)`
    /// fails [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`]. Values below `1 ms` (which QUIC millisecond
    /// wire encoding would truncate to `0`, silently disabling the idle
    /// timeout) or exceeding `2^62 - 1` milliseconds fail with
    /// [`AioductError::InvalidConfig`]. Non-zero durations of at least `1 ms`
    /// are encoded at QUIC's millisecond resolution.
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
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
    /// Values below 3 fail [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::InvalidConfig`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_concurrent_uni_streams(mut self, count: u32) -> Self {
        self.max_concurrent_uni_streams = Some(count);
        self
    }

    /// Set the initial RTT estimate used before the first RTT sample arrives.
    ///
    /// `Duration::ZERO` fails [`validate`](Self::validate) and client `build()`
    /// with [`AioductError::ZeroLimit`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn initial_rtt(mut self, rtt: Duration) -> Self {
        self.initial_rtt = Some(rtt);
        self
    }

    /// Set the initial maximum UDP payload size in bytes (RFC 9000 Section 14.1).
    ///
    /// Values below 1200 bytes fail [`validate`](Self::validate) and client
    /// `build()` with [`AioductError::InvalidConfig`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn initial_mtu(mut self, mtu: u16) -> Self {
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
    ///
    /// `Some(0)` fails [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn datagram_receive_buffer_size(mut self, size: Option<usize>) -> Self {
        self.datagram_receive_buffer_size = Some(size);
        self
    }

    /// Set the send buffer size for QUIC unreliable datagrams.
    ///
    /// Zero fails [`validate`](Self::validate) and client `build()` with
    /// [`AioductError::ZeroLimit`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn datagram_send_buffer_size(mut self, size: usize) -> Self {
        self.datagram_send_buffer_size = Some(size);
        self
    }

    /// Set the maximum size of a received HTTP/3 field section (`SETTINGS_MAX_FIELD_SECTION_SIZE`,
    /// RFC 9114 Section 4.2.2) in bytes.
    ///
    /// When unset, aioduct defaults to 16 KiB. Zero fails [`validate`](Self::validate) and
    /// client `build()` with [`AioductError::ZeroLimit`]; values exceeding `2^62 - 1` fail
    /// with [`AioductError::InvalidConfig`].
    #[must_use = "an Http3Config does nothing unless passed to HttpEngineBuilder::http3_config"]
    pub fn max_field_section_size(mut self, bytes: u64) -> Self {
        self.max_field_section_size = Some(bytes);
        self
    }

    /// Return the configured `SETTINGS_MAX_FIELD_SECTION_SIZE` or aioduct's finite default.
    pub(crate) fn resolved_max_field_section_size(&self) -> u64 {
        self.max_field_section_size
            .unwrap_or(DEFAULT_MAX_FIELD_SECTION_SIZE)
    }

    /// Validate all configured HTTP/3 and QUIC transport parameters against RFC
    /// 9000 / RFC 9114 and safety bounds.
    ///
    /// Returns [`AioductError::InvalidConfig`] for out-of-range RFC protocol
    /// settings and [`AioductError::ZeroLimit`] for positive-only settings set
    /// to zero.
    pub fn validate(&self) -> Result<(), AioductError> {
        if let Some(bytes) = self.stream_receive_window
            && !(1..=MAX_QUIC_VARINT).contains(&bytes)
        {
            return Err(AioductError::InvalidConfig {
                field: "http3.stream_receive_window",
                message: format!("must be in 1..={MAX_QUIC_VARINT}, got {bytes}"),
            });
        }
        if let Some(bytes) = self.receive_window
            && !(1..=MAX_QUIC_VARINT).contains(&bytes)
        {
            return Err(AioductError::InvalidConfig {
                field: "http3.receive_window",
                message: format!("must be in 1..={MAX_QUIC_VARINT}, got {bytes}"),
            });
        }
        if self.send_window == Some(0) {
            return Err(AioductError::ZeroLimit {
                field: "http3.send_window",
            });
        }
        if let Some(Some(interval)) = self.keep_alive_interval
            && interval.is_zero()
        {
            return Err(AioductError::ZeroLimit {
                field: "http3.keep_alive_interval",
            });
        }
        if let Some(Some(duration)) = self.max_idle_timeout {
            if duration.is_zero() {
                return Err(AioductError::ZeroLimit {
                    field: "http3.max_idle_timeout",
                });
            }
            if duration < Duration::from_millis(1)
                || duration > Duration::from_millis(MAX_QUIC_VARINT)
            {
                return Err(AioductError::InvalidConfig {
                    field: "http3.max_idle_timeout",
                    message: format!(
                        "must be in 1..={MAX_QUIC_VARINT} ms (RFC 9000 §18.2 millisecond VarInt range), got {duration:?}"
                    ),
                });
            }
        }
        if let Some(count) = self.max_concurrent_uni_streams {
            //= references/rfc/rfc9114.txt#section-6.2
            //# Therefore, the transport parameters sent by both clients
            //# and servers MUST allow the peer to create at least three
            //# unidirectional streams.
            if count < MIN_CONCURRENT_UNI_STREAMS {
                return Err(AioductError::InvalidConfig {
                    field: "http3.max_concurrent_uni_streams",
                    message: format!(
                        "must be >= {MIN_CONCURRENT_UNI_STREAMS} per RFC 9114 Section 6.2, got {count}"
                    ),
                });
            }
        }
        if let Some(rtt) = self.initial_rtt
            && rtt.is_zero()
        {
            return Err(AioductError::ZeroLimit {
                field: "http3.initial_rtt",
            });
        }
        if let Some(mtu) = self.initial_mtu {
            //= references/rfc/rfc9000.txt#section-14.1
            //# Datagrams containing Initial packets MAY exceed 1200 bytes if the
            //# sender believes that the network path and peer both support the size
            //# that it chooses.
            if mtu < MIN_INITIAL_MTU {
                return Err(AioductError::InvalidConfig {
                    field: "http3.initial_mtu",
                    message: format!("must be >= {MIN_INITIAL_MTU} (RFC 9000 §14.1), got {mtu}"),
                });
            }
        }
        if self.datagram_receive_buffer_size == Some(Some(0)) {
            return Err(AioductError::ZeroLimit {
                field: "http3.datagram_receive_buffer_size",
            });
        }
        if self.datagram_send_buffer_size == Some(0) {
            return Err(AioductError::ZeroLimit {
                field: "http3.datagram_send_buffer_size",
            });
        }
        if let Some(bytes) = self.max_field_section_size {
            if bytes == 0 {
                return Err(AioductError::ZeroLimit {
                    field: "http3.max_field_section_size",
                });
            }
            if bytes > MAX_QUIC_VARINT {
                return Err(AioductError::InvalidConfig {
                    field: "http3.max_field_section_size",
                    message: format!("must be in 1..={MAX_QUIC_VARINT}, got {bytes}"),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        transport: &mut quinn_proto::TransportConfig,
    ) -> Result<(), AioductError> {
        self.validate()?;
        if let Some(bytes) = self.stream_receive_window {
            let value = quinn_proto::VarInt::try_from(bytes).map_err(|error| {
                AioductError::InvalidConfig {
                    field: "http3.stream_receive_window",
                    message: format!("exceeds QUIC VarInt range: {error}"),
                }
            })?;
            transport.stream_receive_window(value);
        }
        if let Some(bytes) = self.receive_window {
            let value = quinn_proto::VarInt::try_from(bytes).map_err(|error| {
                AioductError::InvalidConfig {
                    field: "http3.receive_window",
                    message: format!("exceeds QUIC VarInt range: {error}"),
                }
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
                    quinn_proto::IdleTimeout::try_from(duration).map_err(|error| {
                        AioductError::InvalidConfig {
                            field: "http3.max_idle_timeout",
                            message: format!("exceeds QUIC VarInt range: {error}"),
                        }
                    })
                })
                .transpose()?;
            transport.max_idle_timeout(idle);
        }
        if let Some(count) = self.max_concurrent_bidi_streams {
            transport.max_concurrent_bidi_streams(quinn_proto::VarInt::from_u32(count));
        }
        if let Some(count) = self.max_concurrent_uni_streams {
            transport.max_concurrent_uni_streams(quinn_proto::VarInt::from_u32(count));
        }
        if let Some(rtt) = self.initial_rtt {
            transport.initial_rtt(rtt);
        }
        if let Some(mtu) = self.initial_mtu {
            transport.initial_mtu(mtu);
        }
        if let Some(enabled) = self.enable_mtu_discovery {
            transport.mtu_discovery_config(enabled.then(quinn_proto::MtuDiscoveryConfig::default));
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
        let mut transport = quinn_proto::TransportConfig::default();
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
        let mut transport = quinn_proto::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    fn disabling_keep_alive_and_idle_timeout_applies_without_error() {
        let config = Http3Config::new()
            .keep_alive_interval(None)
            .max_idle_timeout(None)
            .enable_mtu_discovery(false)
            .datagram_receive_buffer_size(None);
        let mut transport = quinn_proto::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }

    #[test]
    fn invalid_http3_settings_return_structured_errors() {
        assert!(matches!(
            Http3Config::new().stream_receive_window(0).validate(),
            Err(AioductError::InvalidConfig {
                field: "http3.stream_receive_window",
                ..
            })
        ));
        assert!(matches!(
            Http3Config::new()
                .receive_window(MAX_QUIC_VARINT + 1)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http3.receive_window",
                ..
            })
        ));
        assert!(matches!(
            Http3Config::new().send_window(0).validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.send_window"
            })
        ));
        assert!(matches!(
            Http3Config::new()
                .keep_alive_interval(Some(Duration::ZERO))
                .validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.keep_alive_interval"
            })
        ));
        assert!(matches!(
            Http3Config::new()
                .max_idle_timeout(Some(Duration::ZERO))
                .validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.max_idle_timeout"
            })
        ));
        for sub_ms in [
            Duration::from_nanos(1),
            Duration::from_micros(999),
            Duration::from_nanos(999_999),
        ] {
            assert!(
                matches!(
                    Http3Config::new().max_idle_timeout(Some(sub_ms)).validate(),
                    Err(AioductError::InvalidConfig {
                        field: "http3.max_idle_timeout",
                        ..
                    })
                ),
                "sub-millisecond timeout {sub_ms:?} must be rejected instead of truncating to infinite"
            );
        }
        for above_max in [
            Duration::from_millis(MAX_QUIC_VARINT) + Duration::from_nanos(1),
            Duration::from_millis(MAX_QUIC_VARINT + 1),
            Duration::MAX,
        ] {
            assert!(
                matches!(
                    Http3Config::new()
                        .max_idle_timeout(Some(above_max))
                        .validate(),
                    Err(AioductError::InvalidConfig {
                        field: "http3.max_idle_timeout",
                        ..
                    })
                ),
                "above-range timeout {above_max:?} must be rejected"
            );
        }
        for valid in [
            None,
            Some(Duration::from_millis(1)),
            Some(Duration::from_micros(1_500)),
            Some(Duration::from_millis(MAX_QUIC_VARINT)),
        ] {
            let config = Http3Config::new().max_idle_timeout(valid);
            config.validate().unwrap();
            let mut transport = quinn_proto::TransportConfig::default();
            config.apply(&mut transport).unwrap();
        }
        assert!(matches!(
            Http3Config::new().initial_mtu(1199).validate(),
            Err(AioductError::InvalidConfig {
                field: "http3.initial_mtu",
                ..
            })
        ));
        assert!(matches!(
            Http3Config::new()
                .datagram_receive_buffer_size(Some(0))
                .validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.datagram_receive_buffer_size"
            })
        ));
        assert!(matches!(
            Http3Config::new().datagram_send_buffer_size(0).validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.datagram_send_buffer_size"
            })
        ));
        Http3Config::new()
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(1024)
            .validate()
            .unwrap();
        Http3Config::new()
            .datagram_receive_buffer_size(Some(1024))
            .validate()
            .unwrap();
        assert!(matches!(
            Http3Config::new().max_field_section_size(0).validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.max_field_section_size"
            })
        ));
        assert!(matches!(
            Http3Config::new()
                .max_field_section_size(MAX_QUIC_VARINT + 1)
                .validate(),
            Err(AioductError::InvalidConfig {
                field: "http3.max_field_section_size",
                ..
            })
        ));
        assert_eq!(
            Http3Config::new().resolved_max_field_section_size(),
            DEFAULT_MAX_FIELD_SECTION_SIZE
        );
        assert_eq!(
            Http3Config::new()
                .max_field_section_size(64 * 1024)
                .resolved_max_field_section_size(),
            64 * 1024
        );
        Http3Config::new()
            .max_field_section_size(MAX_QUIC_VARINT)
            .validate()
            .unwrap();
        assert!(matches!(
            Http3Config::new().initial_rtt(Duration::ZERO).validate(),
            Err(AioductError::ZeroLimit {
                field: "http3.initial_rtt"
            })
        ));
        assert!(matches!(
            Http3Config::new().max_concurrent_uni_streams(2).validate(),
            Err(AioductError::InvalidConfig {
                field: "http3.max_concurrent_uni_streams",
                ..
            })
        ));

        let mut transport = quinn_proto::TransportConfig::default();
        assert!(matches!(
            Http3Config::new().initial_mtu(1199).apply(&mut transport),
            Err(AioductError::InvalidConfig {
                field: "http3.initial_mtu",
                ..
            })
        ));
    }

    //= references/rfc/rfc9114.txt#section-6.2
    //= type=test
    //# Therefore, the transport parameters sent by both clients
    //# and servers MUST allow the peer to create at least three
    //# unidirectional streams.
    #[test]
    fn min_concurrent_uni_streams_accepts_three() {
        let config = Http3Config::new().max_concurrent_uni_streams(3);
        let mut transport = quinn_proto::TransportConfig::default();
        config.apply(&mut transport).unwrap();
    }
}
