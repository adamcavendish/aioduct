//! RFC 9113 §6.5 and RFC 8441 §3 HTTP/2 settings state and unified validation.

use crate::http2::Http2Config;

use super::frame::Reason;

pub(crate) const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x01;
pub(crate) const SETTINGS_ENABLE_PUSH: u16 = 0x02;
pub(crate) const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x03;
pub(crate) const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
pub(crate) const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
pub(crate) const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x06;
pub(crate) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;

/// RFC 9113 §6.5.2 default initial stream/connection flow-control window size.
pub(crate) const DEFAULT_INITIAL_WINDOW_SIZE: u32 = 65_535;

/// Default initial `SETTINGS_MAX_CONCURRENT_STREAMS` assumed prior to receiving
/// the server's initial `SETTINGS` frame (RFC 9113 §6.5.2 recommendation).
pub(crate) const DEFAULT_INITIAL_MAX_SEND_STREAMS: u32 = 100;

/// Default local connection receive window (5 MiB, matching prior client defaults).
pub(crate) const DEFAULT_LOCAL_CONN_WINDOW: u32 = 5 * 1024 * 1024;

/// Default local stream receive window (2 MiB, matching prior client defaults).
pub(crate) const DEFAULT_LOCAL_STREAM_WINDOW: u32 = 2 * 1024 * 1024;

/// Default local `SETTINGS_MAX_HEADER_LIST_SIZE` (16 KiB).
pub(crate) const DEFAULT_LOCAL_MAX_HEADER_LIST_SIZE: u32 = 16 * 1024;

/// Default per-stream outgoing write buffer cap (1 MiB).
pub(crate) const DEFAULT_MAX_SEND_BUF_SIZE: usize = 1024 * 1024;

/// Default maximum number of locally reset streams remembered for late-frame
/// tolerance.
pub(crate) const DEFAULT_MAX_CONCURRENT_RESET_STREAMS: usize = 128;

/// RFC 8441 Extended CONNECT advertisement state observed from the remote peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerConnectProtocolState {
    /// Initial server `SETTINGS` preface has not yet been received.
    Pending,
    /// Server advertised `SETTINGS` without enabling extended CONNECT (`0` or omitted).
    Disabled,
    /// Server advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    Enabled,
    /// Server violated RFC 8441 §3 (value outside `0..=1`, or `1 -> 0` downgrade).
    Invalid,
}

/// Local HTTP/2 configuration materialized for one connection.
#[derive(Clone, Debug)]
pub(crate) struct LocalSettings {
    pub(crate) header_table_size: u32,
    pub(crate) initial_stream_window_size: u32,
    pub(crate) initial_connection_window_size: u32,
    pub(crate) max_frame_size: u32,
    pub(crate) max_header_list_size: u32,
    pub(crate) max_send_buf_size: usize,
    pub(crate) max_concurrent_reset_streams: usize,
    pub(crate) adaptive_window: bool,
    pub(crate) keep_alive_interval: Option<std::time::Duration>,
    pub(crate) keep_alive_timeout: std::time::Duration,
    pub(crate) keep_alive_while_idle: bool,
}

impl LocalSettings {
    pub(crate) fn from_config(config: Option<&Http2Config>) -> Self {
        let defaults = Self::default();
        let Some(cfg) = config else {
            return defaults;
        };
        let initial_stream_window_size = cfg
            .initial_stream_window_size
            .unwrap_or(defaults.initial_stream_window_size)
            .clamp(1, Http2Config::MAX_FLOW_CONTROL_WINDOW);
        let initial_connection_window_size = match cfg.initial_connection_window_size {
            Some(size) => size.clamp(
                DEFAULT_INITIAL_WINDOW_SIZE,
                Http2Config::MAX_FLOW_CONTROL_WINDOW,
            ),
            None => defaults
                .initial_connection_window_size
                .max(initial_stream_window_size),
        };
        let keep_alive_interval = cfg.keep_alive_interval.filter(|d| !d.is_zero());
        let keep_alive_timeout = cfg
            .keep_alive_timeout
            .filter(|d| !d.is_zero())
            .unwrap_or(defaults.keep_alive_timeout);
        Self {
            header_table_size: defaults.header_table_size,
            initial_stream_window_size,
            initial_connection_window_size,
            max_frame_size: cfg.max_frame_size.unwrap_or(defaults.max_frame_size).clamp(
                Http2Config::MIN_MAX_FRAME_SIZE,
                Http2Config::MAX_MAX_FRAME_SIZE,
            ),
            max_header_list_size: cfg
                .max_header_list_size
                .unwrap_or(defaults.max_header_list_size)
                .max(1),
            max_send_buf_size: cfg
                .max_send_buf_size
                .unwrap_or(defaults.max_send_buf_size)
                .max(1),
            max_concurrent_reset_streams: cfg
                .max_concurrent_reset_streams
                .unwrap_or(defaults.max_concurrent_reset_streams),
            adaptive_window: cfg.adaptive_window.unwrap_or(defaults.adaptive_window),
            keep_alive_interval,
            keep_alive_timeout,
            keep_alive_while_idle: cfg
                .keep_alive_while_idle
                .unwrap_or(defaults.keep_alive_while_idle),
        }
    }

    /// Build the initial client `SETTINGS` entries sent immediately after the
    /// 24-byte connection preface.
    pub(crate) fn initial_wire_entries(&self) -> Vec<(u16, u32)> {
        let mut entries = vec![
            (SETTINGS_ENABLE_PUSH, 0),
            (
                SETTINGS_INITIAL_WINDOW_SIZE,
                self.initial_stream_window_size,
            ),
            (SETTINGS_MAX_FRAME_SIZE, self.max_frame_size),
            (SETTINGS_MAX_HEADER_LIST_SIZE, self.max_header_list_size),
        ];
        if self.header_table_size != 4_096 {
            entries.push((SETTINGS_HEADER_TABLE_SIZE, self.header_table_size));
        }
        entries
    }
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            header_table_size: 4_096,
            initial_stream_window_size: DEFAULT_LOCAL_STREAM_WINDOW,
            initial_connection_window_size: DEFAULT_LOCAL_CONN_WINDOW,
            max_frame_size: Http2Config::MIN_MAX_FRAME_SIZE,
            max_header_list_size: DEFAULT_LOCAL_MAX_HEADER_LIST_SIZE,
            max_send_buf_size: DEFAULT_MAX_SEND_BUF_SIZE,
            max_concurrent_reset_streams: DEFAULT_MAX_CONCURRENT_RESET_STREAMS,
            adaptive_window: false,
            keep_alive_interval: None,
            keep_alive_timeout: std::time::Duration::from_secs(20),
            keep_alive_while_idle: false,
        }
    }
}

/// Active settings advertised by the remote HTTP/2 server.
#[derive(Clone, Debug)]
pub(crate) struct PeerSettings {
    pub(crate) header_table_size: u32,
    pub(crate) max_concurrent_streams: u32,
    pub(crate) initial_window_size: u32,
    pub(crate) max_frame_size: u32,
    pub(crate) max_header_list_size: Option<u32>,
    pub(crate) connect_protocol: PeerConnectProtocolState,
    received_initial: bool,
}

/// Changes produced by applying one remote `SETTINGS` frame.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeerSettingsDiff {
    /// Signed delta to apply to every open stream's send window
    /// (`new_initial_window_size - old_initial_window_size`, RFC 9113 §6.9.2).
    pub(crate) initial_window_delta: i64,
    /// Maximum intermediate signed delta reached while processing
    /// `SETTINGS_INITIAL_WINDOW_SIZE` entries in wire order (RFC 9113 §6.5).
    pub(crate) max_initial_window_delta: i64,
    /// Minimum remote `SETTINGS_HEADER_TABLE_SIZE` observed in this frame
    /// (needed for RFC 7541 §4.2 when multiple updates appear in one frame).
    pub(crate) min_header_table_size: Option<u32>,
    /// Final remote `SETTINGS_HEADER_TABLE_SIZE` if updated in this frame.
    pub(crate) header_table_size: Option<u32>,
    /// True if `SETTINGS_MAX_CONCURRENT_STREAMS` increased or was lifted by the
    /// initial `SETTINGS` frame.
    pub(crate) max_streams_changed: bool,
}

impl Default for PeerSettings {
    fn default() -> Self {
        Self {
            header_table_size: 4_096,
            max_concurrent_streams: DEFAULT_INITIAL_MAX_SEND_STREAMS,
            initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            max_frame_size: Http2Config::MIN_MAX_FRAME_SIZE,
            max_header_list_size: None,
            connect_protocol: PeerConnectProtocolState::Pending,
            received_initial: false,
        }
    }
}

impl PeerSettings {
    /// Validate and atomically apply one server `SETTINGS` frame (both initial
    /// preface and subsequent updates share this exact validation path).
    #[cfg(any(test, feature = "__fuzz"))]
    pub(crate) fn apply_remote_settings(
        &mut self,
        entries: &[(u16, u32)],
    ) -> Result<PeerSettingsDiff, (Reason, &'static str)> {
        self.apply_remote_settings_iter(entries.iter().copied())
    }

    /// Validate and atomically apply one server `SETTINGS` frame from any
    /// `(id, value)` iterator without requiring an intermediate `Vec`.
    pub(crate) fn apply_remote_settings_iter(
        &mut self,
        entries: impl IntoIterator<Item = (u16, u32)>,
    ) -> Result<PeerSettingsDiff, (Reason, &'static str)> {
        let mut next = self.clone();
        let mut diff = PeerSettingsDiff::default();
        let mut saw_max_concurrent_streams = false;
        let mut saw_connect_protocol = false;

        for (id, value) in entries {
            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    next.header_table_size = value;
                    diff.header_table_size = Some(value);
                    diff.min_header_table_size = Some(
                        diff.min_header_table_size
                            .map_or(value, |prev| prev.min(value)),
                    );
                }
                //= references/rfc/rfc9113.txt#section-6.5.2
                //# A server MUST NOT explicitly set this value to 1.  A server MAY
                //# choose to omit this setting when it sends a SETTINGS frame, but if
                //# a server does include a value, it MUST be 0.  A client MUST treat
                //# receipt of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to 1 as
                //# a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
                SETTINGS_ENABLE_PUSH => {
                    if value != 0 {
                        return Err((
                            Reason::ProtocolError,
                            "server sent invalid SETTINGS_ENABLE_PUSH value",
                        ));
                    }
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    saw_max_concurrent_streams = true;
                    if value != next.max_concurrent_streams {
                        diff.max_streams_changed = true;
                    }
                    next.max_concurrent_streams = value;
                }
                //= references/rfc/rfc9113.txt#section-6.5.2
                //# Values above the maximum flow-control window size of 2^31-1 MUST
                //# be treated as a connection error (Section 5.4.1) of type
                //# FLOW_CONTROL_ERROR.
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    if value > Http2Config::MAX_FLOW_CONTROL_WINDOW {
                        return Err((
                            Reason::FlowControlError,
                            "SETTINGS_INITIAL_WINDOW_SIZE exceeds 2^31-1",
                        ));
                    }
                    next.initial_window_size = value;
                    let step_delta = i64::from(value) - i64::from(self.initial_window_size);
                    diff.max_initial_window_delta = diff.max_initial_window_delta.max(step_delta);
                }
                //= references/rfc/rfc9113.txt#section-6.5.2
                //# The initial value is 2^14 (16,384) octets.  The value advertised
                //# by an endpoint MUST be between this initial value and the maximum
                //# allowed frame size (2^24-1 or 16,777,215 octets), inclusive.
                //# Values outside this range MUST be treated as a connection error
                //# (Section 5.4.1) of type PROTOCOL_ERROR.
                SETTINGS_MAX_FRAME_SIZE => {
                    if !(Http2Config::MIN_MAX_FRAME_SIZE..=Http2Config::MAX_MAX_FRAME_SIZE)
                        .contains(&value)
                    {
                        return Err((
                            Reason::ProtocolError,
                            "SETTINGS_MAX_FRAME_SIZE out of valid range",
                        ));
                    }
                    next.max_frame_size = value;
                }
                SETTINGS_MAX_HEADER_LIST_SIZE => {
                    next.max_header_list_size = Some(value);
                }
                //= references/rfc/rfc8441.txt#section-3
                //# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
                //# value of the parameter MUST be 0 or 1.
                //
                //= references/rfc/rfc8441.txt#section-3
                //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
                //# with the value of 0 after previously sending a value of 1.
                SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                    saw_connect_protocol = true;
                    match value {
                        0 => {
                            if next.connect_protocol == PeerConnectProtocolState::Enabled {
                                self.connect_protocol = PeerConnectProtocolState::Invalid;
                                return Err((
                                    Reason::ProtocolError,
                                    "server downgraded SETTINGS_ENABLE_CONNECT_PROTOCOL from 1 to 0",
                                ));
                            }
                            next.connect_protocol = PeerConnectProtocolState::Disabled;
                        }
                        1 => {
                            next.connect_protocol = PeerConnectProtocolState::Enabled;
                        }
                        _ => {
                            self.connect_protocol = PeerConnectProtocolState::Invalid;
                            return Err((
                                Reason::ProtocolError,
                                "server sent invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value",
                            ));
                        }
                    }
                }
                //= references/rfc/rfc9113.txt#section-6.5.2
                //# An endpoint that receives a SETTINGS frame with any unknown or
                //# unsupported identifier MUST ignore that setting.
                _ => {}
            }
        }

        // RFC 9113 §6.5.2: omitting MAX_CONCURRENT_STREAMS in the initial
        // SETTINGS frame means no server-advertised limit (u32::MAX).
        if !next.received_initial {
            next.received_initial = true;
            if !saw_max_concurrent_streams {
                next.max_concurrent_streams = u32::MAX;
                diff.max_streams_changed = true;
            }
            if !saw_connect_protocol && next.connect_protocol == PeerConnectProtocolState::Pending {
                next.connect_protocol = PeerConnectProtocolState::Disabled;
            }
        }

        diff.initial_window_delta =
            i64::from(next.initial_window_size) - i64::from(self.initial_window_size);
        *self = next;
        Ok(diff)
    }
}
