//! RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220 §3, and RFC 9297 §2.1.1 HTTP/3
//! `SETTINGS` encoding, decoding, and validation.

use std::collections::HashSet;

use bytes::Bytes;

use super::error::H3ConnectionClose;
use super::frame::{CONTROL_STREAM_TYPE, FRAME_SETTINGS};
use super::varint;

/// RFC 9204 §5 `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
pub(crate) const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
/// RFC 9114 §7.2.4.1 `SETTINGS_MAX_FIELD_SECTION_SIZE`.
pub(crate) const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// RFC 9204 §5 `SETTINGS_QPACK_BLOCKED_STREAMS`.
pub(crate) const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
/// RFC 9220 §3 `SETTINGS_ENABLE_CONNECT_PROTOCOL`.
pub(crate) const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// RFC 9297 §2.1.1 `SETTINGS_H3_DATAGRAM`.
pub(crate) const SETTINGS_H3_DATAGRAM: u64 = 0x33;

/// Reserved HTTP/2 setting identifiers that MUST NOT appear in HTTP/3
/// `SETTINGS` frames (RFC 9114 §7.2.4.1 / §11.2.2 Table 3: `0x00`, `0x02`,
/// `0x03`, `0x04`, `0x05`).
#[inline]
pub(crate) const fn is_reserved_h2_setting(id: u64) -> bool {
    matches!(id, 0x00 | 0x02 | 0x03 | 0x04 | 0x05)
}

/// Default RFC 9114 §4.2.2 `SETTINGS_MAX_FIELD_SECTION_SIZE` advertised by
/// aioduct's HTTP/3 client (16 KiB, matching HTTP/2's default header list cap).
pub(crate) const DEFAULT_MAX_FIELD_SECTION_SIZE: u64 = 16 * 1024;

/// Hard upper bound on an incoming `SETTINGS` frame payload length (64 KiB) to
/// prevent pre-decode memory exhaustion from malicious peers.
pub(crate) const MAX_SETTINGS_FRAME_LEN: u64 = 64 * 1024;

/// Local client HTTP/3 `SETTINGS` advertised on the client's control stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LocalSettings {
    pub(crate) max_field_section_size: u64,
}

impl Default for LocalSettings {
    fn default() -> Self {
        Self {
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
        }
    }
}

impl LocalSettings {
    /// Encode the complete client unidirectional control stream preface:
    /// `CONTROL_STREAM_TYPE (0x00)` followed by the `SETTINGS (0x04)` frame.
    ///
    /// QPACK dynamic table capacity and blocked streams remain at their RFC
    /// 9204 §5 defaults (`0`) and are omitted for minimal wire overhead.
    pub(crate) fn encode_control_stream_preface(self) -> Bytes {
        let mut payload = Vec::with_capacity(16);
        // Always advertise our bounded `SETTINGS_MAX_FIELD_SECTION_SIZE`.
        let clamped_max = self.max_field_section_size.min(varint::MAX_VARINT);
        let _ = varint::encode_vec(SETTINGS_MAX_FIELD_SECTION_SIZE, &mut payload);
        let _ = varint::encode_vec(clamped_max, &mut payload);

        let mut out = Vec::with_capacity(1 + 1 + 8 + payload.len());
        let _ = varint::encode_vec(CONTROL_STREAM_TYPE, &mut out);
        let _ = varint::encode_vec(FRAME_SETTINGS, &mut out);
        let _ = varint::encode_vec(payload.len() as u64, &mut out);
        out.extend_from_slice(&payload);
        Bytes::from(out)
    }
}

/// Presence bitflags tracking which understood HTTP/3 settings were explicitly
/// included in a decoded `SETTINGS` frame (RFC 9114 §7.2.4.2, RFC 9204 §3.2.3).
pub(crate) const PRESENT_QPACK_MAX_TABLE_CAPACITY: u8 = 1 << 0;
pub(crate) const PRESENT_MAX_FIELD_SECTION_SIZE: u8 = 1 << 1;
pub(crate) const PRESENT_QPACK_BLOCKED_STREAMS: u8 = 1 << 2;
pub(crate) const PRESENT_ENABLE_CONNECT_PROTOCOL: u8 = 1 << 3;
pub(crate) const PRESENT_H3_DATAGRAM: u8 = 1 << 4;

/// Validated peer HTTP/3 `SETTINGS` received on the peer's control stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PeerSettings {
    /// RFC 9114 §7.2.4.1 `SETTINGS_MAX_FIELD_SECTION_SIZE` (`None` = unlimited).
    pub(crate) max_field_section_size: Option<u64>,
    /// RFC 9204 §5 `SETTINGS_QPACK_MAX_TABLE_CAPACITY` (default `0`).
    pub(crate) qpack_max_table_capacity: u64,
    /// RFC 9204 §5 `SETTINGS_QPACK_BLOCKED_STREAMS` (default `0`).
    pub(crate) qpack_blocked_streams: u64,
    /// RFC 9220 §3 `SETTINGS_ENABLE_CONNECT_PROTOCOL` (default `false`).
    pub(crate) enable_connect_protocol: bool,
    /// RFC 9297 §2.1.1 `SETTINGS_H3_DATAGRAM` (default `false`).
    pub(crate) enable_h3_datagram: bool,
    /// Bitmask of understood settings explicitly present in the decoded frame.
    pub(crate) present_mask: u8,
}

impl PeerSettings {
    #[inline]
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) const fn is_present(self, flag: u8) -> bool {
        (self.present_mask & flag) != 0
    }

    /// Decode and strictly validate an HTTP/3 `SETTINGS` frame payload per
    /// RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220 §3, and RFC 9297 §2.1.1.
    pub(crate) fn decode(payload: &[u8]) -> Result<Self, H3ConnectionClose> {
        let mut settings = Self::default();
        let mut seen = HashSet::new();
        let mut offset = 0usize;

        while offset < payload.len() {
            let Some((id, id_len)) = varint::decode(&payload[offset..]) else {
                return Err(H3ConnectionClose::frame_error(
                    "truncated setting identifier in SETTINGS frame",
                ));
            };
            offset += id_len;

            let Some((value, val_len)) = varint::decode(&payload[offset..]) else {
                return Err(H3ConnectionClose::frame_error(
                    "truncated setting value in SETTINGS frame",
                ));
            };
            offset += val_len;

            //= references/rfc/rfc9114.txt#section-7.2.4.1
            //# Setting identifiers that were defined in [HTTP/2] where there is no
            //# corresponding HTTP/3 setting have also been reserved
            //# (Section 11.2.2).  These reserved settings MUST NOT be sent, and
            //# their receipt MUST be treated as a connection error of type
            //# H3_SETTINGS_ERROR.
            if is_reserved_h2_setting(id) {
                return Err(H3ConnectionClose::settings_error(format!(
                    "received reserved HTTP/2 setting identifier 0x{id:x}"
                )));
            }

            // RFC 9114 §7.2.4: duplicate setting identifiers MUST be treated as
            // a connection error of type H3_SETTINGS_ERROR.
            if !seen.insert(id) {
                return Err(H3ConnectionClose::settings_error(format!(
                    "duplicate setting identifier 0x{id:x} in SETTINGS frame"
                )));
            }

            match id {
                SETTINGS_QPACK_MAX_TABLE_CAPACITY => {
                    settings.present_mask |= PRESENT_QPACK_MAX_TABLE_CAPACITY;
                    settings.qpack_max_table_capacity = value;
                }
                SETTINGS_MAX_FIELD_SECTION_SIZE => {
                    settings.present_mask |= PRESENT_MAX_FIELD_SECTION_SIZE;
                    settings.max_field_section_size = Some(value);
                }
                SETTINGS_QPACK_BLOCKED_STREAMS => {
                    settings.present_mask |= PRESENT_QPACK_BLOCKED_STREAMS;
                    settings.qpack_blocked_streams = value;
                }
                //= references/rfc/rfc9220.txt#section-3
                //# The semantics of the pseudo-header fields and setting are identical
                //# to those in HTTP/2 as defined in [RFC8441].  Appendix A.3 of [HTTP/3]
                //# requires that HTTP/3 settings be registered separately for HTTP/3.
                //# The SETTINGS_ENABLE_CONNECT_PROTOCOL value is 0x08 (decimal 8), as in
                //# HTTP/2.
                SETTINGS_ENABLE_CONNECT_PROTOCOL => match value {
                    0 => {
                        settings.present_mask |= PRESENT_ENABLE_CONNECT_PROTOCOL;
                        settings.enable_connect_protocol = false;
                    }
                    1 => {
                        settings.present_mask |= PRESENT_ENABLE_CONNECT_PROTOCOL;
                        settings.enable_connect_protocol = true;
                    }
                    _ => {
                        return Err(H3ConnectionClose::settings_error(format!(
                            "SETTINGS_ENABLE_CONNECT_PROTOCOL must be 0 or 1, got {value}"
                        )));
                    }
                },
                //= references/rfc/rfc9297.txt#section-2.1.1
                //# The value of the SETTINGS_H3_DATAGRAM setting MUST be either 0 or 1.
                //# A value of 0 indicates that the implementation is not willing to
                //# receive HTTP Datagrams.  If the SETTINGS_H3_DATAGRAM setting is
                //# received with a value that is neither 0 nor 1, the receiver MUST
                //# terminate the connection with error H3_SETTINGS_ERROR.
                SETTINGS_H3_DATAGRAM => match value {
                    0 => {
                        settings.present_mask |= PRESENT_H3_DATAGRAM;
                        settings.enable_h3_datagram = false;
                    }
                    1 => {
                        settings.present_mask |= PRESENT_H3_DATAGRAM;
                        settings.enable_h3_datagram = true;
                    }
                    _ => {
                        return Err(H3ConnectionClose::settings_error(format!(
                            "SETTINGS_H3_DATAGRAM must be 0 or 1, got {value}"
                        )));
                    }
                },
                // RFC 9114 §7.2.4: unknown and reserved GREASE settings MUST be ignored.
                _ => {}
            }
        }

        Ok(settings)
    }

    /// Validate that `received` server `SETTINGS` on a connection where QUIC
    /// 0-RTT early data was accepted are compatible with the `remembered`
    /// settings from the resumed session (RFC 9114 §7.2.4.2, RFC 9204 §3.2.3).
    #[cfg_attr(not(all(feature = "http3", feature = "rustls")), allow(dead_code))]
    pub(crate) fn validate_zero_rtt_compatibility(
        remembered: Self,
        received: Self,
    ) -> Result<(), H3ConnectionClose> {
        //= references/rfc/rfc9204.txt#section-3.2.3
        //# For clients using 0-RTT data in HTTP/3, the server's maximum table
        //# capacity is the remembered value of the setting or zero if the value
        //# was not previously sent.  When the client's 0-RTT value of the
        //# SETTING is zero, the server MAY set it to a non-zero value in its
        //# SETTINGS frame.  If the remembered value is non-zero, the server MUST
        //# send the same non-zero value in its SETTINGS frame.  If it specifies
        //# any other value, or omits SETTINGS_QPACK_MAX_TABLE_CAPACITY from
        //# SETTINGS, the encoder must treat this as a connection error of type
        //# QPACK_DECODER_STREAM_ERROR.
        if remembered.qpack_max_table_capacity > 0
            && (!received.is_present(PRESENT_QPACK_MAX_TABLE_CAPACITY)
                || received.qpack_max_table_capacity != remembered.qpack_max_table_capacity)
        {
            return Err(H3ConnectionClose::qpack_decoder_stream(format!(
                "0-RTT accepted with incompatible SETTINGS_QPACK_MAX_TABLE_CAPACITY: remembered {}, received {}",
                remembered.qpack_max_table_capacity,
                if received.is_present(PRESENT_QPACK_MAX_TABLE_CAPACITY) {
                    received.qpack_max_table_capacity.to_string()
                } else {
                    "omitted".to_owned()
                }
            )));
        }

        //= references/rfc/rfc9114.txt#section-7.2.4.2
        //# A server MAY accept 0-RTT and subsequently provide different settings
        //# in its SETTINGS frame.  If 0-RTT data is accepted by the server, its
        //# SETTINGS frame MUST NOT reduce any limits or alter any values that
        //# might be violated by the client with its 0-RTT data.  The server MUST
        //# include all settings that differ from their default values.  If a
        //# server accepts 0-RTT but then sends settings that are not compatible
        //# with the previously specified settings, this MUST be treated as a
        //# connection error of type H3_SETTINGS_ERROR.  If a server accepts
        //# 0-RTT but then sends a SETTINGS frame that omits a setting value that
        //# the client understands (apart from reserved setting identifiers) that
        //# was previously specified to have a non-default value, this MUST be
        //# treated as a connection error of type H3_SETTINGS_ERROR.
        match (
            remembered.max_field_section_size,
            received.max_field_section_size,
        ) {
            (None, Some(new_limit)) => {
                return Err(H3ConnectionClose::settings_error(format!(
                    "0-RTT accepted with reduced SETTINGS_MAX_FIELD_SECTION_SIZE: remembered unlimited, received {new_limit}"
                )));
            }
            (Some(prev_limit), None) => {
                return Err(H3ConnectionClose::settings_error(format!(
                    "0-RTT accepted with omitted non-default SETTINGS_MAX_FIELD_SECTION_SIZE (remembered {prev_limit})"
                )));
            }
            (Some(prev_limit), Some(new_limit)) if new_limit < prev_limit => {
                return Err(H3ConnectionClose::settings_error(format!(
                    "0-RTT accepted with reduced SETTINGS_MAX_FIELD_SECTION_SIZE: remembered {prev_limit}, received {new_limit}"
                )));
            }
            _ => {}
        }

        if remembered.qpack_blocked_streams > 0
            && (!received.is_present(PRESENT_QPACK_BLOCKED_STREAMS)
                || received.qpack_blocked_streams < remembered.qpack_blocked_streams)
        {
            return Err(H3ConnectionClose::settings_error(format!(
                "0-RTT accepted with incompatible SETTINGS_QPACK_BLOCKED_STREAMS: remembered {}, received {}",
                remembered.qpack_blocked_streams,
                if received.is_present(PRESENT_QPACK_BLOCKED_STREAMS) {
                    received.qpack_blocked_streams.to_string()
                } else {
                    "omitted".to_owned()
                }
            )));
        }

        if remembered.enable_connect_protocol
            && (!received.is_present(PRESENT_ENABLE_CONNECT_PROTOCOL)
                || !received.enable_connect_protocol)
        {
            return Err(H3ConnectionClose::settings_error(
                "0-RTT accepted with disabled or omitted SETTINGS_ENABLE_CONNECT_PROTOCOL",
            ));
        }

        if remembered.enable_h3_datagram
            && (!received.is_present(PRESENT_H3_DATAGRAM) || !received.enable_h3_datagram)
        {
            return Err(H3ConnectionClose::settings_error(
                "0-RTT accepted with disabled or omitted SETTINGS_H3_DATAGRAM",
            ));
        }

        Ok(())
    }
}
