use super::message::MAX_DNS_MESSAGE_LEN;
use crate::dns::{DnsError, DnsWireKind};

/// Length in octets of the DNS-over-TCP message length prefix (RFC 1035 §4.2.2).
pub(crate) const TCP_LENGTH_PREFIX_LEN: usize = 2;

/// Outcome of attempting to decode one DNS-over-TCP frame from a byte buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpFrameDecode<'a> {
    /// More bytes are needed before a complete frame is available.
    Incomplete { needed: usize },
    /// A complete DNS message payload was decoded; advance the read buffer by
    /// `consumed` bytes (`2 + frame.len()`).
    Ready { frame: &'a [u8], consumed: usize },
    /// Frame carried an invalid 0-byte length prefix.
    InvalidLength,
}

/// Encode `payload` with its 2-byte big-endian DNS-over-TCP length prefix into
/// a single contiguous buffer so callers can write length and message together
/// (RFC 1035 §4.2.2, RFC 7766 §8).
pub(crate) fn encode_tcp_frame(payload: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut out = Vec::with_capacity(TCP_LENGTH_PREFIX_LEN.saturating_add(payload.len()));
    encode_tcp_frame_into(payload, &mut out)?;
    Ok(out)
}

/// Append a 2-byte big-endian length prefix and `payload` into `out`
/// (RFC 1035 §4.2.2, RFC 7766 §8).
pub(crate) fn encode_tcp_frame_into(payload: &[u8], out: &mut Vec<u8>) -> Result<(), DnsError> {
    //= references/rfc/rfc7766.txt#section-8
    //# DNS clients and servers SHOULD pass the two-octet length field, and
    //# the message described by that length field, to the TCP layer at the
    //# same time (e.g., in a single "write" system call) to make it more
    //# likely that all the data will be transmitted in a single TCP segment.
    if payload.is_empty() {
        return Err(DnsError::Wire(DnsWireKind::InvalidTcpFrameLength));
    }
    let len_u16 = u16::try_from(payload.len()).map_err(|_| {
        DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: payload.len(),
            max: MAX_DNS_MESSAGE_LEN,
        })
    })?;
    out.reserve(TCP_LENGTH_PREFIX_LEN + payload.len());
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Decode one length-prefixed DNS-over-TCP frame from the front of `buf`
/// (RFC 1035 §4.2.2, RFC 7766 §8).
pub(crate) fn decode_tcp_frame(buf: &[u8]) -> TcpFrameDecode<'_> {
    if buf.len() < TCP_LENGTH_PREFIX_LEN {
        return TcpFrameDecode::Incomplete {
            needed: TCP_LENGTH_PREFIX_LEN - buf.len(),
        };
    }

    let frame_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if frame_len == 0 {
        return TcpFrameDecode::InvalidLength;
    }

    let total_len = TCP_LENGTH_PREFIX_LEN + frame_len;
    if buf.len() < total_len {
        return TcpFrameDecode::Incomplete {
            needed: total_len - buf.len(),
        };
    }

    TcpFrameDecode::Ready {
        frame: &buf[TCP_LENGTH_PREFIX_LEN..total_len],
        consumed: total_len,
    }
}
