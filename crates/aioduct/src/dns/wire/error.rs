use std::fmt;

use thiserror::Error;

use super::record::{DnsClass, RecordType};

/// Logical section of a DNS wire message (RFC 1035 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SectionKind {
    Question,
    Answer,
    Authority,
    Additional,
}

impl fmt::Display for SectionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Question => f.write_str("question"),
            Self::Answer => f.write_str("answer"),
            Self::Authority => f.write_str("authority"),
            Self::Additional => f.write_str("additional"),
        }
    }
}

/// Failure encountered while decoding, validating, or encoding DNS wire data.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub(crate) enum WireError {
    /// Wire buffer is shorter than the fixed 12-byte DNS header.
    #[error("DNS header truncated: expected 12 bytes, got {actual}")]
    TruncatedHeader { actual: usize },

    /// Wire buffer ended before a declared section finished.
    #[error("DNS {section} section truncated")]
    TruncatedSection { section: SectionKind },

    /// Wire buffer ended mid-field while decoding a name or record.
    #[error("unexpected end of DNS wire buffer")]
    UnexpectedEof,

    /// Label length octet carried reserved top bits (`01` or `10`, RFC 1035 §4.1.4).
    #[error("invalid DNS label type byte 0x{byte:02x} at offset {offset}")]
    InvalidLabelType { byte: u8, offset: usize },

    /// A single DNS label exceeded 63 octets (RFC 1035 §2.3.4).
    #[error("DNS label length {len} exceeds 63-octet limit")]
    LabelTooLong { len: usize },

    /// Total uncompressed wire domain name exceeded 255 octets (RFC 1035 §2.3.4).
    #[error("DNS wire name length {len} exceeds 255-octet limit")]
    NameTooLong { len: usize },

    /// Text domain name contained an empty label (such as `..` or leading `.`).
    #[error("DNS name contains an empty label")]
    EmptyLabel,

    /// Text domain name was empty (root domain must be `"."`).
    #[error("DNS name is empty")]
    EmptyName,

    /// Text domain name contained non-ASCII, control, whitespace, or escape characters.
    #[error("DNS text name contains an invalid ASCII character")]
    InvalidAsciiName,

    /// Compression pointer referenced an offset past the end of the packet.
    #[error(
        "DNS compression pointer at {from} targets out-of-bounds offset {target} (len {packet_len})"
    )]
    CompressionPointerOutOfBounds {
        from: usize,
        target: usize,
        packet_len: usize,
    },

    /// Compression pointer violated backward-only / header boundary rules.
    #[error("invalid DNS compression pointer from {from} to {target}")]
    InvalidCompressionPointer { from: usize, target: usize },

    /// Compression pointer chain exceeded the maximum allowed hop count.
    #[error("DNS compression pointer chain exceeded {max_hops} hops")]
    CompressionDepthExceeded { max_hops: usize },

    /// Non-truncated DNS message had unparsed trailing octets.
    #[error("DNS message contains {remaining} trailing byte(s)")]
    TrailingBytes { remaining: usize },

    /// Resource record RDATA length did not match its record format.
    #[error("invalid RDATA length for {rtype:?}: expected {expected}, got {actual}")]
    InvalidRdataLength {
        rtype: RecordType,
        expected: &'static str,
        actual: usize,
    },

    /// Class-specific RDATA variant was paired with an incompatible DNS class.
    #[error("RDATA type {rtype:?} is only valid for IN class, got {class:?}")]
    InvalidClassForRdata { rtype: RecordType, class: DnsClass },

    /// Message contained more than one OPT pseudo-RR (RFC 6891 §6.1.1).
    #[error("DNS message contains multiple OPT records")]
    MultipleOptRecords,

    /// OPT pseudo-RR owner name was not the root domain `.` (RFC 6891 §6.1.2).
    #[error("OPT record owner name must be the root domain")]
    InvalidOptOwnerName,

    /// OPT pseudo-RR appeared outside the additional section (RFC 6891 §6.1.1).
    #[error("OPT record is not permitted in the {section} section")]
    OptOutsideAdditionalSection { section: SectionKind },

    /// OPT pseudo-RR was placed in `Message::additionals` instead of `Message::edns`.
    #[error("OPT record must be encoded via Message::edns rather than additionals")]
    OptInAdditionalsList,

    /// Message encoded an extended RCODE (>= 16) without an OPT record.
    #[error("extended RCODE requires an EDNS0 OPT record")]
    ExtendedRcodeWithoutOpt,

    /// Header RCODE upper bits conflicted with OPT extended RCODE byte.
    #[error("conflicting extended RCODE: header carries {header_upper}, OPT carries {opt_upper}")]
    ConflictingExtendedRcode { header_upper: u8, opt_upper: u8 },

    /// Opcode value exceeded the 4-bit wire field (`0..=15`).
    #[error("DNS opcode {0} exceeds 4-bit field")]
    InvalidOpcode(u8),

    /// RCODE value exceeded the 12-bit extended wire field (`0..=4095`).
    #[error("DNS RCODE {0} exceeds 12-bit extended field")]
    InvalidRcode(u16),

    /// EDNS0 Z flags exceeded the 15-bit reserved field (`0..=0x7FFF`).
    #[error("EDNS0 Z flags 0x{0:04x} exceed 15-bit field")]
    InvalidEdnsFlags(u16),

    /// Multicast bit-15 flag (`QU` or `cache-flush`) was set in unicast wire mode.
    #[error("multicast class flag cannot be encoded in unicast wire mode")]
    MulticastFlagInUnicastMode,

    /// Class already carried bit 15 in multicast wire mode.
    #[error("raw class 0x{raw_class:04x} conflicts with multicast bit-15 flag")]
    MulticastClassBitConflict { raw_class: u16 },

    /// Question count exceeded the configured safety cap.
    #[error("DNS question count {count} exceeds maximum {max}")]
    QuestionLimitExceeded { count: usize, max: usize },

    /// Total resource record count exceeded the configured safety cap.
    #[error("DNS resource record count {count} exceeds maximum {max}")]
    RecordLimitExceeded { count: usize, max: usize },

    /// Wire payload or RDATA exceeded the maximum permitted size.
    #[error("DNS wire payload length {len} exceeds maximum {max}")]
    MessageTooLarge { len: usize, max: usize },

    /// Section count exceeded `u16::MAX` during encoding.
    #[error("DNS {section} count {count} exceeds u16::MAX")]
    CountOverflow { section: SectionKind, count: usize },

    /// TCP DNS frame had a zero length prefix (RFC 1035 §4.2.2 / RFC 7766).
    #[error("DNS TCP frame length must be at least 1 byte")]
    InvalidTcpFrameLength,
}
