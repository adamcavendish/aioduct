//! Structured, value-typed DNS error definitions shared across the DNS wire
//! codec, Sans-IO state machines, and transport drivers.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::ErrorKind;
use std::net::SocketAddr;

use thiserror::Error;

/// Logical section of a DNS wire message (RFC 1035 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsSection {
    /// Question section (`QDCOUNT`).
    Question,
    /// Answer section (`ANCOUNT`).
    Answer,
    /// Authority section (`NSCOUNT`).
    Authority,
    /// Additional section (`ARCOUNT`).
    Additional,
}

impl fmt::Display for DnsSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Question => f.write_str("question"),
            Self::Answer => f.write_str("answer"),
            Self::Authority => f.write_str("authority"),
            Self::Additional => f.write_str("additional"),
        }
    }
}

/// Structured RDATA length requirement violated while decoding a DNS resource
/// record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsRdataLengthExpectation {
    /// RDATA must have an exact fixed byte length (such as 4 bytes for `A` or
    /// 16 bytes for `AAAA`).
    Exact(usize),
    /// RDATA must contain a single domain name with no trailing bytes (such as
    /// `NS`, `CNAME`, `PTR`, or `DNAME`).
    SingleDomainName,
    /// SOA RDATA must consist of `MNAME`, `RNAME`, and the exact 20-byte timer
    /// block.
    SoaTimers,
    /// EDNS0 OPT RDATA ended before a 4-byte option TLV header completed.
    OptTlvHeader,
    /// EDNS0 OPT RDATA ended before an option TLV payload completed.
    OptTlvPayload {
        /// Byte length declared in the option's `OPTION-LENGTH` field.
        expected: usize,
    },
    /// SVCB or HTTPS RDATA ended before `SvcPriority` and uncompressed
    /// `TargetName` completed (RFC 9460 §2.2).
    SvcbHeader,
    /// SVCB or HTTPS RDATA ended before a 4-byte `SvcParam` key/length header
    /// completed (RFC 9460 §2.2).
    SvcbParamHeader,
    /// SVCB or HTTPS RDATA ended before a `SvcParamValue` payload completed
    /// (RFC 9460 §2.2).
    SvcbParamValue {
        /// Numeric `SvcParamKey` whose value was truncated.
        key: u16,
        /// Byte length declared in the parameter's length field.
        expected: usize,
    },
    /// DNSKEY RDATA was shorter than the 4-byte fixed header
    /// (`Flags + Protocol + Algorithm`, RFC 4034 §2.1).
    DnskeyHeader,
    /// DS RDATA was shorter than 5 bytes (`KeyTag + Algorithm + DigestType +
    /// non-empty Digest`, RFC 4034 §5.1).
    DsRecord,
    /// RRSIG RDATA ended before the 18-byte fixed header and uncompressed
    /// `Signer's Name` completed (RFC 4034 §3.1).
    RrsigHeader,
    /// NSEC RDATA ended before the uncompressed `Next Domain Name` completed
    /// (RFC 4034 §4.1.1).
    NsecNextDomainName,
    /// NSEC3 RDATA was shorter than the 5-byte fixed header
    /// (`HashAlg + Flags + Iterations + SaltLength`, RFC 5155 §3.2).
    Nsec3Header,
    /// NSEC3 RDATA ended before the declared `Salt` and following `Hash Length`
    /// octet completed (RFC 5155 §3.2).
    Nsec3Salt {
        /// Salt byte length declared in `Salt Length`.
        expected: usize,
    },
    /// NSEC3 RDATA ended before the declared `Next Hashed Owner Name`
    /// completed (RFC 5155 §3.2).
    Nsec3NextHashedOwnerName {
        /// Hash byte length declared in `Hash Length`.
        expected: usize,
    },
    /// NSEC3PARAM RDATA was shorter than the 5-byte fixed header
    /// (`HashAlg + Flags + Iterations + SaltLength`, RFC 5155 §4.2).
    Nsec3ParamHeader,
    /// NSEC3PARAM RDATA length did not equal the 5-byte header plus the exact
    /// declared `Salt` byte length (RFC 5155 §4.2).
    Nsec3ParamSalt {
        /// Salt byte length declared in `Salt Length`.
        expected: usize,
    },
    /// NSEC or NSEC3 Type Bit Maps ended mid-header before the 2-byte window
    /// number and bitmap length completed (RFC 4034 §4.1.2, RFC 5155 §3.2.1).
    TypeBitMapHeader,
    /// NSEC or NSEC3 Type Bit Maps ended before the declared bitmap octets for
    /// `window` completed (RFC 4034 §4.1.2, RFC 5155 §3.2.1).
    TypeBitMapPayload {
        /// Window block number whose bitmap payload was truncated.
        window: u8,
        /// Declared bitmap length in octets (`1..=32`).
        expected: usize,
    },
}

impl fmt::Display for DnsRdataLengthExpectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(bytes) => write!(f, "{bytes} bytes"),
            Self::SingleDomainName => {
                f.write_str("exact single domain name with no trailing bytes")
            }
            Self::SoaTimers => f.write_str("mname + rname + exact 20-byte timers"),
            Self::OptTlvHeader => f.write_str("4-byte OPT TLV header"),
            Self::OptTlvPayload { expected } => {
                write!(f, "complete {expected}-byte OPT TLV option payload")
            }
            Self::SvcbHeader => f.write_str("2-byte SvcPriority + uncompressed TargetName"),
            Self::SvcbParamHeader => f.write_str("4-byte SvcParam key/length header"),
            Self::SvcbParamValue { key, expected } => {
                write!(f, "complete {expected}-byte SvcParam key{key} value")
            }
            Self::DnskeyHeader => f.write_str("at least 4-byte DNSKEY fixed header"),
            Self::DsRecord => {
                f.write_str("4-byte DS header plus non-empty digest (at least 5 bytes)")
            }
            Self::RrsigHeader => {
                f.write_str("18-byte RRSIG fixed header + uncompressed Signer's Name")
            }
            Self::NsecNextDomainName => f.write_str("uncompressed NSEC Next Domain Name"),
            Self::Nsec3Header => f.write_str("at least 5-byte NSEC3 fixed header"),
            Self::Nsec3Salt { expected } => {
                write!(
                    f,
                    "complete {expected}-byte NSEC3 salt + 1-byte Hash Length"
                )
            }
            Self::Nsec3NextHashedOwnerName { expected } => {
                write!(f, "complete {expected}-byte NSEC3 Next Hashed Owner Name")
            }
            Self::Nsec3ParamHeader => f.write_str("at least 5-byte NSEC3PARAM fixed header"),
            Self::Nsec3ParamSalt { expected } => {
                write!(
                    f,
                    "exact {expected}-byte NSEC3PARAM salt with no trailing bytes"
                )
            }
            Self::TypeBitMapHeader => f.write_str("2-byte NSEC/NSEC3 Type Bit Map window header"),
            Self::TypeBitMapPayload { window, expected } => {
                write!(
                    f,
                    "complete {expected}-byte NSEC/NSEC3 Type Bit Map payload for window {window}"
                )
            }
        }
    }
}

/// Structured reason a DNS wire message or domain name failed encoding or
/// decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsWireKind {
    /// Wire buffer is shorter than the fixed 12-byte DNS header.
    TruncatedHeader {
        /// Actual byte length observed.
        actual: usize,
    },
    /// Wire buffer ended before a declared section finished.
    TruncatedSection {
        /// Section that terminated early.
        section: DnsSection,
    },
    /// Wire buffer ended mid-field while decoding a name or record.
    UnexpectedEof,
    /// Label length octet carried reserved top bits (`01` or `10`, RFC 1035 §4.1.4).
    InvalidLabelType {
        /// Offending label length byte.
        byte: u8,
        /// Byte offset within the wire buffer.
        offset: usize,
    },
    /// A single DNS label exceeded 63 octets (RFC 1035 §2.3.4).
    LabelTooLong {
        /// Observed label length in bytes.
        len: usize,
    },
    /// Total uncompressed wire domain name exceeded 255 octets (RFC 1035 §2.3.4).
    NameTooLong {
        /// Observed uncompressed name length in bytes.
        len: usize,
    },
    /// Text domain name contained an empty label (such as `..` or leading `.`).
    EmptyLabel,
    /// Text domain name was empty (root domain must be `"."`).
    EmptyName,
    /// Root domain `"."` was supplied where a non-root host name is required.
    RootDomainNotAllowed,
    /// Text domain name contained non-ASCII, control, whitespace, or escape characters.
    InvalidAsciiName,
    /// Compression pointer referenced an offset past the end of the packet.
    CompressionPointerOutOfBounds {
        /// Offset of the compression pointer itself.
        from: usize,
        /// Target offset encoded in the pointer.
        target: usize,
        /// Total wire packet length in bytes.
        packet_len: usize,
    },
    /// Compression pointer violated backward-only or header-boundary rules.
    InvalidCompressionPointer {
        /// Offset of the compression pointer itself.
        from: usize,
        /// Invalid target offset encoded in the pointer.
        target: usize,
    },
    /// Compression pointer chain exceeded the maximum allowed hop count.
    CompressionDepthExceeded {
        /// Maximum permitted pointer hops.
        max_hops: usize,
    },
    /// Embedded RDATA domain name used a compression pointer where the record
    /// type requires an uncompressed name (RFC 3597 §4, RFC 4034 §§3.1.7,
    /// 4.1.1, RFC 6672 §2.1, RFC 9460 §2.2).
    CompressedNameNotAllowed {
        /// Byte offset of the forbidden compression pointer within the packet.
        offset: usize,
    },
    /// Non-truncated DNS message had unparsed trailing octets.
    TrailingBytes {
        /// Number of trailing unparsed bytes.
        remaining: usize,
    },
    /// Resource record RDATA length did not match its record format.
    InvalidRdataLength {
        /// Numeric DNS record type code (`TYPE`).
        rtype: u16,
        /// Structured RDATA length expectation.
        expected: DnsRdataLengthExpectation,
        /// Observed RDATA length in bytes.
        actual: usize,
    },
    /// Class-specific RDATA variant was paired with an incompatible DNS class.
    InvalidClassForRdata {
        /// Numeric DNS record type code (`TYPE`).
        rtype: u16,
        /// Numeric DNS class code (`CLASS`).
        class: u16,
    },
    /// Message contained more than one OPT pseudo-RR (RFC 6891 §6.1.1).
    MultipleOptRecords,
    /// OPT pseudo-RR owner name was not the root domain `.` (RFC 6891 §6.1.2).
    InvalidOptOwnerName,
    /// OPT pseudo-RR appeared outside the additional section (RFC 6891 §6.1.1).
    OptOutsideAdditionalSection {
        /// Section where the OPT pseudo-RR appeared.
        section: DnsSection,
    },
    /// OPT pseudo-RR was placed in `additionals` instead of dedicated EDNS state.
    OptInAdditionalsList,
    /// Message encoded an extended RCODE (`>= 16`) without an OPT record.
    ExtendedRcodeWithoutOpt,
    /// Header RCODE upper bits conflicted with the OPT extended RCODE byte.
    ConflictingExtendedRcode {
        /// Upper RCODE bits derived from the header value.
        header_upper: u8,
        /// Extended RCODE byte carried in the OPT pseudo-RR.
        opt_upper: u8,
    },
    /// Opcode value exceeded the 4-bit wire field (`0..=15`).
    InvalidOpcode(u8),
    /// RCODE value exceeded the 12-bit extended wire field (`0..=4095`).
    InvalidRcode(u16),
    /// EDNS0 Z flags exceeded the 15-bit reserved field (`0..=0x7FFF`).
    InvalidEdnsFlags(u16),
    /// Multicast bit-15 flag (`QU` or `cache-flush`) was set in unicast wire mode.
    MulticastFlagInUnicastMode,
    /// Class already carried bit 15 in multicast wire mode.
    MulticastClassBitConflict {
        /// Raw 16-bit class field that collided with bit 15.
        raw_class: u16,
    },
    /// Question count exceeded the configured safety cap.
    QuestionLimitExceeded {
        /// Declared question count.
        count: usize,
        /// Maximum permitted question count.
        max: usize,
    },
    /// Total resource record count exceeded the configured safety cap.
    RecordLimitExceeded {
        /// Declared resource record count.
        count: usize,
        /// Maximum permitted resource record count.
        max: usize,
    },
    /// Wire payload or RDATA exceeded the maximum permitted size.
    MessageTooLarge {
        /// Observed byte length.
        len: usize,
        /// Maximum permitted byte length.
        max: usize,
    },
    /// Section count exceeded `u16::MAX` during encoding.
    CountOverflow {
        /// Section whose entry count overflowed.
        section: DnsSection,
        /// Actual entry count.
        count: usize,
    },
    /// Outbound TCP DNS frame payload was empty (RFC 1035 §4.2.2 / RFC 7766
    /// require a non-zero length prefix).
    InvalidTcpFrameLength,
    /// SVCB or HTTPS `SvcParamKey`s were repeated or not in strictly increasing
    /// numeric order (RFC 9460 §2.2).
    SvcbParamKeysNotAscending {
        /// Numeric `SvcParamKey` of the preceding parameter.
        previous: u16,
        /// Numeric `SvcParamKey` of the out-of-order or duplicate parameter.
        current: u16,
    },
    /// SVCB or HTTPS parameter used reserved invalid key `65535`
    /// (RFC 9460 §14.3.2).
    InvalidSvcbParamKey {
        /// Offending reserved `SvcParamKey` code point.
        key: u16,
    },
    /// Outbound SVCB or HTTPS record placed a registered key into the opaque
    /// unknown-parameter representation instead of its typed variant.
    SvcbKnownKeyAsUnknown {
        /// Registered `SvcParamKey` code point passed as `Unknown`.
        key: u16,
    },
    /// SVCB or HTTPS `SvcParamValue` violated its key-specific wire format
    /// (RFC 9460 §§2.2, 7, 8, RFC 9461 §5, RFC 9848 §3).
    InvalidSvcbParamValue {
        /// Numeric `SvcParamKey` whose value was malformed.
        key: u16,
    },
    /// ServiceMode SVCB or HTTPS record listed a `mandatory` key that did not
    /// appear in its `SvcParams` (RFC 9460 §§2.4.3, 8).
    SvcbMissingMandatoryParam {
        /// Missing mandatory `SvcParamKey` code point.
        key: u16,
    },
    /// ServiceMode SVCB or HTTPS record included `no-default-alpn` without an
    /// `alpn` parameter (RFC 9460 §§2.4.3, 7.1.1).
    SvcbNoDefaultAlpnWithoutAlpn,
    /// Outbound or unicast NSEC record had an empty Type Bit Maps field
    /// (RFC 4034 §4.1.2).
    NsecEmptyTypeBitMaps,
    /// NSEC or NSEC3 Type Bit Map window blocks were repeated or not in
    /// strictly increasing numeric order (RFC 4034 §4.1.2, RFC 5155 §3.2.1).
    NsecWindowsNotAscending {
        /// Preceding window block number.
        previous: u8,
        /// Out-of-order or duplicate window block number.
        current: u8,
    },
    /// NSEC or NSEC3 Type Bit Map block had an invalid length (`0` or `> 32`)
    /// or ended with a forbidden trailing zero octet (RFC 4034 §4.1.2,
    /// RFC 5155 §3.2.1).
    NsecInvalidBitmapBlock {
        /// Window block number containing the malformed bitmap.
        window: u8,
        /// Observed bitmap length in octets (`0` when empty, `> 32` when
        /// oversized, or `1..=32` when ending in a trailing zero octet).
        len: usize,
    },
    /// NSEC3 `Next Hashed Owner Name` length was `0` or exceeded 255 octets
    /// (RFC 5155 §3.1.6).
    Nsec3InvalidHashLength {
        /// Observed hash length in octets.
        len: usize,
    },
    /// NSEC3 or NSEC3PARAM `Salt` exceeded the 255-octet wire length field
    /// (RFC 5155 §§3.1.4, 4.1.4).
    Nsec3SaltTooLong {
        /// Observed salt length in octets.
        len: usize,
    },
    /// RRSIG signed-data canonicalization was invoked with an empty RRset
    /// (RFC 4034 §3.1.8.1).
    RrsigSignedDataEmptyRrset,
    /// RRSIG `Type Covered` named a record type that cannot be signed
    /// (`TYPE0`, `RRSIG`, or Meta-TYPE/QTYPE ranges such as `OPT=41`,
    /// `128..=255`, or `65535`; RFC 4034 §4.1.2, RFC 4035 §2.2, RFC 6895 §3.1).
    RrsigInvalidTypeCovered {
        /// Numeric RR type code carried in `Type Covered`.
        rtype: u16,
    },
    /// RRSIG signing-input construction was invoked with a reserved or
    /// meta/QCLASS value (`0`, `128..=255` including `NONE=254` and `ANY=255`,
    /// `57344..=65279`, or `65535`; RFC 6895 §3.2) that cannot exist in zone
    /// data.
    RrsigInvalidClass {
        /// Numeric DNS class code.
        class: u16,
    },
    /// A known typed RR (such as a malformed resilient-mode DNSSEC RR) was
    /// passed as opaque `Rdata::Unknown` where a parsed canonical
    /// representation is required.
    OpaqueKnownRdata {
        /// Numeric RR type code carried in the opaque payload.
        rtype: u16,
    },
    /// An RFC 4034 §6.2 / RFC 3597 §7 legacy RR type with embedded domain
    /// names (such as `MX`, `SRV`, or `NAPTR`) has no typed canonicalizer yet;
    /// canonicalization fails closed rather than emitting non-canonical octets.
    UnsupportedCanonicalRdata {
        /// Numeric RR type code lacking a typed canonicalizer.
        rtype: u16,
    },
    /// RRSIG `Labels` field exceeded the owner name's non-wildcard label count
    /// (RFC 4034 §3.1.3, RFC 4035 §5.3.2).
    RrsigLabelsExceedOwner {
        /// Value of the RRSIG `Labels` field.
        labels: u8,
        /// Owner name's non-wildcard label count.
        owner_labels: usize,
    },
    /// An RR in the covered RRset had a different owner name than the RRSIG
    /// owner (RFC 4034 §3.1.8.1, RFC 4035 §5.3.1).
    RrsigRrsetOwnerMismatch,
    /// An RR in the covered RRset had a different DNS class than the RRSIG
    /// (RFC 4034 §3.1.8.1, RFC 4035 §5.3.1).
    RrsigRrsetClassMismatch {
        /// Expected numeric DNS class code.
        expected: u16,
        /// Observed numeric DNS class code on the RR.
        actual: u16,
    },
    /// An RR in the covered RRset had a different RR type than the RRSIG
    /// `Type Covered` field (RFC 4034 §3.1.8.1, RFC 4035 §5.3.1).
    RrsigRrsetTypeMismatch {
        /// Expected numeric RR type code (`Type Covered`).
        expected: u16,
        /// Observed numeric RR type code on the RR.
        actual: u16,
    },
}

impl fmt::Display for DnsWireKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual } => {
                write!(f, "DNS header truncated: expected 12 bytes, got {actual}")
            }
            Self::TruncatedSection { section } => write!(f, "DNS {section} section truncated"),
            Self::UnexpectedEof => f.write_str("unexpected end of DNS wire buffer"),
            Self::InvalidLabelType { byte, offset } => {
                write!(
                    f,
                    "invalid DNS label type byte 0x{byte:02x} at offset {offset}"
                )
            }
            Self::LabelTooLong { len } => {
                write!(f, "DNS label length {len} exceeds 63-octet limit")
            }
            Self::NameTooLong { len } => {
                write!(f, "DNS wire name length {len} exceeds 255-octet limit")
            }
            Self::EmptyLabel => f.write_str("DNS name contains an empty label"),
            Self::EmptyName => f.write_str("DNS name is empty"),
            Self::RootDomainNotAllowed => {
                f.write_str("root domain `.` cannot be resolved as a host name")
            }
            Self::InvalidAsciiName => {
                f.write_str("DNS text name contains an invalid ASCII character")
            }
            Self::CompressionPointerOutOfBounds {
                from,
                target,
                packet_len,
            } => write!(
                f,
                "DNS compression pointer at {from} targets out-of-bounds offset {target} (len {packet_len})"
            ),
            Self::InvalidCompressionPointer { from, target } => {
                write!(f, "invalid DNS compression pointer from {from} to {target}")
            }
            Self::CompressionDepthExceeded { max_hops } => {
                write!(f, "DNS compression pointer chain exceeded {max_hops} hops")
            }
            Self::CompressedNameNotAllowed { offset } => {
                write!(
                    f,
                    "DNS compression pointer at offset {offset} is not permitted in this RDATA field"
                )
            }
            Self::TrailingBytes { remaining } => {
                write!(f, "DNS message contains {remaining} trailing byte(s)")
            }
            Self::InvalidRdataLength {
                rtype,
                expected,
                actual,
            } => write!(
                f,
                "invalid RDATA length for TYPE{rtype}: expected {expected}, got {actual}"
            ),
            Self::InvalidClassForRdata { rtype, class } => write!(
                f,
                "RDATA TYPE{rtype} is only valid for IN class, got CLASS{class}"
            ),
            Self::MultipleOptRecords => f.write_str("DNS message contains multiple OPT records"),
            Self::InvalidOptOwnerName => {
                f.write_str("OPT record owner name must be the root domain")
            }
            Self::OptOutsideAdditionalSection { section } => {
                write!(f, "OPT record is not permitted in the {section} section")
            }
            Self::OptInAdditionalsList => {
                f.write_str("OPT record must be encoded via Message::edns rather than additionals")
            }
            Self::ExtendedRcodeWithoutOpt => {
                f.write_str("extended RCODE requires an EDNS0 OPT record")
            }
            Self::ConflictingExtendedRcode {
                header_upper,
                opt_upper,
            } => write!(
                f,
                "conflicting extended RCODE: header carries {header_upper}, OPT carries {opt_upper}"
            ),
            Self::InvalidOpcode(code) => write!(f, "DNS opcode {code} exceeds 4-bit field"),
            Self::InvalidRcode(code) => {
                write!(f, "DNS RCODE {code} exceeds 12-bit extended field")
            }
            Self::InvalidEdnsFlags(flags) => {
                write!(f, "EDNS0 Z flags 0x{flags:04x} exceed 15-bit field")
            }
            Self::MulticastFlagInUnicastMode => {
                f.write_str("multicast class flag cannot be encoded in unicast wire mode")
            }
            Self::MulticastClassBitConflict { raw_class } => write!(
                f,
                "raw class 0x{raw_class:04x} conflicts with multicast bit-15 flag"
            ),
            Self::QuestionLimitExceeded { count, max } => {
                write!(f, "DNS question count {count} exceeds maximum {max}")
            }
            Self::RecordLimitExceeded { count, max } => {
                write!(f, "DNS resource record count {count} exceeds maximum {max}")
            }
            Self::MessageTooLarge { len, max } => {
                write!(f, "DNS wire payload length {len} exceeds maximum {max}")
            }
            Self::CountOverflow { section, count } => {
                write!(f, "DNS {section} count {count} exceeds u16::MAX")
            }
            Self::InvalidTcpFrameLength => {
                f.write_str("DNS TCP frame length must be at least 1 byte")
            }
            Self::SvcbParamKeysNotAscending { previous, current } => write!(
                f,
                "SVCB/HTTPS SvcParamKeys must be strictly increasing: key{current} followed key{previous}"
            ),
            Self::InvalidSvcbParamKey { key } => {
                write!(f, "invalid SVCB/HTTPS SvcParamKey {key}")
            }
            Self::SvcbKnownKeyAsUnknown { key } => write!(
                f,
                "registered SVCB/HTTPS SvcParamKey {key} must not be encoded as Unknown"
            ),
            Self::InvalidSvcbParamValue { key } => {
                write!(f, "invalid SVCB/HTTPS SvcParamValue for key{key}")
            }
            Self::SvcbMissingMandatoryParam { key } => {
                write!(
                    f,
                    "ServiceMode SVCB/HTTPS record is missing mandatory key{key}"
                )
            }
            Self::SvcbNoDefaultAlpnWithoutAlpn => {
                f.write_str("ServiceMode SVCB/HTTPS record sets no-default-alpn without alpn")
            }
            Self::NsecEmptyTypeBitMaps => {
                f.write_str("NSEC record must contain at least one Type Bit Map block")
            }
            Self::NsecWindowsNotAscending { previous, current } => write!(
                f,
                "NSEC/NSEC3 Type Bit Map windows must be strictly increasing: window {current} followed window {previous}"
            ),
            Self::NsecInvalidBitmapBlock { window, len } => write!(
                f,
                "NSEC/NSEC3 Type Bit Map window {window} is empty, exceeds 32 octets, or has a trailing zero octet (len {len})"
            ),
            Self::Nsec3InvalidHashLength { len } => write!(
                f,
                "NSEC3 Next Hashed Owner Name length {len} must be in 1..=255"
            ),
            Self::Nsec3SaltTooLong { len } => {
                write!(
                    f,
                    "NSEC3/NSEC3PARAM salt length {len} exceeds 255-octet limit"
                )
            }
            Self::RrsigSignedDataEmptyRrset => {
                f.write_str("RRSIG signed data requires a non-empty covered RRset")
            }
            Self::RrsigInvalidTypeCovered { rtype } => {
                write!(f, "RRSIG Type Covered TYPE{rtype} cannot be signed")
            }
            Self::RrsigInvalidClass { class } => {
                write!(f, "RRSIG class CLASS{class} cannot be signed")
            }
            Self::OpaqueKnownRdata { rtype } => write!(
                f,
                "known TYPE{rtype} RR cannot be canonicalized from opaque unknown RDATA"
            ),
            Self::UnsupportedCanonicalRdata { rtype } => write!(
                f,
                "RFC 4034 legacy TYPE{rtype} RR lacks a typed DNSSEC canonicalizer"
            ),
            Self::RrsigLabelsExceedOwner {
                labels,
                owner_labels,
            } => write!(
                f,
                "RRSIG Labels field ({labels}) exceeds owner label count ({owner_labels})"
            ),
            Self::RrsigRrsetOwnerMismatch => {
                f.write_str("RR in covered RRset does not match RRSIG owner name")
            }
            Self::RrsigRrsetClassMismatch { expected, actual } => write!(
                f,
                "RR in covered RRset has CLASS{actual}, expected CLASS{expected}"
            ),
            Self::RrsigRrsetTypeMismatch { expected, actual } => write!(
                f,
                "RR in covered RRset has TYPE{actual}, expected TYPE{expected}"
            ),
        }
    }
}

/// Structured reason a decoded DNS response failed RFC 5452 / DNS 0x20 query
/// matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsResponseMismatchKind {
    /// Reference query was not a single-question DNS query (`QR=0`, `QDCOUNT=1`).
    InvalidQuery,
    /// Incoming message had `QR=0` instead of `QR=1`.
    NotAResponse,
    /// Response transaction ID did not match the query ID (RFC 5452 §9.1).
    IdMismatch {
        /// Query transaction ID.
        expected: u16,
        /// Response transaction ID.
        actual: u16,
    },
    /// Response opcode did not match the query opcode.
    OpcodeMismatch {
        /// Query opcode numeric value.
        expected: u8,
        /// Response opcode numeric value.
        actual: u8,
    },
    /// Response question count did not equal the expected count (`1`).
    QuestionCountMismatch {
        /// Expected question count.
        expected: u16,
        /// Observed response question count.
        actual: u16,
    },
    /// Response QNAME did not match the queried domain name even case-insensitively.
    QnameMismatch,
    /// Response QNAME matched case-insensitively, but failed exact DNS 0x20 case preservation.
    QnameCaseMismatch,
    /// Response QTYPE did not match the query QTYPE (RFC 5452 §9.1).
    QtypeMismatch {
        /// Query QTYPE numeric code.
        expected: u16,
        /// Response QTYPE numeric code.
        actual: u16,
    },
    /// Response QCLASS did not match the query QCLASS (RFC 5452 §9.1).
    QclassMismatch {
        /// Query QCLASS numeric code.
        expected: u16,
        /// Response QCLASS numeric code.
        actual: u16,
    },
}

impl fmt::Display for DnsResponseMismatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidQuery => {
                f.write_str("reference DNS message is not a valid single-question query")
            }
            Self::NotAResponse => f.write_str("DNS response does not have QR=1"),
            Self::IdMismatch { expected, actual } => write!(
                f,
                "DNS response ID 0x{actual:04x} did not match query ID 0x{expected:04x}"
            ),
            Self::OpcodeMismatch { expected, actual } => write!(
                f,
                "DNS response opcode {actual} did not match query opcode {expected}"
            ),
            Self::QuestionCountMismatch { expected, actual } => write!(
                f,
                "DNS response question count {actual} did not match expected {expected}"
            ),
            Self::QnameMismatch => f.write_str("DNS response QNAME did not match query QNAME"),
            Self::QnameCaseMismatch => {
                f.write_str("DNS response QNAME failed exact 0x20 case matching")
            }
            Self::QtypeMismatch { expected, actual } => write!(
                f,
                "DNS response QTYPE {actual} did not match query QTYPE {expected}"
            ),
            Self::QclassMismatch { expected, actual } => write!(
                f,
                "DNS response QCLASS {actual} did not match query QCLASS {expected}"
            ),
        }
    }
}

/// Structured stream framing violation on a TCP or DoT DNS connection
/// (RFC 1035 §4.2.2 / RFC 7766 / RFC 7858).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsFramingKind {
    /// Incoming TCP or DoT DNS response frame carried a zero-byte length prefix.
    ZeroLengthFrame,
    /// Outbound TCP or DoT DNS query frame was shorter than the 2-byte
    /// transaction ID header.
    QueryFrameTooShort {
        /// Actual byte length of the outbound frame payload.
        actual: usize,
    },
    /// Pipelined TCP or DoT response frame was shorter than the 2-byte
    /// transaction ID header.
    ResponseFrameTooShort {
        /// Actual byte length of the incoming frame payload.
        actual: usize,
    },
    /// Pipelined TCP or DoT response frame carried a transaction ID that did
    /// not match any in-flight query on the connection.
    UnexpectedMessageId {
        /// Observed 16-bit DNS transaction ID.
        actual: u16,
    },
}

impl fmt::Display for DnsFramingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLengthFrame => f.write_str("DNS stream response carried zero-length frame"),
            Self::QueryFrameTooShort { actual } => write!(
                f,
                "DNS stream query frame length {actual} is shorter than 2-byte header ID"
            ),
            Self::ResponseFrameTooShort { actual } => write!(
                f,
                "DNS stream response frame length {actual} is shorter than 2-byte header ID"
            ),
            Self::UnexpectedMessageId { actual } => write!(
                f,
                "DNS stream response frame carried unexpected transaction ID 0x{actual:04x}"
            ),
        }
    }
}

/// Structured reason an encrypted DNS TLS session (DoT, DoH, DoQ, or DoH3) failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsTlsKind {
    /// Peer TLS certificate verification failed.
    Certificate,
    /// Peer terminated the handshake or session with a TLS alert description code.
    PeerAlert(u8),
    /// Negotiated ALPN protocol did not satisfy the DoT, DoH, DoQ, or DoH3 requirement.
    AlpnMismatch,
    /// TLS configuration or handshake received invalid input (such as an invalid SNI).
    InvalidInput,
    /// Other TLS handshake or protocol failure.
    Handshake,
}

impl fmt::Display for DnsTlsKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate => f.write_str("certificate"),
            Self::PeerAlert(code) => write!(f, "peer alert ({code})"),
            Self::AlpnMismatch => f.write_str("ALPN mismatch"),
            Self::InvalidInput => f.write_str("invalid input"),
            Self::Handshake => f.write_str("handshake"),
        }
    }
}

/// Encrypted DNS transport protocol that forbids plaintext DNS port 53
/// (RFC 7858 §3.1 for DoT; RFC 9250 §4.1.1 for DoQ).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsEncryptedProtocol {
    /// DNS-over-TLS (RFC 7858).
    DoT,
    /// DNS-over-QUIC (RFC 9250).
    DoQ,
}

impl fmt::Display for DnsEncryptedProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DoT => f.write_str("DNS-over-TLS"),
            Self::DoQ => f.write_str("DNS-over-QUIC"),
        }
    }
}

/// Structured reason a DNS-over-QUIC (RFC 9250) or DNS-over-HTTP/3 QUIC
/// transport session or stream failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsQuicKind {
    /// QUIC handshake or idle timeout elapsed (RFC 9000 §10.1, RFC 9250 §4.4).
    TimedOut,
    /// Peer closed the QUIC connection with an application error code
    /// (RFC 9250 §4.3).
    ApplicationClose {
        /// 62-bit QUIC application error code (for example
        /// [`DnsQuicKind::DOQ_PROTOCOL_ERROR`]).
        code: u64,
    },
    /// Peer aborted a DNS transaction stream with QUIC `RESET_STREAM`
    /// (RFC 9250 §4.3.2).
    StreamReset {
        /// 62-bit QUIC application error code carried in `RESET_STREAM`.
        code: u64,
    },
    /// Peer unexpectedly requested `STOP_SENDING` on a client query stream
    /// (RFC 9250 §4.3.3).
    StreamStopped {
        /// 62-bit QUIC application error code carried in `STOP_SENDING`, when
        /// still available from the transport stream state.
        code: Option<u64>,
    },
    /// QUIC transport-layer error (RFC 9000 §20.1), excluding TLS crypto
    /// errors which surface through [`DnsError::Tls`].
    Transport {
        /// QUIC transport error code.
        code: u64,
    },
    /// Peer issued a QUIC stateless reset (RFC 9000 §10.3, RFC 9250 §4.4).
    StatelessReset,
    /// QUIC version negotiation failed.
    VersionMismatch,
    /// Local DoQ protocol violation detected in peer stream behavior
    /// (RFC 9250 §4.3.3).
    Protocol,
    /// QUIC connection closed locally or exhausted connection IDs.
    Closed,
}

impl DnsQuicKind {
    /// RFC 9250 §4.3: No error (graceful close of connection or stream).
    pub const DOQ_NO_ERROR: u64 = 0x0;
    /// RFC 9250 §4.3: Internal implementation error aborting a transaction or connection.
    pub const DOQ_INTERNAL_ERROR: u64 = 0x1;
    /// RFC 9250 §4.3: Protocol violation forcibly aborting the connection.
    pub const DOQ_PROTOCOL_ERROR: u64 = 0x2;
    /// RFC 9250 §4.3: Client cancelling an outstanding DNS transaction via `STOP_SENDING`.
    pub const DOQ_REQUEST_CANCELLED: u64 = 0x3;
    /// RFC 9250 §4.3: Connection closed due to excessive load.
    pub const DOQ_EXCESSIVE_LOAD: u64 = 0x4;
    /// RFC 9250 §4.3: Unspecified error reason (and fallback for unknown error codes
    /// per RFC 9250 §4.3.4).
    pub const DOQ_UNSPECIFIED_ERROR: u64 = 0x5;
}

impl fmt::Display for DnsQuicKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("timed out"),
            Self::ApplicationClose { code } => write!(f, "application close (code 0x{code:x})"),
            Self::StreamReset { code } => write!(f, "stream reset (code 0x{code:x})"),
            Self::StreamStopped { code: Some(code) } => {
                write!(f, "stream stopped (code 0x{code:x})")
            }
            Self::StreamStopped { code: None } => f.write_str("stream stopped"),
            Self::Transport { code } => write!(f, "transport error (code 0x{code:x})"),
            Self::StatelessReset => f.write_str("stateless reset"),
            Self::VersionMismatch => f.write_str("version mismatch"),
            Self::Protocol => f.write_str("protocol violation"),
            Self::Closed => f.write_str("connection closed"),
        }
    }
}

/// Structured reason a DNS-over-HTTPS or DNS-over-HTTP/3 exchange failed
/// (RFC 8484, RFC 9114).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnsHttpKind {
    /// DoH server returned a non-200 HTTP status code (RFC 8484 §4.2.1).
    UnexpectedStatus {
        /// HTTP response status code.
        status: u16,
    },
    /// DoH response omitted or carried a non-`application/dns-message`
    /// `Content-Type` header (RFC 8484 §5.4).
    InvalidContentType,
    /// DoH response used an unsupported `Content-Encoding`.
    UnsupportedContentEncoding,
    /// DoH response carried a malformed or conflicting `Content-Length` header
    /// (RFC 9112 §6.3).
    InvalidContentLength,
    /// DoH response body exceeded the 65,535-byte DNS wire message limit
    /// (RFC 8484 §6).
    ResponseTooLarge {
        /// Maximum permitted response body length in bytes.
        max: usize,
    },
    /// DoH response body was empty.
    EmptyResponseBody,
    /// Failed to construct the DoH HTTP request.
    RequestBuild,
    /// HTTP connection received `GOAWAY` from the DoH server.
    GoAway {
        /// HTTP error code carried in `GOAWAY`, when available.
        reason: Option<u64>,
    },
    /// HTTP stream was reset by the DoH server.
    StreamReset {
        /// HTTP error code carried in the stream reset, when available.
        reason: Option<u64>,
    },
    /// HTTP exchange was canceled or body upload was aborted before completion.
    Canceled,
    /// HTTP connection or exchange timed out (for example HTTP/2 keep-alive
    /// PING or preface timeout).
    TimedOut,
    /// Transient HTTP transport failure without an underlying `std::io::Error`.
    Transport,
    /// Malformed HTTP response or other non-retryable HTTP protocol error.
    Protocol,
}

impl fmt::Display for DnsHttpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedStatus { status } => write!(f, "unexpected HTTP status {status}"),
            Self::InvalidContentType => f.write_str("invalid Content-Type"),
            Self::UnsupportedContentEncoding => f.write_str("unsupported Content-Encoding"),
            Self::InvalidContentLength => f.write_str("invalid Content-Length"),
            Self::ResponseTooLarge { max } => {
                write!(f, "response body exceeded {max}-byte limit")
            }
            Self::EmptyResponseBody => f.write_str("empty response body"),
            Self::RequestBuild => f.write_str("request construction error"),
            Self::GoAway { reason: Some(code) } => write!(f, "HTTP GOAWAY (code {code})"),
            Self::GoAway { reason: None } => f.write_str("HTTP GOAWAY"),
            Self::StreamReset { reason: Some(code) } => {
                write!(f, "HTTP stream reset (code {code})")
            }
            Self::StreamReset { reason: None } => f.write_str("HTTP stream reset"),
            Self::Canceled => f.write_str("request canceled"),
            Self::TimedOut => f.write_str("HTTP timeout"),
            Self::Transport => f.write_str("HTTP transport error"),
            Self::Protocol => f.write_str("HTTP protocol error"),
        }
    }
}

/// Structured reason a DNSSEC validation failed closed as `Bogus`
/// (RFC 4033 §5, RFC 4035 §5, RFC 5155 §8, RFC 6840, RFC 9276).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DnssecValidationKind {
    /// Response carried an unexpected DNS RCODE (not `NOERROR`, `NXDOMAIN`, or
    /// a `DNAME`-backed `YXDOMAIN` per RFC 6672 §2.2).
    UnexpectedRcode(u16),
    /// Response was truncated (`TC=1`) and cannot be validated.
    TruncatedMessage,
    /// Query type cannot be validated directly (for example `RRSIG` or pseudo-type).
    UnsignableQueryType(u16),
    /// Query class is a reserved or meta-class (`CLASS0`, `NONE`, `ANY`, etc.,
    /// RFC 6895 §3.2) and cannot be signed.
    UnsignableQueryClass(u16),
    /// Wall-clock validation timestamp preceded the Unix epoch (`1970-01-01T00:00:00Z`).
    ClockBeforeUnixEpoch,
    /// Required `RRSIG` covering an RRset in a signed zone was absent.
    MissingRrsig,
    /// Every matching `RRSIG` had an invalid inception/expiration range, was
    /// not yet valid, or had expired under RFC 1982 serial arithmetic.
    SignatureTimeInvalid,
    /// `RRSIG` `Signer's Name` did not match the authoritative zone apex or
    /// did not enclose the RRset owner name.
    SignerZoneMismatch,
    /// No valid non-revoked zone-signing `DNSKEY` matched the `RRSIG`
    /// algorithm/key tag or verified its cryptographic signature.
    SignatureVerificationFailed,
    /// Canonicalization or signing-data assembly failed for an RRset.
    CanonicalizationFailed(DnsWireKind),
    /// Zone `DNSKEY` RRset was empty, contained no valid zone-signing keys, or
    /// could not be authenticated against the parent `DS` RRset or trust anchor.
    DnskeyAuthenticationFailed,
    /// Parent `DS` query failed to yield either a valid signed `DS` RRset or a
    /// valid authenticated negative/delegation proof.
    InvalidDsProof,
    /// `NXDOMAIN` response lacked a valid authenticated NSEC/NSEC3 proof of
    /// name and wildcard non-existence.
    InvalidNxdomainProof,
    /// `NOERROR` NODATA response lacked a valid authenticated NSEC/NSEC3 proof
    /// (or matching NSEC/NSEC3 carried `QTYPE` or `CNAME`).
    InvalidNodataProof,
    /// Wildcard-expanded RRset lacked a valid authenticated NSEC/NSEC3 proof
    /// that no closer name exists (RFC 4035 §5.3.4, RFC 5155 §8.8).
    InvalidWildcardProof,
    /// Signed NSEC3 RRset exceeded the configured RFC 9276 iteration limit.
    Nsec3IterationsExceeded {
        /// Observed NSEC3 iterations count.
        iterations: u16,
        /// Configured maximum permitted iterations.
        max: u16,
    },
    /// NSEC3 hash computation work budget was exhausted.
    Nsec3HashBudgetExceeded,
    /// Cryptographic signature verification work budget was exhausted
    /// (KeyTrap / CVE-2023-50387 guard).
    SignatureBudgetExceeded,
    /// Answer section contained a contradictory or looping `CNAME` chain, or
    /// exceeded the maximum hop limit.
    InvalidCnameChain,
    /// Answer section contained an invalid `DNAME` or mismatched synthesized
    /// `CNAME` target (RFC 6672 §5.3).
    InvalidDnameSynthesis,
    /// Trust-chain walk exceeded maximum zone depth or sub-query budget.
    ChainBudgetExceeded,
    /// Sub-query response did not match the pending `(name, type)` requested by
    /// the validator state machine.
    UnexpectedSubqueryResponse,
}

impl DnssecValidationKind {
    /// Return `true` for global clock/work-budget errors that MUST terminate
    /// validation immediately instead of being masked by fallback probes.
    #[cfg(any(
        feature = "dnssec",
        feature = "__fuzz",
        all(test, not(target_arch = "wasm32"))
    ))]
    pub(crate) const fn is_clock_or_budget_fatal(self) -> bool {
        matches!(
            self,
            Self::ClockBeforeUnixEpoch
                | Self::SignatureBudgetExceeded
                | Self::Nsec3HashBudgetExceeded
        )
    }
}

impl fmt::Display for DnssecValidationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedRcode(rcode) => {
                write!(f, "unexpected response RCODE {}", DisplayRcode(*rcode))
            }
            Self::TruncatedMessage => f.write_str("truncated DNS response (TC=1)"),
            Self::UnsignableQueryType(qtype) => {
                write!(f, "unsignable DNSSEC query TYPE{qtype}")
            }
            Self::UnsignableQueryClass(qclass) => {
                write!(f, "unsignable DNSSEC query CLASS{qclass}")
            }
            Self::ClockBeforeUnixEpoch => f.write_str("validation wall clock precedes Unix epoch"),
            Self::MissingRrsig => f.write_str("missing required RRSIG"),
            Self::SignatureTimeInvalid => {
                f.write_str("RRSIG expired, not yet valid, or invalid time window")
            }
            Self::SignerZoneMismatch => {
                f.write_str("RRSIG signer name does not match authoritative zone")
            }
            Self::SignatureVerificationFailed => {
                f.write_str("cryptographic RRSIG verification failed")
            }
            Self::CanonicalizationFailed(kind) => {
                write!(f, "DNSSEC RRset canonicalization failed: {kind}")
            }
            Self::DnskeyAuthenticationFailed => {
                f.write_str("zone DNSKEY RRset failed authentication against DS or trust anchor")
            }
            Self::InvalidDsProof => f.write_str("invalid or missing parent DS proof"),
            Self::InvalidNxdomainProof => {
                f.write_str("invalid or missing authenticated NXDOMAIN proof")
            }
            Self::InvalidNodataProof => {
                f.write_str("invalid or missing authenticated NODATA proof")
            }
            Self::InvalidWildcardProof => {
                f.write_str("invalid or missing authenticated wildcard expansion proof")
            }
            Self::Nsec3IterationsExceeded { iterations, max } => {
                write!(f, "NSEC3 iterations ({iterations}) exceed limit ({max})")
            }
            Self::Nsec3HashBudgetExceeded => f.write_str("NSEC3 hash work budget exceeded"),
            Self::SignatureBudgetExceeded => {
                f.write_str("cryptographic signature verification budget exceeded")
            }
            Self::InvalidCnameChain => f.write_str("invalid, looping, or excessive CNAME chain"),
            Self::InvalidDnameSynthesis => f.write_str("invalid DNAME synthesis"),
            Self::ChainBudgetExceeded => {
                f.write_str("DNSSEC trust chain depth or sub-query budget exceeded")
            }
            Self::UnexpectedSubqueryResponse => f.write_str("unexpected DNSSEC sub-query response"),
        }
    }
}

/// Structured DNS failure payload reachable through [`crate::AioductError::Dns`]
/// and [`crate::AioductError::dns`].
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DnsError {
    /// No upstream DNS name servers were configured.
    #[error("no upstream DNS name servers configured")]
    NoNameServers,

    /// Overall DNS exchange deadline expired or every upstream attempt timed out.
    #[error("DNS exchange timed out")]
    TimedOut,

    /// Cryptographic entropy required for query IDs or DNS 0x20 QNAME case bits failed.
    #[error("DNS cryptographic RNG failed: {message}")]
    Entropy {
        /// Raw OS error code reported by `getrandom`, when available.
        os_code: Option<i32>,
        /// Diagnostic error message.
        message: String,
    },

    /// Upstream DNS name server address was invalid (unspecified IP or port zero).
    #[error("invalid DNS name server target `{server}`")]
    InvalidServerTarget {
        /// Rejected upstream socket address.
        server: SocketAddr,
    },

    /// Encrypted DNS transport attempted to use a forbidden plaintext DNS port
    /// (RFC 7858 §3.1 for DoT; RFC 9250 §4.1.1 for DoQ).
    #[error("{protocol} must not use plaintext DNS port {port}")]
    ForbiddenPlaintextPort {
        /// Encrypted DNS protocol that rejected the plaintext port.
        protocol: DnsEncryptedProtocol,
        /// Forbidden plaintext DNS port number (such as `53`).
        port: u16,
    },

    /// DNS name validation, wire encoding, or wire decoding failed.
    #[error("DNS wire error: {0}")]
    Wire(DnsWireKind),

    /// Upstream transport delivered a malformed DNS wire response.
    #[error("malformed DNS wire response: {0}")]
    MalformedResponse(DnsWireKind),

    /// Upstream response did not match the active DNS query (RFC 5452 / DNS 0x20).
    #[error("mismatched DNS response: {0}")]
    ResponseMismatch(DnsResponseMismatchKind),

    /// Upstream server returned an error DNS RCODE (`SERVFAIL`, `REFUSED`, etc.).
    #[error("DNS server returned {}", DisplayRcode(*.rcode))]
    ServerRcode {
        /// 12-bit extended DNS RCODE value (for example `2` for `SERVFAIL`).
        rcode: u16,
    },

    /// Upstream server set `TC=1` on a stream/reliable DNS transport (TCP, DoT, DoH, DoQ, or DoH3).
    #[error("truncated DNS response over stream transport")]
    TruncatedTcpResponse,

    /// Failed to connect to an upstream DNS server.
    #[error("DNS transport connect error: {message}")]
    Connect {
        /// Underlying OS/standard I/O error kind.
        kind: ErrorKind,
        /// Raw OS error code, when available.
        os_code: Option<i32>,
        /// Diagnostic error message.
        message: String,
    },

    /// Underlying socket or stream I/O failure during an upstream DNS exchange.
    #[error("DNS transport I/O error: {message}")]
    Io {
        /// Underlying OS/standard I/O error kind.
        kind: ErrorKind,
        /// Raw OS error code, when available.
        os_code: Option<i32>,
        /// Diagnostic error message.
        message: String,
    },

    /// Upstream peer closed a stream connection before returning a complete DNS message.
    #[error("DNS upstream closed stream prematurely")]
    UnexpectedEof,

    /// Stream framing violation on a TCP or DoT DNS connection.
    #[error("DNS stream framing error: {0}")]
    Framing(DnsFramingKind),

    /// TLS handshake, certificate verification, or ALPN negotiation failure for DoT/DoH/DoQ/DoH3.
    #[error("DNS TLS {kind} error: {message}")]
    Tls {
        /// Structured TLS failure category.
        kind: DnsTlsKind,
        /// Diagnostic error message.
        message: String,
    },

    /// HTTP protocol or transport error on a DNS-over-HTTPS or DNS-over-HTTP/3 exchange.
    #[error("DNS over HTTPS {kind}: {message}")]
    Http {
        /// Structured DoH / DoH3 HTTP failure category.
        kind: DnsHttpKind,
        /// Diagnostic error message.
        message: String,
    },

    /// QUIC transport or protocol error on a DNS-over-QUIC or DNS-over-HTTP/3 exchange.
    #[error("DNS over QUIC {kind}: {message}")]
    Quic {
        /// Structured QUIC failure category.
        kind: DnsQuicKind,
        /// Diagnostic error message.
        message: String,
    },

    /// DNSSEC cryptographic or protocol validation failed closed (`Bogus`).
    #[error("DNSSEC validation failed: {0}")]
    DnssecValidation(DnssecValidationKind),

    /// Requested DNS transport protocol is unsupported by the active driver.
    #[error("DNS transport protocol is unsupported")]
    UnsupportedTransport,

    /// All upstream DNS server attempts failed without a usable response.
    #[error("all upstream DNS servers failed (last server {last_server}: {last_failure})")]
    AllServersFailed {
        /// Last upstream server attempted.
        last_server: SocketAddr,
        /// Structured failure observed on `last_server`.
        last_failure: Box<DnsError>,
    },
}

impl DnsError {
    /// Iteratively unwrap any nested [`DnsError::AllServersFailed`] layers to
    /// reach the underlying leaf failure without unbounded recursion.
    pub(crate) fn leaf_failure(&self) -> &Self {
        let mut current = self;
        while let Self::AllServersFailed { last_failure, .. } = current {
            current = last_failure.as_ref();
        }
        current
    }

    /// Returns `true` if this DNS error represents a timeout (either directly,
    /// via an `ErrorKind::TimedOut` transport error, or as the final server
    /// failure in [`DnsError::AllServersFailed`]).
    pub fn is_timeout(&self) -> bool {
        matches!(
            self.leaf_failure(),
            Self::TimedOut
                | Self::Connect {
                    kind: ErrorKind::TimedOut,
                    ..
                }
                | Self::Io {
                    kind: ErrorKind::TimedOut,
                    ..
                }
                | Self::Http {
                    kind: DnsHttpKind::TimedOut,
                    ..
                }
                | Self::Quic {
                    kind: DnsQuicKind::TimedOut,
                    ..
                }
        )
    }

    /// Returns `true` if cryptographic entropy generation failed (including
    /// when wrapped in [`DnsError::AllServersFailed`]).
    pub fn is_entropy(&self) -> bool {
        matches!(self.leaf_failure(), Self::Entropy { .. })
    }

    /// Returns the DNS RCODE if an upstream server returned an error RCODE
    /// (unwrapping any [`DnsError::AllServersFailed`] layers).
    pub fn rcode(&self) -> Option<u16> {
        match self.leaf_failure() {
            Self::ServerRcode { rcode } => Some(*rcode),
            _ => None,
        }
    }

    /// Returns the DoH HTTP status code when this failure stems from an
    /// unexpected HTTP response status (`DnsHttpKind::UnexpectedStatus`),
    /// unwrapping any [`DnsError::AllServersFailed`] layers.
    pub fn http_status(&self) -> Option<u16> {
        match self.leaf_failure() {
            Self::Http {
                kind: DnsHttpKind::UnexpectedStatus { status },
                ..
            } => Some(*status),
            _ => None,
        }
    }

    /// Returns the structured DoH / DoH3 HTTP failure kind when this is an HTTP
    /// failure (unwrapping any [`DnsError::AllServersFailed`] layers).
    pub fn http_kind(&self) -> Option<DnsHttpKind> {
        match self.leaf_failure() {
            Self::Http { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Returns the structured TLS failure kind when this is a DoT/DoH/DoQ/DoH3
    /// TLS failure (unwrapping any [`DnsError::AllServersFailed`] layers).
    pub fn tls_kind(&self) -> Option<DnsTlsKind> {
        match self.leaf_failure() {
            Self::Tls { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Returns the structured QUIC failure kind when this is a DoQ or DoH3 QUIC
    /// transport failure (unwrapping any [`DnsError::AllServersFailed`] layers).
    pub fn quic_kind(&self) -> Option<DnsQuicKind> {
        match self.leaf_failure() {
            Self::Quic { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Returns the structured DNSSEC validation failure kind when validation
    /// failed closed as `Bogus` (unwrapping any [`DnsError::AllServersFailed`]
    /// layers).
    pub fn dnssec_validation_kind(&self) -> Option<DnssecValidationKind> {
        match self.leaf_failure() {
            Self::DnssecValidation(kind) => Some(*kind),
            _ => None,
        }
    }

    /// Returns the underlying `std::io::ErrorKind` when known (unwrapping any
    /// [`DnsError::AllServersFailed`] layers).
    pub fn io_kind(&self) -> Option<ErrorKind> {
        match self.leaf_failure() {
            Self::Connect { kind, .. } | Self::Io { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Returns the raw OS error code when known (`Entropy`, `Connect`, or `Io`,
    /// unwrapping any [`DnsError::AllServersFailed`] layers).
    pub fn os_code(&self) -> Option<i32> {
        match self.leaf_failure() {
            Self::Entropy { os_code, .. }
            | Self::Connect { os_code, .. }
            | Self::Io { os_code, .. } => *os_code,
            _ => None,
        }
    }

    /// Returns the last upstream server address attempted on the outermost
    /// [`DnsError::AllServersFailed`] layer, if any.
    pub fn last_server(&self) -> Option<SocketAddr> {
        match self {
            Self::AllServersFailed { last_server, .. } => Some(*last_server),
            _ => None,
        }
    }

    /// Returns the immediate failure recorded on the outermost
    /// [`DnsError::AllServersFailed`] layer, if any.
    pub fn last_failure(&self) -> Option<&DnsError> {
        match self {
            Self::AllServersFailed { last_failure, .. } => Some(last_failure.as_ref()),
            _ => None,
        }
    }

    /// Extract a value-typed [`DnsError::Connect`] from a `std::io::Error`.
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) fn connect_io(err: &std::io::Error) -> Self {
        Self::Connect {
            kind: err.kind(),
            os_code: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    /// Extract a value-typed [`DnsError::Io`] from a `std::io::Error`.
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) fn from_io(err: &std::io::Error) -> Self {
        Self::Io {
            kind: err.kind(),
            os_code: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    /// Extract a value-typed [`DnsError::Entropy`] from a `getrandom::Error`.
    #[cfg(all(feature = "dns", not(target_arch = "wasm32")))]
    pub(crate) fn from_getrandom(err: getrandom::Error) -> Self {
        Self::Entropy {
            os_code: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    /// Return `true` when this DNS error must fail closed under RFC 9460 §3.1
    /// service-binding rules rather than falling back to non-SVCB or IP-hint
    /// connection behavior.
    pub(crate) fn is_fatal_service_binding_error(&self, cryptographically_protected: bool) -> bool {
        let leaf = self.leaf_failure();
        if matches!(
            leaf,
            Self::Entropy { .. }
                | Self::InvalidServerTarget { .. }
                | Self::ForbiddenPlaintextPort { .. }
                | Self::UnsupportedTransport
                | Self::DnssecValidation(_)
                | Self::Tls { .. }
                | Self::Http { .. }
                | Self::Quic { .. }
        ) {
            return true;
        }
        if cryptographically_protected {
            let servfail = crate::dns::wire::Rcode::ServFail.raw_u16();
            if matches!(leaf, Self::ServerRcode { rcode } if *rcode == servfail)
                || matches!(
                    leaf,
                    Self::TimedOut
                        | Self::Connect { .. }
                        | Self::Io { .. }
                        | Self::UnexpectedEof
                        | Self::TruncatedTcpResponse
                        | Self::Framing(_)
                        | Self::MalformedResponse(_)
                        | Self::ResponseMismatch(_)
                )
            {
                return true;
            }
        }
        false
    }
}

/// Canonical IANA mnemonic for standard DNS RCODEs (RFC 1035 / 2136 / 2845 / 6891 / 7873).
pub(crate) fn rcode_name(rcode: u16) -> Option<&'static str> {
    match rcode {
        0 => Some("NOERROR"),
        1 => Some("FORMERR"),
        2 => Some("SERVFAIL"),
        3 => Some("NXDOMAIN"),
        4 => Some("NOTIMP"),
        5 => Some("REFUSED"),
        6 => Some("YXDOMAIN"),
        7 => Some("YXRRSET"),
        8 => Some("NXRRSET"),
        9 => Some("NOTAUTH"),
        10 => Some("NOTZONE"),
        16 => Some("BADVERS"),
        17 => Some("BADKEY"),
        18 => Some("BADTIME"),
        19 => Some("BADMODE"),
        20 => Some("BADNAME"),
        21 => Some("BADALG"),
        22 => Some("BADTRUNC"),
        23 => Some("BADCOOKIE"),
        _ => None,
    }
}

struct DisplayRcode(u16);

impl fmt::Display for DisplayRcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match rcode_name(self.0) {
            Some(name) => write!(f, "{name} ({})", self.0),
            None => write!(f, "RCODE {}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::{
        DnsEncryptedProtocol, DnsError, DnsFramingKind, DnsHttpKind, DnsQuicKind,
        DnsRdataLengthExpectation, DnsResponseMismatchKind, DnsSection, DnsTlsKind, DnsWireKind,
        DnssecValidationKind, rcode_name,
    };

    fn assert_pairwise_distinct_clone_and_display<T>(samples: &[T])
    where
        T: Clone + std::fmt::Debug + PartialEq + Eq + std::fmt::Display,
    {
        for (i, a) in samples.iter().enumerate() {
            assert_eq!(
                a.clone(),
                *a,
                "clone must equal original at index {i}: {a:?}"
            );
            assert!(
                !a.to_string().is_empty(),
                "Display must be non-empty at index {i}: {a:?}"
            );
            for (j, b) in samples.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(
                        a, b,
                        "distinct samples at indices {i} and {j} must compare unequal: {a:?} vs {b:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn supporting_dns_payload_enums_have_exact_clone_eq_and_display() {
        assert_pairwise_distinct_clone_and_display(&[
            DnsSection::Question,
            DnsSection::Answer,
            DnsSection::Authority,
            DnsSection::Additional,
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsRdataLengthExpectation::Exact(4),
            DnsRdataLengthExpectation::Exact(16),
            DnsRdataLengthExpectation::SingleDomainName,
            DnsRdataLengthExpectation::SoaTimers,
            DnsRdataLengthExpectation::OptTlvHeader,
            DnsRdataLengthExpectation::OptTlvPayload { expected: 8 },
            DnsRdataLengthExpectation::OptTlvPayload { expected: 12 },
            DnsRdataLengthExpectation::SvcbHeader,
            DnsRdataLengthExpectation::SvcbParamHeader,
            DnsRdataLengthExpectation::SvcbParamValue {
                key: 1,
                expected: 4,
            },
            DnsRdataLengthExpectation::SvcbParamValue {
                key: 1,
                expected: 8,
            },
            DnsRdataLengthExpectation::SvcbParamValue {
                key: 3,
                expected: 2,
            },
            DnsRdataLengthExpectation::DnskeyHeader,
            DnsRdataLengthExpectation::DsRecord,
            DnsRdataLengthExpectation::RrsigHeader,
            DnsRdataLengthExpectation::NsecNextDomainName,
            DnsRdataLengthExpectation::Nsec3Header,
            DnsRdataLengthExpectation::Nsec3Salt { expected: 4 },
            DnsRdataLengthExpectation::Nsec3Salt { expected: 8 },
            DnsRdataLengthExpectation::Nsec3NextHashedOwnerName { expected: 20 },
            DnsRdataLengthExpectation::Nsec3NextHashedOwnerName { expected: 32 },
            DnsRdataLengthExpectation::Nsec3ParamHeader,
            DnsRdataLengthExpectation::Nsec3ParamSalt { expected: 4 },
            DnsRdataLengthExpectation::Nsec3ParamSalt { expected: 8 },
            DnsRdataLengthExpectation::TypeBitMapHeader,
            DnsRdataLengthExpectation::TypeBitMapPayload {
                window: 0,
                expected: 5,
            },
            DnsRdataLengthExpectation::TypeBitMapPayload {
                window: 0,
                expected: 32,
            },
            DnsRdataLengthExpectation::TypeBitMapPayload {
                window: 1,
                expected: 5,
            },
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsWireKind::TruncatedHeader { actual: 4 },
            DnsWireKind::TruncatedSection {
                section: DnsSection::Answer,
            },
            DnsWireKind::TruncatedSection {
                section: DnsSection::Authority,
            },
            DnsWireKind::UnexpectedEof,
            DnsWireKind::InvalidLabelType {
                byte: 0x40,
                offset: 12,
            },
            DnsWireKind::LabelTooLong { len: 64 },
            DnsWireKind::NameTooLong { len: 256 },
            DnsWireKind::EmptyLabel,
            DnsWireKind::EmptyName,
            DnsWireKind::RootDomainNotAllowed,
            DnsWireKind::InvalidAsciiName,
            DnsWireKind::CompressionPointerOutOfBounds {
                from: 20,
                target: 99,
                packet_len: 32,
            },
            DnsWireKind::InvalidCompressionPointer {
                from: 20,
                target: 20,
            },
            DnsWireKind::CompressionDepthExceeded { max_hops: 16 },
            DnsWireKind::CompressedNameNotAllowed { offset: 24 },
            DnsWireKind::CompressedNameNotAllowed { offset: 37 },
            DnsWireKind::TrailingBytes { remaining: 3 },
            DnsWireKind::InvalidRdataLength {
                rtype: 1,
                expected: DnsRdataLengthExpectation::Exact(4),
                actual: 3,
            },
            DnsWireKind::InvalidRdataLength {
                rtype: 28,
                expected: DnsRdataLengthExpectation::Exact(16),
                actual: 3,
            },
            DnsWireKind::InvalidClassForRdata { rtype: 1, class: 3 },
            DnsWireKind::MultipleOptRecords,
            DnsWireKind::InvalidOptOwnerName,
            DnsWireKind::OptOutsideAdditionalSection {
                section: DnsSection::Answer,
            },
            DnsWireKind::OptInAdditionalsList,
            DnsWireKind::ExtendedRcodeWithoutOpt,
            DnsWireKind::ConflictingExtendedRcode {
                header_upper: 1,
                opt_upper: 2,
            },
            DnsWireKind::InvalidOpcode(16),
            DnsWireKind::InvalidRcode(4096),
            DnsWireKind::InvalidEdnsFlags(0x8000),
            DnsWireKind::MulticastFlagInUnicastMode,
            DnsWireKind::MulticastClassBitConflict { raw_class: 0x8001 },
            DnsWireKind::QuestionLimitExceeded { count: 9, max: 8 },
            DnsWireKind::RecordLimitExceeded {
                count: 513,
                max: 512,
            },
            DnsWireKind::MessageTooLarge {
                len: 65_536,
                max: 65_535,
            },
            DnsWireKind::CountOverflow {
                section: DnsSection::Additional,
                count: 70_000,
            },
            DnsWireKind::InvalidTcpFrameLength,
            DnsWireKind::SvcbParamKeysNotAscending {
                previous: 3,
                current: 1,
            },
            DnsWireKind::SvcbParamKeysNotAscending {
                previous: 3,
                current: 3,
            },
            DnsWireKind::InvalidSvcbParamKey { key: 65_535 },
            DnsWireKind::SvcbKnownKeyAsUnknown { key: 3 },
            DnsWireKind::SvcbKnownKeyAsUnknown { key: 7 },
            DnsWireKind::InvalidSvcbParamValue { key: 1 },
            DnsWireKind::InvalidSvcbParamValue { key: 7 },
            DnsWireKind::SvcbMissingMandatoryParam { key: 4 },
            DnsWireKind::SvcbMissingMandatoryParam { key: 6 },
            DnsWireKind::SvcbNoDefaultAlpnWithoutAlpn,
            DnsWireKind::NsecEmptyTypeBitMaps,
            DnsWireKind::NsecWindowsNotAscending {
                previous: 1,
                current: 1,
            },
            DnsWireKind::NsecWindowsNotAscending {
                previous: 2,
                current: 1,
            },
            DnsWireKind::NsecInvalidBitmapBlock { window: 0, len: 0 },
            DnsWireKind::NsecInvalidBitmapBlock { window: 0, len: 2 },
            DnsWireKind::NsecInvalidBitmapBlock { window: 1, len: 2 },
            DnsWireKind::Nsec3InvalidHashLength { len: 0 },
            DnsWireKind::Nsec3InvalidHashLength { len: 256 },
            DnsWireKind::Nsec3SaltTooLong { len: 256 },
            DnsWireKind::Nsec3SaltTooLong { len: 300 },
            DnsWireKind::RrsigSignedDataEmptyRrset,
            DnsWireKind::RrsigInvalidTypeCovered { rtype: 46 },
            DnsWireKind::RrsigInvalidTypeCovered { rtype: 41 },
            DnsWireKind::RrsigInvalidClass { class: 255 },
            DnsWireKind::RrsigInvalidClass { class: 254 },
            DnsWireKind::OpaqueKnownRdata { rtype: 48 },
            DnsWireKind::OpaqueKnownRdata { rtype: 47 },
            DnsWireKind::UnsupportedCanonicalRdata { rtype: 15 },
            DnsWireKind::UnsupportedCanonicalRdata { rtype: 33 },
            DnsWireKind::RrsigLabelsExceedOwner {
                labels: 4,
                owner_labels: 2,
            },
            DnsWireKind::RrsigLabelsExceedOwner {
                labels: 3,
                owner_labels: 2,
            },
            DnsWireKind::RrsigRrsetOwnerMismatch,
            DnsWireKind::RrsigRrsetClassMismatch {
                expected: 1,
                actual: 3,
            },
            DnsWireKind::RrsigRrsetClassMismatch {
                expected: 1,
                actual: 4,
            },
            DnsWireKind::RrsigRrsetTypeMismatch {
                expected: 1,
                actual: 28,
            },
            DnsWireKind::RrsigRrsetTypeMismatch {
                expected: 1,
                actual: 16,
            },
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsResponseMismatchKind::InvalidQuery,
            DnsResponseMismatchKind::NotAResponse,
            DnsResponseMismatchKind::IdMismatch {
                expected: 1,
                actual: 2,
            },
            DnsResponseMismatchKind::OpcodeMismatch {
                expected: 0,
                actual: 1,
            },
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: 0,
            },
            DnsResponseMismatchKind::QnameMismatch,
            DnsResponseMismatchKind::QnameCaseMismatch,
            DnsResponseMismatchKind::QtypeMismatch {
                expected: 1,
                actual: 28,
            },
            DnsResponseMismatchKind::QclassMismatch {
                expected: 1,
                actual: 3,
            },
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsFramingKind::ZeroLengthFrame,
            DnsFramingKind::QueryFrameTooShort { actual: 1 },
            DnsFramingKind::QueryFrameTooShort { actual: 0 },
            DnsFramingKind::ResponseFrameTooShort { actual: 1 },
            DnsFramingKind::ResponseFrameTooShort { actual: 0 },
            DnsFramingKind::UnexpectedMessageId { actual: 0x1234 },
            DnsFramingKind::UnexpectedMessageId { actual: 0x5678 },
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsTlsKind::Certificate,
            DnsTlsKind::PeerAlert(40),
            DnsTlsKind::PeerAlert(42),
            DnsTlsKind::AlpnMismatch,
            DnsTlsKind::InvalidInput,
            DnsTlsKind::Handshake,
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsEncryptedProtocol::DoT,
            DnsEncryptedProtocol::DoQ,
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsQuicKind::TimedOut,
            DnsQuicKind::ApplicationClose { code: 0x0 },
            DnsQuicKind::ApplicationClose { code: 0x2 },
            DnsQuicKind::StreamReset { code: 0x1 },
            DnsQuicKind::StreamReset { code: 0x5 },
            DnsQuicKind::StreamStopped {
                code: Some(DnsQuicKind::DOQ_REQUEST_CANCELLED),
            },
            DnsQuicKind::StreamStopped {
                code: Some(DnsQuicKind::DOQ_UNSPECIFIED_ERROR),
            },
            DnsQuicKind::StreamStopped { code: None },
            DnsQuicKind::Transport { code: 0xa },
            DnsQuicKind::Transport { code: 0xb },
            DnsQuicKind::StatelessReset,
            DnsQuicKind::VersionMismatch,
            DnsQuicKind::Protocol,
            DnsQuicKind::Closed,
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnsHttpKind::UnexpectedStatus { status: 400 },
            DnsHttpKind::UnexpectedStatus { status: 503 },
            DnsHttpKind::InvalidContentType,
            DnsHttpKind::UnsupportedContentEncoding,
            DnsHttpKind::InvalidContentLength,
            DnsHttpKind::ResponseTooLarge { max: 65_535 },
            DnsHttpKind::EmptyResponseBody,
            DnsHttpKind::RequestBuild,
            DnsHttpKind::GoAway { reason: Some(0) },
            DnsHttpKind::GoAway {
                reason: Some(0x100),
            },
            DnsHttpKind::GoAway { reason: None },
            DnsHttpKind::StreamReset { reason: Some(8) },
            DnsHttpKind::StreamReset {
                reason: Some(0x10b),
            },
            DnsHttpKind::StreamReset { reason: None },
            DnsHttpKind::Canceled,
            DnsHttpKind::TimedOut,
            DnsHttpKind::Transport,
            DnsHttpKind::Protocol,
        ]);

        assert_pairwise_distinct_clone_and_display(&[
            DnssecValidationKind::UnexpectedRcode(2),
            DnssecValidationKind::UnexpectedRcode(5),
            DnssecValidationKind::TruncatedMessage,
            DnssecValidationKind::UnsignableQueryType(46),
            DnssecValidationKind::UnsignableQueryType(255),
            DnssecValidationKind::UnsignableQueryClass(0),
            DnssecValidationKind::UnsignableQueryClass(255),
            DnssecValidationKind::ClockBeforeUnixEpoch,
            DnssecValidationKind::MissingRrsig,
            DnssecValidationKind::SignatureTimeInvalid,
            DnssecValidationKind::SignerZoneMismatch,
            DnssecValidationKind::SignatureVerificationFailed,
            DnssecValidationKind::CanonicalizationFailed(DnsWireKind::RrsigSignedDataEmptyRrset),
            DnssecValidationKind::CanonicalizationFailed(DnsWireKind::OpaqueKnownRdata {
                rtype: 43,
            }),
            DnssecValidationKind::DnskeyAuthenticationFailed,
            DnssecValidationKind::InvalidDsProof,
            DnssecValidationKind::InvalidNxdomainProof,
            DnssecValidationKind::InvalidNodataProof,
            DnssecValidationKind::InvalidWildcardProof,
            DnssecValidationKind::Nsec3IterationsExceeded {
                iterations: 150,
                max: 100,
            },
            DnssecValidationKind::Nsec3IterationsExceeded {
                iterations: 200,
                max: 100,
            },
            DnssecValidationKind::Nsec3HashBudgetExceeded,
            DnssecValidationKind::SignatureBudgetExceeded,
            DnssecValidationKind::InvalidCnameChain,
            DnssecValidationKind::InvalidDnameSynthesis,
            DnssecValidationKind::ChainBudgetExceeded,
            DnssecValidationKind::UnexpectedSubqueryResponse,
        ]);
    }

    #[test]
    fn dns_error_variants_and_accessors_are_value_typed_and_iterative() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let alt_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 853);

        let all_variants = [
            DnsError::NoNameServers,
            DnsError::TimedOut,
            DnsError::Entropy {
                os_code: Some(12),
                message: "os rng failed".to_owned(),
            },
            DnsError::Entropy {
                os_code: None,
                message: "os rng failed".to_owned(),
            },
            DnsError::InvalidServerTarget {
                server: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
            },
            DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoT,
                port: 53,
            },
            DnsError::ForbiddenPlaintextPort {
                protocol: DnsEncryptedProtocol::DoQ,
                port: 53,
            },
            DnsError::Wire(DnsWireKind::TruncatedSection {
                section: DnsSection::Answer,
            }),
            DnsError::MalformedResponse(DnsWireKind::TruncatedSection {
                section: DnsSection::Answer,
            }),
            DnsError::ResponseMismatch(DnsResponseMismatchKind::IdMismatch {
                expected: 1,
                actual: 2,
            }),
            DnsError::ServerRcode { rcode: 2 },
            DnsError::ServerRcode { rcode: 5 },
            DnsError::TruncatedTcpResponse,
            DnsError::Connect {
                kind: ErrorKind::ConnectionRefused,
                os_code: Some(61),
                message: "refused".to_owned(),
            },
            DnsError::Connect {
                kind: ErrorKind::ConnectionReset,
                os_code: Some(61),
                message: "refused".to_owned(),
            },
            DnsError::Io {
                kind: ErrorKind::TimedOut,
                os_code: None,
                message: "timed out".to_owned(),
            },
            DnsError::UnexpectedEof,
            DnsError::Framing(DnsFramingKind::ZeroLengthFrame),
            DnsError::Tls {
                kind: DnsTlsKind::Certificate,
                message: "cert failed".to_owned(),
            },
            DnsError::Tls {
                kind: DnsTlsKind::AlpnMismatch,
                message: "cert failed".to_owned(),
            },
            DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 503 },
                message: "unavailable".to_owned(),
            },
            DnsError::Http {
                kind: DnsHttpKind::InvalidContentType,
                message: "unavailable".to_owned(),
            },
            DnsError::Quic {
                kind: DnsQuicKind::TimedOut,
                message: "idle timeout".to_owned(),
            },
            DnsError::Quic {
                kind: DnsQuicKind::ApplicationClose { code: 0x2 },
                message: "protocol error".to_owned(),
            },
            DnsError::DnssecValidation(DnssecValidationKind::SignatureVerificationFailed),
            DnsError::DnssecValidation(DnssecValidationKind::MissingRrsig),
            DnsError::UnsupportedTransport,
            DnsError::AllServersFailed {
                last_server: addr,
                last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
            },
            DnsError::AllServersFailed {
                last_server: alt_addr,
                last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
            },
        ];
        assert_pairwise_distinct_clone_and_display(&all_variants);

        // Direct and wrapped accessors.
        let servfail = DnsError::AllServersFailed {
            last_server: addr,
            last_failure: Box::new(DnsError::ServerRcode { rcode: 2 }),
        };
        assert_eq!(servfail.rcode(), Some(2));
        assert_eq!(servfail.last_server(), Some(addr));
        assert_eq!(
            servfail.last_failure(),
            Some(&DnsError::ServerRcode { rcode: 2 })
        );
        assert!(!servfail.is_timeout());
        assert!(!servfail.is_entropy());
        assert_eq!(servfail.http_status(), None);
        assert_eq!(servfail.http_kind(), None);
        assert_eq!(servfail.tls_kind(), None);
        assert_eq!(servfail.io_kind(), None);
        assert_eq!(servfail.os_code(), None);
        assert!(std::error::Error::source(&servfail).is_none());
        assert!(servfail.to_string().contains("SERVFAIL (2)"));
        assert_eq!(DnsError::TimedOut.last_server(), None);
        assert_eq!(DnsError::TimedOut.last_failure(), None);

        // RCODE names include RFC 2136 / RFC 6891 codes.
        for (code, expected) in [
            (0, Some("NOERROR")),
            (1, Some("FORMERR")),
            (2, Some("SERVFAIL")),
            (3, Some("NXDOMAIN")),
            (4, Some("NOTIMP")),
            (5, Some("REFUSED")),
            (6, Some("YXDOMAIN")),
            (7, Some("YXRRSET")),
            (8, Some("NXRRSET")),
            (9, Some("NOTAUTH")),
            (10, Some("NOTZONE")),
            (16, Some("BADVERS")),
            (17, Some("BADKEY")),
            (18, Some("BADTIME")),
            (19, Some("BADMODE")),
            (20, Some("BADNAME")),
            (21, Some("BADALG")),
            (22, Some("BADTRUNC")),
            (23, Some("BADCOOKIE")),
            (42, None),
        ] {
            assert_eq!(rcode_name(code), expected);
            let rendered = DnsError::ServerRcode { rcode: code }.to_string();
            if let Some(name) = expected {
                assert!(rendered.contains(name), "{rendered}");
            } else {
                assert!(rendered.contains("RCODE 42"), "{rendered}");
            }
        }

        // Timeout & OS code & TLS/HTTP accessors through AllServersFailed.
        let io_timeout = DnsError::AllServersFailed {
            last_server: addr,
            last_failure: Box::new(DnsError::Connect {
                kind: ErrorKind::TimedOut,
                os_code: Some(60),
                message: "connect timed out".to_owned(),
            }),
        };
        assert!(io_timeout.is_timeout());
        assert_eq!(io_timeout.io_kind(), Some(ErrorKind::TimedOut));
        assert_eq!(io_timeout.os_code(), Some(60));

        let doh_503 = DnsError::AllServersFailed {
            last_server: addr,
            last_failure: Box::new(DnsError::Http {
                kind: DnsHttpKind::UnexpectedStatus { status: 503 },
                message: "unavailable".to_owned(),
            }),
        };
        assert_eq!(doh_503.http_status(), Some(503));
        assert_eq!(
            doh_503.http_kind(),
            Some(DnsHttpKind::UnexpectedStatus { status: 503 })
        );

        let doh_ct = DnsError::Http {
            kind: DnsHttpKind::InvalidContentType,
            message: "wrong content-type".to_owned(),
        };
        assert_eq!(doh_ct.http_status(), None);
        assert_eq!(doh_ct.http_kind(), Some(DnsHttpKind::InvalidContentType));

        let tls_alert = DnsError::AllServersFailed {
            last_server: alt_addr,
            last_failure: Box::new(DnsError::Tls {
                kind: DnsTlsKind::PeerAlert(40),
                message: "handshake failure".to_owned(),
            }),
        };
        assert_eq!(tls_alert.tls_kind(), Some(DnsTlsKind::PeerAlert(40)));
        assert_eq!(tls_alert.quic_kind(), None);

        let quic_timeout = DnsError::AllServersFailed {
            last_server: alt_addr,
            last_failure: Box::new(DnsError::Quic {
                kind: DnsQuicKind::TimedOut,
                message: "handshake timed out".to_owned(),
            }),
        };
        assert!(quic_timeout.is_timeout());
        assert_eq!(quic_timeout.quic_kind(), Some(DnsQuicKind::TimedOut));
        assert!(quic_timeout.is_fatal_service_binding_error(false));
        assert!(quic_timeout.is_fatal_service_binding_error(true));

        let http_timeout_direct = DnsError::Http {
            kind: DnsHttpKind::TimedOut,
            message: "HTTP/2 keep-alive ping timed out".to_owned(),
        };
        let http_timeout = DnsError::AllServersFailed {
            last_server: alt_addr,
            last_failure: Box::new(http_timeout_direct.clone()),
        };
        assert!(http_timeout_direct.is_timeout());
        assert_eq!(http_timeout_direct.http_kind(), Some(DnsHttpKind::TimedOut));
        assert!(http_timeout.is_timeout());
        assert_eq!(http_timeout.http_kind(), Some(DnsHttpKind::TimedOut));
        assert_eq!(http_timeout.clone(), http_timeout);
        assert_ne!(http_timeout, quic_timeout);
        assert!(http_timeout.is_fatal_service_binding_error(false));
        assert!(http_timeout.is_fatal_service_binding_error(true));

        let quic_reset = DnsError::Quic {
            kind: DnsQuicKind::StreamReset { code: 0x1 },
            message: "internal error".to_owned(),
        };
        assert!(!quic_reset.is_timeout());
        assert_eq!(
            quic_reset.quic_kind(),
            Some(DnsQuicKind::StreamReset { code: 0x1 })
        );

        let wrapped_entropy = DnsError::AllServersFailed {
            last_server: addr,
            last_failure: Box::new(DnsError::Entropy {
                os_code: Some(12),
                message: "rng".to_owned(),
            }),
        };
        assert!(wrapped_entropy.is_entropy());
        assert_eq!(wrapped_entropy.os_code(), Some(12));

        let wrapped_dnssec = DnsError::AllServersFailed {
            last_server: addr,
            last_failure: Box::new(DnsError::DnssecValidation(
                DnssecValidationKind::SignatureVerificationFailed,
            )),
        };
        assert_eq!(
            wrapped_dnssec.dnssec_validation_kind(),
            Some(DnssecValidationKind::SignatureVerificationFailed)
        );
        assert!(wrapped_dnssec.is_fatal_service_binding_error(false));
        assert!(wrapped_dnssec.is_fatal_service_binding_error(true));
        assert_eq!(servfail.dnssec_validation_kind(), None);

        // Iterative leaf_failure handles deep nesting without recursion blowup.
        let mut deep = DnsError::TimedOut;
        for _ in 0..256 {
            deep = DnsError::AllServersFailed {
                last_server: addr,
                last_failure: Box::new(deep),
            };
        }
        assert!(deep.is_timeout());
        assert_eq!(deep.leaf_failure(), &DnsError::TimedOut);
    }
}
