use std::net::{Ipv4Addr, Ipv6Addr};

use super::dnssec::{
    DnskeyRecord, DsRecord, Nsec3ParamRecord, Nsec3Record, RrsigRecord, build_type_bit_maps,
    type_bit_maps_contains, type_bit_maps_has_non_pseudo,
};
use super::name::Name;
use super::svcb::SvcbRecord;

/// Maximum valid DNS TTL value (`2^31 - 1`, RFC 2181 §8).
pub(crate) const MAX_TTL: u32 = 0x7FFF_FFFF;

/// Minimum effective EDNS0 UDP payload size (RFC 6891 §6.2.3).
pub(crate) const MIN_EDNS_UDP_PAYLOAD_SIZE: u16 = 512;

/// Wire interpretation mode separating standard unicast DNS from Multicast DNS
/// (RFC 6762 §§5.4, 10.2).
///
/// In [`WireMode::Unicast`], bit 15 of `QCLASS` and `CLASS` is never stripped.
/// In [`WireMode::Multicast`], bit 15 is separated into
/// [`Question::unicast_response`] (`QU`) and [`Record::cache_flush`] (never for
/// `OPT` pseudo-RRs whose class field is the UDP payload size).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum WireMode {
    Unicast,
    Multicast,
}

/// DNS record type / `QTYPE` code (RFC 1035, RFC 3596, RFC 4034, RFC 5155,
/// RFC 6891, RFC 9460).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RecordType {
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Txt,
    Aaaa,
    Srv,
    Dname,
    Opt,
    Ds,
    Rrsig,
    Nsec,
    Dnskey,
    Nsec3,
    Nsec3Param,
    Svcb,
    Https,
    Any,
    Unknown(u16),
}

impl RecordType {
    pub(crate) const fn from_u16(raw: u16) -> Self {
        match raw {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            16 => Self::Txt,
            //= references/rfc/rfc3596.txt#section-2.1
            //# The AAAA resource record type is a record specific to the Internet
            //# class that stores a single IPv6 address.
            //#
            //# The IANA assigned value of the type is 28 (decimal).
            28 => Self::Aaaa,
            33 => Self::Srv,
            39 => Self::Dname,
            41 => Self::Opt,
            43 => Self::Ds,
            46 => Self::Rrsig,
            47 => Self::Nsec,
            48 => Self::Dnskey,
            50 => Self::Nsec3,
            51 => Self::Nsec3Param,
            //= references/rfc/rfc9460.txt#section-14.1
            //# Type:  SVCB
            //# Value:  64
            64 => Self::Svcb,
            //= references/rfc/rfc9460.txt#section-14.2
            //# Type:  HTTPS
            //# Value:  65
            65 => Self::Https,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    pub(crate) const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Dname => 39,
            Self::Opt => 41,
            Self::Ds => 43,
            Self::Rrsig => 46,
            Self::Nsec => 47,
            Self::Dnskey => 48,
            Self::Nsec3 => 50,
            Self::Nsec3Param => 51,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Any => 255,
            Self::Unknown(other) => other,
        }
    }
}

/// DNS class / `QCLASS` code (RFC 1035 §§3.2.4, 3.2.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DnsClass {
    In,
    Ch,
    Hs,
    Any,
    Unknown(u16),
}

impl DnsClass {
    pub(crate) const fn from_u16(raw: u16) -> Self {
        match raw {
            1 => Self::In,
            3 => Self::Ch,
            4 => Self::Hs,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    pub(crate) const fn to_u16(self) -> u16 {
        match self {
            Self::In => 1,
            Self::Ch => 3,
            Self::Hs => 4,
            Self::Any => 255,
            Self::Unknown(other) => other,
        }
    }
}

/// Question section entry (RFC 1035 §4.1.2, RFC 6762 §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Question {
    pub(crate) qname: Name,
    pub(crate) qtype: RecordType,
    pub(crate) qclass: DnsClass,
    /// Multicast DNS `QU` unicast-response bit (RFC 6762 §5.4). Always `false`
    /// in [`WireMode::Unicast`].
    pub(crate) unicast_response: bool,
}

impl Question {
    pub(crate) const fn new(qname: Name, qtype: RecordType, qclass: DnsClass) -> Self {
        Self {
            qname,
            qtype,
            qclass,
            unicast_response: false,
        }
    }

    pub(crate) const fn with_unicast_response(mut self, unicast_response: bool) -> Self {
        self.unicast_response = unicast_response;
        self
    }
}

/// Start of Authority (SOA) record payload (RFC 1035 §3.3.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoaRecord {
    pub(crate) mname: Name,
    pub(crate) rname: Name,
    pub(crate) serial: u32,
    pub(crate) refresh: u32,
    pub(crate) retry: u32,
    pub(crate) expire: u32,
    pub(crate) minimum: u32,
}

/// Next Secure (`NSEC`, `TYPE47`) record payload used for RFC 4034 §4 DNSSEC
/// authenticated denial of existence and RFC 6762 §6.1 Multicast DNS negative
/// assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NsecRecord {
    /// Next Domain Name field (RFC 4034 §4.1.1; ignored on reception in
    /// Multicast DNS per RFC 6762 §6.1).
    pub(crate) next_domain_name: Name,
    /// Ordered `(window_block, bitmap)` pairs where `bitmap.len()` is in
    /// `1..=32` and `window_block` is strictly increasing (RFC 4034 §4.1.2).
    pub(crate) type_bit_maps: Vec<(u8, Vec<u8>)>,
}

impl NsecRecord {
    /// Construct an [`NsecRecord`] encoding the given `types` in canonical
    /// strictly-increasing window-block order (RFC 4034 §4.1.2).
    pub(crate) fn from_types(next_domain_name: Name, types: &[RecordType]) -> Self {
        Self {
            next_domain_name,
            type_bit_maps: build_type_bit_maps(types),
        }
    }

    /// Return `true` if `rtype`'s bit is set in this NSEC record's Type Bit
    /// Maps (RFC 4034 §4.1.2).
    pub(crate) fn contains_type(&self, rtype: RecordType) -> bool {
        type_bit_maps_contains(&self.type_bit_maps, rtype)
    }

    /// Return `true` if at least one non-pseudo RR type bit is set in any
    /// window block, ignoring RFC 4034 §4.1.2 / RFC 6895 §3.1 pseudo-types and
    /// reserved QTYPE/Meta-TYPE ranges (`TYPE0`, `OPT=41`, `128..=255`, and
    /// `65535`).
    pub(crate) fn has_any_non_pseudo_type(&self) -> bool {
        type_bit_maps_has_non_pseudo(&self.type_bit_maps)
    }
}

/// EDNS(0) `edns-tcp-keepalive` option code (RFC 7828 §3.1, forbidden on DoQ
/// per RFC 9250 §§4.3.3, 5.5.2).
pub(crate) const EDNS_OPT_TCP_KEEPALIVE: u16 = 11;

/// EDNS(0) `Padding` option code (RFC 7830 §3, mandatory on DoQ when QUIC
/// packet padding is unavailable per RFC 9250 §5.4).
pub(crate) const EDNS_OPT_PADDING: u16 = 12;

/// Recommended client query block-padding size in octets (RFC 8467 §4.1).
pub(crate) const DOQ_QUERY_PADDING_BLOCK_SIZE: usize = 128;

/// Single TLV option carried inside an EDNS0 OPT record (RFC 6891 §6.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EdnsOption {
    pub(crate) code: u16,
    pub(crate) data: Vec<u8>,
}

/// EDNS0 OPT pseudo-resource record (RFC 6891 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OptRecord {
    pub(crate) udp_payload_size: u16,
    pub(crate) extended_rcode: u8,
    pub(crate) version: u8,
    pub(crate) dnssec_ok: bool,
    pub(crate) z: u16,
    pub(crate) options: Vec<EdnsOption>,
}

impl OptRecord {
    /// Construct an EDNS0 version-0 OPT record with zeroed flags and no options.
    pub(crate) const fn new(udp_payload_size: u16) -> Self {
        Self {
            udp_payload_size,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        }
    }

    /// Return the effective requestor UDP payload size, clamping values below
    /// 512 octets up to 512 (RFC 6891 §6.2.3).
    pub(crate) const fn effective_udp_payload_size(&self) -> u16 {
        //= references/rfc/rfc6891.txt#section-6.2.3
        //# Values lower than 512 MUST be treated as equal to 512.
        if self.udp_payload_size < MIN_EDNS_UDP_PAYLOAD_SIZE {
            MIN_EDNS_UDP_PAYLOAD_SIZE
        } else {
            self.udp_payload_size
        }
    }

    pub(crate) const fn with_dnssec_ok(mut self, dnssec_ok: bool) -> Self {
        self.dnssec_ok = dnssec_ok;
        self
    }

    pub(crate) const fn with_extended_rcode(mut self, extended_rcode: u8) -> Self {
        self.extended_rcode = extended_rcode;
        self
    }

    pub(crate) const fn with_version(mut self, version: u8) -> Self {
        self.version = version;
        self
    }

    pub(crate) fn with_option(mut self, option: EdnsOption) -> Self {
        self.options.push(option);
        self
    }

    /// Return `true` if this OPT record contains at least one option with
    /// option code `code`.
    pub(crate) fn has_option(&self, code: u16) -> bool {
        self.options.iter().any(|opt| opt.code == code)
    }

    /// Return `true` if this OPT record contains the RFC 7828
    /// `edns-tcp-keepalive` option (code `11`).
    pub(crate) fn has_tcp_keepalive(&self) -> bool {
        self.has_option(EDNS_OPT_TCP_KEEPALIVE)
    }
}

/// Parsed resource record data payload (RFC 1035, RFC 3596, RFC 3597,
/// RFC 4034, RFC 5155, RFC 6672, RFC 9460).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// Authoritative Name Server (`TYPE2`, RFC 1035 §3.3.11).
    Ns(Name),
    Cname(Name),
    Soa(SoaRecord),
    /// Domain Name Pointer (`TYPE12`, RFC 1035 §3.3.12).
    Ptr(Name),
    /// Delegation Name (`TYPE39`, RFC 6672 §2.1).
    Dname(Name),
    /// Delegation Signer (`TYPE43`, RFC 4034 §5).
    Ds(DsRecord),
    /// Resource Record Signature (`TYPE46`, RFC 4034 §3).
    Rrsig(RrsigRecord),
    /// Next Secure (`TYPE47`, RFC 4034 §4 & RFC 6762 §6.1).
    Nsec(NsecRecord),
    /// DNS Public Key (`TYPE48`, RFC 4034 §2).
    Dnskey(DnskeyRecord),
    /// Next Secure version 3 (`TYPE50`, RFC 5155 §3).
    Nsec3(Nsec3Record),
    /// NSEC3 Parameters (`TYPE51`, RFC 5155 §4).
    Nsec3Param(Nsec3ParamRecord),
    /// General-purpose Service Binding RR (`TYPE64`, RFC 9460 §2).
    Svcb(SvcbRecord),
    /// HTTP-specific SVCB-compatible RR (`TYPE65`, RFC 9460 §9).
    Https(SvcbRecord),
    /// Syntactically framed `IN`-class `SVCB` (`64`) or `HTTPS` (`65`) RR whose
    /// RDATA violated RFC 9460 §2.2 / §2.4.3 validation when decoded via
    /// [`super::decode_message_resilient`].
    ///
    /// Allows clients to reject an Answer SVCB/HTTPS RRset per RFC 9460 §2.2
    /// and ignore malformed Additional SVCB/HTTPS records per RFC 9460 §4.2
    /// without dropping the entire DNS message.
    MalformedSvcb {
        rtype: RecordType,
    },
    /// Uninterpreted opaque RDATA preserving exact wire bytes (RFC 3597 §3).
    Unknown {
        rtype: RecordType,
        data: Vec<u8>,
    },
}

impl Rdata {
    pub(crate) const fn rtype(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::Aaaa,
            Self::Ns(_) => RecordType::Ns,
            Self::Cname(_) => RecordType::Cname,
            Self::Soa(_) => RecordType::Soa,
            Self::Ptr(_) => RecordType::Ptr,
            Self::Dname(_) => RecordType::Dname,
            Self::Ds(_) => RecordType::Ds,
            Self::Rrsig(_) => RecordType::Rrsig,
            Self::Nsec(_) => RecordType::Nsec,
            Self::Dnskey(_) => RecordType::Dnskey,
            Self::Nsec3(_) => RecordType::Nsec3,
            Self::Nsec3Param(_) => RecordType::Nsec3Param,
            Self::Svcb(_) => RecordType::Svcb,
            Self::Https(_) => RecordType::Https,
            Self::MalformedSvcb { rtype } => *rtype,
            Self::Unknown { rtype, .. } => *rtype,
        }
    }

    /// Return `true` if this typed RDATA variant is restricted to the Internet
    /// (`IN`) DNS class (RFC 1035 §3.4, RFC 3596 §2.1, RFC 9460 §2.1).
    pub(crate) const fn requires_in_class(&self) -> bool {
        matches!(
            self,
            Self::A(_) | Self::Aaaa(_) | Self::Svcb(_) | Self::Https(_)
        )
    }

    /// Borrow the underlying [`SvcbRecord`] when this payload is `SVCB` or
    /// `HTTPS`.
    pub(crate) const fn as_svcb(&self) -> Option<&SvcbRecord> {
        match self {
            Self::Svcb(svcb) | Self::Https(svcb) => Some(svcb),
            _ => None,
        }
    }
}

/// Normalize a 32-bit wire TTL per RFC 2181 §8: values with the MSB set
/// (`> 2^31 - 1`) are treated as `0`.
pub(crate) const fn effective_ttl(raw_ttl: u32) -> u32 {
    //= references/rfc/rfc2181.txt#section-8
    //# Implementations should treat TTL values received with the most
    //# significant bit set as if the entire value received was zero.
    if raw_ttl > MAX_TTL { 0 } else { raw_ttl }
}

/// Resource record in the Answer, Authority, or Additional section
/// (RFC 1035 §4.1.3, RFC 2181 §8, RFC 6762 §10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) name: Name,
    pub(crate) class: DnsClass,
    /// Multicast DNS cache-flush bit (RFC 6762 §10.2). Always `false` in
    /// [`WireMode::Unicast`].
    pub(crate) cache_flush: bool,
    /// Raw 32-bit wire TTL as received (use [`Record::ttl`] for the RFC 2181 §8
    /// effective TTL).
    pub(crate) raw_ttl: u32,
    pub(crate) rdata: Rdata,
}

impl Record {
    pub(crate) const fn new(name: Name, class: DnsClass, ttl: u32, rdata: Rdata) -> Self {
        Self {
            name,
            class,
            cache_flush: false,
            raw_ttl: ttl,
            rdata,
        }
    }

    pub(crate) const fn with_cache_flush(mut self, cache_flush: bool) -> Self {
        self.cache_flush = cache_flush;
        self
    }

    pub(crate) const fn rtype(&self) -> RecordType {
        self.rdata.rtype()
    }

    /// Effective TTL obeying RFC 2181 §8 (MSB-set values become `0`).
    pub(crate) const fn ttl(&self) -> u32 {
        effective_ttl(self.raw_ttl)
    }

    /// Raw 32-bit TTL value as carried on the wire.
    pub(crate) const fn raw_ttl(&self) -> u32 {
        self.raw_ttl
    }
}
