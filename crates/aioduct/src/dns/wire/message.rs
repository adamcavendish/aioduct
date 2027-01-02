use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::dnssec::{
    TypeBitMapsPolicy, decode_dnskey_rdata, decode_ds_rdata, decode_nsec_rdata_unicast,
    decode_nsec3_rdata, decode_nsec3param_rdata, decode_rrsig_rdata, decode_type_bit_maps,
    encode_dnskey_rdata, encode_ds_rdata, encode_nsec_rdata_uncompressed, encode_nsec3_rdata,
    encode_nsec3param_rdata, encode_rrsig_rdata, validate_type_bit_maps, write_type_bit_maps,
};
use super::header::{HEADER_LEN, Header, Opcode, Rcode, decode_header, read_be_u16, read_be_u32};
use super::name::Name;
use super::record::{
    DnsClass, EDNS_OPT_PADDING, EDNS_OPT_TCP_KEEPALIVE, EdnsOption, NsecRecord, OptRecord,
    Question, Rdata, Record, RecordType, SoaRecord, WireMode, effective_ttl,
};
use super::svcb::{decode_svcb_rdata, encode_svcb_rdata};
use super::validate::negative_ttl;
use crate::dns::{DnsError, DnsRdataLengthExpectation, DnsSection, DnsWireKind};

/// Maximum length of a DNS message over UDP/TCP (RFC 1035 §4.2.2).
pub const MAX_DNS_MESSAGE_LEN: usize = u16::MAX as usize;

/// Maximum number of Question entries accepted in a single decoded message.
pub const MAX_MESSAGE_QUESTIONS: usize = 64;

/// Maximum total number of resource records accepted across Answer, Authority,
/// and Additional sections in a single decoded message.
pub const MAX_MESSAGE_RECORDS: usize = 1024;

/// Recommended default EDNS0 UDP payload size to avoid IP fragmentation.
pub const DEFAULT_EDNS_UDP_PAYLOAD_SIZE: u16 = 1232;

const MIN_QUESTION_WIRE_LEN: usize = 5;
const MIN_RECORD_WIRE_LEN: usize = 11;
const RR_FIXED_HEADER_LEN: usize = 10;
const SOA_TIMERS_LEN: usize = 20;
const OPT_DO_BIT: u32 = 0x0000_8000;
const OPT_Z_MASK: u16 = 0x7FFF;
const MULTICAST_CLASS_FLAG: u16 = 0x8000;
const MULTICAST_CLASS_MASK: u16 = 0x7FFF;
const MAX_POINTER_OFFSET: usize = 0x3FFF;
const MAX_COMPRESSION_TABLE_ENTRIES: usize = 512;

/// Parsed or constructed DNS wire message (RFC 1035 §4.1, RFC 6891 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    /// Non-OPT Additional section resource records.
    pub additionals: Vec<Record>,
    /// Single EDNS0 OPT pseudo-RR carried in the Additional section, if any.
    pub edns: Option<OptRecord>,
}

impl Message {
    /// Return the effective 12-bit RCODE combining the 4-bit header field and
    /// the 8-bit EDNS0 OPT extended RCODE (RFC 6891 §6.1.3).
    pub fn rcode(&self) -> Rcode {
        let Some(opt) = &self.edns else {
            return self.header.rcode;
        };
        let low = self.header.rcode.low_nibble().unwrap_or(0);
        let high = if opt.extended_rcode != 0 {
            opt.extended_rcode
        } else {
            self.header.rcode.extended_upper().unwrap_or(0)
        };
        Rcode::from_parts(low, high)
    }

    /// Compute the RFC 2308 negative caching TTL for `target_name` from the
    /// Authority section SOA records, requiring SOA zone ownership and (when a
    /// Question is present) matching record class.
    pub fn negative_ttl(&self, target_name: &Name) -> Option<u32> {
        let expected_class = self.questions.first().map(|question| question.qclass);
        self.authorities
            .iter()
            .filter(|record| {
                expected_class
                    .is_none_or(|qclass| qclass == DnsClass::Any || record.class == qclass)
            })
            .filter_map(|record| negative_ttl(record, target_name))
            .min()
    }

    /// Subtract an HTTP `Age` header value (in seconds) from all RR TTLs and
    /// SOA `MINIMUM` fields in this response per RFC 8484 §5.1, normalizing
    /// RFC 2181 §8 MSB-set values first and saturating at zero.
    pub fn apply_age_secs(&mut self, age_secs: u32) {
        self.apply_age_secs_ttls_only(age_secs);
        self.apply_age_secs_soa_minimum(age_secs);
    }

    /// Subtract an HTTP `Age` header value (in seconds) from RR TTLs only
    /// without mutating signed `SOA` RDATA bytes (used prior to DNSSEC
    /// cryptographic verification so RFC 4034 §6.2 canonical RDATA stays intact).
    pub fn apply_age_secs_ttls_only(&mut self, age_secs: u32) {
        if age_secs == 0 {
            return;
        }
        //= references/rfc/rfc8484.txt#section-5.1
        //# DoH clients MUST account for the Age response header field's value
        //# [RFC7234] when calculating the DNS TTL of a response.
        for record in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            record.raw_ttl = record.ttl().saturating_sub(age_secs);
        }
    }

    /// Subtract an HTTP `Age` header value (in seconds) from `SOA` `MINIMUM`
    /// fields after DNSSEC verification completes.
    pub fn apply_age_secs_soa_minimum(&mut self, age_secs: u32) {
        if age_secs == 0 {
            return;
        }
        for record in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            if let Rdata::Soa(soa) = &mut record.rdata {
                soa.minimum = effective_ttl(soa.minimum).saturating_sub(age_secs);
            }
        }
    }

    /// Return `true` if this message carries an EDNS0 OPT record containing the
    /// RFC 7828 `edns-tcp-keepalive` option (forbidden on DoQ per RFC 9250
    /// §§4.3.3, 5.5.2).
    pub fn has_edns_tcp_keepalive(&self) -> bool {
        self.edns.as_ref().is_some_and(OptRecord::has_tcp_keepalive)
    }

    /// Normalize RFC 2181 §8 MSB-set TTLs and clamp all RR TTLs (and SOA
    /// `MINIMUM` fields) in this message to at most `max_ttl_secs`
    /// (for example RFC 6762 §6.7's 10-second legacy unicast cap).
    pub fn clamp_ttl_secs(&mut self, max_ttl_secs: u32) {
        let cap = effective_ttl(max_ttl_secs);
        for record in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            record.raw_ttl = record.ttl().min(cap);
            if let Rdata::Soa(soa) = &mut record.rdata {
                soa.minimum = effective_ttl(soa.minimum).min(cap);
            }
        }
    }
}

/// Options controlling outbound DNS query construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryOptions {
    pub rd: bool,
    pub cd: bool,
    pub ad: bool,
    pub edns: Option<OptRecord>,
    pub mode: WireMode,
    pub unicast_response: bool,
}

impl QueryOptions {
    /// Standard recursive unicast query with EDNS0 (`1232`-byte UDP payload).
    pub const fn standard() -> Self {
        Self {
            rd: true,
            cd: false,
            ad: false,
            edns: Some(OptRecord::new(DEFAULT_EDNS_UDP_PAYLOAD_SIZE)),
            mode: WireMode::Unicast,
            unicast_response: false,
        }
    }

    /// Recursive unicast query without an EDNS0 OPT record (for EDNS0 fallback).
    pub const fn without_edns() -> Self {
        Self {
            rd: true,
            cd: false,
            ad: false,
            edns: None,
            mode: WireMode::Unicast,
            unicast_response: false,
        }
    }
}

/// Construct a standard DNS query [`Message`].
pub fn build_query(
    id: u16,
    qname: Name,
    qtype: RecordType,
    qclass: DnsClass,
    options: &QueryOptions,
) -> Message {
    let mut header = Header::new_query(id);
    header.rd = options.rd;
    header.cd = options.cd;
    header.ad = options.ad;
    if let Some(opt) = &options.edns {
        header.rcode = Rcode::from_parts(0, opt.extended_rcode);
    }
    header.qdcount = 1;
    header.arcount = u16::from(options.edns.is_some());

    let question = Question {
        qname,
        qtype,
        qclass,
        unicast_response: options.unicast_response,
    };

    Message {
        header,
        questions: vec![question],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: options.edns.clone(),
    }
}

/// Encode a single DNS query directly to wire bytes without cloning `qname`.
pub fn encode_query(
    id: u16,
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
    options: &QueryOptions,
) -> Result<Vec<u8>, DnsError> {
    let mut header = Header::new_query(id);
    header.rd = options.rd;
    header.cd = options.cd;
    header.ad = options.ad;
    let arcount = u16::from(options.edns.is_some());

    let mut out = Vec::with_capacity(64);
    header.encode_with_counts(1, 0, 0, arcount, &mut out)?;
    encode_question_parts(
        qname,
        qtype,
        qclass,
        options.unicast_response,
        options.mode,
        None,
        &mut out,
    )?;

    if let Some(opt) = &options.edns {
        encode_opt_record(opt, opt.extended_rcode, &mut out)?;
    }

    ensure_message_len(out.len())?;
    Ok(out)
}

/// Encode a DNS [`Message`] to uncompressed wire bytes, appending an RFC 7830
/// EDNS(0) Padding option (`OPTION-CODE = 12`, zero-filled octets) when an
/// EDNS0 OPT record is present so the encoded wire message length aligns to a
/// multiple of `block_size` (for example 128 octets per RFC 8467 §4.1 and
/// RFC 9250 §5.4).
///
/// Mutates `message.edns` in place when padding is added so the stored query
/// matches the transmitted wire message. Respects RFC 7830 §3 (at most one
/// Padding option per OPT RR) and caps the padded message length at
/// `max_payload_len.min(MAX_DNS_MESSAGE_LEN)` (for UDP callers, pass the OPT
/// UDP payload size per RFC 7830 §4; for stream/QUIC transports such as DoQ
/// per RFC 9250 §4.6, pass `MAX_DNS_MESSAGE_LEN`).
pub fn encode_message_with_block_padding(
    message: &mut Message,
    mode: WireMode,
    block_size: usize,
    max_payload_len: usize,
) -> Result<Vec<u8>, DnsError> {
    if block_size <= 1 {
        return encode_message(message, mode);
    }
    let Some(opt) = message.edns.as_ref() else {
        return encode_message(message, mode);
    };
    if opt.has_option(EDNS_OPT_PADDING) {
        return encode_message(message, mode);
    }
    let payload_ceiling = max_payload_len.min(MAX_DNS_MESSAGE_LEN);
    let existing_opt_rdata_len: usize = opt.options.iter().fold(0usize, |acc, item| {
        acc.saturating_add(4).saturating_add(item.data.len())
    });

    let unpadded = encode_message(message, mode)?;
    //= references/rfc/rfc7830.txt#section-3
    //# The "Padding" option MUST occur at most, once per OPT meta-RR (and hence,
    //# at most once per message).
    //
    //= references/rfc/rfc7830.txt#section-4
    //# However, padded DNS messages MUST NOT exceed the number of
    //# octets specified in the Requestor's Payload Size field encoded in the
    //# RR Class Field (see Sections 6.2.3 and 6.2.4 of [RFC6891]).
    //
    //= references/rfc/rfc8467.txt#section-3
    //# Transport Protocol Independence: The message size used as input to
    //# the various padding strategies MUST be calculated excluding the
    //# potential extra 2-octet length field used in TCP transport.
    //
    //= references/rfc/rfc8467.txt#section-4.1
    //# (1)  Clients SHOULD pad queries to the closest multiple of 128
    //#      octets.
    let min_padded_len = unpadded.len().saturating_add(4);
    let remainder = min_padded_len % block_size;
    let pad_len = if remainder == 0 {
        0
    } else {
        block_size - remainder
    };
    let padded_len = min_padded_len.saturating_add(pad_len);
    let padded_opt_rdata_len = existing_opt_rdata_len
        .saturating_add(4)
        .saturating_add(pad_len);
    if padded_len > payload_ceiling || padded_opt_rdata_len > usize::from(u16::MAX) {
        return Ok(unpadded);
    }

    if let Some(opt_mut) = message.edns.as_mut() {
        //= references/rfc/rfc7830.txt#section-3
        //# The PADDING octets SHOULD be set to 0x00.
        //
        //= references/rfc/rfc8467.txt#section-3
        //# Since padding will
        //# reduce the message space available to other EDNS(0) options, the
        //# "Padding" option MUST be the last EDNS(0) option applied before a DNS
        //# message is sent.
        opt_mut.options.push(EdnsOption {
            code: EDNS_OPT_PADDING,
            data: vec![0u8; pad_len],
        });
    }
    encode_message(message, mode)
}

/// Encode a DNS [`Message`] to uncompressed wire bytes, preserving exact ASCII
/// case on every domain name.
pub fn encode_message(message: &Message, mode: WireMode) -> Result<Vec<u8>, DnsError> {
    encode_message_inner(message, mode, false)
}

/// Encode a DNS [`Message`] using RFC 1035 §4.1.4 backward name compression
/// with exact-case suffix matching.
///
/// Compresses question names, RR owner names, RFC 1035 well-known embedded
/// names (`NS`, `CNAME`, `SOA`, `PTR`), and Multicast-mode `DNAME`/`NSEC`
/// names (RFC 6762 §18.14). Never compresses OPT owner names, unicast
/// `DNAME`/`NSEC` names, `RRSIG` `Signer's Name` (RFC 4034 §3.1.7),
/// `SVCB`/`HTTPS` `TargetName`s (RFC 9460 §2.2), or opaque unknown RDATA
/// (RFC 3597 §4).
pub fn encode_message_compressed(message: &Message, mode: WireMode) -> Result<Vec<u8>, DnsError> {
    encode_message_inner(message, mode, true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecodeMode {
    Strict,
    Resilient,
}

/// Decode a DNS wire message from `bytes` under the specified [`WireMode`],
/// rejecting any malformed `SVCB`, `HTTPS`, or unicast DNSSEC RDATA strictly.
pub fn decode_message(bytes: &[u8], mode: WireMode) -> Result<Message, DnsError> {
    decode_message_inner(bytes, mode, DecodeMode::Strict)
}

/// Decode a DNS wire message from `bytes` under the specified [`WireMode`],
/// preserving valid message framing when optional `SVCB`/`HTTPS` or DNSSEC RRs
/// carry malformed RDATA:
/// - malformed `IN`-class `SVCB`/`HTTPS` RRs decode as [`Rdata::MalformedSvcb`]
///   (RFC 9460 §§2.2, 4.2);
/// - malformed `DNSKEY`, `DS`, `RRSIG`, `NSEC`, `NSEC3`, or `NSEC3PARAM` RRs
///   fall back to [`Rdata::Unknown`] preserving exact wire bytes so unchecked
///   lookups are not disrupted while a DNSSEC validator can reject them.
pub fn decode_message_resilient(bytes: &[u8], mode: WireMode) -> Result<Message, DnsError> {
    decode_message_inner(bytes, mode, DecodeMode::Resilient)
}

/// Decode only the 12-byte header and single Question of a unicast truncated
/// (`TC=1`) query response when full RR section decoding failed due to
/// mid-section or mid-RR truncation (RFC 1035 §4.2.1, RFC 7766 §4, RFC 9250).
///
/// Returns `None` for [`WireMode::Multicast`], or unless `bytes` fits within
/// [`MAX_DNS_MESSAGE_LEN`], carries `QR=1`, `TC=1`, `Opcode::Query`, and
/// `QDCOUNT == 1`, and has a complete, syntactically valid Question section so
/// callers can still enforce full RFC 5452 §9.1 / DNS 0x20 query matching
/// before falling back to TCP or classifying a truncated stream response.
pub fn decode_truncated_header_and_question(bytes: &[u8], mode: WireMode) -> Option<Message> {
    if mode == WireMode::Multicast || bytes.len() > MAX_DNS_MESSAGE_LEN {
        return None;
    }
    let header = decode_header(bytes).ok()?;
    if !header.qr || !header.tc || header.opcode != Opcode::Query || header.qdcount != 1 {
        return None;
    }
    let (question, _) = decode_question(bytes, HEADER_LEN, mode).ok()?;
    Some(Message {
        header,
        questions: vec![question],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
    })
}

/// Skip a wire-encoded DNS domain name starting at `cursor`, returning the
/// offset immediately after the name (without decoding compression targets).
fn skip_wire_name(bytes: &[u8], mut cursor: usize) -> Option<usize> {
    let mut labels = 0usize;
    while cursor < bytes.len() {
        let len = bytes[cursor];
        if len == 0 {
            return Some(cursor + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (cursor + 2 <= bytes.len()).then_some(cursor + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        labels += 1;
        if labels > 128 {
            return None;
        }
        cursor = cursor.checked_add(1 + usize::from(len))?;
    }
    None
}

/// Parse one DNS resource-record header (name + 10-byte fixed header),
/// returning `(rtype, rdata_start, declared_rdata_end)` when the fixed header
/// fits within `bytes` (even if RDATA itself was truncated past `bytes.len()`).
fn parse_wire_rr_header(bytes: &[u8], cursor: usize) -> Option<(u16, usize, usize)> {
    let after_name = skip_wire_name(bytes, cursor)?;
    let rdata_start = after_name.checked_add(RR_FIXED_HEADER_LEN)?;
    if rdata_start > bytes.len() {
        return None;
    }
    let rtype = read_be_u16(bytes, after_name).ok()?;
    let rdlength = usize::from(read_be_u16(bytes, after_name + 8).ok()?);
    let rdata_end = rdata_start.checked_add(rdlength)?;
    Some((rtype, rdata_start, rdata_end))
}

/// Skip one complete DNS resource record, returning `(rtype, rdata_start,
/// rdata_end)` if bounded within `bytes`.
fn skip_wire_rr_header(bytes: &[u8], cursor: usize) -> Option<(u16, usize, usize)> {
    let (rtype, rdata_start, rdata_end) = parse_wire_rr_header(bytes, cursor)?;
    (rdata_end <= bytes.len()).then_some((rtype, rdata_start, rdata_end))
}

/// Zero-allocation bounded wire scanner checking whether ANY OPT pseudo-RR
/// (`TYPE = 41`) in the Additional section carries `edns-tcp-keepalive`
/// (`code = 11`, RFC 7828 / RFC 9250 §5.5.2), even if the message exceeds local
/// RR caps, carries a duplicate OPT RR, sets `TC=1`, is truncated mid-OPT, has
/// truncated keepalive TLV data, or has malformed RDATA in another record.
pub fn wire_has_edns_tcp_keepalive(bytes: &[u8]) -> bool {
    if bytes.len() < HEADER_LEN {
        return false;
    }
    let Ok(qdcount) = read_be_u16(bytes, 4).map(usize::from) else {
        return false;
    };
    let Ok(ancount) = read_be_u16(bytes, 6).map(usize::from) else {
        return false;
    };
    let Ok(nscount) = read_be_u16(bytes, 8).map(usize::from) else {
        return false;
    };
    let Ok(arcount) = read_be_u16(bytes, 10).map(usize::from) else {
        return false;
    };
    if arcount == 0 {
        return false;
    }

    let mut cursor = HEADER_LEN;
    for _ in 0..qdcount {
        let Some(after_name) = skip_wire_name(bytes, cursor) else {
            return false;
        };
        let Some(next) = after_name.checked_add(4) else {
            return false;
        };
        if next > bytes.len() {
            return false;
        }
        cursor = next;
    }

    for _ in 0..ancount.saturating_add(nscount) {
        let Some((_, _, rdata_end)) = skip_wire_rr_header(bytes, cursor) else {
            return false;
        };
        cursor = rdata_end;
    }

    let opt_rtype = RecordType::Opt.to_u16();
    for _ in 0..arcount {
        let Some((rtype, rdata_start, declared_end)) = parse_wire_rr_header(bytes, cursor) else {
            return false;
        };
        let scan_end = declared_end.min(bytes.len());
        if rtype == opt_rtype {
            let mut pos = rdata_start;
            while scan_end.saturating_sub(pos) >= 4 {
                let Ok(code) = read_be_u16(bytes, pos) else {
                    break;
                };
                if code == EDNS_OPT_TCP_KEEPALIVE {
                    return true;
                }
                let Ok(opt_len) = read_be_u16(bytes, pos + 2).map(usize::from) else {
                    break;
                };
                let Some(next_opt) = pos.checked_add(4).and_then(|p| p.checked_add(opt_len)) else {
                    break;
                };
                if next_opt > scan_end {
                    break;
                }
                pos = next_opt;
            }
        }
        if declared_end > bytes.len() {
            return false;
        }
        cursor = declared_end;
    }
    false
}

fn decode_message_inner(
    bytes: &[u8],
    mode: WireMode,
    decode_mode: DecodeMode,
) -> Result<Message, DnsError> {
    if bytes.len() > MAX_DNS_MESSAGE_LEN {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: bytes.len(),
            max: MAX_DNS_MESSAGE_LEN,
        }));
    }

    let mut header = decode_header(bytes)?;
    let qdcount = usize::from(header.qdcount);
    let ancount = usize::from(header.ancount);
    let nscount = usize::from(header.nscount);
    let arcount = usize::from(header.arcount);

    if qdcount > MAX_MESSAGE_QUESTIONS {
        return Err(DnsError::Wire(DnsWireKind::QuestionLimitExceeded {
            count: qdcount,
            max: MAX_MESSAGE_QUESTIONS,
        }));
    }
    let total_rrs = ancount.saturating_add(nscount).saturating_add(arcount);
    if total_rrs > MAX_MESSAGE_RECORDS {
        return Err(DnsError::Wire(DnsWireKind::RecordLimitExceeded {
            count: total_rrs,
            max: MAX_MESSAGE_RECORDS,
        }));
    }

    // Reject forged section-count bombs before allocating vectors.
    let body_len = bytes.len() - HEADER_LEN;
    let min_questions_bytes = qdcount.saturating_mul(MIN_QUESTION_WIRE_LEN);
    if body_len < min_questions_bytes {
        return Err(DnsError::Wire(DnsWireKind::TruncatedSection {
            section: DnsSection::Question,
        }));
    }
    let min_total_bytes =
        min_questions_bytes.saturating_add(total_rrs.saturating_mul(MIN_RECORD_WIRE_LEN));
    if body_len < min_total_bytes {
        let first_truncated = if body_len
            < min_questions_bytes.saturating_add(ancount.saturating_mul(MIN_RECORD_WIRE_LEN))
        {
            DnsSection::Answer
        } else if body_len
            < min_questions_bytes.saturating_add(
                ancount
                    .saturating_add(nscount)
                    .saturating_mul(MIN_RECORD_WIRE_LEN),
            )
        {
            DnsSection::Authority
        } else {
            DnsSection::Additional
        };
        return Err(DnsError::Wire(DnsWireKind::TruncatedSection {
            section: first_truncated,
        }));
    }

    let mut cursor = HEADER_LEN;
    let mut questions = Vec::with_capacity(qdcount.min(16));
    for _ in 0..qdcount {
        let (question, next) = decode_question(bytes, cursor, mode)
            .map_err(|err| map_eof_to_section(err, DnsSection::Question))?;
        questions.push(question);
        cursor = next;
    }

    let mut answers = Vec::with_capacity(ancount.min(64));
    for _ in 0..ancount {
        let (record, next) =
            decode_non_opt_record(bytes, cursor, mode, DnsSection::Answer, decode_mode)?;
        answers.push(record);
        cursor = next;
    }

    let mut authorities = Vec::with_capacity(nscount.min(64));
    for _ in 0..nscount {
        let (record, next) =
            decode_non_opt_record(bytes, cursor, mode, DnsSection::Authority, decode_mode)?;
        authorities.push(record);
        cursor = next;
    }

    let mut additionals = Vec::with_capacity(arcount.min(64));
    let mut edns: Option<OptRecord> = None;
    for _ in 0..arcount {
        let (parsed, next) = decode_record(bytes, cursor, mode, decode_mode)
            .map_err(|err| map_eof_to_section(err, DnsSection::Additional))?;
        match parsed {
            ParsedRecord::Standard(record) => additionals.push(record),
            ParsedRecord::Opt(opt) => {
                //= references/rfc/rfc6891.txt#section-6.1.1
                //# When an OPT RR is included within any DNS message, it MUST be the
                //# only OPT RR in that message.
                if edns.is_some() {
                    return Err(DnsError::Wire(DnsWireKind::MultipleOptRecords));
                }
                edns = Some(opt);
            }
        }
        cursor = next;
    }

    if let Some(opt) = &edns {
        let low = header.rcode.low_nibble().unwrap_or(0);
        header.rcode = Rcode::from_parts(low, opt.extended_rcode);
    }

    if !header.tc && cursor < bytes.len() {
        return Err(DnsError::Wire(DnsWireKind::TrailingBytes {
            remaining: bytes.len() - cursor,
        }));
    }

    Ok(Message {
        header,
        questions,
        answers,
        authorities,
        additionals,
        edns,
    })
}

fn encode_message_inner(
    message: &Message,
    mode: WireMode,
    compress: bool,
) -> Result<Vec<u8>, DnsError> {
    let qdcount = checked_section_count(message.questions.len(), DnsSection::Question)?;
    let ancount = checked_section_count(message.answers.len(), DnsSection::Answer)?;
    let nscount = checked_section_count(message.authorities.len(), DnsSection::Authority)?;
    let ar_total = message
        .additionals
        .len()
        .checked_add(usize::from(message.edns.is_some()))
        .ok_or(DnsError::Wire(DnsWireKind::CountOverflow {
            section: DnsSection::Additional,
            count: usize::MAX,
        }))?;
    let arcount = checked_section_count(ar_total, DnsSection::Additional)?;

    let header_upper = message.header.rcode.extended_upper()?;
    let effective_opt_upper = match &message.edns {
        None => {
            if header_upper != 0 {
                return Err(DnsError::Wire(DnsWireKind::ExtendedRcodeWithoutOpt));
            }
            0
        }
        Some(opt) => {
            if header_upper != 0 && opt.extended_rcode != 0 && header_upper != opt.extended_rcode {
                return Err(DnsError::Wire(DnsWireKind::ConflictingExtendedRcode {
                    header_upper,
                    opt_upper: opt.extended_rcode,
                }));
            }
            if opt.extended_rcode != 0 {
                opt.extended_rcode
            } else {
                header_upper
            }
        }
    };

    let mut out = Vec::with_capacity(128);
    message
        .header
        .encode_with_counts(qdcount, ancount, nscount, arcount, &mut out)?;

    let mut compressor = compress.then(NameCompressor::new);

    for question in &message.questions {
        encode_question_parts(
            &question.qname,
            question.qtype,
            question.qclass,
            question.unicast_response,
            mode,
            compressor.as_mut(),
            &mut out,
        )?;
    }

    for record in &message.answers {
        encode_record(
            record,
            mode,
            DnsSection::Answer,
            compressor.as_mut(),
            &mut out,
        )?;
    }
    for record in &message.authorities {
        encode_record(
            record,
            mode,
            DnsSection::Authority,
            compressor.as_mut(),
            &mut out,
        )?;
    }
    for record in &message.additionals {
        encode_record(
            record,
            mode,
            DnsSection::Additional,
            compressor.as_mut(),
            &mut out,
        )?;
    }
    if let Some(opt) = &message.edns {
        encode_opt_record(opt, effective_opt_upper, &mut out)?;
    }

    ensure_message_len(out.len())?;
    Ok(out)
}

fn checked_section_count(count: usize, section: DnsSection) -> Result<u16, DnsError> {
    u16::try_from(count).map_err(|_| DnsError::Wire(DnsWireKind::CountOverflow { section, count }))
}

fn ensure_message_len(len: usize) -> Result<(), DnsError> {
    if len > MAX_DNS_MESSAGE_LEN {
        return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
            len,
            max: MAX_DNS_MESSAGE_LEN,
        }));
    }
    Ok(())
}

fn encode_class_word(class: DnsClass, flag: bool, mode: WireMode) -> Result<u16, DnsError> {
    let raw = class.to_u16();
    match mode {
        WireMode::Unicast => {
            if flag {
                return Err(DnsError::Wire(DnsWireKind::MulticastFlagInUnicastMode));
            }
            Ok(raw)
        }
        WireMode::Multicast => {
            if (raw & MULTICAST_CLASS_FLAG) != 0 {
                return Err(DnsError::Wire(DnsWireKind::MulticastClassBitConflict {
                    raw_class: raw,
                }));
            }
            Ok((raw & MULTICAST_CLASS_MASK) | if flag { MULTICAST_CLASS_FLAG } else { 0 })
        }
    }
}

fn decode_class_word(raw: u16, mode: WireMode) -> (DnsClass, bool) {
    match mode {
        WireMode::Unicast => (DnsClass::from_u16(raw), false),
        //= references/rfc/rfc6762.txt#section-5.4
        //# Multicast DNS defines the top bit in the class field of a DNS
        //# question as the unicast-response bit.
        //
        //= references/rfc/rfc6762.txt#section-10.2
        //# the host sets the most
        //# significant bit of the rrclass field of the resource record.  This
        //# bit, the cache-flush bit, tells neighboring hosts that this is not a
        //# shared record type.
        WireMode::Multicast => (
            DnsClass::from_u16(raw & MULTICAST_CLASS_MASK),
            (raw & MULTICAST_CLASS_FLAG) != 0,
        ),
    }
}

fn encode_question_parts(
    qname: &Name,
    qtype: RecordType,
    qclass: DnsClass,
    unicast_response: bool,
    mode: WireMode,
    compressor: Option<&mut NameCompressor>,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    encode_name(qname, compressor, out);
    out.extend_from_slice(&qtype.to_u16().to_be_bytes());
    let class_word = encode_class_word(qclass, unicast_response, mode)?;
    out.extend_from_slice(&class_word.to_be_bytes());
    Ok(())
}

fn decode_question(
    packet: &[u8],
    offset: usize,
    mode: WireMode,
) -> Result<(Question, usize), DnsError> {
    //= references/rfc/rfc6762.txt#section-18.14
    //# Implementations receiving Multicast DNS messages MUST correctly
    //# decode compressed names appearing in the Question Section, and
    //# compressed names of resource records appearing in other sections.
    let (qname, after_name) = Name::decode_wire(packet, offset, packet.len())?;
    let qtype = RecordType::from_u16(read_be_u16(packet, after_name)?);
    let raw_qclass = read_be_u16(packet, after_name + 2)?;
    let (qclass, unicast_response) = decode_class_word(raw_qclass, mode);

    Ok((
        Question {
            qname,
            qtype,
            qclass,
            unicast_response,
        },
        after_name + 4,
    ))
}

enum ParsedRecord {
    Standard(Record),
    Opt(OptRecord),
}

fn decode_non_opt_record(
    packet: &[u8],
    offset: usize,
    mode: WireMode,
    section: DnsSection,
    decode_mode: DecodeMode,
) -> Result<(Record, usize), DnsError> {
    let (parsed, next) = decode_record(packet, offset, mode, decode_mode)
        .map_err(|err| map_eof_to_section(err, section))?;
    match parsed {
        ParsedRecord::Standard(record) => Ok((record, next)),
        ParsedRecord::Opt(_) => Err(DnsError::Wire(DnsWireKind::OptOutsideAdditionalSection {
            section,
        })),
    }
}

fn decode_record(
    packet: &[u8],
    offset: usize,
    mode: WireMode,
    decode_mode: DecodeMode,
) -> Result<(ParsedRecord, usize), DnsError> {
    //= references/rfc/rfc6762.txt#section-18.14
    //# Implementations receiving Multicast DNS messages MUST correctly
    //# decode compressed names appearing in the Question Section, and
    //# compressed names of resource records appearing in other sections.
    let (name, after_name) = Name::decode_wire(packet, offset, packet.len())?;
    let rdata_start = after_name
        .checked_add(RR_FIXED_HEADER_LEN)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    if rdata_start > packet.len() {
        return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
    }

    let rtype = RecordType::from_u16(read_be_u16(packet, after_name)?);
    let raw_class = read_be_u16(packet, after_name + 2)?;
    let raw_ttl = read_be_u32(packet, after_name + 4)?;
    let rdlength = usize::from(read_be_u16(packet, after_name + 8)?);
    let rdata_end = rdata_start
        .checked_add(rdlength)
        .ok_or(DnsError::Wire(DnsWireKind::UnexpectedEof))?;
    if rdata_end > packet.len() {
        return Err(DnsError::Wire(DnsWireKind::UnexpectedEof));
    }

    if rtype == RecordType::Opt {
        if !name.is_root() {
            return Err(DnsError::Wire(DnsWireKind::InvalidOptOwnerName));
        }
        let opt = decode_opt_rdata(raw_class, raw_ttl, &packet[rdata_start..rdata_end])?;
        return Ok((ParsedRecord::Opt(opt), rdata_end));
    }

    let (class, cache_flush) = decode_class_word(raw_class, mode);
    let rdata = decode_rdata(
        packet,
        rtype,
        class,
        rdata_start,
        rdata_end,
        mode,
        decode_mode,
    )?;
    Ok((
        ParsedRecord::Standard(Record {
            name,
            class,
            cache_flush,
            raw_ttl,
            rdata,
        }),
        rdata_end,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NameCompression {
    Allowed,
    Forbidden,
}

fn decode_single_name_rdata(
    packet: &[u8],
    rtype: RecordType,
    rdata_start: usize,
    rdata_end: usize,
    compression: NameCompression,
) -> Result<Name, DnsError> {
    let (target, next) = match compression {
        NameCompression::Allowed => Name::decode_wire(packet, rdata_start, rdata_end)?,
        NameCompression::Forbidden => {
            Name::decode_wire_uncompressed(packet, rdata_start, rdata_end)?
        }
    };
    if next != rdata_end {
        return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: rtype.to_u16(),
            expected: DnsRdataLengthExpectation::SingleDomainName,
            actual: rdata_end - rdata_start,
        }));
    }
    Ok(target)
}

fn decode_resilient_or_err<T>(
    result: Result<T, DnsError>,
    rtype: RecordType,
    slice: &[u8],
    decode_mode: DecodeMode,
    wrap: impl FnOnce(T) -> Rdata,
) -> Result<Rdata, DnsError> {
    match result {
        Ok(value) => Ok(wrap(value)),
        Err(_) if decode_mode == DecodeMode::Resilient => Ok(Rdata::Unknown {
            rtype,
            data: slice.to_vec(),
        }),
        Err(err) => Err(err),
    }
}

fn decode_rdata(
    packet: &[u8],
    rtype: RecordType,
    class: DnsClass,
    rdata_start: usize,
    rdata_end: usize,
    mode: WireMode,
    decode_mode: DecodeMode,
) -> Result<Rdata, DnsError> {
    let slice = &packet[rdata_start..rdata_end];
    match (rtype, class) {
        (RecordType::A, DnsClass::In) => {
            let octets: [u8; 4] = slice.try_into().map_err(|_| {
                DnsError::Wire(DnsWireKind::InvalidRdataLength {
                    rtype: RecordType::A.to_u16(),
                    expected: DnsRdataLengthExpectation::Exact(4),
                    actual: slice.len(),
                })
            })?;
            Ok(Rdata::A(Ipv4Addr::from(octets)))
        }
        (RecordType::Aaaa, DnsClass::In) => {
            //= references/rfc/rfc3596.txt#section-2.2
            //# A 128 bit IPv6 address is encoded in the data portion of an AAAA
            //# resource record in network byte order (high-order byte first).
            let octets: [u8; 16] = slice.try_into().map_err(|_| {
                DnsError::Wire(DnsWireKind::InvalidRdataLength {
                    rtype: RecordType::Aaaa.to_u16(),
                    expected: DnsRdataLengthExpectation::Exact(16),
                    actual: slice.len(),
                })
            })?;
            Ok(Rdata::Aaaa(Ipv6Addr::from(octets)))
        }
        (RecordType::Ns, _) => Ok(Rdata::Ns(decode_single_name_rdata(
            packet,
            RecordType::Ns,
            rdata_start,
            rdata_end,
            NameCompression::Allowed,
        )?)),
        (RecordType::Cname, _) => Ok(Rdata::Cname(decode_single_name_rdata(
            packet,
            RecordType::Cname,
            rdata_start,
            rdata_end,
            NameCompression::Allowed,
        )?)),
        (RecordType::Soa, _) => {
            let (mname, after_mname) = Name::decode_wire(packet, rdata_start, rdata_end)?;
            let (rname, after_rname) = Name::decode_wire(packet, after_mname, rdata_end)?;
            let timers_end = after_rname
                .checked_add(SOA_TIMERS_LEN)
                .ok_or(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                    rtype: RecordType::Soa.to_u16(),
                    expected: DnsRdataLengthExpectation::SoaTimers,
                    actual: slice.len(),
                }))?;
            if timers_end != rdata_end {
                return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                    rtype: RecordType::Soa.to_u16(),
                    expected: DnsRdataLengthExpectation::SoaTimers,
                    actual: slice.len(),
                }));
            }
            Ok(Rdata::Soa(SoaRecord {
                mname,
                rname,
                serial: read_be_u32(packet, after_rname)?,
                refresh: read_be_u32(packet, after_rname + 4)?,
                retry: read_be_u32(packet, after_rname + 8)?,
                expire: read_be_u32(packet, after_rname + 12)?,
                minimum: read_be_u32(packet, after_rname + 16)?,
            }))
        }
        (RecordType::Ptr, _) => Ok(Rdata::Ptr(decode_single_name_rdata(
            packet,
            RecordType::Ptr,
            rdata_start,
            rdata_end,
            NameCompression::Allowed,
        )?)),
        (RecordType::Dname, _) => {
            // RFC 3597 §4 / RFC 6672 §2.1 forbid compression in unicast DNAME
            // RDATA; RFC 6762 §18.14 permits compression in Multicast DNS.
            let compression = match mode {
                WireMode::Unicast => NameCompression::Forbidden,
                WireMode::Multicast => NameCompression::Allowed,
            };
            Ok(Rdata::Dname(decode_single_name_rdata(
                packet,
                RecordType::Dname,
                rdata_start,
                rdata_end,
                compression,
            )?))
        }
        (RecordType::Ds, _) => {
            decode_resilient_or_err(decode_ds_rdata(slice), rtype, slice, decode_mode, Rdata::Ds)
        }
        (RecordType::Rrsig, _) => decode_resilient_or_err(
            decode_rrsig_rdata(packet, rdata_start, rdata_end),
            rtype,
            slice,
            decode_mode,
            Rdata::Rrsig,
        ),
        (RecordType::Nsec, _) if mode == WireMode::Multicast => {
            //= references/rfc/rfc6762.txt#section-6.1
            //# A Multicast DNS implementation MUST NOT ignore an entire message just
            //# because that message contains one or more NSEC record(s) that the
            //# Multicast DNS implementation cannot parse.
            //
            //= references/rfc/rfc6762.txt#section-18.14
            //# In addition, implementations MUST correctly decode compressed names
            //# appearing within the *rdata* of the rrtypes listed above.
            //
            // `NS`, `CNAME`, `PTR`, `DNAME`, `SOA`, and `NSEC` decode
            // compressed rdata names; remaining RFC 6762 §18.14 rrtypes
            // (`MX`, `AFSDB`, `RT`, `KX`, `RP`, `PX`, `SRV`) stay opaque
            // `Rdata::Unknown` until typed decoders are needed.
            //= references/rfc/rfc6762.txt#section-18.14
            //= type=todo
            //# In addition, implementations MUST correctly decode compressed names
            //# appearing within the *rdata* of the rrtypes listed above.
            if let Ok((next_domain_name, after_name)) =
                Name::decode_wire(packet, rdata_start, rdata_end)
                && let Ok(type_bit_maps) = decode_type_bit_maps(
                    &packet[after_name..rdata_end],
                    RecordType::Nsec,
                    TypeBitMapsPolicy::RequireNonEmpty,
                )
            {
                Ok(Rdata::Nsec(NsecRecord {
                    next_domain_name,
                    type_bit_maps,
                }))
            } else {
                Ok(Rdata::Unknown {
                    rtype,
                    data: slice.to_vec(),
                })
            }
        }
        (RecordType::Nsec, _) => decode_resilient_or_err(
            decode_nsec_rdata_unicast(packet, rdata_start, rdata_end),
            rtype,
            slice,
            decode_mode,
            Rdata::Nsec,
        ),
        (RecordType::Dnskey, _) => decode_resilient_or_err(
            decode_dnskey_rdata(slice),
            rtype,
            slice,
            decode_mode,
            Rdata::Dnskey,
        ),
        (RecordType::Nsec3, _) => decode_resilient_or_err(
            decode_nsec3_rdata(slice),
            rtype,
            slice,
            decode_mode,
            Rdata::Nsec3,
        ),
        (RecordType::Nsec3Param, _) => decode_resilient_or_err(
            decode_nsec3param_rdata(slice),
            rtype,
            slice,
            decode_mode,
            Rdata::Nsec3Param,
        ),
        (RecordType::Svcb, DnsClass::In) => {
            //= references/rfc/rfc9460.txt#section-2.1
            //# The SVCB record is defined specifically within the Internet ("IN")
            //# Class ([RFC1035], Section 3.2.4).
            match decode_svcb_rdata(packet, RecordType::Svcb, rdata_start, rdata_end) {
                Ok(svcb) => Ok(Rdata::Svcb(svcb)),
                Err(_) if decode_mode == DecodeMode::Resilient => Ok(Rdata::MalformedSvcb {
                    rtype: RecordType::Svcb,
                    data: packet[rdata_start..rdata_end].to_vec(),
                }),
                Err(err) => Err(err),
            }
        }
        (RecordType::Https, DnsClass::In) => {
            //= references/rfc/rfc9460.txt#section-6
            //# An RR type is called "SVCB-compatible" if it permits an
            //# implementation that is identical to SVCB in its:
            //#
            //# *  RDATA presentation format
            //#
            //# *  RDATA wire format
            //#
            //# *  IANA registry used for SvcParamKeys
            //#
            //# *  Authoritative server Additional section processing
            //#
            //# *  Recursive resolution process
            //#
            //# *  Relevant Class (i.e., Internet ("IN") [RFC1035])
            match decode_svcb_rdata(packet, RecordType::Https, rdata_start, rdata_end) {
                Ok(svcb) => Ok(Rdata::Https(svcb)),
                Err(_) if decode_mode == DecodeMode::Resilient => Ok(Rdata::MalformedSvcb {
                    rtype: RecordType::Https,
                    data: packet[rdata_start..rdata_end].to_vec(),
                }),
                Err(err) => Err(err),
            }
        }
        _ => {
            //= references/rfc/rfc3597.txt#section-3
            //# To enable new RR types to be deployed without server changes, name
            //# servers and resolvers MUST handle RRs of unknown type transparently.
            //# That is, they must treat the RDATA section of such RRs as
            //# unstructured binary data, storing and transmitting it without change
            //# [RFC1123].
            Ok(Rdata::Unknown {
                rtype,
                data: slice.to_vec(),
            })
        }
    }
}

fn decode_opt_rdata(
    udp_payload_size: u16,
    raw_ttl: u32,
    rdata: &[u8],
) -> Result<OptRecord, DnsError> {
    let extended_rcode = (raw_ttl >> 24) as u8;
    let version = ((raw_ttl >> 16) & 0xFF) as u8;
    let dnssec_ok = (raw_ttl & OPT_DO_BIT) != 0;
    let z = (raw_ttl as u16) & OPT_Z_MASK;

    let mut options = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let header_slice = slice_opt_bytes(rdata, pos, 4, DnsRdataLengthExpectation::OptTlvHeader)?;
        let code = read_be_u16(header_slice, 0)?;
        let opt_len = usize::from(read_be_u16(header_slice, 2)?);
        let header_end = pos + 4;
        let data_slice = slice_opt_bytes(
            rdata,
            header_end,
            opt_len,
            DnsRdataLengthExpectation::OptTlvPayload { expected: opt_len },
        )?;

        //= references/rfc/rfc7830.txt#section-3
        //# PADDING
        //# octets of any value MUST be accepted in the messages received.
        options.push(EdnsOption {
            code,
            data: data_slice.to_vec(),
        });
        pos = header_end + opt_len;
    }

    Ok(OptRecord {
        udp_payload_size,
        extended_rcode,
        version,
        dnssec_ok,
        z,
        options,
    })
}

fn slice_opt_bytes(
    rdata: &[u8],
    start: usize,
    len: usize,
    expected: DnsRdataLengthExpectation,
) -> Result<&[u8], DnsError> {
    let remaining = rdata.len().saturating_sub(start);
    let end = start
        .checked_add(len)
        .ok_or(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Opt.to_u16(),
            expected,
            actual: remaining,
        }))?;
    rdata
        .get(start..end)
        .ok_or(DnsError::Wire(DnsWireKind::InvalidRdataLength {
            rtype: RecordType::Opt.to_u16(),
            expected,
            actual: remaining,
        }))
}

fn encode_record(
    record: &Record,
    mode: WireMode,
    section: DnsSection,
    mut compressor: Option<&mut NameCompressor>,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    let rtype = record.rtype();
    if rtype == RecordType::Opt {
        return Err(if section == DnsSection::Additional {
            DnsError::Wire(DnsWireKind::OptInAdditionalsList)
        } else {
            DnsError::Wire(DnsWireKind::OptOutsideAdditionalSection { section })
        });
    }
    if record.rdata.requires_in_class() && record.class != DnsClass::In {
        return Err(DnsError::Wire(DnsWireKind::InvalidClassForRdata {
            rtype: rtype.to_u16(),
            class: record.class.to_u16(),
        }));
    }

    encode_name(&record.name, compressor.as_deref_mut(), out);
    out.extend_from_slice(&rtype.to_u16().to_be_bytes());
    let class_word = encode_class_word(record.class, record.cache_flush, mode)?;
    out.extend_from_slice(&class_word.to_be_bytes());
    // RFC 2181 §8: transmitted TTL values always have MSB cleared.
    out.extend_from_slice(&record.ttl().to_be_bytes());

    let rdlen_pos = out.len();
    out.extend_from_slice(&[0u8; 2]);
    let rdata_start = out.len();

    match &record.rdata {
        Rdata::A(addr) => out.extend_from_slice(&addr.octets()),
        Rdata::Aaaa(addr) => out.extend_from_slice(&addr.octets()),
        Rdata::Ns(target) | Rdata::Cname(target) | Rdata::Ptr(target) => {
            encode_name(target, compressor, out);
        }
        Rdata::Soa(soa) => {
            encode_name(&soa.mname, compressor.as_deref_mut(), out);
            encode_name(&soa.rname, compressor, out);
            out.extend_from_slice(&soa.serial.to_be_bytes());
            out.extend_from_slice(&soa.refresh.to_be_bytes());
            out.extend_from_slice(&soa.retry.to_be_bytes());
            out.extend_from_slice(&soa.expire.to_be_bytes());
            out.extend_from_slice(&soa.minimum.to_be_bytes());
        }
        Rdata::Dname(target) => {
            // RFC 3597 §4 / RFC 6672 §2.1 forbid compressing DNAME in unicast
            // DNS; RFC 6762 §18.14 allows compressing DNAME in Multicast DNS.
            let dname_compressor = if mode == WireMode::Multicast {
                compressor
            } else {
                None
            };
            encode_name(target, dname_compressor, out);
        }
        Rdata::Ds(ds) => encode_ds_rdata(ds, out)?,
        Rdata::Rrsig(rrsig) => {
            // Never pass `compressor`: RFC 4034 §3.1.7 forbids compressing
            // Signer's Name in both unicast and multicast DNS.
            encode_rrsig_rdata(rrsig, out)?;
        }
        Rdata::Nsec(nsec) => {
            // RFC 6762 §18.14 allows compressing Next Domain Name in Multicast
            // DNS; RFC 3597 §4 / RFC 4034 §4.1.1 forbid compressing it in
            // conventional unicast DNS.
            if mode == WireMode::Multicast {
                validate_type_bit_maps(&nsec.type_bit_maps, TypeBitMapsPolicy::RequireNonEmpty)?;
                encode_name(&nsec.next_domain_name, compressor, out);
                write_type_bit_maps(&nsec.type_bit_maps, out);
            } else {
                encode_nsec_rdata_uncompressed(nsec, out)?;
            }
        }
        Rdata::Dnskey(dnskey) => encode_dnskey_rdata(dnskey, out)?,
        Rdata::Nsec3(nsec3) => encode_nsec3_rdata(nsec3, out)?,
        Rdata::Nsec3Param(param) => encode_nsec3param_rdata(param, out)?,
        Rdata::Svcb(svcb) | Rdata::Https(svcb) => {
            // Never pass `compressor`: RFC 9460 §2.2 & RFC 3597 §4 require
            // TargetName to be encoded uncompressed.
            encode_svcb_rdata(svcb, out)?;
        }
        Rdata::MalformedSvcb { rtype, data } => {
            return Err(DnsError::Wire(DnsWireKind::InvalidRdataLength {
                rtype: rtype.to_u16(),
                expected: DnsRdataLengthExpectation::SvcbHeader,
                actual: data.len(),
            }));
        }
        Rdata::Unknown { data, .. } => {
            //= references/rfc/rfc3597.txt#section-4
            //# To avoid such corruption, servers MUST NOT compress domain names
            //# embedded in the RDATA of types that are class-specific or not well-
            //# known.
            out.extend_from_slice(data);
        }
    }

    let rdata_len = out.len() - rdata_start;
    let rdlen_u16 = u16::try_from(rdata_len).map_err(|_| {
        DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: rdata_len,
            max: usize::from(u16::MAX),
        })
    })?;
    out[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen_u16.to_be_bytes());
    Ok(())
}

fn encode_opt_record(
    opt: &OptRecord,
    extended_rcode: u8,
    out: &mut Vec<u8>,
) -> Result<(), DnsError> {
    if opt.z > OPT_Z_MASK {
        return Err(DnsError::Wire(DnsWireKind::InvalidEdnsFlags(opt.z)));
    }

    // RFC 6891 §6.1.2: NAME MUST be root (single zero octet, never compressed).
    out.push(0);
    out.extend_from_slice(&RecordType::Opt.to_u16().to_be_bytes());
    out.extend_from_slice(&opt.udp_payload_size.to_be_bytes());

    let mut ttl_word = (u32::from(extended_rcode) << 24)
        | (u32::from(opt.version) << 16)
        | u32::from(opt.z & OPT_Z_MASK);
    if opt.dnssec_ok {
        ttl_word |= OPT_DO_BIT;
    }
    out.extend_from_slice(&ttl_word.to_be_bytes());

    let mut rdata_len = 0usize;
    for option in &opt.options {
        if option.data.len() > usize::from(u16::MAX) {
            return Err(DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: option.data.len(),
                max: usize::from(u16::MAX),
            }));
        }
        rdata_len = rdata_len
            .checked_add(4 + option.data.len())
            .ok_or(DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: usize::MAX,
                max: usize::from(u16::MAX),
            }))?;
    }
    let rdlen_u16 = u16::try_from(rdata_len).map_err(|_| {
        DnsError::Wire(DnsWireKind::MessageTooLarge {
            len: rdata_len,
            max: usize::from(u16::MAX),
        })
    })?;
    out.extend_from_slice(&rdlen_u16.to_be_bytes());

    for option in &opt.options {
        out.extend_from_slice(&option.code.to_be_bytes());
        let opt_len = u16::try_from(option.data.len()).map_err(|_| {
            DnsError::Wire(DnsWireKind::MessageTooLarge {
                len: option.data.len(),
                max: usize::from(u16::MAX),
            })
        })?;
        out.extend_from_slice(&opt_len.to_be_bytes());
        out.extend_from_slice(&option.data);
    }

    Ok(())
}

fn map_eof_to_section(err: DnsError, section: DnsSection) -> DnsError {
    match err {
        DnsError::Wire(DnsWireKind::UnexpectedEof) => {
            DnsError::Wire(DnsWireKind::TruncatedSection { section })
        }
        other => other,
    }
}

struct NameCompressor {
    offsets: HashMap<Box<[u8]>, u16>,
}

impl NameCompressor {
    fn new() -> Self {
        Self {
            offsets: HashMap::new(),
        }
    }

    fn encode(&mut self, name: &Name, out: &mut Vec<u8>) {
        if name.is_root() {
            out.push(0);
            return;
        }

        let wire = name.as_wire();
        let mut pos = 0usize;
        while pos < wire.len() {
            let label_len = usize::from(wire[pos]);
            if label_len == 0 {
                out.push(0);
                return;
            }

            let suffix = &wire[pos..];
            if let Some(&ptr_offset) = self.offsets.get(suffix) {
                let ptr = 0xC000u16 | ptr_offset;
                out.extend_from_slice(&ptr.to_be_bytes());
                return;
            }

            let current_out = out.len();
            if current_out <= MAX_POINTER_OFFSET
                && self.offsets.len() < MAX_COMPRESSION_TABLE_ENTRIES
            {
                self.offsets
                    .entry(Box::from(suffix))
                    .or_insert(current_out as u16);
            }

            let label_end = pos + 1 + label_len;
            out.extend_from_slice(&wire[pos..label_end]);
            pos = label_end;
        }
    }
}

fn encode_name(name: &Name, compressor: Option<&mut NameCompressor>, out: &mut Vec<u8>) {
    match compressor {
        Some(comp) => comp.encode(name, out),
        None => name.encode_uncompressed(out),
    }
}

/// Closest strictly enclosing `DNAME` RRset matching an owner name in a DNS
/// record slice (RFC 6672 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosestDname<'a> {
    /// Canonical lowercase owner name of the closest enclosing `DNAME` RRset.
    pub owner: Name,
    /// Distinct `DNAME` target names present at `owner`.
    pub targets: Vec<&'a Name>,
    /// Minimum TTL across matching `DNAME` records at `owner`.
    pub min_ttl: u32,
}

/// Validate an RFC 6672 §3.2 / §5.3 enclosing `DNAME` redirection for `name`
/// and check any accompanying synthesized `CNAME` targets against the
/// synthesized canonical name.
pub fn validate_dname_synthesis(
    name: &Name,
    dname_owner: &Name,
    dname_targets: &[&Name],
    cname_targets: &[&Name],
) -> Option<Name> {
    if dname_targets.len() != 1 {
        return None;
    }
    let synthesized = match name.synthesize_dname_target(dname_owner, dname_targets[0]) {
        Ok(Some(target)) => target.to_lowercase(),
        _ => return None,
    };
    if !cname_targets.is_empty() && (cname_targets.len() != 1 || *cname_targets[0] != synthesized) {
        return None;
    }
    Some(synthesized)
}

/// Collect all distinct `CNAME` target names for `(owner, class)` from
/// `records`, failing closed on resilient-decoded opaque `CNAME` RDATA.
pub fn collect_distinct_cnames<'a>(
    records: &'a [Record],
    owner: &Name,
    class: DnsClass,
) -> Result<Vec<&'a Name>, DnsWireKind> {
    let mut targets = Vec::new();
    for rr in records {
        if rr.class == class && rr.name == *owner && rr.rtype() == RecordType::Cname {
            let Rdata::Cname(target) = &rr.rdata else {
                return Err(DnsWireKind::OpaqueKnownRdata {
                    rtype: RecordType::Cname.to_u16(),
                });
            };
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

/// Locate the closest strictly enclosing `DNAME` RRset for `(name, class)` in
/// `records` (RFC 6672 §3.2), failing closed on resilient-decoded opaque
/// `DNAME` RDATA.
pub fn find_closest_dname<'a>(
    records: &'a [Record],
    name: &Name,
    class: DnsClass,
) -> Result<Option<ClosestDname<'a>>, DnsWireKind> {
    let mut best: Option<(&'a Name, Vec<&'a Name>, u32)> = None;
    for rr in records {
        if rr.class != class
            || rr.rtype() != RecordType::Dname
            || !name.is_strict_subdomain_of(&rr.name)
        {
            continue;
        }
        let Rdata::Dname(target) = &rr.rdata else {
            return Err(DnsWireKind::OpaqueKnownRdata {
                rtype: RecordType::Dname.to_u16(),
            });
        };
        match &mut best {
            Some((best_owner, targets, min_ttl))
                if rr.name.label_count() == best_owner.label_count() =>
            {
                if !targets.contains(&target) {
                    targets.push(target);
                }
                *min_ttl = (*min_ttl).min(rr.ttl());
            }
            Some((best_owner, _, _)) if rr.name.label_count() < best_owner.label_count() => {}
            _ => {
                best = Some((&rr.name, vec![target], rr.ttl()));
            }
        }
    }
    Ok(best.map(|(owner, targets, min_ttl)| ClosestDname {
        owner: owner.to_lowercase(),
        targets,
        min_ttl,
    }))
}
