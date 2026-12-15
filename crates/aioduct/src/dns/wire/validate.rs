use thiserror::Error;

use super::header::Opcode;
use super::message::Message;
use super::name::Name;
use super::record::{DnsClass, Rdata, Record, RecordType, effective_ttl};

/// Reason a decoded DNS response failed RFC 5452 / DNS 0x20 query matching.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub(crate) enum ResponseMismatch {
    /// Reference query was not a single-question DNS query (`QR=0`, `QDCOUNT=1`).
    #[error("reference DNS message is not a valid single-question query")]
    InvalidQuery,

    /// Incoming message had `QR=0` instead of `QR=1`.
    #[error("DNS response does not have QR=1")]
    NotAResponse,

    /// Response transaction ID did not match the query ID (RFC 5452 §9.1).
    #[error("DNS response ID 0x{actual:04x} did not match query ID 0x{expected:04x}")]
    IdMismatch { expected: u16, actual: u16 },

    /// Response opcode did not match the query opcode.
    #[error("DNS response opcode {actual:?} did not match query opcode {expected:?}")]
    OpcodeMismatch { expected: Opcode, actual: Opcode },

    /// Response question count did not equal 1.
    #[error("DNS response question count {actual} did not match expected {expected}")]
    QuestionCountMismatch { expected: u16, actual: u16 },

    /// Response QNAME did not match the queried domain name even case-insensitively.
    #[error("DNS response QNAME did not match query QNAME")]
    QnameMismatch,

    /// Response QNAME matched case-insensitively, but failed exact 0x20 case
    /// preservation.
    #[error("DNS response QNAME failed exact 0x20 case matching")]
    QnameCaseMismatch,

    /// Response QTYPE did not match the query QTYPE (RFC 5452 §9.1).
    #[error("DNS response QTYPE {actual:?} did not match query QTYPE {expected:?}")]
    QtypeMismatch {
        expected: RecordType,
        actual: RecordType,
    },

    /// Response QCLASS did not match the query QCLASS (RFC 5452 §9.1).
    #[error("DNS response QCLASS {actual:?} did not match query QCLASS {expected:?}")]
    QclassMismatch {
        expected: DnsClass,
        actual: DnsClass,
    },
}

/// Validate that `response` matches `query` according to RFC 5452 §9.1 and
/// exact DNS 0x20 QNAME case preservation.
///
/// Checks `QR=1`, transaction `ID`, `Opcode`, `QDCOUNT == 1`, `QNAME`
/// (distinguishing completely mismatched names from 0x20 case mismatches),
/// `QTYPE`, and `QCLASS`.
pub(crate) fn validate_response_matches_query(
    query: &Message,
    response: &Message,
) -> Result<(), ResponseMismatch> {
    if query.header.qr || query.header.qdcount != 1 || query.questions.len() != 1 {
        return Err(ResponseMismatch::InvalidQuery);
    }
    let Some(query_q) = query.questions.first() else {
        return Err(ResponseMismatch::InvalidQuery);
    };

    //= references/rfc/rfc5452.txt#section-9.1
    //# A resolver implementation MUST match responses to all of the
    //# following attributes of the query:
    //#
    //# o  Source address against query destination address
    //#
    //# o  Destination address against query source address
    //#
    //# o  Destination port against query source port
    //#
    //# o  Query ID
    //#
    //# o  Query name
    //#
    //# o  Query class and type
    //#
    //# before applying DNS trustworthiness rules (see Section 5.4.1 of
    //# [RFC2181]).
    //#
    //# A mismatch and the response MUST be considered invalid.
    if !response.header.qr {
        return Err(ResponseMismatch::NotAResponse);
    }
    if response.header.id != query.header.id {
        return Err(ResponseMismatch::IdMismatch {
            expected: query.header.id,
            actual: response.header.id,
        });
    }
    if response.header.opcode != query.header.opcode {
        return Err(ResponseMismatch::OpcodeMismatch {
            expected: query.header.opcode,
            actual: response.header.opcode,
        });
    }
    if response.questions.len() != 1 {
        return Err(ResponseMismatch::QuestionCountMismatch {
            expected: 1,
            actual: u16::try_from(response.questions.len()).unwrap_or(u16::MAX),
        });
    }
    if response.header.qdcount != 1 {
        return Err(ResponseMismatch::QuestionCountMismatch {
            expected: 1,
            actual: response.header.qdcount,
        });
    }
    let Some(resp_q) = response.questions.first() else {
        return Err(ResponseMismatch::QuestionCountMismatch {
            expected: 1,
            actual: 0,
        });
    };

    if !resp_q.qname.eq_ignore_ascii_case(&query_q.qname) {
        return Err(ResponseMismatch::QnameMismatch);
    }
    if !resp_q.qname.eq_exact_case(&query_q.qname) {
        return Err(ResponseMismatch::QnameCaseMismatch);
    }
    if resp_q.qtype != query_q.qtype {
        return Err(ResponseMismatch::QtypeMismatch {
            expected: query_q.qtype,
            actual: resp_q.qtype,
        });
    }
    if resp_q.qclass != query_q.qclass {
        return Err(ResponseMismatch::QclassMismatch {
            expected: query_q.qclass,
            actual: resp_q.qclass,
        });
    }

    Ok(())
}

/// Compute the RFC 2308 §§3, 5 negative caching TTL (`min(soa.ttl, soa.minimum)`)
/// for `target_name`, returning `None` if `soa_record` is not an SOA record or
/// if `soa_record.name` is not an enclosing zone of `target_name`.
pub(crate) fn negative_ttl(soa_record: &Record, target_name: &Name) -> Option<u32> {
    let Rdata::Soa(soa) = &soa_record.rdata else {
        return None;
    };
    if !soa_record.name.zone_of(target_name) {
        return None;
    }

    //= references/rfc/rfc2308.txt#section-5
    //# When the authoritative server creates this record its TTL
    //# is taken from the minimum of the SOA.MINIMUM field and SOA's TTL.
    Some(soa_record.ttl().min(effective_ttl(soa.minimum)))
}
