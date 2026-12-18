use super::message::Message;
use super::name::Name;
use super::record::{Rdata, Record, effective_ttl};
use crate::dns::{DnsError, DnsResponseMismatchKind};

/// Validate that `response` matches `query` according to RFC 5452 §9.1 and
/// exact DNS 0x20 QNAME case preservation.
///
/// Checks `QR=1`, transaction `ID`, `Opcode`, `QDCOUNT == 1`, `QNAME`
/// (distinguishing completely mismatched names from 0x20 case mismatches),
/// `QTYPE`, and `QCLASS`.
pub(crate) fn validate_response_matches_query(
    query: &Message,
    response: &Message,
) -> Result<(), DnsError> {
    if query.header.qr || query.header.qdcount != 1 || query.questions.len() != 1 {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::InvalidQuery,
        ));
    }
    let Some(query_q) = query.questions.first() else {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::InvalidQuery,
        ));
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
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::NotAResponse,
        ));
    }
    if response.header.id != query.header.id {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::IdMismatch {
                expected: query.header.id,
                actual: response.header.id,
            },
        ));
    }
    if response.header.opcode != query.header.opcode {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::OpcodeMismatch {
                expected: query.header.opcode.raw_u8(),
                actual: response.header.opcode.raw_u8(),
            },
        ));
    }
    if response.questions.len() != 1 {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: u16::try_from(response.questions.len()).unwrap_or(u16::MAX),
            },
        ));
    }
    if response.header.qdcount != 1 {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: response.header.qdcount,
            },
        ));
    }
    let Some(resp_q) = response.questions.first() else {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QuestionCountMismatch {
                expected: 1,
                actual: 0,
            },
        ));
    };

    if !resp_q.qname.eq_ignore_ascii_case(&query_q.qname) {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QnameMismatch,
        ));
    }
    if !resp_q.qname.eq_exact_case(&query_q.qname) {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QnameCaseMismatch,
        ));
    }
    if resp_q.qtype != query_q.qtype {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QtypeMismatch {
                expected: query_q.qtype.to_u16(),
                actual: resp_q.qtype.to_u16(),
            },
        ));
    }
    if resp_q.qclass != query_q.qclass {
        return Err(DnsError::ResponseMismatch(
            DnsResponseMismatchKind::QclassMismatch {
                expected: query_q.qclass.to_u16(),
                actual: resp_q.qclass.to_u16(),
            },
        ));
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
