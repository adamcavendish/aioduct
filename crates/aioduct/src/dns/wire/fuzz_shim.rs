//! Thin internal re-export facade for `parse_dns_wire`.

pub use super::dnssec::{
    DNSKEY_PROTOCOL_DNSSEC, DnskeyRecord, DsRecord, NSEC3_HASH_SHA1, Nsec3ParamRecord, Nsec3Record,
    RrsigRecord, build_type_bit_maps, decode_dnskey_rdata, decode_ds_rdata,
    decode_nsec_rdata_unicast, decode_nsec3_rdata, decode_nsec3param_rdata, decode_rrsig_rdata,
    encode_canonical_rdata, encode_dnskey_rdata, encode_ds_rdata, encode_nsec_rdata_uncompressed,
    encode_nsec3_rdata, encode_nsec3param_rdata, encode_rrsig_rdata, encode_rrsig_signed_data,
};
pub use super::framing::{
    TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame,
};
pub use super::header::{HEADER_LEN, Opcode, decode_header};
pub use super::message::{
    Message, QueryOptions, build_query, decode_message, decode_message_resilient, encode_message,
    encode_message_compressed, encode_query,
};
pub use super::name::{MAX_NAME_WIRE_LEN, Name};
pub use super::record::{
    DnsClass, EdnsOption, NsecRecord, OptRecord, Question, Rdata, Record, RecordType, SoaRecord,
    WireMode, effective_ttl,
};
pub use super::svcb::{SvcParam, SvcParamKey, SvcbRecord, decode_svcb_rdata, encode_svcb_rdata};
pub use super::validate::{negative_ttl, validate_response_matches_query};

/// Forward `dnssec::is_known_typed_rtype` without widening `pub(super)`.
pub const fn is_known_typed_rtype(class: DnsClass, rtype: RecordType) -> bool {
    super::dnssec::is_known_typed_rtype(class, rtype)
}

/// Forward `dnssec::is_untyped_rfc4034_canonical_rtype` without widening `pub(super)`.
pub const fn is_untyped_rfc4034_canonical_rtype(rtype: RecordType) -> bool {
    super::dnssec::is_untyped_rfc4034_canonical_rtype(rtype)
}
