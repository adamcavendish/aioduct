//! Sans-IO DNS wire message codec, TCP framing, and RFC 5452/2308 validators.
//!
//! Strictly internal (`pub(crate)`) and portable across all targets including
//! `wasm32` and `__internal-no-runtime`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

mod dnssec;
mod framing;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_shim;
mod header;
mod message;
mod name;
mod record;
mod svcb;
mod validate;

#[cfg(test)]
mod tests;

#[cfg_attr(not(test), allow(unused_imports))]
pub use dnssec::{
    DNSKEY_FLAG_REVOKE, DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC,
    DNSSEC_ALG_RSAMD5, DnskeyRecord, DsRecord, NSEC3_FLAG_OPT_OUT, NSEC3_HASH_SHA1,
    Nsec3ParamRecord, Nsec3Record, RrsigRecord, dnssec_serial_le, encode_canonical_rdata,
    encode_rrsig_signed_data, is_pseudo_or_reserved_rtype, is_reserved_or_meta_class,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub use framing::{
    TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame,
    encode_tcp_frame_into,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub use header::{HEADER_LEN, Header, Opcode, Rcode, decode_header};
#[cfg_attr(not(test), allow(unused_imports))]
pub use message::{
    DEFAULT_EDNS_UDP_PAYLOAD_SIZE, MAX_DNS_MESSAGE_LEN, MAX_MESSAGE_QUESTIONS, MAX_MESSAGE_RECORDS,
    Message, QueryOptions, build_query, collect_distinct_cnames, decode_message,
    decode_message_resilient, decode_truncated_header_and_question, encode_message,
    encode_message_compressed, encode_message_with_block_padding, encode_query, find_closest_dname,
    validate_dname_synthesis, wire_has_edns_tcp_keepalive,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub use name::{Labels, MAX_COMPRESSION_HOPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, Name};
#[cfg_attr(not(test), allow(unused_imports))]
pub use record::{
    DOQ_QUERY_PADDING_BLOCK_SIZE, DnsClass, EDNS_OPT_PADDING, EDNS_OPT_TCP_KEEPALIVE, EdnsOption,
    MAX_TTL, NsecRecord, OptRecord, Question, Rdata, Record, RecordType, SoaRecord, WireMode,
    effective_ttl,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub use svcb::{INVALID_SVC_PARAM_KEY, SvcParam, SvcParamKey, SvcbRecord};
#[cfg_attr(not(test), allow(unused_imports))]
pub use validate::{negative_ttl, validate_response_matches_query};
