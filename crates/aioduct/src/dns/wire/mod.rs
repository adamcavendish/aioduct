//! Sans-IO DNS wire message codec, TCP framing, and RFC 5452/2308 validators.
//!
//! Strictly internal (`pub(crate)`) and portable across all targets including
//! `wasm32` and `__internal-no-runtime`.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), allow(dead_code))]

mod framing;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness;
mod header;
mod message;
mod name;
mod record;
mod svcb;
mod validate;

#[cfg(test)]
mod tests;

#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use framing::{
    TCP_LENGTH_PREFIX_LEN, TcpFrameDecode, decode_tcp_frame, encode_tcp_frame,
    encode_tcp_frame_into,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use header::{HEADER_LEN, Header, Opcode, Rcode, decode_header};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use message::{
    DEFAULT_EDNS_UDP_PAYLOAD_SIZE, MAX_DNS_MESSAGE_LEN, MAX_MESSAGE_QUESTIONS, MAX_MESSAGE_RECORDS,
    Message, QueryOptions, build_query, decode_message, decode_message_resilient, encode_message,
    encode_message_compressed, encode_query,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use name::{Labels, MAX_COMPRESSION_HOPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN, Name};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use record::{
    DnsClass, EdnsOption, MAX_TTL, NsecRecord, OptRecord, Question, Rdata, Record, RecordType,
    SoaRecord, WireMode, effective_ttl,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use svcb::{INVALID_SVC_PARAM_KEY, SvcParam, SvcParamKey, SvcbRecord};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use validate::{negative_ttl, validate_response_matches_query};
