//! Pure Sans-IO HTTP/3 framing, QUIC varint, RFC 7541 Huffman decoding, and
//! RFC 9204 static-table QPACK codec for the test/probe server.

pub(crate) mod frame;
pub(crate) mod huffman;
pub(crate) mod qpack;
pub(crate) mod varint;
