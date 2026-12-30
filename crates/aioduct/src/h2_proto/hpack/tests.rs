use bytes::Bytes;

use crate::h2_proto::headers::{
    HeaderBlockRejection, decode_response_headers, decode_response_trailers,
};

use super::dynamic_table::DynamicTable;
use super::huffman;
use super::static_table::{self, STATIC_TABLE_LEN, StaticMatch};
use super::{
    DecodedField, Decoder, Encoder, HpackRejection, Indexing, decode_integer, encode_integer,
};

fn decode_hex(hex: &str) -> Vec<u8> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn decode_all(decoder: &mut Decoder, bytes: &[u8]) -> Result<Vec<DecodedField>, HpackRejection> {
    let mut fields = Vec::new();
    decoder.decode(bytes, usize::MAX, |f| fields.push(f))?;
    Ok(fields)
}

fn field(name: &[u8], value: &[u8]) -> DecodedField {
    DecodedField {
        name: bytes::Bytes::copy_from_slice(name),
        value: bytes::Bytes::copy_from_slice(value),
        sensitive: false,
    }
}

#[test]
fn rfc7541_appendix_c1_integer_examples() {
    //= references/rfc/rfc7541.txt#section-5.1
    //= type=test
    //# If the integer value is small enough, i.e., strictly less than 2^N-1,
    //# it is encoded within the N-bit prefix.
    // C.1.1: Encoding 10 Using a 5-Bit Prefix -> 0x0a
    let mut out = Vec::new();
    encode_integer(10, 5, 0x00, &mut out);
    assert_eq!(out, [0x0a]);
    let mut slice = out.as_slice();
    assert_eq!(decode_integer(&mut slice, 5), Ok(10));
    assert!(slice.is_empty());

    // C.1.2: Encoding 1337 Using a 5-Bit Prefix -> 1f 9a 0a
    out.clear();
    encode_integer(1337, 5, 0x00, &mut out);
    assert_eq!(out, [0x1f, 0x9a, 0x0a]);
    let mut slice = out.as_slice();
    assert_eq!(decode_integer(&mut slice, 5), Ok(1337));
    assert!(slice.is_empty());

    // C.1.3: Encoding 42 Starting at an Octet Boundary -> 2a
    out.clear();
    encode_integer(42, 8, 0x00, &mut out);
    assert_eq!(out, [0x2a]);
    let mut slice = out.as_slice();
    assert_eq!(decode_integer(&mut slice, 8), Ok(42));
    assert!(slice.is_empty());

    // Boundary u32::MAX round-trip across every prefix width 1..=8.
    for prefix in 1..=8 {
        for value in [0u32, 1, 126, 127, 128, 65_535, u32::MAX] {
            out.clear();
            encode_integer(value, prefix, 0x00, &mut out);
            let mut slice = out.as_slice();
            assert_eq!(decode_integer(&mut slice, prefix), Ok(value));
            assert!(slice.is_empty());
        }
    }

    // Overflow & excessive continuation bytes rejected.
    //= references/rfc/rfc7541.txt#section-5.1
    //= type=test
    //# Integer encodings that exceed implementation limits -- in
    //# value or octet length -- MUST be treated as decoding errors.
    let overflow = [0x1f, 0xff, 0xff, 0xff, 0xff, 0x10];
    let mut slice = overflow.as_slice();
    assert_eq!(
        decode_integer(&mut slice, 5),
        Err(HpackRejection::IntegerOverflow)
    );
    let too_many = [0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    let mut slice = too_many.as_slice();
    assert_eq!(
        decode_integer(&mut slice, 5),
        Err(HpackRejection::IntegerOverflow)
    );
}

#[test]
fn rfc7541_appendix_c2_header_field_examples() {
    //= references/rfc/rfc7541.txt#section-6.2.1
    //= type=test
    //# A literal header field with incremental indexing representation
    //# results in appending a header field to the decoded header list and
    //# inserting it as a new entry into the dynamic table.
    // C.2.1: Literal Header Field with Indexing (custom-key: custom-header)
    let mut dec = Decoder::default();
    let wire = decode_hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
    assert_eq!(
        decode_all(&mut dec, &wire).unwrap(),
        vec![field(b"custom-key", b"custom-header")]
    );
    assert_eq!(dec.table.len(), 1);
    assert_eq!(dec.table.size(), 55);

    //= references/rfc/rfc7541.txt#section-6.2.2
    //= type=test
    //# A literal header field without indexing representation results in
    //# appending a header field to the decoded header list without altering
    //# the dynamic table.
    // C.2.2: Literal Header Field without Indexing (:path: /sample/path)
    let mut dec = Decoder::default();
    let wire = decode_hex("040c 2f73 616d 706c 652f 7061 7468");
    assert_eq!(
        decode_all(&mut dec, &wire).unwrap(),
        vec![field(b":path", b"/sample/path")]
    );
    assert_eq!(dec.table.len(), 0);

    // C.2.3: Literal Header Field Never Indexed (password: secret)
    let mut dec = Decoder::default();
    let wire = decode_hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
    assert_eq!(
        decode_all(&mut dec, &wire).unwrap(),
        vec![DecodedField {
            name: bytes::Bytes::from_static(b"password"),
            value: bytes::Bytes::from_static(b"secret"),
            sensitive: true,
        }]
    );
    assert_eq!(dec.table.len(), 0);

    // C.2.4: Indexed Header Field (:method: GET)
    let mut dec = Decoder::default();
    let wire = decode_hex("82");
    assert_eq!(
        decode_all(&mut dec, &wire).unwrap(),
        vec![field(b":method", b"GET")]
    );
}

#[test]
fn rfc7541_appendix_c3_and_c4_requests_with_and_without_huffman() {
    //= references/rfc/rfc7541.txt#section-2.3.1
    //= type=test
    //# The static table consists of a predefined static list of header
    //# fields.  Its entries are defined in Appendix A.
    //
    //= references/rfc/rfc7541.txt#section-2.3.2
    //= type=test
    //# The dynamic table consists of a list of header fields maintained in
    //# first-in, first-out order.  The first and newest entry in a dynamic
    //# table is at the lowest index, and the oldest entry of a dynamic table
    //# is at the highest index.
    //
    //= references/rfc/rfc7541.txt#section-4.1
    //= type=test
    //# The size of an entry is the sum of its name's length in octets (as
    //# defined in Section 5.2), its value's length in octets, and 32.
    let expected = [
        vec![
            field(b":method", b"GET"),
            field(b":scheme", b"http"),
            field(b":path", b"/"),
            field(b":authority", b"www.example.com"),
        ],
        vec![
            field(b":method", b"GET"),
            field(b":scheme", b"http"),
            field(b":path", b"/"),
            field(b":authority", b"www.example.com"),
            field(b"cache-control", b"no-cache"),
        ],
        vec![
            field(b":method", b"GET"),
            field(b":scheme", b"https"),
            field(b":path", b"/index.html"),
            field(b":authority", b"www.example.com"),
            field(b"custom-key", b"custom-value"),
        ],
    ];

    // C.3 (without Huffman)
    let c3 = [
        "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        "8286 84be 5808 6e6f 2d63 6163 6865",
        "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
    ];
    let mut dec = Decoder::default();
    let mut enc = Encoder::default().with_huffman(false);
    for (hex, exp) in c3.iter().zip(&expected) {
        let wire = decode_hex(hex);
        assert_eq!(decode_all(&mut dec, &wire).unwrap(), *exp);
        let mut encoded = Vec::new();
        enc.begin_block(&mut encoded);
        for f in exp {
            enc.encode_field(&f.name, &f.value, Indexing::Incremental, &mut encoded);
        }
        assert_eq!(encoded, wire);
    }
    assert_eq!(dec.table.size(), 164);

    // C.4 (with Huffman)
    let c4 = [
        "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
        "8286 84be 5886 a8eb 1064 9cbf",
        "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
    ];
    let mut dec = Decoder::default();
    let mut enc = Encoder::default().with_huffman(true);
    for (hex, exp) in c4.iter().zip(&expected) {
        let wire = decode_hex(hex);
        assert_eq!(decode_all(&mut dec, &wire).unwrap(), *exp);
        let mut encoded = Vec::new();
        enc.begin_block(&mut encoded);
        for f in exp {
            enc.encode_field(&f.name, &f.value, Indexing::Incremental, &mut encoded);
        }
        assert_eq!(encoded, wire);
    }
    assert_eq!(dec.table.size(), 164);
}

#[test]
fn rfc7541_appendix_c5_and_c6_responses_with_eviction() {
    let expected = [
        vec![
            field(b":status", b"302"),
            field(b"cache-control", b"private"),
            field(b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            field(b"location", b"https://www.example.com"),
        ],
        vec![
            field(b":status", b"307"),
            field(b"cache-control", b"private"),
            field(b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            field(b"location", b"https://www.example.com"),
        ],
        vec![
            field(b":status", b"200"),
            field(b"cache-control", b"private"),
            field(b"date", b"Mon, 21 Oct 2013 20:13:22 GMT"),
            field(b"location", b"https://www.example.com"),
            field(b"content-encoding", b"gzip"),
            field(
                b"set-cookie",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ],
    ];

    // C.5 (max table size 256, no Huffman)
    let c5 = [
        "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        "4803 3330 37c1 c0bf",
        "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d 54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e 3d31",
    ];
    let mut dec = Decoder::new(256);
    for (hex, exp) in c5.iter().zip(&expected) {
        assert_eq!(decode_all(&mut dec, &decode_hex(hex)).unwrap(), *exp);
    }
    assert_eq!(dec.table.size(), 215);

    // C.6 (max table size 256, Huffman)
    let c6 = [
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        "4883 640e ffc1 c0bf",
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
    ];
    let mut dec = Decoder::new(256);
    for (hex, exp) in c6.iter().zip(&expected) {
        assert_eq!(decode_all(&mut dec, &decode_hex(hex)).unwrap(), *exp);
    }
    assert_eq!(dec.table.size(), 215);
}

#[test]
fn huffman_round_trips_all_256_bytes_and_rejects_invalid_padding_and_eos() {
    // Empty slice.
    assert_eq!(huffman::decode(b""), Ok(Vec::new()));

    // Every single byte 0..=255 individually and together.
    let all_bytes: Vec<u8> = (0..=255u8).collect();
    let mut enc = Vec::new();
    huffman::encode(&all_bytes, &mut enc);
    assert_eq!(enc.len(), huffman::encoded_len(&all_bytes));
    assert_eq!(huffman::decode(&enc), Ok(all_bytes));

    for byte in 0..=255u8 {
        enc.clear();
        huffman::encode(&[byte], &mut enc);
        assert_eq!(enc.len(), huffman::encoded_len(&[byte]));
        assert_eq!(huffman::decode(&enc), Ok(vec![byte]));
    }

    //= references/rfc/rfc7541.txt#section-5.2
    //= type=test
    //# Upon decoding, an incomplete code at the end of the encoded data is
    //# to be considered as padding and discarded.  A padding strictly longer
    //# than 7 bits MUST be treated as a decoding error.  A padding not
    //# corresponding to the most significant bits of the code for the EOS
    //# symbol MUST be treated as a decoding error.  A Huffman-encoded string
    //# literal containing the EOS symbol MUST be treated as a decoding
    //# error.

    // Padding strictly longer than 7 bits (single 0xff byte = 8 bits of 1s).
    assert_eq!(
        huffman::decode(&[0xff]),
        Err(HpackRejection::InvalidHuffman)
    );
    // Valid symbol '0' (00000, 5 bits) + 3 bits of 1s (0x07) followed by 8 more 1s (0xff):
    // Wait: 00000_111 11111111 -> after '0', 11 bits of 1s (> 7 bits).
    assert_eq!(
        huffman::decode(&[0x07, 0xff]),
        Err(HpackRejection::InvalidHuffman)
    );
    // Valid symbol '0' (00000) + non-EOS padding (000 -> 0x00, or 110 -> 0x06).
    assert_eq!(
        huffman::decode(&[0x00]),
        Err(HpackRejection::InvalidHuffman)
    );
    assert_eq!(
        huffman::decode(&[0x06]),
        Err(HpackRejection::InvalidHuffman)
    );
    //= references/rfc/rfc7541.txt#section-5.2
    //= type=test
    //# As the Huffman-encoded data doesn't always end at an octet boundary,
    //# some padding is inserted after it, up to the next octet boundary.  To
    //# prevent this padding from being misinterpreted as part of the string
    //# literal, the most significant bits of the code corresponding to the
    //# EOS (end-of-string) symbol are used.
    // Valid symbol '0' (00000) + exact 3-bit EOS padding (111 -> 0x07).
    assert_eq!(huffman::decode(&[0x07]), Ok(b"0".to_vec()));
    // Explicit EOS symbol (30 1-bits + 2 padding 1-bits = four 0xff bytes).
    assert_eq!(
        huffman::decode(&[0xff, 0xff, 0xff, 0xff]),
        Err(HpackRejection::InvalidHuffman)
    );
}

#[test]
fn dynamic_table_eviction_and_oversized_entry_semantics() {
    //= references/rfc/rfc7541.txt#section-4.3
    //= type=test
    //# Whenever the maximum size for the dynamic table is reduced, entries
    //# are evicted from the end of the dynamic table until the size of the
    //# dynamic table is less than or equal to the maximum size.
    //
    //= references/rfc/rfc7541.txt#section-4.4
    //= type=test
    //# Before a new entry is added to the dynamic table, entries are evicted
    //# from the end of the dynamic table until the size of the dynamic table
    //# is less than or equal to (maximum size - new entry size) or until the
    //# table is empty.
    //#
    //# If the size of the new entry is less than or equal to the maximum
    //# size, that entry is added to the table.  It is not an error to
    //# attempt to add an entry that is larger than the maximum size; an
    //# attempt to add an entry larger than the maximum size causes the table
    //# to be emptied of all existing entries and results in an empty table.
    let mut table = DynamicTable::new(100);
    table.insert(
        bytes::Bytes::from_static(b"a"),
        bytes::Bytes::from_static(b"1"),
    ); // 34
    table.insert(
        bytes::Bytes::from_static(b"b"),
        bytes::Bytes::from_static(b"2"),
    ); // 34 -> 68
    assert_eq!(table.len(), 2);
    assert_eq!(table.size(), 68);

    // Oversized entry (> 100) empties the table without error (RFC 7541 §4.4).
    table.insert(
        bytes::Bytes::from_static(b"huge"),
        bytes::Bytes::from(vec![b'x'; 80]),
    );
    assert_eq!(table.len(), 0);
    assert_eq!(table.size(), 0);
}

#[test]
fn decoder_enforces_index_bounds_and_table_size_update_rules() {
    let mut dec = Decoder::new(256);

    //= references/rfc/rfc7541.txt#section-6.1
    //= type=test
    //# The index value of 0 is not used.  It MUST be treated as a decoding
    //# error if found in an indexed header field representation.
    assert_eq!(
        decode_all(&mut dec, &[0x80]),
        Err(HpackRejection::InvalidIndex)
    );

    //= references/rfc/rfc7541.txt#section-2.3.3
    //= type=test
    //# Indices strictly greater than the sum of the lengths of both tables
    //# MUST be treated as a decoding error.
    assert_eq!(
        decode_all(&mut dec, &[0xbe]),
        Err(HpackRejection::InvalidIndex)
    );

    //= references/rfc/rfc7541.txt#section-6.3
    //= type=test
    //# The new maximum size MUST be lower than or equal to the limit
    //# determined by the protocol using HPACK.  A value that exceeds this
    //# limit MUST be treated as a decoding error.
    let mut over_limit = Vec::new();
    encode_integer(257, 5, 0x20, &mut over_limit);
    assert_eq!(
        decode_all(&mut dec, &over_limit),
        Err(HpackRejection::TableSizeUpdateExceedsLimit)
    );

    //= references/rfc/rfc7541.txt#section-4.2
    //= type=test
    //# A change in the maximum size of the dynamic table is signaled via a
    //# dynamic table size update (see Section 6.3).  This dynamic table size
    //# update MUST occur at the beginning of the first header block
    //# following the change to the dynamic table size.
    // Indexed :method: GET (0x82) followed by table size update to 0 (0x20).
    assert_eq!(
        decode_all(&mut dec, &[0x82, 0x20]),
        Err(HpackRejection::TableSizeUpdateAfterHeader)
    );
}

#[test]
fn encoder_emits_min_and_target_size_updates_and_preserves_sensitive_never_indexed() {
    //= references/rfc/rfc7541.txt#section-4.2
    //= type=test
    //# Multiple updates to the maximum table size can occur between the
    //# transmission of two header blocks.  In the case that this size is
    //# changed more than once in this interval, the smallest maximum table
    //# size that occurs in that interval MUST be signaled in a dynamic table
    //# size update.  The final maximum size is always signaled, resulting in
    //# at most two dynamic table size updates.
    //
    //= references/rfc/rfc7541.txt#section-6.2.3
    //= type=test
    //# A literal header field never indexed representation starts with the
    //# '0001' 4-bit pattern.
    //#
    //# When a header field is represented as a literal header field never
    //# indexed, it MUST always be encoded with this specific literal
    //# representation.  In particular, when a peer sends a header field that
    //# it received represented as a literal header field never indexed, it
    //# MUST use the same representation to forward this header field.
    let mut enc = Encoder::new(4096);
    let mut dec = Decoder::new(4096);

    // Shrink to 64 then raise to 256 before next block -> must emit 64 then 256.
    enc.update_max_table_size(64);
    enc.update_max_table_size(256);

    let mut wire = Vec::new();
    enc.begin_block(&mut wire);
    enc.encode_field(
        b"authorization",
        b"Bearer top-secret",
        Indexing::NeverIndexed,
        &mut wire,
    );
    enc.encode_field(b"x-trace", b"abc", Indexing::Incremental, &mut wire);

    let fields = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(fields.len(), 2);
    assert!(fields[0].sensitive);
    assert_eq!(fields[0].name.as_ref(), b"authorization");
    assert_eq!(fields[0].value.as_ref(), b"Bearer top-secret");
    assert!(!fields[1].sensitive);
    // Sensitive header was never inserted; only x-trace was inserted.
    assert_eq!(dec.table.len(), 1);
    assert_eq!(dec.table.max_size(), 256);
}

#[test]
fn header_list_too_large_keeps_dynamic_table_synchronized() {
    let mut enc = Encoder::new(4096);
    let mut dec = Decoder::new(4096);

    // Block 1 inserts two headers totaling > 100 bytes; limit is 80.
    let mut block1 = Vec::new();
    enc.begin_block(&mut block1);
    enc.encode_field(b"x-one", b"1111111111", Indexing::Incremental, &mut block1);
    enc.encode_field(b"x-two", b"2222222222", Indexing::Incremental, &mut block1);

    let mut collected = Vec::new();
    let res = dec.decode(&block1, 80, |f| collected.push(f));
    assert_eq!(res, Err(HpackRejection::HeaderListTooLarge));

    // Block 2 references the second entry inserted by Block 1 -> must still decode!
    let mut block2 = Vec::new();
    enc.begin_block(&mut block2);
    enc.encode_field(b"x-two", b"2222222222", Indexing::Incremental, &mut block2);
    let fields = decode_all(&mut dec, &block2).unwrap();
    assert_eq!(fields, vec![field(b"x-two", b"2222222222")]);
}

#[test]
fn encoder_caps_active_dynamic_table_size_against_hostile_settings() {
    let mut enc = Encoder::default();
    let mut dec = Decoder::new(super::MAX_ENCODER_TABLE_SIZE);

    // Hostile peer advertises u32::MAX (4 GiB) SETTINGS_HEADER_TABLE_SIZE.
    enc.update_max_table_size(u32::MAX as usize);
    assert_eq!(enc.table.max_size(), super::MAX_ENCODER_TABLE_SIZE);

    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_field(b"x-hostile", b"ok", Indexing::Incremental, &mut block);

    let fields = decode_all(&mut dec, &block).unwrap();
    assert_eq!(fields, vec![field(b"x-hostile", b"ok")]);
    assert_eq!(dec.table.max_size(), super::MAX_ENCODER_TABLE_SIZE);
}

#[test]
fn huffman_runtime_table_builder_and_hi_nibble_eos_rejection() {
    huffman::verify_runtime_table_matches_static();

    // 6-bit space (' ', 0x14 = 010100) followed by 30 '1' bits (EOS):
    // 010100_11 (0x53), 0xff, 0xff, 0xff, 0xf0 -> EOS completes in the HIGH nibble of byte 4.
    assert_eq!(
        huffman::decode(&[0x53, 0xff, 0xff, 0xff, 0xf0]),
        Err(HpackRejection::InvalidHuffman)
    );
}

#[test]
fn static_table_and_hpack_edge_branches() {
    use super::static_table::{self, StaticMatch};

    // Exercise every static_table::find arm (fast-path and fallback scan).
    assert_eq!(
        static_table::find(b":authority", b""),
        Some(StaticMatch::Exact(1))
    );
    assert_eq!(
        static_table::find(b":scheme", b"ws"),
        Some(StaticMatch::NameOnly(6))
    );
    for (status, idx) in [
        (&b"200"[..], 8),
        (b"204", 9),
        (b"206", 10),
        (b"304", 11),
        (b"400", 12),
        (b"404", 13),
        (b"500", 14),
    ] {
        assert_eq!(
            static_table::find(b":status", status),
            Some(StaticMatch::Exact(idx))
        );
    }
    assert_eq!(
        static_table::find(b":status", b"418"),
        Some(StaticMatch::NameOnly(8))
    );
    assert_eq!(
        static_table::find(b"accept-encoding", b"gzip, deflate"),
        Some(StaticMatch::Exact(16))
    );
    assert_eq!(
        static_table::find(b"etag", b"\"v1\""),
        Some(StaticMatch::NameOnly(34))
    );

    // Encoder no-op table size update, dynamic name-only match, and NeverIndexed dynamic name match.
    let mut enc = Encoder::new(4096);
    enc.update_max_table_size(4096); // no-op when equal and no pending update
    let mut wire = Vec::new();
    enc.begin_block(&mut wire);
    enc.encode_field(b"x-dyn-name", b"val-1", Indexing::Incremental, &mut wire);
    enc.encode_field(b"x-dyn-name", b"val-2", Indexing::Incremental, &mut wire);
    enc.encode_field(b"x-dyn-name", b"secret", Indexing::NeverIndexed, &mut wire);

    let mut dec = Decoder::new(4096);
    let fields = decode_all(&mut dec, &wire).unwrap();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[1], field(b"x-dyn-name", b"val-2"));
    assert!(fields[2].sensitive);
    assert_eq!(fields[2].name.as_ref(), b"x-dyn-name");
    assert_eq!(fields[2].value.as_ref(), b"secret");

    // Decoder::set_max_allowed_table_size shrinks dynamic table cleanly and
    // evicts entries so referencing an evicted dynamic name index fails.
    dec.set_max_allowed_table_size(64);
    assert!(dec.table.size() <= 64);
    assert_eq!(
        decode_all(&mut dec, &[0x7f, 0x00, 0x01, b'v']),
        Err(HpackRejection::InvalidIndex)
    );

    // TooManyTableSizeUpdates (> 32 consecutive size updates).
    let updates = vec![0x20u8; 33];
    assert_eq!(
        decode_all(&mut dec, &updates),
        Err(HpackRejection::TooManyTableSizeUpdates)
    );

    // Truncated string literal -> UnexpectedEof.
    assert_eq!(
        decode_all(&mut dec, &[0x00, 0x05, b'a', b'b']),
        Err(HpackRejection::UnexpectedEof)
    );

    // HeaderListTooLarge via indexed headers and without-indexing literals (with trailing fields skipped).
    let mut dec2 = Decoder::new(4096);
    let mut idx_block = Vec::new();
    // Two indexed `:method: GET` entries (each 32 + 7 + 3 = 42 bytes -> 84 > 50).
    idx_block.extend_from_slice(&[0x82, 0x82, 0x82]);
    let mut out = Vec::new();
    assert_eq!(
        dec2.decode(&idx_block, 50, |f| out.push(f)),
        Err(HpackRejection::HeaderListTooLarge)
    );
    assert_eq!(out.len(), 1);

    // Without-indexing literal exceeding max_header_list_size followed by another without-indexing literal.
    let mut enc2 = Encoder::new(4096);
    let mut lit_block = Vec::new();
    enc2.begin_block(&mut lit_block);
    enc2.encode_field(b"x-a", b"1234567890", Indexing::Without, &mut lit_block);
    enc2.encode_field(b"x-b", b"1234567890", Indexing::Without, &mut lit_block);
    enc2.encode_field(b"x-c", b"1234567890", Indexing::Without, &mut lit_block);
    out.clear();
    assert_eq!(
        dec2.decode(&lit_block, 50, |f| out.push(f)),
        Err(HpackRejection::HeaderListTooLarge)
    );
    assert_eq!(out.len(), 1);
}

#[test]
fn static_table_find_and_find_name_match_reference_table() {
    for idx in 1..=STATIC_TABLE_LEN {
        let (name, val) = static_table::get(idx).expect("valid static index");
        let first_idx_for_name = (1..=STATIC_TABLE_LEN)
            .find(|&i| static_table::get(i).unwrap().0 == name)
            .unwrap();
        assert_eq!(
            static_table::find(name, val),
            Some(StaticMatch::Exact(idx)),
            "exact match mismatch for static index {idx}"
        );
        assert_eq!(
            static_table::find(name, b"__non_matching_static_value__"),
            Some(StaticMatch::NameOnly(first_idx_for_name)),
            "name-only match mismatch for static index {idx}"
        );
        assert_eq!(
            static_table::find_name(name),
            Some(first_idx_for_name),
            "find_name mismatch for static index {idx}"
        );
    }
    assert_eq!(static_table::find(b"x-not-in-static-table", b"v"), None);
    assert_eq!(static_table::find_name(b"x-not-in-static-table"), None);
}

#[test]
fn indexed_dynamic_table_matches_linear_scan_across_evictions_and_rebuilds() {
    let mut indexed = DynamicTable::new_indexed(256);
    let mut reference = DynamicTable::new(256);
    let mut rng: u64 = 0x5eed_cafe_1234_5678;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let names: [&[u8]; 10] = [
        b"x-a",
        b"x-b",
        b"x-tenant",
        b"x-trace",
        b"content-type",
        b"cache-control",
        b"x-dup",
        b"x-long-header-name-0123456789",
        b"accept",
        b"x-rare",
    ];
    let values: [&[u8]; 8] = [
        b"",
        b"v1",
        b"v2",
        b"application/json",
        b"public, max-age=60",
        b"val-shared",
        b"0123456789abcdef0123456789abcdef",
        b"long-value-to-trigger-frequent-evictions-0123456789abcdefghijklmnopqrstuvwxyz",
    ];

    let steps = if cfg!(miri) { 24 } else { 2_000 };
    for step in 0..steps {
        let op = next_u64() % 10;
        match op {
            0..=5 => {
                let n = names[(next_u64() as usize) % names.len()];
                let v = values[(next_u64() as usize) % values.len()];
                indexed.insert(Bytes::from_static(n), Bytes::from_static(v));
                reference.insert(Bytes::from_static(n), Bytes::from_static(v));
            }
            6 => {
                // Oversized entry triggers complete table clear (RFC 7541 §4.4).
                let huge = vec![b'z'; indexed.max_size() + 64];
                indexed.insert(Bytes::from_static(b"x-huge"), Bytes::from(huge.clone()));
                reference.insert(Bytes::from_static(b"x-huge"), Bytes::from(huge));
            }
            7 => {
                let sizes = [0usize, 64, 128, 256, 512, 2048, 4096];
                let new_max = sizes[(next_u64() as usize) % sizes.len()];
                indexed.set_max_size(new_max);
                reference.set_max_size(new_max);
            }
            _ => {
                // Insert unique values to force hash table load-factor rebuilds.
                let n = names[(next_u64() as usize) % names.len()];
                let v = format!("unique-val-{step}");
                indexed.insert(Bytes::from_static(n), Bytes::copy_from_slice(v.as_bytes()));
                reference.insert(Bytes::from_static(n), Bytes::copy_from_slice(v.as_bytes()));
            }
        }

        assert_eq!(indexed.len(), reference.len(), "step {step}");
        assert_eq!(indexed.size(), reference.size(), "step {step}");
        assert_eq!(indexed.max_size(), reference.max_size(), "step {step}");

        for i in 0..=reference.len() {
            assert_eq!(indexed.get(i), reference.get(i), "step {step} idx {i}");
        }
        for &n in &names {
            assert_eq!(
                indexed.find_name(n),
                reference.find_name(n),
                "step {step} find_name {:?}",
                std::str::from_utf8(n)
            );
            for &v in &values {
                assert_eq!(
                    indexed.find(n, v),
                    reference.find(n, v),
                    "step {step} find {:?}={:?}",
                    std::str::from_utf8(n),
                    std::str::from_utf8(v)
                );
            }
        }
        assert_eq!(indexed.find(b"x-missing", b"none"), None);
        assert_eq!(indexed.find_name(b"x-missing"), None);
    }
}

//= references/rfc/rfc7541.txt#section-2.3.2
//= type=test
//# The dynamic table can contain duplicate entries (i.e., entries with
//# the same name and same value).  Therefore, duplicate entries MUST NOT
//# be treated as an error by a decoder.
#[test]
fn decoder_accepts_duplicate_dynamic_table_entries() {
    // Two literal-with-incremental-indexing representations for the identical
    // header `x-dup: same`, followed by indexed lookups of both table slots
    // (62 = newest duplicate, 63 = older duplicate).
    let wire = [
        0x40,
        5,
        b'x',
        b'-',
        b'd',
        b'u',
        b'p',
        4,
        b's',
        b'a',
        b'm',
        b'e',
        0x40,
        5,
        b'x',
        b'-',
        b'd',
        b'u',
        b'p',
        4,
        b's',
        b'a',
        b'm',
        b'e',
        0x80 | 62,
        0x80 | 63,
    ];
    let mut dec = Decoder::default();
    let decoded = decode_all(&mut dec, &wire).expect("duplicate entries must decode cleanly");
    assert_eq!(
        decoded,
        vec![
            field(b"x-dup", b"same"),
            field(b"x-dup", b"same"),
            field(b"x-dup", b"same"),
            field(b"x-dup", b"same"),
        ]
    );
    assert_eq!(dec.table.len(), 2);
}

#[test]
fn huffman_batch_encode_bit_boundaries_and_scratch_reuse_shrink() {
    // Exercise 32-bit batch flush boundaries across 30-bit symbols (0x0a, 0x0d,
    // 0x16, 0xff) mixed with short 5..8-bit ASCII symbols, verifying exact
    // length parity with `encoded_len` and lossless round-trip via `decode_into`.
    let mut patterns: Vec<Vec<u8>> = vec![
        vec![0xff],
        vec![0xff, 0xff],
        vec![0xff, 0xff, 0xff, 0xff],
        vec![b'a', 0xff, b'0', 0x0a, b'e', 0xfe, 0x00, 0x1f],
        (0u8..=255).collect(),
        (0u8..=255).rev().collect(),
    ];
    // Prefix 0..7 five-bit `'0'` symbols before a 30-bit symbol to hit every
    // possible accumulator bit offset (0..31) right across the 32-bit flush.
    for prefix_len in 0..8 {
        let mut p = vec![b'0'; prefix_len];
        p.extend_from_slice(&[0xff, 0x0a, b'a', 0xfe, b'e']);
        patterns.push(p);
    }

    let mut scratch = Vec::new();
    for pat in &patterns {
        let mut encoded = Vec::new();
        huffman::encode(pat, &mut encoded);
        assert_eq!(encoded.len(), huffman::encoded_len(pat));
        huffman::decode_into(&encoded, &mut scratch).expect("valid huffman");
        assert_eq!(scratch.as_slice(), pat.as_slice());
    }

    // Decoding a >16 KiB Huffman string grows `Decoder`'s reusable scratch
    // buffer and then shrinks it back on block completion. Keep the 20 KiB
    // Huffman bit-loop check on native runs so Miri stays fast.
    if !cfg!(miri) {
        let large_val = vec![b'a'; 20 * 1024];
        let mut enc = Encoder::new(4096);
        let mut wire = Vec::new();
        enc.begin_block(&mut wire);
        enc.encode_field(b"x-big", &large_val, Indexing::Without, &mut wire);
        let mut dec = Decoder::new(4096);
        let decoded = decode_all(&mut dec, &wire).expect("large huffman block");
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].value.as_ref(), large_val.as_slice());
        assert_eq!(
            dec.huffman_scratch.capacity(),
            0,
            "oversized Huffman scratch must shrink back after block decode"
        );
    }
}

#[test]
fn dynamic_table_find_exact_and_decoder_cache_sync_on_malformed_and_trailers() {
    // `DynamicTable::find_exact` distinguishes exact value match from name-only entry.
    let mut tbl = DynamicTable::new_indexed(4096);
    tbl.insert(
        Bytes::from_static(b"content-type"),
        Bytes::from_static(b"application/json"),
    );
    tbl.insert(
        Bytes::from_static(b"x-custom"),
        Bytes::from_static(b"alpha"),
    );
    assert_eq!(
        tbl.find_exact(b"content-type", b"application/json"),
        Some(1)
    );
    assert_eq!(tbl.find_exact(b"content-type", b"text/plain"), None);
    assert_eq!(tbl.find_exact(b"x-custom", b"alpha"), Some(0));
    assert_eq!(tbl.find_exact(b"x-custom", b"beta"), None);

    // Also exercise empty `find_exact`, unindexed decoder table linear scan, and
    // pair-chain collision probing in an indexed table.
    let mut empty_tbl = DynamicTable::new(4096);
    assert_eq!(empty_tbl.find_exact(b"content-type", b"text/plain"), None);
    empty_tbl.insert(Bytes::from_static(b"x-k"), Bytes::from_static(b"v1"));
    assert_eq!(empty_tbl.find_exact(b"x-k", b"v1"), Some(0));
    assert_eq!(empty_tbl.find_exact(b"x-k", b"v2"), None);

    let mut indexed_tbl = DynamicTable::new_indexed(64 * 1024);
    for i in 0..40u32 {
        indexed_tbl.insert(
            Bytes::from(format!("x-h-{i}")),
            Bytes::from(format!("val-{i}")),
        );
    }
    for i in 0..40u32 {
        assert!(
            indexed_tbl
                .find_exact(format!("x-h-{i}").as_bytes(), format!("val-{i}").as_bytes())
                .is_some()
        );
    }

    // Populate decoder cache with valid response headers (including static-indexed
    // `accept-encoding: gzip, deflate`, `content-type`, `content-length`, `cookie`,
    // and allowed trailer `x-trace`), plus an uncached `:status: 201` and a
    // malformed header whose dynamic entry MUST stay synchronized.
    let mut enc = Encoder::new(4096);
    let mut dec = Decoder::new(4096);

    let mut block1 = Vec::new();
    enc.begin_block(&mut block1);
    enc.encode_field(b":status", b"201", Indexing::Incremental, &mut block1);
    enc.encode_field(
        b"accept-encoding",
        b"gzip, deflate",
        Indexing::Without,
        &mut block1,
    );
    enc.encode_field(
        b"content-type",
        b"application/json",
        Indexing::Incremental,
        &mut block1,
    );
    enc.encode_field(b"content-length", b"5", Indexing::Incremental, &mut block1);
    enc.encode_field(
        b"cookie",
        b"sid=abcdef0123456789012",
        Indexing::Incremental,
        &mut block1,
    );
    enc.encode_field(b"x-trace", b"req-1", Indexing::Incremental, &mut block1);

    let head1 = decode_response_headers(&mut dec, &block1, 8192, false, false)
        .expect("initial response headers must decode");
    assert_eq!(head1.status.as_u16(), 201);
    assert_eq!(head1.headers["accept-encoding"], "gzip, deflate");
    assert_eq!(head1.headers["content-type"], "application/json");
    assert_eq!(head1.headers["content-length"], "5");
    assert_eq!(head1.headers["cookie"], "sid=abcdef0123456789012");
    assert_eq!(head1.headers["x-trace"], "req-1");
    assert_eq!(
        dec.table.get(0),
        None,
        "cached dynamic entry returns None from raw DynamicTable::get"
    );

    // Re-sending the exact same fields hits `DecodedHeaderField::Cached` for
    // `content-type`, `content-length`, `cookie`, and `x-trace`, and
    // `DecodedHeaderField::DynamicRaw` for `:status`.
    let mut block2 = Vec::new();
    enc.begin_block(&mut block2);
    enc.encode_field(b":status", b"201", Indexing::Incremental, &mut block2);
    enc.encode_field(
        b"content-type",
        b"application/json",
        Indexing::Incremental,
        &mut block2,
    );
    enc.encode_field(b"content-length", b"5", Indexing::Incremental, &mut block2);
    enc.encode_field(
        b"cookie",
        b"sid=abcdef0123456789012",
        Indexing::Incremental,
        &mut block2,
    );
    enc.encode_field(b"x-trace", b"req-1", Indexing::Incremental, &mut block2);
    let head2 = decode_response_headers(&mut dec, &block2, 8192, false, false)
        .expect("cached dynamic response headers must decode identically");
    assert_eq!(head2.status.as_u16(), 201);
    assert_eq!(head2.headers["content-type"], "application/json");
    assert_eq!(head2.headers["content-length"], "5");
    assert_eq!(head2.headers["cookie"], "sid=abcdef0123456789012");
    assert_eq!(head2.headers["x-trace"], "req-1");

    // Raw `Decoder::decode` hitting `DynamicEntry::Cached` emits `DecodedField`.
    let mut raw_fields = Vec::new();
    dec.decode(&block2, 8192, |f| raw_fields.push(f)).unwrap();
    assert!(
        raw_fields
            .iter()
            .any(|f| f.name.as_ref() == b"x-trace" && f.value.as_ref() == b"req-1")
    );

    // Referencing cached `x-trace` inside trailers succeeds cleanly, while
    // referencing cached `content-type` or an invalid trailer name fails.
    let mut ok_trailer_block = Vec::new();
    enc.begin_block(&mut ok_trailer_block);
    enc.encode_field(
        b"x-trace",
        b"req-1",
        Indexing::Incremental,
        &mut ok_trailer_block,
    );
    let trailers = decode_response_trailers(&mut dec, &ok_trailer_block, 8192)
        .expect("cached allowed trailer must decode cleanly");
    assert_eq!(trailers["x-trace"], "req-1");

    let mut bad_trailer_block = Vec::new();
    enc.begin_block(&mut bad_trailer_block);
    enc.encode_field(
        b"content-type",
        b"application/json",
        Indexing::Incremental,
        &mut bad_trailer_block,
    );
    assert!(matches!(
        decode_response_trailers(&mut dec, &bad_trailer_block, 8192),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    let mut bad_trailer_name = Vec::new();
    enc.begin_block(&mut bad_trailer_name);
    enc.encode_field(
        b"bad trailer",
        b"v",
        Indexing::Without,
        &mut bad_trailer_name,
    );
    assert!(matches!(
        decode_response_trailers(&mut dec, &bad_trailer_name, 8192),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // A malformed literal incremental header (leading OWS in value) still
    // inserts into the dynamic table so subsequent blocks stay synchronized.
    let mut malformed_block = Vec::new();
    enc.begin_block(&mut malformed_block);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut malformed_block);
    enc.encode_field(
        b"x-bad-ows",
        b" leading",
        Indexing::Incremental,
        &mut malformed_block,
    );
    assert!(matches!(
        decode_response_headers(&mut dec, &malformed_block, 8192, false, false),
        Err(HeaderBlockRejection::Malformed(_))
    ));

    // Subsequent block referencing `x-bad-ows` by dynamic name index with a clean
    // value must decode cleanly without HPACK desync.
    let mut synced_block = Vec::new();
    enc.begin_block(&mut synced_block);
    enc.encode_field(b":status", b"200", Indexing::Without, &mut synced_block);
    enc.encode_field(b"x-bad-ows", b"clean", Indexing::Without, &mut synced_block);
    let synced = decode_response_headers(&mut dec, &synced_block, 8192, false, false)
        .expect("dynamic table must remain synchronized after malformed literal");
    assert_eq!(synced.headers["x-bad-ows"], "clean");

    // Incremental literal exceeding `max_header_list_size` and huge Huffman
    // literal header name (> 16 KiB on native runs) shrinking `name_scratch`.
    let huge_name = vec![b'a'; if cfg!(miri) { 256 } else { 20 * 1024 }];
    let mut huge_name_block = Vec::new();
    enc.begin_block(&mut huge_name_block);
    enc.encode_field(
        &huge_name,
        b"v",
        Indexing::Incremental,
        &mut huge_name_block,
    );
    assert!(matches!(
        dec.decode(&huge_name_block, 128, |_| {}),
        Err(HpackRejection::HeaderListTooLarge)
    ));
    assert!(
        dec.name_scratch.capacity() <= super::HUFFMAN_SCRATCH_SHRINK_THRESHOLD,
        "oversized name_scratch must shrink after decoding"
    );
}
