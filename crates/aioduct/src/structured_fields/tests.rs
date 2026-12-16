use base64::Engine as _;

use super::ast::{BareItem, ItemOrInnerList};
use super::*;

#[test]
fn selects_and_serializes_dictionary_members() {
    let input = "a=1, b=2;x=1;y=2, c=(a   b    c), d";

    assert_eq!(dictionary_member(input, "a").unwrap(), Some("1".to_owned()));
    assert_eq!(
        dictionary_member(input, "b").unwrap(),
        Some("2;x=1;y=2".to_owned())
    );
    assert_eq!(
        dictionary_member(input, "c").unwrap(),
        Some("(a b c)".to_owned())
    );
    assert_eq!(
        dictionary_member(input, "d").unwrap(),
        Some("?1".to_owned())
    );
}

#[test]
fn serializes_complete_structured_field_values() {
    assert_eq!(
        field_value(" a=1,    b=2;x=1;y=2,   c=(a   b   c), d ").unwrap(),
        "a=1, b=2;x=1;y=2, c=(a b c), d"
    );
    assert_eq!(
        field_value(" 1, 02.300, (a   b);q=01.200 ").unwrap(),
        "1, 2.3, (a b);q=1.2"
    );
    assert_eq!(
        field_value(" \"hello\\\"\";a=1;a=2 ").unwrap(),
        "\"hello\\\"\";a=2"
    );
}

//= references/rfc/rfc9651.txt#section-1.2
//= type=test
//# This document uses algorithms to specify parsing and serialization
//# behaviors.  When parsing from HTTP fields, implementations MUST have
//# behavior that is indistinguishable from following the algorithms.
//= references/rfc/rfc9651.txt#section-4.2
//= type=test
//# 1.  Convert input_bytes into an ASCII string input_string; if
//#     conversion fails, fail parsing.
//#
//# 2.  Discard any leading SP characters from input_string.
//#
//# 3.  If field_type is "list", let output be the result of running
//#     Parsing a List (Section 4.2.1) with input_string.
//#
//# 4.  If field_type is "dictionary", let output be the result of
//#     running Parsing a Dictionary (Section 4.2.2) with input_string.
//#
//# 5.  If field_type is "item", let output be the result of running
//#     Parsing an Item (Section 4.2.3) with input_string.
//#
//# 6.  Discard any leading SP characters from input_string.
//#
//# 7.  If input_string is not empty, fail parsing.
//#
//# 8.  Otherwise, return output.
#[test]
fn enforces_top_level_ascii_whitespace_empty_and_trailing_rules() {
    // Empty and SP-only inputs produce empty Dictionary / List, but fail Item.
    assert_eq!(parse_dictionary_field("").unwrap().serialize(), "");
    assert_eq!(parse_dictionary_field("   ").unwrap().serialize(), "");
    assert_eq!(parse_list_field("").unwrap().serialize(), "");
    assert_eq!(parse_list_field("   ").unwrap().serialize(), "");
    assert!(parse_item_field("").is_err());
    assert!(parse_item_field("   ").is_err());

    // Leading/trailing SP is allowed on all three top-level types.
    assert_eq!(parse_item_field("  42  ").unwrap().serialize(), "42");
    assert_eq!(parse_list_field("  1, 2  ").unwrap().serialize(), "1, 2");
    assert_eq!(
        parse_dictionary_field("  a=1, b=2  ").unwrap().serialize(),
        "a=1, b=2"
    );

    // Leading HTAB is rejected (Section 4.2 step 2 discards SP only, not OWS).
    assert!(parse_dictionary_field("\ta=1").is_err());
    assert!(parse_list_field("\t1").is_err());
    assert!(parse_item_field("\t1").is_err());
    assert!(parse_dictionary_field("\t").is_err());
    assert!(parse_list_field("\t").is_err());

    // Trailing HTAB is consumed by OWS in List/Dictionary (§4.2.1/§4.2.2) but rejected on Item.
    assert_eq!(parse_dictionary_field("a=1\t").unwrap().serialize(), "a=1");
    assert_eq!(parse_list_field("1\t").unwrap().serialize(), "1");
    assert!(parse_item_field("1\t").is_err());

    // Non-ASCII bytes and trailing junk are rejected across all top-level types.
    assert!(parse_dictionary_field("a=\"caf\u{e9}\"").is_err());
    assert!(parse_list_field("a, \"caf\u{e9}\"").is_err());
    assert!(parse_item_field("\"caf\u{e9}\"").is_err());
    assert!(parse_item_field("1, 2").is_err());
    assert!(parse_item_field("1 trailing").is_err());
    assert!(parse_list_field("1, ").is_err());
    assert!(parse_list_field(", 1").is_err());
    assert!(parse_list_field("1,,2").is_err());
    assert!(parse_dictionary_field("a=1, ").is_err());
    assert!(parse_dictionary_field(", a=1").is_err());
    assert!(parse_dictionary_field("a=1,,b=2").is_err());
    assert!(parse_dictionary_field("a=1 b=2").is_err());

    // OWS (SP and HTAB) is allowed around List and Dictionary commas.
    assert_eq!(
        parse_list_field("1\t,\t2 \t , \t 3").unwrap().serialize(),
        "1, 2, 3"
    );
    assert_eq!(
        parse_dictionary_field("a=1\t,\tb=2").unwrap().serialize(),
        "a=1, b=2"
    );
}

//= references/rfc/rfc9651.txt#section-3.2
//= type=test
//# Implementations MUST provide access to Dictionaries both by index and
//# by key.
//= references/rfc/rfc9651.txt#section-4.2.2
//= type=test
//# 4.   If dictionary already contains a key this_key (comparing
//#      character for character), overwrite its value with member.
//#
//# 5.   Otherwise, append key this_key with value member to
//#      dictionary.
#[test]
fn duplicate_dictionary_keys_keep_original_position_and_last_value() {
    let dict = parse_dictionary_field("a=1, b=2, a=3").unwrap();
    assert_eq!(dict.serialize(), "a=3, b=2");
    assert_eq!(dict.entries().len(), 2);
    assert_eq!(dict.entries()[0].0, "a");
    assert_eq!(dict.entries()[0].1.serialize(), "3");
    assert_eq!(dict.entries()[1].0, "b");
    assert_eq!(dict.entries()[1].1.serialize(), "2");
    assert_eq!(
        dict.member("a").map(ItemOrInnerList::serialize),
        Some("3".to_owned())
    );
    assert_eq!(
        dict.member("b").map(ItemOrInnerList::serialize),
        Some("2".to_owned())
    );
    assert!(dict.member("missing").is_none());
}

#[test]
fn dictionary_preserves_duplicate_entries_for_callers() {
    assert_eq!(
        dictionary("a=1, b=2, a=3").unwrap(),
        vec![
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "2".to_owned()),
            ("a".to_owned(), "3".to_owned()),
        ]
    );
}

#[test]
fn duplicate_keys_and_parameters_keep_last_value() {
    assert_eq!(
        dictionary_member("a=1, a=2", "a").unwrap(),
        Some("2".to_owned())
    );
    assert_eq!(
        dictionary_member("a=1;x=1;x=2", "a").unwrap(),
        Some("1;x=2".to_owned())
    );
}

//= references/rfc/rfc9651.txt#section-3.1.2
//= type=test
//# Implementations MUST provide access to Parameters both by index and
//# by key.
//= references/rfc/rfc9651.txt#section-4.2.3.2
//= type=test
//# 7.  If parameters already contains a key param_key (comparing
//#     character for character), overwrite its value with
//#     param_value.
//#
//# 8.  Otherwise, append key param_key with value param_value to
//#     parameters.
#[test]
fn duplicate_parameters_keep_original_position_and_last_value() {
    // RFC 9651 overwrites duplicate parameter values without moving the key.
    let item = parse_item_field("1;x=1;y=2;x=3").unwrap();
    assert_eq!(item.serialize(), "1;x=3;y=2");
    assert_eq!(item.parameters.entries().len(), 2);
    assert_eq!(item.parameters.entries()[0].0, "x");
    assert_eq!(
        item.parameters.entries()[0].1,
        BareItem::Integer("3".to_owned())
    );
    assert_eq!(item.parameters.entries()[1].0, "y");
    assert_eq!(
        item.parameters.entries()[1].1,
        BareItem::Integer("2".to_owned())
    );
    assert_eq!(
        item.parameters.get("x"),
        Some(&BareItem::Integer("3".to_owned()))
    );
    assert_eq!(
        item.parameters.get("y"),
        Some(&BareItem::Integer("2".to_owned()))
    );
    assert!(item.parameters.get("missing").is_none());
}

#[test]
fn enforces_inner_list_and_parameter_whitespace_and_key_grammar() {
    // Empty inner list and SP-only inner list with parameters.
    assert_eq!(
        parse_list_field("(), (   );a=1").unwrap().serialize(),
        "(), ();a=1"
    );
    // Item parameters and inner list parameters together.
    assert_eq!(
        parse_list_field("(  a;x=1; y=?1   b;z=?0  );outer;k=*foo_1-2.3")
            .unwrap()
            .serialize(),
        "(a;x=1;y b;z=?0);outer;k=*foo_1-2.3"
    );

    // Inner lists allow SP only (not HTAB), no nesting, must be closed.
    for invalid in [
        "(\ta)",
        "(a\tb)",
        "(a\t)",
        "(a, b)",
        "((a))",
        "(a",
        "(",
        "a; \tb=1",
        "a ;b=1",
        "a;b =1",
        "a;b= 1",
        "a;b=(1 2)",
        "a;B=1",
        "a;1b=1",
        "a;-b=1",
        "a;.b=1",
        "a;_b=1",
        "a;",
    ] {
        assert!(parse_list_field(invalid).is_err(), "{invalid:?}");
    }

    // Valid keys starting with lowercase alpha or `*` and allowed tail chars.
    assert_eq!(
        parse_dictionary_field("*a_0-9.*=1, z=2;*k.1_2-3")
            .unwrap()
            .serialize(),
        "*a_0-9.*=1, z=2;*k.1_2-3"
    );

    // Invalid dictionary keys and whitespace around `=`.
    for invalid in ["A=1", "1a=1", "-a=1", ".a=1", "_a=1", "a =1", "a= 1"] {
        assert!(parse_dictionary_field(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn canonicalizes_bare_items() {
    assert_eq!(
        dictionary_member("a=-000, b=01.230, c=:AQI:, d=@0001", "a").unwrap(),
        Some("0".to_owned())
    );
    assert_eq!(
        dictionary_member("a=-000, b=01.230, c=:AQI:, d=@0001", "b").unwrap(),
        Some("1.23".to_owned())
    );
    assert_eq!(
        dictionary_member("a=-000, b=01.230, c=:AQI:, d=@0001", "c").unwrap(),
        Some(":AQI=:".to_owned())
    );
    assert_eq!(
        dictionary_member("a=-000, b=01.230, c=:AQI:, d=@0001", "d").unwrap(),
        Some("@1".to_owned())
    );
}

//= references/rfc/rfc9651.txt#section-3.1.2
//= type=test
//# Parameters whose value is Boolean (see Section 3.3.6) true MUST omit
//# that value when serialized.
#[test]
fn canonicalizes_lists_items_inner_lists_and_parameters() {
    assert_eq!(
        field_value("  01;foo;bar=?0, 02.300, (  a;z=01 b   c;x;x=?0  );q=01.200  ").unwrap(),
        "1;foo;bar=?0, 2.3, (a;z=1 b c;x=?0);q=1.2"
    );
    assert_eq!(
        parse_item_field("1;a=?1;b=?0;c").unwrap().serialize(),
        "1;a;b=?0;c"
    );
    assert_eq!(
        field_value(r#" "hello\"";a=1;a=2 "#).unwrap(),
        r#""hello\"";a=2"#
    );
}

//= references/rfc/rfc9651.txt#section-3.2
//= type=test
//# Members whose value is Boolean (see Section 3.3.6) true MUST omit
//# that value when serialized.
#[test]
fn canonicalizes_dictionary_boolean_members_and_duplicates() {
    assert_eq!(
        field_value("a, b=?0, c=?1, a=?0, d;x;y=?0, e=?1;p=?1").unwrap(),
        "a=?0, b=?0, c, d;x;y=?0, e;p"
    );
    assert_eq!(
        dictionary("a, b=?0, a=?1").unwrap(),
        vec![
            ("a".to_owned(), "?1".to_owned()),
            ("b".to_owned(), "?0".to_owned()),
            ("a".to_owned(), "?1".to_owned()),
        ]
    );
    // Booleans only accept ?0 and ?1.
    assert_eq!(parse_item_field("?1").unwrap().serialize(), "?1");
    assert_eq!(parse_item_field("?0").unwrap().serialize(), "?0");
    for invalid in ["?", "?2", "?true", "? 1", "?10"] {
        assert!(parse_item_field(invalid).is_err(), "{invalid:?}");
    }
}

//= references/rfc/rfc9651.txt#section-3.3.1
//= type=test
//# Integers have a range of -999,999,999,999,999 to 999,999,999,999,999
//# inclusive (i.e., up to fifteen digits, signed), for IEEE 754
//# compatibility [IEEE754].
//= references/rfc/rfc9651.txt#section-3.3.2
//= type=test
//# Decimals are numbers with an integer and a fractional component.  The
//# integer component has at most 12 digits; the fractional component has
//# at most three digits.
#[test]
fn canonicalizes_number_boundaries() {
    assert_eq!(
        field_value(
            "a=999999999999999, b=-999999999999999, c=999999999999.999, d=-999999999999.999"
        )
        .unwrap(),
        "a=999999999999999, b=-999999999999999, c=999999999999.999, d=-999999999999.999"
    );
    assert_eq!(
        field_value(
            "a=000000000000000, b=-000000000000000, c=000000000000.010, d=-0.000, e=-0.001"
        )
        .unwrap(),
        "a=0, b=0, c=0.01, d=0.0, e=-0.001"
    );
}

#[test]
fn rejects_malformed_numbers() {
    for input in [
        "a=1000000000000000",
        "a=-1000000000000000",
        "a=0000000000000000",
        "a=1000000000000.0",
        "a=0000000000000.0",
        "a=1.",
        "a=.5",
        "a=-.5",
        "a=+1",
        "a=+1.0",
        "a=1.0000",
        "a=1.2.3",
        "a=-",
        "a=--1",
    ] {
        assert!(parse_dictionary_field(input).is_err(), "{input}");
    }
}

//= references/rfc/rfc9651.txt#section-3.3.3
//= type=test
//# Note that Strings only use DQUOTE as a delimiter; single quotes do
//# not delimit Strings.  Furthermore, only DQUOTE and "\" can be
//# escaped; other characters after "\" MUST cause parsing to fail.
#[test]
fn validates_strings_and_tokens() {
    assert_eq!(parse_item_field(r#""""#).unwrap().serialize(), r#""""#);
    assert_eq!(
        parse_item_field(r#""a\"b\\c ~""#).unwrap().serialize(),
        r#""a\"b\\c ~""#
    );

    for invalid_string in [
        "'single'",
        r#""\a""#,
        r#""\n""#,
        r#""\'""#,
        r#""\""#,
        "\"unterminated",
        "\"tab\there\"",
        "\"cr\rhere\"",
        "\"lf\nhere\"",
        "\"nul\0here\"",
        "\"del\x7fhere\"",
    ] {
        assert!(
            parse_item_field(invalid_string).is_err(),
            "{invalid_string:?}"
        );
    }

    // Tokens: first char ALPHA or `*`, subsequent tchar / `:` / `/`.
    assert_eq!(
        parse_item_field("*foo123/456:bar!#$%&'*+-.^_`|~")
            .unwrap()
            .serialize(),
        "*foo123/456:bar!#$%&'*+-.^_`|~"
    );
    for invalid_token in ["/foo", ":foo", "foo@bar", "foo=bar"] {
        assert!(
            parse_item_field(invalid_token).is_err(),
            "{invalid_token:?}"
        );
    }
}

//= references/rfc/rfc9651.txt#section-4.1.8
//= type=test
//# The encoded data is required to be padded with "=", as per [RFC4648],
//# Section 3.2.
//#
//# Likewise, encoded data SHOULD have pad bits set to zero, as per
//# [RFC4648], Section 3.5, unless it is not possible to do so due to
//# implementation constraints.
//= references/rfc/rfc9651.txt#section-4.2.7
//= type=test
//# Because some implementations of base64 do not allow rejection of
//# encoded data that is not properly "=" padded (see [RFC4648],
//# Section 3.2), parsers SHOULD NOT fail when "=" padding is not
//# present, unless they cannot be configured to do so.
//= references/rfc/rfc9651.txt#section-4.2.7
//= type=test
//# Because some implementations of base64 do not allow rejection of
//# encoded data that has non-zero pad bits (see [RFC4648], Section 3.5),
//# parsers SHOULD NOT fail when non-zero pad bits are present, unless
//# they cannot be configured to do so.
//= references/rfc/rfc9651.txt#section-4.2.10
//= type=test
//# 3.  If char is "%":
//#
//#     1.  Let octet_hex be the result of consuming two characters
//#         from input_string.  If there are not two characters, fail
//#         parsing.
//#
//#     2.  If octet_hex contains characters outside the range
//#         %x30-39 or %x61-66 (i.e., it is not in 0-9 or lowercase
//#         a-f), fail parsing.
//#
//#     3.  Let octet be the result of hex decoding octet_hex
//#         (Section 8 of [RFC4648]).
//#
//#     4.  Append octet to byte_array.
//#
//# 4.  If char is DQUOTE:
//#
//#     1.  Let unicode_sequence be the result of decoding byte_array
//#         as a UTF-8 string (Section 3 of [UTF8]).  Fail parsing if
//#         decoding fails.
//#
//#     2.  Return unicode_sequence.
#[test]
fn canonicalizes_byte_sequences_dates_and_display_strings() {
    // Empty, unpadded, partially padded, padded, and non-zero pad-bit base64 inputs.
    assert_eq!(
        field_value("a=::, b=:AQI:, c=:AQI=:, d=:AQ:, e=:AQ=:, f=:AB==:, g=:AQJ:").unwrap(),
        "a=::, b=:AQI=:, c=:AQI=:, d=:AQ==:, e=:AQ==:, f=:AA==:, g=:AQI=:"
    );
    // RFC 9651 / HTTPWG binary vector with non-zero trailing pad bits (`h` vs `g`).
    assert_eq!(
        parse_item_field(":cHJldGVuZCB0aGlzIGlzIGJpbmFyeSBjb250ZW50Lh==:")
            .unwrap()
            .serialize(),
        ":cHJldGVuZCB0aGlzIGlzIGJpbmFyeSBjb250ZW50Lg==:"
    );
    assert_eq!(field_value("a=@000001, b=@-0").unwrap(), "a=@1, b=@0");
    assert_eq!(
        field_value(r#"a=%"hello%20%22%25", b=%"caf%c3%a9", c=%"\%00%1f%7f""#).unwrap(),
        r#"a=%"hello %22%25", b=%"caf%c3%a9", c=%"\%00%1f%7f""#
    );
}

//= references/rfc/rfc9651.txt#section-4.2.7
//= type=test
//# This specification does not relax the requirements in Sections 3.1
//# and 3.3 of [RFC4648]; therefore, parsers MUST fail on characters
//# outside the base64 alphabet and on line feeds in encoded data.
#[test]
fn rejects_malformed_byte_sequences_dates_and_display_strings() {
    for input in [
        "a=:AQI",
        "a=:AQI!:",
        "a=:AQ I=:",
        "a=:AQI\n=:",
        "a=:AQI\r=:",
        "a=:AQ-I:",
        "a=:AQ_I:",
        "a=:A:",
        "a=:A=:",
        "a=:A===:",
        "a=:==:",
        "a=:====:",
        "a=:AQ===:",
        "a=:AAAA=:",
        "a=:AQ==AQ==:",
        "a=@1.0",
        "a=@",
        "a=@1000000000000000",
        r#"a=%"bad%C3%A9""#,
        r#"a=%"bad%ff""#,
        r#"a=%"bad%g0""#,
        r#"a=%"bad%c""#,
        r#"a=%"bad%ed%a0%80""#,
        r#"a=%"bad%c0%af""#,
        "a=%\"bad\t\"",
        "a=%\"bad\u{7f}\"",
        "a=%unquoted",
    ] {
        assert!(parse_dictionary_field(input).is_err(), "{input}");
    }
}

//= references/rfc/rfc9651.txt#section-3.1
//= type=test
//# Parsers MUST support Lists containing at least 1024 members.
//= references/rfc/rfc9651.txt#section-3.1.1
//= type=test
//# Parsers MUST support Inner Lists containing at least 256 members.
//= references/rfc/rfc9651.txt#section-3.1.2
//= type=test
//# Parsers MUST support at least 256 parameters on an Item or Inner
//# List, and support parameter keys with at least 64 characters.
//= references/rfc/rfc9651.txt#section-3.2
//= type=test
//# Parsers MUST support Dictionaries containing at least 1024 key/value
//# pairs and keys with at least 64 characters.
//= references/rfc/rfc9651.txt#section-3.3.3
//= type=test
//# Parsers MUST support Strings (after any decoding) with at least 1024
//# characters.
//= references/rfc/rfc9651.txt#section-3.3.4
//= type=test
//# Parsers MUST support Tokens with at least 512 characters.
//= references/rfc/rfc9651.txt#section-3.3.5
//= type=test
//# Parsers MUST support Byte Sequences with at least 16384 octets after
//# decoding.
//= references/rfc/rfc9651.txt#section-3.3.7
//= type=test
//# Parsers MUST support Dates whose values include all days in years 1
//# to 9999 (i.e., -62,135,596,800 to 253,402,214,400 delta seconds from
//# 1970-01-01T00:00:00Z).
#[test]
fn supports_rfc9651_minimum_structure_limits_and_date_range() {
    // 1024-member List.
    let list_input = (0..1024)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let list = parse_list_field(&list_input).unwrap();
    assert_eq!(list.members.len(), 1024);

    // 256-member Inner List.
    let inner_input = format!(
        "({})",
        (0..256)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let inner_list = parse_list_field(&inner_input).unwrap();
    assert_eq!(inner_list.members.len(), 1);
    match &inner_list.members[0] {
        ItemOrInnerList::InnerList(inner) => assert_eq!(inner.items.len(), 256),
        ItemOrInnerList::Item(_) => panic!("expected inner list"),
    }

    // 256 parameters with 64-character keys.
    let mut params_input = String::from("1");
    for i in 0..256 {
        let key = format!("p{i:063}");
        assert_eq!(key.len(), 64);
        params_input.push(';');
        params_input.push_str(&key);
        params_input.push('=');
        params_input.push_str(&i.to_string());
    }
    let parameterized_item = parse_item_field(&params_input).unwrap();
    assert_eq!(parameterized_item.parameters.entries().len(), 256);

    // 1024-entry Dictionary with 64-character keys.
    let dict_input = (0..1024)
        .map(|i| {
            let key = format!("k{i:063}");
            assert_eq!(key.len(), 64);
            format!("{key}={i}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    let dict = parse_dictionary_field(&dict_input).unwrap();
    assert_eq!(dict.entries().len(), 1024);

    // 1024-character String.
    let string_body = "a".repeat(1024);
    let parsed_string = parse_item_field(&format!("\"{string_body}\"")).unwrap();
    assert_eq!(parsed_string.bare_item, BareItem::String(string_body));

    // 512-character Token.
    let token_body = "t".repeat(512);
    let parsed_token = parse_item_field(&token_body).unwrap();
    assert_eq!(parsed_token.bare_item, BareItem::Token(token_body));

    // 16384-octet Byte Sequence.
    let raw_bytes = vec![0xab; 16384];
    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
    let parsed_bytes = parse_item_field(&format!(":{b64}:")).unwrap();
    assert_eq!(parsed_bytes.bare_item, BareItem::ByteSequence(raw_bytes));

    // Dates covering years 1 through 9999 inclusive.
    let min_date = parse_item_field("@-62135596800").unwrap();
    let max_date = parse_item_field("@253402214400").unwrap();
    assert_eq!(min_date.serialize(), "@-62135596800");
    assert_eq!(max_date.serialize(), "@253402214400");
}

#[test]
fn documents_current_top_level_inference_order() {
    assert_eq!(field_value("a=1").unwrap(), "a=1");
    assert_eq!(field_value("a;b=1").unwrap(), "a;b=1");
    assert_eq!(field_value("token/with:path").unwrap(), "token/with:path");
}
