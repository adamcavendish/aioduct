use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};

use super::StructuredFieldRejection;
use super::ast::{
    BareItem, Dictionary, InnerList, Item, ItemOrInnerList, List, Parameters, StructuredFieldType,
    StructuredFieldValue, serialize_decimal, serialize_dictionary_member, serialize_integer,
};

// RFC 9651 §4.2.7: parsers SHOULD NOT fail when non-zero base64 pad bits are
// present; padding is synthesized before decoding, so canonical padding mode
// rejects invalid lengths or excess `=` while accepting non-zero pad bits.
const BYTE_SEQUENCE_BASE64_DECODER: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

struct Number {
    bare_item: BareItem,
    is_decimal: bool,
}

//= references/rfc/rfc9651.txt#section-1.2
//# This document uses algorithms to specify parsing and serialization
//# behaviors.  When parsing from HTTP fields, implementations MUST have
//# behavior that is indistinguishable from following the algorithms.
//= references/rfc/rfc9651.txt#section-4.2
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
pub(crate) fn parse_field_value(
    input: &str,
    field_type: StructuredFieldType,
) -> Result<StructuredFieldValue, StructuredFieldRejection> {
    match field_type {
        StructuredFieldType::Dictionary => {
            parse_dictionary_field(input).map(StructuredFieldValue::Dictionary)
        }
        StructuredFieldType::List => parse_list_field(input).map(StructuredFieldValue::List),
        StructuredFieldType::Item => parse_item_field(input).map(StructuredFieldValue::Item),
    }
}

pub(crate) fn parse_dictionary_field(input: &str) -> Result<Dictionary, StructuredFieldRejection> {
    if !input.is_ascii() {
        return Err(StructuredFieldRejection::Parse);
    }

    Parser::new(input).parse_complete(|parser| parser.parse_dictionary_field())
}

pub(crate) fn parse_list_field(input: &str) -> Result<List, StructuredFieldRejection> {
    if !input.is_ascii() {
        return Err(StructuredFieldRejection::Parse);
    }

    Parser::new(input).parse_complete(|parser| parser.parse_list_field())
}

pub(crate) fn parse_item_field(input: &str) -> Result<Item, StructuredFieldRejection> {
    if !input.is_ascii() {
        return Err(StructuredFieldRejection::Parse);
    }

    Parser::new(input).parse_complete(|parser| parser.parse_item())
}

#[cfg(test)]
pub(crate) fn dictionary_member(
    input: &str,
    key: &str,
) -> Result<Option<String>, StructuredFieldRejection> {
    if !input.is_ascii() {
        return Err(StructuredFieldRejection::Parse);
    }

    let mut parser = Parser::new(input);
    parser.discard_sp();
    let member = parser.parse_dictionary(key)?;
    parser.discard_sp();
    if !parser.is_empty() {
        return Err(StructuredFieldRejection::Parse);
    }
    Ok(member)
}

#[cfg(test)]
pub(crate) fn field_value(input: &str) -> Result<String, StructuredFieldRejection> {
    parse_field_value(input, StructuredFieldType::Dictionary)
        .or_else(|_| parse_field_value(input, StructuredFieldType::List))
        .or_else(|_| parse_field_value(input, StructuredFieldType::Item))
        .map(|value| value.serialize())
}

pub(crate) fn dictionary(input: &str) -> Result<Vec<(String, String)>, StructuredFieldRejection> {
    if !input.is_ascii() {
        return Err(StructuredFieldRejection::Parse);
    }

    Parser::new(input)
        .parse_complete(|parser| parser.parse_dictionary_entries())
        .map(|entries| {
            entries
                .into_iter()
                .map(|(key, member)| (key, member.serialize()))
                .collect()
        })
}

pub(crate) fn serialize_dictionary(entries: &[(String, String)]) -> String {
    let mut out = String::new();
    for (index, (key, member)) in entries.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        out.push_str(&serialize_dictionary_member(key, member));
    }
    out
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input: input.as_bytes(),
            pos: 0,
        }
    }

    #[cfg(test)]
    fn parse_dictionary(
        &mut self,
        target_key: &str,
    ) -> Result<Option<String>, StructuredFieldRejection> {
        let mut selected = None;
        for (key, member) in self.parse_dictionary_entries()? {
            if key == target_key {
                selected = Some(member.serialize());
            }
        }
        Ok(selected)
    }

    //= references/rfc/rfc9651.txt#section-3.2
    //# Parsers MUST support Dictionaries containing at least 1024 key/value
    //# pairs and keys with at least 64 characters.
    //= references/rfc/rfc9651.txt#section-4.2.2
    //# 4.   If dictionary already contains a key this_key (comparing
    //#      character for character), overwrite its value with member.
    //#
    //# 5.   Otherwise, append key this_key with value member to
    //#      dictionary.
    fn parse_dictionary_field(&mut self) -> Result<Dictionary, StructuredFieldRejection> {
        let mut entries = Vec::<(String, ItemOrInnerList)>::new();
        for (key, member) in self.parse_dictionary_entries()? {
            replace_or_append(&mut entries, key, member);
        }
        Ok(Dictionary { entries })
    }

    fn parse_dictionary_entries(
        &mut self,
    ) -> Result<Vec<(String, ItemOrInnerList)>, StructuredFieldRejection> {
        let mut members = Vec::<(String, ItemOrInnerList)>::new();
        while !self.is_empty() {
            let key = self.parse_key()?;
            let member = if self.consume_if(b'=') {
                self.parse_item_or_inner_list()?
            } else {
                let parameters = self.parse_parameters()?;
                ItemOrInnerList::Item(Item {
                    bare_item: BareItem::Boolean(true),
                    parameters,
                })
            };

            members.push((key, member));

            self.discard_ows();
            if self.is_empty() {
                return Ok(members);
            }
            if !self.consume_if(b',') {
                return Err(StructuredFieldRejection::Parse);
            }
            self.discard_ows();
            if self.is_empty() {
                return Err(StructuredFieldRejection::Parse);
            }
        }
        Ok(members)
    }

    //= references/rfc/rfc9651.txt#section-3.1
    //# Parsers MUST support Lists containing at least 1024 members.
    fn parse_list_field(&mut self) -> Result<List, StructuredFieldRejection> {
        let mut members = Vec::new();
        while !self.is_empty() {
            members.push(self.parse_item_or_inner_list()?);
            self.discard_ows();
            if self.is_empty() {
                return Ok(List { members });
            }
            if !self.consume_if(b',') {
                return Err(StructuredFieldRejection::Parse);
            }
            self.discard_ows();
            if self.is_empty() {
                return Err(StructuredFieldRejection::Parse);
            }
        }
        Ok(List { members })
    }

    fn parse_item_or_inner_list(&mut self) -> Result<ItemOrInnerList, StructuredFieldRejection> {
        if self.peek() == Some(b'(') {
            self.parse_inner_list().map(ItemOrInnerList::InnerList)
        } else {
            self.parse_item().map(ItemOrInnerList::Item)
        }
    }

    //= references/rfc/rfc9651.txt#section-3.1.1
    //# Parsers MUST support Inner Lists containing at least 256 members.
    fn parse_inner_list(&mut self) -> Result<InnerList, StructuredFieldRejection> {
        if !self.consume_if(b'(') {
            return Err(StructuredFieldRejection::Parse);
        }

        let mut items = Vec::new();
        loop {
            self.discard_sp();
            match self.peek() {
                Some(b')') => {
                    self.consume();
                    let parameters = self.parse_parameters()?;
                    return Ok(InnerList { items, parameters });
                }
                Some(_) => {
                    items.push(self.parse_item()?);
                    if !matches!(self.peek(), Some(b' ' | b')')) {
                        return Err(StructuredFieldRejection::Parse);
                    }
                }
                None => return Err(StructuredFieldRejection::Parse),
            }
        }
    }

    fn parse_item(&mut self) -> Result<Item, StructuredFieldRejection> {
        let bare_item = self.parse_bare_item()?;
        let parameters = self.parse_parameters()?;
        Ok(Item {
            bare_item,
            parameters,
        })
    }

    //= references/rfc/rfc9651.txt#section-3.1.2
    //# Parsers MUST support at least 256 parameters on an Item or Inner
    //# List, and support parameter keys with at least 64 characters.
    //= references/rfc/rfc9651.txt#section-4.2.3.2
    //# 7.  If parameters already contains a key param_key (comparing
    //#     character for character), overwrite its value with
    //#     param_value.
    //#
    //# 8.  Otherwise, append key param_key with value param_value to
    //#     parameters.
    fn parse_parameters(&mut self) -> Result<Parameters, StructuredFieldRejection> {
        let mut entries = Vec::<(String, BareItem)>::new();
        while self.consume_if(b';') {
            self.discard_sp();
            let key = self.parse_key()?;
            let value = if self.consume_if(b'=') {
                self.parse_bare_item()?
            } else {
                BareItem::Boolean(true)
            };

            replace_or_append(&mut entries, key, value);
        }

        Ok(Parameters { entries })
    }

    fn parse_bare_item(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(|number| number.bare_item),
            Some(b'"') => self.parse_string(),
            Some(b'A'..=b'Z' | b'a'..=b'z' | b'*') => self.parse_token(),
            Some(b':') => self.parse_byte_sequence(),
            Some(b'?') => self.parse_boolean(),
            Some(b'@') => self.parse_date(),
            Some(b'%') => self.parse_display_string(),
            _ => Err(StructuredFieldRejection::Parse),
        }
    }

    fn parse_number(&mut self) -> Result<Number, StructuredFieldRejection> {
        let negative = self.consume_if(b'-');
        let integer_start = self.pos;
        if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return Err(StructuredFieldRejection::Parse);
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.consume();
        }
        let integer_digits = &self.input[integer_start..self.pos];

        if self.consume_if(b'.') {
            //= references/rfc/rfc9651.txt#section-3.3.2
            //# Decimals are numbers with an integer and a fractional component.  The
            //# integer component has at most 12 digits; the fractional component has
            //# at most three digits.
            if integer_digits.len() > 12 {
                return Err(StructuredFieldRejection::Parse);
            }

            let fraction_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.consume();
            }
            let fraction_digits = &self.input[fraction_start..self.pos];
            if fraction_digits.is_empty() || fraction_digits.len() > 3 {
                return Err(StructuredFieldRejection::Parse);
            }

            Ok(Number {
                bare_item: BareItem::Decimal(serialize_decimal(
                    negative,
                    integer_digits,
                    fraction_digits,
                )),
                is_decimal: true,
            })
        } else {
            //= references/rfc/rfc9651.txt#section-3.3.1
            //# Integers have a range of -999,999,999,999,999 to 999,999,999,999,999
            //# inclusive (i.e., up to fifteen digits, signed), for IEEE 754
            //# compatibility [IEEE754].
            if integer_digits.len() > 15 {
                return Err(StructuredFieldRejection::Parse);
            }

            Ok(Number {
                bare_item: BareItem::Integer(serialize_integer(negative, integer_digits)),
                is_decimal: false,
            })
        }
    }

    //= references/rfc/rfc9651.txt#section-3.3.3
    //# Note that Strings only use DQUOTE as a delimiter; single quotes do
    //# not delimit Strings.  Furthermore, only DQUOTE and "\" can be
    //# escaped; other characters after "\" MUST cause parsing to fail.
    //= references/rfc/rfc9651.txt#section-3.3.3
    //# Parsers MUST support Strings (after any decoding) with at least 1024
    //# characters.
    fn parse_string(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self.consume_if(b'"') {
            return Err(StructuredFieldRejection::Parse);
        }

        let mut out = String::new();
        loop {
            let Some(byte) = self.consume() else {
                return Err(StructuredFieldRejection::Parse);
            };
            match byte {
                b'\\' => {
                    let Some(next) = self.consume() else {
                        return Err(StructuredFieldRejection::Parse);
                    };
                    if !matches!(next, b'"' | b'\\') {
                        return Err(StructuredFieldRejection::Parse);
                    }
                    out.push(next as char);
                }
                b'"' => return Ok(BareItem::String(out)),
                0x00..=0x1f | 0x7f..=0xff => return Err(StructuredFieldRejection::Parse),
                _ => out.push(byte as char),
            }
        }
    }

    //= references/rfc/rfc9651.txt#section-3.3.4
    //# Parsers MUST support Tokens with at least 512 characters.
    fn parse_token(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self
            .peek()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'*')
        {
            return Err(StructuredFieldRejection::Parse);
        }

        let start = self.pos;
        self.consume();
        while self
            .peek()
            .is_some_and(|byte| is_tchar(byte) || matches!(byte, b':' | b'/'))
        {
            self.consume();
        }
        Ok(BareItem::Token(as_ascii_string(
            &self.input[start..self.pos],
        )))
    }

    //= references/rfc/rfc9651.txt#section-3.3.5
    //# Parsers MUST support Byte Sequences with at least 16384 octets after
    //# decoding.
    fn parse_byte_sequence(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self.consume_if(b':') {
            return Err(StructuredFieldRejection::Parse);
        }
        let start = self.pos;
        while !matches!(self.peek(), Some(b':') | None) {
            self.consume();
        }
        if !self.consume_if(b':') {
            return Err(StructuredFieldRejection::Parse);
        }

        let content = &self.input[start..self.pos - 1];
        //= references/rfc/rfc9651.txt#section-4.2.7
        //# This specification does not relax the requirements in Sections 3.1
        //# and 3.3 of [RFC4648]; therefore, parsers MUST fail on characters
        //# outside the base64 alphabet and on line feeds in encoded data.
        if content.iter().any(|byte| !is_base64_char(*byte)) {
            return Err(StructuredFieldRejection::Parse);
        }

        //= references/rfc/rfc9651.txt#section-4.2.7
        //# Because some implementations of base64 do not allow rejection of
        //# encoded data that is not properly "=" padded (see [RFC4648],
        //# Section 3.2), parsers SHOULD NOT fail when "=" padding is not
        //# present, unless they cannot be configured to do so.
        let mut padded = as_ascii_string(content);
        for _ in 0..((4 - padded.len() % 4) % 4) {
            padded.push('=');
        }
        //= references/rfc/rfc9651.txt#section-4.2.7
        //# Because some implementations of base64 do not allow rejection of
        //# encoded data that has non-zero pad bits (see [RFC4648], Section 3.5),
        //# parsers SHOULD NOT fail when non-zero pad bits are present, unless
        //# they cannot be configured to do so.
        let decoded = BYTE_SEQUENCE_BASE64_DECODER
            .decode(padded.as_bytes())
            .map_err(|_| StructuredFieldRejection::Parse)?;
        Ok(BareItem::ByteSequence(decoded))
    }

    fn parse_boolean(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self.consume_if(b'?') {
            return Err(StructuredFieldRejection::Parse);
        }
        match self.consume() {
            Some(b'1') => Ok(BareItem::Boolean(true)),
            Some(b'0') => Ok(BareItem::Boolean(false)),
            _ => Err(StructuredFieldRejection::Parse),
        }
    }

    //= references/rfc/rfc9651.txt#section-3.3.7
    //# Parsers MUST support Dates whose values include all days in years 1
    //# to 9999 (i.e., -62,135,596,800 to 253,402,214,400 delta seconds from
    //# 1970-01-01T00:00:00Z).
    fn parse_date(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self.consume_if(b'@') {
            return Err(StructuredFieldRejection::Parse);
        }
        let number = self.parse_number()?;
        if number.is_decimal {
            return Err(StructuredFieldRejection::Parse);
        }
        match number.bare_item {
            BareItem::Integer(value) => Ok(BareItem::Date(format!("@{value}"))),
            _ => Err(StructuredFieldRejection::Parse),
        }
    }

    //= references/rfc/rfc9651.txt#section-4.2.10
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
    fn parse_display_string(&mut self) -> Result<BareItem, StructuredFieldRejection> {
        if !self.consume_if(b'%') || !self.consume_if(b'"') {
            return Err(StructuredFieldRejection::Parse);
        }

        let mut bytes = Vec::new();
        loop {
            let Some(byte) = self.consume() else {
                return Err(StructuredFieldRejection::Parse);
            };
            if matches!(byte, 0x00..=0x1f | 0x7f..=0xff) {
                return Err(StructuredFieldRejection::Parse);
            }
            match byte {
                b'%' => {
                    let high = self.consume().ok_or(StructuredFieldRejection::Parse)?;
                    let low = self.consume().ok_or(StructuredFieldRejection::Parse)?;
                    let high = lowercase_hex_value(high).ok_or(StructuredFieldRejection::Parse)?;
                    let low = lowercase_hex_value(low).ok_or(StructuredFieldRejection::Parse)?;
                    bytes.push((high << 4) | low);
                }
                b'"' => {
                    let value =
                        std::str::from_utf8(&bytes).map_err(|_| StructuredFieldRejection::Parse)?;
                    return Ok(BareItem::DisplayString(value.to_owned()));
                }
                _ => bytes.push(byte),
            }
        }
    }

    fn parse_key(&mut self) -> Result<String, StructuredFieldRejection> {
        if !self
            .peek()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'*')
        {
            return Err(StructuredFieldRejection::Parse);
        }

        let start = self.pos;
        self.consume();
        while self.peek().is_some_and(is_key_char) {
            self.consume();
        }
        Ok(as_ascii_string(&self.input[start..self.pos]))
    }

    fn discard_sp(&mut self) {
        while self.consume_if(b' ') {}
    }

    fn discard_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.consume();
        }
    }

    fn consume_if(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn consume(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    fn parse_complete<T>(
        mut self,
        parse: impl FnOnce(&mut Self) -> Result<T, StructuredFieldRejection>,
    ) -> Result<T, StructuredFieldRejection> {
        self.discard_sp();
        let value = parse(&mut self)?;
        self.discard_sp();
        if !self.is_empty() {
            return Err(StructuredFieldRejection::Parse);
        }
        Ok(value)
    }
}

fn replace_or_append<T>(entries: &mut Vec<(String, T)>, key: String, member: T) {
    if let Some(index) = entries
        .iter()
        .position(|(existing_key, _)| existing_key == &key)
    {
        entries[index].1 = member;
    } else {
        entries.push((key, member));
    }
}

fn as_ascii_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| *byte as char).collect()
}

fn is_key_char(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.' | b'*')
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_base64_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

fn lowercase_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}
