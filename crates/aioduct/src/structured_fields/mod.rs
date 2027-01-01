#![forbid(unsafe_code)]

mod ast;
#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness;
mod parser;

#[cfg(test)]
mod tests;

pub(crate) use ast::{Dictionary, StructuredFieldType, StructuredFieldValue};
pub(crate) use parser::{
    dictionary, parse_dictionary_field, parse_field_value, serialize_dictionary,
};
#[cfg(test)]
pub(crate) use parser::{dictionary_member, field_value, parse_item_field, parse_list_field};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StructuredFieldRejection {
    Parse,
}
