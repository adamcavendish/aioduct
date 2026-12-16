use super::ast::{ItemOrInnerList, Parameters, StructuredFieldType, StructuredFieldValue};
use super::parser::{
    dictionary, parse_dictionary_field, parse_field_value, parse_item_field, parse_list_field,
    serialize_dictionary,
};

fn check_parameters(params: &Parameters) -> Result<(), String> {
    let entries = params.entries();
    for (index, (key, value)) in entries.iter().enumerate() {
        let Some(found) = params.get(key) else {
            return Err(format!(
                "parameter key {key:?} at index {index} missing from get()"
            ));
        };
        if found != value {
            return Err(format!(
                "parameter key {key:?} duplicate or value mismatch: {found:?} vs {value:?}"
            ));
        }
        if entries[..index].iter().any(|(prev, _)| prev == key) {
            return Err(format!("duplicate parameter key {key:?} leaked into AST"));
        }
    }
    Ok(())
}

fn check_member(member: &ItemOrInnerList) -> Result<(), String> {
    match member {
        ItemOrInnerList::Item(item) => check_parameters(&item.parameters),
        ItemOrInnerList::InnerList(inner) => {
            check_parameters(&inner.parameters)?;
            for item in &inner.items {
                check_parameters(&item.parameters)?;
            }
            Ok(())
        }
    }
}

pub fn check_dictionary_roundtrip(input: &str) -> Result<(), String> {
    let dict_res = parse_dictionary_field(input);
    let field_res = parse_field_value(input, StructuredFieldType::Dictionary);
    let raw_res = dictionary(input);

    if dict_res.is_ok() != raw_res.is_ok() {
        return Err(format!(
            "parse_dictionary_field vs dictionary disagreement for {input:?}: {dict_res:?} vs {raw_res:?}"
        ));
    }
    match (&dict_res, &field_res) {
        (Ok(dict), Ok(StructuredFieldValue::Dictionary(field_dict))) if dict == field_dict => {}
        (Err(_), Err(_)) => return Ok(()),
        _ => {
            return Err(format!(
                "parse_dictionary_field vs parse_field_value disagreement for {input:?}: {dict_res:?} vs {field_res:?}"
            ));
        }
    }

    let (Ok(dict), Ok(raw_entries)) = (dict_res, raw_res) else {
        return Ok(());
    };
    if !input.is_ascii() {
        return Err(format!("non-ASCII dictionary accepted: {input:?}"));
    }

    let serialized = dict.serialize();
    if !serialized.is_ascii() {
        return Err(format!(
            "serialized dictionary is non-ASCII: {serialized:?}"
        ));
    }
    let reparsed = parse_dictionary_field(&serialized).map_err(|err| {
        format!("re-parsing serialized dictionary {serialized:?} failed: {err:?}")
    })?;
    if reparsed != dict || reparsed.serialize() != serialized {
        return Err(format!(
            "dictionary round-trip mismatch for {input:?}: {serialized:?} vs {:?}",
            reparsed.serialize()
        ));
    }

    let entries = dict.entries();
    for (index, (key, member)) in entries.iter().enumerate() {
        check_member(member)?;
        if entries[..index].iter().any(|(prev, _)| prev == key) {
            return Err(format!("duplicate dictionary key {key:?} leaked into AST"));
        }
        if dict.member(key) != Some(member) {
            return Err(format!("dictionary member lookup mismatch for key {key:?}"));
        }
    }

    let mut deduped: Vec<(String, String)> = Vec::new();
    for (key, value) in &raw_entries {
        if let Some(existing) = deduped.iter_mut().find(|(k, _)| k == key) {
            existing.1 = value.clone();
        } else {
            deduped.push((key.clone(), value.clone()));
        }
    }
    let via_entries = serialize_dictionary(&deduped);
    if via_entries != serialized {
        return Err(format!(
            "serialize_dictionary mismatch for {input:?}: {via_entries:?} vs {serialized:?}"
        ));
    }

    Ok(())
}

pub fn check_list_roundtrip(input: &str) -> Result<(), String> {
    let list_res = parse_list_field(input);
    let field_res = parse_field_value(input, StructuredFieldType::List);
    match (&list_res, &field_res) {
        (Ok(list), Ok(StructuredFieldValue::List(field_list))) if list == field_list => {}
        (Err(_), Err(_)) => return Ok(()),
        _ => {
            return Err(format!(
                "parse_list_field vs parse_field_value disagreement for {input:?}: {list_res:?} vs {field_res:?}"
            ));
        }
    }

    let Ok(list) = list_res else {
        return Ok(());
    };
    if !input.is_ascii() {
        return Err(format!("non-ASCII list accepted: {input:?}"));
    }

    for member in &list.members {
        check_member(member)?;
    }

    let serialized = list.serialize();
    if !serialized.is_ascii() {
        return Err(format!("serialized list is non-ASCII: {serialized:?}"));
    }
    let reparsed = parse_list_field(&serialized)
        .map_err(|err| format!("re-parsing serialized list {serialized:?} failed: {err:?}"))?;
    if reparsed != list || reparsed.serialize() != serialized {
        return Err(format!(
            "list round-trip mismatch for {input:?}: {serialized:?} vs {:?}",
            reparsed.serialize()
        ));
    }

    Ok(())
}

pub fn check_item_roundtrip(input: &str) -> Result<(), String> {
    let item_res = parse_item_field(input);
    let field_res = parse_field_value(input, StructuredFieldType::Item);
    match (&item_res, &field_res) {
        (Ok(item), Ok(StructuredFieldValue::Item(field_item))) if item == field_item => {}
        (Err(_), Err(_)) => return Ok(()),
        _ => {
            return Err(format!(
                "parse_item_field vs parse_field_value disagreement for {input:?}: {item_res:?} vs {field_res:?}"
            ));
        }
    }

    let Ok(item) = item_res else {
        return Ok(());
    };
    if !input.is_ascii() {
        return Err(format!("non-ASCII item accepted: {input:?}"));
    }

    check_parameters(&item.parameters)?;

    let serialized = item.serialize();
    if serialized.is_empty() || !serialized.is_ascii() {
        return Err(format!("invalid serialized item: {serialized:?}"));
    }
    let reparsed = parse_item_field(&serialized)
        .map_err(|err| format!("re-parsing serialized item {serialized:?} failed: {err:?}"))?;
    if reparsed != item || reparsed.serialize() != serialized {
        return Err(format!(
            "item round-trip mismatch for {input:?}: {serialized:?} vs {:?}",
            reparsed.serialize()
        ));
    }

    Ok(())
}

pub fn parse_dictionary_serialized(input: &str) -> Option<String> {
    parse_dictionary_field(input)
        .ok()
        .map(|dict| dict.serialize())
}

pub fn parse_list_serialized(input: &str) -> Option<String> {
    parse_list_field(input).ok().map(|list| list.serialize())
}

pub fn parse_item_serialized(input: &str) -> Option<String> {
    parse_item_field(input).ok().map(|item| item.serialize())
}
