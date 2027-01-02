#![no_main]

mod automatic;
mod types;
mod verification;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

use automatic::check_automatic_message_signature;
use types::{
    FuzzAutomaticSpec, FuzzComponentSpec, FuzzMessageKind, FuzzSignerMode, FuzzVerificationSpec,
};
use verification::{check_raw_verification, check_structured_verification};

const MAX_INPUT_LEN: usize = 4096;
const MAX_COMPONENTS: usize = 6;
const LABEL_START_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz*";
const LABEL_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_.-*";
const SF_STRING_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-._~ \"\\/:;=@()";
const MAX_SF_INT: u64 = 999_999_999_999_999;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_INPUT_LEN {
        return;
    }

    check_raw_verification(data);

    let mut u = Unstructured::new(data);
    if let Some(spec) = gen_verification_spec(&mut u) {
        check_structured_verification(spec);
    }

    let mut u2 = Unstructured::new(data);
    if let Some(auto_spec) = gen_automatic_spec(&mut u2) {
        check_automatic_message_signature(auto_spec);
    }
});

fn gen_verification_spec(u: &mut Unstructured<'_>) -> Option<FuzzVerificationSpec> {
    let kind = match u.int_in_range(0..=2).ok()? {
        0 => FuzzMessageKind::Request,
        1 => FuzzMessageKind::Response,
        _ => FuzzMessageKind::RequestResponse,
    };
    let label = gen_label(u)?;
    let count = u.int_in_range(1..=MAX_COMPONENTS).ok()?;
    let mut components = Vec::with_capacity(count);
    for _ in 0..count {
        components.push(gen_component(u, kind)?);
    }

    let created = gen_opt_timestamp(u)?;
    let expires = gen_opt_timestamp(u)?;
    let nonce = gen_opt_string(u, 0..=16)?;
    let algorithm = if u.arbitrary::<bool>().unwrap_or(false) {
        Some(match u.int_in_range(0..=2).unwrap_or(0) {
            0 => "hmac-sha256".to_owned(),
            1 => "ed25519".to_owned(),
            _ => gen_string(u, SF_STRING_ALPHABET, 1..=16)?,
        })
    } else {
        None
    };
    let key_id = if u.arbitrary::<bool>().unwrap_or(false) {
        Some(match u.int_in_range(0..=2).unwrap_or(0) {
            0 => "k1".to_owned(),
            1 => "test-key".to_owned(),
            _ => gen_string(u, SF_STRING_ALPHABET, 1..=16)?,
        })
    } else {
        None
    };
    let tag = gen_opt_string(u, 0..=16)?;

    let validation_time = match u.int_in_range(0..=4).unwrap_or(0) {
        0 => None,
        1 => created,
        2 => created.map(|c| c.saturating_add(u.int_in_range(0..=600).unwrap_or(0))),
        3 => created.map(|c| c.saturating_sub(u.int_in_range(0..=600).unwrap_or(0))),
        _ => Some(gen_timestamp(u)?),
    };
    let max_age = if u.arbitrary::<bool>().unwrap_or(false) {
        Some(u.int_in_range(0..=300).unwrap_or(60))
    } else {
        None
    };
    let clock_skew = match u.int_in_range(0..=3).unwrap_or(0) {
        0 => 0,
        1 => u.int_in_range(0..=30).unwrap_or(5),
        2 => 300,
        _ => u.arbitrary().unwrap_or(0),
    };
    let require_created = u.arbitrary::<bool>().unwrap_or(false);
    let use_iter_setters = u.arbitrary::<bool>().unwrap_or(false);
    let include_sibling_signature = u.arbitrary::<bool>().unwrap_or(false);
    let attach_trailers = u.arbitrary::<bool>().unwrap_or(true);
    let attach_body = u.arbitrary::<bool>().unwrap_or(true);
    let include_extra_digest_alg = u.arbitrary::<bool>().unwrap_or(false);

    let req_body_len = u.int_in_range(0..=64).unwrap_or(0);
    let request_body = u.bytes(req_body_len).unwrap_or_default().to_vec();
    let resp_body_len = u.int_in_range(0..=64).unwrap_or(0);
    let response_body = u.bytes(resp_body_len).unwrap_or_default().to_vec();

    Some(FuzzVerificationSpec {
        kind,
        label,
        components,
        created,
        expires,
        nonce,
        algorithm,
        key_id,
        tag,
        validation_time,
        max_age,
        clock_skew,
        require_created,
        use_iter_setters,
        include_sibling_signature,
        attach_trailers,
        attach_body,
        include_extra_digest_alg,
        request_body,
        response_body,
    })
}

fn gen_automatic_spec(u: &mut Unstructured<'_>) -> Option<FuzzAutomaticSpec> {
    let signer_mode = match u.int_in_range(0..=2).ok()? {
        0 => FuzzSignerMode::Sync,
        1 => FuzzSignerMode::AsyncSend,
        _ => FuzzSignerMode::AsyncLocal,
    };
    let response_mode = u.arbitrary::<bool>().unwrap_or(false);
    let kind = if response_mode {
        FuzzMessageKind::RequestResponse
    } else {
        FuzzMessageKind::Request
    };
    let label = gen_label(u)?;
    let count = u.int_in_range(1..=MAX_COMPONENTS).ok()?;
    let mut components = Vec::with_capacity(count);
    for _ in 0..count {
        components.push(gen_component(u, kind)?);
    }
    let created = gen_opt_timestamp(u)?;
    let algorithm = if u.arbitrary::<bool>().unwrap_or(false) {
        Some("hmac-sha256".to_owned())
    } else {
        None
    };
    let key_id = if u.arbitrary::<bool>().unwrap_or(false) {
        Some("k-auto".to_owned())
    } else {
        None
    };
    let preexisting_state = u.int_in_range(0..=4).unwrap_or(0);

    Some(FuzzAutomaticSpec {
        signer_mode,
        label,
        components,
        created,
        algorithm,
        key_id,
        preexisting_state,
        response_mode,
    })
}

fn gen_component(u: &mut Unstructured<'_>, kind: FuzzMessageKind) -> Option<FuzzComponentSpec> {
    let related_request = match kind {
        FuzzMessageKind::RequestResponse => u.arbitrary::<bool>().unwrap_or(false),
        FuzzMessageKind::Request | FuzzMessageKind::Response => false,
    };
    let trailer = u.arbitrary::<bool>().unwrap_or(false);

    let spec = match u.int_in_range(0..=20).ok()? {
        0 => FuzzComponentSpec::Method { related_request },
        1 => FuzzComponentSpec::Scheme { related_request },
        2 => FuzzComponentSpec::Authority { related_request },
        3 => FuzzComponentSpec::RequestTarget { related_request },
        4 => FuzzComponentSpec::TargetUri { related_request },
        5 => FuzzComponentSpec::Path { related_request },
        6 => FuzzComponentSpec::Query { related_request },
        7 => FuzzComponentSpec::QueryParam { related_request },
        8 => FuzzComponentSpec::Status { related_request },
        9 => FuzzComponentSpec::Host {
            trailer,
            related_request,
        },
        10 => FuzzComponentSpec::ContentType {
            trailer,
            related_request,
        },
        11 => FuzzComponentSpec::PlainHeader {
            trailer: false,
            related_request,
        },
        12 => FuzzComponentSpec::PlainTrailer { related_request },
        13 => FuzzComponentSpec::MultiHeader {
            byte_sequence: u.arbitrary::<bool>().unwrap_or(false),
            trailer,
            related_request,
        },
        14 => FuzzComponentSpec::StructuredDict {
            trailer,
            related_request,
        },
        15 => FuzzComponentSpec::StructuredDictKey {
            key_index: u.arbitrary().unwrap_or(0),
            with_sf: u.arbitrary::<bool>().unwrap_or(false),
            trailer,
            related_request,
        },
        16 => FuzzComponentSpec::StructuredList {
            trailer,
            related_request,
        },
        17 => FuzzComponentSpec::StructuredItem {
            trailer,
            related_request,
        },
        18 => FuzzComponentSpec::ContentDigest {
            key_mode: u.int_in_range(0..=2).unwrap_or(0),
            trailer,
            related_request,
        },
        19 => FuzzComponentSpec::SignatureInput,
        _ => FuzzComponentSpec::SignatureHeader,
    };
    Some(spec)
}

fn gen_label(u: &mut Unstructured<'_>) -> Option<String> {
    let first_idx = u.int_in_range(0..=LABEL_START_ALPHABET.len() - 1).ok()?;
    let tail = gen_string(u, LABEL_ALPHABET, 0..=8)?;
    let mut out = String::with_capacity(1 + tail.len());
    out.push(char::from(LABEL_START_ALPHABET[first_idx]));
    out.push_str(&tail);
    Some(out)
}

fn gen_timestamp(u: &mut Unstructured<'_>) -> Option<u64> {
    match u.int_in_range(0..=3).ok()? {
        0 => Some(0),
        1 => Some(1_700_000_000 + u.int_in_range(0..=1_000).unwrap_or(0)),
        2 => Some(MAX_SF_INT),
        _ => u.int_in_range(0..=MAX_SF_INT).ok(),
    }
}

fn gen_opt_timestamp(u: &mut Unstructured<'_>) -> Option<Option<u64>> {
    if u.arbitrary::<bool>().unwrap_or(false) {
        Some(Some(gen_timestamp(u)?))
    } else {
        Some(None)
    }
}

fn gen_opt_string(
    u: &mut Unstructured<'_>,
    len_range: std::ops::RangeInclusive<usize>,
) -> Option<Option<String>> {
    if u.arbitrary::<bool>().unwrap_or(false) {
        Some(Some(gen_string(u, SF_STRING_ALPHABET, len_range)?))
    } else {
        Some(None)
    }
}

fn gen_string(
    u: &mut Unstructured<'_>,
    alphabet: &[u8],
    len_range: std::ops::RangeInclusive<usize>,
) -> Option<String> {
    let len = u.int_in_range(len_range).ok()?;
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let idx = u.int_in_range(0..=alphabet.len() - 1).ok()?;
        out.push(char::from(alphabet[idx]));
    }
    Some(out)
}
