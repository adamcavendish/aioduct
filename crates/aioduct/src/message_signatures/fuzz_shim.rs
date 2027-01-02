//! Thin internal re-export facade for `fuzz_message_signature_verify`.
//!
//! Keeps `message_signatures`'s public surface clean and keeps
//! `MessageSignatureComponent`'s internal methods encapsulated.

use http::HeaderMap;

use crate::error::AioductError;

pub use super::component::{MessageSignatureComponentKind, MessageSignatureComponentTarget};
/// Mirror of `message_signatures::headers::SIGNATURE`.
pub const SIGNATURE: &str = super::headers::SIGNATURE;
/// Mirror of `message_signatures::headers::SIGNATURE_INPUT`.
pub const SIGNATURE_INPUT: &str = super::headers::SIGNATURE_INPUT;
#[cfg(not(target_arch = "wasm32"))]
pub use super::automatic::{
    AutomaticMessageSignature, ForwardResponseSignatureRequirements,
    PreparedAutomaticMessageSignature,
};

use super::{MessageSignatureComponent, MessageSignatureConfig};

/// Forward `MessageSignatureComponent::kind` without widening the public type.
pub fn component_kind(component: &MessageSignatureComponent) -> &MessageSignatureComponentKind {
    component.kind()
}

/// Forward `MessageSignatureComponent::target` without widening the public type.
pub fn component_target(component: &MessageSignatureComponent) -> MessageSignatureComponentTarget {
    component.target()
}

/// Forward `MessageSignatureComponent::has_related_request_parameter`.
pub fn component_has_related_request_parameter(component: &MessageSignatureComponent) -> bool {
    component.has_related_request_parameter()
}

/// Forward `MessageSignatureComponent::has_trailer_parameter`.
pub fn component_has_trailer_parameter(component: &MessageSignatureComponent) -> bool {
    component.has_trailer_parameter()
}

/// Forward `MessageSignatureComponent::dictionary_key`.
pub fn component_dictionary_key(component: &MessageSignatureComponent) -> Option<&str> {
    component.dictionary_key()
}

/// Forward `MessageSignatureComponent::comparison_key`.
pub fn component_comparison_key(component: &MessageSignatureComponent) -> String {
    component.comparison_key()
}

/// Forward `MessageSignatureConfig::validate_components`.
pub fn config_validate_components(config: &MessageSignatureConfig) -> Result<(), AioductError> {
    config.validate_components()
}

/// Forward `message_signatures::headers::existing_dictionary`.
pub fn existing_dictionary(
    headers: &HeaderMap,
    name: &'static str,
) -> Result<Vec<(String, String)>, AioductError> {
    super::headers::existing_dictionary(headers, name)
}
