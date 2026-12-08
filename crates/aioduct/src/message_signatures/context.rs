use base64::Engine as _;
use http::header::{HeaderMap, HeaderName};
use http::{Method, StatusCode, Uri};

use super::component::{
    MessageSignatureComponentKind, MessageSignatureComponentTarget, encode_query_param_component,
};
use super::verification::{MessageSignatureRequestContext, MessageSignatureResponseContext};
use super::{MessageSignatureComponent, MessageSignatureError};
use crate::error::AioductError;
use crate::structured_fields;

#[allow(dead_code)]
pub(crate) enum MessageSignatureContext<'a> {
    Request {
        method: &'a Method,
        target_uri: &'a Uri,
        request_target: &'a Uri,
        headers: &'a HeaderMap,
        trailers: Option<&'a HeaderMap>,
    },
    Response {
        status: StatusCode,
        headers: &'a HeaderMap,
        trailers: Option<&'a HeaderMap>,
    },
    RequestResponse {
        method: &'a Method,
        target_uri: &'a Uri,
        request_target: &'a Uri,
        request_headers: &'a HeaderMap,
        request_trailers: Option<&'a HeaderMap>,
        status: StatusCode,
        response_headers: &'a HeaderMap,
        response_trailers: Option<&'a HeaderMap>,
    },
}

impl<'a> MessageSignatureContext<'a> {
    pub(crate) fn request(
        method: &'a Method,
        target_uri: &'a Uri,
        request_target: &'a Uri,
        headers: &'a HeaderMap,
    ) -> Self {
        Self::request_with_trailers(method, target_uri, request_target, headers, None)
    }

    pub(crate) fn request_with_trailers(
        method: &'a Method,
        target_uri: &'a Uri,
        request_target: &'a Uri,
        headers: &'a HeaderMap,
        trailers: Option<&'a HeaderMap>,
    ) -> Self {
        Self::Request {
            method,
            target_uri,
            request_target,
            headers,
            trailers,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn response(status: StatusCode, headers: &'a HeaderMap) -> Self {
        Self::response_with_trailers(status, headers, None)
    }

    #[allow(dead_code)]
    pub(crate) fn response_with_trailers(
        status: StatusCode,
        headers: &'a HeaderMap,
        trailers: Option<&'a HeaderMap>,
    ) -> Self {
        Self::Response {
            status,
            headers,
            trailers,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn request_response(
        method: &'a Method,
        target_uri: &'a Uri,
        request_target: &'a Uri,
        request_headers: &'a HeaderMap,
        status: StatusCode,
        response_headers: &'a HeaderMap,
    ) -> Self {
        Self::RequestResponse {
            method,
            target_uri,
            request_target,
            request_headers,
            request_trailers: None,
            status,
            response_headers,
            response_trailers: None,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn from_request_response_contexts(
        request: MessageSignatureRequestContext<'a>,
        response: MessageSignatureResponseContext<'a>,
    ) -> Self {
        Self::RequestResponse {
            method: request.method(),
            target_uri: request.target_uri(),
            request_target: request.request_target(),
            request_headers: request.headers(),
            request_trailers: request.trailers(),
            status: response.status(),
            response_headers: response.headers(),
            response_trailers: response.trailers(),
        }
    }

    pub(crate) fn component_value(
        &self,
        component: &MessageSignatureComponent,
    ) -> Result<String, AioductError> {
        let identifier = component.identifier()?;
        if component.related_request_parameter_count() > 1 {
            return Err(unsupported_component_parameters(component)?);
        }

        match self {
            Self::Request {
                method,
                target_uri,
                request_target,
                headers,
                trailers,
            } => {
                if component.has_related_request_parameter() {
                    return Err(unsupported_component_parameters(component)?);
                }
                ensure_component_target(
                    component,
                    &identifier,
                    MessageSignatureContextKind::Request,
                )?;
                request_component_value(
                    component,
                    method,
                    target_uri,
                    request_target,
                    headers,
                    *trailers,
                )
            }
            Self::Response {
                status,
                headers,
                trailers,
            } => {
                if component.has_related_request_parameter() {
                    return Err(AioductError::from(
                        MessageSignatureError::ComponentNotAvailable {
                            component: identifier,
                            context: "response",
                        },
                    ));
                }
                ensure_component_target(
                    component,
                    &identifier,
                    MessageSignatureContextKind::Response,
                )?;
                response_component_value(component, *status, headers, *trailers)
            }
            Self::RequestResponse {
                method,
                target_uri,
                request_target,
                request_headers,
                request_trailers,
                status,
                response_headers,
                response_trailers,
            } => {
                if component.has_related_request_parameter() {
                    if matches!(
                        component.target(),
                        MessageSignatureComponentTarget::Response
                    ) {
                        return Err(unsupported_component_parameters(component)?);
                    }
                    let request_component = component.without_related_request_parameter();
                    return request_component_value(
                        &request_component,
                        method,
                        target_uri,
                        request_target,
                        request_headers,
                        *request_trailers,
                    );
                }
                ensure_component_target(
                    component,
                    &identifier,
                    MessageSignatureContextKind::Response,
                )?;
                response_component_value(component, *status, response_headers, *response_trailers)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn status_for_test(&self) -> Option<StatusCode> {
        match self {
            Self::Request { .. } => None,
            Self::Response { status, .. } | Self::RequestResponse { status, .. } => Some(*status),
        }
    }
}

#[derive(Clone, Copy)]
enum MessageSignatureContextKind {
    Request,
    Response,
}

fn ensure_component_target(
    component: &MessageSignatureComponent,
    identifier: &str,
    context: MessageSignatureContextKind,
) -> Result<(), AioductError> {
    match (context, component.target()) {
        (MessageSignatureContextKind::Request, MessageSignatureComponentTarget::Response) => Err(
            AioductError::from(MessageSignatureError::ComponentNotAvailable {
                component: identifier.to_owned(),
                context: "request",
            }),
        ),
        (MessageSignatureContextKind::Response, MessageSignatureComponentTarget::Request) => Err(
            AioductError::from(MessageSignatureError::ComponentNotAvailable {
                component: identifier.to_owned(),
                context: "response",
            }),
        ),
        _ => Ok(()),
    }
}

fn request_component_value(
    component: &MessageSignatureComponent,
    method: &Method,
    target_uri: &Uri,
    request_target: &Uri,
    headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
) -> Result<String, AioductError> {
    match component.kind() {
        MessageSignatureComponentKind::QueryParam => query_param_value(component, target_uri),
        MessageSignatureComponentKind::Header(name) => {
            header_component_value(component, headers, trailers, name)
        }
        _ if component.has_parameters() => Err(unsupported_component_parameters(component)?),
        MessageSignatureComponentKind::Method => Ok(method.as_str().to_owned()),
        MessageSignatureComponentKind::Scheme => target_uri
            .scheme_str()
            .map(|scheme| scheme.to_ascii_lowercase())
            .ok_or_else(|| AioductError::from(MessageSignatureError::MissingScheme)),
        MessageSignatureComponentKind::Authority => canonical_authority(target_uri),
        MessageSignatureComponentKind::RequestTarget => Ok(request_target.to_string()),
        MessageSignatureComponentKind::TargetUri => Ok(target_uri.to_string()),
        MessageSignatureComponentKind::Path => {
            let path = target_uri.path();
            if path.is_empty() {
                Ok("/".to_owned())
            } else {
                Ok(path.to_owned())
            }
        }
        MessageSignatureComponentKind::Query => Ok(match target_uri.query() {
            Some(query) => format!("?{query}"),
            None => "?".to_owned(),
        }),
        MessageSignatureComponentKind::Status => Err(unsupported_component(component)?),
    }
}

fn response_component_value(
    component: &MessageSignatureComponent,
    status: StatusCode,
    headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
) -> Result<String, AioductError> {
    match component.kind() {
        MessageSignatureComponentKind::Status if component.has_parameters() => {
            Err(unsupported_component_parameters(component)?)
        }
        MessageSignatureComponentKind::Status => Ok(status.as_u16().to_string()),
        MessageSignatureComponentKind::Header(name) => {
            header_component_value(component, headers, trailers, name)
        }
        _ => Err(unsupported_component(component)?),
    }
}

fn header_component_value(
    component: &MessageSignatureComponent,
    headers: &HeaderMap,
    trailers: Option<&HeaderMap>,
    name: &HeaderName,
) -> Result<String, AioductError> {
    let original_component = component;
    if component.trailer_parameter_count() > 1 {
        return Err(unsupported_component_parameters(component)?);
    }

    let fields = if component.has_trailer_parameter() {
        match trailers {
            Some(trailers) => trailers,
            None => {
                return Err(AioductError::from(
                    MessageSignatureError::ComponentNotAvailable {
                        component: component.identifier()?,
                        context: "trailers",
                    },
                ));
            }
        }
    } else {
        headers
    };

    let field_component;
    let component = if component.has_trailer_parameter() {
        field_component = component.without_trailer_parameter();
        &field_component
    } else {
        component
    };

    if let Some(key) = component.dictionary_key() {
        canonical_header_dictionary_member_value(fields, name, key)
    } else if component.has_only_structured_field_parameter() {
        let Some(field_type) = component.structured_field_type() else {
            return Err(AioductError::from(
                MessageSignatureError::UnknownStructuredFieldType(name.clone()),
            ));
        };
        canonical_header_structured_field_value(fields, name, field_type)
    } else if component.has_only_byte_sequence_parameter() {
        canonical_header_byte_sequence_value(fields, name)
    } else if component.has_parameters() {
        Err(unsupported_component_parameters(original_component)?)
    } else {
        canonical_header_value(fields, name)
    }
}

fn canonical_header_dictionary_member_value(
    headers: &HeaderMap,
    name: &HeaderName,
    key: &str,
) -> Result<String, AioductError> {
    let value = canonical_header_value(headers, name)?;
    let dictionary: structured_fields::Dictionary =
        structured_fields::parse_dictionary_field(&value)
            .map_err(|_| MessageSignatureError::MalformedStructuredField(name.clone()))?;
    dictionary
        .member(key)
        .map(|member| member.serialize())
        .ok_or_else(|| {
            AioductError::from(MessageSignatureError::MissingDictionaryKey {
                field: name.clone(),
                key: key.to_owned(),
            })
        })
}

fn canonical_header_structured_field_value(
    headers: &HeaderMap,
    name: &HeaderName,
    field_type: super::MessageSignatureStructuredFieldType,
) -> Result<String, AioductError> {
    let value = canonical_header_value(headers, name)?;
    let value: structured_fields::StructuredFieldValue =
        structured_fields::parse_field_value(&value, field_type.into_structured_field_type())
            .map_err(|_| MessageSignatureError::MalformedStructuredField(name.clone()))?;
    Ok(value.serialize())
}

fn query_param_value(
    component: &MessageSignatureComponent,
    target_uri: &Uri,
) -> Result<String, AioductError> {
    let Some(name) = component.query_param_name() else {
        return Err(unsupported_component_parameters(component)?);
    };
    let Some(query) = target_uri.query() else {
        return Err(AioductError::from(
            MessageSignatureError::MissingQueryParam(name.to_owned()),
        ));
    };

    let mut value = None;
    for (query_name, query_value) in url::form_urlencoded::parse(query.as_bytes()) {
        if encode_query_param_component(&query_name) == name {
            if value.is_some() {
                return Err(AioductError::from(
                    MessageSignatureError::DuplicateQueryParam(name.to_owned()),
                ));
            }
            value = Some(encode_query_param_component(&query_value));
        }
    }
    value.ok_or_else(|| {
        AioductError::from(MessageSignatureError::MissingQueryParam(name.to_owned()))
    })
}

pub(crate) fn canonical_authority(uri: &Uri) -> Result<String, AioductError> {
    let scheme = uri.scheme_str().map(|s| s.to_ascii_lowercase());
    let authority = uri
        .authority()
        .ok_or(MessageSignatureError::MissingAuthority)?;
    let host = authority.host().to_ascii_lowercase();
    let port = authority.port_u16();
    let default_port = matches!(
        (scheme.as_deref(), port),
        (Some("http"), Some(80)) | (Some("https"), Some(443))
    );
    if default_port {
        Ok(host)
    } else if let Some(port) = port {
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host)
    }
}

pub(crate) fn canonical_header_value(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Result<String, AioductError> {
    let values = headers.get_all(name);
    let mut out = Vec::new();
    for value in values {
        let value = value
            .to_str()
            .map_err(|_| MessageSignatureError::UnsupportedHeaderValue(name.clone()))?;
        let value = normalize_field_value(value);
        if value.contains('\n') || value.contains('\r') {
            return Err(AioductError::from(
                MessageSignatureError::NewlineInComponentValue,
            ));
        }
        out.push(value);
    }
    if out.is_empty() {
        return Err(AioductError::from(MessageSignatureError::MissingHeader(
            name.clone(),
        )));
    }
    Ok(out.join(", "))
}

fn canonical_header_byte_sequence_value(
    headers: &HeaderMap,
    name: &HeaderName,
) -> Result<String, AioductError> {
    let values = headers.get_all(name);
    let mut out = Vec::new();
    for value in values {
        let value = trim_field_value_bytes(value.as_bytes());
        out.push(format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(value)
        ));
    }
    if out.is_empty() {
        return Err(AioductError::from(MessageSignatureError::MissingHeader(
            name.clone(),
        )));
    }
    Ok(out.join(", "))
}

fn normalize_field_value(value: &str) -> String {
    value.trim_matches(|c| c == ' ' || c == '\t').to_owned()
}

fn trim_field_value_bytes(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn unsupported_component(
    component: &MessageSignatureComponent,
) -> Result<AioductError, AioductError> {
    Ok(AioductError::from(
        MessageSignatureError::UnsupportedComponent(component.identifier()?),
    ))
}

fn unsupported_component_parameters(
    component: &MessageSignatureComponent,
) -> Result<AioductError, AioductError> {
    Ok(AioductError::from(
        MessageSignatureError::UnsupportedComponentParameters(component.identifier()?),
    ))
}

#[cfg(test)]
mod tests {
    use http::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
    use http::{Method, StatusCode, Uri};

    use super::*;

    #[test]
    fn response_context_can_represent_response_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let context = MessageSignatureContext::response(StatusCode::OK, &headers);
        let component = MessageSignatureComponent::header(CONTENT_TYPE);

        assert_eq!(context.status_for_test(), Some(StatusCode::OK));
        assert_eq!(
            context.component_value(&component).unwrap(),
            "application/json"
        );
        assert_eq!(
            context
                .component_value(&MessageSignatureComponent::status())
                .unwrap(),
            "200"
        );
    }

    #[test]
    fn response_context_rejects_request_only_components() {
        let headers = HeaderMap::new();
        let context = MessageSignatureContext::response(StatusCode::OK, &headers);
        let err = context
            .component_value(&MessageSignatureComponent::method())
            .unwrap_err();

        assert!(matches!(
            err.message_signature(),
            Some(MessageSignatureError::ComponentNotAvailable {
                context: "response",
                ..
            })
        ));
    }

    #[test]
    fn request_response_context_can_represent_both_messages() {
        let method = Method::GET;
        let target_uri: Uri = "https://example.com/demo".parse().unwrap();
        let request_target: Uri = "/demo".parse().unwrap();
        let request_headers = HeaderMap::new();
        let mut response_headers = HeaderMap::new();
        response_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let context = MessageSignatureContext::request_response(
            &method,
            &target_uri,
            &request_target,
            &request_headers,
            StatusCode::OK,
            &response_headers,
        );

        assert_eq!(
            context
                .component_value(&MessageSignatureComponent::method().related_request())
                .unwrap(),
            "GET"
        );
        assert_eq!(
            context
                .component_value(&MessageSignatureComponent::header(CONTENT_TYPE))
                .unwrap(),
            "application/json"
        );
        assert_eq!(context.status_for_test(), Some(StatusCode::OK));
        let err = context
            .component_value(&MessageSignatureComponent::method())
            .unwrap_err();
        assert!(matches!(
            err.message_signature(),
            Some(MessageSignatureError::ComponentNotAvailable {
                context: "response",
                ..
            })
        ));
    }

    #[test]
    fn request_context_rejects_related_request_parameter() {
        let method = Method::GET;
        let target_uri: Uri = "https://example.com/demo".parse().unwrap();
        let request_target: Uri = "/demo".parse().unwrap();
        let headers = HeaderMap::new();
        let context =
            MessageSignatureContext::request(&method, &target_uri, &request_target, &headers);

        let err = context
            .component_value(&MessageSignatureComponent::method().related_request())
            .unwrap_err();

        assert!(
            matches!(err.message_signature(), Some(MessageSignatureError::UnsupportedComponentParameters(component)) if component == "\"@method\";req")
        );
    }

    #[test]
    fn response_context_requires_related_request_context_for_req() {
        let headers = HeaderMap::new();
        let context = MessageSignatureContext::response(StatusCode::OK, &headers);
        let err = context
            .component_value(&MessageSignatureComponent::method().related_request())
            .unwrap_err();

        assert!(matches!(
            err.message_signature(),
            Some(MessageSignatureError::ComponentNotAvailable {
                context: "response",
                ..
            })
        ));
    }
}
