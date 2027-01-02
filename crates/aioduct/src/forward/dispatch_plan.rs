#![forbid(unsafe_code)]
#![cfg_attr(feature = "__fuzz", allow(missing_docs))]

use http::header::{HOST, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Parts as UriParts, PathAndQuery, Scheme, Uri};

use crate::error::AioductError;
use crate::h2_h3_field_policy::concatenate_cookie_headers;
use crate::pool::ProtocolHint;

use super::hop_by_hop::{HeaderProtocol, ResponseHeaderPolicy};
use super::request_target::{
    HostField, InboundRequestTarget, single_host_field, validate_authority,
    validate_connect_authority,
};
use super::trailer_policy::TrailerPolicy;
use super::{hop_by_hop, is_h1_upgrade_request};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeferredTe {
    Trailers,
    TrailersForH2OrH3,
    InvalidForH2OrH3,
}

impl DeferredTe {
    pub fn project_for_signature(self, headers: &mut HeaderMap) {
        if matches!(self, Self::Trailers | Self::TrailersForH2OrH3) {
            headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeferredForwardFraming {
    has_body: bool,
    has_trailer_declaration: bool,
}

#[derive(Clone)]
pub struct DeferredForwardTrailers(TrailerPolicy);

impl DeferredForwardTrailers {
    pub fn apply(&self, version: http::Version) {
        self.0.select_for_version(version);
    }
}

impl DeferredForwardFraming {
    #[cfg(test)]
    pub(crate) const fn for_test_bodyless() -> Self {
        Self {
            has_body: false,
            has_trailer_declaration: false,
        }
    }

    pub fn apply(
        self,
        headers: &mut HeaderMap,
        version: http::Version,
    ) -> Result<(), AioductError> {
        if !self.has_body {
            headers.remove(http::header::TRAILER);
        }
        if matches!(version, http::Version::HTTP_2 | http::Version::HTTP_3) {
            headers.remove(http::header::TRANSFER_ENCODING);
            return Ok(());
        }
        concatenate_cookie_headers(headers)?;
        apply_http11_request_framing(headers, self.has_body, self.has_trailer_declaration)
    }
}

#[derive(Clone)]
pub struct DeferredForwardTarget {
    h1_uri: Uri,
    h2_h3_uri: Uri,
    h2_uses_h1_translation: bool,
}

impl DeferredForwardTarget {
    pub fn apply<Body>(&self, request: &mut http::Request<Body>, version: http::Version) {
        match version {
            http::Version::HTTP_2 if self.h2_uses_h1_translation => {
                *request.uri_mut() = self.h1_uri.clone();
                *request.version_mut() = http::Version::HTTP_11;
            }
            http::Version::HTTP_2 | http::Version::HTTP_3 => {
                *request.uri_mut() = self.h2_h3_uri.clone();
                *request.version_mut() = version;
            }
            _ => {
                *request.uri_mut() = self.h1_uri.clone();
                *request.version_mut() = http::Version::HTTP_11;
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct ForwardSigningTarget {
    target_uri: Uri,
    semantic_request_target: Uri,
}

impl ForwardSigningTarget {
    pub(crate) fn target_uri(&self) -> &Uri {
        &self.target_uri
    }

    pub(crate) fn semantic_request_target(&self) -> &Uri {
        &self.semantic_request_target
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardMode {
    Normal,
    H1Upgrade,
    ExtendedConnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EgressProtocol {
    Negotiated,
    Http1,
    Http2,
    Http3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestTargetForm {
    Origin,
    Absolute,
    Authority,
    Asterisk,
    AsteriskAuthorityOmitted,
    AsteriskAbsolute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ServerWideOptions {
    authority_in_target: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForwardAsteriskAuthority {
    Include,
    Omit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MethodSemanticClass {
    Ordinary,
    Head,
    Connect,
}

pub fn capture_downstream_connect_protocol(
    parts: &mut http::request::Parts,
) -> Result<Option<String>, AioductError> {
    let protocol = normalize_connect_protocol(&mut parts.extensions)?;
    if protocol.is_some() && parts.method != http::Method::CONNECT {
        return Err(AioductError::Unsupported(
            "extended CONNECT protocol metadata requires the CONNECT method".to_owned(),
        ));
    }
    Ok(protocol)
}

//= references/rfc/rfc8441.txt#section-4
//# o  A new pseudo-header field :protocol MAY be included on request
//#    HEADERS indicating the desired protocol to be spoken on the tunnel
//#    created by CONNECT.  The pseudo-header field is single valued and
//#    contains a value from the "Hypertext Transfer Protocol (HTTP)
//#    Upgrade Token Registry" located at
//#    <https://www.iana.org/assignments/http-upgrade-tokens/>
fn normalize_connect_protocol(
    extensions: &mut http::Extensions,
) -> Result<Option<String>, AioductError> {
    let protocol = extensions
        .get::<crate::Protocol>()
        .map(crate::Protocol::as_str);
    if let Some(protocol) = protocol
        && !hop_by_hop::valid_token(protocol.as_bytes())
    {
        return Err(AioductError::InvalidHeader(
            "extended CONNECT protocol metadata must be a non-empty HTTP token".to_owned(),
        ));
    }
    Ok(protocol.map(str::to_owned))
}

fn validate_connect_protocol_rewrite(
    downstream: Option<&str>,
    forwarded: Option<&str>,
) -> Result<(), AioductError> {
    if downstream == forwarded {
        return Ok(());
    }
    let message = match (downstream, forwarded) {
        (None, Some(_)) => "a forward hook cannot create extended CONNECT protocol metadata",
        (Some(_), None) => "a forward hook cannot remove extended CONNECT protocol metadata",
        (Some(_), Some(_)) => "a forward hook cannot change extended CONNECT protocol metadata",
        (None, None) => return Ok(()),
    };
    Err(AioductError::Unsupported(message.to_owned()))
}

/// Final protocol and request-target decisions for one wire dispatch.
///
/// The request body is deliberately not part of this value. It remains owned by
/// the Send or Local executor and crosses this policy boundary exactly once.
pub struct ForwardDispatchPlan {
    full_uri: Uri,
    request_uri: Uri,
    request_version: http::Version,
    protocol_hint: ProtocolHint,
    deferred_te: Option<DeferredTe>,
    egress: EgressProtocol,
    deferred_target: Option<DeferredForwardTarget>,
    h3_asterisk_authority: Option<ForwardAsteriskAuthority>,
    signing_target: ForwardSigningTarget,
    response_headers: ResponseHeaderPolicy,
    request_trailers: TrailerPolicy,
}

/// Protocol policy for HTTP/3 forwarding eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardH3Policy {
    Disabled,
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    Enabled,
    #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
    Strict,
}

impl ForwardH3Policy {
    #[inline]
    pub const fn allows_h3(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    #[inline]
    pub const fn is_strict_h3(self) -> bool {
        #[cfg(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz"))]
        {
            matches!(self, Self::Strict)
        }
        #[cfg(not(any(all(feature = "http3", feature = "rustls"), test, feature = "__fuzz")))]
        {
            let _ = self;
            false
        }
    }
}

impl ForwardDispatchPlan {
    #[allow(clippy::too_many_arguments)]
    pub fn finalize(
        parts: &mut http::request::Parts,
        rewritten_uri: &Uri,
        inbound_target: &InboundRequestTarget,
        rewritten_trailer_policy: &TrailerPolicy,
        requested_hint: ProtocolHint,
        force_h1_upgrade: bool,
        downstream_h1_upgrade_offer: Option<hop_by_hop::H1UpgradeOffer>,
        version_changed_by_hook: bool,
        h3_policy: ForwardH3Policy,
        allow_extended_connect: bool,
        downstream_connect_protocol: Option<&str>,
        downstream_version: http::Version,
        downstream_method: &http::Method,
        downstream_accepts_trailers: bool,
        preserve_host: bool,
    ) -> Result<Self, AioductError> {
        if parts.version == http::Version::HTTP_09 {
            return Err(AioductError::Unsupported(
                "forwarding HTTP/0.9 requests is not supported".to_owned(),
            ));
        }

        validate_method_rewrite(downstream_method, &parts.method)?;

        let forwarded_connect_protocol = normalize_connect_protocol(&mut parts.extensions)?;
        if forwarded_connect_protocol.is_some() && parts.method != http::Method::CONNECT {
            return Err(AioductError::Unsupported(
                "extended CONNECT protocol metadata requires the CONNECT method".to_owned(),
            ));
        }
        validate_connect_protocol_rewrite(
            downstream_connect_protocol,
            forwarded_connect_protocol.as_deref(),
        )?;

        let is_extended_connect =
            forwarded_connect_protocol.is_some() && parts.method == http::Method::CONNECT;
        if is_extended_connect && !allow_extended_connect {
            return Err(AioductError::Unsupported(
                "extended CONNECT forwarding is unavailable on this runtime".to_owned(),
            ));
        }
        let is_h1_upgrade = force_h1_upgrade || is_h1_upgrade_request(&parts.headers);
        let h1_upgrade_offer = if is_h1_upgrade {
            let upstream_offer = hop_by_hop::h1_upgrade_offer(&parts.headers).ok_or_else(|| {
                AioductError::InvalidHeader(
                    "HTTP/1.1 upgrade requires a valid downstream-compatible Upgrade offer"
                        .to_owned(),
                )
            })?;
            let downstream_offer = downstream_h1_upgrade_offer.ok_or_else(|| {
                AioductError::InvalidHeader(
                    "a forward hook cannot create an HTTP/1.1 upgrade that the downstream did not offer"
                        .to_owned(),
                )
            })?;
            let shared_offer = upstream_offer.intersect(&downstream_offer);
            if shared_offer.is_empty() {
                return Err(AioductError::InvalidHeader(
                    "the forwarded and downstream HTTP/1.1 Upgrade offers have no shared protocol"
                        .to_owned(),
                ));
            }
            shared_offer.constrain_request_headers(&mut parts.headers)?;
            Some(shared_offer)
        } else {
            None
        };
        if is_h1_upgrade && parts.method == http::Method::CONNECT {
            return Err(AioductError::Unsupported(
                "a forwarded CONNECT request cannot also be an HTTP/1.1 upgrade".to_owned(),
            ));
        }

        let mode = if is_extended_connect {
            ForwardMode::ExtendedConnect
        } else if is_h1_upgrade {
            ForwardMode::H1Upgrade
        } else {
            ForwardMode::Normal
        };
        let downstream_protocol = header_protocol_for_version(downstream_version)?;
        if mode == ForwardMode::H1Upgrade && downstream_version != http::Version::HTTP_11 {
            return Err(AioductError::Unsupported(
                "HTTP/1.1 upgrades require an HTTP/1.1 downstream request".to_owned(),
            ));
        }
        if mode == ForwardMode::ExtendedConnect
            && !matches!(
                downstream_version,
                http::Version::HTTP_2 | http::Version::HTTP_3
            )
        {
            return Err(AioductError::Unsupported(
                "extended CONNECT forwarding requires an HTTP/2 or HTTP/3 downstream request"
                    .to_owned(),
            ));
        }
        //= references/rfc/rfc8441.txt#section-4
        //# o  On requests that contain the :protocol pseudo-header field, the
        //#    :scheme and :path pseudo-header fields of the target URI (see
        //#    Section 5) MUST also be included.
        if mode == ForwardMode::ExtendedConnect
            && !matches!(inbound_target, InboundRequestTarget::Absolute { .. })
        {
            return Err(AioductError::InvalidUrl(
                "forward: extended CONNECT requires :scheme, :authority, and :path".to_owned(),
            ));
        }

        //= references/rfc/rfc9112.txt#section-3.2.3
        //# When making a CONNECT request to establish a tunnel through one or
        //# more proxies, a client MUST send only the host and port of the tunnel
        //# destination as the request-target.
        let ordinary_connect = mode == ForwardMode::Normal && parts.method == http::Method::CONNECT;
        let (full_uri, server_wide_options, connect_authority) = if ordinary_connect {
            let inbound_authority =
                inbound_target.connect_authority().cloned().ok_or_else(|| {
                    AioductError::InvalidUrl(
                        "forward: ordinary CONNECT requires an authority-form inbound target"
                            .to_owned(),
                    )
                })?;
            let hook_changed_target = parts.uri != *rewritten_uri;
            let authority = if hook_changed_target {
                if parts.uri.scheme().is_none()
                    && parts.uri.path_and_query().is_none()
                    && let Some(authority) = parts.uri.authority()
                {
                    authority.clone()
                } else {
                    return Err(AioductError::InvalidUrl(
                        "forward: ordinary CONNECT hooks must use an authority-form target"
                            .to_owned(),
                    ));
                }
            } else {
                inbound_authority
            };
            validate_connect_authority(&authority)?;
            (rewritten_uri.clone(), None, Some(authority))
        } else {
            let (full_uri, server_wide_options) =
                resolve_hook_uri(rewritten_uri, &parts.uri, &parts.method)?;
            (full_uri, server_wide_options, None)
        };
        let (full_uri, scheme) = super::scheme::canonicalize_http_uri(full_uri)?;
        if requested_hint == ProtocolHint::H2c && scheme == Scheme::HTTPS {
            return Err(AioductError::Unsupported(
                "h2c forwarding requires a plaintext HTTP upstream".to_owned(),
            ));
        }

        if !ordinary_connect && !preserve_host && full_uri.authority() != rewritten_uri.authority()
        {
            rewrite_host(
                &mut parts.headers,
                full_uri.authority().ok_or_else(|| {
                    AioductError::InvalidUrl("forward: final URI has no authority".into())
                })?,
            )?;
        }

        let mut egress = egress_for_hint(requested_hint);
        if version_changed_by_hook {
            let version_egress = egress_for_explicit_version(parts.version)?;
            if egress != EgressProtocol::Negotiated && egress != version_egress {
                return Err(AioductError::Unsupported(format!(
                    "forward hook requested {:?}, which conflicts with {:?} dispatch",
                    parts.version, requested_hint
                )));
            }
            egress = version_egress;
        }

        let allow_h3 = h3_policy.allows_h3();
        let strict_h3 = h3_policy.is_strict_h3();

        egress = match mode {
            ForwardMode::H1Upgrade => match egress {
                EgressProtocol::Negotiated | EgressProtocol::Http1 => EgressProtocol::Http1,
                EgressProtocol::Http2 | EgressProtocol::Http3 => {
                    return Err(AioductError::Unsupported(
                        "HTTP/1.1 upgrade forwarding conflicts with the requested upstream protocol"
                            .to_owned(),
                    ));
                }
            },
            ForwardMode::ExtendedConnect => match egress {
                EgressProtocol::Negotiated => {
                    if strict_h3 && scheme == Scheme::HTTPS {
                        EgressProtocol::Http3
                    } else {
                        EgressProtocol::Http2
                    }
                }
                EgressProtocol::Http2 => EgressProtocol::Http2,
                EgressProtocol::Http3 => EgressProtocol::Http3,
                EgressProtocol::Http1 => {
                    return Err(AioductError::Unsupported(
                        "extended CONNECT forwarding requires HTTP/2 or HTTP/3".to_owned(),
                    ));
                }
            },
            ForwardMode::Normal => egress,
        };

        // Ordinary CONNECT has protocol-specific tunnel handoff semantics.
        // Without strict HTTP/3 mode, retain the universally supported H1 form
        // rather than negotiating opportunistic H3.
        if mode == ForwardMode::Normal
            && parts.method == http::Method::CONNECT
            && egress == EgressProtocol::Negotiated
        {
            egress = if strict_h3 && scheme == Scheme::HTTPS {
                EgressProtocol::Http3
            } else {
                EgressProtocol::Http1
            };
        }

        if server_wide_options.is_some_and(|options| !options.authority_in_target)
            && scheme == Scheme::HTTPS
        {
            match egress {
                // HTTP/2 cannot represent an HTTPS `OPTIONS *` request without
                // URI authority (RFC 9113 §8.3.1), so negotiated forwarding
                // selects HTTP/1.1.
                EgressProtocol::Negotiated => egress = EgressProtocol::Http1,
                EgressProtocol::Http2 => {
                    return Err(AioductError::Unsupported(
                        "authority-omitted HTTPS OPTIONS * cannot be represented by the HTTP/2 transport"
                            .to_owned(),
                    ));
                }
                EgressProtocol::Http1 | EgressProtocol::Http3 => {}
            }
        }

        if egress == EgressProtocol::Http3 {
            if !allow_h3 {
                return Err(AioductError::Unsupported(
                    "HTTP/3 forwarding is unavailable on this runtime".to_owned(),
                ));
            }
            if scheme != Scheme::HTTPS {
                return Err(AioductError::Unsupported(
                    "HTTP/3 forwarding requires an HTTPS upstream".to_owned(),
                ));
            }
        }
        if parts.method == http::Method::CONNECT
            && egress == EgressProtocol::Http2
            && !allow_extended_connect
        {
            return Err(AioductError::Unsupported(
                "HTTP/2 CONNECT forwarding is unavailable on this runtime".to_owned(),
            ));
        }

        let protocol_hint = match egress {
            EgressProtocol::Negotiated if scheme == Scheme::HTTP => requested_hint,
            EgressProtocol::Negotiated => ProtocolHint::Auto,
            EgressProtocol::Http1 => ProtocolHint::Http1,
            EgressProtocol::Http2 if scheme == Scheme::HTTP => ProtocolHint::H2c,
            EgressProtocol::Http2 => ProtocolHint::Http2,
            EgressProtocol::Http3 => ProtocolHint::Http3,
        };
        let wire_authority = if let Some(connect_authority) = connect_authority {
            rewrite_host(&mut parts.headers, &connect_authority)?;
            connect_authority
        } else {
            forwarded_authority(
                &mut parts.headers,
                full_uri.authority().ok_or_else(|| {
                    AioductError::InvalidUrl("forward: final URI has no authority".into())
                })?,
                preserve_host,
                inbound_target.preserved_authority(),
            )?
        };
        let target_form = if let Some(server_wide_options) = server_wide_options {
            match (egress, server_wide_options.authority_in_target) {
                (EgressProtocol::Negotiated | EgressProtocol::Http1, _) => {
                    RequestTargetForm::Asterisk
                }
                (EgressProtocol::Http2 | EgressProtocol::Http3, true) => {
                    RequestTargetForm::AsteriskAbsolute
                }
                (EgressProtocol::Http2, false) => RequestTargetForm::Asterisk,
                (EgressProtocol::Http3, false) => RequestTargetForm::AsteriskAuthorityOmitted,
            }
        } else {
            match mode {
                ForwardMode::ExtendedConnect => RequestTargetForm::Absolute,
                ForwardMode::Normal if parts.method == http::Method::CONNECT => {
                    RequestTargetForm::Authority
                }
                ForwardMode::Normal
                    if matches!(egress, EgressProtocol::Http2 | EgressProtocol::Http3) =>
                {
                    RequestTargetForm::Absolute
                }
                ForwardMode::Normal | ForwardMode::H1Upgrade => RequestTargetForm::Origin,
            }
        };
        if target_form == RequestTargetForm::AsteriskAuthorityOmitted {
            // Authority-free HTTP/3 `OPTIONS *` forwarding remains fail-closed
            // until forwarding parity explicitly supports omitting `:authority`.
            return Err(AioductError::Unsupported(
                "HTTP/3 forwarding cannot encode authority-free OPTIONS *".to_owned(),
            ));
        }
        let authority_override = matches!(
            target_form,
            RequestTargetForm::Absolute
                | RequestTargetForm::Authority
                | RequestTargetForm::AsteriskAuthorityOmitted
                | RequestTargetForm::AsteriskAbsolute
        )
        .then_some(&wire_authority);
        let final_request_uri = request_uri(&full_uri, target_form, authority_override)?;
        let h3_asterisk_authority = (egress == EgressProtocol::Http3)
            .then_some(server_wide_options)
            .flatten()
            .map(|_| {
                if target_form == RequestTargetForm::AsteriskAuthorityOmitted {
                    ForwardAsteriskAuthority::Omit
                } else {
                    ForwardAsteriskAuthority::Include
                }
            });
        let deferred_target = (egress == EgressProtocol::Negotiated).then(|| {
            Ok::<_, AioductError>(DeferredForwardTarget {
                h1_uri: request_uri(
                    &full_uri,
                    if server_wide_options.is_some() {
                        RequestTargetForm::Asterisk
                    } else {
                        RequestTargetForm::Origin
                    },
                    None,
                )?,
                h2_h3_uri: request_uri(
                    &full_uri,
                    if server_wide_options.is_some() {
                        RequestTargetForm::AsteriskAbsolute
                    } else {
                        RequestTargetForm::Absolute
                    },
                    Some(&wire_authority),
                )?,
                h2_uses_h1_translation: server_wide_options
                    .is_some_and(|options| !options.authority_in_target),
            })
        });
        let deferred_target = deferred_target.transpose()?;
        let semantic_request_target = match target_form {
            RequestTargetForm::Origin => final_request_uri.clone(),
            RequestTargetForm::Absolute => request_uri(&full_uri, RequestTargetForm::Origin, None)?,
            RequestTargetForm::Authority => request_uri(
                &full_uri,
                RequestTargetForm::Authority,
                Some(&wire_authority),
            )?,
            RequestTargetForm::Asterisk
            | RequestTargetForm::AsteriskAuthorityOmitted
            | RequestTargetForm::AsteriskAbsolute => Uri::from_static("*"),
        };
        let signing_target = if matches!(
            target_form,
            RequestTargetForm::Authority
                | RequestTargetForm::Asterisk
                | RequestTargetForm::AsteriskAuthorityOmitted
                | RequestTargetForm::AsteriskAbsolute
        ) {
            pathless_absolute_uri(&full_uri, Some(&wire_authority))?
        } else {
            request_uri(
                &full_uri,
                RequestTargetForm::Absolute,
                Some(&wire_authority),
            )?
        };

        let request_version = match egress {
            EgressProtocol::Negotiated | EgressProtocol::Http1 => http::Version::HTTP_11,
            EgressProtocol::Http2 if target_form == RequestTargetForm::Asterisk => {
                http::Version::HTTP_11
            }
            EgressProtocol::Http2 => http::Version::HTTP_2,
            EgressProtocol::Http3 => http::Version::HTTP_3,
        };
        let request_header_protocol = header_protocol_for_egress(egress);
        let deferred_te = (request_header_protocol == HeaderProtocol::Negotiated)
            .then(|| hop_by_hop::deferred_te(&parts.headers, downstream_accepts_trailers))
            .flatten();
        let final_trailer_policy = hop_by_hop::sanitize_request(
            &mut parts.headers,
            request_header_protocol,
            mode == ForwardMode::H1Upgrade,
            downstream_accepts_trailers,
        )?;
        // Connection-nominated fields are removed by sanitization. Host is
        // generated control data for the selected wire authority, so restore
        // its canonical value only after that removal is complete.
        rewrite_host(&mut parts.headers, &wire_authority)?;
        let mut request_trailers = rewritten_trailer_policy.clone();
        request_trailers.merge(final_trailer_policy);
        match egress {
            EgressProtocol::Negotiated => request_trailers.defer_to_connection(&parts.headers),
            EgressProtocol::Http1 => request_trailers.restrict_to_declaration(&parts.headers),
            EgressProtocol::Http2 | EgressProtocol::Http3 => {}
        }

        Ok(Self {
            full_uri,
            request_uri: final_request_uri,
            request_version,
            protocol_hint,
            deferred_te,
            egress,
            deferred_target,
            h3_asterisk_authority,
            signing_target: ForwardSigningTarget {
                target_uri: signing_target,
                semantic_request_target,
            },
            response_headers: ResponseHeaderPolicy::new(
                downstream_protocol,
                downstream_method.clone(),
                downstream_accepts_trailers,
                h1_upgrade_offer,
            ),
            request_trailers,
        })
    }

    pub fn full_uri(&self) -> &Uri {
        &self.full_uri
    }

    pub fn protocol_hint(&self) -> ProtocolHint {
        self.protocol_hint
    }

    pub(super) fn is_negotiated(&self) -> bool {
        self.egress == EgressProtocol::Negotiated
    }

    pub fn response_header_policy(&self) -> ResponseHeaderPolicy {
        self.response_headers.clone()
    }

    pub fn request_trailer_policy(&self) -> TrailerPolicy {
        self.request_trailers.clone()
    }

    pub fn apply(
        &self,
        parts: &mut http::request::Parts,
        body_is_end_stream: bool,
    ) -> Result<(), AioductError> {
        parts.uri = self.request_uri.clone();
        parts.version = self.request_version;
        parts.extensions.insert(self.protocol_hint);
        if let Some(deferred_te) = self.deferred_te {
            parts.extensions.insert(deferred_te);
        }
        if let Some(target) = &self.deferred_target {
            parts.extensions.insert(target.clone());
        }
        if let Some(authority) = self.h3_asterisk_authority {
            parts.extensions.insert(authority);
        }
        if body_is_end_stream {
            parts.headers.remove(http::header::TRAILER);
        }
        let framing = DeferredForwardFraming {
            has_body: !body_is_end_stream,
            has_trailer_declaration: parts.headers.contains_key(http::header::TRAILER),
        };
        if self.is_negotiated() {
            parts.extensions.insert(framing);
            parts
                .extensions
                .insert(DeferredForwardTrailers(self.request_trailers.clone()));
        } else if self.request_version == http::Version::HTTP_11 {
            framing.apply(&mut parts.headers, self.request_version)?;
        }
        parts.extensions.insert(self.signing_target.clone());
        Ok(())
    }
}

fn apply_http11_request_framing(
    headers: &mut HeaderMap,
    has_body: bool,
    has_trailer_declaration: bool,
) -> Result<(), AioductError> {
    headers.remove(http::header::TRANSFER_ENCODING);
    if !has_body {
        headers.remove(http::header::TRAILER);
        return Ok(());
    }
    if has_trailer_declaration || !headers.contains_key(http::header::CONTENT_LENGTH) {
        headers.remove(http::header::CONTENT_LENGTH);
        headers.insert(
            http::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    Ok(())
}

fn header_protocol_for_egress(egress: EgressProtocol) -> HeaderProtocol {
    match egress {
        EgressProtocol::Negotiated => HeaderProtocol::Negotiated,
        EgressProtocol::Http1 => HeaderProtocol::Http11,
        EgressProtocol::Http2 => HeaderProtocol::Http2,
        EgressProtocol::Http3 => HeaderProtocol::Http3,
    }
}

fn header_protocol_for_version(version: http::Version) -> Result<HeaderProtocol, AioductError> {
    match version {
        http::Version::HTTP_10 => Ok(HeaderProtocol::Http10),
        http::Version::HTTP_11 => Ok(HeaderProtocol::Http11),
        http::Version::HTTP_2 => Ok(HeaderProtocol::Http2),
        http::Version::HTTP_3 => Ok(HeaderProtocol::Http3),
        _ => Err(AioductError::Unsupported(format!(
            "forwarding downstream HTTP version {version:?} is not supported"
        ))),
    }
}

fn egress_for_hint(hint: ProtocolHint) -> EgressProtocol {
    match hint {
        ProtocolHint::Auto | ProtocolHint::AdaptiveH2c => EgressProtocol::Negotiated,
        ProtocolHint::AutoHttp1 | ProtocolHint::Http1 => EgressProtocol::Http1,
        ProtocolHint::Http2 | ProtocolHint::H2c => EgressProtocol::Http2,
        ProtocolHint::Http3 => EgressProtocol::Http3,
    }
}

fn egress_for_explicit_version(version: http::Version) -> Result<EgressProtocol, AioductError> {
    match version {
        http::Version::HTTP_10 | http::Version::HTTP_11 => Ok(EgressProtocol::Http1),
        http::Version::HTTP_2 => Ok(EgressProtocol::Http2),
        http::Version::HTTP_3 => Ok(EgressProtocol::Http3),
        _ => Err(AioductError::Unsupported(format!(
            "forward hook selected unsupported HTTP version {version:?}"
        ))),
    }
}

fn validate_method_rewrite(
    downstream_method: &http::Method,
    upstream_method: &http::Method,
) -> Result<(), AioductError> {
    let downstream_class = method_semantic_class(downstream_method);
    let upstream_class = method_semantic_class(upstream_method);
    if downstream_class != upstream_class {
        return Err(AioductError::Unsupported(format!(
            "forward hooks cannot rewrite {downstream_method} to {upstream_method} across HEAD or CONNECT response semantic classes"
        )));
    }
    Ok(())
}

fn method_semantic_class(method: &http::Method) -> MethodSemanticClass {
    if *method == http::Method::HEAD {
        MethodSemanticClass::Head
    } else if *method == http::Method::CONNECT {
        MethodSemanticClass::Connect
    } else {
        MethodSemanticClass::Ordinary
    }
}

fn resolve_hook_uri(
    rewritten_uri: &Uri,
    hook_uri: &Uri,
    method: &http::Method,
) -> Result<(Uri, Option<ServerWideOptions>), AioductError> {
    if hook_uri.path() == "*" {
        if hook_uri.path_and_query().map(|value| value.as_str()) != Some("*") {
            return Err(AioductError::InvalidUrl(
                "the asterisk request target must not include a query".to_owned(),
            ));
        }
        if *method != http::Method::OPTIONS {
            return Err(AioductError::Unsupported(
                "the asterisk request target is only valid for OPTIONS".to_owned(),
            ));
        }
        return match (hook_uri.scheme(), hook_uri.authority()) {
            (None, None) => Ok((
                rewritten_uri.clone(),
                Some(ServerWideOptions {
                    authority_in_target: false,
                }),
            )),
            (Some(_), Some(authority)) => {
                validate_authority(authority)?;
                Ok((
                    hook_uri.clone(),
                    Some(ServerWideOptions {
                        authority_in_target: true,
                    }),
                ))
            }
            _ => Err(AioductError::InvalidUrl(format!(
                "forward: invalid asterisk request target `{hook_uri}`"
            ))),
        };
    }

    match (hook_uri.scheme(), hook_uri.authority()) {
        (Some(_), Some(authority)) => {
            validate_authority(authority)?;
            if !hook_uri.path().is_empty() && !hook_uri.path().starts_with('/') {
                return Err(AioductError::InvalidUrl(
                    "forward: absolute request targets must use an absolute path".to_owned(),
                ));
            }
            if hook_uri.path_and_query().is_none() && *method == http::Method::OPTIONS {
                return Ok((
                    hook_uri.clone(),
                    Some(ServerWideOptions {
                        authority_in_target: true,
                    }),
                ));
            }
            normalize_absolute_hook_uri(hook_uri).map(|uri| (uri, None))
        }
        (None, None) if hook_uri.path().starts_with('/') => {
            let mut uri_parts = rewritten_uri.clone().into_parts();
            uri_parts.path_and_query = hook_uri.path_and_query().cloned();
            Uri::from_parts(uri_parts)
                .map(|uri| (uri, None))
                .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
        }
        (None, Some(authority)) if *method == http::Method::CONNECT => {
            validate_authority(authority)?;
            let mut uri_parts = rewritten_uri.clone().into_parts();
            uri_parts.authority = Some(authority.clone());
            uri_parts.path_and_query = Some(PathAndQuery::from_static("/"));
            Uri::from_parts(uri_parts)
                .map(|uri| (uri, None))
                .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
        }
        _ => Err(AioductError::InvalidUrl(format!(
            "forward: unsupported request target `{hook_uri}`"
        ))),
    }
}

//= references/rfc/rfc9112.txt#section-3.2.1
//# When making a request directly to an origin server, other than a
//# CONNECT or server-wide OPTIONS request (as detailed below), a client
//# MUST send only the absolute path and query components of the target
//# URI as the request-target.  If the target URI's path component is
//# empty, the client MUST send "/" as the path within the origin-form of
//# request-target.
fn normalize_absolute_hook_uri(uri: &Uri) -> Result<Uri, AioductError> {
    let path_and_query = match uri.path_and_query() {
        Some(path_and_query) if !path_and_query.as_str().starts_with('?') => {
            return Ok(uri.clone());
        }
        Some(path_and_query) => format!("/{}", path_and_query.as_str())
            .parse()
            .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))?,
        None => PathAndQuery::from_static("/"),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query);
    Uri::from_parts(parts).map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
}

fn pathless_absolute_uri(
    uri: &Uri,
    authority: Option<&http::uri::Authority>,
) -> Result<Uri, AioductError> {
    let scheme = uri
        .scheme()
        .ok_or_else(|| AioductError::InvalidUrl("forward: final URI has no scheme".into()))?;
    let authority = authority
        .ok_or_else(|| AioductError::InvalidUrl("forward: final URI has no authority".into()))?;
    format!("{scheme}://{authority}")
        .parse()
        .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
}

pub struct ForwardRewrite<'a> {
    pub upstream: &'a Uri,
    pub strip_prefix: Option<&'a str>,
    pub preserve_host: bool,
    pub forward_headers: &'a [HeaderName],
    pub extra_headers: &'a HeaderMap,
    pub remove_headers: &'a [HeaderName],
}

pub struct ForwardRewriteResult {
    pub uri: Uri,
    pub inbound_target: InboundRequestTarget,
    pub trailer_policy: TrailerPolicy,
}

pub fn rewrite_for_upstream(
    parts: &mut http::request::Parts,
    rewrite: ForwardRewrite<'_>,
) -> Result<ForwardRewriteResult, AioductError> {
    hop_by_hop::validate_inbound_request_headers(parts.version, &mut parts.headers)?;
    let inbound_target = InboundRequestTarget::capture(parts)?;
    let trailer_policy = TrailerPolicy::capture_request_for_version(&parts.headers, parts.version);
    let preserve_upgrade = is_h1_upgrade_request(&parts.headers);
    let preserve_h2c_settings = preserve_upgrade && hop_by_hop::is_h2c_upgrade(&parts.headers);
    let mut preserved_names = rewrite.forward_headers.to_vec();
    if !preserved_names.contains(&http::header::TE) {
        preserved_names.push(http::header::TE);
    }
    let mut forwarded_values = Vec::new();
    let mut visited_names = Vec::new();
    for name in preserved_names {
        if name == HOST || visited_names.contains(&name) {
            continue;
        }
        visited_names.push(name.clone());
        let connection_nominated = trailer_policy.connection_names().contains(&name);
        let controlled_exception = name == http::header::TE
            || (preserve_upgrade && name == http::header::UPGRADE)
            || (preserve_h2c_settings && name == "http2-settings");
        if connection_nominated && !controlled_exception {
            continue;
        }
        forwarded_values.extend(
            parts
                .headers
                .get_all(&name)
                .iter()
                .cloned()
                .map(|value| (name.clone(), value)),
        );
    }

    hop_by_hop::strip_hop_by_hop_with_policy(&mut parts.headers, &trailer_policy);
    // RFC 7838 §5: `Alt-Used` identifies the alternative service used by the
    // downstream client to reach this intermediary; strip it on ingress unless
    // explicitly forwarded via `forward_headers` / `extra_headers`.
    parts.headers.remove(&crate::http_field::ALT_USED);

    let upstream_scheme = rewrite
        .upstream
        .scheme()
        .map(super::scheme::canonical_http_scheme)
        .transpose()?
        .unwrap_or(Scheme::HTTP);
    let upstream_authority = rewrite
        .upstream
        .authority()
        .cloned()
        .ok_or_else(|| AioductError::InvalidUrl("forward: upstream has no authority".into()))?;
    validate_authority(&upstream_authority)?;

    let server_wide_options_authority_in_target =
        inbound_target.server_wide_options_authority_in_target();
    let is_server_wide_options = server_wide_options_authority_in_target.is_some();
    let original_path = if is_server_wide_options
        || (parts.method == http::Method::CONNECT && parts.uri.path().is_empty())
        || parts.uri.path().is_empty()
    {
        "/"
    } else {
        parts.uri.path()
    };
    let path_after_strip = match rewrite.strip_prefix {
        Some(prefix) => {
            let stripped = original_path.strip_prefix(prefix).unwrap_or(original_path);
            if stripped.is_empty() || !stripped.starts_with('/') {
                format!("/{stripped}")
            } else {
                stripped.to_owned()
            }
        }
        None => original_path.to_owned(),
    };

    let upstream_base = rewrite.upstream.path().trim_end_matches('/');
    let combined_path = if upstream_base.is_empty() {
        path_after_strip
    } else {
        format!("{upstream_base}{path_after_strip}")
    };
    let path_and_query = if let Some(query) = parts.uri.query() {
        format!("{combined_path}?{query}")
    } else {
        combined_path
    };
    let path_and_query: PathAndQuery = path_and_query
        .parse()
        .map_err(|error| AioductError::InvalidUrl(format!("forward: invalid path: {error}")))?;

    let mut uri_parts = UriParts::default();
    uri_parts.scheme = Some(upstream_scheme);
    uri_parts.authority = Some(upstream_authority.clone());
    uri_parts.path_and_query = Some(path_and_query);
    let full_uri = Uri::from_parts(uri_parts)
        .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))?;

    //= references/rfc/rfc9112.txt#section-3.2.2
    //# When a proxy receives a request with an absolute-form of request-
    //# target, the proxy MUST ignore the received Host header field (if any)
    //# and instead replace it with the host information of the request-
    //# target.  A proxy that forwards such a request MUST generate a new
    //# Host field value based on the received request-target rather than
    //# forward the received Host field value.
    if rewrite.preserve_host {
        if let Some(authority) = inbound_target.preserved_authority() {
            rewrite_host(&mut parts.headers, authority)?;
        }
    } else {
        rewrite_host(&mut parts.headers, &upstream_authority)?;
    }

    for name in visited_names {
        parts.headers.remove(name);
    }
    for (name, value) in forwarded_values {
        parts.headers.append(name, value);
    }
    for (name, value) in rewrite.extra_headers {
        parts.headers.insert(name, value.clone());
    }
    for name in rewrite.remove_headers {
        parts.headers.remove(name);
    }

    parts.uri = match server_wide_options_authority_in_target {
        Some(true) => request_uri(
            &full_uri,
            RequestTargetForm::AsteriskAbsolute,
            full_uri.authority(),
        )?,
        Some(false) => Uri::from_static("*"),
        None => full_uri.clone(),
    };
    Ok(ForwardRewriteResult {
        uri: full_uri,
        inbound_target,
        trailer_policy,
    })
}

//= references/rfc/rfc9110.txt#section-7.2
//# A user agent MUST generate a Host header field in a request
//# unless it sends that information as an ":authority" pseudo-header
//# field.
//
//= references/rfc/rfc9112.txt#section-3.2
//# A client MUST send a Host header field (Section 7.2 of [HTTP]) in all
//# HTTP/1.1 request messages.  If the target URI includes an authority
//# component, then a client MUST send a field value for Host that is
//# identical to that authority component, excluding any userinfo
//# subcomponent and its "@" delimiter (Section 4.2 of [HTTP]).  If the
//# authority component is missing or undefined for the target URI, then
//# a client MUST send a Host header field with an empty field value.
fn rewrite_host(
    headers: &mut HeaderMap,
    authority: &http::uri::Authority,
) -> Result<(), AioductError> {
    let host = authority.as_str().parse::<HeaderValue>().map_err(|error| {
        AioductError::InvalidHeader(format!("invalid upstream Host field: {error}"))
    })?;
    headers.remove(HOST);
    headers.insert(HOST, host);
    Ok(())
}

fn forwarded_authority(
    headers: &mut HeaderMap,
    fallback: &http::uri::Authority,
    require_host: bool,
    preserved_authority: Option<&http::uri::Authority>,
) -> Result<http::uri::Authority, AioductError> {
    match single_host_field(headers)? {
        HostField::Authority(host) => Ok(host),
        HostField::Missing if require_host => {
            let authority = preserved_authority.ok_or_else(|| {
                AioductError::InvalidHeader(
                    "preserve_host requires an inbound authority or Host field".to_owned(),
                )
            })?;
            rewrite_host(headers, authority)?;
            Ok(authority.clone())
        }
        HostField::Empty if require_host => Err(AioductError::InvalidHeader(
            "preserve_host cannot use an empty Host field as an upstream authority".to_owned(),
        )),
        HostField::Missing | HostField::Empty => {
            rewrite_host(headers, fallback)?;
            Ok(fallback.clone())
        }
    }
}

fn request_uri(
    full_uri: &Uri,
    target_form: RequestTargetForm,
    authority_override: Option<&http::uri::Authority>,
) -> Result<Uri, AioductError> {
    match target_form {
        RequestTargetForm::Origin => full_uri
            .path_and_query()
            .map(|path_and_query| path_and_query.as_str())
            .unwrap_or("/")
            .parse()
            .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}"))),
        RequestTargetForm::Absolute => {
            let Some(authority) = authority_override else {
                return Ok(full_uri.clone());
            };
            if full_uri.path_and_query().is_none() {
                return pathless_absolute_uri(full_uri, Some(authority));
            }
            let mut parts = full_uri.clone().into_parts();
            parts.authority = Some(authority.clone());
            Uri::from_parts(parts)
                .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
        }
        RequestTargetForm::Authority => authority_override
            .or_else(|| full_uri.authority())
            .ok_or_else(|| AioductError::InvalidUrl("forward: final URI has no authority".into()))?
            .as_str()
            .parse()
            .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}"))),
        //= references/rfc/rfc9112.txt#section-3.2.4
        //# When a client wishes to request OPTIONS for the server as a whole, as
        //# opposed to a specific named resource of that server, the client MUST
        //# send only "*" (%x2A) as the request-target.
        //
        //= references/rfc/rfc9112.txt#section-3.2.4
        //# If a proxy receives an OPTIONS request with an absolute-form of
        //# request-target in which the URI has an empty path and no query
        //# component, then the last proxy on the request chain MUST send a
        //# request-target of "*" when it forwards the request to the indicated
        //# origin server.
        RequestTargetForm::Asterisk => Ok(Uri::from_static("*")),
        // `http::Uri` cannot represent a scheme without an authority. The H3
        // encoder consumes `ForwardAsteriskAuthority` to omit `:authority` for
        // the distinct `AsteriskAuthorityOmitted` form.
        RequestTargetForm::AsteriskAuthorityOmitted | RequestTargetForm::AsteriskAbsolute => {
            let mut parts = full_uri.clone().into_parts();
            parts.authority = authority_override.cloned();
            parts.path_and_query = Some(PathAndQuery::from_static("*"));
            Uri::from_parts(parts)
                .map_err(|error| AioductError::InvalidUrl(format!("forward: {error}")))
        }
    }
}

#[cfg(test)]
mod tests;
