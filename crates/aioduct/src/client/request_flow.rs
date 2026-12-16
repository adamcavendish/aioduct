use std::net::SocketAddr;

use bytes::Bytes;
use http::header::{
    CONTENT_ENCODING, CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, COOKIE,
    HOST, HeaderMap, HeaderName, HeaderValue, LAST_MODIFIED, LOCATION, PROXY_AUTHORIZATION,
    REFERER,
};
use http::{Method, StatusCode, Uri};

use super::{HttpEngineCore, ResponseProcessing, boxed_response_from_bytes};
use crate::cache::{can_store_request, can_store_response};
use crate::digest_fields::{self, ContentDigestBody};
use crate::error::AioductError;
use crate::mode::{BoxRuntimeBody, ExecutionMode, SendMode};
use crate::pool::PoolOrigin;
use crate::redirect::RedirectAction;
use crate::response::{Response, ResponseBody};
use crate::runtime::RuntimeCompletion;

/// RFC 3230 `Digest` field listed in RFC 9110 Section 15.4 item 5.
/// Kept distinct from RFC 9530 `Content-Digest`, which automatic digesting
/// generates per attempt when a body is present.
const DIGEST: HeaderName = HeaderName::from_static("digest");

fn remove_cookie_contribution(headers: &mut HeaderMap, contribution: &HeaderValue) {
    let Some(existing) = headers.get(COOKIE) else {
        return;
    };
    let (Ok(existing), Ok(contribution)) = (existing.to_str(), contribution.to_str()) else {
        return;
    };
    let mut parts = existing
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    for owned_part in contribution
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        if let Some(index) = parts.iter().rposition(|part| part == owned_part) {
            parts.remove(index);
        }
    }

    if parts.is_empty() {
        headers.remove(COOKIE);
    } else if let Ok(value) = parts.join("; ").parse() {
        headers.insert(COOKIE, value);
    }
}

pub(crate) enum CacheLookupOutcome<M: ExecutionMode = SendMode> {
    Fresh(Box<Response<ResponseBody<M>>>),
    Stale(crate::cache::CachedResponse),
    Miss,
}

pub(super) type RedirectResult = (Uri, Method, Option<Bytes>, Option<String>);

pub(super) enum RedirectReplayBody {
    Empty,
    Buffered(Bytes),
    OneShot,
}

pub(super) enum PostExecuteAction {
    Done,
    Redirect {
        uri: Uri,
        method: Method,
        body: Option<Bytes>,
        /// Effective fragment after this redirect hop (RFC 9110 §10.2.2).
        fragment: Option<String>,
    },
}

fn strip_content_headers(headers: &mut HeaderMap) {
    //= references/rfc/rfc9110.txt#section-15.4
    //# 5.  If the request method has been changed to GET or HEAD, remove
    //#     content-specific header fields, including (but not limited to)
    //#     Content-Encoding, Content-Language, Content-Location,
    //#     Content-Type, Content-Length, Digest, Last-Modified.
    headers.remove(CONTENT_ENCODING);
    headers.remove(CONTENT_LANGUAGE);
    headers.remove(CONTENT_LOCATION);
    headers.remove(CONTENT_TYPE);
    headers.remove(CONTENT_LENGTH);
    headers.remove(DIGEST);
    headers.remove(LAST_MODIFIED);
}

fn preserve_redirect_body(
    status: StatusCode,
    current_method: Method,
    body_for_replay: RedirectReplayBody,
) -> Result<(Method, Option<Bytes>), AioductError> {
    match body_for_replay {
        RedirectReplayBody::Buffered(body) => Ok((current_method, Some(body))),
        RedirectReplayBody::Empty => Ok((current_method, None)),
        RedirectReplayBody::OneShot => Err(AioductError::Redirect(format!(
            "cannot replay streaming body for {} redirect",
            status.as_u16()
        ))),
    }
}

impl std::fmt::Debug for PostExecuteAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Done => write!(f, "Done"),
            Self::Redirect { uri, method, .. } => f
                .debug_struct("Redirect")
                .field("uri", uri)
                .field("method", method)
                .finish(),
        }
    }
}

// ── Shared helpers (no runtime/connector bounds) ─────────────────────────────

impl<B> HttpEngineCore<B> {
    #[cold]
    #[inline(never)]
    pub(crate) fn apply_automatic_content_digest(
        &self,
        enabled: bool,
        headers: &mut HeaderMap,
        body: &ContentDigestBody,
    ) -> Result<(), AioductError> {
        if !enabled || digest_fields::has_content_digest(headers) {
            return Ok(());
        }

        match body {
            ContentDigestBody::None => Ok(()),
            ContentDigestBody::Buffered(body) => {
                digest_fields::insert_sha256_content_digest(headers, body).map_err(|source| {
                    AioductError::InvalidHeader(format!(
                        "generated Content-Digest header value is invalid: {source}"
                    ))
                })
            }
            ContentDigestBody::Unavailable => Err(AioductError::Unsupported(
                "automatic Content-Digest requires a buffered request body or an explicit Content-Digest header"
                    .to_owned(),
            )),
        }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn prepare_final_request_signature<ReqBody>(
        &self,
        target_uri: &Uri,
        request: &mut http::Request<ReqBody>,
    ) -> Result<Option<crate::message_signatures::PreparedAutomaticMessageSignature>, AioductError>
    {
        if let Some(ref message_signature) = self.message_signature {
            let method = request.method().clone();
            let forward_target = request
                .extensions()
                .get::<crate::forward::dispatch_plan::ForwardSigningTarget>()
                .cloned();
            let signature_target_uri = forward_target
                .as_ref()
                .map_or(target_uri, |target| target.target_uri());
            let request_target = forward_target.as_ref().map_or_else(
                || request.uri().clone(),
                |target| target.semantic_request_target().clone(),
            );
            return Ok(Some(message_signature.prepare_headers(
                &method,
                signature_target_uri,
                &request_target,
                request.headers_mut(),
            )?));
        }
        Ok(None)
    }

    pub(super) fn redirected_force_addr(
        &self,
        current: &Uri,
        next: &Uri,
        force_addr: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        let addr = force_addr?;
        if !self.client_side_load_balancing {
            return Some(addr);
        }
        // Match the pool's origin identity even when a relative redirect
        // rewrites an IPv6 literal to its compressed form.
        let from = PoolOrigin::new(current.scheme()?.clone(), current.authority()?);
        let to = PoolOrigin::new(next.scheme()?.clone(), next.authority()?);
        (from == to).then_some(addr)
    }

    #[cold]
    #[inline(never)]
    pub(super) fn maybe_upgrade_hsts(&self, uri: Uri) -> Uri {
        //= references/rfc/rfc6797.txt#section-8.3
        //# 5.  If, when performing domain name matching any superdomain match
        //#     with an asserted includeSubDomains directive is found, or, if no
        //#     superdomain matches with asserted includeSubDomains directives
        //#     are found and a congruent match is found (with or without an
        //#     asserted includeSubDomains directive), then before proceeding
        //#     with the load:
        //#
        //#        The UA MUST replace the URI scheme with "https" [RFC2818], and
        //#
        //#        if the URI contains an explicit port component of "80", then
        //#        the UA MUST convert the port component to be "443", or
        //#
        //#        if the URI contains an explicit port component that is not
        //#        equal to "80", the port component value MUST be preserved;
        //#        otherwise,
        //#
        //#        if the URI does not contain an explicit port component, the UA
        //#        MUST NOT add one.
        if let Some(ref hsts) = self.hsts
            && uri.scheme() == Some(&http::uri::Scheme::HTTP)
            && let Some(authority) = uri.authority()
            && hsts.should_upgrade(authority.host())
        {
            let host = authority.host();
            let port = authority.port_u16();
            let authority_str = match port {
                None => host.to_owned(),
                Some(80) => format!("{host}:443"),
                Some(p) => format!("{host}:{p}"),
            };
            let upgraded = format!(
                "https://{}{}",
                authority_str,
                uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
            );
            if let Ok(new_uri) = upgraded.parse() {
                return new_uri;
            }
        }
        uri
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(super) fn apply_default_headers(&self, headers: &mut HeaderMap) {
        self.apply_default_headers_with(headers, false);
    }

    #[inline]
    pub(super) fn default_headers_for(&self, skip_accept_encoding: bool) -> &HeaderMap {
        if skip_accept_encoding {
            &self.default_headers
        } else {
            &self.default_headers_with_accept_encoding
        }
    }

    /// Apply default headers; when `skip_accept_encoding` is set or the request
    /// carries a `Range` header, the automatic `Accept-Encoding` header is not
    /// added (per-request `no_decompression` or RFC 9110 byte-range safety).
    pub(super) fn apply_default_headers_with(
        &self,
        headers: &mut HeaderMap,
        skip_accept_encoding: bool,
    ) {
        if headers.is_empty() {
            let defaults = self.default_headers_for(skip_accept_encoding);
            if !defaults.is_empty() {
                *headers = defaults.clone();
            }
            return;
        }
        if !self.default_headers.is_empty() {
            for (name, value) in self.default_headers.iter() {
                if !headers.contains_key(name) {
                    headers.insert(name, value.clone());
                }
            }
        }
        if skip_accept_encoding || headers.contains_key(http::header::RANGE) {
            return;
        }
        if let Some(ref val) = self.accept_encoding_header
            && !headers.contains_key(http::header::ACCEPT_ENCODING)
        {
            headers.insert(http::header::ACCEPT_ENCODING, val.clone());
        }
    }

    pub(super) fn cache_lookup<M: ExecutionMode>(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
    ) -> (CacheLookupOutcome<M>, Option<std::time::Duration>) {
        if let Some(ref cache) = self.cache {
            match cache.lookup(method, uri, headers) {
                crate::cache::CacheLookup::Fresh(cached) => {
                    let http_resp = cached.into_http_response::<M>();
                    (
                        CacheLookupOutcome::Fresh(Box::new(Response::from_boxed(
                            http_resp,
                            uri.clone(),
                        ))),
                        None,
                    )
                }
                crate::cache::CacheLookup::Stale {
                    validators,
                    cached,
                    stale_if_error,
                } => {
                    validators.apply_to_request(headers);
                    (CacheLookupOutcome::Stale(cached), stale_if_error)
                }
                crate::cache::CacheLookup::Miss => (CacheLookupOutcome::Miss, None),
            }
        } else {
            (CacheLookupOutcome::Miss, None)
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn prepare_request_headers_tracking(
        &self,
        uri: &Uri,
        site_for_cookies: Option<&str>,
        headers: &mut HeaderMap,
    ) -> Option<HeaderValue> {
        if let Some(netrc) = &self.netrc {
            netrc.apply(headers, uri);
        }

        let applied_cookie_header = if let Some(jar) = &self.cookie_jar
            && let Some(authority) = uri.authority()
        {
            let is_secure = uri.scheme() == Some(&http::uri::Scheme::HTTPS);
            let path = uri.path();
            jar.apply_to_request_tracking(
                authority.host(),
                is_secure,
                path,
                site_for_cookies,
                headers,
            )
        } else {
            None
        };

        // Signed Host fields must exist before signing. Otherwise, only the
        // HTTP/1 transport synthesizes Host once the protocol is known.
        if self
            .message_signature
            .as_ref()
            .is_some_and(|signature| signature.covers_host())
            && !headers.contains_key(HOST)
            && let Some(authority) = uri.authority()
            && let Ok(host_value) = authority.as_str().parse()
        {
            headers.insert(HOST, host_value);
        }
        applied_cookie_header
    }

    pub(super) fn refresh_replay_headers(
        &self,
        uri: &Uri,
        site_for_cookies: Option<&str>,
        previous_cookie_header: Option<&HeaderValue>,
        headers: &mut HeaderMap,
    ) -> Option<HeaderValue> {
        if let Some(previous_cookie_header) = previous_cookie_header {
            remove_cookie_contribution(headers, previous_cookie_header);
        }
        self.prepare_request_headers_tracking(uri, site_for_cookies, headers)
    }

    #[inline]
    pub(super) fn post_execute<RB>(
        &self,
        resp: &Response<RB>,
        current_method: &Method,
        current_uri: &Uri,
        headers: &mut HeaderMap,
        body_for_replay: RedirectReplayBody,
        original_fragment: Option<&str>,
    ) -> Result<PostExecuteAction, AioductError> {
        if let Some(ref cache) = self.cache {
            cache.invalidate(current_method, current_uri, resp.status(), resp.headers());
        }

        if let Some(jar) = &self.cookie_jar
            && let Some(authority) = current_uri.authority()
        {
            jar.store_from_response(authority.host(), current_uri.path(), resp.headers());
        }

        //= references/rfc/rfc6797.txt#section-8.1
        //# If an HTTP response is received over insecure transport, the UA
        //# MUST ignore any present STS header field(s).
        if let Some(ref hsts) = self.hsts
            && current_uri.scheme() == Some(&http::uri::Scheme::HTTPS)
            && let Some(authority) = current_uri.authority()
        {
            hsts.store_from_response(authority.host(), resp.headers());
        }

        if !resp.status().is_redirection()
            || resp.status() == StatusCode::NOT_MODIFIED
            || matches!(self.redirect_policy, crate::redirect::RedirectPolicy::None)
        {
            return Ok(PostExecuteAction::Done);
        }

        let redirect = self.process_redirect(
            resp,
            current_uri,
            current_method.clone(),
            body_for_replay,
            headers,
            original_fragment,
        )?;
        let Some((next_uri, next_method, next_body, effective_fragment)) = redirect else {
            return Ok(PostExecuteAction::Done);
        };

        let next_uri = self.maybe_upgrade_hsts(next_uri);

        if self.https_only && next_uri.scheme() != Some(&http::uri::Scheme::HTTPS) {
            return Err(AioductError::HttpsOnly(
                next_uri.scheme_str().unwrap_or("none").to_owned(),
            ));
        }

        Ok(PostExecuteAction::Redirect {
            uri: next_uri,
            method: next_method,
            body: next_body,
            fragment: effective_fragment,
        })
    }

    #[cold]
    #[inline(never)]
    pub(super) fn process_redirect<RB>(
        &self,
        resp: &Response<RB>,
        current_uri: &Uri,
        current_method: Method,
        body_for_replay: RedirectReplayBody,
        headers: &mut HeaderMap,
        original_fragment: Option<&str>,
    ) -> Result<Option<RedirectResult>, AioductError> {
        let status = resp.status();
        let location = resp
            .headers()
            .get(LOCATION)
            .ok_or_else(|| AioductError::Redirect("missing Location header".into()))?
            .to_str()
            .map_err(|e| AioductError::Other(Box::new(e)))?
            .to_owned();

        let (next_uri, effective_fragment) =
            super::resolve_redirect(current_uri, &location, original_fragment)?;
        let next_uri = self.maybe_upgrade_hsts(next_uri);

        if self
            .redirect_policy
            .check(current_uri, &next_uri, status, &current_method)
            == RedirectAction::Stop
        {
            return Ok(None);
        }

        let (next_method, next_body) = match status {
            //= references/rfc/rfc9110.txt#section-15.4.2
            //# For historical reasons, a user agent MAY change the
            //# |  request method from POST to GET for the subsequent request.
            //
            //= references/rfc/rfc9110.txt#section-15.4.3
            //# For historical reasons, a user agent MAY change the
            //# |  request method from POST to GET for the subsequent request.
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => {
                if current_method == Method::POST {
                    strip_content_headers(headers);
                    (Method::GET, None)
                } else {
                    preserve_redirect_body(status, current_method, body_for_replay)?
                }
            }
            //= references/rfc/rfc9110.txt#section-15.4.4
            //# A user agent can perform
            //# a retrieval request targeting that URI (a GET or HEAD request if
            //# using HTTP), which might also be redirected, and present the eventual
            //# result as an answer to the original request.
            StatusCode::SEE_OTHER => {
                if current_method == Method::GET || current_method == Method::HEAD {
                    (current_method, None)
                } else {
                    strip_content_headers(headers);
                    (Method::GET, None)
                }
            }
            //= references/rfc/rfc9110.txt#section-15.4.8
            //# The 307 (Temporary Redirect) status code indicates that the target
            //# resource resides temporarily under a different URI and the user agent
            //# MUST NOT change the request method if it performs an automatic
            //# redirection to that URI.
            //
            //= references/rfc/rfc9110.txt#section-15.4
            //# 307
            //# |  (Temporary Redirect) and 308 (Permanent Redirect) [RFC7538]
            //# |  were later added to unambiguously indicate method-preserving
            //# |  redirects
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT => {
                preserve_redirect_body(status, current_method, body_for_replay)?
            }
            _ => return Err(AioductError::Redirect("unexpected redirect status".into())),
        };

        if headers.contains_key(HOST)
            && let Some(authority) = next_uri.authority()
            && let Ok(host_value) = authority.as_str().parse()
        {
            headers.insert(HOST, host_value);
        }

        let same_origin = same_origin(current_uri, &next_uri);
        if !same_origin {
            headers.remove(http::header::AUTHORIZATION);
            headers.remove(COOKIE);
            headers.remove(PROXY_AUTHORIZATION);
            let sensitive_value_headers: Vec<_> = headers
                .iter()
                .filter(|(_, value)| value.is_sensitive())
                .map(|(name, _)| name.clone())
                .collect();
            for name in sensitive_value_headers {
                headers.remove(name);
            }
            for name in &self.sensitive_headers {
                headers.remove(name);
            }
        }

        if self.referer
            && !(current_uri.scheme() == Some(&http::uri::Scheme::HTTPS)
                && next_uri.scheme() != Some(&http::uri::Scheme::HTTPS))
        {
            let referer_value = if same_origin {
                format!(
                    "{}://{}{}",
                    current_uri.scheme_str().unwrap_or("http"),
                    current_uri.authority().map(|a| a.as_str()).unwrap_or(""),
                    current_uri.path()
                )
            } else {
                format!(
                    "{}://{}",
                    current_uri.scheme_str().unwrap_or("http"),
                    current_uri.authority().map(|a| a.as_str()).unwrap_or("")
                )
            };
            if let Ok(val) = HeaderValue::from_str(&referer_value) {
                headers.insert(REFERER, val);
            }
        }

        Ok(Some((next_uri, next_method, next_body, effective_fragment)))
    }

    /// Decompress a transport response when decompression is enabled.
    ///
    /// RFC 9110 §9.3.2: HEAD responses carry representation metadata without a
    /// body; do not strip `Content-Encoding` or `Content-Length` by running
    /// decompression.
    #[inline]
    pub(super) fn decompress_response_if_needed<M: ExecutionMode>(
        &self,
        resp: Response<ResponseBody<M>>,
        method: &Method,
        no_decompression: bool,
        max_download_bytes: Option<u64>,
    ) -> Result<Response<ResponseBody<M>>, AioductError> {
        if !no_decompression
            && !self.accept_encoding.is_empty()
            && *method != Method::HEAD
            && resp.headers().contains_key(CONTENT_ENCODING)
        {
            resp.decompress(&self.accept_encoding, max_download_bytes)
        } else {
            Ok(resp)
        }
    }

    #[inline]
    pub(super) fn should_cache_response(
        &self,
        bypass_cache: bool,
        method: &Method,
        request_headers: &HeaderMap,
        status: StatusCode,
        response_headers: &HeaderMap,
    ) -> bool {
        !bypass_cache
            && self.cache.is_some()
            && can_store_request(method, request_headers)
            && can_store_response(status, response_headers, request_headers)
    }

    pub(super) fn store_cached_response<M: ExecutionMode>(
        &self,
        processing: ResponseProcessing,
        status: StatusCode,
        headers: &HeaderMap,
        body_bytes: Bytes,
        fragment: Option<String>,
    ) -> Response<ResponseBody<M>> {
        let ResponseProcessing {
            method,
            uri,
            request_headers,
            request_time,
            ..
        } = processing;
        if let Some(ref cache) = self.cache {
            cache.store_with_request_time(
                &method,
                &uri,
                status,
                headers,
                &body_bytes,
                &request_headers,
                request_time,
            );
        }
        let cached_resp = boxed_response_from_bytes::<M>(status, headers, body_bytes);
        let mut response = Response::from_boxed(cached_resp, uri);
        response.set_fragment(fragment);
        response
    }

    pub(crate) async fn finalize_response<R: RuntimeCompletion, M: BoxRuntimeBody<R>>(
        &self,
        resp: Response<ResponseBody<M>>,
        processing: ResponseProcessing,
        max_download_bytes: Option<u64>,
    ) -> Result<(Response<ResponseBody<M>>, bool), AioductError> {
        let resp = self.decompress_response_if_needed(
            resp,
            &processing.method,
            processing.no_decompression,
            max_download_bytes,
        )?;
        let resp = match processing.read_timeout {
            Some(read_timeout) => resp.apply_read_timeout::<R>(read_timeout),
            None => resp,
        };
        let resp = match self.bandwidth_limiter.as_ref() {
            Some(limiter) => resp.apply_bandwidth_limit::<R>(limiter.clone()),
            None => resp,
        };

        let status = resp.status();
        if self.should_cache_response(
            processing.bypass_cache,
            &processing.method,
            &processing.request_headers,
            status,
            resp.headers(),
        ) {
            let headers = resp.headers().clone();
            let fragment = resp.fragment().map(str::to_owned);
            let body_bytes = resp.bytes().await?;
            let response =
                self.store_cached_response(processing, status, &headers, body_bytes, fragment);
            return Ok((response, true));
        }

        Ok((resp, false))
    }
}

fn effective_port(uri: &Uri) -> u16 {
    uri.port_u16().unwrap_or_else(|| {
        if uri.scheme() == Some(&http::uri::Scheme::HTTPS) {
            443
        } else {
            80
        }
    })
}

fn same_origin(a: &Uri, b: &Uri) -> bool {
    a.scheme() == b.scheme()
        && a.host()
            .map(|h| h.eq_ignore_ascii_case(b.host().unwrap_or("")))
            == Some(true)
        && effective_port(a) == effective_port(b)
}
