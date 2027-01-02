//! Thin internal fuzz facade for `client::request_flow` operations.
//!
//! Keeps [`PostExecuteAction`], [`RedirectReplayBody`], [`CacheLookupOutcome`],
//! [`ResponseProcessing`], and [`PoolOrigin`] crate-private.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::header::HeaderMap;
use http::{Method, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Full};

use super::ResponseProcessing;
use super::flow_core_fuzz_shim::FuzzFlowCore;
use super::request_flow::{CacheLookupOutcome, PostExecuteAction, RedirectReplayBody};
use crate::cache::CacheReceipt;
use crate::digest_fields::ContentDigestBody;
use crate::error::AioductError;
use crate::mode::SendMode;
use crate::pool::PoolOrigin;
use crate::response::{Response, ResponseBody};
use crate::runtime::{RuntimeCompletion, RuntimePoll};

/// Arguments for [`FuzzFlowCore::post_execute`].
pub struct FuzzPostExecuteArgs<'a> {
    /// HTTP status code of the simulated response.
    pub status: StatusCode,
    /// Simulated response headers.
    pub resp_headers: HeaderMap,
    /// Method of the completed request.
    pub method: &'a Method,
    /// URI of the completed request.
    pub uri: &'a Uri,
    /// Replay body class (`0` = empty, `1` = buffered `b"payload"`, `_` = one-shot).
    pub body_kind: u8,
    /// Optional fragment preserved from the initial request URI.
    pub original_fragment: Option<&'a str>,
}

/// Summary returned when `post_execute` triggers a redirect.
pub struct FuzzRedirectOutcome {
    /// Redirect target URI.
    pub uri: Uri,
    /// Rewritten method for the follow-up request.
    pub method: Method,
    /// Whether a replay body was retained.
    pub has_body: bool,
}

/// Arguments for [`FuzzFlowCore::finalize_and_probe_cache`].
pub struct FuzzFinalizeArgs {
    /// Request method associated with the response.
    pub method: Method,
    /// Request URI associated with the response.
    pub uri: Uri,
    /// Response status code.
    pub status: StatusCode,
    /// Response headers.
    pub resp_headers: HeaderMap,
    /// Raw (possibly encoded) response body bytes.
    pub wire_body: Bytes,
    /// Disable automatic response decompression.
    pub no_decompression: bool,
    /// Bypass cache storage and lookup.
    pub bypass_cache: bool,
    /// Optional response read timeout.
    pub read_timeout: Option<Duration>,
    /// Optional maximum download byte limit.
    pub max_download_bytes: Option<u64>,
}

impl FuzzFlowCore {
    /// Forward `HttpEngineCore::apply_default_headers_with`.
    pub fn apply_default_headers_with(&self, headers: &mut HeaderMap, skip_accept_encoding: bool) {
        self.0
            .apply_default_headers_with(headers, skip_accept_encoding);
    }

    /// Return whether the core has a precomputed `Accept-Encoding` header.
    pub fn has_accept_encoding_header(&self) -> bool {
        self.0.accept_encoding_header.is_some()
    }

    /// Run `prepare_request_headers_tracking` followed by `refresh_replay_headers`.
    pub fn prepare_and_refresh_headers(
        &self,
        uri: &Uri,
        site: Option<&str>,
        headers: &mut HeaderMap,
    ) {
        let auth = Default::default();
        let applied = self
            .0
            .prepare_request_headers_tracking(uri, site, auth, headers);
        self.0
            .refresh_replay_headers(uri, site, auth, applied.as_ref(), headers);
    }

    /// Forward `HttpEngineCore::apply_automatic_content_digest`.
    pub fn apply_automatic_content_digest(
        &self,
        enabled: bool,
        headers: &mut HeaderMap,
        body_kind: u8,
    ) -> Result<(), AioductError> {
        let body = match body_kind % 3 {
            0 => ContentDigestBody::None,
            1 => ContentDigestBody::Buffered(Bytes::from_static(b"digest-me")),
            _ => ContentDigestBody::Unavailable,
        };
        self.0
            .apply_automatic_content_digest(enabled, headers, &body)
    }

    /// Return `Some(should_upgrade)` if HSTS is enabled on the core.
    pub fn hsts_should_upgrade(&self, host: &str) -> Option<bool> {
        self.0.hsts.as_ref().map(|hsts| hsts.should_upgrade(host))
    }

    /// Forward `HttpEngineCore::post_execute` and summarize redirects.
    pub fn post_execute(
        &self,
        args: FuzzPostExecuteArgs<'_>,
        req_headers: &mut HeaderMap,
    ) -> Result<Option<FuzzRedirectOutcome>, AioductError> {
        let resp = make_response_send(
            args.status,
            args.resp_headers,
            Bytes::new(),
            args.uri.clone(),
        );
        let replay = match args.body_kind {
            0 => RedirectReplayBody::Empty,
            1 => RedirectReplayBody::Buffered(Bytes::from_static(b"payload")),
            _ => RedirectReplayBody::OneShot,
        };
        match self.0.post_execute(
            &resp,
            args.method,
            args.uri,
            req_headers,
            replay,
            args.original_fragment,
        )? {
            PostExecuteAction::Redirect {
                uri, method, body, ..
            } => Ok(Some(FuzzRedirectOutcome {
                uri,
                method,
                has_body: body.is_some(),
            })),
            _ => Ok(None),
        }
    }

    /// Forward `HttpEngineCore::maybe_upgrade_hsts`.
    pub fn maybe_upgrade_hsts(&self, uri: Uri) -> Uri {
        self.0.maybe_upgrade_hsts(uri)
    }

    /// Forward `HttpEngineCore::redirected_force_addr`.
    pub fn redirected_force_addr(
        &self,
        cur: &Uri,
        nxt: &Uri,
        addr: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        self.0.redirected_force_addr(cur, nxt, addr)
    }

    /// Return whether an HTTP cache is attached to the core.
    pub fn has_cache(&self) -> bool {
        self.0.cache.is_some()
    }

    /// Run `finalize_response` and probe `cache_lookup`, returning `(cached, lookup_fresh)`.
    pub async fn finalize_and_probe_cache<R: RuntimeCompletion<Mode = SendMode> + RuntimePoll>(
        &self,
        args: FuzzFinalizeArgs,
    ) -> Result<(bool, bool), AioductError> {
        let resp = make_response_send(
            args.status,
            args.resp_headers,
            args.wire_body,
            args.uri.clone(),
        );
        let cache_receipt = self.0.cache.as_ref().map(|cache| {
            let now = cache.now();
            CacheReceipt {
                request_at: now,
                received_at: now,
                received_wall: self.0.wall_now_unix(),
            }
        });
        let processing = ResponseProcessing {
            method: args.method.clone(),
            uri: args.uri.clone(),
            request_headers: HeaderMap::new(),
            cache_receipt,
            read_timeout: args.read_timeout,
            no_decompression: args.no_decompression,
            bypass_cache: args.bypass_cache,
        };
        let (_final_resp, cached) = self
            .0
            .finalize_response::<R, SendMode>(resp, processing, args.max_download_bytes)
            .await?;
        let mut lookup_headers = HeaderMap::new();
        let (lookup, _, _) =
            self.0
                .cache_lookup::<SendMode>(&args.method, &args.uri, &mut lookup_headers);
        Ok((cached, matches!(lookup, CacheLookupOutcome::Fresh(_))))
    }
}

/// Compare two URIs using `PoolOrigin` equality without exposing `PoolOrigin`.
pub fn same_pool_origin(cur: &Uri, nxt: &Uri) -> Option<bool> {
    let (Some(cs), Some(ca), Some(ns), Some(na)) =
        (cur.scheme(), cur.authority(), nxt.scheme(), nxt.authority())
    else {
        return None;
    };
    Some(PoolOrigin::new(cs.clone(), ca) == PoolOrigin::new(ns.clone(), na))
}

fn make_response_send(
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    uri: Uri,
) -> Response<ResponseBody<SendMode>> {
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    let http_resp = builder
        .body(crate::body::box_send_body(
            Full::new(body).map_err(|never| match never {}),
        ))
        .unwrap_or_else(|_| {
            http::Response::new(crate::body::box_send_body(
                Empty::new().map_err(|never| match never {}),
            ))
        });
    Response::from_boxed(http_resp, uri)
}
