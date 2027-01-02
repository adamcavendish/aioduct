use std::time::Duration;

use aioduct::__fuzz::client_flow_and_auto_tune::{
    FuzzFinalizeArgs, FuzzFlowCore, FuzzFlowCoreConfig, FuzzPostExecuteArgs, FuzzRedirectOutcome,
    same_pool_origin,
};
use aioduct::__fuzz::decompress::encode_gzip;
use aioduct::__fuzz::redirect::same_origin;
use aioduct::error::AioductError;
use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING,
    CONTENT_LANGUAGE, CONTENT_LENGTH, CONTENT_LOCATION, CONTENT_TYPE, COOKIE, HOST, HeaderMap,
    HeaderName, HeaderValue, LAST_MODIFIED, LOCATION, PROXY_AUTHORIZATION, RANGE, REFERER,
    SET_COOKIE, STRICT_TRANSPORT_SECURITY,
};
use http::uri::Scheme;
use http::{Method, StatusCode, Uri};

use crate::auto_tune::FuzzAddrSpec;
use crate::virtual_clock::{FuzzRuntime, VirtualClockGuard, poll_with_clock};

const DIGEST: HeaderName = HeaderName::from_static("digest");
const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzFlowMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
    Options,
}

impl FuzzFlowMethod {
    pub(crate) fn into_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Head => Method::HEAD,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Delete => Method::DELETE,
            Self::Patch => Method::PATCH,
            Self::Options => Method::OPTIONS,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzRedirectBody {
    Empty,
    Buffered,
    OneShot,
}

impl FuzzRedirectBody {
    fn kind(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::Buffered => 1,
            Self::OneShot => 2,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum FuzzFlowOp {
    ApplyDefaults {
        non_empty_headers: bool,
        has_range: bool,
        skip_accept_encoding: bool,
    },
    PrepareAndRefreshCookies {
        uri: String,
        preexisting_cookie: Option<String>,
        site_for_cookies: Option<String>,
    },
    AutoDigest {
        enabled: bool,
        has_existing_digest: bool,
        body_kind: u8,
    },
    PostExecute {
        method: FuzzFlowMethod,
        current_uri: String,
        status: u16,
        location: Option<String>,
        body: FuzzRedirectBody,
        include_sensitive: bool,
        include_content_headers: bool,
        include_referer: bool,
        include_host: bool,
        original_fragment: Option<String>,
        set_hsts: bool,
        set_cookie: Option<String>,
        cache_control: Option<String>,
    },
    HstsUpgrade {
        uri: String,
    },
    RedirectedForceAddr {
        current_uri: String,
        next_uri: String,
        force_addr: Option<FuzzAddrSpec>,
    },
    FinalizeResponse {
        method: FuzzFlowMethod,
        uri: String,
        status: u16,
        body_bytes: Vec<u8>,
        gzip_encoded: bool,
        no_decompression: bool,
        bypass_cache: bool,
        read_timeout_ms: Option<u16>,
        max_download_bytes: Option<u64>,
        cache_control: Option<String>,
    },
}

pub(crate) fn run_request_flow_sequence(cfg: &FuzzFlowCoreConfig, ops: &[FuzzFlowOp]) {
    let clock = VirtualClockGuard::enter();
    let core = FuzzFlowCore::for_flow::<FuzzRuntime>(cfg);

    for op in ops.iter().take(24) {
        match op {
            FuzzFlowOp::ApplyDefaults {
                non_empty_headers,
                has_range,
                skip_accept_encoding,
            } => {
                let mut headers = HeaderMap::new();
                if *non_empty_headers {
                    headers.insert(
                        HeaderName::from_static("x-caller"),
                        HeaderValue::from_static("1"),
                    );
                }
                if *has_range {
                    headers.insert(RANGE, HeaderValue::from_static("bytes=0-10"));
                }
                core.apply_default_headers_with(&mut headers, *skip_accept_encoding);

                if cfg.multi_value_default_headers {
                    let tags: Vec<&str> = headers
                        .get_all("x-default-tag")
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .collect();
                    assert_eq!(tags, vec!["one", "two"]);
                }
                assert_eq!(
                    headers.get("x-default-one").and_then(|v| v.to_str().ok()),
                    Some("val")
                );
                if *skip_accept_encoding || *has_range {
                    assert!(!headers.contains_key(ACCEPT_ENCODING));
                } else if core.has_accept_encoding_header() {
                    assert!(headers.contains_key(ACCEPT_ENCODING));
                }
            }
            FuzzFlowOp::PrepareAndRefreshCookies {
                uri,
                preexisting_cookie,
                site_for_cookies,
            } => {
                let Ok(parsed) = uri.parse::<Uri>() else {
                    continue;
                };
                let mut headers = HeaderMap::new();
                if let Some(cookie) = preexisting_cookie
                    && let Ok(val) = HeaderValue::from_str(cookie)
                {
                    headers.insert(COOKIE, val);
                }
                core.prepare_and_refresh_headers(
                    &parsed,
                    site_for_cookies.as_deref(),
                    &mut headers,
                );
                assert!(headers.get_all(COOKIE).iter().count() <= 1);
            }
            FuzzFlowOp::AutoDigest {
                enabled,
                has_existing_digest,
                body_kind,
            } => {
                let mut headers = HeaderMap::new();
                if *has_existing_digest {
                    headers.insert(CONTENT_DIGEST, HeaderValue::from_static("sha-256=:AAAA:"));
                }
                let res = core.apply_automatic_content_digest(*enabled, &mut headers, *body_kind);
                if !*enabled || *has_existing_digest {
                    assert!(res.is_ok());
                    if *has_existing_digest {
                        assert_eq!(
                            headers.get(CONTENT_DIGEST).and_then(|v| v.to_str().ok()),
                            Some("sha-256=:AAAA:")
                        );
                    }
                } else {
                    match body_kind % 3 {
                        0 => {
                            assert!(res.is_ok());
                            assert!(!headers.contains_key(CONTENT_DIGEST));
                        }
                        1 => {
                            assert!(res.is_ok());
                            assert!(headers.contains_key(CONTENT_DIGEST));
                        }
                        _ => assert!(matches!(res, Err(AioductError::Unsupported(_)))),
                    }
                }
            }
            FuzzFlowOp::PostExecute {
                method,
                current_uri,
                status,
                location,
                body,
                include_sensitive,
                include_content_headers,
                include_referer,
                include_host,
                original_fragment,
                set_hsts,
                set_cookie,
                cache_control,
            } => {
                let Ok(status_code) = StatusCode::from_u16(*status) else {
                    continue;
                };
                let Ok(uri) = current_uri.parse::<Uri>() else {
                    continue;
                };
                let http_method = method.into_method();

                let mut resp_headers = HeaderMap::new();
                if let Some(loc) = location
                    && let Ok(val) = HeaderValue::from_str(loc)
                {
                    resp_headers.insert(LOCATION, val);
                }
                if *set_hsts {
                    resp_headers.insert(
                        STRICT_TRANSPORT_SECURITY,
                        HeaderValue::from_static("max-age=60"),
                    );
                }
                if let Some(cookie) = set_cookie
                    && let Ok(val) = HeaderValue::from_str(cookie)
                {
                    resp_headers.insert(SET_COOKIE, val);
                }
                if let Some(cc) = cache_control
                    && let Ok(val) = HeaderValue::from_str(cc)
                {
                    resp_headers.insert(CACHE_CONTROL, val);
                }

                let mut req_headers = HeaderMap::new();
                if *include_sensitive {
                    req_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer tok"));
                    req_headers.insert(COOKIE, HeaderValue::from_static("sid=1"));
                    req_headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic dTpz"));
                    let mut marked = HeaderValue::from_static("secret");
                    marked.set_sensitive(true);
                    req_headers.insert(HeaderName::from_static("x-marked-secret"), marked);
                    req_headers.insert(
                        HeaderName::from_static("x-configured-secret"),
                        HeaderValue::from_static("cfg"),
                    );
                }
                if *include_content_headers {
                    req_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                    req_headers.insert(CONTENT_LANGUAGE, HeaderValue::from_static("en"));
                    req_headers.insert(CONTENT_LOCATION, HeaderValue::from_static("/alt"));
                    req_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    req_headers.insert(CONTENT_LENGTH, HeaderValue::from_static("7"));
                    req_headers.insert(DIGEST, HeaderValue::from_static("SHA-256=AAAA"));
                    req_headers.insert(
                        LAST_MODIFIED,
                        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
                    );
                    req_headers.insert(
                        CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"a.txt\""),
                    );
                    req_headers.insert(CONTENT_DIGEST, HeaderValue::from_static("sha-256=:BBBB:"));
                }
                if *include_referer {
                    req_headers.insert(
                        REFERER,
                        HeaderValue::from_static("https://origin.example/prior-secret"),
                    );
                }
                if *include_host {
                    req_headers.insert(HOST, HeaderValue::from_static("origin.example"));
                }

                let hsts_upgradable_before = uri
                    .authority()
                    .and_then(|a| core.hsts_should_upgrade(a.host()))
                    .unwrap_or(false);

                let res = core.post_execute(
                    FuzzPostExecuteArgs {
                        status: status_code,
                        resp_headers,
                        method: &http_method,
                        uri: &uri,
                        body_kind: body.kind(),
                        original_fragment: original_fragment.as_deref(),
                    },
                    &mut req_headers,
                );

                if uri.scheme() == Some(&Scheme::HTTP)
                    && !hsts_upgradable_before
                    && let Some(authority) = uri.authority()
                    && let Some(upgradable_after) = core.hsts_should_upgrade(authority.host())
                {
                    assert!(!upgradable_after);
                }

                if let Ok(Some(FuzzRedirectOutcome {
                    uri: next_uri,
                    method: next_method,
                    has_body,
                })) = res
                {
                    if cfg.https_only {
                        assert_eq!(next_uri.scheme(), Some(&Scheme::HTTPS));
                    }
                    let rewrote_to_get = matches!(
                        (status_code, &http_method),
                        (
                            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND,
                            &Method::POST
                        )
                    ) || (status_code == StatusCode::SEE_OTHER
                        && http_method != Method::GET
                        && http_method != Method::HEAD);
                    if rewrote_to_get {
                        assert_eq!(next_method, Method::GET);
                        assert!(!has_body);
                        for name in [
                            CONTENT_ENCODING,
                            CONTENT_LANGUAGE,
                            CONTENT_LOCATION,
                            CONTENT_TYPE,
                            CONTENT_LENGTH,
                            DIGEST,
                            LAST_MODIFIED,
                        ] {
                            assert!(!req_headers.contains_key(&name));
                        }
                        if *include_content_headers {
                            assert!(req_headers.contains_key(CONTENT_DISPOSITION));
                            assert!(req_headers.contains_key(CONTENT_DIGEST));
                        }
                    }
                    if !same_origin(&uri, &next_uri) {
                        assert!(!req_headers.contains_key(AUTHORIZATION));
                        assert!(!req_headers.contains_key(COOKIE));
                        assert!(!req_headers.contains_key(PROXY_AUTHORIZATION));
                        assert!(!req_headers.contains_key("x-marked-secret"));
                        assert!(!req_headers.contains_key("x-configured-secret"));
                    }
                    if uri.scheme() == Some(&Scheme::HTTPS)
                        && next_uri.scheme() != Some(&Scheme::HTTPS)
                    {
                        assert!(!req_headers.contains_key(REFERER));
                    }
                }
            }
            FuzzFlowOp::HstsUpgrade { uri } => {
                let Ok(parsed) = uri.parse::<Uri>() else {
                    continue;
                };
                let once = core.maybe_upgrade_hsts(parsed.clone());
                let twice = core.maybe_upgrade_hsts(once.clone());
                assert_eq!(once, twice);
                if parsed.scheme() == Some(&Scheme::HTTPS) {
                    assert_eq!(once, parsed);
                }
                if once != parsed {
                    assert_eq!(once.scheme(), Some(&Scheme::HTTPS));
                    if parsed.authority().and_then(|a| a.port_u16()) == Some(80) {
                        assert_eq!(once.authority().and_then(|a| a.port_u16()), Some(443));
                    }
                }
            }
            FuzzFlowOp::RedirectedForceAddr {
                current_uri,
                next_uri,
                force_addr,
            } => {
                let (Ok(cur), Ok(nxt)) = (current_uri.parse::<Uri>(), next_uri.parse::<Uri>())
                else {
                    continue;
                };
                let addr = force_addr.map(FuzzAddrSpec::to_socket_addr);
                let out = core.redirected_force_addr(&cur, &nxt, addr);
                if addr.is_none() {
                    assert!(out.is_none());
                } else if !cfg.client_side_load_balancing {
                    assert_eq!(out, addr);
                } else if let Some(same) = same_pool_origin(&cur, &nxt) {
                    assert_eq!(out, same.then_some(addr).flatten());
                } else {
                    assert!(out.is_none());
                }
            }
            FuzzFlowOp::FinalizeResponse {
                method,
                uri,
                status,
                body_bytes,
                gzip_encoded,
                no_decompression,
                bypass_cache,
                read_timeout_ms,
                max_download_bytes,
                cache_control,
            } => {
                let Ok(status_code) = StatusCode::from_u16(*status) else {
                    continue;
                };
                let Ok(parsed_uri) = uri.parse::<Uri>() else {
                    continue;
                };
                let mut headers = HeaderMap::new();
                let wire_body = if *gzip_encoded {
                    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                    Bytes::from(encode_gzip(body_bytes))
                } else {
                    Bytes::copy_from_slice(body_bytes)
                };
                if let Some(cc) = cache_control
                    && let Ok(val) = HeaderValue::from_str(cc)
                {
                    headers.insert(CACHE_CONTROL, val);
                }
                let res = poll_with_clock(
                    &clock,
                    core.finalize_and_probe_cache::<FuzzRuntime>(FuzzFinalizeArgs {
                        method: method.into_method(),
                        uri: parsed_uri,
                        status: status_code,
                        resp_headers: headers,
                        wire_body,
                        no_decompression: *no_decompression,
                        bypass_cache: *bypass_cache,
                        read_timeout: read_timeout_ms
                            .map(|ms| Duration::from_millis(u64::from(ms))),
                        max_download_bytes: *max_download_bytes,
                    }),
                );
                if let Ok((cached, lookup_fresh)) = res {
                    if *bypass_cache || !core.has_cache() {
                        assert!(!cached);
                    }
                    if lookup_fresh {
                        assert!(core.has_cache());
                    }
                }
            }
        }
    }
    assert_eq!(clock.pending_timers(), 0);
}
