//! Thin internal fuzz facade for constructing and resolving `HttpEngineCore`.
//!
//! Keeps [`HttpEngineCore`], `client::auto_tune::select_protocol`, and
//! `ProxyDispatchRoute` crate-private behind opaque wrappers.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue, SET_COOKIE, STRICT_TRANSPORT_SECURITY};
use http::uri::Authority;
use http::{Request, Uri, Version};
use http_body::Body;

use super::replay_fuzz_shim::build_empty_core;
use super::{AttemptTimeouts, HttpEngineCore, precompute_default_headers};
use crate::address_family::AddressFamily;
use crate::auto_tune::AutoTuneConfig;
use crate::bandwidth::BandwidthLimiter;
use crate::cache::HttpCache;
use crate::cookie::CookieJar;
use crate::core::time::UnixTime;
use crate::decompress::AcceptEncoding;
use crate::error::AioductError;
use crate::hsts::HstsStore;
use crate::mode::SendMode;
use crate::netrc::Netrc;
use crate::pool::ProtocolHint;
use crate::proxy::{ProxyConfig, ProxyDispatchRoute, ProxySettings};
use crate::redirect::{RedirectAction, RedirectPolicy};
use crate::runtime::{Resolve, RuntimeCompletion, RuntimePoll};

/// Configuration flags for constructing a flow-fuzz [`FuzzFlowCore`].
#[derive(Clone, Debug)]
pub struct FuzzFlowCoreConfig {
    /// Enforce HTTPS-only redirects.
    pub https_only: bool,
    /// Enable automatic `Referer` propagation.
    pub referer: bool,
    /// Pre-seed the HSTS store for `hsts.example`.
    pub enable_hsts: bool,
    /// Pre-seed the cookie jar for `origin.example` and `other.example`.
    pub enable_cookies: bool,
    /// Pre-seed netrc credentials for `origin.example`.
    pub enable_netrc: bool,
    /// Attach an in-memory HTTP cache.
    pub enable_cache: bool,
    /// Enable default `Accept-Encoding` negotiation.
    pub enable_decompression: bool,
    /// Attach a 1 MiB/s bandwidth limiter.
    pub enable_bandwidth_limit: bool,
    /// Enable client-side load balancing.
    pub client_side_load_balancing: bool,
    /// Redirect policy mode (`0` = none, `1` = limited(10), `2` = follow, `3` = stop).
    pub redirect_policy_mode: u8,
    /// Attach multiple values for `x-default-tag`.
    pub multi_value_default_headers: bool,
}

/// Opaque wrapper around `HttpEngineCore<()>` for deterministic fuzzing.
pub struct FuzzFlowCore(pub(super) HttpEngineCore<()>);

impl FuzzFlowCore {
    /// Build a minimal `HttpEngineCore` configured for resolve invariants.
    pub fn for_resolve<R: RuntimeCompletion<Mode = SendMode> + RuntimePoll>(
        address_family: AddressFamily,
        client_side_load_balancing: bool,
        resolver: Option<Arc<dyn Resolve>>,
    ) -> Self {
        let mut core = build_empty_core::<R, ()>(false, false, 0xF100_F022_0000_0001);
        core.address_family = address_family;
        core.client_side_load_balancing = client_side_load_balancing;
        core.resolver = resolver;
        Self(core)
    }

    /// Build an `HttpEngineCore` configured for request-flow invariants.
    pub fn for_flow<R: RuntimeCompletion<Mode = SendMode> + RuntimePoll>(
        cfg: &FuzzFlowCoreConfig,
    ) -> Self {
        let mut core = build_empty_core::<R, ()>(false, false, 0xF100_F022_0000_0001);
        core.https_only = cfg.https_only;
        core.referer = cfg.referer;
        core.client_side_load_balancing = cfg.client_side_load_balancing;
        core.redirect_policy = match cfg.redirect_policy_mode % 4 {
            0 => RedirectPolicy::none(),
            1 => RedirectPolicy::limited(10),
            2 => RedirectPolicy::custom(|_, _, _, _| RedirectAction::Follow),
            _ => RedirectPolicy::custom(|_, _, _, _| RedirectAction::Stop),
        };
        core.sensitive_headers
            .insert(HeaderName::from_static("x-configured-secret"));
        let mut defaults = HeaderMap::new();
        if cfg.multi_value_default_headers {
            defaults.append(
                HeaderName::from_static("x-default-tag"),
                HeaderValue::from_static("one"),
            );
            defaults.append(
                HeaderName::from_static("x-default-tag"),
                HeaderValue::from_static("two"),
            );
        }
        defaults.insert(
            HeaderName::from_static("x-default-one"),
            HeaderValue::from_static("val"),
        );
        if cfg.enable_decompression {
            let ae = AcceptEncoding::default();
            core.accept_encoding_header = ae.header_value();
            core.accept_encoding = ae;
        }
        let (default_headers, with_ae, has_framing) =
            precompute_default_headers(defaults, core.accept_encoding_header.as_ref());
        core.default_headers = default_headers;
        core.default_headers_with_accept_encoding = with_ae;
        core.default_headers_has_framing = has_framing;
        if cfg.enable_hsts {
            let store = HstsStore::for_runtime::<R>();
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=3600; includeSubDomains"),
            );
            store.store_from_response("hsts.example", &hdrs);
            core.hsts = Some(store.into_attached());
        }
        if cfg.enable_cookies {
            let jar = CookieJar::new();
            let mut hdrs = HeaderMap::new();
            hdrs.append(SET_COOKIE, HeaderValue::from_static("jar_sid=abc; Path=/"));
            let wall_now = UnixTime::from_system_time_saturating(R::system_time());
            jar.store_from_response_at("origin.example", "/", &hdrs, wall_now);
            jar.store_from_response_at("other.example", "/", &hdrs, wall_now);
            core.cookie_jar = Some(jar);
        }
        if cfg.enable_netrc {
            core.netrc = Some(Netrc::parse(
                "machine origin.example login alice password secret\n",
            ));
        }
        if cfg.enable_cache {
            core.cache = Some(HttpCache::for_runtime::<R>().into_attached());
        }
        if cfg.enable_bandwidth_limit {
            core.bandwidth_limiter = BandwidthLimiter::for_runtime::<R>(1024 * 1024)
                .ok()
                .map(BandwidthLimiter::into_attached);
        }
        Self(core)
    }

    /// Forward `HttpEngineCore::resolve_all_authority_on`.
    pub fn resolve_all_authority<'a, R: RuntimeCompletion<Mode = SendMode>>(
        &'a self,
        host: &'a str,
        port: u16,
        deadline_offset: Option<Duration>,
    ) -> impl Future<Output = Result<Vec<SocketAddr>, AioductError>> + 'a {
        let mono_clock = self.0.clock.clock_for_runtime::<R>();
        let dl = AttemptTimeouts::with_clock(mono_clock, None, deadline_offset).request_deadline();
        self.0.resolve_all_authority_on::<R>(host, port, dl)
    }

    /// Forward `HttpEngineCore::resolve_authority_raw`.
    pub fn resolve_authority_raw<'a, R: RuntimeCompletion<Mode = SendMode>>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> impl Future<Output = Result<SocketAddr, AioductError>> + 'a {
        self.0.resolve_authority_raw::<R>(host, port)
    }

    /// Forward `HttpEngineCore::load_balancing_applies`.
    pub fn load_balancing_applies(&self, authority: &Authority) -> bool {
        self.0.load_balancing_applies(authority)
    }

    /// Forward `HttpEngineCore::resolve_authority`.
    pub fn resolve_authority<'a, R: RuntimeCompletion<Mode = SendMode>>(
        &'a self,
        authority: &'a Authority,
        default_port: u16,
    ) -> impl Future<Output = Result<SocketAddr, AioductError>> + 'a {
        self.0.resolve_authority::<R>(authority, default_port)
    }

    /// Resolve a `ProxyDispatchRoute` and evaluate `HttpEngineCore::balanced_route`.
    pub fn balanced_route(
        &self,
        uri: &Uri,
        use_proxy: bool,
        force_addr: Option<SocketAddr>,
    ) -> Option<Result<bool, AioductError>> {
        let settings = use_proxy
            .then(|| ProxyConfig::http("http://127.0.0.1:8888").ok())
            .flatten()
            .map(ProxySettings::all);
        let route =
            ProxyDispatchRoute::resolve(uri, None, settings.as_ref(), ProtocolHint::Auto, None)
                .ok()?;
        Some(self.0.balanced_route(&route, force_addr))
    }
}

/// Forward `AddressFamily::apply` without widening its crate visibility.
pub fn apply_address_family(family: AddressFamily, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    family.apply(addrs)
}

/// Read `AutoTuneConfig::large_body_threshold` without widening its visibility.
pub fn auto_tune_threshold(config: &AutoTuneConfig) -> u64 {
    config.large_body_threshold
}

/// Forward `client::auto_tune::select_protocol`.
pub fn select_protocol<B: Body>(
    config: Option<&AutoTuneConfig>,
    explicit_version: Option<Version>,
    explicit_hint: ProtocolHint,
    req: &Request<B>,
) -> ProtocolHint {
    super::auto_tune::select_protocol(config, explicit_version, explicit_hint, req)
}
