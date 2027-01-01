mod chain;
mod config;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod connect_proto;
#[cfg(not(target_arch = "wasm32"))]
mod dispatch_route;
mod error;
#[cfg(not(target_arch = "wasm32"))]
mod establishment_plan;
mod no_proxy;
mod settings;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod socks4_proto;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod socks5_proto;

pub use chain::ProxyChain;
pub use config::ProxyConfig;
pub use error::{
    ProxyConnectResponseKind, ProxyError, ProxyProtocol, Socks4ReplyCode, Socks5AuthFailure,
    Socks5ReplyCode, SocksProtocolKind,
};
pub use no_proxy::NoProxy;
pub use settings::{CustomProxy, ProxySettings};

pub(crate) use config::ProxyAuth;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use config::ProxyRouteIdentity;
#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) use config::ProxyScheme;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use connect_proto::{ConnectAction, ConnectHandshake};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use dispatch_route::{ProxyDestination, ProxyDispatchRoute};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use establishment_plan::{ProxyEndpoint, ProxyEstablishmentPlan, ProxyHopPlan};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use socks4_proto::{Socks4Action, Socks4Handshake};
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use socks5_proto::{Socks5Action, Socks5Dns, Socks5Handshake};

#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use http::Uri;

    use crate::pool::ProtocolHint;

    use super::{
        NoProxy, ProxyChain, ProxyConfig, ProxyDestination, ProxyDispatchRoute, ProxySettings,
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FuzzProxyProtocolHint {
        Auto,
        AutoHttp1,
        Http1,
        Http2,
        H2c,
        AdaptiveH2c,
        Http3,
    }

    impl From<FuzzProxyProtocolHint> for ProtocolHint {
        fn from(value: FuzzProxyProtocolHint) -> Self {
            match value {
                FuzzProxyProtocolHint::Auto => Self::Auto,
                FuzzProxyProtocolHint::AutoHttp1 => Self::AutoHttp1,
                FuzzProxyProtocolHint::Http1 => Self::Http1,
                FuzzProxyProtocolHint::Http2 => Self::Http2,
                FuzzProxyProtocolHint::H2c => Self::H2c,
                FuzzProxyProtocolHint::AdaptiveH2c => Self::AdaptiveH2c,
                FuzzProxyProtocolHint::Http3 => Self::Http3,
            }
        }
    }

    /// Exercise proxy URL parsing, redaction, route identity, and establishment planning.
    pub fn check_proxy_url_and_routing(
        raw_proxy_url: &str,
        dest_uri: &Uri,
        no_proxy_rules: Option<&str>,
        protocol_hint: FuzzProxyProtocolHint,
        cached_h2c: Option<bool>,
    ) {
        // Probe secret redaction using a high-entropy canary substituted into
        // candidate password positions so static error templates or schemes can
        // never trigger false positives while every real leak is caught.
        const FUZZ_SECRET_CANARY: &str = "aioduct_fuzz_secret_canary_9f8e7d6c";
        if !raw_proxy_url
            .to_ascii_lowercase()
            .contains(FUZZ_SECRET_CANARY)
        {
            let mut probes = Vec::new();
            // 1. Userinfo before `@` (probe both first and last `@` for multi-`@`
            //    authorities such as `http://user@domain:pass@proxy:8080`).
            let first_at = raw_proxy_url.find('@');
            let last_at = raw_proxy_url.rfind('@');
            for at_idx in [first_at, last_at.filter(|idx| Some(*idx) != first_at)]
                .into_iter()
                .flatten()
            {
                let prefix = &raw_proxy_url[..at_idx];
                let rest = &raw_proxy_url[at_idx..];
                if let Some((scheme, userinfo)) = prefix.split_once("://") {
                    if scheme.contains(':') {
                        // Malformed `user:p://secret@host` shape before `@`.
                        probes.push(format!("{scheme}://{FUZZ_SECRET_CANARY}{rest}"));
                        if let Some((user, _)) = prefix.split_once(':') {
                            probes.push(format!("{user}:{FUZZ_SECRET_CANARY}{rest}"));
                        }
                    } else if let Some((user, _)) = userinfo.split_once(':') {
                        probes.push(format!("{scheme}://{user}:{FUZZ_SECRET_CANARY}{rest}"));
                    }
                } else if let Some((user, _)) = prefix.split_once(':') {
                    probes.push(format!("{user}:{FUZZ_SECRET_CANARY}{rest}"));
                }
            }
            // 2. Missing-`@` shapes carrying `user:password` in port/scheme position.
            if first_at.is_none() {
                if let Some((scheme, rest)) = raw_proxy_url.split_once("://") {
                    if let Some((user, _)) = rest.split_once(':') {
                        probes.push(format!("{scheme}://{user}:{FUZZ_SECRET_CANARY}"));
                    }
                    if let Some((user, _)) = scheme.split_once(':') {
                        probes.push(format!("{user}:{FUZZ_SECRET_CANARY}://{rest}"));
                    }
                } else if let Some((user, _)) = raw_proxy_url.split_once(':') {
                    probes.push(format!("{user}:{FUZZ_SECRET_CANARY}"));
                }
            }

            for probe in &probes {
                for result in [
                    ProxyConfig::http(probe),
                    ProxyConfig::https(probe),
                    ProxyConfig::socks4(probe),
                    ProxyConfig::socks5(probe),
                    ProxyConfig::socks5h(probe),
                    ProxyConfig::try_detect_from_url(probe),
                ] {
                    match result {
                        Ok(cfg) => {
                            let dbg = format!("{cfg:?}");
                            assert!(
                                !dbg.contains(FUZZ_SECRET_CANARY),
                                "ProxyConfig Debug leaked canary password: {dbg}"
                            );
                        }
                        Err(err) => {
                            let disp = err.to_string();
                            let dbg = format!("{err:?}");
                            assert!(
                                !disp.contains(FUZZ_SECRET_CANARY)
                                    && !dbg.contains(FUZZ_SECRET_CANARY),
                                "ProxyError leaked canary password: display={disp:?} debug={dbg:?}"
                            );
                        }
                    }
                }
                if let Err(env_err) = super::settings::env_proxy(
                    |name| {
                        if name == "HTTP_PROXY" {
                            Ok(probe.clone())
                        } else {
                            Err(std::env::VarError::NotPresent)
                        }
                    },
                    "HTTP_PROXY",
                    "http_proxy",
                ) {
                    let disp = env_err.to_string();
                    let dbg = format!("{env_err:?}");
                    assert!(
                        !disp.contains(FUZZ_SECRET_CANARY) && !dbg.contains(FUZZ_SECRET_CANARY),
                        "InvalidEnvironmentVariable leaked canary password: display={disp:?} debug={dbg:?}"
                    );
                }
            }
        }

        let dest_res = ProxyDestination::from_uri(dest_uri);
        if dest_uri
            .authority()
            .is_some_and(|a| a.as_str().contains('@'))
        {
            assert!(
                dest_res.is_err(),
                "ProxyDestination::from_uri accepted userinfo in {dest_uri}"
            );
        }

        let Ok(proxy) = ProxyConfig::try_detect_from_url(raw_proxy_url) else {
            return;
        };

        // Debug representation must never leak explicit proxy passwords.
        if !format!("{proxy:?}").contains(FUZZ_SECRET_CANARY) {
            let probed_proxy = proxy.clone().basic_auth("fuzz-user", FUZZ_SECRET_CANARY);
            let debug_str = format!("{probed_proxy:?}");
            assert!(
                !debug_str.contains(FUZZ_SECRET_CANARY),
                "ProxyConfig Debug leaked canary password: {debug_str}"
            );
        }

        // Route identity reflexivity and credential isolation.
        let id_a = proxy.route_identity();
        let id_b = proxy.route_identity();
        assert_eq!(id_a, id_b, "ProxyRouteIdentity must be reflexive");
        let other_auth = proxy.clone().basic_auth("other-user-x", "other-pass-y");
        let other_id = other_auth.route_identity();
        if proxy
            .auth
            .as_ref()
            .map(|a| (&a.username[..], &a.password[..]))
            != Some(("other-user-x", "other-pass-y"))
        {
            assert_ne!(
                id_a, other_id,
                "distinct proxy credentials must produce distinct ProxyRouteIdentity"
            );
        }

        // Exercise single-proxy settings routing and establishment plan.
        let mut settings = ProxySettings::all(proxy.clone());
        if let Some(rules) = no_proxy_rules {
            settings = settings.no_proxy(NoProxy::new(rules));
        }
        let hint: ProtocolHint = protocol_hint.into();
        if let Ok(route) =
            ProxyDispatchRoute::resolve(dest_uri, None, Some(&settings), hint, cached_h2c)
        {
            if route.is_proxied() && hint == ProtocolHint::AdaptiveH2c && cached_h2c.is_none() {
                assert_eq!(
                    route.protocol_hint(),
                    ProtocolHint::Auto,
                    "proxied AdaptiveH2c without cached h2c must downgrade to Auto"
                );
            }
            let _ = route.pool_identity();
            let _ = route.establishment_plan_with_protocol(route.protocol_hint());
        }

        // Exercise 2-hop ProxyChain routing and establishment plan.
        let chain = ProxyChain::new(vec![proxy.clone(), proxy]);
        if let Ok(route) =
            ProxyDispatchRoute::resolve(dest_uri, Some(&chain), Some(&settings), hint, cached_h2c)
        {
            let _ = route.pool_identity();
            let _ = route.establishment_plan_with_protocol(route.protocol_hint());
        }
    }
}

#[cfg(test)]
mod tests;
