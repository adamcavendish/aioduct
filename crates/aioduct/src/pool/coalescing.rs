//! Cross-origin checkout and connection-scoped HTTP 421 exclusions.

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
use std::borrow::Cow;
use std::collections::VecDeque;
#[cfg(feature = "rustls")]
use std::iter::once;
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
use std::net::SocketAddr;
use std::sync::Arc;

#[cfg(any(test, feature = "__bench", feature = "__fuzz"))]
use http::uri::Scheme;
#[cfg(feature = "rustls")]
use rustls::pki_types::CertificateDer;

#[cfg(feature = "rustls")]
use super::PoolInner;
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
use super::scheduler::{AliasCheckout, Effects};
use super::{ConnectionPool, PoolKey, PoolOrigin, PooledConnection};
#[cfg(any(test, feature = "__bench", feature = "__fuzz"))]
use super::{ProtocolHint, ProxyRoute};
use crate::observer::ConnectionAssociation;
#[cfg(feature = "rustls")]
use crate::tls::RustlsConnector;

// Rejection history is per pool. Eviction permits a later independent request
// to reconsider an origin. The recovering request retains its own exclusion.
const MAX_REJECTED_ALIASES: usize = 256;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RejectedAlias {
    connection: ConnectionAssociation,
    origin: PoolOrigin,
}

#[cfg(any(test, feature = "__fuzz"))]
impl RejectedAlias {
    pub(crate) fn for_test(host: &str) -> Self {
        Self {
            connection: ConnectionAssociation::allocate(),
            origin: PoolOrigin::from_parts(Scheme::HTTPS, host, Some(443)),
        }
    }
}

/// Immutable routing evidence for one waiting request. DNS is evaluated by
/// dispatch. Only the selected physical connection needs a WebPKI check.
#[cfg(feature = "rustls")]
pub(crate) struct AliasAdmission {
    pub(crate) target: PoolKey,
    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) alternate: bool,
    pub(crate) excluded: Option<Arc<RejectedAlias>>,
    pub(crate) tls: RustlsConnector,
}

#[cfg(feature = "rustls")]
pub(crate) enum AliasResolution {
    Unavailable,
    Resolved(Box<AliasAdmission>),
    RouteFailed,
}

#[cfg(feature = "rustls")]
#[derive(Clone, Copy)]
pub(crate) struct AliasRoute<'a> {
    pub(crate) target: &'a PoolKey,
    pub(crate) tls: &'a RustlsConnector,
    pub(crate) alternate: bool,
    pub(crate) excluded: Option<&'a Arc<RejectedAlias>>,
}

//= references/rfc/rfc9110.txt#section-4.3.5
//# A reference identity of type IP-ID matches if the address is
//# identical to an iPAddress value of the subjectAltName extension of
//# the certificate.
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
pub(super) fn san_lookup_name(origin: &PoolOrigin) -> Cow<'_, str> {
    let host = origin.host_str();
    if origin.is_ip() {
        return host;
    }
    if let Some(trimmed) = host.strip_suffix('.')
        && !trimmed.is_empty()
        && !trimmed.ends_with('.')
    {
        return match host {
            Cow::Borrowed(borrowed) => Cow::Borrowed(&borrowed[..trimmed.len()]),
            Cow::Owned(mut owned) => {
                owned.pop();
                Cow::Owned(owned)
            }
        };
    }
    host
}

//= references/rfc/rfc9110.txt#section-4.3.4
//# In general, a client MUST verify the service identity using the
//# verification process defined in Section 6 of [RFC6125].  The client
//# MUST construct a reference identity from the service's host: if the
//# host is a literal IP address (Section 4.3.5), the reference identity
//# is an IP-ID, otherwise the host is a name and the reference identity
//# is a DNS-ID.
#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
pub(super) fn wildcard_san_suffix<'a>(origin: &PoolOrigin, lookup: &'a str) -> Option<&'a str> {
    if origin.is_ip() {
        return None;
    }
    let (left, suffix) = lookup.split_once('.')?;
    if left.is_empty()
        || left == "*"
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || !suffix.contains('.')
    {
        return None;
    }
    Some(suffix)
}

#[cfg(feature = "rustls")]
impl PoolKey {
    fn wildcard_name(&self) -> Option<String> {
        let lookup = san_lookup_name(&self.origin);
        wildcard_san_suffix(&self.origin, &lookup).map(|suffix| format!("*.{suffix}"))
    }

    pub(super) fn names(&self) -> impl Iterator<Item = String> {
        once(san_lookup_name(&self.origin).into_owned()).chain(self.wildcard_name())
    }
}

#[derive(Default)]
pub(super) struct Rejections(VecDeque<Arc<RejectedAlias>>);

impl Rejections {
    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn contains(
        &mut self,
        connection: ConnectionAssociation,
        origin: &PoolOrigin,
    ) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let Some(index) = self
            .0
            .iter()
            .position(|r| r.connection == connection && &r.origin == origin)
        else {
            return false;
        };
        if let Some(hit) = self.0.remove(index) {
            self.0.push_back(hit);
        }
        true
    }

    fn insert(&mut self, alias: Arc<RejectedAlias>) {
        if !self.contains(alias.connection, &alias.origin) {
            if self.0.len() == MAX_REJECTED_ALIASES {
                self.0.pop_front();
            }
            self.0.push_back(alias);
        }
    }
}

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
pub(super) struct AliasCandidate {
    pub(super) key: PoolKey,
    pub(super) connection: ConnectionAssociation,
    #[cfg(feature = "rustls")]
    pub(super) chain: Option<Arc<[CertificateDer<'static>]>>,
}

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
impl PoolKey {
    pub(super) fn matches_alias_route(&self, target: &Self, alternate: bool) -> bool {
        self.origin != target.origin
            && self.origin.scheme == target.origin.scheme
            && self.proxy_route == target.proxy_route
            && self.forced_addr.is_none()
            && target.forced_addr.is_none()
            && self.h3_endpoint.is_some() == target.h3_endpoint.is_some()
            && (!alternate || self.h3_endpoint == target.h3_endpoint)
    }
}

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
impl<B> PooledConnection<B> {
    pub(super) fn matches_alias_transport(
        &self,
        target: &PoolKey,
        alternate: bool,
        excluded: Option<&RejectedAlias>,
    ) -> bool {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.alternative_service != alternate {
            return false;
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        let _ = alternate;
        self.member.is_none()
            && self.is_h2_or_h3()
            && (self.version() == http::Version::HTTP_3) == target.h3_endpoint.is_some()
            && self.remote_addr.is_some()
            && !excluded.is_some_and(|r| {
                r.origin == target.origin && r.connection == self.metrics.association()
            })
    }

    pub(super) fn matches_alias(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
    ) -> bool {
        self.matches_alias_transport(target, alternate, excluded)
            && self.remote_addr.is_some_and(|addr| addrs.contains(&addr))
    }
}

#[cfg(feature = "rustls")]
impl<B: 'static> PoolInner<B> {
    pub(super) fn has_alias_candidate(&mut self, route: AliasRoute<'_>) -> bool {
        self.physical
            .has_alias_candidate(route, &self.san_index, &mut self.rejected_aliases)
    }
}

impl<B: 'static> ConnectionPool<B> {
    //= references/rfc/rfc9113.txt#section-9.1.1
    //# A server that does not wish clients to reuse connections can indicate
    //# that it is not authoritative for a request by sending a 421
    //# (Misdirected Request) status code in response to the request (see
    //# Section 15.5.20 of [HTTP]).
    pub(crate) fn reject_alias(
        &self,
        conn: &PooledConnection<B>,
        target: &PoolKey,
    ) -> Arc<RejectedAlias> {
        // Every multiplexed sender clone retains the same physical association.
        let alias = Arc::new(RejectedAlias {
            connection: conn.metrics.association(),
            origin: target.origin.clone(),
        });
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.rejected_aliases.insert(alias.clone());
        #[cfg(feature = "rustls")]
        if let Some(id) = conn.physical_id {
            let mut effects = Effects::default();
            inner.physical.reject_queued_alias(id, target, &mut effects);
            drop(inner);
            effects.run();
        }
        alias
    }

    #[cfg(feature = "rustls")]
    pub(crate) fn has_alias_candidate(&self, route: AliasRoute<'_>) -> bool {
        self.inner
            .lock()
            .is_ok_and(|mut inner| inner.has_alias_candidate(route))
    }

    //= references/rfc/rfc9113.txt#section-9.1.1
    //# Connections that are made to an origin server, either directly or
    //# through a tunnel created using the CONNECT method (Section 8.5), MAY
    //# be reused for requests with multiple different URI authority
    //# components.  A connection can be reused as long as the origin server
    //# is authoritative (Section 10.1).
    //
    //= references/rfc/rfc9113.txt#section-9.1.1
    //# For "https" resources, connection reuse additionally depends on
    //# having a certificate that is valid for the host in the URI.  The
    //# certificate presented by the server MUST satisfy any checks that the
    //# client would perform when forming a new TLS connection for the host
    //# in the URI.
    #[cfg(feature = "rustls")]
    pub(crate) fn checkout_verified_alias(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        tls: &RustlsConnector,
    ) -> Option<PooledConnection<B>> {
        let host = target.origin.host_str();
        self.checkout_alias(target, addrs, alternate, excluded, |c| {
            c.chain
                .as_deref()
                .is_some_and(|chain| tls.verifies_origin(chain, &host))
        })
    }

    // Pool mechanics tests and the synthetic benchmark supply their own SANs.
    #[cfg(any(test, feature = "__bench", feature = "__fuzz"))]
    pub(crate) fn checkout_coalesced(
        &self,
        host: &str,
        addr: SocketAddr,
        route: &ProxyRoute,
    ) -> Option<PooledConnection<B>> {
        let host = host.trim_matches(['[', ']']);
        let authority = if host.contains(':') {
            format!("[{host}]:{}", addr.port())
        } else {
            format!("{host}:{}", addr.port())
        };
        let target = PoolKey::with_hint_and_route(
            Scheme::HTTPS,
            authority.parse().ok()?,
            ProtocolHint::Auto,
            route.clone(),
        );
        self.checkout_alias(&target, &[addr], false, None, |_| true)
    }

    #[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
    fn checkout_alias(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        verify: impl Fn(&AliasCandidate) -> bool,
    ) -> Option<PooledConnection<B>> {
        let candidates = {
            let mut inner = self.inner.lock().ok()?;
            if inner.san_index.is_empty() {
                return None;
            }
            let inner = &mut *inner;
            inner.physical.collect_alias_candidates(
                target,
                addrs,
                alternate,
                excluded,
                &inner.san_index,
                &mut inner.rejected_aliases,
            )
        };

        for candidate in candidates {
            if !verify(&candidate) {
                continue;
            }
            let mut inner = self.inner.lock().ok()?;
            if inner
                .rejected_aliases
                .contains(candidate.connection, &target.origin)
            {
                continue;
            }
            let key = &candidate.key;
            let at_capacity = inner
                .max_active_per_host
                .is_some_and(|max| inner.active.get(key).copied().unwrap_or(0) >= max.get());
            let pool_weak = Arc::downgrade(&self.inner);
            let ctx = AliasCheckout {
                target,
                now: inner.now(),
                policy: inner.cache_policy(),
                at_capacity,
                pool_weak: &pool_weak,
                exchange_limit: |version| self.exchange_limit(version),
            };
            let mut effects = Effects::default();
            let stream = inner
                .physical
                .checkout_alias_candidate(&candidate, &ctx, &mut effects);
            if stream.is_some() {
                if let Some(count) = inner.active.get_mut(key) {
                    *count += 1;
                } else {
                    inner.active.insert(key.clone(), 1);
                }
            }
            drop(inner);
            effects.run();
            if stream.is_some() {
                return stream;
            }
        }
        None
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::{HashMap, VecDeque};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::num::NonZeroUsize;
    use std::sync::Arc;
    use std::time::Duration;

    use http::uri::{Authority, Scheme};

    use super::{
        MAX_REJECTED_ALIASES, RejectedAlias, Rejections, san_lookup_name, wildcard_san_suffix,
    };
    use crate::body::BoxBodySend;
    use crate::core::time::MonoTime;
    use crate::endpoint_discovery::membership::Member;
    use crate::observer::ConnectionAssociation;
    use crate::pool::fuzz_mock::{MockDriver, make_h1_conn, make_h2_conn};
    use crate::pool::scheduler::PoolMember;
    use crate::pool::{
        ConnectionPool, PoolKey, PoolOrigin, PooledConnection, ProtocolHint, ProxyRoute,
    };
    use crate::proxy::ProxyConfig;
    use crate::runtime::endpoint_resolution::evidence::FamilyCoverage;
    use crate::runtime::time::MonoClock;

    thread_local! {
        static COALESCING_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn fuzz_now() -> MonoTime {
        COALESCING_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        COALESCING_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
    }

    fn advance_clock(delta: Duration) {
        COALESCING_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
        });
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzRejectionOp {
        Insert {
            conn_idx: u8,
            host_idx: u16,
        },
        Contains {
            conn_idx: u8,
            host_idx: u16,
        },
        InsertBurst {
            conn_idx: u8,
            start_host: u16,
            count: u8,
        },
        ForTest {
            host_idx: u8,
        },
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzCoalescingOp {
        CheckinH2 {
            owner_idx: u8,
            addr_idx: u8,
            san_mask: u8,
            proxied: bool,
            forced_addr: bool,
            with_member: bool,
            http_scheme: bool,
        },
        CheckinH1 {
            owner_idx: u8,
            addr_idx: u8,
            san_mask: u8,
        },
        CheckoutCoalesced {
            target_idx: u8,
            addr_idx: u8,
            proxied: bool,
        },
        CheckoutAlias {
            target_idx: u8,
            addr_mask: u8,
            alternate: bool,
            excluded_idx: Option<u8>,
            verify_accept: bool,
            reject_mid_verify: bool,
            proxied: bool,
            forced_addr: bool,
            http_scheme: bool,
        },
        RejectAlias {
            checked_out_idx: u8,
            target_idx: u8,
        },
        DropCheckedOut {
            idx: u8,
        },
        CloseDriver {
            idx: u8,
        },
        RetireMultiplex {
            idx: u8,
        },
        AdvanceAndPrune {
            advance_ms: u32,
        },
    }

    fn proxied_route() -> ProxyRoute {
        ProxyConfig::http("http://proxy.coalesce.test:8080")
            .ok()
            .map_or(ProxyRoute::DIRECT, |cfg| {
                ProxyRoute::proxied(cfg.route_identity())
            })
    }

    pub fn check_san_and_wildcard_invariants(
        raw_host: &str,
        scheme_is_https: bool,
        port: Option<u16>,
        alternate: bool,
    ) {
        let scheme = if scheme_is_https {
            Scheme::HTTPS
        } else {
            Scheme::HTTP
        };
        let origin = PoolOrigin::from_parts(scheme.clone(), raw_host, port);
        let host_str = origin.host_str();
        let lookup = san_lookup_name(&origin);
        let wildcard = wildcard_san_suffix(&origin, &lookup);

        // RFC 9110 §4.3.5: literal IPs are IP-IDs and never strip trailing dots
        // or synthesize DNS wildcard suffixes.
        if origin.is_ip() {
            assert_eq!(lookup.as_ref(), host_str.as_ref());
            assert!(
                wildcard.is_none(),
                "IP literal `{raw_host}` must never produce a wildcard SAN suffix"
            );
        } else {
            if let Some(trimmed) = host_str.strip_suffix('.')
                && !trimmed.is_empty()
                && !trimmed.ends_with('.')
            {
                assert_eq!(lookup.as_ref(), trimmed);
                assert!(!lookup.ends_with('.'));
            } else {
                assert_eq!(lookup.as_ref(), host_str.as_ref());
            }

            if let Some(suffix) = wildcard {
                assert!(
                    lookup.contains('.'),
                    "wildcard suffix `{suffix}` requires a dot in `{lookup}`"
                );
                if let Some((left, rest)) = lookup.split_once('.') {
                    assert_eq!(rest, suffix);
                    assert!(!left.is_empty());
                    assert_ne!(left, "*");
                    assert!(!suffix.starts_with('.'));
                    assert!(!suffix.ends_with('.'));
                    assert!(
                        suffix.contains('.'),
                        "wildcard suffix `{suffix}` must contain at least two labels"
                    );
                }
            }

            // Re-running lookup on an already-normalized non-trailing-dot lookup
            // must be idempotent.
            if !lookup.ends_with('.') {
                let reorigin = PoolOrigin::from_parts(scheme.clone(), &lookup, port);
                if !reorigin.is_ip() {
                    let relookup = san_lookup_name(&reorigin);
                    assert_eq!(relookup.as_ref(), lookup.as_ref());
                    assert_eq!(wildcard_san_suffix(&reorigin, &relookup), wildcard);
                }
            }
        }

        // ASCII case-insensitivity for DNS hosts and IPv6 hex digits.
        let upper = raw_host.to_ascii_uppercase();
        let upper_origin = PoolOrigin::from_parts(scheme.clone(), &upper, port);
        assert_eq!(upper_origin, origin);
        assert_eq!(san_lookup_name(&upper_origin), lookup);
        assert_eq!(
            wildcard_san_suffix(&upper_origin, &san_lookup_name(&upper_origin)),
            wildcard
        );

        // Route isolation invariants for `PoolKey::matches_alias_route`.
        let owner_key = PoolKey {
            origin: origin.clone(),
            protocol: ProtocolHint::Auto,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
            tcp_target: None,
        };
        // Coalescing is strictly cross-origin: identical origin must return false.
        assert!(!owner_key.matches_alias_route(&owner_key, alternate));

        let peer_origin = PoolOrigin::from_parts(scheme.clone(), "peer.coalesce.test", port);
        let peer_key = PoolKey {
            origin: peer_origin,
            protocol: ProtocolHint::Http2,
            proxy_route: ProxyRoute::DIRECT,
            forced_addr: None,
            h3_endpoint: None,
            tcp_target: None,
        };
        assert_eq!(
            owner_key.matches_alias_route(&peer_key, alternate),
            peer_key.matches_alias_route(&owner_key, alternate)
        );
        assert_eq!(
            owner_key.matches_alias_route(&peer_key, alternate),
            owner_key.origin != peer_key.origin
        );

        // Different scheme must never coalesce.
        let other_scheme = if scheme == Scheme::HTTPS {
            Scheme::HTTP
        } else {
            Scheme::HTTPS
        };
        let other_scheme_key = PoolKey {
            origin: PoolOrigin::from_parts(other_scheme, "peer.coalesce.test", port),
            ..peer_key.clone()
        };
        assert!(!owner_key.matches_alias_route(&other_scheme_key, alternate));

        // Different proxy route must never coalesce.
        let proxied_key = PoolKey {
            proxy_route: proxied_route(),
            ..peer_key.clone()
        };
        assert!(!owner_key.matches_alias_route(&proxied_key, alternate));

        // Forced transport addresses must never coalesce from either side.
        let forced_key = PoolKey {
            forced_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443)),
            ..peer_key.clone()
        };
        assert!(!owner_key.matches_alias_route(&forced_key, alternate));
        assert!(!forced_key.matches_alias_route(&owner_key, alternate));

        // H3 vs non-H3 endpoints must not coalesce; alternate=true requires identical H3 endpoint.
        let h3_a = PoolKey {
            h3_endpoint: Some(("edge-a.test".to_owned(), 443)),
            ..owner_key.clone()
        };
        let h3_b = PoolKey {
            h3_endpoint: Some(("edge-b.test".to_owned(), 443)),
            ..peer_key.clone()
        };
        assert!(!owner_key.matches_alias_route(&h3_b, alternate));
        assert!(!h3_a.matches_alias_route(&peer_key, alternate));
        if h3_a.origin != h3_b.origin {
            assert!(!h3_a.matches_alias_route(&h3_b, true));
            assert!(h3_a.matches_alias_route(&h3_b, false));
            let h3_same = PoolKey {
                h3_endpoint: Some(("edge-a.test".to_owned(), 443)),
                ..peer_key
            };
            assert!(h3_a.matches_alias_route(&h3_same, true));
        }
    }

    pub fn run_rejections_sequence(ops: &[FuzzRejectionOp]) {
        let mut rejections = Rejections::default();
        let mut model: VecDeque<(usize, u16)> = VecDeque::new();
        let conns: [ConnectionAssociation; 4] =
            std::array::from_fn(|_| ConnectionAssociation::allocate());
        let make_origin = |host_idx: u16| {
            PoolOrigin::from_parts(Scheme::HTTPS, &format!("h{host_idx}.example"), Some(443))
        };

        let model_contains = |model: &mut VecDeque<(usize, u16)>, key: (usize, u16)| -> bool {
            let Some(pos) = model.iter().position(|&item| item == key) else {
                return false;
            };
            if let Some(hit) = model.remove(pos) {
                model.push_back(hit);
            }
            true
        };

        let model_insert = |model: &mut VecDeque<(usize, u16)>, key: (usize, u16)| {
            if !model_contains(model, key) {
                if model.len() == MAX_REJECTED_ALIASES {
                    model.pop_front();
                }
                model.push_back(key);
            }
        };

        for &op in ops.iter().take(64) {
            match op {
                FuzzRejectionOp::Insert { conn_idx, host_idx } => {
                    let c = usize::from(conn_idx) % conns.len();
                    let h = host_idx % 320;
                    let origin = make_origin(h);
                    let alias = Arc::new(RejectedAlias {
                        connection: conns[c],
                        origin: origin.clone(),
                    });
                    rejections.insert(alias);
                    model_insert(&mut model, (c, h));
                    assert!(
                        rejections.contains(conns[c], &origin),
                        "freshly inserted rejection must be present"
                    );
                    assert!(model_contains(&mut model, (c, h)));
                }
                FuzzRejectionOp::Contains { conn_idx, host_idx } => {
                    let c = usize::from(conn_idx) % conns.len();
                    let h = host_idx % 320;
                    let origin = make_origin(h);
                    let actual = rejections.contains(conns[c], &origin);
                    let expected = model_contains(&mut model, (c, h));
                    assert_eq!(
                        actual, expected,
                        "Rejections LRU diverged from reference model"
                    );
                }
                FuzzRejectionOp::InsertBurst {
                    conn_idx,
                    start_host,
                    count,
                } => {
                    let c = usize::from(conn_idx) % conns.len();
                    let n = usize::from(count).min(270);
                    for offset in 0..n {
                        let h = start_host.wrapping_add(offset as u16) % 512;
                        let origin = make_origin(h);
                        let alias = Arc::new(RejectedAlias {
                            connection: conns[c],
                            origin,
                        });
                        rejections.insert(alias);
                        model_insert(&mut model, (c, h));
                    }
                }
                FuzzRejectionOp::ForTest { host_idx } => {
                    let host = match host_idx % 4 {
                        0 => "a.example",
                        1 => "127.0.0.1",
                        2 => "sub.example.",
                        _ => "UPPER.EXAMPLE",
                    };
                    let alias = Arc::new(RejectedAlias::for_test(host));
                    let conn = alias.connection;
                    let origin = alias.origin.clone();
                    let mut scratch = Rejections::default();
                    assert!(scratch.is_empty());
                    scratch.insert(alias);
                    assert!(!scratch.is_empty());
                    assert!(scratch.contains(conn, &origin));
                }
            }

            assert_eq!(rejections.is_empty(), model.is_empty());
            assert_eq!(rejections.0.len(), model.len());
            assert!(
                rejections.0.len() <= MAX_REJECTED_ALIASES,
                "rejection history exceeded MAX_REJECTED_ALIASES"
            );
        }
    }

    const OWNERS: [&str; 6] = [
        "a.sub.pool.test:443",
        "b.sub.pool.test:443",
        "c.pool.test:443",
        "127.0.0.1:443",
        "[::1]:443",
        "a.sub.pool.test.:443",
    ];

    const TARGETS: [&str; 9] = [
        "b.sub.pool.test",
        "ONE.SUB.POOL.TEST",
        "two.sub.pool.test.",
        "sub.pool.test",
        "deep.one.sub.pool.test",
        "127.0.0.1",
        "::1",
        "127.0.0.2",
        "other.pool.test",
    ];

    const SAN_CANDIDATES: [&str; 8] = [
        "b.sub.pool.test",
        "*.sub.pool.test",
        "127.0.0.1",
        "::1",
        "*.0.0.1",
        "*.pool.test",
        "other.pool.test",
        "a.sub.pool.test",
    ];

    fn addr_for(idx: u8) -> SocketAddr {
        match idx % 4 {
            0 => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            1 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 443),
            2 => SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
        }
    }

    fn key_from_spec(
        host_port: &str,
        http_scheme: bool,
        proxied: bool,
        forced_addr: Option<SocketAddr>,
    ) -> Option<PoolKey> {
        let scheme = if http_scheme {
            Scheme::HTTP
        } else {
            Scheme::HTTPS
        };
        let authority: Authority = host_port.parse().ok()?;
        let route = if proxied {
            proxied_route()
        } else {
            ProxyRoute::DIRECT
        };
        let mut key = PoolKey::with_hint_and_route(scheme, authority, ProtocolHint::Auto, route);
        key.forced_addr = forced_addr;
        Some(key)
    }

    fn target_key_from_spec(
        host: &str,
        port: u16,
        http_scheme: bool,
        proxied: bool,
        forced_addr: Option<SocketAddr>,
    ) -> Option<PoolKey> {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        key_from_spec(&authority, http_scheme, proxied, forced_addr)
    }

    fn sans_from_mask(mask: u8) -> Box<[String]> {
        let mut out = Vec::new();
        for (bit, &san) in SAN_CANDIDATES.iter().enumerate() {
            if (mask & (1u8 << bit)) != 0 {
                out.push(san.to_owned());
            }
        }
        out.into_boxed_slice()
    }

    fn assert_pool_san_invariants(pool: &ConnectionPool<BoxBodySend>) {
        let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut expected: HashMap<String, HashMap<PoolKey, usize>> = HashMap::new();
        let cached_snapshot = {
            let state = inner.physical.lock();
            let mut entries = Vec::new();
            for (key, queue) in &state.cached {
                for entry in queue {
                    if entry.connection.member.is_none() && entry.connection.is_h2_or_h3() {
                        entries.push((key.clone(), entry.connection.sans.clone()));
                    }
                }
            }
            entries
        };
        for (key, sans) in cached_snapshot {
            for san in sans.iter() {
                *expected
                    .entry(san.clone())
                    .or_default()
                    .entry(key.clone())
                    .or_default() += 1;
            }
        }
        assert_eq!(
            inner.san_index, expected,
            "san_index diverged from cached non-member multiplexed connections"
        );
    }

    pub fn run_coalescing_pool_sequence(
        max_idle: usize,
        idle_timeout_ms: u64,
        lifetime_ms: Option<u64>,
        ops: &[FuzzCoalescingOp],
    ) {
        reset_clock();
        let mut pool =
            ConnectionPool::<BoxBodySend>::new_with_clock(MonoClock::from_mono_fn(fuzz_now))
                .without_reaper()
                .with_max_idle_per_host(max_idle.clamp(1, 6))
                .with_idle_timeout(Duration::from_millis(idle_timeout_ms.clamp(50, 30_000)))
                .with_max_active_streams_per_connection(NonZeroUsize::new(4));
        if let Some(life) = lifetime_ms {
            pool = pool.with_max_lifetime(Duration::from_millis(life.clamp(50, 30_000)));
        }

        let mut drivers: Vec<MockDriver> = Vec::new();
        let mut checked_out: Vec<PooledConnection<BoxBodySend>> = Vec::new();
        let mut rejected_tokens: Vec<(Arc<RejectedAlias>, PoolKey)> = Vec::new();

        for &op in ops.iter().take(48) {
            match op {
                FuzzCoalescingOp::CheckinH2 {
                    owner_idx,
                    addr_idx,
                    san_mask,
                    proxied,
                    forced_addr,
                    with_member,
                    http_scheme,
                } => {
                    let owner_host = OWNERS[usize::from(owner_idx) % OWNERS.len()];
                    let addr = addr_for(addr_idx);
                    let Some(owner) = key_from_spec(
                        owner_host,
                        http_scheme,
                        proxied,
                        forced_addr.then_some(addr),
                    ) else {
                        continue;
                    };
                    let Some((mut conn, driver)) = make_h2_conn(fuzz_now()) else {
                        continue;
                    };
                    conn.remote_addr = Some(addr);
                    conn.sans = sans_from_mask(san_mask);
                    if with_member {
                        conn.member = Some(PoolMember::from(&Member {
                            address: addr,
                            generation: 1,
                            sources: FamilyCoverage::default(),
                        }));
                    }
                    drivers.push(driver);
                    pool.checkin(owner, conn);
                }
                FuzzCoalescingOp::CheckinH1 {
                    owner_idx,
                    addr_idx,
                    san_mask,
                } => {
                    let owner_host = OWNERS[usize::from(owner_idx) % OWNERS.len()];
                    let addr = addr_for(addr_idx);
                    let Some(owner) = key_from_spec(owner_host, false, false, None) else {
                        continue;
                    };
                    let Some((mut conn, driver)) = make_h1_conn(fuzz_now()) else {
                        continue;
                    };
                    conn.remote_addr = Some(addr);
                    conn.sans = sans_from_mask(san_mask);
                    drivers.push(driver);
                    pool.checkin(owner, conn);
                }
                FuzzCoalescingOp::CheckoutCoalesced {
                    target_idx,
                    addr_idx,
                    proxied,
                } => {
                    let target_host = TARGETS[usize::from(target_idx) % TARGETS.len()];
                    let addr = addr_for(addr_idx);
                    let route = if proxied {
                        proxied_route()
                    } else {
                        ProxyRoute::DIRECT
                    };
                    if let Some(conn) = pool.checkout_coalesced(target_host, addr, &route) {
                        assert!(conn.is_h2_or_h3(), "H1 connection must never coalesce");
                        assert!(
                            conn.member.is_none(),
                            "member connection must never coalesce"
                        );
                        assert_eq!(conn.remote_addr, Some(addr));
                        let target_origin =
                            PoolOrigin::from_parts(Scheme::HTTPS, target_host, Some(addr.port()));
                        if let Some(owner_key) = &conn.key {
                            assert_ne!(owner_key.origin, target_origin);
                            assert_eq!(owner_key.proxy_route, route);
                        }
                        if target_origin.is_ip() {
                            let ip_str = target_origin.host_str();
                            assert!(
                                conn.sans.iter().any(|san| san == ip_str.as_ref()),
                                "IP target `{target_host}` coalesced without exact IP SAN"
                            );
                        }
                        checked_out.push(conn);
                    }
                }
                FuzzCoalescingOp::CheckoutAlias {
                    target_idx,
                    addr_mask,
                    alternate,
                    excluded_idx,
                    verify_accept,
                    reject_mid_verify,
                    proxied,
                    forced_addr,
                    http_scheme,
                } => {
                    let target_host = TARGETS[usize::from(target_idx) % TARGETS.len()];
                    let mut addrs = Vec::new();
                    for i in 0..4u8 {
                        if (addr_mask & (1u8 << i)) != 0 {
                            addrs.push(addr_for(i));
                        }
                    }
                    if addrs.is_empty() {
                        addrs.push(addr_for(0));
                    }
                    let port = addrs[0].port();
                    let Some(target) = target_key_from_spec(
                        target_host,
                        port,
                        http_scheme,
                        proxied,
                        forced_addr.then_some(addrs[0]),
                    ) else {
                        continue;
                    };
                    let excluded = excluded_idx.and_then(|idx| {
                        if rejected_tokens.is_empty() {
                            None
                        } else {
                            let i = usize::from(idx) % rejected_tokens.len();
                            Some(rejected_tokens[i].0.as_ref())
                        }
                    });
                    let mid_reject_conn = if reject_mid_verify && !checked_out.is_empty() {
                        Some(&checked_out[0])
                    } else {
                        None
                    };
                    let result =
                        pool.checkout_alias(&target, &addrs, alternate, excluded, |_cand| {
                            if let Some(c) = mid_reject_conn {
                                let _ = pool.reject_alias(c, &target);
                            }
                            verify_accept
                        });
                    if !verify_accept || forced_addr {
                        assert!(
                            result.is_none(),
                            "rejected verifier or forced_addr must never yield a coalesced stream"
                        );
                    }
                    if let Some(conn) = result {
                        assert!(conn.is_h2_or_h3());
                        assert!(conn.member.is_none());
                        assert!(conn.remote_addr.is_some_and(|a| addrs.contains(&a)));
                        if let Some(ex) = excluded {
                            assert!(
                                !(ex.origin == target.origin
                                    && ex.connection == conn.metrics.association()),
                                "explicitly excluded RejectedAlias must never be returned"
                            );
                        }
                        checked_out.push(conn);
                    }
                }
                FuzzCoalescingOp::RejectAlias {
                    checked_out_idx,
                    target_idx,
                } => {
                    if !checked_out.is_empty() {
                        let i = usize::from(checked_out_idx) % checked_out.len();
                        let target_host = TARGETS[usize::from(target_idx) % TARGETS.len()];
                        if let Some(target) =
                            target_key_from_spec(target_host, 443, false, false, None)
                        {
                            let token = pool.reject_alias(&checked_out[i], &target);
                            if rejected_tokens.len() < 16 {
                                rejected_tokens.push((token, target));
                            }
                        }
                    }
                }
                FuzzCoalescingOp::DropCheckedOut { idx } => {
                    if !checked_out.is_empty() {
                        let i = usize::from(idx) % checked_out.len();
                        drop(checked_out.swap_remove(i));
                    }
                }
                FuzzCoalescingOp::CloseDriver { idx } => {
                    if !drivers.is_empty() {
                        let i = usize::from(idx) % drivers.len();
                        drivers[i].close();
                    }
                }
                FuzzCoalescingOp::RetireMultiplex { idx } => {
                    if !checked_out.is_empty() {
                        let i = usize::from(idx) % checked_out.len();
                        checked_out[i].retire_multiplex_transport();
                    }
                }
                FuzzCoalescingOp::AdvanceAndPrune { advance_ms } => {
                    advance_clock(Duration::from_millis(u64::from(advance_ms.min(60_000))));
                    let mut retired = Vec::new();
                    {
                        let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                        ConnectionPool::prune_expired(
                            &mut guard,
                            &pool.inner.counters,
                            &mut retired,
                        );
                    }
                    for entry in retired {
                        entry.dispose();
                    }
                }
            }

            assert_pool_san_invariants(&pool);
        }

        // Verify explicit per-request exclusion survives LRU eviction of Rejections.
        if let Some((token, target)) = rejected_tokens.first()
            && let Some(first_conn) = checked_out.first()
        {
            for n in 0..=MAX_REJECTED_ALIASES {
                if let Some(dummy) =
                    target_key_from_spec(&format!("evict-{n}.pool.test"), 443, false, false, None)
                {
                    let _ = pool.reject_alias(first_conn, &dummy);
                }
            }
            let addrs = [addr_for(0), addr_for(1), addr_for(2), addr_for(3)];
            if let Some(conn) =
                pool.checkout_alias(target, &addrs, false, Some(token.as_ref()), |_| true)
            {
                assert!(
                    !(token.origin == target.origin
                        && token.connection == conn.metrics.association()),
                    "request-scoped exclusion must survive Rejections LRU eviction"
                );
            }
        }

        // Teardown: drop all checked-out handles, close all drivers, advance past
        // expiry, prune, and verify zero leaked active counts or SAN index entries.
        checked_out.clear();
        for driver in &mut drivers {
            driver.close();
        }
        advance_clock(Duration::from_secs(120));
        let mut retired = Vec::new();
        {
            let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            ConnectionPool::prune_expired(&mut guard, &pool.inner.counters, &mut retired);
        }
        for entry in retired {
            entry.dispose();
        }

        let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            inner.active.is_empty(),
            "leaked active counts after coalescing teardown: {:?}",
            inner.active
        );
        assert!(
            inner.san_index.is_empty(),
            "leaked san_index entries after coalescing teardown"
        );
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
mod tests {
    #[cfg(feature = "rustls")]
    use std::num::NonZeroUsize;
    #[cfg(feature = "rustls")]
    use std::time::Duration;

    use super::*;
    use crate::body::BoxBodySend;
    #[cfg(feature = "rustls")]
    use crate::pool::TcpAdmission;

    fn key(host: &str) -> PoolKey {
        PoolKey::new(Scheme::HTTPS, host.parse().unwrap())
    }

    #[tokio::test]
    async fn rejection_during_verification_and_request_exclusion_after_lru_eviction() {
        let pool = ConnectionPool::<BoxBodySend>::new();
        let owner = key("a.example");
        let target = key("b.example");
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        conn.remote_addr = Some(addr);
        conn.sans = Box::from(["b.example".to_owned()]);
        pool.checkin(owner.clone(), conn);
        let conn = pool.checkout(&owner).unwrap();

        // A second stream has received final 421 headers while the target
        // verifier was outside the pool lock.
        let rejected = std::cell::OnceCell::new();
        assert!(
            pool.checkout_alias(&target, &[addr], false, None, |_| {
                rejected.set(pool.reject_alias(&conn, &target)).unwrap();
                true
            })
            .is_none()
        );
        let rejected = rejected.into_inner().unwrap();
        let cold = key("cold.example");
        pool.reject_alias(&conn, &cold);
        for n in 2..MAX_REJECTED_ALIASES {
            pool.reject_alias(&conn, &key(&format!("{n}.example")));
        }
        // Touch the oldest pair. Inserting another pair must evict the second oldest.
        assert!(
            pool.checkout_alias(&target, &[addr], false, None, |_| true)
                .is_none()
        );
        pool.reject_alias(&conn, &key("another.example"));
        {
            let mut inner = pool.inner.lock().unwrap();
            assert_eq!(inner.rejected_aliases.0.len(), MAX_REJECTED_ALIASES);
            assert!(
                !inner
                    .rejected_aliases
                    .contains(conn.metrics.association(), &cold.origin)
            );
            assert!(
                inner
                    .rejected_aliases
                    .contains(conn.metrics.association(), &target.origin)
            );
        }
        for n in 0..MAX_REJECTED_ALIASES {
            pool.reject_alias(&conn, &key(&format!("new-{n}.example")));
        }
        assert!(
            pool.checkout_alias(&target, &[addr], false, Some(&rejected), |_| true)
                .is_none()
        );
        assert!(
            pool.checkout_alias(&target, &[addr], false, None, |_| true)
                .is_some()
        );
    }

    //= references/rfc/rfc9113.txt#section-9.1.1
    //= type=test
    //# For "https" resources, connection reuse additionally depends on
    //# having a certificate that is valid for the host in the URI.  The
    //# certificate presented by the server MUST satisfy any checks that the
    //# client would perform when forming a new TLS connection for the host
    //# in the URI.
    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn indexed_san_requires_a_trusted_chain_valid_for_the_target() {
        let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
        let tls =
            crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
                cert.cert_der.to_vec(),
            )]);
        let pool = ConnectionPool::<BoxBodySend>::new();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        let addr = "127.0.0.1:443".parse().unwrap();
        conn.remote_addr = Some(addr);
        // Deliberately include a false positive in the candidate index.
        conn.sans = Box::from(["b.example".to_owned(), "other.example".to_owned()]);
        conn.peer_chain = Some(Arc::from([cert.cert_der]));
        pool.checkin(key("a.example"), conn);
        assert!(
            pool.checkout_verified_alias(&key("other.example"), &[addr], false, None, &tls)
                .is_none()
        );
        let wrong_roots = crate::tls::RustlsConnector::with_webpki_roots();
        assert!(
            pool.checkout_verified_alias(&key("b.example"), &[addr], false, None, &wrong_roots)
                .is_none()
        );
        assert!(
            pool.checkout_verified_alias(&key("b.example"), &[addr], false, None, &tls)
                .is_some()
        );
    }

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn discovery_uses_the_san_bearing_sender_and_its_421_history() {
        let owner = key("a.example");
        let target = key("b.example");
        let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
        let chain: Arc<[rustls::pki_types::CertificateDer<'static>]> = Arc::from([cert.cert_der]);
        let tls = Arc::new(crate::tls::RustlsConnector::with_webpki_roots());
        let route = AliasRoute {
            target: &target,
            alternate: false,
            excluded: None,
            tls: &tls,
        };
        let pool = ConnectionPool::<BoxBodySend>::new();
        let addr = "127.0.0.1:443".parse().unwrap();
        let mut indexed = super::super::tests_tokio::make_h2_conn().await;
        indexed.sans = Box::from(["b.example".to_owned()]);
        indexed.peer_chain = Some(chain.clone());
        let mut sibling = super::super::tests_tokio::make_h2_conn().await;
        sibling.remote_addr = Some(addr);
        sibling.peer_chain = indexed.peer_chain.clone();
        sibling.sans = Box::from(["a.example".to_owned()]);
        pool.checkin(owner.clone(), indexed);
        pool.checkin(owner.clone(), sibling);
        assert!(!pool.has_alias_candidate(route));

        let mut eligible = super::super::tests_tokio::make_h2_conn().await;
        eligible.peer_chain = Some(chain);
        eligible.remote_addr = Some(addr);
        eligible.sans = Box::from(["b.example".to_owned()]);
        pool.checkin(owner.clone(), eligible);
        assert!(pool.has_alias_candidate(route));
        let stream = pool
            .checkout_coalesced("b.example", addr, &owner.proxy_route)
            .unwrap();
        let rejected = pool.reject_alias(&stream, &target);
        assert!(!pool.has_alias_candidate(route));
        {
            let mut inner = pool.inner.lock().unwrap();
            inner.rejected_aliases = Rejections::default();
        }
        assert!(!pool.has_alias_candidate(AliasRoute {
            excluded: Some(&rejected),
            ..route
        }));
        assert!(pool.has_alias_candidate(route));
    }

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn queued_alias_survives_certificate_failure_and_preclaim_withdrawal() {
        use crate::runtime::test_runtime::DevPollRuntime;
        let one = NonZeroUsize::new(1).unwrap();
        let pool = ConnectionPool::<BoxBodySend>::for_runtime::<DevPollRuntime>()
            .with_max_active_per_host(Some(one))
            .with_max_active_streams_per_connection(Some(one))
            .with_tcp_wait(
                Some(Duration::from_secs(2)),
                1,
                4,
                ConnectionPool::ensure_reaper::<DevPollRuntime>,
            )
            .unwrap();
        let owner = key("a.example");
        let invalid = key("wrong.example");
        let valid = key("b.example");
        let _invalid_dial = pool.reserve_tcp(&invalid).unwrap();
        let valid_dial = pool.reserve_tcp(&valid).unwrap();
        let addr = "127.0.0.1:443".parse().unwrap();
        let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
        let tls =
            crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
                cert.cert_der.to_vec(),
            )]);
        let admission = |target: &PoolKey| {
            std::future::ready(AliasResolution::Resolved(Box::new(AliasAdmission {
                target: target.clone(),
                addrs: vec![addr],
                alternate: false,
                excluded: None,
                tls: tls.clone(),
            })))
        };
        let mut older_deadline =
            crate::client::AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection();
        let mut younger_deadline = older_deadline;
        let mut older = Box::pin(pool.acquire_routed::<DevPollRuntime>(
            &invalid,
            true,
            &mut older_deadline,
            None,
            None,
            admission(&invalid),
        ));
        let mut younger = Box::pin(pool.acquire_routed::<DevPollRuntime>(
            &valid,
            true,
            &mut younger_deadline,
            None,
            None,
            admission(&valid),
        ));
        assert!(futures_util::poll!(&mut older).is_pending());
        assert!(futures_util::poll!(&mut younger).is_pending());

        let (dials, _active) = pool.reserve_tcp(&owner).unwrap();
        let (candidate, _ticket, _completion) = dials.start::<DevPollRuntime>().await.unwrap();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        conn.task_group = Some(candidate.group());
        candidate.attach(&mut conn);
        conn.remote_addr = Some(addr);
        // The SAN index deliberately overstates what the certificate covers.
        conn.sans = Box::from(["wrong.example".to_owned(), "b.example".to_owned()]);
        conn.peer_chain = Some(Arc::from([cert.cert_der]));
        let notify = tokio::spawn(pool.track_exchanges(&owner, &mut conn, true));
        let first = conn.take_active_stream_permit();
        pool.checkin(owner.clone(), conn);
        drop(first);
        let Some(TcpAdmission::Reuse(mut granted)) = younger.await.unwrap() else {
            panic!("expected a stream")
        };
        assert_eq!(granted.key.as_ref(), Some(&owner));
        assert!(futures_util::poll!(&mut older).is_pending());
        drop(older);
        {
            let inner = pool.inner.lock().unwrap();
            assert_eq!(inner.active[&owner], 2);
            assert_eq!(inner.active[&valid], 1);
        }
        let mut next_deadline =
            crate::client::AttemptTimeouts::with_clock(pool.clock(), None, None).start_connection();
        let mut next = Box::pin(pool.acquire_routed::<DevPollRuntime>(
            &valid,
            true,
            &mut next_deadline,
            None,
            None,
            admission(&valid),
        ));
        assert!(futures_util::poll!(&mut next).is_pending());
        // The released stream credit goes to the waiting alias. Retire through
        // the coalesced handle before that ticket claims its assignment.
        drop(granted.take_active_stream_permit());
        assert!(pool.checkout(&owner).is_none());
        granted.retire_multiplex_transport();
        drop(granted);
        assert_eq!(pool.inner.lock().unwrap().active[&owner], 1);
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(valid_dial);
        assert!(matches!(next.await.unwrap(), Some(TcpAdmission::Dial(..))));
        assert_eq!(Arc::strong_count(tls.config()), 1);
        notify.abort();
    }

    //= references/rfc/rfc9113.txt#section-9.1.1
    //= type=test
    //# Connections that are made to an origin server, either directly or
    //# through a tunnel created using the CONNECT method (Section 8.5), MAY
    //# be reused for requests with multiple different URI authority
    //# components.  A connection can be reused as long as the origin server
    //# is authoritative (Section 10.1).
    //
    //= references/rfc/rfc9110.txt#section-4.3.4
    //= type=test
    //# In general, a client MUST verify the service identity using the
    //# verification process defined in Section 6 of [RFC6125].  The client
    //# MUST construct a reference identity from the service's host: if the
    //# host is a literal IP address (Section 4.3.5), the reference identity
    //# is an IP-ID, otherwise the host is a name and the reference identity
    //# is a DNS-ID.
    //
    //= references/rfc/rfc9110.txt#section-4.3.5
    //= type=test
    //# A reference identity of type IP-ID matches if the address is
    //# identical to an iPAddress value of the subjectAltName extension of
    //# the certificate.
    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn wildcard_ip_trailing_dot_and_route_isolation_for_coalescing() {
        let cert = aioduct_test_server::tls::generate_self_signed(&[
            "a.pool.test",
            "*.sub.pool.test",
            "127.0.0.1",
        ]);
        let tls =
            crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
                cert.cert_der.to_vec(),
            )]);
        let pool = ConnectionPool::<BoxBodySend>::new();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        conn.remote_addr = Some(addr);
        conn.sans = crate::tls::extract_sans_from_der(cert.cert_der.as_ref());
        conn.peer_chain = Some(Arc::from([cert.cert_der]));
        pool.checkin(key("a.pool.test"), conn);

        // Wildcard matches a single leftmost label case-insensitively and with trailing dot.
        for matching in [
            "one.sub.pool.test",
            "ONE.SUB.POOL.TEST",
            "one.sub.pool.test.",
            "127.0.0.1",
        ] {
            assert!(
                pool.checkout_verified_alias(&key(matching), &[addr], false, None, &tls)
                    .is_some(),
                "expected {matching} to coalesce"
            );
        }

        // Bare domain, multi-label subdomain, and wrong IP must not coalesce.
        for rejected in ["sub.pool.test", "deep.one.sub.pool.test", "127.0.0.2"] {
            assert!(
                pool.checkout_verified_alias(&key(rejected), &[addr], false, None, &tls)
                    .is_none(),
                "expected {rejected} not to coalesce"
            );
        }

        // Incompatible scheme (http vs https) or proxy route must never coalesce.
        let http_key = PoolKey::new(Scheme::HTTP, "one.sub.pool.test".parse().unwrap());
        assert!(
            pool.checkout_verified_alias(&http_key, &[addr], false, None, &tls)
                .is_none()
        );
        let proxied_route = ProxyRoute::proxied(
            crate::proxy::ProxyConfig::http("http://proxy.test:8080")
                .unwrap()
                .route_identity(),
        );
        let proxied_key = PoolKey::with_hint_and_route(
            Scheme::HTTPS,
            "one.sub.pool.test:443".parse().unwrap(),
            ProtocolHint::Auto,
            proxied_route,
        );
        assert!(
            pool.checkout_verified_alias(&proxied_key, &[addr], false, None, &tls)
                .is_none()
        );

        // IP literals must never generate DNS wildcard lookups even against a synthetic SAN.
        let ip_pool = ConnectionPool::<BoxBodySend>::new();
        let mut ip_conn = super::super::tests_tokio::make_h2_conn().await;
        ip_conn.remote_addr = Some(addr);
        ip_conn.sans = Box::from(["*.0.0.1".to_owned()]);
        ip_pool.checkin(key("a.pool.test"), ip_conn);
        assert!(
            ip_pool
                .checkout_coalesced("127.0.0.1", addr, &ProxyRoute::DIRECT)
                .is_none(),
            "IPv4 literal must never match a DNS wildcard SAN"
        );
        assert!(
            wildcard_san_suffix(
                &PoolOrigin::from_parts(Scheme::HTTPS, "127.0.0.1", Some(443)),
                "127.0.0.1",
            )
            .is_none()
        );
        assert!(
            wildcard_san_suffix(
                &PoolOrigin::from_parts(Scheme::HTTPS, "example.com", Some(443)),
                "example.com",
            )
            .is_none()
        );
    }
}
