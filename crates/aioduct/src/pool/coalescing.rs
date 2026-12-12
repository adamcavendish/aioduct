//! Cross-origin checkout and connection-scoped HTTP 421 exclusions.

use super::*;
use crate::observer::ConnectionAssociation;

// Rejection history is per pool. Eviction permits a later independent request
// to reconsider an origin. The recovering request retains its own exclusion.
const MAX_REJECTED_ALIASES: usize = 256;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RejectedAlias {
    connection: ConnectionAssociation,
    origin: PoolOrigin,
}

/// Immutable routing evidence for one waiting request. DNS is evaluated by
/// dispatch. Only the selected physical connection needs a WebPKI check.
#[cfg(feature = "rustls")]
pub(crate) struct AliasAdmission {
    pub(crate) target: PoolKey,
    pub(crate) addrs: Vec<SocketAddr>,
    pub(crate) alternate: bool,
    pub(crate) excluded: Option<Arc<RejectedAlias>>,
    pub(crate) tls: Arc<crate::tls::RustlsConnector>,
}

#[cfg(feature = "rustls")]
pub(crate) enum AliasResolution {
    Unavailable,
    Resolved(AliasAdmission),
    RouteFailed,
}

#[cfg(feature = "rustls")]
#[derive(Clone, Copy)]
pub(crate) struct AliasRoute<'a> {
    pub(crate) target: &'a PoolKey,
    pub(crate) tls: &'a Arc<crate::tls::RustlsConnector>,
    pub(crate) alternate: bool,
    pub(crate) excluded: Option<&'a Arc<RejectedAlias>>,
}

#[cfg(feature = "rustls")]
impl PoolKey {
    pub(super) fn names(&self) -> impl Iterator<Item = String> {
        let host = &self.origin.host;
        std::iter::once(host.clone())
            .chain(host.split_once('.').map(|(_, tail)| format!("*.{tail}")))
    }
}

#[derive(Default)]
pub(super) struct Rejections(VecDeque<Arc<RejectedAlias>>);

impl Rejections {
    pub(super) fn contains(
        &mut self,
        connection: ConnectionAssociation,
        origin: &PoolOrigin,
    ) -> bool {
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

#[cfg(any(feature = "rustls", test, feature = "__bench"))]
struct AliasCandidate {
    key: PoolKey,
    connection: ConnectionAssociation,
    #[cfg(feature = "rustls")]
    chain: Option<Arc<[rustls::pki_types::CertificateDer<'static>]>>,
}

#[cfg(any(feature = "rustls", test, feature = "__bench"))]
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

#[cfg(any(feature = "rustls", test, feature = "__bench"))]
impl<B> PooledConnection<B> {
    fn matches_alias_transport(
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
        self.is_h2_or_h3()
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
impl<B> PoolInner<B> {
    pub(super) fn has_alias_candidate(&mut self, route: AliasRoute<'_>) -> bool {
        let target = route.target;
        let Self {
            san_index,
            physical,
            rejected_aliases,
            ..
        } = self;
        let cache = physical.lock();
        let idle = &cache.cached;
        let mut eligible = |san: &str| {
            san_index.get(san).is_some_and(|keys| {
                keys.keys().any(|key| {
                    key.matches_alias_route(target, route.alternate)
                        && idle.get(key).is_some_and(|entries| {
                            entries.iter().any(|entry| {
                                let conn = &entry.connection;
                                conn.peer_chain.is_some()
                                    && conn.sans.iter().any(|name| name == san)
                                    && conn.matches_alias_transport(
                                        target,
                                        route.alternate,
                                        route.excluded.map(Arc::as_ref),
                                    )
                                    && !rejected_aliases
                                        .contains(conn.metrics.association(), &target.origin)
                            })
                        })
                })
            })
        };
        let host = &target.origin.host;
        !san_index.is_empty()
            && (eligible(host)
                || host
                    .split_once('.')
                    .is_some_and(|(_, tail)| eligible(&format!("*.{tail}"))))
    }
}

impl<B: 'static> ConnectionPool<B> {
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
            let mut effects = scheduler::Effects::default();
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

    #[cfg(feature = "rustls")]
    pub(crate) fn checkout_verified_alias(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        tls: &crate::tls::RustlsConnector,
    ) -> Option<PooledConnection<B>> {
        self.checkout_alias(target, addrs, alternate, excluded, |c| {
            c.chain
                .as_deref()
                .is_some_and(|chain| tls.verifies_origin(chain, &target.origin.host))
        })
    }

    // Pool mechanics tests and the synthetic benchmark supply their own SANs.
    #[cfg(any(test, feature = "__bench"))]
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

    #[cfg(any(feature = "rustls", test, feature = "__bench"))]
    fn checkout_alias(
        &self,
        target: &PoolKey,
        addrs: &[SocketAddr],
        alternate: bool,
        excluded: Option<&RejectedAlias>,
        verify: impl Fn(&AliasCandidate) -> bool,
    ) -> Option<PooledConnection<B>> {
        let host = &target.origin.host;
        let mut inner = self.inner.lock().ok()?;
        if inner.san_index.is_empty() {
            return None;
        }
        let mut candidates = Vec::new();
        let wildcard = host
            .split_once('.')
            .map(|(_, suffix)| format!("*.{suffix}"));
        for san in std::iter::once(host.as_str()).chain(wildcard.as_deref()) {
            let Some(keys) = inner.san_index.get(san) else {
                continue;
            };
            for key in keys.keys() {
                if !key.matches_alias_route(target, alternate) {
                    continue;
                }
                for entry in inner.physical.lock().cached[key].iter().rev() {
                    let conn = &entry.connection;
                    if !conn.matches_alias(target, addrs, alternate, excluded)
                        || !conn.sans.iter().any(|name| name == san)
                    {
                        continue;
                    }
                    candidates.push(AliasCandidate {
                        key: key.clone(),
                        connection: conn.metrics.association(),
                        #[cfg(feature = "rustls")]
                        chain: conn.peer_chain.clone(),
                    });
                }
            }
        }
        candidates.retain(|c| {
            !inner
                .rejected_aliases
                .contains(c.connection, &target.origin)
        });
        drop(inner);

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
            let physical = inner.physical.clone();
            let now = Instant::now();
            let lifetime = inner.max_lifetime;
            let idle_timeout = inner.idle_timeout;
            let mut state = physical.lock();
            let Some(entry) = state.cached.get(key).and_then(|queue| {
                queue
                    .iter()
                    .find(|entry| entry.connection.metrics.association() == candidate.connection)
            }) else {
                continue;
            };
            let conn = &entry.connection;
            if entry.expiry(now, idle_timeout, lifetime).is_some()
                || (at_capacity && conn.physical_id.is_none())
                || !conn.is_ready()
            {
                continue;
            }
            let mut effects = scheduler::Effects::default();
            let id = conn.physical_id;
            let allowed = state.prioritize_waiters(key, Some(target), id, &mut effects);
            let stream = state
                .cached
                .get_mut(key)
                .and_then(|queue| {
                    queue.iter_mut().find(|entry| {
                        entry.connection.metrics.association() == candidate.connection
                    })
                })
                .filter(|_| allowed)
                .and_then(|entry| {
                    let conn = &entry.connection;
                    let mut stream =
                        conn.clone_for_multiplex_with_limit(self.exchange_limit(conn.version()))?;
                    stream.pool = Arc::downgrade(&self.inner);
                    stream.key = Some(key.clone());
                    entry.idle_since = now;
                    Some(stream)
                });
            drop(state);
            if stream.is_some() {
                *inner.active.entry(key.clone()).or_default() += 1;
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

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::body::RequestBodySend;

    fn key(host: &str) -> PoolKey {
        PoolKey::new(Scheme::HTTPS, host.parse().unwrap())
    }

    #[tokio::test]
    async fn rejection_during_verification_and_request_exclusion_after_lru_eviction() {
        let pool = ConnectionPool::<RequestBodySend>::new();
        let owner = key("a.example");
        let target = key("b.example");
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        conn.remote_addr = Some(addr);
        conn.sans = Arc::from(["b.example".to_owned()]);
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

    #[cfg(feature = "rustls")]
    #[tokio::test]
    async fn indexed_san_requires_a_trusted_chain_valid_for_the_target() {
        let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
        let tls =
            crate::tls::RustlsConnector::with_extra_roots(&[crate::tls::Certificate::from_der(
                cert.cert_der.to_vec(),
            )]);
        let pool = ConnectionPool::<RequestBodySend>::new();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        let addr = "127.0.0.1:443".parse().unwrap();
        conn.remote_addr = Some(addr);
        // Deliberately include a false positive in the candidate index.
        conn.sans = Arc::from(["b.example".to_owned(), "other.example".to_owned()]);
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
        let pool = ConnectionPool::<RequestBodySend>::new();
        let addr = "127.0.0.1:443".parse().unwrap();
        let mut indexed = super::super::tests_tokio::make_h2_conn().await;
        indexed.sans = Arc::from(["b.example".to_owned()]);
        indexed.peer_chain = Some(chain.clone());
        let mut sibling = super::super::tests_tokio::make_h2_conn().await;
        sibling.remote_addr = Some(addr);
        sibling.peer_chain = indexed.peer_chain.clone();
        sibling.sans = Arc::from(["a.example".to_owned()]);
        pool.checkin(owner.clone(), indexed);
        pool.checkin(owner.clone(), sibling);
        assert!(!pool.has_alias_candidate(route));

        let mut eligible = super::super::tests_tokio::make_h2_conn().await;
        eligible.peer_chain = Some(chain);
        eligible.remote_addr = Some(addr);
        eligible.sans = Arc::from(["b.example".to_owned()]);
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
        use crate::observer::SendAttemptObserver;
        use crate::runtime::TokioRuntime;
        let one = NonZeroUsize::new(1).unwrap();
        let pool = ConnectionPool::<RequestBodySend>::new()
            .with_max_active_per_host(Some(one))
            .with_max_active_streams_per_connection(Some(one))
            .with_tcp_wait(
                Some(Duration::from_secs(2)),
                1,
                4,
                ConnectionPool::ensure_reaper::<TokioRuntime>,
            )
            .unwrap();
        let owner = key("a.example");
        let invalid = key("wrong.example");
        let valid = key("b.example");
        let _invalid_dial = pool.reserve_tcp(&invalid).unwrap();
        let valid_dial = pool.reserve_tcp(&valid).unwrap();
        let addr = "127.0.0.1:443".parse().unwrap();
        let cert = aioduct_test_server::tls::generate_self_signed(&["a.example", "b.example"]);
        let tls = Arc::new(crate::tls::RustlsConnector::with_extra_roots(&[
            crate::tls::Certificate::from_der(cert.cert_der.to_vec()),
        ]));
        let admission = |target: &PoolKey| {
            std::future::ready(AliasResolution::Resolved(AliasAdmission {
                target: target.clone(),
                addrs: vec![addr],
                alternate: false,
                excluded: None,
                tls: tls.clone(),
            }))
        };
        let mut older_deadline = crate::client::AttemptTimeouts::default().start_connection();
        let mut younger_deadline = older_deadline;
        let mut older = Box::pin(pool.acquire_routed::<TokioRuntime, SendAttemptObserver>(
            &invalid,
            true,
            &mut older_deadline,
            None,
            None,
            admission(&invalid),
        ));
        let mut younger = Box::pin(pool.acquire_routed::<TokioRuntime, SendAttemptObserver>(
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
        let (candidate, _ticket, _completion) = dials.start().await.unwrap();
        let mut conn = super::super::tests_tokio::make_h2_conn().await;
        conn.task_group = Some(candidate.group());
        candidate.attach(&mut conn);
        conn.remote_addr = Some(addr);
        // The SAN index deliberately overstates what the certificate covers.
        conn.sans = Arc::from(["wrong.example".to_owned(), "b.example".to_owned()]);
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
        let mut next_deadline = crate::client::AttemptTimeouts::default().start_connection();
        let mut next = Box::pin(pool.acquire_routed::<TokioRuntime, SendAttemptObserver>(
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
        assert_eq!(Arc::strong_count(&tls), 1);
        notify.abort();
    }
}
