use std::marker::PhantomData;
use std::sync::Arc;

use crate::pool::ConnectionPool;
use crate::runtime::{ConnectorLocal, Resolve, RuntimeLocal};
#[cfg(feature = "rustls")]
use crate::tls::TlsVersion;

use super::builder::HttpEngineBuilder;
use super::{HttpEngineCore, HttpEngineLocal};

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: crate::observer::Observer>
    HttpEngineBuilder<R, C, O>
{
    /// Enable async automatic RFC 9421 request signing for native local requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// automatic `Content-Digest`, and digest-auth retry headers
    /// have finalized each request attempt. It receives an owned signature base,
    /// so request and header borrows do not cross the signer await boundary.
    ///
    /// The returned signing future does not need to be [`Send`].
    pub fn message_signature_async_local(
        mut self,
        config: crate::message_signatures::MessageSignatureConfig,
        signer: impl crate::message_signatures::MessageSignatureLocalAsyncSigner,
    ) -> Self {
        self.message_signature = Some(
            crate::message_signatures::AutomaticMessageSignature::new_async_local(
                config,
                Arc::new(signer),
            ),
        );
        self
    }

    #[cfg(feature = "tower")]
    /// Wrap the TCP connector with a tower `Layer`.
    ///
    /// The layer wraps the default runtime connector, which connects to a
    /// resolved `SocketAddr`. Use this to add cross-cutting transport concerns
    /// like metrics, tracing, or connection-level rate limiting.
    pub fn connector_layer_local<L>(mut self, layer: L) -> Self
    where
        L: tower_layer::Layer<crate::connector::ConnectorServiceLocal<C, R>>,
        L::Service: tower_service::Service<
                crate::connector::ConnectInfo,
                Response = C::Stream,
                Error = std::io::Error,
            > + Clone
            + 'static,
    {
        self.tower_connector_local = Some(crate::connector::TowerConnectorLocalSlot::new(
            crate::connector::apply_layer_local::<R, _, _>(self.connector.clone(), layer),
        ));
        self
    }

    #[allow(unreachable_code)]
    fn default_local_resolver() -> Option<Arc<dyn crate::runtime::Resolve>> {
        #[cfg(feature = "compio")]
        {
            return Some(Arc::new(crate::runtime::compio_rt::DefaultResolver));
        }
        None
    }

    /// Build the configured [`HttpEngineLocal`] for a completion-based runtime.
    pub fn build_local(mut self) -> Result<HttpEngineLocal<R, C, O>, crate::error::AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }

        #[cfg(unix)]
        if self.unix_socket.is_some() {
            return Err(crate::AioductError::Unsupported(
                "Unix domain sockets require a Tokio or smol Send client".into(),
            ));
        }

        let exchange_limit = self.pool_exchange_limit()?;
        let pool = if self.no_connection_reuse {
            ConnectionPool::new().without_connection_reuse()
        } else {
            let pool = ConnectionPool::new()
                .with_max_idle_per_host(self.pool_max_idle_connections_per_key)
                .with_idle_timeout(self.pool_idle_timeout);
            if let Some(max_lifetime) = self.pool_max_lifetime {
                pool.with_max_lifetime(max_lifetime)
            } else {
                pool
            }
        }
        .with_max_active_streams_per_connection(exchange_limit)
        .with_max_active_per_host(self.pool_max_connections_per_key)
        .with_tcp_wait(
            self.pool_wait_timeout,
            self.pool_http2_expand_to,
            self.pool_max_waiters,
            ConnectionPool::ensure_reaper_local::<R>,
        )?;

        #[cfg(feature = "rustls")]
        let tls = {
            let has_version_constraints =
                self.min_tls_version.is_some() || self.max_tls_version.is_some();
            let has_extra_config =
                !self.extra_root_certs.is_empty() || self.client_identity.is_some();
            let has_crls = !self.crls.is_empty();
            let needs_configured = has_crls || self.danger_accept_invalid_hostnames;
            let needs_sni_update = self.tls_sni == Some(false);

            let mut connector = if self.tls.is_some()
                && !has_version_constraints
                && !has_extra_config
                && !needs_configured
            {
                self.tls
            } else if needs_configured || has_extra_config || has_version_constraints {
                let versions: Vec<&'static rustls::SupportedProtocolVersion> =
                    if has_version_constraints {
                        TlsVersion::filter_versions(self.min_tls_version, self.max_tls_version)?
                    } else {
                        vec![&rustls::version::TLS12, &rustls::version::TLS13]
                    };

                if needs_configured {
                    let mut root_store = rustls::RootCertStore::from_iter(
                        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                    );
                    for cert in &self.extra_root_certs {
                        #[allow(clippy::expect_used)]
                        root_store
                            .add(cert.der.clone())
                            .expect("invalid extra root certificate");
                    }
                    let crls: Vec<_> = self.crls.into_iter().map(|c| c.der).collect();
                    let identity = self.client_identity.map(|id| (id.certs, id.key));
                    Some(Arc::new(
                        #[allow(clippy::expect_used)]
                        crate::tls::RustlsConnector::build_configured(
                            root_store,
                            &versions,
                            crls,
                            self.danger_accept_invalid_hostnames,
                            identity,
                        )
                        .expect(
                            "failed to build TLS configuration — check CRLs and client identity",
                        ),
                    ))
                } else if let Some(identity) = self.client_identity {
                    Some(Arc::new(
                        #[allow(clippy::expect_used)]
                        crate::tls::RustlsConnector::with_identity_versioned(
                            &self.extra_root_certs,
                            identity,
                            &versions,
                        )
                        .expect("failed to build TLS configuration — check client identity (cert/key pair)"),
                    ))
                } else if !self.extra_root_certs.is_empty() {
                    Some(Arc::new(
                        crate::tls::RustlsConnector::with_extra_roots_versioned(
                            &self.extra_root_certs,
                            &versions,
                        ),
                    ))
                } else {
                    Some(Arc::new(
                        crate::tls::RustlsConnector::with_webpki_roots_versioned(&versions),
                    ))
                }
            } else {
                Some(Arc::new(crate::tls::RustlsConnector::with_webpki_roots()))
            };

            if needs_sni_update {
                let c = connector.get_or_insert_with(|| {
                    Arc::new(crate::tls::RustlsConnector::with_webpki_roots())
                });
                Arc::make_mut(c).config_mut().enable_sni = false;
            }

            connector
        };

        Ok(HttpEngineLocal {
            h1_returns: Default::default(),
            core: HttpEngineCore {
                pool,
                base_url: self.base_url,
                address_family: self.address_family,
                redirect_policy: self.redirect_policy,
                timeout: self.timeout,
                connect_timeout: self.connect_timeout,
                read_timeout: self.read_timeout,
                write_timeout: self.write_timeout,
                tcp_keepalive: self.tcp_keepalive,
                tcp_keepalive_interval: self.tcp_keepalive_interval,
                tcp_keepalive_retries: self.tcp_keepalive_retries,
                local_address: self.local_address,
                #[cfg(target_os = "linux")]
                interface: self.interface,
                #[cfg(unix)]
                unix_socket: self.unix_socket,
                https_only: self.https_only,
                referer: self.referer,
                no_connection_reuse: self.no_connection_reuse,
                tcp_fast_open: self.tcp_fast_open,
                accept_encoding_header: self.accept_encoding.header_value(),
                accept_encoding: self.accept_encoding,
                default_headers: Arc::new(self.default_headers),
                retry: self.retry,
                cookie_jar: self.cookie_jar,
                proxy: self.proxy,
                proxy_chain: self.proxy_chain,
                resolver: {
                    if let Some(overrides) = self.static_resolves {
                        let fallback = self.resolver.or_else(|| Self::default_local_resolver());
                        let mut sr = crate::runtime::StaticResolver::new(fallback);
                        for (host, addrs) in overrides {
                            sr.add(host, addrs);
                        }
                        Some(Arc::new(sr) as Arc<dyn Resolve>)
                    } else {
                        self.resolver.or_else(|| Self::default_local_resolver())
                    }
                },
                auto_tune: self.auto_tune,
                http2: self.http2,
                netrc: self.netrc,
                rate_limiter: self.rate_limiter,
                bandwidth_limiter: self.bandwidth_limiter,
                digest_auth: self.digest_auth,
                message_signature: self.message_signature,
                automatic_content_digest: self.automatic_content_digest,
                cache: self.cache,
                hsts: self.hsts,
                h2c_probe_cache: self
                    .h2c_probe_ttl
                    .map(crate::h2c_probe::H2cProbeCache::with_ttl)
                    .unwrap_or_else(crate::h2c_probe::H2cProbeCache::new),
                connection_coalescing: self.connection_coalescing,
                sensitive_headers: self.sensitive_headers,
                #[cfg(feature = "rustls")]
                tls,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                h3_endpoint: None,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                prefer_h3: false,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                alt_svc_cache: crate::alt_svc::AltSvcCache::new(),
            },
            connector: self.connector,
            observer: std::rc::Rc::new(self.observer),
            #[cfg(feature = "tower")]
            tower_connector_local: self.tower_connector_local,
            _phantom: PhantomData,
        })
    }
}
