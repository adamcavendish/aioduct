use std::marker::PhantomData;
use std::sync::Arc;

use crate::mode::LocalMode;
use crate::pool::ConnectionPool;
use crate::runtime::{ConnectorLocal, EndpointPlan, RuntimeLocal};

use super::builder::HttpEngineBuilder;
use super::discovery::Discovery;
use super::{HttpEngine, HttpEngineCore, precompute_default_headers};

impl<R, C, O> HttpEngineBuilder<R, C, O, LocalMode> {
    /// Enable async automatic RFC 9421 request signing for [`LocalMode`] requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// automatic `Content-Digest`, and digest-auth retry headers
    /// have finalized each request attempt. It receives an owned signature base,
    /// so request and header borrows do not cross the signer await boundary.
    ///
    /// The returned signing future does not need to be [`Send`].
    pub fn message_signature_async(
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
}

#[cfg(feature = "tower")]
impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O> HttpEngineBuilder<R, C, O, LocalMode> {
    /// Wrap the TCP connector with a tower `Layer`.
    ///
    /// The layer wraps the default runtime connector, which connects to a
    /// resolved `SocketAddr`. It runs once per direct TCP candidate, including
    /// Happy Eyeballs and locally bound dials. Proxy hops bypass this layer.
    pub fn connector_layer<L>(mut self, layer: L) -> Self
    where
        L: tower_layer::Layer<crate::connector::ConnectorService<R, C, LocalMode>>,
        L::Service: tower_service::Service<
                crate::connector::ConnectInfo,
                Response = C::Stream,
                Error = std::io::Error,
            > + Clone
            + 'static,
    {
        self.tower_connector = Some(crate::connector::TowerConnectorLocalSlot::new(
            crate::connector::apply_layer_local::<R, _, _>(self.connector.clone(), layer),
        ));
        self
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: crate::observer::Observer>
    HttpEngineBuilder<R, C, O, LocalMode>
{
    pub(crate) fn build_local_inner(
        mut self,
    ) -> Result<HttpEngine<R, C, O, LocalMode>, crate::error::AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }

        let resolver = self.build_resolver()?;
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
        .with_clock(R::now)
        .with_max_active_streams_per_connection(exchange_limit)
        .with_max_active_per_host(self.pool_max_connections_per_key)
        .with_tcp_wait(
            self.pool_wait_timeout,
            self.pool_http2_expand_to,
            self.pool_max_waiters,
            ConnectionPool::ensure_reaper_local::<R>,
        )?;

        #[cfg(feature = "rustls")]
        let tls = self.build_tls()?;

        let accept_encoding_header = self.accept_encoding.header_value();
        let (default_headers, default_headers_with_accept_encoding, default_headers_has_framing) =
            precompute_default_headers(self.default_headers, accept_encoding_header.as_ref());

        let discovery = self
            .client_side_load_balancing
            .map(|config| {
                Discovery::new::<R>(config, |plan: EndpointPlan| {
                    Box::pin(plan.drive::<R>()) as crate::runtime::LocalEndpointAnswers
                })
            })
            .map(Arc::new);

        let has_discovery = discovery.is_some();

        Ok(HttpEngine {
            discovery,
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
                unix_socket: None,
                https_only: self.https_only,
                referer: self.referer,
                no_connection_reuse: self.no_connection_reuse,
                tcp_fast_open: self.tcp_fast_open,
                accept_encoding_header,
                accept_encoding: self.accept_encoding,
                default_headers,
                default_headers_with_accept_encoding,
                default_headers_has_framing,
                retry: self.retry,
                cookie_jar: self.cookie_jar,
                proxy: self.proxy,
                proxy_chain: self.proxy_chain,
                client_side_load_balancing: has_discovery,
                resolver,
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
                connection_coalescing: false,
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
            tower_connector: self.tower_connector,
            _phantom: PhantomData,
        })
    }
}
