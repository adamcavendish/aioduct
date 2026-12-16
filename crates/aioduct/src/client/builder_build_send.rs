use std::marker::PhantomData;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use crate::mode::SendMode;
use crate::pool::ConnectionPool;
use crate::runtime::{ConnectorSend, EndpointPlan, RuntimePoll};

use super::builder::HttpEngineBuilder;
use super::discovery::Discovery;
use super::{HttpEngine, HttpEngineCore, precompute_default_headers};

// ── SendMode-only capabilities (unix socket, coalescing, tower, h3, async signing) ─

impl<R, C, O> HttpEngineBuilder<R, C, O, SendMode> {
    #[cfg(unix)]
    /// Route all requests through a Unix domain socket (e.g. Docker socket).
    ///
    /// The URI host is still sent in the `Host` header, while the TCP
    /// connection is replaced by a connection to the given socket path.
    /// Available only on [`SendMode`] clients (`tokio`, `smol`).
    pub fn unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.unix_socket = Some(path.into());
        self
    }

    /// Enable or disable HTTP/2 and HTTP/3 connection coalescing (default: enabled).
    ///
    /// A direct [`SendMode`] connection can serve another HTTPS origin after
    /// its peer certificate chain validates for that origin and its remote
    /// address matches DNS. HTTP/3 also checks the selected alternative service.
    /// A coalesced 421 excludes the rejected origin on that connection.
    pub fn connection_coalescing(mut self, enabled: bool) -> Self {
        self.connection_coalescing = enabled;
        self
    }

    /// Enable async automatic RFC 9421 request signing for [`SendMode`] requests.
    ///
    /// The signer runs after default headers, cookies, cache validators,
    /// automatic `Content-Digest`, and digest-auth retry headers
    /// have finalized each request attempt. It receives an owned signature base,
    /// so request and header borrows do not cross the signer await boundary.
    ///
    /// The returned signing future must be [`Send`].
    pub fn message_signature_async(
        mut self,
        config: crate::message_signatures::MessageSignatureConfig,
        signer: impl crate::message_signatures::MessageSignatureAsyncSigner,
    ) -> Self {
        self.message_signature = Some(
            crate::message_signatures::AutomaticMessageSignature::new_async_send(
                config,
                Arc::new(signer),
            ),
        );
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Enable or disable HTTP/3 for all HTTPS requests.
    pub fn http3(mut self, enable: bool) -> Result<Self, crate::error::AioductError> {
        if enable {
            self.enable_h3()?;
            self.prefer_h3 = true;
        } else {
            self.h3_enabled = false;
            self.prefer_h3 = false;
        }
        Ok(self)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Enable automatic HTTP/3 upgrade via Alt-Svc headers.
    pub fn alt_svc_h3(mut self, enable: bool) -> Result<Self, crate::error::AioductError> {
        if enable {
            self.enable_h3()?;
        } else if !self.prefer_h3 {
            self.h3_enabled = false;
        }
        Ok(self)
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Request HTTP/3 0-RTT (early data) for repeat connections.
    ///
    /// HTTP/3 0-RTT is not currently supported. Setting `enable` to `true`
    /// causes [`build`](Self::build) to return
    /// [`AioductError::Unsupported`](crate::error::AioductError::Unsupported). Aioduct must
    /// retain and validate the peer's HTTP/3 settings before it can safely send
    /// early data, and the upstream `h3` API does not currently expose the
    /// required rejection handling.
    pub fn h3_zero_rtt(mut self, enable: bool) -> Self {
        self.h3_zero_rtt = enable;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure HTTP/3 (QUIC) transport parameters such as flow-control windows,
    /// keep-alive interval, idle timeout, and MTU settings.
    pub fn http3_config(mut self, config: crate::http3::Http3Config) -> Self {
        self.h3_config = Some(config);
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure a custom UDP socket factory for HTTP/3 QUIC endpoints.
    ///
    /// When set, aioduct delegates both shared and exclusive QUIC socket
    /// creation to `factory` instead of binding OS UDP sockets directly.
    pub fn h3_udp_socket_factory(
        mut self,
        factory: Arc<dyn crate::h3_transport::H3UdpSocketFactory>,
    ) -> Self {
        self.h3_udp_socket_factory = Some(factory);
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn enable_h3(&mut self) -> Result<(), crate::error::AioductError> {
        if self.tls.is_none() {
            return Err(crate::error::AioductError::Other(
                "HTTP/3 requires a TLS connector — call .tls() before enabling HTTP/3".into(),
            ));
        }
        self.h3_enabled = true;
        Ok(())
    }
}

#[cfg(feature = "tower")]
impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineBuilder<R, C, O, SendMode> {
    /// Wrap the TCP connector with a tower `Layer`.
    ///
    /// The layer wraps the default runtime connector, which connects to a
    /// resolved `SocketAddr`. It runs once per direct TCP candidate, including
    /// Happy Eyeballs and locally bound dials. Proxy hops bypass this layer.
    pub fn connector_layer<L>(mut self, layer: L) -> Self
    where
        L: tower_layer::Layer<crate::connector::ConnectorService<R, C, SendMode>>,
        L::Service: tower_service::Service<
                crate::connector::ConnectInfo,
                Response = C::Stream,
                Error = std::io::Error,
            > + Send
            + Sync
            + Clone
            + 'static,
        <L::Service as tower_service::Service<crate::connector::ConnectInfo>>::Future:
            Send + 'static,
    {
        self.tower_connector = Some(crate::connector::TowerConnectorSendSlot::new(
            crate::connector::apply_layer_send::<R, _, _>(self.connector.clone(), layer),
        ));
        self
    }
}

impl<R: RuntimePoll, C: ConnectorSend, O> HttpEngineBuilder<R, C, O, SendMode>
where
    O: crate::observer::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    pub(crate) fn build_send_inner(
        mut self,
    ) -> Result<HttpEngine<R, C, O, SendMode>, crate::error::AioductError> {
        if let Some(error) = self.builder_error.take() {
            return Err(error.into_error());
        }
        #[cfg(all(feature = "http3", feature = "rustls"))]
        if self.h3_zero_rtt {
            return Err(crate::error::AioductError::Unsupported(
                "HTTP/3 0-RTT is not supported: peer settings and early-data rejection cannot yet be validated"
                    .to_owned(),
            ));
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
            ConnectionPool::ensure_reaper::<R>,
        )?;

        #[cfg(feature = "rustls")]
        let tls = self.build_tls()?;
        let self_ = self;

        #[cfg(all(feature = "http3", feature = "rustls"))]
        let h3_endpoint = if self_.h3_enabled {
            let tls = tls
                .as_ref()
                .ok_or_else(|| crate::error::AioductError::Other("HTTP/3 requires TLS".into()))?;
            Some(crate::h3_transport::Endpoints::new_with(
                tls.config().clone(),
                self_.local_address,
                self_.pool_max_connections_per_key.is_some(),
                self_.h3_config.as_ref(),
                self_.h3_udp_socket_factory,
            )?)
        } else {
            None
        };

        let accept_encoding_header = self_.accept_encoding.header_value();
        let (default_headers, default_headers_with_accept_encoding, default_headers_has_framing) =
            precompute_default_headers(self_.default_headers, accept_encoding_header.as_ref());

        Ok(HttpEngine {
            core: HttpEngineCore {
                pool,
                base_url: self_.base_url,
                address_family: self_.address_family,
                redirect_policy: self_.redirect_policy,
                timeout: self_.timeout,
                connect_timeout: self_.connect_timeout,
                read_timeout: self_.read_timeout,
                write_timeout: self_.write_timeout,
                tcp_keepalive: self_.tcp_keepalive,
                tcp_keepalive_interval: self_.tcp_keepalive_interval,
                tcp_keepalive_retries: self_.tcp_keepalive_retries,
                local_address: self_.local_address,
                #[cfg(target_os = "linux")]
                interface: self_.interface,
                #[cfg(unix)]
                unix_socket: self_.unix_socket,
                https_only: self_.https_only,
                referer: self_.referer,
                no_connection_reuse: self_.no_connection_reuse,
                tcp_fast_open: self_.tcp_fast_open,
                accept_encoding_header,
                accept_encoding: self_.accept_encoding,
                default_headers,
                default_headers_with_accept_encoding,
                default_headers_has_framing,
                retry: self_.retry,
                cookie_jar: self_.cookie_jar,
                proxy: self_.proxy,
                proxy_chain: self_.proxy_chain,
                client_side_load_balancing: self_.client_side_load_balancing.is_some(),
                resolver,
                auto_tune: self_.auto_tune,
                http2: self_.http2,
                netrc: self_.netrc,
                rate_limiter: self_.rate_limiter,
                bandwidth_limiter: self_.bandwidth_limiter,
                digest_auth: self_.digest_auth,
                message_signature: self_.message_signature,
                automatic_content_digest: self_.automatic_content_digest,
                cache: self_.cache,
                hsts: self_.hsts,
                h2c_probe_cache: self_
                    .h2c_probe_ttl
                    .map(crate::h2c_probe::H2cProbeCache::with_ttl)
                    .unwrap_or_else(crate::h2c_probe::H2cProbeCache::new),
                connection_coalescing: self_.connection_coalescing,
                sensitive_headers: self_.sensitive_headers,
                #[cfg(feature = "rustls")]
                tls,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                h3_endpoint,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                prefer_h3: self_.prefer_h3,
                #[cfg(all(feature = "http3", feature = "rustls"))]
                alt_svc_cache: crate::alt_svc::AltSvcCache::new(),
            },
            discovery: self_
                .client_side_load_balancing
                .map(|config| {
                    Discovery::new::<R>(config, |plan: EndpointPlan| {
                        Box::pin(plan.drive::<R>()) as crate::runtime::EndpointAnswers
                    })
                })
                .map(Arc::new),
            h1_returns: Default::default(),
            connector: self_.connector,
            observer: std::sync::Arc::new(self_.observer),
            #[cfg(feature = "tower")]
            tower_connector: self_.tower_connector,
            _phantom: PhantomData,
        })
    }
}
