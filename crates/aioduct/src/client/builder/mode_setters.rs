#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use crate::message_signatures::{
    AutomaticMessageSignature, MessageSignatureAsyncSigner, MessageSignatureConfig,
    MessageSignatureLocalAsyncSigner,
};
use crate::mode::{LocalMode, SendMode};
#[cfg(feature = "tower")]
use crate::runtime::{ConnectorLocal, ConnectorSend, RuntimeLocal, RuntimePoll};

use super::HttpEngineBuilder;

// ── SendMode (RuntimePoll + ConnectorSend) ───────────────────────────────────

impl<R, C, O> HttpEngineBuilder<R, C, O, SendMode> {
    #[cfg(unix)]
    /// Route all requests through a Unix domain socket (e.g. Docker socket).
    ///
    /// The URI host is still sent in the `Host` header, while the TCP
    /// connection is replaced by a connection to the given socket path.
    /// Available only on [`SendMode`] clients (`tokio`, `smol`).
    pub fn unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.inner.unix_socket = Some(path.into());
        self
    }

    /// Enable or disable HTTP/2 and HTTP/3 connection coalescing (default: enabled).
    ///
    /// A direct [`SendMode`] connection can serve another HTTPS origin after
    /// its peer certificate chain validates for that origin and its remote
    /// address matches DNS. HTTP/3 also checks the selected alternative service.
    /// A coalesced 421 excludes the rejected origin on that connection.
    pub fn connection_coalescing(mut self, enabled: bool) -> Self {
        self.inner.connection_coalescing = enabled;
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
        config: MessageSignatureConfig,
        signer: impl MessageSignatureAsyncSigner,
    ) -> Self {
        self.inner.message_signature = Some(AutomaticMessageSignature::new_async_send(
            config,
            Arc::new(signer),
        ));
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Enable or disable HTTP/3 as the default for direct HTTPS requests.
    ///
    /// Explicit HTTP/1.x and HTTP/2 requests still use TCP. The `upgrade()`
    /// helper selects HTTP/1.1. HTTP/3 uses the builder's configured TLS
    /// settings (defaulting to WebPKI roots, or custom TLS modifiers /
    /// `.tls(...)`) when [`build`](Self::build) runs.
    ///
    /// Per RFC 9114 §3.2, HTTP/3 requests targeting a domain name require TLS
    /// Server Name Indication (SNI); when SNI is disabled via
    /// [`tls_sni`](Self::tls_sni) or a custom [`RustlsConnector`](crate::tls::RustlsConnector),
    /// domain-name HTTP/3 requests fail closed before dialing with
    /// [`AioductError::InvalidConfig`](crate::error::AioductError::InvalidConfig)
    /// (`field: "tls_sni"`), while IP-literal HTTP/3 requests remain allowed.
    pub fn http3(mut self, enable: bool) -> Self {
        if enable {
            self.inner.h3_enabled = true;
            self.inner.prefer_h3 = true;
        } else {
            self.inner.h3_enabled = false;
            self.inner.alt_svc_h3_enabled = false;
            self.inner.prefer_h3 = false;
        }
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Enable automatic HTTP/3 upgrade via `Alt-Svc` headers (RFC 7838).
    ///
    /// HTTP/3 uses the builder's configured TLS settings (defaulting to WebPKI
    /// roots, or custom TLS modifiers / `.tls(...)`) when
    /// [`build`](Self::build) runs.
    ///
    /// Per RFC 7838 §2.3, TLS-based alternative services require TLS SNI;
    /// combining `.alt_svc_h3(true)` with disabled SNI causes
    /// [`build`](Self::build) to fail with
    /// [`AioductError::InvalidConfig`](crate::error::AioductError::InvalidConfig)
    /// (`field: "tls_sni"`).
    pub fn alt_svc_h3(mut self, enable: bool) -> Self {
        self.inner.alt_svc_h3_enabled = enable;
        if enable {
            self.inner.h3_enabled = true;
        } else if !self.inner.prefer_h3 {
            self.inner.h3_enabled = false;
        }
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Request HTTP/3 0-RTT (early data) for repeat connections.
    ///
    /// HTTP/3 0-RTT is not currently supported. Setting `enable` to `true`
    /// causes [`build`](Self::build) to return
    /// [`AioductError::Unsupported`](crate::error::AioductError::Unsupported). Aioduct must
    /// retain and validate the peer's remembered HTTP/3 settings and handle
    /// early-data rejection before it can safely send 0-RTT requests.
    pub fn h3_zero_rtt(mut self, enable: bool) -> Self {
        self.inner.h3_zero_rtt = enable;
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure HTTP/3 (QUIC) transport parameters such as flow-control windows,
    /// keep-alive interval, idle timeout, MTU settings, and `max_field_section_size`.
    ///
    /// Invalid values are validated when [`build`](Self::build) is called,
    /// returning [`crate::error::AioductError::InvalidConfig`] or
    /// [`crate::error::AioductError::ZeroLimit`].
    pub fn http3_config(mut self, config: crate::http3::Http3Config) -> Self {
        self.inner.h3_config = Some(config);
        self
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    /// Configure a custom UDP socket factory for HTTP/3 QUIC endpoints.
    ///
    /// When set, aioduct delegates both shared and exclusive QUIC socket
    /// creation to `factory` instead of binding OS UDP sockets directly.
    /// On Linux, combining a custom factory with `.interface(...)` while
    /// HTTP/3 is enabled fails [`build`](Self::build) with
    /// [`crate::error::AioductError::Unsupported`] because custom factories
    /// cannot enforce `SO_BINDTODEVICE`.
    pub fn h3_udp_socket_factory(mut self, factory: Arc<dyn crate::H3UdpSocketFactory>) -> Self {
        self.inner.h3_udp_socket_factory = Some(factory);
        self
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
        self.inner.tower_connector = Some(crate::connector::TowerConnectorSendSlot::new(
            crate::connector::apply_layer_send::<R, _, _>(self.inner.connector.clone(), layer),
        ));
        self
    }
}

// ── LocalMode (RuntimeLocal + ConnectorLocal) ────────────────────────────────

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
        config: MessageSignatureConfig,
        signer: impl MessageSignatureLocalAsyncSigner,
    ) -> Self {
        self.inner.message_signature = Some(AutomaticMessageSignature::new_async_local(
            config,
            Arc::new(signer),
        ));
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
        self.inner.tower_connector = Some(crate::connector::TowerConnectorLocalSlot::new(
            crate::connector::apply_layer_local::<R, _, _>(self.inner.connector.clone(), layer),
        ));
        self
    }
}
