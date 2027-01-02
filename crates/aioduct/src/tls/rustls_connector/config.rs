use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::CertificateDer;

use super::stream::{TlsStream, poll_flush_retry, read_tls, write_tls};
use super::verifier::{NoHostnameVerifier, NoVerifier};
use crate::tls::{Certificate, Identity, TlsConnect, crypto_provider};

const MAX_ALPN_PROTOCOL_LEN: usize = u8::MAX as usize;
const MAX_ALPN_LIST_ENCODED_LEN: usize = u16::MAX as usize;

//= references/rfc/rfc7301.txt#section-3.1
//# The "extension_data" field of the
//# ("application_layer_protocol_negotiation(16)") extension SHALL
//# contain a "ProtocolNameList" value.
//#
//# opaque ProtocolName<1..2^8-1>;
//#
//# struct {
//#     ProtocolName protocol_name_list<2..2^16-1>
//# } ProtocolNameList;
//
//= references/rfc/rfc7301.txt#section-3.1
//# "ProtocolNameList" contains the list of protocols advertised by the
//# client, in descending order of preference.  Protocols are named by
//# IANA-registered, opaque, non-empty byte strings, as described further
//# in Section 6 ("IANA Considerations") of this document.  Empty strings
//# MUST NOT be included and byte strings MUST NOT be truncated.
pub(super) fn validate_alpn_protocols(protocols: &[Vec<u8>]) -> io::Result<()> {
    let mut encoded_len = 0usize;
    for proto in protocols {
        if proto.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol name must not be empty",
            ));
        }
        if proto.len() > MAX_ALPN_PROTOCOL_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol name exceeds 255-byte RFC 7301 limit",
            ));
        }
        encoded_len = encoded_len.checked_add(1 + proto.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol_name_list exceeds 65535-byte RFC 7301 limit",
            )
        })?;
        if encoded_len > MAX_ALPN_LIST_ENCODED_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ALPN protocol_name_list exceeds 65535-byte RFC 7301 limit",
            ));
        }
    }
    Ok(())
}

/// TLS connector backed by rustls.
#[derive(Clone)]
pub struct RustlsConnector {
    pub(super) config: Arc<rustls::ClientConfig>,
    coalescing_verifier: Option<Arc<WebPkiServerVerifier>>,
}

impl RustlsConnector {
    //= references/rfc/rfc7301.txt#section-3.1
    //# A new extension type ("application_layer_protocol_negotiation(16)")
    //# is defined and MAY be included by the client in its "ClientHello"
    //# message.
    //
    //= references/rfc/rfc7301.txt#section-3.1
    //# "ProtocolNameList" contains the list of protocols advertised by the
    //# client, in descending order of preference.  Protocols are named by
    //# IANA-registered, opaque, non-empty byte strings, as described further
    //# in Section 6 ("IANA Considerations") of this document.  Empty strings
    //# MUST NOT be included and byte strings MUST NOT be truncated.
    //
    //= references/rfc/rfc7301.txt#section-6
    //# Protocol:  HTTP/1.1
    //# Identification Sequence:
    //#    0x68 0x74 0x74 0x70 0x2f 0x31 0x2e 0x31 ("http/1.1")
    //# Reference:  [RFC7230]
    const DEFAULT_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

    /// Create a connector from a rustls client config.
    ///
    /// Connections use exact-origin pooling. The verifier in a caller-supplied
    /// config is opaque, so aioduct cannot authenticate a second origin on it.
    pub fn new(config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            config,
            coalescing_verifier: None,
        }
    }

    pub(super) fn set_default_alpn(config: &mut rustls::ClientConfig) {
        if config.alpn_protocols.is_empty() {
            config.alpn_protocols = Self::DEFAULT_ALPN.iter().map(|p| p.to_vec()).collect();
        }
    }

    /// Get a reference to the underlying rustls config.
    pub fn config(&self) -> &Arc<rustls::ClientConfig> {
        &self.config
    }

    /// Get a mutable reference to the underlying rustls config (clones if shared).
    ///
    /// Calling this switches the connector to exact-origin pooling because the
    /// verifier may be replaced through the returned reference. When the
    /// underlying [`rustls::ClientConfig`] is shared with any other strong or
    /// weak owner, the forked copy disables TLS session resumption and clears
    /// `enable_early_data` so it cannot reuse or evict tickets cached by the
    /// original connector; callers that want a fresh resumption cache on the
    /// forked copy may assign `rustls::client::Resumption::default()` (or a
    /// custom store via [`rustls::client::Resumption::store`]) on the returned
    /// reference.
    pub fn config_mut(&mut self) -> &mut rustls::ClientConfig {
        self.coalescing_verifier = None;
        if Arc::get_mut(&mut self.config).is_none() {
            let mut cloned = self.config.as_ref().clone();
            cloned.enable_early_data = false;
            cloned.resumption = rustls::client::Resumption::disabled();
            self.config = Arc::new(cloned);
        }
        Arc::make_mut(&mut self.config)
    }

    /// Return a connector with the given ALPN protocol list while preserving
    /// verifier, client identity, SNI, and session resumption settings for the
    /// same origin engine (RFC 7301 §3.1).
    pub(crate) fn with_alpn_override(&self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        if self.config.alpn_protocols == alpn_protocols {
            return self.clone();
        }
        let mut config = self.config.as_ref().clone();
        config.alpn_protocols = alpn_protocols;
        Self {
            config: Arc::new(config),
            coalescing_verifier: self.coalescing_verifier.clone(),
        }
    }

    pub(crate) fn can_verify_coalesced(&self) -> bool {
        self.coalescing_verifier.is_some()
    }

    //= references/rfc/rfc9113.txt#section-9.1.1
    //# For "https" resources, connection reuse additionally depends on
    //# having a certificate that is valid for the host in the URI.  The
    //# certificate presented by the server MUST satisfy any checks that the
    //# client would perform when forming a new TLS connection for the host
    //# in the URI.
    //
    //= references/rfc/rfc9114.txt#section-3.3
    //# If the certificate is not acceptable with regard to the new origin
    //# for any reason, the connection MUST NOT be reused and a new
    //# connection SHOULD be established for the new origin.
    //
    //= references/rfc/rfc9110.txt#section-4.3.4
    //# In general, a client MUST verify the service identity using the
    //# verification process defined in Section 6 of [RFC6125].  The client
    //# MUST construct a reference identity from the service's host: if the
    //# host is a literal IP address (Section 4.3.5), the reference identity
    //# is an IP-ID, otherwise the host is a name and the reference identity
    //# is a DNS-ID.
    pub(crate) fn verifies_origin(&self, chain: &[CertificateDer<'_>], host: &str) -> bool {
        let (Some(verifier), Some((leaf, intermediates)), Ok(name), Some(now)) = (
            &self.coalescing_verifier,
            chain.split_first(),
            super::super::parse_server_name(host),
            self.config.time_provider.current_time(),
        ) else {
            return false;
        };
        verifier
            .verify_server_cert(leaf, intermediates, &name, &[], now)
            .is_ok()
    }

    /// Create a connector using WebPKI root certificates.
    pub fn with_webpki_roots() -> Self {
        Self::with_webpki_roots_versioned(&[&rustls::version::TLS12, &rustls::version::TLS13])
    }

    /// Create a connector using WebPKI root certificates with specific TLS versions.
    pub fn with_webpki_roots_versioned(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Self {
        let root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // SAFETY: the default crypto provider (aws-lc-rs or ring) always
        // supports TLS 1.2 and 1.3, which are the only versions callers can
        // request through the public SupportedProtocolVersion constants.
        #[allow(clippy::expect_used)]
        Self::build_configured(root_store, versions, Vec::new(), false, None)
            .expect("configured rustls provider does not support the requested TLS versions")
    }

    /// Create a connector with WebPKI roots plus additional trusted CA certificates.
    pub fn with_extra_roots(certs: &[Certificate]) -> Self {
        Self::with_extra_roots_versioned(certs, &[&rustls::version::TLS12, &rustls::version::TLS13])
    }

    /// Create a connector with extra roots and specific TLS versions.
    pub fn with_extra_roots_versioned(
        certs: &[Certificate],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Self {
        let mut root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in certs {
            // SAFETY: extra root certs are caller-provided; if they are
            // malformed the connector cannot be built meaningfully.
            #[allow(clippy::expect_used)]
            root_store
                .add(cert.der.clone())
                .expect("invalid extra root certificate");
        }
        // SAFETY: the default crypto provider always supports TLS 1.2 and 1.3.
        #[allow(clippy::expect_used)]
        Self::build_configured(root_store, versions, Vec::new(), false, None)
            .expect("configured rustls provider does not support the requested TLS versions")
    }

    /// Create a connector with WebPKI roots, extra CAs, and a client identity for mutual TLS.
    ///
    /// Connectors configured with a client identity use exact-origin pooling
    /// and do not coalesce connections across origins (RFC 9001 §4.4,
    /// RFC 9114 §3.3).
    pub fn with_identity(
        certs: &[Certificate],
        identity: Identity,
    ) -> Result<Self, crate::error::AioductError> {
        Self::with_identity_versioned(
            certs,
            identity,
            &[&rustls::version::TLS12, &rustls::version::TLS13],
        )
    }

    /// Create a connector with identity and specific TLS versions.
    ///
    /// Connectors configured with a client identity use exact-origin pooling
    /// and do not coalesce connections across origins (RFC 9001 §4.4,
    /// RFC 9114 §3.3).
    pub fn with_identity_versioned(
        certs: &[Certificate],
        identity: Identity,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<Self, crate::error::AioductError> {
        let mut root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in certs {
            root_store.add(cert.der.clone()).map_err(|error| {
                crate::error::AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                    message: error.to_string(),
                })
            })?;
        }
        Self::build_configured(
            root_store,
            versions,
            Vec::new(),
            false,
            Some((identity.certs, identity.key)),
        )
    }

    /// Create a connector using the system's native root certificates.
    #[cfg(feature = "rustls-native-roots")]
    pub fn with_native_roots() -> Self {
        Self::with_native_roots_versioned(&[&rustls::version::TLS12, &rustls::version::TLS13])
    }

    /// Create a connector using native roots with specific TLS versions.
    #[cfg(feature = "rustls-native-roots")]
    pub fn with_native_roots_versioned(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Self {
        let mut root_store = rustls::RootCertStore::empty();
        let native_certs = rustls_native_certs::load_native_certs();
        // SAFETY: if the OS yields zero certs with errors, TLS cannot function
        // at all — panicking here surfaces the misconfigured system immediately.
        #[allow(clippy::panic)]
        if native_certs.certs.is_empty() && !native_certs.errors.is_empty() {
            panic!(
                "failed to load any native root certificates ({} errors)",
                native_certs.errors.len()
            );
        }
        for cert in native_certs.certs {
            let _ = root_store.add(cert);
        }
        // SAFETY: the default crypto provider always supports TLS 1.2 and 1.3.
        #[allow(clippy::expect_used)]
        Self::build_configured(root_store, versions, Vec::new(), false, None)
            .expect("configured rustls provider does not support the requested TLS versions")
    }

    /// Create a connector that accepts any server certificate (INSECURE — testing only).
    pub fn danger_accept_invalid_certs() -> Self {
        // SAFETY: the default crypto provider always supports the safe default
        // TLS versions (1.2 and 1.3).
        #[allow(clippy::expect_used)]
        let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("configured rustls provider does not support the default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        Self::set_default_alpn(&mut config);
        Self::new(Arc::new(config))
    }

    /// Build a connector with full configuration options including CRLs and hostname override.
    pub(crate) fn build_configured(
        root_store: rustls::RootCertStore,
        versions: &[&'static rustls::SupportedProtocolVersion],
        crls: Vec<rustls::pki_types::CertificateRevocationListDer<'static>>,
        skip_hostname_verification: bool,
        identity: Option<(
            Vec<rustls::pki_types::CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        )>,
    ) -> Result<Self, crate::error::AioductError> {
        let map_cfg = |error: &dyn std::fmt::Display| {
            crate::error::AioductError::Tls(crate::tls::TlsError::InvalidConfig {
                message: error.to_string(),
            })
        };
        let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(versions)
            .map_err(|error| map_cfg(&error))?;
        // An empty native trust store still permits building an exact-origin client.
        let (builder, coalescing_verifier) =
            if root_store.is_empty() && crls.is_empty() && !skip_hostname_verification {
                (builder.with_root_certificates(root_store), None)
            } else {
                let verifier = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(root_store),
                    crypto_provider(),
                )
                .with_crls(crls)
                .build()
                .map_err(|error| map_cfg(&error))?;
                if skip_hostname_verification {
                    (
                        builder
                            .dangerous()
                            .with_custom_certificate_verifier(Arc::new(NoHostnameVerifier {
                                inner: verifier,
                            })),
                        None,
                    )
                } else {
                    (
                        builder.with_webpki_verifier(verifier.clone()),
                        Some(verifier),
                    )
                }
            };
        // Cross-origin coalescing must be disabled when client authentication
        // (mTLS) is configured: a connection authenticated with a client
        // certificate must not be shared across origins, and QUIC/TLS 1.3
        // forbids post-handshake client authentication (RFC 9001 §4.4,
        // RFC 9114 §3.3).
        let has_identity = identity.is_some();
        let mut config = match identity {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .map_err(|error| map_cfg(&error))?,
            None => builder.with_no_client_auth(),
        };
        Self::set_default_alpn(&mut config);
        Ok(Self {
            config: Arc::new(config),
            coalescing_verifier: (!has_identity).then_some(coalescing_verifier).flatten(),
        })
    }

    //= references/rfc/rfc7301.txt#section-3.1
    //# Unlike many other TLS extensions, this extension does not establish
    //# properties of the session, only of the connection.  When session
    //# resumption or session tickets [RFC5077] are used, the previous
    //# contents of this extension are irrelevant, and only the values in the
    //# new handshake messages are considered.
    //
    //= references/rfc/rfc7301.txt#section-3.2
    //# The protocol identified in the
    //# "application_layer_protocol_negotiation" extension type in the
    //# ServerHello SHALL be definitive for the connection, until
    //# renegotiated.  The server SHALL NOT respond with a selected protocol
    //# and subsequently use a different protocol for application data
    //# exchange.
    //
    //= references/rfc/rfc7301.txt#section-6
    //# Protocol:  HTTP/1.1
    //# Identification Sequence:
    //#    0x68 0x74 0x74 0x70 0x2f 0x31 0x2e 0x31 ("http/1.1")
    //# Reference:  [RFC7230]
    pub(crate) fn negotiated_http_protocol(
        tls_conn: &rustls::ClientConnection,
    ) -> Result<Option<AlpnProtocol>, &[u8]> {
        match tls_conn.alpn_protocol() {
            Some(b"h2") => Ok(Some(AlpnProtocol::H2)),
            Some(b"http/1.1") => Ok(Some(AlpnProtocol::H1)),
            Some(protocol) => Err(protocol),
            None => Ok(None),
        }
    }

    /// Get a recognized HTTP ALPN protocol negotiated during the TLS handshake.
    ///
    /// Unknown selected protocols are returned as `None` for compatibility.
    /// Internal HTTP dispatch uses stricter validation and rejects them.
    pub fn negotiated_protocol(tls_conn: &rustls::ClientConnection) -> Option<AlpnProtocol> {
        Self::negotiated_http_protocol(tls_conn).ok().flatten()
    }
}

/// ALPN protocol negotiated during TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
pub enum AlpnProtocol {
    /// HTTP/1.1.
    H1,
    /// HTTP/2.
    H2,
}

pub(super) fn ensure_handshake_wants_read(wants_read: bool) -> io::Result<()> {
    if wants_read {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake stalled: neither wants_read nor wants_write",
        ))
    }
}

//= references/rfc/rfc6066.txt#section-3
//# The ServerNameList MUST NOT contain more than one name of the same
//# name_type.
//
//= references/rfc/rfc6066.txt#section-3
//# It is RECOMMENDED that clients include an extension of type
//# "server_name" in the client hello whenever they locate a server by a
//# supported name type.
//
//= references/rfc/rfc6066.txt#section-3
//# The client SHOULD
//# include the same server_name extension in the session resumption
//# request as it did in the full handshake that established the session.
fn new_client_connection_with_server_name(
    config: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
    reject_ech: bool,
) -> io::Result<rustls::ClientConnection> {
    validate_alpn_protocols(&config.alpn_protocols)?;
    let tls_conn = rustls::ClientConnection::new(config, server_name).map_err(io::Error::other)?;
    if reject_ech && tls_conn.ech_status() != rustls::client::EchStatus::NotOffered {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTPS proxy TLS cannot inherit an ECH-enabled origin configuration",
        ));
    }
    Ok(tls_conn)
}

fn new_client_connection(
    config: Arc<rustls::ClientConfig>,
    server_name: &str,
    reject_ech: bool,
) -> io::Result<rustls::ClientConnection> {
    let dns_name = super::super::parse_server_name(server_name)?;
    new_client_connection_with_server_name(config, dns_name, reject_ech)
}

async fn connect_stream_with_server_name<S>(
    config: Arc<rustls::ClientConfig>,
    server_name: rustls::pki_types::ServerName<'static>,
    stream: S,
    reject_ech: bool,
) -> io::Result<TlsStream<S>>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let tls_conn = new_client_connection_with_server_name(config, server_name, reject_ech)?;
    let mut tls_stream = TlsStream::new(stream, tls_conn);

    // rustls queues the ClientHello on construction. Alternate writes and
    // reads until the handshake completes, rejecting transports that report
    // no progress while ciphertext is pending.
    while tls_stream.tls.is_handshaking() {
        while tls_stream.tls.wants_write() {
            std::future::poll_fn(|cx| write_tls(&mut tls_stream.tls, &mut tls_stream.inner, cx))
                .await?;
        }
        std::future::poll_fn(|cx| poll_flush_retry(&mut tls_stream.inner, cx)).await?;
        let wants_read = tls_stream.tls.wants_read();
        ensure_handshake_wants_read(wants_read)?;
        let n = std::future::poll_fn(|cx| read_tls(&mut tls_stream.tls, &mut tls_stream.inner, cx))
            .await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS handshake: peer closed connection",
            ));
        }
        //= references/rfc/rfc7301.txt#section-3.1
        //# The "extension_data"
        //# field of the ("application_layer_protocol_negotiation(16)") extension
        //# is structured the same as described above for the client
        //# "extension_data", except that the "ProtocolNameList" MUST contain
        //# exactly one "ProtocolName".
        //
        //= references/rfc/rfc7301.txt#section-3.2
        //# In the event that the server supports no
        //# protocols that the client advertises, then the server SHALL respond
        //# with a fatal "no_application_protocol" alert.
        tls_stream
            .tls
            .process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }

    // Flush TLS 1.3 client Finished and any other trailing handshake data.
    while tls_stream.tls.wants_write() {
        std::future::poll_fn(|cx| write_tls(&mut tls_stream.tls, &mut tls_stream.inner, cx))
            .await?;
    }
    std::future::poll_fn(|cx| poll_flush_retry(&mut tls_stream.inner, cx)).await?;

    Ok(tls_stream)
}

impl<S> TlsConnect<S> for RustlsConnector
where
    S: hyper::rt::Read + hyper::rt::Write + Send + Unpin + 'static,
{
    type Stream = TlsStream<S>;

    fn connect(
        &self,
        server_name: &str,
        stream: S,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Self::Stream>> + Send + '_>> {
        let server_name = server_name.to_owned();
        Box::pin(async move { self.connect_stream(&server_name, stream).await })
    }
}

impl RustlsConnector {
    /// Perform an async TLS handshake over `stream` without requiring `S: Send`
    /// or boxing the returned future.
    ///
    /// The returned future is `Send` whenever `S: Send`, allowing both
    /// [`crate::SendMode`] and [`crate::LocalMode`] protocol drivers to share
    /// one handshake path.
    pub(crate) async fn connect_stream<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> io::Result<TlsStream<S>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin,
    {
        let dns_name = super::super::parse_server_name(server_name)?;
        connect_stream_with_server_name(Arc::clone(&self.config), dns_name, stream, false).await
    }

    /// Perform an async TLS handshake over `stream` using an explicit
    /// `rustls::ClientConfig` and a pre-validated `ServerName` without
    /// requiring `S: Send`.
    #[cfg(any(feature = "dot", feature = "doh"))]
    pub(crate) async fn connect_with_config<S>(
        config: Arc<rustls::ClientConfig>,
        server_name: rustls::pki_types::ServerName<'static>,
        stream: S,
    ) -> io::Result<TlsStream<S>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin,
    {
        connect_stream_with_server_name(config, server_name, stream, false).await
    }

    pub(crate) fn preflight_https_proxy(&self, server_name: &str) -> io::Result<()> {
        let mut config = self.config.as_ref().clone();
        // A validation-only connection must not consume a cached origin session ticket.
        config.resumption = rustls::client::Resumption::disabled();
        new_client_connection(Arc::new(config), server_name, true).map(drop)
    }

    /// Perform an HTTPS proxy TLS handshake (rejecting origin ECH configurations)
    /// over `stream` without requiring `S: Send`.
    pub(crate) async fn connect_https_proxy<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> io::Result<TlsStream<S>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin,
    {
        let dns_name = super::super::parse_server_name(server_name)?;
        connect_stream_with_server_name(Arc::clone(&self.config), dns_name, stream, true).await
    }
}
