mod error;
pub use error::TlsError;

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
mod rustls_connector;
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub use rustls_connector::{AlpnProtocol, RustlsConnector, TlsStream};

#[cfg(not(target_arch = "wasm32"))]
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::io;
#[cfg(not(target_arch = "wasm32"))]
use std::pin::Pin;

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
use crate::error::AioductError;

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn crypto_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<std::sync::Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    std::sync::Arc::clone(PROVIDER.get_or_init(|| std::sync::Arc::new(crypto_provider_value())))
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn strip_ipv6_zone(host: &str, allow_pct_encoded_prefix: bool) -> Option<&str> {
    let (addr, raw_zone) = host.split_once('%')?;
    let zone = if allow_pct_encoded_prefix {
        raw_zone.strip_prefix("25").unwrap_or(raw_zone)
    } else {
        raw_zone
    };
    if zone.is_empty()
        || zone
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'[' || b == b']')
    {
        return None;
    }
    addr.parse::<std::net::Ipv6Addr>().ok().map(|_| addr)
}

//= references/rfc/rfc6066.txt#section-3
//# "HostName" contains the fully qualified DNS hostname of the server,
//# as understood by the client.  The hostname is represented as a byte
//# string using ASCII encoding without a trailing dot.  This allows the
//# support of internationalized domain names through the use of A-labels
//# defined in [RFC5890].  DNS hostnames are case-insensitive.  The
//# algorithm to compare hostnames is described in [RFC5890], Section
//# 2.3.2.4.
//
//= references/rfc/rfc6066.txt#section-3
//# Literal IPv4 and IPv6 addresses are not permitted in "HostName".
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn server_name_host(host: &str) -> &str {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return inner;
        }
        if let Some(addr) = strip_ipv6_zone(inner, true) {
            return addr;
        }
        return host;
    }

    if let Some(addr) = strip_ipv6_zone(host, false) {
        return addr;
    }

    if let Some(stripped) = host.strip_suffix('.')
        && !stripped.is_empty()
        && !stripped.ends_with('.')
        && !stripped.starts_with('[')
        && stripped.parse::<std::net::IpAddr>().is_err()
        && host.parse::<std::net::IpAddr>().is_err()
        && strip_ipv6_zone(stripped, false).is_none()
    {
        return stripped;
    }

    host
}

//= references/rfc/rfc6066.txt#section-3
//# "HostName" contains the fully qualified DNS hostname of the server,
//# as understood by the client.  The hostname is represented as a byte
//# string using ASCII encoding without a trailing dot.  This allows the
//# support of internationalized domain names through the use of A-labels
//# defined in [RFC5890].  DNS hostnames are case-insensitive.  The
//# algorithm to compare hostnames is described in [RFC5890], Section
//# 2.3.2.4.
//
//= references/rfc/rfc6066.txt#section-3
//# Literal IPv4 and IPv6 addresses are not permitted in "HostName".
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn parse_server_name(host: &str) -> io::Result<rustls::pki_types::ServerName<'static>> {
    use rustls::pki_types::ServerName;

    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TLS server name",
        ));
    }

    let normalized = server_name_host(host);
    if normalized.is_ascii() {
        return match ServerName::try_from(normalized)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
        {
            ServerName::DnsName(dns) => Ok(ServerName::DnsName(dns.to_lowercase_owned())),
            other => Ok(other.to_owned()),
        };
    }

    if normalized.starts_with('[') || normalized.ends_with("..") || normalized.contains('%') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TLS server name",
        ));
    }

    let ascii = match url::Host::parse(normalized) {
        Ok(url::Host::Domain(domain)) => domain,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid internationalized TLS server name",
            ));
        }
    };

    let candidate = if let Some(stripped) = ascii.strip_suffix('.') {
        if stripped.is_empty()
            || stripped.ends_with('.')
            || stripped.parse::<std::net::IpAddr>().is_ok()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid internationalized TLS server name",
            ));
        }
        stripped
    } else {
        ascii.as_str()
    };

    match ServerName::try_from(candidate)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
    {
        ServerName::DnsName(dns) => Ok(ServerName::DnsName(dns.to_lowercase_owned())),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid internationalized TLS server name",
        )),
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn crypto_provider_value() -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "rustls-aws-lc-rs")]
    {
        rustls::crypto::aws_lc_rs::default_provider()
    }

    #[cfg(all(not(feature = "rustls-aws-lc-rs"), feature = "rustls-ring"))]
    #[allow(
        deprecated,
        reason = "rustls-ring explicitly selects the ring provider"
    )]
    {
        rustls::crypto::ring::default_provider()
    }

    #[cfg(not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
    {
        unreachable!(
            "rustls support requires either the `rustls-ring` or `rustls-aws-lc-rs` feature"
        )
    }
}

#[cfg(all(test, feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn install_default_crypto_provider() {
    let _ = crypto_provider_value().install_default();
}

/// TLS protocol version.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
pub enum TlsVersion {
    /// TLS 1.2
    Tls1_2,
    /// TLS 1.3
    Tls1_3,
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
impl TlsVersion {
    pub(crate) fn to_rustls(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            TlsVersion::Tls1_2 => &rustls::version::TLS12,
            TlsVersion::Tls1_3 => &rustls::version::TLS13,
        }
    }

    pub(crate) fn filter_versions(
        min: Option<TlsVersion>,
        max: Option<TlsVersion>,
    ) -> Result<Vec<&'static rustls::SupportedProtocolVersion>, crate::error::AioductError> {
        let all = [TlsVersion::Tls1_2, TlsVersion::Tls1_3];
        let versions: Vec<_> = all
            .into_iter()
            .filter(|v| {
                if let Some(min) = min
                    && *v < min
                {
                    return false;
                }
                if let Some(max) = max
                    && *v > max
                {
                    return false;
                }
                true
            })
            .map(|v| v.to_rustls())
            .collect();
        if versions.is_empty() {
            return Err(TlsError::InvalidConfig {
                message: "no TLS versions match the configured min/max constraints".to_owned(),
            }
            .into());
        }
        Ok(versions)
    }
}

/// Information about the TLS connection, available after handshake.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
#[cfg_attr(feature = "json", derive(serde::Serialize, serde::Deserialize))]
pub struct TlsInfo {
    peer_certificate: Option<Vec<u8>>,
    tls_version: Option<String>,
    cipher_suite: Option<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl TlsInfo {
    /// DER-encoded peer (server) certificate, if available.
    pub fn peer_certificate(&self) -> Option<&[u8]> {
        self.peer_certificate.as_deref()
    }

    /// Negotiated TLS protocol version (e.g. "TLSv1.3").
    pub fn tls_version(&self) -> Option<&str> {
        self.tls_version.as_deref()
    }

    /// Negotiated cipher suite name (e.g. "TLS13_AES_256_GCM_SHA384").
    pub fn cipher_suite(&self) -> Option<&str> {
        self.cipher_suite.as_deref()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn for_test(tls_version: &str, cipher_suite: &str) -> Self {
        Self {
            peer_certificate: None,
            tls_version: Some(tls_version.to_owned()),
            cipher_suite: Some(cipher_suite.to_owned()),
        }
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
impl TlsInfo {
    pub(crate) fn from_rustls(conn: &rustls::ClientConnection) -> Self {
        let peer_certificate = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec());
        let tls_version = conn.protocol_version().map(|v| match v {
            rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2".to_owned(),
            rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3".to_owned(),
            other => format!("{other:?}"),
        });
        let cipher_suite = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()));
        Self {
            peer_certificate,
            tls_version,
            cipher_suite,
        }
    }

    #[cfg(feature = "http3")]
    pub(crate) fn from_quic(peer_certificate: Option<Vec<u8>>) -> Self {
        // RFC 9001 §4.1 mandates TLS 1.3 for QUIC v1 connections; `quinn-proto`'s
        // `crypto::Session` exposes peer certificates and ALPN but not the
        // negotiated cipher suite.
        Self {
            peer_certificate,
            tls_version: Some("TLSv1.3".to_owned()),
            cipher_suite: None,
        }
    }
}

//= references/rfc/rfc9110.txt#section-4.3.5
//# A reference identity of type IP-ID matches if the address is
//# identical to an iPAddress value of the subjectAltName extension of
//# the certificate.
/// Extract DNS Subject Alternative Names from a DER-encoded certificate.
#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
pub(crate) fn extract_sans_from_der(der: &[u8]) -> Box<[String]> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Box::default();
    };
    let Some(san_ext) = cert.subject_alternative_name().ok().flatten() else {
        return Box::default();
    };
    let sans: Vec<String> = san_ext
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => normalize_san_dns_name(dns),
            GeneralName::IPAddress(bytes) => match bytes.len() {
                4 => <[u8; 4]>::try_from(*bytes)
                    .ok()
                    .map(|ip| std::net::Ipv4Addr::from(ip).to_string()),
                16 => <[u8; 16]>::try_from(*bytes)
                    .ok()
                    .map(|ip| std::net::Ipv6Addr::from(ip).to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    sans.into_boxed_slice()
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn normalize_san_dns_name(dns: &str) -> Option<String> {
    if dns.is_empty()
        || !dns.is_ascii()
        || dns
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let trimmed = if let Some(stripped) = dns.strip_suffix('.') {
        if stripped.is_empty() || stripped.ends_with('.') {
            return None;
        }
        stripped
    } else {
        dns
    };
    Some(trimmed.to_ascii_lowercase())
}

/// Async TLS handshake abstraction.
#[cfg(not(target_arch = "wasm32"))]
pub trait TlsConnect<S>: Send + Sync + 'static {
    /// The TLS-wrapped stream type returned after handshake.
    type Stream: crate::io::PollRead + crate::io::PollWrite + Send + Unpin + 'static;

    /// Perform a TLS handshake over the given TCP stream.
    fn connect(
        &self,
        server_name: &str,
        stream: S,
    ) -> Pin<Box<dyn Future<Output = io::Result<Self::Stream>> + Send + '_>>;
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
/// A TLS certificate for use as a trusted root CA.
#[derive(Clone)]
pub struct Certificate {
    pub(crate) der: rustls::pki_types::CertificateDer<'static>,
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
impl Certificate {
    /// Create a certificate from DER-encoded bytes.
    pub fn from_der(der: Vec<u8>) -> Self {
        Self {
            der: rustls::pki_types::CertificateDer::from(der),
        }
    }

    /// Create one or more certificates from PEM-encoded bytes.
    pub fn from_pem(pem: &[u8]) -> Result<Vec<Self>, AioductError> {
        use rustls::pki_types::pem::PemObject as _;

        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pem_parse_error)?;
        Ok(certs.into_iter().map(|der| Self { der }).collect())
    }

    /// Parse a PEM-encoded CA bundle for operator configuration.
    ///
    /// Unlike [`Certificate::from_pem`], this rejects empty input, bundles
    /// without certificates, private keys, unsupported PEM sections, malformed
    /// input, and certificates rustls will not accept as trust roots.
    pub fn from_pem_bundle(pem: &[u8]) -> Result<Vec<Self>, AioductError> {
        use rustls::pki_types::pem::{PemObject as _, SectionKind};

        if pem.iter().all(u8::is_ascii_whitespace) {
            return Err(TlsError::PemEmpty.into());
        }
        validate_pem_bundle_sections(pem)?;

        let mut certs = Vec::new();
        for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(pem) {
            let (kind, der) = item.map_err(pem_parse_error)?;
            match kind {
                SectionKind::Certificate => {
                    certs.push(Self {
                        der: rustls::pki_types::CertificateDer::from(der),
                    });
                }
                SectionKind::RsaPrivateKey
                | SectionKind::PrivateKey
                | SectionKind::EcPrivateKey => {
                    return Err(TlsError::PemPrivateKey.into());
                }
                SectionKind::PublicKey => {
                    return Err(TlsError::PemUnsupportedSection("PUBLIC KEY").into());
                }
                SectionKind::Crl => {
                    return Err(TlsError::PemUnsupportedSection("X509 CRL").into());
                }
                SectionKind::Csr => {
                    return Err(TlsError::PemUnsupportedSection("CERTIFICATE REQUEST").into());
                }
                _ => {
                    return Err(TlsError::PemUnsupportedSection("unknown").into());
                }
            }
        }

        if certs.is_empty() {
            return Err(TlsError::PemNoCertificates.into());
        }

        let mut roots = rustls::RootCertStore::empty();
        for cert in &certs {
            roots
                .add(cert.der.clone())
                .map_err(|error| TlsError::PemInvalidCertificate {
                    message: error.to_string(),
                })?;
        }

        Ok(certs)
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn pem_parse_error(error: rustls::pki_types::pem::Error) -> AioductError {
    TlsError::from_pem_error(&error).into()
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn validate_pem_bundle_sections(pem: &[u8]) -> Result<(), TlsError> {
    let mut rest = pem;
    loop {
        rest = trim_ascii(rest);
        if rest.is_empty() {
            return Ok(());
        }

        let Some(after_begin) = rest.strip_prefix(b"-----BEGIN ") else {
            return Err(TlsError::PemUnsupportedSection("unknown"));
        };
        let Some(label_end) = find_subslice(after_begin, b"-----") else {
            return Err(malformed_pem_bundle("missing PEM begin marker terminator"));
        };
        let label = &after_begin[..label_end];
        validate_pem_bundle_label(label)?;

        let content = &after_begin[label_end + b"-----".len()..];
        let mut end_marker = b"-----END ".to_vec();
        end_marker.extend_from_slice(label);
        end_marker.extend_from_slice(b"-----");
        let Some(end_start) = find_subslice(content, &end_marker) else {
            return Err(malformed_pem_bundle("missing PEM end marker"));
        };
        rest = &content[end_start + end_marker.len()..];
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn validate_pem_bundle_label(label: &[u8]) -> Result<(), TlsError> {
    match label {
        b"CERTIFICATE" => Ok(()),
        b"PUBLIC KEY" => Err(TlsError::PemUnsupportedSection("PUBLIC KEY")),
        b"X509 CRL" => Err(TlsError::PemUnsupportedSection("X509 CRL")),
        b"CERTIFICATE REQUEST" => Err(TlsError::PemUnsupportedSection("CERTIFICATE REQUEST")),
        label if contains_ascii(label, b"PRIVATE KEY") => Err(TlsError::PemPrivateKey),
        _ => Err(TlsError::PemUnsupportedSection("unknown")),
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn malformed_pem_bundle(message: &'static str) -> TlsError {
    TlsError::PemMalformed {
        kind: io::ErrorKind::InvalidData,
        message: message.to_owned(),
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first()
        && first.is_ascii_whitespace()
    {
        bytes = rest;
    }
    while let Some((last, rest)) = bytes.split_last()
        && last.is_ascii_whitespace()
    {
        bytes = rest;
    }
    bytes
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
/// A client identity (certificate + private key) for mutual TLS.
#[derive(Debug)]
pub struct Identity {
    pub(crate) certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    pub(crate) key: rustls::pki_types::PrivateKeyDer<'static>,
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
impl Identity {
    /// Create an identity from PEM-encoded certificate chain and private key.
    pub fn from_pem(pem: &[u8]) -> Result<Self, AioductError> {
        use rustls::pki_types::pem::{self, PemObject as _};

        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pem_parse_error)?;
        if certs.is_empty() {
            return Err(TlsError::PemMalformed {
                kind: io::ErrorKind::InvalidData,
                message: "no certificate found in PEM".to_owned(),
            }
            .into());
        }
        let key = match rustls::pki_types::PrivateKeyDer::from_pem_slice(pem) {
            Ok(key) => key,
            Err(pem::Error::NoItemsFound) => {
                return Err(TlsError::PemMalformed {
                    kind: io::ErrorKind::InvalidData,
                    message: "no private key found in PEM".to_owned(),
                }
                .into());
            }
            Err(err) => return Err(pem_parse_error(err)),
        };
        Ok(Self { certs, key })
    }
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
/// A certificate revocation list (CRL) for revocation checking.
#[derive(Clone)]
pub struct CertificateRevocationList {
    pub(crate) der: rustls::pki_types::CertificateRevocationListDer<'static>,
}

#[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
impl CertificateRevocationList {
    /// Create a CRL from DER-encoded bytes.
    pub fn from_der(der: Vec<u8>) -> Self {
        Self {
            der: rustls::pki_types::CertificateRevocationListDer::from(der),
        }
    }

    /// Create one or more CRLs from PEM-encoded bytes.
    pub fn from_pem(pem: &[u8]) -> Result<Vec<Self>, AioductError> {
        use rustls::pki_types::pem::PemObject as _;

        let crls = rustls::pki_types::CertificateRevocationListDer::pem_slice_iter(pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(pem_parse_error)?;
        Ok(crls.into_iter().map(|der| Self { der }).collect())
    }
}

#[cfg(all(test, feature = "rustls", not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn install_crypto() {
        install_default_crypto_provider();
    }

    #[test]
    fn filter_versions_tls12_only() {
        let versions = TlsVersion::filter_versions(None, Some(TlsVersion::Tls1_2)).unwrap();
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn filter_versions_tls13_only() {
        let versions = TlsVersion::filter_versions(Some(TlsVersion::Tls1_3), None).unwrap();
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn filter_versions_both() {
        let versions = TlsVersion::filter_versions(None, None).unwrap();
        assert_eq!(versions.len(), 2);
    }

    #[test]
    fn filter_versions_exact_range() {
        let versions =
            TlsVersion::filter_versions(Some(TlsVersion::Tls1_2), Some(TlsVersion::Tls1_3))
                .unwrap();
        assert_eq!(versions.len(), 2);
    }

    #[test]
    fn filter_versions_empty_returns_error() {
        let result =
            TlsVersion::filter_versions(Some(TlsVersion::Tls1_3), Some(TlsVersion::Tls1_2));
        let err = result.unwrap_err();
        assert!(matches!(
            err.tls(),
            Some(TlsError::InvalidConfig { message })
                if message.contains("no TLS versions match")
        ));
    }

    #[test]
    fn to_rustls_tls12() {
        install_crypto();
        let v = TlsVersion::Tls1_2.to_rustls();
        assert_eq!(*v, rustls::version::TLS12);
    }

    #[test]
    fn to_rustls_tls13() {
        install_crypto();
        let v = TlsVersion::Tls1_3.to_rustls();
        assert_eq!(*v, rustls::version::TLS13);
    }

    #[test]
    fn tls_version_ord() {
        assert!(TlsVersion::Tls1_2 < TlsVersion::Tls1_3);
    }

    #[test]
    fn tls_info_no_peer_cert() {
        let info = TlsInfo {
            peer_certificate: None,
            tls_version: None,
            cipher_suite: None,
        };
        assert!(info.peer_certificate().is_none());
        assert!(info.tls_version().is_none());
        assert!(info.cipher_suite().is_none());
    }

    #[test]
    fn tls_info_with_peer_cert() {
        let info = TlsInfo {
            peer_certificate: Some(vec![1, 2, 3]),
            tls_version: Some("TLSv1.3".into()),
            cipher_suite: Some("TLS13_AES_256_GCM_SHA384".into()),
        };
        assert_eq!(info.peer_certificate(), Some(&[1, 2, 3][..]));
        assert_eq!(info.tls_version(), Some("TLSv1.3"));
        assert_eq!(info.cipher_suite(), Some("TLS13_AES_256_GCM_SHA384"));
    }

    #[test]
    fn tls_info_debug() {
        let info = TlsInfo {
            peer_certificate: None,
            tls_version: None,
            cipher_suite: None,
        };
        let dbg = format!("{info:?}");
        assert!(dbg.contains("TlsInfo"));
    }

    #[test]
    fn certificate_from_der() {
        let cert = Certificate::from_der(vec![0x30, 0x00]);
        assert!(!cert.der.is_empty());
    }

    #[test]
    fn certificate_from_pem_valid() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let pem = ca.cert.pem();
        let certs = Certificate::from_pem(pem.as_bytes()).unwrap();
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn certificate_from_pem_empty() {
        let certs = Certificate::from_pem(b"").unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn certificate_from_pem_bundle_rejects_empty() {
        let error = Certificate::from_pem_bundle(b" \n\t")
            .err()
            .expect("empty bundle must fail");
        assert_eq!(error.tls(), Some(&TlsError::PemEmpty));
        assert!(!error.is_connect());
    }

    #[test]
    fn certificate_from_pem_bundle_rejects_private_key() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let mut pem = ca.cert.pem();
        pem.push_str(&ca.signing_key.serialize_pem());
        let error = Certificate::from_pem_bundle(pem.as_bytes())
            .err()
            .expect("bundle must fail");
        assert_eq!(error.tls(), Some(&TlsError::PemPrivateKey));
    }

    #[test]
    fn certificate_from_pem_bundle_rejects_unknown_section() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let mut pem = ca.cert.pem();
        pem.push_str("-----BEGIN BREAKFAST CLUB-----\nqw==\n-----END BREAKFAST CLUB-----\n");
        let error = Certificate::from_pem_bundle(pem.as_bytes())
            .err()
            .expect("private key bundle must fail");
        assert_eq!(
            error.tls(),
            Some(&TlsError::PemUnsupportedSection("unknown"))
        );
    }

    #[test]
    fn certificate_from_pem_bundle_rejects_non_pem_junk() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let pem = format!("{}\nnot a pem block\n", ca.cert.pem());
        let error = Certificate::from_pem_bundle(pem.as_bytes())
            .err()
            .expect("private key bundle must fail");
        assert_eq!(
            error.tls(),
            Some(&TlsError::PemUnsupportedSection("unknown"))
        );
    }

    #[test]
    fn certificate_from_pem_bundle_accepts_valid_ca_bundle() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let certs = Certificate::from_pem_bundle(ca.cert.pem().as_bytes()).unwrap();
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn identity_from_pem_valid() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let mut pem = ca.cert.pem();
        pem.push_str(&ca.signing_key.serialize_pem());
        let id = Identity::from_pem(pem.as_bytes()).unwrap();
        assert!(!id.certs.is_empty());
    }

    #[test]
    fn identity_from_pem_no_key_fails() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let pem = ca.cert.pem();
        let err = Identity::from_pem(pem.as_bytes()).unwrap_err();
        assert!(matches!(
            err.tls(),
            Some(TlsError::PemMalformed {
                kind: std::io::ErrorKind::InvalidData,
                ..
            })
        ));
    }

    #[test]
    fn identity_from_pem_no_cert_fails() {
        install_crypto();
        let ca = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let pem = ca.signing_key.serialize_pem();
        let err = Identity::from_pem(pem.as_bytes()).unwrap_err();
        assert!(matches!(
            err.tls(),
            Some(TlsError::PemMalformed {
                kind: std::io::ErrorKind::InvalidData,
                ..
            })
        ));
    }

    //= references/rfc/rfc6066.txt#section-3
    //= type=test
    //# "HostName" contains the fully qualified DNS hostname of the server,
    //# as understood by the client.  The hostname is represented as a byte
    //# string using ASCII encoding without a trailing dot.  This allows the
    //# support of internationalized domain names through the use of A-labels
    //# defined in [RFC5890].  DNS hostnames are case-insensitive.  The
    //# algorithm to compare hostnames is described in [RFC5890], Section
    //# 2.3.2.4.
    #[test]
    fn server_name_normalizes_dns_trailing_dot_case_and_idna() {
        use rustls::pki_types::ServerName;

        assert_eq!(server_name_host("example.com."), "example.com");
        assert_eq!(server_name_host("EXAMPLE.COM."), "EXAMPLE.COM");
        assert_eq!(server_name_host("example.com.."), "example.com..");
        assert_eq!(server_name_host("."), ".");

        let cases = [
            ("example.com", "example.com"),
            ("EXAMPLE.COM", "example.com"),
            ("example.com.", "example.com"),
            ("EXAMPLE.COM.", "example.com"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("bücher.example.", "xn--bcher-kva.example"),
            ("MÜNCHEN.DE", "xn--mnchen-3ya.de"),
            ("bücher.example。", "xn--bcher-kva.example"),
        ];
        for (input, expected) in cases {
            let parsed = parse_server_name(input).unwrap_or_else(|e| {
                panic!("expected valid DNS server name for `{input}`, got {e}")
            });
            match parsed {
                ServerName::DnsName(dns) => assert_eq!(dns.as_ref(), expected, "input: {input}"),
                other => panic!("expected DnsName for `{input}`, got {other:?}"),
            }
        }

        // Maximum 253-octet DNS name with an additional trailing dot (254 bytes).
        let label63 = "a".repeat(63);
        let max_fqdn = format!("{label63}.{label63}.{label63}.{}", "a".repeat(61));
        assert_eq!(max_fqdn.len(), 253);
        let with_dot = format!("{max_fqdn}.");
        let parsed = parse_server_name(&with_dot).expect("253-char FQDN with trailing dot");
        assert!(matches!(parsed, ServerName::DnsName(dns) if dns.as_ref() == max_fqdn));

        let invalid = [
            "",
            " ",
            ".",
            "example.com..",
            "bücher.example..",
            "bücher.example.。",
            "bad host.example",
            "example.com\n",
            "bücher%61.example",
            "１２７.０.０.１",
        ];
        for bad in invalid {
            let err = parse_server_name(bad)
                .err()
                .unwrap_or_else(|| panic!("expected invalid server name `{bad}` to fail"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "input: {bad}");
        }
    }

    //= references/rfc/rfc6066.txt#section-3
    //= type=test
    //# Literal IPv4 and IPv6 addresses are not permitted in "HostName".
    #[test]
    fn server_name_parses_ip_literals_and_strips_brackets_and_zones() {
        use rustls::pki_types::ServerName;

        assert_eq!(server_name_host("[::1]"), "::1");
        assert_eq!(server_name_host("[fe80::1%eth0]"), "fe80::1");
        assert_eq!(server_name_host("[fe80::1%25eth0]"), "fe80::1");
        assert_eq!(server_name_host("[fe80::1%2525]"), "fe80::1");
        assert_eq!(server_name_host("fe80::1%en0"), "fe80::1");
        assert_eq!(server_name_host("fe80::1%25"), "fe80::1");

        let valid_ips = [
            ("127.0.0.1", "127.0.0.1"),
            ("::1", "::1"),
            ("[::1]", "::1"),
            ("[fe80::1%eth0]", "fe80::1"),
            ("[fe80::1%25eth0]", "fe80::1"),
            ("[fe80::1%2525]", "fe80::1"),
            ("fe80::1%en0", "fe80::1"),
            ("fe80::1%25", "fe80::1"),
        ];
        for (input, expected) in valid_ips {
            let parsed = parse_server_name(input)
                .unwrap_or_else(|e| panic!("expected valid IP server name for `{input}`, got {e}"));
            match parsed {
                ServerName::IpAddress(ip) => {
                    assert_eq!(std::net::IpAddr::from(ip).to_string(), expected);
                }
                other => panic!("expected IpAddress for `{input}`, got {other:?}"),
            }
        }

        let invalid_ips = [
            "127.0.0.1.",
            "::1.",
            "[::1].",
            "[127.0.0.1]",
            "[fe80::1%]",
            "[fe80::1%25]",
            "fe80::1%",
            "127.0.0.1%eth0",
            "[fe80::1%eth 0]",
        ];
        for bad in invalid_ips {
            let err = parse_server_name(bad)
                .err()
                .unwrap_or_else(|| panic!("expected invalid IP literal `{bad}` to fail"));
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "input: {bad}");
        }
    }

    #[test]
    fn normalize_san_dns_name_handles_case_trailing_dot_and_invalid_entries() {
        assert_eq!(
            normalize_san_dns_name("EXAMPLE.COM"),
            Some("example.com".into())
        );
        assert_eq!(
            normalize_san_dns_name("EXAMPLE.COM."),
            Some("example.com".into())
        );
        assert_eq!(
            normalize_san_dns_name("*.EXAMPLE.COM"),
            Some("*.example.com".into())
        );
        assert_eq!(normalize_san_dns_name(""), None);
        assert_eq!(normalize_san_dns_name("."), None);
        assert_eq!(normalize_san_dns_name("example.com.."), None);
        assert_eq!(normalize_san_dns_name("bücher.example"), None);
        assert_eq!(normalize_san_dns_name("bad host.example"), None);
    }

    #[test]
    fn extract_sans_includes_ip_and_normalized_dns_names() {
        install_crypto();
        let names = vec![
            "EXAMPLE.COM".into(),
            "*.Sub.Example.Com".into(),
            "127.0.0.1".into(),
            "::1".into(),
        ];
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let sans = extract_sans_from_der(cert.cert.der().as_ref());
        assert!(sans.contains(&"example.com".to_string()));
        assert!(sans.contains(&"*.sub.example.com".to_string()));
        assert!(sans.contains(&"127.0.0.1".to_string()));
        assert!(sans.contains(&"::1".to_string()));
        assert_eq!(sans.len(), 4);
    }

    #[test]
    fn crl_from_der() {
        let crl = CertificateRevocationList::from_der(vec![0x30, 0x00]);
        assert!(!crl.der.is_empty());
    }

    #[test]
    fn crl_from_pem_empty() {
        let crls = CertificateRevocationList::from_pem(b"").unwrap();
        assert!(crls.is_empty());
    }

    #[test]
    fn crl_from_pem_valid() {
        let pem = b"-----BEGIN X509 CRL-----\nMAAA\n-----END X509 CRL-----\n";
        let crls = CertificateRevocationList::from_pem(pem).unwrap();
        assert_eq!(crls.len(), 1);
    }

    #[test]
    fn certificate_from_pem_rejects_malformed_base64_and_missing_end() {
        for bad in [
            b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n"
                .as_slice(),
            b"-----BEGIN CERTIFICATE-----\nMAAA\n".as_slice(),
        ] {
            let err = Certificate::from_pem(bad)
                .err()
                .expect("malformed PEM must fail");
            assert!(
                matches!(
                    err.tls(),
                    Some(TlsError::PemMalformed {
                        kind: io::ErrorKind::InvalidData,
                        ..
                    })
                ),
                "unexpected error: {err:?}"
            );
        }
    }

    #[test]
    fn certificate_from_pem_bundle_rejects_non_cert_sections() {
        for (pem, expected) in [
            (
                b"-----BEGIN PUBLIC KEY-----\nMAAA\n-----END PUBLIC KEY-----\n".as_slice(),
                "PUBLIC KEY",
            ),
            (
                b"-----BEGIN X509 CRL-----\nMAAA\n-----END X509 CRL-----\n".as_slice(),
                "X509 CRL",
            ),
            (
                b"-----BEGIN CERTIFICATE REQUEST-----\nMAAA\n-----END CERTIFICATE REQUEST-----\n"
                    .as_slice(),
                "CERTIFICATE REQUEST",
            ),
        ] {
            let err = Certificate::from_pem_bundle(pem)
                .err()
                .expect("non-cert bundle must fail");
            assert_eq!(err.tls(), Some(&TlsError::PemUnsupportedSection(expected)));
        }
    }

    #[test]
    fn extract_sans_from_self_signed_cert() {
        install_crypto();
        let names = vec![
            "example.com".into(),
            "www.example.com".into(),
            "api.example.com".into(),
        ];
        let cert = rcgen::generate_simple_self_signed(names).unwrap();
        let der = cert.cert.der();
        let sans = extract_sans_from_der(der.as_ref());
        assert!(sans.contains(&"example.com".to_string()));
        assert!(sans.contains(&"www.example.com".to_string()));
        assert!(sans.contains(&"api.example.com".to_string()));
        assert_eq!(sans.len(), 3);
    }

    #[test]
    fn extract_sans_from_invalid_der_returns_empty() {
        let sans = extract_sans_from_der(&[0x00, 0x01, 0x02]);
        assert!(sans.is_empty());
    }

    #[test]
    fn extract_sans_from_empty_returns_empty() {
        let sans = extract_sans_from_der(&[]);
        assert!(sans.is_empty());
    }
}
