use std::io;

#[cfg(all(not(target_arch = "wasm32"), any(feature = "rustls", test)))]
fn format_io_cause(error: &io::Error) -> String {
    let outer = error.to_string();
    let mut deepest: Option<&(dyn std::error::Error + 'static)> = None;
    let mut current = std::error::Error::source(error);
    while let Some(source) = current {
        deepest = Some(source);
        current = source.source();
    }
    if let Some(root) = deepest {
        let root_msg = root.to_string();
        if !root_msg.is_empty() && !outer.contains(&root_msg) {
            return format!("{outer}: {root_msg}");
        }
    }
    outer
}

fn format_peer_alert(alert_id: Option<u8>, message: &str) -> String {
    match (alert_id, message.is_empty()) {
        (Some(id), true) => format!("TLS peer alert ({id})"),
        (Some(id), false) => format!("TLS peer alert ({id}): {message}"),
        (None, true) => "TLS peer alert".to_owned(),
        (None, false) => format!("TLS peer alert: {message}"),
    }
}

/// Structured, value-typed TLS failure payload carried by [`crate::AioductError::Tls`].
///
/// Covers TLS handshakes, peer certificate verification, peer alerts, ALPN
/// negotiation, WASI Preview 2 TLS failures, TLS configuration validation, and
/// strict PEM parsing across native (`rustls`) and `wasm32-wasip2` targets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// Peer certificate verification failed (untrusted CA, hostname mismatch,
    /// expired certificate, or missing peer certificate).
    #[error("TLS certificate error: {message}")]
    Certificate {
        /// Diagnostic detail from the TLS backend or WASI host.
        message: String,
    },

    /// The remote peer sent a TLS alert record.
    #[error("{}", format_peer_alert(*.alert_id, .message))]
    PeerAlert {
        /// RFC 8446 / RFC 5246 TLS alert description code, if reported by the backend.
        alert_id: Option<u8>,
        /// Diagnostic detail from the TLS backend or WASI host.
        message: String,
    },

    /// TLS ALPN negotiation failed or the peer negotiated an unsupported protocol.
    #[error("TLS ALPN mismatch: {message}")]
    AlpnMismatch {
        /// Diagnostic detail describing the ALPN failure.
        message: String,
    },

    /// TLS handshake or record-layer protocol failure.
    #[error("TLS handshake error: {message}")]
    Handshake {
        /// Diagnostic detail from the TLS backend or WASI host.
        message: String,
    },

    /// The peer closed the connection unexpectedly during a TLS handshake.
    #[error("TLS handshake: peer closed connection")]
    UnexpectedEof,

    /// Underlying transport I/O error during a TLS handshake.
    #[error("TLS transport I/O error ({kind:?}): {message}")]
    Io {
        /// Standard I/O error kind reported by the underlying transport.
        kind: io::ErrorKind,
        /// Raw OS error code when reported by the platform.
        os_code: Option<i32>,
        /// Diagnostic detail from the underlying transport error.
        message: String,
    },

    /// Invalid TLS configuration or handshake input (server name, ALPN token,
    /// protocol version constraints, client identity, or QUIC crypto setup).
    #[error("invalid TLS configuration: {message}")]
    InvalidConfig {
        /// Diagnostic detail describing the configuration error.
        message: String,
    },

    /// HTTPS or TLS was requested without a configured TLS connector.
    #[error("no TLS connector configured")]
    ConnectorNotConfigured,

    /// HTTPS or TLS was requested without a compiled TLS backend feature.
    #[error("HTTPS requires the `rustls` TLS backend feature")]
    BackendUnavailable,

    /// Strict PEM CA bundle input is empty or contains only ASCII whitespace.
    #[error("PEM CA bundle is empty")]
    PemEmpty,

    /// Strict PEM CA bundle input contains private key material.
    #[error("PEM CA bundle contains private key material")]
    PemPrivateKey,

    /// Strict PEM CA bundle input did not contain any certificates.
    #[error("PEM CA bundle does not contain certificates")]
    PemNoCertificates,

    /// Strict PEM CA bundle input contains a non-certificate PEM section.
    #[error("PEM CA bundle contains unsupported section: {0}")]
    PemUnsupportedSection(&'static str),

    /// PEM input could not be parsed.
    #[error("malformed PEM input: {message}")]
    PemMalformed {
        /// I/O error kind reported by the PEM parser.
        kind: io::ErrorKind,
        /// Diagnostic detail from the PEM parser.
        message: String,
    },

    /// A certificate in the PEM CA bundle was rejected as a trust root.
    #[error("invalid certificate in PEM CA bundle: {message}")]
    PemInvalidCertificate {
        /// Diagnostic detail from the certificate verifier.
        message: String,
    },
}

impl TlsError {
    /// Returns `true` if this TLS failure occurred during a network connection
    /// or handshake rather than local configuration or PEM parsing.
    pub fn is_connection_failure(&self) -> bool {
        matches!(
            self,
            Self::Certificate { .. }
                | Self::PeerAlert { .. }
                | Self::AlpnMismatch { .. }
                | Self::Handshake { .. }
                | Self::UnexpectedEof
                | Self::Io { .. }
        )
    }

    /// Returns `true` if peer certificate verification failed.
    pub fn is_certificate(&self) -> bool {
        matches!(self, Self::Certificate { .. })
    }

    /// Returns `true` if this TLS failure was caused by an underlying socket timeout.
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Io {
                kind: io::ErrorKind::TimedOut,
                ..
            }
        )
    }

    /// Returns `true` if this error came from parsing PEM certificates,
    /// CA bundles, client identities, or CRLs.
    pub fn is_pem(&self) -> bool {
        matches!(
            self,
            Self::PemEmpty
                | Self::PemPrivateKey
                | Self::PemNoCertificates
                | Self::PemUnsupportedSection(_)
                | Self::PemMalformed { .. }
                | Self::PemInvalidCertificate { .. }
        )
    }

    /// Returns the TLS alert code when the remote peer sent a TLS alert.
    pub fn alert_id(&self) -> Option<u8> {
        match self {
            Self::PeerAlert { alert_id, .. } => *alert_id,
            _ => None,
        }
    }

    /// Returns the underlying `std::io::ErrorKind` when this TLS error carries
    /// one (`Io`, `UnexpectedEof`, or `PemMalformed`).
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::UnexpectedEof => Some(io::ErrorKind::UnexpectedEof),
            Self::Io { kind, .. } | Self::PemMalformed { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Returns the raw OS error code when this TLS error wraps a platform I/O failure.
    pub fn os_code(&self) -> Option<i32> {
        match self {
            Self::Io { os_code, .. } => *os_code,
            _ => None,
        }
    }

    /// Returns `true` when this TLS failure reflects a retryable transport I/O
    /// disruption during handshake setup (rather than a certificate, alert,
    /// ALPN, protocol, or local configuration error).
    pub(crate) fn is_retryable_endpoint_io(&self) -> bool {
        match self {
            Self::UnexpectedEof => true,
            Self::Io { kind, .. } => crate::error::is_retryable_endpoint_io_kind(*kind),
            _ => false,
        }
    }

    #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
    pub(crate) fn from_rustls_error(error: &rustls::Error) -> Self {
        match error {
            rustls::Error::InvalidCertificate(_)
            | rustls::Error::InvalidCertRevocationList(_)
            | rustls::Error::NoCertificatesPresented => Self::Certificate {
                message: error.to_string(),
            },
            rustls::Error::NoApplicationProtocol
            | rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
            | rustls::Error::PeerMisbehaved(
                rustls::PeerMisbehaved::SelectedUnofferedApplicationProtocol,
            ) => Self::AlpnMismatch {
                message: error.to_string(),
            },
            rustls::Error::AlertReceived(alert) => Self::PeerAlert {
                alert_id: Some(u8::from(*alert)),
                message: error.to_string(),
            },
            rustls::Error::BadMaxFragmentSize
            | rustls::Error::InconsistentKeys(_)
            | rustls::Error::InvalidEncryptedClientHello(_) => Self::InvalidConfig {
                message: error.to_string(),
            },
            _ => Self::Handshake {
                message: error.to_string(),
            },
        }
    }

    #[cfg(all(not(target_arch = "wasm32"), any(feature = "rustls", test)))]
    pub(crate) fn from_handshake_io_error(error: &io::Error) -> Self {
        #[cfg(feature = "rustls")]
        if let Some(rustls_err) = crate::error::io_error_payload::<rustls::Error>(error) {
            return Self::from_rustls_error(rustls_err);
        }
        match error.kind() {
            io::ErrorKind::InvalidInput if error.raw_os_error().is_none() => Self::InvalidConfig {
                message: format_io_cause(error),
            },
            io::ErrorKind::InvalidData if error.raw_os_error().is_none() => Self::Handshake {
                message: format_io_cause(error),
            },
            io::ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            kind => Self::Io {
                kind,
                os_code: error.raw_os_error(),
                message: format_io_cause(error),
            },
        }
    }

    #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
    pub(crate) fn from_pem_error(error: &rustls::pki_types::pem::Error) -> Self {
        let kind = match error {
            rustls::pki_types::pem::Error::Io(io_err) => io_err.kind(),
            _ => io::ErrorKind::InvalidData,
        };
        Self::PemMalformed {
            kind,
            message: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::TlsError;

    #[test]
    fn tls_error_variants_clone_eq_display_and_accessors() {
        let samples = vec![
            TlsError::Certificate {
                message: "unknown issuer".to_owned(),
            },
            TlsError::PeerAlert {
                alert_id: Some(42),
                message: "bad certificate".to_owned(),
            },
            TlsError::PeerAlert {
                alert_id: Some(42),
                message: String::new(),
            },
            TlsError::PeerAlert {
                alert_id: None,
                message: "peer alert".to_owned(),
            },
            TlsError::PeerAlert {
                alert_id: None,
                message: String::new(),
            },
            TlsError::AlpnMismatch {
                message: "no application protocol".to_owned(),
            },
            TlsError::Handshake {
                message: "corrupt record".to_owned(),
            },
            TlsError::UnexpectedEof,
            TlsError::Io {
                kind: io::ErrorKind::ConnectionReset,
                os_code: Some(54),
                message: "connection reset".to_owned(),
            },
            TlsError::Io {
                kind: io::ErrorKind::PermissionDenied,
                os_code: None,
                message: "denied".to_owned(),
            },
            TlsError::InvalidConfig {
                message: "empty SNI".to_owned(),
            },
            TlsError::ConnectorNotConfigured,
            TlsError::BackendUnavailable,
            TlsError::PemEmpty,
            TlsError::PemPrivateKey,
            TlsError::PemNoCertificates,
            TlsError::PemUnsupportedSection("PUBLIC KEY"),
            TlsError::PemUnsupportedSection("X509 CRL"),
            TlsError::PemMalformed {
                kind: io::ErrorKind::InvalidData,
                message: "missing end marker".to_owned(),
            },
            TlsError::PemInvalidCertificate {
                message: "bad encoding".to_owned(),
            },
        ];

        for (i, left) in samples.iter().enumerate() {
            assert_eq!(left, &left.clone());
            assert!(!left.to_string().is_empty());
            assert!(std::error::Error::source(left).is_none());
            for (j, right) in samples.iter().enumerate() {
                assert_eq!(i == j, left == right, "mismatch at ({i}, {j})");
            }
        }

        assert!(samples[0].is_connection_failure());
        assert!(samples[0].is_certificate());
        assert_eq!(samples[1].alert_id(), Some(42));
        assert_eq!(samples[2].to_string(), "TLS peer alert (42)");
        assert_eq!(samples[4].to_string(), "TLS peer alert");
        assert_eq!(samples[7].io_kind(), Some(io::ErrorKind::UnexpectedEof));
        assert_eq!(samples[8].io_kind(), Some(io::ErrorKind::ConnectionReset));
        assert_eq!(samples[8].os_code(), Some(54));
        assert!(!samples[10].is_connection_failure());
        assert!(!samples[11].is_connection_failure());
        assert!(!samples[12].is_connection_failure());
        for pem_err in &samples[13..] {
            assert!(pem_err.is_pem());
            assert!(!pem_err.is_connection_failure());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn from_handshake_io_error_classifies_io_variants() {
        let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "closed");
        assert_eq!(
            TlsError::from_handshake_io_error(&eof),
            TlsError::UnexpectedEof
        );
        assert!(TlsError::from_handshake_io_error(&eof).is_retryable_endpoint_io());

        // Synthetic InvalidInput (no OS error) maps to InvalidConfig.
        let bad_alpn = io::Error::new(io::ErrorKind::InvalidInput, "invalid ALPN protocol");
        assert!(matches!(
            TlsError::from_handshake_io_error(&bad_alpn),
            TlsError::InvalidConfig { .. }
        ));

        // OS-level EINVAL (raw_os_error present) stays TlsError::Io with os_code intact.
        #[cfg(unix)]
        {
            let os_einval = io::Error::from_raw_os_error(22);
            let mapped = TlsError::from_handshake_io_error(&os_einval);
            assert!(matches!(
                mapped,
                TlsError::Io {
                    kind: io::ErrorKind::InvalidInput,
                    os_code: Some(22),
                    ..
                }
            ));
            assert!(mapped.is_connection_failure());
        }

        // Stalled handshake (`InvalidData` without OS error) maps to Handshake, not Io.
        let stalled = io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake stalled: neither wants_read nor wants_write",
        );
        assert!(matches!(
            TlsError::from_handshake_io_error(&stalled),
            TlsError::Handshake { .. }
        ));

        // Timeout socket error reports is_timeout() == true.
        let timed_out = TlsError::from_handshake_io_error(&io::Error::new(
            io::ErrorKind::TimedOut,
            "handshake socket timed out",
        ));
        assert!(timed_out.is_timeout());
        assert!(timed_out.is_retryable_endpoint_io());

        // Outer terminal io::ErrorKind must NOT be overridden by a nested retryable io::Error.
        let nested_denied = io::Error::new(
            io::ErrorKind::PermissionDenied,
            io::Error::new(io::ErrorKind::ConnectionReset, "inner reset"),
        );
        let mapped = TlsError::from_handshake_io_error(&nested_denied);
        assert_eq!(mapped.io_kind(), Some(io::ErrorKind::PermissionDenied));
        assert!(!mapped.is_retryable_endpoint_io());
    }

    #[cfg(all(feature = "rustls", not(target_arch = "wasm32")))]
    #[test]
    fn from_rustls_and_handshake_io_error_classify_structured_variants() {
        let cert = TlsError::from_rustls_error(&rustls::Error::NoCertificatesPresented);
        assert!(cert.is_certificate());

        let alpn = TlsError::from_rustls_error(&rustls::Error::NoApplicationProtocol);
        assert!(matches!(alpn, TlsError::AlpnMismatch { .. }));

        let alpn_alert = TlsError::from_rustls_error(&rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol,
        ));
        assert!(matches!(alpn_alert, TlsError::AlpnMismatch { .. }));

        let unoffered = TlsError::from_rustls_error(&rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::SelectedUnofferedApplicationProtocol,
        ));
        assert!(matches!(unoffered, TlsError::AlpnMismatch { .. }));

        let alert = TlsError::from_rustls_error(&rustls::Error::AlertReceived(
            rustls::AlertDescription::BadCertificate,
        ));
        assert_eq!(alert.alert_id(), Some(42));

        let wrapped_cert = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::NoCertificatesPresented,
        );
        assert!(TlsError::from_handshake_io_error(&wrapped_cert).is_certificate());

        // CRL verification failure maps to Certificate; BadMaxFragmentSize maps to InvalidConfig.
        let crl = TlsError::from_rustls_error(&rustls::Error::InvalidCertRevocationList(
            rustls::CertRevocationListError::BadSignature,
        ));
        assert!(crl.is_certificate());
        let max_frag = TlsError::from_rustls_error(&rustls::Error::BadMaxFragmentSize);
        assert!(matches!(max_frag, TlsError::InvalidConfig { .. }));
        assert!(!max_frag.is_connection_failure());
    }
}
