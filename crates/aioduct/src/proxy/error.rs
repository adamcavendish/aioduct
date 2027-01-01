#![forbid(unsafe_code)]

use std::fmt;
use std::io;

use http::StatusCode;

/// Proxy transport protocol associated with a [`ProxyError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyProtocol {
    /// Plaintext HTTP proxy (`http://`).
    Http,
    /// TLS-encrypted HTTP proxy (`https://`).
    Https,
    /// SOCKS4 proxy (`socks4://`, local DNS resolution).
    Socks4,
    /// SOCKS4a proxy (`socks4a://`, proxy-side DNS resolution).
    Socks4a,
    /// SOCKS5 proxy (`socks5://`, local DNS resolution).
    Socks5,
    /// SOCKS5h proxy (`socks5h://`, proxy-side DNS resolution).
    Socks5h,
}

impl ProxyProtocol {
    /// Canonical lowercase URI scheme for this proxy protocol.
    pub const fn scheme(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks4 => "socks4",
            Self::Socks4a => "socks4a",
            Self::Socks5 => "socks5",
            Self::Socks5h => "socks5h",
        }
    }
}

impl fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http => f.write_str("HTTP"),
            Self::Https => f.write_str("HTTPS"),
            Self::Socks4 => f.write_str("SOCKS4"),
            Self::Socks4a => f.write_str("SOCKS4a"),
            Self::Socks5 => f.write_str("SOCKS5"),
            Self::Socks5h => f.write_str("SOCKS5h"),
        }
    }
}

/// Non-granted SOCKS4/SOCKS4a `CONNECT` reply code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Socks4ReplyCode {
    /// `0x5B`: request rejected or failed.
    RequestRejectedOrFailed,
    /// `0x5C`: proxy could not connect to identd on the client.
    IdentdUnreachable,
    /// `0x5D`: client identd reported a different user ID.
    IdentdUserMismatch,
    /// Unassigned or unrecognized SOCKS4 reply code.
    Unknown(u8),
}

impl Socks4ReplyCode {
    /// Decode a non-granted SOCKS4 reply byte.
    pub const fn from_byte(code: u8) -> Self {
        match code {
            0x5B => Self::RequestRejectedOrFailed,
            0x5C => Self::IdentdUnreachable,
            0x5D => Self::IdentdUserMismatch,
            other => Self::Unknown(other),
        }
    }

    /// Raw SOCKS4 reply byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::RequestRejectedOrFailed => 0x5B,
            Self::IdentdUnreachable => 0x5C,
            Self::IdentdUserMismatch => 0x5D,
            Self::Unknown(code) => code,
        }
    }

    /// Returns `true` when this code indicates the proxy failed to reach the
    /// requested target address (eligible for next local candidate fallback).
    pub const fn is_target_connect_failure(self) -> bool {
        matches!(self, Self::RequestRejectedOrFailed)
    }

    /// Returns `true` when this code indicates a client identity/identd failure.
    pub const fn is_auth_failure(self) -> bool {
        matches!(self, Self::IdentdUnreachable | Self::IdentdUserMismatch)
    }

    /// Human-readable description of this reply code.
    pub const fn description(self) -> &'static str {
        match self {
            Self::RequestRejectedOrFailed => "request rejected or failed",
            Self::IdentdUnreachable => "cannot connect to identd on the client",
            Self::IdentdUserMismatch => "client's identd reported different user-id",
            Self::Unknown(_) => "unknown error",
        }
    }
}

impl fmt::Display for Socks4ReplyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (code 0x{:02X})", self.description(), self.code())
    }
}

/// Non-success RFC 1928 SOCKS5 `CONNECT` reply code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Socks5ReplyCode {
    /// `0x01`: general SOCKS server failure.
    GeneralFailure,
    /// `0x02`: connection not allowed by ruleset.
    ConnectionNotAllowed,
    /// `0x03`: network unreachable.
    NetworkUnreachable,
    /// `0x04`: host unreachable.
    HostUnreachable,
    /// `0x05`: connection refused.
    ConnectionRefused,
    /// `0x06`: TTL expired.
    TtlExpired,
    /// `0x07`: command not supported.
    CommandNotSupported,
    /// `0x08`: address type not supported.
    AddressTypeNotSupported,
    /// Unassigned RFC 1928 reply code (`0x09..=0xFF`).
    Unknown(u8),
}

impl Socks5ReplyCode {
    /// Decode a non-success RFC 1928 reply byte.
    pub const fn from_byte(code: u8) -> Self {
        match code {
            0x01 => Self::GeneralFailure,
            0x02 => Self::ConnectionNotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x06 => Self::TtlExpired,
            0x07 => Self::CommandNotSupported,
            0x08 => Self::AddressTypeNotSupported,
            other => Self::Unknown(other),
        }
    }

    /// Raw RFC 1928 reply byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::GeneralFailure => 0x01,
            Self::ConnectionNotAllowed => 0x02,
            Self::NetworkUnreachable => 0x03,
            Self::HostUnreachable => 0x04,
            Self::ConnectionRefused => 0x05,
            Self::TtlExpired => 0x06,
            Self::CommandNotSupported => 0x07,
            Self::AddressTypeNotSupported => 0x08,
            Self::Unknown(code) => code,
        }
    }

    /// Returns `true` when this code indicates the proxy failed to connect to
    /// the current candidate target address (eligible for next local candidate
    /// fallback, including IPv6 -> IPv4 fallback on `0x08`).
    pub const fn is_target_connect_failure(self) -> bool {
        matches!(
            self,
            Self::NetworkUnreachable
                | Self::HostUnreachable
                | Self::ConnectionRefused
                | Self::TtlExpired
                | Self::AddressTypeNotSupported
        )
    }

    /// Returns `true` when this code represents a transient target reachability
    /// failure eligible for default request-level retry.
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::NetworkUnreachable
                | Self::HostUnreachable
                | Self::ConnectionRefused
                | Self::TtlExpired
        )
    }

    /// Human-readable description of this reply code.
    pub const fn description(self) -> &'static str {
        match self {
            Self::GeneralFailure => "general failure",
            Self::ConnectionNotAllowed => "connection not allowed by ruleset",
            Self::NetworkUnreachable => "network unreachable",
            Self::HostUnreachable => "host unreachable",
            Self::ConnectionRefused => "connection refused",
            Self::TtlExpired => "TTL expired",
            Self::CommandNotSupported => "command not supported",
            Self::AddressTypeNotSupported => "address type not supported",
            Self::Unknown(_) => "unknown error",
        }
    }
}

impl fmt::Display for Socks5ReplyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (code 0x{:02x})", self.description(), self.code())
    }
}

/// SOCKS5 method-selection or RFC 1929 username/password authentication failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Socks5AuthFailure {
    /// Server selected `0xFF` (`NO ACCEPTABLE METHODS`).
    NoAcceptableMethod,
    /// Server selected username/password auth (`0x02`) when no credentials were configured.
    CredentialsRequired,
    /// Server rejected RFC 1929 username/password credentials with a non-zero status byte.
    CredentialsRejected {
        /// Non-zero RFC 1929 authentication status byte returned by the proxy.
        status: u8,
    },
}

impl fmt::Display for Socks5AuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAcceptableMethod => f.write_str("SOCKS5: no acceptable authentication method"),
            Self::CredentialsRequired => {
                f.write_str("SOCKS5: server requires auth but none provided")
            }
            Self::CredentialsRejected { status } => {
                write!(f, "SOCKS5: authentication failed (status 0x{status:02x})")
            }
        }
    }
}

/// Malformed or disallowed HTTP `CONNECT` tunnel response framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyConnectResponseKind {
    /// Response contained a bare CR or bare LF instead of CRLF framing.
    NonCrlfLineEnding,
    /// Response header block exceeded the maximum allowed byte size.
    ResponseTooLarge,
    /// Proxy replied with `101 Switching Protocols` before establishing a tunnel.
    UnexpectedSwitchingProtocols,
    /// Proxy sent more than the allowed number of `1xx` interim responses.
    TooManyInformationalResponses,
    /// Status-line did not begin with `HTTP/1.0 ` or `HTTP/1.1 `, or had an invalid status code.
    InvalidStatusLine,
    /// Proxy replied with an HTTP version other than HTTP/1.0 or HTTP/1.1.
    UnsupportedHttpVersion,
    /// Response exceeded the maximum allowed number of header fields.
    TooManyHeaders,
    /// Response contained malformed header syntax, tokens, or obs-fold lines.
    MalformedHeaders,
    /// Trailing bytes followed the response header terminator inside the parsed head.
    TrailingBytes,
    /// Response header block was incomplete.
    IncompleteResponse,
}

impl fmt::Display for ProxyConnectResponseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonCrlfLineEnding => f.write_str("lines must use CRLF framing"),
            Self::ResponseTooLarge => f.write_str("CONNECT response too large"),
            Self::UnexpectedSwitchingProtocols => f.write_str(
                "CONNECT proxy switched protocols with status 101 before establishing a tunnel",
            ),
            Self::TooManyInformationalResponses => {
                f.write_str("too many informational CONNECT responses")
            }
            Self::InvalidStatusLine => f.write_str(
                "status-line must start with HTTP/1.0 or HTTP/1.1 followed by SP and a valid status code",
            ),
            Self::UnsupportedHttpVersion => {
                f.write_str("CONNECT proxy must respond with HTTP/1.0 or HTTP/1.1")
            }
            Self::TooManyHeaders => f.write_str("too many headers in CONNECT response"),
            Self::MalformedHeaders => f.write_str("malformed headers in CONNECT response"),
            Self::TrailingBytes => f.write_str("bytes follow the header section"),
            Self::IncompleteResponse => f.write_str("incomplete CONNECT response"),
        }
    }
}

/// SOCKS4/SOCKS5 wire protocol violation returned by a proxy peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SocksProtocolKind {
    /// SOCKS4 reply version byte was not `0x00`.
    UnexpectedSocks4ReplyVersion {
        /// Version byte received from the proxy.
        version: u8,
    },
    /// SOCKS5 method-selection reply version byte was not `0x05`.
    UnexpectedSocks5MethodVersion {
        /// Version byte received from the proxy.
        version: u8,
    },
    /// SOCKS5 method-selection reply chose an unsupported authentication method.
    UnsupportedSocks5AuthMethod {
        /// Method byte selected by the proxy.
        method: u8,
    },
    /// SOCKS5 RFC 1929 authentication reply version byte was not `0x01`.
    UnexpectedSocks5AuthVersion {
        /// Version byte received from the proxy.
        version: u8,
    },
    /// SOCKS5 `CONNECT` reply version byte was not `0x05`.
    UnexpectedSocks5ReplyVersion {
        /// Version byte received from the proxy.
        version: u8,
    },
    /// SOCKS5 `CONNECT` reply reserved byte (`RSV`) was not `0x00`.
    UnexpectedSocks5ReservedByte {
        /// Reserved byte received from the proxy.
        value: u8,
    },
    /// SOCKS5 `CONNECT` reply address type (`ATYP`) was unrecognized.
    UnknownSocks5AddressType {
        /// Address-type byte received from the proxy.
        atyp: u8,
    },
}

impl fmt::Display for SocksProtocolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedSocks4ReplyVersion { version } => {
                write!(f, "SOCKS4: unexpected reply version {version}")
            }
            Self::UnexpectedSocks5MethodVersion { version } => {
                write!(f, "SOCKS5: unexpected version {version}")
            }
            Self::UnsupportedSocks5AuthMethod { method } => {
                write!(f, "SOCKS5: unsupported auth method {method}")
            }
            Self::UnexpectedSocks5AuthVersion { version } => {
                write!(f, "SOCKS5: unexpected authentication version {version}")
            }
            Self::UnexpectedSocks5ReplyVersion { version } => {
                write!(f, "SOCKS5: unexpected reply version {version}")
            }
            Self::UnexpectedSocks5ReservedByte { value } => {
                write!(f, "SOCKS5: unexpected reserved byte 0x{value:02x}")
            }
            Self::UnknownSocks5AddressType { atyp } => {
                write!(f, "SOCKS5: unknown address type {atyp}")
            }
        }
    }
}

/// Structured, portable, value-typed proxy configuration, tunnel, and SOCKS error.
///
/// Carried as the payload of [`AioductError::Proxy`](crate::AioductError::Proxy)
/// and inspected via [`AioductError::proxy`](crate::AioductError::proxy).
/// Credential values, raw URL userinfo, and `Proxy-Authenticate` challenge
/// payloads are never embedded in `Display` or `Debug` output.
#[derive(Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// Proxy URL string was empty.
    #[error("proxy URL must not be empty")]
    EmptyUrl,

    /// Proxy URL syntax, authority, or port was invalid.
    #[error("{message}")]
    InvalidUrl {
        /// Redacted diagnostic explaining why the proxy URL was rejected.
        message: String,
    },

    /// Proxy URL used an unsupported scheme.
    #[error("unsupported proxy URL scheme `{scheme}`")]
    UnsupportedScheme {
        /// Scheme prefix extracted before `://`.
        scheme: String,
    },

    /// Proxy URL scheme did not match the constructor's required scheme.
    #[error(
        "expected proxy URL scheme {expected}, got {}",
        actual.as_deref().unwrap_or("<missing>")
    )]
    SchemeMismatch {
        /// Expected scheme description (for example `http://`).
        expected: &'static str,
        /// Actual scheme string, if present.
        actual: Option<String>,
    },

    /// Proxy environment variable (`HTTP_PROXY`/`HTTPS_PROXY`) was invalid.
    #[error("invalid proxy environment variable {name}: {message}")]
    InvalidEnvironmentVariable {
        /// Environment variable name.
        name: &'static str,
        /// Redacted parse or Unicode diagnostic (never includes raw credentials).
        message: String,
    },

    /// Custom `CONNECT` headers were configured on a non-HTTP/HTTPS proxy.
    #[error("CONNECT headers are only supported by HTTP and HTTPS proxies (got {protocol})")]
    ConnectHeadersUnsupported {
        /// Proxy protocol that rejected custom `CONNECT` headers.
        protocol: ProxyProtocol,
    },

    /// Custom HTTP `CONNECT` header contained non-textual octets.
    #[error("HTTP CONNECT headers must contain textual field values")]
    NonTextualConnectHeader {
        /// Header name when known (never the header value).
        header: Option<String>,
    },

    /// Custom HTTP `CONNECT` header attempted to override a reserved header.
    #[error("HTTP CONNECT header `{header}` is controlled by aioduct")]
    ReservedConnectHeader {
        /// Reserved header name.
        header: String,
    },

    /// Multiple `Proxy-Authorization` sources were configured on one proxy hop.
    #[error("HTTP CONNECT must have only one Proxy-Authorization source")]
    ConflictingProxyAuthorization,

    /// HTTP Basic proxy credentials violated RFC 7617 constraints.
    #[error("{message}")]
    InvalidBasicCredentials {
        /// Static RFC 7617 validation diagnostic (never echoes credentials).
        message: &'static str,
    },

    /// SOCKS4/SOCKS4a user ID contained a NUL byte (`0x00`).
    #[error("SOCKS4 user IDs cannot contain NUL bytes")]
    Socks4UserIdContainsNul,

    /// SOCKS4a target hostname contained a NUL byte (`0x00`).
    #[error("SOCKS4a target hostnames cannot contain NUL bytes")]
    Socks4HostnameContainsNul,

    /// SOCKS5 username or password exceeded 255 bytes.
    #[error("SOCKS5 usernames and passwords must not exceed 255 bytes")]
    Socks5CredentialsTooLong,

    /// Proxy chain contained zero hops.
    #[error("empty proxy chain")]
    EmptyChain,

    /// Proxy chain exceeded the maximum supported hop count.
    #[error("proxy chains longer than {max_hops} hops are not supported (got {hops})")]
    ChainTooLong {
        /// Requested number of proxy hops.
        hops: usize,
        /// Maximum supported number of proxy hops.
        max_hops: usize,
    },

    /// Target hostname exceeded the protocol length limit (for example 255 bytes in SOCKS5h).
    #[error("SOCKS5 remote target name exceeds {max_len} bytes ({len} bytes)")]
    TargetHostnameTooLong {
        /// Byte length of the rejected hostname.
        len: usize,
        /// Maximum supported hostname byte length.
        max_len: usize,
    },

    /// SOCKS4/SOCKS4a cannot dial an IPv6 destination or `force_addr`.
    #[error(
        "{}",
        if *force_addr {
            "SOCKS4 cannot connect to an IPv6 force_addr"
        } else {
            "SOCKS4 cannot connect to an IPv6 destination"
        }
    )]
    Socks4Ipv6TargetUnsupported {
        /// Whether the IPv6 address came from an explicit `force_addr`.
        force_addr: bool,
    },

    /// HTTP `CONNECT` proxy rejected tunnel establishment with a non-2xx status.
    #[error("CONNECT tunnel failed with status {status}")]
    ConnectRejected {
        /// Non-2xx status code returned by the proxy (for example `407`, `403`, `502`).
        status: StatusCode,
        /// Parsed UTF-8 `Proxy-Authenticate` header values when `status == 407`.
        proxy_authenticate: Vec<String>,
    },

    /// HTTP `CONNECT` proxy returned a malformed or disallowed response.
    #[error("malformed CONNECT response: {0}")]
    ConnectResponse(ProxyConnectResponseKind),

    /// SOCKS4/SOCKS4a proxy rejected the `CONNECT` request.
    #[error("SOCKS4: {code}")]
    Socks4Rejected {
        /// Structured SOCKS4 reply code.
        code: Socks4ReplyCode,
    },

    /// SOCKS5 authentication negotiation or credentials check failed.
    #[error("{0}")]
    Socks5Auth(Socks5AuthFailure),

    /// SOCKS5 proxy rejected the `CONNECT` request.
    #[error("SOCKS5: {code}")]
    Socks5Rejected {
        /// Structured RFC 1928 reply code.
        code: Socks5ReplyCode,
    },

    /// SOCKS4 or SOCKS5 wire protocol framing violation.
    #[error("{0}")]
    SocksProtocol(SocksProtocolKind),

    /// Local target DNS resolution produced no addresses usable by the proxy hop.
    #[error("{protocol} target resolution produced no usable destination addresses")]
    NoUsableTargetAddress {
        /// Proxy protocol that required a usable resolved target address.
        protocol: ProxyProtocol,
    },

    /// Transport I/O error during proxy tunnel or SOCKS negotiation.
    #[error("{protocol} proxy I/O error: {message}")]
    Io {
        /// Proxy protocol active when the transport failure occurred.
        protocol: ProxyProtocol,
        /// Coarse [`std::io::ErrorKind`].
        kind: io::ErrorKind,
        /// Raw OS error code when available.
        os_code: Option<i32>,
        /// Diagnostic message from the underlying I/O failure.
        message: String,
    },

    /// Internal proxy establishment state-machine invariant error.
    #[error("internal proxy state error: {message}")]
    Internal {
        /// Static diagnostic describing the unexpected internal transition.
        message: &'static str,
    },
}

struct RedactedChallenges(usize);

impl fmt::Debug for RedactedChallenges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[redacted; {} challenge(s)]", self.0)
    }
}

impl fmt::Debug for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyUrl => f.write_str("EmptyUrl"),
            Self::InvalidUrl { message } => f
                .debug_struct("InvalidUrl")
                .field("message", message)
                .finish(),
            Self::UnsupportedScheme { scheme } => f
                .debug_struct("UnsupportedScheme")
                .field("scheme", scheme)
                .finish(),
            Self::SchemeMismatch { expected, actual } => f
                .debug_struct("SchemeMismatch")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            Self::InvalidEnvironmentVariable { name, message } => f
                .debug_struct("InvalidEnvironmentVariable")
                .field("name", name)
                .field("message", message)
                .finish(),
            Self::ConnectHeadersUnsupported { protocol } => f
                .debug_struct("ConnectHeadersUnsupported")
                .field("protocol", protocol)
                .finish(),
            Self::NonTextualConnectHeader { header } => f
                .debug_struct("NonTextualConnectHeader")
                .field("header", header)
                .finish(),
            Self::ReservedConnectHeader { header } => f
                .debug_struct("ReservedConnectHeader")
                .field("header", header)
                .finish(),
            Self::ConflictingProxyAuthorization => f.write_str("ConflictingProxyAuthorization"),
            Self::InvalidBasicCredentials { message } => f
                .debug_struct("InvalidBasicCredentials")
                .field("message", message)
                .finish(),
            Self::Socks4UserIdContainsNul => f.write_str("Socks4UserIdContainsNul"),
            Self::Socks4HostnameContainsNul => f.write_str("Socks4HostnameContainsNul"),
            Self::Socks5CredentialsTooLong => f.write_str("Socks5CredentialsTooLong"),
            Self::EmptyChain => f.write_str("EmptyChain"),
            Self::ChainTooLong { hops, max_hops } => f
                .debug_struct("ChainTooLong")
                .field("hops", hops)
                .field("max_hops", max_hops)
                .finish(),
            Self::TargetHostnameTooLong { len, max_len } => f
                .debug_struct("TargetHostnameTooLong")
                .field("len", len)
                .field("max_len", max_len)
                .finish(),
            Self::Socks4Ipv6TargetUnsupported { force_addr } => f
                .debug_struct("Socks4Ipv6TargetUnsupported")
                .field("force_addr", force_addr)
                .finish(),
            Self::ConnectRejected {
                status,
                proxy_authenticate,
            } => {
                let mut debug = f.debug_struct("ConnectRejected");
                debug.field("status", status);
                if proxy_authenticate.is_empty() {
                    debug.field("proxy_authenticate", proxy_authenticate);
                } else {
                    debug.field(
                        "proxy_authenticate",
                        &RedactedChallenges(proxy_authenticate.len()),
                    );
                }
                debug.finish()
            }
            Self::ConnectResponse(kind) => f.debug_tuple("ConnectResponse").field(kind).finish(),
            Self::Socks4Rejected { code } => f
                .debug_struct("Socks4Rejected")
                .field("code", code)
                .finish(),
            Self::Socks5Auth(failure) => f.debug_tuple("Socks5Auth").field(failure).finish(),
            Self::Socks5Rejected { code } => f
                .debug_struct("Socks5Rejected")
                .field("code", code)
                .finish(),
            Self::SocksProtocol(kind) => f.debug_tuple("SocksProtocol").field(kind).finish(),
            Self::NoUsableTargetAddress { protocol } => f
                .debug_struct("NoUsableTargetAddress")
                .field("protocol", protocol)
                .finish(),
            Self::Io {
                protocol,
                kind,
                os_code,
                message,
            } => f
                .debug_struct("Io")
                .field("protocol", protocol)
                .field("kind", kind)
                .field("os_code", os_code)
                .field("message", message)
                .finish(),
            Self::Internal { message } => f
                .debug_struct("Internal")
                .field("message", message)
                .finish(),
        }
    }
}

impl ProxyError {
    /// Returns `true` if this error represents a client-side proxy configuration
    /// or target-compatibility validation failure (not a network/peer failure).
    pub fn is_config(&self) -> bool {
        matches!(
            self,
            Self::EmptyUrl
                | Self::InvalidUrl { .. }
                | Self::UnsupportedScheme { .. }
                | Self::SchemeMismatch { .. }
                | Self::InvalidEnvironmentVariable { .. }
                | Self::ConnectHeadersUnsupported { .. }
                | Self::NonTextualConnectHeader { .. }
                | Self::ReservedConnectHeader { .. }
                | Self::ConflictingProxyAuthorization
                | Self::InvalidBasicCredentials { .. }
                | Self::Socks4UserIdContainsNul
                | Self::Socks4HostnameContainsNul
                | Self::Socks5CredentialsTooLong
                | Self::EmptyChain
                | Self::ChainTooLong { .. }
                | Self::TargetHostnameTooLong { .. }
                | Self::Socks4Ipv6TargetUnsupported { .. }
        )
    }

    /// Returns `true` if this error occurred while establishing a connection or
    /// tunnel through a proxy (as opposed to configuration or internal errors).
    pub fn is_connection_failure(&self) -> bool {
        !self.is_config() && !matches!(self, Self::Internal { .. })
    }

    /// Returns `true` if the proxy rejected authentication (`407`, SOCKS5 auth,
    /// or SOCKS4 identd rejection).
    pub fn is_auth(&self) -> bool {
        match self {
            Self::ConnectRejected { status, .. } => {
                *status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
            }
            Self::Socks5Auth(_) => true,
            Self::Socks4Rejected { code } => code.is_auth_failure(),
            _ => false,
        }
    }

    /// Returns `true` if proxy negotiation timed out on transport I/O.
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Io {
                kind: io::ErrorKind::TimedOut,
                ..
            }
        )
    }

    /// Returns `true` if the proxy reported a failure connecting to the current
    /// resolved target candidate (eligible for local target-candidate fallback).
    pub fn is_target_connect_failure(&self) -> bool {
        match self {
            Self::Socks4Rejected { code } => code.is_target_connect_failure(),
            Self::Socks5Rejected { code } => code.is_target_connect_failure(),
            _ => false,
        }
    }

    /// Returns `true` if this proxy error is eligible for default request-level retry.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Io { kind, .. } => crate::error::is_retryable_endpoint_io_kind(*kind),
            Self::Socks4Rejected { code } => code.is_target_connect_failure(),
            Self::Socks5Rejected { code } => code.is_retryable(),
            _ => false,
        }
    }

    /// Returns `true` if this proxy error carries a retryable endpoint I/O kind.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn is_retryable_endpoint_io(&self) -> bool {
        matches!(
            self,
            Self::Io { kind, .. } if crate::error::is_retryable_endpoint_io_kind(*kind)
        )
    }

    /// HTTP status code returned by a rejecting `CONNECT` proxy, if applicable.
    pub fn status_code(&self) -> Option<StatusCode> {
        match self {
            Self::ConnectRejected { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// `Proxy-Authenticate` header values returned on HTTP `407` `CONNECT` rejection.
    pub fn proxy_authenticate(&self) -> &[String] {
        match self {
            Self::ConnectRejected {
                proxy_authenticate, ..
            } => proxy_authenticate,
            _ => &[],
        }
    }

    /// SOCKS4 reply code when this is [`ProxyError::Socks4Rejected`].
    pub fn socks4_reply_code(&self) -> Option<Socks4ReplyCode> {
        match self {
            Self::Socks4Rejected { code } => Some(*code),
            _ => None,
        }
    }

    /// SOCKS5 reply code when this is [`ProxyError::Socks5Rejected`].
    pub fn socks5_reply_code(&self) -> Option<Socks5ReplyCode> {
        match self {
            Self::Socks5Rejected { code } => Some(*code),
            _ => None,
        }
    }

    /// Coarse [`io::ErrorKind`] when this is [`ProxyError::Io`].
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Io { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Raw OS error code when this is [`ProxyError::Io`].
    pub fn os_code(&self) -> Option<i32> {
        match self {
            Self::Io { os_code, .. } => *os_code,
            _ => None,
        }
    }

    /// Specific proxy protocol associated with this error, when the variant
    /// carries or uniquely determines an exact [`ProxyProtocol`].
    ///
    /// Returns `None` for configuration errors without a protocol and for
    /// protocol-family variants shared across schemes (such as HTTP/HTTPS
    /// `CONNECT`, SOCKS4/SOCKS4a, or SOCKS5/SOCKS5h handshakes).
    pub fn protocol(&self) -> Option<ProxyProtocol> {
        match self {
            Self::ConnectHeadersUnsupported { protocol }
            | Self::NoUsableTargetAddress { protocol }
            | Self::Io { protocol, .. } => Some(*protocol),
            Self::Socks4HostnameContainsNul => Some(ProxyProtocol::Socks4a),
            Self::TargetHostnameTooLong { .. } => Some(ProxyProtocol::Socks5h),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;

    use http::StatusCode;

    use super::*;

    #[test]
    fn proxy_error_variants_clone_eq_display_and_accessors() {
        let variants: Vec<ProxyError> = vec![
            ProxyError::EmptyUrl,
            ProxyError::InvalidUrl {
                message: "invalid proxy port".to_owned(),
            },
            ProxyError::UnsupportedScheme {
                scheme: "ftp".to_owned(),
            },
            ProxyError::SchemeMismatch {
                expected: "http://",
                actual: Some("https".to_owned()),
            },
            ProxyError::InvalidEnvironmentVariable {
                name: "HTTP_PROXY",
                message: "not valid Unicode".to_owned(),
            },
            ProxyError::ConnectHeadersUnsupported {
                protocol: ProxyProtocol::Socks5,
            },
            ProxyError::NonTextualConnectHeader {
                header: Some("x-token".to_owned()),
            },
            ProxyError::ReservedConnectHeader {
                header: "host".to_owned(),
            },
            ProxyError::ConflictingProxyAuthorization,
            ProxyError::InvalidBasicCredentials {
                message: "HTTP Basic user-id must not contain ':'",
            },
            ProxyError::Socks4UserIdContainsNul,
            ProxyError::Socks4HostnameContainsNul,
            ProxyError::Socks5CredentialsTooLong,
            ProxyError::EmptyChain,
            ProxyError::ChainTooLong {
                hops: 3,
                max_hops: 2,
            },
            ProxyError::TargetHostnameTooLong {
                len: 260,
                max_len: 255,
            },
            ProxyError::Socks4Ipv6TargetUnsupported { force_addr: false },
            ProxyError::Socks4Ipv6TargetUnsupported { force_addr: true },
            ProxyError::ConnectRejected {
                status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                proxy_authenticate: vec!["Basic realm=\"corp\"".to_owned()],
            },
            ProxyError::ConnectRejected {
                status: StatusCode::BAD_GATEWAY,
                proxy_authenticate: Vec::new(),
            },
            ProxyError::ConnectResponse(ProxyConnectResponseKind::NonCrlfLineEnding),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::ResponseTooLarge),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnexpectedSwitchingProtocols),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::TooManyInformationalResponses),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::InvalidStatusLine),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::UnsupportedHttpVersion),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::TooManyHeaders),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::MalformedHeaders),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::TrailingBytes),
            ProxyError::ConnectResponse(ProxyConnectResponseKind::IncompleteResponse),
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::RequestRejectedOrFailed,
            },
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::IdentdUnreachable,
            },
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::IdentdUserMismatch,
            },
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::Unknown(0xFF),
            },
            ProxyError::Socks5Auth(Socks5AuthFailure::NoAcceptableMethod),
            ProxyError::Socks5Auth(Socks5AuthFailure::CredentialsRequired),
            ProxyError::Socks5Auth(Socks5AuthFailure::CredentialsRejected { status: 0x01 }),
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::GeneralFailure,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionNotAllowed,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::NetworkUnreachable,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::HostUnreachable,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::ConnectionRefused,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::TtlExpired,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::CommandNotSupported,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::AddressTypeNotSupported,
            },
            ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::Unknown(0xFE),
            },
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks4ReplyVersion {
                version: 0x04,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5MethodVersion {
                version: 0x04,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnsupportedSocks5AuthMethod {
                method: 0x01,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5AuthVersion {
                version: 0x02,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5ReplyVersion {
                version: 0x04,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5ReservedByte {
                value: 0x01,
            }),
            ProxyError::SocksProtocol(SocksProtocolKind::UnknownSocks5AddressType { atyp: 0x09 }),
            ProxyError::NoUsableTargetAddress {
                protocol: ProxyProtocol::Socks4,
            },
            ProxyError::Io {
                protocol: ProxyProtocol::Http,
                kind: io::ErrorKind::TimedOut,
                os_code: None,
                message: "proxy timed out".to_owned(),
            },
            ProxyError::Io {
                protocol: ProxyProtocol::Socks5,
                kind: io::ErrorKind::ConnectionReset,
                os_code: Some(54),
                message: "reset by peer".to_owned(),
            },
            ProxyError::Internal {
                message: "proxy connect machine received unexpected event",
            },
        ];

        for (i, a) in variants.iter().enumerate() {
            assert_eq!(a.clone(), *a);
            assert!(!a.to_string().is_empty(), "empty Display for {a:?}");
            assert!(
                a.source().is_none(),
                "value-typed ProxyError must not carry boxed source: {a:?}"
            );
            for (j, b) in variants.iter().enumerate() {
                if i == j {
                    assert_eq!(a, b);
                } else {
                    assert_ne!(a, b, "distinct ProxyError variants compared equal: {a:?}");
                }
            }
        }

        // Auth, config, connection, timeout, target-fallback, and retry predicates.
        let auth_407 = ProxyError::ConnectRejected {
            status: StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            proxy_authenticate: vec!["Basic realm=\"proxy\"".to_owned()],
        };
        assert!(auth_407.is_auth());
        assert!(auth_407.is_connection_failure());
        assert!(!auth_407.is_config());
        assert!(!auth_407.is_retryable());
        assert_eq!(
            auth_407.status_code(),
            Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        );
        assert_eq!(auth_407.proxy_authenticate(), ["Basic realm=\"proxy\""]);

        let socks5_atyp = ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::AddressTypeNotSupported,
        };
        assert!(socks5_atyp.is_target_connect_failure());
        assert!(!socks5_atyp.is_retryable());
        assert_eq!(
            socks5_atyp.socks5_reply_code(),
            Some(Socks5ReplyCode::AddressTypeNotSupported)
        );

        let socks5_refused = ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::ConnectionRefused,
        };
        assert!(socks5_refused.is_target_connect_failure());
        assert!(socks5_refused.is_retryable());

        let socks4_rejected = ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::RequestRejectedOrFailed,
        };
        assert!(socks4_rejected.is_target_connect_failure());
        assert!(socks4_rejected.is_retryable());
        assert_eq!(
            socks4_rejected.socks4_reply_code(),
            Some(Socks4ReplyCode::RequestRejectedOrFailed)
        );

        let socks4_identd = ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::IdentdUserMismatch,
        };
        assert!(socks4_identd.is_auth());
        assert!(!socks4_identd.is_target_connect_failure());
        assert!(!socks4_identd.is_retryable());

        let io_timeout = ProxyError::Io {
            protocol: ProxyProtocol::Https,
            kind: io::ErrorKind::TimedOut,
            os_code: None,
            message: "timed out".to_owned(),
        };
        assert!(io_timeout.is_timeout());
        assert!(io_timeout.is_retryable());
        assert!(io_timeout.is_connection_failure());
        assert_eq!(io_timeout.io_kind(), Some(io::ErrorKind::TimedOut));
        assert_eq!(io_timeout.protocol(), Some(ProxyProtocol::Https));

        assert!(ProxyError::EmptyUrl.is_config());
        assert!(!ProxyError::EmptyUrl.is_connection_failure());
        assert!(!ProxyError::Internal { message: "bug" }.is_config());
        assert!(!ProxyError::Internal { message: "bug" }.is_connection_failure());

        // Debug must redact non-empty Proxy-Authenticate challenge payloads.
        let auth_debug = format!("{auth_407:?}");
        assert!(
            !auth_debug.contains("realm") && auth_debug.contains("[redacted; 1 challenge(s)]"),
            "Debug must redact Proxy-Authenticate challenges: {auth_debug}"
        );
        let empty_auth = ProxyError::ConnectRejected {
            status: StatusCode::FORBIDDEN,
            proxy_authenticate: Vec::new(),
        };
        assert!(
            format!("{empty_auth:?}").contains("proxy_authenticate: []"),
            "empty proxy_authenticate should render as []"
        );

        // protocol() returns Some only when exact ProxyProtocol is known.
        assert_eq!(
            ProxyError::Socks4HostnameContainsNul.protocol(),
            Some(ProxyProtocol::Socks4a)
        );
        assert_eq!(
            ProxyError::TargetHostnameTooLong {
                len: 256,
                max_len: 255,
            }
            .protocol(),
            Some(ProxyProtocol::Socks5h)
        );
        assert_eq!(socks4_rejected.protocol(), None);
        assert_eq!(socks5_refused.protocol(), None);
        assert_eq!(auth_407.protocol(), None);
    }
}
