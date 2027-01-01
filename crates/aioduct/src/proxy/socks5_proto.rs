//! Pure Sans-IO RFC 1928 SOCKS5 and RFC 1929 username/password client
//! handshake state machine and wire codecs.
//!
//! Runtime-free, socket-free, clock-free, and `#![forbid(unsafe_code)]` so every
//! greeting, method selection, deferred RFC 1929 authentication subnegotiation,
//! deferred `CONNECT` framing, reply header validation order
//! (`VER -> RSV -> REP -> ATYP`), stage-accurate `read_hint`, and trailing
//! tunnel-byte handoff is deterministically verifiable under unit tests,
//! libFuzzer, and Miri.

#![forbid(unsafe_code)]

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::proxy::{
    ProxyAuth, ProxyError, ProxyProtocol, Socks5AuthFailure, Socks5ReplyCode, SocksProtocolKind,
};

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERNAME_PASSWORD: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REPLY_SUCCESS: u8 = 0x00;
const USERNAME_PASSWORD_VERSION: u8 = 0x01;

/// Whether the SOCKS5 proxy or the client resolves the target hostname.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socks5Dns {
    /// Client resolves DNS locally and sends the IP address to the proxy.
    Local,
    /// Proxy resolves DNS (SOCKS5h behavior) — client sends the hostname.
    Remote,
}

/// Decoded bound address returned in an RFC 1928 §6 `CONNECT` reply.
#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Socks5BoundAddress {
    /// IPv4 address (`ATYP = 0x01`).
    Ipv4(Ipv4Addr),
    /// Length-prefixed domain octets (`ATYP = 0x03`).
    Domain(Vec<u8>),
    /// IPv6 address (`ATYP = 0x04`).
    Ipv6(Ipv6Addr),
}

/// Decoded successful RFC 1928 §6 SOCKS5 `CONNECT` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Socks5Reply {
    /// Bound address reported by the SOCKS5 server.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) bound_addr: Socks5BoundAddress,
    /// Bound port reported by the SOCKS5 server.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) bound_port: u16,
}

/// Next I/O operation required to advance [`Socks5Handshake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socks5Action<'a> {
    /// Write a non-empty prefix of these outbound bytes, then call
    /// [`Socks5Handshake::advance_tx`].
    Write(&'a [u8]),
    /// Flush the outbound stream before reading the next server reply, then
    /// call [`Socks5Handshake::on_flushed`].
    Flush,
    /// Read up to `max_bytes` from the peer (capping at `max_bytes` avoids
    /// over-reading past stage boundaries or into tunneled application bytes),
    /// then call [`Socks5Handshake::feed`] (or [`Socks5Handshake::on_eof`] on
    /// 0 bytes).
    Read { max_bytes: usize },
    /// Handshake succeeded; the stream is now tunneled to the destination.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    Complete(&'a Socks5Reply),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socks5AuthMethod {
    None,
    UsernamePassword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socks5ReplyAddressKind {
    Ipv4,
    Domain,
    Ipv6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FixedBoundKind {
    Ipv4,
    Ipv6,
}

impl FixedBoundKind {
    const fn byte_len(self) -> usize {
        match self {
            Self::Ipv4 => 6,
            Self::Ipv6 => 18,
        }
    }
}

enum State {
    WritingGreeting {
        written: usize,
    },
    FlushingGreeting,
    ReadingMethodReply {
        buf: [u8; 2],
        filled: usize,
    },
    WritingAuth {
        tx: Vec<u8>,
        written: usize,
    },
    FlushingAuth,
    ReadingAuthReply {
        buf: [u8; 2],
        filled: usize,
    },
    WritingConnect {
        tx: Vec<u8>,
        written: usize,
    },
    FlushingConnect,
    ReadingConnectHeader {
        buf: [u8; 4],
        filled: usize,
    },
    ReadingBoundFixed {
        kind: FixedBoundKind,
        buf: [u8; 18],
        filled: usize,
    },
    ReadingBoundDomainLen,
    ReadingBoundDomain {
        domain_len: usize,
        buf: Vec<u8>,
    },
    Complete(Socks5Reply),
    Failed,
}

/// Pure Sans-IO byte-buffered state machine for a single RFC 1928 / RFC 1929
/// SOCKS5 or SOCKS5h `CONNECT` handshake.
///
/// Preserves lazy stage validation:
/// - RFC 1929 credential length validation/encoding runs only if the server
///   selects method `0x02`.
/// - `CONNECT` target validation/encoding runs only upon entering stage 3
///   (after method negotiation and optional authentication succeed).
pub(crate) struct Socks5Handshake<'a> {
    host: &'a str,
    port: u16,
    auth: Option<&'a ProxyAuth>,
    dns: Socks5Dns,
    resolved_addr: Option<IpAddr>,
    protocol: ProxyProtocol,
    state: State,
}

impl<'a> Socks5Handshake<'a> {
    /// Create a new SOCKS5 / SOCKS5h handshake state machine starting at the
    /// RFC 1928 §3 method greeting.
    pub(crate) const fn new(
        host: &'a str,
        port: u16,
        auth: Option<&'a ProxyAuth>,
        dns: Socks5Dns,
        resolved_addr: Option<IpAddr>,
    ) -> Self {
        let protocol = match dns {
            Socks5Dns::Local => ProxyProtocol::Socks5,
            Socks5Dns::Remote => ProxyProtocol::Socks5h,
        };
        Self {
            host,
            port,
            auth,
            dns,
            resolved_addr,
            protocol,
            state: State::WritingGreeting { written: 0 },
        }
    }

    /// Protocol variant (`Socks5` or `Socks5h`) associated with this handshake.
    pub(crate) const fn protocol(&self) -> ProxyProtocol {
        self.protocol
    }

    /// Inspect the next required I/O action for the driving transport.
    pub(crate) fn action(&self) -> Result<Socks5Action<'_>, ProxyError> {
        match &self.state {
            State::WritingGreeting { written } => {
                let greeting = method_greeting(self.auth.is_some());
                Ok(Socks5Action::Write(&greeting[*written..]))
            }
            State::WritingAuth { tx, written } | State::WritingConnect { tx, written } => {
                Ok(Socks5Action::Write(&tx[*written..]))
            }
            State::FlushingGreeting | State::FlushingAuth | State::FlushingConnect => {
                Ok(Socks5Action::Flush)
            }
            State::ReadingMethodReply { filled, .. } | State::ReadingAuthReply { filled, .. } => {
                Ok(Socks5Action::Read {
                    max_bytes: 2usize.saturating_sub(*filled),
                })
            }
            State::ReadingConnectHeader { filled, .. } => Ok(Socks5Action::Read {
                max_bytes: 4usize.saturating_sub(*filled),
            }),
            State::ReadingBoundFixed { kind, filled, .. } => Ok(Socks5Action::Read {
                max_bytes: kind.byte_len().saturating_sub(*filled),
            }),
            State::ReadingBoundDomainLen => Ok(Socks5Action::Read { max_bytes: 1 }),
            State::ReadingBoundDomain { domain_len, buf } => Ok(Socks5Action::Read {
                max_bytes: domain_len.saturating_add(2).saturating_sub(buf.len()),
            }),
            State::Complete(reply) => Ok(Socks5Action::Complete(reply)),
            State::Failed => Err(ProxyError::Internal {
                message: "SOCKS5 handshake state machine already failed",
            }),
        }
    }

    /// Stage-accurate remaining byte count needed in the current read stage.
    ///
    /// Returns `Some(2)` for method/auth replies, `Some(4)` for the `CONNECT`
    /// reply header, `Some(6)` / `Some(18)` for IPv4/IPv6 bound endpoints, or
    /// `Some(1)` followed by `Some(domain_len + 2)` for domain bound endpoints.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) const fn read_hint(&self) -> Option<usize> {
        match &self.state {
            State::ReadingMethodReply { filled, .. } | State::ReadingAuthReply { filled, .. } => {
                Some(2usize.saturating_sub(*filled))
            }
            State::ReadingConnectHeader { filled, .. } => Some(4usize.saturating_sub(*filled)),
            State::ReadingBoundFixed { kind, filled, .. } => {
                Some(kind.byte_len().saturating_sub(*filled))
            }
            State::ReadingBoundDomainLen => Some(1),
            State::ReadingBoundDomain { domain_len, buf } => {
                Some(domain_len.saturating_add(2).saturating_sub(buf.len()))
            }
            _ => None,
        }
    }

    /// Record that `n` outbound bytes were written to the peer.
    pub(crate) fn advance_tx(&mut self, n: usize) -> Result<(), ProxyError> {
        match &mut self.state {
            State::WritingGreeting { written } => {
                let total = method_greeting(self.auth.is_some()).len();
                let remaining = total.saturating_sub(*written);
                if n == 0 || n > remaining {
                    self.state = State::Failed;
                    return Err(ProxyError::Internal {
                        message: "SOCKS5 advance_tx byte count out of bounds",
                    });
                }
                *written += n;
                if *written == total {
                    self.state = State::FlushingGreeting;
                }
                Ok(())
            }
            State::WritingAuth { tx, written } => {
                let remaining = tx.len().saturating_sub(*written);
                if n == 0 || n > remaining {
                    self.state = State::Failed;
                    return Err(ProxyError::Internal {
                        message: "SOCKS5 advance_tx byte count out of bounds",
                    });
                }
                *written += n;
                if *written == tx.len() {
                    self.state = State::FlushingAuth;
                }
                Ok(())
            }
            State::WritingConnect { tx, written } => {
                let remaining = tx.len().saturating_sub(*written);
                if n == 0 || n > remaining {
                    self.state = State::Failed;
                    return Err(ProxyError::Internal {
                        message: "SOCKS5 advance_tx byte count out of bounds",
                    });
                }
                *written += n;
                if *written == tx.len() {
                    self.state = State::FlushingConnect;
                }
                Ok(())
            }
            _ => {
                self.state = State::Failed;
                Err(ProxyError::Internal {
                    message: "SOCKS5 advance_tx called outside Writing state",
                })
            }
        }
    }

    /// Record that the outbound transport was flushed after completing a write.
    pub(crate) fn on_flushed(&mut self) -> Result<(), ProxyError> {
        self.state = match self.state {
            State::FlushingGreeting => State::ReadingMethodReply {
                buf: [0u8; 2],
                filled: 0,
            },
            State::FlushingAuth => State::ReadingAuthReply {
                buf: [0u8; 2],
                filled: 0,
            },
            State::FlushingConnect => State::ReadingConnectHeader {
                buf: [0u8; 4],
                filled: 0,
            },
            _ => {
                self.state = State::Failed;
                return Err(ProxyError::Internal {
                    message: "SOCKS5 on_flushed called outside Flushing state",
                });
            }
        };
        Ok(())
    }

    /// Feed reply bytes from the peer and return the exact number of bytes
    /// consumed from `input`.
    ///
    /// Stops at outbound stage transitions (`WritingAuth`, `WritingConnect`)
    /// and upon reaching [`Socks5Action::Complete`], leaving any unconsumed
    /// suffix `&input[consumed..]` intact for subsequent stages or the tunneled
    /// protocol stream.
    pub(crate) fn feed(&mut self, input: &[u8]) -> Result<usize, ProxyError> {
        if !matches!(
            self.state,
            State::ReadingMethodReply { .. }
                | State::ReadingAuthReply { .. }
                | State::ReadingConnectHeader { .. }
                | State::ReadingBoundFixed { .. }
                | State::ReadingBoundDomainLen
                | State::ReadingBoundDomain { .. }
        ) {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "SOCKS5 feed called outside Reading state",
            });
        }

        let mut consumed = 0usize;
        while consumed < input.len() {
            let remaining = &input[consumed..];
            match &mut self.state {
                State::ReadingMethodReply { buf, filled } => {
                    let take = remaining.len().min(2usize.saturating_sub(*filled));
                    buf[*filled..*filled + take].copy_from_slice(&remaining[..take]);
                    *filled += take;
                    consumed += take;
                    if *filled < 2 {
                        break;
                    }
                    let reply = *buf;
                    match parse_method_selection_reply(self.protocol, &reply, self.auth.is_some()) {
                        Ok(Socks5AuthMethod::None) => {
                            match encode_connect_request(
                                self.host,
                                self.port,
                                self.dns,
                                self.resolved_addr,
                            ) {
                                Ok(tx) => {
                                    self.state = State::WritingConnect { tx, written: 0 };
                                }
                                Err(err) => {
                                    self.state = State::Failed;
                                    return Err(err);
                                }
                            }
                        }
                        Ok(Socks5AuthMethod::UsernamePassword) => {
                            let Some(auth) = self.auth else {
                                self.state = State::Failed;
                                return Err(ProxyError::Socks5Auth(
                                    Socks5AuthFailure::CredentialsRequired,
                                ));
                            };
                            match encode_username_password_request(&auth.username, &auth.password) {
                                Ok(tx) => {
                                    self.state = State::WritingAuth { tx, written: 0 };
                                }
                                Err(err) => {
                                    self.state = State::Failed;
                                    return Err(err);
                                }
                            }
                        }
                        Err(err) => {
                            self.state = State::Failed;
                            return Err(err);
                        }
                    }
                    // Outbound message must be written and flushed before reading again.
                    break;
                }
                State::ReadingAuthReply { buf, filled } => {
                    let take = remaining.len().min(2usize.saturating_sub(*filled));
                    buf[*filled..*filled + take].copy_from_slice(&remaining[..take]);
                    *filled += take;
                    consumed += take;
                    if *filled < 2 {
                        break;
                    }
                    let reply = *buf;
                    if let Err(err) = parse_username_password_reply(self.protocol, &reply) {
                        self.state = State::Failed;
                        return Err(err);
                    }
                    match encode_connect_request(self.host, self.port, self.dns, self.resolved_addr)
                    {
                        Ok(tx) => {
                            self.state = State::WritingConnect { tx, written: 0 };
                        }
                        Err(err) => {
                            self.state = State::Failed;
                            return Err(err);
                        }
                    }
                    // Outbound CONNECT request must be written and flushed before reading again.
                    break;
                }
                State::ReadingConnectHeader { buf, filled } => {
                    let take = remaining.len().min(4usize.saturating_sub(*filled));
                    buf[*filled..*filled + take].copy_from_slice(&remaining[..take]);
                    *filled += take;
                    consumed += take;
                    if *filled < 4 {
                        break;
                    }
                    let header = *buf;
                    match parse_connect_reply_header(self.protocol, &header) {
                        Ok(Socks5ReplyAddressKind::Ipv4) => {
                            self.state = State::ReadingBoundFixed {
                                kind: FixedBoundKind::Ipv4,
                                buf: [0u8; 18],
                                filled: 0,
                            };
                        }
                        Ok(Socks5ReplyAddressKind::Ipv6) => {
                            self.state = State::ReadingBoundFixed {
                                kind: FixedBoundKind::Ipv6,
                                buf: [0u8; 18],
                                filled: 0,
                            };
                        }
                        Ok(Socks5ReplyAddressKind::Domain) => {
                            self.state = State::ReadingBoundDomainLen;
                        }
                        Err(err) => {
                            self.state = State::Failed;
                            return Err(err);
                        }
                    }
                }
                State::ReadingBoundFixed { kind, buf, filled } => {
                    let target = kind.byte_len();
                    let take = remaining.len().min(target.saturating_sub(*filled));
                    buf[*filled..*filled + take].copy_from_slice(&remaining[..take]);
                    *filled += take;
                    consumed += take;
                    if *filled < target {
                        break;
                    }
                    let reply_kind = match *kind {
                        FixedBoundKind::Ipv4 => Socks5ReplyAddressKind::Ipv4,
                        FixedBoundKind::Ipv6 => Socks5ReplyAddressKind::Ipv6,
                    };
                    let (bound_addr, bound_port, _) = match parse_bound_address_and_port(
                        self.protocol,
                        reply_kind,
                        &buf[..target],
                    ) {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            self.state = State::Failed;
                            return Err(err);
                        }
                    };
                    //= references/rfc/rfc1928.txt#section-6
                    //# If the reply code (REP value of X'00') indicates a success, and the
                    //# request was either a BIND or a CONNECT, the client may now start
                    //# passing data.
                    self.state = State::Complete(Socks5Reply {
                        bound_addr,
                        bound_port,
                    });
                    break;
                }
                State::ReadingBoundDomainLen => {
                    let domain_len = usize::from(remaining[0]);
                    consumed += 1;
                    self.state = State::ReadingBoundDomain {
                        domain_len,
                        buf: Vec::with_capacity(domain_len.saturating_add(2)),
                    };
                }
                State::ReadingBoundDomain { domain_len, buf } => {
                    let target = domain_len.saturating_add(2);
                    let take = remaining.len().min(target.saturating_sub(buf.len()));
                    buf.extend_from_slice(&remaining[..take]);
                    consumed += take;
                    if buf.len() < target {
                        break;
                    }
                    let dlen = *domain_len;
                    let bound_port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
                    let mut domain = mem::take(buf);
                    domain.truncate(dlen);
                    self.state = State::Complete(Socks5Reply {
                        bound_addr: Socks5BoundAddress::Domain(domain),
                        bound_port,
                    });
                    break;
                }
                _ => break,
            }
        }

        Ok(consumed)
    }

    /// Report an unexpected EOF from the peer before handshake completion.
    ///
    /// Valid only in a reading phase; calling `on_eof` out of phase or after
    /// completion poisons the state machine and returns [`ProxyError::Internal`].
    pub(crate) fn on_eof(&mut self) -> ProxyError {
        let in_reading = matches!(
            self.state,
            State::ReadingMethodReply { .. }
                | State::ReadingAuthReply { .. }
                | State::ReadingConnectHeader { .. }
                | State::ReadingBoundFixed { .. }
                | State::ReadingBoundDomainLen
                | State::ReadingBoundDomain { .. }
        );
        self.state = State::Failed;
        if in_reading {
            socks5_eof(self.protocol)
        } else {
            ProxyError::Internal {
                message: "SOCKS5 on_eof called outside Reading state",
            }
        }
    }

    /// Report a zero-byte write (`WriteZero`) from the peer transport.
    ///
    /// Valid only in a writing phase; calling `on_write_zero` out of phase or
    /// after completion poisons the state machine and returns
    /// [`ProxyError::Internal`].
    pub(crate) fn on_write_zero(&mut self) -> ProxyError {
        let in_writing = matches!(
            self.state,
            State::WritingGreeting { .. }
                | State::WritingAuth { .. }
                | State::WritingConnect { .. }
        );
        self.state = State::Failed;
        if in_writing {
            ProxyError::Io {
                protocol: self.protocol,
                kind: io::ErrorKind::WriteZero,
                os_code: None,
                message: "SOCKS5: proxy closed connection".to_owned(),
            }
        } else {
            ProxyError::Internal {
                message: "SOCKS5 on_write_zero called outside Writing state",
            }
        }
    }
}

fn append_target_address(
    connect_msg: &mut Vec<u8>,
    host: &str,
    dns: Socks5Dns,
    resolved_addr: Option<IpAddr>,
) -> Result<(), ProxyError> {
    let addr = match dns {
        Socks5Dns::Local => Some(resolved_addr.ok_or(ProxyError::Internal {
            message: "SOCKS5: resolved_addr required for Socks5Dns::Local",
        })?),
        Socks5Dns::Remote => host.parse().ok(),
    };
    if let Some(addr) = addr {
        match addr {
            //= references/rfc/rfc1928.txt#section-5
            //#        o  X'01'
            //#
            //# the address is a version-4 IP address, with a length of 4 octets
            IpAddr::V4(v4) => {
                connect_msg.push(ATYP_IPV4);
                connect_msg.extend_from_slice(&v4.octets());
            }
            //= references/rfc/rfc1928.txt#section-5
            //#        o  X'04'
            //#
            //# the address is a version-6 IP address, with a length of 16 octets.
            IpAddr::V6(v6) => {
                connect_msg.push(ATYP_IPV6);
                connect_msg.extend_from_slice(&v6.octets());
            }
        }
        return Ok(());
    }

    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(ProxyError::TargetHostnameTooLong {
            len: host_bytes.len(),
            max_len: 255,
        });
    }
    //= references/rfc/rfc1928.txt#section-5
    //#        o  X'03'
    //#
    //# the address field contains a fully-qualified domain name.  The first
    //# octet of the address field contains the number of octets of name that
    //# follow, there is no terminating NUL octet.
    connect_msg.push(ATYP_DOMAIN);
    connect_msg.push(host_bytes.len() as u8);
    connect_msg.extend_from_slice(host_bytes);
    Ok(())
}

fn socks5_eof(protocol: ProxyProtocol) -> ProxyError {
    ProxyError::Io {
        protocol,
        kind: io::ErrorKind::UnexpectedEof,
        os_code: None,
        message: "SOCKS5: proxy closed connection".to_owned(),
    }
}

/// RFC 1928 §3 client method-selection greeting.
//= references/rfc/rfc1928.txt#section-3
//# The VER field is set to X'05' for this version of the protocol.  The
//# NMETHODS field contains the number of method identifier octets that
//# appear in the METHODS field.
pub(crate) const fn method_greeting(has_auth: bool) -> &'static [u8] {
    if has_auth {
        &[SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USERNAME_PASSWORD]
    } else {
        &[SOCKS5_VERSION, 1, AUTH_NONE]
    }
}

/// Parse an RFC 1928 §3 server method-selection reply.
//= references/rfc/rfc1928.txt#section-3
//# The server selects from one of the methods given in METHODS, and
//# sends a METHOD selection message:
pub(crate) fn parse_method_selection_reply(
    protocol: ProxyProtocol,
    reply: &[u8],
    has_auth: bool,
) -> Result<Socks5AuthMethod, ProxyError> {
    if reply.len() < 2 {
        return Err(socks5_eof(protocol));
    }
    if reply[0] != SOCKS5_VERSION {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks5MethodVersion { version: reply[0] },
        ));
    }

    //= references/rfc/rfc1928.txt#section-3
    //# The values currently defined for METHOD are:
    //#
    //#        o  X'00' NO AUTHENTICATION REQUIRED
    //#        o  X'01' GSSAPI
    //#        o  X'02' USERNAME/PASSWORD
    //#        o  X'03' to X'7F' IANA ASSIGNED
    //#        o  X'80' to X'FE' RESERVED FOR PRIVATE METHODS
    //#        o  X'FF' NO ACCEPTABLE METHODS
    match reply[1] {
        AUTH_NONE => Ok(Socks5AuthMethod::None),
        AUTH_USERNAME_PASSWORD => {
            if !has_auth {
                return Err(ProxyError::Socks5Auth(
                    Socks5AuthFailure::CredentialsRequired,
                ));
            }
            Ok(Socks5AuthMethod::UsernamePassword)
        }
        //= references/rfc/rfc1928.txt#section-3
        //# If the selected METHOD is X'FF', none of the methods listed by the
        //# client are acceptable, and the client MUST close the connection.
        AUTH_NO_ACCEPTABLE => Err(ProxyError::Socks5Auth(
            Socks5AuthFailure::NoAcceptableMethod,
        )),
        other => Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnsupportedSocks5AuthMethod { method: other },
        )),
    }
}

/// Encode an RFC 1929 §2 username/password authentication subnegotiation request.
//= references/rfc/rfc1929.txt#section-2
//# The VER field contains the current version of the subnegotiation,
//# which is X'01'. The ULEN field contains the length of the UNAME field
//# that follows. The UNAME field contains the username as known to the
//# source operating system. The PLEN field contains the length of the
//# PASSWD field that follows. The PASSWD field contains the password
//# association with the given UNAME.
pub(crate) fn encode_username_password_request(
    username: &str,
    password: &str,
) -> Result<Vec<u8>, ProxyError> {
    if username.len() > 255 || password.len() > 255 {
        return Err(ProxyError::Socks5CredentialsTooLong);
    }
    let mut auth_msg = Vec::with_capacity(3 + username.len() + password.len());
    auth_msg.push(USERNAME_PASSWORD_VERSION);
    auth_msg.push(username.len() as u8);
    auth_msg.extend_from_slice(username.as_bytes());
    auth_msg.push(password.len() as u8);
    auth_msg.extend_from_slice(password.as_bytes());
    Ok(auth_msg)
}

/// Parse an RFC 1929 §2 username/password authentication reply.
pub(crate) fn parse_username_password_reply(
    protocol: ProxyProtocol,
    reply: &[u8],
) -> Result<(), ProxyError> {
    if reply.len() < 2 {
        return Err(socks5_eof(protocol));
    }
    if reply[0] != USERNAME_PASSWORD_VERSION {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks5AuthVersion { version: reply[0] },
        ));
    }
    //= references/rfc/rfc1929.txt#section-2
    //# A STATUS field of X'00' indicates success. If the server returns a
    //# `failure' (STATUS value other than X'00') status, it MUST close the
    //# connection.
    if reply[1] != 0x00 {
        return Err(ProxyError::Socks5Auth(
            Socks5AuthFailure::CredentialsRejected { status: reply[1] },
        ));
    }
    Ok(())
}

/// Encode an RFC 1928 §4 `CONNECT` request.
//= references/rfc/rfc1928.txt#section-4
//#      o  VER    protocol version: X'05'
//#      o  CMD
//#         o  CONNECT X'01'
//#         o  BIND X'02'
//#         o  UDP ASSOCIATE X'03'
//#      o  RSV    RESERVED
//#      o  ATYP   address type of following address
//#         o  IP V4 address: X'01'
//#         o  DOMAINNAME: X'03'
//#         o  IP V6 address: X'04'
//#      o  DST.ADDR       desired destination address
//#      o  DST.PORT desired destination port in network octet
//#         order
pub(crate) fn encode_connect_request(
    host: &str,
    port: u16,
    dns: Socks5Dns,
    resolved_addr: Option<IpAddr>,
) -> Result<Vec<u8>, ProxyError> {
    let mut connect_msg = Vec::with_capacity(32);
    connect_msg.push(SOCKS5_VERSION);
    connect_msg.push(CMD_CONNECT);
    connect_msg.push(0x00); // reserved
    append_target_address(&mut connect_msg, host, dns, resolved_addr)?;
    connect_msg.extend_from_slice(&port.to_be_bytes());
    Ok(connect_msg)
}

/// Parse the 4-byte RFC 1928 §6 `CONNECT` reply header in strict error order:
/// `VER == 0x05` -> `RSV == 0x00` -> `REP == 0x00` -> `ATYP`.
//= references/rfc/rfc1928.txt#section-6
//#      o  VER    protocol version: X'05'
//#      o  REP    Reply field:
//#         o  X'00' succeeded
//#         o  X'01' general SOCKS server failure
//#         o  X'02' connection not allowed by ruleset
//#         o  X'03' Network unreachable
//#         o  X'04' Host unreachable
//#         o  X'05' Connection refused
//#         o  X'06' TTL expired
//#         o  X'07' Command not supported
//#         o  X'08' Address type not supported
//#         o  X'09' to X'FF' unassigned
pub(crate) fn parse_connect_reply_header(
    protocol: ProxyProtocol,
    header: &[u8],
) -> Result<Socks5ReplyAddressKind, ProxyError> {
    if header.len() < 4 {
        return Err(socks5_eof(protocol));
    }
    if header[0] != SOCKS5_VERSION {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks5ReplyVersion { version: header[0] },
        ));
    }
    //= references/rfc/rfc1928.txt#section-6
    //# Fields marked RESERVED (RSV) must be set to X'00'.
    if header[2] != 0x00 {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks5ReservedByte { value: header[2] },
        ));
    }
    if header[1] != REPLY_SUCCESS {
        return Err(ProxyError::Socks5Rejected {
            code: Socks5ReplyCode::from_byte(header[1]),
        });
    }
    match header[3] {
        ATYP_IPV4 => Ok(Socks5ReplyAddressKind::Ipv4),
        ATYP_DOMAIN => Ok(Socks5ReplyAddressKind::Domain),
        ATYP_IPV6 => Ok(Socks5ReplyAddressKind::Ipv6),
        other => Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnknownSocks5AddressType { atyp: other },
        )),
    }
}

/// Parse the bound address and 2-octet port tail following an RFC 1928 §6
/// `CONNECT` reply header.
pub(crate) fn parse_bound_address_and_port(
    protocol: ProxyProtocol,
    kind: Socks5ReplyAddressKind,
    payload: &[u8],
) -> Result<(Socks5BoundAddress, u16, usize), ProxyError> {
    match kind {
        Socks5ReplyAddressKind::Ipv4 => {
            if payload.len() < 6 {
                return Err(socks5_eof(protocol));
            }
            let addr = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let port = u16::from_be_bytes([payload[4], payload[5]]);
            Ok((Socks5BoundAddress::Ipv4(addr), port, 6))
        }
        Socks5ReplyAddressKind::Domain => {
            let Some(&len_byte) = payload.first() else {
                return Err(socks5_eof(protocol));
            };
            let domain_len = usize::from(len_byte);
            let needed = 1 + domain_len + 2;
            if payload.len() < needed {
                return Err(socks5_eof(protocol));
            }
            let domain = payload[1..1 + domain_len].to_vec();
            let port = u16::from_be_bytes([payload[1 + domain_len], payload[2 + domain_len]]);
            Ok((Socks5BoundAddress::Domain(domain), port, needed))
        }
        Socks5ReplyAddressKind::Ipv6 => {
            if payload.len() < 18 {
                return Err(socks5_eof(protocol));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            let port = u16::from_be_bytes([payload[16], payload[17]]);
            Ok((Socks5BoundAddress::Ipv6(Ipv6Addr::from(octets)), port, 18))
        }
    }
}

#[cfg(any(test, feature = "__fuzz"))]
pub(crate) fn parse_connect_reply(
    reply: &[u8],
) -> Result<(Socks5BoundAddress, u16, usize), ProxyError> {
    let kind = parse_connect_reply_header(ProxyProtocol::Socks5, reply)?;
    let (addr, port, tail_len) =
        parse_bound_address_and_port(ProxyProtocol::Socks5, kind, &reply[4..])?;
    Ok((addr, port, 4 + tail_len))
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::proxy::{ProxyAuth, ProxyError, ProxyProtocol};

    use super::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, Socks5Action, Socks5AuthMethod, Socks5BoundAddress,
        Socks5Dns, Socks5Handshake, Socks5Reply, Socks5ReplyAddressKind,
        encode_connect_request as encode_connect,
        encode_username_password_request as encode_userpass, method_greeting as greeting,
        parse_connect_reply as parse_reply, parse_connect_reply_header as parse_reply_header,
        parse_method_selection_reply as parse_method,
        parse_username_password_reply as parse_userpass_reply,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzSocks5AuthMethod {
        None,
        UsernamePassword,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzSocks5Dns {
        Local,
        Remote,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FuzzSocks5BoundAddress {
        Ipv4(Ipv4Addr),
        Domain(Vec<u8>),
        Ipv6(Ipv6Addr),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzSocks5ErrorKind {
        Io,
        Authentication,
        Protocol,
        ConnectRejected { code: u8, retryable: bool },
    }

    impl From<ProxyError> for FuzzSocks5ErrorKind {
        fn from(error: ProxyError) -> Self {
            let retryable = error.is_target_connect_failure();
            match error {
                ProxyError::Io { .. } => Self::Io,
                ProxyError::Socks5Auth(_) | ProxyError::Socks5CredentialsTooLong => {
                    Self::Authentication
                }
                ProxyError::Socks5Rejected { code } => Self::ConnectRejected {
                    code: code.code(),
                    retryable,
                },
                _ => Self::Protocol,
            }
        }
    }

    impl From<Socks5AuthMethod> for FuzzSocks5AuthMethod {
        fn from(method: Socks5AuthMethod) -> Self {
            match method {
                Socks5AuthMethod::None => Self::None,
                Socks5AuthMethod::UsernamePassword => Self::UsernamePassword,
            }
        }
    }

    impl From<FuzzSocks5Dns> for Socks5Dns {
        fn from(dns: FuzzSocks5Dns) -> Self {
            match dns {
                FuzzSocks5Dns::Local => Self::Local,
                FuzzSocks5Dns::Remote => Self::Remote,
            }
        }
    }

    impl From<Socks5BoundAddress> for FuzzSocks5BoundAddress {
        fn from(addr: Socks5BoundAddress) -> Self {
            match addr {
                Socks5BoundAddress::Ipv4(v4) => Self::Ipv4(v4),
                Socks5BoundAddress::Domain(bytes) => Self::Domain(bytes),
                Socks5BoundAddress::Ipv6(v6) => Self::Ipv6(v6),
            }
        }
    }

    pub fn method_greeting(has_auth: bool) -> &'static [u8] {
        greeting(has_auth)
    }

    pub fn parse_method_selection_reply(
        reply: &[u8],
        has_auth: bool,
    ) -> Result<FuzzSocks5AuthMethod, FuzzSocks5ErrorKind> {
        parse_method(ProxyProtocol::Socks5, reply, has_auth)
            .map(FuzzSocks5AuthMethod::from)
            .map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn encode_username_password_request(
        username: &str,
        password: &str,
    ) -> Result<Vec<u8>, FuzzSocks5ErrorKind> {
        encode_userpass(username, password).map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn parse_username_password_reply(reply: &[u8]) -> Result<(), FuzzSocks5ErrorKind> {
        parse_userpass_reply(ProxyProtocol::Socks5, reply).map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn encode_connect_request(
        host: &str,
        port: u16,
        dns: FuzzSocks5Dns,
        resolved_addr: Option<IpAddr>,
    ) -> Result<Vec<u8>, FuzzSocks5ErrorKind> {
        encode_connect(host, port, dns.into(), resolved_addr).map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn parse_connect_reply_header(header: &[u8]) -> Result<u8, FuzzSocks5ErrorKind> {
        parse_reply_header(ProxyProtocol::Socks5, header)
            .map(|kind| match kind {
                Socks5ReplyAddressKind::Ipv4 => ATYP_IPV4,
                Socks5ReplyAddressKind::Domain => ATYP_DOMAIN,
                Socks5ReplyAddressKind::Ipv6 => ATYP_IPV6,
            })
            .map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn parse_connect_reply(
        reply: &[u8],
    ) -> Result<(FuzzSocks5BoundAddress, u16, usize), FuzzSocks5ErrorKind> {
        parse_reply(reply)
            .map(|(addr, port, consumed)| (addr.into(), port, consumed))
            .map_err(FuzzSocks5ErrorKind::from)
    }

    pub fn parse_full_handshake_replies(
        data: &[u8],
        has_auth: bool,
    ) -> Result<(FuzzSocks5AuthMethod, FuzzSocks5BoundAddress, u16, usize), FuzzSocks5ErrorKind>
    {
        let method = parse_method_selection_reply(data, has_auth)?;
        let mut offset = 2;
        if method == FuzzSocks5AuthMethod::UsernamePassword {
            parse_username_password_reply(&data[offset..])?;
            offset += 2;
        }
        let (addr, port, consumed) = parse_connect_reply(&data[offset..])?;
        Ok((method, addr, port, offset + consumed))
    }

    type DriveOutcome = (Vec<u8>, Result<(Socks5Reply, usize), ProxyError>);

    fn drive_with_splits(
        mut machine: Socks5Handshake<'_>,
        server_bytes: &[u8],
        write_step: usize,
        read_splits: &[usize],
    ) -> DriveOutcome {
        let mut written = Vec::new();
        let mut pending_flush_required = false;
        let mut pos = 0usize;
        let mut split_idx = 0usize;

        loop {
            match machine.action() {
                Ok(Socks5Action::Write(pending)) => {
                    pending_flush_required = true;
                    let take = if write_step == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_step)
                    };
                    written.extend_from_slice(&pending[..take]);
                    if let Err(err) = machine.advance_tx(take) {
                        return (written, Err(err));
                    }
                }
                Ok(Socks5Action::Flush) => {
                    assert!(pending_flush_required, "SOCKS5 requested unexpected flush");
                    pending_flush_required = false;
                    if let Err(err) = machine.on_flushed() {
                        return (written, Err(err));
                    }
                }
                Ok(Socks5Action::Read { max_bytes }) => {
                    assert!(!pending_flush_required, "SOCKS5 read before flush");
                    assert_eq!(machine.read_hint(), Some(max_bytes));
                    assert!(max_bytes > 0);
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, Err(err));
                    }
                    let chunk_len = match read_splits.get(split_idx).copied() {
                        Some(0) | None => server_bytes.len() - pos,
                        Some(n) => (server_bytes.len() - pos).min(n),
                    };
                    split_idx += 1;
                    let chunk = &server_bytes[pos..pos + chunk_len];
                    match machine.feed(chunk) {
                        Ok(consumed) => {
                            assert!(consumed <= chunk.len());
                            pos += consumed;
                        }
                        Err(err) => return (written, Err(err)),
                    }
                }
                Ok(Socks5Action::Complete(reply)) => {
                    assert_eq!(machine.read_hint(), None);
                    return (written, Ok((reply.clone(), pos)));
                }
                Err(err) => return (written, Err(err)),
            }
        }
    }

    /// Verify strict chunk-boundary invariance for [`Socks5Handshake`] across
    /// whole-buffer, 1-byte, and arbitrary fuzz-driven splits.
    pub fn check_socks5_state_machine_chunk_invariance(
        host: &str,
        port: u16,
        dns: FuzzSocks5Dns,
        resolved_addr: Option<IpAddr>,
        auth: Option<(&str, &str)>,
        server_bytes: &[u8],
        read_splits: &[usize],
    ) {
        let auth_owned = auth.map(|(u, p)| ProxyAuth {
            username: u.to_owned(),
            password: p.to_owned(),
        });
        let dns_mode: Socks5Dns = dns.into();
        let one_splits = vec![1usize; server_bytes.len().saturating_add(1)];

        let (tx_whole, res_whole) = drive_with_splits(
            Socks5Handshake::new(host, port, auth_owned.as_ref(), dns_mode, resolved_addr),
            server_bytes,
            0,
            &[],
        );
        let (tx_one, res_one) = drive_with_splits(
            Socks5Handshake::new(host, port, auth_owned.as_ref(), dns_mode, resolved_addr),
            server_bytes,
            1,
            &one_splits,
        );
        let (tx_split, res_split) = drive_with_splits(
            Socks5Handshake::new(host, port, auth_owned.as_ref(), dns_mode, resolved_addr),
            server_bytes,
            3,
            read_splits,
        );

        assert_eq!(tx_whole, tx_one, "SOCKS5 outbound bytes diverged");
        assert_eq!(tx_whole, tx_split, "SOCKS5 outbound bytes diverged");
        assert_eq!(res_whole, res_one, "SOCKS5 whole vs 1-byte result diverged");
        assert_eq!(
            res_whole, res_split,
            "SOCKS5 whole vs arbitrary-split result diverged"
        );

        let local_missing_addr = dns_mode == Socks5Dns::Local && resolved_addr.is_none();
        if let Err(err) = &res_whole
            && !local_missing_addr
        {
            assert!(
                !matches!(err, ProxyError::Internal { .. }),
                "valid SOCKS5 state-machine drive produced internal error: {err:?}"
            );
        }

        // Cross-check against standalone wire codecs and parse_full_handshake_replies.
        let expected_greeting = greeting(auth_owned.is_some());
        assert!(
            tx_whole.starts_with(expected_greeting),
            "SOCKS5 outbound wire bytes missing greeting prefix"
        );
        let expected_auth = auth_owned
            .as_ref()
            .map(|a| encode_userpass(&a.username, &a.password));
        let expected_connect = encode_connect(host, port, dns_mode, resolved_addr);
        let parsed_full = parse_full_handshake_replies(server_bytes, auth_owned.is_some());

        match (&res_whole, &parsed_full) {
            (Ok((reply, consumed)), Ok((method, exp_addr, exp_port, exp_consumed))) => {
                assert!(*consumed <= server_bytes.len());
                assert_eq!(*consumed, *exp_consumed);
                assert_eq!(
                    FuzzSocks5BoundAddress::from(reply.bound_addr.clone()),
                    *exp_addr
                );
                assert_eq!(reply.bound_port, *exp_port);
                let mut expected_tx = expected_greeting.to_vec();
                if *method == FuzzSocks5AuthMethod::UsernamePassword
                    && let Some(Ok(auth_tx)) = &expected_auth
                {
                    expected_tx.extend_from_slice(auth_tx);
                }
                if let Ok(connect_tx) = &expected_connect {
                    expected_tx.extend_from_slice(connect_tx);
                }
                assert_eq!(
                    tx_whole, expected_tx,
                    "SOCKS5 state-machine outbound wire bytes diverged from codecs"
                );
            }
            (Ok(_), Err(parse_err)) => {
                assert!(
                    parsed_full.is_ok(),
                    "SOCKS5 state machine succeeded where parse_full_handshake_replies failed: {parse_err:?}"
                );
            }
            (Err(err), Ok((method, _, _, _))) => {
                let auth_encode_failed = *method == FuzzSocks5AuthMethod::UsernamePassword
                    && matches!(expected_auth, Some(Err(_)));
                let connect_encode_failed = expected_connect.is_err();
                assert!(
                    auth_encode_failed || connect_encode_failed,
                    "SOCKS5 state machine failed on valid server replies and valid client inputs: {err:?}"
                );
            }
            (Err(_), Err(_)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_reply() -> Vec<u8> {
        let mut v = vec![SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x01];
        v.extend_from_slice(&[127, 0, 0, 1]);
        v.extend_from_slice(&[0x00, 0x50]);
        v
    }

    fn domain_reply(domain: &str) -> Vec<u8> {
        let mut v = vec![SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x03];
        v.push(domain.len() as u8);
        v.extend_from_slice(domain.as_bytes());
        v.extend_from_slice(&[0x00, 0x50]);
        v
    }

    fn ipv6_reply() -> Vec<u8> {
        let mut v = vec![SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x04];
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(&[0x00, 0x50]);
        v
    }

    fn drive_sync(
        mut machine: Socks5Handshake<'_>,
        server_bytes: &[u8],
        write_chunk: usize,
        read_chunk: usize,
    ) -> (Vec<u8>, usize, usize, Result<Socks5Reply, ProxyError>) {
        let mut written = Vec::new();
        let mut flushes = 0usize;
        let mut awaiting_flush = false;
        let mut pos = 0usize;

        loop {
            match machine.action() {
                Ok(Socks5Action::Write(pending)) => {
                    awaiting_flush = true;
                    let n = if write_chunk == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_chunk)
                    };
                    written.extend_from_slice(&pending[..n]);
                    machine.advance_tx(n).unwrap();
                }
                Ok(Socks5Action::Flush) => {
                    assert!(awaiting_flush, "unexpected flush");
                    awaiting_flush = false;
                    flushes += 1;
                    machine.on_flushed().unwrap();
                }
                Ok(Socks5Action::Read { max_bytes }) => {
                    assert!(!awaiting_flush, "read before flush");
                    assert_eq!(machine.read_hint(), Some(max_bytes));
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, flushes, pos, Err(err));
                    }
                    let n = if read_chunk == 0 {
                        server_bytes.len() - pos
                    } else {
                        (server_bytes.len() - pos).min(read_chunk)
                    };
                    match machine.feed(&server_bytes[pos..pos + n]) {
                        Ok(consumed) => pos += consumed,
                        Err(err) => return (written, flushes, pos, Err(err)),
                    }
                }
                Ok(Socks5Action::Complete(reply)) => {
                    assert_eq!(machine.read_hint(), None);
                    return (written, flushes, pos, Ok(reply.clone()));
                }
                Err(err) => return (written, flushes, pos, Err(err)),
            }
        }
    }

    //= references/rfc/rfc1928.txt#section-5
    //= type=test
    //#        o  X'01'
    //#
    //# the address is a version-4 IP address, with a length of 4 octets
    //= references/rfc/rfc1928.txt#section-5
    //= type=test
    //#        o  X'04'
    //#
    //# the address is a version-6 IP address, with a length of 16 octets.
    #[test]
    fn remote_dns_encodes_ip_literals_as_addresses() {
        let mut ipv4 = Vec::new();
        append_target_address(&mut ipv4, "192.0.2.4", Socks5Dns::Remote, None).unwrap();
        assert_eq!(ipv4, [ATYP_IPV4, 192, 0, 2, 4]);

        let mut ipv6 = Vec::new();
        append_target_address(&mut ipv6, "2001:db8::1", Socks5Dns::Remote, None).unwrap();
        assert_eq!(ipv6[0], ATYP_IPV6);
        assert_eq!(
            &ipv6[1..],
            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
        );
    }

    //= references/rfc/rfc1928.txt#section-5
    //= type=test
    //#        o  X'03'
    //#
    //# the address field contains a fully-qualified domain name.  The first
    //# octet of the address field contains the number of octets of name that
    //# follow, there is no terminating NUL octet.
    #[test]
    fn remote_dns_keeps_hostnames_as_domains() {
        let mut target = Vec::new();
        append_target_address(&mut target, "example.test", Socks5Dns::Remote, None).unwrap();
        assert_eq!(target[0], ATYP_DOMAIN);
        assert_eq!(target[1], 12);
        assert_eq!(&target[2..], b"example.test");
    }

    #[test]
    fn only_target_connect_rejections_are_retryable() {
        for code in [0x03, 0x04, 0x05, 0x06, 0x08] {
            let error = ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::from_byte(code),
            };
            assert!(error.is_target_connect_failure(), "code 0x{code:02x}");
        }

        for code in [0x01, 0x02, 0x07, 0x09] {
            let error = ProxyError::Socks5Rejected {
                code: Socks5ReplyCode::from_byte(code),
            };
            assert!(!error.is_target_connect_failure(), "code 0x{code:02x}");
        }

        assert!(
            !ProxyError::Socks5Auth(Socks5AuthFailure::CredentialsRejected { status: 0x01 })
                .is_target_connect_failure()
        );
        assert!(
            !ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5ReplyVersion {
                version: 0x04
            })
            .is_target_connect_failure()
        );
        assert!(
            !ProxyError::Io {
                protocol: ProxyProtocol::Socks5,
                kind: io::ErrorKind::UnexpectedEof,
                os_code: None,
                message: "transport closed".to_owned(),
            }
            .is_target_connect_failure()
        );
    }

    //= references/rfc/rfc1928.txt#section-3
    //= type=test
    //# The VER field is set to X'05' for this version of the protocol.  The
    //# NMETHODS field contains the number of method identifier octets that
    //# appear in the METHODS field.
    //= references/rfc/rfc1928.txt#section-3
    //= type=test
    //# The server selects from one of the methods given in METHODS, and
    //# sends a METHOD selection message:
    //= references/rfc/rfc1928.txt#section-3
    //= type=test
    //# The values currently defined for METHOD are:
    //#
    //#        o  X'00' NO AUTHENTICATION REQUIRED
    //#        o  X'01' GSSAPI
    //#        o  X'02' USERNAME/PASSWORD
    //#        o  X'03' to X'7F' IANA ASSIGNED
    //#        o  X'80' to X'FE' RESERVED FOR PRIVATE METHODS
    //#        o  X'FF' NO ACCEPTABLE METHODS
    //= references/rfc/rfc1928.txt#section-4
    //= type=test
    //#      o  VER    protocol version: X'05'
    //#      o  CMD
    //#         o  CONNECT X'01'
    //#         o  BIND X'02'
    //#         o  UDP ASSOCIATE X'03'
    //#      o  RSV    RESERVED
    //#      o  ATYP   address type of following address
    //#         o  IP V4 address: X'01'
    //#         o  DOMAINNAME: X'03'
    //#         o  IP V6 address: X'04'
    //#      o  DST.ADDR       desired destination address
    //#      o  DST.PORT desired destination port in network octet
    //#         order
    //= references/rfc/rfc1928.txt#section-6
    //= type=test
    //# If the reply code (REP value of X'00') indicates a success, and the
    //# request was either a BIND or a CONNECT, the client may now start
    //# passing data.
    #[test]
    fn handshake_connect_framing_and_data_handoff_chunk_invariant() {
        let mut server_bytes = vec![SOCKS5_VERSION, AUTH_NONE];
        server_bytes.extend_from_slice(&ipv4_reply());
        server_bytes.extend_from_slice(b"HTTP/1.1 200 OK\r\n");

        let expected_tx = [
            SOCKS5_VERSION,
            1,
            AUTH_NONE,
            SOCKS5_VERSION,
            CMD_CONNECT,
            0x00,
            ATYP_DOMAIN,
            7,
            b't',
            b'e',
            b's',
            b't',
            b'.',
            b'i',
            b'o',
            0x1F,
            0x90,
        ];

        for (w, r) in [(0, 0), (1, 1), (2, 3), (5, 7)] {
            let machine = Socks5Handshake::new("test.io", 8080, None, Socks5Dns::Remote, None);
            assert_eq!(machine.protocol(), ProxyProtocol::Socks5h);
            let (tx, flushes, consumed, res) = drive_sync(machine, &server_bytes, w, r);
            assert_eq!(tx, expected_tx);
            assert_eq!(flushes, 2);
            assert_eq!(consumed, 12);
            assert_eq!(&server_bytes[consumed..], b"HTTP/1.1 200 OK\r\n");
            assert_eq!(
                res.unwrap(),
                Socks5Reply {
                    bound_addr: Socks5BoundAddress::Ipv4(Ipv4Addr::LOCALHOST),
                    bound_port: 80,
                }
            );
        }
    }

    //= references/rfc/rfc1929.txt#section-2
    //= type=test
    //# The VER field contains the current version of the subnegotiation,
    //# which is X'01'. The ULEN field contains the length of the UNAME field
    //# that follows. The UNAME field contains the username as known to the
    //# source operating system. The PLEN field contains the length of the
    //# PASSWD field that follows. The PASSWD field contains the password
    //# association with the given UNAME.
    #[test]
    fn handshake_auth_subneg_message_format_and_success() {
        let auth = ProxyAuth {
            username: "admin".into(),
            password: "s3cr3t-password".into(),
        };
        let mut server = vec![
            SOCKS5_VERSION,
            AUTH_USERNAME_PASSWORD,
            USERNAME_PASSWORD_VERSION,
            0x00,
        ];
        server.extend_from_slice(&domain_reply("bound.host"));
        server.extend_from_slice(b"TAIL");

        for (w, r) in [(0, 0), (1, 1), (3, 2)] {
            let machine =
                Socks5Handshake::new("target.com", 443, Some(&auth), Socks5Dns::Remote, None);
            let (tx, flushes, consumed, res) = drive_sync(machine, &server, w, r);
            assert_eq!(flushes, 3);
            assert_eq!(
                &tx[..4],
                &[SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USERNAME_PASSWORD]
            );
            assert_eq!(tx[4], USERNAME_PASSWORD_VERSION);
            assert_eq!(tx[5], 5);
            assert_eq!(&tx[6..11], b"admin");
            assert_eq!(usize::from(tx[11]), auth.password.len());
            assert_eq!(&tx[12..12 + auth.password.len()], auth.password.as_bytes());
            assert_eq!(&server[consumed..], b"TAIL");
            assert_eq!(
                res.unwrap(),
                Socks5Reply {
                    bound_addr: Socks5BoundAddress::Domain(b"bound.host".to_vec()),
                    bound_port: 80,
                }
            );
        }
    }

    //= references/rfc/rfc1929.txt#section-2
    //= type=test
    //# A STATUS field of X'00' indicates success. If the server returns a
    //# `failure' (STATUS value other than X'00') status, it MUST close the
    //# connection.
    #[test]
    fn handshake_auth_failed_and_bad_auth_version() {
        let auth = ProxyAuth {
            username: "user".into(),
            password: "pw".into(),
        };

        let machine = Socks5Handshake::new("example.com", 80, Some(&auth), Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(
            machine,
            &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD, 0x01, 0x01],
            0,
            1,
        );
        let err = res.unwrap_err();
        assert_eq!(
            err,
            ProxyError::Socks5Auth(Socks5AuthFailure::CredentialsRejected { status: 0x01 })
        );
        assert!(err.to_string().contains("authentication failed"));

        // Wrong RFC 1929 version byte (0x02 instead of 0x01) with status 0x00.
        let machine = Socks5Handshake::new("example.com", 80, Some(&auth), Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(
            machine,
            &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD, 0x02, 0x00],
            0,
            1,
        );
        let err = res.unwrap_err();
        assert_eq!(
            err,
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5AuthVersion {
                version: 0x02
            })
        );
        assert!(
            err.to_string()
                .contains("unexpected authentication version")
        );
    }

    //= references/rfc/rfc1928.txt#section-3
    //= type=test
    //# If the selected METHOD is X'FF', none of the methods listed by the
    //# client are acceptable, and the client MUST close the connection.
    #[test]
    fn handshake_rejects_no_acceptable_method_and_bad_method_selection() {
        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (tx, _, _, res) = drive_sync(machine, &[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE], 0, 1);
        assert_eq!(tx, [SOCKS5_VERSION, 1, AUTH_NONE]);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::Socks5Auth(Socks5AuthFailure::NoAcceptableMethod)
        );

        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(machine, &[0x04, AUTH_NONE], 0, 1);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5MethodVersion {
                version: 0x04
            })
        );

        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(machine, &[SOCKS5_VERSION, 0x03], 0, 1);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::SocksProtocol(SocksProtocolKind::UnsupportedSocks5AuthMethod {
                method: 0x03
            })
        );

        // Auth required by server when client offered only NO_AUTH.
        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(machine, &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD], 0, 1);
        let err = res.unwrap_err();
        assert_eq!(
            err,
            ProxyError::Socks5Auth(Socks5AuthFailure::CredentialsRequired)
        );
        assert!(err.to_string().contains("server requires auth"));
    }

    //= references/rfc/rfc1928.txt#section-6
    //= type=test
    //#      o  VER    protocol version: X'05'
    //#      o  REP    Reply field:
    //#         o  X'00' succeeded
    //#         o  X'01' general SOCKS server failure
    //#         o  X'02' connection not allowed by ruleset
    //#         o  X'03' Network unreachable
    //#         o  X'04' Host unreachable
    //#         o  X'05' Connection refused
    //#         o  X'06' TTL expired
    //#         o  X'07' Command not supported
    //#         o  X'08' Address type not supported
    //#         o  X'09' to X'FF' unassigned
    //= references/rfc/rfc1928.txt#section-6
    //= type=test
    //# Fields marked RESERVED (RSV) must be set to X'00'.
    #[test]
    fn handshake_validates_reply_version_reserved_status_codes_and_order() {
        // Bad version checked before RSV/REP/ATYP.
        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(
            machine,
            &[SOCKS5_VERSION, AUTH_NONE, 0x04, 0x05, 0x01, 0x99],
            0,
            1,
        );
        assert_eq!(
            res.unwrap_err(),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5ReplyVersion {
                version: 0x04
            })
        );

        // Non-zero RSV checked before REP/ATYP.
        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(
            machine,
            &[SOCKS5_VERSION, AUTH_NONE, SOCKS5_VERSION, 0x05, 0x01, 0x99],
            0,
            1,
        );
        assert_eq!(
            res.unwrap_err(),
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks5ReservedByte {
                value: 0x01
            })
        );

        // Non-zero REP fails immediately on the 4-byte header (even with unknown ATYP and no bound addr).
        for (code, expected) in [
            (0x01, "general failure"),
            (0x02, "connection not allowed by ruleset"),
            (0x03, "network unreachable"),
            (0x04, "host unreachable"),
            (0x05, "connection refused"),
            (0x06, "TTL expired"),
            (0x07, "command not supported"),
            (0x08, "address type not supported"),
            (0x09, "unknown error"),
        ] {
            let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
            let (_, _, _, res) = drive_sync(
                machine,
                &[SOCKS5_VERSION, AUTH_NONE, SOCKS5_VERSION, code, 0x00, 0x99],
                0,
                1,
            );
            let err = res.unwrap_err();
            assert!(
                matches!(
                    err,
                    ProxyError::Socks5Rejected { code: got }
                        if got.code() == code && got.description() == expected
                ),
                "unexpected error for REP 0x{code:02x}: {err:?}"
            );
        }

        // Unknown ATYP when VER/RSV/REP are valid.
        let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        let (_, _, _, res) = drive_sync(
            machine,
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                0x05,
            ],
            0,
            1,
        );
        assert_eq!(
            res.unwrap_err(),
            ProxyError::SocksProtocol(SocksProtocolKind::UnknownSocks5AddressType { atyp: 0x05 })
        );
    }

    #[test]
    fn deferred_auth_and_connect_validation_occur_at_stage_entry() {
        // Oversized credentials succeed if server selects NO_AUTH (0x00),
        // and fail with Socks5CredentialsTooLong only when server selects 0x02.
        let big_auth = ProxyAuth {
            username: "u".repeat(256),
            password: "p".to_owned(),
        };
        let mut no_auth_server = vec![SOCKS5_VERSION, AUTH_NONE];
        no_auth_server.extend_from_slice(&ipv4_reply());
        let machine =
            Socks5Handshake::new("example.com", 80, Some(&big_auth), Socks5Dns::Remote, None);
        let (tx, _, _, res) = drive_sync(machine, &no_auth_server, 0, 0);
        assert!(res.is_ok());
        assert_eq!(
            &tx[..4],
            &[SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USERNAME_PASSWORD]
        );

        let machine =
            Socks5Handshake::new("example.com", 80, Some(&big_auth), Socks5Dns::Remote, None);
        let (tx, flushes, _, res) =
            drive_sync(machine, &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD], 0, 1);
        assert_eq!(tx, [SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USERNAME_PASSWORD]);
        assert_eq!(flushes, 1);
        assert_eq!(res.unwrap_err(), ProxyError::Socks5CredentialsTooLong);

        // Long hostname fails only upon entering Stage 3 (after greeting + reply).
        let long_host = "a".repeat(256);
        let machine = Socks5Handshake::new(&long_host, 80, None, Socks5Dns::Remote, None);
        let (tx, flushes, _, res) = drive_sync(machine, &[SOCKS5_VERSION, AUTH_NONE], 0, 1);
        assert_eq!(tx, [SOCKS5_VERSION, 1, AUTH_NONE]);
        assert_eq!(flushes, 1);
        assert_eq!(
            res.unwrap_err(),
            ProxyError::TargetHostnameTooLong {
                len: 256,
                max_len: 255
            }
        );
    }

    #[test]
    fn local_dns_encodes_ipv4_and_ipv6_and_handles_ipv6_reply() {
        let mut server = vec![SOCKS5_VERSION, AUTH_NONE];
        server.extend_from_slice(&ipv4_reply());
        let machine = Socks5Handshake::new(
            "localhost",
            8080,
            None,
            Socks5Dns::Local,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        );
        assert_eq!(machine.protocol(), ProxyProtocol::Socks5);
        let (tx, _, _, res) = drive_sync(machine, &server, 0, 0);
        assert!(res.is_ok());
        assert_eq!(
            &tx[3..],
            &[
                SOCKS5_VERSION,
                CMD_CONNECT,
                0x00,
                ATYP_IPV4,
                127,
                0,
                0,
                1,
                0x1F,
                0x90
            ]
        );

        let mut server_v6 = vec![SOCKS5_VERSION, AUTH_NONE];
        server_v6.extend_from_slice(&ipv6_reply());
        let machine = Socks5Handshake::new(
            "::1",
            8080,
            None,
            Socks5Dns::Local,
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        );
        let (tx, _, _, res) = drive_sync(machine, &server_v6, 1, 1);
        assert_eq!(
            res.unwrap(),
            Socks5Reply {
                bound_addr: Socks5BoundAddress::Ipv6(Ipv6Addr::UNSPECIFIED),
                bound_port: 80,
            }
        );
        assert_eq!(&tx[3..7], &[SOCKS5_VERSION, CMD_CONNECT, 0x00, ATYP_IPV6]);
        assert_eq!(&tx[7..23], &Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&tx[23..25], &[0x1F, 0x90]);
    }

    #[test]
    fn read_hint_tracks_exact_stage_sizes_for_all_bound_address_types() {
        let auth = ProxyAuth {
            username: "u".into(),
            password: "p".into(),
        };
        let mut m = Socks5Handshake::new("example.com", 443, Some(&auth), Socks5Dns::Remote, None);
        assert_eq!(m.read_hint(), None);
        // Write & flush greeting.
        let n = match m.action().unwrap() {
            Socks5Action::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(n).unwrap();
        assert_eq!(m.action().unwrap(), Socks5Action::Flush);
        m.on_flushed().unwrap();
        assert_eq!(m.read_hint(), Some(2));
        assert_eq!(m.feed(&[SOCKS5_VERSION]).unwrap(), 1);
        assert_eq!(m.read_hint(), Some(1));
        assert_eq!(m.feed(&[AUTH_USERNAME_PASSWORD]).unwrap(), 1);
        assert_eq!(m.read_hint(), None);

        // Write & flush auth.
        let n = match m.action().unwrap() {
            Socks5Action::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(n).unwrap();
        assert_eq!(m.action().unwrap(), Socks5Action::Flush);
        m.on_flushed().unwrap();
        assert_eq!(m.read_hint(), Some(2));
        assert_eq!(m.feed(&[0x01, 0x00]).unwrap(), 2);
        assert_eq!(m.read_hint(), None);

        // Write & flush CONNECT.
        let n = match m.action().unwrap() {
            Socks5Action::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(n).unwrap();
        assert_eq!(m.action().unwrap(), Socks5Action::Flush);
        m.on_flushed().unwrap();
        assert_eq!(m.read_hint(), Some(4));

        // Feed CONNECT header for domain reply.
        assert_eq!(
            m.feed(&[SOCKS5_VERSION, 0x00, 0x00, ATYP_DOMAIN]).unwrap(),
            4
        );
        assert_eq!(m.read_hint(), Some(1));
        assert_eq!(m.feed(&[]).unwrap(), 0);
        assert_eq!(m.read_hint(), Some(1));
        assert_eq!(m.feed(&[5]).unwrap(), 1);
        assert_eq!(m.read_hint(), Some(7));
        assert_eq!(m.feed(b"a.b").unwrap(), 3);
        assert_eq!(m.read_hint(), Some(4));
        assert_eq!(m.feed(&[b'.', b'c', 0x01, 0xBB, b'X', b'Y']).unwrap(), 4);
        assert_eq!(m.read_hint(), None);
        assert_eq!(
            m.action().unwrap(),
            Socks5Action::Complete(&Socks5Reply {
                bound_addr: Socks5BoundAddress::Domain(b"a.b.c".to_vec()),
                bound_port: 443,
            })
        );

        // IPv4 bound address read_hint progression (6 -> 4 -> 0/None).
        let mut m4 = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m4.advance_tx(3).unwrap();
        m4.on_flushed().unwrap();
        assert_eq!(m4.feed(&[SOCKS5_VERSION, AUTH_NONE]).unwrap(), 2);
        let connect_len = match m4.action().unwrap() {
            Socks5Action::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m4.advance_tx(connect_len).unwrap();
        m4.on_flushed().unwrap();
        assert_eq!(m4.read_hint(), Some(4));
        assert_eq!(
            m4.feed(&[SOCKS5_VERSION, 0x00, 0x00, ATYP_IPV4]).unwrap(),
            4
        );
        assert_eq!(m4.read_hint(), Some(6));
        assert_eq!(m4.feed(&[127, 0]).unwrap(), 2);
        assert_eq!(m4.read_hint(), Some(4));
        assert_eq!(m4.feed(&[0, 1, 0x00, 0x50, b'T']).unwrap(), 4);
        assert_eq!(m4.read_hint(), None);
        assert_eq!(
            m4.action().unwrap(),
            Socks5Action::Complete(&Socks5Reply {
                bound_addr: Socks5BoundAddress::Ipv4(Ipv4Addr::LOCALHOST),
                bound_port: 80,
            })
        );

        // IPv6 bound address read_hint progression (18 -> 10 -> 0/None).
        let mut m6 = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m6.advance_tx(3).unwrap();
        m6.on_flushed().unwrap();
        assert_eq!(m6.feed(&[SOCKS5_VERSION, AUTH_NONE]).unwrap(), 2);
        m6.advance_tx(connect_len).unwrap();
        m6.on_flushed().unwrap();
        assert_eq!(
            m6.feed(&[SOCKS5_VERSION, 0x00, 0x00, ATYP_IPV6]).unwrap(),
            4
        );
        assert_eq!(m6.read_hint(), Some(18));
        assert_eq!(m6.feed(&[0u8; 8]).unwrap(), 8);
        assert_eq!(m6.read_hint(), Some(10));
        let mut tail = [0u8; 10];
        tail[7] = 1;
        tail[8] = 0x01;
        tail[9] = 0xBB;
        assert_eq!(m6.feed(&tail).unwrap(), 10);
        assert_eq!(m6.read_hint(), None);
        assert_eq!(
            m6.action().unwrap(),
            Socks5Action::Complete(&Socks5Reply {
                bound_addr: Socks5BoundAddress::Ipv6(Ipv6Addr::LOCALHOST),
                bound_port: 443,
            })
        );

        // Domain boundary lengths: domain_len == 0 (hint = 2) and domain_len == 255 (hint = 257).
        for domain_len in [0usize, 255usize] {
            let mut md = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
            md.advance_tx(3).unwrap();
            md.on_flushed().unwrap();
            assert_eq!(md.feed(&[SOCKS5_VERSION, AUTH_NONE]).unwrap(), 2);
            md.advance_tx(connect_len).unwrap();
            md.on_flushed().unwrap();
            assert_eq!(
                md.feed(&[SOCKS5_VERSION, 0x00, 0x00, ATYP_DOMAIN]).unwrap(),
                4
            );
            assert_eq!(md.read_hint(), Some(1));
            assert_eq!(md.feed(&[domain_len as u8]).unwrap(), 1);
            assert_eq!(md.read_hint(), Some(domain_len + 2));
            let mut body = vec![b'd'; domain_len];
            body.extend_from_slice(&[0x1F, 0x90]);
            assert_eq!(md.feed(&body).unwrap(), domain_len + 2);
            assert_eq!(md.read_hint(), None);
            assert_eq!(
                md.action().unwrap(),
                Socks5Action::Complete(&Socks5Reply {
                    bound_addr: Socks5BoundAddress::Domain(vec![b'd'; domain_len]),
                    bound_port: 8080,
                })
            );
        }
    }

    #[test]
    fn deferred_password_too_long_and_local_dns_missing_addr() {
        let long_pw_auth = ProxyAuth {
            username: "user".into(),
            password: "p".repeat(256),
        };
        let m = Socks5Handshake::new(
            "example.com",
            80,
            Some(&long_pw_auth),
            Socks5Dns::Remote,
            None,
        );
        let (_, _, _, res) = drive_sync(m, &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD], 0, 1);
        assert_eq!(res.unwrap_err(), ProxyError::Socks5CredentialsTooLong);

        let m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Local, None);
        let (_, _, _, res) = drive_sync(m, &[SOCKS5_VERSION, AUTH_NONE], 0, 1);
        assert!(matches!(res.unwrap_err(), ProxyError::Internal { .. }));
    }

    #[test]
    fn eof_at_every_stage_and_out_of_phase_poisoning() {
        let truncated_inputs: &[&[u8]] = &[
            &[],
            &[SOCKS5_VERSION],
            &[SOCKS5_VERSION, AUTH_NONE],
            &[SOCKS5_VERSION, AUTH_NONE, SOCKS5_VERSION],
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                ATYP_IPV4,
                127,
                0,
                0,
            ],
            // EOF right at ReadingBoundDomainLen (0 bytes after ATYP_DOMAIN).
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                ATYP_DOMAIN,
            ],
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                ATYP_DOMAIN,
                4,
                b'a',
                b'b',
            ],
            // EOF mid-port after complete domain octets (1 of 2 port bytes).
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                ATYP_DOMAIN,
                2,
                b'o',
                b'k',
                0x00,
            ],
            &[
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                REPLY_SUCCESS,
                0x00,
                ATYP_IPV6,
                0,
                0,
                0,
                0,
            ],
        ];
        for bytes in truncated_inputs {
            let machine = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
            let (_, _, _, res) = drive_sync(machine, bytes, 0, 1);
            assert_eq!(
                res.unwrap_err().io_kind(),
                Some(io::ErrorKind::UnexpectedEof),
                "expected EOF for {bytes:?}"
            );
        }

        // EOF during ReadingAuthReply (0 bytes and 1 byte of the 2-byte RFC 1929 reply).
        let auth = ProxyAuth {
            username: "u".into(),
            password: "p".into(),
        };
        for auth_eof in [
            &[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD][..],
            &[
                SOCKS5_VERSION,
                AUTH_USERNAME_PASSWORD,
                USERNAME_PASSWORD_VERSION,
            ][..],
        ] {
            let m = Socks5Handshake::new("example.com", 80, Some(&auth), Socks5Dns::Remote, None);
            let (_, _, _, res) = drive_sync(m, auth_eof, 0, 1);
            assert_eq!(
                res.unwrap_err().io_kind(),
                Some(io::ErrorKind::UnexpectedEof),
                "expected auth EOF for {auth_eof:?}"
            );
        }

        // Valid WriteZero in WritingGreeting, then post-Failed calls stay poisoned.
        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert_eq!(m.on_write_zero().io_kind(), Some(io::ErrorKind::WriteZero));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Out-of-phase calls in Writing, Flushing, Reading, and Complete states.
        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert!(matches!(m.feed(b"x"), Err(ProxyError::Internal { .. })));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert!(matches!(m.on_flushed(), Err(ProxyError::Internal { .. })));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert!(matches!(m.advance_tx(0), Err(ProxyError::Internal { .. })));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        assert!(matches!(m.advance_tx(4), Err(ProxyError::Internal { .. })));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m.advance_tx(3).unwrap();
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m.advance_tx(3).unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m.advance_tx(3).unwrap();
        m.on_flushed().unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Post-Complete calls poison to Failed.
        let mut m = Socks5Handshake::new("example.com", 80, None, Socks5Dns::Remote, None);
        m.advance_tx(3).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(&[SOCKS5_VERSION, AUTH_NONE]).unwrap(), 2);
        let connect_len = match m.action().unwrap() {
            Socks5Action::Write(b) => b.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        m.advance_tx(connect_len).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(&ipv4_reply()).unwrap(), 10);
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
    }

    #[test]
    fn pure_connect_reply_parser_extracts_all_address_types() {
        let ipv4 = [
            SOCKS5_VERSION,
            REPLY_SUCCESS,
            0,
            ATYP_IPV4,
            192,
            0,
            2,
            7,
            0x01,
            0xBB,
            0xFF,
        ];
        let (addr, port, consumed) = parse_connect_reply(&ipv4).unwrap();
        assert_eq!(addr, Socks5BoundAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 7)));
        assert_eq!(port, 443);
        assert_eq!(consumed, 10);

        let domain = domain_reply("bound.example");
        let (addr, port, consumed) = parse_connect_reply(&domain).unwrap();
        assert_eq!(addr, Socks5BoundAddress::Domain(b"bound.example".to_vec()));
        assert_eq!(port, 80);
        assert_eq!(consumed, domain.len());

        let ipv6 = ipv6_reply();
        let (addr, port, consumed) = parse_connect_reply(&ipv6).unwrap();
        assert_eq!(addr, Socks5BoundAddress::Ipv6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(port, 80);
        assert_eq!(consumed, 22);
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn fuzz_harness_chunk_invariance_smoke() {
        use super::fuzz_harness::{FuzzSocks5Dns, check_socks5_state_machine_chunk_invariance};

        let mut bytes = vec![0x05, 0x02, 0x01, 0x00];
        bytes.extend_from_slice(&domain_reply("bound.example"));
        bytes.extend_from_slice(b"TUNNEL");
        check_socks5_state_machine_chunk_invariance(
            "example.test",
            443,
            FuzzSocks5Dns::Remote,
            None,
            Some(("user", "pw")),
            &bytes,
            &[1, 2, 1, 3, 2, 4, 9],
        );
    }
}
