#![forbid(unsafe_code)]

use std::io;
#[cfg(test)]
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(test)]
use std::net::{TcpStream, ToSocketAddrs};

use crate::error::{AioductError, classify_proxy_handshake_io_error};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Socks5AuthMethod {
    None,
    UsernamePassword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Socks5ReplyAddressKind {
    Ipv4,
    Domain,
    Ipv6,
}

#[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Socks5BoundAddress<'a> {
    Ipv4(Ipv4Addr),
    Domain(&'a [u8]),
    Ipv6(Ipv6Addr),
}

//= references/rfc/rfc1928.txt#section-3
//# The VER field is set to X'05' for this version of the protocol.  The
//# NMETHODS field contains the number of method identifier octets that
//# appear in the METHODS field.
fn method_greeting(has_auth: bool) -> &'static [u8] {
    if has_auth {
        &[SOCKS5_VERSION, 2, AUTH_NONE, AUTH_USERNAME_PASSWORD]
    } else {
        &[SOCKS5_VERSION, 1, AUTH_NONE]
    }
}

//= references/rfc/rfc1928.txt#section-3
//# The server selects from one of the methods given in METHODS, and
//# sends a METHOD selection message:
fn parse_method_selection_reply(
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

//= references/rfc/rfc1929.txt#section-2
//# The VER field contains the current version of the subnegotiation,
//# which is X'01'. The ULEN field contains the length of the UNAME field
//# that follows. The UNAME field contains the username as known to the
//# source operating system. The PLEN field contains the length of the
//# PASSWD field that follows. The PASSWD field contains the password
//# association with the given UNAME.
fn encode_username_password_request(username: &str, password: &str) -> Result<Vec<u8>, ProxyError> {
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

fn parse_username_password_reply(protocol: ProxyProtocol, reply: &[u8]) -> Result<(), ProxyError> {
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
fn encode_connect_request(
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
fn parse_connect_reply_header(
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

fn parse_bound_address_and_port(
    protocol: ProxyProtocol,
    kind: Socks5ReplyAddressKind,
    payload: &[u8],
) -> Result<(Socks5BoundAddress<'_>, u16, usize), ProxyError> {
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
            let domain = &payload[1..1 + domain_len];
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
fn parse_connect_reply(reply: &[u8]) -> Result<(Socks5BoundAddress<'_>, u16, usize), ProxyError> {
    let kind = parse_connect_reply_header(ProxyProtocol::Socks5, reply)?;
    let (addr, port, tail_len) =
        parse_bound_address_and_port(ProxyProtocol::Socks5, kind, &reply[4..])?;
    Ok((addr, port, 4 + tail_len))
}

#[cfg(test)]
pub(crate) fn socks5_handshake(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
    dns: Socks5Dns,
) -> Result<(), AioductError> {
    let protocol = match dns {
        Socks5Dns::Local => ProxyProtocol::Socks5,
        Socks5Dns::Remote => ProxyProtocol::Socks5h,
    };
    stream
        .write_all(method_greeting(auth.is_some()))
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
    match parse_method_selection_reply(protocol, &resp, auth.is_some())? {
        Socks5AuthMethod::None => {}
        Socks5AuthMethod::UsernamePassword => {
            let auth = auth.ok_or(ProxyError::Socks5Auth(
                Socks5AuthFailure::CredentialsRequired,
            ))?;
            let auth_msg = encode_username_password_request(&auth.username, &auth.password)?;
            stream
                .write_all(&auth_msg)
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            parse_username_password_reply(protocol, &auth_resp)?;
        }
    }

    let resolved_addr = match dns {
        Socks5Dns::Local => Some(
            resolve_host(host, port)
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?,
        ),
        Socks5Dns::Remote => None,
    };
    let connect_msg = encode_connect_request(host, port, dns, resolved_addr)?;
    stream
        .write_all(&connect_msg)
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

    let mut reply_header = [0u8; 4];
    stream
        .read_exact(&mut reply_header)
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
    let addr_kind = parse_connect_reply_header(protocol, &reply_header)?;

    // Read and validate the bound address + port.
    match addr_kind {
        Socks5ReplyAddressKind::Ipv4 => {
            let mut buf = [0u8; 6];
            stream
                .read_exact(&mut buf)
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf)?;
        }
        Socks5ReplyAddressKind::Domain => {
            let mut buf = [0u8; 1 + 255 + 2];
            stream
                .read_exact(&mut buf[..1])
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            let total = 1 + usize::from(buf[0]) + 2;
            stream
                .read_exact(&mut buf[1..total])
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf[..total])?;
        }
        Socks5ReplyAddressKind::Ipv6 => {
            let mut buf = [0u8; 18];
            stream
                .read_exact(&mut buf)
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf)?;
        }
    }

    Ok(())
}

/// Async SOCKS5 handshake that works directly on any hyper-compatible stream.
///
/// Running asynchronously on the runtime stream avoids synchronous socket
/// conversion round-trips that can cause TCP resets with some SOCKS5 proxies.
///
/// For `Socks5Dns::Local`, the caller must pre-resolve and pass `Some(addr)`.
pub(crate) async fn socks5_handshake_async<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
    dns: Socks5Dns,
    resolved_addr: Option<IpAddr>,
) -> Result<(), AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    use std::future::poll_fn;
    use std::pin::Pin;

    let protocol = match dns {
        Socks5Dns::Local => ProxyProtocol::Socks5,
        Socks5Dns::Remote => ProxyProtocol::Socks5h,
    };

    // Helper: async write_all
    async fn write_all<S: hyper::rt::Write + Unpin>(
        stream: &mut S,
        protocol: ProxyProtocol,
        buf: &[u8],
    ) -> Result<(), AioductError> {
        let mut written = 0;
        while written < buf.len() {
            let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, &buf[written..]))
                .await
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            if n == 0 {
                return Err(ProxyError::Io {
                    protocol,
                    kind: io::ErrorKind::WriteZero,
                    os_code: None,
                    message: "SOCKS5: proxy closed connection".to_owned(),
                }
                .into());
            }
            written += n;
        }
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx))
            .await
            .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
        Ok(())
    }

    // Helper: async read_exact
    async fn read_exact<S: hyper::rt::Read + Unpin>(
        stream: &mut S,
        protocol: ProxyProtocol,
        buf: &mut [u8],
    ) -> Result<(), AioductError> {
        let mut read = 0;
        while read < buf.len() {
            let mut remaining = hyper::rt::ReadBuf::new(&mut buf[read..]);
            poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, remaining.unfilled()))
                .await
                .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
            let n = remaining.filled().len();
            if n == 0 {
                return Err(socks5_eof(protocol).into());
            }
            read += n;
        }
        Ok(())
    }

    // 1. Method negotiation
    write_all(stream, protocol, method_greeting(auth.is_some())).await?;

    let mut resp = [0u8; 2];
    read_exact(stream, protocol, &mut resp).await?;
    match parse_method_selection_reply(protocol, &resp, auth.is_some())? {
        Socks5AuthMethod::None => {}
        Socks5AuthMethod::UsernamePassword => {
            let auth = auth.ok_or(ProxyError::Socks5Auth(
                Socks5AuthFailure::CredentialsRequired,
            ))?;
            let auth_msg = encode_username_password_request(&auth.username, &auth.password)?;
            write_all(stream, protocol, &auth_msg).await?;

            let mut auth_resp = [0u8; 2];
            read_exact(stream, protocol, &mut auth_resp).await?;
            parse_username_password_reply(protocol, &auth_resp)?;
        }
    }

    // 2. CONNECT request
    let connect_msg = encode_connect_request(host, port, dns, resolved_addr)?;
    write_all(stream, protocol, &connect_msg).await?;

    // 3. Read reply
    let mut reply_header = [0u8; 4];
    read_exact(stream, protocol, &mut reply_header).await?;
    let addr_kind = parse_connect_reply_header(protocol, &reply_header)?;

    // Read and validate the bound address + port.
    match addr_kind {
        Socks5ReplyAddressKind::Ipv4 => {
            let mut buf = [0u8; 6];
            read_exact(stream, protocol, &mut buf).await?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf)?;
        }
        Socks5ReplyAddressKind::Domain => {
            let mut buf = [0u8; 1 + 255 + 2];
            read_exact(stream, protocol, &mut buf[..1]).await?;
            let total = 1 + usize::from(buf[0]) + 2;
            read_exact(stream, protocol, &mut buf[1..total]).await?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf[..total])?;
        }
        Socks5ReplyAddressKind::Ipv6 => {
            let mut buf = [0u8; 18];
            read_exact(stream, protocol, &mut buf).await?;
            let _ = parse_bound_address_and_port(protocol, addr_kind, &buf)?;
        }
    }

    //= references/rfc/rfc1928.txt#section-6
    //# If the reply code (REP value of X'00') indicates a success, and the
    //# request was either a BIND or a CONNECT, the client may now start
    //# passing data.
    Ok(())
}

#[cfg(test)]
fn resolve_host(host: &str, port: u16) -> io::Result<IpAddr> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "failed to resolve host"))?;
    Ok(addr.ip())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn ipv4_reply() -> Vec<u8> {
        let mut v = vec![SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x01];
        v.extend_from_slice(&[127, 0, 0, 1]);
        v.extend_from_slice(&[0x00, 0x50]);
        v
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
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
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

    fn run_test<F>(server_fn: F, client_fn: impl FnOnce(&mut TcpStream) + Send + 'static)
    where
        F: FnOnce(&mut std::net::TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server_fn(&mut stream);
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client_fn(&mut client);
        server.join().unwrap();
    }

    #[test]
    fn handshake_no_auth_ipv4() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                assert_eq!(buf[0], SOCKS5_VERSION);
                assert_eq!(buf[1], 1);
                assert_eq!(buf[2], AUTH_NONE);

                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                let mut connect = [0u8; 256];
                let n = server.read(&mut connect).unwrap();
                assert!(n > 0);

                server.write_all(&ipv4_reply()).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_with_auth_success() {
        run_test(
            |server| {
                let mut greeting = [0u8; 4];
                server.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting[0], SOCKS5_VERSION);
                assert_eq!(greeting[1], 2); // 2 methods

                server
                    .write_all(&[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD])
                    .unwrap();

                // Read auth sub-negotiation
                let mut auth = [0u8; 256];
                let n = server.read(&mut auth).unwrap();
                assert!(n > 0);
                assert_eq!(auth[0], USERNAME_PASSWORD_VERSION);

                // Auth success
                server.write_all(&[0x01, 0x00]).unwrap();

                // Read CONNECT
                let mut connect = [0u8; 256];
                let _n = server.read(&mut connect).unwrap();

                server.write_all(&ipv4_reply()).unwrap();
            },
            |client| {
                let auth = ProxyAuth {
                    username: "user".into(),
                    password: aioduct_test_support::random_password(),
                };
                let result =
                    socks5_handshake(client, "example.com", 80, Some(&auth), Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    //= references/rfc/rfc1929.txt#section-2
    //= type=test
    //# A STATUS field of X'00' indicates success. If the server returns a
    //# `failure' (STATUS value other than X'00') status, it MUST close the
    //# connection.
    #[test]
    fn handshake_auth_failed() {
        run_test(
            |server| {
                let mut buf = [0u8; 4];
                server.read_exact(&mut buf).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD])
                    .unwrap();
                let mut auth = [0u8; 256];
                let _ = server.read(&mut auth).unwrap();
                server.write_all(&[0x01, 0x01]).unwrap(); // auth failed
            },
            |client| {
                let auth = ProxyAuth {
                    username: "user".into(),
                    password: aioduct_test_support::random_password(),
                };
                let err =
                    socks5_handshake(client, "example.com", 80, Some(&auth), Socks5Dns::Remote)
                        .unwrap_err();
                assert!(err.to_string().contains("authentication failed"));
            },
        );
    }

    #[test]
    fn handshake_no_acceptable_method() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                    .unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(
                    err.to_string()
                        .contains("no acceptable authentication method")
                );
            },
        );
    }

    #[test]
    fn handshake_unsupported_auth_method() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, 0x03]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("unsupported auth method"));
            },
        );
    }

    #[test]
    fn handshake_unexpected_version() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[0x04, AUTH_NONE]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("unexpected version"));
            },
        );
    }

    #[test]
    fn handshake_unexpected_reply_version() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                // Bad reply version
                server
                    .write_all(&[0x04, REPLY_SUCCESS, 0x00, 0x01])
                    .unwrap();
                server.write_all(&[127, 0, 0, 1, 0x00, 0x50]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("unexpected reply version"));
            },
        );
    }

    #[test]
    fn handshake_rejects_nonzero_reply_reserved_byte() {
        run_test(
            |server| {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, REPLY_SUCCESS, 0x01, ATYP_IPV4])
                    .unwrap();
                server.write_all(&[127, 0, 0, 1, 0x00, 0x50]).unwrap();
            },
            |client| {
                let error = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert_eq!(
                    error.proxy(),
                    Some(&ProxyError::SocksProtocol(
                        SocksProtocolKind::UnexpectedSocks5ReservedByte { value: 0x01 }
                    ))
                );
                assert!(error.to_string().contains("reserved byte 0x01"));
            },
        );
    }

    #[test]
    fn handshake_reply_general_failure() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, 0x01, 0x00, 0x01])
                    .unwrap();
                server.write_all(&[0, 0, 0, 0, 0, 0]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("general failure"));
            },
        );
    }

    #[test]
    fn handshake_reply_connection_refused() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, 0x05, 0x00, 0x01])
                    .unwrap();
                server.write_all(&[0, 0, 0, 0, 0, 0]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("connection refused"));
            },
        );
    }

    #[test]
    fn handshake_reply_unknown_error() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, 0x09, 0x00, 0x01])
                    .unwrap();
                server.write_all(&[0, 0, 0, 0, 0, 0]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("unknown error"));
            },
        );
    }

    #[test]
    fn handshake_domain_reply() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server.write_all(&domain_reply("bound.host")).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_ipv6_reply() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server.write_all(&ipv6_reply()).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_unknown_address_type() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x05])
                    .unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("unknown address type"));
            },
        );
    }

    #[test]
    fn handshake_hostname_too_long() {
        let long_host = "a".repeat(256);
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
            },
            move |client| {
                let err =
                    socks5_handshake(client, &long_host, 80, None, Socks5Dns::Remote).unwrap_err();
                assert_eq!(
                    err.proxy(),
                    Some(&ProxyError::TargetHostnameTooLong {
                        len: 256,
                        max_len: 255
                    })
                );
            },
        );
    }

    #[test]
    fn handshake_auth_required_but_not_provided() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                server.read_exact(&mut buf).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD])
                    .unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert!(err.to_string().contains("server requires auth"));
            },
        );
    }

    #[test]
    fn handshake_connect_message_format() {
        run_test(
            |server| {
                // Read greeting
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                // Read and verify CONNECT message
                let mut connect = [0u8; 256];
                let n = server.read(&mut connect).unwrap();
                let msg = &connect[..n];
                assert_eq!(msg[0], SOCKS5_VERSION);
                assert_eq!(msg[1], CMD_CONNECT);
                assert_eq!(msg[2], 0x00); // reserved
                assert_eq!(msg[3], ATYP_DOMAIN);
                assert_eq!(msg[4], 7); // "test.io" length
                assert_eq!(&msg[5..12], b"test.io");
                // Port 8080 = 0x1F90
                assert_eq!(msg[12], 0x1F);
                assert_eq!(msg[13], 0x90);

                server.write_all(&ipv4_reply()).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "test.io", 8080, None, Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_connect_message_format_local_dns() {
        run_test(
            |server| {
                // Read greeting
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                // Read and verify CONNECT message with local DNS resolution
                let mut connect = [0u8; 256];
                let n = server.read(&mut connect).unwrap();
                let msg = &connect[..n];
                assert_eq!(msg[0], SOCKS5_VERSION);
                assert_eq!(msg[1], CMD_CONNECT);
                assert_eq!(msg[2], 0x00); // reserved

                match msg[3] {
                    ATYP_IPV4 => {
                        assert_eq!(&msg[4..8], &[127, 0, 0, 1]); // localhost IPv4
                        assert_eq!(msg[8], 0x1F);
                        assert_eq!(msg[9], 0x90); // port 8080
                    }
                    ATYP_IPV6 => {
                        // ::1
                        assert_eq!(
                            &msg[4..20],
                            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        );
                        assert_eq!(msg[20], 0x1F);
                        assert_eq!(msg[21], 0x90); // port 8080
                    }
                    other => panic!("unexpected ATYP: 0x{other:02x}"),
                }

                server.write_all(&ipv4_reply()).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "localhost", 8080, None, Socks5Dns::Local);
                assert!(result.is_ok());
            },
        );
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
    fn handshake_auth_subneg_message_format() {
        let secret = aioduct_test_support::random_password();
        let expected_secret = secret.clone();
        run_test(
            move |server| {
                let mut greeting = [0u8; 4];
                server.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting[0], SOCKS5_VERSION);
                assert_eq!(greeting[1], 2); // 2 methods
                assert_eq!(greeting[2], AUTH_NONE);
                assert_eq!(greeting[3], AUTH_USERNAME_PASSWORD);

                server
                    .write_all(&[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD])
                    .unwrap();

                // Read and verify auth sub-negotiation
                let mut auth_msg = [0u8; 256];
                let n = server.read(&mut auth_msg).unwrap();
                let msg = &auth_msg[..n];
                assert_eq!(msg[0], USERNAME_PASSWORD_VERSION);
                assert_eq!(msg[1], 5); // "admin"
                assert_eq!(&msg[2..7], b"admin");
                assert_eq!(usize::from(msg[7]), expected_secret.len());
                assert_eq!(
                    &msg[8..8 + expected_secret.len()],
                    expected_secret.as_bytes()
                );

                server.write_all(&[0x01, 0x00]).unwrap();

                // Read CONNECT and reply
                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server.write_all(&ipv4_reply()).unwrap();
            },
            move |client| {
                let auth = ProxyAuth {
                    username: "admin".into(),
                    password: secret,
                };
                let result =
                    socks5_handshake(client, "target.com", 443, Some(&auth), Socks5Dns::Remote);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_reply_all_error_codes() {
        let codes = [
            (0x02, "connection not allowed by ruleset"),
            (0x03, "network unreachable"),
            (0x04, "host unreachable"),
            (0x06, "TTL expired"),
            (0x07, "command not supported"),
            (0x08, "address type not supported"),
        ];
        for (code, expected_msg) in codes {
            run_test(
                move |server| {
                    let mut buf = [0u8; 3];
                    server.read_exact(&mut buf).unwrap();
                    server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();
                    let mut connect = [0u8; 256];
                    let _ = server.read(&mut connect).unwrap();
                    server
                        .write_all(&[SOCKS5_VERSION, code, 0x00, 0x01])
                        .unwrap();
                    server.write_all(&[0, 0, 0, 0, 0, 0]).unwrap();
                },
                move |client| {
                    let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                        .unwrap_err();
                    assert!(
                        err.to_string().contains(expected_msg),
                        "code 0x{code:02x}: expected '{expected_msg}', got '{}'",
                        err
                    );
                },
            );
        }
    }

    #[test]
    fn handshake_eof_during_greeting() {
        run_test(
            |server| {
                let mut buf = [0u8; 3];
                let _ = server.read(&mut buf);
                // connection closes when closure returns
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert_eq!(
                    err.proxy().and_then(ProxyError::io_kind),
                    Some(io::ErrorKind::UnexpectedEof)
                );
            },
        );
    }

    #[test]
    fn handshake_respects_read_timeout() {
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Server accepts but never responds — simulates a hung proxy.
        let _server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(10));
        });

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let start = Instant::now();
        let err =
            socks5_handshake(&mut client, "example.com", 80, None, Socks5Dns::Remote).unwrap_err();
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "handshake should have timed out quickly, took {elapsed:?}"
        );
        assert!(
            matches!(
                err.proxy().and_then(ProxyError::io_kind),
                Some(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ),
            "expected timeout error, got: {err:?}"
        );
    }

    #[test]
    fn handshake_connect_message_format_local_dns_ipv6_explicit() {
        run_test(
            |server| {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                let mut connect = [0u8; 256];
                let n = server.read(&mut connect).unwrap();
                let msg = &connect[..n];
                assert_eq!(msg[0], SOCKS5_VERSION);
                assert_eq!(msg[1], CMD_CONNECT);
                assert_eq!(msg[2], 0x00);
                assert_eq!(msg[3], ATYP_IPV6);
                assert_eq!(
                    &msg[4..20],
                    &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                );
                assert_eq!(msg[20], 0x1F);
                assert_eq!(msg[21], 0x90);

                server.write_all(&ipv6_reply()).unwrap();
            },
            |client| {
                let result = socks5_handshake(client, "::1", 8080, None, Socks5Dns::Local);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_eof_during_reply_header() {
        run_test(
            |server| {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server.write_all(&[SOCKS5_VERSION]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert_eq!(
                    err.proxy().and_then(ProxyError::io_kind),
                    Some(io::ErrorKind::UnexpectedEof)
                );
            },
        );
    }

    #[test]
    fn handshake_eof_during_bound_address() {
        run_test(
            |server| {
                let mut greeting = [0u8; 3];
                server.read_exact(&mut greeting).unwrap();
                server.write_all(&[SOCKS5_VERSION, AUTH_NONE]).unwrap();

                let mut connect = [0u8; 256];
                let _ = server.read(&mut connect).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, REPLY_SUCCESS, 0x00, 0x01])
                    .unwrap();
                server.write_all(&[127, 0, 0]).unwrap();
            },
            |client| {
                let err = socks5_handshake(client, "example.com", 80, None, Socks5Dns::Remote)
                    .unwrap_err();
                assert_eq!(
                    err.proxy().and_then(ProxyError::io_kind),
                    Some(io::ErrorKind::UnexpectedEof)
                );
            },
        );
    }

    #[test]
    fn resolve_host_localhost() {
        let ip = resolve_host("localhost", 80).unwrap();
        assert!(
            ip.is_loopback(),
            "localhost should resolve to loopback, got {ip}"
        );
    }

    #[test]
    fn resolve_host_unknown_fails() {
        let result = resolve_host("invalid.invalid.invalid.test", 80);
        assert!(result.is_err(), "invalid hostname should fail to resolve");
    }

    struct MockHyperStream {
        read_buf: Vec<u8>,
        read_pos: usize,
        written: Vec<u8>,
    }

    impl MockHyperStream {
        fn new(server_reply: impl Into<Vec<u8>>) -> Self {
            Self {
                read_buf: server_reply.into(),
                read_pos: 0,
                written: Vec::new(),
            }
        }

        fn remaining(&self) -> &[u8] {
            &self.read_buf[self.read_pos..]
        }
    }

    impl hyper::rt::Read for MockHyperStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let remaining = &self.read_buf[self.read_pos..];
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.read_pos += count;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for MockHyperStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn poll_immediate<F: std::future::Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(output) => output,
            std::task::Poll::Pending => panic!("MockHyperStream future must not pend"),
        }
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
    fn async_handshake_connect_framing_and_data_handoff() {
        let mut server_bytes = vec![SOCKS5_VERSION, AUTH_NONE];
        server_bytes.extend_from_slice(&ipv4_reply());
        server_bytes.extend_from_slice(b"HTTP/1.1 200 OK\r\n");

        let mut stream = MockHyperStream::new(server_bytes);
        poll_immediate(socks5_handshake_async(
            &mut stream,
            "test.io",
            8080,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap();

        assert_eq!(
            stream.written,
            [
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
            ]
        );
        assert_eq!(stream.remaining(), b"HTTP/1.1 200 OK\r\n");
    }

    //= references/rfc/rfc1928.txt#section-3
    //= type=test
    //# If the selected METHOD is X'FF', none of the methods listed by the
    //# client are acceptable, and the client MUST close the connection.
    #[test]
    fn async_handshake_rejects_no_acceptable_method_and_bad_method_selection() {
        let mut no_acceptable = MockHyperStream::new([SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]);
        let err = poll_immediate(socks5_handshake_async(
            &mut no_acceptable,
            "example.com",
            80,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::Socks5Auth(
                Socks5AuthFailure::NoAcceptableMethod
            ))
        );
        assert_eq!(no_acceptable.written, [SOCKS5_VERSION, 1, AUTH_NONE]);

        let mut wrong_version = MockHyperStream::new([0x04, AUTH_NONE]);
        let err = poll_immediate(socks5_handshake_async(
            &mut wrong_version,
            "example.com",
            80,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::SocksProtocol(
                SocksProtocolKind::UnexpectedSocks5MethodVersion { version: 0x04 }
            ))
        );

        let mut unoffered = MockHyperStream::new([SOCKS5_VERSION, 0x03]);
        let err = poll_immediate(socks5_handshake_async(
            &mut unoffered,
            "example.com",
            80,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::SocksProtocol(
                SocksProtocolKind::UnsupportedSocks5AuthMethod { method: 0x03 }
            ))
        );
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
    fn async_handshake_validates_reply_version_reserved_and_status_codes() {
        let mut bad_ver = MockHyperStream::new([
            SOCKS5_VERSION,
            AUTH_NONE,
            0x04,
            REPLY_SUCCESS,
            0x00,
            ATYP_IPV4,
        ]);
        let err = poll_immediate(socks5_handshake_async(
            &mut bad_ver,
            "example.com",
            80,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::SocksProtocol(
                SocksProtocolKind::UnexpectedSocks5ReplyVersion { version: 0x04 }
            ))
        );

        let mut bad_rsv = MockHyperStream::new([
            SOCKS5_VERSION,
            AUTH_NONE,
            SOCKS5_VERSION,
            REPLY_SUCCESS,
            0x01,
            ATYP_IPV4,
        ]);
        let err = poll_immediate(socks5_handshake_async(
            &mut bad_rsv,
            "example.com",
            80,
            None,
            Socks5Dns::Remote,
            None,
        ))
        .unwrap_err();
        assert_eq!(
            err.proxy(),
            Some(&ProxyError::SocksProtocol(
                SocksProtocolKind::UnexpectedSocks5ReservedByte { value: 0x01 }
            ))
        );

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
            let mut rejected = MockHyperStream::new([
                SOCKS5_VERSION,
                AUTH_NONE,
                SOCKS5_VERSION,
                code,
                0x00,
                ATYP_IPV4,
            ]);
            let err = poll_immediate(socks5_handshake_async(
                &mut rejected,
                "example.com",
                80,
                None,
                Socks5Dns::Remote,
                None,
            ))
            .unwrap_err();
            assert!(
                matches!(
                    err.proxy(),
                    Some(ProxyError::Socks5Rejected { code: got })
                        if got.code() == code && got.description() == expected
                ),
                "unexpected error for REP 0x{code:02x}: {err:?}"
            );
        }
    }

    #[test]
    fn sync_handshake_rejects_unexpected_auth_subnegotiation_version() {
        run_test(
            |server| {
                let mut greeting = [0u8; 4];
                server.read_exact(&mut greeting).unwrap();
                server
                    .write_all(&[SOCKS5_VERSION, AUTH_USERNAME_PASSWORD])
                    .unwrap();
                let mut auth_msg = [0u8; 256];
                let _ = server.read(&mut auth_msg).unwrap();
                // Wrong RFC 1929 version byte (0x02 instead of 0x01) with status 0x00.
                server.write_all(&[0x02, 0x00]).unwrap();
            },
            |client| {
                let auth = ProxyAuth {
                    username: "user".into(),
                    password: aioduct_test_support::random_password(),
                };
                let err =
                    socks5_handshake(client, "example.com", 80, Some(&auth), Socks5Dns::Remote)
                        .unwrap_err();
                assert_eq!(
                    err.proxy(),
                    Some(&ProxyError::SocksProtocol(
                        SocksProtocolKind::UnexpectedSocks5AuthVersion { version: 0x02 }
                    ))
                );
                assert!(
                    err.to_string()
                        .contains("unexpected authentication version")
                );
            },
        );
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
        assert_eq!(addr, Socks5BoundAddress::Domain(b"bound.example"));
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
    fn async_socks5_fuzz_harness_edge_cases() {
        use super::fuzz_harness::{FuzzSocks5AsyncSpec, FuzzSocks5Dns, run_socks5_async_handshake};

        // Auth + Domain reply with 1-byte chunking, Pending triggers, and sentinel.
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 443,
            dns: FuzzSocks5Dns::Remote,
            resolved_addr: None,
            auth: Some(("user".to_owned(), "secret".to_owned())),
            server_replies: vec![
                0x05, 0x02, 0x01, 0x00, 0x05, 0x00, 0x00, 0x03, 0x04, b'a', b'b', b'c', b'd', 0x01,
                0xBB,
            ],
            append_tunnel_sentinel: true,
            read_chunk_cap: 1,
            write_chunk_cap: 1,
            pending_read_mask: 0b1010_1010,
            pending_write_mask: 0b0101_0101,
            pending_flush: true,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // No-auth IPv6 reply + oversized auth rejected before sending auth frame.
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 80,
            dns: FuzzSocks5Dns::Local,
            resolved_addr: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            auth: Some(("u".repeat(256), "p".to_owned())),
            server_replies: vec![0x05, 0x02],
            append_tunnel_sentinel: false,
            read_chunk_cap: 0,
            write_chunk_cap: 0,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: None,
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });

        // WriteZero and mid-read error faults.
        run_socks5_async_handshake(FuzzSocks5AsyncSpec {
            host: "example.test".to_owned(),
            port: 80,
            dns: FuzzSocks5Dns::Remote,
            resolved_addr: None,
            auth: None,
            server_replies: vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80],
            append_tunnel_sentinel: false,
            read_chunk_cap: 1,
            write_chunk_cap: 1,
            pending_read_mask: 0,
            pending_write_mask: 0,
            pending_flush: false,
            write_zero_at: Some(2),
            write_err_at: None,
            flush_err: None,
            read_err_at: None,
        });
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use crate::proxy::{ProxyAuth, ProxyError, ProxyProtocol};

    use super::{
        ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, Socks5AuthMethod, Socks5BoundAddress, Socks5Dns,
        Socks5ReplyAddressKind, encode_connect_request as encode_connect,
        encode_username_password_request as encode_userpass, method_greeting as greeting,
        parse_connect_reply as parse_reply, parse_connect_reply_header as parse_reply_header,
        parse_method_selection_reply as parse_method,
        parse_username_password_reply as parse_userpass_reply, socks5_handshake_async,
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

    impl From<Socks5BoundAddress<'_>> for FuzzSocks5BoundAddress {
        fn from(addr: Socks5BoundAddress<'_>) -> Self {
            match addr {
                Socks5BoundAddress::Ipv4(v4) => Self::Ipv4(v4),
                Socks5BoundAddress::Domain(bytes) => Self::Domain(bytes.to_vec()),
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

    const TUNNEL_SENTINEL: &[u8] = b"TUNNEL";

    /// Spec driving `socks5_handshake_async` over an adversarial chunked,
    /// pending, and fault-injecting in-memory stream.
    #[derive(Clone, Debug)]
    pub struct FuzzSocks5AsyncSpec {
        pub host: String,
        pub port: u16,
        pub dns: FuzzSocks5Dns,
        pub resolved_addr: Option<IpAddr>,
        pub auth: Option<(String, String)>,
        pub server_replies: Vec<u8>,
        pub append_tunnel_sentinel: bool,
        pub read_chunk_cap: usize,
        pub write_chunk_cap: usize,
        pub pending_read_mask: u16,
        pub pending_write_mask: u16,
        pub pending_flush: bool,
        pub write_zero_at: Option<usize>,
        pub write_err_at: Option<(usize, io::ErrorKind)>,
        pub flush_err: Option<io::ErrorKind>,
        pub read_err_at: Option<(usize, io::ErrorKind)>,
    }

    struct FuzzAsyncStream {
        read_bytes: Vec<u8>,
        read_pos: usize,
        read_chunk_cap: usize,
        read_polls: usize,
        pending_read_mask: u16,
        read_err_at: Option<(usize, io::ErrorKind)>,
        write_chunk_cap: usize,
        write_polls: usize,
        pending_write_mask: u16,
        pending_flush: bool,
        write_zero_at: Option<usize>,
        write_err_at: Option<(usize, io::ErrorKind)>,
        flush_err: Option<io::ErrorKind>,
        written: Vec<u8>,
    }

    impl FuzzAsyncStream {
        fn remaining_read(&self) -> &[u8] {
            &self.read_bytes[self.read_pos..]
        }
    }

    impl hyper::rt::Read for FuzzAsyncStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let step = this.read_polls;
            this.read_polls += 1;
            if step < 16 && (this.pending_read_mask & (1u16 << step)) != 0 {
                this.pending_read_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((at, kind)) = this.read_err_at
                && this.read_pos >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz read fault")));
            }
            let rem = &this.read_bytes[this.read_pos..];
            if rem.is_empty() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let cap = if this.read_chunk_cap == 0 {
                rem.len()
            } else {
                this.read_chunk_cap
            };
            let n = rem.len().min(buf.remaining()).min(cap);
            buf.put_slice(&rem[..n]);
            this.read_pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for FuzzAsyncStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let step = this.write_polls;
            this.write_polls += 1;
            if step < 16 && (this.pending_write_mask & (1u16 << step)) != 0 {
                this.pending_write_mask &= !(1u16 << step);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some((at, kind)) = this.write_err_at
                && this.written.len() >= at
            {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz write fault")));
            }
            if let Some(at) = this.write_zero_at
                && this.written.len() >= at
            {
                return Poll::Ready(Ok(0));
            }
            let cap = if this.write_chunk_cap == 0 {
                buf.len()
            } else {
                this.write_chunk_cap
            };
            let n = buf.len().min(cap);
            this.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pending_flush {
                this.pending_flush = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some(kind) = this.flush_err {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz flush fault")));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Execute `socks5_handshake_async` under adversarial framing and verify
    /// outbound stage bytes, error classification parity, and zero over-read.
    pub fn run_socks5_async_handshake(spec: FuzzSocks5AsyncSpec) {
        let mut read_bytes = spec.server_replies.clone();
        if spec.append_tunnel_sentinel {
            read_bytes.extend_from_slice(TUNNEL_SENTINEL);
        }
        let expected_replies = read_bytes.clone();
        let has_io_fault = spec.write_zero_at.is_some()
            || spec.write_err_at.is_some()
            || spec.flush_err.is_some()
            || spec.read_err_at.is_some();

        let auth = spec
            .auth
            .map(|(username, password)| ProxyAuth { username, password });
        let expected_greeting = greeting(auth.is_some());
        let expected_auth = auth
            .as_ref()
            .and_then(|a| encode_userpass(&a.username, &a.password).ok());
        let expected_connect =
            encode_connect(&spec.host, spec.port, spec.dns.into(), spec.resolved_addr).ok();

        let mut stream = FuzzAsyncStream {
            read_bytes,
            read_pos: 0,
            read_chunk_cap: spec.read_chunk_cap,
            read_polls: 0,
            pending_read_mask: spec.pending_read_mask,
            read_err_at: spec.read_err_at,
            write_chunk_cap: spec.write_chunk_cap,
            write_polls: 0,
            pending_write_mask: spec.pending_write_mask,
            pending_flush: spec.pending_flush,
            write_zero_at: spec.write_zero_at,
            write_err_at: spec.write_err_at,
            flush_err: spec.flush_err,
            written: Vec::new(),
        };

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let outcome = {
            let mut fut = pin!(socks5_handshake_async(
                &mut stream,
                &spec.host,
                spec.port,
                auth.as_ref(),
                spec.dns.into(),
                spec.resolved_addr,
            ));
            let mut ready = None;
            for _ in 0..8192 {
                if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                    ready = Some(out);
                    break;
                }
            }
            let Some(out) = ready else {
                assert!(
                    ready.is_some(),
                    "SOCKS5 async handshake exceeded 8192 polls without completing"
                );
                return;
            };
            out
        };

        let mut expected_wire = expected_greeting.to_vec();
        let sync_full = parse_full_handshake_replies(&expected_replies, auth.is_some());
        if let Ok((method, _, _, consumed)) = &sync_full {
            if *method == FuzzSocks5AuthMethod::UsernamePassword
                && let Some(auth_bytes) = &expected_auth
            {
                expected_wire.extend_from_slice(auth_bytes);
            }
            if let Some(connect_bytes) = &expected_connect {
                expected_wire.extend_from_slice(connect_bytes);
            }
            if !has_io_fault
                && (*method != FuzzSocks5AuthMethod::UsernamePassword || expected_auth.is_some())
                && expected_connect.is_some()
            {
                assert!(
                    outcome.is_ok(),
                    "valid SOCKS5 async handshake unexpectedly failed: {outcome:?}"
                );
                assert_eq!(
                    stream.written, expected_wire,
                    "SOCKS5 async handshake wrote unexpected bytes"
                );
                assert_eq!(
                    stream.read_pos, *consumed,
                    "SOCKS5 async handshake consumed wrong number of bytes"
                );
                assert_eq!(
                    stream.remaining_read(),
                    &expected_replies[*consumed..],
                    "SOCKS5 async handshake over-read trailing tunnel bytes"
                );
            }
        } else if !has_io_fault {
            assert!(
                outcome.is_err(),
                "invalid SOCKS5 server replies unexpectedly succeeded"
            );
        }

        if outcome.is_ok() {
            assert!(
                stream.written.starts_with(expected_greeting),
                "SOCKS5 async handshake did not start with method greeting"
            );
        }
    }
}
