use std::io;
#[cfg(test)]
use std::io::{Read, Write};
use std::net::Ipv4Addr;
#[cfg(test)]
use std::net::TcpStream;

use crate::error::{AioductError, classify_proxy_handshake_io_error};
use crate::proxy::{ProxyAuth, ProxyError, ProxyProtocol, Socks4ReplyCode, SocksProtocolKind};

const SOCKS4_VERSION: u8 = 0x04;
const CMD_CONNECT: u8 = 0x01;
const REPLY_VERSION: u8 = 0x00;
const REPLY_GRANTED: u8 = 0x5A;
const REPLY_LEN: usize = 8;

fn encode_socks4_request(addr: Ipv4Addr, port: u16, userid: &[u8]) -> Result<Vec<u8>, ProxyError> {
    if userid.contains(&0) {
        return Err(ProxyError::Socks4UserIdContainsNul);
    }

    let mut request = Vec::with_capacity(9 + userid.len());
    request.extend_from_slice(&[SOCKS4_VERSION, CMD_CONNECT]);
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&addr.octets());
    request.extend_from_slice(userid);
    request.push(0);
    Ok(request)
}

fn encode_socks4a_request(host: &str, port: u16, userid: &[u8]) -> Result<Vec<u8>, ProxyError> {
    if userid.contains(&0) {
        return Err(ProxyError::Socks4UserIdContainsNul);
    }
    if host.as_bytes().contains(&0) {
        return Err(ProxyError::Socks4HostnameContainsNul);
    }

    // SOCKS4a: set DSTIP to 0.0.0.1 to signal domain-based addressing.
    let mut request = Vec::with_capacity(10 + userid.len() + host.len());
    request.extend_from_slice(&[SOCKS4_VERSION, CMD_CONNECT]);
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&[0, 0, 0, 1]);
    request.extend_from_slice(userid);
    request.push(0);
    request.extend_from_slice(host.as_bytes());
    request.push(0);
    Ok(request)
}

fn parse_socks4_reply(
    protocol: ProxyProtocol,
    reply: &[u8],
) -> Result<(u16, Ipv4Addr), ProxyError> {
    if reply.len() < REPLY_LEN {
        return Err(ProxyError::Io {
            protocol,
            kind: io::ErrorKind::UnexpectedEof,
            os_code: None,
            message: "SOCKS4: proxy closed connection".to_owned(),
        });
    }
    if reply[0] != REPLY_VERSION {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks4ReplyVersion { version: reply[0] },
        ));
    }
    if reply[1] != REPLY_GRANTED {
        return Err(ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::from_byte(reply[1]),
        });
    }

    let port = u16::from_be_bytes([reply[2], reply[3]]);
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    Ok((port, ip))
}

/// SOCKS4a handshake: connects through a SOCKS4 proxy using domain name resolution on the proxy.
#[cfg(test)]
pub(crate) fn socks4a_handshake(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<(), AioductError> {
    let userid = auth.map(|a| a.username.as_bytes()).unwrap_or(b"");
    let msg = encode_socks4a_request(host, port, userid)?;
    stream
        .write_all(&msg)
        .map_err(|error| classify_proxy_handshake_io_error(ProxyProtocol::Socks4a, error))?;

    let mut reply = [0u8; REPLY_LEN];
    stream
        .read_exact(&mut reply)
        .map_err(|error| classify_proxy_handshake_io_error(ProxyProtocol::Socks4a, error))?;
    let _ = parse_socks4_reply(ProxyProtocol::Socks4a, &reply)?;

    Ok(())
}

async fn write_all_async<S: hyper::rt::Write + Unpin>(
    stream: &mut S,
    buf: &[u8],
) -> io::Result<()> {
    use std::future::poll_fn;
    use std::pin::Pin;

    let mut written = 0;
    while written < buf.len() {
        let count = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, &buf[written..])).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SOCKS4: proxy closed connection",
            ));
        }
        written += count;
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
}

async fn read_exact_async<S: hyper::rt::Read + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> io::Result<()> {
    use std::future::poll_fn;
    use std::pin::Pin;

    let mut read = 0;
    while read < buf.len() {
        let mut remaining = hyper::rt::ReadBuf::new(&mut buf[read..]);
        poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, remaining.unfilled())).await?;
        let count = remaining.filled().len();
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SOCKS4: proxy closed connection",
            ));
        }
        read += count;
    }
    Ok(())
}

async fn finish_handshake_async<S>(
    stream: &mut S,
    protocol: ProxyProtocol,
    request: &[u8],
) -> Result<(), AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    write_all_async(stream, request)
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;

    let mut reply = [0u8; REPLY_LEN];
    read_exact_async(stream, &mut reply)
        .await
        .map_err(|error| classify_proxy_handshake_io_error(protocol, error))?;
    let _ = parse_socks4_reply(protocol, &reply)?;

    Ok(())
}

/// Async SOCKS4 handshake using a locally resolved IPv4 destination.
pub(crate) async fn socks4_handshake_async<S>(
    stream: &mut S,
    addr: Ipv4Addr,
    port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<(), AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let userid = auth.map(|auth| auth.username.as_bytes()).unwrap_or(b"");
    let request = encode_socks4_request(addr, port, userid)?;
    finish_handshake_async(stream, ProxyProtocol::Socks4, &request).await
}

/// Async SOCKS4a handshake using proxy-side hostname resolution.
pub(crate) async fn socks4a_handshake_async<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    auth: Option<&ProxyAuth>,
) -> Result<(), AioductError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
{
    let userid = auth.map(|auth| auth.username.as_bytes()).unwrap_or(b"");
    let request = encode_socks4a_request(host, port, userid)?;
    finish_handshake_async(stream, ProxyProtocol::Socks4a, &request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn make_reply(code: u8) -> [u8; 8] {
        [0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    }

    #[test]
    fn identd_and_protocol_failures_are_not_retryable_targets() {
        assert!(
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::from_byte(0x5B),
            }
            .is_target_connect_failure()
        );
        for code in [0x5C, 0x5D, 0xFF] {
            assert!(
                !ProxyError::Socks4Rejected {
                    code: Socks4ReplyCode::from_byte(code),
                }
                .is_target_connect_failure()
            );
        }
        assert!(
            !ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks4ReplyVersion {
                version: 0x04
            })
            .is_target_connect_failure()
        );
        assert!(
            !ProxyError::Io {
                protocol: ProxyProtocol::Socks4,
                kind: io::ErrorKind::UnexpectedEof,
                os_code: None,
                message: "transport closed".to_owned(),
            }
            .is_target_connect_failure()
        );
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
    fn handshake_success() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let n = server.read(&mut buf).unwrap();
                assert!(n > 0);
                assert_eq!(buf[0], SOCKS4_VERSION);
                assert_eq!(buf[1], CMD_CONNECT);
                assert_eq!(buf[2], 0x00);
                assert_eq!(buf[3], 80);
                server.write_all(&make_reply(0x5A)).unwrap();
            },
            |client| {
                let result = socks4a_handshake(client, "example.com", 80, None);
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_success_with_auth() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let n = server.read(&mut buf).unwrap();
                let msg = &buf[..n];
                // Verify userid is present
                assert_eq!(&msg[8..12], b"user");
                assert_eq!(msg[12], 0x00);
                assert_eq!(&msg[13..24], b"example.com");
                assert_eq!(msg[24], 0x00);
                server.write_all(&make_reply(0x5A)).unwrap();
            },
            |client| {
                let auth = ProxyAuth {
                    username: "user".into(),
                    password: "pass".into(),
                };
                let result = socks4a_handshake(client, "example.com", 443, Some(&auth));
                assert!(result.is_ok());
            },
        );
    }

    #[test]
    fn handshake_rejected() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                server.write_all(&make_reply(0x5B)).unwrap();
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert!(err.to_string().contains("request rejected or failed"));
            },
        );
    }

    #[test]
    fn handshake_identd_error() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                server.write_all(&make_reply(0x5C)).unwrap();
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert!(err.to_string().contains("identd"));
            },
        );
    }

    #[test]
    fn handshake_different_userid() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                server.write_all(&make_reply(0x5D)).unwrap();
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert!(err.to_string().contains("different user-id"));
            },
        );
    }

    #[test]
    fn handshake_unknown_error_code() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                server.write_all(&make_reply(0xFF)).unwrap();
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert!(err.to_string().contains("unknown error"));
            },
        );
    }

    #[test]
    fn handshake_port_encoding() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let n = server.read(&mut buf).unwrap();
                assert!(n > 0);
                // Port 8080 = 0x1F90
                assert_eq!(buf[2], 0x1F);
                assert_eq!(buf[3], 0x90);
                server.write_all(&make_reply(0x5A)).unwrap();
            },
            |client| {
                socks4a_handshake(client, "host.test", 8080, None).unwrap();
            },
        );
    }

    #[test]
    fn handshake_eof_during_reply() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                // Only send 4 of the 8 expected reply bytes
                server.write_all(&[0x00, 0x5A, 0x00, 0x00]).unwrap();
                // Closing connection — the owned TcpStream drops when this closure returns
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert_eq!(
                    err.proxy().and_then(ProxyError::io_kind),
                    Some(io::ErrorKind::UnexpectedEof)
                );
            },
        );
    }

    #[test]
    fn handshake_socks4a_message_format_no_auth() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let n = server.read(&mut buf).unwrap();
                let msg = &buf[..n];
                assert_eq!(msg[0], SOCKS4_VERSION);
                assert_eq!(msg[1], CMD_CONNECT);
                // Port 443 = 0x01BB
                assert_eq!(msg[2], 0x01);
                assert_eq!(msg[3], 0xBB);
                // DSTIP = 0.0.0.1 (SOCKS4a indicator)
                assert_eq!(&msg[4..8], &[0, 0, 0, 1]);
                // Empty userid followed by NULL
                assert_eq!(msg[8], 0x00);
                // Domain name followed by NULL
                assert_eq!(&msg[9..20], b"target.host");
                assert_eq!(msg[20], 0x00);
                server.write_all(&make_reply(0x5A)).unwrap();
            },
            |client| {
                socks4a_handshake(client, "target.host", 443, None).unwrap();
            },
        );
    }

    #[test]
    fn handshake_socks4a_message_format_with_auth() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let n = server.read(&mut buf).unwrap();
                let msg = &buf[..n];
                assert_eq!(msg[0], SOCKS4_VERSION);
                assert_eq!(msg[1], CMD_CONNECT);
                // Port 8080 = 0x1F90
                assert_eq!(msg[2], 0x1F);
                assert_eq!(msg[3], 0x90);
                // DSTIP
                assert_eq!(&msg[4..8], &[0, 0, 0, 1]);
                // Userid "testuser" followed by NULL
                assert_eq!(&msg[8..16], b"testuser");
                assert_eq!(msg[16], 0x00);
                // Domain "host.io" followed by NULL
                assert_eq!(&msg[17..24], b"host.io");
                assert_eq!(msg[24], 0x00);
                server.write_all(&make_reply(0x5A)).unwrap();
            },
            |client| {
                let auth = ProxyAuth {
                    username: "testuser".into(),
                    password: "ignored-in-socks4".into(),
                };
                socks4a_handshake(client, "host.io", 8080, Some(&auth)).unwrap();
            },
        );
    }

    #[test]
    fn handshake_eof_immediately() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf);
                // Closing connection — the owned TcpStream drops when this closure returns
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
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
        let err = socks4a_handshake(&mut client, "example.com", 80, None).unwrap_err();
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
    fn parse_reply_validates_version_length_and_bound_endpoint() {
        let (port, ip) = parse_socks4_reply(
            ProxyProtocol::Socks4,
            &[0x00, 0x5A, 0x01, 0xBB, 203, 0, 113, 9],
        )
        .unwrap();
        assert_eq!(port, 443);
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 9));

        assert!(matches!(
            parse_socks4_reply(ProxyProtocol::Socks4, &[0x00, 0x5A, 0x00]),
            Err(ProxyError::Io {
                kind: io::ErrorKind::UnexpectedEof,
                ..
            })
        ));
        assert!(matches!(
            parse_socks4_reply(ProxyProtocol::Socks4, &[0x04, 0x5A, 0, 0, 0, 0, 0, 0]),
            Err(ProxyError::SocksProtocol(
                SocksProtocolKind::UnexpectedSocks4ReplyVersion { version: 0x04 }
            ))
        ));
    }

    #[test]
    fn sync_handshake_rejects_nonzero_reply_version_and_nul_inputs() {
        run_test(
            |server| {
                let mut buf = [0u8; 256];
                let _ = server.read(&mut buf).unwrap();
                server
                    .write_all(&[0x04, REPLY_GRANTED, 0, 0, 0, 0, 0, 0])
                    .unwrap();
            },
            |client| {
                let err = socks4a_handshake(client, "example.com", 80, None).unwrap_err();
                assert_eq!(
                    err.proxy(),
                    Some(&ProxyError::SocksProtocol(
                        SocksProtocolKind::UnexpectedSocks4ReplyVersion { version: 0x04 }
                    ))
                );
                assert!(err.to_string().contains("unexpected reply version"));
            },
        );

        assert_eq!(
            encode_socks4_request(Ipv4Addr::LOCALHOST, 80, b"a\0b"),
            Err(ProxyError::Socks4UserIdContainsNul)
        );
        assert_eq!(
            encode_socks4a_request("bad\0host", 80, b"user"),
            Err(ProxyError::Socks4HostnameContainsNul)
        );
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::net::Ipv4Addr;

    use crate::proxy::{ProxyError, ProxyProtocol};

    use super::{
        CMD_CONNECT, SOCKS4_VERSION, encode_socks4_request as encode_v4,
        encode_socks4a_request as encode_v4a, parse_socks4_reply as parse_reply,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzSocks4ErrorKind {
        Io,
        Protocol,
        ConnectRejected { code: u8, retryable: bool },
    }

    impl From<ProxyError> for FuzzSocks4ErrorKind {
        fn from(error: ProxyError) -> Self {
            let retryable = error.is_target_connect_failure();
            match error {
                ProxyError::Io { .. } => Self::Io,
                ProxyError::Socks4Rejected { code } => Self::ConnectRejected {
                    code: code.code(),
                    retryable,
                },
                _ => Self::Protocol,
            }
        }
    }

    pub fn encode_socks4_request(
        addr: Ipv4Addr,
        port: u16,
        userid: &[u8],
    ) -> Result<Vec<u8>, FuzzSocks4ErrorKind> {
        encode_v4(addr, port, userid).map_err(FuzzSocks4ErrorKind::from)
    }

    pub fn encode_socks4a_request(
        host: &str,
        port: u16,
        userid: &[u8],
    ) -> Result<Vec<u8>, FuzzSocks4ErrorKind> {
        encode_v4a(host, port, userid).map_err(FuzzSocks4ErrorKind::from)
    }

    pub fn parse_socks4_reply(reply: &[u8]) -> Result<(u16, Ipv4Addr), FuzzSocks4ErrorKind> {
        parse_reply(ProxyProtocol::Socks4, reply).map_err(FuzzSocks4ErrorKind::from)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FuzzDecodedSocks4Request {
        pub port: u16,
        pub addr: Ipv4Addr,
        pub userid: Vec<u8>,
        pub host: Option<Vec<u8>>,
    }

    pub fn decode_socks4_request_roundtrip(
        wire: &[u8],
    ) -> Result<FuzzDecodedSocks4Request, String> {
        if wire.len() < 9 {
            return Err("SOCKS4 request shorter than 9 bytes".to_owned());
        }
        if wire[0] != SOCKS4_VERSION || wire[1] != CMD_CONNECT {
            return Err(format!(
                "unexpected SOCKS4 header bytes [{}, {}]",
                wire[0], wire[1]
            ));
        }
        let port = u16::from_be_bytes([wire[2], wire[3]]);
        let addr = Ipv4Addr::new(wire[4], wire[5], wire[6], wire[7]);
        let rest = &wire[8..];
        let Some(uid_end) = rest.iter().position(|&b| b == 0) else {
            return Err("missing NUL terminator for SOCKS4 userid".to_owned());
        };
        let userid = rest[..uid_end].to_vec();
        let after_uid = &rest[uid_end + 1..];
        if addr.octets()[0..3] == [0, 0, 0] && addr.octets()[3] != 0 {
            let Some(host_end) = after_uid.iter().position(|&b| b == 0) else {
                return Err("missing NUL terminator for SOCKS4a hostname".to_owned());
            };
            if host_end + 1 != after_uid.len() {
                return Err("trailing bytes after SOCKS4a hostname NUL".to_owned());
            }
            let host = after_uid[..host_end].to_vec();
            Ok(FuzzDecodedSocks4Request {
                port,
                addr,
                userid,
                host: Some(host),
            })
        } else {
            if !after_uid.is_empty() {
                return Err("trailing bytes after SOCKS4 userid NUL".to_owned());
            }
            Ok(FuzzDecodedSocks4Request {
                port,
                addr,
                userid,
                host: None,
            })
        }
    }
}
