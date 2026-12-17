//! Runtime-agnostic DNS-over-TLS (RFC 7858) single-exchange driver.
//!
//! Runs completely inline over [`DnsTransport::TcpStream`] + `rustls` with
//! `#![forbid(unsafe_code)]`, zero detached tasks, strict ALPN (`dot`), strict
//! TLS verification, port-53 prohibition, and zero plaintext fallback.

#![forbid(unsafe_code)]

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;

use super::tls::{DnsTlsConfig, connect_dns_tls, verify_dot_alpn};
use super::transport::DnsTransport;
use crate::dns::config::{DEFAULT_DNS_PORT, normalize_tls_server_name};
use crate::dns::machine::exchange::ExchangeTransportError;
use crate::dns::wire::{TCP_LENGTH_PREFIX_LEN, encode_tcp_frame};

/// Execute one RFC 7858 DNS-over-TLS exchange over transport `T`.
///
/// The caller (`engine.rs`) wraps this future in `race_until_deadline` so TCP
/// connect, TLS handshake, framed query write, and framed response read are
/// all bounded by the active attempt deadline.
pub(super) async fn exchange_dot<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &str,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, ExchangeTransportError> {
    //= references/rfc/rfc7858.txt#section-3.1
    //# Such another port MUST NOT be
    //# port 53 but MAY be from the "first-come, first-served" port range.
    if server_addr.port() == DEFAULT_DNS_PORT {
        return Err(ExchangeTransportError::Connect {
            message: format!(
                "DNS-over-TLS MUST NOT use plaintext DNS port {DEFAULT_DNS_PORT} (RFC 7858 §3.1)"
            ),
        });
    }

    let normalized_name =
        normalize_tls_server_name(tls_server_name).map_err(|err| ExchangeTransportError::Tls {
            message: err.to_string(),
        })?;

    //= references/rfc/rfc7858.txt#section-3.3
    //# All messages (requests and responses) in the established TLS session
    //# MUST use the two-octet length field described in Section 4.2.2 of
    //# [RFC1035].  For reasons of efficiency, DNS clients and servers SHOULD
    //# pass the two-octet length field, and the message described by that
    //# length field, to the TCP layer at the same time (e.g., in a single
    //# "write" system call) to make it more likely that all the data will be
    //# transmitted in a single TCP segment ([RFC7766], Section 8).
    let framed = encode_tcp_frame(packet).map_err(|err| ExchangeTransportError::Framing {
        message: err.to_string(),
    })?;

    let mut stream = connect_dns_tls::<T>(
        server_addr,
        &normalized_name,
        tls_config.dot_client_config(),
    )
    .await?;

    verify_dot_alpn(stream.tls_connection().alpn_protocol())?;

    write_all_hyper(&mut stream, &framed)
        .await
        .map_err(map_dot_io_error)?;
    flush_hyper(&mut stream).await.map_err(map_dot_io_error)?;

    let mut len_buf = [0u8; TCP_LENGTH_PREFIX_LEN];
    read_exact_hyper(&mut stream, &mut len_buf)
        .await
        .map_err(map_dot_read_error)?;
    let frame_len = usize::from(u16::from_be_bytes(len_buf));
    if frame_len == 0 {
        return Err(ExchangeTransportError::Framing {
            message: "DNS-over-TLS response carried zero-length frame".to_owned(),
        });
    }

    let mut payload = vec![0u8; frame_len];
    read_exact_hyper(&mut stream, &mut payload)
        .await
        .map_err(map_dot_read_error)?;
    Ok(payload)
}

fn map_dot_io_error(err: io::Error) -> ExchangeTransportError {
    ExchangeTransportError::Io {
        message: err.to_string(),
    }
}

fn map_dot_read_error(err: io::Error) -> ExchangeTransportError {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        ExchangeTransportError::UnexpectedEof
    } else {
        map_dot_io_error(err)
    }
}

async fn write_all_hyper<S>(stream: &mut S, buf: &[u8]) -> io::Result<()>
where
    S: hyper::rt::Write + Unpin,
{
    let mut written = 0usize;
    while let Some(remaining) = buf.get(written..) {
        if remaining.is_empty() {
            break;
        }
        match poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, remaining)).await {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write complete DNS-over-TLS frame",
                ));
            }
            Ok(n) => written += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn flush_hyper<S>(stream: &mut S) -> io::Result<()>
where
    S: hyper::rt::Write + Unpin,
{
    loop {
        match poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

async fn read_exact_hyper<S>(stream: &mut S, buf: &mut [u8]) -> io::Result<()>
where
    S: hyper::rt::Read + Unpin,
{
    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = &mut buf[offset..];
        let res = poll_fn(|cx| {
            let mut rbuf = hyper::rt::ReadBuf::new(remaining);
            match Pin::new(&mut *stream).poll_read(cx, rbuf.unfilled()) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match res {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "DNS-over-TLS peer closed connection prematurely",
                ));
            }
            Ok(n) => offset += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::task::Context;

    use super::*;
    use crate::dns::driver::transport::TestAsyncIoTransport;

    struct ScriptedHyperStream {
        read_chunks: VecDeque<io::Result<Vec<u8>>>,
        write_results: VecDeque<io::Result<usize>>,
        flush_results: VecDeque<io::Result<()>>,
        written: Vec<u8>,
    }

    impl hyper::rt::Read for ScriptedHyperStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            match self.read_chunks.pop_front() {
                Some(Ok(chunk)) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.read_chunks.push_front(Ok(chunk[n..].to_vec()));
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl hyper::rt::Write for ScriptedHyperStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.write_results.pop_front() {
                Some(Ok(n)) => {
                    let actual = n.min(buf.len());
                    self.written.extend_from_slice(&buf[..actual]);
                    Poll::Ready(Ok(actual))
                }
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => {
                    self.written.extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.flush_results.pop_front() {
                Some(res) => Poll::Ready(res),
                None => Poll::Ready(Ok(())),
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn exchange_dot_rejects_port_53_invalid_sni_and_oversized_query_before_connecting() {
        let tls = DnsTlsConfig::default_lazy();
        smol::block_on(async {
            // Port 53 prohibited by RFC 7858 §3.1.
            let err_p53 = exchange_dot::<TestAsyncIoTransport>(
                "127.0.0.1:53".parse().unwrap(),
                "dns.example.test",
                &[0u8; 12],
                &tls,
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err_p53,
                ExchangeTransportError::Connect { ref message } if message.contains("53")
            ));

            // Invalid TLS server name fails before opening a socket.
            let err_sni = exchange_dot::<TestAsyncIoTransport>(
                "127.0.0.1:853".parse().unwrap(),
                "bad/host",
                &[0u8; 12],
                &tls,
            )
            .await
            .unwrap_err();
            assert!(matches!(err_sni, ExchangeTransportError::Tls { .. }));

            // Oversized DNS payload (> 65_535) fails framing before opening a socket.
            let err_frame = exchange_dot::<TestAsyncIoTransport>(
                "127.0.0.1:853".parse().unwrap(),
                "dns.example.test",
                &vec![0u8; usize::from(u16::MAX) + 1],
                &tls,
            )
            .await
            .unwrap_err();
            assert!(matches!(err_frame, ExchangeTransportError::Framing { .. }));
        });
    }

    #[test]
    fn hyper_frame_io_helpers_handle_chunking_interrupted_write_zero_and_eof() {
        smol::block_on(async {
            // Chunked write + Interrupted + flush Interrupted + chunked read + Interrupted.
            let mut ok_stream = ScriptedHyperStream {
                read_chunks: VecDeque::from([
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    Ok(vec![0xAA, 0xBB]),
                    Ok(vec![0xCC, 0xDD]),
                ]),
                write_results: VecDeque::from([
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    Ok(2),
                    Ok(3),
                ]),
                flush_results: VecDeque::from([
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    Ok(()),
                ]),
                written: Vec::new(),
            };
            write_all_hyper(&mut ok_stream, b"hello").await.unwrap();
            assert_eq!(ok_stream.written, b"hello");
            flush_hyper(&mut ok_stream).await.unwrap();
            let mut out = [0u8; 4];
            read_exact_hyper(&mut ok_stream, &mut out).await.unwrap();
            assert_eq!(out, [0xAA, 0xBB, 0xCC, 0xDD]);

            // WriteZero error.
            let mut wz = ScriptedHyperStream {
                read_chunks: VecDeque::new(),
                write_results: VecDeque::from([Ok(0)]),
                flush_results: VecDeque::new(),
                written: Vec::new(),
            };
            assert_eq!(
                write_all_hyper(&mut wz, b"x").await.unwrap_err().kind(),
                io::ErrorKind::WriteZero
            );

            // Hard write error & flush error.
            let mut broken = ScriptedHyperStream {
                read_chunks: VecDeque::from([Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "rst",
                ))]),
                write_results: VecDeque::from([Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "pipe",
                ))]),
                flush_results: VecDeque::from([Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "pipe",
                ))]),
                written: Vec::new(),
            };
            assert_eq!(
                write_all_hyper(&mut broken, b"x").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            assert_eq!(
                flush_hyper(&mut broken).await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
            let mut one = [0u8; 1];
            let read_err = read_exact_hyper(&mut broken, &mut one).await.unwrap_err();
            assert!(matches!(
                map_dot_read_error(read_err),
                ExchangeTransportError::Io { .. }
            ));

            // Premature EOF maps to UnexpectedEof.
            let mut eof = ScriptedHyperStream {
                read_chunks: VecDeque::from([Ok(vec![1])]),
                write_results: VecDeque::new(),
                flush_results: VecDeque::new(),
                written: Vec::new(),
            };
            let mut two = [0u8; 2];
            let eof_err = read_exact_hyper(&mut eof, &mut two).await.unwrap_err();
            assert_eq!(
                map_dot_read_error(eof_err),
                ExchangeTransportError::UnexpectedEof
            );
        });
    }
}
