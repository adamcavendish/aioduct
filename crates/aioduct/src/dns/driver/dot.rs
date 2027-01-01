//! Runtime-agnostic DNS-over-TLS (RFC 7858) single-exchange driver.
//!
//! Runs completely inline over [`DnsTransport::TcpStream`] + `rustls` with
//! `#![forbid(unsafe_code)]`, zero detached tasks, strict ALPN (`dot`), strict
//! TLS verification, port-53 prohibition, and zero plaintext fallback.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use super::tls::{DnsTlsConfig, connect_dns_tls, verify_dot_alpn};
use super::transport::{DnsTransport, FramedDnsQuery, framed_dns_exchange};
use crate::dns::config::{DEFAULT_DNS_PORT, ValidatedTlsServerName};
use crate::dns::{DnsEncryptedProtocol, DnsError};

/// Reject cleartext DNS port 53 for DNS-over-TLS per RFC 7858 §3.1.
pub(super) fn validate_dot_port(server_addr: SocketAddr) -> Result<(), DnsError> {
    //= references/rfc/rfc7858.txt#section-3.1
    //# Such another port MUST NOT be
    //# port 53 but MAY be from the "first-come, first-served" port range.
    if server_addr.port() == DEFAULT_DNS_PORT {
        return Err(DnsError::ForbiddenPlaintextPort {
            protocol: DnsEncryptedProtocol::DoT,
            port: DEFAULT_DNS_PORT,
        });
    }
    Ok(())
}

/// Execute one RFC 7858 DNS-over-TLS exchange over transport `T` using a
/// pre-validated [`ValidatedTlsServerName`].
///
/// The caller (`engine.rs`) wraps this future in `MonoDeadline::race` so TCP
/// connect, TLS handshake, framed query write, and framed response read are
/// all bounded by the active attempt deadline.
pub(super) async fn exchange_dot<T: DnsTransport>(
    server_addr: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_dot_port(server_addr)?;

    //= references/rfc/rfc7858.txt#section-3.3
    //# All messages (requests and responses) in the established TLS session
    //# MUST use the two-octet length field described in Section 4.2.2 of
    //# [RFC1035].  For reasons of efficiency, DNS clients and servers SHOULD
    //# pass the two-octet length field, and the message described by that
    //# length field, to the TCP layer at the same time (e.g., in a single
    //# "write" system call) to make it more likely that all the data will be
    //# transmitted in a single TCP segment ([RFC7766], Section 8).
    let query = FramedDnsQuery::encode(packet)?;

    let mut stream = connect_dns_tls::<T>(
        server_addr,
        tls_server_name.to_pki_server_name(),
        tls_config.dot_client_config(),
    )
    .await?;

    verify_dot_alpn(stream.tls_connection().alpn_protocol())?;

    framed_dns_exchange(&mut stream, &query).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::config::parse_tls_server_name;
    use crate::dns::driver::transport::TestAsyncIoTransport;

    #[test]
    fn exchange_dot_rejects_port_53_invalid_sni_and_oversized_query_before_connecting() {
        // Invalid TLS server name is rejected at construction time before any exchange can start.
        assert!(parse_tls_server_name("bad/host").is_err());

        let valid_sni = parse_tls_server_name("dns.example.test").unwrap();
        let tls = DnsTlsConfig::default_lazy();
        smol::block_on(async {
            // Port 53 prohibited by RFC 7858 §3.1.
            let err_p53 = exchange_dot::<TestAsyncIoTransport>(
                "127.0.0.1:53".parse().unwrap(),
                &valid_sni,
                &[0u8; 12],
                &tls,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_p53,
                DnsError::ForbiddenPlaintextPort {
                    protocol: DnsEncryptedProtocol::DoT,
                    port: 53,
                }
            );

            // Oversized DNS payload (> 65_535) fails wire encoding before opening a socket.
            let err_frame = exchange_dot::<TestAsyncIoTransport>(
                "127.0.0.1:853".parse().unwrap(),
                &valid_sni,
                &vec![0u8; usize::from(u16::MAX) + 1],
                &tls,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err_frame,
                DnsError::Wire(crate::dns::DnsWireKind::MessageTooLarge {
                    len: usize::from(u16::MAX) + 1,
                    max: usize::from(u16::MAX),
                })
            );
        });
    }
}
