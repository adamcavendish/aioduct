#![no_main]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aioduct::__fuzz::socks4::{
    FuzzSocks4AsyncSpec, FuzzSocks4ErrorKind, check_socks4_state_machine_chunk_invariance,
    decode_socks4_request_roundtrip, encode_socks4_request, encode_socks4a_request,
    parse_socks4_reply, run_socks4_async_handshake,
};
use aioduct::__fuzz::socks5::{
    FuzzSocks5AsyncSpec, FuzzSocks5AuthMethod, FuzzSocks5BoundAddress, FuzzSocks5Dns,
    FuzzSocks5ErrorKind, check_socks5_state_machine_chunk_invariance, encode_connect_request,
    encode_username_password_request, method_greeting, parse_connect_reply,
    parse_connect_reply_header, parse_full_handshake_replies, parse_method_selection_reply,
    parse_username_password_reply, run_socks5_async_handshake,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 2048;
const HOST_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789.-";

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_socks4(data);
    fuzz_raw_socks5(data);
    fuzz_structured_socks(data);
    fuzz_async_socks(data);
});

fn fuzz_raw_socks4(data: &[u8]) {
    let res = parse_socks4_reply(data);
    if data.len() < 8 {
        assert_eq!(res, Err(FuzzSocks4ErrorKind::Io));
        return;
    }

    match res {
        Ok((port, ip)) => {
            assert_eq!(data[0], 0x00, "SOCKS4 reply accepted non-zero version");
            assert_eq!(data[1], 0x5A, "SOCKS4 reply accepted non-granted code");
            assert_eq!(port, u16::from_be_bytes([data[2], data[3]]));
            assert_eq!(ip, Ipv4Addr::new(data[4], data[5], data[6], data[7]));
            // Prefix stability: exact 8-byte slice must yield identical result.
            assert_eq!(parse_socks4_reply(&data[..8]), Ok((port, ip)));
        }
        Err(FuzzSocks4ErrorKind::Protocol) => {
            assert_ne!(data[0], 0x00);
        }
        Err(FuzzSocks4ErrorKind::ConnectRejected { code, retryable }) => {
            assert_eq!(data[0], 0x00);
            assert_eq!(code, data[1]);
            assert_ne!(code, 0x5A);
            assert_eq!(retryable, code == 0x5B);
        }
        Err(FuzzSocks4ErrorKind::Io) => {
            panic!("unexpected Io error on >=8-byte SOCKS4 reply");
        }
    }
}

fn fuzz_raw_socks5(data: &[u8]) {
    // Method selection replies (both without auth and with auth).
    for has_auth in [false, true] {
        let method_res = parse_method_selection_reply(data, has_auth);
        if data.len() < 2 {
            assert_eq!(method_res, Err(FuzzSocks5ErrorKind::Io));
        } else {
            match method_res {
                Ok(FuzzSocks5AuthMethod::None) => {
                    assert_eq!(data[0], 0x05);
                    assert_eq!(data[1], 0x00);
                }
                Ok(FuzzSocks5AuthMethod::UsernamePassword) => {
                    assert!(has_auth, "accepted UsernamePassword when no auth offered");
                    assert_eq!(data[0], 0x05);
                    assert_eq!(data[1], 0x02);
                }
                Err(FuzzSocks5ErrorKind::Protocol) => {
                    assert!(data[0] != 0x05 || !matches!(data[1], 0x00 | 0x02 | 0xFF));
                }
                Err(FuzzSocks5ErrorKind::Authentication) => {
                    assert_eq!(data[0], 0x05);
                    assert!(data[1] == 0xFF || (!has_auth && data[1] == 0x02));
                }
                Err(other) => panic!("unexpected method-selection error: {other:?}"),
            }
        }
    }

    // RFC 1929 username/password reply.
    let auth_res = parse_username_password_reply(data);
    if data.len() < 2 {
        assert_eq!(auth_res, Err(FuzzSocks5ErrorKind::Io));
    } else if data[0] != 0x01 {
        assert_eq!(auth_res, Err(FuzzSocks5ErrorKind::Protocol));
    } else if data[1] != 0x00 {
        assert_eq!(auth_res, Err(FuzzSocks5ErrorKind::Authentication));
    } else {
        assert_eq!(auth_res, Ok(()));
    }

    // CONNECT reply header + full CONNECT reply.
    let header_res = parse_connect_reply_header(data);
    let reply_res = parse_connect_reply(data);
    if data.len() < 4 {
        assert_eq!(header_res, Err(FuzzSocks5ErrorKind::Io));
        assert_eq!(reply_res, Err(FuzzSocks5ErrorKind::Io));
    } else {
        match &reply_res {
            Ok((addr, port, consumed)) => {
                assert_eq!(data[0], 0x05);
                assert_eq!(data[1], 0x00);
                assert_eq!(data[2], 0x00);
                assert!(*consumed >= 7 && *consumed <= data.len());
                let expected_atyp = match addr {
                    FuzzSocks5BoundAddress::Ipv4(_) => {
                        assert_eq!(*consumed, 10);
                        0x01
                    }
                    FuzzSocks5BoundAddress::Domain(d) => {
                        assert_eq!(*consumed, 4 + 1 + d.len() + 2);
                        assert_eq!(usize::from(data[4]), d.len());
                        0x03
                    }
                    FuzzSocks5BoundAddress::Ipv6(_) => {
                        assert_eq!(*consumed, 22);
                        0x04
                    }
                };
                assert_eq!(header_res, Ok(expected_atyp));

                // Exact prefix yields identical result; 1 byte shorter must hit EOF.
                assert_eq!(
                    parse_connect_reply(&data[..*consumed]),
                    Ok((addr.clone(), *port, *consumed))
                );
                assert_eq!(
                    parse_connect_reply(&data[..*consumed - 1]),
                    Err(FuzzSocks5ErrorKind::Io)
                );

                // Trailing tunnel bytes must not change parsed reply or consumed length.
                let mut with_tail = data[..*consumed].to_vec();
                with_tail.extend_from_slice(b"GET / HTTP/1.1\r\n");
                assert_eq!(
                    parse_connect_reply(&with_tail),
                    Ok((addr.clone(), *port, *consumed))
                );
            }
            Err(FuzzSocks5ErrorKind::ConnectRejected { code, retryable }) => {
                assert_eq!(data[0], 0x05);
                assert_eq!(data[2], 0x00);
                assert_eq!(*code, data[1]);
                assert_ne!(*code, 0x00);
                assert_eq!(*retryable, matches!(*code, 0x03..=0x06 | 0x08));
            }
            Err(_) => {}
        }
    }

    // Full multi-stage server reply sequence (method + optional auth + connect reply).
    for has_auth in [false, true] {
        if let Ok((method, addr, port, consumed)) = parse_full_handshake_replies(data, has_auth) {
            assert!(consumed <= data.len());
            assert_eq!(
                parse_full_handshake_replies(&data[..consumed], has_auth),
                Ok((method, addr, port, consumed))
            );
            assert_eq!(
                parse_full_handshake_replies(&data[..consumed - 1], has_auth),
                Err(FuzzSocks5ErrorKind::Io)
            );
        }
    }
}

fn fuzz_structured_socks(data: &[u8]) {
    let mut u = Unstructured::new(data);

    // 1. SOCKS4 & SOCKS4a request encoding + decode round-trip invariants.
    let Ok(ip_octets) = u.arbitrary::<[u8; 4]>() else {
        return;
    };
    let Ok(port) = u.arbitrary::<u16>() else {
        return;
    };
    let Ok(uid_len) = u.int_in_range(0usize..=48) else {
        return;
    };
    let mut userid = vec![0u8; uid_len];
    if u.fill_buffer(&mut userid).is_err() {
        return;
    }

    // Avoid SOCKS4a sentinel IP 0.0.0.x (x != 0) for plain SOCKS4 round-trip check.
    let mut plain_octets = ip_octets;
    if plain_octets[0..3] == [0, 0, 0] && plain_octets[3] != 0 {
        plain_octets[0] = 192;
    }
    let ipv4 = Ipv4Addr::from(plain_octets);

    let v4_res = encode_socks4_request(ipv4, port, &userid);
    if userid.contains(&0) {
        assert_eq!(v4_res, Err(FuzzSocks4ErrorKind::Protocol));
    } else {
        let wire = v4_res.expect("valid SOCKS4 request");
        let decoded = decode_socks4_request_roundtrip(&wire).expect("SOCKS4 round-trip decode");
        assert_eq!(
            (decoded.port, decoded.addr, decoded.userid, decoded.host),
            (port, ipv4, userid.clone(), None)
        );
    }

    let Ok(host) = gen_host(&mut u, 1..=64) else {
        return;
    };
    let v4a_res = encode_socks4a_request(&host, port, &userid);
    if userid.contains(&0) {
        assert_eq!(v4a_res, Err(FuzzSocks4ErrorKind::Protocol));
    } else {
        let wire = v4a_res.expect("valid SOCKS4a request");
        let decoded = decode_socks4_request_roundtrip(&wire).expect("SOCKS4a round-trip decode");
        assert_eq!(
            (decoded.port, decoded.addr, decoded.userid, decoded.host),
            (
                port,
                Ipv4Addr::new(0, 0, 0, 1),
                userid.clone(),
                Some(host.as_bytes().to_vec())
            )
        );
    }
    // Hostname containing NUL must always be rejected by SOCKS4a.
    let nul_host = format!("{host}\0evil");
    assert_eq!(
        encode_socks4a_request(&nul_host, port, b"user"),
        Err(FuzzSocks4ErrorKind::Protocol)
    );

    // 2. SOCKS5 greeting & RFC 1929 username/password encoding invariants.
    assert_eq!(method_greeting(false), &[0x05, 0x01, 0x00]);
    assert_eq!(method_greeting(true), &[0x05, 0x02, 0x00, 0x02]);

    let Ok(user_len) = u.int_in_range(0usize..=270) else {
        return;
    };
    let Ok(pass_len) = u.int_in_range(0usize..=270) else {
        return;
    };
    let username = "u".repeat(user_len);
    let password = "p".repeat(pass_len);
    let auth_enc = encode_username_password_request(&username, &password);
    if user_len > 255 || pass_len > 255 {
        assert_eq!(auth_enc, Err(FuzzSocks5ErrorKind::Authentication));
    } else {
        let wire = auth_enc.expect("valid RFC 1929 request");
        assert_eq!(wire.len(), 3 + user_len + pass_len);
        assert_eq!(wire[0], 0x01);
        assert_eq!(usize::from(wire[1]), user_len);
        assert_eq!(&wire[2..2 + user_len], username.as_bytes());
        assert_eq!(usize::from(wire[2 + user_len]), pass_len);
        assert_eq!(&wire[3 + user_len..], password.as_bytes());
    }

    // 3. SOCKS5 CONNECT request encoding invariants across IPv4, IPv6, and Domain.
    let Ok(v6_octets) = u.arbitrary::<[u8; 16]>() else {
        return;
    };
    let ipv6 = Ipv6Addr::from(v6_octets);

    // Local DNS requires resolved_addr.
    assert_eq!(
        encode_connect_request(&host, port, FuzzSocks5Dns::Local, None),
        Err(FuzzSocks5ErrorKind::Protocol)
    );

    let req_v4 = encode_connect_request(&host, port, FuzzSocks5Dns::Local, Some(IpAddr::V4(ipv4)))
        .expect("SOCKS5 IPv4 request");
    assert_eq!(req_v4[..4], [0x05, 0x01, 0x00, 0x01]);
    assert_eq!(&req_v4[4..8], &ipv4.octets());
    assert_eq!(&req_v4[8..10], &port.to_be_bytes());

    let req_v6 = encode_connect_request(&host, port, FuzzSocks5Dns::Local, Some(IpAddr::V6(ipv6)))
        .expect("SOCKS5 IPv6 request");
    assert_eq!(req_v6[..4], [0x05, 0x01, 0x00, 0x04]);
    assert_eq!(&req_v6[4..20], &ipv6.octets());
    assert_eq!(&req_v6[20..22], &port.to_be_bytes());

    // Remote DNS with IP literals must still encode ATYP_IPV4 / ATYP_IPV6 (RFC 1928 §5).
    let req_v4_lit = encode_connect_request(&ipv4.to_string(), port, FuzzSocks5Dns::Remote, None)
        .expect("SOCKS5 IPv4 literal request");
    assert_eq!(req_v4_lit, req_v4);
    let req_v6_lit = encode_connect_request(&ipv6.to_string(), port, FuzzSocks5Dns::Remote, None)
        .expect("SOCKS5 IPv6 literal request");
    assert_eq!(req_v6_lit, req_v6);

    // Remote DNS with domain name (and >255 rejection).
    let req_domain = encode_connect_request(&host, port, FuzzSocks5Dns::Remote, None)
        .expect("SOCKS5 domain request");
    assert_eq!(req_domain[..4], [0x05, 0x01, 0x00, 0x03]);
    assert_eq!(usize::from(req_domain[4]), host.len());
    assert_eq!(&req_domain[5..5 + host.len()], host.as_bytes());
    assert_eq!(&req_domain[5 + host.len()..], &port.to_be_bytes());

    let too_long_host = "a".repeat(256);
    assert_eq!(
        encode_connect_request(&too_long_host, port, FuzzSocks5Dns::Remote, None),
        Err(FuzzSocks5ErrorKind::Protocol)
    );

    // 4. Structured SOCKS5 full handshake reply round-trip (IPv4, Domain, IPv6).
    let use_auth = u.arbitrary::<bool>().unwrap_or(false);
    let atyp_choice = u.int_in_range(0u8..=2).unwrap_or(0);
    let mut reply_stream = Vec::new();
    let expected_method = if use_auth {
        reply_stream.extend_from_slice(&[0x05, 0x02, 0x01, 0x00]);
        FuzzSocks5AuthMethod::UsernamePassword
    } else {
        reply_stream.extend_from_slice(&[0x05, 0x00]);
        FuzzSocks5AuthMethod::None
    };

    let expected_addr = match atyp_choice {
        0 => {
            reply_stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x01]);
            reply_stream.extend_from_slice(&ipv4.octets());
            FuzzSocks5BoundAddress::Ipv4(ipv4)
        }
        1 => {
            let domain_len = u.int_in_range(0usize..=255).unwrap_or(host.len());
            let mut domain = vec![0u8; domain_len];
            let _ = u.fill_buffer(&mut domain);
            reply_stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x03, domain_len as u8]);
            reply_stream.extend_from_slice(&domain);
            FuzzSocks5BoundAddress::Domain(domain)
        }
        _ => {
            reply_stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x04]);
            reply_stream.extend_from_slice(&ipv6.octets());
            FuzzSocks5BoundAddress::Ipv6(ipv6)
        }
    };
    reply_stream.extend_from_slice(&port.to_be_bytes());
    let expected_consumed = reply_stream.len();
    // Append simulated tunnel application bytes after the reply.
    reply_stream.extend_from_slice(b"TUNNEL-DATA");

    let parsed = parse_full_handshake_replies(&reply_stream, use_auth)
        .expect("valid structured SOCKS5 handshake reply");
    assert_eq!(
        parsed,
        (expected_method, expected_addr, port, expected_consumed)
    );
}

fn io_error_kind_from_byte(b: u8) -> io::ErrorKind {
    match b % 5 {
        0 => io::ErrorKind::ConnectionReset,
        1 => io::ErrorKind::BrokenPipe,
        2 => io::ErrorKind::UnexpectedEof,
        3 => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    }
}

fn fuzz_async_socks(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let read_chunk_cap = match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => usize::from(u.int_in_range(1u8..=16).unwrap_or(4)),
    };
    let write_chunk_cap = match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => 0,
        1 => 1,
        2 => 3,
        _ => usize::from(u.int_in_range(1u8..=16).unwrap_or(5)),
    };
    let pending_read_mask = u.arbitrary::<u16>().unwrap_or(0);
    let pending_write_mask = u.arbitrary::<u16>().unwrap_or(0);
    let pending_flush = u.arbitrary::<bool>().unwrap_or(false);
    let fault_mode = u.int_in_range(0u8..=7).unwrap_or(0);
    let fault_at = usize::from(u.int_in_range(0u8..=16).unwrap_or(0));
    let fault_kind = io_error_kind_from_byte(u.arbitrary::<u8>().unwrap_or(0));
    let (write_zero_at, write_err_at, flush_err, read_err_at) = match fault_mode {
        4 => (Some(fault_at), None, None, None),
        5 => (None, Some((fault_at, fault_kind)), None, None),
        6 => (None, None, Some(fault_kind), None),
        7 => (None, None, None, Some((fault_at, fault_kind))),
        _ => (None, None, None, None),
    };

    let port = u.arbitrary::<u16>().unwrap_or(443);
    let ip_octets = u.arbitrary::<[u8; 4]>().unwrap_or([127, 0, 0, 1]);
    let ipv4 = Ipv4Addr::from(ip_octets);
    let ipv6 = Ipv6Addr::from(u.arbitrary::<[u8; 16]>().unwrap_or([0; 16]));
    let host = gen_host(&mut u, 1..=32).unwrap_or_else(|_| "example.test".to_owned());
    let use_auth = u.arbitrary::<bool>().unwrap_or(false);
    let auth = use_auth.then(|| {
        let user_len = u.int_in_range(0usize..=16).unwrap_or(4);
        let pass_len = u.int_in_range(0usize..=16).unwrap_or(4);
        ("u".repeat(user_len), "p".repeat(pass_len))
    });
    let append_tunnel_sentinel = u.arbitrary::<bool>().unwrap_or(true);
    let is_socks4a = u.arbitrary::<bool>().unwrap_or(false);
    let use_raw_reply = u.arbitrary::<bool>().unwrap_or(false);

    // SOCKS4 / SOCKS4a pure state machine chunk-invariance + async handshake.
    let split_count = u.int_in_range(0usize..=12).unwrap_or(0);
    let mut read_splits = Vec::with_capacity(split_count);
    for _ in 0..split_count {
        read_splits.push(usize::from(u.int_in_range(1u8..=8).unwrap_or(1)));
    }
    let v4_reply = if use_raw_reply {
        data[..data.len().min(32)].to_vec()
    } else {
        let code = if u.arbitrary::<bool>().unwrap_or(true) {
            0x5A
        } else {
            u.arbitrary::<u8>().unwrap_or(0x5B)
        };
        let mut r = vec![0x00, code];
        r.extend_from_slice(&port.to_be_bytes());
        r.extend_from_slice(&ipv4.octets());
        r
    };
    let v4_host = if u.int_in_range(0u8..=15).unwrap_or(1) == 0 {
        format!("{host}\0nul")
    } else {
        host.clone()
    };
    let v4_auth = if u.int_in_range(0u8..=15).unwrap_or(1) == 0 {
        Some(("bad\0user".to_owned(), "pw".to_owned()))
    } else {
        auth.clone()
    };
    let mut v4_with_tail = v4_reply.clone();
    if append_tunnel_sentinel {
        v4_with_tail.extend_from_slice(b"TUNNEL");
    }
    check_socks4_state_machine_chunk_invariance(
        is_socks4a,
        ipv4,
        &v4_host,
        port,
        v4_auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        &v4_with_tail,
        &read_splits,
    );
    run_socks4_async_handshake(FuzzSocks4AsyncSpec {
        is_socks4a,
        addr: ipv4,
        host: v4_host,
        port,
        auth: v4_auth,
        server_reply: v4_reply,
        append_tunnel_sentinel,
        read_chunk_cap,
        write_chunk_cap,
        pending_read_mask,
        pending_write_mask,
        pending_flush,
        write_zero_at,
        write_err_at,
        flush_err,
        read_err_at,
    });

    // SOCKS5 / SOCKS5h pure state machine chunk-invariance + async handshake.
    let dns = if u.arbitrary::<bool>().unwrap_or(true) {
        FuzzSocks5Dns::Remote
    } else {
        FuzzSocks5Dns::Local
    };
    let resolved_addr = match dns {
        FuzzSocks5Dns::Local => {
            if u.int_in_range(0u8..=15).unwrap_or(1) == 0 {
                None
            } else {
                Some(if u.arbitrary::<bool>().unwrap_or(true) {
                    IpAddr::V4(ipv4)
                } else {
                    IpAddr::V6(ipv6)
                })
            }
        }
        FuzzSocks5Dns::Remote => None,
    };
    let v5_host = if u.int_in_range(0u8..=15).unwrap_or(1) == 0 {
        "a".repeat(256)
    } else {
        host
    };
    let v5_auth = match u.int_in_range(0u8..=15).unwrap_or(2) {
        0 => Some(("u".repeat(256), "p".to_owned())),
        1 => Some(("u".to_owned(), "p".repeat(256))),
        _ => auth,
    };
    let v5_replies = if use_raw_reply {
        data[..data.len().min(64)].to_vec()
    } else {
        let mut stream = Vec::new();
        if v5_auth.is_some() {
            stream.extend_from_slice(&[0x05, 0x02, 0x01, 0x00]);
        } else {
            stream.extend_from_slice(&[0x05, 0x00]);
        }
        match u.int_in_range(0u8..=2).unwrap_or(0) {
            0 => {
                stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x01]);
                stream.extend_from_slice(&ipv4.octets());
            }
            1 => {
                let dlen = u.int_in_range(0usize..=16).unwrap_or(4);
                stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x03, dlen as u8]);
                stream.extend(std::iter::repeat_n(b'd', dlen));
            }
            _ => {
                stream.extend_from_slice(&[0x05, 0x00, 0x00, 0x04]);
                stream.extend_from_slice(&ipv6.octets());
            }
        }
        stream.extend_from_slice(&port.to_be_bytes());
        stream
    };
    let mut v5_with_tail = v5_replies.clone();
    if append_tunnel_sentinel {
        v5_with_tail.extend_from_slice(b"TUNNEL");
    }
    check_socks5_state_machine_chunk_invariance(
        &v5_host,
        port,
        dns,
        resolved_addr,
        v5_auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
        &v5_with_tail,
        &read_splits,
    );
    run_socks5_async_handshake(FuzzSocks5AsyncSpec {
        host: v5_host,
        port,
        dns,
        resolved_addr,
        auth: v5_auth,
        server_replies: v5_replies,
        append_tunnel_sentinel,
        read_chunk_cap,
        write_chunk_cap,
        pending_read_mask,
        pending_write_mask,
        pending_flush,
        write_zero_at,
        write_err_at,
        flush_err,
        read_err_at,
    });
}

fn gen_host(
    u: &mut Unstructured<'_>,
    len_range: std::ops::RangeInclusive<usize>,
) -> arbitrary::Result<String> {
    let len = u.int_in_range(len_range)?;
    let mut out = String::with_capacity(len);
    for idx in 0..len {
        let ch = if idx == 0 {
            b'a' + u.int_in_range(0u8..=25)?
        } else {
            let pos = u.int_in_range(0..=HOST_ALPHABET.len() - 1)?;
            HOST_ALPHABET[pos]
        };
        out.push(char::from(ch));
    }
    Ok(out)
}
